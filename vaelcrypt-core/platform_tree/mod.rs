//! Reserved private directory transactions. The common layer never resolves
//! a stage path relative to the process cwd and only cleans up tracked objects.

use std::{
    collections::HashMap,
    ffi::OsStr,
    fs::File,
    io,
    path::{Component, Path, PathBuf},
};

use crate::{Error, Publication, Result, native_archive::path::check_component};

#[cfg(unix)]
#[path = "unix.rs"]
mod os;
#[cfg(windows)]
#[path = "windows.rs"]
mod os;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Kind {
    Directory,
    File,
}

/// Check a single portable name before passing it to an OS namespace primitive.
fn name(leaf: &OsStr) -> io::Result<&str> {
    let leaf = leaf.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    check_component(leaf).map_err(|_| io::ErrorKind::InvalidInput)?;
    Ok(leaf)
}

/// Validate the raw leaf before Path APIs can discard `/.` or a trailing separator.
fn split(path: &Path) -> io::Result<(&Path, &str)> {
    let raw = path.as_os_str().as_encoded_bytes();
    let separator = |&c: &u8| c == b'/' || cfg!(windows) && c == b'\\';
    let tail = raw.rsplit(separator).next().unwrap_or_default();
    let leaf = name(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)?;
    if tail != leaf.as_bytes() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((path.parent().ok_or(io::ErrorKind::InvalidInput)?, leaf))
}

/// Validated, vacant destination, with the ancestry retained through publication.
pub(crate) struct Destination {
    parents: Vec<File>,
    leaf: String,
    policy: os::Policy,
    #[cfg(target_os = "linux")]
    spelling: Option<PathBuf>,
}

impl Destination {
    /// Check the namespace before reading input, unlocking, or allocating a stage.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let unsafe_destination = |_| Error::ArchiveDestination("unsafe destination path");
        let (parent, leaf) = split(path).map_err(unsafe_destination)?;
        if cfg!(not(target_os = "linux")) && !leaf.as_bytes()[0].is_ascii_alphanumeric() {
            return Err(Error::ArchiveDestination(
                "destination must start with an ASCII letter or digit",
            ));
        }
        let policy = os::Policy::new().map_err(Error::ArchiveDestinationIo)?;
        let parents = policy.parents(parent, true)?;
        let destination = Self {
            parents,
            leaf: leaf.to_owned(),
            policy,
            #[cfg(target_os = "linux")]
            spelling: None,
        };
        destination.vacant()?;
        Ok(destination)
    }

    /// Acquire an extraction target whose ancestry is rechecked before
    /// allocating a plaintext stage and again before committing it.
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    pub(crate) fn open_extraction(path: &Path) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let absolute = if path.is_absolute() {
                path.to_path_buf()
            } else {
                std::env::current_dir()
                    .map_err(Error::ArchiveDestinationIo)?
                    .join(path)
            };
            let mut destination = Self::open(&absolute)?;
            destination.spelling = absolute.parent().map(Path::to_path_buf);
            Ok(destination)
        }
        #[cfg(not(target_os = "linux"))]
        Self::open(path)
    }

    fn parent(&self) -> &File {
        self.parents.last().expect("checked root")
    }

    fn recheck_verified(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(path) = &self.spelling {
            let current = self.policy.parents(path, true)?;
            if current.len() != self.parents.len() {
                return Err(Error::ArchiveDestination("the verified directory changed"));
            }
            for (current, held) in current.iter().zip(&self.parents) {
                if os::id(current)? != os::id(held)? {
                    return Err(Error::ArchiveDestination("the verified directory changed"));
                }
            }
        }
        Ok(())
    }

    fn vacant(&self) -> Result<()> {
        match os::exists(self.parent(), &self.leaf) {
            Ok(true) => Err(Error::OutputExists),
            Ok(false) => Ok(()),
            Err(error) => Err(Error::ArchiveDestinationIo(error)),
        }
    }

    /// Check the retained ancestry before staging and again before publication.
    pub(crate) fn transaction_checked<T, E: From<Error>>(
        self,
        check: &dyn Fn(&[File]) -> Result<()>,
        write: impl FnOnce(&mut Stage) -> std::result::Result<T, E>,
        before_publish: impl FnOnce() -> std::result::Result<(), E>,
        cleanup_failed: impl FnOnce(E, io::Error) -> E,
    ) -> std::result::Result<(T, Publication), E> {
        check(&self.parents)?;
        self.recheck_verified()?;
        let (root, stage_name) = self.reserve_stage()?;
        let mut stage = Stage {
            destination: self,
            root,
            stage_name,
            active: true,
            items: Vec::new(),
            directories: HashMap::new(),
        };
        let attempt = (|| {
            stage.policy().private(&stage.root, Kind::Directory)?;
            if !os::same_volume(stage.destination.parent(), &stage.root)? {
                return Err(Error::ArchiveDestination("staging crossed volumes").into());
            }
            stage.destination.vacant()?;
            let result = write(&mut stage)?;
            os::sync_directory(&stage.root).map_err(Error::ArchiveDestinationIo)?;
            before_publish()?;
            stage.destination.recheck_verified()?;
            check(&stage.destination.parents)?;
            os::publish(
                &stage.root,
                stage.destination.parent(),
                &stage.stage_name,
                &stage.destination.leaf,
            )
            .map_err(|err| match err.kind() {
                io::ErrorKind::AlreadyExists => Error::OutputExists,
                io::ErrorKind::Unsupported => {
                    Error::ArchiveUnsupported("destination lacks exclusive directory rename")
                }
                _ => Error::ArchiveDestinationIo(err),
            })?;
            // The no-replace rename committed. Even a failed parent sync must
            // not roll it back, retry it, or touch the now-vacant stage name.
            stage.active = false;
            let publication = if os::sync_published_parent(stage.destination.parent()).is_ok() {
                Publication::Synced
            } else {
                Publication::DurabilityUnconfirmed
            };
            Ok((result, publication))
        })();
        attempt.map_err(|primary| {
            if stage.active
                && let Err(cleanup) = stage.cleanup()
            {
                return cleanup_failed(primary, cleanup);
            }
            primary
        })
    }

    fn stage_name(&self) -> Result<String> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| {
            Error::ArchiveDestinationIo(io::Error::other("OS randomness unavailable"))
        })?;
        let random = u128::from_ne_bytes(random);
        Ok(if cfg!(target_os = "linux") {
            format!(".vaelcrypt-stage-{random:032x}")
        } else {
            // An uppercase, legal 8.3 name avoids an alternate tilde alias on
            // NTFS. Choose a leading digit distinct from the destination's.
            let initial = if self.leaf.starts_with('0') { '1' } else { '0' };
            format!(
                "{initial}{:07X}.{:03X}",
                random & 0x0fff_ffff,
                (random >> 28) & 0xfff
            )
        })
    }

    fn reserve_stage(&self) -> Result<(File, String)> {
        // Retry only the reservation of private names, never final publication.
        for _ in 0..64 {
            let name = self.stage_name()?;
            if name.eq_ignore_ascii_case(&self.leaf) {
                continue;
            }
            match self.policy.create(self.parent(), &name, Kind::Directory) {
                Ok(root) => return Ok((root, name)),
                Err(Error::OutputExists) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::ArchiveDestinationIo(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not reserve a private stage name",
        )))
    }
}

/// Linux ciphertext publication target retaining the validated directory chain.
/// Its pathname is retained only for revalidation, not for staging or commit.
#[cfg(target_os = "linux")]
pub struct VerifiedCiphertextTarget<'a> {
    destination: Destination,
    check: Box<AncestryCheck<'a>>,
}

#[cfg(target_os = "linux")]
pub(crate) type AncestryCheck<'a> = dyn Fn(&[File]) -> Result<()> + Send + 'a;

#[cfg(target_os = "linux")]
impl<'a> VerifiedCiphertextTarget<'a> {
    /// Explicitly create only the app directory and its `docs` child under
    /// an existing trusted local data base. No paths are created on acquisition.
    pub fn create_library(path: &Path) -> Result<()> {
        let (app, docs) = split(path)?;
        let (base, app_name) = split(app)?;
        if !base.is_absolute() || docs != "docs" || app_name != "vaelcrypt" {
            return Err(Error::ArchiveDestination(
                "expected the native Vaelcrypt library",
            ));
        }
        let policy = os::Policy::new()?;
        let parents = policy.parents(base, false)?;
        let mut current = parents.last().expect("base").try_clone()?;
        for component in [app_name, docs] {
            require_library_filesystem(&current)?;
            let created = match policy.create(&current, component, Kind::Directory) {
                Ok(dir) => {
                    policy.private(&dir, Kind::Directory)?;
                    dir
                }
                Err(Error::OutputExists) => os::open_dir(&current, component)?,
                Err(error) => return Err(error),
            };
            os::require_private_parent(&created)?;
            current = created;
        }
        require_library_filesystem(&current)?;
        let verified = policy.parents(path, true)?;
        if os::id(verified.last().expect("checked root"))? != os::id(&current)? {
            return Err(Error::ArchiveDestination("the created directory changed"));
        }
        Ok(())
    }

    /// Check a new direct child of a private local parent. The check receives
    /// the held ancestry at acquisition, before staging, and before commit.
    /// It must not retain or alter the borrowed descriptors.
    pub fn acquire(path: &Path, check: impl Fn(&[File]) -> Result<()> + Send + 'a) -> Result<Self> {
        if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
            return Err(Error::ArchiveDestination(
                "choose an absolute path without parent traversal",
            ));
        }
        let mut destination = Destination::open(path)?;
        if destination
            .leaf
            .to_ascii_lowercase()
            .starts_with(".vaelcrypt-stage-")
        {
            return Err(Error::ArchiveDestination(
                "destination name is reserved for staging",
            ));
        }
        check(&destination.parents)?;
        destination.spelling = path.parent().map(Path::to_path_buf);
        Ok(Self {
            destination,
            check: Box::new(check),
        })
    }

    /// Explicitly gate use as the automatic library destination to the
    /// filesystem verified by the initial Linux desktop acceptance lane.
    pub fn require_library_filesystem(&self) -> Result<()> {
        os::require_private_parent(self.destination.parent())?;
        require_library_filesystem(self.destination.parent())
    }

    /// Publish one synced ciphertext file by exclusive handle-relative rename.
    /// The writer must produce only ciphertext and must not retain the file.
    pub fn seal(self, write: impl FnOnce(&mut File) -> Result<()>) -> Result<Publication> {
        let Self { destination, check } = self;
        check(&destination.parents)?;
        destination.recheck_verified()?;
        let (file, name) = {
            let mut found = None;
            for _ in 0..64 {
                let name = destination.stage_name()?;
                match destination
                    .policy
                    .create(destination.parent(), &name, Kind::File)
                {
                    Ok(file) => {
                        found = Some((file, name));
                        break;
                    }
                    Err(Error::OutputExists) => continue,
                    Err(error) => return Err(error),
                }
            }
            found.ok_or(Error::OutputExists)?
        };
        let mut stage = CiphertextStage {
            file,
            parent: destination.parent(),
            name,
            active: true,
        };
        let result = (|| {
            destination.policy.private(&stage.file, Kind::File)?;
            write(&mut stage.file)?;
            stage.file.sync_all()?;
            destination.recheck_verified()?;
            destination.policy.private(&stage.file, Kind::File)?;
            check(&destination.parents)?;
            os::publish(&stage.file, stage.parent, &stage.name, &destination.leaf).map_err(
                |err| match err.kind() {
                    io::ErrorKind::AlreadyExists => Error::OutputExists,
                    io::ErrorKind::Unsupported => {
                        Error::ArchiveUnsupported("filesystem lacks exclusive rename")
                    }
                    _ => Error::ArchiveDestinationIo(err),
                },
            )?;
            stage.active = false;
            Ok(if os::sync_published_parent(stage.parent).is_ok() {
                Publication::Synced
            } else {
                Publication::DurabilityUnconfirmed
            })
        })();
        result.map_err(|primary| cleanup_error(primary, stage.cleanup()))
    }

    pub(crate) fn into_tree(self) -> (Destination, Box<AncestryCheck<'a>>) {
        (self.destination, self.check)
    }

    pub(crate) fn contains_directory(&self, directory: &File) -> Result<bool> {
        let identity = os::id(directory)?;
        for held in &self.destination.parents {
            if os::id(held)? == identity {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn parent_metadata(&self) -> io::Result<std::fs::Metadata> {
        self.destination.parent().metadata()
    }
}

#[cfg(target_os = "linux")]
fn require_library_filesystem(directory: &File) -> Result<()> {
    let filesystem = rustix::fs::fstatfs(directory).map_err(io::Error::from)?;
    if filesystem.f_type as u32 != 0x9123_683E {
        return Err(Error::LibraryFilesystemUnsupported);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct CiphertextStage<'a> {
    file: File,
    parent: &'a File,
    name: String,
    active: bool,
}

#[cfg(target_os = "linux")]
impl CiphertextStage<'_> {
    fn cleanup(&mut self) -> io::Result<()> {
        if std::mem::take(&mut self.active) {
            os::remove_child(self.parent, &self.name, Kind::File, os::id(&self.file)?)
        } else {
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for CiphertextStage<'_> {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

/// A stage's directory journal is also the authority for descendant traversal.
pub(crate) struct Stage {
    destination: Destination,
    root: File,
    stage_name: String,
    active: bool,
    items: Vec<(PathBuf, Kind, Option<os::Id>)>,
    directories: HashMap<PathBuf, os::Id>,
}

impl Stage {
    fn policy(&self) -> &os::Policy {
        &self.destination.policy
    }

    /// Create a new directory; implicit parents must already have been created.
    pub(crate) fn create_dir(&mut self, path: &Path) -> Result<()> {
        self.create(path, Kind::Directory).map(drop)
    }

    /// Return a new writable file whose identity and privacy were checked.
    pub(crate) fn create_file(&mut self, path: &Path) -> Result<File> {
        self.create(path, Kind::File)
    }

    fn create(&mut self, path: &Path, kind: Kind) -> Result<File> {
        let parent = self
            .open_parent(path)
            .map_err(Error::ArchiveDestinationIo)?;
        let name = name(path.file_name().ok_or(Error::ArchiveEntry)?)
            .map_err(Error::ArchiveDestinationIo)?;
        let file = self.policy().create(&parent, name, kind)?;
        // Journal before verification, so failure can remove the empty node.
        self.items.push((path.to_owned(), kind, None));
        let id = os::id(&file).map_err(Error::ArchiveDestinationIo)?;
        self.items.last_mut().expect("journal entry").2 = Some(id);
        self.policy().private(&file, kind)?;
        if !os::same_volume(&self.root, &file)? {
            return Err(Error::ArchiveDestination("staging crossed volumes"));
        }
        if kind == Kind::Directory {
            self.directories.insert(path.to_owned(), id);
        }
        Ok(file)
    }

    fn open_parent(&self, path: &Path) -> io::Result<File> {
        let mut directory = self.root.try_clone()?;
        let mut prefix = PathBuf::new();
        for component in path
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?
            .components()
        {
            let Component::Normal(leaf) = component else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            prefix.push(leaf);
            let expected = self
                .directories
                .get(&prefix)
                .ok_or(io::ErrorKind::NotFound)?;
            directory = os::open_dir(&directory, name(leaf)?)?;
            if os::id(&directory)? != *expected {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        Ok(directory)
    }

    /// Sync ancestor directories bottom-up before publishing the root.
    #[cfg(unix)]
    pub(crate) fn sync_descendants<E: From<Error>>(
        &self,
        check_deadline: impl Fn() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        for (path, _, _) in self
            .items
            .iter()
            .rev()
            .filter(|(_, kind, _)| *kind == Kind::Directory)
        {
            check_deadline()?;
            let dir = self
                .open_parent(&path.join("sync"))
                .map_err(Error::ArchiveDestinationIo)?;
            os::sync_directory(&dir).map_err(Error::ArchiveDestinationIo)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn sync_descendants<E>(
        &self,
        check_deadline: impl Fn() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        check_deadline()
    }

    fn cleanup(&mut self) -> io::Result<()> {
        self.active = false;
        let mut first = Ok(());
        for (path, kind, expected) in self.items.iter().rev() {
            let result = (|| {
                let parent = self.open_parent(path)?;
                let leaf = name(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)?;
                os::remove_child(
                    &parent,
                    leaf,
                    *kind,
                    expected.ok_or(io::ErrorKind::PermissionDenied)?,
                )
            })();
            first = first.and(result);
        }
        let root = os::remove_root(&self.root, self.destination.parent(), &self.stage_name);
        first.and(root)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if self.active {
            let _ = self.cleanup();
        }
    }
}

#[cfg(unix)]
fn cleanup_error(primary: Error, cleanup: io::Result<()>) -> Error {
    match cleanup {
        Ok(()) => primary,
        Err(cleanup) => Error::ArchiveCleanup {
            primary: Box::new(primary),
            cleanup,
        },
    }
}

/// Anchor ZIP's explicit regular inputs without following links.
pub(crate) fn open_regular(path: &Path) -> Result<File> {
    #[cfg(target_os = "linux")]
    return os::open_linux_input(path).map_err(|_| Error::ZipInput);

    #[cfg(not(target_os = "linux"))]
    {
        let (parent, leaf) = split(path).map_err(|_| Error::ZipInput)?;
        let policy = os::Policy::new().map_err(|_| Error::ZipInput)?;
        let parents = policy.parents(parent, false).map_err(|_| Error::ZipInput)?;
        os::open_regular(parents.last().expect("checked root"), leaf).map_err(|_| Error::ZipInput)
    }
}
