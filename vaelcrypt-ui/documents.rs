//! Flat, local ciphertext inventory. Reads bounded format markers, never payloads.

use crate::{
    adapter,
    filter::Filter,
    model::{DocumentAction, Mode, Page, State},
};
use cap_fs_ext::{DirExt, FollowSymlinks, MetadataExt, OpenOptionsFollowExt};
use cap_std::ambient_authority;
use cap_std::{
    fs::{Dir, File, Metadata, OpenOptions},
    time::SystemTime,
};
use rune::{FileDialogOptions, TextEdit, Tx};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const ARCHIVE: &str = "archive.zip";
const PASSWORD: &str = "password.age";
const SCAN_LIMIT: usize = 16_384;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Bound,
    Age,
    ArchiveHint,
    Zip,
    Delivery,
}

impl Kind {
    /// Describes what the bounded probe found, not a guarantee of decryptability.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Bound => ".vcrypt wrapper · public header unverified",
            Self::Age => "age marker · contents unknown",
            Self::ArchiveHint => "age marker · TAR filename hint",
            Self::Zip => "ZIP · first-entry encryption flag",
            Self::Delivery => "ZIP delivery · ZIP and age markers",
        }
    }

    /// Only age ciphertext can be handed to Rune's decrypt/extract queue.
    pub(crate) fn is_age(self) -> bool {
        matches!(self, Self::Age | Self::ArchiveHint)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Object(u64, u64);

#[cfg(all(windows, feature = "experimental-library-output"))]
type HandleObject = (u64, [u8; 16]);
#[cfg(not(all(windows, feature = "experimental-library-output")))]
type HandleObject = Object;

/// Inventory may use the filesystem's ordinary metadata ID; publication
/// checks always use a separate full handle identity instead.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InventoryObject {
    Metadata(Object),
    #[cfg(all(windows, feature = "experimental-library-output"))]
    Native(HandleObject),
}

impl Object {
    fn of(meta: &Metadata) -> Self {
        Self(meta.dev(), meta.ino())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    object: Object,
    length: u64,
    modified: SystemTime,
}

impl Stamp {
    fn of(meta: &Metadata) -> io::Result<Self> {
        Ok(Self {
            object: Object::of(meta),
            length: meta.len(),
            modified: meta.modified()?,
        })
    }
}

/// Identifies a ciphertext and its original parent by native filesystem identity.
#[derive(Clone)]
pub(crate) struct DocumentSource {
    root: PathBuf,
    root_object: InventoryObject,
    root_handle: Arc<Dir>,
    name: OsString,
    stamp: Stamp,
    reviewed_file: Option<Arc<File>>,
    library: bool,
}

impl DocumentSource {
    /// Pin a standalone export source; refuse linked, special or ambiguous paths.
    pub(crate) fn pin(path: &Path) -> io::Result<Self> {
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let root = open_inventory_root(parent)?;
        Ok(Self {
            root: parent.to_owned(),
            root_object: inventory_identity(&root)?,
            stamp: Stamp::of(&regular(&root, name)?.metadata()?)?,
            root_handle: Arc::new(root),
            name: name.to_owned(),
            reviewed_file: None,
            library: false,
        })
    }

    /// Freeze an actual file object until the export worker finishes.
    pub(crate) fn retain_for_export(mut self) -> io::Result<Self> {
        let file = self.open_cap()?;
        // Require usable native IDs now, not only after confirmation.
        directory_identity(&self.root_handle)?;
        held_file_identity(&file)?;
        self.reviewed_file = Some(Arc::new(file));
        Ok(self)
    }

    /// Whether this source was handed off by the Documents inventory.
    pub(crate) fn is_library_source(&self) -> bool {
        self.library
    }

    /// Whether a file object is still held for an approved export.
    pub(crate) fn is_retained_export(&self) -> bool {
        self.reviewed_file.is_some()
    }

    /// The spelling actually revalidated by this source capability.
    pub(crate) fn requested_path(&self) -> PathBuf {
        self.root.join(&self.name)
    }

    /// Open the same regular document for the worker or refuse a stale or linked source.
    pub(crate) fn open(&self) -> io::Result<std::fs::File> {
        Ok(self.open_cap()?.into_std())
    }

    fn open_cap(&self) -> io::Result<File> {
        let directory = open_inventory_root(&self.root)?;
        if inventory_identity(&directory)? != self.root_object {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let file = regular(&self.root_handle, &self.name)?;
        if Stamp::of(&file.metadata()?)? != self.stamp {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if let Some(reviewed) = &self.reviewed_file
            && (directory_identity(&self.root_handle)? != directory_identity(&directory)?
                || held_file_identity(reviewed)? != held_file_identity(&file)?)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(file)
    }

    /// Fast UI hint; the publisher checks the actual opened ancestry.
    pub(crate) fn lexically_contains(&self, destination: &Path) -> bool {
        destination.starts_with(&self.root)
    }

    fn matches_queued_source(&self, path: &Path) -> bool {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return false;
        };
        open_inventory_root(parent)
            .and_then(|dir| dir.symlink_metadata(name))
            .is_ok_and(|meta| {
                !linked(&meta) && meta.is_file() && Object::of(&meta) == self.stamp.object
            })
    }
}

pub(crate) struct LibraryFence {
    libraries: Vec<(PathBuf, LibraryLocation)>,
    displaced: Option<Arc<Dir>>,
}

/// A chooser-approved directory object. The path is only its requested spelling.
#[derive(Clone)]
pub(crate) struct OutputSelection {
    pub(crate) path: PathBuf,
    parent: Option<Arc<Dir>>,
}

impl OutputSelection {
    /// Remember even an unusable choice so it cannot silently fall back.
    pub(crate) fn record(path: PathBuf, folder: bool) -> Self {
        Self::pin(path.clone(), folder).unwrap_or(Self { path, parent: None })
    }

    /// Whether the selection identified an existing directory at approval.
    pub(crate) fn is_pinned(&self) -> bool {
        self.parent.is_some()
    }

    /// Pin a chosen folder, or the existing parent of a chosen exact output.
    /// This does not create anything or waive the publisher's trust policy.
    pub(crate) fn pin(path: PathBuf, folder: bool) -> io::Result<Self> {
        let parent = if folder {
            path.as_path()
        } else {
            path.parent()
                .filter(|_| path.file_name().is_some())
                .ok_or(io::ErrorKind::InvalidInput)?
        };
        let parent = Arc::new(open_root(parent)?);
        Ok(Self {
            path,
            parent: Some(parent),
        })
    }

    /// Match the native publisher's actual parent against the still-live object.
    pub(crate) fn check(&self, ancestry: &[std::fs::File]) -> vaelcrypt_core::Result<()> {
        use vaelcrypt_core::Error::ReviewedOutputChanged;
        let actual = ancestry_object(ancestry.last().ok_or(ReviewedOutputChanged)?)
            .map_err(|_| ReviewedOutputChanged)?;
        let selected = directory_identity(self.parent.as_ref().ok_or(ReviewedOutputChanged)?)
            .map_err(|_| ReviewedOutputChanged)?;
        if actual != selected {
            return Err(ReviewedOutputChanged);
        }
        Ok(())
    }
}

enum LibraryLocation {
    Present(Dir),
    Missing {
        ancestor: Dir,
        next: OsString,
    },
    NonDirectory(Arc<Obstruction>),
    #[cfg(all(windows, feature = "experimental-library-output"))]
    OtherVolume(vaelcrypt_core::WindowsLibraryVolume),
}

/// A regular file occupying an edge of the library path, with both objects held.
pub(crate) struct Obstruction {
    ancestor: Dir,
    next: OsString,
    file: File,
}

impl Obstruction {
    fn matches(&self, current: &Self) -> io::Result<bool> {
        Ok(self.next == current.next
            && directory_identity(&self.ancestor)? == directory_identity(&current.ancestor)?
            && held_file_identity(&self.file)? == held_file_identity(&current.file)?)
    }
}

pub(crate) struct LibraryReview {
    native: Option<PathBuf>,
    active: Option<PathBuf>,
    held: Option<Arc<Dir>>,
    obstruction: Option<Arc<Obstruction>>,
}

impl LibraryReview {
    /// Freeze the chosen paths and a previously inspected object without I/O.
    pub(crate) fn for_documents(docs: &Documents) -> Self {
        Self {
            native: docs.native_root.clone(),
            active: docs.root.clone(),
            held: docs.reviewed_root().cloned(),
            obstruction: match &docs.problem {
                Some(Problem::Obstructed(held)) => Some(held.clone()),
                _ => None,
            },
        }
    }

    /// Pin both libraries, or establish absence through the no-follow walk.
    /// This can block and runs on the file worker, not the UI thread.
    pub(crate) fn inspect(self) -> io::Result<LibraryFence> {
        if self.native.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "native library location unavailable",
            ));
        }
        let mut libraries = Vec::new();
        let mut displaced = None;
        for path in [self.native.as_ref(), self.active.as_ref()]
            .into_iter()
            .flatten()
        {
            if libraries.iter().any(|(known, _)| known == path) {
                continue;
            }
            let mut location = locate_root(path)?;
            if self.active.as_ref() == Some(path) {
                match (&self.held, &self.obstruction, &location) {
                    #[cfg(all(windows, feature = "experimental-library-output"))]
                    (Some(previous), None, LibraryLocation::OtherVolume(volume))
                        if volume.contains(&previous.try_clone()?.into_std_file())? => {}
                    #[cfg(all(windows, feature = "experimental-library-output"))]
                    (previous, Some(reviewed), LibraryLocation::OtherVolume(volume)) => {
                        let comparison: io::Result<bool> = (|| {
                            if let Some(old) = previous
                                && !volume.contains(&old.try_clone()?.into_std_file())?
                            {
                                return Ok(false);
                            }
                            volume.matches_obstruction(
                                &reviewed.ancestor.try_clone()?.into_std_file(),
                                &reviewed.next,
                                &reviewed.file.try_clone()?.into_std(),
                            )
                        })();
                        if !matches!(comparison, Ok(true)) {
                            return Err(io::Error::other(
                                "repair the separate library's obstruction before publishing",
                            ));
                        }
                        // The whole volume is excluded, including any prior
                        // active directory verified above to be on it.
                    }
                    (previous, Some(reviewed), LibraryLocation::NonDirectory(current))
                        if reviewed.matches(current)? =>
                    {
                        // The old directory may still exist at a different spelling.
                        displaced = previous.clone();
                    }
                    (Some(previous), None, LibraryLocation::Present(dir))
                        if directory_identity(dir)? == directory_identity(previous)? =>
                    {
                        location = LibraryLocation::Present(previous.try_clone()?);
                    }
                    (None, None, _) => {}
                    _ => return Err(io::Error::other("the reviewed library changed")),
                }
            }
            libraries.push((path.clone(), location));
        }
        Ok(LibraryFence {
            libraries,
            displaced,
        })
    }
}

impl LibraryFence {
    /// Identify a configured library spelling, even when it is unavailable.
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-library-output",
            any(target_os = "macos", windows)
        )
    ))]
    pub(crate) fn is_configured_root(&self, root: &Path) -> bool {
        self.libraries.iter().any(|(path, _)| path == root)
    }

    /// Distinguish a repairable absence from an obstruction at the default.
    pub(crate) fn default_problem(&self, root: &Path) -> Option<&'static str> {
        match self.libraries.iter().find(|(path, _)| path == root) {
            Some((_, LibraryLocation::Present(_))) => None,
            Some((_, LibraryLocation::NonDirectory(_))) => Some(
                "A regular file blocks the Documents location. Repair the path or choose an explicit output outside Documents. No files were processed.",
            ),
            #[cfg(all(windows, feature = "experimental-library-output"))]
            Some((_, LibraryLocation::OtherVolume(_))) => Some(
                "Documents is on a different local filesystem that Rune cannot publish to. Choose an explicit trusted NTFS output for ciphertext.",
            ),
            _ => Some(
                "Create the Documents folder or choose another output. No files were processed.",
            ),
        }
    }

    /// Revalidate roots against snapshots and compare the actual backend's
    /// ancestry, not a reconstruction of the requested output pathname.
    pub(crate) fn check(
        &self,
        ancestry: &[std::fs::File],
        document: Option<&DocumentSource>,
        output: &Path,
        ciphertext: bool,
    ) -> vaelcrypt_core::Result<()> {
        use vaelcrypt_core::Error::LibraryOutputBoundary;
        let ids = ancestry
            .iter()
            .map(ancestry_object)
            .collect::<io::Result<Vec<_>>>()
            .map_err(|_| LibraryOutputBoundary)?;
        if ids.is_empty() {
            return Err(LibraryOutputBoundary);
        }
        let identity = |dir: &Dir| directory_identity(dir).map_err(|_| LibraryOutputBoundary);
        if let Some(source) = document
            && ids.contains(&identity(&source.root_handle)?)
        {
            return Err(LibraryOutputBoundary);
        }
        if let Some(displaced) = &self.displaced
            && ids.contains(&identity(displaced)?)
        {
            return Err(LibraryOutputBoundary);
        }
        // A verified active root may be nested inside the native library.
        // Only a direct child of a configured, pinned root gets this exception.
        let direct_parent = if ciphertext {
            self.libraries
                .iter()
                .find_map(|(root, location)| match location {
                    LibraryLocation::Present(dir) if output.parent() == Some(root) => {
                        Some(identity(dir))
                    }
                    _ => None,
                })
                .transpose()?
        } else {
            None
        };
        if direct_parent.is_some() && direct_parent.as_ref() != ids.last() {
            return Err(LibraryOutputBoundary);
        }
        // On APFS/NTFS reserve the immediate parent of an absent or
        // obstructed edge instead of guessing aliases and name equivalence.
        let blocks_edge = |held: HandleObject, next: &OsStr| {
            ids.last() == Some(&held)
                && (!cfg!(target_os = "linux")
                    || output.file_name().is_some_and(|leaf| {
                        leaf.as_encoded_bytes()
                            .eq_ignore_ascii_case(next.as_encoded_bytes())
                    }))
        };
        for (root, held) in &self.libraries {
            match (held, locate_root(root)) {
                #[cfg(all(windows, feature = "experimental-library-output"))]
                (LibraryLocation::OtherVolume(held), Ok(LibraryLocation::OtherVolume(current)))
                    if ciphertext =>
                {
                    if !held.same_as(&current).map_err(|_| LibraryOutputBoundary)? {
                        return Err(LibraryOutputBoundary);
                    }
                    for actual in ancestry {
                        if held.contains(actual).map_err(|_| LibraryOutputBoundary)? {
                            return Err(LibraryOutputBoundary);
                        }
                    }
                }
                (LibraryLocation::Present(held), Ok(LibraryLocation::Present(current))) => {
                    let held = identity(held)?;
                    if held != identity(&current)? {
                        return Err(LibraryOutputBoundary);
                    }
                    if direct_parent.is_none() && ids.contains(&held) {
                        return Err(LibraryOutputBoundary);
                    }
                }
                (
                    LibraryLocation::Missing { ancestor, next },
                    Ok(LibraryLocation::Missing {
                        ancestor: current,
                        next: current_next,
                    }),
                ) => {
                    let held = identity(ancestor)?;
                    if held != identity(&current)?
                        || next != &current_next
                        || blocks_edge(held, next)
                        || output.starts_with(root)
                    {
                        return Err(LibraryOutputBoundary);
                    }
                }
                (
                    LibraryLocation::NonDirectory(held),
                    Ok(LibraryLocation::NonDirectory(current)),
                ) if ciphertext => {
                    if !held.matches(&current).map_err(|_| LibraryOutputBoundary)?
                        || blocks_edge(identity(&held.ancestor)?, &held.next)
                        || output.starts_with(root)
                    {
                        return Err(LibraryOutputBoundary);
                    }
                }
                _ => return Err(LibraryOutputBoundary),
            }
        }
        Ok(())
    }
}

pub(crate) struct Document {
    pub(crate) name: OsString,
    pub(crate) label: String,
    pub(crate) kind: Kind,
    stamp: Stamp,
}

pub(crate) struct Inventory {
    pub(crate) rows: Vec<Document>,
    pub(crate) skipped: usize,
    pub(crate) incomplete: usize,
    pub(crate) unverified_stages: usize,
    pub(crate) unreadable: usize,
    pub(crate) limited: bool,
    root_object: InventoryObject,
    root_handle: Arc<Dir>,
}

impl Inventory {
    fn source(&self, root: &Path, row: &Document) -> DocumentSource {
        DocumentSource {
            root: root.to_owned(),
            root_object: self.root_object,
            root_handle: self.root_handle.clone(),
            name: row.name.clone(),
            stamp: row.stamp,
            reviewed_file: None,
            library: true,
        }
    }
}

pub(crate) enum Problem {
    Read(io::ErrorKind),
    Create(&'static str),
    Changed,
    Obstructed(Arc<Obstruction>),
}

pub(crate) struct Documents {
    pub(crate) native_root: Option<PathBuf>,
    pub(crate) root: Option<PathBuf>,
    pub(crate) inventory: Option<Inventory>,
    chooser_pin: Option<Arc<Dir>>,
    pub(crate) revision: u64,
    pub(crate) loading: bool,
    scan_cancel: Option<Arc<AtomicBool>>,
    pub(crate) problem: Option<Problem>,
    pub(crate) notice: Option<&'static str>,
    pub(crate) search: TextEdit,
    pub(crate) filter: Filter,
    pub(crate) detail: Option<usize>,
    pub(crate) detail_preview: Option<Result<vaelcrypt_core::DeclaredDocumentHeader, &'static str>>,
    preview_request: Option<Arc<()>>,
    preview_worker_active: bool,
}

impl Documents {
    fn reviewed_root(&self) -> Option<&Arc<Dir>> {
        self.chooser_pin
            .as_ref()
            .or_else(|| self.inventory.as_ref().map(|prior| &prior.root_handle))
    }

    fn apply_scan(&mut self, result: Result<Inventory, Problem>, refresh: bool) {
        match result {
            Ok(inventory) => {
                self.inventory = Some(inventory);
                self.problem = None;
            }
            Err(Problem::Obstructed(_)) if self.reviewed_root().is_some() && !refresh => {
                self.problem = Some(Problem::Changed);
            }
            Err(problem) => self.problem = Some(problem),
        }
    }

    /// Only a missing native directory can be created here, never a chosen folder.
    pub(crate) fn can_create(&self) -> bool {
        adapter::VERIFIED_OUTPUT_AVAILABLE
            && !self.loading
            && self.root.is_some()
            && self.root == self.native_root
            && matches!(self.problem, Some(Problem::Read(io::ErrorKind::NotFound)))
    }
}

impl Default for Documents {
    fn default() -> Self {
        let native_root = default_root();
        Self {
            root: native_root.clone(),
            native_root,
            inventory: None,
            chooser_pin: None,
            revision: 0,
            loading: false,
            scan_cancel: None,
            problem: None,
            notice: None,
            search: TextEdit::new(""),
            filter: Filter::default(),
            detail: None,
            detail_preview: None,
            preview_request: None,
            preview_worker_active: false,
        }
    }
}

#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
))]
fn creation_problem(error: vaelcrypt_core::Error) -> Problem {
    use io::ErrorKind;
    use vaelcrypt_core::Error;

    Problem::Create(match error {
        Error::LibraryFilesystemUnsupported => {
            if cfg!(target_os = "linux") {
                "Can’t create Documents here: the native location must be on local Btrfs. Choose a different output folder in Queue."
            } else {
                "Can’t create Documents on this filesystem. Check the local APFS or NTFS location or choose another output folder in Queue."
            }
        }
        Error::ArchiveDirectoryPermissions => {
            if cfg!(windows) {
                "Can’t verify a private Documents folder. Check that you own the app directories and their ACLs permit only trusted access."
            } else {
                "Can’t verify a private Documents folder. The vaelcrypt folder and its docs child must be owned by you with mode 0700. Check them, then refresh."
            }
        }
        Error::ArchiveDestination(_) | Error::OutputExists => {
            "Can’t verify the native Documents path. Check for links, conflicting entries, changed folders, or ancestors writable by others, then refresh."
        }
        Error::ArchiveCleanup { .. } => {
            "Documents creation failed and cleanup was incomplete. Inspect the native app-data location before refreshing or trying again."
        }
        Error::Io(error) | Error::ArchiveDestinationIo(error) => match error.kind() {
            ErrorKind::NotFound => {
                "Can’t create Documents: the native app-data base and its ancestors must already exist. Set up the base outside Rune, then refresh."
            }
            ErrorKind::PermissionDenied => {
                "Can’t create or verify Documents. Check ownership and write access in the native app-data location, then refresh."
            }
            ErrorKind::ReadOnlyFilesystem => {
                "Can’t create Documents on a read-only filesystem. Choose a different output folder in Queue."
            }
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => {
                "Can’t create Documents: the storage is full or over quota. Free space, then refresh."
            }
            ErrorKind::NotADirectory | ErrorKind::AlreadyExists => {
                "Can’t create Documents: a path component conflicts with an existing entry. Inspect the native app-data location, then refresh."
            }
            ErrorKind::InvalidInput => {
                "Can’t use the native Documents path. Check the per-user app-data location or choose a different output folder in Queue."
            }
            _ => {
                "Couldn’t create or verify Documents. Check the native app-data location, then refresh."
            }
        },
        _ => {
            "Couldn’t create or verify Documents. Check the native app-data location, then refresh."
        }
    })
}

fn default_root() -> Option<PathBuf> {
    let dirs = directories::ProjectDirs::from("", "", "vaelcrypt")?;
    let root = dirs.data_local_dir().join("docs");
    root.is_absolute().then_some(root)
}

fn open_root(path: &Path) -> io::Result<Dir> {
    match locate_root(path)? {
        LibraryLocation::Present(dir) => Ok(dir),
        LibraryLocation::Missing { .. } => Err(io::ErrorKind::NotFound.into()),
        LibraryLocation::NonDirectory(_) => Err(io::ErrorKind::NotADirectory.into()),
        #[cfg(all(windows, feature = "experimental-library-output"))]
        LibraryLocation::OtherVolume(_) => Err(io::ErrorKind::Unsupported.into()),
    }
}

fn open_inventory_root(path: &Path) -> io::Result<Dir> {
    match locate_inventory_root(path)? {
        LibraryLocation::Present(dir) => Ok(dir),
        LibraryLocation::Missing { .. } => Err(io::ErrorKind::NotFound.into()),
        LibraryLocation::NonDirectory(_) => Err(io::ErrorKind::NotADirectory.into()),
        #[cfg(all(windows, feature = "experimental-library-output"))]
        LibraryLocation::OtherVolume(_) => unreachable!("inventory never attests a volume"),
    }
}

/// Require the private backend's actual directory to match the no-follow
/// spelling, even for an output derived from a regular Queue source.
#[cfg(all(
    feature = "experimental-library-output",
    any(target_os = "macos", windows)
))]
pub(crate) fn check_private_parent(
    output: &Path,
    ancestry: &[std::fs::File],
) -> vaelcrypt_core::Result<()> {
    use vaelcrypt_core::Error::ReviewedOutputChanged;
    let reviewed = output.parent().ok_or(ReviewedOutputChanged)?;
    let actual = ancestry.last().ok_or(ReviewedOutputChanged)?;
    let parent = open_root(reviewed).map_err(|_| ReviewedOutputChanged)?;
    if directory_identity(&parent).map_err(|_| ReviewedOutputChanged)?
        != ancestry_object(actual).map_err(|_| ReviewedOutputChanged)?
    {
        return Err(ReviewedOutputChanged);
    }
    Ok(())
}

#[cfg(all(windows, feature = "experimental-library-output"))]
fn locate_root(path: &Path) -> io::Result<LibraryLocation> {
    use vaelcrypt_core::{
        Error, ReviewedWindowsPath, review_windows_library_volume, review_windows_path,
    };
    let map_error = |error| match error {
        Error::Io(error) | Error::ArchiveDestinationIo(error) => error,
        Error::ArchiveUnsupported(_) => io::ErrorKind::Unsupported.into(),
        _ => io::ErrorKind::InvalidData.into(),
    };
    let reviewed = match review_windows_path(path) {
        Ok(reviewed) => reviewed,
        Err(Error::ArchiveUnsupported(_)) => {
            return review_windows_library_volume(path)
                .map(LibraryLocation::OtherVolume)
                .map_err(map_error);
        }
        Err(error) => return Err(map_error(error)),
    };
    Ok(match reviewed {
        ReviewedWindowsPath::Directory(dir) => LibraryLocation::Present(Dir::from_std_file(dir)),
        ReviewedWindowsPath::Missing { ancestor, next } => LibraryLocation::Missing {
            ancestor: Dir::from_std_file(ancestor),
            next,
        },
        ReviewedWindowsPath::Obstructed {
            ancestor,
            next,
            file,
        } => LibraryLocation::NonDirectory(Arc::new(Obstruction {
            ancestor: Dir::from_std_file(ancestor),
            next,
            file: File::from_std(file),
        })),
    })
}

#[cfg(not(all(windows, feature = "experimental-library-output")))]
fn locate_root(path: &Path) -> io::Result<LibraryLocation> {
    locate_inventory_root(path)
}

fn locate_inventory_root(path: &Path) -> io::Result<LibraryLocation> {
    use std::path::Component;
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut anchor = PathBuf::new();
    let mut parts = path.components().peekable();
    #[cfg(windows)]
    if let Some(Component::Prefix(prefix)) = parts.peek().copied() {
        // Reject UNC, device namespaces and relative drive paths. This is
        // namespace syntax, not a claim that each drive-letter volume is local.
        if !matches!(
            prefix.kind(),
            std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
        ) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        anchor.push(prefix.as_os_str());
        parts.next();
    }
    let Some(Component::RootDir) = parts.next() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    anchor.push(Path::new(std::path::MAIN_SEPARATOR_STR));
    if parts
        .clone()
        .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut dir = Dir::open_ambient_dir(anchor, ambient_authority())?;
    if linked(&dir.dir_metadata()?) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    for part in parts {
        let name = part.as_os_str();
        let before = match dir.symlink_metadata(name) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(LibraryLocation::Missing {
                    ancestor: dir,
                    next: name.to_owned(),
                });
            }
            Err(error) => return Err(error),
        };
        if !linked(&before) && before.is_file() {
            let file = regular(&dir, name)?;
            if Object::of(&before) != Object::of(&file.metadata()?) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok(LibraryLocation::NonDirectory(Arc::new(Obstruction {
                ancestor: dir,
                next: name.to_owned(),
                file,
            })));
        }
        dir = checked_child_dir(&dir, name, before)?;
    }
    Ok(LibraryLocation::Present(dir))
}

fn linked(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt as _;
        // Reject all reparse points, including junctions and offline placeholders.
        meta.file_attributes() & (0x400 | 0x1000 | 0x40000 | 0x400000) != 0
    }
    #[cfg(not(windows))]
    {
        meta.is_symlink()
    }
}

fn child_dir(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    checked_child_dir(parent, name, parent.symlink_metadata(name)?)
}

fn checked_child_dir(parent: &Dir, name: &OsStr, before: Metadata) -> io::Result<Dir> {
    if linked(&before) || !before.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let dir = parent.open_dir_nofollow(name)?;
    let after = dir.dir_metadata()?;
    if linked(&after) || Object::of(&before) != Object::of(&after) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(dir)
}

fn regular(dir: &Dir, name: &OsStr) -> io::Result<File> {
    let before = dir.symlink_metadata(name)?;
    if linked(&before) || !before.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = dir.open_with(name, &options)?;
    let after = file.metadata()?;
    if linked(&after) || !after.is_file() || Object::of(&before) != Object::of(&after) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

fn age_header(file: &mut File) -> io::Result<bool> {
    let mut marker = [0; 34];
    let mut n = 0;
    while n < marker.len() {
        match file.read(&mut marker[n..]) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(marker[..n].starts_with(b"age-encryption.org/v1\n")
        || marker[..n].starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"))
}

fn zip_header(file: &mut File) -> io::Result<bool> {
    let mut marker = [0; 30];
    if let Err(error) = file.read_exact(&mut marker) {
        return if error.kind() == io::ErrorKind::UnexpectedEof {
            Ok(false)
        } else {
            Err(error)
        };
    }
    // Flags of the first local ZIP entry. Does not assert that other entries
    // are encrypted, that the directory is valid, or that archive and key match.
    Ok(marker.starts_with(b"PK\x03\x04") && marker[6] & 1 != 0)
}

fn delivery(parent: &Dir, name: &OsStr) -> io::Result<Option<Stamp>> {
    let dir = child_dir(parent, name)?;
    let (zip, password) = (
        dir.symlink_metadata(ARCHIVE),
        dir.symlink_metadata(PASSWORD),
    );
    if matches!(&zip, Err(error) if error.kind() == io::ErrorKind::NotFound)
        && matches!(&password, Err(error) if error.kind() == io::ErrorKind::NotFound)
    {
        return Ok(None);
    }
    if zip.is_err() || password.is_err() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Never iterate subdirectories or follow links; inspect only the two
    // expected names. Do not accept lookalike pairs with missing/wrong headers.
    if !delivery_headers(&dir)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(Stamp::of(&dir.dir_metadata()?)?))
}

fn delivery_headers(dir: &Dir) -> io::Result<bool> {
    Ok(zip_header(&mut regular(dir, OsStr::new(ARCHIVE))?)?
        && age_header(&mut regular(dir, OsStr::new(PASSWORD))?)?)
}

fn classify(dir: &Dir, name: &OsStr) -> io::Result<Option<(Kind, Stamp)>> {
    let name_lower = name.to_string_lossy().to_ascii_lowercase();
    let mut file = regular(dir, name)?;
    let mut magic = [0; vaelcrypt_core::DOCUMENT_MAGIC.len()];
    match file.read_exact(&mut magic) {
        Ok(()) if &magic == vaelcrypt_core::DOCUMENT_MAGIC => {
            file.rewind()?;
            return match vaelcrypt_core::inspect_document_header(&mut file) {
                Ok(_) => Ok(Some((Kind::Bound, Stamp::of(&file.metadata()?)?))),
                Err(vaelcrypt_core::Error::Io(error)) => Err(error),
                Err(_) => Ok(None),
            };
        }
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
        Err(error) => return Err(error),
    }
    if !name_lower.ends_with(".age") && !name_lower.ends_with(".zip") && !is_tar(&name_lower) {
        return Ok(None);
    }
    file.rewind()?;
    let kind = if age_header(&mut file)? {
        if is_tar(name_lower.strip_suffix(".age").unwrap_or(&name_lower)) {
            Kind::ArchiveHint
        } else {
            Kind::Age
        }
    } else if name_lower.ends_with(".zip") {
        file.seek(SeekFrom::Start(0))?;
        if !zip_header(&mut file)? {
            return Ok(None);
        }
        Kind::Zip
    } else {
        // Neither a plain TAR nor a compressed TAR is necessarily encrypted.
        return Ok(None);
    };
    Ok(Some((kind, Stamp::of(&file.metadata()?)?)))
}

fn is_tar(name: &str) -> bool {
    [
        ".tar", ".tar.zst", ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tbz", ".tbz2", ".txz",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
}

#[cfg(not(all(windows, feature = "experimental-library-output")))]
fn directory_identity(dir: &Dir) -> io::Result<HandleObject> {
    dir.dir_metadata().map(|meta| Object::of(&meta))
}

#[cfg(all(windows, feature = "experimental-library-output"))]
fn directory_identity(dir: &Dir) -> io::Result<HandleObject> {
    ancestry_object(&dir.try_clone()?.into_std_file())
}

fn ancestry_object(file: &std::fs::File) -> io::Result<HandleObject> {
    #[cfg(all(windows, feature = "experimental-library-output"))]
    return vaelcrypt_core::windows_file_identity(file);
    #[cfg(not(all(windows, feature = "experimental-library-output")))]
    directory_identity(&Dir::from_std_file(file.try_clone()?))
}

fn held_file_identity(file: &File) -> io::Result<HandleObject> {
    #[cfg(all(windows, feature = "experimental-library-output"))]
    return vaelcrypt_core::windows_file_identity(&file.try_clone()?.into_std());
    #[cfg(not(all(windows, feature = "experimental-library-output")))]
    file.metadata().map(|meta| Object::of(&meta))
}

fn inventory_identity(dir: &Dir) -> io::Result<InventoryObject> {
    #[cfg(all(windows, feature = "experimental-library-output"))]
    if let Ok(id) = directory_identity(dir) {
        return Ok(InventoryObject::Native(id));
    }
    dir.dir_metadata()
        .map(|meta| InventoryObject::Metadata(Object::of(&meta)))
}

fn scan_reviewed_inventory(
    path: &Path,
    reviewed: Option<Arc<Dir>>,
    stop: &AtomicBool,
    limit: usize,
) -> Result<Inventory, Problem> {
    if stop.load(Ordering::Relaxed) {
        return Err(Problem::Read(io::ErrorKind::Interrupted));
    }
    let read_error = |error: io::Error| Problem::Read(error.kind());
    let root = match locate_inventory_root(path).map_err(read_error)? {
        LibraryLocation::Present(dir) => {
            if let Some(held) = reviewed {
                if inventory_identity(&dir).map_err(read_error)?
                    != inventory_identity(&held).map_err(read_error)?
                {
                    return Err(Problem::Changed);
                }
                // Created Windows handles deny delete sharing during creation.
                // Keep the freshly revalidated review handle while idle instead.
                if cfg!(windows) { Arc::new(dir) } else { held }
            } else {
                Arc::new(dir)
            }
        }
        LibraryLocation::Missing { .. } if reviewed.is_some() => return Err(Problem::Changed),
        LibraryLocation::Missing { .. } => return Err(Problem::Read(io::ErrorKind::NotFound)),
        LibraryLocation::NonDirectory(held) => return Err(Problem::Obstructed(held)),
        #[cfg(all(windows, feature = "experimental-library-output"))]
        LibraryLocation::OtherVolume(_) => unreachable!("inventory never attests a volume"),
    };
    scan_directory(root, stop, limit).map_err(read_error)
}

fn scan_directory(root: Arc<Dir>, stop: &AtomicBool, limit: usize) -> io::Result<Inventory> {
    let mut result = Inventory {
        rows: Vec::new(),
        skipped: 0,
        incomplete: 0,
        unverified_stages: 0,
        unreadable: 0,
        limited: false,
        root_object: inventory_identity(&root)?,
        root_handle: root.clone(),
    };
    for (index, entry) in root.entries()?.enumerate() {
        if stop.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if index == limit {
            result.limited = true;
            break;
        }
        let Ok(entry) = entry else {
            result.unreadable += 1;
            continue;
        };
        let name = entry.file_name();
        if vaelcrypt_core::is_ciphertext_stage_name(&name) {
            // A reserved spelling is not proof that this instance is ours.
            // Report it as unverified and leave the entry untouched.
            result.unverified_stages += 1;
            continue;
        }
        let Ok(metadata) = root.symlink_metadata(&name) else {
            result.unreadable += 1;
            continue;
        };
        let found = if linked(&metadata) {
            Ok(None)
        } else if metadata.is_dir() {
            match delivery(&root, &name) {
                Ok(value) => Ok(value.map(|stamp| (Kind::Delivery, stamp))),
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    result.incomplete += 1;
                    continue;
                }
                Err(error) => Err(error),
            }
        } else if metadata.is_file() {
            classify(&root, &name)
        } else {
            Ok(None)
        };
        match found {
            Ok(Some((kind, stamp))) => result.rows.push(Document {
                label: path_text(&name),
                name,
                kind,
                stamp,
            }),
            Ok(None) => result.skipped += 1,
            Err(_) => result.unreadable += 1,
        }
    }
    result.rows.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(result)
}

#[cfg(test)]
fn scan_inventory(path: &Path, stop: &AtomicBool, limit: usize) -> io::Result<Inventory> {
    scan_reviewed_inventory(path, None, stop, limit).map_err(|problem| match problem {
        Problem::Read(kind) => kind.into(),
        Problem::Obstructed(_) => io::ErrorKind::NotADirectory.into(),
        Problem::Changed | Problem::Create(_) => io::ErrorKind::InvalidData.into(),
    })
}

#[cfg(test)]
fn inventory(path: &Path) -> io::Result<Inventory> {
    scan_inventory(path, &AtomicBool::new(false), SCAN_LIMIT)
}

/// Display a native path without conflating control characters or undecodable names.
pub(crate) fn path_text(path: &OsStr) -> String {
    let Some(text) = path.to_str() else {
        return format!("{path:?}");
    };
    let mut escaped = String::new();
    for ch in text.chars() {
        if ch == '\\'
            || ch == '"'
            || ch.is_control()
            || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            escaped.extend(ch.escape_default());
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

impl State {
    /// Load once on entry. Later disk changes require an explicit refresh.
    pub(crate) fn open_documents(&mut self, _: &mut Tx) {
        if self.documents.inventory.is_none() && self.documents.problem.is_none() {
            self.scan_documents(false, false);
        }
    }

    /// Refresh the flat list without touching the queue or writing to disk.
    pub(crate) fn refresh_documents(&mut self, _: &mut Tx) {
        self.scan_documents(false, true);
    }

    /// Create just the selected missing directory chain, with no link traversal.
    pub(crate) fn create_documents(&mut self, _: &mut Tx) {
        if self.editable() && self.documents.can_create() {
            self.scan_documents(true, false);
        }
    }

    fn scan_documents(&mut self, create: bool, refresh: bool) {
        let docs = &mut self.documents;
        if docs.loading || self.page != Page::Documents {
            return;
        }
        let (Some(path), Some(handle)) = (docs.root.clone(), self.handle.clone()) else {
            return;
        };
        let reviewed = docs.reviewed_root().cloned();
        let revision = docs.revision.wrapping_add(1);
        docs.revision = revision;
        docs.loading = true;
        let stop = Arc::new(AtomicBool::new(false));
        docs.scan_cancel = Some(stop.clone());
        docs.notice = None;
        docs.detail = None;
        docs.detail_preview = None;
        docs.preview_request = None;
        if std::thread::Builder::new()
            .name("ciphertext-inventory".into())
            .spawn(move || {
                let result = if create {
                    #[cfg(any(
                        target_os = "linux",
                        all(
                            feature = "experimental-library-output",
                            any(target_os = "macos", windows)
                        )
                    ))]
                    if stop.load(Ordering::Relaxed) {
                        Err(Problem::Create(
                            "Documents creation was interrupted. Refresh to check the folder.",
                        ))
                    } else {
                        vaelcrypt_core::VerifiedCiphertextTarget::create_library(&path)
                            .map(|file| Some(Arc::new(Dir::from_std_file(file))))
                            .map_err(creation_problem)
                    }
                    #[cfg(not(any(
                        target_os = "linux",
                        all(
                            feature = "experimental-library-output",
                            any(target_os = "macos", windows)
                        )
                    )))]
                    Err(Problem::Create(
                        "Native Documents creation is unavailable on this platform.",
                    ))
                } else {
                    Ok(reviewed)
                }
                .and_then(|reviewed| scan_reviewed_inventory(&path, reviewed, &stop, SCAN_LIMIT));
                handle.update(move |s, _| {
                    let docs = &mut s.documents;
                    docs.loading = false;
                    docs.scan_cancel = None;
                    if docs.revision != revision {
                        s.scan_documents(false, false);
                        return;
                    }
                    // A refresh may preserve the query, but never a stale row ID.
                    docs.revision = revision.wrapping_add(1);
                    docs.apply_scan(result, refresh);
                });
            })
            .is_err()
        {
            docs.loading = false;
            docs.scan_cancel = None;
            docs.notice = Some("Couldn’t start the Documents worker. Refresh to try again.");
        }
    }

    /// Pick an existing folder for this session. Does not move or merge any files.
    pub(crate) fn choose_documents(&mut self, tx: &mut Tx) {
        if !self.editable() || self.page != Page::Documents {
            return;
        }
        self.dialog = true;
        tx.open_folder(
            FileDialogOptions {
                title: "Choose encrypted Documents location".into(),
                ..FileDialogOptions::default()
            },
            |s: &mut Self, result, _| {
                s.dialog = false;
                match result {
                    Ok(Some(path)) => match open_inventory_root(&path) {
                        Ok(dir) => s.select_documents_root(path, Some(Arc::new(dir))),
                        Err(_) => s.documents.notice = Some(
                            "Couldn’t pin the chosen Documents folder. Choose an existing, readable folder without links. The previous location is unchanged.",
                        ),
                    },
                    Err(_) => s.documents.notice = Some("Couldn’t open the folder chooser."),
                    Ok(None) => {}
                }
            },
        );
    }

    /// Return to the native path even if it is missing. This only scans; creating it is separate.
    pub(crate) fn restore_documents_default(&mut self, tx: &mut Tx) {
        if self.editable()
            && self.page == Page::Documents
            && self.documents.root != self.documents.native_root
            && let Some(path) = self.documents.native_root.clone()
        {
            self.select_documents_root(path, None);
            tx.focus_when_shown("documents-choose", true);
        }
    }

    fn select_documents_root(&mut self, path: PathBuf, chooser_pin: Option<Arc<Dir>>) {
        let docs = &mut self.documents;
        if let Some(stop) = &docs.scan_cancel {
            stop.store(true, Ordering::Relaxed);
        }
        docs.revision = docs.revision.wrapping_add(1);
        docs.root = Some(path);
        docs.chooser_pin = chooser_pin;
        docs.inventory = None;
        docs.detail = None;
        docs.detail_preview = None;
        docs.preview_request = None;
        docs.problem = None;
        docs.notice = None;
        self.scan_documents(false, false);
    }

    /// Hand the inspected path to the native file manager. The external
    /// manager receives a path, not the handle used for the local inspection.
    pub(crate) fn reveal_documents(&mut self, _: &mut Tx) {
        let docs = &mut self.documents;
        let (Some(path), Some(inventory)) = (&docs.root, &docs.inventory) else {
            return;
        };
        if docs.loading || docs.problem.is_some() || self.page != Page::Documents {
            return;
        }
        let same = open_inventory_root(path)
            .and_then(|dir| inventory_identity(&dir))
            .is_ok_and(|object| object == inventory.root_object);
        docs.notice = if !same {
            Some("The folder changed. Refresh before opening it.")
        } else if open::that_detached(path).is_err() {
            Some("Couldn’t ask the system to open the folder.")
        } else {
            None
        };
    }

    /// Place one inspected age file into the existing queue without starting work.
    pub(crate) fn queue_document(&mut self, archive: bool, tx: &mut Tx) {
        self.handoff_document(archive, false, tx);
    }

    /// Select a visible inventory row and independently inspect bound headers.
    /// The worker reopens the reviewed file without following links. A stale
    /// result is dropped when the user goes back or refreshes.
    pub(crate) fn select_document_detail(&mut self, revision: u64, index: usize, tx: &mut Tx) {
        let docs = &mut self.documents;
        if self.page != Page::Documents
            || docs.revision != revision
            || docs.loading
            || docs.problem.is_some()
            || crate::filter::Pattern::parse(&docs.search.text).is_err()
        {
            return;
        }
        let (Some(root), Some(inventory)) = (&docs.root, &docs.inventory) else {
            return;
        };
        let Some(row) = inventory.rows.get(index) else {
            return;
        };
        docs.detail = Some(index);
        docs.detail_preview = None;
        docs.preview_request = None;
        tx.focus("document-back", true);
        if row.kind != Kind::Bound {
            return;
        }
        if docs.preview_worker_active {
            docs.detail_preview = Some(Err(
                "Another header read is still running. Go back and retry.",
            ));
            return;
        }
        let source = inventory.source(root, row);
        let Some(handle) = self.handle.clone() else {
            docs.detail_preview = Some(Err("Couldn’t start header inspection."));
            return;
        };
        let request = Arc::new(());
        docs.preview_request = Some(request.clone());
        docs.preview_worker_active = true;
        if std::thread::Builder::new().name("document-header".into()).spawn(move || {
            let preview = source.open()
                .map_err(|_| "The document changed or couldn’t be opened. Refresh Documents and select it again.")
                .and_then(|file| vaelcrypt_core::inspect_document_header(file).map_err(|error| match error {
                    vaelcrypt_core::Error::DocumentUnsupported => "This .vcrypt version or encryption suite is not supported.",
                    vaelcrypt_core::Error::Io(_) => "Couldn’t read the public header. Check access and refresh Documents.",
                    _ => "The public header is invalid or incomplete. The encrypted body was not checked.",
                }));
            handle.update(move |state, _| {
                let docs = &mut state.documents;
                docs.preview_worker_active = false;
                if docs.preview_request.as_ref().is_some_and(|active| Arc::ptr_eq(active, &request)) {
                    docs.preview_request = None;
                    docs.detail_preview = Some(preview);
                }
            });
        }).is_err() {
            docs.preview_worker_active = false;
            docs.preview_request = None;
            docs.detail_preview = Some(Err("Couldn’t start header inspection."));
        }
    }

    /// Close the current detail and discard any pending preview result.
    pub(crate) fn back_from_document(&mut self, tx: &mut Tx) {
        self.documents.preview_request = None;
        self.documents.detail_preview = None;
        if let Some(i) = self.documents.detail.take() {
            let key = format!("document-{i}");
            tx.scroll_into_view_in("documents-list", &key);
            tx.focus_when_shown(key, true);
        }
    }

    /// Transfer one recognized wrapper to Queue for optional recovery or export.
    pub(crate) fn queue_bound_document(&mut self, tx: &mut Tx) {
        if !adapter::VERIFIED_OUTPUT_AVAILABLE {
            return;
        }
        self.handoff_document(false, true, tx);
    }

    fn handoff_document(&mut self, archive: bool, bound: bool, tx: &mut Tx) {
        let docs = &self.documents;
        let (Some(root), Some(inventory), Some(i)) = (&docs.root, &docs.inventory, docs.detail)
        else {
            return;
        };
        if docs.loading
            || docs.problem.is_some()
            || self.page != Page::Documents
            || crate::filter::Pattern::parse(&docs.search.text).is_err()
            || !self.editable()
        {
            return;
        }
        let Some(row) = inventory.rows.get(i).filter(|row| {
            if bound {
                row.kind == Kind::Bound
            } else {
                row.kind.is_age()
            }
        }) else {
            return;
        };
        if !self.queue.is_empty()
            && (self.mode != Mode::Decrypt
                || self.archive != archive
                || (self.document_action != DocumentAction::Standard) != bound)
        {
            self.documents.notice = Some(
                "Queue uses a different operation. Keep it unchanged, or switch its mode yourself before adding this document.",
            );
            return;
        }
        let source = inventory.source(root, row);
        let path = root.join(&row.name);
        if source.open().is_err() {
            self.documents.notice =
                Some("The document changed or is unreadable. Refresh and select it again.");
            return;
        }
        self.set_mode(Mode::Decrypt);
        if bound && self.document_action == DocumentAction::Standard {
            self.select_document_action(DocumentAction::Inspect);
        }
        if !bound && self.document_action != DocumentAction::Standard {
            self.select_document_action(DocumentAction::Standard);
        }
        if self.archive != archive {
            self.toggle_archive(tx);
        }
        if self.archive != archive {
            return;
        }
        let mut matches = self.queue.iter().enumerate().filter(|(_, entry)| {
            entry.source == path || source.matches_queued_source(&entry.source)
        });
        let existing = matches.next().map(|(index, _)| index);
        if matches.next().is_some() {
            self.documents.notice = Some(
                "More than one Queue entry refers to this document. Remove duplicate entries there before adding it.",
            );
            return;
        }
        if existing.is_none() {
            self.add_sources(std::slice::from_ref(&path));
        }
        let Some(index) =
            existing.or_else(|| self.queue.iter().position(|entry| entry.source == path))
        else {
            self.documents.notice =
                Some("Couldn’t add the checked document. Refresh and select it again.");
            return;
        };
        if self.queue[index].saved_to.is_some() {
            self.documents.notice = Some(
                "This entry already saved output in Queue. Remove it there before adding it again.",
            );
            return;
        }
        self.clear_export_review();
        self.document_preview = None;
        self.queue[index].assign_document(source);
        self.navigate(Page::Queue, tx);
        self.queue_notice = Some(if bound {
            "Documents handoff is pending only. Inspect the declared header, or explicitly choose recovery or export."
        } else {
            "Documents handoff is pending only. Choose a plaintext output outside Documents before starting."
        }.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Phase;
    use std::fs;

    fn fixture_root() -> tempfile::TempDir {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
    }

    const AGE: &[u8] = b"age-encryption.org/v1\nsynthetic marker-only fixture";
    const ZIP: &[u8] = b"PK\x03\x04\x33\x00\x01\x00\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    #[test]
    fn inventory_recognizes_renamed_bound_header_without_accessing_a_body() {
        let fixture = fixture_root();
        let header = b"vaelcrypt:\x01\x00\x21\x01\0\0\0\0\0\0\0\0\x0atext/plain";
        fs::write(fixture.path().join("renamed"), header).unwrap();
        let mut unsupported = *header;
        unsupported[10] = 2;
        fs::write(fixture.path().join("future.age"), unsupported).unwrap();
        fs::write(fixture.path().join("not-a-wrapper.vcrypt"), b"ordinary").unwrap();
        let inventory = inventory(fixture.path()).unwrap();
        assert_eq!(inventory.rows.len(), 1);
        assert_eq!(inventory.rows[0].name, "renamed");
        assert!(inventory.rows[0].kind == Kind::Bound);
        assert_eq!(inventory.skipped, 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_export_source_refuses_a_replacement_at_the_same_path() {
        let fixture = fixture_root();
        let path = fixture.path().join("queued");
        fs::write(&path, b"reviewed").unwrap();
        let source = DocumentSource::pin(&path)
            .unwrap()
            .retain_for_export()
            .unwrap();
        assert!(source.open().is_ok());
        fs::rename(&path, fixture.path().join("old")).unwrap();
        fs::write(&path, b"replaced").unwrap();
        assert!(source.open().is_err());
    }

    #[test]
    fn inventory_checks_markers_and_only_the_two_expected_package_members() {
        let temp = fixture_root();
        let path = temp.path().join("docs");
        assert_eq!(
            inventory(&path).err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!path.exists(), "refresh must not create directories");
        fs::create_dir(&path).unwrap();
        assert!(inventory(&path).unwrap().rows.is_empty());
        for name in ["bundle", "incomplete", "unrelated", ".vaelcrypt-stage-test"] {
            fs::create_dir(path.join(name)).unwrap();
        }
        for (file, contents) in [
            ("Report.age", AGE),
            ("native.tar.zst.age", AGE),
            ("native.tgz", AGE),
            ("sealed.zip", ZIP),
            ("bundle/archive.zip", ZIP),
            ("bundle/password.age", AGE),
            ("incomplete/archive.zip", ZIP),
            (".vaelcrypt-stage-test/archive.zip", ZIP),
            (".vaelcrypt-stage-test/password.age", AGE),
            ("unrelated/not-visible.age", AGE),
            ("plain.tar", &b"not encrypted"[..]),
            ("lookalike.age", &b"not encrypted"[..]),
            ("not-supported.7z", &b"7z\xbc\xaf\x27\x1c"[..]),
        ] {
            fs::write(path.join(file), contents).unwrap();
        }
        let found = inventory(&path).unwrap();
        let files: Vec<_> = found
            .rows
            .iter()
            .map(|row| (row.label.as_str(), row.kind.label()))
            .collect();
        assert_eq!(
            files,
            [
                ("Report.age", Kind::Age.label()),
                ("bundle", Kind::Delivery.label()),
                ("native.tar.zst.age", Kind::ArchiveHint.label()),
                ("native.tgz", Kind::ArchiveHint.label()),
                ("sealed.zip", Kind::Zip.label()),
            ]
        );
        assert_eq!(
            (
                found.incomplete,
                found.skipped,
                found.unreadable,
                found.unverified_stages
            ),
            (1, 4, 0, 1)
        );
        fs::write(path.join("Archive.ZIP"), ZIP).unwrap();
        fs::write(path.join("Password.AGE"), AGE).unwrap();
        fs::write(path.join("Mixed-case.AGE"), AGE).unwrap();
        let found = inventory(&path).unwrap();
        assert_eq!(found.rows.len(), 8);
        assert!(
            found
                .rows
                .iter()
                .any(|row| row.name == "Password.AGE" && row.kind.is_age())
        );
        assert!(
            found
                .rows
                .iter()
                .any(|row| row.name == "Archive.ZIP" && row.kind == Kind::Zip)
        );
        assert!(
            found
                .rows
                .iter()
                .any(|row| row.name == "Mixed-case.AGE" && row.kind.is_age())
        );
    }

    #[test]
    fn large_scans_report_partial_results_and_cancel_before_opening() {
        let temp = fixture_root();
        for n in 0..5 {
            fs::write(temp.path().join(format!("{n}.age")), AGE).unwrap();
        }
        let stop = AtomicBool::new(false);
        let result = scan_inventory(temp.path(), &stop, 4).unwrap();
        assert!(result.limited);
        assert_eq!(result.rows.len(), 4);
        assert!(!scan_inventory(temp.path(), &stop, 5).unwrap().limited);
        stop.store(true, Ordering::Relaxed);
        let path = temp.path().join("not-created");
        assert_eq!(
            scan_inventory(&path, &stop, SCAN_LIMIT)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!path.exists());
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 5);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn opened_plaintext_ancestry_blocks_parent_components_and_changed_libraries() {
        let home = directories::BaseDirs::new().unwrap();
        let temp = tempfile::tempdir_in(home.home_dir()).unwrap();
        let docs = temp.path().join("library");
        let peer = temp.path().join("peer");
        fs::create_dir(&docs).unwrap();
        fs::create_dir(&peer).unwrap();
        let fence = LibraryReview::for_documents(&Documents {
            native_root: Some(docs.clone()),
            root: Some(docs.clone()),
            ..Documents::default()
        })
        .inspect()
        .unwrap();
        let output = peer.join("../library/plain");
        assert!(matches!(
            vaelcrypt_core::write_checked_private_file(
                &output,
                &|chain| fence.check(chain, None, &output, false),
                |_| panic!("must not stage plaintext")
            ),
            Err(vaelcrypt_core::Error::LibraryOutputBoundary)
        ));
        assert!(!docs.join("plain").exists());
        fs::rename(&docs, temp.path().join("old-library")).unwrap();
        fs::create_dir(&docs).unwrap();
        let output = peer.join("plain");
        assert!(matches!(
            vaelcrypt_core::write_checked_private_file(
                &output,
                &|chain| fence.check(chain, None, &output, false),
                |_| panic!("must not stage plaintext")
            ),
            Err(vaelcrypt_core::Error::LibraryOutputBoundary)
        ));
        assert_eq!(peer.read_dir().unwrap().count(), 0);
    }

    #[cfg(windows)]
    fn assert_live_pin_blocks_rename(original: &Path, destination: &Path) {
        const ERROR_SHARING_VIOLATION: i32 = 32;
        let error = fs::rename(original, destination).expect_err("the live pin must deny rename");
        assert_eq!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION));
        assert!(original.is_dir());
        assert!(!destination.exists());
    }

    fn assert_library_review_changed(review: LibraryReview) {
        let error = review.inspect().err().expect("must reject stale identity");
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(error.to_string(), "the reviewed library changed");
    }

    #[test]
    fn reviewed_library_handle_guards_worker_acquisition() {
        let temp = fixture_root();
        let library = temp.path().join("library");
        fs::create_dir(&library).unwrap();
        let docs = Documents {
            native_root: Some(library.clone()),
            root: Some(library.clone()),
            inventory: Some(inventory(&library).unwrap()),
            ..Documents::default()
        };
        let review = LibraryReview::for_documents(&docs);
        let prior = temp.path().join("prior");
        // The worker's review must retain the pin independently of Documents.
        drop(docs);
        #[cfg(windows)]
        {
            assert_live_pin_blocks_rename(&library, &prior);
            drop(review.inspect().unwrap());
            fs::rename(&library, &prior).unwrap();
        }
        #[cfg(not(windows))]
        {
            fs::rename(&library, &prior).unwrap();
            fs::create_dir(&library).unwrap();
            assert_library_review_changed(review);
            assert_eq!(library.read_dir().unwrap().count(), 0);
        }
    }

    #[test]
    fn location_chooser_pins_before_the_first_scan() {
        use rune::{Env, Runtime};
        let temp = fixture_root();
        let choice = temp.path().join("chosen");
        fs::create_dir(&choice).unwrap();
        let native = temp.path().join("native");
        let state = State {
            page: Page::Documents,
            documents: Documents {
                root: Some(native.clone()),
                native_root: Some(native),
                ..Documents::default()
            },
            ..State::default()
        };
        let mut rt = Runtime::new(
            state,
            crate::view::render,
            (700.0, 1000.0),
            Env::new(true, 1.0),
        );
        rt.frame(0.0);
        rt.update(|state, tx| state.choose_documents(tx));
        rt.resolve_file_dialog(Some(choice.clone())).unwrap();
        rt.frame(0.02);
        let docs = &rt.state.documents;
        assert_eq!(docs.root.as_ref(), Some(&choice));
        assert!(docs.inventory.is_none(), "test runtime has no scan worker");
        let reviewed = docs.reviewed_root().expect("chooser pinned the folder");
        let original = temp.path().join("original");
        let scan = || {
            scan_reviewed_inventory(&choice, Some(reviewed.clone()), &AtomicBool::new(false), 10)
        };
        #[cfg(windows)]
        {
            assert_live_pin_blocks_rename(&choice, &original);
            assert!(scan().is_ok());
            drop(LibraryReview::for_documents(docs).inspect().unwrap());
            drop(rt);
            fs::rename(&choice, &original).unwrap();
        }
        #[cfg(not(windows))]
        {
            fs::rename(&choice, &original).unwrap();
            fs::create_dir(&choice).unwrap();
            assert!(matches!(scan(), Err(Problem::Changed)));
            assert_library_review_changed(LibraryReview::for_documents(docs));
        }
    }

    #[test]
    fn a_live_sibling_pin_is_rejected_by_scan_and_worker_review() {
        // Exercise the private identity checks without renaming a pinned
        // directory (which Windows intentionally prevents).
        let temp = fixture_root();
        let requested = temp.path().join("requested");
        let sibling = temp.path().join("sibling");
        fs::create_dir(&requested).unwrap();
        fs::create_dir(&sibling).unwrap();
        let mut docs = Documents {
            native_root: Some(requested.clone()),
            root: Some(requested.clone()),
            inventory: Some(inventory(&requested).unwrap()),
            ..Documents::default()
        };
        assert!(LibraryReview::for_documents(&docs).inspect().is_ok());
        docs.chooser_pin = Some(Arc::new(open_inventory_root(&sibling).unwrap()));
        assert!(matches!(
            scan_reviewed_inventory(
                &requested,
                docs.reviewed_root().cloned(),
                &AtomicBool::new(false),
                10,
            ),
            Err(Problem::Changed)
        ));
        assert_library_review_changed(LibraryReview::for_documents(&docs));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn refreshing_an_obstruction_allows_only_separate_ciphertext() {
        use crate::adapter::{self, Completion, Job, Operation, OutputPolicy};
        use std::os::unix::fs::DirBuilderExt;
        let home = directories::BaseDirs::new().unwrap();
        let fixture = tempfile::tempdir_in(home.home_dir()).unwrap();
        let library = fixture.path().join("library");
        let displaced = fixture.path().join("displaced");
        let outside = fixture.path().join("outside");
        for path in [&library, &outside] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        fs::write(library.join("previous.age"), AGE).unwrap();
        let mut docs = Documents {
            native_root: Some(library.clone()),
            root: Some(library.clone()),
            inventory: Some(inventory(&library).unwrap()),
            ..Documents::default()
        };
        fs::rename(&library, &displaced).unwrap();
        fs::write(&library, b"regular obstruction").unwrap();
        assert!(LibraryReview::for_documents(&docs).inspect().is_err());

        let scan = |docs: &Documents| {
            scan_reviewed_inventory(
                &library,
                docs.reviewed_root().cloned(),
                &AtomicBool::new(false),
                SCAN_LIMIT,
            )
        };
        docs.apply_scan(scan(&docs), false);
        assert!(matches!(docs.problem, Some(Problem::Changed)));
        assert!(LibraryReview::for_documents(&docs).inspect().is_err());
        docs.apply_scan(scan(&docs), true);
        assert!(matches!(docs.problem, Some(Problem::Obstructed(_))));
        assert_eq!(docs.inventory.as_ref().unwrap().rows.len(), 1);
        let fence = LibraryReview::for_documents(&docs).inspect().unwrap();
        assert!(fence.default_problem(&library).is_some());
        let input = fixture.path().join("input");
        fs::write(&input, b"new file").unwrap();
        let recipient = age::x25519::Identity::generate()
            .to_public()
            .to_string()
            .parse()
            .unwrap();
        let selection = OutputSelection::pin(outside.clone(), true).unwrap();
        assert_eq!(
            adapter::run_checked(
                Job {
                    source: input,
                    destination: outside.join("file.age"),
                    operation: Operation::EncryptRecipients(vec![recipient]),
                },
                None,
                OutputPolicy {
                    fence: &fence,
                    selection: Some(&selection)
                },
                false,
                |_| {},
            ),
            Ok(Completion::Saved)
        );
        assert!(outside.join("file.age").is_file());
        assert!(matches!(
            vaelcrypt_core::VerifiedCiphertextTarget::acquire(
                &displaced.join("new.age"),
                |chain| { fence.check(chain, None, &displaced.join("new.age"), true) }
            ),
            Err(vaelcrypt_core::Error::LibraryOutputBoundary)
        ));
        assert!(matches!(
            vaelcrypt_core::write_checked_private_file(
                &outside.join("private"),
                &|chain| fence.check(chain, None, &outside.join("private"), false),
                |_| panic!("must not stage plaintext under an obstructed policy"),
            ),
            Err(vaelcrypt_core::Error::LibraryOutputBoundary)
        ));
        assert_eq!(fs::read(&library).unwrap(), b"regular obstruction");
        fs::rename(&library, fixture.path().join("prior-obstruction")).unwrap();
        fs::write(&library, b"new obstruction").unwrap();
        assert!(LibraryReview::for_documents(&docs).inspect().is_err());
        let second = outside.join("second.age");
        assert!(matches!(
            vaelcrypt_core::VerifiedCiphertextTarget::acquire(&second, |chain| {
                fence.check(chain, None, &second, true)
            }),
            Err(vaelcrypt_core::Error::LibraryOutputBoundary)
        ));
        fs::remove_file(&library).unwrap();
        std::os::unix::fs::symlink(&displaced, &library).unwrap();
        assert!(LibraryReview::for_documents(&docs).inspect().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn chosen_nested_and_separate_roots_only_allow_direct_ciphertext() {
        use std::os::unix::fs::DirBuilderExt;
        let home = directories::BaseDirs::new().unwrap();
        let fixture = tempfile::tempdir_in(home.home_dir()).unwrap();
        let native = fixture.path().join("native");
        let nested = native.join("chosen");
        let unrelated = native.join("not-a-library");
        let outside = fixture.path().join("outside");
        let descendant = nested.join("child");
        for path in [&native, &nested, &unrelated, &outside, &descendant] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        for active in [&nested, &outside] {
            let docs = Documents {
                native_root: Some(native.clone()),
                root: Some(active.clone()),
                chooser_pin: Some(Arc::new(open_root(active).unwrap())),
                ..Documents::default()
            };
            let fence = LibraryReview::for_documents(&docs).inspect().unwrap();
            for (parent, allowed) in [
                (active, true),
                (&native, true),
                (&unrelated, false),
                (&descendant, false),
            ] {
                let path = parent.join("output.age");
                let acquired = vaelcrypt_core::VerifiedCiphertextTarget::acquire(&path, |chain| {
                    fence.check(chain, None, &path, true)
                });
                if allowed {
                    assert!(acquired.is_ok());
                } else {
                    assert!(matches!(
                        acquired,
                        Err(vaelcrypt_core::Error::LibraryOutputBoundary)
                    ));
                }
                let plain = parent.join("plaintext");
                assert!(matches!(
                    vaelcrypt_core::write_checked_private_file(
                        &plain,
                        &|chain| fence.check(chain, None, &plain, false),
                        |_| panic!("must not stage plaintext in either library"),
                    ),
                    Err(vaelcrypt_core::Error::LibraryOutputBoundary)
                ));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn absent_library_reserves_the_missing_edge_under_its_held_parent() {
        let home = directories::BaseDirs::new().unwrap();
        let temp = tempfile::tempdir_in(home.home_dir()).unwrap();
        let app = temp.path().join("vaelcrypt");
        let docs = app.join("docs");
        let peer = temp.path().join("peer");
        fs::create_dir(&peer).unwrap();
        let fence = LibraryReview::for_documents(&Documents {
            native_root: Some(docs.clone()),
            root: Some(docs),
            ..Documents::default()
        })
        .inspect()
        .unwrap();
        let output = peer.join("../vaelcrypt");
        assert!(matches!(
            vaelcrypt_core::write_checked_private_file(
                &output,
                &|chain| fence.check(chain, None, &output, false),
                |_| panic!("secret output would claim the missing app directory"),
            ),
            Err(vaelcrypt_core::Error::LibraryOutputBoundary)
        ));
        assert!(!app.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn selected_output_parent_replacement_is_refused_for_file_zip_and_plaintext() {
        use crate::adapter::{self, Failure, Job, Operation, OutputPolicy};
        use std::os::unix::fs::DirBuilderExt;
        let home = directories::BaseDirs::new().unwrap();
        let fixture = tempfile::tempdir_in(home.home_dir()).unwrap();
        let parent = fixture.path().join("selected");
        let original = fixture.path().join("original");
        let mkdir = || fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
        mkdir();
        let cipher = parent.join("out.age");
        let folder = OutputSelection::pin(parent.clone(), true).unwrap();
        let exact = OutputSelection::pin(parent.join("bundle"), false).unwrap();
        let library = fixture.path().join("library");
        fs::create_dir(&library).unwrap();
        let documents = Documents {
            native_root: Some(library.clone()),
            root: Some(library),
            ..Documents::default()
        };
        let fence = LibraryReview::for_documents(&documents).inspect().unwrap();
        let policy = |selection| OutputPolicy {
            fence: &fence,
            selection: Some(selection),
        };
        let input = fixture.path().join("in");
        fs::write(&input, b"fixture").unwrap();
        let identity = fixture.path().join("identity");
        let recipient =
            vaelcrypt_core::generate_identity(&identity, vaelcrypt_core::KeyKind::Age).unwrap();
        let operation = || Operation::EncryptRecipients(vec![recipient.clone()]);
        fs::rename(&parent, &original).unwrap();
        mkdir();
        assert_eq!(
            adapter::run_checked(
                Job {
                    source: input.clone(),
                    destination: cipher,
                    operation: operation(),
                },
                None,
                policy(&folder),
                false,
                |_| {}
            ),
            Err(Failure::ReviewedOutputChanged)
        );
        for zip in [false, true] {
            assert_eq!(
                adapter::pack_checked(
                    std::slice::from_ref(&input),
                    &exact.path,
                    operation(),
                    policy(&exact),
                    zip,
                    |_| {}
                ),
                Err(Failure::ReviewedOutputChanged)
            );
        }
        let age = fixture.path().join("input.age");
        vaelcrypt_core::write_new_ciphertext_file(&age, |output| {
            vaelcrypt_core::encrypt(
                fs::File::open(&input)?,
                output,
                vaelcrypt_core::Encryption::Recipients(std::slice::from_ref(&recipient)),
                false,
            )
        })
        .unwrap();
        let tar = fixture.path().join("input.tar.zst.age");
        vaelcrypt_core::create_archive(
            std::slice::from_ref(&input),
            &tar,
            vaelcrypt_core::Encryption::Recipients(&[recipient]),
        )
        .unwrap();
        for (archive, source) in [(false, age), (true, tar)] {
            assert_eq!(
                adapter::run_checked(
                    Job {
                        source,
                        destination: parent.join("plaintext"),
                        operation: Operation::DecryptIdentity {
                            path: identity.clone(),
                            ssh_passphrase: None
                        },
                    },
                    None,
                    policy(&folder),
                    archive,
                    |_| {}
                ),
                Err(Failure::ReviewedOutputChanged)
            );
        }
        assert_eq!(parent.read_dir().unwrap().count(), 0);
        assert_eq!(original.read_dir().unwrap().count(), 0);
    }

    #[cfg(all(
        feature = "experimental-library-output",
        feature = "experimental-private-output",
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    ))]
    #[test]
    fn portable_documents_checked_worker_uses_default_and_explicit_parents_and_fences_plaintext() {
        use adapter::{Completion, Failure, Job, Operation, OutputPolicy};
        use vaelcrypt_core::{KeyKind, VerifiedCiphertextTarget};

        let base = std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT")
            .expect("set VAELCRYPT_TEST_PRIVATE_ROOT to a disposable private native fixture");
        let mut builder = tempfile::Builder::new();
        builder.prefix("portable-documents-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let fixture = builder.tempdir_in(base).unwrap();
        let library = fixture.path().join(if cfg!(windows) {
            "vaelcrypt/data/docs"
        } else {
            "vaelcrypt/docs"
        });
        let docs = Documents {
            native_root: Some(library.clone()),
            root: Some(library.clone()),
            ..Documents::default()
        };
        assert!(
            LibraryReview::for_documents(&docs)
                .inspect()
                .unwrap()
                .default_problem(&library)
                .is_some()
        );
        assert!(!library.exists());
        drop(VerifiedCiphertextTarget::create_library(&library).unwrap());
        let fence = LibraryReview::for_documents(&docs).inspect().unwrap();
        assert!(fence.default_problem(&library).is_none());
        let default = OutputPolicy {
            fence: &fence,
            selection: None,
        };
        let selection = OutputSelection::pin(fixture.path().to_path_buf(), true).unwrap();
        let explicit = OutputPolicy {
            fence: &fence,
            selection: Some(&selection),
        };

        let identity = fixture.path().join("identity");
        let recipient = vaelcrypt_core::generate_identity(&identity, KeyKind::Age).unwrap();
        let input = fixture.path().join("source.txt");
        fs::write(&input, b"synthetic Rune publication").unwrap();
        let seal = || Operation::EncryptRecipients(vec![recipient.clone()]);
        let unseal = || Operation::DecryptIdentity {
            path: identity.clone(),
            ssh_passphrase: None,
        };
        let published = if cfg!(windows) {
            Completion::DurabilityUnconfirmed
        } else {
            Completion::Saved
        };
        let age = library.join("source.txt.age");
        assert_eq!(
            adapter::run_checked(
                Job {
                    source: input.clone(),
                    destination: age.clone(),
                    operation: seal()
                },
                None,
                default,
                false,
                |_| {}
            ),
            Ok(published),
        );
        let tar = library.join("archive.tar.zst.age");
        assert_eq!(
            adapter::pack_checked(
                std::slice::from_ref(&input),
                &tar,
                seal(),
                default,
                false,
                |_| {}
            ),
            Ok(published),
        );
        let zip = library.join("zip-delivery");
        assert_eq!(
            adapter::pack_checked(
                std::slice::from_ref(&input),
                &zip,
                seal(),
                default,
                true,
                |_| {}
            ),
            Ok(published),
        );
        assert_eq!(inventory(&library).unwrap().rows.len(), 3);
        assert!(!fixture.path().join("source.txt.age").exists());
        let explicit_age = fixture.path().join("explicit.age");
        assert_eq!(
            adapter::run_checked(
                Job {
                    source: input.clone(),
                    destination: explicit_age.clone(),
                    operation: seal()
                },
                None,
                explicit,
                false,
                |_| {}
            ),
            Ok(published),
        );
        for (archive, source) in [(false, age), (true, tar)] {
            assert_eq!(
                adapter::run_checked(
                    Job {
                        source: source.clone(),
                        destination: library.join("blocked"),
                        operation: unseal()
                    },
                    None,
                    default,
                    archive,
                    |_| {}
                ),
                Err(Failure::DocumentsDestination),
            );
            let restored = fixture
                .path()
                .join(if archive { "extracted" } else { "restored.txt" });
            let result = adapter::run_checked(
                Job {
                    source,
                    destination: restored.clone(),
                    operation: unseal(),
                },
                None,
                explicit,
                archive,
                |_| {},
            );
            assert_eq!(
                result,
                Ok(if archive {
                    published
                } else {
                    Completion::Saved
                })
            );
            let restored = if archive {
                restored.join("source.txt")
            } else {
                restored
            };
            assert_eq!(fs::read(restored).unwrap(), b"synthetic Rune publication");
        }
        let secret = library.join("blocked-key");
        let key_selection = OutputSelection::pin(secret.clone(), false).unwrap();
        assert_eq!(
            adapter::generate_checked_identity(
                &secret,
                KeyKind::SshEd25519,
                LibraryReview::for_documents(&docs),
                &key_selection
            ),
            Err(Failure::DocumentsDestination),
        );
        assert_eq!(library.read_dir().unwrap().count(), 3);
        assert!(explicit_age.is_file());
    }

    #[cfg(all(
        windows,
        feature = "experimental-library-output",
        feature = "experimental-private-output"
    ))]
    #[test]
    #[ignore = "requires both a trusted NTFS fixture and a fixed local non-NTFS fixture"]
    fn portable_windows_distinct_volume_allows_explicit_ciphertext_only() {
        use adapter::{Completion, Job, Operation, OutputPolicy};

        let ntfs =
            std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT").expect("configure the NTFS fixture");
        let other = std::env::var_os("VAELCRYPT_TEST_OTHER_VOLUME_ROOT")
            .expect("configure a fixed local FAT, exFAT, or ReFS fixture");
        let output = tempfile::tempdir_in(ntfs).unwrap();
        let library = tempfile::tempdir_in(other).unwrap();
        fs::write(library.path().join("candidate.age"), AGE).unwrap();
        let inventory = inventory(library.path()).unwrap();
        assert_eq!(inventory.rows[0].label, "candidate.age");
        let docs = Documents {
            native_root: Some(library.path().to_owned()),
            root: Some(library.path().to_owned()),
            inventory: Some(inventory),
            ..Documents::default()
        };
        let fence = LibraryReview::for_documents(&docs).inspect().unwrap();
        assert!(fence.default_problem(library.path()).is_some());
        let selection = OutputSelection::pin(output.path().to_owned(), true).unwrap();
        let policy = OutputPolicy {
            fence: &fence,
            selection: Some(&selection),
        };
        let source = output.path().join("fixture.txt");
        let destination = output.path().join("fixture.age");
        fs::write(&source, b"synthetic").unwrap();
        let key = age::x25519::Identity::generate();
        let operation =
            Operation::EncryptRecipients(vec![key.to_public().to_string().parse().unwrap()]);
        assert_eq!(
            adapter::run_checked(
                Job {
                    source,
                    destination: destination.clone(),
                    operation
                },
                None,
                policy,
                false,
                |_| {}
            ),
            Ok(Completion::DurabilityUnconfirmed)
        );
        assert!(
            fs::read(&destination)
                .unwrap()
                .starts_with(b"age-encryption.org/v1\n")
        );
        let plain = output.path().join("private");
        let checked = vaelcrypt_core::write_checked_private_file(
            &plain,
            &|chain| fence.check(chain, None, &plain, false),
            |_| panic!("an unqualified Documents volume must not permit plaintext staging"),
        );
        assert!(matches!(
            checked,
            Err(vaelcrypt_core::Error::LibraryOutputBoundary)
        ));
        assert!(!plain.exists());
    }

    #[cfg(all(windows, feature = "experimental-library-output"))]
    fn reviewed_windows_obstruction(fixture: &tempfile::TempDir) -> Documents {
        let obstruction = fixture.path().join("obstruction");
        fs::write(&obstruction, b"ordinary file").unwrap();
        let blocked_library = obstruction.join("docs");
        let mut reviewed = Documents {
            native_root: Some(blocked_library.clone()),
            root: Some(blocked_library.clone()),
            ..Documents::default()
        };
        let result =
            scan_reviewed_inventory(&blocked_library, None, &AtomicBool::new(false), SCAN_LIMIT);
        assert!(matches!(result, Err(Problem::Obstructed(_))));
        reviewed.apply_scan(result, false);
        reviewed
    }

    #[cfg(all(windows, feature = "experimental-library-output"))]
    #[test]
    #[ignore = "requires a distinct fixed local non-NTFS fixture that returns FileIdInfo for the file and parent"]
    fn portable_windows_obstruction_with_full_ids_allows_explicit_ciphertext() {
        use adapter::{Completion, Job, Operation, OutputPolicy};

        let ntfs =
            std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT").expect("configure the NTFS fixture");
        let other = std::env::var_os("VAELCRYPT_TEST_OTHER_VOLUME_WITH_FILE_IDS_ROOT")
            .expect("configure a distinct fixed local non-NTFS fixture with working FileIdInfo");
        let output = tempfile::tempdir_in(ntfs).unwrap();
        let library = tempfile::tempdir_in(other).unwrap();
        let mut reviewed = reviewed_windows_obstruction(&library);
        let blocked_library = reviewed.root.as_ref().unwrap();
        let Some(Problem::Obstructed(obstruction)) = &reviewed.problem else {
            panic!("expected a browsed obstruction");
        };
        let proof = vaelcrypt_core::review_windows_library_volume(blocked_library)
            .expect("fixture must support volume confinement");
        assert!(
            proof
                .matches_obstruction(
                    &obstruction.ancestor.try_clone().unwrap().into_std_file(),
                    &obstruction.next,
                    &obstruction.file.try_clone().unwrap().into_std(),
                )
                .expect(
                    "fixture must return FileIdInfo for both the held and re-opened file and parent"
                ),
            "fixture must report consistent full IDs"
        );
        let fence = LibraryReview::for_documents(&reviewed).inspect().unwrap();
        assert!(fence.default_problem(blocked_library).is_some());
        let selection = OutputSelection::pin(output.path().to_owned(), true).unwrap();
        let source = output.path().join("fixture.txt");
        fs::write(&source, b"synthetic").unwrap();
        let destination = output.path().join("after-review.age");
        let key = age::x25519::Identity::generate();
        assert_eq!(
            adapter::run_checked(
                Job {
                    source,
                    destination: destination.clone(),
                    operation: Operation::EncryptRecipients(vec![
                        key.to_public().to_string().parse().unwrap()
                    ]),
                },
                None,
                OutputPolicy {
                    fence: &fence,
                    selection: Some(&selection)
                },
                false,
                |_| {},
            ),
            Ok(Completion::DurabilityUnconfirmed)
        );
        assert!(destination.is_file());
        assert_eq!(
            fs::read(library.path().join("obstruction")).unwrap(),
            b"ordinary file"
        );

        // Deterministically present a stale held file under the same reviewed
        // parent/name. No race or rename-sharing behavior is needed.
        fs::write(library.path().join("different"), b"another file").unwrap();
        let stale = Obstruction {
            ancestor: obstruction.ancestor.try_clone().unwrap(),
            next: obstruction.next.clone(),
            file: regular(&obstruction.ancestor, OsStr::new("different")).unwrap(),
        };
        assert_ne!(
            held_file_identity(&stale.file).unwrap(),
            held_file_identity(&obstruction.file).unwrap()
        );
        reviewed.problem = Some(Problem::Obstructed(Arc::new(stale)));
        assert!(LibraryReview::for_documents(&reviewed).inspect().is_err());
        assert_eq!(output.path().read_dir().unwrap().count(), 2);
    }

    #[cfg(all(windows, feature = "experimental-library-output"))]
    #[test]
    #[ignore = "requires a distinct fixed local non-NTFS fixture without FileIdInfo for the file or parent"]
    fn portable_windows_obstruction_without_full_ids_refuses_publication() {
        let ntfs =
            std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT").expect("configure the NTFS fixture");
        let other = std::env::var_os("VAELCRYPT_TEST_OTHER_VOLUME_WITHOUT_FILE_IDS_ROOT")
            .expect("configure a distinct fixed local non-NTFS fixture without FileIdInfo");
        let output = tempfile::tempdir_in(ntfs).unwrap();
        let library = tempfile::tempdir_in(other).unwrap();
        let reviewed = reviewed_windows_obstruction(&library);
        let Some(Problem::Obstructed(obstruction)) = &reviewed.problem else {
            panic!("expected a browsed obstruction");
        };
        let proof = vaelcrypt_core::review_windows_library_volume(reviewed.root.as_ref().unwrap())
            .expect("fixture must support volume confinement independently of file identity");
        let selection = OutputSelection::pin(output.path().to_owned(), true).unwrap();
        let parent = selection
            .parent
            .as_ref()
            .unwrap()
            .try_clone()
            .unwrap()
            .into_std_file();
        assert!(
            !proof.contains(&parent).unwrap(),
            "fixture must be on a different volume"
        );
        let held_parent = obstruction.ancestor.try_clone().unwrap().into_std_file();
        let held_file = obstruction.file.try_clone().unwrap().into_std();
        assert!(proof.contains(&held_parent).unwrap() && proof.contains(&held_file).unwrap());
        assert!(
            proof
                .matches_obstruction(&held_parent, &obstruction.next, &held_file)
                .is_err(),
            "wrong fixture: expected unavailable FileIdInfo, not a successful lookup or an identity mismatch"
        );

        let error = LibraryReview::for_documents(&reviewed)
            .inspect()
            .err()
            .expect("the Queue preflight must refuse the unverifiable obstruction");
        assert_eq!(
            error.to_string(),
            "repair the separate library's obstruction before publishing"
        );
        assert_eq!(output.path().read_dir().unwrap().count(), 0);
        assert_eq!(
            fs::read(library.path().join("obstruction")).unwrap(),
            b"ordinary file"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_extraction_parent_reports_unix_guidance_without_staging() {
        use adapter::{Failure, Job, Operation, OutputPolicy};

        let home = directories::BaseDirs::new().unwrap();
        let fixture = tempfile::tempdir_in(home.home_dir()).unwrap();
        let library = fixture.path().join("library");
        fs::create_dir(&library).unwrap();
        let docs = Documents {
            native_root: Some(library.clone()),
            root: Some(library),
            ..Documents::default()
        };
        let fence = LibraryReview::for_documents(&docs).inspect().unwrap();
        let source = fixture.path().join("test.age");
        fs::write(&source, AGE).unwrap();
        let parent = fixture.path().join("missing");
        let failure = adapter::run_checked(
            Job {
                source,
                destination: parent.join("extracted"),
                operation: Operation::DecryptPassphrase("unused fixture".into()),
            },
            None,
            OutputPolicy {
                fence: &fence,
                selection: None,
            },
            true,
            |_| {},
        )
        .unwrap_err();
        assert_eq!(
            failure,
            Failure::ArchiveDestinationIo(io::ErrorKind::NotFound)
        );
        assert!(
            failure
                .message()
                .contains("existing private parent (mode 0700)")
        );
        assert!(!parent.exists());
        assert_eq!(fixture.path().read_dir().unwrap().count(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_identity_output_cannot_use_either_documents_root() {
        use crate::adapter::{self, Failure};
        let home = directories::BaseDirs::new().unwrap();
        let fixture = tempfile::tempdir_in(home.home_dir()).unwrap();
        let native = fixture.path().join("native");
        let active = fixture.path().join("chosen");
        let below = active.join("nested");
        fs::create_dir(&native).unwrap();
        fs::create_dir_all(&below).unwrap();
        let documents = Documents {
            native_root: Some(native.clone()),
            root: Some(active),
            ..Documents::default()
        };
        for parent in [native, below] {
            let path = parent.join("secret-identity.txt");
            let selection = OutputSelection::pin(path.clone(), false).unwrap();
            for kind in [
                vaelcrypt_core::KeyKind::Age,
                vaelcrypt_core::KeyKind::SshEd25519,
            ] {
                assert_eq!(
                    adapter::generate_checked_identity(
                        &path,
                        kind,
                        LibraryReview::for_documents(&documents),
                        &selection
                    ),
                    Err(Failure::DocumentsDestination)
                );
            }
            assert_eq!(parent.read_dir().unwrap().count(), 0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn regular_file_blocking_default_does_not_block_separate_ciphertext_output() {
        use crate::adapter::{self, Completion, Failure, Job, Operation, OutputPolicy};
        use std::os::unix::fs::PermissionsExt;
        let home = directories::BaseDirs::new().unwrap();
        let fixture = tempfile::tempdir_in(home.home_dir()).unwrap();
        let blocker = fixture.path().join("blocked");
        fs::write(&blocker, b"leave this alone").unwrap();
        let library = blocker.join("docs");
        let documents = Documents {
            native_root: Some(library.clone()),
            root: Some(library.clone()),
            ..Documents::default()
        };
        let fence = LibraryReview::for_documents(&documents).inspect().unwrap();
        assert!(
            fence
                .default_problem(&library)
                .unwrap()
                .contains("regular file")
        );
        let source = fixture.path().join("input");
        fs::write(&source, b"fixture").unwrap();
        let parent = fixture.path().join("explicit");
        let recipient: vaelcrypt_core::Recipient = age::x25519::Identity::generate()
            .to_public()
            .to_string()
            .parse()
            .unwrap();
        let run = |parent: &Path, leaf: &str| {
            let selection = OutputSelection::pin(parent.to_owned(), true).unwrap();
            adapter::run_checked(
                Job {
                    source: source.clone(),
                    destination: parent.join(leaf),
                    operation: Operation::EncryptRecipients(vec![recipient.clone()]),
                },
                None,
                OutputPolicy {
                    fence: &fence,
                    selection: Some(&selection),
                },
                false,
                |_| {},
            )
        };
        fs::create_dir(&parent).unwrap();
        // Set the test mode after creation so the umask cannot hide group/other access.
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            run(&parent, "file.age"),
            Err(Failure::CiphertextDestination)
        );
        assert!(!parent.join("file.age").exists());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            run(&parent, "bad:name.age"),
            Err(Failure::CiphertextDestination)
        );
        assert_eq!(run(&parent, "ok.age"), Ok(Completion::Saved));
        assert!(parent.join("ok.age").is_file());
        assert_eq!(fs::read(blocker).unwrap(), b"leave this alone");
    }

    #[test]
    fn library_inventory_and_filter_reach_the_last_of_ten_thousand_documents() {
        use rune::{Env, Key, KeyEvent, Mods, Runtime, accesskit::Action};
        let temp = fixture_root();
        for n in 0..10_000 {
            fs::write(temp.path().join(format!("report-{n:04}.age")), AGE).unwrap();
        }
        let state = State {
            page: Page::Documents,
            documents: Documents {
                root: Some(temp.path().into()),
                inventory: Some(inventory(temp.path()).unwrap()),
                ..Documents::default()
            },
            ..State::default()
        };
        let mut rt = Runtime::new(state, crate::view::render, (700.0, 900.0), Env::default());
        rt.frame(0.0);
        assert!(rt.find("document-0").is_some());
        assert!(rt.find("document-9999").is_none());
        assert!(rt.accessibility_action("document-0", Action::Focus, None));
        rt.key(KeyEvent {
            key: Key::End,
            mods: Mods::default(),
        });
        for _ in 0..30 {
            rt.frame(0.02);
        }
        assert!(rt.find("document-9999").is_some());
        rt.key(KeyEvent {
            key: Key::Command('f'),
            mods: Mods {
                cmd: true,
                ..Mods::default()
            },
        });
        rt.paste("REPORT-999?.age");
        rt.frame(0.02);
        let tree = format!("{:?}", rt.accessibility_tree());
        assert!(tree.contains("10 of 10000"));
        assert!(rt.state.queue.is_empty());
    }

    #[test]
    fn queue_handoff_refuses_replacements_and_plaintext_below_the_root() {
        use rune::{Env, Runtime};
        let temp = fixture_root();
        let docs = temp.path().join("docs");
        let outside = temp.path().join("outside");
        fs::create_dir(&docs).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::create_dir(docs.join("sub")).unwrap();
        let filename = docs.join("one.age");
        fs::write(&filename, AGE).unwrap();
        let state = State {
            page: Page::Documents,
            documents: Documents {
                root: Some(docs.clone()),
                detail: Some(0),
                inventory: Some(inventory(&docs).unwrap()),
                ..Documents::default()
            },
            ..State::default()
        };
        let mut rt = Runtime::new(state, crate::view::render, (700.0, 900.0), Env::default());
        rt.update(|s, _| {
            s.set_mode(Mode::Decrypt);
            s.add_sources(std::slice::from_ref(&filename));
            assert!(s.queue[0].document_source.is_none());
        });
        rt.update(|s, tx| s.queue_document(false, tx));
        assert!(rt.state.page == Page::Queue);
        assert!(rt.state.mode == Mode::Decrypt && matches!(rt.state.phase, Phase::Idle));
        assert_eq!(rt.state.queue.len(), 1);
        let source = rt.state.queue[0].document_source.as_ref().unwrap();
        assert!(source.open().is_ok());
        assert!(source.lexically_contains(&docs.join("one")));
        assert!(source.lexically_contains(&docs.join("sub/one")));
        assert!(!source.lexically_contains(&outside.join("one")));
        fs::rename(&filename, docs.join("moved.age")).unwrap();
        fs::write(&filename, AGE).unwrap();
        assert!(source.open().is_err());
        assert_eq!(fs::read(&filename).unwrap(), AGE);
        rt.update(|s, tx| {
            s.start(tx);
            if adapter::PRIVATE_OUTPUT_AVAILABLE {
                assert!(matches!(s.phase, Phase::Error(message) if message.contains("outside Documents")));
            }
            s.page = Page::Documents;
            s.documents.inventory = Some(inventory(&docs).unwrap());
            s.documents.detail = Some(1); // moved.age sorts before one.age
            s.queue[0].saved_to = Some(outside.join("one"));
            s.queue[0].document_source = None;
            s.queue_document(false, tx);
            assert!(s.page == Page::Documents);
            assert!(s.documents.notice.unwrap().contains("already saved"));
            assert!(s.queue[0].document_source.is_none());
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bound_handoff_normalizes_export_review_and_retains_source_across_seal() {
        use crate::adapter::{Failure, FileFormat, Job, Operation, OutputPolicy};
        use rune::{Env, Runtime, TextEdit};

        let temp = fixture_root();
        let library = temp.path().join("docs");
        fs::create_dir(&library).unwrap();
        let actual = library.join("selected.vcrypt");
        let alias = temp.path().join("other-name.vcrypt");
        fs::write(
            &actual,
            b"vaelcrypt:\x01\x00\x21\x01\0\0\0\0\0\0\0\0\x0atext/plain",
        )
        .unwrap();
        fs::hard_link(&actual, &alias).unwrap();
        let mut rt = Runtime::new(
            State {
                page: Page::Documents,
                documents: Documents {
                    native_root: Some(library.clone()),
                    root: Some(library.clone()),
                    detail: Some(0),
                    inventory: Some(inventory(&library).unwrap()),
                    ..Documents::default()
                },
                ..State::default()
            },
            crate::view::render,
            (700.0, 1100.0),
            Env::default(),
        );
        let key = age::x25519::Identity::generate().to_public().to_string();
        rt.update(|s, tx| {
            s.set_mode(Mode::Decrypt);
            s.select_document_action(DocumentAction::ExportAge);
            s.add_sources(std::slice::from_ref(&alias));
            s.queue_bound_document(tx);
        });
        assert!(rt.state.page == Page::Queue);
        assert_eq!(rt.state.queue.len(), 1);
        fs::remove_file(&alias).unwrap();
        fs::write(&alias, b"unrelated synthetic replacement").unwrap();
        rt.update(|s, tx| {
            *s.edit_export_recipients() = TextEdit::new(&key);
            s.start(tx);
        });
        let review = rt.state.export_review.as_ref().unwrap();
        assert_eq!(review.path, actual);
        assert_eq!(review.destination, library.join("selected.vcrypt.age"));

        rt.update(|s, _| {
            s.set_mode(Mode::Encrypt);
            s.select_document_action(DocumentAction::Seal);
        });
        assert!(rt.state.export_review.is_none());
        let entry = &rt.state.queue[0];
        let subject = entry
            .document_source
            .as_ref()
            .expect("seal keeps the checked handoff");
        assert_eq!(entry.source, actual);
        assert!(subject.open().is_ok());
        fs::rename(&actual, library.join("prior")).unwrap();
        std::os::unix::fs::symlink(alias, &actual).unwrap();
        let fence = LibraryReview::for_documents(&rt.state.documents)
            .inspect()
            .unwrap();
        let destination = library.join("sealed.vcrypt");
        assert_eq!(
            adapter::run_checked_format(
                Job {
                    source: actual,
                    destination: destination.clone(),
                    operation: Operation::EncryptRecipients(vec![key.parse().unwrap()])
                },
                Some(subject),
                OutputPolicy {
                    fence: &fence,
                    selection: None
                },
                FileFormat::Seal("text/plain".into()),
                |_| {}
            ),
            Err(Failure::DocumentSource)
        );
        assert!(!destination.exists());
    }

    #[cfg(unix)]
    #[test]
    fn inventory_never_traverses_linked_roots_entries_or_package_children() {
        use std::os::unix::fs::symlink;
        let temp = fixture_root();
        let docs = temp.path().join("docs");
        let external = temp.path().join("external");
        fs::create_dir(&docs).unwrap();
        fs::create_dir(&external).unwrap();
        fs::create_dir(docs.join("pair")).unwrap();
        fs::write(external.join("one.age"), AGE).unwrap();
        fs::write(docs.join("pair/archive.zip"), ZIP).unwrap();
        symlink(&external, docs.join("junction")).unwrap();
        symlink(external.join("one.age"), docs.join("link.age")).unwrap();
        symlink(external.join("one.age"), docs.join("pair/password.age")).unwrap();
        assert!(inventory(&docs).unwrap().rows.is_empty());
        assert!(inventory(&docs.join("junction/new")).is_err());
        assert!(!external.join("new").exists());
    }
}
