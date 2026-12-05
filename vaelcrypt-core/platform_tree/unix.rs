use std::{
    fs::File,
    io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use rustix::{
    fs::{self, AtFlags, CWD, FileType, Mode, OFlags},
    io::Errno,
    process::geteuid,
};

use super::Kind;
use crate::{Error, Result};

#[cfg(target_os = "macos")]
#[path = "darwin.rs"]
mod darwin;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Id(u64, u64);

pub(super) struct Policy;

impl Policy {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self)
    }

    #[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
    pub(super) fn new_verified() -> io::Result<Self> {
        Self::new()
    }

    pub(super) fn parents(&self, path: &Path, output: bool) -> Result<Vec<File>> {
        let absolute = if path.is_absolute() {
            PathBuf::from(path)
        } else {
            std::env::current_dir()
                .map_err(Error::ArchiveDestinationIo)?
                .join(path)
        };
        let namespace_error = |err| {
            if matches!(err, Errno::LOOP | Errno::NOTDIR) {
                Error::ArchiveDestination("symlink or non-directory ancestor in destination path")
            } else {
                Error::ArchiveDestinationIo(err.into())
            }
        };
        let root = fs::openat(CWD, "/", DIR, Mode::empty())
            .map(File::from)
            .map_err(namespace_error)?;
        check_namespace(&root)?;
        let mut parents = vec![root];
        for component in absolute.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => {
                    let dir = fs::openat(parents.last().expect("root"), name, DIR, Mode::empty())
                        .map(File::from)
                        .map_err(namespace_error)?;
                    check_namespace(&dir)?;
                    parents.push(dir);
                }
                _ => return Err(Error::ArchiveDestination("parent contains `..`")),
            }
        }
        if output {
            let parent = parents.last().expect("root");
            let meta = parent.metadata().map_err(Error::ArchiveDestinationIo)?;
            if meta.uid() != geteuid().as_raw() || meta.mode() & 0o077 != 0 {
                return Err(Error::ArchiveDestination(
                    "destination parent must be private and owned by the effective user",
                ));
            }
            #[cfg(target_os = "macos")]
            darwin::acl(parent, true).map_err(Error::ArchiveDestinationIo)?;
        }
        Ok(parents)
    }

    pub(super) fn create(&self, parent: &File, name: &str, kind: Kind) -> Result<File> {
        match kind {
            Kind::Directory => {
                fs::mkdirat(parent, name, Mode::RWXU).map_err(creation_error)?;
                // The namespace is already trusted and mkdirat was exclusive.
                // Only this known-empty new directory is removed if no fd can
                // be opened (e.g., a restrictive process umask).
                match open_dir(parent, name) {
                    Ok(dir) => Ok(dir),
                    Err(error) => {
                        let primary = if error.kind() == io::ErrorKind::PermissionDenied {
                            Error::ArchiveDirectoryPermissions
                        } else {
                            Error::ArchiveDestinationIo(error)
                        };
                        Err(super::cleanup_error(
                            primary,
                            fs::unlinkat(parent, name, AtFlags::REMOVEDIR).map_err(Into::into),
                        ))
                    }
                }
            }
            Kind::File => fs::openat(
                parent,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map(File::from)
            .map_err(creation_error),
        }
    }

    pub(super) fn private(&self, file: &File, kind: Kind) -> Result<()> {
        let meta = file.metadata().map_err(Error::ArchiveDestinationIo)?;
        let directory = kind == Kind::Directory;
        if meta.uid() != geteuid().as_raw()
            || meta.mode() & 0o077 != 0
            || (directory && (!meta.is_dir() || meta.mode() & 0o700 != 0o700))
            || (!directory && (!meta.is_file() || meta.nlink() != 1))
        {
            return Err(Error::ArchiveDirectoryPermissions);
        }
        #[cfg(target_os = "macos")]
        darwin::acl(file, true).map_err(Error::ArchiveDestinationIo)?;
        // Also discard inherited setgid and ensure even a restrictive file
        // umask cannot make successfully published files unusable. Don't
        // change metadata when rechecking an already synced private stage.
        let wanted = if directory { 0o700 } else { 0o600 };
        if meta.mode() & 0o7777 == wanted {
            return Ok(());
        }
        fs::fchmod(
            file,
            if directory {
                Mode::RWXU
            } else {
                Mode::RUSR | Mode::WUSR
            },
        )
        .map_err(|err| Error::ArchiveDestinationIo(err.into()))
    }

    #[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
    pub(super) fn create_library_dir(&self, parent: &File, leaf: &str) -> Result<File> {
        self.create(parent, leaf, Kind::Directory)
    }

    #[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
    pub(super) fn require_private_parent(&self, dir: &File) -> Result<()> {
        check_namespace(dir)?;
        let meta = dir.metadata()?;
        if meta.uid() != geteuid().as_raw() || meta.mode() & 0o777 != 0o700 {
            return Err(Error::ArchiveDirectoryPermissions);
        }
        #[cfg(target_os = "macos")]
        darwin::acl(dir, true).map_err(Error::ArchiveDestinationIo)?;
        Ok(())
    }
}

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn creation_error(err: Errno) -> Error {
    if err == Errno::EXIST {
        Error::OutputExists
    } else {
        Error::ArchiveDestinationIo(err.into())
    }
}

fn check_namespace(dir: &File) -> Result<()> {
    let meta = dir.metadata().map_err(Error::ArchiveDestinationIo)?;
    if (meta.uid() != 0 && meta.uid() != geteuid().as_raw()) || meta.mode() & 0o022 != 0 {
        return Err(Error::ArchiveDestination(
            "every ancestor must be root- or user-owned and not group/world-writable",
        ));
    }
    #[cfg(target_os = "linux")]
    if !matches!(
        fs::fstatfs(dir)
            .map_err(|err| Error::ArchiveDestinationIo(err.into()))?
            .f_type as u32,
        0xEF53 | 0x5846_4653 | 0x9123_683E | 0x0102_1994 | 0x794C_7630
    ) {
        return Err(Error::ArchiveUnsupported(
            "unapproved local Linux filesystem",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        darwin::require_local_apfs(dir).map_err(Error::ArchiveDestinationIo)?;
        darwin::acl(dir, false).map_err(Error::ArchiveDestinationIo)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn require_library_filesystem(directory: &File) -> Result<()> {
    if fs::fstatfs(directory).map_err(io::Error::from)?.f_type as u32 != 0x9123_683E {
        return Err(Error::LibraryFilesystemUnsupported);
    }
    Ok(())
}

#[cfg(all(target_os = "macos", feature = "experimental-library-output"))]
pub(super) fn require_library_filesystem(directory: &File) -> Result<()> {
    darwin::require_local_apfs(directory).map_err(|error| match error.kind() {
        io::ErrorKind::Unsupported => Error::LibraryFilesystemUnsupported,
        _ => Error::ArchiveDestinationIo(error),
    })
}

pub(super) fn id(file: &File) -> io::Result<Id> {
    let meta = file.metadata()?;
    Ok(Id(meta.dev(), meta.ino()))
}

pub(super) fn same_volume(a: &File, b: &File) -> Result<bool> {
    Ok(a.metadata()?.dev() == b.metadata()?.dev())
}

pub(super) fn open_dir(parent: &File, leaf: &str) -> io::Result<File> {
    fs::openat(parent, leaf, DIR, Mode::empty())
        .map(File::from)
        .map_err(Into::into)
}

pub(super) fn exists(parent: &File, leaf: &str) -> io::Result<bool> {
    match fs::statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

#[cfg(all(target_os = "macos", feature = "experimental-archive-output"))]
pub(super) fn open_regular(parent: &File, leaf: &str) -> io::Result<File> {
    let expected = fs::statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(expected.st_mode) != FileType::RegularFile {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // All ancestors were checked for namespace stability. The trusted source
    // owner must not mutate the source. NONBLOCK also avoids a FIFO open stall
    // if that contract is broken; compare the descriptor before reading.
    let opened = fs::openat(
        parent,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)?;
    if id(&opened)? != Id(expected.st_dev as u64, expected.st_ino)
        || !opened.metadata()?.is_file()
        || opened.metadata()?.dev() != parent.metadata()?.dev()
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(opened)
}

#[cfg(target_os = "linux")]
pub(super) fn open_linux_input(path: &Path) -> io::Result<File> {
    // O_PATH inspects a non-device fd before opening it for read. Preserve
    // Linux ZIP's existing openat2 + procfs behavior even for /tmp sources.
    use std::os::fd::AsRawFd;
    let handle = File::from(fs::openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        fs::ResolveFlags::NO_SYMLINKS | fs::ResolveFlags::NO_MAGICLINKS,
    )?);
    if !handle.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let reader = File::open(format!("/proc/self/fd/{}", handle.as_raw_fd()))?;
    if id(&reader)? != id(&handle)? {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(reader)
}

pub(super) fn remove_child(parent: &File, leaf: &str, kind: Kind, expected: Id) -> io::Result<()> {
    let actual = fs::statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW)?;
    if Id(actual.st_dev as u64, actual.st_ino as u64) != expected
        || FileType::from_raw_mode(actual.st_mode)
            != match kind {
                Kind::Directory => FileType::Directory,
                Kind::File => FileType::RegularFile,
            }
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let flags = if kind == Kind::Directory {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    };
    fs::unlinkat(parent, leaf, flags).map_err(Into::into)
}

#[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
pub(super) fn remove_root(root: &File, parent: &File, leaf: &str) -> io::Result<()> {
    remove_child(parent, leaf, Kind::Directory, id(root)?)
}

#[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
pub(super) fn remove_file(file: &File, parent: &File, leaf: &str) -> io::Result<()> {
    remove_child(parent, leaf, Kind::File, id(file)?)
}

pub(super) fn publish(root: &File, parent: &File, source: &str, target: &str) -> io::Result<()> {
    let actual = fs::statat(parent, source, AtFlags::SYMLINK_NOFOLLOW)?;
    if Id(actual.st_dev as u64, actual.st_ino as u64) != id(root)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(target_os = "linux")]
    return fs::renameat_with(parent, source, parent, target, fs::RenameFlags::NOREPLACE).map_err(
        |error| match error {
            Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP => io::ErrorKind::Unsupported.into(),
            other => other.into(),
        },
    );
    #[cfg(target_os = "macos")]
    return darwin::publish(parent, source, target);
}

#[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
pub(super) fn sync_directory(directory: &File) -> io::Result<()> {
    directory.sync_all()
}

pub(super) fn sync_published_parent(parent: &File) -> io::Result<()> {
    parent.sync_all()
}
