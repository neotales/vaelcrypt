//! Inspect each destination component without following caller-supplied links.

use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::{fd::AsFd, unix::ffi::OsStrExt},
    path::{Component, Path, PathBuf},
};

use rustix::{
    fs::{AtFlags, Mode, OFlags, fstat, open, openat, statat},
    io::Errno,
    process::geteuid,
};

use crate::{Error, Result};

pub(crate) struct Destination<'a> {
    absolute_parent: PathBuf,
    directories: Vec<File>,
    name: &'a OsStr,
}

impl<'a> Destination<'a> {
    pub(crate) fn open(path: &'a Path) -> Result<Self> {
        // Path::file_name normalizes `new/` and `new/.` to `new`.
        let leaf = path
            .as_os_str()
            .as_bytes()
            .rsplit(|byte| *byte == b'/')
            .next();
        let (Some(parent), Some(name), Some(leaf)) = (path.parent(), path.file_name(), leaf) else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        };
        if matches!(leaf, b"" | b"." | b"..") || leaf.contains(&0) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let absolute_parent = std::path::absolute(parent)?;
        let directories = walk(&absolute_parent)?;
        let destination = Self {
            absolute_parent,
            directories,
            name,
        };
        match statat(destination.directory(), name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Err(Error::OutputExists),
            Err(Errno::NOENT) => Ok(destination),
            Err(error) => Err(io::Error::from(error).into()),
        }
    }

    pub(crate) fn directory(&self) -> &File {
        self.directories
            .last()
            .expect("the walk always includes root")
    }

    pub(crate) fn ancestry(&self) -> &[File] {
        &self.directories
    }

    pub(crate) fn name(&self) -> &OsStr {
        self.name
    }

    /// Refuse a changed or newly untrusted path before publication. This is
    /// not atomic with publication; the caller must still keep the path stable.
    pub(crate) fn recheck(&self) -> Result<()> {
        let current = walk(&self.absolute_parent).map_err(|error| match error {
            Error::PrivateOutputMacDestination => error,
            _ => Error::PrivateOutputUntrustedParent,
        })?;
        if current.len() != self.directories.len() {
            return Err(Error::PrivateOutputUntrustedParent);
        }
        for (current, pinned) in current.iter().zip(&self.directories) {
            let current = fstat(current).map_err(io::Error::from)?;
            let pinned = fstat(pinned).map_err(io::Error::from)?;
            if (current.st_dev, current.st_ino) != (pinned.st_dev, pinned.st_ino) {
                return Err(Error::PrivateOutputUntrustedParent);
            }
        }
        Ok(())
    }
}

fn open_flags() -> OFlags {
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(target_os = "macos")]
    let access = OFlags::RDONLY;
    access | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn trusted(directory: &File, leaf: bool) -> Result<()> {
    let info = fstat(directory).map_err(io::Error::from)?;
    let user = geteuid().as_raw();
    // A root-owned sticky ancestor such as /tmp cannot have a root- or
    // user-owned child edge renamed/unlinked by an unrelated user. Never
    // accept a shared sticky directory as the actual output parent.
    let sticky_root_ancestor = !leaf && info.st_uid == 0 && info.st_mode & 0o1000 != 0;
    if (info.st_uid != user && info.st_uid != 0)
        || (info.st_mode & 0o022 != 0 && !sticky_root_ancestor)
    {
        return Err(Error::PrivateOutputUntrustedParent);
    }
    #[cfg(target_os = "macos")]
    {
        crate::private_output_macos::require_local_apfs(directory)
            .map_err(|_| Error::PrivateOutputMacDestination)?;
        crate::private_output_macos::require_acl(directory, leaf)?;
    }
    Ok(())
}

fn open_component(parent: &impl AsFd, name: &OsStr) -> Result<File> {
    openat(parent, name, open_flags(), Mode::empty())
        .map(File::from)
        .map_err(|err| match err {
            Errno::LOOP | Errno::NOTDIR => Error::PrivateOutputUntrustedParent,
            other => io::Error::from(other).into(),
        })
}

fn walk(absolute: &Path) -> Result<Vec<File>> {
    let root = open("/", open_flags(), Mode::empty())
        .map(File::from)
        .map_err(io::Error::from)?;
    trusted(&root, false)?;
    let mut dirs = vec![root];
    for part in absolute.components() {
        match part {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if dirs.len() > 1 {
                    dirs.pop();
                }
            }
            Component::Normal(name) => {
                let parent = dirs.last().expect("root is always retained");
                #[cfg(target_os = "macos")]
                if dirs.len() == 1
                    && let Some(alias) = darwin_root_alias(parent, name)?
                {
                    let private = open_component(parent, OsStr::new("private"))?;
                    trusted(&private, false)?;
                    let child = open_component(&private, alias)?;
                    trusted(&child, false)?;
                    dirs.extend([private, child]);
                    continue;
                }
                let child = open_component(parent, name)?;
                trusted(&child, false)?;
                dirs.push(child);
            }
            Component::Prefix(_) => return Err(Error::PrivateOutputUntrustedParent),
        }
    }
    trusted(dirs.last().expect("root is always retained"), true)?;
    Ok(dirs)
}

#[cfg(target_os = "macos")]
fn darwin_root_alias<'a>(root: &File, name: &'a OsStr) -> Result<Option<&'a OsStr>> {
    use rustix::fs::readlinkat;

    let expected = match name.as_bytes() {
        b"etc" => b"private/etc",
        b"tmp" => b"private/tmp",
        b"var" => b"private/var",
        _ => return Ok(None),
    };
    match readlinkat(root, name, Vec::new()) {
        Ok(target) if target.to_bytes() == expected => Ok(Some(name)),
        Ok(_) => Err(Error::PrivateOutputUntrustedParent),
        Err(Errno::INVAL) => Ok(None), // A real directory still takes the no-follow route.
        Err(error) => Err(io::Error::from(error).into()),
    }
}
