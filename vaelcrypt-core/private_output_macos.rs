//! Unlink an empty APFS file, then publish the completed plaintext by fd clone.

use std::{
    ffi::{CStr, CString, OsStr, c_int, c_void},
    fs::File,
    io,
    mem::MaybeUninit,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::Path,
};

use rustix::fs::{AtFlags, Mode, OFlags, fchmod, fstat, open, openat, unlinkat};
use rustix::process::geteuid;

use crate::{Error, Result, crypto::publication_error};

// Darwin sys/acl.h; libc does not expose the extended ACL functions.
unsafe extern "C" {
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
    fn acl_get_entry(acl: *mut c_void, index: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_free(acl: *mut c_void) -> c_int;
}

fn require_no_acl(fd: &impl AsRawFd) -> Result<()> {
    const ACL_TYPE_EXTENDED: c_int = 0x100;
    const ACL_FIRST_ENTRY: c_int = 0;
    // SAFETY: the borrowed descriptor remains live throughout these calls.
    let acl = unsafe { acl_get_fd_np(fd.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        // Darwin's FILESEC_ACL query reports ENOENT when no ACL is present.
        return if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(Error::PrivateOutputMacDestination)
        };
    }
    let mut entry = std::ptr::null_mut();
    // SAFETY: acl is the non-null allocation just returned; entry is writable.
    let status = unsafe { acl_get_entry(acl, ACL_FIRST_ENTRY, &mut entry) };
    let empty = status == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL);
    // SAFETY: the allocation belongs to us and is no longer used.
    unsafe { acl_free(acl) };
    if empty {
        Ok(())
    } else {
        Err(Error::PrivateOutputMacDestination)
    }
}

pub(crate) fn publish(
    parent: &Path,
    name: &OsStr,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let name =
        CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let directory = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let mut fs = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the directory fd is live and fs points to writable statfs storage.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs succeeded and initialized fs.
    let fs = unsafe { fs.assume_init() };
    let is_apfs = CStr::from_bytes_until_nul(
        // SAFETY: c_char is byte-sized, and the array was initialized above.
        unsafe {
            std::slice::from_raw_parts(fs.f_fstypename.as_ptr().cast(), fs.f_fstypename.len())
        },
    ) == Ok(c"apfs");
    let fs_mask = (libc::MNT_LOCAL | libc::MNT_IGNORE_OWNERSHIP) as u32;
    let stat = fstat(&directory).map_err(io::Error::from)?;
    // APFS clones inherit destination ACLs even with a mode-0600 source.
    if !is_apfs
        || fs.f_flags & fs_mask != libc::MNT_LOCAL as u32
        || stat.st_uid != geteuid().as_raw()
        || stat.st_mode & 0o022 != 0
    {
        return Err(Error::PrivateOutputMacDestination);
    }
    require_no_acl(&directory)?;
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("OS randomness unavailable"))?;
    let stage = format!(".vaelcrypt-empty-{:032x}", u128::from_ne_bytes(random));
    let permissions = Mode::RUSR | Mode::WUSR;
    let mut pending = File::from(
        openat(
            &directory,
            stage.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC,
            permissions,
        )
        .map_err(io::Error::from)?,
    );
    // An interruption before this point can at most leave an empty file.
    unlinkat(&directory, stage.as_str(), AtFlags::empty()).map_err(io::Error::from)?;
    let staged = fstat(&pending).map_err(io::Error::from)?;
    if staged.st_nlink != 0 || staged.st_uid != geteuid().as_raw() {
        return Err(Error::PrivateOutputMacDestination);
    }
    require_no_acl(&pending)?;
    fchmod(&pending, permissions).map_err(io::Error::from)?;
    write(&mut pending)?;
    pending.sync_all()?;

    require_no_acl(&directory)?;
    // Darwin sys/clonefile.h. Keep even a dangling destination symlink occupied.
    const CLONE_NOFOLLOW: u32 = 1;
    // SAFETY: both descriptors are live, and name is a NUL-terminated leaf.
    // Darwin fclonefileat(2) never replaces an existing destination entry.
    if unsafe {
        libc::fclonefileat(
            pending.as_raw_fd(),
            directory.as_raw_fd(),
            name.as_ptr(),
            CLONE_NOFOLLOW,
        )
    } == 0
    {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    Err(match error.raw_os_error() {
        Some(libc::ENOTSUP | libc::ENOENT | libc::EXDEV) => Error::UnnamedOutputFilesystem,
        _ => publication_error(error),
    })
}
