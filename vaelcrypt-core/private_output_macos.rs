//! Unlink an empty APFS file, then publish the completed plaintext by fd clone.

#[cfg(feature = "experimental-private-output")]
use std::{
    ffi::{CStr, CString},
    fs::File,
    mem::MaybeUninit,
    os::unix::ffi::OsStrExt,
    path::Path,
};
use std::{
    ffi::{c_int, c_void},
    io,
    os::fd::AsRawFd,
};

#[cfg(feature = "experimental-private-output")]
use rustix::fs::{AtFlags, Mode, OFlags, fchmod, fstat, openat, unlinkat};
#[cfg(feature = "experimental-private-output")]
use rustix::process::geteuid;

use crate::{Error, Result};
#[cfg(feature = "experimental-private-output")]
use crate::{crypto::publication_error, private_output_unix::Destination};

// Darwin sys/acl.h; libc does not expose the extended ACL functions.
unsafe extern "C" {
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
    fn acl_get_entry(acl: *mut c_void, index: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
    fn acl_free(acl: *mut c_void) -> c_int;
}

struct Acl(*mut c_void);

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: we own the non-null ACL returned by acl_get_fd_np.
        unsafe { acl_free(self.0) };
    }
}

/// Require affirmative extended security support and fd-based ACL evidence.
/// Ancestors may have deny-only ACLs; the clone parent and source must have none.
pub(crate) fn require_acl(fd: &impl AsRawFd, require_empty: bool) -> Result<()> {
    const ACL_TYPE_EXTENDED: c_int = 0x100;
    const ACL_FIRST_ENTRY: c_int = 0;
    const ACL_NEXT_ENTRY: c_int = -1;
    const ACL_EXTENDED_DENY: c_int = 2;
    // SAFETY: the borrowed descriptor remains live throughout these calls.
    let acl = unsafe {
        if libc::fpathconf(fd.as_raw_fd(), libc::_PC_EXTENDED_SECURITY_NP) != 1 {
            return Err(Error::PrivateOutputMacDestination);
        }
        // Do not interpret stale errno as ACL evidence.
        *libc::__error() = 0;
        acl_get_fd_np(fd.as_raw_fd(), ACL_TYPE_EXTENDED)
    };
    if acl.is_null() {
        // On an extended-security-capable filesystem, Darwin FILESEC_ACL
        // reports ENOENT when the ACL property is absent on the opened object.
        return if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(Error::PrivateOutputMacDestination)
        };
    }
    let acl = Acl(acl);
    let mut index = ACL_FIRST_ENTRY;
    loop {
        let mut entry = std::ptr::null_mut();
        let mut tag = 0;
        // SAFETY: the ACL remains live; entry and tag are writable outputs.
        unsafe {
            *libc::__error() = 0;
            let status = acl_get_entry(acl.0, index, &mut entry);
            if status == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
                return Ok(()); // Darwin reports the end of the ACL as EINVAL.
            }
            if status != 0
                || entry.is_null()
                || require_empty
                || acl_get_tag_type(entry, &mut tag) != 0
                || tag != ACL_EXTENDED_DENY
            {
                return Err(Error::PrivateOutputMacDestination);
            }
        }
        index = ACL_NEXT_ENTRY;
    }
}

#[cfg(feature = "experimental-private-output")]
pub(crate) fn publish(
    path: &Path,
    check: &dyn Fn(&[File]) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let dest = Destination::open(path)?;
    check(dest.ancestry())?;
    let name = CString::new(dest.name().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let directory = dest.directory();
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
    let stat = fstat(directory).map_err(io::Error::from)?;
    // APFS clones inherit destination ACLs even with a mode-0600 source.
    if !is_apfs
        || fs.f_flags & fs_mask != libc::MNT_LOCAL as u32
        || stat.st_uid != geteuid().as_raw()
        || stat.st_mode & 0o022 != 0
    {
        return Err(Error::PrivateOutputMacDestination);
    }
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("OS randomness unavailable"))?;
    let stage = format!(".vaelcrypt-empty-{:032x}", u128::from_ne_bytes(random));
    let permissions = Mode::RUSR | Mode::WUSR;
    let mut pending = File::from(
        openat(
            directory,
            stage.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC,
            permissions,
        )
        .map_err(io::Error::from)?,
    );
    // An interruption before this point can at most leave an empty file.
    unlinkat(directory, stage.as_str(), AtFlags::empty()).map_err(io::Error::from)?;
    let staged = fstat(&pending).map_err(io::Error::from)?;
    if staged.st_nlink != 0 || staged.st_uid != geteuid().as_raw() {
        return Err(Error::PrivateOutputMacDestination);
    }
    require_acl(&pending, true)?;
    fchmod(&pending, permissions).map_err(io::Error::from)?;
    write(&mut pending)?;
    pending.sync_all()?;

    dest.recheck()?;
    check(dest.ancestry())?;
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
