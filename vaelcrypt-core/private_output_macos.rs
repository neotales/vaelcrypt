//! Unlink an empty APFS file, then publish the completed plaintext by fd clone.

#[cfg(feature = "experimental-private-output")]
use std::{ffi::CString, fs::File, os::unix::ffi::OsStrExt, path::Path};
use std::{
    ffi::{c_int, c_void},
    io,
    mem::MaybeUninit,
    os::fd::AsRawFd,
    ptr::{NonNull, null_mut},
};

#[cfg(feature = "experimental-private-output")]
use rustix::fs::{AtFlags, Mode, OFlags, fchmod, fstat, openat, unlinkat};
#[cfg(feature = "experimental-private-output")]
use rustix::process::geteuid;

use crate::{Error, Result};
#[cfg(feature = "experimental-private-output")]
use crate::{crypto::publication_error, private_output_unix::Destination};

// Darwin sys/{fcntl,stat,acl}.h; libc does not expose the filesec or ACL APIs.
unsafe extern "C" {
    fn filesec_init() -> *mut c_void;
    fn filesec_free(security: *mut c_void);
    #[cfg_attr(target_arch = "x86_64", link_name = "fstatx_np$INODE64")]
    fn fstatx_np(fd: c_int, stat: *mut libc::stat, security: *mut c_void) -> c_int;
    fn filesec_query_property(security: *mut c_void, property: c_int, valid: *mut c_int) -> c_int;
    fn filesec_get_property(security: *mut c_void, property: c_int, value: *mut c_void) -> c_int;
    fn acl_get_entry(acl: *mut c_void, index: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
    fn acl_free(acl: *mut c_void) -> c_int;
}

struct FileSec(NonNull<c_void>);

impl Drop for FileSec {
    fn drop(&mut self) {
        // SAFETY: this allocation came from filesec_init and is owned by self.
        unsafe { filesec_free(self.0.as_ptr()) };
    }
}

pub(crate) struct Acl(NonNull<c_void>);

impl Acl {
    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: FILESEC_ACL extraction returned a new owned ACL allocation.
        unsafe { acl_free(self.as_ptr()) };
    }
}

/// Read the extended ACL from the live fd; distinguish a missing ACL property
/// from a failed stat, unavailable security support, or a failed ACL decode.
pub(crate) fn read_acl(file: &impl AsRawFd) -> io::Result<Option<Acl>> {
    const FILESEC_ACL: c_int = 5;
    let fd = file.as_raw_fd();
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    let (mut valid, mut raw) = (0, null_mut::<c_void>());
    // SAFETY: the fd remains live, and each output is valid writable storage
    // for the requested ABI type. RAII releases the filesec on all paths.
    unsafe {
        if libc::fpathconf(fd, libc::_PC_EXTENDED_SECURITY_NP) != 1 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let security = FileSec(NonNull::new(filesec_init()).ok_or_else(io::Error::last_os_error)?);
        if fstatx_np(fd, stat.as_mut_ptr(), security.0.as_ptr()) != 0
            || filesec_query_property(security.0.as_ptr(), FILESEC_ACL, &mut valid) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if valid == 0 {
            return Ok(None);
        }
        if filesec_get_property(security.0.as_ptr(), FILESEC_ACL, (&raw mut raw).cast()) != 0 {
            return Err(io::Error::last_os_error());
        }
        // FILESEC_REMOVE_ACL (void *1) is not an allocated ACL, and is not
        // expected as the property of a live file populated by fstatx_np.
        if raw.addr() == 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    NonNull::new(raw)
        .map(|raw| Some(Acl(raw)))
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Require affirmative extended security support and fd-based ACL evidence.
/// Ancestors may have deny-only ACLs; the clone parent and source must have none.
pub(crate) fn require_acl(fd: &impl AsRawFd, require_empty: bool) -> Result<()> {
    const ACL_FIRST_ENTRY: c_int = 0;
    const ACL_NEXT_ENTRY: c_int = -1;
    const ACL_EXTENDED_DENY: c_int = 2;
    let Some(acl) = read_acl(fd).map_err(|_| Error::PrivateOutputMacDestination)? else {
        return Ok(());
    };
    let mut index = ACL_FIRST_ENTRY;
    loop {
        let mut entry = std::ptr::null_mut();
        let mut tag = 0;
        // SAFETY: the ACL remains live; entry and tag are writable outputs.
        unsafe {
            *libc::__error() = 0;
            let status = acl_get_entry(acl.as_ptr(), index, &mut entry);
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

/// Check the opened mount rather than trusting the displayed pathname.
#[cfg(any(
    feature = "experimental-private-output",
    feature = "experimental-archive-output",
    feature = "experimental-library-output"
))]
pub(crate) fn require_local_apfs(directory: &impl AsRawFd) -> io::Result<()> {
    let mut fs = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the directory fd is live and fs points to writable statfs storage.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs succeeded and initialized fs.
    let fs = unsafe { fs.assume_init() };
    let fs_mask = (libc::MNT_LOCAL | libc::MNT_IGNORE_OWNERSHIP) as u32;
    if fs.f_flags & fs_mask != libc::MNT_LOCAL as u32
        || !fs.f_fstypename.map(|c| c as u8).starts_with(b"apfs\0")
    {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(())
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
    let stat = fstat(directory).map_err(io::Error::from)?;
    // APFS clones inherit destination ACLs even with a mode-0600 source.
    if stat.st_uid != geteuid().as_raw() || stat.st_mode & 0o022 != 0 {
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
