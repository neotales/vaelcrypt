use std::{
    ffi::{CString, c_int, c_uint, c_void},
    fs::File,
    io,
    mem::MaybeUninit,
    os::fd::AsRawFd,
    ptr::null_mut,
};

// Darwin sys/acl.h. No path-based ACL lookup or ACL modification is used.
unsafe extern "C" {
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
    fn acl_get_entry(acl: *mut c_void, index: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
    fn acl_get_flagset_np(entry: *mut c_void, flags: *mut *mut c_void) -> c_int;
    fn acl_get_flag_np(flags: *mut c_void, flag: c_uint) -> c_int;
    fn acl_free(acl: *mut c_void) -> c_int;
}

struct Acl(*mut c_void);

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: acl_get_fd_np returned the owned ACL allocation.
        unsafe { acl_free(self.0) };
    }
}

pub(super) fn acl(file: &File, require_empty: bool) -> io::Result<()> {
    // SAFETY: the descriptor is live. Only interpret ENOENT as absence after
    // confirming extended ACL support, and never use stale errno as evidence.
    let raw = unsafe {
        if libc::fpathconf(file.as_raw_fd(), libc::_PC_EXTENDED_SECURITY_NP) != 1 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        *libc::__error() = 0;
        acl_get_fd_np(file.as_raw_fd(), 0x100)
    };
    if raw.is_null() {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(error)
        };
    }
    let acl = Acl(raw);
    let mut index = 0; // ACL_FIRST_ENTRY
    // ACL_MAX_ENTRIES from Darwin sys/acl.h. A broken iterator fails closed.
    for _ in 0..=128 {
        let mut entry = null_mut();
        // SAFETY: ACL is live, entry is writable and only used on success.
        let status = unsafe {
            *libc::__error() = 0;
            acl_get_entry(acl.0, index, &mut entry)
        };
        if status != 0 {
            let error = io::Error::last_os_error();
            return if status == -1 && error.raw_os_error() == Some(libc::EINVAL) {
                Ok(())
            } else {
                Err(error)
            };
        }
        let mut tag = 0;
        let mut flags = null_mut();
        // SAFETY: the entry is borrowed from the live ACL, tag/flags writable.
        if require_empty
            || entry.is_null()
            || unsafe {
                acl_get_tag_type(entry, &mut tag) != 0 || tag != 2 // ACL_EXTENDED_DENY
                || acl_get_flagset_np(entry, &mut flags) != 0 || flags.is_null()
                || (5..=8).any(|bit| acl_get_flag_np(flags, 1 << bit) != 0)
            }
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        index = -1; // ACL_NEXT_ENTRY
    }
    Err(io::ErrorKind::InvalidData.into())
}

pub(super) fn require_local_apfs(file: &File) -> io::Result<()> {
    let mut fs = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: live fd and writable result structure.
    if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs just initialized the struct.
    let fs = unsafe { fs.assume_init() };
    let fs_mask = (libc::MNT_LOCAL | libc::MNT_IGNORE_OWNERSHIP) as u32;
    if fs.f_flags & fs_mask != libc::MNT_LOCAL as u32
        || !fs.f_fstypename.map(|c| c as u8).starts_with(b"apfs\0")
    {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(())
}

pub(super) fn publish(directory: &File, source: &str, target: &str) -> io::Result<()> {
    let from = CString::new(source)?;
    let to = CString::new(target)?;
    let fd = directory.as_raw_fd();
    // SAFETY: both NUL-terminated single-component names and the directory
    // descriptor stay live. RENAME_EXCL is mandatory, no path-based fallback.
    if unsafe { libc::renameatx_np(fd, from.as_ptr(), fd, to.as_ptr(), libc::RENAME_EXCL) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
