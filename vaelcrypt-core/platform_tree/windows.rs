use std::{
    fs::{File, OpenOptions},
    io,
    mem::{offset_of, size_of, size_of_val},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Component, Path, Prefix},
    ptr::null_mut,
};

use windows_sys::{
    Wdk::Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    },
    Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS},
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
            GetSecurityDescriptorControl, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION,
            PSID, SE_DACL_PROTECTED, SECURITY_MAX_SID_SIZE, WinBuiltinAdministratorsSid,
            WinLocalSystemSid,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ALL_ACCESS, FILE_APPEND_DATA,
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_DELETE_CHILD, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO,
            FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_READ, FILE_SHARE_WRITE,
            FILE_TRAVERSE, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
            FileDispositionInfo, FileIdInfo, FileRenameInfo, GetFileInformationByHandle,
            GetFileInformationByHandleEx, GetFileType, READ_CONTROL, SetFileInformationByHandle,
            WRITE_DAC, WRITE_OWNER,
        },
        System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
    },
};

use super::Kind;
use crate::{
    Error, Result,
    private_output_windows::{LocalAllocation, open_relative, owner_only_descriptor, require_ntfs},
};

const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE; // never FILE_SHARE_DELETE
const INSPECT: u32 = FILE_READ_ATTRIBUTES | READ_CONTROL;
const RECALL_ON_OPEN: u32 = 0x0004_0000;
const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Id(u64, [u8; 16]);

pub(super) struct Policy(LocalAllocation);

impl Policy {
    pub(super) fn new() -> io::Result<Self> {
        owner_only_descriptor().map(Self).map_err(as_io)
    }

    pub(super) fn parents(&self, path: &Path, output: bool) -> Result<Vec<File>> {
        let invalid = Error::ArchiveDestination("expected an ordinary absolute drive path");
        // Do not call GetFullPathNameW/std::path::absolute: Win32 path
        // normalization strips `..` before the checked component walk.
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            if path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))) {
                return Err(invalid);
            }
            std::env::current_dir()?.join(path)
        };
        let mut parts = absolute.components();
        let Some(Component::Prefix(prefix)) = parts.next() else {
            return Err(invalid);
        };
        let Prefix::Disk(letter) = prefix.kind() else {
            return Err(invalid);
        };
        if parts.next() != Some(Component::RootDir) {
            return Err(invalid);
        }
        let root = OpenOptions::new()
            .access_mode(INSPECT | FILE_TRAVERSE)
            .share_mode(SHARE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(format!("{}:\\", char::from(letter)))?;
        require_ntfs(&root)
            .map_err(|_| Error::ArchiveUnsupported("a fixed local NTFS volume is required"))?;
        inspect(&root, Kind::Directory)?;
        let root_id = id(&root)?;
        self.acl(&root, AclPolicy::Ancestor)?;
        let mut parents = vec![root];
        for part in parts {
            let Component::Normal(part) = part else {
                return Err(invalid);
            };
            let parent = parents.last().expect("root");
            let next = open_dir(parent, super::name(part)?)?;
            if root_id.0 != id(&next)?.0 {
                return Err(Error::ArchiveDestination("unexpected volume crossing"));
            }
            self.acl(&next, AclPolicy::Ancestor)?;
            parents.push(next);
        }
        if output {
            self.acl(parents.last().expect("root"), AclPolicy::PrivateParent)?;
        }
        Ok(parents)
    }

    pub(super) fn create(&self, parent: &File, leaf: &str, kind: Kind) -> Result<File> {
        let access = INSPECT
            | DELETE
            | match kind {
                Kind::Directory => FILE_TRAVERSE,
                Kind::File => FILE_GENERIC_WRITE,
            };
        open_relative(
            parent,
            &mut wide(leaf),
            access,
            SHARE,
            FILE_CREATE,
            options(kind),
            self.0.0,
        )
        .map_err(|err| match as_io(err) {
            e if e.kind() == io::ErrorKind::AlreadyExists => Error::OutputExists,
            e => Error::ArchiveDestinationIo(e),
        })
    }

    pub(super) fn private(&self, handle: &File, kind: Kind) -> Result<()> {
        inspect(handle, kind)?;
        self.acl(handle, AclPolicy::NewObject)
    }

    fn acl(&self, file: &File, policy: AclPolicy) -> Result<()> {
        let deny = || Error::ArchiveDestination("destination or source directory ACL is unsafe");
        let mut descriptor = LocalAllocation(null_mut());
        let (mut expected, mut owner, mut acl) = (null_mut(), null_mut(), null_mut());
        // SAFETY: security descriptors returned by Windows own the SID and ACL
        // memory, and are retained for all uses of those borrowed pointers.
        unsafe {
            if GetSecurityDescriptorOwner(self.0.0, &mut expected, null_mut()) == 0
                || expected.is_null()
                || GetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut owner,
                    null_mut(),
                    &mut acl,
                    null_mut(),
                    &mut descriptor.0,
                ) != 0
                || owner.is_null()
                || acl.is_null()
            {
                return Err(deny());
            }
            // Aligned storage for well-known SIDs.
            let mut system_buffer = [0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)];
            let mut admins_buffer = system_buffer;
            let mut system_size = size_of_val(&system_buffer) as u32;
            let mut admins_size = system_size;
            let (system, admins): (PSID, PSID) = (
                system_buffer.as_mut_ptr().cast(),
                admins_buffer.as_mut_ptr().cast(),
            );
            if CreateWellKnownSid(WinLocalSystemSid, null_mut(), system, &mut system_size) == 0
                || CreateWellKnownSid(
                    WinBuiltinAdministratorsSid,
                    null_mut(),
                    admins,
                    &mut admins_size,
                ) == 0
            {
                return Err(deny());
            }
            let current = |sid| EqualSid(expected, sid) != 0;
            let trusted =
                |sid| current(sid) || EqualSid(system, sid) != 0 || EqualSid(admins, sid) != 0;
            if (policy == AclPolicy::Ancestor && !trusted(owner))
                || (policy != AclPolicy::Ancestor && !current(owner))
            {
                return Err(deny());
            }
            if policy == AclPolicy::NewObject {
                let (mut control, mut revision) = (0, 0);
                if GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) == 0
                    || control & SE_DACL_PROTECTED == 0
                    || (*acl).AceCount != 1
                {
                    return Err(deny());
                }
            }
            for n in 0..u32::from((*acl).AceCount) {
                let mut raw = null_mut();
                if GetAce(acl, n, &mut raw) == 0 || raw.is_null() {
                    return Err(deny());
                }
                let header = &*raw.cast::<ACE_HEADER>();
                let kind = u32::from(header.AceType);
                // Inherit-only ACEs cannot grant rights on an existing edge.
                // Nothing relies on their inheritance; new objects use D:P.
                if policy != AclPolicy::NewObject
                    && (header.AceFlags & 0x08 != 0 || kind == ACCESS_DENIED_ACE_TYPE)
                {
                    continue;
                }
                if kind != ACCESS_ALLOWED_ACE_TYPE
                    || usize::from(header.AceSize) < offset_of!(ACCESS_ALLOWED_ACE, SidStart) + 8
                {
                    return Err(deny());
                }
                let ace = &*raw.cast::<ACCESS_ALLOWED_ACE>();
                let sid = (&raw const ace.SidStart).cast_mut().cast();
                // Reject unknown/generic bits for untrusted principals.
                const READ_ONLY: u32 = FILE_GENERIC_READ | FILE_TRAVERSE;
                const MUTATING: u32 = DELETE
                    | FILE_DELETE_CHILD
                    | WRITE_OWNER
                    | WRITE_DAC
                    | FILE_WRITE_ATTRIBUTES
                    | FILE_WRITE_EA
                    | FILE_WRITE_DATA
                    | FILE_APPEND_DATA;
                let allowed = match policy {
                    AclPolicy::NewObject => {
                        current(sid) && ace.Mask == FILE_ALL_ACCESS && header.AceFlags == 0
                    }
                    AclPolicy::PrivateParent => trusted(sid) || ace.Mask == 0,
                    AclPolicy::Ancestor => trusted(sid) || ace.Mask & (MUTATING | !READ_ONLY) == 0,
                };
                if !allowed {
                    return Err(deny());
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AclPolicy {
    Ancestor,
    PrivateParent,
    NewObject,
}

fn wide(leaf: &str) -> Vec<u16> {
    leaf.encode_utf16().collect()
}

fn options(kind: Kind) -> u32 {
    match kind {
        Kind::Directory => FILE_DIRECTORY_FILE,
        Kind::File => FILE_NON_DIRECTORY_FILE,
    }
}

fn as_io(error: Error) -> io::Error {
    match error {
        Error::Io(e) => e,
        Error::OutputExists => io::ErrorKind::AlreadyExists.into(),
        _ => io::ErrorKind::PermissionDenied.into(),
    }
}

fn inspect(file: &File, kind: Kind) -> io::Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: live handle and writable output.
    unsafe {
        if GetFileType(file.as_raw_handle()) != FILE_TYPE_DISK {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if GetFileInformationByHandle(file.as_raw_handle(), &mut info) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let attributes = info.dwFileAttributes;
    if attributes
        & (FILE_ATTRIBUTE_REPARSE_POINT
            | FILE_ATTRIBUTE_OFFLINE
            | RECALL_ON_OPEN
            | RECALL_ON_DATA_ACCESS)
        != 0
        || (attributes & FILE_ATTRIBUTE_DIRECTORY != 0) != (kind == Kind::Directory)
        || (kind == Kind::File && info.nNumberOfLinks != 1)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub(super) fn id(file: &File) -> io::Result<Id> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: the class matches the writable output structure; handle is live.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of_val(&info) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(Id(info.VolumeSerialNumber, info.FileId.Identifier))
}

pub(super) fn same_volume(a: &File, b: &File) -> Result<bool> {
    Ok(id(a)?.0 == id(b)?.0)
}

fn open(parent: &File, leaf: &str, access: u32, options: u32) -> io::Result<File> {
    open_relative(
        parent,
        &mut wide(leaf),
        access,
        SHARE,
        FILE_OPEN,
        options,
        null_mut(),
    )
    .map_err(as_io)
}

pub(super) fn open_dir(parent: &File, leaf: &str) -> io::Result<File> {
    let file = open(parent, leaf, INSPECT | FILE_TRAVERSE, FILE_DIRECTORY_FILE)?;
    inspect(&file, Kind::Directory)?;
    Ok(file)
}

pub(super) fn exists(parent: &File, leaf: &str) -> io::Result<bool> {
    // This probe has no directory/file type constraint. The shared NT open
    // reports a reparse point as an unsafe destination, which is occupied.
    match open_relative(
        parent,
        &mut wide(leaf),
        FILE_READ_ATTRIBUTES,
        SHARE,
        FILE_OPEN,
        0,
        null_mut(),
    ) {
        Ok(_) => Ok(true),
        Err(Error::PrivateOutputWindowsDestination) => Ok(true),
        Err(Error::Io(err)) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(as_io(err)),
    }
}

pub(super) fn open_regular(parent: &File, leaf: &str) -> io::Result<File> {
    // FILE_NON_DIRECTORY_FILE disallows directories; ancestry and type checks
    // exclude Win32 device namespaces, named pipes and reparse objects.
    let file = open_relative(
        parent,
        &mut wide(leaf),
        FILE_GENERIC_READ,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE,
        null_mut(),
    )
    .map_err(as_io)?;
    inspect(&file, Kind::File)?;
    if id(parent)?.0 != id(&file)?.0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn disposition(file: &File) -> io::Result<()> {
    let request = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: DELETE-access handle and class-matched live input. Delete on
    // close operates on this opened link, not on a new pathname resolution.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const request).cast(),
            size_of_val(&request) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn remove_child(parent: &File, leaf: &str, kind: Kind, expected: Id) -> io::Result<()> {
    let child = open(parent, leaf, FILE_READ_ATTRIBUTES | DELETE, options(kind))?;
    inspect(&child, kind)?;
    if id(&child)? != expected {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    disposition(&child)
}

pub(super) fn remove_root(root: &File, _: &File, _: &str) -> io::Result<()> {
    disposition(root)
}

pub(super) fn publish(root: &File, parent: &File, _: &str, target: &str) -> io::Result<()> {
    let target = wide(target);
    let offset = offset_of!(FILE_RENAME_INFO, FileName);
    let bytes = size_of_val(&target[..]);
    let total = (offset + bytes + size_of::<u16>()).max(size_of::<FILE_RENAME_INFO>());
    let mut backing = vec![0usize; total.div_ceil(size_of::<usize>())];
    let rename = backing.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: buffer is aligned, zero-initialized (ReplaceIfExists=FALSE),
    // and holds the counted UTF-16 name plus a terminating zero. Both handles
    // are live; the source DELETE handle identifies the reserved stage.
    if unsafe {
        (*rename).RootDirectory = parent.as_raw_handle();
        (*rename).FileNameLength = bytes as u32;
        target.as_ptr().copy_to_nonoverlapping(
            backing.as_mut_ptr().cast::<u8>().add(offset).cast(),
            target.len(),
        );
        SetFileInformationByHandle(
            root.as_raw_handle(),
            FileRenameInfo,
            rename.cast(),
            total as u32,
        )
    } != 0
    {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error().map(|n| n as u32) {
        Some(ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS) => Err(io::ErrorKind::AlreadyExists.into()),
        // NTFS can return ACCESS_DENIED for an occupied directory. This is
        // diagnostic only: no second rename follows this vacancy probe.
        Some(ERROR_ACCESS_DENIED)
            if matches!(exists(parent, &String::from_utf16_lossy(&target)), Ok(true)) =>
        {
            Err(io::ErrorKind::AlreadyExists.into())
        }
        _ => Err(error),
    }
}

pub(super) fn sync_directory(_: &File) -> io::Result<()> {
    // Files have been flushed. NTFS parent durability is not asserted.
    Ok(())
}

pub(super) fn sync_published_parent(_: &File) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
