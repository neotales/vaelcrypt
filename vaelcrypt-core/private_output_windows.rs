//! Handle-relative, no-replace NTFS publication with per-link delete-on-close.

use std::{
    ffi::{OsStr, c_void},
    fs::{File, OpenOptions},
    io,
    mem::{offset_of, size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Path, Prefix},
    ptr::{null, null_mut},
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_LINK_INFORMATION,
            FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT, FileLinkInformation, NTCREATEFILE_CREATE_DISPOSITION,
            NTCREATEFILE_CREATE_OPTIONS, NtCreateFile, NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            HANDLE, LocalFree, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
            RtlNtStatusToDosError, STATUS_OBJECT_NAME_COLLISION, UNICODE_STRING,
        },
        Security::{
            ACCESS_ALLOWED_ACE,
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
            GetSecurityDescriptorOwner, GetTokenInformation, OWNER_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED, SECURITY_MAX_SID_SIZE, TOKEN_QUERY,
            TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ACCESS_RIGHTS, FILE_ALL_ACCESS,
            FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            FILE_READ_ATTRIBUTES, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            FILE_TRAVERSE, GetDriveTypeW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
            GetVolumeInformationByHandleW, SYNCHRONIZE, VOLUME_NAME_GUID,
        },
        System::{
            IO::IO_STATUS_BLOCK,
            SystemServices::{
                ACCESS_ALLOWED_ACE_TYPE, FILE_PERSISTENT_ACLS, FILE_SUPPORTS_HARD_LINKS,
            },
            Threading::{GetCurrentProcess, OpenProcessToken},
            WindowsProgramming::DRIVE_FIXED,
        },
    },
};

use crate::{Error, Result};

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: this owns a LocalAlloc allocation (or NULL on a failed query).
        unsafe { LocalFree(self.0) };
    }
}

fn owner_only_descriptor() -> Result<LocalAllocation> {
    let mut token = null_mut();
    // SAFETY: the pseudohandle is valid, and token is writable HANDLE storage.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: OpenProcessToken returned a fresh owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // A TOKEN_USER followed by storage for a maximum-sized SID, aligned for either.
    let mut buffer = [0usize;
        (size_of::<TOKEN_USER>() + SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
    let mut used = 0;
    let mut sid = null_mut();
    // SAFETY: the buffer is aligned and sized for TokenUser. On success it contains
    // a TOKEN_USER whose SID pointer refers to the still-live buffer.
    unsafe {
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut used,
        ) == 0
            || ConvertSidToStringSidW((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut sid)
                == 0
        {
            return Err(io::Error::last_os_error().into());
        }
    }
    let sid_storage = LocalAllocation(sid.cast());
    // SAFETY: ConvertSidToStringSidW returned a NUL-terminated numeric SID.
    let sid_units: Vec<_> = unsafe {
        (0..)
            .map(|offset| *sid.add(offset))
            .take_while(|unit| *unit != 0)
            .collect()
    };
    drop(sid_storage);
    let sid = String::from_utf16(&sid_units).map_err(|_| Error::PrivateOutputWindowsDestination)?;
    let sddl: Vec<_> = format!("O:{sid}D:P(A;;FA;;;{sid})")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = LocalAllocation(null_mut());
    // SAFETY: SDDL is NUL-terminated. The output allocation is owned by descriptor.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor.0,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(descriptor)
}

fn verify_stage(file: &File, expected: &LocalAllocation) -> Result<()> {
    let mut actual = LocalAllocation(null_mut());
    let (mut expected_owner, mut owner, mut acl) = (null_mut(), null_mut(), null_mut());
    let (mut control, mut revision, mut ace) = (0, 0, null_mut());
    let mut identity = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: descriptors/handle remain live; successful GetSecurityInfo returns
    // ACL and owner pointers into its allocated descriptor, and GetAce returns
    // a pointer into that ACL. Read the ACE body only if its header is an allow ACE.
    unsafe {
        if GetFileInformationByHandle(file.as_raw_handle(), &mut identity) == 0
            || identity.nNumberOfLinks != 1
            || identity.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || GetSecurityDescriptorOwner(expected.0, &mut expected_owner, null_mut()) == 0
            || GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut actual.0,
            ) != 0
            || owner.is_null()
            || acl.is_null()
            || EqualSid(owner, expected_owner) == 0
            || GetSecurityDescriptorControl(actual.0, &mut control, &mut revision) == 0
            || control & SE_DACL_PROTECTED == 0
            || (*acl).AceCount != 1
            || GetAce(acl, 0, &mut ace) == 0
            || ace.is_null()
        {
            return Err(Error::PrivateOutputWindowsDestination);
        }
        let ace = &*ace.cast::<ACCESS_ALLOWED_ACE>();
        if u32::from(ace.Header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || ace.Header.AceFlags != 0
            || ace.Mask != FILE_ALL_ACCESS
            || EqualSid((&raw const ace.SidStart).cast_mut().cast(), expected_owner) == 0
        {
            return Err(Error::PrivateOutputWindowsDestination);
        }
    }
    Ok(())
}

fn checked_name(name: &OsStr) -> Result<Vec<u16>> {
    let units: Vec<_> = name.encode_wide().collect();
    let stem = name.to_string_lossy();
    let stem = stem
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let device = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (stem.starts_with("COM") || stem.starts_with("LPT"))
        && matches!(
            &stem[3..],
            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        );
    if units.is_empty()
        || units.len() > 255
        || device
        || matches!(units.last(), Some(0x20 | 0x2e))
        || units.iter().any(|&unit| {
            matches!(
                unit,
                0..=31 | 0x22 | 0x2a | 0x2f | 0x3a | 0x3c | 0x3e | 0x3f | 0x5c | 0x7c
            )
        })
    {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    }
    Ok(units)
}

fn require_ntfs(root: &File) -> Result<()> {
    const VOLUME_GUID_ROOT_LEN: usize = r"\\?\Volume{00000000-0000-0000-0000-000000000000}\".len();
    let mut volume = [0; VOLUME_GUID_ROOT_LEN + 1];
    let mut fs_name = [0; 5];
    let mut flags = 0;
    let required = FILE_PERSISTENT_ACLS | FILE_SUPPORTS_HARD_LINKS;
    // SAFETY: the output buffers and handle are valid. VOLUME_NAME_GUID cannot
    // resolve an SMB share. Require an actual volume root rather than a SUBST path.
    unsafe {
        if GetFinalPathNameByHandleW(
            root.as_raw_handle(),
            volume.as_mut_ptr(),
            volume.len() as u32,
            VOLUME_NAME_GUID,
        ) != VOLUME_GUID_ROOT_LEN as u32
            || GetDriveTypeW(volume.as_ptr()) != DRIVE_FIXED
            || GetVolumeInformationByHandleW(
                root.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut flags,
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            ) == 0
            || fs_name != [b'N' as u16, b'T' as u16, b'F' as u16, b'S' as u16, 0]
            || flags & required != required
        {
            return Err(Error::PrivateOutputWindowsDestination);
        }
    }
    Ok(())
}

fn status_result(status: NTSTATUS) -> Result<()> {
    // These operations use synchronous handles. Require STATUS_SUCCESS, not
    // just NT_SUCCESS, so a pending or reparse status cannot pass the boundary.
    match status {
        0 => Ok(()),
        STATUS_OBJECT_NAME_COLLISION => Err(Error::OutputExists),
        other => {
            // SAFETY: this converter accepts arbitrary NTSTATUS values.
            Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(other) } as i32).into())
        }
    }
}

fn open_relative(
    parent: &File,
    name: &mut [u16],
    access: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
    security: PSECURITY_DESCRIPTOR,
) -> Result<File> {
    let len = u16::try_from(size_of_val(name))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: name.as_mut_ptr(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: security.cast(),
        SecurityQualityOfService: null(),
    };
    let mut file: HANDLE = null_mut();
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: names, parent and optional descriptor remain live through the
    // synchronous open. Reparse traversal is disabled for this one component.
    status_result(unsafe {
        NtCreateFile(
            &mut file,
            access | SYNCHRONIZE,
            &attrs,
            &mut iosb,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    })?;
    // SAFETY: successful NtCreateFile returned a fresh owned handle.
    Ok(unsafe { File::from_raw_handle(file) })
}

fn opened_parents(path: &Path) -> Result<Vec<File>> {
    let absolute = std::path::absolute(path)?;
    let mut parts = absolute.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(Error::PrivateOutputWindowsDestination);
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else {
        return Err(Error::PrivateOutputWindowsDestination);
    };
    if parts.next() != Some(Component::RootDir) {
        return Err(Error::PrivateOutputWindowsDestination);
    }
    let root = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_TRAVERSE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(format!("{}:\\", char::from(letter)))?;
    if root.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Error::PrivateOutputWindowsDestination);
    }
    require_ntfs(&root)?;
    let mut parents = vec![root];
    for part in parts {
        let Component::Normal(part) = part else {
            return Err(Error::PrivateOutputWindowsDestination);
        };
        let current = open_relative(
            parents.last().expect("drive root"),
            &mut checked_name(part)?,
            FILE_READ_ATTRIBUTES | FILE_TRAVERSE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
            null_mut(),
        )?;
        if current.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::PrivateOutputWindowsDestination);
        }
        parents.push(current);
    }
    Ok(parents)
}

fn publish_link(file: &File, name: &[u16]) -> Result<()> {
    let offset = offset_of!(FILE_LINK_INFORMATION, FileName);
    let len = size_of_val(name);
    let total = (offset + len).max(size_of::<FILE_LINK_INFORMATION>());
    let mut buffer = vec![0usize; total.div_ceil(size_of::<usize>())];
    let link = buffer.as_mut_ptr().cast::<FILE_LINK_INFORMATION>();
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: the buffer is aligned and has capacity for the C header and full
    // variable-length name. The synchronous source is live. A zero RootDirectory
    // plus a leaf-only name resolves in the source link's parent (MS-FSA
    // FileLinkInformation), and zero ReplaceIfExists requests exclusive creation.
    unsafe {
        (*link).FileNameLength = len as u32;
        name.as_ptr().copy_to_nonoverlapping(
            buffer.as_mut_ptr().cast::<u8>().add(offset).cast(),
            name.len(),
        );
        status_result(NtSetInformationFile(
            file.as_raw_handle(),
            &mut iosb,
            link.cast(),
            total as u32,
            FileLinkInformation,
        ))
    }
}

pub(crate) fn publish(path: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    // Path::file_name can discard a separator or `.`. Never publish an alias.
    if matches!(
        path.as_os_str().encode_wide().last(),
        None | Some(0x2f | 0x5c | 0x2e | 0x20)
    ) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    }
    let name = checked_name(
        path.file_name()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?,
    )?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parents = opened_parents(parent)?;
    let parent = parents.last().expect("drive root");

    // Opening the leaf without following reparse points is only an early check;
    // publication itself must succeed exclusively even if a late writer races us.
    match open_relative(
        parent,
        &mut name.clone(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN,
        0,
        null_mut(),
    ) {
        Ok(_) => return Err(Error::OutputExists),
        Err(Error::Io(err)) if err.kind() == io::ErrorKind::NotFound => (),
        Err(err) => return Err(err),
    }

    let descriptor = owner_only_descriptor()?;
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("OS randomness unavailable"))?;
    let mut stage: Vec<_> = format!(".vaelcrypt-private-{:032x}", u128::from_ne_bytes(random))
        .encode_utf16()
        .collect();
    let mut pending = open_relative(
        parent,
        &mut stage,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE,
        0,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE,
        descriptor.0,
    )?;
    verify_stage(&pending, &descriptor)?;
    write(&mut pending)?;
    pending.sync_all()?;
    // MS-FSA's close operation deletes only the link used to open the file
    // with FILE_DELETE_ON_CLOSE. It stays armed through no-replace publication.
    // No reopen, rename, or path-based cleanup is needed.
    publish_link(&pending, &name)?;
    Ok(())
}
