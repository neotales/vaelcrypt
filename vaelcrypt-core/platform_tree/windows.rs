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
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_SHARING_VIOLATION,
        },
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

#[cfg(feature = "experimental-library-output")]
use crate::private_output_windows::trusted_installer_sid;
#[cfg(feature = "experimental-library-output")]
use std::ffi::OsString;
#[cfg(feature = "experimental-library-output")]
use windows_sys::Win32::Storage::FileSystem::{FILE_LIST_DIRECTORY, FILE_SHARE_DELETE};

const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE; // never FILE_SHARE_DELETE
const INSPECT: u32 = FILE_READ_ATTRIBUTES | READ_CONTROL;
const RECALL_ON_OPEN: u32 = 0x0004_0000;
const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
const UNSAFE_ATTRIBUTES: u32 =
    FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS;

/// Held Windows TAR input root and the handles that anchor its spelling.
#[cfg(feature = "experimental-library-output")]
pub(crate) struct ArchiveRoot {
    policy: Policy,
    _parents: Vec<File>,
    pub(crate) file: File,
}

#[cfg(feature = "experimental-library-output")]
impl ArchiveRoot {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let (parent, leaf) = super::split(path)?;
        let policy = Policy::new_verified()?;
        let parents = policy.parents(parent, false)?;
        let parent = parents.last().expect("root");
        let entry =
            lookup_entry(parent, leaf)?.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let file = Self::child(&policy, parent, &entry)?;
        Ok(Self {
            policy,
            _parents: parents,
            file,
        })
    }

    pub(crate) fn open_child(&self, parent: &File, entry: &DirectoryEntry) -> Result<File> {
        Self::child(&self.policy, parent, entry)
    }

    fn child(policy: &Policy, parent: &File, entry: &DirectoryEntry) -> Result<File> {
        let leaf = super::name(entry.name.as_ref())?;
        let kind = entry.checked_kind()?;
        // Directory-list and file-read permissions use the same access bit.
        // Only request traverse on directories (it is FILE_EXECUTE on files).
        let file = open_relative(
            parent,
            &mut wide(leaf),
            FILE_GENERIC_READ
                | if kind == Kind::Directory {
                    FILE_TRAVERSE
                } else {
                    0
                },
            FILE_SHARE_READ,
            FILE_OPEN,
            options(kind),
            null_mut(),
        )?;
        inspect(&file, kind)?;
        if !same_volume(parent, &file)? {
            return Err(Error::ArchiveDestination("archive input crosses volumes"));
        }
        // Unlike the outer existing-edge walk, an enumerated directory may
        // not let untrusted principals add children or change its contents.
        policy.acl(&file, AclPolicy::Ancestor)?;
        Ok(file)
    }
}

/// A bounded directory record. Some attributes, notably RECALL_ON_OPEN,
/// can be supplied by enumeration but omitted from subsequent handle queries.
#[cfg(feature = "experimental-library-output")]
pub(crate) struct DirectoryEntry {
    pub(crate) name: String,
    attributes: u32,
}

#[cfg(feature = "experimental-library-output")]
impl DirectoryEntry {
    fn checked_kind(&self) -> io::Result<Kind> {
        if self.attributes & UNSAFE_ATTRIBUTES != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(if self.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            Kind::Directory
        } else {
            Kind::File
        })
    }
}

/// Return one entry with attributes from a held directory's kernel cursor.
#[cfg(feature = "experimental-library-output")]
pub(crate) fn next_archive_entry(
    directory: &File,
    restart: bool,
) -> io::Result<Option<DirectoryEntry>> {
    query_directory(directory, restart, None)
}

#[cfg(feature = "experimental-library-output")]
fn lookup_entry(directory: &File, leaf: &str) -> io::Result<Option<DirectoryEntry>> {
    // NT captures the filter on the first query. Every path-walk handle is
    // queried for exactly one child; archive enumeration uses different handles.
    let entry = query_directory(directory, true, Some(leaf))?;
    if entry
        .as_ref()
        .is_some_and(|found| !found.name.eq_ignore_ascii_case(leaf))
    {
        // Don't use one entry's attributes to authorize a differently named open.
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(entry)
}

#[cfg(feature = "experimental-library-output")]
fn query_directory(
    directory: &File,
    restart: bool,
    leaf: Option<&str>,
) -> io::Result<Option<DirectoryEntry>> {
    use windows_sys::{
        Wdk::Storage::FileSystem::{
            FILE_DIRECTORY_INFORMATION, FileDirectoryInformation, NtQueryDirectoryFile,
        },
        Win32::{
            Foundation::{
                RtlNtStatusToDosError, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE, UNICODE_STRING,
            },
            System::IO::IO_STATUS_BLOCK,
        },
    };
    const HEADER: usize = offset_of!(FILE_DIRECTORY_INFORMATION, FileName);
    let mut filter = leaf.map(wide).unwrap_or_default();
    let length =
        u16::try_from(size_of_val(filter.as_slice())).map_err(|_| io::ErrorKind::InvalidInput)?;
    let query = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: filter.as_mut_ptr(),
    };
    // Accepted names contain at most 255 UTF-16 units. Aligned room for the
    // complete record; request only one to avoid an unbounded directory list.
    let mut buffer = [0u64; 80];
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: directory is a live synchronous handle opened for listing.
    // The optional filter and its backing storage live through the call.
    let status = unsafe {
        NtQueryDirectoryFile(
            directory.as_raw_handle(),
            null_mut(),
            None,
            std::ptr::null(),
            &mut status_block,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            FileDirectoryInformation,
            true,
            if leaf.is_some() {
                &query
            } else {
                std::ptr::null()
            },
            restart,
        )
    };
    if status == STATUS_NO_MORE_FILES || (leaf.is_some() && status == STATUS_NO_SUCH_FILE) {
        return Ok(None);
    }
    if status != 0 {
        // SAFETY: accepts arbitrary NTSTATUS values.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    let used = status_block.Information;
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    if !(HEADER..=size_of_val(&buffer)).contains(&used) {
        return Err(invalid());
    }
    // SAFETY: the initialized storage is aligned; check both the returned
    // byte count and the name length before viewing the variable tail.
    let record = buffer.as_ptr().cast::<FILE_DIRECTORY_INFORMATION>();
    let (length, attributes) =
        unsafe { ((*record).FileNameLength as usize, (*record).FileAttributes) };
    if length == 0 || length % 2 != 0 || length > used - HEADER || length > 510 {
        return Err(invalid());
    }
    let units = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr().cast::<u8>().add(HEADER).cast::<u16>(),
            length / 2,
        )
    };
    let name = String::from_utf16(units).map_err(|_| invalid())?;
    Ok(Some(DirectoryEntry { name, attributes }))
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Id(u64, [u8; 16]);

pub(super) struct Policy {
    descriptor: LocalAllocation,
    #[cfg(feature = "experimental-library-output")]
    installer: Option<LocalAllocation>,
}

impl Policy {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            descriptor: owner_only_descriptor().map_err(as_io)?,
            #[cfg(feature = "experimental-library-output")]
            installer: None,
        })
    }

    #[cfg(feature = "experimental-library-output")]
    pub(super) fn new_verified() -> io::Result<Self> {
        let mut policy = Self::new()?;
        policy.installer = Some(trusted_installer_sid().map_err(as_io)?);
        Ok(policy)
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
        let edge_policy = self.edge_policy();
        let access = INSPECT | FILE_TRAVERSE;
        #[cfg(feature = "experimental-library-output")]
        let access = if edge_policy == AclPolicy::ExistingEdge {
            access | FILE_LIST_DIRECTORY
        } else {
            access
        };
        let (root, parts) = open_drive(&absolute, access, SHARE)?;
        let root_id = id(&root)?;
        self.acl(&root, edge_policy)?;
        let mut parents = vec![root];
        for part in parts {
            let Component::Normal(part) = part else {
                return Err(invalid);
            };
            let parent = parents.last().expect("root");
            let leaf = super::name(part)?;
            #[cfg(feature = "experimental-library-output")]
            let next = if edge_policy == AclPolicy::ExistingEdge {
                open_listed_directory(parent, leaf)?
            } else {
                open_dir(parent, leaf)?
            };
            #[cfg(not(feature = "experimental-library-output"))]
            let next = open_dir(parent, leaf)?;
            if root_id.0 != id(&next)?.0 {
                return Err(Error::ArchiveDestination("unexpected volume crossing"));
            }
            self.acl(&next, edge_policy)?;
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
            self.descriptor.0,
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

    #[cfg(feature = "experimental-library-output")]
    pub(super) fn require_private_parent(&self, file: &File) -> Result<()> {
        inspect(file, Kind::Directory)?;
        self.acl(file, AclPolicy::PrivateParent)
    }

    #[cfg(feature = "experimental-library-output")]
    pub(super) fn create_library_dir(&self, parent: &File, leaf: &str) -> Result<File> {
        self.acl(parent, AclPolicy::Ancestor)?;
        // Permanent empty library edges are not rollback stages. Omit DELETE
        // so we can retain them and independently re-open the reviewed chain
        // without needing to share deletes on either handle.
        open_relative(
            parent,
            &mut wide(leaf),
            INSPECT | FILE_TRAVERSE | FILE_LIST_DIRECTORY,
            SHARE,
            FILE_CREATE,
            FILE_DIRECTORY_FILE,
            self.descriptor.0,
        )
        .map_err(|error| match error {
            Error::OutputExists => error,
            other => Error::ArchiveDestinationIo(as_io(other)),
        })
    }

    fn edge_policy(&self) -> AclPolicy {
        #[cfg(feature = "experimental-library-output")]
        if self.installer.is_some() {
            return AclPolicy::ExistingEdge;
        }
        AclPolicy::Ancestor
    }

    fn acl(&self, file: &File, policy: AclPolicy) -> Result<()> {
        let deny = || Error::ArchiveDestination("destination or source directory ACL is unsafe");
        let mut descriptor = LocalAllocation(null_mut());
        let (mut expected, mut owner, mut acl) = (null_mut(), null_mut(), null_mut());
        // SAFETY: security descriptors returned by Windows own the SID and ACL
        // memory, and are retained for all uses of those borrowed pointers.
        unsafe {
            if GetSecurityDescriptorOwner(self.descriptor.0, &mut expected, null_mut()) == 0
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
            let trusted = |sid| {
                #[cfg(feature = "experimental-library-output")]
                if self
                    .installer
                    .as_ref()
                    .is_some_and(|installer| EqualSid(installer.0, sid) != 0)
                {
                    return true;
                }
                current(sid) || EqualSid(system, sid) != 0 || EqualSid(admins, sid) != 0
            };
            let private_owner = matches!(policy, AclPolicy::NewObject | AclPolicy::PrivateParent);
            if (private_owner && !current(owner)) || (!private_owner && !trusted(owner)) {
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
                    #[cfg(feature = "experimental-library-output")]
                    AclPolicy::ExistingEdge => {
                        // Add-file/add-directory only permit new siblings on
                        // this directory. Neither can replace a pinned existing
                        // child without DELETE / DELETE_CHILD, nor change its
                        // owner, DACL, attributes, or extended attributes.
                        // Do not use this rule to authorize creation.
                        trusted(sid)
                            || ace.Mask & !(READ_ONLY | FILE_WRITE_DATA | FILE_APPEND_DATA) == 0
                    }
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
    #[cfg(feature = "experimental-library-output")]
    ExistingEdge,
    PrivateParent,
    NewObject,
}

fn open_drive(path: &Path, access: u32, share: u32) -> Result<(File, std::path::Components<'_>)> {
    let (root, parts) = open_drive_directory(path, access, share)?;
    require_ntfs(&root)
        .map_err(|_| Error::ArchiveUnsupported("a fixed local NTFS volume is required"))?;
    Ok((root, parts))
}

fn open_drive_directory(
    path: &Path,
    access: u32,
    share: u32,
) -> Result<(File, std::path::Components<'_>)> {
    let invalid = Error::ArchiveDestination("expected an ordinary absolute drive path");
    let mut parts = path.components();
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
        .access_mode(access)
        .share_mode(share)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(format!("{}:\\", char::from(letter)))?;
    inspect(&root, Kind::Directory)?;
    Ok((root, parts))
}

#[cfg(feature = "experimental-library-output")]
const VOLUME_ROOT_LEN: usize = r"\\?\Volume{00000000-0000-0000-0000-000000000000}\".len();

#[cfg(feature = "experimental-library-output")]
fn volume_guid(file: &File, require_root: bool) -> io::Result<[u16; VOLUME_ROOT_LEN]> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_OPENED, GetFinalPathNameByHandleW, VOLUME_NAME_GUID,
    };
    const FLAGS: u32 = FILE_NAME_OPENED | VOLUME_NAME_GUID;
    let query = |buffer: &mut [u16]| -> io::Result<usize> {
        // SAFETY: live handle and a real writable UTF-16 output buffer.
        let written = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                FLAGS,
            )
        };
        if written == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(written as usize)
        }
    };
    let mut short = [0; 260];
    let mut len = query(&mut short)?;
    let mut long;
    let buffer: &[u16] = if len >= short.len() {
        if len > 32_768 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        long = vec![0; len];
        len = query(&mut long)?;
        &long
    } else {
        &short
    };
    if len >= buffer.len() || len < VOLUME_ROOT_LEN || (require_root && len != VOLUME_ROOT_LEN) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // VOLUME_NAME_GUID is an OS volume identifier, not an NTFS serial
    // number or a drive letter. Normalize its ASCII spelling for comparison.
    let mut prefix = [0; VOLUME_ROOT_LEN];
    prefix.copy_from_slice(&buffer[..VOLUME_ROOT_LEN]);
    for unit in &mut prefix {
        *unit = u16::from(
            u8::try_from(*unit)
                .map_err(|_| io::ErrorKind::InvalidData)?
                .to_ascii_uppercase(),
        );
    }
    if !prefix.starts_with(&r"\\?\VOLUME{".encode_utf16().collect::<Vec<_>>())
        || !prefix.ends_with(&[b'}' as u16, b'\\' as u16])
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(prefix)
}

/// A verified confinement to a fixed local non-NTFS volume. This is not
/// approval to publish on that volume or evidence that the library is absent.
#[cfg(feature = "experimental-library-output")]
pub struct WindowsLibraryVolume {
    _root: File,
    guid: [u16; VOLUME_ROOT_LEN],
    location: ReviewedWindowsPath,
}

#[cfg(feature = "experimental-library-output")]
impl WindowsLibraryVolume {
    /// Revalidate a held proof (`self`) against a fresh proof (`current`),
    /// using the volume GUID, not a drive letter. If the held proof includes
    /// an obstruction, the current proof must match its held file and parent.
    /// Returns `Ok(false)` on a mismatch or an I/O error if identity evidence
    /// cannot be obtained. A held proof without an obstruction only requires
    /// the same volume; this is not symmetric equality.
    pub fn same_as(&self, current: &Self) -> io::Result<bool> {
        if self.guid != current.guid {
            return Ok(false);
        }
        // An obstruction that was reviewed must remain the held object.
        // Full object IDs are required for this more specific assertion.
        match self.obstruction() {
            Some((ancestor, next, file)) => current.matches_obstruction(ancestor, next, file),
            None => Ok(true),
        }
    }

    /// Compare a previously held obstruction and its parent with this walk.
    /// Returns an error rather than guessing identity on a filesystem that
    /// cannot supply full file IDs.
    pub fn matches_obstruction(
        &self,
        parent: &File,
        name: &std::ffi::OsStr,
        file: &File,
    ) -> io::Result<bool> {
        let Some((actual_parent, actual_name, actual_file)) = self.obstruction() else {
            return Ok(false);
        };
        Ok(name == actual_name
            && self.contains(parent)?
            && self.contains(file)?
            && id(parent)? == id(actual_parent)?
            && id(file)? == id(actual_file)?)
    }

    fn obstruction(&self) -> Option<(&File, &std::ffi::OsStr, &File)> {
        match &self.location {
            ReviewedWindowsPath::Obstructed {
                ancestor,
                next,
                file,
            } => Some((ancestor, next, file)),
            _ => None,
        }
    }

    /// Check an actual held object against this confined volume.
    pub fn contains(&self, file: &File) -> io::Result<bool> {
        Ok(self.guid == volume_guid(file, false)?)
    }
}

/// Prove the complete existing prefix of an ordinary drive path is confined to
/// a fixed local FAT, exFAT, or ReFS volume. Linked, remote, offline, unknown
/// and unreadable paths are errors, never interpreted as a separate volume.
#[cfg(feature = "experimental-library-output")]
pub fn review_windows_library_volume(path: &Path) -> Result<WindowsLibraryVolume> {
    use windows_sys::Win32::{
        Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationByHandleW},
        System::WindowsProgramming::DRIVE_FIXED,
    };
    const ACCESS: u32 = FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY | FILE_TRAVERSE;
    let (root, parts) = open_drive_directory(path, ACCESS, SHARE | FILE_SHARE_DELETE)?;
    let guid = volume_guid(&root, true)?;
    let mut volume = [0; VOLUME_ROOT_LEN + 1];
    volume[..VOLUME_ROOT_LEN].copy_from_slice(&guid);
    let mut filesystem = [0u16; 32];
    // SAFETY: live root and writable name buffer. The GUID path has a NUL
    // terminator and denotes the actual local volume, not a mapped share.
    if unsafe {
        GetDriveTypeW(volume.as_ptr()) != DRIVE_FIXED
            || GetVolumeInformationByHandleW(
                root.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                filesystem.as_mut_ptr(),
                filesystem.len() as u32,
            ) == 0
    } {
        return Err(Error::ArchiveUnsupported(
            "cannot attest the library volume",
        ));
    }
    let name = String::from_utf16_lossy(filesystem.split(|&c| c == 0).next().unwrap_or_default());
    if !matches!(name.as_str(), "FAT" | "FAT32" | "exFAT" | "ReFS") {
        return Err(Error::ArchiveUnsupported(
            "cannot attest a separate non-NTFS library volume",
        ));
    }
    // The volume proof alone does not authorize any output there. Keep
    // the observed location as an additional witness for obstructions.
    let location = review_components(root.try_clone()?, parts, ACCESS, SHARE, |file| {
        Ok(volume_guid(file, false)? == guid)
    })?;
    Ok(WindowsLibraryVolume {
        _root: root,
        guid,
        location,
    })
}

/// Result of a read-only native review. Owns live handles, but does not attest
/// ACL trust or confer publication authority.
#[cfg(feature = "experimental-library-output")]
pub enum ReviewedWindowsPath {
    /// The requested directory was opened without following reparse points.
    Directory(File),
    /// A single missing edge, relative to the last opened directory.
    Missing { ancestor: File, next: OsString },
    /// A regular file obstructs the walk; both file and parent are held.
    Obstructed {
        ancestor: File,
        next: OsString,
        file: File,
    },
}

/// Locate a library or selected parent without following reparse points,
/// crossing volumes, or treating uninspectable components as absent.
/// Review handles share deletion; revalidate identity when acquiring a job.
#[cfg(feature = "experimental-library-output")]
pub fn review_windows_path(path: &Path) -> Result<ReviewedWindowsPath> {
    const ACCESS: u32 = INSPECT | FILE_TRAVERSE | FILE_LIST_DIRECTORY;
    const REVIEW_SHARE: u32 = SHARE | FILE_SHARE_DELETE;
    let (root, parts) = open_drive(path, ACCESS, REVIEW_SHARE)?;
    let volume = id(&root)?.0;
    review_components(root, parts, ACCESS, REVIEW_SHARE, |file| {
        Ok(id(file)?.0 == volume)
    })
}

#[cfg(feature = "experimental-library-output")]
fn review_components(
    root: File,
    parts: std::path::Components<'_>,
    access: u32,
    share: u32,
    same_volume: impl Fn(&File) -> Result<bool>,
) -> Result<ReviewedWindowsPath> {
    // Validate the entire spelling before calling a prefix conclusively absent.
    let names = parts
        .map(|part| match part {
            Component::Normal(leaf) => super::name(leaf).map_err(Error::ArchiveDestinationIo),
            _ => Err(Error::ArchiveDestination("unsafe review path")),
        })
        .collect::<Result<Vec<_>>>()?;
    let mut held = vec![root];
    for name in names {
        let parent = held.last().expect("root");
        let Some(entry) = lookup_entry(parent, name)? else {
            return Ok(ReviewedWindowsPath::Missing {
                ancestor: held.pop().expect("root"),
                next: name.into(),
            });
        };
        let kind = entry.checked_kind()?;
        let opened = open_relative(
            parent,
            &mut wide(&entry.name),
            if kind == Kind::Directory {
                access
            } else {
                FILE_READ_ATTRIBUTES
            },
            share,
            FILE_OPEN,
            options(kind),
            null_mut(),
        )?;
        inspect(&opened, kind)?;
        if !same_volume(&opened)? {
            return Err(Error::ArchiveDestination("unexpected volume crossing"));
        }
        if kind == Kind::Directory {
            held.push(opened);
        } else {
            return Ok(ReviewedWindowsPath::Obstructed {
                ancestor: held.pop().expect("root"),
                next: name.into(),
                file: opened,
            });
        }
    }
    Ok(ReviewedWindowsPath::Directory(held.pop().expect("root")))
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
    if attributes & UNSAFE_ATTRIBUTES != 0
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

/// Query a live file or directory's volume serial and full 128-bit NTFS file ID.
/// Compare only while holding both objects; IDs may be reused after deletion.
#[cfg(feature = "experimental-library-output")]
pub fn windows_file_identity(file: &File) -> io::Result<(u64, [u8; 16])> {
    let Id(volume, id) = id(file)?;
    Ok((volume, id))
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

#[cfg(feature = "experimental-library-output")]
pub(super) fn open_listed_directory(parent: &File, leaf: &str) -> Result<File> {
    let entry =
        lookup_entry(parent, leaf)?.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    if entry.checked_kind()? != Kind::Directory {
        return Err(Error::ArchiveDestination(
            "an ancestor is not an ordinary directory",
        ));
    }
    let next = open(
        parent,
        &entry.name,
        INSPECT | FILE_TRAVERSE | FILE_LIST_DIRECTORY,
        FILE_DIRECTORY_FILE,
    )?;
    inspect(&next, Kind::Directory)?;
    Ok(next)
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
        Err(Error::Io(err)) if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => {
            Ok(true)
        }
        Err(Error::Io(err)) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(as_io(err)),
    }
}

#[cfg(feature = "experimental-archive-output")]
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

#[cfg(feature = "experimental-archive-output")]
pub(super) fn remove_child(parent: &File, leaf: &str, kind: Kind, expected: Id) -> io::Result<()> {
    let child = open(parent, leaf, FILE_READ_ATTRIBUTES | DELETE, options(kind))?;
    inspect(&child, kind)?;
    if id(&child)? != expected {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    disposition(&child)
}

#[cfg(feature = "experimental-archive-output")]
pub(super) fn remove_root(root: &File, _: &File, _: &str) -> io::Result<()> {
    disposition(root)
}

#[cfg(feature = "experimental-library-output")]
pub(super) fn remove_file(file: &File, _: &File, _: &str) -> io::Result<()> {
    disposition(file)
}

#[cfg(feature = "experimental-library-output")]
pub(super) fn require_library_filesystem(_: &File) -> Result<()> {
    // The enclosing chain already checked the volume root and rejected any
    // crossing to a different volume, both at acquisition and on recheck.
    Ok(())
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
        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
            if matches!(exists(parent, &String::from_utf16_lossy(&target)), Ok(true)) =>
        {
            Err(io::ErrorKind::AlreadyExists.into())
        }
        _ => Err(error),
    }
}

#[cfg(feature = "experimental-archive-output")]
pub(super) fn sync_directory(_: &File) -> io::Result<()> {
    // Files have been flushed. NTFS parent durability is not asserted.
    Ok(())
}

pub(super) fn sync_published_parent(_: &File) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
