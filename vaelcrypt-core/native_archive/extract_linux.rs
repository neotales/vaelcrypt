//! Linux extraction backend.
//!
//! Every filesystem operation is relative to an `O_DIRECTORY | O_NOFOLLOW` handle. The
//! destination is a fresh `0700` staging directory in a private parent; it is published with
//! `renameat2(RENAME_NOREPLACE)` only after the full zstd/underlying stream has been consumed.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rand_core::{OsRng, RngCore};
use rustix::fs::{self, AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use rustix::process::geteuid;

use super::super::error::ArchiveError;
use super::super::path::{check_component, collision_key, validate_archive_path};
use super::{ExtractOptions, ExtractSummary};
use crate::{ProgressEvent, progress::Progress};

const BLOCK: u64 = 512;

fn extract<R: Read>(
    reader: R,
    stage: &Stage,
    options: &ExtractOptions,
    progress: &mut Progress<'_>,
    check_deadline: impl Fn() -> Result<(), ArchiveError>,
) -> Result<ExtractSummary, ArchiveError> {
    let mut decoder = zstd::Decoder::new(reader)?.single_frame();
    decoder.window_log_max(options.max_window_log)?;
    let mut archive = tar::Archive::new(decoder);

    let mut summary = ExtractSummary::default();
    let mut seen = Seen::default();
    let mut pending = Pending::default();
    let mut metadata_used = 0u64;

    {
        let entries = archive.entries()?.raw(true);
        for entry in entries {
            check_deadline()?;
            let mut entry = entry?;
            metadata_used = add_metadata(metadata_used, BLOCK, options)?;

            let entry_type = entry.header().entry_type();
            if entry_type.is_gnu_longname() {
                let payload = read_extension(&mut entry, options, &mut metadata_used)?;
                let path = parse_gnu_long_name(&payload, options)?;
                pending.set_path(path)?;
            } else if entry_type.is_pax_local_extensions() {
                let payload = read_extension(&mut entry, options, &mut metadata_used)?;
                parse_pax(&payload, &mut pending, options)?;
            } else if entry_type.is_gnu_longlink()
                || entry_type.is_pax_global_extensions()
                || entry_type.is_gnu_sparse()
            {
                return Err(ArchiveError::UnsupportedEntry {
                    path: display_header_path(&entry),
                    kind: entry_type_name(entry_type),
                });
            } else if entry_type.is_dir() {
                check_entry_limit(&summary, options)?;
                let path = effective_path(&entry, &mut pending, options)?;
                if entry.size() != 0 || pending.size.unwrap_or(0) != 0 {
                    return Err(ArchiveError::Malformed {
                        path: display_path(&path),
                        reason: "directory entry carries data",
                    });
                }
                ensure_parents(stage, &mut seen, &path, options)?;
                seen.reserve(&path, NodeKind::Directory, options)?;
                stage.create_dir(&path)?;
                pending.clear();

                summary.entries += 1;
                summary.directories += 1;
            } else if entry_type.is_file() {
                check_entry_limit(&summary, options)?;
                let size = entry.size();
                if let Some(pax_size) = pending.size
                    && pax_size != size
                {
                    return Err(ArchiveError::Malformed {
                        path: display_header_path(&entry),
                        reason: "PAX size disagrees with the tar header",
                    });
                }
                let total = summary
                    .bytes
                    .checked_add(size)
                    .ok_or(ArchiveError::LimitExceeded("archive size overflow"))?;
                if total > options.max_total_bytes {
                    return Err(ArchiveError::LimitExceeded(
                        "archive expands past the file byte limit",
                    ));
                }
                let padding = padding(size);
                metadata_used = add_metadata(metadata_used, padding, options)?;

                let path = effective_path(&entry, &mut pending, options)?;
                ensure_parents(stage, &mut seen, &path, options)?;
                seen.reserve(&path, NodeKind::File, options)?;

                let mut file = stage.create_file(&path)?;
                let copied = copy_exact(&mut entry, &mut file, size, progress, &check_deadline)?;
                drop(file);
                if copied != size {
                    return Err(ArchiveError::Malformed {
                        path: display_path(&path),
                        reason: "entry data length does not match header size",
                    });
                }
                pending.clear();

                summary.entries += 1;
                summary.files += 1;
                summary.bytes = total;
            } else {
                return Err(ArchiveError::UnsupportedEntry {
                    path: display_header_path(&entry),
                    kind: entry_type_name(entry_type),
                });
            }
        }
    }

    if pending.path.is_some() || pending.size.is_some() {
        return Err(ArchiveError::Malformed {
            path: "<extension>".to_owned(),
            reason: "extension header has no following member",
        });
    }

    // tar stops at the first zero header. Consume and verify the rest of the decoded frame:
    // a second zero block, any record padding, and nothing non-zero.
    progress.phase(ProgressEvent::Finalizing);
    metadata_used = add_metadata(metadata_used, BLOCK, options)?;
    let mut decoder = archive.into_inner();
    consume_tar_trailer(&mut decoder, options, &mut metadata_used)?;

    // A normal decoder read through EOF above also checks the frame epilogue.
    // Read its buffered input, not the original reader: it may already hold
    // bytes past the frame. This also drives age through its final EOF check.
    let mut inner = decoder.into_inner();
    let mut one = [0u8; 1];
    match inner.read(&mut one)? {
        0 => {}
        _ => {
            return Err(ArchiveError::Malformed {
                path: "<stream>".to_owned(),
                reason: "trailing bytes after the zstd frame",
            });
        }
    }

    check_deadline()?;
    Ok(summary)
}

fn check_entry_limit(
    summary: &ExtractSummary,
    options: &ExtractOptions,
) -> Result<(), ArchiveError> {
    if summary.entries >= options.max_entries as u64 {
        return Err(ArchiveError::LimitExceeded("too many entries"));
    }
    Ok(())
}

fn effective_path(
    entry: &tar::Entry<'_, impl Read>,
    pending: &mut Pending,
    options: &ExtractOptions,
) -> Result<PathBuf, ArchiveError> {
    let raw = match pending.path.take() {
        Some(path) => path,
        None => entry.header().path_bytes().into_owned(),
    };
    validate_entry_path(&raw, options)
}

fn validate_entry_path(raw: &[u8], options: &ExtractOptions) -> Result<PathBuf, ArchiveError> {
    if raw.len() > options.max_path_bytes {
        return Err(ArchiveError::LimitExceeded("path is too long"));
    }
    let path = validate_archive_path(raw)?;
    if path.components().count() > options.max_path_depth {
        return Err(ArchiveError::LimitExceeded("path has too many components"));
    }
    Ok(path)
}

fn read_extension<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    options: &ExtractOptions,
    metadata_used: &mut u64,
) -> Result<Vec<u8>, ArchiveError> {
    let size = entry.size();
    if size > options.max_extension_bytes {
        return Err(ArchiveError::LimitExceeded(
            "extension payload is too large",
        ));
    }
    let cost = size
        .checked_add(padding(size))
        .ok_or(ArchiveError::LimitExceeded("extension size overflow"))?;
    *metadata_used = add_metadata(*metadata_used, cost, options)?;

    let capacity = usize::try_from(size)
        .map_err(|_| ArchiveError::LimitExceeded("extension size does not fit memory"))?;
    let mut payload = Vec::with_capacity(capacity);
    entry.read_to_end(&mut payload)?;
    if payload.len() as u64 != size {
        return Err(ArchiveError::Malformed {
            path: "<extension>".to_owned(),
            reason: "extension data length does not match header size",
        });
    }
    Ok(payload)
}

fn parse_gnu_long_name(payload: &[u8], options: &ExtractOptions) -> Result<Vec<u8>, ArchiveError> {
    let path = payload.strip_suffix(&[0]).unwrap_or(payload);
    if path.contains(&0) {
        return Err(ArchiveError::Malformed {
            path: "<long-name>".to_owned(),
            reason: "NUL byte inside GNU long name",
        });
    }
    validate_entry_path(path, options)?;
    Ok(path.to_vec())
}

fn parse_pax(
    payload: &[u8],
    pending: &mut Pending,
    options: &ExtractOptions,
) -> Result<(), ArchiveError> {
    let mut rest = payload;
    while !rest.is_empty() {
        let space =
            rest.iter()
                .position(|byte| *byte == b' ')
                .ok_or_else(|| ArchiveError::Malformed {
                    path: "<pax>".to_owned(),
                    reason: "PAX record has no length separator",
                })?;
        let length_text =
            std::str::from_utf8(&rest[..space]).map_err(|_| ArchiveError::Malformed {
                path: "<pax>".to_owned(),
                reason: "PAX record length is not ASCII",
            })?;
        let length: usize = length_text.parse().map_err(|_| ArchiveError::Malformed {
            path: "<pax>".to_owned(),
            reason: "PAX record length is not an integer",
        })?;
        if length == 0 || length > rest.len() || length <= space + 2 {
            return Err(ArchiveError::Malformed {
                path: "<pax>".to_owned(),
                reason: "PAX record length is out of range",
            });
        }
        let record = &rest[..length];
        if record.last() != Some(&b'\n') {
            return Err(ArchiveError::Malformed {
                path: "<pax>".to_owned(),
                reason: "PAX record is not newline terminated",
            });
        }
        let body = &record[space + 1..length - 1];
        let equals =
            body.iter()
                .position(|byte| *byte == b'=')
                .ok_or_else(|| ArchiveError::Malformed {
                    path: "<pax>".to_owned(),
                    reason: "PAX record has no key/value separator",
                })?;
        let key = &body[..equals];
        let value = &body[equals + 1..];

        if key == b"path" {
            validate_entry_path(value, options)?;
            if pending.path.is_some() {
                return Err(ArchiveError::Malformed {
                    path: "<pax>".to_owned(),
                    reason: "duplicate PAX path",
                });
            }
            pending.path = Some(value.to_vec());
        } else if key == b"size" {
            let text = std::str::from_utf8(value).map_err(|_| ArchiveError::Malformed {
                path: "<pax>".to_owned(),
                reason: "PAX size is not ASCII",
            })?;
            let size: u64 = text.parse().map_err(|_| ArchiveError::Malformed {
                path: "<pax>".to_owned(),
                reason: "PAX size is not an integer",
            })?;
            if pending.size.replace(size).is_some() {
                return Err(ArchiveError::Malformed {
                    path: "<pax>".to_owned(),
                    reason: "duplicate PAX size",
                });
            }
        } else if key.starts_with(b"GNU.sparse.") {
            return Err(ArchiveError::UnsupportedEntry {
                path: "<pax>".to_owned(),
                kind: "sparse file",
            });
        }

        rest = &rest[length..];
    }
    Ok(())
}

fn consume_tar_trailer<R: Read>(
    decoder: &mut R,
    options: &ExtractOptions,
    metadata_used: &mut u64,
) -> Result<(), ArchiveError> {
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let read = decoder.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > options.max_trailer_bytes {
            return Err(ArchiveError::LimitExceeded("tar trailer is too large"));
        }
        if buffer[..read].iter().any(|byte| *byte != 0) {
            return Err(ArchiveError::Malformed {
                path: "<trailer>".to_owned(),
                reason: "non-zero data after the tar terminator",
            });
        }
    }
    *metadata_used = add_metadata(*metadata_used, total, options)?;
    if total < BLOCK {
        return Err(ArchiveError::Malformed {
            path: "<trailer>".to_owned(),
            reason: "missing second zero block after the tar terminator",
        });
    }
    Ok(())
}

fn add_metadata(used: u64, addition: u64, options: &ExtractOptions) -> Result<u64, ArchiveError> {
    let total = used
        .checked_add(addition)
        .ok_or(ArchiveError::LimitExceeded("metadata size overflow"))?;
    if total > options.max_metadata_bytes {
        return Err(ArchiveError::LimitExceeded("metadata budget exceeded"));
    }
    Ok(total)
}

fn padding(size: u64) -> u64 {
    (BLOCK - size % BLOCK) % BLOCK
}

fn copy_exact<R: Read, W: io::Write>(
    reader: &mut R,
    writer: &mut W,
    size: u64,
    progress: &mut Progress<'_>,
    check_deadline: impl Fn() -> Result<(), ArchiveError>,
) -> Result<u64, ArchiveError> {
    let mut remaining = size;
    let mut buffer = [0u8; 64 * 1024];
    while remaining > 0 {
        check_deadline()?;
        let max = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = reader.read(&mut buffer[..max])?;
        if read == 0 {
            return Err(ArchiveError::Malformed {
                path: "<file>".to_owned(),
                reason: "entry data ended before its declared size",
            });
        }
        writer.write_all(&buffer[..read]).map_err(destination_io)?;
        progress.advance(read);
        remaining -= read as u64;
    }
    Ok(size)
}

fn display_header_path<R: Read>(entry: &tar::Entry<'_, R>) -> String {
    String::from_utf8_lossy(&entry.header().path_bytes())
        .escape_debug()
        .to_string()
}

fn display_path(path: &Path) -> String {
    path.to_string_lossy().escape_debug().to_string()
}

fn entry_type_name(entry_type: tar::EntryType) -> &'static str {
    match entry_type {
        tar::EntryType::Regular => "regular file",
        tar::EntryType::Link => "hard link",
        tar::EntryType::Symlink => "symbolic link",
        tar::EntryType::Char => "character device",
        tar::EntryType::Block => "block device",
        tar::EntryType::Directory => "directory",
        tar::EntryType::Fifo => "FIFO",
        tar::EntryType::Continuous => "contiguous file",
        tar::EntryType::GNULongName => "GNU long name",
        tar::EntryType::GNULongLink => "GNU long link",
        tar::EntryType::GNUSparse => "GNU sparse file",
        tar::EntryType::XGlobalHeader => "pax global header",
        tar::EntryType::XHeader => "pax extended header",
        _ => "unknown",
    }
}

#[derive(Default)]
struct Pending {
    path: Option<Vec<u8>>,
    size: Option<u64>,
}

impl Pending {
    fn set_path(&mut self, path: Vec<u8>) -> Result<(), ArchiveError> {
        if self.path.is_some() {
            return Err(ArchiveError::Malformed {
                path: "<extension>".to_owned(),
                reason: "duplicate path extension",
            });
        }
        self.path = Some(path);
        Ok(())
    }

    fn clear(&mut self) {
        self.path = None;
        self.size = None;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    File,
    Directory,
}

#[derive(Default)]
struct Seen {
    nodes: HashMap<PathBuf, NodeKind>,
    folded: HashSet<String>,
    directories: usize,
}

impl Seen {
    fn reserve(
        &mut self,
        path: &Path,
        kind: NodeKind,
        options: &ExtractOptions,
    ) -> Result<(), ArchiveError> {
        if self.nodes.contains_key(path) {
            return Err(ArchiveError::PathConflict {
                path: display_path(path),
            });
        }
        let folded = collision_key(path);
        if !self.folded.insert(folded) {
            return Err(ArchiveError::PathConflict {
                path: display_path(path),
            });
        }
        for ancestor in path.ancestors().skip(1) {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            if self.nodes.get(ancestor) == Some(&NodeKind::File) {
                return Err(ArchiveError::PathConflict {
                    path: display_path(path),
                });
            }
            if !self.nodes.contains_key(ancestor) && self.folded.contains(&collision_key(ancestor))
            {
                return Err(ArchiveError::PathConflict {
                    path: display_path(path),
                });
            }
        }
        self.nodes.insert(path.to_owned(), kind);
        if kind == NodeKind::Directory {
            self.directories += 1;
            if self.directories > options.max_directories {
                return Err(ArchiveError::LimitExceeded("too many directories"));
            }
        }
        Ok(())
    }
}

fn ensure_parents(
    stage: &Stage,
    seen: &mut Seen,
    path: &Path,
    options: &ExtractOptions,
) -> Result<(), ArchiveError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let mut prefix = PathBuf::new();
    for component in parent.components() {
        let Component::Normal(name) = component else {
            return Err(ArchiveError::UnsafePath {
                path: display_path(path),
                reason: "non-normal parent component",
            });
        };
        prefix.push(name);
        match seen.nodes.get(&prefix) {
            Some(NodeKind::File) => {
                return Err(ArchiveError::PathConflict {
                    path: display_path(&prefix),
                });
            }
            Some(NodeKind::Directory) => {}
            None => {
                seen.reserve(&prefix, NodeKind::Directory, options)?;
                stage.create_dir(&prefix)?;
            }
        }
    }
    Ok(())
}

struct Stage {
    parent: OwnedFd,
    root: OwnedFd,
    stage_name: CString,
    dest_name: CString,
    active: bool,
}

/// A checked, vacant destination with its parent held open across unlock.
pub(in crate::native_archive) struct Destination {
    parent: OwnedFd,
    dest_name: CString,
}

impl Destination {
    /// Check the namespace and initial vacancy without creating anything.
    pub(in crate::native_archive) fn open(dest: &Path) -> Result<Self, ArchiveError> {
        let (parent, dest_name) = open_destination_parent(dest)?;

        let stat = fs::fstat(&parent).map_err(destination_io)?;
        if stat.st_mode & 0o077 != 0 {
            return Err(ArchiveError::UnsafeDestination {
                path: dest.to_path_buf(),
                reason: "parent must be private (no group or other access; use mode 0700)",
            });
        }
        if stat.st_uid != geteuid().as_raw() {
            return Err(ArchiveError::UnsafeDestination {
                path: dest.to_path_buf(),
                reason: "destination parent is not owned by the effective user",
            });
        }

        match fs::statat(&parent, &dest_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {
                return Err(ArchiveError::OutputExists {
                    path: dest.to_path_buf(),
                });
            }
            Err(Errno::NOENT) => {}
            Err(err) => return Err(destination_io(err)),
        }
        Ok(Self { parent, dest_name })
    }

    /// Stage privately; publish only after TAR, zstd and the underlying reader reach verified EOF.
    pub(in crate::native_archive) fn extract(
        self,
        reader: impl Read,
        options: &ExtractOptions,
        progress: &mut Progress<'_>,
        check_deadline: impl Fn() -> Result<(), ArchiveError>,
    ) -> Result<ExtractSummary, ArchiveError> {
        check_deadline()?;
        let mut stage = Stage::new(self)?;
        let result = extract(reader, &stage, options, progress, check_deadline)
            .and_then(|summary| stage.publish().map(|()| summary));
        match result {
            Ok(summary) => Ok(summary),
            Err(primary) => Err(with_cleanup(primary, stage.cleanup())),
        }
    }
}

impl Stage {
    fn new(Destination { parent, dest_name }: Destination) -> Result<Self, ArchiveError> {
        for _ in 0..64 {
            let mut random = [0; 16];
            OsRng
                .try_fill_bytes(&mut random)
                .map_err(|_| destination_io(io::Error::other("staging randomness unavailable")))?;
            let candidate = format!(".vaelcrypt-stage-{:032x}", u128::from_ne_bytes(random));
            let candidate = CString::new(candidate).map_err(|_| ArchiveError::Malformed {
                path: "<stage>".to_owned(),
                reason: "invalid staging name",
            })?;
            if candidate
                .to_bytes()
                .eq_ignore_ascii_case(dest_name.to_bytes())
            {
                continue;
            }
            match fs::mkdirat(&parent, &candidate, Mode::RWXU) {
                Ok(()) => {
                    let root = open_new_dir(&parent, &candidate).map_err(|primary| {
                        with_cleanup(
                            primary,
                            fs::unlinkat(&parent, &candidate, AtFlags::REMOVEDIR),
                        )
                    })?;
                    return Ok(Self {
                        parent,
                        root,
                        stage_name: candidate,
                        dest_name,
                        active: true,
                    });
                }
                Err(Errno::EXIST) => continue,
                Err(err) => return Err(destination_io(err)),
            }
        }
        Err(destination_io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique staging directory",
        )))
    }

    fn create_dir(&self, path: &Path) -> Result<(), ArchiveError> {
        let (parent, name) = self.open_parent(path)?;
        match fs::mkdirat(&parent, &name, Mode::RWXU) {
            Ok(()) => {}
            Err(Errno::EXIST) => {
                return Err(ArchiveError::PathConflict {
                    path: display_path(path),
                });
            }
            Err(err) => return Err(destination_io(err)),
        }
        open_new_dir(&parent, std::ffi::OsStr::new(&name))?;
        Ok(())
    }

    fn create_file(&self, path: &Path) -> Result<File, ArchiveError> {
        let (parent, name) = self.open_parent(path)?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match fs::openat(&parent, &name, flags, Mode::from_bits_truncate(0o600)) {
            Ok(fd) => fd,
            Err(Errno::EXIST) => {
                return Err(ArchiveError::PathConflict {
                    path: display_path(path),
                });
            }
            Err(err) => return Err(destination_io(err)),
        };
        fs::fchmod(&fd, Mode::from_bits_truncate(0o600)).map_err(destination_io)?;
        Ok(File::from(fd))
    }

    fn open_parent(&self, path: &Path) -> Result<(OwnedFd, String), ArchiveError> {
        let parent = path.parent().unwrap_or(Path::new(""));
        let name = path.file_name().ok_or_else(|| ArchiveError::UnsafePath {
            path: display_path(path),
            reason: "missing final component",
        })?;
        let name = name.to_str().ok_or_else(|| ArchiveError::UnsafePath {
            path: display_path(path),
            reason: "non-UTF-8 path component",
        })?;
        let mut fd = self.root.try_clone().map_err(destination_io)?;
        for component in parent.components() {
            let Component::Normal(name) = component else {
                return Err(ArchiveError::UnsafePath {
                    path: display_path(path),
                    reason: "non-normal parent component",
                });
            };
            fd = open_dir_at(&fd, name, path)?;
        }
        Ok((fd, name.to_owned()))
    }

    fn publish(&mut self) -> Result<(), ArchiveError> {
        match fs::renameat_with(
            &self.parent,
            &self.stage_name,
            &self.parent,
            &self.dest_name,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {
                self.active = false;
                Ok(())
            }
            Err(Errno::EXIST) => Err(ArchiveError::OutputExists {
                path: PathBuf::from(
                    String::from_utf8_lossy(self.dest_name.to_bytes()).into_owned(),
                ),
            }),
            Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {
                Err(ArchiveError::UnsupportedPlatform(
                    "destination filesystem lacks renameat2(RENAME_NOREPLACE)",
                ))
            }
            Err(err) => Err(destination_io(err)),
        }
    }

    fn cleanup(&mut self) -> Result<(), Errno> {
        self.active = false;
        let contents = remove_tree(self.root.as_fd());
        let directory = fs::unlinkat(&self.parent, &self.stage_name, AtFlags::REMOVEDIR);
        contents.and(directory)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if self.active {
            // Best effort on panic; normal errors report the result explicitly.
            let _ = self.cleanup();
        }
    }
}

fn destination_io(err: impl Into<io::Error>) -> ArchiveError {
    ArchiveError::DestinationIo(err.into())
}

fn with_cleanup(primary: ArchiveError, result: Result<(), Errno>) -> ArchiveError {
    match result {
        Ok(()) => primary,
        Err(cleanup) => ArchiveError::Cleanup {
            primary: Box::new(primary),
            cleanup: cleanup.into(),
        },
    }
}

fn open_new_dir(
    parent: &OwnedFd,
    name: impl rustix::path::Arg + Copy,
) -> Result<OwnedFd, ArchiveError> {
    // Diagnose restrictive creation modes before opening a directory that may have mode 000.
    // Never change the caller's process-wide umask.
    let stat = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(destination_io)?;
    if stat.st_mode & 0o700 != 0o700 {
        return Err(ArchiveError::DirectoryPermissions);
    }
    let dir = fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(destination_io)?;
    fs::fchmod(&dir, Mode::RWXU).map_err(destination_io)?;
    Ok(dir)
}

fn open_destination_parent(dest: &Path) -> Result<(OwnedFd, CString), ArchiveError> {
    if matches!(
        dest.as_os_str()
            .as_bytes()
            .rsplit(|&byte| byte == b'/')
            .next(),
        None | Some(b"" | b"." | b"..")
    ) {
        return Err(ArchiveError::UnsafeDestination {
            path: dest.to_path_buf(),
            reason: "destination must end in a new directory name",
        });
    }
    let name = dest
        .file_name()
        .ok_or_else(|| ArchiveError::UnsafeDestination {
            path: dest.to_path_buf(),
            reason: "destination has no final component",
        })?;
    let name = name
        .to_str()
        .ok_or_else(|| ArchiveError::UnsafeDestination {
            path: dest.to_path_buf(),
            reason: "destination name is not UTF-8",
        })?;
    check_component(name).map_err(|reason| ArchiveError::UnsafeDestination {
        path: dest.to_path_buf(),
        reason,
    })?;

    // A handle to `.` alone cannot prove its ancestors are stable. Anchor
    // even relative paths at / without resolving caller-supplied symlinks.
    let absolute = if dest.is_absolute() {
        dest.to_path_buf()
    } else {
        std::env::current_dir().map_err(destination_io)?.join(dest)
    };
    let mut fd = fs::openat(
        CWD,
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(destination_io)?;
    check_namespace_dir(&fd, dest)?;

    if let Some(parent) = absolute.parent() {
        for component in parent.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(part) => {
                    fd = open_dir_at(&fd, part, dest)?;
                    check_namespace_dir(&fd, dest)?;
                }
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(ArchiveError::UnsafeDestination {
                        path: dest.to_path_buf(),
                        reason: "parent contains `..` or a platform prefix",
                    });
                }
            }
        }
    }

    let name = CString::new(name).map_err(|_| ArchiveError::UnsafeDestination {
        path: dest.to_path_buf(),
        reason: "destination name contains NUL",
    })?;
    Ok((fd, name))
}

fn check_namespace_dir(dir: &OwnedFd, dest: &Path) -> Result<(), ArchiveError> {
    // Linux magic.h: ext2/3/4, XFS, Btrfs, tmpfs, overlayfs. Refuse
    // unreviewed filesystems (including network and userspace filesystems)
    // rather than assuming reported ownership has local POSIX semantics.
    let kind = fs::fstatfs(dir).map_err(destination_io)?.f_type as u32;
    if !matches!(
        kind,
        0xEF53 | 0x5846_4653 | 0x9123_683E | 0x0102_1994 | 0x794C_7630
    ) {
        return Err(ArchiveError::UnsupportedPlatform(
            "use a trusted local ext2/3/4, XFS, Btrfs, tmpfs, or overlayfs destination",
        ));
    }
    let stat = fs::fstat(dir).map_err(destination_io)?;
    if (stat.st_uid != 0 && stat.st_uid != geteuid().as_raw()) || stat.st_mode & 0o022 != 0 {
        return Err(ArchiveError::UnsafeDestination {
            path: dest.to_path_buf(),
            reason: "every ancestor must be root- or user-owned and not group/world-writable",
        });
    }
    Ok(())
}

fn open_dir_at(
    dir: &OwnedFd,
    name: &std::ffi::OsStr,
    path: &Path,
) -> Result<OwnedFd, ArchiveError> {
    match fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(fd),
        Err(Errno::LOOP) | Err(Errno::NOTDIR) => Err(ArchiveError::UnsafeDestination {
            path: path.to_path_buf(),
            reason: "symlink or non-directory in destination path",
        }),
        Err(err) => Err(destination_io(err)),
    }
}

fn remove_tree(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    let mut dir = Dir::read_from(fd)?;
    let mut names = Vec::new();
    let mut first = Ok(());
    for entry in &mut dir {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                first = Err(err);
                break;
            }
        };
        let name = entry.file_name().to_owned();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        names.push(name);
    }
    drop(dir);

    for name in names {
        first = first.and(remove_child(fd, &name));
    }
    first
}

fn remove_child(parent: BorrowedFd<'_>, name: &std::ffi::CStr) -> Result<(), Errno> {
    let stat = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return fs::unlinkat(parent, name, AtFlags::empty());
    }
    // Empty directories can be removed even if the umask made them inaccessible.
    match fs::unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) => return Ok(()),
        Err(Errno::NOTEMPTY | Errno::EXIST) => {}
        Err(err) => return Err(err),
    }
    let child = fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let contents = remove_tree(child.as_fd());
    contents.and(fs::unlinkat(parent, name, AtFlags::REMOVEDIR))
}
