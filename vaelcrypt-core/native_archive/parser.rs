//! Bounded TAR+zstd framing shared by all extraction hosts.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use super::super::error::ArchiveError;
use super::super::path::{collision_key, validate_archive_path};
use super::{ExtractOptions, ExtractSummary};
use crate::{Error, ProgressEvent, platform_tree::Stage, progress::Progress};

const BLOCK: u64 = 512;

pub(super) fn extract<R: Read>(
    reader: R,
    stage: &mut Stage,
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
                stage
                    .create_dir(&path)
                    .map_err(|e| member_error(&path, e))?;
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

                let mut file = stage
                    .create_file(&path)
                    .map_err(|e| member_error(&path, e))?;
                let copied = copy_exact(&mut entry, &mut file, size, progress, &check_deadline)?;
                if copied != size {
                    return Err(ArchiveError::Malformed {
                        path: display_path(&path),
                        reason: "entry data length does not match header size",
                    });
                }
                file.sync_all().map_err(ArchiveError::DestinationIo)?;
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
        writer
            .write_all(&buffer[..read])
            .map_err(ArchiveError::DestinationIo)?;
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
    stage: &mut Stage,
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
                stage
                    .create_dir(&prefix)
                    .map_err(|e| member_error(&prefix, e))?;
            }
        }
    }
    Ok(())
}

fn member_error(path: &Path, error: Error) -> ArchiveError {
    match error {
        Error::OutputExists => ArchiveError::PathConflict {
            path: display_path(path),
        },
        other => other.into(),
    }
}
