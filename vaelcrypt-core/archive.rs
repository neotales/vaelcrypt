use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::{Encryption, Error, ProgressEvent, Result, progress::Progress};

/// Streams a flat `.tar.zst.age` bundle of explicitly selected regular files.
/// Supports up to 1024 inputs and uses their basenames, requiring portable ASCII
/// names and no case-insensitive collisions. Never walks directories or stores
/// links, ownership, or source permissions. The source directories must be
/// trusted and files must not be modified during the operation. A size mismatch
/// while reading is rejected, but same-length changes are not detected. Decrypt with
/// [`crate::decrypt`] to recover the compressed TAR. To unpack a binary bundle on
/// Linux within the native archive limits, use [`crate::extract_archive`].
/// For safe filesystem publication, wrap the call in [`crate::write_new_ciphertext_file`].
pub fn encrypt_bundle(
    inputs: &[PathBuf],
    output: impl Write,
    mode: Encryption<'_>,
    armor: bool,
) -> Result<()> {
    encrypt_bundle_with_progress(inputs, output, mode, armor, None)
}

/// Like [`encrypt_bundle`], optionally reporting phases and cumulative member
/// bytes read, excluding TAR metadata and padding. The observer is synchronous.
pub fn encrypt_bundle_with_progress(
    inputs: &[PathBuf],
    output: impl Write,
    mode: Encryption<'_>,
    armor: bool,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    let mut progress = Progress::new(observer);
    progress.phase(ProgressEvent::Preparing);
    if inputs.is_empty() {
        return Err(Error::BundleInput);
    }
    if inputs.len() > 1024 {
        return Err(Error::Limit);
    }
    let mut names = BTreeSet::new();
    let names = inputs
        .iter()
        .map(|path| {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(Error::BundleInput)?;
            if !portable_name(name) || !names.insert(name.to_ascii_lowercase()) {
                return Err(Error::BundleInput);
            }
            Ok(name)
        })
        .collect::<Result<Vec<_>>>()?;
    crate::crypto::encrypt_with(output, mode, armor, &mut progress, |output, progress| {
        let mut archive = tar::Builder::new(zstd::stream::write::Encoder::new(output, 3)?);
        for (path, name) in inputs.iter().zip(names) {
            let file = regular_file(path)?;
            let size = file.metadata()?.len();
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o600);
            header.set_size(size);
            archive.append_data(
                &mut header,
                name,
                progress.reader(ExactFile {
                    file,
                    remaining: size,
                }),
            )?;
        }
        progress.phase(ProgressEvent::Finalizing);
        archive.into_inner()?.finish()?;
        Ok(())
    })
}

fn portable_name(name: &str) -> bool {
    if name.len() > 100
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || name.ends_with([' ', '.'])
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b" ._-".contains(&byte))
    {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !(matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || stem.len() == 4
            && matches!(&stem[..3], "COM" | "LPT")
            && stem.as_bytes()[3].is_ascii_digit())
}

fn regular_file(path: &Path) -> Result<File> {
    if !path.symlink_metadata()?.is_file() {
        return Err(Error::BundleInput);
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        let descriptor = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        File::from(descriptor)
    };
    #[cfg(not(unix))]
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::BundleInput);
    }
    Ok(file)
}

struct ExactFile<R> {
    file: R,
    remaining: u64,
}

impl<R: Read> Read for ExactFile<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            return match self.file.read(&mut [0])? {
                0 => Ok(0),
                _ => Err(io::ErrorKind::InvalidData.into()),
            };
        }
        let len = self.remaining.min(buffer.len() as u64) as usize;
        let read = self.file.read(&mut buffer[..len])?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.remaining -= read as u64;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // An exact-size guard is critical and source growth/shrink races are not a
    // deterministic way to reach both branches through filesystem fixtures.
    #[test]
    fn exact_input_rejects_both_extra_bytes_and_early_eof() {
        for (file, remaining, expected) in [
            (&b"extra"[..], 0, io::ErrorKind::InvalidData),
            (&b"long"[..], 3, io::ErrorKind::InvalidData),
            (&b"short"[..], 6, io::ErrorKind::UnexpectedEof),
        ] {
            let mut input = ExactFile { file, remaining };
            assert_eq!(input.read(&mut []).unwrap(), 0);
            assert_eq!(
                io::copy(&mut input, &mut io::sink()).unwrap_err().kind(),
                expected
            );
        }
        let mut input = ExactFile {
            file: &b"ok"[..],
            remaining: 2,
        };
        assert_eq!(io::copy(&mut input, &mut io::sink()).unwrap(), 2);
    }
}
