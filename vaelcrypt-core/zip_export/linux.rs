#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs::{File, Permissions};
use std::io::{self, BufWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, RenameFlags, ResolveFlags, openat, openat2, renameat_with, statat,
};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipWriter};

use super::ZipPasswordDelivery;
use crate::{Error, ProgressEvent, Result, crypto::recipient_encryptor, progress::Progress};

const ARCHIVE: &str = "archive.zip";

pub(super) fn create(
    inputs: &[PathBuf],
    destination: &Path,
    delivery: ZipPasswordDelivery<'_>,
    progress: &mut Progress<'_>,
) -> Result<()> {
    progress.phase(ProgressEvent::Preparing);
    let names = input_names(inputs)?;
    let encryptor = match &delivery {
        ZipPasswordDelivery::Recipients(recipients) => Some(recipient_encryptor(recipients)?),
        ZipPasswordDelivery::PlaintextHandoff(_) => None,
    };
    if matches!(
        destination
            .as_os_str()
            .as_bytes()
            .rsplit(|&b| b == b'/')
            .next(),
        None | Some(b"" | b"." | b"..")
    ) {
        return Err(Error::ZipDestination);
    }
    let name = destination.file_name().ok_or(Error::ZipDestination)?;
    let parent_path = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent =
        open(parent_path, OFlags::RDONLY | OFlags::DIRECTORY).map_err(|_| Error::ZipDestination)?;
    let meta = parent.metadata()?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(Error::ZipDestination);
    }
    match statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => return Err(Error::OutputExists),
        Err(Errno::NOENT) => {}
        Err(error) => return Err(io::Error::from(error).into()),
    }

    let mut random = Zeroizing::new([0u8; 32]);
    getrandom::fill(random.as_mut()).map_err(|_| Error::ZipRandom)?;
    let mut encoded = Zeroizing::new([0u8; 43]);
    let len = URL_SAFE_NO_PAD
        .encode_slice(&random[..], &mut encoded[..])
        .map_err(|_| Error::ZipRandom)?;
    drop(random);
    let password = std::str::from_utf8(&encoded[..len]).map_err(|_| Error::ZipRandom)?;

    let stage = tempfile::Builder::new()
        .prefix(".vaelcrypt-zip-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(fd_path(&parent))?;
    let stage_name = stage.path().file_name().ok_or(Error::ZipDestination)?;
    let stage_dir = File::from(
        openat(
            &parent,
            stage_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    if stage_dir.metadata()?.mode() & 0o777 != 0o700 {
        return Err(Error::ArchiveDirectoryPermissions);
    }
    progress.phase(ProgressEvent::Streaming);
    let digest = write_zip(
        new_file(&stage_dir, ARCHIVE)?,
        inputs,
        &names,
        password,
        progress,
    )?;
    if let Some(encryptor) = encryptor {
        let file = new_file(&stage_dir, "password.age")?;
        let mut writer = encryptor.wrap_output(file)?;
        writeln!(writer, "vaelcrypt-zip-password-v1")?;
        writeln!(writer, "sha256:{digest:x}")?;
        writeln!(writer, "password:{password}")?;
        writer.finish()?.sync_all()?;
    }
    stage_dir.sync_all()?;
    if let ZipPasswordDelivery::PlaintextHandoff(deliver) = delivery {
        deliver(password).map_err(|_| Error::ZipPasswordHandoff)?;
    }

    renameat_with(&parent, stage_name, &parent, name, RenameFlags::NOREPLACE).map_err(|error| {
        if error == Errno::EXIST {
            Error::OutputExists
        } else {
            io::Error::from(error).into()
        }
    })?;
    // The old staging name is gone. Do not unlink anything at that name.
    let _ = stage.keep();
    parent.sync_all().map_err(|_| Error::ZipPublishedNotSynced)
}

fn open(path: &Path, flags: OFlags) -> std::result::Result<File, Errno> {
    openat2(
        CWD,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map(File::from)
}

fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn new_file(directory: &File, name: &str) -> io::Result<File> {
    openat(
        directory,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map(File::from)
    .map_err(io::Error::from)
}

fn input_names(inputs: &[PathBuf]) -> Result<Vec<&str>> {
    if !(1..=1024).contains(&inputs.len()) {
        return Err(Error::ZipInput);
    }
    let mut seen = HashSet::new();
    inputs
        .iter()
        .map(|path| {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(Error::ZipInput)?;
            let stem = name
                .split('.')
                .next()
                .unwrap_or_default()
                .trim_end()
                .to_ascii_uppercase();
            let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || stem.len() == 4
                    && (stem.starts_with("COM") || stem.starts_with("LPT"))
                    && stem.as_bytes()[3].is_ascii_digit();
            if reserved
                || name.len() > 100
                || !name
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                || name.ends_with([' ', '.'])
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
                || !seen.insert(name.to_ascii_lowercase())
            {
                return Err(Error::ZipInput);
            }
            Ok(name)
        })
        .collect()
}

struct HashWriter<W>(W, Sha256);

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.0.write(buf)?;
        self.1.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn write_zip(
    file: File,
    inputs: &[PathBuf],
    names: &[&str],
    password: &str,
    progress: &mut Progress<'_>,
) -> Result<sha2::digest::Output<Sha256>> {
    let output = HashWriter(BufWriter::with_capacity(128 * 1024, file), Sha256::new());
    // Seeking would let the writer switch larger entries to AE-1. This keeps AE-2,
    // zero CRCs, and records sizes in data descriptors and central records.
    let mut zip = ZipWriter::new_stream(output);
    for (input, &name) in inputs.iter().zip(names) {
        // Inspect an O_PATH descriptor first so FIFOs and devices aren't opened for read.
        let handle = open(input, OFlags::PATH).map_err(|_| Error::ZipInput)?;
        let meta = handle.metadata()?;
        if !meta.is_file() {
            return Err(Error::ZipInput);
        }
        let mut reader = File::open(fd_path(&handle))?;
        let size = meta.len();
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .compression_level(Some(1))
            .last_modified_time(zip::DateTime::DEFAULT)
            .unix_permissions(0o600)
            // Leave headroom for incompressible DEFLATE expansion and AES framing.
            .large_file(size >= (1 << 31))
            .with_aes_encryption(AesMode::Aes256, password);
        zip.start_file(name, options).map_err(zip_error)?;
        let n = io::copy(&mut progress.reader((&mut reader).take(size)), &mut zip)?;
        if n != size || reader.read(&mut [0u8; 1])? != 0 {
            return Err(Error::ZipInput);
        }
    }
    progress.phase(ProgressEvent::Finalizing);
    let HashWriter(mut buf, digest) = zip.finish().map_err(zip_error)?.into_inner();
    buf.flush()?;
    buf.get_ref().sync_all()?;
    Ok(digest.finalize())
}

fn zip_error(error: zip::result::ZipError) -> Error {
    match error {
        zip::result::ZipError::Io(error) => error.into(),
        _ => Error::ZipEncoding,
    }
}
