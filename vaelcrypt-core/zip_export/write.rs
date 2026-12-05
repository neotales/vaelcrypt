#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipWriter};

use super::ZipPasswordDelivery;
use crate::platform_tree::{self, Destination};
use crate::{
    Error, ProgressEvent, Publication, Result, crypto::recipient_encryptor, progress::Progress,
};

const ARCHIVE: &str = "archive.zip";

pub(super) fn create(
    inputs: &[PathBuf],
    destination: &Path,
    delivery: ZipPasswordDelivery<'_>,
    progress: &mut Progress<'_>,
) -> Result<Publication> {
    create_to(
        inputs,
        || {
            Destination::open(destination).map_err(|error| match error {
                Error::OutputExists => error,
                Error::ArchiveUnsupported(_) => Error::ZipUnsupported,
                _ => Error::ZipDestination,
            })
        },
        delivery,
        progress,
        &|_| Ok(()),
        false,
    )
}

pub(super) fn create_to(
    inputs: &[PathBuf],
    destination: impl FnOnce() -> Result<Destination>,
    delivery: ZipPasswordDelivery<'_>,
    progress: &mut Progress<'_>,
    check: &dyn Fn(&[File]) -> Result<()>,
    verified_inputs: bool,
) -> Result<Publication> {
    progress.phase(ProgressEvent::Preparing);
    let names = input_names(inputs)?;
    let encryptor = match &delivery {
        ZipPasswordDelivery::Recipients(recipients) => Some(recipient_encryptor(recipients)?),
        ZipPasswordDelivery::PlaintextHandoff(_) => None,
    };
    let destination = destination()?;

    let mut random = Zeroizing::new([0u8; 32]);
    getrandom::fill(random.as_mut()).map_err(|_| Error::ZipRandom)?;
    let mut encoded = Zeroizing::new([0u8; 43]);
    let len = URL_SAFE_NO_PAD
        .encode_slice(&random[..], &mut encoded[..])
        .map_err(|_| Error::ZipRandom)?;
    drop(random);
    let password = std::str::from_utf8(&encoded[..len]).map_err(|_| Error::ZipRandom)?;
    let handoff = match delivery {
        ZipPasswordDelivery::PlaintextHandoff(deliver) => Some(deliver),
        ZipPasswordDelivery::Recipients(_) => None,
    };

    let ((), publication) = destination.transaction_checked(
        check,
        |stage| {
            progress.phase(ProgressEvent::Streaming);
            let digest = write_zip(
                stage.create_file(Path::new(ARCHIVE))?,
                inputs,
                &names,
                password,
                progress,
                verified_inputs,
            )?;
            if let Some(encryptor) = encryptor {
                let file = stage.create_file(Path::new("password.age"))?;
                let mut writer = encryptor.wrap_output(file)?;
                writeln!(writer, "vaelcrypt-zip-password-v1")?;
                writeln!(writer, "sha256:{digest:x}")?;
                writeln!(writer, "password:{password}")?;
                writer.finish()?.sync_all()?;
            }
            Ok(())
        },
        || {
            if let Some(deliver) = handoff {
                deliver(password).map_err(|_| Error::ZipPasswordHandoff)?;
            }
            Ok(())
        },
        |primary, cleanup| Error::ArchiveCleanup {
            primary: Box::new(primary),
            cleanup,
        },
    )?;
    Ok(publication)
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
    verified_inputs: bool,
) -> Result<sha2::digest::Output<Sha256>> {
    let output = HashWriter(BufWriter::with_capacity(128 * 1024, file), Sha256::new());
    // Seeking would let the writer switch larger entries to AE-1. This keeps AE-2,
    // zero CRCs, and records sizes in data descriptors and central records.
    let mut zip = ZipWriter::new_stream(output);
    for (input, &name) in inputs.iter().zip(names) {
        let mut reader = platform_tree::open_regular(input, verified_inputs)?;
        let size = reader.metadata()?.len();
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .compression_level(Some(1))
            .last_modified_time(zip::DateTime::DEFAULT)
            .unix_permissions(0o600)
            // Leave headroom for incompressible DEFLATE expansion and AES framing.
            .large_file(size >= (1 << 31))
            .with_aes_encryption(AesMode::Aes256, password);
        zip.start_file(name, options).map_err(zip_error)?;
        let n = progress.copy((&mut reader).take(size), &mut zip)?;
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
