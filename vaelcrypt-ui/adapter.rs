//! Desktop operations delegate crypto, key handling and publication to the core.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
};
use vaelcrypt_core::{
    self as core, Callbacks, Credentials, Encryption, Error, Identity, KeyKind, Publication,
    Recipient, SecretString,
};

/// One file's credential. Intentionally not `Debug`.
#[derive(Clone)]
pub(crate) enum Operation {
    EncryptPassphrase(SecretString),
    EncryptRecipients(Vec<Recipient>),
    DecryptPassphrase(SecretString),
    DecryptIdentity {
        path: PathBuf,
        ssh_passphrase: Option<SecretString>,
    },
}

/// A single-file job. The destination is explicit and must not exist.
pub(crate) struct Job {
    pub(crate) source: PathBuf,
    pub(crate) destination: PathBuf,
    pub(crate) operation: Operation,
}

/// Progress measures source bytes (encoded bytes on decryption).
#[derive(Clone, Copy)]
pub(crate) enum Progress {
    Preparing,
    Streaming { read: u64, total: u64 },
    Saving,
}

/// Successful queue work, including published files whose parent sync failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Completion {
    Saved,
    DurabilityUnconfirmed,
}

impl From<Publication> for Completion {
    fn from(publication: Publication) -> Self {
        match publication {
            Publication::Synced => Self::Saved,
            Publication::DurabilityUnconfirmed => Self::DurabilityUnconfirmed,
        }
    }
}

/// Non-sensitive errors shown by the desktop instead of underlying diagnostic chains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Source,
    DocumentSource,
    DocumentsDestination,
    VerifiedOutputUnsupported,
    LibraryFilesystemUnsupported,
    Destination,
    Exists,
    ArchiveExists,
    Identity,
    SshWorkFactor,
    WrongMode,
    Unlock,
    Stream,
    PrivateOutputUnsupported,
    PrivateOutputMacDestination,
    PrivateOutputWindowsDestination,
    UnnamedOutputFilesystem,
    UnnamedOutputProcfs,
    PrivateOutputUntrustedParent,
    KeyGeneration,
    ArchiveDestination,
    ArchiveDestinationIo(io::ErrorKind),
    ArchiveDirectoryPermissions,
    ArchiveCleanup(&'static str),
    ArchiveUnsupported,
    ArchiveEntry,
    ArchiveLimit,
    ArchiveStream,
    ZipInput,
    ZipDestination,
    ZipUnsupported,
    ZipFailed,
}

impl Failure {
    pub(crate) fn message(&self) -> &'static str {
        match self {
            Self::Source => "Couldn’t open the source as a regular file.",
            Self::DocumentSource => {
                "The Documents source changed. Remove it from Queue, then refresh Documents and select it again."
            }
            Self::DocumentsDestination => {
                "The output or library could not be verified. Choose a trusted destination; plaintext must stay outside Documents."
            }
            Self::VerifiedOutputUnsupported => {
                "Verified desktop output is unavailable for this platform or filesystem. Nothing was published."
            }
            Self::LibraryFilesystemUnsupported => {
                "Automatic Documents output requires a verified local Btrfs directory. Choose a different trusted output."
            }
            Self::Destination => "Couldn’t save the output. Check the destination and permissions.",
            Self::Exists => "Output already exists. Choose a new path with Output… and retry.",
            Self::ArchiveExists => {
                "Output already exists. Choose a new path with Archive output… and retry."
            }
            Self::Identity => "Choose a supported age or OpenSSH private identity file.",
            Self::SshWorkFactor => "This OpenSSH key exceeds the 64 bcrypt round limit.",
            Self::WrongMode => "This age file uses the other unlock method.",
            Self::Unlock => "Couldn’t unlock the age file. Check the credentials and ciphertext.",
            Self::Stream => "Couldn’t finish processing the file. No output was saved.",
            Self::PrivateOutputUnsupported => {
                "This build cannot securely save decrypted files or private keys."
            }
            Self::PrivateOutputMacDestination => {
                "Choose a folder you own on local APFS with ownership enabled, no extended ACL, and no group or other write permissions."
            }
            Self::PrivateOutputWindowsDestination => {
                "Choose a trusted folder on a fixed local NTFS volume, outside junctions, links, or cloud placeholders. Private files must support an owner-only Windows DACL."
            }
            Self::UnnamedOutputFilesystem => {
                "This destination cannot publish unlinked private files. Linux requires O_TMPFILE support; macOS requires local APFS with descriptor cloning."
            }
            Self::UnnamedOutputProcfs => {
                "The desktop cannot safely publish private files. Run it in a Linux session with accessible procfs."
            }
            Self::PrivateOutputUntrustedParent => {
                "Choose a stable, trusted folder without symbolic links or folders that other users can modify."
            }
            Self::KeyGeneration => "Couldn’t generate a private identity. No output was saved.",
            Self::ArchiveDestination => {
                "Choose a private, stable extraction parent (mode 0700) or place the archive output outside the selected folders."
            }
            Self::ArchiveDestinationIo(io::ErrorKind::NotFound) => {
                "The extraction destination could not be reached. Use Output… to choose a new directory name under an existing private parent (mode 0700)."
            }
            Self::ArchiveDestinationIo(io::ErrorKind::PermissionDenied) => {
                "Permission denied while saving the extraction. Check access to the private parent or use Output… to choose another."
            }
            Self::ArchiveDestinationIo(
                io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded,
            ) => {
                "Not enough space or quota to stage the extraction. Free space or use Output… to choose another parent."
            }
            Self::ArchiveDestinationIo(_) => {
                "Couldn’t stage or publish the extraction. Check free space and permissions, or use Output… to choose another private parent."
            }
            Self::ArchiveDirectoryPermissions => {
                "New staging directories need owner read, write, and search access. Restart with an umask that allows mode 0700, or choose another private parent if creation policy differs."
            }
            Self::ArchiveCleanup(primary) => primary,
            Self::ArchiveUnsupported => {
                "Archive extraction is unavailable in this build or on this filesystem."
            }
            Self::ArchiveEntry => {
                "The archive has an unsupported item, unsafe name, link, or duplicate path."
            }
            Self::ArchiveLimit => {
                "The archive exceeded a processing limit. No output was published."
            }
            Self::ArchiveStream => {
                "Couldn’t verify or extract the binary age archive. No output was published."
            }
            Self::ZipInput => {
                "ZIP needs stable regular files with distinct portable names. Remove folders, links, and conflicting or unsupported names."
            }
            Self::ZipDestination => {
                "Choose a new portable ZIP bundle name under a private parent with stable, link-free ancestors."
            }
            Self::ZipUnsupported => {
                "Encrypted ZIP creation is unavailable in this build or on this filesystem."
            }
            Self::ZipFailed => "Couldn’t create the ZIP bundle. No output was published.",
        }
    }
}

/// Create one ZIP directory for trusted public recipients; the worker never exposes its password.
#[cfg(all(test, any(target_os = "macos", windows)))]
pub(crate) fn pack_zip(
    inputs: &[PathBuf],
    destination: &Path,
    operation: Operation,
    mut notify: impl FnMut(Progress),
) -> Result<Completion, Failure> {
    if !core::ARCHIVE_OUTPUT_AVAILABLE {
        return Err(Failure::ZipUnsupported);
    }
    notify(Progress::Preparing);
    let Operation::EncryptRecipients(recipients) = operation else {
        return Err(Failure::ZipFailed);
    };
    core::create_encrypted_zip_report(
        inputs,
        destination,
        core::ZipPasswordDelivery::Recipients(&recipients),
    )
    .map(Completion::from)
    .map_err(zip_error)
}

fn zip_error(error: Error) -> Failure {
    match error {
        Error::OutputExists => Failure::ArchiveExists,
        Error::ZipInput => Failure::ZipInput,
        Error::ZipDestination
        | Error::ArchiveDirectoryPermissions
        | Error::ArchiveDestination(_) => Failure::ZipDestination,
        Error::ZipUnsupported | Error::ArchiveUnsupported(_) => Failure::ZipUnsupported,
        Error::ArchiveCleanup { primary, .. } => {
            Failure::ArchiveCleanup(zip_error(*primary).message())
        }
        _ => Failure::ZipFailed,
    }
}

/// Run on a worker. No destination is published for an incomplete or invalid stream.
#[cfg(all(
    test,
    any(target_os = "linux", feature = "experimental-private-output")
))]
pub(crate) fn run(job: Job, mut notify: impl FnMut(Progress)) -> Result<Completion, Failure> {
    run_file(job, None, None, false, &mut notify)
}

/// Unlocks and extracts one archive via the core, not through a plaintext file or pipe.
#[cfg(all(test, any(target_os = "macos", windows)))]
pub(crate) fn unpack(job: Job, mut notify: impl FnMut(Progress)) -> Result<Completion, Failure> {
    run_file(job, None, None, true, &mut notify)
}

/// Run a desktop file job with the protected library checked by the publisher.
pub(crate) fn run_checked(
    job: Job,
    source: Option<&crate::documents::DocumentSource>,
    fence: &crate::documents::LibraryFence,
    use_library: bool,
    unpack: bool,
    notify: impl FnMut(Progress),
) -> Result<Completion, Failure> {
    if !cfg!(target_os = "linux") {
        return Err(Failure::VerifiedOutputUnsupported);
    }
    run_file(job, source, Some((fence, use_library)), unpack, notify)
}

/// Seals pending files and folders together, atomically publishing one ciphertext.
#[cfg(all(
    test,
    any(target_os = "macos", windows),
    feature = "experimental-archive-output"
))]
pub(crate) fn pack(
    inputs: &[PathBuf],
    destination: &Path,
    operation: Operation,
    mut notify: impl FnMut(Progress),
) -> Result<Completion, Failure> {
    notify(Progress::Preparing);
    let mode = match &operation {
        Operation::EncryptPassphrase(passphrase) => Encryption::Passphrase(passphrase.clone()),
        Operation::EncryptRecipients(recipients) => Encryption::Recipients(recipients),
        _ => unreachable!("packing requires encryption credentials"),
    };
    core::create_archive(inputs, destination, mode)
        .map(|()| Completion::Saved)
        .map_err(|error| match error {
            Error::OutputExists => Failure::ArchiveExists,
            other => output_error(other),
        })
}

/// Seal an archive or recipient ZIP through the acquired ciphertext target.
pub(crate) fn pack_checked(
    inputs: &[PathBuf],
    destination: &Path,
    operation: Operation,
    fence: &crate::documents::LibraryFence,
    use_library: bool,
    zip: bool,
    mut notify: impl FnMut(Progress),
) -> Result<Completion, Failure> {
    #[cfg(target_os = "linux")]
    {
        notify(Progress::Preparing);
        let map_error = |error| match error {
            Error::OutputExists => Failure::ArchiveExists,
            other => output_error(other),
        };
        let target = acquire_ciphertext(destination, fence, use_library).map_err(map_error)?;
        let mode = match (&operation, zip) {
            (Operation::EncryptRecipients(recipients), true) => {
                return core::create_recipient_zip_to(inputs, target, recipients)
                    .map(Completion::from)
                    .map_err(zip_error);
            }
            (Operation::EncryptPassphrase(passphrase), false) => {
                Encryption::Passphrase(passphrase.clone())
            }
            (Operation::EncryptRecipients(recipients), false) => Encryption::Recipients(recipients),
            _ => return Err(Failure::ZipFailed),
        };
        core::create_archive_to(inputs, target, mode)
            .map(Completion::from)
            .map_err(map_error)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            inputs,
            destination,
            operation,
            fence,
            use_library,
            zip,
            &mut notify,
        );
        Err(if zip {
            zip_error(Error::ZipUnsupported)
        } else {
            Failure::VerifiedOutputUnsupported
        })
    }
}

#[cfg(target_os = "linux")]
fn acquire_ciphertext(
    path: &Path,
    fence: &crate::documents::LibraryFence,
    use_library: bool,
) -> core::Result<core::VerifiedCiphertextTarget> {
    let target = core::VerifiedCiphertextTarget::acquire(path, &|chain| {
        fence.check(chain, None, path, true)
    })?;
    if use_library
        || path
            .parent()
            .is_some_and(|path| fence.configured_root(path).is_some())
    {
        target.require_library_filesystem()?;
    }
    Ok(target)
}

fn seal_checked(
    path: &Path,
    policy: Option<(&crate::documents::LibraryFence, bool)>,
    write: impl FnOnce(&mut File) -> core::Result<()>,
) -> core::Result<Completion> {
    #[cfg(target_os = "linux")]
    if let Some((fence, use_library)) = policy {
        return acquire_ciphertext(path, fence, use_library)?
            .seal(write)
            .map(Completion::from);
    }
    if policy.is_some() {
        return Err(Error::ArchiveUnsupported(
            "verified ciphertext output unavailable",
        ));
    }
    #[cfg(test)]
    return core::write_new_ciphertext_file(path, write).map(|()| Completion::Saved);
    #[cfg(not(test))]
    {
        let _ = (path, write);
        Err(Error::LibraryOutputBoundary)
    }
}

fn run_file(
    job: Job,
    document: Option<&crate::documents::DocumentSource>,
    policy: Option<(&crate::documents::LibraryFence, bool)>,
    unpack: bool,
    mut notify: impl FnMut(Progress),
) -> Result<Completion, Failure> {
    if unpack && !core::ARCHIVE_OUTPUT_AVAILABLE {
        return Err(Failure::ArchiveUnsupported);
    }
    if !unpack
        && !core::PRIVATE_FILE_OUTPUT_AVAILABLE
        && matches!(
            &job.operation,
            Operation::DecryptPassphrase(_) | Operation::DecryptIdentity { .. }
        )
    {
        return Err(Failure::PrivateOutputUnsupported);
    }
    notify(Progress::Preparing);
    let file = if let Some(document) = document {
        document.open().map_err(|_| Failure::DocumentSource)?
    } else {
        open_regular(&job.source).map_err(|_| Failure::Source)?
    };
    let total = file.metadata().map_err(|_| Failure::Source)?.len();
    let mut input = Counted {
        inner: file,
        read: 0,
        total,
        notify: &mut notify,
    };
    let identities;
    let result = match job.operation {
        Operation::EncryptPassphrase(passphrase) => {
            seal_checked(&job.destination, policy, |output| {
                core::encrypt(
                    &mut input,
                    output,
                    Encryption::Passphrase(passphrase),
                    false,
                )?;
                (input.notify)(Progress::Saving);
                Ok(())
            })
        }
        Operation::EncryptRecipients(recipients) => {
            seal_checked(&job.destination, policy, |output| {
                core::encrypt(
                    &mut input,
                    output,
                    Encryption::Recipients(&recipients),
                    false,
                )?;
                (input.notify)(Progress::Saving);
                Ok(())
            })
        }
        operation => {
            let mode = match operation {
                Operation::DecryptPassphrase(passphrase) => Credentials::Passphrase(passphrase),
                Operation::DecryptIdentity {
                    path,
                    ssh_passphrase,
                } => {
                    let file = open_regular(&path).map_err(|_| Failure::Identity)?;
                    identities = Identity::read(file, SshPassphrase(ssh_passphrase))
                        .map_err(identity_error)?;
                    Credentials::Identities(&identities)
                }
                _ => unreachable!("encryption is handled above"),
            };
            let check = |ancestry: &[File]| {
                if let Some((fence, _)) = policy {
                    return fence.check(ancestry, document, &job.destination, false);
                }
                if cfg!(test) {
                    Ok(())
                } else {
                    Err(Error::LibraryOutputBoundary)
                }
            };
            if unpack {
                core::extract_checked_archive(&mut input, &job.destination, mode, None, &check)
                    .map(Completion::from)
            } else {
                core::write_checked_private_file(&job.destination, &check, |output| {
                    core::decrypt(&mut input, output, mode)?;
                    (input.notify)(Progress::Saving);
                    Ok(())
                })
                .map(|()| Completion::Saved)
            }
        }
    };
    result.map_err(|error| match error {
        Error::CredentialMode => Failure::WrongMode,
        Error::Decrypt(_) => Failure::Unlock,
        Error::Io(err)
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) =>
        {
            Failure::Stream
        }
        Error::Encrypt(_) => Failure::Stream,
        other => output_error(other),
    })
}

fn output_error(error: Error) -> Failure {
    match error {
        Error::LibraryOutputBoundary => Failure::DocumentsDestination,
        Error::LibraryFilesystemUnsupported => Failure::LibraryFilesystemUnsupported,
        Error::OutputExists => Failure::Exists,
        Error::PrivateOutputUnsupported | Error::KeyGenerationUnsupported => {
            Failure::PrivateOutputUnsupported
        }
        Error::UnnamedOutputFilesystem => Failure::UnnamedOutputFilesystem,
        Error::UnnamedOutputProcfs => Failure::UnnamedOutputProcfs,
        Error::PrivateOutputUntrustedParent => Failure::PrivateOutputUntrustedParent,
        Error::PrivateOutputMacDestination => Failure::PrivateOutputMacDestination,
        Error::PrivateOutputWindowsDestination => Failure::PrivateOutputWindowsDestination,
        Error::KeyGeneration => Failure::KeyGeneration,
        Error::ArchiveDestination(_) => Failure::ArchiveDestination,
        Error::ArchiveDestinationIo(error) => Failure::ArchiveDestinationIo(error.kind()),
        Error::ArchiveDirectoryPermissions => Failure::ArchiveDirectoryPermissions,
        Error::ArchiveCleanup { primary, .. } => {
            Failure::ArchiveCleanup(output_error(*primary).message())
        }
        Error::ArchiveUnsupported(_) => Failure::ArchiveUnsupported,
        Error::ArchiveEntry => Failure::ArchiveEntry,
        Error::ArchiveLimit(_) => Failure::ArchiveLimit,
        Error::ArchiveStream => Failure::ArchiveStream,
        _ => Failure::Destination,
    }
}

fn identity_error(error: Error) -> Failure {
    match error {
        Error::SshWorkFactor => Failure::SshWorkFactor,
        _ => Failure::Identity,
    }
}

/// Reads only the public recipients out of the selected private identity.
pub(crate) fn public_recipients(path: &Path) -> Result<String, Failure> {
    let file = open_regular(path).map_err(|_| Failure::Identity)?;
    let recipients = core::identity_recipients(file).map_err(identity_error)?;
    if recipients.is_empty() {
        return Err(Failure::Identity);
    }
    Ok(recipients
        .iter()
        .map(Recipient::as_str)
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Saves an unencrypted private identity only via secure private staging.
pub(crate) fn generate_identity(path: &Path, kind: KeyKind) -> Result<String, Failure> {
    core::generate_identity(path, kind)
        .map(|key| key.as_str().to_owned())
        .map_err(output_error)
}

#[derive(Clone)]
struct SshPassphrase(Option<SecretString>);

impl Callbacks for SshPassphrase {
    fn display_message(&self, _: &str) {}

    fn confirm(&self, _: &str, _: &str, _: Option<&str>) -> Option<bool> {
        None
    }

    fn request_public_string(&self, _: &str) -> Option<String> {
        None
    }

    fn request_passphrase(&self, _: &str) -> Option<SecretString> {
        self.0.clone()
    }
}

fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        // A path can change after queue intake. Never block opening a FIFO.
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

struct Counted<'a, F> {
    inner: File,
    read: u64,
    total: u64,
    notify: &'a mut F,
}

impl<F: FnMut(Progress)> Read for Counted<'_, F> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buffer)?;
        if n != 0 {
            self.read = self.read.saturating_add(n as u64);
            (self.notify)(Progress::Streaming {
                read: self.read,
                total: self.total,
            });
        }
        Ok(n)
    }
}
