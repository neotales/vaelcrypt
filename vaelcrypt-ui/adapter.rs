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

pub(crate) const VERIFIED_OUTPUT_AVAILABLE: bool = cfg!(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
));
pub(crate) const ARCHIVE_OUTPUT_AVAILABLE: bool = VERIFIED_OUTPUT_AVAILABLE
    && cfg!(any(
        target_os = "linux",
        feature = "experimental-archive-output"
    ));
pub(crate) const PRIVATE_OUTPUT_AVAILABLE: bool = VERIFIED_OUTPUT_AVAILABLE
    && cfg!(any(
        target_os = "linux",
        feature = "experimental-private-output"
    ));

pub(crate) const LIBRARY_FILESYSTEM: &str = if cfg!(target_os = "linux") {
    "Library output requires local Btrfs."
} else if cfg!(target_os = "macos") {
    "Experimental library output requires local APFS with ownership enabled."
} else {
    "Experimental library output requires fixed local NTFS with trusted ACLs."
};

pub(crate) const VERIFIED_OUTPUT_UNAVAILABLE: &str = if cfg!(any(target_os = "macos", windows)) {
    "Verified publishing on this platform requires the experimental-library-output build feature. It is off by default."
} else {
    "Verified publishing is not available on this platform."
};
pub(crate) const PRIVATE_OUTPUT_UNAVAILABLE: &str = if cfg!(any(target_os = "macos", windows)) {
    "Private recovery is unavailable in this build. It requires both experimental-library-output and experimental-private-output."
} else {
    "Private recovery is unavailable in this build."
};
pub(crate) const ARCHIVE_OUTPUT_UNAVAILABLE: &str = if cfg!(any(target_os = "macos", windows)) {
    "Archive extraction is unavailable in this build. It requires both experimental-library-output and experimental-archive-output."
} else {
    "Archive extraction is unavailable in this build."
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

/// The explicitly selected framing for one file, independent of its extension.
#[derive(Clone)]
pub(crate) enum FileFormat {
    Standard,
    Archive,
    Seal(String),
    Recover,
    ExportAge(Vec<Recipient>),
}

/// Progress measures source bytes (encoded bytes on decryption).
#[derive(Clone, Copy)]
pub(crate) enum Progress {
    Preparing,
    Streaming { read: u64, total: u64 },
    DocumentBytes(u64),
    DocumentFinalizing(u64),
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
    DocumentHeader,
    DocumentBinding,
    DocumentMediaType,
    DocumentClock,
    DocumentsDestination,
    ReviewedOutputChanged,
    VerifiedOutputUnsupported,
    LibraryFilesystemUnsupported,
    CiphertextDestination,
    CiphertextDestinationIo(io::ErrorKind),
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
    TarInput,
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
                "The reviewed source changed or is unreadable. Remove it and select it again; refresh Documents if it came from the library."
            }
            Self::DocumentHeader => "Not a supported .vcrypt document header or binary payload.",
            Self::DocumentBinding => {
                "The public header is not bound to the encrypted document. Nothing was saved."
            }
            Self::DocumentMediaType => "Use a lowercase MIME type/subtype with no parameters.",
            Self::DocumentClock => "The system time cannot be recorded in a .vcrypt document.",
            Self::DocumentsDestination => {
                "The output or Documents boundary could not be verified. Check the library location; decrypted files and private keys must be saved outside it."
            }
            Self::ReviewedOutputChanged => {
                "The chosen output folder changed. Choose it again before retrying."
            }
            Self::VerifiedOutputUnsupported => {
                "Verified desktop output is unavailable for this platform or filesystem. Nothing was published."
            }
            Self::LibraryFilesystemUnsupported => {
                "Documents isn’t on a supported local filesystem. Repair the library location or choose a different trusted output."
            }
            Self::CiphertextDestination => {
                "Choose a portable output name under an existing owner-only folder with trusted, link-free ancestors. Archive output must also be outside the selected folders."
            }
            Self::CiphertextDestinationIo(
                io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded,
            ) => {
                "There isn’t enough space or quota to save the encrypted output. Free space or choose another folder."
            }
            Self::CiphertextDestinationIo(_) => {
                "Couldn’t reach, stage, or save the encrypted output. Check that the private output folder exists and is writable."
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
                if cfg!(windows) {
                    "Choose a private extraction parent on fixed local NTFS with trusted ACLs and no reparse points."
                } else {
                    "Choose a private, stable extraction parent (mode 0700) or place the archive output outside the selected folders."
                }
            }
            Self::ArchiveDestinationIo(io::ErrorKind::NotFound) => {
                if cfg!(windows) {
                    "The extraction destination could not be reached. Use Output… to choose a new directory name under an existing private parent on fixed local NTFS with trusted ACLs."
                } else {
                    "The extraction destination could not be reached. Use Output… to choose a new directory name under an existing private parent (mode 0700)."
                }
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
                if cfg!(windows) {
                    "Couldn’t verify private NTFS staging. Choose an owner-private folder with trusted ACLs."
                } else {
                    "New staging directories need owner read, write, and search access. Restart with an umask that allows mode 0700, or choose another private parent if creation policy differs."
                }
            }
            Self::ArchiveCleanup(primary) => primary,
            Self::ArchiveUnsupported => {
                "Archive extraction is unavailable in this build or on this filesystem."
            }
            Self::ArchiveEntry => {
                "The archive has an unsupported item, unsafe name, link, or duplicate path."
            }
            Self::TarInput => {
                "Couldn’t pack an input. Use readable files and folders with distinct portable names. Links, offline files, and untrusted Windows source ACLs aren’t allowed."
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
    if !cfg!(feature = "experimental-archive-output") {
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
        Error::ReviewedOutputChanged => Failure::ReviewedOutputChanged,
        Error::LibraryOutputBoundary => Failure::DocumentsDestination,
        Error::ArchiveCleanup { primary, .. } => {
            Failure::ArchiveCleanup(zip_error(*primary).message())
        }
        _ => Failure::ZipFailed,
    }
}

/// Frozen review state checked inside the publisher against its actual handles.
#[derive(Clone, Copy)]
pub(crate) struct OutputPolicy<'a> {
    pub(crate) fence: &'a crate::documents::LibraryFence,
    pub(crate) selection: Option<&'a crate::documents::OutputSelection>,
}

impl OutputPolicy<'_> {
    fn check(
        self,
        ancestry: &[File],
        document: Option<&crate::documents::DocumentSource>,
        path: &Path,
        ciphertext: bool,
    ) -> core::Result<()> {
        if let Some(selection) = self.selection {
            selection.check(ancestry)?;
        }
        #[cfg(all(
            feature = "experimental-library-output",
            any(target_os = "macos", windows)
        ))]
        if !ciphertext {
            // The opt-in CLI private backends have their own path rules.
            // Rune additionally requires the requested, no-follow spelling
            // to denote the actual retained parent at both policy checks.
            crate::documents::check_private_parent(path, ancestry)?;
        }
        self.fence.check(ancestry, document, path, ciphertext)
    }
}

/// Run on a worker. No destination is published for an incomplete or invalid stream.
#[cfg(all(
    test,
    any(target_os = "linux", feature = "experimental-private-output")
))]
pub(crate) fn run(job: Job, mut notify: impl FnMut(Progress)) -> Result<Completion, Failure> {
    run_file(job, None, None, FileFormat::Standard, &mut notify)
}

/// Unlocks and extracts one archive via the core, not through a plaintext file or pipe.
#[cfg(all(test, any(target_os = "macos", windows)))]
pub(crate) fn unpack(job: Job, mut notify: impl FnMut(Progress)) -> Result<Completion, Failure> {
    if !cfg!(feature = "experimental-archive-output") {
        return Err(Failure::ArchiveUnsupported);
    }
    run_file(job, None, None, FileFormat::Archive, &mut notify)
}

/// Run a desktop file job with the protected library checked by the publisher.
#[cfg(all(
    test,
    any(
        target_os = "linux",
        all(
            feature = "experimental-library-output",
            any(target_os = "macos", windows)
        )
    )
))]
pub(crate) fn run_checked(
    job: Job,
    source: Option<&crate::documents::DocumentSource>,
    policy: OutputPolicy<'_>,
    unpack: bool,
    notify: impl FnMut(Progress),
) -> Result<Completion, Failure> {
    run_checked_format(
        job,
        source,
        policy,
        if unpack {
            FileFormat::Archive
        } else {
            FileFormat::Standard
        },
        notify,
    )
}

/// Run the selected format through the retained desktop publication boundary.
pub(crate) fn run_checked_format(
    job: Job,
    source: Option<&crate::documents::DocumentSource>,
    policy: OutputPolicy<'_>,
    format: FileFormat,
    notify: impl FnMut(Progress),
) -> Result<Completion, Failure> {
    if !VERIFIED_OUTPUT_AVAILABLE {
        return Err(Failure::VerifiedOutputUnsupported);
    }
    if matches!(format, FileFormat::ExportAge(_)) {
        if !source.is_some_and(crate::documents::DocumentSource::is_retained_export) {
            return Err(Failure::DocumentSource);
        }
        if !policy
            .selection
            .is_some_and(crate::documents::OutputSelection::is_pinned)
        {
            return Err(Failure::ReviewedOutputChanged);
        }
    }
    if matches!(format, FileFormat::Archive) && !ARCHIVE_OUTPUT_AVAILABLE {
        return Err(Failure::ArchiveUnsupported);
    }
    if matches!(
        &job.operation,
        Operation::DecryptPassphrase(_) | Operation::DecryptIdentity { .. }
    ) && matches!(format, FileFormat::Standard | FileFormat::Recover)
        && !PRIVATE_OUTPUT_AVAILABLE
    {
        return Err(Failure::PrivateOutputUnsupported);
    }
    run_file(job, source, Some(policy), format, notify)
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
    policy: OutputPolicy<'_>,
    zip: bool,
    mut notify: impl FnMut(Progress),
) -> Result<Completion, Failure> {
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-library-output",
            any(target_os = "macos", windows)
        )
    ))]
    {
        notify(Progress::Preparing);
        let map_error = |error| match error {
            Error::OutputExists => Failure::ArchiveExists,
            other => ciphertext_error(other),
        };
        let target = acquire_ciphertext(destination, policy).map_err(map_error)?;
        let mode = match (&operation, zip) {
            (Operation::EncryptRecipients(recipients), true) => {
                #[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
                return core::create_recipient_zip_to(inputs, target, recipients)
                    .map(Completion::from)
                    .map_err(zip_error);
                #[cfg(not(any(target_os = "linux", feature = "experimental-archive-output")))]
                {
                    let _ = recipients;
                    return Err(zip_error(Error::ZipUnsupported));
                }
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
    #[cfg(not(any(
        target_os = "linux",
        all(
            feature = "experimental-library-output",
            any(target_os = "macos", windows)
        )
    )))]
    {
        let _ = (inputs, destination, operation, policy, zip, &mut notify);
        Err(if zip {
            zip_error(Error::ZipUnsupported)
        } else {
            Failure::VerifiedOutputUnsupported
        })
    }
}

#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
))]
fn acquire_ciphertext<'a>(
    path: &'a Path,
    policy: OutputPolicy<'a>,
) -> core::Result<core::VerifiedCiphertextTarget<'a>> {
    let mut target = core::VerifiedCiphertextTarget::acquire(path, move |chain| {
        policy.check(chain, None, path, true)
    })?;
    if path
        .parent()
        .is_some_and(|path| policy.fence.is_configured_root(path))
    {
        target.require_library_filesystem()?;
    }
    Ok(target)
}

fn seal_checked(
    path: &Path,
    policy: Option<OutputPolicy<'_>>,
    write: impl FnOnce(&mut File) -> core::Result<()>,
) -> core::Result<Completion> {
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-library-output",
            any(target_os = "macos", windows)
        )
    ))]
    if let Some(policy) = policy {
        return acquire_ciphertext(path, policy)?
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

fn seal_file(
    input: &mut Counted<'_, impl FnMut(Progress)>,
    destination: &Path,
    policy: Option<OutputPolicy<'_>>,
    format: &FileFormat,
    mode: Encryption<'_>,
) -> core::Result<Completion> {
    seal_checked(destination, policy, |output| {
        match format {
            FileFormat::Seal(mime) => core::seal_document(&mut *input, output, mime, mode, None)?,
            FileFormat::Standard => core::encrypt(&mut *input, output, mode, false)?,
            _ => unreachable!("invalid file seal format"),
        }
        (input.notify)(Progress::Saving);
        Ok(())
    })
}

fn document_progress(mut notify: impl FnMut(Progress)) -> impl FnMut(core::ProgressEvent) {
    let mut bytes = 0;
    move |event| match event {
        core::ProgressEvent::Bytes(read) => {
            bytes = read;
            notify(Progress::DocumentBytes(read));
        }
        core::ProgressEvent::Finalizing => notify(Progress::DocumentFinalizing(bytes)),
        _ => {}
    }
}

fn run_file(
    job: Job,
    document: Option<&crate::documents::DocumentSource>,
    policy: Option<OutputPolicy<'_>>,
    format: FileFormat,
    mut notify: impl FnMut(Progress),
) -> Result<Completion, Failure> {
    if matches!(format, FileFormat::Archive) && !core::ARCHIVE_OUTPUT_AVAILABLE {
        return Err(Failure::ArchiveUnsupported);
    }
    if matches!(format, FileFormat::Standard | FileFormat::Recover)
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
    let ciphertext = matches!(
        job.operation,
        Operation::EncryptPassphrase(_) | Operation::EncryptRecipients(_)
    ) || matches!(format, FileFormat::ExportAge(_));
    let result = match job.operation {
        Operation::EncryptPassphrase(passphrase) => seal_file(
            &mut input,
            &job.destination,
            policy,
            &format,
            Encryption::Passphrase(passphrase),
        ),
        Operation::EncryptRecipients(recipients) => seal_file(
            &mut input,
            &job.destination,
            policy,
            &format,
            Encryption::Recipients(&recipients),
        ),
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
                if let Some(policy) = policy {
                    return policy.check(
                        ancestry,
                        document.filter(|source| source.is_library_source()),
                        &job.destination,
                        false,
                    );
                }
                if cfg!(test) {
                    Ok(())
                } else {
                    Err(Error::LibraryOutputBoundary)
                }
            };
            match &format {
                FileFormat::Archive => {
                    core::extract_checked_archive(&mut input, &job.destination, mode, None, &check)
                        .map(Completion::from)
                }
                FileFormat::Recover => core::recover_checked_document_file(
                    input.inner,
                    &job.destination,
                    mode,
                    Some(&mut document_progress(input.notify)),
                    &check,
                )
                .map(|()| Completion::Saved),
                FileFormat::ExportAge(keys) => seal_checked(&job.destination, policy, |output| {
                    core::export_standard_age(
                        input.inner,
                        output,
                        mode,
                        Encryption::Recipients(keys),
                        Some(&mut document_progress(input.notify)),
                    )
                }),
                FileFormat::Standard => {
                    core::write_checked_private_file(&job.destination, &check, |output| {
                        core::decrypt(&mut input, output, mode)?;
                        (input.notify)(Progress::Saving);
                        Ok(())
                    })
                    .map(|()| Completion::Saved)
                }
                FileFormat::Seal(_) => unreachable!("seal requires encryption credentials"),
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
        Error::DocumentHeader | Error::DocumentUnsupported | Error::DocumentAge => {
            Failure::DocumentHeader
        }
        Error::DocumentBinding => Failure::DocumentBinding,
        Error::DocumentMediaType => Failure::DocumentMediaType,
        Error::DocumentClock => Failure::DocumentClock,
        other if ciphertext => ciphertext_error(other),
        other => output_error(other),
    })
}

fn output_error(error: Error) -> Failure {
    match error {
        Error::LibraryOutputBoundary => Failure::DocumentsDestination,
        Error::ReviewedOutputChanged => Failure::ReviewedOutputChanged,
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

fn ciphertext_error(error: Error) -> Failure {
    match error {
        Error::ArchiveDestination(_) | Error::ArchiveDirectoryPermissions => {
            Failure::CiphertextDestination
        }
        Error::ArchiveDestinationIo(error) => Failure::CiphertextDestinationIo(error.kind()),
        Error::ArchiveEntry => Failure::TarInput,
        Error::ArchiveUnsupported(_) => Failure::VerifiedOutputUnsupported,
        Error::ArchiveCleanup { primary, .. } => {
            Failure::ArchiveCleanup(ciphertext_error(*primary).message())
        }
        other => output_error(other),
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
pub(crate) fn generate_checked_identity(
    path: &Path,
    kind: KeyKind,
    review: crate::documents::LibraryReview,
    selection: &crate::documents::OutputSelection,
) -> Result<String, Failure> {
    if !KEY_OUTPUT_AVAILABLE {
        return Err(Failure::VerifiedOutputUnsupported);
    }
    let fence = review
        .inspect()
        .map_err(|_| Failure::DocumentsDestination)?;
    let policy = OutputPolicy {
        fence: &fence,
        selection: Some(selection),
    };
    core::generate_checked_identity(path, kind, &|ancestry| {
        policy.check(ancestry, None, path, false)
    })
    .map(|key| key.as_str().to_owned())
    .map_err(output_error)
}

/// Whether the desktop includes both checked private output and its library fence.
pub(crate) const KEY_OUTPUT_AVAILABLE: bool = PRIVATE_OUTPUT_AVAILABLE;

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
