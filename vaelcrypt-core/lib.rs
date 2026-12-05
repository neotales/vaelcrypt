//! Local age encryption and pinned public-recipient management for Vaelcrypt clients.
//!
//! Use [`write_new_file`] for plaintext, or [`write_new_ciphertext_file`]
//! for ciphertext, so a failed stream does not appear as a completed output file.
//! Prefer dedicated age keys. SSH RSA support is intended for offline
//! interoperability: the upstream RSA dependency has [a timing advisory]
//! and should not be used for a remotely observable decryption service.
//!
//! [a timing advisory]: https://rustsec.org/advisories/RUSTSEC-2023-0071.html
//!
//! ```
//! # #[cfg(any(target_os = "linux", all(feature = "experimental-private-output", any(target_os = "macos", windows))))]
//! # fn main() -> vaelcrypt_core::Result<()> {
//! use std::fs::File;
//! use vaelcrypt_core::{
//!     Encryption, KeyKind, ProgressEvent, encrypt_with_progress, generate_identity,
//!     write_new_ciphertext_file,
//! };
//!
//! let directory = tempfile::tempdir()?;
//! let recipient = generate_identity(&directory.path().join("private"), KeyKind::Age)?;
//! let plaintext = directory.path().join("message");
//! std::fs::write(&plaintext, b"example message")?;
//! let mut bytes_read = 0;
//! let published = write_new_ciphertext_file(&plaintext.with_extension("age"), |output| {
//!     encrypt_with_progress(
//!         File::open(&plaintext)?, output, Encryption::Recipients(&[recipient]), false,
//!         Some(&mut |event| {
//!             if let ProgressEvent::Bytes(bytes) = event {
//!                 bytes_read = bytes;
//!             }
//!         }),
//!     )
//! });
//! published?; // Finalizing is not success; check the publication result.
//! assert_eq!(bytes_read, 15);
//! # Ok(())
//! # }
//! # #[cfg(not(any(target_os = "linux", all(feature = "experimental-private-output", any(target_os = "macos", windows)))))]
//! # fn main() {}
//! ```

pub mod appearance;
mod archive;
mod config_file;
mod crypto;
mod document;
mod identity;
mod keybook;
mod native_archive;
#[cfg(any(
    target_os = "linux",
    all(
        any(
            feature = "experimental-archive-output",
            feature = "experimental-library-output"
        ),
        any(target_os = "macos", windows)
    )
))]
mod platform_tree;
#[cfg(target_os = "macos")]
mod private_output_macos;
#[cfg(any(
    target_os = "linux",
    all(target_os = "macos", feature = "experimental-private-output")
))]
mod private_output_unix;
#[cfg(all(
    windows,
    any(
        feature = "experimental-private-output",
        feature = "experimental-archive-output",
        feature = "experimental-library-output"
    )
))]
mod private_output_windows;
mod progress;
mod remote;
mod sender;
mod zip_export;

#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
))]
pub use native_archive::create_archive_to;
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
))]
pub use platform_tree::VerifiedCiphertextTarget;
#[cfg(all(windows, feature = "experimental-library-output"))]
pub use platform_tree::{
    ReviewedWindowsPath, WindowsLibraryVolume, review_windows_library_volume, review_windows_path,
    windows_file_identity,
};
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
pub use zip_export::create_recipient_zip_to;

/// Whether this build includes retained ciphertext targets. APFS and NTFS
/// opt-ins are for native qualification, not indications of release support.
pub const VERIFIED_CIPHERTEXT_OUTPUT_AVAILABLE: bool = cfg!(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
));

/// Whether a leaf is in the publisher's reserved staging namespace. Readers
/// must not treat such entries as committed output or delete them by name.
pub fn is_ciphertext_stage_name(name: &std::ffi::OsStr) -> bool {
    let name = name.as_encoded_bytes();
    let prefix = b".vaelcrypt-stage-";
    name.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        || (cfg!(windows)
            && name.len() == 12
            && matches!(name[0], b'0' | b'1')
            && name[1..8].iter().all(u8::is_ascii_hexdigit)
            && name[8..11].eq_ignore_ascii_case(b".VC")
            && name[11].is_ascii_hexdigit())
}

pub use age::{Callbacks, NoCallbacks, secrecy::SecretString};
pub use archive::{encrypt_bundle, encrypt_bundle_with_progress};
pub use crypto::{
    Credentials, Encryption, Identity, Recipient, RecipientKind, decrypt, decrypt_with_progress,
    encrypt, encrypt_with_progress, write_checked_private_file, write_new_ciphertext_file,
    write_new_file, write_new_unnamed_file,
};
pub use document::{
    DOCUMENT_MAGIC, DeclaredDocumentHeader, export_standard_age, export_standard_age_file,
    inspect_document_header, recover_checked_document_file, recover_document_file, seal_document,
    seal_document_file,
};
pub use identity::{
    KeyKind, generate_checked_identity, generate_identity, generate_identity_unnamed,
    identity_recipients,
};
pub use keybook::{
    Contact, ContactRemoval, GroupAddition, GroupInspection, Keybook, Member, PinUpdate,
    ResolvedRecipient,
};
pub use native_archive::{
    create_archive, create_archive_with_progress, extract_archive, extract_archive_with_progress,
    extract_checked_archive,
};
pub use progress::ProgressEvent;
pub use remote::{FetchedKeys, RemoteSource, fetch_keys};
pub use sender::SenderSettings;
pub use zip_export::{
    ZipPasswordDelivery, create_encrypted_zip, create_encrypted_zip_report,
    create_encrypted_zip_report_with_progress, create_encrypted_zip_with_progress,
};

/// Whether this build enables a private file publication backend. macOS and
/// Windows require the experimental feature until native acceptance; the
/// destination must still satisfy the backend's filesystem requirements.
pub const PRIVATE_FILE_OUTPUT_AVAILABLE: bool = cfg!(any(
    target_os = "linux",
    all(
        feature = "experimental-private-output",
        any(target_os = "macos", windows)
    )
));

/// Whether extraction and recipient ZIP export are enabled in this build.
/// On macOS and Windows the experimental backend still requires a suitable
/// native local filesystem and explicitly trusted source/destination paths.
pub const ARCHIVE_OUTPUT_AVAILABLE: bool = cfg!(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
));

/// The requested tree was published without replacing an existing destination.
/// Neither state is safe to retry as if publication had failed.
#[must_use = "inspect the committed publication for an unconfirmed durability warning"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publication {
    /// The destination parent was synced after publication; not a power-loss guarantee.
    Synced,
    /// Parent sync failed or was unavailable. Verify the output; do not retry.
    DurabilityUnconfirmed,
}

/// Failures returned by the shared core. Messages do not echo user input or secrets.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The opened output parent did not match the live chooser-approved object.
    #[error("the selected output folder changed; choose it again")]
    ReviewedOutputChanged,
    /// The opened ancestry could not be verified against the protected library.
    #[error("destination is inside an excluded library or its identity could not be verified")]
    LibraryOutputBoundary,
    /// The automatic destination is not on a filesystem qualified for this policy.
    #[error("automatic Documents output requires a verified local Btrfs directory")]
    LibraryFilesystemUnsupported,
    /// Underlying stream or filesystem operation failed.
    #[error("I/O operation failed ({})", .0.kind())]
    Io(#[from] std::io::Error),
    /// The requested output already exists, including a symlink.
    #[error("output already exists; nothing was replaced")]
    OutputExists,
    /// The build does not enable a backend with the requested staging policy.
    #[error(
        "private file output is not available for this platform or staging policy in this build"
    )]
    PrivateOutputUnsupported,
    /// The filesystem does not support the required unlinked file publication.
    #[error("destination filesystem does not support unnamed private file output")]
    UnnamedOutputFilesystem,
    /// Linux publication is unavailable without accessible procfs descriptors.
    #[error("unnamed private file output requires accessible procfs")]
    UnnamedOutputProcfs,
    /// A destination ancestor was untrusted or the opened parent moved.
    #[error(
        "private output requires a stable, trusted directory path without symlinks or untrusted writable ancestors"
    )]
    PrivateOutputUntrustedParent,
    /// macOS could not guarantee owner-only unlinked staging and publication.
    #[error(
        "private output requires local APFS with ownership and verifiable ACLs, a user-owned parent with no extended ACL, and no ancestor ACL grants"
    )]
    PrivateOutputMacDestination,
    /// Windows could not verify the private destination or security descriptor.
    #[error(
        "private output requires a trusted local NTFS folder without reparse points and an owner-only protected DACL on the new file"
    )]
    PrivateOutputWindowsDestination,
    /// The input was not a supported public key.
    #[error(
        "invalid or unsupported recipient (expected age X25519, ssh-ed25519, or ssh-rsa ≥ 2048 bits)"
    )]
    Recipient,
    /// The per-user sender setting could not be read safely.
    #[error("could not read own public key settings")]
    SenderSettingsRead,
    /// The setting does not contain exactly one canonical public recipient.
    #[error("own public key settings are invalid; set or clear the configured key")]
    SenderSettingsInvalid,
    /// The per-user sender setting could not be changed.
    #[error("could not update own public key settings")]
    SenderSettingsWrite,
    /// The identity data is not a supported private key file.
    #[error("invalid or unsupported identity file")]
    Identity,
    /// The encrypted OpenSSH key requests more bcrypt work than this build allows.
    #[error("encrypted OpenSSH identity exceeds the limit of 64 bcrypt rounds")]
    SshWorkFactor,
    /// Failed to generate or serialize a private key.
    #[error("key generation failed")]
    KeyGeneration,
    /// No secure key generation backend is available in this build.
    #[error("key generation is not available on this platform")]
    KeyGenerationUnsupported,
    /// The two terminal passphrase prompts did not match.
    #[error("passphrases do not match")]
    PassphraseMismatch,
    /// No supported terminal was found during secure password prompt preflight.
    #[error(
        "secure password prompting requires an available foreground controlling terminal or attached Windows console"
    )]
    PasswordPromptUnavailable,
    /// Secure terminal setup, input or cleanup failed; no password is usable.
    #[error("secure password prompting failed; no password was accepted")]
    PasswordPromptFailed,
    /// Another Vaelcrypt prompt holds the terminal lease.
    #[error("another password prompt is already active on this terminal")]
    PasswordPromptBusy,
    /// Secure CLI prompting is disabled in this platform build.
    #[error("secure password prompting is disabled in this build")]
    PasswordPromptDisabled,
    /// Terminal password entry was cancelled or timed out.
    #[error("password entry cancelled")]
    PasswordPromptCancelled,
    /// Terminal input was empty, not UTF-8, or too long.
    #[error("enter a nonempty UTF-8 password of at most 65536 bytes")]
    InvalidPromptPassword,
    /// Bundle inputs must be regular files with distinct, portable basenames.
    #[error("bundle requires distinct portable file names and regular, non-symlink files")]
    BundleInput,
    /// A native archive input, member, or collision was rejected.
    #[error("archive contains an unsupported input, unsafe name, link, or conflicting entry")]
    ArchiveEntry,
    /// Archive extraction requires a private local parent under stable ancestors.
    #[error("unsafe archive destination: {0}")]
    ArchiveDestination(&'static str),
    /// Opening the destination, staging its contents, or publishing it failed.
    #[error("archive destination or staging I/O failed ({})", .0.kind())]
    ArchiveDestinationIo(#[source] std::io::Error),
    /// A new staging directory did not grant full access to its owner.
    #[error(
        "staging directory needs owner read, write, and search access; check the umask or creation policy"
    )]
    ArchiveDirectoryPermissions,
    /// Rollback also failed; private archive plaintext or ZIP staging may remain.
    #[error("{primary}; staging cleanup also failed ({})", cleanup.kind())]
    ArchiveCleanup {
        /// The error that prevented publication.
        #[source]
        primary: Box<Error>,
        /// The first error during best-effort cleanup.
        cleanup: std::io::Error,
    },
    /// The platform or destination does not support atomic archive extraction.
    #[error("archive extraction unavailable: {0}")]
    ArchiveUnsupported(&'static str),
    /// An archive crossed a resource budget.
    #[error("archive limit exceeded: {0}")]
    ArchiveLimit(&'static str),
    /// Extraction could not finish due to invalid data, late authentication, or input I/O.
    #[error("could not verify the archive (invalid or incomplete stream, or input I/O failure)")]
    ArchiveStream,
    /// The public document header is malformed or incomplete.
    #[error("invalid or incomplete Vaelcrypt document header")]
    DocumentHeader,
    /// The writer was given a media type outside the document grammar.
    #[error("invalid media type; use lowercase type/subtype without parameters")]
    DocumentMediaType,
    /// The wrapper format version or payload suite is not implemented.
    #[error("unsupported Vaelcrypt document format version or suite")]
    DocumentUnsupported,
    /// The wrapper does not contain the required binary age v1 stream.
    #[error("Vaelcrypt documents require a binary age v1 payload")]
    DocumentAge,
    /// The authenticated plaintext ended before the binding or its tag or digest did not match.
    #[error("Vaelcrypt document header is not bound to the encrypted payload")]
    DocumentBinding,
    /// The writer's system clock cannot be represented by the wrapper.
    #[error("system clock is outside the Vaelcrypt document timestamp range")]
    DocumentClock,
    /// Encrypted ZIP creation is not available in this build or on this filesystem.
    #[error("encrypted ZIP creation is unavailable in this build or on this filesystem")]
    ZipUnsupported,
    /// Invalid ZIP member selection, name collision, or detected source change.
    #[error("ZIP requires stable regular files with distinct portable basenames")]
    ZipInput,
    /// The ZIP destination parent could not be opened safely.
    #[error(
        "ZIP output needs a new portable directory name under an existing private parent and stable, link-free ancestors on a supported local filesystem"
    )]
    ZipDestination,
    /// ZIP writer could not start or finalize the stream.
    #[error("ZIP encoding failed")]
    ZipEncoding,
    /// The OS could not produce a random ZIP password.
    #[error("could not generate a ZIP password")]
    ZipRandom,
    /// The explicit plaintext channel was unavailable or failed before publication.
    #[error(
        "ZIP password handoff requires a working foreground controlling terminal; nothing was published"
    )]
    ZipPasswordHandoff,
    /// Legacy ZIP APIs only: the bundle is visible, but parent sync was not confirmed.
    #[error(
        "ZIP bundle was published, but its durability is unconfirmed; verify the requested output and do not retry"
    )]
    ZipPublishedNotSynced,
    /// ZIP extraction or decryption was requested through the ZIP command.
    #[error("ZIP extraction is disabled; no archive was opened")]
    ZipExtractionDisabled,
    /// A trust mutation was requested without a terminal to present the diff.
    #[error("forge import and refresh require an interactive terminal")]
    ConfirmationTerminal,
    /// The selected credential mode does not match the ciphertext.
    #[error("ciphertext requires a different credential mode (passphrase or identities)")]
    CredentialMode,
    /// An empty passphrase is not accepted.
    #[error("passphrase must not be empty")]
    EmptyPassphrase,
    /// No usable recipients or identities were supplied.
    #[error("at least one usable recipient or identity is required")]
    NoKeys,
    /// age rejected encryption inputs.
    #[error("age encryption failed")]
    Encrypt(#[from] age::EncryptError),
    /// age rejected a ciphertext or could not unlock it.
    #[error("age decryption failed: check credentials and ciphertext")]
    Decrypt(#[from] age::DecryptError),
    /// An identifier is malformed or reserved.
    #[error("invalid contact, group, or remote handle")]
    Name,
    /// A contact or group does not exist.
    #[error("contact or group not found")]
    NotFound,
    /// A contact or group with that name already exists.
    #[error("contact or group already exists")]
    AlreadyExists,
    /// An update had no usable keys or had malformed supported keys.
    #[error("remote response is empty or invalid; no pins changed")]
    RemoteKeys,
    /// Every published SSH key was of an unsupported type.
    #[error("forge returned no usable keys (skipped {0} unsupported SSH key(s)); no pins changed")]
    RemoteUnsupported(usize),
    /// A remote request failed; no pins were changed.
    #[error("forge request failed")]
    Remote(#[source] reqwest::Error),
    /// An unexpected HTTP status or oversized body was received.
    #[error("forge returned an unexpected status or oversized response")]
    RemoteResponse,
    /// The pins have changed since the diff was prepared.
    #[error("pins changed since preview; fetch and review again")]
    StaleUpdate,
    /// A contact removal review was invalidated before its checked write.
    #[error("keybook changed since contact review; review again")]
    StaleContact,
    /// A reviewed group or its memberships changed before a checked write.
    #[error("group changed since review; review again")]
    StaleGroup,
    /// The default Unix keybook exposes metadata outside the owning account.
    #[error(
        "default keybook must be owned by you: use mode 0700 for its directory and 0600 for its database and sidecars; close other clients first"
    )]
    KeybookNotPrivate,
    /// The proposal was prepared by another open keybook instance.
    #[error("proposal belongs to a different keybook instance; preview and review again")]
    WrongKeybook,
    /// Groups cannot reference themselves, directly or indirectly.
    #[error("group membership would form a cycle")]
    GroupCycle,
    /// A selected group would contribute no recipients.
    #[error("selected group is empty")]
    EmptyGroup,
    /// A keybook or recipient-graph limit was exceeded.
    #[error("keybook or recipient limit exceeded")]
    Limit,
    /// The database is not a recognized Vaelcrypt schema.
    #[error("unsupported keybook database format")]
    Schema,
    /// SQLite failed to complete an operation.
    #[error("keybook database operation failed")]
    Database(#[from] rusqlite::Error),
}

/// Result of a shared-core operation.
pub type Result<T> = std::result::Result<T, Error>;
