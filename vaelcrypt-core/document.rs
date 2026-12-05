//! Separate `.vcrypt` framing. Ordinary age operations do not recognize it.

use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};

use crate::{
    Credentials, Encryption, Error, ProgressEvent, Result,
    crypto::{encrypt_with, with_decrypted},
    progress::Progress,
    write_checked_private_file, write_new_ciphertext_file,
};

/// Leading bytes identifying a Vaelcrypt wrapper, independent of version.
/// A match alone does not establish that the rest of the header is valid.
pub const DOCUMENT_MAGIC: &[u8; 10] = b"vaelcrypt:";
const VERSION: u8 = 1;
const SUITE: u8 = 1;
const FIXED_LEN: usize = 23;
const MAX_HEADER_LEN: usize = FIXED_LEN + 255;
const MAX_TIMESTAMP: u64 = 253_402_300_799;
const BINARY_AGE_INTRO: &[u8; 22] = b"age-encryption.org/v1\n";
const TAG: &[u8] = b"vaelcrypt:bound-document:v1\0";

/// Public, unverified claims, not proof that any ciphertext is present. Do not
/// infer file safety, sender identity, correct time, or freshness from this.
pub struct DeclaredDocumentHeader {
    version: u8,
    suite: u8,
    encryption_unix_seconds: u64,
    media_type: String,
}

impl DeclaredDocumentHeader {
    /// Returns the wrapper major version.
    pub fn format_version(&self) -> u8 {
        self.version
    }

    /// Returns the payload profile ID (1 means binary age v1 with v1 binding).
    pub fn suite_id(&self) -> u8 {
        self.suite
    }

    /// Returns the claimed encryption time in whole POSIX seconds since the
    /// UTC epoch, not the source modification time or publication time.
    pub fn encryption_unix_seconds(&self) -> u64 {
        self.encryption_unix_seconds
    }

    /// Formats the unverified writer timestamp as UTC `YYYY-MM-DDTHH:MM:SSZ`.
    pub fn encryption_datetime_utc(&self) -> String {
        let date = time::OffsetDateTime::from_unix_timestamp(self.encryption_unix_seconds as i64)
            .expect("validated document timestamp fits years 1970–9999");
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            date.year(),
            u8::from(date.month()),
            date.day(),
            date.hour(),
            date.minute(),
            date.second()
        )
    }

    /// Returns the claimed original media type. Never use it to choose an
    /// output name, open a viewer, unpack data, or authorize other actions.
    pub fn media_type(&self) -> &str {
        &self.media_type
    }
}

/// Inspects only the clear header, advancing `input` by at most 278 bytes
/// without checking for a body or using credentials. Display returned values
/// as declared/unverified. For recovery, validate the actual stream again.
/// Reads can block: the byte bound is not a timeout.
///
/// # Version 1 wire format
///
/// In order: the 10 bytes [`DOCUMENT_MAGIC`], version byte `1`, total
/// public header length as big-endian `u16`, suite byte `1`, seconds since
/// the Unix epoch as big-endian `u64` (maximum `253402300799`), a one-byte
/// MIME length, and that many lowercase ASCII MIME bytes. Lengths must
/// agree and there is no padding or extension data in this version. Both
/// MIME components start with a lowercase ASCII letter or digit, followed
/// by up to 126 letters, digits, or `!#$&^_.+-`, separated by a single `/`.
///
/// Suite 1 is binary age v1. Its authenticated plaintext begins with
/// `vaelcrypt:bound-document:v1` plus NUL, then the 32-byte SHA-256 of the
/// exact public header, then the source bytes. The hash is not an
/// independent authenticator; it is protected by age's keyed
/// authentication. A successful recovery binds the claims to this
/// ciphertext, not to an author, a trusted MIME type, or a trusted clock.
///
/// # Example (Linux, using a private temporary directory)
///
/// ```
/// # #[cfg(target_os = "linux")]
/// fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use age::secrecy::ExposeSecret;
/// use std::{fs::File, io};
/// use vaelcrypt_core::{
///     Credentials, Encryption, Error, Identity, NoCallbacks, Recipient,
///     export_standard_age_file, inspect_document_header, recover_document_file,
///     seal_document_file,
/// };
///
/// fn guidance(error: Error) -> &'static str {
///     match error {
///         Error::DocumentUnsupported => "Unsupported document version or suite",
///         Error::DocumentBinding => "Document binding is missing or does not match",
///         Error::Io(ref io) if io.kind() == io::ErrorKind::UnexpectedEof => "Incomplete document; recopy it",
///         Error::OutputExists => "Choose a new destination; nothing was replaced",
///         _ => "Document operation failed",
///     }
/// }
///
/// let work = tempfile::tempdir()?;
/// let document = work.path().join("document.vcrypt");
/// let original = work.path().join("original");
/// let exported = work.path().join("export.age");
/// let source = age::x25519::Identity::generate();
/// let source_recipient: Recipient = source.to_public().to_string().parse()?;
/// seal_document_file(b"example".as_slice(), &document, "text/plain",
///     Encryption::Recipients(&[source_recipient]), None)?;
/// let keys = Identity::read(source.to_string().expose_secret().as_bytes(), NoCallbacks)?;
/// let export_key = age::x25519::Identity::generate();
/// let chosen_export_recipient: Recipient = export_key.to_public().to_string().parse()?;
/// let preview = inspect_document_header(File::open(&document)?).map_err(guidance)?;
/// let preview_label = format!(
///     "Declared / unverified: {}, {} UTC epoch seconds",
///     preview.media_type(), preview.encryption_unix_seconds()
/// ); // Render in the preview, not in logs or as a decision about file safety.
/// assert!(preview_label.starts_with("Declared / unverified:"));
///
/// // Separate explicit actions: reopen at byte zero and authenticate the
/// // actual bytes used for each action. The preview is not proof of validity.
/// recover_document_file(File::open(&document)?, &original, Credentials::Identities(&keys), None)
///     .map_err(guidance)?;
/// export_standard_age_file(
///     File::open(&document)?, &exported, Credentials::Identities(&keys),
///     Encryption::Recipients(&[chosen_export_recipient]), None,
/// ).map_err(guidance)?;
/// assert_eq!(std::fs::read(original)?, b"example");
/// Ok(())
/// }
/// # #[cfg(not(target_os = "linux"))]
/// # fn main() {}
/// ```
pub fn inspect_document_header(mut input: impl Read) -> Result<DeclaredDocumentHeader> {
    Ok(Header::read(&mut input)?.declared)
}

/// Seals exact source bytes into one new binary `.vcrypt` document. The
/// destination must be new and its parent trusted. The lowercase ASCII MIME
/// type has no parameters; use `application/octet-stream` if unknown.
/// An invalid writer media type returns [`Error::DocumentMediaType`].
///
/// **Privacy:** anyone holding the file can see its Vaelcrypt wrapper, declared
/// MIME type, and writer-reported UTC encryption time without the key, even
/// after a rename. Choose ordinary age if this disclosure is not acceptable.
/// Time is sampled once at the start. Publication requires finalized age
/// output; on failure no completed file is published. Progress counts only
/// source bytes, and does not signal publication. See
/// [`write_new_ciphertext_file`] for temporary-file and durability limits:
/// interruption can leave ciphertext staging containing the public header.
pub fn seal_document_file(
    input: impl Read,
    destination: &Path,
    media_type: &str,
    mode: Encryption<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    write_new_ciphertext_file(destination, |output| {
        seal_document(input, output, media_type, mode, observer)
    })
}

/// Writes a bound `.vcrypt` stream. The caller owns the destination and
/// must discard partial ciphertext on error; use a no-clobber transaction
/// such as [`crate::write_new_ciphertext_file`] to publish only on success.
/// MIME and clock time are public, as in [`seal_document_file`].
pub fn seal_document(
    input: impl Read,
    mut output: impl Write,
    media_type: &str,
    mode: Encryption<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::DocumentClock)?
        .as_secs();
    let header = encode_header(media_type, unix_seconds)?;
    let mut progress = Progress::new(observer);
    progress.phase(ProgressEvent::Preparing);
    output.write_all(&header)?;
    encrypt_with(output, mode, false, &mut progress, |output, progress| {
        output.write_all(TAG)?;
        output.write_all(&Sha256::digest(&header))?;
        progress.copy(input, output)?;
        progress.phase(ProgressEvent::Finalizing);
        Ok(())
    })
}

/// Recovers only the original bytes to a new file via the existing private
/// file publication backend. The destination must be new and satisfy
/// [`crate::write_new_file`]'s platform and directory requirements.
///
/// Start the input at byte zero, not at the position left by inspection.
/// No document bytes reach staging before the header binding check, and
/// nothing is published unless the whole age payload authenticates through
/// EOF. Success does not establish sender identity, MIME accuracy, correct
/// time, or freshness. Progress counts only original bytes, not publication.
/// A missing or wrong binding in decrypted data returns
/// [`Error::DocumentBinding`]; underlying age stream I/O errors, including
/// truncation, keep their original error.
pub fn recover_document_file(
    input: impl Read,
    destination: &Path,
    mode: Credentials<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    recover_checked_document_file(input, destination, mode, observer, &|_| Ok(()))
}

/// Like [`recover_document_file`], with an additional policy check on actual
/// destination ancestry, as in [`write_checked_private_file`]. Earlier
/// authenticated bytes may reach private staging after binding is verified,
/// but no visible destination is published if a later input chunk fails.
pub fn recover_checked_document_file(
    input: impl Read,
    destination: &Path,
    mode: Credentials<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
    check: &dyn Fn(&[File]) -> Result<()>,
) -> Result<()> {
    let mut progress = Progress::new(observer);
    write_checked_private_file(destination, check, |output| {
        with_bound_document(input, mode, &mut progress, |original, progress| {
            progress.copy(original, output)?;
            progress.phase(ProgressEvent::Finalizing);
            output.flush()?;
            Ok(())
        })
    })
}

/// Unlocks a `.vcrypt` document and streams only the original bytes into a
/// fresh standard binary age v1 file. The caller explicitly chooses new
/// credentials. The destination must be new and have a trusted parent.
///
/// This is not header removal: the new plaintext contains no wrapper binding
/// unless those bytes were part of the original. Publication requires complete
/// input authentication and finalized output, with no plaintext disk stage.
/// Progress reports source phases and original bytes, not export key setup or
/// publication. See [`recover_document_file`] for input and binding errors
/// and [`write_new_ciphertext_file`] for staging and durability limits.
pub fn export_standard_age_file(
    input: impl Read,
    destination: &Path,
    unlock: Credentials<'_>,
    seal: Encryption<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    write_new_ciphertext_file(destination, |output| {
        export_standard_age(input, output, unlock, seal, observer)
    })
}

/// Streams a bound document into fresh standard age ciphertext using the
/// caller's explicitly chosen credentials. The caller owns the ciphertext
/// stage, must discard it on error, and must publish only on success.
pub fn export_standard_age(
    input: impl Read,
    output: impl Write,
    unlock: Credentials<'_>,
    seal: Encryption<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    let mut progress = Progress::new(observer);
    with_bound_document(input, unlock, &mut progress, |original, progress| {
        encrypt_with(
            output,
            seal,
            false,
            &mut Progress::new(None),
            |output, _| {
                progress.copy(original, output)?;
                progress.phase(ProgressEvent::Finalizing);
                Ok(())
            },
        )
    })
}

fn with_bound_document(
    mut input: impl Read,
    mode: Credentials<'_>,
    progress: &mut Progress<'_>,
    consume_to_eof: impl FnOnce(&mut dyn Read, &mut Progress<'_>) -> Result<()>,
) -> Result<()> {
    progress.phase(ProgressEvent::Preparing);
    let header = Header::read(&mut input)?;
    let mut intro = [0; BINARY_AGE_INTRO.len()];
    read_framing(&mut input, &mut intro, Error::DocumentAge)?;
    if &intro != BINARY_AGE_INTRO {
        return Err(Error::DocumentAge);
    }
    // Replay only the checked binary introduction into the existing age
    // decoder, preserving its header and scrypt limits without a second pass.
    with_decrypted(
        intro.as_slice().chain(input),
        mode,
        progress,
        |plain, progress| {
            let mut binding = [0; TAG.len() + 32];
            read_binding(plain, &mut binding)?;
            let (tag, digest) = binding.split_at(TAG.len());
            // Both comparison values are public and fixed for this input.
            if tag != TAG || digest != &Sha256::digest(&header.bytes[..header.len])[..] {
                return Err(Error::DocumentBinding);
            }
            // Both callers copy with a nonempty buffer through age's authenticated
            // EOF regardless of document size, including empty original data.
            consume_to_eof(plain, progress)
        },
    )
}

struct Header {
    bytes: [u8; MAX_HEADER_LEN],
    len: usize,
    declared: DeclaredDocumentHeader,
}

impl Header {
    fn read(input: &mut impl Read) -> Result<Self> {
        let mut bytes = [0; MAX_HEADER_LEN];
        read_framing(input, &mut bytes[..11], Error::DocumentHeader)?;
        if &bytes[..10] != DOCUMENT_MAGIC {
            return Err(Error::DocumentHeader);
        }
        if bytes[10] != VERSION {
            return Err(Error::DocumentUnsupported);
        }
        read_framing(input, &mut bytes[11..14], Error::DocumentHeader)?;
        let len = u16::from_be_bytes([bytes[11], bytes[12]]) as usize;
        if !(FIXED_LEN + 3..=MAX_HEADER_LEN).contains(&len) {
            return Err(Error::DocumentHeader);
        }
        if bytes[13] != SUITE {
            return Err(Error::DocumentUnsupported);
        }
        read_framing(input, &mut bytes[14..FIXED_LEN], Error::DocumentHeader)?;
        let mut time = [0; 8];
        time.copy_from_slice(&bytes[14..22]);
        let encryption_unix_seconds = u64::from_be_bytes(time);
        if encryption_unix_seconds > MAX_TIMESTAMP || len != FIXED_LEN + bytes[22] as usize {
            return Err(Error::DocumentHeader);
        }
        read_framing(input, &mut bytes[FIXED_LEN..len], Error::DocumentHeader)?;
        let media_type = &bytes[FIXED_LEN..len];
        if !valid_media_type(media_type) {
            return Err(Error::DocumentHeader);
        }
        let declared = DeclaredDocumentHeader {
            version: bytes[10],
            suite: bytes[13],
            encryption_unix_seconds,
            media_type: str::from_utf8(media_type)
                .map_err(|_| Error::DocumentHeader)?
                .to_owned(),
        };
        Ok(Self {
            bytes,
            len,
            declared,
        })
    }
}

fn encode_header(media_type: &str, unix_seconds: u64) -> Result<Vec<u8>> {
    if !valid_media_type(media_type.as_bytes()) {
        return Err(Error::DocumentMediaType);
    }
    if unix_seconds > MAX_TIMESTAMP {
        return Err(Error::DocumentClock);
    }
    // The grammar limits each component to 127 bytes, plus one separator.
    let len = FIXED_LEN + media_type.len();
    let mut header = Vec::with_capacity(len);
    header.extend_from_slice(DOCUMENT_MAGIC);
    header.push(VERSION);
    header.extend_from_slice(&(len as u16).to_be_bytes());
    header.push(SUITE);
    header.extend_from_slice(&unix_seconds.to_be_bytes());
    header.push(media_type.len() as u8);
    header.extend_from_slice(media_type.as_bytes());
    Ok(header)
}

fn valid_media_type(value: &[u8]) -> bool {
    fn component(bytes: &[u8]) -> bool {
        let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        bytes.split_first().is_some_and(|(&first, rest)| {
            rest.len() <= 126
                && alphanumeric(first)
                && rest
                    .iter()
                    .all(|&byte| alphanumeric(byte) || b"!#$&^_.+-".contains(&byte))
        })
    }
    (3..=255).contains(&value.len())
        && value
            .iter()
            .position(|&byte| byte == b'/')
            .is_some_and(|slash| component(&value[..slash]) && component(&value[slash + 1..]))
}

fn read_framing(
    input: &mut (impl Read + ?Sized),
    output: &mut [u8],
    incomplete: Error,
) -> Result<()> {
    input.read_exact(output).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            incomplete
        } else {
            error.into()
        }
    })
}

fn read_binding(input: &mut dyn Read, mut remaining: &mut [u8]) -> Result<()> {
    // A clean plaintext EOF lacks a required binding. The age reader can
    // itself return UnexpectedEof for truncated ciphertext; keep that error
    // rather than claiming the header disagreed with any decrypted bytes.
    while !remaining.is_empty() {
        match input.read(remaining) {
            Ok(0) => return Err(Error::DocumentBinding),
            Ok(read) => remaining = &mut remaining[read..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
