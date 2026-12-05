use std::cell::Cell;
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use std::str::FromStr;

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::secrecy::{ExposeSecret, SecretString};
use age_core::format::{FileKey, Stanza};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Callbacks, Error, ProgressEvent, Result, progress::Progress};

pub(crate) const MAX_RECIPIENTS: usize = 128;
const MAX_SSH_BCRYPT_ROUNDS: u32 = 64;

/// Public key formats supported by this build.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecipientKind {
    /// Standard age X25519 key.
    Age,
    /// OpenSSH Ed25519 public key.
    SshEd25519,
    /// OpenSSH RSA public key of at least 2048 bits.
    SshRsa,
}

impl fmt::Display for RecipientKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Age => "age-x25519",
            Self::SshEd25519 => "ssh-ed25519",
            Self::SshRsa => "ssh-rsa",
        })
    }
}

/// A validated public key without comments. Parse from standard age or OpenSSH text;
/// SSH authorized-key options and certificates are not accepted.
#[derive(Clone, Debug)]
pub struct Recipient {
    text: String,
    inner: RecipientKey,
}

#[derive(Clone, Debug)]
enum RecipientKey {
    Age(age::x25519::Recipient),
    Ssh(age::ssh::Recipient),
}

impl Recipient {
    /// Returns the format of this validated key.
    pub fn kind(&self) -> RecipientKind {
        match &self.inner {
            RecipientKey::Age(_) => RecipientKind::Age,
            RecipientKey::Ssh(age::ssh::Recipient::SshEd25519(..)) => RecipientKind::SshEd25519,
            RecipientKey::Ssh(age::ssh::Recipient::SshRsa(..)) => RecipientKind::SshRsa,
        }
    }

    /// Returns the canonical public key; SSH comments are discarded.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Returns `SHA256:` plus unpadded Base64. SSH fingerprints match OpenSSH's;
    /// age fingerprints hash the canonical recipient text (no newline).
    pub fn fingerprint(&self) -> String {
        let hash = match &self.inner {
            RecipientKey::Age(_) => Sha256::digest(self.text.as_bytes()),
            RecipientKey::Ssh(
                age::ssh::Recipient::SshEd25519(blob, _) | age::ssh::Recipient::SshRsa(blob, _),
            ) => Sha256::digest(blob),
        };
        format!("SHA256:{}", STANDARD_NO_PAD.encode(hash))
    }

    fn backend(&self) -> &dyn age::Recipient {
        match &self.inner {
            RecipientKey::Age(key) => key,
            RecipientKey::Ssh(key) => key,
        }
    }
}

impl FromStr for Recipient {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        if value.len() > 16 * 1024 || value.contains(['\n', '\r', '\0']) {
            return Err(Error::Recipient);
        }
        let mut fields = value.split_ascii_whitespace();
        let kind = fields.next().ok_or(Error::Recipient)?;
        if matches!(kind, "ssh-ed25519" | "ssh-rsa") {
            let encoded = fields.next().ok_or(Error::Recipient)?;
            let blob = STANDARD
                .decode(encoded)
                .or_else(|_| STANDARD_NO_PAD.decode(encoded))
                .map_err(|_| Error::Recipient)?;
            // age's RSA parser can leave trailing bytes, but tags hash the
            // entire SSH blob. Require a complete canonical SSH wire encoding.
            let wire_key = ssh_key::PublicKey::from_bytes(&blob).map_err(|_| Error::Recipient)?;
            if wire_key.to_bytes().map_err(|_| Error::Recipient)? != blob {
                return Err(Error::Recipient);
            }
            let canonical = format!("{kind} {}", STANDARD_NO_PAD.encode(&blob));
            let key: age::ssh::Recipient = canonical.parse().map_err(|_| Error::Recipient)?;
            match &key {
                age::ssh::Recipient::SshEd25519(parsed, point)
                    if parsed == &blob
                        && blob.ends_with(point.compress().as_bytes())
                        && !point.is_small_order()
                        && point.is_torsion_free() => {}
                age::ssh::Recipient::SshRsa(parsed, _) if parsed == &blob => {}
                _ => return Err(Error::Recipient),
            }
            Ok(Self {
                text: key.to_string(),
                inner: RecipientKey::Ssh(key),
            })
        } else {
            if fields.next().is_some() {
                return Err(Error::Recipient);
            }
            let key: age::x25519::Recipient = kind.parse().map_err(|_| Error::Recipient)?;
            let text = key.to_string();
            let (_, bytes) = bech32::decode(&text).map_err(|_| Error::Recipient)?;
            let bytes: [u8; 32] = bytes.try_into().map_err(|_| Error::Recipient)?;
            // RFC 7748 accepts noncanonical coordinates for DH, but age
            // also binds the exact public key bytes into the wrapping salt.
            const FIELD_MODULUS_LE: [u8; 32] = {
                let mut p = [0xff; 32];
                p[0] = 0xed;
                p[31] = 0x7f;
                p
            };
            if bytes
                .iter()
                .rev()
                .cmp(FIELD_MODULUS_LE.iter().rev())
                .is_ge()
            {
                return Err(Error::Recipient);
            }
            let point = curve25519_dalek::MontgomeryPoint(bytes);
            // Reject low-order public points before age's X25519 wrap can panic on all-zero DH.
            if point.mul_clamped([0; 32]).to_bytes() == [0; 32] {
                return Err(Error::Recipient);
            }
            Ok(Self {
                text,
                inner: RecipientKey::Age(key),
            })
        }
    }
}

/// A decryption identity. Never prints or serializes private key material.
pub struct Identity(Box<dyn age::Identity + Send + Sync>);

impl Identity {
    /// Parses an age X25519 identity file or a single OpenSSH Ed25519/RSA identity
    /// from a reader. Reads at most 1 MiB plus one byte and closes the reader on
    /// return. Encrypted keys must parse as a single OpenSSH key and use bcrypt
    /// with at most 64 rounds. During [`decrypt`], a matching stanza type and
    /// public key tag may trigger one synchronous passphrase request per identity.
    /// The tag is not authenticated at that point. Skipped or failed unlocks
    /// allow other identities to be tried, without re-prompting.
    pub fn read(input: impl Read, callbacks: impl Callbacks) -> Result<Vec<Self>> {
        Self::read_with_passphrase(
            input,
            move |prompt| Ok(callbacks.request_passphrase(prompt)),
        )
    }

    /// Like [`Self::read`], but a failed passphrase request aborts the entire
    /// unlock. Return `Ok(None)` to skip this identity, `Ok(Some(...))` to
    /// try a password, or `Err` to stop before trying another identity or
    /// reading any decrypted payload. A wrong entered password still allows
    /// the next identity to be tried.
    pub fn read_with_passphrase(
        input: impl Read,
        request: impl Fn(&str) -> Result<Option<SecretString>> + Send + Sync + 'static,
    ) -> Result<Vec<Self>> {
        let bytes = read_identity_bytes(input)?;
        if bytes.starts_with(b"-----BEGIN ") {
            // age does not expose KDF parameters. Inspect with ssh-key, then
            // give age the checked container reserialized from that one parse.
            let checked = bounded_encrypted_ssh(&bytes)?;
            let key =
                read_ssh_identity(checked.as_ref().map_or(bytes.as_slice(), |s| s.as_bytes()))?;
            let backend: Box<dyn age::Identity + Send + Sync> = match key {
                age::ssh::Identity::Encrypted(encrypted) => {
                    if checked.is_none() {
                        return Err(Error::Identity);
                    }
                    let public = age::ssh::Recipient::try_from(age::ssh::Identity::Encrypted(
                        encrypted.clone(),
                    ))
                    .map_err(|_| Error::Identity)?;
                    let (stanza_type, blob) = match &public {
                        age::ssh::Recipient::SshEd25519(blob, _) => ("ssh-ed25519", blob),
                        age::ssh::Recipient::SshRsa(blob, _) => ("ssh-rsa", blob),
                    };
                    // age v1 SSH stanzas use the first four SHA-256 bytes of
                    // the wire-format SSH public key, encoded without padding.
                    let tag = STANDARD_NO_PAD.encode(&Sha256::digest(blob)[..4]);
                    Box::new(LockedSshIdentity {
                        encrypted,
                        request,
                        stanza_type,
                        tag,
                    })
                }
                _ => Box::new(key),
            };
            Ok(vec![Self(backend)])
        } else {
            let keys = age::IdentityFile::from_buffer(bytes.as_slice())
                .map_err(|_| Error::Identity)?
                .into_identities()?;
            if keys.is_empty() {
                return Err(Error::NoKeys);
            }
            if keys.len() > MAX_RECIPIENTS {
                return Err(Error::Limit);
            }
            Ok(keys.into_iter().map(Self).collect())
        }
    }
}

fn bounded_encrypted_ssh(bytes: &[u8]) -> Result<Option<Zeroizing<String>>> {
    if !bytes.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
        return Ok(None);
    }
    let parsed = ssh_key::PrivateKey::from_openssh(bytes).map_err(|_| Error::Identity)?;
    if !parsed.is_encrypted() {
        return Ok(None);
    }
    let ssh_key::Kdf::Bcrypt { rounds, salt } = parsed.kdf() else {
        return Err(Error::Identity);
    };
    if salt.is_empty() || *rounds == 0 {
        return Err(Error::Identity);
    }
    if *rounds > MAX_SSH_BCRYPT_ROUNDS {
        return Err(Error::SshWorkFactor);
    }
    parsed
        .to_openssh(ssh_key::LineEnding::LF)
        .map(Some)
        .map_err(|_| Error::Identity)
}

struct LockedSshIdentity<C> {
    encrypted: age::ssh::EncryptedKey,
    request: C,
    stanza_type: &'static str,
    tag: String,
}

impl<C: Fn(&str) -> Result<Option<SecretString>> + Send + Sync> age::Identity
    for LockedSshIdentity<C>
{
    fn unwrap_stanza(
        &self,
        stanza: &Stanza,
    ) -> Option<std::result::Result<FileKey, age::DecryptError>> {
        self.unwrap_stanzas(std::slice::from_ref(stanza))
    }

    fn unwrap_stanzas(
        &self,
        stanzas: &[Stanza],
    ) -> Option<std::result::Result<FileKey, age::DecryptError>> {
        let matches = |stanza: &&Stanza| {
            stanza.tag == self.stanza_type && stanza.args.first() == Some(&self.tag)
        };
        let mut candidates = stanzas.iter().filter(matches).peekable();
        candidates.peek()?;
        let passphrase = match (self.request)("SSH identity passphrase: ") {
            Ok(passphrase) => passphrase?,
            Err(error) => {
                // age stops on Some(Err) rather than trying another identity.
                return Some(Err(age::DecryptError::Io(io::Error::other(
                    IdentityPromptFailure(error),
                ))));
            }
        };
        let unlocked = age::ssh::Identity::Unencrypted(self.encrypted.decrypt(passphrase).ok()?);
        candidates.find_map(|stanza| unlocked.unwrap_stanza(stanza))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("identity passphrase request failed")]
struct IdentityPromptFailure(Error);

fn unlock_error(error: age::DecryptError) -> Error {
    match error {
        age::DecryptError::Io(error) => match error.downcast::<IdentityPromptFailure>() {
            Ok(failure) => failure.0,
            Err(other) => Error::Decrypt(age::DecryptError::Io(other)),
        },
        other => Error::Decrypt(other),
    }
}

pub(crate) fn read_identity_bytes(input: impl Read) -> Result<Zeroizing<Vec<u8>>> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let mut bytes = Zeroizing::new(Vec::new());
    input.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

pub(crate) fn read_ssh_identity(bytes: &[u8]) -> Result<age::ssh::Identity> {
    let key = age::ssh::Identity::from_buffer(bytes, None).map_err(|_| Error::Identity)?;
    if matches!(key, age::ssh::Identity::Unsupported(_)) {
        return Err(Error::Identity);
    }
    Ok(key)
}

/// Mutually exclusive age v1 encryption modes.
pub enum Encryption<'a> {
    /// Encrypt to one or more public recipients (at most 128). To retain
    /// sender access, include a recipient whose private key you control.
    Recipients(&'a [Recipient]),
    /// Encrypt to a nonempty passphrase using age scrypt.
    Passphrase(SecretString),
}

/// Credential mode for an age v1 ciphertext.
pub enum Credentials<'a> {
    /// One or more private identities (at most 128), tried in order.
    Identities(&'a [Identity]),
    /// Nonempty passphrase for an age scrypt ciphertext.
    Passphrase(SecretString),
}

/// Streams a complete age v1 file, optionally ASCII-armored, then flushes the
/// output. On error the writer may contain a prefix; for files use
/// [`write_new_ciphertext_file`].
pub fn encrypt(
    input: impl Read,
    output: impl Write,
    mode: Encryption<'_>,
    armor: bool,
) -> Result<()> {
    encrypt_with_progress(input, output, mode, armor, None)
}

/// Like [`encrypt`], optionally reporting phases and cumulative source bytes
/// read via a synchronous observer. The observer does not signal publication.
pub fn encrypt_with_progress(
    input: impl Read,
    output: impl Write,
    mode: Encryption<'_>,
    armor: bool,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    let mut progress = Progress::new(observer);
    progress.phase(ProgressEvent::Preparing);
    encrypt_with(output, mode, armor, &mut progress, |output, progress| {
        progress.copy(input, output)?;
        progress.phase(ProgressEvent::Finalizing);
        Ok(())
    })
}

pub(crate) fn encrypt_with(
    output: impl Write,
    mode: Encryption<'_>,
    armor: bool,
    progress: &mut Progress<'_>,
    write: impl FnOnce(&mut dyn Write, &mut Progress<'_>) -> Result<()>,
) -> Result<()> {
    let encryptor = match mode {
        Encryption::Recipients(keys) => recipient_encryptor(keys)?,
        Encryption::Passphrase(passphrase) => {
            check_passphrase(&passphrase)?;
            progress.phase(ProgressEvent::DerivingKey);
            let mut key = age::scrypt::Recipient::new(passphrase);
            key.set_work_factor(18);
            age::Encryptor::with_recipients(std::iter::once(&key as &dyn age::Recipient))?
        }
    };
    let format = if armor {
        Format::AsciiArmor
    } else {
        Format::Binary
    };
    let mut output = encryptor.wrap_output(ArmoredWriter::wrap_output(output, format)?)?;
    progress.phase(ProgressEvent::Streaming);
    write(&mut output, progress)?;
    output.finish()?.finish()?.flush()?;
    Ok(())
}

pub(crate) fn recipient_encryptor(keys: &[Recipient]) -> Result<age::Encryptor> {
    check_key_count(keys.len())?;
    Ok(age::Encryptor::with_recipients(
        keys.iter().map(Recipient::backend),
    )?)
}

/// Streams binary or armored age v1 data and validates the final chunk.
/// The writer may receive authenticated earlier chunks before a later failure.
/// For a destination file use [`write_new_file`] for private staging and publication
/// only on success. Direct callers are responsible for securing any partial output.
/// Headers are limited to 128 KiB and scrypt work factors to `N <= 2^19`.
pub fn decrypt(input: impl Read, output: impl Write, mode: Credentials<'_>) -> Result<()> {
    decrypt_with_progress(input, output, mode, None)
}

/// Like [`decrypt`], optionally reporting phases and cumulative plaintext bytes
/// read. Earlier authenticated chunks do not prove that the stream is complete;
/// the observer does not signal successful authentication or publication.
pub fn decrypt_with_progress(
    input: impl Read,
    mut output: impl Write,
    mode: Credentials<'_>,
    observer: Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    let mut progress = Progress::new(observer);
    progress.phase(ProgressEvent::Preparing);
    with_decrypted(input, mode, &mut progress, |plaintext, progress| {
        progress.copy(plaintext, &mut output)?;
        progress.phase(ProgressEvent::Finalizing);
        output.flush()?;
        Ok(())
    })
}

pub(crate) fn with_decrypted<T>(
    mut input: impl Read,
    mode: Credentials<'_>,
    progress: &mut Progress<'_>,
    consume: impl FnOnce(&mut dyn Read, &mut Progress<'_>) -> Result<T>,
) -> Result<T> {
    const MARKER: &[u8; 34] = b"-----BEGIN AGE ENCRYPTED FILE-----";
    let mut prefix = [0; MARKER.len()];
    input.read_exact(&mut prefix)?;
    let armored = &prefix == MARKER;
    let input = prefix.as_slice().chain(input);
    let input = ArmoredReader::new(ArmorLineLimit {
        input,
        armored,
        line_len: 0,
    });
    let header_remaining = Cell::new(Some(128 * 1024));
    let input = age::Decryptor::new_buffered(BufReader::new(HeaderLimit {
        input,
        remaining: &header_remaining,
    }))?;
    header_remaining.set(None);
    let mut plaintext = match mode {
        Credentials::Identities(keys) if !input.is_scrypt() => {
            check_key_count(keys.len())?;
            progress.phase(ProgressEvent::Unlocking);
            input
                .decrypt(keys.iter().map(|key| key.0.as_ref() as &dyn age::Identity))
                .map_err(unlock_error)?
        }
        Credentials::Passphrase(passphrase) if input.is_scrypt() => {
            check_passphrase(&passphrase)?;
            progress.phase(ProgressEvent::Unlocking);
            let mut key = age::scrypt::Identity::new(passphrase);
            // At N = 2^19, scrypt's main allocation is approximately 512 MiB.
            key.set_max_work_factor(19);
            input.decrypt(std::iter::once(&key as &dyn age::Identity))?
        }
        _ => return Err(Error::CredentialMode),
    };
    progress.phase(ProgressEvent::Streaming);
    consume(&mut plaintext, progress)
}

struct HeaderLimit<'a, R> {
    input: R,
    remaining: &'a Cell<Option<usize>>,
}

impl<R: Read> Read for HeaderLimit<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(remaining) = self.remaining.get() {
            let len = remaining.min(bytes.len());
            let read = self.input.read(&mut bytes[..len])?;
            self.remaining.set(Some(remaining - read));
            Ok(read)
        } else {
            self.input.read(bytes)
        }
    }
}

struct ArmorLineLimit<R> {
    input: R,
    armored: bool,
    line_len: usize,
}

impl<R: Read> Read for ArmorLineLimit<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let read = self.input.read(bytes)?;
        if self.armored {
            for segment in bytes[..read].split_inclusive(|byte| *byte == b'\n') {
                self.line_len += segment.len();
                if self.line_len > 1024 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if segment.ends_with(b"\n") {
                    self.line_len = 0;
                }
            }
        }
        Ok(read)
    }
}

fn check_key_count(count: usize) -> Result<()> {
    match count {
        0 => Err(Error::NoKeys),
        1..=MAX_RECIPIENTS => Ok(()),
        _ => Err(Error::Limit),
    }
}

fn check_passphrase(value: &SecretString) -> Result<()> {
    if value.expose_secret().is_empty() {
        return Err(Error::EmptyPassphrase);
    }
    Ok(())
}

/// Stages sensitive data privately, syncs it, and publishes only after `write`
/// succeeds, without replacing any existing entry. Use a trusted, stable output
/// folder. This does not sync directory metadata or guarantee secure deletion.
/// `write` can write, seek and read back its data through the borrowed file.
/// It must not change file permissions or duplicate or retain the handle.
/// See [`write_new_unnamed_file`] for the filesystem requirements on Linux and
/// macOS. Windows requires local fixed NTFS without reparse points in the
/// destination path and a trusted directory ACL chain. Its named, owner-only
/// staging file denies shared data access. Delete-on-close can wait for
/// compatible metadata handles to close; an OS or storage failure can leave
/// private residue. Never remove a staging entry while Vaelcrypt is running.
/// macOS and Windows require the `experimental-private-output` Cargo feature.
/// Other builds without a backend return [`Error::PrivateOutputUnsupported`]
/// before invoking `write`; an occupied destination returns [`Error::OutputExists`].
pub fn write_new_file(path: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    write_checked_private_file(path, &|_| Ok(()), write)
}

/// As [`write_new_file`], with an additional check on the actual opened
/// destination ancestry, ordered from filesystem root through output parent.
/// A rejection runs before staging and no path fallback is attempted.
pub fn write_checked_private_file(
    path: &Path,
    check: &dyn Fn(&[File]) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    #[cfg(all(windows, feature = "experimental-private-output"))]
    {
        crate::private_output_windows::publish(path, check, write)
    }
    #[cfg(not(all(windows, feature = "experimental-private-output")))]
    {
        write_checked_unnamed_file(path, check, write)
    }
}

/// Stages sensitive data in an unlinked mode-0600 inode and publishes it without
/// replacement only after `write` succeeds. Requires Linux with `O_TMPFILE` and
/// procfs, or macOS with local APFS supporting descriptor-based cloning and an
/// owner-controlled parent without an extended ACL. On macOS an empty file is
/// created and unlinked before invoking `write`. No plaintext has a staging name.
/// The path must end in a filename, not a separator or dot component. Use a trusted,
/// stable destination directory; directory metadata is not synced. Ancestors
/// must be root- or user-owned with no symlinks or untrusted write access.
/// Root-owned sticky ancestors may be traversed but cannot be the output parent.
/// macOS requires the `experimental-private-output` Cargo feature. Windows
/// does not support this stricter variant; it returns an error
/// without invoking `write`. `write` can write, seek and read back its data but
/// must not change file permissions or duplicate or retain the handle.
pub fn write_new_unnamed_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    write_checked_unnamed_file(path, &|_| Ok(()), write)
}

fn write_checked_unnamed_file(
    path: &Path,
    check: &dyn Fn(&[File]) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        publish_unnamed(path, check, write)
    }
    #[cfg(all(target_os = "macos", feature = "experimental-private-output"))]
    {
        crate::private_output_macos::publish(path, check, write)
    }
    #[cfg(not(any(
        target_os = "linux",
        all(target_os = "macos", feature = "experimental-private-output")
    )))]
    {
        let _ = (path, check, write);
        Err(Error::PrivateOutputUnsupported)
    }
}

/// Stages only ciphertext, then syncs and publishes it without replacing any
/// existing entry. Temporary files have mode 0600 on Unix but may inherit the
/// destination directory's ACLs on Windows. Never use this for plaintext or
/// private keys. Use a trusted, stable directory; a crash can leave a temporary
/// file behind and directory metadata is not synced.
pub fn write_new_ciphertext_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    publish_file(path, write)
}

fn publish_file(path: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    let parent = vacant_parent(path)?;
    let mut pending = tempfile::NamedTempFile::new_in(parent)?;
    write(pending.as_file_mut())?;
    pending.as_file().sync_all()?;
    pending
        .persist_noclobber(path)
        .map_err(|err| publication_error(err.error))?;
    Ok(())
}

fn vacant_parent(path: &Path) -> Result<&Path> {
    let Some(parent) = path.parent().filter(|_| path.file_name().is_some()) else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    match path.symlink_metadata() {
        Ok(_) => Err(Error::OutputExists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(parent),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn publication_error(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::AlreadyExists {
        Error::OutputExists
    } else {
        error.into()
    }
}

#[cfg(target_os = "linux")]
fn publish_unnamed(
    path: &Path,
    check: &dyn Fn(&[File]) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    use rustix::fs::{
        AtFlags, Mode, OFlags, PROC_SUPER_MAGIC, fchmod, fstat, fstatfs, linkat, open, openat,
        statat,
    };
    use rustix::io::Errno;
    use std::os::fd::AsRawFd;

    let destination = crate::private_output_unix::Destination::open(path)?;
    check(destination.ancestry())?;
    let directory = destination.directory();
    let permissions = Mode::RUSR | Mode::WUSR;
    let mut pending = File::from(
        openat(
            directory,
            ".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            permissions,
        )
        .map_err(|err| match err {
            Errno::OPNOTSUPP | Errno::ISDIR | Errno::INVAL => Error::UnnamedOutputFilesystem,
            other => io::Error::from(other).into(),
        })?,
    );
    // `openat` applies the process umask; set the final mode explicitly.
    fchmod(&pending, permissions).map_err(io::Error::from)?;
    let proc_fds = open(
        "/proc/self/fd",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::UnnamedOutputProcfs)?;
    let fs = fstatfs(&proc_fds).map_err(|_| Error::UnnamedOutputProcfs)?;
    if fs.f_type != PROC_SUPER_MAGIC {
        return Err(Error::UnnamedOutputProcfs);
    }
    let fd_name = pending.as_raw_fd().to_string();
    // Verify this really is our descriptor directory before writing.
    let via_proc = statat(&proc_fds, fd_name.as_str(), AtFlags::empty())
        .map_err(|_| Error::UnnamedOutputProcfs)?;
    let staged = fstat(&pending).map_err(io::Error::from)?;
    if (via_proc.st_dev, via_proc.st_ino) != (staged.st_dev, staged.st_ino) {
        return Err(Error::UnnamedOutputProcfs);
    }
    write(&mut pending)?;
    pending.sync_all()?;
    destination.recheck()?;
    check(destination.ancestry())?;
    // Unlike AT_EMPTY_PATH, linking through procfs does not need a capability.
    linkat(
        &proc_fds,
        fd_name.as_str(),
        directory,
        destination.name(),
        AtFlags::SYMLINK_FOLLOW,
    )
    .map_err(|err| publication_error(err.into()))?;
    Ok(())
}
