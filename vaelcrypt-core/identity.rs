use std::path::Path;
use std::{fs::File, io::Read};

use crate::crypto::{MAX_RECIPIENTS, read_identity_bytes, read_ssh_identity};
use crate::{Error, Recipient, Result};

/// Private-key formats this build can generate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyKind {
    /// Native age X25519 keypair.
    Age,
    /// OpenSSH Ed25519 keypair.
    SshEd25519,
}

/// Generates an unencrypted identity and atomically writes it to a new file.
/// Returns only the public recipient; no separate public file is created.
/// Requires a trusted destination directory; files are mode 0600 on Unix.
/// Uses [`crate::write_new_file`] and its filesystem and feature requirements.
pub fn generate_identity(path: &Path, kind: KeyKind) -> Result<Recipient> {
    generate_checked_identity(path, kind, &|_| Ok(()))
}

/// Generate an identity with a check on the actual retained output ancestry.
/// A rejected destination is never used for staging or publication.
pub fn generate_checked_identity(
    path: &Path,
    kind: KeyKind,
    check: &dyn Fn(&[File]) -> Result<()>,
) -> Result<Recipient> {
    generate_with(path, kind, false, check)
}

/// Generates an unencrypted identity like [`generate_identity`], but requires
/// unnamed plaintext staging. See [`crate::write_new_unnamed_file`] for the
/// filesystem and publication requirements. Always refuses Windows.
pub fn generate_identity_unnamed(path: &Path, kind: KeyKind) -> Result<Recipient> {
    generate_with(path, kind, true, &|_| Ok(()))
}

fn generate_with(
    path: &Path,
    kind: KeyKind,
    require_unnamed: bool,
    check: &dyn Fn(&[File]) -> Result<()>,
) -> Result<Recipient> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        use std::io::Write;

        let mut recipient = None;
        let write = |output: &mut File| {
            recipient = Some(match kind {
                KeyKind::Age => {
                    use age::secrecy::ExposeSecret;

                    let identity = age::x25519::Identity::generate();
                    let public = identity.to_public().to_string();
                    writeln!(output, "# public key: {public}")?;
                    writeln!(output, "{}", identity.to_string().expose_secret())?;
                    public.parse()?
                }
                KeyKind::SshEd25519 => {
                    use ssh_key::{Algorithm, LineEnding, PrivateKey};

                    let identity = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519)
                        .map_err(|_| Error::KeyGeneration)?;
                    let public = identity
                        .public_key()
                        .to_openssh()
                        .map_err(|_| Error::KeyGeneration)?;
                    let encoded = identity
                        .to_openssh(LineEnding::LF)
                        .map_err(|_| Error::KeyGeneration)?;
                    output.write_all(encoded.as_bytes())?;
                    public.parse()?
                }
            });
            Ok(())
        };
        if require_unnamed {
            crate::write_new_unnamed_file(path, write)?;
        } else {
            crate::write_checked_private_file(path, check, write)?;
        }
        recipient.ok_or(Error::KeyGeneration)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (path, kind, require_unnamed, check);
        Err(Error::KeyGenerationUnsupported)
    }
}

/// Derives the shareable public recipients from an identity file. Does not
/// unlock an encrypted OpenSSH key; its unverified embedded public field is
/// used and is not proof that the matching private key is present. Treat identity
/// files as private data, even when calling this method.
pub fn identity_recipients(input: impl Read) -> Result<Vec<Recipient>> {
    let bytes = read_identity_bytes(input)?;
    if bytes.starts_with(b"-----BEGIN ") {
        let key = age::ssh::Recipient::try_from(read_ssh_identity(&bytes)?)
            .map_err(|_| Error::Identity)?;
        Ok(vec![key.to_string().parse()?])
    } else {
        let identities =
            age::IdentityFile::from_buffer(bytes.as_slice()).map_err(|_| Error::Identity)?;
        let mut public = Vec::new();
        identities
            .write_recipients_file(&mut public)
            .map_err(|_| Error::Identity)?;
        let public = std::str::from_utf8(&public).map_err(|_| Error::Identity)?;
        let recipients = public.lines().map(str::parse).collect::<Result<Vec<_>>>()?;
        if recipients.len() > MAX_RECIPIENTS {
            return Err(Error::Limit);
        }
        Ok(recipients)
    }
}
