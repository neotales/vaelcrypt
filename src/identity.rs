use std::io::Read;
use std::path::Path;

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
/// This operation fails without writing on non-Unix platforms.
pub fn generate_identity(path: &Path, kind: KeyKind) -> Result<Recipient> {
    #[cfg(unix)]
    {
        use std::io::Write;

        let mut recipient = None;
        crate::write_new_file(path, |output| {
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
        })?;
        recipient.ok_or(Error::KeyGeneration)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, kind);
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
