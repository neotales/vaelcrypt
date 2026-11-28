use age::secrecy::ExposeSecret;
use ssh_cipher::Cipher;
use vaelcrypt_core::{Callbacks, Identity, NoCallbacks, Recipient, identity_recipients};
use zeroize::Zeroizing;

use super::{
    Error, Result,
    store::{Kind, Secret},
};

const MAX_BCRYPT_ROUNDS: u32 = 64;

/// Accept native age identities or already-encrypted OpenSSH identities only. Apply
/// the byte-bounded outer SSH preflight before calling the shared identity parser.
pub(super) fn kind(bytes: &[u8]) -> Result<Kind> {
    if bytes.starts_with(b"-----BEGIN ") {
        if !is_encrypted_openssh(bytes) {
            return Err(Error::Identity);
        }
        Ok(Kind::OpenSsh)
    } else {
        native(bytes)?;
        Ok(Kind::Age)
    }
}

fn native(bytes: &[u8]) -> Result<age::x25519::Identity> {
    let mut lines = bytes
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty() && !line.starts_with(b"#"));
    let line = lines.next().ok_or(Error::Identity)?;
    if lines.next().is_some() || !line.starts_with(b"AGE-SECRET-KEY-1") || line.len() > 100 {
        return Err(Error::Identity);
    }
    std::str::from_utf8(line)
        .map_err(|_| Error::Identity)?
        .parse()
        .map_err(|_| Error::Identity)
}

/// Retain only one canonical native age key, or the original encrypted OpenSSH bytes.
pub(super) fn normalize(bytes: Secret) -> Result<(Kind, Secret)> {
    if bytes.starts_with(b"-----BEGIN ") {
        parse(Kind::OpenSsh, &bytes, NoCallbacks)?;
        public(Kind::OpenSsh, &bytes)?;
        return Ok((Kind::OpenSsh, bytes));
    }
    let identity = native(&bytes)?;
    Ok((
        Kind::Age,
        Zeroizing::new(identity.to_string().expose_secret().as_bytes().to_vec()),
    ))
}

/// Parse only after checking that the authenticated field purpose matches its contents.
pub(super) fn parse(
    kind_expected: Kind,
    bytes: &[u8],
    callbacks: impl Callbacks,
) -> Result<Vec<Identity>> {
    if kind(bytes)? != kind_expected {
        return Err(Error::Identity);
    }
    Identity::read(bytes, callbacks).map_err(|_| Error::Identity)
}

/// Derive only canonical public keys; never emit comments from the identity file.
pub(super) fn public(kind: Kind, bytes: &[u8]) -> Result<Vec<Recipient>> {
    if kind == Kind::Age {
        return Ok(vec![
            native(bytes)?
                .to_public()
                .to_string()
                .parse()
                .map_err(|_| Error::Identity)?,
        ]);
    }
    if self::kind(bytes)? != kind {
        return Err(Error::Identity);
    }
    identity_recipients(bytes).map_err(|_| Error::Identity)
}

/// Validate the bounded outer OpenSSH container, not the encrypted key or passphrase.
/// Do not allocate from an attacker-controlled SSH string length.
pub(crate) fn is_encrypted_openssh(input: &[u8]) -> bool {
    let mut output = Zeroizing::new(vec![0; input.len()]);
    let Ok(mut decoder) = pem_rfc7468::Decoder::new_wrapped(input, 70) else {
        return false;
    };
    if decoder.type_label() != "OPENSSH PRIVATE KEY" {
        return false;
    }
    let Some(buffer) = output.get_mut(..decoder.remaining_len()) else {
        return false;
    };
    let Ok(decoded) = decoder.decode(buffer) else {
        return false;
    };
    if !decoder.is_finished() {
        return false;
    }
    let Some(mut fields) = decoded.strip_prefix(b"openssh-key-v1\0") else {
        return false;
    };
    let Some(cipher) = take_string(&mut fields)
        .and_then(|name| std::str::from_utf8(name).ok())
        .and_then(|name| Cipher::new(name).ok())
        .filter(|cipher| cipher.is_some())
    else {
        return false;
    };
    if take_string(&mut fields) != Some(b"bcrypt".as_slice()) {
        return false;
    }
    let Some(mut options) = take_string(&mut fields) else {
        return false;
    };
    if !take_string(&mut options).is_some_and(|salt| (1..=1024).contains(&salt.len()))
        || !matches!(word(&mut options), Some(1..=MAX_BCRYPT_ROUNDS))
        || !options.is_empty()
        || word(&mut fields) != Some(1)
        || !take_string(&mut fields).is_some_and(|key| !key.is_empty())
    {
        return false;
    }
    take_string(&mut fields)
        .is_some_and(|key| !key.is_empty() && key.len() % cipher.block_size() == 0)
        && fields.len() == if cipher.has_tag() { 16 } else { 0 }
}

fn take_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = word(input)? as usize;
    let (out, rest) = input.split_at_checked(size)?;
    *input = rest;
    Some(out)
}

fn word(input: &mut &[u8]) -> Option<u32> {
    let (value, rest) = input.split_first_chunk::<4>()?;
    *input = rest;
    Some(u32::from_be_bytes(*value))
}
