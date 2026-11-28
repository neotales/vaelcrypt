use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{AeadInPlace, Tag},
};
use std::{
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

use super::{Error, Result};

const MEMORY_KIB: u32 = 65_536;
const PASSES: u32 = 3;
const LANES: u32 = 4;
const KDF: [u8; 13] = [0x13, 0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 4];
const SUITE: &[u8; 8] = b"VCSQL\x02\x02\x00";
pub(crate) const OVERHEAD: usize = 24 + 16;
pub(crate) const WRAP_LEN: usize = 32 + OVERHEAD;
pub(crate) const HEADER_LEN: usize = 8 + 16 + 8 + 13 + 16 + WRAP_LEN;
pub(crate) type Key = Zeroizing<Box<[u8]>>;

#[derive(Default)]
struct KdfState {
    occupied: bool,
    waiting: u8,
}

struct KdfBudget {
    state: Mutex<KdfState>,
    ready: Condvar,
}

static KDF_BUDGET: KdfBudget = KdfBudget {
    state: Mutex::new(KdfState {
        occupied: false,
        waiting: 0,
    }),
    ready: Condvar::new(),
};

impl KdfBudget {
    fn acquire(&self, timeout: Duration, check: impl Fn() -> Result<()>) -> Result<KdfPermit<'_>> {
        let mut state = self.state.lock().expect("KDF budget mutex");
        if state.occupied {
            if state.waiting >= 32 {
                return Err(Error::Busy);
            }
            state.waiting += 1;
            let start = Instant::now();
            while state.occupied {
                if let Err(error) = check() {
                    state.waiting -= 1;
                    return Err(error);
                }
                let remaining = timeout.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    break;
                }
                (state, _) = self
                    .ready
                    .wait_timeout(state, remaining.min(Duration::from_millis(25)))
                    .expect("KDF budget mutex");
            }
            state.waiting -= 1;
            if state.occupied {
                return Err(Error::Busy);
            }
        }
        check()?;
        state.occupied = true;
        Ok(KdfPermit(self))
    }
}

struct KdfPermit<'a>(&'a KdfBudget);

impl Drop for KdfPermit<'_> {
    fn drop(&mut self) {
        self.0.state.lock().expect("KDF budget mutex").occupied = false;
        self.0.ready.notify_one();
    }
}

pub(crate) fn fill(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|_| Error::Entropy)
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    fill(&mut bytes)?;
    Ok(bytes)
}

fn empty_key() -> Key {
    Zeroizing::new(vec![0; 32].into_boxed_slice())
}

pub(crate) fn random_key() -> Result<Key> {
    let mut key = empty_key();
    fill(&mut key)?;
    Ok(key)
}

pub(crate) fn check_password(password: &[u8]) -> Result<()> {
    if password.is_empty() || password.len() > 1024 {
        return Err(Error::PasswordLength);
    }
    Ok(())
}

fn derive(password: &[u8], salt: &[u8], check: impl Fn() -> Result<()>) -> Result<Key> {
    check_password(password)?;
    let _permit = KDF_BUDGET.acquire(Duration::from_secs(10), &check)?;
    let params = Params::new(MEMORY_KIB, PASSES, LANES, Some(32)).map_err(|_| Error::Kdf)?;
    let count = params.block_count();
    let mut scratch = Zeroizing::new(Vec::new());
    scratch.try_reserve_exact(count).map_err(|_| Error::Kdf)?;
    scratch.resize(count, Block::new());
    check()?;
    let mut key = empty_key();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, &mut key, &mut scratch[..])
        .map_err(|_| Error::Kdf)?;
    check()?;
    Ok(key)
}

pub(crate) fn seal(key: &[u8], aad: &[u8], input: &[u8]) -> Result<Vec<u8>> {
    seal_using(key, aad, input, random)
}

fn seal_using(
    key: &[u8],
    aad: &[u8],
    input: &[u8],
    nonce: impl FnOnce() -> Result<[u8; 24]>,
) -> Result<Vec<u8>> {
    let nonce = nonce()?;
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Format)?;
    let mut buffer = Zeroizing::new(vec![0; input.len() + OVERHEAD]);
    buffer[..24].copy_from_slice(&nonce);
    let end = 24 + input.len();
    buffer[24..end].copy_from_slice(input);
    let tag = cipher
        .encrypt_in_place_detached((&nonce).into(), aad, &mut buffer[24..end])
        .map_err(|_| Error::Authentication)?;
    buffer[end..].copy_from_slice(&tag);
    // The copied buffer is ciphertext only.
    Ok(buffer.to_vec())
}

pub(crate) fn unseal(key: &[u8], aad: &[u8], input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if input.len() < OVERHEAD {
        return Err(Error::Format);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Format)?;
    let end = input.len() - 16;
    let mut buffer = Zeroizing::new(input[24..end].to_vec());
    cipher
        .decrypt_in_place_detached(
            input[..24].into(),
            aad,
            &mut buffer,
            Tag::<XChaCha20Poly1305>::from_slice(&input[end..]),
        )
        .map_err(|_| Error::Authentication)?;
    Ok(buffer)
}

pub(crate) fn unwrap(key: &[u8], aad: &[u8], input: &[u8]) -> Result<Key> {
    if input.len() != WRAP_LEN {
        return Err(Error::Format);
    }
    let bytes = unseal(key, aad, input)?;
    let mut secret = empty_key();
    secret.copy_from_slice(&bytes);
    Ok(secret)
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Header([u8; HEADER_LEN]);

impl Header {
    const SALT_START: usize = 45;
    const WRAP_START: usize = 61;

    pub(crate) fn create(
        uuid: [u8; 16],
        dek: &Key,
        password: &[u8],
        check: impl Fn() -> Result<()>,
    ) -> Result<Self> {
        let mut bytes = [0; HEADER_LEN];
        bytes[..8].copy_from_slice(SUITE);
        bytes[8..24].copy_from_slice(&uuid);
        bytes[24..32].copy_from_slice(&1u64.to_be_bytes());
        bytes[32..45].copy_from_slice(&KDF);
        fill(&mut bytes[Self::SALT_START..Self::WRAP_START])?;
        let mut header = Self(bytes);
        let key = derive(
            password,
            &header.0[Self::SALT_START..Self::WRAP_START],
            check,
        )?;
        let sealed = seal(&key, &header.password_aad(), dek)?;
        header.0[Self::WRAP_START..].copy_from_slice(&sealed);
        Ok(header)
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; HEADER_LEN] = bytes.try_into().map_err(|_| Error::Format)?;
        if &bytes[..8] != SUITE || bytes[32..45] != KDF || bytes[24..32] != 1u64.to_be_bytes() {
            return Err(Error::Format);
        }
        Ok(Self(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn uuid(&self) -> [u8; 16] {
        self.0[8..24].try_into().expect("fixed header")
    }

    pub(crate) fn aad(&self, domain: &[u8]) -> Vec<u8> {
        // Fixed domain strings include their terminator; every following component is fixed-width.
        let mut aad = Vec::from(domain);
        aad.extend_from_slice(&self.0[..32]);
        aad
    }

    fn password_aad(&self) -> Vec<u8> {
        let mut aad = self.aad(b"password-wrap\0");
        aad.extend_from_slice(&self.0[32..Self::WRAP_START]);
        aad
    }

    pub(crate) fn unlock(&self, password: &[u8], check: impl Fn() -> Result<()>) -> Result<Key> {
        let key = derive(password, &self.0[Self::SALT_START..Self::WRAP_START], check)?;
        unwrap(&key, &self.password_aad(), &self.0[Self::WRAP_START..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exact admission behavior without exposing a way to occupy the process-wide budget.
    #[test]
    fn kdf_budget_does_not_allocate_a_second_permit() {
        let budget = KdfBudget {
            state: Mutex::default(),
            ready: Condvar::new(),
        };
        let first = budget.acquire(Duration::ZERO, || Ok(())).unwrap();
        assert!(matches!(
            budget.acquire(Duration::ZERO, || Ok(())),
            Err(Error::Busy)
        ));
        assert!(matches!(
            budget.acquire(Duration::from_secs(1), || Err(Error::Cancelled)),
            Err(Error::Cancelled)
        ));
        drop(first);
        assert!(budget.acquire(Duration::ZERO, || Ok(())).is_ok());
    }

    // Exact crypto vectors: independent libargon2 raw v1.3 and libsodium IETF AEAD.
    #[test]
    fn fixed_crypto_vector() {
        let salt = std::array::from_fn::<_, 16, _>(|offset| offset as u8);
        let nonce = std::array::from_fn::<_, 24, _>(|offset| offset as u8);
        let key = derive(b"prototype fixed-vector password", &salt, || Ok(())).unwrap();
        assert_eq!(
            key.as_ref(),
            &[
                0x6f, 0xad, 0x1b, 0xfb, 0x8c, 0x67, 0xfa, 0x00, 0x70, 0xa5, 0x74, 0x43, 0xfc, 0x8c,
                0x76, 0x94, 0x15, 0x1e, 0x33, 0x5b, 0xb7, 0x91, 0x47, 0x8e, 0xd2, 0x80, 0xb7, 0xa0,
                0xb8, 0x37, 0x6c, 0xa6,
            ]
        );
        let sealed = seal_using(&key, b"field vector aad", b"synthetic fixture", || {
            Ok(nonce)
        })
        .unwrap();
        assert_eq!(
            &sealed[24..],
            &[
                0xbc, 0x77, 0x25, 0x9e, 0xae, 0xf2, 0x43, 0xbd, 0xd1, 0x55, 0xa6, 0x5e, 0x7a, 0x7b,
                0xcd, 0x67, 0x22, 0x12, 0xbf, 0x4e, 0x3c, 0x9c, 0xec, 0x2f, 0xa8, 0x2e, 0xa7, 0xd8,
                0xc7, 0x7c, 0x51, 0xa6, 0x7e,
            ]
        );
    }

    // RNG failure cannot be injected through the public API.
    #[test]
    fn entropy_failure_is_not_retried_or_substituted() {
        assert!(matches!(
            seal_using(&[0; 32], b"", b"synthetic", || Err(Error::Entropy)),
            Err(Error::Entropy)
        ));
    }
}
