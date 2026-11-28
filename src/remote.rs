use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::str::FromStr;
use std::time::Duration;

use crate::{Error, Recipient, Result};

const MAX_BODY: usize = 256 * 1024;
const MAX_LINES: usize = 1024;

/// Validated forge account, written as `github:name`, `gitlab:name`,
/// `codeberg:name`, or `srht:name`. Provider origins are fixed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteSource {
    provider: &'static str,
    handle: String,
}

impl FromStr for RemoteSource {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let (provider, handle) = value.split_once(':').ok_or(Error::Name)?;
        let provider = match provider {
            "github" => "github",
            "gitlab" => "gitlab",
            "codeberg" => "codeberg",
            "srht" => "srht",
            _ => return Err(Error::Name),
        };
        if !valid_slug(handle) || (provider == "github" && handle.len() > 39) {
            return Err(Error::Name);
        }
        let handle = if matches!(provider, "github" | "gitlab" | "codeberg") {
            handle.to_ascii_lowercase()
        } else {
            handle.to_owned()
        };
        Ok(Self { provider, handle })
    }
}

impl fmt::Display for RemoteSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.provider, self.handle)
    }
}

impl RemoteSource {
    /// Returns the HTTPS endpoint. Redirects are not followed by [`fetch_keys`].
    pub fn endpoint(&self) -> String {
        let origin = match self.provider {
            "github" => "https://github.com/",
            "gitlab" => "https://gitlab.com/",
            "codeberg" => "https://codeberg.org/",
            "srht" => "https://meta.sr.ht/~",
            _ => unreachable!(),
        };
        format!("{origin}{}.keys", self.handle)
    }
}

pub(crate) fn valid_slug(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() <= 64
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
}

/// An untrusted, read-only observation of a forge account's compatible SSH keys.
#[derive(Debug)]
pub struct FetchedKeys {
    pub(crate) source: RemoteSource,
    pub(crate) keys: Vec<Recipient>,
    skipped: BTreeMap<String, usize>,
}

impl FetchedKeys {
    /// Parses a bounded UTF-8 SSH key response, dropping duplicate keys and counting
    /// unsupported SSH types. Fails on malformed data or no usable keys. This
    /// constructor performs no network operation and asserts no provenance.
    pub fn parse(source: RemoteSource, body: &[u8]) -> Result<Self> {
        if body.len() > MAX_BODY {
            return Err(Error::RemoteResponse);
        }
        let body = std::str::from_utf8(body).map_err(|_| Error::RemoteKeys)?;
        let mut keys = Vec::new();
        let mut skipped = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for (index, line) in body.lines().enumerate() {
            if index >= MAX_LINES || line.len() > 16 * 1024 {
                return Err(Error::RemoteKeys);
            }
            let line = line.trim_ascii();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let kind = line
                .split_ascii_whitespace()
                .next()
                .ok_or(Error::RemoteKeys)?;
            if matches!(kind, "ssh-ed25519" | "ssh-rsa") {
                let key: Recipient = line.parse().map_err(|_| Error::RemoteKeys)?;
                if seen.insert(key.as_str().to_owned()) {
                    keys.push(key);
                    if keys.len() > crate::crypto::MAX_RECIPIENTS {
                        return Err(Error::Limit);
                    }
                }
            } else if kind.len() <= 64
                && kind
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-@._".contains(&b))
                && matches!(
                    line.parse::<age::ssh::Recipient>(),
                    Err(age::ssh::ParseRecipientKeyError::Unsupported(_))
                )
            {
                *skipped.entry(kind.to_owned()).or_insert(0) += 1;
            } else {
                return Err(Error::RemoteKeys);
            }
        }
        if keys.is_empty() {
            let skipped_count = skipped.values().sum();
            return Err(if skipped_count == 0 {
                Error::RemoteKeys
            } else {
                Error::RemoteUnsupported(skipped_count)
            });
        }
        keys.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));
        Ok(Self {
            source,
            keys,
            skipped,
        })
    }

    /// The account whose keys were requested.
    pub fn source(&self) -> &RemoteSource {
        &self.source
    }

    /// Usable, deduplicated recipients, sorted by canonical key.
    pub fn keys(&self) -> &[Recipient] {
        &self.keys
    }

    /// Number of skipped entries per unsupported SSH type.
    pub fn skipped(&self) -> &BTreeMap<String, usize> {
        &self.skipped
    }
}

/// Fetches an explicit forge account over HTTPS with a 15-second total deadline,
/// no redirects/proxies, and a bounded body. Does not read or change local pins.
/// Call from a blocking worker rather than directly inside an async runtime.
pub fn fetch_keys(source: RemoteSource) -> Result<FetchedKeys> {
    let client = reqwest::blocking::Client::builder()
        .user_agent(concat!("vaelcrypt/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|error| Error::Remote(error.without_url()))?;
    let response = client
        .get(source.endpoint())
        .send()
        .map_err(|error| Error::Remote(error.without_url()))?;
    if response.status() != reqwest::StatusCode::OK
        || response
            .content_length()
            .is_some_and(|len| len > MAX_BODY as u64)
    {
        return Err(Error::RemoteResponse);
    }
    let mut body = Vec::new();
    response
        .take((MAX_BODY + 1) as u64)
        .read_to_end(&mut body)?;
    FetchedKeys::parse(source, &body)
}
