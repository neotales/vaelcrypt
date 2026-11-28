use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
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
    let client = reqwest::Client::builder()
        .user_agent(concat!("vaelcrypt/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|error| Error::Remote(error.without_url()))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let body = runtime.block_on(fetch_body(client.get(source.endpoint())))?;
    FetchedKeys::parse(source, &body)
}

async fn fetch_body(request: reqwest::RequestBuilder) -> Result<Vec<u8>> {
    let mut response = request
        .send()
        .await
        .map_err(|error| Error::Remote(error.without_url()))?;
    if response.status() != reqwest::StatusCode::OK
        || response
            .content_length()
            .is_some_and(|len| len > MAX_BODY as u64)
    {
        return Err(Error::RemoteResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| Error::Remote(error.without_url()))?
    {
        if chunk.len() > MAX_BODY - body.len() {
            return Err(Error::RemoteResponse);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    // This transport path cannot be exercised through the public fixed-HTTPS
    // endpoints using a deterministic loopback HTTP fixture.
    #[test]
    fn body_drips_do_not_reset_the_request_deadline() {
        let server = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = server.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n.")
                .unwrap();
            for _ in 0..7 {
                thread::sleep(Duration::from_millis(80));
                if stream.write_all(b".").is_err() {
                    break;
                }
            }
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let request = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(350))
            .build()
            .unwrap()
            .get(format!("http://{address}"));
        let result = runtime.block_on(fetch_body(request));
        drop(runtime);
        worker.join().unwrap();
        assert!(matches!(result, Err(Error::Remote(error)) if error.is_timeout()));
    }
}
