//! Native controlling-terminal password entry, without inherited stdio.
//!
//! The 120-second bound applies to input, not to terminal setup, mode
//! restoration, or output syscalls. Locks coordinate cooperating Vaelcrypt
//! processes and can contend across consoles; they cannot stop other programs
//! from reading the terminal or altering its modes. Forced termination or
//! terminal loss can prevent restoration. Native macOS and Windows backends
//! are opt-in pending real terminal/console acceptance.

use std::time::Duration;
use zeroize::Zeroizing;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub(crate) use unix::{foreground, prompt};

pub(crate) enum Error {
    Terminal,
    Cancelled,
    PasswordLength,
}

type Result<T> = std::result::Result<T, Error>;
type Secret = Zeroizing<Vec<u8>>;
const MAX_PASSWORD_BYTES: usize = 64 * 1024;
const PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Read from an attached terminal only, after verified echo disable and
/// discard of pre-prompt input. Never prompt using redirected stdio.
pub(crate) fn request(label: &str) -> Result<Secret> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        unix::request(label)
    }
    #[cfg(windows)]
    {
        windows::request(label)
    }
}
