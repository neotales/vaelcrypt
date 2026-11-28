//! Plain, rate-limited progress lines. Never holds stderr across a prompt or an operation.

use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

use vaelcrypt_core::{ProgressEvent, Result};

const UPDATE_BYTES: u64 = 1024 * 1024;
const UPDATE_INTERVAL: Duration = Duration::from_millis(500);

/// Report completion only after the whole operation, including publication, returns success.
pub(super) fn track(
    operation: impl FnOnce(Option<&mut dyn FnMut(ProgressEvent)>) -> Result<()>,
) -> Result<()> {
    if !io::stderr().is_terminal() {
        return operation(None);
    }
    let mut progress = TerminalProgress {
        enabled: true,
        bytes: 0,
        next_check: UPDATE_BYTES,
        last_update: None,
    };
    operation(Some(&mut |event| progress.observe(event)))?;
    progress.line(format_args!("Complete."));
    Ok(())
}

struct TerminalProgress {
    enabled: bool,
    bytes: u64,
    next_check: u64,
    last_update: Option<Instant>,
}

impl TerminalProgress {
    fn observe(&mut self, event: ProgressEvent) {
        if !self.enabled {
            return;
        }
        match event {
            ProgressEvent::Preparing => self.line(format_args!("Preparing…")),
            ProgressEvent::DerivingKey => self.line(format_args!("Deriving passphrase key…")),
            ProgressEvent::Unlocking => self.line(format_args!("Unlocking age header…")),
            ProgressEvent::Streaming => self.line(format_args!("Streaming payload…")),
            ProgressEvent::Bytes(bytes) => {
                self.bytes = bytes;
                if bytes >= self.next_check {
                    // Don't check the clock on every read, even when reporting is due soon.
                    self.next_check = bytes.saturating_add(UPDATE_BYTES);
                    let now = Instant::now();
                    if self
                        .last_update
                        .is_none_or(|last| now - last >= UPDATE_INTERVAL)
                    {
                        self.last_update = Some(now);
                        self.line(format_args!("Streaming payload: {bytes} bytes."));
                    }
                }
            }
            ProgressEvent::Finalizing => {
                let bytes = self.bytes;
                self.line(format_args!(
                    "Finalizing ({bytes} payload bytes; publication pending)…"
                ));
            }
            _ => {}
        }
    }

    fn line(&mut self, message: std::fmt::Arguments<'_>) {
        if self.enabled && writeln!(io::stderr().lock(), "vcrypt: {message}").is_err() {
            // Loss of the display is not failure of the cryptographic operation.
            self.enabled = false;
        }
    }
}
