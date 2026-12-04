//! Plain, rate-limited progress lines. No writes to the inherited stderr descriptor.

use vaelcrypt_core::{ProgressEvent, Result};

/// Report completion only after the whole operation, including publication, returns success.
pub(super) fn track<T>(
    operation: impl FnOnce(Option<&mut dyn FnMut(ProgressEvent)>) -> Result<T>,
) -> Result<T> {
    #[cfg(target_os = "linux")]
    {
        linux::track(operation)
    }
    #[cfg(not(target_os = "linux"))]
    {
        operation(None)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{File, OpenOptions};
    use std::io::{self, IsTerminal};
    use std::marker::PhantomData;
    use std::mem::MaybeUninit;
    use std::os::unix::fs::OpenOptionsExt;
    use std::ptr;
    use std::time::{Duration, Instant};

    use rustix::{process::getpgrp, termios::tcgetpgrp};
    use vaelcrypt_core::{ProgressEvent, Result};

    const UPDATE_BYTES: u64 = 1024 * 1024;
    const UPDATE_INTERVAL: Duration = Duration::from_millis(500);

    pub(super) fn track<T>(
        operation: impl FnOnce(Option<&mut dyn FnMut(ProgressEvent)>) -> Result<T>,
    ) -> Result<T> {
        let Some(terminal) = open_foreground_stderr() else {
            return operation(None);
        };
        let mut progress = TerminalProgress {
            terminal: Some(terminal),
            bytes: 0,
            next_check: UPDATE_BYTES,
            last_update: None,
        };
        let result = operation(Some(&mut |event| progress.observe(event)))?;
        progress.line(format_args!("Complete."));
        Ok(result)
    }

    fn open_foreground_stderr() -> Option<File> {
        let stderr = io::stderr();
        if !stderr.is_terminal() || !foreground(&stderr) {
            return None;
        }
        // Reopen, don't dup: O_NONBLOCK must not alter stderr's shared open file
        // description. Using its procfs link also avoids writing to a different TTY.
        let terminal = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open("/proc/self/fd/2")
            .ok()?;
        foreground(&terminal).then_some(terminal)
    }

    fn foreground(terminal: impl std::os::fd::AsFd) -> bool {
        tcgetpgrp(terminal).is_ok_and(|group| group == getpgrp())
    }

    struct TerminalProgress {
        terminal: Option<File>,
        bytes: u64,
        next_check: u64,
        last_update: Option<Instant>,
    }

    impl TerminalProgress {
        fn observe(&mut self, event: ProgressEvent) {
            if self.terminal.is_none() {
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
            if self
                .terminal
                .as_ref()
                .is_some_and(|terminal| !try_write_line(terminal, &format!("vcrypt: {message}\n")))
            {
                // Loss of the display is not failure of the cryptographic operation.
                self.terminal = None;
            }
        }
    }

    fn try_write_line(terminal: &File, line: &str) -> bool {
        // Foreground ownership can change after the check. Block this thread's
        // SIGTTOU only across the check and single nonblocking write. No change to
        // the process-wide disposition, and no callbacks run under this mask.
        let Some(_mask) = BlockTtou::new() else {
            return false;
        };
        foreground(terminal) && rustix::io::write(terminal, line.as_bytes()) == Ok(line.len())
    }

    struct BlockTtou {
        previous: MaybeUninit<libc::sigset_t>,
        // A saved thread signal mask must be restored on that same thread.
        _thread: PhantomData<*mut ()>,
    }

    impl BlockTtou {
        fn new() -> Option<Self> {
            let mut set = MaybeUninit::<libc::sigset_t>::zeroed();
            let mut previous = MaybeUninit::<libc::sigset_t>::zeroed();
            // SAFETY: both pointers reference valid sigset_t storage. Don't use
            // assume_init: libc may write only the kernel portion of a sigset_t.
            unsafe {
                if libc::sigemptyset(set.as_mut_ptr()) != 0
                    || libc::sigaddset(set.as_mut_ptr(), libc::SIGTTOU) != 0
                    || libc::pthread_sigmask(libc::SIG_BLOCK, set.as_ptr(), previous.as_mut_ptr())
                        != 0
                {
                    return None;
                }
                Some(Self {
                    previous,
                    _thread: PhantomData,
                })
            }
        }
    }

    impl Drop for BlockTtou {
        fn drop(&mut self) {
            // SAFETY: libc saved previous successfully on this thread, and the
            // optional output pointer is null.
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, self.previous.as_ptr(), ptr::null_mut())
            };
        }
    }
}
