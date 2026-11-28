use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
    time::{Duration, Instant},
};

use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcgetpgrp, tcsetattr};
use zeroize::{Zeroize, Zeroizing};

use super::{Error, Result, store::Secret};

/// Admit only a foreground controlling terminal. Never read stdin or send a
/// prompt to stdout/stderr, even if one of them happens to be a terminal.
pub(super) fn foreground() -> Result<File> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open("/dev/tty")
        .map_err(|_| Error::Terminal)?;
    check_foreground(&tty)?;
    Ok(tty)
}

fn check_foreground(tty: &File) -> Result<()> {
    if !tcgetpgrp(tty).is_ok_and(|group| group == rustix::process::getpgrp()) {
        return Err(Error::Terminal);
    }
    Ok(())
}

/// Read bounded, unlogged UTF-8 input with echo disabled. Cancellation, timeout,
/// loss of foreground and ordinary termination signals abandon input and restore
/// terminal settings. SIGKILL and externally forced stops cannot be caught.
pub(super) fn prompt(tty: &File, label: &str) -> Result<Secret> {
    check_foreground(tty)?;
    let signals = PromptSignals::new()?;
    let original = tcgetattr(tty).map_err(|_| Error::Terminal)?;
    let mut raw = original.clone();
    raw.make_raw();
    raw.output_modes = original.output_modes;
    let mut mode = RestoreMode {
        tty,
        original: Some(original),
    };
    tcsetattr(tty, OptionalActions::Flush, &raw).map_err(|_| Error::Terminal)?;
    let actual = tcgetattr(tty).map_err(|_| Error::Terminal)?;
    if actual
        .local_modes
        .intersects(LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON | LocalModes::ISIG)
    {
        return Err(Error::Terminal);
    }
    let mut stream = tty;
    write!(stream, "{label}").map_err(|_| Error::Terminal)?;
    let answer = read_password(tty, &signals);
    // Check restoration before returning a password. Drop attempts it on all error paths.
    mode.restore()?;
    drop(mode);
    writeln!(stream).map_err(|_| Error::Terminal)?;
    answer
}

fn read_password(mut tty: &File, signals: &PromptSignals) -> Result<Secret> {
    let mut bytes = Zeroizing::new(Vec::<u8>::with_capacity(1024));
    let mut byte = Zeroizing::new([0_u8]);
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        check_foreground(tty)?;
        if Instant::now() >= deadline {
            return Err(Error::Cancelled);
        }
        let mut fds = [
            libc::pollfd {
                fd: signals.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: tty.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: fds is a writable array of initialized pollfd values.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 250) } < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::Terminal);
        }
        if fds[0].revents != 0 {
            signals.consume();
            return Err(Error::Cancelled);
        }
        if fds[1].revents == 0 {
            continue;
        }
        if fds[1].revents != libc::POLLIN {
            return Err(Error::Terminal);
        }
        check_foreground(tty)?;
        match tty.read(byte.as_mut()) {
            Ok(1) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            _ => return Err(Error::Terminal),
        }
        match byte[0] {
            b'\r' | b'\n' => {
                if bytes.is_empty() || std::str::from_utf8(&bytes).is_err() {
                    return Err(Error::PasswordLength);
                }
                return Ok(bytes);
            }
            3 | 4 | 26 => return Err(Error::Cancelled),
            8 | 127 => {
                if !bytes.is_empty() {
                    let mut end = bytes.len() - 1;
                    while end > 0 && bytes[end] & 0xc0 == 0x80 {
                        end -= 1;
                    }
                    bytes[end..].zeroize();
                    bytes.truncate(end);
                }
            }
            0..=31 => return Err(Error::Cancelled),
            _ if bytes.len() == 1024 => return Err(Error::PasswordLength),
            value => bytes.push(value),
        }
    }
}

struct RestoreMode<'a> {
    tty: &'a File,
    original: Option<Termios>,
}

impl RestoreMode<'_> {
    fn restore(&mut self) -> Result<()> {
        if let Some(original) = &self.original {
            tcsetattr(self.tty, OptionalActions::Flush, original).map_err(|_| Error::Terminal)?;
            self.original = None;
        }
        Ok(())
    }
}

impl Drop for RestoreMode<'_> {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

struct PromptSignals {
    fd: OwnedFd,
    previous: libc::sigset_t,
}

impl PromptSignals {
    fn new() -> Result<Self> {
        let mut mask = MaybeUninit::<libc::sigset_t>::uninit();
        let mut previous = MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: mask and previous are initialized by libc before being read.
        unsafe {
            if libc::sigemptyset(mask.as_mut_ptr()) != 0 {
                return Err(Error::Terminal);
            }
            for sig in [
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGTERM,
                libc::SIGTSTP,
                libc::SIGTTIN,
                libc::SIGTTOU,
            ] {
                if libc::sigaddset(mask.as_mut_ptr(), sig) != 0 {
                    return Err(Error::Terminal);
                }
            }
            if libc::pthread_sigmask(libc::SIG_BLOCK, mask.as_ptr(), previous.as_mut_ptr()) != 0 {
                return Err(Error::Terminal);
            }
            let previous = previous.assume_init();
            let fd = libc::signalfd(-1, mask.as_ptr(), libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
            if fd < 0 {
                libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
                return Err(Error::Terminal);
            }
            Ok(Self {
                fd: OwnedFd::from_raw_fd(fd),
                previous,
            })
        }
    }

    fn consume(&self) {
        let mut signal = MaybeUninit::<libc::signalfd_siginfo>::uninit();
        // SAFETY: read can write up to sizeof(signalfd_siginfo) to the output; we never read it.
        unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                signal.as_mut_ptr().cast(),
                std::mem::size_of_val(&signal),
            );
        }
    }
}

impl Drop for PromptSignals {
    fn drop(&mut self) {
        // SAFETY: previous is the initialized mask from this thread.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, std::ptr::null_mut());
        }
    }
}
