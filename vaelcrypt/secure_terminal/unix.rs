//! Linux/macOS controlling-terminal guard.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    sync::Mutex,
    time::Instant,
};

use rustix::fs::{FlockOperation, flock};
use rustix::termios::{
    LocalModes, OptionalActions, QueueSelector, Termios, tcflush, tcgetattr, tcgetpgrp, tcsetattr,
};
#[cfg(target_os = "linux")]
use std::os::fd::{FromRawFd, OwnedFd};
use zeroize::{Zeroize, Zeroizing};

use super::{Error, MAX_PASSWORD_BYTES, PROMPT_TIMEOUT, Result, Secret};

static PROMPT: Mutex<()> = Mutex::new(());
const SIGNALS: [libc::c_int; 7] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGTSTP,
    libc::SIGTTIN,
    libc::SIGTTOU,
];

pub(super) fn request(label: &str) -> Result<Secret> {
    prompt_with_limit(
        &foreground().map_err(Error::preflight)?,
        label,
        MAX_PASSWORD_BYTES,
    )
}

/// Admit only a foreground controlling terminal. Never read stdin or send a
/// prompt to stdout/stderr, even if one of them happens to be a terminal.
pub(crate) fn foreground() -> Result<File> {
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
    #[cfg(target_os = "macos")]
    require_session_owner()?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn require_session_owner() -> Result<()> {
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: getsid(0) inspects this process. PROC_PIDTBSDINFO initializes
    // one proc_bsdinfo when the full byte count is returned.
    let owner = unsafe {
        let session = libc::getsid(0);
        if session <= 0
            || libc::proc_pidinfo(
                session,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            ) != size
        {
            return Err(Error::Terminal);
        }
        info.assume_init().pbi_uid
    };
    // Otherwise a foreign effective user in the same controlling session
    // could enter through a different per-user lock.
    if owner != rustix::process::geteuid().as_raw() {
        return Err(Error::Terminal);
    }
    Ok(())
}

/// Read a vault password without changing the vault's existing size limit.
#[cfg(target_os = "linux")]
pub(crate) fn prompt(tty: &File, label: &str) -> Result<Secret> {
    prompt_with_limit(tty, label, 1024)
}

fn prompt_with_limit(tty: &File, label: &str, limit: usize) -> Result<Secret> {
    let _prompt = PROMPT.try_lock().map_err(|_| Error::Terminal)?;
    // A process-directed signal must not reach an unmasked sibling. CLI work
    // is synchronous during prompts; refuse if that invariant changes.
    check_single_thread().map_err(Error::preflight)?;
    check_foreground(tty).map_err(Error::preflight)?;
    let _terminal_lock = TerminalLock::acquire(tty).map_err(Error::preflight)?;
    // Once signals are armed, every error is fatal to the whole operation.
    let signals = PromptSignals::new()?;
    let original = tcgetattr(tty).map_err(|_| Error::Terminal)?;
    let mut raw = original.clone();
    raw.make_raw();
    raw.output_modes = original.output_modes;
    let mut mode = RestoreMode {
        tty,
        original: Some(original),
    };
    // Do not wait for queued output to drain: a flow-stopped tty could keep
    // a TCSAFLUSH/TCSADRAIN call waiting beyond the input deadline.
    tcsetattr(tty, OptionalActions::Now, &raw).map_err(|_| Error::Terminal)?;
    tcflush(tty, QueueSelector::IFlush).map_err(|_| Error::Terminal)?;
    check_hidden(tty)?;
    check_foreground(tty)?;
    signals.check_cancelled()?;
    let deadline = Instant::now() + PROMPT_TIMEOUT;
    let mut stream = tty;
    stream
        .write_all(label.as_bytes())
        .map_err(|_| Error::Terminal)?;
    stream.flush().map_err(|_| Error::Terminal)?;
    let answer = read_password(tty, &signals, deadline, limit);
    // Check restoration before returning a password. Drop attempts it on all error paths.
    mode.restore()?;
    writeln!(stream).map_err(|_| Error::Terminal)?;
    signals.check_cancelled()?;
    answer
}

fn check_hidden(tty: &File) -> Result<()> {
    let actual = tcgetattr(tty).map_err(|_| Error::Terminal)?;
    if actual
        .local_modes
        .intersects(LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON | LocalModes::ISIG)
    {
        return Err(Error::Terminal);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn check_single_thread() -> Result<()> {
    let mut tasks = std::fs::read_dir("/proc/self/task").map_err(|_| Error::Terminal)?;
    if !matches!(tasks.next(), Some(Ok(_))) || tasks.next().is_some() {
        return Err(Error::Terminal);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn check_single_thread() -> Result<()> {
    let mut info = MaybeUninit::<libc::proc_taskinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: PROC_PIDTASKINFO takes storage for one proc_taskinfo. The
    // returned size must match before any field is read.
    let threads = unsafe {
        if libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        ) != size
        {
            return Err(Error::Terminal);
        }
        info.assume_init().pti_threadnum
    };
    if threads != 1 {
        return Err(Error::Terminal);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct TerminalLock(File);

#[cfg(target_os = "linux")]
impl TerminalLock {
    fn acquire(tty: &File) -> Result<Self> {
        use rustix::{
            fs::{FileType, fstat, fstatfs, major, minor},
            termios::tcgetsid,
        };
        use std::path::{Component, Path};

        // linux/magic.h: check the filesystem, not just the path spelling.
        const DEVPTS_MAGIC: u64 = 0x1cd1;
        const SYSFS_MAGIC: u64 = 0x6265_6572;
        let mut device = 0_u32;
        // SAFETY: TIOCGDEV writes the underlying tty's encoded unsigned dev_t.
        if unsafe { libc::ioctl(tty.as_raw_fd(), libc::TIOCGDEV, &mut device) } != 0 {
            return Err(Error::Terminal);
        }
        // Linux new_decode_dev(), also used for tty_nr in procfs.
        let device_major = (device >> 8) & 0x0fff;
        let device_minor = (device & 0xff) | ((device >> 12) & 0x0f_ff00);
        let open = |path: &Path| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_NOFOLLOW)
                .open(path)
                .map_err(|_| Error::Terminal)
        };
        let session = tcgetsid(tty).map_err(|_| Error::Terminal)?;
        let matches_terminal = |candidate: &File| {
            fstat(candidate).is_ok_and(|stat| {
                FileType::from_raw_mode(stat.st_mode) == FileType::CharacterDevice
                    && major(stat.st_rdev) == device_major
                    && minor(stat.st_rdev) == device_minor
            }) && tcgetsid(candidate) == Ok(session)
        };
        let node = if (136..=143).contains(&device_major) {
            let number = (device_major - 136) * 256 + device_minor;
            let file = open(Path::new("/dev/pts").join(number.to_string()).as_path())?;
            if !fstatfs(&file).is_ok_and(|stat| stat.f_type as u64 == DEVPTS_MAGIC)
                || !matches_terminal(&file)
            {
                return Err(Error::Terminal);
            }
            file
        } else {
            // Use the actual kernel device name for virtual and physical
            // consoles. Never flock the shared /dev/tty alias.
            let description = File::open(format!(
                "/sys/dev/char/{device_major}:{device_minor}/uevent"
            ))
            .map_err(|_| Error::Terminal)?;
            if !fstatfs(&description).is_ok_and(|stat| stat.f_type as u64 == SYSFS_MAGIC) {
                return Err(Error::Terminal);
            }
            let mut data = String::new();
            description
                .take(8193)
                .read_to_string(&mut data)
                .map_err(|_| Error::Terminal)?;
            let name = data
                .lines()
                .find_map(|line| line.strip_prefix("DEVNAME="))
                .filter(|name| !name.is_empty() && data.len() <= 8192)
                .ok_or(Error::Terminal)?;
            let relative = Path::new(name);
            if !relative
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
            {
                return Err(Error::Terminal);
            }
            let file = open(&Path::new("/dev").join(relative))?;
            if !matches_terminal(&file) {
                return Err(Error::Terminal);
            }
            file
        };
        flock(&node, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
            if error == rustix::io::Errno::WOULDBLOCK {
                Error::Busy
            } else {
                Error::Terminal
            }
        })?;
        Ok(Self(node))
    }
}

#[cfg(target_os = "linux")]
impl Drop for TerminalLock {
    fn drop(&mut self) {
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

// Avoid relying on an advisory lock on a Darwin character device. Use
// the system-selected private user temp directory, not an environment path.
#[cfg(target_os = "macos")]
struct TerminalLock {
    _lock: std::os::fd::OwnedFd,
}

#[cfg(target_os = "macos")]
impl TerminalLock {
    fn acquire(_: &File) -> Result<Self> {
        use rustix::{
            fs::{FileType, Mode, OFlags, fstat, open, openat},
            process::geteuid,
        };
        use std::{
            ffi::OsStr,
            os::unix::ffi::OsStrExt,
            path::{Path, PathBuf},
        };

        let mut path = [0_u8; libc::PATH_MAX as usize];
        // SAFETY: path is writable for the advertised size; confstr returns
        // the required length including the trailing NUL.
        let len = unsafe {
            libc::confstr(
                libc::_CS_DARWIN_USER_TEMP_DIR,
                path.as_mut_ptr().cast(),
                path.len(),
            )
        };
        if !(2..=path.len()).contains(&len) || path[len - 1] != 0 {
            return Err(Error::Terminal);
        }
        let location = Path::new(OsStr::from_bytes(&path[..len - 1]));
        if !location.is_absolute() {
            return Err(Error::Terminal);
        }
        // Normalize away the trailing slash so NOFOLLOW checks the leaf.
        let location: PathBuf = location.components().collect();
        let directory = open(
            &location,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::Terminal)?;
        let stat = fstat(&directory).map_err(|_| Error::Terminal)?;
        if stat.st_uid != geteuid().as_raw() || stat.st_mode & 0o077 != 0 {
            return Err(Error::Terminal);
        }
        require_empty_acl(&directory)?;
        // SAFETY: getsid(0) reads this process's controlling session ID.
        let session = unsafe { libc::getsid(0) };
        if session <= 0 {
            return Err(Error::Terminal);
        }
        let lock = openat(
            &directory,
            format!("vaelcrypt-cli-prompt-{session}.lock"),
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| Error::Terminal)?;
        let stat = fstat(&lock).map_err(|_| Error::Terminal)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || stat.st_nlink != 1
            || stat.st_uid != geteuid().as_raw()
            || stat.st_mode & 0o077 != 0
        {
            return Err(Error::Terminal);
        }
        require_empty_acl(&lock)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
            if error == rustix::io::Errno::WOULDBLOCK {
                Error::Busy
            } else {
                Error::Terminal
            }
        })?;
        // Keep the empty lock file in place: unlinking a lock could let
        // another process create and lock a second inode.
        Ok(Self { _lock: lock })
    }
}

#[cfg(target_os = "macos")]
fn require_empty_acl(fd: &impl AsRawFd) -> Result<()> {
    // Darwin sys/acl.h extended ACLs can grant access beyond the mode bits.
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut libc::c_void;
        fn acl_get_entry(
            acl: *mut libc::c_void,
            index: libc::c_int,
            entry: *mut *mut libc::c_void,
        ) -> libc::c_int;
        fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
    }
    const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
    const ACL_FIRST_ENTRY: libc::c_int = 0;
    // SAFETY: the fd stays live and the ACL is examined and freed before
    // return. Require affirmative extended-ACL support and evidence of none.
    unsafe {
        if libc::fpathconf(fd.as_raw_fd(), libc::_PC_EXTENDED_SECURITY_NP) != 1 {
            return Err(Error::Terminal);
        }
        *libc::__error() = 0;
        let acl = acl_get_fd_np(fd.as_raw_fd(), ACL_TYPE_EXTENDED);
        if acl.is_null() {
            return if *libc::__error() == libc::ENOENT {
                Ok(())
            } else {
                Err(Error::Terminal)
            };
        }
        *libc::__error() = 0;
        let mut entry = std::ptr::null_mut();
        let empty = acl_get_entry(acl, ACL_FIRST_ENTRY, &mut entry) == -1
            && *libc::__error() == libc::EINVAL;
        acl_free(acl);
        if empty { Ok(()) } else { Err(Error::Terminal) }
    }
}

fn read_password(
    mut tty: &File,
    signals: &PromptSignals,
    deadline: Instant,
    limit: usize,
) -> Result<Secret> {
    let mut bytes = Zeroizing::new(Vec::<u8>::with_capacity(limit));
    let mut byte = Zeroizing::new([0_u8]);
    loop {
        check_foreground(tty)?;
        if Instant::now() >= deadline {
            return Err(Error::Cancelled);
        }
        if !signals.wait_input(tty, deadline)? {
            continue;
        }
        if Instant::now() >= deadline {
            return Err(Error::Cancelled);
        }
        check_foreground(tty)?;
        check_hidden(tty)?;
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
            _ if bytes.len() == limit => return Err(Error::PasswordLength),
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
            let discarded = tcflush(self.tty, QueueSelector::IFlush).is_ok();
            tcsetattr(self.tty, OptionalActions::Now, original).map_err(|_| Error::Terminal)?;
            let final_discard = tcflush(self.tty, QueueSelector::IFlush).is_ok();
            if !discarded
                || !final_discard
                || tcgetattr(self.tty)
                    .map_err(|_| Error::Terminal)?
                    .local_modes
                    != original.local_modes
            {
                return Err(Error::Terminal);
            }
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
    #[cfg(target_os = "linux")]
    fd: OwnedFd,
    #[cfg(target_os = "macos")]
    cancelled: std::cell::Cell<bool>,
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
            for sig in SIGNALS {
                if libc::sigaddset(mask.as_mut_ptr(), sig) != 0 {
                    return Err(Error::Terminal);
                }
            }
            if libc::pthread_sigmask(libc::SIG_BLOCK, mask.as_ptr(), previous.as_mut_ptr()) != 0 {
                return Err(Error::Terminal);
            }
            let previous = previous.assume_init();
            #[cfg(target_os = "linux")]
            {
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
            #[cfg(target_os = "macos")]
            {
                // This command does not own signals already blocked by the
                // caller. Refuse before altering the terminal if they overlap.
                if SIGNALS
                    .iter()
                    .any(|sig| libc::sigismember(&previous, *sig) == 1)
                {
                    libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
                    return Err(Error::Terminal);
                }
                Ok(Self {
                    previous,
                    cancelled: std::cell::Cell::new(false),
                })
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn wait_input(&self, tty: &File, deadline: Instant) -> Result<bool> {
        let mut fds = [poll_fd(self.fd.as_raw_fd()), poll_fd(tty.as_raw_fd())];
        if !poll_ready(&mut fds, wait_millis(deadline))? {
            return Ok(false);
        }
        if fds[0].revents != 0 {
            self.consume();
            return Err(Error::Cancelled);
        }
        input_ready(fds[1].revents)
    }

    #[cfg(target_os = "macos")]
    fn wait_input(&self, tty: &File, deadline: Instant) -> Result<bool> {
        self.check_cancelled()?;
        let mut fds = [poll_fd(tty.as_raw_fd())];
        let ready = poll_ready(&mut fds, wait_millis(deadline))?;
        self.check_cancelled()?;
        if !ready {
            return Ok(false);
        }
        input_ready(fds[0].revents)
    }

    #[cfg(target_os = "macos")]
    fn check_cancelled(&self) -> Result<()> {
        if self.cancelled.get() {
            return Err(Error::Cancelled);
        }
        let mut pending = MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: sigpending initializes pending on success. Observe only;
        // sigwait after this snapshot could block if SIGCONT clears a stop.
        // Keep the signal blocked until the mode guard has restored the tty.
        unsafe {
            if libc::sigpending(pending.as_mut_ptr()) != 0 {
                return Err(Error::Terminal);
            }
            if SIGNALS
                .iter()
                .any(|sig| libc::sigismember(pending.as_ptr(), *sig) == 1)
            {
                self.cancelled.set(true);
                return Err(Error::Cancelled);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn check_cancelled(&self) -> Result<()> {
        let mut fds = [poll_fd(self.fd.as_raw_fd())];
        if poll_ready(&mut fds, 0)? && fds[0].revents != 0 {
            self.consume();
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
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

fn poll_fd(fd: libc::c_int) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

fn wait_millis(deadline: Instant) -> libc::c_int {
    deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(250) as libc::c_int
}

fn poll_ready(fds: &mut [libc::pollfd], millis: libc::c_int) -> Result<bool> {
    // SAFETY: fds is a writable array of initialized pollfd values.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
    if ready < 0 {
        return if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(Error::Terminal)
        };
    }
    Ok(ready != 0)
}

fn input_ready(events: libc::c_short) -> Result<bool> {
    match events {
        0 => Ok(false),
        libc::POLLIN => Ok(true),
        _ => Err(Error::Terminal),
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
