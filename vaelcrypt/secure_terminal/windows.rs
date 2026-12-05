//! Password input from the attached Windows console, never inherited stdio.

use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    sync::{
        Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::Instant,
};

use windows_sys::Win32::{
    Foundation::{
        GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_ABANDONED, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
    System::{
        Console::{
            CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT,
            CTRL_SHUTDOWN_EVENT, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
            ENABLE_VIRTUAL_TERMINAL_INPUT, FlushConsoleInputBuffer, GetConsoleMode,
            GetConsoleProcessList, GetConsoleWindow, INPUT_RECORD, KEY_EVENT, KEY_EVENT_RECORD,
            LEFT_ALT_PRESSED, LEFT_CTRL_PRESSED, RIGHT_ALT_PRESSED, RIGHT_CTRL_PRESSED,
            SetConsoleCtrlHandler, SetConsoleMode, WriteConsoleW,
        },
        LibraryLoader::{GET_MODULE_HANDLE_EX_FLAG_PIN, GetModuleHandleExW, GetProcAddress},
        Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
    },
};
use zeroize::{Zeroize, Zeroizing};

use super::{Error, MAX_PASSWORD_BYTES, PROMPT_TIMEOUT, Result, Secret};

const HIDDEN: u32 =
    ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT;
static SERIAL: Mutex<()> = Mutex::new(());
const IDLE: u8 = 0;
const ARMED: u8 = 1;
const CANCELLED: u8 = 2;
static PROMPT_STATE: AtomicU8 = AtomicU8::new(IDLE);
// The handle remains owned by the prompt. The callback can use it only while
// this mutex is held; we clear the record before the owner closes the handle.
static ACTIVE_MODE: Mutex<Option<(usize, u32)>> = Mutex::new(None);

pub(super) fn request(label: &str) -> Result<Secret> {
    let _serial = SERIAL.try_lock().map_err(|_| Error::Terminal)?;
    let input = console("CONIN$").map_err(Error::preflight)?;
    let output = console("CONOUT$").map_err(Error::preflight)?;
    check_attached().map_err(Error::preflight)?;
    console_mode(output.as_raw_handle()).map_err(Error::preflight)?;
    let _exclusive = ConsoleLock::acquire()?;
    // Refuse before altering modes or showing a prompt when Windows does
    // not offer an atomic nonblocking input read.
    let reader = ReadNowait::load().map_err(Error::preflight)?;
    // Once the control handler is being installed, failures cannot skip an identity.
    let mut handler = ControlHandler::install()?;
    let mut mode = Mode::new(&input)?;
    mode.hide()?;
    let deadline = Instant::now() + PROMPT_TIMEOUT;
    mode.publish_prompt(&output, label)?;
    let answer = read_password(&input, &reader, deadline);
    mode.restore()?;
    if handler.finish()? {
        return Err(Error::Cancelled);
    }
    write_console(&output, "\r\n")?;
    answer
}

fn console(name: &str) -> Result<OwnedHandle> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: name is NUL-terminated, security attributes and template are
    // absent, and a successful call returns a new non-inheritable handle.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(Error::Terminal);
    }
    // SAFETY: this is the sole owner of the new handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn check_attached() -> Result<()> {
    let mut process = 0;
    // SAFETY: one writable slot. A value larger than one is the required
    // length; a zero result means this process has no usable console.
    if unsafe { GetConsoleProcessList(&mut process, 1) } == 0 {
        return Err(Error::Terminal);
    }
    Ok(())
}

fn console_mode(handle: HANDLE) -> Result<u32> {
    let mut mode = 0;
    // SAFETY: mode is writable and handle is live for the call.
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return Err(Error::Terminal);
    }
    Ok(mode)
}

struct ConsoleLock(OwnedHandle);

impl ConsoleLock {
    fn acquire() -> Result<Self> {
        // SAFETY: no pointers. A pseudoconsole has a message-only window;
        // without a console identity, do not contend on a global fallback.
        let window = unsafe { GetConsoleWindow() };
        if window.is_null() {
            return Err(Error::Unavailable);
        }
        let name: Vec<u16> = format!(
            "Local\\Vaelcrypt.CliPasswordPrompt.v2.{:x}",
            window as usize
        )
        .encode_utf16()
        .chain([0])
        .collect();
        // SAFETY: name is terminated; the returned handle is not inheritable.
        let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(Error::Terminal);
        }
        // SAFETY: adopt the new handle once and wait without blocking.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => Ok(Self(handle)),
            WAIT_ABANDONED => {
                // No original console mode is known for the abandoned prompt.
                drop(Self(handle));
                Err(Error::Terminal)
            }
            WAIT_TIMEOUT => Err(Error::Busy),
            _ => Err(Error::Terminal),
        }
    }
}

impl Drop for ConsoleLock {
    fn drop(&mut self) {
        // SAFETY: this guard is dropped on the thread which acquired ownership.
        unsafe { ReleaseMutex(self.0.as_raw_handle()) };
    }
}

struct Mode<'a> {
    input: &'a OwnedHandle,
    original: u32,
    active: bool,
}

impl<'a> Mode<'a> {
    fn new(input: &'a OwnedHandle) -> Result<Self> {
        Ok(Self {
            input,
            original: console_mode(input.as_raw_handle())?,
            active: false,
        })
    }

    fn hide(&mut self) -> Result<()> {
        let mut active = ACTIVE_MODE.lock().map_err(|_| Error::Terminal)?;
        if PROMPT_STATE.load(Ordering::Acquire) == CANCELLED {
            return Err(Error::Cancelled);
        }
        let input = self.input.as_raw_handle();
        *active = Some((input as usize, self.original));
        self.active = true;
        // SAFETY: input is the owned console input handle. No label has been
        // written; discard queued keys only after disabling echo.
        if unsafe { SetConsoleMode(input, self.original & !HIDDEN) } == 0
            || console_mode(input)? & HIDDEN != 0
            || unsafe { FlushConsoleInputBuffer(input) } == 0
        {
            return Err(Error::Terminal);
        }
        Ok(())
    }

    fn publish_prompt(&self, output: &OwnedHandle, label: &str) -> Result<()> {
        // Hold the mode lock through publication. A close callback either
        // restores first and cancels this write, or cannot restore during it.
        let active = ACTIVE_MODE.lock().map_err(|_| Error::Terminal)?;
        if PROMPT_STATE.load(Ordering::Acquire) == CANCELLED {
            return Err(Error::Cancelled);
        }
        let input = self.input.as_raw_handle();
        if *active != Some((input as usize, self.original)) || console_mode(input)? & HIDDEN != 0 {
            return Err(Error::Terminal);
        }
        check_attached()?;
        if PROMPT_STATE.load(Ordering::Acquire) == CANCELLED {
            return Err(Error::Cancelled);
        }
        write_console(output, label)
    }

    fn restore(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        let mut active = ACTIVE_MODE.lock().map_err(|_| Error::Terminal)?;
        restore_console(self.input.as_raw_handle(), self.original)?;
        *active = None;
        self.active = false;
        Ok(())
    }
}

impl Drop for Mode<'_> {
    fn drop(&mut self) {
        let _ = self.restore();
        // On console loss restoration can fail. Never leave a borrowed handle
        // in the callback record after its owner is about to close it.
        if self.active {
            *ACTIVE_MODE
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = None;
        }
    }
}

fn restore_console(handle: HANDLE, original: u32) -> Result<()> {
    // SAFETY: the guard/callback keeps the input handle live. Even when the
    // discard fails, still attempt to restore the mode and report failure.
    let discarded = unsafe { FlushConsoleInputBuffer(handle) } != 0;
    let restored = unsafe { SetConsoleMode(handle, original) } != 0;
    if !discarded || !restored || console_mode(handle)? != original {
        return Err(Error::Terminal);
    }
    Ok(())
}

struct ControlHandler {
    installed: bool,
}

impl ControlHandler {
    fn install() -> Result<Self> {
        PROMPT_STATE.store(ARMED, Ordering::Release);
        // SAFETY: the function is static and has the required Win32 ABI.
        if unsafe { SetConsoleCtrlHandler(Some(on_control), 1) } == 0 {
            PROMPT_STATE.store(IDLE, Ordering::Release);
            return Err(Error::Terminal);
        }
        Ok(Self { installed: true })
    }

    fn finish(&mut self) -> Result<bool> {
        // One atomic transition owns the race with a late Ctrl+C/Break:
        // it either cancelled this prompt, or is not ours to swallow.
        let cancelled = PROMPT_STATE.swap(IDLE, Ordering::AcqRel) == CANCELLED;
        // SAFETY: unregister our static handler after restoring the modes.
        if unsafe { SetConsoleCtrlHandler(Some(on_control), 0) } == 0 {
            return Err(Error::Terminal);
        }
        self.installed = false;
        Ok(cancelled)
    }
}

impl Drop for ControlHandler {
    fn drop(&mut self) {
        if self.installed {
            let _ = self.finish();
        }
    }
}

fn cancel_if_armed() -> bool {
    matches!(
        PROMPT_STATE.compare_exchange(ARMED, CANCELLED, Ordering::AcqRel, Ordering::Acquire),
        Ok(_) | Err(CANCELLED)
    )
}

unsafe extern "system" fn on_control(event: u32) -> i32 {
    match event {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => i32::from(cancel_if_armed()),
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
            // Never wait behind a blocked console write or transition. If
            // it owns the lock, don't restore early; let teardown proceed.
            if cancel_if_armed()
                && let Ok(active) = ACTIVE_MODE.try_lock()
                && PROMPT_STATE.load(Ordering::Acquire) == CANCELLED
                && let Some((handle, original)) = *active
            {
                let _ = restore_console(handle as HANDLE, original);
            }
            0
        }
        _ => 0,
    }
}

type ReadConsoleInputEx =
    unsafe extern "system" fn(HANDLE, *mut INPUT_RECORD, u32, *mut u32, u16) -> i32;
struct ReadNowait(ReadConsoleInputEx);

impl ReadNowait {
    fn load() -> Result<Self> {
        let kernel: Vec<u16> = "kernel32.dll".encode_utf16().chain([0]).collect();
        let mut module = null_mut();
        // SAFETY: kernel is NUL-terminated and module is writable. Pin the
        // already loaded system DLL so the resolved pointer stays valid.
        if unsafe {
            GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, kernel.as_ptr(), &mut module)
        } == 0
        {
            return Err(Error::Terminal);
        }
        // Microsoft Learn documents ReadConsoleInputExW as a dynamic export
        // without an import library, with exactly the signature above.
        // SAFETY: the module outlives this read and the export is NUL-terminated.
        let entry = unsafe { GetProcAddress(module, c"ReadConsoleInputExW".as_ptr().cast()) }
            .ok_or(Error::Terminal)?;
        // SAFETY: this address is the named Win32 export with documented ABI.
        Ok(Self(unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, ReadConsoleInputEx>(entry)
        }))
    }

    fn read(&self, input: &OwnedHandle, event: &mut InputEvent) -> Result<bool> {
        const CONSOLE_READ_NOWAIT: u16 = 0x0002;
        let mut count = 0;
        // SAFETY: the console handle is live and the event buffer holds one
        // writable record. NOWAIT returns immediately even if a competing
        // reader drained the input after a successful wait.
        if unsafe {
            (self.0)(
                input.as_raw_handle(),
                &mut event.0,
                1,
                &mut count,
                CONSOLE_READ_NOWAIT,
            )
        } == 0
        {
            return Err(Error::Terminal);
        }
        match count {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Terminal),
        }
    }
}

fn write_console(output: &OwnedHandle, label: &str) -> Result<()> {
    let units: Vec<u16> = label.encode_utf16().collect();
    let mut count = 0;
    // SAFETY: units is a live bounded UTF-16 buffer and count is writable.
    if unsafe {
        WriteConsoleW(
            output.as_raw_handle(),
            units.as_ptr(),
            units.len() as u32,
            &mut count,
            null(),
        )
    } == 0
        || count as usize != units.len()
    {
        return Err(Error::Terminal);
    }
    Ok(())
}

struct InputEvent(INPUT_RECORD);

impl Drop for InputEvent {
    fn drop(&mut self) {
        let data = std::ptr::addr_of_mut!(self.0).cast::<u8>();
        for index in 0..std::mem::size_of::<INPUT_RECORD>() {
            // SAFETY: write to the event's own storage, including padding,
            // without reading it or allowing the compiler to elide the wipe.
            unsafe { data.add(index).write_volatile(0) };
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

fn read_password(input: &OwnedHandle, reader: &ReadNowait, deadline: Instant) -> Result<Secret> {
    let mut units = Zeroizing::new(Vec::<u16>::with_capacity(MAX_PASSWORD_BYTES));
    let mut event = InputEvent(INPUT_RECORD::default());
    loop {
        check_deadline(deadline)?;
        check_attached()?;
        if console_mode(input.as_raw_handle())? & HIDDEN != 0 {
            return Err(Error::Terminal);
        }
        // SAFETY: the console input handle stays live. A cooperating prompt
        // cannot consume its input records while the named lock is held.
        let slice = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(100) as u32;
        match unsafe { WaitForSingleObject(input.as_raw_handle(), slice) } {
            WAIT_OBJECT_0 => {}
            WAIT_TIMEOUT => continue,
            _ => return Err(Error::Terminal),
        }
        check_deadline(deadline)?;
        if console_mode(input.as_raw_handle())? & HIDDEN != 0 {
            return Err(Error::Terminal);
        }
        if !reader.read(input, &mut event)? {
            continue;
        }
        check_deadline(deadline)?;
        if u32::from(event.0.EventType) != KEY_EVENT {
            continue;
        }
        // SAFETY: EventType discriminates the active union field.
        let key = unsafe { &event.0.Event.KeyEvent };
        if apply_console_key(&mut units, key)? {
            return encode_password(&units);
        }
    }
}

fn check_deadline(deadline: Instant) -> Result<()> {
    if PROMPT_STATE.load(Ordering::Acquire) == CANCELLED || Instant::now() >= deadline {
        return Err(Error::Cancelled);
    }
    Ok(())
}

fn apply_console_key(units: &mut Vec<u16>, key: &KEY_EVENT_RECORD) -> Result<bool> {
    if key.bKeyDown == 0 {
        return Ok(false);
    }
    // SAFETY: the event was obtained with the Unicode (`W`) API.
    let unit = unsafe { key.uChar.UnicodeChar };
    let ctrl = key.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED) != 0;
    let alt = key.dwControlKeyState & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED) != 0;
    // Real control bytes still cancel. Preserve the Ctrl+C/D/Z fallback
    // without treating Ctrl+Alt (including AltGr) as an ordinary Ctrl chord.
    if ctrl && !alt && matches!(key.wVirtualKeyCode, 0x43 | 0x44 | 0x5a) {
        return Err(Error::Cancelled);
    }
    apply_key(units, unit, usize::from(key.wRepeatCount))
}

fn apply_key(units: &mut Vec<u16>, unit: u16, repeat: usize) -> Result<bool> {
    match unit {
        0 => {} // Non-text key.
        13 | 10 => return Ok(true),
        8 | 127 => {
            for _ in 0..repeat.min(units.len()) {
                let mut end = units.len().saturating_sub(1);
                if matches!(units.get(end), Some(0xdc00..=0xdfff))
                    && end > 0
                    && matches!(units.get(end - 1), Some(0xd800..=0xdbff))
                {
                    end -= 1;
                }
                units[end..].zeroize();
                units.truncate(end);
            }
        }
        1..=31 => return Err(Error::Cancelled),
        value => {
            if repeat > MAX_PASSWORD_BYTES - units.len() {
                return Err(Error::PasswordLength);
            }
            units.resize(units.len() + repeat, value);
        }
    }
    Ok(false)
}

fn encode_password(units: &[u16]) -> Result<Secret> {
    if units.is_empty() {
        return Err(Error::PasswordLength);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_BYTES));
    let mut scratch = Zeroizing::new([0; 4]);
    for scalar in char::decode_utf16(units.iter().copied()) {
        let encoded = scalar
            .map_err(|_| Error::PasswordLength)?
            .encode_utf8(scratch.as_mut());
        if encoded.len() > MAX_PASSWORD_BYTES - bytes.len() {
            return Err(Error::PasswordLength);
        }
        bytes.extend_from_slice(encoded.as_bytes());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_utf16_editing_and_utf8_bounds() {
        let mut units = Zeroizing::new("a😀é".encode_utf16().collect::<Vec<_>>());
        assert!(matches!(apply_key(&mut units, 8, 2), Ok(false)));
        assert!(matches!(apply_key(&mut units, 13, 1), Ok(true)));
        assert!(matches!(encode_password(&units), Ok(ref bytes) if bytes.as_slice() == b"a"));
        assert!(matches!(apply_key(&mut units, 3, 1), Err(Error::Cancelled)));
        assert!(matches!(
            encode_password(&[0xd800]),
            Err(Error::PasswordLength)
        ));
        let oversized = vec![u16::from(b'a') + 128; MAX_PASSWORD_BYTES];
        assert!(matches!(
            encode_password(&oversized),
            Err(Error::PasswordLength)
        ));
        assert!(matches!(
            apply_key(&mut units, u16::from(b'b'), MAX_PASSWORD_BYTES),
            Err(Error::PasswordLength)
        ));
    }

    #[test]
    fn altgr_unicode_events_do_not_cancel_but_control_events_do() {
        let key = |unit, code, modifiers| {
            let mut event = KEY_EVENT_RECORD {
                bKeyDown: 1,
                wRepeatCount: 1,
                wVirtualKeyCode: code,
                dwControlKeyState: modifiers,
                ..Default::default()
            };
            event.uChar.UnicodeChar = unit;
            event
        };
        let mut units = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_BYTES));
        let altgr = LEFT_CTRL_PRESSED | RIGHT_ALT_PRESSED;
        assert!(matches!(
            apply_console_key(&mut units, &key(0x0107, 0x43, altgr)),
            Ok(false)
        ));
        assert!(matches!(
            apply_console_key(&mut units, &key(0x017c, 0x5a, altgr)),
            Ok(false)
        ));
        assert!(matches!(
            apply_console_key(&mut units, &key(0, 0x43, altgr)),
            Ok(false)
        ));
        assert!(
            matches!(encode_password(&units), Ok(ref bytes) if bytes.as_slice() == "ćż".as_bytes())
        );
        assert!(matches!(
            apply_console_key(&mut units, &key(3, 0x43, LEFT_CTRL_PRESSED)),
            Err(Error::Cancelled)
        ));
        assert!(matches!(
            apply_console_key(&mut units, &key(0, 0x44, LEFT_CTRL_PRESSED)),
            Err(Error::Cancelled)
        ));
    }

    #[test]
    fn close_does_not_wait_behind_prompt_publication_and_latches_cancellation() {
        let _serial = SERIAL.lock().unwrap();
        let _publication_lock = ACTIVE_MODE.lock().unwrap();
        PROMPT_STATE.store(ARMED, Ordering::Release);
        // SAFETY: simulated callback, deliberately no console or active
        // handle. A blocking lock here would deadlock the test thread.
        assert_eq!(unsafe { on_control(CTRL_CLOSE_EVENT) }, 0);
        assert_eq!(PROMPT_STATE.swap(IDLE, Ordering::AcqRel), CANCELLED);
        assert!(!cancel_if_armed());
    }

    #[test]
    #[ignore = "requires a native Windows console; spawns a child in a separate console"]
    fn nonblocking_read_returns_after_another_reader_drains_readiness() {
        use std::{os::windows::process::CommandExt, process::Command, thread, time::Duration};
        use windows_sys::Win32::System::{
            Console::WriteConsoleInputW, Threading::CREATE_NEW_CONSOLE,
        };

        const CHILD: &str = "VAELCRYPT_TEST_CONSOLE_DRAIN";
        if std::env::var_os(CHILD).is_none() {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact",
                    "secure_terminal::windows::tests::nonblocking_read_returns_after_another_reader_drains_readiness"])
                .env(CHILD, "1")
                .creation_flags(CREATE_NEW_CONSOLE)
                .spawn().unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success());
                    return;
                }
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("nonblocking console read did not return");
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        let input = console("CONIN$").unwrap_or_else(|_| panic!("no input console"));
        let other = console("CONIN$").unwrap_or_else(|_| panic!("no competing input handle"));
        let reader = ReadNowait::load().unwrap_or_else(|_| panic!("NOWAIT export unavailable"));
        let mut record = INPUT_RECORD {
            EventType: KEY_EVENT as u16,
            ..Default::default()
        };
        let mut key = KEY_EVENT_RECORD {
            bKeyDown: 1,
            wRepeatCount: 1,
            ..Default::default()
        };
        key.uChar.UnicodeChar = u16::from(b'x');
        record.Event.KeyEvent = key;
        let mut count = 0;
        // SAFETY: both handles refer to the isolated console; count and the
        // record are accessible for the declared buffer length.
        unsafe {
            assert_ne!(FlushConsoleInputBuffer(input.as_raw_handle()), 0);
            assert_ne!(
                WriteConsoleInputW(input.as_raw_handle(), &record, 1, &mut count),
                0
            );
            assert_eq!(count, 1);
            assert_eq!(WaitForSingleObject(input.as_raw_handle(), 0), WAIT_OBJECT_0);
        }
        let mut event = InputEvent(INPUT_RECORD::default());
        assert!(matches!(reader.read(&other, &mut event), Ok(true)));
        assert!(matches!(reader.read(&input, &mut event), Ok(false)));

        let original = console_mode(input.as_raw_handle()).unwrap_or_else(|_| panic!("no mode"));
        let mut handler = ControlHandler::install().unwrap_or_else(|_| panic!("no handler"));
        let mut mode = Mode::new(&input).unwrap_or_else(|_| panic!("no mode guard"));
        assert!(mode.hide().is_ok());
        let deadline = Instant::now() + Duration::from_millis(200);
        assert!(matches!(
            read_password(&input, &reader, deadline),
            Err(Error::Cancelled)
        ));
        assert!(Instant::now() >= deadline);
        assert!(mode.restore().is_ok());
        assert!(matches!(handler.finish(), Ok(false)));
        assert!(matches!(console_mode(input.as_raw_handle()), Ok(actual) if actual == original));
    }
}
