#![cfg(windows)]

use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::windows::{io::AsRawHandle, process::CommandExt},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use age::secrecy::ExposeSecret;
use vaelcrypt_core::{Credentials, PRIVATE_FILE_OUTPUT_AVAILABLE, SecretString, decrypt};
use windows_sys::Win32::System::{
    Console::{
        CONSOLE_SCREEN_BUFFER_INFO, COORD, CTRL_BREAK_EVENT, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
        ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, FillConsoleOutputCharacterW,
        GenerateConsoleCtrlEvent, GetConsoleMode, GetConsoleScreenBufferInfo, INPUT_RECORD,
        KEY_EVENT, KEY_EVENT_RECORD, LEFT_CTRL_PRESSED, RIGHT_ALT_PRESSED,
        ReadConsoleOutputCharacterW, SetConsoleCursorPosition, WriteConsoleInputW,
    },
    Threading::{CREATE_NEW_CONSOLE, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS},
};

const INPUT: &str = "synthetic native input ćż😀";
const EXPORT: &str = "synthetic native export";
const SSH: &str = "synthetic native SSH";
const PLAIN: &[u8] = b"native terminal fixture\0\xff";
const SUPERVISOR: &str = "VAELCRYPT_NATIVE_CONSOLE_SUPERVISOR";
const TEST: &str = "native_windows_prompt_order_restoration_and_ssh_abort";

struct ChildRun(Child);

impl ChildRun {
    fn run(command: &mut Command) -> Self {
        Self(command.spawn().unwrap())
    }

    fn wait(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(result) = self.0.try_wait().unwrap() {
                return result;
            }
            assert!(Instant::now() < deadline, "native console child timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for ChildRun {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

struct Console {
    input: File,
    output: File,
    original: u32,
}

impl Console {
    fn open() -> Self {
        let open = |name| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(name)
                .unwrap()
        };
        let mut console = Self {
            input: open("CONIN$"),
            output: open("CONOUT$"),
            original: 0,
        };
        console.original = console.mode();
        assert_ne!(
            console.original & ENABLE_ECHO_INPUT,
            0,
            "test console must start with echo on"
        );
        console
    }

    fn mode(&self) -> u32 {
        let mut flags = 0;
        // SAFETY: live console input handle and writable mode storage.
        assert_ne!(
            unsafe { GetConsoleMode(self.input.as_raw_handle(), &mut flags) },
            0
        );
        flags
    }

    fn clear(&self) {
        let output = self.output.as_raw_handle();
        let mut size = CONSOLE_SCREEN_BUFFER_INFO::default();
        let origin = COORD { X: 0, Y: 0 };
        let mut written = 0;
        // SAFETY: console handles and out parameters remain live.
        unsafe {
            assert_ne!(GetConsoleScreenBufferInfo(output, &mut size), 0);
            let count = size.dwSize.X as u32 * size.dwSize.Y as u32;
            assert_ne!(
                FillConsoleOutputCharacterW(output, u16::from(b' '), count, origin, &mut written),
                0
            );
            assert_ne!(SetConsoleCursorPosition(output, origin), 0);
        }
    }

    fn text(&self) -> String {
        let mut screen = [0_u16; 2048];
        let mut count = 0;
        // SAFETY: screen has capacity for the requested UTF-16 code units.
        assert_ne!(
            unsafe {
                ReadConsoleOutputCharacterW(
                    self.output.as_raw_handle(),
                    screen.as_mut_ptr(),
                    screen.len() as u32,
                    COORD { X: 0, Y: 0 },
                    &mut count,
                )
            },
            0
        );
        String::from_utf16_lossy(&screen[..count as usize])
    }

    fn expect_prompt(&self, previous: usize, label: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if self.text().match_indices(label).count() > previous {
                let hidden = ENABLE_ECHO_INPUT
                    | ENABLE_LINE_INPUT
                    | ENABLE_PROCESSED_INPUT
                    | ENABLE_VIRTUAL_TERMINAL_INPUT;
                assert_eq!(
                    self.mode() & hidden,
                    0,
                    "visible prompt preceded hidden mode"
                );
                return;
            }
            assert!(
                Instant::now() < deadline,
                "native console prompt did not appear"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn send(&self, units: impl IntoIterator<Item = u16>) {
        for unit in units {
            let mut record = INPUT_RECORD {
                EventType: KEY_EVENT as u16,
                ..Default::default()
            };
            let mut key = KEY_EVENT_RECORD {
                bKeyDown: 1,
                wRepeatCount: 1,
                ..Default::default()
            };
            // Polish Programmer AltGr+C/Z for the synthetic fixture.
            if matches!(unit, 0x0107 | 0x017c) {
                key.wVirtualKeyCode = if unit == 0x0107 { 0x43 } else { 0x5a };
                key.dwControlKeyState = LEFT_CTRL_PRESSED | RIGHT_ALT_PRESSED;
            }
            key.uChar.UnicodeChar = unit;
            record.Event.KeyEvent = key;
            let mut count = 0;
            // SAFETY: valid console input record and writable count.
            assert_ne!(
                unsafe { WriteConsoleInputW(self.input.as_raw_handle(), &record, 1, &mut count) },
                0
            );
            assert_eq!(count, 1);
        }
    }

    fn run(&self, root: &Path, args: &[&str]) -> ChildRun {
        self.clear();
        let mut command = Command::new(env!("CARGO_BIN_EXE_vcrypt"));
        command
            .args(args)
            .current_dir(root)
            .creation_flags(CREATE_NEW_PROCESS_GROUP)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        ChildRun::run(&mut command)
    }

    fn finish(&self, child: &mut ChildRun, code: i32, diagnostic: Option<&str>) {
        assert_eq!(child.wait(Duration::from_secs(35)).code(), Some(code));
        assert_eq!(
            self.mode(),
            self.original,
            "child did not restore console mode"
        );
        let mut stdout = Vec::new();
        let mut stderr = String::new();
        child
            .0
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut stdout)
            .unwrap();
        child
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(stdout.is_empty());
        let screen = self.text();
        assert!(
            [INPUT, EXPORT, SSH]
                .iter()
                .all(|text| !screen.contains(text) && !stderr.contains(text))
        );
        if let Some(diagnostic) = diagnostic {
            assert!(stderr.contains(diagnostic));
        }
    }
}

fn ordinary_roundtrip(console: &Console, root: &Path) {
    fs::write(root.join("input"), PLAIN).unwrap();
    let mut ordinary = console.run(
        root,
        &["encrypt", "--passphrase", "-o", "ordinary.age", "input"],
    );
    for label in ["Passphrase: ", "Confirm passphrase: "] {
        console.expect_prompt(0, label);
        console.send(INPUT.encode_utf16().chain([13]));
    }
    console.finish(&mut ordinary, 0, None);
    let mut plaintext = Vec::new();
    decrypt(
        File::open(root.join("ordinary.age")).unwrap(),
        &mut plaintext,
        Credentials::Passphrase(SecretString::from(INPUT)),
    )
    .unwrap();
    assert_eq!(plaintext, PLAIN);
}

fn isolated_console(role: &str) -> ChildRun {
    ChildRun::run(
        Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", TEST, "--nocapture"])
            .env(SUPERVISOR, role)
            .creation_flags(CREATE_NEW_CONSOLE),
    )
}

#[test]
#[ignore = "requires a native Windows host that can create isolated consoles"]
fn native_windows_prompt_order_restoration_and_ssh_abort() {
    match std::env::var(SUPERVISOR).as_deref() {
        Ok("independent") => {
            ordinary_roundtrip(&Console::open(), tempfile::tempdir().unwrap().path());
            return;
        }
        Ok("supervisor") => {}
        _ => {
            assert!(
                isolated_console("supervisor")
                    .wait(Duration::from_secs(300))
                    .success()
            );
            return;
        }
    }

    let console = Console::open();
    let work = if PRIVATE_FILE_OUTPUT_AVAILABLE {
        tempfile::tempdir_in(
            std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT")
                .expect("configure a trusted disposable NTFS root for private output"),
        )
    } else {
        tempfile::tempdir()
    }
    .unwrap();
    let root = work.path();
    ordinary_roundtrip(&console, root);
    if PRIVATE_FILE_OUTPUT_AVAILABLE {
        let mut open = console.run(
            root,
            &[
                "decrypt",
                "--passphrase",
                "-o",
                "ordinary-original",
                "ordinary.age",
            ],
        );
        console.expect_prompt(0, "Passphrase: ");
        console.send(INPUT.encode_utf16().chain([13]));
        console.finish(&mut open, 0, None);
        assert_eq!(fs::read(root.join("ordinary-original")).unwrap(), PLAIN);
    }
    if cfg!(feature = "experimental-native-terminal-prompts") {
        let mut seal = console.run(
            root,
            &[
                "document",
                "seal",
                "--public-metadata",
                "--passphrase",
                "-o",
                "wrapped",
                "input",
            ],
        );
        console.expect_prompt(0, "Passphrase: ");
        console.send(INPUT.encode_utf16().chain([13]));
        console.expect_prompt(0, "Confirm passphrase: ");
        console.send(INPUT.encode_utf16().chain([13]));
        console.finish(&mut seal, 0, None);

        let mut export = console.run(
            root,
            &[
                "document",
                "export-age",
                "--passphrase",
                "--export-passphrase",
                "-o",
                "exported.age",
                "wrapped",
            ],
        );
        for (label, answer) in [
            ("Passphrase: ", INPUT),
            ("New export passphrase: ", EXPORT),
            ("Confirm new export passphrase: ", EXPORT),
        ] {
            console.expect_prompt(0, label);
            console.send(answer.encode_utf16().chain([13]));
        }
        console.finish(&mut export, 0, None);
        let mut plaintext = Vec::new();
        decrypt(
            File::open(root.join("exported.age")).unwrap(),
            &mut plaintext,
            Credentials::Passphrase(SecretString::from(EXPORT)),
        )
        .unwrap();
        assert_eq!(plaintext, PLAIN);
    }

    let seal_args = |out| ["encrypt", "--passphrase", "-o", out, "input"];
    let mut first = console.run(root, &seal_args("first"));
    console.expect_prompt(0, "Passphrase: ");
    let hidden = console.mode();
    assert!(
        isolated_console("independent")
            .wait(Duration::from_secs(45))
            .success()
    );
    assert_eq!(
        console.mode(),
        hidden,
        "independent console changed the first mode"
    );
    let mut overlap = console.run(root, &seal_args("overlap"));
    assert_eq!(overlap.wait(Duration::from_secs(10)).code(), Some(1));
    let mut error = String::new();
    overlap
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut error)
        .unwrap();
    assert!(error.contains("another password prompt is already active"));
    assert_eq!(
        console.mode(),
        hidden,
        "overlapping child changed the active console"
    );
    assert!(!console.text().contains("Passphrase: "));
    console.send([3]);
    console.finish(&mut first, 1, Some("password entry cancelled"));
    assert!(!root.join("first").exists() && !root.join("overlap").exists());

    let detached = Command::new(env!("CARGO_BIN_EXE_vcrypt"))
        .args(seal_args("detached"))
        .current_dir(root)
        .creation_flags(DETACHED_PROCESS)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(detached.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&detached.stderr).contains("secure password prompting requires")
    );
    assert!(!root.join("detached").exists());

    assert!(
        Command::new("ssh-keygen")
            .current_dir(root)
            .args(["-q", "-t", "ed25519", "-a", "4", "-N", SSH, "-f", "ssh"])
            .status()
            .unwrap()
            .success()
    );
    let identity = age::x25519::Identity::generate();
    fs::write(root.join("fallback"), identity.to_string().expose_secret()).unwrap();
    let fallback = identity.to_public().to_string();
    let public = fs::read_to_string(root.join("ssh.pub")).unwrap();
    let seal = |command: &[&str], output: &str| {
        let args: Vec<_> = command
            .iter()
            .copied()
            .chain([
                "--no-self",
                "--to",
                public.trim(),
                "--to",
                &fallback,
                "-o",
                output,
                "input",
            ])
            .collect();
        console.finish(&mut console.run(root, &args), 0, None);
    };
    seal(&["encrypt"], "multi.age");
    let mut flows = Vec::new();
    if cfg!(feature = "experimental-native-terminal-prompts") {
        seal(&["document", "seal", "--public-metadata"], "multi.vcrypt");
        flows.push((
            vec!["document", "export-age", "--to", &fallback],
            "multi.vcrypt",
        ));
        if PRIVATE_FILE_OUTPUT_AVAILABLE {
            flows.push((vec!["document", "recover"], "multi.vcrypt"));
        }
    }
    if PRIVATE_FILE_OUTPUT_AVAILABLE {
        flows.push((vec!["decrypt"], "multi.age"));
        let mut open = console.run(
            root,
            &["decrypt", "-i", "ssh", "-o", "ssh-original", "multi.age"],
        );
        console.expect_prompt(0, "SSH identity passphrase: ");
        console.send(SSH.encode_utf16().chain([13]));
        console.finish(&mut open, 0, None);
        assert_eq!(fs::read(root.join("ssh-original")).unwrap(), PLAIN);
    }
    for (index, (command, source)) in flows.into_iter().enumerate() {
        let detached_output = format!("detached-{index}");
        let detached = Command::new(env!("CARGO_BIN_EXE_vcrypt"))
            .args(&command)
            .args([
                "-i",
                "ssh",
                "-i",
                "fallback",
                "-o",
                &detached_output,
                source,
            ])
            .current_dir(root)
            .creation_flags(DETACHED_PROCESS)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(detached.stdout.is_empty());
        if command == ["decrypt"] {
            assert!(detached.status.success() && detached.stderr.is_empty());
            assert_eq!(fs::read(root.join(&detached_output)).unwrap(), PLAIN);
            let unrelated = age::x25519::Identity::generate();
            fs::write(
                root.join("nonmatching"),
                unrelated.to_string().expose_secret(),
            )
            .unwrap();
            let rejected = Command::new(env!("CARGO_BIN_EXE_vcrypt"))
                .args([
                    "decrypt",
                    "-i",
                    "ssh",
                    "-i",
                    "nonmatching",
                    "-o",
                    "unmatched",
                    source,
                ])
                .current_dir(root)
                .creation_flags(DETACHED_PROCESS)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(rejected.status.code(), Some(1));
            assert!(!root.join("unmatched").exists());
        } else {
            assert_eq!(detached.status.code(), Some(1));
            assert!(
                String::from_utf8_lossy(&detached.stderr)
                    .contains("secure password prompting requires")
            );
            assert!(!root.join(&detached_output).exists());
        }
        for external in [false, true] {
            let output = format!("cancel-{index}-{external}");
            let mut args = command.clone();
            args.extend(["-i", "ssh", "-i", "fallback", "-o", &output, source]);
            let mut child = console.run(root, &args);
            console.expect_prompt(0, "SSH identity passphrase: ");
            if external {
                // SAFETY: target only the child's new process group on this console.
                assert_ne!(
                    unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.0.id()) },
                    0
                );
            } else {
                console.send([3]);
            }
            console.finish(&mut child, 1, Some("password entry cancelled"));
            assert!(
                !root.join(output).exists(),
                "another identity was used after cancellation"
            );
        }
    }
}
