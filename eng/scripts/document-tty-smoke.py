"""Linux/macOS PTY acceptance for document prompts (private output enabled, synthetic only)."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time


INPUT = b"synthetic-source-password"
EXPORT = b"synthetic-new-output-password"
SSH = b"synthetic-ssh-password"
WRONG = b"synthetic-mismatch-password"
LONG = b"long-synthetic-password-" * 64
MAX_PASSWORD_BYTES = 65536
FIXTURES = (INPUT, EXPORT, SSH, WRONG, LONG, b"x" * 256)
SOURCE = b"Passphrase: "
CONFIRM = b"Confirm passphrase: "
NEW = b"New export passphrase: "
CONFIRM_NEW = b"Confirm new export passphrase: "
SSH_PROMPT = b"SSH identity passphrase: "


class PromptProcess:
    def __init__(self, child, master, original):
        self.child = child
        self.master = master
        self.original = original
        self.output = b""
        self.offset = 0

    def read_prompt(self, label, *, stock_age=False):
        deadline = time.monotonic() + 30
        while (position := self.output.find(label, self.offset)) < 0:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([self.master], [], [], remaining)[0], (
                "expected prompt did not arrive"
            )
            self.output += os.read(self.master, 4096)
            assert len(self.output) <= 8192, "unexpected terminal data"
        self.offset = position + len(label)
        if stock_age:
            # This external command only generates a legacy compatibility
            # fixture. It may print its prompt before disabling echo.
            while termios.tcgetattr(self.master)[3] & termios.ECHO:
                assert time.monotonic() < deadline, "stock age did not disable echo"
                time.sleep(0.005)
        else:
            # For Vaelcrypt, check at first prompt visibility, without retrying.
            hidden = termios.ECHO | termios.ECHONL | termios.ICANON | termios.ISIG
            assert termios.tcgetattr(self.master)[3] & hidden == 0, "prompt preceded echo disable"

    def answer(self, label, password):
        self.read_prompt(label)
        self.send(password + b"\n")

    def send(self, data):
        pending = memoryview(data)
        deadline = time.monotonic() + 30
        while pending:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([], [self.master], [], remaining)[1], (
                "terminal input queue did not drain"
            )
            pending = pending[os.write(self.master, pending[:256]):]

    def finish(self, *, code=0, error=None, signal_exit=None):
        status = self.child.wait(timeout=45)
        if signal_exit is not None and status == -signal_exit:
            error = None
        else:
            assert status == code, "unexpected CLI exit status"
        stdout, stderr = self.child.communicate(timeout=5)
        while select.select([self.master], [], [], 0)[0]:
            self.output += os.read(self.master, 4096)
            assert len(self.output) <= 8192, "unexpected terminal data"
        assert not stdout, "credential flow used stdout"
        assert termios.tcgetattr(self.master) == self.original, "child left altered terminal modes"
        assert not any(secret in self.output + stderr for secret in FIXTURES), "credential echoed"
        if error is not None:
            assert error in stderr, "missing expected sanitized diagnostic"


@contextmanager
def terminal(command, root, *, queued=b"", restrict_slave=False):
    master, slave = os.openpty()
    mode = os.fstat(slave).st_mode & 0o7777
    try:
        original = termios.tcgetattr(slave)
        original[3] |= termios.ECHO | termios.ECHONL | termios.ICANON | termios.ISIG
        termios.tcsetattr(slave, termios.TCSANOW, original)
        if queued:
            os.write(master, queued)
        def controlling_terminal():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            if restrict_slave:
                os.fchmod(slave, 0)
                # Prove that only the pathname lease is inaccessible.
                os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))
                try:
                    reopened = os.open(os.ttyname(slave), os.O_RDONLY | os.O_NOCTTY)
                except PermissionError:
                    pass
                else:
                    os.close(reopened)
                    raise AssertionError("restricted slave fixture requires an unprivileged account")
            # The CLI must not require a separately inherited slave descriptor.
            os.close(slave)

        with subprocess.Popen(
            command, cwd=root, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            preexec_fn=controlling_terminal, pass_fds=(slave,),
        ) as child:
            try:
                yield PromptProcess(child, master, original)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
    finally:
        if restrict_slave:
            os.fchmod(slave, mode)
        os.close(slave)
        os.close(master)


def test_prompts(binary, root):
    original = b"synthetic original\0\xff"
    (root / "input").write_bytes(original)

    def args(*words):
        return [binary, *words]

    def seal(name):
        return args("document", "seal", "--public-metadata", "--passphrase", "-o", name, "input")

    def export(name):
        return args("document", "export-age", "--passphrase", "--export-passphrase",
                    "-o", name, "wrapped.vcrypt")

    # This public decoy is present before the command, when echo is still on.
    # It must be discarded rather than accepted as the first credential.
    with terminal(seal("wrapped.vcrypt"), root, queued=b"public pre-prompt decoy\n") as tty:
        tty.answer(SOURCE, INPUT)
        tty.answer(CONFIRM, INPUT)
        tty.finish()
    with terminal(args("document", "recover", "--passphrase", "-o", "recovered", "wrapped.vcrypt"), root) as tty:
        tty.answer(SOURCE, INPUT)
        tty.finish()
    assert (root / "recovered").read_bytes() == original

    with terminal(export("export.age"), root) as tty:
        tty.answer(SOURCE, INPUT)
        tty.answer(NEW, EXPORT)
        tty.answer(CONFIRM_NEW, EXPORT)
        tty.finish()
    with terminal(args("decrypt", "--passphrase", "-o", "exported", "export.age"), root) as tty:
        tty.answer(SOURCE, EXPORT)
        tty.finish()
    assert (root / "exported").read_bytes() == original
    # Stock age accepts long passwords; the guarded client must still unlock
    # existing ciphertext past the former 1 KiB limit.
    with terminal(["age", "-p", "-o", "legacy.age", "input"], root) as tty:
        tty.read_prompt(b"Enter passphrase", stock_age=True)
        tty.send(LONG + b"\n")
        tty.read_prompt(b"Confirm passphrase", stock_age=True)
        tty.send(LONG + b"\n")
        tty.finish()
    with terminal(args("decrypt", "--passphrase", "-o", "legacy-original", "legacy.age"), root) as tty:
        tty.answer(SOURCE, LONG)
        tty.finish()
    assert (root / "legacy-original").read_bytes() == original
    with terminal(export("mismatch.age"), root) as tty:
        tty.answer(SOURCE, INPUT)
        tty.answer(NEW, EXPORT)
        tty.answer(CONFIRM_NEW, WRONG)
        tty.finish(code=1, error=b"passphrases do not match")
    assert not (root / "mismatch.age").exists()

    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-a", "4", "-N", SSH.decode(),
                    "-C", "synthetic-tty-fixture", "-f", "ssh"], cwd=root, check=True)
    subprocess.run(args("document", "seal", "--public-metadata", "--no-self",
                        "--to", (root / "ssh.pub").read_text().strip(),
                        "-o", "ssh.vcrypt", "input"),
                   cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    with terminal(args("document", "recover", "-i", "ssh", "-o", "ssh-original", "ssh.vcrypt"), root) as tty:
        tty.answer(SSH_PROMPT, SSH)
        tty.finish()
    assert (root / "ssh-original").read_bytes() == original

    oversized = b"x" * (MAX_PASSWORD_BYTES + 1)
    endings = [b"\x03", b"\x04", oversized, signal.SIGINT, signal.SIGTERM,
               signal.SIGQUIT, signal.SIGHUP]
    if sys.platform != "darwin":
        endings.extend((signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU))
    for index, ending in enumerate(endings):
        destination = f"cancel-{index}.vcrypt"
        with terminal(seal(destination), root) as tty:
            tty.read_prompt(SOURCE)
            if isinstance(ending, bytes):
                tty.send(ending)
            else:
                os.kill(tty.child.pid, ending)
            expected = b"at most 65536 bytes" if ending is oversized else b"password entry cancelled"
            native_signal = ending if sys.platform == "darwin" and isinstance(ending, int) else None
            tty.finish(code=1, error=expected, signal_exit=native_signal)
        assert not (root / destination).exists()

    detached = subprocess.run(seal("detached.vcrypt"), cwd=root, start_new_session=True,
                              input=INPUT + b"\n", capture_output=True, timeout=5)
    assert detached.returncode == 1 and SOURCE not in detached.stdout + detached.stderr
    assert not (root / "detached.vcrypt").exists()


def test_ssh_unlock_abort(binary, root, *, standard_only=False):
    if not (root / "ssh.pub").exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-a", "4", "-N", SSH.decode(),
                        "-C", "synthetic-tty-fixture", "-f", "ssh"], cwd=root, check=True)
    subprocess.run(["age-keygen", "-o", "fallback.identity"], cwd=root, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    fallback = subprocess.check_output(["age-keygen", "-y", "fallback.identity"],
                                       cwd=root, text=True).strip()
    recipients = ["--no-self", "--to", (root / "ssh.pub").read_text().strip(), "--to", fallback]
    for command, output in (
        (["encrypt"], "ssh-multi.age"),
        (["document", "seal", "--public-metadata"], "ssh-multi.vcrypt"),
    ):
        if standard_only and output.endswith(".vcrypt"):
            continue
        subprocess.run([binary, *command, *recipients, "-o", output, "input"], cwd=root,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)

    flows = (
        (["decrypt"], "ssh-multi.age"),
        (["document", "recover"], "ssh-multi.vcrypt"),
        (["document", "export-age", "--to", fallback], "ssh-multi.vcrypt"),
    )
    for index, (command, source) in enumerate(flows[:1] if standard_only else flows):
        unlock = [binary, *command, "-i", "ssh", "-i", "fallback.identity"]
        for ending in ("ctrl-c", "sigint", "term"):
            destination = f"abort-{index}-{ending}"
            with terminal([*unlock, "-o", destination, source], root) as tty:
                tty.read_prompt(SSH_PROMPT)
                if ending == "ctrl-c":
                    os.write(tty.master, b"\x03")
                    external = None
                else:
                    external = signal.SIGINT if ending == "sigint" else signal.SIGTERM
                    os.kill(tty.child.pid, external)
                native_signal = external if sys.platform == "darwin" else None
                tty.finish(code=1, error=b"password entry cancelled", signal_exit=native_signal)
            assert not (root / destination).exists(), "cancelled unlock published with second identity"
        unavailable = f"unavailable-{index}"
        detached = subprocess.run([*unlock, "-o", unavailable, source], cwd=root, start_new_session=True,
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        assert not detached.stdout and SSH_PROMPT not in detached.stderr
        if command == ["decrypt"]:
            assert detached.returncode == 0 and not detached.stderr
            assert (root / unavailable).read_bytes() == (root / "input").read_bytes()
        else:
            assert detached.returncode == 1 and b"secure password prompting requires" in detached.stderr
            assert not (root / unavailable).exists(), "document mode skipped its locked identity"

    subprocess.run(["age-keygen", "-o", "nonmatching.identity"], cwd=root, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    failed = subprocess.run([binary, "decrypt", "-i", "ssh", "-i", "nonmatching.identity",
                             "-o", "unmatched", "ssh-multi.age"], cwd=root, start_new_session=True,
                            input=SSH + b"\n", capture_output=True, timeout=5)
    assert failed.returncode == 1 and not failed.stdout and SSH_PROMPT not in failed.stderr
    assert not (root / "unmatched").exists(), "stdin must not substitute for a terminal"

    ordinary = [binary, "decrypt", "-i", "ssh", "-i", "fallback.identity"]
    with terminal([*ordinary, "-o", "unsafe-mode", "ssh-multi.age"], root) as tty:
        tty.read_prompt(SSH_PROMPT)
        modes = termios.tcgetattr(tty.master)
        modes[3] |= termios.ECHO
        termios.tcsetattr(tty.master, termios.TCSANOW, modes)
        tty.send(b"public test input\n")
        tty.finish(code=1, error=b"secure password prompting failed")
    assert not (root / "unsafe-mode").exists(), "a failure after showing a prompt used another identity"

    if sys.platform == "linux":
        with terminal([binary, "decrypt", "-i", "ssh", "-o", "restricted-age", "ssh-multi.age"], root,
                      restrict_slave=True) as tty:
            tty.answer(SSH_PROMPT, SSH)
            tty.finish()
        assert (root / "restricted-age").read_bytes() == (root / "input").read_bytes()

    with terminal([binary, "decrypt", "-i", "ssh", "-i", "fallback.identity",
                   "-o", "wrong-ssh-fallback", "ssh-multi.age"], root) as tty:
        tty.answer(SSH_PROMPT, WRONG)
        tty.finish()
    assert (root / "wrong-ssh-fallback").read_bytes() == (root / "input").read_bytes()
    with terminal([binary, "decrypt", "-i", "ssh", "-o", "ssh-ordinary", "ssh-multi.age"], root) as tty:
        tty.answer(SSH_PROMPT, SSH)
        tty.finish()
    assert (root / "ssh-ordinary").read_bytes() == (root / "input").read_bytes()


def test_terminal_lock_scope(binary, root):
    def encrypt(output):
        return [binary, "encrypt", "--passphrase", "-o", output, "input"]

    restricted = sys.platform == "linux"
    with terminal(encrypt("cancel-first.age"), root, restrict_slave=restricted) as first:
        first.read_prompt(SOURCE)
        with terminal(encrypt("independent.age"), root, restrict_slave=restricted) as second:
            second.read_prompt(SOURCE)
            first.send(b"\x03")
            first.finish(code=1, error=b"password entry cancelled")
            second.send(INPUT + b"\n")
            second.answer(CONFIRM, INPUT)
            second.finish()
    assert not (root / "cancel-first.age").exists()
    with terminal(["age", "-d", "-o", "independent-original", "independent.age"], root) as age:
        age.read_prompt(b"Enter passphrase", stock_age=True)
        age.send(INPUT + b"\n")
        age.finish()
    assert (root / "independent-original").read_bytes() == (root / "input").read_bytes()

    with terminal([sys.executable, str(Path(__file__).resolve()), "--supervise-overlap", binary],
                  root, restrict_slave=restricted) as tty:
        tty.read_prompt(SOURCE)
        tty.read_prompt(b"same terminal refused")
        assert tty.output.count(SOURCE) == 1
        tty.send(b"\x03")
        tty.finish()
    assert not (root / "first-shared.age").exists()
    assert not (root / "second-shared.age").exists()


def supervise_overlap(binary):
    def encrypt(name):
        return [binary, "encrypt", "--passphrase", "-o", name, "input"]

    fd = os.open("/dev/tty", os.O_RDWR)
    try:
        original = termios.tcgetattr(fd)
        with subprocess.Popen(encrypt("first-shared.age"), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first:
            try:
                deadline = time.monotonic() + 15
                while termios.tcgetattr(fd)[3] & termios.ECHO:
                    assert time.monotonic() < deadline, "first shared prompt did not acquire terminal"
                    time.sleep(0.005)
                hidden = termios.tcgetattr(fd)
                second = subprocess.run(encrypt("second-shared.age"), stdin=subprocess.DEVNULL,
                                        capture_output=True, timeout=5)
                assert second.returncode == 1 and not second.stdout
                assert b"another password prompt is already active" in second.stderr
                assert termios.tcgetattr(fd) == hidden
                os.write(fd, b"same terminal refused\n")
                stdout, stderr = first.communicate(timeout=15)
                assert first.returncode == 1 and not stdout and b"password entry cancelled" in stderr
                assert termios.tcgetattr(fd) == original
            finally:
                if first.poll() is None:
                    first.kill()
                    first.wait()
    finally:
        os.close(fd)


def supervise_job(command):
    """Keep the prompt in a non-orphaned job group inside this PTY session."""
    fd = os.open("/dev/tty", os.O_RDWR)
    original = termios.tcgetattr(fd)
    gate_read, gate_write = os.pipe()
    worker = os.fork()
    if worker == 0:
        os.close(gate_write)
        os.setpgid(0, 0)
        assert os.read(gate_read, 1) == b"!"
        os.close(gate_read)
        os.execv(command[0], command)

    os.close(gate_read)
    reaped = False
    try:
        os.setpgid(worker, worker)
        os.write(fd, f"job pid: {worker}\n".encode())
        os.tcsetpgrp(fd, worker)
        os.write(gate_write, b"!")
        def wait_job(flags):
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                pid, status = os.waitpid(worker, flags | os.WNOHANG)
                if pid:
                    return status
                time.sleep(0.01)
            raise AssertionError("foreground job did not finish after cancellation")

        status = wait_job(os.WUNTRACED)
        if os.WIFSTOPPED(status):
            assert termios.tcgetattr(fd) == original, "job stopped before restoring terminal"
            os.kill(worker, signal.SIGCONT)
            status = wait_job(0)
        reaped = True
        result = os.waitstatus_to_exitcode(status)
        assert result in (1, -signal.SIGTERM, -signal.SIGINT), "unexpected job result"
    finally:
        os.close(gate_write)
        if not reaped:
            os.kill(worker, signal.SIGKILL)
            os.waitpid(worker, 0)
        # Restoring foreground ownership from a background supervisor is safe
        # after reaping the worker; do not give the CLI an inherited ignore.
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        os.tcsetpgrp(fd, os.getpgrp())
        os.close(fd)


def test_job_control(binary, root):
    destination = "stop-continue.vcrypt"
    with terminal([sys.executable, str(Path(__file__).resolve()), "--supervise-job", binary,
                   "document", "seal", "--public-metadata", "--passphrase",
                   "-o", destination, "input"], root) as tty:
        tty.read_prompt(SOURCE)
        pid = int(tty.output.split(b"job pid: ", 1)[1].splitlines()[0])
        # SIGCONT may clear the pending stop before it is observed. It must
        # not strand a blocking signal wait or prevent subsequent cancellation.
        os.kill(pid, signal.SIGTSTP)
        try:
            os.kill(pid, signal.SIGCONT)
        except ProcessLookupError:
            pass
        tty.send(b"\x03")
        tty.finish()
    assert not (root / destination).exists()


if __name__ == "__main__":
    if sys.flags.optimize:
        sys.exit("Document PTY smoke requires Python assertions; run without -O or PYTHONOPTIMIZE.")
    # A caller using -E can still carry this variable into PTY supervisors.
    os.environ.pop("PYTHONOPTIMIZE", None)
    if sys.argv[1] == "--supervise-job":
        supervise_job(sys.argv[2:])
        sys.exit(0)
    if sys.argv[1] == "--supervise-overlap":
        supervise_overlap(sys.argv[2])
        sys.exit(0)
    with tempfile.TemporaryDirectory(prefix="document-tty-") as root:
        binary = str(Path(sys.argv[1]).resolve())
        if "--standard-only" in sys.argv[2:]:
            (Path(root) / "input").write_bytes(b"synthetic ordinary age fixture\0\xff")
            test_terminal_lock_scope(binary, Path(root))
            if "--private-output" in sys.argv[2:]:
                test_ssh_unlock_abort(binary, Path(root), standard_only=True)
            print("Ordinary age PTY passed: stock-age interoperability, independent PTYs and same-terminal exclusion.")
            sys.exit(0)
        test_prompts(binary, Path(root))
        test_terminal_lock_scope(binary, Path(root))
        test_ssh_unlock_abort(binary, Path(root))
        test_job_control(binary, Path(root))
    print("Document PTY passed: immediate no-echo input, restore on exit/error/cancellation/signals, and exclusive prompts.")
    print("SSH unlock PTY passed: typed Ctrl+C, SIGINT, SIGTERM and unsafe modes abort; ordinary age alone can skip unavailable preflight.")
