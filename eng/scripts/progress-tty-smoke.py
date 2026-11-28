"""Check CLI streaming and prompt ordering on a Linux controlling PTY."""

from contextlib import contextmanager
import errno
import fcntl
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time


MIB = 1024 * 1024
SIZE = 2 * MIB + 13
OTHER = 37
COMPLETE = b"vcrypt: Complete.\n"
STREAM = "vcrypt: Streaming payload…\n".encode()


class Terminal:
    def __init__(self, master, child):
        self.master = master
        self.child = child
        self.output = b""

    def read(self, *, until=None):
        deadline = time.monotonic() + 20
        while until is None or until not in self.output:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([self.master], [], [], remaining)[0], (
                "timed out waiting for terminal output"
            )
            try:
                data = os.read(self.master, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                data = b""
            if not data:
                assert until is None, "terminal closed before the expected line"
                break
            self.output = (self.output + data).replace(b"\r\n", b"\n")
            assert len(self.output) < 16384, "unexpectedly large terminal output"
        return self.output

    def finish(self, expected=0):
        output = self.read()
        assert self.child.wait(timeout=5) == expected, "unexpected CLI exit status"
        assert not self.child.stdout.read(), "streaming command wrote to stdout"
        assert b"\x1b" not in output and b"\r" not in output, "control codes in terminal output"
        return output

    def answer(self, prompt, password):
        output = self.read(until=prompt)
        assert b"vcrypt:" not in output, "progress appeared before credential input ended"
        self.send_password(password)

    def send_password(self, password):
        # rpassword writes the prompt before disabling echo; don't race echo disable.
        deadline = time.monotonic() + 5
        while termios.tcgetattr(self.master)[3] & (termios.ECHO | termios.ECHONL):
            assert time.monotonic() < deadline, "password entry did not disable echo"
            time.sleep(0.001)
        os.write(self.master, password + b"\n")

    def feed(self, data):
        fd = self.child.stdin.fileno()
        os.set_blocking(fd, False)
        deadline = time.monotonic() + 20
        remaining_data = memoryview(data)
        while remaining_data:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([], [fd], [], remaining)[1], (
                "timed out while feeding stdin"
            )
            remaining_data = remaining_data[os.write(fd, remaining_data):]


def controlling_terminal():
    os.setsid()
    fcntl.ioctl(2, termios.TIOCSCTTY, 0)

@contextmanager
def terminal(command, env, *, pipe=False):
    master, slave = os.openpty()
    try:
        with subprocess.Popen(
            command,
            env=env,
            stdin=subprocess.PIPE if pipe else subprocess.DEVNULL,
            stderr=slave,
            stdout=subprocess.PIPE,
            preexec_fn=controlling_terminal,
        ) as child:
            os.close(slave)
            slave = None
            try:
                yield Terminal(master, child)
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(master)
        if slave is not None:
            os.close(slave)


def check_progress(output, count, *, before=b""):
    final = f"vcrypt: Finalizing ({count} payload bytes; publication pending)…\n".encode()
    assert output.endswith(COMPLETE) and output.count(COMPLETE) == 1
    assert output.count(STREAM) == 1 and output.count(final) == 1
    assert output.index(STREAM) < output.index(final) < output.index(COMPLETE)
    if before:
        assert output.index(before) < output.index(STREAM)
    updates = [int(n) for n in re.findall(rb"Streaming payload: (\d+) bytes\.", output)]
    assert updates == sorted(set(updates)), "non-monotonic progress"
    if count >= MIB:
        assert updates and MIB <= updates[0] <= updates[-1] <= count
    else:
        assert not updates
    assert b"%" not in output


def redirected(command, env, *, status=0):
    result = subprocess.run(command, env=env, capture_output=True, timeout=20, check=False)
    assert result.returncode == status, "unexpected redirected CLI exit status"
    assert b"\x1b" not in result.stderr and b"\r" not in result.stderr
    for progress in (b"Preparing", b"Streaming payload", b"Finalizing", COMPLETE):
        assert progress not in result.stderr, "progress leaked to redirected stderr"
    return result


def test_packing(vcrypt, directory, env, recipient):
    options = ["--no-self", "--to", recipient]
    tree, extra = directory / "tree", directory / "other"
    member = tree / "private-source-name"
    native, flat, zip_dir = (directory / name for name in ("native.age", "flat.age", "zip"))
    extract = directory / "result"
    for command in (
        ["archive", *options, "-o", native, tree, extra],
        ["extract", "-i", directory / "identity", "-o", extract, native],
        ["bundle", *options, "-o", flat, member, extra],
        ["zip", "create", *options, "-o", zip_dir, member, extra],
    ):
        with terminal([vcrypt, *command], env) as tty:
            output = tty.finish()
        check_progress(output, SIZE + OTHER)
        assert b"private-source-name" not in output and b"identity" not in output
    assert (extract / "tree" / member.name).stat().st_size == SIZE
    assert (extract / "tree" / "empty").is_dir()
    assert {p.name for p in zip_dir.iterdir()} == {"archive.zip", "password.age"}

    # The age stream authenticates, but the native archive has trailing data
    # after its zstd frame. Staging every member still cannot mean completion.
    frame, malformed = directory / "frame", directory / "trailing.age"
    redirected([vcrypt, "decrypt", "-i", directory / "identity", "-o", frame, native], env)
    with frame.open("ab") as stream:
        stream.write(b"extra bytes outside the zstd frame")
    redirected([vcrypt, "encrypt", *options, "-o", malformed, frame], env)
    rejected = directory / "rejected-tree"
    with terminal(
        [vcrypt, "extract", "-i", directory / "identity", "-o", rejected, malformed], env
    ) as tty:
        output = tty.finish(expected=1)
    assert f"Finalizing ({SIZE + OTHER} payload bytes;".encode() in output
    assert COMPLETE not in output and not rejected.exists()
    assert not list(directory.glob(".vaelcrypt-stage-*"))

    handoff = directory / "handoff"
    with terminal([vcrypt, "zip", "create", "--show-password", "-o", handoff, extra], env) as tty:
        output = tty.finish()
        check_progress(output, OTHER)
        assert output.index(b"Finalizing") < output.index(b"Generated ZIP password") < output.index(COMPLETE)
        assert len(re.findall(rb"publication pending\): [0-9A-Za-z_-]{43}\n", output)) == 1
    assert {p.name for p in handoff.iterdir()} == {"archive.zip"}


def test_stream(vcrypt, directory, env, recipient):
    sealed, opened = directory / "sealed.age", directory / "opened"
    encrypt = [vcrypt, "encrypt", "--no-self", "--to", recipient, "-o"]
    decrypt = [vcrypt, "decrypt", "-i", directory / "identity", "-o"]
    payload = directory / "tree" / "private-source-name"
    assert not redirected([*encrypt, sealed, payload], env).stderr
    assert not redirected([*decrypt, opened, sealed], env).stderr
    assert payload.read_bytes() == opened.read_bytes()

    with terminal([*decrypt, directory / "plain", sealed], env) as tty:
        check_progress(tty.finish(), SIZE, before=b"Unlocking age header")

    # A valid prefix must not be reported as complete on a late authentication failure.
    damaged = bytearray(sealed.read_bytes())
    damaged[-1] ^= 1
    corrupt, rejected = directory / "corrupt.age", directory / "rejected"
    corrupt.write_bytes(damaged)
    with terminal([*decrypt, rejected, corrupt], env) as tty:
        output = tty.finish(expected=1)
    assert STREAM in output and b"Streaming payload: " in output
    assert COMPLETE not in output and not rejected.exists()
    assert redirected([*decrypt, rejected, corrupt], env, status=1).stderr

    # Hold stdin open until we see a byte count, then race a competing destination
    # into place. This proves the count is live and success is not based on EOF alone.
    contested = directory / "contested.age"
    with terminal([*encrypt, contested, "-"], env, pipe=True) as tty:
        tty.read(until=STREAM)
        tty.feed(b"a" * MIB)
        tty.read(until=b"Streaming payload: 1048576 bytes.")
        assert COMPLETE not in tty.output and not contested.exists()
        contested.write_bytes(b"untouched")
        tty.child.stdin.close()
        output = tty.finish(expected=1)
    assert b"Finalizing (1048576 payload bytes; publication pending)" in output
    assert COMPLETE not in output and b"output already exists" in output
    assert contested.read_bytes() == b"untouched"


def run_background_job(command):
    modes = termios.tcgetattr(2)
    modes[3] |= termios.TOSTOP
    termios.tcsetattr(2, termios.TCSANOW, modes)
    child = os.fork()
    if child == 0:
        os.setpgid(0, 0)
        os.execv(command[0], command)
    _, status = os.waitpid(child, os.WUNTRACED)
    if os.WIFSTOPPED(status):
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)
        sys.exit("background CLI was stopped by the terminal")
    sys.exit(os.waitstatus_to_exitcode(status))


def test_background_job(vcrypt, directory, env, recipient):
    encrypt = [vcrypt, "encrypt", "--no-self", "--to", recipient, "-o"]
    source = directory / "other"
    background = directory / "background.age"
    command = [sys.executable, Path(__file__).resolve(), "--background-job", *encrypt,
               background, source]
    with terminal(command, env) as tty:
        assert not tty.finish(), "progress escaped to a background terminal"
    assert background.is_file()


def test_terminal_backpressure(vcrypt, directory, env, recipient):
    encrypt = [vcrypt, "encrypt", "--no-self", "--to", recipient, "-o"]
    source = directory / "other"
    # Use a foreground controlling terminal here; quiet detached stderr alone
    # would not exercise the progress writer's nonblocking output path.
    crowded = directory / "crowded.age"
    master, slave = os.openpty()
    try:
        original_flags = fcntl.fcntl(slave, fcntl.F_GETFL)
        filler = os.open(os.ttyname(slave), os.O_WRONLY | os.O_NONBLOCK | os.O_NOCTTY)
        try:
            # Let the line discipline settle into the undrained master queue,
            # then fill any freed space with single bytes.
            for _ in range(20):
                for chunk in (b"x" * 4096, b"x"):
                    while True:
                        try:
                            os.write(filler, chunk)
                        except BlockingIOError:
                            break
                time.sleep(0.005)
            with subprocess.Popen(
                [*encrypt, crowded, source],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=slave,
                preexec_fn=controlling_terminal,
            ) as child:
                try:
                    assert child.wait(timeout=5) == 0, "full terminal prevented encryption"
                finally:
                    if child.poll() is None:
                        child.kill()
            assert crowded.is_file(), "full terminal prevented publication"
            assert fcntl.fcntl(slave, fcntl.F_GETFL) == original_flags, (
                "progress modified the inherited stderr flags"
            )
        finally:
            os.close(filler)
    finally:
        os.close(slave)
        os.close(master)


def test_prompt(vcrypt, directory, env):
    password = b"test-only progress passphrase"
    source, ciphertext, restored = (directory / name for name in ("other", "armored.age", "restored"))
    with terminal(
        [vcrypt, "encrypt", "--passphrase", "--armor", "-o", ciphertext, source], env
    ) as tty:
        tty.answer(b"Passphrase: ", password)
        tty.answer(b"Confirm passphrase: ", password)
        output = tty.finish()
    assert b"Confirm passphrase: " in output and password not in output
    assert output.index(b"Confirm passphrase: ") < output.index(b"Deriving passphrase key")
    check_progress(output, OTHER, before=b"Deriving passphrase key")

    with terminal([vcrypt, "decrypt", "--passphrase", "-o", restored, ciphertext], env) as tty:
        tty.answer(b"Passphrase: ", password)
        output = tty.finish()
    assert password not in output
    assert output.index(b"Passphrase: ") < output.index(b"Unlocking age header")
    check_progress(output, OTHER, before=b"Unlocking age header")
    assert source.read_bytes() == restored.read_bytes()

    # SSH prompts happen during age header unlock, not before calling core.
    ssh = directory / "ssh"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-a", "4", "-N", password, "-f", ssh],
        check=True, timeout=20,
    )
    ssh_ciphertext = directory / "ssh.age"
    redirected(
        [vcrypt, "encrypt", "--no-self", "--to", ssh.with_suffix(".pub").read_text().strip(),
         "-o", ssh_ciphertext, source], env,
    )
    ssh_restored = directory / "ssh-plain"
    with terminal([vcrypt, "decrypt", "-i", ssh, "-o", ssh_restored, ssh_ciphertext], env) as tty:
        prompt = b"SSH identity passphrase: "
        output = tty.read(until=prompt)
        assert b"Unlocking age header" in output and STREAM not in output
        tty.send_password(password)
        output = tty.finish()
    assert password not in output
    check_progress(output, OTHER, before=prompt)
    assert source.read_bytes() == ssh_restored.read_bytes()


def main(vcrypt):
    with tempfile.TemporaryDirectory(prefix=".vaelcrypt-progress-", dir=Path.home()) as tmp:
        directory = Path(tmp)
        env = dict(os.environ, XDG_CONFIG_HOME=str(directory / "config"), TERM="xterm-256color",
                   COLORTERM="truecolor", NO_COLOR="")
        assert not redirected([vcrypt, "theme", "set", "dark"], env).stderr
        tree = directory / "tree"
        (tree / "empty").mkdir(parents=True)
        with (tree / "private-source-name").open("wb") as source:
            source.truncate(SIZE)
        (directory / "other").write_bytes(b"x" * OTHER)
        recipient = redirected([vcrypt, "key", "generate", "age", "-o", directory / "identity"], env)
        test_stream(vcrypt, directory, env, recipient.stdout.decode().strip())
        test_background_job(vcrypt, directory, env, recipient.stdout.decode().strip())
        test_terminal_backpressure(vcrypt, directory, env, recipient.stdout.decode().strip())
        test_packing(vcrypt, directory, env, recipient.stdout.decode().strip())
        test_prompt(vcrypt, directory, env)
    print("CLI progress smoke: live bytes, phases, job control, backpressure, publication/auth failures, NO_COLOR, and prompt isolation passed.")


if __name__ == "__main__":
    if sys.argv[1] == "--background-job":
        run_background_job(sys.argv[2:])
    else:
        main(Path(sys.argv[1]).resolve())
