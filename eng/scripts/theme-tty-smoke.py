"""Check CLI appearance through a real PTY, without affecting the caller's terminal."""

import errno
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time


def read_pty(binary, args, env, *, stream, status):
    master, slave = os.openpty()
    try:
        with tempfile.TemporaryFile() as redirected, subprocess.Popen(
            [binary, *args],
            stdin=subprocess.DEVNULL,
            stdout=slave if stream == "stdout" else redirected,
            stderr=slave if stream == "stderr" else redirected,
            env=env,
        ) as child:
            os.close(slave)
            slave = None
            try:
                output = bytearray()
                deadline = time.monotonic() + 5
                while True:
                    remaining = deadline - time.monotonic()
                    assert remaining > 0 and select.select([master], [], [], remaining)[0]
                    try:
                        chunk = os.read(master, 4096)
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                    assert len(output) < 16384, "unexpectedly large CLI output"
                assert child.wait(timeout=5) == status
            finally:
                if child.returncode is None:
                    child.kill()
            redirected.seek(0)
            return output.replace(b"\r\n", b"\n"), redirected.read()
    finally:
        os.close(master)
        if slave is not None:
            os.close(slave)


def main(binary, work):
    env = dict(os.environ, XDG_CONFIG_HOME=str(work / "theme-tty"), TERM="xterm-256color",
               COLORTERM="truecolor")
    env.pop("NO_COLOR", None)
    plain = subprocess.check_output([binary, "--help"], env=env)
    label = b"vcrypt:"
    invalid = b"vcrypt: invalid arguments; see 'vcrypt --help'\n"
    foreground = b"\x1b[38;2;248;248;248"
    foreground_reset = b"\x1b[39m"
    foreground_background = foreground + b";48;2;16;16;48m"
    pair_reset = b"\x1b[39;49m"
    command = [binary, "theme", "set", "custom", "--text=#F8F8F8"]
    subprocess.run(command, env=env, check=True, timeout=5)
    actual, redirected = read_pty(binary, ["--help"], env, stream="stdout", status=0)
    assert actual.startswith(foreground + b"mVaelcrypt")
    assert actual.replace(foreground + b"m", b"").replace(foreground_reset, b"") == plain
    assert not redirected and b"\x1b]" not in actual and b";48;" not in actual

    subprocess.run([*command, "--background=#101030"], env=env, check=True, timeout=5)
    actual, redirected = read_pty(binary, ["--help"], env, stream="stdout", status=0)
    assert actual.startswith(foreground_background + b"Vaelcrypt")
    assert actual.replace(foreground_background, b"").replace(pair_reset, b"") == plain
    assert not redirected
    actual, redirected = read_pty(binary, ["--help"], env, stream="stderr", status=0)
    assert not actual and redirected == plain
    actual, redirected = read_pty(binary, ["invalid-command"], env, stream="stderr", status=2)
    assert actual == invalid.replace(label, foreground_background + label + pair_reset, 1)
    assert not redirected
    actual, redirected = read_pty(binary, ["invalid-command"], env, stream="stdout", status=2)
    assert not actual and redirected == invalid
    for disabled in (dict(env, NO_COLOR=""), dict(env, TERM="dumb"), dict(env, COLORTERM="")):
        actual, redirected = read_pty(binary, ["--help"], disabled, stream="stdout", status=0)
        assert actual == plain and not redirected

    vault = subprocess.check_output([binary, "vault", "--help"], env=env, timeout=5)
    for args in (["vault", "--help"], ["vault", "help"]):
        expected = vault
        for heading in (vault.splitlines()[0], b"Usage:", b"Options:"):
            expected = expected.replace(heading, foreground_background + heading + pair_reset, 1)
        actual, redirected = read_pty(binary, args, env, stream="stdout", status=0)
        assert actual == expected and not redirected
        actual, redirected = read_pty(binary, args, env, stream="stderr", status=0)
        assert not actual and redirected == vault
        actual, redirected = read_pty(binary, args, dict(env, NO_COLOR=""), stream="stdout", status=0)
        assert actual == vault and not redirected

    (Path(env["XDG_CONFIG_HOME"]) / "vaelcrypt" / "terminal-theme").write_bytes(
        b"custom \x1b]11;attempted-background-change\n"
    )
    actual, redirected = read_pty(binary, ["--help"], env, stream="stdout", status=0)
    assert actual == plain and not redirected
    print("CLI theme PTY smoke: scoped foreground/background, per-stream detection, NO_COLOR, and invalid-file fallback passed.")


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]))
