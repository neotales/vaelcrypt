"""Check synthetic ZIP passwords in memory only; never include subprocess output in errors."""

import errno
import hashlib
import os
from pathlib import Path
import pty
import re
import select
import signal
import subprocess
import sys
import time


def test_zip(archive, password):
    result = subprocess.run(
        ["7z", "t", "-bd", "--", archive],
        input=password + b"\n",
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, "7-Zip could not test the synthetic archive"


def test_desktop_envelope(bundle, identity, tree):
    decrypted = subprocess.run(
        ["age", "--decrypt", "-i", identity, bundle / "password.age"],
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert decrypted.returncode == 0, "could not open the desktop ZIP envelope"
    lines = decrypted.stdout.splitlines()
    assert len(lines) == 3 and lines[0] == b"vaelcrypt-zip-password-v1"
    archive = bundle / "archive.zip"
    digest = hashlib.sha256(archive.read_bytes()).hexdigest().encode("ascii")
    assert lines[1] == b"sha256:" + digest
    match = re.fullmatch(rb"password:([0-9A-Za-z_-]{43})", lines[2])
    assert match is not None
    assert match[1] not in tree.read_bytes(), "password leaked into the desktop tree"
    test_zip(archive, match[1])


def test_terminal(binary, work):
    target = work / "tty-zip"
    # Give the child a foreground controlling PTY with stdout/stderr both redirected
    # to a separate in-memory pipe. The source and output directory are synthetic.
    read_fd, write_fd = os.pipe()
    pid, terminal = pty.fork()
    if pid == 0:
        os.close(read_fd)
        # Keep the slave open across exec. Otherwise the master can signal
        # hangup in the gap between redirecting stdio and opening /dev/tty.
        os.set_inheritable(os.dup(0), True)
        with open(os.devnull, "rb") as null:
            os.dup2(null.fileno(), 0)
        os.dup2(write_fd, 1)
        os.dup2(write_fd, 2)
        os.close(write_fd)
        os.execv(binary, [binary, "zip", "create", "--show-password", "-o", target, work / "extra.txt"])

    os.close(write_fd)
    data = {terminal: bytearray(), read_fd: bytearray()}
    open_fds = set(data)
    deadline = time.monotonic() + 10
    reaped = False
    try:
        while open_fds:
            remaining = deadline - time.monotonic()
            assert remaining > 0, "timed out waiting for ZIP handoff"
            ready, _, _ = select.select(open_fds, [], [], remaining)
            for fd in ready:
                try:
                    chunk = os.read(fd, 4096)
                except OSError as error:
                    if fd != terminal or error.errno != errno.EIO:
                        raise
                    chunk = b""
                if chunk:
                    data[fd].extend(chunk)
                    assert len(data[fd]) < 8192, "excessive child output"
                else:
                    open_fds.remove(fd)
        _, status = os.waitpid(pid, 0)
        reaped = True
        assert os.waitstatus_to_exitcode(status) == 0, "TTY ZIP creation failed"
        assert not data[read_fd], "TTY ZIP creation wrote to stdout or stderr"
        match = re.search(rb"publication pending\): ([0-9A-Za-z_-]{43})\r?\n", data[terminal])
        assert match is not None, "password was not delivered to the foreground terminal"
        assert {p.name for p in target.iterdir()} == {"archive.zip"}
        test_zip(target / "archive.zip", match[1])
    finally:
        if not reaped:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
        for fd, buf in data.items():
            buf[:] = b"\x00" * len(buf)
            os.close(fd)


if __name__ == "__main__":
    vcrypt, key, fixtures, desktop_tree = map(Path, sys.argv[1:])
    test_desktop_envelope(fixtures / "zip-delivery", key, desktop_tree)
    test_terminal(vcrypt, fixtures)
