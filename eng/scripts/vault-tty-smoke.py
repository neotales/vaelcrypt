"""Exercise the manual vault using generated identities and a real Linux controlling TTY."""

import errno
import os
from pathlib import Path
import pty
import re
import select
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import termios
import time


MASTER = b"synthetic master vault-only b6fe1d70"
SSH = b"synthetic ssh vault-only 30cb5989"
MASTER_PROMPT = b"Vault master password: "
CONFIRM_PROMPT = b"Confirm vault master password: "
SSH_PROMPT = b"SSH identity passphrase: "
ID = rb"[0-9a-f]{32}"


def foreground(binary, args, answers, *, code=0, during_prompt=None, fail_stdout=False):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        child, tty = pty.fork()
        if child == 0:
            # Keep the slave alive through exec even with all stdio redirected.
            os.set_inheritable(os.dup(0), True)
            os.dup2(os.open("/dev/full", os.O_WRONLY) if fail_stdout else out.fileno(), 1)
            os.dup2(err.fileno(), 2)
            # A prompt that accidentally reads stdin must never see the sent answer.
            os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
            os.execv(binary, [binary, *map(str, args)])
        deadline = time.monotonic() + 30
        text = bytearray()
        consumed = 0
        reaped = False
        try:
            for prompt, answer in answers:
                while (index := text.find(prompt, consumed)) < 0:
                    assert read_tty(tty, text, deadline), (args[1], transcript(err))
                consumed = index + len(prompt)
                modes = termios.tcgetattr(tty)[3]
                assert modes & (termios.ECHO | termios.ECHONL | termios.ICANON) == 0
                if during_prompt:
                    during_prompt(child)
                    during_prompt = None
                if answer is not None:
                    os.write(tty, answer)
            while read_tty(tty, text, deadline):
                pass
            _, status = os.waitpid(child, 0)
            reaped = True
            output, errors = transcript(out), transcript(err)
            assert os.waitstatus_to_exitcode(status) == code, (args[1], output, errors)
            assert sum(text.count(prompt) for prompt in (MASTER_PROMPT, CONFIRM_PROMPT, SSH_PROMPT)) == len(answers), text
            assert termios.tcgetattr(tty)[3] & termios.ECHO
            for secret in (MASTER, SSH):
                assert all(secret not in stream for stream in (text, output, errors))
            return output, errors
        finally:
            if not reaped:
                try:
                    os.kill(child, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(child, 0)
            os.close(tty)


def read_tty(tty, text, deadline):
    remaining = deadline - time.monotonic()
    assert remaining > 0 and select.select([tty], [], [], remaining)[0], "TTY timed out"
    try:
        chunk = os.read(tty, 4096)
    except OSError as error:
        if error.errno == errno.EIO:
            return False
        raise
    text.extend(chunk)
    assert len(text) < 8192
    return bool(chunk)


def transcript(stream):
    stream.seek(0)
    return stream.read()


def refuse(binary, args, diagnosis, *, code=1):
    result = subprocess.run(
        ["setsid", binary, *map(str, args)], input=MASTER + b"\n", capture_output=True, timeout=10
    )
    assert result.returncode == code, (args[1], result.stdout, result.stderr)
    assert diagnosis in result.stderr, (args[1], result.stderr)
    assert not result.stdout
    assert MASTER not in result.stderr


def receipt(output, name):
    return re.search(rb"^" + name + rb" (" + ID + rb")$", output, re.MULTILINE)[1].decode()


def vault(root, binary):
    profile, backups, originals, outputs, recovery = [
        root / name for name in ("profile", "backups", "originals", "outputs", "recovery")
    ]
    for directory in (profile, backups, originals, outputs, recovery):
        directory.mkdir(mode=0o700)

    first, second, third, export = [backups / name for name in ("first", "second", "third", "export")]

    def args(operation, backup=first, backup_id=None, target=profile):
        spec = ["vault", operation, "--profile", target, "--backup", backup]
        return spec if backup_id is None else [*spec, "--backup-id", backup_id]

    init = args("init")
    refuse(binary, init, b"foreground controlling terminal")
    refuse(binary, args("init", profile / "in-profile"), b"outside the profile")
    alias = root / "profile-link"
    alias.symlink_to(profile, target_is_directory=True)
    refuse(binary, args("init", target=str(alias) + "/."), b"safe ancestors")
    unrelated = profile / "unrelated"
    unrelated.touch()
    refuse(binary, init, b"empty private profile directory")
    unrelated.unlink()
    assert not list(profile.iterdir())

    _, error = foreground(binary, init, [(MASTER_PROMPT, b"\x03")], code=1)
    assert b"cancelled" in error
    assert not list(profile.iterdir()) and not first.exists()
    _, error = foreground(
        binary, init, [(MASTER_PROMPT, None)], code=1,
        during_prompt=lambda child: os.kill(child, signal.SIGTERM),
    )
    assert b"cancelled" in error
    _, error = foreground(binary, init, [(MASTER_PROMPT, b"a" * 1025 + b"\n")], code=1)
    assert b"at most 1024 bytes" in error
    assert not list(profile.iterdir()) and not first.exists()
    _, error = foreground(binary, init, [
        (MASTER_PROMPT, MASTER + b"\n"), (CONFIRM_PROMPT, b"wrong confirmation\n")
    ], code=1)
    assert b"confirmation did not match" in error
    assert not list(profile.iterdir()) and not first.exists()

    master = [(MASTER_PROMPT, MASTER + b"\n")]
    output, _ = foreground(binary, init, master + [(CONFIRM_PROMPT, MASTER + b"\n")])
    first_id = receipt(output, b"backup-id")
    for path in (profile / "vault.sqlite", profile / "vault.id", first):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.stat().st_nlink == 1
    refuse(binary, init, b"already exists")
    refuse(binary, args("list", first, "00" * 16), b"independently pinned ID")
    refuse(binary, args("restore", first, "00" * 16, recovery), b"independently pinned ID")
    assert not list(recovery.iterdir())
    verify = args("verify", first, first_id)
    refuse(binary, verify, b"foreground controlling terminal")
    foreground(binary, verify, master, during_prompt=lambda _: refuse(binary, verify, b"another command"))
    _, error = foreground(binary, verify, [(MASTER_PROMPT, b"wrong master\n")], code=1)
    assert b"authentication failed" in error

    identity = originals / "identity"
    public_age = subprocess.check_output([binary, "key", "generate", "age", "-o", identity])
    identity_bytes = identity.read_bytes()
    native = next(line for line in identity_bytes.splitlines() if line.startswith(b"AGE-SECRET-KEY-1"))
    add = [*args("add", first, first_id), "--new-backup", second]
    refuse(binary, [*add, identity], b"invalid arguments", code=2)
    _, error = foreground(
        binary, [*add, "--keep-original", identity], master, code=1,
        during_prompt=lambda _: identity.chmod(0o644),
    )
    assert b"0600" in error and not second.exists()
    identity.chmod(0o600)
    interrupted = backups / "unreported"
    _, error = foreground(
        binary, [*args("add", first, first_id), "--new-backup", interrupted, "--keep-original", identity],
        master, code=1, fail_stdout=True,
    )
    assert b"vault filesystem operation failed" in error and interrupted.is_file()
    empty, _ = foreground(binary, args("list", first, first_id), master)
    assert not empty
    output, _ = foreground(binary, [*add, "--keep-original", identity], master)
    second_id, age_id = receipt(output, b"backup-id"), receipt(output, b"record-id")
    assert identity.read_bytes() == identity_bytes
    _, error = foreground(binary, verify, master, code=1)
    assert b"does not match this profile" in error

    ssh = originals / "ssh"
    unlocked_ssh = originals / "unlocked-ssh"
    subprocess.run([binary, "key", "generate", "ssh-ed25519", "-o", unlocked_ssh],
                   check=True, stdout=subprocess.DEVNULL)
    _, error = foreground(binary, [*args("add", second, second_id), "--new-backup", third,
                                    "--keep-original", unlocked_ssh], master, code=1)
    assert b"already-encrypted OpenSSH" in error and not third.exists()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-a", "4", "-N", SSH.decode(),
                    "-C", "synthetic private comment", "-f", ssh], check=True)
    public_ssh = b" ".join(ssh.with_suffix(".pub").read_bytes().split()[:2]) + b"\n"
    output, _ = foreground(binary, [*args("add", second, second_id), "--new-backup", third,
                                    "--keep-original", ssh], master)
    third_id, ssh_id = receipt(output, b"backup-id"), receipt(output, b"record-id")
    for path in [first, second, third, profile / "vault.sqlite"]:
        db_bytes = path.read_bytes()
        for canary in (MASTER, SSH, native, b"-----BEGIN OPENSSH PRIVATE KEY-----"):
            assert canary not in db_bytes

    def current(operation, target=profile):
        return args(operation, third, third_id, target)

    actual, _ = foreground(binary, current("list"), master)
    assert actual.splitlines() == sorted([age_id.encode(), ssh_id.encode()])
    _, error = foreground(binary, [*current("public"), "00" * 16], master, code=1)
    assert b"no identity" in error
    sample = b"vault age/SSH interoperability fixture\n"
    for record, public, prompts in [(age_id, public_age, master), (ssh_id, public_ssh, master + [
        (SSH_PROMPT, SSH + b"\n"),
    ])]:
        actual, _ = foreground(binary, [*current("public"), record], master)
        assert actual == public
        ciphertext = outputs / (record + ".age")
        result = subprocess.check_output(["age", "-r", public.decode().strip()], input=sample)
        ciphertext.write_bytes(result)
        output = outputs / record
        decrypt = [*current("decrypt"), record, "-o", output, ciphertext]
        if record == ssh_id:
            _, error = foreground(binary, decrypt, master + [(SSH_PROMPT, b"wrong ssh\n")], code=1)
            assert b"decryption failed" in error and not output.exists()
        foreground(binary, decrypt, prompts)
        assert output.read_bytes() == sample and stat.S_IMODE(output.stat().st_mode) == 0o600
        output.unlink()
        ciphertext.write_bytes(result[:-1])
        _, error = foreground(binary, decrypt, prompts, code=1)
        assert b"decryption failed" in error and not output.exists()
    assert sorted(p.suffix for p in outputs.iterdir()) == [".age", ".age"]

    output, _ = foreground(binary, [*current("export"), "--new-backup", export], master)
    export_id = receipt(output, b"backup-id")
    assert export_id != third_id and export.read_bytes() != third.read_bytes()
    foreground(binary, args("verify", export, export_id), master)
    with sqlite3.connect(export) as db:
        db.execute("UPDATE secret_fields SET sealed=zeroblob(length(sealed)) WHERE record=?",
                   [bytes.fromhex(age_id)])
    _, error = foreground(binary, args("verify", export, export_id), master, code=1)
    assert b"authentication failed" in error
    _, error = foreground(binary, args("restore", export, export_id, recovery), master, code=1)
    assert b"authentication failed" in error and not list(recovery.iterdir())

    residue = profile / "vault.sqlite-journal"
    residue.touch(mode=0o600)
    refuse(binary, current("verify"), b"rollback journal present")
    foreground(binary, current("restore", recovery), master)
    assert residue.exists()
    foreground(binary, current("verify", recovery), master)
    actual, _ = foreground(binary, [*current("public", recovery), age_id], master)
    assert actual == public_age
    assert (profile / "vault.id").read_bytes() != (recovery / "vault.id").read_bytes()
    (recovery / "vault.sqlite").unlink()
    refuse(binary, current("verify", recovery), b"profile pin exists but database is missing")
    refuse(binary, current("restore", recovery), b"already exists")
    print("Vault PTY smoke: hidden prompts, cancellation, directory locking, verified encrypted backups, "
          "age/SSH interoperability, tamper rejection and recovery passed.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix=".vaelcrypt-vault-smoke-", dir=Path.home()) as directory:
        vault(Path(directory), str(Path(sys.argv[1]).resolve()))
