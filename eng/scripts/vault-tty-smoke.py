"""Exercise the manual vault using generated identities and a real Linux controlling TTY."""

import errno
import os
from pathlib import Path
import pty
import re
import resource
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


def foreground(binary, args, answers, *, code=0, during_prompt=None, fail_stdout=False,
               stdout_budget=None):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        limit = 16 * 1024 * 1024
        start = 0 if stdout_budget is None else limit - stdout_budget
        out.seek(start)
        child, tty = pty.fork()
        if child == 0:
            # Keep the slave alive through exec even with all stdio redirected.
            os.set_inheritable(os.dup(0), True)
            os.dup2(os.open("/dev/full", os.O_WRONLY) if fail_stdout else out.fileno(), 1)
            os.dup2(err.fileno(), 2)
            # A prompt that accidentally reads stdin must never see the sent answer.
            os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
            if stdout_budget is not None:
                # The sparse output file reaches this limit exactly after receipt 1.
                # SQLite's tiny fixture files stay below it; receipt 2 gets EFBIG.
                _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
                resource.setrlimit(resource.RLIMIT_FSIZE, (limit, hard))
                signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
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
            output, errors = transcript(out, start), transcript(err)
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


def transcript(stream, start=0):
    stream.seek(start)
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
    help_outputs = []
    for form in ("--help", "help"):
        output, errors = foreground(binary, ["vault", form], [])
        assert b"Usage:\n  vcrypt vault init " in output and not errors
        help_outputs.append(output)
    assert help_outputs[0] == help_outputs[1]

    profile, backups, originals, outputs, recovery = [
        root / name for name in ("profile", "backups", "originals", "outputs", "recovery")
    ]
    for directory in (profile, backups, originals, outputs, recovery):
        directory.mkdir(mode=0o700)

    first, second, third, export = [
        backups / f"{name}.sqlite" for name in ("first", "second", "third", "export")
    ]

    def args(operation, backup=first, backup_id=None, target=profile):
        spec = ["vault", operation, "--profile", target, "--backup", backup]
        return spec if backup_id is None else [*spec, "--backup-id", backup_id]

    init = args("init")
    refuse(binary, init, b"foreground controlling terminal")
    refuse(binary, args("init", profile / "in-profile"), b"outside the profile")
    sidecars = ("-journal", "-wal", "-shm")
    backup_name_error = b"new backup filename ending in .sqlite"
    for suffix in sidecars:
        reserved = first.with_name(first.name + suffix)
        refuse(binary, args("init", reserved), backup_name_error)
        assert not reserved.exists()
    for suffix in sidecars:
        # An existing dangling alias also occupies a valid destination's own sidecar.
        reserved = first.with_name(first.name + suffix)
        reserved.symlink_to(backups / "missing")
        refuse(binary, init, b"path already exists")
        assert reserved.is_symlink() and not first.exists()
        reserved.unlink()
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
    refuse(binary, args("verify", first, "invalid"), b"--backup-id must be exactly 32 hex digits")
    assert not list(recovery.iterdir())
    initial_copy = root / "empty-copy"
    initial_copy.mkdir(mode=0o700)
    # Snapshots created by earlier builds do not need renaming to verify or restore.
    legacy = backups / "legacy"
    legacy.write_bytes(first.read_bytes())
    legacy.chmod(0o600)
    foreground(binary, args("verify", legacy, first_id), master)
    foreground(binary, args("restore", legacy, first_id, initial_copy), master)
    verify = args("verify", first, first_id)
    refuse(binary, verify, b"foreground controlling terminal")
    foreground(binary, verify, master, during_prompt=lambda _: refuse(binary, verify, b"another command"))
    _, error = foreground(binary, verify, [(MASTER_PROMPT, b"wrong master\n")], code=1)
    assert b"authentication failed" in error

    identity = originals / "identity"
    public_age = subprocess.check_output([binary, "key", "generate", "age", "-o", identity])
    identity_bytes = identity.read_bytes()
    native = next(line for line in identity_bytes.splitlines() if line.startswith(b"AGE-SECRET-KEY-1"))
    for operation in ("add", "export"):
        for selected, other in ((first, legacy), (legacy, first)):
            source = args(operation, selected, first_id)
            for suffix in sidecars:
                # Reserve sidecars for selected and unselected backups alike, even
                # when the destination uses an alternate spelling of its parent.
                for dest in (
                    str(backups / (selected.name + suffix)),
                    str(backups) + "//./" + other.name + suffix,
                    str(backups) + "/./" + selected.name.upper() + suffix.upper(),
                ):
                    attempt = [*source, "--new-backup", dest]
                    if operation == "add":
                        attempt.extend(["--keep-original", identity])
                    refuse(binary, attempt, backup_name_error)
                    assert not os.path.lexists(dest)
    foreground(binary, verify, master)
    foreground(binary, args("verify", legacy, first_id), master)
    add = [*args("add", first, first_id), "--new-backup", second]
    refuse(binary, [*add, identity], b"invalid arguments", code=2)
    refuse(binary, [*add, "--keep-original", originals / "missing"], b"identity file needs")
    _, error = foreground(
        binary, [*add, "--keep-original", identity], master, code=1,
        during_prompt=lambda _: identity.chmod(0o644),
    )
    assert b"0600" in error and not second.exists()
    identity.chmod(0o600)
    interrupted = backups / "unreported.sqlite"
    _, error = foreground(
        binary, [*args("add", first, first_id), "--new-backup", interrupted, "--keep-original", identity],
        master, code=1, fail_stdout=True,
    )
    assert b"vault filesystem operation failed" in error and interrupted.is_file()
    empty, _ = foreground(binary, args("list", first, first_id), master)
    assert not empty
    output, error = foreground(
        binary, [*add, "--keep-original", identity], master, code=1,
        stdout_budget=len(b"backup-id ") + 32 + 1,
    )
    assert b"record committed but its receipt could not be written" in error
    assert b"record-id" not in output
    second_id = receipt(output, b"backup-id")
    foreground(binary, args("verify", second, second_id), master)
    records, _ = foreground(binary, args("list", second, second_id), master)
    assert re.fullmatch(ID + rb"\n", records)
    age_id = records.strip().decode()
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
    refuse(binary, [*current("public"), "bad"], b"record ID must be exactly 32 hex digits")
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
        if record == age_id:
            nested = profile / "nested"
            nested.mkdir(mode=0o700)
            for target in [nested / "ordinary", *(
                parent / (name + suffix)
                for parent, name in [(profile, "vault.sqlite"), (backups, third.name)]
                for suffix in ["-journal", "-wal", "-shm", "-JOURNAL"]
            )]:
                refuse(binary, [*current("decrypt"), record, "-o", target, ciphertext],
                       b"choose a plaintext output outside")
                assert not target.exists()
            refuse(binary, [*current("decrypt"), record, "-o",
                            str(backups) + "/./" + third.name + "-journal", ciphertext],
                   b"choose a plaintext output outside")
            refuse(binary, [*current("decrypt"), record, "-o", ciphertext, ciphertext],
                   b"path already exists")
            nested.rmdir()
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

    def mutate_snapshot(source, target, sql, parameters=()):
        target.write_bytes(source.read_bytes())
        target.chmod(0o600)
        with sqlite3.connect(target) as db:
            assert db.execute(sql, parameters).rowcount > 0

    with sqlite3.connect(export) as db:
        other_inventory = db.execute("SELECT inventory FROM vault_header").fetchone()[0]
    for name, sql, parameters in [
        ("partial", "DELETE FROM secret_fields WHERE record=?", [bytes.fromhex(age_id)]),
        ("empty", "DELETE FROM secret_fields", []),
        ("revision", "UPDATE secret_fields SET revision=zeroblob(16) WHERE record=?",
         [bytes.fromhex(age_id)]),
        ("swapped-inventory", "UPDATE vault_header SET inventory=?", [other_inventory]),
    ]:
        damaged = backups / name
        mutate_snapshot(third, damaged, sql, parameters)
        _, error = foreground(
            binary, args("restore", damaged, third_id, recovery), master, code=1,
        )
        assert b"snapshot inventory authentication failed" in error
        assert not list(recovery.iterdir())

    deleted_live = root / "deleted-live"
    deleted_live.mkdir(mode=0o700)
    deleted_pin = deleted_live / "vault.id"
    deleted_pin.write_bytes((profile / "vault.id").read_bytes())
    deleted_pin.chmod(0o600)
    mutate_snapshot(profile / "vault.sqlite", deleted_live / "vault.sqlite",
                    "DELETE FROM secret_fields WHERE record=?", [bytes.fromhex(age_id)])
    _, error = foreground(
        binary, args("verify", backups / "partial", third_id, deleted_live), master, code=1,
    )
    assert b"snapshot inventory authentication failed" in error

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
