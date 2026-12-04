"""Run private-output acceptance on an explicitly provisioned native filesystem."""

import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile


def run(*args, env=None, capture=False):
    return subprocess.run(
        args, env=env, check=True, text=True, capture_output=capture
    ).stdout


def check_volume(root, expected):
    system = platform.system()
    if system == "Linux" and expected == "ext4":
        kind = run("findmnt", "-n", "-o", "FSTYPE", "-T", str(root), capture=True)
        if kind.strip() != "ext4":
            raise SystemExit("The Linux acceptance directory must be on ext4.")
    elif system == "Darwin" and expected in {"apfs-sensitive", "apfs-insensitive"}:
        kind = run("/usr/bin/stat", "-f", "%T", str(root), capture=True)
        if kind.strip() != "apfs":
            raise SystemExit("The macOS acceptance directory must be on APFS.")
        with tempfile.TemporaryDirectory(dir=root) as scratch:
            Path(scratch, "CaseProbe").touch(exist_ok=False)
            insensitive = Path(scratch, "caseprobe").exists()
        if insensitive != (expected == "apfs-insensitive"):
            raise SystemExit("The APFS case-sensitivity fixture does not match the lane.")
    elif system == "Windows" and expected == "ntfs":
        # The backend tests also demand fixed-local NTFS, protected ACLs and
        # hard links; this check ensures the named test lane uses its fixture.
        if not root.drive or root.drive.startswith("\\"):
            raise SystemExit("The Windows acceptance directory needs a local drive letter.")
        drive = root.drive.rstrip(":")
        if len(drive) != 1 or not drive.isascii() or not drive.isalpha():
            raise SystemExit("The Windows acceptance directory needs a local drive letter.")
        kind = run(
            "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            f"(Get-Volume -DriveLetter '{drive}').FileSystem",
            capture=True,
        )
        if kind.strip() != "NTFS":
            raise SystemExit("The Windows acceptance directory must be on NTFS.")
    else:
        raise SystemExit("Use ext4 on Linux, either APFS case mode on macOS, or NTFS on Windows.")


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: private-output-native.py VOLUME_KIND PRIVATE_TEST_DIRECTORY")
    expected, path = sys.argv[1:]
    root = Path(path).absolute()
    if not root.is_dir():
        raise SystemExit("Provision an existing, trusted and writable fixture directory first.")
    check_volume(root, expected)
    base = ("cargo", "test", "--locked")
    print(f"Private output acceptance: {platform.platform()} / {expected}", flush=True)
    with tempfile.TemporaryDirectory(prefix="vaelcrypt-native-", dir=root) as scratch:
        env = os.environ | {"TMPDIR": scratch, "TMP": scratch, "TEMP": scratch}
        # Test refusal in the shipping configuration, not just the feature build.
        if platform.system() != "Linux":
            run(*base, "-p", "vaelcrypt", "--test", "security",
                "private_output_fails_closed_before_writing_or_prompting", env=env)
        experimental = ("--features", "experimental-private-output")
        run(*base, *experimental, "-p", "vaelcrypt-core", "--test", "private_file_lifecycle",
            "--test", "private_output", env=env)
        run(*base, *experimental, "-p", "vaelcrypt", "--test", "private_files",
            "--test", "security", env=env)
        run(*base, *experimental, "-p", "vaelcrypt-ui", "--bin", "vaelcrypt-ui", env=env)


if __name__ == "__main__":
    main()
