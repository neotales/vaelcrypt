"""Run a selected acceptance suite on an explicitly provisioned native fixture."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile


LANES = {
    "ext4": "Linux",
    "linux-btrfs": "Linux",
    "apfs-sensitive": "Darwin",
    "apfs-insensitive": "Darwin",
    "ntfs": "Windows",
    "windows-distinct-volumes": "Windows",
}
PRIVATE = "experimental-private-output"
ARCHIVE = "experimental-archive-output"
LIBRARY = "experimental-library-output"
PROMPTS = "experimental-native-terminal-prompts"
CONSOLE_TEST = "native_windows_prompt_order_restoration_and_ssh_abort"
OTHER_VOLUMES = {
    "VAELCRYPT_TEST_OTHER_VOLUME_ROOT": (
        "portable_windows_distinct_volume_allows_explicit_ciphertext_only",
        f"{LIBRARY},{PRIVATE}",
    ),
    "VAELCRYPT_TEST_OTHER_VOLUME_WITH_FILE_IDS_ROOT": (
        "portable_windows_obstruction_with_full_ids_allows_explicit_ciphertext",
        LIBRARY,
    ),
    "VAELCRYPT_TEST_OTHER_VOLUME_WITHOUT_FILE_IDS_ROOT": (
        "portable_windows_obstruction_without_full_ids_refuses_publication",
        LIBRARY,
    ),
}
FIXTURE_INPUTS = {"VAELCRYPT_TEST_PRIVATE_ROOT", "VAELCRYPT_TEST_7ZIP", *OTHER_VOLUMES}
SHELL_CONTROLS = {"ENV", "SHELLOPTS", "BASHOPTS", "CDPATH", "GLOBIGNORE", "IFS",
                  "POSIXLY_CORRECT", "PROMPT_COMMAND", "PS4", "ZDOTDIR"}


def child_environment():
    # Only caller-facing Vaelcrypt inputs may cross the top-level process
    # boundary. Tests set their own child roles and paths when needed.
    # Do not let shell or Python startup hooks bypass the selected commands.
    env = {"PYTHONNOUSERSITE": "1"}
    for name, value in os.environ.items():
        key = name.upper()
        if key in SHELL_CONTROLS or key.startswith(("BASH_", "PYTHON")):
            continue
        if key.startswith("VAELCRYPT_") and key not in FIXTURE_INPUTS:
            continue
        env[name] = value
    return env


def capture(*args):
    return subprocess.check_output(args, text=True, errors="replace", env=child_environment())


def require_tools(*tools):
    for tool in tools:
        location = shutil.which(tool)
        if location is None:
            raise SystemExit(f"Acceptance requires {tool} on PATH.")
        print(f"{tool}: {location}", flush=True)


def check_account(system):
    if system == "Windows":
        # An unelevated administrator still has the deny-only Administrators SID.
        groups = capture("whoami.exe", "/groups", "/fo", "csv", "/nh")
        user = capture("whoami.exe", "/user", "/fo", "csv", "/nh")
        disallowed = ("S-1-5-32-544", "S-1-5-6", "S-1-16-12288", "S-1-16-16384")
        if any(f'"{sid}"' in groups for sid in disallowed) or any(
            f'"S-1-5-{sid}"' in user for sid in (18, 19, 20)
        ):
            raise SystemExit("Use an ordinary Windows user, not an administrator or service account.")
    else:
        groups = set(capture("id", "-Gn").split())
        if os.geteuid() == 0 or groups & {"admin", "sudo", "wheel"}:
            raise SystemExit("Use a non-root test account without administrator group membership.")


def require_directory(path, label, system):
    if not path:
        raise SystemExit(f"Set {label} to an existing, disposable fixture directory.")
    root = Path(path)
    if not root.is_absolute() or ".." in root.parts:
        raise SystemExit(f"{label} must be an absolute path without parent traversal.")
    for directory in (*reversed(root.parents), root):
        try:
            info = directory.lstat()
        except OSError as error:
            raise SystemExit(f"Cannot inspect {label}: {error}") from error
        if not stat.S_ISDIR(info.st_mode) or (
            system == "Windows" and info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise SystemExit(f"{label} contains a non-directory, symlink or reparse point: {directory}")
        if system != "Windows":
            user = os.geteuid()
            if info.st_uid not in {0, user} or info.st_mode & 0o022:
                raise SystemExit(f"{label} has an unsafe owner or writable ancestor: {directory}")
            if directory == root and (info.st_uid != user or info.st_mode & 0o077):
                raise SystemExit(f"{label} must be owner-private.")
    return root


def check_windows_volume(root, allowed):
    if not re.fullmatch("[a-zA-Z]:", root.drive):
        raise SystemExit("The Windows acceptance directory needs a local drive letter.")
    volume = capture(
        "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
        "$ErrorActionPreference = 'Stop'; "
        f"$volume = Get-CimInstance -ClassName Win32_LogicalDisk -Filter \"DeviceID='{root.drive}'\"; "
        "[string]$volume.DriveType + ' ' + $volume.FileSystem",
    ).strip().split()
    if len(volume) != 2 or volume[0] != "3" or volume[1].upper() not in allowed:
        raise SystemExit(f"{root} must be on a fixed local {'/'.join(sorted(allowed))} volume.")


def check_volume(root, lane, system):
    if system == "Linux":
        expected = "btrfs" if lane == "linux-btrfs" else "ext4"
        actual = capture("findmnt", "-n", "-o", "FSTYPE", "-T", root).strip()
        if actual != expected:
            raise SystemExit(f"{lane} needs {expected}; found {actual!r} at the fixture directory.")
    elif system == "Darwin":
        device = capture("/bin/df", "-P", root).splitlines()[-1].split()[0]
        entries = capture("/sbin/mount").splitlines()
        mount = next((line for line in entries if line.startswith(f"{device} on ")), "")
        options = set(mount.rpartition(" (")[2].rstrip(")").split(", "))
        if not {"apfs", "local"} <= options or "noowners" in options:
            raise SystemExit("The macOS fixture needs local APFS with ownership enabled.")
        with tempfile.TemporaryDirectory(dir=root) as scratch:
            Path(scratch, "CaseProbe").touch(exist_ok=False)
            insensitive = Path(scratch, "caseprobe").exists()
        if insensitive != (lane == "apfs-insensitive"):
            raise SystemExit("The APFS case-sensitivity fixture does not match the lane.")
    else:
        check_windows_volume(root, {"NTFS"})


def run(*args):
    print("+", subprocess.list2cmdline(args), flush=True)
    subprocess.run(args, check=True, env=child_environment())


def cargo_test(*args, exact=None, ignored=False):
    """Reject an empty harness or filter even when libtest exits successfully."""
    command = ["cargo", "test", "--locked", *args]
    if exact:
        command += [exact, "--", "--exact"]
    if ignored:
        command.append("--ignored")
    print("+", subprocess.list2cmdline(command), flush=True)
    result = subprocess.run(command, stdout=subprocess.PIPE, text=True, errors="replace",
                            env=child_environment())
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    summaries = re.findall(r"^test result: ok\. (\d+) passed;", result.stdout, re.MULTILINE)
    passed = int(summaries[-1]) if summaries else 0
    if passed == 0 or (exact and passed != 1):
        raise SystemExit("The selected Cargo harness did not execute the expected tests.")


def private_output(system):
    if system != "Linux":
        cargo_test("-p", "vaelcrypt", "--test", "security",
                   exact="private_output_fails_closed_before_writing_or_prompting")
    for package, harnesses in (
        ("vaelcrypt-core", ("private_file_lifecycle",)),
        ("vaelcrypt", ("private_files", "security")),
    ):
        for harness in harnesses:
            cargo_test("-p", package, "--features", PRIVATE, "--test", harness)
    if system != "Windows":
        # Unix-only unnamed staging and ACL/mode checks. Windows has its own
        # NTFS staging and DACL coverage in private_file_lifecycle.
        cargo_test("-p", "vaelcrypt-core", "--features", PRIVATE, "--test", "private_output")
    # Private core output alone does not enable the native Rune Queue.
    cargo_test("-p", "vaelcrypt-ui", "--features", PRIVATE, "--bin", "vaelcrypt-ui")


def native_archives_and_library():
    for package, harness in (
        ("vaelcrypt-core", "portable_opt_out"),
        ("vaelcrypt", "native_tree"),
    ):
        cargo_test("-p", package, "--test", harness)
    ui = ("-p", "vaelcrypt-ui", "--bin", "vaelcrypt-ui")
    cargo_test(*ui, exact="tests::default_desktop_tree_adapter_refuses_before_source_or_progress")
    for package, harnesses in (
        ("vaelcrypt-core", ("portable_tree", "portable_opt_out")),
        ("vaelcrypt", ("native_tree",)),
    ):
        for harness in harnesses:
            cargo_test("-p", package, "--features", ARCHIVE, "--test", harness)
    cargo_test(*ui, "--features", ARCHIVE,
               exact="tests::native_desktop_tree_worker_publishes_both_kinds_of_directory")

    controls = "tests::portable_rune_controls_follow_its_own_features_not_core_unification"
    cargo_test(*ui, exact=controls)
    core = ",".join(f"vaelcrypt-core/{feature}" for feature in (LIBRARY, ARCHIVE, PRIVATE))
    cargo_test("-p", "vaelcrypt-core", *ui, "--features", core, exact=controls)
    cargo_test(*ui, "--features", LIBRARY, exact=controls)
    cargo_test("-p", "vaelcrypt-core", "--features", LIBRARY, "--test", "portable_library")
    cargo_test(
        *ui, "--features", f"{LIBRARY},{ARCHIVE},{PRIVATE}",
        exact="documents::tests::portable_documents_checked_worker_uses_default_and_explicit_parents_and_fences_plaintext",
    )


def build_vcrypt(features):
    command = ("cargo", "build", "--locked", "-p", "vaelcrypt", "--bin", "vcrypt",
               "--features", features, "--message-format=json-render-diagnostics")
    print("+", subprocess.list2cmdline(command), flush=True)
    artifacts = []
    for line in capture(*command).splitlines():
        event = json.loads(line)
        if (event["reason"] == "compiler-artifact"
                and event["target"]["name"] == "vcrypt"
                and "bin" in event["target"]["kind"]
                and event["executable"]):
            artifacts.append(Path(event["executable"]))
    if len(artifacts) != 1 or not artifacts[0].is_absolute() or not artifacts[0].is_file():
        raise SystemExit("Cargo did not report exactly one built vcrypt executable.")
    return artifacts[0]


def document_and_terminal(system):
    cli = ("-p", "vaelcrypt")
    cargo_test(*cli, "--test", "document")
    if system != "Linux":
        cargo_test(*cli, "--test", "native_prompt_disabled")
        cargo_test(*cli, "--features", PRIVATE, "--test", "document")
    cargo_test("-p", "vaelcrypt-core", "--features", PRIVATE, "--test", "document")
    if system == "Windows":
        for features in (PRIVATE, f"{PRIVATE},{PROMPTS}"):
            cargo_test(*cli, "--features", features, "--test", "native_console",
                       exact=CONSOLE_TEST, ignored=True)
        return

    smoke = (sys.executable, "eng/scripts/document-tty-smoke.py")
    run(*smoke, str(build_vcrypt(PRIVATE)), "--standard-only", "--private-output")
    run(*smoke, str(build_vcrypt(f"{PRIVATE},{PROMPTS}")))


def check_lane_tools(lane, system, private_only):
    # The Linux Rune suite invokes ssh-keygen even in private-only mode.
    if system == "Linux" or (not private_only and lane != "windows-distinct-volumes"):
        require_tools("ssh-keygen")
    if private_only or lane == "windows-distinct-volumes":
        return
    if system != "Windows":
        require_tools("age", "age-keygen")
    if lane == "ext4":
        require_tools("cc")
    elif lane == "linux-btrfs":
        require_tools("bash", "python3", "7z", "setsid")
        # headless-smoke.sh also runs the synthetic vault PTY smoke.
        run("python3", "-c", "import sqlite3")
    else:
        require_tools(os.environ.get("VAELCRYPT_TEST_7ZIP", "7z"))


def set_fixture_environment(scratch, system):
    temp = scratch / "tmp"
    temp.mkdir(mode=0o700)
    os.environ.update(TMPDIR=str(temp), TMP=str(temp), TEMP=str(temp),
                      VAELCRYPT_TEST_PRIVATE_ROOT=str(temp))
    if system == "Linux":
        # Some Linux fixtures use HOME to avoid a sticky /tmp ancestor.
        # Keep build tool state at its original location, not in test HOME.
        home = Path.home()
        os.environ.setdefault("CARGO_HOME", str(home / ".cargo"))
        os.environ.setdefault("RUSTUP_HOME", str(home / ".rustup"))
        test_home = scratch / "home"
        test_home.mkdir(mode=0o700)
        os.environ["HOME"] = str(test_home)
        for kind in ("CONFIG", "DATA", "CACHE", "STATE", "RUNTIME"):
            directory = test_home / kind.lower()
            directory.mkdir(mode=0o700)
            os.environ[f"XDG_{kind}_HOME" if kind != "RUNTIME" else "XDG_RUNTIME_DIR"] = str(directory)


def main():
    if sys.flags.optimize:
        raise SystemExit("Native acceptance requires Python assertions; run without -O or PYTHONOPTIMIZE.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lane", choices=LANES)
    parser.add_argument("--root", default=os.environ.get("VAELCRYPT_TEST_PRIVATE_ROOT"),
                        help="existing private fixture (default: VAELCRYPT_TEST_PRIVATE_ROOT)")
    parser.add_argument("--private-only", action="store_true",
                        help="run only the ext4/APFS/NTFS private-file tests")
    args = parser.parse_args()
    lane = args.lane
    system = platform.system()
    if system != LANES[lane]:
        parser.error(f"{lane} requires {LANES[lane]}; runner is {system}.")
    if args.private_only and lane in {"linux-btrfs", "windows-distinct-volumes"}:
        parser.error("--private-only requires ext4, APFS or NTFS.")

    check_account(system)
    root = require_directory(args.root, "VAELCRYPT_TEST_PRIVATE_ROOT", system)
    check_volume(root, lane, system)
    if lane == "windows-distinct-volumes":
        for name in OTHER_VOLUMES:
            other = require_directory(os.environ.get(name), name, system)
            check_windows_volume(other, {"FAT", "FAT32", "EXFAT", "REFS"})
            if other.drive.casefold() == root.drive.casefold():
                raise SystemExit(f"{name} must be on a different volume from the NTFS fixture.")

    scope = f"{lane} (private-file checks only)" if args.private_only else lane
    print(f"Automated fixture acceptance: {platform.platform()} / {scope} / Python {platform.python_version()}",
          flush=True)
    print("Manual release gates are not covered by this run.", flush=True)
    require_tools("rustup", "cargo", "rustc")
    check_lane_tools(lane, system, args.private_only)
    run("rustup", "show")
    rustc_info = capture("rustc", "--version", "--verbose")
    print(rustc_info, end="", flush=True)
    expected_rust = re.search(r'^channel = "([^"]+)"$', Path("rust-toolchain.toml").read_text(),
                              re.MULTILINE)
    if expected_rust is None or f"release: {expected_rust[1]}" not in rustc_info.splitlines():
        raise SystemExit("Use the project Rust toolchain without a rustup override.")
    with tempfile.TemporaryDirectory(prefix="vaelcrypt-native-", dir=root) as scratch:
        set_fixture_environment(Path(scratch), system)
        if lane == "linux-btrfs":
            # The rendered checks create the automatic Documents library
            # beneath Cargo's output directory and require Btrfs there.
            os.environ["CARGO_TARGET_DIR"] = str(Path(scratch, "target"))
            run("bash", "eng/scripts/headless-smoke.sh")
            run("bash", "eng/scripts/document-headless-smoke.sh")
            target = Path(scratch, "target", "debug")
            run(sys.executable, "eng/scripts/keybook-stale-confirmation.py",
                str(target / "vcrypt"), str(target / "vaelcrypt-ui"))
        elif lane == "windows-distinct-volumes":
            for test, features in OTHER_VOLUMES.values():
                cargo_test("-p", "vaelcrypt-ui", "--bin", "vaelcrypt-ui", "--features", features,
                           exact=f"documents::tests::{test}", ignored=True)
        else:
            private_output(system)
            if not args.private_only:
                if system != "Linux":
                    native_archives_and_library()
                document_and_terminal(system)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode or 1)
