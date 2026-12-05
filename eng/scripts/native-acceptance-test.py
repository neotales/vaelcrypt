"""Regression tests for the native launcher, not native fixture acceptance."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parent
LAUNCHER = SCRIPTS / "native-acceptance.py"
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("native_acceptance", LAUNCHER)
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)

PATH_CONTROLS = (
    "VAELCRYPT_TEST_PRIVATE_OUTPUT",
    "VAELCRYPT_STAGE_TEST_DIRECTORY",
    "VAELCRYPT_AFTER_COMMIT_TEST_DIRECTORY",
    "VAELCRYPT_TEST_FORCE_QUIT_DIRECTORY",
    "VAELCRYPT_TEST_CORE_SYNC_FIXTURE",
    "VAELCRYPT_TEST_SYNC_PARENT",
    "VAELCRYPT_TEST_SMOKE_KEYBOOK",
)


class NativeAcceptanceTests(unittest.TestCase):
    def test_assertion_dependent_entry_points_refuse_optimization(self):
        scripts = [(LAUNCHER, "native acceptance", "ext4")]
        if os.name == "posix":
            scripts.append((SCRIPTS / "document-tty-smoke.py", "document pty smoke", "missing-vcrypt"))
        clean = os.environ.copy()
        clean.pop("PYTHONOPTIMIZE", None)
        for script, label, arg in scripts:
            for flags, env in ((["-O"], clean), ([], clean | {"PYTHONOPTIMIZE": "1"})):
                with self.subTest(script=script.name, flags=flags):
                    result = subprocess.run(
                        [sys.executable, *flags, str(script), arg], env=env,
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(f"{label} requires python assertions", result.stderr.lower())
                    self.assertNotIn("passed", result.stdout.lower())

    def test_test_and_smoke_children_cannot_inherit_internal_roles_or_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside-fixture"
            scratch = base / "scratch"
            scratch.mkdir()
            poison = dict.fromkeys(PATH_CONTROLS, str(outside)) | {
                "VAELCRYPT_NATIVE_CONSOLE_SUPERVISOR": "independent",
                "VAELCRYPT_TEST_FORCE_QUIT_OPERATION": "keys",
                "VAELCRYPT_DOCUMENT_TEST_SYNC_FAILURE": "1",
                "vaelcrypt_internal_future_role": "child",
                "PYTHONOPTIMIZE": "1",
            }
            probe = """
import json, os, pathlib, sys
env = os.environ
poison, fixture = json.loads(sys.argv[1]), pathlib.Path(sys.argv[2])
for name, value in poison.items():
    if name in env:
        if name == "VAELCRYPT_TEST_PRIVATE_OUTPUT":
            pathlib.Path(value).touch()
        sys.exit("Inherited " + name)
assert __debug__, "a test assertion would have been disabled"
if pathlib.Path(env["VAELCRYPT_TEST_PRIVATE_ROOT"]) != fixture:
    sys.exit("wrong fixture")
if env.get("VAELCRYPT_TEST_7ZIP") != "fixture-7zip":
    sys.exit("documented input was lost")
print("test result: ok. 1 passed; 0 failed;")
"""
            probe_script = base / "probe.py"
            probe_script.write_text(probe)
            probe_args = (sys.executable, str(probe_script), json.dumps(poison), str(scratch / "tmp"))
            actual_run = subprocess.run
            console_builds = []

            def run_cargo_probe(command, **kwargs):
                self.assertEqual(command[0], "cargo")
                if "native_console" in command:
                    console_builds.append(command[command.index("--features") + 1])
                    self.assertEqual(command[-4:], [acceptance.CONSOLE_TEST, "--", "--exact", "--ignored"])
                return actual_run(probe_args, **kwargs)

            with patch.dict(os.environ, poison | {"VAELCRYPT_TEST_7ZIP": "fixture-7zip"}):
                acceptance.set_fixture_environment(scratch, "Linux")
                self.assertEqual(Path(os.environ["HOME"]), scratch / "home")
                acceptance.run(*probe_args)
                if os.name == "posix" and shutil.which("bash"):
                    acceptance.run("bash", "-c", '"$@"', "probe", *probe_args)
                with patch.object(acceptance.subprocess, "run", side_effect=run_cargo_probe):
                    acceptance.document_and_terminal("Windows")
                self.assertEqual(console_builds, [acceptance.PRIVATE, f"{acceptance.PRIVATE},{acceptance.PROMPTS}"])
                self.assertEqual(os.environ["VAELCRYPT_NATIVE_CONSOLE_SUPERVISOR"], "independent")
            self.assertFalse(outside.exists())

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash")
    def test_shell_startup_cannot_report_success_for_a_failing_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hook = root / "startup.sh"
            hook.write_text('touch "$STARTUP_MARKER"\nexit 0\n')
            failing = root / "smoke.sh"
            failing.write_text("""\
if [[ $- == *x* ]] || shopt -q globstar || declare -F injected_hook >/dev/null; then
    exit 40
fi
for name in BASH_ENV ENV CDPATH PYTHONPATH; do
    if [[ -v $name ]]; then exit 41; fi
done
bash -c 'touch "$SMOKE_MARKER"; exit 29'
""")
            startup_marker, smoke_marker = root / "startup-called", root / "smoke-called"
            poison = {
                "BASH_ENV": str(hook), "ENV": str(hook),
                "SHELLOPTS": "xtrace", "BASHOPTS": "globstar",
                "BASH_FUNC_injected_hook%%": "() { exit 0; }",
                "CDPATH": str(root), "PYTHONPATH": str(root),
                "STARTUP_MARKER": str(startup_marker), "SMOKE_MARKER": str(smoke_marker),
            }
            with patch.dict(os.environ, poison):
                with self.assertRaises(subprocess.CalledProcessError) as failed:
                    acceptance.run("bash", str(failing))
            self.assertEqual(failed.exception.returncode, 29)
            self.assertFalse(startup_marker.exists())
            self.assertTrue(smoke_marker.exists())

    def test_vcrypt_uses_cargo_reported_artifact_not_stale_default_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            stale = target / "debug" / "vcrypt"
            built = target / "explicit-host-triple" / "debug" / "vcrypt"
            for path in (stale, built):
                path.parent.mkdir(parents=True)
                path.touch()
            artifact = json.dumps({
                "reason": "compiler-artifact", "target": {"name": "vcrypt", "kind": ["bin"]},
                "executable": str(built),
            })
            with patch.object(acceptance, "capture", return_value=artifact) as capture:
                self.assertEqual(acceptance.build_vcrypt(acceptance.PRIVATE), built)
                self.assertIn("--message-format=json-render-diagnostics", capture.call_args.args)
            for cargo_output in ("", artifact + "\n" + artifact):
                with patch.object(acceptance, "capture", return_value=cargo_output):
                    with self.assertRaisesRegex(SystemExit, "exactly one built vcrypt"):
                        acceptance.build_vcrypt(acceptance.PRIVATE)

    def test_lane_preflight_matches_the_tools_used(self):
        with patch.object(acceptance, "require_tools") as tools, patch.object(acceptance, "run") as run:
            acceptance.check_lane_tools("ext4", "Linux", True)
            tools.assert_called_once_with("ssh-keygen")
            run.assert_not_called()
            tools.reset_mock()
            acceptance.check_lane_tools("linux-btrfs", "Linux", False)
            checked = {tool for call in tools.call_args_list for tool in call.args}
            self.assertEqual(checked, {"python3", "bash", "age", "age-keygen", "ssh-keygen",
                                       "7z", "setsid"})
            run.assert_called_once_with("python3", "-c", "import sqlite3")
            tools.reset_mock()
            with patch.dict(os.environ, {"VAELCRYPT_TEST_7ZIP": "supplied-7zip"}):
                acceptance.check_lane_tools("ntfs", "Windows", False)
            self.assertEqual([call.args for call in tools.call_args_list],
                             [("ssh-keygen",), ("supplied-7zip",)])
        for missing in ("7z", "setsid"):
            with self.subTest(missing=missing), patch.object(
                acceptance.shutil, "which", side_effect=lambda name: None if name == missing else name
            ), patch.object(acceptance, "run") as run:
                with self.assertRaisesRegex(SystemExit, f"requires {missing} on PATH"):
                    acceptance.check_lane_tools("linux-btrfs", "Linux", False)
                run.assert_not_called()

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash")
    def test_changed_review_requires_valid_tree_and_no_premature_export(self):
        script = (SCRIPTS / "document-headless-smoke.sh").read_text()
        start, end = "\nrender changed 245\n", "\nrender tampered 245\n"
        self.assertIn(start, script)
        after_changed = script.split(start, 1)[1]
        self.assertIn(end, after_changed)
        # Run the real checkpoint; stub only rendering and the grep read error.
        checkpoint = r"""
set -euo pipefail
work=$1
docs=$1
case_name=$2
grep() {
    if [[ "$case_name" == grep-error ]]; then return 2; fi
    command grep "$@"
}
render() {
    if [[ "$1" == changed ]]; then
        case "$case_name" in
            missing) return 0 ;;
            empty) : > "$work/changed-tree.json"; return 0 ;;
            malformed) printf '%s\n' '{"elements":[' > "$work/changed-tree.json"; return 0 ;;
            wrong-schema) printf '%s\n' '{"elements":[{}],"accessibility":null}' > "$work/changed-tree.json"; return 0 ;;
        esac
        label='review invalidated'
        if [[ "$case_name" == stale ]]; then label='Confirm export for this document'; fi
        printf '{"elements":[{"role":"label"}],"accessibility":{"role":"window","children":[{"role":"label","name":"%s"}]}}\n' \
            "$label" > "$work/changed-tree.json"
        case "$case_name" in
            *.age) touch "$docs/$case_name" ;;
        esac
    else
        touch "$work/next-render"
    fi
}
render changed 245
""" + after_changed.split(end, 1)[0] + end
        cases = {
            "clean": None,
            "missing": "Missing, unreadable or empty changed-review tree",
            "empty": "Missing, unreadable or empty changed-review tree",
            "malformed": "Invalid changed-review tree",
            "wrong-schema": "Invalid changed-review tree",
            "grep-error": "Could not search changed-review tree (grep exited 2)",
            "stale": "An earlier review survived",
            "input.vcrypt.age": "premature export: input.vcrypt.age",
            "other.vcrypt.age": "premature export: other.vcrypt.age",
        }
        for name, diagnostic in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(["bash", "-c", checkpoint, "guard-test", tmp, name],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 1 if diagnostic else 0, result.stderr)
                self.assertEqual(Path(tmp, "next-render").exists(), diagnostic is None)
                if diagnostic:
                    self.assertIn(diagnostic, result.stderr)


if __name__ == "__main__":
    unittest.main()
