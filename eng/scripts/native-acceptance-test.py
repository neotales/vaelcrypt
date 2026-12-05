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
            self.assertEqual(checked, {"python3", "bash", "age", "age-keygen", "ssh-keygen"})
            run.assert_called_once_with("python3", "-c", "import sqlite3")
            tools.reset_mock()
            with patch.dict(os.environ, {"VAELCRYPT_TEST_7ZIP": "supplied-7zip"}):
                acceptance.check_lane_tools("ntfs", "Windows", False)
            self.assertEqual([call.args for call in tools.call_args_list],
                             [("ssh-keygen",), ("supplied-7zip",)])

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash")
    def test_either_premature_export_stops_before_next_render(self):
        script = (SCRIPTS / "document-headless-smoke.sh").read_text()
        start, end = "\nrender changed 245\n", "\nrender tampered 245\n"
        self.assertIn(start, script)
        after_changed = script.split(start, 1)[1]
        self.assertIn(end, after_changed)
        # Run the actual checkpoint with a render stub that emits an
        # invalidated review and injects one unexpected file at a time.
        checkpoint = r"""
set -euo pipefail
work=$1
docs=$1
render() {
    if [[ "$1" == changed ]]; then
        printf '%s\n' 'review invalidated' > "$work/changed-tree.json"
        if [[ -n "$2" ]]; then touch "$docs/$2"; fi
    else
        touch "$work/next-render"
    fi
}
render changed "${2:-}"
""" + after_changed.split(end, 1)[0] + end
        for output in ("", "input.vcrypt.age", "other.vcrypt.age"):
            with self.subTest(output=output), tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(["bash", "-c", checkpoint, "guard-test", tmp, output],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 1 if output else 0)
                self.assertEqual(Path(tmp, "next-render").exists(), not output)
                if output:
                    self.assertIn(f"premature export: {output}", result.stderr)


if __name__ == "__main__":
    unittest.main()
