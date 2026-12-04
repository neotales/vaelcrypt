#!/usr/bin/env python3
"""Verify that Rune refuses stale delete and add confirmations."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading


def check_confirmation(vcrypt, desktop, operation, replacement):
    with tempfile.TemporaryDirectory(prefix="vaelcrypt-group-review-") as folder:
        fixture = Path(folder)
        runtime = fixture / "runtime"
        runtime.mkdir(mode=0o700)
        env = dict(os.environ, XDG_RUNTIME_DIR=str(runtime),
                   XDG_DATA_HOME=str(fixture / "data"), XDG_CONFIG_HOME=str(fixture / "config"))

        def cli(*args):
            return subprocess.check_output([vcrypt, *args], env=env, timeout=6, text=True).strip()

        for group in ("team", "nested", "leaf"):
            cli("group", "create", group)
        for group in ("team", "nested"):
            cli("group", "add", group, "@leaf")
        if operation == "delete":
            confirm = "book-group-confirm-delete"
            preview = [(1, "book-manage-team"), (1.8, "book-group-delete")]
            message = "The group changed since inspection. Nothing was removed."
        else:
            confirm = "book-group-apply"
            preview = [(1, "book-manage-team"), (1.7, "book-group-add"),
                       (2, "picker-groups"), (2.3, "book-group-nested"),
                       (2.8, "book-group-review")]
            message = "The target or a checked member changed since review. Nothing was added."
        trace = fixture / "trace.fifo"
        os.mkfifo(trace)
        script = fixture / "events.json"
        script.write_text(json.dumps([
            {"t": t, "type": "tap", "key": key}
            for t, key in [(0.1, "nav-groups"), *preview, (6, confirm)]
        ]))
        tree = fixture / "tree.json"
        replaced = threading.Event()
        errors = []
        proc = subprocess.Popen(
            [desktop, "--size", "700x1000", "--scale", "1", "--script", script,
             "--frames", "420", "--realtime", "--trace", trace, "--tree", tree],
            env=env,
        )

        def replace_after_preview():
            # The trace identifies the actual rendered confirmation; do not
            # advance the desktop until the CLI mutation has finished.
            try:
                with trace.open() as stream:
                    for line in stream:
                        if replaced.is_set() or confirm not in line:
                            continue
                        proc.send_signal(signal.SIGSTOP)
                        try:
                            os.waitid(os.P_PID, proc.pid, os.WSTOPPED)
                            cli("group", "delete", replacement)
                            cli("group", "create", replacement)
                            cli("group", "add", replacement, "@leaf")
                            replaced.set()
                        finally:
                            proc.send_signal(signal.SIGCONT)
            except Exception as error:
                errors.append(error)

        worker = threading.Thread(target=replace_after_preview, daemon=True)
        worker.start()
        try:
            if proc.wait(timeout=30) != 0:
                raise RuntimeError("Rune failed to render the test scenario")
            worker.join(timeout=2)
            if errors:
                raise errors[0]
            if not replaced.is_set():
                raise AssertionError("Replacement did not complete after the preview")
            if message not in tree.read_text():
                raise AssertionError("Rune did not reject the stale confirmation")
            for group in ("team", "nested"):
                if cli("group", "show", group) != "@leaf":
                    raise AssertionError("A group or its membership changed")
            print(f"Rune refused stale {operation} after replacement of {replacement}.")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: keybook-stale-confirmation.py <vcrypt> <vaelcrypt-ui>")
    vcrypt, desktop = (Path(arg).resolve() for arg in sys.argv[1:])
    for operation, replacement in (("delete", "team"), ("add", "team"), ("add", "nested")):
        check_confirmation(vcrypt, desktop, operation, replacement)


if __name__ == "__main__":
    main()
