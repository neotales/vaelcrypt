#!/usr/bin/env python3
"""Verify that a Rune confirmation does not delete an identical replacement group."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: keybook-stale-confirmation.py <vcrypt> <vaelcrypt-ui>")
    vcrypt, desktop = (Path(arg).resolve() for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="vaelcrypt-group-review-") as folder:
        fixture = Path(folder)
        runtime = fixture / "runtime"
        runtime.mkdir(mode=0o700)
        env = dict(os.environ, XDG_RUNTIME_DIR=str(runtime),
                   XDG_DATA_HOME=str(fixture / "data"), XDG_CONFIG_HOME=str(fixture / "config"))

        def cli(*args):
            return subprocess.check_output([vcrypt, *args], env=env, timeout=6, text=True).strip()

        cli("group", "create", "team")
        cli("group", "create", "nested")
        cli("group", "add", "team", "@nested")
        trace = fixture / "trace.fifo"
        os.mkfifo(trace)
        script = fixture / "events.json"
        script.write_text(json.dumps([
            {"t": t, "type": "tap", "key": key}
            for t, key in [(0.1, "keybook"), (0.6, "book-groups"), (1, "book-manage-team"),
                           (1.8, "book-group-delete"), (5, "book-group-confirm-delete")]
        ]))
        tree = fixture / "tree.json"
        replaced = threading.Event()

        def replace_after_preview():
            # The trace identifies the actual rendered confirmation; do not
            # guess when the preceding inspection has completed.
            with trace.open() as stream:
                for line in stream:
                    if not replaced.is_set() and "book-group-confirm-delete" in line:
                        cli("group", "delete", "team")
                        cli("group", "create", "team")
                        cli("group", "add", "team", "@nested")
                        replaced.set()

        worker = threading.Thread(target=replace_after_preview, daemon=True)
        worker.start()
        subprocess.run(
            [desktop, "--size", "700x1000", "--scale", "1", "--script", script,
             "--frames", "350", "--realtime", "--trace", trace, "--tree", tree],
            env=env, check=True, timeout=20,
        )
        worker.join(timeout=2)
        if not replaced.is_set():
            raise AssertionError("Replacement did not complete after the preview")
        if "The group changed since inspection. Nothing was removed." not in tree.read_text():
            raise AssertionError("Rune did not reject the stale confirmation")
        if cli("group", "show", "team") != "@nested":
            raise AssertionError("The replacement group or its membership changed")
        print("Rune refused a stale delete confirmation; replacement and membership preserved.")


if __name__ == "__main__":
    main()
