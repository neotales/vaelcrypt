#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

cargo build --locked -p vaelcrypt-ui -p vaelcrypt
target="$(cargo metadata --offline --locked --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
work="$(mktemp -d "$target/document-smoke.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -m 700 "$work"/{runtime,config,data,recover,tampered}
export XDG_RUNTIME_DIR="$work/runtime" XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data"
mkdir -m 700 "$XDG_DATA_HOME/vaelcrypt" "$XDG_DATA_HOME/vaelcrypt/docs"
docs="$XDG_DATA_HOME/vaelcrypt/docs"
age-keygen -o "$work/source.identity" 2>/dev/null
age-keygen -o "$work/export.identity" 2>/dev/null
printf 'synthetic Vaelcrypt document\0\377' >"$work/original"

python3 - "$work" "$(age-keygen -y "$work/source.identity")" "$(age-keygen -y "$work/export.identity")" <<'PY'
import json
from pathlib import Path
import sys

work = Path(sys.argv[1])
source, export = sys.argv[2:]

def tap(t, key):
    return {"t": t, "type": "tap", "key": key}

def paste(t, value):
    return {"t": t, "paste": value}

def drop(t, file):
    return {"t": t, "drop_files": {"key": "source-drop", "paths": [str(work / file)]}}

def unlock(t):
    return [tap(t, "key-mode"), tap(t + 0.2, "identity"),
            {"t": t + 0.4, "type": "file-dialog", "path": str(work / "source.identity")}]

def load(file):
    return [tap(0.1, "decrypt-mode"), tap(0.3, "format-document"), drop(0.5, file)]

def review(file):
    return load(file) + [tap(0.7, "document-export")] + unlock(1.0) + [
        tap(1.7, "export-recipients"), paste(1.9, export), tap(2.2, "start")]

fixtures = {
    "seal": [tap(0.1, "format-document"), drop(0.3, "original"), tap(0.7, "key-mode"),
             tap(0.9, "include-sender"), tap(1.1, "recipient"), paste(1.3, source),
             tap(1.6, "start")],
    "catalog": [drop(0.1, "original"), tap(0.4, "nav-documents"), tap(1.2, "documents-search"),
                paste(1.4, "renamed"), tap(1.8, "document-1")],
    "catalog-queue": [drop(0.1, "original"), tap(0.4, "nav-documents"), tap(1.5, "document-1"),
                      tap(2.2, "nav-queue")],
    "recover": load("recover/input.vcrypt") + [tap(0.7, "document-recover")] + unlock(1.0) + [
        tap(1.8, "start")],
    "review": review("input.vcrypt"),
    "changed": review("input.vcrypt") + [drop(2.8, "other.vcrypt"),
        tap(3.1, "remove-0"), tap(3.4, "start")],
    "export": review("input.vcrypt") + [tap(2.8, "export-confirm"),
        drop(3.5, "other.vcrypt"), tap(3.8, "start")],
    "tampered": review("tampered/input.vcrypt") + [
        tap(2.8, "export-confirm")],
}
for name, steps in fixtures.items():
    (work / f"{name}.json").write_text(json.dumps(steps))
PY

render() {
    "$target/debug/vaelcrypt-ui" --size 700x1600 --scale 1 --realtime \
        --script "$work/$1.json" --frames "$2" --tree "$work/$1-tree.json"
}

render seal 165
grep -Fqi 'anyone holding a .vcrypt file' "$work/seal-tree.json"
test ! -e "$work/original.vcrypt"
"$target/debug/vcrypt" document inspect "$docs/original.vcrypt" | grep -Fx 'MIME: application/octet-stream'
cp "$docs/original.vcrypt" "$work/frozen"
cp "$work/frozen" "$work/recover/input.vcrypt"
cp "$work/frozen" "$work/input.vcrypt"
cp "$work/frozen" "$work/other.vcrypt"
python3 - "$work" "$docs" <<'PY'
from pathlib import Path
import sys
work, docs = map(Path, sys.argv[1:])
data = bytearray((work / "frozen").read_bytes())
length = int.from_bytes(data[11:13], "big")
(docs / "renamed").write_bytes(data[:length])
data[23] = ord("n")  # valid MIME token, but an incorrect binding
(work / "tampered/input.vcrypt").write_bytes(data)
PY

render catalog 195
grep -Fq 'Declared / unverified' "$work/catalog-tree.json"
grep -Fq 'MIME: application/octet-stream' "$work/catalog-tree.json"
grep -Fq 'encrypted body not checked' "$work/catalog-tree.json"
render catalog-queue 190
grep -Fq 'Encrypt queue' "$work/catalog-queue-tree.json"
grep -Fq '1 pending or failed' "$work/catalog-queue-tree.json"
test ! -e "$work/original.age"
test ! -e "$docs/renamed.recovered"

render recover 175
cmp "$work/original" "$work/recover/input"
grep -Fq '1 saved' "$work/recover-tree.json"

render review 195
grep -Fq 'Confirm export for this document' "$work/review-tree.json"
fingerprint="$(age-keygen -y "$work/export.identity" | python3 -c 'import base64,hashlib,sys; print("SHA256:" + base64.b64encode(hashlib.sha256(sys.stdin.buffer.read().strip()).digest()).decode().rstrip("="))')"
grep -Fq "$fingerprint" "$work/review-tree.json"
test ! -e "$docs/input.vcrypt.age"

render changed 245
changed_tree="$work/changed-tree.json"
if [[ -L "$changed_tree" || ! -f "$changed_tree" || ! -r "$changed_tree" || ! -s "$changed_tree" ]]; then
    echo "Missing, unreadable or empty changed-review tree (expected a regular file): $changed_tree" >&2
    exit 1
fi
python3 -I - "$changed_tree" <<'PY'
import json
from pathlib import Path
import sys

path = Path(sys.argv[1])
limit = 4 * 1024 * 1024


def accessibility_nodes(root):
    pending = [root]
    while pending:
        node = pending.pop()
        if not isinstance(node, dict) or not isinstance(node.get("role"), str) or not node["role"]:
            raise ValueError("accessibility node has no role")
        children = node.get("children", [])
        if not isinstance(children, list):
            raise ValueError("accessibility children are not a list")
        yield node
        pending.extend(children)


try:
    # Read only one bounded snapshot for both the Queue and confirmation checks.
    with path.open("rb") as snapshot:
        data = snapshot.read(limit + 1)
    if len(data) > limit:
        raise ValueError("snapshot exceeds 4 MiB")
    tree = json.loads(data.decode("utf-8"))
    elements = tree.get("elements") if isinstance(tree, dict) else None
    root = tree.get("accessibility") if isinstance(tree, dict) else None
    if not isinstance(elements, list) or not elements or not all(isinstance(e, dict) for e in elements):
        raise ValueError("expected nonempty Rune elements")
    if not isinstance(root, dict) or not isinstance(root.get("children"), list) or not root["children"]:
        raise ValueError("expected a populated accessibility root")
    nodes = list(accessibility_nodes(root))
except (OSError, ValueError, RecursionError) as error:
    sys.exit(f"Invalid changed-review tree: {path}: {error}")

# The replay drops the second file and removes entry-0. Assert the actual
# Queue row and filename, not a matching string elsewhere in the window.
queues = [node for node in nodes if node.get("key") == "queue-scroll" and node["role"] == "scroll-view"]
rows = queues[0].get("children", []) if len(queues) == 1 else []
if len(rows) != 1 or rows[0].get("key") != "entry-1" or rows[0]["role"] != "group":
    sys.exit("Changed-review Queue must contain only the replacement row, not the original row.")
row = list(accessibility_nodes(rows[0]))
labels = [node.get("name") for node in row if node["role"] == "label"]
if "other.vcrypt" not in labels or "input.vcrypt" in labels or any(
    node.get("key") == "entry-0" or node.get("name") == "Remove input.vcrypt" for node in row
):
    sys.exit("Changed-review Queue must show other.vcrypt and no longer show input.vcrypt.")

confirmation = "Confirm export for this document"
if any(
    node.get("key") == "export-confirm" or any(
        isinstance(node.get(field), str) and confirmation in node[field]
        for field in ("name", "label", "text")
    )
    for node in nodes + elements
):
    sys.exit("An earlier review survived a change of queued document.")
PY
for output in "$docs/input.vcrypt.age" "$docs/other.vcrypt.age"; do
    if [[ -e "$output" || -L "$output" ]]; then
        echo "Review invalidation failed to prevent premature export: ${output##*/}" >&2
        exit 1
    fi
done

render tampered 245
grep -Fq 'header is not bound' "$work/tampered-tree.json"
test ! -e "$docs/input.vcrypt.age"

render export 280
age -d -i "$work/export.identity" "$docs/input.vcrypt.age" | cmp "$work/original" -
if age -d -i "$work/source.identity" "$docs/input.vcrypt.age" >/dev/null 2>&1; then
    echo 'Input identity unexpectedly unlocks the age export.' >&2
    exit 1
fi
test ! -e "$docs/other.vcrypt.age"

render seal 165
cmp "$work/frozen" "$docs/original.vcrypt"
grep -Fq 'Output already exists' "$work/seal-tree.json"
echo 'Document headless smoke passed: retained library seal, renamed header handoff, recover, fresh one-use export, binding failure and no overwrite.'
