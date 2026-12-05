#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo build --locked -j 2 -p vaelcrypt-ui -p vaelcrypt
target="$(cargo metadata --offline --locked --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
work="$(mktemp -d "$target/desktop-smoke.XXXXXXXX")"
trap 'rm -rf "$work" "${archive_work:-}"' EXIT
# Archive extraction rejects writable ancestors, including sticky /tmp.
archive_work="$(mktemp -d "$HOME/.vaelcrypt-desktop-smoke.XXXXXXXX")"
mkdir -p "$archive_work/tree/empty" "$archive_work/tree/nested"
printf 'headless archive folder fixture\n' > "$archive_work/tree/nested/payload"
printf 'headless archive loose fixture\n' > "$archive_work/extra.txt"
mkdir -m 700 "$work/runtime"
mkdir "$work/decrypted"
export XDG_RUNTIME_DIR="$work/runtime"
export XDG_CONFIG_HOME="$work/config"
export XDG_DATA_HOME="$work/data"
docs="$XDG_DATA_HOME/vaelcrypt/docs"
mkdir -p "$XDG_CONFIG_HOME/vaelcrypt"
binary="$target/debug/vaelcrypt-ui"
printf 'headless fixture\n' > "$work/one.txt"
printf 'second headless fixture\n' > "$work/two.txt"
printf 'new headless fixture\n' > "$work/new.txt"
age-keygen -o "$work/identity" 2>/dev/null
age-keygen -o "$work/sender" 2>/dev/null
age-keygen -o "$work/bob" 2>/dev/null
age-keygen -y "$work/sender" > "$XDG_CONFIG_HOME/vaelcrypt/sender-recipient"
ssh-keygen -q -t ed25519 -a 4 -N synthetic-ssh-fixture -C smoke-fixture -f "$work/ssh-identity"
"$target/debug/vcrypt" key add --name alice "$(age-keygen -y "$work/identity")"
"$target/debug/vcrypt" key add --name bob "$(age-keygen -y "$work/bob")"
python3 - "$work" "$(age-keygen -y "$work/identity")" "$archive_work" <<'PY'
import json, pathlib, sys
work = pathlib.Path(sys.argv[1])
archive = pathlib.Path(sys.argv[3])
docs = work / "data/vaelcrypt/docs"
drop = {"t": 0.1, "drop_files": {"paths": [str(work / "one.txt"), str(work / "two.txt")], "key": "source-drop"}}
fixtures = {
    "appearance-light": [
        {"t": 0.1, "type": "tap", "key": "theme"},
        {"t": 0.4, "type": "tap", "key": "theme-light"},
    ],
    "appearance-open": [{"t": 0.1, "type": "tap", "key": "theme"}],
    "drop": [drop],
    "run": [
        drop,
        {"t": 0.3, "type": "tap", "key": "key-mode"},
        {"t": 0.5, "type": "tap", "key": "recipient"},
        {"t": 0.7, "paste": sys.argv[2] + "\n" + (work / "ssh-identity.pub").read_text().strip()},
        {"t": 1.4, "type": "tap", "key": "start"},
    ],
    "key": [
        {"t": 0.1, "type": "tap", "key": "nav-keys"},
        {"t": 0.5, "type": "tap", "key": "keys"},
        {"t": 0.8, "type": "tap", "key": "generate-age"},
        {"t": 1.0, "type": "file-dialog", "path": str(work / "generated.identity")},
        {"t": 1.5, "type": "tap", "key": "set-sender"},
    ],
    "decrypt": [
        {"t": 0.1, "drop_files": {"paths": [str(docs / "one.txt.age")], "key": "source-drop"}},
        {"t": 0.3, "type": "tap", "key": "decrypt-mode"},
        {"t": 0.5, "type": "tap", "key": "key-mode"},
        {"t": 0.7, "type": "tap", "key": "identity"},
        {"t": 0.9, "type": "file-dialog", "path": str(work / "identity")},
        {"t": 1.1, "type": "tap", "key": "destination"},
        {"t": 1.3, "type": "file-dialog", "path": str(work / "decrypted")},
        {"t": 1.5, "type": "tap", "key": "start"},
    ],
}
fixtures["opt-out"] = fixtures["run"][:-1] + [
    {"t": 1.1, "type": "tap", "key": "include-sender"},
    fixtures["run"][-1],
]
fixtures["retry"] = fixtures["run"] + [
    {"t": 1.8, "type": "scroll", "key": "queue-scroll", "dy": -100, "dur": 0.25},
    {"t": 2.2, "type": "tap", "key": "output-1"},
    {"t": 2.4, "type": "file-dialog", "path": str(work / "renamed-two.age")},
    {"t": 2.8, "type": "tap", "key": "start"},
]
fixtures["decrypt-ssh"] = fixtures["decrypt"][:4] + [
    {"t": 0.9, "type": "file-dialog", "path": str(work / "ssh-identity")},
    {"t": 1.1, "type": "tap", "key": "ssh-passphrase"},
    {"t": 1.3, "type": "type", "text": "synthetic-ssh-fixture", "every": 0.008},
    {"t": 1.7, "type": "tap", "key": "destination"},
    {"t": 1.9, "type": "file-dialog", "path": str(work / "decrypted")},
    {"t": 2.1, "type": "tap", "key": "start"},
]
fixtures["ssh-entry"] = fixtures["decrypt-ssh"][:7]
keybook_open = [
    drop,
    {"t": 0.3, "type": "tap", "key": "key-mode"},
    {"t": 0.5, "type": "tap", "key": "include-sender"},
    {"t": 0.7, "type": "tap", "key": "choose-cached"},
]
def manual_key(t, name, key):
    return [
        {"t": t, "type": "tap", "key": "book-local-name"},
        {"t": t + 0.2, "paste": name},
        {"t": t + 0.4, "type": "tap", "key": "book-local-key"},
        {"t": t + 0.6, "paste": key},
        {"t": t + 0.8, "type": "tap", "key": "book-local-review"},
    ]
fixtures["keybook-manual-preview"] = [
    {"t": 0.1, "type": "tap", "key": "nav-keys"},
    {"t": 0.5, "type": "tap", "key": "book-local"},
] + manual_key(0.7, "offline-age", sys.argv[2])
fixtures["keybook-manual-save"] = fixtures["keybook-manual-preview"] + [
    {"t": 1.8, "type": "tap", "key": "book-local-save"},
    {"t": 2.4, "type": "tap", "key": "book-local"},
] + manual_key(2.7, "offline-ssh", (work / "ssh-identity.pub").read_text().strip()) + [
    {"t": 3.8, "type": "tap", "key": "book-local-save"},
]
group_members = [
    {"t": 1.9, "type": "tap", "key": "book-group-add"},
    {"t": 2.1, "type": "tap", "key": "book-contact-bob"},
    {"t": 2.3, "type": "tap", "key": "book-search"},
    {"t": 2.5, "paste": "ALI*"},
    {"t": 2.8, "type": "tap", "key": "book-contact-alice"},
    {"t": 3.1, "type": "tap", "key": "book-group-review"},
]
fixtures["keybook-preview"] = [
    {"t": 0.1, "type": "tap", "key": "nav-groups"},
    {"t": 0.5, "type": "tap", "key": "book-group-new"},
    {"t": 0.7, "type": "tap", "key": "book-group-name"},
    {"t": 0.9, "paste": "team"},
    {"t": 1.2, "type": "tap", "key": "book-group-create"},
] + group_members
fixtures["keybook"] = [
    {"t": 0.1, "type": "tap", "key": "nav-groups"},
    {"t": 0.8, "type": "tap", "key": "book-manage-team"},
] + group_members + [
    {"t": 3.6, "type": "tap", "key": "book-group-apply"},
]
fixtures["keybook-run"] = keybook_open + [
    {"t": 1.3, "type": "tap", "key": "book-group-team"},
    {"t": 1.5, "type": "tap", "key": "book-group-overlap"},
    {"t": 1.6, "type": "tap", "key": "picker-keys"},
    {"t": 1.7, "type": "tap", "key": "book-contact-alice"},
    {"t": 1.9, "type": "tap", "key": "book-review-selection"},
    {"t": 2.4, "type": "tap", "key": "book-use-selection"},
    {"t": 2.7, "type": "tap", "key": "start"},
]
fixtures["keybook-selection-preview"] = fixtures["keybook-run"][:-2]
fixtures["keybook-sender-overlap"] = [
    event for event in fixtures["keybook-run"][:-1] if event.get("key") != "include-sender"
] + [
    {"t": 2.7, "type": "tap", "key": "recipient"},
    {"t": 2.9, "paste": sys.argv[2]},
    {"t": 3.2, "type": "tap", "key": "start"},
]
fixtures["keybook-new-file"] = fixtures["keybook-run"] + [
    {"t": 4.2, "drop_files": {"paths": [str(work / "new.txt")], "key": "source-drop"}},
    {"t": 4.65, "type": "tap", "key": "start"},
]
fixtures["keybook-remove-preview"] = [
    {"t": 0.1, "type": "tap", "key": "nav-groups"},
    {"t": 1.0, "type": "tap", "key": "book-manage-team"},
    {"t": 1.8, "type": "tap", "key": "book-group-remove-1"},
]
fixtures["keybook-remove-run"] = fixtures["keybook-remove-preview"] + [
    {"t": 2.1, "type": "tap", "key": "book-group-confirm-remove"},
]
fixtures["keybook-delete-preview"] = [
    {"t": 0.1, "type": "tap", "key": "nav-groups"},
    {"t": 0.9, "type": "tap", "key": "book-manage-team"},
    {"t": 1.6, "type": "tap", "key": "book-group-delete"},
]
fixtures["keybook-delete-run"] = fixtures["keybook-delete-preview"] + [
    {"t": 2.1, "type": "tap", "key": "book-group-confirm-delete"},
]
fixtures["archive-drop"] = [
    {"t": 0.1, "type": "tap", "key": "archive-mode"},
    {"t": 0.4, "drop_files": {"paths": [str(archive / "tree"), str(archive / "extra.txt")], "key": "source-drop"}},
]
fixtures["archive-create"] = fixtures["archive-drop"] + [
    {"t": 0.6, "type": "tap", "key": "key-mode"},
    {"t": 0.8, "type": "tap", "key": "recipient"},
    {"t": 1.0, "paste": sys.argv[2]},
    {"t": 1.4, "type": "tap", "key": "start"},
]
fixtures["zip-drop"] = [
    {"t": 0.1, "type": "tap", "key": "zip-mode"},
    {"t": 0.4, "drop_files": {"paths": [str(archive / "extra.txt"), str(archive / "tree")], "key": "source-drop"}},
]
fixtures["zip-create"] = fixtures["zip-drop"] + [
    {"t": 0.8, "type": "tap", "key": "recipient"},
    {"t": 1.0, "paste": sys.argv[2]},
    {"t": 1.4, "type": "tap", "key": "start"},
]
fixtures["archive-retry"] = fixtures["archive-create"] + [
    {"t": 1.9, "type": "tap", "key": "destination"},
    {"t": 2.2, "type": "file-dialog", "path": str(archive / "retried.tar.zst.age")},
    {"t": 2.6, "type": "tap", "key": "start"},
]
fixtures["archive-extract"] = [
    {"t": 0.1, "type": "tap", "key": "decrypt-mode"},
    {"t": 0.3, "type": "tap", "key": "archive-mode"},
    {"t": 0.5, "drop_files": {"paths": [str(archive / "archive.tar.zst.age")], "key": "source-drop"}},
    {"t": 0.7, "type": "tap", "key": "key-mode"},
    {"t": 0.9, "type": "tap", "key": "identity"},
    {"t": 1.1, "type": "file-dialog", "path": str(work / "identity")},
    {"t": 1.5, "type": "tap", "key": "start"},
]
fixtures["archive-extract-review"] = fixtures["archive-extract"][:-1]
fixtures["archive-extract-missing"] = fixtures["archive-extract"][:-1] + [
    {"t": 1.5, "type": "tap", "key": "output-0"},
    {"t": 1.8, "type": "file-dialog", "path": str(archive / "missing" / "out")},
    {"t": 2.1, "type": "tap", "key": "start"},
]
documents = [{"t": 0.1, "type": "tap", "key": "nav-documents"}]
fixtures["documents-empty"] = documents
fixtures["documents-create"] = documents + [{"t": 0.65, "type": "tap", "key": "documents-create"}]
fixtures["documents-alternate"] = documents + [
    {"t": 0.5, "type": "tap", "key": "documents-choose"},
    {"t": 0.8, "type": "file-dialog", "path": str(archive)},
]
fixtures["documents-restore"] = fixtures["documents-alternate"] + [
    {"t": 1.35, "type": "tap", "key": "documents-default"},
]
fixtures["documents-restore-create"] = fixtures["documents-restore"] + [
    {"t": 2.1, "type": "tap", "key": "documents-create"},
]
for label, destination in [
    ("nested", docs / "chosen-nested"),
    ("separate", work / "chosen-separate"),
]:
    fixtures[f"documents-chosen-{label}"] = documents + [
        {"t": 0.5, "type": "tap", "key": "documents-choose"},
        {"t": 0.8, "type": "file-dialog", "path": str(destination)},
        {"t": 1.4, "type": "tap", "key": "nav-queue"},
        {"t": 1.7, "drop_files": {"paths": [str(work / "one.txt")], "key": "source-drop"}},
        {"t": 1.95, "type": "tap", "key": "key-mode"},
        {"t": 2.15, "type": "tap", "key": "recipient"},
        {"t": 2.35, "paste": sys.argv[2]},
        {"t": 2.8, "type": "tap", "key": "start"},
    ]
fixtures["documents-explicit"] = [
    drop,
    {"t": 0.3, "type": "tap", "key": "key-mode"},
    {"t": 0.5, "type": "tap", "key": "recipient"},
    {"t": 0.7, "paste": sys.argv[2]},
    {"t": 1.0, "type": "tap", "key": "destination"},
    {"t": 1.2, "type": "file-dialog", "path": str(archive)},
    {"t": 1.5, "type": "tap", "key": "start"},
]
fixtures["broken-library-explicit"] = [
    dict(event, path=str(work / "separate-output")) if event.get("type") == "file-dialog" else event
    for event in fixtures["documents-explicit"]
]
fixtures["key-library-refused"] = fixtures["key"][:3] + [
    {"t": 1.0, "type": "file-dialog", "path": str(docs / "private-identity.txt")},
]
fixtures["documents-browse"] = documents + [
    {"t": 0.7, "drop_files": {"paths": [str(work / "new.txt")], "key": "documents-list"}},
]
fixtures["documents-decrypt"] = documents + [
    {"t": 0.7, "type": "tap", "key": "documents-search"},
    {"t": 0.9, "paste": "ONE.TXT*"},
    {"t": 1.1, "type": "tap", "key": "document-1"},
    {"t": 1.4, "type": "tap", "key": "document-decrypt"},
    {"t": 1.7, "type": "tap", "key": "key-mode"},
    {"t": 1.9, "type": "tap", "key": "identity"},
    {"t": 2.1, "type": "file-dialog", "path": str(work / "identity")},
    {"t": 2.3, "type": "tap", "key": "start"},
    {"t": 2.6, "type": "tap", "key": "destination"},
    {"t": 2.8, "type": "file-dialog", "path": str(work / "decrypted")},
    {"t": 3.1, "type": "tap", "key": "start"},
]
for name, events in fixtures.items():
    (work / f"{name}.json").write_text(json.dumps(events))
PY
render() { "$binary" --size 700x1000 --scale 1 "$@"; }
render --script "$work/appearance-light.json" --frames 48 --tree "$work/theme-save-tree.json"
grep -Fq 'Active theme: Light' "$work/theme-save-tree.json"
printf 'light\n' | cmp - "$XDG_CONFIG_HOME/vaelcrypt/desktop-theme"
render --script "$work/appearance-open.json" --frames 30 --tree "$work/theme-restored-tree.json"
grep -Fq 'Active theme: Light' "$work/theme-restored-tree.json"
age-keygen -y "$work/sender" | cmp - "$XDG_CONFIG_HOME/vaelcrypt/sender-recipient"
rm "$XDG_CONFIG_HOME/vaelcrypt/desktop-theme"
python3 "$(dirname "$0")/theme-tty-smoke.py" "$target/debug/vcrypt" "$work"
python3 "$(dirname "$0")/progress-tty-smoke.py" "$target/debug/vcrypt"
python3 "$(dirname "$0")/vault-tty-smoke.py" "$target/debug/vcrypt"
render --script "$work/drop.json" --frames 36 --tree "$work/drop-tree.json"
test ! -e "$work/one.txt.age"
test ! -e "$docs"
grep -Fq "$docs" "$work/drop-tree.json"
grep -q 'FILE QUEUE.*2' "$work/drop-tree.json"
render --script "$work/documents-empty.json" --frames 65 --realtime --tree "$work/documents-empty-tree.json"
grep -Fq 'This folder does not exist' "$work/documents-empty-tree.json"
test ! -e "$docs"
render --script "$work/documents-alternate.json" --frames 98 --realtime --tree "$work/documents-alternate-tree.json"
grep -Fq 'Use default location' "$work/documents-alternate-tree.json"
grep -Fq 'Browsing does not verify it for saving' "$work/documents-alternate-tree.json"
render --script "$work/documents-restore.json" --frames 123 --realtime --tree "$work/documents-restore-tree.json"
grep -Fq "$docs" "$work/documents-restore-tree.json"
grep -Fq 'This folder does not exist. Create it here' "$work/documents-restore-tree.json"
test ! -e "$docs"
XDG_DATA_HOME="$work/missing-native-base" render --script "$work/documents-create.json" --frames 85 --realtime --tree "$work/documents-missing-base-tree.json"
grep -Fq 'the native app-data base and its ancestors must already exist' "$work/documents-missing-base-tree.json"
test ! -e "$work/missing-native-base"
mkdir -p "$work/nonprivate-native-base/vaelcrypt"
chmod 755 "$work/nonprivate-native-base/vaelcrypt"
XDG_DATA_HOME="$work/nonprivate-native-base" render --script "$work/documents-create.json" --frames 85 --realtime --tree "$work/documents-private-path-tree.json"
grep -Fq 'Can’t verify a private Documents folder' "$work/documents-private-path-tree.json"
! grep -Fq 'Choose a folder you can read' "$work/documents-private-path-tree.json"
test "$(stat -c '%a' "$work/nonprivate-native-base/vaelcrypt")" = 755
test ! -e "$work/nonprivate-native-base/vaelcrypt/docs"
printf 'keep this regular file\n' > "$work/blocked-native-base"
mkdir -m 700 "$work/separate-output"
XDG_DATA_HOME="$work/blocked-native-base" render --script "$work/run.json" --frames 120 --realtime --tree "$work/broken-library-default-tree.json"
grep -Fq 'A regular file blocks the Documents location' "$work/broken-library-default-tree.json"
XDG_DATA_HOME="$work/blocked-native-base" render --script "$work/broken-library-explicit.json" --frames 135 --realtime --tree "$work/broken-library-explicit-tree.json"
grep -Fq '2 saved. Originals unchanged.' "$work/broken-library-explicit-tree.json"
age --decrypt -i "$work/identity" "$work/separate-output/one.txt.age" | cmp "$work/one.txt" -
printf 'keep this regular file\n' | cmp "$work/blocked-native-base" -
render --script "$work/run.json" --frames 120 --realtime --tree "$work/documents-missing-tree.json"
grep -Fq 'Create the Documents folder or choose another output' "$work/documents-missing-tree.json"
test ! -e "$docs"
test ! -e "$work/one.txt.age"
render --script "$work/documents-restore-create.json" --frames 175 --realtime --tree "$work/documents-create-tree.json"
test "$(stat -c '%a' "$docs")" = 700
grep -Fq 'No recognized encrypted documents.' "$work/documents-create-tree.json"
mkdir -m 700 "$docs/chosen-nested" "$work/chosen-separate"
for library in nested separate; do
    if [[ "$library" == nested ]]; then
        chosen="$docs/chosen-nested"
    else
        chosen="$work/chosen-separate"
    fi
    render --script "$work/documents-chosen-$library.json" --frames 210 --realtime --tree "$work/documents-chosen-$library-tree.json"
    grep -Fq '1 saved. Originals unchanged.' "$work/documents-chosen-$library-tree.json"
    age --decrypt -i "$work/identity" "$chosen/one.txt.age" | cmp "$work/one.txt" -
    test ! -e "$docs/one.txt.age"
    test ! -e "$work/one.txt.age"
    rm "$chosen/one.txt.age"
    rmdir "$chosen"
done
printf 'existing output\n' > "$docs/two.txt.age"
render --script "$work/run.json" --frames 120 --realtime --tree "$work/run-tree.json"
test -f "$docs/one.txt.age" || { echo "Explicit start did not save the first fixture." >&2; exit 1; }
age --decrypt -i "$work/identity" "$docs/one.txt.age" | cmp "$work/one.txt" -
age --decrypt -i "$work/sender" "$docs/one.txt.age" | cmp "$work/one.txt" -
printf 'existing output\n' | cmp "$docs/two.txt.age" -
grep -q '1 saved, 1 failed' "$work/run-tree.json"
grep -q 'FILE QUEUE.*2' "$work/run-tree.json"
render --script "$work/decrypt.json" --frames 126 --realtime --tree "$work/decrypt-tree.json"
cmp "$work/one.txt" "$work/decrypted/one.txt"
grep -q 'MODE  /  DECRYPT' "$work/decrypt-tree.json"
rm "$work/decrypted/one.txt"
render --script "$work/decrypt-ssh.json" --frames 168 --realtime --tree "$work/decrypt-ssh-tree.json"
cmp "$work/one.txt" "$work/decrypted/one.txt"
render --script "$work/ssh-entry.json" --frames 94 --tree "$work/ssh-entry-tree.json"
grep -q 'SSH identity passphrase' "$work/ssh-entry-tree.json"
if grep -q 'synthetic-ssh-fixture' "$work/ssh-entry-tree.json"; then
    echo "The headless tree must not contain a passphrase." >&2
    exit 1
fi
rm "$docs/one.txt.age"
render --script "$work/opt-out.json" --frames 120 --realtime --tree "$work/opt-out-tree.json"
age --decrypt -i "$work/identity" "$docs/one.txt.age" | cmp "$work/one.txt" -
if age --decrypt -i "$work/sender" "$docs/one.txt.age" >/dev/null 2>&1; then
    echo "Sender must not have access after opting out." >&2
    exit 1
fi
rm "$docs/one.txt.age"
"$binary" --size 600x650 --scale 2 --script "$work/keybook-preview.json" \
    --frames 230 --realtime --tree "$work/keybook-preview-tree.json"
empty_group="$("$target/debug/vcrypt" group show team)"
test -z "$empty_group"
grep -q 'Review additions to team' "$work/keybook-preview-tree.json"
grep -q 'Contact · alice' "$work/keybook-preview-tree.json"
grep -q 'Contact · bob' "$work/keybook-preview-tree.json"
render --script "$work/keybook.json" --frames 270 --realtime --tree "$work/keybook-tree.json"
test ! -e "$docs/one.txt.age"
printf 'alice\nbob\n' | cmp - <("$target/debug/vcrypt" group show team)
grep -q 'team.*2 direct members' "$work/keybook-tree.json"
"$target/debug/vcrypt" group create overlap
"$target/debug/vcrypt" group add overlap @team
render --script "$work/keybook-selection-preview.json" --frames 145 --realtime --tree "$work/keybook-selection-tree.json"
selection_tree="$work/keybook-selection-tree.json"
grep -Fq 'Checked contacts and groups' "$selection_tree"
grep -Fq 'Verify these 2 distinct cached public keys.' "$selection_tree"
for source in 'Contact · alice' 'Group · overlap' 'Group · team'; do
    grep -Fq "\"text\": \"$source\"" "$selection_tree"
    grep -Fq "From $source" "$selection_tree"
done
test ! -e "$docs/one.txt.age"
render --script "$work/keybook-run.json" --frames 216 --realtime --tree "$work/keybook-run-tree.json"
grep -q '2 confirmed cached keys' "$work/keybook-run-tree.json"
age --decrypt -i "$work/identity" "$docs/one.txt.age" | cmp "$work/one.txt" -
age --decrypt -i "$work/bob" "$docs/one.txt.age" | cmp "$work/one.txt" -
if age --decrypt -i "$work/sender" "$docs/one.txt.age" >/dev/null 2>&1; then
    echo "Cached recipient selection must preserve sender opt-out." >&2
    exit 1
fi
rm "$docs/one.txt.age"
"$binary" --size 700x1300 --scale 1 --script "$work/keybook-new-file.json" --frames 310 --realtime --tree "$work/keybook-new-file-tree.json"
test -f "$docs/one.txt.age"
test ! -e "$docs/new.txt.age"
grep -q 'Review the cached keys before using them for newly queued files' "$work/keybook-new-file-tree.json"
rm "$docs/one.txt.age"
"$target/debug/vcrypt" key self set "$(age-keygen -y "$work/identity")"
render --script "$work/keybook-sender-overlap.json" --frames 250 --realtime --tree "$work/keybook-sender-overlap-tree.json"
python3 - "$docs/one.txt.age" <<'PY'
import pathlib, sys
header, _ = pathlib.Path(sys.argv[1]).read_bytes().split(b"\n--- ", 1)
assert sum(line.startswith(b"-> X25519 ") for line in header.splitlines()) == 2
PY
age --decrypt -i "$work/identity" "$docs/one.txt.age" | cmp "$work/one.txt" -
age --decrypt -i "$work/bob" "$docs/one.txt.age" | cmp "$work/one.txt" -
"$target/debug/vcrypt" key self set "$(age-keygen -y "$work/sender")"
rm "$docs/one.txt.age"
render --script "$work/keybook-remove-preview.json" --frames 120 --realtime --tree "$work/keybook-remove-preview-tree.json"
grep -q 'Remove from team' "$work/keybook-remove-preview-tree.json"
grep -q 'Contact · bob' "$work/keybook-remove-preview-tree.json"
printf 'alice\nbob\n' | cmp - <("$target/debug/vcrypt" group show team)
render --script "$work/keybook-remove-run.json" --frames 165 --realtime --tree "$work/keybook-remove-run-tree.json"
grep -q 'Reviewed member removed' "$work/keybook-remove-run-tree.json"
printf 'alice\n' | cmp - <("$target/debug/vcrypt" group show team)
render --script "$work/keybook-manual-preview.json" --frames 112 --realtime --tree "$work/keybook-manual-preview-tree.json"
grep -Fq 'Review public key for offline-age' "$work/keybook-manual-preview-tree.json"
test -z "$("$target/debug/vcrypt" key list --search offline-age)"
alice_fingerprint="$("$target/debug/vcrypt" key list --search alice | awk '$1 == "age-x25519" {print $2}')"
test -n "$alice_fingerprint"
grep -Fq "$alice_fingerprint" "$work/keybook-manual-preview-tree.json"
render --script "$work/keybook-manual-save.json" --frames 250 --realtime --tree "$work/keybook-manual-save-tree.json"
"$target/debug/vcrypt" key list --search offline-age | grep -Fq "$alice_fingerprint"
ssh_fingerprint="$(ssh-keygen -lf "$work/ssh-identity.pub" | awk '{print $2}')"
"$target/debug/vcrypt" key list --search offline-ssh | grep -Fq "$ssh_fingerprint"
test ! -e "$docs/one.txt.age"
"$target/debug/vcrypt" group add overlap offline-ssh
render --script "$work/keybook-delete-preview.json" --frames 120 --realtime --tree "$work/keybook-delete-preview-tree.json"
grep -Fq 'Delete group team?' "$work/keybook-delete-preview-tree.json"
printf '@team\noffline-ssh\n' | sort | cmp - <("$target/debug/vcrypt" group show overlap | sort)
render --script "$work/keybook-delete-run.json" --frames 174 --realtime --tree "$work/keybook-delete-run-tree.json"
grep -Fq 'Group deleted.' "$work/keybook-delete-run-tree.json"
printf 'overlap\n' | cmp - <("$target/debug/vcrypt" group list)
printf 'offline-ssh\n' | cmp - <("$target/debug/vcrypt" group show overlap)
"$target/debug/vcrypt" key list --search offline-age | grep -Fq "$alice_fingerprint"
render --script "$work/retry.json" --frames 258 --realtime --tree "$work/retry-tree.json"
age --decrypt -i "$work/identity" "$work/renamed-two.age" | cmp "$work/two.txt" -
printf 'existing output\n' | cmp "$docs/two.txt.age" -
grep -q '1 saved. Originals unchanged.' "$work/retry-tree.json"
render --script "$work/key.json" --frames 108 --realtime --tree "$work/key-tree.json"
test "$(stat -c '%a' "$work/generated.identity")" = 600
grep -Fq "$(age-keygen -y "$work/generated.identity")" "$work/key-tree.json"
age-keygen -y "$work/generated.identity" | cmp "$XDG_CONFIG_HOME/vaelcrypt/sender-recipient" -
render --script "$work/key-library-refused.json" --frames 108 --realtime --tree "$work/key-library-refused-tree.json"
grep -Fq 'private keys must be saved outside it' "$work/key-library-refused-tree.json"
test ! -e "$docs/private-identity.txt"
if grep -q 'AGE-SECRET-KEY-' "$work/key-tree.json"; then
    echo "The headless tree must not contain a private key." >&2
    exit 1
fi
render --script "$work/archive-drop.json" --frames 45 --realtime --tree "$work/archive-drop-tree.json"
grep -q 'FILE QUEUE.*2' "$work/archive-drop-tree.json"
test ! -e "$docs/archive.tar.zst.age"
render --script "$work/archive-create.json" --frames 126 --realtime --tree "$work/archive-create-tree.json"
test -f "$docs/archive.tar.zst.age"
cp "$docs/archive.tar.zst.age" "$archive_work/archive.tar.zst.age"
grep -q '1 saved. Originals unchanged.' "$work/archive-create-tree.json"
cp "$archive_work/archive.tar.zst.age" "$work/first-archive.age"
render --script "$work/archive-create.json" --frames 126 --realtime --tree "$work/archive-conflict-tree.json"
grep -Fq 'Choose a new path with Archive output… and retry.' "$work/archive-conflict-tree.json"
render --script "$work/archive-retry.json" --frames 210 --realtime --tree "$work/archive-retry-tree.json"
grep -q '1 saved. Originals unchanged.' "$work/archive-retry-tree.json"
cmp "$work/first-archive.age" "$docs/archive.tar.zst.age"
"$target/debug/vcrypt" extract -i "$work/identity" -o "$archive_work/retried" "$archive_work/retried.tar.zst.age"
cmp "$archive_work/extra.txt" "$archive_work/retried/extra.txt"
render --script "$work/archive-extract-missing.json" --frames 165 --realtime --tree "$work/archive-extract-missing-tree.json"
grep -Fq 'Couldn’t pin the output parent.' "$work/archive-extract-missing-tree.json"
grep -Fq 'existing private parent (mode 0700)' "$work/archive-extract-missing-tree.json"
if grep -Fq 'Staging cleanup also failed' "$work/archive-extract-missing-tree.json"; then
    echo 'The missing-parent error falsely claimed rollback failed.' >&2
    exit 1
fi
test ! -e "$archive_work/missing"
render --script "$work/archive-extract-review.json" --frames 90 --realtime --tree "$work/archive-extract-review-tree.json"
grep -Fq 'Extract queue' "$work/archive-extract-review-tree.json"
grep -Fq 'Extraction writes named plaintext staging' "$work/archive-extract-review-tree.json"
grep -Fq 'An interruption or cleanup error can leave plaintext behind.' "$work/archive-extract-review-tree.json"
test ! -e "$archive_work/archive-extracted"
render --script "$work/archive-extract.json" --frames 126 --realtime --tree "$work/archive-extract-tree.json"
cmp "$archive_work/extra.txt" "$archive_work/archive-extracted/extra.txt"
cmp "$archive_work/tree/nested/payload" "$archive_work/archive-extracted/tree/nested/payload"
test -d "$archive_work/archive-extracted/tree/empty"
render --script "$work/zip-drop.json" --frames 48 --tree "$work/zip-drop-tree.json"
grep -q 'FILE QUEUE.*1' "$work/zip-drop-tree.json"
grep -Fq 'ZIP extraction is not supported.' "$work/zip-drop-tree.json"
test ! -e "$docs/zip-delivery"
render --script "$work/zip-create.json" --frames 132 --realtime --tree "$work/zip-create-tree.json"
grep -q '1 saved. Originals unchanged.' "$work/zip-create-tree.json"
cp -r "$docs/zip-delivery" "$archive_work/zip-delivery"
python3 "$(dirname "$0")/zip-tty-smoke.py" "$target/debug/vcrypt" "$work/identity" \
    "$archive_work" "$work/zip-create-tree.json"
test ! -e "$work/one.txt.age"
rm -f "$docs/one.txt.age" "$docs/two.txt.age"
render --script "$work/documents-explicit.json" --frames 135 --realtime --tree "$work/documents-explicit-tree.json"
test ! -e "$docs/one.txt.age"
age --decrypt -i "$work/identity" "$archive_work/one.txt.age" | cmp "$work/one.txt" -
cp "$archive_work/one.txt.age" "$docs/one.txt.age"
cp "$archive_work/zip-delivery/archive.zip" "$docs/standalone.zip"
cp -r "$archive_work/zip-delivery" "$docs/.vaelcrypt-stage-synthetic"
ln -s "$docs/one.txt.age" "$docs/symlink.age"
printf 'not ciphertext\n' > "$docs/fake.age"
"$binary" --size 700x1000 --scale 1 --script "$work/documents-browse.json" \
    --realtime --at 1.3 --tree "$work/documents-tree.json"
grep -Fq 'age marker · TAR filename hint' "$work/documents-tree.json"
grep -Fq 'ZIP delivery · ZIP and age markers' "$work/documents-tree.json"
grep -Fq 'ZIP · first-entry encryption flag' "$work/documents-tree.json"
grep -Fq '2 skipped (links or unrecognized)' "$work/documents-tree.json"
grep -Fq '1 unverified staging names' "$work/documents-tree.json"
test -f "$docs/.vaelcrypt-stage-synthetic/archive.zip"
grep -Fq 'Queue (0)' "$work/documents-tree.json"
rm "$work/decrypted/one.txt"
render --script "$work/documents-decrypt.json" --frames 245 --realtime --tree "$work/documents-decrypt-tree.json"
test ! -e "$docs/one.txt"
cmp "$work/one.txt" "$work/decrypted/one.txt"
printf 'Headless smoke: desktop theme persistence, queue, mixed recipients, narrow keybook, reviewed group edits, cached-key batch isolation, sender inclusion and opt-out, age interoperability, locked SSH unlock, conflict recovery, key configuration, native archive creation and extraction, ZIP desktop export, Documents inventory and queue handoff, and CLI foreground TTY isolation passed.\n'
