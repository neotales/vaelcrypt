# Vaelcrypt

Vaelcrypt encrypts local files in standard age by default. It also offers an
opt-in `.vcrypt` wrapper with public metadata. The Cargo workspace shares one
implementation between the command line and the Rune desktop app:

- [`vaelcrypt`](vaelcrypt/) — the `vcrypt` CLI, including pinned recipients and archives.
- [`vaelcrypt-core`](vaelcrypt-core/) — key handling, streaming encryption, and safe file publication.
- [`vaelcrypt-ui`](vaelcrypt-ui/) — the desktop file queue, public keybook, and identity tools.

## Build and run

Use Rust and Cargo (verified with Rust 1.100.0), Git, and a C toolchain with
`pkg-config`. Keep `--locked` to use the checked-in dependency versions, including
the pinned Rune revision. The first build needs access to crates.io and Rune’s
Git repository. Cargo resolves the entire workspace, so a CLI-only build or
install still fetches Rune on a cold cache, but does not compile it. Install
the CLI with `cargo install --locked --path vaelcrypt` from the root (not `--path .`).
Default CLI and desktop CI targets Linux, macOS and Windows. That CI does not
exercise native window launch, rendering or file choosers. On Linux a native
window needs a supported GPU backend and a Wayland or X11 session. Native file
choosers use the XDG Desktop Portal and require a running FileChooser backend.

```sh
cargo build --locked --workspace
cargo run --locked -p vaelcrypt --bin vcrypt -- --help
cargo run --locked -p vaelcrypt-ui --release
```

On Windows, launch `vaelcrypt-ui.exe` as a desktop app without a console.
CLI password entry requires a [supported attached console](#cli-password-prompts).
macOS and Windows desktop builds browse Documents by default, but do not
publish Queue output or generate private keys. See the [experimental Rune
features](#documents-library) before building a native test version.

## Standard age and `.vcrypt` documents

Choose standard age for interoperability with stock age. CLI `encrypt` writes
binary age unless you pass `--armor`; `decrypt` reads either form. Neither
command implicitly wraps or unwraps `.vcrypt` files.

Choose `.vcrypt` only when you want the declared MIME type and the writer's UTC
encryption time to be readable without a key. These claims, the version and
the suite are public even after renaming. The v1 wrapper starts with
`vaelcrypt:`. Suite 1 uses binary age v1: age's keyed authentication protects
a domain tag and the SHA-256 of the exact public header alongside the original
bytes. This binds the header to the ciphertext; it does not verify the sender,
the accuracy of MIME or time, or the freshness of the file.

- **`document seal`** requires `--public-metadata`. Use `--mime` to declare
  a type without parameters; the default is `application/octet-stream`.
- **`document inspect`** needs no key and reads only the bounded header.
  **Declared / unverified** can appear even when the encrypted body is
  missing or truncated.
- **`document recover`** checks the binding and authenticates the full stream
  before publishing the exact original bytes through private staging.
- **`document export-age`** checks the same binding and re-encrypts only the
  original bytes into fresh binary age for explicitly chosen credentials.
  It does not add your configured public key. Use `--export-passphrase`
  instead of recipients to enter a separate output passphrase.

These operations never replace an existing output. Stock age can open the
export, not the wrapper. Stripping the public header is not an export: the
inner plaintext would still contain the binding bytes.

### Try both formats on Linux

With `vcrypt`, `age`, and `age-keygen` on `PATH`, run this in a shell. Your
home filesystem must support Linux [private output](#desktop-workflow).
The example creates synthetic input and temporary identities and removes
them on exit.

```sh
(
  set -eu
  umask 077
  demo="$(mktemp -d "$HOME/.vaelcrypt-doc.XXXXXXXX")"
  trap 'rm -rf -- "$demo"' EXIT
  cd "$demo"
  printf 'Synthetic document example\n' > input.txt
  age-keygen -o source.identity
  age-keygen -o export.identity
  recipient="$(age-keygen -y source.identity)"
  export_recipient="$(age-keygen -y export.identity)"

  vcrypt encrypt --no-self --to="$recipient" -o ordinary.age input.txt
  vcrypt document seal --public-metadata --mime=text/plain --no-self \
    --to="$recipient" -o wrapped.vcrypt input.txt
  vcrypt document inspect wrapped.vcrypt
  vcrypt document recover -i source.identity -o recovered.txt wrapped.vcrypt
  vcrypt document export-age -i source.identity --to="$export_recipient" \
    -o exported.age wrapped.vcrypt

  age --decrypt -i source.identity -o verified-ordinary.txt ordinary.age
  age --decrypt -i export.identity -o verified-export.txt exported.age
  cmp input.txt recovered.txt
  cmp input.txt verified-ordinary.txt
  cmp input.txt verified-export.txt
)
```

### CLI password prompts

On macOS and Windows, standard age can prompt on a qualifying terminal in
default builds, including for locked SSH identities on enabled decrypt or
extract paths. Password entry for `.vcrypt` requires
`experimental-native-terminal-prompts` on those platforms. Separately,
`experimental-private-output` is required there for `document recover` or
ordinary single-file decryption. Keyless inspection, recipient sealing, and
recipient export with an unlocked identity do not need either opt-in.

If secure prompt preflight cannot start, ordinary age decrypt/extract can
skip a locked SSH identity and try another supplied key. If no key works,
nothing is published. Cancellation (including Ctrl+C during entry), prompt
contention, and failures after guarded setup begins abort rather than try
another key. `.vcrypt` does not skip a locked identity on terminal failure.
There is no fallback to stdin or the old reader that emitted the prompt
before disabling echo.

The guarded backend does not accept every terminal the old reader accepted.
Linux needs a foreground controlling terminal, procfs, and per-device
open-file-description locks on its `/dev/tty` node. A restricted PTY can
prompt even if its slave pathname cannot be opened. The lock coordinates
Vaelcrypt processes using this protocol and the same `/dev/tty` inode. PTYs
in separate devpts instances sharing that inode can contend if they reuse a
device number. This is not a
guarantee across separate device aliases or mount namespaces. macOS needs
a foreground session owned by the effective user and an eligible system-selected
private temporary directory. Windows needs an identifiable attached console
and `ReadConsoleInputExW` for nonblocking input. Passwords are limited to 65,536
UTF-8 bytes and a 120-second input deadline, not a timeout around all platform
calls. If an older `.age` file or locked SSH key needs migration, use a
trusted compatible age or OpenSSH client on a private copy. Keep the
original and verify the replacement. Stock age cannot migrate `.vcrypt`.

Native prompt and filesystem parity has not been verified. See the
[document and terminal release gate](#document-and-terminal-release-gate).

## Desktop workflow

1. Drop regular files into the queue or select **Add files…**. This only queues
   them. Choose Encrypt or Decrypt and enter the matching credentials.
2. Check the source and output path shown for each entry. Standard encryption
   adds `.age` and defaults to the active Documents library. **Choose folder…**
   changes the batch output folder; **Output…** overrides a single entry.
   Decryption removes `.age` or adds `.decrypted` and never defaults to the
   library. Choose a separate folder for plaintext from Documents.
3. Start the queue explicitly. Existing files are never replaced. Rename a
   conflicting output and retry; saved entries are skipped. Switching between
   Encrypt and Decrypt clears results, not files on disk. Output choices are
   remembered separately for compatible operations.
   Closing during a batch or selecting **Stop and exit…** skips remaining files.
   Choose **Keep waiting** to let the current operation finish before the app
   closes. If a cleanup warning still needs review, the app stays open.
   Acknowledging the warning after checking the reported parent does not resume
   the previous close request; close the app again when ready. Confirm
   **Force quit now** to exit without waiting for a stalled
   worker. The latter can leave a ciphertext temporary file from encryption.
   Individual file decryption and key generation use the platform-specific
   private staging below. Archive extraction instead uses a private staging
   directory described separately. Already published outputs stay in place.

Encrypt with a passphrase, or select **Age or SSH key** to paste public
recipients (one per line) and/or choose recipients from the keybook. Supported
public keys are native age X25519, SSH Ed25519, and SSH RSA (at least 2048 bits).
Encryption writes binary age; decryption also reads ASCII-armored age.
To decrypt with an identity, select a native age or supported OpenSSH identity
file. For a locked OpenSSH key, supply its passphrase in the separate masked
field. The core rejects keys above 64 bcrypt rounds. SSH recipients add a tag to
the age header that can be matched to their public key. Prefer a dedicated
native age identity if that correlation matters; SSH RSA is intended for offline
interoperability.

The **Keys** page generates age or SSH Ed25519 identities on Linux and derives
shareable public keys from existing files. For an encrypted OpenSSH identity, the derived
public key is its unverified embedded public key. Newly generated private keys
are unencrypted. Choose trusted, stable, private destination folders for them
and for decrypted files, outside Documents. Supported clients stage plaintext
in an owner-only file and publish it without overwrite only on success. There
is no weaker fallback. The macOS and Windows backends below are experimental
and unqualified for release:

- **Linux:** the destination filesystem must support `O_TMPFILE`; accessible
  procfs is required for publication. This is stricter than the former CLI
  and core named-file staging: those callers now refuse destinations that
  lack either primitive, with no named fallback.
- **macOS:** requires local APFS with ownership enabled and descriptor-based
  cloning. The output parent must be owned by you, have no extended ACL, and
  not be writable by others. Vaelcrypt unlinks the empty staging file before
  writing any plaintext and clones the completed file into place. An interruption
  before unlinking can leave an empty `.vaelcrypt-empty-*` file. This backend
  needs native verification before being considered supported.
- **Windows:** requires fixed local NTFS with persistent ACLs and hard links,
  on a drive-letter path without junctions or other reparse points. Directory
  ownership and DACLs must establish that untrusted users cannot replace path
  components or write in the destination parent. The `.vaelcrypt-private-*`
  staging name is visible, but shared data access is denied and the file has a
  protected current-user-only DACL, checked before writing plaintext. Publication
  adds a new link to the completed file without replacing an existing entry.
  NTFS delete-on-close applies to the staging link; compatible metadata
  handles can delay deletion past normal or forced exit. An OS or storage
  failure can also leave private residue. Check the destination after an
  interruption, and do not remove staging while Vaelcrypt is running. This
  backend needs native verification before being considered supported.

**Release gate:** macOS and Windows private output is disabled by default.
For synthetic fixtures on native test hosts, build the CLI with
`--features experimental-private-output`. Rune also requires
`experimental-library-output` for checked private-file output and key
generation. Do not enable these flags in release builds until the native
acceptance tests pass and the Windows named staging policy is accepted.
Ciphertext output and public-key derivation do not require the private-output flag.

On Unix the destination is walked without following caller-chosen symlinks.
Ancestors must be owned by you or root and not writable by group or other
users. A root-owned sticky directory such as `/tmp` can be an ancestor but
not the output parent. The macOS CLI private-file backend recognizes the system
root aliases for `/etc`, `/tmp` and `/var`; Rune still requires a no-follow
review of its requested output parent. The macOS backends reject ancestor
ACL grants. These checks do not
defend against privileged users, same-account manipulation, or untrusted
filesystem filters and namespaces. Keep the path and its permissions stable
until publication finishes.

These guarantees do not cover disk encryption, secure deletion, or
crash-durable publication.

The desktop does not persist its queue or passphrases. It does not access the
CLI vault, use the OS keyring or ssh-agent, or claim FIPS compliance.
Do not use Rune’s debug capture tools with real credentials.

### Documents library

Rune starts on **Queue**. **Groups**, **Keys**, and **Documents** have separate
lists and filters. Drag-and-drop only queues files on Queue. List filters
match literal substrings by default; `*` (any sequence) and `?` (one character)
enable whole-field glob matching. Escape `*`, `?`, or `\` with a backslash to
match it literally. Invalid patterns show an error without changing saved data.

Documents means Vaelcrypt's library, not the OS personal Documents folder.
The native per-user defaults are:

| Platform | Documents path |
| --- | --- |
| Linux | `$XDG_DATA_HOME/vaelcrypt/docs` if `$XDG_DATA_HOME` is absolute; otherwise `~/.local/share/vaelcrypt/docs` |
| macOS | `~/Library/Application Support/vaelcrypt/docs` |
| Windows | `%LOCALAPPDATA%\vaelcrypt\data\docs` |

On Windows Rune uses the resolved Local AppData known folder, not a shell
variable override. **Choose location…** selects an existing
library for the session and pins it when the chooser returns; no files are
moved. **Use default location** restores the native path even if it is missing.
Where publication is enabled, **Create folder** is explicit and requires the
native data base to exist already. Browsing does not create
anything. Refresh to see changes made outside Rune. If the reviewed directory
was replaced, choose it again to approve the new object. Inventory checks at most
16,384 immediate entries and reports partial results when it reaches that limit.

On Linux, automatic ciphertext output supports private, user-owned libraries
on local Btrfs under trusted, non-symlink ancestors. It covers single age
files, `.vcrypt` seals and standard-age exports, native encrypted TAR archives,
and recipient ZIP delivery folders.
An eligible chosen subfolder of the native library can be the active default.
Browsing does not verify eligibility; Queue checks when you start. Linux
explicit ciphertext destinations also need an existing, owner-only parent
under trusted, link-free ancestors on a supported local filesystem, and a
portable UTF-8 output name. Selecting a destination pins its parent; if it
changes, choose it again. If a regular file blocks a previously reviewed
location, refresh Documents to recheck the obstruction. A verified explicit
ciphertext output outside Documents is still possible when the boundary can
be verified. Rune never falls back beside the source or replaces an existing
output.

On macOS and Windows, Rune's output features are **off by default**. Select
features on `vaelcrypt-ui` itself; enabling them only for the CLI or core does
not enable Rune's controls.

| Rune features on macOS and Windows | Operations enabled for native testing |
| --- | --- |
| None, or archive/private features without `experimental-library-output` | Browse Documents and inspect public `.vcrypt` headers; no checked Queue output or private-key generation |
| `experimental-library-output` | Explicit native Documents creation; checked age-file and TAR encryption, `.vcrypt` sealing, and standard-age export to Documents or a verified explicit destination |
| Library + `experimental-archive-output` | Also recipient ZIP to Documents or a verified explicit destination; TAR extraction outside Documents |
| Library + `experimental-private-output` | Also individual file decryption, `.vcrypt` recovery, and private-key generation outside Documents |

For example, `cargo build --locked -p vaelcrypt-ui --features experimental-library-output`
builds the ciphertext-only test configuration. See the [native Rune publication
gate](#native-rune-publication-gate) for fixture commands. Do not package
macOS or Windows releases with these opt-ins.

Experimental publication requires a private output parent under trusted,
link-free ancestors: local APFS with ownership enabled on macOS, or fixed
local NTFS with trusted ACLs on Windows. Verified ciphertext and TAR
extraction output names must start with an ASCII letter or digit. If Rune
can prove the Windows library is confined to a separate fixed local FAT,
FAT32, exFAT or ReFS volume, it may publish
**ciphertext only** to a verified explicit NTFS destination. Rune does not
publish to that library, and this exception does not permit plaintext or
private-key output anywhere. An unresolved native locator or an
unverifiable library boundary (for example, a network redirect or a reparse
point that prevents attestation) blocks publication even with an explicit
destination. A reviewed regular-file obstruction must still match the
held file and parent by full file IDs; repair the obstruction if those IDs
are unavailable or no longer match. Do not treat it as an absent library.

Labels distinguish age markers, `.vcrypt` headers, TAR filename hints, ZIP
first-entry encryption flags, and ZIP delivery folders containing ZIP and
age markers. These checks are not authentication or extraction. Rune does
not extract ZIP or support 7z. Recognized age files can be queued for
decryption or extraction when the corresponding output backend is enabled.
Rune counts entries with reserved staging names separately from recognized
documents. The count is not proof of a save or that Rune owns an entry.
Inspect names in the file manager; do not remove an entry based only on its name.
Rune does not save decrypted output or generated private identities inside Documents.
The no-follow checks cover output paths and Documents handoffs; ordinary
single-file Queue inputs can still follow a symbolic link. Keep library and
output paths stable while jobs run, and avoid mount aliases. If a job reports
**Saved with warning**,
verify the output and do not retry; publication already happened, but parent
directory durability was not confirmed. On Windows this is the expected
result for checked ciphertext and tree publication, not evidence that a sync
attempt failed.

For Rust callers migrating from the Linux-only API,
`VerifiedCiphertextTarget::create_library` now returns an owned `File` rather
than `()`. Keep that directory handle live while comparing the next reviewed
object, then drop it. `require_library_filesystem` now takes `&mut self`; bind
the target with `let mut` to retain the library checks through publication.

#### `.vcrypt` in Rune

In **Queue → Encrypt**, keep **Standard .age** for ordinary files or select
**Public-header .vcrypt** and declare the MIME type to seal documents. In
**Documents**, select a recognized wrapper to view its public claims without
a key or any change to the Queue. Catalog scans may open regular files with
unrelated names to recognize renamed wrappers: the byte limit does not
bound filesystem latency or prevent a storage provider from recalling a file.

To process a wrapper, choose **Queue .vcrypt for recovery or export…** or,
for a separately added file, **Decrypt → Public-header .vcrypt**. Use
**Inspect only** for keyless inspection. Choose **Recover original** and an
output outside Documents, or choose **Export standard age** with exactly one
pending file. Enter fresh output recipient keys and confirm the reviewed
source, destination, and fingerprints. Rune export is recipient-only; use
the CLI for a separate output passphrase.

### Native encrypted archives

On the desktop, turn on **Archive mode** in **Encrypt**, add files and folders,
check the single destination, and choose **Create archive**. **Add folder…**
and drag-and-drop only queue sources. All pending entries go into one archive;
previously saved entries are skipped. Use **Archive output…** to override the
Documents default. Either output must be outside the selected trees. To restore,
choose **Decrypt** with
**Archive mode** on, add encrypted archives, and choose **Extract queue**.
Each archive gets a new output directory, by default ending in `-extracted`.
On macOS and Windows these desktop actions require the features above.
Experimental Windows TAR reads files and folders through retained handles on
trusted local NTFS. Shared writable trees, links, reparse points and
uninspectable sources are refused. The walker checks directory records for
offline and recall flags before opening children and rechecks the opened
handles. Regular files need read access, not execute access; directories
need listing and traversal access. Keep sources stable during the job.
The enumeration record is a snapshot, not an atomic check with the later
open. In particular, an attribute visible only during enumeration may
change before the open and cannot be rechecked through the file handle.
The final-leaf vacancy probe is also a separate metadata open. Rune does
not guarantee that a cloud provider will never fetch a placeholder. These
checks apply to the checked archive and library-review paths, not to
ordinary single-file Queue input, inventory reads or legacy CLI backends.
Provider behavior is unqualified on native Windows; keep the opt-ins off
in release builds.

From a private directory under a stable path (for example, in your Linux home
directory), with a previously generated age identity:

```sh
vcrypt archive --to "$(vcrypt key public identity)" -o delivery.tar.zst.age report.txt deliverables/
mkdir -m 700 restore
vcrypt extract --identity identity -o restore/delivery delivery.tar.zst.age
```

Both commands also support `--passphrase`. The format is standard **binary
age v1** wrapping one Zstandard-compressed TAR. It preserves regular files,
root names, directory structure, and empty folders. Adding a folder includes
its entire tree. Use trusted, stable inputs and a trusted, stable output
directory for creation. Links, special files, and conflicting or unsafe
member names are rejected. The existing `bundle` command still creates flat
bundles; `decrypt` still outputs a file, not a tree. `extract` does not accept
ASCII-armored, raw TAR, or ZIP input.

Extraction is enabled by default on Linux. The new directory must not already exist. Its
existing parent must be owned by your effective user, with no group/other
access (`0700` recommended). Every ancestor from `/` must be owned by root or
your user, not writable by group/other, and not symlinked. `/tmp` and writable
ancestors are refused even above an owner-only parent. The filesystem chain
must use ext2/3/4, XFS, Btrfs, tmpfs, or overlayfs with trusted backing storage;
the destination must support `renameat2(RENAME_NOREPLACE)`. This does not
defend against the same user, administrators, or an untrusted mount namespace.

Files (`0600`) and directories (`0700`) are staged privately on disk. Nothing
is published at the requested path until the archive and age stream finish
validation. Age protects integrity and confidentiality, not sender identity.
Publication is atomic and does not replace existing output. On Linux the files
and staging directories are synced before publication, and the parent afterward;
this is not a power-loss guarantee. A parent-sync failure does not undo the
rename. The CLI exits successfully and warns on stderr when it can; Rune marks
the output saved with a warning. Verify the requested output; **do not retry**.
Rust callers of `extract_archive` and `extract_archive_with_progress` now get
`Result<Publication>` instead of `Result<()>`. Match `Publication::Synced` or
`Publication::DurabilityUnconfirmed`; both committed, and only `Err` means
this call did not publish. Code that returned `Result<()>` directly should
handle or forward the durability status rather than discard it.
Forced exit, a crash, or a
cleanup error can leave an owner-only `.vaelcrypt-stage-*` directory containing
plaintext. Check the extraction parent after an interruption. Remove leftover
staging only after verifying no extraction is running. This is not a
disk-encryption or secure-deletion guarantee.

If Rune reports a cleanup failure, check the **original output parent**
listed in the warning, even if you changed the output and a retry succeeded.
For the rest of the app session, the warning stays visible across desktop
pages until you acknowledge that location.

Extraction limits include 10 GiB of ciphertext, 8 GiB of file payload, 8,192
explicit entries plus at most 8,192 directories including implicit ones,
1,024-byte member paths and 24 components, 32 MiB of TAR metadata, and an
8 MiB zstd window. There is one extraction per process and a 30-minute
cooperative deadline; blocked reads, filesystem calls, and credential unlock
cannot be interrupted by that deadline. This is an interactive local tool,
not a service for unattended or concurrently submitted archives.

### Encrypted ZIP export

Use ZIP export only when the recipient needs a ZIP reader. Otherwise prefer
native age archives, which also hide archive metadata. ZIP export is
creation-only. Vaelcrypt does not open or extract encrypted ZIPs; a ZIP
reader's successful integrity check does not make an untrusted archive safe.

On Linux, in a trusted working directory, with your recipient’s verified
public key:

```sh
mkdir -m 700 export
vcrypt zip create --to "$RECIPIENT" -o export/delivery report.txt summary.txt
ls export/delivery
# archive.zip  password.age
```

In Rune, choose **Encrypt → ZIP export**, queue regular files, select public
recipients (pasted or confirmed via the keybook), and review the bundle path.
It defaults to `zip-delivery` in Documents. Use **Archive output…** to change
it. **Create encrypted ZIP** starts the job.
The experimental checked Windows ZIP path applies the same trusted-local-NTFS
source checks as Windows TAR, but accepts regular files only. These additional
checks do not change the legacy CLI ZIP input policy.
Rune never displays the password and has no plaintext handoff mode. CLI
`--to`, `--group`, `--db`, and `--no-self` follow the same recipient rules
as other age encryption commands; verify keys through a trusted channel.

By default the ZIP and its age-encrypted password envelope are published
together. The binary `password.age` decrypts to three ASCII lines ending in LF:
`vaelcrypt-zip-password-v1`, `sha256:` followed by 64 lowercase hex digits for
the **entire** `archive.zip`, and `password:` followed by the 43-character
unpadded base64url password. There is no in-app envelope verifier. When
opening a trusted delivery, handle the decrypted envelope in a private
session, verify the digest against the exact ZIP bytes before opening them,
and enter the password at the reader’s password prompt. Never put the password
in a command argument, shell history, log, or shared clipboard. The digest
checks the ZIP against that envelope; it gives no sender authentication or
replay protection. Anyone with the public recipients can create a matching
pair. Authenticate the delivery separately if provenance matters.

`vcrypt zip create --show-password -o delivery report.txt` explicitly opts out
of the envelope. It writes the generated password only to a foreground
controlling terminal, even when stdout and stderr are redirected, and only
publishes `archive.zip` in the directory. Avoid this mode on shared or
recorded terminals, including multiplexers or terminals with retained
scrollback. A partial handoff or a later publication failure can expose a
password even when no ZIP is published. Use recipient mode for automation.

The ZIP uses WinZip AES-256 AE-2 with Deflate. WinZip AES uses a weak
password KDF (PBKDF2-HMAC-SHA1, 1,000 rounds); Vaelcrypt generates a fresh
32-byte OS-random password instead of accepting a human password. AE-2 tags
protect individual member ciphertext, not names, counts, sizes, order, headers,
or archive completeness. ZIP metadata remains visible.

The exporter streams 1–1,024 explicit regular files with distinct,
case-insensitive portable ASCII basenames up to 100 bytes. It does not take
folders, symlinks, special files, or stdin. Use stable trusted inputs and
trusted destination ancestors. ZIP export does not confine input paths to a
root, snapshot contents, or impose a total byte, disk, or time budget. Use
a trusted local filesystem. On Linux, ZIP inputs require `openat2` and
procfs; outputs use the same owner-only parent, stable ancestry, filesystem
allowlist, and exclusive rename as extraction. A `0755` parent and a
private parent under `/tmp` are no longer accepted. Choose a new directory
name with a portable UTF-8 leaf. Staging uses `0700`/`0600` permissions
(the umask must permit `0700`), and publication never overwrites. After an
interruption, private `.vaelcrypt-stage-*` staging with visible ZIP metadata
may remain. A post-publication sync warning means both recipient-delivery
files were published together. Verify the requested output; **do not retry**.
Rust callers can use `create_encrypted_zip_report` or
`create_encrypted_zip_report_with_progress` for the same `Result<Publication>`
contract as extraction. The older ZIP functions retain
`Error::ZipPublishedNotSynced` for compatibility; it still means committed.

Verified with 7-Zip 26.03 on Linux: regular and empty members, wrong-password
and damaged-tag rejection, and a compressible ZIP64 member of 4,294,967,419
decoded bytes. Renaming just the member metadata still passed 7-Zip's
integrity test but changed the whole-ZIP digest. This does not verify
compressed sizes or offsets over 4 GiB, or compatibility with Windows
Explorer, macOS Archive Utility, WinZip, or other readers.

### Desktop public keybook

The desktop and CLI share the default local SQLite keybook. On Linux it is
`${XDG_DATA_HOME:-$HOME/.local/share}/vaelcrypt/keybook.sqlite3`. The desktop
does not open alternate databases selected with the CLI’s `--db` option. Keep
the data directory under your control: the database holds public keys, account
names, and groups, not private identities or passphrases.
Quit both clients before upgrading. The first new open upgrades a schema 1
keybook to schema 2, even for a read. Older builds refuse to reopen the
upgraded database, but an already-open older client can still issue some old
SQL. Back up the keybook before upgrading if you may need to roll back.

1. In **Keys → Import key**, enter a local name and paste one age or
   supported SSH public key, not a private identity. Select **Review
   fingerprint**, verify it with the key owner, then select **Save reviewed
   key**. This works offline and does not overwrite an existing name or add
   the key to the current queue. To add a verified key on the CLI, use
   `vcrypt key add --name NAME "$PUBLIC_KEY"`.
2. In **Forge accounts**, enter `github:NAME`, `gitlab:NAME`, `codeberg:NAME`,
   or `srht:NAME`. Only **Fetch preview** contacts a forge.
   The preview shows new, kept, and removed fingerprints without changing
   trusted keys. An import and a refresh both require approval to change
   pins. Verify every proposed fingerprint with the account owner
   through a separate trusted channel, check **I verified the proposed
   fingerprints**, then choose **Trust and save these pins**. Close the
   preview if any fingerprint is unexpected. Every saved key can decrypt
   future files sent to the contact, including through groups containing it.
   Previously confirmed queue keys do not change.
3. In **Keys** or **Groups**, filter by contact or group name, key type, or
   fingerprint. Scroll the filtered list for more matches.
   **Reload cache** reads local changes made by the CLI without contacting a
   forge. In **Groups**, create or select a group and check contacts or
   other groups in the member picker. Choose
   **Review checked members** to see the target and every checked member,
   including checks hidden by the search. Uncheck unwanted members there
   before choosing **Add these members**.
   Use **Inspect members** or select a saved group in **Manage groups** to see
   the direct members. To remove one, choose
   **Remove…** next to it and confirm **Remove this member**. The same
   recipient may still be reachable through a nested group. Removing a
   member does not change previously confirmed queue keys. The same saved
   key can belong to multiple groups. To delete a group, inspect it, choose
   **Delete group…**, then confirm **Delete this group**. This also removes
   references to it from other groups, but keeps the saved keys and other
   groups. CLI equivalents are `vcrypt group remove GROUP MEMBER` and
   `vcrypt group delete GROUP`. For an inline public-key member, copy the
   full line from `vcrypt group show --raw-members GROUP` and quote it as
   one `group remove` operand; the default listing shows only fingerprints.
   If a group changes after inspection, Rune refuses the pending removal or
   deletion and asks you to inspect it again. Additions are also refused if
   the target or any still-checked group changed or was replaced after
   review. CLI `group add` continues to use the current groups by name.
   Groups cannot contain cycles, and an empty group cannot be used to encrypt.
4. In **Encrypt → Age or SSH key**, choose **Choose cached…**. Check one or
   more contacts or groups, choose **Review selection**, then **Use these keys
   for queue**. Review lists all checked contacts and groups, including hidden
   checks, and attributes each fingerprint to the selections that contribute
   it. A key reached through multiple selections or nested groups is used
   only once. The queue shows the confirmed fingerprints, which stay fixed
   even if the keybook changes. Retrying the same queue entries keeps that
   approval. If you add files, confirm the displayed keys for the current
   files, choose new keys, or choose **Clear cached** before starting. Clearing
   the selection does not delete keys from the keybook. Pasted recipients and
   **Include my key** still apply, and you must start the queue explicitly.
   Switching credential methods clears the selected recipients and passphrase;
   the two methods are never combined. On the CLI, combine repeated `--to`
   and `--group` options for key encryption, or use `--passphrase` by itself.

## Appearance

In the desktop app, open **Appearance** and choose **Use Dark** (the default)
or **Use Light**. To customize the app, enter a background, text color, and
accent as `#RRGGBB`, then choose **Save custom theme**. Text and accent must
each have at least 4.5:1 contrast against the background. The app derives
readable control surfaces and button text. A rejected draft leaves the last
saved theme active. These settings do not change system window decorations.

The CLI is plain by default. On a compatible terminal, choose a foreground
color for a light or dark terminal background, or set your own:

```sh
vcrypt theme set dark
vcrypt theme set custom --text='#F8F8F8' --background='#101030'
vcrypt theme show
vcrypt theme set plain
```

Omit `--background` to keep the terminal’s own background; choose a text
color that is readable on it. If you supply both colors, they must have at
least 4.5:1 contrast. The optional background applies only behind the help
headings and error labels, never to the whole terminal. No command data
(including public keys), prompts, or ZIP password output is styled. On Unix,
styling requires a TTY for each styled stream, `TERM` other than `dumb`, and
`COLORTERM=truecolor` or `24bit`. Setting `NO_COLOR`, even to an empty value,
disables all CLI styling. Redirected output and non-Unix terminals are always
plain.

Preferences are saved independently as `desktop-theme` and `terminal-theme`
in Vaelcrypt’s per-user config directory (on Linux,
`${XDG_CONFIG_HOME:-$HOME/.config}/vaelcrypt/`). They do not change
`sender-recipient` or the keybook. The desktop falls back to Dark and the CLI
falls back to plain if a saved theme cannot be loaded. **Appearance** and
`vcrypt theme show` distinguish malformed contents from a preference they
cannot read. If the contents are malformed, save a valid theme to replace
them. For a read or save error, inspect the preference entry and its config
directory for permissions or a blocking entry (such as a directory named
`desktop-theme` or `terminal-theme`) before retrying.

## Keep access to files you encrypt

The CLI and desktop share one configured **public** sender key, separate from
the keybook. To set it in Rune, generate an identity or find its public key on
the **Keys** page, then select **Use as my key** below a single public key you
control. **Include my key** is on by default for recipient encryption. The
recipient form shows the sender fingerprint. If the setting changes before
you start, Rune shows the previous and current settings without processing
files. Choose **Use updated sender setting** or **Skip automatic sender inclusion**
before starting again. Viewing the key on the **Keys** page does not approve
it for a queued batch. You can also uncheck **Include my key** to skip automatic
inclusion for the current recipient form.

The CLI accepts a public key, not a private identity or a key filename. In an
empty, private directory, this example generates two identities and checks
that the sender can decrypt a message addressed to the other key. It replaces
any previously configured sender key:

```sh
vcrypt key generate age -o my-identity
vcrypt key generate age -o other-identity
vcrypt key self set "$(vcrypt key public my-identity)"
vcrypt key self show
printf 'test message\n' > message.txt
vcrypt encrypt --to "$(vcrypt key public other-identity)" message.txt
vcrypt decrypt --identity my-identity -o restored.txt message.txt.age
cmp message.txt restored.txt
```

Set only a key whose matching private identity you control, and keep that
identity separately to decrypt. Recipient `encrypt`, `bundle`, `archive`, and `zip create` add your
configured key to the explicit recipients and do not add it twice. You still
need at least one explicit recipient; 128 total keys can be used. `--no-self`
and the desktop opt-out skip the automatic addition, not any explicitly
selected key. Sender inclusion does not authenticate who encrypted a file
and does not change the standard age format.

If no sender key is configured, Vaelcrypt warns and encrypts to the explicit
recipients only. Unreadable or invalid settings, including a broken config
directory link, block recipient encryption with automatic inclusion enabled.
Repair the setting or explicitly opt out. Passphrase encryption and all
decryption ignore this setting.

`vcrypt key self clear` (or **Clear my key** on the desktop **Keys** page)
removes the setting, not any identity or previously granted file access.
The setting is a single canonical public key in `sender-recipient` in
Vaelcrypt’s per-user config directory (on Linux,
`${XDG_CONFIG_HOME:-$HOME/.config}/vaelcrypt/`). It is independent of the
CLI’s data-directory keybook and `--db` selection. Keep the config location
under your control: whoever can change this setting can add a decryption key
to future files. No private key, identity path, or passphrase is persisted
there.

## Manual CLI vault pilot (Linux only)

The vault stores a copy of one age X25519 key or one **already-encrypted**
OpenSSH Ed25519/RSA identity per record. It never remembers the OpenSSH
passphrase; decryption prompts for it separately when needed. An OpenSSH
public key shown by the vault is the embedded, unverified public key. Verify
the key independently and try a decryption before relying on it. The pilot
does not store arbitrary passwords, export private keys, integrate with the
desktop, OS keyring, or SSH agent, or auto-unlock.

**Never make the vault your only copy.** Keep each original usable
independently, including any SSH passphrase. Keep a verified encrypted
snapshot on separate trusted local storage and record its `backup-id`
independently. Use a long, unique master password and keep it safely apart
from the backup. **There is no reset or recovery for a lost master
password.** Without the master, usable originals are your only fallback.

Use one foreground `vcrypt` process per profile in a private, unrecorded
terminal. Each invocation takes an exclusive advisory lock, verifies the
encrypted snapshot against the live records, and exits after its operation.
The password goes only to the controlling terminal prompt, never arguments,
environment, stdin, or logs. Type only after the prompt appears; Ctrl+C
cancels a prompt. If a forced kill leaves terminal echo off, restore it with
`stty sane`. **OS lock or suspend does not revoke an invocation in flight.**
Do not leave it open when walking away. The CLI disables Linux process
dumps before secret use and wipes owned buffers where practicable.
Decrypted identities and passwords still exist transiently in process
memory; this is not protection against swap, hostile same-user software,
administrators, hypervisors, or an untrusted terminal.

Use absolute paths and existing, owner-only (`0700`) profile, backup,
identity-file and decrypted-output directories. Ancestors must belong to
root or your effective user, with no symlinks or group/other write access.
Existing identities and vault artifacts must be single-link, owner-only
regular files (`0600`). Use trusted local ext2/3/4, XFS, Btrfs or overlayfs
with trusted local backing. Shared temporary directories, tmpfs and
network filesystems are refused. Do not sync writable replicas or copy a
live SQLite file. The app cannot verify that your copies are on different
devices or that you will retain the originals.

For example, from a private directory under a stable path, with a `0600`
age identity named `original.identity` in that directory:

```sh
mkdir -m 700 profile vault-backups recovered
vcrypt vault init --profile "$PWD/profile" --backup "$PWD/vault-backups/first.sqlite"
# Record backup-id independently. Substitute it for FIRST_ID, not the password.
vcrypt vault add --profile "$PWD/profile" \
  --backup "$PWD/vault-backups/first.sqlite" --backup-id FIRST_ID \
  --new-backup "$PWD/vault-backups/current.sqlite" --keep-original "$PWD/original.identity"
# Record the new backup-id and the record-id. Keep your original.
vcrypt vault public --profile "$PWD/profile" \
  --backup "$PWD/vault-backups/current.sqlite" --backup-id CURRENT_ID RECORD_ID
vcrypt vault decrypt --profile "$PWD/profile" \
  --backup "$PWD/vault-backups/current.sqlite" --backup-id CURRENT_ID \
  RECORD_ID -o "$PWD/recovered/message.txt" message.txt.age
```

`list` prints opaque record IDs; `verify` checks the provided backup and
live profile without writing. `export` requires a matching backup and writes
another encrypted snapshot with a fresh ID and encryption key, never
plaintext. Keep the previous verified backup and ID until the new one has
been recorded and backed up. `add` publishes and reopens the prospective
encrypted snapshot and prints its ID **before** committing the live record.
Flushing a receipt does not prove you retained it: do not discard stdout,
and record the ID separately before relying on an `init` or `add` backup.

**If `add` fails or the final record receipt is missing, do not blindly retry.**
Keep both backups, their independently recorded IDs, and the original.
First run `verify` with the new backup and its ID. If it matches, the
record committed; use `list` with that backup to recover the record ID.
Only retry if the new backup does not match and `verify` with the previous
backup still succeeds. Use a different, unused `--new-backup` path; the
failed attempt may have published a prospective snapshot. If neither
matches, preserve the live files and use the recovery procedure below.
Never use an ID read from the suspect backup as the independent receipt.

Decryption publishes a new `0600` plaintext file only after the age stream authenticates.
It requires `O_TMPFILE` and procfs; it never prints plaintext or uses named
plaintext staging. Use a dedicated private output directory: an explicit
absolute output is required, and outputs anywhere inside the live profile
tree or directly in the selected backup's directory are refused. It does
not extract archives or read ciphertext from stdin. The ciphertext input
may be relative.

If the profile is missing or damaged, or a rollback journal remains after an
interruption, do not delete the journal, replace the pin, or rerun `init`
there. Use `vcrypt vault restore --profile NEW_DIR --backup BACKUP
--backup-id BACKUP_ID` with an existing **empty private directory**, the
independently retained backup ID and its master password, then `verify`
against that same snapshot. Restore writes a freshly keyed profile and
preserves the opaque record IDs. It authenticates the snapshot's entire
record inventory and each record before publishing anything; a missing row
is a failure, not a partial restore. Post-restore `verify` confirms that
the new profile matches that snapshot, not that you selected the latest
snapshot or that every original intended for import is in it. Keep an
independent record ID list if you need to check that, and rehearse recovery
and decryption with expendable data. Real power-loss recovery is unverified.

Argon2id (64 MiB, three passes, four lanes) protects the master-password
envelope. XChaCha20-Poly1305 independently seals each secret field before
SQLite sees it. SQLite still exposes the schema, opaque IDs, field kinds,
counts and sizes. The vault accepts at most 256 records, with at most
256 KiB per field and an 80 MiB SQLite main file. A stolen snapshot
permits offline password guessing.
The v2 inventory tag authenticates the complete, ordered list of record IDs,
field kinds and revision IDs, including the zero-record case, under the
snapshot key and bound to its authenticated header. Each field is also
authenticated separately. The live inventory and new record commit in a
single SQLite transaction. Earlier pilot databases and backups without an
authenticated inventory are refused, not upgraded from untrusted rows.
Keep the old files and rebuild a new profile from independently usable
originals. Authenticity is not freshness: a previously valid profile and
matching old backup can still pass with that backup's retained ID. This
pilot is not FIPS approved.

## FIPS prototype status

Vaelcrypt does not claim FIPS compliance and ships no production FIPS backend.
The synthetic-data-only prototype is not in this repository. It explores a
separate, passphrase-only format for files at rest, not compatible with age:
the [age format][age-spec] requires ChaCha20-Poly1305 for the payload, regardless
of how the file key is wrapped. The CLI and desktop still use age for native
file encryption.

The candidate is **AWS-LC FIPS 4.0.0 (static `bcm.o`), [CMVP #5596][cmvp-5596]**.
The selected tested environment in the [module security policy][policy-5596]
(§2.2) is Amazon Linux 2023 on bare-metal EC2 `c6i.metal`, with an Intel Xeon
Platinum 8375C, 192 GiB RAM, and 200 GiB EBS. The prototype has not run there.
Local Fedora 45/KVM builds failed on a glibc `memchr` const-qualifier diagnostic
treated as an error, before linkage or any runtime cryptography tests.
Other deployment platforms are unconfirmed; a matching OS image or
a successful build in a VM or container is not evidence of certificate coverage.

Before considering production use, verify certificate applicability for the
exact host and configuration, including processor algorithm acceleration (PAA).
[CMVP #5596][cmvp-5596] applies to the module only when it operates in approved
mode and is installed, initialized, and configured as specified in §11.1 of the
[module security policy][policy-5596]. The certificate gives no assurance of
minimum security for externally loaded sensitive security parameters (including
keys) or for parameters established using them.

Record a clean §11.1 build from unmodified policy source, source and artifact
hashes, and static linkage in the final binary. On that host, verify module
identity, integrity and self-tests, the actual policy-specified entropy path,
and an affirmative approved-service indicator for each cryptographic operation.
Require passing positive and negative end-to-end tests, including no output
publication on failure, and independent review of the format and key lifecycle.

**Open AES-GCM IV question:** [Policy §2.7][policy-5596] (Scenario 2) says the
internally generated IV is not output to the calling application, while the
[pinned AWS-LC API header][awslc-aead-5596] documents that
`EVP_aead_aes_256_gcm_randnonce()` appends the nonce to the tag. Before
considering deployment, resolve with the vendor or assessor whether returning
it in the combined output satisfies the policy. A positive service indicator
does not resolve this question. The certificate does not validate Vaelcrypt,
its formats, or its builds as a whole.

[age-spec]: https://c2sp.org/age@v1.1.0
[awslc-aead-5596]: https://github.com/aws/aws-lc/blob/1276fc7d9cd0f509000294e9657914c3a23e65d2/include/openssl/aead.h#L159-L164
[cmvp-5596]: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596
[policy-5596]: https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5596.pdf

## Checks

See [CI and native test fixtures](eng/README.md) for the hosted default matrix,
optional automated acceptance lanes, and runner setup. A passing default matrix
does not qualify an experimental backend for release.

### Windows executable subsystems

On Linux, with the Rust `x86_64-pc-windows-msvc` target, `cargo-xwin`, Clang,
LLD, and `llvm-readobj` installed, build and check the final PE headers:

```sh
cargo xwin build --locked --target x86_64-pc-windows-msvc -p vaelcrypt-ui -p vaelcrypt
bash eng/scripts/windows-subsystems.sh \
  target/x86_64-pc-windows-msvc/debug/vaelcrypt-ui.exe \
  target/x86_64-pc-windows-msvc/debug/vcrypt.exe
```

The desktop must be GUI (`0x2`) and the CLI console (`0x3`). This does not
test native launch. On Windows, open the desktop from Explorer and from a
terminal: it should not open a console or exit when you close the terminal.
Check that `vcrypt.exe --help` still prints to the terminal.

Debug builds still accept Rune's headless flags and require a supported GPU
backend for rendering. On Windows, launch the debug executable with an
explicit wait (for example, PowerShell `Start-Process -Wait -PassThru`) and
request a file with `--tree` or `--snap` rather than relying on an attached
console for output.

### Native private-output release gate

Run each lane on its actual OS under a non-administrator account, with a
trusted writable fixture directory on the indicated filesystem. The script
refuses an incorrect fixture rather than skipping tests:

```text
python3 -I eng/scripts/native-acceptance.py ext4 --private-only --root <directory>
python3 -I eng/scripts/native-acceptance.py apfs-sensitive --private-only --root <directory>
python3 -I eng/scripts/native-acceptance.py apfs-insensitive --private-only --root <directory>
python -I eng/scripts/native-acceptance.py ntfs --private-only --root <directory>
```

Before enabling the experimental CLI backends in a release, collect those
results and test the native passphrase terminal. From a second ordinary
account, verify that stage and published plaintext
cannot be read. On APFS, also verify refusal of ownership-disabled volumes.
On NTFS, verify the final link and protected DACL survive process exit and
that a compatible metadata open can defer deletion of only the staging
link. Record the OS versions and filesystem configurations tested.
Cross-compilation and Linux smoke tests do not satisfy the native gate. On
macOS and Windows, the script's Rune tests are backend coverage, not native
chooser or desktop publication acceptance.

### Experimental native extraction and ZIP export

On macOS and Windows, build the CLI with `--features experimental-archive-output`
to test extraction and recipient-only ZIP export. This flag is off by
default and does not enable private-file output or key generation. It does
not enable verified Rune Queue publication. ZIP plaintext handoff remains
Linux-only.

Use an unsynchronized test fixture on local APFS with ownership enabled or
fixed local NTFS, with stable, trusted ancestors and an owner-private parent.
Symlinks, junctions and unsafe ACLs are refused; even ordinary system-volume
paths may be ineligible. The output leaf must start with an ASCII letter or
digit. A stopped operation can leave a private staging directory with a short
name alongside the requested output, containing extracted plaintext or ZIP
metadata. Windows reports directory durability as unconfirmed after every
successful publication; verify the requested output without retrying.

Before enabling the CLI feature by default, run the default-off and opt-in tests
on both case modes of APFS and on fixed local NTFS, and run native CLI
round trips. Verify no-clobber, cleanup and post-publication behavior through
native sharing contention, namespace aliases, filesystem errors, and process
termination. Use two ordinary accounts to verify access to ancestry, stage
and published tree. Test cross-host artifact exchange. Cross-linking is not
native acceptance or a power-loss guarantee.

The desktop adapter tests below cover the archive backend in isolation. They
do not enable or verify Rune's checked Queue. Use the separate [native Rune
publication gate](#native-rune-publication-gate) for the desktop opt-ins.

```sh
cargo test --locked -p vaelcrypt-core --test portable_opt_out
cargo test --locked -p vaelcrypt --test native_tree
cargo test --locked -p vaelcrypt-ui default_desktop_tree_adapter
# Set VAELCRYPT_TEST_PRIVATE_ROOT to the disposable fixture and ensure 7z is on PATH.
cargo test --locked -p vaelcrypt-core --features experimental-archive-output --test portable_tree --test portable_opt_out
cargo test --locked -p vaelcrypt --features experimental-archive-output --test native_tree
cargo test --locked -p vaelcrypt-ui --features experimental-archive-output native_desktop_tree_worker
```

### Native Rune publication gate

Run these commands on each native test host, not on a cross-build host. Use an
ordinary non-administrator account and set `VAELCRYPT_TEST_PRIVATE_ROOT` to
an existing, disposable, owner-private directory with trusted ancestors.
Run the APFS lane on both case-sensitive and case-insensitive volumes with
ownership enabled, and the Windows lane on fixed local NTFS under an ordinary
profile. Run the separate [private-output release gate](#native-private-output-release-gate)
when qualifying decrypted-file output and key generation.

```sh
# Default-off and feature unification: opting in only in core must not enable Rune.
cargo test --locked -p vaelcrypt-ui portable_rune_controls
cargo test --locked -p vaelcrypt-core -p vaelcrypt-ui --features vaelcrypt-core/experimental-library-output,vaelcrypt-core/experimental-archive-output,vaelcrypt-core/experimental-private-output portable_rune_controls
cargo test --locked -p vaelcrypt-ui --features experimental-library-output portable_rune_controls

# Handle-bound library and checked worker fixtures.
cargo test --locked -p vaelcrypt-core --features experimental-library-output --test portable_library
cargo test --locked -p vaelcrypt-ui --features experimental-library-output,experimental-archive-output,experimental-private-output portable_documents_checked_worker
```

On Windows, keep `VAELCRYPT_TEST_PRIVATE_ROOT` on trusted local NTFS. For
the separate-volume tests, supply disposable directories on **different
fixed local FAT, FAT32, exFAT or ReFS volumes from the NTFS output volume**.
Select each fixture by capabilities observed on the Windows test host, not
by filesystem name alone:

| Fixture variable | Required evidence |
| --- | --- |
| `VAELCRYPT_TEST_OTHER_VOLUME_ROOT` | Volume confinement can be verified. No file-ID requirement for the unobstructed library. |
| `VAELCRYPT_TEST_OTHER_VOLUME_WITH_FILE_IDS_ROOT` | Volume confinement can be verified, and `GetFileInformationByHandleEx(FileIdInfo)` succeeds for both the obstruction file and its parent. |
| `VAELCRYPT_TEST_OTHER_VOLUME_WITHOUT_FILE_IDS_ROOT` | Volume confinement can be verified, but `GetFileInformationByHandleEx(FileIdInfo)` fails for the obstruction file or its parent. |

Run all three ignored tests explicitly. Missing or wrong fixtures fail the
lane; a test not run does not count as a pass:

```sh
cargo test --locked -p vaelcrypt-ui --features experimental-library-output,experimental-private-output portable_windows_distinct_volume_allows_explicit_ciphertext_only -- --ignored
cargo test --locked -p vaelcrypt-ui --features experimental-library-output portable_windows_obstruction_with_full_ids_allows_explicit_ciphertext -- --ignored
cargo test --locked -p vaelcrypt-ui --features experimental-library-output portable_windows_obstruction_without_full_ids_refuses_publication -- --ignored
```

These are backend and control-state tests, not acceptance of native resolver
behavior or file dialogs. Before enabling defaults, exercise the actual Rune
Queue and chooser in fresh disposable profiles. Verify native location
resolution, explicit creation and cancellation, default and explicit round
trips, chooser replacement refusal, private outputs blocked inside Documents,
and unconfirmed durability treated as a saved result. On Windows, also verify
that an attested non-NTFS library refuses implicit output before an explicit
NTFS chooser succeeds; changed or unavailable attestation must refuse
publication. Test present, missing and browsed-obstructed separate-volume
libraries. At separate barriers, try replacing the obstruction between
review and acquisition and between staging and commit. Verify that sharing
prevents the replacement or that the stale proof blocks publication.
Test nested output-parent rejection, linked and otherwise unsafe source
inputs, and the read-without-execute permission case. Use real provider-backed
fixtures to observe recall-on-open and offline behavior at selected roots,
ancestors, children and destination leaves. Test the enumerate/open window
and distinguish refusal before a provider fetch from refusal after one.
Cross-builds do not qualify either platform for release.

### Document and terminal release gate

Do not enable the native opt-ins or claim parity with the previous password
reader until the [private-output](#native-private-output-release-gate) and
[Rune publication](#native-rune-publication-gate) gates pass on actual
hosts, alongside the tests below. Use disposable private fixtures and an
ordinary account. Cross-compiles do not count as native acceptance.

On Linux use a supported private `TMPDIR` and run as a non-root user. The
PTY fixture verifies prompting, separate leases and same-terminal refusal
even when the slave pathname cannot be reopened:

```sh
cargo build --locked -p vaelcrypt --bin vcrypt
cargo test --locked -p vaelcrypt-core -p vaelcrypt --test document
python3 eng/scripts/document-tty-smoke.py target/debug/vcrypt
python3 eng/scripts/document-tty-smoke.py target/debug/vcrypt --standard-only --private-output
bash eng/scripts/document-headless-smoke.sh
```

On macOS set `TMPDIR` and `VAELCRYPT_TEST_PRIVATE_ROOT` to suitable fixtures
on ownership-enabled APFS. Repeat for case-sensitive and insensitive APFS:

```sh
cargo test --locked -p vaelcrypt --test document --test native_prompt_disabled
cargo build --locked -p vaelcrypt --features experimental-private-output
python3 eng/scripts/document-tty-smoke.py target/debug/vcrypt --standard-only --private-output
cargo build --locked -p vaelcrypt --features experimental-native-terminal-prompts,experimental-private-output
python3 eng/scripts/document-tty-smoke.py target/debug/vcrypt
cargo test --locked -p vaelcrypt-core --features experimental-private-output --test document
```

On Windows set `VAELCRYPT_TEST_PRIVATE_ROOT` to a trusted fixed local NTFS
fixture. The test creates isolated classic consoles; also repeat prompt
ordering, redirected stdio, cancellation and restoration in actual ConPTY:

```powershell
Remove-Item Env:VAELCRYPT_NATIVE_CONSOLE_SUPERVISOR -ErrorAction SilentlyContinue
cargo test --locked -p vaelcrypt --test document --test native_prompt_disabled
cargo test --locked -p vaelcrypt --features experimental-private-output --test native_console -- --ignored --exact native_windows_prompt_order_restoration_and_ssh_abort
cargo test --locked -p vaelcrypt --features experimental-private-output,experimental-native-terminal-prompts --test native_console -- --ignored --exact native_windows_prompt_order_restoration_and_ssh_abort
cargo test --locked -p vaelcrypt-core --features experimental-private-output --test document
```

Compare ordinary prompting with the previous implementation on each claimed
OS and terminal configuration. Verify stock-age recovery, locked SSH unlock,
detached fallback to a matching second key, and no publication after
cancelling entry. In native Rune, verify file choosers, default-build viewing
of a renamed header-only file, checked seal/export, private recovery outside
Documents, refusal on tampering or a collision, and exchange between hosts.
Record provider recall and any compatibility exclusions before release.

### Linux verification

Linux workspace tests use `age`, `age-keygen`, `ssh-keygen`, GNU `tar`, `zstd`,
`7z`, and util-linux `setsid`. The GNU/Linux sync fault test needs `cc`.
Archive and vault tests need a home directory with safe ancestors as described
above. The headless smoke test also needs Python 3 with the standard `sqlite3`
module, a checkout on local Btrfs for the automatic Documents fixture, and a
working headless GPU backend (a software Vulkan device is sufficient).
The manual public-key portion of the smoke runs through Rune's rendered
controls with separately gated catalog and save workers, then checks the
persisted fingerprints with the CLI. That portion does not use timed replay.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
bash eng/scripts/headless-smoke.sh
# Concurrent CLI replacement during desktop deletion or membership addition:
python3 eng/scripts/keybook-stale-confirmation.py target/debug/vcrypt target/debug/vaelcrypt-ui
# Separate disk-streaming check; needs >4 GiB of free space:
cargo test --locked -p vaelcrypt-core --lib streams_native_archive_larger_than_four_gib -- --ignored
# Sparse input; tests decoded size without writing expanded data:
cargo test --locked --release -p vaelcrypt-core --test zip_export zip64_sparse_member_streams_through_7zip -- --ignored --nocapture
```
