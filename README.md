# Vaelcrypt

Vaelcrypt encrypts local files in the age format. The Cargo workspace shares one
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
Automated desktop checks run on Linux. A native window needs a supported GPU
backend and a Wayland or X11 session. Native file choosers use the XDG Desktop
Portal and require a running FileChooser backend.

```sh
cargo build --locked --workspace
cargo run --locked -p vaelcrypt --bin vcrypt -- --help
cargo run --locked -p vaelcrypt-ui --release
```

## Desktop workflow

1. Drop regular files into the queue or select **Add files…**. This only queues
   them. Choose Encrypt or Decrypt and enter the matching credentials.
2. Check the source and output path shown for each entry. By default encryption
   adds `.age` beside the source, and decryption removes `.age` or adds
   `.decrypted`. Choose a different folder or use **Output…** on a single entry.
3. Start the queue explicitly. Existing files are never replaced. Rename a
   conflicting output and retry; saved entries are skipped. Switching between
   Encrypt and Decrypt clears results and per-file overrides, not files on disk.
   Closing during a batch or selecting **Stop and exit…** skips remaining files.
   Choose **Keep waiting** to let the current operation finish before the app
   closes, or confirm **Force quit now** to exit without waiting for a stalled
   worker. The latter can leave a ciphertext temporary file from encryption.
   For individual file decryption and key generation, unpublished plaintext has
   no temporary filename. Archive extraction instead uses a private staging
   directory described below. Already published outputs stay in place.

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

The **Keys** page generates age or SSH Ed25519 identities and derives shareable
public keys from existing files. For an encrypted OpenSSH identity, the derived
public key is its unverified embedded public key. Newly generated private keys
are unencrypted. Choose trusted private destination folders for them and for
decrypted files. Desktop decryption and key generation require Linux, procfs, and
a destination filesystem that supports `O_TMPFILE`. The shared core stages data
in an unnamed owner-only inode and publishes it without overwrite only on
success; the desktop will not fall back to a named plaintext temporary file.
This is not a disk-encryption guarantee.

The desktop does not persist its queue or passphrases. It does not offer an
encrypted vault, use the OS keyring or ssh-agent, or claim FIPS compliance.
Do not use Rune’s debug capture tools with real credentials.

### Native encrypted archives

On the desktop, turn on **Archive mode** in **Encrypt**, add files and folders,
check the single destination, and choose **Create archive**. **Add folder…**
and drag-and-drop only queue sources. All pending entries go into one archive;
previously saved entries are skipped. Use **Archive output…** to choose a new
output outside the selected trees. To restore, choose **Decrypt** with
**Archive mode** on, add encrypted archives, and choose **Extract queue**.
Each archive gets a new output directory, by default ending in `-extracted`.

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
ASCII-armored, raw TAR, or ZIP input. **Encrypted ZIP export and import are not implemented.**

Extraction is Linux-only. The new directory must not already exist. Its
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
Publication is atomic but not crash-durable. Forced exit, a crash, or a
cleanup error can leave an owner-only `.vaelcrypt-stage-*` directory containing
plaintext. Check the extraction parent after an interruption. Remove leftover
staging only after verifying no extraction is running. This is not a
disk-encryption or secure-deletion guarantee.

Extraction limits include 10 GiB of ciphertext, 8 GiB of file payload, 8,192
explicit entries plus at most 8,192 directories including implicit ones,
1,024-byte member paths and 24 components, 32 MiB of TAR metadata, and an
8 MiB zstd window. There is one extraction per process and a 30-minute
cooperative deadline; blocked reads, filesystem calls, and credential unlock
cannot be interrupted by that deadline. This is an interactive local tool,
not a service for unattended or concurrently submitted archives.

### Desktop public keybook

The desktop and CLI share the default local SQLite keybook. On Linux it is
`${XDG_DATA_HOME:-$HOME/.local/share}/vaelcrypt/keybook.sqlite3`. The desktop
does not open alternate databases selected with the CLI’s `--db` option. Keep
the data directory under your control: the database holds public keys, account
names, and groups, not private identities or passphrases.

1. In **Keybook → Import / refresh**, enter `github:NAME`, `gitlab:NAME`,
   `codeberg:NAME`, or `srht:NAME`. Only **Fetch preview** contacts a forge.
   The preview shows new, kept, and removed fingerprints without changing
   trusted keys. An import and a refresh both require approval to change
   pins. Verify every proposed fingerprint with the account owner
   through a separate trusted channel, check **I verified the proposed
   fingerprints**, then choose **Trust and save these pins**. Close the
   preview if any fingerprint is unexpected. Every saved key can decrypt
   future files sent to the contact, including through groups containing it.
   Previously confirmed queue keys do not change.
2. In **Browse cache**, search by contact or group name, key type, or
   fingerprint. If there are more than 40 matches, narrow the search.
   **Reload cache** reads local changes made by the CLI without contacting a
   forge. To build a group, check contacts or other groups in
   **Browse cache**, then use **Manage groups** to create a group. Choose
   **Review checked members** to see the target and every checked member,
   including checks hidden by the search, then choose **Add these members**.
   Use **Inspect members** to see the direct members. To remove one, choose
   **Remove…** next to it and confirm **Remove this member**. The same
   recipient may still be reachable through a nested group. Removing a
   member does not change previously confirmed queue keys.
   Groups cannot contain cycles, and an empty group cannot be used to encrypt.
3. In **Encrypt → Age or SSH key**, choose **Choose cached…**. Check one or
   more contacts or groups, choose **Review selection**, then **Use these keys
   for queue**. Review shows the exact keys resolved offline, including nested
   members. The queue shows the confirmed fingerprints, which stay fixed
   even if the keybook changes. Retrying the same queue entries keeps that
   approval. If you add files, confirm the displayed keys for the current
   files, choose new keys, or choose **Clear cached** before starting. Clearing
   the selection does not delete keys from the keybook. Pasted recipients and
   **Include my key** still apply, and you must start the queue explicitly.

To pin a manually supplied public key under a local name, use
`vcrypt key add --name NAME "$PUBLIC_KEY"`. The desktop cannot rename or
delete groups.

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
identity separately to decrypt. Recipient `encrypt`, `bundle`, and `archive` add your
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

## Checks

Linux workspace tests use `age`, `age-keygen`, `ssh-keygen`, GNU `tar`, and `zstd`.
Archive tests need a home directory with stable ancestors as described above. The headless
desktop smoke test also needs Python 3 and a working headless GPU backend (a
software Vulkan device is sufficient).

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
bash eng/scripts/headless-smoke.sh
# Separate disk-streaming check; needs >4 GiB of free space:
cargo test --locked -p vaelcrypt-core --lib streams_native_archive_larger_than_four_gib -- --ignored
```
