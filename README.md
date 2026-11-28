# Vaelcrypt

Vaelcrypt encrypts local files in the age format. The Cargo workspace shares one
implementation between the command line and the Rune desktop app:

- [`vaelcrypt`](vaelcrypt/) — the `vcrypt` CLI, including pinned recipients and bundles.
- [`vaelcrypt-core`](vaelcrypt-core/) — key handling, streaming encryption, and safe file publication.
- [`vaelcrypt-ui`](vaelcrypt-ui/) — the desktop file queue and identity tools.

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
   Unpublished plaintext and private keys have no temporary filename, but
   already published files stay in place. Check the destination after restarting.

Encrypt with a passphrase or paste 1–128 public recipients, one per line:
native age X25519, SSH Ed25519, or SSH RSA (at least 2048 bits). **Your own key
is not added automatically. Include a public key you control if you need to
decrypt the result.** Encryption writes binary age; decryption also reads
ASCII-armored age. To decrypt with an identity, select a native age or supported
OpenSSH identity file. For a locked OpenSSH key, supply its passphrase in the
separate masked field. The core rejects keys above 64 bcrypt rounds. Prefer
dedicated age identities; SSH RSA is intended for offline interoperability.

The **Keys** page generates age or SSH Ed25519 identities and derives shareable
public keys from existing files. For an encrypted OpenSSH identity, the derived
public key is its unverified embedded public key. Newly generated private keys
are unencrypted. Choose trusted private destination folders for them and for
decrypted files. Desktop decryption and key generation require Linux, procfs, and
a destination filesystem that supports `O_TMPFILE`. The shared core stages data
in an unnamed owner-only inode and publishes it without overwrite only on
success; the desktop will not fall back to a named plaintext temporary file.
This is not a disk-encryption guarantee.

The desktop does not persist its queue or passphrases. It does not use the CLI
keybook, offer an encrypted vault, use the OS keyring or ssh-agent, or claim FIPS
compliance. Do not use Rune’s debug capture tools with real credentials.

## Checks

Linux workspace tests use `age`, `age-keygen`, and `ssh-keygen`. The headless
desktop smoke test also needs Python 3 and a working headless GPU backend (a
software Vulkan device is sufficient).

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
bash eng/scripts/headless-smoke.sh
```
