# CI and native test fixtures

## Default CI

[`Default CI`](../.github/workflows/ci.yml) builds and tests the locked Rust
workspace with **default features** on Ubuntu 24.04 (x86-64), macOS 15
(Apple Silicon), and Windows Server 2025 (x86-64 MSVC). It checks formatting
on Linux and runs Clippy on all three. The Windows check verifies the native
build's CLI and desktop PE subsystems; it does not launch either executable
interactively. The test suite includes in-process Rune control tests, not a
GPU render or OS file-dialog test. macOS and Windows include default-off
assertions for document password prompts, private files, archives and Rune Queue
output; the workflow does not turn those features on.

Run locally from the repository root:

```sh
rustup show
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo build --locked --workspace
cargo test --locked --workspace
```

Use the toolchain in [`rust-toolchain.toml`](../rust-toolchain.toml) (no
`RUSTUP_TOOLCHAIN` or directory override), and the dependencies in the
[Linux verification instructions](../README.md#linux-verification) where
applicable. Run the Linux tests as a non-root user, with a trusted home
directory and a supported `TMPDIR` (no `..` components in its path).
The workspace lockfile, Rune revision, Rust toolchain, Checkout action commit
and [Ubuntu dependency snapshot](ci/ubuntu-noble.list) are pinned. GitHub's
versioned OS labels are not immutable runner images: the job's runner image
version, system tools and vendor SDKs can change. There is no claim of
bit-for-bit reproducibility. APT can keep newer preinstalled packages; the job
logs the resulting package versions. When refreshing the hosted image baseline
or fixing dependency drift, update the snapshot date in review and rerun the
hosted Linux lane. Do not fall back to floating repositories.
Missing dependencies and failing tests fail the job. A target that does not
compile a platform-specific test is not evidence for that platform.

## Fixture acceptance (opt-in)

Use the same checkout and pinned Rust toolchain on the actual OS. For a local
run, from the repository root:

```sh
python3 -I eng/scripts/native-acceptance.py apfs-sensitive --root /absolute/private/fixture
```

Use `python` instead of `python3` on Windows. `--root` takes precedence over
`VAELCRYPT_TEST_PRIVATE_ROOT`; the path must already exist. The runner creates
per-run directories for synthetic data and cleans them on normal exit,
including normal test failures. After a forced stop, inspect the isolated
fixture for leftovers and remove them only after all test processes stop.
Do not put real keys, profiles or documents in test fixtures.
Run with Python assertions enabled. `-I` ignores Python startup overrides;
the launcher refuses `-O` or any other setting that disables assertions.
Test subprocesses do not inherit shell startup hooks or imported Bash
functions, Python startup overrides, or internal `VAELCRYPT_*` test-child
controls. The self-hosted Unix workflow starts Python directly, not through an
inherited shell. This does not sandbox the runner account, image or `PATH`.
Linux test HOME and XDG directories are isolated inside the fixture; Cargo and
Rustup retain their build-tool homes. Windows separate-volume tests also use
the explicitly provisioned non-NTFS fixture paths.

| Lane | Host and fixture | What it runs |
| --- | --- | --- |
| `ext4` | Linux; private local ext4, procfs, supported PTYs, stock `age`, `age-keygen`, OpenSSH and a C compiler | Private-file lifecycle, CLI, Rune and core checks; `.vcrypt` and ordinary age PTY smoke |
| `linux-btrfs` | Linux; private local Btrfs with build space, Bash, stock `age`/`age-keygen`, OpenSSH, `7z`, util-linux `setsid`, Python 3 with `sqlite3`, and a working headless GPU backend (such as software Vulkan) | Rendered desktop and document smoke, ZIP and synthetic vault PTY checks, plus stale keybook confirmation. Builds in an isolated Btrfs target directory for automatic Documents output |
| `apfs-sensitive` | macOS; private case-sensitive local APFS with ownership enabled, PTYs, stock `age`, `age-keygen`, OpenSSH and maintained 7-Zip CLI | Default-off and opt-in private-file, archive/ZIP, library/backend, Rune control and `.vcrypt` tests, plus ordinary and experimental PTY smoke |
| `apfs-insensitive` | Same as above on case-insensitive APFS | Same tests; this result cannot stand in for case-sensitive APFS |
| `ntfs` | Windows; private fixed local NTFS, persistent ACLs and hard links, OpenSSH, maintained 7-Zip CLI and an ordinary interactive session that can create isolated classic consoles | Default-off and opt-in private-file, archive/ZIP, library/backend, Rune control, `.vcrypt` and classic-console tests. Does not cover ConPTY |
| `windows-distinct-volumes` | Windows; NTFS and the three fixed local non-NTFS fixture paths described in the [Rune publication gate](../README.md#native-rune-publication-gate) | The three ignored separate-volume tests, including both FileIdInfo configurations. Not part of the NTFS lane |

Provide the archive tool as `7z` on `PATH` (or set `VAELCRYPT_TEST_7ZIP`
for the APFS/NTFS interoperability tests). For just the ext4, APFS, or
NTFS private-file checks add `--private-only`; this does **not** run a full lane.
Fixtures must have stable, trusted ancestors, no links or reparse points,
and no synchronization providers. Use an ordinary account, not a root,
administrator, or service account. The runner never acquires privileges,
edits ACLs to qualify a fixture, or overrides application safety checks.
Wrong OS, volume, case mode, unsafe paths, missing tools/fixtures, and
empty selected test harnesses fail. Backend checks validate ACL and filesystem
capabilities beyond the runner's initial checks.

Run `python3 eng/scripts/native-acceptance-test.py` to verify the launcher
and checkpoint failure paths without native fixtures. The document smoke
requires the replacement to be the only queued document before checking that
the old export confirmation disappeared. The launcher and its
regression tests use standard-library Python to match the existing native
Python/Bash smoke scripts; this exception does not add a new scripting runtime
or third-party packages.

### GitHub Actions runner setup

[`Native fixture acceptance`](../.github/workflows/native-acceptance.yml) is
manual and uses the `vaelcrypt-acceptance` self-hosted runner group. GitHub
requires the workflow file on the repository's default branch to dispatch it.
Before registering a runner, verify the group allows only this repository and
this workflow at the exact reviewed protected branch ref. Verify the
`native-acceptance` environment requires approval and allows that branch only.
Disable self-review and administrative bypass wherever supported. Never route
fork PRs, arbitrary branches, or other workflows to these runners. The workflow
also rejects an unprotected dispatch ref, but that is not a substitute for runner
group restrictions. If those controls are unavailable, run the suite locally
on the provisioned host instead.

Use disposable hosts or resettable VM snapshots without production access.
Provision Actions Runner 2.327.1 or newer (Checkout uses Node 24),
Python 3.13+, `rustup` and the platform build SDK. Windows requires PowerShell 7
for the workflow and Windows PowerShell (`powershell.exe`) with CIM for the
volume probe. Pin and record the approved OS image, tools (including the external
crypto/archive clients), and fixture capabilities in the runner image manifest.
Verify inherited APFS/NTFS ACLs with a second ordinary account during
provisioning; the launcher is not a preflight proof of effective ACL safety.
The workflow does not install or upgrade these system tools. Label the runner for its
verified lane and set `VAELCRYPT_TEST_PRIVATE_ROOT` in the runner process
environment. For `windows-distinct-volumes`, set all three `VAELCRYPT_TEST_OTHER_VOLUME_*`
variables there as well. Register the Windows `ntfs` runner in a real user
session, not as a service. Dispatch one lane at a time from the reviewed
protected branch; a missing matching runner queues the job and produces
no verification. Rerunning a job uses fresh synthetic test directories.

### What still blocks a release claim

Keep macOS and Windows opt-ins disabled for distribution until the actual
host results and the manual [private-file](../README.md#native-private-output-release-gate),
[archive](../README.md#experimental-native-extraction-and-zip-export),
[Rune](../README.md#native-rune-publication-gate) and
[terminal/document](../README.md#document-and-terminal-release-gate) gates
are recorded. Automated fixtures do not cover real choosers or Windows
Explorer launch, Windows ConPTY, provider-backed recall, cross-host artifact
exchange, terminal compatibility with the previous reader, two-account
staging tests or acceptance of the Windows named staging policy. Heavy
multi-GiB/ZIP64 tests remain separate. The CLI vault and plaintext ZIP
handoff remain Linux-only and encrypted ZIP extraction is not implemented;
passing CI does not add those features.
