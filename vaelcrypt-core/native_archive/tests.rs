use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use super::error::ArchiveError;
use super::extract::{self, ExtractOptions, ExtractSummary};
use tempfile::TempDir;

fn tempdir() -> std::io::Result<TempDir> {
    use std::os::unix::fs::PermissionsExt;
    let home = std::env::home_dir().expect("a home directory for private extraction tests");
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(home)
}

fn extract(
    input: impl Read,
    dest: &Path,
    options: &ExtractOptions,
) -> Result<ExtractSummary, ArchiveError> {
    extract::extract(input, dest, options, || Ok(()))
}

fn write_tree(root: &Path) {
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::create_dir_all(root.join("empty")).unwrap();
    fs::write(root.join("a.txt"), b"hello\n").unwrap();
    fs::write(root.join("nested/b.bin"), [0, 1, 2, 3, 255]).unwrap();
    fs::write(root.join("zero.bin"), []).unwrap();
    fs::write(root.join("héllo.txt"), "unicode\n").unwrap();
}

fn pack_vec(inputs: &[PathBuf]) -> Vec<u8> {
    let mut out = Vec::new();
    pack(&mut out, inputs).unwrap();
    out
}

fn pack(writer: impl Write, inputs: &[PathBuf]) -> Result<super::pack::PackSummary, ArchiveError> {
    super::pack::pack(
        writer,
        inputs,
        None,
        &mut crate::progress::Progress::new(None),
    )
}

// Bind mounting is not available to an unprivileged test runner. A hard-link
// alias exercises the same open-file identity check without modifying mounts.
#[test]
fn pack_rejects_an_input_alias_of_the_open_staging_file() {
    let temp = tempdir().unwrap();
    let stage = tempfile::NamedTempFile::new_in(temp.path()).unwrap();
    let source = temp.path().join("tree");
    fs::create_dir(&source).unwrap();
    fs::hard_link(stage.path(), source.join("alias")).unwrap();
    let err = super::pack::pack(
        std::io::sink(),
        &[source],
        Some(&stage.as_file().metadata().unwrap()),
        &mut crate::progress::Progress::new(None),
    )
    .unwrap_err();
    assert!(matches!(err, ArchiveError::StagingInInput));
}

fn zstd(bytes: &[u8]) -> Vec<u8> {
    zstd::encode_all(bytes, 3).unwrap()
}

#[test]
fn roundtrip_preserves_files_and_empty_directories() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);

    let archive = pack_vec(std::slice::from_ref(&source));
    assert!(!archive.is_empty());

    let dest = temp.path().join("out");
    let summary = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap();

    assert_eq!(summary.files, 4);
    assert_eq!(summary.directories, 3);
    assert_eq!(fs::read(dest.join("tree/a.txt")).unwrap(), b"hello\n");
    assert_eq!(
        fs::read(dest.join("tree/nested/b.bin")).unwrap(),
        [0, 1, 2, 3, 255]
    );
    assert_eq!(fs::read(dest.join("tree/zero.bin")).unwrap(), b"");
    assert_eq!(
        fs::read_to_string(dest.join("tree/héllo.txt")).unwrap(),
        "unicode\n"
    );
    assert!(dest.join("tree/empty").is_dir());
}

#[test]
fn pack_rejects_duplicate_root_basenames() {
    let temp = tempdir().unwrap();
    fs::create_dir_all(temp.path().join("a/tree")).unwrap();
    fs::create_dir_all(temp.path().join("b/tree")).unwrap();
    fs::write(temp.path().join("a/tree/one.txt"), b"one").unwrap();
    fs::write(temp.path().join("b/tree/two.txt"), b"two").unwrap();

    let mut sink = Vec::new();
    let err = pack(
        &mut sink,
        &[temp.path().join("a/tree"), temp.path().join("b/tree")],
    )
    .unwrap_err();
    assert_eq!(err.code(), "path_conflict");
}

#[cfg(unix)]
#[test]
fn pack_rejects_symlink_inputs() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    fs::write(temp.path().join("real.txt"), b"real").unwrap();
    symlink("real.txt", temp.path().join("link.txt")).unwrap();

    let mut sink = Vec::new();
    let err = pack(&mut sink, &[temp.path().join("link.txt")]).unwrap_err();
    assert_eq!(err.code(), "unsupported_input");
}

#[cfg(unix)]
#[test]
fn pack_rejects_symlink_inside_a_tree() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("real.txt"), b"real").unwrap();
    symlink("real.txt", source.join("link.txt")).unwrap();

    let mut sink = Vec::new();
    let err = pack(&mut sink, std::slice::from_ref(&source)).unwrap_err();
    assert_eq!(err.code(), "unsupported_input");
}

#[cfg(unix)]
#[test]
fn pack_rejects_case_only_collisions() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("A.txt"), b"upper").unwrap();
    fs::write(source.join("a.txt"), b"lower").unwrap();

    let mut sink = Vec::new();
    let err = pack(&mut sink, std::slice::from_ref(&source)).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
}

#[test]
fn rejects_parent_traversal() {
    let temp = tempdir().unwrap();
    let dest = temp.path().join("dest");
    let archive = zstd_tar_entry("../escaped.txt", b'0', "", b"pwn");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();

    assert_eq!(err.code(), "unsafe_path");
    assert!(!temp.path().join("escaped.txt").exists());
    assert!(!dest.exists());
}

#[test]
fn rejects_absolute_drive_and_backslash_paths() {
    let temp = tempdir().unwrap();
    let dest = temp.path().join("dest");

    for name in [
        "/etc/passwd",
        "C:/evil",
        "..\\evil",
        "a/../../b",
        "CON",
        "bad:name",
    ] {
        let archive = zstd_tar_entry(name, b'0', "", b"pwn");
        let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
        assert_eq!(err.code(), "unsafe_path", "name {name:?} was not rejected");
    }
}

#[test]
fn accepts_dot_prefixed_paths() {
    let temp = tempdir().unwrap();
    let archive = zstd_tar_entry("./ok.txt", b'0', "", b"ok");
    let dest = temp.path().join("dest");

    let summary = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap();

    assert_eq!(summary.files, 1);
    assert_eq!(fs::read(dest.join("ok.txt")).unwrap(), b"ok");
}

#[test]
fn rejects_links_and_special_entries() {
    let temp = tempdir().unwrap();
    let dest = temp.path().join("dest");

    let cases = [
        ("link", b'2', "/etc/passwd"),
        ("hard", b'1', "target"),
        ("fifo", b'6', ""),
        ("char", b'3', ""),
    ];

    for (name, kind, target) in cases {
        let archive = zstd_tar_entry(name, kind, target, b"");
        let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
        assert_eq!(
            err.code(),
            "unsupported_entry",
            "entry {name:?} kind {kind:?} was not rejected"
        );
        assert!(!dest.join(name).exists());
    }
}

#[test]
fn refuses_to_clobber_existing_output_file() {
    let temp = tempdir().unwrap();
    fs::write(temp.path().join("known.txt"), b"new").unwrap();
    let archive = pack_vec(&[temp.path().join("known.txt")]);

    let dest = temp.path().join("dest");
    fs::create_dir_all(&dest).unwrap();
    fs::write(dest.join("known.txt"), b"original").unwrap();

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();

    assert_eq!(err.code(), "output_exists");
    assert_eq!(fs::read(dest.join("known.txt")).unwrap(), b"original");
}

#[test]
fn refuses_duplicate_entries_without_clobbering() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("dup.txt", b'0', "", b"first"));
    tar.extend(tar_with_entry("dup.txt", b'0', "", b"second"));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);

    let dest = temp.path().join("dest");
    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();

    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[cfg(unix)]
#[test]
fn rejects_symlink_in_output_parent_chain() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let linked_parent = temp.path().join("linked-parent");
    symlink(&outside, &linked_parent).unwrap();
    let dest = linked_parent.join("out");

    let archive = zstd_tar_entry("sub/pwn.txt", b'0', "", b"pwn");
    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();

    assert_eq!(err.code(), "unsafe_destination");
    assert!(!outside.join("out").exists());
}

#[test]
fn enforces_byte_and_entry_limits() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let archive = pack_vec(&[source]);

    let dest = temp.path().join("out");
    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_entries: 100,
            max_total_bytes: 1,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "limit_exceeded");

    let dest = temp.path().join("out2");
    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_entries: 1,
            max_total_bytes: 1 << 30,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "limit_exceeded");
}

#[test]
fn age_roundtrip_over_the_archive_stream() {
    use age::{Decryptor, Encryptor, Identity, Recipient};

    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let archive = pack_vec(&[source]);

    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public();
    let encryptor = Encryptor::with_recipients(std::iter::once(&recipient as &dyn Recipient))
        .expect("one recipient");
    let mut ciphertext = Vec::new();
    let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
    writer.write_all(&archive).unwrap();
    writer.finish().unwrap();

    let decryptor = Decryptor::new(ciphertext.as_slice()).unwrap();
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn Identity))
        .unwrap();
    let mut decrypted = Vec::new();
    reader.read_to_end(&mut decrypted).unwrap();
    assert_eq!(decrypted, archive);

    let dest = temp.path().join("out");
    extract(decrypted.as_slice(), &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(fs::read(dest.join("tree/a.txt")).unwrap(), b"hello\n");
}

#[test]
fn long_paths_roundtrip_through_gnu_long_names() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    let long = "x".repeat(150);
    fs::create_dir_all(source.join(&long)).unwrap();
    fs::write(source.join(&long).join("long.txt"), b"long\n").unwrap();

    let archive = pack_vec(std::slice::from_ref(&source));
    let dest = temp.path().join("out");
    extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap();

    assert_eq!(
        fs::read(dest.join("tree").join(&long).join("long.txt")).unwrap(),
        b"long\n"
    );
}

#[test]
fn rejects_directory_entry_with_data() {
    let temp = tempdir().unwrap();
    let archive = zstd_tar_entry("d", b'5', "", b"x");
    let err = extract(
        archive.as_slice(),
        &temp.path().join("out"),
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), "malformed_entry");
}

#[test]
fn rejects_symlink_destination() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let dest = temp.path().join("dest");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, &dest).unwrap();

        let archive = zstd_tar_entry("pwn.txt", b'0', "", b"pwn");
        let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
        assert_eq!(err.code(), "output_exists");
        assert!(!outside.join("pwn.txt").exists());
    }
}

#[test]
fn age_accepts_the_pack_stream_without_a_plaintext_file() {
    use age::{Decryptor, Encryptor, Identity, Recipient};

    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);

    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public();
    let cipher_path = temp.path().join("archive.tar.zst.age");
    let cipher_file = fs::File::create(&cipher_path).unwrap();
    let encryptor = Encryptor::with_recipients(std::iter::once(&recipient as &dyn Recipient))
        .expect("one recipient");
    let mut writer = encryptor.wrap_output(cipher_file).unwrap();
    pack(&mut writer, std::slice::from_ref(&source)).unwrap();
    writer.finish().unwrap();

    let decryptor = Decryptor::new(fs::File::open(&cipher_path).unwrap()).unwrap();
    let reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn Identity))
        .unwrap();
    let dest = temp.path().join("out");
    extract(reader, &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(fs::read(dest.join("tree/a.txt")).unwrap(), b"hello\n");
}

fn zstd_tar_entry(name: &str, kind: u8, linkname: &str, data: &[u8]) -> Vec<u8> {
    let mut tar = tar_with_entry(name, kind, linkname, data);
    tar.extend([0u8; 1024]);
    zstd(&tar)
}

#[test]
fn truncated_zstd_publishes_nothing() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let mut archive = pack_vec(std::slice::from_ref(&source));
    archive.truncate(archive.len().saturating_sub(4));

    let dest = temp.path().join("out");
    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert!(matches!(err.code(), "io" | "malformed_entry"), "{err}");
    assert!(!dest.exists());
}

#[test]
fn trailing_bytes_after_zstd_frame_publish_nothing() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let mut archive = pack_vec(std::slice::from_ref(&source));
    archive.extend_from_slice(b"trailing");

    let dest = temp.path().join("out");
    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "malformed_entry");
    assert!(!dest.exists());
}

#[test]
fn missing_tar_terminator_publishes_nothing() {
    let temp = tempdir().unwrap();
    let archive = zstd(&tar_with_entry("only.txt", b'0', "", b"only"));
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "malformed_entry");
    assert!(!dest.exists());
}

#[test]
fn oversized_extension_is_bounded_before_allocation() {
    let temp = tempdir().unwrap();
    let mut tar = tar_with_entry("././@LongLink", b'L', "", &vec![b'x'; 4096]);
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_extension_bytes: 1024,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "limit_exceeded");
    assert!(!dest.exists());
}

#[test]
fn unsupported_type_is_rejected_before_its_data_is_read() {
    let temp = tempdir().unwrap();
    let mut tar = raw_header("huge", b'S', "", 4 * 1024 * 1024 * 1024).to_vec();
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "unsupported_entry");
    assert!(!dest.exists());
}

#[test]
fn metadata_and_depth_budgets_publish_nothing() {
    let temp = tempdir().unwrap();
    let archive = zstd(&{
        let mut tar = tar_with_entry("deep/leaf.txt", b'0', "", b"x");
        tar.extend([0u8; 1024]);
        tar
    });

    let dest = temp.path().join("out-meta");
    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_metadata_bytes: 100,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "limit_exceeded");
    assert!(!dest.exists());

    let dest = temp.path().join("out-depth");
    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_path_depth: 1,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "limit_exceeded");
    assert!(!dest.exists());
}

#[cfg(unix)]
#[test]
fn extracted_modes_are_private_not_archive_selected() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let archive = pack_vec(std::slice::from_ref(&source));

    let dest = temp.path().join("out");
    extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap();

    let file_mode = fs::metadata(dest.join("tree/a.txt"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let dir_mode = fs::metadata(dest.join("tree"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o600);
    assert_eq!(dir_mode, 0o700);
}

#[test]
fn untrusted_path_text_is_escaped_in_errors() {
    let temp = tempdir().unwrap();
    let archive = zstd_tar_entry("bad\x1b[31m.txt", b'0', "", b"x");
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "unsafe_path");
    assert!(!err.to_string().contains('\x1b'));
    assert!(!dest.exists());
}

#[test]
fn zstd_window_limit_is_enforced() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let archive = pack_vec(std::slice::from_ref(&source));
    let dest = temp.path().join("out");

    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_window_log: 10,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert!(!dest.exists());
    let _ = err;
}

#[test]
fn large_file_body_streams_through_staging() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    fs::create_dir_all(&source).unwrap();
    let payload = vec![0xAB; 16 * 1024 * 1024];
    fs::write(source.join("large.bin"), &payload).unwrap();
    let archive = pack_vec(std::slice::from_ref(&source));

    let dest = temp.path().join("out");
    extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(fs::read(dest.join("tree/large.bin")).unwrap(), payload);
}

#[cfg(unix)]
#[test]
fn authentication_failure_publishes_nothing() {
    use age::{Decryptor, Encryptor, Identity, Recipient};

    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let archive = pack_vec(std::slice::from_ref(&source));

    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public();
    let encryptor = Encryptor::with_recipients(std::iter::once(&recipient as &dyn Recipient))
        .expect("one recipient");
    let mut ciphertext = Vec::new();
    let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
    writer.write_all(&archive).unwrap();
    writer.finish().unwrap();
    ciphertext.pop();

    let decryptor = Decryptor::new(ciphertext.as_slice()).unwrap();
    let reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn Identity))
        .unwrap();
    let dest = temp.path().join("out");
    let err = extract(reader, &dest, &ExtractOptions::default()).unwrap_err();
    assert!(
        !dest.exists(),
        "destination published despite auth failure: {err}"
    );
}

#[cfg(unix)]
#[test]
fn refuses_a_group_writable_destination_parent() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let parent = temp.path().join("shared");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();

    let archive = zstd_tar_entry("x.txt", b'0', "", b"x");
    let dest = parent.join("out");
    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "unsafe_destination");
    assert!(!dest.exists());
}

#[test]
fn case_only_ancestor_aliases_are_rejected() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("a/x.txt", b'0', "", b"x"));
    tar.extend(tar_with_entry("A/y.txt", b'0', "", b"y"));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[cfg(unix)]
#[test]
fn pack_rejects_case_only_ancestor_aliases() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    fs::create_dir_all(source.join("a")).unwrap();
    fs::create_dir_all(source.join("A")).unwrap();
    fs::write(source.join("a/x.txt"), b"x").unwrap();
    fs::write(source.join("A/y.txt"), b"y").unwrap();

    let mut sink = Vec::new();
    let err = pack(&mut sink, std::slice::from_ref(&source)).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
}

#[test]
fn unicode_normalization_aliases_are_rejected() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("caf\u{e9}.txt", b'0', "", b"nfc"));
    tar.extend(tar_with_entry("cafe\u{301}.txt", b'0', "", b"nfd"));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[test]
fn dot_normalized_aliases_are_rejected() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("./a.txt", b'0', "", b"one"));
    tar.extend(tar_with_entry("a.txt", b'0', "", b"two"));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[test]
fn duplicate_directories_are_rejected() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("d", b'5', "", b""));
    tar.extend(tar_with_entry("d", b'5', "", b""));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[test]
fn case_only_names_are_rejected() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("A.txt", b'0', "", b"a"));
    tar.extend(tar_with_entry("a.txt", b'0', "", b"b"));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[test]
fn pax_size_disagreement_is_rejected() {
    let temp = tempdir().unwrap();
    let pax = pax_record("size", "3");
    let mut tar = Vec::new();
    tar.extend(raw_header("././@PaxHeader", b'x', "", pax.len() as u64));
    tar.extend(&pax);
    tar.extend(vec![0u8; padding_len(pax.len())]);
    tar.extend(raw_header("x.txt", b'0', "", 1));
    tar.extend(b"x");
    tar.extend(vec![0u8; padding_len(1)]);
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "malformed_entry");
    assert!(!dest.exists());
}

#[test]
fn staging_is_cleaned_up_after_late_failure() {
    let temp = tempdir().unwrap();
    let mut archive = pack_vec(&[{
        let source = temp.path().join("tree");
        write_tree(&source);
        source
    }]);
    archive.truncate(archive.len().saturating_sub(4));
    let dest = temp.path().join("out");

    let _ = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();

    assert!(!dest.exists());
    let leftovers = fs::read_dir(temp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".vaelcrypt-stage-")
        })
        .count();
    assert_eq!(leftovers, 0);
}

#[test]
fn refuses_checksum_errors_and_concatenated_zstd_frames() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("file");
    fs::write(&source, b"archive test").unwrap();
    let mut bad_checksum = pack_vec(&[source]);
    let valid = bad_checksum.clone();
    *bad_checksum.last_mut().unwrap() ^= 1;
    let joined = [valid.as_slice(), valid.as_slice()].concat();
    for stream in [bad_checksum, joined] {
        let dest = temp.path().join("out");
        assert!(extract(stream.as_slice(), &dest, &ExtractOptions::default()).is_err());
        assert!(!dest.exists());
        assert_eq!(stages(temp.path()).count(), 0);
    }
}

// Exact EOF is the critical authentication boundary: exhausting the budget
// may only return EOF if the reader itself really has no more ciphertext.
#[test]
fn ciphertext_budget_does_not_forge_eof() {
    use super::InputBudget;
    use std::{
        io::ErrorKind,
        time::{Duration, Instant},
    };

    for (data, should_fail) in [(b"a".as_slice(), false), (b"ab".as_slice(), true)] {
        let mut reader = InputBudget {
            input: data,
            remaining: 1,
            deadline: Instant::now() + Duration::from_secs(60),
            exceeded: false,
        };
        let mut buffer = [0; 8];
        assert_eq!(reader.read(&mut buffer).unwrap(), 1);
        assert_eq!(buffer[0], b'a');
        let result = reader.read(&mut buffer);
        if should_fail {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
            assert!(reader.exceeded);
        } else {
            assert_eq!(result.unwrap(), 0);
            assert!(!reader.exceeded);
        }
    }
}

#[test]
fn enforces_directory_path_and_trailer_limits() {
    let temp = tempdir().unwrap();
    let mut tar = tar_with_entry("a/b/c", b'0', "", b"content");
    tar.extend([0; 1536]);
    let stream = zstd(&tar);
    extract(
        stream.as_slice(),
        &temp.path().join("known-good"),
        &ExtractOptions::default(),
    )
    .unwrap();
    for options in [
        ExtractOptions {
            max_directories: 1,
            ..Default::default()
        },
        ExtractOptions {
            max_path_bytes: 4,
            ..Default::default()
        },
        ExtractOptions {
            max_trailer_bytes: 512,
            ..Default::default()
        },
    ] {
        let dest = temp.path().join("out");
        assert_eq!(
            extract(stream.as_slice(), &dest, &options)
                .unwrap_err()
                .code(),
            "limit_exceeded"
        );
        assert!(!dest.exists());
        assert_eq!(stages(temp.path()).count(), 0);
    }
}

fn stages(parent: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(parent)
        .unwrap()
        .map(Result::unwrap)
        .filter_map(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".vaelcrypt-stage-")
                .then(|| entry.path())
        })
}

#[test]
fn public_archive_requires_late_authentication_and_refuses_last_moment_clobber() {
    use crate::{
        Credentials, Encryption, Error, Identity, NoCallbacks, create_archive, extract_archive,
    };

    let temp = tempdir().unwrap();
    let source = temp.path().join("payload");
    let mut seed = 0x1234_abcd_u32;
    let data: Vec<u8> = (0..1024 * 1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect();
    fs::write(&source, &data).unwrap();
    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public().to_string().parse().unwrap();
    let path = temp.path().join("encrypted.age");
    create_archive(&[source], &path, Encryption::Recipients(&[recipient])).unwrap();
    let secrets = Identity::read(
        age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).as_bytes(),
        NoCallbacks,
    )
    .unwrap();
    let ciphertext = fs::read(path).unwrap();
    assert!(ciphertext.len() > 512 * 1024);
    let destination = temp.path().join("out");

    struct NoRead;
    impl Read for NoRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("an invalid destination must be rejected before reading ciphertext")
        }
    }
    let result = extract_archive(
        NoRead,
        &temp.path().join("missing/out"),
        Credentials::Identities(&secrets),
    );
    assert!(matches!(result, Err(Error::ArchiveDestinationIo(err))
        if err.kind() == std::io::ErrorKind::NotFound));
    fs::write(&destination, b"occupied").unwrap();
    let result = extract_archive(NoRead, &destination, Credentials::Identities(&secrets));
    assert!(matches!(result, Err(Error::OutputExists)));
    assert_eq!(fs::read(&destination).unwrap(), b"occupied");
    fs::remove_file(&destination).unwrap();
    assert_eq!(stages(temp.path()).count(), 0);

    struct ObserveEof<'a, F>(&'a [u8], Option<F>);
    impl<F: FnOnce()> Read for ObserveEof<'_, F> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let count = self.0.read(buffer)?;
            if count == 0
                && let Some(action) = self.1.take()
            {
                action();
            }
            Ok(count)
        }
    }
    let observe_stage = || {
        let stage = stages(temp.path())
            .next()
            .expect("plaintext should be privately staged");
        assert!(fs::metadata(stage.join("payload")).unwrap().len() > 128 * 1024);
        assert!(!destination.exists());
    };
    let mut corrupt = ciphertext.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let result = extract_archive(
        ObserveEof(&corrupt, Some(observe_stage)),
        &destination,
        Credentials::Identities(&secrets),
    );
    assert!(matches!(result, Err(Error::ArchiveStream)));
    assert!(!destination.exists());
    assert_eq!(stages(temp.path()).count(), 0);

    // Deliberately move the staging directory as the owning user. Cleanup
    // must report failure to remove the original name without losing the
    // authentication failure; no elevated permissions or timing race needed.
    let moved = temp.path().join("moved-stage");
    let result = extract_archive(
        ObserveEof(
            &corrupt,
            Some(|| {
                observe_stage();
                fs::rename(stages(temp.path()).next().unwrap(), &moved).unwrap();
            }),
        ),
        &destination,
        Credentials::Identities(&secrets),
    );
    assert!(
        matches!(result, Err(Error::ArchiveCleanup { primary, cleanup })
        if matches!(*primary, Error::ArchiveStream)
            && cleanup.kind() == std::io::ErrorKind::NotFound)
    );
    assert!(!destination.exists());
    assert_eq!(fs::read_dir(&moved).unwrap().count(), 0);

    let result = extract_archive(
        ObserveEof(
            &ciphertext,
            Some(|| {
                observe_stage();
                fs::create_dir(&destination).unwrap();
                fs::write(destination.join("keep"), b"untouched").unwrap();
            }),
        ),
        &destination,
        Credentials::Identities(&secrets),
    );
    assert!(matches!(result, Err(Error::OutputExists)));
    assert_eq!(fs::read(destination.join("keep")).unwrap(), b"untouched");
    assert!(!destination.join("payload").exists());
    assert_eq!(stages(temp.path()).count(), 0);
}

#[test]
#[ignore = "writes more than 4 GiB of staging data; run this disk-streaming lane explicitly"]
fn streams_native_archive_larger_than_four_gib() {
    use crate::{
        Credentials, Encryption, Identity, NoCallbacks, ProgressEvent,
        create_archive_with_progress, extract_archive_with_progress,
    };
    use std::io::{Seek, SeekFrom};

    let temp = tempdir().unwrap();
    let source = temp.path().join("large");
    let size = 4 * 1024 * 1024 * 1024 + 513;
    let mut file = fs::File::create(&source).unwrap();
    file.seek(SeekFrom::Start(size - 3)).unwrap();
    file.write_all(b"end").unwrap();
    drop(file);

    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public().to_string().parse().unwrap();
    let secrets = Identity::read(
        age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).as_bytes(),
        NoCallbacks,
    )
    .unwrap();
    let path = temp.path().join("encrypted.age");
    let mut packed_bytes = 0;
    create_archive_with_progress(
        &[source],
        &path,
        Encryption::Recipients(&[recipient]),
        Some(&mut |event| {
            if let ProgressEvent::Bytes(bytes) = event {
                packed_bytes = bytes;
            }
        }),
    )
    .unwrap();
    assert_eq!(packed_bytes, size);
    let destination = temp.path().join("out");
    let mut extracted_bytes = 0;
    extract_archive_with_progress(
        fs::File::open(path).unwrap(),
        &destination,
        Credentials::Identities(&secrets),
        Some(&mut |event| {
            if let ProgressEvent::Bytes(bytes) = event {
                extracted_bytes = bytes;
            }
        }),
    )
    .unwrap();
    assert_eq!(extracted_bytes, size);
    let mut restored = fs::File::open(destination.join("large")).unwrap();
    assert_eq!(restored.metadata().unwrap().len(), size);
    let mut marker = [0; 4];
    restored.seek(SeekFrom::End(-4)).unwrap();
    restored.read_exact(&mut marker).unwrap();
    assert_eq!(&marker, b"\0end");
}

/// Build a one-entry tar with raw header bytes. Used only to forge hostile archives that the
/// safe packer would never produce.
fn tar_with_entry(name: &str, kind: u8, linkname: &str, data: &[u8]) -> Vec<u8> {
    let mut tar = Vec::new();
    tar.extend(raw_header(name, kind, linkname, data.len() as u64));
    tar.extend(data);
    let pad = (512 - data.len() % 512) % 512;
    tar.extend(std::iter::repeat_n(0u8, pad));
    tar
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut length = body.len() + 1;
    loop {
        let text = length.to_string();
        let next = text.len() + body.len();
        if next == length {
            return format!("{text}{body}").into_bytes();
        }
        length = next;
    }
}

fn padding_len(size: usize) -> usize {
    (512 - size % 512) % 512
}

fn raw_header(name: &str, kind: u8, linkname: &str, size: u64) -> [u8; 512] {
    assert!(name.len() <= 100);
    assert!(linkname.len() <= 100);
    let mut header = [0u8; 512];

    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_field = format!("{size:011o}\0");
    header[124..136].copy_from_slice(size_field.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = kind;
    header[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let checksum_field = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum_field.as_bytes());
    header
}
