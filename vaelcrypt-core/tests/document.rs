use std::{
    fs,
    io::{self, Cursor, Read},
    path::Path,
};

use age::secrecy::ExposeSecret;
use vaelcrypt_core::{
    Credentials, Encryption, Error, Identity, NoCallbacks, Recipient, SecretString, decrypt,
    encrypt, export_standard_age_file, inspect_document_header, seal_document_file,
};

const HEADER: &[u8; 33] =
    b"vaelcrypt:\x01\x00\x21\x01\x00\x00\x00\x00\x65\x53\xf1\x00\x0atext/plain";
const PREFIX: &[u8] = b"vaelcrypt:bound-document:v1\0\
    \xca\x15\xa8\x58\x0f\xbb\xc0\xcb\x23\x35\x2b\x7e\xe6\xed\x88\x5c\
    \x48\xcc\xaa\xd5\x59\x84\x87\x46\x32\xb3\xa1\x61\xf7\x01\xde\x38";
const AGE: &[u8] = b"age-encryption.org/v1\n";
const OPAQUE: &str = "application/octet-stream";

struct Keys {
    public: [Recipient; 1],
    private: Vec<Identity>,
    stock: age::x25519::Identity,
}

impl Keys {
    fn generate() -> Self {
        let stock = age::x25519::Identity::generate();
        let private = Identity::read(stock.to_string().expose_secret().as_bytes(), NoCallbacks)
            .expect("synthetic identity");
        let public = [stock
            .to_public()
            .to_string()
            .parse()
            .expect("generated recipient")];
        Self {
            public,
            private,
            stock,
        }
    }

    fn seal(&self) -> Encryption<'_> {
        Encryption::Recipients(&self.public)
    }

    fn unlock(&self) -> Credentials<'_> {
        Credentials::Identities(&self.private)
    }
}

fn sealed(input: impl Read, path: &Path, media_type: &str, keys: &Keys) -> Vec<u8> {
    seal_document_file(input, path, media_type, keys.seal(), None).unwrap();
    fs::read(path).unwrap()
}

fn header_len(bytes: &[u8]) -> usize {
    u16::from_be_bytes([bytes[11], bytes[12]]).into()
}

fn bound_fixture(prefix: &[u8], data: &[u8], keys: &Keys, armor: bool) -> Vec<u8> {
    let mut fixture = HEADER.to_vec();
    encrypt(prefix.chain(data), &mut fixture, keys.seal(), armor).unwrap();
    fixture
}

#[test]
fn inspect_reads_only_the_bounded_clear_header_even_with_short_reads() {
    let mut input = ShortReads(HEADER.as_slice().chain(b"not an age body".as_slice()));
    let declared = inspect_document_header(&mut input).unwrap();
    assert_eq!(declared.format_version(), 1);
    assert_eq!(declared.suite_id(), 1);
    assert_eq!(declared.encryption_unix_seconds(), 1_700_000_000);
    assert_eq!(declared.encryption_datetime_utc(), "2023-11-14T22:13:20Z");
    assert_eq!(declared.media_type(), "text/plain");
    let mut remainder = Vec::new();
    input.read_to_end(&mut remainder).unwrap();
    assert_eq!(remainder, b"not an age body");

    let mut max = HEADER[..23].to_vec();
    max[11..13].copy_from_slice(&278u16.to_be_bytes());
    max[14..22].copy_from_slice(&253_402_300_799u64.to_be_bytes());
    max[22] = 255;
    let media = format!("{}/{}", "a".repeat(127), "1".repeat(127));
    max.extend_from_slice(media.as_bytes());
    max.extend_from_slice(b"unread");
    let mut reader = Cursor::new(max);
    let declared = inspect_document_header(&mut reader).unwrap();
    assert_eq!(declared.media_type(), media);
    assert_eq!(declared.encryption_unix_seconds(), 253_402_300_799);
    assert_eq!(declared.encryption_datetime_utc(), "9999-12-31T23:59:59Z");
    assert_eq!(reader.position(), 278);
}

#[test]
fn inspect_rejects_bad_framing_before_unbounded_reads() {
    for (offset, byte) in [
        (0, b'X'),
        (11, 255),
        (12, 25),
        (14, 1),
        (22, 11),
        (23, b'T'),
    ] {
        let mut bytes = *HEADER;
        bytes[offset] = byte;
        let mut reader = Cursor::new(bytes);
        assert!(matches!(
            inspect_document_header(&mut reader),
            Err(Error::DocumentHeader)
        ));
        assert!(reader.position() <= HEADER.len() as u64);
    }
    for offset in [10, 13] {
        let mut bytes = *HEADER;
        bytes[offset] = 2;
        assert!(matches!(
            inspect_document_header(&bytes[..=offset]),
            Err(Error::DocumentUnsupported)
        ));
    }
    for len in 0..HEADER.len() {
        assert!(matches!(
            inspect_document_header(&HEADER[..len]),
            Err(Error::DocumentHeader)
        ));
    }
}

#[test]
fn seal_writes_one_canonical_v1_header_and_an_independent_age_reader_sees_the_binding() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("doc.vcrypt");
    let keys = Keys::generate();
    let before = epoch_seconds();
    let data = b"\0fixture\xff";
    let bytes = sealed(&data[..], &path, "a!#$&^_.+-/z9", &keys);
    let after = epoch_seconds();
    let length = header_len(&bytes);
    let declared = inspect_document_header(&bytes[..]).unwrap();
    assert!((before..=after).contains(&declared.encryption_unix_seconds()));
    assert_eq!(declared.media_type(), "a!#$&^_.+-/z9");
    assert_eq!(&bytes[..10], b"vaelcrypt:");
    assert_eq!(&bytes[10..14], &[1, 0, 36, 1]);
    assert_eq!(&bytes[22..length], b"\x0da!#$&^_.+-/z9");
    assert!(bytes[length..].starts_with(AGE));

    let ages = age::Decryptor::new(&bytes[length..]).unwrap();
    let mut stream = ages
        .decrypt([&keys.stock as &dyn age::Identity].into_iter())
        .unwrap();
    let mut inner = Vec::new();
    stream.read_to_end(&mut inner).unwrap();
    use sha2::{Digest, Sha256};
    let mut expected = b"vaelcrypt:bound-document:v1\0".to_vec();
    expected.extend_from_slice(&Sha256::digest(&bytes[..length]));
    expected.extend_from_slice(data);
    assert_eq!(inner, expected);
}

fn epoch_seconds() -> u64 {
    std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()
}

#[test]
fn rejecting_invalid_media_types_and_failed_seal_leaves_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let absent = dir.path().join("never.vcrypt");
    let keys = Keys::generate();
    for media in [
        "",
        "x/",
        "/x",
        "x/y/z",
        ".x/y",
        "Text/plain",
        "x/y;a=b",
        "x/é",
        "x/y\n",
        "x/y\0",
        &format!("{}/x", "a".repeat(128)),
    ] {
        let error = seal_document_file(io::empty(), &absent, media, keys.seal(), None).unwrap_err();
        assert!(matches!(error, Error::DocumentMediaType));
        assert_eq!(
            error.to_string(),
            "invalid media type; use lowercase type/subtype without parameters"
        );
    }
    let result = seal_document_file(
        b"read before error".as_slice().chain(AlwaysFails),
        &absent,
        OPAQUE,
        keys.seal(),
        None,
    );
    assert!(matches!(result, Err(Error::Io(_))));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

fn cut_after_nonce(wrapper: &[u8]) -> &[u8] {
    let header_end = header_len(wrapper);
    let mut age_input = Cursor::new(&wrapper[header_end..]);
    // The unbuffered constructor consumes exactly the age header and nonce.
    drop(age::Decryptor::new(&mut age_input).unwrap());
    let end = header_end + age_input.position() as usize;
    assert!(end < wrapper.len());
    &wrapper[..end]
}

fn assert_prefix_errors(
    valid: &[u8],
    short: &[u8],
    mut open: impl FnMut(&[u8]) -> vaelcrypt_core::Result<()>,
) {
    let truncated = open(cut_after_nonce(valid)).unwrap_err();
    assert!(matches!(
        &truncated,
        Error::Io(source) if source.kind() == io::ErrorKind::UnexpectedEof
    ));
    let source = std::error::Error::source(&truncated)
        .and_then(|source| source.downcast_ref::<io::Error>())
        .expect("original age stream error must remain the source");
    assert_eq!(source.to_string(), "age file is truncated");
    assert!(matches!(open(short), Err(Error::DocumentBinding)));
}

#[test]
fn export_distinguishes_truncated_ciphertext_from_authenticated_short_binding() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("unpublished.age");
    let keys = Keys::generate();
    let valid = bound_fixture(PREFIX, b"original", &keys, false);
    let short = bound_fixture(&PREFIX[..5], b"", &keys, false);
    assert_prefix_errors(&valid, &short, |input| {
        export_standard_age_file(ShortReads(input), &output, keys.unlock(), keys.seal(), None)
    });
    assert!(matches!(
        export_standard_age_file(
            &valid[..],
            &output,
            keys.unlock(),
            Encryption::Recipients(&[]),
            None
        ),
        Err(Error::NoKeys)
    ));
    assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    export_standard_age_file(&valid[..], &output, keys.unlock(), keys.seal(), None).unwrap();
    let mut original = Vec::new();
    decrypt(
        fs::File::open(output).unwrap(),
        &mut original,
        keys.unlock(),
    )
    .unwrap();
    assert_eq!(original, b"original");
}

#[test]
fn frozen_stock_age_document_can_be_read_and_exported() {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let wire = include_str!("fixtures/document-stock-age-v1.b64");
    let wrapper = STANDARD.decode(wire.lines().collect::<String>()).unwrap();
    assert_eq!(&wrapper[..HEADER.len()], HEADER);
    let declared = inspect_document_header(&wrapper[..]).unwrap();
    assert_eq!(declared.media_type(), "text/plain");
    assert_eq!(declared.encryption_unix_seconds(), 1_700_000_000);

    // Intentionally public fixture seed, not a key anyone should use.
    let hrp = bech32::Hrp::parse("age-secret-key-").unwrap();
    let identity = bech32::encode_upper::<bech32::Bech32>(hrp, &[66; 32]).unwrap();
    let identities = Identity::read(identity.as_bytes(), NoCallbacks).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("standard.age");
    let recipient = Keys::generate();
    export_standard_age_file(
        &wrapper[..],
        &output,
        Credentials::Identities(&identities),
        recipient.seal(),
        None,
    )
    .unwrap();
    let mut original = Vec::new();
    decrypt(
        fs::File::open(output).unwrap(),
        &mut original,
        recipient.unlock(),
    )
    .unwrap();
    assert_eq!(original, b"stock age synthetic fixture\0\xff");
}

#[test]
fn passphrase_seal_and_explicit_passphrase_export_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let document = dir.path().join("document.vcrypt");
    let export = dir.path().join("standard.age");
    let input_secret = || SecretString::from("synthetic test input, not a secret");
    let output_secret = || SecretString::from("different synthetic test input");
    let original = b"passphrase document fixture\0\xff";
    seal_document_file(
        &original[..],
        &document,
        OPAQUE,
        Encryption::Passphrase(input_secret()),
        None,
    )
    .unwrap();
    let input = || fs::File::open(&document).unwrap();
    assert_eq!(
        inspect_document_header(input()).unwrap().media_type(),
        OPAQUE
    );

    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-private-output",
            any(target_os = "macos", windows)
        )
    ))]
    {
        let private = private::fixture();
        let recovered = private.path().join("original");
        vaelcrypt_core::recover_document_file(
            input(),
            &recovered,
            Credentials::Passphrase(input_secret()),
            None,
        )
        .unwrap();
        assert_eq!(fs::read(recovered).unwrap(), original);
    }

    export_standard_age_file(
        input(),
        &export,
        Credentials::Passphrase(input_secret()),
        Encryption::Passphrase(output_secret()),
        None,
    )
    .unwrap();
    let mut bytes = Vec::new();
    assert!(fs::read(&export).unwrap().starts_with(AGE));
    decrypt(
        fs::File::open(&export).unwrap(),
        &mut bytes,
        Credentials::Passphrase(output_secret()),
    )
    .unwrap();
    assert_eq!(bytes, original);
    assert!(
        decrypt(
            fs::File::open(export).unwrap(),
            io::sink(),
            Credentials::Passphrase(input_secret())
        )
        .is_err()
    );
}

#[cfg(all(
    any(target_os = "macos", windows),
    not(feature = "experimental-private-output")
))]
#[test]
fn default_build_disables_recovery_but_not_ciphertext_operations() {
    use vaelcrypt_core::recover_document_file;

    struct NeverRead;
    impl Read for NeverRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("disabled recovery attempted an input read")
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("must-not-exist");
    let keys = Keys::generate();
    assert!(matches!(
        recover_document_file(
            NeverRead,
            &output,
            keys.unlock(),
            Some(&mut |_| panic!("disabled recovery reported progress"))
        ),
        Err(Error::PrivateOutputUnsupported)
    ));
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    let wrapped = sealed(
        b"synthetic".as_slice(),
        &dir.path().join("doc.vcrypt"),
        OPAQUE,
        &keys,
    );
    assert_eq!(
        inspect_document_header(&wrapped[..]).unwrap().media_type(),
        OPAQUE
    );
    export_standard_age_file(&wrapped[..], &output, keys.unlock(), keys.seal(), None).unwrap();
    let mut original = Vec::new();
    decrypt(
        fs::File::open(output).unwrap(),
        &mut original,
        keys.unlock(),
    )
    .unwrap();
    assert_eq!(original, b"synthetic");
}

#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-private-output",
        any(target_os = "macos", windows)
    )
))]
mod private {
    use super::*;
    use std::fs::File;
    use vaelcrypt_core::{ProgressEvent, recover_document_file};

    pub(super) fn fixture() -> tempfile::TempDir {
        let builder = tempfile::Builder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::PermissionsExt;
            let mut builder = builder;
            builder.permissions(fs::Permissions::from_mode(0o700));
            builder
        };
        let root = std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT");
        #[cfg(target_os = "linux")]
        let root = root.unwrap_or_else(|| std::env::home_dir().unwrap().into());
        #[cfg(not(target_os = "linux"))]
        let root =
            root.expect("set VAELCRYPT_TEST_PRIVATE_ROOT to a supported private native fixture");
        builder.tempdir_in(root).unwrap()
    }

    #[test]
    fn recovery_distinguishes_truncated_ciphertext_from_authenticated_short_binding() {
        let directory = fixture();
        let output = directory.path().join("original");
        let keys = Keys::generate();
        let valid = bound_fixture(PREFIX, b"original", &keys, false);
        let short = bound_fixture(&PREFIX[..5], b"", &keys, false);
        assert_prefix_errors(&valid, &short, |input| {
            recover_document_file(ShortReads(input), &output, keys.unlock(), None)
        });
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);
        recover_document_file(&valid[..], &output, keys.unlock(), None).unwrap();
        assert_eq!(fs::read(output).unwrap(), b"original");
    }

    #[test]
    fn wrapper_recovery_and_standard_export_preserve_empty_and_magic_like_originals() {
        let dir = fixture();
        let source = Keys::generate();
        let exported_to = Keys::generate();
        for (index, data) in [b"".as_slice(), PREFIX, b"age-encryption.org/v1\n\x00\xff"]
            .into_iter()
            .enumerate()
        {
            let bytes = bound_fixture(PREFIX, data, &source, false);
            let original = dir.path().join(format!("original-{index}"));
            let exported = dir.path().join(format!("exported-{index}.age"));
            let mut count = 0;
            recover_document_file(
                ShortReads(&bytes[..]),
                &original,
                source.unlock(),
                Some(&mut |event| {
                    if let ProgressEvent::Bytes(bytes) = event {
                        count = bytes;
                    }
                }),
            )
            .unwrap();
            assert_eq!(count, data.len() as u64);
            assert_eq!(fs::read(original).unwrap(), data);
            export_standard_age_file(
                ShortReads(&bytes[..]),
                &exported,
                source.unlock(),
                exported_to.seal(),
                None,
            )
            .unwrap();
            let export = fs::read(exported).unwrap();
            assert!(export.starts_with(AGE));
            assert_ne!(export, bytes[HEADER.len()..]);
            let mut plain = Vec::new();
            decrypt(&export[..], &mut plain, exported_to.unlock()).unwrap();
            assert_eq!(plain, data);
            assert!(decrypt(&export[..], io::sink(), source.unlock()).is_err());
        }
    }

    #[test]
    fn valid_outer_claim_changes_and_header_body_swaps_fail_before_plaintext() {
        let dir = fixture();
        let keys = Keys::generate();
        let body = bound_fixture(PREFIX, b"synthetic document", &keys, false);
        let other = sealed(
            b"other".as_slice(),
            &dir.path().join("other.vcrypt"),
            "image/png",
            &keys,
        );
        let output = dir.path().join("unpublished");
        let exported = dir.path().join("unpublished.age");

        let mut mime = body.clone();
        mime[23] = b'n';
        let mut time = body.clone();
        time[21] ^= 1;
        let mut swap = other[..header_len(&other)].to_vec();
        swap.extend_from_slice(&body[HEADER.len()..]);
        let mut wrong_tag = PREFIX.to_vec();
        wrong_tag[0] ^= 1;
        let wrong_prefix = bound_fixture(&wrong_tag, b"synthetic document", &keys, false);
        let too_short = bound_fixture(&PREFIX[..5], b"", &keys, false);

        for malicious in [mime, time, swap, wrong_prefix, too_short] {
            assert!(inspect_document_header(&malicious[..]).is_ok());
            let mut delivered = false;
            let recovered = recover_document_file(
                &malicious[..],
                &output,
                keys.unlock(),
                Some(&mut |event| {
                    delivered |= matches!(event, ProgressEvent::Bytes(_));
                }),
            );
            assert!(matches!(recovered, Err(Error::DocumentBinding)));
            assert!(!delivered);
            let export = export_standard_age_file(
                &malicious[..],
                &exported,
                keys.unlock(),
                keys.seal(),
                None,
            );
            assert!(matches!(export, Err(Error::DocumentBinding)));
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn no_format_fallback_or_age_armoring_in_the_wrapper() {
        let dir = fixture();
        let output = dir.path().join("unpublished");
        let keys = Keys::generate();
        let valid = bound_fixture(PREFIX, b"any", &keys, false);
        let armor = bound_fixture(PREFIX, b"any", &keys, true);
        let mut future_age = valid.clone();
        future_age[HEADER.len() + AGE.len() - 2] = b'2';
        for bytes in [HEADER.as_slice(), armor.as_slice(), future_age.as_slice()] {
            assert!(matches!(
                recover_document_file(bytes, &output, keys.unlock(), None),
                Err(Error::DocumentAge)
            ));
        }
        assert!(matches!(
            recover_document_file(&valid[HEADER.len()..], &output, keys.unlock(), None),
            Err(Error::DocumentHeader)
        ));
        for index in [10, 13] {
            let mut future = valid.clone();
            future[index] = 2;
            assert!(matches!(
                recover_document_file(&future[..], &output, keys.unlock(), None),
                Err(Error::DocumentUnsupported)
            ));
        }
        assert!(decrypt(&valid[..], io::sink(), keys.unlock()).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn wrapper_still_applies_the_age_header_read_budget() {
        let dir = fixture();
        let output = dir.path().join("unpublished");
        let keys = Keys::generate();
        let mut ciphertext = HEADER.to_vec();
        ciphertext.extend_from_slice(AGE);
        ciphertext.extend_from_slice(b"-> unknown ");
        ciphertext.resize(256 * 1024, b'a');
        let mut input = Cursor::new(ciphertext);
        assert!(matches!(
            recover_document_file(&mut input, &output, keys.unlock(), None),
            Err(Error::Decrypt(_))
        ));
        // The inherited 128 KiB age parser limit plus at most one 8 KiB
        // buffered read-ahead block, not the entire synthetic invalid header.
        assert!(input.position() <= (128 * 1024 + 8 * 1024 + HEADER.len()) as u64);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn late_truncation_tampering_io_failure_and_trailing_ciphertext_never_publish() {
        let dir = fixture();
        let keys = Keys::generate();
        let recovered = dir.path().join("original");
        let exported = dir.path().join("standard.age");
        // Exercise the age final-chunk flag even when the final chunk is full.
        let data = vec![0x5a; 3 * 64 * 1024 - PREFIX.len()];
        let valid = bound_fixture(PREFIX, &data, &keys, false);
        recover_document_file(&valid[..], &recovered, keys.unlock(), None).unwrap();
        assert_eq!(fs::read(&recovered).unwrap(), data);
        fs::remove_file(&recovered).unwrap();

        let mut truncated = valid.clone();
        truncated.pop().unwrap();
        let mut corrupt = valid.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let trailer = [&valid[..], b"\0"].concat();
        let concatenated = [&valid[..], &valid[HEADER.len()..]].concat();
        for bad in [truncated, corrupt, trailer, concatenated] {
            let mut count = 0;
            assert!(
                recover_document_file(
                    &bad[..],
                    &recovered,
                    keys.unlock(),
                    Some(&mut |event| {
                        if let ProgressEvent::Bytes(bytes) = event {
                            count = bytes;
                        }
                    })
                )
                .is_err()
            );
            assert!(
                count > 0,
                "expected failure after authenticated earlier chunks"
            );
            assert!(
                export_standard_age_file(&bad[..], &exported, keys.unlock(), keys.seal(), None)
                    .is_err()
            );
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        }
        assert!(
            recover_document_file(
                valid.as_slice().chain(AlwaysFails),
                &recovered,
                keys.unlock(),
                None
            )
            .is_err()
        );
        assert!(
            export_standard_age_file(
                valid.as_slice().chain(AlwaysFails),
                &exported,
                keys.unlock(),
                keys.seal(),
                None
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn occupied_and_late_colliding_destinations_are_never_overwritten() {
        let dir = fixture();
        let keys = Keys::generate();
        let output = dir.path().join("already-present");
        let original = b"untouched";
        let wrapped = bound_fixture(PREFIX, b"any", &keys, false);
        fs::write(&output, original).unwrap();
        assert!(matches!(
            seal_document_file(io::empty(), &output, OPAQUE, keys.seal(), None),
            Err(Error::OutputExists)
        ));
        assert!(matches!(
            recover_document_file(&wrapped[..], &output, keys.unlock(), None),
            Err(Error::OutputExists)
        ));
        assert!(matches!(
            export_standard_age_file(&wrapped[..], &output, keys.unlock(), keys.seal(), None),
            Err(Error::OutputExists)
        ));

        let collision = dir.path().join("racer");
        for export in [false, true] {
            let observer = &mut |event| {
                if event == ProgressEvent::Finalizing {
                    fs::write(&collision, original).unwrap();
                }
            };
            let result = if export {
                export_standard_age_file(
                    &wrapped[..],
                    &collision,
                    keys.unlock(),
                    keys.seal(),
                    Some(observer),
                )
            } else {
                recover_document_file(&wrapped[..], &collision, keys.unlock(), Some(observer))
            };
            assert!(matches!(result, Err(Error::OutputExists)));
            assert_eq!(fs::read(&collision).unwrap(), original);
            fs::remove_file(&collision).unwrap();
        }
        assert_eq!(fs::read(&output).unwrap(), original);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_destination_symlink_is_not_followed_or_replaced() {
        let dir = fixture();
        let target = dir.path().join("must-not-be-created");
        let link = dir.path().join("symlink");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let keys = Keys::generate();
        let wrapped = bound_fixture(PREFIX, b"any", &keys, false);
        assert!(matches!(
            seal_document_file(io::empty(), &link, OPAQUE, keys.seal(), None),
            Err(Error::OutputExists)
        ));
        assert!(matches!(
            recover_document_file(&wrapped[..], &link, keys.unlock(), None),
            Err(Error::OutputExists)
        ));
        assert!(matches!(
            export_standard_age_file(&wrapped[..], &link, keys.unlock(), keys.seal(), None),
            Err(Error::OutputExists)
        ));
        assert_eq!(fs::read_link(link).unwrap(), target);
        assert!(!target.exists());
    }

    #[test]
    fn large_nonseekable_original_is_streamed_and_counted_without_binding_bytes() {
        stream_round_trip(32 * 1024 * 1024 + 19);
    }

    #[test]
    #[ignore = "release acceptance lane: needs more than 8 GiB of disposable disk"]
    fn multi_gib_nonseekable_original_is_streamed_and_counted_without_binding_bytes() {
        stream_round_trip(4 * 1024 * 1024 * 1024 + 19);
    }

    fn stream_round_trip(size: u64) {
        let dir = fixture();
        let source = dir.path().join("large.vcrypt");
        let destination = dir.path().join("large-original");
        let keys = Keys::generate();
        let mut seal_count = 0;
        seal_document_file(
            Pattern {
                start: 0,
                end: size,
            },
            &source,
            OPAQUE,
            keys.seal(),
            Some(&mut |event| {
                if let ProgressEvent::Bytes(bytes) = event {
                    seal_count = bytes;
                }
            }),
        )
        .unwrap();
        let mut recover_count = 0;
        recover_document_file(
            ReadOnly(File::open(source).unwrap()),
            &destination,
            keys.unlock(),
            Some(&mut |event| {
                if let ProgressEvent::Bytes(bytes) = event {
                    recover_count = bytes;
                }
            }),
        )
        .unwrap();
        assert_eq!((seal_count, recover_count), (size, size));
        let mut expected = Pattern {
            start: 0,
            end: size,
        };
        let mut destination = File::open(destination).unwrap();
        let mut actual = [0; 8192];
        let mut fixture = [0; 8192];
        while expected.start != expected.end {
            let count = expected.read(&mut fixture).unwrap();
            destination.read_exact(&mut actual[..count]).unwrap();
            assert!(actual[..count] == fixture[..count]);
        }
        assert_eq!(destination.read(&mut actual[..1]).unwrap(), 0);
    }

    struct ReadOnly(File);

    impl Read for ReadOnly {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            assert!(buffer.len() <= 128 * 1024);
            self.0.read(buffer)
        }
    }

    struct Pattern {
        start: u64,
        end: u64,
    }

    impl Read for Pattern {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            assert!(buffer.len() <= 128 * 1024);
            let count = (self.end - self.start).min(buffer.len() as u64) as usize;
            for (index, out) in buffer[..count].iter_mut().enumerate() {
                let position = self.start + index as u64;
                *out = (position ^ (position >> 12) ^ (position >> 20)) as u8;
            }
            self.start += count as u64;
            Ok(count)
        }
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn export_sync_failure_after_streaming_does_not_publish() {
    use std::process::Command;
    use vaelcrypt_core::ProgressEvent;

    const PROBE: &str = "VAELCRYPT_DOCUMENT_TEST_SYNC_FAILURE";
    let dir = tempfile::tempdir().unwrap();
    if std::env::var_os(PROBE).is_some() {
        let keys = Keys::generate();
        let original = b"synthetic document";
        let wrapper = bound_fixture(PREFIX, original, &keys, false);
        let output = dir.path().join("unpublished.age");
        let mut count = 0;
        let mut finalizing = false;
        let result = export_standard_age_file(
            &wrapper[..],
            &output,
            keys.unlock(),
            keys.seal(),
            Some(&mut |event| match event {
                ProgressEvent::Bytes(bytes) => count = bytes,
                ProgressEvent::Finalizing => finalizing = true,
                _ => {}
            }),
        );
        assert!(
            matches!(result, Err(Error::Io(error)) if error.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()))
        );
        assert!(finalizing);
        assert_eq!(count, original.len() as u64);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        return;
    }
    let preload = dir.path().join("document-sync.so");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/document-sync.c");
    assert!(
        Command::new("cc")
            .args(["-Wall", "-Wextra", "-Werror", "-shared", "-fPIC"])
            .arg(&source)
            .arg("-o")
            .arg(&preload)
            .status()
            .unwrap()
            .success()
    );
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "export_sync_failure_after_streaming_does_not_publish",
        ])
        .env(PROBE, "1")
        .env("LD_PRELOAD", &preload)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stdout)
    );
    assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
}

#[cfg(target_os = "linux")]
#[test]
fn stock_age_interoperates_with_explicit_export_and_unchanged_standard_modes() {
    use std::process::Command;

    let dir = private::fixture();
    let keys = Keys::generate();
    let identity_path = dir.path().join("synthetic-only-key");
    vaelcrypt_core::write_new_file(&identity_path, |file| {
        use std::io::Write;
        writeln!(file, "{}", keys.stock.to_string().expose_secret())?;
        Ok(())
    })
    .unwrap();
    let data = PREFIX;
    let input = dir.path().join("synthetic");
    fs::write(&input, data).unwrap();
    let age_decrypt = |path: &Path| {
        Command::new("age")
            .arg("-d")
            .arg("-i")
            .arg(&identity_path)
            .arg(path)
            .output()
            .expect("install stock age for Linux interoperability tests")
    };
    let wrapper = dir.path().join("document.vcrypt");
    let wrapped = sealed(data, &wrapper, "text/plain", &keys);
    assert!(!age_decrypt(&wrapper).status.success());

    let recipient = keys.stock.to_public().to_string();
    for armor in [false, true] {
        let ordinary_path = dir.path().join(format!("ordinary-{armor}.age"));
        let mut ordinary = Vec::new();
        encrypt(data, &mut ordinary, keys.seal(), armor).unwrap();
        fs::write(&ordinary_path, &ordinary).unwrap();
        let result = age_decrypt(&ordinary_path);
        assert!(result.status.success());
        assert_eq!(result.stdout, data);

        let mut command = Command::new("age");
        if armor {
            command.arg("-a");
        }
        let from_stock = command
            .arg("-r")
            .arg(&recipient)
            .arg(&input)
            .output()
            .unwrap();
        assert!(from_stock.status.success());
        let mut plain = Vec::new();
        decrypt(&from_stock.stdout[..], &mut plain, keys.unlock()).unwrap();
        assert_eq!(plain, data, "standard decrypt must not strip tag-like data");
    }
    let exported = dir.path().join("export.age");
    export_standard_age_file(&wrapped[..], &exported, keys.unlock(), keys.seal(), None).unwrap();
    let result = age_decrypt(&exported);
    assert!(result.status.success());
    assert_eq!(result.stdout, data);
}

struct AlwaysFails;

impl Read for AlwaysFails {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Other.into())
    }
}

struct ShortReads<R>(R);

impl<R: Read> Read for ShortReads<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let len = buffer.len().min(3);
        self.0.read(&mut buffer[..len])
    }
}
