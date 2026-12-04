#![cfg(any(target_os = "macos", windows))]

#[cfg(not(feature = "experimental-archive-output"))]
#[test]
fn archive_opt_out_does_not_observe_read_or_validate() {
    use std::io;
    use vaelcrypt_core::{
        Credentials, Error, ZipPasswordDelivery, create_encrypted_zip_report_with_progress,
        extract_archive_with_progress,
    };

    struct NeverRead;
    impl io::Read for NeverRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("disabled backend read ciphertext")
        }
    }
    let fixture = tempfile::tempdir().unwrap();
    let mut progress = |_| panic!("disabled backend called observer");
    let mut handoff = |_: &str| panic!("disabled backend handed off a password");
    for destination in [fixture.path().join("out"), fixture.path().join("..")] {
        assert!(matches!(
            extract_archive_with_progress(
                NeverRead,
                &destination,
                Credentials::Identities(&[]),
                Some(&mut progress)
            ),
            Err(Error::ArchiveUnsupported(_))
        ));
        assert!(matches!(
            create_encrypted_zip_report_with_progress(
                &["source.txt".into()],
                &destination,
                ZipPasswordDelivery::PlaintextHandoff(&mut handoff),
                Some(&mut progress)
            ),
            Err(Error::ZipUnsupported)
        ));
        assert!(matches!(
            create_encrypted_zip_report_with_progress(
                &[],
                &destination,
                ZipPasswordDelivery::Recipients(&[]),
                Some(&mut progress)
            ),
            Err(Error::ZipUnsupported)
        ));
    }
    assert_eq!(fixture.path().read_dir().unwrap().count(), 0);
}

#[cfg(not(feature = "experimental-private-output"))]
#[test]
fn archive_feature_does_not_enable_standalone_plaintext_or_key_generation() {
    use vaelcrypt_core::{Error, KeyKind, generate_identity, write_new_file};

    let fixture = tempfile::tempdir().unwrap();
    let destination = fixture.path().join("out");
    assert!(matches!(
        write_new_file(&destination, |_| panic!(
            "disabled backend called file writer"
        )),
        Err(Error::PrivateOutputUnsupported)
    ));
    assert!(matches!(
        generate_identity(&destination, KeyKind::Age),
        Err(Error::PrivateOutputUnsupported)
    ));
    assert_eq!(fixture.path().read_dir().unwrap().count(), 0);
}
