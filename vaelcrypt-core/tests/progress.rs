use std::fs;
use std::io::{self, Read};

use vaelcrypt_core::{
    Credentials, Encryption, Identity, NoCallbacks, ProgressEvent, Recipient,
    decrypt_with_progress, encrypt_bundle_with_progress, encrypt_with_progress,
};

fn credentials() -> (Recipient, Vec<Identity>) {
    use age::secrecy::ExposeSecret;

    let key = age::x25519::Identity::generate();
    let recipient = key.to_public().to_string().parse().unwrap();
    let identities = Identity::read(key.to_string().expose_secret().as_bytes(), NoCallbacks)
        .expect("generated test identity");
    (recipient, identities)
}

fn assert_payload(events: &[ProgressEvent], setup: &[ProgressEvent], expected: u64) {
    assert_eq!(&events[..setup.len()], setup);
    assert_eq!(events.last(), Some(&ProgressEvent::Finalizing));
    let mut total = 0;
    for event in &events[setup.len()..events.len() - 1] {
        let ProgressEvent::Bytes(bytes) = *event else {
            panic!("unexpected event during payload copy: {event:?}");
        };
        assert!(bytes > total, "cumulative payload must increase");
        total = bytes;
    }
    assert_eq!(total, expected);
}

#[test]
fn file_observers_report_ordered_bytes_for_binary_and_armored_streams() {
    let (recipient, identities) = credentials();
    for (input, armor) in [(vec![], false), (vec![0xe3; 258 * 1024 + 17], true)] {
        let mut ciphertext = Vec::new();
        let mut sealed = Vec::new();
        encrypt_with_progress(
            input.as_slice(),
            &mut ciphertext,
            Encryption::Recipients(std::slice::from_ref(&recipient)),
            armor,
            Some(&mut |event| sealed.push(event)),
        )
        .unwrap();
        assert_payload(
            &sealed,
            &[ProgressEvent::Preparing, ProgressEvent::Streaming],
            input.len() as u64,
        );

        let mut plaintext = Vec::new();
        let mut opened = Vec::new();
        decrypt_with_progress(
            ciphertext.as_slice(),
            &mut plaintext,
            Credentials::Identities(&identities),
            Some(&mut |event| opened.push(event)),
        )
        .unwrap();
        assert_eq!(plaintext, input);
        assert_payload(
            &opened,
            &[
                ProgressEvent::Preparing,
                ProgressEvent::Unlocking,
                ProgressEvent::Streaming,
            ],
            input.len() as u64,
        );
    }
}

#[test]
fn bundle_observer_counts_payload_across_members_not_headers_or_padding() {
    let (recipient, _) = credentials();
    let temp = tempfile::tempdir().unwrap();
    let inputs = [
        temp.path().join("first"),
        temp.path().join("empty"),
        temp.path().join("last"),
    ];
    fs::write(&inputs[0], [1; 1537]).unwrap();
    fs::write(&inputs[1], []).unwrap();
    fs::write(&inputs[2], [2; 17]).unwrap();

    let mut events = Vec::new();
    encrypt_bundle_with_progress(
        &inputs,
        io::sink(),
        Encryption::Recipients(&[recipient]),
        false,
        Some(&mut |event| events.push(event)),
    )
    .unwrap();
    assert_payload(
        &events,
        &[ProgressEvent::Preparing, ProgressEvent::Streaming],
        1554,
    );
}

#[test]
fn source_error_after_bytes_stops_progress_without_finalizing() {
    struct FailsAfterPayload<'a>(&'a [u8]);
    impl Read for FailsAfterPayload<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                Err(io::ErrorKind::ConnectionReset.into())
            } else {
                self.0.read(out)
            }
        }
    }

    let (recipient, _) = credentials();
    let mut events = Vec::new();
    let error = encrypt_with_progress(
        FailsAfterPayload(b"prefix"),
        io::sink(),
        Encryption::Recipients(&[recipient]),
        false,
        Some(&mut |event| events.push(event)),
    )
    .unwrap_err();
    assert!(
        matches!(error, vaelcrypt_core::Error::Io(error) if error.kind() == io::ErrorKind::ConnectionReset)
    );
    assert_eq!(
        &events[..2],
        &[ProgressEvent::Preparing, ProgressEvent::Streaming]
    );
    assert_eq!(events.last(), Some(&ProgressEvent::Bytes(6)));
}
