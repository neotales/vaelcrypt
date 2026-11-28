use vaelcrypt_core::{Error, Recipient, SenderSettings};

#[test]
fn sender_counts_toward_limit_unless_already_selected() {
    let directory = tempfile::tempdir().unwrap();
    let settings = SenderSettings::at(directory.path().join("sender-recipient"));
    let key = || -> Recipient {
        age::x25519::Identity::generate()
            .to_public()
            .to_string()
            .parse()
            .unwrap()
    };
    let sender = key();
    settings.set(&sender).unwrap();
    assert!(matches!(settings.include(&mut vec![]), Err(Error::NoKeys)));

    let mut recipients: Vec<_> = (0..127).map(|_| key()).collect();
    assert!(settings.include(&mut recipients).unwrap());
    assert_eq!(recipients.len(), 128);
    assert_eq!(recipients[127].as_str(), sender.as_str());
    assert!(settings.include(&mut recipients).unwrap());
    assert_eq!(recipients.len(), 128);

    settings.set(&key()).unwrap();
    assert!(matches!(
        settings.include(&mut recipients),
        Err(Error::Limit)
    ));
    assert_eq!(recipients.len(), 128);
    assert_eq!(recipients[127].as_str(), sender.as_str());
}
