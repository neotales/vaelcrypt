use vaelcrypt_core::{Error, Keybook, Member, Recipient};

#[test]
fn removing_direct_members_leaves_other_paths_and_key_pins_intact() {
    let directory = tempfile::tempdir().unwrap();
    let mut book = Keybook::open(&directory.path().join("keybook.sqlite3")).unwrap();
    let key = || -> Recipient {
        age::x25519::Identity::generate()
            .to_public()
            .to_string()
            .parse()
            .unwrap()
    };
    let alice_key = key();
    let bob_key = key();
    let direct_key = key();
    let alice = Member::Contact("alice".into());
    let bob = Member::Contact("bob".into());
    let nested = Member::Group("nested".into());
    let direct = Member::Key(direct_key.clone());
    book.add_local("alice", &alice_key).unwrap();
    book.add_local("bob", &bob_key).unwrap();
    book.create_group("nested").unwrap();
    book.create_group("team").unwrap();
    book.add_members("nested", std::slice::from_ref(&bob))
        .unwrap();
    book.add_members("team", &[alice.clone(), nested.clone(), direct.clone()])
        .unwrap();
    let team = [Member::Group("team".into())];
    let resolve = |book: &Keybook| {
        book.resolve(&team)
            .unwrap()
            .iter()
            .map(|key| key.as_str().to_owned())
            .collect::<Vec<_>>()
    };
    let mut expected = vec![alice_key.as_str(), bob_key.as_str(), direct_key.as_str()];
    expected.sort_unstable();
    assert_eq!(resolve(&book), expected);
    assert!(matches!(
        book.remove_member("team", &bob),
        Err(Error::NotFound)
    ));
    book.remove_member("team", &alice).unwrap();
    assert!(matches!(
        book.remove_member("team", &alice),
        Err(Error::NotFound)
    ));
    book.remove_member("team", &direct).unwrap();
    assert_eq!(resolve(&book), [bob_key.as_str()]);
    book.remove_member("team", &nested).unwrap();
    assert!(matches!(book.resolve(&team), Err(Error::EmptyGroup)));
    assert_eq!(
        book.resolve(&[nested]).unwrap()[0].as_str(),
        bob_key.as_str()
    );
    assert_eq!(
        book.resolve(&[alice]).unwrap()[0].as_str(),
        alice_key.as_str()
    );
}
