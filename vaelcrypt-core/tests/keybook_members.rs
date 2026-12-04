use vaelcrypt_core::{Error, Keybook, Member, Recipient};

fn recipient() -> Recipient {
    age::x25519::Identity::generate()
        .to_public()
        .to_string()
        .parse()
        .unwrap()
}

#[test]
fn version_one_group_edges_survive_migration_and_receive_revisions() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("keybook.sqlite3");
    let legacy = rusqlite::Connection::open(&path).unwrap();
    legacy
        .execute_batch(
            "PRAGMA application_id = 0x56435259;
         PRAGMA user_version = 1;
         CREATE TABLE groups (name TEXT PRIMARY KEY) STRICT;
         CREATE TABLE members (
             parent TEXT NOT NULL REFERENCES groups(name),
             kind TEXT NOT NULL CHECK (kind IN ('contact','group','key')),
             value TEXT NOT NULL,
             PRIMARY KEY (parent, kind, value)
         ) STRICT;
         INSERT INTO groups VALUES ('outer'), ('inner');
         INSERT INTO members VALUES ('outer', 'group', 'inner');",
        )
        .unwrap();
    drop(legacy);
    let mut book = Keybook::open(&path).unwrap();
    let outer = book.inspect_group("outer").unwrap();
    assert!(matches!(outer.members(), [Member::Group(name)] if name == "inner"));
    book.delete_group("inner").unwrap();
    assert!(matches!(
        book.delete_inspected_group(&outer),
        Err(Error::StaleGroup)
    ));
    assert!(book.group_members("outer").unwrap().is_empty());
}

#[test]
fn checked_group_writes_refuse_replacements_and_concurrent_membership_changes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("keybook.sqlite3");
    let mut desktop = Keybook::open(&path).unwrap();
    let mut cli = Keybook::open(&path).unwrap();
    let alice = Member::Contact("alice".into());
    let team = Member::Group("team".into());
    cli.add_local("alice", &recipient()).unwrap();
    cli.create_group("team").unwrap();
    cli.create_group("parent").unwrap();
    cli.add_members("team", std::slice::from_ref(&alice))
        .unwrap();

    let old = desktop.inspect_group("team").unwrap();
    cli.delete_group("team").unwrap();
    cli.create_group("team").unwrap();
    cli.add_members("team", std::slice::from_ref(&alice))
        .unwrap();
    assert!(matches!(
        desktop.delete_inspected_group(&old),
        Err(Error::StaleGroup)
    ));
    assert!(matches!(
        desktop.remove_inspected_member(&old, 0),
        Err(Error::StaleGroup)
    ));
    assert_eq!(cli.group_members("team").unwrap().len(), 1);

    let review = desktop.inspect_group("team").unwrap();
    cli.add_members("parent", &[team]).unwrap();
    assert!(matches!(
        desktop.delete_inspected_group(&review),
        Err(Error::StaleGroup)
    ));
    assert_eq!(cli.group_members("parent").unwrap().len(), 1);

    let review = desktop.inspect_group("team").unwrap();
    desktop.remove_inspected_member(&review, 0).unwrap();
    assert!(matches!(
        desktop.delete_inspected_group(&review),
        Err(Error::StaleGroup)
    ));
    desktop
        .delete_inspected_group(&desktop.inspect_group("team").unwrap())
        .unwrap();
    assert!(cli.group_members("parent").unwrap().is_empty());
    assert_eq!(cli.contacts(None).unwrap().len(), 1);
}

#[test]
fn overlapping_selections_attribute_each_distinct_key_only_to_its_sources() {
    let directory = tempfile::tempdir().unwrap();
    let mut book = Keybook::open(&directory.path().join("keybook.sqlite3")).unwrap();
    let shared = recipient();
    let unique = recipient();
    let alice = Member::Contact("alice".into());
    let inner = Member::Group("inner".into());
    let north = Member::Group("north".into());
    let south = Member::Group("south".into());
    book.add_local("alice", &shared).unwrap();
    for name in ["inner", "north", "south"] {
        book.create_group(name).unwrap();
    }
    book.add_members("inner", std::slice::from_ref(&alice))
        .unwrap();
    book.add_members(
        "north",
        &[inner.clone(), alice.clone(), Member::Key(unique.clone())],
    )
    .unwrap();
    book.add_members("south", &[inner]).unwrap();

    let selections = [north, alice, south, Member::Key(unique.clone())];
    let reviewed = book.resolve_with_sources(&selections).unwrap();
    let plain = book.resolve(&selections).unwrap();
    assert_eq!(reviewed.len(), 2);
    assert!(
        reviewed
            .iter()
            .map(|key| key.recipient.as_str())
            .eq(plain.iter().map(Recipient::as_str))
    );
    for key in reviewed {
        if key.recipient.as_str() == shared.as_str() {
            assert_eq!(key.source_indices, [0, 1, 2]);
        } else {
            assert_eq!(key.recipient.as_str(), unique.as_str());
            assert_eq!(key.source_indices, [0, 3]);
        }
    }
}

#[test]
fn removing_direct_members_leaves_other_paths_and_key_pins_intact() {
    let directory = tempfile::tempdir().unwrap();
    let mut book = Keybook::open(&directory.path().join("keybook.sqlite3")).unwrap();
    let alice_key = recipient();
    let bob_key = recipient();
    let direct_key = recipient();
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
