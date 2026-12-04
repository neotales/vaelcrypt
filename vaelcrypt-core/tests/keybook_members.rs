use vaelcrypt_core::{Error, Keybook, Member, Recipient};

fn recipient() -> Recipient {
    age::x25519::Identity::generate()
        .to_public()
        .to_string()
        .parse()
        .unwrap()
}

#[test]
fn reviewed_removal_unlinks_many_groups_but_not_equivalent_pins_or_approved_keys() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("keybook.sqlite3");
    let mut desktop = Keybook::open(&path).unwrap();
    let mut cli = Keybook::open(&path).unwrap();
    let shared = recipient();
    cli.add_local("alice", &shared).unwrap();
    cli.add_local("independent", &shared).unwrap();
    for name in ["north", "south", "all"] {
        cli.create_group(name).unwrap();
    }
    let alice = Member::Contact("alice".into());
    for group in ["north", "south"] {
        cli.add_members(group, std::slice::from_ref(&alice))
            .unwrap();
    }
    let north = Member::Group("north".into());
    cli.add_members("all", std::slice::from_ref(&north))
        .unwrap();
    let approval = cli
        .resolve_with_sources(&[north.clone(), alice.clone()])
        .unwrap();
    assert_eq!(approval.len(), 1);
    assert_eq!(approval[0].source_indices, [0, 1]);

    let old = desktop.review_remove_contact("alice").unwrap();
    assert_eq!(old.groups(), ["north", "south"]);
    cli.remove_member("south", &alice).unwrap();
    assert!(matches!(
        desktop.remove_reviewed_contact(old),
        Err(Error::StaleContact)
    ));
    assert_eq!(cli.contacts(None).unwrap().len(), 2);
    assert_eq!(cli.group_members("north").unwrap().len(), 1);
    cli.add_members("south", std::slice::from_ref(&alice))
        .unwrap();

    let old = desktop.review_remove_contact("alice").unwrap();
    let current = cli.review_remove_contact("alice").unwrap();
    cli.remove_reviewed_contact(current).unwrap();
    cli.add_local("alice", &shared).unwrap();
    for group in ["north", "south"] {
        cli.add_members(group, std::slice::from_ref(&alice))
            .unwrap();
    }
    assert!(matches!(
        desktop.remove_reviewed_contact(old),
        Err(Error::StaleContact)
    ));
    let confirmed = desktop.review_remove_contact("alice").unwrap();
    assert_eq!(confirmed.name(), "alice");
    assert_eq!(confirmed.keys()[0].as_str(), shared.as_str());
    desktop.remove_reviewed_contact(confirmed).unwrap();
    assert!(
        matches!(cli.group_members("all").unwrap().as_slice(), [Member::Group(name)] if name == "north")
    );
    for group in ["north", "south"] {
        assert!(cli.group_members(group).unwrap().is_empty());
    }
    assert!(matches!(cli.resolve(&[north]), Err(Error::EmptyGroup)));
    let surviving = cli.contacts(None).unwrap();
    assert_eq!(surviving.len(), 1);
    assert_eq!(surviving[0].name, "independent");
    assert_eq!(
        surviving[0].keys[0].as_str(),
        approval[0].recipient.as_str()
    );
}

#[test]
fn inspected_addition_refuses_an_edited_target_and_replaced_contact() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("keybook.sqlite3");
    let desktop = Keybook::open(&path).unwrap();
    let mut cli = Keybook::open(&path).unwrap();
    cli.create_group("team").unwrap();
    let key = recipient();
    cli.add_local("alice", &key).unwrap();
    let proposed = vec![Member::Contact("alice".into())];
    let inspection = desktop.inspect_group("team").unwrap();
    cli.add_members("team", &[Member::Key(key.clone())])
        .unwrap();
    assert!(matches!(
        desktop.review_inspected_addition(&inspection, proposed.clone()),
        Err(Error::StaleGroup)
    ));
    let addition = desktop.review_add_members("team", proposed).unwrap();
    let removal = cli.review_remove_contact("alice").unwrap();
    cli.remove_reviewed_contact(removal).unwrap();
    cli.add_local("alice", &key).unwrap();
    assert!(matches!(
        cli.apply_group_addition(addition),
        Err(Error::StaleContact)
    ));
    assert!(matches!(
        cli.group_members("team").unwrap().as_slice(),
        [Member::Key(_)]
    ));
}

#[test]
fn version_one_pins_inline_keys_and_group_edges_survive_migration() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("keybook.sqlite3");
    let legacy = rusqlite::Connection::open(&path).unwrap();
    let pinned = recipient();
    let inline = recipient();
    legacy
        .execute_batch(
            "PRAGMA application_id = 0x56435259;
             PRAGMA user_version = 1;
             CREATE TABLE contacts (
                 name TEXT PRIMARY KEY, revision INTEGER NOT NULL, pinned_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE pins (
                 contact TEXT NOT NULL REFERENCES contacts(name), key TEXT NOT NULL,
                 kind TEXT NOT NULL, fingerprint TEXT NOT NULL, PRIMARY KEY (contact, key)
             ) STRICT;
             CREATE TABLE groups (name TEXT PRIMARY KEY) STRICT;
         CREATE TABLE members (
             parent TEXT NOT NULL REFERENCES groups(name),
             kind TEXT NOT NULL CHECK (kind IN ('contact','group','key')),
             value TEXT NOT NULL,
             PRIMARY KEY (parent, kind, value)
             ) STRICT;
             INSERT INTO contacts VALUES ('alice', 1, 12345);
             INSERT INTO groups VALUES ('outer'), ('inner');
             INSERT INTO members VALUES ('outer', 'group', 'inner');",
        )
        .unwrap();
    legacy
        .execute(
            "INSERT INTO pins VALUES ('alice', ?1, ?2, ?3)",
            rusqlite::params![
                pinned.as_str(),
                pinned.kind().to_string(),
                pinned.fingerprint()
            ],
        )
        .unwrap();
    legacy
        .execute(
            "INSERT INTO members VALUES ('inner', 'key', ?1)",
            [inline.as_str()],
        )
        .unwrap();
    drop(legacy);
    let mut book = Keybook::open(&path).unwrap();
    let alice = book.contacts(None).unwrap().pop().unwrap();
    assert_eq!(
        (alice.name.as_str(), alice.pinned_at_unix),
        ("alice", 12345)
    );
    assert_eq!(alice.keys[0].as_str(), pinned.as_str());
    assert!(matches!(&book.group_members("inner").unwrap()[..],
        [Member::Key(key)] if key.as_str() == inline.as_str()));
    let outer = book.inspect_group("outer").unwrap();
    assert!(matches!(outer.members(), [Member::Group(name)] if name == "inner"));
    let addition = book
        .review_add_members("outer", vec![Member::Contact("alice".into())])
        .unwrap();
    book.apply_group_addition(addition).unwrap();
    book.delete_group("inner").unwrap();
    assert!(matches!(
        book.delete_inspected_group(&outer),
        Err(Error::StaleGroup)
    ));
    assert!(matches!(&book.group_members("outer").unwrap()[..],
        [Member::Contact(name)] if name == "alice"));
}

#[test]
fn checked_additions_reject_identical_target_or_nested_replacements_atomically() {
    for replacement in ["team", "nested"] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("keybook.sqlite3");
        let desktop = Keybook::open(&path).unwrap();
        let mut cli = Keybook::open(&path).unwrap();
        let inline = Member::Key(recipient());
        let alice = Member::Contact("alice".into());
        let inner = Member::Group("nested".into());
        cli.add_local("alice", &recipient()).unwrap();
        for name in ["team", "nested", "other"] {
            cli.create_group(name).unwrap();
        }
        for group in ["team", "nested"] {
            cli.add_members(group, std::slice::from_ref(&inline))
                .unwrap();
        }
        let members = [alice, Member::Group("other".into()), inner];
        let addition = desktop
            .review_add_members("team", members.to_vec())
            .unwrap();
        cli.delete_group(replacement).unwrap();
        cli.create_group(replacement).unwrap();
        cli.add_members(replacement, std::slice::from_ref(&inline))
            .unwrap();

        // Confirmation uses its own connection, as the desktop worker does.
        let mut writer = Keybook::open(&path).unwrap();
        assert!(matches!(
            writer.apply_group_addition(addition),
            Err(Error::StaleGroup)
        ));
        assert!(matches!(
            &cli.group_members("team").unwrap()[..],
            [Member::Key(_)]
        ));
        assert!(matches!(
            &cli.group_members("nested").unwrap()[..],
            [Member::Key(_)]
        ));

        let mut corrected = desktop
            .review_add_members("team", members.to_vec())
            .unwrap();
        assert!(matches!(corrected.uncheck(2), Some(Member::Group(name)) if name == "nested"));
        cli.delete_group("nested").unwrap();
        cli.create_group("nested").unwrap();
        writer.apply_group_addition(corrected).unwrap();
        let result = cli.group_members("team").unwrap();
        assert_eq!(result.len(), 3);
        assert!(
            result
                .iter()
                .any(|member| matches!(member, Member::Group(name) if name == "other"))
        );
    }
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
