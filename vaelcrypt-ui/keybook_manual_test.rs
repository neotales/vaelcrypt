//! Drives the rendered manual import through real keybook writes, with each
//! worker held independently until the driver has verified the pending view.

use super::{TEST_SIZE, click, render};
use crate::{
    keybook::{BookUpdate, BookWork, TestBookWorker},
    model::State,
};
use rune::{Env, Runtime};
use std::{
    path::Path,
    sync::mpsc::{self, Receiver, Sender},
    time::Duration,
};
use vaelcrypt_core::{Keybook, Recipient};

const DEADLINE: Duration = Duration::from_secs(15);

struct Pending {
    release: Sender<()>,
    completed: Receiver<BookUpdate>,
    stage: &'static str,
}

impl Pending {
    fn receive(&self, rt: &Runtime<State>, budget: Duration) -> Result<BookUpdate, String> {
        self.completed.recv_timeout(budget).map_err(|error| {
            format!(
                "manual keybook / {}: expected worker completion ({error}); \
                 last view: Add enabled={}, Local form enabled={}, catalog loading={}, saving={}",
                self.stage,
                enabled(rt, "book-local"),
                enabled(rt, "book-local-name"),
                rt.state.keybook.catalog_loading,
                rt.state.keybook.busy,
            )
        })
    }

    fn finish(self, rt: &mut Runtime<State>) {
        self.release.send(()).unwrap();
        let update = self
            .receive(rt, DEADLINE)
            .unwrap_or_else(|error| panic!("{error}"));
        rt.update(update);
        rt.settle_all();
        rt.frame(0.0);
    }
}

fn hold(queue: &Receiver<BookWork>, stage: &'static str) -> Pending {
    let work = queue
        .try_recv()
        .unwrap_or_else(|error| panic!("manual keybook / {stage}: no worker submitted ({error})"));
    let (release, gate) = mpsc::channel();
    let (done, completed) = mpsc::channel();
    std::thread::spawn(move || {
        if gate.recv().is_ok() {
            let _ = done.send(work());
        }
    });
    Pending {
        release,
        completed,
        stage,
    }
}

fn enabled(rt: &Runtime<State>, key: &str) -> bool {
    rt.find(key).is_some()
        && rt
            .accessibility_tree()
            .nodes
            .iter()
            .any(|(_, node)| node.author_id() == Some(key) && !node.is_disabled())
}

fn tap(rt: &mut Runtime<State>, key: &str) {
    assert!(enabled(rt, key), "manual keybook: expected enabled {key}");
    click(rt, key);
    rt.settle_all();
    rt.frame(0.0);
}

fn shows(rt: &Runtime<State>, text: &str) -> bool {
    rt.elements()
        .iter()
        .any(|el| !el.exiting && el.text.as_deref().is_some_and(|value| value.contains(text)))
}

fn stored(db: &Path, name: &str) -> Vec<String> {
    Keybook::open(db)
        .unwrap()
        .contacts(Some(name))
        .unwrap()
        .into_iter()
        .filter(|contact| contact.name == name)
        .flat_map(|contact| contact.keys)
        .map(|key| key.as_str().to_owned())
        .collect()
}

fn manual_import(db: &Path, fixtures: [Recipient; 2]) {
    let (pending, queue) = mpsc::channel();
    let mut state = State::default();
    state.keybook.test_worker = Some(TestBookWorker {
        database: db.to_owned(),
        pending,
    });
    let mut rt = Runtime::new(state, render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    tap(&mut rt, "nav-keys");
    let initial = hold(&queue, "initial catalog");
    assert!(rt.find("book-local").is_some());
    assert!(!enabled(&rt, "book-local"));
    assert!(shows(&rt, "Reading local results"));
    // A backend that never completes must not advance the replay. Expire
    // the same deadline path immediately while the worker is still held.
    let timeout = initial.receive(&rt, Duration::ZERO).err().unwrap();
    assert!(timeout.contains("initial catalog: expected worker completion (timed out"));
    assert!(timeout.contains("Add enabled=false"));
    initial.finish(&mut rt);
    assert!(
        rt.state.keybook.catalog_loaded,
        "initial catalog worker must load the fixture keybook"
    );

    for (name, key) in ["offline-age", "offline-ssh"].into_iter().zip(&fixtures) {
        tap(&mut rt, "book-local");
        assert!(
            enabled(&rt, "book-local-name"),
            "expected a fresh Local form for {name}"
        );
        tap(&mut rt, "book-local-name");
        rt.paste(name);
        tap(&mut rt, "book-local-key");
        rt.paste(key.as_str());
        tap(&mut rt, "book-local-review");
        assert!(shows(&rt, &format!("Review public key for {name}")));
        assert!(shows(&rt, &key.fingerprint()));
        assert!(stored(db, name).is_empty(), "review must not save {name}");

        tap(&mut rt, "book-local-save");
        let save = hold(&queue, name);
        assert!(shows(&rt, "Saving the reviewed public key"));
        assert!(!shows(&rt, "Public key saved."));
        assert!(!enabled(&rt, "book-local"));
        assert!(!enabled(&rt, "book-local-name"));
        assert!(stored(db, name).is_empty());
        save.finish(&mut rt);

        let reload = hold(&queue, "catalog reload after save");
        assert!(shows(&rt, "Public key saved."));
        assert!(shows(&rt, "Reading local results"));
        assert!(
            rt.find("book-local-name").is_none(),
            "expected Saved, not the old form"
        );
        assert!(!enabled(&rt, "book-local"));
        assert_eq!(stored(db, name), [key.as_str()]);
        reload.finish(&mut rt);
        assert!(enabled(&rt, "book-local"));
        assert!(shows(&rt, "Public key saved."));
        assert!(rt.find(&format!("saved-{name}")).is_some());
    }
    assert!(queue.try_recv().is_err(), "unexpected additional worker");
    for (name, key) in ["offline-age", "offline-ssh"].into_iter().zip(fixtures) {
        assert_eq!(stored(db, name), [key.as_str()]);
    }
}

#[test]
fn manual_keybook_waits_for_initial_catalog_save_and_reload() {
    let dir = tempfile::tempdir().unwrap();
    // SQLite rejects links in ancestor components, including the macOS temp alias.
    let db = dir.path().canonicalize().unwrap().join("keybook.sqlite3");
    let first = age::x25519::Identity::generate().to_public().to_string();
    let second = age::x25519::Identity::generate().to_public().to_string();
    manual_import(&db, [first.parse().unwrap(), second.parse().unwrap()]);
}

#[test]
#[ignore = "uses the Linux smoke's disposable database and generated public keys"]
fn manual_keybook_smoke_fixtures() {
    let db = std::path::PathBuf::from(std::env::var_os("VAELCRYPT_TEST_SMOKE_KEYBOOK").unwrap());
    let fixture = |var| std::env::var(var).unwrap().trim().parse().unwrap();
    assert!(db.is_file(), "expected an initialized smoke database");
    manual_import(
        &db,
        [
            fixture("VAELCRYPT_TEST_SMOKE_AGE_PUBLIC"),
            fixture("VAELCRYPT_TEST_SMOKE_SSH_PUBLIC"),
        ],
    );
}
