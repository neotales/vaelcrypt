#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-private-output",
        any(target_os = "macos", windows)
    )
))]
use crate::adapter::{self, Job, Operation};
use crate::{
    adapter::{Completion, Failure, Progress},
    model::{Mode, Phase, State},
    view::render,
};
use rune::{
    CloseResponse, Env, FileDialogKind, Key, KeyEvent, Mods, Runtime,
    accesskit::{Role, Toggled},
};
use std::fs;
#[path = "document_tests.rs"]
mod document;
#[path = "keybook_manual_test.rs"]
mod keybook_manual;
#[cfg(target_os = "linux")]
use {
    std::path::Path,
    vaelcrypt_core::{self as core, KeyKind},
};

const TEST_SIZE: (f32, f32) = (700.0, 1000.0);

fn click(rt: &mut Runtime<State>, key: &str) {
    let (x, y) = rt
        .find(key)
        .unwrap_or_else(|| panic!("control not visible: {key}"));
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(0.02);
}

#[test]
fn appearance_applies_and_restores_only_readable_saved_colors() {
    use crate::appearance::Appearance;
    use vaelcrypt_core::appearance::AppearanceFile;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desktop-theme");
    let sender = dir.path().join("sender-recipient");
    fs::write(&sender, b"persistent sender fixture").unwrap();
    fs::write(&path, b"custom #000000 #000000 #000000\n").unwrap();
    let state = || State {
        appearance: Appearance::load(Some(AppearanceFile::at(path.clone()))),
        ..State::default()
    };
    let mut rt = Runtime::new(state(), render, (600.0, 480.0), Env::new(true, 1.25));
    rt.frame(0.0);
    click(&mut rt, "theme");
    let tree = |rt: &Runtime<State>| format!("{:?}", rt.accessibility_tree());
    assert!(tree(&rt).contains("The saved theme has invalid contents. Using Dark"));
    assert_eq!(rt.state.appearance.palette.bg.hex(), "#0b1413ff");
    click(&mut rt, "theme-light");
    assert!(tree(&rt).contains("Active theme: Light"));
    assert_eq!(fs::read(&path).unwrap(), b"light\n");
    assert_eq!(rt.state.appearance.palette.bg.hex(), "#e8eee6ff");
    let replace = |rt: &mut Runtime<State>, key: &str, value: &str| {
        click(rt, key);
        rt.key(KeyEvent {
            key: Key::Command('a'),
            mods: Mods {
                cmd: true,
                ..Mods::default()
            },
        });
        rt.paste(value);
        rt.frame(0.02);
    };
    replace(&mut rt, "theme-bg", "#101030");
    replace(&mut rt, "theme-text", "#111111");
    replace(&mut rt, "theme-accent", "#B4EC9C");
    click(&mut rt, "theme-custom");
    assert!(tree(&rt).contains("4.5:1 contrast"));
    assert_eq!(rt.state.appearance.palette.bg.hex(), "#e8eee6ff");
    assert_eq!(fs::read(&path).unwrap(), b"light\n");
    replace(&mut rt, "theme-text", "#F8F8F8");
    click(&mut rt, "theme-custom");
    assert!(tree(&rt).contains("Active theme: Custom"));
    assert_eq!(rt.state.appearance.palette.bg.hex(), "#101030ff");
    assert_eq!(state().appearance.palette.bg.hex(), "#101030ff");
    assert_eq!(
        fs::read(&path).unwrap(),
        b"custom #101030 #f8f8f8 #b4ec9c\n"
    );
    assert_eq!(fs::read(&sender).unwrap(), b"persistent sender fixture");
    click(&mut rt, "theme-dark");
    assert_eq!(state().appearance.palette.bg.hex(), "#0b1413ff");
}

#[test]
fn appearance_reports_blocked_preference_without_suggesting_replacement() {
    use crate::appearance::Appearance;
    use vaelcrypt_core::appearance::AppearanceFile;

    let config = tempfile::tempdir().unwrap();
    let path = config.path().join("desktop-theme");
    fs::create_dir(&path).unwrap();
    let fixture = path.join("untouched");
    fs::write(&fixture, b"synthetic fixture").unwrap();
    let state = State {
        appearance: Appearance::load(Some(AppearanceFile::at(path))),
        ..State::default()
    };
    let mut rt = Runtime::new(state, render, TEST_SIZE, Env::new(true, 1.25));
    rt.frame(0.0);
    click(&mut rt, "theme");
    let tree = format!("{:?}", rt.accessibility_tree());
    assert!(tree.contains("check desktop-theme and its config directory"));
    assert!(!tree.contains("save a theme to replace it"));
    click(&mut rt, "theme-light");
    let tree = format!("{:?}", rt.accessibility_tree());
    assert!(tree.contains("The previous theme is still active"));
    assert!(tree.contains("check desktop-theme and its config directory"));
    assert_eq!(rt.state.appearance.name(), "Dark");
    assert_eq!(fs::read(fixture).unwrap(), b"synthetic fixture");
}

#[test]
fn appearance_button_exposes_expansion_and_keyboard_selection_is_painted() {
    use crate::appearance::Appearance;
    use rune::accesskit::Action;
    use rune::render::{KIND_GLYPH, KIND_RECT};
    use vaelcrypt_core::appearance::{AppearanceFile, Rgb};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("desktop-theme");
    fs::write(&path, b"custom #000000 #757575 #757575\n").unwrap();
    let state = State {
        appearance: Appearance::load(Some(AppearanceFile::at(path))),
        ..State::default()
    };
    let mut rt = Runtime::new(state, render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    let assert_disclosure = |rt: &Runtime<State>, expanded| {
        let tree = rt.accessibility_tree();
        let (_, button) = tree
            .nodes
            .iter()
            .find(|(_, node)| node.author_id() == Some("theme"))
            .unwrap();
        assert_eq!(button.role(), Role::Button);
        assert_eq!(button.is_expanded(), Some(expanded));
        assert_eq!(button.toggled(), None);
        let panel = tree
            .nodes
            .iter()
            .find(|(_, node)| node.author_id() == Some("appearance-panel"));
        if expanded {
            assert_eq!(button.controls(), &[panel.unwrap().0]);
        } else {
            assert!(panel.is_none());
        }
    };
    assert_disclosure(&rt, false);
    assert!(rt.accessibility_action("theme", Action::Click, None));
    rt.frame(0.02);
    assert_disclosure(&rt, true);
    assert_eq!(rt.state.appearance.palette.field.hex(), "#000000ff");
    assert_eq!(rt.state.appearance.palette.hover.hex(), "#000000ff");
    click(&mut rt, "theme-text");
    let [left, top, width, height] = rt.presented("theme-text").unwrap().0;
    let in_field = |rect: [f32; 4]| {
        rect[0] > left + 3.0
            && rect[0] + rect[2] < left + width
            && rect[1] > top
            && rect[1] + rect[3] < top + height
    };
    let painted_selection = |rt: &Runtime<State>| {
        let accent = rt.state.appearance.palette.accent;
        rt.instances
            .iter()
            .find(|quad| {
                quad.params[1] == KIND_RECT
                    && in_field(quad.rect)
                    && quad.rect[2] > 25.0
                    && [accent.premul(1.0), accent.premul_srgb(1.0)].contains(&quad.fill)
            })
            .map(|quad| quad.rect)
    };
    assert!(painted_selection(&rt).is_none());
    rt.key(KeyEvent {
        key: Key::Command('a'),
        mods: Mods {
            cmd: true,
            ..Mods::default()
        },
    });
    rt.frame(0.02);
    let selection = painted_selection(&rt).expect("Ctrl+A paints a separate highlight");
    assert_eq!(
        rt.state
            .appearance
            .text
            .anchor
            .abs_diff(rt.state.appearance.text.focus),
        7
    );
    assert!(rt.instances.iter().any(|quad| quad.params[1] == KIND_GLYPH
        && in_field(quad.rect)
        && quad.rect[0] >= selection[0] - 2.0
        && quad.rect[0] + quad.rect[2] <= selection[0] + selection[2] + 2.0
        && quad.fill == [1.0; 4]));
    assert!(Rgb([117; 3]).contrast(Rgb([0; 3])) >= 4.5);
    assert!(Rgb([255; 3]).contrast(Rgb([117; 3])) >= 4.5);
    assert!(rt.accessibility_action("theme", Action::Click, None));
    rt.frame(0.02);
    assert_disclosure(&rt, false);
}

#[cfg(target_os = "linux")]
#[test]
fn forge_preview_displays_exact_pin_changes_and_requires_verification() {
    use crate::keybook::{ForgeReview, Tab};
    use vaelcrypt_core::{FetchedKeys, Keybook};

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().canonicalize().unwrap().join("book.sqlite3");
    let old_key = core::generate_identity(&dir.path().join("old"), KeyKind::SshEd25519).unwrap();
    let new_key = core::generate_identity(&dir.path().join("new"), KeyKind::SshEd25519).unwrap();
    let proposal = |key: &core::Recipient| {
        let fetched =
            FetchedKeys::parse("gitlab:alice".parse().unwrap(), key.as_str().as_bytes()).unwrap();
        ForgeReview::prepare(Keybook::open(&db).unwrap(), fetched).unwrap()
    };
    let mut rt = Runtime::new(State::default(), render, TEST_SIZE, Env::new(true, 1.0));
    rt.update(|s, _| {
        s.keybook.open = true;
        s.keybook.tab = Tab::Import;
        s.keybook.forge_review = Some(proposal(&old_key));
    });
    rt.frame(0.0);
    let reader = Keybook::open(&db).unwrap();
    assert!(reader.contacts(None).unwrap().is_empty());
    assert!(
        rt.state
            .keybook
            .forge_review
            .take()
            .unwrap()
            .apply()
            .is_err()
    );
    assert!(reader.contacts(None).unwrap().is_empty());
    rt.update(|s, _| s.keybook.forge_review = Some(proposal(&old_key)));
    rt.frame(0.02);
    let disabled = |rt: &Runtime<State>| {
        rt.accessibility_tree()
            .nodes
            .iter()
            .find(|(_, node)| node.author_id() == Some("book-trust"))
            .unwrap()
            .1
            .is_disabled()
    };
    assert!(disabled(&rt));
    click(&mut rt, "book-verify");
    assert!(!disabled(&rt));
    assert!(reader.contacts(None).unwrap().is_empty());
    // A detached Rune runtime has no AppHandle. Deliver the exact staged
    // command here; the application runs the same command on its worker.
    rt.state
        .keybook
        .forge_review
        .take()
        .unwrap()
        .apply()
        .unwrap();
    assert_eq!(
        reader.contacts(None).unwrap()[0].keys[0].as_str(),
        old_key.as_str()
    );
    rt.update(|s, _| s.keybook.forge_review = Some(proposal(&new_key)));
    rt.frame(0.02);
    let tree = format!("{:?}", rt.accessibility_tree());
    assert!(tree.contains(&format!("Removed · ssh-ed25519 {}", old_key.fingerprint())));
    assert!(tree.contains(&format!("New · ssh-ed25519 {}", new_key.fingerprint())));
    assert!(disabled(&rt));
    click(&mut rt, "book-discard");
    assert_eq!(
        reader.contacts(None).unwrap()[0].keys[0].as_str(),
        old_key.as_str()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn sender_control_reports_missing_or_broken_settings_without_affecting_other_modes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings");
    let key = core::generate_identity(&dir.path().join("explicit"), KeyKind::Age).unwrap();
    let source = dir.path().join("plain");
    fs::write(&source, b"example").unwrap();
    let state = State {
        sender_settings: Ok(core::SenderSettings::at(path.clone())),
        ..State::default()
    };
    let mut rt = Runtime::new(state, render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    rt.update(|s, _| s.add_sources(&[source]));
    rt.frame(0.02);
    click(&mut rt, "key-mode");
    let checked = |rt: &Runtime<State>| {
        let tree = rt.accessibility_tree();
        let node = &tree
            .nodes
            .iter()
            .find(|(_, node)| node.author_id() == Some("include-sender"))
            .unwrap()
            .1;
        assert_eq!(node.role(), Role::CheckBox);
        node.toggled()
    };
    assert_eq!(checked(&rt), Some(Toggled::True));
    assert!(format!("{:?}", rt.accessibility_tree()).contains("No own public key configured"));

    // The settings change after rendering, but the batch resolves them afresh.
    let unexpected = "synthetic-private-material";
    fs::write(&path, unexpected).unwrap();
    rt.update(|s, _| s.recipients = rune::TextEdit::new(key.as_str()));
    rt.frame(0.02);
    click(&mut rt, "start");
    assert!(matches!(rt.state.phase, Phase::Error(msg) if msg.contains("settings are invalid")));
    assert!(!format!("{:?}", rt.accessibility_tree()).contains(unexpected));
    click(&mut rt, "include-sender");
    assert_eq!(checked(&rt), Some(Toggled::False));
    click(&mut rt, "start");
    assert!(matches!(rt.state.phase, Phase::Idle)); // No production AppHandle in this runtime.

    click(&mut rt, "passphrase-mode");
    assert!(rt.find("include-sender").is_none());
    rt.update(|s, _| {
        s.primary = rune::TextEdit::new("test-only").secure();
        s.confirmation = rune::TextEdit::new("test-only").secure();
    });
    rt.frame(0.02);
    click(&mut rt, "start");
    assert!(matches!(rt.state.phase, Phase::Idle));
}

#[cfg(target_os = "linux")]
#[test]
fn sender_added_rotated_or_removed_requires_explicit_acknowledgment() {
    let dir = tempfile::tempdir().unwrap();
    let settings_path = dir.path().join("settings");
    let settings = core::SenderSettings::at(settings_path.clone());
    let make_key = |name| core::generate_identity(&dir.path().join(name), KeyKind::Age).unwrap();
    let explicit = make_key("explicit");
    let first = make_key("first");
    let rotated = make_key("rotated");
    let source = dir.path().join("plain");
    fs::write(&source, b"example").unwrap();
    let state = State {
        sender_settings: Ok(core::SenderSettings::at(settings_path)),
        ..State::default()
    };
    let mut rt = Runtime::new(state, render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    click(&mut rt, "key-mode");
    rt.update(|s, _| {
        s.add_sources(&[source]);
        s.recipients = rune::TextEdit::new(explicit.as_str());
    });
    rt.frame(0.02);
    let tree = |rt: &Runtime<State>| format!("{:?}", rt.accessibility_tree());
    assert!(tree(&rt).contains("No own public key configured"));
    let mut previous = None;
    for replacement in [Some(&first), Some(&rotated), None] {
        if let Some(key) = replacement {
            settings.set(key).unwrap();
            assert!(!tree(&rt).contains(&key.fingerprint()));
        } else {
            settings.clear().unwrap();
        }
        // The Keys page is allowed to display the current on-disk setting.
        // Returning to the queue must not treat this as approval.
        click(&mut rt, "nav-keys");
        click(&mut rt, "keys");
        if let Some(key) = replacement {
            assert!(tree(&rt).contains(&key.fingerprint()));
        }
        click(&mut rt, "nav-queue");
        if let Some(key) = replacement {
            assert!(!tree(&rt).contains(&key.fingerprint()));
        }
        click(&mut rt, "start");
        click(&mut rt, "start");
        assert!(matches!(
            rt.state.phase,
            Phase::Error(message) if message.contains("Choose whether to use it")
        ));
        let shown = tree(&rt);
        let description = |key: Option<&core::Recipient>| {
            key.map(core::Recipient::fingerprint)
                .unwrap_or_else(|| "No own public key configured".into())
        };
        assert!(shown.contains(&format!("Previously shown · {}", description(previous))));
        assert!(shown.contains(&format!("Current setting · {}", description(replacement))));
        if replacement.is_none() {
            // A second external change during review cannot be approved by a
            // control that was showing a different snapshot.
            settings.set(&rotated).unwrap();
            click(&mut rt, "approve-sender-change");
            assert!(rt.state.sender_change.is_some());
            settings.clear().unwrap();
            click(&mut rt, "start");
        }
        assert!(!dir.path().join("plain.age").exists());
        click(&mut rt, "approve-sender-change");
        assert!(rt.state.sender_change.is_none());
        previous = replacement;
    }
    click(&mut rt, "start");
    assert!(matches!(rt.state.phase, Phase::Idle));
    settings.set(&rotated).unwrap();
    click(&mut rt, "start");
    assert!(tree(&rt).contains("Skip automatic sender inclusion"));
    click(&mut rt, "skip-sender-change");
    click(&mut rt, "start");
    assert!(!rt.state.include_sender);
    assert!(matches!(rt.state.phase, Phase::Idle));
}

#[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
#[test]
fn archive_mode_queues_mixed_sources_and_selects_one_destination_without_starting() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("plain");
    let folder = temp.path().join("tree");
    fs::write(&file, b"archive fixture").unwrap();
    fs::create_dir(&folder).unwrap();
    let native = temp.path().join("missing-native-library");
    let mut initial = State::default();
    initial.documents.native_root = Some(native.clone());
    initial.documents.root = Some(native.clone());
    let mut rt = Runtime::new(initial, render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    click(&mut rt, "archive-mode");
    let target = rt.find("source-drop");
    rt.drop_files(vec![file, folder], target);
    rt.frame(0.02);
    assert_eq!(rt.state.pending(), 2);
    assert!(rt.find("add-folder").is_some());
    assert!(rt.find("output-0").is_none());
    assert!(matches!(rt.state.phase, Phase::Idle));
    assert_eq!(
        rt.state.destination(&rt.state.queue[0]),
        rt.state.destination(&rt.state.queue[1])
    );
    assert!(!temp.path().join("archive.tar.zst.age").exists());

    click(&mut rt, "destination");
    assert_eq!(
        rt.file_dialog().map(|(kind, _)| kind),
        Some(FileDialogKind::Save)
    );
    let output = temp.path().join("custom.tar.zst.age");
    rt.resolve_file_dialog(Some(output.clone())).unwrap();
    rt.frame(0.02);
    assert_eq!(rt.state.destination(&rt.state.queue[0]), output);
    assert!(!output.exists());

    click(&mut rt, "nav-documents");
    click(&mut rt, "documents-choose");
    let library = temp.path().join("library");
    fs::create_dir(&library).unwrap();
    rt.resolve_file_dialog(Some(library.clone())).unwrap();
    rt.frame(0.02);
    assert_eq!(rt.state.documents.root.as_ref(), Some(&library));
    click(&mut rt, "documents-default");
    assert_eq!(rt.state.documents.root.as_ref(), Some(&native));
    assert!(!native.exists());
    click(&mut rt, "nav-queue");
    assert_eq!(rt.state.pending(), 2);
    assert_eq!(rt.state.destination(&rt.state.queue[0]), output);
    click(&mut rt, "decrypt-mode");
    assert!(!rt.state.packing());
    assert_ne!(rt.state.destination(&rt.state.queue[0]), output);
    click(&mut rt, "encrypt-mode");
    assert!(rt.state.packing());
    assert_eq!(rt.state.destination(&rt.state.queue[0]), output);
    assert_eq!(fs::read_dir(library).unwrap().count(), 0);
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn portable_rune_controls_follow_its_own_features_not_core_unification() {
    use crate::adapter::{
        ARCHIVE_OUTPUT_AVAILABLE, PRIVATE_OUTPUT_AVAILABLE, VERIFIED_OUTPUT_AVAILABLE,
    };
    let library = cfg!(feature = "experimental-library-output");
    let archives = library && cfg!(feature = "experimental-archive-output");
    let private = library && cfg!(feature = "experimental-private-output");
    assert_eq!(
        (
            VERIFIED_OUTPUT_AVAILABLE,
            ARCHIVE_OUTPUT_AVAILABLE,
            PRIVATE_OUTPUT_AVAILABLE
        ),
        (library, archives, private)
    );
    let mut rt = Runtime::new(State::default(), render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    assert_eq!(rt.find("zip-mode").is_some(), archives);
    click(&mut rt, "archive-mode");
    assert_eq!(rt.find("add-folder").is_some(), library);
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_warning_keeps_original_parent_after_retarget_and_success_until_acknowledged() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("archive.tar.zst.age");
    fs::write(&input, b"synthetic fixture").unwrap();
    let original_parent = temp.path().join("original");
    let retry_parent = temp.path().join("retry");
    let retry = retry_parent.join("out");
    let mut rt = Runtime::new(State::default(), render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    click(&mut rt, "decrypt-mode");
    click(&mut rt, "archive-mode");
    rt.update(|s, _| {
        s.add_sources(&[input]);
        s.record_result(
            vec![0],
            original_parent.join("out"),
            Err(Failure::ArchiveCleanup("synthetic extraction failure")),
        );
    });
    rt.frame(0.02);
    let assert_warning = |rt: &Runtime<State>| {
        let tree = format!("{:?}", rt.accessibility_tree());
        assert!(tree.contains("Staging cleanup also failed"));
        assert!(tree.contains(original_parent.to_str().unwrap()));
        assert_eq!(
            rt.state.cleanup_parents,
            std::slice::from_ref(&original_parent)
        );
    };
    assert_warning(&rt);

    click(&mut rt, "output-0");
    rt.resolve_file_dialog(Some(retry.clone())).unwrap();
    rt.frame(0.02);
    assert_eq!(rt.state.destination(&rt.state.queue[0]), retry);
    assert_warning(&rt);

    rt.update(|s, _| s.record_result(vec![0], retry, Ok(Completion::Saved)));
    rt.frame(0.02);
    assert_eq!(rt.state.pending(), 0);
    assert_warning(&rt);

    click(&mut rt, "cleanup-ack-0");
    assert!(rt.state.cleanup_parents.is_empty());
    assert!(!format!("{:?}", rt.accessibility_tree()).contains("Staging cleanup also failed"));
}

#[cfg(target_os = "linux")]
#[test]
fn keep_waiting_leaves_the_window_open_on_a_new_cleanup_warning() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("archive.tar.zst.age");
    fs::write(&input, b"synthetic fixture").unwrap();
    let original_parent = temp.path().join("original");
    let state = State {
        mode: Mode::Decrypt,
        archive: true,
        ..State::default()
    };
    let mut rt = Runtime::new(state, render, (600.0, 480.0), Env::new(true, 1.25));
    rt.update(|s, tx| {
        s.add_sources(&[input]);
        s.phase = Phase::Working {
            index: 0,
            position: 1,
            total: 1,
            progress: Progress::Saving,
        };
        assert_eq!(s.request_close(tx), CloseResponse::Defer);
    });
    rt.frame(0.0);
    assert!(rt.accessibility_tree().nodes.iter().any(|(_, node)| {
        node.description()
            .is_some_and(|label| label.contains("unless a cleanup warning needs review"))
    }));
    click(&mut rt, "exit-wait");
    assert!(rt.state.closing());
    assert!(rt.find("exit-confirm").is_none());
    assert_eq!(rt.shell_request, None);

    // Deliver the same result and completion callbacks as the worker.
    rt.update(|s, _| {
        s.record_result(
            vec![0],
            original_parent.join("out"),
            Err(Failure::ArchiveCleanup("synthetic extraction failure")),
        );
    });
    rt.update(|s, tx| s.finish_batch(0, 1, tx));
    rt.frame(0.02);
    assert_eq!(rt.shell_request, None);
    assert!(!rt.state.closing());
    assert!(!rt.state.working());
    assert!(rt.find("exit-confirm").is_none());
    let tree = format!("{:?}", rt.accessibility_tree());
    assert!(tree.contains("Staging cleanup also failed"));
    assert!(tree.contains("Original output parent:"));
    assert!(tree.contains(original_parent.to_str().unwrap()));

    click(&mut rt, "cleanup-ack-0");
    assert!(rt.state.cleanup_parents.is_empty());
    assert_eq!(
        rt.shell_request, None,
        "acknowledgment must not resume closing"
    );
    rt.update(|s, tx| assert_eq!(s.request_close(tx), CloseResponse::Close));
}

#[test]
fn published_with_unknown_durability_is_saved_not_retryable_in_the_queue() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("archive.tar.zst.age");
    fs::write(&input, b"synthetic fixture").unwrap();
    for zip_export in [false, true] {
        let destination = temp.path().join("published");
        let mut rt = Runtime::new(State::default(), render, TEST_SIZE, Env::new(true, 1.0));
        rt.update(|s, tx| {
            s.add_sources(std::slice::from_ref(&input));
            s.zip_export = zip_export;
            s.phase = Phase::Working {
                index: 0,
                position: 1,
                total: 1,
                progress: Progress::Saving,
            };
            assert_eq!(s.request_close(tx), CloseResponse::Defer);
            s.record_result(
                vec![0],
                destination.clone(),
                Ok(Completion::DurabilityUnconfirmed),
            );
            s.finish_batch(1, 0, tx);
        });
        rt.frame(0.02);
        assert_eq!(rt.shell_request, None);
        assert!(!rt.state.closing());
        assert_eq!(rt.state.pending(), 0);
        assert_eq!(rt.state.destination(&rt.state.queue[0]), destination);
        let tree = format!("{:?}", rt.accessibility_tree());
        assert!(tree.contains("SAVED WITH WARNING"));
        assert!(tree.contains("do not retry"));
    }
}

#[cfg(all(
    any(target_os = "macos", windows),
    not(feature = "experimental-archive-output")
))]
#[test]
fn default_desktop_tree_adapter_refuses_before_source_or_progress() {
    use crate::adapter::{self, Job, Operation};

    let temp = tempfile::tempdir().unwrap();
    let out = temp.path().join("out");
    assert_eq!(
        adapter::unpack(
            Job {
                source: temp.path().join("missing.age"),
                destination: out.clone(),
                operation: Operation::DecryptPassphrase("unused fixture".into()),
            },
            |_| panic!("disabled extraction reported progress"),
        ),
        Err(Failure::ArchiveUnsupported)
    );
    assert_eq!(
        adapter::pack_zip(&[], &out, Operation::EncryptRecipients(vec![]), |_| {
            panic!("disabled ZIP export reported progress")
        }),
        Err(Failure::ZipUnsupported)
    );
    assert_eq!(temp.path().read_dir().unwrap().count(), 0);
}

#[cfg(all(
    any(target_os = "macos", windows),
    feature = "experimental-archive-output"
))]
#[test]
fn native_desktop_tree_worker_publishes_both_kinds_of_directory() {
    use crate::adapter::{self, Job, Operation};
    use age::secrecy::ExposeSecret;

    let root = std::env::var_os("VAELCRYPT_TEST_PRIVATE_ROOT").expect("configure a native fixture");
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let dir = builder.prefix("native-").tempdir_in(root).unwrap();
    let key = age::x25519::Identity::generate();
    let identity = dir.path().join("identity");
    fs::write(&identity, key.to_string().expose_secret()).unwrap();
    let mode = Operation::EncryptRecipients(vec![key.to_public().to_string().parse().unwrap()]);
    let input = dir.path().join("file.txt");
    let bytes = b"native desktop archive fixture";
    fs::write(&input, bytes).unwrap();
    let inputs = std::slice::from_ref(&input);
    let archive = dir.path().join("archive.age");
    adapter::pack(inputs, &archive, mode.clone(), |_| {}).unwrap();
    let restored = dir.path().join("restored");
    let extraction = adapter::unpack(
        Job {
            source: archive,
            destination: restored.clone(),
            operation: Operation::DecryptIdentity {
                path: identity,
                ssh_passphrase: None,
            },
        },
        |_| {},
    );
    let bundle = dir.path().join("bundle");
    let zip = adapter::pack_zip(inputs, &bundle, mode, |_| {});
    if cfg!(windows) {
        assert_eq!(extraction, Ok(Completion::DurabilityUnconfirmed));
        assert_eq!(zip, Ok(Completion::DurabilityUnconfirmed));
    } else {
        assert_eq!(extraction, Ok(Completion::Saved));
        assert_eq!(zip, Ok(Completion::Saved));
    }
    assert_eq!(fs::read(restored.join("file.txt")).unwrap(), bytes);
    assert!(bundle.join("archive.zip").is_file() && bundle.join("password.age").is_file());
    assert_eq!(dir.path().read_dir().unwrap().count(), 5);
}

#[cfg(target_os = "linux")]
#[test]
fn zip_export_requires_recipients_and_has_no_decrypt_mode() {
    use crate::model::Credential;
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("file.txt");
    let folder = temp.path().join("folder");
    fs::write(&input, b"synthetic fixture").unwrap();
    fs::create_dir(&folder).unwrap();
    let mut rt = Runtime::new(State::default(), render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    click(&mut rt, "zip-mode");
    assert!(rt.state.zip_export);
    assert!(rt.state.credential == Credential::Identity);
    assert!(rt.find("passphrase-mode").is_none());
    assert!(rt.find("add-folder").is_none());
    let target = rt.find("source-drop");
    rt.drop_files(vec![input, folder], target);
    rt.frame(0.02);
    assert_eq!(rt.state.pending(), 1);
    assert_eq!(
        rt.state.archive_destination(),
        rt.state
            .documents
            .root
            .as_ref()
            .unwrap()
            .join("zip-delivery")
    );
    assert!(!temp.path().join("zip-delivery").exists());
    click(&mut rt, "start");
    assert!(matches!(rt.state.phase, Phase::Error(_)));
    click(&mut rt, "destination");
    let explicit = temp.path().join("explicit-delivery");
    rt.resolve_file_dialog(Some(explicit.clone())).unwrap();
    rt.frame(0.04);
    assert_eq!(rt.state.archive_destination(), explicit);
    assert!(!rt.state.defaults_to_library());
    click(&mut rt, "decrypt-mode");
    assert!(!rt.state.zip_export);
    assert!(rt.find("zip-mode").is_none());
    click(&mut rt, "encrypt-mode");
    assert!(rt.state.zip_export);
    assert_eq!(rt.state.archive_destination(), explicit);
    click(&mut rt, "archive-output-reset");
    assert!(rt.state.defaults_to_library());
    assert!(
        rt.state
            .archive_destination()
            .starts_with(rt.state.documents.root.as_ref().unwrap())
    );
    assert!(!explicit.exists());
    click(&mut rt, "decrypt-mode");
    assert!(!rt.state.zip_export);
    assert!(rt.find("zip-mode").is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn missing_native_library_locator_blocks_default_and_explicit_publication() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("plaintext");
    fs::write(&source, b"synthetic fixture").unwrap();
    let mut state = State::default();
    state.documents.root = None;
    state.documents.native_root = None;
    let mut rt = Runtime::new(state, render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    let target = rt.find("source-drop");
    rt.drop_files(vec![source], target);
    rt.frame(0.02);
    assert!(format!("{:?}", rt.accessibility_tree()).contains("Output: choose a destination"));
    click(&mut rt, "start");
    assert!(
        matches!(rt.state.phase, Phase::Error(message) if message.contains("No native Documents path is available"))
    );
    click(&mut rt, "destination");
    let explicit = dir.path().join("explicit-folder");
    fs::create_dir(&explicit).unwrap();
    rt.resolve_file_dialog(Some(explicit.clone())).unwrap();
    rt.frame(0.04);
    assert_eq!(
        rt.state.destination(&rt.state.queue[0]),
        explicit.join("plaintext.age")
    );
    click(&mut rt, "start");
    assert!(
        matches!(rt.state.phase, Phase::Error(message) if message.contains("No native Documents path is available"))
    );
    assert!(!explicit.join("plaintext.age").exists());
    assert!(!dir.path().join("plaintext.age").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn cached_keys_cover_retries_but_not_new_queue_entries() {
    let dir = tempfile::tempdir().unwrap();
    let one = dir.path().join("one");
    let two = dir.path().join("two");
    for path in [&one, &two] {
        fs::write(path, b"fixture").unwrap();
    }
    let key = core::generate_identity(&dir.path().join("key"), KeyKind::Age).unwrap();
    // This exercises retry state, not the layout of long native fixture paths.
    let mut rt = Runtime::new(
        State::default(),
        render,
        (1100.0, 1200.0),
        Env::new(true, 1.0),
    );
    rt.frame(0.0);
    click(&mut rt, "key-mode");
    click(&mut rt, "include-sender");
    rt.update(|s, _| {
        s.add_sources(&[one]);
        s.keybook.open = true;
        s.keybook.selection_review = Some(crate::keybook::SelectionReview {
            choices: vec![crate::keybook::Choice::Contact("alice".into())],
            keys: vec![vaelcrypt_core::ResolvedRecipient {
                recipient: key.clone(),
                source_indices: vec![0],
            }],
        });
    });
    // Let the keybook finish sliding onscreen before hitting the review button.
    for _ in 0..24 {
        rt.frame(0.02);
    }
    click(&mut rt, "book-use-selection");
    assert!(!rt.state.keybook.open, "approval must return to the queue");
    assert!(rt.state.keybook.for_queue.is_some());
    rt.update(|s, _| s.queue[0].result = Some(Err(Failure::Exists)));
    rt.frame(0.02);
    assert!(rt.find("reconfirm-cached").is_none());
    rt.update(|s, _| s.add_sources(&[two]));
    rt.frame(0.02);
    let tree = format!("{:?}", rt.accessibility_tree());
    assert!(tree.contains(&key.fingerprint()));
    click(&mut rt, "start");
    assert!(matches!(rt.state.phase, Phase::Error(msg) if msg.contains("newly queued files")));
    click(&mut rt, "reconfirm-cached");
    click(&mut rt, "start");
    assert!(matches!(rt.state.phase, Phase::Idle));

    // A credential switch must not reuse either cached or pasted recipients
    // after a passphrase is entered, even for the same queued files.
    rt.update(|s, _| s.recipients = rune::TextEdit::new(key.as_str()));
    click(&mut rt, "passphrase-mode");
    assert!(rt.find("recipient").is_none());
    assert!(rt.find("choose-cached").is_none());
    assert!(rt.state.keybook.for_queue.is_none());
    rt.update(|s, _| s.primary = rune::TextEdit::new("synthetic passphrase").secure());
    click(&mut rt, "key-mode");
    assert!(rt.state.primary.text.is_empty());
    assert!(rt.state.recipients.text.is_empty());
    assert!(rt.find("passphrase").is_none());
    click(&mut rt, "start");
    assert!(matches!(rt.state.phase, Phase::Error(msg) if msg.contains("Choose 1–128 distinct")));
}

#[test]
fn narrow_keybook_buttons_fit_and_busy_input_keeps_its_value() {
    use crate::keybook::{Choice, Tab};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().canonicalize().unwrap().join("keybook.sqlite3");
    let mut book = vaelcrypt_core::Keybook::open(&db).unwrap();
    book.create_group("team").unwrap();
    book.create_group("other-team").unwrap();
    book.create_group("engineering").unwrap();
    book.add_local(
        "alice",
        &age::x25519::Identity::generate()
            .to_public()
            .to_string()
            .parse()
            .unwrap(),
    )
    .unwrap();
    for (width, scale) in [(390.0, 1.0), (600.0, 1.5)] {
        let mut state = State::default();
        state.keybook.open = true;
        state.keybook.tab = Tab::Groups;
        state
            .keybook
            .member_selected
            .insert(Choice::Contact("alice".into()));
        state
            .keybook
            .member_selected
            .insert(Choice::Group("engineering".into()));
        state.keybook.group_name = rune::TextEdit::new("team");
        state.keybook.group_detail = Some(book.inspect_group("team").unwrap());
        let mut rt = Runtime::new(state, render, (width, 844.0), Env::new(true, scale));
        rt.frame(0.0);
        let within = |rt: &Runtime<State>, id: &str| {
            assert!(rt.find(id).is_some(), "{id} must be visible");
            let ([x, _, w, _], _) = rt.presented(id).expect("presented control");
            assert!(
                x >= 0.0 && x + w <= width,
                "{id} must fit: {x} + {w} at {width}"
            );
        };
        for id in [
            "app-title",
            "theme",
            "nav-groups",
            "nav-keys",
            "book-group-add",
        ] {
            within(&rt, id);
        }
        within(&rt, "book-group-delete");
        rt.update(|s, _| s.keybook.group_name = rune::TextEdit::new("other-team"));
        rt.frame(0.02);
        assert!(rt.find("book-group-delete").is_none());
        assert!(rt.find("book-group-remove-0").is_none());
        // The headless smoke test drives the asynchronous preparation; this
        // runtime has no application handle, so stage a real core proposal here.
        let members = vec![
            vaelcrypt_core::Member::Contact("alice".into()),
            vaelcrypt_core::Member::Group("engineering".into()),
        ];
        let review = book.review_add_members("other-team", members).unwrap();
        rt.update(|s, _| s.keybook.group_review = Some(review));
        rt.frame(0.02);
        let tree = format!("{:?}", rt.accessibility_tree());
        for name in [
            "Review additions to other-team",
            "Contact · alice",
            "Nested group · engineering",
        ] {
            assert!(tree.contains(name));
        }
        within(&rt, "book-group-apply");
        click(&mut rt, "book-group-uncheck-0");
        let tree = format!("{:?}", rt.accessibility_tree());
        assert!(!tree.contains("Contact · alice"));
        assert!(tree.contains("Nested group · engineering"));
        assert!(
            !rt.state
                .keybook
                .member_selected
                .contains(&Choice::Contact("alice".into()))
        );
        click(&mut rt, "book-group-cancel");
        assert!(rt.find("book-group-apply").is_none());
        rt.update(|s, _| {
            s.keybook.tab = Tab::Import;
            s.keybook.source = rune::TextEdit::new("gitlab:alice");
            s.keybook.busy = true;
            s.keybook.message = "Fetching public keys for review…";
        });
        rt.frame(0.02);
        let tree = rt.accessibility_tree();
        let source = &tree
            .nodes
            .iter()
            .find(|(_, node)| node.author_id() == Some("book-source"))
            .unwrap()
            .1;
        assert!(source.is_disabled());
        assert_eq!(source.value(), Some("gitlab:alice"));
        assert!(format!("{tree:?}").contains("Fetching public keys for review"));
    }
}

#[test]
fn large_directory_lists_are_independent_and_keyboard_can_reach_the_last_row() {
    use crate::keybook::{ContactEntry, Fingerprint};
    use rune::accesskit::Action;
    let mut rt = Runtime::new(State::default(), render, TEST_SIZE, Env::new(true, 2.0));
    rt.update(|s, _| {
        s.keybook.catalog.groups = (0..1_000).map(|i| format!("group-{i:04}")).collect();
        s.keybook.catalog.contacts = (0..10_000)
            .map(|i| ContactEntry {
                name: format!("saved-{i:04}"),
                fingerprints: vec![Fingerprint {
                    kind: "age-x25519".into(),
                    digest: format!("SHA256:Fixture{i:04}"),
                }],
            })
            .collect();
        s.keybook.catalog_loaded = true;
    });
    rt.frame(0.0);
    click(&mut rt, "nav-groups");
    assert!(rt.find("book-manage-group-0000").is_some());
    assert!(rt.find("book-manage-group-0999").is_none());
    assert!(rt.accessibility_action("book-manage-group-0000", Action::Focus, None));
    rt.key(KeyEvent {
        key: Key::End,
        mods: Mods::default(),
    });
    for _ in 0..30 {
        rt.frame(0.02);
    }
    assert!(rt.find("book-manage-group-0999").is_some());
    rt.key(KeyEvent {
        key: Key::Command('f'),
        mods: Mods {
            cmd: true,
            ..Mods::default()
        },
    });
    rt.paste("GROUP-09?9");
    rt.frame(0.02);
    let tree = |rt: &Runtime<State>| format!("{:?}", rt.accessibility_tree());
    assert!(tree(&rt).contains("10 of 1000"));
    click(&mut rt, "nav-keys");
    assert!(rt.find("saved-saved-0000").is_some());
    assert!(rt.accessibility_action("saved-saved-0000", Action::Focus, None));
    rt.key(KeyEvent {
        key: Key::End,
        mods: Mods::default(),
    });
    for _ in 0..30 {
        rt.frame(0.02);
    }
    assert!(rt.find("saved-saved-9999").is_some());
    click(&mut rt, "saved-key-search");
    rt.paste("SHA256:Fixture9999");
    rt.frame(0.02);
    assert!(tree(&rt).contains("1 of 10000"));
    rt.paste("\\");
    rt.frame(0.02);
    assert!(tree(&rt).contains("Previous results"));
    assert!(tree(&rt).contains("1 of 10000"));
    let rows = rt.accessibility_tree();
    assert!(
        rows.nodes
            .iter()
            .any(|(_, node)| node.author_id() == Some("saved-saved-9999") && node.is_disabled())
    );
    click(&mut rt, "nav-groups");
    assert_eq!(rt.state.keybook.group_search.text, "GROUP-09?9");
    assert!(tree(&rt).contains("10 of 1000"));
    assert!(rt.state.queue.is_empty());
}

#[test]
fn drops_and_browse_only_edit_a_visible_queue() {
    let dir = tempfile::tempdir().unwrap();
    let one = dir.path().join("one.txt");
    let two = dir.path().join("two.txt");
    let three = dir.path().join("three.txt");
    for path in [&one, &two, &three] {
        fs::write(path, b"fixture").unwrap();
    }
    let mut rt = Runtime::new(
        State::default(),
        render,
        TEST_SIZE,
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.frame(0.0);
    let target = rt.find("source-drop");
    rt.drop_files(vec![one, two.clone(), dir.path().into()], target);
    rt.frame(0.02);
    assert!(matches!(rt.state.phase, Phase::Idle));
    assert_eq!(rt.state.queue.len(), 2);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    assert!(
        rt.state
            .queue_notice
            .as_deref()
            .unwrap()
            .contains("1 unreadable")
    );
    assert!(rt.find("entry-0").is_some());

    click(&mut rt, "browse");
    assert_eq!(
        rt.file_dialog().map(|(kind, _)| kind),
        Some(FileDialogKind::Open)
    );
    assert!(rt.file_dialog_multiple());
    rt.resolve_file_dialog_files(Some(vec![two.clone(), three]))
        .unwrap();
    rt.frame(0.02);
    assert_eq!(rt.state.queue.len(), 3);
    assert!(matches!(rt.state.phase, Phase::Idle));

    click(&mut rt, "remove-0");
    assert_eq!(rt.state.queue[0].source, two);
    click(&mut rt, "decrypt-mode");
    assert!(rt.state.mode == Mode::Decrypt);
    assert_eq!(rt.state.queue.len(), 2);
    #[cfg(target_os = "linux")]
    {
        click(&mut rt, "start");
        assert!(matches!(
            rt.state.phase,
            Phase::Error("Enter a passphrase.")
        ));
    }
    assert_eq!(rt.state.queue.len(), 2);
}

#[test]
fn keyboard_mode_selection_is_exposed_and_close_request_explains_the_wait() {
    let mut rt = Runtime::new(State::default(), render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    click(&mut rt, "encrypt-mode");
    rt.key(KeyEvent {
        key: Key::Right,
        mods: Mods::default(),
    });
    rt.frame(0.02);
    assert!(rt.state.mode == Mode::Decrypt);
    let tree = rt.accessibility_tree();
    let radio = tree
        .nodes
        .iter()
        .find(|(_, node)| node.author_id() == Some("decrypt-mode"))
        .unwrap();
    assert_eq!(radio.1.role(), Role::RadioButton);
    assert_eq!(radio.1.toggled(), Some(Toggled::True));

    rt.update(|s, tx| {
        s.phase = Phase::Working {
            index: 0,
            position: 1,
            total: 2,
            progress: Progress::Preparing,
        };
        assert_eq!(s.request_close(tx), CloseResponse::Defer);
    });
    rt.frame(0.02);
    assert!(rt.state.closing());
    assert!(rt.accessibility_tree().nodes.iter().any(|(_, node)| {
        node.description()
            .is_some_and(|label| label.contains("Remaining files won’t run"))
    }));
    assert!(rt.find("exit-confirm").is_some());
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::default(),
    });
    rt.frame(0.02);
    assert!(rt.find("exit-confirm").is_none());
    assert!(rt.state.closing());
    click(&mut rt, "exit-options");
    click(&mut rt, "exit-wait");
    assert!(rt.find("exit-confirm").is_none());
    assert!(rt.state.closing());
}

#[test]
fn arrow_navigation_keeps_the_selected_area_focused_after_remount() {
    use crate::model::Page;
    let mut rt = Runtime::new(State::default(), render, TEST_SIZE, Env::default());
    rt.frame(0.0);
    click(&mut rt, "nav-queue");
    for target in [Page::Groups, Page::Keys, Page::Documents] {
        rt.key(KeyEvent {
            key: Key::Right,
            mods: Mods::default(),
        });
        rt.frame(0.02);
        assert!(rt.state.page == target);
    }
    rt.key(KeyEvent {
        key: Key::Left,
        mods: Mods::default(),
    });
    rt.frame(0.02);
    assert!(rt.state.page == Page::Keys);
    assert!(rt.state.queue.is_empty());
}

#[test]
fn group_member_picker_keeps_checks_and_find_focuses_its_visible_filter() {
    use crate::{
        keybook::{Choice, ContactEntry, Tab},
        model::Page,
    };
    let fixture = tempfile::tempdir().unwrap();
    let db = fixture.path().canonicalize().unwrap().join("keybook");
    let mut book = vaelcrypt_core::Keybook::open(&db).unwrap();
    book.create_group("team").unwrap();
    let mut rt = Runtime::new(State::default(), render, TEST_SIZE, Env::default());
    rt.update(|s, _| {
        s.keybook.catalog_loaded = true;
        s.keybook.catalog.contacts.push(ContactEntry {
            name: "alice".into(),
            fingerprints: vec![],
        });
        s.keybook.group_name = rune::TextEdit::new("team");
        s.keybook.group_detail = Some(book.inspect_group("team").unwrap());
    });
    rt.frame(0.0);
    click(&mut rt, "nav-groups");
    click(&mut rt, "book-group-add");
    click(&mut rt, "book-contact-alice");
    rt.key(KeyEvent {
        key: Key::Command('f'),
        mods: Mods {
            cmd: true,
            ..Mods::default()
        },
    });
    rt.paste("ali*");
    rt.frame(0.02);
    assert_eq!(rt.state.keybook.member_search.text, "ali*");
    assert!(
        rt.state
            .keybook
            .member_selected
            .contains(&Choice::Contact("alice".into()))
    );
    click(&mut rt, "nav-keys");
    assert!(rt.state.keybook.tab == Tab::Saved);
    click(&mut rt, "nav-groups");
    assert!(rt.state.page == Page::Groups && rt.state.keybook.member_picker);
    assert!(rt.state.keybook.group_review.is_none());
    assert_eq!(rt.state.keybook.member_search.text, "ali*");
    assert!(
        rt.state
            .keybook
            .member_selected
            .contains(&Choice::Contact("alice".into()))
    );
    assert!(rt.find("book-search").is_some());
    click(&mut rt, "book-cancel-picker");
    assert!(rt.state.keybook.member_selected.is_empty());
    assert!(rt.find("book-group-add").is_some());
}

#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-private-output",
        any(target_os = "macos", windows)
    )
))]
#[test]
fn confirmed_force_quit_does_not_wait_for_stalled_private_output() {
    use std::{
        io::Write,
        process::{Command, Stdio},
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    const DIRECTORY: &str = "VAELCRYPT_TEST_FORCE_QUIT_DIRECTORY";
    const OPERATION: &str = "VAELCRYPT_TEST_FORCE_QUIT_OPERATION";
    if let Some(directory) = std::env::var_os(DIRECTORY) {
        let directory = std::path::PathBuf::from(directory);
        let destination = directory.join("not-yet-published");
        let (ready, staged) = mpsc::sync_channel(0);
        thread::spawn(move || {
            vaelcrypt_core::write_new_file(&destination, |output| {
                output.write_all(b"stalled synthetic private output")?;
                ready.send(()).unwrap();
                loop {
                    thread::park();
                }
            })
            .unwrap();
        });
        staged.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            fs::read_dir(&directory).unwrap().count(),
            if cfg!(windows) { 2 } else { 1 }
        );

        let key = std::env::var(OPERATION).unwrap() == "keys";
        let mut state = State {
            mode: Mode::Decrypt,
            ..State::default()
        };
        if key {
            state.keys.open = true;
            state.keys.busy = true;
        } else {
            state.phase = Phase::Working {
                index: 0,
                position: 1,
                total: 2,
                progress: Progress::Saving,
            };
        }
        let mut rt = Runtime::new(state, render, (600.0, 480.0), Env::new(true, 1.25));
        rt.frame(0.0);
        click(&mut rt, "exit-options");
        let warning = if key {
            "Unpublished private keys"
        } else {
            "Unpublished plaintext"
        };
        assert!(rt.accessibility_tree().nodes.iter().any(|(_, node)| {
            node.description().is_some_and(|text| {
                text.contains(warning)
                    && if cfg!(windows) {
                        text.contains("named, owner-only")
                            && text.contains("Metadata handles can delay deletion")
                    } else {
                        text.contains("no temporary filename")
                    }
            })
        }));
        click(&mut rt, "exit-confirm");
        panic!("confirmed force quit returned");
    }

    let dir = tempfile::tempdir().unwrap();
    let committed = dir.path().join("published");
    fs::write(&committed, b"previously saved output").unwrap();
    for operation in ["decrypt", "keys"] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::confirmed_force_quit_does_not_wait_for_stalled_private_output",
                "--nocapture",
            ])
            .env(DIRECTORY, dir.path())
            .env(OPERATION, operation)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("confirmed force quit did not exit with a stalled {operation} worker");
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(1), "{operation}: expected force quit");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_eq!(fs::read(&committed).unwrap(), b"previously saved output");
    }
}

#[test]
fn pending_output_can_be_renamed_without_removing_a_conflicted_entry() {
    let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let one = dir.path().join("one/report.txt");
    let two = dir.path().join("two/report.txt");
    for path in [&one, &two] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"fixture").unwrap();
    }
    let mut initial = State::default();
    initial.add_sources(&[one, two]);
    let folder = dir.path().join("out");
    fs::create_dir(&folder).unwrap();
    initial.queue[0].result = Some(Err(Failure::Exists));
    let mut rt = Runtime::new(initial, render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    click(&mut rt, "destination");
    rt.resolve_file_dialog(Some(folder.clone())).unwrap();
    rt.frame(0.01);
    click(&mut rt, "output-0");
    let (kind, options) = rt.file_dialog().expect("per-file Save dialog");
    assert_eq!(kind, FileDialogKind::Save);
    assert_eq!(options.file_name.as_deref(), Some("report.txt.age"));
    let exact = folder.join("report-from-one.age");
    rt.resolve_file_dialog(Some(exact.clone())).unwrap();
    rt.frame(0.02);
    assert_eq!(rt.state.queue.len(), 2);
    assert_eq!(rt.state.destination(&rt.state.queue[0]), exact);
    assert_eq!(
        rt.state.destination(&rt.state.queue[1]),
        folder.join("report.txt.age")
    );
    click(&mut rt, "decrypt-mode");
    assert!(rt.state.explicit_folder().is_none());
    assert!(rt.state.explicit_entry(&rt.state.queue[0]).is_none());
    click(&mut rt, "encrypt-mode");
    assert_eq!(rt.state.destination(&rt.state.queue[0]), exact);
    assert_eq!(
        rt.state.destination(&rt.state.queue[1]),
        folder.join("report.txt.age")
    );
}

#[cfg(unix)]
#[test]
fn queue_escapes_distinct_paths_and_does_not_prefill_a_rewritten_leaf() {
    let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let first = dir.path().join("first");
    let second = dir.path().join("second");
    fs::write(&first, b"fixture").unwrap();
    fs::write(&second, b"fixture").unwrap();
    let mut state = State::default();
    state.add_sources(&[first, second]);
    let mut rt = Runtime::new(state, render, TEST_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    // Select through the Queue action so long fixture paths cannot clip the
    // control. The neighboring rename test covers clicking the button.
    for (id, leaf) in [(0, "same\tname.age"), (1, "samename.age")] {
        rt.update(|s, tx| s.pick_entry_output(id, tx));
        rt.resolve_file_dialog(Some(dir.path().join(leaf))).unwrap();
        rt.frame(0.02);
    }
    let tree = format!("{:?}", rt.accessibility_tree());
    for name in ["same\\tname.age", "samename.age"] {
        let label = format!("Output: {}/{name}", dir.path().display());
        assert!(
            tree.contains(&label.escape_debug().to_string()),
            "{label} missing from Queue review"
        );
    }
    rt.update(|s, tx| s.pick_entry_output(0, tx));
    assert!(rt.file_dialog().unwrap().1.file_name.is_none());
}

#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-private-output",
        any(target_os = "macos", windows)
    )
))]
#[test]
fn passphrase_round_trip_and_wrong_credential_leave_originals_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("original.txt");
    let encrypted = dir.path().join("ciphertext.age");
    let restored = dir.path().join("restored.txt");
    let body = vec![b'x'; 144_000];
    fs::write(&source, &body).unwrap();
    let phrase = || {
        format!(
            "synthetic fixture {}",
            dir.path().file_name().unwrap().to_string_lossy()
        )
        .into()
    };
    let mut streamed = false;
    adapter::run(Job {
        source: source.clone(), destination: encrypted.clone(), operation: Operation::EncryptPassphrase(phrase()),
    }, |progress| {
        streamed |= matches!(progress, Progress::Streaming { read, total } if read == total && total == body.len() as u64);
    }).unwrap();
    assert!(streamed);
    let unlock = |operation| {
        adapter::run(
            Job {
                source: encrypted.clone(),
                destination: restored.clone(),
                operation,
            },
            |_| {},
        )
    };
    assert_eq!(
        unlock(Operation::DecryptPassphrase("wrong fixture".into())),
        Err(Failure::Unlock)
    );
    assert!(!restored.exists());
    unlock(Operation::DecryptPassphrase(phrase())).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), body);
    assert_eq!(fs::read(&source).unwrap(), body);
    assert_eq!(
        unlock(Operation::DecryptPassphrase(phrase())),
        Err(Failure::Exists)
    );
    assert_eq!(fs::read(&restored).unwrap(), body);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
}

#[cfg(target_os = "linux")]
#[test]
fn generated_identities_stay_private_and_corrupt_stream_is_never_published() {
    for (kind, prefix) in [
        (KeyKind::Age, "age1"),
        (KeyKind::SshEd25519, "ssh-ed25519 "),
    ] {
        identity_output_round_trip(kind, prefix);
    }
}

#[cfg(target_os = "linux")]
fn identity_output_round_trip(kind: KeyKind, public_prefix: &str) {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let identity = dir.path().join("identity.txt");
    let selection = crate::documents::OutputSelection::pin(identity.clone(), false).unwrap();
    let mut state = State::default();
    let absent = Some(dir.path().join("documents"));
    state.documents.native_root = absent.clone();
    state.documents.root = absent;
    let generate = || {
        adapter::generate_checked_identity(
            &identity,
            kind,
            crate::documents::LibraryReview::for_documents(&state.documents),
            &selection,
        )
    };
    let recipient = generate().unwrap();
    assert_eq!(
        fs::metadata(&identity).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(recipient.starts_with(public_prefix));
    assert_eq!(
        adapter::public_recipients(&identity).unwrap().trim(),
        recipient
    );
    assert_eq!(generate(), Err(Failure::Exists));
    let source = dir.path().join("message");
    let encrypted = dir.path().join("message.age");
    let restored = dir.path().join("restored");
    let body = vec![b'y'; 144_000];
    fs::write(&source, &body).unwrap();
    adapter::run(
        Job {
            source,
            destination: encrypted.clone(),
            operation: Operation::EncryptRecipients(vec![recipient.parse().unwrap()]),
        },
        |_| {},
    )
    .unwrap();
    let decrypt = |destination: &Path| {
        adapter::run(
            Job {
                source: encrypted.clone(),
                destination: destination.into(),
                operation: Operation::DecryptIdentity {
                    path: identity.clone(),
                    ssh_passphrase: None,
                },
            },
            |_| {},
        )
    };
    decrypt(&restored).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), body);

    let mut corrupt = fs::read(&encrypted).unwrap();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&encrypted, corrupt).unwrap();
    let corrupt_output = dir.path().join("must-not-exist");
    assert_eq!(decrypt(&corrupt_output), Err(Failure::Stream));
    assert!(!corrupt_output.exists());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
}

#[cfg(target_os = "linux")]
#[test]
fn desktop_decrypts_core_armored_ciphertext_with_locked_ssh_identity() {
    let dir = tempfile::tempdir().unwrap();
    let locked = dir.path().join("locked");
    let status = std::process::Command::new("ssh-keygen")
        .arg("-q")
        .args([
            "-t",
            "ed25519",
            "-a",
            "4",
            "-N",
            "synthetic-test-only",
            "-f",
        ])
        .arg(&locked)
        .status()
        .unwrap();
    assert!(status.success());
    let recipient = adapter::public_recipients(&locked)
        .unwrap()
        .parse()
        .unwrap();
    let own_key = dir.path().join("own");
    let own_recipient = core::generate_identity(&own_key, KeyKind::Age).unwrap();
    let body = b"core armored, desktop unlock";
    let mut bytes = Vec::new();
    core::encrypt(
        &body[..],
        &mut bytes,
        core::Encryption::Recipients(&[recipient, own_recipient]),
        true,
    )
    .unwrap();
    let source = dir.path().join("armored.age");
    let destination = dir.path().join("restored");
    fs::write(&source, &bytes).unwrap();
    let decrypt = |identity, passphrase: Option<&str>, notify: &mut dyn FnMut(Progress)| {
        adapter::run(
            Job {
                source: source.clone(),
                destination: destination.clone(),
                operation: Operation::DecryptIdentity {
                    path: identity,
                    ssh_passphrase: passphrase.map(Into::into),
                },
            },
            notify,
        )
    };
    assert_eq!(
        decrypt(locked.clone(), None, &mut |_| {}),
        Err(Failure::Unlock)
    );
    assert!(!destination.exists());
    let mut final_read = false;
    decrypt(locked, Some("synthetic-test-only"), &mut |p| {
        final_read |= matches!(p, Progress::Streaming { read, total } if read == bytes.len() as u64 && read == total);
    }).unwrap();
    assert!(final_read);
    assert_eq!(fs::read(&destination).unwrap(), body);
    fs::remove_file(&destination).unwrap();
    decrypt(own_key, None, &mut |_| {}).unwrap();
    assert_eq!(fs::read(&destination).unwrap(), body);
}
