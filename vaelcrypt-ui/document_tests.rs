use super::*;
use crate::model::DocumentAction;

#[test]
fn standard_is_default_and_document_preview_needs_no_private_output() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().canonicalize().unwrap().join("renamed");
    fs::write(
        &source,
        b"vaelcrypt:\x01\x00\x21\x01\0\0\0\0\0\0\0\0\x0atext/plain",
    )
    .unwrap();
    let mut rt = Runtime::new(
        State::default(),
        render,
        (700.0, 1300.0),
        Env::new(true, 1.0),
    );
    rt.state.add_sources(&[source]);
    rt.frame(0.0);
    assert!(rt.state.document_action == DocumentAction::Standard);
    assert!(rt.find("inspect-0").is_none());
    click(&mut rt, "decrypt-mode");
    click(&mut rt, "format-document");
    assert!(rt.state.document_action == DocumentAction::Inspect);
    assert!(rt.find("start").is_none());
    click(&mut rt, "inspect-0");
    let tree = format!("{:?}", rt.accessibility_tree());
    assert!(tree.contains("Declared / unverified"));
    assert!(tree.contains("MIME: text/plain"));
    assert!(tree.contains("1970-01-01T00:00:00Z"));
    if !crate::adapter::PRIVATE_OUTPUT_AVAILABLE {
        assert!(tree.contains("Private recovery is unavailable in this build."));
    }
    click(&mut rt, "format-age");
    assert!(rt.find("inspect-0").is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn export_review_is_fresh_and_obsolete_callbacks_do_not_consume_a_new_review() {
    use rune::TextEdit;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let input = root.join("first.vcrypt");
    let second = root.join("second.vcrypt");
    fs::write(&input, b"first review fixture").unwrap();
    fs::write(&second, b"second review fixture").unwrap();
    let first = age::x25519::Identity::generate().to_public().to_string();
    let second_key = age::x25519::Identity::generate().to_public().to_string();
    let mut state = State::default();
    state.documents.root = Some(root.clone());
    state.documents.native_root = Some(root.clone());
    state.set_mode(Mode::Decrypt);
    state.select_document_action(DocumentAction::ExportAge);
    state.add_sources(&[input]);
    state.recipients = TextEdit::new(&first);
    let mut rt = Runtime::new(state, render, (700.0, 1500.0), Env::new(true, 1.0));
    rt.frame(0.0);
    click(&mut rt, "start");
    assert!(
        rt.state.export_review.is_none(),
        "must not reuse normal recipient text"
    );
    *rt.state.edit_export_recipients() = TextEdit::new(&first);
    click(&mut rt, "start");
    let stale = rt.state.export_review.as_ref().unwrap().id;
    *rt.state.edit_export_recipients() = TextEdit::new(&second_key);
    assert!(rt.state.export_review.is_none());
    click(&mut rt, "start");
    let new = rt.state.export_review.as_ref().unwrap();
    assert_ne!(stale, new.id);
    assert_eq!(new.keys.len(), 1);
    assert_eq!(new.keys[0].as_str(), second_key);
    assert_eq!(new.destination, root.join("first.vcrypt.age"));
    rt.state.confirm_export(stale);
    assert!(rt.state.export_review.is_some());
    rt.state.add_sources(&[second]);
    assert!(rt.state.export_review.is_none());
    assert!(rt.state.export_recipients.text.is_empty());
    assert!(!rt.state.can_start());
    assert!(!root.join("first.vcrypt.age").exists());
}
