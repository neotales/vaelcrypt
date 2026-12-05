//! The Rune view, using the active desktop palette.

use crate::{
    adapter::{self, Completion, Progress},
    appearance::Palette,
    model::{Credential, DocumentAction, Mode, Page, Phase, SenderStatus, State, display_name},
};
use rune::{
    Color, Cursor, Cx, El, GrowthSpec, Key, ScrollSpec, TextEdit, Tx, col, el, row, text,
    text_input, tok::TextStyle,
};
use std::{path::Path, rc::Rc};

#[path = "documents_view.rs"]
mod documents_view;
#[path = "keybook_view.rs"]
mod keybook_view;

const MICRO: TextStyle = TextStyle::new(11.0, 600.0).mono().tracking(0.9);
const LABEL: TextStyle = TextStyle::new(13.0, 600.0);
const BODY: TextStyle = TextStyle::new(14.0, 400.0);

/// Lay out the queue or key tools without turning credentials into ordinary text nodes.
pub(crate) fn render(s: &State, _: &mut Cx<State>) -> El {
    let p = &s.appearance.palette;
    let enabled = s.editable();
    let is_encrypt = s.mode == Mode::Encrypt;
    let action = if s.document_action == DocumentAction::Seal {
        "Seal .vcrypt queue"
    } else if s.document_action == DocumentAction::Recover {
        "Recover original"
    } else if s.document_action == DocumentAction::ExportAge {
        "Review export keys…"
    } else if s.zip_export {
        "Create encrypted ZIP"
    } else {
        match (is_encrypt, s.archive) {
            (true, false) => "Encrypt queue",
            (false, false) => "Decrypt queue",
            (true, true) => "Create archive",
            (false, true) => "Extract queue",
        }
    };
    let header = row()
        .w_full()
        .flex_wrap()
        .items_center()
        .gap(14.0)
        .child(
            row()
                .grow(1.0)
                .min_w(220.0)
                .items_center()
                .gap(14.0)
                .child(
                    el().size(37.0, 37.0)
                        .radius(11.0)
                        .center()
                        .fill(p.accent)
                        .child(ink("V", TextStyle::new(24.0, 700.0), p.on_accent)),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            ink("Vaelcrypt", TextStyle::new(27.0, 650.0), p.ink).key("app-title"),
                        )
                        .children((s.page == Page::Queue && !s.keybook.open).then(|| {
                            ink(
                                if s.document_action == DocumentAction::Standard {
                                    "LOCAL FILE ENCRYPTION  /  AGE FORMAT"
                                } else {
                                    "LOCAL FILE ENCRYPTION  /  PUBLIC DOCUMENT"
                                },
                                MICRO,
                                p.quiet,
                            )
                            .truncate()
                        })),
                ),
        )
        .child(
            button(
                p,
                "theme",
                "Appearance",
                s.appearance.open,
                enabled,
                State::toggle_appearance,
            )
            .expanded(s.appearance.open)
            .controls("appearance-panel"),
        );
    let page_nav = row()
        .w_full()
        .flex_wrap()
        .gap(8.0)
        .role("radiogroup")
        .label("Main areas")
        .focus_group()
        .children(
            [
                (Page::Queue, format!("Queue ({})", s.pending())),
                (Page::Groups, "Groups".into()),
                (Page::Keys, "Keys".into()),
                (Page::Documents, "Documents".into()),
            ]
            .into_iter()
            .map(|(page, label)| {
                let node = button_node(p, page.control(), label, s.page == page, enabled)
                    .role("radio")
                    .checked(s.page == page)
                    .focus_selected(s.page == page);
                if enabled {
                    node.on_press_tx(move |s: &mut State, tx| s.navigate(page, tx))
                } else {
                    node
                }
            }),
        );

    let page = col()
        .key("vaelcrypt")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .items_center()
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .fill(p.bg);
    let content = col()
        .w_full()
        .max_w(700.0)
        .padding(18.0)
        .gap(10.0)
        .child(header)
        .child(page_nav)
        .children((!s.cleanup_parents.is_empty()).then(|| cleanup_notices(s, p)))
        .children(s.appearance.open.then(|| appearance_panel(s, p)));
    if s.keys.open {
        return window(
            s,
            p,
            page.child(
                content
                    .child(button(
                        p,
                        "identity-back",
                        "Back to saved keys",
                        false,
                        enabled,
                        State::toggle_keys,
                    ))
                    .child(key_tools(s, p)),
            ),
        );
    }
    if s.keybook.open {
        return window(s, p, page.child(content.child(keybook_view::render(s, p))));
    }
    if s.page == Page::Documents {
        return window(
            s,
            p,
            page.child(content.child(documents_view::render(s, p))),
        );
    }

    let mode = row()
        .w_full()
        .flex_wrap()
        .gap(8.0)
        .items_center()
        .justify_between()
        .child(
            row()
                .key("operation-group")
                .focus_group()
                .role("radiogroup")
                .label("Operation")
                .gap(4.0)
                .padding(4.0)
                .radius(11.0)
                .fill(p.field)
                .border(1.0, p.border)
                .child(choice(
                    p,
                    "encrypt-mode",
                    "Encrypt",
                    is_encrypt,
                    enabled,
                    |s, _| s.set_mode(Mode::Encrypt),
                ))
                .child(choice(
                    p,
                    "decrypt-mode",
                    "Decrypt",
                    !is_encrypt,
                    enabled,
                    |s, _| s.set_mode(Mode::Decrypt),
                )),
        )
        .child(
            button(
                p,
                "archive-mode",
                "Archive mode",
                s.archive,
                enabled,
                State::toggle_archive,
            )
            .role("checkbox")
            .checked(s.archive),
        )
        .children((is_encrypt && adapter::ARCHIVE_OUTPUT_AVAILABLE).then(|| {
            button(
                p,
                "zip-mode",
                "ZIP export",
                s.zip_export,
                enabled,
                State::toggle_zip_export,
            )
            .role("checkbox")
            .checked(s.zip_export)
        }))
        .child(ink(
            if is_encrypt {
                "MODE  /  ENCRYPT"
            } else {
                "MODE  /  DECRYPT"
            },
            MICRO,
            p.accent,
        ));
    let source = queue(s, p);
    let credential = credentials(s, p);
    let destination = row()
        .w_full()
        .flex_wrap()
        .padding(15.0)
        .items_center()
        .gap(14.0)
        .radius(13.0)
        .fill(p.surface)
        .border(1.0, p.border)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(ink(
                    if s.zip_export {
                        "03  /  ZIP BUNDLE DIRECTORY"
                    } else if s.packing() {
                        "03  /  ARCHIVE OUTPUT"
                    } else {
                        "03  /  OUTPUT FOLDER"
                    },
                    MICRO,
                    p.accent,
                ))
                .child(
                    ink(
                        if s.defaults_to_library() && s.documents.root.is_none() {
                            "No active Documents location.".into()
                        } else if s.packing() {
                            path_label(&s.archive_destination())
                        } else {
                            s.output_folder()
                                .map(path_label)
                                .unwrap_or_else(|| {
                                    if s.saves_ciphertext() {
                                        "Using entry overrides".into()
                                    } else {
                                        "Beside each source file".into()
                                    }
                                })
                        },
                        BODY,
                        p.ink,
                    )
                    .wrap_anywhere(),
                )
                .children((s.defaults_to_library() || s.documents.native_root.is_none() || !adapter::VERIFIED_OUTPUT_AVAILABLE).then(|| ink(
                    if s.documents.native_root.is_none() {
                        "No native Documents path is available to verify the library boundary. Output is blocked.".into()
                    } else if adapter::VERIFIED_OUTPUT_AVAILABLE {
                        format!("Queue checks Documents when you start. If it’s missing, create it in Documents or choose another output. {}", adapter::LIBRARY_FILESYSTEM)
                    } else {
                        "Verified Queue publication is not enabled in this build.".into()
                    }, BODY, p.quiet,
                ).wrap())),
        )
        .children((!s.packing() && s.explicit_folder().is_some()).then(|| {
            button(
                p,
                "reset-output",
                "Reset",
                false,
                enabled,
                State::reset_output_dir,
            )
        }))
        .child(button(
            p,
            "destination",
            if s.packing() {
                "Archive output…"
            } else {
                "Choose folder…"
            },
            false,
            enabled,
            if s.packing() {
                State::pick_archive_output
            } else {
                State::pick_output_dir
            },
        ))
        .children(
            (s.packing() && (s.explicit_folder().is_some() || s.explicit_archive().is_some())).then(|| {
                button(
                    p,
                    "archive-output-reset",
                    "Reset output",
                    false,
                    enabled,
                    State::reset_output_dir,
                )
            }),
        );

    let controls = row()
        .w_full()
        .items_center()
        .justify_between()
        .gap(12.0)
        .child(
            ink(
                format!(
                    "{} pending or failed. Saved entries are skipped.",
                    s.pending()
                ),
                BODY,
                p.quiet,
            )
            .wrap(),
        )
        .child(button(
            p,
            "start",
            action,
            true,
            s.can_start(),
            State::start,
        ));

    window(s, p, page.child(
        content
            .child(mode)
            .children((!s.archive && !s.zip_export).then(|| document_controls(s, p)))
            .children(s.queue.iter().any(|entry| entry.result.is_some() || s.explicit_entry(entry).is_some()).then(|| {
                ink("Switching operations clears the displayed results, not the saved files. Output choices are remembered for their operation.", BODY, p.quiet).wrap()
            }))
            .child(source)
            .children(s.document_preview.as_ref().map(|(id, preview)| document_preview(s, p, *id, preview)))
            .children((s.document_action != DocumentAction::Inspect).then_some(credential))
            .children((s.document_action != DocumentAction::Inspect).then_some(destination))
            .children((s.document_action == DocumentAction::ExportAge).then(|| export_controls(s, p)))
            .children((s.saves_ciphertext() && adapter::VERIFIED_OUTPUT_AVAILABLE).then(|| ink(
                "Saving encrypted output requires an existing owner-only folder, trusted link-free ancestors, and a portable UTF-8 name.",
                BODY, p.quiet,
            ).wrap()))
            .children(((!s.saves_ciphertext() && s.document_action != DocumentAction::Inspect) || s.packing()).then(|| ink(
                if s.zip_export {
                    "Creates archive.zip and an age-encrypted password.age together under a private parent with stable, link-free ancestors. ZIP metadata is visible and not authenticated by the ZIP. The envelope does not identify the sender. ZIP extraction is not supported."
                } else if s.packing() && cfg!(windows) {
                    "Experimental Windows TAR reads files and folders on trusted local NTFS. Links, reparse points, and writable shared source trees are refused. Save outside the selected folders."
                } else if s.packing() {
                    "Packs pending files and folders into one binary age archive. Keep sources unchanged and save outside the selected folders."
                } else if s.archive && cfg!(target_os = "linux") {
                    "Extraction writes named plaintext staging in the shown output’s parent. Use a private parent (mode 0700) with no symlinks or group/other-writable ancestors. An interruption or cleanup error can leave plaintext behind. Check that parent for owner-only .vaelcrypt-stage-* leftovers once no extraction is running."
                } else if s.archive && adapter::ARCHIVE_OUTPUT_AVAILABLE {
                    "Experimental extraction. Use a private parent on supported local APFS or NTFS, with stable, link-free ancestors. An interruption or cleanup error can leave private plaintext staging behind."
                } else if s.archive {
                    "Archive extraction is disabled in this build."
                } else if !adapter::PRIVATE_OUTPUT_AVAILABLE {
                    "This build cannot securely save decrypted files."
                } else if cfg!(windows) {
                    "Experimental on Windows. Use a trusted folder on local NTFS. Decryption uses a named, owner-only stage. Metadata handles can delay deletion; system or storage failure can leave private staging behind."
                } else if cfg!(target_os = "macos") {
                    "Experimental on macOS. Decryption saves unencrypted files. Use a trusted, private folder on supported local APFS."
                } else {
                    "Decryption saves unencrypted files at the shown output paths. Use a trusted, private folder on a supported filesystem."
                },
                BODY, p.warning,
            ).wrap()))
            .children((s.document_action != DocumentAction::Inspect).then_some(controls))
            .child(status(s, p)),
    ))
}

fn document_controls(s: &State, p: &Palette) -> El {
    let enabled = s.editable();
    let open = s.mode == Mode::Decrypt;
    let document = s.document_action != DocumentAction::Standard;
    col().key("document-controls").w_full().gap(8.0)
        .child(row().w_full().flex_wrap().gap(8.0).role("radiogroup").label("File format").focus_group()
            .child(choice(p, "format-age", "Standard .age", !document, enabled, |s, _| {
                s.select_document_action(DocumentAction::Standard);
            }))
            .child(choice(p, "format-document", "Public-header .vcrypt", document,
                enabled && (open || adapter::VERIFIED_OUTPUT_AVAILABLE), |s, _| {
                    if s.document_action == DocumentAction::Standard {
                        s.select_document_action(if s.mode == Mode::Encrypt { DocumentAction::Seal } else { DocumentAction::Inspect });
                    }
                })))
        .children((document && !open).then(|| col().gap(8.0)
            .child(ink("Anyone holding a .vcrypt file can read its declared MIME and UTC encryption time, even after renaming it. Use Standard .age to avoid this disclosure.", BODY, p.warning).wrap())
            .child(field(p, "document-mime", "Declared MIME for this queue", &s.document_mime, enabled, |s| &mut s.document_mime))))
        .children((!open && !adapter::VERIFIED_OUTPUT_AVAILABLE).then(|| ink(
            format!(".vcrypt sealing is unavailable. {}", adapter::VERIFIED_OUTPUT_UNAVAILABLE), BODY, p.quiet).wrap()))
        .children((document && open).then(|| col().gap(8.0)
            .child(ink("Inspect needs no key and does not check the encrypted body. Recover and export authenticate the actual input again.", BODY, p.quiet).wrap())
            .child(row().w_full().flex_wrap().gap(8.0).role("radiogroup").label("Document action").focus_group()
                .child(choice(p, "document-inspect-only", "Inspect only", s.document_action == DocumentAction::Inspect, enabled,
                    |s, _| s.select_document_action(DocumentAction::Inspect)))
                .child(choice(p, "document-recover", "Recover original", s.document_action == DocumentAction::Recover,
                    enabled && adapter::PRIVATE_OUTPUT_AVAILABLE, |s, _| s.select_document_action(DocumentAction::Recover)))
                .child(choice(p, "document-export", "Export standard age", s.document_action == DocumentAction::ExportAge,
                    enabled && adapter::VERIFIED_OUTPUT_AVAILABLE, |s, _| s.select_document_action(DocumentAction::ExportAge))))
            .children((!adapter::PRIVATE_OUTPUT_AVAILABLE).then(|| ink(adapter::PRIVATE_OUTPUT_UNAVAILABLE, BODY, p.quiet).wrap()))
            .children((!adapter::VERIFIED_OUTPUT_AVAILABLE).then(|| ink(format!("Export is unavailable. {}", adapter::VERIFIED_OUTPUT_UNAVAILABLE), BODY, p.quiet).wrap()))))
}

fn document_preview(
    s: &State,
    p: &Palette,
    id: u64,
    preview: &Result<vaelcrypt_core::DeclaredDocumentHeader, &'static str>,
) -> El {
    let name = s
        .queue
        .iter()
        .find(|entry| entry.id == id)
        .map_or_else(|| "Selected file".into(), |entry| path_label(&entry.source));
    let panel = col()
        .w_full()
        .gap(6.0)
        .padding(12.0)
        .radius(8.0)
        .fill(p.surface)
        .child(ink(name, LABEL, p.ink).wrap_anywhere());
    match preview {
        Ok(header) => panel.child(document_header_claims(p, header)),
        Err(message) => panel.child(ink(*message, BODY, p.warning).wrap().role("status")),
    }
}

fn document_header_claims(p: &Palette, header: &vaelcrypt_core::DeclaredDocumentHeader) -> El {
    col()
        .gap(6.0)
        .child(
            ink(
                "Declared / unverified · encrypted body not checked",
                LABEL,
                p.warning,
            )
            .wrap()
            .role("status"),
        )
        .child(
            ink(
                format!(
                    "Format version: {} · suite {} (binary age v1 with header binding)",
                    header.format_version(),
                    header.suite_id()
                ),
                BODY,
                p.ink,
            )
            .wrap(),
        )
        .child(ink(format!("MIME: {}", header.media_type()), BODY, p.ink).wrap_anywhere())
        .child(
            ink(
                format!(
                    "Encryption time (UTC): {}",
                    header.encryption_datetime_utc()
                ),
                BODY,
                p.ink,
            )
            .wrap(),
        )
}

fn export_controls(s: &State, p: &Palette) -> El {
    let mut panel = col().w_full().gap(8.0).padding(12.0).radius(8.0).fill(p.surface)
        .child(ink("Enter fresh public keys for one pending document. Export uses only the reviewed keys, not your saved recipients, sender key, or unlock password. For a new output passphrase, use a CLI build with secure prompting.", BODY, p.quiet).wrap())
        .child(field(p, "export-recipients", "New output public keys (one per line)", &s.export_recipients, s.editable(),
            State::edit_export_recipients));
    if let Some(review) = &s.export_review {
        let id = review.id;
        panel = panel
            .child(
                ink(
                    format!("Review export · {} recipient keys", review.keys.len()),
                    LABEL,
                    p.warning,
                )
                .wrap(),
            )
            .child(
                ink(format!("Source: {}", path_label(&review.path)), BODY, p.ink).wrap_anywhere(),
            )
            .child(
                ink(
                    format!("New destination: {}", path_label(&review.destination)),
                    BODY,
                    p.ink,
                )
                .wrap_anywhere(),
            )
            .child(
                col()
                    .w_full()
                    .max_h(125.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .children(review.keys.iter().map(|key| {
                        ink(
                            format!("{} {}", key.kind(), key.fingerprint()),
                            MICRO,
                            p.ink,
                        )
                        .wrap_anywhere()
                        .selectable(true)
                    })),
            )
            .child(
                row()
                    .w_full()
                    .flex_wrap()
                    .gap(8.0)
                    .child(button(
                        p,
                        "export-cancel",
                        "Cancel review",
                        false,
                        s.editable(),
                        |s, _| s.clear_export_review(),
                    ))
                    .child(button(
                        p,
                        "export-confirm",
                        "Confirm export for this document",
                        true,
                        s.editable(),
                        move |s, _| s.confirm_export(id),
                    )),
            );
    }
    panel
}

fn cleanup_notices(s: &State, p: &Palette) -> El {
    let mut notices = col()
        .w_full()
        .padding(14.0)
        .gap(8.0)
        .fill(p.surface)
        .border(1.0, p.border)
        .radius(13.0)
        .child(ink(
            "Staging cleanup also failed. After work stops, check the requested parent for private leftovers that may contain plaintext or ZIP metadata. The directory may have moved since the job started.",
            BODY,
            p.warning,
        ).wrap().role("status"));
    for (index, parent) in s.cleanup_parents.iter().enumerate() {
        let path = parent.clone();
        let label = path_label(parent);
        let acknowledge = button_node(
            p,
            format!("cleanup-ack-{index}"),
            "I checked this parent",
            false,
            s.editable(),
        )
        .label(format!("I checked {label}"));
        let acknowledge = if s.editable() {
            acknowledge.on_press_tx(move |s: &mut State, _| s.acknowledge_cleanup(&path))
        } else {
            acknowledge
        };
        notices = notices.child(
            col()
                .gap(4.0)
                .child(ink(format!("Original output parent: {label}"), BODY, p.ink).wrap_anywhere())
                .child(acknowledge),
        );
    }
    notices
}

fn appearance_panel(s: &State, p: &Palette) -> El {
    let a = &s.appearance;
    let enabled = s.editable();
    col()
        .key("appearance-panel")
        .role("group")
        .label("Appearance settings")
        .w_full()
        .padding(14.0)
        .gap(8.0)
        .radius(13.0)
        .fill(p.surface)
        .border(1.0, p.border)
        .child(ink(format!("Active theme: {}", a.name()), LABEL, p.ink))
        .child(
            row()
                .flex_wrap()
                .gap(8.0)
                .child(button(
                    p,
                    "theme-dark",
                    "Use Dark",
                    a.name() == "Dark",
                    enabled,
                    State::save_dark,
                ))
                .child(button(
                    p,
                    "theme-light",
                    "Use Light",
                    a.name() == "Light",
                    enabled,
                    State::save_light,
                )),
        )
        .child(
            ink(
                "For a custom theme, enter three #RRGGBB colors (example: #B4EC9C).",
                BODY,
                p.quiet,
            )
            .wrap(),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(field(
                    p,
                    "theme-bg",
                    "Background",
                    &a.background,
                    enabled,
                    |s| &mut s.appearance.background,
                ))
                .child(field(
                    p,
                    "theme-text",
                    "Text color",
                    &a.text,
                    enabled,
                    |s| &mut s.appearance.text,
                ))
                .child(field(
                    p,
                    "theme-accent",
                    "Accent",
                    &a.accent,
                    enabled,
                    |s| &mut s.appearance.accent,
                )),
        )
        .child(button(
            p,
            "theme-custom",
            "Save custom theme",
            false,
            enabled,
            State::save_custom,
        ))
        .children(
            a.message
                .map(|message| ink(message, BODY, p.ink).wrap().role("status")),
        )
}

fn window(s: &State, p: &Palette, page: El) -> El {
    // Keep exit controls outside the scroll area, including on the Keys page.
    col()
        .w_full()
        .h_full()
        .on_key_preview(|s: &mut State, event, tx| {
            if !s.editable() {
                return false;
            }
            if event.is_command('f') {
                let key = if s.keybook.open && !s.keys.open {
                    s.visible_keybook_filter()
                } else if s.page == Page::Documents
                    && s.documents.detail.is_none()
                    && s.documents.inventory.is_some()
                {
                    Some("documents-search")
                } else {
                    None
                };
                return key.is_some_and(|key| {
                    tx.focus(key, true);
                    true
                });
            }
            if event.key == Key::Escape && s.keybook.open {
                return s.cancel_keybook_review(tx);
            }
            false
        })
        .child(page)
        .children(s.working().then(|| {
            row()
                .w_full()
                .padding(14.0)
                .gap(12.0)
                .items_center()
                .fill(p.surface)
                .child(
                    ink(
                        if s.closing() && wait_may_need_warning_review(s) {
                            "Closing after this operation unless a cleanup warning needs review."
                        } else if s.closing() {
                            "Closing when the current operation finishes."
                        } else {
                            "An operation is running."
                        },
                        BODY,
                        p.quiet,
                    )
                    .grow(1.0)
                    .wrap()
                    .role("status"),
                )
                .child(button(
                    p,
                    "exit-options",
                    "Stop and exit…",
                    false,
                    true,
                    State::show_exit_options,
                ))
        }))
        .children((s.close_prompt && s.working()).then(|| exit_dialog(s, p)))
}

fn wait_may_need_warning_review(s: &State) -> bool {
    !s.cleanup_parents.is_empty()
        || s.has_durability_warning()
        || (!s.keybook.busy
            && !s.keys.busy
            && (s.zip_export || (s.mode == Mode::Decrypt && s.archive)))
}

fn exit_dialog(s: &State, p: &Palette) -> El {
    let wait = if wait_may_need_warning_review(s) {
        "The app will close after this operation unless a cleanup warning needs review or a published output has unconfirmed durability. Remaining files won’t run."
    } else if s.keybook.busy {
        "The app will close when the keybook operation finishes."
    } else if s.keys.busy {
        "The app will close when the key operation finishes."
    } else {
        "The app will close when the current file finishes. Remaining files won’t run."
    };
    let staging = if s.keybook.busy {
        "Force quitting cannot undo any completed keybook change. Read the local keybook after restarting."
    } else if s.keys.busy && cfg!(windows) {
        "Unpublished private keys use a named, owner-only file. Metadata handles can delay deletion; a system or storage failure can leave private staging behind. Saved keys remain unencrypted."
    } else if s.keys.busy {
        "Unpublished private keys have no temporary filename. If a private key was already saved, it remains unencrypted."
    } else if s.zip_export {
        "Force quitting may leave a private ZIP staging directory with visible metadata. Successfully published bundles are not removed."
    } else if s.mode == Mode::Encrypt {
        "Force quitting may leave a ciphertext temporary file, which may be incomplete. It does not undo saved outputs."
    } else if s.archive {
        "Force quitting may leave an owner-only plaintext staging directory. Successfully extracted folders are not removed."
    } else if cfg!(windows) {
        "Unpublished plaintext uses a named, owner-only file. Metadata handles can delay deletion; a system or storage failure can leave private staging behind. Saved files remain unencrypted."
    } else {
        "Unpublished plaintext has no temporary filename. If a decrypted file was already saved, it remains unencrypted."
    };
    let after = if s.keybook.busy {
        "Queued files won’t run."
    } else {
        "Check the destination after restarting. Originals are not modified."
    };
    el().key("exit-scrim")
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .fill(Color::BLACK.alpha(0.55))
        .center()
        .child(
            col()
                .key("exit-dialog")
                .role("dialog")
                .label("Wait or force quit?")
                .description(format!("{wait} {staging} {after}"))
                .modal(false, |s: &mut State| s.close_prompt = false)
                .w(440.0)
                .padding(20.0)
                .gap(12.0)
                .radius(13.0)
                .fill(p.surface)
                .border(1.0, p.border)
                .child(ink("Wait or force quit?", TextStyle::new(22.0, 650.0), p.ink).a11y_hidden())
                .child(ink(wait, BODY, p.ink).wrap().a11y_hidden())
                .child(ink(staging, BODY, p.warning).wrap().a11y_hidden())
                .child(ink(after, BODY, p.quiet).wrap().a11y_hidden())
                .child(
                    row()
                        .gap(8.0)
                        .child(button(
                            p,
                            "exit-wait",
                            "Keep waiting",
                            true,
                            true,
                            |s, _| s.close_prompt = false,
                        ))
                        .child(button(
                            p,
                            "exit-confirm",
                            "Force quit now",
                            false,
                            true,
                            State::force_quit,
                        )),
                ),
        )
}

fn key_tools(s: &State, p: &Palette) -> El {
    let enabled = s.editable();
    let generate = button(
        p,
        "generate-age",
        "Generate age key…",
        true,
        enabled && crate::adapter::KEY_OUTPUT_AVAILABLE,
        |s, tx| s.generate_key(vaelcrypt_core::KeyKind::Age, tx),
    );

    let public = s.keys.public.as_deref();
    let output = col()
        .w_full()
        .padding(14.0)
        .gap(10.0)
        .child(ink("02  /  PUBLIC RECIPIENT", MICRO, p.accent))
        .child(
            ink(
                s.keys
                    .message
                    .unwrap_or("Generate an identity or find its public recipient."),
                BODY,
                p.quiet,
            )
            .wrap()
            .role("status"),
        );
    let output = if let Some(public) = public {
        output
            .child(
                col()
                    .w_full()
                    .max_h(180.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(
                        ink(public.trim_end(), TextStyle::new(12.0, 500.0).mono(), p.ink)
                            .w_full()
                            .wrap_anywhere()
                            .selectable(true),
                    ),
            )
            .child(
                row()
                    .gap(8.0)
                    .child(button(
                        p,
                        "copy-public",
                        "Copy public key",
                        true,
                        enabled,
                        State::copy_public,
                    ))
                    .child(button(
                        p,
                        "set-sender",
                        "Use as my key",
                        false,
                        enabled && !public.contains('\n'),
                        State::set_sender,
                    )),
            )
    } else {
        output
    };

    col().w_full().gap(13.0)
        .child(ink("Key management", TextStyle::new(22.0, 650.0), p.ink))
        .child(col().w_full().padding(14.0).gap(10.0).radius(13.0).fill(p.surface).border(1.0, p.border)
            .child(ink("01  /  IDENTITY FILES", MICRO, p.accent))
            .child(ink(if !crate::adapter::KEY_OUTPUT_AVAILABLE {
                "This build cannot securely save new private keys. You can still derive public keys from an identity file."
            } else {
                "Private identities are saved unencrypted. Choose a trusted, private folder outside Documents. Share only public keys."
            }, BODY, p.warning).wrap())
            .child(row().gap(8.0).child(generate)
                .child(button(p, "generate-ssh", "Generate SSH Ed25519…", false, enabled && crate::adapter::KEY_OUTPUT_AVAILABLE,
                    |s, tx| s.generate_key(vaelcrypt_core::KeyKind::SshEd25519, tx)))
                .child(button(p, "find-public", "Find public key…", false, enabled, State::find_public))))
        .child(output.radius(13.0).fill(p.surface).border(1.0, p.border))
        .child(col().w_full().padding(14.0).gap(8.0).radius(13.0).fill(p.surface).border(1.0, p.border)
            .child(ink("03  /  CREDENTIAL STORAGE", MICRO, p.accent))
            .child(ink("Passphrases are not saved. Identity files stay where you save them. There is no vault, OS keyring or ssh-agent integration.", BODY, p.quiet).wrap())
            .child(ink(match s.keys.sender_status {
                SenderStatus::Configured(_) => "Own public key configured. The desktop and CLI use it for recipient encryption.",
                SenderStatus::Missing => "No own public key configured. Use a public key above only if you control its private identity.",
                SenderStatus::Invalid => "Own public key settings are invalid. Set a new key or clear the setting.",
                SenderStatus::Unreadable => "Couldn’t read own public key settings.",
            }, BODY, p.quiet).wrap().role("status"))
            .children(match &s.keys.sender_status {
                SenderStatus::Configured(key) => Some(ink(key.fingerprint(), MICRO, p.ink).wrap_anywhere()),
                _ => None,
            })
            .child(row().child(button(p, "clear-sender", "Clear my key", false, enabled && !matches!(s.keys.sender_status, SenderStatus::Missing), State::clear_sender))))
}

fn queue(s: &State, p: &Palette) -> El {
    let enabled = s.editable();
    let header = row()
        .w_full()
        .items_center()
        .gap(7.0)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(ink(
                    format!("01  /  FILE QUEUE  ·  {}", s.queue.len()),
                    MICRO,
                    p.accent,
                ))
                .child(ink(
                    if s.accepts_folders() && s.over {
                        "Release to queue files and folders"
                    } else if s.accepts_folders() {
                        "Drop files and folders to queue them"
                    } else if s.over {
                        "Release to add files"
                    } else {
                        "Drop files here to add them"
                    },
                    BODY,
                    p.quiet,
                )),
        )
        .child(button(
            p,
            "clear",
            "Clear",
            false,
            enabled && !s.queue.is_empty(),
            State::clear_queue,
        ))
        .child(button(
            p,
            "browse",
            "Add files…",
            false,
            enabled,
            State::pick_sources,
        ))
        .children(s.accepts_folders().then(|| {
            button(
                p,
                "add-folder",
                "Add folder…",
                false,
                enabled,
                State::pick_source_folder,
            )
        }));
    let list = if s.queue.is_empty() {
        el().w_full()
            .h(150.0)
            .radius(8.0)
            .center()
            .fill(p.field)
            .child(ink("Your queue is empty", BODY, p.quiet))
    } else {
        let mut rows = col().w_full().gap(4.0);
        for (index, entry) in s.queue.iter().enumerate() {
            let id = entry.id;
            let name = name_or(Some(&entry.source), "Selected file");
            let working = matches!(s.phase, Phase::Working { index: active, .. } if active == index || (s.packing() && entry.saved_to.is_none()));
            let (detail, color) = match &entry.result {
                _ if working => ("Working…", p.accent),
                None => ("Queued", p.quiet),
                Some(Ok(Completion::Saved)) => ("Saved", p.accent),
                Some(Ok(Completion::DurabilityUnconfirmed)) => (
                    "Published, but durability is unconfirmed. Verify the shown output; do not retry.",
                    p.warning,
                ),
                Some(Err(error)) => (error.message(), p.warning),
            };
            let remove = button_node(p, format!("remove-{id}"), "Remove", false, enabled)
                .label(format!("Remove {name}"));
            let remove = if enabled {
                remove.on_press(move |s: &mut State| s.remove(id))
            } else {
                remove
            };
            let rename = button_node(
                p,
                format!("output-{id}"),
                "Output…",
                false,
                enabled && entry.saved_to.is_none(),
            )
            .label(format!("Choose output for {name}"));
            let rename = if enabled && entry.saved_to.is_none() {
                rename.on_press_tx(move |s: &mut State, tx| s.pick_entry_output(id, tx))
            } else {
                rename
            };
            rows = rows.child(
                row()
                    .key(format!("entry-{id}"))
                    .w_full()
                    .min_h(47.0)
                    .px(9.0)
                    .py(6.0)
                    .gap(8.0)
                    .items_center()
                    .radius(8.0)
                    .fill(p.field)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(ink(name, LABEL, p.ink).wrap_anywhere())
                            .child(
                                ink(
                                    path_label(&entry.source),
                                    TextStyle::new(11.0, 400.0),
                                    p.quiet,
                                )
                                .wrap_anywhere(),
                            )
                            .child(
                                ink(
                                    if s.document_action == DocumentAction::Inspect {
                                        "No output · inspection only".into()
                                    } else if s.defaults_to_library()
                                        && s.documents.root.is_none()
                                        && entry.saved_to.is_none()
                                        && s.explicit_entry(entry).is_none()
                                    {
                                        "Output: choose a destination".into()
                                    } else {
                                        format!("Output: {}", path_label(&s.destination(entry)))
                                    },
                                    TextStyle::new(11.0, 400.0),
                                    p.quiet,
                                )
                                .wrap_anywhere(),
                            )
                            .child(ink(detail, TextStyle::new(12.0, 400.0), color).wrap()),
                    )
                    .children(
                        (!s.packing() && s.document_action != DocumentAction::Inspect)
                            .then_some(rename),
                    )
                    .children(
                        matches!(
                            s.document_action,
                            DocumentAction::Inspect
                                | DocumentAction::Recover
                                | DocumentAction::ExportAge
                        )
                        .then(|| {
                            let node = button_node(
                                p,
                                format!("inspect-{id}"),
                                "Inspect header",
                                false,
                                enabled,
                            );
                            if enabled {
                                node.on_press(move |s: &mut State| s.inspect_queued_document(id))
                            } else {
                                node
                            }
                        }),
                    )
                    .child(remove),
            );
        }
        col()
            .key("queue-scroll")
            .w_full()
            .h(150.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(rows)
    };
    col()
        .key("source-drop")
        .w_full()
        .gap(11.0)
        .radius(13.0)
        .padding(15.0)
        .fill(if s.over { p.hover } else { p.surface })
        .border(1.0, if s.over { p.accent } else { p.border })
        .on_drop_hover(|s: &mut State, over, _| s.over = over && s.editable())
        .on_drop_files(State::drop_sources)
        .child(header)
        .children(
            s.queue_notice
                .as_deref()
                .map(|notice| ink(notice, BODY, p.quiet).wrap().role("status")),
        )
        .child(list)
}

fn credentials(s: &State, p: &Palette) -> El {
    let enabled = s.editable();
    let is_passphrase = s.credential == Credential::Passphrase;
    let switch = if s.zip_export {
        ink("02  /  AGE PASSWORD ENVELOPE", MICRO, p.accent)
    } else {
        row()
            .items_center()
            .justify_between()
            .child(ink("02  /  CREDENTIAL", MICRO, p.accent))
            .child(
                row()
                    .key("credential-group")
                    .focus_group()
                    .role("radiogroup")
                    .label("Credential method")
                    .gap(6.0)
                    .child(choice(
                        p,
                        "passphrase-mode",
                        "Passphrase",
                        is_passphrase,
                        enabled,
                        |s, _| s.set_credential(Credential::Passphrase),
                    ))
                    .child(choice(
                        p,
                        "key-mode",
                        "Age or SSH key",
                        !is_passphrase,
                        enabled,
                        |s, _| s.set_credential(Credential::Identity),
                    )),
            )
    };
    let form = match (s.mode, s.credential) {
        (Mode::Encrypt, Credential::Passphrase) => row()
            .w_full()
            .gap(12.0)
            .child(field(
                p,
                "passphrase",
                "Passphrase",
                &s.primary,
                enabled,
                |s| &mut s.primary,
            ))
            .child(field(
                p,
                "confirm",
                "Confirm passphrase",
                &s.confirmation,
                enabled,
                |s| &mut s.confirmation,
            )),
        (Mode::Decrypt, Credential::Passphrase) => {
            field(p, "passphrase", "Passphrase", &s.primary, enabled, |s| {
                &mut s.primary
            })
        }
        (Mode::Encrypt, Credential::Identity) => col()
            .gap(8.0)
            .child(field(
                p,
                "recipient",
                "Public recipients (one key per line)",
                &s.recipients,
                enabled,
                |s| &mut s.recipients,
            ))
            .child(
                row()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .gap(8.0)
                    .child(
                        button(
                            p,
                            "include-sender",
                            "Include my key",
                            s.include_sender,
                            enabled,
                            State::toggle_sender,
                        )
                        .role("checkbox")
                        .checked(s.include_sender),
                    )
                    .child(button(
                        p,
                        "choose-cached",
                        "Choose recipients…",
                        false,
                        enabled,
                        State::toggle_keybook,
                    ))
                    .children(s.keybook.for_queue.is_some().then(|| {
                        button(
                            p,
                            "clear-cached",
                            "Clear cached",
                            false,
                            enabled,
                            State::clear_cached_recipients,
                        )
                    })),
            )
            .children(
                s.keybook
                    .for_queue
                    .as_ref()
                    .map(|selection| cached_recipients(s, p, &selection.keys)),
            ),
        (Mode::Decrypt, Credential::Identity) => col()
            .gap(12.0)
            .child(
                row()
                    .items_center()
                    .gap(12.0)
                    .child(
                        ink(
                            s.identity
                                .as_deref()
                                .map(path_label)
                                .unwrap_or_else(|| "No identity file selected".into()),
                            BODY,
                            p.quiet,
                        )
                        .wrap_anywhere()
                        .min_w(0.0)
                        .grow(1.0),
                    )
                    .child(button(
                        p,
                        "identity",
                        "Choose identity…",
                        false,
                        enabled,
                        State::pick_identity,
                    )),
            )
            .child(field(
                p,
                "ssh-passphrase",
                "SSH identity passphrase (if encrypted)",
                &s.primary,
                enabled,
                |s| &mut s.primary,
            )),
    };
    let detail = match (s.mode, s.credential) {
        (Mode::Encrypt, Credential::Passphrase) => {
            "Use a strong passphrase you can securely share with the recipient."
        }
        (Mode::Decrypt, Credential::Passphrase) => {
            "Enter the passphrase used to encrypt this file."
        }
        (Mode::Encrypt, Credential::Identity) if s.include_sender => "",
        (Mode::Encrypt, Credential::Identity) => {
            "Automatic inclusion is off. Only explicitly chosen recipients can decrypt."
        }
        (Mode::Decrypt, Credential::Identity) => {
            "Use an age or OpenSSH identity. Leave the passphrase blank for an unencrypted identity."
        }
    };
    col()
        .w_full()
        .padding(15.0)
        .radius(13.0)
        .fill(p.surface)
        .border(1.0, p.border)
        .gap(12.0)
        .child(switch)
        .child(form)
        .children((!detail.is_empty()).then(|| ink(detail, BODY, p.quiet).wrap()))
        .children(
            (s.accepts_cached_recipients() && s.include_sender).then(|| sender_feedback(s, p)),
        )
}

fn cached_recipients(s: &State, p: &Palette, keys: &[vaelcrypt_core::Recipient]) -> El {
    let stale = s.cached_selection_needs_confirmation();
    let label = if stale {
        "cached keys need review for new files"
    } else {
        "confirmed cached keys"
    };
    col().w_full().gap(6.0)
        .child(ink(format!("{} {label}", keys.len()), LABEL, if stale { p.warning } else { p.ink }).wrap())
        .child(col().key("queue-cached-fingerprints").w_full().max_h(72.0)
            .scroll(ScrollSpec { stick_bottom: false })
            .children(keys.iter().map(|key| {
                ink(format!("{} {}", key.kind(), key.fingerprint()), MICRO, p.quiet)
                    .wrap_anywhere().selectable(true)
            })))
        .children(stale.then(|| col().gap(6.0)
            .child(ink("New files weren’t covered by the prior confirmation. Use these exact keys for the current queue, choose others, or clear them.", BODY, p.quiet).wrap())
            .child(row().child(button(p, "reconfirm-cached", "Use these keys for current files", true, s.editable(), State::reconfirm_cached_recipients)))))
}

fn sender_feedback(s: &State, p: &Palette) -> El {
    let description = |status: &SenderStatus| match status {
        SenderStatus::Configured(key) => key.fingerprint(),
        SenderStatus::Missing => "No own public key configured".into(),
        SenderStatus::Invalid => "Invalid sender setting".into(),
        SenderStatus::Unreadable => "Unreadable sender setting".into(),
    };
    let mut body = col().gap(6.0);
    if let Some(change) = &s.sender_change {
        body = body
            .child(
                ink(
                    "Sender setting changed. Review before encrypting.",
                    LABEL,
                    p.warning,
                )
                .wrap(),
            )
            .child(
                ink(
                    format!("Previously shown · {}", description(&s.sender_status)),
                    MICRO,
                    p.quiet,
                )
                .wrap_anywhere(),
            )
            .child(
                ink(
                    format!("Current setting · {}", description(change)),
                    MICRO,
                    p.ink,
                )
                .wrap_anywhere(),
            )
            .child(
                row()
                    .w_full()
                    .flex_wrap()
                    .gap(8.0)
                    .children(change.usable().then(|| {
                        button(
                            p,
                            "approve-sender-change",
                            "Use updated sender setting",
                            true,
                            s.editable(),
                            State::approve_sender_change,
                        )
                    }))
                    .child(button(
                        p,
                        "skip-sender-change",
                        "Skip automatic sender inclusion",
                        false,
                        s.editable(),
                        State::toggle_sender,
                    )),
            );
    } else {
        body = body
            .child(ink(s.sender_status.message(), BODY, p.quiet).wrap())
            .children(
                matches!(s.sender_status, SenderStatus::Configured(_)).then(|| {
                    ink(
                        format!("Your key · {}", description(&s.sender_status)),
                        MICRO,
                        p.ink,
                    )
                    .wrap_anywhere()
                }),
            );
    }
    body
}

fn field(
    p: &Palette,
    key: &'static str,
    label: &'static str,
    model: &TextEdit,
    enabled: bool,
    bind: fn(&mut State) -> &mut TextEdit,
) -> El {
    let multiline = matches!(key, "recipient" | "export-recipients");
    let input = text_input(model, BODY);
    let input = if multiline {
        input
    } else {
        input.single_line()
    };
    let input = input
        .reveal_caret_on_focus(true)
        .focus_ring(2.0, 2.0, p.accent)
        .caret(p.accent, p.accent)
        .selection_style(p.selection())
        .px(11.0)
        .py(10.0)
        .color(p.ink);
    let input = if enabled {
        input.on_edit(bind)
    } else {
        input.read_only(true)
    };
    col()
        .gap(4.0)
        .grow(1.0)
        .min_w(0.0)
        .child(ink(label, LABEL, p.quiet).wrap())
        .child(
            input
                .key(key)
                .label(label)
                .disabled(!enabled)
                .w_full()
                .h(if multiline { 68.0 } else { 40.0 })
                .radius(8.0)
                .fill(p.field)
                .border(1.0, p.border),
        )
}

fn filter_bar(
    s: &State,
    id: &'static str,
    label: &'static str,
    input: &TextEdit,
    bind: fn(&mut State) -> &mut TextEdit,
    results: &crate::filter::Results,
    enabled: bool,
) -> El {
    let p = &s.appearance.palette;
    let show_help = s.filter_help.contains(id);
    col()
        .gap(5.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_end()
                .child(field(p, id, label, input, enabled, bind))
                .child(button(
                    p,
                    format!("{id}-clear"),
                    "Clear",
                    false,
                    enabled && !input.text.is_empty(),
                    move |s, tx| {
                        bind(s).clear();
                        tx.focus(id, true);
                    },
                ))
                .child(
                    button(
                        p,
                        format!("{id}-help"),
                        "Syntax",
                        show_help,
                        true,
                        move |s, _| {
                            if !s.filter_help.remove(id) {
                                s.filter_help.insert(id);
                            }
                        },
                    )
                    .expanded(show_help),
                ),
        )
        .children(show_help.then(|| ink(crate::filter::HELP, BODY, p.quiet).wrap()))
        .children(results.error.map(|error| {
            ink(
                format!("Invalid filter. {error} Previous results — fix search or Clear."),
                BODY,
                p.warning,
            )
            .wrap()
            .role("alert")
        }))
}

fn list_row(p: &Palette, title: &str, detail: &str, checked: bool, enabled: bool) -> El {
    let node = row()
        .w_full()
        .h(46.0)
        .padding(7.0)
        .radius(7.0)
        .items_center()
        .gap(8.0)
        .fill(if checked { p.hover } else { p.field })
        .border(1.0, if checked { p.accent } else { p.border })
        .child(
            col()
                .min_w(0.0)
                .grow(1.0)
                .gap(2.0)
                .child(ink(title, LABEL, p.ink).truncate())
                .child(ink(detail, MICRO, p.quiet).truncate()),
        )
        .children(checked.then(|| ink("Checked", LABEL, p.ink)))
        .role("button")
        .label(title)
        .description(detail)
        .disabled(!enabled);
    if enabled {
        node.focusable(true)
            .press_on_return()
            .focus_ring(2.0, 0.0, p.accent)
            .cursor(Cursor::Pointer)
    } else {
        node
    }
}

fn virtual_list(
    scope: &'static str,
    label: &'static str,
    indices: Rc<[usize]>,
    version: impl std::hash::Hash,
    id: impl Fn(&State, usize) -> String + 'static,
    render: impl Fn(&State, usize) -> El + 'static,
) -> El {
    let id = Rc::new(id);
    let keys = id.clone();
    let key_indices = indices.clone();
    let observed_indices = indices.clone();
    let observed_keys = id.clone();
    let count = indices.len();
    col()
        .key(scope)
        .w_full()
        .max_h(242.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .role("list")
        .label(label)
        .on_mount(move |s: &mut State, tx| {
            if let Some(key) = s.list_tops.get(scope) {
                tx.scroll_key_to(key, 0.0);
            }
        })
        .child(
            col()
                .key(format!("{scope}-rows"))
                .w_full()
                .gap(3.0)
                .growth(GrowthSpec::default())
                .virtual_rows(
                    count,
                    49.0,
                    move |s, i| keys(s, key_indices[i]).into(),
                    move |s, i| {
                        let key = id.clone();
                        let indices = indices.clone();
                        render(s, indices[i]).on_key_preview(move |s: &mut State, event, tx| {
                            let next = match event.key {
                                Key::Up => i.saturating_sub(1),
                                Key::Down => (i + 1).min(count - 1),
                                Key::PageUp => i.saturating_sub(5),
                                Key::PageDown => (i + 5).min(count - 1),
                                Key::Home => 0,
                                Key::End => count - 1,
                                _ => return false,
                            };
                            let target = key(s, indices[next]);
                            tx.scroll_into_view_in(scope, &target);
                            tx.focus_when_shown(target, true);
                            true
                        })
                    },
                )
                .virtual_rows_version(version)
                .on_visible_rows(move |s: &mut State, range| {
                    if let Some(index) = observed_indices.get(range.start) {
                        s.list_tops.insert(scope, observed_keys(s, *index));
                    }
                    false
                }),
        )
}

fn status(s: &State, p: &Palette) -> El {
    let (badge, detail, color, fraction) = match s.phase {
        Phase::Idle => (
            "READY".into(),
            "Files are processed on this device.".into(),
            p.quiet,
            None,
        ),
        Phase::Working {
            position,
            total,
            progress,
            ..
        } => {
            let operation = if s.mode == Mode::Encrypt {
                "ENCRYPTING"
            } else {
                "DECRYPTING"
            };
            let badge = format!("{operation}  ·  {position}/{total}");
            let (detail, fraction) = match progress {
                Progress::Preparing => ("Preparing the age stream…".into(), None),
                Progress::Saving => ("Finalizing the output…".into(), Some(0.99)),
                Progress::DocumentBytes(read) => (format!("{read} original bytes read"), None),
                Progress::DocumentFinalizing(read) => {
                    (format!("Finalizing · {read} original bytes read"), None)
                }
                Progress::Streaming { read, total } if read >= total => {
                    ("Finishing the age stream…".into(), Some(0.99))
                }
                Progress::Streaming { read, total } => {
                    let fraction = (read as f32 / total as f32).min(0.99);
                    (
                        format!("{}% of source read", (fraction * 100.0) as u8),
                        Some(fraction),
                    )
                }
            };
            (badge, detail, p.accent, fraction)
        }
        Phase::Done { saved, failed: 0 } if s.has_durability_warning() => (
            "SAVED WITH WARNING".into(),
            format!(
                "{saved} saved. Durability unconfirmed for marked outputs; verify them without retrying."
            ),
            p.warning,
            Some(1.0),
        ),
        Phase::Done { saved, failed: 0 } => (
            "COMPLETE".into(),
            format!("{saved} saved. Originals unchanged."),
            p.accent,
            Some(1.0),
        ),
        Phase::Done { saved, failed } => (
            "NEEDS ATTENTION".into(),
            format!("{saved} saved, {failed} failed. Review the queue."),
            p.warning,
            None,
        ),
        Phase::Error(message) => ("NEEDS ATTENTION".into(), message.into(), p.warning, None),
    };
    let track = el()
        .w_full()
        .h(5.0)
        .radius(2.5)
        .fill(p.field)
        .border(1.0, p.border);
    let track = if let Some(fraction) = fraction {
        track.child(el().w_frac(fraction).h_full().radius(2.5).fill(p.accent))
    } else {
        track
    };
    col()
        .key("status")
        .role("status")
        .label(format!("{badge}. {detail}"))
        .w_full()
        .gap(7.0)
        .child(
            row()
                .gap(10.0)
                .items_center()
                .justify_between()
                .child(ink(badge, MICRO, color))
                .child(ink(detail, BODY, p.quiet)),
        )
        .child(track)
}

fn button(
    p: &Palette,
    key: impl Into<String>,
    label: &'static str,
    selected: bool,
    enabled: bool,
    on_press: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    let node = button_node(p, key, label, selected, enabled);
    if enabled {
        node.on_press_tx(on_press)
    } else {
        node
    }
}

fn choice(
    p: &Palette,
    key: &'static str,
    label: &'static str,
    selected: bool,
    enabled: bool,
    on_press: fn(&mut State, &mut Tx),
) -> El {
    button(p, key, label, selected, enabled, on_press)
        .role("radio")
        .checked(selected)
        .focus_selected(selected)
}

fn button_node(
    p: &Palette,
    key: impl Into<String>,
    label: impl Into<String>,
    selected: bool,
    enabled: bool,
) -> El {
    let label = label.into();
    let fill = if selected {
        if enabled { p.accent } else { p.surface }
    } else {
        p.field
    };
    let fg = if selected {
        if enabled { p.on_accent } else { p.accent }
    } else if enabled {
        p.ink
    } else {
        p.quiet.alpha(0.66)
    };
    let node = el()
        .key(key)
        .role("button")
        .label(label.clone())
        .disabled(!enabled)
        .h(33.0)
        .px(13.0)
        .radius(8.0)
        .center()
        .fill(fill)
        .border(1.0, if selected { p.accent } else { p.border })
        .child(ink(label, LABEL, fg));
    if enabled {
        node.focusable(true)
            .press_on_return()
            .cursor(Cursor::Pointer)
            .focus_ring(2.0, 2.0, p.accent)
            .hover(if selected { p.accent } else { p.hover })
    } else {
        node
    }
}

fn ink(value: impl Into<String>, style: TextStyle, color: Color) -> El {
    text(value.into()).font(style).color(color)
}

fn name_or(path: Option<&Path>, fallback: &str) -> String {
    path.map(display_name)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| fallback.into())
}

fn path_label(path: &Path) -> String {
    crate::documents::path_text(path.as_os_str())
}
