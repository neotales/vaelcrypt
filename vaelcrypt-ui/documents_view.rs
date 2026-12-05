//! Local Documents view. List rows expose classification, never a content preview.

use super::{
    BODY, LABEL, MICRO, Palette, button, document_header_claims, filter_bar, ink, list_row,
    virtual_list,
};
use crate::{
    adapter::{
        ARCHIVE_OUTPUT_AVAILABLE, ARCHIVE_OUTPUT_UNAVAILABLE, LIBRARY_FILESYSTEM,
        PRIVATE_OUTPUT_AVAILABLE, PRIVATE_OUTPUT_UNAVAILABLE, VERIFIED_OUTPUT_AVAILABLE,
        VERIFIED_OUTPUT_UNAVAILABLE,
    },
    documents::{Kind, Problem, path_text},
    filter::Pattern,
    model::State,
};
use rune::{El, col, row, tok::TextStyle};
use std::io::ErrorKind;

pub(super) fn render(s: &State, p: &Palette) -> El {
    let docs = &s.documents;
    let enabled = s.editable();
    let ready = enabled && !docs.loading && docs.problem.is_none() && docs.inventory.is_some();
    let panel = col()
        .w_full()
        .gap(10.0)
        .padding(14.0)
        .radius(13.0)
        .fill(p.surface)
        .border(1.0, p.border);
    let status = if docs.loading {
        Some("Checking the Documents location…")
    } else if let Some(problem) = &docs.problem {
        Some(match *problem {
            Problem::Create(message) => message,
            Problem::Changed => {
                "The reviewed Documents directory changed or is missing. Refresh to check for an obstruction, or choose the location again to review a replacement directory."
            }
            Problem::Obstructed(_) => {
                "A regular file blocks Documents. Repair the path or choose a verified explicit ciphertext destination outside Documents in Queue."
            }
            Problem::Read(ErrorKind::NotFound) if docs.can_create() => {
                "This folder does not exist. Create it here or choose another location."
            }
            Problem::Read(ErrorKind::NotFound) => {
                "This folder does not exist. Choose an existing folder."
            }
            Problem::Read(ErrorKind::PermissionDenied) => {
                "Access denied. Choose a folder you can read, or check its permissions."
            }
            Problem::Read(ErrorKind::InvalidData | ErrorKind::NotADirectory) => {
                "This location is not a plain directory or includes a link or junction. Choose a different folder."
            }
            Problem::Read(ErrorKind::InvalidInput | ErrorKind::Unsupported) => {
                "This location cannot be browsed. Choose an absolute local folder."
            }
            _ => "Couldn’t read the Documents location. Check the folder and refresh.",
        })
    } else if docs.root.is_none() {
        Some(
            "No native per-user data location is available. You can choose a folder to browse, but Queue needs a verifiable native location.",
        )
    } else {
        None
    };
    col().w_full().gap(10.0)
        .child(ink("Documents", TextStyle::new(25.0, 650.0), p.ink).role("heading"))
        .child(ink("Candidates identified by format markers, not validated contents. Filenames, sizes, counts and timestamps remain visible; .vcrypt also exposes declared MIME and encryption time, and ZIP can reveal archive metadata.", BODY, p.quiet).wrap())
        .child(ink(if VERIFIED_OUTPUT_AVAILABLE {
            format!("This is Queue’s default for new ciphertext. Browsing does not verify it for saving. Queue checks the folder when you start encryption. {LIBRARY_FILESYSTEM} Plaintext stays outside Documents.")
        } else {
            format!("{VERIFIED_OUTPUT_UNAVAILABLE} Browsing and public-header inspection remain available.")
        }, BODY, p.quiet).wrap())
        .child(panel
            .child(ink("LIBRARY LOCATION", MICRO, p.accent))
            .child(ink(docs.root.as_ref().map(|path| path_text(path.as_os_str())).unwrap_or_else(|| "No location selected".into()), BODY, p.ink).wrap_anywhere().selectable(true))
            .child(row().w_full().flex_wrap().gap(8.0)
                .child(button(p, "documents-choose", "Choose location…", false, enabled, State::choose_documents))
                .children((docs.native_root.is_some() && docs.root != docs.native_root).then(|| button(
                    p, "documents-default", "Use default location", false, enabled, State::restore_documents_default)))
                .child(button(p, "documents-open", "Open folder", false, ready, State::reveal_documents))
                .child(button(p, "documents-refresh", "Refresh", false, enabled && !docs.loading && docs.root.is_some(), State::refresh_documents))
                .children(docs.can_create().then(|| button(
                    p, "documents-create", "Create folder", true, enabled, State::create_documents))))
            .children(status.map(|status| ink(status, BODY, if docs.problem.is_some() && !docs.loading { p.warning } else { p.quiet }).wrap().role("status")))
            .children(docs.notice.map(|notice| ink(notice, BODY, p.warning).wrap().role("status")))
            .children(docs.inventory.as_ref().map(|inventory| {
                if let Some(index) = docs.detail
                    && let Some(item) = inventory.rows.get(index)
                {
                    let path = docs.root.as_ref().map(|root| path_text(root.join(&item.name).as_os_str())).unwrap_or_default();
                    return col().gap(9.0)
                        .child(button(p, "document-back", "Back to documents", false, enabled, State::back_from_document))
                        .child(ink(&item.label, LABEL, p.ink).wrap_anywhere())
                        .child(ink(path, BODY, p.quiet).wrap_anywhere().selectable(true))
                        .child(ink(item.kind.label(), BODY, p.ink).wrap())
                        .child(ink(if item.kind.is_age() {
                            "The marker identifies age, not what is inside. Choose decrypt for a file or extract for a TAR + Zstandard archive. No work starts until you confirm in Queue."
                        } else if item.kind == Kind::Bound {
                            "A readable public header does not verify the encrypted body or prove one exists. Inspection does not require a key or change the Queue."
                        } else if item.kind == Kind::Delivery {
                            "Looks like a recipient ZIP export (archive.zip and password.age). The pairing and integrity have not been verified. Rune does not extract ZIP files."
                        } else {
                            "An encryption flag was found in the first ZIP entry. Other entries have not been inspected. Rune does not extract ZIP files."
                        }, BODY, p.quiet).wrap())
                        .children((item.kind == Kind::Bound).then(|| col().gap(8.0)
                            .child(match &docs.detail_preview {
                                Some(Ok(header)) => document_header_claims(p, header),
                                Some(Err(message)) => ink(*message, BODY, p.warning).wrap().role("status"),
                                None => ink("Reading the public header…", BODY, p.quiet).role("status"),
                            })
                            .child(button(p, "document-queue-bound", "Queue .vcrypt for recovery or export…", false,
                                ready && VERIFIED_OUTPUT_AVAILABLE && Pattern::parse(&docs.search.text).is_ok(), State::queue_bound_document))
                            .children((!PRIVATE_OUTPUT_AVAILABLE).then(|| ink(PRIVATE_OUTPUT_UNAVAILABLE, BODY, p.quiet).wrap()))
                            .children((!VERIFIED_OUTPUT_AVAILABLE).then(|| ink(format!("Export is unavailable. {VERIFIED_OUTPUT_UNAVAILABLE}"), BODY, p.quiet).wrap()))))
                        .children(item.kind.is_age().then(|| {
                            let valid = ready && Pattern::parse(&docs.search.text).is_ok();
                            row().w_full().flex_wrap().gap(8.0)
                                .child(button(p, "document-decrypt", "Queue to decrypt…", false, valid && PRIVATE_OUTPUT_AVAILABLE,
                                    |s, tx| s.queue_document(false, tx)))
                                .child(button(p, "document-extract", "Queue to extract…", false, valid && ARCHIVE_OUTPUT_AVAILABLE,
                                    |s, tx| s.queue_document(true, tx)))
                        }))
                        .children((item.kind.is_age() && !PRIVATE_OUTPUT_AVAILABLE).then(|| ink(PRIVATE_OUTPUT_UNAVAILABLE, BODY, p.quiet).wrap()))
                        .children((item.kind.is_age() && !ARCHIVE_OUTPUT_AVAILABLE).then(|| ink(ARCHIVE_OUTPUT_UNAVAILABLE, BODY, p.quiet).wrap()));
                }
                let results = docs.filter.results(&docs.search.text, docs.revision, |pattern| {
                    inventory.rows.iter().enumerate().filter_map(|(i, item)| {
                        (pattern.matches(&item.label, true) || pattern.matches(item.kind.label(), true)).then_some(i)
                    }).collect()
                });
                let valid = ready && results.error.is_none();
                let revision = docs.revision;
                let total = inventory.rows.len();
                col().gap(8.0)
                    .child(filter_bar(s, "documents-search", "Filter filenames or formats", &docs.search, |s| &mut s.documents.search, &results, enabled))
                    .children(inventory.limited.then(|| ink(
                        "Partial inventory: search only covers inspected entries. Use a smaller folder or locate the remaining files in the file manager.",
                        BODY, p.warning,
                    ).wrap().role("status")))
                    .child(ink(
                        if docs.loading || docs.problem.is_some() { "Previous inventory · not current".into() }
                        else if inventory.limited && results.indices.is_empty() { "No matches in the inspected entries.".into() }
                        else if total == 0 && inventory.unreadable == 0 { "No recognized encrypted documents.".into() }
                        else if total == 0 { "No readable matches. Some entries could not be inspected.".into() }
                        else if results.indices.is_empty() { format!("No matches · {total} recognized") }
                        else { format!("{} of {total}{}", results.indices.len(), if results.indices.len() > 5 { " · scroll for more" } else { "" }) },
                        BODY, p.quiet,
                    ).wrap().role("status"))
                    .children((!results.indices.is_empty()).then(|| virtual_list("documents-list", "Matching encrypted documents",
                        results.indices, results.generation,
                        |_, i| format!("document-{i}"),
                        move |s, i| {
                            let item = &s.documents.inventory.as_ref().expect("visible inventory").rows[i];
                            let node = list_row(&s.appearance.palette, &item.label, item.kind.label(), false, valid)
                                .label(format!("Inspect {}", item.label));
                            if valid { node.on_press_tx(move |s: &mut State, tx| {
                                s.select_document_detail(revision, i, tx);
                            }) } else { node }
                        })))
                    .children((inventory.skipped + inventory.incomplete + inventory.unreadable > 0).then(|| {
                        ink(format!("{} skipped (links or unrecognized) · {} incomplete ZIP pairs · {} unreadable.",
                            inventory.skipped, inventory.incomplete, inventory.unreadable), BODY, p.quiet).wrap()
                    }))
                    .children((inventory.unverified_stages > 0).then(|| {
                        ink(format!("{} unverified staging names. These are not confirmed saves; Rune won’t remove them.",
                            inventory.unverified_stages), BODY, p.warning).wrap()
                    }))
            })))
}
