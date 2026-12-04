//! Keybook page in the desktop palette. Only public metadata enters result rows.

use super::{BODY, LABEL, MICRO, Palette, button, button_node, field, ink};
use crate::{
    keybook::{
        Choice, Fingerprint, ForgeReview, GroupAction, GroupRemoval, GroupReview, LocalReview,
        SelectionReview, Tab,
    },
    model::State,
};
use rune::{El, ScrollSpec, col, row, tok::TextStyle};
use vaelcrypt_core::Member;

pub(super) fn render(s: &State, p: &Palette) -> El {
    let book = &s.keybook;
    let enabled = s.editable();
    let tabs = [
        (Tab::Browse, "book-browse", "Browse cache"),
        (Tab::Local, "book-local", "Import key"),
        (Tab::Import, "book-import", "Forge accounts"),
        (Tab::Groups, "book-groups", "Manage groups"),
    ];
    col()
        .w_full()
        .gap(12.0)
        .child(ink("Public keybook", TextStyle::new(22.0, 650.0), p.ink))
        .child(
            ink(
                "Shared with the CLI. Searching, groups and encryption work offline. Only Fetch preview contacts a forge.",
                BODY,
                p.quiet,
            )
            .wrap(),
        )
        .child(row().w_full().flex_wrap().gap(8.0).children(tabs.into_iter().map(|(tab, key, label)| {
            let node = button_node(p, key, label, book.tab == tab, enabled)
                .role("radio")
                .checked(book.tab == tab);
            if enabled {
                node.on_press(move |s: &mut State| s.choose_keybook_tab(tab))
            } else {
                node
            }
        })).focus_group().role("radiogroup").label("Keybook section"))
        .child(
            col().w_full().gap(10.0).padding(14.0).radius(13.0).fill(p.surface).border(1.0, p.border)
                .child(match book.tab {
                    Tab::Browse => match &book.selection_review {
                        Some(review) => selection_review(s, p, review),
                        None => browse(s, p),
                    },
                    Tab::Local => match &book.local_review {
                        Some(review) => local_review(s, p, review),
                        None => local_import(s, p),
                    },
                    Tab::Import => match &book.forge_review {
                        Some(review) => forge_review(s, p, review),
                        None => import(s, p),
                    },
                    Tab::Groups => match (&book.group_review, &book.group_removal, &book.group_delete) {
                        (Some(review), _, _) => group_review(s, p, review),
                        (_, Some(removal), _) => group_removal(s, p, removal),
                        (_, _, Some(inspection)) => group_delete(s, p, inspection.name()),
                        _ => groups(s, p),
                    },
                })
                .children((!book.message.is_empty()).then(|| ink(book.message, BODY, p.quiet).wrap().role("status"))),
        )
}

fn browse(s: &State, p: &Palette) -> El {
    const DISPLAY_LIMIT: usize = 40;
    let book = &s.keybook;
    let enabled = s.editable();
    let search = book.search.text.trim();
    let insensitive = search.to_ascii_lowercase();
    let mut results = book
        .catalog
        .groups
        .iter()
        .filter(|name| name.to_ascii_lowercase().contains(&insensitive))
        .map(|name| (Choice::Group(name.clone()), &[][..]))
        .chain(
            book.catalog
                .contacts
                .iter()
                .filter(|contact| {
                    contact.name.to_ascii_lowercase().contains(&insensitive)
                        || contact.fingerprints.iter().any(|key| {
                            key.kind.contains(&insensitive) || key.digest.contains(search)
                        })
                })
                .map(|contact| {
                    (
                        Choice::Contact(contact.name.clone()),
                        contact.fingerprints.as_slice(),
                    )
                }),
        );
    let rows: Vec<_> = results
        .by_ref()
        .take(DISPLAY_LIMIT)
        .map(|(choice, fingerprints)| choice_row(s, p, choice, fingerprints))
        .collect();
    let empty = rows.is_empty();
    col()
        .gap(10.0)
        .child(
            row()
                .w_full()
                .flex_wrap()
                .gap(10.0)
                .items_center()
                .child(field(
                    p,
                    "book-search",
                    "Search names, key types or fingerprints",
                    &book.search,
                    enabled,
                    |s| &mut s.keybook.search,
                ))
                .child({
                    let node = button_node(p, "book-reload", "Reload cache", false, enabled);
                    if enabled {
                        node.on_press(State::reload_keybook)
                    } else {
                        node
                    }
                }),
        )
        .child(
            row()
                .w_full()
                .flex_wrap()
                .gap(10.0)
                .items_center()
                .child(
                    ink(
                        format!("{} checked · includes hidden matches", book.selected.len()),
                        BODY,
                        p.quiet,
                    )
                    .grow(1.0),
                )
                .child(button(
                    p,
                    "book-clear",
                    "Clear checks",
                    false,
                    enabled && !book.selected.is_empty(),
                    |s, _| s.keybook.selected.clear(),
                ))
                .children(s.accepts_cached_recipients().then(|| {
                    button(
                        p,
                        "book-review-selection",
                        "Review selection",
                        true,
                        enabled && !book.selected.is_empty(),
                        State::review_selection,
                    )
                })),
        )
        .children((!s.accepts_cached_recipients()).then(|| {
            ink(
                "To use checked recipients for files, choose Encrypt and Age or SSH key on the queue.",
                BODY,
                p.quiet,
            )
            .wrap()
        }))
        .children(
            (empty && !book.busy)
                .then(|| ink("No matching cached contacts or groups.", BODY, p.quiet)),
        )
        .children((!empty).then(|| scroll("book-results", col().gap(6.0).children(rows))))
        .children(results.next().map(|_| {
            ink(
                "Showing the first 40 matches. Narrow the search to find more.",
                BODY,
                p.quiet,
            )
            .wrap()
        }))
}

fn choice_row(s: &State, p: &Palette, choice: Choice, fingerprints: &[Fingerprint]) -> El {
    let (kind, name, detail) = match &choice {
        Choice::Contact(name) => (
            "contact",
            name,
            format!("{} pinned keys", fingerprints.len()),
        ),
        Choice::Group(name) => ("group", name, "Recipient group".into()),
    };
    let checked = s.keybook.selected.contains(&choice);
    let display_name = name.clone();
    let enabled = s.editable();
    let toggle = button_node(
        p,
        format!("book-{kind}-{name}"),
        if checked { "Checked" } else { "Check" },
        checked,
        enabled,
    )
    .role("checkbox")
    .label(format!("Select {kind} {name}"))
    .checked(checked);
    let toggle = if enabled {
        toggle.on_press(move |s: &mut State| s.toggle_choice(choice.clone()))
    } else {
        toggle
    };
    row()
        .w_full()
        .gap(8.0)
        .padding(8.0)
        .radius(8.0)
        .fill(p.field)
        .items_center()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(ink(display_name, LABEL, p.ink).wrap_anywhere())
                .child(ink(detail, BODY, p.quiet))
                .children(
                    fingerprints
                        .iter()
                        .take(3)
                        .map(|key| fingerprint(p, "", key)),
                )
                .children((fingerprints.len() > 3).then(|| {
                    ink("Review selection to see all fingerprints.", BODY, p.quiet).wrap()
                })),
        )
        .child(toggle)
}

fn selection_review(s: &State, p: &Palette, review: &SelectionReview) -> El {
    col()
        .gap(10.0)
        .child(ink("REVIEW OFFLINE SELECTION", MICRO, p.accent))
        .child(
            ink(
                format!(
                    "Verify these {} distinct cached public keys. These exact keys will be added alongside any pasted recipients. Your Include my key setting is unchanged.",
                    review.keys.len()
                ),
                BODY,
                p.quiet,
            )
            .wrap(),
        )
        .child(scroll(
            "book-selection-list",
            col().gap(4.0)
                .child(ink("Checked contacts and groups", LABEL, p.ink))
                .children(review.choices.iter().map(|choice| ink(choice.label(), BODY, p.ink).wrap_anywhere()))
                .child(ink("Fingerprints and their sources", LABEL, p.ink))
                .children(review.keys.iter().map(|key| {
                    col().gap(4.0).padding(8.0).radius(8.0).fill(p.field)
                        .child(fingerprint(p, "", &(&key.recipient).into()))
                        .children(key.source_indices.iter().map(|&index| {
                            ink(format!("From {}", review.choices[index].label()), BODY, p.quiet).wrap_anywhere()
                        }))
                })),
        ))
        .child(
            row()
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .child(button(p, "book-back", "Edit checks", false, s.editable(), State::discard_review))
                .child(button(
                    p,
                    "book-use-selection",
                    "Use these keys for queue",
                    true,
                    s.editable(),
                    State::use_selection,
                )),
        )
}

fn local_import(s: &State, p: &Palette) -> El {
    col()
        .gap(10.0)
        .child(ink("IMPORT A PUBLIC KEY OFFLINE", MICRO, p.accent))
        .child(ink("Paste one age X25519, SSH Ed25519 or SSH RSA (2048 bits or larger) public key, not a private identity.", BODY, p.quiet).wrap())
        .child(field(
            p,
            "book-local-name",
            "Local key name",
            &s.keybook.local_name,
            s.editable(),
            |s| &mut s.keybook.local_name,
        ))
        .child(field(
            p,
            "book-local-key",
            "Public key text",
            &s.keybook.local_key,
            s.editable(),
            |s| &mut s.keybook.local_key,
        ))
        .child(row().child(button(
            p,
            "book-local-review",
            "Review fingerprint",
            true,
            s.editable(),
            State::review_local_key,
        )))
}

fn local_review(s: &State, p: &Palette, review: &LocalReview) -> El {
    col()
        .gap(10.0)
        .child(ink(format!("Review public key for {}", review.name), LABEL, p.ink).wrap_anywhere())
        .child(fingerprint(p, "", &(&review.key).into()))
        .child(ink(
            "Verify this fingerprint with the owner before saving. Nothing has been added to the keybook or queue.",
            BODY,
            p.quiet,
        ).wrap())
        .child(row().w_full().flex_wrap().gap(8.0)
            .child(button(p, "book-local-back", "Back", false, s.editable(), State::discard_review))
            .child(button(p, "book-local-save", "Save reviewed key", true, s.editable(), State::save_local_key)))
}

fn import(s: &State, p: &Palette) -> El {
    col()
        .gap(10.0)
        .child(ink("FORGE ACCOUNT", MICRO, p.accent))
        .child(
            ink(
                "Use github:name, gitlab:name, codeberg:name or srht:name. Fetch a first import or preview changes to an account already pinned.",
                BODY,
                p.quiet,
            )
            .wrap(),
        )
        .child(field(
            p,
            "book-source",
            "Forge and account name (no URLs or credentials)",
            &s.keybook.source,
            s.editable(),
            |s| &mut s.keybook.source,
        ))
        .child(row().child(button(
            p,
            "book-fetch",
            "Fetch preview",
            true,
            s.editable(),
            State::fetch_preview,
        )))
}

fn forge_review(s: &State, p: &Palette, review: &ForgeReview) -> El {
    let update = &review.update;
    let fetched = update.fetched();
    let changed = update.changed();
    let enabled = s.editable();
    let rows = col()
        .gap(6.0)
        .children(fetched.keys().iter().map(|key| {
            let mark = if update
                .added()
                .iter()
                .any(|added| added.as_str() == key.as_str())
            {
                "New · "
            } else {
                "Kept · "
            };
            fingerprint(p, mark, &key.into())
        }))
        .children(
            update
                .removed()
                .iter()
                .map(|key| fingerprint(p, "Removed · ", &key.into())),
        )
        .children(fetched.skipped().iter().map(|(kind, count)| {
            ink(
                format!("Skipped {count} unsupported {kind} key(s)."),
                BODY,
                p.quiet,
            )
            .wrap()
        }));
    col()
        .gap(10.0)
        .child(ink(
            format!("Review {}", fetched.source()),
            LABEL,
            p.ink,
        ).wrap_anywhere())
        .child(ink(if changed {
            "Verify every proposed fingerprint through a separate trusted channel. The new pins apply the next time you select this contact or any group containing it. Already confirmed queue keys do not change."
        } else {
            "The forge keys match the trusted pins. Nothing to save."
        }, BODY, if changed { p.warning } else { p.quiet }).wrap())
        .child(scroll("book-forge-preview", rows))
        .children(changed.then(|| row().child(
            button(p, "book-verify", "I verified the proposed fingerprints", review.verified, enabled, State::verify_forge_preview)
                .role("checkbox").checked(review.verified),
        )))
        .child(
            row()
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .child(button(p, "book-discard", "Close preview", false, enabled, State::discard_review))
                .children(changed.then(|| button(
                    p,
                    "book-trust",
                    "Trust and save these pins",
                    true,
                    enabled && review.verified,
                    State::trust_preview,
                ))),
        )
}

fn groups(s: &State, p: &Palette) -> El {
    const GROUP_LIST_LIMIT: usize = 40;
    let book = &s.keybook;
    let enabled = s.editable();
    col()
        .gap(10.0)
        .child(ink("LOCAL RECIPIENT GROUPS", MICRO, p.accent))
        .child(ink(
            format!(
                "{} contacts or groups checked in Browse. Add those members to an existing group, or create a new empty group first.",
                book.selected.len()
            ),
            BODY,
            p.quiet,
        ).wrap())
        .child(field(
            p,
            "book-group-name",
            "Group to create, inspect or edit",
            &book.group_name,
            enabled,
            |s| &mut s.keybook.group_name,
        ))
        .child(row().w_full().flex_wrap().gap(8.0).children([
            ("book-group-create", "Create group", GroupAction::Create, enabled),
            ("book-group-inspect", "Inspect members", GroupAction::Inspect, enabled),
            ("book-group-review", "Review checked members", GroupAction::ReviewSelected, enabled && !book.selected.is_empty()),
        ].into_iter().map(|(id, label, action, enabled)| {
            let node = button_node(p, id, label, false, enabled);
            if enabled {
                node.on_press(move |s: &mut State| s.group_action(action))
            } else {
                node
            }
        })))
        .children((!book.catalog.groups.is_empty()).then(|| scroll(
            "book-group-list",
            col().gap(6.0)
                .child(ink("Saved groups", LABEL, p.ink))
                .children(book.catalog.groups.iter().take(GROUP_LIST_LIMIT).map(|name| {
                    let node = button_node(p, format!("book-manage-{name}"), "Inspect", false, enabled)
                        .label(format!("Inspect group {name}"));
                    let node = if enabled {
                        let name = name.clone();
                        node.on_press(move |s: &mut State| s.inspect_listed_group(&name))
                    } else {
                        node
                    };
                    row().w_full().items_center().gap(8.0)
                        .child(ink(name, BODY, p.ink).wrap_anywhere().grow(1.0).min_w(0.0))
                        .child(node)
                }))
                .children((book.catalog.groups.len() > GROUP_LIST_LIMIT).then(|| {
                    ink("Showing the first 40 groups. Enter a name above to inspect any group.", BODY, p.quiet).wrap()
                })),
        )))
        .children(book.inspected_group().map(|group| {
            let (name, members) = (group.name(), group.members());
            col().gap(8.0).child(scroll(
                "book-group-members",
                col()
                    .gap(5.0)
                    .child(ink(format!("{name} · {} direct members", members.len()), LABEL, p.ink).wrap_anywhere())
                    .children(members.is_empty().then(|| ink(
                        "No members yet. Check contacts or groups in Browse, then review and add them here. This group cannot encrypt files while empty.",
                        BODY,
                        p.quiet,
                    ).wrap()))
                    .children(members.iter().enumerate().map(|(index, member)| {
                        let summary = member_summary(member);
                        let node = button_node(p, format!("book-group-remove-{index}"), "Remove…", false, enabled)
                            .label(format!("Review removal of {summary}"));
                        let node = if enabled {
                            node.on_press(move |s: &mut State| s.review_group_removal(index))
                        } else { node };
                        row().w_full().items_center().gap(8.0)
                            .child(ink(summary, BODY, p.ink).wrap_anywhere().grow(1.0).min_w(0.0))
                            .child(node)
                    })),
            )).child(row().child(button(
                p, "book-group-delete", "Delete group…", false, enabled, State::review_group_delete,
            )))
        }))
}

fn group_review(s: &State, p: &Palette, review: &GroupReview) -> El {
    let enabled = s.editable();
    col()
        .gap(10.0)
        .child(ink(format!("Review additions to {}", review.name), LABEL, p.ink).wrap_anywhere())
        .child(ink(
            "This includes checks hidden by search. Uncheck any unwanted members before adding them.",
            BODY,
            p.quiet,
        ).wrap())
        .child(scroll(
            "book-group-review-list",
            col().gap(6.0).children(review.choices.iter().enumerate().map(|(index, choice)| {
                let summary = match choice {
                    Choice::Group(name) => format!("Nested group · {name}"),
                    _ => choice.label(),
                };
                let node = button_node(p, format!("book-group-uncheck-{index}"), "Uncheck", false, enabled)
                    .label(format!("Uncheck {summary}"));
                let node = if enabled {
                    let choice = choice.clone();
                    node.on_press(move |s: &mut State| s.uncheck_group_choice(&choice))
                } else {
                    node
                };
                row().w_full().items_center().gap(8.0)
                    .child(ink(summary, BODY, p.ink).wrap_anywhere().grow(1.0).min_w(0.0))
                    .child(node)
            }))
            .children(review.choices.is_empty().then(|| ink("No members checked.", BODY, p.quiet))),
        ))
        .child(row().w_full().flex_wrap().gap(8.0)
            .child(button(p, "book-group-cancel", "Back to groups", false, enabled, State::discard_review))
            .child(button(p, "book-group-edit-checks", "Edit checks in Browse", false, enabled, |s, _| s.choose_keybook_tab(Tab::Browse)))
            .child(button(p, "book-group-apply", "Add these members", true, enabled && !review.choices.is_empty(), State::apply_group_review)))
}

fn group_removal(s: &State, p: &Palette, removal: &GroupRemoval) -> El {
    col()
        .gap(10.0)
        .child(ink(
            format!("Remove from {}", removal.inspection.name()),
            LABEL,
            p.ink,
        ).wrap_anywhere())
        .child(ink(member_summary(&removal.inspection.members()[removal.index]), BODY, p.ink).wrap_anywhere())
        .child(ink(
            "This removes only the direct membership. The recipient could still belong to the group through other members. Already confirmed queue keys do not change.",
            BODY,
            p.quiet,
        ).wrap())
        .child(row().w_full().flex_wrap().gap(8.0)
            .child(button(p, "book-group-cancel-remove", "Cancel", false, s.editable(), State::discard_review))
            .child(button(p, "book-group-confirm-remove", "Remove this member", true, s.editable(), State::apply_group_removal)))
}

fn group_delete(s: &State, p: &Palette, name: &str) -> El {
    col()
        .gap(10.0)
        .child(ink(format!("Delete group {name}?"), LABEL, p.ink).wrap_anywhere())
        .child(ink(
            "This also removes references to this group from other groups. Saved public keys, other groups and confirmed queue keys are not deleted.",
            BODY,
            p.warning,
        ).wrap())
        .child(row().w_full().flex_wrap().gap(8.0)
            .child(button(p, "book-group-cancel-delete", "Cancel", false, s.editable(), State::discard_review))
            .child(button(p, "book-group-confirm-delete", "Delete this group", true, s.editable(), State::apply_group_delete)))
}

fn member_summary(member: &Member) -> String {
    match member {
        Member::Contact(name) => format!("Contact · {name}"),
        Member::Group(name) => format!("Nested group · {name}"),
        Member::Key(key) => format!("Key · {} {}", key.kind(), key.fingerprint()),
    }
}

fn scroll(id: &'static str, content: El) -> El {
    col()
        .key(id)
        .w_full()
        .max_h(270.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content.w_full())
}

fn fingerprint(p: &Palette, prefix: &str, key: &Fingerprint) -> El {
    ink(
        format!("{prefix}{} {}", key.kind, key.digest),
        TextStyle::new(12.0, 500.0).mono(),
        p.ink,
    )
    .wrap_anywhere()
    .selectable(true)
}
