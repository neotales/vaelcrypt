//! Keybook page in the desktop palette. Only public metadata enters result rows.

use super::{
    BODY, LABEL, MICRO, Palette, button, button_node, field, filter_bar, ink, list_row,
    virtual_list,
};
use crate::{
    filter::Pattern,
    keybook::{
        Choice, Fingerprint, ForgeReview, GroupAction, GroupRemoval, LocalReview, SelectionReview,
        Tab,
    },
    model::{SenderStatus, State},
};
use rune::{El, Key, ScrollSpec, col, row, tok::TextStyle};
use std::collections::BTreeMap;
use vaelcrypt_core::{GroupAddition, Member};

pub(super) fn render(s: &State, p: &Palette) -> El {
    let book = &s.keybook;
    let enabled = s.editable() && !book.catalog_loading;
    let keys = matches!(book.tab, Tab::Saved | Tab::Local | Tab::Import);
    let title = if keys {
        "Keys"
    } else if book.tab == Tab::Groups {
        "Groups"
    } else if book.member_picker {
        "Add group members"
    } else {
        "Choose recipients"
    };
    col()
        .w_full()
        .gap(12.0)
        .child(ink(title, TextStyle::new(25.0, 650.0), p.ink).role("heading"))
        .children(keys.then(|| {
            row()
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .children(
                    [
                        (Tab::Saved, "book-saved", "Saved public keys"),
                        (Tab::Local, "book-local", "Add public key…"),
                        (Tab::Import, "book-import", "Forge accounts"),
                    ]
                    .into_iter()
                    .map(|(tab, key, label)| {
                        button(p, key, label, book.tab == tab, enabled, move |s, _| {
                            s.choose_keybook_tab(tab)
                        })
                    }),
                )
                .child(button(
                    p,
                    "keys",
                    "Identity tools",
                    false,
                    enabled,
                    State::toggle_keys,
                ))
        }))
        .child(
            col()
                .w_full()
                .gap(10.0)
                .padding(14.0)
                .radius(13.0)
                .fill(p.surface)
                .border(1.0, p.border)
                .child(match book.tab {
                    Tab::Browse => match &book.selection_review {
                        Some(review) => selection_review(s, p, review),
                        None => match &book.picker_detail {
                            Some(choice) => picker_detail(s, p, choice),
                            None => browse(s, p),
                        },
                    },
                    Tab::Saved => saved(s, p),
                    Tab::Local => match &book.local_review {
                        Some(review) => local_review(s, p, review),
                        None => local_import(s, p),
                    },
                    Tab::Import => match &book.forge_review {
                        Some(review) => forge_review(s, p, review),
                        None => import(s, p),
                    },
                    Tab::Groups => {
                        match (&book.group_review, &book.group_removal, &book.group_delete) {
                            (Some(review), _, _) => group_review(s, p, review),
                            (_, Some(removal), _) => group_removal(s, p, removal),
                            (_, _, Some(inspection)) => group_delete(s, p, inspection),
                            _ => groups(s, p),
                        }
                    }
                })
                .children(
                    (!book.message.is_empty())
                        .then(|| ink(book.message, BODY, p.quiet).wrap().role("status")),
                ),
        )
}

fn browse(s: &State, p: &Palette) -> El {
    let book = &s.keybook;
    let enabled = s.editable() && !book.catalog_loading;
    let members = book.member_picker;
    let checks = if members {
        &book.member_selected
    } else {
        &book.selected
    };
    let (filter, query, bind): (_, _, fn(&mut State) -> &mut rune::TextEdit) = if members {
        (&book.member_filter, &book.member_search, |s| {
            &mut s.keybook.member_search
        })
    } else {
        (&book.picker_filter, &book.search, |s| &mut s.keybook.search)
    };
    let results = filter.results(&query.text, book.revision, |pattern| {
        let groups = group_indices(s, pattern);
        groups
            .into_iter()
            .chain(
                contact_indices(s, pattern)
                    .into_iter()
                    .map(|i| i + book.catalog.groups.len()),
            )
            .collect()
    });
    let groups = book.picker_groups;
    let group_count = book.catalog.groups.len();
    let split = results.indices.partition_point(|&i| i < group_count);
    let indices = if groups {
        &results.indices[..split]
    } else {
        &results.indices[split..]
    };
    let valid = enabled && !book.catalog_failed && results.error.is_none();
    let total = if groups {
        group_count
    } else {
        book.catalog.contacts.len()
    };
    let shown_checked = checks
        .iter()
        .filter(|choice| {
            let found = match choice {
                Choice::Group(name) if groups => book.catalog.groups.binary_search(name).ok(),
                Choice::Contact(name) if !groups => book
                    .catalog
                    .contacts
                    .binary_search_by(|entry| entry.name.cmp(name))
                    .ok()
                    .map(|i| i + group_count),
                _ => None,
            };
            found.is_some_and(|i| indices.binary_search(&i).is_ok())
        })
        .count();
    let indices: std::rc::Rc<[usize]> = if groups {
        &results.indices[..split]
    } else {
        &results.indices[split..]
    }
    .into();
    let result_generation = results.generation;
    col()
        .gap(10.0)
        .child(
            row()
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .child(button(
                    p,
                    "picker-groups",
                    "Groups",
                    groups,
                    enabled,
                    |s, _| s.keybook.picker_groups = true,
                ))
                .child(button(
                    p,
                    "picker-keys",
                    "Saved keys",
                    !groups,
                    enabled,
                    |s, _| s.keybook.picker_groups = false,
                ))
                .child(reload(s, p)),
        )
        .child(filter_bar(
            s,
            "book-search",
            "Filter recipients",
            query,
            bind,
            &results,
            enabled,
        ))
        .child(match_count(s, p, indices.len(), total))
        .children((!indices.is_empty()).then(|| {
            virtual_list(
                if groups {
                    "picker-group-list"
                } else {
                    "picker-key-list"
                },
                if groups {
                    "Matching groups"
                } else {
                    "Matching saved keys"
                },
                indices,
                (result_generation, groups),
                move |s, i| {
                    if groups {
                        format!("book-group-{}", s.keybook.catalog.groups[i])
                    } else {
                        format!(
                            "book-contact-{}",
                            s.keybook.catalog.contacts[i - group_count].name
                        )
                    }
                },
                move |s, i| choice_row(s, i, valid),
            )
        }))
        .child(
            row()
                .w_full()
                .flex_wrap()
                .gap(10.0)
                .items_center()
                .child(
                    ink(
                        format!(
                            "{} checked · {} not shown in this list",
                            checks.len(),
                            checks.len() - shown_checked
                        ),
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
                    valid && !checks.is_empty(),
                    move |s, _| {
                        if members {
                            s.keybook.member_selected.clear();
                        } else {
                            s.keybook.selected.clear();
                        }
                    },
                ))
                .child(button(
                    p,
                    "book-cancel-picker",
                    "Cancel",
                    false,
                    enabled,
                    if members {
                        State::close_member_picker
                    } else {
                        State::toggle_keybook
                    },
                ))
                .child(button(
                    p,
                    if members {
                        "book-group-review"
                    } else {
                        "book-review-selection"
                    },
                    if members {
                        "Review additions"
                    } else {
                        "Review selection"
                    },
                    true,
                    valid && !checks.is_empty(),
                    if members {
                        State::review_members
                    } else {
                        State::review_selection
                    },
                )),
        )
}

fn choice_row(s: &State, index: usize, valid: bool) -> El {
    let book = &s.keybook;
    let (choice, detail) = if let Some(name) = book.catalog.groups.get(index) {
        (Choice::Group(name.clone()), "Recipient group".into())
    } else {
        let entry = &book.catalog.contacts[index - book.catalog.groups.len()];
        let pins = entry.fingerprints.len();
        let detail = if pins == 1 {
            entry.fingerprints[0].digest.clone()
        } else {
            format!("{pins} pinned keys")
        };
        (Choice::Contact(entry.name.clone()), detail)
    };
    let checked = if book.member_picker {
        &book.member_selected
    } else {
        &book.selected
    }
    .contains(&choice);
    let name = choice.label();
    let node = list_row(&s.appearance.palette, &name, &detail, checked, valid)
        .role("checkbox")
        .checked(checked)
        .label(name);
    if valid {
        let details = choice.clone();
        node.on_key(move |s: &mut State, event, tx| {
            if event.key != Key::Enter {
                return false;
            }
            s.keybook.picker_detail = Some(details.clone());
            tx.focus("picker-detail-back", true);
            true
        })
        .on_press(move |s: &mut State| s.toggle_choice(choice.clone()))
    } else {
        node
    }
}

fn picker_detail(s: &State, p: &Palette, choice: &Choice) -> El {
    let panel = col()
        .gap(8.0)
        .child(button(
            p,
            "picker-detail-back",
            "Back to results",
            false,
            s.editable(),
            State::close_picker_detail,
        ))
        .child(ink(choice.label(), LABEL, p.ink).wrap_anywhere());
    match choice {
        Choice::Contact(name) => panel.children(s.keybook.catalog.contacts.iter()
            .find(|entry| &entry.name == name)
            .map(|entry| scroll("picker-pin-detail", col().gap(5.0)
                .children(entry.fingerprints.iter().map(|key| fingerprint(p, "", key)))))),
        Choice::Group(_) => panel.child(ink("A group’s current members resolve to distinct fingerprints at queue review. Inspect its direct members in Groups.", BODY, p.quiet).wrap()),
    }
}

fn group_indices(s: &State, pattern: &Pattern) -> Vec<usize> {
    s.keybook
        .catalog
        .groups
        .iter()
        .enumerate()
        .filter_map(|(i, name)| pattern.matches(name, true).then_some(i))
        .collect()
}

fn contact_indices(s: &State, pattern: &Pattern) -> Vec<usize> {
    s.keybook
        .catalog
        .contacts
        .iter()
        .enumerate()
        .filter_map(|(i, contact)| {
            (pattern.matches(&contact.name, true)
                || pattern.matches(contact_kind(&contact.name), true)
                || contact.fingerprints.iter().any(|key| {
                    pattern.matches(&key.kind, true) || pattern.matches(&key.digest, false)
                }))
            .then_some(i)
        })
        .collect()
}

fn contact_kind(name: &str) -> &'static str {
    if name.contains(':') {
        "Forge account"
    } else {
        "Local public key"
    }
}

fn reload(s: &State, p: &Palette) -> El {
    button(
        p,
        "book-reload",
        "Reload",
        false,
        s.editable() && !s.keybook.catalog_loading,
        |s, _| s.reload_keybook(),
    )
}

fn match_count(s: &State, p: &Palette, matches: usize, total: usize) -> El {
    ink(
        if s.keybook.catalog_failed {
            "Could not read current results. Reload to continue.".into()
        } else if s.keybook.catalog_loading {
            if s.keybook.catalog_loaded {
                "Reading local results… Previous results below.".into()
            } else {
                "Reading local results…".into()
            }
        } else if total == 0 {
            "No saved entries yet.".into()
        } else if matches == 0 {
            format!("No matches · {total} saved")
        } else {
            format!(
                "{matches} of {total}{}",
                if matches > 5 {
                    " · scroll for more"
                } else {
                    ""
                }
            )
        },
        BODY,
        p.quiet,
    )
    .wrap()
    .role("status")
}

fn saved(s: &State, p: &Palette) -> El {
    let book = &s.keybook;
    let enabled = s.editable() && !book.catalog_loading;
    if let Some(review) = &book.contact_removal {
        let proposal = &review.proposal;
        return col().gap(10.0)
            .child(ink(format!("Remove {}?", proposal.name()), LABEL, p.ink).wrap_anywhere())
            .child(ink("This removes the saved entry and its direct group references, not other copies of these keys, your sender setting or previously approved recipients. Nested groups can lose access in future batches.", BODY, p.warning).wrap())
            .child(scroll("book-remove-pins", col().gap(5.0)
                .children(proposal.keys().iter().map(|key| fingerprint(p, "", &key.into())))
                .child(ink(format!("{} direct group references:", proposal.groups().len()), LABEL, p.ink))
                .children(proposal.groups().iter().map(|name| ink(name, BODY, p.ink).wrap_anywhere()))))
            .child(row().w_full().flex_wrap().gap(8.0)
                .child(button(p, "book-cancel-contact", "Cancel", false, enabled, State::discard_review).autofocus())
                .child(button(p, "book-confirm-contact", "Remove saved entry", true, enabled, State::apply_contact_removal)));
    }
    if let Some(entry) = book.contact_detail.as_ref().and_then(|name| {
        book.catalog
            .contacts
            .iter()
            .find(|entry| &entry.name == name)
    }) {
        let title = &entry.name;
        return col()
            .gap(9.0)
            .child(button(
                p,
                "book-contact-back",
                "Back to saved keys",
                false,
                enabled,
                |s, tx| {
                    if let Some(name) = s.keybook.contact_detail.take() {
                        restore_list_row(tx, "saved-key-list", &format!("saved-{name}"));
                    }
                },
            ))
            .child(ink(title, LABEL, p.ink).wrap_anywhere())
            .child(
                ink(
                    format!(
                        "{} · {} pinned public keys",
                        contact_kind(title),
                        entry.fingerprints.len()
                    ),
                    BODY,
                    p.quiet,
                )
                .wrap(),
            )
            .child(scroll(
                "book-pin-detail",
                col()
                    .gap(5.0)
                    .children(entry.fingerprints.iter().map(|key| fingerprint(p, "", key))),
            ))
            .child(button(
                p,
                "book-review-contact",
                if title.contains(':') {
                    "Remove saved account…"
                } else {
                    "Remove saved key…"
                },
                false,
                enabled && !book.catalog_failed,
                State::review_contact_removal,
            ));
    }
    let results = book
        .key_filter
        .results(&book.key_search.text, book.revision, |pattern| {
            contact_indices(s, pattern)
        });
    let valid = enabled && !book.catalog_failed && results.error.is_none();
    col()
        .gap(10.0)
        .child(ink("Saved public keys", LABEL, p.ink))
        .child(filter_bar(
            s,
            "saved-key-search",
            "Filter saved keys",
            &book.key_search,
            |s| &mut s.keybook.key_search,
            &results,
            enabled,
        ))
        .child(
            row()
                .gap(8.0)
                .items_center()
                .child(
                    match_count(s, p, results.indices.len(), book.catalog.contacts.len()).grow(1.0),
                )
                .child(reload(s, p)),
        )
        .children((!results.indices.is_empty()).then(|| {
            virtual_list(
                "saved-key-list",
                "Saved public keys",
                results.indices.clone(),
                results.generation,
                |s, i| format!("saved-{}", s.keybook.catalog.contacts[i].name),
                move |s, i| {
                    let entry = &s.keybook.catalog.contacts[i];
                    let name = entry.name.clone();
                    let node = list_row(
                        &s.appearance.palette,
                        &name,
                        &format!(
                            "{} · {} {}",
                            contact_kind(&name),
                            entry.fingerprints.len(),
                            if entry.fingerprints.len() == 1 {
                                "pin"
                            } else {
                                "pins"
                            },
                        ),
                        false,
                        valid,
                    )
                    .label(format!("Inspect saved key {name}"));
                    if valid {
                        node.on_press_tx(move |s: &mut State, tx| {
                            s.keybook.contact_detail = Some(name.clone());
                            tx.focus("book-contact-back", true);
                        })
                    } else {
                        node
                    }
                },
            )
        }))
}

fn restore_list_row(tx: &mut rune::Tx, list: &str, row: &str) {
    tx.scroll_into_view_in(list, row);
    tx.focus_when_shown(row, true);
}

fn selection_review(s: &State, p: &Palette, review: &SelectionReview) -> El {
    let mut keys = BTreeMap::new();
    for key in &review.keys {
        keys.insert(
            key.recipient.as_str().to_owned(),
            (
                Fingerprint::from(&key.recipient),
                key.source_indices
                    .iter()
                    .map(|&index| review.choices[index].label())
                    .collect::<Vec<_>>(),
            ),
        );
    }
    let mut pasted = 0;
    let mut invalid = false;
    for line in s
        .recipients
        .text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(129)
    {
        pasted += 1;
        if let Ok(key) = line.parse::<vaelcrypt_core::Recipient>() {
            let entry = keys
                .entry(key.as_str().to_owned())
                .or_insert_with(|| ((&key).into(), Vec::new()));
            if !entry.1.iter().any(|source| source == "Pasted recipients") {
                entry.1.push("Pasted recipients".into());
            }
        } else {
            invalid = true;
        }
    }
    let sender = if !s.include_sender {
        "Include my key is off."
    } else if let SenderStatus::Configured(key) = &s.sender_status {
        keys.entry(key.as_str().to_owned())
            .or_insert_with(|| (key.as_ref().into(), Vec::new()))
            .1
            .push("Your configured public key".into());
        "Include my key is on. A sender setting change will require approval at start."
    } else {
        s.sender_status.message()
    };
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
        .child(ink(sender, BODY, p.quiet).wrap())
        .children((invalid || pasted > 128).then(|| ink(
            "Some pasted recipients are invalid or exceed 128 lines. Correct the pasted keys on Queue before starting.",
            BODY, p.warning,
        ).wrap().role("alert")))
        .child(scroll(
            "book-selection-list",
            col().gap(4.0)
                .child(ink("Checked contacts and groups", LABEL, p.ink))
                .children(review.choices.iter().map(|choice| ink(choice.label(), BODY, p.ink).wrap_anywhere()))
                .child(ink("Fingerprints and their sources", LABEL, p.ink))
                .children(keys.into_values().map(|(key, sources)| {
                    col().gap(4.0).padding(8.0).radius(8.0).fill(p.field)
                        .child(fingerprint(p, "", &key))
                        .children(sources.into_iter().map(|name| {
                            ink(format!("From {name}"), BODY, p.quiet).wrap_anywhere()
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
            "Public key text (hidden)",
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
    let book = &s.keybook;
    let enabled = s.editable() && !book.catalog_loading;
    if book.adding_group {
        return col()
            .gap(10.0)
            .child(field(
                p,
                "book-group-name",
                "New group name",
                &book.group_name,
                enabled,
                |s| &mut s.keybook.group_name,
            ))
            .child(
                row()
                    .w_full()
                    .flex_wrap()
                    .gap(8.0)
                    .child(button(
                        p,
                        "book-group-cancel-create",
                        "Cancel",
                        false,
                        enabled,
                        |s, tx| {
                            s.keybook.adding_group = false;
                            tx.focus("book-group-new", true);
                        },
                    ))
                    .child(button(
                        p,
                        "book-group-create",
                        "Create group",
                        true,
                        enabled,
                        |s, _| s.group_action(GroupAction::Create),
                    )),
            );
    }
    if let Some(group) = book.inspected_group() {
        let (name, members) = (group.name(), group.members());
        return col()
            .gap(8.0)
            .child(button(
                p,
                "book-group-back",
                "Back to groups",
                false,
                enabled,
                |s, tx| {
                    if let Some(group) = s.keybook.group_detail.take() {
                        restore_list_row(
                            tx,
                            "book-group-list",
                            &format!("book-manage-{}", group.name()),
                        );
                    }
                },
            ))
            .child(
                ink(
                    format!("{name} · {} direct members", members.len()),
                    LABEL,
                    p.ink,
                )
                .wrap_anywhere(),
            )
            .child(scroll(
                "book-group-members",
                col()
                    .gap(5.0)
                    .children(members.is_empty().then(|| {
                        ink(
                            "No members yet. This group cannot encrypt files while empty.",
                            BODY,
                            p.quiet,
                        )
                        .wrap()
                    }))
                    .children(members.iter().enumerate().map(|(index, member)| {
                        let summary = member_summary(member);
                        let node = button_node(
                            p,
                            format!("book-group-remove-{index}"),
                            "Remove…",
                            false,
                            enabled,
                        )
                        .label(format!("Review removal of {summary}"));
                        let node = if enabled {
                            node.on_press(move |s: &mut State| s.review_group_removal(index))
                        } else {
                            node
                        };
                        row()
                            .w_full()
                            .items_center()
                            .gap(8.0)
                            .child(
                                ink(summary, BODY, p.ink)
                                    .wrap_anywhere()
                                    .grow(1.0)
                                    .min_w(0.0),
                            )
                            .child(node)
                    })),
            ))
            .child(
                row()
                    .w_full()
                    .flex_wrap()
                    .gap(8.0)
                    .child(button(
                        p,
                        "book-group-add",
                        "Add members…",
                        false,
                        enabled && !book.catalog_failed,
                        State::open_member_picker,
                    ))
                    .child(button(
                        p,
                        "book-group-delete",
                        "Delete group…",
                        false,
                        enabled && !book.catalog_failed,
                        State::review_group_delete,
                    )),
            );
    }
    let results = book
        .group_filter
        .results(&book.group_search.text, book.revision, |pattern| {
            group_indices(s, pattern)
        });
    let valid = enabled && !book.catalog_failed && results.error.is_none();
    col()
        .gap(10.0)
        .child(
            row()
                .w_full()
                .flex_wrap()
                .gap(8.0)
                .child(reload(s, p))
                .child(button(
                    p,
                    "book-group-new",
                    "Add group…",
                    true,
                    valid,
                    |s, tx| {
                        s.keybook.group_name.clear();
                        s.keybook.adding_group = true;
                        tx.focus("book-group-name", true);
                    },
                )),
        )
        .child(filter_bar(
            s,
            "group-search",
            "Filter groups",
            &book.group_search,
            |s| &mut s.keybook.group_search,
            &results,
            enabled,
        ))
        .child(match_count(
            s,
            p,
            results.indices.len(),
            book.catalog.groups.len(),
        ))
        .children((!results.indices.is_empty()).then(|| {
            virtual_list(
                "book-group-list",
                "Saved groups",
                results.indices.clone(),
                results.generation,
                |s, i| format!("book-manage-{}", s.keybook.catalog.groups[i]),
                move |s, i| {
                    let name = s.keybook.catalog.groups[i].clone();
                    let node = list_row(
                        &s.appearance.palette,
                        &name,
                        "Recipient group",
                        false,
                        valid,
                    )
                    .label(format!("Inspect group {name}"));
                    if valid {
                        node.on_press_tx(move |s: &mut State, tx| {
                            s.inspect_listed_group(&name);
                            tx.focus_when_shown("book-group-back", true);
                        })
                    } else {
                        node
                    }
                },
            )
        }))
}

fn group_review(s: &State, p: &Palette, review: &GroupAddition) -> El {
    let enabled = s.editable();
    col()
        .gap(10.0)
        .child(ink(format!("Review additions to {}", review.target()), LABEL, p.ink).wrap_anywhere())
        .child(ink(
            "This includes checks hidden by search. Saved keys and nested groups contribute their current keys the next time you review queue recipients.",
            BODY,
            p.quiet,
        ).wrap())
        .child(scroll(
            "book-group-review-list",
            col().gap(6.0).children(review.members().iter().enumerate().map(|(index, member)| {
                let summary = member_summary(member);
                let node = button_node(p, format!("book-group-uncheck-{index}"), "Uncheck", false, enabled)
                    .label(format!("Uncheck {summary}"));
                let node = if enabled {
                    node.on_press(move |s: &mut State| s.uncheck_group_choice(index))
                } else {
                    node
                };
                row().w_full().items_center().gap(8.0)
                    .child(ink(summary, BODY, p.ink).wrap_anywhere().grow(1.0).min_w(0.0))
                    .child(node)
            }))
            .children(review.members().is_empty().then(|| ink("No members checked.", BODY, p.quiet))),
        ))
        .child(row().w_full().flex_wrap().gap(8.0)
            .child(button(p, "book-group-cancel", "Cancel", false, enabled, State::close_member_picker).autofocus())
            .child(button(p, "book-group-edit-checks", "Edit checks", false, enabled, |s, _| s.choose_keybook_tab(Tab::Browse)))
            .child(button(p, "book-group-apply", "Add these members", true, enabled && !review.members().is_empty(), State::apply_group_review)))
}

fn group_removal(s: &State, p: &Palette, removal: &GroupRemoval) -> El {
    let member = &removal.inspection.members()[removal.index];
    col()
        .gap(10.0)
        .child(ink(
            format!("Remove from {}", removal.inspection.name()),
            LABEL,
            p.ink,
        ).wrap_anywhere())
        .child(ink(member_summary(&removal.inspection.members()[removal.index]), BODY, p.ink).wrap_anywhere())
        .children(inline_key(p, member))
        .child(ink(
            "This removes only the direct membership. The recipient could still belong to the group through other members. Already confirmed queue keys do not change.",
            BODY,
            p.quiet,
        ).wrap())
        .child(row().w_full().flex_wrap().gap(8.0)
            .child(button(p, "book-group-cancel-remove", "Cancel", false, s.editable(), State::discard_review).autofocus())
            .child(button(p, "book-group-confirm-remove", "Remove this member", true, s.editable(), State::apply_group_removal)))
}

fn group_delete(s: &State, p: &Palette, group: &vaelcrypt_core::GroupInspection) -> El {
    col()
        .gap(10.0)
        .child(ink(format!("Delete group {}?", group.name()), LABEL, p.ink).wrap_anywhere())
        .child(ink(
            "This deletes direct memberships and references from other groups. The separate Saved public keys catalog, other groups and confirmed queue keys are unchanged.",
            BODY,
            p.warning,
        ).wrap())
        .children((!group.parents().is_empty()).then(|| scroll("book-group-parents", col().gap(4.0)
            .child(ink("Groups losing a direct reference:", LABEL, p.ink))
            .children(group.parents().iter().map(|name| ink(name, BODY, p.ink).wrap_anywhere())))))
        .children(group.members().iter().any(|member| matches!(member, Member::Key(_))).then(|| scroll(
            "book-group-inline-keys", col().gap(6.0).children(group.members().iter().filter_map(|member| inline_key(p, member))),
        )))
        .child(row().w_full().flex_wrap().gap(8.0)
            .child(button(p, "book-group-cancel-delete", "Cancel", false, s.editable(), State::discard_review).autofocus())
            .child(button(p, "book-group-confirm-delete", "Delete this group", true, s.editable(), State::apply_group_delete)))
}

fn inline_key(p: &Palette, member: &Member) -> Option<El> {
    let Member::Key(key) = member else {
        return None;
    };
    Some(col().gap(3.0)
        .child(ink("This inline recipient may have no other saved copy. Copy the full public key below before confirming, or use vcrypt group show --raw-members GROUP.", BODY, p.warning).wrap())
        .child(fingerprint(p, "Inline · ", &key.into()))
        .child(ink(key.as_str(), BODY.mono(), p.ink).wrap_anywhere().selectable(true)))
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
