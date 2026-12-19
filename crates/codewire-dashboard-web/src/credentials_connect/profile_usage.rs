//! Assemble Settings → Credentials profile rows and attach the list of
//! profiles referencing each credential (for delete confirmation copy, #7263).

use std::collections::{BTreeMap, BTreeSet};

use codewire_proto::codewire::v1::AccessProfile;
use connectrpc::ConnectError;

use crate::environment_source_forms::exact_id;
use crate::view::{CredentialProfileEntryView, CredentialProfileRowView, CredentialRowView};

use super::{attention_view, invalid_metadata, slot_label};

pub(super) struct IndexedCredential {
    pub(super) display_name: String,
    pub(super) slot: &'static str,
    pub(super) form: &'static str,
    pub(super) status: &'static str,
    pub(super) status_tone: &'static str,
    pub(super) withheld: bool,
}

pub(super) fn build_profile_rows_and_usage(
    profiles: Vec<AccessProfile>,
    credential_index: &BTreeMap<String, IndexedCredential>,
    rows: &mut [CredentialRowView],
) -> Result<Vec<CredentialProfileRowView>, ConnectError> {
    let mut seen_profiles = BTreeSet::new();
    let mut credential_profiles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let github_connection = credential_index
        .iter()
        .find(|(_, entry)| entry.slot == "github")
        .map(|(id, entry)| (id.as_str(), entry));
    let mut profile_rows = Vec::with_capacity(profiles.len());
    for profile in profiles {
        if exact_id(&profile.id).is_err()
            || !seen_profiles.insert(profile.id.clone())
            || codewire_access::AccessProfileName::parse(&profile.name).is_err()
            || profile.revision == 0
            || profile.revision > i64::MAX as u64
            || profile.entries.len() > 32
        {
            return Err(invalid_metadata());
        }
        let mut selected = BTreeMap::new();
        let mut selected_registries = Vec::new();
        let mut selected_bound_tokens = Vec::new();
        let mut entries = Vec::with_capacity(profile.entries.len());
        let mut attention = Vec::new();
        for entry in profile.entries {
            let Some(indexed) = credential_index.get(&entry.credential_id) else {
                return Err(invalid_metadata());
            };
            credential_profiles
                .entry(entry.credential_id.clone())
                .or_default()
                .insert(profile.name.clone());
            let is_bound_slot = entry
                .capability_slot
                .strip_prefix("bound/")
                .is_some_and(|bound_id| bound_id == entry.credential_id);
            let is_bound_registry = indexed.slot == "registry" && is_bound_slot;
            let is_bound_token = indexed.slot == "bound" && is_bound_slot;
            if (!(is_bound_registry || is_bound_token) && entry.capability_slot != indexed.slot)
                || selected
                    .insert(entry.capability_slot.clone(), entry.credential_id.clone())
                    .is_some()
            {
                return Err(invalid_metadata());
            }
            if is_bound_registry {
                selected_registries.push(entry.credential_id.clone());
            } else if is_bound_token {
                selected_bound_tokens.push(entry.credential_id.clone());
            }
            let label = if is_bound_registry {
                "Container registry"
            } else if is_bound_token {
                "Proxy-injected token"
            } else {
                slot_label(&entry.capability_slot).ok_or_else(invalid_metadata)?
            };
            entries.push(CredentialProfileEntryView {
                slot: label,
                credential: indexed.display_name.clone(),
                status: indexed.status,
                status_tone: indexed.status_tone,
            });
            if indexed.withheld {
                attention.push(attention_view(indexed.form, &entry.credential_id));
            }
        }
        // Every profile includes the account's one GitHub connection. Show it,
        // or show it as missing until the account connects GitHub. A missing
        // connection grants nothing, so only an unusable one needs Reconnect.
        let (credential, status, status_tone) = github_connection.map_or_else(
            || ("missing".to_owned(), "Connect GitHub", "warning"),
            |(id, entry)| {
                if entry.withheld {
                    attention.push(attention_view("github", id));
                }
                (
                    format!("@{}", entry.display_name),
                    entry.status,
                    entry.status_tone,
                )
            },
        );
        entries.push(CredentialProfileEntryView {
            slot: "GitHub",
            credential,
            status,
            status_tone,
        });
        entries.sort_by(|a, b| a.slot.cmp(b.slot));
        // Each notice starts with its capability, so this is the entry order.
        attention.sort_unstable_by_key(|attention| attention.notice);
        profile_rows.push(CredentialProfileRowView {
            id: profile.id,
            name: profile.name,
            revision: profile.revision,
            is_default: profile.is_default,
            entries,
            attention,
            codex: selected.remove("codex").unwrap_or_default(),
            openai: selected.remove("openai").unwrap_or_default(),
            anthropic: selected.remove("anthropic").unwrap_or_default(),
            gemini: selected.remove("gemini").unwrap_or_default(),
            amp: selected.remove("amp").unwrap_or_default(),
            kimi: selected.remove("kimi").unwrap_or_default(),
            zai: selected.remove("zai").unwrap_or_default(),
            antigravity: selected.remove("antigravity").unwrap_or_default(),
            gmail: selected.remove("gmail").unwrap_or_default(),
            slack: selected.remove("slack").unwrap_or_default(),
            messaging: selected.remove("messaging").unwrap_or_default(),
            notion: selected.remove("notion").unwrap_or_default(),
            ssh: selected.remove("ssh").unwrap_or_default(),
            registries: selected_registries,
            bound_tokens: selected_bound_tokens,
        });
    }

    for row in rows {
        if let Some(names) = credential_profiles.remove(&row.id) {
            row.used_by_profiles = names.into_iter().collect();
        }
    }

    Ok(profile_rows)
}
