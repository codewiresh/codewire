//! Access profiles and environment bindings between the authority's records
//! and the wire.

use codewire_access::BoundCredentialSlot;

use super::*;

pub(super) type ParsedProfileEntries = (
    BTreeMap<CapabilitySlot, CredentialId>,
    BTreeMap<BoundCredentialSlot, CredentialId>,
);

/// Parse entries into fixed capability slots and `bound/<id>` slots. Every
/// profile includes the store's one GitHub connection, so a legacy client's
/// `github` entry is accepted and its credential ID discarded.
pub(super) fn profile_entries(
    entries: Vec<v1::AccessProfileEntry>,
) -> Result<ParsedProfileEntries, Status> {
    let mut parsed = BTreeMap::new();
    let mut bound_entries = BTreeMap::new();
    let mut github = false;
    for entry in entries {
        let credential =
            CredentialId::parse(entry.credential_id).map_err(status_for_access_error)?;
        if let Ok(bound_slot) = BoundCredentialSlot::parse(&entry.capability_slot) {
            if bound_slot.credential_id() != &credential {
                return Err(Status::invalid_argument(
                    "bound access profile slot does not match credential ID",
                ));
            }
            if bound_entries.insert(bound_slot, credential).is_some() {
                return Err(Status::invalid_argument(
                    "duplicate access profile bound credential slot",
                ));
            }
            continue;
        }
        let slot = CapabilitySlot::parse(entry.capability_slot).map_err(status_for_access_error)?;
        if slot == CapabilitySlot::github() {
            if std::mem::replace(&mut github, true) {
                return Err(Status::invalid_argument(
                    "duplicate access profile capability slot",
                ));
            }
            continue;
        }
        if parsed.insert(slot, credential).is_some() {
            return Err(Status::invalid_argument(
                "duplicate access profile capability slot",
            ));
        }
    }
    Ok((parsed, bound_entries))
}

pub(super) fn profile_record_to_proto(record: AccessProfileRecord) -> v1::AccessProfileRevision {
    profile_to_proto(
        record.profile,
        record.created_at_unix_ms,
        record.updated_at_unix_ms,
        record.is_default,
        None,
    )
}

pub(super) fn finish_profile_update(
    log: &BrokerLog,
    updated: crate::LocalProfileUpdate,
    running: &BTreeSet<EnvironmentId>,
) -> v1::AccessProfileRevision {
    let applied =
        u32::try_from(updated.bound_environments.intersection(running).count()).unwrap_or(u32::MAX);
    let stopped =
        u32::try_from(updated.bound_environments.difference(running).count()).unwrap_or(u32::MAX);
    let changes = format_slot_changes(
        &updated.previous_entries,
        &updated.record.profile.entries,
        &updated.previous_bound_entries,
        &updated.record.profile.bound_entries,
    );
    log.record(
        "access_profile_updated",
        &[
            ("profile", &updated.record.profile.id),
            ("revision", &updated.record.profile.revision),
            ("changes", &changes),
            ("applied", &applied),
            ("stopped", &stopped),
        ],
    );
    profile_to_proto(
        updated.record.profile,
        updated.record.created_at_unix_ms,
        updated.record.updated_at_unix_ms,
        updated.record.is_default,
        Some(v1::AccessProfileEditReach { applied, stopped }),
    )
}

fn format_slot_changes(
    before: &BTreeMap<CapabilitySlot, CredentialId>,
    after: &BTreeMap<CapabilitySlot, CredentialId>,
    before_bound: &BTreeMap<BoundCredentialSlot, CredentialId>,
    after_bound: &BTreeMap<BoundCredentialSlot, CredentialId>,
) -> String {
    let mut parts = Vec::new();
    for slot in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
        let old = before.get(slot);
        let new = after.get(slot);
        if old == new {
            continue;
        }
        let old = old.map_or("none", CredentialId::as_str);
        let new = new.map_or("none", CredentialId::as_str);
        parts.push(format!("{slot}:{old}..{new}"));
    }
    for slot in before_bound
        .keys()
        .chain(after_bound.keys())
        .collect::<BTreeSet<_>>()
    {
        let old = before_bound.get(slot);
        let new = after_bound.get(slot);
        if old == new {
            continue;
        }
        let old = old.map_or("none", CredentialId::as_str);
        let new = new.map_or("none", CredentialId::as_str);
        parts.push(format!("{slot}:{old}..{new}"));
    }
    if parts.is_empty() {
        "none".to_owned()
    } else {
        parts.join("/")
    }
}

pub(super) fn profile_revision_to_proto(
    record: AccessProfileRevisionRecord,
) -> v1::AccessProfileRevision {
    profile_to_proto(
        record.profile,
        record.profile_created_at_unix_ms,
        record.revision_created_at_unix_ms,
        record.is_default,
        None,
    )
}

fn profile_to_proto(
    profile: codewire_access::AccessProfile,
    profile_created_at_unix_ms: u64,
    revision_created_at_unix_ms: u64,
    is_default: bool,
    edit_reach: Option<v1::AccessProfileEditReach>,
) -> v1::AccessProfileRevision {
    v1::AccessProfileRevision {
        id: profile.id.to_string(),
        name: profile.name.to_string(),
        revision: profile.revision,
        entries: profile
            .entries
            .into_iter()
            .map(|(slot, credential)| v1::AccessProfileEntry {
                capability_slot: slot.to_string(),
                credential_id: credential.to_string(),
            })
            .chain(profile.bound_entries.into_iter().map(|(slot, credential)| {
                v1::AccessProfileEntry {
                    capability_slot: slot.to_string(),
                    credential_id: credential.to_string(),
                }
            }))
            .collect(),
        profile_created_at_unix_ms,
        revision_created_at_unix_ms,
        is_default,
        edit_reach,
    }
}

pub(super) fn environment_binding_to_proto(
    record: EnvironmentAccessBindingRecord,
) -> v1::EnvironmentAccessBinding {
    v1::EnvironmentAccessBinding {
        environment_id: record.binding.environment_id.to_string(),
        profile_id: record.binding.profile_id.to_string(),
        profile_revision: record.binding.profile_revision,
        created_at_unix_ms: record.created_at_unix_ms,
        updated_at_unix_ms: record.updated_at_unix_ms,
    }
}

pub(super) fn collect_profile_refresh_requests(
    entries: &HashMap<EnvironmentId, BrokerProcessEntry>,
    profile_id: &AccessProfileId,
    new_revision: u64,
) -> (BTreeSet<EnvironmentId>, Vec<BrokerEnsureRequest>) {
    let mut running = BTreeSet::new();
    let mut requests = Vec::new();
    for entry in entries.values() {
        let Some(binding) = entry.local_profile.as_ref() else {
            continue;
        };
        if &binding.profile_id != profile_id || entry.task.is_finished() {
            continue;
        }
        if binding.profile_revision >= new_revision {
            running.insert(entry.config.environment_id.clone());
            continue;
        }
        let mut updated = binding.clone();
        updated.profile_revision = new_revision;
        requests.push(BrokerEnsureRequest {
            environment_id: entry.config.environment_id.clone(),
            environment_generation: entry.generation,
            environment_name: entry.config.environment_name.clone(),
            runner_socket: entry.config.runner_socket.clone(),
            projection: entry.projection.clone(),
            platform: entry.platform.clone(),
            local_profile: Some(updated),
            network_policy_allows_github: entry.config.network_policy_allows_github,
            network_policy_allowed_hosts: entry.config.network_policy_allowed_hosts.clone(),
            boot_secrets: entry.boot_secrets.clone(),
        });
    }
    (running, requests)
}

pub(super) fn profile_id(value: String) -> Result<AccessProfileId, Status> {
    AccessProfileId::parse(value).map_err(status_for_access_error)
}
