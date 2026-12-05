//! A personal profile edit and what it reaches (#6339;
//! `docs/dev/SECRETS-AND-CREDENTIALS.md`, "Profile edits reach running
//! environments"). In the edit's own transaction, under the profile's lock:
//! the environments that select the profile, whether the edit needs its
//! owner's confirmation because it moves a slot to a different credential
//! that is delivered into the environment itself, and one audit row.

use std::collections::{BTreeMap, BTreeSet};

use codewire_access::{AccessProfile, CredentialAuthKind, CredentialId, CredentialMetadata};
use codewire_platform_credentials::ProfileEdit;
use sqlx::{Postgres, Transaction};

/// The audit action of a profile edit.
pub const AUDIT_ACTION: &str = "access_profile.updated";

/// When an environment that selects the profile gets the edit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reached {
    /// Running and following the profile: on its next request.
    Applied,
    /// Running on a binding that could not hot-sync live: at its next start.
    AtNextRestart,
    /// Stopped: when it starts.
    Stopped,
}

/// One environment an edit reaches: its id, its organization, its name, and
/// whether anyone but its creator can open it. Only id, name and shared cross
/// the confirmation wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachedEnvironment {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub shared: bool,
    pub reached: Reached,
}

/// How many environments an edit reached, by when.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EditReach {
    pub applied: u32,
    pub at_next_restart: u32,
    pub stopped: u32,
}

impl EditReach {
    pub fn of(environments: &[ReachedEnvironment]) -> Self {
        let count = |reached: Reached| {
            u32::try_from(environments.iter().filter(|e| e.reached == reached).count())
                .unwrap_or(u32::MAX)
        };
        Self {
            applied: count(Reached::Applied),
            at_next_restart: count(Reached::AtNextRestart),
            stopped: count(Reached::Stopped),
        }
    }
}

/// The environments that select `profile_id`, read in the edit's
/// transaction. Shared follows the rule that decides who can open an
/// environment: its creator, every current organization member when
/// `visibility = 'organization'`, and members with an explicit
/// `environment_access` grant, so it is shared when any current member other
/// than its creator can open it.
pub async fn reached(
    tx: &mut Transaction<'_, Postgres>,
    profile_id: &str,
) -> Result<Vec<ReachedEnvironment>, sqlx::Error> {
    let rows: Vec<(String, String, Option<String>, String, bool)> = sqlx::query_as(
        "SELECT e.id, e.org_id, e.name, e.desired_state, \
           ((e.visibility = 'organization' \
             AND EXISTS (SELECT 1 FROM org_members m WHERE m.org_id = e.org_id \
                           AND m.user_id <> e.created_by)) \
            OR EXISTS (SELECT 1 FROM environment_access a \
                       JOIN org_members m ON m.org_id = e.org_id AND m.user_id = a.user_id \
                       WHERE a.environment_id = e.id AND a.user_id <> e.created_by)) AS shared \
         FROM platform_environment_access_bindings b \
         JOIN environments e ON e.id = b.environment_id \
         WHERE b.profile_id = $1 AND e.desired_state <> 'destroyed' \
         ORDER BY e.id",
    )
    .bind(profile_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, org_id, name, desired, shared)| ReachedEnvironment {
            name: name.unwrap_or_default(),
            reached: match desired.as_str() {
                "stopped" | "archived" => Reached::Stopped,
                _ => Reached::Applied,
            },
            id,
            org_id,
            shared,
        })
        .collect())
}

/// A credential the broker delivers into the environment itself rather
/// than behind the front door: a Codex ChatGPT sign-in or a Claude sign-in
/// ("Direct delivery exceptions").
fn delivered_directly(metadata: &CredentialMetadata) -> bool {
    match metadata.authentication_kind {
        CredentialAuthKind::ClaudeSignIn => true,
        CredentialAuthKind::OAuth => metadata.provider.as_str() == "openai",
        _ => false,
    }
}

/// Whether `edit` moves some slot to a different credential that is
/// delivered directly. Moving a slot away from one needs no confirmation.
pub fn needs_confirmation(edit: &ProfileEdit) -> bool {
    edit.profile.entries.iter().any(|(slot, credential)| {
        edit.previous.entries.get(slot) != Some(credential)
            && edit.after.get(credential).is_some_and(delivered_directly)
    })
}

/// Whether `confirmed` is exactly the environments `reached` lists, with no
/// duplicates.
pub fn confirms(confirmed: &[String], reached: &[ReachedEnvironment]) -> bool {
    let mut seen = BTreeSet::new();
    if !confirmed.iter().all(|id| seen.insert(id.as_str())) {
        return false;
    }
    let reached: BTreeSet<&str> = reached.iter().map(|e| e.id.as_str()).collect();
    seen == reached
}

/// Per-Sandbox `sandbox_audit_events` credential changes (`Detached` then
/// `Attached`) for every slot changed by `edit`, in canonical slot order
/// (#6339). Never includes credential material.
pub fn sandbox_credential_events(edit: &ProfileEdit) -> Vec<crate::audit::Credentials> {
    let slots: BTreeSet<_> = edit
        .previous
        .entries
        .keys()
        .chain(edit.profile.entries.keys())
        .collect();
    let mut events = Vec::new();
    for slot in slots {
        let before = edit.previous.entries.get(slot);
        let after = edit.profile.entries.get(slot);
        if before == after {
            continue;
        }
        if let Some(id) = before
            && let Some(meta) = edit.before.get(id)
        {
            events.push(crate::audit::Credentials::Detached {
                provider: meta.provider.as_str().to_owned(),
                name: meta.display_name.clone(),
            });
        }
        if let Some(id) = after
            && let Some(meta) = edit.after.get(id)
        {
            events.push(crate::audit::Credentials::Attached {
                provider: meta.provider.as_str().to_owned(),
                name: meta.display_name.clone(),
            });
        }
    }
    events
}

/// Writes the edit's one audit row: the profile, its new revision, each
/// changed slot's credential before and after by id and kind, never a value,
/// what it reached, and whether a confirmation was required and given.
pub async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    edit: &ProfileEdit,
    reach: EditReach,
    confirmation_required: bool,
    confirmation_given: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_logs (id, timestamp, action, user_id, ip_address, user_agent, metadata, severity) \
         VALUES ($1, NOW(), $2, $3, '', '', $4, 'info')",
    )
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(AUDIT_ACTION)
    .bind(actor)
    .bind(audit_metadata(
        edit,
        reach,
        confirmation_required,
        confirmation_given,
    ))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn audit_metadata(
    edit: &ProfileEdit,
    reach: EditReach,
    confirmation_required: bool,
    confirmation_given: bool,
) -> serde_json::Value {
    let side = |profile: &AccessProfile,
                credentials: &BTreeMap<CredentialId, CredentialMetadata>,
                slot| {
        profile.entries.get(slot).map(|id| {
            serde_json::json!({
                "credential_id": id.as_str(),
                "kind": credentials.get(id).map(|metadata| metadata.authentication_kind),
            })
        })
    };
    let slots: BTreeSet<_> = edit
        .previous
        .entries
        .keys()
        .chain(edit.profile.entries.keys())
        .collect();
    let changed: Vec<serde_json::Value> = slots
        .into_iter()
        .filter(|slot| edit.previous.entries.get(*slot) != edit.profile.entries.get(*slot))
        .map(|slot| {
            serde_json::json!({
                "slot": slot.as_str(),
                "before": side(&edit.previous, &edit.before, slot),
                "after": side(&edit.profile, &edit.after, slot),
            })
        })
        .collect();
    serde_json::json!({
        "profile_id": edit.profile.id.as_str(),
        "revision": edit.profile.revision,
        "slots": changed,
        "reach": {
            "applied": reach.applied,
            "at_next_restart": reach.at_next_restart,
            "stopped": reach.stopped,
        },
        "confirmation_required": confirmation_required,
        "confirmation_given": confirmation_given,
    })
}

#[cfg(test)]
#[path = "edit/tests.rs"]
mod tests;
