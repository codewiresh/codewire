//! A personal or organization profile edit and what it reaches (#6339, #6354;
//! `docs/dev/SECRETS-AND-CREDENTIALS.md`). In the edit's own transaction, under
//! the profile's lock: the environments that select the profile, whether the
//! edit needs confirmation (direct delivery on a personal profile, or any
//! selecting environment on an organization profile), and one audit row.

use std::collections::{BTreeMap, BTreeSet};

use codewire_access::{AccessProfile, CredentialAuthKind, CredentialId, CredentialMetadata, Owner};
use codewire_platform_credentials::ProfileEdit;
use sqlx::{Postgres, Transaction};

/// The audit action of a personal profile edit.
pub const AUDIT_ACTION: &str = "access_profile.updated";

/// The audit action of an organization profile edit (#6354).
pub const ORG_AUDIT_ACTION: &str = "org.access_profile.updated";

/// Why a profile edit stopped to ask for explicit confirmation before committing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationKind {
    /// A personal profile edit moves a slot to a different directly delivered
    /// credential (a Claude or Codex ChatGPT sign-in) (#6339).
    DirectDelivery,
    /// An organization profile edit reaches one or more selecting environments
    /// in the organization (#6354).
    OrganizationEdit,
}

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

impl Reached {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::AtNextRestart => "at_next_restart",
            Self::Stopped => "stopped",
        }
    }

    pub fn is_running(self) -> bool {
        matches!(self, Self::Applied | Self::AtNextRestart)
    }
}

/// One environment an edit reaches: its id, its organization, its name, its
/// creator (`owner_id` and `owner_email`), and whether anyone but its creator
/// can open it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachedEnvironment {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub owner_id: String,
    pub owner_email: String,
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

#[derive(sqlx::FromRow)]
struct ReachedRow {
    id: String,
    org_id: String,
    name: Option<String>,
    desired_state: String,
    owner_id: String,
    shared: bool,
}

/// The environments that select `profile_id`, read in the edit's
/// transaction. Shared follows the rule that decides who can open an
/// environment: its creator, every current organization member when
/// `visibility = 'organization'`, and members with an explicit
/// `environment_access` grant, so it is shared when any current member other
/// than its creator can open it.
///
/// The profile service's least-privilege database role intentionally has no
/// `SELECT` privilege on `users.email`, so `owner_id` (`environments.created_by`)
/// identifies the environment's owner without widening table grants.
pub async fn reached(
    tx: &mut Transaction<'_, Postgres>,
    profile_id: &str,
) -> Result<Vec<ReachedEnvironment>, sqlx::Error> {
    let rows: Vec<ReachedRow> = sqlx::query_as(
        "SELECT e.id, e.org_id, e.name, e.desired_state, e.created_by AS owner_id, \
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
        .map(|row| ReachedEnvironment {
            name: row.name.unwrap_or_default(),
            reached: match row.desired_state.as_str() {
                "stopped" | "archived" => Reached::Stopped,
                _ => Reached::Applied,
            },
            id: row.id,
            org_id: row.org_id,
            owner_id: row.owner_id,
            owner_email: String::new(),
            shared: row.shared,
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

/// Whether `edit` requires explicit confirmation before committing, and why.
pub fn confirmation_kind(
    edit: &ProfileEdit,
    reached: &[ReachedEnvironment],
) -> Option<ConfirmationKind> {
    match edit.profile.owner {
        Owner::Organization(_) => {
            (!reached.is_empty()).then_some(ConfirmationKind::OrganizationEdit)
        }
        Owner::User(_) => needs_confirmation(edit).then_some(ConfirmationKind::DirectDelivery),
    }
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

/// Writes the edit's one audit row: for a personal profile,
/// `access_profile.updated`; for an organization profile,
/// `org.access_profile.updated` naming the organization, editor (`user_id`),
/// profile, new revision, changed slots by id and kind (never a value), reach
/// counts, reached environments, affected members, and confirmation flags.
pub async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    edit: &ProfileEdit,
    reached: &[ReachedEnvironment],
    reach: EditReach,
    confirmation_required: bool,
    confirmation_given: bool,
) -> Result<(), sqlx::Error> {
    let action = match edit.profile.owner {
        Owner::Organization(_) => ORG_AUDIT_ACTION,
        Owner::User(_) => AUDIT_ACTION,
    };
    sqlx::query(
        "INSERT INTO audit_logs (id, timestamp, action, user_id, ip_address, user_agent, metadata, severity) \
         VALUES ($1, NOW(), $2, $3, '', '', $4, 'info')",
    )
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(action)
    .bind(actor)
    .bind(audit_metadata(
        edit,
        reached,
        reach,
        confirmation_required,
        confirmation_given,
    ))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) fn audit_metadata(
    edit: &ProfileEdit,
    reached: &[ReachedEnvironment],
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
    match &edit.profile.owner {
        Owner::Organization(org_id) => {
            let reached_environments: Vec<serde_json::Value> = reached
                .iter()
                .map(|env| {
                    serde_json::json!({
                        "id": env.id,
                        "name": env.name,
                        "owner_id": env.owner_id,
                        "reached": env.reached.as_str(),
                    })
                })
                .collect();
            let affected_member_ids: Vec<&str> = reached
                .iter()
                .map(|env| env.owner_id.as_str())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            serde_json::json!({
                "org_id": org_id.as_str(),
                "profile_id": edit.profile.id.as_str(),
                "revision": edit.profile.revision,
                "slots": changed,
                "reach": {
                    "applied": reach.applied,
                    "at_next_restart": reach.at_next_restart,
                    "stopped": reach.stopped,
                },
                "reached_environments": reached_environments,
                "affected_member_ids": affected_member_ids,
                "confirmation_required": confirmation_required,
                "confirmation_given": confirmation_given,
            })
        }
        Owner::User(_) => serde_json::json!({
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
        }),
    }
}

#[cfg(test)]
#[path = "edit/tests.rs"]
mod tests;
