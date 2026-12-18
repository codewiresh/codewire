//! Personal, material-free access-profile APIs.
//!
//! Authentication supplies the owner. Environment selection additionally locks
//! current creator/membership/organization authority in the same transaction as
//! the profile store's existing generation, revision and credential fences.
//! No KEK provider or protected-material accessor enters this service.

use std::collections::{BTreeMap, BTreeSet};

use codewire_access::{
    AccessProfile, AccessProfileId, AccessProfileName, BoundCredentialSlot, CapabilitySlot,
    CredentialId, EnvironmentAccessBinding, EnvironmentId, GrantContext, GrantPlacement, Owner,
    OwnerId, builtin_provider_catalog,
};
use codewire_platform_credentials::{
    PlatformAccessProfileStore, PlatformBindingMetadata, PlatformProfileError,
};
use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgPool, Postgres, Transaction};

pub mod edit;

/// What [`AccessProfiles::update`] did: committed the edit and counted where
/// it applied, or rolled it back because confirmation of exactly the reached
/// environments is required (direct delivery on a personal profile under #6339,
/// or any selecting environment on an organization profile under #6354).
pub enum ProfileUpdate {
    Updated {
        profile: AccessProfile,
        default: bool,
        reach: edit::EditReach,
    },
    ConfirmationRequired {
        kind: edit::ConfirmationKind,
        reached: Vec<edit::ReachedEnvironment>,
    },
}

/// Account-scoped profile metadata and explicit environment selections.
#[derive(Clone)]
pub struct AccessProfiles {
    pool: PgPool,
    profiles: PlatformAccessProfileStore,
}

impl AccessProfiles {
    pub fn new(pool: PgPool) -> Self {
        Self {
            profiles: PlatformAccessProfileStore::new(pool.clone(), builtin_provider_catalog()),
            pool,
        }
    }

    /// The same profiles with `bound` as the store's statement and idle
    /// ceiling; see [`PlatformAccessProfileStore::with_statement_timeout`].
    pub fn with_statement_timeout(self, bound: std::time::Duration) -> Self {
        Self {
            pool: self.pool,
            profiles: self.profiles.with_statement_timeout(bound),
        }
    }

    /// One page with the owner's default profile first, then the remaining
    /// profiles in ID order, each with whether it is the default.
    pub async fn list(
        &self,
        user: &AuthUser,
        page_size: i32,
        page_token: &str,
    ) -> AppResult<(Vec<(AccessProfile, bool)>, String)> {
        let owner = personal_owner(user)?;
        let (limit, after) = pagination(page_size, page_token)?;
        // One extra row determines whether another page really exists. There
        // is no total-count query or hidden all-pages fetch in the server.
        let (mut profiles, default) = self
            .profiles
            .list_with_default(&owner, after.as_ref(), limit + 1)
            .await
            .map_err(profile_error)?;
        let next = if profiles.len() > limit as usize {
            profiles.truncate(limit as usize);
            profiles
                .last()
                .expect("positive page size")
                .id
                .as_str()
                .to_owned()
        } else {
            String::new()
        };
        let profiles = profiles
            .into_iter()
            .map(|profile| {
                let is_default = default.as_ref() == Some(&profile.id);
                (profile, is_default)
            })
            .collect();
        Ok((profiles, next))
    }

    /// Whether `profile` is the user's default, read after the operation that
    /// returned it.
    async fn with_default(
        &self,
        owner: &Owner,
        profile: AccessProfile,
    ) -> AppResult<(AccessProfile, bool)> {
        let default = self
            .profiles
            .default_profile(owner)
            .await
            .map_err(profile_error)?;
        let is_default = default.as_ref() == Some(&profile.id);
        Ok((profile, is_default))
    }

    /// Make one of the user's profiles their default; see
    /// [`PlatformAccessProfileStore::set_default`].
    pub async fn set_default(&self, user: &AuthUser, id: &str) -> AppResult<AccessProfile> {
        let owner = personal_owner(user)?;
        self.profiles
            .set_default(&owner, &profile_id(id)?)
            .await
            .map_err(profile_error)
    }

    pub async fn get(
        &self,
        user: &AuthUser,
        selector: ProfileSelector<'_>,
        revision: Option<u64>,
    ) -> AppResult<(AccessProfile, bool)> {
        let owner = personal_owner(user)?;
        if let Some(revision) = revision {
            positive_revision(revision)?;
        }
        let profile = match selector {
            ProfileSelector::Id(id) => self.profiles.get(&owner, &profile_id(id)?).await,
            ProfileSelector::Name(name) => {
                self.profiles.resolve(&owner, &profile_name(name)?).await
            }
        }
        .map_err(profile_error)?;
        let profile = match revision {
            None => profile,
            Some(revision) => self
                .profiles
                .get_revision(&owner, &profile.id, revision)
                .await
                .map_err(profile_error)?,
        };
        self.with_default(&owner, profile).await
    }

    /// One page of a profile's revisions, newest first, each with when it was
    /// made in Unix milliseconds; whether the profile is the default; and the
    /// next page's token, empty after the oldest revision (#4717).
    pub async fn list_revisions(
        &self,
        user: &AuthUser,
        id: &str,
        page_size: i32,
        page_token: &str,
    ) -> AppResult<(Vec<(AccessProfile, i64)>, bool, String)> {
        let owner = personal_owner(user)?;
        let limit = match page_size {
            0 => 50,
            1..=100 => page_size as u32,
            _ => return Err(invalid_profile()),
        };
        let before = if page_token.is_empty() {
            None
        } else {
            let revision = page_token.parse::<u64>().map_err(|_| invalid_profile())?;
            positive_revision(revision)?;
            Some(revision)
        };
        // One extra row determines whether another page really exists.
        let (mut revisions, is_default) = self
            .profiles
            .list_revisions(&owner, &profile_id(id)?, before, limit + 1)
            .await
            .map_err(profile_error)?;
        let next = if revisions.len() > limit as usize {
            revisions.truncate(limit as usize);
            revisions
                .last()
                .expect("positive page size")
                .0
                .revision
                .to_string()
        } else {
            String::new()
        };
        Ok((revisions, is_default, next))
    }

    pub async fn create(
        &self,
        user: &AuthUser,
        name: &str,
        entries: BTreeMap<CapabilitySlot, CredentialId>,
    ) -> AppResult<(AccessProfile, bool)> {
        self.create_with_bound(user, name, entries, BTreeMap::new())
            .await
    }

    pub async fn create_with_bound(
        &self,
        user: &AuthUser,
        name: &str,
        entries: BTreeMap<CapabilitySlot, CredentialId>,
        bound_entries: BTreeMap<BoundCredentialSlot, CredentialId>,
    ) -> AppResult<(AccessProfile, bool)> {
        let owner = personal_owner(user)?;
        let profile = self
            .profiles
            .create_with_bound(&owner, profile_name(name)?, entries, bound_entries)
            .await
            .map_err(profile_error)?;
        self.with_default(&owner, profile).await
    }

    pub async fn update(
        &self,
        user: &AuthUser,
        id: &str,
        expected_revision: u64,
        entries: BTreeMap<CapabilitySlot, CredentialId>,
        confirmed: Option<&[String]>,
    ) -> AppResult<ProfileUpdate> {
        self.update_with_bound(
            user,
            id,
            expected_revision,
            entries,
            BTreeMap::new(),
            confirmed,
        )
        .await
    }

    pub async fn update_with_bound(
        &self,
        user: &AuthUser,
        id: &str,
        expected_revision: u64,
        entries: BTreeMap<CapabilitySlot, CredentialId>,
        bound_entries: BTreeMap<BoundCredentialSlot, CredentialId>,
        confirmed: Option<&[String]>,
    ) -> AppResult<ProfileUpdate> {
        user.require_account_credential()?;
        positive_revision(expected_revision)?;
        let id = profile_id(id)?;
        let mut tx = self
            .profiles
            .begin_transaction()
            .await
            .map_err(profile_error)?;
        let owner = resolve_edit_owner(&mut tx, user, &id).await?;
        let edit = self
            .profiles
            .update_in_with_bound(
                &mut tx,
                &owner,
                &id,
                expected_revision,
                entries,
                bound_entries,
            )
            .await
            .map_err(profile_error)?;
        let mut reached = edit::reached(&mut tx, edit.profile.id.as_str())
            .await
            .map_err(database_error)?;
        let confirmation_kind = edit::confirmation_kind(&edit, &reached);
        let confirmation_required = confirmation_kind.is_some();
        if let Some(kind) = confirmation_kind
            && !confirmed.is_some_and(|ids| edit::confirms(ids, &reached))
        {
            tx.rollback().await.map_err(database_error)?;
            return Ok(ProfileUpdate::ConfirmationRequired { kind, reached });
        }
        let mut reverted_envs = BTreeSet::new();
        for binding in &edit.advanced_bindings {
            if sync_live_workspace_binding(
                &mut tx,
                &edit.profile.id,
                &binding.environment_id,
                binding.previous_revision,
                edit.profile.revision,
            )
            .await?
                == LiveSyncOutcome::RevertedToPreviousRevision
            {
                reverted_envs.insert(binding.environment_id.as_str().to_owned());
            }
        }
        for env in &mut reached {
            if env.reached == edit::Reached::Applied && reverted_envs.contains(&env.id) {
                env.reached = edit::Reached::AtNextRestart;
            }
        }
        let reach = edit::EditReach::of(&reached);
        edit::audit(
            &mut tx,
            &user.user_id,
            &edit,
            &reached,
            reach,
            confirmation_required,
            confirmation_required,
        )
        .await
        .map_err(database_error)?;
        tx.commit().await.map_err(database_error)?;

        // Record per-Sandbox audit events (`sandbox_audit_events`) for each
        // running Sandbox where the edit applied live (#6339, #6354).
        // Best-effort after commit, matching `record_policy_edited`.
        let sandbox_events = edit::sandbox_credential_events(&edit);
        if !sandbox_events.is_empty() {
            for env in reached
                .iter()
                .filter(|e| e.reached == edit::Reached::Applied)
            {
                for event in &sandbox_events {
                    crate::connect::audit::record_action(
                        &self.pool,
                        None,
                        user,
                        &env.org_id,
                        &env.id,
                        crate::audit::What::Credentials(event.clone()),
                    )
                    .await;
                }
            }
        }

        let (profile, default) = match owner {
            Owner::User(_) => self.with_default(&owner, edit.profile).await?,
            Owner::Organization(_) => (edit.profile, false),
        };
        Ok(ProfileUpdate::Updated {
            profile,
            default,
            reach,
        })
    }

    /// Relabel only: the current revision, entries and bindings are unchanged.
    /// Both names use create's rules; a stale revision or name, or a taken
    /// name, conflicts.
    pub async fn rename(
        &self,
        user: &AuthUser,
        id: &str,
        expected_revision: u64,
        expected_name: &str,
        name: &str,
    ) -> AppResult<(AccessProfile, bool)> {
        let owner = personal_owner(user)?;
        positive_revision(expected_revision)?;
        let profile = self
            .profiles
            .rename(
                &owner,
                &profile_id(id)?,
                expected_revision,
                &profile_name(expected_name)?,
                profile_name(name)?,
            )
            .await
            .map_err(profile_error)?;
        self.with_default(&owner, profile).await
    }

    pub async fn delete(&self, user: &AuthUser, id: &str, expected_revision: u64) -> AppResult<()> {
        let owner = personal_owner(user)?;
        positive_revision(expected_revision)?;
        self.profiles
            .delete(&owner, &profile_id(id)?, expected_revision)
            .await
            .map_err(profile_error)
    }

    pub async fn get_binding(
        &self,
        user: &AuthUser,
        environment: &str,
    ) -> AppResult<PlatformBindingMetadata> {
        let owner = personal_owner(user)?;
        let environment = environment_id(environment)?;
        let mut tx = self
            .profiles
            .begin_transaction()
            .await
            .map_err(profile_error)?;
        let context = authorize_environment(&mut tx, &owner, &environment).await?;
        let metadata = self
            .profiles
            .get_binding_metadata_in(&mut tx, &context)
            .await
            .map_err(profile_error)?;
        require_personal_profile(&mut tx, &owner, &metadata.binding.profile_id).await?;
        tx.commit().await.map_err(database_error)?;
        Ok(metadata)
    }
}

pub enum ProfileSelector<'a> {
    Id(&'a str),
    Name(&'a str),
}

/// Split raw profile entry pairs into built-in capability slots and host-bound
/// credential slots (`bound/<credential_id>`), rejecting duplicates and
/// malformed identifiers (#5967).
pub fn profile_entries_with_bound<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> AppResult<(
    BTreeMap<CapabilitySlot, CredentialId>,
    BTreeMap<BoundCredentialSlot, CredentialId>,
)> {
    let mut capability_entries = BTreeMap::new();
    let mut bound_entries = BTreeMap::new();
    let mut github = false;
    for (slot, id) in entries {
        if capability_entries.len() + bound_entries.len() >= 128 {
            return Err(invalid_profile());
        }
        let id = CredentialId::parse(id).map_err(|_| invalid_profile())?;
        if slot.starts_with("bound/") {
            let bound = BoundCredentialSlot::parse(slot).map_err(|_| invalid_profile())?;
            if bound.credential_id() != &id {
                return Err(invalid_profile());
            }
            if bound_entries.insert(bound, id).is_some() {
                return Err(invalid_profile());
            }
            continue;
        }
        let slot = CapabilitySlot::parse(slot).map_err(|_| invalid_profile())?;
        if slot == CapabilitySlot::github() {
            if std::mem::replace(&mut github, true) {
                return Err(invalid_profile());
            }
            continue;
        }
        if capability_entries.insert(slot, id).is_some() {
            return Err(invalid_profile());
        }
    }
    Ok((capability_entries, bound_entries))
}

/// Preserve duplicate detection before constructing the canonical entry map.
/// Every personal profile includes the owner's one GitHub connection, so a
/// legacy client's `github` entry is accepted and its credential ID discarded.
pub fn profile_entries<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> AppResult<BTreeMap<CapabilitySlot, CredentialId>> {
    let (capability_entries, bound_entries) = profile_entries_with_bound(entries)?;
    if !bound_entries.is_empty() {
        return Err(invalid_profile());
    }
    Ok(capability_entries)
}

pub fn parse_binding(
    environment: &str,
    profile: &str,
    revision: u64,
) -> AppResult<EnvironmentAccessBinding> {
    positive_revision(revision)?;
    Ok(EnvironmentAccessBinding {
        environment_id: environment_id(environment)?,
        profile_id: profile_id(profile)?,
        profile_revision: revision,
    })
}

fn personal_owner(user: &AuthUser) -> AppResult<Owner> {
    user.require_account_credential()?;
    Ok(Owner::User(
        OwnerId::parse(&user.user_id).map_err(|_| AppError::Unauthorized)?,
    ))
}

/// Whether `role` in `org_members` may edit an organization access profile (#6354).
fn can_edit_organization_profile(role: &str) -> bool {
    matches!(role, "owner" | "admin")
}

/// Resolve and authorize the owner of `profile_id` for an edit inside the
/// edit's transaction:
/// - Personal profiles belong solely to their `user_id`.
/// - Organization profiles lock the active organization owner first and require
///   an `owner` or `admin` row in `org_members` (`FOR SHARE`). Non-members
///   receive `NotFound` so profile existence is never leaked across tenants;
///   regular members receive `Forbidden`.
async fn resolve_edit_owner(
    tx: &mut Transaction<'_, Postgres>,
    user: &AuthUser,
    profile_id: &AccessProfileId,
) -> AppResult<Owner> {
    let row: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT user_id, organization_id FROM platform_access_profiles WHERE id=$1")
            .bind(profile_id.as_str())
            .fetch_optional(&mut **tx)
            .await
            .map_err(database_error)?;
    match row {
        Some((Some(uid), None)) if uid == user.user_id => Ok(Owner::User(
            OwnerId::parse(uid).map_err(|_| AppError::Unauthorized)?,
        )),
        Some((None, Some(org_id))) => {
            let active: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner('organization', $1::text)",
            )
            .bind(&org_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(database_error)?;
            if !active {
                return Err(not_found());
            }
            let role: Option<String> = sqlx::query_scalar(
                "SELECT role FROM org_members WHERE org_id=$1 AND user_id=$2 FOR SHARE",
            )
            .bind(&org_id)
            .bind(&user.user_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(database_error)?;
            let Some(role) = role else {
                return Err(not_found());
            };
            if !can_edit_organization_profile(&role) {
                return Err(AppError::Forbidden);
            }
            Ok(Owner::Organization(
                OwnerId::parse(org_id).map_err(|_| unavailable())?,
            ))
        }
        _ => Err(not_found()),
    }
}

async fn authorize_environment(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
    environment: &EnvironmentId,
) -> AppResult<GrantContext> {
    // Discover only coordinates, never infer authorization from a creator ACL
    // shortcut. Re-read the exact row after owner locks in the store's order.
    let organization: String =
        sqlx::query_scalar("SELECT org_id FROM environments WHERE id=$1 AND created_by=$2")
            .bind(environment.as_str())
            .bind(owner.id().as_str())
            .fetch_optional(&mut **tx)
            .await
            .map_err(database_error)?
            .ok_or_else(not_found)?;
    for (kind, id) in [
        ("user", owner.id().as_str()),
        ("organization", organization.as_str()),
    ] {
        let active: bool =
            sqlx::query_scalar("SELECT public.codewire_platform_lock_owner($1::text,$2::text)")
                .bind(kind)
                .bind(id)
                .fetch_one(&mut **tx)
                .await
                .map_err(database_error)?;
        if !active {
            return Err(not_found());
        }
    }
    let sql = "SELECT environment_operation_generation FROM environments \
         WHERE id=$1 AND created_by=$2 AND org_id=$3 AND type='sandbox' \
         AND desired_state<>'destroyed' AND state NOT IN ('destroyed','destroying') \
         AND deletion_requested_at IS NULL FOR SHARE";
    let generation: i64 = sqlx::query_scalar(sql)
        .bind(environment.as_str())
        .bind(owner.id().as_str())
        .bind(&organization)
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)?;
    if generation <= 0 {
        return Err(AppError::Precondition(
            "environment operation has not been admitted".into(),
        ));
    }
    let membership: Option<String> =
        sqlx::query_scalar("SELECT id FROM org_members WHERE user_id=$1 AND org_id=$2 FOR SHARE")
            .bind(owner.id().as_str())
            .bind(&organization)
            .fetch_optional(&mut **tx)
            .await
            .map_err(database_error)?;
    if membership.is_none() {
        return Err(not_found());
    }
    Ok(GrantContext {
        environment_id: environment.clone(),
        environment_generation: generation as u64,
        placement: GrantPlacement::Platform,
        user_id: owner.id().clone(),
        organization_id: Some(OwnerId::parse(organization).map_err(|_| unavailable())?),
        allow_personal_credentials: true,
        authorized_credentials: BTreeSet::new(),
    })
}

async fn require_personal_profile(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
    profile: &AccessProfileId,
) -> AppResult<()> {
    let found: Option<String> = sqlx::query_scalar(
        "SELECT id FROM platform_access_profiles WHERE id=$1 AND user_id=$2 AND organization_id IS NULL FOR SHARE",
    ).bind(profile.as_str()).bind(owner.id().as_str())
        .fetch_optional(&mut **tx).await.map_err(database_error)?;
    if found.is_some() {
        Ok(())
    } else {
        Err(not_found())
    }
}

fn pagination(size: i32, token: &str) -> AppResult<(u32, Option<AccessProfileId>)> {
    let size = match size {
        0 => 100,
        1..=100 => size as u32,
        _ => return Err(invalid_profile()),
    };
    let after = if token.is_empty() {
        None
    } else {
        Some(profile_id(token)?)
    };
    Ok((size, after))
}

fn profile_id(value: &str) -> AppResult<AccessProfileId> {
    AccessProfileId::parse(value).map_err(|_| invalid_profile())
}
fn profile_name(value: &str) -> AppResult<AccessProfileName> {
    AccessProfileName::parse(value).map_err(|_| invalid_profile())
}
fn environment_id(value: &str) -> AppResult<EnvironmentId> {
    EnvironmentId::parse(value).map_err(|_| invalid_binding())
}
fn positive_revision(value: u64) -> AppResult<()> {
    if value == 0 || value > i64::MAX as u64 {
        Err(invalid_profile())
    } else {
        Ok(())
    }
}
fn invalid_profile() -> AppError {
    AppError::BadRequest("invalid access profile, entries, revision or pagination".into())
}
fn invalid_binding() -> AppError {
    AppError::BadRequest("invalid environment access-profile binding".into())
}
fn not_found() -> AppError {
    AppError::NotFound("access profile or authorized environment not found".into())
}
fn unavailable() -> AppError {
    AppError::ServiceUnavailable("access profile service unavailable".into())
}
fn database_error(_: sqlx::Error) -> AppError {
    unavailable()
}

#[derive(Debug, PartialEq, Eq)]
enum LiveBindingSyncPlan {
    /// Update `sandbox_workspace_bindings` to match the advanced profile revision.
    Update(crate::worker::workspace_binding::CapturedBootstrap),
    /// Leave this environment's `platform_environment_access_bindings.profile_revision`
    /// at its previous revision so it never diverges from `sandbox_workspace_bindings`.
    RevertToPreviousRevision,
}

fn plan_live_workspace_binding_sync(
    captured: Option<crate::worker::workspace_binding::CapturedBootstrap>,
) -> LiveBindingSyncPlan {
    match captured {
        Some(captured) => LiveBindingSyncPlan::Update(captured),
        None => LiveBindingSyncPlan::RevertToPreviousRevision,
    }
}

/// Synchronize any live Pod-scoped workspace binding for `environment_id` after
/// its bound personal profile advanced to a new revision (#6736). Runs inside
/// the profile update transaction so the credential relay, egress assignment
/// watch, and credential service observe the updated `managed_credential_clients`
/// and `projection_selection_sha256` atomically with `profile_revision`.
///
/// If loading the environment fails while a live Pod binding exists, the error
/// propagates so the entire transaction rolls back rather than committing
/// mismatched revisions. If `pod_scope_capture` returns `None` (e.g., a newly
/// added slot collides with a project environment key) or the live Pod binding's
/// `operation_generation` no longer matches, this environment's
/// `platform_environment_access_bindings.profile_revision` is reverted to
/// `previous_revision` inside the same transaction so both tables stay aligned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiveSyncOutcome {
    AppliedOrNoLivePod,
    RevertedToPreviousRevision,
}

async fn sync_live_workspace_binding(
    tx: &mut Transaction<'_, Postgres>,
    profile_id: &AccessProfileId,
    environment_id: &EnvironmentId,
    previous_revision: u64,
    new_revision: u64,
) -> AppResult<LiveSyncOutcome> {
    let live_pods: Vec<(String, String)> = sqlx::query_as(
        "SELECT pod_uid, managed_credential_clients FROM sandbox_workspace_bindings \
         WHERE environment_id = $1 AND released_at IS NULL AND credential_scope = 'pod' \
         ORDER BY pod_uid FOR UPDATE",
    )
    .bind(environment_id.as_str())
    .fetch_all(&mut **tx)
    .await
    .map_err(database_error)?;
    if live_pods.is_empty() {
        return Ok(LiveSyncOutcome::AppliedOrNoLivePod);
    }
    let env = crate::worker::env_data::load_environment_in(&mut *tx, environment_id.as_str())
        .await
        .map_err(|error| {
            tracing::warn!(
                environment_id = environment_id.as_str(),
                %error,
                "access profile hot-sync: failed to load environment for live binding sync; rolling back"
            );
            unavailable()
        })?;
    let synced = match plan_live_workspace_binding_sync(
        crate::worker::workspace_binding::pod_scope_capture(&env),
    ) {
        LiveBindingSyncPlan::Update(captured) => {
            let Ok(next_active) = codewire_access::ManagedCredentialClients::decode(
                &captured.managed_credential_clients,
            ) else {
                return Err(unavailable());
            };
            let mut updated_any = false;
            for (pod_uid, current_encoded) in &live_pods {
                let Ok(current) = codewire_access::WorkspaceBindingClients::decode(current_encoded)
                else {
                    updated_any = false;
                    break;
                };
                // Keep lifetime-intercepted clients monotonic across live
                // unsets so stale in-memory `cwp1_` placeholders stay
                // intercepted and fail closed with 403 `no_credential_selected`
                // (#6339).
                let next_encoded = current.advance(next_active).encode();
                let result = sqlx::query(
                    "UPDATE sandbox_workspace_bindings \
                        SET managed_credential_clients = $3, \
                            projection_selection_sha256 = $4 \
                      WHERE pod_uid = $1 \
                        AND environment_id = $2 \
                        AND released_at IS NULL \
                        AND credential_scope = 'pod' \
                        AND operation_generation = $5",
                )
                .bind(pod_uid)
                .bind(environment_id.as_str())
                .bind(&next_encoded)
                .bind(&captured.projection_selection_sha256)
                .bind(captured.operation_generation)
                .execute(&mut **tx)
                .await
                .map_err(database_error)?;
                if result.rows_affected() > 0 {
                    updated_any = true;
                }
            }
            updated_any
        }
        LiveBindingSyncPlan::RevertToPreviousRevision => false,
    };
    if synced {
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(crate::worker::credential_relay::CREDENTIAL_RELAY_BINDINGS_CHANNEL)
            .bind(environment_id.as_str())
            .execute(&mut **tx)
            .await
            .map_err(database_error)?;
        Ok(LiveSyncOutcome::AppliedOrNoLivePod)
    } else {
        let prev = i64::try_from(previous_revision).map_err(|_| invalid_profile())?;
        let next = i64::try_from(new_revision).map_err(|_| invalid_profile())?;
        tracing::warn!(
            environment_id = environment_id.as_str(),
            previous_revision,
            new_revision,
            "access profile hot-sync: keeping environment binding at previous revision because live workspace binding could not capture the new selection"
        );
        sqlx::query(
            "UPDATE platform_environment_access_bindings \
                SET profile_revision = $3, \
                    updated_at = now() \
              WHERE environment_id = $1 \
                AND profile_id = $2 \
                AND profile_revision = $4",
        )
        .bind(environment_id.as_str())
        .bind(profile_id.as_str())
        .bind(prev)
        .bind(next)
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
        Ok(LiveSyncOutcome::RevertedToPreviousRevision)
    }
}
pub(crate) fn profile_error(error: PlatformProfileError) -> AppError {
    use PlatformProfileError as E;
    match error {
        E::InvalidInput => invalid_profile(),
        E::NotFound => not_found(),
        E::AlreadyExists | E::StaleRevision | E::StaleBinding => {
            AppError::Conflict(error.to_string().into())
        }
        E::StaleEnvironment
        | E::UnsupportedEntry
        | E::InactiveCredential
        | E::ExpiredCredential
        | E::ProfileInUse
        | E::DefaultProfile => AppError::Precondition(error.to_string().into()),
        E::CorruptRecord | E::DatabaseUnavailable | E::ClockUnavailable => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_authority_rejects_api_keys_even_for_admins() {
        let mut user = AuthUser {
            user_id: "synthetic-owner".into(),
            org_id: Some("synthetic-org".into()),
            is_admin: true,
            via_api_key: true,
        };
        assert!(personal_owner(&user).unwrap_err().is_forbidden());
        user.via_api_key = false;
        assert_eq!(
            personal_owner(&user).unwrap().id().as_str(),
            "synthetic-owner"
        );
    }

    #[test]
    fn entries_revisions_and_pagination_are_bounded_and_explicit() {
        assert!(profile_entries([("codex", "first"), ("codex", "second")]).is_err());
        assert!(profile_entries([("codex", "has spaces")]).is_err());
        assert!(profile_entries([]).unwrap().is_empty());
        // A legacy GitHub entry is discarded; GitHub is always included.
        assert!(profile_entries([("github", "legacy")]).unwrap().is_empty());
        assert!(profile_entries([("github", "one"), ("github", "two")]).is_err());
        assert!(positive_revision(0).is_err());
        assert!(positive_revision(u64::MAX).is_err());
        assert!(positive_revision(1).is_ok());
        assert_eq!(pagination(0, "").unwrap(), (100, None));
        for size in [-1, 101, i32::MAX] {
            assert!(pagination(size, "").is_err());
        }
        assert!(pagination(1, "invalid token").is_err());
        assert!(parse_binding("env", "profile", 0).is_err());
    }

    #[test]
    fn live_binding_sync_reverts_on_capture_collision_and_updates_on_capture() {
        assert_eq!(
            plan_live_workspace_binding_sync(None),
            LiveBindingSyncPlan::RevertToPreviousRevision
        );
        let captured = crate::worker::workspace_binding::CapturedBootstrap {
            operation_generation: 3,
            projection_selection_sha256: Some("ab".repeat(32)),
            managed_credential_clients: "v1:codex".to_owned(),
        };
        assert_eq!(
            plan_live_workspace_binding_sync(Some(captured.clone())),
            LiveBindingSyncPlan::Update(captured)
        );
    }

    #[test]
    fn only_org_owners_and_admins_may_edit_organization_profiles() {
        assert!(can_edit_organization_profile("owner"));
        assert!(can_edit_organization_profile("admin"));
        assert!(!can_edit_organization_profile("member"));
        assert!(!can_edit_organization_profile("viewer"));
        assert!(!can_edit_organization_profile(""));
    }
}
