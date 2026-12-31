//! Transaction-composable environment source admission.
//!
//! The public operation composes the transaction with the existing organization
//! mutation lease and durable lifecycle recovery. No path reads protected values
//! or creates a second environment operation generation. Runtime delivery uses
//! the canonical selection captured by the replacement workspace bootstrap.

use std::collections::{BTreeMap, BTreeSet};

use codewire_access::{
    AccessProfile, AccessProfileId, AccessProfileName, CredentialId, CredentialMetadata,
    CredentialStatus, EnvironmentAccessBinding, EnvironmentId, GrantContext, GrantPlacement, Owner,
    OwnerId,
};
use codewire_platform_credentials::{
    ConfirmedWith, PersonalConfirmation, PlatformAccessProfileStore, PlatformProfileError,
};
use codewire_project::{CredentialBinding, ProjectSpec, SecretBindings};
use codewire_server_core::auth::{
    AuthUser, CredentialContext, is_third_party_oauth, refuse_user_token,
    require_first_party_sign_in,
};
use codewire_server_core::org_deletion::{
    OrganizationRuntimeMutationError, run_environment_runtime_mutation,
};
use codewire_server_core::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Row, Transaction};

use super::ApiState;
use super::create::CreateEnvironmentBody;
use super::environments::{require_org_member, trigger_environment};
use crate::access_profiles::profile_error;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentSourceSelection {
    #[serde(default)]
    pub secrets: SecretBindings,
    #[serde(default)]
    pub credentials: Option<CredentialBinding>,
    #[serde(default)]
    pub profile_revision: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateEnvironmentSourcesBody {
    pub expected_operation_generation: u64,
    pub expected: EnvironmentSourceSelection,
    pub replacement: EnvironmentSourceSelection,
    #[serde(default)]
    pub allow_restart: bool,
    #[serde(default)]
    pub confirm_personal_credentials: bool,
    #[serde(default)]
    pub confirm_personal_secrets: bool,
    /// The credential that gave those confirmations, from the request's
    /// authentication; no request body names it.
    #[serde(skip)]
    pub confirmed_with: ConfirmedWith,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EnvironmentSourcesUpdate {
    pub environment_id: String,
    pub operation_generation: u64,
    pub selection: EnvironmentSourceSelection,
    pub outcome: EnvironmentSourcesUpdateOutcome,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentSourcesUpdateOutcome {
    Unchanged,
    Stored,
    RestartRequired,
}

pub(crate) async fn update_environment_sources_core(
    state: &ApiState,
    user: &AuthUser,
    organization: &str,
    environment: &str,
    body: UpdateEnvironmentSourcesBody,
) -> AppResult<EnvironmentSourcesUpdate> {
    require_org_member(&state.pool, user, organization).await?;
    let profiles = PlatformAccessProfileStore::new(
        state.pool.clone(),
        codewire_access::builtin_provider_catalog(),
    );
    // The admitted operation outlives a dropped request, so it owns its inputs.
    let owned_state = state.clone();
    let owned_user = user.clone();
    let owned_organization = organization.to_owned();
    let owned_environment = environment.to_owned();
    run_environment_runtime_mutation(&state.pool, organization, environment, async move {
        let (state, user) = (&owned_state, &owned_user);
        let (organization, environment) = (owned_organization.as_str(), owned_environment.as_str());
        let mut tx = profiles.begin_transaction().await.map_err(profile_error)?;
        let result = replace_environment_sources_in(
            &mut tx,
            &profiles,
            user,
            organization,
            environment,
            &body,
        )
        .await?;
        // A failed COMMIT acknowledgement is ambiguous: the canonical
        // selection and durable restart intention may already be visible.
        tx.commit()
            .await
            .map_err(|_| OrganizationRuntimeMutationError::ambiguous(unavailable()))?;
        if result.outcome == EnvironmentSourcesUpdateOutcome::RestartRequired {
            trigger_environment(state, environment, "restart_sources")
                .await
                .map_err(|_| OrganizationRuntimeMutationError::ambiguous(unavailable()))?;
        }
        // Signal failure never undoes (stopping, started). Existing startup and
        // stuck-environment reconciliation resumes that same durable intent.
        Ok(result)
    })
    .await
}

/// Acquire the global `user -> organization -> org_members` lock order (plus
/// optional sharded-bucket quota lock and non-blocking generated-name advisory
/// lock) in one Postgres round-trip (#7140).
pub(crate) async fn lock_create_owners_combined_in(
    tx: &mut Transaction<'_, Postgres>,
    user: &AuthUser,
    organization: &str,
    lock_mode: crate::quota::OrgLockMode,
    lock_member: bool,
    candidate_generated_name: Option<&str>,
    sharded_env_id: Option<&str>,
) -> AppResult<(
    crate::quota::OrgQuotaState,
    bool,
    Option<crate::quota::ShardedBucketUsage>,
)> {
    if !user.permits_organization(organization) {
        return Err(AppError::Forbidden);
    }
    let admission = crate::quota::lock_create_owners_and_quota_state_combined_in(
        tx,
        &user.user_id,
        organization,
        lock_mode,
        lock_member,
        candidate_generated_name,
        sharded_env_id,
    )
    .await
    .map_err(database_error)?;
    if !admission.user_active {
        return Err(not_found());
    }
    let org_state = admission.org_state.ok_or_else(not_found)?;
    if lock_member && !admission.member_locked {
        return Err(not_found());
    }
    Ok((
        org_state,
        admission.candidate_name_locked,
        admission.sharded_bucket,
    ))
}

/// Acquire the global user -> organization lock order for environment create,
/// loading the active organization's quota/plan admission state in the same
/// query as the organization row lock.
#[allow(dead_code)]
pub(crate) async fn lock_create_owners_and_quota_state_in(
    tx: &mut Transaction<'_, Postgres>,
    user: &AuthUser,
    organization: &str,
    lock_mode: crate::quota::OrgLockMode,
) -> AppResult<crate::quota::OrgQuotaState> {
    if !user.permits_organization(organization) {
        return Err(AppError::Forbidden);
    }
    let active: bool =
        sqlx::query_scalar("SELECT public.codewire_platform_lock_owner('user',$1::text)")
            .bind(&user.user_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(database_error)?;
    if !active {
        return Err(not_found());
    }
    crate::quota::lock_active_org_quota_state_in(tx, organization, lock_mode)
        .await
        .map_err(database_error)?
        .ok_or_else(not_found)
}

/// Acquire the global user -> organization lock order before inserting/locking
/// an environment. The organization UPDATE lock also composes confidential
/// capacity admission without a SHARE-to-UPDATE lock-upgrade deadlock.
pub(crate) async fn lock_source_owners_in(
    tx: &mut Transaction<'_, Postgres>,
    user: &AuthUser,
    organization: &str,
) -> AppResult<()> {
    if !user.permits_organization(organization) {
        return Err(AppError::Forbidden);
    }
    let active: bool =
        sqlx::query_scalar("SELECT public.codewire_platform_lock_owner('user',$1::text)")
            .bind(&user.user_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(database_error)?;
    if !active {
        return Err(not_found());
    }
    let organization: Option<String> = sqlx::query_scalar(
        "SELECT id FROM organizations WHERE id=$1 AND deletion_state='active' FOR UPDATE",
    )
    .bind(organization)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?;
    if organization.is_none() {
        return Err(not_found());
    }
    Ok(())
}

pub(crate) async fn lock_membership_in(
    tx: &mut Transaction<'_, Postgres>,
    user: &AuthUser,
    organization: &str,
) -> AppResult<()> {
    let member: Option<String> =
        sqlx::query_scalar("SELECT id FROM org_members WHERE user_id=$1 AND org_id=$2 FOR SHARE")
            .bind(&user.user_id)
            .bind(organization)
            .fetch_optional(&mut **tx)
            .await
            .map_err(database_error)?;
    if member.is_none() {
        return Err(not_found());
    }
    Ok(())
}

/// Compose pending-generation-zero source/profile/creator-ACL publication with
/// the INSERT transaction. The row must belong to this authenticated creator;
/// selecting personal sources never changes that immutable ownership.
pub async fn admit_create_sources_in(
    tx: &mut Transaction<'_, Postgres>,
    profiles: &PlatformAccessProfileStore,
    user: &AuthUser,
    organization: &str,
    environment: &str,
    body: &mut CreateEnvironmentBody,
) -> AppResult<()> {
    lock_source_owners_in(tx, user, organization).await?;
    let pending: Option<bool> = sqlx::query_scalar(
        "SELECT environment_operation_generation=0 AND state='pending' AND desired_state='started' \
         AND deletion_requested_at IS NULL FROM environments \
         WHERE id=$1 AND created_by=$2 AND org_id=$3 AND type='sandbox' FOR UPDATE",
    )
    .bind(environment)
    .bind(&user.user_id)
    .bind(organization)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?;
    if pending != Some(true) {
        return Err(stale());
    }
    admit_create_sources_locked_in(tx, profiles, user, organization, environment, body).await
}

/// Fast path for `insert_environment` when no project secrets or credential
/// profile are selected: locks membership (unless already locked by
/// [`lock_create_owners_combined_in`]) and runs every source/confirmation
/// validation before the single-CTE insert that writes `environments` and
/// `environment_access` together.
pub(crate) async fn admit_plain_create_sources_before_insert_in(
    tx: &mut Transaction<'_, Postgres>,
    user: &AuthUser,
    organization: &str,
    body: &CreateEnvironmentBody,
    member_already_locked: bool,
) -> AppResult<()> {
    debug_assert!(
        body.project_spec.secrets.project.is_empty() && body.project_spec.credentials.is_none(),
        "plain create source fast path requires no project secrets or credential profile"
    );
    if !member_already_locked {
        lock_membership_in(tx, user, organization).await?;
    }
    let selection = EnvironmentSourceSelection {
        secrets: body.project_spec.secrets.clone(),
        credentials: body.project_spec.credentials.clone(),
        profile_revision: body.expected_profile_revision,
    };
    let spec = ProjectSpec {
        secrets: selection.secrets.clone(),
        credentials: selection.credentials.clone(),
        ..Default::default()
    };
    spec.ensure_platform_compatible().map_err(|_| invalid())?;
    if selection.profile_revision.is_some() {
        return Err(invalid());
    }
    require_canonical(&selection)?;
    require_ssh_key_for_ssh_repositories(&body.project_spec, None, false)?;
    confirm_sources(
        user,
        &selection,
        body.confirm_personal_secrets,
        body.confirm_personal_credentials,
    )?;
    OwnerId::parse(&user.user_id).map_err(|_| AppError::Unauthorized)?;
    OwnerId::parse(organization).map_err(|_| invalid())?;
    Ok(())
}

/// Non-secret metadata for a credential in a Sandbox's pinned access profile
/// that its agents cannot use at creation time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WithheldCredentialEntry {
    pub(crate) profile_name: String,
    pub(crate) capability_slot: String,
    pub(crate) credential: CredentialMetadata,
}

/// Admitted profile binding row ready to be inserted in the same CTE as the
/// new environment row.
#[derive(Clone, Debug)]
pub(crate) struct PreparedProfileBinding {
    pub(crate) profile_id: String,
    pub(crate) profile_revision: i64,
    pub(crate) confirmed_by: Option<String>,
    pub(crate) confirmed_by_user_token: Option<String>,
}

/// Source selection, optional profile binding, in-memory profile projection
/// capture, and withheld-credential notices admitted before inserting a
/// brand-new environment row.
#[derive(Debug)]
pub(crate) struct PreparedCreateSources {
    pub(crate) selection: EnvironmentSourceSelection,
    pub(crate) profile_binding: Option<PreparedProfileBinding>,
    pub(crate) profile_projection:
        Option<codewire_orchestration_core::env_data::InlineProfileProjectionInput>,
    pub(crate) withheld_credentials: Vec<WithheldCredentialEntry>,
}

/// Computes withheld credentials for `profile` at `now_unix` in profile entry
/// order (sorted by capability slot), matching the CLI's `withheld_line`
/// status rules (`revoked`, `expired`, `refresh_failed`, or `active` with
/// `expires_at_unix <= now_unix`).
pub(crate) fn compute_withheld_credentials(
    profile: &AccessProfile,
    credentials: &BTreeMap<CredentialId, CredentialMetadata>,
    now_unix: u64,
) -> Vec<WithheldCredentialEntry> {
    let profile_name = profile.name.as_str();
    profile
        .entries
        .iter()
        .filter_map(|(slot, cred_id)| {
            let metadata = credentials.get(cred_id)?;
            let withheld = match metadata.status {
                CredentialStatus::Revoked
                | CredentialStatus::Expired
                | CredentialStatus::RefreshFailed => true,
                CredentialStatus::Active => metadata
                    .expires_at_unix
                    .is_some_and(|expiry| expiry <= now_unix),
            };
            withheld.then(|| WithheldCredentialEntry {
                profile_name: profile_name.to_owned(),
                capability_slot: slot.as_str().to_owned(),
                credential: metadata.clone(),
            })
        })
        .collect()
}

/// Batched pre-insert source and profile admission for a brand-new sandbox
/// when the caller already holds the owner locks in `tx`.
///
/// Resolves project secrets and profile metadata before `INSERT INTO
/// environments` so the environment row is written with canonical IDs on the
/// first insert (no follow-up `UPDATE`), batches all profile credential locks
/// into one recursive CTE, and returns withheld credentials with zero extra
/// queries.
pub(crate) async fn prepare_create_sources_before_insert_in(
    tx: &mut Transaction<'_, Postgres>,
    profiles: &PlatformAccessProfileStore,
    user: &AuthUser,
    organization: &str,
    environment_id: &str,
    body: &mut CreateEnvironmentBody,
    member_already_locked: bool,
) -> AppResult<PreparedCreateSources> {
    if !member_already_locked {
        lock_membership_in(tx, user, organization).await?;
    }
    let selection = EnvironmentSourceSelection {
        secrets: body.project_spec.secrets.clone(),
        credentials: body.project_spec.credentials.clone(),
        profile_revision: body.expected_profile_revision,
    };
    let (selection, profile) =
        resolve_selection_in(tx, profiles, user, organization, &selection, None, true).await?;
    confirm_sources(
        user,
        &selection,
        body.confirm_personal_secrets,
        body.confirm_personal_credentials,
    )?;
    let (profile_binding, profile_projection, withheld_credentials) = if let Some(profile) = profile
    {
        let ctx = context(user, organization, environment_id, 0, Some(&profile), None)?;
        let env_binding = binding(&ctx.environment_id, &profile);
        let confirmation = PersonalConfirmation::by(body.confirmed_with, ctx.user_id.clone());
        let admitted = profiles
            .admit_pending_binding_for_locked_profile_in(
                tx,
                &ctx,
                &profile,
                &env_binding,
                &confirmation,
            )
            .await
            .map_err(profile_error)?;
        require_ssh_key_for_ssh_repositories(
            &body.project_spec,
            Some(&profile),
            admitted.github_connection_id.is_some(),
        )?;
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| unavailable())?
            .as_secs();
        let withheld = compute_withheld_credentials(&profile, &admitted.credentials, now_unix);
        let profile_revision = i64::try_from(profile.revision).map_err(|_| invalid())?;
        let mut all_slots: Vec<String> = profile
            .entries
            .keys()
            .map(|slot| slot.as_str().to_owned())
            .filter(|slot| !slot.starts_with("bound/"))
            .collect();
        if matches!(profile.owner, Owner::User(_)) {
            all_slots.push("github".to_owned());
        }
        all_slots.sort();
        let profile_slots_overflow = all_slots.len() > 64;
        all_slots.truncate(64);
        let anthropic_auth_kind = profile
            .entries
            .iter()
            .find(|(slot, _)| slot.as_str() == "anthropic")
            .and_then(|(_, cred_id)| admitted.credentials.get(cred_id))
            .filter(|cred| cred.provider.as_str() == "anthropic")
            .map(|cred| cred.authentication_kind);
        let projection = codewire_orchestration_core::env_data::InlineProfileProjectionInput {
            profile_id: profile.id.as_str().to_owned(),
            profile_revision,
            profile_slots: all_slots,
            profile_slots_overflow,
            github_connected: admitted.github_connection_id.is_some(),
            anthropic_subscription_token: anthropic_auth_kind
                == Some(codewire_access::CredentialAuthKind::OAuth),
            anthropic_sign_in: anthropic_auth_kind
                == Some(codewire_access::CredentialAuthKind::ClaudeSignIn),
        };
        (
            Some(PreparedProfileBinding {
                profile_id: profile.id.as_str().to_owned(),
                profile_revision,
                confirmed_by: admitted.confirmed_by,
                confirmed_by_user_token: admitted.confirmed_by_user_token,
            }),
            Some(projection),
            withheld,
        )
    } else {
        require_ssh_key_for_ssh_repositories(&body.project_spec, None, false)?;
        (None, None, Vec::new())
    };
    body.project_spec.secrets = selection.secrets.clone();
    body.project_spec.credentials = selection.credentials.clone();
    Ok(PreparedCreateSources {
        selection,
        profile_binding,
        profile_projection,
        withheld_credentials,
    })
}

/// Fast path for `insert_environment`, which has already acquired
/// `lock_source_owners_in` and inserted the pending generation-0 sandbox row
/// in the same transaction (#7140).
pub(crate) async fn admit_create_sources_for_new_environment_in(
    tx: &mut Transaction<'_, Postgres>,
    profiles: &PlatformAccessProfileStore,
    user: &AuthUser,
    organization: &str,
    environment: &str,
    body: &mut CreateEnvironmentBody,
) -> AppResult<()> {
    admit_create_sources_locked_in(tx, profiles, user, organization, environment, body).await
}

async fn admit_create_sources_locked_in(
    tx: &mut Transaction<'_, Postgres>,
    profiles: &PlatformAccessProfileStore,
    user: &AuthUser,
    organization: &str,
    environment: &str,
    body: &mut CreateEnvironmentBody,
) -> AppResult<()> {
    lock_membership_in(tx, user, organization).await?;
    let selection = EnvironmentSourceSelection {
        secrets: body.project_spec.secrets.clone(),
        credentials: body.project_spec.credentials.clone(),
        profile_revision: body.expected_profile_revision,
    };
    let (selection, profile) =
        resolve_selection_in(tx, profiles, user, organization, &selection, None, false).await?;
    let github = github_connection_in(tx, profile.as_ref()).await?;
    require_ssh_key_for_ssh_repositories(&body.project_spec, profile.as_ref(), github.is_some())?;
    confirm_sources(
        user,
        &selection,
        body.confirm_personal_secrets,
        body.confirm_personal_credentials,
    )?;
    let context = context(user, organization, environment, 0, profile.as_ref(), github)?;
    if let Some(profile) = profile {
        profiles
            .create_pending_binding_in(
                tx,
                &context,
                binding(&context.environment_id, &profile),
                &PersonalConfirmation::by(body.confirmed_with, context.user_id.clone()),
            )
            .await
            .map_err(profile_error)?;
    }
    let project_spec_changed = body.project_spec.secrets != selection.secrets
        || body.project_spec.credentials != selection.credentials;
    body.project_spec.secrets = selection.secrets;
    body.project_spec.credentials = selection.credentials;
    if project_spec_changed {
        sqlx::query("UPDATE environments SET project_spec=$2 WHERE id=$1")
            .bind(environment)
            .bind(serde_json::to_value(&body.project_spec).map_err(|_| unavailable())?)
            .execute(&mut **tx)
            .await
            .map_err(database_error)?;
    }
    sqlx::query(
        "INSERT INTO environment_access (environment_id,user_id,permission,granted_by) \
         VALUES ($1,$2,'owner',$2)",
    )
    .bind(environment)
    .bind(&user.user_id)
    .execute(&mut **tx)
    .await
    .map_err(database_error)?;
    Ok(())
}

/// Exact operation AND canonical-selection CAS. The caller owns commit and
/// rollback. A RestartRequired result leaves a running environment fenced as
/// (stopping, started); before committing, the caller must compose durable
/// managed-restart recovery under its existing organization runtime lease.
/// Merely dispatching an in-memory task after commit is not sufficient.
pub async fn replace_environment_sources_in(
    tx: &mut Transaction<'_, Postgres>,
    profiles: &PlatformAccessProfileStore,
    user: &AuthUser,
    organization: &str,
    environment: &str,
    body: &UpdateEnvironmentSourcesBody,
) -> AppResult<EnvironmentSourcesUpdate> {
    let generation = positive(body.expected_operation_generation)?;
    require_canonical(&body.expected)?;
    lock_source_owners_in(tx, user, organization).await?;
    // Source changes are creator-only, matching personal profile binding
    // authority; an organization API key cannot borrow another creator's data.
    let row = sqlx::query(
        "SELECT environment_operation_generation,state,desired_state,project_spec, \
                runtime_backend,host_id FROM environments \
         WHERE id=$1 AND created_by=$2 AND org_id=$3 AND type='sandbox' \
         AND deletion_requested_at IS NULL AND desired_state<>'destroyed' \
         AND state NOT IN ('destroyed','destroying') FOR UPDATE",
    )
    .bind(environment)
    .bind(&user.user_id)
    .bind(organization)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?
    .ok_or_else(not_found)?;
    lock_membership_in(tx, user, organization).await?;
    if row
        .try_get::<i64, _>("environment_operation_generation")
        .map_err(database_error)?
        != generation
    {
        return Err(stale());
    }
    let mut spec: ProjectSpec =
        serde_json::from_value(row.try_get("project_spec").map_err(database_error)?)
            .map_err(|_| unavailable())?;
    let state: String = row.try_get("state").map_err(database_error)?;
    let desired: String = row.try_get("desired_state").map_err(database_error)?;
    let runtime_backend: String = row.try_get("runtime_backend").map_err(database_error)?;
    let host_id: Option<String> = row.try_get("host_id").map_err(database_error)?;
    if runtime_backend == "host"
        && (body.replacement.credentials.is_some() || !body.replacement.secrets.is_empty())
    {
        admit_host_source_replacement_in(tx, organization, host_id.as_deref()).await?;
    }
    // Match setup ownership's explicit environment -> backend row lock order.
    // All owner fields must be absent; partial or reaping ownership is not an
    // expired lease that this operation may steal. The locks remain held until
    // the same transaction publishes state=stopping, excluding a new setup owner.
    let running_setup_ready = if state == "running" {
        if runtime_backend == "host" {
            Some(host_running_setup_ready_in(tx, environment, generation, &spec).await?)
        } else {
            sqlx::query_scalar::<_, bool>(
                "SELECT setup_complete AND setup_owner_generation IS NULL \
                 AND setup_owner_activity_id IS NULL AND setup_owner_attempt IS NULL \
                 AND setup_owner_phase IS NULL AND setup_owner_status IS NULL \
                 AND setup_owner_pod_uid IS NULL FROM sandbox_environment_backend \
                 WHERE environment_id=$1 FOR UPDATE",
            )
            .bind(environment)
            .fetch_optional(&mut **tx)
            .await
            .map_err(database_error)?
        }
    } else {
        None
    };
    let current_binding: Option<(String, i64)> = sqlx::query_as(
        "SELECT profile_id,profile_revision FROM platform_environment_access_bindings \
         WHERE environment_id=$1 FOR UPDATE",
    )
    .bind(environment)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?;
    let current = selection_from_spec(&spec, current_binding.as_ref())?;
    if current.credentials.is_some() || current.secrets.user.is_some() {
        user.require_account_credential()?;
    }
    if current != body.expected {
        return Err(stale());
    }
    let (selection, profile) = resolve_selection_in(
        tx,
        profiles,
        user,
        organization,
        &body.replacement,
        Some(&current),
        false,
    )
    .await?;
    if !matches!(
        (state.as_str(), desired.as_str()),
        ("running", "started") | ("stopped", "stopped")
    ) {
        return Err(AppError::Precondition(
            "environment must be running or stopped before changing sources".into(),
        ));
    }
    if current == selection {
        return Ok(EnvironmentSourcesUpdate {
            environment_id: environment.to_owned(),
            operation_generation: body.expected_operation_generation,
            selection,
            outcome: EnvironmentSourcesUpdateOutcome::Unchanged,
        });
    }
    if state == "running" && running_setup_ready != Some(true) {
        return Err(AppError::Precondition(
            "environment setup must finish before changing running sources".into(),
        ));
    }
    let live_pod_uids: Vec<String> = if state == "running"
        && runtime_backend != "host"
        && is_profile_only_change(&current, &selection)
    {
        sqlx::query_scalar(
            "SELECT pod_uid FROM sandbox_workspace_bindings \
             WHERE environment_id = $1 \
               AND released_at IS NULL \
               AND credential_scope = 'pod' \
               AND operation_generation = $2 \
               AND interception = true \
               AND projection_selection_sha256 IS NOT NULL \
             ORDER BY pod_uid FOR UPDATE",
        )
        .bind(environment)
        .bind(generation)
        .fetch_all(&mut **tx)
        .await
        .map_err(database_error)?
    } else {
        Vec::new()
    };
    let initial_outcome = update_outcome(
        &state,
        &desired,
        false,
        body.allow_restart,
        !live_pod_uids.is_empty(),
    )?;
    confirm_sources(
        user,
        &selection,
        body.confirm_personal_secrets,
        body.confirm_personal_credentials,
    )?;
    let github = github_connection_in(tx, profile.as_ref()).await?;
    let context = context(
        user,
        organization,
        environment,
        body.expected_operation_generation,
        profile.as_ref(),
        github,
    )?;
    let expected_binding = current_binding
        .map(|(id, revision)| {
            Ok::<_, AppError>(EnvironmentAccessBinding {
                environment_id: context.environment_id.clone(),
                profile_id: AccessProfileId::parse(id).map_err(|_| unavailable())?,
                profile_revision: u64::try_from(revision).map_err(|_| unavailable())?,
            })
        })
        .transpose()?;
    match (expected_binding.as_ref(), profile.as_ref()) {
        (None, None) => {}
        (Some(expected), None) => profiles
            .delete_binding_in(tx, &context, expected)
            .await
            .map_err(profile_error)?,
        (None, Some(profile)) => {
            profiles
                .create_binding_in(
                    tx,
                    &context,
                    binding(&context.environment_id, profile),
                    &PersonalConfirmation::by(body.confirmed_with, context.user_id.clone()),
                )
                .await
                .map_err(profile_error)?;
        }
        (Some(expected), Some(profile)) => {
            profiles
                .replace_binding_in(
                    tx,
                    &context,
                    expected,
                    binding(&context.environment_id, profile),
                    &PersonalConfirmation::by(body.confirmed_with, context.user_id.clone()),
                )
                .await
                .map_err(profile_error)?;
        }
    }
    spec.secrets = selection.secrets.clone();
    spec.credentials = selection.credentials.clone();
    sqlx::query("UPDATE environments SET project_spec=$2 WHERE id=$1")
        .bind(environment)
        .bind(serde_json::to_value(&spec).map_err(|_| unavailable())?)
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;

    let outcome = if state == "running" {
        let synced_live = if !live_pod_uids.is_empty() {
            sync_live_profile_switch_in(tx, environment, generation, &live_pod_uids).await?
        } else {
            false
        };
        if synced_live {
            EnvironmentSourcesUpdateOutcome::Stored
        } else {
            if !body.allow_restart {
                return Err(AppError::Precondition(
                    "changing sources on a running environment requires restart confirmation"
                        .into(),
                ));
            }
            sqlx::query(
                "UPDATE environments SET state='stopping', state_changed_at=now() WHERE id=$1",
            )
            .bind(environment)
            .execute(&mut **tx)
            .await
            .map_err(database_error)?;
            EnvironmentSourcesUpdateOutcome::RestartRequired
        }
    } else {
        initial_outcome
    };

    Ok(EnvironmentSourcesUpdate {
        environment_id: environment.to_owned(),
        operation_generation: body.expected_operation_generation,
        selection,
        outcome,
    })
}

/// Whether `replacement` changes only the credential profile or its pinned
/// revision, leaving application secret bindings untouched (#5798).
fn is_profile_only_change(
    current: &EnvironmentSourceSelection,
    replacement: &EnvironmentSourceSelection,
) -> bool {
    current.secrets == replacement.secrets
        && (current.credentials != replacement.credentials
            || current.profile_revision != replacement.profile_revision)
}

/// Synchronize live Pod-scoped `sandbox_workspace_bindings` in place for a
/// hosted credential profile switch (#5798) and wake `credential_relay`.
///
/// Unlike a personal profile edit (`WorkspaceBindingClients::advance`), a
/// profile switch writes `WorkspaceBindingClients::fixed(next_active)` so hosts
/// removed by the new profile stop being intercepted (ending the old `cw-egress`
/// pair and closing open front-door connections) while newly selected hosts are
/// proxied from the next connection. Returns `Ok(false)` if the updated
/// selection cannot be captured for live bridge projection (for example, a
/// reserved env var collision or clearing the profile with no secrets left),
/// letting the caller fall back to the restart path.
async fn sync_live_profile_switch_in(
    tx: &mut Transaction<'_, Postgres>,
    environment: &str,
    generation: i64,
    live_pod_uids: &[String],
) -> AppResult<bool> {
    let env = crate::worker::env_data::load_environment_in(&mut *tx, environment)
        .await
        .map_err(|_| unavailable())?;
    let Some(captured) = crate::worker::workspace_binding::pod_scope_capture(&env) else {
        return Ok(false);
    };
    if captured.operation_generation != generation || captured.projection_selection_sha256.is_none()
    {
        return Ok(false);
    }
    let Ok(next_active) =
        codewire_access::ManagedCredentialClients::decode(&captured.managed_credential_clients)
    else {
        return Err(unavailable());
    };
    let next_encoded = codewire_access::WorkspaceBindingClients::fixed(next_active).encode();
    let mut updated_any = false;
    for pod_uid in live_pod_uids {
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
        .bind(environment)
        .bind(&next_encoded)
        .bind(&captured.projection_selection_sha256)
        .bind(generation)
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
        if result.rows_affected() > 0 {
            updated_any = true;
        }
    }
    if updated_any {
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(crate::worker::credential_relay::CREDENTIAL_RELAY_BINDINGS_CHANNEL)
            .bind(environment)
            .execute(&mut **tx)
            .await
            .map_err(database_error)?;
    }
    Ok(updated_any)
}

async fn admit_host_source_replacement_in(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    host_id: Option<&str>,
) -> AppResult<()> {
    let Some(host_id) = host_id else {
        return Err(AppError::Precondition(
            "the environment's host was removed".into(),
        ));
    };
    let host: Option<(String, i32, bool)> = sqlx::query_as(
        "SELECT name, capability_version, revoked_at IS NOT NULL FROM hosts \
         WHERE id = $1 AND org_id = $2 FOR SHARE",
    )
    .bind(host_id)
    .bind(organization)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?;
    let Some((name, capability_version, revoked)) = host else {
        return Err(AppError::Precondition(
            "the environment's host was removed".into(),
        ));
    };
    if revoked {
        return Err(super::environments::coded_owned(
            axum::http::StatusCode::CONFLICT,
            "host_revoked",
            format!("host {name:?} was revoked"),
        ));
    }
    if capability_version < super::host_placement::HOST_CREDENTIAL_BRIDGE_CAPABILITY {
        return Err(super::environments::coded_owned(
            axum::http::StatusCode::CONFLICT,
            "host_upgrade_required",
            format!(
                "host {name:?} runs a `cw` too old for credentials or secrets; upgrade it there"
            ),
        ));
    }
    Ok(())
}

async fn host_running_setup_ready_in(
    tx: &mut Transaction<'_, Postgres>,
    environment: &str,
    generation: i64,
    spec: &ProjectSpec,
) -> AppResult<bool> {
    let has_post_boot_steps = !spec.repositories.is_empty()
        || !spec.install_command.is_empty()
        || !spec.startup_script.is_empty();
    let uses_credential_bridge = spec.credentials.is_some()
        || !spec.secrets.is_empty()
        || spec
            .repositories
            .iter()
            .any(|repo| !super::host_placement::is_anonymous_https_repository(&repo.source));
    let active_setup: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM environment_logs l \
         WHERE l.environment_id = $1 AND l.phase = 'host_setup' AND l.status = 'started' \
           AND l.metadata->>'operation_generation' = $2 \
           AND NOT EXISTS (SELECT 1 FROM environment_logs done \
                           WHERE done.environment_id = $1 AND done.phase = 'host_setup' \
                             AND done.status IN ('completed', 'failed') \
                             AND done.metadata->>'operation_generation' = $2))",
    )
    .bind(environment)
    .bind(generation.to_string())
    .fetch_one(&mut **tx)
    .await
    .map_err(database_error)?;
    if active_setup {
        return Ok(false);
    }
    if !(has_post_boot_steps && uses_credential_bridge) {
        return Ok(true);
    }
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM environment_logs \
         WHERE environment_id = $1 AND (phase = 'complete' \
            OR (phase = 'host_setup' AND status IN ('completed', 'failed'))))",
    )
    .bind(environment)
    .fetch_one(&mut **tx)
    .await
    .map_err(database_error)
}

async fn resolve_selection_in(
    tx: &mut Transaction<'_, Postgres>,
    profiles: &PlatformAccessProfileStore,
    user: &AuthUser,
    organization: &str,
    requested: &EnvironmentSourceSelection,
    current: Option<&EnvironmentSourceSelection>,
    owner_already_locked: bool,
) -> AppResult<(EnvironmentSourceSelection, Option<AccessProfile>)> {
    let spec = ProjectSpec {
        secrets: requested.secrets.clone(),
        credentials: requested.credentials.clone(),
        ..Default::default()
    };
    spec.ensure_platform_compatible().map_err(|_| invalid())?;
    let mut selected = requested.clone();
    if !selected.secrets.project.is_empty() {
        let reference = selected
            .secrets
            .project_reference()
            .map_err(|_| invalid())?;
        let (id, name) = match reference.selector.strip_prefix("id:") {
            Some(id) => (Some(id), None),
            None => (None, Some(reference.selector)),
        };
        let project_id: String = sqlx::query_scalar(
            "SELECT id FROM secret_projects WHERE org_id=$1 \
             AND (($2::text IS NOT NULL AND id=$2) OR ($3::text IS NOT NULL AND name=$3)) FOR SHARE",
        )
        .bind(organization).bind(id).bind(name)
        .fetch_optional(&mut **tx).await.map_err(database_error)?.ok_or_else(not_found)?;
        selected.secrets.project = canonical_id(&project_id);

        if !selected.secrets.environment.is_empty() {
            let env_ref = selected
                .secrets
                .environment_reference()
                .map_err(|_| invalid())?;
            let (env_id, env_name) = match env_ref.selector.strip_prefix("id:") {
                Some(id) => (Some(id), None),
                None => (None, Some(env_ref.selector)),
            };
            let resolved_env_id: String = sqlx::query_scalar(
                "SELECT id FROM secret_project_environments \
                 WHERE org_id=$1 AND secret_project_id=$2 \
                   AND (($3::text IS NOT NULL AND id=$3) \
                        OR ($4::text IS NOT NULL AND lower(name)=lower($4))) \
                 FOR SHARE",
            )
            .bind(organization)
            .bind(&project_id)
            .bind(env_id)
            .bind(env_name)
            .fetch_optional(&mut **tx)
            .await
            .map_err(database_error)?
            .ok_or_else(not_found)?;
            selected.secrets.environment = canonical_id(&resolved_env_id);
        }
    }
    let Some(credentials) = &selected.credentials else {
        if selected.profile_revision.is_some() {
            return Err(invalid());
        }
        require_canonical(&selected)?;
        return Ok((selected, None));
    };
    user.require_account_credential()?;
    // Updates (`current.is_some()`) always require an explicit revision CAS.
    // Creates (`current.is_none()`) may omit `expected_profile_revision` to
    // resolve the profile's current revision server-side in one round-trip.
    let requested_revision = match (selected.profile_revision, current.is_some()) {
        (Some(revision), _) => {
            positive(revision)?;
            Some(revision)
        }
        (None, true) => return Err(invalid()),
        (None, false) => None,
    };
    let owner = Owner::User(OwnerId::parse(&user.user_id).map_err(|_| AppError::Unauthorized)?);
    let reference = credentials.reference().map_err(|_| invalid())?;
    // Existing platform profile CRUD is personal-only. An organization-qualified
    // request must not silently fall back to a same-name personal profile.
    let mut profile = if let Some(id) = reference.selector.strip_prefix("id:") {
        let profile_id = AccessProfileId::parse(id).map_err(|_| invalid())?;
        if owner_already_locked {
            profiles
                .get_locked_owner_in(tx, &owner, &profile_id, None)
                .await
        } else {
            profiles.get_in(tx, &owner, &profile_id, None).await
        }
    } else {
        let name = reference
            .selector
            .strip_prefix("user/")
            .unwrap_or(reference.selector);
        if name.contains('/') {
            return Err(not_found());
        }
        let profile_name = AccessProfileName::parse(name).map_err(|_| invalid())?;
        if owner_already_locked {
            profiles
                .resolve_locked_owner_in(tx, &owner, &profile_name)
                .await
        } else {
            profiles.resolve_in(tx, &owner, &profile_name).await
        }
    }
    .map_err(profile_error)?;
    selected.credentials = Some(CredentialBinding {
        profile: canonical_id(profile.id.as_str()),
    });
    match requested_revision {
        None => {
            selected.profile_revision = Some(profile.revision);
        }
        Some(revision) if profile.revision != revision => {
            // A pinned profile does not silently advance during an application-only
            // edit. A newly selected/rebound revision must still be current.
            if current.is_some_and(|current| {
                current.credentials == selected.credentials
                    && current.profile_revision == Some(revision)
            }) {
                profile = if owner_already_locked {
                    profiles
                        .get_locked_owner_in(tx, &owner, &profile.id, Some(revision))
                        .await
                } else {
                    profiles
                        .get_in(tx, &owner, &profile.id, Some(revision))
                        .await
                }
                .map_err(profile_error)?;
            } else {
                return Err(profile_error(PlatformProfileError::StaleRevision));
            }
        }
        Some(_) => {}
    }
    require_canonical(&selected)?;
    Ok((selected, Some(profile)))
}

/// The credential that confirms a request's personal selection (#5688). A
/// user token's binding is kept from the direct delivery exceptions
/// (docs/dev/SECRETS-AND-CREDENTIALS.md, "Who may bind a personal profile").
pub(crate) fn confirmed_with(credential: &CredentialContext) -> ConfirmedWith {
    match credential {
        CredentialContext::UserToken { .. } => ConfirmedWith::UserToken,
        // API keys never reach a personal selection (`confirm_sources`).
        CredentialContext::SessionCookie { .. }
        | CredentialContext::OidcAccessToken { .. }
        | CredentialContext::ApiKey { .. } => ConfirmedWith::SignIn,
    }
}

/// A user token never confirms personal application secrets: they reach the
/// workload as values, which only a first-party sign-in may allow. A
/// third-party OAuth client may never confirm personal application secrets
/// either. Every selection of them needs the confirmation (`confirm_sources`),
/// so refusing it here refuses each one before anything is created.
pub(crate) fn refuse_user_token_personal_secrets(
    credential: &CredentialContext,
    confirm_personal_secrets: bool,
) -> AppResult<()> {
    if confirm_personal_secrets {
        refuse_user_token(credential)?;
    }
    Ok(())
}

/// Refuses personal source confirmations that the presented credential may not
/// grant:
/// - `confirm_personal_secrets` requires a first-party sign-in (refuses both
///   `UserToken` and third-party `OidcAccessToken`);
/// - `confirm_personal_credentials` refuses third-party `OidcAccessToken`
///   (while continuing to allow `UserToken` as documented in AUTH-POLICY).
pub(crate) fn refuse_disallowed_personal_confirmations(
    credential: &CredentialContext,
    confirm_personal_secrets: bool,
    confirm_personal_credentials: bool,
) -> AppResult<()> {
    refuse_user_token_personal_secrets(credential, confirm_personal_secrets)?;
    if confirm_personal_credentials && is_third_party_oauth(credential) {
        require_first_party_sign_in(credential)?;
    }
    Ok(())
}

fn confirm_sources(
    user: &AuthUser,
    selected: &EnvironmentSourceSelection,
    personal_secrets: bool,
    personal_credentials: bool,
) -> AppResult<()> {
    if selected.secrets.user.is_some() {
        user.require_account_credential()?;
        if !personal_secrets {
            return Err(AppError::Precondition(
                "explicit personal application-secret confirmation is required".into(),
            ));
        }
    }
    if selected.credentials.is_some() {
        user.require_account_credential()?;
        if !personal_credentials {
            return Err(AppError::Precondition(
                "explicit personal credential confirmation is required".into(),
            ));
        }
    }
    Ok(())
}

/// An SSH repository source can only be checked out with the profile's SSH key,
/// or, for a github.com source (`git@github.com:` or `ssh://git@github.com/`),
/// with the GitHub connection the profile includes (`github_connected`), as
/// setup clones it. Refusing it here, inside the create transaction, records
/// nothing. The detail never echoes repository data.
fn require_ssh_key_for_ssh_repositories(
    spec: &ProjectSpec,
    profile: Option<&AccessProfile>,
    github_connected: bool,
) -> AppResult<()> {
    let ssh_key = profile.is_some_and(|profile| {
        profile
            .entries
            .keys()
            .any(|slot| slot.as_str() == SSH_CAPABILITY_SLOT)
    });
    let needs_key = spec.repositories.iter().any(|repository| {
        codewire_project::parse_repository_ssh_host(&repository.source)
            .is_ok_and(|host| host.is_some())
            && !(github_connected
                && codewire_project::github_repository_path(&repository.source).is_some())
    });
    if needs_key && !ssh_key {
        return Err(super::environments::coded(
            axum::http::StatusCode::BAD_REQUEST,
            "repository_credentials_required",
            "SSH repository checkout needs an SSH key in the selected credential profile; \
             add one, or use a github.com repository with a GitHub connection",
        ));
    }
    Ok(())
}

/// The profile slot that selects the Sandbox's SSH signer, as the worker's
/// [`codewire_access::ManagedCredentialClients::from_profile_slots`] reads it.
const SSH_CAPABILITY_SLOT: &str = "ssh";

/// Every personal profile includes the account's current GitHub connection,
/// resolved at binding time. A missing one is omitted instead of fabricated.
async fn github_connection_in(
    tx: &mut Transaction<'_, Postgres>,
    profile: Option<&AccessProfile>,
) -> AppResult<Option<CredentialId>> {
    match profile {
        Some(profile) if profile.includes_github() => {
            codewire_platform_credentials::active_github_connection(&mut **tx, &profile.owner)
                .await
                .map_err(|_| unavailable())
        }
        _ => Ok(None),
    }
}

fn context(
    user: &AuthUser,
    organization: &str,
    environment: &str,
    generation: u64,
    profile: Option<&AccessProfile>,
    github: Option<CredentialId>,
) -> AppResult<GrantContext> {
    Ok(GrantContext {
        environment_id: EnvironmentId::parse(environment).map_err(|_| invalid())?,
        environment_generation: generation,
        placement: GrantPlacement::Platform,
        user_id: OwnerId::parse(&user.user_id).map_err(|_| AppError::Unauthorized)?,
        organization_id: Some(OwnerId::parse(organization).map_err(|_| invalid())?),
        allow_personal_credentials: true,
        authorized_credentials: profile
            .map(|profile| {
                profile
                    .all_credential_ids()
                    .cloned()
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default()
            .into_iter()
            .chain(github)
            .collect(),
    })
}

fn binding(environment: &EnvironmentId, profile: &AccessProfile) -> EnvironmentAccessBinding {
    EnvironmentAccessBinding {
        environment_id: environment.clone(),
        profile_id: profile.id.clone(),
        profile_revision: profile.revision,
    }
}

fn canonical_id(id: &str) -> String {
    format!("platform:id:{id}")
}

fn require_canonical(selection: &EnvironmentSourceSelection) -> AppResult<()> {
    let spec = ProjectSpec {
        secrets: selection.secrets.clone(),
        credentials: selection.credentials.clone(),
        ..Default::default()
    };
    spec.ensure_platform_compatible().map_err(|_| invalid())?;
    if (!selection.secrets.project.is_empty()
        && !selection.secrets.project.starts_with("platform:id:"))
        || (!selection.secrets.environment.is_empty()
            && (selection.secrets.project.is_empty()
                || !selection.secrets.environment.starts_with("platform:id:")))
        || selection
            .credentials
            .as_ref()
            .is_some_and(|binding| !binding.profile.starts_with("platform:id:"))
        || selection.credentials.is_some() != selection.profile_revision.is_some()
    {
        return Err(invalid());
    }
    if let Some(revision) = selection.profile_revision {
        positive(revision)?;
    }
    Ok(())
}

pub(crate) fn selection_from_spec(
    spec: &ProjectSpec,
    binding: Option<&(String, i64)>,
) -> AppResult<EnvironmentSourceSelection> {
    let selection = EnvironmentSourceSelection {
        secrets: spec.secrets.clone(),
        credentials: spec.credentials.clone(),
        profile_revision: binding
            .map(|(_, revision)| u64::try_from(*revision).map_err(|_| unavailable()))
            .transpose()?,
    };
    require_canonical(&selection).map_err(|_| unavailable())?;
    if binding.map(|(id, _)| canonical_id(id))
        != selection
            .credentials
            .as_ref()
            .map(|profile| profile.profile.clone())
    {
        return Err(unavailable());
    }
    Ok(selection)
}

fn update_outcome(
    state: &str,
    desired: &str,
    unchanged: bool,
    allow_restart: bool,
    live_eligible: bool,
) -> AppResult<EnvironmentSourcesUpdateOutcome> {
    if !matches!(
        (state, desired),
        ("running", "started") | ("stopped", "stopped")
    ) {
        return Err(AppError::Precondition(
            "environment must be running or stopped before changing sources".into(),
        ));
    }
    if unchanged {
        return Ok(EnvironmentSourcesUpdateOutcome::Unchanged);
    }
    if state == "stopped" || live_eligible {
        return Ok(EnvironmentSourcesUpdateOutcome::Stored);
    }
    if !allow_restart {
        return Err(AppError::Precondition(
            "changing sources on a running environment requires restart confirmation".into(),
        ));
    }
    Ok(EnvironmentSourcesUpdateOutcome::RestartRequired)
}

fn positive(value: u64) -> AppResult<i64> {
    if value == 0 {
        return Err(invalid());
    }
    i64::try_from(value).map_err(|_| invalid())
}
fn invalid() -> AppError {
    AppError::BadRequest("invalid environment source selection or revision".into())
}
fn stale() -> AppError {
    AppError::Conflict("environment operation or source selection changed".into())
}
fn not_found() -> AppError {
    AppError::NotFound("source or authorized environment not found".into())
}
fn unavailable() -> AppError {
    AppError::ServiceUnavailable("environment source service unavailable".into())
}
fn database_error(_: sqlx::Error) -> AppError {
    unavailable()
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_project::StoragePlacement;

    const PROFILE: &str = "platform:id:6bf8d155-e84c-4fc5-b479-b17022fe41dd";

    fn personal() -> AuthUser {
        AuthUser {
            user_id: "creator".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        }
    }

    #[test]
    fn canonical_expected_selection_requires_exact_platform_ids_and_revision_pair() {
        assert!(require_canonical(&EnvironmentSourceSelection::default()).is_ok());
        let selected = EnvironmentSourceSelection {
            secrets: SecretBindings {
                project: PROFILE.into(),
                environment: String::new(),
                organization: true,
                user: Some(StoragePlacement::Platform),
            },
            credentials: Some(CredentialBinding {
                profile: PROFILE.into(),
            }),
            profile_revision: Some(1),
        };
        assert!(require_canonical(&selected).is_ok());
        for project in ["work", "platform:work", "local:work", "platform:id:invalid"] {
            let mut bad = selected.clone();
            bad.secrets.project = project.into();
            assert!(require_canonical(&bad).is_err());
        }
        let mut bad = selected.clone();
        bad.credentials = None;
        assert!(require_canonical(&bad).is_err());
        let mut bad = selected.clone();
        bad.profile_revision = None;
        assert!(require_canonical(&bad).is_err());
        let mut bad = selected.clone();
        bad.profile_revision = Some(0);
        assert!(require_canonical(&bad).is_err());
        let mut bad = selected;
        bad.secrets.user = Some(StoragePlacement::Local);
        assert!(require_canonical(&bad).is_err());
    }

    fn profile_with(slots: &[&str]) -> AccessProfile {
        AccessProfile {
            id: AccessProfileId::parse("profile").unwrap(),
            placement: codewire_access::Placement::Platform,
            owner: Owner::User(OwnerId::parse("creator").unwrap()),
            name: AccessProfileName::parse("work").unwrap(),
            revision: 1,
            entries: slots
                .iter()
                .map(|slot| {
                    (
                        codewire_access::CapabilitySlot::parse(*slot).unwrap(),
                        CredentialId::parse(format!("credential-{slot}")).unwrap(),
                    )
                })
                .collect(),
            bound_entries: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn an_ssh_repository_needs_the_profile_ssh_key_before_anything_is_recorded() {
        let private = "git@github.com:private-canary/app.git";
        let spec = codewire_project::parse_project_yaml(&format!(
            "repositories:\n  - source: {private}\n    known_hosts: ['{}']\n",
            codewire_project::GITHUB_SSH_KNOWN_HOSTS[1]
        ))
        .unwrap()
        .spec;
        let without_ssh = profile_with(&["anthropic"]);
        for profile in [None, Some(&without_ssh)] {
            let error = require_ssh_key_for_ssh_repositories(&spec, profile, false).unwrap_err();
            let detail = format!("{error:?}");
            assert!(
                detail.contains("repository_credentials_required"),
                "{detail}"
            );
            assert!(detail.contains("needs an SSH key"), "{detail}");
            assert!(!detail.contains("private-canary"), "{detail}");
        }
        for github_connected in [false, true] {
            require_ssh_key_for_ssh_repositories(
                &spec,
                Some(&profile_with(&["ssh"])),
                github_connected,
            )
            .unwrap();
        }
        // HTTPS sources need no key: SSH is preferred, never required.
        let https = codewire_project::parse_project_yaml(
            "repositories: [{source: https://github.com/org/app.git}]\n",
        )
        .unwrap()
        .spec;
        require_ssh_key_for_ssh_repositories(&https, None, false).unwrap();
        require_ssh_key_for_ssh_repositories(&https, Some(&without_ssh), false).unwrap();
    }

    /// A github.com source in either SSH form clones through the profile's
    /// GitHub connection when it has no key. Any other SSH source still
    /// needs the key, whatever else the profile holds.
    #[test]
    fn a_github_ssh_repository_needs_the_key_or_the_github_connection() {
        let project = |source: &str| {
            codewire_project::parse_project_yaml(&format!(
                "repositories: [{{source: '{source}'}}]\n"
            ))
            .unwrap()
            .spec
        };
        let without_ssh = profile_with(&["anthropic"]);
        for source in [
            "git@github.com:private-canary/app.git",
            "ssh://git@github.com/private-canary/app.git",
        ] {
            let spec = project(source);
            require_ssh_key_for_ssh_repositories(&spec, Some(&without_ssh), true).unwrap();
            let error =
                require_ssh_key_for_ssh_repositories(&spec, Some(&without_ssh), false).unwrap_err();
            assert!(format!("{error:?}").contains("needs an SSH key"));
        }
        let spec = codewire_project::parse_project_yaml(&format!(
            "repositories:\n  - source: git@example.com:private-canary/app.git\n    known_hosts: ['example.com {}']\n",
            codewire_project::GITHUB_SSH_KNOWN_HOSTS[1]
                .split_once(' ')
                .unwrap()
                .1
        ))
        .unwrap()
        .spec;
        let error =
            require_ssh_key_for_ssh_repositories(&spec, Some(&without_ssh), true).unwrap_err();
        assert!(format!("{error:?}").contains("needs an SSH key"));
    }

    #[test]
    fn operation_generation_and_profile_revision_are_distinct_positive_fences() {
        assert!(positive(0).is_err());
        assert!(positive(u64::MAX).is_err());
        assert_eq!(positive(7).unwrap(), 7);
        let request: UpdateEnvironmentSourcesBody = serde_json::from_value(serde_json::json!({
            "expected_operation_generation":7, "expected":{}, "replacement":{}
        }))
        .unwrap();
        assert!(
            !request.allow_restart
                && !request.confirm_personal_credentials
                && !request.confirm_personal_secrets
        );
        assert!(request.expected.profile_revision.is_none());
    }

    #[test]
    fn running_changes_require_restart_unless_live_eligible_and_stopped_never_starts() {
        assert_eq!(
            update_outcome("running", "started", true, false, false).unwrap(),
            EnvironmentSourcesUpdateOutcome::Unchanged
        );
        assert_eq!(
            update_outcome("stopped", "stopped", true, true, false).unwrap(),
            EnvironmentSourcesUpdateOutcome::Unchanged
        );
        assert_eq!(
            update_outcome("stopped", "stopped", false, true, false).unwrap(),
            EnvironmentSourcesUpdateOutcome::Stored
        );
        assert!(update_outcome("running", "started", false, false, false).is_err());
        assert_eq!(
            update_outcome("running", "started", false, false, true).unwrap(),
            EnvironmentSourcesUpdateOutcome::Stored
        );
        assert_eq!(
            update_outcome("running", "started", false, true, false).unwrap(),
            EnvironmentSourcesUpdateOutcome::RestartRequired
        );
        for (state, desired) in [
            ("pending", "started"),
            ("starting", "started"),
            ("stopping", "started"),
            ("resizing", "resized"),
            ("error", "started"),
            ("destroyed", "destroyed"),
        ] {
            assert!(update_outcome(state, desired, false, true, false).is_err());
            assert!(update_outcome(state, desired, true, true, false).is_err());
            assert!(update_outcome(state, desired, false, false, true).is_err());
        }
    }

    #[test]
    fn profile_only_change_distinguishes_profile_switches_from_secret_edits() {
        let profile_a = EnvironmentSourceSelection {
            credentials: Some(CredentialBinding {
                profile: PROFILE.into(),
            }),
            profile_revision: Some(1),
            ..Default::default()
        };
        let profile_b = EnvironmentSourceSelection {
            credentials: Some(CredentialBinding {
                profile: "platform:id:11111111-1111-4111-8111-111111111111".into(),
            }),
            profile_revision: Some(1),
            ..Default::default()
        };
        let profile_a_rev2 = EnvironmentSourceSelection {
            profile_revision: Some(2),
            ..profile_a.clone()
        };
        let mut with_secrets = profile_b.clone();
        with_secrets.secrets.organization = true;

        assert!(is_profile_only_change(&profile_a, &profile_b));
        assert!(is_profile_only_change(&profile_a, &profile_a_rev2));
        assert!(is_profile_only_change(
            &profile_a,
            &EnvironmentSourceSelection::default()
        ));
        assert!(!is_profile_only_change(&profile_a, &profile_a));
        assert!(!is_profile_only_change(&profile_a, &with_secrets));
    }

    #[test]
    fn personal_application_secrets_and_provider_confirmation_are_independent() {
        let mut selection = EnvironmentSourceSelection::default();
        selection.secrets.user = Some(StoragePlacement::Platform);
        assert!(confirm_sources(&personal(), &selection, false, true).is_err());
        assert!(confirm_sources(&personal(), &selection, true, false).is_ok());
        selection.credentials = Some(CredentialBinding {
            profile: PROFILE.into(),
        });
        selection.profile_revision = Some(1);
        assert!(confirm_sources(&personal(), &selection, true, false).is_err());
        assert!(confirm_sources(&personal(), &selection, true, true).is_ok());
        let mut machine = personal();
        machine.via_api_key = true;
        machine.org_id = Some("org".into());
        assert!(confirm_sources(&machine, &selection, true, true).is_err());
    }

    #[test]
    fn a_user_token_confirms_a_profile_but_never_personal_secrets() {
        let user_token = CredentialContext::UserToken {
            token_id: "t-1".into(),
            client_id: "codewire-cli".into(),
            scopes: vec!["codewire.api".into()],
        };
        let sign_in = CredentialContext::OidcAccessToken {
            client_id: "codewire-cli".into(),
            scopes: vec!["codewire.api".into()],
        };
        assert_eq!(confirmed_with(&user_token), ConfirmedWith::UserToken);
        assert_eq!(confirmed_with(&sign_in), ConfirmedWith::SignIn);
        let refused = refuse_user_token_personal_secrets(&user_token, true)
            .expect_err("a user token never confirms personal secrets");
        assert!(
            matches!(
                refused,
                AppError::Coded {
                    code: "user_token_not_allowed",
                    ..
                }
            ),
            "{refused:?}"
        );
        assert!(refuse_user_token_personal_secrets(&sign_in, true).is_ok());
        assert!(refuse_user_token_personal_secrets(&user_token, false).is_ok());
        assert!(refuse_disallowed_personal_confirmations(&user_token, false, true).is_ok());
        assert!(refuse_disallowed_personal_confirmations(&sign_in, true, true).is_ok());
    }

    #[test]
    fn third_party_oauth_cannot_confirm_personal_secrets_or_credentials() {
        for client_id in [
            "mcp_dcr_0123456789abcdef",
            "https://third-party.example/oauth/client.json",
        ] {
            let third_party = CredentialContext::OidcAccessToken {
                client_id: client_id.into(),
                scopes: vec!["openid".into(), "codewire.api".into()],
            };
            let secrets_err = refuse_disallowed_personal_confirmations(&third_party, true, false)
                .expect_err("third-party OAuth never confirms personal secrets");
            assert!(
                matches!(
                    secrets_err,
                    AppError::Coded {
                        code: "third_party_oauth_not_allowed",
                        ..
                    }
                ),
                "{secrets_err:?}"
            );
            let creds_err = refuse_disallowed_personal_confirmations(&third_party, false, true)
                .expect_err("third-party OAuth never confirms personal credentials");
            assert!(
                matches!(
                    creds_err,
                    AppError::Coded {
                        code: "third_party_oauth_not_allowed",
                        ..
                    }
                ),
                "{creds_err:?}"
            );
            assert!(refuse_disallowed_personal_confirmations(&third_party, false, false).is_ok());
        }
    }

    #[test]
    fn persisted_spec_and_profile_binding_must_agree_without_fallback() {
        let mut spec = ProjectSpec::default();
        let pinned = (PROFILE.strip_prefix("platform:id:").unwrap().into(), 2);
        assert!(selection_from_spec(&spec, Some(&pinned)).is_err());
        spec.credentials = Some(CredentialBinding {
            profile: PROFILE.into(),
        });
        assert!(selection_from_spec(&spec, None).is_err());
        assert_eq!(
            selection_from_spec(&spec, Some(&pinned))
                .unwrap()
                .profile_revision,
            Some(2)
        );
        spec.credentials.as_mut().unwrap().profile = "platform:user/work".into();
        assert!(selection_from_spec(&spec, Some(&pinned)).is_err());
    }

    #[test]
    fn replacement_contains_only_selection_and_confirmation_not_material_or_mapping() {
        for forbidden in [
            "environment",
            "exposures",
            "stored_exposures",
            "secret_value",
            "created_by",
            "credential_id",
        ] {
            let mut json = serde_json::json!({"expected_operation_generation":7,"expected":{},"replacement":{}});
            json["replacement"][forbidden] = serde_json::json!("synthetic-value-canary");
            assert!(serde_json::from_value::<UpdateEnvironmentSourcesBody>(json).is_err());
        }
        for error in [invalid(), stale(), not_found(), unavailable()] {
            assert!(!error.to_string().contains("synthetic-value-canary"));
        }
    }

    #[test]
    fn context_authorizes_bound_profile_entries() {
        let mut profile = profile_with(&["anthropic"]);
        let registry_id = CredentialId::parse("0f8a4c1e-3b2d-4e5f-8a9b-1c2d3e4f0001").unwrap();
        profile.bound_entries.insert(
            codewire_access::BoundCredentialSlot::new(registry_id.clone()),
            registry_id.clone(),
        );
        let user = personal();
        let grant_context = context(
            &user,
            "org-1",
            "a94ef1b4-bbbc-45dd-aa7f-143b8d1f8417",
            0,
            Some(&profile),
            None,
        )
        .unwrap();
        assert!(
            grant_context.authorized_credentials.contains(&registry_id),
            "bound registry credential must be authorized in GrantContext"
        );
    }

    #[test]
    fn compute_withheld_credentials_flags_revoked_expired_and_refresh_failed_only() {
        use codewire_access::{CapabilitySlot, CredentialAuthKind, ProviderId};

        let owner = Owner::User(OwnerId::parse("creator").unwrap());
        let id_revoked = CredentialId::parse("cred-revoked").unwrap();
        let id_expired_status = CredentialId::parse("cred-expired-status").unwrap();
        let id_expired_time = CredentialId::parse("cred-expired-time").unwrap();
        let id_refresh_failed = CredentialId::parse("cred-refresh-failed").unwrap();
        let id_active = CredentialId::parse("cred-active").unwrap();

        let make_meta =
            |id: &CredentialId, status: CredentialStatus, expires_at_unix: Option<u64>| {
                CredentialMetadata {
                    id: id.clone(),
                    placement: codewire_access::Placement::Platform,
                    owner: owner.clone(),
                    provider: ProviderId::parse("openai").unwrap(),
                    authentication_kind: CredentialAuthKind::OAuth,
                    display_name: id.as_str().to_owned(),
                    account_hint: None,
                    ssh_public_key: None,
                    registry_binding: None,
                    bound_binding: None,
                    status,
                    expires_at_unix,
                    revocation_generation: 1,
                }
            };

        let mut entries = BTreeMap::new();
        entries.insert(
            CapabilitySlot::parse("anthropic").unwrap(),
            id_revoked.clone(),
        );
        entries.insert(CapabilitySlot::parse("codex").unwrap(), id_active.clone());
        entries.insert(
            CapabilitySlot::parse("google").unwrap(),
            id_expired_time.clone(),
        );
        entries.insert(
            CapabilitySlot::parse("openai").unwrap(),
            id_expired_status.clone(),
        );
        entries.insert(
            CapabilitySlot::parse("ssh").unwrap(),
            id_refresh_failed.clone(),
        );

        let profile = AccessProfile {
            id: AccessProfileId::parse("prof-1").unwrap(),
            placement: codewire_access::Placement::Platform,
            owner: owner.clone(),
            name: AccessProfileName::parse("dogfood").unwrap(),
            revision: 4,
            entries,
            bound_entries: BTreeMap::new(),
        };

        let mut credentials = BTreeMap::new();
        credentials.insert(
            id_revoked.clone(),
            make_meta(&id_revoked, CredentialStatus::Revoked, None),
        );
        credentials.insert(
            id_expired_status.clone(),
            make_meta(&id_expired_status, CredentialStatus::Expired, None),
        );
        credentials.insert(
            id_expired_time.clone(),
            make_meta(&id_expired_time, CredentialStatus::Active, Some(100)),
        );
        credentials.insert(
            id_refresh_failed.clone(),
            make_meta(&id_refresh_failed, CredentialStatus::RefreshFailed, None),
        );
        credentials.insert(
            id_active.clone(),
            make_meta(&id_active, CredentialStatus::Active, Some(200)),
        );

        let withheld = compute_withheld_credentials(&profile, &credentials, 100);
        let slots: Vec<&str> = withheld
            .iter()
            .map(|entry| entry.capability_slot.as_str())
            .collect();
        assert_eq!(slots, vec!["anthropic", "google", "openai", "ssh"]);
        assert!(withheld.iter().all(|entry| entry.profile_name == "dogfood"));
    }
}
