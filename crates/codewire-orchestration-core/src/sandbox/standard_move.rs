//! Deployment-wide `standard` runtime selection (#5602, #6817;
//! `docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md`, `docs/journeys/standard-runtime.md`
//! `standard-all-orgs-default`).
//!
//! When a deployment's default profile is `standard`, every organization —
//! existing and new — defaults to `standard` unconditionally, with no per-org
//! opt-in flag. Every environment records the profile its create chose
//! (`environments.runtime_profile`, written once), and every later render and
//! start reads only that record, preserving legacy `commodity` Sandboxes.

use anyhow::Context;
use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};

use crate::sandbox::template::{
    RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_GVISOR,
    RUNTIME_PROFILE_STANDARD, StandardRuntime, is_commodity_runtime_class, runtime_profile_of,
};
use crate::worker::create::SandboxWorkerCfg;

/// The standard runtime this deployment makes available: its runtime image
/// and image disk are configured, and hosted egress, its VM's only network,
/// is on. Startup and create checks read this one function.
pub fn available(cfg: &SandboxWorkerCfg) -> Option<&StandardRuntime> {
    cfg.standard_runtime
        .as_ref()
        .filter(|_| cfg.hosted_egress.create().is_some())
}

/// The profile a standard-tier create wants before checking whether the
/// `standard` disk boots its image: always the deployment's configured default
/// profile (`default_profile` in `SANDBOX_RUNTIME_CONFIG_JSON` or legacy
/// `SANDBOX_RUNTIME_PROFILE`).
pub fn wanted_profile(cfg: &SandboxWorkerCfg) -> &str {
    cfg.runtime_profile.trim()
}

/// The profile a create records, decided once: `confidential` on the
/// confidential tier, otherwise the deployment's default profile (`standard`
/// for all organizations in Dev and Production). When `standard` is selected,
/// images matching `workspace_disks` always run on `standard`, and when
/// `standard.allow_arbitrary_images` is enabled, any valid OCI image also
/// runs on `standard` via Phase 1 isolated in-Pod pull (`CODEWIRE_IMAGE_SOURCE=oci-pull`);
/// otherwise non-disk images fall back to `commodity` ([`runtime_profile_of`]).
pub fn create_profile<'a>(cfg: &'a SandboxWorkerCfg, isolation_tier: &str, image: &str) -> &'a str {
    if isolation_tier == RUNTIME_PROFILE_CONFIDENTIAL {
        return RUNTIME_PROFILE_CONFIDENTIAL;
    }
    if isolation_tier == RUNTIME_PROFILE_GVISOR {
        return RUNTIME_PROFILE_GVISOR;
    }
    let wanted = wanted_profile(cfg);
    runtime_profile_of(wanted, cfg.standard_runtime.as_ref(), image)
}

/// An organization returned by the deprecated `ListStandardRuntimeOrganizations`
/// admin RPC.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct MovedOrganization {
    pub organization_id: String,
    pub slug: String,
    pub name: String,
}

/// Deprecated compatibility handler for `ListStandardRuntimeOrganizations`:
/// global administrators only. Returns every organization by slug when this
/// deployment defaults to `standard`, or an empty list otherwise.
pub async fn list_core(
    pool: &sqlx::PgPool,
    cfg: &SandboxWorkerCfg,
    actor: &AuthUser,
) -> AppResult<Vec<MovedOrganization>> {
    actor.require_global_admin()?;
    if cfg.runtime_profile.trim() != RUNTIME_PROFILE_STANDARD || available(cfg).is_none() {
        return Ok(Vec::new());
    }
    Ok(sqlx::query_as(
        r#"SELECT id AS organization_id, slug, name FROM organizations
            ORDER BY slug"#,
    )
    .fetch_all(pool)
    .await?)
}

/// Deprecated compatibility refusal for `SetOrganizationStandardRuntime`:
/// enforces global-administrator authentication first, then refuses the
/// retired per-organization toggle with `failed_precondition`.
pub fn set_retired(actor: &AuthUser) -> AppError {
    if let Err(error) = actor.require_global_admin() {
        return error;
    }
    AppError::Coded {
        status: StatusCode::PRECONDITION_FAILED,
        code: "standard_runtime_org_toggle_retired",
        detail: "per-organization standard runtime gating has been retired; standard is \
                 controlled by the deployment's default runtime profile for all organizations"
            .into(),
    }
}

/// The environment a live Sandbox serves and its runtime class.
fn sandbox_runtime(sandbox: &kube::api::DynamicObject) -> Option<(String, String)> {
    let template = sandbox.data.get("spec")?.get("podTemplate")?;
    let environment = template
        .get("metadata")?
        .get("labels")?
        .get("codewire.sh/environment-id")?
        .as_str()?;
    let class = template
        .get("spec")
        .and_then(|spec| spec.get("runtimeClassName"))
        .and_then(|class| class.as_str())
        .unwrap_or_default();
    Some((environment.to_owned(), class.to_owned()))
}

/// The environments recorded `commodity` whose live Sandbox runs another
/// runtime class.
pub fn disagreeing(
    recorded_commodity: &[String],
    sandboxes: &[kube::api::DynamicObject],
) -> Vec<String> {
    let live: std::collections::HashMap<String, String> =
        sandboxes.iter().filter_map(sandbox_runtime).collect();
    recorded_commodity
        .iter()
        .filter(|id| {
            live.get(*id)
                .is_some_and(|class| !is_commodity_runtime_class(class))
        })
        .cloned()
        .collect()
}

/// On a deployment whose default is `standard`, refuse to start while any
/// plain environment the backfill recorded `commodity` runs on another
/// runtime class: its record would move it on its next start. Fails closed
/// when the Sandboxes can't be read.
pub async fn check_recorded_profiles(
    cfg: &SandboxWorkerCfg,
    pool: &sqlx::PgPool,
    kube: Option<&kube::Client>,
) -> anyhow::Result<()> {
    if cfg.runtime_profile.trim() != RUNTIME_PROFILE_STANDARD {
        return Ok(());
    }
    let kube = kube.context(
        "a standard default checks each environment's recorded profile against its live \
         Sandbox, which needs the cluster",
    )?;
    let recorded: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM environments
          WHERE runtime_profile = $1 AND NOT systemd_workspace AND destroyed_at IS NULL",
    )
    .bind(RUNTIME_PROFILE_COMMODITY)
    .fetch_all(pool)
    .await
    .context("read the environments recorded commodity")?;
    let sandboxes = super::client::SandboxClient::new(kube.clone(), &cfg.sandbox_namespace)
        .list_sandboxes()
        .await
        .context("read the live Sandboxes' runtime classes")?;
    let disagreeing = disagreeing(&recorded, &sandboxes);
    anyhow::ensure!(
        disagreeing.is_empty(),
        "{} environments recorded commodity run on another runtime class: {}; their next \
         start would move them",
        disagreeing.len(),
        disagreeing.join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod database_tests;
#[cfg(test)]
mod tests;
