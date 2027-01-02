//! Fail-closed internal-only organization gate for opt-in `vmm = "wirevm"`.
//!
//! Keeps Cloud Hypervisor as the 100% default VMM across all organizations and
//! rejects opt-in `wirevm` requests with `403 Forbidden` / Connect
//! `PermissionDenied` (`wirevm_not_enabled`) unless the organization's ID or
//! slug is explicitly listed in [`CW_WIREVM_ALLOWED_ORGS_ENV`].

use axum::http::StatusCode;
use codewire_orchestration_core::sandbox::template::MetalV2OrgGate;
use codewire_server_core::{AppError, AppResult};

use super::super::environments::{coded, coded_owned};

/// Comma-separated allowlist of organization IDs or slugs permitted to opt into
/// `vmm = "wirevm"`, or `*` to allow all non-empty organizations. Unset or
/// blank fails closed (denies all organizations) while keeping Cloud Hypervisor
/// unaffected for every organization.
pub const CW_WIREVM_ALLOWED_ORGS_ENV: &str = "CW_WIREVM_ALLOWED_ORGS";

fn wirevm_not_enabled() -> AppError {
    coded(
        StatusCode::FORBIDDEN,
        "wirevm_not_enabled",
        "wirevm VMM backend is not enabled for this organization",
    )
}

/// Validates `vmm` syntax and confidential-isolation compatibility, returning
/// `Ok(true)` only when the caller opted into `wirevm`.
fn classify_vmm_request(vmm: Option<&str>, isolation_tier: &str) -> AppResult<bool> {
    let Some(normalized) = vmm
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase)
    else {
        return Ok(false);
    };
    codewire_project::validate_vmm_backend(&normalized)
        .map_err(|error| coded_owned(StatusCode::BAD_REQUEST, "invalid_vmm", error.to_string()))?;
    if normalized != "wirevm" {
        return Ok(false);
    }
    if isolation_tier == "confidential" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_vmm",
            "wirevm backend is not supported with confidential isolation",
        ));
    }
    Ok(true)
}

fn parse_wirevm_org_gate<F>(env_get: F) -> AppResult<MetalV2OrgGate>
where
    F: Fn(&str) -> Option<String>,
{
    let raw_orgs = env_get(CW_WIREVM_ALLOWED_ORGS_ENV).unwrap_or_default();
    if raw_orgs.trim().is_empty() {
        return Err(wirevm_not_enabled());
    }
    MetalV2OrgGate::parse(&raw_orgs).map_err(|err| {
        tracing::warn!(
            env = CW_WIREVM_ALLOWED_ORGS_ENV,
            error = %err,
            "malformed wirevm organization allowlist; failing closed"
        );
        wirevm_not_enabled()
    })
}

fn org_matches_gate(gate: &MetalV2OrgGate, org_id: &str, org_slug: Option<&str>) -> bool {
    gate.is_allowed(org_id.trim())
        || org_slug
            .map(str::trim)
            .is_some_and(|slug| gate.is_allowed(slug))
}

/// Pure admission evaluator for unit and API contract tests without mutating
/// process environment variables.
#[cfg(test)]
pub(crate) fn evaluate_wirevm_admission_with_env<F>(
    vmm: Option<&str>,
    isolation_tier: &str,
    org_id: &str,
    org_slug: Option<&str>,
    env_get: F,
) -> AppResult<()>
where
    F: Fn(&str) -> Option<String>,
{
    if !classify_vmm_request(vmm, isolation_tier)? {
        return Ok(());
    }
    let gate = parse_wirevm_org_gate(env_get)?;
    if org_matches_gate(&gate, org_id, org_slug) {
        Ok(())
    } else {
        Err(wirevm_not_enabled())
    }
}

/// Enforces [`CW_WIREVM_ALLOWED_ORGS_ENV`] on control-plane environment
/// creation, preparation, and fork admission paths.
///
/// Fast-paths without querying Postgres when `vmm` is omitted or
/// `cloud-hypervisor`, when `CW_WIREVM_ALLOWED_ORGS` is unset or malformed, or
/// when `org_id` directly matches the allowlist. Queries `organizations.slug`
/// only when a non-empty allowlist did not directly match `org_id`.
pub(crate) async fn admit_wirevm_for_org<'e, E>(
    executor: E,
    org_id: &str,
    vmm: Option<&str>,
    isolation_tier: &str,
) -> AppResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    admit_wirevm_for_org_with_env(executor, org_id, vmm, isolation_tier, |key| {
        std::env::var(key).ok()
    })
    .await
}

pub(crate) async fn admit_wirevm_for_org_with_env<'e, E, F>(
    executor: E,
    org_id: &str,
    vmm: Option<&str>,
    isolation_tier: &str,
    env_get: F,
) -> AppResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
    F: Fn(&str) -> Option<String>,
{
    if !classify_vmm_request(vmm, isolation_tier)? {
        return Ok(());
    }
    let gate = parse_wirevm_org_gate(env_get)?;
    if org_matches_gate(&gate, org_id, None) {
        return Ok(());
    }
    let org_slug: Option<String> =
        sqlx::query_scalar("SELECT slug FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(executor)
            .await?;
    if org_matches_gate(&gate, org_id, org_slug.as_deref()) {
        return Ok(());
    }
    Err(wirevm_not_enabled())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use codewire_server_core::connect_error::{ConnectCode, ConnectError, ConnectErrorDetail};

    use super::*;

    fn assert_permission_denied(err: AppError) {
        match &err {
            AppError::Coded { status, code, .. } => {
                assert_eq!(*status, StatusCode::FORBIDDEN);
                assert_eq!(*code, "wirevm_not_enabled");
            }
            other => panic!("expected AppError::Coded(403, wirevm_not_enabled), got {other:?}"),
        }
        let rendered = ConnectError::from_app_error(&err, Some("req-wirevm-test"));
        assert_eq!(rendered.code, ConnectCode::PermissionDenied);
        assert!(rendered.details.iter().any(|detail| matches!(
            detail,
            ConnectErrorDetail::ErrorInfo(info) if info.reason == "WIREVM_NOT_ENABLED"
        )));
    }

    #[test]
    fn default_and_explicit_cloud_hypervisor_are_unaffected_for_all_orgs() {
        for raw_env in [
            None,
            Some(""),
            Some("   "),
            Some("internal-only"),
            Some("*=bad"),
        ] {
            let env: HashMap<&str, String> = raw_env
                .map(|val| (CW_WIREVM_ALLOWED_ORGS_ENV, val.to_owned()))
                .into_iter()
                .collect();
            for vmm in [
                None,
                Some(""),
                Some("   "),
                Some("cloud-hypervisor"),
                Some(" Cloud-Hypervisor "),
            ] {
                evaluate_wirevm_admission_with_env(
                    vmm,
                    "standard",
                    "org-external-customer",
                    Some("acme-corp"),
                    |k| env.get(k).cloned(),
                )
                .expect("default and cloud-hypervisor must always be admitted");
            }
        }
    }

    #[test]
    fn unset_empty_or_malformed_allowlist_fails_closed_for_wirevm() {
        for raw_env in [
            None,
            Some(""),
            Some("   \t\n "),
            Some("org-a,,org-b"),
            Some("*,org-a"),
            Some("org-a=invalid"),
            Some("org/slash"),
        ] {
            let env: HashMap<&str, String> = raw_env
                .map(|val| (CW_WIREVM_ALLOWED_ORGS_ENV, val.to_owned()))
                .into_iter()
                .collect();
            let err = evaluate_wirevm_admission_with_env(
                Some("wirevm"),
                "standard",
                "org-internal",
                Some("codewire"),
                |k| env.get(k).cloned(),
            )
            .expect_err("wirevm must fail closed when allowlist is unset, empty, or malformed");
            assert_permission_denied(err);
        }
    }

    #[test]
    fn allowlisted_org_id_or_slug_succeeds_and_non_allowlisted_fails_closed() {
        let env: HashMap<&str, String> = [(
            CW_WIREVM_ALLOWED_ORGS_ENV,
            "org-owner-123, codewire-internal".to_owned(),
        )]
        .into();
        let lookup = |k: &str| env.get(k).cloned();

        // Allowlisted by org_id (even without slug).
        evaluate_wirevm_admission_with_env(
            Some("wirevm"),
            "standard",
            "org-owner-123",
            None,
            lookup,
        )
        .expect("allowlisted org_id must succeed");

        // Allowlisted by org_slug (even with unrelated opaque org_id).
        evaluate_wirevm_admission_with_env(
            Some(" WireVM "),
            "standard",
            "01967000-0000-7000-8000-000000000001",
            Some("codewire-internal"),
            lookup,
        )
        .expect("allowlisted org_slug must succeed");

        // External customer org fails closed.
        let err = evaluate_wirevm_admission_with_env(
            Some("wirevm"),
            "standard",
            "org-customer-999",
            Some("external-customer"),
            lookup,
        )
        .expect_err("external customer org must be refused wirevm");
        assert_permission_denied(err);

        // Mixed-case/padded wirevm cannot bypass the gate.
        let err = evaluate_wirevm_admission_with_env(
            Some(" WIREVM "),
            "standard",
            "org-customer-999",
            Some("external-customer"),
            lookup,
        )
        .expect_err("padded/uppercase wirevm must still be gated");
        assert_permission_denied(err);
    }

    #[test]
    fn confidential_and_unknown_vmm_are_rejected_with_invalid_argument() {
        let env: HashMap<&str, String> =
            [(CW_WIREVM_ALLOWED_ORGS_ENV, "org-owner-123".to_owned())].into();
        let lookup = |k: &str| env.get(k).cloned();

        let err = evaluate_wirevm_admission_with_env(
            Some("wirevm"),
            "confidential",
            "org-owner-123",
            Some("codewire"),
            lookup,
        )
        .expect_err("confidential wirevm must be rejected even for allowlisted org");
        assert_eq!(
            ConnectError::from_app_error(&err, None).code,
            ConnectCode::InvalidArgument
        );

        let err = evaluate_wirevm_admission_with_env(
            Some("unknown-vmm"),
            "standard",
            "org-owner-123",
            Some("codewire"),
            lookup,
        )
        .expect_err("unknown vmm must be rejected with InvalidArgument");
        assert_eq!(
            ConnectError::from_app_error(&err, None).code,
            ConnectCode::InvalidArgument
        );
    }

    #[test]
    fn wildcard_allowlist_permits_non_empty_org_and_rejects_empty_org() {
        let env: HashMap<&str, String> = [(CW_WIREVM_ALLOWED_ORGS_ENV, "*".to_owned())].into();
        let lookup = |k: &str| env.get(k).cloned();

        evaluate_wirevm_admission_with_env(Some("wirevm"), "standard", "org-any", None, lookup)
            .expect("explicit wildcard allows non-empty org");

        let err = evaluate_wirevm_admission_with_env(Some("wirevm"), "standard", "", None, lookup)
            .expect_err("empty org_id must still fail closed");
        assert_permission_denied(err);
    }
}
