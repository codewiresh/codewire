//! Organization compute quotas and admission checks (#3256, #3381, #3583, #3597).

use axum::http::StatusCode;
use codewire_server_core::AppError;
use sqlx::{PgPool, Postgres, Transaction};

use crate::errors::{coded, coded_owned};

pub mod admission;
pub use admission::{
    CreateOwnersAdmission, OrgLockMode, OrgQuotaState, QuotaRequest, check_quota_in,
    check_quota_with_org_state_in, lock_active_org_quota_state_in,
    lock_create_owners_and_quota_state_combined_in, lock_org_quota_admission_in,
    lock_org_quota_advisory_in,
};

/// Mirrors `api.OrgEnvironmentUsage`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OrgEnvironmentUsage {
    pub active_total: i64,
    pub active_sandbox: i64,
    pub total_cpu: i64,
    pub total_memory_mb: i64,
}

/// Mirrors `api.OrgQuota`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OrgQuota {
    pub max_concurrent_environments: i32,
    pub max_concurrent_sandbox: i32,
    pub max_cpu_millicores: i32,
    pub max_memory_mb: i32,
}

impl OrgQuota {
    /// Whether any aggregate active-environment cap in this quota applies to a
    /// create or start of `(env_type, backend)`.
    pub fn has_finite_usage_limit(
        self,
        env_type: &str,
        backend: crate::runtime::RuntimeBackend,
    ) -> bool {
        self.max_concurrent_environments != -1
            || (env_type == "sandbox" && self.max_concurrent_sandbox != -1)
            || (backend.platform_compute()
                && (self.max_cpu_millicores != -1 || self.max_memory_mb != -1))
    }
}

/// Mirrors `countActiveEnvironments` (active = consuming compute). A stopped
/// environment whose start was admitted counts, since it is about to consume
/// compute; otherwise concurrent starts could both pass the check (#3256).
pub async fn count_active_environments<'e, E>(
    executor: E,
    org_id: &str,
) -> Result<OrgEnvironmentUsage, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let (active_total, active_sandbox, total_cpu, total_memory_mb): (i64, i64, i64, i64) =
        sqlx::query_as(
            r#"SELECT
                COUNT(*),
                COUNT(*) FILTER (WHERE type = 'sandbox'),
                COALESCE(SUM(cpu_millicores) FILTER (WHERE runtime_backend = 'kubernetes'), 0),
                COALESCE(SUM(memory_mb) FILTER (WHERE runtime_backend = 'kubernetes'), 0)
             FROM environments
             WHERE org_id = $1
               AND state NOT IN ('destroyed', 'destroying', 'error', 'archived')
               AND NOT (state = 'stopped' AND desired_state IS DISTINCT FROM 'started')"#,
        )
        .bind(org_id)
        .fetch_one(executor)
        .await?;
    Ok(OrgEnvironmentUsage {
        active_total,
        active_sandbox,
        total_cpu,
        total_memory_mb,
    })
}

/// The limits an organization without its own quota gets when no
/// `environment_quota_defaults` row can be read (0004 seeds these values).
pub const FALLBACK_QUOTA_DEFAULTS: OrgQuota = OrgQuota {
    max_concurrent_environments: 10,
    max_concurrent_sandbox: 50,
    max_cpu_millicores: 32_000,
    max_memory_mb: 65_536,
};

/// The administrator-set defaults for organizations without their own
/// quota (#3583), or [`FALLBACK_QUOTA_DEFAULTS`] when no row is stored. A
/// failed read is an error: admission refuses rather than guess (#3256).
pub async fn quota_defaults(pool: &PgPool) -> Result<OrgQuota, sqlx::Error> {
    Ok(sqlx::query_as::<_, (i32, i32, i32, i32)>(
        r#"SELECT max_concurrent_environments, max_concurrent_sandbox,
                  max_cpu_millicores, max_memory_mb
           FROM environment_quota_defaults WHERE singleton"#,
    )
    .fetch_optional(pool)
    .await?
    .map_or(FALLBACK_QUOTA_DEFAULTS, |(envs, sandbox, cpu, mem)| {
        OrgQuota {
            max_concurrent_environments: envs,
            max_concurrent_sandbox: sandbox,
            max_cpu_millicores: cpu,
            max_memory_mb: mem,
        }
    }))
}

/// The rate card with no charge and no quota (#3381).
pub const UNLIMITED_RATE_CARD: &str = "unlimited";

/// No limit of any kind: what an organization on the Unlimited card gets.
pub const NO_QUOTA: OrgQuota = OrgQuota {
    max_concurrent_environments: -1,
    max_concurrent_sandbox: -1,
    max_cpu_millicores: -1,
    max_memory_mb: -1,
};

#[derive(Debug, sqlx::FromRow)]
pub struct OrgQuotaRow {
    pub rate_card: String,
    pub max_concurrent_environments: Option<i32>,
    pub max_concurrent_sandbox: Option<i32>,
    pub max_cpu_millicores: Option<i32>,
    pub max_memory_mb: Option<i32>,
    pub plan_key: Option<String>,
    pub plan_max_concurrent_sandboxes: Option<i32>,
}

/// Resolves an organization's effective [`OrgQuota`] from an already-fetched
/// [`OrgQuotaRow`], consulting `environment_quota_defaults` only when needed.
pub async fn resolve_org_quota_row(
    pool: &PgPool,
    row: Option<OrgQuotaRow>,
) -> Result<OrgQuota, sqlx::Error> {
    match row {
        Some(row) if row.rate_card == UNLIMITED_RATE_CARD => Ok(NO_QUOTA),
        Some(OrgQuotaRow {
            max_concurrent_environments: Some(envs),
            max_concurrent_sandbox: Some(sandbox),
            max_cpu_millicores: Some(cpu),
            max_memory_mb: Some(mem),
            ..
        }) => Ok(OrgQuota {
            max_concurrent_environments: envs,
            max_concurrent_sandbox: sandbox,
            max_cpu_millicores: cpu,
            max_memory_mb: mem,
        }),
        Some(OrgQuotaRow {
            plan_key: Some(_),
            plan_max_concurrent_sandboxes,
            ..
        }) => {
            if plan_max_concurrent_sandboxes.is_none() {
                Ok(NO_QUOTA)
            } else {
                let defaults = quota_defaults(pool).await?;
                let concurrent = plan_max_concurrent_sandboxes.unwrap_or(-1);
                Ok(OrgQuota {
                    max_concurrent_environments: concurrent,
                    max_concurrent_sandbox: concurrent,
                    ..defaults
                })
            }
        }
        _ => quota_defaults(pool).await,
    }
}

/// An organization's limits (#3381): none on the Unlimited rate card;
/// otherwise its own quota (#3597), else the administrator defaults (#3583).
/// A failed read of the card, the organization's quota or the defaults is an
/// error, never looser limits: admission turns it into the retryable
/// `quota_unavailable` refusal (#3256).
pub async fn get_org_quota(pool: &PgPool, org_id: &str) -> Result<OrgQuota, sqlx::Error> {
    let row = sqlx::query_as::<_, OrgQuotaRow>(
        r#"SELECT o.rate_card,
                  q.max_concurrent_environments,
                  q.max_concurrent_sandbox,
                  q.max_cpu_millicores,
                  q.max_memory_mb,
                  d.plan_key,
                  d.max_concurrent_sandboxes AS plan_max_concurrent_sandboxes
           FROM organizations o
           LEFT JOIN environment_quotas q ON q.org_id = o.id
           LEFT JOIN org_subscriptions os
             ON os.org_id = o.id
            AND os.status IN ('active', 'trialing', 'past_due')
           LEFT JOIN billing_plan_definitions d ON d.plan_key = os.plan
           WHERE o.id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    resolve_org_quota_row(pool, row).await
}

/// Resolves an already-fetched [`OrgQuotaRow`] into admission limits, mapping
/// any defaults read failure to the retryable `quota_unavailable` refusal.
pub async fn admission_quota_from_row(
    pool: &PgPool,
    org_id: &str,
    row: Option<OrgQuotaRow>,
) -> Result<OrgQuota, AppError> {
    resolve_org_quota_row(pool, row).await.map_err(|error| {
        tracing::warn!(org_id, %error, "quota check: failed to read the organization's limits");
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "quota_unavailable",
            "the environment quota could not be checked; retry in a moment",
        )
    })
}

/// The limits a create, start or resize is admitted against, or the
/// retryable `quota_unavailable` refusal when they cannot be read (#3256).
pub async fn admission_quota(pool: &PgPool, org_id: &str) -> Result<OrgQuota, AppError> {
    get_org_quota(pool, org_id).await.map_err(|error| {
        tracing::warn!(org_id, %error, "quota check: failed to read the organization's limits");
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "quota_unavailable",
            "the environment quota could not be checked; retry in a moment",
        )
    })
}

pub use admission::{
    check_cloud_activated_in, check_credit_in, check_not_suspended_in, check_plan_vm_size_in,
    evaluate_credit, evaluate_quota,
};
