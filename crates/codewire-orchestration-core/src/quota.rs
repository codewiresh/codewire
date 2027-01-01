//! Organization compute quotas and admission checks (#3256, #3381, #3583, #3597).

use axum::http::StatusCode;
use codewire_server_core::AppError;
use sqlx::{PgPool, Postgres, Transaction};

use crate::errors::{coded, coded_owned};

pub mod admission;
pub use admission::{
    CreateOwnersAdmission, ORG_QUOTA_BUCKET_COUNT, OrgLockMode, OrgQuotaState, QuotaRequest,
    ShardedBucketUsage, ShardedQuotaAdmission, ShardedQuotaCaps, check_quota_in,
    check_quota_with_org_state_in, check_sharded_quota_with_org_state_in,
    check_sharded_quota_with_prefetched_bucket_in, lock_active_org_quota_state_in,
    lock_create_owners_and_quota_state_combined_in, lock_org_quota_admission_in,
    lock_org_quota_advisory_in, select_initial_org_lock_mode, sharded_bucket_admits,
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
    quota_defaults_in(pool).await
}

async fn quota_defaults_in<'e, E>(executor: E) -> Result<OrgQuota, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    Ok(sqlx::query_as::<_, (i32, i32, i32, i32)>(
        r#"SELECT max_concurrent_environments, max_concurrent_sandbox,
                  max_cpu_millicores, max_memory_mb
           FROM environment_quota_defaults WHERE singleton"#,
    )
    .fetch_optional(executor)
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

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, sqlx::FromRow)]
pub struct OrgQuotaRow {
    pub rate_card: String,
    pub max_concurrent_environments: Option<i32>,
    pub max_concurrent_sandbox: Option<i32>,
    pub max_cpu_millicores: Option<i32>,
    pub max_memory_mb: Option<i32>,
    pub plan_key: Option<String>,
    pub plan_max_concurrent_sandboxes: Option<i32>,
    pub plan_max_vcpu: Option<i32>,
    pub plan_max_memory_gib: Option<i32>,
    #[serde(default)]
    pub default_max_environments: Option<i32>,
    #[serde(default)]
    pub default_max_sandbox: Option<i32>,
    #[serde(default)]
    pub default_max_cpu_millicores: Option<i32>,
    #[serde(default)]
    pub default_max_memory_mb: Option<i32>,
}

/// Derives an organization's default aggregate concurrent quota directly from
/// its effective billing plan (`billing_plan_definitions`):
/// - `max_concurrent_environments = max_concurrent_sandbox = concurrent`
/// - `max_cpu_millicores = concurrent * plan_max_vcpu * 1000`
/// - `max_memory_mb = concurrent * plan_max_memory_gib * 1024`
///
/// Falls back to [`FALLBACK_QUOTA_DEFAULTS`] only if a plan row somehow has
/// missing or non-positive per-sandbox CPU or memory caps.
pub fn resolve_plan_quota(
    concurrent: i32,
    plan_max_vcpu: Option<i32>,
    plan_max_memory_gib: Option<i32>,
) -> OrgQuota {
    let max_cpu_millicores = if concurrent > 0
        && let Some(vcpu) = plan_max_vcpu.filter(|&v| v > 0)
    {
        concurrent.saturating_mul(vcpu).saturating_mul(1_000)
    } else {
        FALLBACK_QUOTA_DEFAULTS.max_cpu_millicores
    };
    let max_memory_mb = if concurrent > 0
        && let Some(memory_gib) = plan_max_memory_gib.filter(|&m| m > 0)
    {
        concurrent.saturating_mul(memory_gib).saturating_mul(1_024)
    } else {
        FALLBACK_QUOTA_DEFAULTS.max_memory_mb
    };
    OrgQuota {
        max_concurrent_environments: concurrent,
        max_concurrent_sandbox: concurrent,
        max_cpu_millicores,
        max_memory_mb,
    }
}

/// Resolves an organization's effective [`OrgQuota`] from an already-fetched
/// [`OrgQuotaRow`], consulting `environment_quota_defaults` only when the
/// organization has neither an explicit override nor an active billing plan.
pub async fn resolve_org_quota_row(
    pool: &PgPool,
    row: Option<OrgQuotaRow>,
) -> Result<OrgQuota, sqlx::Error> {
    resolve_org_quota_row_in(pool, row).await
}

async fn resolve_org_quota_row_in<'e, E>(
    executor: E,
    row: Option<OrgQuotaRow>,
) -> Result<OrgQuota, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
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
            plan_max_vcpu,
            plan_max_memory_gib,
            ..
        }) => match plan_max_concurrent_sandboxes {
            None => Ok(NO_QUOTA),
            Some(concurrent) => Ok(resolve_plan_quota(
                concurrent,
                plan_max_vcpu,
                plan_max_memory_gib,
            )),
        },
        Some(OrgQuotaRow {
            default_max_environments: Some(envs),
            default_max_sandbox: Some(sandbox),
            default_max_cpu_millicores: Some(cpu),
            default_max_memory_mb: Some(mem),
            ..
        }) => Ok(OrgQuota {
            max_concurrent_environments: envs,
            max_concurrent_sandbox: sandbox,
            max_cpu_millicores: cpu,
            max_memory_mb: mem,
        }),
        _ => quota_defaults_in(executor).await,
    }
}

const ORG_QUOTA_ROW_SQL: &str = r#"SELECT o.rate_card,
                  q.max_concurrent_environments,
                  q.max_concurrent_sandbox,
                  q.max_cpu_millicores,
                  q.max_memory_mb,
                  d.plan_key,
                  d.max_concurrent_sandboxes AS plan_max_concurrent_sandboxes,
                  d.max_vcpu AS plan_max_vcpu,
                  d.max_memory_gib AS plan_max_memory_gib,
                  qd.max_concurrent_environments AS default_max_environments,
                  qd.max_concurrent_sandbox AS default_max_sandbox,
                  qd.max_cpu_millicores AS default_max_cpu_millicores,
                  qd.max_memory_mb AS default_max_memory_mb
           FROM organizations o
           LEFT JOIN environment_quotas q ON q.org_id = o.id
           LEFT JOIN environment_quota_defaults qd ON qd.singleton
           LEFT JOIN org_subscriptions os ON os.org_id = o.id
           LEFT JOIN billing_plan_definitions d ON d.plan_key = CASE
               WHEN os.org_id IS NOT NULL THEN
                   CASE
                       WHEN os.status IN ('active', 'trialing', 'past_due') THEN os.plan
                       ELSE NULL
                   END
               WHEN o.billing_status IN ('active', 'trialing', 'past_due') THEN o.billing_plan
               ELSE NULL
           END
           WHERE o.id = $1"#;

/// An organization's limits (#3381): none on the Unlimited rate card;
/// otherwise its own explicit override in `environment_quotas` (#3597), else
/// caps derived from its effective billing plan (`billing_plan_definitions`),
/// else the fallback administrator defaults (#3583). A failed read is an
/// error, never looser limits: admission turns it into the retryable
/// `quota_unavailable` refusal (#3256).
pub async fn get_org_quota(pool: &PgPool, org_id: &str) -> Result<OrgQuota, sqlx::Error> {
    let row = sqlx::query_as::<_, OrgQuotaRow>(ORG_QUOTA_ROW_SQL)
        .bind(org_id)
        .fetch_optional(pool)
        .await?;
    resolve_org_quota_row_in(pool, row).await
}

/// Loads an organization's effective [`OrgQuota`] inside an open admission
/// transaction so limits cannot drift from a concurrent quota tightening.
pub async fn admission_quota_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
) -> Result<OrgQuota, AppError> {
    let row = sqlx::query_as::<_, OrgQuotaRow>(ORG_QUOTA_ROW_SQL)
        .bind(org_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|error| {
            tracing::warn!(org_id, %error, "quota check: failed to read the organization's limits");
            coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "quota_unavailable",
                "the environment quota could not be checked; retry in a moment",
            )
        })?;
    resolve_org_quota_row_in(&mut **transaction, row)
        .await
        .map_err(|error| {
            tracing::warn!(org_id, %error, "quota check: failed to read the organization's limits");
            coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "quota_unavailable",
                "the environment quota could not be checked; retry in a moment",
            )
        })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_plan_quota_derives_payg_and_pro_cpu_and_memory() {
        let pro = resolve_plan_quota(50, Some(8), Some(16));
        assert_eq!(pro.max_concurrent_environments, 50);
        assert_eq!(pro.max_concurrent_sandbox, 50);
        assert_eq!(pro.max_cpu_millicores, 400_000);
        assert_eq!(pro.max_memory_mb, 819_200);

        let payg = resolve_plan_quota(10, Some(8), Some(16));
        assert_eq!(payg.max_concurrent_environments, 10);
        assert_eq!(payg.max_concurrent_sandbox, 10);
        assert_eq!(payg.max_cpu_millicores, 80_000);
        assert_eq!(payg.max_memory_mb, 163_840);
    }
}
