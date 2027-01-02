//! Organization-aware sandbox creation and start rate limits (#3297, #7338, #7536).
//!
//! Active organizations on `rate_card = 'unlimited'` bypass sandbox creation
//! and start rate limits completely. Free organizations without a payment card
//! on file stay at the strict abuse-resistance defaults (10 creates/min,
//! 60 creates/hr, 10 starts/min). Paid plans, card-on-file organizations
//! (`payg` row), and `billing_exempt` organizations (`ultra` row) read their
//! caps from `billing_plan_definitions` in Postgres, honoring authoritative
//! `org_subscriptions` over denormalized `organizations.billing_plan` with zero
//! Stripe API calls on the create or start path. For bounded organizations,
//! per-user `rate_limit_overrides` and global `rate_limit_settings` remain
//! higher precedence than any plan default.

use axum::http::StatusCode;
use codewire_server_core::AppResult;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::rate_limit;
use sqlx::PgPool;

use super::super::environments::{
    coded, take_user_and_org_rate_limit_pair_with_valkey_or_default,
    take_user_and_org_rate_limit_with_valkey_or_default,
};

/// Per-organization fallback sandbox create and start caps when neither
/// `rate_limit_overrides` nor `rate_limit_settings` applies (#7536).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SandboxRateLimits {
    pub(crate) creates_per_minute: i32,
    pub(crate) creates_per_hour: i32,
    pub(crate) starts_per_minute: i32,
}

impl SandboxRateLimits {
    pub(crate) const FREE: Self = Self {
        creates_per_minute: 10,
        creates_per_hour: 60,
        starts_per_minute: 10,
    };

    pub(crate) const CARD_ON_FILE: Self = Self {
        creates_per_minute: 20,
        creates_per_hour: 200,
        starts_per_minute: 20,
    };

    pub(crate) const EXEMPT: Self = Self {
        creates_per_minute: 720,
        creates_per_hour: 15_000,
        starts_per_minute: 720,
    };

    fn from_columns(
        creates_per_minute: Option<i32>,
        creates_per_hour: Option<i32>,
        starts_per_minute: Option<i32>,
    ) -> Option<Self> {
        match (creates_per_minute, creates_per_hour, starts_per_minute) {
            (Some(cpm), Some(cph), Some(spm)) if cpm > 0 && cph > 0 && spm > 0 => Some(Self {
                creates_per_minute: cpm,
                creates_per_hour: cph,
                starts_per_minute: spm,
            }),
            _ => None,
        }
    }
}

/// Organization-level sandbox create and start rate-limit policy (#7536).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SandboxRatePolicy {
    /// Active organizations on `rate_card = 'unlimited'` are never rate limited
    /// on `sandbox_create`, `sandbox_create_hourly`, or `sandbox_start`.
    Unlimited,
    Bounded {
        /// Effective per-user caps (`user_override > org_override > global_setting > tier_default`).
        user: SandboxRateLimits,
        /// Effective per-organization caps (`org_override > tier_default`).
        org: SandboxRateLimits,
        /// Organization tier/plan fallback defaults (used by Postgres fallback).
        tier_default: SandboxRateLimits,
    },
}

impl SandboxRatePolicy {
    pub(crate) const FREE: Self = Self::bounded_uniform(SandboxRateLimits::FREE);

    pub(crate) const fn bounded_uniform(limits: SandboxRateLimits) -> Self {
        Self::Bounded {
            user: limits,
            org: limits,
            tier_default: limits,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct OrgRateLimitFacts<'a> {
    pub(crate) sub_plan: Option<&'a str>,
    pub(crate) sub_status: Option<&'a str>,
    pub(crate) billing_plan: &'a str,
    pub(crate) billing_status: &'a str,
    pub(crate) billing_exempt: bool,
    pub(crate) has_payment_method: bool,
    pub(crate) rate_card: &'a str,
    pub(crate) plan_limits: Option<SandboxRateLimits>,
}

fn active_paid_plan_key<'a>(plan: &'a str, status: &str) -> Option<&'a str> {
    let plan = plan.trim();
    let status = status.trim();
    (matches!(plan, "payg" | "pro" | "max" | "ultra")
        && matches!(status, "active" | "trialing" | "past_due"))
    .then_some(plan)
}

/// Resolves an organization's sandbox rate-limit policy from its Postgres
/// subscription/billing state and joined `billing_plan_definitions` row (#7536).
/// Fails closed to [`SandboxRatePolicy::FREE`] for any unknown or inactive
/// plan state without a saved card, billing exemption, or `unlimited` rate card.
pub(crate) fn classify_sandbox_rate_policy(facts: OrgRateLimitFacts<'_>) -> SandboxRatePolicy {
    if facts.rate_card.trim() == "unlimited" {
        return SandboxRatePolicy::Unlimited;
    }
    if facts.billing_exempt {
        return SandboxRatePolicy::bounded_uniform(
            facts.plan_limits.unwrap_or(SandboxRateLimits::EXEMPT),
        );
    }
    let active_plan = match (facts.sub_plan, facts.sub_status) {
        (Some(plan), Some(status)) => active_paid_plan_key(plan, status),
        _ => active_paid_plan_key(facts.billing_plan, facts.billing_status),
    };
    if active_plan.is_some()
        && let Some(limits) = facts.plan_limits
    {
        return SandboxRatePolicy::bounded_uniform(limits);
    }
    if facts.has_payment_method {
        SandboxRatePolicy::bounded_uniform(
            facts.plan_limits.unwrap_or(SandboxRateLimits::CARD_ON_FILE),
        )
    } else {
        SandboxRatePolicy::FREE
    }
}

/// SQL join predicate selecting the `billing_plan_definitions` row that governs
/// `o`'s bounded sandbox create and start rate limits, keeping
/// `org_subscriptions` authoritative when present.
macro_rules! effective_rate_limit_plan_join_sql {
    () => {
        r#"CASE
            WHEN btrim(o.rate_card) = 'unlimited' THEN NULL
            WHEN o.billing_exempt THEN 'ultra'
            WHEN os.org_id IS NOT NULL THEN
                CASE
                    WHEN btrim(os.plan) IN ('payg', 'pro', 'max', 'ultra')
                     AND btrim(os.status) IN ('active', 'trialing', 'past_due')
                    THEN btrim(os.plan)
                    WHEN o.has_payment_method THEN 'payg'
                    ELSE NULL
                END
            WHEN btrim(o.billing_plan) IN ('payg', 'pro', 'max', 'ultra')
             AND btrim(o.billing_status) IN ('active', 'trialing', 'past_due')
            THEN btrim(o.billing_plan)
            WHEN o.has_payment_method THEN 'payg'
            ELSE NULL
        END"#
    };
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct OrgRateLimitRow {
    sub_plan: Option<String>,
    sub_status: Option<String>,
    billing_plan: String,
    billing_status: String,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: String,
    plan_creates_per_minute: Option<i32>,
    plan_creates_per_hour: Option<i32>,
    plan_starts_per_minute: Option<i32>,
    user_override_creates_per_minute: Option<i32>,
    user_override_creates_per_hour: Option<i32>,
    user_override_starts_per_minute: Option<i32>,
    org_override_creates_per_minute: Option<i32>,
    org_override_creates_per_hour: Option<i32>,
    org_override_starts_per_minute: Option<i32>,
    global_creates_per_minute: Option<i32>,
    global_creates_per_hour: Option<i32>,
    global_starts_per_minute: Option<i32>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RateLimitOverrides {
    pub(crate) user_cpm: Option<i32>,
    pub(crate) user_cph: Option<i32>,
    pub(crate) user_spm: Option<i32>,
    pub(crate) org_cpm: Option<i32>,
    pub(crate) org_cph: Option<i32>,
    pub(crate) org_spm: Option<i32>,
    pub(crate) global_cpm: Option<i32>,
    pub(crate) global_cph: Option<i32>,
    pub(crate) global_spm: Option<i32>,
}

pub(crate) fn apply_limit_overrides(
    policy: SandboxRatePolicy,
    overrides: RateLimitOverrides,
) -> SandboxRatePolicy {
    match policy {
        SandboxRatePolicy::Unlimited => SandboxRatePolicy::Unlimited,
        SandboxRatePolicy::Bounded { tier_default, .. } => SandboxRatePolicy::Bounded {
            user: SandboxRateLimits {
                creates_per_minute: overrides
                    .user_cpm
                    .or(overrides.org_cpm)
                    .or(overrides.global_cpm)
                    .unwrap_or(tier_default.creates_per_minute),
                creates_per_hour: overrides
                    .user_cph
                    .or(overrides.org_cph)
                    .or(overrides.global_cph)
                    .unwrap_or(tier_default.creates_per_hour),
                starts_per_minute: overrides
                    .user_spm
                    .or(overrides.org_spm)
                    .or(overrides.global_spm)
                    .unwrap_or(tier_default.starts_per_minute),
            },
            org: SandboxRateLimits {
                creates_per_minute: overrides.org_cpm.unwrap_or(tier_default.creates_per_minute),
                creates_per_hour: overrides.org_cph.unwrap_or(tier_default.creates_per_hour),
                starts_per_minute: overrides.org_spm.unwrap_or(tier_default.starts_per_minute),
            },
            tier_default,
        },
    }
}

const GLOBAL_OVERRIDES_SCOPE: &str = "global";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct CachedOrgEntitlements {
    org_id: String,
    org_active: bool,
    gvisor_environments_enabled: bool,
    #[serde(default)]
    nested_kvm_enabled: bool,
    sub_plan: Option<String>,
    sub_status: Option<String>,
    billing_plan: String,
    billing_status: String,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: String,
    quota_row: crate::quota::OrgQuotaRow,
    plan_creates_per_minute: Option<i32>,
    plan_creates_per_hour: Option<i32>,
    plan_starts_per_minute: Option<i32>,
    org_override_creates_per_minute: Option<i32>,
    org_override_creates_per_hour: Option<i32>,
    org_override_starts_per_minute: Option<i32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct CachedTripleOverrides {
    scope: String,
    creates_per_minute: Option<i32>,
    creates_per_hour: Option<i32>,
    starts_per_minute: Option<i32>,
}

impl CachedOrgEntitlements {
    fn resolve_rate_policy(
        &self,
        user_overrides: CachedTripleOverrides,
        global_overrides: CachedTripleOverrides,
    ) -> SandboxRatePolicy {
        if !self.org_active {
            return SandboxRatePolicy::FREE;
        }
        let base = classify_sandbox_rate_policy(OrgRateLimitFacts {
            sub_plan: self.sub_plan.as_deref(),
            sub_status: self.sub_status.as_deref(),
            billing_plan: &self.billing_plan,
            billing_status: &self.billing_status,
            billing_exempt: self.billing_exempt,
            has_payment_method: self.has_payment_method,
            rate_card: &self.rate_card,
            plan_limits: SandboxRateLimits::from_columns(
                self.plan_creates_per_minute,
                self.plan_creates_per_hour,
                self.plan_starts_per_minute,
            ),
        });
        apply_limit_overrides(
            base,
            RateLimitOverrides {
                user_cpm: user_overrides.creates_per_minute,
                user_cph: user_overrides.creates_per_hour,
                user_spm: user_overrides.starts_per_minute,
                org_cpm: self.org_override_creates_per_minute,
                org_cph: self.org_override_creates_per_hour,
                org_spm: self.org_override_starts_per_minute,
                global_cpm: global_overrides.creates_per_minute,
                global_cph: global_overrides.creates_per_hour,
                global_spm: global_overrides.starts_per_minute,
            },
        )
    }

    fn into_admission_context(
        self,
        user_overrides: CachedTripleOverrides,
        global_overrides: CachedTripleOverrides,
    ) -> CreateOrgAdmissionContext {
        let rate_limits = self.resolve_rate_policy(user_overrides, global_overrides);
        let dedicated_cpu_allowed = dedicated_cpu_allowed_for_plan(DedicatedCpuPlanFacts {
            sub_plan: self.sub_plan.as_deref(),
            sub_status: self.sub_status.as_deref(),
            billing_plan: &self.billing_plan,
            billing_status: &self.billing_status,
            billing_exempt: self.billing_exempt,
            rate_card: &self.rate_card,
        });
        CreateOrgAdmissionContext {
            org_active: self.org_active,
            gvisor_environments_enabled: self.gvisor_environments_enabled,
            nested_kvm_enabled: self.nested_kvm_enabled,
            rate_limits,
            dedicated_cpu_allowed,
            quota_row: self.quota_row,
        }
    }
}

async fn resolve_sandbox_rate_policy(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
) -> AppResult<SandboxRatePolicy> {
    resolve_sandbox_rate_policy_with_cache(
        pool,
        org_id,
        user_id,
        codewire_server_core::hot_cache::global_hot_cache().map(std::sync::Arc::as_ref),
    )
    .await
}

async fn resolve_sandbox_rate_policy_with_cache(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
    cache: Option<&codewire_server_core::hot_cache::ValkeyHotCache>,
) -> AppResult<SandboxRatePolicy> {
    if let Some(cache) = cache {
        let ent_key = codewire_server_core::hot_cache::org_entitlements_key(org_id);
        let user_rl_key = codewire_server_core::hot_cache::user_rate_limit_overrides_key(user_id);
        let global_rl_key = codewire_server_core::hot_cache::global_rate_limit_overrides_key();
        if let Some(values) = cache
            .mget_raw(
                codewire_server_core::hot_cache::NS_ORG_ENTITLEMENTS,
                &[&ent_key, &user_rl_key, global_rl_key],
            )
            .await
            && let [Some(ent_raw), Some(user_raw), Some(global_raw)] = values.as_slice()
            && let (Ok(ent), Ok(user_ov), Ok(global_ov)) = (
                serde_json::from_str::<CachedOrgEntitlements>(ent_raw),
                serde_json::from_str::<CachedTripleOverrides>(user_raw),
                serde_json::from_str::<CachedTripleOverrides>(global_raw),
            )
        {
            if ent.org_id == org_id
                && user_ov.scope == user_id
                && global_ov.scope == GLOBAL_OVERRIDES_SCOPE
            {
                return Ok(ent.resolve_rate_policy(user_ov, global_ov));
            }
            tracing::warn!(
                org_id,
                user_id,
                "valkey hot cache rate policy key mismatch; failing closed to postgres"
            );
        }
    }
    let row: Option<OrgRateLimitRow> = sqlx::query_as(concat!(
        r#"SELECT os.plan AS sub_plan, os.status AS sub_status,
                  o.billing_plan, o.billing_status, o.billing_exempt,
                  o.has_payment_method, o.rate_card,
                  pd.max_creates_per_minute AS plan_creates_per_minute,
                  pd.max_creates_per_hour AS plan_creates_per_hour,
                  pd.max_starts_per_minute AS plan_starts_per_minute,
                  uo.creates_per_minute AS user_override_creates_per_minute,
                  uo.creates_per_hour AS user_override_creates_per_hour,
                  uo.starts_per_minute AS user_override_starts_per_minute,
                  oo.creates_per_minute AS org_override_creates_per_minute,
                  oo.creates_per_hour AS org_override_creates_per_hour,
                  oo.starts_per_minute AS org_override_starts_per_minute,
                  go.creates_per_minute AS global_creates_per_minute,
                  go.creates_per_hour AS global_creates_per_hour,
                  go.starts_per_minute AS global_starts_per_minute
             FROM organizations o
             LEFT JOIN org_subscriptions os ON os.org_id = o.id
             LEFT JOIN billing_plan_definitions pd ON pd.plan_key = "#,
        effective_rate_limit_plan_join_sql!(),
        r#"
             LEFT JOIN (
                 SELECT MAX(max_requests) FILTER (WHERE name = 'sandbox_create') AS creates_per_minute,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_create_hourly') AS creates_per_hour,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_start') AS starts_per_minute
                   FROM rate_limit_overrides
                  WHERE user_id = $2
                    AND name IN ('sandbox_create', 'sandbox_create_hourly', 'sandbox_start')
             ) uo ON true
             LEFT JOIN (
                 SELECT MAX(max_requests) FILTER (WHERE name = 'sandbox_create') AS creates_per_minute,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_create_hourly') AS creates_per_hour,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_start') AS starts_per_minute
                   FROM org_rate_limit_overrides
                  WHERE org_id = $1
                    AND name IN ('sandbox_create', 'sandbox_create_hourly', 'sandbox_start')
             ) oo ON true
             LEFT JOIN (
                 SELECT MAX(max_requests) FILTER (WHERE name = 'sandbox_create') AS creates_per_minute,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_create_hourly') AS creates_per_hour,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_start') AS starts_per_minute
                   FROM rate_limit_settings
                  WHERE name IN ('sandbox_create', 'sandbox_create_hourly', 'sandbox_start')
             ) go ON true
            WHERE o.id = $1 AND o.deletion_state = 'active'"#,
    ))
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, org_id, "sandbox rate limit lookup unavailable");
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "rate_limit_unavailable",
            "request limits are temporarily unavailable; try again shortly",
        )
    })?;
    Ok(match row {
        Some(row) => {
            let base = classify_sandbox_rate_policy(OrgRateLimitFacts {
                sub_plan: row.sub_plan.as_deref(),
                sub_status: row.sub_status.as_deref(),
                billing_plan: &row.billing_plan,
                billing_status: &row.billing_status,
                billing_exempt: row.billing_exempt,
                has_payment_method: row.has_payment_method,
                rate_card: &row.rate_card,
                plan_limits: SandboxRateLimits::from_columns(
                    row.plan_creates_per_minute,
                    row.plan_creates_per_hour,
                    row.plan_starts_per_minute,
                ),
            });
            apply_limit_overrides(
                base,
                RateLimitOverrides {
                    user_cpm: row.user_override_creates_per_minute,
                    user_cph: row.user_override_creates_per_hour,
                    user_spm: row.user_override_starts_per_minute,
                    org_cpm: row.org_override_creates_per_minute,
                    org_cph: row.org_override_creates_per_hour,
                    org_spm: row.org_override_starts_per_minute,
                    global_cpm: row.global_creates_per_minute,
                    global_cph: row.global_creates_per_hour,
                    global_spm: row.global_starts_per_minute,
                },
            )
        }
        None => SandboxRatePolicy::FREE,
    })
}

#[derive(sqlx::FromRow)]
struct CreateOrgAdmissionRow {
    member_role: String,
    org_active: bool,
    gvisor_environments_enabled: bool,
    nested_kvm_enabled: bool,
    sub_plan: Option<String>,
    sub_status: Option<String>,
    billing_plan: String,
    billing_status: String,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: String,
    max_concurrent_environments: Option<i32>,
    max_concurrent_sandbox: Option<i32>,
    max_cpu_millicores: Option<i32>,
    max_memory_mb: Option<i32>,
    plan_key: Option<String>,
    plan_max_concurrent_sandboxes: Option<i32>,
    plan_max_vcpu: Option<i32>,
    plan_max_memory_gib: Option<i32>,
    default_max_environments: Option<i32>,
    default_max_sandbox: Option<i32>,
    default_max_cpu_millicores: Option<i32>,
    default_max_memory_mb: Option<i32>,
    plan_creates_per_minute: Option<i32>,
    plan_creates_per_hour: Option<i32>,
    plan_starts_per_minute: Option<i32>,
    user_override_creates_per_minute: Option<i32>,
    user_override_creates_per_hour: Option<i32>,
    user_override_starts_per_minute: Option<i32>,
    org_override_creates_per_minute: Option<i32>,
    org_override_creates_per_hour: Option<i32>,
    org_override_starts_per_minute: Option<i32>,
    global_creates_per_minute: Option<i32>,
    global_creates_per_hour: Option<i32>,
    global_starts_per_minute: Option<i32>,
}

#[derive(Clone)]
pub(super) struct CreateOrgAdmissionContext {
    pub(super) org_active: bool,
    pub(super) gvisor_environments_enabled: bool,
    pub(super) nested_kvm_enabled: bool,
    pub(super) rate_limits: SandboxRatePolicy,
    pub(super) dedicated_cpu_allowed: bool,
    pub(super) quota_row: crate::quota::OrgQuotaRow,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct DedicatedCpuPlanFacts<'a> {
    pub(super) sub_plan: Option<&'a str>,
    pub(super) sub_status: Option<&'a str>,
    pub(super) billing_plan: &'a str,
    pub(super) billing_status: &'a str,
    pub(super) billing_exempt: bool,
    pub(super) rate_card: &'a str,
}

/// Whether an organization's active plan or rate card allows Reserved CPU
/// (`dedicated_cpu = true`). Paid subscription plans (`pro`, `max`, `ultra`)
/// and unmetered organizations (`rate_card = 'unlimited'` or `billing_exempt`)
/// are eligible; Pay as You Go and inactive/missing plans are not.
pub(super) fn dedicated_cpu_allowed_for_plan(facts: DedicatedCpuPlanFacts<'_>) -> bool {
    if facts.rate_card.trim() == crate::quota::UNLIMITED_RATE_CARD || facts.billing_exempt {
        return true;
    }
    let (active_plan, active_status) = match (facts.sub_plan, facts.sub_status) {
        (Some(plan), Some(status)) => (plan.trim(), status.trim()),
        _ => (facts.billing_plan.trim(), facts.billing_status.trim()),
    };
    matches!(active_plan, "pro" | "max" | "ultra")
        && matches!(active_status, "active" | "trialing" | "past_due")
}

/// Loads live organization membership, plan rate-limit policy, and quota rows
/// in one Postgres round-trip before `insert_environment` (#7140, #7536),
/// fronted by a bounded TTL-scoped fail-open Valkey read-through cache (#8109).
/// Preserves exact `org_not_found` and fail-closed [`SandboxRatePolicy::FREE`]
/// semantics; `insert_environment_attempt` still re-locks `organizations` and
/// `org_members` atomically at write time.
pub(super) async fn load_create_org_admission_context(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<CreateOrgAdmissionContext> {
    if !user.permits_organization(org_id) {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        ));
    }
    let l1 = super::admission_cache::global_org_admission_l1_cache();
    if let Some(cached) = l1.and_then(|cache| cache.get(org_id, &user.user_id)) {
        return Ok(cached);
    }
    let ctx = load_create_org_admission_context_with_cache(
        pool,
        user,
        org_id,
        codewire_server_core::hot_cache::global_hot_cache().map(std::sync::Arc::as_ref),
    )
    .await?;
    if let Some(cache) = l1 {
        cache.insert(org_id, &user.user_id, ctx.clone());
    }
    Ok(ctx)
}

pub(super) async fn load_create_org_admission_context_with_cache(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    cache: Option<&codewire_server_core::hot_cache::ValkeyHotCache>,
) -> AppResult<CreateOrgAdmissionContext> {
    if !user.permits_organization(org_id) {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        ));
    }
    let ent_key = codewire_server_core::hot_cache::org_entitlements_key(org_id);
    let member_key = codewire_server_core::hot_cache::org_member_key(org_id, &user.user_id);
    let user_rl_key = codewire_server_core::hot_cache::user_rate_limit_overrides_key(&user.user_id);
    let global_rl_key = codewire_server_core::hot_cache::global_rate_limit_overrides_key();
    if let Some(cache) = cache
        && let Some(values) = cache
            .mget_raw(
                codewire_server_core::hot_cache::NS_ORG_ENTITLEMENTS,
                &[&ent_key, &member_key, &user_rl_key, global_rl_key],
            )
            .await
        && let [
            Some(ent_raw),
            Some(member_raw),
            Some(user_raw),
            Some(global_raw),
        ] = values.as_slice()
        && let (Ok(ent), Ok(member), Ok(user_ov), Ok(global_ov)) = (
            serde_json::from_str::<CachedOrgEntitlements>(ent_raw),
            serde_json::from_str::<codewire_server_core::hot_cache::CachedOrgMember>(member_raw),
            serde_json::from_str::<CachedTripleOverrides>(user_raw),
            serde_json::from_str::<CachedTripleOverrides>(global_raw),
        )
    {
        if ent.org_id == org_id
            && member.matches(org_id, &user.user_id)
            && user_ov.scope == user.user_id
            && global_ov.scope == GLOBAL_OVERRIDES_SCOPE
        {
            return Ok(ent.into_admission_context(user_ov, global_ov));
        }
        tracing::warn!(
            org_id,
            user_id = %user.user_id,
            "valkey hot cache org admission key mismatch; failing closed to postgres"
        );
    }
    let row: Option<CreateOrgAdmissionRow> = sqlx::query_as(concat!(
        r#"SELECT m.role AS member_role,
                  (o.deletion_state = 'active') AS org_active,
                  o.gvisor_environments_enabled,
                  o.nested_kvm_enabled,
                  os.plan AS sub_plan,
                  os.status AS sub_status,
                  o.billing_plan,
                  o.billing_status,
                  o.billing_exempt,
                  o.has_payment_method,
                  o.rate_card,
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
                  qd.max_memory_mb AS default_max_memory_mb,
                  pd.max_creates_per_minute AS plan_creates_per_minute,
                  pd.max_creates_per_hour AS plan_creates_per_hour,
                  pd.max_starts_per_minute AS plan_starts_per_minute,
                  uo.creates_per_minute AS user_override_creates_per_minute,
                  uo.creates_per_hour AS user_override_creates_per_hour,
                  uo.starts_per_minute AS user_override_starts_per_minute,
                  oo.creates_per_minute AS org_override_creates_per_minute,
                  oo.creates_per_hour AS org_override_creates_per_hour,
                  oo.starts_per_minute AS org_override_starts_per_minute,
                  go.creates_per_minute AS global_creates_per_minute,
                  go.creates_per_hour AS global_creates_per_hour,
                  go.starts_per_minute AS global_starts_per_minute
             FROM org_members m
             JOIN organizations o ON o.id = m.org_id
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
             LEFT JOIN billing_plan_definitions pd ON pd.plan_key = "#,
        effective_rate_limit_plan_join_sql!(),
        r#"
             LEFT JOIN (
                 SELECT MAX(max_requests) FILTER (WHERE name = 'sandbox_create') AS creates_per_minute,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_create_hourly') AS creates_per_hour,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_start') AS starts_per_minute
                   FROM rate_limit_overrides
                  WHERE user_id = $2
                    AND name IN ('sandbox_create', 'sandbox_create_hourly', 'sandbox_start')
             ) uo ON true
             LEFT JOIN (
                 SELECT MAX(max_requests) FILTER (WHERE name = 'sandbox_create') AS creates_per_minute,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_create_hourly') AS creates_per_hour,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_start') AS starts_per_minute
                   FROM org_rate_limit_overrides
                  WHERE org_id = $1
                    AND name IN ('sandbox_create', 'sandbox_create_hourly', 'sandbox_start')
             ) oo ON true
             LEFT JOIN (
                 SELECT MAX(max_requests) FILTER (WHERE name = 'sandbox_create') AS creates_per_minute,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_create_hourly') AS creates_per_hour,
                        MAX(max_requests) FILTER (WHERE name = 'sandbox_start') AS starts_per_minute
                   FROM rate_limit_settings
                  WHERE name IN ('sandbox_create', 'sandbox_create_hourly', 'sandbox_start')
             ) go ON true
            WHERE m.org_id = $1 AND m.user_id = $2"#,
    ))
    .bind(org_id)
    .bind(&user.user_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        ));
    };
    let entitlements = CachedOrgEntitlements {
        org_id: org_id.to_owned(),
        org_active: row.org_active,
        gvisor_environments_enabled: row.gvisor_environments_enabled,
        nested_kvm_enabled: row.nested_kvm_enabled,
        sub_plan: row.sub_plan,
        sub_status: row.sub_status,
        billing_plan: row.billing_plan,
        billing_status: row.billing_status,
        billing_exempt: row.billing_exempt,
        has_payment_method: row.has_payment_method,
        rate_card: row.rate_card.clone(),
        quota_row: crate::quota::OrgQuotaRow {
            rate_card: row.rate_card,
            max_concurrent_environments: row.max_concurrent_environments,
            max_concurrent_sandbox: row.max_concurrent_sandbox,
            max_cpu_millicores: row.max_cpu_millicores,
            max_memory_mb: row.max_memory_mb,
            plan_key: row.plan_key,
            plan_max_concurrent_sandboxes: row.plan_max_concurrent_sandboxes,
            plan_max_vcpu: row.plan_max_vcpu,
            plan_max_memory_gib: row.plan_max_memory_gib,
            default_max_environments: row.default_max_environments,
            default_max_sandbox: row.default_max_sandbox,
            default_max_cpu_millicores: row.default_max_cpu_millicores,
            default_max_memory_mb: row.default_max_memory_mb,
        },
        plan_creates_per_minute: row.plan_creates_per_minute,
        plan_creates_per_hour: row.plan_creates_per_hour,
        plan_starts_per_minute: row.plan_starts_per_minute,
        org_override_creates_per_minute: row.org_override_creates_per_minute,
        org_override_creates_per_hour: row.org_override_creates_per_hour,
        org_override_starts_per_minute: row.org_override_starts_per_minute,
    };
    let user_overrides = CachedTripleOverrides {
        scope: user.user_id.clone(),
        creates_per_minute: row.user_override_creates_per_minute,
        creates_per_hour: row.user_override_creates_per_hour,
        starts_per_minute: row.user_override_starts_per_minute,
    };
    let global_overrides = CachedTripleOverrides {
        scope: GLOBAL_OVERRIDES_SCOPE.to_owned(),
        creates_per_minute: row.global_creates_per_minute,
        creates_per_hour: row.global_creates_per_hour,
        starts_per_minute: row.global_starts_per_minute,
    };
    // Only cache active organizations so deletion-in-progress state always reads
    // fresh from Postgres. Run the four Valkey writes concurrently so a cold
    // cache fill never adds 4 serial Valkey RTTs to CreateEnvironment.
    if entitlements.org_active
        && let Some(cache) = cache
    {
        let cached_member = codewire_server_core::hot_cache::CachedOrgMember {
            org_id: org_id.to_owned(),
            user_id: user.user_id.clone(),
            role: row.member_role,
        };
        tokio::join!(
            cache.set_json(
                &ent_key,
                &entitlements,
                codewire_server_core::hot_cache::ORG_ENTITLEMENTS_TTL_SECS,
            ),
            cache.set_json(
                &member_key,
                &cached_member,
                codewire_server_core::hot_cache::ORG_MEMBER_TTL_SECS,
            ),
            cache.set_json(
                &user_rl_key,
                &user_overrides,
                codewire_server_core::hot_cache::RATE_LIMIT_OVERRIDES_TTL_SECS,
            ),
            cache.set_json(
                global_rl_key,
                &global_overrides,
                codewire_server_core::hot_cache::RATE_LIMIT_OVERRIDES_TTL_SECS,
            ),
        );
    }
    Ok(entitlements.into_admission_context(user_overrides, global_overrides))
}

/// Counts one Sandbox create against both per-user and per-org limits (#3297,
/// #7338, #7536): per-minute (`sandbox_create`) and per-hour
/// (`sandbox_create_hourly`), bypassing completely on `rate_card = 'unlimited'`
/// and otherwise selecting the fallback defaults from `org_id`'s plan and
/// billing state in Postgres.
pub(crate) async fn take_create_limits(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
) -> AppResult<()> {
    let policy = resolve_sandbox_rate_policy(pool, org_id, user_id).await?;
    take_create_limits_with_defaults(pool, user_id, org_id, policy).await
}

/// Counts one Sandbox create against per-user and per-org rate limits
/// atomically in Valkey when configured (`CODEWIRE_RATE_LIMIT_VALKEY_URL`),
/// falling back to concurrent Postgres counters using the already-loaded
/// [`SandboxRatePolicy`] from the pre-insert admission query (#7140, #7536,
/// #8613).
pub(crate) async fn take_create_limits_with_defaults(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    policy: SandboxRatePolicy,
) -> AppResult<()> {
    take_create_limits_with_defaults_and_valkey(
        pool,
        user_id,
        org_id,
        policy,
        rate_limit::global_valkey_rate_limiter(),
    )
    .await
}

pub(crate) async fn take_create_limits_with_defaults_and_valkey(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    policy: SandboxRatePolicy,
    valkey: Option<&rate_limit::ValkeyRateLimiter>,
) -> AppResult<()> {
    let SandboxRatePolicy::Bounded {
        user,
        org,
        tier_default,
    } = policy
    else {
        return Ok(());
    };
    take_user_and_org_rate_limit_pair_with_valkey_or_default(
        valkey,
        pool,
        (
            &rate_limit::SANDBOX_CREATE,
            user.creates_per_minute,
            org.creates_per_minute,
            tier_default.creates_per_minute,
        ),
        (
            &rate_limit::SANDBOX_CREATE_HOURLY,
            user.creates_per_hour,
            org.creates_per_hour,
            tier_default.creates_per_hour,
        ),
        user_id,
        org_id,
        "sandbox creates",
        "organization sandbox creates",
    )
    .await
}

/// Counts one Sandbox start against `sandbox_start` for both `user_id` and
/// `org_id` (#7536, #8613), bypassing completely on `rate_card = 'unlimited'`
/// and otherwise scaling the fallback cap by `org_id`'s plan and billing state.
pub(crate) async fn take_start_limit(pool: &PgPool, user_id: &str, org_id: &str) -> AppResult<()> {
    take_start_limit_with_valkey(
        pool,
        user_id,
        org_id,
        rate_limit::global_valkey_rate_limiter(),
    )
    .await
}

pub(crate) async fn take_start_limit_with_valkey(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    valkey: Option<&rate_limit::ValkeyRateLimiter>,
) -> AppResult<()> {
    let SandboxRatePolicy::Bounded {
        user,
        org,
        tier_default,
    } = resolve_sandbox_rate_policy(pool, org_id, user_id).await?
    else {
        return Ok(());
    };
    take_user_and_org_rate_limit_with_valkey_or_default(
        valkey,
        pool,
        &rate_limit::SANDBOX_START,
        user_id,
        org_id,
        user.starts_per_minute,
        org.starts_per_minute,
        tier_default.starts_per_minute,
        "sandbox starts",
        "organization sandbox starts",
    )
    .await
}

#[cfg(test)]
mod tests;
