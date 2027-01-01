//! Admission: whether an organization's quota and compute credit let a create,
//! start or resize go ahead. A host environment (#3609) needs no credit and
//! no CPU or memory headroom, but counts as an environment.

use codewire_server_core::connect_error::RefusalReason;

use super::*;

/// Mirrors `evaluateQuota` — pure comparison, no DB.
pub fn evaluate_quota(
    quota: OrgQuota,
    usage: OrgEnvironmentUsage,
    env_type: &str,
    backend: crate::runtime::RuntimeBackend,
    cpu: i32,
    mem: i32,
) -> Result<(), AppError> {
    if env_type == "sandbox"
        && quota.max_concurrent_sandbox != -1
        && usage.active_sandbox >= i64::from(quota.max_concurrent_sandbox)
    {
        return Err(coded_owned(
            StatusCode::FORBIDDEN,
            RefusalReason::QuotaExceeded.as_coded_str(),
            format!(
                "sandbox environment limit reached ({}/{})",
                usage.active_sandbox, quota.max_concurrent_sandbox
            ),
        ));
    }
    if quota.max_concurrent_environments != -1
        && usage.active_total >= i64::from(quota.max_concurrent_environments)
    {
        return Err(coded_owned(
            StatusCode::FORBIDDEN,
            RefusalReason::QuotaExceeded.as_coded_str(),
            format!(
                "environment limit reached ({}/{})",
                usage.active_total, quota.max_concurrent_environments
            ),
        ));
    }
    if !backend.platform_compute() {
        return Ok(());
    }
    if quota.max_cpu_millicores != -1
        && usage.total_cpu + i64::from(cpu) > i64::from(quota.max_cpu_millicores)
    {
        return Err(coded_owned(
            StatusCode::FORBIDDEN,
            RefusalReason::ResourceLimitExceeded.as_coded_str(),
            format!(
                "CPU limit would be exceeded ({}+{} > {} millicores)",
                usage.total_cpu, cpu, quota.max_cpu_millicores
            ),
        ));
    }
    if quota.max_memory_mb != -1
        && usage.total_memory_mb + i64::from(mem) > i64::from(quota.max_memory_mb)
    {
        return Err(coded_owned(
            StatusCode::FORBIDDEN,
            RefusalReason::ResourceLimitExceeded.as_coded_str(),
            format!(
                "memory limit would be exceeded ({}+{} > {} MB)",
                usage.total_memory_mb, mem, quota.max_memory_mb
            ),
        ));
    }
    Ok(())
}

/// The quota cannot be enforced because the organization's usage could not
/// be read. The request is refused rather than admitted unchecked; it is
/// safe to retry.
pub(crate) fn quota_unavailable(org_id: &str, error: &sqlx::Error) -> AppError {
    tracing::warn!(org_id, %error, "quota check: failed to count active environments");
    coded(
        StatusCode::SERVICE_UNAVAILABLE,
        "quota_unavailable",
        "the environment quota could not be checked; retry in a moment",
    )
}

/// Refuses a create, start or snapshot capture when the organization's rate
/// card draws credit and its balance is zero or below (#3381, #4370). An
/// organization on the Unlimited card is never refused. A card or balance that
/// cannot be read refuses (fail closed); the request is safe to retry.
pub fn evaluate_credit(rate_card: &str, balance_nano_eur: i64) -> Result<(), AppError> {
    if rate_card == UNLIMITED_RATE_CARD || balance_nano_eur > 0 {
        return Ok(());
    }
    Err(coded(
        StatusCode::PAYMENT_REQUIRED,
        RefusalReason::CreditExhausted.as_coded_str(),
        "this organization has no compute credit left; add a card or credit on its billing page",
    ))
}

pub async fn check_credit_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
) -> Result<(), AppError> {
    check_credit_with_user_in(transaction, org_id, None).await
}

async fn check_credit_with_user_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
    user_id: Option<&str>,
) -> Result<(), AppError> {
    let credit: Option<(String, bool, i64, i64)> = sqlx::query_as(
        r#"SELECT o.rate_card,
                  o.billing_exempt,
                  COALESCE(b.balance_nano_eur, 0),
                  CASE
                      WHEN EXISTS (
                          SELECT 1 FROM org_subscriptions os
                          WHERE os.org_id = o.id
                            AND os.status IN ('active', 'trialing', 'past_due')
                      )
                      THEN COALESCE((
                          SELECT GREATEST(a.granted_nano_usd - a.drawn_nano_usd, 0)
                          FROM billing_plan_allowances a
                          WHERE a.organization_id = o.id
                            AND a.period_start <= now()
                            AND a.period_end > now()
                          ORDER BY a.period_end DESC, a.id DESC
                          LIMIT 1
                      ), 0)
                      ELSE 0
                  END
           FROM organizations o
           LEFT JOIN billing_credit_balances b ON b.organization_id = o.id
           WHERE o.id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| {
        tracing::warn!(
            org_id,
            user_id = user_id.unwrap_or_default(),
            %error,
            "credit check: failed to read the balance"
        );
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "credit_unavailable",
            "the organization's compute credit could not be checked; retry in a moment",
        )
    })?;
    let Some((rate_card, billing_exempt, balance, allowance_remaining)) = credit else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        ));
    };
    if billing_exempt || allowance_remaining > 0 {
        return Ok(());
    }
    evaluate_credit(&rate_card, balance).inspect_err(|_| {
        tracing::warn!(
            org_id,
            user_id = user_id.unwrap_or_default(),
            reason = RefusalReason::CreditExhausted.as_coded_str(),
            "admission refused: compute credit exhausted"
        );
    })
}

#[derive(Debug, sqlx::FromRow)]
struct OrgPlanEnforcementRow {
    rate_card: String,
    billing_exempt: bool,
    slug: String,
    sub_status: Option<String>,
    plan_display_name: Option<String>,
    max_concurrent_sandboxes: Option<i32>,
    max_vcpu: Option<i32>,
    max_memory_gib: Option<i32>,
    max_disk_gib: Option<i32>,
    has_explicit_quota: bool,
    credit_balance_nano_eur: i64,
}

impl OrgPlanEnforcementRow {
    fn is_unmetered(&self) -> bool {
        self.rate_card == UNLIMITED_RATE_CARD || self.billing_exempt
    }
}

fn check_plan_shape_limits(
    org_id: &str,
    user_id: Option<&str>,
    row: &OrgPlanEnforcementRow,
    cpu_millicores: i32,
    memory_mb: i32,
    disk_gb: i32,
) -> Result<(), AppError> {
    if let (Some(display_name), Some(max_vcpu), Some(max_memory_gib), Some(max_disk_gib)) = (
        row.plan_display_name.as_deref(),
        row.max_vcpu,
        row.max_memory_gib,
        row.max_disk_gib,
    ) && (cpu_millicores > max_vcpu.saturating_mul(1_000)
        || memory_mb > max_memory_gib.saturating_mul(1_024)
        || disk_gb > max_disk_gib)
    {
        tracing::warn!(
            org_id,
            user_id = user_id.unwrap_or_default(),
            reason = RefusalReason::PlanVmSizeExceeded.as_coded_str(),
            cpu_millicores,
            memory_mb,
            disk_gb,
            max_vcpu,
            max_memory_gib,
            max_disk_gib,
            "admission refused: requested VM size exceeds plan limit"
        );
        return Err(coded_owned(
            StatusCode::FORBIDDEN,
            RefusalReason::PlanVmSizeExceeded.as_coded_str(),
            format!(
                "{display_name} allows up to {max_vcpu} vCPU, {max_memory_gib} GB RAM, and {max_disk_gib} GB disk per sandbox; upgrade your plan on Billing for larger sizes"
            ),
        ));
    }
    Ok(())
}

fn plan_selection_url(slug: &str, public_origin: Option<&str>) -> String {
    let origin = public_origin
        .map(str::trim)
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty());
    match origin {
        Some(origin) => format!("{origin}/{slug}/new/"),
        None => format!("/{slug}/new/"),
    }
}

fn check_plan_status(
    org_id: &str,
    user_id: Option<&str>,
    row: &OrgPlanEnforcementRow,
    credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
) -> Result<(), AppError> {
    if !credit_enforcement.is_on() || row.is_unmetered() {
        return Ok(());
    }
    if matches!(
        row.sub_status.as_deref(),
        Some("active" | "trialing" | "past_due")
    ) {
        return Ok(());
    }
    let is_inactive = matches!(
        row.sub_status.as_deref(),
        Some("canceled" | "unpaid" | "incomplete" | "incomplete_expired" | "paused")
    );
    // An organization without a paid subscription can spend its positive
    // compute credit balance without hitting plan_required (#8386). Inactive
    // paid subscriptions with $0 still return plan_required.
    if !is_inactive && row.credit_balance_nano_eur > 0 {
        return Ok(());
    }
    let plan_state = if is_inactive { "inactive" } else { "none" };
    tracing::warn!(
        org_id,
        user_id = user_id.unwrap_or_default(),
        reason = RefusalReason::PlanRequired.as_coded_str(),
        plan_state,
        "admission refused: billing plan required"
    );
    let origin = std::env::var("FRONTEND_URL").ok();
    let plan_url = plan_selection_url(&row.slug, origin.as_deref());
    let detail = if is_inactive {
        format!(
            "this organization's plan is not active; choose a plan at {plan_url} (local sandboxes with cw create --local are always free)"
        )
    } else {
        format!(
            "this organization has not selected a billing plan; choose a plan at {plan_url} (local sandboxes with cw create --local are always free)"
        )
    };
    let mut metadata = std::collections::BTreeMap::new();
    metadata.insert("organization_slug".to_owned(), row.slug.clone());
    metadata.insert("plan_state".to_owned(), plan_state.to_owned());
    Err(AppError::CodedWithMetadata {
        status: StatusCode::PAYMENT_REQUIRED,
        code: RefusalReason::PlanRequired.as_coded_str(),
        detail: std::borrow::Cow::Owned(detail),
        metadata,
    })
}

async fn load_org_plan_enforcement(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
) -> Result<Option<OrgPlanEnforcementRow>, AppError> {
    sqlx::query_as(
        r#"SELECT o.rate_card,
                  o.billing_exempt,
                  o.slug,
                  CASE
                      WHEN EXISTS (
                          SELECT 1 FROM environment_subscriptions es
                          WHERE es.org_id = o.id
                            AND es.plan NOT IN ('', 'none')
                            AND es.status IN ('active', 'trialing', 'past_due')
                      ) THEN 'active'
                      WHEN os.org_id IS NOT NULL AND os.plan NOT IN ('', 'none') THEN os.status
                      WHEN o.billing_plan NOT IN ('', 'none')
                           AND o.billing_status IN (
                               'active', 'trialing', 'past_due',
                               'canceled', 'unpaid', 'incomplete', 'incomplete_expired', 'paused'
                           )
                      THEN o.billing_status
                      ELSE NULL
                  END AS sub_status,
                  d.display_name AS plan_display_name,
                  d.max_concurrent_sandboxes,
                  d.max_vcpu,
                  d.max_memory_gib,
                  d.max_disk_gib,
                  (q.org_id IS NOT NULL) AS has_explicit_quota,
                  COALESCE(b.balance_nano_eur, 0)::bigint AS credit_balance_nano_eur
           FROM organizations o
           LEFT JOIN environment_quotas q ON q.org_id = o.id
           LEFT JOIN org_subscriptions os ON os.org_id = o.id
           LEFT JOIN billing_plan_definitions d ON d.plan_key = CASE
               WHEN os.org_id IS NOT NULL THEN os.plan
               WHEN o.billing_status IN ('active', 'trialing', 'past_due') THEN o.billing_plan
               ELSE NULL
           END
           LEFT JOIN billing_credit_balances b ON b.organization_id = o.id
           WHERE o.id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| quota_unavailable(org_id, &error))
}

/// Enforces monthly plan active status and per-sandbox VM shape limits
/// (`max_vcpu`, `max_memory_gib`, `max_disk_gib`) on in-place and restart
/// resizes (#6659). Unlimited rate-card, billing-exempt organizations, and
/// non-cloud (local/host) runtimes are never restricted.
pub async fn check_plan_vm_size_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
    credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    backend: crate::runtime::RuntimeBackend,
    cpu_millicores: i32,
    memory_mb: i32,
    disk_gb: i32,
) -> Result<(), AppError> {
    if !backend.platform_compute() {
        return Ok(());
    }
    let Some(row) = load_org_plan_enforcement(transaction, org_id).await? else {
        return Ok(());
    };
    if row.is_unmetered() {
        return Ok(());
    }
    check_plan_status(org_id, None, &row, credit_enforcement)?;
    check_plan_shape_limits(org_id, None, &row, cpu_millicores, memory_mb, disk_gb)
}

/// Row lock strength taken on `organizations` while admitting an environment
/// create. `Share` fences organization deletion and every admin/billing update
/// (`FOR UPDATE`) while allowing unlimited-org creates to run in parallel;
/// `ShardedBucket` additionally acquires `pg_advisory_xact_lock_shared` and
/// locks 1 of 8 trigger-maintained per-org quota buckets so finite-quota
/// creates run in parallel while strictly guaranteeing `SUM(buckets) <= cap`;
/// `Update` takes the exclusive per-org quota advisory lock for exact-total
/// fallback, small caps, or host placement capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrgLockMode {
    Share,
    ShardedBucket,
    Update,
}

/// Number of deterministic quota usage buckets per organization (matches
/// `public.codewire_org_quota_bucket` in migration `0149`).
pub const ORG_QUOTA_BUCKET_COUNT: i64 = 8;

/// Outcome of attempting sharded-bucket quota admission under
/// [`OrgLockMode::ShardedBucket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardedQuotaAdmission {
    /// Admitted strictly within `floor(cap / 8)` for every finite limit with
    /// zero bucket overflow across the organization.
    Admitted,
    /// Caller must roll back and retry under [`OrgLockMode::Update`] (for
    /// example: cap `< 8`, bucket full, prior overflow, or admin tightening).
    FallbackToExclusive,
}

/// Effective finite caps checked by the sharded-bucket admission fast path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardedQuotaCaps {
    pub max_total: i64,
    pub max_sandbox: i64,
    pub max_cpu_millicores: i64,
    pub max_memory_mb: i64,
}

/// Selects the initial [`OrgLockMode`] for an environment create before
/// opening `TX1`.
///
/// Finite-quota orgs whose per-bucket floor `floor(cap / 8)` cannot even admit
/// this single create (for example Free/Starter/small-quota orgs with `cap < 8`)
/// skip the doomed `ShardedBucket` attempt and go straight to
/// [`OrgLockMode::Update`], eliminating a wasted transaction, rollback, and
/// `org_quota_usage_buckets` write lock.
pub fn select_initial_org_lock_mode(
    quota: OrgQuota,
    placed_on_host: bool,
    env_type: &str,
    backend: crate::runtime::RuntimeBackend,
    cpu_millicores: i32,
    memory_mb: i32,
) -> OrgLockMode {
    if placed_on_host {
        return OrgLockMode::Update;
    }
    if !quota.has_finite_usage_limit(env_type, backend) {
        return OrgLockMode::Share;
    }
    let caps = ShardedQuotaCaps {
        max_total: i64::from(quota.max_concurrent_environments),
        max_sandbox: i64::from(quota.max_concurrent_sandbox),
        max_cpu_millicores: i64::from(quota.max_cpu_millicores),
        max_memory_mb: i64::from(quota.max_memory_mb),
    };
    if sharded_bucket_admits(
        OrgEnvironmentUsage::default(),
        OrgEnvironmentUsage::default(),
        caps,
        env_type,
        backend,
        cpu_millicores,
        memory_mb,
    ) {
        OrgLockMode::ShardedBucket
    } else {
        OrgLockMode::Update
    }
}

/// Pure sharded-bucket admission decision.
///
/// Returns `true` iff, for every finite cap `C` (where `C >= 0`, `-1` means
/// unlimited) with per-bucket floor `B = C / ORG_QUOTA_BUCKET_COUNT`:
/// 1. `max_all <= B` (no bucket in the organization currently exceeds `B`), and
/// 2. `bucket + demand <= B` (this insert keeps the locked bucket `<= B`).
///
/// Because `ORG_QUOTA_BUCKET_COUNT * floor(C / ORG_QUOTA_BUCKET_COUNT) <= C`
/// and `pg_advisory_xact_lock_shared` excludes concurrent `OrgLockMode::Update`
/// transactions, every admitted create preserves `SUM(buckets) <= C`.
pub fn sharded_bucket_admits(
    bucket: OrgEnvironmentUsage,
    max_all: OrgEnvironmentUsage,
    caps: ShardedQuotaCaps,
    env_type: &str,
    backend: crate::runtime::RuntimeBackend,
    cpu_millicores: i32,
    memory_mb: i32,
) -> bool {
    let check_dim = |cap: i64, bucket_val: i64, max_val: i64, demand: i64| -> bool {
        if cap < 0 {
            return true;
        }
        let per_bucket = cap / ORG_QUOTA_BUCKET_COUNT;
        if per_bucket <= 0 {
            return false;
        }
        let effective_max = max_val.max(bucket_val);
        effective_max <= per_bucket && bucket_val.saturating_add(demand) <= per_bucket
    };

    if !check_dim(caps.max_total, bucket.active_total, max_all.active_total, 1) {
        return false;
    }
    if env_type == "sandbox"
        && !check_dim(
            caps.max_sandbox,
            bucket.active_sandbox,
            max_all.active_sandbox,
            1,
        )
    {
        return false;
    }
    if backend.platform_compute() {
        if !check_dim(
            caps.max_cpu_millicores,
            bucket.total_cpu,
            max_all.total_cpu,
            i64::from(cpu_millicores.max(0)),
        ) {
            return false;
        }
        if !check_dim(
            caps.max_memory_mb,
            bucket.total_memory_mb,
            max_all.total_memory_mb,
            i64::from(memory_mb.max(0)),
        ) {
            return false;
        }
    }
    true
}

/// Organization admission state loaded from `organizations`,
/// `environment_quotas`, `environment_quota_defaults`, `org_subscriptions`,
/// `billing_plan_definitions`, `billing_credit_balances`, and
/// `billing_plan_allowances` in one round trip.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OrgQuotaState {
    suspended: bool,
    cloud_waiting: bool,
    rate_card: String,
    billing_exempt: bool,
    slug: String,
    sub_status: Option<String>,
    plan_key: Option<String>,
    plan_display_name: Option<String>,
    max_concurrent_sandboxes: Option<i32>,
    max_vcpu: Option<i32>,
    max_memory_gib: Option<i32>,
    max_disk_gib: Option<i32>,
    quota_max_environments: Option<i32>,
    quota_max_sandbox: Option<i32>,
    quota_max_cpu_millicores: Option<i32>,
    quota_max_memory_mb: Option<i32>,
    default_max_environments: Option<i32>,
    default_max_sandbox: Option<i32>,
    default_max_cpu_millicores: Option<i32>,
    default_max_memory_mb: Option<i32>,
    credit_loaded: bool,
    credit_balance_nano_eur: i64,
    allowance_remaining_nano_usd: i64,
    dedicated_cpu: bool,
    systemd_environments_enabled: bool,
    nested_kvm_enabled: bool,
}

impl OrgQuotaState {
    pub fn has_explicit_quota(&self) -> bool {
        self.quota_max_environments.is_some()
            && self.quota_max_sandbox.is_some()
            && self.quota_max_cpu_millicores.is_some()
            && self.quota_max_memory_mb.is_some()
    }

    fn is_unmetered(&self) -> bool {
        self.rate_card == UNLIMITED_RATE_CARD || self.billing_exempt
    }

    fn as_plan_row(&self) -> OrgPlanEnforcementRow {
        OrgPlanEnforcementRow {
            rate_card: self.rate_card.clone(),
            billing_exempt: self.billing_exempt,
            slug: self.slug.clone(),
            sub_status: self.sub_status.clone(),
            plan_display_name: self.plan_display_name.clone(),
            max_concurrent_sandboxes: self.max_concurrent_sandboxes,
            max_vcpu: self.max_vcpu,
            max_memory_gib: self.max_memory_gib,
            max_disk_gib: self.max_disk_gib,
            has_explicit_quota: self.has_explicit_quota(),
            credit_balance_nano_eur: self.credit_balance_nano_eur,
        }
    }

    /// Whether monthly plan enforcement imposes a finite concurrent-sandbox
    /// cap on `(env_type, backend)`. Explicit per-organization overrides in
    /// `environment_quotas` take precedence over plan concurrency caps.
    pub fn has_finite_plan_concurrency_limit(
        &self,
        env_type: &str,
        backend: crate::runtime::RuntimeBackend,
    ) -> bool {
        backend.platform_compute()
            && !self.is_unmetered()
            && !self.has_explicit_quota()
            && env_type == "sandbox"
            && self.plan_display_name.is_some()
            && self.max_concurrent_sandboxes.is_some()
    }

    pub fn dedicated_cpu(&self) -> bool {
        self.dedicated_cpu
    }

    pub fn systemd_environments_enabled(&self) -> bool {
        self.systemd_environments_enabled
    }

    pub fn nested_kvm_enabled(&self) -> bool {
        self.nested_kvm_enabled
    }

    /// Resolves the organization's fresh effective [`OrgQuota`] purely in
    /// memory from the already-locked `organizations` / `environment_quotas` /
    /// `environment_quota_defaults` / `org_subscriptions` /
    /// `billing_plan_definitions` state loaded in TX1 (zero extra DB RTTs).
    pub fn resolve_effective_quota(&self) -> OrgQuota {
        if self.is_unmetered() {
            return NO_QUOTA;
        }
        if let (Some(envs), Some(sandbox), Some(cpu), Some(mem)) = (
            self.quota_max_environments,
            self.quota_max_sandbox,
            self.quota_max_cpu_millicores,
            self.quota_max_memory_mb,
        ) {
            return OrgQuota {
                max_concurrent_environments: envs,
                max_concurrent_sandbox: sandbox,
                max_cpu_millicores: cpu,
                max_memory_mb: mem,
            };
        }
        let defaults = match (
            self.default_max_environments,
            self.default_max_sandbox,
            self.default_max_cpu_millicores,
            self.default_max_memory_mb,
        ) {
            (Some(envs), Some(sandbox), Some(cpu), Some(mem)) => OrgQuota {
                max_concurrent_environments: envs,
                max_concurrent_sandbox: sandbox,
                max_cpu_millicores: cpu,
                max_memory_mb: mem,
            },
            _ => FALLBACK_QUOTA_DEFAULTS,
        };
        let active_plan = self.plan_key.is_some()
            && matches!(
                self.sub_status.as_deref(),
                Some("active" | "trialing" | "past_due")
            );
        if active_plan {
            let Some(concurrent) = self.max_concurrent_sandboxes else {
                return NO_QUOTA;
            };
            return resolve_plan_quota(concurrent, self.max_vcpu, self.max_memory_gib);
        }
        defaults
    }

    /// Evaluates compute credit & active plan allowance purely in memory from
    /// the balance and allowance already loaded in TX1 (zero extra DB RTTs).
    pub fn evaluate_loaded_credit(&self) -> Result<(), AppError> {
        if self.billing_exempt || self.allowance_remaining_nano_usd > 0 {
            return Ok(());
        }
        evaluate_credit(&self.rate_card, self.credit_balance_nano_eur)
    }

    /// Combines the resolved effective quota and any active plan concurrency
    /// cap into [`ShardedQuotaCaps`] for sharded-bucket admission.
    pub fn sharded_caps(
        &self,
        effective_quota: OrgQuota,
        env_type: &str,
        backend: crate::runtime::RuntimeBackend,
    ) -> ShardedQuotaCaps {
        let mut max_sandbox = i64::from(effective_quota.max_concurrent_sandbox);
        if self.has_finite_plan_concurrency_limit(env_type, backend)
            && let Some(plan_cap) = self.max_concurrent_sandboxes
        {
            let plan_cap = i64::from(plan_cap);
            max_sandbox = if max_sandbox < 0 {
                plan_cap
            } else {
                max_sandbox.min(plan_cap)
            };
        }
        ShardedQuotaCaps {
            max_total: i64::from(effective_quota.max_concurrent_environments),
            max_sandbox,
            max_cpu_millicores: i64::from(effective_quota.max_cpu_millicores),
            max_memory_mb: i64::from(effective_quota.max_memory_mb),
        }
    }

    /// Whether the locked organization row's effective quota or plan state
    /// requires serializing concurrent creates with `organizations FOR UPDATE`.
    pub fn requires_exclusive_org_lock(
        &self,
        env_type: &str,
        backend: crate::runtime::RuntimeBackend,
    ) -> bool {
        if self.is_unmetered() {
            return false;
        }
        if self.has_finite_plan_concurrency_limit(env_type, backend) {
            return true;
        }
        if let (Some(envs), Some(sandbox), Some(cpu), Some(mem)) = (
            self.quota_max_environments,
            self.quota_max_sandbox,
            self.quota_max_cpu_millicores,
            self.quota_max_memory_mb,
        ) {
            return OrgQuota {
                max_concurrent_environments: envs,
                max_concurrent_sandbox: sandbox,
                max_cpu_millicores: cpu,
                max_memory_mb: mem,
            }
            .has_finite_usage_limit(env_type, backend);
        }
        let active_unlimited_plan = self.plan_key.is_some()
            && self.max_concurrent_sandboxes.is_none()
            && matches!(
                self.sub_status.as_deref(),
                Some("active" | "trialing" | "past_due")
            );
        !active_unlimited_plan
    }
}

const ORG_QUOTA_STATE_SELECT: &str = r#"SELECT o.suspended_at IS NOT NULL AS suspended,
                  o.cloud_activated_at IS NULL AS cloud_waiting,
                  o.rate_card,
                  o.billing_exempt,
                  o.slug,
                  CASE
                      WHEN EXISTS (
                          SELECT 1 FROM environment_subscriptions es
                          WHERE es.org_id = o.id
                            AND es.plan NOT IN ('', 'none')
                            AND es.status IN ('active', 'trialing', 'past_due')
                      ) THEN 'active'
                      WHEN os.org_id IS NOT NULL AND os.plan NOT IN ('', 'none') THEN os.status
                      WHEN o.billing_plan NOT IN ('', 'none')
                           AND o.billing_status IN (
                               'active', 'trialing', 'past_due',
                               'canceled', 'unpaid', 'incomplete', 'incomplete_expired', 'paused'
                           )
                      THEN o.billing_status
                      ELSE NULL
                  END AS sub_status,
                  d.plan_key,
                  d.display_name AS plan_display_name,
                  d.max_concurrent_sandboxes,
                  d.max_vcpu,
                  d.max_memory_gib,
                  d.max_disk_gib,
                  q.max_concurrent_environments AS quota_max_environments,
                  q.max_concurrent_sandbox AS quota_max_sandbox,
                  q.max_cpu_millicores AS quota_max_cpu_millicores,
                  q.max_memory_mb AS quota_max_memory_mb,
                  qd.max_concurrent_environments AS default_max_environments,
                  qd.max_concurrent_sandbox AS default_max_sandbox,
                  qd.max_cpu_millicores AS default_max_cpu_millicores,
                  qd.max_memory_mb AS default_max_memory_mb,
                  false AS credit_loaded,
                  0::bigint AS credit_balance_nano_eur,
                  0::bigint AS allowance_remaining_nano_usd,
                  o.dedicated_cpu,
                  o.systemd_environments_enabled,
                  o.nested_kvm_enabled
           FROM organizations o
           LEFT JOIN environment_quotas q ON q.org_id = o.id
           LEFT JOIN environment_quota_defaults qd ON qd.singleton
           LEFT JOIN org_subscriptions os ON os.org_id = o.id
           LEFT JOIN billing_plan_definitions d ON d.plan_key = CASE
               WHEN os.org_id IS NOT NULL THEN os.plan
               WHEN o.billing_status IN ('active', 'trialing', 'past_due') THEN o.billing_plan
               ELSE NULL
           END"#;

async fn load_credit_balance_for_plan_check_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
) -> Result<i64, AppError> {
    let balance: Option<i64> = sqlx::query_scalar(
        "SELECT balance_nano_eur FROM billing_credit_balances WHERE organization_id = $1",
    )
    .bind(org_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| {
        tracing::warn!(org_id, %error, "credit check: failed to read the balance");
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "credit_unavailable",
            "the organization's compute credit could not be checked; retry in a moment",
        )
    })?;
    Ok(balance.unwrap_or(0))
}

/// Acquires the per-organization transaction-scoped quota admission advisory
/// lock so concurrent finite-quota creates, starts, and resizes serialize
/// atomically without placing `FOR UPDATE` (`LockTupleExclusive`) on
/// `public.organizations` (which would otherwise block `FOR KEY SHARE` child
/// inserts such as `sandbox_audit_events` and `sandbox_running_sessions`, #7140).
pub async fn lock_org_quota_advisory_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('org-quota-admission:' || $1, 0))")
        .bind(org_id)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

/// Locks an organization row `FOR SHARE` (fencing organization deletion and
/// admin/billing `FOR UPDATE` writes) and acquires the per-organization
/// transaction-scoped quota advisory lock in the canonical
/// `organizations FOR SHARE -> org-quota-admission` order. Returns `false`
/// when the organization row does not exist.
pub async fn lock_org_quota_admission_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
) -> Result<bool, sqlx::Error> {
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM organizations WHERE id = $1 FOR SHARE")
            .bind(org_id)
            .fetch_optional(&mut **transaction)
            .await?;
    if exists.is_none() {
        return Ok(false);
    }
    lock_org_quota_advisory_in(transaction, org_id).await?;
    Ok(true)
}

/// Locks an active organization row (`FOR SHARE OF o`) and loads its
/// quota/plan admission state in one round trip. When `lock_mode` is
/// [`OrgLockMode::Update`], also acquires the per-organization quota
/// admission advisory lock so finite-quota creates serialize atomically
/// without taking `organizations FOR UPDATE`. Returns `None` when the
/// organization is missing or no longer `active`.
pub async fn lock_active_org_quota_state_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
    lock_mode: OrgLockMode,
) -> Result<Option<OrgQuotaState>, sqlx::Error> {
    let sql = format!(
        "{ORG_QUOTA_STATE_SELECT} WHERE o.id = $1 AND o.deletion_state = 'active' FOR SHARE OF o"
    );
    let state: Option<OrgQuotaState> = sqlx::query_as(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(org_id)
        .fetch_optional(&mut **transaction)
        .await?;
    if state.is_some() {
        match lock_mode {
            OrgLockMode::Update => lock_org_quota_advisory_in(transaction, org_id).await?,
            OrgLockMode::ShardedBucket => {
                sqlx::query(
                    "SELECT pg_advisory_xact_lock_shared(hashtextextended('org-quota-admission:' || $1, 0))",
                )
                .bind(org_id)
                .execute(&mut **transaction)
                .await?;
            }
            OrgLockMode::Share => {}
        }
    }
    Ok(state)
}

/// Locked single-bucket and org-wide maximum usage returned when
/// [`lock_create_owners_and_quota_state_combined_in`] folds sharded-bucket
/// quota locking into the owner-lock query.
#[derive(Debug, Clone, Copy)]
pub struct ShardedBucketUsage {
    pub bucket: OrgEnvironmentUsage,
    pub max_all: OrgEnvironmentUsage,
}

/// Combined single-round-trip owner, organization, membership, optional
/// sharded-bucket quota lock, and optional generated-name advisory lock state
/// loaded at the start of environment create (`TX1`, #7140).
#[derive(Debug, Clone)]
pub struct CreateOwnersAdmission {
    pub user_active: bool,
    pub org_state: Option<OrgQuotaState>,
    pub member_locked: bool,
    pub candidate_name_locked: bool,
    pub sharded_bucket: Option<ShardedBucketUsage>,
}

#[derive(Debug, sqlx::FromRow)]
struct CombinedCreateAdmissionRow {
    user_active: bool,
    org_found: bool,
    member_locked: bool,
    candidate_name_locked: bool,
    suspended: Option<bool>,
    cloud_waiting: Option<bool>,
    rate_card: Option<String>,
    billing_exempt: Option<bool>,
    slug: Option<String>,
    sub_status: Option<String>,
    plan_key: Option<String>,
    plan_display_name: Option<String>,
    max_concurrent_sandboxes: Option<i32>,
    max_vcpu: Option<i32>,
    max_memory_gib: Option<i32>,
    max_disk_gib: Option<i32>,
    quota_max_environments: Option<i32>,
    quota_max_sandbox: Option<i32>,
    quota_max_cpu_millicores: Option<i32>,
    quota_max_memory_mb: Option<i32>,
    default_max_environments: Option<i32>,
    default_max_sandbox: Option<i32>,
    default_max_cpu_millicores: Option<i32>,
    default_max_memory_mb: Option<i32>,
    credit_balance_nano_eur: Option<i64>,
    allowance_remaining_nano_usd: Option<i64>,
    dedicated_cpu: Option<bool>,
    systemd_environments_enabled: Option<bool>,
    nested_kvm_enabled: Option<bool>,
    bucket_active_total: Option<i64>,
    bucket_active_sandbox: Option<i64>,
    bucket_total_cpu: Option<i64>,
    bucket_total_memory_mb: Option<i64>,
    max_bucket_total: Option<i64>,
    max_bucket_sandbox: Option<i64>,
    max_bucket_cpu: Option<i64>,
    max_bucket_memory_mb: Option<i64>,
}

/// Acquires `users FOR SHARE` (via `codewire_platform_lock_owner`),
/// `organizations FOR SHARE OF o`, optional `org_members FOR SHARE`, optional
/// sharded-bucket quota lock (`org_quota_usage_buckets`), and an optional
/// non-blocking generated-name advisory lock in one Postgres round-trip while
/// preserving the global `user -> organization -> org_members -> quota_lock ->
/// org_quota_usage_buckets` lock order via `AS MATERIALIZED` CTEs (#7140).
///
/// When `lock_mode` is [`OrgLockMode::Update`], acquires the exclusive
/// per-organization quota admission advisory lock so subsequent usage counts
/// run on a fresh `READ COMMITTED` snapshot after serialization.
pub async fn lock_create_owners_and_quota_state_combined_in(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: &str,
    org_id: &str,
    lock_mode: OrgLockMode,
    lock_member: bool,
    candidate_generated_name: Option<&str>,
    sharded_env_id: Option<&str>,
) -> Result<CreateOwnersAdmission, sqlx::Error> {
    let sharded_env_id = (lock_mode == OrgLockMode::ShardedBucket)
        .then_some(sharded_env_id)
        .flatten();
    let row: CombinedCreateAdmissionRow = sqlx::query_as(
        r#"WITH user_lock AS MATERIALIZED (
               SELECT public.codewire_platform_lock_owner('user', $2::text) AS active
           ),
           org_row AS MATERIALIZED (
               SELECT o.suspended_at IS NOT NULL AS suspended,
                      o.cloud_activated_at IS NULL AS cloud_waiting,
                      o.rate_card,
                      o.billing_exempt,
                      o.slug,
                      CASE
                          WHEN EXISTS (
                              SELECT 1 FROM environment_subscriptions es
                              WHERE es.org_id = o.id
                                AND es.plan NOT IN ('', 'none')
                                AND es.status IN ('active', 'trialing', 'past_due')
                          ) THEN 'active'
                          WHEN os.org_id IS NOT NULL AND os.plan NOT IN ('', 'none') THEN os.status
                          WHEN o.billing_plan NOT IN ('', 'none')
                               AND o.billing_status IN (
                                   'active', 'trialing', 'past_due',
                                   'canceled', 'unpaid', 'incomplete', 'incomplete_expired', 'paused'
                               )
                          THEN o.billing_status
                          ELSE NULL
                      END AS sub_status,
                      d.plan_key,
                      d.display_name AS plan_display_name,
                      d.max_concurrent_sandboxes,
                      d.max_vcpu,
                      d.max_memory_gib,
                      d.max_disk_gib,
                      q.max_concurrent_environments AS quota_max_environments,
                      q.max_concurrent_sandbox AS quota_max_sandbox,
                      q.max_cpu_millicores AS quota_max_cpu_millicores,
                      q.max_memory_mb AS quota_max_memory_mb,
                      qd.max_concurrent_environments AS default_max_environments,
                      qd.max_concurrent_sandbox AS default_max_sandbox,
                      qd.max_cpu_millicores AS default_max_cpu_millicores,
                      qd.max_memory_mb AS default_max_memory_mb,
                      COALESCE(b.balance_nano_eur, 0)::bigint AS credit_balance_nano_eur,
                      CASE
                          WHEN os.status IN ('active', 'trialing', 'past_due')
                          THEN COALESCE((
                              SELECT GREATEST(a.granted_nano_usd - a.drawn_nano_usd, 0)
                                FROM billing_plan_allowances a
                               WHERE a.organization_id = o.id
                                 AND a.period_start <= now()
                                 AND a.period_end > now()
                               ORDER BY a.period_end DESC, a.id DESC
                               LIMIT 1
                          ), 0)::bigint
                          ELSE 0::bigint
                      END AS allowance_remaining_nano_usd,
                      o.dedicated_cpu,
                      o.systemd_environments_enabled,
                      o.nested_kvm_enabled
                 FROM organizations o
                 LEFT JOIN environment_quotas q ON q.org_id = o.id
                 LEFT JOIN environment_quota_defaults qd ON qd.singleton
                 LEFT JOIN org_subscriptions os ON os.org_id = o.id
                 LEFT JOIN billing_plan_definitions d ON d.plan_key = CASE
                     WHEN os.org_id IS NOT NULL THEN os.plan
                     WHEN o.billing_status IN ('active', 'trialing', 'past_due') THEN o.billing_plan
                     ELSE NULL
                 END
                 LEFT JOIN billing_credit_balances b ON b.organization_id = o.id
                WHERE o.id = $1
                  AND o.deletion_state = 'active'
                  AND EXISTS (SELECT 1 FROM user_lock WHERE active)
                  FOR SHARE OF o
           ),
           member_lock AS MATERIALIZED (
               SELECT m.id
                 FROM org_members m
                WHERE $3::boolean
                  AND m.user_id = $2
                  AND m.org_id = $1
                  AND EXISTS (SELECT 1 FROM org_row)
                  FOR SHARE OF m
           ),
           quota_lock AS MATERIALIZED (
               SELECT CASE
                          WHEN $5::smallint = 2 THEN pg_advisory_xact_lock(
                              hashtextextended('org-quota-admission:' || $1, 0)
                          )
                          WHEN $5::smallint = 1 THEN pg_advisory_xact_lock_shared(
                              hashtextextended('org-quota-admission:' || $1, 0)
                          )
                      END AS locked
                WHERE $5::smallint > 0
                  AND EXISTS (SELECT 1 FROM org_row)
                  AND (NOT $3::boolean OR EXISTS (SELECT 1 FROM member_lock))
           ),
           locked_bucket AS MATERIALIZED (
               INSERT INTO public.org_quota_usage_buckets (org_id, bucket_id)
               SELECT $1, public.codewire_org_quota_bucket($6)
                WHERE $5::smallint = 1
                  AND $6::text IS NOT NULL
                  AND EXISTS (SELECT 1 FROM quota_lock)
               ON CONFLICT (org_id, bucket_id) DO UPDATE
                  SET active_total = public.org_quota_usage_buckets.active_total
               RETURNING active_total::bigint AS active_total,
                         active_sandbox::bigint AS active_sandbox,
                         total_cpu_millicores,
                         total_memory_mb
           ),
           all_buckets AS (
               SELECT COALESCE(MAX(active_total), 0)::bigint AS max_total,
                      COALESCE(MAX(active_sandbox), 0)::bigint AS max_sandbox,
                      COALESCE(MAX(total_cpu_millicores), 0)::bigint AS max_cpu,
                      COALESCE(MAX(total_memory_mb), 0)::bigint AS max_mem
                 FROM public.org_quota_usage_buckets
                WHERE org_id = $1
                  AND EXISTS (SELECT 1 FROM locked_bucket)
           )
           SELECT (SELECT active FROM user_lock) AS user_active,
                  (o.rate_card IS NOT NULL) AS org_found,
                  EXISTS (SELECT 1 FROM member_lock) AS member_locked,
                  CASE
                      WHEN $4::text IS NOT NULL AND o.rate_card IS NOT NULL
                           AND (NOT $3::boolean OR EXISTS (SELECT 1 FROM member_lock))
                           AND ($5::smallint = 0 OR EXISTS (SELECT 1 FROM quota_lock))
                      THEN pg_try_advisory_xact_lock(
                          hashtextextended('environment-name:' || length($1)::text || ':' || $1 || ':' || $4, 0)
                      )
                      ELSE false
                  END AS candidate_name_locked,
                  o.suspended,
                  o.cloud_waiting,
                  o.rate_card,
                  o.billing_exempt,
                  o.slug,
                  o.sub_status,
                  o.plan_key,
                  o.plan_display_name,
                  o.max_concurrent_sandboxes,
                  o.max_vcpu,
                  o.max_memory_gib,
                  o.max_disk_gib,
                  o.quota_max_environments,
                  o.quota_max_sandbox,
                  o.quota_max_cpu_millicores,
                  o.quota_max_memory_mb,
                  o.default_max_environments,
                  o.default_max_sandbox,
                  o.default_max_cpu_millicores,
                  o.default_max_memory_mb,
                  o.credit_balance_nano_eur,
                  o.allowance_remaining_nano_usd,
                  o.dedicated_cpu,
                  o.systemd_environments_enabled,
                  o.nested_kvm_enabled,
                  lb.active_total AS bucket_active_total,
                  lb.active_sandbox AS bucket_active_sandbox,
                  lb.total_cpu_millicores AS bucket_total_cpu,
                  lb.total_memory_mb AS bucket_total_memory_mb,
                  ab.max_total AS max_bucket_total,
                  ab.max_sandbox AS max_bucket_sandbox,
                  ab.max_cpu AS max_bucket_cpu,
                  ab.max_mem AS max_bucket_memory_mb
             FROM (SELECT 1) AS _one
             LEFT JOIN org_row o ON true
             LEFT JOIN quota_lock ON true
             LEFT JOIN locked_bucket lb ON true
             LEFT JOIN all_buckets ab ON true"#,
    )
    .bind(org_id)
    .bind(user_id)
    .bind(lock_member)
    .bind(candidate_generated_name)
    .bind(match lock_mode {
        OrgLockMode::Share => 0_i16,
        OrgLockMode::ShardedBucket => 1_i16,
        OrgLockMode::Update => 2_i16,
    })
    .bind(sharded_env_id)
    .fetch_one(&mut **transaction)
    .await?;

    let org_state = if row.org_found {
        Some(OrgQuotaState {
            suspended: row.suspended.unwrap_or(false),
            cloud_waiting: row.cloud_waiting.unwrap_or(false),
            rate_card: row.rate_card.unwrap_or_default(),
            billing_exempt: row.billing_exempt.unwrap_or(false),
            slug: row.slug.unwrap_or_default(),
            sub_status: row.sub_status,
            plan_key: row.plan_key,
            plan_display_name: row.plan_display_name,
            max_concurrent_sandboxes: row.max_concurrent_sandboxes,
            max_vcpu: row.max_vcpu,
            max_memory_gib: row.max_memory_gib,
            max_disk_gib: row.max_disk_gib,
            quota_max_environments: row.quota_max_environments,
            quota_max_sandbox: row.quota_max_sandbox,
            quota_max_cpu_millicores: row.quota_max_cpu_millicores,
            quota_max_memory_mb: row.quota_max_memory_mb,
            default_max_environments: row.default_max_environments,
            default_max_sandbox: row.default_max_sandbox,
            default_max_cpu_millicores: row.default_max_cpu_millicores,
            default_max_memory_mb: row.default_max_memory_mb,
            credit_loaded: true,
            credit_balance_nano_eur: row.credit_balance_nano_eur.unwrap_or(0),
            allowance_remaining_nano_usd: row.allowance_remaining_nano_usd.unwrap_or(0),
            dedicated_cpu: row.dedicated_cpu.unwrap_or(false),
            systemd_environments_enabled: row.systemd_environments_enabled.unwrap_or(false),
            nested_kvm_enabled: row.nested_kvm_enabled.unwrap_or(false),
        })
    } else {
        None
    };

    let sharded_bucket = match (
        row.bucket_active_total,
        row.bucket_active_sandbox,
        row.bucket_total_cpu,
        row.bucket_total_memory_mb,
    ) {
        (Some(active_total), Some(active_sandbox), Some(total_cpu), Some(total_memory_mb)) => {
            Some(ShardedBucketUsage {
                bucket: OrgEnvironmentUsage {
                    active_total,
                    active_sandbox,
                    total_cpu,
                    total_memory_mb,
                },
                max_all: OrgEnvironmentUsage {
                    active_total: row.max_bucket_total.unwrap_or(0),
                    active_sandbox: row.max_bucket_sandbox.unwrap_or(0),
                    total_cpu: row.max_bucket_cpu.unwrap_or(0),
                    total_memory_mb: row.max_bucket_memory_mb.unwrap_or(0),
                },
            })
        }
        _ => None,
    };

    Ok(CreateOwnersAdmission {
        user_active: row.user_active,
        org_state,
        member_locked: row.member_locked,
        candidate_name_locked: row.candidate_name_locked,
        sharded_bucket,
    })
}

async fn load_org_quota_state(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
) -> Result<Option<OrgQuotaState>, AppError> {
    let sql = format!("{ORG_QUOTA_STATE_SELECT} WHERE o.id = $1");
    sqlx::query_as(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(org_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|error| quota_unavailable(org_id, &error))
}

fn evaluate_plan_enforcement(
    org_id: &str,
    row: &OrgPlanEnforcementRow,
    usage: OrgEnvironmentUsage,
    request: &QuotaRequest<'_>,
) -> Result<(), AppError> {
    if row.is_unmetered() {
        return Ok(());
    }
    check_plan_status(org_id, request.user_id, row, request.credit_enforcement)?;
    check_plan_shape_limits(
        org_id,
        request.user_id,
        row,
        request.cpu_millicores,
        request.memory_mb,
        request.disk_gb,
    )?;
    if !row.has_explicit_quota
        && let Some(display_name) = row.plan_display_name.as_deref()
        && request.env_type == "sandbox"
        && let Some(limit) = row.max_concurrent_sandboxes
        && usage.active_sandbox >= i64::from(limit)
    {
        tracing::warn!(
            org_id,
            user_id = request.user_id.unwrap_or_default(),
            reason = RefusalReason::PlanSandboxLimitReached.as_coded_str(),
            active_sandbox = usage.active_sandbox,
            limit,
            "admission refused: plan concurrent sandbox limit reached"
        );
        return Err(coded_owned(
            StatusCode::FORBIDDEN,
            RefusalReason::PlanSandboxLimitReached.as_coded_str(),
            format!(
                "{display_name} allows up to {limit} concurrent sandboxes; stop one or upgrade your plan on Billing"
            ),
        ));
    }
    Ok(())
}

/// Enforces monthly plan gating and per-sandbox VM shape / concurrency caps
/// from `billing_plan_definitions` (#6659). Unlimited rate-card organizations
/// and non-cloud (local/host) runtimes are never restricted.
pub async fn check_plan_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
    usage: OrgEnvironmentUsage,
    request: &QuotaRequest<'_>,
) -> Result<(), AppError> {
    if !request.backend.platform_compute() {
        return Ok(());
    }
    let Some(row) = load_org_plan_enforcement(transaction, org_id).await? else {
        return Ok(());
    };
    evaluate_plan_enforcement(org_id, &row, usage, request)
}

/// Refuses anything that would use compute or storage in a suspended
/// organization (#3297 item 4): a create, a start or a snapshot. A failed read
/// refuses as the quota check does (#3256).
pub async fn check_not_suspended_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
) -> Result<(), AppError> {
    let suspended: Option<bool> =
        sqlx::query_scalar("SELECT suspended_at IS NOT NULL FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(|error| quota_unavailable(org_id, &error))?;
    match suspended {
        Some(true) => {
            tracing::warn!(
                org_id,
                reason = RefusalReason::OrganizationSuspended.as_coded_str(),
                "admission refused: organization is suspended"
            );
            Err(coded(
                StatusCode::FORBIDDEN,
                RefusalReason::OrganizationSuspended.as_coded_str(),
                "this organization is suspended; write to hello@codewire.sh if you think this is a mistake",
            ))
        }
        _ => Ok(()),
    }
}

/// Refuses cloud compute creation or start while an organization is waiting for
/// capacity activation (`organizations.cloud_activated_at IS NULL`,
/// docs/journeys/onboarding.md). Local VMs and BYO hosts use no platform
/// compute and are never blocked.
pub async fn check_cloud_activated_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
    backend: crate::runtime::RuntimeBackend,
) -> Result<(), AppError> {
    if !backend.platform_compute() {
        return Ok(());
    }
    let waiting: Option<bool> =
        sqlx::query_scalar("SELECT cloud_activated_at IS NULL FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(|error| quota_unavailable(org_id, &error))?;
    match waiting {
        Some(true) => {
            tracing::warn!(
                org_id,
                reason = RefusalReason::OrgNotActivated.as_coded_str(),
                "admission refused: organization is waiting for cloud activation"
            );
            Err(coded(
                StatusCode::FORBIDDEN,
                RefusalReason::OrgNotActivated.as_coded_str(),
                "this organization is waiting for cloud activation while we scale up capacity; local sandboxes stay free: cw create --local",
            ))
        }
        _ => Ok(()),
    }
}

/// Mirrors `checkQuota`, with usage counted inside `transaction`, after the
/// organization's credit where this deployment enforces it (#3381). The
/// caller holds the organization row lock
/// and records the create or start in the same transaction, so concurrent
/// requests in one organization are counted one after another, and a
/// refused or failed one leaves nothing behind. A failed usage count or
/// balance read refuses the request (#3256).
pub async fn check_quota_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
    request: QuotaRequest<'_>,
) -> Result<(), AppError> {
    let org_state = load_org_quota_state(transaction, org_id).await?;
    check_quota_with_org_state_in(transaction, org_id, org_state.as_ref(), request).await
}

/// Attempts sharded-bucket quota admission inside `transaction` when the
/// caller holds `organizations FOR SHARE` and
/// `pg_advisory_xact_lock_shared('org-quota-admission:' || org_id)`.
///
/// Always computes effective limits from the locked `org_state` (never from
/// stale pre-transaction quota snapshots) and locks the deterministic bucket
/// row for `env_id` (`public.codewire_org_quota_bucket(env_id)`). Returns
/// [`ShardedQuotaAdmission::Admitted`] only when every finite cap satisfies
/// `max(all buckets) <= floor(cap / 8)` and `bucket + demand <= floor(cap / 8)`.
/// Otherwise returns [`ShardedQuotaAdmission::FallbackToExclusive`] so the
/// caller rolls back and retries under [`OrgLockMode::Update`].
pub async fn check_sharded_quota_with_org_state_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
    env_id: &str,
    org_state: &OrgQuotaState,
    request: QuotaRequest<'_>,
) -> Result<ShardedQuotaAdmission, AppError> {
    check_sharded_quota_with_prefetched_bucket_in(
        transaction,
        org_id,
        env_id,
        org_state,
        request,
        None,
    )
    .await
}

/// Like [`check_sharded_quota_with_org_state_in`], reusing a bucket row and
/// org-wide max already locked and loaded inside
/// [`lock_create_owners_and_quota_state_combined_in`] so finite-quota creates
/// avoid a separate `org_quota_usage_buckets` round-trip.
pub async fn check_sharded_quota_with_prefetched_bucket_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
    env_id: &str,
    org_state: &OrgQuotaState,
    request: QuotaRequest<'_>,
    prefetched_bucket: Option<ShardedBucketUsage>,
) -> Result<ShardedQuotaAdmission, AppError> {
    if org_state.suspended {
        tracing::warn!(
            org_id,
            user_id = request.user_id.unwrap_or_default(),
            reason = RefusalReason::OrganizationSuspended.as_coded_str(),
            "admission refused: organization is suspended"
        );
        return Err(coded(
            StatusCode::FORBIDDEN,
            RefusalReason::OrganizationSuspended.as_coded_str(),
            "this organization is suspended; write to hello@codewire.sh if you think this is a mistake",
        ));
    }
    if request.backend.platform_compute() && org_state.cloud_waiting {
        tracing::warn!(
            org_id,
            user_id = request.user_id.unwrap_or_default(),
            reason = RefusalReason::OrgNotActivated.as_coded_str(),
            "admission refused: organization is waiting for cloud activation"
        );
        return Err(coded(
            StatusCode::FORBIDDEN,
            RefusalReason::OrgNotActivated.as_coded_str(),
            "this organization is waiting for cloud activation while we scale up capacity; local sandboxes stay free: cw create --local",
        ));
    }
    let effective_quota = org_state.resolve_effective_quota();
    if request.backend.platform_compute() {
        let mut plan_row = org_state.as_plan_row();
        if !org_state.credit_loaded
            && !plan_row.is_unmetered()
            && request.credit_enforcement.is_on()
            && plan_row.sub_status.is_none()
        {
            plan_row.credit_balance_nano_eur =
                load_credit_balance_for_plan_check_in(transaction, org_id).await?;
        }
        if !plan_row.is_unmetered() {
            check_plan_status(
                org_id,
                request.user_id,
                &plan_row,
                request.credit_enforcement,
            )?;
            check_plan_shape_limits(
                org_id,
                request.user_id,
                &plan_row,
                request.cpu_millicores,
                request.memory_mb,
                request.disk_gb,
            )?;
        }
    }
    let needs_credit_check = request.backend.platform_compute()
        && request.credit_enforcement.is_on()
        && !org_state.is_unmetered();
    if needs_credit_check {
        if org_state.credit_loaded {
            org_state.evaluate_loaded_credit().inspect_err(|_| {
                tracing::warn!(
                    org_id,
                    user_id = request.user_id.unwrap_or_default(),
                    reason = RefusalReason::CreditExhausted.as_coded_str(),
                    "admission refused: compute credit exhausted"
                );
            })?;
        } else {
            check_credit_with_user_in(transaction, org_id, request.user_id).await?;
        }
    }
    let caps = org_state.sharded_caps(effective_quota, request.env_type, request.backend);
    if caps.max_total < 0
        && (request.env_type != "sandbox" || caps.max_sandbox < 0)
        && (!request.backend.platform_compute()
            || (caps.max_cpu_millicores < 0 && caps.max_memory_mb < 0))
    {
        return Ok(ShardedQuotaAdmission::Admitted);
    }
    // Fast pre-check before touching org_quota_usage_buckets: if any finite
    // cap is too small to fit even 1 request per bucket (e.g. cap < 8), fall
    // back immediately without locking a bucket row.
    if !sharded_bucket_admits(
        OrgEnvironmentUsage::default(),
        OrgEnvironmentUsage::default(),
        caps,
        request.env_type,
        request.backend,
        request.cpu_millicores,
        request.memory_mb,
    ) {
        return Ok(ShardedQuotaAdmission::FallbackToExclusive);
    }

    let ShardedBucketUsage { bucket, max_all } = match prefetched_bucket {
        Some(usage) => usage,
        None => {
            let (b_total, b_sandbox, b_cpu, b_mem, max_total, max_sandbox, max_cpu, max_mem): (
                i64,
                i64,
                i64,
                i64,
                i64,
                i64,
                i64,
                i64,
            ) = sqlx::query_as(
                r#"WITH locked_bucket AS MATERIALIZED (
                       INSERT INTO public.org_quota_usage_buckets (org_id, bucket_id)
                       VALUES ($1, public.codewire_org_quota_bucket($2))
                       ON CONFLICT (org_id, bucket_id) DO UPDATE
                          SET active_total = public.org_quota_usage_buckets.active_total
                       RETURNING active_total::bigint AS active_total,
                                 active_sandbox::bigint AS active_sandbox,
                                 total_cpu_millicores,
                                 total_memory_mb
                   ),
                   all_buckets AS (
                       SELECT COALESCE(MAX(active_total), 0)::bigint AS max_total,
                              COALESCE(MAX(active_sandbox), 0)::bigint AS max_sandbox,
                              COALESCE(MAX(total_cpu_millicores), 0)::bigint AS max_cpu,
                              COALESCE(MAX(total_memory_mb), 0)::bigint AS max_mem
                         FROM public.org_quota_usage_buckets
                        WHERE org_id = $1
                   )
                   SELECT l.active_total,
                          l.active_sandbox,
                          l.total_cpu_millicores,
                          l.total_memory_mb,
                          a.max_total,
                          a.max_sandbox,
                          a.max_cpu,
                          a.max_mem
                     FROM locked_bucket l
                     CROSS JOIN all_buckets a"#,
            )
            .bind(org_id)
            .bind(env_id)
            .fetch_one(&mut **transaction)
            .await
            .map_err(|error| quota_unavailable(org_id, &error))?;

            ShardedBucketUsage {
                bucket: OrgEnvironmentUsage {
                    active_total: b_total,
                    active_sandbox: b_sandbox,
                    total_cpu: b_cpu,
                    total_memory_mb: b_mem,
                },
                max_all: OrgEnvironmentUsage {
                    active_total: max_total,
                    active_sandbox: max_sandbox,
                    total_cpu: max_cpu,
                    total_memory_mb: max_mem,
                },
            }
        }
    };
    if sharded_bucket_admits(
        bucket,
        max_all,
        caps,
        request.env_type,
        request.backend,
        request.cpu_millicores,
        request.memory_mb,
    ) {
        Ok(ShardedQuotaAdmission::Admitted)
    } else {
        Ok(ShardedQuotaAdmission::FallbackToExclusive)
    }
}

/// Evaluates suspension, cloud activation, plan enforcement, credit, and quota
/// using an already-loaded [`OrgQuotaState`] inside `transaction`. Skips the
/// `environments` aggregate count when neither the quota nor the active plan
/// imposes any finite aggregate limit.
pub async fn check_quota_with_org_state_in(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
    org_state: Option<&OrgQuotaState>,
    request: QuotaRequest<'_>,
) -> Result<(), AppError> {
    if let Some(row) = org_state {
        if row.suspended {
            tracing::warn!(
                org_id,
                user_id = request.user_id.unwrap_or_default(),
                reason = RefusalReason::OrganizationSuspended.as_coded_str(),
                "admission refused: organization is suspended"
            );
            return Err(coded(
                StatusCode::FORBIDDEN,
                RefusalReason::OrganizationSuspended.as_coded_str(),
                "this organization is suspended; write to hello@codewire.sh if you think this is a mistake",
            ));
        }
        if request.backend.platform_compute() && row.cloud_waiting {
            tracing::warn!(
                org_id,
                user_id = request.user_id.unwrap_or_default(),
                reason = RefusalReason::OrgNotActivated.as_coded_str(),
                "admission refused: organization is waiting for cloud activation"
            );
            return Err(coded(
                StatusCode::FORBIDDEN,
                RefusalReason::OrgNotActivated.as_coded_str(),
                "this organization is waiting for cloud activation while we scale up capacity; local sandboxes stay free: cw create --local",
            ));
        }
    }
    let needs_usage = request
        .quota
        .has_finite_usage_limit(request.env_type, request.backend)
        || org_state.is_some_and(|row| {
            row.has_finite_plan_concurrency_limit(request.env_type, request.backend)
        });
    let usage = if needs_usage {
        count_active_environments(&mut **transaction, org_id)
            .await
            .map_err(|error| quota_unavailable(org_id, &error))?
    } else {
        OrgEnvironmentUsage::default()
    };
    // Check plan gating before credit balance so an inactive-plan org with $0
    // credit receives `plan_required` (with the plan URL and local hint)
    // instead of `credit_exhausted` (#6659).
    if request.backend.platform_compute()
        && let Some(row) = org_state
    {
        let mut plan_row = row.as_plan_row();
        if !row.credit_loaded
            && !plan_row.is_unmetered()
            && request.credit_enforcement.is_on()
            && plan_row.sub_status.is_none()
        {
            plan_row.credit_balance_nano_eur =
                load_credit_balance_for_plan_check_in(transaction, org_id).await?;
        }
        evaluate_plan_enforcement(org_id, &plan_row, usage, &request)?;
    }
    // A host's compute is its owner's: it needs no credit (owner,
    // 2026-11-13, #3609) and no CPU or memory headroom, but still counts as
    // an environment (design §10 Q1). Skip the extra credit query when the
    // org is already confirmed on the Unlimited rate card.
    let needs_credit_check = request.backend.platform_compute()
        && request.credit_enforcement.is_on()
        && org_state.is_none_or(|row| !row.is_unmetered());
    if needs_credit_check {
        match org_state.filter(|row| row.credit_loaded) {
            Some(row) => row.evaluate_loaded_credit().inspect_err(|_| {
                tracing::warn!(
                    org_id,
                    user_id = request.user_id.unwrap_or_default(),
                    reason = RefusalReason::CreditExhausted.as_coded_str(),
                    "admission refused: compute credit exhausted"
                );
            })?,
            None => check_credit_with_user_in(transaction, org_id, request.user_id).await?,
        }
    }
    evaluate_quota(
        request.quota,
        usage,
        request.env_type,
        request.backend,
        request.cpu_millicores,
        request.memory_mb,
    )
    .inspect_err(|error| {
        tracing::warn!(
            org_id,
            user_id = request.user_id.unwrap_or_default(),
            reason = crate::create_failure_metrics::app_error_reason(error),
            env_type = request.env_type,
            "admission refused: organization quota exceeded"
        );
    })
}

/// One create's or start's demand on its organization's limits.
pub struct QuotaRequest<'a> {
    pub credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    pub quota: OrgQuota,
    pub env_type: &'a str,
    pub backend: crate::runtime::RuntimeBackend,
    pub cpu_millicores: i32,
    pub memory_mb: i32,
    pub disk_gb: i32,
    pub user_id: Option<&'a str>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::RuntimeBackend;

    fn base_org_state(rate_card: &str) -> OrgQuotaState {
        OrgQuotaState {
            suspended: false,
            cloud_waiting: false,
            rate_card: rate_card.to_owned(),
            billing_exempt: false,
            slug: "acme".to_owned(),
            sub_status: None,
            plan_key: None,
            plan_display_name: None,
            max_concurrent_sandboxes: None,
            max_vcpu: None,
            max_memory_gib: None,
            max_disk_gib: None,
            quota_max_environments: None,
            quota_max_sandbox: None,
            quota_max_cpu_millicores: None,
            quota_max_memory_mb: None,
            default_max_environments: None,
            default_max_sandbox: None,
            default_max_cpu_millicores: None,
            default_max_memory_mb: None,
            credit_loaded: true,
            credit_balance_nano_eur: 0,
            allowance_remaining_nano_usd: 0,
            dedicated_cpu: false,
            systemd_environments_enabled: false,
            nested_kvm_enabled: false,
        }
    }

    #[test]
    fn plan_status_allows_active_payg_and_positive_credit_without_paid_sub() {
        use codewire_server_core::credit_enforcement::CreditEnforcement;

        let make_row =
            |sub_status: Option<&str>, credit_balance_nano_eur: i64| OrgPlanEnforcementRow {
                rate_card: "regular".to_owned(),
                billing_exempt: false,
                slug: "acme".to_owned(),
                sub_status: sub_status.map(str::to_owned),
                plan_display_name: None,
                max_concurrent_sandboxes: None,
                max_vcpu: None,
                max_memory_gib: None,
                max_disk_gib: None,
                has_explicit_quota: false,
                credit_balance_nano_eur,
            };

        // Active payg passes plan status even at $0 (credit check returns credit_exhausted).
        assert!(
            check_plan_status(
                "org-test",
                Some("user-test"),
                &make_row(Some("active"), 0),
                CreditEnforcement::On
            )
            .is_ok()
        );
        assert!(evaluate_credit("regular", 0).is_err());

        // Legacy org with no plan row and positive credit spends credit without plan_required.
        assert!(
            check_plan_status(
                "org-test",
                Some("user-test"),
                &make_row(None, 3_000_000_000),
                CreditEnforcement::On
            )
            .is_ok()
        );

        // No plan row and $0 credit still returns plan_required.
        assert!(
            check_plan_status(
                "org-test",
                Some("user-test"),
                &make_row(None, 0),
                CreditEnforcement::On
            )
            .is_err()
        );

        // Canceled or unpaid paid subscription with $0 credit still returns plan_required.
        assert!(
            check_plan_status(
                "org-test",
                Some("user-test"),
                &make_row(Some("canceled"), 0),
                CreditEnforcement::On
            )
            .is_err()
        );
        assert!(
            check_plan_status(
                "org-test",
                Some("user-test"),
                &make_row(Some("unpaid"), 0),
                CreditEnforcement::On
            )
            .is_err()
        );
    }

    #[test]
    fn org_quota_finite_usage_limit_classification() {
        assert!(!NO_QUOTA.has_finite_usage_limit("sandbox", RuntimeBackend::Kubernetes));
        assert!(!NO_QUOTA.has_finite_usage_limit("sandbox", RuntimeBackend::Host));

        let env_cap = OrgQuota {
            max_concurrent_environments: 10,
            ..NO_QUOTA
        };
        assert!(env_cap.has_finite_usage_limit("sandbox", RuntimeBackend::Kubernetes));
        assert!(env_cap.has_finite_usage_limit("sandbox", RuntimeBackend::Host));

        let sandbox_cap = OrgQuota {
            max_concurrent_sandbox: 5,
            ..NO_QUOTA
        };
        assert!(sandbox_cap.has_finite_usage_limit("sandbox", RuntimeBackend::Kubernetes));
        assert!(!sandbox_cap.has_finite_usage_limit("other", RuntimeBackend::Kubernetes));

        let cpu_cap = OrgQuota {
            max_cpu_millicores: 8_000,
            ..NO_QUOTA
        };
        assert!(cpu_cap.has_finite_usage_limit("sandbox", RuntimeBackend::Kubernetes));
        assert!(!cpu_cap.has_finite_usage_limit("sandbox", RuntimeBackend::Host));
    }

    #[test]
    fn org_quota_state_exclusive_lock_classification() {
        let mut unlimited = base_org_state(UNLIMITED_RATE_CARD);
        unlimited.plan_display_name = Some("Pro".into());
        unlimited.max_concurrent_sandboxes = Some(5);
        unlimited.quota_max_environments = Some(5);
        unlimited.quota_max_sandbox = Some(5);
        unlimited.quota_max_cpu_millicores = Some(8_000);
        unlimited.quota_max_memory_mb = Some(8_192);
        assert!(!unlimited.requires_exclusive_org_lock("sandbox", RuntimeBackend::Kubernetes));

        let mut plan_capped = base_org_state("regular");
        plan_capped.sub_status = Some("active".into());
        plan_capped.plan_key = Some("pro".into());
        plan_capped.plan_display_name = Some("Pro".into());
        plan_capped.max_concurrent_sandboxes = Some(50);
        plan_capped.max_vcpu = Some(8);
        plan_capped.max_memory_gib = Some(16);
        assert!(plan_capped.requires_exclusive_org_lock("sandbox", RuntimeBackend::Kubernetes));
        assert!(plan_capped.requires_exclusive_org_lock("sandbox", RuntimeBackend::Host));

        // Explicit unlimited override wins over the plan's finite concurrency cap.
        let mut plan_overridden_unlimited = plan_capped.clone();
        plan_overridden_unlimited.quota_max_environments = Some(-1);
        plan_overridden_unlimited.quota_max_sandbox = Some(-1);
        plan_overridden_unlimited.quota_max_cpu_millicores = Some(-1);
        plan_overridden_unlimited.quota_max_memory_mb = Some(-1);
        assert!(
            !plan_overridden_unlimited
                .requires_exclusive_org_lock("sandbox", RuntimeBackend::Kubernetes)
        );
        assert!(
            !plan_overridden_unlimited.requires_exclusive_org_lock("sandbox", RuntimeBackend::Host)
        );

        let mut custom_unbounded = base_org_state("regular");
        custom_unbounded.quota_max_environments = Some(-1);
        custom_unbounded.quota_max_sandbox = Some(-1);
        custom_unbounded.quota_max_cpu_millicores = Some(-1);
        custom_unbounded.quota_max_memory_mb = Some(-1);
        assert!(
            !custom_unbounded.requires_exclusive_org_lock("sandbox", RuntimeBackend::Kubernetes)
        );

        let mut active_max = base_org_state("regular");
        active_max.sub_status = Some("active".into());
        active_max.plan_key = Some("max".into());
        active_max.plan_display_name = Some("Max".into());
        assert!(!active_max.requires_exclusive_org_lock("sandbox", RuntimeBackend::Kubernetes));

        active_max.sub_status = Some("canceled".into());
        assert!(active_max.requires_exclusive_org_lock("sandbox", RuntimeBackend::Kubernetes));

        let mut active_ultra = base_org_state("regular");
        active_ultra.sub_status = Some("active".into());
        active_ultra.plan_key = Some("ultra".into());
        active_ultra.plan_display_name = Some("Ultra".into());
        assert!(!active_ultra.requires_exclusive_org_lock("sandbox", RuntimeBackend::Kubernetes));

        let fallback_defaults = base_org_state("regular");
        assert!(
            fallback_defaults.requires_exclusive_org_lock("sandbox", RuntimeBackend::Kubernetes)
        );
    }

    #[test]
    fn sharded_bucket_admits_enforces_per_bucket_floor_and_skew_overflow() {
        let caps = ShardedQuotaCaps {
            max_total: 80,              // floor(80 / 8) = 10 per bucket
            max_sandbox: 80,            // floor(80 / 8) = 10 per bucket
            max_cpu_millicores: 80_000, // floor(80_000 / 8) = 10_000 per bucket
            max_memory_mb: 81_920,      // floor(81_920 / 8) = 10_240 per bucket
        };

        // Empty org admits up to exact per-bucket floor (9 + 1 == 10 <= 10).
        let at_nine = OrgEnvironmentUsage {
            active_total: 9,
            active_sandbox: 9,
            total_cpu: 9_000,
            total_memory_mb: 9_216,
        };
        assert!(sharded_bucket_admits(
            at_nine,
            at_nine,
            caps,
            "sandbox",
            RuntimeBackend::Kubernetes,
            1_000,
            1_024,
        ));

        // Bucket at floor (10 + 1 == 11 > 10) must fall back to exclusive lock.
        let at_ten = OrgEnvironmentUsage {
            active_total: 10,
            active_sandbox: 10,
            total_cpu: 10_000,
            total_memory_mb: 10_240,
        };
        assert!(!sharded_bucket_admits(
            at_ten,
            at_ten,
            caps,
            "sandbox",
            RuntimeBackend::Kubernetes,
            1_000,
            1_024,
        ));

        // Skewed tightening / prior exclusive overflow: target bucket is 0, but
        // another bucket has 11 > floor(80 / 8) = 10 -> MUST fail closed and
        // fall back to exclusive lock so total org usage can never exceed cap.
        let skewed_max = OrgEnvironmentUsage {
            active_total: 11,
            active_sandbox: 11,
            total_cpu: 11_000,
            total_memory_mb: 11_264,
        };
        assert!(!sharded_bucket_admits(
            OrgEnvironmentUsage::default(),
            skewed_max,
            caps,
            "sandbox",
            RuntimeBackend::Kubernetes,
            1_000,
            1_024,
        ));

        // Small cap (< 8, floor(7 / 8) == 0) always falls back to exclusive lock.
        let small_caps = ShardedQuotaCaps {
            max_total: 7,
            max_sandbox: 7,
            max_cpu_millicores: -1,
            max_memory_mb: -1,
        };
        assert!(!sharded_bucket_admits(
            OrgEnvironmentUsage::default(),
            OrgEnvironmentUsage::default(),
            small_caps,
            "sandbox",
            RuntimeBackend::Kubernetes,
            1_000,
            1_024,
        ));

        // Host backend ignores CPU/memory caps while still enforcing total cap.
        let host_caps = ShardedQuotaCaps {
            max_total: 16, // floor = 2
            max_sandbox: -1,
            max_cpu_millicores: 1_000, // floor = 125 < 1_000 (ignored for host)
            max_memory_mb: 1_024,      // floor = 128 < 1_024 (ignored for host)
        };
        assert!(sharded_bucket_admits(
            OrgEnvironmentUsage::default(),
            OrgEnvironmentUsage::default(),
            host_caps,
            "sandbox",
            RuntimeBackend::Host,
            4_000,
            4_096,
        ));
    }

    #[test]
    fn org_quota_state_sharded_caps_respects_plan_and_explicit_override() {
        let mut state = base_org_state("regular");
        state.sub_status = Some("active".into());
        state.plan_key = Some("pro".into());
        state.plan_display_name = Some("Pro".into());
        state.max_concurrent_sandboxes = Some(50);
        state.max_vcpu = Some(8);
        state.max_memory_gib = Some(16);

        // Without an explicit override, plan concurrency clamps a looser passed quota.
        let looser_quota = OrgQuota {
            max_concurrent_environments: 200,
            max_concurrent_sandbox: 200,
            max_cpu_millicores: 400_000,
            max_memory_mb: 819_200,
        };
        let caps = state.sharded_caps(looser_quota, "sandbox", RuntimeBackend::Kubernetes);
        assert_eq!(caps.max_total, 200);
        assert_eq!(caps.max_sandbox, 50);

        let tighter_quota = OrgQuota {
            max_concurrent_environments: 32,
            max_concurrent_sandbox: 24,
            max_cpu_millicores: 64_000,
            max_memory_mb: 131_072,
        };
        let caps = state.sharded_caps(tighter_quota, "sandbox", RuntimeBackend::Kubernetes);
        assert_eq!(caps.max_sandbox, 24);

        // With an explicit per-org override, the override wins over the plan cap.
        state.quota_max_environments = Some(200);
        state.quota_max_sandbox = Some(200);
        state.quota_max_cpu_millicores = Some(800_000);
        state.quota_max_memory_mb = Some(1_638_400);
        let override_quota = state.resolve_effective_quota();
        let override_caps =
            state.sharded_caps(override_quota, "sandbox", RuntimeBackend::Kubernetes);
        assert_eq!(override_caps.max_total, 200);
        assert_eq!(override_caps.max_sandbox, 200);
        assert_eq!(override_caps.max_cpu_millicores, 800_000);
        assert_eq!(override_caps.max_memory_mb, 1_638_400);
    }

    #[test]
    fn org_quota_state_derives_plan_defaults_and_falls_back_on_override_clear() {
        let mut state = base_org_state("regular");
        // Even if legacy global defaults are set higher/lower, active plan drives caps.
        state.default_max_environments = Some(10);
        state.default_max_sandbox = Some(50);
        state.default_max_cpu_millicores = Some(32_000);
        state.default_max_memory_mb = Some(65_536);

        // PAYG: 10 sandboxes, 80 vCPU, 160 GiB
        state.sub_status = Some("active".into());
        state.plan_key = Some("payg".into());
        state.plan_display_name = Some("Pay as you go".into());
        state.max_concurrent_sandboxes = Some(10);
        state.max_vcpu = Some(8);
        state.max_memory_gib = Some(16);
        let payg = state.resolve_effective_quota();
        assert_eq!(payg.max_concurrent_environments, 10);
        assert_eq!(payg.max_concurrent_sandbox, 10);
        assert_eq!(payg.max_cpu_millicores, 80_000);
        assert_eq!(payg.max_memory_mb, 163_840);

        // Even with raised/unlimited global defaults, PAYG stays derived from PAYG plan.
        state.default_max_cpu_millicores = Some(-1);
        state.default_max_memory_mb = Some(1_048_576);
        let payg_unchanged = state.resolve_effective_quota();
        assert_eq!(payg_unchanged.max_cpu_millicores, 80_000);
        assert_eq!(payg_unchanged.max_memory_mb, 163_840);

        // Explicit per-org override wins over PAYG plan.
        state.quota_max_environments = Some(25);
        state.quota_max_sandbox = Some(25);
        state.quota_max_cpu_millicores = Some(200_000);
        state.quota_max_memory_mb = Some(409_600);
        let overridden = state.resolve_effective_quota();
        assert_eq!(overridden.max_concurrent_sandbox, 25);
        assert_eq!(overridden.max_cpu_millicores, 200_000);
        assert_eq!(overridden.max_memory_mb, 409_600);

        // Clearing override falls back to PAYG plan-derived defaults.
        state.quota_max_environments = None;
        state.quota_max_sandbox = None;
        state.quota_max_cpu_millicores = None;
        state.quota_max_memory_mb = None;
        let restored = state.resolve_effective_quota();
        assert_eq!(restored.max_concurrent_sandbox, 10);
        assert_eq!(restored.max_cpu_millicores, 80_000);
        assert_eq!(restored.max_memory_mb, 163_840);

        // Upgrading to Pro updates effective quota automatically.
        state.plan_key = Some("pro".into());
        state.plan_display_name = Some("Pro".into());
        state.max_concurrent_sandboxes = Some(50);
        let pro = state.resolve_effective_quota();
        assert_eq!(pro.max_concurrent_sandbox, 50);
        assert_eq!(pro.max_cpu_millicores, 400_000);
        assert_eq!(pro.max_memory_mb, 819_200);

        // Upgrading to Ultra (None concurrent cap) gives unlimited.
        state.plan_key = Some("ultra".into());
        state.plan_display_name = Some("Ultra".into());
        state.max_concurrent_sandboxes = None;
        state.max_vcpu = Some(16);
        state.max_memory_gib = Some(32);
        let ultra = state.resolve_effective_quota();
        assert_eq!(ultra.max_concurrent_environments, -1);
        assert_eq!(ultra.max_concurrent_sandbox, -1);
        assert_eq!(ultra.max_cpu_millicores, -1);
        assert_eq!(ultra.max_memory_mb, -1);
    }

    #[test]
    fn org_quota_state_in_memory_credit_and_defaults_resolution() {
        let mut state = base_org_state("regular");
        assert!(state.evaluate_loaded_credit().is_err());

        state.allowance_remaining_nano_usd = 1_000;
        assert!(state.evaluate_loaded_credit().is_ok());

        state.allowance_remaining_nano_usd = 0;
        state.credit_balance_nano_eur = 500;
        assert!(state.evaluate_loaded_credit().is_ok());

        state.default_max_environments = Some(25);
        state.default_max_sandbox = Some(25);
        state.default_max_cpu_millicores = Some(64_000);
        state.default_max_memory_mb = Some(131_072);
        let resolved = state.resolve_effective_quota();
        assert_eq!(resolved.max_concurrent_environments, 25);
        assert_eq!(resolved.max_cpu_millicores, 64_000);

        let unlimited = base_org_state(UNLIMITED_RATE_CARD);
        assert!(unlimited.evaluate_loaded_credit().is_ok());
        assert_eq!(
            unlimited
                .resolve_effective_quota()
                .max_concurrent_environments,
            -1
        );

        let mut exempt = base_org_state("regular");
        exempt.billing_exempt = true;
        assert!(exempt.evaluate_loaded_credit().is_ok());
        assert_eq!(
            exempt.resolve_effective_quota().max_concurrent_environments,
            -1
        );
    }

    #[test]
    fn check_plan_status_enforces_active_plan_and_unmetered_bypasses() {
        use codewire_server_core::credit_enforcement::CreditEnforcement;

        let mut state = base_org_state("regular");
        state.slug = "acme".to_owned();

        // Missing plan (`sub_status == None`) is refused with plan_required + plan_state=none.
        let err = check_plan_status(
            "org-test",
            Some("user-test"),
            &state.as_plan_row(),
            CreditEnforcement::On,
        )
        .expect_err("unselected plan must be refused when credit enforcement is on");
        match &err {
            AppError::CodedWithMetadata {
                status,
                code,
                detail,
                metadata,
            } => {
                assert_eq!(*status, StatusCode::PAYMENT_REQUIRED);
                assert_eq!(*code, "plan_required");
                assert!(detail.contains("/acme/new/"), "{detail}");
                assert!(detail.contains("cw create --local"), "{detail}");
                assert_eq!(
                    metadata.get("organization_slug").map(String::as_str),
                    Some("acme")
                );
                assert_eq!(metadata.get("plan_state").map(String::as_str), Some("none"));
            }
            other => panic!("expected CodedWithMetadata, got {other:?}"),
        }

        // Inactive plan (`canceled`, `unpaid`, `incomplete`, `incomplete_expired`, `paused`)
        // is refused with plan_state=inactive.
        for status in [
            "canceled",
            "unpaid",
            "incomplete",
            "incomplete_expired",
            "paused",
        ] {
            state.sub_status = Some(status.to_owned());
            let err = check_plan_status(
                "org-test",
                Some("user-test"),
                &state.as_plan_row(),
                CreditEnforcement::On,
            )
            .expect_err("inactive plan must be refused");
            match &err {
                AppError::CodedWithMetadata { metadata, .. } => {
                    assert_eq!(
                        metadata.get("plan_state").map(String::as_str),
                        Some("inactive"),
                        "status={status}"
                    );
                }
                other => panic!("expected CodedWithMetadata for {status}, got {other:?}"),
            }
        }

        // Active / trialing / past_due plans are admitted.
        for status in ["active", "trialing", "past_due"] {
            state.sub_status = Some(status.to_owned());
            assert!(
                check_plan_status(
                    "org-test",
                    Some("user-test"),
                    &state.as_plan_row(),
                    CreditEnforcement::On
                )
                .is_ok(),
                "status={status} should be admitted"
            );
        }

        // CreditEnforcement::Off, rate_card='unlimited', and billing_exempt=true all bypass.
        state.sub_status = None;
        assert!(
            check_plan_status(
                "org-test",
                Some("user-test"),
                &state.as_plan_row(),
                CreditEnforcement::Off
            )
            .is_ok()
        );

        let mut unlimited = state.clone();
        unlimited.rate_card = UNLIMITED_RATE_CARD.to_owned();
        assert!(
            check_plan_status(
                "org-test",
                Some("user-test"),
                &unlimited.as_plan_row(),
                CreditEnforcement::On
            )
            .is_ok()
        );

        let mut exempt = state.clone();
        exempt.billing_exempt = true;
        assert!(
            check_plan_status(
                "org-test",
                Some("user-test"),
                &exempt.as_plan_row(),
                CreditEnforcement::On
            )
            .is_ok()
        );
    }

    #[test]
    fn plan_selection_url_uses_configured_origin_without_hardcoded_host() {
        assert_eq!(
            plan_selection_url("acme", Some("https://dev.example.test/")),
            "https://dev.example.test/acme/new/"
        );
        assert_eq!(plan_selection_url("acme", None), "/acme/new/");
        assert_eq!(plan_selection_url("acme", Some("   ")), "/acme/new/");
    }

    #[test]
    fn plan_admission_refusals_log_org_id_and_user_id_correlation() {
        use std::collections::BTreeMap;
        use std::sync::{Arc, Mutex};

        use codewire_server_core::credit_enforcement::CreditEnforcement;
        use tracing::field::{Field, Visit};
        use tracing_subscriber::layer::SubscriberExt as _;

        #[derive(Default)]
        struct FieldRecorder(BTreeMap<String, String>);

        impl Visit for FieldRecorder {
            fn record_str(&mut self, field: &Field, value: &str) {
                self.0.insert(field.name().to_owned(), value.to_owned());
            }

            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                self.0.insert(field.name().to_owned(), format!("{value:?}"));
            }
        }

        type CapturedEvents = Arc<Mutex<Vec<(tracing::Level, BTreeMap<String, String>)>>>;

        struct EventCapture(CapturedEvents);

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EventCapture {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let mut recorder = FieldRecorder::default();
                event.record(&mut recorder);
                self.0
                    .lock()
                    .unwrap()
                    .push((*event.metadata().level(), recorder.0));
            }
        }

        let captured = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(EventCapture(Arc::clone(&captured)));

        tracing::subscriber::with_default(subscriber, || {
            // 1. plan_required (plan_state = none)
            let none_state = base_org_state("regular");
            let err = check_plan_status(
                "org-corr-1",
                Some("user-corr-1"),
                &none_state.as_plan_row(),
                CreditEnforcement::On,
            )
            .expect_err("missing plan must refuse");
            assert_eq!(
                crate::create_failure_metrics::app_error_reason(&err),
                "plan_required"
            );

            // 2. plan_vm_size_exceeded
            let mut pro_state = base_org_state("regular");
            pro_state.sub_status = Some("active".into());
            pro_state.plan_key = Some("pro".into());
            pro_state.plan_display_name = Some("Pro".into());
            pro_state.max_concurrent_sandboxes = Some(10);
            pro_state.max_vcpu = Some(8);
            pro_state.max_memory_gib = Some(16);
            pro_state.max_disk_gib = Some(50);
            let err = check_plan_shape_limits(
                "org-corr-2",
                Some("user-corr-2"),
                &pro_state.as_plan_row(),
                16_000,
                16_384,
                50,
            )
            .expect_err("oversized VM must refuse");
            assert_eq!(
                crate::create_failure_metrics::app_error_reason(&err),
                "plan_vm_size_exceeded"
            );

            // 3. plan_sandbox_limit_reached
            let request = QuotaRequest {
                credit_enforcement: CreditEnforcement::On,
                quota: NO_QUOTA,
                env_type: "sandbox",
                backend: RuntimeBackend::Kubernetes,
                cpu_millicores: 2_000,
                memory_mb: 2_048,
                disk_gb: 20,
                user_id: Some("user-corr-3"),
            };
            let usage = OrgEnvironmentUsage {
                active_total: 10,
                active_sandbox: 10,
                total_cpu: 20_000,
                total_memory_mb: 20_480,
            };
            let err =
                evaluate_plan_enforcement("org-corr-3", &pro_state.as_plan_row(), usage, &request)
                    .expect_err("sandbox limit must refuse");
            assert_eq!(
                crate::create_failure_metrics::app_error_reason(&err),
                "plan_sandbox_limit_reached"
            );
        });

        let events = captured.lock().unwrap();
        assert_eq!(
            events.len(),
            3,
            "expected 3 WARN refusal events: {events:?}"
        );

        assert_eq!(events[0].0, tracing::Level::WARN);
        assert_eq!(
            events[0].1.get("org_id").map(String::as_str),
            Some("org-corr-1")
        );
        assert_eq!(
            events[0].1.get("user_id").map(String::as_str),
            Some("user-corr-1")
        );
        assert_eq!(
            events[0].1.get("reason").map(String::as_str),
            Some("plan_required")
        );
        assert_eq!(
            events[0].1.get("plan_state").map(String::as_str),
            Some("none")
        );

        assert_eq!(events[1].0, tracing::Level::WARN);
        assert_eq!(
            events[1].1.get("org_id").map(String::as_str),
            Some("org-corr-2")
        );
        assert_eq!(
            events[1].1.get("user_id").map(String::as_str),
            Some("user-corr-2")
        );
        assert_eq!(
            events[1].1.get("reason").map(String::as_str),
            Some("plan_vm_size_exceeded")
        );

        assert_eq!(events[2].0, tracing::Level::WARN);
        assert_eq!(
            events[2].1.get("org_id").map(String::as_str),
            Some("org-corr-3")
        );
        assert_eq!(
            events[2].1.get("user_id").map(String::as_str),
            Some("user-corr-3")
        );
        assert_eq!(
            events[2].1.get("reason").map(String::as_str),
            Some("plan_sandbox_limit_reached")
        );
    }

    #[test]
    fn select_initial_org_lock_mode_skips_doomed_sharded_bucket_for_small_caps() {
        // Host placement always takes Update.
        assert_eq!(
            select_initial_org_lock_mode(
                NO_QUOTA,
                true,
                "sandbox",
                RuntimeBackend::Host,
                2_000,
                4_096,
            ),
            OrgLockMode::Update
        );
        // Unlimited org without host placement takes Share.
        assert_eq!(
            select_initial_org_lock_mode(
                NO_QUOTA,
                false,
                "sandbox",
                RuntimeBackend::Kubernetes,
                2_000,
                4_096,
            ),
            OrgLockMode::Share
        );
        // Large finite quota where floor(cap / 8) >= demand takes ShardedBucket.
        let large_quota = OrgQuota {
            max_concurrent_environments: 16,
            max_concurrent_sandbox: 16,
            max_cpu_millicores: 32_000,
            max_memory_mb: 65_536,
        };
        assert_eq!(
            select_initial_org_lock_mode(
                large_quota,
                false,
                "sandbox",
                RuntimeBackend::Kubernetes,
                2_000,
                4_096,
            ),
            OrgLockMode::ShardedBucket
        );
        // Small finite concurrency cap (< 8) skips ShardedBucket and goes straight to Update.
        let small_count_quota = OrgQuota {
            max_concurrent_environments: 4,
            max_concurrent_sandbox: 4,
            max_cpu_millicores: 32_000,
            max_memory_mb: 65_536,
        };
        assert_eq!(
            select_initial_org_lock_mode(
                small_count_quota,
                false,
                "sandbox",
                RuntimeBackend::Kubernetes,
                2_000,
                4_096,
            ),
            OrgLockMode::Update
        );
        // Large count cap but tight CPU cap (floor(12_000 / 8) = 1_500 < 2_000) goes straight to Update.
        let tight_cpu_quota = OrgQuota {
            max_concurrent_environments: 16,
            max_concurrent_sandbox: 16,
            max_cpu_millicores: 12_000,
            max_memory_mb: 65_536,
        };
        assert_eq!(
            select_initial_org_lock_mode(
                tight_cpu_quota,
                false,
                "sandbox",
                RuntimeBackend::Kubernetes,
                2_000,
                4_096,
            ),
            OrgLockMode::Update
        );
    }
}
