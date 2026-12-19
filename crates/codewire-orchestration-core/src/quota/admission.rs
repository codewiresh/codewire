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
    let credit: Option<(String, i64, i64)> = sqlx::query_as(
        r#"SELECT o.rate_card,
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
        tracing::warn!(org_id, %error, "credit check: failed to read the balance");
        coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "credit_unavailable",
            "the organization's compute credit could not be checked; retry in a moment",
        )
    })?;
    let Some((rate_card, balance, allowance_remaining)) = credit else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        ));
    };
    if allowance_remaining > 0 {
        return Ok(());
    }
    evaluate_credit(&rate_card, balance)
}

#[derive(Debug, sqlx::FromRow)]
struct OrgPlanEnforcementRow {
    rate_card: String,
    slug: String,
    sub_status: Option<String>,
    plan_display_name: Option<String>,
    max_concurrent_sandboxes: Option<i32>,
    max_vcpu: Option<i32>,
    max_memory_gib: Option<i32>,
    max_disk_gib: Option<i32>,
}

fn check_plan_shape_limits(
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

fn check_plan_status(
    row: &OrgPlanEnforcementRow,
    credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
) -> Result<(), AppError> {
    if credit_enforcement.is_on()
        && matches!(
            row.sub_status.as_deref(),
            Some("canceled" | "unpaid" | "incomplete" | "incomplete_expired" | "paused")
        )
    {
        return Err(coded_owned(
            StatusCode::PAYMENT_REQUIRED,
            RefusalReason::PlanRequired.as_coded_str(),
            format!(
                "this organization's plan is not active; choose a plan at https://codewire.sh/{}/onboarding/plan (local sandboxes with cw create --local are always free)",
                row.slug
            ),
        ));
    }
    Ok(())
}

async fn load_org_plan_enforcement(
    transaction: &mut Transaction<'_, Postgres>,
    org_id: &str,
) -> Result<Option<OrgPlanEnforcementRow>, AppError> {
    sqlx::query_as(
        r#"SELECT o.rate_card,
                  o.slug,
                  os.status AS sub_status,
                  d.display_name AS plan_display_name,
                  d.max_concurrent_sandboxes,
                  d.max_vcpu,
                  d.max_memory_gib,
                  d.max_disk_gib
           FROM organizations o
           LEFT JOIN org_subscriptions os ON os.org_id = o.id
           LEFT JOIN billing_plan_definitions d ON d.plan_key = os.plan
           WHERE o.id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| quota_unavailable(org_id, &error))
}

/// Enforces monthly plan active status and per-sandbox VM shape limits
/// (`max_vcpu`, `max_memory_gib`, `max_disk_gib`) on in-place and restart
/// resizes (#6659). Unlimited rate-card organizations and non-cloud
/// (local/host) runtimes are never restricted.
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
    if row.rate_card == UNLIMITED_RATE_CARD {
        return Ok(());
    }
    check_plan_status(&row, credit_enforcement)?;
    check_plan_shape_limits(&row, cpu_millicores, memory_mb, disk_gb)
}

/// Row lock strength taken on `organizations` while admitting an environment
/// create. `Share` fences organization deletion and every admin/billing update
/// (`FOR UPDATE`) while allowing concurrent same-org creates to run in
/// parallel; `Update` serializes creates when an aggregate capacity or host
/// count must be checked atomically against the insert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrgLockMode {
    Share,
    Update,
}

/// Organization admission state loaded from `organizations`,
/// `environment_quotas`, `org_subscriptions`, and `billing_plan_definitions`
/// in one round trip.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OrgQuotaState {
    suspended: bool,
    cloud_waiting: bool,
    rate_card: String,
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
    dedicated_cpu: bool,
    systemd_environments_enabled: bool,
}

impl OrgQuotaState {
    fn as_plan_row(&self) -> OrgPlanEnforcementRow {
        OrgPlanEnforcementRow {
            rate_card: self.rate_card.clone(),
            slug: self.slug.clone(),
            sub_status: self.sub_status.clone(),
            plan_display_name: self.plan_display_name.clone(),
            max_concurrent_sandboxes: self.max_concurrent_sandboxes,
            max_vcpu: self.max_vcpu,
            max_memory_gib: self.max_memory_gib,
            max_disk_gib: self.max_disk_gib,
        }
    }

    /// Whether monthly plan enforcement imposes a finite concurrent-sandbox
    /// cap on `(env_type, backend)`.
    pub fn has_finite_plan_concurrency_limit(
        &self,
        env_type: &str,
        backend: crate::runtime::RuntimeBackend,
    ) -> bool {
        backend.platform_compute()
            && self.rate_card != UNLIMITED_RATE_CARD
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

    /// Whether the locked organization row's effective quota or plan state
    /// requires serializing concurrent creates with `organizations FOR UPDATE`.
    pub fn requires_exclusive_org_lock(
        &self,
        env_type: &str,
        backend: crate::runtime::RuntimeBackend,
    ) -> bool {
        if self.rate_card == UNLIMITED_RATE_CARD {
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
                  o.slug,
                  os.status AS sub_status,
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
                  o.dedicated_cpu,
                  o.systemd_environments_enabled
           FROM organizations o
           LEFT JOIN environment_quotas q ON q.org_id = o.id
           LEFT JOIN org_subscriptions os ON os.org_id = o.id
           LEFT JOIN billing_plan_definitions d ON d.plan_key = os.plan"#;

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
    if state.is_some() && lock_mode == OrgLockMode::Update {
        lock_org_quota_advisory_in(transaction, org_id).await?;
    }
    Ok(state)
}

/// Combined single-round-trip owner, organization, membership, and optional
/// generated-name advisory lock state loaded at the start of environment
/// create (`TX1`, #7140).
#[derive(Debug, Clone)]
pub struct CreateOwnersAdmission {
    pub user_active: bool,
    pub org_state: Option<OrgQuotaState>,
    pub member_locked: bool,
    pub candidate_name_locked: bool,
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
    dedicated_cpu: Option<bool>,
    systemd_environments_enabled: Option<bool>,
}

/// Acquires `users FOR SHARE` (via `codewire_platform_lock_owner`),
/// `organizations FOR SHARE OF o`, optional `org_members FOR SHARE`, and an
/// optional non-blocking generated-name advisory lock in one Postgres
/// round-trip while preserving the global `user -> organization -> org_members`
/// lock order via `AS MATERIALIZED` CTEs (#7140).
///
/// When `lock_mode` is [`OrgLockMode::Update`], follows up with the
/// per-organization quota admission advisory lock so subsequent usage counts
/// run on a fresh `READ COMMITTED` snapshot after serialization.
pub async fn lock_create_owners_and_quota_state_combined_in(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: &str,
    org_id: &str,
    lock_mode: OrgLockMode,
    lock_member: bool,
    candidate_generated_name: Option<&str>,
) -> Result<CreateOwnersAdmission, sqlx::Error> {
    let row: CombinedCreateAdmissionRow = sqlx::query_as(
        r#"WITH user_lock AS MATERIALIZED (
               SELECT public.codewire_platform_lock_owner('user', $2::text) AS active
           ),
           org_row AS MATERIALIZED (
               SELECT o.suspended_at IS NOT NULL AS suspended,
                      o.cloud_activated_at IS NULL AS cloud_waiting,
                      o.rate_card,
                      o.slug,
                      os.status AS sub_status,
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
                      o.dedicated_cpu,
                      o.systemd_environments_enabled
                 FROM organizations o
                 LEFT JOIN environment_quotas q ON q.org_id = o.id
                 LEFT JOIN org_subscriptions os ON os.org_id = o.id
                 LEFT JOIN billing_plan_definitions d ON d.plan_key = os.plan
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
               SELECT pg_advisory_xact_lock(
                          hashtextextended('org-quota-admission:' || $1, 0)
                      ) AS locked
                WHERE $5::boolean
                  AND EXISTS (SELECT 1 FROM org_row)
                  AND (NOT $3::boolean OR EXISTS (SELECT 1 FROM member_lock))
           )
           SELECT (SELECT active FROM user_lock) AS user_active,
                  (o.rate_card IS NOT NULL) AS org_found,
                  EXISTS (SELECT 1 FROM member_lock) AS member_locked,
                  CASE
                      WHEN $4::text IS NOT NULL AND o.rate_card IS NOT NULL
                           AND (NOT $3::boolean OR EXISTS (SELECT 1 FROM member_lock))
                           AND (NOT $5::boolean OR EXISTS (SELECT 1 FROM quota_lock))
                      THEN pg_try_advisory_xact_lock(
                          hashtextextended('environment-name:' || length($1)::text || ':' || $1 || ':' || $4, 0)
                      )
                      ELSE false
                  END AS candidate_name_locked,
                  o.suspended,
                  o.cloud_waiting,
                  o.rate_card,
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
                  o.dedicated_cpu,
                  o.systemd_environments_enabled
             FROM (SELECT 1) AS _one
             LEFT JOIN org_row o ON true
             LEFT JOIN quota_lock ON true"#,
    )
    .bind(org_id)
    .bind(user_id)
    .bind(lock_member)
    .bind(candidate_generated_name)
    .bind(lock_mode == OrgLockMode::Update)
    .fetch_one(&mut **transaction)
    .await?;

    let org_state = if row.org_found {
        Some(OrgQuotaState {
            suspended: row.suspended.unwrap_or(false),
            cloud_waiting: row.cloud_waiting.unwrap_or(false),
            rate_card: row.rate_card.unwrap_or_default(),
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
            dedicated_cpu: row.dedicated_cpu.unwrap_or(false),
            systemd_environments_enabled: row.systemd_environments_enabled.unwrap_or(false),
        })
    } else {
        None
    };

    Ok(CreateOwnersAdmission {
        user_active: row.user_active,
        org_state,
        member_locked: row.member_locked,
        candidate_name_locked: row.candidate_name_locked,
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
    row: &OrgPlanEnforcementRow,
    usage: OrgEnvironmentUsage,
    request: &QuotaRequest<'_>,
) -> Result<(), AppError> {
    if row.rate_card == UNLIMITED_RATE_CARD {
        return Ok(());
    }
    check_plan_status(row, request.credit_enforcement)?;
    check_plan_shape_limits(
        row,
        request.cpu_millicores,
        request.memory_mb,
        request.disk_gb,
    )?;
    if let Some(display_name) = row.plan_display_name.as_deref()
        && request.env_type == "sandbox"
        && let Some(limit) = row.max_concurrent_sandboxes
        && usage.active_sandbox >= i64::from(limit)
    {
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
    evaluate_plan_enforcement(&row, usage, request)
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
        Some(true) => Err(coded(
            StatusCode::FORBIDDEN,
            RefusalReason::OrganizationSuspended.as_coded_str(),
            "this organization is suspended; write to hello@codewire.sh if you think this is a mistake",
        )),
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
        Some(true) => Err(coded(
            StatusCode::FORBIDDEN,
            RefusalReason::OrgNotActivated.as_coded_str(),
            "this organization is waiting for cloud activation while we scale up capacity; local sandboxes stay free: cw create --local",
        )),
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
            return Err(coded(
                StatusCode::FORBIDDEN,
                RefusalReason::OrganizationSuspended.as_coded_str(),
                "this organization is suspended; write to hello@codewire.sh if you think this is a mistake",
            ));
        }
        if request.backend.platform_compute() && row.cloud_waiting {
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
        evaluate_plan_enforcement(&row.as_plan_row(), usage, &request)?;
    }
    // A host's compute is its owner's: it needs no credit (owner,
    // 2026-11-13, #3609) and no CPU or memory headroom, but still counts as
    // an environment (design §10 Q1). Skip the extra credit query when the
    // org is already confirmed on the Unlimited rate card.
    let needs_credit_check = request.backend.platform_compute()
        && request.credit_enforcement.is_on()
        && org_state.is_none_or(|row| row.rate_card != UNLIMITED_RATE_CARD);
    if needs_credit_check {
        check_credit_in(transaction, org_id).await?;
    }
    evaluate_quota(
        request.quota,
        usage,
        request.env_type,
        request.backend,
        request.cpu_millicores,
        request.memory_mb,
    )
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
            dedicated_cpu: false,
            systemd_environments_enabled: false,
        }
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
        plan_capped.max_concurrent_sandboxes = Some(10);
        plan_capped.quota_max_environments = Some(-1);
        plan_capped.quota_max_sandbox = Some(-1);
        plan_capped.quota_max_cpu_millicores = Some(-1);
        plan_capped.quota_max_memory_mb = Some(-1);
        assert!(plan_capped.requires_exclusive_org_lock("sandbox", RuntimeBackend::Kubernetes));
        assert!(!plan_capped.requires_exclusive_org_lock("sandbox", RuntimeBackend::Host));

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
}
