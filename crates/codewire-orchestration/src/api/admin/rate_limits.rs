//! Platform-admin inspection and management of global rate limits
//! (`rate_limit_settings`), per-user overrides (`rate_limit_overrides`), and
//! live active window counters (`rate_limit`) (#7540).
//!
//! Only limits in [`codewire_server_core::rate_limit::LIMITS`] may be changed;
//! fixed security caps outside `LIMITS` are never overridable. Every mutation
//! commits its `audit_logs` row in the same database transaction.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use codewire_server_core::{AppError, AppResult, ValidationIssue, rate_limit};
use sqlx::PgPool;
use time::{OffsetDateTime, PrimitiveDateTime};

pub const DEFAULT_ACTIVE_WINDOW_LIMIT: i32 = 100;
pub const MAX_ACTIVE_WINDOW_LIMIT: i32 = 500;
pub const MAX_USER_MATCHES: i64 = 25;
pub const MAX_ORG_MATCHES: i64 = 25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminGlobalRateLimit {
    pub name: String,
    pub key_prefix: String,
    pub window_secs: i64,
    pub default_max: i32,
    pub paid_default_max: Option<i32>,
    pub per_user: bool,
    pub per_org: bool,
    pub override_max: Option<i32>,
    pub updated_by: Option<String>,
    pub updated_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminUserRateLimitOverride {
    pub user_id: String,
    pub user_email: String,
    pub user_name: String,
    pub name: String,
    pub max_requests: i32,
    pub updated_by: String,
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminOrgRateLimitOverride {
    pub org_id: String,
    pub org_name: String,
    pub org_slug: String,
    pub name: String,
    pub max_requests: i32,
    pub updated_by: String,
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRateLimitUserMatch {
    pub user_id: String,
    pub email: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRateLimitOrgMatch {
    pub org_id: String,
    pub name: String,
    pub slug: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveCapSource {
    UserOverride,
    OrgOverride,
    GlobalSetting,
    PlanDefault,
    Unlimited,
    Default,
    Fixed,
    Unknown,
}

impl EffectiveCapSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserOverride => "user_override",
            Self::OrgOverride => "org_override",
            Self::GlobalSetting => "global_setting",
            Self::PlanDefault => "plan_default",
            Self::Unlimited => "unlimited",
            Self::Default => "default",
            Self::Fixed => "fixed",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminActiveRateLimitWindow {
    pub key: String,
    pub limit_name: String,
    pub subject: String,
    pub user_id: Option<String>,
    pub user_email: Option<String>,
    pub org_id: Option<String>,
    pub org_name: Option<String>,
    pub count: i32,
    pub effective_cap: Option<i32>,
    pub cap_source: EffectiveCapSource,
    pub window_secs: i64,
    pub resets_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRateLimitsOverview {
    pub global_limits: Vec<AdminGlobalRateLimit>,
    pub user_overrides: Vec<AdminUserRateLimitOverride>,
    pub org_overrides: Vec<AdminOrgRateLimitOverride>,
    pub active_windows: Vec<AdminActiveRateLimitWindow>,
    pub matching_users: Vec<AdminRateLimitUserMatch>,
    pub matching_orgs: Vec<AdminRateLimitOrgMatch>,
}

#[derive(Debug, sqlx::FromRow)]
struct GlobalSettingRow {
    name: String,
    max_requests: i32,
    updated_by: String,
    updated_at: PrimitiveDateTime,
}

#[derive(Debug, sqlx::FromRow)]
struct UserOverrideRow {
    user_id: String,
    user_email: String,
    user_name: String,
    name: String,
    max_requests: i32,
    updated_by: String,
    updated_at: PrimitiveDateTime,
}

#[derive(Debug, sqlx::FromRow)]
struct UserMatchRow {
    user_id: String,
    email: String,
    name: String,
}

#[derive(Debug, sqlx::FromRow)]
struct OrgOverrideRow {
    org_id: String,
    org_name: String,
    org_slug: String,
    name: String,
    max_requests: i32,
    updated_by: String,
    updated_at: PrimitiveDateTime,
}

#[derive(Debug, sqlx::FromRow)]
struct OrgMatchRow {
    org_id: String,
    name: String,
    slug: String,
}

#[derive(Debug, sqlx::FromRow)]
struct OrgNameRow {
    id: String,
    name: String,
}

#[derive(Debug, sqlx::FromRow)]
struct ActiveOrgOverridePairRow {
    org_id: String,
    name: String,
    max_requests: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct OrgPlanRow {
    org_id: String,
    billing_plan: String,
    billing_status: String,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: String,
    sub_plan: Option<String>,
    sub_status: Option<String>,
    plan_creates_per_minute: Option<i32>,
    plan_creates_per_hour: Option<i32>,
    plan_starts_per_minute: Option<i32>,
}

#[derive(Debug, sqlx::FromRow)]
struct RateLimitCounterRow {
    key: String,
    count: i32,
    last_request: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct UserEmailRow {
    id: String,
    email: String,
}

#[derive(Debug, sqlx::FromRow)]
struct ActiveOverridePairRow {
    user_id: String,
    name: String,
    max_requests: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct UserOrgPlanRow {
    user_id: String,
    billing_plan: String,
    billing_status: String,
    billing_exempt: bool,
    has_payment_method: bool,
    rate_card: String,
    sub_plan: Option<String>,
    sub_status: Option<String>,
    plan_creates_per_minute: Option<i32>,
    plan_creates_per_hour: Option<i32>,
    plan_starts_per_minute: Option<i32>,
}

#[derive(Debug, sqlx::FromRow)]
struct PlanDefaultsRow {
    plan_key: String,
    max_creates_per_minute: i32,
    max_creates_per_hour: i32,
    max_starts_per_minute: i32,
}

#[derive(Debug, Clone, Copy)]
enum UserSandboxPolicy {
    Unlimited,
    Plan {
        creates_per_minute: i32,
        creates_per_hour: i32,
        starts_per_minute: i32,
    },
    Free,
}

fn db_failure(action: &'static str) -> impl FnOnce(sqlx::Error) -> AppError {
    move |error| {
        tracing::error!(error = %error, action, "admin: rate limit query failed");
        AppError::InternalMsg(format!("failed to {action}").into())
    }
}

fn invalid(path: &'static str, message: &'static str) -> AppError {
    AppError::Validation {
        errors: vec![ValidationIssue {
            path: Cow::Borrowed(path),
            message: Cow::Borrowed(message),
        }],
    }
}

fn validate_configurable_limit(name: &str) -> AppResult<&'static rate_limit::Limit> {
    let trimmed = name.trim();
    rate_limit::configurable_limit(trimmed)
        .ok_or_else(|| invalid("/name", "must be a configurable rate limit in LIMITS"))
}

fn validate_per_user_limit(name: &str) -> AppResult<&'static rate_limit::Limit> {
    let limit = validate_configurable_limit(name)?;
    if !limit.per_user {
        return Err(invalid(
            "/name",
            "per-user overrides apply only to per-user rate limits",
        ));
    }
    Ok(limit)
}

fn validate_per_org_limit(name: &str) -> AppResult<&'static rate_limit::Limit> {
    let limit = validate_configurable_limit(name)?;
    if !limit.per_org {
        return Err(invalid(
            "/name",
            "per-organization overrides apply only to org-scoped rate limits",
        ));
    }
    Ok(limit)
}

fn validate_max_requests(max_requests: i32) -> AppResult<i32> {
    if max_requests < 0 {
        return Err(invalid("/max_requests", "must be 0 or greater"));
    }
    Ok(max_requests)
}

fn escape_like(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('%');
    for ch in value.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

async fn write_audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    action: &str,
    actor_user_id: &str,
    metadata: serde_json::Value,
) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), $1, $2, $3, 'warn')"#,
    )
    .bind(action)
    .bind(actor_user_id)
    .bind(metadata)
    .execute(&mut **transaction)
    .await
    .map_err(db_failure("record rate limit audit"))?;
    Ok(())
}

/// Returns every configurable limit in [`rate_limit::LIMITS`] with any global
/// setting, per-user overrides (filtered by `user_query`), per-org overrides
/// (filtered by `org_query`), matching users/orgs when searching, and live
/// active `rate_limit` windows.
pub async fn get_rate_limits_core(
    pool: &PgPool,
    user_query: &str,
    org_query: &str,
    active_window_limit: i32,
) -> AppResult<AdminRateLimitsOverview> {
    let query_trimmed = user_query.trim();
    let like_pattern = if query_trimmed.is_empty() {
        String::new()
    } else {
        escape_like(query_trimmed)
    };
    let org_query_trimmed = org_query.trim();
    let org_like_pattern = if org_query_trimmed.is_empty() {
        String::new()
    } else {
        escape_like(org_query_trimmed)
    };
    let window_limit = usize::try_from(if active_window_limit <= 0 {
        DEFAULT_ACTIVE_WINDOW_LIMIT
    } else {
        active_window_limit.min(MAX_ACTIVE_WINDOW_LIMIT)
    })
    .unwrap_or(100);

    let setting_rows: Vec<GlobalSettingRow> = sqlx::query_as(
        r#"SELECT name, max_requests, updated_by, updated_at
             FROM rate_limit_settings"#,
    )
    .fetch_all(pool)
    .await
    .map_err(db_failure("read global rate limit settings"))?;

    let settings_by_name: HashMap<&str, &GlobalSettingRow> = setting_rows
        .iter()
        .map(|row| (row.name.as_str(), row))
        .collect();

    let global_limits: Vec<AdminGlobalRateLimit> = rate_limit::LIMITS
        .iter()
        .map(|limit| {
            let setting = settings_by_name.get(limit.name).copied();
            AdminGlobalRateLimit {
                name: limit.name.to_owned(),
                key_prefix: limit.key_prefix.to_owned(),
                window_secs: limit.window_secs,
                default_max: limit.default_max,
                paid_default_max: limit.paid_default_max,
                per_user: limit.per_user,
                per_org: limit.per_org,
                override_max: setting.map(|row| row.max_requests),
                updated_by: setting.map(|row| row.updated_by.clone()),
                updated_at: setting.map(|row| row.updated_at.assume_utc()),
            }
        })
        .collect();

    let override_rows: Vec<UserOverrideRow> = sqlx::query_as(
        r#"SELECT o.user_id,
                  COALESCE(u.email, '') AS user_email,
                  COALESCE(u.name, '') AS user_name,
                  o.name,
                  o.max_requests,
                  o.updated_by,
                  o.updated_at
             FROM rate_limit_overrides o
             JOIN users u ON u.id = o.user_id
            WHERE ($1 = ''
                   OR u.email ILIKE $2 ESCAPE '\'
                   OR COALESCE(u.name, '') ILIKE $2 ESCAPE '\'
                   OR o.user_id = $1)
            ORDER BY u.email ASC, o.name ASC"#,
    )
    .bind(query_trimmed)
    .bind(&like_pattern)
    .fetch_all(pool)
    .await
    .map_err(db_failure("read per-user rate limit overrides"))?;

    let user_overrides: Vec<AdminUserRateLimitOverride> = override_rows
        .into_iter()
        .map(|row| AdminUserRateLimitOverride {
            user_id: row.user_id,
            user_email: row.user_email,
            user_name: row.user_name,
            name: row.name,
            max_requests: row.max_requests,
            updated_by: row.updated_by,
            updated_at: row.updated_at.assume_utc(),
        })
        .collect();

    let org_override_rows: Vec<OrgOverrideRow> = sqlx::query_as(
        r#"SELECT r.org_id,
                  o.name AS org_name,
                  o.slug AS org_slug,
                  r.name,
                  r.max_requests,
                  r.updated_by,
                  r.updated_at
             FROM org_rate_limit_overrides r
             JOIN organizations o ON o.id = r.org_id
            WHERE o.deletion_state = 'active'
              AND ($1 = ''
                   OR o.name ILIKE $2 ESCAPE '\'
                   OR o.slug ILIKE $2 ESCAPE '\'
                   OR r.org_id = $1)
            ORDER BY o.name ASC, r.name ASC"#,
    )
    .bind(org_query_trimmed)
    .bind(&org_like_pattern)
    .fetch_all(pool)
    .await
    .map_err(db_failure("read per-organization rate limit overrides"))?;

    let org_overrides: Vec<AdminOrgRateLimitOverride> = org_override_rows
        .into_iter()
        .map(|row| AdminOrgRateLimitOverride {
            org_id: row.org_id,
            org_name: row.org_name,
            org_slug: row.org_slug,
            name: row.name,
            max_requests: row.max_requests,
            updated_by: row.updated_by,
            updated_at: row.updated_at.assume_utc(),
        })
        .collect();

    let matching_users = if query_trimmed.is_empty() {
        Vec::new()
    } else {
        let rows: Vec<UserMatchRow> = sqlx::query_as(
            r#"SELECT id AS user_id, email, COALESCE(name, '') AS name
                 FROM users
                WHERE email ILIKE $1 ESCAPE '\'
                   OR COALESCE(name, '') ILIKE $1 ESCAPE '\'
                   OR id = $2
                ORDER BY email ASC
                LIMIT $3"#,
        )
        .bind(&like_pattern)
        .bind(query_trimmed)
        .bind(MAX_USER_MATCHES)
        .fetch_all(pool)
        .await
        .map_err(db_failure("search users for rate limit overrides"))?;
        rows.into_iter()
            .map(|row| AdminRateLimitUserMatch {
                user_id: row.user_id,
                email: row.email,
                name: row.name,
            })
            .collect()
    };

    let matching_orgs = if org_query_trimmed.is_empty() {
        Vec::new()
    } else {
        let rows: Vec<OrgMatchRow> = sqlx::query_as(
            r#"SELECT id AS org_id, name, slug
                 FROM organizations
                WHERE deletion_state = 'active'
                  AND (name ILIKE $1 ESCAPE '\'
                       OR slug ILIKE $1 ESCAPE '\'
                       OR id = $2)
                ORDER BY name ASC
                LIMIT $3"#,
        )
        .bind(&org_like_pattern)
        .bind(org_query_trimmed)
        .bind(MAX_ORG_MATCHES)
        .fetch_all(pool)
        .await
        .map_err(db_failure("search organizations for rate limit overrides"))?;
        rows.into_iter()
            .map(|row| AdminRateLimitOrgMatch {
                org_id: row.org_id,
                name: row.name,
                slug: row.slug,
            })
            .collect()
    };

    let active_windows = load_active_windows(pool, &settings_by_name, window_limit).await?;

    Ok(AdminRateLimitsOverview {
        global_limits,
        user_overrides,
        org_overrides,
        active_windows,
        matching_users,
        matching_orgs,
    })
}

async fn load_active_windows(
    pool: &PgPool,
    settings_by_name: &HashMap<&str, &GlobalSettingRow>,
    limit: usize,
) -> AppResult<Vec<AdminActiveRateLimitWindow>> {
    let now: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .map_err(db_failure("read database clock"))?;
    let now_ms = codewire_orchestration_core::time_util::unix_timestamp_millis(now);

    let counter_rows: Vec<RateLimitCounterRow> =
        sqlx::query_as("SELECT key, count, last_request FROM rate_limit")
            .fetch_all(pool)
            .await
            .map_err(db_failure("read active rate limit windows"))?;

    struct RawWindow {
        key: String,
        limit_name: String,
        subject: String,
        limit: Option<(&'static rate_limit::Limit, bool)>,
        count: i32,
        window_secs: i64,
        resets_at: OffsetDateTime,
    }

    let mut raw_windows = Vec::new();
    let mut per_user_ids = HashSet::new();
    let mut per_org_ids = HashSet::new();

    for row in counter_rows {
        let (prefix, subject) = row.key.split_once(':').unwrap_or((&row.key, ""));
        let matched = rate_limit::limit_by_key_prefix(prefix);
        let window_secs = matched.map_or(60, |(def, _)| def.window_secs);
        let window_ms = window_secs.saturating_mul(1_000);
        let resets_at_ms = row.last_request.saturating_add(window_ms);
        if resets_at_ms <= now_ms {
            continue;
        }
        let resets_at =
            codewire_orchestration_core::time_util::from_unix_timestamp_millis(resets_at_ms)
                .unwrap_or(now);
        if let Some((def, _)) = matched {
            if def.per_org
                && let Some(oid) = subject.strip_prefix(rate_limit::ORG_SUBJECT_PREFIX)
                && !oid.is_empty()
            {
                per_org_ids.insert(oid.to_owned());
            } else if def.per_user && !subject.is_empty() {
                per_user_ids.insert(subject.to_owned());
            }
        }
        raw_windows.push(RawWindow {
            limit_name: matched.map_or_else(|| prefix.to_owned(), |(def, _)| def.name.to_owned()),
            subject: subject.to_owned(),
            key: row.key,
            limit: matched,
            count: row.count,
            window_secs,
            resets_at,
        });
    }

    if raw_windows.is_empty() {
        return Ok(Vec::new());
    }

    let user_ids: Vec<String> = per_user_ids.into_iter().collect();
    let (emails_by_id, overrides_by_user_limit, policies_by_user) = if user_ids.is_empty() {
        (HashMap::new(), HashMap::new(), HashMap::new())
    } else {
        let email_rows: Vec<UserEmailRow> =
            sqlx::query_as("SELECT id, email FROM users WHERE id = ANY($1)")
                .bind(&user_ids)
                .fetch_all(pool)
                .await
                .map_err(db_failure("resolve users for active rate limit windows"))?;
        let emails: HashMap<String, String> =
            email_rows.into_iter().map(|r| (r.id, r.email)).collect();

        let override_rows: Vec<ActiveOverridePairRow> = sqlx::query_as(
            "SELECT user_id, name, max_requests \
               FROM rate_limit_overrides \
              WHERE user_id = ANY($1)",
        )
        .bind(&user_ids)
        .fetch_all(pool)
        .await
        .map_err(db_failure(
            "read user overrides for active rate limit windows",
        ))?;
        let overrides: HashMap<(String, String), i32> = override_rows
            .into_iter()
            .map(|r| ((r.user_id, r.name), r.max_requests))
            .collect();

        let policies = load_user_sandbox_policies(pool, &user_ids).await?;
        (emails, overrides, policies)
    };

    let org_ids: Vec<String> = per_org_ids.into_iter().collect();
    let (org_names_by_id, overrides_by_org_limit, policies_by_org) = if org_ids.is_empty() {
        (HashMap::new(), HashMap::new(), HashMap::new())
    } else {
        let name_rows: Vec<OrgNameRow> =
            sqlx::query_as("SELECT id, name FROM organizations WHERE id = ANY($1)")
                .bind(&org_ids)
                .fetch_all(pool)
                .await
                .map_err(db_failure(
                    "resolve organizations for active rate limit windows",
                ))?;
        let names: HashMap<String, String> =
            name_rows.into_iter().map(|r| (r.id, r.name)).collect();

        let override_rows: Vec<ActiveOrgOverridePairRow> = sqlx::query_as(
            "SELECT org_id, name, max_requests \
               FROM org_rate_limit_overrides \
              WHERE org_id = ANY($1)",
        )
        .bind(&org_ids)
        .fetch_all(pool)
        .await
        .map_err(db_failure(
            "read org overrides for active rate limit windows",
        ))?;
        let overrides: HashMap<(String, String), i32> = override_rows
            .into_iter()
            .map(|r| ((r.org_id, r.name), r.max_requests))
            .collect();

        let policies = load_org_sandbox_policies(pool, &org_ids).await?;
        (names, overrides, policies)
    };

    let mut windows: Vec<AdminActiveRateLimitWindow> = raw_windows
        .into_iter()
        .map(|raw| {
            let org_id = raw
                .limit
                .is_some_and(|(def, _)| def.per_org)
                .then(|| raw.subject.strip_prefix(rate_limit::ORG_SUBJECT_PREFIX))
                .flatten()
                .filter(|id| !id.is_empty())
                .map(str::to_owned);
            let org_name = org_id
                .as_ref()
                .and_then(|id| org_names_by_id.get(id).cloned());
            let is_per_user = org_id.is_none() && raw.limit.is_some_and(|(def, _)| def.per_user);
            let user_id = (is_per_user && !raw.subject.is_empty()).then(|| raw.subject.clone());
            let user_email = user_id
                .as_ref()
                .and_then(|id| emails_by_id.get(id).cloned());
            let (effective_cap, cap_source) = if let Some(oid) = org_id.as_deref() {
                resolve_active_org_cap(raw.limit, oid, &overrides_by_org_limit, &policies_by_org)
            } else {
                resolve_active_cap(
                    raw.limit,
                    user_id.as_deref(),
                    settings_by_name,
                    &overrides_by_user_limit,
                    &policies_by_user,
                )
            };
            AdminActiveRateLimitWindow {
                key: raw.key,
                limit_name: raw.limit_name,
                subject: raw.subject,
                user_id,
                user_email,
                org_id,
                org_name,
                count: raw.count,
                effective_cap,
                cap_source,
                window_secs: raw.window_secs,
                resets_at: raw.resets_at,
            }
        })
        .collect();

    windows.sort_by(compare_active_windows);
    windows.truncate(limit);
    Ok(windows)
}

async fn load_user_sandbox_policies(
    pool: &PgPool,
    user_ids: &[String],
) -> AppResult<HashMap<String, UserSandboxPolicy>> {
    let plan_rows: Vec<PlanDefaultsRow> = sqlx::query_as(
        "SELECT plan_key, max_creates_per_minute, max_creates_per_hour, max_starts_per_minute \
           FROM billing_plan_definitions",
    )
    .fetch_all(pool)
    .await
    .map_err(db_failure("read billing plan defaults"))?;
    let plan_map: HashMap<&str, &PlanDefaultsRow> = plan_rows
        .iter()
        .map(|row| (row.plan_key.as_str(), row))
        .collect();
    let payg = plan_map.get("payg").copied();
    let ultra = plan_map.get("ultra").copied();

    let rows: Vec<UserOrgPlanRow> = sqlx::query_as(
        r#"SELECT m.user_id,
                  o.billing_plan,
                  o.billing_status,
                  o.billing_exempt,
                  o.has_payment_method,
                  o.rate_card,
                  sub.plan AS sub_plan,
                  sub.status AS sub_status,
                  d.max_creates_per_minute AS plan_creates_per_minute,
                  d.max_creates_per_hour AS plan_creates_per_hour,
                  d.max_starts_per_minute AS plan_starts_per_minute
             FROM org_members m
             JOIN organizations o ON o.id = m.org_id AND o.deletion_state = 'active'
             LEFT JOIN LATERAL (
                 SELECT plan, status
                   FROM org_subscriptions
                  WHERE org_id = o.id
                  ORDER BY updated_at DESC
                  LIMIT 1
             ) sub ON true
             LEFT JOIN billing_plan_definitions d
               ON d.plan_key = COALESCE(sub.plan, o.billing_plan)
            WHERE m.user_id = ANY($1)"#,
    )
    .bind(user_ids)
    .fetch_all(pool)
    .await
    .map_err(db_failure(
        "resolve organization plans for active rate limits",
    ))?;

    let mut by_user: HashMap<String, UserSandboxPolicy> = HashMap::new();
    for row in rows {
        let candidate = classify_org_policy(&row, payg, ultra);
        by_user
            .entry(row.user_id)
            .and_modify(|existing| *existing = higher_sandbox_policy(*existing, candidate))
            .or_insert(candidate);
    }
    Ok(by_user)
}

async fn load_org_sandbox_policies(
    pool: &PgPool,
    org_ids: &[String],
) -> AppResult<HashMap<String, UserSandboxPolicy>> {
    let plan_rows: Vec<PlanDefaultsRow> = sqlx::query_as(
        "SELECT plan_key, max_creates_per_minute, max_creates_per_hour, max_starts_per_minute \
           FROM billing_plan_definitions",
    )
    .fetch_all(pool)
    .await
    .map_err(db_failure("read billing plan defaults"))?;
    let plan_map: HashMap<&str, &PlanDefaultsRow> = plan_rows
        .iter()
        .map(|row| (row.plan_key.as_str(), row))
        .collect();
    let payg = plan_map.get("payg").copied();
    let ultra = plan_map.get("ultra").copied();

    let rows: Vec<OrgPlanRow> = sqlx::query_as(
        r#"SELECT o.id AS org_id,
                  o.billing_plan,
                  o.billing_status,
                  o.billing_exempt,
                  o.has_payment_method,
                  o.rate_card,
                  sub.plan AS sub_plan,
                  sub.status AS sub_status,
                  d.max_creates_per_minute AS plan_creates_per_minute,
                  d.max_creates_per_hour AS plan_creates_per_hour,
                  d.max_starts_per_minute AS plan_starts_per_minute
             FROM organizations o
             LEFT JOIN LATERAL (
                 SELECT plan, status
                   FROM org_subscriptions
                  WHERE org_id = o.id
                  ORDER BY updated_at DESC
                  LIMIT 1
             ) sub ON true
             LEFT JOIN billing_plan_definitions d
               ON d.plan_key = COALESCE(sub.plan, o.billing_plan)
            WHERE o.id = ANY($1) AND o.deletion_state = 'active'"#,
    )
    .bind(org_ids)
    .fetch_all(pool)
    .await
    .map_err(db_failure(
        "resolve organization plans for active org rate limits",
    ))?;

    let mut by_org: HashMap<String, UserSandboxPolicy> = HashMap::new();
    for row in rows {
        let user_row = UserOrgPlanRow {
            user_id: String::new(),
            billing_plan: row.billing_plan,
            billing_status: row.billing_status,
            billing_exempt: row.billing_exempt,
            has_payment_method: row.has_payment_method,
            rate_card: row.rate_card,
            sub_plan: row.sub_plan,
            sub_status: row.sub_status,
            plan_creates_per_minute: row.plan_creates_per_minute,
            plan_creates_per_hour: row.plan_creates_per_hour,
            plan_starts_per_minute: row.plan_starts_per_minute,
        };
        by_org.insert(row.org_id, classify_org_policy(&user_row, payg, ultra));
    }
    Ok(by_org)
}

fn resolve_active_org_cap(
    matched: Option<(&'static rate_limit::Limit, bool)>,
    org_id: &str,
    overrides_by_org_limit: &HashMap<(String, String), i32>,
    policies_by_org: &HashMap<String, UserSandboxPolicy>,
) -> (Option<i32>, EffectiveCapSource) {
    let Some((limit, is_configurable)) = matched else {
        return (None, EffectiveCapSource::Unknown);
    };
    if !is_configurable {
        return (Some(limit.default_max), EffectiveCapSource::Fixed);
    }
    if let Some(&override_max) =
        overrides_by_org_limit.get(&(org_id.to_owned(), limit.name.to_owned()))
    {
        return (Some(override_max), EffectiveCapSource::OrgOverride);
    }
    if matches!(
        limit.name,
        "sandbox_create" | "sandbox_create_hourly" | "sandbox_start"
    ) && let Some(policy) = policies_by_org.get(org_id)
    {
        match *policy {
            UserSandboxPolicy::Unlimited => return (None, EffectiveCapSource::Unlimited),
            UserSandboxPolicy::Plan {
                creates_per_minute,
                creates_per_hour,
                starts_per_minute,
            } => {
                let cap = match limit.name {
                    "sandbox_create" => creates_per_minute,
                    "sandbox_create_hourly" => creates_per_hour,
                    _ => starts_per_minute,
                };
                return (Some(cap), EffectiveCapSource::PlanDefault);
            }
            UserSandboxPolicy::Free => {}
        }
    }
    (Some(limit.default_max), EffectiveCapSource::Default)
}

fn classify_org_policy(
    row: &UserOrgPlanRow,
    payg: Option<&PlanDefaultsRow>,
    ultra: Option<&PlanDefaultsRow>,
) -> UserSandboxPolicy {
    if row.rate_card.trim() == "unlimited" {
        return UserSandboxPolicy::Unlimited;
    }
    if row.billing_exempt {
        return UserSandboxPolicy::Plan {
            creates_per_minute: ultra.map_or(720, |p| p.max_creates_per_minute),
            creates_per_hour: ultra.map_or(15_000, |p| p.max_creates_per_hour),
            starts_per_minute: ultra.map_or(720, |p| p.max_starts_per_minute),
        };
    }
    let effective_plan = row
        .sub_plan
        .as_deref()
        .unwrap_or(row.billing_plan.as_str())
        .trim();
    let effective_status = row
        .sub_status
        .as_deref()
        .unwrap_or(row.billing_status.as_str())
        .trim();
    let active_paid_plan = matches!(effective_plan, "payg" | "pro" | "max" | "ultra")
        && matches!(effective_status, "active" | "trialing" | "past_due");
    if active_paid_plan
        && let (Some(cm), Some(ch), Some(sm)) = (
            row.plan_creates_per_minute,
            row.plan_creates_per_hour,
            row.plan_starts_per_minute,
        )
    {
        return UserSandboxPolicy::Plan {
            creates_per_minute: cm,
            creates_per_hour: ch,
            starts_per_minute: sm,
        };
    }
    if row.has_payment_method {
        return UserSandboxPolicy::Plan {
            creates_per_minute: payg.map_or(20, |p| p.max_creates_per_minute),
            creates_per_hour: payg.map_or(200, |p| p.max_creates_per_hour),
            starts_per_minute: payg.map_or(20, |p| p.max_starts_per_minute),
        };
    }
    UserSandboxPolicy::Free
}

fn higher_sandbox_policy(a: UserSandboxPolicy, b: UserSandboxPolicy) -> UserSandboxPolicy {
    match (a, b) {
        (UserSandboxPolicy::Unlimited, _) | (_, UserSandboxPolicy::Unlimited) => {
            UserSandboxPolicy::Unlimited
        }
        (
            UserSandboxPolicy::Plan {
                creates_per_minute: a1,
                creates_per_hour: a2,
                starts_per_minute: a3,
            },
            UserSandboxPolicy::Plan {
                creates_per_minute: b1,
                creates_per_hour: b2,
                starts_per_minute: b3,
            },
        ) => UserSandboxPolicy::Plan {
            creates_per_minute: a1.max(b1),
            creates_per_hour: a2.max(b2),
            starts_per_minute: a3.max(b3),
        },
        (p @ UserSandboxPolicy::Plan { .. }, UserSandboxPolicy::Free)
        | (UserSandboxPolicy::Free, p @ UserSandboxPolicy::Plan { .. }) => p,
        (UserSandboxPolicy::Free, UserSandboxPolicy::Free) => UserSandboxPolicy::Free,
    }
}

fn resolve_active_cap(
    matched: Option<(&'static rate_limit::Limit, bool)>,
    user_id: Option<&str>,
    settings_by_name: &HashMap<&str, &GlobalSettingRow>,
    overrides_by_user_limit: &HashMap<(String, String), i32>,
    policies_by_user: &HashMap<String, UserSandboxPolicy>,
) -> (Option<i32>, EffectiveCapSource) {
    let Some((limit, is_configurable)) = matched else {
        return (None, EffectiveCapSource::Unknown);
    };
    if !is_configurable {
        return (Some(limit.default_max), EffectiveCapSource::Fixed);
    }
    if limit.per_user
        && let Some(uid) = user_id
        && let Some(&override_max) =
            overrides_by_user_limit.get(&(uid.to_owned(), limit.name.to_owned()))
    {
        return (Some(override_max), EffectiveCapSource::UserOverride);
    }
    if let Some(setting) = settings_by_name.get(limit.name) {
        return (
            Some(setting.max_requests),
            EffectiveCapSource::GlobalSetting,
        );
    }
    if matches!(
        limit.name,
        "sandbox_create" | "sandbox_create_hourly" | "sandbox_start"
    ) && let Some(uid) = user_id
        && let Some(policy) = policies_by_user.get(uid)
    {
        match *policy {
            UserSandboxPolicy::Unlimited => return (None, EffectiveCapSource::Unlimited),
            UserSandboxPolicy::Plan {
                creates_per_minute,
                creates_per_hour,
                starts_per_minute,
            } => {
                let cap = match limit.name {
                    "sandbox_create" => creates_per_minute,
                    "sandbox_create_hourly" => creates_per_hour,
                    _ => starts_per_minute,
                };
                return (Some(cap), EffectiveCapSource::PlanDefault);
            }
            UserSandboxPolicy::Free => {}
        }
    }
    (Some(limit.default_max), EffectiveCapSource::Default)
}

fn compare_active_windows(
    a: &AdminActiveRateLimitWindow,
    b: &AdminActiveRateLimitWindow,
) -> Ordering {
    let util = |w: &AdminActiveRateLimitWindow| -> f64 {
        match w.effective_cap {
            Some(0) => {
                if w.count > 0 {
                    f64::INFINITY
                } else {
                    0.0
                }
            }
            Some(cap) if cap > 0 => f64::from(w.count) / f64::from(cap),
            _ => -1.0,
        }
    };
    util(b)
        .total_cmp(&util(a))
        .then_with(|| b.count.cmp(&a.count))
        .then_with(|| a.resets_at.cmp(&b.resets_at))
        .then_with(|| a.key.cmp(&b.key))
}

/// Sets or replaces a global `rate_limit_settings` override for one limit in
/// [`rate_limit::LIMITS`] and writes an `admin.rate_limit.global_set` audit row.
pub async fn set_global_rate_limit_core(
    pool: &PgPool,
    actor_user_id: &str,
    name: &str,
    max_requests: i32,
) -> AppResult<AdminGlobalRateLimit> {
    let limit = validate_configurable_limit(name)?;
    let max_requests = validate_max_requests(max_requests)?;

    let mut transaction = pool
        .begin()
        .await
        .map_err(db_failure("start global rate limit update"))?;

    let previous: Option<i32> = sqlx::query_scalar(
        "SELECT max_requests FROM rate_limit_settings WHERE name = $1 FOR UPDATE",
    )
    .bind(limit.name)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(db_failure("read previous global rate limit"))?;

    let saved: GlobalSettingRow = sqlx::query_as(
        r#"INSERT INTO rate_limit_settings (name, max_requests, updated_by, updated_at)
           VALUES ($1, $2, $3, NOW() AT TIME ZONE 'UTC')
           ON CONFLICT (name) DO UPDATE
              SET max_requests = EXCLUDED.max_requests,
                  updated_by = EXCLUDED.updated_by,
                  updated_at = NOW() AT TIME ZONE 'UTC'
           RETURNING name, max_requests, updated_by, updated_at"#,
    )
    .bind(limit.name)
    .bind(max_requests)
    .bind(actor_user_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(db_failure("save global rate limit"))?;

    write_audit(
        &mut transaction,
        "admin.rate_limit.global_set",
        actor_user_id,
        serde_json::json!({
            "limit_name": limit.name,
            "previous_max_requests": previous,
            "max_requests": saved.max_requests,
        }),
    )
    .await?;

    transaction
        .commit()
        .await
        .map_err(db_failure("commit global rate limit update"))?;
    codewire_server_core::hot_cache::invalidate_global_rate_limit_overrides().await;

    Ok(AdminGlobalRateLimit {
        name: limit.name.to_owned(),
        key_prefix: limit.key_prefix.to_owned(),
        window_secs: limit.window_secs,
        default_max: limit.default_max,
        paid_default_max: limit.paid_default_max,
        per_user: limit.per_user,
        per_org: limit.per_org,
        override_max: Some(saved.max_requests),
        updated_by: Some(saved.updated_by),
        updated_at: Some(saved.updated_at.assume_utc()),
    })
}

/// Removes a global `rate_limit_settings` override for one limit in
/// [`rate_limit::LIMITS`]. Writes an `admin.rate_limit.global_clear` audit row
/// only when a stored override existed.
pub async fn clear_global_rate_limit_core(
    pool: &PgPool,
    actor_user_id: &str,
    name: &str,
) -> AppResult<bool> {
    let limit = validate_configurable_limit(name)?;

    let mut transaction = pool
        .begin()
        .await
        .map_err(db_failure("start global rate limit clear"))?;

    let removed: Option<i32> = sqlx::query_scalar(
        "DELETE FROM rate_limit_settings WHERE name = $1 RETURNING max_requests",
    )
    .bind(limit.name)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(db_failure("delete global rate limit"))?;

    let Some(previous) = removed else {
        return Ok(false);
    };

    write_audit(
        &mut transaction,
        "admin.rate_limit.global_clear",
        actor_user_id,
        serde_json::json!({
            "limit_name": limit.name,
            "previous_max_requests": previous,
        }),
    )
    .await?;

    transaction
        .commit()
        .await
        .map_err(db_failure("commit global rate limit clear"))?;
    codewire_server_core::hot_cache::invalidate_global_rate_limit_overrides().await;

    Ok(true)
}

/// Sets or replaces a per-user `rate_limit_overrides` row for one per-user
/// limit in [`rate_limit::LIMITS`] and writes an
/// `admin.rate_limit.override_set` audit row.
pub async fn set_user_rate_limit_override_core(
    pool: &PgPool,
    actor_user_id: &str,
    user_id: &str,
    name: &str,
    max_requests: i32,
) -> AppResult<AdminUserRateLimitOverride> {
    let user_id = user_id.trim();
    if user_id.is_empty() {
        return Err(invalid("/user_id", "must not be empty"));
    }
    let limit = validate_per_user_limit(name)?;
    let max_requests = validate_max_requests(max_requests)?;

    let mut transaction = pool
        .begin()
        .await
        .map_err(db_failure("start user rate limit override update"))?;

    let target: Option<UserMatchRow> = sqlx::query_as(
        "SELECT id AS user_id, email, COALESCE(name, '') AS name FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(db_failure("look up user for rate limit override"))?;

    let Some(target) = target else {
        return Err(AppError::NotFound("user not found".into()));
    };

    let previous: Option<i32> = sqlx::query_scalar(
        "SELECT max_requests FROM rate_limit_overrides \
          WHERE user_id = $1 AND name = $2 FOR UPDATE",
    )
    .bind(user_id)
    .bind(limit.name)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(db_failure("read previous user rate limit override"))?;

    let saved: GlobalSettingRow = sqlx::query_as(
        r#"INSERT INTO rate_limit_overrides (user_id, name, max_requests, updated_by, updated_at)
           VALUES ($1, $2, $3, $4, NOW() AT TIME ZONE 'UTC')
           ON CONFLICT (user_id, name) DO UPDATE
              SET max_requests = EXCLUDED.max_requests,
                  updated_by = EXCLUDED.updated_by,
                  updated_at = NOW() AT TIME ZONE 'UTC'
           RETURNING name, max_requests, updated_by, updated_at"#,
    )
    .bind(user_id)
    .bind(limit.name)
    .bind(max_requests)
    .bind(actor_user_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(db_failure("save user rate limit override"))?;

    write_audit(
        &mut transaction,
        "admin.rate_limit.override_set",
        actor_user_id,
        serde_json::json!({
            "target_user_id": user_id,
            "limit_name": limit.name,
            "previous_max_requests": previous,
            "max_requests": saved.max_requests,
        }),
    )
    .await?;

    transaction
        .commit()
        .await
        .map_err(db_failure("commit user rate limit override update"))?;
    codewire_server_core::hot_cache::invalidate_user_rate_limit_overrides(user_id).await;

    Ok(AdminUserRateLimitOverride {
        user_id: target.user_id,
        user_email: target.email,
        user_name: target.name,
        name: saved.name,
        max_requests: saved.max_requests,
        updated_by: saved.updated_by,
        updated_at: saved.updated_at.assume_utc(),
    })
}

/// Removes a per-user `rate_limit_overrides` row. Writes an
/// `admin.rate_limit.override_clear` audit row only when a stored override
/// existed.
pub async fn clear_user_rate_limit_override_core(
    pool: &PgPool,
    actor_user_id: &str,
    user_id: &str,
    name: &str,
) -> AppResult<bool> {
    let user_id = user_id.trim();
    if user_id.is_empty() {
        return Err(invalid("/user_id", "must not be empty"));
    }
    let limit = validate_per_user_limit(name)?;

    let mut transaction = pool
        .begin()
        .await
        .map_err(db_failure("start user rate limit override clear"))?;

    let removed: Option<i32> = sqlx::query_scalar(
        "DELETE FROM rate_limit_overrides \
          WHERE user_id = $1 AND name = $2 \
      RETURNING max_requests",
    )
    .bind(user_id)
    .bind(limit.name)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(db_failure("delete user rate limit override"))?;

    let Some(previous) = removed else {
        return Ok(false);
    };

    write_audit(
        &mut transaction,
        "admin.rate_limit.override_clear",
        actor_user_id,
        serde_json::json!({
            "target_user_id": user_id,
            "limit_name": limit.name,
            "previous_max_requests": previous,
        }),
    )
    .await?;

    transaction
        .commit()
        .await
        .map_err(db_failure("commit user rate limit override clear"))?;
    codewire_server_core::hot_cache::invalidate_user_rate_limit_overrides(user_id).await;

    Ok(true)
}

/// Sets or replaces a per-organization `org_rate_limit_overrides` row for one
/// org-scoped limit in [`rate_limit::LIMITS`] and writes an
/// `admin.rate_limit.org_override_set` audit row.
pub async fn set_org_rate_limit_override_core(
    pool: &PgPool,
    actor_user_id: &str,
    org_id: &str,
    name: &str,
    max_requests: i32,
) -> AppResult<AdminOrgRateLimitOverride> {
    let org_id = org_id.trim();
    if org_id.is_empty() {
        return Err(invalid("/org_id", "must not be empty"));
    }
    let limit = validate_per_org_limit(name)?;
    let max_requests = validate_max_requests(max_requests)?;

    let mut transaction = pool
        .begin()
        .await
        .map_err(db_failure("start org rate limit override update"))?;

    let target: Option<OrgMatchRow> = sqlx::query_as(
        "SELECT id AS org_id, name, slug FROM organizations \
          WHERE id = $1 AND deletion_state = 'active'",
    )
    .bind(org_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(db_failure("look up organization for rate limit override"))?;

    let Some(target) = target else {
        return Err(AppError::NotFound("organization not found".into()));
    };

    let previous: Option<i32> = sqlx::query_scalar(
        "SELECT max_requests FROM org_rate_limit_overrides \
          WHERE org_id = $1 AND name = $2 FOR UPDATE",
    )
    .bind(org_id)
    .bind(limit.name)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(db_failure("read previous org rate limit override"))?;

    let saved: GlobalSettingRow = sqlx::query_as(
        r#"INSERT INTO org_rate_limit_overrides (org_id, name, max_requests, updated_by, updated_at)
           VALUES ($1, $2, $3, $4, NOW() AT TIME ZONE 'UTC')
           ON CONFLICT (org_id, name) DO UPDATE
              SET max_requests = EXCLUDED.max_requests,
                  updated_by = EXCLUDED.updated_by,
                  updated_at = NOW() AT TIME ZONE 'UTC'
           RETURNING name, max_requests, updated_by, updated_at"#,
    )
    .bind(org_id)
    .bind(limit.name)
    .bind(max_requests)
    .bind(actor_user_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(db_failure("save org rate limit override"))?;

    write_audit(
        &mut transaction,
        "admin.rate_limit.org_override_set",
        actor_user_id,
        serde_json::json!({
            "target_org_id": org_id,
            "limit_name": limit.name,
            "previous_max_requests": previous,
            "max_requests": saved.max_requests,
        }),
    )
    .await?;

    transaction
        .commit()
        .await
        .map_err(db_failure("commit org rate limit override update"))?;
    codewire_server_core::hot_cache::invalidate_org_entitlements(org_id).await;

    Ok(AdminOrgRateLimitOverride {
        org_id: target.org_id,
        org_name: target.name,
        org_slug: target.slug,
        name: saved.name,
        max_requests: saved.max_requests,
        updated_by: saved.updated_by,
        updated_at: saved.updated_at.assume_utc(),
    })
}

/// Removes a per-organization `org_rate_limit_overrides` row. Writes an
/// `admin.rate_limit.org_override_clear` audit row only when a stored override
/// existed.
pub async fn clear_org_rate_limit_override_core(
    pool: &PgPool,
    actor_user_id: &str,
    org_id: &str,
    name: &str,
) -> AppResult<bool> {
    let org_id = org_id.trim();
    if org_id.is_empty() {
        return Err(invalid("/org_id", "must not be empty"));
    }
    let limit = validate_per_org_limit(name)?;

    let mut transaction = pool
        .begin()
        .await
        .map_err(db_failure("start org rate limit override clear"))?;

    let removed: Option<i32> = sqlx::query_scalar(
        "DELETE FROM org_rate_limit_overrides \
          WHERE org_id = $1 AND name = $2 \
      RETURNING max_requests",
    )
    .bind(org_id)
    .bind(limit.name)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(db_failure("delete org rate limit override"))?;

    let Some(previous) = removed else {
        return Ok(false);
    };

    write_audit(
        &mut transaction,
        "admin.rate_limit.org_override_clear",
        actor_user_id,
        serde_json::json!({
            "target_org_id": org_id,
            "limit_name": limit.name,
            "previous_max_requests": previous,
        }),
    )
    .await?;

    transaction
        .commit()
        .await
        .map_err(db_failure("commit org rate limit override clear"))?;
    codewire_server_core::hot_cache::invalidate_org_entitlements(org_id).await;

    Ok(true)
}
