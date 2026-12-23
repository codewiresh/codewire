//! Organization Build Cache configuration, external CI OIDC rules, and scope
//! purge control plane (docs/dev/BUILD-CACHE.md, #5935).

use std::collections::BTreeMap;

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::{can_admin, user_assignments, user_org_role};
use codewire_server_core::{AppError, AppResult};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use url::{Host, Url};

use super::environments::{coded, coded_owned};

/// Environment variable pointing to the dedicated `codewire-cache-db`
/// PostgreSQL database (same name as `codewire-cache` and `codewire-billing`).
pub const CACHE_INDEX_DATABASE_URL_ENV: &str = "CACHE_INDEX_DATABASE_URL";

/// Optional override for the orchestration `cache_index` pool's maximum
/// connections (defaults to [`DEFAULT_CACHE_INDEX_MAX_CONNECTIONS`]).
pub const CACHE_INDEX_DATABASE_MAX_CONNECTIONS_ENV: &str = "CACHE_INDEX_DATABASE_MAX_CONNECTIONS";

/// Optional override for the orchestration `cache_index` pool's minimum
/// pre-warmed connections (defaults to [`DEFAULT_CACHE_INDEX_MIN_CONNECTIONS`]).
pub const CACHE_INDEX_DATABASE_MIN_CONNECTIONS_ENV: &str = "CACHE_INDEX_DATABASE_MIN_CONNECTIONS";

/// Default maximum connections for orchestration's low-QPS `cache_index` pool.
pub const DEFAULT_CACHE_INDEX_MAX_CONNECTIONS: u32 = 4;

/// Default minimum pre-warmed connections for orchestration's `cache_index`
/// pool so idle replicas do not hold open connections on `codewire-cache-db`.
pub const DEFAULT_CACHE_INDEX_MIN_CONNECTIONS: u32 = 0;

const DEFAULT_QUOTA_BYTES: i64 = 25 * 1024 * 1024 * 1024;
const BYTES_PER_GIB: i64 = 1_073_741_824;
const DEFAULT_INCLUDED_CACHE_STORAGE_GIB: i32 = 10;
const DEFAULT_PROTECTED_RESERVE_PCT: i32 = 50;
const DEFAULT_TTL_DAYS: i32 = 14;
const DEFAULT_MAX_TTL_SECS: i32 = 1800;
const PROTECTED_SCOPES: &[&str] = &["main", "release"];
const ALLOWED_PROTOCOLS: &[&str] = &["webdav", "cas", "turbo", "gha"];
const REPO_PIN_CLAIMS: &[&str] = &[
    "repository",
    "repository_id",
    "repository_owner",
    "repository_owner_id",
];

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CacheOrgConfigRow {
    pub org_id: String,
    pub enabled: bool,
    pub quota_bytes: i64,
    pub protected_reserve_pct: i32,
    pub default_ttl_days: i32,
    pub policy_version: i64,
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CacheOidcRuleRow {
    pub id: String,
    pub org_id: String,
    pub priority: i32,
    pub name: String,
    pub issuer: String,
    pub match_claims: sqlx::types::Json<BTreeMap<String, String>>,
    pub read_scopes: Vec<String>,
    pub write_scope_template: Option<String>,
    pub allowed_protocols: Vec<String>,
    pub max_ttl_secs: i32,
    pub created_by: String,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateCacheConfigInput {
    pub enabled: Option<bool>,
    pub quota_bytes: Option<i64>,
    pub protected_reserve_pct: Option<i32>,
    pub default_ttl_days: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct CreateCacheOidcRuleInput {
    pub priority: i32,
    pub name: String,
    pub issuer: String,
    pub match_claims: BTreeMap<String, String>,
    pub read_scopes: Vec<String>,
    pub write_scope_template: Option<String>,
    pub allowed_protocols: Vec<String>,
    pub max_ttl_secs: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct PurgeCacheScopeResult {
    pub deleted_objects: i64,
    pub policy_version: i64,
}

#[derive(Debug, Clone)]
pub struct CacheUsageSummaryData {
    pub active_bytes: i64,
    pub included_bytes: i64,
    pub overage_bytes: i64,
    pub overage_rate_nano_eur_per_gib_hour: i64,
    pub plan_key: String,
    pub rate_card: String,
    pub has_usage_sample: bool,
    pub last_sampled_at: Option<OffsetDateTime>,
}

#[derive(Debug, sqlx::FromRow)]
struct CacheUsageQueryRow {
    plan_key: String,
    rate_card: String,
    usage_discount_bps: i32,
    included_cache_storage_gib: i32,
    cache_storage_nano_eur_per_gib_hour: i64,
    last_active_bytes: Option<i64>,
    last_sampled_at: Option<OffsetDateTime>,
}

fn invalid(code: &'static str, message: impl Into<String>) -> AppError {
    coded_owned(StatusCode::BAD_REQUEST, code, message.into())
}

async fn require_org_member(pool: &PgPool, user: &AuthUser, org_id: &str) -> AppResult<String> {
    user_org_role(pool, user, org_id).await?.ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        )
    })
}

async fn require_org_admin(pool: &PgPool, user: &AuthUser, org_id: &str) -> AppResult<()> {
    let role = require_org_member(pool, user, org_id).await?;
    if can_admin(&role, &user_assignments(pool, org_id, &user.user_id).await?) {
        return Ok(());
    }
    Err(coded(
        StatusCode::FORBIDDEN,
        "not_cache_admin",
        "only an organization owner or admin can manage build cache settings",
    ))
}

pub fn validate_scope_name(scope: &str) -> Result<(), String> {
    if scope.is_empty() || scope.len() > 64 {
        return Err("scope must be 1 to 64 characters".to_owned());
    }
    if scope.starts_with('/')
        || scope.ends_with('/')
        || scope.contains("//")
        || scope.contains("..")
    {
        return Err(
            "scope must not contain leading, trailing, or consecutive slashes or '..'".to_owned(),
        );
    }
    let mut chars = scope.chars();
    let first = chars.next().unwrap_or_default();
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err("scope must start with a lowercase letter or digit".to_owned());
    }
    if !chars
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-' | '/'))
    {
        return Err(
            "scope may only contain lowercase letters, digits, '.', '_', '-', and '/'".to_owned(),
        );
    }
    Ok(())
}

pub fn is_protected_scope(scope: &str) -> bool {
    PROTECTED_SCOPES.contains(&scope)
}

fn validate_issuer(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let url = Url::parse(trimmed).map_err(|_| "issuer must be a valid https URL".to_owned())?;
    let dns_host = matches!(url.host(), Some(Host::Domain(host)) if host.contains('.'));
    if url.scheme() != "https"
        || !dns_host
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "issuer must be an https URL with a DNS host and no credentials, query, or fragment"
                .to_owned(),
        );
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

pub fn validate_oidc_rule(input: &CreateCacheOidcRuleInput) -> Result<String, String> {
    if input.priority < 0 {
        return Err("priority must be >= 0".to_owned());
    }
    let name = input.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err("rule name must be 1 to 128 characters".to_owned());
    }
    let issuer = validate_issuer(&input.issuer)?;

    // Every rule must pin at least one repository or owner claim without wildcards.
    let has_repo_pin = REPO_PIN_CLAIMS.iter().any(|key| {
        input
            .match_claims
            .get(*key)
            .map(|value| {
                let v = value.trim();
                !v.is_empty() && !v.contains('*')
            })
            .unwrap_or(false)
    });
    if !has_repo_pin {
        return Err(
            "match_claims must pin at least one of repository, repository_id, repository_owner, or repository_owner_id without wildcards"
                .to_owned(),
        );
    }

    for scope in &input.read_scopes {
        validate_scope_name(scope)?;
    }

    if let Some(template) = input
        .write_scope_template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if template.contains("${pr}") {
            let sample = template.replace("${pr}", "1");
            validate_scope_name(&sample)?;
            if is_protected_scope(&sample) {
                return Err("write_scope_template must not resolve to a protected scope".to_owned());
            }
        } else {
            validate_scope_name(template)?;
            if is_protected_scope(template) {
                let ref_val = input
                    .match_claims
                    .get("ref")
                    .map(String::as_str)
                    .unwrap_or("")
                    .trim();
                let ref_type = input
                    .match_claims
                    .get("ref_type")
                    .map(String::as_str)
                    .unwrap_or("")
                    .trim();
                let event_name = input
                    .match_claims
                    .get("event_name")
                    .map(String::as_str)
                    .unwrap_or("")
                    .trim();
                if ref_val.is_empty() || ref_val.contains('*') {
                    return Err(
                        "rules writing to a protected scope must pin an exact ref claim".to_owned(),
                    );
                }
                if ref_type.is_empty() || ref_type.contains('*') {
                    return Err("rules writing to a protected scope must pin ref_type".to_owned());
                }
                if event_name.is_empty() || event_name.contains('*') {
                    return Err("rules writing to a protected scope must pin event_name".to_owned());
                }
                if event_name == "pull_request_target" {
                    return Err("pull_request_target is forbidden on protected scopes".to_owned());
                }
                if event_name == "workflow_dispatch" {
                    let wf = input
                        .match_claims
                        .get("workflow_ref")
                        .map(String::as_str)
                        .unwrap_or("")
                        .trim();
                    if wf.is_empty() || wf.contains('*') {
                        return Err(
                            "workflow_dispatch on a protected scope must pin workflow_ref"
                                .to_owned(),
                        );
                    }
                }
            }
        }
    }

    if input.allowed_protocols.is_empty() {
        return Err("allowed_protocols must not be empty".to_owned());
    }
    for protocol in &input.allowed_protocols {
        if !ALLOWED_PROTOCOLS.contains(&protocol.as_str()) {
            return Err(format!("unsupported cache protocol: {protocol}"));
        }
    }
    if !(60..=3600).contains(&input.max_ttl_secs) {
        return Err("max_ttl_secs must be between 60 and 3600".to_owned());
    }

    Ok(issuer)
}

pub async fn get_cache_config(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<CacheOrgConfigRow> {
    require_org_member(pool, user, org_id).await?;
    let row: Option<CacheOrgConfigRow> = sqlx::query_as(
        "SELECT org_id, enabled, quota_bytes, protected_reserve_pct, \
                default_ttl_days, policy_version, updated_at \
           FROM cache_org_configs WHERE org_id = $1",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.unwrap_or_else(|| CacheOrgConfigRow {
        org_id: org_id.to_owned(),
        enabled: false,
        quota_bytes: DEFAULT_QUOTA_BYTES,
        protected_reserve_pct: DEFAULT_PROTECTED_RESERVE_PCT,
        default_ttl_days: DEFAULT_TTL_DAYS,
        policy_version: 1,
        updated_at: OffsetDateTime::now_utc(),
    }))
}

/// Returns the organization's sampled cache storage usage, plan included
/// quota, and overage billing rate from `codewire-db` (#7880).
pub async fn get_cache_usage_summary(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<CacheUsageSummaryData> {
    require_org_member(pool, user, org_id).await?;
    let row: Option<CacheUsageQueryRow> = sqlx::query_as(
        r#"SELECT COALESCE(d.plan_key, 'payg') AS plan_key,
                  o.rate_card,
                  o.usage_discount_bps,
                  COALESCE(
                      d.included_cache_storage_gib,
                      (SELECT included_cache_storage_gib
                         FROM billing_plan_definitions
                        WHERE plan_key = 'payg'),
                      $2
                  ) AS included_cache_storage_gib,
                  r.cache_storage_nano_eur_per_gib_hour,
                  w.last_active_bytes,
                  w.last_sampled_at
           FROM organizations o
           JOIN billing_rate_cards r ON r.rate_card = o.rate_card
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
           LEFT JOIN cache_storage_billing_watermarks w ON w.organization_id = o.id
           WHERE o.id = $1"#,
    )
    .bind(org_id)
    .bind(DEFAULT_INCLUDED_CACHE_STORAGE_GIB)
    .fetch_optional(pool)
    .await?;

    Ok(match row {
        Some(row) => {
            let included_bytes =
                i64::from(row.included_cache_storage_gib.max(0)).saturating_mul(BYTES_PER_GIB);
            let active_bytes = row.last_active_bytes.unwrap_or(0).max(0);
            let overage_bytes = active_bytes.saturating_sub(included_bytes).max(0);
            let overage_rate_nano_eur_per_gib_hour = if row.rate_card == "unlimited" {
                0
            } else {
                codewire_server_core::usage_discount::apply_usage_discount_bps(
                    row.cache_storage_nano_eur_per_gib_hour,
                    row.usage_discount_bps,
                )
            };
            CacheUsageSummaryData {
                active_bytes,
                included_bytes,
                overage_bytes,
                overage_rate_nano_eur_per_gib_hour,
                plan_key: row.plan_key,
                rate_card: row.rate_card,
                has_usage_sample: row.last_sampled_at.is_some(),
                last_sampled_at: row.last_sampled_at,
            }
        }
        None => CacheUsageSummaryData {
            active_bytes: 0,
            included_bytes: i64::from(DEFAULT_INCLUDED_CACHE_STORAGE_GIB)
                .saturating_mul(BYTES_PER_GIB),
            overage_bytes: 0,
            overage_rate_nano_eur_per_gib_hour: 0,
            plan_key: "payg".to_owned(),
            rate_card: "regular".to_owned(),
            has_usage_sample: false,
            last_sampled_at: None,
        },
    })
}

pub async fn update_cache_config(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    input: UpdateCacheConfigInput,
) -> AppResult<CacheOrgConfigRow> {
    require_org_admin(pool, user, org_id).await?;
    if let Some(quota) = input.quota_bytes
        && quota < 0
    {
        return Err(invalid("invalid_quota", "quota_bytes must be >= 0"));
    }
    if let Some(pct) = input.protected_reserve_pct
        && !(0..=100).contains(&pct)
    {
        return Err(invalid(
            "invalid_protected_reserve_pct",
            "protected_reserve_pct must be between 0 and 100",
        ));
    }
    if let Some(days) = input.default_ttl_days
        && !(1..=365).contains(&days)
    {
        return Err(invalid(
            "invalid_default_ttl_days",
            "default_ttl_days must be between 1 and 365",
        ));
    }

    let row: CacheOrgConfigRow = sqlx::query_as(
        r#"INSERT INTO cache_org_configs
               (org_id, enabled, quota_bytes, protected_reserve_pct, default_ttl_days, policy_version, updated_at)
           VALUES ($1, COALESCE($2, false), COALESCE($3, $6), COALESCE($4, $7), COALESCE($5, $8), 1, now())
           ON CONFLICT (org_id) DO UPDATE SET
               enabled = COALESCE($2, cache_org_configs.enabled),
               quota_bytes = COALESCE($3, cache_org_configs.quota_bytes),
               protected_reserve_pct = COALESCE($4, cache_org_configs.protected_reserve_pct),
               default_ttl_days = COALESCE($5, cache_org_configs.default_ttl_days),
               policy_version = cache_org_configs.policy_version + 1,
               updated_at = now()
           RETURNING org_id, enabled, quota_bytes, protected_reserve_pct,
                     default_ttl_days, policy_version, updated_at"#,
    )
    .bind(org_id)
    .bind(input.enabled)
    .bind(input.quota_bytes)
    .bind(input.protected_reserve_pct)
    .bind(input.default_ttl_days)
    .bind(DEFAULT_QUOTA_BYTES)
    .bind(DEFAULT_PROTECTED_RESERVE_PCT)
    .bind(DEFAULT_TTL_DAYS)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

pub async fn create_cache_oidc_rule(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    mut input: CreateCacheOidcRuleInput,
) -> AppResult<CacheOidcRuleRow> {
    require_org_admin(pool, user, org_id).await?;
    if input.allowed_protocols.is_empty() {
        input.allowed_protocols = vec!["webdav".to_owned(), "cas".to_owned()];
    }
    if input.max_ttl_secs == 0 {
        input.max_ttl_secs = DEFAULT_MAX_TTL_SECS;
    }
    let issuer = validate_oidc_rule(&input)
        .map_err(|message| invalid("invalid_cache_oidc_rule", message))?;
    let write_scope = input
        .write_scope_template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let rule_id = uuid::Uuid::new_v4().to_string();

    let mut tx = pool.begin().await?;
    let row: CacheOidcRuleRow = sqlx::query_as(
        r#"INSERT INTO cache_oidc_rules
               (id, org_id, priority, name, issuer, match_claims, read_scopes,
                write_scope_template, allowed_protocols, max_ttl_secs, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
           RETURNING id, org_id, priority, name, issuer, match_claims, read_scopes,
                     write_scope_template, allowed_protocols, max_ttl_secs, created_by, created_at"#,
    )
    .bind(&rule_id)
    .bind(org_id)
    .bind(input.priority)
    .bind(input.name.trim())
    .bind(&issuer)
    .bind(sqlx::types::Json(&input.match_claims))
    .bind(&input.read_scopes)
    .bind(&write_scope)
    .bind(&input.allowed_protocols)
    .bind(input.max_ttl_secs)
    .bind(&user.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| {
        if let sqlx::Error::Database(ref db_err) = error
            && db_err.constraint() == Some("cache_oidc_rules_org_name_key")
        {
            return coded(
                StatusCode::CONFLICT,
                "cache_oidc_rule_exists",
                "a cache OIDC rule with that name already exists in this organization",
            );
        }
        AppError::from(error)
    })?;

    sqlx::query(
        "UPDATE cache_org_configs SET policy_version = policy_version + 1, updated_at = now() \
         WHERE org_id = $1",
    )
    .bind(org_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(row)
}

pub async fn list_cache_oidc_rules(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<Vec<CacheOidcRuleRow>> {
    require_org_member(pool, user, org_id).await?;
    let rows: Vec<CacheOidcRuleRow> = sqlx::query_as(
        "SELECT id, org_id, priority, name, issuer, match_claims, read_scopes, \
                write_scope_template, allowed_protocols, max_ttl_secs, created_by, created_at \
           FROM cache_oidc_rules \
          WHERE org_id = $1 \
          ORDER BY priority ASC, id ASC",
    )
    .bind(org_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn delete_cache_oidc_rule(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    rule_id: &str,
) -> AppResult<bool> {
    require_org_admin(pool, user, org_id).await?;
    let mut tx = pool.begin().await?;
    let affected = sqlx::query("DELETE FROM cache_oidc_rules WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(rule_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if affected > 0 {
        sqlx::query(
            "UPDATE cache_org_configs SET policy_version = policy_version + 1, updated_at = now() \
             WHERE org_id = $1",
        )
        .bind(org_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(affected > 0)
}

#[derive(Debug, sqlx::FromRow)]
struct PurgeCountRow {
    count: i64,
}

fn escape_like_prefix(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 1);
    for ch in prefix.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

/// Connection pool bounds for orchestration's `codewire-cache-db` pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheIndexPoolBounds {
    pub min_connections: u32,
    pub max_connections: u32,
}

impl Default for CacheIndexPoolBounds {
    fn default() -> Self {
        Self {
            min_connections: DEFAULT_CACHE_INDEX_MIN_CONNECTIONS,
            max_connections: DEFAULT_CACHE_INDEX_MAX_CONNECTIONS,
        }
    }
}

fn read_optional_env(name: &str) -> anyhow::Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("{name}: value must be valid UTF-8")
        }
    }
}

/// Parses optional `CACHE_INDEX_DATABASE_MIN_CONNECTIONS` and
/// `CACHE_INDEX_DATABASE_MAX_CONNECTIONS` values into bounded pool limits.
pub fn parse_cache_index_pool_bounds(
    min_raw: Option<&str>,
    max_raw: Option<&str>,
) -> anyhow::Result<CacheIndexPoolBounds> {
    let max_connections =
        codewire_server_core::db::max_connections(max_raw, DEFAULT_CACHE_INDEX_MAX_CONNECTIONS)
            .map_err(|error| {
                anyhow::anyhow!("{CACHE_INDEX_DATABASE_MAX_CONNECTIONS_ENV}: {error}")
            })?;
    let min_connections = codewire_server_core::db::min_connections(min_raw, max_connections)
        .map_err(|error| anyhow::anyhow!("{CACHE_INDEX_DATABASE_MIN_CONNECTIONS_ENV}: {error}"))?;
    Ok(CacheIndexPoolBounds {
        min_connections,
        max_connections,
    })
}

/// Builds `PgPoolOptions` for orchestration's `codewire-cache-db` pool using
/// the shared service pool defaults with dedicated connection bounds.
pub fn cache_index_pool_options(bounds: CacheIndexPoolBounds) -> PgPoolOptions {
    codewire_server_core::db::pool_options(codewire_server_core::db::PoolHealth::default())
        .max_connections(bounds.max_connections)
        .min_connections(bounds.min_connections)
}

/// Connect to the dedicated `codewire-cache-db` pool when
/// `CACHE_INDEX_DATABASE_URL` is configured.
///
/// Uses dedicated bounded defaults (`min=0`, `max=4`, overridable via
/// `CACHE_INDEX_DATABASE_MIN_CONNECTIONS` and
/// `CACHE_INDEX_DATABASE_MAX_CONNECTIONS`) instead of inheriting the main DB
/// pool's `DATABASE_MIN_CONNECTIONS` / `DATABASE_MAX_CONNECTIONS`.
pub async fn connect_cache_index_pool_from_env() -> anyhow::Result<Option<PgPool>> {
    let Some(cache_url) = std::env::var(CACHE_INDEX_DATABASE_URL_ENV)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    let min_raw = read_optional_env(CACHE_INDEX_DATABASE_MIN_CONNECTIONS_ENV)?;
    let max_raw = read_optional_env(CACHE_INDEX_DATABASE_MAX_CONNECTIONS_ENV)?;
    let bounds = parse_cache_index_pool_bounds(min_raw.as_deref(), max_raw.as_deref())?;
    let pool = cache_index_pool_options(bounds).connect(&cache_url).await?;
    codewire_server_core::db::publish_pool("cache_index", &pool);
    Ok(Some(pool))
}

/// Atomically delete matching `cache_objects` rows in `codewire-cache-db` and
/// enqueue their immutable `blob_key`s in `cache_blob_deletions` with
/// `reason = 'purged'` for async sweeper GC.
pub async fn purge_cache_index_scope(
    cache_pool: &PgPool,
    org_id: &str,
    scope: &str,
    prefix: &str,
    now: OffsetDateTime,
) -> Result<i64, sqlx::Error> {
    let row: PurgeCountRow = if prefix.is_empty() {
        sqlx::query_as(
            r#"WITH purged AS (
                   DELETE FROM cache_objects
                    WHERE org_id = $1 AND scope = $2
                   RETURNING org_id, blob_key, size_bytes
               ),
               enqueued AS (
                   INSERT INTO cache_blob_deletions
                       (org_id, blob_key, size_bytes, reason, enqueued_at, next_attempt_at)
                   SELECT DISTINCT ON (blob_key) org_id, blob_key, size_bytes, 'purged', $3, $3
                     FROM purged
                   ON CONFLICT (blob_key) DO NOTHING
               )
               SELECT COUNT(*)::BIGINT AS count FROM purged"#,
        )
        .bind(org_id)
        .bind(scope)
        .bind(now)
        .fetch_one(cache_pool)
        .await?
    } else {
        let pattern = escape_like_prefix(prefix);
        sqlx::query_as(
            r#"WITH purged AS (
                   DELETE FROM cache_objects
                    WHERE org_id = $1 AND scope = $2 AND cache_key LIKE $3 ESCAPE '\'
                   RETURNING org_id, blob_key, size_bytes
               ),
               enqueued AS (
                   INSERT INTO cache_blob_deletions
                       (org_id, blob_key, size_bytes, reason, enqueued_at, next_attempt_at)
                   SELECT DISTINCT ON (blob_key) org_id, blob_key, size_bytes, 'purged', $4, $4
                     FROM purged
                   ON CONFLICT (blob_key) DO NOTHING
               )
               SELECT COUNT(*)::BIGINT AS count FROM purged"#,
        )
        .bind(org_id)
        .bind(scope)
        .bind(pattern)
        .bind(now)
        .fetch_one(cache_pool)
        .await?
    };

    Ok(row.count)
}

pub async fn purge_cache_scope(
    pool: &PgPool,
    cache_index_pool: Option<&PgPool>,
    user: &AuthUser,
    org_id: &str,
    scope: &str,
    prefix: &str,
) -> AppResult<PurgeCacheScopeResult> {
    require_org_admin(pool, user, org_id).await?;
    validate_scope_name(scope).map_err(|message| invalid("invalid_scope", message))?;
    if prefix.contains('\0') {
        return Err(invalid(
            "invalid_prefix",
            "prefix must not contain NUL bytes",
        ));
    }

    let deleted_objects = match cache_index_pool {
        Some(cache_pool) => {
            purge_cache_index_scope(cache_pool, org_id, scope, prefix, OffsetDateTime::now_utc())
                .await?
        }
        None => {
            tracing::warn!(
                org_id,
                scope,
                env = CACHE_INDEX_DATABASE_URL_ENV,
                "cache index database not configured; PurgeCacheScope bumped policy_version without deleting cache_objects"
            );
            0
        }
    };

    let policy_version: i64 = sqlx::query_scalar(
        r#"INSERT INTO cache_org_configs (org_id, policy_version, updated_at)
           VALUES ($1, 2, now())
           ON CONFLICT (org_id) DO UPDATE SET
               policy_version = cache_org_configs.policy_version + 1,
               updated_at = now()
           RETURNING policy_version"#,
    )
    .bind(org_id)
    .fetch_one(pool)
    .await?;

    Ok(PurgeCacheScopeResult {
        deleted_objects,
        policy_version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_rule() -> CreateCacheOidcRuleInput {
        CreateCacheOidcRuleInput {
            priority: 10,
            name: "main-ci".to_owned(),
            issuer: "https://token.actions.githubusercontent.com".to_owned(),
            match_claims: BTreeMap::from([
                ("repository".to_owned(), "codewire/codewire".to_owned()),
                ("ref".to_owned(), "refs/heads/main".to_owned()),
                ("ref_type".to_owned(), "branch".to_owned()),
                ("event_name".to_owned(), "push".to_owned()),
            ]),
            read_scopes: vec!["main".to_owned()],
            write_scope_template: Some("main".to_owned()),
            allowed_protocols: vec!["webdav".to_owned(), "cas".to_owned()],
            max_ttl_secs: 1800,
        }
    }

    #[test]
    fn valid_main_and_pr_rules_pass() {
        assert!(validate_oidc_rule(&base_rule()).is_ok());

        let mut pr = base_rule();
        pr.name = "pr-ci".to_owned();
        pr.match_claims.remove("ref");
        pr.match_claims.remove("ref_type");
        pr.match_claims
            .insert("event_name".to_owned(), "pull_request".to_owned());
        pr.write_scope_template = Some("pr/${pr}".to_owned());
        pr.allowed_protocols.push("turbo".to_owned());
        pr.allowed_protocols.push("gha".to_owned());
        assert!(validate_oidc_rule(&pr).is_ok());
    }

    #[test]
    fn unsafe_rules_are_refused() {
        // Missing repo pin
        let mut no_repo = base_rule();
        no_repo.match_claims.remove("repository");
        assert!(validate_oidc_rule(&no_repo).is_err());

        // pull_request_target on protected scope
        let mut prt = base_rule();
        prt.match_claims
            .insert("event_name".to_owned(), "pull_request_target".to_owned());
        assert!(validate_oidc_rule(&prt).is_err());

        // workflow_dispatch without workflow_ref on protected scope
        let mut wd = base_rule();
        wd.match_claims
            .insert("event_name".to_owned(), "workflow_dispatch".to_owned());
        assert!(validate_oidc_rule(&wd).is_err());

        // Missing ref on protected scope
        let mut no_ref = base_rule();
        no_ref.match_claims.remove("ref");
        assert!(validate_oidc_rule(&no_ref).is_err());
    }

    #[test]
    fn escape_like_prefix_escapes_sql_wildcards() {
        assert_eq!(escape_like_prefix("cargo-"), "cargo-%");
        assert_eq!(escape_like_prefix("a_b%c\\d"), "a\\_b\\%c\\\\d%");
        assert_eq!(escape_like_prefix("%_\\"), "\\%\\_\\\\%");
    }

    #[test]
    fn cache_index_pool_bounds_default_to_zero_min_and_four_max() {
        let bounds = parse_cache_index_pool_bounds(None, None).expect("default bounds");
        assert_eq!(bounds, CacheIndexPoolBounds::default());
        assert_eq!(bounds.min_connections, 0);
        assert_eq!(bounds.max_connections, 4);
    }

    #[test]
    fn cache_index_pool_bounds_accept_valid_overrides() {
        let bounds =
            parse_cache_index_pool_bounds(Some("1"), Some("6")).expect("valid min/max overrides");
        assert_eq!(
            bounds,
            CacheIndexPoolBounds {
                min_connections: 1,
                max_connections: 6,
            }
        );

        let equal = parse_cache_index_pool_bounds(Some("4"), None).expect("min == default max");
        assert_eq!(
            equal,
            CacheIndexPoolBounds {
                min_connections: 4,
                max_connections: 4,
            }
        );

        let zero_min = parse_cache_index_pool_bounds(Some("0"), Some("2")).expect("zero min");
        assert_eq!(
            zero_min,
            CacheIndexPoolBounds {
                min_connections: 0,
                max_connections: 2,
            }
        );
    }

    #[test]
    fn cache_index_pool_bounds_reject_invalid_overrides() {
        for invalid_max in ["", "0", "-1", "four", " 4"] {
            let err = parse_cache_index_pool_bounds(None, Some(invalid_max))
                .expect_err("invalid max must fail");
            assert!(
                err.to_string()
                    .contains(CACHE_INDEX_DATABASE_MAX_CONNECTIONS_ENV),
                "unexpected error for {invalid_max:?}: {err}"
            );
        }

        for invalid_min in ["", "-1", "5", "one", " 1"] {
            let err = parse_cache_index_pool_bounds(Some(invalid_min), None)
                .expect_err("invalid min against default max=4 must fail");
            assert!(
                err.to_string()
                    .contains(CACHE_INDEX_DATABASE_MIN_CONNECTIONS_ENV),
                "unexpected error for {invalid_min:?}: {err}"
            );
        }

        let err = parse_cache_index_pool_bounds(Some("3"), Some("2"))
            .expect_err("min > custom max must fail");
        assert!(
            err.to_string()
                .contains(CACHE_INDEX_DATABASE_MIN_CONNECTIONS_ENV),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn cache_index_pool_options_apply_bounded_limits() {
        let default_pool = cache_index_pool_options(CacheIndexPoolBounds::default())
            .connect_lazy("postgres://synthetic@127.0.0.1:1/synthetic")
            .expect("lazy pool with default bounds");
        assert_eq!(default_pool.options().get_min_connections(), 0);
        assert_eq!(default_pool.options().get_max_connections(), 4);

        let custom_pool = cache_index_pool_options(CacheIndexPoolBounds {
            min_connections: 1,
            max_connections: 8,
        })
        .connect_lazy("postgres://synthetic@127.0.0.1:1/synthetic")
        .expect("lazy pool with custom bounds");
        assert_eq!(custom_pool.options().get_min_connections(), 1);
        assert_eq!(custom_pool.options().get_max_connections(), 8);
    }
}
