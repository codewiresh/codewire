//! Organization cache policy and OIDC rule loading with a bounded (<= 5 s)
//! in-memory policy-version cache so data-plane requests do not query Postgres
//! on every hit (docs/dev/BUILD-CACHE.md).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sqlx::PgPool;
use thiserror::Error;

/// Maximum number of organization policy entries kept in memory at once.
const MAX_CACHED_ORGS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgCacheState {
    pub enabled: bool,
    pub policy_version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgQuotaConfig {
    pub org_id: String,
    pub quota_bytes: u64,
    pub protected_reserve_pct: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcRule {
    pub id: String,
    pub org_id: String,
    pub priority: i32,
    pub name: String,
    pub issuer: String,
    pub match_claims: BTreeMap<String, String>,
    pub read_scopes: Vec<String>,
    pub write_scope_template: Option<String>,
    pub allowed_protocols: Vec<String>,
    pub max_ttl_secs: i32,
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("policy store unavailable: {0}")]
    Unavailable(String),
}

#[async_trait]
pub trait PolicyStore: Send + Sync {
    async fn org_state(&self, org_id: &str) -> Result<Option<OrgCacheState>, PolicyError>;
    async fn oidc_rules(&self, org_id: &str, issuer: &str) -> Result<Vec<OidcRule>, PolicyError>;
    async fn list_org_quotas(&self) -> Result<Vec<OrgQuotaConfig>, PolicyError> {
        Ok(Vec::new())
    }
    async fn health_check(&self) -> Result<(), PolicyError> {
        Ok(())
    }
}

pub struct PgPolicyStore {
    pool: PgPool,
}

impl PgPolicyStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct OrgStateRow {
    enabled: bool,
    policy_version: i64,
}

#[derive(sqlx::FromRow)]
struct OrgQuotaRow {
    org_id: String,
    quota_bytes: i64,
    protected_reserve_pct: i32,
}

#[derive(sqlx::FromRow)]
struct OidcRuleRow {
    id: String,
    org_id: String,
    priority: i32,
    name: String,
    issuer: String,
    match_claims: sqlx::types::Json<BTreeMap<String, String>>,
    read_scopes: Vec<String>,
    write_scope_template: Option<String>,
    allowed_protocols: Vec<String>,
    max_ttl_secs: i32,
}

#[async_trait]
impl PolicyStore for PgPolicyStore {
    async fn org_state(&self, org_id: &str) -> Result<Option<OrgCacheState>, PolicyError> {
        let row: Option<OrgStateRow> = sqlx::query_as(
            "SELECT enabled, policy_version FROM cache_org_configs WHERE org_id = $1",
        )
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| PolicyError::Unavailable(e.to_string()))?;
        Ok(row.map(|r| OrgCacheState {
            enabled: r.enabled,
            policy_version: r.policy_version,
        }))
    }

    async fn oidc_rules(&self, org_id: &str, issuer: &str) -> Result<Vec<OidcRule>, PolicyError> {
        let rows: Vec<OidcRuleRow> = sqlx::query_as(
            "SELECT id, org_id, priority, name, issuer, match_claims, read_scopes, \
                    write_scope_template, allowed_protocols, max_ttl_secs \
               FROM cache_oidc_rules \
              WHERE org_id = $1 AND issuer = $2 \
              ORDER BY priority ASC, id ASC",
        )
        .bind(org_id)
        .bind(issuer)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| PolicyError::Unavailable(e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|r| OidcRule {
                id: r.id,
                org_id: r.org_id,
                priority: r.priority,
                name: r.name,
                issuer: r.issuer,
                match_claims: r.match_claims.0,
                read_scopes: r.read_scopes,
                write_scope_template: r.write_scope_template,
                allowed_protocols: r.allowed_protocols,
                max_ttl_secs: r.max_ttl_secs,
            })
            .collect())
    }

    async fn list_org_quotas(&self) -> Result<Vec<OrgQuotaConfig>, PolicyError> {
        let rows: Vec<OrgQuotaRow> = sqlx::query_as(
            "SELECT org_id, quota_bytes, protected_reserve_pct \
               FROM cache_org_configs \
              ORDER BY org_id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| PolicyError::Unavailable(e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|r| OrgQuotaConfig {
                org_id: r.org_id,
                quota_bytes: u64::try_from(r.quota_bytes).unwrap_or(0),
                protected_reserve_pct: u8::try_from(r.protected_reserve_pct.clamp(0, 100))
                    .unwrap_or(50),
            })
            .collect())
    }

    async fn health_check(&self) -> Result<(), PolicyError> {
        tokio::time::timeout(
            Duration::from_secs(2),
            sqlx::query("SELECT 1").execute(&self.pool),
        )
        .await
        .map_err(|_| PolicyError::Unavailable("database readiness check timed out".to_owned()))?
        .map_err(|e| PolicyError::Unavailable(e.to_string()))?;
        Ok(())
    }
}

struct CachedEntry {
    state: OrgCacheState,
    fetched_at: Instant,
}

/// Wraps a [`PolicyStore`] with a bounded, short-lived (<= 5 s) positive cache
/// for `org_state`. Unknown `org_id`s are never cached to prevent unbounded
/// negative-cache memory DoS.
pub struct CachedPolicyStore {
    inner: Arc<dyn PolicyStore>,
    ttl: Duration,
    max_entries: usize,
    entries: RwLock<HashMap<String, CachedEntry>>,
}

impl CachedPolicyStore {
    pub fn new(inner: Arc<dyn PolicyStore>, ttl: Duration) -> Self {
        Self {
            inner,
            ttl: ttl.min(Duration::from_secs(5)),
            max_entries: MAX_CACHED_ORGS,
            entries: RwLock::new(HashMap::new()),
        }
    }

    pub fn invalidate(&self, org_id: &str) {
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(org_id);
    }

    pub async fn org_state_cached(
        &self,
        org_id: &str,
    ) -> Result<Option<OrgCacheState>, PolicyError> {
        let now = Instant::now();
        {
            let guard = self
                .entries
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = guard.get(org_id)
                && now.duration_since(entry.fetched_at) < self.ttl
            {
                return Ok(Some(entry.state.clone()));
            }
        }
        let state = self.inner.org_state(org_id).await?;
        // Never negative-cache missing org_ids to prevent arbitrary-org memory DoS.
        if let Some(ref present) = state {
            let mut guard = self
                .entries
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let insert_now = Instant::now();
            if guard.len() >= self.max_entries && !guard.contains_key(org_id) {
                guard.retain(|_, entry| insert_now.duration_since(entry.fetched_at) < self.ttl);
                if guard.len() >= self.max_entries
                    && let Some(oldest_key) = guard
                        .iter()
                        .min_by_key(|(_, entry)| entry.fetched_at)
                        .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
            guard.insert(
                org_id.to_owned(),
                CachedEntry {
                    state: present.clone(),
                    fetched_at: insert_now,
                },
            );
        }
        Ok(state)
    }

    pub async fn oidc_rules(
        &self,
        org_id: &str,
        issuer: &str,
    ) -> Result<Vec<OidcRule>, PolicyError> {
        self.inner.oidc_rules(org_id, issuer).await
    }

    pub async fn list_org_quotas(&self) -> Result<Vec<OrgQuotaConfig>, PolicyError> {
        self.inner.list_org_quotas().await
    }

    pub async fn health_check(&self) -> Result<(), PolicyError> {
        self.inner.health_check().await
    }
}
