//! What a mint reads and writes: the Sandbox, its organization, its groups
//! and kill switches, the organization's registration of the audience, and
//! the mint log. The records' own store and APIs belong to the records
//! slice (#4663); minting only reads them, on a pool of its own so tenant
//! traffic here can't exhaust orchestration's.

use std::time::Duration;

use async_trait::async_trait;
use sqlx::PgPool;
use time::OffsetDateTime;

const MINT_POOL_CONNECTIONS: u32 = 4;
const MINT_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the sandbox identity store is unavailable")]
pub(crate) struct MintStoreUnavailable;

/// Whether the organization may mint at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OrgStanding {
    Active,
    Suspended,
    /// Being deleted, or a deletion that failed.
    Deleting,
}

/// One time-bounded (JIT) identity group grant read for a mint.
#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct ExpiringGroupGrant {
    pub(crate) group_name: String,
    pub(crate) expires_at: OffsetDateTime,
}

/// The Sandbox as one mint reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MintSubject {
    pub(crate) org_id: String,
    pub(crate) org: OrgStanding,
    pub(crate) running: bool,
    /// The Sandbox's access is suspended: its creator's account is.
    pub(crate) access_suspended: bool,
    /// A kill switch is on for the Sandbox or its organization.
    pub(crate) stopped: bool,
    /// The creator's stable user ID.
    pub(crate) created_by: String,
    pub(crate) name: Option<String>,
    pub(crate) groups: Vec<String>,
    /// Active time-bounded group grants read alongside permanent `groups`.
    pub(crate) expiring_grants: Vec<ExpiringGroupGrant>,
    /// 0 while the Sandbox has never had groups; a stored version is never 0.
    pub(crate) groups_version: i64,
    /// Optional opt-in build cache scope (`user`, `shared`, or `shared/<slug>`).
    pub(crate) cache_scope: Option<String>,
}

/// A local VM owner's standing in an organization, read for one local mint (#6755).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalSubject {
    pub(crate) org: OrgStanding,
    pub(crate) user_suspended: bool,
    /// An org-level kill switch is on (`identity_minting_stops` with `environment_id IS NULL`).
    pub(crate) org_stopped: bool,
}

/// An organization's registration of one audience.
#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct Registration {
    /// `None` sees every group.
    pub(crate) visible_groups: Option<Vec<String>>,
    pub(crate) lifetime_seconds: i32,
    pub(crate) claim_created_by: bool,
    pub(crate) claim_environment_name: bool,
    pub(crate) version: i64,
}

/// One signature's row in `identity_mints`. It never holds the token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MintRecord {
    pub(crate) jti: String,
    pub(crate) environment_id: String,
    pub(crate) org_id: String,
    pub(crate) audience: String,
    pub(crate) kid: String,
    pub(crate) groups_version: i64,
    pub(crate) audience_version: i64,
    pub(crate) minted_at: OffsetDateTime,
}

#[async_trait]
pub(crate) trait MintStore: Send + Sync {
    async fn subject(
        &self,
        environment_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<MintSubject>, MintStoreUnavailable>;

    async fn local_subject(
        &self,
        org_id: &str,
        user_id: &str,
    ) -> Result<Option<LocalSubject>, MintStoreUnavailable>;

    /// Check whether `org_id` is active and not stopped by an org-level
    /// identity kill switch (for proxy-only credential token minting).
    async fn org_credential_standing(
        &self,
        org_id: &str,
    ) -> Result<Option<(OrgStanding, bool)>, MintStoreUnavailable>;

    async fn registration(
        &self,
        org_id: &str,
        audience: &str,
    ) -> Result<Option<Registration>, MintStoreUnavailable>;

    async fn cache_org_policy_version(
        &self,
        org_id: &str,
    ) -> Result<Option<i64>, MintStoreUnavailable>;

    async fn record(&self, record: &MintRecord) -> Result<(), MintStoreUnavailable>;
}

pub(crate) struct PgMintStore {
    pool: PgPool,
}

impl PgMintStore {
    pub(crate) fn connect_lazy(database_url: &str) -> anyhow::Result<Self> {
        let pool = codewire_server_core::db::checked_pool_options()
            .max_connections(MINT_POOL_CONNECTIONS)
            .min_connections(0)
            .acquire_timeout(MINT_POOL_ACQUIRE_TIMEOUT)
            .idle_timeout(Some(Duration::from_secs(5 * 60)))
            .max_lifetime(Some(Duration::from_secs(30 * 60)))
            .connect_lazy(database_url)?;
        Ok(Self { pool })
    }

    #[cfg(test)]
    pub(crate) fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct SubjectRow {
    org_id: String,
    org_active: bool,
    org_suspended: bool,
    running: bool,
    access_suspended: bool,
    stopped: bool,
    created_by: String,
    name: Option<String>,
    groups: Option<Vec<String>>,
    groups_version: Option<i64>,
    cache_scope: Option<String>,
}

#[derive(sqlx::FromRow)]
struct LocalSubjectRow {
    org_active: bool,
    org_suspended: bool,
    user_suspended: bool,
    org_stopped: bool,
}

#[derive(sqlx::FromRow)]
struct OrgStandingRow {
    org_active: bool,
    org_suspended: bool,
    org_stopped: bool,
}

fn unavailable(what: &'static str) -> impl FnOnce(sqlx::Error) -> MintStoreUnavailable {
    move |error| {
        tracing::warn!(error = %error, "sandbox identity {what} failed");
        MintStoreUnavailable
    }
}

#[async_trait]
impl MintStore for PgMintStore {
    async fn subject(
        &self,
        environment_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<MintSubject>, MintStoreUnavailable> {
        let row: Option<SubjectRow> = sqlx::query_as(
            r#"SELECT e.org_id,
                      o.deletion_state = 'active' AS org_active,
                      o.suspended_at IS NOT NULL AS org_suspended,
                      e.state = 'running' AS running,
                      COALESCE(u.suspended_at IS NOT NULL, false) AS access_suspended,
                      EXISTS (SELECT 1 FROM identity_minting_stops s
                               WHERE s.org_id = e.org_id
                                 AND (s.environment_id IS NULL OR s.environment_id = e.id))
                          AS stopped,
                      e.created_by,
                      e.name,
                      g.groups,
                      g.version AS groups_version,
                      e.cache_scope
                 FROM environments e
                 JOIN organizations o ON o.id = e.org_id
            LEFT JOIN users u ON u.id = e.created_by
            LEFT JOIN environment_identity_groups g ON g.environment_id = e.id
                WHERE e.id = $1"#,
        )
        .bind(environment_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable("subject lookup"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let expiring_grants: Vec<ExpiringGroupGrant> = sqlx::query_as(
            "SELECT group_name, expires_at \
               FROM environment_identity_group_grants \
              WHERE environment_id = $1 AND expires_at > $2 \
              ORDER BY group_name",
        )
        .bind(environment_id)
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable("expiring group grants lookup"))?;
        Ok(Some(MintSubject {
            org_id: row.org_id,
            org: match (row.org_active, row.org_suspended) {
                (false, _) => OrgStanding::Deleting,
                (true, true) => OrgStanding::Suspended,
                (true, false) => OrgStanding::Active,
            },
            running: row.running,
            access_suspended: row.access_suspended,
            stopped: row.stopped,
            created_by: row.created_by,
            name: row.name,
            groups: row.groups.unwrap_or_default(),
            expiring_grants,
            groups_version: row.groups_version.unwrap_or(0),
            cache_scope: row.cache_scope,
        }))
    }

    async fn local_subject(
        &self,
        org_id: &str,
        user_id: &str,
    ) -> Result<Option<LocalSubject>, MintStoreUnavailable> {
        let row: Option<LocalSubjectRow> = sqlx::query_as(
            r#"SELECT o.deletion_state = 'active' AS org_active,
                      o.suspended_at IS NOT NULL AS org_suspended,
                      (u.suspended_at IS NOT NULL OR NOT u.enabled) AS user_suspended,
                      EXISTS (SELECT 1 FROM identity_minting_stops s
                               WHERE s.org_id = o.id
                                 AND s.environment_id IS NULL)
                          AS org_stopped
                 FROM organizations o
                 JOIN org_members m ON m.org_id = o.id AND m.user_id = $2
                 JOIN users u ON u.id = m.user_id
                WHERE o.id = $1"#,
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable("local subject lookup"))?;
        Ok(row.map(|row| LocalSubject {
            org: match (row.org_active, row.org_suspended) {
                (false, _) => OrgStanding::Deleting,
                (true, true) => OrgStanding::Suspended,
                (true, false) => OrgStanding::Active,
            },
            user_suspended: row.user_suspended,
            org_stopped: row.org_stopped,
        }))
    }

    async fn org_credential_standing(
        &self,
        org_id: &str,
    ) -> Result<Option<(OrgStanding, bool)>, MintStoreUnavailable> {
        let row: Option<OrgStandingRow> = sqlx::query_as(
            r#"SELECT o.deletion_state = 'active' AS org_active,
                      o.suspended_at IS NOT NULL AS org_suspended,
                      EXISTS (SELECT 1 FROM identity_minting_stops s
                               WHERE s.org_id = o.id
                                 AND s.environment_id IS NULL)
                          AS org_stopped
                 FROM organizations o
                WHERE o.id = $1"#,
        )
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable("org credential standing lookup"))?;
        Ok(row.map(|row| {
            let standing = match (row.org_active, row.org_suspended) {
                (false, _) => OrgStanding::Deleting,
                (true, true) => OrgStanding::Suspended,
                (true, false) => OrgStanding::Active,
            };
            (standing, row.org_stopped)
        }))
    }

    async fn registration(
        &self,
        org_id: &str,
        audience: &str,
    ) -> Result<Option<Registration>, MintStoreUnavailable> {
        sqlx::query_as(
            "SELECT visible_groups, lifetime_seconds, claim_created_by, \
                    claim_environment_name, version \
               FROM identity_audiences WHERE org_id = $1 AND audience = $2",
        )
        .bind(org_id)
        .bind(audience)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable("registration lookup"))
    }

    async fn cache_org_policy_version(
        &self,
        org_id: &str,
    ) -> Result<Option<i64>, MintStoreUnavailable> {
        sqlx::query_scalar(
            "SELECT policy_version FROM cache_org_configs WHERE org_id = $1 AND enabled = true",
        )
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable("cache org config lookup"))
    }

    async fn record(&self, record: &MintRecord) -> Result<(), MintStoreUnavailable> {
        sqlx::query(
            "INSERT INTO identity_mints \
                 (jti, environment_id, org_id, audience, kid, groups_version, \
                  audience_version, minted_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&record.jti)
        .bind(&record.environment_id)
        .bind(&record.org_id)
        .bind(&record.audience)
        .bind(&record.kid)
        .bind(record.groups_version)
        .bind(record.audience_version)
        .bind(record.minted_at)
        .execute(&self.pool)
        .await
        .map(drop)
        .map_err(unavailable("mint log write"))
    }
}

#[cfg(test)]
#[path = "database_tests.rs"]
mod database_tests;
