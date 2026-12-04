//! Organization Tailscale / Headscale connections and per-Sandbox attachment
//! state (#5741).
//!
//! Connections hold only public federation metadata (never OAuth secrets or
//! static auth keys). OIDC Workload Identity Federation connections register
//! their canonical `https://` audience in `identity_audiences` (`file_name =
//! NULL`) so Sandboxes mint short-lived ES256 JWTs on demand without using any
//! of the 8 projected-file slots.

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::{can_admin, user_assignments, user_org_role};
use codewire_server_core::org_deletion::run_organization_database_mutation;
use codewire_server_core::{AppError, AppResult, ValidationIssue};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Row};

use super::environments::{coded, coded_owned};
use crate::identity::audience::{AudienceDenylist, CanonicalAudience};
use crate::identity::groups::GroupSet;

/// Maximum connections per organization.
pub const MAX_CONNECTIONS_PER_ORG: i64 = 64;
/// Default OIDC token lifetime registered for Tailscale WIF audiences (5 min).
const WIF_AUDIENCE_LIFETIME_SECONDS: i32 = 300;
/// Maximum stored bytes for a control URL or canonical audience.
const MAX_URL_BYTES: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TailscaleProvider {
    Tailscale,
    Headscale,
}

impl TailscaleProvider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tailscale => "tailscale",
            Self::Headscale => "headscale",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tailscale" => Some(Self::Tailscale),
            "headscale" => Some(Self::Headscale),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TailscaleAuthMode {
    OidcWif,
    Interactive,
}

impl TailscaleAuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OidcWif => "oidc_wif",
            Self::Interactive => "interactive",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "oidc_wif" => Some(Self::OidcWif),
            "interactive" => Some(Self::Interactive),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TailscaleDesiredState {
    Connected,
    Disconnected,
}

impl TailscaleDesiredState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Disconnected => "disconnected",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "connected" => Some(Self::Connected),
            "disconnected" => Some(Self::Disconnected),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TailscaleRuntimeStatus {
    Disconnected,
    Starting,
    Connected,
    NeedsLogin,
    NeedsApproval,
    Error,
}

impl TailscaleRuntimeStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Starting => "starting",
            Self::Connected => "connected",
            Self::NeedsLogin => "needs_login",
            Self::NeedsApproval => "needs_approval",
            Self::Error => "error",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "disconnected" => Some(Self::Disconnected),
            "starting" => Some(Self::Starting),
            "connected" => Some(Self::Connected),
            "needs_login" => Some(Self::NeedsLogin),
            "needs_approval" => Some(Self::NeedsApproval),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// Deployment-level Sandbox OIDC issuer metadata exposed to org admins setting
/// up Tailscale/Headscale Workload Identity Federation.
#[derive(Debug, Clone, Default)]
pub struct TailscaleOidcInfo {
    pub issuer_base: Option<String>,
    pub trust_domain: Option<String>,
    pub enabled: bool,
}

impl TailscaleOidcInfo {
    pub fn org_issuer_url(&self, org_id: &str) -> String {
        self.issuer_base
            .as_deref()
            .map(|base| format!("{}/orgs/{org_id}", base.trim_end_matches('/')))
            .unwrap_or_default()
    }

    pub fn org_subject_pattern(&self, org_id: &str) -> String {
        self.trust_domain
            .as_deref()
            .map(|domain| format!("spiffe://{domain}/org/{org_id}/sandbox/*"))
            .unwrap_or_default()
    }
}

/// Stored organization Tailscale / Headscale connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleConnectionView {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub provider: TailscaleProvider,
    pub control_url: Option<String>,
    pub auth_mode: TailscaleAuthMode,
    pub client_id: Option<String>,
    pub audience: Option<String>,
    pub tag: Option<String>,
    pub required_group: Option<String>,
    pub accept_routes: bool,
    pub environments_using: u32,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<String>,
}

/// Per-Sandbox Tailscale configuration and live daemon-reported status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentTailscaleView {
    pub connection_id: Option<String>,
    pub connection_name: Option<String>,
    pub provider: TailscaleProvider,
    pub control_url: Option<String>,
    pub auth_mode: TailscaleAuthMode,
    pub client_id: Option<String>,
    pub tag: Option<String>,
    pub accept_routes: bool,
    pub desired_state: TailscaleDesiredState,
    pub status: TailscaleRuntimeStatus,
    pub tailnet_name: Option<String>,
    pub tailscale_ip: Option<String>,
    pub magic_dns: Option<String>,
    pub auth_url: Option<String>,
    pub transport: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub updated_at: DateTime<Utc>,
}

/// Non-secret desired userspace Tailscale settings delivered in `WorkspaceAccess`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceTailscaleTarget {
    pub desired_state: TailscaleDesiredState,
    pub generation: u64,
    pub provider: TailscaleProvider,
    pub control_url: Option<String>,
    pub auth_mode: TailscaleAuthMode,
    pub client_id: Option<String>,
    pub audience: Option<String>,
    pub tag: Option<String>,
    pub accept_routes: bool,
    pub hostname: String,
}

/// Live status reported by a bound Pod's daemon via `ReportTailscaleStatus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleStatusReport {
    pub generation: u64,
    pub status: TailscaleRuntimeStatus,
    pub tailnet_name: Option<String>,
    pub tailscale_ip: Option<String>,
    pub magic_dns: Option<String>,
    pub auth_url: Option<String>,
    pub transport: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateTailscaleConnectionInput {
    pub name: String,
    pub provider: TailscaleProvider,
    pub control_url: Option<String>,
    pub auth_mode: TailscaleAuthMode,
    pub client_id: Option<String>,
    pub audience: Option<String>,
    pub tag: Option<String>,
    pub required_group: Option<String>,
    pub accept_routes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateEnvironmentTailscaleInput {
    Connection {
        connection_id: String,
    },
    Interactive {
        control_url: Option<String>,
        accept_routes: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateEnvironmentTailscaleInput {
    ConnectConnection {
        connection_id: String,
    },
    StartInteractive {
        control_url: Option<String>,
        accept_routes: bool,
    },
    Reauthenticate,
    Disconnect,
}

/// SQL projection for `platform_environment_tailscale` in `ENV_SELECT_COLS`.
/// Reports from a previous Pod (`status_pod_uid IS DISTINCT FROM b.pod_uid`)
/// read as `starting` while desired_state is `connected` and `disconnected`
/// otherwise so stale IPs or auth URLs never survive a Pod replacement.
macro_rules! environment_tailscale_cols {
    () => {
        r#"ts.environment_id AS ts_environment_id,
    ts.connection_id AS ts_connection_id,
    tsc.name AS ts_connection_name,
    ts.provider AS ts_provider,
    ts.control_url AS ts_control_url,
    ts.auth_mode AS ts_auth_mode,
    ts.client_id AS ts_client_id,
    ts.tag AS ts_tag,
    ts.accept_routes AS ts_accept_routes,
    ts.desired_state AS ts_desired_state,
    CASE WHEN ts.environment_id IS NULL THEN NULL
         WHEN ts.desired_state = 'disconnected' THEN 'disconnected'
         WHEN ts.status_pod_uid IS DISTINCT FROM b.pod_uid THEN 'starting'
         ELSE ts.status END AS ts_status,
    CASE WHEN ts.status_pod_uid IS NOT DISTINCT FROM b.pod_uid THEN ts.tailnet_name END AS ts_tailnet_name,
    CASE WHEN ts.status_pod_uid IS NOT DISTINCT FROM b.pod_uid THEN ts.tailscale_ip END AS ts_tailscale_ip,
    CASE WHEN ts.status_pod_uid IS NOT DISTINCT FROM b.pod_uid THEN ts.magic_dns END AS ts_magic_dns,
    CASE WHEN ts.status_pod_uid IS NOT DISTINCT FROM b.pod_uid THEN ts.auth_url END AS ts_auth_url,
    CASE WHEN ts.status_pod_uid IS NOT DISTINCT FROM b.pod_uid THEN ts.transport END AS ts_transport,
    CASE WHEN ts.status_pod_uid IS NOT DISTINCT FROM b.pod_uid THEN ts.error_code END AS ts_error_code,
    CASE WHEN ts.status_pod_uid IS NOT DISTINCT FROM b.pod_uid THEN ts.error_message END AS ts_error_message,
    COALESCE(ts.status_updated_at, ts.updated_at) AS ts_updated_at"#
    };
}
pub(crate) use environment_tailscale_cols;

/// SQL joins matching [`environment_tailscale_cols!`].
macro_rules! environment_tailscale_joins {
    () => {
        r#"LEFT JOIN platform_environment_tailscale ts ON ts.environment_id = e.id
    LEFT JOIN platform_tailscale_connections tsc ON tsc.id = ts.connection_id"#
    };
}
pub(crate) use environment_tailscale_joins;

pub(crate) fn environment_tailscale_from_row(
    row: &PgRow,
) -> Result<Option<EnvironmentTailscaleView>, sqlx::Error> {
    let env_id: Option<String> = row.try_get("ts_environment_id")?;
    if env_id.is_none() {
        return Ok(None);
    }
    let provider_str: String = row.try_get("ts_provider")?;
    let auth_mode_str: String = row.try_get("ts_auth_mode")?;
    let desired_str: String = row.try_get("ts_desired_state")?;
    let status_str: String = row.try_get("ts_status")?;
    let decode_err = |what: &str| {
        sqlx::Error::Decode(
            std::io::Error::other(format!("invalid stored tailscale {what}")).into(),
        )
    };
    Ok(Some(EnvironmentTailscaleView {
        connection_id: row.try_get("ts_connection_id")?,
        connection_name: row.try_get("ts_connection_name")?,
        provider: TailscaleProvider::parse(&provider_str).ok_or_else(|| decode_err("provider"))?,
        control_url: row.try_get("ts_control_url")?,
        auth_mode: TailscaleAuthMode::parse(&auth_mode_str)
            .ok_or_else(|| decode_err("auth_mode"))?,
        client_id: row.try_get("ts_client_id")?,
        tag: row.try_get("ts_tag")?,
        accept_routes: row.try_get("ts_accept_routes")?,
        desired_state: TailscaleDesiredState::parse(&desired_str)
            .ok_or_else(|| decode_err("desired_state"))?,
        status: TailscaleRuntimeStatus::parse(&status_str).ok_or_else(|| decode_err("status"))?,
        tailnet_name: row.try_get("ts_tailnet_name")?,
        tailscale_ip: row.try_get("ts_tailscale_ip")?,
        magic_dns: row.try_get("ts_magic_dns")?,
        auth_url: row.try_get("ts_auth_url")?,
        transport: row.try_get("ts_transport")?,
        error_code: row.try_get("ts_error_code")?,
        error_message: row.try_get("ts_error_message")?,
        updated_at: row.try_get("ts_updated_at")?,
    }))
}

fn validation(path: &'static str, message: impl Into<String>) -> AppError {
    AppError::Validation {
        errors: vec![ValidationIssue {
            path: path.into(),
            message: message.into().into(),
        }],
    }
}

fn validate_name(raw: &str) -> AppResult<String> {
    let name = raw.trim();
    let valid = (1..=64).contains(&name.len())
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if !valid {
        return Err(validation(
            "/name",
            "must be 1 to 64 lowercase letters, digits, '.', '_' or '-', starting and ending with a letter or digit",
        ));
    }
    Ok(name.to_owned())
}

fn normalize_https_control_url(raw: &str, path: &'static str) -> AppResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > MAX_URL_BYTES {
        return Err(validation(
            path,
            "must be a valid https:// URL up to 255 characters",
        ));
    }
    let parsed =
        url::Url::parse(trimmed).map_err(|_| validation(path, "must be a valid https:// URL"))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(validation(
            path,
            "must be an https:// origin/path without credentials, query, or fragment",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_client_id(raw: &str) -> AppResult<String> {
    let id = raw.trim();
    let valid = (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'/'));
    if !valid {
        return Err(validation(
            "/client_id",
            "must be 1 to 128 visible ASCII characters without '/', '?', or '#'",
        ));
    }
    Ok(id.to_owned())
}

fn validate_tag(raw: &str) -> AppResult<String> {
    let tag = raw.trim();
    let Some(suffix) = tag.strip_prefix("tag:") else {
        return Err(validation(
            "/tag",
            "must start with 'tag:' (for example tag:cw-vm)",
        ));
    };
    let valid = (1..=64).contains(&suffix.len())
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        return Err(validation(
            "/tag",
            "must be 'tag:' followed by 1 to 64 letters, digits, '.', '_' or '-'",
        ));
    }
    Ok(tag.to_owned())
}

fn validate_required_group(raw: Option<&str>) -> AppResult<Option<String>> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = GroupSet::parse(&[raw.to_owned()])
        .map_err(|error| validation("/required_group", error.to_string()))?;
    Ok(parsed.names().into_iter().next())
}

async fn member_role(pool: &PgPool, user: &AuthUser, org_id: &str) -> AppResult<String> {
    user_org_role(pool, user, org_id).await?.ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        )
    })
}

async fn require_org_admin(pool: &PgPool, user: &AuthUser, org_id: &str) -> AppResult<()> {
    let role = member_role(pool, user, org_id).await?;
    let assignments = user_assignments(pool, org_id, &user.user_id).await?;
    if can_admin(&role, &assignments) {
        return Ok(());
    }
    Err(coded(
        StatusCode::FORBIDDEN,
        "not_org_admin",
        "only an organization owner or admin can manage Tailscale connections",
    ))
}

async fn require_org_tailscale_enabled<'e, E>(executor: E, org_id: &str) -> AppResult<()>
where
    E: sqlx::PgExecutor<'e>,
{
    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT tailscale_enabled FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(executor)
            .await?;
    match enabled {
        Some(true) => Ok(()),
        _ => Err(coded(
            StatusCode::PRECONDITION_FAILED,
            "tailscale_not_enabled",
            "managed Tailscale is not enabled for this organization",
        )),
    }
}

#[derive(sqlx::FromRow)]
struct ConnectionRow {
    id: String,
    org_id: String,
    name: String,
    provider: String,
    control_url: Option<String>,
    auth_mode: String,
    client_id: Option<String>,
    audience: Option<String>,
    tag: Option<String>,
    required_group: Option<String>,
    accept_routes: bool,
    environments_using: i64,
    created_at: DateTime<Utc>,
    created_by: Option<String>,
}

impl TryFrom<ConnectionRow> for TailscaleConnectionView {
    type Error = AppError;

    fn try_from(row: ConnectionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            org_id: row.org_id,
            name: row.name,
            provider: TailscaleProvider::parse(&row.provider)
                .ok_or_else(|| AppError::InternalMsg("invalid stored tailscale provider".into()))?,
            control_url: row.control_url,
            auth_mode: TailscaleAuthMode::parse(&row.auth_mode).ok_or_else(|| {
                AppError::InternalMsg("invalid stored tailscale auth mode".into())
            })?,
            client_id: row.client_id,
            audience: row.audience,
            tag: row.tag,
            required_group: row.required_group,
            accept_routes: row.accept_routes,
            environments_using: u32::try_from(row.environments_using).unwrap_or(u32::MAX),
            created_at: row.created_at,
            created_by: row.created_by,
        })
    }
}

/// Create an organization Tailscale or Headscale connection.
/// For `oidc_wif`, also registers the canonical audience in `identity_audiences`
/// (`file_name = NULL`) in the same transaction so Sandboxes can mint tokens.
pub async fn create_connection(
    pool: &PgPool,
    denylist: &AudienceDenylist,
    user: &AuthUser,
    org_id: &str,
    input: CreateTailscaleConnectionInput,
) -> AppResult<TailscaleConnectionView> {
    require_org_admin(pool, user, org_id).await?;
    require_org_tailscale_enabled(pool, org_id).await?;
    let name = validate_name(&input.name)?;
    let control_url = match input.provider {
        TailscaleProvider::Tailscale => {
            if input
                .control_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
            {
                return Err(validation(
                    "/control_url",
                    "must be empty for Tailscale; choose Headscale for a custom control server",
                ));
            }
            None
        }
        TailscaleProvider::Headscale => {
            let raw = input.control_url.as_deref().unwrap_or("");
            Some(normalize_https_control_url(raw, "/control_url")?)
        }
    };

    let (client_id, audience, tag, required_group) = match input.auth_mode {
        TailscaleAuthMode::OidcWif => {
            let client_id = validate_client_id(input.client_id.as_deref().unwrap_or(""))?;
            let tag = validate_tag(input.tag.as_deref().unwrap_or(""))?;
            let required_group = validate_required_group(input.required_group.as_deref())?;
            let raw_audience = input
                .audience
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| match &control_url {
                    Some(url) => format!("{url}/{client_id}"),
                    None => format!("https://api.tailscale.com/{client_id}"),
                });
            let canonical = CanonicalAudience::parse(&raw_audience)
                .map_err(|error| validation("/audience", error.to_string()))?;
            denylist
                .check(&canonical)
                .map_err(|error| validation("/audience", error.to_string()))?;
            if canonical.as_str().len() > MAX_URL_BYTES {
                return Err(validation(
                    "/audience",
                    "canonical audience must be at most 255 characters",
                ));
            }
            (
                Some(client_id),
                Some(canonical.as_str().to_owned()),
                Some(tag),
                required_group,
            )
        }
        TailscaleAuthMode::Interactive => (None, None, None, None),
    };

    run_organization_database_mutation(pool, org_id, async {
        let mut tx = pool.begin().await?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('tailscale-connections:' || $1, 0))",
        )
        .bind(org_id)
        .execute(&mut *tx)
        .await?;
        let existing_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM platform_tailscale_connections WHERE org_id = $1",
        )
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await?;
        if existing_count >= MAX_CONNECTIONS_PER_ORG {
            return Err(coded_owned(
                StatusCode::CONFLICT,
                "tailscale_connection_limit",
                format!(
                    "this organization already has {MAX_CONNECTIONS_PER_ORG} Tailscale connections"
                ),
            ));
        }

        let inserted: Result<ConnectionRow, sqlx::Error> = sqlx::query_as(
            r#"INSERT INTO platform_tailscale_connections
                 (org_id, name, provider, control_url, auth_mode, client_id, audience, tag,
                  required_group, accept_routes, created_by)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
               RETURNING id, org_id, name, provider, control_url, auth_mode, client_id, audience,
                         tag, required_group, accept_routes, 0::bigint AS environments_using,
                         created_at, created_by"#,
        )
        .bind(org_id)
        .bind(&name)
        .bind(input.provider.as_str())
        .bind(&control_url)
        .bind(input.auth_mode.as_str())
        .bind(&client_id)
        .bind(&audience)
        .bind(&tag)
        .bind(&required_group)
        .bind(input.accept_routes)
        .bind(&user.user_id)
        .fetch_one(&mut *tx)
        .await;

        let row = match inserted {
            Ok(row) => row,
            Err(sqlx::Error::Database(error))
                if error.constraint() == Some("platform_tailscale_connections_org_name_key") =>
            {
                return Err(coded(
                    StatusCode::CONFLICT,
                    "tailscale_connection_exists",
                    "this organization already has a Tailscale connection with that name",
                ));
            }
            Err(error) => return Err(error.into()),
        };

        // Ensure the WIF audience is registered on the org's Sandbox OIDC
        // issuer without disturbing any existing manual/file registration.
        if let Some(aud) = audience.as_deref() {
            let visible_groups: Option<Vec<String>> =
                required_group.as_ref().map(|g| vec![g.clone()]);
            sqlx::query(
                r#"INSERT INTO identity_audiences
                     (org_id, audience, visible_groups, lifetime_seconds,
                      claim_created_by, claim_environment_name, file_name, created_by)
                   VALUES ($1, $2, $3, $4, false, false, NULL, $5)
                   ON CONFLICT (org_id, audience) DO NOTHING"#,
            )
            .bind(org_id)
            .bind(aud)
            .bind(&visible_groups)
            .bind(WIF_AUDIENCE_LIFETIME_SECONDS)
            .bind(&user.user_id)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        TailscaleConnectionView::try_from(row)
    })
    .await
}

/// List an organization's Tailscale / Headscale connections with live Sandbox counts.
pub async fn list_connections(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<Vec<TailscaleConnectionView>> {
    member_role(pool, user, org_id).await?;
    require_org_tailscale_enabled(pool, org_id).await?;
    let rows: Vec<ConnectionRow> = sqlx::query_as(
        r#"SELECT c.id, c.org_id, c.name, c.provider, c.control_url, c.auth_mode,
                  c.client_id, c.audience, c.tag, c.required_group, c.accept_routes,
                  COUNT(et.environment_id) FILTER (
                      WHERE e.state NOT IN ('destroyed', 'archived')
                        AND et.desired_state = 'connected'
                  ) AS environments_using,
                  c.created_at, c.created_by
             FROM platform_tailscale_connections c
             LEFT JOIN platform_environment_tailscale et ON et.connection_id = c.id
             LEFT JOIN environments e ON e.id = et.environment_id
            WHERE c.org_id = $1
            GROUP BY c.id
            ORDER BY c.created_at ASC, c.name ASC"#,
    )
    .bind(org_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(TailscaleConnectionView::try_from)
        .collect()
}

/// Delete an organization Tailscale connection. Unregisters its OIDC audience
/// if no other connection in the org uses it and it is not a projected file.
pub async fn delete_connection(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    connection_id: &str,
) -> AppResult<()> {
    require_org_admin(pool, user, org_id).await?;
    require_org_tailscale_enabled(pool, org_id).await?;
    if connection_id.trim().is_empty() {
        return Err(validation("/connection_id", "is required"));
    }
    run_organization_database_mutation(pool, org_id, async {
        let mut tx = pool.begin().await?;
        let deleted_audience: Option<Option<String>> = sqlx::query_scalar(
            "DELETE FROM platform_tailscale_connections \
              WHERE org_id = $1 AND id = $2 \
              RETURNING audience",
        )
        .bind(org_id)
        .bind(connection_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(maybe_audience) = deleted_audience else {
            return Err(coded(
                StatusCode::NOT_FOUND,
                "tailscale_connection_not_found",
                "Tailscale connection not found",
            ));
        };
        if let Some(audience) = maybe_audience {
            let still_used: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM platform_tailscale_connections \
                  WHERE org_id = $1 AND audience = $2",
            )
            .bind(org_id)
            .bind(&audience)
            .fetch_one(&mut *tx)
            .await?;
            if still_used == 0 {
                sqlx::query(
                    "DELETE FROM identity_audiences \
                      WHERE org_id = $1 AND audience = $2 AND file_name IS NULL",
                )
                .bind(org_id)
                .bind(&audience)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    })
    .await
}

/// Attach a Tailscale connection or ad-hoc interactive sign-in during Sandbox create.
pub(crate) async fn attach_on_create(
    tx: &mut PgConnection,
    org_id: &str,
    environment_id: &str,
    selection: &CreateEnvironmentTailscaleInput,
) -> AppResult<()> {
    require_org_tailscale_enabled(&mut *tx, org_id).await?;
    match selection {
        CreateEnvironmentTailscaleInput::Connection { connection_id } => {
            let conn = load_connection_in(tx, org_id, connection_id).await?;
            sqlx::query(
                r#"INSERT INTO platform_environment_tailscale
                     (environment_id, connection_id, provider, control_url, auth_mode,
                      client_id, audience, tag, accept_routes, desired_state, generation, status)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'connected', 1, 'starting')"#,
            )
            .bind(environment_id)
            .bind(&conn.id)
            .bind(conn.provider.as_str())
            .bind(&conn.control_url)
            .bind(conn.auth_mode.as_str())
            .bind(&conn.client_id)
            .bind(&conn.audience)
            .bind(&conn.tag)
            .bind(conn.accept_routes)
            .execute(tx)
            .await?;
        }
        CreateEnvironmentTailscaleInput::Interactive {
            control_url,
            accept_routes,
        } => {
            let (provider, normalized_url) =
                resolve_interactive_control_url(control_url.as_deref())?;
            sqlx::query(
                r#"INSERT INTO platform_environment_tailscale
                     (environment_id, connection_id, provider, control_url, auth_mode,
                      client_id, audience, tag, accept_routes, desired_state, generation, status)
                   VALUES ($1, NULL, $2, $3, 'interactive', NULL, NULL, NULL, $4, 'connected', 1, 'starting')"#,
            )
            .bind(environment_id)
            .bind(provider.as_str())
            .bind(&normalized_url)
            .bind(*accept_routes)
            .execute(tx)
            .await?;
        }
    }
    Ok(())
}

fn resolve_interactive_control_url(
    raw: Option<&str>,
) -> AppResult<(TailscaleProvider, Option<String>)> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(url) => Ok((
            TailscaleProvider::Headscale,
            Some(normalize_https_control_url(url, "/control_url")?),
        )),
        None => Ok((TailscaleProvider::Tailscale, None)),
    }
}

async fn load_connection_in(
    tx: &mut PgConnection,
    org_id: &str,
    connection_id: &str,
) -> AppResult<TailscaleConnectionView> {
    let row: Option<ConnectionRow> = sqlx::query_as(
        r#"SELECT id, org_id, name, provider, control_url, auth_mode, client_id, audience,
                  tag, required_group, accept_routes, 0::bigint AS environments_using,
                  created_at, created_by
             FROM platform_tailscale_connections
            WHERE org_id = $1 AND id = $2"#,
    )
    .bind(org_id)
    .bind(connection_id)
    .fetch_optional(tx)
    .await?;
    let row = row.ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "tailscale_connection_not_found",
            "Tailscale connection not found",
        )
    })?;
    TailscaleConnectionView::try_from(row)
}

/// Connect, disconnect, or re-authenticate a Sandbox's managed Tailscale client.
pub async fn update_environment_tailscale(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    input: UpdateEnvironmentTailscaleInput,
) -> AppResult<EnvironmentTailscaleView> {
    let role = member_role(pool, user, org_id).await?;
    let is_admin = can_admin(&role, &user_assignments(pool, org_id, &user.user_id).await?);

    let mut tx = pool.begin().await?;
    let env_row: Option<(String, String)> = sqlx::query_as(
        "SELECT created_by, runtime_backend FROM environments \
          WHERE id = $1 AND org_id = $2 AND type = 'sandbox' \
            AND deletion_requested_at IS NULL AND desired_state <> 'destroyed' \
            AND state NOT IN ('destroyed', 'destroying') FOR UPDATE",
    )
    .bind(environment_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((created_by, runtime_backend)) = env_row else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "environment_not_found",
            "environment not found",
        ));
    };
    if !is_admin && created_by != user.user_id {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "environment_not_found",
            "environment not found",
        ));
    }
    if runtime_backend == "host" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "tailscale_unsupported_on_host",
            "managed Tailscale is available only on hosted Sandboxes",
        ));
    }

    if !matches!(input, UpdateEnvironmentTailscaleInput::Disconnect) {
        require_org_tailscale_enabled(&mut *tx, org_id).await?;
    }

    match input {
        UpdateEnvironmentTailscaleInput::ConnectConnection { connection_id } => {
            let conn = load_connection_in(&mut tx, org_id, &connection_id).await?;
            sqlx::query(
                r#"INSERT INTO platform_environment_tailscale
                     (environment_id, connection_id, provider, control_url, auth_mode,
                      client_id, audience, tag, accept_routes, desired_state, generation,
                      status, tailnet_name, tailscale_ip, magic_dns, auth_url, transport,
                      error_code, error_message, status_pod_uid, status_updated_at, updated_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'connected', 1,
                           'starting', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, now())
                   ON CONFLICT (environment_id) DO UPDATE SET
                     connection_id = EXCLUDED.connection_id,
                     provider = EXCLUDED.provider,
                     control_url = EXCLUDED.control_url,
                     auth_mode = EXCLUDED.auth_mode,
                     client_id = EXCLUDED.client_id,
                     audience = EXCLUDED.audience,
                     tag = EXCLUDED.tag,
                     accept_routes = EXCLUDED.accept_routes,
                     desired_state = 'connected',
                     generation = platform_environment_tailscale.generation + 1,
                     status = 'starting',
                     tailnet_name = NULL,
                     tailscale_ip = NULL,
                     magic_dns = NULL,
                     auth_url = NULL,
                     transport = NULL,
                     error_code = NULL,
                     error_message = NULL,
                     status_pod_uid = NULL,
                     status_updated_at = NULL,
                     updated_at = now()"#,
            )
            .bind(environment_id)
            .bind(&conn.id)
            .bind(conn.provider.as_str())
            .bind(&conn.control_url)
            .bind(conn.auth_mode.as_str())
            .bind(&conn.client_id)
            .bind(&conn.audience)
            .bind(&conn.tag)
            .bind(conn.accept_routes)
            .execute(&mut *tx)
            .await?;
        }
        UpdateEnvironmentTailscaleInput::StartInteractive {
            control_url,
            accept_routes,
        } => {
            let (provider, normalized_url) =
                resolve_interactive_control_url(control_url.as_deref())?;
            sqlx::query(
                r#"INSERT INTO platform_environment_tailscale
                     (environment_id, connection_id, provider, control_url, auth_mode,
                      client_id, audience, tag, accept_routes, desired_state, generation,
                      status, tailnet_name, tailscale_ip, magic_dns, auth_url, transport,
                      error_code, error_message, status_pod_uid, status_updated_at, updated_at)
                   VALUES ($1, NULL, $2, $3, 'interactive', NULL, NULL, NULL, $4, 'connected', 1,
                           'starting', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, now())
                   ON CONFLICT (environment_id) DO UPDATE SET
                     connection_id = NULL,
                     provider = EXCLUDED.provider,
                     control_url = EXCLUDED.control_url,
                     auth_mode = 'interactive',
                     client_id = NULL,
                     audience = NULL,
                     tag = NULL,
                     accept_routes = EXCLUDED.accept_routes,
                     desired_state = 'connected',
                     generation = platform_environment_tailscale.generation + 1,
                     status = 'starting',
                     tailnet_name = NULL,
                     tailscale_ip = NULL,
                     magic_dns = NULL,
                     auth_url = NULL,
                     transport = NULL,
                     error_code = NULL,
                     error_message = NULL,
                     status_pod_uid = NULL,
                     status_updated_at = NULL,
                     updated_at = now()"#,
            )
            .bind(environment_id)
            .bind(provider.as_str())
            .bind(&normalized_url)
            .bind(accept_routes)
            .execute(&mut *tx)
            .await?;
        }
        UpdateEnvironmentTailscaleInput::Reauthenticate => {
            let updated = sqlx::query(
                r#"UPDATE platform_environment_tailscale
                      SET desired_state = 'connected',
                          generation = generation + 1,
                          status = 'starting',
                          tailnet_name = NULL,
                          tailscale_ip = NULL,
                          magic_dns = NULL,
                          auth_url = NULL,
                          transport = NULL,
                          error_code = NULL,
                          error_message = NULL,
                          status_pod_uid = NULL,
                          status_updated_at = NULL,
                          updated_at = now()
                    WHERE environment_id = $1"#,
            )
            .bind(environment_id)
            .execute(&mut *tx)
            .await?;
            if updated.rows_affected() == 0 {
                return Err(coded(
                    StatusCode::BAD_REQUEST,
                    "tailscale_not_configured",
                    "this Sandbox does not have a Tailscale connection configured",
                ));
            }
        }
        UpdateEnvironmentTailscaleInput::Disconnect => {
            let updated = sqlx::query(
                r#"UPDATE platform_environment_tailscale
                      SET desired_state = 'disconnected',
                          generation = generation + 1,
                          status = 'disconnected',
                          tailnet_name = NULL,
                          tailscale_ip = NULL,
                          magic_dns = NULL,
                          auth_url = NULL,
                          transport = NULL,
                          error_code = NULL,
                          error_message = NULL,
                          status_pod_uid = NULL,
                          status_updated_at = NULL,
                          updated_at = now()
                    WHERE environment_id = $1"#,
            )
            .bind(environment_id)
            .execute(&mut *tx)
            .await?;
            if updated.rows_affected() == 0 {
                // Idempotent disconnect when no row exists: return a clean disconnected view.
                tx.commit().await?;
                return Ok(EnvironmentTailscaleView {
                    connection_id: None,
                    connection_name: None,
                    provider: TailscaleProvider::Tailscale,
                    control_url: None,
                    auth_mode: TailscaleAuthMode::Interactive,
                    client_id: None,
                    tag: None,
                    accept_routes: true,
                    desired_state: TailscaleDesiredState::Disconnected,
                    status: TailscaleRuntimeStatus::Disconnected,
                    tailnet_name: None,
                    tailscale_ip: None,
                    magic_dns: None,
                    auth_url: None,
                    transport: None,
                    error_code: None,
                    error_message: None,
                    updated_at: Utc::now(),
                });
            }
        }
    }

    let sql = format!(
        "SELECT {} FROM environments e LEFT JOIN sandbox_environment_backend b ON b.environment_id = e.id {} WHERE e.id = $1",
        environment_tailscale_cols!(),
        environment_tailscale_joins!(),
    );
    let row = sqlx::query(&sql)
        .bind(environment_id)
        .fetch_one(&mut *tx)
        .await?;
    let view = environment_tailscale_from_row(&row)?.ok_or_else(|| {
        AppError::InternalMsg("missing environment tailscale row after write".into())
    })?;
    tx.commit().await?;
    Ok(view)
}

/// Read the desired userspace Tailscale target for `WorkspaceAccess.tailscale`.
pub(crate) async fn workspace_tailscale_target(
    pool: &PgPool,
    environment_id: &str,
) -> Result<Option<WorkspaceTailscaleTarget>, sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct TargetRow {
        desired_state: String,
        generation: i64,
        provider: String,
        control_url: Option<String>,
        auth_mode: String,
        client_id: Option<String>,
        audience: Option<String>,
        tag: Option<String>,
        accept_routes: bool,
        env_name: Option<String>,
    }

    let row: Option<TargetRow> = sqlx::query_as(
        r#"SELECT ts.desired_state, ts.generation, ts.provider, ts.control_url, ts.auth_mode,
                  ts.client_id, ts.audience, ts.tag, ts.accept_routes, e.name AS env_name
             FROM platform_environment_tailscale ts
             JOIN environments e ON e.id = ts.environment_id
            WHERE ts.environment_id = $1"#,
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };
    let decode_err = |what: &str| {
        sqlx::Error::Decode(
            std::io::Error::other(format!("invalid tailscale target {what}")).into(),
        )
    };
    let hostname = row
        .env_name
        .as_deref()
        .map(sanitize_hostname)
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| sanitize_hostname(environment_id));
    Ok(Some(WorkspaceTailscaleTarget {
        desired_state: TailscaleDesiredState::parse(&row.desired_state)
            .ok_or_else(|| decode_err("desired_state"))?,
        generation: u64::try_from(row.generation).map_err(|_| decode_err("generation"))?,
        provider: TailscaleProvider::parse(&row.provider).ok_or_else(|| decode_err("provider"))?,
        control_url: row.control_url,
        auth_mode: TailscaleAuthMode::parse(&row.auth_mode)
            .ok_or_else(|| decode_err("auth_mode"))?,
        client_id: row.client_id,
        audience: row.audience,
        tag: row.tag,
        accept_routes: row.accept_routes,
        hostname,
    }))
}

/// Record a bound Pod daemon's observed Tailscale status for `generation`.
/// Stale reports for an older generation are ignored without error.
pub(crate) async fn report_tailscale_status(
    pool: &PgPool,
    environment_id: &str,
    pod_uid: &str,
    report: &TailscaleStatusReport,
) -> Result<bool, sqlx::Error> {
    let generation = i64::try_from(report.generation).unwrap_or(i64::MAX);
    let updated = sqlx::query(
        r#"UPDATE platform_environment_tailscale
              SET status = $3,
                  tailnet_name = $4,
                  tailscale_ip = $5,
                  magic_dns = $6,
                  auth_url = $7,
                  transport = $8,
                  error_code = $9,
                  error_message = $10,
                  status_pod_uid = $2,
                  status_updated_at = now(),
                  updated_at = now()
            WHERE environment_id = $1 AND generation = $11"#,
    )
    .bind(environment_id)
    .bind(pod_uid)
    .bind(report.status.as_str())
    .bind(clean_opt(&report.tailnet_name, 128))
    .bind(clean_opt(&report.tailscale_ip, 64))
    .bind(clean_opt(&report.magic_dns, 255))
    .bind(clean_auth_url(&report.auth_url))
    .bind(clean_opt(&report.transport, 64))
    .bind(clean_opt(&report.error_code, 64))
    .bind(clean_opt(&report.error_message, 512))
    .bind(generation)
    .execute(pool)
    .await?;
    Ok(updated.rows_affected() > 0)
}

fn clean_opt(value: &Option<String>, max_len: usize) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(max_len).collect())
}

fn clean_auth_url(value: &Option<String>) -> Option<String> {
    let raw = value.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
    let parsed = url::Url::parse(raw).ok()?;
    (parsed.scheme() == "https" && raw.len() <= 1024).then(|| raw.to_owned())
}

fn sanitize_hostname(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
        } else if (lower == '-' || lower == '_' || lower == ' ') && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 63 {
            break;
        }
    }
    out.trim_matches('-').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::identity::database_test_support::{organization, session};
    use crate::test_database_support::TestDatabase;

    #[test]
    fn validates_names_urls_client_ids_and_tags() {
        assert_eq!(validate_name("corp-tailnet").unwrap(), "corp-tailnet");
        assert!(validate_name("Bad Name").is_err());
        assert_eq!(
            normalize_https_control_url("https://headscale.example.com/", "/control_url").unwrap(),
            "https://headscale.example.com"
        );
        assert!(
            normalize_https_control_url("http://headscale.example.com", "/control_url").is_err()
        );
        assert_eq!(validate_client_id("k12345CNTRL").unwrap(), "k12345CNTRL");
        assert!(validate_client_id("k123?bad").is_err());
        assert_eq!(validate_tag("tag:cw-vm").unwrap(), "tag:cw-vm");
        assert!(validate_tag("cw-vm").is_err());
        assert_eq!(sanitize_hostname("API_Refactor 1!"), "api-refactor-1");
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_connection_crud_registers_oidc_audience_attaches_and_reports_status()
    -> anyhow::Result<()> {
        let db = TestDatabase::create().await?;
        let result = async {
            organization(&db, "ts-org").await?;
            let owner = session("ts-org-owner");
            let alice = session("ts-org-alice");
            let denylist = AudienceDenylist::for_deployment(
                "https://codewire.example",
                "preview.codewire.example",
                Some("https://id.codewire.example"),
            );

            // Managed Tailscale defaults off per organization until enabled by global admin.
            let list_off = list_connections(&db.pool, &owner, "ts-org")
                .await
                .expect_err("list_connections must refuse when org tailscale_enabled is false");
            assert!(matches!(
                list_off,
                AppError::Coded {
                    code: "tailscale_not_enabled",
                    ..
                }
            ));
            let create_off = create_connection(
                &db.pool,
                &denylist,
                &owner,
                "ts-org",
                CreateTailscaleConnectionInput {
                    name: "corp-tailnet".into(),
                    provider: TailscaleProvider::Tailscale,
                    control_url: None,
                    auth_mode: TailscaleAuthMode::OidcWif,
                    client_id: Some("k12345CNTRL".into()),
                    audience: None,
                    tag: Some("tag:cw-vm".into()),
                    required_group: None,
                    accept_routes: true,
                },
            )
            .await
            .expect_err("create_connection must refuse when org tailscale_enabled is false");
            assert!(matches!(
                create_off,
                AppError::Coded {
                    code: "tailscale_not_enabled",
                    ..
                }
            ));

            // Global admin enables managed Tailscale for ts-org.
            crate::api::admin::set_organization_tailscale_core(
                &db.pool,
                "ts-org-owner",
                "ts-org",
                true,
            )
            .await?;

            // Plain member cannot create an org Tailscale connection.
            let refused = create_connection(
                &db.pool,
                &denylist,
                &alice,
                "ts-org",
                CreateTailscaleConnectionInput {
                    name: "corp-tailnet".into(),
                    provider: TailscaleProvider::Tailscale,
                    control_url: None,
                    auth_mode: TailscaleAuthMode::OidcWif,
                    client_id: Some("k12345CNTRL".into()),
                    audience: None,
                    tag: Some("tag:cw-vm".into()),
                    required_group: None,
                    accept_routes: true,
                },
            )
            .await
            .expect_err("non-admin must be refused");
            assert!(matches!(refused, AppError::Coded { code: "not_org_admin", .. }));

            // Owner creates a Headscale OIDC WIF connection with default audience.
            let created = create_connection(
                &db.pool,
                &denylist,
                &owner,
                "ts-org",
                CreateTailscaleConnectionInput {
                    name: "staging-hs".into(),
                    provider: TailscaleProvider::Headscale,
                    control_url: Some("https://headscale.example.com/".into()),
                    auth_mode: TailscaleAuthMode::OidcWif,
                    client_id: Some("k99887CNTRL".into()),
                    audience: None,
                    tag: Some("tag:cw-staging".into()),
                    required_group: Some("infra".into()),
                    accept_routes: true,
                },
            )
            .await?;
            assert_eq!(
                created.control_url.as_deref(),
                Some("https://headscale.example.com")
            );
            assert_eq!(
                created.audience.as_deref(),
                Some("https://headscale.example.com/k99887CNTRL")
            );

            // Audience was automatically registered in identity_audiences with file_name = NULL.
            let registered: Option<(Option<Vec<String>>, Option<String>)> = sqlx::query_as(
                "SELECT visible_groups, file_name FROM identity_audiences \
                  WHERE org_id = $1 AND audience = $2",
            )
            .bind("ts-org")
            .bind("https://headscale.example.com/k99887CNTRL")
            .fetch_optional(&db.pool)
            .await?;
            assert_eq!(registered, Some((Some(vec!["infra".into()]), None)));

            // Create an environment, attach connection, verify WorkspaceTailscaleTarget & status report.
            sqlx::query(
                "INSERT INTO environments (id, org_id, created_by, type, name, state, desired_state, project_spec) \
                 VALUES ('ts-env-1', 'ts-org', 'ts-org-alice', 'sandbox', 'api-refactor', 'running', 'started', '{}'::jsonb)",
            )
            .execute(&db.pool)
            .await?;
            let mut tx = db.pool.begin().await?;
            attach_on_create(
                tx.as_mut(),
                "ts-org",
                "ts-env-1",
                &CreateEnvironmentTailscaleInput::Connection {
                    connection_id: created.id.clone(),
                },
            )
            .await?;
            tx.commit().await?;

            // Org member lists connections and sees environments_using = 1.
            let listed = list_connections(&db.pool, &alice, "ts-org").await?;
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].environments_using, 1);

            let target = workspace_tailscale_target(&db.pool, "ts-env-1")
                .await?
                .expect("target present");
            assert_eq!(target.generation, 1);
            assert_eq!(target.hostname, "api-refactor");
            assert_eq!(
                target.audience.as_deref(),
                Some("https://headscale.example.com/k99887CNTRL")
            );

            // Report connected status from pod-1.
            let recorded = report_tailscale_status(
                &db.pool,
                "ts-env-1",
                "pod-1",
                &TailscaleStatusReport {
                    generation: 1,
                    status: TailscaleRuntimeStatus::Connected,
                    tailnet_name: Some("staging.example.com".into()),
                    tailscale_ip: Some("100.64.0.14".into()),
                    magic_dns: Some("api-refactor.staging.example.com".into()),
                    auth_url: None,
                    transport: Some("Direct".into()),
                    error_code: None,
                    error_message: None,
                },
            )
            .await?;
            assert!(recorded);

            // Disabling org opt-in refuses new connections while still allowing Disconnect.
            crate::api::admin::set_organization_tailscale_core(
                &db.pool,
                "ts-org-owner",
                "ts-org",
                false,
            )
            .await?;
            let connect_off = update_environment_tailscale(
                &db.pool,
                &alice,
                "ts-org",
                "ts-env-1",
                UpdateEnvironmentTailscaleInput::StartInteractive {
                    control_url: None,
                    accept_routes: false,
                },
            )
            .await
            .expect_err("connect must refuse when org tailscale_enabled is false");
            assert!(matches!(
                connect_off,
                AppError::Coded {
                    code: "tailscale_not_enabled",
                    ..
                }
            ));

            // Disconnect bumps generation to 2 and clears runtime fields even while disabled.
            let disconnected = update_environment_tailscale(
                &db.pool,
                &alice,
                "ts-org",
                "ts-env-1",
                UpdateEnvironmentTailscaleInput::Disconnect,
            )
            .await?;
            assert_eq!(disconnected.desired_state, TailscaleDesiredState::Disconnected);
            assert_eq!(disconnected.status, TailscaleRuntimeStatus::Disconnected);
            assert!(disconnected.tailscale_ip.is_none());

            // Re-enable so org admin can delete the connection and verify audience cleanup.
            crate::api::admin::set_organization_tailscale_core(
                &db.pool,
                "ts-org-owner",
                "ts-org",
                true,
            )
            .await?;
            // Deleting the connection cleans up the unused non-file identity_audiences row.
            delete_connection(&db.pool, &owner, "ts-org", &created.id).await?;
            let aud_count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM identity_audiences WHERE org_id = $1 AND audience = $2",
            )
            .bind("ts-org")
            .bind("https://headscale.example.com/k99887CNTRL")
            .fetch_one(&db.pool)
            .await?;
            assert_eq!(aud_count, 0);
            Ok(())
        }
        .await;
        db.finish(result).await
    }
}
