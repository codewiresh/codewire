//! Per-Mesh automatic virtual Rex server configuration API.
//!
//! Gated per organization behind `organizations.rex_hub_enabled`.
use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::user_org_role;
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgPool, Row};
use time::OffsetDateTime;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshRexConfigView {
    pub org_id: String,
    pub network_id: String,
    pub enabled: bool,
    pub tailscale_connection_id: Option<String>,
    pub tailnet_hostname: String,
    pub allow_tailnet_members: bool,
    pub default_preset_id: Option<String>,
    pub default_credential_profile_id: Option<String>,
    pub default_visibility: String,
    pub updated_by_user_id: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(Clone, Debug)]
pub struct UpdateMeshRexConfigInput {
    pub enabled: bool,
    pub tailscale_connection_id: Option<String>,
    pub tailnet_hostname: Option<String>,
    pub allow_tailnet_members: bool,
    pub default_preset_id: Option<String>,
    pub default_credential_profile_id: Option<String>,
    pub default_visibility: Option<String>,
}

fn coded(status: StatusCode, code: &'static str, detail: impl Into<String>) -> AppError {
    AppError::Coded {
        status,
        code,
        detail: std::borrow::Cow::Owned(detail.into()),
    }
}

/// Checks org membership and fails closed with `403 rex_hub_disabled` when the
/// organization has not been opted into Rex Hub.
pub async fn require_rex_hub_enabled(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<String> {
    let role = user_org_role(pool, user, org_id).await?.ok_or_else(|| {
        coded(
            StatusCode::FORBIDDEN,
            "forbidden",
            "not a member of organization",
        )
    })?;

    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT rex_hub_enabled FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(pool)
            .await?;

    if enabled != Some(true) {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "rex_hub_disabled",
            "Rex Hub is not enabled for this organization",
        ));
    }
    Ok(role)
}

pub fn default_tailnet_hostname(network_id: &str) -> String {
    let mut slug = String::from("cw-");
    let mut last_dash = true;
    for ch in network_id.trim().chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            slug.push(c);
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.len() <= 3 {
        "cw-mesh".into()
    } else {
        slug.chars().take(63).collect()
    }
}

fn invalid(field: &'static str, message: &'static str) -> AppError {
    coded(
        StatusCode::BAD_REQUEST,
        "invalid_argument",
        format!("{field}: {message}"),
    )
}

fn validate_network_id(network_id: &str) -> AppResult<&str> {
    let trimmed = network_id.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(invalid("network_id", "must be 1..64 characters"));
    }
    Ok(trimmed)
}

fn validate_hostname(raw: Option<&str>, network_id: &str) -> AppResult<String> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default_tailnet_hostname(network_id));
    };
    let valid = !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid {
        return Err(invalid(
            "tailnet_hostname",
            "must be 1..63 lowercase DNS label characters (a-z, 0-9, -)",
        ));
    }
    Ok(value.to_owned())
}

fn validate_visibility(raw: Option<&str>) -> AppResult<String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("private") => Ok("private".into()),
        Some("organization") => Ok("organization".into()),
        Some(_) => Err(invalid(
            "default_visibility",
            "must be 'private' or 'organization'",
        )),
    }
}

fn row_to_view(row: &sqlx::postgres::PgRow) -> AppResult<MeshRexConfigView> {
    Ok(MeshRexConfigView {
        org_id: row.try_get("org_id")?,
        network_id: row.try_get("network_id")?,
        enabled: row.try_get("enabled")?,
        tailscale_connection_id: row.try_get("tailscale_connection_id")?,
        tailnet_hostname: row.try_get("tailnet_hostname")?,
        allow_tailnet_members: row.try_get("allow_tailnet_members")?,
        default_preset_id: row.try_get("default_preset_id")?,
        default_credential_profile_id: row.try_get("default_credential_profile_id")?,
        default_visibility: row.try_get("default_visibility")?,
        updated_by_user_id: row.try_get("updated_by_user_id")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

pub async fn get_mesh_rex_config(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    network_id: &str,
) -> AppResult<MeshRexConfigView> {
    require_rex_hub_enabled(pool, user, org_id).await?;
    let network_id = validate_network_id(network_id)?;

    let row = sqlx::query(
        r#"SELECT org_id, network_id, enabled, tailscale_connection_id, tailnet_hostname,
                  allow_tailnet_members, default_preset_id, default_credential_profile_id,
                  default_visibility, updated_by_user_id, created_at, updated_at
           FROM mesh_rex_configs
           WHERE org_id = $1 AND network_id = $2"#,
    )
    .bind(org_id)
    .bind(network_id)
    .fetch_optional(pool)
    .await?;

    if let Some(row) = row {
        return row_to_view(&row);
    }

    let now = OffsetDateTime::now_utc();
    Ok(MeshRexConfigView {
        org_id: org_id.to_owned(),
        network_id: network_id.to_owned(),
        enabled: false,
        tailscale_connection_id: None,
        tailnet_hostname: default_tailnet_hostname(network_id),
        allow_tailnet_members: false,
        default_preset_id: None,
        default_credential_profile_id: None,
        default_visibility: "private".into(),
        updated_by_user_id: None,
        created_at: now,
        updated_at: now,
    })
}

pub async fn list_mesh_rex_configs(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<Vec<MeshRexConfigView>> {
    require_rex_hub_enabled(pool, user, org_id).await?;

    let rows = sqlx::query(
        r#"SELECT org_id, network_id, enabled, tailscale_connection_id, tailnet_hostname,
                  allow_tailnet_members, default_preset_id, default_credential_profile_id,
                  default_visibility, updated_by_user_id, created_at, updated_at
           FROM mesh_rex_configs
           WHERE org_id = $1
           ORDER BY network_id ASC"#,
    )
    .bind(org_id)
    .fetch_all(pool)
    .await?;

    rows.iter().map(row_to_view).collect()
}

pub async fn update_mesh_rex_config(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    network_id: &str,
    input: UpdateMeshRexConfigInput,
) -> AppResult<MeshRexConfigView> {
    let role = require_rex_hub_enabled(pool, user, org_id).await?;
    if !matches!(role.as_str(), "owner" | "admin") {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only organization owners and admins may update Mesh Rex Hub settings",
        ));
    }
    let network_id = validate_network_id(network_id)?;
    let hostname = validate_hostname(input.tailnet_hostname.as_deref(), network_id)?;
    let visibility = validate_visibility(input.default_visibility.as_deref())?;

    let mut tx = pool.begin().await?;

    // Verify optional references belong to this exact organization (no cross-org IDOR).
    if let Some(conn_id) = input.tailscale_connection_id.as_deref() {
        let exists: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM platform_tailscale_connections WHERE id = $1 AND org_id = $2",
        )
        .bind(conn_id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            return Err(invalid(
                "tailscale_connection_id",
                "tailscale connection not found in this organization",
            ));
        }
    }

    if let Some(preset_id) = input.default_preset_id.as_deref() {
        let exists: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM environment_presets WHERE id = $1 AND (org_id = $2 OR org_id IS NULL)",
        )
        .bind(preset_id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            return Err(invalid(
                "default_preset_id",
                "preset not found in this organization",
            ));
        }
    }

    if let Some(profile_id) = input.default_credential_profile_id.as_deref() {
        let exists: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM platform_access_profiles WHERE id = $1 AND org_id = $2",
        )
        .bind(profile_id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            return Err(invalid(
                "default_credential_profile_id",
                "credential profile not found in this organization",
            ));
        }
    }

    let row = sqlx::query(
        r#"INSERT INTO mesh_rex_configs (
               org_id, network_id, enabled, tailscale_connection_id, tailnet_hostname,
               allow_tailnet_members, default_preset_id, default_credential_profile_id,
               default_visibility, updated_by_user_id, created_at, updated_at
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW(), NOW())
           ON CONFLICT (org_id, network_id) DO UPDATE SET
               enabled = EXCLUDED.enabled,
               tailscale_connection_id = EXCLUDED.tailscale_connection_id,
               tailnet_hostname = EXCLUDED.tailnet_hostname,
               allow_tailnet_members = EXCLUDED.allow_tailnet_members,
               default_preset_id = EXCLUDED.default_preset_id,
               default_credential_profile_id = EXCLUDED.default_credential_profile_id,
               default_visibility = EXCLUDED.default_visibility,
               updated_by_user_id = EXCLUDED.updated_by_user_id,
               updated_at = NOW()
           RETURNING org_id, network_id, enabled, tailscale_connection_id, tailnet_hostname,
                     allow_tailnet_members, default_preset_id, default_credential_profile_id,
                     default_visibility, updated_by_user_id, created_at, updated_at"#,
    )
    .bind(org_id)
    .bind(network_id)
    .bind(input.enabled)
    .bind(input.tailscale_connection_id.as_deref())
    .bind(&hostname)
    .bind(input.allow_tailnet_members)
    .bind(input.default_preset_id.as_deref())
    .bind(input.default_credential_profile_id.as_deref())
    .bind(&visibility)
    .bind(&user.user_id)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), 'mesh.rex_config.updated', $1, $2, 'info')"#,
    )
    .bind(&user.user_id)
    .bind(serde_json::json!({
        "org_id": org_id,
        "network_id": network_id,
        "enabled": input.enabled,
        "tailnet_hostname": hostname,
        "allow_tailnet_members": input.allow_tailnet_members,
        "default_visibility": visibility,
    }))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    row_to_view(&row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_hostname_sanitizes_network_id() {
        assert_eq!(
            default_tailnet_hostname("Payments_Team"),
            "cw-payments-team"
        );
        assert_eq!(default_tailnet_hostname("prod-ops"), "cw-prod-ops");
        assert_eq!(default_tailnet_hostname("___"), "cw-mesh");
    }

    #[test]
    fn validate_hostname_rejects_bad_dns_labels() {
        assert!(validate_hostname(Some("cw-dev"), "dev").is_ok());
        assert!(validate_hostname(Some("-bad"), "dev").is_err());
        assert!(validate_hostname(Some("UPPER"), "dev").is_err());
        assert!(validate_hostname(Some("bad.dot"), "dev").is_err());
        assert_eq!(validate_hostname(None, "dev").unwrap(), "cw-dev");
    }
}

#[cfg(test)]
mod database_tests;
