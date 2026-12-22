//! Organization-level OpenTelemetry export CRUD & `TestOrgOtelConnection` service logic (`#7761`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use codewire_protected_store::secret_envelope::EncryptedTenantSecret;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::error::{AppError, AppResult};
use codewire_server_core::org::user_org_role;
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::exporter::CircuitBreakerState;
use super::otlp_wire::{
    OtelResourceContext, encode_test_logs, encode_test_metrics, encode_test_traces,
};
use super::transport::{OtelHttpClient, OtelSendOutcome, OtelSignal};
use super::{
    MAX_ORG_OTEL_HEADERS, OrgOtelPlanEligibility, OrgOtelValidationError, decrypt_org_otel_header,
    encrypt_org_otel_header, resolve_org_otel_plan_eligibility,
    validate_and_canonicalize_endpoint_url, validate_header_name, validate_header_value,
};
use crate::api::ApiState;

/// Per-organization sliding-window rate limit for `TestOrgOtelConnection` (`SPEC.md` §12).
pub const TEST_CONNECTION_MAX_REQUESTS: usize = 10;
pub const TEST_CONNECTION_WINDOW: Duration = Duration::from_secs(60);

/// Closed-set delivery state mirrored to `OrgOtelDeliveryState` in protobuf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrgOtelDeliveryStateValue {
    NotConfigured,
    Disabled,
    PausedPlanIneligible,
    Healthy,
    Degraded,
    CircuitOpen,
}

/// Write-only metadata for one stored custom OTLP header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgOtelHeaderMetadataView {
    pub name: String,
    pub is_set: bool,
    pub updated_at: OffsetDateTime,
}

/// Delivery health snapshot for an organization's OTLP export configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgOtelDeliveryStatusView {
    pub state: OrgOtelDeliveryStateValue,
    pub last_delivery_at: Option<OffsetDateTime>,
    pub last_success_at: Option<OffsetDateTime>,
    pub last_error_at: Option<OffsetDateTime>,
    pub last_http_status: Option<i32>,
    pub last_error_code: String,
    pub last_error_summary: String,
    pub consecutive_failures: i32,
    pub circuit_open_until: Option<OffsetDateTime>,
}

/// Read view of an organization's OTLP export configuration (header values never present).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgOtelConfigView {
    pub org_id: String,
    pub enabled: bool,
    pub endpoint_url: String,
    pub metrics_enabled: bool,
    pub traces_enabled: bool,
    pub logs_enabled: bool,
    pub headers: Vec<OrgOtelHeaderMetadataView>,
    pub updated_by_user_id: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Result of `GetOrgOtelConfig`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetOrgOtelConfigResult {
    pub plan_eligible: bool,
    pub current_plan_key: String,
    pub config: Option<OrgOtelConfigView>,
    pub delivery_status: OrgOtelDeliveryStatusView,
}

/// One per-header mutation sent to `UpdateOrgOtelConfig`.
#[derive(Clone)]
pub enum HeaderMutationAction {
    KeepExisting,
    SetValue(Zeroizing<String>),
    Remove,
}

/// Parsed header mutation entry for `UpdateOrgOtelConfig`.
#[derive(Clone)]
pub struct HeaderMutationInput {
    pub name: String,
    pub action: HeaderMutationAction,
}

/// Input to `UpdateOrgOtelConfig`.
#[derive(Clone)]
pub struct UpdateOrgOtelConfigInput {
    pub org_id: String,
    pub enabled: bool,
    pub endpoint_url: String,
    pub metrics_enabled: bool,
    pub traces_enabled: bool,
    pub logs_enabled: bool,
    pub headers: Vec<HeaderMutationInput>,
}

/// Result of `UpdateOrgOtelConfig`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdateOrgOtelConfigResult {
    pub config: OrgOtelConfigView,
    pub delivery_status: OrgOtelDeliveryStatusView,
}

/// Per-signal outcome returned by `TestOrgOtelConnection`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgOtelSignalTestOutcome {
    pub signal: OtelSignal,
    pub ok: bool,
    pub http_status: Option<i32>,
    pub latency_ms: u32,
    pub error_code: String,
    pub error_summary: String,
}

/// Result of `TestOrgOtelConnection`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestOrgOtelConnectionResult {
    pub ok: bool,
    pub results: Vec<OrgOtelSignalTestOutcome>,
    pub delivery_status: OrgOtelDeliveryStatusView,
}

/// Process-local sliding-window rate limiter enforcing 10 `TestOrgOtelConnection`
/// calls per minute per organization (`SPEC.md` §12).
pub struct OrgOtelTestRateLimiter {
    max_requests: usize,
    window: Duration,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Default for OrgOtelTestRateLimiter {
    fn default() -> Self {
        Self::new(TEST_CONNECTION_MAX_REQUESTS, TEST_CONNECTION_WINDOW)
    }
}

impl OrgOtelTestRateLimiter {
    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            max_requests,
            window,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Attempts to consume one slot for `org_id` at `now`. Returns `false` if
    /// the organization has already exhausted its window.
    pub fn check_and_record(&self, org_id: &str, now: Instant) -> bool {
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let cutoff = now.checked_sub(self.window);
        let entries = buckets.entry(org_id.to_owned()).or_default();
        if let Some(cutoff) = cutoff {
            while entries.front().is_some_and(|&ts| ts <= cutoff) {
                entries.pop_front();
            }
        }
        if entries.len() >= self.max_requests {
            return false;
        }
        entries.push_back(now);
        true
    }
}

#[derive(Debug, sqlx::FromRow)]
struct OrgOtelConfigRow {
    org_id: String,
    enabled: bool,
    endpoint_url: String,
    metrics_enabled: bool,
    traces_enabled: bool,
    logs_enabled: bool,
    last_delivery_at: Option<OffsetDateTime>,
    last_success_at: Option<OffsetDateTime>,
    last_error_at: Option<OffsetDateTime>,
    last_http_status: Option<i32>,
    last_error_code: Option<String>,
    last_error_summary: Option<String>,
    consecutive_failures: i32,
    circuit_open_until: Option<OffsetDateTime>,
    updated_by: Option<String>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

#[derive(Debug, sqlx::FromRow)]
struct OrgOtelHeaderMetaRow {
    header_name: String,
    updated_at: OffsetDateTime,
}

#[derive(Debug, sqlx::FromRow)]
struct OrgOtelEncryptedHeaderRow {
    header_name: String,
    header_name_lower: String,
    dek_id: String,
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    format: i16,
}

fn plan_upgrade_required_error() -> AppError {
    AppError::Coded {
        status: StatusCode::PRECONDITION_FAILED,
        code: "plan_upgrade_required",
        detail: "organization OpenTelemetry export requires a plan priced at $100/month or higher (Max, Ultra, or unlimited)"
            .into(),
    }
}

fn otel_export_disabled_error() -> AppError {
    AppError::Coded {
        status: StatusCode::FORBIDDEN,
        code: "otel_export_disabled",
        detail: "OpenTelemetry export is not enabled for this organization".into(),
    }
}

fn rate_limited_error() -> AppError {
    AppError::Coded {
        status: StatusCode::TOO_MANY_REQUESTS,
        code: "rate_limited",
        detail: "too many OpenTelemetry connection tests; try again in a minute".into(),
    }
}

fn validation_app_error(err: OrgOtelValidationError) -> AppError {
    AppError::BadRequest(err.to_string().into())
}

async fn require_org_admin(pool: &PgPool, user: &AuthUser, org_id: &str) -> AppResult<()> {
    if org_id.trim().is_empty() {
        return Err(AppError::BadRequest("org_id is required".into()));
    }
    let Some(role) = user_org_role(pool, user, org_id).await? else {
        return Err(AppError::NotFound("organization not found".into()));
    };
    if !matches!(role.as_str(), "owner" | "admin") {
        return Err(AppError::Coded {
            status: StatusCode::FORBIDDEN,
            code: "org_admin_required",
            detail: "organization owner or admin role is required".into(),
        });
    }
    Ok(())
}

async fn require_org_otel_enabled(pool: &PgPool, org_id: &str) -> AppResult<()> {
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT otel_export_enabled FROM organizations \
         WHERE id = $1 AND deletion_state = 'active' AND suspended_at IS NULL",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)?;
    if enabled != Some(true) {
        return Err(otel_export_disabled_error());
    }
    Ok(())
}

fn build_delivery_status(
    row: Option<&OrgOtelConfigRow>,
    eligibility: &OrgOtelPlanEligibility,
    now: OffsetDateTime,
) -> OrgOtelDeliveryStatusView {
    let Some(row) = row else {
        return OrgOtelDeliveryStatusView {
            state: OrgOtelDeliveryStateValue::NotConfigured,
            last_delivery_at: None,
            last_success_at: None,
            last_error_at: None,
            last_http_status: None,
            last_error_code: String::new(),
            last_error_summary: String::new(),
            consecutive_failures: 0,
            circuit_open_until: None,
        };
    };

    let state = if !row.enabled {
        OrgOtelDeliveryStateValue::Disabled
    } else if !eligibility.eligible {
        OrgOtelDeliveryStateValue::PausedPlanIneligible
    } else if row.circuit_open_until.is_some_and(|until| until > now) {
        OrgOtelDeliveryStateValue::CircuitOpen
    } else if row.consecutive_failures > 0 {
        OrgOtelDeliveryStateValue::Degraded
    } else {
        OrgOtelDeliveryStateValue::Healthy
    };

    OrgOtelDeliveryStatusView {
        state,
        last_delivery_at: row.last_delivery_at,
        last_success_at: row.last_success_at,
        last_error_at: row.last_error_at,
        last_http_status: row.last_http_status,
        last_error_code: row.last_error_code.clone().unwrap_or_default(),
        last_error_summary: row.last_error_summary.clone().unwrap_or_default(),
        consecutive_failures: row.consecutive_failures,
        circuit_open_until: row.circuit_open_until,
    }
}

async fn fetch_config_row(pool: &PgPool, org_id: &str) -> AppResult<Option<OrgOtelConfigRow>> {
    sqlx::query_as(
        r#"SELECT org_id, enabled, endpoint_url, metrics_enabled, traces_enabled, logs_enabled,
                  last_delivery_at, last_success_at, last_error_at, last_http_status,
                  last_error_code, last_error_summary, consecutive_failures,
                  circuit_open_until, updated_by, created_at, updated_at
             FROM org_otel_configs
            WHERE org_id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}

async fn fetch_header_metadata(
    pool: &PgPool,
    org_id: &str,
) -> AppResult<Vec<OrgOtelHeaderMetadataView>> {
    let rows: Vec<OrgOtelHeaderMetaRow> = sqlx::query_as(
        r#"SELECT header_name, updated_at
             FROM org_otel_headers
            WHERE org_id = $1
            ORDER BY header_name_lower ASC"#,
    )
    .bind(org_id)
    .fetch_all(pool)
    .await
    .map_err(AppError::from)?;

    Ok(rows
        .into_iter()
        .map(|row| OrgOtelHeaderMetadataView {
            name: row.header_name,
            is_set: true,
            updated_at: row.updated_at,
        })
        .collect())
}

fn config_row_to_view(
    row: OrgOtelConfigRow,
    headers: Vec<OrgOtelHeaderMetadataView>,
) -> OrgOtelConfigView {
    OrgOtelConfigView {
        org_id: row.org_id,
        enabled: row.enabled,
        endpoint_url: row.endpoint_url,
        metrics_enabled: row.metrics_enabled,
        traces_enabled: row.traces_enabled,
        logs_enabled: row.logs_enabled,
        headers,
        updated_by_user_id: row.updated_by.unwrap_or_default(),
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

async fn record_otel_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    action: &str,
    user_id: &str,
    metadata: serde_json::Value,
) -> AppResult<()> {
    let id = uuid::Uuid::new_v4().simple().to_string();
    sqlx::query(
        r#"INSERT INTO audit_logs
               (id, timestamp, action, user_id, ip_address, user_agent, metadata, severity)
           VALUES ($1, NOW(), $2, $3, '', '', $4, 'info')"#,
    )
    .bind(&id)
    .bind(action)
    .bind(user_id)
    .bind(metadata)
    .execute(&mut **tx)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// `OrgOtelService.GetOrgOtelConfig` core implementation.
pub async fn get_org_otel_config_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<GetOrgOtelConfigResult> {
    require_org_admin(&state.pool, user, org_id).await?;
    require_org_otel_enabled(&state.pool, org_id).await?;
    let eligibility = resolve_org_otel_plan_eligibility(&state.pool, org_id).await?;
    let row = fetch_config_row(&state.pool, org_id).await?;
    let delivery_status =
        build_delivery_status(row.as_ref(), &eligibility, OffsetDateTime::now_utc());
    let config = match row {
        Some(row) => {
            let headers = fetch_header_metadata(&state.pool, org_id).await?;
            Some(config_row_to_view(row, headers))
        }
        None => None,
    };

    Ok(GetOrgOtelConfigResult {
        plan_eligible: eligibility.eligible,
        current_plan_key: eligibility.current_plan_key,
        config,
        delivery_status,
    })
}

enum ParsedHeaderAction {
    KeepExisting {
        display_name: String,
    },
    SetValue {
        display_name: String,
        value: Zeroizing<String>,
    },
    Remove,
}

fn validate_header_mutations(
    mutations: &[HeaderMutationInput],
) -> Result<BTreeMap<String, ParsedHeaderAction>, OrgOtelValidationError> {
    let mut parsed = BTreeMap::new();
    for mutation in mutations {
        let (display_name, lower) = validate_header_name(&mutation.name)?;
        if parsed.contains_key(&lower) {
            return Err(OrgOtelValidationError::InvalidHeaderName);
        }
        let action = match &mutation.action {
            HeaderMutationAction::KeepExisting => ParsedHeaderAction::KeepExisting { display_name },
            HeaderMutationAction::SetValue(value) => {
                validate_header_value(value.as_str())?;
                ParsedHeaderAction::SetValue {
                    display_name,
                    value: value.clone(),
                }
            }
            HeaderMutationAction::Remove => ParsedHeaderAction::Remove,
        };
        parsed.insert(lower, action);
    }
    Ok(parsed)
}

/// `OrgOtelService.UpdateOrgOtelConfig` core implementation.
pub async fn update_org_otel_config_core(
    state: &ApiState,
    user: &AuthUser,
    input: UpdateOrgOtelConfigInput,
) -> AppResult<UpdateOrgOtelConfigResult> {
    require_org_admin(&state.pool, user, &input.org_id).await?;
    require_org_otel_enabled(&state.pool, &input.org_id).await?;
    let eligibility = resolve_org_otel_plan_eligibility(&state.pool, &input.org_id).await?;
    let existing = fetch_config_row(&state.pool, &input.org_id).await?;

    if !eligibility.eligible {
        // Downgraded organizations may still disable an existing config, but
        // cannot create a new config or enable export (`SPEC.md` §12).
        let can_disable_existing = existing.is_some() && !input.enabled;
        if !can_disable_existing {
            return Err(plan_upgrade_required_error());
        }
    }

    let reserved_hosts = state.secrets.reserved_hosts().deployment_host_patterns();
    let canonical_endpoint =
        validate_and_canonicalize_endpoint_url(&input.endpoint_url, &reserved_hosts)
            .map_err(validation_app_error)?;
    let parsed_mutations =
        validate_header_mutations(&input.headers).map_err(validation_app_error)?;

    let mut tx = state.pool.begin().await.map_err(AppError::from)?;

    let existing_headers: Vec<String> = sqlx::query_scalar(
        "SELECT header_name_lower FROM org_otel_headers WHERE org_id = $1 FOR UPDATE",
    )
    .bind(&input.org_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(AppError::from)?;
    let existing_set: BTreeSet<String> = existing_headers.into_iter().collect();

    let mut resulting_set = existing_set.clone();
    let mut needs_dek = false;
    for (lower, action) in &parsed_mutations {
        match action {
            ParsedHeaderAction::KeepExisting { .. } => {
                if !existing_set.contains(lower) {
                    return Err(AppError::BadRequest(
                        format!("header '{lower}' does not exist and cannot use keep_existing")
                            .into(),
                    ));
                }
            }
            ParsedHeaderAction::SetValue { .. } => {
                needs_dek = true;
                resulting_set.insert(lower.clone());
            }
            ParsedHeaderAction::Remove => {
                resulting_set.remove(lower);
            }
        }
    }
    if resulting_set.len() > MAX_ORG_OTEL_HEADERS {
        return Err(validation_app_error(OrgOtelValidationError::TooManyHeaders));
    }

    // Initialize log cursors to NOW() when logs_enabled is enabled so
    // historical audit/lifecycle logs are never replayed (`SPEC.md` §12).
    let saved_row: OrgOtelConfigRow = sqlx::query_as(
        r#"INSERT INTO org_otel_configs (
               org_id, enabled, endpoint_url, metrics_enabled, traces_enabled, logs_enabled,
               logs_sandbox_cursor_at, logs_org_cursor_at, created_by, updated_by
           )
           VALUES (
               $1, $2, $3, $4, $5, $6,
               CASE WHEN $6 THEN NOW() ELSE NULL END,
               CASE WHEN $6 THEN NOW() ELSE NULL END,
               $7, $7
           )
           ON CONFLICT (org_id) DO UPDATE SET
               enabled = EXCLUDED.enabled,
               endpoint_url = EXCLUDED.endpoint_url,
               metrics_enabled = EXCLUDED.metrics_enabled,
               traces_enabled = EXCLUDED.traces_enabled,
               logs_enabled = EXCLUDED.logs_enabled,
               logs_sandbox_cursor_at = CASE
                   WHEN EXCLUDED.logs_enabled AND org_otel_configs.logs_sandbox_cursor_at IS NULL
                   THEN NOW()
                   ELSE org_otel_configs.logs_sandbox_cursor_at
               END,
               logs_org_cursor_at = CASE
                   WHEN EXCLUDED.logs_enabled AND org_otel_configs.logs_org_cursor_at IS NULL
                   THEN NOW()
                   ELSE org_otel_configs.logs_org_cursor_at
               END,
               updated_by = EXCLUDED.updated_by,
               updated_at = NOW()
           RETURNING org_id, enabled, endpoint_url, metrics_enabled, traces_enabled, logs_enabled,
                     last_delivery_at, last_success_at, last_error_at, last_http_status,
                     last_error_code, last_error_summary, consecutive_failures,
                     circuit_open_until, updated_by, created_at, updated_at"#,
    )
    .bind(&input.org_id)
    .bind(input.enabled)
    .bind(&canonical_endpoint)
    .bind(input.metrics_enabled)
    .bind(input.traces_enabled)
    .bind(input.logs_enabled)
    .bind(&user.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(AppError::from)?;

    let dek_pair = if needs_dek {
        Some(
            state
                .secrets
                .ensure_org_dek_in_tx(&mut tx, &input.org_id)
                .await
                .map_err(|err| {
                    AppError::Internal(anyhow::anyhow!("failed to load org DEK: {err}"))
                })?,
        )
    } else {
        None
    };

    for (lower, action) in parsed_mutations {
        match action {
            ParsedHeaderAction::KeepExisting { display_name } => {
                sqlx::query(
                    "UPDATE org_otel_headers SET header_name = $3 \
                     WHERE org_id = $1 AND header_name_lower = $2",
                )
                .bind(&input.org_id)
                .bind(&lower)
                .bind(&display_name)
                .execute(&mut *tx)
                .await
                .map_err(AppError::from)?;
            }
            ParsedHeaderAction::SetValue {
                display_name,
                value,
            } => {
                let (dek_id, dek) = dek_pair
                    .as_ref()
                    .expect("DEK loaded whenever any SetValue mutation is present");
                let envelope =
                    encrypt_org_otel_header(dek, &input.org_id, &lower, value.as_bytes()).map_err(
                        |err| {
                            AppError::Internal(anyhow::anyhow!(
                                "failed to encrypt OTLP header: {err}"
                            ))
                        },
                    )?;
                sqlx::query(
                    r#"INSERT INTO org_otel_headers (
                           org_id, header_name, header_name_lower, dek_id, scope,
                           ciphertext, nonce, format
                       )
                       VALUES ($1, $2, $3, $4, 'org', $5, $6, $7)
                       ON CONFLICT (org_id, header_name_lower) DO UPDATE SET
                           header_name = EXCLUDED.header_name,
                           dek_id = EXCLUDED.dek_id,
                           ciphertext = EXCLUDED.ciphertext,
                           nonce = EXCLUDED.nonce,
                           format = EXCLUDED.format,
                           updated_at = NOW()"#,
                )
                .bind(&input.org_id)
                .bind(&display_name)
                .bind(&lower)
                .bind(dek_id)
                .bind(&envelope.ciphertext)
                .bind(&envelope.nonce)
                .bind(envelope.format)
                .execute(&mut *tx)
                .await
                .map_err(AppError::from)?;
            }
            ParsedHeaderAction::Remove => {
                sqlx::query(
                    "DELETE FROM org_otel_headers WHERE org_id = $1 AND header_name_lower = $2",
                )
                .bind(&input.org_id)
                .bind(&lower)
                .execute(&mut *tx)
                .await
                .map_err(AppError::from)?;
            }
        }
    }

    let header_rows: Vec<OrgOtelHeaderMetaRow> = sqlx::query_as(
        r#"SELECT header_name, updated_at
             FROM org_otel_headers
            WHERE org_id = $1
            ORDER BY header_name_lower ASC"#,
    )
    .bind(&input.org_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(AppError::from)?;

    let header_names: Vec<String> = header_rows.iter().map(|r| r.header_name.clone()).collect();
    let audit_action = if !saved_row.enabled && existing.as_ref().is_some_and(|e| e.enabled) {
        "organization.otel.disabled"
    } else {
        "organization.otel.updated"
    };
    record_otel_audit_in_tx(
        &mut tx,
        audit_action,
        &user.user_id,
        serde_json::json!({
            "organization_id": saved_row.org_id,
            "endpoint_url": saved_row.endpoint_url,
            "enabled": saved_row.enabled,
            "metrics_enabled": saved_row.metrics_enabled,
            "traces_enabled": saved_row.traces_enabled,
            "logs_enabled": saved_row.logs_enabled,
            "header_names": header_names,
        }),
    )
    .await?;

    tx.commit().await.map_err(AppError::from)?;

    let delivery_status =
        build_delivery_status(Some(&saved_row), &eligibility, OffsetDateTime::now_utc());
    let headers = header_rows
        .into_iter()
        .map(|row| OrgOtelHeaderMetadataView {
            name: row.header_name,
            is_set: true,
            updated_at: row.updated_at,
        })
        .collect();

    Ok(UpdateOrgOtelConfigResult {
        config: config_row_to_view(saved_row, headers),
        delivery_status,
    })
}

/// `OrgOtelService.DeleteOrgOtelConfig` core implementation.
///
/// Always permitted for org owners/admins regardless of current plan so
/// downgraded organizations can purge stored state (`SPEC.md` §12).
pub async fn delete_org_otel_config_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<bool> {
    require_org_admin(&state.pool, user, org_id).await?;
    require_org_otel_enabled(&state.pool, org_id).await?;
    let mut tx = state.pool.begin().await.map_err(AppError::from)?;

    let existing_endpoint: Option<String> = sqlx::query_scalar(
        "SELECT endpoint_url FROM org_otel_configs WHERE org_id = $1 FOR UPDATE",
    )
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from)?;

    let Some(endpoint_url) = existing_endpoint else {
        tx.commit().await.map_err(AppError::from)?;
        return Ok(false);
    };

    let header_names: Vec<String> = sqlx::query_scalar(
        "SELECT header_name FROM org_otel_headers WHERE org_id = $1 ORDER BY header_name_lower ASC",
    )
    .bind(org_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(AppError::from)?;

    sqlx::query("DELETE FROM org_otel_configs WHERE org_id = $1")
        .bind(org_id)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from)?;

    record_otel_audit_in_tx(
        &mut tx,
        "organization.otel.deleted",
        &user.user_id,
        serde_json::json!({
            "organization_id": org_id,
            "endpoint_url": endpoint_url,
            "header_names": header_names,
        }),
    )
    .await?;

    tx.commit().await.map_err(AppError::from)?;
    Ok(true)
}

/// `OrgOtelService.TestOrgOtelConnection` core implementation.
pub async fn test_org_otel_connection_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<TestOrgOtelConnectionResult> {
    let reserved_hosts = state.secrets.reserved_hosts().deployment_host_patterns();
    let client = OtelHttpClient::new(reserved_hosts)
        .map_err(|err| AppError::Internal(anyhow::anyhow!("failed to build OTLP client: {err}")))?;
    test_org_otel_connection_with_client(state, user, org_id, &client).await
}

pub(crate) async fn test_org_otel_connection_with_client(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    client: &OtelHttpClient,
) -> AppResult<TestOrgOtelConnectionResult> {
    require_org_admin(&state.pool, user, org_id).await?;
    require_org_otel_enabled(&state.pool, org_id).await?;
    let eligibility = resolve_org_otel_plan_eligibility(&state.pool, org_id).await?;
    if !eligibility.eligible {
        return Err(plan_upgrade_required_error());
    }

    if !state
        .org_otel_test_rate_limiter
        .check_and_record(org_id, Instant::now())
    {
        return Err(rate_limited_error());
    }

    let config = fetch_config_row(&state.pool, org_id)
        .await?
        .ok_or_else(|| AppError::NotFound("OpenTelemetry export is not configured".into()))?;

    let org_slug: String = sqlx::query_scalar("SELECT slug FROM organizations WHERE id = $1")
        .bind(org_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AppError::from)?
        .unwrap_or_else(|| org_id.to_owned());

    let decrypted_headers = load_and_decrypt_headers(state, org_id).await?;
    let header_names: Vec<String> = decrypted_headers.iter().map(|(k, _)| k.clone()).collect();

    let mut signals = Vec::new();
    if config.metrics_enabled {
        signals.push(OtelSignal::Metrics);
    }
    if config.traces_enabled {
        signals.push(OtelSignal::Traces);
    }
    if config.logs_enabled {
        signals.push(OtelSignal::Logs);
    }
    if signals.is_empty() {
        signals.push(OtelSignal::Metrics);
    }

    let resource_ctx = OtelResourceContext {
        org_id: org_id.to_owned(),
        org_slug,
        deployment_env: std::env::var("CODEWIRE_DEPLOYMENT_ENV")
            .unwrap_or_else(|_| "cloud".to_owned()),
    };
    let now_nanos = u64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos()).unwrap_or(0);

    let mut results = Vec::with_capacity(signals.len());
    let mut last_failure: Option<OtelSendOutcome> = None;
    let mut last_http_status: Option<i32> = None;

    for signal in signals {
        let payload = match signal {
            OtelSignal::Metrics => encode_test_metrics(&resource_ctx, now_nanos),
            OtelSignal::Traces => encode_test_traces(&resource_ctx, now_nanos),
            OtelSignal::Logs => encode_test_logs(&resource_ctx, now_nanos),
        };
        let outcome = client
            .send_signal(&config.endpoint_url, signal, &decrypted_headers, payload)
            .await;
        if outcome.http_status.is_some() {
            last_http_status = outcome.http_status;
        }
        if !outcome.ok {
            last_failure = Some(outcome.clone());
        }
        results.push(OrgOtelSignalTestOutcome {
            signal,
            ok: outcome.ok,
            http_status: outcome.http_status,
            latency_ms: outcome.latency_ms,
            error_code: outcome
                .error_code
                .map(|c| c.as_str().to_owned())
                .unwrap_or_default(),
            error_summary: outcome.error_summary,
        });
    }

    let all_ok = last_failure.is_none();
    let now = OffsetDateTime::now_utc();
    let mut breaker = CircuitBreakerState {
        consecutive_failures: config.consecutive_failures,
        circuit_open_until: config.circuit_open_until,
    };
    if all_ok {
        breaker.record_success();
    } else {
        breaker.record_failure(now);
    }

    let mut tx = state.pool.begin().await.map_err(AppError::from)?;
    let updated_row: OrgOtelConfigRow = if all_ok {
        sqlx::query_as(
            r#"UPDATE org_otel_configs
                  SET last_delivery_at = $2,
                      last_success_at = $2,
                      last_http_status = $3,
                      last_error_code = NULL,
                      last_error_summary = NULL,
                      consecutive_failures = 0,
                      circuit_open_until = NULL
                WHERE org_id = $1
            RETURNING org_id, enabled, endpoint_url, metrics_enabled, traces_enabled, logs_enabled,
                      last_delivery_at, last_success_at, last_error_at, last_http_status,
                      last_error_code, last_error_summary, consecutive_failures,
                      circuit_open_until, updated_by, created_at, updated_at"#,
        )
        .bind(org_id)
        .bind(now)
        .bind(last_http_status)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::from)?
    } else {
        let failure = last_failure
            .as_ref()
            .expect("last_failure is Some when !all_ok");
        let err_code = failure
            .error_code
            .map(|c| c.as_str())
            .unwrap_or("transport_error");
        sqlx::query_as(
            r#"UPDATE org_otel_configs
                  SET last_delivery_at = $2,
                      last_error_at = $2,
                      last_http_status = $3,
                      last_error_code = $4,
                      last_error_summary = $5,
                      consecutive_failures = $6,
                      circuit_open_until = $7
                WHERE org_id = $1
            RETURNING org_id, enabled, endpoint_url, metrics_enabled, traces_enabled, logs_enabled,
                      last_delivery_at, last_success_at, last_error_at, last_http_status,
                      last_error_code, last_error_summary, consecutive_failures,
                      circuit_open_until, updated_by, created_at, updated_at"#,
        )
        .bind(org_id)
        .bind(now)
        .bind(failure.http_status)
        .bind(err_code)
        .bind(&failure.error_summary)
        .bind(breaker.consecutive_failures)
        .bind(breaker.circuit_open_until)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::from)?
    };

    record_otel_audit_in_tx(
        &mut tx,
        "organization.otel.tested",
        &user.user_id,
        serde_json::json!({
            "organization_id": org_id,
            "endpoint_url": updated_row.endpoint_url,
            "ok": all_ok,
            "header_names": header_names,
            "last_error_code": updated_row.last_error_code,
        }),
    )
    .await?;

    tx.commit().await.map_err(AppError::from)?;

    let delivery_status = build_delivery_status(Some(&updated_row), &eligibility, now);
    Ok(TestOrgOtelConnectionResult {
        ok: all_ok,
        results,
        delivery_status,
    })
}

async fn load_and_decrypt_headers(
    state: &ApiState,
    org_id: &str,
) -> AppResult<Vec<(String, Zeroizing<String>)>> {
    let rows: Vec<OrgOtelEncryptedHeaderRow> = sqlx::query_as(
        r#"SELECT header_name, header_name_lower, dek_id, ciphertext, nonce, format
             FROM org_otel_headers
            WHERE org_id = $1
            ORDER BY header_name_lower ASC"#,
    )
    .bind(org_id)
    .fetch_all(&state.pool)
    .await
    .map_err(AppError::from)?;

    let mut decrypted = Vec::with_capacity(rows.len());
    for row in rows {
        let dek = state
            .secrets
            .unwrap_org_dek(org_id, &row.dek_id)
            .await
            .map_err(|err| {
                AppError::Internal(anyhow::anyhow!("failed to unwrap org DEK: {err}"))
            })?;
        let envelope = EncryptedTenantSecret {
            ciphertext: row.ciphertext,
            nonce: row.nonce,
            format: row.format,
        };
        let bytes = decrypt_org_otel_header(&dek, org_id, &row.header_name_lower, &envelope)
            .map_err(|err| {
                AppError::Internal(anyhow::anyhow!("failed to decrypt OTLP header: {err}"))
            })?;
        let value = String::from_utf8(bytes.to_vec()).map_err(|_| {
            AppError::Internal(anyhow::anyhow!("stored OTLP header is not valid UTF-8"))
        })?;
        decrypted.push((row.header_name, Zeroizing::new(value)));
    }
    Ok(decrypted)
}
