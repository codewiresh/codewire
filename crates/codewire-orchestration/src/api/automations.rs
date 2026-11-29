//! Organization-gated Sandbox automations storage, authorization, and run
//! admission (#6750).
//!
//! Every API entry point derives the organization from `org_id`, checks current
//! membership (respecting org-scoped API keys), and checks
//! `organizations.automations_enabled` before reading or mutating any record.
//! Editing an automation and manually running it (`Run now`) are owner-only.
//! Run admission for both manual and scheduled triggers re-verifies inside a
//! serialized organization transaction that `automations_enabled = true`, that
//! the automation owner is still authorized to create Sandboxes in that
//! organization, that referenced presets/credentials/network policies are
//! currently accessible, and that the organization passes Sandbox admission
//! quota checks.

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use codewire_egress_policy::reference::{PolicyReference, PolicyStore};
use codewire_project::{ProjectSpec, StoragePlacement};
use codewire_server_core::auth::AuthUser;
use codewire_server_core::credit_enforcement::CreditEnforcement;
use codewire_server_core::org::user_org_role;
use codewire_server_core::org_deletion::run_organization_database_mutation;
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgConnection, PgPool, Row};

use super::ApiState;
use super::create::{ensure_no_secret_delivery, preset_is_visible_to_org};
use super::environments::{QuotaRequest, admission_quota, check_quota_in, coded, coded_owned};
use super::presets::can_admin;
use crate::runtime::RuntimeBackend;

#[cfg(test)]
mod database_tests;

const MAX_AUTOMATIONS_PER_ORG: i64 = 256;
const MAX_NAME_CHARS: usize = 100;
const MAX_ACTION_AGENT_CHARS: usize = 64;
const MAX_ACTION_INPUT_CHARS: usize = 65_536;
const MAX_TIMEZONE_CHARS: usize = 128;
const MAX_OCCURRENCE_KEY_CHARS: usize = 128;

// Default Sandbox resource footprint matching `create.rs` (2 vCPU, 8 GiB, 120 GiB).
const DEFAULT_CPU_MILLICORES: i32 = 2_000;
const DEFAULT_MEMORY_MIB: i32 = 8_192;
const DEFAULT_DISK_GIB: i32 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutomationActionKind {
    Command,
    AgentPrompt,
}

impl AutomationActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Command => "command",
            Self::AgentPrompt => "agent_prompt",
        }
    }

    pub fn parse(value: &str) -> AppResult<Self> {
        match value {
            "command" => Ok(Self::Command),
            "agent_prompt" => Ok(Self::AgentPrompt),
            _ => Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_action_kind",
                "action_kind must be command or agent_prompt",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutomationCadence {
    Daily,
    Weekly,
}

impl AutomationCadence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }

    pub fn parse(value: &str) -> AppResult<Self> {
        match value {
            "daily" => Ok(Self::Daily),
            "weekly" => Ok(Self::Weekly),
            _ => Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_cadence",
                "cadence must be daily or weekly",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutomationRunTrigger {
    Manual,
    Scheduled,
}

impl AutomationRunTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Scheduled => "scheduled",
        }
    }

    pub fn parse(value: &str) -> AppResult<Self> {
        match value {
            "manual" => Ok(Self::Manual),
            "scheduled" => Ok(Self::Scheduled),
            _ => Err(coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "invalid stored automation run trigger",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutomationRunStatus {
    Pending,
    Starting,
    Running,
    Succeeded,
    Failed,
}

impl AutomationRunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> AppResult<Self> {
        match value {
            "pending" => Ok(Self::Pending),
            "starting" => Ok(Self::Starting),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            _ => Err(coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "invalid stored automation run status",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutomationRecord {
    pub id: String,
    pub org_id: String,
    pub owner_user_id: Option<String>,
    pub name: String,
    pub action_kind: AutomationActionKind,
    pub action_agent: Option<String>,
    pub action_input: String,
    pub preset_id: Option<String>,
    pub project_spec: ProjectSpec,
    pub cadence: AutomationCadence,
    pub weekday: Option<i16>,
    pub local_time: String,
    pub timezone: String,
    pub paused: bool,
    pub next_run_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub latest_run: Option<AutomationRunRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutomationRunRecord {
    pub id: String,
    pub org_id: String,
    pub automation_id: String,
    pub owner_user_id: Option<String>,
    pub trigger: AutomationRunTrigger,
    pub occurrence_key: Option<String>,
    pub status: AutomationRunStatus,
    pub environment_id: Option<String>,
    pub output: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CreateAutomationBody {
    pub name: String,
    pub action_kind: AutomationActionKind,
    pub action_agent: Option<String>,
    pub action_input: String,
    pub preset_id: Option<String>,
    pub project_spec: Option<ProjectSpec>,
    pub cadence: AutomationCadence,
    pub weekday: Option<i16>,
    pub local_time: String,
    pub timezone: String,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateAutomationBody {
    pub name: Option<String>,
    pub action_kind: Option<AutomationActionKind>,
    pub action_agent: Option<Option<String>>,
    pub action_input: Option<String>,
    pub preset_id: Option<String>,
    pub clear_preset: bool,
    pub apply_preset: bool,
    pub project_spec: Option<ProjectSpec>,
    pub cadence: Option<AutomationCadence>,
    pub weekday: Option<Option<i16>>,
    pub local_time: Option<String>,
    pub timezone: Option<String>,
    pub paused: Option<bool>,
}

/// Derives membership for `org_id` (enforcing org-scoped API keys) and checks
/// `organizations.automations_enabled` before any Automations read or write.
pub(crate) async fn require_org_automations_enabled(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<String> {
    let role = user_org_role(pool, user, org_id).await?.ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        )
    })?;
    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT automations_enabled FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(pool)
            .await
            .map_err(AppError::from)?;
    match enabled {
        Some(true) => Ok(role),
        Some(false) => Err(coded(
            StatusCode::FORBIDDEN,
            "automations_disabled",
            "automations are disabled for this organization",
        )),
        None => Err(coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        )),
    }
}

fn validate_name(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "name_required",
            "name is required",
        ));
    }
    if trimmed.chars().count() > MAX_NAME_CHARS {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_name",
            "name must be at most 100 characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_action(
    kind: AutomationActionKind,
    agent: Option<&str>,
    input: &str,
) -> AppResult<(Option<String>, String)> {
    let trimmed_input = input.trim();
    if trimmed_input.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "action_input_required",
            "command or prompt is required",
        ));
    }
    if trimmed_input.chars().count() > MAX_ACTION_INPUT_CHARS {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_action_input",
            "command or prompt exceeds maximum length",
        ));
    }
    match kind {
        AutomationActionKind::Command => {
            if agent.is_some_and(|value| !value.trim().is_empty()) {
                return Err(coded(
                    StatusCode::BAD_REQUEST,
                    "invalid_action_agent",
                    "command automations cannot specify an agent",
                ));
            }
            Ok((None, input.to_owned()))
        }
        AutomationActionKind::AgentPrompt => {
            let trimmed_agent = agent.map(str::trim).filter(|value| !value.is_empty());
            let Some(agent_name) = trimmed_agent else {
                return Err(coded(
                    StatusCode::BAD_REQUEST,
                    "action_agent_required",
                    "agent is required for agent prompt automations",
                ));
            };
            if agent_name.chars().count() > MAX_ACTION_AGENT_CHARS {
                return Err(coded(
                    StatusCode::BAD_REQUEST,
                    "invalid_action_agent",
                    "agent name must be at most 64 characters",
                ));
            }
            Ok((Some(agent_name.to_owned()), input.to_owned()))
        }
    }
}

fn parse_local_time(raw: &str) -> AppResult<(String, i32, i32)> {
    let trimmed = raw.trim();
    let Some((hour_str, minute_str)) = trimmed.split_once(':') else {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_local_time",
            "local_time must use 24-hour HH:MM format",
        ));
    };
    if hour_str.len() != 2
        || minute_str.len() != 2
        || !hour_str.bytes().all(|b| b.is_ascii_digit())
        || !minute_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_local_time",
            "local_time must use 24-hour HH:MM format",
        ));
    }
    let hour: i32 = hour_str.parse().map_err(|_| {
        coded(
            StatusCode::BAD_REQUEST,
            "invalid_local_time",
            "local_time must use 24-hour HH:MM format",
        )
    })?;
    let minute: i32 = minute_str.parse().map_err(|_| {
        coded(
            StatusCode::BAD_REQUEST,
            "invalid_local_time",
            "local_time must use 24-hour HH:MM format",
        )
    })?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_local_time",
            "local_time must be between 00:00 and 23:59",
        ));
    }
    Ok((format!("{hour:02}:{minute:02}"), hour, minute))
}

fn validate_schedule_fields(
    cadence: AutomationCadence,
    weekday: Option<i16>,
    local_time: &str,
    timezone: &str,
) -> AppResult<(Option<i16>, String, i32, i32, String)> {
    let (normalized_time, hour, minute) = parse_local_time(local_time)?;
    let normalized_weekday = match cadence {
        AutomationCadence::Daily => {
            if weekday.is_some() {
                return Err(coded(
                    StatusCode::BAD_REQUEST,
                    "invalid_weekday",
                    "daily automations cannot specify a weekday",
                ));
            }
            None
        }
        AutomationCadence::Weekly => {
            let Some(day) = weekday else {
                return Err(coded(
                    StatusCode::BAD_REQUEST,
                    "weekday_required",
                    "weekly automations must specify a weekday (0-6)",
                ));
            };
            if !(0..=6).contains(&day) {
                return Err(coded(
                    StatusCode::BAD_REQUEST,
                    "invalid_weekday",
                    "weekday must be between 0 (Sunday) and 6 (Saturday)",
                ));
            }
            Some(day)
        }
    };
    let tz = timezone.trim();
    if tz.is_empty() || tz.chars().count() > MAX_TIMEZONE_CHARS {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_timezone",
            "timezone must be a valid IANA time zone name",
        ));
    }
    Ok((
        normalized_weekday,
        normalized_time,
        hour,
        minute,
        tz.to_owned(),
    ))
}

async fn validate_timezone_in(conn: &mut PgConnection, timezone: &str) -> AppResult<()> {
    let exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM pg_timezone_names WHERE name = $1 LIMIT 1")
            .bind(timezone)
            .fetch_optional(conn)
            .await
            .map_err(AppError::from)?;
    if exists.is_none() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_timezone",
            "unknown IANA time zone",
        ));
    }
    Ok(())
}

async fn compute_next_run_at_in(
    conn: &mut PgConnection,
    after: DateTime<Utc>,
    hour: i32,
    minute: i32,
    timezone: &str,
    weekday: Option<i16>,
) -> AppResult<DateTime<Utc>> {
    let next: Option<DateTime<Utc>> = sqlx::query_scalar(
        r#"SELECT MIN((d + make_time($2, $3, 0)) AT TIME ZONE $4)
           FROM (
               SELECT ((($1 AT TIME ZONE $4)::date) + offs) AS d
               FROM generate_series(0, 14) AS offs
           ) days
           WHERE ($5::smallint IS NULL OR EXTRACT(DOW FROM d)::smallint = $5)
             AND ((d + make_time($2, $3, 0)) AT TIME ZONE $4) > $1"#,
    )
    .bind(after)
    .bind(hour)
    .bind(minute)
    .bind(timezone)
    .bind(weekday)
    .fetch_one(conn)
    .await
    .map_err(AppError::from)?;
    next.ok_or_else(|| {
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to calculate next automation run time",
        )
    })
}

async fn load_visible_preset_spec_in(
    conn: &mut PgConnection,
    org_id: &str,
    preset_id: &str,
) -> AppResult<ProjectSpec> {
    let row = sqlx::query(
        r#"SELECT org_id, official, project_spec
           FROM environment_presets
           WHERE id = $1"#,
    )
    .bind(preset_id)
    .fetch_optional(conn)
    .await
    .map_err(AppError::from)?;
    let Some(row) = row else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "preset_not_found",
            "preset not found",
        ));
    };
    let preset_org_id: Option<String> = row.try_get("org_id").map_err(AppError::from)?;
    let official: bool = row.try_get("official").map_err(AppError::from)?;
    if !preset_is_visible_to_org(preset_org_id.as_deref(), official, org_id) {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "preset_not_found",
            "preset not found",
        ));
    }
    let raw_spec: serde_json::Value = row.try_get("project_spec").map_err(AppError::from)?;
    let mut spec: ProjectSpec = serde_json::from_value(raw_spec).map_err(|error| {
        tracing::error!(preset_id, %error, "decode preset project_spec failed");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to read preset configuration",
        )
    })?;
    if spec.schema_version == 0 {
        spec.schema_version = codewire_project::PROJECT_SCHEMA_VERSION;
    }
    Ok(spec)
}

async fn validate_sandbox_references_in(
    conn: &mut PgConnection,
    org_id: &str,
    owner_user_id: &str,
    project_spec: &ProjectSpec,
) -> AppResult<()> {
    project_spec.validate().map_err(|error| {
        coded_owned(
            StatusCode::BAD_REQUEST,
            "invalid_project_spec",
            error.to_string(),
        )
    })?;
    ensure_no_secret_delivery(project_spec)?;

    if let Some(credentials) = project_spec.credentials.as_ref() {
        let reference = credentials.reference().map_err(|error| {
            coded_owned(
                StatusCode::BAD_REQUEST,
                "invalid_credential_profile",
                error.to_string(),
            )
        })?;
        if reference.placement == Some(StoragePlacement::Local) {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_credential_profile",
                "hosted automations require a platform credential profile",
            ));
        }
        let exists: Option<String> =
            if let Some(profile_id) = reference.selector.strip_prefix("id:") {
                sqlx::query_scalar(
                    r#"SELECT id FROM platform_access_profiles
                   WHERE id = $1 AND user_id = $2 AND organization_id IS NULL"#,
                )
                .bind(profile_id)
                .bind(owner_user_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(AppError::from)?
            } else {
                sqlx::query_scalar(
                    r#"SELECT id FROM platform_access_profiles
                   WHERE name = $1 AND user_id = $2 AND organization_id IS NULL"#,
                )
                .bind(reference.selector)
                .bind(owner_user_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(AppError::from)?
            };
        if exists.is_none() {
            return Err(coded(
                StatusCode::NOT_FOUND,
                "credential_profile_not_found",
                "credential profile not found for automation owner",
            ));
        }
    }

    if let Some(network) = project_spec.network.as_ref() {
        let reference = network.reference().map_err(|error| {
            coded_owned(
                StatusCode::BAD_REQUEST,
                "invalid_network_policy",
                error.to_string(),
            )
        })?;
        match reference {
            PolicyReference::Builtin(_) => {}
            PolicyReference::Name { store, name } => {
                if store == Some(PolicyStore::Local) {
                    return Err(coded(
                        StatusCode::BAD_REQUEST,
                        "invalid_network_policy",
                        "hosted automations cannot use local-only network policies",
                    ));
                }
                let exists: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM platform_network_policies WHERE org_id = $1 AND name = $2",
                )
                .bind(org_id)
                .bind(name.as_str())
                .fetch_optional(&mut *conn)
                .await
                .map_err(AppError::from)?;
                if exists.is_none() {
                    return Err(coded(
                        StatusCode::NOT_FOUND,
                        "network_policy_not_found",
                        "network policy not found in this organization",
                    ));
                }
            }
            PolicyReference::Id { store, id } => {
                if store == PolicyStore::Local {
                    return Err(coded(
                        StatusCode::BAD_REQUEST,
                        "invalid_network_policy",
                        "hosted automations cannot use local-only network policies",
                    ));
                }
                let exists: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM platform_network_policies WHERE org_id = $1 AND id = $2",
                )
                .bind(org_id)
                .bind(id.to_string())
                .fetch_optional(&mut *conn)
                .await
                .map_err(AppError::from)?;
                if exists.is_none() {
                    return Err(coded(
                        StatusCode::NOT_FOUND,
                        "network_policy_not_found",
                        "network policy not found in this organization",
                    ));
                }
            }
        }
    }

    Ok(())
}

fn decode_project_spec_json(value: serde_json::Value) -> AppResult<ProjectSpec> {
    let mut spec: ProjectSpec = serde_json::from_value(value).map_err(|error| {
        tracing::error!(%error, "decode automation project_spec failed");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to read automation configuration",
        )
    })?;
    if spec.schema_version == 0 {
        spec.schema_version = codewire_project::PROJECT_SCHEMA_VERSION;
    }
    Ok(spec)
}

fn scan_run_row(row: &sqlx::postgres::PgRow) -> AppResult<AutomationRunRecord> {
    let trigger_raw: String = row.try_get("trigger_kind").map_err(AppError::from)?;
    let status_raw: String = row.try_get("status").map_err(AppError::from)?;
    Ok(AutomationRunRecord {
        id: row.try_get("id").map_err(AppError::from)?,
        org_id: row.try_get("org_id").map_err(AppError::from)?,
        automation_id: row.try_get("automation_id").map_err(AppError::from)?,
        owner_user_id: row.try_get("owner_user_id").map_err(AppError::from)?,
        trigger: AutomationRunTrigger::parse(&trigger_raw)?,
        occurrence_key: row.try_get("occurrence_key").map_err(AppError::from)?,
        status: AutomationRunStatus::parse(&status_raw)?,
        environment_id: row.try_get("environment_id").map_err(AppError::from)?,
        output: row.try_get("output").map_err(AppError::from)?,
        error_code: row.try_get("error_code").map_err(AppError::from)?,
        error_message: row.try_get("error_message").map_err(AppError::from)?,
        started_at: row.try_get("started_at").map_err(AppError::from)?,
        finished_at: row.try_get("finished_at").map_err(AppError::from)?,
        created_at: row.try_get("created_at").map_err(AppError::from)?,
    })
}

fn scan_automation_row(
    row: &sqlx::postgres::PgRow,
    latest_run: Option<AutomationRunRecord>,
) -> AppResult<AutomationRecord> {
    let action_kind_raw: String = row.try_get("action_kind").map_err(AppError::from)?;
    let cadence_raw: String = row.try_get("cadence").map_err(AppError::from)?;
    let project_spec_raw: serde_json::Value =
        row.try_get("project_spec").map_err(AppError::from)?;
    Ok(AutomationRecord {
        id: row.try_get("id").map_err(AppError::from)?,
        org_id: row.try_get("org_id").map_err(AppError::from)?,
        owner_user_id: row.try_get("owner_user_id").map_err(AppError::from)?,
        name: row.try_get("name").map_err(AppError::from)?,
        action_kind: AutomationActionKind::parse(&action_kind_raw)?,
        action_agent: row.try_get("action_agent").map_err(AppError::from)?,
        action_input: row.try_get("action_input").map_err(AppError::from)?,
        preset_id: row.try_get("preset_id").map_err(AppError::from)?,
        project_spec: decode_project_spec_json(project_spec_raw)?,
        cadence: AutomationCadence::parse(&cadence_raw)?,
        weekday: row.try_get("weekday").map_err(AppError::from)?,
        local_time: row.try_get("local_time").map_err(AppError::from)?,
        timezone: row.try_get("timezone").map_err(AppError::from)?,
        paused: row.try_get("paused").map_err(AppError::from)?,
        next_run_at: row.try_get("next_run_at").map_err(AppError::from)?,
        created_at: row.try_get("created_at").map_err(AppError::from)?,
        updated_at: row.try_get("updated_at").map_err(AppError::from)?,
        latest_run,
    })
}

async fn load_latest_run_in(
    conn: &mut PgConnection,
    org_id: &str,
    automation_id: &str,
) -> AppResult<Option<AutomationRunRecord>> {
    let row = sqlx::query(
        r#"SELECT id, org_id, automation_id, owner_user_id, trigger_kind, occurrence_key,
                  status, environment_id, output, error_code, error_message,
                  started_at, finished_at, created_at
           FROM automation_runs
           WHERE org_id = $1 AND automation_id = $2
           ORDER BY started_at DESC, id DESC
           LIMIT 1"#,
    )
    .bind(org_id)
    .bind(automation_id)
    .fetch_optional(conn)
    .await
    .map_err(AppError::from)?;
    row.as_ref().map(scan_run_row).transpose()
}

// ── List & Get ──────────────────────────────────────────────────────────

pub(crate) async fn list_automations_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<Vec<AutomationRecord>> {
    list_automations_in_pool(&state.pool, user, org_id).await
}

pub(crate) async fn list_automations_in_pool(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<Vec<AutomationRecord>> {
    require_org_automations_enabled(pool, user, org_id).await?;
    let rows = sqlx::query(
        r#"SELECT id, org_id, owner_user_id, name, action_kind, action_agent, action_input,
                  preset_id, project_spec, cadence, weekday, local_time, timezone,
                  paused, next_run_at, created_at, updated_at
           FROM automations
           WHERE org_id = $1
           ORDER BY created_at DESC, id DESC"#,
    )
    .bind(org_id)
    .fetch_all(pool)
    .await
    .map_err(AppError::from)?;

    let mut automations = Vec::with_capacity(rows.len());
    let mut conn = pool.acquire().await.map_err(AppError::from)?;
    for row in &rows {
        let id: String = row.try_get("id").map_err(AppError::from)?;
        let latest_run = load_latest_run_in(&mut conn, org_id, &id).await?;
        automations.push(scan_automation_row(row, latest_run)?);
    }
    Ok(automations)
}

pub(crate) async fn get_automation_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
) -> AppResult<AutomationRecord> {
    get_automation_in_pool(&state.pool, user, org_id, automation_id).await
}

pub(crate) async fn get_automation_in_pool(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
) -> AppResult<AutomationRecord> {
    require_org_automations_enabled(pool, user, org_id).await?;
    let row = sqlx::query(
        r#"SELECT id, org_id, owner_user_id, name, action_kind, action_agent, action_input,
                  preset_id, project_spec, cadence, weekday, local_time, timezone,
                  paused, next_run_at, created_at, updated_at
           FROM automations
           WHERE id = $1 AND org_id = $2"#,
    )
    .bind(automation_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)?
    .ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "automation_not_found",
            "automation not found",
        )
    })?;
    let mut conn = pool.acquire().await.map_err(AppError::from)?;
    let latest_run = load_latest_run_in(&mut conn, org_id, automation_id).await?;
    scan_automation_row(&row, latest_run)
}

// ── Create ──────────────────────────────────────────────────────────────

pub(crate) async fn create_automation_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    body: CreateAutomationBody,
) -> AppResult<AutomationRecord> {
    create_automation_in_pool(&state.pool, user, org_id, body).await
}

pub(crate) async fn create_automation_in_pool(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    body: CreateAutomationBody,
) -> AppResult<AutomationRecord> {
    require_org_automations_enabled(pool, user, org_id).await?;

    let name = validate_name(&body.name)?;
    let (action_agent, action_input) = validate_action(
        body.action_kind,
        body.action_agent.as_deref(),
        &body.action_input,
    )?;
    let (weekday, local_time, hour, minute, timezone) =
        validate_schedule_fields(body.cadence, body.weekday, &body.local_time, &body.timezone)?;
    let preset_id = body
        .preset_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);

    run_organization_database_mutation(pool, org_id, async {
        let mut tx = pool.begin().await.map_err(AppError::from)?;
        let enabled: Option<bool> = sqlx::query_scalar(
            "SELECT automations_enabled FROM organizations WHERE id = $1 FOR SHARE",
        )
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AppError::from)?;
        if enabled != Some(true) {
            return Err(coded(
                StatusCode::FORBIDDEN,
                "automations_disabled",
                "automations are disabled for this organization",
            ));
        }

        let existing_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM automations WHERE org_id = $1")
                .bind(org_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(AppError::from)?;
        if existing_count >= MAX_AUTOMATIONS_PER_ORG {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "automation_limit_reached",
                "organization has reached the maximum number of automations",
            ));
        }

        validate_timezone_in(&mut tx, &timezone).await?;

        let preset_spec = match preset_id.as_deref() {
            Some(pid) => Some(load_visible_preset_spec_in(&mut tx, org_id, pid).await?),
            None => None,
        };
        let mut project_spec = match (body.project_spec, preset_spec) {
            (Some(spec), _) => spec,
            (None, Some(spec)) => spec,
            (None, None) => ProjectSpec {
                schema_version: codewire_project::PROJECT_SCHEMA_VERSION,
                ..ProjectSpec::default()
            },
        };
        if project_spec.schema_version == 0 {
            project_spec.schema_version = codewire_project::PROJECT_SCHEMA_VERSION;
        }
        validate_sandbox_references_in(&mut tx, org_id, &user.user_id, &project_spec).await?;
        let project_spec_json = serde_json::to_value(&project_spec).map_err(|_| {
            coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to serialize automation configuration",
            )
        })?;

        let next_run_at =
            compute_next_run_at_in(&mut tx, Utc::now(), hour, minute, &timezone, weekday).await?;

        let row = sqlx::query(
            r#"INSERT INTO automations (
                   org_id, owner_user_id, name, action_kind, action_agent, action_input,
                   preset_id, project_spec, cadence, weekday, local_time, timezone,
                   paused, next_run_at
               )
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, FALSE, $13)
               RETURNING id, org_id, owner_user_id, name, action_kind, action_agent, action_input,
                         preset_id, project_spec, cadence, weekday, local_time, timezone,
                         paused, next_run_at, created_at, updated_at"#,
        )
        .bind(org_id)
        .bind(&user.user_id)
        .bind(&name)
        .bind(body.action_kind.as_str())
        .bind(&action_agent)
        .bind(&action_input)
        .bind(&preset_id)
        .bind(&project_spec_json)
        .bind(body.cadence.as_str())
        .bind(weekday)
        .bind(&local_time)
        .bind(&timezone)
        .bind(next_run_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::from)?;

        tx.commit().await.map_err(AppError::from)?;
        scan_automation_row(&row, None)
    })
    .await
}

// ── Update (owner-only) ─────────────────────────────────────────────────

pub(crate) async fn update_automation_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
    body: UpdateAutomationBody,
) -> AppResult<AutomationRecord> {
    update_automation_in_pool(&state.pool, user, org_id, automation_id, body).await
}

pub(crate) async fn update_automation_in_pool(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
    body: UpdateAutomationBody,
) -> AppResult<AutomationRecord> {
    require_org_automations_enabled(pool, user, org_id).await?;

    run_organization_database_mutation(pool, org_id, async {
        let mut tx = pool.begin().await.map_err(AppError::from)?;
        let enabled: Option<bool> = sqlx::query_scalar(
            "SELECT automations_enabled FROM organizations WHERE id = $1 FOR SHARE",
        )
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AppError::from)?;
        if enabled != Some(true) {
            return Err(coded(
                StatusCode::FORBIDDEN,
                "automations_disabled",
                "automations are disabled for this organization",
            ));
        }

        let current_row = sqlx::query(
            r#"SELECT id, org_id, owner_user_id, name, action_kind, action_agent, action_input,
                      preset_id, project_spec, cadence, weekday, local_time, timezone,
                      paused, next_run_at, created_at, updated_at
               FROM automations
               WHERE id = $1 AND org_id = $2
               FOR UPDATE"#,
        )
        .bind(automation_id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AppError::from)?
        .ok_or_else(|| {
            coded(
                StatusCode::NOT_FOUND,
                "automation_not_found",
                "automation not found",
            )
        })?;
        let current = scan_automation_row(&current_row, None)?;

        // Owner-only edit enforcement (#6750).
        if current.owner_user_id.as_deref() != Some(user.user_id.as_str()) {
            return Err(coded(
                StatusCode::FORBIDDEN,
                "forbidden",
                "only the automation owner can edit this automation",
            ));
        }

        let name = match body.name.as_deref() {
            Some(new_name) => validate_name(new_name)?,
            None => current.name,
        };
        let action_kind = body.action_kind.unwrap_or(current.action_kind);
        let raw_agent = match body.action_agent {
            Some(override_agent) => override_agent,
            None if action_kind == AutomationActionKind::Command => None,
            None => current.action_agent,
        };
        let raw_input = body.action_input.unwrap_or(current.action_input);
        let (action_agent, action_input) =
            validate_action(action_kind, raw_agent.as_deref(), &raw_input)?;

        let preset_id = if body.clear_preset {
            None
        } else if let Some(new_preset) = body.preset_id {
            let trimmed = new_preset.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        } else {
            current.preset_id
        };

        let preset_spec = match preset_id.as_deref() {
            Some(pid) => Some(load_visible_preset_spec_in(&mut tx, org_id, pid).await?),
            None => None,
        };

        let mut project_spec = if body.apply_preset {
            preset_spec.ok_or_else(|| {
                coded(
                    StatusCode::BAD_REQUEST,
                    "preset_required",
                    "select a preset before applying preset settings",
                )
            })?
        } else if let Some(explicit_spec) = body.project_spec {
            explicit_spec
        } else {
            current.project_spec
        };
        if project_spec.schema_version == 0 {
            project_spec.schema_version = codewire_project::PROJECT_SCHEMA_VERSION;
        }
        validate_sandbox_references_in(&mut tx, org_id, &user.user_id, &project_spec).await?;
        let project_spec_json = serde_json::to_value(&project_spec).map_err(|_| {
            coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to serialize automation configuration",
            )
        })?;

        let cadence = body.cadence.unwrap_or(current.cadence);
        let raw_weekday = match body.weekday {
            Some(override_day) => override_day,
            None if cadence == AutomationCadence::Daily => None,
            None => current.weekday,
        };
        let raw_time = body.local_time.unwrap_or(current.local_time);
        let raw_tz = body.timezone.unwrap_or(current.timezone);
        let (weekday, local_time, hour, minute, timezone) =
            validate_schedule_fields(cadence, raw_weekday, &raw_time, &raw_tz)?;
        validate_timezone_in(&mut tx, &timezone).await?;

        let paused = body.paused.unwrap_or(current.paused);
        let next_run_at = if paused {
            None
        } else {
            Some(
                compute_next_run_at_in(&mut tx, Utc::now(), hour, minute, &timezone, weekday)
                    .await?,
            )
        };

        let updated_row = sqlx::query(
            r#"UPDATE automations
               SET name = $3,
                   action_kind = $4,
                   action_agent = $5,
                   action_input = $6,
                   preset_id = $7,
                   project_spec = $8,
                   cadence = $9,
                   weekday = $10,
                   local_time = $11,
                   timezone = $12,
                   paused = $13,
                   next_run_at = $14,
                   updated_at = NOW()
               WHERE id = $1 AND org_id = $2
               RETURNING id, org_id, owner_user_id, name, action_kind, action_agent, action_input,
                         preset_id, project_spec, cadence, weekday, local_time, timezone,
                         paused, next_run_at, created_at, updated_at"#,
        )
        .bind(automation_id)
        .bind(org_id)
        .bind(&name)
        .bind(action_kind.as_str())
        .bind(&action_agent)
        .bind(&action_input)
        .bind(&preset_id)
        .bind(&project_spec_json)
        .bind(cadence.as_str())
        .bind(weekday)
        .bind(&local_time)
        .bind(&timezone)
        .bind(paused)
        .bind(next_run_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::from)?;

        let latest_run = load_latest_run_in(&mut tx, org_id, automation_id).await?;
        tx.commit().await.map_err(AppError::from)?;
        scan_automation_row(&updated_row, latest_run)
    })
    .await
}

// ── Delete ──────────────────────────────────────────────────────────────

pub(crate) async fn delete_automation_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
) -> AppResult<()> {
    delete_automation_in_pool(&state.pool, user, org_id, automation_id).await
}

pub(crate) async fn delete_automation_in_pool(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
) -> AppResult<()> {
    let role = require_org_automations_enabled(pool, user, org_id).await?;
    let is_org_admin = can_admin(pool, user, org_id, &role).await;

    run_organization_database_mutation(pool, org_id, async {
        let owner: Option<Option<String>> = sqlx::query_scalar(
            "SELECT owner_user_id FROM automations WHERE id = $1 AND org_id = $2",
        )
        .bind(automation_id)
        .bind(org_id)
        .fetch_optional(pool)
        .await
        .map_err(AppError::from)?;
        let Some(owner_user_id) = owner else {
            return Err(coded(
                StatusCode::NOT_FOUND,
                "automation_not_found",
                "automation not found",
            ));
        };
        if owner_user_id.as_deref() != Some(user.user_id.as_str()) && !is_org_admin {
            return Err(coded(
                StatusCode::FORBIDDEN,
                "forbidden",
                "only the automation owner or an organization admin can delete this automation",
            ));
        }

        let done = sqlx::query("DELETE FROM automations WHERE id = $1 AND org_id = $2")
            .bind(automation_id)
            .bind(org_id)
            .execute(pool)
            .await
            .map_err(AppError::from)?;
        if done.rows_affected() == 0 {
            return Err(coded(
                StatusCode::NOT_FOUND,
                "automation_not_found",
                "automation not found",
            ));
        }
        Ok(())
    })
    .await
}

// ── Run Admission (manual `Run now` + scheduled ticks) ──────────────────

/// Manual `Run now` admission: enforces org gate, org membership, owner-only
/// execution identity, current owner Sandbox creation authority, and Sandbox
/// quota admission before creating a run.
pub(crate) async fn run_automation_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
) -> AppResult<AutomationRunRecord> {
    run_automation_in_pool(
        &state.pool,
        state.credit_enforcement,
        user,
        org_id,
        automation_id,
    )
    .await
}

pub(crate) async fn run_automation_in_pool(
    pool: &PgPool,
    credit_enforcement: CreditEnforcement,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
) -> AppResult<AutomationRunRecord> {
    require_org_automations_enabled(pool, user, org_id).await?;
    admit_automation_run_in_pool(
        pool,
        credit_enforcement,
        org_id,
        automation_id,
        AutomationRunTrigger::Manual,
        None,
        Some(user),
    )
    .await
}

/// Scheduled run admission (for Temporal Schedule ticks or queued retries):
/// re-verifies `automations_enabled = true`, owner Sandbox creation authority,
/// current preset/credential/network access, and Sandbox quota inside a
/// serialized organization transaction. Retries carrying the same
/// `occurrence_key` return the existing run identity without creating a
/// duplicate run.
#[allow(dead_code)]
pub(crate) async fn admit_scheduled_automation_run_core(
    state: &ApiState,
    org_id: &str,
    automation_id: &str,
    occurrence_key: &str,
) -> AppResult<AutomationRunRecord> {
    admit_automation_run_in_pool(
        &state.pool,
        state.credit_enforcement,
        org_id,
        automation_id,
        AutomationRunTrigger::Scheduled,
        Some(occurrence_key),
        None,
    )
    .await
}

pub(crate) async fn admit_automation_run_in_pool(
    pool: &PgPool,
    credit_enforcement: CreditEnforcement,
    org_id: &str,
    automation_id: &str,
    trigger: AutomationRunTrigger,
    occurrence_key: Option<&str>,
    caller: Option<&AuthUser>,
) -> AppResult<AutomationRunRecord> {
    let normalized_occurrence_key = match (trigger, occurrence_key) {
        (AutomationRunTrigger::Manual, Some(_)) => {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_occurrence_key",
                "manual runs cannot carry a scheduled occurrence key",
            ));
        }
        (AutomationRunTrigger::Scheduled, None) => {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "occurrence_key_required",
                "scheduled runs require an occurrence key",
            ));
        }
        (AutomationRunTrigger::Scheduled, Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.chars().count() > MAX_OCCURRENCE_KEY_CHARS {
                return Err(coded(
                    StatusCode::BAD_REQUEST,
                    "invalid_occurrence_key",
                    "occurrence_key must be between 1 and 128 characters",
                ));
            }
            Some(trimmed.to_owned())
        }
        (AutomationRunTrigger::Manual, None) => None,
    };

    let quota = admission_quota(pool, org_id).await?;
    let mut tx = pool.begin().await.map_err(AppError::from)?;

    // Serialize run admission against organization flag changes, deletion,
    // suspension, and concurrent capacity checks.
    let org_row = sqlx::query(
        r#"SELECT automations_enabled, deletion_state, suspended_at
           FROM organizations
           WHERE id = $1
           FOR UPDATE"#,
    )
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from)?
    .ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        )
    })?;

    let automations_enabled: bool = org_row
        .try_get("automations_enabled")
        .map_err(AppError::from)?;
    if !automations_enabled {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "automations_disabled",
            "automations are disabled for this organization",
        ));
    }
    let deletion_state: String = org_row.try_get("deletion_state").map_err(AppError::from)?;
    if deletion_state != "active" {
        return Err(codewire_server_core::org::organization_deleting_error());
    }
    let org_suspended_at: Option<DateTime<Utc>> =
        org_row.try_get("suspended_at").map_err(AppError::from)?;
    if org_suspended_at.is_some() {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "organization_suspended",
            "organization is suspended",
        ));
    }

    let automation_row = sqlx::query(
        r#"SELECT id, org_id, owner_user_id, name, action_kind, action_agent, action_input,
                  preset_id, project_spec, cadence, weekday, local_time, timezone,
                  paused, next_run_at, created_at, updated_at
           FROM automations
           WHERE id = $1 AND org_id = $2
           FOR UPDATE"#,
    )
    .bind(automation_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from)?
    .ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "automation_not_found",
            "automation not found",
        )
    })?;
    let automation = scan_automation_row(&automation_row, None)?;

    match trigger {
        AutomationRunTrigger::Manual => {
            let caller = caller.ok_or_else(|| {
                coded(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "authentication required",
                )
            })?;
            if !caller.permits_organization(org_id) {
                return Err(coded(
                    StatusCode::NOT_FOUND,
                    "org_not_found",
                    "organization not found",
                ));
            }
            if automation.owner_user_id.as_deref() != Some(caller.user_id.as_str()) {
                return Err(coded(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "only the automation owner can run this automation",
                ));
            }
        }
        AutomationRunTrigger::Scheduled => {
            if automation.paused {
                return Err(coded(
                    StatusCode::CONFLICT,
                    "automation_paused",
                    "automation is paused",
                ));
            }
        }
    }

    // Verify the automation owner is still authorized to create Sandboxes in
    // this organization (current member + enabled account + not suspended).
    let owner_user_id = automation.owner_user_id.as_deref().ok_or_else(|| {
        coded(
            StatusCode::FORBIDDEN,
            "owner_not_authorized",
            "automation owner is no longer authorized to create Sandboxes in this organization",
        )
    })?;
    let owner_row = sqlx::query(
        r#"SELECT u.enabled, u.suspended_at
           FROM users u
           JOIN org_members m ON m.user_id = u.id AND m.org_id = $2
           WHERE u.id = $1"#,
    )
    .bind(owner_user_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from)?;
    let Some(owner_row) = owner_row else {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "owner_not_authorized",
            "automation owner is no longer authorized to create Sandboxes in this organization",
        ));
    };
    let owner_enabled: bool = owner_row.try_get("enabled").map_err(AppError::from)?;
    let owner_suspended_at: Option<DateTime<Utc>> =
        owner_row.try_get("suspended_at").map_err(AppError::from)?;
    if !owner_enabled || owner_suspended_at.is_some() {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "owner_not_authorized",
            "automation owner is no longer authorized to create Sandboxes in this organization",
        ));
    }

    // Re-check preset visibility and credential/network references against
    // current access at launch time (#6750).
    if let Some(preset_id) = automation.preset_id.as_deref() {
        let _ = load_visible_preset_spec_in(&mut tx, org_id, preset_id).await?;
    }
    validate_sandbox_references_in(&mut tx, org_id, owner_user_id, &automation.project_spec)
        .await?;

    // Retry of the same scheduled occurrence returns the same run identity
    // without creating a duplicate run or Sandbox.
    if let Some(key) = normalized_occurrence_key.as_deref()
        && let Some(existing_row) = sqlx::query(
            r#"SELECT id, org_id, automation_id, owner_user_id, trigger_kind, occurrence_key,
                      status, environment_id, output, error_code, error_message,
                      started_at, finished_at, created_at
               FROM automation_runs
               WHERE org_id = $1 AND automation_id = $2 AND occurrence_key = $3"#,
        )
        .bind(org_id)
        .bind(automation_id)
        .bind(key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AppError::from)?
    {
        tx.commit().await.map_err(AppError::from)?;
        return scan_run_row(&existing_row);
    }

    // Apply the same Sandbox capacity, plan, and credit checks as Sandbox creation.
    let cpu_millicores = automation
        .project_spec
        .resources
        .cpu_millicores
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(DEFAULT_CPU_MILLICORES);
    let memory_mb = automation
        .project_spec
        .resources
        .memory_mib
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(DEFAULT_MEMORY_MIB);
    let disk_gb = automation
        .project_spec
        .resources
        .disk_gib
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(DEFAULT_DISK_GIB);

    check_quota_in(
        &mut tx,
        org_id,
        QuotaRequest {
            credit_enforcement,
            quota,
            env_type: "sandbox",
            backend: RuntimeBackend::Kubernetes,
            cpu_millicores,
            memory_mb,
            disk_gb,
        },
    )
    .await?;

    let run_row = sqlx::query(
        r#"INSERT INTO automation_runs (
               org_id, automation_id, owner_user_id, trigger_kind, occurrence_key, status
           )
           VALUES ($1, $2, $3, $4, $5, 'starting')
           RETURNING id, org_id, automation_id, owner_user_id, trigger_kind, occurrence_key,
                     status, environment_id, output, error_code, error_message,
                     started_at, finished_at, created_at"#,
    )
    .bind(org_id)
    .bind(automation_id)
    .bind(owner_user_id)
    .bind(trigger.as_str())
    .bind(&normalized_occurrence_key)
    .fetch_one(&mut *tx)
    .await
    .map_err(AppError::from)?;

    if trigger == AutomationRunTrigger::Scheduled {
        let (_, hour, minute) = parse_local_time(&automation.local_time)?;
        let next_run = compute_next_run_at_in(
            &mut tx,
            Utc::now(),
            hour,
            minute,
            &automation.timezone,
            automation.weekday,
        )
        .await?;
        sqlx::query(
            "UPDATE automations SET next_run_at = $3, updated_at = NOW() WHERE id = $1 AND org_id = $2",
        )
        .bind(automation_id)
        .bind(org_id)
        .bind(next_run)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from)?;
    }

    tx.commit().await.map_err(AppError::from)?;
    scan_run_row(&run_row)
}

// ── Run History ─────────────────────────────────────────────────────────

pub(crate) async fn list_automation_runs_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
) -> AppResult<Vec<AutomationRunRecord>> {
    list_automation_runs_in_pool(&state.pool, user, org_id, automation_id).await
}

pub(crate) async fn list_automation_runs_in_pool(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
) -> AppResult<Vec<AutomationRunRecord>> {
    require_org_automations_enabled(pool, user, org_id).await?;
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM automations WHERE id = $1 AND org_id = $2")
            .bind(automation_id)
            .bind(org_id)
            .fetch_optional(pool)
            .await
            .map_err(AppError::from)?;
    if exists.is_none() {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "automation_not_found",
            "automation not found",
        ));
    }

    let rows = sqlx::query(
        r#"SELECT id, org_id, automation_id, owner_user_id, trigger_kind, occurrence_key,
                  status, environment_id, output, error_code, error_message,
                  started_at, finished_at, created_at
           FROM automation_runs
           WHERE org_id = $1 AND automation_id = $2
           ORDER BY started_at DESC, id DESC
           LIMIT 100"#,
    )
    .bind(org_id)
    .bind(automation_id)
    .fetch_all(pool)
    .await
    .map_err(AppError::from)?;

    rows.iter().map(scan_run_row).collect()
}

pub(crate) async fn get_automation_run_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
    run_id: &str,
) -> AppResult<AutomationRunRecord> {
    get_automation_run_in_pool(&state.pool, user, org_id, automation_id, run_id).await
}

pub(crate) async fn get_automation_run_in_pool(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    automation_id: &str,
    run_id: &str,
) -> AppResult<AutomationRunRecord> {
    require_org_automations_enabled(pool, user, org_id).await?;
    let row = sqlx::query(
        r#"SELECT id, org_id, automation_id, owner_user_id, trigger_kind, occurrence_key,
                  status, environment_id, output, error_code, error_message,
                  started_at, finished_at, created_at
           FROM automation_runs
           WHERE id = $1 AND automation_id = $2 AND org_id = $3"#,
    )
    .bind(run_id)
    .bind(automation_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)?
    .ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "automation_run_not_found",
            "automation run not found",
        )
    })?;
    scan_run_row(&row)
}
