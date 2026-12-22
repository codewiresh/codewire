//! Validation, schedule calculation, and Sandbox reference checks for
//! organization-gated automations (#6750).

use axum::http::StatusCode;
use codewire_egress_policy::reference::{PolicyReference, PolicyStore};
use codewire_project::{ProjectSpec, StoragePlacement};
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;

use super::{AutomationActionKind, AutomationCadence};
use crate::api::create::{ensure_no_secret_delivery, preset_is_visible_to_org};
use crate::api::environments::{coded, coded_owned};

const MAX_NAME_CHARS: usize = 100;
const MAX_ACTION_AGENT_CHARS: usize = 64;
const MAX_ACTION_INPUT_CHARS: usize = 65_536;
const MAX_TIMEZONE_CHARS: usize = 128;

pub(super) fn validate_name(raw: &str) -> AppResult<String> {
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

pub(super) fn validate_action(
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

pub(super) fn parse_local_time(raw: &str) -> AppResult<(String, i32, i32)> {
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

pub(super) fn validate_schedule_fields(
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

pub(super) async fn validate_timezone_in(conn: &mut PgConnection, timezone: &str) -> AppResult<()> {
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

pub(super) async fn compute_next_run_at_in(
    conn: &mut PgConnection,
    after: OffsetDateTime,
    hour: i32,
    minute: i32,
    timezone: &str,
    weekday: Option<i16>,
) -> AppResult<OffsetDateTime> {
    let next: Option<OffsetDateTime> = sqlx::query_scalar(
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

pub(in crate::api) async fn load_visible_preset_spec_in(
    conn: &mut PgConnection,
    org_id: &str,
    preset_id: &str,
) -> AppResult<ProjectSpec> {
    let row = sqlx::query(
        r#"SELECT org_id, official, project_spec
           FROM environment_presets
           WHERE id = $1 AND auto_image_ref IS NULL"#,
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

pub(super) async fn validate_sandbox_references_in(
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
    if !project_spec.image.is_empty() {
        codewire_project::validate_oci_image_ref(&project_spec.image).map_err(|error| {
            coded_owned(
                StatusCode::BAD_REQUEST,
                "invalid_project_spec",
                error.to_string(),
            )
        })?;
    }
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

pub(super) fn decode_project_spec_json(value: serde_json::Value) -> AppResult<ProjectSpec> {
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
