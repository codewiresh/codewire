//! Connect-RPC client for organization-gated Sandbox automations (#6750).

use std::time::Duration;

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    Automation, AutomationActionKind, AutomationCadence, AutomationRun, AutomationRunStatus,
    AutomationRunTrigger, AutomationServiceClient, CreateAutomationRequest,
    DeleteAutomationRequest, GetAutomationRequest, GetAutomationRunRequest,
    ListAutomationRunsRequest, ListAutomationsRequest, RunAutomationRequest,
    UpdateAutomationRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{organization_connect::past_time, state::AppState, transport::BrowserTransport};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AutomationRow {
    pub(crate) id: String,
    pub(crate) org_id: String,
    pub(crate) owner_user_id: String,
    pub(crate) name: String,
    pub(crate) action_kind: &'static str,
    pub(crate) action_label: &'static str,
    pub(crate) action_agent: String,
    pub(crate) action_input: String,
    pub(crate) preset_id: String,
    pub(crate) image: String,
    pub(crate) project_spec: Option<codewire_project::ProjectSpec>,
    pub(crate) sandbox_summary: String,
    pub(crate) cadence: &'static str,
    pub(crate) weekday: Option<i32>,
    pub(crate) local_time: String,
    pub(crate) timezone: String,
    pub(crate) schedule_summary: String,
    pub(crate) paused: bool,
    pub(crate) next_run_display: String,
    pub(crate) latest_run: Option<AutomationRunRow>,
}

impl AutomationRow {
    pub(crate) fn status_label(&self) -> &'static str {
        if self.paused { "Paused" } else { "Active" }
    }

    pub(crate) fn skills(&self) -> Vec<String> {
        self.project_spec
            .as_ref()
            .map(|spec| crate::routes::project_yaml_import::format_skills_display(&spec.skills))
            .unwrap_or_default()
    }

    pub(crate) fn status_tone(&self) -> &'static str {
        if self.paused { "neutral" } else { "success" }
    }

    pub(crate) fn latest_result_label(&self) -> &'static str {
        self.latest_run
            .as_ref()
            .map_or("No runs yet", |run| run.status_label)
    }

    pub(crate) fn latest_result_tone(&self) -> &'static str {
        self.latest_run
            .as_ref()
            .map_or("neutral", |run| run.status_tone)
    }

    pub(crate) fn is_command(&self) -> bool {
        self.action_kind == "command"
    }

    pub(crate) fn is_weekly(&self) -> bool {
        self.cadence == "weekly"
    }

    pub(crate) fn weekday_value(&self) -> i32 {
        self.weekday.unwrap_or(1)
    }

    pub(crate) fn default_image(&self) -> &'static str {
        codewire_workspace_image::PUBLIC_IMAGE
    }

    pub(crate) fn is_custom_image(&self) -> bool {
        let trimmed = self.image.trim();
        !trimmed.is_empty() && trimmed != self.default_image()
    }

    pub(crate) fn image_display(&self) -> &str {
        let trimmed = self.image.trim();
        if trimmed.is_empty() || trimmed == self.default_image() {
            "Codewire workspace (default)"
        } else {
            trimmed
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AutomationRunRow {
    pub(crate) id: String,
    pub(crate) automation_id: String,
    pub(crate) owner_user_id: String,
    pub(crate) trigger_label: &'static str,
    pub(crate) status_label: &'static str,
    pub(crate) status_tone: &'static str,
    pub(crate) environment_id: String,
    pub(crate) output: String,
    pub(crate) error_code: String,
    pub(crate) error_message: String,
    pub(crate) started_display: String,
    pub(crate) duration_display: String,
}

#[derive(Clone, Debug)]
pub(crate) struct CreateAutomationInput {
    pub(crate) name: String,
    pub(crate) action_kind: AutomationActionKind,
    pub(crate) action_agent: String,
    pub(crate) action_input: String,
    pub(crate) preset_id: Option<String>,
    pub(crate) project_spec: Option<codewire_project::ProjectSpec>,
    pub(crate) cadence: AutomationCadence,
    pub(crate) weekday: Option<i32>,
    pub(crate) local_time: String,
    pub(crate) timezone: String,
}

#[derive(Clone, Debug)]
pub(crate) struct UpdateAutomationInput {
    pub(crate) name: Option<String>,
    pub(crate) action_kind: Option<AutomationActionKind>,
    pub(crate) action_agent: Option<String>,
    pub(crate) action_input: Option<String>,
    pub(crate) preset_id: Option<String>,
    pub(crate) clear_preset: bool,
    pub(crate) apply_preset: bool,
    pub(crate) project_spec: Option<codewire_project::ProjectSpec>,
    pub(crate) cadence: Option<AutomationCadence>,
    pub(crate) weekday: Option<i32>,
    pub(crate) local_time: Option<String>,
    pub(crate) timezone: Option<String>,
    pub(crate) paused: Option<bool>,
}

fn client(state: &AppState, cookie: HeaderValue) -> AutomationServiceClient<BrowserTransport> {
    AutomationServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone()).with_default_timeout(Duration::from_secs(15)),
    )
}

pub(crate) async fn list(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<Vec<AutomationRow>, ConnectError> {
    let response = client(state, cookie)
        .list_automations(ListAutomationsRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response
        .automations
        .into_iter()
        .map(map_automation)
        .collect())
}

pub(crate) async fn get(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    automation_id: &str,
) -> Result<AutomationRow, ConnectError> {
    let response = client(state, cookie)
        .get_automation(GetAutomationRequest {
            org_id: org_id.to_owned(),
            automation_id: automation_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let automation = response
        .automation
        .into_option()
        .ok_or_else(|| ConnectError::not_found("automation not found"))?;
    Ok(map_automation(automation))
}

pub(crate) async fn create(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    input: CreateAutomationInput,
) -> Result<AutomationRow, ConnectError> {
    let response = client(state, cookie)
        .create_automation(CreateAutomationRequest {
            org_id: org_id.to_owned(),
            name: input.name,
            action_kind: input.action_kind.into(),
            action_agent: input.action_agent,
            action_input: input.action_input,
            preset_id: input.preset_id,
            project_spec: input
                .project_spec
                .map(codewire_project_proto::to_proto)
                .into(),
            cadence: input.cadence.into(),
            weekday: input.weekday,
            local_time: input.local_time,
            timezone: input.timezone,
            ..Default::default()
        })
        .await?
        .into_owned();
    let automation = response
        .automation
        .into_option()
        .ok_or_else(|| ConnectError::internal("automation create omitted automation"))?;
    Ok(map_automation(automation))
}

pub(crate) async fn update(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    automation_id: &str,
    input: UpdateAutomationInput,
) -> Result<AutomationRow, ConnectError> {
    let response = client(state, cookie)
        .update_automation(UpdateAutomationRequest {
            org_id: org_id.to_owned(),
            automation_id: automation_id.to_owned(),
            name: input.name,
            action_kind: input.action_kind.map(Into::into),
            action_agent: input.action_agent,
            action_input: input.action_input,
            preset_id: input.preset_id,
            clear_preset: input.clear_preset,
            apply_preset: input.apply_preset,
            project_spec: input
                .project_spec
                .map(codewire_project_proto::to_proto)
                .into(),
            cadence: input.cadence.map(Into::into),
            weekday: input.weekday,
            local_time: input.local_time,
            timezone: input.timezone,
            paused: input.paused,
            ..Default::default()
        })
        .await?
        .into_owned();
    let automation = response
        .automation
        .into_option()
        .ok_or_else(|| ConnectError::internal("automation update omitted automation"))?;
    Ok(map_automation(automation))
}

pub(crate) async fn delete(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    automation_id: &str,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .delete_automation(DeleteAutomationRequest {
            org_id: org_id.to_owned(),
            automation_id: automation_id.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn run_now(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    automation_id: &str,
) -> Result<AutomationRunRow, ConnectError> {
    let response = client(state, cookie)
        .run_automation(RunAutomationRequest {
            org_id: org_id.to_owned(),
            automation_id: automation_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let run = response
        .run
        .into_option()
        .ok_or_else(|| ConnectError::internal("automation run omitted run"))?;
    Ok(map_run(run))
}

pub(crate) async fn list_runs(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    automation_id: &str,
) -> Result<Vec<AutomationRunRow>, ConnectError> {
    let response = client(state, cookie)
        .list_automation_runs(ListAutomationRunsRequest {
            org_id: org_id.to_owned(),
            automation_id: automation_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.runs.into_iter().map(map_run).collect())
}

pub(crate) async fn get_run(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    automation_id: &str,
    run_id: &str,
) -> Result<AutomationRunRow, ConnectError> {
    let response = client(state, cookie)
        .get_automation_run(GetAutomationRunRequest {
            org_id: org_id.to_owned(),
            automation_id: automation_id.to_owned(),
            run_id: run_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let run = response
        .run
        .into_option()
        .ok_or_else(|| ConnectError::not_found("automation run not found"))?;
    Ok(map_run(run))
}

fn weekday_name(weekday: Option<i32>) -> &'static str {
    match weekday {
        Some(0) => "Sunday",
        Some(1) => "Monday",
        Some(2) => "Tuesday",
        Some(3) => "Wednesday",
        Some(4) => "Thursday",
        Some(5) => "Friday",
        Some(6) => "Saturday",
        _ => "day",
    }
}

fn format_timestamp_utc(seconds: i64) -> String {
    const FMT: &[time::format_description::FormatItem<'_>] = time::macros::format_description!(
        "[month repr:short] [day padding:none], [year] [hour]:[minute] UTC"
    );
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|dt| dt.format(FMT).ok())
        .unwrap_or_default()
}

fn format_duration(started_secs: Option<i64>, finished_secs: Option<i64>) -> String {
    let (Some(start), Some(end)) = (started_secs, finished_secs) else {
        return "In progress".to_owned();
    };
    let elapsed = (end - start).max(0);
    if elapsed < 60 {
        format!("{elapsed}s")
    } else {
        format!("{}m {}s", elapsed / 60, elapsed % 60)
    }
}

fn sandbox_summary(automation: &Automation) -> String {
    let Some(spec) = automation.project_spec.as_option() else {
        return "Default Sandbox".to_owned();
    };
    let mut parts = Vec::new();
    if let Some(resources) = spec.resources.as_option() {
        if let Some(cpu) = resources.cpu_millicores {
            parts.push(format!("{} vCPU", cpu / 1000));
        }
        if let Some(mem) = resources.memory_mib {
            parts.push(format!("{} GiB RAM", mem / 1024));
        }
        if let Some(disk) = resources.disk_gib {
            parts.push(format!("{disk} GiB disk"));
        }
    }
    if !spec.image.is_empty() {
        parts.push(spec.image.clone());
    }
    if parts.is_empty() {
        "Default Sandbox".to_owned()
    } else {
        parts.join(" · ")
    }
}

fn map_automation(automation: Automation) -> AutomationRow {
    let (action_kind, action_label) = match automation.action_kind.as_known() {
        Some(AutomationActionKind::AUTOMATION_ACTION_KIND_AGENT_PROMPT) => {
            ("agent_prompt", "Agent prompt")
        }
        _ => ("command", "Command"),
    };
    let (cadence, schedule_summary) = match automation.cadence.as_known() {
        Some(AutomationCadence::AUTOMATION_CADENCE_WEEKLY) => (
            "weekly",
            format!(
                "Every {} at {}",
                weekday_name(automation.weekday),
                automation.local_time
            ),
        ),
        _ => ("daily", format!("Every day at {}", automation.local_time)),
    };
    let next_run_display = if automation.paused {
        "Paused".to_owned()
    } else {
        automation
            .next_run_at
            .as_option()
            .map(|ts| format_timestamp_utc(ts.seconds))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Pending".to_owned())
    };
    let summary = sandbox_summary(&automation);
    let image = automation
        .project_spec
        .as_option()
        .map(|spec| spec.image.trim().to_owned())
        .unwrap_or_default();
    let project_spec = automation
        .project_spec
        .into_option()
        .and_then(|spec| codewire_project_proto::from_proto(spec).ok());
    let latest_run = automation.latest_run.into_option().map(map_run);
    AutomationRow {
        id: automation.id,
        org_id: automation.org_id,
        owner_user_id: automation.owner_user_id,
        name: automation.name,
        action_kind,
        action_label,
        action_agent: automation.action_agent,
        action_input: automation.action_input,
        preset_id: automation.preset_id.unwrap_or_default(),
        image,
        project_spec,
        sandbox_summary: summary,
        cadence,
        weekday: automation.weekday,
        local_time: automation.local_time,
        timezone: automation.timezone,
        schedule_summary,
        paused: automation.paused,
        next_run_display,
        latest_run,
    }
}

fn map_run(run: AutomationRun) -> AutomationRunRow {
    let trigger_label = match run.trigger.as_known() {
        Some(AutomationRunTrigger::AUTOMATION_RUN_TRIGGER_SCHEDULED) => "Scheduled",
        _ => "Manual",
    };
    let (status_label, status_tone) = match run.status.as_known() {
        Some(AutomationRunStatus::AUTOMATION_RUN_STATUS_PENDING) => ("Pending", "info"),
        Some(AutomationRunStatus::AUTOMATION_RUN_STATUS_STARTING) => ("Starting", "info"),
        Some(AutomationRunStatus::AUTOMATION_RUN_STATUS_RUNNING) => ("Running", "info"),
        Some(AutomationRunStatus::AUTOMATION_RUN_STATUS_SUCCEEDED) => ("Succeeded", "success"),
        Some(AutomationRunStatus::AUTOMATION_RUN_STATUS_FAILED) => ("Failed", "danger"),
        _ => ("Unknown", "neutral"),
    };
    let started_secs = run.started_at.as_option().map(|ts| ts.seconds);
    let finished_secs = run.finished_at.as_option().map(|ts| ts.seconds);
    let started_display = started_secs
        .map(past_time)
        .filter(|s| !s.is_empty())
        .or_else(|| started_secs.map(format_timestamp_utc))
        .unwrap_or_else(|| "Just now".to_owned());
    let duration_display = format_duration(started_secs, finished_secs);

    AutomationRunRow {
        id: run.id,
        automation_id: run.automation_id,
        owner_user_id: run.owner_user_id,
        trigger_label,
        status_label,
        status_tone,
        environment_id: run.environment_id.unwrap_or_default(),
        output: run.output,
        error_code: run.error_code.unwrap_or_default(),
        error_message: run.error_message.unwrap_or_default(),
        started_display,
        duration_display,
    }
}
