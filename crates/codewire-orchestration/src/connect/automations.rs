//! Connect-RPC adapter for organization-gated Sandbox automations (#6750).

use std::sync::Arc;

use buffa_types::Timestamp;
use chrono::{DateTime, Utc};
use codewire_proto::codewire::v1::{
    Automation, AutomationActionKind as ProtoActionKind, AutomationCadence as ProtoCadence,
    AutomationRun, AutomationRunStatus as ProtoRunStatus, AutomationRunTrigger as ProtoRunTrigger,
    AutomationService, CreateAutomationRequest, CreateAutomationResponse, DeleteAutomationRequest,
    DeleteAutomationResponse, GetAutomationRequest, GetAutomationResponse, GetAutomationRunRequest,
    GetAutomationRunResponse, ListAutomationRunsRequest, ListAutomationRunsResponse,
    ListAutomationsRequest, ListAutomationsResponse, RunAutomationRequest, RunAutomationResponse,
    UpdateAutomationRequest, UpdateAutomationResponse,
};
use codewire_server_core::AppResult;
use codewire_server_core::connect::{auth_user, rpc_app_error};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};

use crate::api::ApiState;
use crate::api::automations::{
    AutomationActionKind, AutomationCadence, AutomationRecord, AutomationRunRecord,
    AutomationRunStatus, AutomationRunTrigger, CreateAutomationBody, UpdateAutomationBody,
    create_automation_core, delete_automation_core, get_automation_core, get_automation_run_core,
    list_automation_runs_core, list_automations_core, run_automation_core, update_automation_core,
};
use crate::api::environments::{coded, coded_owned};

/// Registers all AutomationService RPCs on their generated Connect routes.
pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(AutomationConnectService { state }))
}

struct AutomationConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl AutomationService for AutomationConnectService {
    async fn list_automations(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListAutomationsRequest>,
    ) -> ServiceResult<ListAutomationsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let automations = list_automations_core(&self.state, &user, request.org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?
            .into_iter()
            .map(proto_automation)
            .collect();
        connectrpc::Response::ok(ListAutomationsResponse {
            automations,
            ..Default::default()
        })
    }

    async fn get_automation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetAutomationRequest>,
    ) -> ServiceResult<GetAutomationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let automation =
            get_automation_core(&self.state, &user, request.org_id, request.automation_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetAutomationResponse {
            automation: Some(proto_automation(automation)).into(),
            ..Default::default()
        })
    }

    async fn create_automation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreateAutomationRequest>,
    ) -> ServiceResult<CreateAutomationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let org_id = request.org_id.clone();
        let body = create_body(request).map_err(|error| rpc_app_error(&error, &ctx))?;
        let automation = create_automation_core(&self.state, &user, &org_id, body)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CreateAutomationResponse {
            automation: Some(proto_automation(automation)).into(),
            ..Default::default()
        })
    }

    async fn update_automation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateAutomationRequest>,
    ) -> ServiceResult<UpdateAutomationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let org_id = request.org_id.clone();
        let automation_id = request.automation_id.clone();
        let body = update_body(request).map_err(|error| rpc_app_error(&error, &ctx))?;
        let automation = update_automation_core(&self.state, &user, &org_id, &automation_id, body)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(UpdateAutomationResponse {
            automation: Some(proto_automation(automation)).into(),
            ..Default::default()
        })
    }

    async fn delete_automation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteAutomationRequest>,
    ) -> ServiceResult<DeleteAutomationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        delete_automation_core(&self.state, &user, request.org_id, request.automation_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(DeleteAutomationResponse::default())
    }

    async fn run_automation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RunAutomationRequest>,
    ) -> ServiceResult<RunAutomationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let run = run_automation_core(&self.state, &user, request.org_id, request.automation_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(RunAutomationResponse {
            run: Some(proto_run(run)).into(),
            ..Default::default()
        })
    }

    async fn list_automation_runs(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListAutomationRunsRequest>,
    ) -> ServiceResult<ListAutomationRunsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let runs =
            list_automation_runs_core(&self.state, &user, request.org_id, request.automation_id)
                .await
                .map_err(|error| rpc_app_error(&error, &ctx))?
                .into_iter()
                .map(proto_run)
                .collect();
        connectrpc::Response::ok(ListAutomationRunsResponse {
            runs,
            ..Default::default()
        })
    }

    async fn get_automation_run(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetAutomationRunRequest>,
    ) -> ServiceResult<GetAutomationRunResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let run = get_automation_run_core(
            &self.state,
            &user,
            request.org_id,
            request.automation_id,
            request.run_id,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetAutomationRunResponse {
            run: Some(proto_run(run)).into(),
            ..Default::default()
        })
    }
}

fn decode_action_kind(value: Option<ProtoActionKind>) -> AppResult<AutomationActionKind> {
    match value {
        Some(ProtoActionKind::AUTOMATION_ACTION_KIND_COMMAND) => Ok(AutomationActionKind::Command),
        Some(ProtoActionKind::AUTOMATION_ACTION_KIND_AGENT_PROMPT) => {
            Ok(AutomationActionKind::AgentPrompt)
        }
        _ => Err(coded(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_action_kind",
            "action_kind must be command or agent_prompt",
        )),
    }
}

fn decode_cadence(value: Option<ProtoCadence>) -> AppResult<AutomationCadence> {
    match value {
        Some(ProtoCadence::AUTOMATION_CADENCE_DAILY) => Ok(AutomationCadence::Daily),
        Some(ProtoCadence::AUTOMATION_CADENCE_WEEKLY) => Ok(AutomationCadence::Weekly),
        _ => Err(coded(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_cadence",
            "cadence must be daily or weekly",
        )),
    }
}

fn decode_weekday(value: i32) -> AppResult<i16> {
    i16::try_from(value).map_err(|_| {
        coded(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_weekday",
            "weekday must be between 0 (Sunday) and 6 (Saturday)",
        )
    })
}

fn decode_project_spec(
    project_spec: codewire_proto::codewire::v1::ProjectSpec,
) -> AppResult<codewire_project::ProjectSpec> {
    codewire_project_proto::from_proto(project_spec).map_err(|error| {
        coded_owned(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_project_spec",
            error.to_string(),
        )
    })
}

fn create_body(request: CreateAutomationRequest) -> AppResult<CreateAutomationBody> {
    Ok(CreateAutomationBody {
        name: request.name,
        action_kind: decode_action_kind(request.action_kind.as_known())?,
        action_agent: (!request.action_agent.is_empty()).then_some(request.action_agent),
        action_input: request.action_input,
        preset_id: request.preset_id,
        project_spec: request
            .project_spec
            .into_option()
            .map(decode_project_spec)
            .transpose()?,
        cadence: decode_cadence(request.cadence.as_known())?,
        weekday: request.weekday.map(decode_weekday).transpose()?,
        local_time: request.local_time,
        timezone: request.timezone,
    })
}

fn update_body(request: UpdateAutomationRequest) -> AppResult<UpdateAutomationBody> {
    Ok(UpdateAutomationBody {
        name: request.name,
        action_kind: request
            .action_kind
            .map(|kind| decode_action_kind(kind.as_known()))
            .transpose()?,
        action_agent: request
            .action_agent
            .map(|agent| (!agent.trim().is_empty()).then_some(agent)),
        action_input: request.action_input,
        preset_id: request.preset_id,
        clear_preset: request.clear_preset,
        apply_preset: request.apply_preset,
        project_spec: request
            .project_spec
            .into_option()
            .map(decode_project_spec)
            .transpose()?,
        cadence: request
            .cadence
            .map(|cadence| decode_cadence(cadence.as_known()))
            .transpose()?,
        weekday: request
            .weekday
            .map(|day| decode_weekday(day).map(Some))
            .transpose()?,
        local_time: request.local_time,
        timezone: request.timezone,
        paused: request.paused,
    })
}

fn proto_timestamp(value: DateTime<Utc>) -> Timestamp {
    Timestamp::from_unix(value.timestamp(), value.timestamp_subsec_nanos() as i32)
}

fn proto_run(run: AutomationRunRecord) -> AutomationRun {
    AutomationRun {
        id: run.id,
        org_id: run.org_id,
        automation_id: run.automation_id,
        owner_user_id: run.owner_user_id.unwrap_or_default(),
        trigger: match run.trigger {
            AutomationRunTrigger::Manual => ProtoRunTrigger::AUTOMATION_RUN_TRIGGER_MANUAL.into(),
            AutomationRunTrigger::Scheduled => {
                ProtoRunTrigger::AUTOMATION_RUN_TRIGGER_SCHEDULED.into()
            }
        },
        occurrence_key: run.occurrence_key,
        status: match run.status {
            AutomationRunStatus::Pending => ProtoRunStatus::AUTOMATION_RUN_STATUS_PENDING.into(),
            AutomationRunStatus::Starting => ProtoRunStatus::AUTOMATION_RUN_STATUS_STARTING.into(),
            AutomationRunStatus::Running => ProtoRunStatus::AUTOMATION_RUN_STATUS_RUNNING.into(),
            AutomationRunStatus::Succeeded => {
                ProtoRunStatus::AUTOMATION_RUN_STATUS_SUCCEEDED.into()
            }
            AutomationRunStatus::Failed => ProtoRunStatus::AUTOMATION_RUN_STATUS_FAILED.into(),
        },
        environment_id: run.environment_id,
        output: run.output,
        error_code: run.error_code,
        error_message: run.error_message,
        started_at: Some(proto_timestamp(run.started_at)).into(),
        finished_at: run.finished_at.map(proto_timestamp).into(),
        created_at: Some(proto_timestamp(run.created_at)).into(),
        ..Default::default()
    }
}

fn proto_automation(automation: AutomationRecord) -> Automation {
    Automation {
        id: automation.id,
        org_id: automation.org_id,
        owner_user_id: automation.owner_user_id.unwrap_or_default(),
        name: automation.name,
        action_kind: match automation.action_kind {
            AutomationActionKind::Command => ProtoActionKind::AUTOMATION_ACTION_KIND_COMMAND.into(),
            AutomationActionKind::AgentPrompt => {
                ProtoActionKind::AUTOMATION_ACTION_KIND_AGENT_PROMPT.into()
            }
        },
        action_agent: automation.action_agent.unwrap_or_default(),
        action_input: automation.action_input,
        preset_id: automation.preset_id,
        project_spec: Some(codewire_project_proto::to_proto(automation.project_spec)).into(),
        cadence: match automation.cadence {
            AutomationCadence::Daily => ProtoCadence::AUTOMATION_CADENCE_DAILY.into(),
            AutomationCadence::Weekly => ProtoCadence::AUTOMATION_CADENCE_WEEKLY.into(),
        },
        weekday: automation.weekday.map(i32::from),
        local_time: automation.local_time,
        timezone: automation.timezone,
        paused: automation.paused,
        next_run_at: automation.next_run_at.map(proto_timestamp).into(),
        created_at: Some(proto_timestamp(automation.created_at)).into(),
        updated_at: Some(proto_timestamp(automation.updated_at)).into(),
        latest_run: automation.latest_run.map(proto_run).into(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_proto::codewire::v1::AUTOMATION_SERVICE_SERVICE_NAME;

    #[test]
    fn service_name_and_create_mapping_validate_enums() {
        assert_eq!(
            AUTOMATION_SERVICE_SERVICE_NAME,
            "codewire.v1.AutomationService"
        );
        assert!(create_body(CreateAutomationRequest::default()).is_err());

        let body = create_body(CreateAutomationRequest {
            org_id: "org-1".into(),
            name: "Daily smoke".into(),
            action_kind: ProtoActionKind::AUTOMATION_ACTION_KIND_COMMAND.into(),
            action_input: "echo ok".into(),
            cadence: ProtoCadence::AUTOMATION_CADENCE_DAILY.into(),
            local_time: "09:00".into(),
            timezone: "UTC".into(),
            ..Default::default()
        })
        .expect("valid command automation request");
        assert_eq!(body.action_kind, AutomationActionKind::Command);
        assert_eq!(body.cadence, AutomationCadence::Daily);
        assert!(body.action_agent.is_none());
    }
}
