//! Connect-RPC adapter for environment resources and lifecycle operations.
//!
//! This module maps shared environment service logic to protobuf, validates
//! pagination, supplies polling hints and typed outcomes, and renders Connect
//! errors.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use buffa::EnumValue;
use buffa_types::{Duration, Struct, Timestamp};
use codewire_daemon_bridge::drain::{Restart, end_at, end_on, restart_end};
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::connect::{auth_context, auth_user, is_synthetic, wire_error};
use codewire_server_core::connect_error::ConnectError as RenderedConnectError;
use codewire_server_core::{AppError, AppResult, ValidationIssue};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult, ServiceStream};
use time::PrimitiveDateTime;

use super::sandbox_self::{
    resolve_descendant_caller, resolve_self_or_descendant_caller, sandbox_acting_user,
};
use crate::api::ApiState;
use crate::api::create::{CreateEnvironmentBody, create_environment_with_withheld_core};
use crate::api::env_access::{
    AccessGrant, GrantAccessBody, grant_environment_access_core, list_environment_access_core,
    revoke_environment_access_core,
};
use crate::api::environment_daemon::{
    EnvironmentDaemonDiagnostic as ApiEnvironmentDaemonDiagnostic,
    EnvironmentDaemonRepair as ApiEnvironmentDaemonRepair,
    EnvironmentDaemonStatus as ApiEnvironmentDaemonStatus, MetricsWindowChoice,
    get_environment_daemon_logs_core, get_environment_daemon_status_core,
    open_environment_metrics_stream, repair_environment_daemon_core,
};
use crate::api::environment_labels::{LabelChange, update_environment_labels_core};
use crate::api::environment_project_spec::get_environment_project_spec_core;
use crate::api::environment_resize::{
    EnvironmentResizeDisruptionPolicy, EnvironmentResizeExecutionMode, EnvironmentResizeOperation,
    EnvironmentResizePlan, EnvironmentResources, PlanEnvironmentResizeParams,
    ResizeEnvironmentParams, get_resize_operation_core, plan_environment_resize_core,
    resize_environment_core,
};
use crate::api::environment_setup_retry::retry_environment_setup_core;
use crate::api::environment_sources::{
    EnvironmentSourceSelection, EnvironmentSourcesUpdate, EnvironmentSourcesUpdateOutcome,
    UpdateEnvironmentSourcesBody, confirmed_with, refuse_disallowed_personal_confirmations,
    update_environment_sources_core,
};
use crate::api::environment_startup_script::set_environment_startup_script_core;
use crate::api::environments::{
    Environment, EnvironmentDesktopWallpaper, EnvironmentPort, EnvironmentVisibility,
    ListEnvironmentsQuery, StartOutcomeCore, cancel_environment_deletion_core,
    delete_environment_core, extend_environment_ttl_core, get_environment_core,
    hibernate_environment_core, list_environments_core, protect_environment_core,
    require_org_member, resume_environment_core, set_environment_desktop_wallpaper_core,
    set_environment_idle_hibernate_core, set_environment_idle_stop_core,
    set_environment_idle_suspend_core, set_environment_visibility_core, start_environment_core,
    stop_environment_core, suspend_environment_core, unprotect_environment_core,
};
use crate::api::host_key::{RecordedHostKeys, get_environment_host_key_core};
use crate::api::logs::{
    EnvironmentLog as ApiEnvironmentLog, LogStreamEvent, open_environment_log_stream,
};
use crate::api::network_policies::NetworkPolicyFlags;
use crate::api::prepare::{PrepareResponse, PrepareStreamEvent, RepoConfig, start_prepare_stream};
use crate::api::trust_report::{EnvironmentTrustReport, get_environment_trust_report_core};
use crate::connect::fenced_stream;
use crate::connect::presets::proto_preset;

mod create_body;
use create_body::create_body;
mod daemon_wire;
#[cfg(test)]
use daemon_wire::proto_environment_daemon_state;
use daemon_wire::{proto_environment_daemon_repair, proto_environment_daemon_status};
mod trust_report;
use trust_report::proto_trust_report;

use crate::audit::{Lifecycle, What};

/// A watch or a log follow ended as this replica restarts (#4426): nothing is
/// lost, and the next replica serves the same stream.
const WATCH_RESTARTED: &str = "Codewire is restarting this server; watch again to continue";

/// Registers the EnvironmentService unary and streaming RPCs on generated routes.
pub fn router(state: ApiState) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(EnvironmentConnectService { state }))
}

struct EnvironmentConnectService {
    state: ApiState,
}

#[allow(refining_impl_trait)]
impl proto::EnvironmentService for EnvironmentConnectService {
    async fn list_environments(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ListEnvironmentsRequest>,
    ) -> ServiceResult<proto::ListEnvironmentsResponse> {
        let caller = codewire_server_core::connect::auth_caller(&ctx)?;
        let request = request.view();
        let (user, org_id, descendant_of) = match caller {
            codewire_server_core::connect::AuthenticatedCaller::User(user) => {
                (user.clone(), request.org_id.to_owned(), None)
            }
            codewire_server_core::connect::AuthenticatedCaller::Sandbox(sandbox) => {
                if !sandbox
                    .capabilities
                    .allows(codewire_server_core::sandbox_api_token::SandboxCapability::Spawn)
                {
                    return Err(environment_rpc_error(
                        &codewire_server_core::connect::sandbox_permission_denied(
                            "this sandbox does not have the sandbox:spawn capability",
                        ),
                        &ctx,
                    ));
                }
                if !request.org_id.is_empty() && request.org_id != sandbox.org_id {
                    return Err(environment_rpc_error(
                        &codewire_server_core::connect::sandbox_permission_denied(
                            "a sandbox token cannot list another organization",
                        ),
                        &ctx,
                    ));
                }
                (
                    sandbox_acting_user(sandbox),
                    sandbox.org_id.clone(),
                    Some(sandbox.environment_id.clone()),
                )
            }
        };
        validate_pagination(request.page_token)
            .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let state = api_environment_state(request.state)
            .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let environments = list_environments_core(
            &self.state,
            &user,
            &org_id,
            ListEnvironmentsQuery {
                env_type: request.r#type.to_owned(),
                state,
                include_destroyed: request.include_destroyed,
                include_failed_creates: request.include_failed_creates,
                labels: labels_from_view(&request.labels),
                descendant_of,
                region: request.region.to_owned(),
            },
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let now = time::OffsetDateTime::now_utc();
        let poll_interval = environments
            .iter()
            .filter_map(|environment| environment_poll_interval(environment, now))
            .min()
            .map(Duration::from);
        let environments = environments
            .into_iter()
            .map(|environment| {
                proto_environment(
                    environment,
                    self.state.network_policy_flags,
                    self.state.idle_stop,
                )
            })
            .collect::<AppResult<Vec<_>>>()
            .map_err(|error| environment_rpc_error(&error, &ctx))?;

        connectrpc::Response::ok(proto::ListEnvironmentsResponse {
            environments,
            next_page_token: String::new(),
            poll_interval: poll_interval.into(),
            ..Default::default()
        })
    }

    #[tracing::instrument(
        level = "debug",
        name = "create_environment_rpc",
        skip_all,
        fields(
            otel.status_code = tracing::field::Empty,
            rpc.connect.error_code = tracing::field::Empty,
            codewire.error.reason = tracing::field::Empty,
            codewire.synthetic = tracing::field::Empty,
            org_id = tracing::field::Empty,
            user_id = tracing::field::Empty,
        )
    )]
    async fn create_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::CreateEnvironmentRequest>,
    ) -> ServiceResult<proto::CreateEnvironmentResponse> {
        let span = tracing::Span::current();
        span.record("codewire.synthetic", is_synthetic(&ctx));
        let caller = codewire_server_core::connect::auth_caller(&ctx)?;
        let request = request.to_owned_message();
        let (user, org_id, mut body, credential) = match caller {
            codewire_server_core::connect::AuthenticatedCaller::User(user) => {
                let user = user.clone();
                span.record("user_id", user.user_id.as_str());
                let requested_org = (!request.org_id.is_empty()).then_some(request.org_id.as_str());
                if let Some(org) = requested_org {
                    span.record("org_id", org);
                }
                let credential = auth_context(&ctx)?;
                refuse_disallowed_personal_confirmations(
                    credential,
                    request.confirm_personal_secrets,
                    request.confirm_personal_credentials,
                )
                .map_err(|error| {
                    create_environment_rpc_error(&error, &ctx, requested_org, Some(&user.user_id))
                })?;
                let org_id = create_organization(&self.state.pool, &user, &request)
                    .await
                    .map_err(|error| {
                        create_environment_rpc_error(
                            &error,
                            &ctx,
                            requested_org,
                            Some(&user.user_id),
                        )
                    })?;
                span.record("org_id", org_id.as_str());
                let mut body = create_body(request).map_err(|error| {
                    create_environment_rpc_error(&error, &ctx, Some(&org_id), Some(&user.user_id))
                })?;
                body.confirmed_with = confirmed_with(credential);
                body.mesh_credential =
                    crate::api::create::mesh_admission::extract_presented_credential(ctx.headers());
                (user, org_id, body, Some(credential))
            }
            codewire_server_core::connect::AuthenticatedCaller::Sandbox(sandbox) => {
                let acting_user = sandbox_acting_user(sandbox);
                span.record("org_id", sandbox.org_id.as_str());
                span.record("user_id", acting_user.user_id.as_str());
                if !request.org_id.is_empty() && request.org_id != sandbox.org_id {
                    return Err(create_environment_rpc_error(
                        &codewire_server_core::connect::sandbox_permission_denied(
                            "a sandbox token cannot create environments in another organization",
                        ),
                        &ctx,
                        Some(&sandbox.org_id),
                        Some(&acting_user.user_id),
                    ));
                }
                if request
                    .organization
                    .as_deref()
                    .is_some_and(|org| !org.is_empty() && org != sandbox.org_id)
                {
                    return Err(create_environment_rpc_error(
                        &codewire_server_core::connect::sandbox_permission_denied(
                            "a sandbox token cannot create environments in another organization",
                        ),
                        &ctx,
                        Some(&sandbox.org_id),
                        Some(&acting_user.user_id),
                    ));
                }
                let mut body = create_body(request).map_err(|error| {
                    create_environment_rpc_error(
                        &error,
                        &ctx,
                        Some(&sandbox.org_id),
                        Some(&acting_user.user_id),
                    )
                })?;
                crate::api::spawn::prepare_sandbox_spawn_create(
                    &self.state.pool,
                    sandbox,
                    &mut body,
                )
                .await
                .map_err(|error| {
                    create_environment_rpc_error(
                        &error,
                        &ctx,
                        Some(&sandbox.org_id),
                        Some(&acting_user.user_id),
                    )
                })?;
                (acting_user, sandbox.org_id.clone(), body, None)
            }
        };
        let (pending_audit, audit_done) = super::audit::pending_created_audit(credential).unzip();
        body.inline_created_audit = pending_audit;
        let created = Box::pin(create_environment_with_withheld_core(
            &self.state,
            &user,
            &org_id,
            body,
        ))
        .await
        .map_err(|error| {
            create_environment_rpc_error(&error, &ctx, Some(&org_id), Some(&user.user_id))
        })?;
        let environment = created.environment;
        let withheld_credentials = created
            .withheld_credentials
            .into_iter()
            .map(|entry| proto::WithheldCredential {
                profile_name: entry.profile_name,
                capability_slot: entry.capability_slot,
                credential: Some(super::credentials::proto_credential(entry.credential)).into(),
                ..Default::default()
            })
            .collect();
        let withheld_credentials_checked = created.withheld_credentials_checked;
        let operation_id = created.operation_id.unwrap_or_default();
        let err_org_id = org_id.clone();
        let err_user_id = user.user_id.clone();
        super::audit::spawn_created_if_needed(
            self.state.pool.clone(),
            credential.cloned(),
            user,
            org_id,
            environment.id.clone(),
            environment.preset_id.clone(),
            audit_done.as_deref(),
        );
        connectrpc::Response::ok(proto::CreateEnvironmentResponse {
            environment: Some(
                proto_environment(
                    environment,
                    self.state.network_policy_flags,
                    self.state.idle_stop,
                )
                .map_err(|error| {
                    create_environment_rpc_error(
                        &error,
                        &ctx,
                        Some(&err_org_id),
                        Some(&err_user_id),
                    )
                })?,
            )
            .into(),
            withheld_credentials,
            withheld_credentials_checked,
            operation_id,
            ..Default::default()
        })
    }

    async fn fork_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ForkEnvironmentRequest>,
    ) -> ServiceResult<proto::ForkEnvironmentResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let credential = auth_context(&ctx)?;
        refuse_disallowed_personal_confirmations(
            credential,
            request.confirm_personal_secrets,
            request.confirm_personal_credentials,
        )
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let org_id = resolve_request_organization(
            &self.state.pool,
            &user,
            &request.org_id,
            request.organization.as_deref(),
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let mut body = fork_body(request).map_err(|error| environment_rpc_error(&error, &ctx))?;
        body.confirmed_with = confirmed_with(credential);
        body.mesh_credential =
            crate::api::create::mesh_admission::extract_presented_credential(ctx.headers());
        let outcome = Box::pin(crate::api::forks::fork_environment_core(
            &self.state,
            &user,
            &org_id,
            body,
        ))
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        if let Some(source_name) = outcome.source_name {
            super::audit::record_action(
                &self.state.pool,
                auth_context(&ctx).ok(),
                &user,
                &org_id,
                &outcome.environment.id,
                super::audit::forked(source_name),
            )
            .await;
        }
        connectrpc::Response::ok(proto::ForkEnvironmentResponse {
            environment: Some(
                proto_environment(
                    outcome.environment,
                    self.state.network_policy_flags,
                    self.state.idle_stop,
                )
                .map_err(|error| environment_rpc_error(&error, &ctx))?,
            )
            .into(),
            operation_id: outcome.operation_id.unwrap_or_default(),
            ..Default::default()
        })
    }

    async fn get_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetEnvironmentRequest>,
    ) -> ServiceResult<proto::GetEnvironmentResponse> {
        let request = request.view();
        let (user, org_id, environment_id) = resolve_self_or_descendant_caller(
            &self.state.pool,
            &ctx,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let environment = get_environment_core(&self.state, &user, &org_id, &environment_id)
            .await
            .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let poll_interval =
            environment_poll_interval(&environment, time::OffsetDateTime::now_utc())
                .map(Duration::from);

        connectrpc::Response::ok(proto::GetEnvironmentResponse {
            environment: Some(
                proto_environment(
                    environment,
                    self.state.network_policy_flags,
                    self.state.idle_stop,
                )
                .map_err(|error| environment_rpc_error(&error, &ctx))?,
            )
            .into(),
            poll_interval: poll_interval.into(),
            ..Default::default()
        })
    }

    async fn get_environment_project_spec(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetEnvironmentProjectSpecRequest>,
    ) -> ServiceResult<proto::GetEnvironmentProjectSpecResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let saved = get_environment_project_spec_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::GetEnvironmentProjectSpecResponse {
            project_spec: Some(codewire_project_proto::to_proto(saved.spec)).into(),
            withheld_environment_keys: saved.withheld_environment_keys,
            ..Default::default()
        })
    }

    async fn get_environment_host_key(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetEnvironmentHostKeyRequest>,
    ) -> ServiceResult<proto::GetEnvironmentHostKeyResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let key = get_environment_host_key_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            &RecordedHostKeys(&self.state.pool),
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::GetEnvironmentHostKeyResponse {
            generation: key.generation,
            public_key_openssh: key.public_key_openssh,
            ..Default::default()
        })
    }

    async fn resize_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ResizeEnvironmentRequest>,
    ) -> ServiceResult<proto::ResizeEnvironmentResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result = resize_environment_core(
            &self.state,
            &user,
            ResizeEnvironmentParams {
                org_id: request.org_id.to_owned(),
                environment_id: request.environment_id.to_owned(),
                desired_resources: EnvironmentResources {
                    cpu_millicores: request.cpu_millicores,
                    memory_mb: request.memory_mb,
                    disk_gb: request.disk_gb,
                },
                request_id: request.request_id.to_owned(),
                force: request.force,
                disruption_policy: api_resize_disruption_policy(request.disruption_policy)
                    .map_err(|error| environment_rpc_error(&error, &ctx))?,
            },
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let (from, to) = (
            &result.operation.previous_resources,
            &result.operation.desired_resources,
        );
        let resized = Lifecycle::Resized {
            from: super::audit::size(from.cpu_millicores, from.memory_mb),
            to: super::audit::size(to.cpu_millicores, to.memory_mb),
        };
        super::audit::record_action(
            &self.state.pool,
            auth_context(&ctx).ok(),
            &user,
            request.org_id,
            request.environment_id,
            What::Lifecycle(resized),
        )
        .await;
        let poll_interval = result.operation.is_active().then(|| Duration::from_secs(1));

        connectrpc::Response::ok(proto::ResizeEnvironmentResponse {
            operation: Some(
                proto_environment_resize_operation(result.operation)
                    .map_err(|error| environment_rpc_error(&error, &ctx))?,
            )
            .into(),
            environment: Some(
                proto_environment(
                    result.environment,
                    self.state.network_policy_flags,
                    self.state.idle_stop,
                )
                .map_err(|error| environment_rpc_error(&error, &ctx))?,
            )
            .into(),
            poll_interval: poll_interval.into(),
            operation_id: result.operation_id.unwrap_or_default(),
            ..Default::default()
        })
    }

    async fn update_environment_sources(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::UpdateEnvironmentSourcesRequest>,
    ) -> ServiceResult<proto::UpdateEnvironmentSourcesResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let credential = auth_context(&ctx)?;
        refuse_disallowed_personal_confirmations(
            credential,
            request.confirm_personal_secrets,
            request.confirm_personal_credentials,
        )
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let organization = request.org_id.clone();
        let environment = request.environment_id.clone();
        let mut body =
            source_update_body(request).map_err(|error| environment_rpc_error(&error, &ctx))?;
        body.confirmed_with = confirmed_with(credential);
        let result =
            update_environment_sources_core(&self.state, &user, &organization, &environment, body)
                .await
                .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto_source_update(result))
    }

    async fn plan_environment_resize(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::PlanEnvironmentResizeRequest>,
    ) -> ServiceResult<proto::PlanEnvironmentResizeResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result = plan_environment_resize_core(
            &self.state,
            &user,
            PlanEnvironmentResizeParams {
                org_id: request.org_id.to_owned(),
                environment_id: request.environment_id.to_owned(),
                desired_resources: EnvironmentResources {
                    cpu_millicores: request.cpu_millicores,
                    memory_mb: request.memory_mb,
                    disk_gb: request.disk_gb,
                },
            },
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;

        connectrpc::Response::ok(proto::PlanEnvironmentResizeResponse {
            plan: Some(proto_environment_resize_plan(result.plan)).into(),
            environment: Some(
                proto_environment(
                    result.environment,
                    self.state.network_policy_flags,
                    self.state.idle_stop,
                )
                .map_err(|error| environment_rpc_error(&error, &ctx))?,
            )
            .into(),
            ..Default::default()
        })
    }

    async fn get_environment_resize_operation(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetEnvironmentResizeOperationRequest>,
    ) -> ServiceResult<proto::GetEnvironmentResizeOperationResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result = get_resize_operation_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.operation_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let poll_interval = result.operation.is_active().then(|| Duration::from_secs(1));

        connectrpc::Response::ok(proto::GetEnvironmentResizeOperationResponse {
            operation: Some(
                proto_environment_resize_operation(result.operation)
                    .map_err(|error| environment_rpc_error(&error, &ctx))?,
            )
            .into(),
            environment: Some(
                proto_environment(
                    result.environment,
                    self.state.network_policy_flags,
                    self.state.idle_stop,
                )
                .map_err(|error| environment_rpc_error(&error, &ctx))?,
            )
            .into(),
            poll_interval: poll_interval.into(),
            ..Default::default()
        })
    }

    async fn delete_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::DeleteEnvironmentRequest>,
    ) -> ServiceResult<proto::DeleteEnvironmentResponse> {
        let request = request.view();
        let (user, org_id, environment_id) = resolve_descendant_caller(
            &self.state.pool,
            &ctx,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        delete_environment_core(&self.state, &user, &org_id, &environment_id)
            .await
            .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let deleted = What::Lifecycle(Lifecycle::Deleted { reason: None });
        super::audit::record_action(
            &self.state.pool,
            auth_context(&ctx).ok(),
            &user,
            &org_id,
            &environment_id,
            deleted,
        )
        .await;
        connectrpc::Response::ok(proto::DeleteEnvironmentResponse::default())
    }

    async fn stop_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::StopEnvironmentRequest>,
    ) -> ServiceResult<proto::StopEnvironmentResponse> {
        let request = request.view();
        let (user, org_id, environment_id) = resolve_descendant_caller(
            &self.state.pool,
            &ctx,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let result = stop_environment_core(&self.state, &user, &org_id, &environment_id)
            .await
            .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let stopped = What::Lifecycle(Lifecycle::Stopped {
            reason: None,
            idle_stop_seconds: None,
        });
        super::audit::record_action(
            &self.state.pool,
            auth_context(&ctx).ok(),
            &user,
            &org_id,
            &environment_id,
            stopped,
        )
        .await;
        connectrpc::Response::ok(proto::StopEnvironmentResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn start_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::StartEnvironmentRequest>,
    ) -> ServiceResult<proto::StartEnvironmentResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result =
            start_environment_core(&self.state, &user, request.org_id, request.environment_id)
                .await
                .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let started = What::Lifecycle(Lifecycle::Started);
        super::audit::record_action(
            &self.state.pool,
            auth_context(&ctx).ok(),
            &user,
            request.org_id,
            request.environment_id,
            started,
        )
        .await;
        connectrpc::Response::ok(proto::StartEnvironmentResponse {
            status: result.status.into(),
            outcome: proto_start_outcome(result.outcome).into(),
            completes_with_log: true,
            operation_id: result.operation_id.unwrap_or_default(),
            ..Default::default()
        })
    }

    async fn suspend_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::SuspendEnvironmentRequest>,
    ) -> ServiceResult<proto::SuspendEnvironmentResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result =
            suspend_environment_core(&self.state, &user, request.org_id, request.environment_id)
                .await
                .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::SuspendEnvironmentResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn resume_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ResumeEnvironmentRequest>,
    ) -> ServiceResult<proto::ResumeEnvironmentResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result =
            resume_environment_core(&self.state, &user, request.org_id, request.environment_id)
                .await
                .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::ResumeEnvironmentResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn retry_environment_setup(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::RetryEnvironmentSetupRequest>,
    ) -> ServiceResult<proto::RetryEnvironmentSetupResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        retry_environment_setup_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.confirm_reclone,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::RetryEnvironmentSetupResponse::default())
    }

    async fn protect_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ProtectEnvironmentRequest>,
    ) -> ServiceResult<proto::ProtectEnvironmentResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result =
            protect_environment_core(&self.state, &user, request.org_id, request.environment_id)
                .await
                .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::ProtectEnvironmentResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn unprotect_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::UnprotectEnvironmentRequest>,
    ) -> ServiceResult<proto::UnprotectEnvironmentResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result =
            unprotect_environment_core(&self.state, &user, request.org_id, request.environment_id)
                .await
                .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::UnprotectEnvironmentResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn cancel_environment_deletion(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::CancelEnvironmentDeletionRequest>,
    ) -> ServiceResult<proto::CancelEnvironmentDeletionResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result = cancel_environment_deletion_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::CancelEnvironmentDeletionResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn extend_environment_ttl(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ExtendEnvironmentTtlRequest>,
    ) -> ServiceResult<proto::ExtendEnvironmentTtlResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        validate_additional_seconds(request.additional_seconds)
            .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let result = extend_environment_ttl_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.additional_seconds,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::ExtendEnvironmentTtlResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn set_environment_idle_stop(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::SetEnvironmentIdleStopRequest>,
    ) -> ServiceResult<proto::SetEnvironmentIdleStopResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result = set_environment_idle_stop_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.idle_stop_seconds,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::SetEnvironmentIdleStopResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn set_environment_idle_suspend(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::SetEnvironmentIdleSuspendRequest>,
    ) -> ServiceResult<proto::SetEnvironmentIdleSuspendResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result = set_environment_idle_suspend_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.idle_suspend_seconds,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::SetEnvironmentIdleSuspendResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn set_environment_idle_hibernate(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::SetEnvironmentIdleHibernateRequest>,
    ) -> ServiceResult<proto::SetEnvironmentIdleHibernateResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result = set_environment_idle_hibernate_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.idle_hibernate_seconds,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::SetEnvironmentIdleHibernateResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn hibernate_environment(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::HibernateEnvironmentRequest>,
    ) -> ServiceResult<proto::HibernateEnvironmentResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result =
            hibernate_environment_core(&self.state, &user, request.org_id, request.environment_id)
                .await
                .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::HibernateEnvironmentResponse {
            status: result.status.into(),
            ..Default::default()
        })
    }

    async fn set_environment_startup_script(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::SetEnvironmentStartupScriptRequest>,
    ) -> ServiceResult<proto::SetEnvironmentStartupScriptResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let result = set_environment_startup_script_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.startup_script,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::SetEnvironmentStartupScriptResponse {
            changed: result.changed,
            state: state::proto_scriptable_state(result.state).into(),
            ..Default::default()
        })
    }

    async fn update_environment_labels(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::UpdateEnvironmentLabelsRequest>,
    ) -> ServiceResult<proto::UpdateEnvironmentLabelsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let change = LabelChange {
            set: labels_from_view(&request.set),
            remove: request.remove.iter().map(|key| (*key).to_owned()).collect(),
            replace: request.replace,
        };
        let labels = update_environment_labels_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            change,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::UpdateEnvironmentLabelsResponse {
            labels: labels.into_iter().collect(),
            ..Default::default()
        })
    }

    async fn set_environment_visibility(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::SetEnvironmentVisibilityRequest>,
    ) -> ServiceResult<proto::SetEnvironmentVisibilityResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let visibility = EnvironmentVisibility::from_set_proto(request.visibility)
            .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let updated = set_environment_visibility_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            visibility,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::SetEnvironmentVisibilityResponse {
            visibility: updated.to_proto().into(),
            ..Default::default()
        })
    }

    async fn set_environment_desktop_wallpaper(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::SetEnvironmentDesktopWallpaperRequest>,
    ) -> ServiceResult<proto::SetEnvironmentDesktopWallpaperResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let desktop_wallpaper =
            EnvironmentDesktopWallpaper::from_set_proto(request.desktop_wallpaper)
                .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let updated = set_environment_desktop_wallpaper_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            desktop_wallpaper,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::SetEnvironmentDesktopWallpaperResponse {
            desktop_wallpaper: updated.to_proto().into(),
            ..Default::default()
        })
    }

    async fn get_environment_trust_report(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetEnvironmentTrustReportRequest>,
    ) -> ServiceResult<proto::GetEnvironmentTrustReportResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let report = get_environment_trust_report_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::GetEnvironmentTrustReportResponse {
            trust_report: Some(proto_trust_report(report)).into(),
            ..Default::default()
        })
    }

    async fn get_environment_daemon_status(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetEnvironmentDaemonStatusRequest>,
    ) -> ServiceResult<proto::GetEnvironmentDaemonStatusResponse> {
        let request = request.view();
        let (user, org_id, environment_id) = resolve_self_or_descendant_caller(
            &self.state.pool,
            &ctx,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let status =
            get_environment_daemon_status_core(&self.state, &user, &org_id, &environment_id)
                .await
                .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::GetEnvironmentDaemonStatusResponse {
            status: Some(proto_environment_daemon_status(status)).into(),
            ..Default::default()
        })
    }

    async fn stream_environment_daemon_logs(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::StreamEnvironmentDaemonLogsRequest>,
    ) -> ServiceResult<ServiceStream<proto::StreamEnvironmentDaemonLogsResponse>> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let data = get_environment_daemon_logs_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let stream = futures::stream::iter([Ok(proto::StreamEnvironmentDaemonLogsResponse {
            data,
            ..Default::default()
        })]);
        connectrpc::Response::stream_ok(stream)
    }

    async fn repair_environment_daemon(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::RepairEnvironmentDaemonRequest>,
    ) -> ServiceResult<proto::RepairEnvironmentDaemonResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let repair = repair_environment_daemon_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto_environment_daemon_repair(repair))
    }

    async fn list_environment_access(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::ListEnvironmentAccessRequest>,
    ) -> ServiceResult<proto::ListEnvironmentAccessResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        validate_pagination(request.page_token)
            .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let grants = list_environment_access_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?
        .into_iter()
        .map(proto_access_grant)
        .collect::<AppResult<Vec<_>>>()
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::ListEnvironmentAccessResponse {
            access_grants: grants,
            next_page_token: String::new(),
            ..Default::default()
        })
    }

    async fn grant_environment_access(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::GrantEnvironmentAccessRequest>,
    ) -> ServiceResult<proto::GrantEnvironmentAccessResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let grant = grant_environment_access_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            GrantAccessBody {
                user_id: request.user_id.to_owned(),
                permission: api_access_permission(request.permission),
            },
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::GrantEnvironmentAccessResponse {
            access_grant: Some(
                proto_access_grant(grant).map_err(|error| environment_rpc_error(&error, &ctx))?,
            )
            .into(),
            ..Default::default()
        })
    }

    async fn revoke_environment_access(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::RevokeEnvironmentAccessRequest>,
    ) -> ServiceResult<proto::RevokeEnvironmentAccessResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        revoke_environment_access_core(
            &self.state,
            &user,
            request.org_id,
            request.environment_id,
            request.user_id,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        connectrpc::Response::ok(proto::RevokeEnvironmentAccessResponse::default())
    }

    async fn watch_environment_create(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::WatchEnvironmentCreateRequest>,
    ) -> ServiceResult<ServiceStream<proto::WatchEnvironmentCreateResponse>> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let draft = request.draft.into_option().ok_or_else(|| {
            environment_rpc_error(
                &AppError::Validation {
                    errors: vec![ValidationIssue {
                        path: Cow::Borrowed("/draft"),
                        message: Cow::Borrowed("is required"),
                    }],
                },
                &ctx,
            )
        })?;
        if draft.org_id != request.org_id {
            return Err(environment_rpc_error(
                &AppError::Validation {
                    errors: vec![ValidationIssue {
                        path: Cow::Borrowed("/draft/org_id"),
                        message: Cow::Borrowed("must match org_id"),
                    }],
                },
                &ctx,
            ));
        }
        require_org_member(&self.state.pool, &user, &request.org_id)
            .await
            .map_err(|error| environment_rpc_error(&error, &ctx))?;

        let org_id = request.org_id;
        let draft = create_body(draft).map_err(|error| environment_rpc_error(&error, &ctx))?;
        let events = start_prepare_stream(self.state.clone(), org_id.clone(), draft);
        let request_id = request_id(&ctx).map(str::to_owned);
        let stream = futures::stream::unfold(events, move |mut events| {
            let org_id = org_id.clone();
            let request_id = request_id.clone();
            async move {
                let item = events.recv().await?;
                let message = match item {
                    Ok(event) => proto_prepare_event(event, &org_id)
                        .map_err(|error| environment_connect_error(&error, request_id.as_deref())),
                    Err(error) => Err(environment_connect_error(&error, request_id.as_deref())),
                };
                Some((message, events))
            }
        });
        connectrpc::Response::stream_ok(end_at(
            stream,
            Some(self.state.drain.signal(Restart::Deadline)),
            WATCH_RESTARTED,
        ))
    }

    async fn stream_logs(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::StreamLogsRequest>,
    ) -> ServiceResult<ServiceStream<proto::StreamLogsResponse>> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        // A follow lasts; a read of what is there ends by itself.
        let (org_id, environment_id) = (&request.org_id, &request.environment_id);
        let revoked = if request.follow {
            Some(fenced_stream(&self.state, &ctx, "logs", org_id, environment_id).await?)
        } else {
            None
        };
        let events = open_environment_log_stream(
            &self.state,
            &user,
            &request.org_id,
            &request.environment_id,
            &request.after_log_id,
            request.follow,
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let request_id = request_id(&ctx).map(str::to_owned);
        let stream = futures::stream::unfold(events, move |mut events| {
            let request_id = request_id.clone();
            async move {
                let item = events.recv().await?;
                let message = match item {
                    Ok(event) => proto_log_event(event)
                        .map_err(|error| environment_connect_error(&error, request_id.as_deref())),
                    Err(error) => Err(environment_connect_error(&error, request_id.as_deref())),
                };
                Some((message, events))
            }
        });
        connectrpc::Response::stream_ok(end_on(
            stream,
            restart_end(
                Some(self.state.drain.signal(Restart::Deadline)),
                WATCH_RESTARTED,
            )
            .into_iter()
            .chain(revoked),
        ))
    }

    async fn stream_environment_metrics(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, proto::StreamEnvironmentMetricsRequest>,
    ) -> ServiceResult<ServiceStream<proto::StreamEnvironmentMetricsResponse>> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let revoked = fenced_stream(
            &self.state,
            &ctx,
            "metrics",
            &request.org_id,
            &request.environment_id,
        )
        .await?;
        let events = open_environment_metrics_stream(
            &self.state,
            &user,
            &request.org_id,
            &request.environment_id,
            MetricsWindowChoice::from_proto(request.window),
        )
        .await
        .map_err(|error| environment_rpc_error(&error, &ctx))?;
        let request_id = request_id(&ctx).map(str::to_owned);
        let stream = futures::stream::unfold(events, move |mut events| {
            let request_id = request_id.clone();
            async move {
                let item = events.recv().await?;
                let message =
                    item.map_err(|error| environment_connect_error(&error, request_id.as_deref()));
                Some((message, events))
            }
        });
        connectrpc::Response::stream_ok(end_on(
            stream,
            restart_end(
                Some(self.state.drain.signal(Restart::Deadline)),
                WATCH_RESTARTED,
            )
            .into_iter()
            .chain(Some(revoked)),
        ))
    }
}

/// The organization a create goes to: `org_id`, or what the server resolves
/// from `organization`. Both is refused: a mismatch must not pick one.
///
/// Uses the `CreateEnvironment`-only `OrgSelectorL1Cache` path because
/// `CreateEnvironment`'s `TX1` re-locks `organizations` and `org_members`
/// atomically before admitting the environment.
async fn create_organization(
    pool: &sqlx::PgPool,
    user: &codewire_server_core::auth::AuthUser,
    request: &proto::CreateEnvironmentRequest,
) -> AppResult<String> {
    match request_organization_selector(&request.org_id, request.organization.as_deref())? {
        Some(selector) => {
            crate::api::organizations::resolve_create_organization_for_environment_create(
                pool, user, selector,
            )
            .await
        }
        None => Ok(request.org_id.clone()),
    }
}

async fn resolve_request_organization(
    pool: &sqlx::PgPool,
    user: &codewire_server_core::auth::AuthUser,
    org_id: &str,
    organization: Option<&str>,
) -> AppResult<String> {
    match request_organization_selector(org_id, organization)? {
        Some(selector) => {
            crate::api::organizations::resolve_create_organization(pool, user, selector).await
        }
        None => Ok(org_id.to_owned()),
    }
}

fn request_organization_selector<'a>(
    org_id: &str,
    organization: Option<&'a str>,
) -> AppResult<Option<&'a str>> {
    let Some(selector) = organization else {
        return Ok(None);
    };
    if !org_id.is_empty() {
        return Err(crate::api::environments::coded(
            axum::http::StatusCode::BAD_REQUEST,
            "organization_ambiguous",
            "send org_id or organization, not both",
        ));
    }
    Ok(Some(selector))
}

fn fork_body(
    request: proto::ForkEnvironmentRequest,
) -> AppResult<crate::api::forks::ForkEnvironmentBody> {
    let project_spec = request
        .project_spec
        .into_option()
        .map(|value| {
            codewire_project_proto::from_proto(value).map_err(|error| {
                crate::api::environments::coded_owned(
                    axum::http::StatusCode::BAD_REQUEST,
                    "invalid_project_spec",
                    error.to_string(),
                )
            })
        })
        .transpose()?;
    let labels = request.labels.into_iter().collect();
    crate::api::environment_labels::validate_labels(&labels)
        .map_err(crate::api::environment_labels::label_refusal)?;
    Ok(crate::api::forks::ForkEnvironmentBody {
        source_environment_id: request.source_environment_id,
        name: request.name,
        ttl_seconds: request.ttl_seconds,
        project_spec,
        expected_profile_revision: request.expected_profile_revision,
        confirm_personal_credentials: request.confirm_personal_credentials,
        confirm_personal_secrets: request.confirm_personal_secrets,
        confirmed_with: Default::default(),
        omit_application_previews: request.omit_application_previews,
        network: (!request.network.is_empty()).then_some(request.network),
        mesh_credential: None,
        network_policy: (!request.network_policy.is_empty()).then_some(request.network_policy),
        request_id: (!request.request_id.is_empty()).then_some(request.request_id),
        idle_stop_seconds: request.idle_stop_seconds,
        idle_suspend_seconds: request.idle_suspend_seconds,
        idle_hibernate_seconds: request.idle_hibernate_seconds,
        labels,
        visibility: crate::api::environments::EnvironmentVisibility::from_create_proto(
            request.visibility,
        )?,
        region: request.region.filter(|value| !value.trim().is_empty()),
    })
}

fn source_update_body(
    request: proto::UpdateEnvironmentSourcesRequest,
) -> AppResult<UpdateEnvironmentSourcesBody> {
    Ok(UpdateEnvironmentSourcesBody {
        expected_operation_generation: request.expected_operation_generation,
        expected: source_selection(request.expected.into_option())?,
        replacement: source_selection(request.replacement.into_option())?,
        allow_restart: request.allow_restart,
        confirm_personal_credentials: request.confirm_personal_credentials,
        confirm_personal_secrets: request.confirm_personal_secrets,
        confirmed_with: Default::default(),
    })
}

fn source_selection(
    selection: Option<proto::EnvironmentSourceSelection>,
) -> AppResult<EnvironmentSourceSelection> {
    let selection = selection.ok_or_else(|| {
        AppError::BadRequest("expected and replacement source selections are required".into())
    })?;
    let spec = codewire_project_proto::from_proto(proto::ProjectSpec {
        secrets: selection.secrets,
        credentials: selection.credentials,
        ..codewire_project_proto::to_proto(codewire_project::ProjectSpec::default())
    })
    .map_err(|_| AppError::BadRequest("invalid environment source selection".into()))?;
    Ok(EnvironmentSourceSelection {
        secrets: spec.secrets,
        credentials: spec.credentials,
        profile_revision: selection.profile_revision,
    })
}

fn proto_source_selection(
    selection: EnvironmentSourceSelection,
) -> proto::EnvironmentSourceSelection {
    let spec = codewire_project_proto::to_proto(codewire_project::ProjectSpec {
        secrets: selection.secrets,
        credentials: selection.credentials,
        ..Default::default()
    });
    proto::EnvironmentSourceSelection {
        secrets: spec.secrets,
        credentials: spec.credentials,
        profile_revision: selection.profile_revision,
        ..Default::default()
    }
}

fn proto_source_update(
    update: EnvironmentSourcesUpdate,
) -> proto::UpdateEnvironmentSourcesResponse {
    proto::UpdateEnvironmentSourcesResponse {
        environment_id: update.environment_id,
        operation_generation: update.operation_generation,
        selection: Some(proto_source_selection(update.selection)).into(),
        outcome: match update.outcome {
            EnvironmentSourcesUpdateOutcome::Unchanged => {
                proto::EnvironmentSourcesUpdateOutcome::Unchanged
            }
            EnvironmentSourcesUpdateOutcome::Stored => {
                proto::EnvironmentSourcesUpdateOutcome::Stored
            }
            EnvironmentSourcesUpdateOutcome::RestartRequired => {
                proto::EnvironmentSourcesUpdateOutcome::RestartRequired
            }
        }
        .into(),
        ..Default::default()
    }
}

fn proto_prepare_event(
    event: PrepareStreamEvent,
    org_id: &str,
) -> AppResult<proto::WatchEnvironmentCreateResponse> {
    use proto::watch_environment_create_response::Event;

    let event = match event {
        PrepareStreamEvent::Progress {
            phase,
            message,
            total,
            repo,
        } => Event::Progress(Box::new(proto::PrepareProgress {
            phase,
            message,
            total: total.unwrap_or_default(),
            repo: repo.unwrap_or_default(),
            ..Default::default()
        })),
        PrepareStreamEvent::Complete(response) => {
            Event::Complete(Box::new(proto_prepare_complete(*response, org_id)?))
        }
    };
    Ok(proto::WatchEnvironmentCreateResponse {
        event: Some(event),
        ..Default::default()
    })
}

fn proto_log_event(event: LogStreamEvent) -> AppResult<proto::StreamLogsResponse> {
    use proto::stream_logs_response::Event;

    let event = match event {
        LogStreamEvent::Log(log) => Event::Log(Box::new(proto_environment_log(log)?)),
        LogStreamEvent::Heartbeat(sent_at) => Event::Heartbeat(Box::new(proto::StreamHeartbeat {
            sent_at: Some(Timestamp::from_unix(
                sent_at.unix_timestamp(),
                sent_at.nanosecond() as i32,
            ))
            .into(),
            ..Default::default()
        })),
    };
    Ok(proto::StreamLogsResponse {
        event: Some(event),
        ..Default::default()
    })
}

fn proto_environment_log(log: ApiEnvironmentLog) -> AppResult<proto::EnvironmentLog> {
    let metadata = match log.metadata {
        None => None,
        Some(metadata) if metadata.get() == "null" => None,
        Some(metadata) => Some(serde_json::from_str::<Struct>(metadata.get()).map_err(
            |error| {
                tracing::error!(%error, "environment log metadata is not a JSON object");
                AppError::InternalMsg("failed to map environment log metadata".into())
            },
        )?),
    };
    Ok(proto::EnvironmentLog {
        id: log.id,
        environment_id: log.environment_id,
        phase: log.phase,
        status: log.status,
        message: log.message,
        metadata: metadata.into(),
        created_at: Some(proto_timestamp(&log.created_at)?).into(),
        ..Default::default()
    })
}

fn proto_prepare_complete(
    response: PrepareResponse,
    org_id: &str,
) -> AppResult<proto::PrepareComplete> {
    Ok(proto::PrepareComplete {
        draft: Some(proto_create_request(response.draft, org_id)).into(),
        resolved_preset: response
            .resolved_preset
            .map(proto_preset)
            .transpose()?
            .into(),
        repo_config: response
            .repo_config
            .map(proto_repo_config)
            .transpose()?
            .into(),
        ..Default::default()
    })
}

fn proto_create_request(
    body: CreateEnvironmentBody,
    org_id: &str,
) -> proto::CreateEnvironmentRequest {
    proto::CreateEnvironmentRequest {
        org_id: org_id.to_owned(),
        preset_id: body.preset_id,
        name: body.name,
        ttl_seconds: body.ttl_seconds,
        idle_stop_seconds: body.idle_stop_seconds,
        idle_suspend_seconds: body.idle_suspend_seconds,
        idle_hibernate_seconds: body.idle_hibernate_seconds,
        isolation_tier: match body.isolation_tier.as_str() {
            "confidential" => proto::IsolationTier::Confidential,
            "" | "standard" => proto::IsolationTier::Standard,
            _ => proto::IsolationTier::Unspecified,
        }
        .into(),
        project_spec: Some(codewire_project_proto::to_proto(body.project_spec)).into(),
        expected_profile_revision: body.expected_profile_revision,
        confirm_personal_credentials: body.confirm_personal_credentials,
        confirm_personal_secrets: body.confirm_personal_secrets,
        omit_application_previews: body.omit_application_previews,
        network: body.network.unwrap_or_default(),
        network_access: proto_mesh_network_access_opt(body.network_access.as_deref())
            .unwrap_or(proto::MeshNetworkAccess::Unspecified)
            .into(),
        network_policy: body.network_policy.unwrap_or_default(),
        visibility: body.visibility.to_proto().into(),
        desktop_wallpaper: body.desktop_wallpaper.to_proto().into(),
        cache_scope: body.cache_scope,
        ..Default::default()
    }
}

fn proto_repo_config(value: RepoConfig) -> AppResult<proto::RepoConfig> {
    Ok(proto::RepoConfig {
        id: value.id,
        org_id: value.org_id,
        repo_url: value.repo_url,
        project_spec: Some(codewire_project_proto::to_proto(value.project_spec)).into(),
        created_by: value.created_by,
        updated_at: value.updated_at,
        ..Default::default()
    })
}

fn validate_pagination(page_token: &str) -> AppResult<()> {
    if page_token.is_empty() {
        Ok(())
    } else {
        Err(AppError::BadRequest("unrecognized page_token".into()))
    }
}

fn validate_additional_seconds(additional_seconds: i32) -> AppResult<()> {
    if (60..=86_400).contains(&additional_seconds) {
        Ok(())
    } else {
        Err(AppError::Validation {
            errors: vec![ValidationIssue {
                path: Cow::Borrowed("/additional_seconds"),
                message: Cow::Borrowed("must be between 60 and 86400"),
            }],
        })
    }
}

fn proto_desired_state(state: &str) -> AppResult<proto::DesiredState> {
    match state {
        "started" => Ok(proto::DesiredState::Started),
        "stopped" => Ok(proto::DesiredState::Stopped),
        "destroyed" => Ok(proto::DesiredState::Destroyed),
        "archived" => Ok(proto::DesiredState::Archived),
        "resized" => Ok(proto::DesiredState::Resized),
        unexpected => invalid_stored_value("desired environment state", unexpected),
    }
}

fn api_access_permission(permission: EnumValue<proto::AccessPermission>) -> String {
    match permission.as_known() {
        Some(proto::AccessPermission::Unspecified) => String::new(),
        Some(proto::AccessPermission::Viewer) => "viewer".into(),
        Some(proto::AccessPermission::Operator) => "operator".into(),
        Some(proto::AccessPermission::Owner) => "owner".into(),
        None => format!("unknown-enum-value-{}", permission.to_i32()),
    }
}

fn proto_access_permission(permission: &str) -> AppResult<proto::AccessPermission> {
    match permission {
        "viewer" => Ok(proto::AccessPermission::Viewer),
        "operator" => Ok(proto::AccessPermission::Operator),
        "owner" => Ok(proto::AccessPermission::Owner),
        unexpected => invalid_stored_value("environment access permission", unexpected),
    }
}

fn proto_start_outcome(outcome: StartOutcomeCore) -> proto::StartOutcome {
    match outcome {
        StartOutcomeCore::Started => proto::StartOutcome::Started,
        StartOutcomeCore::Retried => proto::StartOutcome::Retried,
    }
}

fn proto_network_state(state: Option<&str>) -> AppResult<proto::NetworkAttachmentState> {
    Ok(match state {
        None => proto::NetworkAttachmentState::Unspecified,
        Some("pending") => proto::NetworkAttachmentState::Pending,
        Some("attached") => proto::NetworkAttachmentState::Attached,
        Some("failed") => proto::NetworkAttachmentState::Failed,
        Some("revoked") => proto::NetworkAttachmentState::Revoked,
        Some(unexpected) => return invalid_stored_value("network attachment state", unexpected),
    })
}

fn proto_network_failure(failure: Option<&str>) -> AppResult<proto::NetworkAttachmentFailure> {
    Ok(match failure {
        None => proto::NetworkAttachmentFailure::Unspecified,
        Some("mesh_unreachable") => proto::NetworkAttachmentFailure::MeshUnreachable,
        Some("network_not_found") => proto::NetworkAttachmentFailure::NetworkNotFound,
        Some("not_a_member") => proto::NetworkAttachmentFailure::NotAMember,
        Some("node_name_taken") => proto::NetworkAttachmentFailure::NodeNameTaken,
        Some("refused") => proto::NetworkAttachmentFailure::Refused,
        Some(unexpected) => return invalid_stored_value("network attachment failure", unexpected),
    })
}

fn api_mesh_network_access_opt(
    value: EnumValue<proto::MeshNetworkAccess>,
) -> AppResult<Option<String>> {
    match value.as_known() {
        Some(proto::MeshNetworkAccess::Unspecified) => Ok(None),
        Some(proto::MeshNetworkAccess::Ports) => Ok(Some("ports".to_owned())),
        Some(proto::MeshNetworkAccess::Managed) => Ok(Some("managed".to_owned())),
        Some(proto::MeshNetworkAccess::Commands) => Ok(Some("commands".to_owned())),
        None => Err(AppError::BadRequest(
            "network_access must be ports, managed, or commands".into(),
        )),
    }
}

pub(super) fn proto_mesh_network_access_opt(
    access: Option<&str>,
) -> AppResult<proto::MeshNetworkAccess> {
    Ok(match access {
        None => proto::MeshNetworkAccess::Unspecified,
        Some("ports") => proto::MeshNetworkAccess::Ports,
        Some("managed") => proto::MeshNetworkAccess::Managed,
        Some("commands") => proto::MeshNetworkAccess::Commands,
        Some(unexpected) => return invalid_stored_value("mesh network access", unexpected),
    })
}

fn proto_environment_resources(resources: EnvironmentResources) -> proto::EnvironmentResources {
    proto::EnvironmentResources {
        cpu_millicores: resources.cpu_millicores,
        memory_mb: resources.memory_mb,
        disk_gb: resources.disk_gb,
        ..Default::default()
    }
}

fn api_resize_disruption_policy(
    policy: EnumValue<proto::EnvironmentResizeDisruptionPolicy>,
) -> AppResult<EnvironmentResizeDisruptionPolicy> {
    match policy.as_known() {
        None
        | Some(proto::EnvironmentResizeDisruptionPolicy::Unspecified)
        | Some(proto::EnvironmentResizeDisruptionPolicy::LiveOnly) => {
            Ok(EnvironmentResizeDisruptionPolicy::LiveOnly)
        }
        Some(proto::EnvironmentResizeDisruptionPolicy::AllowRestart) => {
            Ok(EnvironmentResizeDisruptionPolicy::AllowRestart)
        }
    }
}

fn proto_resize_disruption_policy(
    policy: EnvironmentResizeDisruptionPolicy,
) -> proto::EnvironmentResizeDisruptionPolicy {
    match policy {
        EnvironmentResizeDisruptionPolicy::LiveOnly => {
            proto::EnvironmentResizeDisruptionPolicy::LiveOnly
        }
        EnvironmentResizeDisruptionPolicy::AllowRestart => {
            proto::EnvironmentResizeDisruptionPolicy::AllowRestart
        }
    }
}

fn proto_resize_execution_mode(
    mode: EnvironmentResizeExecutionMode,
) -> proto::EnvironmentResizeExecutionMode {
    match mode {
        EnvironmentResizeExecutionMode::Noop => proto::EnvironmentResizeExecutionMode::Noop,
        EnvironmentResizeExecutionMode::ApplyOnStart => {
            proto::EnvironmentResizeExecutionMode::ApplyOnStart
        }
        EnvironmentResizeExecutionMode::InPlace => proto::EnvironmentResizeExecutionMode::InPlace,
        EnvironmentResizeExecutionMode::Restart => proto::EnvironmentResizeExecutionMode::Restart,
    }
}

fn proto_environment_resize_plan(plan: EnvironmentResizePlan) -> proto::EnvironmentResizePlan {
    proto::EnvironmentResizePlan {
        previous_resources: Some(proto_environment_resources(plan.previous_resources)).into(),
        desired_resources: Some(proto_environment_resources(plan.desired_resources)).into(),
        execution_mode: proto_resize_execution_mode(plan.execution_mode).into(),
        active_session_count: plan.active_session_count,
        active_sessions_will_be_terminated: plan.active_sessions_will_be_terminated,
        reason: plan.reason,
        warnings: plan.warnings,
        ..Default::default()
    }
}

fn proto_environment_resize_operation(
    operation: EnvironmentResizeOperation,
) -> AppResult<proto::EnvironmentResizeOperation> {
    let state = match operation.state.as_str() {
        "pending" => proto::EnvironmentResizeOperationState::Pending,
        "applying" => proto::EnvironmentResizeOperationState::Applying,
        "restarting" => proto::EnvironmentResizeOperationState::Restarting,
        "completed" => proto::EnvironmentResizeOperationState::Completed,
        "failed" => proto::EnvironmentResizeOperationState::Failed,
        unexpected => {
            return invalid_stored_value("environment resize operation state", unexpected);
        }
    };
    Ok(proto::EnvironmentResizeOperation {
        id: operation.id,
        environment_id: operation.environment_id,
        request_id: operation.request_id,
        previous_resources: Some(proto_environment_resources(operation.previous_resources)).into(),
        desired_resources: Some(proto_environment_resources(operation.desired_resources)).into(),
        last_applied_resources: Some(proto_environment_resources(
            operation.last_applied_resources,
        ))
        .into(),
        state: state.into(),
        failure: operation
            .failure
            .map(|failure| proto::EnvironmentResizeFailure {
                code: failure.code,
                message: failure.message,
                ..Default::default()
            })
            .into(),
        created_at: Some(proto_naive_timestamp(operation.created_at)).into(),
        updated_at: Some(proto_naive_timestamp(operation.updated_at)).into(),
        completed_at: operation.completed_at.map(proto_naive_timestamp).into(),
        disruption_policy: proto_resize_disruption_policy(operation.disruption_policy).into(),
        planned_mode: proto_resize_execution_mode(operation.planned_mode).into(),
        applied_mode: operation
            .applied_mode
            .map(proto_resize_execution_mode)
            .unwrap_or(proto::EnvironmentResizeExecutionMode::Unspecified)
            .into(),
        pod_replaced: operation.pod_replaced,
        ..Default::default()
    })
}

fn proto_port(port: EnvironmentPort) -> AppResult<proto::Port> {
    Ok(proto::Port {
        id: port.id,
        environment_id: port.environment_id,
        port: port.port,
        label: port.label,
        access: match port.access.as_str() {
            "public" => proto::PortAccess::Public,
            "org_members" => proto::PortAccess::OrgMembers,
            "creator" => proto::PortAccess::Creator,
            unexpected => return invalid_stored_value("port access", unexpected),
        }
        .into(),
        preview_url: (!port.preview_url.is_empty()).then_some(port.preview_url),
        created_at: Some(proto_timestamp(&port.created_at)?).into(),
        ..Default::default()
    })
}

fn proto_access_grant(grant: AccessGrant) -> AppResult<proto::AccessGrant> {
    Ok(proto::AccessGrant {
        id: grant.id,
        environment_id: grant.environment_id,
        user_id: grant.user_id,
        permission: proto_access_permission(&grant.permission)?.into(),
        granted_by: grant.granted_by,
        created_at: Some(proto_postgres_timestamp(&grant.created_at)?).into(),
        ..Default::default()
    })
}

fn proto_timestamp(value: &str) -> AppResult<Timestamp> {
    let value =
        codewire_orchestration_core::time_util::parse_rfc3339_utc(value).map_err(|error| {
            tracing::error!(%error, timestamp = value, "environment timestamp invalid");
            AppError::InternalMsg("failed to map environment timestamp".into())
        })?;
    Ok(Timestamp::from_unix(
        value.unix_timestamp(),
        value.nanosecond() as i32,
    ))
}

fn proto_postgres_timestamp(value: &str) -> AppResult<Timestamp> {
    let value = codewire_orchestration_core::time_util::parse_primitive_iso_or_space(value)
        .map_err(|error| {
            tracing::error!(%error, timestamp = value, "environment access timestamp invalid");
            AppError::InternalMsg("failed to map environment access timestamp".into())
        })?;
    let value = value.assume_utc();
    Ok(Timestamp::from_unix(
        value.unix_timestamp(),
        value.nanosecond() as i32,
    ))
}

fn proto_naive_timestamp(value: PrimitiveDateTime) -> Timestamp {
    let value = value.assume_utc();
    Timestamp::from_unix(value.unix_timestamp(), value.nanosecond() as i32)
}

fn optional_timestamp(
    value: Option<String>,
) -> AppResult<buffa::MessageField<Timestamp, buffa::Inline<Timestamp>>> {
    Ok(value.as_deref().map(proto_timestamp).transpose()?.into())
}

fn invalid_stored_value<T>(field: &'static str, value: &str) -> AppResult<T> {
    tracing::error!(field, value, "stored environment value is invalid");
    Err(AppError::InternalMsg(
        format!("failed to map {field}").into(),
    ))
}

fn create_environment_rpc_error(
    error: &AppError,
    ctx: &RequestContext,
    org_id: Option<&str>,
    user_id: Option<&str>,
) -> connectrpc::ConnectError {
    let req_id = request_id(ctx);
    let rendered = render_environment_connect_error(error, req_id);
    let reason = crate::start_metrics::app_error_reason(error);
    let synthetic = is_synthetic(ctx);
    crate::start_metrics::record_create_failure(rendered.code, reason, synthetic);
    let span = tracing::Span::current();
    if let Some(org_id) = org_id {
        span.record("org_id", org_id);
    }
    if let Some(user_id) = user_id {
        span.record("user_id", user_id);
    }
    tracing::warn!(
        org_id = org_id.unwrap_or_default(),
        user_id = user_id.unwrap_or_default(),
        code = rendered.code.as_str(),
        reason,
        synthetic,
        request_id = req_id.unwrap_or_default(),
        "create_environment_rpc failed"
    );
    wire_error(&rendered)
}

fn environment_rpc_error(error: &AppError, ctx: &RequestContext) -> connectrpc::ConnectError {
    environment_connect_error(error, request_id(ctx))
}

fn request_id(ctx: &RequestContext) -> Option<&str> {
    ctx.headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
}

fn environment_connect_error(
    error: &AppError,
    request_id: Option<&str>,
) -> connectrpc::ConnectError {
    wire_error(&render_environment_connect_error(error, request_id))
}

fn render_environment_connect_error(
    error: &AppError,
    request_id: Option<&str>,
) -> RenderedConnectError {
    let rendered = RenderedConnectError::from_app_error(error, request_id);
    if matches!(
        error,
        AppError::Coded {
            code: "rate_limited",
            ..
        }
    ) {
        rendered.with_retry_delay(StdDuration::from_secs(60))
    } else {
        rendered
    }
}

mod poll_interval;
use poll_interval::environment_poll_interval;
mod state;
use state::{api_environment_state, proto_environment_state};
mod wire;
use wire::{labels_from_view, proto_environment};
#[cfg(test)]
mod tests;
