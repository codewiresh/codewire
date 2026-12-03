//! Connect-RPC adapter for `TailscaleConnectionService` (#5741).

use std::sync::Arc;

use buffa_types::Timestamp;
use chrono::{DateTime, Utc};
use codewire_proto::codewire::v1::{
    CreateEnvironmentTailscaleSelection, CreateTailscaleConnectionRequest,
    CreateTailscaleConnectionResponse, DeleteTailscaleConnectionRequest,
    DeleteTailscaleConnectionResponse, EnvironmentTailscaleStatus, ListTailscaleConnectionsRequest,
    ListTailscaleConnectionsResponse, TailscaleAuthMode as ProtoAuthMode,
    TailscaleConnection as ProtoConnection, TailscaleConnectionService,
    TailscaleDesiredState as ProtoDesiredState, TailscaleProvider as ProtoProvider,
    TailscaleRuntimeStatus as ProtoRuntimeStatus,
    UpdateEnvironmentTailscaleAction as ProtoUpdateAction, UpdateEnvironmentTailscaleRequest,
    UpdateEnvironmentTailscaleResponse,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use codewire_server_core::{AppError, AppResult, ValidationIssue};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};

use crate::api::ApiState;
use crate::api::tailscale_connections::{
    CreateEnvironmentTailscaleInput, CreateTailscaleConnectionInput, EnvironmentTailscaleView,
    TailscaleAuthMode, TailscaleConnectionView, TailscaleDesiredState, TailscaleOidcInfo,
    TailscaleProvider, TailscaleRuntimeStatus, UpdateEnvironmentTailscaleInput, create_connection,
    delete_connection, list_connections, update_environment_tailscale,
};
use crate::identity::audience::AudienceDenylist;

pub fn router(
    state: ApiState,
    denylist: AudienceDenylist,
    oidc_info: TailscaleOidcInfo,
) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(TailscaleConnectionConnectService {
        state,
        denylist,
        oidc_info,
    }))
}

struct TailscaleConnectionConnectService {
    state: ApiState,
    denylist: AudienceDenylist,
    oidc_info: TailscaleOidcInfo,
}

#[allow(refining_impl_trait)]
impl TailscaleConnectionService for TailscaleConnectionConnectService {
    async fn create_tailscale_connection(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreateTailscaleConnectionRequest>,
    ) -> ServiceResult<CreateTailscaleConnectionResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let created = async {
            let provider = parse_provider(request.provider.as_known())?;
            let auth_mode = parse_auth_mode(request.auth_mode.as_known())?;
            create_connection(
                &self.state.pool,
                &self.denylist,
                &user,
                &request.org_id,
                CreateTailscaleConnectionInput {
                    name: request.name,
                    provider,
                    control_url: non_empty(request.control_url),
                    auth_mode,
                    client_id: non_empty(request.client_id),
                    audience: non_empty(request.audience),
                    tag: non_empty(request.tag),
                    required_group: non_empty(request.required_group),
                    accept_routes: request.accept_routes,
                },
            )
            .await
        }
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(CreateTailscaleConnectionResponse {
            connection: Some(proto_connection(created)).into(),
            ..Default::default()
        })
    }

    async fn list_tailscale_connections(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListTailscaleConnectionsRequest>,
    ) -> ServiceResult<ListTailscaleConnectionsResponse> {
        let user = auth_user(&ctx)?.clone();
        let org_id = request.view().org_id.to_owned();
        let connections = list_connections(&self.state.pool, &user, &org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListTailscaleConnectionsResponse {
            connections: connections.into_iter().map(proto_connection).collect(),
            oidc_issuer_url: self.oidc_info.org_issuer_url(&org_id),
            oidc_subject_pattern: self.oidc_info.org_subject_pattern(&org_id),
            sandbox_identity_enabled: self.oidc_info.enabled,
            ..Default::default()
        })
    }

    async fn delete_tailscale_connection(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteTailscaleConnectionRequest>,
    ) -> ServiceResult<DeleteTailscaleConnectionResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        delete_connection(
            &self.state.pool,
            &user,
            request.org_id,
            request.connection_id,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(DeleteTailscaleConnectionResponse::default())
    }

    async fn update_environment_tailscale(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateEnvironmentTailscaleRequest>,
    ) -> ServiceResult<UpdateEnvironmentTailscaleResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let environment_id = request.environment_id.clone();
        let updated = async {
            let input = parse_update_action(
                request.action.as_known(),
                request.connection_id,
                request.control_url,
                request.accept_routes,
            )?;
            update_environment_tailscale(
                &self.state.pool,
                &user,
                &request.org_id,
                &environment_id,
                input,
            )
            .await
        }
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;

        spawn_access_refresh(&self.state, &environment_id);

        connectrpc::Response::ok(UpdateEnvironmentTailscaleResponse {
            tailscale: Some(proto_environment_tailscale(updated)).into(),
            ..Default::default()
        })
    }
}

fn spawn_access_refresh(state: &ApiState, environment_id: &str) {
    let pool = state.pool.clone();
    let runtime = state.runtime.clone();
    let session_secret = state.session_secret.clone();
    let endpoints = state.environment_daemon_endpoints.clone();
    let environment_id = environment_id.to_owned();
    tokio::spawn(async move {
        crate::api::environment_daemon::push_environment_access_refresh(
            &pool,
            runtime.as_deref(),
            &session_secret,
            Some(&endpoints),
            &environment_id,
        )
        .await;
    });
}

pub(crate) fn parse_create_selection(
    selection: &CreateEnvironmentTailscaleSelection,
) -> AppResult<Option<CreateEnvironmentTailscaleInput>> {
    let connection_id = selection.connection_id.trim();
    if !connection_id.is_empty() {
        return Ok(Some(CreateEnvironmentTailscaleInput::Connection {
            connection_id: connection_id.to_owned(),
        }));
    }
    if selection.interactive {
        return Ok(Some(CreateEnvironmentTailscaleInput::Interactive {
            control_url: non_empty(selection.control_url.clone()),
            accept_routes: selection.accept_routes,
        }));
    }
    Ok(None)
}

pub(crate) fn proto_environment_tailscale(
    view: EnvironmentTailscaleView,
) -> EnvironmentTailscaleStatus {
    EnvironmentTailscaleStatus {
        enabled: true,
        connection_id: view.connection_id.unwrap_or_default(),
        connection_name: view.connection_name.unwrap_or_default(),
        provider: proto_provider(view.provider).into(),
        control_url: view.control_url.unwrap_or_default(),
        auth_mode: proto_auth_mode(view.auth_mode).into(),
        client_id: view.client_id.unwrap_or_default(),
        tag: view.tag.unwrap_or_default(),
        accept_routes: view.accept_routes,
        desired_state: proto_desired_state(view.desired_state).into(),
        status: proto_runtime_status(view.status).into(),
        tailnet_name: view.tailnet_name.unwrap_or_default(),
        tailscale_ip: view.tailscale_ip.unwrap_or_default(),
        magic_dns: view.magic_dns.unwrap_or_default(),
        auth_url: view.auth_url.unwrap_or_default(),
        transport: view.transport.unwrap_or_default(),
        error_code: view.error_code.unwrap_or_default(),
        error_message: view.error_message.unwrap_or_default(),
        updated_at: Some(timestamp(view.updated_at)).into(),
        ..Default::default()
    }
}

fn proto_connection(view: TailscaleConnectionView) -> ProtoConnection {
    ProtoConnection {
        id: view.id,
        org_id: view.org_id,
        name: view.name,
        provider: proto_provider(view.provider).into(),
        control_url: view.control_url.unwrap_or_default(),
        auth_mode: proto_auth_mode(view.auth_mode).into(),
        client_id: view.client_id.unwrap_or_default(),
        audience: view.audience.unwrap_or_default(),
        tag: view.tag.unwrap_or_default(),
        required_group: view.required_group.unwrap_or_default(),
        accept_routes: view.accept_routes,
        environments_using: view.environments_using,
        created_at: Some(timestamp(view.created_at)).into(),
        created_by: view.created_by.unwrap_or_default(),
        ..Default::default()
    }
}

fn proto_provider(provider: TailscaleProvider) -> ProtoProvider {
    match provider {
        TailscaleProvider::Tailscale => ProtoProvider::Tailscale,
        TailscaleProvider::Headscale => ProtoProvider::Headscale,
    }
}

fn proto_auth_mode(mode: TailscaleAuthMode) -> ProtoAuthMode {
    match mode {
        TailscaleAuthMode::OidcWif => ProtoAuthMode::OidcWif,
        TailscaleAuthMode::Interactive => ProtoAuthMode::Interactive,
    }
}

fn proto_desired_state(state: TailscaleDesiredState) -> ProtoDesiredState {
    match state {
        TailscaleDesiredState::Connected => ProtoDesiredState::Connected,
        TailscaleDesiredState::Disconnected => ProtoDesiredState::Disconnected,
    }
}

fn proto_runtime_status(status: TailscaleRuntimeStatus) -> ProtoRuntimeStatus {
    match status {
        TailscaleRuntimeStatus::Disconnected => ProtoRuntimeStatus::Disconnected,
        TailscaleRuntimeStatus::Starting => ProtoRuntimeStatus::Starting,
        TailscaleRuntimeStatus::Connected => ProtoRuntimeStatus::Connected,
        TailscaleRuntimeStatus::NeedsLogin => ProtoRuntimeStatus::NeedsLogin,
        TailscaleRuntimeStatus::NeedsApproval => ProtoRuntimeStatus::NeedsApproval,
        TailscaleRuntimeStatus::Error => ProtoRuntimeStatus::Error,
    }
}

fn parse_provider(value: Option<ProtoProvider>) -> AppResult<TailscaleProvider> {
    match value {
        Some(ProtoProvider::Tailscale) => Ok(TailscaleProvider::Tailscale),
        Some(ProtoProvider::Headscale) => Ok(TailscaleProvider::Headscale),
        _ => Err(validation("/provider", "must be tailscale or headscale")),
    }
}

fn parse_auth_mode(value: Option<ProtoAuthMode>) -> AppResult<TailscaleAuthMode> {
    match value {
        Some(ProtoAuthMode::OidcWif) => Ok(TailscaleAuthMode::OidcWif),
        Some(ProtoAuthMode::Interactive) => Ok(TailscaleAuthMode::Interactive),
        _ => Err(validation("/auth_mode", "must be oidc_wif or interactive")),
    }
}

fn parse_update_action(
    action: Option<ProtoUpdateAction>,
    connection_id: String,
    control_url: String,
    accept_routes: bool,
) -> AppResult<UpdateEnvironmentTailscaleInput> {
    match action {
        Some(ProtoUpdateAction::ConnectConnection) => {
            let id = connection_id.trim().to_owned();
            if id.is_empty() {
                return Err(validation("/connection_id", "is required"));
            }
            Ok(UpdateEnvironmentTailscaleInput::ConnectConnection { connection_id: id })
        }
        Some(ProtoUpdateAction::StartInteractive) => {
            Ok(UpdateEnvironmentTailscaleInput::StartInteractive {
                control_url: non_empty(control_url),
                accept_routes,
            })
        }
        Some(ProtoUpdateAction::Reauthenticate) => {
            Ok(UpdateEnvironmentTailscaleInput::Reauthenticate)
        }
        Some(ProtoUpdateAction::Disconnect) => Ok(UpdateEnvironmentTailscaleInput::Disconnect),
        _ => Err(validation(
            "/action",
            "must be connect_connection, start_interactive, reauthenticate, or disconnect",
        )),
    }
}

fn non_empty(value: String) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn validation(path: &'static str, message: &'static str) -> AppError {
    AppError::Validation {
        errors: vec![ValidationIssue {
            path: path.into(),
            message: message.into(),
        }],
    }
}

fn timestamp(at: DateTime<Utc>) -> Timestamp {
    Timestamp {
        seconds: at.timestamp(),
        nanos: i32::try_from(at.timestamp_subsec_nanos()).unwrap_or(0),
        ..Default::default()
    }
}
