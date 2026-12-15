//! EU -> Execution-Cell mTLS Connect-RPC lifecycle command dispatch (#7669).
//!
//! When the EU primary control plane accepts a lifecycle command for an
//! environment whose `cell_id != local_cell_id` (for example `us-1`), EU
//! persists the canonical row in EU `codewire-db` and dispatches the workflow
//! trigger over mutual TLS via
//! [`codewire_proto::codewire::internal::v1::CellDispatchService`] to the
//! target execution cell's internal dispatch listener. The execution cell
//! verifies the EU primary's client certificate via [`CellIdentityAuthorizer`]
//! and triggers the workflow on its **local** Temporal server.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::ConnectInfo;
use codewire_proto::codewire::internal::v1::{
    CellDispatchService, CellDispatchServiceClient,
    DispatchEnvironmentCommandRequest as ProtoDispatchRequest,
    DispatchEnvironmentCommandResponse as ProtoDispatchResponse,
};
use codewire_tls::{ConnectOriginTransport, TlsPeer};
use connectrpc::client::ClientConfig;
use connectrpc::{ConnectError, ErrorCode, RequestContext, ServiceRequest, ServiceResult};

use super::config::RemoteCellDispatchConfig;
use super::identity::CellIdentityAuthorizer;
use super::{CellControlError, CellId};

/// Client abstraction used by EU primary to dispatch commands to remote cells.
#[async_trait]
pub trait CellDispatcher: Send + Sync {
    async fn dispatch_environment_command(
        &self,
        target_cell: &CellId,
        environment_id: &str,
        action: &str,
    ) -> Result<(), CellControlError>;
}

/// Execution-cell local command executor invoked by [`cell_dispatch_app`] after
/// mTLS client authentication succeeds. Backed in production by local Temporal.
#[async_trait]
pub trait CellCommandExecutor: Send + Sync {
    async fn trigger_environment(
        &self,
        environment_id: &str,
        action: &str,
    ) -> Result<(), CellControlError>;
}

struct CellDispatchConnectService {
    cell_id: CellId,
    authorizer: Arc<CellIdentityAuthorizer>,
    executor: Arc<dyn CellCommandExecutor>,
}

/// Builds a Connect router serving `codewire.internal.v1.CellDispatchService`.
///
/// Must be served on [`codewire_tls::PeerTlsListener`] using
/// `into_make_service_with_connect_info::<TlsPeer>()`.
pub fn cell_dispatch_router(
    cell_id: CellId,
    authorizer: Arc<CellIdentityAuthorizer>,
    executor: Arc<dyn CellCommandExecutor>,
) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(CellDispatchConnectService {
        cell_id,
        authorizer,
        executor,
    }))
}

/// Builds an Axum application serving only `CellDispatchService`.
///
/// Serve this app on [`codewire_tls::PeerTlsListener`] using
/// `app.into_make_service_with_connect_info::<TlsPeer>()`.
pub fn cell_dispatch_app(
    cell_id: CellId,
    authorizer: Arc<CellIdentityAuthorizer>,
    executor: Arc<dyn CellCommandExecutor>,
) -> axum::Router {
    cell_dispatch_router(cell_id, authorizer, executor).into_axum_router()
}

fn to_connect_error(error: CellControlError) -> ConnectError {
    match error {
        CellControlError::Unauthenticated => {
            ConnectError::unauthenticated("caller is not authenticated")
        }
        CellControlError::PermissionDenied => {
            ConnectError::permission_denied("caller is not authorized to dispatch to this cell")
        }
        CellControlError::NotFound => ConnectError::not_found("resource not found"),
        CellControlError::InvalidArgument(msg) => ConnectError::invalid_argument(msg),
        CellControlError::Unavailable(msg) | CellControlError::Transport(msg) => {
            ConnectError::unavailable(msg)
        }
        CellControlError::Internal(msg) => {
            tracing::error!(error = %msg, "cell-dispatch internal error");
            ConnectError::internal("internal cell dispatch error")
        }
    }
}

fn from_connect_error(error: ConnectError) -> CellControlError {
    let message = error
        .message
        .as_deref()
        .unwrap_or("cell-dispatch call failed")
        .to_owned();
    match error.code {
        ErrorCode::Unauthenticated => CellControlError::Unauthenticated,
        ErrorCode::PermissionDenied => CellControlError::PermissionDenied,
        ErrorCode::NotFound => CellControlError::NotFound,
        ErrorCode::InvalidArgument => CellControlError::InvalidArgument(message),
        ErrorCode::Unavailable | ErrorCode::DeadlineExceeded | ErrorCode::Canceled => {
            CellControlError::Unavailable(message)
        }
        ErrorCode::Internal => CellControlError::Internal(message),
        _ => CellControlError::Transport(message),
    }
}

#[allow(refining_impl_trait)]
impl CellDispatchService for CellDispatchConnectService {
    async fn dispatch_environment_command(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ProtoDispatchRequest>,
    ) -> ServiceResult<ProtoDispatchResponse> {
        let ConnectInfo(peer) = ctx
            .extensions()
            .get::<ConnectInfo<TlsPeer>>()
            .ok_or_else(|| ConnectError::unauthenticated("mTLS client identity is required"))?;
        self.authorizer
            .resolve_peer(peer)
            .map_err(to_connect_error)?;

        let req = request.to_owned_message();
        let env_id = req.environment_id.trim();
        let action = req.action.trim();
        if env_id.is_empty() || action.is_empty() {
            return Err(ConnectError::invalid_argument(
                "environment_id and action must not be empty",
            ));
        }

        self.executor
            .trigger_environment(env_id, action)
            .await
            .map_err(to_connect_error)?;

        Ok(ProtoDispatchResponse {
            accepted: true,
            cell_id: self.cell_id.as_str().to_owned(),
            ..Default::default()
        }
        .into())
    }
}

/// Concrete mTLS Connect-RPC dispatcher mapping each remote [`CellId`] to its
/// verified [`CellDispatchServiceClient`].
#[derive(Clone)]
pub struct MtlsCellDispatcher {
    cells: BTreeMap<CellId, CellDispatchServiceClient<ConnectOriginTransport>>,
}

impl std::fmt::Debug for MtlsCellDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<&str> = self.cells.keys().map(CellId::as_str).collect();
        f.debug_struct("MtlsCellDispatcher")
            .field("cells", &keys)
            .finish()
    }
}

impl MtlsCellDispatcher {
    /// Constructs a dispatcher from validated [`RemoteCellDispatchConfig`] entries.
    pub fn from_configs(
        configs: &BTreeMap<CellId, RemoteCellDispatchConfig>,
    ) -> Result<Self, CellControlError> {
        let mut cells = BTreeMap::new();
        for (cell_id, cfg) in configs {
            let transport = ConnectOriginTransport::for_origin(&cfg.origin, &cfg.ca_roots)
                .and_then(|t| t.with_client_identity(&cfg.client_cert, &cfg.client_key))
                .map_err(|error| {
                    CellControlError::InvalidArgument(format!(
                        "invalid cell-dispatch mTLS config for cell '{}': {error}",
                        cell_id.as_str()
                    ))
                })?;
            let uri: axum::http::Uri = cfg.origin.parse().map_err(|_| {
                CellControlError::InvalidArgument(format!(
                    "invalid cell-dispatch origin URI for cell '{}'",
                    cell_id.as_str()
                ))
            })?;
            let config = ClientConfig::new(uri).with_default_timeout(cfg.timeout);
            cells.insert(
                cell_id.clone(),
                CellDispatchServiceClient::new(transport, config),
            );
        }
        Ok(Self { cells })
    }

    /// Constructs a dispatcher with a pre-built transport for one cell (used in tests).
    pub fn from_single_transport(
        cell_id: CellId,
        origin: &str,
        transport: ConnectOriginTransport,
        timeout: Duration,
    ) -> Self {
        let uri: axum::http::Uri = origin.parse().expect("valid cell-dispatch test origin URI");
        let config = ClientConfig::new(uri).with_default_timeout(timeout);
        let mut cells = BTreeMap::new();
        cells.insert(cell_id, CellDispatchServiceClient::new(transport, config));
        Self { cells }
    }
}

#[async_trait]
impl CellDispatcher for MtlsCellDispatcher {
    async fn dispatch_environment_command(
        &self,
        target_cell: &CellId,
        environment_id: &str,
        action: &str,
    ) -> Result<(), CellControlError> {
        let Some(client) = self.cells.get(target_cell) else {
            return Err(CellControlError::Unavailable(format!(
                "remote execution cell '{}' is not configured for dispatch",
                target_cell.as_str()
            )));
        };

        let request = ProtoDispatchRequest {
            environment_id: environment_id.to_owned(),
            action: action.to_owned(),
            ..Default::default()
        };
        let _response = client
            .dispatch_environment_command(request)
            .await
            .map_err(from_connect_error)?
            .into_owned();
        Ok(())
    }
}
