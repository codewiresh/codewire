//! Worker-safe private environment-daemon RPC transport, endpoint resolution,
//! status/session/activity/suspend/hibernate/app-port calls.
//!
//! API-layer authenticated handlers live in `api::environment_daemon` and
//! re-export these primitives.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use codewire_daemon_proto::daemon::v1;
use codewire_daemon_proto::{
    DAEMON_AUTH_TOKEN_HEADER, DAEMON_CAPABILITY_ATTACH, DAEMON_CAPABILITY_FILES,
    DAEMON_CAPABILITY_HEALTH, DAEMON_CAPABILITY_SESSIONS, DAEMON_PROTOCOL_VERSION,
};
use codewire_server_core::{AppError, AppResult};
use sqlx::PgPool;
use tonic::Request;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};

use crate::runtime::RuntimeDriver;
use crate::sandbox::template::{WORKSPACE_DAEMON_PORT, workspace_daemon_service_name};
use crate::worker::workspace_binding::{DaemonNotBound, environment_daemon_credential};

mod activity;
mod app_ports;
mod hibernate;
mod suspend;

pub use activity::{DaemonActivity, environment_daemon_activity_for_worker};
pub use app_ports::{push_environment_access_refresh, push_environment_app_ports, send_app_ports};
pub use hibernate::{DaemonHibernate, environment_daemon_hibernate_for_worker};
pub use suspend::{
    DaemonSuspend, environment_daemon_suspend_for_worker, environment_daemon_wake_for_worker,
};

pub const DAEMON_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const DAEMON_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
// Projection authorization already expires after 30 seconds. Launch/Restart
// must allow that bounded rendezvous plus cleanup; a connect-sized unary
// deadline otherwise cancels valid work while its durable record is Starting.
// This stays below the existing 60-second runtime-dispatch owner. Control RPCs
// and TCP connection establishment retain their five-second bounds.
pub const DAEMON_LAUNCH_TIMEOUT: Duration = Duration::from_secs(40);

#[derive(Clone, Copy)]
pub enum DaemonRequestBudget {
    Control,
    Launch,
    /// A preview's forwarded connection (#4357): it lasts as long as the
    /// browser's, so only connecting is bounded.
    Stream,
}

impl DaemonRequestBudget {
    pub fn timeout(self) -> Option<Duration> {
        match self {
            Self::Control => Some(DAEMON_CONTROL_TIMEOUT),
            Self::Launch => Some(DAEMON_LAUNCH_TIMEOUT),
            Self::Stream => None,
        }
    }
}

const MAXIMUM_TEST_ENDPOINT_CONFIG_BYTES: usize = 16 * 1024;
const MAXIMUM_TEST_ENDPOINTS: usize = 64;

pub const TEST_DAEMON_ENDPOINTS_ENV: &str = "CODEWIRE_TEST_ENVIRONMENT_DAEMON_ENDPOINTS_JSON";

/// Loopback-only endpoint injection for the checked-in external wire fixture.
/// Production and ordinary development always resolve the environment's
/// cluster-local daemon Service.
#[derive(Clone, Debug, Default)]
pub struct EnvironmentDaemonEndpointOverrides {
    endpoints: Arc<BTreeMap<String, String>>,
}

impl EnvironmentDaemonEndpointOverrides {
    pub fn from_testing_config(
        testing_surface_enabled: bool,
        encoded: Option<&str>,
    ) -> anyhow::Result<Self> {
        let Some(encoded) = encoded else {
            return Ok(Self::default());
        };
        if !testing_surface_enabled {
            anyhow::bail!("{TEST_DAEMON_ENDPOINTS_ENV} requires CONNECT_TESTING_SURFACE=1");
        }
        if encoded.is_empty() || encoded.len() > MAXIMUM_TEST_ENDPOINT_CONFIG_BYTES {
            anyhow::bail!("invalid {TEST_DAEMON_ENDPOINTS_ENV}");
        }
        let configured: BTreeMap<String, String> = serde_json::from_str(encoded)
            .map_err(|_| anyhow::anyhow!("invalid {TEST_DAEMON_ENDPOINTS_ENV}"))?;
        if configured.is_empty() || configured.len() > MAXIMUM_TEST_ENDPOINTS {
            anyhow::bail!("invalid {TEST_DAEMON_ENDPOINTS_ENV}");
        }

        let mut endpoints = BTreeMap::new();
        for (environment_id, endpoint) in configured {
            if environment_id.is_empty()
                || environment_id.len() > 128
                || !environment_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                anyhow::bail!("invalid {TEST_DAEMON_ENDPOINTS_ENV}");
            }
            let url = url::Url::parse(&endpoint)
                .map_err(|_| anyhow::anyhow!("invalid {TEST_DAEMON_ENDPOINTS_ENV}"))?;
            let port = url
                .port()
                .filter(|port| *port != 0)
                .ok_or_else(|| anyhow::anyhow!("invalid {TEST_DAEMON_ENDPOINTS_ENV}"))?;
            if endpoint.trim() != endpoint
                || url.scheme() != "http"
                || url.host_str() != Some("127.0.0.1")
                || !url.username().is_empty()
                || url.password().is_some()
                || url.path() != "/"
                || url.query().is_some()
                || url.fragment().is_some()
            {
                anyhow::bail!("invalid {TEST_DAEMON_ENDPOINTS_ENV}");
            }
            endpoints.insert(environment_id, format!("http://127.0.0.1:{port}"));
        }
        Ok(Self {
            endpoints: Arc::new(endpoints),
        })
    }

    pub fn endpoint(&self, namespace: &str, environment_id: &str) -> String {
        self.endpoints
            .get(environment_id)
            .cloned()
            .unwrap_or_else(|| cluster_daemon_endpoint(namespace, environment_id))
    }

    /// Resolves the daemon endpoint for a live-verified sandbox Pod IP, keeping
    /// explicit testing overrides first and falling back to the cluster Service
    /// when no valid Pod IP is available.
    pub fn endpoint_for_pod(
        &self,
        namespace: &str,
        environment_id: &str,
        pod_ip: Option<&str>,
    ) -> String {
        if let Some(override_endpoint) = self.endpoints.get(environment_id) {
            return override_endpoint.clone();
        }
        pod_ip
            .and_then(pod_daemon_endpoint)
            .unwrap_or_else(|| cluster_daemon_endpoint(namespace, environment_id))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentDaemonDiagnostic {
    pub name: String,
    pub healthy: bool,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentDaemonStatus {
    pub state: v1::DaemonState,
    pub protocol_version: u32,
    pub minimum_protocol_version: u32,
    pub daemon_version: String,
    pub capabilities: Vec<String>,
    pub message: String,
    pub diagnostics: Vec<EnvironmentDaemonDiagnostic>,
    pub pod_name: String,
}

/// Worker-only daemon status: what `GetEnvironmentDaemonStatus` reports, read
/// by setup in-cluster (#3684) so `cw create` needn't ask again after setup.
/// The caller owns durable environment activity authority, as for
/// [`list_environment_daemon_sessions_for_worker`].
/// As `GetEnvironmentDaemonStatus` for a worker, dialing `pod_ip` directly
/// when the caller just bound and proved that exact Pod (#6790), avoiding a
/// ClusterIP propagation wait on a freshly created Service.
pub async fn environment_daemon_status_for_worker_at_pod_ip(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    namespace: &str,
    environment_id: &str,
    pod_ip: Option<&str>,
) -> AppResult<EnvironmentDaemonStatus> {
    let endpoint = pod_ip
        .and_then(pod_daemon_endpoint)
        .unwrap_or_else(|| cluster_daemon_endpoint(namespace, environment_id));
    let (channel, token) = daemon_channel_for_endpoint(
        pool,
        runtime,
        session_secret,
        environment_id,
        endpoint,
        DaemonRequestBudget::Control,
    )
    .await?;
    query_daemon(channel, token, "").await
}

/// The CLI's name for a daemon state, as `cw` renders the public
/// `EnvironmentDaemonState`. Setup's `daemon_ready` row carries it.
pub fn daemon_state_token(state: v1::DaemonState) -> &'static str {
    match state {
        v1::DaemonState::Unspecified => "unspecified",
        v1::DaemonState::Unsupported => "unsupported",
        v1::DaemonState::Starting => "starting",
        v1::DaemonState::Ready => "ready",
        v1::DaemonState::Unhealthy => "unhealthy",
        v1::DaemonState::UpgradeRequired => "upgrade_required",
    }
}

/// Worker-only daemon session path. The caller already owns durable
/// environment activity authority, so this resolves the same private daemon
/// service without manufacturing a public user identity.
pub async fn list_environment_daemon_sessions_for_worker(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    namespace: &str,
    environment_id: &str,
) -> AppResult<Vec<v1::SessionRecord>> {
    let (channel, token) =
        daemon_channel_for_runtime(pool, runtime, session_secret, namespace, environment_id)
            .await?;
    let mut client = v1::daemon_service_client::DaemonServiceClient::new(channel);
    require_ready_daemon(&mut client, &token, &[DAEMON_CAPABILITY_SESSIONS]).await?;
    Ok(client
        .list_sessions(authorize(v1::ListSessionsRequest {}, &token)?)
        .await
        .map_err(daemon_session_error)?
        .into_inner()
        .sessions)
}

pub async fn stop_environment_daemon_session_for_worker(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    namespace: &str,
    environment_id: &str,
    session_id: &str,
) -> AppResult<v1::SessionRecord> {
    let (channel, token) =
        daemon_channel_for_runtime(pool, runtime, session_secret, namespace, environment_id)
            .await?;
    let mut client = v1::daemon_service_client::DaemonServiceClient::new(channel);
    require_ready_daemon(&mut client, &token, &[DAEMON_CAPABILITY_SESSIONS]).await?;
    client
        .stop_session(authorize(
            v1::StopSessionRequest {
                session_id: session_id.to_string(),
            },
            &token,
        )?)
        .await
        .map_err(daemon_session_error)?
        .into_inner()
        .session
        .ok_or_else(|| AppError::InternalMsg("environment daemon returned no session".into()))
}

pub async fn daemon_channel_for_runtime(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    namespace: &str,
    environment_id: &str,
) -> AppResult<(Channel, String)> {
    daemon_channel_for_endpoint(
        pool,
        runtime,
        session_secret,
        environment_id,
        cluster_daemon_endpoint(namespace, environment_id),
        DaemonRequestBudget::Control,
    )
    .await
}

/// A daemon client for an environment's bound Pod whose calls have no
/// deadline, for the preview proxy's forwarded connections (#4357).
pub async fn streaming_daemon_client(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    endpoints: &EnvironmentDaemonEndpointOverrides,
    namespace: &str,
    environment_id: &str,
) -> AppResult<codewire_daemon::client::SessionClient> {
    let (channel, token) = daemon_channel_for_endpoint(
        pool,
        runtime,
        session_secret,
        environment_id,
        endpoints.endpoint(namespace, environment_id),
        DaemonRequestBudget::Stream,
    )
    .await?;
    codewire_daemon::client::SessionClient::from_channel(channel, token)
        .map_err(|_| AppError::InternalMsg("failed to authorize environment daemon".into()))
}

pub fn pod_daemon_endpoint(pod_ip: &str) -> Option<String> {
    match pod_ip.trim().parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(ip) => Some(format!("http://{ip}:{WORKSPACE_DAEMON_PORT}")),
        std::net::IpAddr::V6(ip) => Some(format!("http://[{ip}]:{WORKSPACE_DAEMON_PORT}")),
    }
}

pub fn cluster_daemon_endpoint(namespace: &str, environment_id: &str) -> String {
    format!(
        "http://{}.{}.svc.cluster.local:{}",
        workspace_daemon_service_name(environment_id),
        namespace,
        WORKSPACE_DAEMON_PORT
    )
}

#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub async fn daemon_channel_for_endpoint(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    environment_id: &str,
    endpoint: String,
    budget: DaemonRequestBudget,
) -> AppResult<(Channel, String)> {
    // The live binding decides the credential (design §7); never a name. An
    // unbound Pod gets the environment token only when it is a legacy Pod.
    let token = environment_daemon_credential(pool, runtime, session_secret, environment_id)
        .await
        .map_err(|error| {
            if error.downcast_ref::<DaemonNotBound>().is_some() {
                // Retryable, with the same public message as an unreachable
                // daemon: the Pod is not bound yet, or not a legacy Pod.
                return AppError::Upstream("environment daemon is unavailable".into());
            }
            tracing::error!(environment_id, %error, "issue environment daemon credential failed");
            AppError::InternalMsg("failed to authorize environment daemon".into())
        })?;
    let channel = Endpoint::from_shared(endpoint.clone())
        .map_err(|error| {
            tracing::error!(environment_id, %endpoint, %error, "build daemon endpoint failed");
            AppError::InternalMsg("failed to resolve environment daemon".into())
        })?
        .connect_timeout(DAEMON_CONNECT_TIMEOUT)
        .tcp_nodelay(true)
        .executor(codewire_server_core::span_free::DetachedExecutor);
    let channel = match budget.timeout() {
        Some(timeout) => channel.timeout(timeout),
        None => channel,
    }
    .connect()
    .await
    .map_err(|error| {
        let error = daemon_connect_failure(error);
        tracing::warn!(environment_id, %endpoint, %error, "connect environment daemon failed");
        AppError::Upstream("environment daemon is unavailable".into())
    })?;
    Ok((channel, token))
}

/// A failed connection's whole cause. The transport's own message is only
/// "transport error", which can't tell DNS from a refused connection (#3684).
pub fn daemon_connect_failure(error: tonic::transport::Error) -> String {
    format!("{:#}", anyhow::Error::new(error))
}

#[tracing::instrument(level = "debug", skip_all)]
pub async fn require_ready_daemon(
    client: &mut v1::daemon_service_client::DaemonServiceClient<Channel>,
    token: &str,
    required_capabilities: &[&str],
) -> AppResult<()> {
    let capabilities = client
        .get_capabilities(authorize(
            v1::GetCapabilitiesRequest {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                required_capabilities: required_capabilities
                    .iter()
                    .map(|capability| (*capability).to_string())
                    .collect(),
            },
            token,
        )?)
        .await
        .map_err(daemon_run_error)?
        .into_inner();
    match v1::DaemonState::try_from(capabilities.state).unwrap_or(v1::DaemonState::Unspecified) {
        v1::DaemonState::Ready => Ok(()),
        // Transient: clients wait it out rather than giving up (#4311).
        v1::DaemonState::Starting => Err(AppError::ServiceUnavailable(
            "environment daemon is still starting".into(),
        )),
        v1::DaemonState::Unsupported | v1::DaemonState::UpgradeRequired => {
            Err(AppError::Precondition(
                "environment daemon upgrade is required; run `cw daemon repair`".into(),
            ))
        }
        v1::DaemonState::Unhealthy | v1::DaemonState::Unspecified => Err(AppError::Precondition(
            "environment daemon is not ready; run `cw daemon status`".into(),
        )),
    }
}

pub async fn query_daemon(
    channel: Channel,
    token: String,
    pod_name: &str,
) -> AppResult<EnvironmentDaemonStatus> {
    let mut cap_client = v1::daemon_service_client::DaemonServiceClient::new(channel.clone());
    let mut health_client = v1::daemon_service_client::DaemonServiceClient::new(channel);
    let cap_req = authorize(
        v1::GetCapabilitiesRequest {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            required_capabilities: vec![
                DAEMON_CAPABILITY_HEALTH.into(),
                DAEMON_CAPABILITY_SESSIONS.into(),
                DAEMON_CAPABILITY_ATTACH.into(),
                DAEMON_CAPABILITY_FILES.into(),
            ],
        },
        &token,
    )?;
    let health_req = authorize(v1::GetHealthRequest {}, &token)?;
    let (capabilities, health) = tokio::try_join!(
        async {
            cap_client
                .get_capabilities(cap_req)
                .await
                .map_err(daemon_status_error)
                .map(tonic::Response::into_inner)
        },
        async {
            health_client
                .get_health(health_req)
                .await
                .map_err(daemon_status_error)
                .map(tonic::Response::into_inner)
        },
    )?;

    let capability_state =
        v1::DaemonState::try_from(capabilities.state).unwrap_or(v1::DaemonState::Unspecified);
    let health_state =
        v1::DaemonState::try_from(health.state).unwrap_or(v1::DaemonState::Unspecified);
    let state = if capability_state == v1::DaemonState::Ready {
        health_state
    } else {
        capability_state
    };
    let message = if capability_state == v1::DaemonState::Ready {
        health.message
    } else {
        capabilities.message.clone()
    };

    Ok(EnvironmentDaemonStatus {
        state,
        protocol_version: capabilities.protocol_version,
        minimum_protocol_version: capabilities.minimum_protocol_version,
        daemon_version: capabilities.daemon_version,
        capabilities: capabilities.capabilities,
        message,
        diagnostics: health
            .diagnostics
            .into_iter()
            .map(|diagnostic| EnvironmentDaemonDiagnostic {
                name: diagnostic.name,
                healthy: diagnostic.healthy,
                message: diagnostic.message,
            })
            .collect(),
        pod_name: pod_name.to_string(),
    })
}

pub fn authorize<T>(message: T, token: &str) -> AppResult<Request<T>> {
    let mut request = Request::new(message);
    let token = MetadataValue::try_from(token).map_err(|error| {
        tracing::error!(%error, "encode environment daemon token failed");
        AppError::InternalMsg("failed to authorize environment daemon".into())
    })?;
    request
        .metadata_mut()
        .insert(DAEMON_AUTH_TOKEN_HEADER, token);
    Ok(request)
}

pub fn daemon_status_error(error: tonic::Status) -> AppError {
    tracing::warn!(code = ?error.code(), message = %error.message(), "environment daemon RPC failed");
    AppError::Upstream("environment daemon is unavailable".into())
}

pub fn daemon_run_error(error: tonic::Status) -> AppError {
    tracing::warn!(code = ?error.code(), message = %error.message(), "environment daemon command RPC failed");
    match error.code() {
        tonic::Code::Unimplemented | tonic::Code::FailedPrecondition => AppError::Precondition(
            "environment daemon upgrade is required; run `cw daemon repair`".into(),
        ),
        tonic::Code::InvalidArgument => {
            AppError::InternalMsg("environment daemon rejected the command stream".into())
        }
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled => {
            AppError::Upstream("environment command transport was lost".into())
        }
        _ => AppError::InternalMsg("environment command failed".into()),
    }
}

/// The daemon's session store did not open, so the request ran nothing. Its
/// reason (paths, modes, record checks) stays in `cw daemon status`.
pub const SESSION_STORE_REFUSED: &str =
    "environment session store is refused; run `cw daemon status` for the reason";

pub fn daemon_session_error(error: tonic::Status) -> AppError {
    tracing::warn!(code = ?error.code(), message = %error.message(), "environment daemon session RPC failed");
    match error.code() {
        tonic::Code::NotFound => AppError::NotFound("environment session not found".into()),
        tonic::Code::DataLoss => AppError::Precondition(SESSION_STORE_REFUSED.into()),
        tonic::Code::Unimplemented | tonic::Code::FailedPrecondition => AppError::Precondition(
            "environment daemon upgrade is required; run `cw daemon repair`".into(),
        ),
        tonic::Code::InvalidArgument => {
            AppError::BadRequest("environment session request is invalid".into())
        }
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled => {
            AppError::Upstream("environment session transport was lost".into())
        }
        _ => AppError::InternalMsg("environment session request failed".into()),
    }
}
