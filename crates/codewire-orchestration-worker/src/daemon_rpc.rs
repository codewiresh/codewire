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

use crate::runtime::{MemberFacts, Placement, RuntimeDriver, RuntimeProbe};
use crate::sandbox::template::{WORKSPACE_DAEMON_PORT, workspace_daemon_service_name};
use crate::sandbox::{DIRECT_CLAIM_PREFIX, DIRECT_WARM_POOL_LABEL, LABEL_ENV_ID};
use crate::worker::workspace_binding::{DaemonNotBound, environment_daemon_credential};

mod activity;
mod app_ports;
mod hibernate;
mod suspend;

pub use activity::{DaemonActivity, environment_daemon_activity_for_worker};
pub use app_ports::{push_environment_access_refresh, push_environment_app_ports, send_app_ports};
pub use hibernate::{DaemonHibernate, environment_daemon_hibernate_for_worker};
pub use suspend::{
    DaemonSuspend, environment_daemon_suspend_for_worker,
    environment_daemon_suspend_with_options_for_worker, environment_daemon_wake_for_worker,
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

    pub fn override_for(&self, environment_id: &str) -> Option<&str> {
        self.endpoints.get(environment_id).map(String::as_str)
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
pub async fn environment_daemon_status_for_pod_with_token(
    namespace: &str,
    environment_id: &str,
    pod_ip: &str,
    token: String,
) -> AppResult<EnvironmentDaemonStatus> {
    let endpoint = pod_daemon_endpoint(pod_ip)
        .unwrap_or_else(|| cluster_daemon_endpoint(namespace, environment_id));
    let channel =
        connect_daemon_endpoint(environment_id, endpoint, DaemonRequestBudget::Control).await?;
    query_daemon(channel, token, "").await
}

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

#[derive(Debug, Clone, sqlx::FromRow)]
struct RuntimePodRecord {
    claim_name: String,
    pod_name: String,
    pod_ip: String,
    pod_uid: String,
    binding_pod_uid: String,
}

/// Ordered candidate endpoints for worker/runtime daemon RPCs: prefers a
/// live-verified Pod IP so freshly created direct warm Sandboxes do not race
/// ClusterIP Service endpoint propagation (#7238), then falls back to the
/// cluster Service DNS name if no Pod IP was verified or dialing it fails.
fn runtime_daemon_endpoints(
    namespace: &str,
    environment_id: &str,
    verified_pod_ip: Option<&str>,
) -> Vec<String> {
    let cluster = cluster_daemon_endpoint(namespace, environment_id);
    let mut endpoints = Vec::with_capacity(2);
    if let Some(pod_endpoint) = verified_pod_ip.and_then(pod_daemon_endpoint) {
        endpoints.push(pod_endpoint);
    }
    endpoints.push(cluster);
    endpoints
}

/// Whether an observed direct warm-pool Pod matches the live bound backend row
/// by UID, IP, readiness, service account, controller absence, pool label, and
/// environment-id label (matching `api::proxy::direct_member_is_current`).
fn direct_member_is_current(
    env_id: &str,
    pod_uid: &str,
    pod_ip: &str,
    member: &MemberFacts,
) -> bool {
    !pod_uid.is_empty()
        && !pod_ip.is_empty()
        && member.uid.as_deref() == Some(pod_uid)
        && member.ip == pod_ip
        && member.is_running()
        && !member.terminating
        && member.service_account.as_deref() == Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT)
        && member.controllers.is_empty()
        && member
            .labels
            .get(DIRECT_WARM_POOL_LABEL)
            .is_some_and(|v| !v.is_empty())
        && member.labels.get(LABEL_ENV_ID).map(String::as_str) == Some(env_id)
}

/// Whether a claim-backed Pod probe matches the live bound backend row by
/// readiness, phase, name, UID, and IP (matching `api::proxy::runtime_is_current`
/// plus UID verification against `sandbox_workspace_bindings`).
fn runtime_probe_is_current(
    backend_pod_name: &str,
    backend_pod_uid: &str,
    backend_pod_ip: &str,
    probe: &RuntimeProbe,
) -> bool {
    probe.claim_exists
        && probe.claim_ready
        && probe.pod_exists
        && probe.pod_phase == "Running"
        && !probe.pod_name.is_empty()
        && !probe.pod_uid.is_empty()
        && !probe.pod_ip.is_empty()
        && backend_pod_name == probe.pod_name
        && backend_pod_uid == probe.pod_uid
        && backend_pod_ip == probe.pod_ip
}

/// Live-verifies the recorded `(pod_name, pod_uid, pod_ip)` against Kubernetes
/// and the active `sandbox_workspace_bindings` row before allowing a direct
/// Pod IP dial. Any missing runtime driver, missing/mismatched live binding,
/// or mismatched Kubernetes observation returns `None` so callers dial the
/// cluster Service directly instead of risking a recycled Pod IP.
async fn verify_live_pod_ip(
    runtime: Option<&dyn RuntimeDriver>,
    namespace: &str,
    environment_id: &str,
    record: &RuntimePodRecord,
) -> Option<String> {
    let runtime = runtime?;
    if record.pod_name.is_empty()
        || record.pod_uid.is_empty()
        || record.pod_ip.is_empty()
        || record.pod_uid != record.binding_pod_uid
    {
        return None;
    }
    let placement = Placement::new(namespace);
    if record
        .claim_name
        .strip_prefix(DIRECT_CLAIM_PREFIX)
        .is_some_and(|env_id| env_id == environment_id)
    {
        let member = runtime
            .observe_member(&placement, &record.pod_name)
            .await
            .ok()??;
        return direct_member_is_current(environment_id, &record.pod_uid, &record.pod_ip, &member)
            .then_some(member.ip);
    }
    let probe = runtime.probe(&placement, environment_id).await.ok()?;
    runtime_probe_is_current(&record.pod_name, &record.pod_uid, &record.pod_ip, &probe)
        .then_some(probe.pod_ip)
}

async fn load_runtime_pod_record(pool: &PgPool, environment_id: &str) -> Option<RuntimePodRecord> {
    sqlx::query_as(
        "SELECT COALESCE(b.sandbox_claim_name, '') AS claim_name, \
                COALESCE(b.pod_name, '') AS pod_name, \
                COALESCE(b.pod_ip, '') AS pod_ip, \
                COALESCE(b.pod_uid, '') AS pod_uid, \
                COALESCE(sb.pod_uid, '') AS binding_pod_uid \
           FROM sandbox_environment_backend b \
           LEFT JOIN sandbox_workspace_bindings sb \
             ON sb.environment_id = b.environment_id AND sb.released_at IS NULL \
          WHERE b.environment_id = $1",
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

async fn verify_live_pod_ip_for_uid(
    runtime: Option<&dyn RuntimeDriver>,
    namespace: &str,
    environment_id: &str,
    expected_pod_uid: &str,
    record: &RuntimePodRecord,
) -> Option<String> {
    if expected_pod_uid.is_empty() || record.pod_uid != expected_pod_uid {
        return None;
    }
    verify_live_pod_ip(runtime, namespace, environment_id, record).await
}

async fn load_verified_runtime_pod_ip(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    namespace: &str,
    environment_id: &str,
) -> Option<String> {
    let runtime = runtime?;
    let record = load_runtime_pod_record(pool, environment_id).await?;
    verify_live_pod_ip(Some(runtime), namespace, environment_id, &record).await
}

/// Resolves the daemon endpoint for a specific bound Pod (`expected_pod_uid`),
/// preferring its live-verified Pod IP over the cluster Service so newly bound
/// direct warm/cold Sandboxes do not race deferred `cw-daemon-<env>` Service
/// creation and EndpointSlice propagation. Falls back to the cluster Service
/// when no runtime driver is configured, verification fails, or the recorded
/// binding no longer names `expected_pod_uid`.
pub(crate) async fn verified_pod_daemon_endpoint(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    namespace: &str,
    environment_id: &str,
    expected_pod_uid: &str,
) -> String {
    let verified_pod_ip = match (runtime, expected_pod_uid.is_empty()) {
        (Some(runtime), false) => match load_runtime_pod_record(pool, environment_id).await {
            Some(record) => {
                verify_live_pod_ip_for_uid(
                    Some(runtime),
                    namespace,
                    environment_id,
                    expected_pod_uid,
                    &record,
                )
                .await
            }
            None => None,
        },
        _ => None,
    };
    verified_pod_ip
        .as_deref()
        .and_then(pod_daemon_endpoint)
        .unwrap_or_else(|| cluster_daemon_endpoint(namespace, environment_id))
}

pub async fn daemon_channel_for_runtime(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    namespace: &str,
    environment_id: &str,
) -> AppResult<(Channel, String)> {
    daemon_channel_for_runtime_with_budget(
        pool,
        runtime,
        session_secret,
        None,
        namespace,
        environment_id,
        DaemonRequestBudget::Control,
    )
    .await
}

pub(crate) async fn daemon_channel_for_runtime_with_budget(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    endpoints: Option<&EnvironmentDaemonEndpointOverrides>,
    namespace: &str,
    environment_id: &str,
    budget: DaemonRequestBudget,
) -> AppResult<(Channel, String)> {
    // Resolve the credential once up front so DaemonNotBound fails immediately
    // without a second lookup and ClusterIP fallback reuses the same token.
    let token = resolve_daemon_credential(pool, runtime, session_secret, environment_id).await?;
    if let Some(override_endpoint) = endpoints.and_then(|o| o.override_for(environment_id)) {
        let channel =
            connect_daemon_endpoint(environment_id, override_endpoint.to_owned(), budget).await?;
        return Ok((channel, token));
    }
    let verified_pod_ip =
        load_verified_runtime_pod_ip(pool, runtime, namespace, environment_id).await;
    let candidates =
        runtime_daemon_endpoints(namespace, environment_id, verified_pod_ip.as_deref());
    let last_index = candidates.len().saturating_sub(1);
    for (index, endpoint) in candidates.into_iter().enumerate() {
        match connect_daemon_endpoint(environment_id, endpoint, budget).await {
            Ok(channel) => return Ok((channel, token)),
            Err(AppError::Upstream(_)) if index < last_index => continue,
            Err(error) => return Err(error),
        }
    }
    Err(AppError::Upstream(
        "environment daemon is unavailable".into(),
    ))
}

/// A daemon client for an environment's bound Pod whose calls have no
/// deadline, for the preview proxy's forwarded connections (#4357). Prefers a
/// live-verified Pod IP over the cluster Service so newly created direct warm
/// Sandboxes are immediately reachable even while `cw-daemon-<env>` converges.
pub async fn streaming_daemon_client(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    endpoints: &EnvironmentDaemonEndpointOverrides,
    namespace: &str,
    environment_id: &str,
) -> AppResult<codewire_daemon::client::SessionClient> {
    let (channel, token) = daemon_channel_for_runtime_with_budget(
        pool,
        runtime,
        session_secret,
        Some(endpoints),
        namespace,
        environment_id,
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

async fn resolve_daemon_credential(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    environment_id: &str,
) -> AppResult<String> {
    // The live binding decides the credential (design §7); never a name. An
    // unbound Pod gets the environment token only when it is a legacy Pod.
    environment_daemon_credential(pool, runtime, session_secret, environment_id)
        .await
        .map_err(|error| {
            if error.downcast_ref::<DaemonNotBound>().is_some() {
                // Retryable, with the same public message as an unreachable
                // daemon: the Pod is not bound yet, or not a legacy Pod.
                return AppError::Upstream("environment daemon is unavailable".into());
            }
            tracing::error!(environment_id, %error, "issue environment daemon credential failed");
            AppError::InternalMsg("failed to authorize environment daemon".into())
        })
}

async fn connect_daemon_endpoint(
    environment_id: &str,
    endpoint: String,
    budget: DaemonRequestBudget,
) -> AppResult<Channel> {
    let channel = Endpoint::from_shared(endpoint.clone())
        .map_err(|error| {
            tracing::error!(environment_id, %endpoint, %error, "build daemon endpoint failed");
            AppError::InternalMsg("failed to resolve environment daemon".into())
        })?
        .connect_timeout(DAEMON_CONNECT_TIMEOUT)
        .tcp_nodelay(true)
        .http2_adaptive_window(true)
        .initial_stream_window_size(Some(4 * 1024 * 1024))
        .initial_connection_window_size(Some(8 * 1024 * 1024))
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
    Ok(channel)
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
    let (token, channel) = tokio::try_join!(
        resolve_daemon_credential(pool, runtime, session_secret, environment_id),
        connect_daemon_endpoint(environment_id, endpoint, budget),
    )?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::ControllerFact;
    use crate::runtime::fake::FakeRuntimeDriver;

    fn current_direct_record() -> RuntimePodRecord {
        RuntimePodRecord {
            claim_name: format!("{DIRECT_CLAIM_PREFIX}env-123"),
            pod_name: "cw-dpool-pod-1".to_owned(),
            pod_ip: "10.92.2.45".to_owned(),
            pod_uid: "uid-live-1".to_owned(),
            binding_pod_uid: "uid-live-1".to_owned(),
        }
    }

    fn current_direct_member() -> MemberFacts {
        MemberFacts {
            name: Some("cw-dpool-pod-1".to_owned()),
            namespace: Some("dev-sandboxes".to_owned()),
            uid: Some("uid-live-1".to_owned()),
            terminating: false,
            service_account: Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT.to_owned()),
            controllers: Vec::new(),
            labels: BTreeMap::from([
                (DIRECT_WARM_POOL_LABEL.to_owned(), "pool-a".to_owned()),
                (LABEL_ENV_ID.to_owned(), "env-123".to_owned()),
            ]),
            annotations: BTreeMap::new(),
            has_spec: false,
            volumes: Vec::new(),
            containers: Vec::new(),
            init_containers: Vec::new(),
            image_ids: Vec::new(),
            ip: "10.92.2.45".to_owned(),
            ips: vec!["10.92.2.45".to_owned()],
            phase: Some("Running".to_owned()),
            node_name: None,
            spec_json: serde_json::Value::Null,
        }
    }

    fn current_claim_record() -> RuntimePodRecord {
        RuntimePodRecord {
            claim_name: "sandbox-env-123".to_owned(),
            pod_name: "sandbox-env-123-pod".to_owned(),
            pod_ip: "10.92.2.88".to_owned(),
            pod_uid: "uid-claim-1".to_owned(),
            binding_pod_uid: "uid-claim-1".to_owned(),
        }
    }

    fn current_claim_probe() -> RuntimeProbe {
        RuntimeProbe {
            claim_exists: true,
            claim_ready: true,
            pod_exists: true,
            pod_phase: "Running".to_owned(),
            pod_name: "sandbox-env-123-pod".to_owned(),
            pod_uid: "uid-claim-1".to_owned(),
            pod_ip: "10.92.2.88".to_owned(),
            ..RuntimeProbe::default()
        }
    }

    #[test]
    fn runtime_daemon_endpoints_prefer_verified_pod_ip_with_cluster_service_fallback() {
        let cluster = cluster_daemon_endpoint("dev-sandboxes", "env-123");
        assert_eq!(
            runtime_daemon_endpoints("dev-sandboxes", "env-123", Some("10.92.2.45")),
            vec![
                format!("http://10.92.2.45:{WORKSPACE_DAEMON_PORT}"),
                cluster.clone(),
            ]
        );
        assert_eq!(
            runtime_daemon_endpoints("dev-sandboxes", "env-123", Some("fd00::7")),
            vec![
                format!("http://[fd00::7]:{WORKSPACE_DAEMON_PORT}"),
                cluster.clone(),
            ]
        );
        assert_eq!(
            runtime_daemon_endpoints("dev-sandboxes", "env-123", None),
            vec![cluster.clone()]
        );
        assert_eq!(
            runtime_daemon_endpoints("dev-sandboxes", "env-123", Some("not-an-ip")),
            vec![cluster]
        );
    }

    #[tokio::test]
    async fn verify_live_pod_ip_accepts_verified_direct_member_and_rejects_unverified_or_mismatched()
     {
        let record = current_direct_record();

        // Without a runtime driver, never trust a DB pod_ip unverified.
        assert_eq!(
            verify_live_pod_ip(None, "dev-sandboxes", "env-123", &record).await,
            None
        );

        let valid = FakeRuntimeDriver {
            member_facts: std::sync::Mutex::new(Some(current_direct_member())),
            ..FakeRuntimeDriver::default()
        };
        assert_eq!(
            verify_live_pod_ip(Some(&valid), "dev-sandboxes", "env-123", &record).await,
            Some("10.92.2.45".to_owned())
        );

        // Missing or mismatched live workspace binding refuses direct Pod IP.
        let mut stale_binding = record.clone();
        stale_binding.binding_pod_uid = "uid-other".to_owned();
        assert_eq!(
            verify_live_pod_ip(Some(&valid), "dev-sandboxes", "env-123", &stale_binding).await,
            None
        );
        stale_binding.binding_pod_uid.clear();
        assert_eq!(
            verify_live_pod_ip(Some(&valid), "dev-sandboxes", "env-123", &stale_binding).await,
            None
        );

        // Recycled IP on another tenant's Pod (wrong UID, wrong env label, wrong IP, terminating,
        // wrong SA, unexpected controller, or missing pool label) must never be dialed directly.
        let mut wrong_uid = current_direct_member();
        wrong_uid.uid = Some("uid-recycled".to_owned());
        let mut wrong_ip = current_direct_member();
        wrong_ip.ip = "10.92.2.99".to_owned();
        let mut terminating = current_direct_member();
        terminating.terminating = true;
        let mut wrong_sa = current_direct_member();
        wrong_sa.service_account = Some("other-sa".to_owned());
        let mut owned = current_direct_member();
        owned.controllers.push(ControllerFact {
            api_version: "agents.x-k8s.io/v1beta1".to_owned(),
            kind: "Sandbox".to_owned(),
            name: "sb-1".to_owned(),
            uid: "uid-live-1".to_owned(),
        });
        let mut no_pool_label = current_direct_member();
        no_pool_label.labels.remove(DIRECT_WARM_POOL_LABEL);
        let mut wrong_env = current_direct_member();
        wrong_env
            .labels
            .insert(LABEL_ENV_ID.to_owned(), "env-other-tenant".to_owned());

        for bad_member in [
            wrong_uid,
            wrong_ip,
            terminating,
            wrong_sa,
            owned,
            no_pool_label,
            wrong_env,
        ] {
            let driver = FakeRuntimeDriver {
                member_facts: std::sync::Mutex::new(Some(bad_member)),
                ..FakeRuntimeDriver::default()
            };
            assert_eq!(
                verify_live_pod_ip(Some(&driver), "dev-sandboxes", "env-123", &record).await,
                None
            );
        }

        // Kubernetes observe_member failure falls back to cluster Service (None).
        let failing = FakeRuntimeDriver::default();
        assert_eq!(
            verify_live_pod_ip(Some(&failing), "dev-sandboxes", "env-123", &record).await,
            None
        );
    }

    #[tokio::test]
    async fn verify_live_pod_ip_accepts_verified_claim_probe_and_rejects_mismatched() {
        let record = current_claim_record();
        let valid = FakeRuntimeDriver {
            probe: current_claim_probe(),
            ..FakeRuntimeDriver::default()
        };
        assert_eq!(
            verify_live_pod_ip(Some(&valid), "dev-sandboxes", "env-123", &record).await,
            Some("10.92.2.88".to_owned())
        );

        let mut wrong_uid = current_claim_probe();
        wrong_uid.pod_uid = "uid-recycled".to_owned();
        let mut wrong_ip = current_claim_probe();
        wrong_ip.pod_ip = "10.92.2.99".to_owned();
        let mut wrong_name = current_claim_probe();
        wrong_name.pod_name = "sandbox-other".to_owned();
        let mut not_ready = current_claim_probe();
        not_ready.claim_ready = false;
        let mut not_running = current_claim_probe();
        not_running.pod_phase = "Pending".to_owned();

        for bad_probe in [wrong_uid, wrong_ip, wrong_name, not_ready, not_running] {
            let driver = FakeRuntimeDriver {
                probe: bad_probe,
                ..FakeRuntimeDriver::default()
            };
            assert_eq!(
                verify_live_pod_ip(Some(&driver), "dev-sandboxes", "env-123", &record).await,
                None
            );
        }
    }

    #[tokio::test]
    async fn verify_live_pod_ip_for_uid_requires_exact_expected_pod_uid() {
        let record = current_direct_record();
        let valid = FakeRuntimeDriver {
            member_facts: std::sync::Mutex::new(Some(current_direct_member())),
            ..FakeRuntimeDriver::default()
        };
        assert_eq!(
            verify_live_pod_ip_for_uid(
                Some(&valid),
                "dev-sandboxes",
                "env-123",
                "uid-live-1",
                &record,
            )
            .await,
            Some("10.92.2.45".to_owned())
        );
        assert_eq!(
            verify_live_pod_ip_for_uid(
                Some(&valid),
                "dev-sandboxes",
                "env-123",
                "uid-older-relay",
                &record,
            )
            .await,
            None
        );
        assert_eq!(
            verify_live_pod_ip_for_uid(Some(&valid), "dev-sandboxes", "env-123", "", &record).await,
            None
        );
    }
}
