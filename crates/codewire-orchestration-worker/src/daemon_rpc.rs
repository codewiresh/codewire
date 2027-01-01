//! Worker-safe private environment-daemon RPC transport, endpoint resolution,
//! status/session/activity/suspend/hibernate/app-port calls.
//!
//! API-layer authenticated handlers live in `api::environment_daemon` and
//! re-export these primitives.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use codewire_daemon_proto::daemon::v1;
use codewire_daemon_proto::{
    DAEMON_AUTH_TOKEN_HEADER, DAEMON_CAPABILITY_ATTACH, DAEMON_CAPABILITY_EXEC,
    DAEMON_CAPABILITY_FILES, DAEMON_CAPABILITY_HEALTH, DAEMON_CAPABILITY_PTY,
    DAEMON_CAPABILITY_SESSIONS, DAEMON_PROTOCOL_VERSION,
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

pub use activity::{
    DaemonActivity, environment_daemon_activity_for_worker,
    environment_daemon_notify_idle_stop_warning_for_worker,
};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
    environment_daemon_status_for_pod_with_token_with_connect_timeout(
        namespace,
        environment_id,
        pod_ip,
        token,
        DAEMON_CONNECT_TIMEOUT,
    )
    .await
}

/// Like [`environment_daemon_status_for_pod_with_token`], but uses a caller-
/// specified TCP connect timeout so warm-claim readiness probes can retry a
/// Cilium policy-reload dropped SYN in ~60 ms instead of waiting for Linux's
/// 1 s TCP SYN RTO.
pub async fn environment_daemon_status_for_pod_with_token_with_connect_timeout(
    namespace: &str,
    environment_id: &str,
    pod_ip: &str,
    token: String,
    connect_timeout: Duration,
) -> AppResult<EnvironmentDaemonStatus> {
    let endpoint = pod_daemon_endpoint(pod_ip)
        .unwrap_or_else(|| cluster_daemon_endpoint(namespace, environment_id));
    let channel = connect_daemon_endpoint_with_timeout(
        environment_id,
        endpoint.clone(),
        DaemonRequestBudget::Control,
        connect_timeout,
    )
    .await?;
    let result = query_daemon(channel, token, "").await;
    match &result {
        Ok(status) if status.state == v1::DaemonState::Ready => {
            daemon_channel_pool().record_capabilities_at(
                environment_id,
                &endpoint,
                DaemonRequestBudget::Control,
                v1::GetCapabilitiesResponse {
                    protocol_version: status.protocol_version,
                    minimum_protocol_version: status.minimum_protocol_version,
                    daemon_version: status.daemon_version.clone(),
                    capabilities: status.capabilities.clone(),
                    state: status.state as i32,
                    message: status.message.clone(),
                    ..Default::default()
                },
                Instant::now(),
            );
        }
        Err(_) => invalidate_daemon_channels_for_environment(environment_id),
        Ok(_) => {}
    }
    result
}

pub async fn environment_daemon_status_for_worker_at_pod_ip(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    namespace: &str,
    environment_id: &str,
    pod_ip: Option<&str>,
) -> AppResult<EnvironmentDaemonStatus> {
    let (channel, token) = if namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        && let Some(runtime) = runtime
    {
        let (token, channel) = tokio::try_join!(
            resolve_daemon_credential(pool, Some(runtime), session_secret, environment_id),
            connect_metal_daemon_channel(
                runtime,
                namespace,
                environment_id,
                DaemonRequestBudget::Control,
            ),
        )?;
        (channel, token)
    } else {
        let endpoint = pod_ip
            .and_then(pod_daemon_endpoint)
            .unwrap_or_else(|| cluster_daemon_endpoint(namespace, environment_id));
        daemon_channel_for_endpoint(
            pool,
            runtime,
            session_secret,
            environment_id,
            None,
            endpoint,
            DaemonPoolPolicy::Pooled,
            DaemonRequestBudget::Control,
        )
        .await?
    };
    let result = query_daemon(channel, token, "").await;
    evict_daemon_channels_on_upstream_error(environment_id, result)
}

/// Queries `cw-daemon` status over the `metal-v2` daemon tunnel using an
/// already-derived Pod-scoped daemon credential, avoiding a Postgres
/// `sandbox_workspace_bindings` query on every readiness poll retry (#8109).
///
/// Keyed by `(environment_id, claim_uid)` so the channel and verified `Ready`
/// capabilities warmed during create readiness are immediately reused by the
/// first post-create daemon RPC. Confidential SEV-SNP sandboxes
/// (`DaemonPoolPolicy::ConfidentialBypass`) strictly bypass the pool (#8399).
pub async fn environment_daemon_status_for_metal_with_token(
    runtime: &dyn RuntimeDriver,
    namespace: &str,
    environment_id: &str,
    claim_uid: Option<&str>,
    policy: DaemonPoolPolicy,
    token: String,
) -> AppResult<EnvironmentDaemonStatus> {
    let pool_endpoint = metal_daemon_pool_endpoint(namespace, environment_id);
    let channel = connect_metal_daemon_channel_for_claim(
        runtime,
        namespace,
        environment_id,
        claim_uid,
        policy,
        DaemonRequestBudget::Control,
    )
    .await?;
    let result = query_daemon(channel, token, "").await;
    if policy == DaemonPoolPolicy::Pooled {
        match &result {
            Ok(status) if status.state == v1::DaemonState::Ready => {
                daemon_channel_pool().record_capabilities_for_claim_at(
                    environment_id,
                    claim_uid,
                    &pool_endpoint,
                    DaemonRequestBudget::Control,
                    v1::GetCapabilitiesResponse {
                        protocol_version: status.protocol_version,
                        minimum_protocol_version: status.minimum_protocol_version,
                        daemon_version: status.daemon_version.clone(),
                        capabilities: status.capabilities.clone(),
                        state: status.state as i32,
                        message: status.message.clone(),
                        ..Default::default()
                    },
                    Instant::now(),
                );
            }
            Err(_) => invalidate_daemon_channels_for_environment(environment_id),
            Ok(_) => {}
        }
    }
    result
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
    let result = async {
        require_ready_daemon(&mut client, &token, &[DAEMON_CAPABILITY_SESSIONS]).await?;
        Ok(client
            .list_sessions(authorize(v1::ListSessionsRequest {}, &token)?)
            .await
            .map_err(daemon_session_error)?
            .into_inner()
            .sessions)
    }
    .await;
    evict_daemon_channels_on_upstream_error(environment_id, result)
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
    let result = async {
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
    .await;
    evict_daemon_channels_on_upstream_error(environment_id, result)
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

/// Whether an observed direct warm-pool or confidential Pod matches the live
/// bound backend row by UID, IP, readiness, service account, controller
/// absence, pool/confidential tier label, and environment-id label (matching
/// `api::proxy::direct_member_is_current`).
fn direct_member_is_current(
    env_id: &str,
    pod_uid: &str,
    pod_ip: &str,
    member: &MemberFacts,
) -> bool {
    let is_direct_warm = member
        .labels
        .get(DIRECT_WARM_POOL_LABEL)
        .is_some_and(|v| !v.is_empty());
    let is_direct_confidential = member
        .name
        .as_deref()
        .is_some_and(|n| n.starts_with(crate::sandbox::direct_pool::DIRECT_SLOT_PREFIX))
        && member
            .labels
            .get(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL)
            .map(String::as_str)
            == Some(crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL)
        && !member.labels.contains_key(DIRECT_WARM_POOL_LABEL);
    !pod_uid.is_empty()
        && !pod_ip.is_empty()
        && member.uid.as_deref() == Some(pod_uid)
        && member.ip == pod_ip
        && member.is_running()
        && !member.terminating
        && member.service_account.as_deref() == Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT)
        && member.controllers.is_empty()
        && (is_direct_warm || is_direct_confidential)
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

pub async fn daemon_channel_for_runtime_with_budget(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    endpoints: Option<&EnvironmentDaemonEndpointOverrides>,
    namespace: &str,
    environment_id: &str,
    budget: DaemonRequestBudget,
) -> AppResult<(Channel, String)> {
    daemon_channel_for_runtime_with_budget_and_policy(
        pool,
        runtime,
        session_secret,
        endpoints,
        namespace,
        environment_id,
        DaemonPoolPolicy::Pooled,
        budget,
    )
    .await
}

/// Policy-aware variant of [`daemon_channel_for_runtime_with_budget`] that
/// bypasses `DaemonChannelPool` completely for confidential SEV-SNP sandboxes
/// (#8399, #8109).
#[allow(clippy::too_many_arguments)]
pub async fn daemon_channel_for_runtime_with_budget_and_policy(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    endpoints: Option<&EnvironmentDaemonEndpointOverrides>,
    namespace: &str,
    environment_id: &str,
    policy: DaemonPoolPolicy,
    budget: DaemonRequestBudget,
) -> AppResult<(Channel, String)> {
    // Resolve the credential once up front so DaemonNotBound fails immediately
    // without a second lookup and ClusterIP fallback reuses the same token.
    let token = resolve_daemon_credential(pool, runtime, session_secret, environment_id).await?;
    if let Some(override_endpoint) = endpoints.and_then(|o| o.override_for(environment_id)) {
        let channel = connect_daemon_endpoint_for_claim(
            environment_id,
            None,
            override_endpoint.to_owned(),
            policy,
            budget,
            DAEMON_CONNECT_TIMEOUT,
        )
        .await?;
        return Ok((channel, token));
    }
    if namespace == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        && let Some(runtime) = runtime
    {
        let channel = connect_metal_daemon_channel_for_claim(
            runtime,
            namespace,
            environment_id,
            None,
            policy,
            budget,
        )
        .await?;
        return Ok((channel, token));
    }
    let verified_pod_ip =
        load_verified_runtime_pod_ip(pool, runtime, namespace, environment_id).await;
    let candidates =
        runtime_daemon_endpoints(namespace, environment_id, verified_pod_ip.as_deref());
    let last_index = candidates.len().saturating_sub(1);
    for (index, endpoint) in candidates.into_iter().enumerate() {
        match connect_daemon_endpoint_for_claim(
            environment_id,
            None,
            endpoint,
            policy,
            budget,
            DAEMON_CONNECT_TIMEOUT,
        )
        .await
        {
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

pub async fn resolve_daemon_credential(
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

const MAX_DAEMON_CHANNELS: usize = 1024;
const DAEMON_CHANNEL_IDLE_TTL: Duration = Duration::from_secs(60);
const DAEMON_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const DAEMON_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(3);

/// Refusal message returned fail-closed when control-plane `ExecService` is
/// invoked against a confidential SEV-SNP sandbox (#8838, #8399).
pub const CONFIDENTIAL_EXEC_REFUSAL: &str = "direct control-plane exec is disabled for confidential sandboxes; use guest-terminated WireGuard SSH";

/// Controls whether a daemon gRPC transport channel may be pooled in
/// `DaemonChannelPool`. Confidential SEV-SNP sandboxes (#8399) strictly bypass
/// pooling so no transport or capability state is ever cached across calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonPoolPolicy {
    Pooled,
    ConfidentialBypass,
}

impl DaemonPoolPolicy {
    pub fn from_isolation_tier(isolation_tier: &str) -> Self {
        if isolation_tier == crate::sandbox::template::RUNTIME_PROFILE_CONFIDENTIAL {
            Self::ConfidentialBypass
        } else {
            Self::Pooled
        }
    }
}

fn normalize_claim_uid(claim_uid: Option<&str>) -> Option<String> {
    claim_uid.filter(|uid| !uid.is_empty()).map(str::to_owned)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DaemonChannelKey {
    environment_id: String,
    claim_uid: Option<String>,
    endpoint: String,
    budget: DaemonRequestBudget,
}

#[derive(Clone)]
struct CachedDaemonChannel {
    channel: Channel,
    /// Set to `true` as soon as a single-use `metal-v2` daemon stream reaches
    /// EOF, errors, or is dropped so `get_at` evicts dead tunnels before tonic
    /// can retry the one-shot connector.
    closed: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    verified_capabilities: Option<v1::GetCapabilitiesResponse>,
    pod_uid: Option<String>,
    last_used_at: Instant,
}

impl CachedDaemonChannel {
    fn is_closed(&self) -> bool {
        self.closed
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }
}

struct TrackedMetalStream {
    inner: crate::runtime::RuntimeStream,
    closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for TrackedMetalStream {
    fn drop(&mut self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

impl tokio::io::AsyncRead for TrackedMetalStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        match &result {
            std::task::Poll::Ready(Ok(())) if buf.filled().len() == before => {
                self.closed
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            std::task::Poll::Ready(Err(_)) => {
                self.closed
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            _ => {}
        }
        result
    }
}

impl tokio::io::AsyncWrite for TrackedMetalStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(result, std::task::Poll::Ready(Err(_))) {
            self.closed
                .store(true, std::sync::atomic::Ordering::Release);
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(result, std::task::Poll::Ready(Err(_))) {
            self.closed
                .store(true, std::sync::atomic::Ordering::Release);
        }
        result
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_shutdown(cx);
        if matches!(result, std::task::Poll::Ready(_)) {
            self.closed
                .store(true, std::sync::atomic::Ordering::Release);
        }
        result
    }
}

/// Process-local, LRU-bounded, short-TTL HTTP/2 transport pool for environment
/// daemons (#8009, #8109).
///
/// Security invariants:
/// - Keyed strictly by `(environment_id, claim_uid, endpoint, budget)` so a
///   recycled Pod IP or bumped claim generation can never reuse a stale channel.
/// - Strictly bypassed (`DaemonPoolPolicy::ConfidentialBypass`) for
///   confidential SEV-SNP sandboxes (#8399).
/// - Caches only the tonic HTTP/2 transport `Channel`; never caches bearer
///   credentials or authorization decisions (every RPC still derives and
///   attaches its own per-Pod credential).
/// - Explicitly invalidated on environment stop, delete, migrate, or transport
///   failure.
#[derive(Default)]
struct DaemonChannelPool {
    entries: Mutex<HashMap<DaemonChannelKey, CachedDaemonChannel>>,
}

impl DaemonChannelPool {
    #[cfg(test)]
    fn get_at(
        &self,
        environment_id: &str,
        endpoint: &str,
        budget: DaemonRequestBudget,
        now: Instant,
    ) -> Option<Channel> {
        self.get_for_claim_at(environment_id, None, endpoint, budget, now)
    }

    fn get_for_claim_at(
        &self,
        environment_id: &str,
        claim_uid: Option<&str>,
        endpoint: &str,
        budget: DaemonRequestBudget,
        now: Instant,
    ) -> Option<Channel> {
        let key = DaemonChannelKey {
            environment_id: environment_id.to_owned(),
            claim_uid: normalize_claim_uid(claim_uid),
            endpoint: endpoint.to_owned(),
            budget,
        };
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stale = entries.get(&key).is_some_and(|entry| {
            now.saturating_duration_since(entry.last_used_at) >= DAEMON_CHANNEL_IDLE_TTL
                || entry.is_closed()
                || !channel_is_healthy(&entry.channel)
        });
        if stale {
            entries.remove(&key);
            return None;
        }
        let entry = entries.get_mut(&key)?;
        entry.last_used_at = now;
        Some(entry.channel.clone())
    }

    #[cfg(test)]
    fn insert_at(
        &self,
        environment_id: &str,
        endpoint: &str,
        budget: DaemonRequestBudget,
        channel: Channel,
        now: Instant,
    ) {
        self.insert_for_claim_with_closed_at(
            environment_id,
            None,
            endpoint,
            budget,
            channel,
            None,
            now,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_for_claim_with_closed_at(
        &self,
        environment_id: &str,
        claim_uid: Option<&str>,
        endpoint: &str,
        budget: DaemonRequestBudget,
        channel: Channel,
        closed: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        now: Instant,
    ) {
        let normalized_claim = normalize_claim_uid(claim_uid);
        let key = DaemonChannelKey {
            environment_id: environment_id.to_owned(),
            claim_uid: normalized_claim.clone(),
            endpoint: endpoint.to_owned(),
            budget,
        };
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Evict expired/closed entries and any prior generation for the same
        // `(environment_id, endpoint, budget)` when `claim_uid` advances.
        entries.retain(|existing_key, entry| {
            let alive = now.saturating_duration_since(entry.last_used_at) < DAEMON_CHANNEL_IDLE_TTL
                && !entry.is_closed();
            let superseded_generation = existing_key.environment_id == key.environment_id
                && existing_key.endpoint == key.endpoint
                && existing_key.budget == key.budget
                && existing_key.claim_uid != key.claim_uid;
            alive && !superseded_generation
        });
        if !entries.contains_key(&key)
            && entries.len() >= MAX_DAEMON_CHANNELS
            && let Some(oldest_key) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_at)
                .map(|(k, _)| k.clone())
        {
            entries.remove(&oldest_key);
        }
        entries.insert(
            key,
            CachedDaemonChannel {
                channel,
                closed,
                verified_capabilities: None,
                pod_uid: normalized_claim,
                last_used_at: now,
            },
        );
    }

    fn record_pod_uid_at(
        &self,
        environment_id: &str,
        endpoint: &str,
        budget: DaemonRequestBudget,
        pod_uid: &str,
        now: Instant,
    ) {
        if pod_uid.is_empty() {
            return;
        }
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let keyed = DaemonChannelKey {
            environment_id: environment_id.to_owned(),
            claim_uid: Some(pod_uid.to_owned()),
            endpoint: endpoint.to_owned(),
            budget,
        };
        if let Some(entry) = entries.get_mut(&keyed) {
            entry.pod_uid = Some(pod_uid.to_owned());
            entry.last_used_at = now;
            return;
        }
        let legacy_key = DaemonChannelKey {
            environment_id: environment_id.to_owned(),
            claim_uid: None,
            endpoint: endpoint.to_owned(),
            budget,
        };
        if let Some(entry) = entries.get_mut(&legacy_key) {
            entry.pod_uid = Some(pod_uid.to_owned());
            entry.last_used_at = now;
        }
    }

    fn has_healthy_channel_for_pod_at(
        &self,
        environment_id: &str,
        endpoint: &str,
        budget: DaemonRequestBudget,
        pod_uid: &str,
        now: Instant,
    ) -> bool {
        if pod_uid.is_empty() {
            return false;
        }
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let claimed_key = DaemonChannelKey {
            environment_id: environment_id.to_owned(),
            claim_uid: Some(pod_uid.to_owned()),
            endpoint: endpoint.to_owned(),
            budget,
        };
        let key = if entries.contains_key(&claimed_key) {
            claimed_key
        } else {
            DaemonChannelKey {
                environment_id: environment_id.to_owned(),
                claim_uid: None,
                endpoint: endpoint.to_owned(),
                budget,
            }
        };
        let Some(entry) = entries.get(&key) else {
            return false;
        };
        if now.saturating_duration_since(entry.last_used_at) >= DAEMON_CHANNEL_IDLE_TTL {
            entries.remove(&key);
            return false;
        }
        if entry.pod_uid.as_deref() != Some(pod_uid) {
            return false;
        }
        let ready = entry.verified_capabilities.as_ref().is_some_and(|caps| {
            v1::DaemonState::try_from(caps.state).ok() == Some(v1::DaemonState::Ready)
        });
        if !ready {
            return false;
        }
        if entry.is_closed() || !channel_is_healthy(&entry.channel) {
            entries.remove(&key);
            return false;
        }
        true
    }

    fn record_capabilities_for_claim_at(
        &self,
        environment_id: &str,
        claim_uid: Option<&str>,
        endpoint: &str,
        budget: DaemonRequestBudget,
        capabilities: v1::GetCapabilitiesResponse,
        now: Instant,
    ) {
        if v1::DaemonState::try_from(capabilities.state).ok() != Some(v1::DaemonState::Ready) {
            return;
        }
        let key = DaemonChannelKey {
            environment_id: environment_id.to_owned(),
            claim_uid: normalize_claim_uid(claim_uid),
            endpoint: endpoint.to_owned(),
            budget,
        };
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&key) {
            entry.verified_capabilities = Some(capabilities);
            entry.last_used_at = now;
        }
    }

    fn record_capabilities_at(
        &self,
        environment_id: &str,
        endpoint: &str,
        budget: DaemonRequestBudget,
        capabilities: v1::GetCapabilitiesResponse,
        now: Instant,
    ) {
        self.record_capabilities_for_claim_at(
            environment_id,
            None,
            endpoint,
            budget,
            capabilities,
            now,
        );
    }

    #[cfg(test)]
    fn capabilities_at(
        &self,
        environment_id: &str,
        endpoint: &str,
        budget: DaemonRequestBudget,
        now: Instant,
    ) -> Option<v1::GetCapabilitiesResponse> {
        self.capabilities_for_claim_at(environment_id, None, endpoint, budget, now)
    }

    fn capabilities_for_claim_at(
        &self,
        environment_id: &str,
        claim_uid: Option<&str>,
        endpoint: &str,
        budget: DaemonRequestBudget,
        now: Instant,
    ) -> Option<v1::GetCapabilitiesResponse> {
        let key = DaemonChannelKey {
            environment_id: environment_id.to_owned(),
            claim_uid: normalize_claim_uid(claim_uid),
            endpoint: endpoint.to_owned(),
            budget,
        };
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expired = entries.get(&key).is_some_and(|entry| {
            now.saturating_duration_since(entry.last_used_at) >= DAEMON_CHANNEL_IDLE_TTL
        });
        if expired {
            entries.remove(&key);
            return None;
        }
        let entry = entries.get_mut(&key)?;
        entry.last_used_at = now;
        entry.verified_capabilities.clone()
    }

    fn invalidate_environment(&self, environment_id: &str) -> bool {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = entries.len();
        entries.retain(|key, _| key.environment_id != environment_id);
        entries.len() < before
    }
}

fn daemon_channel_pool() -> &'static DaemonChannelPool {
    static POOL: OnceLock<DaemonChannelPool> = OnceLock::new();
    POOL.get_or_init(DaemonChannelPool::default)
}

/// Evicts all pooled HTTP/2 daemon channels associated with `environment_id`.
/// Called on environment delete, stop, or daemon transport error so terminated
/// or recycled Pods never reuse a stale connection.
pub fn invalidate_daemon_channels_for_environment(environment_id: &str) {
    let _ = daemon_channel_pool().invalidate_environment(environment_id);
}

/// Evicts all pooled HTTP/2 daemon channels associated with `environment_id`
/// and returns `true` if at least one cached channel was removed. Used by
/// pre-output reconnect logic so only requests that actually observed a stale
/// pooled channel perform a single reconnect retry.
pub fn invalidate_daemon_channels_for_environment_reporting(environment_id: &str) -> bool {
    daemon_channel_pool().invalidate_environment(environment_id)
}

/// Evicts all pooled HTTP/2 daemon channels for `environment_id` when a daemon
/// RPC fails with an upstream transport or timeout error so callers never stay
/// pinned to a dead pooled connection until `DAEMON_CHANNEL_IDLE_TTL` expires.
pub fn evict_daemon_channels_on_upstream_error<T>(
    environment_id: &str,
    result: AppResult<T>,
) -> AppResult<T> {
    if matches!(result, Err(AppError::Upstream(_))) {
        invalidate_daemon_channels_for_environment(environment_id);
    }
    result
}

/// Records the verified live `pod_uid` onto the pooled channel for
/// `(environment_id, endpoint, budget)` so subsequent target resolution can
/// confirm the pooled channel still belongs to the exact live Pod incarnation
/// without a redundant `runtime.probe()` round-trip (#8109).
pub fn record_daemon_pod_uid(
    environment_id: &str,
    endpoint: &str,
    budget: DaemonRequestBudget,
    pod_uid: &str,
) {
    daemon_channel_pool().record_pod_uid_at(
        environment_id,
        endpoint,
        budget,
        pod_uid,
        Instant::now(),
    );
}

/// Returns `true` when `DaemonChannelPool` holds a live, unexpired,
/// Ready-verified channel for `(environment_id, endpoint, budget)` whose
/// attested `pod_uid` matches `pod_uid` and whose transport is healthy (#8109).
/// Fails closed (`false`) on any miss, mismatch, expiry, or closed transport.
pub fn has_healthy_daemon_channel_for_pod(
    environment_id: &str,
    endpoint: &str,
    budget: DaemonRequestBudget,
    pod_uid: &str,
) -> bool {
    daemon_channel_pool().has_healthy_channel_for_pod_at(
        environment_id,
        endpoint,
        budget,
        pod_uid,
        Instant::now(),
    )
}

fn channel_is_healthy(channel: &Channel) -> bool {
    use std::task::{Context, Poll, Waker};
    use tower::Service as _;

    let mut channel = channel.clone();
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    !matches!(channel.poll_ready(&mut cx), Poll::Ready(Err(_)))
}

/// Returns `true` when `DaemonChannelPool` currently holds a live, unexpired
/// channel for `(environment_id, endpoint, budget)` (matching any claim UID).
pub fn has_cached_daemon_channel(
    environment_id: &str,
    endpoint: &str,
    budget: DaemonRequestBudget,
) -> bool {
    has_cached_daemon_channel_for_claim(environment_id, None, endpoint, budget)
}

/// Returns `true` when `DaemonChannelPool` currently holds a live, unexpired
/// channel for `(environment_id, claim_uid, endpoint, budget)`. When `claim_uid`
/// is `None`, matches any live entry for `(environment_id, endpoint, budget)`.
pub fn has_cached_daemon_channel_for_claim(
    environment_id: &str,
    claim_uid: Option<&str>,
    endpoint: &str,
    budget: DaemonRequestBudget,
) -> bool {
    let normalized = normalize_claim_uid(claim_uid);
    let now = Instant::now();
    let entries = daemon_channel_pool()
        .entries
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    entries.iter().any(|(key, entry)| {
        key.environment_id == environment_id
            && key.endpoint == endpoint
            && key.budget == budget
            && (normalized.is_none() || key.claim_uid == normalized)
            && !entry.is_closed()
            && now.saturating_duration_since(entry.last_used_at) < DAEMON_CHANNEL_IDLE_TTL
    })
}

/// Returns recently verified `Ready` daemon capabilities cached on the pooled
/// channel for `(environment_id, endpoint, budget)`, if any (#8009).
pub fn cached_daemon_capabilities(
    environment_id: &str,
    endpoint: &str,
    budget: DaemonRequestBudget,
) -> Option<v1::GetCapabilitiesResponse> {
    cached_daemon_capabilities_for_claim(environment_id, None, endpoint, budget)
}

/// Claim-keyed variant of [`cached_daemon_capabilities`].
pub fn cached_daemon_capabilities_for_claim(
    environment_id: &str,
    claim_uid: Option<&str>,
    endpoint: &str,
    budget: DaemonRequestBudget,
) -> Option<v1::GetCapabilitiesResponse> {
    daemon_channel_pool().capabilities_for_claim_at(
        environment_id,
        claim_uid,
        endpoint,
        budget,
        Instant::now(),
    )
}

/// Records recently verified `Ready` daemon capabilities onto the pooled
/// channel for `(environment_id, endpoint, budget)` so subsequent `Exec` /
/// `StreamExec` / `File` calls on any replica skip redundant `GetCapabilities`
/// round-trips.
pub fn record_daemon_capabilities(
    environment_id: &str,
    endpoint: &str,
    budget: DaemonRequestBudget,
    capabilities: v1::GetCapabilitiesResponse,
) {
    record_daemon_capabilities_for_claim(environment_id, None, endpoint, budget, capabilities);
}

/// Claim-keyed variant of [`record_daemon_capabilities`].
pub fn record_daemon_capabilities_for_claim(
    environment_id: &str,
    claim_uid: Option<&str>,
    endpoint: &str,
    budget: DaemonRequestBudget,
    capabilities: v1::GetCapabilitiesResponse,
) {
    daemon_channel_pool().record_capabilities_for_claim_at(
        environment_id,
        claim_uid,
        endpoint,
        budget,
        capabilities,
        Instant::now(),
    );
}

/// Default `Ready` exec capabilities for pinned `metal-v2` guest daemons so
/// the first `Exec`/`StreamExec` call on a freshly created running sandbox
/// skips the redundant `GetCapabilities` round-trip (#8109).
pub fn metal_v2_default_exec_capabilities() -> v1::GetCapabilitiesResponse {
    v1::GetCapabilitiesResponse {
        state: v1::DaemonState::Ready as i32,
        protocol_version: DAEMON_PROTOCOL_VERSION,
        minimum_protocol_version: DAEMON_PROTOCOL_VERSION,
        capabilities: vec![
            DAEMON_CAPABILITY_EXEC.to_owned(),
            DAEMON_CAPABILITY_PTY.to_owned(),
        ],
        ..Default::default()
    }
}

async fn connect_daemon_endpoint_with_timeout(
    environment_id: &str,
    endpoint: String,
    budget: DaemonRequestBudget,
    connect_timeout: Duration,
) -> AppResult<Channel> {
    connect_daemon_endpoint_for_claim(
        environment_id,
        None,
        endpoint,
        DaemonPoolPolicy::Pooled,
        budget,
        connect_timeout,
    )
    .await
}

async fn connect_daemon_endpoint_for_claim(
    environment_id: &str,
    claim_uid: Option<&str>,
    endpoint: String,
    policy: DaemonPoolPolicy,
    budget: DaemonRequestBudget,
    connect_timeout: Duration,
) -> AppResult<Channel> {
    if policy == DaemonPoolPolicy::Pooled
        && let Some(cached) = daemon_channel_pool().get_for_claim_at(
            environment_id,
            claim_uid,
            &endpoint,
            budget,
            Instant::now(),
        )
    {
        return Ok(cached);
    }
    let channel = Endpoint::from_shared(endpoint.clone())
        .map_err(|error| {
            tracing::error!(environment_id, %endpoint, %error, "build daemon endpoint failed");
            AppError::InternalMsg("failed to resolve environment daemon".into())
        })?
        .connect_timeout(connect_timeout)
        .tcp_nodelay(true)
        .http2_keep_alive_interval(DAEMON_HTTP2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(DAEMON_HTTP2_KEEP_ALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
        .initial_stream_window_size(Some(16 * 1024 * 1024))
        .initial_connection_window_size(Some(32 * 1024 * 1024))
        .max_frame_size(Some(256 * 1024))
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
    if policy == DaemonPoolPolicy::Pooled {
        daemon_channel_pool().insert_for_claim_with_closed_at(
            environment_id,
            claim_uid,
            &endpoint,
            budget,
            channel.clone(),
            None,
            Instant::now(),
        );
    }
    Ok(channel)
}

/// Canonical pool key for a `metal-v2` daemon gRPC channel so callers that
/// pool channels (`connect_metal_daemon_channel`) and callers that cache
/// verified `GetCapabilities` responses (`connect_environment_daemon_bridge_client`,
/// `has_cached_daemon_channel`) address the exact same `DaemonChannelPool` slot.
pub fn metal_daemon_pool_endpoint(namespace: &str, environment_id: &str) -> String {
    format!("metal-v2://{namespace}/{environment_id}")
}

/// Separate pool key for `metal-v2` direct `ExecService` gRPC channels (#8838)
/// opened over the non-confidential `exec` vsock tunnel so confidential health
/// channels (`metal-v2://`) can never be reused for exec RPCs.
pub fn metal_exec_daemon_pool_endpoint(namespace: &str, environment_id: &str) -> String {
    format!("metal-v2-exec://{namespace}/{environment_id}")
}

#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub async fn connect_metal_daemon_channel(
    runtime: &dyn RuntimeDriver,
    namespace: &str,
    environment_id: &str,
    budget: DaemonRequestBudget,
) -> AppResult<Channel> {
    connect_metal_daemon_channel_for_claim(
        runtime,
        namespace,
        environment_id,
        None,
        DaemonPoolPolicy::Pooled,
        budget,
    )
    .await
}

/// Connect (or reuse from the claim-keyed LRU pool when `policy == Pooled`) a
/// gRPC HTTP/2 channel over `orchestration -> cw-metal-worker -> vsock`.
/// Confidential SEV-SNP sandboxes (`DaemonPoolPolicy::ConfidentialBypass`)
/// never read from or insert into the shared channel pool (#8399, #8109).
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub async fn connect_metal_daemon_channel_for_claim(
    runtime: &dyn RuntimeDriver,
    namespace: &str,
    environment_id: &str,
    claim_uid: Option<&str>,
    policy: DaemonPoolPolicy,
    budget: DaemonRequestBudget,
) -> AppResult<Channel> {
    let pool_endpoint = metal_daemon_pool_endpoint(namespace, environment_id);
    if policy == DaemonPoolPolicy::Pooled
        && let Some(cached) = daemon_channel_pool().get_for_claim_at(
            environment_id,
            claim_uid,
            &pool_endpoint,
            budget,
            Instant::now(),
        )
    {
        return Ok(cached);
    }
    let stream = runtime
        .daemon_stream(&Placement::new(namespace), environment_id)
        .await
        .map_err(|error| {
            tracing::warn!(
                environment_id,
                %error,
                "open metal-v2 daemon tunnel failed"
            );
            AppError::Upstream("environment daemon is unavailable".into())
        })?;
    connect_metal_stream_with_policy(
        environment_id,
        claim_uid,
        pool_endpoint,
        policy,
        budget,
        stream,
    )
    .await
}

/// Connect (or reuse from the process-local pool) a persistent gRPC HTTP/2
/// channel over the pooled `orchestration -> cw-metal-worker -> vsock` `"exec"`
/// tunnel for standard non-confidential `metal-v2` VMs (#8838).
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub async fn connect_metal_exec_daemon_channel(
    runtime: &dyn RuntimeDriver,
    namespace: &str,
    environment_id: &str,
    budget: DaemonRequestBudget,
) -> AppResult<Channel> {
    connect_metal_exec_daemon_channel_for_claim(
        runtime,
        namespace,
        environment_id,
        None,
        DaemonPoolPolicy::Pooled,
        budget,
    )
    .await
}

/// Claim-keyed variant of [`connect_metal_exec_daemon_channel`]. Refuses
/// `DaemonPoolPolicy::ConfidentialBypass` fail-closed (#8399, #8838).
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub async fn connect_metal_exec_daemon_channel_for_claim(
    runtime: &dyn RuntimeDriver,
    namespace: &str,
    environment_id: &str,
    claim_uid: Option<&str>,
    policy: DaemonPoolPolicy,
    budget: DaemonRequestBudget,
) -> AppResult<Channel> {
    if policy == DaemonPoolPolicy::ConfidentialBypass {
        return Err(AppError::Precondition(CONFIDENTIAL_EXEC_REFUSAL.into()));
    }
    let pool_endpoint = metal_exec_daemon_pool_endpoint(namespace, environment_id);
    if let Some(cached) = daemon_channel_pool().get_for_claim_at(
        environment_id,
        claim_uid,
        &pool_endpoint,
        budget,
        Instant::now(),
    ) {
        return Ok(cached);
    }
    let stream = runtime
        .exec_daemon_stream(&Placement::new(namespace), environment_id)
        .await
        .map_err(|error| {
            let msg = error.to_string();
            if msg.contains("confidential SEV-SNP") {
                return AppError::Precondition(CONFIDENTIAL_EXEC_REFUSAL.into());
            }
            tracing::warn!(
                environment_id,
                %error,
                "open metal-v2 exec daemon tunnel failed"
            );
            AppError::Upstream("environment daemon is unavailable".into())
        })?;
    connect_metal_stream_with_policy(
        environment_id,
        claim_uid,
        pool_endpoint,
        policy,
        budget,
        stream,
    )
    .await
}

async fn connect_metal_stream_with_policy(
    environment_id: &str,
    claim_uid: Option<&str>,
    pool_endpoint: String,
    policy: DaemonPoolPolicy,
    budget: DaemonRequestBudget,
    stream: crate::runtime::RuntimeStream,
) -> AppResult<Channel> {
    let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tracked = TrackedMetalStream {
        inner: stream,
        closed: std::sync::Arc::clone(&closed),
    };
    let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(tracked)));
    let env_id_for_evict = environment_id.to_owned();
    let channel = Endpoint::from_static("http://codewire-metal-tunnel")
        .connect_timeout(DAEMON_CONNECT_TIMEOUT)
        .http2_keep_alive_interval(DAEMON_HTTP2_KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(DAEMON_HTTP2_KEEP_ALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
        .initial_stream_window_size(Some(16 * 1024 * 1024))
        .initial_connection_window_size(Some(32 * 1024 * 1024))
        .max_frame_size(Some(256 * 1024))
        .executor(codewire_server_core::span_free::DetachedExecutor);
    let channel = match budget.timeout() {
        Some(timeout) => channel.timeout(timeout),
        None => channel,
    }
    .connect_with_connector(tower::service_fn(move |_| {
        let slot = std::sync::Arc::clone(&slot);
        let env_id_for_evict = env_id_for_evict.clone();
        async move {
            let taken = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            match taken {
                Some(stream) => Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream)),
                None => {
                    if policy == DaemonPoolPolicy::Pooled {
                        invalidate_daemon_channels_for_environment(&env_id_for_evict);
                    }
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "metal-v2 daemon tunnel already consumed",
                    ))
                }
            }
        }
    }))
    .await
    .map_err(|error| {
        let error = daemon_connect_failure(error);
        tracing::warn!(environment_id, %error, "connect metal-v2 daemon channel failed");
        AppError::Upstream("environment daemon is unavailable".into())
    })?;
    if policy == DaemonPoolPolicy::Pooled {
        daemon_channel_pool().insert_for_claim_with_closed_at(
            environment_id,
            claim_uid,
            &pool_endpoint,
            budget,
            channel.clone(),
            Some(closed),
            Instant::now(),
        );
    }
    Ok(channel)
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub async fn daemon_channel_for_endpoint(
    pool: &PgPool,
    runtime: Option<&dyn RuntimeDriver>,
    session_secret: &str,
    environment_id: &str,
    claim_uid: Option<&str>,
    endpoint: String,
    policy: DaemonPoolPolicy,
    budget: DaemonRequestBudget,
) -> AppResult<(Channel, String)> {
    let (token, channel) = tokio::try_join!(
        resolve_daemon_credential(pool, runtime, session_secret, environment_id),
        connect_daemon_endpoint_for_claim(
            environment_id,
            claim_uid,
            endpoint,
            policy,
            budget,
            DAEMON_CONNECT_TIMEOUT,
        ),
    )?;
    Ok((channel, token))
}

/// Connects to an already-resolved daemon endpoint using a caller-derived
/// binding credential, avoiding a redundant `sandbox_workspace_bindings` query
/// when the caller just read and verified the live binding.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub async fn daemon_channel_for_endpoint_with_token(
    environment_id: &str,
    endpoint: String,
    token: String,
    budget: DaemonRequestBudget,
) -> AppResult<(Channel, String)> {
    daemon_channel_for_endpoint_with_token_and_policy(
        environment_id,
        None,
        endpoint,
        token,
        DaemonPoolPolicy::Pooled,
        budget,
    )
    .await
}

/// Claim-keyed, policy-aware variant of [`daemon_channel_for_endpoint_with_token`].
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
pub async fn daemon_channel_for_endpoint_with_token_and_policy(
    environment_id: &str,
    claim_uid: Option<&str>,
    endpoint: String,
    token: String,
    policy: DaemonPoolPolicy,
    budget: DaemonRequestBudget,
) -> AppResult<(Channel, String)> {
    let channel = connect_daemon_endpoint_for_claim(
        environment_id,
        claim_uid,
        endpoint,
        policy,
        budget,
        DAEMON_CONNECT_TIMEOUT,
    )
    .await?;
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
            Err(AppError::Precondition(DAEMON_UPGRADE_REQUIRED.into()))
        }
        v1::DaemonState::Unhealthy | v1::DaemonState::Unspecified => {
            Err(AppError::Precondition(DAEMON_NOT_READY.into()))
        }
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
        tonic::Code::Unimplemented => AppError::Precondition(DAEMON_UPGRADE_REQUIRED.into()),
        tonic::Code::FailedPrecondition => AppError::Precondition(DAEMON_NOT_READY.into()),
        tonic::Code::InvalidArgument => {
            AppError::InternalMsg("environment daemon rejected the command stream".into())
        }
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled => {
            AppError::Upstream("environment command transport was lost".into())
        }
        _ => AppError::InternalMsg("environment command failed".into()),
    }
}

const DAEMON_UPGRADE_REQUIRED: &str =
    "environment daemon upgrade is required; run `cw daemon repair`";

const DAEMON_NOT_READY: &str = "environment daemon is not ready; run `cw daemon status`";

/// The daemon's session store did not open, so the request ran nothing. Its
/// reason (paths, modes, record checks) stays in `cw daemon status`.
pub const SESSION_STORE_REFUSED: &str =
    "environment session store is refused; run `cw daemon status` for the reason";

/// Fallback when a daemon session RPC refuses a request for a runtime
/// precondition without a recognized session-state wording. Never echoes raw
/// daemon text and never tells the caller to upgrade the daemon.
pub const SESSION_PRECONDITION_FAILED: &str =
    "environment session can't take this request now; it may have ended";

pub fn daemon_session_error(error: tonic::Status) -> AppError {
    tracing::warn!(code = ?error.code(), message = %error.message(), "environment daemon session RPC failed");
    match error.code() {
        tonic::Code::NotFound => AppError::NotFound("environment session not found".into()),
        tonic::Code::DataLoss => AppError::Precondition(SESSION_STORE_REFUSED.into()),
        tonic::Code::Unimplemented => AppError::Precondition(DAEMON_UPGRADE_REQUIRED.into()),
        tonic::Code::FailedPrecondition => {
            AppError::Precondition(session_precondition_message(error.message()))
        }
        tonic::Code::InvalidArgument => {
            AppError::BadRequest("environment session request is invalid".into())
        }
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled => {
            AppError::Upstream("environment session transport was lost".into())
        }
        _ => AppError::InternalMsg("environment session request failed".into()),
    }
}

/// Translates known runtime session `FailedPrecondition` reasons from
/// `codewire-daemon` into fixed control-plane wording (preserving only
/// validated numeric cursors), so raw guest text never reaches public callers
/// and healthy daemons are never misreported as needing an upgrade.
fn session_precondition_message(message: &str) -> Cow<'static, str> {
    if message == "session is not a PTY session"
        || is_session_prefixed(message, " is not a PTY session")
    {
        return Cow::Borrowed("environment session is not a PTY session");
    }
    if let Some(offset) = parse_history_gap_offset(message) {
        return Cow::Owned(format!(
            "older terminal output is unavailable; retained history starts at {offset}; opt in to history gaps or resume from that cursor"
        ));
    }
    if let Some((offset, written)) = parse_input_gap_offsets(message) {
        return Cow::Owned(format!(
            "input at offset {offset} would skip bytes: the session has written its stream to {written}"
        ));
    }
    if is_session_prefixed(message, " is not accepting input") {
        return Cow::Borrowed("environment session is not accepting input");
    }
    if is_session_prefixed(message, " stopped while accepting input") {
        return Cow::Borrowed("environment session stopped while accepting input");
    }
    if let Some(exact) = match message {
        "the desktop's session takes no input" => Some("the desktop's session takes no input"),
        "the browser's session takes no input" => Some("the browser's session takes no input"),
        "the desktop's session is restarted by starting the desktop" => {
            Some("the desktop's session is restarted by starting the desktop")
        }
        "the browser's session is restarted by starting the browser" => {
            Some("the browser's session is restarted by starting the browser")
        }
        "the launch environment projection is no longer available after daemon recovery; launch a new session with the required environment overrides" => {
            Some(
                "the launch environment projection is no longer available after daemon recovery; launch a new session with the required environment overrides",
            )
        }
        "session launch cleanup is unconfirmed; restart is unavailable" => {
            Some("session launch cleanup is unconfirmed; restart is unavailable")
        }
        "session process cleanup is unconfirmed; restart is unavailable" => {
            Some("session process cleanup is unconfirmed; restart is unavailable")
        }
        "session launch cancelled before completion" => {
            Some("session launch cancelled before completion")
        }
        "platform managed control requires its original incarnation and guardian" => {
            Some("environment session is platform-managed and cannot take this request")
        }
        "member managed restart requires its exact guardian and target-owned generation transaction" => {
            Some("environment session is member-managed and cannot take this request")
        }
        _ => None,
    } {
        return Cow::Borrowed(exact);
    }
    if is_session_prefixed(message, " is not accepting resize requests") {
        return Cow::Borrowed("environment session is not accepting resize requests");
    }
    if is_session_prefixed(message, " stopped while resizing") {
        return Cow::Borrowed("environment session stopped while resizing");
    }
    if is_session_prefixed(message, " has no controllable process") {
        return Cow::Borrowed("environment session has no controllable process");
    }
    Cow::Borrowed(SESSION_PRECONDITION_FAILED)
}

fn is_session_prefixed(message: &str, suffix: &str) -> bool {
    message
        .strip_prefix("session ")
        .and_then(|rest| rest.strip_suffix(suffix))
        .is_some_and(|session_id| {
            !session_id.is_empty()
                && session_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn parse_history_gap_offset(message: &str) -> Option<u64> {
    let rest = message
        .strip_prefix("older terminal output is unavailable; retained history starts at ")?;
    let offset = rest.strip_suffix("; opt in to history gaps or resume from that cursor")?;
    offset.parse::<u64>().ok()
}

fn parse_input_gap_offsets(message: &str) -> Option<(u64, u64)> {
    let rest = message.strip_prefix("input at offset ")?;
    let (offset, written) =
        rest.split_once(" would skip bytes: the session has written its stream to ")?;
    Some((offset.parse::<u64>().ok()?, written.parse::<u64>().ok()?))
}

#[cfg(test)]
mod tests;
