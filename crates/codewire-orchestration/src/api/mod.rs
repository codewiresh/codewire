//! Shared orchestration service logic and permanent browser-facing routes.
//!
//! Connect owns every control-plane procedure. This module continues to host
//! their shared domain implementations and the deliberately non-RPC browser
//! terminal/SSH transports and scoped preview-browser authorization.

pub mod abandoned_leases;
pub(crate) mod account;
pub mod admin;
pub mod api_keys;
pub mod artifacts;
pub mod assignments;
pub mod assistant_channels;
pub mod audit_read;
#[cfg(test)]
mod audit_read_database_tests;
pub mod automations;
#[cfg(test)]
mod base_projection_database_tests;
pub mod browser;
#[cfg(test)]
mod browser_router_tests;
pub mod cache;
pub mod cell_server;
pub mod checkpoints;
pub mod create;
pub mod cw_runtime;
pub mod env_access;
pub mod environment_daemon;
pub mod environment_import;
pub mod environment_labels;
pub mod environment_project_spec;
pub mod environment_resize;
pub mod environment_setup_retry;
pub mod environment_sources;
pub mod environment_startup_script;
pub mod environment_wakes;
pub mod environments;
pub mod feedback;
pub mod forks;
pub mod host_key;
pub mod host_operation_signals;
pub mod host_operations;
pub(crate) mod host_placement;
pub mod host_session;
pub mod host_tunnels;
pub mod hosts;
pub mod identity;
pub mod live;
pub use crate::log_notifications;
pub mod logs;
pub mod mesh_peer;
pub mod mesh_rex;
pub mod network_policies;
pub mod operations;
#[cfg(test)]
mod org_deleting_database_tests;
pub mod org_otel;
pub mod organizations;
pub mod platform_agents;
pub mod ports;
pub mod prepare;
pub mod presets;
pub mod preview;
#[cfg(test)]
mod preview_trace_tests;
pub mod proxy;
pub mod regions;
pub mod rex_gateway;
#[cfg(test)]
mod runtime_lease_test_support;
pub mod secret_projects;
pub mod secrets;
pub mod snapshots;
pub(crate) mod socket_fence;
pub(crate) mod socket_keepalive;
pub mod spawn;
pub mod ssh_proxy;
pub mod tailscale_connections;
pub mod terminal;
#[cfg(test)]
pub(crate) mod test_state;
pub mod trust_report;
pub mod volumes;

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use codewire_server_core::auth::AuthState;
use codewire_server_core::http::never_shared_cached;
use sqlx::PgPool;

use crate::confidential_storage::FeatureFlags;
use crate::temporal::TemporalTrigger;
use crate::worker::create::SandboxWorkerCfg;
use crate::worker::secrets::SecretStore;
use kube::Client as KubeClient;

// (No FromRef: two String fields would collide; handlers take
// State<ApiState> whole.)
#[derive(Clone)]
pub struct ApiState {
    /// Whether creates and starts are refused without compute credit.
    pub credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    /// Whether idle Sandboxes are stopped, which environments report (#3384).
    pub idle_stop: crate::worker::idle_stop::IdleStop,
    pub pool: PgPool,
    /// PREVIEW_BASE_DOMAIN, for port preview URLs (Go:
    /// cfg.PreviewBaseDomain).
    pub preview_base_domain: String,
    /// Configured execution regions and per-region cell / preview domain mapping (#7668).
    pub regions: regions::RegionRegistry,
    /// Validated execution cell identifier owned by this process (`CODEWIRE_CELL_ID`).
    pub local_cell_id: codewire_orchestration_core::cell_control::CellId,
    /// Optional mTLS dispatcher forwarding remote-cell lifecycle commands from
    /// EU primary to remote execution cells (#7669).
    pub cell_dispatcher: Option<Arc<dyn codewire_orchestration_core::cell_control::CellDispatcher>>,
    /// FRONTEND_URL, used for private preview sign-in redirects.
    pub frontend_url: String,
    /// Reusable HTTP client for app preview reverse proxy requests.
    pub http_client: reqwest::Client,
    /// The preview proxy's pooled way into sandboxes, through their daemons
    /// (#4357).
    pub preview_upstream: preview::PreviewUpstream,
    /// Lifecycle trigger for Temporal workflows; `None` when Temporal is
    /// disabled (`CODEWIRE_TEMPORAL_DISABLED=1`) and lifecycle commands
    /// dispatch natively through `public.orchestration_jobs`.
    pub temporal_trigger: Option<Arc<TemporalTrigger>>,
    /// Tenant workload-secret store.
    pub secrets: Arc<SecretStore>,
    /// Session/bearer authenticator for the retained browser terminal and SSH
    /// transports. Control-plane procedures use their Connect auth layers.
    pub auth: AuthState,
    /// Ambient kube client for the exec/file proxy routes; None mirrors
    /// Go's nil sandbox client (503 "sandbox client not configured").
    pub kube: Option<KubeClient>,
    /// The environment runtime; present exactly when `kube` is (#3628).
    pub runtime: Option<Arc<dyn crate::runtime::RuntimeDriver>>,
    /// Cluster-local daemon resolution plus a loopback-only external wire-test
    /// override that cannot be enabled without CONNECT_TESTING_SURFACE=1.
    pub environment_daemon_endpoints: environment_daemon::EnvironmentDaemonEndpointOverrides,
    /// Shared session secret for daemon tokens and preview authorization.
    pub session_secret: String,
    /// Single-use enforcement for terminal/SSH/preview `?ticket=` redemptions
    /// (#2505 L3). Process-local; see [`terminal::TerminalTicketReplayCache`].
    pub terminal_ticket_replays: std::sync::Arc<terminal::TerminalTicketReplayCache>,
    /// Short-TTL cache of the `(id, slug)` organization list used to resolve
    /// preview hosts (#2505 L5). Preview host resolution previously scanned
    /// the full organizations table per request on a pre-auth path; this
    /// bounds that to one query per TTL window per replica.
    pub org_slugs: Arc<preview::OrgSlugCache>,
    /// Sandbox/runtime config slice: the daemon support image and the
    /// workspace-binding listener's namespace and relay endpoints.
    pub sandbox_cfg: SandboxWorkerCfg,
    /// Disabled-by-default confidential storage product gates.
    pub confidential_storage_flags: FeatureFlags,
    /// The disabled-by-default platform network policy switch (#4000).
    pub network_policy_flags: network_policies::NetworkPolicyFlags,
    /// The process-wide environment-log listener fan-out and the
    /// per-account bound on live StreamLogs follows.
    pub environment_logs: Arc<log_notifications::EnvironmentLogNotifications>,
    /// The process-wide live change notices signed-in pages watch (#4762).
    pub live: Arc<live::LiveNotifications>,
    /// Tunnels to the environments of hosts attached to this replica.
    pub host_tunnels: Arc<host_tunnels::HostTunnels>,
    /// Live Mesh peer bridge sessions for Local VMs and Trusted Local Hosts (#7478).
    pub local_mesh_peers: Arc<mesh_peer::LocalMeshPeerHub>,
    /// This replica's drain, which ends its public streams (#4426).
    pub drain: crate::drain::Drain,
    /// This process's lease-owner lock, and whether it is fenced (#4523).
    pub lease_owner: crate::lease_owner::LeaseOwner,
    /// Where cw runtime uploads are staged, validated before serving (#5508).
    pub cw_runtime_staging: cw_runtime::staging::Staging,
    /// The worker context a create uses to claim a cached warm-pool member
    /// in the request itself (#6790); `None` sends every create through
    /// Temporal.
    pub inline_worker: Option<Arc<crate::worker::WorkerContext>>,
    /// This process's revocation fence, which ends a stream when the
    /// authority that admitted it is lost (#3586).
    pub revocation: codewire_server_core::revocation::Fence,
    /// Global kill switch (`CODEWIRE_AGENT_MESH_ENABLED`) for agent-to-agent
    /// Mesh peer messaging and peer commands (#7478).
    pub agent_mesh_enabled: bool,
    /// Optional internal Mesh client (`CODEWIRE_MESH_INTERNAL_URL` +
    /// `CODEWIRE_MESH_INTERNAL_TLS_ROOTS_FILE`) used to verify caller network
    /// membership before `CreateEnvironment` or `ForkEnvironment` writes any
    /// state (#5639).
    pub mesh_network_admission: Option<create::mesh_admission::MeshNetworkAdmissionClient>,
    /// Optional private S3/R2 object store for Codewire Artifacts (#8074).
    pub artifact_store: Option<Arc<dyn artifacts::storage::ArtifactStore>>,
    /// Global byte-budget semaphore bounding concurrent in-memory artifact
    /// reassembly in `complete_upload_core`.
    pub artifact_completion_limiter: Arc<artifacts::ArtifactCompletionMemoryLimiter>,
    /// Per-org sliding-window rate limiter for `OrgOtelService.TestOrgOtelConnection` (#7761).
    pub org_otel_test_rate_limiter: Arc<org_otel::OrgOtelTestRateLimiter>,
    /// Whether `CODEWIRE_STORAGE_REPLICA_SYNC_URL` is configured on this process.
    /// `PrepareNodeMaintenance` plans cross-node peer evacuations only when true,
    /// falling back to same-node hibernation otherwise.
    pub storage_replica_sync_configured: bool,
}

/// The deliberately permanent browser-facing routes.
///
/// Connect-RPC owns control-plane procedures. Browser terminal/SSH transports
/// and the session-owned preview handoff remain raw by design. Every answer
/// here depends on the caller, so none may be stored by a shared cache
/// (`docs/dev/AUTH-POLICY.md`, #5054).
pub fn router(state: ApiState, _auth: AuthState) -> Router {
    let routes = Router::new()
        // Deliberately raw browser authorization transport, not a general
        // credential API. Session authority stays on FRONTEND_URL's host.
        .route(
            "/api/v1/preview-auth/authorize",
            get(preview::authorization::authorize_page)
                .post(preview::authorization::authorize)
                .layer(axum::extract::DefaultBodyLimit::max(12 * 1024)),
        )
        .route(
            "/api/v1/organizations/{org_id}/environments/{env_id}/terminal",
            get(terminal::terminal_websocket),
        )
        .route(
            "/api/v1/organizations/{org_id}/environments/{env_id}/desktop-stream",
            get(terminal::desktop_stream_websocket),
        )
        .route(
            "/api/v1/organizations/{org_id}/environments/{env_id}/cdp",
            get(browser::browser_cdp_websocket),
        )
        .route(
            "/api/v1/organizations/{org_id}/environments/{env_id}/ssh-proxy",
            get(ssh_proxy::ssh_proxy_websocket),
        )
        .route(
            "/api/v1/organizations/{org_id}/environments/{env_id}/ssh-proxy/check",
            get(ssh_proxy::ssh_proxy_check),
        )
        // Per-Sandbox signature-verified inbound messaging webhook (#6875).
        .route(
            "/api/webhooks/channels/messaging/{webhook_id}",
            axum::routing::post(assistant_channels::webhooks::messaging_webhook)
                .layer(axum::extract::DefaultBodyLimit::max(256 * 1024)),
        )
        // Shared Sendblue `receive` webhook with `sb-signing-secret` verification
        // and verified phone-number ownership binding (#6875).
        .route(
            "/api/webhooks/channels/sendblue",
            axum::routing::post(assistant_channels::webhooks::sendblue_webhook)
                .layer(axum::extract::DefaultBodyLimit::max(256 * 1024)),
        )
        .with_state(state);
    never_shared_cached(routes)
}

/// Fallback handler for unmatched orchestration routes so API clients receive
/// structured JSON errors instead of empty or HTML 404 responses.
pub async fn api_not_found(
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
) -> axum::response::Response {
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::IntoResponse as _;

    let safe_path: String = uri
        .path()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(200)
        .collect();
    let body = serde_json::to_vec(&serde_json::json!({
        "code": "not_found",
        "message": format!("No API endpoint was found at {safe_path}."),
        "hint": "Codewire control-plane APIs use Connect-RPC (see https://codewire.sh/openapi.json) and hosted MCP uses POST https://codewire.sh/mcp."
    }))
    .expect("static JSON error serializes");
    (
        StatusCode::NOT_FOUND,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, private"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                codewire_server_core::http::API_VERSION_HEADER,
                codewire_server_core::http::CURRENT_API_VERSION,
            ),
            (
                codewire_server_core::rate_limit::RATELIMIT_POLICY_HEADER,
                codewire_server_core::rate_limit::DEFAULT_API_RATELIMIT_POLICY,
            ),
            (
                codewire_server_core::rate_limit::RATELIMIT_HEADER,
                codewire_server_core::rate_limit::DEFAULT_API_RATELIMIT,
            ),
        ],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod api_not_found_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn unmatched_api_paths_return_structured_json_error() {
        let app = never_shared_cached(Router::new().fallback(api_not_found));
        let resp = app
            .oneshot(Request::get("/api/v1/unknown").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "application/json; charset=utf-8"
        );
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store, private");
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["code"], "not_found");
        assert!(
            json["message"]
                .as_str()
                .is_some_and(|m| m.contains("/api/v1/unknown"))
        );
        assert!(
            json["hint"]
                .as_str()
                .is_some_and(|h| h.contains("/openapi.json"))
        );
    }
}
