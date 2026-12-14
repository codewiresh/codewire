//! Claim-time workspace binding listener (Program #2238 B1).
//!
//! An identity-free workspace Pod long-polls `BindWorkspace` on this
//! dedicated listener, presenting a Pod-bound projected token with the exact
//! audience `codewire.internal.workspace-binding.v1`. The Pod's identity comes
//! only from TokenReview. Orchestration's recorded binding, not the Pod,
//! decides which environment it serves, and the daemon credential is derived
//! from that environment and the reviewed Pod UID.
//!
//! Once bound, the same Pod refreshes its tailnet access grant, records its
//! SSH host key and asks for UDP peer-relay slots here (daemon-hosted access
//! §3 and §5), and for sandbox identity tokens under limits of their own
//! (`docs/dev/SANDBOX-IDENTITY.md`). Every method requires the TCP peer to be
//! the bound Pod's own address.
//!
//! The port stays reachable from every tenant workload for the Pod's life, so
//! the listener serves this one service and nothing else, over TLS with
//! orchestration's internal identity, under connection limits enforced at
//! accept ([`LISTENER_LIMITS`]), per-method body limits ([`max_body_bytes`]),
//! request limits enforced before any TokenReview ([`limits`]), and its own
//! small database pool. Every check fails closed and every error is
//! value-blind.

mod access;
mod access_grant;
pub(crate) mod authorize;
#[cfg(test)]
mod authorize_reference;
pub mod bound_secrets;
pub mod checks;
mod disco_admission;
pub mod limits;
mod metrics;
mod self_check;
mod service;
pub mod store;

/// Name of the projected binding-token volume a binding-mode Pod mounts.
pub const WORKSPACE_BINDING_VOLUME: &str = "workspace-binding-identity";
pub const DAEMON_AUTH_TOKEN_ENV: &str = "CODEWIRE_DAEMON_AUTH_TOKEN";
pub const GENERATION_ENV: &str = "CODEWIRE_ENVIRONMENT_OPERATION_GENERATION";
pub const PROJECTION_SHA256_ENV: &str = "CODEWIRE_ENVIRONMENT_PROJECTION_SHA256";
pub const MANAGED_CLIENTS_ENV: &str = codewire_access::MANAGED_CREDENTIAL_CLIENTS_ENV;

/// Bootstrap inputs captured from the environment row for binding checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedBootstrap {
    pub operation_generation: i64,
    pub projection_selection_sha256: Option<String>,
    pub managed_credential_clients: String,
}

use std::time::Duration;

use codewire_server_core::bounded_http1::{BoundedHttp1Limits, ConnectionUpgrade};
use codewire_tls::{ServerTlsFiles, ServerTlsStream};

pub use access::{
    AccessSettings, HttpRelayAllocator, RelayAllocator, RelayAllocatorTls, public_coordinator_url,
    valid_host_key,
};
pub use authorize::canonical_uid;
pub use disco_admission::{
    AdmissionUnavailable, DiscoKeyAdmission, DiscoKeySeen, HttpDiscoKeyAdmission,
};
pub use service::{MeshReplyNotifier, WorkspaceBindingState, workspace_binding_router};
pub use store::{
    BindingNotifications, BindingStore, HostKeyNotifications, HostKeyRecord,
    InterceptionNotifications, MeshReplyTarget, PgBindingStore, WORKSPACE_BINDINGS_CHANNEL,
    WORKSPACE_HOST_KEYS_CHANNEL, WORKSPACE_INTERCEPTION_CHANNEL, current_host_key,
    current_host_key_with_pod, exposed_app_ports, spawn_binding_and_host_key_notification_listener,
    spawn_binding_notification_listener, spawn_workspace_binding_notification_listeners,
};

/// Environment variable selecting the listener port; the default is
/// [`codewire_daemon_proto::WORKSPACE_BINDING_PORT`].
pub const ORCHESTRATION_WORKSPACE_BINDING_PORT_ENV: &str = "ORCHESTRATION_WORKSPACE_BINDING_PORT";

/// Longest server-side wait for an unbound Pod. Well inside the 60s Connect
/// unary limit and the connection deadline.
pub const MAX_BIND_WAIT: Duration = Duration::from_secs(20);

/// Waiters re-query at this interval in case a notification is missed.
pub const BINDING_REQUERY_INTERVAL: Duration = Duration::from_secs(2);

/// Connection bounds for the tenant-reachable listener (design §3.5): HTTP/1.1
/// only, two connections per peer IP and 512 in total, a 5s header timeout,
/// 16 headers, a head bounded below 32 KiB, a body of at most the largest
/// per-method limit ([`max_body_bytes`]), the TLS handshake and the whole
/// request (head and body) within 5s of accept and before any
/// authentication, one request per connection and a 35s connection deadline
/// (the 20s wait plus margin).
pub const LISTENER_LIMITS: BoundedHttp1Limits = BoundedHttp1Limits {
    max_connections: 512,
    max_connections_per_peer: 2,
    header_read_timeout: Duration::from_secs(5),
    max_headers: 16,
    // hyper accepts a head below twice its read buffer.
    max_header_bytes: 16 * 1024,
    max_body_bytes: DELIVER_MESH_REPLY_BODY_BYTES,
    request_read_timeout: Duration::from_secs(5),
    connection_deadline: Duration::from_secs(35),
};

/// The listener's TLS: orchestration's internal identity, whose leaf names
/// the binding Service, reloaded for every handshake and offering HTTP/1.1
/// only. The handshake runs inside the connection's limits and deadline.
#[derive(Clone)]
pub struct WorkspaceBindingTls(pub ServerTlsFiles);

impl ConnectionUpgrade for WorkspaceBindingTls {
    type Io = ServerTlsStream;

    async fn upgrade(&self, stream: tokio::net::TcpStream) -> std::io::Result<ServerTlsStream> {
        self.0
            .accept_http1_only(stream)
            .await
            .map_err(std::io::Error::other)
    }
}

/// Body limit of every method without a key in its request.
pub const DEFAULT_BODY_BYTES: usize = 64;
/// The largest request `RecordHostKey` admits, in either encoding: one
/// Ed25519 OpenSSH public key line (80 bytes) and a guest-carried self-check
/// of eight probes (#5602), each with a 32-byte name and a 21-byte target (the
/// longest IPv4:port, `255.255.255.255:65535`; the 64-byte bound admits no
/// longer one that parses). That is 876 bytes as compact JSON and 573 as
/// binary, with their framing.
pub const RECORD_HOST_KEY_BODY_BYTES: usize = 1024;
/// Two disco public keys (73 bytes each) and a generation in either encoding.
pub const ALLOCATE_PEER_RELAY_BODY_BYTES: usize = 256;
/// One identity token `resource` at its longest, and its field's framing in
/// either encoding.
pub const ISSUE_IDENTITY_TOKEN_BODY_BYTES: usize =
    codewire_daemon_proto::IDENTITY_RESOURCE_MAX_BYTES + 64;
/// Largest valid `ReportTailscaleStatus` request in either encoding: bounded
/// metadata (`tailnet_name` 128, `tailscale_ip` 64, `magic_dns` 255,
/// `transport` 64) plus either an interactive `auth_url` (1024) or `error_code`
/// (64) and `error_message` (512), with field framing.
pub const REPORT_TAILSCALE_STATUS_BODY_BYTES: usize = 2048;
/// Largest valid `DeliverMeshReply` request: canonical UUID, terminal state,
/// up to 64 KiB `reply_text`, up to 2 KiB `error_reason`, and framing (#7478).
pub const DELIVER_MESH_REPLY_BODY_BYTES: usize = 72 * 1024;
/// Largest valid `RecordConfidentialAttestation` request: up to 32 KiB Trustee
/// EAR JWT (`MAX_EAR_TOKEN_BYTES`) plus sanitized SEV-SNP report metadata and
/// Connect framing (#76, #2321).
pub const RECORD_CONFIDENTIAL_ATTESTATION_BODY_BYTES: usize = 36 * 1024;

const BIND_WORKSPACE_PATH: &str = "/codewire.internal.v1.WorkspaceBindingService/BindWorkspace";
const RECORD_HOST_KEY_PATH: &str = "/codewire.internal.v1.WorkspaceBindingService/RecordHostKey";
const ALLOCATE_PEER_RELAY_PATH: &str =
    "/codewire.internal.v1.WorkspaceBindingService/AllocatePeerRelay";
const ISSUE_IDENTITY_TOKEN_PATH: &str =
    "/codewire.internal.v1.WorkspaceBindingService/IssueIdentityToken";
const REPORT_TAILSCALE_STATUS_PATH: &str =
    "/codewire.internal.v1.WorkspaceBindingService/ReportTailscaleStatus";
const DELIVER_MESH_REPLY_PATH: &str =
    "/codewire.internal.v1.WorkspaceBindingService/DeliverMeshReply";
const RECORD_CONFIDENTIAL_ATTESTATION_PATH: &str =
    "/codewire.internal.v1.WorkspaceBindingService/RecordConfidentialAttestation";

/// The request body limit of the method at `path` (daemon-hosted access
/// N5): the smallest that fits its largest valid request.
pub fn max_body_bytes(path: &str) -> usize {
    match path {
        BIND_WORKSPACE_PATH | RECORD_HOST_KEY_PATH => RECORD_HOST_KEY_BODY_BYTES,
        ALLOCATE_PEER_RELAY_PATH => ALLOCATE_PEER_RELAY_BODY_BYTES,
        ISSUE_IDENTITY_TOKEN_PATH => ISSUE_IDENTITY_TOKEN_BODY_BYTES,
        REPORT_TAILSCALE_STATUS_PATH => REPORT_TAILSCALE_STATUS_BODY_BYTES,
        DELIVER_MESH_REPLY_PATH => DELIVER_MESH_REPLY_BODY_BYTES,
        RECORD_CONFIDENTIAL_ATTESTATION_PATH => RECORD_CONFIDENTIAL_ATTESTATION_BODY_BYTES,
        _ => DEFAULT_BODY_BYTES,
    }
}

/// The axum application served on the workspace-binding listener: the one
/// generated service and nothing else. There is no health, metrics, REST,
/// mesh or gateway route; unknown paths are 404. The daemon runs inside a
/// user's environment, so each call is traced as an outside caller's: its
/// trace context is never read (docs/CONFIGURATION.md, "Tracing").
pub fn app(router: connectrpc::Router) -> axum::Router {
    codewire_server_core::http::traced_as_outside_callers(
        codewire_server_core::connect::connect_unary_router_with_limits(
            router,
            connectrpc::Limits::default()
                .with_max_request_body_size(LISTENER_LIMITS.max_body_bytes)
                .with_max_message_size(LISTENER_LIMITS.max_body_bytes),
        )
        .layer(axum::middleware::from_fn(per_method_body_limit)),
    )
}

/// Refuses a body over its method's limit before routing. The listener has
/// already read the whole body under its own cap.
async fn per_method_body_limit(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let limit = max_body_bytes(request.uri().path());
    let (parts, body) = request.into_parts();
    match axum::body::to_bytes(body, limit).await {
        Ok(bytes) => {
            next.run(axum::extract::Request::from_parts(
                parts,
                axum::body::Body::from(bytes),
            ))
            .await
        }
        Err(_) => axum::http::StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod fairness_tests;

#[cfg(test)]
mod identity_tests;
