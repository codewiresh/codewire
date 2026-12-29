//! Binding lookup and wakeups for `BindWorkspace` (design §3.6, §4.5).
//!
//! The lookup is one statement over the binding, the backend pointer and the
//! environment, so a released binding, a moved pointer or a non-bindable
//! environment all read as "nothing recorded". The recorder announces a new
//! binding with `pg_notify('workspace_bindings', <pod_uid>)` inside its
//! transaction, so the notification arrives at commit; each process runs one
//! `PgListener` and wakes the waiter for that Pod UID. Waiters also re-query
//! on an interval in case a notification is missed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sqlx::postgres::PgListener;
use sqlx::{PgPool, Row};
use tokio::sync::Notify;

use codewire_access::FirstBindSecret;

pub use super::access_grant::AccessGrantInputs;
pub use crate::egress::front_door_hosts::FrontDoorReport;
use crate::environment_auth::WorkspaceCredentialScope;

/// Notification channel the binding recorder publishes Pod UIDs on.
pub const WORKSPACE_BINDINGS_CHANNEL: &str = "workspace_bindings";
/// Notification channel host-key recording publishes environment IDs on so
/// `prove_workspace_access` wakes immediately instead of polling.
pub const WORKSPACE_HOST_KEYS_CHANNEL: &str = "workspace_host_keys";
/// Notification channel first-bind interception recording publishes Pod UIDs on
/// so a concurrent `EgressService.Admit` wakes immediately instead of returning
/// a transient `503 unavailable` (#6790).
pub const WORKSPACE_INTERCEPTION_CHANNEL: &str = "workspace_binding_interception";

/// The listener's own pool: tenant-driven traffic can never exhaust
/// orchestration's main pool.
/// Dedicated pool for the workspace-binding and egress listeners so
/// high-concurrency bursts (e.g. 100 concurrent sandboxes binding
/// simultaneously) never starve behind the main orchestration pool.
const BINDING_POOL_CONNECTIONS: u32 = 40;
const BINDING_POOL_MIN_ALLOWED: u32 = 4;
const BINDING_POOL_MAX_CONNECTIONS_ENV: &str = "DATABASE_BINDING_MAX_CONNECTIONS";
const BINDING_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
const LISTENER_RETRY: Duration = Duration::from_secs(2);

fn parse_binding_pool_max_connections(raw: Option<&str>) -> anyhow::Result<u32> {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(BINDING_POOL_CONNECTIONS);
    };
    let parsed: u32 = raw.parse().map_err(|_| {
        anyhow::anyhow!(
            "{BINDING_POOL_MAX_CONNECTIONS_ENV} must be a whole number between {BINDING_POOL_MIN_ALLOWED} and {BINDING_POOL_CONNECTIONS}"
        )
    })?;
    anyhow::ensure!(
        (BINDING_POOL_MIN_ALLOWED..=BINDING_POOL_CONNECTIONS).contains(&parsed),
        "{BINDING_POOL_MAX_CONNECTIONS_ENV} must be between {BINDING_POOL_MIN_ALLOWED} and {BINDING_POOL_CONNECTIONS}"
    );
    Ok(parsed)
}

fn configured_binding_pool_max_connections() -> anyhow::Result<u32> {
    parse_binding_pool_max_connections(
        std::env::var(BINDING_POOL_MAX_CONNECTIONS_ENV)
            .ok()
            .as_deref(),
    )
}

/// One live binding, read with every bindability condition applied.
#[derive(Clone, PartialEq, Eq)]
pub struct LiveBinding {
    pub environment_id: String,
    pub pod_uid: String,
    pub namespace: String,
    pub pod_name: String,
    pub claim_uid: String,
    pub sandbox_uid: String,
    pub operation_generation: i64,
    pub projection_selection_sha256: Option<String>,
    pub managed_credential_clients: String,
    pub credential_scope: WorkspaceCredentialScope,
    /// The environment's current operation generation, read in the same
    /// statement. Peer tokens and host keys are bound to it.
    pub environment_generation: i64,
    /// The environment's isolation tier, read in the same statement: what
    /// its NetworkPolicy renders from (#4000 P6).
    pub isolation_tier: String,
    /// The environment's declared working directory, or empty. Read on every
    /// bind, so a restarted Pod gets the current value.
    pub working_directory: String,
    /// The saved project defaults and Git author the daemon writes on every
    /// bind (#3684), read in the same statement. `None` when the stored
    /// environment is not a string map, so setup writes them as before.
    pub defaults: Option<BindDefaults>,
    /// Whether the Pod's agents are intercepted, as its first bind stored it
    /// (#4001); `None` until that bind. Read by the bind, every rebind and
    /// every relay epoch, never recomputed.
    pub interception: Option<bool>,
    /// The hosts of the bound secrets its first bind recorded (#4003),
    /// sorted and each once; none before that bind or for a Pod that
    /// recorded none. Its cw-egress binds them beside its credentials'.
    pub bound_hosts: Vec<String>,
    /// Whether the environment has a pinned row in
    /// `platform_environment_access_bindings`. When `false`, egress assignment
    /// skips the two profile-bound host queries (`bound_registry_hosts`,
    /// `bound_credential_hosts`).
    pub has_access_profile_binding: bool,
    /// Whether the environment has a row in
    /// `platform_environment_network_policies`. When `false`, egress assignment
    /// uses the cached built-in `open` policy without a separate query.
    pub has_network_policy_assignment: bool,
    /// Whether `sandbox_egress_enforcement` currently records a non-null
    /// `lockdown_refusal` for this Pod UID. When `false`, passing lockdown
    /// checks skip the no-op `UPDATE` clear write.
    pub has_lockdown_refusal: bool,
}

/// What [`LiveBinding::defaults`] carries. No `Debug`: the values are the
/// project's own environment defaults and its creator's identity.
#[derive(Clone, PartialEq, Eq)]
pub struct BindDefaults {
    pub environment: std::collections::BTreeMap<String, String>,
    /// `(email, name)`, resolved as setup resolves it; `None` without a user.
    pub git: Option<(String, String)>,
}

impl std::fmt::Debug for LiveBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Identifiers only; a binding holds no credential.
        formatter
            .debug_struct("LiveBinding")
            .field("environment_id", &self.environment_id)
            .field("pod_uid", &self.pod_uid)
            .field("credential_scope", &self.credential_scope)
            .field("interception", &self.interception)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("workspace binding store is unavailable")]
pub struct BindingStoreUnavailable;

/// Outcome of recording an SSH host public key, write-once per bound Pod.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyRecord {
    /// The key is now the Pod's key.
    Recorded,
    /// The same key was already recorded for this Pod.
    Unchanged,
    /// A different key (or another environment) is already recorded for
    /// this Pod.
    Conflict,
}

/// Result of verifying a confidential SEV-SNP Pod's per-boot Trustee-released
/// `WorkspaceBindingService` (:8087) binding secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfidentialBindingAuth {
    /// Secret digest matched the active confidential environment and its
    /// recorded Pod binding.
    Verified {
        namespace: String,
        pod_name: String,
        pod_uid: String,
    },
    /// Secret digest matched the active confidential environment, but the
    /// Pod's `sandbox_workspace_bindings` row has not been committed yet.
    NotRecordedYet,
    /// Unknown environment, revoked/deleting secret, or digest mismatch.
    Unauthenticated,
}

fn constant_time_eq_ascii(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[async_trait]
pub trait BindingStore: Send + Sync {
    /// The live binding of the reviewed Pod, if one is recorded and its
    /// environment is bindable.
    async fn live_binding(
        &self,
        pod_uid: &str,
        namespace: &str,
        pod_name: &str,
    ) -> Result<Option<LiveBinding>, BindingStoreUnavailable>;

    /// Records `public_key` as the SSH host key of the reviewed, bound
    /// `pod_uid` of `environment_id`, noting `generation`. Never overwrites.
    async fn record_host_key(
        &self,
        _environment_id: &str,
        _generation: i64,
        _pod_uid: &str,
        _public_key: &str,
    ) -> Result<HostKeyRecord, BindingStoreUnavailable> {
        Err(BindingStoreUnavailable)
    }

    /// Stores whether the agents of the live binding of `pod_uid` are
    /// intercepted, `decided`, if nothing is stored yet, and answers what is
    /// stored: one decision per Pod life, which the bind, every rebind and
    /// every credential relay epoch read (#4001, cw-security 2026-11-19).
    ///
    /// The first decision stores `bound_secrets` with it, in one write, and
    /// neither ever changes (#4003, migration 0070); a later call's are
    /// ignored.
    async fn record_interception(
        &self,
        _pod_uid: &str,
        _decided: bool,
        _bound_secrets: &[FirstBindSecret],
    ) -> Result<bool, BindingStoreUnavailable> {
        Err(BindingStoreUnavailable)
    }

    /// Each host-bound secret `binding`'s selected sources hold, as its Pod's
    /// first bind records it (#4003). A store that can't read them answers
    /// unavailable, never none: an empty record would let a secret bound now
    /// be projected raw once it is made plain.
    async fn first_bind_secrets(
        &self,
        _binding: &LiveBinding,
    ) -> Result<Vec<FirstBindSecret>, BindingStoreUnavailable> {
        Err(BindingStoreUnavailable)
    }

    /// Returns `true` when `environment_id` is assigned the built-in `locked`
    /// egress policy, under which build-cache attachment must be read-only
    /// (#5935).
    async fn is_locked_network_policy(
        &self,
        _environment_id: &str,
    ) -> Result<bool, BindingStoreUnavailable> {
        Ok(false)
    }

    /// Canonical hosts (registry hosts plus any token endpoint host) bound by
    /// active Docker/OCI registry credentials on `environment_id`'s pinned
    /// profile revision (#5967). Defaults to empty for test stores without
    /// registry credentials.
    async fn bound_registry_hosts(
        &self,
        _environment_id: &str,
    ) -> Result<Vec<String>, BindingStoreUnavailable> {
        Ok(Vec::new())
    }

    /// Canonical hosts bound by active generic host-bound (`header` and
    /// `basic`) credentials on `environment_id`'s pinned profile revision
    /// (#5043). Defaults to empty for test stores.
    async fn bound_credential_hosts(
        &self,
        _environment_id: &str,
    ) -> Result<Vec<String>, BindingStoreUnavailable> {
        Ok(Vec::new())
    }

    /// Records whether `pod_uid`'s guest trusts an interception CA,
    /// `ca_given`, if nothing is recorded for it yet, and answers what is
    /// recorded (#6200). The first of the Pod's first egress admission and
    /// first bind writes it, and every admission and the first bind follow
    /// it, so the guest's trust and the stored decision agree. Never changed.
    async fn record_trust(
        &self,
        _pod_uid: &str,
        _ca_given: bool,
    ) -> Result<bool, BindingStoreUnavailable> {
        Err(BindingStoreUnavailable)
    }

    /// Replaces the names `pod_uid`'s front door reports it serves, and
    /// whether it serves bound-secret routes, at an egress admission (#6290,
    /// #4003). A store that keeps none drops it, and the Pod's first bind
    /// then waits: it fails closed.
    async fn record_front_door_hosts(
        &self,
        _pod_uid: &str,
        _report: &FrontDoorReport,
    ) -> Result<(), BindingStoreUnavailable> {
        Ok(())
    }

    /// Keeps why `pod_uid`'s first bind was refused for its bound secrets
    /// (#4003), which the create or start waiting for the Pod reads to end
    /// with the code and the sentence.
    async fn record_bound_secrets_refusal(
        &self,
        _pod_uid: &str,
        _code: &str,
        _reason: &str,
    ) -> Result<(), BindingStoreUnavailable> {
        Ok(())
    }

    /// Keeps the names `pod_uid`'s first bind was refused for (#6290), which
    /// the create or start waiting for the Pod reads to end with them.
    async fn record_front_door_unserved(
        &self,
        _pod_uid: &str,
        _missing: &[String],
    ) -> Result<(), BindingStoreUnavailable> {
        Ok(())
    }

    /// What `pod_uid`'s front door last reported at an egress admission
    /// (#6290, #4003; migrations 0069 and 0070), or `None` before any did.
    async fn front_door_hosts(
        &self,
        _pod_uid: &str,
    ) -> Result<Option<FrontDoorReport>, BindingStoreUnavailable> {
        Err(BindingStoreUnavailable)
    }

    /// The enabled runtime transport zone `name`, if any.
    async fn transport_zone(
        &self,
        _name: &str,
    ) -> Result<Option<crate::runtime_transport::RuntimeTransportZone>, BindingStoreUnavailable>
    {
        Ok(None)
    }

    /// Fetches all per-environment access-grant inputs in one call.
    async fn access_grant_inputs(
        &self,
        environment_id: &str,
        include_mesh: bool,
        include_identity_files: bool,
    ) -> Result<AccessGrantInputs, BindingStoreUnavailable> {
        let (app_ports, identity_files, mesh, tailscale) = tokio::try_join!(
            self.app_ports(environment_id),
            async {
                if include_identity_files {
                    self.identity_files(environment_id).await
                } else {
                    Ok(Vec::new())
                }
            },
            async {
                if include_mesh {
                    self.mesh_attachment(environment_id).await
                } else {
                    Ok(None)
                }
            },
            self.tailscale_target(environment_id),
        )?;
        Ok(AccessGrantInputs {
            app_ports,
            identity_files,
            mesh,
            tailscale,
        })
    }

    /// The environment's exposed application ports, for its access grant.
    async fn app_ports(&self, _environment_id: &str) -> Result<Vec<i32>, BindingStoreUnavailable> {
        Ok(Vec::new())
    }

    /// The audiences of the environment's own organization registered with
    /// a file name, by file name, for its access grant (#4664).
    async fn identity_files(
        &self,
        _environment_id: &str,
    ) -> Result<Vec<IdentityFileRow>, BindingStoreUnavailable> {
        Ok(Vec::new())
    }

    /// The Mesh network the environment joins, if any.
    async fn mesh_attachment(
        &self,
        _environment_id: &str,
    ) -> Result<Option<MeshAttachment>, BindingStoreUnavailable> {
        Ok(None)
    }

    /// Stores the digest of one Mesh enrollment code for the bound
    /// `pod_uid` at `generation`.
    async fn issue_mesh_enrollment(
        &self,
        _environment_id: &str,
        _pod_uid: &str,
        _generation: i64,
        _code_sha256: &str,
    ) -> Result<MeshIssueOutcome, BindingStoreUnavailable> {
        Err(BindingStoreUnavailable)
    }

    /// Records the bound `pod_uid`'s Mesh membership report. False when the
    /// environment joins no network.
    async fn report_mesh_attachment(
        &self,
        _environment_id: &str,
        _pod_uid: &str,
        _report: MeshAttachmentReport,
    ) -> Result<bool, BindingStoreUnavailable> {
        Err(BindingStoreUnavailable)
    }

    /// Clears the environment's suspended mark, which its bound daemon's
    /// wake report does (#5529). An unmarked environment is left alone.
    async fn clear_suspended(&self, _environment_id: &str) -> Result<(), BindingStoreUnavailable> {
        Err(BindingStoreUnavailable)
    }

    /// Records an in-place daemon restart inside a running custom-image Pod
    /// (`daemon_restarted`, #6096). Updates `environments` only while the
    /// Sandbox is `running`, `desired_state = 'started'`, and holds no active
    /// `environment_runtime_dispatch` lease, logs the checkpoint, and enqueues
    /// the owner restart email notice non-blocking. Returns `true` when a
    /// restart was recorded.
    async fn record_daemon_restarted(
        &self,
        _environment_id: &str,
    ) -> Result<bool, BindingStoreUnavailable> {
        Ok(false)
    }

    /// The managed userspace Tailscale configuration for `environment_id`, if any.
    async fn tailscale_target(
        &self,
        _environment_id: &str,
    ) -> Result<Option<WorkspaceTailscaleTarget>, BindingStoreUnavailable> {
        Ok(None)
    }

    /// Records a bound Pod's observed userspace Tailscale runtime status.
    async fn report_tailscale_status(
        &self,
        _environment_id: &str,
        _pod_uid: &str,
        _report: &TailscaleStatusReport,
    ) -> Result<bool, BindingStoreUnavailable> {
        Err(BindingStoreUnavailable)
    }

    /// Live subject facts required to mint a `cwsb_` sandbox API token (#6978).
    /// Returns `Ok(None)` when the environment is not running, its org is
    /// suspended/deleting, or its creator is disabled/no longer an org member.
    async fn lookup_sandbox_api_subject(
        &self,
        _environment_id: &str,
    ) -> Result<Option<SandboxApiSubject>, BindingStoreUnavailable> {
        Ok(None)
    }

    /// Atomically settles a `mesh_agent_messages` row addressed to
    /// `to_peer_id` and emits `pg_notify('mesh_agent_messages', message_id)`
    /// (#7478). Returns `Ok(None)` when no row matches `(message_id, to_peer_id)`.
    async fn settle_mesh_message(
        &self,
        _message_id: &str,
        _to_peer_id: &str,
        _terminal_state: &str,
    ) -> Result<Option<MeshReplyTarget>, BindingStoreUnavailable> {
        Ok(None)
    }

    /// Loads the currently authorized confidential storage binding
    /// `(manifest_sha256_fingerprint, init_data_sha256)` for `environment_id`
    /// so `RecordConfidentialAttestation` can verify the EAR JWT against the
    /// exact boot authorization (#76, #2321).
    async fn lookup_confidential_storage_binding(
        &self,
        _environment_id: &str,
    ) -> Result<Option<(String, String)>, BindingStoreUnavailable> {
        Ok(None)
    }

    /// Verifies a confidential SEV-SNP Pod's per-boot Trustee-released binding
    /// secret digest against `confidential_storage_keys.binding_secret_sha256`
    /// in constant time and returns its active Pod coordinates.
    async fn verify_confidential_binding_secret(
        &self,
        _environment_id: &str,
        _secret_sha256: &str,
    ) -> Result<ConfidentialBindingAuth, BindingStoreUnavailable> {
        Ok(ConfidentialBindingAuth::Unauthenticated)
    }

    /// Persists a cryptographically verified confidential attestation row
    /// write-once per `pod_uid` (#76, #2321). Returns `true` when inserted or
    /// already present for the same `(pod_uid, environment_id)`.
    async fn record_confidential_attestation(
        &self,
        _environment_id: &str,
        _operation_generation: i64,
        _pod_uid: &str,
        _verified: &crate::confidential_attestation::VerifiedConfidentialAttestation,
    ) -> Result<bool, BindingStoreUnavailable> {
        Err(BindingStoreUnavailable)
    }

    /// Refreshes `warm_pool_slots.daemon_parked_at` when an unclaimed direct
    /// warm-Pod daemon parks on `BindWorkspace` (#7060). Returns the recorded
    /// timestamp so disconnect clears cannot race a newer reconnect.
    async fn record_direct_slot_parked(
        &self,
        _pod_uid: &str,
    ) -> Result<Option<time::OffsetDateTime>, BindingStoreUnavailable> {
        Ok(None)
    }

    /// Clears `warm_pool_slots.daemon_parked_at` if a parked `BindWorkspace`
    /// stream disconnects before the slot is leased (#7060).
    async fn clear_direct_slot_parked(
        &self,
        _pod_uid: &str,
        _parked_at: Option<time::OffsetDateTime>,
    ) -> Result<(), BindingStoreUnavailable> {
        Ok(())
    }
}

/// Live subject facts for minting a `cwsb_` sandbox API token (#6978).
#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub struct SandboxApiSubject {
    pub environment_id: String,
    pub org_id: String,
    pub creator_user_id: String,
    pub operation_generation: i64,
    /// Effective Mesh network-level peer access (`"ports"`, `"managed"`,
    /// `"commands"`) when the Sandbox has an active Mesh attachment, or `None`
    /// when not attached to a Mesh network (#7478).
    pub mesh_peer_access: Option<String>,
    /// Whether this Sandbox opted into `sandbox:spawn` and still has depth
    /// headroom (`spawn_max_depth > 0 && spawn_depth < spawn_max_depth`, #7192).
    pub can_spawn: bool,
}

/// Metadata returned when a target Pod settles a Mesh message via
/// `DeliverMeshReply` (#7478). Never contains message or reply text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshReplyTarget {
    pub message_id: String,
    pub org_id: String,
    pub from_peer_id: String,
    pub from_peer_creator_user_id: String,
    pub to_peer_id: String,
    pub to_peer_name: String,
    pub to_session_id: String,
    pub notify_sender_session: Option<String>,
    pub already_delivered: bool,
}

pub use crate::environment_mesh::{
    Attachment as MeshAttachment, AttachmentReport as MeshAttachmentReport,
    IssueOutcome as MeshIssueOutcome,
};
pub use crate::tailscale_connections::{TailscaleStatusReport, WorkspaceTailscaleTarget};

fn mesh_store_unavailable(error: sqlx::Error) -> BindingStoreUnavailable {
    tracing::warn!(error = %error, "workspace Mesh attachment store failed");
    BindingStoreUnavailable
}

/// PostgreSQL-backed lookup on the listener's own bounded pool.
pub struct PgBindingStore {
    pool: PgPool,
}

impl PgBindingStore {
    /// A lazily connected pool capped by `DATABASE_BINDING_MAX_CONNECTIONS`
    /// (default [`BINDING_POOL_CONNECTIONS`]) with a bounded acquire timeout,
    /// so a flood waits briefly and then fails closed.
    pub fn connect_lazy(database_url: &str) -> anyhow::Result<Self> {
        let max_connections = configured_binding_pool_max_connections()?;
        let pool = codewire_server_core::db::checked_pool_options()
            .max_connections(max_connections)
            .min_connections(0)
            .acquire_timeout(BINDING_POOL_ACQUIRE_TIMEOUT)
            .idle_timeout(Some(Duration::from_secs(5 * 60)))
            .max_lifetime(Some(Duration::from_secs(30 * 60)))
            .connect_lazy(database_url)?;
        Ok(Self { pool })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// One row of the bind statement, named so it reads like the columns.
#[derive(sqlx::FromRow)]
struct LiveBindingRow {
    environment_id: String,
    pod_uid: String,
    namespace: String,
    pod_name: String,
    claim_uid: String,
    sandbox_uid: String,
    operation_generation: i64,
    projection_selection_sha256: Option<String>,
    managed_credential_clients: String,
    credential_scope: String,
    environment_generation: i64,
    isolation_tier: String,
    working_directory: String,
    environment: Option<serde_json::Value>,
    git_name: Option<String>,
    git_email: Option<String>,
    account_name: Option<String>,
    email: Option<String>,
    interception: Option<bool>,
    bound_secrets: Option<String>,
    has_access_profile_binding: bool,
    has_network_policy_assignment: bool,
    has_lockdown_refusal: bool,
}

#[async_trait]
impl BindingStore for PgBindingStore {
    async fn live_binding(
        &self,
        pod_uid: &str,
        namespace: &str,
        pod_name: &str,
    ) -> Result<Option<LiveBinding>, BindingStoreUnavailable> {
        let row: Option<LiveBindingRow> = sqlx::query_as(
            r#"SELECT w.environment_id,
                      w.pod_uid,
                      w.namespace,
                      w.pod_name,
                      w.claim_uid,
                      w.sandbox_uid,
                      w.operation_generation,
                      w.projection_selection_sha256,
                      w.managed_credential_clients,
                      w.credential_scope,
                      e.environment_operation_generation AS environment_generation,
                      e.isolation_tier,
                      COALESCE(e.project_spec->>'working_directory', '') AS working_directory,
                      e.project_spec->'environment' AS environment,
                      u.git_name,
                      u.git_email,
                      u.name AS account_name,
                      u.email,
                      w.interception,
                      w.bound_secrets::text AS bound_secrets,
                      EXISTS (
                          SELECT 1 FROM platform_environment_access_bindings peab
                           WHERE peab.environment_id = w.environment_id
                      ) AS has_access_profile_binding,
                      EXISTS (
                          SELECT 1 FROM platform_environment_network_policies penp
                           WHERE penp.environment_id = w.environment_id
                      ) AS has_network_policy_assignment,
                      EXISTS (
                          SELECT 1 FROM sandbox_egress_enforcement see
                           WHERE see.pod_uid = w.pod_uid
                             AND see.lockdown_refusal IS NOT NULL
                      ) AS has_lockdown_refusal
                 FROM sandbox_workspace_bindings w
                 JOIN sandbox_environment_backend b
                   ON b.environment_id = w.environment_id
                  AND b.pod_uid = w.pod_uid
                 JOIN environments e ON e.id = w.environment_id
            LEFT JOIN users u ON u.id = e.created_by
                WHERE w.pod_uid = $1
                  AND w.namespace = $2
                  AND w.pod_name = $3
                  AND w.released_at IS NULL
                  AND b.namespace = w.namespace
                  AND b.bound_at IS NOT NULL
                  AND e.type = 'sandbox'
                  AND e.state IN ('pending', 'creating', 'starting', 'running', 'resizing', 'restoring')
                  AND (e.desired_state = 'started'
                       OR (e.state = 'resizing' AND e.desired_state = 'resized'))
                  AND e.deletion_requested_at IS NULL"#,
        )
        .bind(pod_uid)
        .bind(namespace)
        .bind(pod_name)
        .fetch_optional(&self.pool)
        .await
        .map_err(|error| {
            tracing::warn!(error = %error, "workspace binding lookup failed");
            BindingStoreUnavailable
        })?;
        row.map(live_binding_from_row).transpose()
    }

    async fn record_front_door_hosts(
        &self,
        pod_uid: &str,
        report: &FrontDoorReport,
    ) -> Result<(), BindingStoreUnavailable> {
        crate::egress::front_door_hosts::record(&self.pool, pod_uid, report)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "front-door host report write failed");
                BindingStoreUnavailable
            })
    }

    async fn record_direct_slot_parked(
        &self,
        pod_uid: &str,
    ) -> Result<Option<time::OffsetDateTime>, BindingStoreUnavailable> {
        crate::sandbox::direct_pool::store::record_daemon_parked(&self.pool, pod_uid)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "direct warm-pool daemon_parked_at update failed");
                BindingStoreUnavailable
            })
    }

    async fn clear_direct_slot_parked(
        &self,
        pod_uid: &str,
        parked_at: Option<time::OffsetDateTime>,
    ) -> Result<(), BindingStoreUnavailable> {
        crate::sandbox::direct_pool::store::clear_daemon_parked(&self.pool, pod_uid, parked_at)
            .await
            .map(|_| ())
            .map_err(|error| {
                tracing::warn!(error = %error, "direct warm-pool daemon_parked_at clear failed");
                BindingStoreUnavailable
            })
    }

    async fn record_front_door_unserved(
        &self,
        pod_uid: &str,
        missing: &[String],
    ) -> Result<(), BindingStoreUnavailable> {
        crate::egress::front_door_hosts::record_unserved(&self.pool, pod_uid, missing)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "front-door unserved hosts write failed");
                BindingStoreUnavailable
            })
    }

    async fn front_door_hosts(
        &self,
        pod_uid: &str,
    ) -> Result<Option<FrontDoorReport>, BindingStoreUnavailable> {
        crate::egress::front_door_hosts::read(&self.pool, pod_uid)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "front-door host report read failed");
                BindingStoreUnavailable
            })
    }

    async fn record_bound_secrets_refusal(
        &self,
        pod_uid: &str,
        code: &str,
        reason: &str,
    ) -> Result<(), BindingStoreUnavailable> {
        crate::egress::front_door_hosts::record_refusal(&self.pool, pod_uid, code, reason)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "first-bind bound-secret refusal write failed");
                BindingStoreUnavailable
            })
    }

    async fn first_bind_secrets(
        &self,
        binding: &LiveBinding,
    ) -> Result<Vec<FirstBindSecret>, BindingStoreUnavailable> {
        super::bound_secrets::selected(
            &self.pool,
            &binding.environment_id,
            binding.projection_selection_sha256.as_deref(),
        )
        .await
    }

    async fn bound_registry_hosts(
        &self,
        environment_id: &str,
    ) -> Result<Vec<String>, BindingStoreUnavailable> {
        let Ok(env_id) = codewire_access::EnvironmentId::parse(environment_id) else {
            return Ok(Vec::new());
        };
        let profiles = codewire_platform_credentials::PlatformAccessProfileStore::new(
            self.pool.clone(),
            codewire_access::builtin_provider_catalog(),
        );
        let bindings = profiles
            .bound_registry_bindings(&env_id)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "read bound registry hosts failed");
                BindingStoreUnavailable
            })?;
        let reserved = codewire_access::ReservedHosts::default();
        let mut hosts = std::collections::BTreeSet::new();
        for (_id, stored) in bindings {
            if let Ok(parsed) = stored.parse(&reserved) {
                for host in parsed.all_bound_hosts() {
                    hosts.insert(host.as_str().to_owned());
                }
            }
        }
        Ok(hosts.into_iter().collect())
    }

    async fn bound_credential_hosts(
        &self,
        environment_id: &str,
    ) -> Result<Vec<String>, BindingStoreUnavailable> {
        let Ok(env_id) = codewire_access::EnvironmentId::parse(environment_id) else {
            return Ok(Vec::new());
        };
        let profiles = codewire_platform_credentials::PlatformAccessProfileStore::new(
            self.pool.clone(),
            codewire_access::builtin_provider_catalog(),
        );
        let bindings = profiles
            .bound_credential_bindings(&env_id)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "read bound credential hosts failed");
                BindingStoreUnavailable
            })?;
        let reserved = codewire_access::ReservedHosts::default();
        let mut hosts = std::collections::BTreeSet::new();
        for (_id, stored) in bindings {
            if let Ok(parsed) = stored.parse(&reserved) {
                for host in parsed.hosts() {
                    hosts.insert(host.as_str().to_owned());
                }
            }
        }
        Ok(hosts.into_iter().collect())
    }

    async fn record_trust(
        &self,
        pod_uid: &str,
        ca_given: bool,
    ) -> Result<bool, BindingStoreUnavailable> {
        crate::egress::interception_trust::record(&self.pool, pod_uid, ca_given)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "pod interception trust record failed");
                BindingStoreUnavailable
            })
    }

    async fn record_interception(
        &self,
        pod_uid: &str,
        decided: bool,
        bound_secrets: &[FirstBindSecret],
    ) -> Result<bool, BindingStoreUnavailable> {
        let unavailable = |error: sqlx::Error| {
            tracing::warn!(error = %error, "workspace binding interception record failed");
            BindingStoreUnavailable
        };
        let bound_secrets =
            serde_json::to_value(bound_secrets).map_err(|_| BindingStoreUnavailable)?;
        // Set once, with the bound secrets, and notify waiting `Admit` calls
        // across replicas in one round trip.
        let set: Option<bool> = sqlx::query_scalar(
            r#"WITH updated AS (
                   UPDATE sandbox_workspace_bindings
                      SET interception = $2, bound_secrets = $3
                    WHERE pod_uid = $1 AND released_at IS NULL AND interception IS NULL
                   RETURNING interception
               )
               SELECT u.interception
                 FROM updated u
                 CROSS JOIN LATERAL pg_notify($4, $1)"#,
        )
        .bind(pod_uid)
        .bind(decided)
        .bind(bound_secrets)
        .bind(WORKSPACE_INTERCEPTION_CHANNEL)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        if let Some(stored) = set {
            return Ok(stored);
        }
        let stored: Option<Option<bool>> = sqlx::query_scalar(
            "SELECT interception FROM sandbox_workspace_bindings \
              WHERE pod_uid = $1 AND released_at IS NULL",
        )
        .bind(pod_uid)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        stored.flatten().ok_or(BindingStoreUnavailable)
    }

    async fn record_host_key(
        &self,
        environment_id: &str,
        generation: i64,
        pod_uid: &str,
        public_key: &str,
    ) -> Result<HostKeyRecord, BindingStoreUnavailable> {
        let unavailable = |error: sqlx::Error| {
            tracing::warn!(error = %error, "workspace SSH host key record failed");
            BindingStoreUnavailable
        };
        // Fast single-statement path: prune released keys, insert write-once
        // per Pod, and notify waiters in one round trip.
        let inserted: Option<bool> = sqlx::query_scalar(
            r#"WITH pruned AS (
                   DELETE FROM sandbox_ssh_host_keys k
                    WHERE k.environment_id = $1
                      AND k.pod_uid <> $3
                      AND NOT EXISTS (
                          SELECT 1 FROM sandbox_workspace_bindings w
                           WHERE w.environment_id = k.environment_id
                             AND w.pod_uid = k.pod_uid
                             AND w.released_at IS NULL)
               ),
               ins AS (
                   INSERT INTO sandbox_ssh_host_keys
                       (environment_id, operation_generation, pod_uid, public_key)
                   VALUES ($1, $2, $3, $4)
                   ON CONFLICT (pod_uid) DO NOTHING
                   RETURNING TRUE AS inserted
               )
               SELECT ins.inserted
                 FROM ins
                 CROSS JOIN LATERAL pg_notify($5, $1)"#,
        )
        .bind(environment_id)
        .bind(generation)
        .bind(pod_uid)
        .bind(public_key)
        .bind(WORKSPACE_HOST_KEYS_CHANNEL)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        if inserted == Some(true) {
            return Ok(HostKeyRecord::Recorded);
        }
        let existing: Option<(String, String)> = sqlx::query_as(
            r#"SELECT environment_id, public_key FROM sandbox_ssh_host_keys
                WHERE pod_uid = $1"#,
        )
        .bind(pod_uid)
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        match existing {
            Some((environment, key)) if environment == environment_id && key == public_key => {
                sqlx::query("SELECT pg_notify($1, $2)")
                    .bind(WORKSPACE_HOST_KEYS_CHANNEL)
                    .bind(environment_id)
                    .execute(&self.pool)
                    .await
                    .map_err(unavailable)?;
                Ok(HostKeyRecord::Unchanged)
            }
            Some(_) => Ok(HostKeyRecord::Conflict),
            None => Err(BindingStoreUnavailable),
        }
    }

    async fn transport_zone(
        &self,
        name: &str,
    ) -> Result<Option<crate::runtime_transport::RuntimeTransportZone>, BindingStoreUnavailable>
    {
        crate::runtime_transport::load_enabled_zone(&self.pool, name)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "workspace binding transport zone lookup failed");
                BindingStoreUnavailable
            })
    }

    async fn access_grant_inputs(
        &self,
        environment_id: &str,
        include_mesh: bool,
        include_identity_files: bool,
    ) -> Result<AccessGrantInputs, BindingStoreUnavailable> {
        super::access_grant::load_access_grant_inputs(
            &self.pool,
            environment_id,
            include_mesh,
            include_identity_files,
        )
        .await
    }

    async fn identity_files(
        &self,
        environment_id: &str,
    ) -> Result<Vec<IdentityFileRow>, BindingStoreUnavailable> {
        identity_file_audiences(&self.pool, environment_id)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "workspace binding identity file lookup failed");
                BindingStoreUnavailable
            })
    }

    async fn app_ports(&self, environment_id: &str) -> Result<Vec<i32>, BindingStoreUnavailable> {
        exposed_app_ports(&self.pool, environment_id)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "workspace binding app port lookup failed");
                BindingStoreUnavailable
            })
    }

    async fn mesh_attachment(
        &self,
        environment_id: &str,
    ) -> Result<Option<MeshAttachment>, BindingStoreUnavailable> {
        crate::environment_mesh::attachment_for(&self.pool, environment_id)
            .await
            .map_err(mesh_store_unavailable)
    }

    async fn issue_mesh_enrollment(
        &self,
        environment_id: &str,
        pod_uid: &str,
        generation: i64,
        code_sha256: &str,
    ) -> Result<MeshIssueOutcome, BindingStoreUnavailable> {
        crate::environment_mesh::issue_enrollment(
            &self.pool,
            environment_id,
            pod_uid,
            generation,
            code_sha256,
        )
        .await
        .map_err(mesh_store_unavailable)
    }

    async fn report_mesh_attachment(
        &self,
        environment_id: &str,
        pod_uid: &str,
        report: MeshAttachmentReport,
    ) -> Result<bool, BindingStoreUnavailable> {
        crate::environment_mesh::report_attachment(&self.pool, environment_id, pod_uid, report)
            .await
            .map_err(mesh_store_unavailable)
    }

    async fn clear_suspended(&self, environment_id: &str) -> Result<(), BindingStoreUnavailable> {
        sqlx::query(
            "WITH updated AS ( \
                 UPDATE environments SET suspended_at = NULL \
                 WHERE id = $1 AND suspended_at IS NOT NULL \
                 RETURNING org_id, id \
             ) \
             SELECT pg_catalog.pg_notify('environment_changes', org_id || ':' || id) \
             FROM updated",
        )
        .bind(environment_id)
        .execute(&self.pool)
        .await
        .map(drop)
        .map_err(|error| {
            tracing::warn!(error = %error, "workspace binding could not clear the suspended mark");
            BindingStoreUnavailable
        })
    }

    async fn record_daemon_restarted(
        &self,
        environment_id: &str,
    ) -> Result<bool, BindingStoreUnavailable> {
        let mut tx = self.pool.begin().await.map_err(|error| {
            tracing::warn!(
                error = %error,
                environment_id = %environment_id,
                "workspace binding could not start transaction for daemon restart"
            );
            BindingStoreUnavailable
        })?;
        let restarted: Option<(String, Option<time::OffsetDateTime>)> = sqlx::query_as(
            "UPDATE environments \
                SET error_code = 'sandbox_restarted', \
                    error_reason = 'Restarted at ' || to_char(NOW() AT TIME ZONE 'UTC', 'HH24:MI') \
                      || ' UTC after the environment daemon restarted. Running processes were lost.', \
                    restarted_at = NOW(), \
                    restart_cause = 'daemon_restarted' \
              WHERE id = $1 \
                AND type = 'sandbox' \
                AND state = 'running' \
                AND desired_state = 'started' \
                AND NOT EXISTS ( \
                    SELECT 1 FROM organization_mutation_leases l \
                     WHERE l.environment_id = $1 \
                       AND l.mutation_class = 'environment_runtime_dispatch' \
                       AND l.state = 'active' \
                ) \
             RETURNING org_id, restarted_at",
        )
        .bind(environment_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| {
            tracing::warn!(
                error = %error,
                environment_id = %environment_id,
                "workspace binding could not record daemon_restarted"
            );
            BindingStoreUnavailable
        })?;
        let Some((org_id, restarted_at)) = restarted else {
            tx.commit().await.map_err(|error| {
                tracing::warn!(error = %error, "workspace binding daemon restart commit failed");
                BindingStoreUnavailable
            })?;
            return Ok(false);
        };
        let metadata = serde_json::json!({
            "kind": "unplanned_restart",
            "cause": "daemon_restarted",
        });
        let message = "unplanned restart recorded (daemon_restarted)";
        sqlx::query(
            "INSERT INTO environment_logs (id, environment_id, phase, status, message, metadata) \
             VALUES ($1, $2, 'lifecycle_checkpoint', 'completed', $3, $4)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(environment_id)
        .bind(message)
        .bind(&metadata)
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            tracing::warn!(
                error = %error,
                environment_id = %environment_id,
                "workspace binding could not append daemon_restarted log"
            );
            BindingStoreUnavailable
        })?;
        sqlx::query(
            "INSERT INTO environment_lifecycle_journal \
                (id, environment_id, kind, actor, phase, status, from_state, to_state, checkpoint, reason, metadata) \
             VALUES ($1, $2, 'checkpoint', 'workspace_binding', 'lifecycle_checkpoint', 'completed', NULL, NULL, 'unplanned_restart', $3, $4)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(environment_id)
        .bind(message)
        .bind(&metadata)
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            tracing::warn!(
                error = %error,
                environment_id = %environment_id,
                "workspace binding could not append daemon_restarted journal entry"
            );
            BindingStoreUnavailable
        })?;
        if let Some(restarted_at) = restarted_at {
            if let Err(error) = sqlx::query("SAVEPOINT sandbox_restart_notice_enqueue")
                .execute(&mut *tx)
                .await
            {
                tracing::warn!(
                    error = %error,
                    environment_id = %environment_id,
                    "could not create savepoint for daemon_restarted email notice"
                );
            } else {
                let insert = sqlx::query(
                    "INSERT INTO sandbox_restart_notices (org_id, environment_id, cause, restarted_at) \
                     VALUES ($1, $2, 'daemon_restarted', $3)",
                )
                .bind(&org_id)
                .bind(environment_id)
                .bind(restarted_at)
                .execute(&mut *tx)
                .await;
                match insert {
                    Ok(_) => {
                        if let Err(error) =
                            sqlx::query("RELEASE SAVEPOINT sandbox_restart_notice_enqueue")
                                .execute(&mut *tx)
                                .await
                        {
                            tracing::warn!(
                                error = %error,
                                environment_id = %environment_id,
                                "could not release daemon_restarted email notice savepoint"
                            );
                        }
                    }
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            environment_id = %environment_id,
                            "failed to enqueue daemon_restarted owner email notice; continuing"
                        );
                        if let Err(rollback_error) =
                            sqlx::query("ROLLBACK TO SAVEPOINT sandbox_restart_notice_enqueue")
                                .execute(&mut *tx)
                                .await
                        {
                            tracing::warn!(
                                error = %rollback_error,
                                environment_id = %environment_id,
                                "could not roll back daemon_restarted email notice savepoint"
                            );
                        }
                    }
                }
            }
        }
        tx.commit().await.map_err(|error| {
            tracing::warn!(
                error = %error,
                environment_id = %environment_id,
                "workspace binding daemon_restarted commit failed"
            );
            BindingStoreUnavailable
        })?;
        Ok(true)
    }

    async fn tailscale_target(
        &self,
        environment_id: &str,
    ) -> Result<Option<WorkspaceTailscaleTarget>, BindingStoreUnavailable> {
        crate::tailscale_connections::workspace_tailscale_target(&self.pool, environment_id)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "workspace tailscale target lookup failed");
                BindingStoreUnavailable
            })
    }

    async fn report_tailscale_status(
        &self,
        environment_id: &str,
        pod_uid: &str,
        report: &TailscaleStatusReport,
    ) -> Result<bool, BindingStoreUnavailable> {
        crate::tailscale_connections::report_tailscale_status(
            &self.pool,
            environment_id,
            pod_uid,
            report,
        )
        .await
        .map_err(|error| {
            tracing::warn!(error = %error, "workspace tailscale status report failed");
            BindingStoreUnavailable
        })
    }

    async fn lookup_sandbox_api_subject(
        &self,
        environment_id: &str,
    ) -> Result<Option<SandboxApiSubject>, BindingStoreUnavailable> {
        sqlx::query_as(
            r#"SELECT e.id AS environment_id,
                      e.org_id,
                      e.created_by AS creator_user_id,
                      e.environment_operation_generation AS operation_generation,
                      CASE WHEN ma.environment_id IS NOT NULL
                           THEN COALESCE(mp.peer_access, 'managed')
                           ELSE NULL END AS mesh_peer_access,
                      (e.spawn_max_depth > 0 AND e.spawn_depth < e.spawn_max_depth) AS can_spawn
                 FROM environments e
                 JOIN organizations o ON o.id = e.org_id
                 JOIN users u ON u.id = e.created_by
                 JOIN org_members m ON m.org_id = e.org_id AND m.user_id = u.id
                 LEFT JOIN environment_mesh_attachments ma
                   ON ma.environment_id = e.id
                  AND ma.status <> 'failed'
                  AND ma.status <> 'revoked'
                 LEFT JOIN mesh_network_policies mp
                   ON mp.org_id = ma.org_id
                  AND mp.network_id = ma.network_id
                WHERE e.id = $1
                  AND e.state = 'running'
                  AND o.deletion_state = 'active'
                  AND o.suspended_at IS NULL
                  AND u.enabled = true
                  AND u.suspended_at IS NULL"#,
        )
        .bind(environment_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|error| {
            tracing::warn!(
                error = %error,
                "workspace binding could not look up sandbox API subject"
            );
            BindingStoreUnavailable
        })
    }

    async fn lookup_confidential_storage_binding(
        &self,
        environment_id: &str,
    ) -> Result<Option<(String, String)>, BindingStoreUnavailable> {
        let row = sqlx::query(
            r#"SELECT manifest_sha256_fingerprint, init_data_sha256
                 FROM confidential_storage_keys
                WHERE environment_id = $1
                  AND state NOT IN ('deleting', 'deleted')
                  AND manifest_sha256_fingerprint IS NOT NULL
                  AND init_data_sha256 IS NOT NULL"#,
        )
        .bind(environment_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|error| {
            tracing::warn!(
                error = %error,
                environment_id,
                "confidential storage binding lookup failed"
            );
            BindingStoreUnavailable
        })?;
        let Some(row) = row else {
            return Ok(None);
        };
        let manifest_sha: String = row
            .try_get("manifest_sha256_fingerprint")
            .map_err(|error| {
                tracing::warn!(error = %error, "decode confidential manifest fingerprint failed");
                BindingStoreUnavailable
            })?;
        let init_data_sha: String = row.try_get("init_data_sha256").map_err(|error| {
            tracing::warn!(error = %error, "decode confidential init_data_sha256 failed");
            BindingStoreUnavailable
        })?;
        Ok(Some((manifest_sha, init_data_sha)))
    }

    async fn verify_confidential_binding_secret(
        &self,
        environment_id: &str,
        secret_sha256: &str,
    ) -> Result<ConfidentialBindingAuth, BindingStoreUnavailable> {
        let row = sqlx::query(
            r#"SELECT k.binding_secret_sha256,
                      w.namespace,
                      w.pod_name,
                      w.pod_uid
                 FROM confidential_storage_keys k
                 JOIN environments e
                   ON e.id = k.environment_id
            LEFT JOIN LATERAL (
                      SELECT w.namespace, w.pod_name, w.pod_uid
                        FROM sandbox_workspace_bindings w
                        JOIN sandbox_environment_backend b
                          ON b.environment_id = w.environment_id
                         AND b.pod_uid = w.pod_uid
                         AND b.namespace = w.namespace
                         AND b.bound_at IS NOT NULL
                       WHERE w.environment_id = k.environment_id
                         AND w.released_at IS NULL
                       ORDER BY w.bound_at DESC
                       LIMIT 1
                 ) w ON TRUE
                WHERE k.environment_id = $1
                  AND k.state NOT IN ('deleting', 'deleted')
                  AND k.binding_secret_sha256 IS NOT NULL
                  AND e.type = 'sandbox'
                  AND e.isolation_tier = 'confidential'
                  AND e.deletion_requested_at IS NULL"#,
        )
        .bind(environment_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|error| {
            tracing::warn!(
                error = %error,
                environment_id,
                "confidential attested binding verification query failed"
            );
            BindingStoreUnavailable
        })?;
        let Some(row) = row else {
            return Ok(ConfidentialBindingAuth::Unauthenticated);
        };
        let stored_sha256: String = row.try_get("binding_secret_sha256").map_err(|error| {
            tracing::warn!(error = %error, "decode confidential binding_secret_sha256 failed");
            BindingStoreUnavailable
        })?;
        if !constant_time_eq_ascii(stored_sha256.as_bytes(), secret_sha256.as_bytes()) {
            return Ok(ConfidentialBindingAuth::Unauthenticated);
        }
        let namespace: Option<String> = row.try_get("namespace").map_err(|error| {
            tracing::warn!(error = %error, "decode confidential binding namespace failed");
            BindingStoreUnavailable
        })?;
        let pod_name: Option<String> = row.try_get("pod_name").map_err(|error| {
            tracing::warn!(error = %error, "decode confidential binding pod_name failed");
            BindingStoreUnavailable
        })?;
        let pod_uid: Option<String> = row.try_get("pod_uid").map_err(|error| {
            tracing::warn!(error = %error, "decode confidential binding pod_uid failed");
            BindingStoreUnavailable
        })?;
        match (namespace, pod_name, pod_uid) {
            (Some(namespace), Some(pod_name), Some(pod_uid)) => {
                Ok(ConfidentialBindingAuth::Verified {
                    namespace,
                    pod_name,
                    pod_uid,
                })
            }
            _ => Ok(ConfidentialBindingAuth::NotRecordedYet),
        }
    }

    async fn record_confidential_attestation(
        &self,
        environment_id: &str,
        operation_generation: i64,
        pod_uid: &str,
        verified: &crate::confidential_attestation::VerifiedConfidentialAttestation,
    ) -> Result<bool, BindingStoreUnavailable> {
        let reported_tcb = serde_json::to_value(verified.reported_tcb).map_err(|error| {
            tracing::warn!(error = %error, "serialize reported_tcb failed");
            BindingStoreUnavailable
        })?;
        let ear_trustworthiness =
            serde_json::to_value(&verified.ear_trustworthiness).map_err(|error| {
                tracing::warn!(error = %error, "serialize ear_trustworthiness failed");
                BindingStoreUnavailable
            })?;
        let provenance = serde_json::to_value(&verified.provenance).map_err(|error| {
            tracing::warn!(error = %error, "serialize confidential provenance failed");
            BindingStoreUnavailable
        })?;
        let inserted = sqlx::query(
            r#"INSERT INTO confidential_pod_attestations (
                   pod_uid, environment_id, operation_generation, attested_at,
                   tee, report_version, vmpl, sig_algo,
                   cpuid_family, cpuid_model, cpuid_stepping,
                   firmware_current, firmware_committed, reported_tcb,
                   policy_debug_allowed, policy_migrate_ma, policy_smt_allowed,
                   policy_single_socket, policy_abi_major, policy_abi_minor,
                   platform_smt_enabled, platform_tsme_enabled,
                   ear_status, ear_policy_id, ear_trustworthiness,
                   trust_root_tier, provenance
               )
               VALUES (
                   $1, $2, $3, $4,
                   $5, $6, $7, $8,
                   $9, $10, $11,
                   $12, $13, $14,
                   $15, $16, $17,
                   $18, $19, $20,
                   $21, $22,
                   $23, $24, $25,
                   $26, $27
               )
               ON CONFLICT (pod_uid) DO NOTHING"#,
        )
        .bind(pod_uid)
        .bind(environment_id)
        .bind(operation_generation)
        .bind(verified.attested_at)
        .bind(&verified.tee)
        .bind(verified.report_version)
        .bind(verified.vmpl)
        .bind(verified.sig_algo)
        .bind(verified.cpuid_family)
        .bind(verified.cpuid_model)
        .bind(verified.cpuid_stepping)
        .bind(&verified.firmware_current)
        .bind(&verified.firmware_committed)
        .bind(reported_tcb)
        .bind(verified.policy_debug_allowed)
        .bind(verified.policy_migrate_ma)
        .bind(verified.policy_smt_allowed)
        .bind(verified.policy_single_socket)
        .bind(verified.policy_abi_major)
        .bind(verified.policy_abi_minor)
        .bind(verified.platform_smt_enabled)
        .bind(verified.platform_tsme_enabled)
        .bind(&verified.ear_status)
        .bind(&verified.ear_policy_id)
        .bind(ear_trustworthiness)
        .bind(&verified.trust_root_tier)
        .bind(provenance)
        .execute(&self.pool)
        .await
        .map_err(|error| {
            tracing::warn!(
                error = %error,
                environment_id,
                pod_uid,
                "record confidential attestation failed"
            );
            BindingStoreUnavailable
        })?;
        if inserted.rows_affected() > 0 {
            return Ok(true);
        }
        let existing_env: Option<String> = sqlx::query_scalar(
            "SELECT environment_id FROM confidential_pod_attestations WHERE pod_uid = $1",
        )
        .bind(pod_uid)
        .fetch_optional(&self.pool)
        .await
        .map_err(|error| {
            tracing::warn!(
                error = %error,
                environment_id,
                pod_uid,
                "verify existing confidential attestation row failed"
            );
            BindingStoreUnavailable
        })?;
        Ok(existing_env.as_deref() == Some(environment_id))
    }

    async fn settle_mesh_message(
        &self,
        message_id: &str,
        to_peer_id: &str,
        terminal_state: &str,
    ) -> Result<Option<MeshReplyTarget>, BindingStoreUnavailable> {
        let mut tx = self.pool.begin().await.map_err(|error| {
            tracing::warn!(error = %error, "mesh reply settlement begin failed");
            BindingStoreUnavailable
        })?;
        #[derive(sqlx::FromRow)]
        struct Row {
            org_id: String,
            from_peer_id: String,
            from_peer_creator_user_id: String,
            to_peer_id: String,
            to_peer_name: String,
            to_session_id: String,
            notify_sender_session: String,
            already_delivered: bool,
        }
        let row: Option<Row> = sqlx::query_as(
            r#"SELECT m.org_id,
                      COALESCE(m.from_peer_id, '') AS from_peer_id,
                      COALESCE(ef.created_by, m.from_user_id) AS from_peer_creator_user_id,
                      m.to_peer_id,
                      COALESCE(NULLIF(m.to_peer_name, ''), ma_to.node_name, et.name, m.to_peer_id) AS to_peer_name,
                      m.to_session_id,
                      m.notify_sender_session,
                      (m.reply_delivered_at IS NOT NULL) AS already_delivered
                 FROM mesh_agent_messages m
                 LEFT JOIN environments ef ON ef.id = m.from_peer_id
                 JOIN environments et ON et.id = m.to_peer_id
                 LEFT JOIN environment_mesh_attachments ma_to ON ma_to.environment_id = m.to_peer_id
                WHERE m.message_id = $1
                  AND m.to_peer_id = $2
                FOR UPDATE OF m"#,
        )
        .bind(message_id)
        .bind(to_peer_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| {
            tracing::warn!(error = %error, "mesh reply settlement lookup failed");
            BindingStoreUnavailable
        })?;
        let Some(row) = row else {
            return Ok(None);
        };
        if !row.already_delivered {
            sqlx::query(
                r#"UPDATE mesh_agent_messages
                      SET state = $3,
                          settled_at = COALESCE(settled_at, NOW()),
                          reply_delivered_at = CASE
                              WHEN from_peer_id IS NOT NULL THEN NOW()
                              ELSE reply_delivered_at
                          END
                    WHERE message_id = $1
                      AND to_peer_id = $2"#,
            )
            .bind(message_id)
            .bind(to_peer_id)
            .bind(terminal_state)
            .execute(&mut *tx)
            .await
            .map_err(|error| {
                tracing::warn!(error = %error, "mesh reply settlement update failed");
                BindingStoreUnavailable
            })?;
            sqlx::query("SELECT pg_notify('mesh_agent_messages', $1)")
                .bind(message_id)
                .execute(&mut *tx)
                .await
                .map_err(|error| {
                    tracing::warn!(error = %error, "mesh reply settlement notify failed");
                    BindingStoreUnavailable
                })?;
        }
        tx.commit().await.map_err(|error| {
            tracing::warn!(error = %error, "mesh reply settlement commit failed");
            BindingStoreUnavailable
        })?;
        Ok(Some(MeshReplyTarget {
            message_id: message_id.to_owned(),
            org_id: row.org_id,
            from_peer_id: row.from_peer_id,
            from_peer_creator_user_id: row.from_peer_creator_user_id,
            to_peer_id: row.to_peer_id,
            to_peer_name: row.to_peer_name,
            to_session_id: row.to_session_id,
            notify_sender_session: (!row.notify_sender_session.is_empty())
                .then_some(row.notify_sender_session),
            already_delivered: row.already_delivered,
        }))
    }

    async fn is_locked_network_policy(
        &self,
        environment_id: &str,
    ) -> Result<bool, BindingStoreUnavailable> {
        sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 FROM platform_environment_network_policies \
                  WHERE environment_id = $1 AND builtin = 'locked' \
             )",
        )
        .bind(environment_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|error| {
            tracing::warn!(error = %error, "locked network policy lookup failed");
            BindingStoreUnavailable
        })
    }
}

/// The environment's exposed application ports, ascending and distinct:
/// the set its daemon serves on its tailnet address. A port whose removal
/// was requested is no longer exposed, and the desktop's port and the
/// browser's debugging port never are, even from a row published before
/// they were reserved.
pub async fn exposed_app_ports(
    pool: &sqlx::PgPool,
    environment_id: &str,
) -> Result<Vec<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT port FROM environment_ports \
         WHERE environment_id = $1 AND deletion_requested_at IS NULL \
           AND port BETWEEN 1 AND 65535 AND port <> ALL($2) \
         ORDER BY port",
    )
    .bind(environment_id)
    .bind(
        codewire_daemon_proto::UNPUBLISHED_WORKLOAD_PORTS
            .map(i32::from)
            .to_vec(),
    )
    .fetch_all(pool)
    .await
}

/// One audience registered with a file name: the token the daemon keeps at
/// `/codewire/run/identity/<file_name>.jwt`.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct IdentityFileRow {
    pub audience: String,
    pub file_name: String,
}

/// The file audiences of `environment_id`'s own organization, by file name.
/// The organization comes from the environment, so no other organization's
/// audiences are ever listed.
pub async fn identity_file_audiences(
    pool: &sqlx::PgPool,
    environment_id: &str,
) -> Result<Vec<IdentityFileRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.audience, a.file_name FROM identity_audiences a \
         JOIN environments e ON e.org_id = a.org_id \
         WHERE e.id = $1 AND a.file_name IS NOT NULL \
         ORDER BY a.file_name",
    )
    .bind(environment_id)
    .fetch_all(pool)
    .await
}

/// The SSH host public key recorded by the Pod `environment_id` is currently
/// bound to, with the generation it was recorded at, for the authenticated
/// known-hosts read. `None` when the environment has no live binding or its
/// bound Pod has not recorded a key: a released or replaced Pod's key is
/// never returned.
pub async fn current_host_key(
    pool: &sqlx::PgPool,
    environment_id: &str,
) -> Result<Option<(i64, String)>, sqlx::Error> {
    Ok(current_host_key_with_pod(pool, environment_id)
        .await?
        .map(|(generation, _, key)| (generation, key)))
}

/// The SSH host public key recorded for the environment's currently bound Pod,
/// together with its operation generation and Pod UID.
pub async fn current_host_key_with_pod(
    pool: &sqlx::PgPool,
    environment_id: &str,
) -> Result<Option<(i64, String, String)>, sqlx::Error> {
    sqlx::query_as(
        r#"SELECT k.operation_generation, k.pod_uid, k.public_key
             FROM sandbox_environment_backend b
             JOIN sandbox_workspace_bindings w
               ON w.environment_id = b.environment_id
              AND w.pod_uid = b.pod_uid
              AND w.released_at IS NULL
             JOIN sandbox_ssh_host_keys k
               ON k.environment_id = b.environment_id
              AND k.pod_uid = b.pod_uid
            WHERE b.environment_id = $1"#,
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await
}

fn live_binding_from_row(
    LiveBindingRow {
        environment_id,
        pod_uid,
        namespace,
        pod_name,
        claim_uid,
        sandbox_uid,
        operation_generation,
        projection_selection_sha256,
        managed_credential_clients,
        credential_scope,
        environment_generation,
        isolation_tier,
        working_directory,
        environment,
        git_name,
        git_email,
        account_name,
        email,
        interception,
        bound_secrets,
        has_access_profile_binding,
        has_network_policy_assignment,
        has_lockdown_refusal,
    }: LiveBindingRow,
) -> Result<LiveBinding, BindingStoreUnavailable> {
    // The schema constrains the scope; anything else is a broken store.
    let credential_scope =
        WorkspaceCredentialScope::parse(&credential_scope).ok_or(BindingStoreUnavailable)?;
    Ok(LiveBinding {
        environment_id,
        pod_uid,
        namespace,
        pod_name,
        claim_uid,
        sandbox_uid,
        operation_generation,
        projection_selection_sha256,
        managed_credential_clients,
        credential_scope,
        environment_generation,
        isolation_tier,
        working_directory,
        defaults: bind_defaults(environment, git_name, git_email, account_name, email),
        interception,
        bound_hosts: recorded_hosts(bound_secrets.as_deref())?,
        has_access_profile_binding,
        has_network_policy_assignment,
        has_lockdown_refusal,
    })
}

/// Every host the Pod's first-bind record of bound secrets names, sorted
/// and each once. A record that doesn't read back is a broken store, never
/// an empty one: its hosts would then go unbound and unserved.
fn recorded_hosts(stored: Option<&str>) -> Result<Vec<String>, BindingStoreUnavailable> {
    let Some(stored) = stored else {
        return Ok(Vec::new());
    };
    let recorded: Vec<FirstBindSecret> =
        serde_json::from_str(stored).map_err(|_| BindingStoreUnavailable)?;
    let hosts: std::collections::BTreeSet<String> = recorded
        .into_iter()
        .flat_map(|secret| secret.hosts)
        .collect();
    Ok(hosts.into_iter().collect())
}

/// The daemon's defaults from the bind statement's columns. A missing or
/// null `environment` is the empty map, as setup writes it; anything that is
/// not a string map sends no defaults at all.
fn bind_defaults(
    environment: Option<serde_json::Value>,
    git_name: Option<String>,
    git_email: Option<String>,
    account_name: Option<String>,
    email: Option<String>,
) -> Option<BindDefaults> {
    let mut environment: std::collections::BTreeMap<String, String> = match environment {
        None | Some(serde_json::Value::Null) => Default::default(),
        Some(value) => serde_json::from_value(value).ok()?,
    };
    environment.remove(codewire_daemon::HOME_ROOT_ENV);
    let git = email.map(|email| {
        let name = resolve_git_field(git_name.as_deref(), account_name.as_deref(), &email);
        let email = git_email
            .filter(|git_email| !git_email.is_empty())
            .unwrap_or(email);
        (email, name)
    });
    Some(BindDefaults { environment, git })
}

pub fn resolve_git_field(
    git_name: Option<&str>,
    account_name: Option<&str>,
    email: &str,
) -> String {
    if let Some(n) = git_name
        && !n.is_empty()
    {
        return n.to_string();
    }
    if let Some(n) = account_name
        && !n.is_empty()
    {
        return n.to_string();
    }
    if let Some(idx) = email.find('@')
        && idx > 0
    {
        return email[..idx].to_string();
    }
    email.to_string()
}

/// Fan-out from the one process-wide listener to the waiter for a Pod UID.
/// Each request holds the only in-flight slot for its Pod UID, so there is at
/// most one waiter per key; `notify_one` keeps a wakeup that arrives between
/// a waiter's query and its wait.
#[derive(Default)]
pub struct BindingNotifications {
    waiters: Mutex<HashMap<String, Arc<Notify>>>,
}

/// In-process wakeup hub for host-key recording, keyed by environment ID.
pub type HostKeyNotifications = BindingNotifications;

/// In-process wakeup hub for first-bind interception decisions, keyed by Pod UID.
pub type InterceptionNotifications = BindingNotifications;

impl BindingNotifications {
    pub fn subscribe(self: &Arc<Self>, pod_uid: &str) -> BindingSubscription {
        let notify = self
            .waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(pod_uid.to_owned())
            .or_default()
            .clone();
        BindingSubscription {
            notifications: self.clone(),
            pod_uid: pod_uid.to_owned(),
            notify,
        }
    }

    /// Wakes the waiter for `pod_uid`, if any.
    pub fn notify(&self, pod_uid: &str) {
        if let Some(notify) = self
            .waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(pod_uid)
        {
            notify.notify_one();
        }
    }

    /// Wakes all waiters registered on `key`, if any.
    pub fn notify_all(&self, key: &str) {
        if let Some(notify) = self
            .waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(key)
        {
            notify.notify_waiters();
        }
    }

    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.waiters.lock().unwrap().len()
    }
}

pub struct BindingSubscription {
    notifications: Arc<BindingNotifications>,
    pod_uid: String,
    notify: Arc<Notify>,
}

impl BindingSubscription {
    pub async fn notified(&self) {
        self.notify.notified().await;
    }

    /// Returns a `Notified` future that can be `enable()`-d before a database
    /// check so `notify_all` never misses a concurrent wakeup.
    pub(crate) fn notified_future(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

impl Drop for BindingSubscription {
    fn drop(&mut self) {
        let mut waiters = self
            .notifications
            .waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The map and this subscription hold the only references.
        if waiters.get(&self.pod_uid).is_some_and(|notify| {
            Arc::ptr_eq(notify, &self.notify) && Arc::strong_count(notify) <= 2
        }) {
            waiters.remove(&self.pod_uid);
        }
    }
}

/// Runs the process-wide `LISTEN workspace_bindings` loop on `pool`,
/// reconnecting after failures. Payloads that are not canonical UIDs are
/// ignored.
pub fn spawn_binding_notification_listener(
    pool: PgPool,
    notifications: Arc<BindingNotifications>,
) -> tokio::task::JoinHandle<()> {
    spawn_binding_and_host_key_notification_listener(
        pool,
        notifications,
        Arc::new(HostKeyNotifications::default()),
    )
}

/// Runs the process-wide `LISTEN workspace_bindings` + `LISTEN workspace_host_keys`
/// loop on `pool`, waking binding waiters and access-proof host-key waiters.
pub fn spawn_binding_and_host_key_notification_listener(
    pool: PgPool,
    notifications: Arc<BindingNotifications>,
    host_keys: Arc<HostKeyNotifications>,
) -> tokio::task::JoinHandle<()> {
    spawn_workspace_binding_notification_listeners(
        pool,
        notifications,
        host_keys,
        Arc::new(InterceptionNotifications::default()),
    )
}

/// Runs the single process-wide PostgreSQL `LISTEN` loop for workspace
/// bindings, host keys, and first-bind interception decisions.
pub fn spawn_workspace_binding_notification_listeners(
    pool: PgPool,
    notifications: Arc<BindingNotifications>,
    host_keys: Arc<HostKeyNotifications>,
    interception: Arc<InterceptionNotifications>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Err(error) = listen(&pool, &notifications, &host_keys, &interception).await {
                tracing::warn!(error = %error, "workspace binding notification listener failed");
            }
            tokio::time::sleep(LISTENER_RETRY).await;
        }
    })
}

async fn listen(
    pool: &PgPool,
    notifications: &BindingNotifications,
    host_keys: &HostKeyNotifications,
    interception: &InterceptionNotifications,
) -> anyhow::Result<()> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.eager_reconnect(false);
    listener.listen(WORKSPACE_BINDINGS_CHANNEL).await?;
    listener.listen(WORKSPACE_HOST_KEYS_CHANNEL).await?;
    listener.listen(WORKSPACE_INTERCEPTION_CHANNEL).await?;
    loop {
        let Some(notification) = codewire_server_core::db::recv_with_heartbeat(
            &mut listener,
            codewire_server_core::db::LISTENER_HEARTBEAT_INTERVAL,
            codewire_server_core::db::LISTENER_PROBE_TIMEOUT,
        )
        .await?
        else {
            anyhow::bail!("workspace binding notification listener connection lost");
        };
        let payload = notification.payload();
        if super::authorize::canonical_uid(payload) {
            match notification.channel() {
                WORKSPACE_BINDINGS_CHANNEL => {
                    notifications.notify(payload);
                    interception.notify_all(payload);
                }
                WORKSPACE_HOST_KEYS_CHANNEL => host_keys.notify(payload),
                WORKSPACE_INTERCEPTION_CHANNEL => interception.notify_all(payload),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
#[path = "database_tests.rs"]
mod database_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const POD: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52";

    #[tokio::test]
    async fn a_notification_between_query_and_wait_is_kept() {
        let notifications = Arc::new(BindingNotifications::default());
        let subscription = notifications.subscribe(POD);
        notifications.notify(POD);
        tokio::time::timeout(Duration::from_secs(1), subscription.notified())
            .await
            .expect("stored wakeup");
        drop(subscription);
        assert_eq!(notifications.waiting(), 0);
        // No subscriber: nothing is stored for a later request.
        notifications.notify(POD);
        assert_eq!(notifications.waiting(), 0);
    }

    #[test]
    fn rows_with_an_unknown_scope_are_refused() {
        let row = |scope: &str| -> LiveBindingRow {
            LiveBindingRow {
                environment_id: "550e8400-e29b-41d4-a716-446655440000".into(),
                pod_uid: POD.into(),
                namespace: "sandboxes".into(),
                pod_name: "workspace".into(),
                claim_uid: "c0ffee00-0bd2-4f11-8b16-9c239851eb52".into(),
                sandbox_uid: "5a4db0c5-0bd2-4f11-8b16-9c239851eb52".into(),
                operation_generation: 3,
                projection_selection_sha256: None,
                managed_credential_clients: String::new(),
                credential_scope: scope.into(),
                environment_generation: 7,
                isolation_tier: "standard".into(),
                working_directory: "/workspace/app".into(),
                environment: None,
                git_name: None,
                git_email: None,
                account_name: None,
                email: None,
                interception: None,
                bound_secrets: None,
                has_access_profile_binding: false,
                has_network_policy_assignment: false,
                has_lockdown_refusal: false,
            }
        };
        assert_eq!(
            live_binding_from_row(row("pod")).unwrap().credential_scope,
            WorkspaceCredentialScope::Pod
        );
        assert_eq!(
            live_binding_from_row(row("node")),
            Err(BindingStoreUnavailable)
        );
    }

    /// A Pod binds the hosts its first-bind record names, each once; one
    /// with no record binds none, and a record that doesn't read back is a
    /// broken store, never an empty one (#4003).
    #[test]
    fn a_bindings_bound_hosts_are_its_records() {
        assert_eq!(recorded_hosts(None), Ok(Vec::new()));
        assert_eq!(recorded_hosts(Some("[]")), Ok(Vec::new()));
        let secret = |key: &str, hosts: &[&str]| FirstBindSecret {
            path: "/org-secrets/0f8a4c1e3b2d4e5f8a9b1c2d3e4f5a6b".into(),
            key: key.into(),
            binding_id: "00000000-0000-0000-0000-000000000007".into(),
            binding_generation: 1,
            prefix: None,
            hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
        };
        let stored = serde_json::to_string(&[
            secret("B_TOKEN", &["api.b.com", "api.a.com"]),
            secret("C_TOKEN", &["api.c.com"]),
        ])
        .unwrap();
        assert_eq!(
            recorded_hosts(Some(&stored)),
            Ok(vec![
                "api.a.com".into(),
                "api.b.com".into(),
                "api.c.com".into()
            ])
        );
        assert_eq!(
            recorded_hosts(Some("{\"hosts\":[]}")),
            Err(BindingStoreUnavailable)
        );
    }
    /// #3684: what the daemon is told to write on every bind.
    #[test]
    fn bind_defaults_follow_the_saved_project_and_the_creators_git_author() {
        let defaults = |environment,
                        git_name: Option<&str>,
                        git_email: Option<&str>,
                        name: Option<&str>,
                        email: Option<&str>| {
            bind_defaults(
                environment,
                git_name.map(str::to_owned),
                git_email.map(str::to_owned),
                name.map(str::to_owned),
                email.map(str::to_owned),
            )
        };
        // No declared environment is the empty map, as setup writes it.
        let empty = defaults(None, None, None, None, None).expect("defaults");
        assert!(empty.environment.is_empty());
        assert_eq!(empty.git, None);
        assert_eq!(
            defaults(Some(serde_json::Value::Null), None, None, None, None)
                .expect("defaults")
                .environment
                .len(),
            0
        );
        // The Git author resolves as setup resolves it, and CODEWIRE_HOME_ROOT
        // is stripped so a project can never redirect daemon defaults writes.
        let set = defaults(
            Some(serde_json::json!({
                "APP_MODE": "test",
                "HOME": "/tmp/project-home",
                codewire_daemon::HOME_ROOT_ENV: "/tmp/spoof-home",
            })),
            Some("Git Name"),
            Some("git@example.invalid"),
            Some("Account"),
            Some("account@example.invalid"),
        )
        .expect("defaults");
        assert_eq!(set.environment["APP_MODE"], "test");
        assert_eq!(set.environment["HOME"], "/tmp/project-home");
        assert!(!set.environment.contains_key(codewire_daemon::HOME_ROOT_ENV));
        assert_eq!(
            set.git,
            Some(("git@example.invalid".into(), "Git Name".into()))
        );
        assert_eq!(
            defaults(None, Some(""), Some(""), None, Some("user@example.invalid"))
                .expect("defaults")
                .git,
            Some(("user@example.invalid".into(), "user".into()))
        );
        // Anything that is not a string map sends no defaults: setup writes them.
        assert!(defaults(Some(serde_json::json!({"A": 1})), None, None, None, None).is_none());
        assert!(defaults(Some(serde_json::json!("A")), None, None, None, None).is_none());
    }

    #[test]
    fn binding_pool_max_connections_defaults_and_validates_bounds() {
        assert_eq!(parse_binding_pool_max_connections(None).unwrap(), 40);
        assert_eq!(parse_binding_pool_max_connections(Some("")).unwrap(), 40);
        assert_eq!(
            parse_binding_pool_max_connections(Some(" 16 ")).unwrap(),
            16
        );
        assert_eq!(parse_binding_pool_max_connections(Some("4")).unwrap(), 4);
        assert_eq!(parse_binding_pool_max_connections(Some("40")).unwrap(), 40);
        assert!(parse_binding_pool_max_connections(Some("0")).is_err());
        assert!(parse_binding_pool_max_connections(Some("3")).is_err());
        assert!(parse_binding_pool_max_connections(Some("41")).is_err());
        assert!(parse_binding_pool_max_connections(Some("abc")).is_err());
    }
}
