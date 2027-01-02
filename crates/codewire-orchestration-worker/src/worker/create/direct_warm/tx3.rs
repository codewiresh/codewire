use std::time::Duration;

use sqlx::Acquire as _;

use super::super::super::activity_authority::ActivityAuthority;
use super::super::super::env_data::EnvironmentRow;
use super::super::super::environment_auth::{WorkspaceCredentialScope, daemon_credential_for};
use super::super::super::setup::DaemonReadiness;
use super::super::super::start_timing::with_since_accepted;
use super::super::{
    CreateHandover, DirectCreateApiSnapshot, ReconciledRuntime, front_door_hosts, readiness_wait,
};
use crate::network_policies::RawEgressEnforcement;
use crate::runtime::{BoundPodHint, Placement, RuntimeDriver};
use crate::sandbox::direct_pool::{direct_claim_name, store::WarmPoolSlotRow};
use crate::sandbox::host_keys::RecordedHostKeys;
use crate::worker::WorkerContext;

/// Proves SSH access on a freshly bound direct warm-Pod, skipping the two
/// front-door/bound-secret refusal DB polling queries on plain creates that
/// carry neither credentials nor bound secrets.
#[allow(clippy::too_many_arguments)]
pub(super) async fn prove_direct_warm_access(
    ctx: &WorkerContext,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    env: &EnvironmentRow,
    host_keys: &RecordedHostKeys<'_>,
    bound_pod_rx: tokio::sync::watch::Receiver<Option<BoundPodHint>>,
) -> anyhow::Result<String> {
    let env_id = env.id.as_str();
    let timeout = super::super::ready_timeout_for_environment(&ctx.sandbox_cfg, env);
    let needs_refusal_watch =
        !env.project_spec.secrets.is_empty() || env.project_spec.credentials.is_some();
    if needs_refusal_watch {
        readiness_wait(front_door_hosts::prove_access_fast(
            ctx,
            placement,
            env_id,
            timeout,
            host_keys,
            Some(bound_pod_rx),
        ))
        .await
    } else {
        readiness_wait(runtime.prove_access_fast(
            placement,
            env_id,
            timeout,
            host_keys,
            ctx.host_key_notifications.clone(),
            Some(bound_pod_rx),
        ))
        .await
    }
}

/// Adaptive TCP connect timeouts for the inline direct warm-Pod daemon
/// readiness probe (`DirectDaemonRead`). A healthy in-cluster TCP handshake
/// finishes in < 2 ms, whereas a SYN dropped while Cilium regenerates the
/// freshly claimed Pod's BPF policy would otherwise stall for Linux's 1 s SYN
/// RTO under the default 5 s `DAEMON_CONNECT_TIMEOUT`.
const DIRECT_DAEMON_CONNECT_TIMEOUT_STEPS: [Duration; 5] = [
    Duration::from_millis(35),
    Duration::from_millis(60),
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
];

fn direct_daemon_connect_timeout(attempt: usize) -> Duration {
    DIRECT_DAEMON_CONNECT_TIMEOUT_STEPS
        .get(attempt)
        .copied()
        .unwrap_or(Duration::from_millis(500))
}

/// Reads daemon readiness directly from a freshly bound direct warm-Pod using
/// its in-memory Pod-scoped credential, avoiding a redundant
/// `sandbox_workspace_bindings` query on every create and retry.
pub(super) struct DirectDaemonRead(tokio::task::JoinHandle<Option<DaemonReadiness>>);

impl DirectDaemonRead {
    pub(super) fn spawn(session_secret: &str, env_id: &str, slot: &WarmPoolSlotRow) -> Self {
        let token = daemon_credential_for(
            session_secret,
            env_id,
            &slot.pod_uid,
            WorkspaceCredentialScope::Pod,
        )
        .ok();
        let namespace = slot.namespace.clone();
        let env_id = env_id.to_owned();
        let pod_ip = slot.pod_ip.clone();
        Self(tokio::spawn(async move {
            let token = token?;
            let timeout = Duration::from_millis(2500);
            let deadline = tokio::time::Instant::now() + timeout;
            let retry_deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
            let mut attempt = 0usize;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return None;
                }
                let connect_timeout = direct_daemon_connect_timeout(attempt).min(remaining);
                attempt = attempt.saturating_add(1);
                let status = tokio::time::timeout(
                    remaining,
                    crate::daemon_rpc::environment_daemon_status_for_pod_with_token_with_connect_timeout(
                        &namespace,
                        &env_id,
                        &pod_ip,
                        token.clone(),
                        connect_timeout,
                    ),
                )
                .await;
                match status {
                    Ok(Ok(status)) => {
                        let defaults_generation = status
                            .diagnostics
                            .iter()
                            .find(|d| {
                                d.healthy
                                    && d.name
                                        == codewire_daemon_proto::WORKSPACE_DEFAULTS_DIAGNOSTIC
                            })
                            .and_then(|d| {
                                codewire_daemon_proto::workspace_defaults_generation(&d.message)
                            });
                        return Some(DaemonReadiness {
                            state: crate::daemon_rpc::daemon_state_token(status.state),
                            defaults_generation,
                            message: status.message,
                        });
                    }
                    Ok(Err(_)) if tokio::time::Instant::now() < retry_deadline => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    _ => return None,
                }
            }
        }))
    }

    pub(super) async fn finish(mut self) -> Option<DaemonReadiness> {
        (&mut self.0).await.ok().flatten()
    }
}

impl Drop for DirectDaemonRead {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) fn can_fast_path_noop_setup(
    env: &EnvironmentRow,
    slot_pod_uid: &str,
    proven_pod_uid: &str,
    daemon_ready: bool,
    defaults_generation: Option<i64>,
) -> bool {
    env.desired_state == "started"
        && !super::super::super::setup::project_spec_has_setup(&env.project_spec)
        && !proven_pod_uid.is_empty()
        && proven_pod_uid == slot_pod_uid
        && daemon_ready
        && defaults_generation.is_some()
}

pub(super) struct DirectCreateCommitEntries {
    pub(super) log_ids: Vec<String>,
    pub(super) log_phases: Vec<&'static str>,
    pub(super) log_statuses: Vec<&'static str>,
    pub(super) log_messages: Vec<String>,
    pub(super) log_metadatas: Vec<Option<serde_json::Value>>,
    pub(super) log_noop_only: Vec<bool>,
    pub(super) journal_ids: Vec<String>,
    pub(super) journal_kinds: Vec<&'static str>,
    pub(super) journal_actors: Vec<&'static str>,
    pub(super) journal_phases: Vec<&'static str>,
    pub(super) journal_statuses: Vec<&'static str>,
    pub(super) journal_from_states: Vec<Option<&'static str>>,
    pub(super) journal_to_states: Vec<Option<&'static str>>,
    pub(super) journal_checkpoints: Vec<Option<&'static str>>,
    pub(super) journal_reasons: Vec<String>,
    pub(super) journal_metadatas: Vec<Option<serde_json::Value>>,
    pub(super) journal_noop_only: Vec<bool>,
}

impl DirectCreateCommitEntries {
    pub(super) fn build(
        create_claim_meta: Option<serde_json::Value>,
        gateway_meta: Option<serde_json::Value>,
        daemon_msg_meta: Option<(String, serde_json::Value)>,
        accepted: Option<Duration>,
        setup_completed_inline: bool,
        positive_ttl: Option<i32>,
    ) -> Self {
        let transition_meta = serde_json::json!({
            "kind": "state_transition",
            "from": "creating",
            "to": "running",
        });
        let started_meta = serde_json::json!({ "kind": "started_at" });

        let mut log_ids = Vec::with_capacity(6);
        let mut log_phases = Vec::with_capacity(6);
        let mut log_statuses = Vec::with_capacity(6);
        let mut log_messages = Vec::with_capacity(6);
        let mut log_metadatas = Vec::with_capacity(6);
        let mut log_noop_only = Vec::with_capacity(6);
        if let Some(claim_meta) = create_claim_meta {
            log_ids.push(uuid::Uuid::new_v4().simple().to_string());
            log_phases.push("create_claim");
            log_statuses.push("completed");
            log_messages.push(String::new());
            log_metadatas.push(Some(claim_meta));
            log_noop_only.push(false);
        }
        log_ids.extend([
            uuid::Uuid::new_v4().simple().to_string(),
            uuid::Uuid::new_v4().simple().to_string(),
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().simple().to_string(),
        ]);
        log_phases.extend([
            "access_ready",
            "store_backend",
            "lifecycle_transition",
            "lifecycle_checkpoint",
            "mark_running",
        ]);
        log_statuses.extend([
            "completed",
            "completed",
            "completed",
            "completed",
            "completed",
        ]);
        log_messages.extend([
            String::new(),
            "Backend updated".to_owned(),
            "state transition creating -> running".to_owned(),
            "started timestamp recorded".to_owned(),
            "Sandbox running".to_owned(),
        ]);
        log_metadatas.extend([
            gateway_meta,
            None,
            Some(transition_meta.clone()),
            Some(started_meta.clone()),
            None,
        ]);
        log_noop_only.extend([false, false, false, false, false]);

        let mut entries = Self {
            log_ids,
            log_phases,
            log_statuses,
            log_messages,
            log_metadatas,
            log_noop_only,
            journal_ids: vec![
                uuid::Uuid::new_v4().to_string(),
                uuid::Uuid::new_v4().to_string(),
                uuid::Uuid::new_v4().to_string(),
            ],
            journal_kinds: vec!["transition", "checkpoint", "checkpoint"],
            journal_actors: vec!["lifecycle_service", "lifecycle_service", "worker"],
            journal_phases: vec![
                "lifecycle_transition",
                "lifecycle_checkpoint",
                "publish_setup",
            ],
            journal_statuses: vec!["completed", "completed", "completed"],
            journal_from_states: vec![Some("creating"), None, None],
            journal_to_states: vec![Some("running"), None, None],
            journal_checkpoints: vec![None, Some("started_at"), Some("publish_setup")],
            journal_reasons: vec![
                "state transition creating -> running".to_owned(),
                "started timestamp recorded".to_owned(),
                "Starting setup".to_owned(),
            ],
            journal_metadatas: vec![Some(transition_meta), Some(started_meta), None],
            journal_noop_only: vec![false, false, false],
        };

        if let Some((message, metadata)) = daemon_msg_meta {
            let label = if message.is_empty() {
                super::super::super::env_log::env_phase_label("daemon_ready").to_owned()
            } else {
                message
            };
            entries.push_log("daemon_ready", "completed", label, Some(metadata), false);
        }
        entries.push_log(
            "publish_setup",
            "completed",
            super::super::super::env_log::env_phase_label("publish_setup").to_owned(),
            None,
            false,
        );

        if setup_completed_inline {
            let health_label =
                super::super::super::env_log::env_phase_label("health_check").to_owned();
            let health_meta = Some(serde_json::json!({ "duration_ms": 0 }));
            let config_label =
                super::super::super::env_log::env_phase_label("configure_environment").to_owned();
            let complete_meta = with_since_accepted(None, accepted);

            entries.push_worker_checkpoint(
                "health_check",
                "started",
                health_label.clone(),
                None,
                true,
            );
            entries.push_worker_checkpoint(
                "health_check",
                "completed",
                health_label,
                health_meta,
                true,
            );
            entries.push_worker_checkpoint(
                "configure_environment",
                "started",
                config_label.clone(),
                None,
                true,
            );
            entries.push_worker_checkpoint(
                "configure_environment",
                "completed",
                config_label,
                Some(serde_json::json!({ "duration_ms": 0 })),
                true,
            );
            entries.push_worker_checkpoint(
                "complete",
                "completed",
                "Setup complete".to_owned(),
                complete_meta,
                true,
            );

            if let Some(ttl_seconds) = positive_ttl {
                let ttl_message = format!("scheduled shutdown after ttl {ttl_seconds}s");
                let ttl_meta = Some(serde_json::json!({
                    "kind": "shutdown_at",
                    "ttl_seconds": ttl_seconds,
                }));
                entries.push_log(
                    "lifecycle_checkpoint",
                    "completed",
                    ttl_message.clone(),
                    ttl_meta.clone(),
                    true,
                );
                entries.journal_ids.push(uuid::Uuid::new_v4().to_string());
                entries.journal_kinds.push("checkpoint");
                entries.journal_actors.push("lifecycle_service");
                entries.journal_phases.push("lifecycle_checkpoint");
                entries.journal_statuses.push("completed");
                entries.journal_from_states.push(None);
                entries.journal_to_states.push(None);
                entries.journal_checkpoints.push(Some("shutdown_at"));
                entries.journal_reasons.push(ttl_message);
                entries.journal_metadatas.push(ttl_meta);
                entries.journal_noop_only.push(true);
            }
        }

        entries
    }

    fn push_log(
        &mut self,
        phase: &'static str,
        status: &'static str,
        message: String,
        metadata: Option<serde_json::Value>,
        noop_only: bool,
    ) {
        self.log_ids.push(uuid::Uuid::new_v4().simple().to_string());
        self.log_phases.push(phase);
        self.log_statuses.push(status);
        self.log_messages.push(message);
        self.log_metadatas.push(metadata);
        self.log_noop_only.push(noop_only);
    }

    fn push_worker_checkpoint(
        &mut self,
        phase: &'static str,
        status: &'static str,
        message: String,
        metadata: Option<serde_json::Value>,
        noop_only: bool,
    ) {
        self.push_log(phase, status, message.clone(), metadata.clone(), noop_only);
        self.journal_ids.push(uuid::Uuid::new_v4().to_string());
        self.journal_kinds.push("checkpoint");
        self.journal_actors.push("worker");
        self.journal_phases.push(phase);
        self.journal_statuses.push(status);
        self.journal_from_states.push(None);
        self.journal_to_states.push(None);
        self.journal_checkpoints.push(Some(phase));
        self.journal_reasons.push(message);
        self.journal_metadatas.push(metadata);
        self.journal_noop_only.push(noop_only);
    }
}

/// Environment variable controlling whether transient `creating -> running`
/// commits in [`commit_single_pass_create_tx3`] use `SET LOCAL synchronous_commit = off`
/// (#8613). Enabled by default because the durable environment row is already
/// fsync'd by the insert transaction and Temporal/reconciler safely recovers
/// `creating` rows on a primary crash.
pub const PG_ASYNC_TRANSIENT_COMMIT_ENV: &str = "CODEWIRE_PG_ASYNC_TRANSIENT_COMMIT";

/// Parses `CODEWIRE_PG_ASYNC_TRANSIENT_COMMIT` (defaults to `true` when unset
/// or empty so Dev/Prod overlays require no mandatory env var).
pub(crate) fn parse_async_transient_commit(raw: Option<&str>) -> bool {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => true,
        Some(v) => !matches!(
            v.to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
    }
}

fn async_transient_commit_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        let raw = std::env::var(PG_ASYNC_TRANSIENT_COMMIT_ENV).ok();
        parse_async_transient_commit(raw.as_deref())
    })
}

/// Workspace binding state deferred from skipped `metal-v2` TX1 when
/// `inline_bound = true` (`SignedInlineBinding` already delivered over vsock
/// via `HostedMessage::Tokens`), folded atomically into TX3 (#8613).
pub(in super::super) struct DeferredMetalInlineBinding {
    pub operation_generation: i64,
    pub projection_selection_sha256: Option<String>,
    pub managed_credential_clients: String,
    pub host_public_key_openssh: Option<String>,
    pub bind_duration_ms: i64,
}

pub(in super::super) struct SinglePassCreateTarget {
    pub namespace: String,
    pub claim_name: String,
    pub claim_uid: String,
    pub pod_name: String,
    pub pod_uid: String,
    pub pod_ip: String,
    pub node_name: Option<String>,
}

/// Returned by single-statement TX3 when the folded fail-closed interception
/// check (`ca_given = true`, `bound_routes = true`, and
/// `front_door_hosts @> needed_hosts`) did not yet hold. Zero rows were
/// mutated; callers fall back to `verify_inline_interception_and_front_door`
/// before retrying TX3.
#[derive(Debug)]
pub(in super::super) struct InlineInterceptionNotReady;

impl std::fmt::Display for InlineInterceptionNotReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("inline interception CA trust or front-door hosts not yet ready")
    }
}

impl std::error::Error for InlineInterceptionNotReady {}

pub(in super::super) struct SinglePassCreateTx3Input {
    pub target: SinglePassCreateTarget,
    /// When `Some`, executes TX3 as a single atomic SQL statement (combining
    /// `set_config('synchronous_commit', 'off', true)`, generation-claim and
    /// environment `FOR UPDATE` fencing, optional deferred binding/host-key
    /// writes, backend/environment/logs/journal/claim/lease updates, and
    /// `pg_notify` into 1 Postgres RTT instead of 7).
    pub prefetched_env: Option<EnvironmentRow>,
    pub proven_pod_uid: String,
    pub create_claim_meta: Option<serde_json::Value>,
    pub gateway_meta: Option<serde_json::Value>,
    pub daemon_ready: bool,
    pub defaults_generation: Option<i64>,
    pub daemon_msg_meta: Option<(String, serde_json::Value)>,
    pub accepted: Option<Duration>,
    pub org_mutation_lease_id: Option<String>,
    pub created_audit_event: Option<crate::audit::Event>,
    pub deferred_metal_binding: Option<DeferredMetalInlineBinding>,
    pub inline_host_key: Option<String>,
    /// When `Some(needed_hosts)`, atomically requires
    /// `sandbox_pod_interception_trust.ca_given = true`,
    /// `sandbox_pod_front_door_hosts.bound_routes = true`, and
    /// `sandbox_pod_front_door_hosts.hosts @> needed_hosts` inside the
    /// single-statement TX3 before transitioning `creating -> running`.
    /// Fails closed with [`InlineInterceptionNotReady`] (mutating zero rows)
    /// when not yet satisfied.
    pub require_interception_hosts: Option<Vec<String>>,
}

pub(in super::super) struct DirectCreateTx3Input {
    pub slot: WarmPoolSlotRow,
    pub proven_pod_uid: String,
    pub gateway_meta: Option<serde_json::Value>,
    pub daemon_ready: bool,
    pub defaults_generation: Option<i64>,
    pub daemon_msg_meta: Option<(String, serde_json::Value)>,
    pub accepted: Option<Duration>,
    pub org_mutation_lease_id: Option<String>,
    pub created_audit_event: Option<crate::audit::Event>,
}

#[derive(sqlx::FromRow)]
struct Tx3CommitRow {
    complete_noop_setup: bool,
    setup_phase: i32,
    setup_complete: bool,
    egress_bind_pending: bool,
    claim_done: bool,
    lease_released: bool,
    state_changed_at: time::PrimitiveDateTime,
    started_at: Option<time::PrimitiveDateTime>,
    shutdown_at: Option<time::PrimitiveDateTime>,
    environment_operation_generation: i64,
    egress_state: Option<String>,
    egress_revision: Option<i32>,
    egress_digest: Option<Vec<u8>>,
    egress_reported_at: Option<time::OffsetDateTime>,
    egress_detail: Option<String>,
    egress_lockdown_refused: Option<bool>,
    egress_report_fresh: Option<bool>,
}

#[derive(sqlx::FromRow)]
struct Tx3SingleStatementRow {
    interception_ok: bool,
    authority_ok: bool,
    backend_updated: bool,
    complete_noop_setup: Option<bool>,
    setup_phase: Option<i32>,
    setup_complete: Option<bool>,
    egress_bind_pending: Option<bool>,
    claim_done: bool,
    lease_released: bool,
    state_changed_at: Option<time::PrimitiveDateTime>,
    started_at: Option<time::PrimitiveDateTime>,
    shutdown_at: Option<time::PrimitiveDateTime>,
    environment_operation_generation: Option<i64>,
    egress_state: Option<String>,
    egress_revision: Option<i32>,
    egress_digest: Option<Vec<u8>>,
    egress_reported_at: Option<time::OffsetDateTime>,
    egress_detail: Option<String>,
    egress_lockdown_refused: Option<bool>,
    egress_report_fresh: Option<bool>,
}

pub(in super::super) struct DirectCreateTx3Outcome {
    pub handover: CreateHandover,
    pub org_mutation_lease_released: bool,
    pub created_audit_recorded: bool,
}

pub(in super::super) async fn commit_direct_create_tx3(
    authority: &ActivityAuthority,
    input: DirectCreateTx3Input,
) -> anyhow::Result<DirectCreateTx3Outcome> {
    let claim_name = direct_claim_name(authority.environment_id());
    let target = SinglePassCreateTarget {
        namespace: input.slot.namespace,
        claim_name,
        claim_uid: input.slot.pod_uid.clone(),
        pod_name: input.slot.pod_name,
        pod_uid: input.slot.pod_uid,
        pod_ip: input.slot.pod_ip,
        node_name: (!input.slot.node_name.is_empty()).then_some(input.slot.node_name),
    };
    commit_single_pass_create_tx3(
        authority,
        SinglePassCreateTx3Input {
            target,
            prefetched_env: None,
            proven_pod_uid: input.proven_pod_uid,
            create_claim_meta: None,
            gateway_meta: input.gateway_meta,
            daemon_ready: input.daemon_ready,
            defaults_generation: input.defaults_generation,
            daemon_msg_meta: input.daemon_msg_meta,
            accepted: input.accepted,
            org_mutation_lease_id: input.org_mutation_lease_id,
            created_audit_event: input.created_audit_event,
            deferred_metal_binding: None,
            inline_host_key: None,
            require_interception_hosts: None,
        },
    )
    .await
}

/// Records an inline-bound `metal-v2` VM's SSH host public key inside TX3 when
/// TX1 was pre-committed before `POST /v1/vms` (before `TokensAck` returned the
/// host key), pruning any stale released keys for the environment in one query.
async fn apply_inline_host_key_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    env_id: &str,
    operation_generation: i64,
    pod_uid: &str,
    host_public_key_openssh: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"WITH pruned_keys AS (
               DELETE FROM sandbox_ssh_host_keys k
                WHERE k.environment_id = $1
                  AND k.pod_uid <> $2
                  AND NOT EXISTS (
                      SELECT 1 FROM sandbox_workspace_bindings w
                       WHERE w.environment_id = k.environment_id
                         AND w.pod_uid = k.pod_uid
                         AND w.released_at IS NULL
                  )
           )
           INSERT INTO sandbox_ssh_host_keys
               (environment_id, operation_generation, pod_uid, public_key)
           VALUES ($1, $3, $2, $4)
           ON CONFLICT (pod_uid) DO NOTHING"#,
    )
    .bind(env_id)
    .bind(pod_uid)
    .bind(operation_generation)
    .bind(host_public_key_openssh)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Folds the `metal-v2` inline-bound workspace binding, plain interception
/// trust, egress row, optional SSH host key, and claim bookkeeping into TX3
/// in one Postgres round-trip when `inline_bound = true` skipped TX1 (#8613).
async fn apply_deferred_metal_inline_binding_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    env_id: &str,
    target: &SinglePassCreateTarget,
    deferred: &DeferredMetalInlineBinding,
) -> anyhow::Result<()> {
    let rows_affected = sqlx::query(
        r#"WITH trust_ins AS (
               INSERT INTO sandbox_pod_interception_trust (pod_uid, ca_given)
               VALUES ($1, false)
               ON CONFLICT (pod_uid) DO NOTHING
           ),
           binding_ins AS (
               INSERT INTO sandbox_workspace_bindings
                   (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid,
                    workspace_pvc_uid, operation_generation, projection_selection_sha256,
                    managed_credential_clients, credential_scope,
                    interception, bound_secrets)
               VALUES ($1, $2, $3, $4, $5, $5, NULL, $6, $7, $8, 'pod', false, '[]'::jsonb)
               ON CONFLICT (pod_uid) DO NOTHING
           ),
           egress_ins AS (
               INSERT INTO sandbox_egress_enforcement (pod_uid, environment_id, node, state)
               VALUES ($1, $2, '', 'disconnected')
               ON CONFLICT (pod_uid) DO UPDATE
                  SET environment_id = EXCLUDED.environment_id,
                      lockdown_refusal = CASE
                          WHEN sandbox_egress_enforcement.environment_id IS DISTINCT FROM EXCLUDED.environment_id
                          THEN NULL ELSE sandbox_egress_enforcement.lockdown_refusal END
           ),
           pruned_keys AS (
               DELETE FROM sandbox_ssh_host_keys k
                WHERE $9::text IS NOT NULL
                  AND k.environment_id = $2
                  AND k.pod_uid <> $1
                  AND NOT EXISTS (
                      SELECT 1 FROM sandbox_workspace_bindings w
                       WHERE w.environment_id = k.environment_id
                         AND w.pod_uid = k.pod_uid
                         AND w.released_at IS NULL
                  )
           ),
           host_key_ins AS (
               INSERT INTO sandbox_ssh_host_keys
                   (environment_id, operation_generation, pod_uid, public_key)
               SELECT $2, $6, $1, $9
                WHERE $9::text IS NOT NULL
               ON CONFLICT (pod_uid) DO NOTHING
           )
           UPDATE sandbox_environment_backend
              SET sandbox_claim_name = $10,
                  sandbox_claim_uid = $5,
                  pod_uid = $1,
                  bound_at = now()
            WHERE environment_id = $2
              AND namespace = $3"#,
    )
    .bind(&target.pod_uid)
    .bind(env_id)
    .bind(&target.namespace)
    .bind(&target.pod_name)
    .bind(&target.claim_uid)
    .bind(deferred.operation_generation)
    .bind(&deferred.projection_selection_sha256)
    .bind(&deferred.managed_credential_clients)
    .bind(deferred.host_public_key_openssh.as_deref())
    .bind(&target.claim_name)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    anyhow::ensure!(
        rows_affected == 1,
        "sandbox backend row missing during deferred metal-v2 TX3 binding"
    );
    Ok(())
}

pub(in super::super) async fn commit_single_pass_create_tx3(
    authority: &ActivityAuthority,
    input: SinglePassCreateTx3Input,
) -> anyhow::Result<DirectCreateTx3Outcome> {
    if input.prefetched_env.is_some() {
        return commit_single_pass_create_tx3_single_statement(authority, input).await;
    }
    if input.require_interception_hosts.is_some() {
        return Err(InlineInterceptionNotReady.into());
    }
    let env_id = authority.environment_id();
    let SinglePassCreateTarget {
        namespace,
        claim_name,
        claim_uid,
        pod_name,
        pod_uid,
        pod_ip,
        node_name,
    } = input.target;

    let mut conn = authority.pool().acquire().await?;
    let mut tx = conn.begin().await?;
    if async_transient_commit_enabled() {
        sqlx::query("SET LOCAL synchronous_commit = off")
            .execute(&mut *tx)
            .await?;
    }
    let mut final_env = authority
        .lock_transaction_for_states_with_env(&mut tx, &["creating"])
        .await?;
    let target_for_deferred = SinglePassCreateTarget {
        namespace: namespace.clone(),
        claim_name: claim_name.clone(),
        claim_uid: claim_uid.clone(),
        pod_name: pod_name.clone(),
        pod_uid: pod_uid.clone(),
        pod_ip: pod_ip.clone(),
        node_name: node_name.clone(),
    };
    let mut deferred_bind_log: Option<serde_json::Value> = None;
    if let Some(deferred) = input.deferred_metal_binding.as_ref() {
        apply_deferred_metal_inline_binding_in_tx(&mut tx, env_id, &target_for_deferred, deferred)
            .await?;
        deferred_bind_log = with_since_accepted(
            Some(serde_json::json!({
                "duration_ms": deferred.bind_duration_ms,
                "namespace": namespace,
                "pod_uid": pod_uid,
                "inline_bound": true,
            })),
            input.accepted,
        );
    } else if let Some(host_key) = input.inline_host_key.as_deref() {
        apply_inline_host_key_in_tx(
            &mut tx,
            env_id,
            final_env.operation_generation,
            &pod_uid,
            host_key,
        )
        .await?;
    }
    let eligible_noop_setup = can_fast_path_noop_setup(
        &final_env,
        &pod_uid,
        &input.proven_pod_uid,
        input.daemon_ready,
        input.defaults_generation,
    );
    let needs_durable_setup = !eligible_noop_setup
        && final_env.desired_state == "started"
        && super::super::super::setup::project_spec_has_setup(&final_env.project_spec);
    let positive_ttl = eligible_noop_setup
        .then_some(final_env.ttl_seconds)
        .flatten()
        .filter(|ttl| *ttl > 0);
    let mut entries = DirectCreateCommitEntries::build(
        input.create_claim_meta,
        input.gateway_meta,
        input.daemon_msg_meta,
        input.accepted,
        eligible_noop_setup,
        positive_ttl,
    );
    if let Some(bind_meta) = deferred_bind_log {
        entries.push_log(
            "workspace_bind",
            "completed",
            String::new(),
            Some(bind_meta),
            false,
        );
    }

    let inline_claim_done = if eligible_noop_setup || needs_durable_setup {
        authority
            .inline_create_done_transition()
            .map(|(generation, active, done)| (generation, active.to_owned(), done))
    } else {
        None
    };
    let fold_org_lease_id = if eligible_noop_setup {
        input.org_mutation_lease_id.as_deref()
    } else {
        None
    };

    // Single-CTE TX3 write: lock + update `sandbox_environment_backend`,
    // transition `environments` to `running`, insert logs/journal, mark the
    // inline claim done, release the org mutation lease, and fire `pg_notify`
    // in one Postgres round-trip.
    let commit_row: Option<Tx3CommitRow> = sqlx::query_as(
        r#"WITH eligible AS (
               SELECT b.environment_id,
                      (
                          $7
                          AND b.setup_phase = 0
                          AND NOT b.setup_complete
                          AND b.setup_owner_generation IS NULL
                          AND b.setup_owner_activity_id IS NULL
                          AND b.setup_owner_attempt IS NULL
                          AND b.setup_owner_phase IS NULL
                          AND b.setup_owner_status IS NULL
                          AND b.setup_owner_pod_uid IS NULL
                          AND b.setup_owner_workflow_run_id IS NULL
                          AND $8::bigint IS NOT NULL
                          AND EXISTS(
                              SELECT 1
                                FROM sandbox_workspace_bindings sb
                               WHERE sb.environment_id = b.environment_id
                                 AND sb.pod_uid = b.pod_uid
                                 AND sb.released_at IS NULL
                                 AND sb.operation_generation = $8
                          )
                      ) AS complete_noop_setup
                 FROM sandbox_environment_backend b
                WHERE b.environment_id = $3
                  AND b.namespace = $4
                  AND b.sandbox_claim_uid = $5
                  AND b.pod_uid = $6
                  FOR UPDATE OF b
           ),
           backend_upd AS (
               UPDATE sandbox_environment_backend b
                  SET pod_ip = $1,
                      pod_name = $2,
                      node_name = COALESCE(NULLIF($31, ''), b.node_name),
                      setup_phase = CASE WHEN e.complete_noop_setup THEN 2 ELSE b.setup_phase END,
                      setup_complete = CASE WHEN e.complete_noop_setup THEN true ELSE b.setup_complete END,
                      setup_error = CASE WHEN e.complete_noop_setup THEN NULL ELSE b.setup_error END
                 FROM eligible e
                WHERE b.environment_id = e.environment_id
               RETURNING b.environment_id,
                         e.complete_noop_setup,
                         b.setup_phase,
                         b.setup_complete,
                         COALESCE(b.bound_at > now() - interval '30 seconds', false) AS egress_bind_pending
           ),
           env_upd AS (
               UPDATE environments
                  SET state = 'running',
                      state_changed_at = NOW(),
                      started_at = NOW(),
                      stopped_at = NULL,
                      last_activity_at = NOW(),
                      error_reason = NULL,
                      error_code = NULL,
                      restart_pending_cause = NULL,
                      shutdown_at = CASE
                          WHEN b.complete_noop_setup AND $26::double precision IS NOT NULL
                          THEN NOW() + make_interval(secs => $26)
                          ELSE shutdown_at
                      END
                 FROM backend_upd b
                WHERE environments.id = b.environment_id
                  AND environments.state = 'creating'
               RETURNING environments.id,
                         environments.state_changed_at,
                         environments.started_at,
                         environments.shutdown_at,
                         environments.environment_operation_generation,
                         b.complete_noop_setup,
                         b.setup_phase,
                         b.setup_complete,
                         b.egress_bind_pending
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata, created_at)
               SELECT l.id, e.id, l.phase, l.status, l.message, l.metadata,
                      NOW() + ((l.ord - 1) * INTERVAL '1 microsecond')
                 FROM env_upd e
                 CROSS JOIN UNNEST(
                     $9::text[], $10::text[], $11::text[], $12::text[], $13::jsonb[], $14::bool[]
                 ) WITH ORDINALITY AS l(id, phase, status, message, metadata, noop_only, ord)
                WHERE NOT l.noop_only OR e.complete_noop_setup
           ),
           journal_ins AS (
               INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status,
                    from_state, to_state, checkpoint, reason, metadata)
               SELECT j.id, e.id, j.kind, j.actor, j.phase, j.status,
                      j.from_state, j.to_state, j.checkpoint, j.reason, j.metadata
                 FROM env_upd e
                 CROSS JOIN UNNEST(
                     $15::text[], $16::text[], $17::text[], $18::text[], $19::text[],
                     $20::text[], $21::text[], $22::text[], $23::text[], $24::jsonb[], $25::bool[]
                 ) AS j(
                     id, kind, actor, phase, status,
                     from_state, to_state, checkpoint, reason, metadata, noop_only
                 )
                WHERE NOT j.noop_only OR e.complete_noop_setup
           ),
           claim_done AS (
               UPDATE environment_operation_generation_claims
                  SET workflow_run_id = $29
                WHERE $27::bigint IS NOT NULL
                  AND environment_id = $3
                  AND generation = $27
                  AND workflow_run_id = $28
                  AND EXISTS(SELECT 1 FROM env_upd WHERE complete_noop_setup OR $32::bool)
               RETURNING environment_id
           ),
           lease_rel AS (
               UPDATE organization_mutation_leases
                  SET state = 'released',
                      released_at = NOW(),
                      updated_at = NOW()
                WHERE $30::text IS NOT NULL
                  AND id = $30
                  AND state = 'active'
                  AND EXISTS(SELECT 1 FROM env_upd WHERE complete_noop_setup)
               RETURNING id
           ),
           notified AS (
               SELECT pg_notify('environment_logs', e.id),
                      CASE
                          WHEN EXISTS(
                              SELECT 1
                                FROM sandbox_workspace_bindings sb
                               WHERE sb.environment_id = e.id
                                 AND sb.pod_uid = $6
                                 AND sb.released_at IS NULL
                                 AND sb.projection_selection_sha256 IS NOT NULL
                          )
                          THEN pg_notify('credential_relay_bindings', e.id)
                      END,
                      e.id
                 FROM env_upd e
           )
           SELECT u.complete_noop_setup,
                  u.setup_phase,
                  u.setup_complete,
                  u.egress_bind_pending,
                  EXISTS(SELECT 1 FROM claim_done) AS claim_done,
                  EXISTS(SELECT 1 FROM lease_rel) AS lease_released,
                  u.state_changed_at,
                  u.started_at,
                  u.shutdown_at,
                  u.environment_operation_generation,
                  se.state AS egress_state,
                  se.revision AS egress_revision,
                  se.digest AS egress_digest,
                  se.reported_at AS egress_reported_at,
                  se.detail AS egress_detail,
                  se.lockdown_refusal IS NOT NULL AS egress_lockdown_refused,
                  se.reported_at > now() - interval '15 minutes' AS egress_report_fresh
             FROM notified
             JOIN env_upd u ON u.id = notified.id
             LEFT JOIN sandbox_egress_enforcement se
                    ON se.pod_uid = $6 AND se.environment_id = u.id"#,
    )
    .bind(&pod_ip)
    .bind(&pod_name)
    .bind(env_id)
    .bind(&namespace)
    .bind(&claim_uid)
    .bind(&pod_uid)
    .bind(eligible_noop_setup)
    .bind(input.defaults_generation)
    .bind(&entries.log_ids)
    .bind(&entries.log_phases)
    .bind(&entries.log_statuses)
    .bind(&entries.log_messages)
    .bind(&entries.log_metadatas)
    .bind(&entries.log_noop_only)
    .bind(&entries.journal_ids)
    .bind(&entries.journal_kinds)
    .bind(&entries.journal_actors)
    .bind(&entries.journal_phases)
    .bind(&entries.journal_statuses)
    .bind(&entries.journal_from_states)
    .bind(&entries.journal_to_states)
    .bind(&entries.journal_checkpoints)
    .bind(&entries.journal_reasons)
    .bind(&entries.journal_metadatas)
    .bind(&entries.journal_noop_only)
    .bind(positive_ttl.map(f64::from))
    .bind(
        inline_claim_done
            .as_ref()
            .map(|(generation, _, _)| *generation),
    )
    .bind(
        inline_claim_done
            .as_ref()
            .map(|(_, active, _)| active.as_str()),
    )
    .bind(inline_claim_done.as_ref().map(|(_, _, done)| done.as_str()))
    .bind(fold_org_lease_id)
    .bind(node_name.as_deref())
    .bind(needs_durable_setup)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(commit_row) = commit_row else {
        anyhow::bail!("direct warm backend changed before transition to running");
    };
    let setup_completed_inline = commit_row.complete_noop_setup;

    tx.commit().await?;

    // Enqueue the best-effort `Created` audit event onto the async batched
    // writer after TX3 commits (falling back to a direct write when no batch
    // writer is installed, such as unit/DB tests) (#8613).
    let mut created_audit_recorded = false;
    if setup_completed_inline && let Some(event) = input.created_audit_event {
        match crate::audit::enqueue_or_record(authority.pool(), event).await {
            Ok(()) => created_audit_recorded = true,
            Err(error) => tracing::warn!(
                %error,
                environment_id = env_id,
                "audit log: inline create recording failed"
            ),
        }
    }

    let api_snapshot = DirectCreateApiSnapshot {
        state_changed_at: commit_row.state_changed_at,
        started_at: commit_row.started_at,
        shutdown_at: commit_row.shutdown_at,
        operation_generation: commit_row.environment_operation_generation,
        setup_phase: commit_row.setup_phase,
        setup_complete: commit_row.setup_complete,
        egress_enforcement: RawEgressEnforcement {
            lockdown_refused: commit_row.egress_lockdown_refused,
            state: commit_row.egress_state,
            fresh: commit_row.egress_report_fresh,
            bind_pending: commit_row.egress_bind_pending,
            detail: commit_row.egress_detail,
            revision: commit_row.egress_revision,
            digest: commit_row.egress_digest,
            reported_at: commit_row.egress_reported_at,
        },
    };

    final_env.state = "running".to_owned();
    final_env.never_ran = false;
    let reconciled = ReconciledRuntime {
        environment: final_env,
        namespace,
        claim_name,
        claim_uid,
        pod_name,
        pod_uid,
        pod_ip,
    };

    Ok(DirectCreateTx3Outcome {
        handover: CreateHandover {
            runtime: reconciled,
            proven_pod_uid: Some(input.proven_pod_uid),
            defaults_generation: input.defaults_generation,
            daemon_ready: input.daemon_ready,
            setup_completed: setup_completed_inline,
            needs_durable_setup: !setup_completed_inline && needs_durable_setup,
            inline_claim_marked_done: commit_row.claim_done,
            api_snapshot: Some(api_snapshot),
            pod_marks: None,
            inline_timing: None,
        },
        org_mutation_lease_released: commit_row.lease_released,
        created_audit_recorded,
    })
}

/// Single-statement atomic TX3 commit used when the caller already holds the
/// generation-1 [`EnvironmentRow`] in memory (for example `metal-v2` inline
/// create). Collapses `BEGIN`, `SET LOCAL synchronous_commit = off`,
/// `lock_claim`, `environments FOR UPDATE`, optional deferred workspace
/// binding / inline host-key writes, `sandbox_environment_backend` /
/// `environments` / `environment_logs` / `environment_lifecycle_journal` /
/// claim / org-lease updates, `pg_notify`, and `COMMIT` into 1 Postgres RTT.
async fn commit_single_pass_create_tx3_single_statement(
    authority: &ActivityAuthority,
    input: SinglePassCreateTx3Input,
) -> anyhow::Result<DirectCreateTx3Outcome> {
    let env_id = authority.environment_id();
    let mut final_env = input
        .prefetched_env
        .expect("single-statement TX3 requires prefetched_env");
    let SinglePassCreateTarget {
        namespace,
        claim_name,
        claim_uid,
        pod_name,
        pod_uid,
        pod_ip,
        node_name,
    } = input.target;

    let eligible_noop_setup = can_fast_path_noop_setup(
        &final_env,
        &pod_uid,
        &input.proven_pod_uid,
        input.daemon_ready,
        input.defaults_generation,
    );
    let needs_durable_setup = !eligible_noop_setup
        && final_env.desired_state == "started"
        && super::super::super::setup::project_spec_has_setup(&final_env.project_spec);
    let positive_ttl = eligible_noop_setup
        .then_some(final_env.ttl_seconds)
        .flatten()
        .filter(|ttl| *ttl > 0);
    let mut entries = DirectCreateCommitEntries::build(
        input.create_claim_meta,
        input.gateway_meta,
        input.daemon_msg_meta,
        input.accepted,
        eligible_noop_setup,
        positive_ttl,
    );
    if let Some(deferred) = input.deferred_metal_binding.as_ref() {
        let bind_meta = with_since_accepted(
            Some(serde_json::json!({
                "duration_ms": deferred.bind_duration_ms,
                "namespace": namespace,
                "pod_uid": pod_uid,
                "inline_bound": true,
            })),
            input.accepted,
        );
        entries.push_log(
            "workspace_bind",
            "completed",
            String::new(),
            bind_meta,
            false,
        );
    }

    let inline_claim_done = if eligible_noop_setup || needs_durable_setup {
        authority
            .inline_create_done_transition()
            .map(|(generation, active, done)| (generation, active.to_owned(), done))
    } else {
        None
    };
    let fold_org_lease_id = if eligible_noop_setup {
        input.org_mutation_lease_id.as_deref()
    } else {
        None
    };
    let has_deferred_binding = input.deferred_metal_binding.is_some();
    let host_key_to_insert = input
        .deferred_metal_binding
        .as_ref()
        .and_then(|d| d.host_public_key_openssh.as_deref())
        .or(input.inline_host_key.as_deref());
    let require_interception = input.require_interception_hosts.is_some();
    let required_front_door_hosts: &[String] =
        input.require_interception_hosts.as_deref().unwrap_or(&[]);

    let commit_row: Tx3SingleStatementRow = sqlx::query_as(
        r#"WITH sync_cfg AS MATERIALIZED (
               SELECT CASE
                          WHEN $33::bool THEN set_config('synchronous_commit', 'off', true)
                      END AS _sync
           ),
           interception_check AS MATERIALIZED (
               SELECT (
                   NOT $43::bool
                   OR (
                       COALESCE(t.ca_given, false)
                       AND COALESCE(f.bound_routes, false)
                       AND f.hosts IS NOT NULL
                       AND f.hosts @> $44::text[]
                   )
               ) AS ok
                 FROM (SELECT $6::text AS pod_uid) q
                 LEFT JOIN sandbox_pod_interception_trust t ON t.pod_uid = q.pod_uid
                 LEFT JOIN sandbox_pod_front_door_hosts f ON f.pod_uid = q.pod_uid
           ),
           claim_lock AS MATERIALIZED (
               SELECT workflow_run_id
                 FROM environment_operation_generation_claims
                WHERE environment_id = $3
                  AND generation = $34
                  AND EXISTS (SELECT 1 FROM interception_check WHERE ok)
                  FOR SHARE
           ),
           env_lock AS MATERIALIZED (
               SELECT e.id
                 FROM environments e
                WHERE e.id = $3
                  AND e.state = 'creating'
                  AND e.desired_state = $36
                  AND e.environment_operation_generation = $34
                  AND EXISTS (SELECT 1 FROM interception_check WHERE ok)
                  AND (
                      ($35::text IS NULL AND NOT EXISTS (SELECT 1 FROM claim_lock))
                      OR EXISTS (SELECT 1 FROM claim_lock WHERE workflow_run_id = $35)
                  )
                  FOR UPDATE OF e
           ),
           trust_ins AS (
               INSERT INTO sandbox_pod_interception_trust (pod_uid, ca_given)
               SELECT $6, false
                 FROM env_lock
                WHERE $37::bool
               ON CONFLICT (pod_uid) DO NOTHING
           ),
           binding_ins AS (
               INSERT INTO sandbox_workspace_bindings
                   (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid,
                    workspace_pvc_uid, operation_generation, projection_selection_sha256,
                    managed_credential_clients, credential_scope,
                    interception, bound_secrets)
               SELECT $6, e.id, $4, $2, $5, $5, NULL, $39, $40, $41, 'pod', false, '[]'::jsonb
                 FROM env_lock e
                WHERE $37::bool
               ON CONFLICT (pod_uid) DO NOTHING
               RETURNING pod_uid, operation_generation, projection_selection_sha256
           ),
           egress_ins AS (
               INSERT INTO sandbox_egress_enforcement (pod_uid, environment_id, node, state)
               SELECT $6, e.id, '', 'disconnected'
                 FROM env_lock e
                WHERE $37::bool
               ON CONFLICT (pod_uid) DO UPDATE
                  SET environment_id = EXCLUDED.environment_id,
                      lockdown_refusal = CASE
                          WHEN sandbox_egress_enforcement.environment_id IS DISTINCT FROM EXCLUDED.environment_id
                          THEN NULL ELSE sandbox_egress_enforcement.lockdown_refusal END
           ),
           pruned_keys AS (
               DELETE FROM sandbox_ssh_host_keys k
                WHERE $42::text IS NOT NULL
                  AND EXISTS (SELECT 1 FROM env_lock)
                  AND k.environment_id = $3
                  AND k.pod_uid <> $6
                  AND NOT EXISTS (
                      SELECT 1 FROM sandbox_workspace_bindings w
                       WHERE w.environment_id = k.environment_id
                         AND w.pod_uid = k.pod_uid
                         AND w.released_at IS NULL
                  )
           ),
           host_key_ins AS (
               INSERT INTO sandbox_ssh_host_keys
                   (environment_id, operation_generation, pod_uid, public_key)
               SELECT e.id, $34, $6, $42
                 FROM env_lock e
                WHERE $42::text IS NOT NULL
               ON CONFLICT (pod_uid) DO NOTHING
           ),
           eligible AS (
               SELECT b.environment_id,
                      (
                          $7
                          AND b.setup_phase = 0
                          AND NOT b.setup_complete
                          AND b.setup_owner_generation IS NULL
                          AND b.setup_owner_activity_id IS NULL
                          AND b.setup_owner_attempt IS NULL
                          AND b.setup_owner_phase IS NULL
                          AND b.setup_owner_status IS NULL
                          AND b.setup_owner_pod_uid IS NULL
                          AND b.setup_owner_workflow_run_id IS NULL
                          AND $8::bigint IS NOT NULL
                          AND (
                              ($37::bool AND EXISTS(
                                  SELECT 1
                                    FROM binding_ins bi
                                   WHERE bi.operation_generation = $8
                              ))
                              OR EXISTS(
                                  SELECT 1
                                    FROM sandbox_workspace_bindings sb
                                   WHERE sb.environment_id = b.environment_id
                                     AND sb.pod_uid = $6
                                     AND sb.released_at IS NULL
                                     AND sb.operation_generation = $8
                              )
                          )
                      ) AS complete_noop_setup
                 FROM sandbox_environment_backend b
                 JOIN env_lock el ON el.id = b.environment_id
                WHERE b.environment_id = $3
                  AND b.namespace = $4
                  AND (
                      $37::bool
                      OR (b.sandbox_claim_uid = $5 AND b.pod_uid = $6)
                  )
                  FOR UPDATE OF b
           ),
           backend_upd AS (
               UPDATE sandbox_environment_backend b
                  SET sandbox_claim_name = CASE WHEN $37::bool THEN $38 ELSE b.sandbox_claim_name END,
                      sandbox_claim_uid = CASE WHEN $37::bool THEN $5 ELSE b.sandbox_claim_uid END,
                      pod_uid = CASE WHEN $37::bool THEN $6 ELSE b.pod_uid END,
                      bound_at = CASE WHEN $37::bool THEN now() ELSE b.bound_at END,
                      pod_ip = $1,
                      pod_name = $2,
                      node_name = COALESCE(NULLIF($31, ''), b.node_name),
                      setup_phase = CASE WHEN e.complete_noop_setup THEN 2 ELSE b.setup_phase END,
                      setup_complete = CASE WHEN e.complete_noop_setup THEN true ELSE b.setup_complete END,
                      setup_error = CASE WHEN e.complete_noop_setup THEN NULL ELSE b.setup_error END
                 FROM eligible e
                WHERE b.environment_id = e.environment_id
               RETURNING b.environment_id,
                         e.complete_noop_setup,
                         b.setup_phase,
                         b.setup_complete,
                         COALESCE(b.bound_at > now() - interval '30 seconds', false) AS egress_bind_pending
           ),
           env_upd AS (
               UPDATE environments
                  SET state = 'running',
                      state_changed_at = NOW(),
                      started_at = NOW(),
                      stopped_at = NULL,
                      last_activity_at = NOW(),
                      error_reason = NULL,
                      error_code = NULL,
                      restart_pending_cause = NULL,
                      shutdown_at = CASE
                          WHEN b.complete_noop_setup AND $26::double precision IS NOT NULL
                          THEN NOW() + make_interval(secs => $26)
                          ELSE shutdown_at
                      END
                 FROM backend_upd b
                WHERE environments.id = b.environment_id
                  AND environments.state = 'creating'
               RETURNING environments.id,
                         environments.state_changed_at,
                         environments.started_at,
                         environments.shutdown_at,
                         environments.environment_operation_generation,
                         b.complete_noop_setup,
                         b.setup_phase,
                         b.setup_complete,
                         b.egress_bind_pending
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata, created_at)
               SELECT l.id, e.id, l.phase, l.status, l.message, l.metadata,
                      NOW() + ((l.ord - 1) * INTERVAL '1 microsecond')
                 FROM env_upd e
                 CROSS JOIN UNNEST(
                     $9::text[], $10::text[], $11::text[], $12::text[], $13::jsonb[], $14::bool[]
                 ) WITH ORDINALITY AS l(id, phase, status, message, metadata, noop_only, ord)
                WHERE NOT l.noop_only OR e.complete_noop_setup
           ),
           journal_ins AS (
               INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status,
                    from_state, to_state, checkpoint, reason, metadata)
               SELECT j.id, e.id, j.kind, j.actor, j.phase, j.status,
                      j.from_state, j.to_state, j.checkpoint, j.reason, j.metadata
                 FROM env_upd e
                 CROSS JOIN UNNEST(
                     $15::text[], $16::text[], $17::text[], $18::text[], $19::text[],
                     $20::text[], $21::text[], $22::text[], $23::text[], $24::jsonb[], $25::bool[]
                 ) AS j(
                     id, kind, actor, phase, status,
                     from_state, to_state, checkpoint, reason, metadata, noop_only
                 )
                WHERE NOT j.noop_only OR e.complete_noop_setup
           ),
           claim_done AS (
               UPDATE environment_operation_generation_claims
                  SET workflow_run_id = $29
                WHERE $27::bigint IS NOT NULL
                  AND environment_id = $3
                  AND generation = $27
                  AND workflow_run_id = $28
                  AND EXISTS(SELECT 1 FROM env_upd WHERE complete_noop_setup OR $32::bool)
               RETURNING environment_id
           ),
           lease_rel AS (
               UPDATE organization_mutation_leases
                  SET state = 'released',
                      released_at = NOW(),
                      updated_at = NOW()
                WHERE $30::text IS NOT NULL
                  AND id = $30
                  AND state = 'active'
                  AND EXISTS(SELECT 1 FROM env_upd WHERE complete_noop_setup)
               RETURNING id
           ),
           notified AS (
               SELECT pg_notify('environment_logs', e.id),
                      CASE
                          WHEN EXISTS(
                              SELECT 1
                                FROM binding_ins bi
                               WHERE bi.projection_selection_sha256 IS NOT NULL
                          )
                          OR EXISTS(
                              SELECT 1
                                FROM sandbox_workspace_bindings sb
                               WHERE sb.environment_id = e.id
                                 AND sb.pod_uid = $6
                                 AND sb.released_at IS NULL
                                 AND sb.projection_selection_sha256 IS NOT NULL
                          )
                          THEN pg_notify('credential_relay_bindings', e.id)
                      END,
                      e.id
                 FROM env_upd e
           )
           SELECT (SELECT ok FROM interception_check) AS interception_ok,
                  EXISTS(SELECT 1 FROM env_lock) AS authority_ok,
                  (u.id IS NOT NULL) AS backend_updated,
                  u.complete_noop_setup,
                  u.setup_phase,
                  u.setup_complete,
                  u.egress_bind_pending,
                  EXISTS(SELECT 1 FROM claim_done) AS claim_done,
                  EXISTS(SELECT 1 FROM lease_rel) AS lease_released,
                  u.state_changed_at,
                  u.started_at,
                  u.shutdown_at,
                  u.environment_operation_generation,
                  se.state AS egress_state,
                  se.revision AS egress_revision,
                  se.digest AS egress_digest,
                  se.reported_at AS egress_reported_at,
                  se.detail AS egress_detail,
                  se.lockdown_refusal IS NOT NULL AS egress_lockdown_refused,
                  se.reported_at > now() - interval '15 minutes' AS egress_report_fresh
             FROM (SELECT 1) AS _one
             LEFT JOIN sync_cfg ON true
             LEFT JOIN notified n ON true
             LEFT JOIN env_upd u ON u.id = n.id
             LEFT JOIN sandbox_egress_enforcement se
                    ON se.pod_uid = $6 AND se.environment_id = u.id"#,
    )
    .bind(&pod_ip)
    .bind(&pod_name)
    .bind(env_id)
    .bind(&namespace)
    .bind(&claim_uid)
    .bind(&pod_uid)
    .bind(eligible_noop_setup)
    .bind(input.defaults_generation)
    .bind(&entries.log_ids)
    .bind(&entries.log_phases)
    .bind(&entries.log_statuses)
    .bind(&entries.log_messages)
    .bind(&entries.log_metadatas)
    .bind(&entries.log_noop_only)
    .bind(&entries.journal_ids)
    .bind(&entries.journal_kinds)
    .bind(&entries.journal_actors)
    .bind(&entries.journal_phases)
    .bind(&entries.journal_statuses)
    .bind(&entries.journal_from_states)
    .bind(&entries.journal_to_states)
    .bind(&entries.journal_checkpoints)
    .bind(&entries.journal_reasons)
    .bind(&entries.journal_metadatas)
    .bind(&entries.journal_noop_only)
    .bind(positive_ttl.map(f64::from))
    .bind(
        inline_claim_done
            .as_ref()
            .map(|(generation, _, _)| *generation),
    )
    .bind(
        inline_claim_done
            .as_ref()
            .map(|(_, active, _)| active.as_str()),
    )
    .bind(inline_claim_done.as_ref().map(|(_, _, done)| done.as_str()))
    .bind(fold_org_lease_id)
    .bind(node_name.as_deref())
    .bind(needs_durable_setup)
    .bind(async_transient_commit_enabled())
    .bind(authority.operation_generation())
    .bind(authority.claim_run())
    .bind(authority.desired_state())
    .bind(has_deferred_binding)
    .bind(&claim_name)
    .bind(
        input
            .deferred_metal_binding
            .as_ref()
            .map(|d| d.operation_generation),
    )
    .bind(
        input
            .deferred_metal_binding
            .as_ref()
            .and_then(|d| d.projection_selection_sha256.as_deref()),
    )
    .bind(
        input
            .deferred_metal_binding
            .as_ref()
            .map(|d| d.managed_credential_clients.as_str()),
    )
    .bind(host_key_to_insert)
    .bind(require_interception)
    .bind(required_front_door_hosts)
    .fetch_one(authority.pool())
    .await?;

    if !commit_row.interception_ok {
        return Err(InlineInterceptionNotReady.into());
    }
    if !commit_row.authority_ok {
        return Err(super::super::super::activity_authority::AuthorityLost.into());
    }
    if !commit_row.backend_updated {
        anyhow::bail!("direct warm backend changed before transition to running");
    }

    let setup_completed_inline = commit_row.complete_noop_setup.unwrap_or(false);
    let mut created_audit_recorded = false;
    if setup_completed_inline && let Some(event) = input.created_audit_event {
        match crate::audit::enqueue_or_record(authority.pool(), event).await {
            Ok(()) => created_audit_recorded = true,
            Err(error) => tracing::warn!(
                %error,
                environment_id = env_id,
                "audit log: inline create recording failed"
            ),
        }
    }

    let api_snapshot = DirectCreateApiSnapshot {
        state_changed_at: commit_row
            .state_changed_at
            .ok_or_else(|| anyhow::anyhow!("missing state_changed_at after TX3 commit"))?,
        started_at: commit_row.started_at,
        shutdown_at: commit_row.shutdown_at,
        operation_generation: commit_row
            .environment_operation_generation
            .unwrap_or(final_env.operation_generation),
        setup_phase: commit_row.setup_phase.unwrap_or(0),
        setup_complete: commit_row.setup_complete.unwrap_or(false),
        egress_enforcement: RawEgressEnforcement {
            lockdown_refused: commit_row.egress_lockdown_refused,
            state: commit_row.egress_state,
            fresh: commit_row.egress_report_fresh,
            bind_pending: commit_row.egress_bind_pending.unwrap_or(false),
            detail: commit_row.egress_detail,
            revision: commit_row.egress_revision,
            digest: commit_row.egress_digest,
            reported_at: commit_row.egress_reported_at,
        },
    };

    final_env.state = "running".to_owned();
    final_env.never_ran = false;
    let reconciled = ReconciledRuntime {
        environment: final_env,
        namespace,
        claim_name,
        claim_uid,
        pod_name,
        pod_uid,
        pod_ip,
    };

    Ok(DirectCreateTx3Outcome {
        handover: CreateHandover {
            runtime: reconciled,
            proven_pod_uid: Some(input.proven_pod_uid),
            defaults_generation: input.defaults_generation,
            daemon_ready: input.daemon_ready,
            setup_completed: setup_completed_inline,
            needs_durable_setup: !setup_completed_inline && needs_durable_setup,
            inline_claim_marked_done: commit_row.claim_done,
            api_snapshot: Some(api_snapshot),
            pod_marks: None,
            inline_timing: None,
        },
        org_mutation_lease_released: commit_row.lease_released,
        created_audit_recorded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn async_transient_commit_env_defaults_on_and_honors_explicit_opt_out() {
        assert!(parse_async_transient_commit(None));
        assert!(parse_async_transient_commit(Some("")));
        assert!(parse_async_transient_commit(Some("true")));
        assert!(parse_async_transient_commit(Some("1")));
        assert!(!parse_async_transient_commit(Some("false")));
        assert!(!parse_async_transient_commit(Some("0")));
        assert!(!parse_async_transient_commit(Some("off")));
        assert!(!parse_async_transient_commit(Some("NO")));
    }

    #[test]
    fn direct_daemon_connect_timeout_ladder_starts_fast_and_caps() {
        assert_eq!(direct_daemon_connect_timeout(0), Duration::from_millis(35));
        assert_eq!(direct_daemon_connect_timeout(1), Duration::from_millis(60));
        assert_eq!(direct_daemon_connect_timeout(2), Duration::from_millis(100));
        assert_eq!(direct_daemon_connect_timeout(3), Duration::from_millis(250));
        assert_eq!(direct_daemon_connect_timeout(4), Duration::from_millis(500));
        assert_eq!(direct_daemon_connect_timeout(9), Duration::from_millis(500));
    }
}
