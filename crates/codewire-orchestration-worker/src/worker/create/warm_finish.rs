//! Single-pass post-`access_ready` finish for a confirmed inline warm bind
//! (#6790, preserving #3627 / #3684).
//!
//! Right after `CreateClaim` finishes `access_ready` on a fresh warm bind, the
//! ordinary create loop would otherwise execute three full iterations
//! (`StoreBackend` -> `MarkRunning` -> `PublishSetup`), each probing Claim,
//! Sandbox and Pod and running ~12 serial Postgres transactions. Here we confirm
//! runtime identity once (`wait_runtime_identity`, 1 parallel K8s RTT), commit
//! `store_backend` + `creating -> running` + `mark_started` in one fenced
//! Postgres transaction (verifying the bound `pod_uid` and `claim_uid` are still
//! live), emit `daemon_ready` + `publish_setup` in one fenced transaction, and
//! hand `CreateHandover` straight to inline setup. Any mismatch returns
//! `Ok(None)` so the caller falls through cleanly to the ordinary create loop.

use std::sync::Arc;

use super::super::activity_authority::ActivityAuthority;
use super::super::env_data::BackendRow;
use super::super::workspace_binding::{EarlyBind, claim_of};
use super::{CreateHandover, DaemonRead, ReconciledRuntime, ready_timeout_for_isolation};
use crate::runtime::{RuntimeDriver, VerifiedChain};
use crate::start_metrics::StartPath;

/// A warm-pool member this create attempt itself just bound and reached
/// (#3627): during the `access_ready` wait of its own `create_claim` pass the
/// early bind recorded the binding of exactly this Pod, with every check of
/// [`record_workspace_binding`](super::super::workspace_binding::record_workspace_binding),
/// and the wait's pinned-key exchange with that bound daemon then succeeded.
///
/// The first ready action that observes exactly this runtime (the same
/// environment row the bind captured, the same Claim, the same Pod name, UID
/// and address) with the backend still naming the Pod as bound needs only
/// what that bind and wait did not prove: `confirm_fresh_warm_bind`. Any
/// other observation, and every Start, retry, replacement or recovery, runs
/// the full `reconcile_or_refresh_runtime_identity`.
#[derive(Debug, PartialEq)]
pub(in crate::worker) struct FreshWarmBind {
    pub(super) runtime: ReconciledRuntime,
    pub(super) chain: VerifiedChain,
}

impl FreshWarmBind {
    /// Only a warm bind of a Pod with a known address qualifies. A cold bind,
    /// a legacy Pod and a Pod some earlier attempt bound record nothing here.
    pub(in crate::worker) fn from_early_bind(early: EarlyBind) -> Option<Self> {
        if early.recorded.path != StartPath::Warm || early.pod_ip.is_empty() {
            return None;
        }
        let pod = early.chain.member();
        let runtime = ReconciledRuntime {
            environment: early.environment,
            namespace: early.backend.namespace,
            claim_name: early.backend.claim_name,
            claim_uid: early.backend.claim_uid,
            pod_name: pod.name.clone(),
            pod_uid: pod.uid.clone(),
            pod_ip: early.pod_ip,
        };
        Some(Self {
            runtime,
            chain: early.chain,
        })
    }

    /// The ready action observes exactly the runtime this bind checked, and
    /// the backend's bound-Pod pointer, which a release clears, still names
    /// its Pod.
    pub(super) fn matches(&self, observed: &ReconciledRuntime, backend: &BackendRow) -> bool {
        self.runtime == *observed && backend.pod_uid.as_deref() == Some(observed.pod_uid.as_str())
    }
}

fn claim_for_runtime(
    runtime: &ReconciledRuntime,
    operation_generation: i64,
) -> crate::runtime::ClaimRef {
    let backend = BackendRow {
        namespace: runtime.namespace.clone(),
        claim_name: runtime.claim_name.clone(),
        claim_uid: runtime.claim_uid.clone(),
        pod_ip: runtime.pod_ip.clone(),
        pod_name: runtime.pod_name.clone(),
        setup_phase: 0,
        setup_complete: false,
        setup_error: String::new(),
        pod_uid: Some(runtime.pod_uid.clone()),
        workspace_pvc_name: None,
        workspace_pvc_uid: None,
    };
    claim_of(&runtime.environment, &backend, operation_generation)
}

/// Read-only `wait_runtime_identity` confirmation spawned right when
/// `early_bind` records a fresh warm binding, overlapping the #3627 readiness
/// check with `prove_access_fast` (#6790). Aborted on drop if the create exits
/// early.
pub(super) struct PendingRuntimeIdentity {
    pod_uid: String,
    claim_uid: String,
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl PendingRuntimeIdentity {
    pub(super) fn spawn_for_early_bind(
        runtime: &Arc<dyn RuntimeDriver>,
        early: &EarlyBind,
        operation_generation: i64,
    ) -> Option<Self> {
        if early.recorded.path != StartPath::Warm
            || early.pod_ip.is_empty()
            || early.environment.state != "creating"
            || !early.environment.never_ran
        {
            return None;
        }
        let pod = early.chain.member();
        let reconciled = ReconciledRuntime {
            environment: early.environment.clone(),
            namespace: early.backend.namespace.clone(),
            claim_name: early.backend.claim_name.clone(),
            claim_uid: early.backend.claim_uid.clone(),
            pod_name: pod.name.clone(),
            pod_uid: pod.uid.clone(),
            pod_ip: early.pod_ip.clone(),
        };
        let claim = claim_for_runtime(&reconciled, operation_generation);
        let chain = early.chain.clone();
        let timeout = ready_timeout_for_isolation(&early.environment.isolation_tier);
        let runtime = Arc::clone(runtime);
        let handle =
            tokio::spawn(
                async move { runtime.wait_runtime_identity(&claim, &chain, timeout).await },
            );
        Some(Self {
            pod_uid: pod.uid.clone(),
            claim_uid: early.backend.claim_uid.clone(),
            handle,
        })
    }

    fn matches(&self, fresh: &FreshWarmBind) -> bool {
        self.pod_uid == fresh.runtime.pod_uid && self.claim_uid == fresh.runtime.claim_uid
    }

    async fn finish(mut self) -> anyhow::Result<()> {
        (&mut self.handle)
            .await
            .map_err(|error| anyhow::anyhow!("runtime identity check task failed: {error}"))?
    }
}

impl Drop for PendingRuntimeIdentity {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Preserve #3627: `early_bind` required `bind_ready` (labels converged),
/// not Claim/Sandbox/Pod Ready. Confirm full readiness on the exact bound
/// chain before transitioning to `running`, reusing the read-only check
/// already running alongside `prove_access_fast` when it matches this bind.
async fn confirm_runtime_identity(
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    fresh: &FreshWarmBind,
    pending_identity: Option<PendingRuntimeIdentity>,
) -> anyhow::Result<()> {
    if let Some(pending) = pending_identity.filter(|pending| pending.matches(fresh)) {
        return authority
            .run_while_authoritative_for_states(&["creating"], pending.finish())
            .await;
    }
    let claim = claim_for_runtime(&fresh.runtime, authority.operation_generation());
    authority
        .run_while_authoritative_for_states(
            &["creating"],
            runtime.wait_runtime_identity(
                &claim,
                &fresh.chain,
                ready_timeout_for_isolation(&fresh.runtime.environment.isolation_tier),
            ),
        )
        .await
}

/// Confirms `fresh`'s live Claim -> Sandbox -> Pod readiness once and commits
/// `StoreBackend`, `MarkRunning`, `daemon_ready`, and `PublishSetup` in one
/// fenced Postgres transaction without redundant create loop probes. Returns
/// `Ok(None)` if the live database state diverged from `fresh`, letting the
/// caller fall back to the normal create loop.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %fresh.runtime.environment.id))]
pub(super) async fn finish_fresh_warm_bind_inline(
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    mut fresh: FreshWarmBind,
    proven_pod_uid: String,
    daemon_read: Option<DaemonRead>,
    pending_identity: Option<PendingRuntimeIdentity>,
) -> anyhow::Result<Option<CreateHandover>> {
    let env_id = fresh.runtime.environment.id.clone();
    if fresh.runtime.environment.state != "creating"
        || !fresh.runtime.environment.never_ran
        || proven_pod_uid != fresh.runtime.pod_uid
    {
        return Ok(None);
    }
    confirm_runtime_identity(runtime, authority, &fresh, pending_identity).await?;

    // `daemon_read` has been running since `prove_access_fast` succeeded and
    // depends only on the committed binding, not `state = 'running'`. Collect
    // it before opening the transaction so `store_backend`, `mark_running`,
    // `daemon_ready`, and `publish_setup` commit in one fenced transaction.
    let daemon = match daemon_read {
        Some(read) => read.finish().await,
        None => None,
    };
    let mut defaults_generation = None;
    let mut daemon_ready = false;
    let mut daemon_msg_meta = None;
    if let Some(daemon) = daemon {
        daemon_ready = daemon.state == "ready";
        defaults_generation = daemon.defaults_generation;
        daemon_msg_meta = Some(super::super::setup::daemon_ready_log(&daemon));
    }

    let mut tx = authority.pool().begin().await?;
    let current_env = authority
        .lock_transaction_for_states_with_env(&mut tx, &["creating"])
        .await?;
    if current_env != fresh.runtime.environment {
        tx.commit().await?;
        return Ok(None);
    }
    let updated_backend = sqlx::query(
        r#"UPDATE sandbox_environment_backend
              SET pod_ip = $1, pod_name = $2
            WHERE environment_id = $3
              AND namespace = $4
              AND sandbox_claim_uid = $5
              AND pod_uid = $6"#,
    )
    .bind(&fresh.runtime.pod_ip)
    .bind(&fresh.runtime.pod_name)
    .bind(&env_id)
    .bind(&fresh.runtime.namespace)
    .bind(&fresh.runtime.claim_uid)
    .bind(&fresh.runtime.pod_uid)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated_backend != 1 {
        tx.commit().await?;
        return Ok(None);
    }

    let transition_meta = serde_json::json!({
        "kind": "state_transition",
        "from": "creating",
        "to": "running",
    });
    let started_meta = serde_json::json!({ "kind": "started_at" });
    let mut log_ids = vec![
        uuid::Uuid::new_v4().simple().to_string(),
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().simple().to_string(),
    ];
    let mut log_phases = vec![
        "store_backend",
        "lifecycle_transition",
        "lifecycle_checkpoint",
        "mark_running",
    ];
    let mut log_messages = vec![
        "Backend updated".to_owned(),
        "state transition creating -> running".to_owned(),
        "started timestamp recorded".to_owned(),
        "Sandbox running".to_owned(),
    ];
    let mut log_metadatas = vec![
        None,
        Some(transition_meta.clone()),
        Some(started_meta.clone()),
        None,
    ];
    if let Some((message, metadata)) = daemon_msg_meta {
        let label = if message.is_empty() {
            super::super::env_log::env_phase_label("daemon_ready").to_owned()
        } else {
            message
        };
        log_ids.push(uuid::Uuid::new_v4().simple().to_string());
        log_phases.push("daemon_ready");
        log_messages.push(label);
        log_metadatas.push(Some(metadata));
    }
    log_ids.push(uuid::Uuid::new_v4().simple().to_string());
    log_phases.push("publish_setup");
    log_messages.push(super::super::env_log::env_phase_label("publish_setup").to_owned());
    log_metadatas.push(None);

    sqlx::query(
        r#"WITH env_upd AS (
               UPDATE environments
                  SET state = 'running',
                      state_changed_at = NOW(),
                      started_at = NOW(),
                      stopped_at = NULL,
                      last_activity_at = NOW(),
                      error_reason = NULL,
                      error_code = NULL,
                      restart_pending_cause = NULL
                WHERE id = $1 AND state = 'creating'
               RETURNING id
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT l.id, e.id, l.phase, 'completed', l.message, l.metadata
                 FROM env_upd e
                 CROSS JOIN UNNEST($2::text[], $3::text[], $4::text[], $5::jsonb[])
                   AS l(id, phase, message, metadata)
           ),
           journal_ins AS (
               INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status,
                    from_state, to_state, checkpoint, reason, metadata)
               SELECT j.id, e.id, j.kind, j.actor, j.phase, 'completed',
                      j.from_state, j.to_state, j.checkpoint, j.reason, j.metadata
                 FROM env_upd e
                 CROSS JOIN (VALUES
                     ($6, 'transition', 'lifecycle_service', 'lifecycle_transition', 'creating', 'running', NULL,
                      'state transition creating -> running', $9::jsonb),
                     ($7, 'checkpoint', 'lifecycle_service', 'lifecycle_checkpoint', NULL, NULL, 'started_at',
                      'started timestamp recorded', $10::jsonb),
                     ($8, 'checkpoint', 'worker', 'publish_setup', NULL, NULL, 'publish_setup',
                      'Starting setup', NULL::jsonb)
                 ) AS j(id, kind, actor, phase, from_state, to_state, checkpoint, reason, metadata)
           )
           SELECT pg_notify('environment_logs', id) FROM env_upd"#,
    )
    .bind(&env_id)
    .bind(&log_ids)
    .bind(&log_phases)
    .bind(&log_messages)
    .bind(&log_metadatas)
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&transition_meta)
    .bind(&started_meta)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    fresh.runtime.entered_running();

    Ok(Some(CreateHandover {
        runtime: fresh.runtime,
        proven_pod_uid: Some(proven_pod_uid),
        defaults_generation,
        daemon_ready,
        setup_completed: false,
        inline_claim_marked_done: false,
        api_snapshot: None,
        pod_marks: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::VerifiedChain;
    use crate::runtime::fake::FakeRuntimeDriver;
    use crate::worker::env_data::{BackendRow, EnvironmentRow};
    use crate::worker::workspace_binding::RecordedBind;

    fn sample_early_bind(path: StartPath, state: &str, never_ran: bool, pod_ip: &str) -> EarlyBind {
        let environment = EnvironmentRow {
            id: "env-warm-finish".into(),
            org_id: "org-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: state.into(),
            desired_state: "started".into(),
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            systemd_environments_enabled: false,
            runtime_profile: "standard".into(),
            never_ran,
            external_cleanup_completed_at: None,
            cpu_millicores: 2000,
            memory_mb: 8192,
            disk_gb: 120,
            source_snapshot_id: None,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 1,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        };
        let backend = BackendRow {
            namespace: "dev-sandboxes".into(),
            claim_name: "sandbox-env-warm-finish".into(),
            claim_uid: "claim-uid-1".into(),
            pod_ip: pod_ip.into(),
            pod_name: "warm-pod-1".into(),
            setup_phase: 0,
            setup_complete: false,
            setup_error: String::new(),
            pod_uid: Some("pod-uid-1".into()),
            workspace_pvc_name: None,
            workspace_pvc_uid: None,
        };
        let chain = VerifiedChain::for_test("sb-uid-1", "warm-pod-1", "pod-uid-1");
        EarlyBind {
            recorded: RecordedBind {
                elapsed: std::time::Duration::from_millis(20),
                path,
                sandbox_uid: "sb-uid-1".into(),
            },
            environment,
            backend,
            pod_ip: pod_ip.into(),
            chain,
        }
    }

    #[tokio::test]
    async fn pending_identity_spawns_only_for_fresh_warm_creating_binds_and_matches_exact_uids() {
        let runtime: Arc<dyn RuntimeDriver> = Arc::new(FakeRuntimeDriver::default());

        // Cold, non-creating, already-ran, and unaddressed binds never spawn.
        for (path, state, never_ran, ip) in [
            (StartPath::Cold, "creating", true, "10.0.0.5"),
            (StartPath::Warm, "starting", true, "10.0.0.5"),
            (StartPath::Warm, "creating", false, "10.0.0.5"),
            (StartPath::Warm, "creating", true, ""),
        ] {
            let early = sample_early_bind(path, state, never_ran, ip);
            assert!(PendingRuntimeIdentity::spawn_for_early_bind(&runtime, &early, 1).is_none());
        }

        // Fresh warm creating bind spawns, matches only its exact (pod_uid, claim_uid),
        // and propagates readiness errors (#3627).
        let early = sample_early_bind(StartPath::Warm, "creating", true, "10.0.0.5");
        let pending = PendingRuntimeIdentity::spawn_for_early_bind(&runtime, &early, 1)
            .expect("fresh warm creating bind must spawn pending identity check");
        let mut fresh = FreshWarmBind::from_early_bind(early).unwrap();
        assert!(pending.matches(&fresh));

        fresh.runtime.pod_uid = "pod-uid-other".into();
        assert!(!pending.matches(&fresh));
        fresh.runtime.pod_uid = "pod-uid-1".into();
        fresh.runtime.claim_uid = "claim-uid-other".into();
        assert!(!pending.matches(&fresh));

        let err = pending
            .finish()
            .await
            .expect_err("wait_runtime_identity failure must propagate");
        assert!(err.to_string().contains("not scripted"), "{err:#}");
    }
}
