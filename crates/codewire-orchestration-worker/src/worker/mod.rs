//! Environment lifecycle job handlers (#36 Stage D3).
//!
//! These are the activity bodies the Temporal worker dispatches
//! (`temporal.rs`). They were originally the JetStream consumer
//! handlers; the NATS consumer plane was retired in D3 (the owner
//! decision of 2026-06-12) — Temporal is now the only trigger path and
//! per-environment serialization comes from one workflow per
//! environment id, so the old `dispatcher.go`-style consume loop and
//! the `TENANT_LOCKS` distributed lock are gone.
//!
//! The handlers stay idempotent and journal-checkpointed: a Temporal
//! retry replays the same resumable logic the JetStream redelivery
//! exercised before the cutover.

pub mod abandoned_leases;
pub mod activity_authority;
pub mod billing_sessions;
pub mod budget_stop;
pub mod checkpoints;
pub mod cloudflare;
pub mod confidential_progress;
pub mod confidential_slots;
pub mod create;
pub mod credential_relay;
pub mod credit_stop;
pub mod egress_reapply;
pub use crate::env_data;
pub mod env_log;
pub use crate::environment_auth;
#[cfg(feature = "kind-e2e")]
pub mod fencing_evidence;
pub mod forks;
pub mod host_lifecycle;
pub mod identity_mints;
pub(crate) mod idle_hibernate;
pub mod idle_stop;
#[cfg(test)]
mod idle_stop_database_tests;
pub(crate) mod idle_suspend;
pub mod image_cache;
pub mod jobs;
pub mod lifecycle;
pub mod loops;
pub mod metal_inline_ops;
pub mod migrate;
pub mod organization_deletion;
pub mod port_dns;
pub mod postgres_secrets;
pub mod resize;
pub mod restore;
mod restore_direct;
#[cfg(test)]
mod sandbox_stopped_database_tests;
pub mod scripts;
pub mod secret_readiness;
pub mod secrets;
pub mod setup;
pub mod setup_lease;
pub mod snapshots;
mod start_timing;
#[cfg(test)]
mod stop_reason_database_tests;
#[cfg(test)]
mod stuck_environments_database_tests;
pub mod suspension_stop;
pub mod systemd_stop;
pub mod tenant_secret_teardown;
pub mod unverified_purge;
pub mod warm_pool;
pub mod workspace_binding;

use serde::{Deserialize, Serialize};
use sqlx::PgPool;

/// Internal shared command shape the handlers
/// consume (built by the Temporal activities from `EnvironmentCommand`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JobPayload {
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub resource_id: String,
    #[serde(default)]
    pub environment_id: String,
    #[serde(default)]
    pub resource_type: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub admin_email: String,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub port_id: String,
}

/// Shared context for job handlers (the Rust analog of WorkerContext).
pub struct WorkerContext {
    pub pool: PgPool,
    /// Backing pool for cell-local ephemeral pool tables (`warm_pool_slots`,
    /// `blank_pvc_slots`, `oci_image_cache_entries`). In [`CellRole::Primary`]
    /// mode this aliases `pool` unless `CELL_POOL_DATABASE_URL` is set; in
    /// [`CellRole::Execution`] mode this is the local `cell-pool-db`.
    pub pool_db: PgPool,
    /// Validated execution cell identifier (`CODEWIRE_CELL_ID`).
    pub cell_id: codewire_orchestration_core::cell_control::CellId,
    /// Deployment role (`primary` or `execution`).
    pub cell_role: codewire_orchestration_core::cell_control::CellRole,
    /// Outbound mTLS client to EU `CellControlService` in execution-cell mode;
    /// `None` in primary mode.
    pub cell_control:
        Option<std::sync::Arc<dyn codewire_orchestration_core::cell_control::CellControlClient>>,
    /// Outbound mTLS dispatcher to remote execution cells in primary mode;
    /// `None` in execution-cell mode or single-cell deployments.
    pub cell_dispatcher:
        Option<std::sync::Arc<dyn codewire_orchestration_core::cell_control::CellDispatcher>>,
    pub cloudflare: Option<cloudflare::CloudflareClient>,
    pub preview_base_domain: String,
    /// Ambient kube client; None mirrors a nil sandbox backend in Go
    /// (health checks pass, workspace execs fail).
    pub kube: Option<kube::Client>,
    /// The environment runtime; present exactly when `kube` is (#3628).
    pub runtime: Option<std::sync::Arc<dyn crate::runtime::RuntimeDriver>>,
    /// Tenant secret store shared by the API and every worker activity.
    pub secrets: std::sync::Arc<secrets::SecretStore>,
    /// Sandbox/create config slice (env-derived, Go config.Config names).
    pub sandbox_cfg: create::SandboxWorkerCfg,
    /// Platform-only recovery/KBS lifecycle. Never falls back to tenant
    /// secrets or PostgreSQL key storage.
    pub confidential_storage:
        Option<std::sync::Arc<crate::confidential_storage::ConfidentialStorageManager>>,
    /// Lifecycle trigger for Temporal workflows; `None` when Temporal is
    /// disabled (`CODEWIRE_TEMPORAL_DISABLED=1`) and all lifecycle actions
    /// dispatch natively through `public.orchestration_jobs`.
    pub temporal_trigger: Option<std::sync::Arc<crate::temporal::TemporalTrigger>>,
    /// Whether this deployment stops sandboxes that ran out of credit.
    pub credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    /// Whether this deployment stops idle sandboxes (#3384).
    pub idle_stop: idle_stop::IdleStop,
    /// What the purge of unverified email sign-ups does (#4541).
    pub unverified_signup_purge: unverified_purge::UnverifiedSignupPurge,
    /// The credential relay's admitted epochs, which `EgressService`'s
    /// front-door sessions join (#4001). Shared with the API process half.
    /// `None` while hosted interception is off: no epoch takes a session.
    pub front_doors: Option<std::sync::Arc<crate::front_door::FrontDoorEpochs>>,
    /// Shared `EnsureInterceptionCa` client reused with `EgressService` so
    /// credentialed `metal-v2` inline creates can pre-warm the per-Pod CA in
    /// parallel with `POST /v1/vms` over the same HTTP/2 TLS channel.
    pub interception_cas: Option<
        std::sync::Arc<
            dyn codewire_orchestration_core::egress::interception_ca::InterceptionCaSource,
        >,
    >,
    /// In-process binding wakeup hub shared with `WorkspaceBindingState` so
    /// newly committed bindings wake parked `BindWorkspace` calls without
    /// waiting on Postgres `LISTEN/NOTIFY` round-trips.
    pub binding_notifications:
        Option<std::sync::Arc<crate::workspace_binding::BindingNotifications>>,
    /// In-process host-key wakeup hub shared with `WorkspaceBindingState` so
    /// `prove_workspace_access` wakes immediately when a Pod's key lands.
    pub host_key_notifications:
        Option<std::sync::Arc<crate::workspace_binding::HostKeyNotifications>>,
    /// Exact authenticated user IDs classified as synthetic traffic, shared
    /// with `ConnectAuthLayer` so async startup failure metrics match
    /// `connect_rpc`'s `synthetic` flag.
    pub synthetic_user_ids: std::sync::Arc<std::collections::BTreeSet<String>>,
    /// Narrowly scoped storage replica-sync client for Phase 1 cross-node
    /// Sandbox migration (#8021). `None` fails closed without mutating anything.
    pub storage_replica_sync: Option<migrate::SharedStorageReplicaSyncClient>,
    /// Orchestration-side off-disk encrypted R2 RAM blob store and OpenBao
    /// Transit DEK wrapper for Phase 2 raw Block PVC hibernate/resume (#8023).
    pub ram_blob_store:
        Option<std::sync::Arc<codewire_orchestration_core::ram_blob::RamBlobRuntimeStore>>,
}

impl WorkerContext {
    /// Whether the environment's creator belongs to the configured synthetic
    /// user set. Returns `false` without querying Postgres when no synthetic
    /// user IDs are configured.
    pub async fn is_synthetic_environment(&self, env_id: &str) -> bool {
        if self.synthetic_user_ids.is_empty() {
            return false;
        }
        sqlx::query_scalar::<_, Option<String>>("SELECT created_by FROM environments WHERE id = $1")
            .bind(env_id)
            .fetch_optional(&self.pool)
            .await
            .ok()
            .flatten()
            .flatten()
            .is_some_and(|user_id| self.synthetic_user_ids.contains(&user_id))
    }
    /// The environment runtime, or the error a worker reports without one.
    fn require_runtime(&self) -> anyhow::Result<&dyn crate::runtime::RuntimeDriver> {
        self.runtime
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("sandbox backend is not configured"))
    }

    /// Dispatch an environment lifecycle command locally via Temporal when
    /// enabled, or natively via `public.orchestration_jobs` when Temporal is
    /// disabled.
    async fn trigger_environment_local(&self, env_id: &str, action: &str) -> anyhow::Result<()> {
        if let Some(trigger) = self.temporal_trigger.as_deref() {
            return trigger.trigger_environment(env_id, action).await;
        }
        jobs::dispatch::enqueue_environment_action_job(&self.pool, env_id, action)
            .await
            .map(|_| ())
    }

    /// Triggers an environment lifecycle command (`create`, `reconcile`,
    /// `destroy`, etc.) for a known target `cell_id`, routing remote-cell
    /// environments over mTLS via [`Self::cell_dispatcher`] and failing closed
    /// when no dispatcher is configured or the remote cell is unreachable.
    pub async fn trigger_environment_for_cell(
        &self,
        env_id: &str,
        cell_id: &str,
        action: &str,
    ) -> anyhow::Result<()> {
        if self.cell_role.is_execution() {
            return self.trigger_environment_local(env_id, action).await;
        }
        route_environment_command(
            &self.cell_id,
            self.cell_dispatcher.as_deref(),
            env_id,
            cell_id,
            action,
            || self.trigger_environment_local(env_id, action),
        )
        .await
    }

    /// Triggers an environment lifecycle command, looking up the environment's
    /// owning `cell_id` in primary mode so background reconcilers never route a
    /// remote-cell environment into the primary cluster's local Temporal.
    pub async fn trigger_environment(&self, env_id: &str, action: &str) -> anyhow::Result<()> {
        if self.cell_role.is_execution() {
            return self.trigger_environment_local(env_id, action).await;
        }
        let cell_id: Option<String> =
            sqlx::query_scalar("SELECT cell_id FROM environments WHERE id = $1")
                .bind(env_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some(cell_id) = cell_id else {
            anyhow::bail!("cannot trigger '{action}' for unknown environment '{env_id}'");
        };
        self.trigger_environment_for_cell(env_id, &cell_id, action)
            .await
    }

    /// Reports an environment lifecycle state transition to EU primary via mTLS
    /// `CellControlClient` when running in [`CellRole::Execution`] mode.
    ///
    /// In [`CellRole::Primary`] mode this is a no-op because the primary
    /// control plane writes directly to `codewire-db`. In execution-cell mode
    /// it fails closed when `cell_control` is absent.
    pub async fn report_cell_environment_state(
        &self,
        environment_id: &str,
        state: codewire_orchestration_core::cell_control::CellEnvironmentState,
        operation_generation: i64,
        error_reason: Option<String>,
        recoverable: bool,
    ) -> Result<
        Option<codewire_orchestration_core::cell_control::EnvironmentStateOutcome>,
        codewire_orchestration_core::cell_control::CellControlError,
    > {
        report_cell_environment_state_with(
            self.cell_role,
            self.cell_control.as_deref(),
            environment_id,
            state,
            operation_generation,
            error_reason,
            recoverable,
        )
        .await
    }
}

/// Reports an environment lifecycle state transition via `cell_control` when
/// `cell_role` is [`CellRole::Execution`]. Returns `Ok(None)` in
/// [`CellRole::Primary`] mode and fails closed if `cell_control` is missing in
/// execution mode.
pub async fn report_cell_environment_state_with(
    cell_role: codewire_orchestration_core::cell_control::CellRole,
    cell_control: Option<&dyn codewire_orchestration_core::cell_control::CellControlClient>,
    environment_id: &str,
    state: codewire_orchestration_core::cell_control::CellEnvironmentState,
    operation_generation: i64,
    error_reason: Option<String>,
    recoverable: bool,
) -> Result<
    Option<codewire_orchestration_core::cell_control::EnvironmentStateOutcome>,
    codewire_orchestration_core::cell_control::CellControlError,
> {
    if !cell_role.is_execution() {
        return Ok(None);
    }
    let Some(client) = cell_control else {
        return Err(
            codewire_orchestration_core::cell_control::CellControlError::Unavailable(
                "execution-cell CellControlClient is not configured".to_owned(),
            ),
        );
    };
    let outcome = client
        .report_environment_state(
            codewire_orchestration_core::cell_control::EnvironmentStateReport {
                environment_id: environment_id.to_owned(),
                state,
                operation_generation,
                error_reason,
                recoverable,
                observed_at: time::OffsetDateTime::now_utc(),
            },
        )
        .await?;
    Ok(Some(outcome))
}

/// Routes an environment lifecycle command to either `local_trigger` (when
/// `target_cell_id` is empty or matches `local_cell_id`) or `cell_dispatcher`
/// (when `target_cell_id` names a remote execution cell).
///
/// Fails closed when `target_cell_id` is remote and no dispatcher is configured
/// or dispatch fails (such as during a cross-region network partition), so the
/// primary control plane never falls back to local Temporal.
pub async fn route_environment_command<F, Fut>(
    local_cell_id: &codewire_orchestration_core::cell_control::CellId,
    cell_dispatcher: Option<&dyn codewire_orchestration_core::cell_control::CellDispatcher>,
    env_id: &str,
    target_cell_id: &str,
    action: &str,
    local_trigger: F,
) -> anyhow::Result<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<()>>,
{
    let trimmed = target_cell_id.trim();
    if trimmed.is_empty() || trimmed == local_cell_id.as_str() {
        return local_trigger().await;
    }
    let target_cell = codewire_orchestration_core::cell_control::CellId::parse(trimmed)
        .map_err(|error| anyhow::anyhow!("invalid target cell_id '{trimmed}': {error}"))?;
    let Some(dispatcher) = cell_dispatcher else {
        anyhow::bail!(
            "cannot dispatch '{action}' for environment '{env_id}' to remote cell '{}': \
             no remote cell dispatcher is configured",
            target_cell.as_str()
        );
    };
    dispatcher
        .dispatch_environment_command(&target_cell, env_id, action)
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "remote cell '{}' dispatch failed for environment '{env_id}' ({action}): {error}",
                target_cell.as_str()
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The size of the future `f` returns, read from its type alone.
    fn future_size<F, Fut>(_: &F) -> usize
    where
        Fut: std::future::Future,
        F: FnOnce() -> Fut,
    {
        std::mem::size_of::<Fut>()
    }

    /// Activity futures live inline in the Temporal activity's own future and
    /// are moved before they are pinned. One that grows by an inline state
    /// machine overflows the worker thread's stack in an unoptimised build, so
    /// a large rarely-taken branch is boxed instead. Each bound leaves room
    /// for ordinary growth; reaching one means boxing, not raising it.
    #[test]
    fn activity_futures_stay_small_enough_to_move_on_the_worker_stack() {
        const BOUND: usize = 128 * 1024;
        fn never<T>() -> T {
            unreachable!("only the type is measured")
        }
        let sizes = [
            (
                "setup",
                future_size(&|| {
                    setup::handle_environment_setup(never(), never(), never(), never(), never())
                }),
            ),
            (
                "post-start configuration",
                future_size(&|| {
                    setup::handle_post_start_configuration(
                        never(),
                        never(),
                        never(),
                        never(),
                        never(),
                    )
                }),
            ),
            (
                "start",
                future_size(&|| {
                    lifecycle::handle_environment_start(never(), never(), never(), never(), never())
                }),
            ),
            (
                "create",
                future_size(&|| {
                    create::handle_environment_create_without_setup_publish(
                        never(),
                        never(),
                        never(),
                    )
                }),
            ),
            (
                "stop",
                future_size(&|| lifecycle::handle_environment_stop(never(), never(), never())),
            ),
            (
                "destroy",
                future_size(&|| lifecycle::handle_environment_destroy(never(), never(), never())),
            ),
            (
                "resize",
                future_size(&|| resize::run_environment_resize(never(), never(), never(), never())),
            ),
            (
                "restore",
                future_size(&|| {
                    restore::run_environment_restore(never(), never(), never(), never())
                }),
            ),
        ];
        for (activity, size) in sizes {
            eprintln!("{activity} activity future: {size} bytes");
            assert!(
                size <= BOUND,
                "{activity} activity future is {size} bytes, over {BOUND}"
            );
        }
    }

    #[test]
    fn internal_payload_round_trips() {
        let json = r#"{"tenant_id":"t1","environment_id":"env1","action":"port.dns.create","port_id":"p1","nonce":"n1","force":true}"#;
        let p: JobPayload = serde_json::from_str(json).unwrap();
        assert_eq!(p.tenant_id, "t1");
        assert_eq!(p.environment_id, "env1");
        assert_eq!(p.action, "port.dns.create");
        assert_eq!(p.port_id, "p1");
        assert!(p.force);
        // Absent optional fields default cleanly.
        let p: JobPayload = serde_json::from_str(r#"{"tenant_id":"t","action":"a"}"#).unwrap();
        assert_eq!(p.environment_id, "");
    }

    struct StubCellDispatcher {
        result: Result<(), codewire_orchestration_core::cell_control::CellControlError>,
        calls: std::sync::Mutex<Vec<(String, String, String)>>,
    }

    impl StubCellDispatcher {
        fn ok() -> Self {
            Self {
                result: Ok(()),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn unavailable(msg: &str) -> Self {
            Self {
                result: Err(
                    codewire_orchestration_core::cell_control::CellControlError::Unavailable(
                        msg.to_owned(),
                    ),
                ),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn transport(msg: &str) -> Self {
            Self {
                result: Err(
                    codewire_orchestration_core::cell_control::CellControlError::Transport(
                        msg.to_owned(),
                    ),
                ),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl codewire_orchestration_core::cell_control::CellDispatcher for StubCellDispatcher {
        async fn dispatch_environment_command(
            &self,
            target_cell: &codewire_orchestration_core::cell_control::CellId,
            environment_id: &str,
            action: &str,
        ) -> Result<(), codewire_orchestration_core::cell_control::CellControlError> {
            self.calls.lock().expect("lock").push((
                target_cell.as_str().to_owned(),
                environment_id.to_owned(),
                action.to_owned(),
            ));
            match &self.result {
                Ok(()) => Ok(()),
                Err(codewire_orchestration_core::cell_control::CellControlError::Unavailable(
                    m,
                )) => Err(
                    codewire_orchestration_core::cell_control::CellControlError::Unavailable(
                        m.clone(),
                    ),
                ),
                Err(codewire_orchestration_core::cell_control::CellControlError::Transport(m)) => {
                    Err(
                        codewire_orchestration_core::cell_control::CellControlError::Transport(
                            m.clone(),
                        ),
                    )
                }
                Err(_) => unreachable!("unexpected stub variant"),
            }
        }
    }

    #[tokio::test]
    async fn route_environment_command_routes_local_and_empty_cells_to_local_temporal() {
        let local_cell =
            codewire_orchestration_core::cell_control::CellId::parse("eu-1").expect("eu-1");
        let dispatcher = StubCellDispatcher::ok();

        for cell_id in ["eu-1", ""] {
            let local_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = local_called.clone();
            route_environment_command(
                &local_cell,
                Some(&dispatcher),
                "env-eu-1",
                cell_id,
                "reconcile",
                || async move {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
            .expect("local cell routes to local trigger");
            assert!(
                local_called.load(std::sync::atomic::Ordering::SeqCst),
                "cell_id={cell_id:?} must invoke local Temporal"
            );
        }
        assert!(
            dispatcher.calls.lock().expect("lock").is_empty(),
            "local cell must never call remote CellDispatcher"
        );
    }

    #[tokio::test]
    async fn route_environment_command_routes_remote_cell_to_dispatcher_never_local_temporal() {
        let local_cell =
            codewire_orchestration_core::cell_control::CellId::parse("eu-1").expect("eu-1");
        let dispatcher = StubCellDispatcher::ok();
        let local_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = local_called.clone();

        route_environment_command(
            &local_cell,
            Some(&dispatcher),
            "env-us-1",
            "cw-prod-us-1",
            "reconcile",
            || async move {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect("remote cell routes via dispatcher");

        assert!(
            !local_called.load(std::sync::atomic::Ordering::SeqCst),
            "remote cell must NEVER invoke EU local Temporal"
        );
        assert_eq!(
            *dispatcher.calls.lock().expect("lock"),
            vec![(
                "cw-prod-us-1".to_owned(),
                "env-us-1".to_owned(),
                "reconcile".to_owned()
            )]
        );
    }

    #[tokio::test]
    async fn route_environment_command_fails_closed_under_cross_region_partition() {
        let local_cell =
            codewire_orchestration_core::cell_control::CellId::parse("eu-1").expect("eu-1");

        // Case 1: Cross-region partition (>5m link cut -> Unavailable / Transport error).
        for dispatcher in [
            StubCellDispatcher::unavailable("transatlantic partition: deadline exceeded"),
            StubCellDispatcher::transport("connection refused"),
        ] {
            let local_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = local_called.clone();
            let err = route_environment_command(
                &local_cell,
                Some(&dispatcher),
                "env-us-live",
                "cw-prod-us-1",
                "reconcile",
                || async move {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
            .expect_err("partitioned remote cell dispatch must fail closed");
            assert!(
                !local_called.load(std::sync::atomic::Ordering::SeqCst),
                "partitioned remote cell MUST NOT fall back to EU local Temporal"
            );
            assert!(
                err.to_string().contains("cw-prod-us-1"),
                "error should name remote cell: {err}"
            );
        }

        // Case 2: No dispatcher configured at all -> fail closed, never local Temporal.
        let local_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = local_called.clone();
        let err = route_environment_command(
            &local_cell,
            None,
            "env-us-live",
            "cw-prod-us-1",
            "create",
            || async move {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect_err("remote cell without dispatcher must fail closed");
        assert!(
            !local_called.load(std::sync::atomic::Ordering::SeqCst),
            "missing dispatcher MUST NOT fall back to EU local Temporal"
        );
        assert!(
            err.to_string()
                .contains("no remote cell dispatcher is configured"),
            "unexpected error: {err}"
        );
    }

    #[derive(Default)]
    struct StubCellControlClient {
        reports: std::sync::Mutex<
            Vec<codewire_orchestration_core::cell_control::EnvironmentStateReport>,
        >,
    }

    #[async_trait::async_trait]
    impl codewire_orchestration_core::cell_control::CellControlClient for StubCellControlClient {
        async fn report_environment_state(
            &self,
            report: codewire_orchestration_core::cell_control::EnvironmentStateReport,
        ) -> Result<
            codewire_orchestration_core::cell_control::EnvironmentStateOutcome,
            codewire_orchestration_core::cell_control::CellControlError,
        > {
            let outcome = codewire_orchestration_core::cell_control::EnvironmentStateOutcome {
                current_state: report.state,
                operation_generation: report.operation_generation,
                applied: true,
            };
            self.reports.lock().expect("lock").push(report);
            Ok(outcome)
        }

        async fn lookup_environment_existence(
            &self,
            _environment_ids: &[String],
        ) -> Result<
            Vec<codewire_orchestration_core::cell_control::EnvironmentExistenceRecord>,
            codewire_orchestration_core::cell_control::CellControlError,
        > {
            unreachable!("not used in state-reporting test")
        }

        async fn report_snapshot_metadata(
            &self,
            _report: codewire_orchestration_core::cell_control::SnapshotMetadataReport,
        ) -> Result<bool, codewire_orchestration_core::cell_control::CellControlError> {
            unreachable!("not used in state-reporting test")
        }

        async fn report_checkpoint_metadata(
            &self,
            _report: codewire_orchestration_core::cell_control::CheckpointMetadataReport,
        ) -> Result<bool, codewire_orchestration_core::cell_control::CellControlError> {
            unreachable!("not used in state-reporting test")
        }

        async fn report_usage_ledger(
            &self,
            _samples: &[codewire_orchestration_core::cell_control::UsageLedgerSample],
        ) -> Result<u32, codewire_orchestration_core::cell_control::CellControlError> {
            unreachable!("not used in state-reporting test")
        }
    }

    #[tokio::test]
    async fn report_cell_environment_state_reports_in_execution_mode_and_noop_in_primary() {
        use codewire_orchestration_core::cell_control::{
            CellControlError, CellEnvironmentState, CellRole,
        };

        let stub = StubCellControlClient::default();

        // Primary mode is a no-op and never invokes CellControlClient.
        let primary_outcome = report_cell_environment_state_with(
            CellRole::Primary,
            Some(&stub),
            "env-eu-1",
            CellEnvironmentState::Running,
            1,
            None,
            true,
        )
        .await
        .expect("primary mode is no-op");
        assert!(primary_outcome.is_none());
        assert!(stub.reports.lock().expect("lock").is_empty());

        // Execution mode without a configured client fails closed.
        let missing = report_cell_environment_state_with(
            CellRole::Execution,
            None,
            "env-us-1",
            CellEnvironmentState::Running,
            2,
            None,
            true,
        )
        .await
        .expect_err("execution mode without client must fail closed");
        assert!(matches!(missing, CellControlError::Unavailable(_)));

        // Execution mode with a configured client reports the exact state transition to EU.
        let outcome = report_cell_environment_state_with(
            CellRole::Execution,
            Some(&stub),
            "env-us-1",
            CellEnvironmentState::Running,
            7,
            None,
            true,
        )
        .await
        .expect("execution mode report succeeds")
        .expect("returns outcome");
        assert!(outcome.applied);
        assert_eq!(outcome.current_state, CellEnvironmentState::Running);
        assert_eq!(outcome.operation_generation, 7);

        let reports = stub.reports.lock().expect("lock");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].environment_id, "env-us-1");
        assert_eq!(reports[0].state, CellEnvironmentState::Running);
        assert_eq!(reports[0].operation_generation, 7);
    }
}
