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
pub mod lifecycle;
pub mod loops;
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
    /// Lifecycle trigger: the reconciler SignalWithStarts the
    /// environment workflow (D3 — Temporal is the only trigger path).
    pub temporal_trigger: std::sync::Arc<crate::temporal::TemporalTrigger>,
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
}
