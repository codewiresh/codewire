//! NVMe Postgres transactional orchestration jobs queue & step state machines
//! (D3B, #8840).
//!
//! Replaces Temporal Server workflow scheduling on migrated hot and background
//! paths with:
//! - Atomic transactional outbox (`INSERT` + `pg_notify('orchestration_jobs')`
//!   in the same Postgres transaction as the domain mutation, eliminating
//!   `dispatch_ambiguous`).
//! - Single-flight active job enforcement via partial unique index on
//!   `(kind, subject_id) WHERE state IN ('pending', 'running')`.
//! - `SELECT ... FOR UPDATE SKIP LOCKED` lease claiming with background
//!   heartbeat renewal and automatic crash reclaim.
//! - Explicit persisted step state machines with OpenTelemetry `TraceContext`
//!   propagation and `environment_lifecycle_journal` transition records.
//! - Level-triggered reconciliation for stranded operations and expired leases.

pub mod deletion_steps;
pub mod dispatch;
pub mod executor;
pub mod lifecycle_steps;
pub mod operations;
pub mod reconciler;
pub mod runner;
pub mod store;
#[cfg(test)]
mod tests;

use codewire_server_core::obs::TraceContext;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use time::OffsetDateTime;

/// Postgres `LISTEN`/`NOTIFY` channel name for ~1–3 ms NVMe Postgres job wakeup.
pub const ORCHESTRATION_JOBS_CHANNEL: &str = "orchestration_jobs";

/// Default maximum attempts before a job transitions to terminal `failed`.
pub const DEFAULT_MAX_ATTEMPTS: i32 = 10;

/// Master switch disabling Temporal Server client/worker startup and forcing
/// all migrated lifecycle, migration, and drain paths onto NVMe Postgres
/// `orchestration_jobs` + reconciler (D3B Phase 3, #8840).
pub const TEMPORAL_DISABLED_ENV: &str = "CODEWIRE_TEMPORAL_DISABLED";

/// Feature flag enabling atomic transactional outbox dispatch of
/// `JobKind::DestroyGc` on environment deletion (instead of Temporal trigger).
pub const DESTROY_GC_JOBS_ENV: &str = "CODEWIRE_D3B_DESTROY_GC_JOBS";

/// Feature flag enabling `JobKind::LiveMigration` dispatch on admin
/// environment migration (instead of Temporal workflow).
pub const MIGRATION_JOBS_ENV: &str = "CODEWIRE_D3B_MIGRATION_JOBS";

/// Feature flag enabling atomic transactional outbox dispatch of
/// `JobKind::R2Hibernate` on manual and idle hibernate (instead of Temporal stop).
pub const R2_HIBERNATE_JOBS_ENV: &str = "CODEWIRE_D3B_R2_HIBERNATE_JOBS";

/// Feature flag enabling atomic transactional outbox dispatch of
/// `JobKind::R2UffdWake` on stopped/hibernated environment start (instead of Temporal start).
pub const R2_UFFD_WAKE_JOBS_ENV: &str = "CODEWIRE_D3B_R2_UFFD_WAKE_JOBS";

/// Feature flag enabling `JobKind::ColdOciPull` dispatch on non-confidential
/// cold environment creates and retries (instead of Temporal create).
pub const COLD_OCI_PULL_JOBS_ENV: &str = "CODEWIRE_D3B_COLD_OCI_PULL_JOBS";

/// Feature flag enabling `JobKind::SevSnpBoot` dispatch on confidential
/// SEV-SNP environment creates and retries (instead of Temporal create).
pub const SEV_SNP_BOOT_JOBS_ENV: &str = "CODEWIRE_D3B_SEV_SNP_BOOT_JOBS";

/// Parse a standard boolean feature-flag environment value (`1`, `true`, `yes`).
pub fn parse_bool_flag(raw: Option<&str>) -> bool {
    raw.map(str::trim).is_some_and(|v| {
        v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
    })
}

/// Evaluate a D3B job flag with `CODEWIRE_TEMPORAL_DISABLED` taking precedence.
pub fn flag_enabled_or_temporal_disabled(temporal_disabled: bool, raw: Option<&str>) -> bool {
    temporal_disabled || parse_bool_flag(raw)
}

/// Whether Temporal Server integration is disabled for this process.
pub fn temporal_disabled() -> bool {
    parse_bool_flag(std::env::var(TEMPORAL_DISABLED_ENV).ok().as_deref())
}

/// Whether environment deletion should enqueue `JobKind::DestroyGc` atomically
/// inside the Postgres destroy transaction rather than firing a detached
/// Temporal `"destroy"` signal.
pub fn destroy_gc_jobs_enabled() -> bool {
    flag_enabled_or_temporal_disabled(
        temporal_disabled(),
        std::env::var(DESTROY_GC_JOBS_ENV).ok().as_deref(),
    )
}

/// Whether admin cross-node migrations should enqueue `JobKind::LiveMigration`
/// into `orchestration_jobs` rather than starting a Temporal workflow.
pub fn migration_jobs_enabled() -> bool {
    flag_enabled_or_temporal_disabled(
        temporal_disabled(),
        std::env::var(MIGRATION_JOBS_ENV).ok().as_deref(),
    )
}

/// Whether manual and idle hibernate should enqueue `JobKind::R2Hibernate`
/// atomically inside the Postgres hibernate transaction rather than triggering
/// a Temporal `"stop"` workflow.
pub fn r2_hibernate_jobs_enabled() -> bool {
    flag_enabled_or_temporal_disabled(
        temporal_disabled(),
        std::env::var(R2_HIBERNATE_JOBS_ENV).ok().as_deref(),
    )
}

/// Whether starting a stopped/hibernated environment should enqueue
/// `JobKind::R2UffdWake` atomically inside `admit_start` rather than
/// triggering a Temporal `"start"` workflow.
pub fn r2_uffd_wake_jobs_enabled() -> bool {
    flag_enabled_or_temporal_disabled(
        temporal_disabled(),
        std::env::var(R2_UFFD_WAKE_JOBS_ENV).ok().as_deref(),
    )
}

/// Whether non-confidential cold environment creates and retries should enqueue
/// `JobKind::ColdOciPull` into `orchestration_jobs` rather than triggering a
/// Temporal `"create"` workflow.
pub fn cold_oci_pull_jobs_enabled() -> bool {
    flag_enabled_or_temporal_disabled(
        temporal_disabled(),
        std::env::var(COLD_OCI_PULL_JOBS_ENV).ok().as_deref(),
    )
}

/// Whether confidential SEV-SNP environment creates and retries should enqueue
/// `JobKind::SevSnpBoot` into `orchestration_jobs` rather than triggering a
/// Temporal `"create"` workflow.
pub fn sev_snp_boot_jobs_enabled() -> bool {
    flag_enabled_or_temporal_disabled(
        temporal_disabled(),
        std::env::var(SEV_SNP_BOOT_JOBS_ENV).ok().as_deref(),
    )
}

/// Closed set of orchestration job kinds stored in `public.orchestration_jobs.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    SnapshotCapture,
    SnapshotDelete,
    CheckpointCapture,
    CheckpointDelete,
    ForkCapture,
    ForkDelete,
    CheckpointRestore,
    LiveMigration,
    R2Hibernate,
    R2UffdWake,
    ColdOciPull,
    NodeDrain,
    DestroyGc,
    SevSnpBoot,
    EnvironmentResize,
    RetrySetup,
    RestartSources,
    OrganizationDeletion,
    AccountDeletion,
    OrgBillingTeardown,
    AccountStripeCleanup,
    AccountDeletedMail,
}

impl JobKind {
    /// Job kinds owned and executed by `codewire-orchestration-worker`.
    /// Billing-owned kinds (`org_billing_teardown`, `account_stripe_cleanup`,
    /// `account_deleted_mail`) are claimed exclusively by `codewire-billing`.
    pub const ORCHESTRATION_WORKER_KINDS: &'static [&'static str] = &[
        "snapshot_capture",
        "snapshot_delete",
        "checkpoint_capture",
        "checkpoint_delete",
        "fork_capture",
        "fork_delete",
        "checkpoint_restore",
        "live_migration",
        "r2_hibernate",
        "r2_uffd_wake",
        "cold_oci_pull",
        "node_drain",
        "destroy_gc",
        "sev_snp_boot",
        "environment_resize",
        "retry_setup",
        "restart_sources",
        "organization_deletion",
        "account_deletion",
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SnapshotCapture => "snapshot_capture",
            Self::SnapshotDelete => "snapshot_delete",
            Self::CheckpointCapture => "checkpoint_capture",
            Self::CheckpointDelete => "checkpoint_delete",
            Self::ForkCapture => "fork_capture",
            Self::ForkDelete => "fork_delete",
            Self::CheckpointRestore => "checkpoint_restore",
            Self::LiveMigration => "live_migration",
            Self::R2Hibernate => "r2_hibernate",
            Self::R2UffdWake => "r2_uffd_wake",
            Self::ColdOciPull => "cold_oci_pull",
            Self::NodeDrain => "node_drain",
            Self::DestroyGc => "destroy_gc",
            Self::SevSnpBoot => "sev_snp_boot",
            Self::EnvironmentResize => "environment_resize",
            Self::RetrySetup => "retry_setup",
            Self::RestartSources => "restart_sources",
            Self::OrganizationDeletion => "organization_deletion",
            Self::AccountDeletion => "account_deletion",
            Self::OrgBillingTeardown => "org_billing_teardown",
            Self::AccountStripeCleanup => "account_stripe_cleanup",
            Self::AccountDeletedMail => "account_deleted_mail",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "snapshot_capture" => Some(Self::SnapshotCapture),
            "snapshot_delete" => Some(Self::SnapshotDelete),
            "checkpoint_capture" => Some(Self::CheckpointCapture),
            "checkpoint_delete" => Some(Self::CheckpointDelete),
            "fork_capture" => Some(Self::ForkCapture),
            "fork_delete" => Some(Self::ForkDelete),
            "checkpoint_restore" => Some(Self::CheckpointRestore),
            "live_migration" => Some(Self::LiveMigration),
            "r2_hibernate" => Some(Self::R2Hibernate),
            "r2_uffd_wake" => Some(Self::R2UffdWake),
            "cold_oci_pull" => Some(Self::ColdOciPull),
            "node_drain" => Some(Self::NodeDrain),
            "destroy_gc" => Some(Self::DestroyGc),
            "sev_snp_boot" => Some(Self::SevSnpBoot),
            "environment_resize" => Some(Self::EnvironmentResize),
            "retry_setup" => Some(Self::RetrySetup),
            "restart_sources" => Some(Self::RestartSources),
            "organization_deletion" => Some(Self::OrganizationDeletion),
            "account_deletion" => Some(Self::AccountDeletion),
            "org_billing_teardown" => Some(Self::OrgBillingTeardown),
            "account_stripe_cleanup" => Some(Self::AccountStripeCleanup),
            "account_deleted_mail" => Some(Self::AccountDeletedMail),
            _ => None,
        }
    }

    /// Initial persisted step for a newly enqueued job of this kind.
    pub const fn initial_step(self) -> JobStep {
        match self {
            Self::SnapshotCapture | Self::CheckpointCapture | Self::ForkCapture => {
                JobStep::CaptureRaw
            }
            Self::SnapshotDelete | Self::CheckpointDelete | Self::ForkDelete => {
                JobStep::DeleteObjects
            }
            Self::CheckpointRestore => JobStep::ExecuteRestore,
            Self::OrganizationDeletion => JobStep::DestroyEnvironments,
            Self::AccountDeletion => JobStep::AwaitOrganizations,
            Self::LiveMigration
            | Self::R2Hibernate
            | Self::R2UffdWake
            | Self::ColdOciPull
            | Self::NodeDrain
            | Self::DestroyGc
            | Self::SevSnpBoot
            | Self::EnvironmentResize
            | Self::RetrySetup
            | Self::RestartSources
            | Self::OrgBillingTeardown
            | Self::AccountStripeCleanup
            | Self::AccountDeletedMail => JobStep::Execute,
        }
    }
}

/// Closed set of job lifecycle states stored in `public.orchestration_jobs.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl JobState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Explicit persisted step enum for `public.orchestration_jobs.step`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStep {
    CaptureRaw,
    Clear,
    Keep,
    Abandon,
    TriggerTargetCreate,
    DeleteObjects,
    ExecuteRestore,
    RollbackRestore,
    Prepare,
    Execute,
    Verify,
    Finalize,
    DestroyEnvironments,
    AwaitBillingFinalized,
    TeardownTenantSecrets,
    ReconcileControlPlane,
    AwaitOrganizations,
    AwaitStripeCleanup,
    AwaitDeletedMail,
}

impl JobStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CaptureRaw => "capture_raw",
            Self::Clear => "clear",
            Self::Keep => "keep",
            Self::Abandon => "abandon",
            Self::TriggerTargetCreate => "trigger_target_create",
            Self::DeleteObjects => "delete_objects",
            Self::ExecuteRestore => "execute_restore",
            Self::RollbackRestore => "rollback_restore",
            Self::Prepare => "prepare",
            Self::Execute => "execute",
            Self::Verify => "verify",
            Self::Finalize => "finalize",
            Self::DestroyEnvironments => "destroy_environments",
            Self::AwaitBillingFinalized => "await_billing_finalized",
            Self::TeardownTenantSecrets => "teardown_tenant_secrets",
            Self::ReconcileControlPlane => "reconcile_control_plane",
            Self::AwaitOrganizations => "await_organizations",
            Self::AwaitStripeCleanup => "await_stripe_cleanup",
            Self::AwaitDeletedMail => "await_deleted_mail",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "capture_raw" => Some(Self::CaptureRaw),
            "clear" => Some(Self::Clear),
            "keep" => Some(Self::Keep),
            "abandon" => Some(Self::Abandon),
            "trigger_target_create" => Some(Self::TriggerTargetCreate),
            "delete_objects" => Some(Self::DeleteObjects),
            "execute_restore" => Some(Self::ExecuteRestore),
            "rollback_restore" => Some(Self::RollbackRestore),
            "prepare" => Some(Self::Prepare),
            "execute" => Some(Self::Execute),
            "verify" => Some(Self::Verify),
            "finalize" => Some(Self::Finalize),
            "destroy_environments" => Some(Self::DestroyEnvironments),
            "await_billing_finalized" => Some(Self::AwaitBillingFinalized),
            "teardown_tenant_secrets" => Some(Self::TeardownTenantSecrets),
            "reconcile_control_plane" => Some(Self::ReconcileControlPlane),
            "await_organizations" => Some(Self::AwaitOrganizations),
            "await_stripe_cleanup" => Some(Self::AwaitStripeCleanup),
            "await_deleted_mail" => Some(Self::AwaitDeletedMail),
            _ => None,
        }
    }
}

/// Typed database row for `public.orchestration_jobs`.
#[derive(Debug, Clone, FromRow, Serialize)]
pub struct OrchestrationJobRow {
    pub id: String,
    pub kind: String,
    pub subject_id: String,
    pub environment_id: Option<String>,
    pub generation: i64,
    pub state: String,
    pub step: String,
    pub payload_json: serde_json::Value,
    pub checkpoint_json: serde_json::Value,
    pub run_after: OffsetDateTime,
    pub lease_owner: Option<String>,
    pub lease_expires_at: Option<OffsetDateTime>,
    pub attempts: i32,
    pub max_attempts: i32,
    pub last_error: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub completed_at: Option<OffsetDateTime>,
}

impl OrchestrationJobRow {
    pub fn parsed_kind(&self) -> Option<JobKind> {
        JobKind::parse(&self.kind)
    }

    pub fn parsed_state(&self) -> Option<JobState> {
        JobState::parse(&self.state)
    }

    pub fn parsed_step(&self) -> Option<JobStep> {
        JobStep::parse(&self.step)
    }

    /// Extract the W3C trace context propagated from the API/caller into
    /// `payload_json["trace_context"]`, if present.
    pub fn trace_context(&self) -> TraceContext {
        self.payload_json
            .get("trace_context")
            .and_then(|v| serde_json::from_value::<TraceContext>(v.clone()).ok())
            .unwrap_or_default()
    }
}

/// Request to atomically enqueue a durable orchestration job.
#[derive(Debug, Clone)]
pub struct EnqueueJobRequest {
    pub kind: JobKind,
    pub subject_id: String,
    pub environment_id: Option<String>,
    pub generation: i64,
    pub payload: serde_json::Value,
    pub max_attempts: i32,
}

impl EnqueueJobRequest {
    /// Construct a job request carrying the caller's current OpenTelemetry
    /// W3C trace context inside `payload_json["trace_context"]`.
    pub fn new(kind: JobKind, subject_id: impl Into<String>) -> Self {
        let trace_context = TraceContext::current();
        let payload = if trace_context.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::json!({ "trace_context": trace_context })
        };
        Self {
            kind,
            subject_id: subject_id.into(),
            environment_id: None,
            generation: 0,
            payload,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        }
    }

    pub fn with_environment_id(mut self, environment_id: impl Into<String>) -> Self {
        self.environment_id = Some(environment_id.into());
        self
    }

    pub fn with_generation(mut self, generation: i64) -> Self {
        self.generation = generation.max(0);
        self
    }

    pub fn with_max_attempts(mut self, max_attempts: i32) -> Self {
        self.max_attempts = max_attempts.max(1);
        self
    }

    pub fn with_payload_field(mut self, key: &str, value: serde_json::Value) -> Self {
        if let Some(map) = self.payload.as_object_mut() {
            map.insert(key.to_owned(), value);
        }
        self
    }
}

/// Outcome of an idempotent single-flight enqueue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// A new job row was inserted and `pg_notify` emitted in this transaction.
    Enqueued { job_id: String },
    /// An active (`pending` or `running`) job for `(kind, subject_id)` already exists.
    AlreadyActive,
}

/// Query filter for admin inspection (`GET /admin/jobs`).
#[derive(Debug, Clone, Default)]
pub struct JobListFilter {
    pub kind: Option<JobKind>,
    pub state: Option<JobState>,
    pub environment_id: Option<String>,
    pub subject_id: Option<String>,
    pub limit: i64,
}
