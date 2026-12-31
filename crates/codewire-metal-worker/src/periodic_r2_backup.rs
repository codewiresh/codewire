//! Periodic and lifecycle-triggered incremental `CWDS02` R2 disk backups for
//! persistent/named Metal V2 sandboxes (#8109, #9047).
//!
//! Bounds RPO on bare-metal node failure by running periodic incremental
//! `CWDS02` backups (default 20 min, clamped to 15–30 min) plus immediate
//! incremental backups on VM stop and hibernate/suspend.
//!
//! Safety invariants:
//! - Only persistent/named sandboxes are eligible; ephemeral sandboxes and
//!   warm-pool standbys are never backed up.
//! - AMD SEV-SNP confidential VMs are excluded from plaintext host-side
//!   incremental backups.
//! - All disk I/O (writable-disk lookup, `FICLONE` staging, `CWDS02` sealing,
//!   and parent cleanup) runs off Tokio worker threads via `spawn_blocking`.
//! - Concurrency is bounded globally across periodic + stop + hibernate paths
//!   by a shared semaphore (`max_concurrent`, clamped `1..=8`), and per-VM
//!   in-flight deduplication prevents overlapping backups of the same VM.
//! - Disk pressure (`NvmePressureEvictor::disk_pressure_snapshot`) is checked
//!   off Tokio worker threads before staging local CoW parent reflinks.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::{self, StreamExt as _, TryStreamExt as _};
use prometheus::{
    Encoder as _, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, Opts, Registry,
    TextEncoder,
};
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use tokio::sync::{Semaphore, mpsc};
use zeroize::Zeroizing;

use crate::disk_io::copy_regular_reflink_or_sparse;
use crate::disk_snapshot_cwds02::{Cwds02ParentInput, seal_cwds02_to_writer};
use crate::disk_snapshot_r2::{DEFAULT_DISK_CHUNK_BYTES, validate_s3_etag};
use crate::disk_snapshot_r2_stream::{
    DEFAULT_MULTIPART_UPLOAD_CONCURRENCY, MultipartChannelWriter, MultipartStreamItem,
};
use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot};
use crate::types::{VmPhase, VmRecord, validate_vm_id};
use crate::uffd_r2::{R2_AES_256_KEY_BYTES, decode_r2_dek_hex, validate_org_id};
use crate::vmm::VmmBackend;

/// Environment variables configuring periodic incremental R2 backups.
pub const CW_METAL_PERIODIC_R2_BACKUP_ENABLED_ENV: &str = "CW_METAL_PERIODIC_R2_BACKUP_ENABLED";
pub const CW_METAL_PERIODIC_R2_BACKUP_INTERVAL_SECS_ENV: &str =
    "CW_METAL_PERIODIC_R2_BACKUP_INTERVAL_SECS";
pub const CW_METAL_PERIODIC_R2_BACKUP_ON_STOP_ENV: &str = "CW_METAL_PERIODIC_R2_BACKUP_ON_STOP";
pub const CW_METAL_PERIODIC_R2_BACKUP_ON_HIBERNATE_ENV: &str =
    "CW_METAL_PERIODIC_R2_BACKUP_ON_HIBERNATE";
pub const CW_METAL_PERIODIC_R2_BACKUP_MAX_CONCURRENT_ENV: &str =
    "CW_METAL_PERIODIC_R2_BACKUP_MAX_CONCURRENT";
pub const CW_METAL_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES_ENV: &str =
    "CW_METAL_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES";
pub const CW_METAL_R2_BACKUP_URL_ENV: &str = "CW_METAL_R2_BACKUP_URL";
pub const CW_METAL_R2_GATEWAY_URL_ENV: &str = "CW_METAL_R2_GATEWAY_URL";
pub const CW_METAL_R2_BACKUP_PREFIX_ENV: &str = "CW_METAL_R2_BACKUP_PREFIX";
pub const CW_METAL_R2_BACKUP_DEK_HEX_ENV: &str = "CW_METAL_R2_BACKUP_DEK_HEX";

/// Minimum periodic backup interval (15 min).
pub const MIN_PERIODIC_R2_BACKUP_INTERVAL_SECS: u64 = 900;
/// Default periodic backup interval (20 min).
pub const DEFAULT_PERIODIC_R2_BACKUP_INTERVAL_SECS: u64 = 1_200;
/// Maximum periodic backup interval (30 min).
pub const MAX_PERIODIC_R2_BACKUP_INTERVAL_SECS: u64 = 1_800;
/// Default concurrent incremental backup uploads per node.
pub const DEFAULT_PERIODIC_R2_BACKUP_MAX_CONCURRENT: usize = 2;
/// Default minimum dirty-extent delta (4 MiB) required for periodic triggers.
pub const DEFAULT_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES: u64 = 4 * 1024 * 1024;
/// Default R2 key prefix for periodic incremental disk backups.
pub const DEFAULT_R2_BACKUP_PREFIX: &str = "metal-disk-backups";
/// Directory under `snapshot_root` storing the latest local CoW parent reflink per VM.
pub const PERIODIC_R2_PARENTS_DIRNAME: &str = ".periodic-r2-parents";
/// Default part size (16 MiB) for streaming S3/R2 multipart periodic backups.
/// Keeps per-backup memory strictly bounded to `part_size * concurrency` and
/// supports multi-GiB disks beyond the 5 GiB single-PUT object limit.
pub const DEFAULT_PERIODIC_R2_MULTIPART_PART_BYTES: usize = 16 * 1024 * 1024;
const MIN_PERIODIC_R2_MULTIPART_PART_BYTES: usize = 64 * 1024;

const R2_BACKUP_UPLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const PERIODIC_POLL_MIN_SECS: u64 = 60;
const PERIODIC_POLL_MAX_SECS: u64 = 300;
const DURATION_HISTOGRAM_BUCKETS: &[f64] = &[
    0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0,
];

/// Bounded-cardinality Prometheus metric names for periodic incremental R2 backups.
pub const PERIODIC_R2_BACKUP_RUNS_TOTAL_METRIC: &str = "metal_worker_periodic_r2_backup_runs_total";
pub const PERIODIC_R2_BACKUP_DELTA_BYTES_TOTAL_METRIC: &str =
    "metal_worker_periodic_r2_backup_delta_bytes_total";
pub const PERIODIC_R2_BACKUP_SKIPPED_BYTES_TOTAL_METRIC: &str =
    "metal_worker_periodic_r2_backup_skipped_bytes_total";
pub const PERIODIC_R2_BACKUP_DURATION_SECONDS_METRIC: &str =
    "metal_worker_periodic_r2_backup_duration_seconds";

/// Lifecycle event that triggered an incremental R2 backup evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupTrigger {
    /// Background 15–30 min periodic tick while the sandbox is running.
    Periodic,
    /// Pre-completion hook fired when a persistent sandbox stops.
    OnStop,
    /// Pre-sleep hook fired when a persistent sandbox hibernates/suspends.
    OnHibernate,
}

impl BackupTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Periodic => "periodic",
            Self::OnStop => "on_stop",
            Self::OnHibernate => "on_hibernate",
        }
    }
}

/// Outcome of evaluating whether a sandbox should run an incremental R2 backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupEligibility {
    Eligible,
    Disabled,
    TriggerDisabled,
    EphemeralSandbox,
    ConfidentialExcluded,
    InvalidPhase,
    CooldownActive,
}

/// Configuration for periodic and lifecycle-triggered incremental R2 backups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodicR2BackupConfig {
    pub enabled: bool,
    pub interval: Duration,
    pub backup_on_stop: bool,
    pub backup_on_hibernate: bool,
    pub max_concurrent: usize,
    pub min_dirty_bytes: u64,
}

impl Default for PeriodicR2BackupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval: Duration::from_secs(DEFAULT_PERIODIC_R2_BACKUP_INTERVAL_SECS),
            backup_on_stop: true,
            backup_on_hibernate: true,
            max_concurrent: DEFAULT_PERIODIC_R2_BACKUP_MAX_CONCURRENT,
            min_dirty_bytes: DEFAULT_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES,
        }
    }
}

impl PeriodicR2BackupConfig {
    /// Parse configuration from environment variables with safe bounds,
    /// defaulting `enabled` to `false` when no R2 backup target is configured.
    pub fn from_env() -> Self {
        Self::from_env_with_r2_configured(false)
    }

    /// Parse configuration from environment variables, defaulting `enabled` to
    /// `r2_configured` when `CW_METAL_PERIODIC_R2_BACKUP_ENABLED` is unset.
    pub fn from_env_with_r2_configured(r2_configured: bool) -> Self {
        Self::from_raw_with_default_enabled(
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_ENABLED_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_INTERVAL_SECS_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_ON_STOP_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_ON_HIBERNATE_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_MAX_CONCURRENT_ENV)
                .ok()
                .as_deref(),
            std::env::var(CW_METAL_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES_ENV)
                .ok()
                .as_deref(),
            r2_configured,
        )
    }

    pub fn from_raw(
        enabled_raw: Option<&str>,
        interval_secs_raw: Option<&str>,
        on_stop_raw: Option<&str>,
        on_hibernate_raw: Option<&str>,
        max_concurrent_raw: Option<&str>,
        min_dirty_bytes_raw: Option<&str>,
    ) -> Self {
        Self::from_raw_with_default_enabled(
            enabled_raw,
            interval_secs_raw,
            on_stop_raw,
            on_hibernate_raw,
            max_concurrent_raw,
            min_dirty_bytes_raw,
            false,
        )
    }

    pub fn from_raw_with_default_enabled(
        enabled_raw: Option<&str>,
        interval_secs_raw: Option<&str>,
        on_stop_raw: Option<&str>,
        on_hibernate_raw: Option<&str>,
        max_concurrent_raw: Option<&str>,
        min_dirty_bytes_raw: Option<&str>,
        default_enabled: bool,
    ) -> Self {
        let enabled = parse_bool_env(enabled_raw, default_enabled);
        let interval_secs = interval_secs_raw
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_PERIODIC_R2_BACKUP_INTERVAL_SECS)
            .clamp(
                MIN_PERIODIC_R2_BACKUP_INTERVAL_SECS,
                MAX_PERIODIC_R2_BACKUP_INTERVAL_SECS,
            );
        let backup_on_stop = parse_bool_env(on_stop_raw, true);
        let backup_on_hibernate = parse_bool_env(on_hibernate_raw, true);
        let max_concurrent = max_concurrent_raw
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_PERIODIC_R2_BACKUP_MAX_CONCURRENT)
            .clamp(1, 8);
        let min_dirty_bytes = min_dirty_bytes_raw
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_PERIODIC_R2_BACKUP_MIN_DIRTY_BYTES);
        Self {
            enabled,
            interval: Duration::from_secs(interval_secs),
            backup_on_stop,
            backup_on_hibernate,
            max_concurrent,
            min_dirty_bytes,
        }
    }

    /// Background tick cadence used to scan for due sandboxes. Polls faster
    /// than `interval` so sandboxes whose cooldown just expired are backed up
    /// promptly without adding an extra full interval to RPO.
    pub fn poll_interval(&self) -> Duration {
        let secs =
            (self.interval.as_secs() / 4).clamp(PERIODIC_POLL_MIN_SECS, PERIODIC_POLL_MAX_SECS);
        Duration::from_secs(secs)
    }
}

fn parse_bool_env(raw: Option<&str>, default: bool) -> bool {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| match s.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        })
        .unwrap_or(default)
}

/// R2 HTTP gateway endpoint and AEAD encryption key used by [`Cwds02R2BackupHook`].
#[derive(Clone)]
pub struct PeriodicR2BackupTargetConfig {
    pub gateway_url: String,
    pub key_prefix: String,
    pub dek_hex: Zeroizing<String>,
    pub auth_token: Option<Arc<String>>,
}

impl std::fmt::Debug for PeriodicR2BackupTargetConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeriodicR2BackupTargetConfig")
            .field("gateway_url", &self.gateway_url)
            .field("key_prefix", &self.key_prefix)
            .field("dek_hex", &"[REDACTED]")
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl PeriodicR2BackupTargetConfig {
    /// Validate and construct a target configuration.
    pub fn new(
        gateway_url: impl Into<String>,
        key_prefix: impl Into<String>,
        dek_hex: Zeroizing<String>,
        auth_token: Option<Arc<String>>,
    ) -> Result<Self, WorkerError> {
        let raw_url = gateway_url.into();
        let trimmed_url = raw_url.trim().trim_end_matches('/');
        let parsed = reqwest::Url::parse(trimmed_url).map_err(|err| {
            WorkerError::InvalidRequest(format!("invalid R2 backup gateway URL: {err}"))
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(WorkerError::InvalidRequest(
                "R2 backup gateway URL must use http or https".into(),
            ));
        }
        if parsed.host_str().is_none() {
            return Err(WorkerError::InvalidRequest(
                "R2 backup gateway URL must include a host".into(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(WorkerError::InvalidRequest(
                "R2 backup gateway URL must not embed credentials".into(),
            ));
        }

        let raw_prefix = key_prefix.into();
        let trimmed_prefix = raw_prefix.trim().trim_matches('/');
        if trimmed_prefix.contains("..")
            || trimmed_prefix.bytes().any(|b| {
                b == b'\\' || b == 0 || b == b'\r' || b == b'\n' || b.is_ascii_whitespace()
            })
        {
            return Err(WorkerError::InvalidRequest(
                "R2 backup key prefix contains disallowed characters".into(),
            ));
        }
        let _ = decode_r2_dek_hex(dek_hex.as_str())?;

        Ok(Self {
            gateway_url: trimmed_url.to_owned(),
            key_prefix: trimmed_prefix.to_owned(),
            dek_hex,
            auth_token,
        })
    }

    /// Resolve an optional R2 backup target from environment variables.
    ///
    /// Returns `Ok(None)` when neither `CW_METAL_R2_BACKUP_URL` nor
    /// `CW_METAL_R2_BACKUP_DEK_HEX` is configured. Fails closed if a backup
    /// URL is set without a valid 256-bit `CW_METAL_R2_BACKUP_DEK_HEX`.
    pub fn from_env_lookup<F>(
        auth_token: Option<Arc<String>>,
        get_env: F,
    ) -> Result<Option<Self>, WorkerError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let explicit_url = get_env(CW_METAL_R2_BACKUP_URL_ENV)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let fallback_gateway_url = get_env(CW_METAL_R2_GATEWAY_URL_ENV)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let dek_hex = get_env(CW_METAL_R2_BACKUP_DEK_HEX_ENV)
            .map(|s| Zeroizing::new(s.trim().to_owned()))
            .filter(|s| !s.is_empty());

        let gateway_url = match (explicit_url, fallback_gateway_url, &dek_hex) {
            (Some(url), _, _) => url,
            (None, Some(url), Some(_)) => url,
            (None, _, None) => return Ok(None),
            (None, None, Some(_)) => {
                return Err(WorkerError::InvalidRequest(format!(
                    "{CW_METAL_R2_BACKUP_DEK_HEX_ENV} requires {CW_METAL_R2_BACKUP_URL_ENV} or {CW_METAL_R2_GATEWAY_URL_ENV}"
                )));
            }
        };
        let dek_hex = dek_hex.ok_or_else(|| {
            WorkerError::InvalidRequest(format!(
                "{CW_METAL_R2_BACKUP_URL_ENV} requires {CW_METAL_R2_BACKUP_DEK_HEX_ENV} (64-char hex AES-256 key)"
            ))
        })?;
        let prefix = get_env(CW_METAL_R2_BACKUP_PREFIX_ENV)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_R2_BACKUP_PREFIX.to_owned());

        Self::new(gateway_url, prefix, dek_hex, auth_token).map(Some)
    }
}

/// Returns `true` when `record` represents a persistent/named sandbox eligible
/// for incremental R2 backups, and `false` for warm-pool standbys or ephemeral
/// scratch VMs.
pub fn is_persistent_or_named_sandbox(record: &VmRecord) -> bool {
    if record.environment_id.trim().is_empty() || record.claim_uid.trim().is_empty() {
        return false;
    }
    let vm_lower = record.vm_id.to_ascii_lowercase();
    let env_lower = record.environment_id.to_ascii_lowercase();
    const EXCLUDED_PREFIXES: [&str; 4] = ["warm-standby-", "standby-", "ephemeral-", "scratch-"];
    !EXCLUDED_PREFIXES
        .iter()
        .any(|prefix| vm_lower.starts_with(prefix) || env_lower.starts_with(prefix))
}

/// Directory storing the latest local CoW parent reflink for `vm_id`.
pub fn vm_backup_parent_dir(snapshot_root: &Path, vm_id: &str) -> PathBuf {
    snapshot_root.join(PERIODIC_R2_PARENTS_DIRNAME).join(vm_id)
}

/// Snapshot of a sandbox's backup-relevant metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxBackupTarget {
    pub vm_id: String,
    pub organization_id: String,
    /// `true` for persistent or named sandboxes that survive across stops;
    /// `false` for ephemeral scratch sandboxes or warm-pool standbys.
    pub persistent_or_named: bool,
    pub confidential: bool,
    pub phase: VmPhase,
    pub last_backup_at: Option<Instant>,
    pub last_parent_capture_name: Option<String>,
}

/// Determine whether `target` should execute an incremental R2 backup for
/// `trigger` at instant `now`.
pub fn evaluate_backup_eligibility(
    cfg: &PeriodicR2BackupConfig,
    target: &SandboxBackupTarget,
    trigger: BackupTrigger,
    now: Instant,
) -> BackupEligibility {
    if !cfg.enabled {
        return BackupEligibility::Disabled;
    }
    match trigger {
        BackupTrigger::OnStop if !cfg.backup_on_stop => {
            return BackupEligibility::TriggerDisabled;
        }
        BackupTrigger::OnHibernate if !cfg.backup_on_hibernate => {
            return BackupEligibility::TriggerDisabled;
        }
        _ => {}
    }
    if !target.persistent_or_named {
        return BackupEligibility::EphemeralSandbox;
    }
    if target.confidential {
        return BackupEligibility::ConfidentialExcluded;
    }
    match trigger {
        BackupTrigger::Periodic => {
            if target.phase != VmPhase::Running {
                return BackupEligibility::InvalidPhase;
            }
            if let Some(last) = target.last_backup_at
                && now.saturating_duration_since(last) < cfg.interval
            {
                return BackupEligibility::CooldownActive;
            }
        }
        BackupTrigger::OnStop | BackupTrigger::OnHibernate => {
            if !matches!(
                target.phase,
                VmPhase::Running | VmPhase::Paused | VmPhase::Stopped
            ) {
                return BackupEligibility::InvalidPhase;
            }
        }
    }
    BackupEligibility::Eligible
}

/// Event delivered to a [`PeriodicR2BackupHook`] when a sandbox is eligible for
/// an incremental `CWDS02` R2 backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncrementalR2BackupHookEvent {
    pub vm_id: String,
    pub organization_id: String,
    pub trigger: BackupTrigger,
    pub parent_capture_name: Option<String>,
}

/// Outcome returned by a [`PeriodicR2BackupHook`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncrementalR2BackupHookOutcome {
    /// Backup completed and produced a new kept parent capture name.
    Completed {
        capture_name: String,
        ciphertext_bytes: u64,
        delta_bytes_skipped: u64,
    },
    /// Hook skipped backup (e.g., dirty bytes below threshold or scheduler unattached).
    Skipped { reason: &'static str },
}

/// Async lifecycle hook invoked on periodic ticks, stop, and hibernate for
/// eligible persistent/named sandboxes.
#[async_trait]
pub trait PeriodicR2BackupHook: Send + Sync {
    async fn on_backup_requested(
        &self,
        event: IncrementalR2BackupHookEvent,
    ) -> Result<IncrementalR2BackupHookOutcome, WorkerError>;

    /// Release any per-VM cached state (such as parent chunk digests) when a
    /// VM is destroyed.
    fn on_vm_destroyed(&self, _vm_id: &str) {}
}

/// Default no-op hook used when no R2 backup target is attached.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopPeriodicR2BackupHook;

#[async_trait]
impl PeriodicR2BackupHook for NoopPeriodicR2BackupHook {
    async fn on_backup_requested(
        &self,
        _event: IncrementalR2BackupHookEvent,
    ) -> Result<IncrementalR2BackupHookOutcome, WorkerError> {
        Ok(IncrementalR2BackupHookOutcome::Skipped {
            reason: "scheduler_unattached",
        })
    }
}

struct SealedCwds02Backup {
    capture_name: String,
    staging_dir: PathBuf,
    prev_parent_dir: Option<PathBuf>,
    ciphertext_bytes: u64,
    delta_bytes_skipped: u64,
    sha256_hex: String,
    chunk_digests: HashMap<(u64, u32), [u8; 32]>,
    skipped_below_threshold: bool,
}

#[derive(Default)]
struct ParentDigestState {
    digests: HashMap<String, HashMap<(u64, u32), [u8; 32]>>,
    /// Cancellation flags for currently executing backups per `vm_id`.
    /// Entries exist only while a backup is in flight, so destroyed VMs never
    /// leave stale keys behind.
    in_flight: HashMap<String, Vec<Arc<AtomicBool>>>,
}

struct ActiveHookBackupGuard<'a> {
    state: &'a Mutex<ParentDigestState>,
    vm_id: String,
    destroyed: Arc<AtomicBool>,
}

impl Drop for ActiveHookBackupGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entries) = guard.in_flight.get_mut(&self.vm_id) {
            entries.retain(|flag| !Arc::ptr_eq(flag, &self.destroyed));
            if entries.is_empty() {
                guard.in_flight.remove(&self.vm_id);
            }
        }
    }
}

/// Built-in [`PeriodicR2BackupHook`] that snapshots a VM's writable disk via
/// `FICLONE` CoW reflink, seals an incremental `CWDS02` delta against the
/// previous local parent off Tokio worker threads (`spawn_blocking`), and
/// streams the AEAD ciphertext to the configured R2 HTTP gateway with bounded
/// memory (single-part PUT when `<= multipart_part_size_bytes`, streaming S3
/// multipart upload otherwise).
pub struct Cwds02R2BackupHook {
    target: PeriodicR2BackupTargetConfig,
    vmm: Arc<dyn VmmBackend>,
    snapshot_root: PathBuf,
    node_name: String,
    min_dirty_bytes: u64,
    multipart_part_size_bytes: usize,
    client: reqwest::Client,
    seq: AtomicU64,
    parent_digests: Mutex<ParentDigestState>,
}

impl Cwds02R2BackupHook {
    pub fn new(
        target: PeriodicR2BackupTargetConfig,
        vmm: Arc<dyn VmmBackend>,
        snapshot_root: PathBuf,
        node_name: String,
        min_dirty_bytes: u64,
    ) -> Result<Self, WorkerError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(R2_BACKUP_UPLOAD_TIMEOUT)
            .build()
            .map_err(|err| WorkerError::Vmm(format!("build R2 backup HTTP client: {err}")))?;
        Ok(Self {
            target,
            vmm,
            snapshot_root,
            node_name,
            min_dirty_bytes,
            multipart_part_size_bytes: DEFAULT_PERIODIC_R2_MULTIPART_PART_BYTES,
            client,
            seq: AtomicU64::new(1),
            parent_digests: Mutex::new(ParentDigestState::default()),
        })
    }

    /// Override the streaming multipart part size (clamped to `>= 64 KiB`).
    pub fn with_multipart_part_size_bytes(mut self, part_size_bytes: usize) -> Self {
        self.multipart_part_size_bytes = part_size_bytes.max(MIN_PERIODIC_R2_MULTIPART_PART_BYTES);
        self
    }

    #[cfg(test)]
    pub(crate) fn has_parent_digests(&self, vm_id: &str) -> bool {
        self.parent_digests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .digests
            .contains_key(vm_id)
    }

    #[cfg(test)]
    pub(crate) fn cached_parent_digest_vm_count(&self) -> usize {
        self.parent_digests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .digests
            .len()
    }

    fn next_capture_name(&self, vm_id: &str) -> String {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let sanitized: String = vm_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .take(40)
            .collect();
        format!("cw-r2bak-{sanitized}-{ts_ms}-{seq}")
    }

    fn object_url(
        &self,
        organization_id: &str,
        vm_id: &str,
        capture_name: &str,
    ) -> Result<String, WorkerError> {
        validate_org_id(organization_id)?;
        validate_vm_id(vm_id).map_err(WorkerError::InvalidRequest)?;
        validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;
        if self.target.key_prefix.is_empty() {
            Ok(format!(
                "{}/{organization_id}/{vm_id}/{capture_name}.cwds02",
                self.target.gateway_url
            ))
        } else {
            Ok(format!(
                "{}/{}/{organization_id}/{vm_id}/{capture_name}.cwds02",
                self.target.gateway_url, self.target.key_prefix
            ))
        }
    }

    fn apply_auth_header(
        &self,
        mut req: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, WorkerError> {
        if let Some(token) = &self.target.auth_token {
            let header = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
                .map_err(|err| WorkerError::InvalidRequest(format!("R2 auth header: {err}")))?;
            req = req.header(AUTHORIZATION, header);
        }
        Ok(req)
    }

    fn apply_backup_headers(
        &self,
        mut req: reqwest::RequestBuilder,
        event: &IncrementalR2BackupHookEvent,
        sha256_hex: Option<&str>,
    ) -> Result<reqwest::RequestBuilder, WorkerError> {
        req = req
            .header("x-cw-node-name", &self.node_name)
            .header("x-cw-backup-trigger", event.trigger.as_str());
        if let Some(sha) = sha256_hex {
            req = req.header("x-cw-sha256", sha);
        }
        if let Some(parent) = event.parent_capture_name.as_deref() {
            req = req.header("x-cw-parent-capture", parent);
        }
        self.apply_auth_header(req)
    }

    async fn put_single_part(
        &self,
        object_url: &str,
        event: &IncrementalR2BackupHookEvent,
        sha256_hex: &str,
        body: Bytes,
    ) -> Result<(), WorkerError> {
        let req = self
            .client
            .put(object_url)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, body.len());
        let req = self.apply_backup_headers(req, event, Some(sha256_hex))?;
        let resp = req
            .body(body)
            .send()
            .await
            .map_err(|err| WorkerError::Vmm(format!("R2 periodic backup PUT failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(WorkerError::Vmm(format!(
                "R2 periodic backup PUT returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn initiate_multipart_upload(
        &self,
        object_url: &str,
        event: &IncrementalR2BackupHookEvent,
    ) -> Result<String, WorkerError> {
        let mut init_url = reqwest::Url::parse(object_url)
            .map_err(|err| WorkerError::InvalidRequest(format!("invalid R2 object URL: {err}")))?;
        init_url.set_query(Some("uploads"));
        let req = self.client.post(init_url);
        let req = self.apply_backup_headers(req, event, None)?;
        let resp = req.send().await.map_err(|err| {
            WorkerError::Vmm(format!(
                "R2 periodic backup CreateMultipartUpload failed: {err}"
            ))
        })?;
        if !resp.status().is_success() {
            return Err(WorkerError::Vmm(format!(
                "R2 periodic backup CreateMultipartUpload returned HTTP {}",
                resp.status()
            )));
        }
        let body = resp.text().await.map_err(|err| {
            WorkerError::Vmm(format!(
                "R2 periodic backup CreateMultipartUpload body read failed: {err}"
            ))
        })?;
        extract_s3_upload_id(&body)
    }

    async fn upload_multipart_part(
        &self,
        object_url: &str,
        upload_id: &str,
        part_num: usize,
        payload: Bytes,
    ) -> Result<(usize, String), WorkerError> {
        let mut part_url = reqwest::Url::parse(object_url)
            .map_err(|err| WorkerError::InvalidRequest(format!("invalid R2 object URL: {err}")))?;
        part_url
            .query_pairs_mut()
            .append_pair("partNumber", &part_num.to_string())
            .append_pair("uploadId", upload_id);
        let req = self
            .client
            .put(part_url)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, payload.len());
        let req = self.apply_auth_header(req)?;
        let resp = req.body(payload).send().await.map_err(|err| {
            WorkerError::Vmm(format!(
                "R2 periodic backup multipart PUT part {part_num} failed: {err}"
            ))
        })?;
        if !resp.status().is_success() {
            return Err(WorkerError::Vmm(format!(
                "R2 periodic backup multipart PUT part {part_num} returned HTTP {}",
                resp.status()
            )));
        }
        let raw_etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                WorkerError::Vmm(format!(
                    "R2 periodic backup multipart PUT part {part_num} missing ETag header"
                ))
            })?;
        let etag = validate_s3_etag(raw_etag)?;
        Ok((part_num, etag))
    }

    async fn complete_multipart_upload(
        &self,
        object_url: &str,
        upload_id: &str,
        event: &IncrementalR2BackupHookEvent,
        sha256_hex: &str,
        parts: &[(usize, String)],
    ) -> Result<(), WorkerError> {
        let mut complete_url = reqwest::Url::parse(object_url)
            .map_err(|err| WorkerError::InvalidRequest(format!("invalid R2 object URL: {err}")))?;
        complete_url
            .query_pairs_mut()
            .append_pair("uploadId", upload_id);
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (part_num, etag) in parts {
            use std::fmt::Write as _;
            let _ = write!(
                &mut xml,
                "<Part><PartNumber>{part_num}</PartNumber><ETag>{etag}</ETag></Part>"
            );
        }
        xml.push_str("</CompleteMultipartUpload>");
        let req = self
            .client
            .post(complete_url)
            .header(CONTENT_TYPE, "application/xml");
        let req = self.apply_backup_headers(req, event, Some(sha256_hex))?;
        let resp = req.body(xml).send().await.map_err(|err| {
            WorkerError::Vmm(format!(
                "R2 periodic backup CompleteMultipartUpload failed: {err}"
            ))
        })?;
        if !resp.status().is_success() {
            return Err(WorkerError::Vmm(format!(
                "R2 periodic backup CompleteMultipartUpload returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn abort_multipart_upload(&self, object_url: &str, upload_id: &str) {
        let Ok(mut abort_url) = reqwest::Url::parse(object_url) else {
            return;
        };
        abort_url
            .query_pairs_mut()
            .append_pair("uploadId", upload_id);
        if let Ok(req) = self.apply_auth_header(self.client.delete(abort_url)) {
            // Best-effort abort so R2 does not retain orphan multipart parts.
            let _ = req.send().await;
        }
    }

    async fn finalize_completed_backup(
        &self,
        vm_id: &str,
        sealed: SealedCwds02Backup,
        destroyed: &AtomicBool,
    ) -> IncrementalR2BackupHookOutcome {
        let destroyed_mid_flight = {
            let mut state = self
                .parent_digests
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if destroyed.load(Ordering::Acquire) {
                true
            } else {
                state.digests.insert(vm_id.to_owned(), sealed.chunk_digests);
                false
            }
        };
        if destroyed_mid_flight {
            cleanup_staging_dir(sealed.staging_dir).await;
            if let Some(prev_dir) = sealed.prev_parent_dir {
                cleanup_staging_dir(prev_dir).await;
            }
            cleanup_staging_dir(vm_backup_parent_dir(&self.snapshot_root, vm_id)).await;
            return IncrementalR2BackupHookOutcome::Skipped {
                reason: "vm_destroyed_in_flight",
            };
        }
        if let Some(prev_dir) = sealed.prev_parent_dir {
            let _ = tokio::task::spawn_blocking(move || {
                // Best-effort pruning of superseded local CoW parent reflink.
                let _ = fs::remove_dir_all(prev_dir);
            })
            .await;
        }
        IncrementalR2BackupHookOutcome::Completed {
            capture_name: sealed.capture_name,
            ciphertext_bytes: sealed.ciphertext_bytes,
            delta_bytes_skipped: sealed.delta_bytes_skipped,
        }
    }
}

fn extract_s3_upload_id(xml: &str) -> Result<String, WorkerError> {
    let start_tag = "<UploadId>";
    let end_tag = "</UploadId>";
    let start = xml.find(start_tag).ok_or_else(|| {
        WorkerError::Vmm("R2 CreateMultipartUpload response missing <UploadId>".into())
    })? + start_tag.len();
    let end = xml[start..].find(end_tag).ok_or_else(|| {
        WorkerError::Vmm("R2 CreateMultipartUpload response missing </UploadId>".into())
    })? + start;
    let upload_id = xml[start..end].trim();
    if upload_id.is_empty()
        || upload_id.len() > 1024
        || upload_id
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(WorkerError::Vmm(
            "R2 CreateMultipartUpload returned invalid <UploadId>".into(),
        ));
    }
    Ok(upload_id.to_owned())
}

async fn cleanup_staging_dir(staging_dir: PathBuf) {
    let _ = tokio::task::spawn_blocking(move || {
        // Best-effort cleanup so failed or skipped backup never replaces prior parent.
        let _ = fs::remove_dir_all(staging_dir);
    })
    .await;
}

#[allow(clippy::too_many_arguments)]
fn stage_and_seal_cwds02_streaming_blocking(
    vmm: &dyn VmmBackend,
    snapshot_root: &Path,
    vm_id: &str,
    organization_id: &str,
    capture_name: &str,
    parent_capture_name: Option<&str>,
    parent_chunk_digests: Option<&HashMap<(u64, u32), [u8; 32]>>,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    trigger: BackupTrigger,
    min_dirty_bytes: u64,
    part_size_bytes: usize,
    tx: mpsc::Sender<MultipartStreamItem>,
) -> Result<Option<SealedCwds02Backup>, WorkerError> {
    let tx_signal = tx.clone();
    let Some(src_disk) = vmm.writable_disk_path(vm_id) else {
        let _ = tx_signal.blocking_send(Ok(None));
        return Ok(None);
    };
    let meta = match fs::symlink_metadata(&src_disk) {
        Ok(m) if m.file_type().is_file() => m,
        _ => {
            let _ = tx_signal.blocking_send(Ok(None));
            return Ok(None);
        }
    };
    if meta.len() == 0 {
        let _ = tx_signal.blocking_send(Ok(None));
        return Ok(None);
    }

    let vm_parents_dir = vm_backup_parent_dir(snapshot_root, vm_id);
    let staging_dir = vm_parents_dir.join(capture_name);
    if let Err(err) = fs::create_dir_all(&staging_dir)
        .and_then(|()| fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700)))
    {
        let _ = tx_signal.blocking_send(Err(WorkerError::Vmm(format!(
            "create periodic backup staging dir failed: {err}"
        ))));
        return Err(WorkerError::Io(err));
    }
    let staged_disk = staging_dir.join("state.raw");

    if let Err(err) = copy_regular_reflink_or_sparse(&src_disk, &staged_disk, 0o600, false) {
        // Best-effort cleanup of incomplete staging directory.
        let _ = fs::remove_dir_all(&staging_dir);
        let _ = tx_signal.blocking_send(Err(WorkerError::Vmm(format!(
            "stage periodic backup disk failed: {err}"
        ))));
        return Err(WorkerError::Io(err));
    }

    let prev_parent_dir = parent_capture_name.map(|p| vm_parents_dir.join(p));
    let parent_disk = prev_parent_dir
        .as_ref()
        .map(|d| d.join("state.raw"))
        .filter(|p| {
            fs::symlink_metadata(p)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
        });
    let parent_input = match (parent_capture_name, parent_disk.as_deref()) {
        (Some(name), Some(path)) => Some(Cwds02ParentInput {
            parent_capture_name: name,
            parent_disk_path: Some(path),
            parent_chunk_digests,
        }),
        (Some(name), None) if parent_chunk_digests.is_some() => Some(Cwds02ParentInput {
            parent_capture_name: name,
            parent_disk_path: None,
            parent_chunk_digests,
        }),
        _ => None,
    };

    let writer = MultipartChannelWriter::new(part_size_bytes, tx);
    let stats = match seal_cwds02_to_writer(
        &staged_disk,
        organization_id,
        capture_name,
        dek,
        DEFAULT_DISK_CHUNK_BYTES,
        parent_input.as_ref(),
        writer,
    ) {
        Ok(stats) => {
            let _ = tx_signal.blocking_send(Ok(None));
            stats
        }
        Err(err) => {
            // Best-effort cleanup of failed staging directory; keep prior parent intact.
            let _ = fs::remove_dir_all(&staging_dir);
            let _ = tx_signal.blocking_send(Err(WorkerError::Vmm(format!(
                "CWDS02 periodic backup seal failed: {err}"
            ))));
            return Err(err);
        }
    };

    // Count only actual non-hole dirty plaintext bytes written, never sparse holes.
    let dirty_bytes = stats.data_bytes_written;
    let skipped_below_threshold = trigger == BackupTrigger::Periodic
        && parent_input.is_some()
        && (stats.data_chunk_count == 0 || dirty_bytes < min_dirty_bytes);

    Ok(Some(SealedCwds02Backup {
        capture_name: capture_name.to_owned(),
        staging_dir,
        prev_parent_dir,
        ciphertext_bytes: stats.ciphertext_bytes,
        delta_bytes_skipped: stats.delta_bytes_skipped,
        sha256_hex: stats.sha256_hex,
        chunk_digests: stats.chunk_digests.into_iter().collect(),
        skipped_below_threshold,
    }))
}

impl Cwds02R2BackupHook {
    async fn execute_backup(
        &self,
        event: IncrementalR2BackupHookEvent,
    ) -> Result<IncrementalR2BackupHookOutcome, WorkerError> {
        let capture_name = self.next_capture_name(&event.vm_id);
        let url = self.object_url(&event.organization_id, &event.vm_id, &capture_name)?;
        let dek = decode_r2_dek_hex(self.target.dek_hex.as_str())?;

        let vmm = Arc::clone(&self.vmm);
        let snapshot_root = self.snapshot_root.clone();
        let vm_id = event.vm_id.clone();
        let org_id = event.organization_id.clone();
        let cap_for_seal = capture_name.clone();
        let parent_for_seal = event.parent_capture_name.clone();
        let destroyed_flag = Arc::new(AtomicBool::new(false));
        let parent_digests = {
            let mut state = self
                .parent_digests
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state
                .in_flight
                .entry(event.vm_id.clone())
                .or_default()
                .push(Arc::clone(&destroyed_flag));
            parent_for_seal
                .as_deref()
                .and_then(|_| state.digests.get(&event.vm_id).cloned())
        };
        let _active_guard = ActiveHookBackupGuard {
            state: &self.parent_digests,
            vm_id: event.vm_id.clone(),
            destroyed: Arc::clone(&destroyed_flag),
        };
        let trigger = event.trigger;
        let min_dirty_bytes = self.min_dirty_bytes;
        let part_size_bytes = self.multipart_part_size_bytes;

        let (tx, mut rx) =
            mpsc::channel::<MultipartStreamItem>(DEFAULT_MULTIPART_UPLOAD_CONCURRENCY);

        let seal_handle = tokio::task::spawn_blocking(move || {
            stage_and_seal_cwds02_streaming_blocking(
                vmm.as_ref(),
                &snapshot_root,
                &vm_id,
                &org_id,
                &cap_for_seal,
                parent_for_seal.as_deref(),
                parent_digests.as_ref(),
                &dek,
                trigger,
                min_dirty_bytes,
                part_size_bytes,
                tx,
            )
        });

        let first = rx.recv().await;
        let (part1_num, part1_bytes) = match first {
            Some(Ok(Some(part1))) => part1,
            Some(Ok(None)) => {
                drop(rx);
                let staged = seal_handle.await.map_err(|err| {
                    WorkerError::Vmm(format!("CWDS02 backup seal task failed: {err}"))
                })??;
                return match staged {
                    None => Ok(IncrementalR2BackupHookOutcome::Skipped {
                        reason: "no_writable_disk",
                    }),
                    Some(sealed) => {
                        cleanup_staging_dir(sealed.staging_dir).await;
                        Err(WorkerError::Vmm(
                            "CWDS02 backup produced empty ciphertext stream".into(),
                        ))
                    }
                };
            }
            Some(Err(stream_err)) => {
                drop(rx);
                let seal_res = seal_handle.await.map_err(|err| {
                    WorkerError::Vmm(format!("CWDS02 backup seal task failed: {err}"))
                })?;
                if let Some(sealed) = seal_res? {
                    cleanup_staging_dir(sealed.staging_dir).await;
                }
                return Err(stream_err);
            }
            None => {
                let seal_res = seal_handle.await.map_err(|err| {
                    WorkerError::Vmm(format!("CWDS02 backup seal task failed: {err}"))
                })?;
                if let Some(sealed) = seal_res? {
                    cleanup_staging_dir(sealed.staging_dir).await;
                }
                return Err(WorkerError::Vmm(
                    "CWDS02 backup seal stream ended unexpectedly".into(),
                ));
            }
        };

        let second = rx.recv().await;
        match second {
            Some(Ok(None)) => {
                // Entire sealed backup fit within a single bounded part buffer.
                drop(rx);
                let Some(sealed) = seal_handle.await.map_err(|err| {
                    WorkerError::Vmm(format!("CWDS02 backup seal task failed: {err}"))
                })??
                else {
                    return Ok(IncrementalR2BackupHookOutcome::Skipped {
                        reason: "no_writable_disk",
                    });
                };
                if sealed.skipped_below_threshold {
                    cleanup_staging_dir(sealed.staging_dir).await;
                    return Ok(IncrementalR2BackupHookOutcome::Skipped {
                        reason: "below_min_dirty_bytes",
                    });
                }
                if let Err(err) = self
                    .put_single_part(&url, &event, &sealed.sha256_hex, part1_bytes)
                    .await
                {
                    cleanup_staging_dir(sealed.staging_dir).await;
                    return Err(err);
                }
                Ok(self
                    .finalize_completed_backup(&event.vm_id, sealed, &destroyed_flag)
                    .await)
            }
            Some(Err(stream_err)) => {
                drop(rx);
                let seal_res = seal_handle.await.map_err(|err| {
                    WorkerError::Vmm(format!("CWDS02 backup seal task failed: {err}"))
                })?;
                if let Some(sealed) = seal_res? {
                    cleanup_staging_dir(sealed.staging_dir).await;
                }
                Err(stream_err)
            }
            None => {
                let seal_res = seal_handle.await.map_err(|err| {
                    WorkerError::Vmm(format!("CWDS02 backup seal task failed: {err}"))
                })?;
                if let Some(sealed) = seal_res? {
                    cleanup_staging_dir(sealed.staging_dir).await;
                }
                Err(WorkerError::Vmm(
                    "CWDS02 backup seal stream ended before completion".into(),
                ))
            }
            Some(Ok(Some((part2_num, part2_bytes)))) => {
                // Multi-part streaming upload: memory stays bounded to
                // `multipart_part_size_bytes * DEFAULT_MULTIPART_UPLOAD_CONCURRENCY`.
                let upload_id = match self.initiate_multipart_upload(&url, &event).await {
                    Ok(id) => id,
                    Err(err) => {
                        drop(rx);
                        if let Ok(Ok(Some(sealed))) = seal_handle.await {
                            cleanup_staging_dir(sealed.staging_dir).await;
                        }
                        return Err(err);
                    }
                };

                let seal_completed = Arc::new(AtomicBool::new(false));
                let seal_completed_for_stream = Arc::clone(&seal_completed);
                let tail_stream = stream::unfold(rx, move |mut rx| {
                    let seal_completed = Arc::clone(&seal_completed_for_stream);
                    async move {
                        match rx.recv().await {
                            Some(Ok(Some(part))) => Some((Ok(part), rx)),
                            Some(Ok(None)) => {
                                seal_completed.store(true, Ordering::Release);
                                None
                            }
                            Some(Err(err)) => Some((Err(err), rx)),
                            None => None,
                        }
                    }
                });

                let initial_parts = stream::iter([
                    Ok::<(usize, Bytes), WorkerError>((part1_num, part1_bytes)),
                    Ok((part2_num, part2_bytes)),
                ]);

                let parts_res: Result<Vec<(usize, String)>, WorkerError> = initial_parts
                    .chain(tail_stream)
                    .map(|item| {
                        let url_owned = url.clone();
                        let upload_id_owned = upload_id.clone();
                        async move {
                            let (part_num, payload) = item?;
                            self.upload_multipart_part(
                                &url_owned,
                                &upload_id_owned,
                                part_num,
                                payload,
                            )
                            .await
                        }
                    })
                    .buffer_unordered(DEFAULT_MULTIPART_UPLOAD_CONCURRENCY)
                    .try_collect::<Vec<_>>()
                    .await;

                let seal_res = seal_handle.await.map_err(|err| {
                    WorkerError::Vmm(format!("CWDS02 backup seal task failed: {err}"))
                });

                let (mut uploaded_parts, sealed) = match (parts_res, seal_res) {
                    (Ok(parts), Ok(Ok(Some(sealed)))) if seal_completed.load(Ordering::Acquire) => {
                        (parts, sealed)
                    }
                    (Ok(_), Ok(Ok(Some(sealed)))) => {
                        self.abort_multipart_upload(&url, &upload_id).await;
                        cleanup_staging_dir(sealed.staging_dir).await;
                        return Err(WorkerError::Vmm(
                            "CWDS02 backup seal stream ended before completion; aborted multipart upload"
                                .into(),
                        ));
                    }
                    (Ok(_), Ok(Ok(None))) => {
                        self.abort_multipart_upload(&url, &upload_id).await;
                        return Ok(IncrementalR2BackupHookOutcome::Skipped {
                            reason: "no_writable_disk",
                        });
                    }
                    (Err(upload_err), Ok(Ok(Some(sealed)))) => {
                        self.abort_multipart_upload(&url, &upload_id).await;
                        cleanup_staging_dir(sealed.staging_dir).await;
                        return Err(upload_err);
                    }
                    (Err(upload_err), Ok(Err(WorkerError::Io(ref io_err))))
                        if io_err.kind() == std::io::ErrorKind::BrokenPipe =>
                    {
                        self.abort_multipart_upload(&url, &upload_id).await;
                        return Err(upload_err);
                    }
                    (_, Ok(Err(seal_err))) => {
                        self.abort_multipart_upload(&url, &upload_id).await;
                        return Err(seal_err);
                    }
                    (Err(upload_err), _) => {
                        self.abort_multipart_upload(&url, &upload_id).await;
                        return Err(upload_err);
                    }
                    (_, Err(join_err)) => {
                        self.abort_multipart_upload(&url, &upload_id).await;
                        return Err(join_err);
                    }
                };

                if sealed.skipped_below_threshold {
                    self.abort_multipart_upload(&url, &upload_id).await;
                    cleanup_staging_dir(sealed.staging_dir).await;
                    return Ok(IncrementalR2BackupHookOutcome::Skipped {
                        reason: "below_min_dirty_bytes",
                    });
                }

                uploaded_parts.sort_unstable_by_key(|(part_num, _)| *part_num);
                if let Err(err) = self
                    .complete_multipart_upload(
                        &url,
                        &upload_id,
                        &event,
                        &sealed.sha256_hex,
                        &uploaded_parts,
                    )
                    .await
                {
                    self.abort_multipart_upload(&url, &upload_id).await;
                    cleanup_staging_dir(sealed.staging_dir).await;
                    return Err(err);
                }

                Ok(self
                    .finalize_completed_backup(&event.vm_id, sealed, &destroyed_flag)
                    .await)
            }
        }
    }
}

#[async_trait]
impl PeriodicR2BackupHook for Cwds02R2BackupHook {
    async fn on_backup_requested(
        &self,
        event: IncrementalR2BackupHookEvent,
    ) -> Result<IncrementalR2BackupHookOutcome, WorkerError> {
        self.execute_backup(event).await
    }

    fn on_vm_destroyed(&self, vm_id: &str) {
        let mut state = self
            .parent_digests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.digests.remove(vm_id);
        if let Some(flags) = state.in_flight.get(vm_id) {
            for flag in flags {
                flag.store(true, Ordering::Release);
            }
        }
    }
}

#[derive(Clone, Debug)]
struct VmBackupState {
    last_backup_at: Instant,
    last_parent_capture_name: String,
}

#[derive(Default)]
struct TrackerInner {
    state: HashMap<String, VmBackupState>,
    in_flight: HashMap<String, Arc<AtomicBool>>,
}

/// RAII guard clearing per-VM in-flight status when a backup attempt ends.
pub(crate) struct InFlightBackupGuard {
    tracker: Arc<PeriodicR2BackupTracker>,
    vm_id: String,
    destroyed: Arc<AtomicBool>,
}

impl Drop for InFlightBackupGuard {
    fn drop(&mut self) {
        let mut guard = self
            .tracker
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard
            .in_flight
            .get(&self.vm_id)
            .is_some_and(|flag| Arc::ptr_eq(flag, &self.destroyed))
        {
            guard.in_flight.remove(&self.vm_id);
        }
    }
}

/// Tracks per-VM backup timestamps, parent capture chains, and in-flight
/// deduplication so consecutive incremental backups chain cleanly onto the
/// previous capture for `CWDS02` FIEMAP deltas.
#[derive(Default)]
pub struct PeriodicR2BackupTracker {
    inner: Mutex<TrackerInner>,
}

impl PeriodicR2BackupTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquire exclusive in-flight backup ownership for `vm_id`, returning
    /// `None` if a backup for `vm_id` is already executing.
    pub(crate) fn try_begin_vm(self: &Arc<Self>, vm_id: &str) -> Option<InFlightBackupGuard> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.in_flight.contains_key(vm_id) {
            return None;
        }
        let destroyed = Arc::new(AtomicBool::new(false));
        guard
            .in_flight
            .insert(vm_id.to_owned(), Arc::clone(&destroyed));
        Some(InFlightBackupGuard {
            tracker: Arc::clone(self),
            vm_id: vm_id.to_owned(),
            destroyed,
        })
    }

    /// Record a completed incremental backup and advance the VM's parent pointer.
    pub fn record_completed_backup(&self, vm_id: &str, capture_name: String, at: Instant) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.state.insert(
            vm_id.to_owned(),
            VmBackupState {
                last_backup_at: at,
                last_parent_capture_name: capture_name,
            },
        );
    }

    /// Record a completed incremental backup only if `vm_id` was not destroyed
    /// while `in_flight` was executing. Returns `false` if skipped due to
    /// mid-flight VM destruction.
    pub(crate) fn record_completed_backup_if_live(
        &self,
        in_flight: &InFlightBackupGuard,
        capture_name: String,
        at: Instant,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if in_flight.destroyed.load(Ordering::Acquire) {
            return false;
        }
        guard.state.insert(
            in_flight.vm_id.clone(),
            VmBackupState {
                last_backup_at: at,
                last_parent_capture_name: capture_name,
            },
        );
        true
    }

    /// Look up the last recorded backup instant and parent capture name for `vm_id`.
    pub fn last_backup_for_vm(&self, vm_id: &str) -> Option<(Instant, String)> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .state
            .get(vm_id)
            .map(|s| (s.last_backup_at, s.last_parent_capture_name.clone()))
    }

    /// Remove tracking state when a VM is destroyed and mark any in-flight
    /// backup for `vm_id` as destroyed so it cannot re-insert stale state.
    pub fn remove_vm(&self, vm_id: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.state.remove(vm_id);
        if let Some(destroyed) = guard.in_flight.get(vm_id) {
            destroyed.store(true, Ordering::Release);
        }
    }
}

/// Bounded-cardinality Prometheus metrics for periodic incremental R2 backups.
pub struct PeriodicR2BackupMetrics {
    registry: Registry,
    runs_total: IntCounterVec,
    delta_bytes_total: IntCounter,
    skipped_bytes_total: IntCounter,
    duration_seconds: HistogramVec,
    runs_ok_atomic: AtomicU64,
    runs_skipped_atomic: AtomicU64,
    runs_error_atomic: AtomicU64,
    delta_bytes_atomic: AtomicU64,
    skipped_bytes_atomic: AtomicU64,
}

impl PeriodicR2BackupMetrics {
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();
        let runs_total = IntCounterVec::new(
            Opts::new(
                PERIODIC_R2_BACKUP_RUNS_TOTAL_METRIC,
                "Total incremental R2 backup attempts by trigger and outcome",
            ),
            &["trigger", "result"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register periodic r2 backup metric: {err}")))?;
        let delta_bytes_total = IntCounter::with_opts(Opts::new(
            PERIODIC_R2_BACKUP_DELTA_BYTES_TOTAL_METRIC,
            "Total ciphertext bytes uploaded by incremental CWDS02 R2 backups",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register periodic r2 backup metric: {err}")))?;
        let skipped_bytes_total = IntCounter::with_opts(Opts::new(
            PERIODIC_R2_BACKUP_SKIPPED_BYTES_TOTAL_METRIC,
            "Total unchanged disk bytes skipped via CWDS02 parent-delta references",
        ))
        .map_err(|err| WorkerError::Vmm(format!("register periodic r2 backup metric: {err}")))?;
        let duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                PERIODIC_R2_BACKUP_DURATION_SECONDS_METRIC,
                "Wall-clock duration in seconds of incremental CWDS02 R2 backup attempts by trigger",
            )
            .buckets(DURATION_HISTOGRAM_BUCKETS.to_vec()),
            &["trigger"],
        )
        .map_err(|err| WorkerError::Vmm(format!("register periodic r2 backup metric: {err}")))?;

        for trigger in ["periodic", "on_stop", "on_hibernate"] {
            duration_seconds.with_label_values(&[trigger]);
            for result in ["ok", "skipped", "error"] {
                runs_total.with_label_values(&[trigger, result]);
            }
        }
        registry
            .register(Box::new(runs_total.clone()))
            .map_err(|err| {
                WorkerError::Vmm(format!("register periodic r2 backup metric: {err}"))
            })?;
        registry
            .register(Box::new(delta_bytes_total.clone()))
            .map_err(|err| {
                WorkerError::Vmm(format!("register periodic r2 backup metric: {err}"))
            })?;
        registry
            .register(Box::new(skipped_bytes_total.clone()))
            .map_err(|err| {
                WorkerError::Vmm(format!("register periodic r2 backup metric: {err}"))
            })?;
        registry
            .register(Box::new(duration_seconds.clone()))
            .map_err(|err| {
                WorkerError::Vmm(format!("register periodic r2 backup metric: {err}"))
            })?;

        Ok(Self {
            registry,
            runs_total,
            delta_bytes_total,
            skipped_bytes_total,
            duration_seconds,
            runs_ok_atomic: AtomicU64::new(0),
            runs_skipped_atomic: AtomicU64::new(0),
            runs_error_atomic: AtomicU64::new(0),
            delta_bytes_atomic: AtomicU64::new(0),
            skipped_bytes_atomic: AtomicU64::new(0),
        })
    }

    pub fn record_outcome(
        &self,
        trigger: BackupTrigger,
        outcome: &Result<IncrementalR2BackupHookOutcome, WorkerError>,
    ) {
        self.record_outcome_with_duration(trigger, Duration::ZERO, outcome);
    }

    pub fn record_outcome_with_duration(
        &self,
        trigger: BackupTrigger,
        duration: Duration,
        outcome: &Result<IncrementalR2BackupHookOutcome, WorkerError>,
    ) {
        self.duration_seconds
            .with_label_values(&[trigger.as_str()])
            .observe(duration.as_secs_f64());
        match outcome {
            Ok(IncrementalR2BackupHookOutcome::Completed {
                ciphertext_bytes,
                delta_bytes_skipped,
                ..
            }) => {
                self.runs_total
                    .with_label_values(&[trigger.as_str(), "ok"])
                    .inc();
                self.runs_ok_atomic.fetch_add(1, Ordering::AcqRel);
                self.delta_bytes_total.inc_by(*ciphertext_bytes);
                self.delta_bytes_atomic
                    .fetch_add(*ciphertext_bytes, Ordering::AcqRel);
                self.skipped_bytes_total.inc_by(*delta_bytes_skipped);
                self.skipped_bytes_atomic
                    .fetch_add(*delta_bytes_skipped, Ordering::AcqRel);
            }
            Ok(IncrementalR2BackupHookOutcome::Skipped { .. }) => {
                self.runs_total
                    .with_label_values(&[trigger.as_str(), "skipped"])
                    .inc();
                self.runs_skipped_atomic.fetch_add(1, Ordering::AcqRel);
            }
            Err(_) => {
                self.runs_total
                    .with_label_values(&[trigger.as_str(), "error"])
                    .inc();
                self.runs_error_atomic.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    pub fn runs_ok(&self) -> u64 {
        self.runs_ok_atomic.load(Ordering::Acquire)
    }

    pub fn runs_skipped(&self) -> u64 {
        self.runs_skipped_atomic.load(Ordering::Acquire)
    }

    pub fn runs_error(&self) -> u64 {
        self.runs_error_atomic.load(Ordering::Acquire)
    }

    pub fn delta_bytes(&self) -> u64 {
        self.delta_bytes_atomic.load(Ordering::Acquire)
    }

    pub fn skipped_bytes(&self) -> u64 {
        self.skipped_bytes_atomic.load(Ordering::Acquire)
    }

    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let mut buf = Vec::new();
        TextEncoder::new()
            .encode(&self.registry.gather(), &mut buf)
            .map_err(|err| WorkerError::Vmm(format!("encode periodic r2 backup metrics: {err}")))?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Vmm(format!("utf8 periodic r2 backup metrics: {err}")))
    }
}

/// Summary of a single periodic incremental R2 backup pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeriodicR2BackupReport {
    pub candidates_considered: usize,
    pub completed_vms: usize,
    pub skipped_vms: usize,
    pub failed_vms: usize,
    pub skipped_disk_pressure: bool,
    pub ciphertext_bytes_total: u64,
    pub delta_bytes_skipped_total: u64,
}

/// Spawn the background periodic incremental R2 backup scheduler loop when
/// enabled on `manager`, stopping cleanly when `shutdown_rx` becomes `true`.
pub fn spawn_periodic_r2_backup_loop(
    manager: Arc<MetalVmManager>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    let cfg = manager.periodic_r2_backup_config();
    if !cfg.enabled {
        return None;
    }
    let poll_interval = cfg.poll_interval();
    tracing::info!(
        interval_secs = cfg.interval.as_secs(),
        poll_interval_secs = poll_interval.as_secs(),
        max_concurrent = cfg.max_concurrent,
        backup_on_stop = cfg.backup_on_stop,
        backup_on_hibernate = cfg.backup_on_hibernate,
        min_dirty_bytes = cfg.min_dirty_bytes,
        "starting periodic incremental CWDS02 R2 backup scheduler"
    );
    Some(tokio::spawn(async move {
        let mut interval = tokio::time::interval(poll_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the immediate startup tick so newly booted workers settle first.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let _ = manager.run_periodic_r2_backup_once().await;
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }))
}

impl MetalVmManager {
    async fn is_disk_pressured_for_backup(&self) -> bool {
        let Some(evictor) = self.nvme_evictor.as_ref().map(Arc::clone) else {
            return false;
        };
        tokio::task::spawn_blocking(move || evictor.disk_pressure_snapshot().pressured)
            .await
            .unwrap_or(true)
    }

    fn collect_periodic_r2_backup_targets(&self, now: Instant) -> Vec<SandboxBackupTarget> {
        let cfg = &self.periodic_r2_backup_config;
        let mut targets = Vec::new();
        for shard in &self.shards {
            let guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            for slot in guard.values() {
                let ShardSlot::Ready(vm) = slot else {
                    continue;
                };
                if vm.stopping || vm.replacing || vm.pending_migration.is_some() {
                    continue;
                }
                let (last_backup_at, last_parent_capture_name) = self
                    .periodic_r2_backup_tracker
                    .last_backup_for_vm(&vm.record.vm_id)
                    .map(|(at, parent)| (Some(at), Some(parent)))
                    .unwrap_or((None, None));
                let target = SandboxBackupTarget {
                    vm_id: vm.record.vm_id.clone(),
                    organization_id: vm.record.organization_id.clone(),
                    persistent_or_named: is_persistent_or_named_sandbox(&vm.record),
                    confidential: vm.record.confidential,
                    phase: vm.record.phase,
                    last_backup_at,
                    last_parent_capture_name,
                };
                if evaluate_backup_eligibility(cfg, &target, BackupTrigger::Periodic, now)
                    == BackupEligibility::Eligible
                {
                    targets.push(target);
                }
            }
        }
        targets
    }

    async fn execute_single_r2_backup(
        &self,
        target: SandboxBackupTarget,
        trigger: BackupTrigger,
    ) -> Result<IncrementalR2BackupHookOutcome, WorkerError> {
        let Some(in_flight_guard) = self.periodic_r2_backup_tracker.try_begin_vm(&target.vm_id)
        else {
            let skipped = Ok(IncrementalR2BackupHookOutcome::Skipped {
                reason: "already_in_flight",
            });
            self.periodic_r2_backup_metrics
                .record_outcome_with_duration(trigger, Duration::ZERO, &skipped);
            return skipped;
        };

        let _permit = match self.periodic_r2_backup_semaphore.acquire().await {
            Ok(permit) => permit,
            Err(_) => {
                let skipped = Ok(IncrementalR2BackupHookOutcome::Skipped {
                    reason: "semaphore_closed",
                });
                self.periodic_r2_backup_metrics
                    .record_outcome_with_duration(trigger, Duration::ZERO, &skipped);
                return skipped;
            }
        };

        let started = Instant::now();
        let event = IncrementalR2BackupHookEvent {
            vm_id: target.vm_id.clone(),
            organization_id: target.organization_id.clone(),
            trigger,
            parent_capture_name: target.last_parent_capture_name.clone(),
        };
        let outcome = self
            .periodic_r2_backup_hook
            .on_backup_requested(event)
            .await;
        let elapsed = started.elapsed();

        if let Ok(IncrementalR2BackupHookOutcome::Completed {
            ref capture_name, ..
        }) = outcome
        {
            self.periodic_r2_backup_tracker
                .record_completed_backup_if_live(
                    &in_flight_guard,
                    capture_name.clone(),
                    Instant::now(),
                );
        }
        self.periodic_r2_backup_metrics
            .record_outcome_with_duration(trigger, elapsed, &outcome);
        outcome
    }

    /// Execute one bounded periodic incremental `CWDS02` R2 backup pass across
    /// all eligible running persistent/named sandboxes.
    pub async fn run_periodic_r2_backup_once(&self) -> PeriodicR2BackupReport {
        if !self.periodic_r2_backup_config.enabled {
            return PeriodicR2BackupReport::default();
        }
        if self.is_disk_pressured_for_backup().await {
            let skipped = Ok(IncrementalR2BackupHookOutcome::Skipped {
                reason: "disk_pressure",
            });
            self.periodic_r2_backup_metrics
                .record_outcome_with_duration(BackupTrigger::Periodic, Duration::ZERO, &skipped);
            tracing::warn!(
                "skipping periodic incremental R2 backup pass while NVMe disk pressure is active"
            );
            return PeriodicR2BackupReport {
                skipped_disk_pressure: true,
                ..PeriodicR2BackupReport::default()
            };
        }

        let now = Instant::now();
        let targets = self.collect_periodic_r2_backup_targets(now);
        let mut report = PeriodicR2BackupReport {
            candidates_considered: targets.len(),
            ..PeriodicR2BackupReport::default()
        };
        if targets.is_empty() {
            return report;
        }

        let concurrency = self.periodic_r2_backup_config.max_concurrent.max(1);
        let results = stream::iter(targets)
            .map(|target| async move {
                let vm_id = target.vm_id.clone();
                let outcome = self
                    .execute_single_r2_backup(target, BackupTrigger::Periodic)
                    .await;
                (vm_id, outcome)
            })
            .buffer_unordered(concurrency)
            .collect::<Vec<_>>()
            .await;

        for (vm_id, outcome) in results {
            match outcome {
                Ok(IncrementalR2BackupHookOutcome::Completed {
                    ciphertext_bytes,
                    delta_bytes_skipped,
                    ..
                }) => {
                    report.completed_vms += 1;
                    report.ciphertext_bytes_total = report
                        .ciphertext_bytes_total
                        .saturating_add(ciphertext_bytes);
                    report.delta_bytes_skipped_total = report
                        .delta_bytes_skipped_total
                        .saturating_add(delta_bytes_skipped);
                }
                Ok(IncrementalR2BackupHookOutcome::Skipped { .. }) => {
                    report.skipped_vms += 1;
                }
                Err(err) => {
                    report.failed_vms += 1;
                    tracing::warn!(
                        vm_id = %vm_id,
                        error = %err,
                        "periodic incremental R2 backup failed"
                    );
                }
            }
        }
        report
    }

    /// Best-effort lifecycle trigger fired on VM stop or hibernate/suspend for
    /// persistent/named non-confidential sandboxes.
    pub(crate) async fn trigger_lifecycle_r2_backup(
        &self,
        record: &VmRecord,
        trigger: BackupTrigger,
    ) -> Option<Result<IncrementalR2BackupHookOutcome, WorkerError>> {
        let cfg = &self.periodic_r2_backup_config;
        let (last_backup_at, last_parent_capture_name) = self
            .periodic_r2_backup_tracker
            .last_backup_for_vm(&record.vm_id)
            .map(|(at, parent)| (Some(at), Some(parent)))
            .unwrap_or((None, None));
        let target = SandboxBackupTarget {
            vm_id: record.vm_id.clone(),
            organization_id: record.organization_id.clone(),
            persistent_or_named: is_persistent_or_named_sandbox(record),
            confidential: record.confidential,
            phase: record.phase,
            last_backup_at,
            last_parent_capture_name,
        };
        if evaluate_backup_eligibility(cfg, &target, trigger, Instant::now())
            != BackupEligibility::Eligible
        {
            return None;
        }
        if self.is_disk_pressured_for_backup().await {
            let skipped = Ok(IncrementalR2BackupHookOutcome::Skipped {
                reason: "disk_pressure",
            });
            self.periodic_r2_backup_metrics
                .record_outcome_with_duration(trigger, Duration::ZERO, &skipped);
            tracing::warn!(
                vm_id = %record.vm_id,
                trigger = trigger.as_str(),
                "skipping lifecycle incremental R2 backup while NVMe disk pressure is active"
            );
            return Some(skipped);
        }

        let outcome = self.execute_single_r2_backup(target, trigger).await;
        if let Err(ref err) = outcome {
            tracing::warn!(
                vm_id = %record.vm_id,
                trigger = trigger.as_str(),
                error = %err,
                "lifecycle incremental R2 backup failed; continuing VM lifecycle transition"
            );
        }
        Some(outcome)
    }

    pub(crate) fn new_periodic_r2_backup_semaphore(max_concurrent: usize) -> Arc<Semaphore> {
        Arc::new(Semaphore::new(max_concurrent.clamp(1, 8)))
    }
}

#[cfg(test)]
#[path = "periodic_r2_backup_tests.rs"]
mod tests;
