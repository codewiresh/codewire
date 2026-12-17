//! Narrowly scoped storage replica-sync client boundary for Phase 1 cross-node
//! Sandbox migration (#8021).
//!
//! Orchestration never receives broad storage-cluster admin credentials and
//! never passes raw LINSTOR resource names. Every call identifies the volume
//! strictly by `(namespace, pvc_name, node)` so the infra replica-sync service
//! owns PV-to-resource resolution, ownership checks, and anti-last-replica
//! safety.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use thiserror::Error;

/// Default bounded timeout for a background DRBD replica to reach `UpToDate`.
pub const DEFAULT_REPLICA_SYNC_TIMEOUT: Duration = Duration::from_secs(600);
/// Maximum allowed timeout an operator may request for replica sync.
pub const MAX_REPLICA_SYNC_TIMEOUT: Duration = Duration::from_secs(1800);
/// Default poll interval while waiting for `UpToDate`.
pub const DEFAULT_REPLICA_SYNC_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Default hard TTL for temporary DRBD `allow-two-primaries` during Phase 2
/// live-migration cutover (#8023, Guardrail #3).
pub const DEFAULT_DUAL_PRIMARY_TTL: Duration = Duration::from_secs(120);
/// Absolute maximum hard TTL the scoped LINSTOR boundary will grant for
/// temporary DRBD `allow-two-primaries`. Requests exceeding this ceiling are
/// refused fail-closed so a controller crash can never leave a volume stuck
/// dual-primary.
pub const MAX_DUAL_PRIMARY_TTL: Duration = Duration::from_secs(300);

/// Time-bounded lease representing an active temporary DRBD
/// `allow-two-primaries` grant on a single workspace PVC (#8023, Guardrail #3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualPrimaryLease {
    pub namespace: String,
    pub pvc_name: String,
    pub operation_generation: u64,
    pub expires_at: DateTime<Utc>,
}

/// Boxed future alias for async trait methods on [`StorageReplicaSyncClient`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Observed state of one storage replica on a specific runtime node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicaSyncState {
    /// Replica exists and is actively syncing blocks from the primary node.
    Syncing { progress_percent: Option<u8> },
    /// Replica holds a complete, consistent copy of the workspace volume.
    UpToDate,
    /// No replica exists on the queried node.
    Absent,
    /// Replica entered a faulted or inconsistent state and cannot be promoted.
    Degraded { detail: String },
}

/// Typed errors returned by [`StorageReplicaSyncClient`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StorageSyncError {
    #[error("storage replica-sync client is not configured")]
    NotConfigured,
    #[error("invalid storage replica-sync request: {0}")]
    InvalidInput(String),
    #[error(
        "storage replica on node {node} for PVC {namespace}/{pvc_name} did not reach UpToDate within {timeout_secs}s"
    )]
    Timeout {
        namespace: String,
        pvc_name: String,
        node: String,
        timeout_secs: u64,
    },
    #[error("storage replica on node {node} for PVC {namespace}/{pvc_name} degraded: {detail}")]
    Degraded {
        namespace: String,
        pvc_name: String,
        node: String,
        detail: String,
    },
    #[error(
        "storage replica on node {node} for PVC {namespace}/{pvc_name} disappeared while syncing"
    )]
    UnexpectedlyAbsent {
        namespace: String,
        pvc_name: String,
        node: String,
    },
    #[error("storage replica-sync transport error: {0}")]
    Transport(String),
}

/// Narrowly scoped storage replica-sync client boundary.
///
/// Operations identify the workspace volume strictly by Kubernetes
/// `(namespace, pvc_name)` — never by raw LINSTOR resource names — so the
/// replica-sync service boundary owns PV->resource resolution and
/// anti-last-replica safety.
///
/// Operations must be idempotent:
/// - `add_replica` succeeds if the replica already exists on `target_node`.
/// - `remove_replica` succeeds if the replica is already absent on `node`.
pub trait StorageReplicaSyncClient: Send + Sync {
    /// Add a background storage replica of `namespace/pvc_name` on `target_node`.
    fn add_replica<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        target_node: &'a str,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>>;

    /// Query the current synchronization state of `namespace/pvc_name`'s replica on `node`.
    fn replica_state<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        node: &'a str,
    ) -> BoxFuture<'a, Result<ReplicaSyncState, StorageSyncError>>;

    /// Remove `namespace/pvc_name`'s replica from `node` (idempotent when already absent).
    fn remove_replica<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        node: &'a str,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>>;

    /// Enable time-bounded DRBD `allow-two-primaries` on `namespace/pvc_name`
    /// for Phase 2 live-migration cutover (#8023, Guardrail #3).
    ///
    /// Implementations MUST enforce `1 <= ttl <= MAX_DUAL_PRIMARY_TTL` and
    /// `operation_generation >= 1` fail-closed, and reconcile expired leases
    /// automatically if the caller crashes.
    fn enable_dual_primary<'a>(
        &'a self,
        _namespace: &'a str,
        _pvc_name: &'a str,
        _operation_generation: u64,
        _ttl: Duration,
    ) -> BoxFuture<'a, Result<DualPrimaryLease, StorageSyncError>> {
        Box::pin(async { Err(StorageSyncError::NotConfigured) })
    }

    /// Disable DRBD `allow-two-primaries` on `namespace/pvc_name` (idempotent
    /// when already disabled).
    fn disable_dual_primary<'a>(
        &'a self,
        _namespace: &'a str,
        _pvc_name: &'a str,
        _operation_generation: u64,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        Box::pin(async { Err(StorageSyncError::NotConfigured) })
    }

    /// Sweep and disable any active `allow-two-primaries` leases whose hard
    /// TTL has expired, returning the number of resources reconciled.
    fn reconcile_expired_dual_primaries(&self) -> BoxFuture<'_, Result<usize, StorageSyncError>> {
        Box::pin(async { Err(StorageSyncError::NotConfigured) })
    }
}

/// Fail-closed default client used when a deployment has not configured the
/// replica-sync service boundary.
#[derive(Debug, Default)]
pub struct UnconfiguredStorageReplicaSyncClient;

impl StorageReplicaSyncClient for UnconfiguredStorageReplicaSyncClient {
    fn add_replica<'a>(
        &'a self,
        _namespace: &'a str,
        _pvc_name: &'a str,
        _target_node: &'a str,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        Box::pin(async { Err(StorageSyncError::NotConfigured) })
    }

    fn replica_state<'a>(
        &'a self,
        _namespace: &'a str,
        _pvc_name: &'a str,
        _node: &'a str,
    ) -> BoxFuture<'a, Result<ReplicaSyncState, StorageSyncError>> {
        Box::pin(async { Err(StorageSyncError::NotConfigured) })
    }

    fn remove_replica<'a>(
        &'a self,
        _namespace: &'a str,
        _pvc_name: &'a str,
        _node: &'a str,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        Box::pin(async { Err(StorageSyncError::NotConfigured) })
    }
}

/// Poll `client.replica_state(namespace, pvc_name, target_node)` until `UpToDate`
/// or fail closed on `Degraded`, `Absent`, transport error, or `timeout`.
pub async fn wait_for_replica_up_to_date(
    client: &dyn StorageReplicaSyncClient,
    namespace: &str,
    pvc_name: &str,
    target_node: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<(), StorageSyncError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match client
            .replica_state(namespace, pvc_name, target_node)
            .await?
        {
            ReplicaSyncState::UpToDate => return Ok(()),
            ReplicaSyncState::Degraded { detail } => {
                return Err(StorageSyncError::Degraded {
                    namespace: namespace.to_owned(),
                    pvc_name: pvc_name.to_owned(),
                    node: target_node.to_owned(),
                    detail,
                });
            }
            ReplicaSyncState::Absent => {
                return Err(StorageSyncError::UnexpectedlyAbsent {
                    namespace: namespace.to_owned(),
                    pvc_name: pvc_name.to_owned(),
                    node: target_node.to_owned(),
                });
            }
            ReplicaSyncState::Syncing { .. } => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(StorageSyncError::Timeout {
                        namespace: namespace.to_owned(),
                        pvc_name: pvc_name.to_owned(),
                        node: target_node.to_owned(),
                        timeout_secs: timeout.as_secs(),
                    });
                }
                let remaining = deadline.saturating_duration_since(now);
                tokio::time::sleep(poll_interval.min(remaining)).await;
            }
        }
    }
}

/// Clamp an optional operator-supplied sync timeout in seconds to the bounded
/// `[1, MAX_REPLICA_SYNC_TIMEOUT]` window.
pub fn clamp_sync_timeout(seconds: Option<u64>) -> Duration {
    match seconds {
        None | Some(0) => DEFAULT_REPLICA_SYNC_TIMEOUT,
        Some(secs) => Duration::from_secs(secs).min(MAX_REPLICA_SYNC_TIMEOUT),
    }
}

/// Clamp an optional dual-primary TTL in seconds to `[1, MAX_DUAL_PRIMARY_TTL]`.
pub fn clamp_dual_primary_ttl(seconds: Option<u64>) -> Duration {
    match seconds {
        None | Some(0) => DEFAULT_DUAL_PRIMARY_TTL,
        Some(secs) => Duration::from_secs(secs).min(MAX_DUAL_PRIMARY_TTL),
    }
}

/// Validate a dual-primary TTL against the hard ceiling `[1s, MAX_DUAL_PRIMARY_TTL]`.
pub fn validate_dual_primary_ttl(
    namespace: &str,
    pvc_name: &str,
    operation_generation: u64,
    ttl: Duration,
) -> Result<(), StorageSyncError> {
    if namespace.trim().is_empty() || pvc_name.trim().is_empty() {
        return Err(StorageSyncError::InvalidInput(
            "namespace and pvc_name are required for dual-primary lease".to_owned(),
        ));
    }
    if operation_generation == 0 {
        return Err(StorageSyncError::InvalidInput(
            "operation_generation must be >= 1 for dual-primary lease".to_owned(),
        ));
    }
    if ttl.is_zero() || ttl > MAX_DUAL_PRIMARY_TTL {
        return Err(StorageSyncError::InvalidInput(format!(
            "dual-primary TTL {}s must be within 1..={}s",
            ttl.as_secs(),
            MAX_DUAL_PRIMARY_TTL.as_secs()
        )));
    }
    Ok(())
}

/// In-memory hard-TTL lease tracker and expired-lease reconciler for temporary
/// DRBD `allow-two-primaries` grants (#8023, Guardrail #3).
///
/// Tracks leases keyed strictly by `(namespace, pvc_name)` so a background
/// reconciler (or crash recovery sweep) can deterministically disable every
/// lease whose hard TTL has elapsed.
#[derive(Debug, Default)]
pub struct DualPrimaryLeaseTracker {
    active: Mutex<BTreeMap<(String, String), DualPrimaryLease>>,
}

impl DualPrimaryLeaseTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Grant or renew a time-bounded dual-primary lease for `(namespace, pvc_name)`.
    /// Refuses zero/over-ceiling TTLs and conflicting active generations fail-closed.
    pub fn grant(
        &self,
        namespace: &str,
        pvc_name: &str,
        operation_generation: u64,
        ttl: Duration,
        now: DateTime<Utc>,
    ) -> Result<DualPrimaryLease, StorageSyncError> {
        validate_dual_primary_ttl(namespace, pvc_name, operation_generation, ttl)?;
        let key = (namespace.to_owned(), pvc_name.to_owned());
        let expires_at = now
            + chrono::Duration::from_std(ttl).map_err(|_| {
                StorageSyncError::InvalidInput("dual-primary TTL out of range".to_owned())
            })?;
        let mut guard = self.active.lock().expect("dual-primary tracker mutex");
        if let Some(existing) = guard.get(&key)
            && existing.expires_at > now
            && existing.operation_generation != operation_generation
        {
            return Err(StorageSyncError::InvalidInput(format!(
                "PVC {namespace}/{pvc_name} already has an active dual-primary lease for generation {}",
                existing.operation_generation
            )));
        }
        let lease = DualPrimaryLease {
            namespace: namespace.to_owned(),
            pvc_name: pvc_name.to_owned(),
            operation_generation,
            expires_at,
        };
        guard.insert(key, lease.clone());
        Ok(lease)
    }

    /// Release an active dual-primary lease (idempotent when already absent).
    pub fn release(&self, namespace: &str, pvc_name: &str, operation_generation: u64) -> bool {
        let key = (namespace.to_owned(), pvc_name.to_owned());
        let mut guard = self.active.lock().expect("dual-primary tracker mutex");
        match guard.get(&key) {
            Some(existing) if existing.operation_generation == operation_generation => {
                guard.remove(&key);
                true
            }
            _ => false,
        }
    }

    /// Drain and return every lease whose hard TTL has expired at or before `now`.
    pub fn drain_expired(&self, now: DateTime<Utc>) -> Vec<DualPrimaryLease> {
        let mut guard = self.active.lock().expect("dual-primary tracker mutex");
        let expired_keys: Vec<(String, String)> = guard
            .iter()
            .filter(|(_, lease)| lease.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        let mut drained = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(lease) = guard.remove(&key) {
                drained.push(lease);
            }
        }
        drained
    }

    /// Number of currently tracked active leases.
    pub fn active_len(&self) -> usize {
        self.active
            .lock()
            .expect("dual-primary tracker mutex")
            .len()
    }
}
