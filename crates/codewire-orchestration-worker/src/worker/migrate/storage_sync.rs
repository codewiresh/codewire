//! Narrowly scoped storage replica-sync client boundary for Phase 1 cross-node
//! Sandbox migration (#8021).
//!
//! Orchestration never receives broad storage-cluster admin credentials and
//! never passes raw LINSTOR resource names. Every call identifies the volume
//! strictly by `(namespace, pvc_name, node)` so the infra replica-sync service
//! owns PV-to-resource resolution, ownership checks, and anti-last-replica
//! safety.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use thiserror::Error;

/// Default bounded timeout for a background DRBD replica to reach `UpToDate`.
pub const DEFAULT_REPLICA_SYNC_TIMEOUT: Duration = Duration::from_secs(600);
/// Maximum allowed timeout an operator may request for replica sync.
pub const MAX_REPLICA_SYNC_TIMEOUT: Duration = Duration::from_secs(1800);
/// Default poll interval while waiting for `UpToDate`.
pub const DEFAULT_REPLICA_SYNC_POLL_INTERVAL: Duration = Duration::from_secs(2);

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
