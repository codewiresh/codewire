//! Internal EU Cell-Control gRPC/Connect boundary (#7669).
//!
//! Remote execution cells hold zero Postgres credentials to the primary
//! database. Every canonical state read or mutation from a remote cell goes
//! through [`codewire_proto::codewire::internal::v1::CellControlService`] over
//! mutual TLS (`PeerTlsListener` on the server, `ConnectOriginTransport` with
//! client identity on the client).
//!
//! The server derives `caller_cell_id` exclusively from the verified client
//! certificate's exact DNS SAN (never a wildcard, never a Common Name, and
//! never a request payload field) and enforces `cell_id == caller_cell_id` on
//! every operation.

pub mod client;
pub mod config;
pub mod dispatch;
pub mod identity;
pub mod service;
pub mod store;

use std::fmt;

use codewire_proto::codewire::internal::v1::{
    CellArtifactState as ProtoArtifactState, CellEnvironmentExistence as ProtoExistence,
    CellEnvironmentState as ProtoEnvironmentState,
};
use time::OffsetDateTime;

pub use client::{CellControlClient, ConnectCellControlClient};
pub use config::{
    CellConfig, CellControlClientConfig, CellControlServerConfig, CellDispatchServerConfig,
    CellRole, DEFAULT_PRIMARY_CELL_ID, EXECUTION_CELL_ALLOWED_LOOPS, PRIMARY_ADVISORY_LOCK_ID,
    RemoteCellDispatchConfig, advisory_lock_id_for_cell,
};
pub use dispatch::{
    CellCommandExecutor, CellDispatcher, MtlsCellDispatcher, cell_dispatch_app,
    cell_dispatch_router,
};
pub use identity::CellIdentityAuthorizer;
pub use service::{cell_control_app, cell_control_router};
pub use store::{CellControlStore, PgCellControlStore};

/// Maximum number of environment IDs accepted in one
/// `LookupEnvironmentExistence` request.
pub const MAX_EXISTENCE_LOOKUP_IDS: usize = 256;

/// Maximum number of usage samples accepted in one `ReportUsageLedger` call.
pub const MAX_USAGE_SAMPLES: usize = 256;

/// Maximum length of a `CellId`, matching `0123_environment_region_cell.sql`.
pub const MAX_CELL_ID_LEN: usize = 64;

/// A validated execution cell identifier (`^[a-z0-9][a-z0-9-]{0,63}$`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CellId(String);

impl CellId {
    /// Parses and validates a cell identifier against the database CHECK rule.
    pub fn parse(raw: &str) -> Result<Self, CellControlError> {
        let trimmed = raw.trim();
        let bytes = trimmed.as_bytes();
        let valid = (1..=MAX_CELL_ID_LEN).contains(&bytes.len())
            && bytes[0].is_ascii_lowercase().or_digit(bytes[0])
            && bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid {
            return Err(CellControlError::InvalidArgument(
                "cell_id must match ^[a-z0-9][a-z0-9-]{0,63}$".to_owned(),
            ));
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

trait AsciiLowerOrDigit {
    fn or_digit(self, byte: u8) -> bool;
}

impl AsciiLowerOrDigit for bool {
    fn or_digit(self, byte: u8) -> bool {
        self || byte.is_ascii_digit()
    }
}

impl fmt::Display for CellId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Typed errors across the Cell-Control server, store, and client boundary.
#[derive(Debug, thiserror::Error)]
pub enum CellControlError {
    #[error("caller cell is not authenticated")]
    Unauthenticated,
    #[error("caller cell is not authorized for this resource")]
    PermissionDenied,
    #[error("resource not found")]
    NotFound,
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("cell-control service unavailable: {0}")]
    Unavailable(String),
    #[error("cell-control transport error: {0}")]
    Transport(String),
    #[error("internal cell-control error: {0}")]
    Internal(String),
}

impl CellControlError {
    /// True when the error represents a transient transport or availability
    /// failure. Partition-safe callers such as the orphan sweeper MUST fail
    /// closed (skip reaping) whenever this returns true.
    pub fn is_transient_or_unreachable(&self) -> bool {
        matches!(self, Self::Unavailable(_) | Self::Transport(_))
    }
}

/// Canonical environment lifecycle state mirrored from `environments.state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CellEnvironmentState {
    Pending,
    PendingBuild,
    Building,
    BuildFailed,
    PullingSnapshot,
    Creating,
    Starting,
    Running,
    Stopping,
    Stopped,
    Archiving,
    Archived,
    Restoring,
    Resizing,
    Destroying,
    Destroyed,
    Error,
    Unknown,
}

impl CellEnvironmentState {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::PendingBuild => "pending_build",
            Self::Building => "building",
            Self::BuildFailed => "build_failed",
            Self::PullingSnapshot => "pulling_snapshot",
            Self::Creating => "creating",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Archiving => "archiving",
            Self::Archived => "archived",
            Self::Restoring => "restoring",
            Self::Resizing => "resizing",
            Self::Destroying => "destroying",
            Self::Destroyed => "destroyed",
            Self::Error => "error",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_db_str(raw: &str) -> Result<Self, CellControlError> {
        match raw {
            "pending" => Ok(Self::Pending),
            "pending_build" => Ok(Self::PendingBuild),
            "building" => Ok(Self::Building),
            "build_failed" => Ok(Self::BuildFailed),
            "pulling_snapshot" => Ok(Self::PullingSnapshot),
            "creating" => Ok(Self::Creating),
            "starting" => Ok(Self::Starting),
            "running" => Ok(Self::Running),
            "stopping" => Ok(Self::Stopping),
            "stopped" => Ok(Self::Stopped),
            "archiving" => Ok(Self::Archiving),
            "archived" => Ok(Self::Archived),
            "restoring" => Ok(Self::Restoring),
            "resizing" => Ok(Self::Resizing),
            "destroying" => Ok(Self::Destroying),
            "destroyed" => Ok(Self::Destroyed),
            "error" => Ok(Self::Error),
            "unknown" => Ok(Self::Unknown),
            other => Err(CellControlError::Internal(format!(
                "unrecognized environment state in database: {other}"
            ))),
        }
    }

    pub fn from_proto(value: ProtoEnvironmentState) -> Result<Self, CellControlError> {
        match value {
            ProtoEnvironmentState::Unspecified => Err(CellControlError::InvalidArgument(
                "environment state must be specified".to_owned(),
            )),
            ProtoEnvironmentState::Pending => Ok(Self::Pending),
            ProtoEnvironmentState::PendingBuild => Ok(Self::PendingBuild),
            ProtoEnvironmentState::Building => Ok(Self::Building),
            ProtoEnvironmentState::BuildFailed => Ok(Self::BuildFailed),
            ProtoEnvironmentState::PullingSnapshot => Ok(Self::PullingSnapshot),
            ProtoEnvironmentState::Creating => Ok(Self::Creating),
            ProtoEnvironmentState::Starting => Ok(Self::Starting),
            ProtoEnvironmentState::Running => Ok(Self::Running),
            ProtoEnvironmentState::Stopping => Ok(Self::Stopping),
            ProtoEnvironmentState::Stopped => Ok(Self::Stopped),
            ProtoEnvironmentState::Archiving => Ok(Self::Archiving),
            ProtoEnvironmentState::Archived => Ok(Self::Archived),
            ProtoEnvironmentState::Restoring => Ok(Self::Restoring),
            ProtoEnvironmentState::Resizing => Ok(Self::Resizing),
            ProtoEnvironmentState::Destroying => Ok(Self::Destroying),
            ProtoEnvironmentState::Destroyed => Ok(Self::Destroyed),
            ProtoEnvironmentState::Error => Ok(Self::Error),
            ProtoEnvironmentState::Unknown => Ok(Self::Unknown),
        }
    }

    pub fn to_proto(self) -> ProtoEnvironmentState {
        match self {
            Self::Pending => ProtoEnvironmentState::Pending,
            Self::PendingBuild => ProtoEnvironmentState::PendingBuild,
            Self::Building => ProtoEnvironmentState::Building,
            Self::BuildFailed => ProtoEnvironmentState::BuildFailed,
            Self::PullingSnapshot => ProtoEnvironmentState::PullingSnapshot,
            Self::Creating => ProtoEnvironmentState::Creating,
            Self::Starting => ProtoEnvironmentState::Starting,
            Self::Running => ProtoEnvironmentState::Running,
            Self::Stopping => ProtoEnvironmentState::Stopping,
            Self::Stopped => ProtoEnvironmentState::Stopped,
            Self::Archiving => ProtoEnvironmentState::Archiving,
            Self::Archived => ProtoEnvironmentState::Archived,
            Self::Restoring => ProtoEnvironmentState::Restoring,
            Self::Resizing => ProtoEnvironmentState::Resizing,
            Self::Destroying => ProtoEnvironmentState::Destroying,
            Self::Destroyed => ProtoEnvironmentState::Destroyed,
            Self::Error => ProtoEnvironmentState::Error,
            Self::Unknown => ProtoEnvironmentState::Unknown,
        }
    }

    /// Maps an environment's stored state and `recoverable` flag to the
    /// authoritative orphan-sweeper existence classification.
    pub fn to_existence(self, recoverable: bool) -> CellEnvironmentExistence {
        match self {
            Self::Destroyed => CellEnvironmentExistence::TerminalDestroyed,
            Self::BuildFailed => CellEnvironmentExistence::TerminalFailed,
            Self::Error if !recoverable => CellEnvironmentExistence::TerminalFailed,
            _ => CellEnvironmentExistence::Active,
        }
    }
}

/// Authoritative existence verdict for a leased warm-pool environment ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CellEnvironmentExistence {
    Active,
    TerminalDestroyed,
    TerminalFailed,
    NotFound,
}

impl CellEnvironmentExistence {
    pub fn from_proto(value: ProtoExistence) -> Result<Self, CellControlError> {
        match value {
            ProtoExistence::Unspecified => Err(CellControlError::Internal(
                "server returned unspecified environment existence".to_owned(),
            )),
            ProtoExistence::Active => Ok(Self::Active),
            ProtoExistence::TerminalDestroyed => Ok(Self::TerminalDestroyed),
            ProtoExistence::TerminalFailed => Ok(Self::TerminalFailed),
            ProtoExistence::NotFound => Ok(Self::NotFound),
        }
    }

    pub fn to_proto(self) -> ProtoExistence {
        match self {
            Self::Active => ProtoExistence::Active,
            Self::TerminalDestroyed => ProtoExistence::TerminalDestroyed,
            Self::TerminalFailed => ProtoExistence::TerminalFailed,
            Self::NotFound => ProtoExistence::NotFound,
        }
    }
}

/// Lifecycle state for cell-owned snapshots and checkpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CellArtifactState {
    Capturing,
    Ready,
    Failed,
    Deleting,
}

impl CellArtifactState {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::Capturing => "capturing",
            Self::Ready => "ready",
            Self::Failed => "failed",
            Self::Deleting => "deleting",
        }
    }

    pub fn from_proto(value: ProtoArtifactState) -> Result<Self, CellControlError> {
        match value {
            ProtoArtifactState::Unspecified => Err(CellControlError::InvalidArgument(
                "artifact state must be specified".to_owned(),
            )),
            ProtoArtifactState::Capturing => Ok(Self::Capturing),
            ProtoArtifactState::Ready => Ok(Self::Ready),
            ProtoArtifactState::Failed => Ok(Self::Failed),
            ProtoArtifactState::Deleting => Ok(Self::Deleting),
        }
    }

    pub fn to_proto(self) -> ProtoArtifactState {
        match self {
            Self::Capturing => ProtoArtifactState::Capturing,
            Self::Ready => ProtoArtifactState::Ready,
            Self::Failed => ProtoArtifactState::Failed,
            Self::Deleting => ProtoArtifactState::Deleting,
        }
    }
}

/// Domain payload for `ReportEnvironmentState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentStateReport {
    pub environment_id: String,
    pub operation_generation: i64,
    pub state: CellEnvironmentState,
    pub error_reason: Option<String>,
    pub recoverable: bool,
    pub observed_at: OffsetDateTime,
}

/// Result of applying (or fencing) an [`EnvironmentStateReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentStateOutcome {
    pub current_state: CellEnvironmentState,
    pub operation_generation: i64,
    pub applied: bool,
}

/// Authoritative verdict for one environment ID in `LookupEnvironmentExistence`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentExistenceRecord {
    pub environment_id: String,
    pub existence: CellEnvironmentExistence,
    pub state: Option<CellEnvironmentState>,
    pub operation_generation: i64,
}

/// Domain payload for `ReportSnapshotMetadata`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotMetadataReport {
    pub snapshot_id: String,
    pub state: CellArtifactState,
    pub size_bytes: Option<i64>,
    pub failure_code: Option<String>,
    pub observed_at: OffsetDateTime,
}

/// Domain payload for `ReportCheckpointMetadata`.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckpointMetadataReport {
    pub checkpoint_id: String,
    pub state: CellArtifactState,
    pub size_bytes: Option<i64>,
    pub failure_code: Option<String>,
    pub live_checkpoint_record_json: Option<String>,
    pub observed_at: OffsetDateTime,
}

impl fmt::Debug for CheckpointMetadataReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckpointMetadataReport")
            .field("checkpoint_id", &self.checkpoint_id)
            .field("state", &self.state)
            .field("size_bytes", &self.size_bytes)
            .field("failure_code", &self.failure_code)
            .field(
                "live_checkpoint_record_json",
                &self
                    .live_checkpoint_record_json
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("observed_at", &self.observed_at)
            .finish()
    }
}

/// One cell-observed environment running-time delta for `ReportUsageLedger`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageLedgerSample {
    pub environment_id: String,
    pub running_seconds_delta: i64,
    pub observed_at: OffsetDateTime,
    pub idempotency_key: String,
}

#[cfg(test)]
mod tests;
