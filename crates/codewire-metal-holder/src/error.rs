use std::io;

use thiserror::Error;

/// Typed errors returned by the `cw-metal-holder` protocol, server, and client.
#[derive(Debug, Error)]
pub enum HolderError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("peer authentication denied: {0}")]
    PeerAuthDenied(String),

    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("VM already exists: {0}")]
    VmAlreadyExists(String),

    #[error("VM not found: {0}")]
    VmNotFound(String),

    #[error("holder busy: {0}")]
    Busy(String),

    #[error("cgroup error: {0}")]
    Cgroup(String),

    #[error("process spawn error: {0}")]
    Spawn(String),

    #[error("release signature verification rejected: {0}")]
    SignatureRejected(String),

    #[error("hot-upgrade rolled back: {0}")]
    UpgradeRolledBack(String),

    #[error("hot-upgrade unavailable: {0}")]
    UpgradeUnavailable(String),

    #[error("hot-upgrade busy (retryable): {0}")]
    UpgradeBusy(String),

    #[error("message size {len} exceeds maximum {max} bytes")]
    MessageTooLarge { len: usize, max: usize },

    #[error("holder remote error ({code:?}): {message}")]
    Remote {
        code: crate::protocol::ErrorCode,
        message: String,
    },

    #[error("codewire-metal-holder runtime is only supported on Linux")]
    UnsupportedPlatform,
}

impl HolderError {
    /// Returns `true` when the holder rejected an RPC as unsupported, covering
    /// both v2 [`ErrorCode::UnsupportedOperation`] and legacy v1
    /// [`ErrorCode::InvalidRequest`] responses caused by unknown `HolderRequest`
    /// enum variants.
    pub fn is_unsupported_operation(&self) -> bool {
        match self {
            Self::Remote {
                code: crate::protocol::ErrorCode::UnsupportedOperation,
                ..
            } => true,
            Self::Remote {
                code: crate::protocol::ErrorCode::InvalidRequest,
                message,
            } => message.contains("unknown variant"),
            _ => false,
        }
    }
}
