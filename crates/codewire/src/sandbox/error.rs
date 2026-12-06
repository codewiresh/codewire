//! Typed error hierarchy for the native [`Sandbox`](crate::Sandbox) API.

use std::fmt;

use connectrpc::ErrorCode;

use crate::ClientError;

/// Details for a command that exited non-zero when checked execution was
/// requested.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandExitError {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub command: Vec<String>,
}

impl fmt::Display for CommandExitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stderr = self.stderr.trim();
        let stdout = self.stdout.trim();
        let summary = if !stderr.is_empty() { stderr } else { stdout };
        if summary.is_empty() {
            write!(formatter, "command exited with status {}", self.exit_code)
        } else {
            write!(
                formatter,
                "command exited with status {}: {summary}",
                self.exit_code
            )
        }
    }
}

impl std::error::Error for CommandExitError {}

/// Typed error returned by the high-level [`Sandbox`](crate::Sandbox) API.
///
/// Maps Connect and local failures into stable, matchable variants shared
/// across Codewire's SDKs:
/// - [`NotFound`](Self::NotFound) (404)
/// - [`PermissionDenied`](Self::PermissionDenied) (403)
/// - [`Timeout`](Self::Timeout) (504 / readiness or command timeout)
/// - [`CommandExit`](Self::CommandExit) (checked non-zero exit)
/// - [`Api`](Self::Api) (any other Codewire API, validation, or transport error)
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SandboxError {
    /// Requested resource (sandbox, file, or session) does not exist (404).
    #[error("{0}")]
    NotFound(#[source] Box<ClientError>),
    /// Caller lacks permission for the operation (403).
    #[error("{0}")]
    PermissionDenied(#[source] Box<ClientError>),
    /// Request, readiness wait, or command timed out (504).
    #[error("{0}")]
    Timeout(#[source] Box<ClientError>),
    /// Command exited non-zero when `check` was enabled.
    #[error("{0}")]
    CommandExit(#[source] Box<CommandExitError>),
    /// Any other Codewire API, validation, or transport failure.
    #[error("{0}")]
    Api(#[source] Box<ClientError>),
}

impl SandboxError {
    pub(crate) fn invalid_argument(detail: impl Into<String>) -> Self {
        Self::Api(Box::new(ClientError::new(
            ErrorCode::InvalidArgument,
            detail,
        )))
    }

    pub(crate) fn conflict(detail: impl Into<String>) -> Self {
        Self::Api(Box::new(ClientError::new(ErrorCode::AlreadyExists, detail)))
    }

    pub(crate) fn timeout(detail: impl Into<String>) -> Self {
        Self::Timeout(Box::new(ClientError::new(
            ErrorCode::DeadlineExceeded,
            detail,
        )))
    }

    pub(crate) fn internal(detail: impl Into<String>) -> Self {
        Self::Api(Box::new(ClientError::new(ErrorCode::Internal, detail)))
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }

    pub fn is_permission_denied(&self) -> bool {
        matches!(self, Self::PermissionDenied(_))
    }

    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout(_))
    }

    pub fn is_command_exit(&self) -> bool {
        matches!(self, Self::CommandExit(_))
    }

    pub fn as_command_exit(&self) -> Option<&CommandExitError> {
        match self {
            Self::CommandExit(err) => Some(err.as_ref()),
            _ => None,
        }
    }

    /// Underlying [`ClientError`] when this error originated from the API,
    /// transport, timeout, or validation layer.
    pub fn client_error(&self) -> Option<&ClientError> {
        match self {
            Self::NotFound(err)
            | Self::PermissionDenied(err)
            | Self::Timeout(err)
            | Self::Api(err) => Some(err.as_ref()),
            Self::CommandExit(_) => None,
        }
    }

    pub fn code(&self) -> Option<ErrorCode> {
        self.client_error().map(ClientError::code)
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::CommandExit(_) => Some("COMMAND_EXIT_NON_ZERO"),
            _ => self.client_error().and_then(ClientError::reason),
        }
    }

    pub fn request_id(&self) -> Option<&str> {
        self.client_error().and_then(ClientError::request_id)
    }

    /// HTTP-equivalent status code (404, 403, 504, 409, etc., or 0 for
    /// [`CommandExit`](Self::CommandExit)).
    pub fn status_code(&self) -> u16 {
        match self {
            Self::NotFound(_) => 404,
            Self::PermissionDenied(_) => 403,
            Self::Timeout(_) => 504,
            Self::CommandExit(_) => 0,
            Self::Api(err) => connect_status_code(err.code()),
        }
    }
}

impl From<ClientError> for SandboxError {
    fn from(error: ClientError) -> Self {
        match error.code() {
            ErrorCode::NotFound => Self::NotFound(Box::new(error)),
            ErrorCode::PermissionDenied => Self::PermissionDenied(Box::new(error)),
            ErrorCode::DeadlineExceeded => Self::Timeout(Box::new(error)),
            _ => Self::Api(Box::new(error)),
        }
    }
}

fn connect_status_code(code: ErrorCode) -> u16 {
    match code {
        ErrorCode::Canceled => 499,
        ErrorCode::InvalidArgument | ErrorCode::FailedPrecondition | ErrorCode::OutOfRange => 400,
        ErrorCode::DeadlineExceeded => 504,
        ErrorCode::NotFound => 404,
        ErrorCode::AlreadyExists | ErrorCode::Aborted => 409,
        ErrorCode::PermissionDenied => 403,
        ErrorCode::ResourceExhausted => 429,
        ErrorCode::Unimplemented => 501,
        ErrorCode::Unavailable => 503,
        ErrorCode::Unauthenticated => 401,
        ErrorCode::Unknown | ErrorCode::Internal | ErrorCode::DataLoss => 500,
        _ => 500,
    }
}
