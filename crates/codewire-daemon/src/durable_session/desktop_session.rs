//! What the engine does differently for the desktop's session
//! (`docs/dev/SANDBOX-DESKTOP.md`, "What the daemon does"): no client writes
//! to it, by any path, and the display new processes get ends with it.

use codewire_daemon_proto::SESSION_INPUT_TIMEOUT;

use super::{SessionEngine, SessionError, lock};
use crate::desktop::Display;

impl SessionEngine {
    pub(crate) fn display(&self) -> Display {
        self.inner.display.clone()
    }

    /// Input from a client. One write and an attachment's stream both come
    /// through here, so the refusal holds for every path: the desktop and
    /// browser launchers read their startup config from the first line on
    /// stdin, and a client's line before the daemon's would hijack it.
    pub async fn input(&self, session_id: &str, data: Vec<u8>) -> Result<(), SessionError> {
        self.ensure_initialized().await?;
        let reserved = lock(&self.inner.sessions)
            .get(session_id)
            .map(|session| (session.desktop, session.browser));
        match reserved {
            Some((true, _)) => {
                return Err(SessionError::FailedPrecondition(
                    "the desktop's session takes no input".into(),
                ));
            }
            Some((_, true)) => {
                return Err(SessionError::FailedPrecondition(
                    "the browser's session takes no input".into(),
                ));
            }
            _ => {}
        }
        self.write_input(session_id, data).await
    }

    /// The desktop's own write to its launcher: the one exception.
    pub(crate) async fn desktop_input(
        &self,
        session_id: &str,
        data: Vec<u8>,
    ) -> Result<(), SessionError> {
        tokio::time::timeout(SESSION_INPUT_TIMEOUT, self.write_input(session_id, data))
            .await
            .map_err(|_| {
                SessionError::DeadlineExceeded(
                    "the desktop's launcher did not take its input in time".into(),
                )
            })?
    }

    /// The managed browser's own write to its launcher.
    pub(crate) async fn browser_input(
        &self,
        session_id: &str,
        data: Vec<u8>,
    ) -> Result<(), SessionError> {
        tokio::time::timeout(SESSION_INPUT_TIMEOUT, self.write_input(session_id, data))
            .await
            .map_err(|_| {
                SessionError::DeadlineExceeded(
                    "the browser's launcher did not take its input in time".into(),
                )
            })?
    }
}
