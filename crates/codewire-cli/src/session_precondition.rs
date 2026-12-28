//! Session-mutation preconditions returned by orchestration (#8967):
//! - `setup_not_ready`: environment setup or post-start readiness is still
//!   finishing; safe to wait and retry.
//! - `session_outcome_uncertain`: dispatch timed out or lost contact after
//!   sending the request; do not blindly replay without inspecting existing
//!   sessions first.
//!
//! Mapped once in `environment_client::display_client_error`, rendered in text
//! with a `→` next step via `error_report`, and emitted as structured JSON
//! when `--output json` is requested via `update::notice::report`.

use std::fmt;

use codewire_client::{ClientError, ErrorCode};

/// Exact wire message orchestration emits when setup is not ready (#8967).
const SETUP_NOT_READY_MESSAGE: &str = "environment setup is not ready; wait for setup to finish";
/// Exact wire message orchestration emits when session outcome is uncertain (#8967).
const SESSION_OUTCOME_UNCERTAIN_MESSAGE: &str =
    "the session's outcome is unknown; run `cw ls ENV` to see how it ended, then try again";

/// Stable machine-readable code for setup-not-ready rejections.
pub(crate) const SETUP_NOT_READY_CODE: &str = "setup_not_ready";
/// Stable machine-readable code for uncertain post-dispatch session outcomes.
pub(crate) const SESSION_OUTCOME_UNCERTAIN_CODE: &str = "session_outcome_uncertain";

const SETUP_NOT_READY_NEXT_STEP: &str =
    "check setup progress with `cw info <ENV>`, then retry once the environment is ready";
const SESSION_OUTCOME_UNCERTAIN_NEXT_STEP: &str = "inspect existing sessions with `cw ls <ENV>` (and `cw logs <ENV> --session <SESSION>`) before retrying";

/// Distinguishes transient setup admission rejections from uncertain
/// post-dispatch session outcomes (#8967).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionPreconditionKind {
    SetupNotReady,
    SessionOutcomeUncertain,
}

/// Typed CLI error for `#8967` session-mutation preconditions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionPreconditionError {
    kind: SessionPreconditionKind,
    trace_id: Option<String>,
}

impl SessionPreconditionError {
    pub(crate) fn new(kind: SessionPreconditionKind, trace_id: Option<String>) -> Self {
        Self { kind, trace_id }
    }

    pub(crate) fn code(&self) -> &'static str {
        match self.kind {
            SessionPreconditionKind::SetupNotReady => SETUP_NOT_READY_CODE,
            SessionPreconditionKind::SessionOutcomeUncertain => SESSION_OUTCOME_UNCERTAIN_CODE,
        }
    }

    pub(crate) fn retryable(&self) -> bool {
        match self.kind {
            SessionPreconditionKind::SetupNotReady => true,
            SessionPreconditionKind::SessionOutcomeUncertain => false,
        }
    }

    pub(crate) fn step(&self) -> &'static str {
        match self.kind {
            SessionPreconditionKind::SetupNotReady => SETUP_NOT_READY_NEXT_STEP,
            SessionPreconditionKind::SessionOutcomeUncertain => SESSION_OUTCOME_UNCERTAIN_NEXT_STEP,
        }
    }

    pub(crate) fn trace_id(&self) -> Option<&str> {
        self.trace_id.as_deref()
    }

    /// Structured `--output json` payload preserving the `setup_not_ready` vs
    /// `session_outcome_uncertain` distinction, retryability, next step, and
    /// trace ID.
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "error": {
                "code": self.code(),
                "message": self.to_string(),
                "retryable": self.retryable(),
                "next_step": self.step(),
                "trace_id": self.trace_id,
            }
        })
    }
}

impl fmt::Display for SessionPreconditionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            SessionPreconditionKind::SetupNotReady => {
                "environment setup is not ready yet; wait for setup to finish before starting a session"
            }
            SessionPreconditionKind::SessionOutcomeUncertain => {
                "the session's outcome is unknown; do not blindly replay without checking whether it already started or stopped"
            }
        })
    }
}

impl std::error::Error for SessionPreconditionError {}

/// Recognizes `#8967`'s `setup_not_ready` and `session_outcome_uncertain`
/// failed-precondition responses from either `ErrorInfo.reason` or the
/// orchestration wire message.
pub(crate) fn from_client_error(error: &ClientError) -> Option<SessionPreconditionError> {
    if error.code() != ErrorCode::FailedPrecondition {
        return None;
    }
    let kind = if error
        .reason()
        .is_some_and(|reason| reason.eq_ignore_ascii_case(SETUP_NOT_READY_CODE))
        || error.message() == SETUP_NOT_READY_MESSAGE
    {
        SessionPreconditionKind::SetupNotReady
    } else if error
        .reason()
        .is_some_and(|reason| reason.eq_ignore_ascii_case(SESSION_OUTCOME_UNCERTAIN_CODE))
        || error.message() == SESSION_OUTCOME_UNCERTAIN_MESSAGE
    {
        SessionPreconditionKind::SessionOutcomeUncertain
    } else {
        return None;
    };
    Some(SessionPreconditionError::new(
        kind,
        error.trace_id().map(str::to_owned),
    ))
}

/// Ends a command that failed on a `#8967` session precondition with the typed
/// error alone, and with `--output json` also prints its structured form on
/// stdout. Every other result passes through unchanged.
pub(crate) fn report(result: anyhow::Result<()>, json: bool) -> anyhow::Result<()> {
    let Err(error) = result else {
        return Ok(());
    };
    let Some(precondition) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<SessionPreconditionError>())
        .cloned()
    else {
        return Err(error);
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&precondition.json())?);
    }
    Err(precondition.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error_report::render;
    use crate::output::{Charset, Style};

    const PLAIN: Style = Style::new(false, Charset::Unicode);

    fn traced_precondition(
        message: &str,
        reason: Option<&str>,
        trace: Option<&str>,
    ) -> ClientError {
        let mut headers = http::HeaderMap::new();
        if let Some(trace) = trace {
            headers.insert("x-codewire-trace-id", trace.parse().unwrap());
        }
        let mut error =
            connectrpc::ConnectError::failed_precondition(message).with_headers(headers);
        if let Some(reason) = reason {
            let detail = connectrpc::ErrorDetail::from_message(
                "google.rpc.ErrorInfo",
                &codewire_proto::google::rpc::ErrorInfo {
                    reason: reason.to_owned(),
                    domain: "codewire.sh".to_owned(),
                    ..Default::default()
                },
            );
            error = error.with_detail(detail);
        }
        ClientError::from(error)
    }

    #[test]
    fn setup_not_ready_and_session_outcome_uncertain_render_distinct_text_and_json() {
        let setup = from_client_error(&traced_precondition(
            SETUP_NOT_READY_MESSAGE,
            None,
            Some("4bf92f3577b34da6a3ce929d0e0e4736"),
        ))
        .expect("setup_not_ready matched by message");
        assert_eq!(setup.code(), "setup_not_ready");
        assert!(setup.retryable());

        let setup_err = anyhow::Error::new(setup.clone()).context("launch session");
        let setup_rendered = render(&setup_err, PLAIN);
        assert_eq!(
            setup_rendered,
            "✗ Environment setup is not ready yet; wait for setup to finish before starting a session\n\
             → check setup progress with `cw info <ENV>`, then retry once the environment is ready\n\
             trace 4bf92f3577b34da6a3ce929d0e0e4736\n"
        );
        assert!(!setup_rendered.contains("\u{1b}["));
        assert_eq!(
            setup.json(),
            serde_json::json!({
                "error": {
                    "code": "setup_not_ready",
                    "message": "environment setup is not ready yet; wait for setup to finish before starting a session",
                    "retryable": true,
                    "next_step": "check setup progress with `cw info <ENV>`, then retry once the environment is ready",
                    "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
                }
            })
        );

        let uncertain = from_client_error(&traced_precondition(
            SESSION_OUTCOME_UNCERTAIN_MESSAGE,
            None,
            Some("9ab12c3456d78e9012f3456789abcdef"),
        ))
        .expect("session_outcome_uncertain matched by message");
        assert_eq!(uncertain.code(), "session_outcome_uncertain");
        assert!(!uncertain.retryable());

        let uncertain_err = anyhow::Error::new(uncertain.clone()).context("stop session");
        let uncertain_rendered = render(&uncertain_err, PLAIN);
        assert_eq!(
            uncertain_rendered,
            "✗ The session's outcome is unknown; do not blindly replay without checking whether it already started or stopped\n\
             → inspect existing sessions with `cw ls <ENV>` (and `cw logs <ENV> --session <SESSION>`) before retrying\n\
             trace 9ab12c3456d78e9012f3456789abcdef\n"
        );
        assert_eq!(
            uncertain.json(),
            serde_json::json!({
                "error": {
                    "code": "session_outcome_uncertain",
                    "message": "the session's outcome is unknown; do not blindly replay without checking whether it already started or stopped",
                    "retryable": false,
                    "next_step": "inspect existing sessions with `cw ls <ENV>` (and `cw logs <ENV> --session <SESSION>`) before retrying",
                    "trace_id": "9ab12c3456d78e9012f3456789abcdef",
                }
            })
        );
    }

    #[test]
    fn matches_error_info_reasons_and_ignores_unrelated_preconditions() {
        let by_reason_setup = from_client_error(&traced_precondition(
            "custom setup message",
            Some("SETUP_NOT_READY"),
            None,
        ))
        .expect("matched by SETUP_NOT_READY reason");
        assert_eq!(by_reason_setup.code(), "setup_not_ready");

        let by_reason_uncertain = from_client_error(&traced_precondition(
            "custom uncertain message",
            Some("SESSION_OUTCOME_UNCERTAIN"),
            None,
        ))
        .expect("matched by SESSION_OUTCOME_UNCERTAIN reason");
        assert_eq!(by_reason_uncertain.code(), "session_outcome_uncertain");

        let unrelated = traced_precondition("environment must be running", None, None);
        assert!(from_client_error(&unrelated).is_none());

        let wrong_code = ClientError::new(ErrorCode::Unavailable, SETUP_NOT_READY_MESSAGE);
        assert!(from_client_error(&wrong_code).is_none());
    }

    #[test]
    fn report_unwraps_precondition_and_passes_other_errors_through() {
        let err = SessionPreconditionError::new(SessionPreconditionKind::SetupNotReady, None);
        let wrapped = Err(anyhow::Error::new(err.clone()).context("launch session"));
        let reported = report(wrapped, false).unwrap_err();
        assert_eq!(format!("{reported:#}"), err.to_string());

        let other = report(
            Err(anyhow::anyhow!("boom").context("launch session")),
            false,
        );
        assert_eq!(format!("{:#}", other.unwrap_err()), "launch session: boom");
        assert!(report(Ok(()), false).is_ok());
    }
}
