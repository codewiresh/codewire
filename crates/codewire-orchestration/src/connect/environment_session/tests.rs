use codewire_daemon_proto::daemon::v1::SessionOutputStream;

use super::*;

#[test]
fn agent_turn_observer_tracks_v1_turn_start_and_end_without_delta_noise() {
    let mut observer = AgentTurnObserver::default();
    let stdout = SessionOutputStream::Stdout as i32;
    let pty = SessionOutputStream::Pty as i32;

    assert!(!observer.observe(stdout, b"plain driver log line\n"));
    assert!(!observer.observe(
        pty,
        b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"turn_start\",\"msg\":\"m1\"}\n"
    ));

    // Split a v1 turn_start line across two chunks.
    let part1 = format!("{AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_start\",");
    let part2 = "\"msg\":\"m1\"}\n";
    assert!(!observer.observe(stdout, part1.as_bytes()));
    assert!(observer.observe(stdout, part2.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Working));

    // Repeated turn_start, deltas, and tool events do not re-trigger.
    let noise = format!(
        "{AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_start\",\"msg\":\"m1\"}}\n\
         {AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"delta\",\"msg\":\"m1\",\"text\":\"hi\"}}\n\
         {AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"tool_start\",\"msg\":\"m1\",\"id\":\"c1\"}}\n\
         {AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"tool_end\",\"msg\":\"m1\",\"id\":\"c1\"}}\n"
    );
    assert!(!observer.observe(stdout, noise.as_bytes()));

    // turn_end transitions Working -> Idle once.
    let turn_end = format!(
        "{AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_end\",\"msg\":\"m1\",\"state\":\"completed\"}}\n"
    );
    assert!(observer.observe(stdout, turn_end.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Idle));
    assert!(!observer.observe(stdout, turn_end.as_bytes()));

    // Starting a second turn transitions Idle -> Working again.
    let next_start =
        format!("{AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_start\",\"msg\":\"m2\"}}\n");
    assert!(observer.observe(stdout, next_start.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Working));
}

#[test]
fn agent_turn_observer_handles_legacy_stderr_until_v1_stdout_is_seen() {
    let mut observer = AgentTurnObserver::default();
    let stdout = SessionOutputStream::Stdout as i32;
    let stderr = SessionOutputStream::Stderr as i32;
    let msg_id = "2b339dae-e527-8e52-82a9-0d81d6a49f8c";

    assert!(!observer.observe(
        stderr,
        b"cw agent driver: message not-a-uuid running\n\
          cw agent driver: message 2b339dae-e527-8e52-82a9-0d81d6a49f8c stays paused\n"
    ));

    let start = format!("cw agent driver: message {msg_id} running: fix dots\n");
    assert!(observer.observe(stderr, start.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Working));

    let done = format!("cw agent driver: message {msg_id} completed\n");
    assert!(observer.observe(stderr, done.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Idle));

    // Once v1 stdout events arrive, legacy stderr lines are ignored.
    let v1_start = format!(
        "{AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_start\",\"msg\":\"{msg_id}\"}}\n"
    );
    assert!(observer.observe(stdout, v1_start.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Working));
    assert!(!observer.observe(stderr, done.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Working));
}

#[test]
fn session_status_observer_notifies_on_osc7501_transitions_and_ignores_duplicates() {
    let mut observer = crate::api::live::SessionStatusObserver::default();
    let make_status = |state: v1::SessionLifecycleState,
                       program_status: Option<v1::SessionProgramStatus>| {
        v1::SessionStatus {
            session_id: "session-1".into(),
            state: state as i32,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            message: String::new(),
            input_end_offset: None,
            program_status,
        }
    };
    let program =
        |state: v1::ProgramStatusState, msg: &str, with_ts: bool| v1::SessionProgramStatus {
            state: state as i32,
            app: "claude".into(),
            kind: String::new(),
            title: "Walk7039".into(),
            message: msg.into(),
            updated_at: with_ts.then(Default::default),
        };

    assert!(!observer.has_observed());
    // Initial status establishes baseline without firing a redundant notice.
    assert!(!observer.observe(&make_status(v1::SessionLifecycleState::Running, None)));
    assert!(observer.has_observed());

    // Transitioning to Working fires.
    assert!(observer.observe(&make_status(
        v1::SessionLifecycleState::Running,
        Some(program(
            v1::ProgramStatusState::Working,
            "Running tests",
            false
        )),
    )));
    // Heartbeat with identical semantic fields and changed timestamp does not fire.
    assert!(!observer.observe(&make_status(
        v1::SessionLifecycleState::Running,
        Some(program(
            v1::ProgramStatusState::Working,
            "Running tests",
            true
        )),
    )));
    // Transitioning to Blocked fires.
    assert!(observer.observe(&make_status(
        v1::SessionLifecycleState::Running,
        Some(program(v1::ProgramStatusState::Blocked, "Approve?", true)),
    )));
    // Clearing program status fires.
    assert!(observer.observe(&make_status(v1::SessionLifecycleState::Running, None)));
    // Process exit fires.
    assert!(observer.observe(&make_status(v1::SessionLifecycleState::Exited, None)));
}

#[tokio::test]
async fn launch_and_list_session_failures_record_otel_spans_and_prometheus_metrics() {
    use axum::body::Body;
    use codewire_server_core::connect::connect_router;
    use prometheus::{Encoder, TextEncoder};
    use tower::ServiceExt as _;
    use tracing::Instrument as _;

    let capture =
        codewire_server_core::obs::test_support::SpanCapture::install("codewire-orchestration")
            .await;

    let read_metric = |prefix: &str| -> u64 {
        let mut rendered = Vec::new();
        TextEncoder::new()
            .encode(&prometheus::gather(), &mut rendered)
            .unwrap();
        let text = String::from_utf8(rendered).unwrap();
        text.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    };

    let launch_fail_prefix = "codewire_terminal_session_failures_total{code=\"not_found\",method=\"launch_session\",reason=\"not_found\",synthetic=\"false\"} ";
    let list_fail_prefix = "codewire_terminal_session_failures_total{code=\"not_found\",method=\"list_sessions\",reason=\"not_found\",synthetic=\"false\"} ";
    let launch_hist_prefix = "codewire_terminal_session_launch_duration_seconds_count{outcome=\"error\",synthetic=\"false\"} ";
    let list_hist_prefix = "codewire_terminal_session_list_duration_seconds_count{outcome=\"error\",synthetic=\"false\"} ";

    let launch_fail_before = read_metric(launch_fail_prefix);
    let list_fail_before = read_metric(list_fail_prefix);
    let launch_hist_before = read_metric(launch_hist_prefix);
    let list_hist_before = read_metric(list_hist_prefix);

    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy("postgres://synthetic@127.0.0.1:1/synthetic")
        .unwrap();
    let state = crate::api::test_state::offline(pool).await;
    let service = connect_router(router(state));

    let send = |method: &str, body: &'static str| {
        let mut request =
            axum::http::Request::post(format!("/codewire.v1.EnvironmentSessionService/{method}"))
                .header("content-type", "application/json")
                .header("connect-protocol-version", "1")
                .body(Body::from(body))
                .unwrap();
        request
            .extensions_mut()
            .insert(codewire_server_core::auth::AuthUser {
                user_id: "test-user".into(),
                org_id: None,
                is_admin: false,
                via_api_key: false,
            });
        request
    };

    let launch_response = service
        .clone()
        .oneshot(send(
            "LaunchSession",
            r#"{"orgId":"org-1","environmentId":"env-1","command":["/bin/bash"]}"#,
        ))
        .instrument(tracing::debug_span!(
            "request",
            otel.name = "POST /codewire.v1.EnvironmentSessionService/LaunchSession",
            otel.kind = "server",
        ))
        .await
        .unwrap();
    assert_eq!(launch_response.status(), axum::http::StatusCode::NOT_FOUND);

    let list_response = service
        .oneshot(send(
            "ListSessions",
            r#"{"orgId":"org-1","environmentId":"env-1"}"#,
        ))
        .instrument(tracing::debug_span!(
            "request",
            otel.name = "POST /codewire.v1.EnvironmentSessionService/ListSessions",
            otel.kind = "server",
        ))
        .await
        .unwrap();
    assert_eq!(list_response.status(), axum::http::StatusCode::NOT_FOUND);

    assert_eq!(read_metric(launch_fail_prefix), launch_fail_before + 1);
    assert_eq!(read_metric(list_fail_prefix), list_fail_before + 1);
    assert_eq!(read_metric(launch_hist_prefix), launch_hist_before + 1);
    assert_eq!(read_metric(list_hist_prefix), list_hist_before + 1);

    let spans = capture.spans();
    for (span_name, expected_reason) in [
        ("launch_session_rpc", "not_found"),
        ("list_sessions_rpc", "not_found"),
    ] {
        let rpc_span = spans
            .iter()
            .find(|span| span.name == span_name)
            .unwrap_or_else(|| panic!("{span_name} span must be exported"));
        assert!(
            rpc_span.is_error(),
            "expected OTel Error status on {span_name}, got {}",
            rpc_span.status
        );
        assert_eq!(rpc_span.attr("rpc.connect.error_code"), Some("not_found"));
        assert_eq!(
            rpc_span.attr("codewire.error.reason"),
            Some(expected_reason)
        );
        assert_eq!(rpc_span.attr("codewire.synthetic"), Some("false"));
    }
}

#[test]
fn rendered_workspace_error_with_reason_normalizes_invalid_state() {
    let (rendered, reason) = rendered_workspace_error_with_reason(
        &AppError::BadRequest("environment must be running".into()),
        None,
    );
    assert_eq!(
        rendered.code,
        codewire_server_core::connect_error::ConnectCode::FailedPrecondition
    );
    assert_eq!(reason, "invalid_state");

    let (starting, starting_reason) = rendered_workspace_error_with_reason(
        &AppError::ServiceUnavailable("environment is starting".into()),
        None,
    );
    assert_eq!(
        starting.code,
        codewire_server_core::connect_error::ConnectCode::Unavailable
    );
    assert_eq!(starting_reason, "environment_starting");

    for detail in [
        "environment is not running on its host",
        "the environment's host is unavailable; try again",
        "host report is unavailable",
    ] {
        let (host_err, host_reason) = rendered_workspace_error_with_reason(
            &AppError::ServiceUnavailable(detail.into()),
            None,
        );
        assert_eq!(
            host_err.code,
            codewire_server_core::connect_error::ConnectCode::Unavailable,
            "{detail}"
        );
        assert_eq!(host_reason, "host_unavailable", "{detail}");
    }

    for detail in [
        "environment runtime is not current",
        "environment runtime is unavailable",
        "workspace Pod is unavailable",
    ] {
        let (runtime_err, runtime_reason) = rendered_workspace_error_with_reason(
            &AppError::ServiceUnavailable(detail.into()),
            None,
        );
        assert_eq!(
            runtime_err.code,
            codewire_server_core::connect_error::ConnectCode::Unavailable,
            "{detail}"
        );
        assert_eq!(runtime_reason, "service_unavailable", "{detail}");
    }

    let (setup_err, setup_reason) = rendered_workspace_error_with_reason(
        &AppError::Precondition(crate::api::environment_daemon::SETUP_NOT_READY.into()),
        None,
    );
    assert_eq!(
        setup_err.code,
        codewire_server_core::connect_error::ConnectCode::FailedPrecondition
    );
    assert_eq!(setup_reason, "setup_not_ready");

    let (uncertain_err, uncertain_reason) = rendered_workspace_error_with_reason(
        &AppError::Precondition(crate::api::environment_daemon::SESSION_OUTCOME_UNCERTAIN.into()),
        None,
    );
    assert_eq!(
        uncertain_err.code,
        codewire_server_core::connect_error::ConnectCode::FailedPrecondition
    );
    assert_eq!(uncertain_reason, "session_outcome_uncertain");

    let (store_err, store_reason) = rendered_workspace_error_with_reason(
        &AppError::Precondition(crate::api::environment_daemon::SESSION_STORE_REFUSED.into()),
        None,
    );
    assert_eq!(
        store_err.code,
        codewire_server_core::connect_error::ConnectCode::FailedPrecondition
    );
    assert_eq!(store_reason, "precondition_failed");
}
