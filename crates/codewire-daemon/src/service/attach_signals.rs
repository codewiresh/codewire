//! Live wakeup signals and OSC 7501 status-change emission for `AttachSession`
//! streams (#7039).

use codewire_daemon_proto::daemon::v1;
use tokio::sync::watch;

use crate::durable_session::SessionEngine;

/// Per-attachment watchers for one session's output growth and OSC 7501
/// program-status transitions. Each receiver is scoped to a single session
/// handle and drops cleanly if that handle is replaced.
pub(super) struct AttachSignals {
    output: Option<watch::Receiver<u64>>,
    program_status: Option<watch::Receiver<u64>>,
}

impl AttachSignals {
    pub(super) fn new(engine: &SessionEngine, session_id: &str) -> Self {
        Self {
            output: engine.watch_output(session_id).ok(),
            program_status: engine.watch_program_status(session_id).ok(),
        }
    }

    pub(super) fn is_active(&self) -> bool {
        self.output.is_some() || self.program_status.is_some()
    }

    /// Waits until either the session's output end offset or its OSC 7501
    /// program-status revision advances. Cancel-safe for `tokio::select!`.
    pub(super) async fn changed(&mut self) -> bool {
        loop {
            match (&mut self.output, &mut self.program_status) {
                (Some(output), Some(program_status)) => {
                    tokio::select! {
                        res = output.changed() => match res {
                            Ok(()) => return true,
                            Err(_) => self.output = None,
                        },
                        res = program_status.changed() => match res {
                            Ok(()) => return true,
                            Err(_) => self.program_status = None,
                        },
                    }
                }
                (Some(output), None) => match output.changed().await {
                    Ok(()) => return true,
                    Err(_) => self.output = None,
                },
                (None, Some(program_status)) => match program_status.changed().await {
                    Ok(()) => return true,
                    Err(_) => self.program_status = None,
                },
                (None, None) => return false,
            }
        }
    }
}

/// Decides whether a live attach batch should enqueue a `SessionStatus` frame.
///
/// Once the attachment has delivered its initial status after history replay,
/// semantic OSC 7501 `program_status` transitions emit immediately even while
/// continuous PTY output keeps `refresh_due` true.
pub(super) fn should_emit_live_status(
    refresh_due: bool,
    last: Option<&v1::SessionStatus>,
    next: &v1::SessionStatus,
) -> bool {
    if last == Some(next) {
        return false;
    }
    if !refresh_due {
        return true;
    }
    let Some(prev) = last else {
        return false;
    };
    !program_status_equal(prev.program_status.as_ref(), next.program_status.as_ref())
}

fn program_status_equal(
    left: Option<&v1::SessionProgramStatus>,
    right: Option<&v1::SessionProgramStatus>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.state == b.state
                && a.app == b.app
                && a.kind == b.kind
                && a.title == b.title
                && a.message == b.message
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use codewire_daemon_proto::daemon::v1;
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;

    use super::should_emit_live_status;
    use crate::service::run_attach_session;
    use crate::service::tests::attach_engine;

    const HANG_GUARD: Duration = Duration::from_secs(30);

    fn status_fixture(
        output_end_offset: u64,
        program_status: Option<v1::SessionProgramStatus>,
    ) -> v1::SessionStatus {
        v1::SessionStatus {
            session_id: "session-1".into(),
            state: v1::SessionLifecycleState::Running as i32,
            exit_code: None,
            output_end_offset,
            output_start_offset: 0,
            message: String::new(),
            input_end_offset: None,
            program_status,
        }
    }

    fn program_status_fixture(
        state: v1::ProgramStatusState,
        title: &str,
        message: &str,
        seconds: i64,
    ) -> v1::SessionProgramStatus {
        v1::SessionProgramStatus {
            state: state as i32,
            app: "claude".into(),
            kind: String::new(),
            title: title.into(),
            message: message.into(),
            updated_at: Some(prost_types::Timestamp { seconds, nanos: 0 }),
        }
    }

    #[test]
    fn live_status_emits_immediately_on_program_status_change_even_while_output_streams() {
        let initial = status_fixture(100, None);
        let working = status_fixture(
            40_000,
            Some(program_status_fixture(
                v1::ProgramStatusState::Working,
                "Walk7039",
                "Running tests",
                10,
            )),
        );
        let working_later_ts = status_fixture(
            80_000,
            Some(program_status_fixture(
                v1::ProgramStatusState::Working,
                "Walk7039",
                "Running tests",
                11,
            )),
        );
        let blocked = status_fixture(
            120_000,
            Some(program_status_fixture(
                v1::ProgramStatusState::Blocked,
                "Walk7039",
                "Approve migration?",
                12,
            )),
        );

        // Initial history replay (`last == None`, `refresh_due == true`) still
        // waits for replay to catch up before emitting the first Status frame.
        assert!(!should_emit_live_status(true, None, &working));
        assert!(should_emit_live_status(false, None, &initial));

        // Once live, OSC 7501 transitions emit even while `refresh_due` is true.
        assert!(should_emit_live_status(true, Some(&initial), &working));
        assert!(!should_emit_live_status(
            true,
            Some(&working),
            &working_later_ts
        ));
        assert!(should_emit_live_status(
            true,
            Some(&working_later_ts),
            &blocked
        ));
        assert!(should_emit_live_status(
            true,
            Some(&blocked),
            &status_fixture(160_000, None)
        ));
    }

    async fn next_status_matching(
        receiver: &mut mpsc::Receiver<Result<v1::SessionAttachMessage, tonic::Status>>,
        mut predicate: impl FnMut(&v1::SessionStatus) -> bool,
    ) -> v1::SessionStatus {
        tokio::time::timeout(HANG_GUARD, async {
            while let Some(frame) = receiver.recv().await {
                let message = frame.expect("attach frame ok");
                if let Some(v1::session_attach_message::Payload::Status(status)) = message.payload
                    && predicate(&status)
                {
                    return status;
                }
            }
            panic!("attach stream ended before matching Status frame arrived");
        })
        .await
        .expect("matching Status frame arrived within hang guard")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn attach_stream_emits_live_status_on_osc7501_transitions_without_cross_session_leak() {
        let (_temp, engine) = attach_engine();
        let session_a = engine
            .launch(v1::LaunchSessionRequest {
                command: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "stty -echo 2>/dev/null || true; while IFS= read -r cmd; do \
                     case \"$cmd\" in \
                       work) printf '\\033]7501;id=a:state=working:app=claude:title=V2FsazcwMzk=:msg=UnVubmluZyB0ZXN0cw==\\033\\\\' ;; \
                       block) printf '\\033]7501;id=a:state=blocked:kind=permission:msg=QXBwcm92ZT8=\\033\\\\' ;; \
                       clear) printf '\\033]7501;id=a:state=clear\\033\\\\' ;; \
                       quit) exit 0 ;; \
                     esac; done"
                        .into(),
                ],
                pty: true,
                width: 80,
                height: 24,
                ..Default::default()
            })
            .await
            .expect("launch session A");
        let session_b = engine
            .launch(v1::LaunchSessionRequest {
                command: vec!["/bin/sh".into(), "-c".into(), "exec sleep 30".into()],
                pty: true,
                width: 80,
                height: 24,
                ..Default::default()
            })
            .await
            .expect("launch session B");

        let mut watcher_a = engine
            .watch_program_status(&session_a.session_id)
            .expect("watch session A");
        let watcher_b = engine
            .watch_program_status(&session_b.session_id)
            .expect("watch session B");

        let (input_a, incoming_a) = mpsc::channel(16);
        let (tx_a, mut rx_a) = mpsc::channel(32);
        let owner_a = tokio::spawn(run_attach_session(
            engine.clone(),
            ReceiverStream::new(incoming_a),
            v1::AttachSessionRequest {
                session_id: session_a.session_id.clone(),
                output_offset: 0,
                ..Default::default()
            },
            tx_a,
        ));

        let (input_b, incoming_b) = mpsc::channel(16);
        let (tx_b, mut rx_b) = mpsc::channel(32);
        let owner_b = tokio::spawn(run_attach_session(
            engine.clone(),
            ReceiverStream::new(incoming_b),
            v1::AttachSessionRequest {
                session_id: session_b.session_id.clone(),
                output_offset: 0,
                ..Default::default()
            },
            tx_b,
        ));

        let initial_a = next_status_matching(&mut rx_a, |_| true).await;
        assert!(initial_a.program_status.is_none());
        let initial_b = next_status_matching(&mut rx_b, |_| true).await;
        assert!(initial_b.program_status.is_none());

        // Trigger working -> blocked -> clear on session A.
        engine
            .input(&session_a.session_id, b"work\n".to_vec())
            .await
            .expect("send work");
        tokio::time::timeout(HANG_GUARD, watcher_a.changed())
            .await
            .expect("watcher A wakes on working")
            .expect("watcher A open");
        let working = next_status_matching(&mut rx_a, |s| {
            s.program_status
                .as_ref()
                .is_some_and(|ps| ps.state == v1::ProgramStatusState::Working as i32)
        })
        .await;
        let ps = working.program_status.expect("working status");
        assert_eq!(ps.app, "claude");
        assert_eq!(ps.title, "Walk7039");
        assert_eq!(ps.message, "Running tests");

        engine
            .input(&session_a.session_id, b"block\n".to_vec())
            .await
            .expect("send block");
        let blocked = next_status_matching(&mut rx_a, |s| {
            s.program_status
                .as_ref()
                .is_some_and(|ps| ps.state == v1::ProgramStatusState::Blocked as i32)
        })
        .await;
        let ps = blocked.program_status.expect("blocked status");
        assert_eq!(ps.kind, "permission");
        assert_eq!(ps.message, "Approve?");

        engine
            .input(&session_a.session_id, b"clear\n".to_vec())
            .await
            .expect("send clear");
        let cleared = next_status_matching(&mut rx_a, |s| s.program_status.is_none()).await;
        assert_eq!(cleared.state, v1::SessionLifecycleState::Running as i32);

        // Session B's watcher and attach stream must remain completely unaffected.
        assert!(!watcher_b.has_changed().unwrap());
        while let Ok(frame) = rx_b.try_recv() {
            if let Ok(v1::SessionAttachMessage {
                payload: Some(v1::session_attach_message::Payload::Status(status)),
            }) = frame
            {
                assert!(
                    status.program_status.is_none(),
                    "session B leaked program_status: {:?}",
                    status.program_status
                );
            }
        }

        engine
            .input(&session_a.session_id, b"quit\n".to_vec())
            .await
            .expect("send quit");
        drop(input_a);
        drop(input_b);
        owner_a.await.expect("owner A");
        owner_b.await.expect("owner B");
        engine.shutdown().await.expect("shutdown");
    }
}
