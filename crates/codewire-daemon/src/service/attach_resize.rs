//! Resizing an attached session's PTY without aborting replay when a fast
//! command ends before the resize arrives (#6371).

use codewire_daemon_proto::daemon::v1;
use tokio::sync::mpsc;
use tonic::Status;

use super::attach_control;
use crate::durable_session::SessionEngine;

pub(super) fn is_attached_session_live(state: i32) -> bool {
    matches!(
        v1::SessionLifecycleState::try_from(state),
        Ok(v1::SessionLifecycleState::Starting
            | v1::SessionLifecycleState::Running
            | v1::SessionLifecycleState::Stopping)
    )
}

/// Apply `resize` to `session_id`, returning its updated record. When a PTY
/// session has already ended before the resize arrives, return its terminal
/// record instead of `FailedPrecondition` so the attachment still replays any
/// retained output and emits the final status.
pub(super) async fn apply_attach_resize(
    engine: &SessionEngine,
    tx: &mpsc::Sender<Result<v1::SessionAttachMessage, Status>>,
    session_id: &str,
    resize: v1::ResizeRequest,
) -> Result<v1::SessionRecord, Status> {
    match attach_control(tx, engine.resize(session_id, resize.width, resize.height)).await {
        Ok(updated) => Ok(updated),
        Err(error) if error.code() == tonic::Code::FailedPrecondition => {
            let current = attach_control(tx, engine.get(session_id)).await?;
            if current.pty && !is_attached_session_live(current.state) {
                Ok(current)
            } else {
                Err(error)
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use codewire_daemon_proto::daemon::v1;
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;

    use super::super::run_attach_session;
    use super::super::tests::attach_engine;
    use super::is_attached_session_live;

    async fn wait_for_exit(
        engine: &crate::durable_session::SessionEngine,
        session_id: &str,
    ) -> v1::SessionRecord {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let record = engine.get(session_id).await.expect("get session");
                if !is_attached_session_live(record.state) {
                    return record;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("short command must exit promptly")
    }

    /// #6371: a foreground `cw run` whose command exits before the attachment's
    /// initial PTY resize arrives must still replay its output and emit its
    /// terminal status instead of failing with `FailedPrecondition`.
    #[tokio::test]
    async fn resize_after_pty_session_exits_replays_output_and_emits_terminal_status() {
        let (_temp, engine) = attach_engine();
        let session = engine
            .launch(v1::LaunchSessionRequest {
                command: vec![
                    "sh".into(),
                    "-c".into(),
                    "printf 'run-output-1\\nrun-output-2\\n'; exit 3".into(),
                ],
                pty: true,
                width: 80,
                height: 24,
                ..Default::default()
            })
            .await
            .expect("launch short PTY session");
        let ended = wait_for_exit(&engine, &session.session_id).await;
        assert_eq!(ended.state, v1::SessionLifecycleState::Exited as i32);
        assert_eq!(ended.exit_code, Some(3));

        let (input_tx, incoming) = mpsc::channel(8);
        // Send the initial resize immediately, before output drains, matching
        // how the CLI's attach loop opens a PTY attachment.
        input_tx
            .send(Ok(v1::SessionAttachMessage {
                payload: Some(v1::session_attach_message::Payload::Resize(
                    v1::ResizeRequest {
                        width: 120,
                        height: 40,
                    },
                )),
            }))
            .await
            .expect("queue initial resize");

        let (output_tx, mut receiver) = mpsc::channel(16);
        let owner = tokio::spawn(run_attach_session(
            engine,
            ReceiverStream::new(incoming),
            v1::AttachSessionRequest {
                session_id: session.session_id.clone(),
                output_offset: 0,
                ..Default::default()
            },
            output_tx,
        ));

        let mut output = Vec::new();
        let mut terminal = None;
        tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(frame) = receiver.recv().await {
                let message = frame.expect("late resize on ended PTY must not fail the stream");
                match message.payload.expect("frame payload") {
                    v1::session_attach_message::Payload::Output(chunk) => {
                        assert!(terminal.is_none(), "output must precede terminal status");
                        output.extend_from_slice(&chunk.data);
                    }
                    v1::session_attach_message::Payload::Status(status) => {
                        if !is_attached_session_live(status.state) {
                            terminal = Some(status);
                        }
                    }
                    other => panic!("unexpected attach frame: {other:?}"),
                }
            }
        })
        .await
        .expect("attach replay should complete");
        drop(input_tx);
        owner.await.expect("attach task");

        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("run-output-1"), "got output: {text:?}");
        assert!(text.contains("run-output-2"), "got output: {text:?}");
        let status = terminal.expect("terminal status must be emitted");
        assert_eq!(status.state, v1::SessionLifecycleState::Exited as i32);
        assert_eq!(status.exit_code, Some(3));
    }

    /// Resizing a non-PTY session is still refused with `FailedPrecondition`,
    /// even after it has ended.
    #[tokio::test]
    async fn resize_on_non_pty_ended_session_still_fails_with_failed_precondition() {
        let (_temp, engine) = attach_engine();
        let session = engine
            .launch(v1::LaunchSessionRequest {
                command: vec!["sh".into(), "-c".into(), "echo plain".into()],
                pty: false,
                ..Default::default()
            })
            .await
            .expect("launch non-PTY session");
        wait_for_exit(&engine, &session.session_id).await;

        let (input_tx, incoming) = mpsc::channel(8);
        input_tx
            .send(Ok(v1::SessionAttachMessage {
                payload: Some(v1::session_attach_message::Payload::Resize(
                    v1::ResizeRequest {
                        width: 80,
                        height: 24,
                    },
                )),
            }))
            .await
            .expect("queue resize");

        let (output_tx, mut receiver) = mpsc::channel(16);
        let owner = tokio::spawn(run_attach_session(
            engine,
            ReceiverStream::new(incoming),
            v1::AttachSessionRequest {
                session_id: session.session_id.clone(),
                output_offset: 0,
                ..Default::default()
            },
            output_tx,
        ));

        let status = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(frame) = receiver.recv().await {
                if let Err(status) = frame {
                    return Some(status);
                }
            }
            None
        })
        .await
        .expect("non-PTY resize must answer")
        .expect("non-PTY resize must fail");
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        drop(input_tx);
        owner.await.expect("attach task");
    }
}
