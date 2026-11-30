//! Tests for hosted-shell reconnect pacing and stale-tailnet eviction.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::{AttachSessionStatus, ErrorCode};

#[derive(Default)]
struct RecordingTerminal {
    notices: Arc<Mutex<Vec<ShellNotice>>>,
}

impl RecordingTerminal {
    fn notices(&self) -> Vec<ShellNotice> {
        self.notices.lock().unwrap().clone()
    }

    fn reconnecting_count(&self) -> usize {
        self.notices()
            .into_iter()
            .filter(|notice| *notice == ShellNotice::Reconnecting)
            .count()
    }
}

impl ShellTerminal for RecordingTerminal {
    type Keys = Detached;
    type Sizes = Detached;
    type Output = Detached;

    async fn attach(&mut self) -> anyhow::Result<AttachedTerminal<Detached, Detached, Detached>> {
        Ok(AttachedTerminal {
            keys: Detached,
            sizes: Detached,
            output: Detached,
        })
    }

    fn notice(&mut self, notice: ShellNotice) {
        self.notices.lock().unwrap().push(notice);
    }
}

struct Detached;

impl TerminalKeys for Detached {
    async fn read(&mut self) -> Option<Vec<u8>> {
        None
    }
}

impl TerminalSizes for Detached {
    fn current(&mut self) -> Option<(u16, u16)> {
        None
    }

    async fn changed(&mut self) -> Option<(u16, u16)> {
        std::future::pending().await
    }
}

impl TerminalOutput for Detached {
    async fn write(&mut self, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
}

fn output_chunk(next_offset: u64) -> Result<crate::AttachSessionResponse, ClientError> {
    Ok(crate::AttachSessionResponse {
        event: Some(attach_session_response::Event::Output(Box::new(
            crate::EnvironmentSessionOutputChunk {
                next_offset,
                ..Default::default()
            },
        ))),
        ..Default::default()
    })
}

fn ended_status(exit_code: i32) -> Result<crate::AttachSessionResponse, ClientError> {
    Ok(crate::AttachSessionResponse {
        event: Some(attach_session_response::Event::Status(Box::new(
            AttachSessionStatus {
                session: Some(EnvironmentSession {
                    state: EnvironmentSessionState::Exited.into(),
                    exit_code: Some(exit_code),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            },
        ))),
        ..Default::default()
    })
}

fn no_restart() -> impl Future<Output = restart::EnvironmentAnswer> {
    std::future::ready(Err(ClientError::new(ErrorCode::Unavailable, "unreachable")))
}

struct MockTransport<F> {
    tailnet: Option<&'static str>,
    refusal: Option<ClientError>,
    seen_on_attach: Vec<Option<&'static str>>,
    calls: u32,
    make_attachment: F,
}

impl<F> MockTransport<F>
where
    F: FnMut(
        u32,
    ) -> (
        Option<&'static str>,
        Result<(EnvironmentSessionAttachment, Via), HostedShellError>,
    ),
{
    fn new(tailnet: Option<&'static str>, make_attachment: F) -> Self {
        Self {
            tailnet,
            refusal: None,
            seen_on_attach: Vec::new(),
            calls: 0,
            make_attachment,
        }
    }
}

impl<F> ShellTransport for MockTransport<F>
where
    F: FnMut(
        u32,
    ) -> (
        Option<&'static str>,
        Result<(EnvironmentSessionAttachment, Via), HostedShellError>,
    ),
{
    type Tailnet = &'static str;

    async fn attach(
        &mut self,
        _open: AttachSessionOpen,
    ) -> Result<(EnvironmentSessionAttachment, Via), HostedShellError> {
        self.calls += 1;
        self.seen_on_attach.push(self.tailnet);
        let (next_tailnet, result) = (self.make_attachment)(self.calls);
        self.tailnet = next_tailnet;
        result
    }

    fn on_api_fallback(&self) -> anyhow::Result<bool> {
        Ok(false)
    }

    async fn tailnet_again(&self, _retry_after: Duration) -> &'static str {
        std::future::pending().await
    }

    fn install_tailnet(&mut self, tailnet: &'static str) {
        self.tailnet = Some(tailnet);
    }

    fn evict_interrupted(&mut self) -> Result<(), HostedShellError> {
        if let Some(refused) = self.refusal.clone() {
            return Err(HostedShellError::Client(refused));
        }
        self.tailnet = None;
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn flapping_attachments_neither_spam_reconnecting_nor_extend_shell_grace() {
    let started = tokio::time::Instant::now();
    let mut terminal = RecordingTerminal::default();
    let mut transport = MockTransport::new(Some("stale-tailnet"), |call| {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        if call == 1 {
            tx.try_send(output_chunk(10)).expect("send initial output");
        }
        // Drop `tx` immediately so every subsequent attachment flaps
        // without producing any new output.
        drop(tx);
        (
            Some("tailnet"),
            Ok((
                EnvironmentSessionAttachment::from_output(rx),
                Via::Tailnet(None),
            )),
        )
    });

    let error = run_session_loop(
        "org",
        "env",
        "sess",
        &mut terminal,
        &mut transport,
        &no_restart,
    )
    .await
    .expect_err("flapping attachments must still expire at SHELL_GRACE");

    assert!(
        error.to_string().contains("10 minutes"),
        "expected SHELL_GRACE expiry, got: {error}"
    );
    assert_eq!(
        terminal.reconnecting_count(),
        1,
        "ShellNotice::Reconnecting must be emitted once, never spammed on flaps"
    );
    assert!(
        started.elapsed() >= SHELL_GRACE
            && started.elapsed() < SHELL_GRACE + Duration::from_secs(5),
        "SHELL_GRACE must not be extended by flapping attachments (elapsed: {:?})",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn interrupted_tailnet_attachment_evicts_stale_handle_before_reattach() {
    let mut terminal = RecordingTerminal::default();
    let mut transport = MockTransport::new(Some("stale-open-handle"), |call| {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        if call == 1 {
            tx.try_send(output_chunk(4)).expect("send");
            drop(tx);
            (
                Some("stale-open-handle"),
                Ok((
                    EnvironmentSessionAttachment::from_output(rx),
                    Via::Tailnet(None),
                )),
            )
        } else {
            tx.try_send(output_chunk(8)).expect("send");
            tx.try_send(ended_status(0)).expect("send exit");
            (
                None,
                Ok((
                    EnvironmentSessionAttachment::from_output(rx),
                    Via::Api {
                        tailnet_unavailable: "timed out".into(),
                    },
                )),
            )
        }
    });

    let exit_code = run_session_loop(
        "org",
        "env",
        "sess",
        &mut terminal,
        &mut transport,
        &no_restart,
    )
    .await
    .expect("reattaches over API and exits cleanly");

    assert_eq!(exit_code, 0);
    assert_eq!(
        transport.seen_on_attach,
        vec![Some("stale-open-handle"), None],
        "stale tailnet handle must be evicted on Pumped::Interrupted before the next attach"
    );
    assert_eq!(terminal.reconnecting_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn coordinator_refusal_on_interrupted_tailnet_ends_shell_without_reconnecting() {
    let mut terminal = RecordingTerminal::default();
    let mut transport = MockTransport::new(Some("refused-handle"), |_call| {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        (
            Some("refused-handle"),
            Ok((
                EnvironmentSessionAttachment::from_output(rx),
                Via::Tailnet(None),
            )),
        )
    });
    transport.refusal = Some(ClientError::new(
        ErrorCode::PermissionDenied,
        "Organization is being deleted",
    ));

    let error = run_session_loop(
        "org",
        "env",
        "sess",
        &mut terminal,
        &mut transport,
        &no_restart,
    )
    .await
    .expect_err("refusal must end the shell immediately");

    assert_eq!(
        error.server_answer().map(ClientError::code),
        Some(ErrorCode::PermissionDenied)
    );
    assert_eq!(transport.calls, 1);
    assert_eq!(terminal.reconnecting_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn attachment_that_advances_output_or_stays_up_starts_a_fresh_reconnect_window() {
    let mut terminal = RecordingTerminal::default();
    let mut transport = MockTransport::new(None, |call| {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        match call {
            // 1: initial connection carries output, then drops.
            1 => {
                tx.try_send(output_chunk(10)).expect("send");
                drop(tx);
            }
            // 2: immediate flap with no new output -> must NOT emit another Reconnecting.
            2 => {
                drop(tx);
            }
            // 3: carries new output -> recovers, so its later drop emits Reconnecting #2.
            3 => {
                tx.try_send(output_chunk(20)).expect("send");
                drop(tx);
            }
            // 4: quiet for RECONNECT_STAYED_UP -> recovers, so its later drop emits Reconnecting #3.
            4 => {
                tokio::spawn(async move {
                    tokio::time::sleep(RECONNECT_STAYED_UP).await;
                    drop(tx);
                });
            }
            // 5: finishes cleanly.
            _ => {
                tx.try_send(ended_status(0)).expect("send");
            }
        }
        (
            None,
            Ok((
                EnvironmentSessionAttachment::from_output(rx),
                Via::Tailnet(None),
            )),
        )
    });

    let exit_code = run_session_loop(
        "org",
        "env",
        "sess",
        &mut terminal,
        &mut transport,
        &no_restart,
    )
    .await
    .expect("recovers and exits");

    assert_eq!(exit_code, 0);
    assert_eq!(
        terminal.reconnecting_count(),
        3,
        "one notice for the first drop (covering the flap), one after output recovery, one after stayed-up recovery"
    );
}
