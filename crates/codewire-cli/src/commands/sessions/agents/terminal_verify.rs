//! Opt-in terminal activity verification for `cw msg --verify[=DURATION]` (#7785).
//!
//! Observes `EnvironmentSessionView.output_end_offset`, `launch_generation`, and
//! running state before the text write, right before `\r`, and across the verify
//! window. Never parses ANSI/TUI output and never retries a write.

use std::future::Future;
use std::time::Duration;

use serde::Serialize;

use super::dispatch::TerminalMessage;
use super::session_running;
use crate::commands::sessions::EnvironmentSessionView;

pub(crate) const MAX_VERIFY_WINDOW: Duration = Duration::from_secs(600);
pub(crate) const VERIFY_POLL_INTERVAL: Duration = Duration::from_millis(150);
const PTY_ENTER_ECHO_MAX_BYTES: u64 = 2;

pub(crate) const DO_NOT_RETRY_WARNING: &str = "input was already written to the terminal; do not blindly retry without inspecting the session first";

/// Observed terminal session activity after submitting input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TerminalActivity {
    Active,
    EchoOnly,
    NoOutput,
    Exited,
}

impl TerminalActivity {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::EchoOnly => "echo_only",
            Self::NoOutput => "no_output",
            Self::Exited => "exited",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionObservation {
    pub(crate) output_end_offset: u64,
    pub(crate) launch_generation: u64,
    pub(crate) running: bool,
}

impl SessionObservation {
    pub(crate) fn from_view(view: &EnvironmentSessionView) -> Self {
        Self {
            output_end_offset: view.output_end_offset,
            launch_generation: view.launch_generation,
            running: session_running(view),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TerminalVerifyOutcome {
    pub(crate) written: bool,
    pub(crate) submitted: bool,
    pub(crate) activity: TerminalActivity,
    pub(crate) output_delta_bytes: u64,
    pub(crate) post_enter_delta_bytes: u64,
    pub(crate) verify_window_ms: u64,
    pub(crate) enter_error: Option<String>,
}

impl TerminalVerifyOutcome {
    pub(crate) const fn is_verified(&self) -> bool {
        self.written && self.submitted && matches!(self.activity, TerminalActivity::Active)
    }
}

/// Parses and validates the `--verify[=DURATION]` flag value.
pub(crate) fn parse_verify_window(raw: &str) -> anyhow::Result<Duration> {
    let trimmed = raw.trim();
    let duration = crate::tailnet_ssh::parse_duration(trimmed)
        .map_err(|err| anyhow::anyhow!("invalid --verify duration {raw:?}: {err}"))?;
    anyhow::ensure!(
        !duration.is_zero(),
        "--verify duration must be greater than zero"
    );
    anyhow::ensure!(
        duration <= MAX_VERIFY_WINDOW,
        "--verify duration must not exceed 10m"
    );
    Ok(duration)
}

/// Writes `message` once in order (text, then optional Enter after `enter_delay`)
/// and observes post-Enter output growth up to `verify_window`.
///
/// Returns `Ok(TerminalVerifyOutcome)` whenever the text write succeeded (even
/// when Enter was unconfirmed or the session remained unverified) so callers
/// always emit `"written": true` and a do-not-retry warning before exiting 1.
/// Returns `Err` only when the initial baseline read or text write itself failed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_terminal_message_with<FW, FutW, FO, FutO>(
    message: TerminalMessage,
    pty: bool,
    enter_delay: Duration,
    verify_window: Duration,
    poll_interval: Duration,
    mut write: FW,
    mut observe: FO,
) -> anyhow::Result<TerminalVerifyOutcome>
where
    FW: FnMut(Vec<u8>) -> FutW,
    FutW: Future<Output = anyhow::Result<()>>,
    FO: FnMut() -> FutO,
    FutO: Future<Output = anyhow::Result<SessionObservation>>,
{
    let window_ms = u64::try_from(verify_window.as_millis()).unwrap_or(u64::MAX);
    let before = observe().await?;

    write(message.text).await?;

    let pre_enter = if let Some(enter) = message.enter {
        tokio::time::sleep(enter_delay).await;
        let pre = observe().await.unwrap_or(before);
        if let Err(err) = write(enter.to_vec()).await {
            let delta = pre
                .output_end_offset
                .saturating_sub(before.output_end_offset);
            let activity = if !pre.running || pre.launch_generation != before.launch_generation {
                TerminalActivity::Exited
            } else if delta > 0 {
                TerminalActivity::EchoOnly
            } else {
                TerminalActivity::NoOutput
            };
            return Ok(TerminalVerifyOutcome {
                written: true,
                submitted: false,
                activity,
                output_delta_bytes: delta,
                post_enter_delta_bytes: 0,
                verify_window_ms: window_ms,
                enter_error: Some(format!("{err:#}")),
            });
        }
        pre
    } else {
        before
    };

    let echo_delta = pre_enter
        .output_end_offset
        .saturating_sub(before.output_end_offset);
    let deadline = tokio::time::Instant::now() + verify_window;
    let mut latest = pre_enter;

    loop {
        if let Ok(current) = observe().await {
            latest = current;
            let total_delta = latest
                .output_end_offset
                .saturating_sub(before.output_end_offset);
            let post_enter_delta = latest
                .output_end_offset
                .saturating_sub(pre_enter.output_end_offset);

            if !latest.running || latest.launch_generation != before.launch_generation {
                return Ok(TerminalVerifyOutcome {
                    written: true,
                    submitted: true,
                    activity: TerminalActivity::Exited,
                    output_delta_bytes: total_delta,
                    post_enter_delta_bytes: post_enter_delta,
                    verify_window_ms: window_ms,
                    enter_error: None,
                });
            }

            let is_active = if pty {
                post_enter_delta > PTY_ENTER_ECHO_MAX_BYTES
            } else {
                post_enter_delta > 0
            };
            if is_active {
                return Ok(TerminalVerifyOutcome {
                    written: true,
                    submitted: true,
                    activity: TerminalActivity::Active,
                    output_delta_bytes: total_delta,
                    post_enter_delta_bytes: post_enter_delta,
                    verify_window_ms: window_ms,
                    enter_error: None,
                });
            }
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let sleep_for = poll_interval.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep_for).await;
    }

    let total_delta = latest
        .output_end_offset
        .saturating_sub(before.output_end_offset);
    let post_enter_delta = latest
        .output_end_offset
        .saturating_sub(pre_enter.output_end_offset);
    let activity = if !latest.running || latest.launch_generation != before.launch_generation {
        TerminalActivity::Exited
    } else if pty && (echo_delta > 0 || post_enter_delta > 0) {
        TerminalActivity::EchoOnly
    } else {
        TerminalActivity::NoOutput
    };

    Ok(TerminalVerifyOutcome {
        written: true,
        submitted: true,
        activity,
        output_delta_bytes: total_delta,
        post_enter_delta_bytes: post_enter_delta,
        verify_window_ms: window_ms,
        enter_error: None,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::*;
    use crate::commands::sessions::agents::dispatch::{
        TERMINAL_ENTER_DELAY, terminal_message_bytes,
    };

    fn obs(offset: u64, generation: u64, running: bool) -> SessionObservation {
        SessionObservation {
            output_end_offset: offset,
            launch_generation: generation,
            running,
        }
    }

    #[test]
    fn parses_verify_window_bounds() {
        assert_eq!(parse_verify_window("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_verify_window("2m").unwrap(), Duration::from_secs(120));
        assert!(parse_verify_window("0s").is_err());
        assert!(parse_verify_window("15m").is_err());
        assert!(parse_verify_window("not-a-duration").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn pty_detects_active_immediately_after_enter_output_grows() {
        let writes = Mutex::new(Vec::new());
        let samples = Mutex::new(VecDeque::from([
            obs(100, 1, true), // before text
            obs(110, 1, true), // pre-enter (echoed 10B text)
            obs(112, 1, true), // first poll: only \r\n echo (+2B)
            obs(160, 1, true), // second poll: agent produced +50B post-enter output
        ]));
        let outcome = verify_terminal_message_with(
            terminal_message_bytes("Rebase PR!", true).unwrap(),
            true,
            TERMINAL_ENTER_DELAY,
            Duration::from_secs(5),
            Duration::from_millis(100),
            |data| {
                writes.lock().unwrap().push(data);
                async { Ok(()) }
            },
            || {
                let next = samples.lock().unwrap().pop_front().unwrap();
                async move { Ok(next) }
            },
        )
        .await
        .unwrap();

        assert!(outcome.is_verified());
        assert_eq!(outcome.activity, TerminalActivity::Active);
        assert_eq!(outcome.output_delta_bytes, 60);
        assert_eq!(outcome.post_enter_delta_bytes, 50);
        assert_eq!(writes.into_inner().unwrap().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn pty_classifies_echo_only_when_only_input_and_crlf_echoed() {
        let samples = Mutex::new(VecDeque::from([
            obs(200, 1, true), // before
            obs(212, 1, true), // pre-enter (+12B text echo)
            obs(214, 1, true), // post-enter (+2B \r\n echo, then flat)
        ]));
        let outcome = verify_terminal_message_with(
            terminal_message_bytes("hello world!", true).unwrap(),
            true,
            TERMINAL_ENTER_DELAY,
            Duration::from_millis(400),
            Duration::from_millis(100),
            |_| async { Ok(()) },
            || {
                let mut q = samples.lock().unwrap();
                let next = if q.len() > 1 {
                    q.pop_front().unwrap()
                } else {
                    *q.front().unwrap()
                };
                async move { Ok(next) }
            },
        )
        .await
        .unwrap();

        assert!(!outcome.is_verified());
        assert!(outcome.written);
        assert!(outcome.submitted);
        assert_eq!(outcome.activity, TerminalActivity::EchoOnly);
        assert_eq!(outcome.output_delta_bytes, 14);
        assert_eq!(outcome.post_enter_delta_bytes, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn pty_classifies_no_output_when_offset_never_moves() {
        let outcome = verify_terminal_message_with(
            terminal_message_bytes("ping", true).unwrap(),
            true,
            TERMINAL_ENTER_DELAY,
            Duration::from_millis(300),
            Duration::from_millis(100),
            |_| async { Ok(()) },
            || async { Ok(obs(50, 1, true)) },
        )
        .await
        .unwrap();

        assert!(!outcome.is_verified());
        assert!(outcome.written);
        assert_eq!(outcome.activity, TerminalActivity::NoOutput);
        assert_eq!(outcome.output_delta_bytes, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn classifies_exited_on_stop_or_launch_generation_change() {
        let samples = Mutex::new(VecDeque::from([
            obs(50, 1, true),
            obs(54, 1, true),
            obs(54, 2, true), // restarted generation!
        ]));
        let outcome = verify_terminal_message_with(
            terminal_message_bytes("ping", true).unwrap(),
            true,
            TERMINAL_ENTER_DELAY,
            Duration::from_secs(5),
            Duration::from_millis(100),
            |_| async { Ok(()) },
            || {
                let next = samples.lock().unwrap().pop_front().unwrap();
                async move { Ok(next) }
            },
        )
        .await
        .unwrap();

        assert!(!outcome.is_verified());
        assert!(outcome.written);
        assert_eq!(outcome.activity, TerminalActivity::Exited);
    }

    #[tokio::test(start_paused = true)]
    async fn enter_failure_marks_written_true_and_submitted_false_without_retrying() {
        let count = Mutex::new(0usize);
        let outcome = verify_terminal_message_with(
            terminal_message_bytes("ping", true).unwrap(),
            true,
            TERMINAL_ENTER_DELAY,
            Duration::from_secs(5),
            Duration::from_millis(100),
            |_| {
                let mut c = count.lock().unwrap();
                *c += 1;
                let n = *c;
                async move {
                    if n == 2 {
                        anyhow::bail!("broken pipe");
                    }
                    Ok(())
                }
            },
            || async { Ok(obs(10, 1, true)) },
        )
        .await
        .unwrap();

        assert!(!outcome.is_verified());
        assert!(outcome.written);
        assert!(!outcome.submitted);
        assert!(
            outcome
                .enter_error
                .as_deref()
                .unwrap()
                .contains("broken pipe")
        );
        assert_eq!(*count.lock().unwrap(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn non_pty_session_accepts_any_positive_output_growth_as_active() {
        let samples = Mutex::new(VecDeque::from([obs(10, 1, true), obs(11, 1, true)]));
        let outcome = verify_terminal_message_with(
            terminal_message_bytes("ok", false).unwrap(),
            false,
            TERMINAL_ENTER_DELAY,
            Duration::from_secs(5),
            Duration::from_millis(100),
            |_| async { Ok(()) },
            || {
                let next = samples.lock().unwrap().pop_front().unwrap();
                async move { Ok(next) }
            },
        )
        .await
        .unwrap();

        assert!(outcome.is_verified());
        assert_eq!(outcome.activity, TerminalActivity::Active);
        assert_eq!(outcome.output_delta_bytes, 1);
    }
}
