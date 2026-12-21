//! Best-effort Herdr pane metadata and agent lifecycle reporting (#8026).
//!
//! When `cw` runs inside a Herdr pane (`HERDR_ENV=1` and `HERDR_PANE_ID` set),
//! this module complements OSC 7501/7577 with asynchronous, fire-and-forget
//! `herdr pane report-metadata` (`$cw_env`, `$cw_placement`, `$cw_session`) and
//! `herdr pane report-agent` (live state + credential-free resume argv) calls.
//! Failures are ignored silently so OSC 7501 remains the baseline contract.

use std::ffi::OsString;
use std::process::Stdio;
use std::sync::mpsc::{self, SyncSender};

use super::{BridgeState, SessionPlacement, valid_resume_identifier};
use crate::commands::sessions::{ProgramStatusState, ProgramStatusView};

const HERDR_SOURCE: &str = "codewire";
const MAX_TOKEN_CHARS: usize = 128;
const MAX_AGENT_CHARS: usize = 48;
const MAX_MESSAGE_CHARS: usize = 180;
const CHANNEL_CAPACITY: usize = 32;

/// Returns `true` when the environment indicates `cw` is running inside Herdr.
pub(super) fn inside_herdr(var: &dyn Fn(&str) -> Option<OsString>) -> bool {
    if is_truthy_env(var("HERDR_ENV"))
        || is_non_empty(var("HERDR_PANE_ID"))
        || is_non_empty(var("HERDR_SESSION"))
    {
        return true;
    }
    var("TERM_PROGRAM")
        .and_then(|v| v.into_string().ok())
        .is_some_and(|program| program.trim().eq_ignore_ascii_case("herdr"))
}

fn is_non_empty(value: Option<OsString>) -> bool {
    value.is_some_and(|v| !v.is_empty())
}

fn is_truthy_env(value: Option<OsString>) -> bool {
    value.is_some_and(|v| !v.is_empty() && v != "0" && v != "false")
}

/// Target Herdr pane configuration resolved from process environment.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HerdrTarget {
    bin: OsString,
    pane_id: String,
}

impl HerdrTarget {
    fn from_env(is_tty: bool, var: &dyn Fn(&str) -> Option<OsString>) -> Option<Self> {
        if !is_tty || !is_truthy_env(var("HERDR_ENV")) {
            return None;
        }
        let pane_id = var("HERDR_PANE_ID")
            .and_then(|v| v.into_string().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))?;
        let bin = var("HERDR_BIN_PATH")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| OsString::from("herdr"));
        Some(Self { bin, pane_id })
    }
}

enum HerdrSink {
    Background(SyncSender<Vec<String>>),
    #[cfg(test)]
    Buffer(Vec<Vec<String>>),
}

impl HerdrSink {
    fn spawn(bin: OsString) -> Option<Self> {
        let (tx, rx) = mpsc::sync_channel::<Vec<String>>(CHANNEL_CAPACITY);
        let spawned = std::thread::Builder::new()
            .name("cw-herdr-report".into())
            .spawn(move || {
                while let Ok(args) = rx.recv() {
                    // Best-effort enrichment: missing `herdr` binary or a rejected
                    // field must never interrupt the terminal attachment.
                    let _ = crate::process::command(&bin, &[])
                        .args(&args)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            });
        spawned.ok().map(|_| Self::Background(tx))
    }

    fn send(&mut self, args: Vec<String>) {
        match self {
            Self::Background(tx) => {
                // Drop if the bounded channel is saturated so the PTY loop
                // never stalls on a slow or unresponsive host Herdr server.
                let _ = tx.try_send(args);
            }
            #[cfg(test)]
            Self::Buffer(buf) => buf.push(args),
        }
    }
}

/// Herdr pane state reported via `herdr pane report-agent --state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HerdrAgentState {
    Idle,
    Working,
    Blocked,
}

impl HerdrAgentState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Working => "working",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MetadataSnapshot {
    environment: String,
    placement: Option<SessionPlacement>,
    session: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AgentSnapshot {
    agent: String,
    state: HerdrAgentState,
    message: String,
    session_id: String,
    resume_argv: Vec<String>,
}

/// Best-effort reporter that emits `herdr pane report-metadata` and
/// `herdr pane report-agent` calls in sequence order without blocking the PTY.
pub(super) struct HerdrPaneReporter {
    pane_id: String,
    next_seq: u64,
    last_metadata: Option<MetadataSnapshot>,
    last_agent: Option<AgentSnapshot>,
    metadata_reported: bool,
    sink: HerdrSink,
}

impl HerdrPaneReporter {
    pub(super) fn from_env(is_tty: bool, var: &dyn Fn(&str) -> Option<OsString>) -> Option<Self> {
        let target = HerdrTarget::from_env(is_tty, var)?;
        let sink = HerdrSink::spawn(target.bin)?;
        Some(Self {
            pane_id: target.pane_id,
            next_seq: 1,
            last_metadata: None,
            last_agent: None,
            metadata_reported: false,
            sink,
        })
    }

    #[cfg(test)]
    pub(super) fn for_test(pane_id: &str) -> Self {
        Self {
            pane_id: pane_id.to_owned(),
            next_seq: 1,
            last_metadata: None,
            last_agent: None,
            metadata_reported: false,
            sink: HerdrSink::Buffer(Vec::new()),
        }
    }

    #[cfg(test)]
    pub(super) fn take_commands(&mut self) -> Vec<Vec<String>> {
        match &mut self.sink {
            HerdrSink::Buffer(buf) => std::mem::take(buf),
            HerdrSink::Background(_) => Vec::new(),
        }
    }

    /// Reports `$cw_env`, `$cw_placement`, and `$cw_session` sidebar tokens when
    /// changed.
    pub(super) fn report_metadata(
        &mut self,
        environment: &str,
        placement: Option<SessionPlacement>,
        session: &str,
    ) {
        let env_clean = sanitize_text(environment, MAX_TOKEN_CHARS);
        let session_clean = sanitize_text(session, MAX_TOKEN_CHARS);
        if env_clean.is_empty() || session_clean.is_empty() {
            return;
        }
        let snapshot = MetadataSnapshot {
            environment: env_clean,
            placement,
            session: session_clean,
        };
        if self.last_metadata.as_ref() == Some(&snapshot) {
            return;
        }
        let seq = self.take_seq();
        let mut args = vec![
            "pane".to_owned(),
            "report-metadata".to_owned(),
            "--source".to_owned(),
            HERDR_SOURCE.to_owned(),
            "--token".to_owned(),
            format!("cw_env={}", snapshot.environment),
        ];
        if let Some(place) = snapshot.placement {
            args.push("--token".to_owned());
            args.push(format!("cw_placement={}", place.as_token()));
        }
        args.push("--token".to_owned());
        args.push(format!("cw_session={}", snapshot.session));
        args.push("--seq".to_owned());
        args.push(seq.to_string());
        args.push(self.pane_id.clone());

        self.sink.send(args);
        self.last_metadata = Some(snapshot);
        self.metadata_reported = true;
    }

    /// Reports live agent state and credential-free restart-resume argv when
    /// changed.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn report_agent(
        &mut self,
        bridge_state: BridgeState,
        environment: &str,
        placement: Option<SessionPlacement>,
        session_ref: &str,
        session_id: &str,
        command_hint: &str,
        program_status: Option<&ProgramStatusView>,
        fallback_message: &str,
    ) {
        let agent = resolve_agent_label(program_status, command_hint);
        let (state, message) = resolve_agent_state(bridge_state, program_status, fallback_message);
        let session_id_clean = sanitize_text(
            if session_id.is_empty() {
                session_ref
            } else {
                session_id
            },
            MAX_TOKEN_CHARS,
        );
        let resume_argv = match bridge_state {
            BridgeState::Attached | BridgeState::Reconnecting => {
                build_resume_argv(environment, placement, session_ref)
            }
            BridgeState::Done | BridgeState::Failed => Vec::new(),
        };
        let snapshot = AgentSnapshot {
            agent,
            state,
            message,
            session_id: session_id_clean,
            resume_argv,
        };
        if self.last_agent.as_ref() == Some(&snapshot) {
            return;
        }
        let seq = self.take_seq();
        let mut args = vec![
            "pane".to_owned(),
            "report-agent".to_owned(),
            "--source".to_owned(),
            HERDR_SOURCE.to_owned(),
            "--agent".to_owned(),
            snapshot.agent.clone(),
            "--state".to_owned(),
            snapshot.state.as_str().to_owned(),
        ];
        if !snapshot.message.is_empty() {
            args.push("--message".to_owned());
            args.push(snapshot.message.clone());
        }
        if !snapshot.session_id.is_empty() {
            args.push("--agent-session-id".to_owned());
            args.push(snapshot.session_id.clone());
        }
        args.push("--seq".to_owned());
        args.push(seq.to_string());
        args.push(self.pane_id.clone());
        if !snapshot.resume_argv.is_empty() {
            args.push("--".to_owned());
            args.extend(snapshot.resume_argv.iter().cloned());
        }

        self.sink.send(args);
        self.last_agent = Some(snapshot);
    }

    /// Clears reported `$cw_*` metadata tokens when the attachment ends.
    pub(super) fn clear_metadata(&mut self) {
        if !self.metadata_reported {
            return;
        }
        let seq = self.take_seq();
        let args = vec![
            "pane".to_owned(),
            "report-metadata".to_owned(),
            "--source".to_owned(),
            HERDR_SOURCE.to_owned(),
            "--clear-token".to_owned(),
            "cw_env".to_owned(),
            "--clear-token".to_owned(),
            "cw_placement".to_owned(),
            "--clear-token".to_owned(),
            "cw_session".to_owned(),
            "--seq".to_owned(),
            seq.to_string(),
            self.pane_id.clone(),
        ];
        self.sink.send(args);
        self.metadata_reported = false;
        self.last_metadata = None;
    }

    fn take_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }
}

fn sanitize_text(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn sanitize_agent(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(MAX_AGENT_CHARS)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn resolve_agent_label(program_status: Option<&ProgramStatusView>, command_hint: &str) -> String {
    if let Some(app) = program_status.map(|ps| sanitize_agent(&ps.app))
        && !app.is_empty()
    {
        return app;
    }
    let hint = sanitize_agent(command_hint);
    if !hint.is_empty() {
        return hint;
    }
    "cw".to_owned()
}

fn resolve_agent_state(
    bridge_state: BridgeState,
    program_status: Option<&ProgramStatusView>,
    fallback_message: &str,
) -> (HerdrAgentState, String) {
    match bridge_state {
        BridgeState::Attached => match program_status {
            Some(ps) => {
                let state = match ps.state {
                    ProgramStatusState::Blocked => HerdrAgentState::Blocked,
                    ProgramStatusState::Working => HerdrAgentState::Working,
                    ProgramStatusState::Idle
                    | ProgramStatusState::Done
                    | ProgramStatusState::Error => HerdrAgentState::Idle,
                };
                let msg = if ps.message.is_empty() {
                    fallback_message
                } else {
                    ps.message.as_str()
                };
                (state, sanitize_text(msg, MAX_MESSAGE_CHARS))
            }
            None => (
                HerdrAgentState::Idle,
                sanitize_text(fallback_message, MAX_MESSAGE_CHARS),
            ),
        },
        BridgeState::Reconnecting => {
            let detail = if fallback_message.is_empty() {
                "reconnecting"
            } else {
                fallback_message
            };
            (
                HerdrAgentState::Working,
                sanitize_text(detail, MAX_MESSAGE_CHARS),
            )
        }
        BridgeState::Done | BridgeState::Failed => (
            HerdrAgentState::Idle,
            sanitize_text(fallback_message, MAX_MESSAGE_CHARS),
        ),
    }
}

/// Builds a credential-free `cw attach` resume command for Herdr session
/// restore (`session.resume_agents_on_restore`).
fn build_resume_argv(
    environment: &str,
    placement: Option<SessionPlacement>,
    session_ref: &str,
) -> Vec<String> {
    if !valid_resume_identifier(environment) || !valid_resume_identifier(session_ref) {
        return Vec::new();
    }
    let mut argv = vec!["cw".to_owned()];
    if let Some(flag) = placement.and_then(SessionPlacement::cli_flag) {
        argv.push(flag.to_owned());
    }
    argv.extend([
        "attach".to_owned(),
        environment.to_owned(),
        "--session".to_owned(),
        session_ref.to_owned(),
        "--view".to_owned(),
        "screen".to_owned(),
    ]);
    argv
}
