//! Managed agent conversations on trusted hosts and native Linux guests.
//! A macOS host controls its local VMs' Linux guests with the same host-side
//! code; the guest driver, guardian and control helper run only in the guest.
//!
//! `cw run --agent` launches `cw _agent-driver` as an ordinary durable session.
//! The driver owns the installed native agent's stdio protocol. The CLI reaches
//! it only through owner-private message records plus acknowledged session input
//! that names a record; the retained transcript is never parsed as protocol.
//! Records hold no credentials, and the native agent keeps its ordinary login
//! and HOME. Ambiguous delivery is recorded as unknown and never replayed.
use super::*;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead as _, Read as _};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWriteExt as _};

mod activity_lines;
mod attachments;
mod dispatch;
mod guest_custody;
#[cfg(target_os = "linux")]
mod guest_peer;
#[cfg(target_os = "linux")]
pub(super) mod host_control;
#[cfg(target_os = "linux")]
mod native;
mod native_host;
mod noel;
mod pause;
/// Used by the Linux-only member controls.
#[cfg(target_os = "linux")]
pub(crate) use dispatch::terminal_message_bytes;
pub(crate) use dispatch::{handle_inbox_command, handle_message_command};
#[cfg(target_os = "linux")]
mod platform_control;
pub(crate) mod platform_host;
mod stream_events;
mod turn_failure;
mod turn_heartbeat;
use activity_lines::{claude_activity, codex_activity, codex_turn_outcome};
#[cfg(target_os = "linux")]
pub(crate) use guest_peer::{AgentPeerArgs, run_agent_peer};
#[cfg(target_os = "linux")]
pub(crate) use native::{AgentControlArgs, run_agent_control};
#[cfg(target_os = "linux")]
pub(crate) use pause::resume_paused;
#[cfg(target_os = "linux")]
pub(crate) use platform_control::run_platform_agent_control;
#[cfg(target_os = "linux")]
pub(crate) use platform_control::{run_platform_agent_driver, run_platform_agent_peer};

const GUEST_AGENT_PROTOCOL_VERSION: u32 = 1;

/// The guest owns only its local journals and provider subprocesses. It never
/// receives a host registry, supervisor connection or daemon credential.
#[derive(Clone)]
enum DriverEnvironment {
    Host(HostEnvironment),
    Guest { id: String, root: PathBuf },
}

trait AgentStore {
    fn root(&self) -> PathBuf;
    fn id(&self) -> &str;
}

impl AgentStore for HostEnvironment {
    fn root(&self) -> PathBuf {
        HostEnvironment::root(self)
    }

    fn id(&self) -> &str {
        &self.id
    }
}

impl AgentStore for DriverEnvironment {
    fn root(&self) -> PathBuf {
        match self {
            Self::Host(environment) => environment.root(),
            Self::Guest { root, .. } => root.clone(),
        }
    }

    fn id(&self) -> &str {
        match self {
            Self::Host(environment) => &environment.id,
            Self::Guest { id, .. } => id,
        }
    }
}

impl DriverEnvironment {
    fn host(&self) -> Option<&HostEnvironment> {
        match self {
            Self::Host(environment) => Some(environment),
            Self::Guest { .. } => None,
        }
    }

    /// A Sandbox placement, a local VM or a hosted Sandbox, rather than a
    /// trusted host.
    fn sandbox(&self) -> bool {
        matches!(self, Self::Guest { .. })
    }
}

/// What a managed agent may do on each placement, as its state reports it.
fn agent_policy(sandbox: bool, agent: AgentKind) -> &'static str {
    match (sandbox, agent) {
        (false, AgentKind::Codex) => CODEX_POLICY,
        (false, AgentKind::Claude) => CLAUDE_POLICY,
        (false, AgentKind::Agy) => AGY_POLICY,
        (false, AgentKind::Pi) => PI_POLICY,
        (true, AgentKind::Codex) => CODEX_SANDBOX_POLICY,
        (true, AgentKind::Claude) => CLAUDE_SANDBOX_POLICY,
        (true, AgentKind::Agy) => AGY_SANDBOX_POLICY,
        (true, AgentKind::Pi) => PI_SANDBOX_POLICY,
        (false, AgentKind::Noel) => NOEL_POLICY,
        // No launch path admits noel in a Sandbox.
        (true, AgentKind::Noel) => NOEL_HOST_ONLY,
    }
}

const DRIVER_COMMAND: &str = "_agent-driver";
const HOST_DATA_DIR_ENV: &str = "CW_HOST_DATA_DIR";
const MAX_TEXT_BYTES: usize = 64 * 1024;
const MAX_RESULT_BYTES: usize = 1024 * 1024;
const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_NATIVE_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONTROL_LINE_BYTES: usize = 4 * 1024;
const MAX_STDERR_LINE_BYTES: usize = 4 * 1024;
const MAX_STDERR_TOTAL_BYTES: usize = 1024 * 1024;
const MAX_MESSAGES_SCANNED: usize = 10_000;
const MAX_DRIVERS_SCANNED: usize = 10_000;
const MAX_TOKEN_BYTES: usize = 128;
const INBOX_LIMIT: usize = 100;
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);
const BINDING_TIMEOUT: Duration = Duration::from_secs(30);
const RUN_WAIT_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const NATIVE_RPC_TIMEOUT: Duration = Duration::from_secs(120);
const NATIVE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const SESSION_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const ADOPT_SCAN_INTERVAL: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_GRACE: Duration = Duration::from_secs(5);
/// Codex's own default: what Codex 0.160 and 0.163 choose when no model is
/// named, and their catalog marks it available through the API, so a ChatGPT
/// sign-in and an API key get the same model. A project that restricts its
/// models can still refuse it; that turn fails with a repair (#2982).
pub(crate) const CODEX_DEFAULT_MODEL: &str = "gpt-6.1-sol";
/// Every managed Codex launch sends an effort, `medium` unless `--effort`
/// names another: the level every reasoning model Codex runs accepts. It is
/// never `max` unless asked (#2982).
pub(crate) const CODEX_DEFAULT_EFFORT: &str = "medium";
pub(crate) const CLAUDE_DEFAULT_MODEL: &str = "claude-opus-5-5";
pub(crate) const AGY_DEFAULT_MODEL: &str = "gemini-4-neon-high";
pub(crate) const PI_DEFAULT_MODEL: &str = "claude-opus-5-5";
const CODEX_POLICY: &str = "trusted host execution: Codex app-server danger-full-access and approvalPolicy never; native approval requests are declined";
const CLAUDE_POLICY: &str = "trusted host execution: installed Claude CLI with the user's ordinary settings, MCP configuration and permission rules; no permission mode is passed, so the user's own default mode decides which tools run";
const AGY_POLICY: &str = "trusted host execution: installed Antigravity CLI (agy) with the user's ordinary settings, MCP configuration and permission rules";
const PI_POLICY: &str = "trusted host execution: Pi Durable harness (codewire-pi-durable) with SQLite conversation journal and configured provider credentials";
const CODEX_SANDBOX_POLICY: &str = "Sandbox execution: Codex app-server danger-full-access and approvalPolicy never, through the environment's selected typed provider projection; provider material remains outside the Sandbox";
const CLAUDE_SANDBOX_POLICY: &str = "Sandbox execution: installed Claude CLI in bypass permissions mode (--permission-mode bypassPermissions), as `claude` runs for the user in this Sandbox, with the user's and the repository's Claude settings, MCP configuration and permission rules; by default it uses the selected credential through the broker, and those settings or the declared environment can choose another provider or credential; no Codewire-held credential material enters the Sandbox either way";
const AGY_SANDBOX_POLICY: &str = "Sandbox execution: installed Antigravity CLI (agy) with --dangerously-skip-permissions through the environment's front-door intercepted Antigravity sign-in or Gemini API-key route; no Codewire-held credential material enters the Sandbox";
const PI_SANDBOX_POLICY: &str = "Sandbox execution: Pi Durable harness (codewire-pi-durable) with SQLite conversation journal through the environment's projected provider routes; no Codewire-held credential material enters the Sandbox";
/// Managed Claude's permission mode on a Sandbox placement, a local VM or a
/// hosted Sandbox: bypass permissions, the same default `claude` typed there
/// gets (#5813; CLI-ORCHESTRATION.md), so a headless turn runs every tool with
/// no person to answer a prompt. The argument outranks the user's own
/// `permissions.defaultMode`; an administrator's managed
/// `permissions.disableBypassPermissionsMode` still turns bypass off, and
/// Claude Code then starts in its default mode. A trusted host passes no
/// mode: there the user's own rules decide, on their own machine.
const CLAUDE_SANDBOX_PERMISSION_MODE: [&str; 2] = ["--permission-mode", "bypassPermissions"];
const NOEL_POLICY: &str = "trusted host execution: installed noel with the user's ordinary noel settings, login and project trust; its tools run without approval prompts, and extension dialogs are declined";
const NOEL_HOST_ONLY: &str = "noel managed conversations are qualified only on trusted Linux hosts (`cw --local create --type host`)";
const NOT_QUALIFIED: &str = "managed agent conversations are qualified only on trusted host environments (`cw --local create --type host`); sandbox and platform placements are not qualified yet";

// ---------------------------------------------------------------------------
// Durable records
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum AgentKind {
    Codex,
    Claude,
    Noel,
    Agy,
    Pi,
}

impl AgentKind {
    /// Also the program looked up on PATH: `noel`, never an installed `pi`
    /// (`codewire-pi-durable` is the Pi Durable runner).
    fn name(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Claude => "claude",
            Self::Noel => "noel",
            Self::Agy => "agy",
            Self::Pi => "codewire-pi-durable",
        }
    }

    /// noel has no default: the launch names its `PROVIDER/ID`.
    fn default_model(self) -> Option<&'static str> {
        match self {
            Self::Codex => Some(CODEX_DEFAULT_MODEL),
            Self::Claude => Some(CLAUDE_DEFAULT_MODEL),
            Self::Agy => Some(AGY_DEFAULT_MODEL),
            Self::Pi => Some(PI_DEFAULT_MODEL),
            Self::Noel => None,
        }
    }

    /// Whether an explicit stop or restart interrupts this agent's active run
    /// before the host daemon signals the conversation. Codex, Claude and Agy
    /// keep their stop: the signal ends the run and its outcome is unknown.
    #[cfg(target_os = "linux")]
    fn interrupts_before_stop(self) -> bool {
        matches!(self, Self::Noel)
    }
}

fn agent_effort(agent: AgentKind, requested: Option<&str>) -> anyhow::Result<Option<String>> {
    let effort = match agent {
        AgentKind::Codex => Some(requested.unwrap_or(CODEX_DEFAULT_EFFORT)),
        AgentKind::Claude | AgentKind::Noel | AgentKind::Agy | AgentKind::Pi => requested,
    };
    if let Some(effort) = effort {
        validate_token("effort", effort)?;
        if agent == AgentKind::Claude
            && !matches!(effort, "low" | "medium" | "high" | "xhigh" | "max")
        {
            anyhow::bail!("Claude --effort supports low, medium, high, xhigh or max");
        }
        if agent == AgentKind::Agy && !matches!(effort, "low" | "medium" | "high" | "xhigh" | "max")
        {
            anyhow::bail!("Antigravity --effort supports low, medium, high, xhigh or max");
        }
        if agent == AgentKind::Pi && !matches!(effort, "low" | "medium" | "high" | "xhigh" | "max")
        {
            anyhow::bail!("Pi Durable --effort supports low, medium, high, xhigh or max");
        }
        // noel takes the level as `--thinking`; it has no ultra.
        if agent == AgentKind::Noel
            && !matches!(effort, "low" | "medium" | "high" | "xhigh" | "max")
        {
            anyhow::bail!("noel --effort supports low, medium, high, xhigh or max");
        }
    }
    Ok(effort.map(str::to_owned))
}

/// Launch-time configuration written by the CLI before the driver starts.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentConfig {
    version: u32,
    driver_id: String,
    environment_id: String,
    agent: AgentKind,
    program: PathBuf,
    /// Why an earlier release's local VM conversation ran `program` from PATH
    /// instead of the image's pinned client. Nothing sets it now; a record
    /// that names it still loads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    program_fallback: Option<String>,
    model: String,
    effort: Option<String>,
    working_dir: String,
    name: String,
    parent: Option<ParentLink>,
    initial_message_id: Option<String>,
    created_at: String,
}

impl AgentConfig {
    fn validate(&self, environment_id: &str, driver_id: &str) -> anyhow::Result<()> {
        if self.version != 1 || self.environment_id != environment_id || self.driver_id != driver_id
        {
            anyhow::bail!("managed conversation configuration does not match driver {driver_id}");
        }
        Ok(())
    }
}

/// Canonical parent identity resolved once at launch; never re-resolved by name.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ParentLink {
    session_id: String,
    driver_id: String,
}

/// Written once by the launching CLI after the daemon returns the session ID.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentBinding {
    driver_id: String,
    session_id: String,
    bound_at: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum DriverPhase {
    Starting,
    Idle,
    Busy,
    Stopped,
    Failed,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentCapabilities {
    steer: bool,
    interrupt: bool,
    /// noel only: a run a crash interrupted is resumed. Absent when false,
    /// so other agents' state keeps its bytes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    resume: bool,
    note: String,
}

/// Written only by the driver that holds `driver.lock`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DriverState {
    version: u32,
    driver_id: String,
    agent: AgentKind,
    phase: DriverPhase,
    native_thread_id: Option<String>,
    native_thread_established: bool,
    current_turn_id: Option<String>,
    active_message_id: Option<String>,
    queued: usize,
    capabilities: AgentCapabilities,
    policy: String,
    last_error: Option<String>,
    started_at: String,
    updated_at: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum MessageAction {
    Prompt,
    Message,
    Steer,
    Interrupt,
    Notification,
    Continue,
    CancelQueued,
    Fork,
}

impl MessageAction {
    fn name(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::Message => "message",
            Self::Steer => "steer",
            Self::Interrupt => "interrupt",
            Self::Notification => "notification",
            Self::Continue => "continue",
            Self::CancelQueued => "cancel_queued",
            Self::Fork => "fork",
        }
    }

    fn starts_turn(self) -> bool {
        matches!(self, Self::Prompt | Self::Message | Self::Notification)
    }
}

/// `accepted` is persisted by the driver before queueing and `running` before
/// any provider write, so `accepted` proves the message was never issued.
/// `paused` (noel only) is a running message whose environment was taken
/// down: it is not terminal, and the conversation's next start resumes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum MessageState {
    Requested,
    PipeWritten,
    Undelivered,
    Accepted,
    Running,
    Paused,
    Completed,
    Error,
    Interrupted,
    Unknown,
}

impl MessageState {
    fn name(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::PipeWritten => "pipe_written",
            Self::Undelivered => "undelivered",
            Self::Accepted => "accepted",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Error => "error",
            Self::Interrupted => "interrupted",
            Self::Unknown => "unknown",
        }
    }

    /// `paused` ranks with `running`: only [`MessageRecord::pause`] and
    /// [`MessageRecord::resume`] move between the two.
    fn rank(self) -> u8 {
        match self {
            Self::Requested => 0,
            Self::PipeWritten | Self::Undelivered => 1,
            Self::Accepted => 2,
            Self::Running | Self::Paused => 3,
            Self::Completed | Self::Error | Self::Interrupted | Self::Unknown => 4,
        }
    }

    fn is_terminal(self) -> bool {
        self.rank() == 4
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageSource {
    session_id: String,
    driver_id: String,
    message_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum NotificationState {
    Pending,
    Undelivered,
    PipeWritten,
    Unknown,
    Error,
}

/// Sender-side delivery record. The receiver's own record carries acceptance.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ParentNotification {
    message_id: String,
    parent_session_id: String,
    parent_driver_id: String,
    state: NotificationState,
    detail: Option<String>,
    updated_at: String,
}

/// Why a message is paused. Closed: only a takedown of the conversation's
/// whole environment pauses one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum PauseReason {
    EnvironmentStopped,
}

impl PauseReason {
    fn text(self) -> &'static str {
        match self {
            Self::EnvironmentStopped => "environment stopped",
        }
    }
}

/// A message's latest pause. It stays on the record after the message
/// resumes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MessagePause {
    reason: PauseReason,
    paused_at: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageRecord {
    version: u32,
    id: String,
    driver_id: String,
    target_session_id: String,
    action: MessageAction,
    text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attachments: Vec<attachments::MessageAttachment>,
    reply_to: Option<String>,
    expected_turn_id: Option<String>,
    expected_active_message_id: Option<String>,
    turn_id: Option<String>,
    state: MessageState,
    created_at: String,
    updated_at: String,
    accepted_at: Option<String>,
    started_at: Option<String>,
    finished_at: Option<String>,
    native_acknowledged: bool,
    /// noel only: how often its run was resumed after a crash, counted
    /// before each resume is sent. Absent while zero, so other records keep
    /// their bytes. A resume after a pause is not a crash and is not counted.
    #[serde(default, skip_serializing_if = "is_zero")]
    native_resumed: u32,
    /// noel only: its latest pause, while paused and after. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pause: Option<MessagePause>,
    /// noel only: how the one pause notice reached the parent's inbox.
    /// `notification` stays the final notice's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pause_notification: Option<ParentNotification>,
    /// Target-owned birth proof for member messages; ordinary records keep
    /// their established wire bytes and do not acquire a guessed generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member_launch_generation: Option<u64>,
    /// Platform original Pod/session generation; never inferred from Host/Mesh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    platform_launch_generation: Option<u64>,
    result: Option<String>,
    result_truncated: bool,
    error: Option<String>,
    usage: Option<Value>,
    source: Option<MessageSource>,
    notification: Option<ParentNotification>,
}

fn is_zero(count: &u32) -> bool {
    *count == 0
}

fn member_message_generation_matches(current: Option<u64>, record: &MessageRecord) -> bool {
    match current {
        Some(generation) => generation > 0 && record.member_launch_generation == Some(generation),
        None => record.member_launch_generation.is_none(),
    }
}
fn managed_message_generation_matches(
    current: (Option<u64>, Option<u64>),
    record: &MessageRecord,
) -> bool {
    member_message_generation_matches(current.0, record)
        && match current.1 {
            Some(generation) => {
                generation > 0 && record.platform_launch_generation == Some(generation)
            }
            None => record.platform_launch_generation.is_none(),
        }
}

impl MessageRecord {
    fn new(driver_id: &str, target_session_id: &str, action: MessageAction, text: String) -> Self {
        let created = now();
        Self {
            version: 1,
            id: uuid::Uuid::new_v4().to_string(),
            driver_id: driver_id.into(),
            target_session_id: target_session_id.into(),
            action,
            text,
            attachments: Vec::new(),
            reply_to: None,
            expected_turn_id: None,
            expected_active_message_id: None,
            turn_id: None,
            state: MessageState::Requested,
            created_at: created.clone(),
            updated_at: created,
            accepted_at: None,
            started_at: None,
            finished_at: None,
            native_acknowledged: false,
            native_resumed: 0,
            pause: None,
            pause_notification: None,
            member_launch_generation: None,
            platform_launch_generation: None,
            result: None,
            result_truncated: false,
            error: None,
            usage: None,
            source: None,
            notification: None,
        }
    }

    /// Monotonic transition; terminal states never change. It never pauses:
    /// see [`Self::pause`].
    fn transition(&mut self, next: MessageState) -> bool {
        if self.state.is_terminal()
            || next == MessageState::Paused
            || next.rank() <= self.state.rank()
        {
            return false;
        }
        let at = now();
        match next {
            MessageState::Accepted => self.accepted_at = Some(at.clone()),
            MessageState::Running => self.started_at = Some(at.clone()),
            state if state.is_terminal() => self.finished_at = Some(at.clone()),
            _ => {}
        }
        self.state = next;
        self.updated_at = at;
        true
    }

    fn fail(&mut self, state: MessageState, error: impl Into<String>) -> bool {
        if self.state.is_terminal() {
            return false;
        }
        self.error = Some(error.into());
        self.transition(state)
    }

    /// A running turn whose environment is taken down: held, not ended, for
    /// the conversation's next start. Only a running turn pauses.
    fn pause(&mut self, reason: PauseReason) -> bool {
        if self.state != MessageState::Running || !self.action.starts_turn() {
            return false;
        }
        let at = now();
        self.state = MessageState::Paused;
        self.pause = Some(MessagePause {
            reason,
            paused_at: at.clone(),
        });
        self.updated_at = at;
        true
    }

    /// The conversation started again and noel continues the paused run.
    fn resume(&mut self) -> bool {
        if self.state != MessageState::Paused {
            return false;
        }
        self.state = MessageState::Running;
        self.updated_at = now();
        true
    }

    /// The driver decides a queued message when it admits it. Only the
    /// provider decides a steer or interrupt, so those wait for its answer.
    fn decided(&self) -> bool {
        self.state.is_terminal()
            || match self.action {
                MessageAction::Steer
                | MessageAction::Interrupt
                | MessageAction::Continue
                | MessageAction::CancelQueued
                | MessageAction::Fork => self.native_acknowledged,
                _ => self.state.rank() >= MessageState::Accepted.rank(),
            }
    }

    fn validate(&self, dir: &Path, id: &str) -> anyhow::Result<()> {
        if self.version != 1
            || self.id != id
            || Some(self.driver_id.as_str()) != dir_driver_id(dir)
            || self.member_launch_generation == Some(0)
            || self.platform_launch_generation == Some(0)
            || (self.member_launch_generation.is_some()
                && self.platform_launch_generation.is_some())
        {
            anyhow::bail!("message record {id} does not belong to this conversation");
        }
        attachments::validate_attachments(&self.attachments)?;
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlLine {
    v: u32,
    op: ControlOp,
    driver_id: String,
    message_id: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum ControlOp {
    Deliver,
    Shutdown,
}

fn control_line(driver_id: &str, message_id: &str) -> anyhow::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(&ControlLine {
        v: 1,
        op: ControlOp::Deliver,
        driver_id: driver_id.into(),
        message_id: message_id.into(),
    })?;
    line.push(b'\n');
    Ok(line)
}

fn shutdown_control_line(driver_id: &str, operation_id: &str) -> anyhow::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(&ControlLine {
        v: 1,
        op: ControlOp::Shutdown,
        driver_id: canonical_uuid(driver_id)?,
        message_id: canonical_uuid(operation_id)?,
    })?;
    line.push(b'\n');
    Ok(line)
}

// ---------------------------------------------------------------------------
// Validation and private storage
// ---------------------------------------------------------------------------

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn euid() -> u32 {
    // SAFETY: geteuid reads the current process identity.
    unsafe { libc::geteuid() }
}

fn log(message: impl std::fmt::Display) {
    eprintln!("{}", driver_line(message));
}

/// A driver line as its session's stderr carries it, never agent output.
fn driver_line(message: impl std::fmt::Display) -> String {
    format!("cw agent driver: {message}")
}

fn canonical_uuid(value: &str) -> anyhow::Result<String> {
    let parsed =
        uuid::Uuid::parse_str(value).with_context(|| format!("the ID {value:?} is not valid"))?;
    let canonical = parsed.hyphenated().to_string();
    if canonical != value {
        anyhow::bail!("the ID {value:?} is not a canonical lowercase UUID");
    }
    Ok(canonical)
}

fn validate_text(text: &str) -> anyhow::Result<()> {
    attachments::validate_message_input(text, &[])
}

fn validate_token(kind: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty()
        || value.len() > MAX_TOKEN_BYTES
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
    {
        anyhow::bail!(
            "the {kind} must be 1-{MAX_TOKEN_BYTES} letters, numbers, '.', '_', ':', '/' or '-'"
        );
    }
    Ok(())
}

fn truncate_utf8(value: &str, max: usize) -> (String, bool) {
    if value.len() <= max {
        return (value.to_owned(), false);
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    (value[..end].to_owned(), true)
}

/// One log line for agent activity: whitespace collapsed, at most
/// [`ACTIVITY_PREVIEW_BYTES`] bytes.
fn preview(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match truncate_utf8(&line, ACTIVITY_PREVIEW_BYTES) {
        (line, false) => line,
        (line, true) => format!("{line}…"),
    }
}

const ACTIVITY_PREVIEW_BYTES: usize = 200;

fn existing_private_dir(path: &Path) -> anyhow::Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("managed conversation state {} is missing", path.display()))?;
    if !meta.is_dir() || meta.uid() != euid() || meta.permissions().mode() & 0o077 != 0 {
        anyhow::bail!(
            "managed conversation state must be an owner-private directory, not a symlink: {}",
            path.display()
        );
    }
    Ok(())
}

fn read_record<T: serde::de::DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != euid() || meta.permissions().mode() & 0o077 != 0 {
        anyhow::bail!(
            "managed conversation record must be an owner-private file: {}",
            path.display()
        );
    }
    if meta.len() > MAX_RECORD_BYTES {
        anyhow::bail!(
            "managed conversation record exceeds {MAX_RECORD_BYTES} bytes: {}",
            path.display()
        );
    }
    let mut data = Vec::new();
    file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_RECORD_BYTES {
        anyhow::bail!(
            "managed conversation record grew beyond {MAX_RECORD_BYTES} bytes: {}",
            path.display()
        );
    }
    serde_json::from_slice(&data).with_context(|| format!("parse {}", path.display()))
}

fn read_optional<T: serde::de::DeserializeOwned>(path: &Path) -> anyhow::Result<Option<T>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(_) => read_record(path).map(Some),
    }
}

/// Short advisory lock for read-modify-write of message records. Never nest.
struct StateLock(fs::File);

impl StateLock {
    fn try_acquire(path: &Path) -> anyhow::Result<Option<Self>> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("open lock {}", path.display()))?;
        let held = file.metadata()?;
        let named = fs::symlink_metadata(path)?;
        if !held.is_file()
            || held.uid() != euid()
            || held.mode() & 0o7777 != 0o600
            || held.nlink() != 1
            || held.dev() != named.dev()
            || held.ino() != named.ino()
            || held.mode() != named.mode()
            || held.uid() != named.uid()
            || held.nlink() != named.nlink()
        {
            anyhow::bail!("managed conversation lock is unsafe");
        }
        // SAFETY: the descriptor remains owned by the returned guard.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(Self(file)));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            Ok(None)
        } else {
            Err(error.into())
        }
    }

    fn acquire(path: &Path) -> anyhow::Result<Self> {
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            if let Some(lock) = Self::try_acquire(path)? {
                return Ok(lock);
            }
            if Instant::now() >= deadline {
                anyhow::bail!(
                    "managed conversation state is locked by another process: {}",
                    path.display()
                );
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        // SAFETY: unlock the descriptor owned by this guard before close.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn agents_root(environment: &impl AgentStore) -> PathBuf {
    environment.root().join("agents")
}

fn dir_driver_id(dir: &Path) -> Option<&str> {
    dir.file_name().and_then(|name| name.to_str())
}

fn driver_dir(environment: &impl AgentStore, driver_id: &str) -> anyhow::Result<PathBuf> {
    let driver_id = canonical_uuid(driver_id)?;
    existing_private_dir(&environment.root())?;
    let root = agents_root(environment);
    existing_private_dir(&root)?;
    let dir = root.join(driver_id);
    existing_private_dir(&dir)?;
    existing_private_dir(&dir.join("messages"))?;
    Ok(dir)
}

fn message_path(dir: &Path, id: &str) -> PathBuf {
    dir.join("messages").join(format!("{id}.json"))
}

fn load_message(dir: &Path, id: &str) -> anyhow::Result<MessageRecord> {
    let id = canonical_uuid(id)?;
    let record: MessageRecord = read_record(&message_path(dir, &id))?;
    record.validate(dir, &id)?;
    Ok(record)
}

/// Creates a record once. Returns false when the ID already exists.
fn create_message(dir: &Path, record: &MessageRecord) -> anyhow::Result<bool> {
    let _lock = StateLock::acquire(&dir.join("messages.lock"))?;
    let path = message_path(dir, &record.id);
    match fs::symlink_metadata(&path) {
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    write_private_json(&path, record)?;
    Ok(true)
}

fn update_message(
    dir: &Path,
    id: &str,
    apply: impl FnOnce(&mut MessageRecord),
) -> anyhow::Result<MessageRecord> {
    let _lock = StateLock::acquire(&dir.join("messages.lock"))?;
    let mut record = load_message(dir, id)?;
    apply(&mut record);
    // Keep records readable even for a native peer's oversized error/usage.
    record.error = record.error.map(|text| truncate_utf8(&text, 128 * 1024).0);
    if record.usage.as_ref().is_some_and(|usage| {
        serde_json::to_vec(usage).map_or(true, |bytes| bytes.len() > 64 * 1024)
    }) {
        record.usage = Some(json!({"truncated": true}));
    }
    if serde_json::to_vec(&record)?.len() as u64 > MAX_RECORD_BYTES
        && let Some(result) = record.result.as_mut()
    {
        let (text, truncated) = truncate_utf8(result, 256 * 1024);
        *result = text;
        record.result_truncated |= truncated;
    }
    anyhow::ensure!(
        serde_json::to_vec(&record)?.len() as u64 <= MAX_RECORD_BYTES,
        "managed message exceeds storage limit"
    );
    write_private_json(&message_path(dir, &record.id), &record)?;
    Ok(record)
}

fn message_ids(dir: &Path) -> anyhow::Result<Vec<String>> {
    let mut ids = Vec::new();
    for (count, entry) in fs::read_dir(dir.join("messages"))?.enumerate() {
        if count >= MAX_MESSAGES_SCANNED {
            anyhow::bail!(
                "managed conversation has more than {MAX_MESSAGES_SCANNED} message records"
            );
        }
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|name| name.strip_suffix(".json")) else {
            continue;
        };
        if let Ok(id) = canonical_uuid(id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

fn list_messages(dir: &Path) -> anyhow::Result<Vec<MessageRecord>> {
    let mut records = message_ids(dir)?
        .iter()
        .map(|id| load_message(dir, id))
        .collect::<anyhow::Result<Vec<_>>>()?;
    records.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(records)
}

/// Recovery keeps only bounded identity/timestamp pairs, not every retained
/// provider result. Full records are read one at a time in the same ordering.
fn ordered_message_ids(dir: &Path) -> anyhow::Result<Vec<String>> {
    let mut order = Vec::new();
    for id in message_ids(dir)? {
        let record = load_message(dir, &id)?;
        anyhow::ensure!(
            record.created_at.len() <= 64,
            "managed record timestamp exceeds bound"
        );
        order.push((record.created_at, id));
    }
    order.sort();
    Ok(order.into_iter().map(|(_, id)| id).collect())
}

/// A record ID derived from what the record is for, so it is made once.
fn derived_id(purpose: &str) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(purpose.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string()
}

/// One deterministic ID per worker message, so a parent is notified once.
fn notification_id(source_message_id: &str) -> String {
    derived_id(&format!(
        "codewire-agent-notification:v1:{source_message_id}"
    ))
}

/// The one notice that a worker message paused, however often it pauses.
fn pause_notification_id(source_message_id: &str) -> String {
    derived_id(&format!(
        "codewire-agent-pause-notification:v1:{source_message_id}"
    ))
}

/// The state people read: a paused message says why.
fn state_label(record: &MessageRecord) -> String {
    match (record.state, &record.pause) {
        (MessageState::Paused, Some(pause)) => format!("paused: {}", pause.reason.text()),
        (state, _) => state.name().to_owned(),
    }
}

/// The interrupt an explicit stop or restart sends before the host daemon
/// signals the conversation: one per active message, so a repeated stop
/// reuses it, and the driver can tell that the stop follows it.
fn stop_interrupt_id(active_message_id: &str) -> String {
    derived_id(&format!(
        "codewire-agent-stop-interrupt:v1:{active_message_id}"
    ))
}

/// What a conversation's native agent is given of the conversation identity
/// names, [`codewire_daemon::env::CONVERSATION_IDENTITY_ENV`].
#[derive(Debug, PartialEq, Eq)]
enum ConversationIdentity {
    /// A conversation on a trusted host that the host user launched gets its
    /// own identity: its children can name it as their parent.
    Own([(&'static str, String); 2]),
    /// A member's conversation on a host, whose results return to its
    /// member, loses any copy it would inherit, so it never names a stale
    /// parent.
    Removed,
    /// A VM or platform placement (#2238) is given none and loses none: its
    /// agent keeps the environment its session was given.
    Unchanged,
}

fn conversation_identity(
    environment: &DriverEnvironment,
    session_id: &str,
    member_custody: bool,
) -> ConversationIdentity {
    let [environment_name, session_name] = codewire_daemon::env::CONVERSATION_IDENTITY_ENV;
    match (environment.host().is_some(), member_custody) {
        (true, false) => ConversationIdentity::Own([
            (environment_name, environment.id().to_owned()),
            (session_name, session_id.to_owned()),
        ]),
        (true, true) => ConversationIdentity::Removed,
        (false, _) => ConversationIdentity::Unchanged,
    }
}

/// Errors raised before any byte could reach the receiver's pipe.
fn send_error_is_definitive(error: &codewire_daemon::client::SessionClientError) -> bool {
    use codewire_daemon::client::SessionClientError as E;
    match error {
        E::InvalidEndpoint
        | E::InvalidCredential
        | E::Connect
        | E::NotReady { .. }
        | E::MissingCapability { .. } => true,
        E::Status(status) => matches!(
            status.code(),
            tonic::Code::InvalidArgument
                | tonic::Code::NotFound
                | tonic::Code::PermissionDenied
                | tonic::Code::Unauthenticated
                | tonic::Code::Unimplemented
        ),
        E::RequestClosed | E::MissingSessionRecord => false,
        #[allow(unreachable_patterns)]
        _ => false,
    }
}

fn apply_delivery_failure(record: &mut MessageRecord, definitive: bool, error: &str) {
    if record.state.rank() >= MessageState::Accepted.rank() {
        return;
    }
    if definitive {
        record.fail(
            MessageState::Error,
            format!("not delivered to the driver: {error}"),
        );
    } else {
        record.fail(
            MessageState::Unknown,
            format!("driver pipe write outcome unknown ({error}); not replayed"),
        );
    }
}

// ---------------------------------------------------------------------------
// CLI surface
// ---------------------------------------------------------------------------

/// Managed drivers own their input; raw send and interactive attach must refuse.
/// A platform managed driver runs in its Sandbox, which is always Linux, so a
/// client on any OS recognises it and stops or restarts it through the
/// platform control path (#2710).
pub(crate) fn is_managed_session(view: &EnvironmentSessionView) -> bool {
    super::managed_session(view)
}

pub(super) async fn stop_native_managed(
    target: &EnvironmentSessionTarget,
    session: &EnvironmentSessionView,
) -> anyhow::Result<EnvironmentSessionView> {
    native_host::stop(target.clone(), session).await
}

pub(super) async fn restart_native_managed(
    target: &EnvironmentSessionTarget,
    session: &EnvironmentSessionView,
) -> anyhow::Result<EnvironmentSessionView> {
    native_host::restart(target.clone(), session).await
}

fn driver_identity(command: &[String]) -> Option<(String, String)> {
    #[cfg(target_os = "linux")]
    if command
        .get(1)
        .is_some_and(|arg| arg == "__platform-agent-driver")
    {
        if command.len() != 6
            || command[0] != "/codewire/bin/cw"
            || command[2] != "--environment"
            || command[4] != "--driver-id"
        {
            return None;
        }
        return Some((
            canonical_uuid(&command[3]).ok()?,
            canonical_uuid(&command[5]).ok()?,
        ));
    }
    let position = command.iter().position(|arg| arg == DRIVER_COMMAND)?;
    let rest = &command[position + 1..];
    let value = |flag: &str| {
        rest.windows(2)
            .find(|pair| pair[0] == flag)
            .map(|pair| pair[1].clone())
    };
    let environment = value("--environment")?;
    let driver = canonical_uuid(&value("--driver-id")?).ok()?;
    Some((environment, driver))
}

fn session_running(view: &EnvironmentSessionView) -> bool {
    view.state.eq_ignore_ascii_case("running")
}

fn session_finished(view: &EnvironmentSessionView) -> bool {
    ["exited", "failed", "stopped", "interrupted"]
        .iter()
        .any(|state| view.state.eq_ignore_ascii_case(state))
}

fn session_label(view: &EnvironmentSessionView) -> String {
    if view.name.is_empty() {
        view.session_id.clone()
    } else {
        format!("{} ({})", view.name, view.session_id)
    }
}

fn host_placement(target: &EnvironmentSessionTarget) -> anyhow::Result<&HostEnvironment> {
    match target {
        EnvironmentSessionTarget::Host { environment, .. } => Ok(environment),
        _ => anyhow::bail!("{NOT_QUALIFIED}"),
    }
}

fn host_target(environment: &HostEnvironment) -> EnvironmentSessionTarget {
    EnvironmentSessionTarget::Host {
        target: environment.current_target(),
        environment: environment.clone(),
    }
}

struct ManagedConversation {
    environment: HostEnvironment,
    session: EnvironmentSessionView,
    dir: PathBuf,
    config: AgentConfig,
}

fn managed_conversation(
    environment: &HostEnvironment,
    session: EnvironmentSessionView,
) -> anyhow::Result<ManagedConversation> {
    if !is_managed_session(&session) {
        anyhow::bail!(
            "session {} is not a managed agent conversation; use `cw send` for raw input",
            session_label(&session)
        );
    }
    let (environment_id, driver_id) = driver_identity(&session.command)
        .context("managed session command has no valid driver identity")?;
    if environment_id != environment.id {
        anyhow::bail!(
            "managed session {} belongs to a different host environment",
            session.session_id
        );
    }
    let dir = driver_dir(environment, &driver_id)?;
    let config: AgentConfig = read_record(&dir.join("config.json"))?;
    config.validate(&environment.id, &driver_id)?;
    let binding: AgentBinding = read_optional(&dir.join("binding.json"))?
        .context("managed conversation has no session binding; its launch did not complete")?;
    if binding.driver_id != driver_id || binding.session_id != session.session_id {
        anyhow::bail!(
            "managed conversation binding does not match session {}",
            session.session_id
        );
    }
    Ok(ManagedConversation {
        environment: environment.clone(),
        session,
        dir,
        config,
    })
}

async fn resolve_managed(
    globals: &Globals,
    environment: Option<&str>,
    session: &str,
) -> anyhow::Result<ManagedConversation> {
    let target = resolve_environment_session_target(globals, environment).await?;
    let host = host_placement(&target)?.clone();
    let view = match select_environment_session(&target, Some(session)).await? {
        SessionSelection::Select(view) => view,
        SessionSelection::Create => anyhow::bail!("session {session:?} not found"),
    };
    managed_conversation(&host, *view)
}

fn ensure_accepting(managed: &ManagedConversation) -> anyhow::Result<()> {
    if !session_running(&managed.session) {
        anyhow::bail!(
            "managed conversation {} is {}; it cannot accept messages",
            session_label(&managed.session),
            managed.session.state
        );
    }
    Ok(())
}

fn find_program(name: &str) -> anyhow::Result<PathBuf> {
    let path = env::var_os("PATH").context("PATH is not set")?;
    for dir in env::split_paths(&path) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(name);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && meta.permissions().mode() & 0o111 != 0
        {
            return Ok(candidate);
        }
    }
    anyhow::bail!(
        "the installed {name} CLI was not found on PATH; install it and sign in with its ordinary login first"
    )
}

async fn resolve_parent_link(
    target: &EnvironmentSessionTarget,
    environment: &HostEnvironment,
    requested: &str,
) -> anyhow::Result<ParentLink> {
    let session_id = resolve_parent_session(target, Some(requested)).await?;
    if session_id.is_empty() {
        anyhow::bail!("parent session {requested:?} not found");
    }
    let view = target.get(&session_id).await?;
    if view.session_id != session_id {
        anyhow::bail!("parent session identity changed during resolution");
    }
    let parent = managed_conversation(environment, view).map_err(|error| {
        anyhow::anyhow!(
            "parent {requested:?} has no semantic receiver for worker results: {error:#}. Launch the parent with `cw run --agent ...` or omit --parent"
        )
    })?;
    if !session_running(&parent.session) {
        anyhow::bail!(
            "parent conversation {} is {}; start it before launching workers",
            session_label(&parent.session),
            parent.session.state
        );
    }
    Ok(ParentLink {
        session_id: parent.session.session_id,
        driver_id: parent.config.driver_id,
    })
}

pub(super) async fn handle_agent_run_command(
    _globals: &Globals,
    target: EnvironmentSessionTarget,
    args: EnvironmentRunArgs,
) -> anyhow::Result<()> {
    if matches!(target, EnvironmentSessionTarget::Platform { .. }) {
        return platform_host::run(target, args).await;
    }
    if matches!(target, EnvironmentSessionTarget::NativeLocal { .. }) {
        return native_host::run(target, args).await;
    }
    let environment = host_placement(&target)?.clone();
    let agent = match args.agent.as_deref() {
        Some("codex") => AgentKind::Codex,
        Some("claude") => AgentKind::Claude,
        Some("agy") => AgentKind::Agy,
        Some("pi") => AgentKind::Pi,
        Some("noel") => AgentKind::Noel,
        Some("kimi") => anyhow::bail!(
            "Kimi managed conversations are not qualified yet: its ACP adapter has not passed Codewire qualification. Use --agent codex or --agent claude"
        ),
        Some(other) => anyhow::bail!("unsupported managed agent {other:?}"),
        None => anyhow::bail!("--agent is required for a managed conversation"),
    };
    if agent == AgentKind::Noel && !cfg!(target_os = "linux") {
        anyhow::bail!("{NOEL_HOST_ONLY}");
    }
    if args.tty {
        anyhow::bail!(
            "managed conversations use a structured protocol without a terminal; omit --tty"
        );
    }
    if !args.command.is_empty() {
        anyhow::bail!("managed conversations launch the selected agent; omit COMMAND");
    }
    let model = match (&args.model, agent.default_model()) {
        (Some(model), _) => model.clone(),
        (None, Some(model)) => model.into(),
        (None, None) => anyhow::bail!(
            "the {} agent needs --model PROVIDER/ID; it has no Codewire default",
            agent.name()
        ),
    };
    validate_token("model", &model)?;
    if agent == AgentKind::Noel && !model.contains('/') {
        anyhow::bail!("noel --model must name PROVIDER/ID, such as faux/echo");
    }
    let effort = agent_effort(agent, args.effort.as_deref())?;
    if let Some(prompt) = &args.prompt {
        validate_text(prompt)?;
    }
    let program = find_program(agent.name())?;
    let name = args.name.clone().unwrap_or_default();
    let working_dir = args
        .workdir
        .clone()
        .unwrap_or_else(|| target.default_working_dir());
    let launch_env = parse_env_overrides(&args.env, &OsEnv)?;
    target.ensure_ready_for_run().await?;
    let parent = match args.parent.as_deref().and_then(trimmed_str) {
        Some(requested) => Some(resolve_parent_link(&target, &environment, requested).await?),
        None => None,
    };

    let launch = HostLaunch {
        driver_id: uuid::Uuid::new_v4().to_string(),
        initial_message_id: args
            .prompt
            .as_ref()
            .map(|_| uuid::Uuid::new_v4().to_string()),
        agent,
        program,
        model: model.clone(),
        effort: effort.clone(),
        name,
        working_dir,
        launch_env,
        parent: parent.clone(),
        prompt: args.prompt.clone(),
    };
    let client = host_session_client(&environment).await?;
    let HostLaunched { session, dir } =
        launch_host_conversation(&client, &environment, launch.clone()).await?;
    let HostLaunch {
        driver_id,
        initial_message_id,
        ..
    } = launch;
    if matches!(args.output, OutputFormat::Text) {
        eprintln!(
            "Launched managed {} conversation {} (driver {driver_id})",
            agent.name(),
            session_label(&session)
        );
    }

    let mut message = None;
    let mut failure = None;
    if let Some(id) = &initial_message_id {
        let accepted = await_acceptance(&dir, id).await?;
        if args.detach || accepted.state.is_terminal() {
            message = Some(accepted);
        } else {
            let (record, end) = wait_for_message(&environment, &dir, id, RUN_WAIT_TIMEOUT).await?;
            failure = wait_failure(&record, &end);
            message = Some(record);
        }
        if failure.is_none()
            && let Some(record) = &message
        {
            failure = message_failure(record);
        }
    }
    match args.output {
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "session": session,
                "driver_id": driver_id,
                "agent": agent.name(),
                "model": model,
                "effort": effort,
                "parent_session_id": parent.as_ref().map(|p| p.session_id.clone()),
                "message": message,
            }))?
        ),
        OutputFormat::Text => match &message {
            Some(record) if args.detach || !record.state.is_terminal() => {
                println!("{}\t{}", record.id, state_label(record));
            }
            Some(record) => print_message_result(record, OutputFormat::Text)?,
            None => println!("{}", session.session_id),
        },
    }
    match failure {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

/// A validated host launch and the ids it is created under: fresh ones from
/// the CLI, or ones a caller derives so that a repeated request finds the
/// conversation it made.
#[derive(Clone)]
struct HostLaunch {
    driver_id: String,
    initial_message_id: Option<String>,
    agent: AgentKind,
    program: PathBuf,
    model: String,
    effort: Option<String>,
    name: String,
    working_dir: String,
    launch_env: BTreeMap<String, String>,
    parent: Option<ParentLink>,
    prompt: Option<String>,
}

/// What a host launch created.
struct HostLaunched {
    session: EnvironmentSessionView,
    dir: PathBuf,
}

/// Creates the driver's directory and config, launches the driver through
/// `client`, records the initial message, and writes the binding the driver
/// waits for before it accepts or delivers anything. It does not wait for the
/// driver to accept the message.
async fn launch_host_conversation(
    client: &codewire_daemon::client::SessionClient,
    environment: &HostEnvironment,
    launch: HostLaunch,
) -> anyhow::Result<HostLaunched> {
    let HostLaunch {
        driver_id,
        initial_message_id,
        agent,
        program,
        model,
        effort,
        name,
        working_dir,
        launch_env,
        parent,
        prompt,
    } = launch;
    let root = agents_root(environment);
    private_directory(&root)?;
    let dir = root.join(&driver_id);
    private_directory(&dir)?;
    private_directory(&dir.join("messages"))?;
    let config = AgentConfig {
        version: 1,
        driver_id: driver_id.clone(),
        environment_id: environment.id.clone(),
        agent,
        program,
        program_fallback: None,
        model,
        effort,
        working_dir: working_dir.clone(),
        name: name.clone(),
        parent: parent.clone(),
        initial_message_id: initial_message_id.clone(),
        created_at: now(),
    };
    write_private_json(&dir.join("config.json"), &config)?;
    let executable = env::current_exe()
        .context("locate the installed cw executable")?
        .into_os_string()
        .into_string()
        .map_err(|_| anyhow::anyhow!("the cw executable path is not UTF-8"))?;
    let command = vec![
        executable,
        DRIVER_COMMAND.into(),
        "--environment".into(),
        environment.id.clone(),
        "--driver-id".into(),
        driver_id.clone(),
        "--registry-root".into(),
        environment
            .root()
            .parent()
            .context("host registry parent")?
            .to_str()
            .context("host registry path is not UTF-8")?
            .into(),
    ];
    let parent_session_id = parent
        .as_ref()
        .map(|p| p.session_id.clone())
        .unwrap_or_default();
    let session = client
        .launch(codewire_daemon_proto::daemon::v1::LaunchSessionRequest {
            command,
            working_dir,
            env: launch_env
                .into_iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect(),
            pty: false,
            term: env::var("TERM").unwrap_or_default(),
            width: 0,
            height: 0,
            name,
            parent_session_id: (!parent_session_id.is_empty()).then_some(parent_session_id),
            end_after_detached_seconds: 0,
        })
        .await
        .map(host_environment_session_view)
        .with_context(|| format!("launch managed {} driver {driver_id}", agent.name()))?;
    if let (Some(id), Some(prompt)) = (initial_message_id, prompt) {
        let mut record = MessageRecord::new(
            &driver_id,
            &session.session_id,
            MessageAction::Prompt,
            prompt,
        );
        record.id = id.clone();
        if !create_message(&dir, &record)? {
            anyhow::bail!("initial message {id} already exists");
        }
    }
    write_private_json(
        &dir.join("binding.json"),
        &AgentBinding {
            driver_id,
            session_id: session.session_id.clone(),
            bound_at: now(),
        },
    )?;
    Ok(HostLaunched { session, dir })
}

/// The record a host message, or a steer of the turn `turn_id` names (else
/// the current one), is delivered as, under `id`.
fn host_message_record(
    managed: &ManagedConversation,
    id: String,
    text: &str,
    reply_to: Option<String>,
    steer: bool,
    turn_id: Option<String>,
) -> anyhow::Result<MessageRecord> {
    let mut record = MessageRecord::new(
        &managed.config.driver_id,
        &managed.session.session_id,
        if steer {
            MessageAction::Steer
        } else {
            MessageAction::Message
        },
        text.to_owned(),
    );
    record.id = id;
    record.reply_to = reply_to;
    if steer {
        let state = read_optional::<DriverState>(&managed.dir.join("state.json"))?
            .context("the managed driver has not reported its capabilities yet")?;
        if !state.capabilities.steer {
            anyhow::bail!(
                "steering is not supported in {} conversations: {}",
                managed.config.agent.name(),
                state.capabilities.note
            );
        }
        record.expected_turn_id = Some(match turn_id {
            Some(turn) => turn,
            None => state
                .current_turn_id
                .clone()
                .context("no active turn to steer; use `cw msg` to queue a message")?,
        });
    }
    Ok(record)
}

pub(crate) async fn handle_agent_interrupt_command(
    globals: &Globals,
    args: SessionSelectorArgs,
) -> anyhow::Result<()> {
    let args = selector_target("interrupt", args)?;
    #[cfg(target_os = "linux")]
    if globals.member.is_some() {
        return super::super::member_control::managed::action(
            globals,
            args,
            codewire_daemon_proto::daemon::v1::HostManagedAction::Interrupt,
        )
        .await;
    }
    let (environment, session) = split_session_target(&args.target)?;
    let target = resolve_environment_session_target(globals, environment).await?;
    dispatch::refuse_terminal_interrupt(&target, session).await?;
    if matches!(target, EnvironmentSessionTarget::Platform { .. }) {
        return platform_host::action(
            target,
            session,
            &args,
            codewire_client::platform_agents::EnvironmentAgentAction::Interrupt,
        )
        .await;
    }
    if matches!(target, EnvironmentSessionTarget::NativeLocal { .. }) {
        return native_host::interrupt(target, session, args.output).await;
    }
    let managed = resolve_managed(globals, environment, session).await?;
    ensure_accepting(&managed)?;
    let state = read_optional::<DriverState>(&managed.dir.join("state.json"))?
        .context("the managed driver has not reported its capabilities yet")?;
    if !state.capabilities.interrupt {
        anyhow::bail!(
            "interrupt is not supported in {} conversations: {}",
            managed.config.agent.name(),
            state.capabilities.note
        );
    }
    let active = state
        .active_message_id
        .clone()
        .context("no active turn to interrupt")?;
    let mut record = MessageRecord::new(
        &managed.config.driver_id,
        &managed.session.session_id,
        MessageAction::Interrupt,
        String::new(),
    );
    record.expected_active_message_id = Some(active);
    record.expected_turn_id = state.current_turn_id.clone();
    let record = deliver_cli_message(&managed, record).await?;
    print_message_summary(&record, args.output)?;
    match message_failure(&record) {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

/// How long `cw info` waits for any one read of an environment's managed
/// conversations, and for all of them together. A slower read makes them
/// unavailable; it never fails or stalls `info` (#2982).
const ATTENTION_READ_TIMEOUT: Duration = Duration::from_secs(3);
const ATTENTION_TOTAL_TIMEOUT: Duration = Duration::from_secs(6);
/// At most this many running managed conversations are read for one `info`.
const ATTENTION_MAX_SESSIONS: usize = 16;

/// One running managed conversation that needs attention: its latest turn
/// failed, or its driver did. The reason is the driver's `last_error`, free
/// of credential material; never a message body.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ManagedAttention {
    pub(crate) session: String,
    pub(crate) session_id: String,
    pub(crate) agent: String,
    /// `turn_failed` while the driver is still serving the conversation,
    /// `driver_failed` once the driver itself stopped on the error.
    pub(crate) state: &'static str,
    pub(crate) reason: String,
    /// The command that shows the conversation's messages.
    pub(crate) inbox_command: String,
}

/// The environment `cw info` shows, as its placement already found it, so
/// reading its conversations resolves nothing by name again.
pub(crate) enum AttentionEnvironment {
    #[cfg(unix)]
    Host(HostEnvironment),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Native(Box<codewire_local_vmm::control::v1::Environment>),
    Platform {
        id: String,
        name: Option<String>,
    },
}

/// What `cw info` shows of an environment's managed conversations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ManagedAttentionReport {
    /// Every running conversation that needs attention; empty when none does.
    Sessions(Vec<ManagedAttention>),
    /// They could not be read in time, and why.
    Unavailable(String),
}

/// The running managed conversations of `environment` that need attention,
/// for `cw info` (#2982). Only call it for a running environment. Each read
/// is bounded by [`ATTENTION_READ_TIMEOUT`] and all of them together by
/// [`ATTENTION_TOTAL_TIMEOUT`]; a failure or timeout is reported as
/// unavailable, never returned as an error.
pub(crate) async fn managed_attention(
    globals: &Globals,
    environment: AttentionEnvironment,
) -> ManagedAttentionReport {
    match tokio::time::timeout(
        ATTENTION_TOTAL_TIMEOUT,
        read_managed_attention(globals, environment),
    )
    .await
    {
        Ok(Ok(sessions)) => ManagedAttentionReport::Sessions(sessions),
        Ok(Err(error)) => {
            ManagedAttentionReport::Unavailable(turn_failure::sanitize(&format!("{error:#}")))
        }
        Err(_) => ManagedAttentionReport::Unavailable(format!(
            "reading them took longer than {} s",
            ATTENTION_TOTAL_TIMEOUT.as_secs()
        )),
    }
}

async fn bounded_read<T>(
    what: &str,
    read: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::time::timeout(ATTENTION_READ_TIMEOUT, read)
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "gave up {what} after {} s",
                ATTENTION_READ_TIMEOUT.as_secs()
            )
        })?
}

async fn read_managed_attention(
    globals: &Globals,
    environment: AttentionEnvironment,
) -> anyhow::Result<Vec<ManagedAttention>> {
    let (target, environment) = match environment {
        #[cfg(unix)]
        AttentionEnvironment::Host(environment) => {
            let name = environment.name.clone();
            let target = EnvironmentSessionTarget::Host {
                target: environment.current_target(),
                environment,
            };
            (target, name)
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        AttentionEnvironment::Native(environment) => {
            let name = environment.name.clone();
            (native_session_target(*environment), name)
        }
        AttentionEnvironment::Platform { id, name } => {
            let label = name.clone().unwrap_or_else(|| id.clone());
            let env = OsEnv;
            let paths = ResolvePaths::from_env(&env)?;
            let current = config::CurrentTargetConfig {
                kind: "env".to_owned(),
                target_ref: id,
                name: label.clone(),
            };
            let target = bounded_read(
                "finding the environment",
                environment_session_target_from_current(globals, &paths, &env, current),
            )
            .await?;
            (target, label)
        }
    };
    let environment = environment.as_str();
    let sessions = bounded_read("listing its sessions", target.list()).await?;
    let mut attention = Vec::new();
    for view in sessions
        .into_iter()
        .filter(|view| is_managed_session(view) && session_running(view))
        .take(ATTENTION_MAX_SESSIONS)
    {
        let state = bounded_read("reading a managed session", driver_state(&target, &view)).await?;
        if let Some(entry) = attention_entry(environment, &view, &state) {
            attention.push(entry);
        }
    }
    Ok(attention)
}

/// The driver state of one managed conversation, as its placement reports it.
async fn driver_state(
    target: &EnvironmentSessionTarget,
    view: &EnvironmentSessionView,
) -> anyhow::Result<Value> {
    match target {
        EnvironmentSessionTarget::Platform { .. } => {
            platform_host::driver_state(target, &view.session_id).await
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        EnvironmentSessionTarget::NativeLocal { .. } => {
            native_host::driver_state(target.clone(), &view.session_id).await
        }
        #[cfg(unix)]
        EnvironmentSessionTarget::Host { environment, .. } => {
            let managed = managed_conversation(environment, view.clone())?;
            let state = read_optional::<DriverState>(&managed.dir.join("state.json"))?;
            Ok(serde_json::to_value(state)?)
        }
    }
}

fn attention_entry(
    environment: &str,
    view: &EnvironmentSessionView,
    state: &Value,
) -> Option<ManagedAttention> {
    let reason = state
        .get("last_error")
        .and_then(Value::as_str)
        .filter(|reason| !reason.trim().is_empty())?;
    let failed = state.get("phase").and_then(Value::as_str) == Some("failed");
    let session = if view.name.is_empty() {
        view.session_id.clone()
    } else {
        view.name.clone()
    };
    Some(ManagedAttention {
        inbox_command: format!("cw inbox {environment} --session {session}"),
        session,
        session_id: view.session_id.clone(),
        agent: state
            .get("agent")
            .and_then(Value::as_str)
            .unwrap_or("agent")
            .to_owned(),
        state: if failed {
            "driver_failed"
        } else {
            "turn_failed"
        },
        // Earlier drivers kept a provider's text as it came; show only what
        // the sanitizer keeps.
        reason: turn_failure::sanitize(reason),
    })
}

/// `cw info`'s attention rows (#2982), one value per row for the caller to
/// label: one per conversation that needs attention, or one saying they could
/// not be read. Nothing when every running conversation is well.
pub(crate) fn managed_attention_rows(report: &ManagedAttentionReport) -> Vec<String> {
    match report {
        ManagedAttentionReport::Sessions(sessions) => {
            sessions.iter().map(format_managed_attention).collect()
        }
        ManagedAttentionReport::Unavailable(reason) => {
            vec![format!("agents: unavailable ({reason})")]
        }
    }
}

/// `cw info`'s additive JSON (#2982): the conversations that need attention,
/// only when there are any, so an environment without them keeps its shape.
pub(crate) fn managed_attention_json(report: &ManagedAttentionReport) -> Option<Value> {
    match report {
        ManagedAttentionReport::Sessions(sessions) if !sessions.is_empty() => {
            serde_json::to_value(sessions).ok()
        }
        _ => None,
    }
}

/// One neutral row: the conversation, why it needs attention with its
/// repair, and where its messages are.
fn format_managed_attention(entry: &ManagedAttention) -> String {
    let what = match entry.state {
        "driver_failed" => "driver failed",
        _ => "last turn failed",
    };
    format!(
        "{} ({}) {what}: {}. See `{}`",
        entry.session,
        entry.agent,
        entry.reason.trim_end_matches('.'),
        entry.inbox_command
    )
}

/// Waits for a managed message's terminal result. Timeout is never success.
pub(crate) async fn wait_agent_message(
    globals: &Globals,
    message_id: &str,
    timeout: Duration,
    output: OutputFormat,
) -> anyhow::Result<()> {
    let message_id = canonical_uuid(message_id).map_err(|_| not_a_managed_message(message_id))?;
    if platform_host::wait(globals, &message_id, timeout, output).await? {
        return Ok(());
    }
    if native_host::wait(globals, &message_id, timeout, output).await? {
        return Ok(());
    }
    let Some((environment, dir)) = find_message(&message_id)? else {
        if native_host::recover_and_wait(globals, &message_id, timeout, output).await? {
            return Ok(());
        }
        return Err(not_a_managed_message(&message_id));
    };
    let (record, end) = wait_for_message(&environment, &dir, &message_id, timeout).await?;
    print_message_result(&record, output)?;
    match wait_failure(&record, &end).or_else(|| message_failure(&record)) {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

/// `wait --message` waits only for a managed message. A terminal write has
/// no message ID and no outcome cw can observe, so it is refused, not waited.
fn not_a_managed_message(message_id: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "managed message {message_id:?} not found. Only a message `cw msg` sends to a managed agent conversation has an ID to wait for; text sent to a terminal session has none and no outcome to wait for. Read that session with `cw logs ENV --session SESSION`"
    )
}

/// Delivers a host message the way the CLI reports it: written to the
/// driver, then waited for until the driver accepts or refuses it.
async fn deliver_cli_message(
    managed: &ManagedConversation,
    record: MessageRecord,
) -> anyhow::Result<MessageRecord> {
    let client = host_session_client(&managed.environment).await?;
    let id = record.id.clone();
    match write_host_message(&client, &managed.dir, &record).await? {
        Delivery::Written => await_acceptance(&managed.dir, &id).await,
        Delivery::Failed(record) => Err(message_failure(&record).unwrap_or_else(|| {
            anyhow::anyhow!(
                "message {id} is {}: {}",
                record.state.name(),
                record.error.as_deref().unwrap_or("delivery failed")
            )
        })),
    }
}

/// How far a host message got toward its driver.
enum Delivery {
    /// Its control line reached the driver's pipe, or the driver accepted it
    /// although the write reported a failure: the driver decides it.
    Written,
    /// The write failed and the message ended: `error` when the driver cannot
    /// have read it, `unknown` when it may have. It is never sent again.
    Failed(Box<MessageRecord>),
}

/// Records the message once and writes its control line to the driver. It
/// does not wait for the driver: a driver blocked in its agent can take
/// longer to accept a message than any caller should wait.
async fn write_host_message(
    client: &codewire_daemon::client::SessionClient,
    dir: &Path,
    record: &MessageRecord,
) -> anyhow::Result<Delivery> {
    if !create_message(dir, record)? {
        anyhow::bail!("message ID {} already exists", record.id);
    }
    let id = &record.id;
    let line = control_line(&record.driver_id, id)?;
    if let Err(error) = client.send_input(&record.target_session_id, line).await {
        let definitive = send_error_is_definitive(&error);
        let record = update_message(dir, id, |r| {
            // The receiver's durable acceptance wins over a lost pipe ACK.
            apply_delivery_failure(r, definitive, &error.to_string());
        })?;
        let ended = message_failure(&record).is_some()
            || record.state.rank() < MessageState::Accepted.rank();
        return Ok(if ended {
            Delivery::Failed(Box::new(record))
        } else {
            Delivery::Written
        });
    }
    update_message(dir, id, |r| {
        r.transition(MessageState::PipeWritten);
    })?;
    Ok(Delivery::Written)
}

async fn await_acceptance(dir: &Path, id: &str) -> anyhow::Result<MessageRecord> {
    let deadline = Instant::now() + ACCEPT_TIMEOUT;
    loop {
        let record = load_message(dir, id)?;
        if record.decided() {
            return Ok(record);
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "message {id} is {} and was not decided within {}s; it is not replayed automatically. Inspect it with `cw inbox` or `cw wait --message {id}`",
                state_label(&record),
                ACCEPT_TIMEOUT.as_secs()
            );
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

enum WaitEnd {
    Terminal,
    TimedOut,
    SessionEnded(String),
    /// The message can never end: its records or its conversation's
    /// session are gone.
    Gone(&'static str),
}

/// Whether the host daemon has no such session.
fn session_missing(error: &anyhow::Error) -> bool {
    use codewire_daemon::client::SessionClientError as E;
    error.downcast_ref::<E>().is_some_and(
        |error| matches!(error, E::Status(status) if status.code() == tonic::Code::NotFound),
    )
}

/// Waits until the message ends. A paused message has not ended: the wait
/// goes on through the pause and says so once per pause.
async fn wait_for_message(
    environment: &HostEnvironment,
    dir: &Path,
    id: &str,
    timeout: Duration,
) -> anyhow::Result<(MessageRecord, WaitEnd)> {
    let deadline = Instant::now() + timeout;
    let mut next_session_check = Instant::now();
    let mut announced = None;
    let mut last = None;
    loop {
        let record = match (load_message(dir, id), last.take()) {
            (Ok(record), _) => record,
            // Removing the environment removes its records.
            (Err(_), Some(record))
                if fs::symlink_metadata(message_path(dir, id))
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok((record, WaitEnd::Gone("its environment was removed")));
            }
            (Err(error), _) => return Err(error),
        };
        if record.state.is_terminal() {
            return Ok((record, WaitEnd::Terminal));
        }
        if record.state == MessageState::Paused {
            let pause = record.pause.as_ref().map(|pause| pause.paused_at.clone());
            if pause != announced {
                eprintln!(
                    "message {id} {}; waiting for its conversation to start again",
                    state_label(&record)
                );
                announced = pause;
            }
        }
        let current = Instant::now();
        if current >= deadline {
            return Ok((record, WaitEnd::TimedOut));
        }
        // A stopped environment has no daemon to ask, and asking one that is
        // being stopped or removed would wait on its lifecycle lock.
        if current >= next_session_check
            && host_environment_at(&environment.root())
                .is_ok_and(|current| current.state == "running")
        {
            next_session_check = current + SESSION_CHECK_INTERVAL;
            match host_target(environment)
                .get(&record.target_session_id)
                .await
            {
                Ok(session) if session_finished(&session) => {
                    // Reread so a final driver write is not misreported. A
                    // paused message's session stays stopped until the
                    // conversation starts again.
                    let record = load_message(dir, id)?;
                    if record.state.is_terminal() {
                        return Ok((record, WaitEnd::Terminal));
                    }
                    if record.state != MessageState::Paused {
                        return Ok((record, WaitEnd::SessionEnded(session.state)));
                    }
                }
                Err(error) if record.state == MessageState::Paused && session_missing(&error) => {
                    return Ok((
                        record,
                        WaitEnd::Gone("its conversation's session no longer exists"),
                    ));
                }
                _ => {}
            }
        }
        last = Some(record);
        tokio::time::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(current))).await;
    }
}

fn wait_failure(record: &MessageRecord, end: &WaitEnd) -> Option<anyhow::Error> {
    match end {
        WaitEnd::Terminal => None,
        WaitEnd::TimedOut => Some(anyhow::anyhow!(
            "timed out waiting for message {}; it is still {} and its outcome is unknown, not success",
            record.id,
            state_label(record)
        )),
        WaitEnd::SessionEnded(state) => Some(anyhow::anyhow!(
            "the managed conversation session is {state}; message {} remains {} and its outcome is unknown until the conversation restarts",
            record.id,
            state_label(record)
        )),
        WaitEnd::Gone(why) => Some(anyhow::anyhow!(
            "message {} is {}, but {why}; its outcome is unknown",
            record.id,
            state_label(record)
        )),
    }
}

fn message_failure(record: &MessageRecord) -> Option<anyhow::Error> {
    let detail = record.error.as_deref().unwrap_or("no detail");
    match record.state {
        MessageState::Error => Some(anyhow::anyhow!("message {} failed: {detail}", record.id)),
        MessageState::Unknown => Some(anyhow::anyhow!(
            "message {} outcome is unknown: {detail}",
            record.id
        )),
        MessageState::Interrupted => Some(anyhow::anyhow!("message {} was interrupted", record.id)),
        _ => None,
    }
}

fn find_message(message_id: &str) -> anyhow::Result<Option<(HostEnvironment, PathBuf)>> {
    for environment in host_environments()? {
        let root = agents_root(&environment);
        let entries = match fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        existing_private_dir(&root)?;
        let mut found = None;
        for (count, entry) in entries.enumerate() {
            if count >= MAX_DRIVERS_SCANNED {
                anyhow::bail!(
                    "host environment {} has more than {MAX_DRIVERS_SCANNED} managed conversations",
                    environment.name
                );
            }
            let entry = entry?;
            let name = entry.file_name();
            let Some(driver_id) = name.to_str() else {
                continue;
            };
            if canonical_uuid(driver_id).is_err() {
                continue;
            }
            if fs::symlink_metadata(message_path(&entry.path(), message_id)).is_ok() {
                found = Some(driver_id.to_owned());
                break;
            }
        }
        if let Some(driver_id) = found {
            let dir = driver_dir(&environment, &driver_id)?;
            return Ok(Some((environment, dir)));
        }
    }
    Ok(None)
}

fn receiver_state(
    environment: &impl AgentStore,
    notification: &ParentNotification,
) -> Option<MessageState> {
    let dir = driver_dir(environment, &notification.parent_driver_id).ok()?;
    load_message(&dir, &notification.message_id)
        .ok()
        .map(|record| record.state)
}

fn message_view(environment: &impl AgentStore, record: &MessageRecord) -> Value {
    let mut value = serde_json::to_value(record).unwrap_or(Value::Null);
    if let Some(notification) = &record.notification {
        value["notification_receiver_state"] =
            json!(receiver_state(environment, notification).map(MessageState::name));
    }
    value
}

fn print_message_summary(record: &MessageRecord, output: OutputFormat) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(record)?),
        OutputFormat::Text => {
            println!("{}\t{}", record.id, state_label(record));
            if let Some(error) = &record.error {
                eprintln!("{error}");
            }
        }
    }
    Ok(())
}

fn print_message_result(record: &MessageRecord, output: OutputFormat) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(record)?),
        OutputFormat::Text => {
            match (&record.state, &record.result) {
                (MessageState::Completed, Some(result)) => println!("{result}"),
                _ => println!("{}\t{}", record.id, state_label(record)),
            }
            if record.result_truncated {
                eprintln!("(result truncated to {MAX_RESULT_BYTES} bytes)");
            }
            if let Some(error) = &record.error {
                eprintln!("{error}");
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Driver process
// ---------------------------------------------------------------------------

#[derive(Debug, clap::Args)]
pub(crate) struct AgentDriverArgs {
    #[arg(long, help = "Host environment ID")]
    pub(crate) environment: String,
    #[arg(long, help = "Managed conversation driver ID")]
    pub(crate) driver_id: String,
    #[arg(long)]
    pub(crate) registry_root: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    #[arg(long, conflicts_with = "registry_root")]
    pub(crate) guest_root: Option<PathBuf>,
}

pub(crate) async fn run_agent_driver(args: AgentDriverArgs) -> anyhow::Result<()> {
    run_agent_driver_inner(args, false).await
}
async fn run_agent_driver_inner(args: AgentDriverArgs, platform: bool) -> anyhow::Result<()> {
    // Records created before this process started can only name an earlier pipe.
    let started_at = now();
    let driver_id = canonical_uuid(&args.driver_id)?;
    canonical_uuid(&args.environment)?;
    #[cfg(target_os = "linux")]
    let guest_root = args.guest_root.as_ref();
    #[cfg(not(target_os = "linux"))]
    let guest_root: Option<&PathBuf> = None;
    let environment = match guest_root {
        Some(root) => {
            if !root.is_absolute() {
                anyhow::bail!("guest managed state root must be absolute");
            }
            existing_private_dir(root)?;
            DriverEnvironment::Guest {
                id: args.environment.clone(),
                root: root.clone(),
            }
        }
        None => DriverEnvironment::Host(match &args.registry_root {
            Some(registry) => host_environment_at(&registry.join(&args.environment))?,
            None => host_environment(&args.environment)?
                .context("the host environment for this managed conversation no longer exists")?,
        }),
    };
    if environment.id() != args.environment {
        anyhow::bail!("the agent driver requires the canonical environment ID");
    }
    let dir = driver_dir(&environment, &driver_id)?;
    #[cfg(target_os = "linux")]
    let platform_context = if platform {
        Some(platform_control::DriverContext::admit(
            &environment,
            &driver_id,
        )?)
    } else {
        anyhow::ensure!(
            platform_control::marker(&environment, &driver_id)?.is_none(),
            "platform driver requires its fixed private role"
        );
        None
    };
    #[cfg(not(target_os = "linux"))]
    anyhow::ensure!(!platform, "platform driver is Linux only");
    // Crash fence: one live driver per conversation; released by the kernel on exit.
    let _instance = StateLock::try_acquire(&dir.join("driver.lock"))?
        .context("another driver already owns this managed conversation")?;
    let config: AgentConfig = read_record(&dir.join("config.json"))?;
    config.validate(environment.id(), &driver_id)?;
    let binding = wait_for_binding(&dir, &driver_id).await?;
    let previous = read_optional::<DriverState>(&dir.join("state.json"))?
        .filter(|state| state.driver_id == driver_id && state.agent == config.agent);
    #[cfg(target_os = "linux")]
    if host_control::guardian_required(&environment, &driver_id)? && previous.is_some() {
        let clean = guest_peer::require_clean_previous(
            &dir,
            environment.id(),
            &driver_id,
            &binding.session_id,
        )?;
        // A resumed conversation's custody ended with its earlier Pod, which
        // the control plane proved absent; `adopt` retired its pointer.
        anyhow::ensure!(
            clean.is_some() || (platform && platform_control::resumed(&environment, &driver_id)?),
            "the previous agent's custody record is missing; it is not restarted while its processes may still be running. Stopping and starting the environment ends them, and then it can be restarted"
        );
    }
    let state = DriverState {
        version: 1,
        driver_id: driver_id.clone(),
        agent: config.agent,
        phase: DriverPhase::Starting,
        native_thread_id: previous
            .as_ref()
            .and_then(|state| state.native_thread_id.clone()),
        native_thread_established: previous
            .as_ref()
            .is_some_and(|state| state.native_thread_established),
        current_turn_id: None,
        active_message_id: None,
        queued: 0,
        capabilities: AgentCapabilities {
            steer: false,
            interrupt: false,
            resume: false,
            note: "driver starting".into(),
        },
        policy: agent_policy(environment.sandbox(), config.agent).into(),
        last_error: None,
        started_at: started_at.clone(),
        updated_at: started_at.clone(),
    };
    let mut driver = Driver {
        #[cfg(target_os = "linux")]
        platform: platform_context,
        environment,
        dir,
        config,
        binding,
        state,
        started_at,
        queue: VecDeque::new(),
        active: None,
        pending: HashMap::new(),
        control_pending: HashMap::new(),
        settled: HashSet::new(),
        stopping: false,
        heartbeat: Default::default(),
        noel: noel::Recovery::default(),
        cw: env::current_exe().ok(),
        takedown_marker_wait: pause::TAKEDOWN_MARKER_WAIT,
    };
    driver.run().await
}

async fn wait_for_binding(dir: &Path, driver_id: &str) -> anyhow::Result<AgentBinding> {
    let deadline = Instant::now() + BINDING_TIMEOUT;
    loop {
        if let Some(binding) = read_optional::<AgentBinding>(&dir.join("binding.json"))? {
            if binding.driver_id != driver_id || binding.session_id.is_empty() {
                anyhow::bail!("managed conversation binding does not belong to driver {driver_id}");
            }
            return Ok(binding);
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "the launching CLI did not bind this driver to its session within {}s; refusing to run unbound",
                BINDING_TIMEOUT.as_secs()
            );
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

enum LineRead {
    Line,
    TooLong,
    Eof,
}

/// Reassembles one newline-delimited line from arbitrary read fragments.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
    buf: &mut Vec<u8>,
) -> std::io::Result<LineRead> {
    buf.clear();
    let mut overflow = false;
    loop {
        let (consumed, complete) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                return Ok(if overflow {
                    LineRead::TooLong
                } else if buf.is_empty() {
                    LineRead::Eof
                } else {
                    LineRead::Line
                });
            }
            match available.iter().position(|byte| *byte == b'\n') {
                Some(end) => {
                    if !overflow && buf.len() + end <= max {
                        buf.extend_from_slice(&available[..end]);
                    } else {
                        overflow = true;
                        buf.clear();
                    }
                    (end + 1, true)
                }
                None => {
                    if !overflow && buf.len() + available.len() <= max {
                        buf.extend_from_slice(available);
                    } else {
                        overflow = true;
                        buf.clear();
                    }
                    (available.len(), false)
                }
            }
        };
        reader.consume(consumed);
        if complete {
            if overflow {
                return Ok(LineRead::TooLong);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(LineRead::Line);
        }
    }
}

enum NativeLine {
    Json(Value),
    Invalid(String),
    Closed(Option<String>),
}

async fn read_native_stdout(
    stdout: tokio::process::ChildStdout,
    events: tokio::sync::mpsc::Sender<NativeLine>,
) {
    let mut reader = tokio::io::BufReader::new(stdout);
    let mut buf = Vec::new();
    loop {
        let item = match read_bounded_line(&mut reader, MAX_NATIVE_LINE_BYTES, &mut buf).await {
            Ok(LineRead::Line) => {
                if buf.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                match serde_json::from_slice(&buf) {
                    Ok(value) => NativeLine::Json(value),
                    Err(error) => NativeLine::Invalid(format!(
                        "ignored invalid JSON from the native agent: {error}"
                    )),
                }
            }
            Ok(LineRead::TooLong) => NativeLine::Invalid(format!(
                "ignored a native agent line over {MAX_NATIVE_LINE_BYTES} bytes"
            )),
            Ok(LineRead::Eof) => {
                let _ = events.send(NativeLine::Closed(None)).await;
                return;
            }
            Err(error) => {
                let _ = events
                    .send(NativeLine::Closed(Some(error.to_string())))
                    .await;
                return;
            }
        };
        if events.send(item).await.is_err() {
            return;
        }
    }
}

/// Native stderr is diagnostic only: forwarded, bounded, never parsed.
async fn forward_native_stderr(stderr: tokio::process::ChildStderr, label: &'static str) {
    let mut reader = tokio::io::BufReader::new(stderr);
    let mut buf = Vec::new();
    let mut forwarded = 0usize;
    let mut suppressed = false;
    loop {
        let read = match read_bounded_line(&mut reader, MAX_STDERR_LINE_BYTES, &mut buf).await {
            Ok(LineRead::Eof) | Err(_) => return,
            Ok(read) => read,
        };
        if forwarded >= MAX_STDERR_TOTAL_BYTES {
            if !suppressed {
                suppressed = true;
                eprintln!(
                    "[{label}] further stderr suppressed after {MAX_STDERR_TOTAL_BYTES} bytes"
                );
            }
            continue;
        }
        match read {
            LineRead::TooLong => {
                forwarded += MAX_STDERR_LINE_BYTES;
                eprintln!("[{label}] (stderr line over {MAX_STDERR_LINE_BYTES} bytes omitted)");
            }
            _ => {
                forwarded += buf.len();
                eprintln!("[{label}] {}", String::from_utf8_lossy(&buf));
            }
        }
    }
}

enum ControlInput {
    Line(Vec<u8>),
    Invalid(String),
}

/// Reads driver control lines on a detached thread so a blocked stdin read
/// never delays runtime shutdown.
fn spawn_control_reader() -> tokio::sync::mpsc::Receiver<ControlInput> {
    let (sender, receiver) = tokio::sync::mpsc::channel(64);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        loop {
            let mut buf = Vec::new();
            match (&mut reader)
                .take(MAX_CONTROL_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut buf)
            {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let item = if buf.last() == Some(&b'\n') {
                buf.pop();
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                if buf.len() > MAX_CONTROL_LINE_BYTES {
                    ControlInput::Invalid("ignored an oversized control line".into())
                } else {
                    ControlInput::Line(buf)
                }
            } else if buf.len() > MAX_CONTROL_LINE_BYTES {
                // Discard the remainder of the oversized line.
                loop {
                    let mut rest = Vec::new();
                    match (&mut reader).take(64 * 1024).read_until(b'\n', &mut rest) {
                        Ok(0) | Err(_) => return,
                        Ok(_) if rest.last() == Some(&b'\n') => break,
                        Ok(_) => {}
                    }
                }
                ControlInput::Invalid("ignored an oversized control line".into())
            } else {
                ControlInput::Line(buf)
            };
            if matches!(&item, ControlInput::Line(line) if line.iter().all(u8::is_ascii_whitespace))
            {
                continue;
            }
            if sender.blocking_send(item).is_err() {
                return;
            }
        }
    });
    receiver
}

/// `codex app-server` with the conversation's working directory trusted as a
/// Codex project, in every placement. Codex then loads that project's own
/// `.codex` configuration, hooks and exec policies from the start, as it does
/// once a user trusts a folder. Without it Codex 0.160.0 starts with a warning
/// that they are disabled, then appends the trust to its `config.toml` at the
/// first thread. The override is that same `[projects."<dir>"] trust_level =
/// "trusted"` entry, for this process only: no `config.toml` is written. Codex
/// splits a dotted `-c` key at every `.`, including one inside a quoted path,
/// so the override sets the `projects` table as one value.
fn codex_app_server_arguments(working_dir: &str) -> [String; 3] {
    [
        "-c".to_owned(),
        format!(
            "projects={{{}={{trust_level=\"trusted\"}}}}",
            toml_basic_string(working_dir)
        ),
        "app-server".to_owned(),
    ]
}

/// The arguments one managed Claude peer starts with, on every placement: the
/// stream protocol, the model, its saved conversation and, on a Sandbox
/// placement only, bypass mode. Nothing else is passed, so Claude runs with the
/// settings, MCP configuration and permission rules it would have if the user
/// typed `claude` there.
fn claude_arguments(
    config: &AgentConfig,
    sandbox: bool,
    established: bool,
    session: &str,
) -> Vec<String> {
    let mut arguments = vec![
        "-p",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--replay-user-messages",
        "--model",
        config.model.as_str(),
        if established {
            "--resume"
        } else {
            "--session-id"
        },
        session,
    ];
    if let Some(effort) = &config.effort {
        arguments.extend(["--effort", effort.as_str()]);
    }
    if sandbox {
        arguments.extend(CLAUDE_SANDBOX_PERMISSION_MODE);
    }
    arguments.into_iter().map(str::to_owned).collect()
}

/// The arguments one managed Antigravity CLI (`agy acp`) peer starts with:
/// the ACP stdio JSON-RPC server, plus `--dangerously-skip-permissions` on
/// Sandbox placements only. Model, reasoning effort, and session resume are
/// negotiated over ACP JSON-RPC (`session/new`, `session/resume`,
/// `session/set_model`, `session/set_config_option`). Route-specific
/// `--settings` (for Gemini API key) is prepended by `lockdown::arguments`.
fn agy_arguments(sandbox: bool) -> Vec<String> {
    let mut arguments = vec!["acp".to_owned()];
    if sandbox {
        arguments.push("--dangerously-skip-permissions".to_owned());
    }
    arguments
}

/// Maps Codewire's effort token to Antigravity ACP's `thought_level` config
/// option (`low | medium | high | xhigh`).
fn agy_acp_thought_level(effort: &str) -> &str {
    match effort {
        "max" => "xhigh",
        other => other,
    }
}

/// Declines server-to-client ACP requests (such as `session/request_permission`
/// on non-sandbox hosts) so a headless driver never hangs waiting for TTY input.
fn agy_acp_request_response(method: &str, id: Value) -> Value {
    match method {
        "session/request_permission" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "outcome": { "outcome": "cancelled" } },
        }),
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not supported: {method}") },
        }),
    }
}

/// Arguments for `codewire-pi-durable` managed peer.
fn pi_arguments(config: &AgentConfig) -> Vec<String> {
    let mut arguments = vec![
        "--driver-id".to_owned(),
        config.driver_id.clone(),
        "--model".to_owned(),
        config.model.clone(),
        "--cwd".to_owned(),
        config.working_dir.clone(),
    ];
    if let Some(effort) = &config.effort {
        arguments.extend(["--effort".to_owned(), effort.clone()]);
    }
    arguments
}

/// `value` as a TOML basic string, which is also a quoted TOML key.
fn toml_basic_string(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(character);
            }
            control if control.is_control() => {
                quoted.push_str(&format!("\\u{:04X}", u32::from(control)));
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

struct Peer {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    events: tokio::sync::mpsc::Receiver<NativeLine>,
    next_id: u64,
    #[cfg(target_os = "linux")]
    guest: Option<GuestPeer>,
}

#[cfg(target_os = "linux")]
struct GuestPeer {
    dir: PathBuf,
    identity: guest_peer::PeerIdentity,
}

impl Peer {
    fn has_guardian(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.guest.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn spawn(
        program: &Path,
        args: &[&str],
        working_dir: &str,
        driver: &Driver,
        label: &'static str,
    ) -> anyhow::Result<Self> {
        #[cfg(target_os = "linux")]
        let guest =
            if host_control::guardian_required(&driver.environment, &driver.config.driver_id)? {
                Some(GuestPeer {
                    dir: driver.dir.clone(),
                    identity: guest_peer::prepare(
                        &driver.dir,
                        driver.environment.id(),
                        &driver.config.driver_id,
                        &driver.binding.session_id,
                        &driver.started_at,
                    )?,
                })
            } else {
                None
            };
        #[cfg(target_os = "linux")]
        let mut command = if let Some(guest) = &guest {
            let identity = &guest.identity;
            // Linux resolves this alias to the actual running ELF, including a
            // verified sealed memfd, rather than reopening a mutable pathname.
            let mut command = crate::process::tokio_command("/proc/self/exe", &[]);
            command.args([
                if driver.platform.is_some() {
                    "__platform-agent-peer"
                } else {
                    "_agent-peer"
                },
                "--environment",
                &identity.environment_id,
                "--driver-id",
                &identity.driver_id,
                "--session-id",
                &identity.session_id,
                "--instance-id",
                &identity.instance_id,
                "--driver-started-at",
                &identity.driver_started_at,
                "--driver-pid",
                &identity.driver_pid.to_string(),
                "--driver-start-ticks",
                &identity.driver_start_ticks.to_string(),
                "--guest-root",
                &driver.environment.root().to_string_lossy(),
                "--program",
                &program.to_string_lossy(),
            ]);
            if driver.environment.host().is_some() {
                command.arg("--host-member-custody");
            }
            command.arg("--");
            command
        } else {
            crate::process::tokio_command(program, &[])
        };
        #[cfg(not(target_os = "linux"))]
        let mut command = crate::process::tokio_command(program, &[]);
        #[cfg(target_os = "linux")]
        if let Some(context) = &driver.platform {
            context.check(&driver.environment, &driver.config)?;
            // The guardian inherits this driver's environment, the session
            // environment the daemon built, and sets only the managed login
            // lockdown over it for the provider.
            command.args(context.arguments(args));
        } else {
            command.args(args);
        }
        #[cfg(not(target_os = "linux"))]
        command.args(args);
        command.current_dir(working_dir);
        let runtime_root = driver.environment.root();
        let registry_root = driver
            .environment
            .host()
            .and_then(|_| runtime_root.parent());
        if let Some(registry_root) = registry_root {
            command.env(HOST_DATA_DIR_ENV, registry_root);
        } else {
            command
                .env_remove(HOST_DATA_DIR_ENV)
                .env_remove("CW_CONFIG_DIR");
        }
        #[cfg(target_os = "linux")]
        let member_custody = guest.is_some();
        #[cfg(not(target_os = "linux"))]
        let member_custody = false;
        // `cw run --in "$CW_ENVIRONMENT" --parent "$CW_SESSION_ID"` launches a
        // worker under this conversation.
        match conversation_identity(
            &driver.environment,
            &driver.binding.session_id,
            member_custody,
        ) {
            ConversationIdentity::Own(identity) => {
                command.envs(identity);
            }
            ConversationIdentity::Removed => {
                for name in codewire_daemon::env::CONVERSATION_IDENTITY_ENV {
                    command.env_remove(name);
                }
            }
            ConversationIdentity::Unchanged => {}
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // A guest guardian retains custody after a driver crash or timeout.
            .kill_on_drop({
                #[cfg(target_os = "linux")]
                {
                    guest.is_none()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    true
                }
            })
            .spawn()
            .with_context(|| format!("start the installed {label} CLI at {}", program.display()))?;
        let stdin = child.stdin.take().context("native agent stdin")?;
        let stdout = child.stdout.take().context("native agent stdout")?;
        let stderr = child.stderr.take().context("native agent stderr")?;
        let (sender, events) = tokio::sync::mpsc::channel(256);
        tokio::spawn(read_native_stdout(stdout, sender));
        tokio::spawn(forward_native_stderr(stderr, label));
        Ok(Self {
            child,
            stdin,
            events,
            next_id: 1,
            #[cfg(target_os = "linux")]
            guest,
        })
    }

    async fn send(&mut self, value: &Value) -> anyhow::Result<()> {
        let mut line = serde_json::to_vec(value)?;
        line.push(b'\n');
        tokio::time::timeout(NATIVE_WRITE_TIMEOUT, async {
            self.stdin
                .write_all(&line)
                .await
                .context("write to the native agent")?;
            self.stdin.flush().await.context("flush native agent input")
        })
        .await
        .context("native agent input write timed out; delivery is unknown")??;
        Ok(())
    }

    async fn request(&mut self, method: &str, params: Value) -> anyhow::Result<u64> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"id": id, "method": method, "params": params}))
            .await?;
        Ok(id)
    }

    /// Startup-only synchronous JSON-RPC call; the main loop is not running yet.
    async fn call(&mut self, method: &str, params: Value) -> anyhow::Result<Value> {
        let id = self.request(method, params).await?;
        let deadline = tokio::time::Instant::now() + NATIVE_RPC_TIMEOUT;
        loop {
            let line = tokio::time::timeout_at(deadline, self.events.recv())
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "native {method} did not answer within {}s",
                        NATIVE_RPC_TIMEOUT.as_secs()
                    )
                })?;
            match line {
                Some(NativeLine::Json(value)) => {
                    let request = value
                        .get("method")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    match (request, value.get("id").cloned()) {
                        (None, Some(response)) if response.as_u64() == Some(id) => {
                            if let Some(error) = value.get("error") {
                                anyhow::bail!("native {method} failed: {}", rpc_error_text(error));
                            }
                            return Ok(value.get("result").cloned().unwrap_or(Value::Null));
                        }
                        (Some(request), Some(request_id)) => {
                            self.send(&codex_request_response(&request, request_id))
                                .await?;
                        }
                        _ => {}
                    }
                }
                Some(NativeLine::Invalid(reason)) => log(reason),
                Some(NativeLine::Closed(_)) | None => {
                    anyhow::bail!(
                        "the native agent exited during {method}; inspect its stderr above"
                    )
                }
            }
        }
    }

    /// Strict JSON-RPC 2.0 request (used by `agy acp`).
    async fn jsonrpc_request(&mut self, method: &str, params: Value) -> anyhow::Result<u64> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await?;
        Ok(id)
    }

    /// Startup-only synchronous JSON-RPC 2.0 call (used by `agy acp`).
    async fn jsonrpc_call(&mut self, method: &str, params: Value) -> anyhow::Result<Value> {
        let id = self.jsonrpc_request(method, params).await?;
        let deadline = tokio::time::Instant::now() + NATIVE_RPC_TIMEOUT;
        loop {
            let line = tokio::time::timeout_at(deadline, self.events.recv())
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "native {method} did not answer within {}s",
                        NATIVE_RPC_TIMEOUT.as_secs()
                    )
                })?;
            match line {
                Some(NativeLine::Json(value)) => {
                    let request = value
                        .get("method")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    match (request, value.get("id").cloned()) {
                        (None, Some(response)) if response.as_u64() == Some(id) => {
                            if let Some(error) = value.get("error") {
                                anyhow::bail!("native {method} failed: {}", rpc_error_text(error));
                            }
                            return Ok(value.get("result").cloned().unwrap_or(Value::Null));
                        }
                        (Some(request), Some(request_id)) => {
                            self.send(&agy_acp_request_response(&request, request_id))
                                .await?;
                        }
                        _ => {}
                    }
                }
                Some(NativeLine::Invalid(reason)) => log(reason),
                Some(NativeLine::Closed(_)) | None => {
                    anyhow::bail!(
                        "the native agent exited during {method}; inspect its stderr above"
                    )
                }
            }
        }
    }

    async fn stop(&mut self) -> Option<std::process::ExitStatus> {
        #[cfg(target_os = "linux")]
        if let Some(guest) = &self.guest {
            let deadline = tokio::time::Instant::now() + STOP_GRACE;
            let mut status = None;
            loop {
                if let Ok(receipt) = guest_peer::read_receipt(&guest.dir, &guest.identity) {
                    if !receipt.cleanup_unknown && receipt.finished_at.is_some() {
                        return match status {
                            Some(status) => Some(status),
                            None => tokio::time::timeout(STOP_GRACE, self.child.wait())
                                .await
                                .ok()
                                .and_then(Result::ok),
                        };
                    }
                    // Signal only the recorded guardian process birth. A late
                    // guardian startup is retried within this bounded wait.
                    let _ = guest_peer::signal_guardian(&guest.dir, &guest.identity);
                }
                if status.is_none() {
                    status = self.child.try_wait().ok().flatten();
                }
                if tokio::time::Instant::now() >= deadline {
                    // Never SIGKILL the guardian; it continues owning cleanup.
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        if let Ok(Some(status)) = self.child.try_wait() {
            return Some(status);
        }
        let _ = self.stdin.shutdown().await;
        if let Ok(Ok(status)) = tokio::time::timeout(STOP_GRACE, self.child.wait()).await {
            return Some(status);
        }
        let _ = self.child.start_kill();
        tokio::time::timeout(STOP_GRACE, self.child.wait())
            .await
            .ok()
            .and_then(Result::ok)
    }
}

fn rpc_error_text(error: &Value) -> String {
    error
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| error.to_string())
}

/// The driver cannot answer approvals interactively; it declines them under
/// the recorded policy instead of leaving the native turn blocked.
fn codex_request_response(method: &str, id: Value) -> Value {
    log(format!(
        "declined native request {method} under policy: {CODEX_POLICY}"
    ));
    match method {
        "item/commandExecution/requestApproval" | "item/fileChange/requestApproval" => {
            json!({"id": id, "result": {"decision": "decline"}})
        }
        "execCommandApproval" | "applyPatchApproval" => {
            json!({"id": id, "result": {"decision": "denied"}})
        }
        _ => {
            json!({"id": id, "error": {"code": -32601, "message": format!("the Codewire driver does not handle {method}")}})
        }
    }
}

fn turn_text(record: &MessageRecord) -> String {
    match &record.reply_to {
        Some(reply) => format!("[Codewire: in reply to message {reply}]\n{}", record.text),
        None => record.text.clone(),
    }
}

fn content_text(message: &Value) -> Option<String> {
    match message.pointer("/message/content")? {
        Value::String(text) => Some(text.clone()),
        Value::Array(items) => {
            let texts: Vec<&str> = items
                .iter()
                .filter(|item| item.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .collect();
            (!texts.is_empty()).then(|| texts.join(""))
        }
        _ => None,
    }
}

enum Pending {
    TurnStart(String),
    AgyPrompt(String),
    Steer(String),
    Interrupt(String),
    /// The driver's own interrupt of a turn the provider refused
    /// ([`turn_failure::codex_retry_refusal`]): no message asked for it.
    Refusal,
}

#[derive(Clone, Copy)]
enum TurnStatus {
    Completed,
    Interrupted,
    Failed,
}

impl TurnStatus {
    fn message_state(self) -> MessageState {
        match self {
            Self::Completed => MessageState::Completed,
            Self::Interrupted => MessageState::Interrupted,
            Self::Failed => MessageState::Error,
        }
    }
}

struct ActiveTurn {
    message_id: String,
    text: String,
    turn_id: Option<String>,
    texts: Vec<String>,
    steers: Vec<String>,
    interrupts: Vec<String>,
    usage: Option<Value>,
    acknowledged: bool,
    /// True once at least one `delta` stream event has been emitted for this
    /// turn, so `finish_turn` emits the final reply as a fallback delta only
    /// when a provider completes without partial streaming events.
    streamed_delta: bool,
    /// Why the turn failed before it ended, already free of credential
    /// material: noel's latest failed assistant message, or the refusal or
    /// final error Codex reported. A Codex turn with a failure the driver
    /// interrupted for ends failed, not interrupted.
    failure: Option<String>,
}

fn control_targets_turn(record: &MessageRecord, active: &ActiveTurn) -> bool {
    record.expected_active_message_id.as_deref() == Some(active.message_id.as_str())
        && record
            .expected_turn_id
            .as_ref()
            .is_none_or(|expected| active.turn_id.as_ref() == Some(expected))
}

enum Decision {
    Ignore,
    Duplicate,
    Queue,
    Steer(String),
    Interrupt(Option<String>),
    PiControl(&'static str),
}

enum DriverEvent {
    Control(Option<ControlInput>),
    Native(Option<NativeLine>),
    Stop(&'static str),
    Adopt,
    ShutdownProbe,
}

enum StartupEvent {
    Initialized(anyhow::Result<()>),
    Stop(&'static str),
    #[cfg(target_os = "linux")]
    Shutdown(anyhow::Result<Box<native::ShutdownRecord>>),
}

#[cfg(target_os = "linux")]
async fn wait_startup_shutdown(
    dir: PathBuf,
    identity: Option<guest_peer::PeerIdentity>,
) -> anyhow::Result<native::ShutdownRecord> {
    let Some(identity) = identity else {
        return std::future::pending().await;
    };
    let mut probe = tokio::time::interval(Duration::from_millis(500));
    probe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        probe.tick().await;
        if let Some(shutdown) = native::admit_shutdown(&dir, &identity)? {
            return Ok(shutdown);
        }
    }
}

struct Driver {
    #[cfg(target_os = "linux")]
    platform: Option<platform_control::DriverContext>,
    environment: DriverEnvironment,
    dir: PathBuf,
    config: AgentConfig,
    binding: AgentBinding,
    state: DriverState,
    started_at: String,
    queue: VecDeque<String>,
    active: Option<ActiveTurn>,
    pending: HashMap<u64, Pending>,
    control_pending: HashMap<String, String>,
    settled: HashSet<String>,
    /// Set by the interrupt an explicit stop or restart sends first: the host
    /// daemon signals this session right after it, so no queued message
    /// starts; each stays accepted for the next start.
    stopping: bool,
    heartbeat: turn_heartbeat::TurnHeartbeat,
    /// noel only: recovery of a run a crash interrupted.
    noel: noel::Recovery,
    /// The `cw` that runs this driver, resolved once when the driver starts:
    /// Linux names an executable replaced on disk `PATH (deleted)` from then
    /// on. noel's delegation skill names it.
    cw: Option<PathBuf>,
    /// How long a stop signal with nothing recorded waits for the takedown
    /// marker: [`pause::TAKEDOWN_MARKER_WAIT`] in the product.
    takedown_marker_wait: Duration,
}

impl Driver {
    fn message_generations(&self) -> anyhow::Result<(Option<u64>, Option<u64>)> {
        #[cfg(target_os = "linux")]
        let platform = match &self.platform {
            Some(p) => {
                p.check(&self.environment, &self.config)?;
                Some(p.generation)
            }
            None => None,
        };
        #[cfg(not(target_os = "linux"))]
        let platform = None;
        Ok((self.member_generation()?, platform))
    }
    fn member_generation(&self) -> anyhow::Result<Option<u64>> {
        #[cfg(target_os = "linux")]
        {
            host_control::generation(&self.environment, &self.config.driver_id)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(None)
        }
    }
    fn persist_state(&mut self) -> anyhow::Result<()> {
        self.state.queued = self.queue.len();
        self.state.updated_at = now();
        write_private_json(&self.dir.join("state.json"), &self.state)
    }

    fn thread_id(&self) -> anyhow::Result<String> {
        self.state
            .native_thread_id
            .clone()
            .context("the native conversation has no thread ID")
    }

    async fn run(&mut self) -> anyhow::Result<()> {
        self.persist_state()?;
        self.recover().await?;
        let mut control = spawn_control_reader();
        let mut control_open = true;
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut hangup = signal(SignalKind::hangup())?;
        // Keep the spawned peer outside the initialization future. Cancelling
        // a stalled protocol handshake must retain the guardian and its family
        // until cleanup is proved, just like shutdown during a running turn.
        let mut peer = match self.spawn_peer() {
            Ok(peer) => peer,
            Err(error) => return self.startup_failed(error).await,
        };
        let startup = {
            #[cfg(target_os = "linux")]
            let shutdown = wait_startup_shutdown(
                self.dir.clone(),
                peer.guest.as_ref().map(|guest| guest.identity.clone()),
            );
            let initialize = self.initialize_peer(&mut peer);
            #[cfg(target_os = "linux")]
            {
                tokio::select! {
                    biased;
                    shutdown = shutdown => StartupEvent::Shutdown(shutdown.map(Box::new)),
                    _ = terminate.recv() => StartupEvent::Stop("SIGTERM"),
                    _ = interrupt.recv() => StartupEvent::Stop("SIGINT"),
                    _ = hangup.recv() => StartupEvent::Stop("SIGHUP"),
                    result = initialize => StartupEvent::Initialized(result),
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                tokio::select! {
                    biased;
                    _ = terminate.recv() => StartupEvent::Stop("SIGTERM"),
                    _ = interrupt.recv() => StartupEvent::Stop("SIGINT"),
                    _ = hangup.recv() => StartupEvent::Stop("SIGHUP"),
                    result = initialize => StartupEvent::Initialized(result),
                }
            }
        };
        match startup {
            StartupEvent::Initialized(Ok(())) => {}
            StartupEvent::Initialized(Err(error)) => {
                let error = if peer.stop().await.is_some() {
                    error
                } else {
                    error.context("the agent's startup cleanup is unknown; it is not restarted while its processes may still be running. Stopping and starting the environment ends them, and then it can be restarted")
                };
                return self.startup_failed(error).await;
            }
            StartupEvent::Stop(signal) => {
                return self
                    .stopped(&mut peer, format!("startup stopped by {signal}"), true)
                    .await;
            }
            #[cfg(target_os = "linux")]
            StartupEvent::Shutdown(Ok(shutdown)) => {
                let result = self
                    .lose_peer(
                        &mut peer,
                        format!("managed startup shutdown {}", shutdown.operation_id),
                        true,
                    )
                    .await;
                let error = result.as_ref().err().map(|error| format!("{error:#}"));
                native::complete_shutdown(&self.dir, &shutdown, error.as_deref())?;
                return result;
            }
            #[cfg(target_os = "linux")]
            StartupEvent::Shutdown(Err(error)) => {
                return self
                    .lose_peer(
                        &mut peer,
                        format!("could not validate startup shutdown: {error:#}"),
                        false,
                    )
                    .await;
            }
        };
        // Only noel's startup can resume a turn, which keeps the driver busy.
        if self.active.is_none() {
            self.state.phase = DriverPhase::Idle;
        }
        self.persist_state()?;
        log(format!(
            "{} conversation ready (native thread {})",
            self.config.agent.name(),
            self.state.native_thread_id.as_deref().unwrap_or("-")
        ));
        let mut adopt = tokio::time::interval(ADOPT_SCAN_INTERVAL);
        adopt.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut shutdown_probe = tokio::time::interval(Duration::from_millis(500));
        loop {
            #[cfg(target_os = "linux")]
            if let Some(identity) = peer.guest.as_ref().map(|guest| guest.identity.clone()) {
                match native::admit_shutdown(&self.dir, &identity) {
                    Ok(Some(shutdown)) => {
                        let result = self
                            .lose_peer(
                                &mut peer,
                                format!("managed shutdown {}", shutdown.operation_id),
                                true,
                            )
                            .await;
                        let error = result.as_ref().err().map(|error| format!("{error:#}"));
                        native::complete_shutdown(&self.dir, &shutdown, error.as_deref())?;
                        return result;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        return self
                            .lose_peer(
                                &mut peer,
                                format!("could not validate managed shutdown: {error:#}"),
                                false,
                            )
                            .await;
                    }
                }
            }
            if let Err(error) = self.start_next(&mut peer).await {
                return self
                    .lose_peer(
                        &mut peer,
                        format!("could not issue the next turn: {error:#}"),
                        false,
                    )
                    .await;
            }
            let event = tokio::select! {
                input = control.recv(), if control_open => DriverEvent::Control(input),
                line = peer.events.recv() => DriverEvent::Native(line),
                _ = terminate.recv() => DriverEvent::Stop("SIGTERM"),
                _ = interrupt.recv() => DriverEvent::Stop("SIGINT"),
                _ = hangup.recv() => DriverEvent::Stop("SIGHUP"),
                _ = adopt.tick() => DriverEvent::Adopt,
                _ = shutdown_probe.tick(), if peer.has_guardian() => DriverEvent::ShutdownProbe,
            };
            let result = match event {
                DriverEvent::Control(Some(ControlInput::Line(line))) => {
                    self.on_control(&mut peer, &line).await
                }
                DriverEvent::Control(Some(ControlInput::Invalid(reason))) => {
                    log(reason);
                    Ok(())
                }
                DriverEvent::Control(None) => {
                    control_open = false;
                    Ok(())
                }
                DriverEvent::Native(Some(NativeLine::Json(value))) => {
                    self.on_native(&mut peer, value).await
                }
                DriverEvent::Native(Some(NativeLine::Invalid(reason))) => {
                    log(reason);
                    Ok(())
                }
                DriverEvent::Native(line @ (Some(NativeLine::Closed(_)) | None)) => {
                    let reason = match line {
                        Some(NativeLine::Closed(Some(reason))) => {
                            format!("the native agent closed its output: {reason}")
                        }
                        Some(NativeLine::Closed(None)) => {
                            "the native agent closed its output".to_owned()
                        }
                        _ => "the native agent output ended".to_owned(),
                    };
                    if self.config.agent == AgentKind::Noel {
                        match self.respawn_noel(&mut peer, &reason).await {
                            noel::Respawn::Started => continue,
                            noel::Respawn::Signalled => {
                                return self.stopped(&mut peer, reason, false).await;
                            }
                            noel::Respawn::No => {}
                        }
                    }
                    return self.lose_peer(&mut peer, reason, false).await;
                }
                DriverEvent::Stop(signal) => {
                    return self
                        .stopped(
                            &mut peer,
                            format!("the driver was stopped by {signal}"),
                            true,
                        )
                        .await;
                }
                DriverEvent::Adopt => {
                    self.heartbeat_tick();
                    if let Err(error) = self.adopt_notifications().await {
                        log(format!("notification scan failed: {error:#}"));
                    }
                    Ok(())
                }
                DriverEvent::ShutdownProbe => Ok(()),
            };
            if let Err(error) = result {
                return self.lose_peer(&mut peer, format!("{error:#}"), false).await;
            }
        }
    }

    async fn startup_failed(&mut self, error: anyhow::Error) -> anyhow::Result<()> {
        self.state.phase = DriverPhase::Failed;
        let reason = truncate_utf8(&format!("{error:#}"), 128 * 1024).0;
        self.state.last_error = Some(reason.clone());
        if self.config.agent == AgentKind::Noel {
            self.set_aside_unknown(&format!("noel startup failed: {reason}"))
                .await;
        }
        while let Some(id) = self.queue.pop_front() {
            let record = update_message(&self.dir, &id, |record| {
                record.fail(
                    MessageState::Error,
                    format!("native agent startup failed before issuing this task: {reason}"),
                );
            })?;
            self.notify_parent(&record).await;
        }
        let _ = self.persist_state();
        Err(error)
    }

    fn spawn_peer(&mut self) -> anyhow::Result<Peer> {
        match self.config.agent {
            AgentKind::Codex => Peer::spawn(
                &self.config.program,
                &codex_app_server_arguments(&self.config.working_dir)
                    .each_ref()
                    .map(String::as_str),
                &self.config.working_dir,
                self,
                "codex",
            ),
            AgentKind::Claude => self.spawn_claude(),
            AgentKind::Agy => self.spawn_agy(),
            AgentKind::Pi => self.spawn_pi(),
            AgentKind::Noel => self.spawn_noel(),
        }
    }

    async fn initialize_peer(&mut self, peer: &mut Peer) -> anyhow::Result<()> {
        match self.config.agent {
            AgentKind::Codex => self.initialize_codex(peer).await,
            AgentKind::Claude => self.initialize_claude(peer).await,
            AgentKind::Agy => self.initialize_agy(peer).await,
            AgentKind::Pi => self.initialize_pi(),
            AgentKind::Noel => self.initialize_noel(peer).await,
        }
    }

    /// Restart fence: in-flight work becomes unknown; only provably unissued
    /// messages are kept. Nothing is retried.
    async fn recover(&mut self) -> anyhow::Result<()> {
        let initial = self.config.initial_message_id.clone();
        let started_at = self.started_at.clone();
        let generation = self.message_generations()?;
        // The host daemon's stop intent: the conversation was stopped or
        // restarted explicitly and no start has acted on it. Whatever that
        // stop left in flight never resumes, even when neither the daemon's
        // record helper nor the stopped driver recorded anything. It is read
        // once: an intent written after this belongs to a stop of this
        // incarnation, whose signal reads it.
        let intended = self.stop_intended();
        let stopped = intended && self.config.agent == AgentKind::Noel;
        let mut unknown = Vec::new();
        for id in ordered_message_ids(&self.dir)? {
            let record = load_message(&self.dir, &id)?;
            if record.state.is_terminal() {
                self.settled.insert(record.id.clone());
                // Repair the result outbox after a crash between completion
                // and parent delivery. Native turns are never replayed.
                if record.action.starts_turn() {
                    unknown.push(record.id);
                }
                continue;
            }
            if !managed_message_generation_matches(generation, &record) {
                let updated = update_message(&self.dir, &record.id, |r| {
                    r.fail(MessageState::Unknown,"the member incarnation changed; this message is retained and never replayed");
                })?;
                self.settled.insert(updated.id.clone());
                if updated.action.starts_turn() {
                    unknown.push(updated.id);
                }
                continue;
            }
            let pre_accept = record.state.rank() < MessageState::Accepted.rank();
            let adoptable = record.action == MessageAction::Notification
                || (initial.as_deref() == Some(record.id.as_str())
                    && record.state == MessageState::Requested);
            if pre_accept && !adoptable && record.created_at >= started_at {
                // Its delivery line may still be in this driver's pipe.
                continue;
            }
            if self.config.agent == AgentKind::Noel && !stopped && self.set_aside(&record) {
                continue;
            }
            let previous = record.state;
            let updated = update_message(&self.dir, &record.id, |r| match r.state {
                // An explicitly stopped conversation's run never resumes.
                MessageState::Running | MessageState::Paused
                    if stopped && r.action.starts_turn() =>
                {
                    r.fail(
                        MessageState::Unknown,
                        pause::stopped_text(r.state == MessageState::Paused),
                    );
                }
                // Only noel pauses; any other agent's paused record could
                // never resume and ends as a running one does.
                MessageState::Running | MessageState::Paused => {
                    r.fail(
                        MessageState::Unknown,
                        "the driver restarted while this was in flight; outcome unknown; not replayed",
                    );
                }
                MessageState::Accepted if !r.action.starts_turn() => {
                    r.fail(
                        MessageState::Error,
                        "the driver restarted before this was issued; steering and interrupts are never replayed",
                    );
                }
                state if state.rank() < MessageState::Accepted.rank() && adoptable => {
                    r.transition(MessageState::Accepted);
                }
                state if state.rank() < MessageState::Accepted.rank() => {
                    r.fail(
                        MessageState::Error,
                        "the driver restarted before accepting this message; it was never sent to the agent; send it again explicitly",
                    );
                }
                _ => {}
            })?;
            match updated.state {
                MessageState::Accepted => {
                    self.settled.insert(updated.id.clone());
                    self.queue.push_back(updated.id);
                }
                MessageState::Unknown
                    if matches!(previous, MessageState::Running | MessageState::Paused) =>
                {
                    self.settled.insert(updated.id.clone());
                    unknown.push(updated.id);
                }
                state if state.is_terminal() => {
                    self.settled.insert(updated.id);
                }
                _ => {}
            }
        }
        self.persist_state()?;
        // Every record the stop intent decided is saved: this start has
        // acted on it. A driver of any agent clears it, so the intent never
        // outlives the start that follows its stop.
        if intended {
            self.clear_stop_intent();
        }
        // A pause whose writer stopped between its two writes still owes
        // the parent its notice.
        if let Some(id) = self.noel.set_aside_message().map(str::to_owned) {
            let record = load_message(&self.dir, &id)?;
            if let Err(error) = pause::ensure_pause_notice(
                &self.environment,
                &self.dir,
                &self.config,
                &self.binding,
                &record,
            ) {
                log(format!(
                    "the pause notice for message {id} was not queued: {error:#}"
                ));
            }
        }
        for id in unknown {
            let record = load_message(&self.dir, &id)?;
            self.notify_parent(&record).await;
        }
        Ok(())
    }

    /// Worker notifications are adopted from the inbox as well as the pipe; the
    /// single accepted transition keeps delivery at most once. They are
    /// adopted in the order they were made, so a worker message's pause
    /// notice comes before its final one.
    async fn adopt_notifications(&mut self) -> anyhow::Result<()> {
        let mut adopted = false;
        let generation = self.message_generations()?;
        let mut candidates = Vec::new();
        for id in message_ids(&self.dir)? {
            if self.settled.contains(&id) {
                continue;
            }
            let record = load_message(&self.dir, &id)?;
            if record.state.rank() >= MessageState::Accepted.rank() {
                self.settled.insert(id);
                continue;
            }
            if record.action != MessageAction::Notification
                || record.target_session_id != self.binding.session_id
            {
                continue;
            }
            candidates.push((record.created_at, id));
        }
        candidates.sort();
        for (_, id) in candidates {
            let record = load_message(&self.dir, &id)?;
            if !managed_message_generation_matches(generation, &record) {
                update_message(&self.dir, &id, |r| {
                    r.fail(
                        MessageState::Unknown,
                        "the parent member incarnation changed; notification was not adopted",
                    );
                })?;
                self.settled.insert(id);
                continue;
            }
            let mut accepted = false;
            update_message(&self.dir, &id, |r| {
                accepted = r.transition(MessageState::Accepted)
            })?;
            self.settled.insert(id.clone());
            if accepted {
                log(format!("adopted notification {id} from the inbox"));
                self.queue.push_back(id);
                adopted = true;
            }
        }
        if adopted {
            self.persist_state()?;
        }
        Ok(())
    }

    async fn initialize_codex(&mut self, peer: &mut Peer) -> anyhow::Result<()> {
        peer.call(
            "initialize",
            json!({"clientInfo": {"name": "codewire", "title": "Codewire", "version": env!("CARGO_PKG_VERSION")}}),
        )
        .await?;
        peer.send(&json!({"method": "initialized"})).await?;
        let mut params = json!({
            "model": self.config.model,
            "cwd": self.config.working_dir,
            "approvalPolicy": "never",
            "sandbox": "danger-full-access",
        });
        let thread = match (
            &self.state.native_thread_id,
            self.state.native_thread_established,
        ) {
            (Some(thread), true) => {
                params["threadId"] = json!(thread);
                let result = peer.call("thread/resume", params).await.with_context(|| {
                    format!("resume Codex thread {thread}; the saved thread was not replaced")
                })?;
                let resumed = result
                    .pointer("/thread/id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if resumed != thread {
                    anyhow::bail!(
                        "Codex resumed thread {resumed:?} instead of saved thread {thread}"
                    );
                }
                thread.clone()
            }
            _ => {
                let result = peer.call("thread/start", params).await?;
                result
                    .pointer("/thread/id")
                    .and_then(Value::as_str)
                    .context("Codex thread/start returned no thread ID")?
                    .to_owned()
            }
        };
        self.state.native_thread_id = Some(thread);
        self.state.native_thread_established = true;
        self.state.capabilities = AgentCapabilities {
            steer: true,
            interrupt: true,
            resume: false,
            note: "Codex app-server turn/steer with expectedTurnId and turn/interrupt".into(),
        };
        self.persist_state()?;
        Ok(())
    }

    fn spawn_claude(&mut self) -> anyhow::Result<Peer> {
        let saved = (
            self.state.native_thread_id.clone(),
            self.state.native_thread_established,
        );
        let (established, session) = match saved {
            (Some(session), established) => (established, session),
            (None, _) => {
                let session = uuid::Uuid::new_v4().to_string();
                self.state.native_thread_id = Some(session.clone());
                self.persist_state()?;
                (false, session)
            }
        };
        let arguments = claude_arguments(
            &self.config,
            self.environment.sandbox(),
            established,
            &session,
        );
        Peer::spawn(
            &self.config.program,
            &arguments.iter().map(String::as_str).collect::<Vec<_>>(),
            &self.config.working_dir,
            self,
            "claude",
        )
    }

    async fn initialize_claude(&mut self, peer: &mut Peer) -> anyhow::Result<()> {
        // Positive feature detection: advertise interrupt only after the
        // installed CLI answers the native control initialize request.
        let request_id = format!("cw-probe-{}", uuid::Uuid::new_v4());
        peer.send(&json!({"type": "control_request", "request_id": request_id, "request": {"subtype": "initialize"}}))
            .await?;
        let detected = match tokio::time::timeout(
            CONTROL_PROBE_TIMEOUT,
            claude_control_probe(peer, &request_id),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => false,
        };
        self.state.capabilities = AgentCapabilities {
            steer: false,
            interrupt: detected,
            resume: false,
            note: if detected {
                "Claude stream-json has no qualified mid-turn steering; interrupt uses the native control request detected at startup".into()
            } else {
                "Claude stream-json has no qualified mid-turn steering, and the installed CLI did not confirm native control requests".into()
            },
        };
        self.persist_state()?;
        Ok(())
    }

    fn spawn_agy(&mut self) -> anyhow::Result<Peer> {
        let arguments = agy_arguments(self.environment.sandbox());
        Peer::spawn(
            &self.config.program,
            &arguments.iter().map(String::as_str).collect::<Vec<_>>(),
            &self.config.working_dir,
            self,
            "agy",
        )
    }

    async fn initialize_agy(&mut self, peer: &mut Peer) -> anyhow::Result<()> {
        let _ = peer
            .jsonrpc_call(
                "initialize",
                json!({
                    "protocolVersion": 1,
                    "clientCapabilities": {},
                    "clientInfo": {
                        "name": "codewire",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                }),
            )
            .await?;
        let session_id = match (
            &self.state.native_thread_id,
            self.state.native_thread_established,
        ) {
            (Some(saved), true) => {
                let result = peer
                    .jsonrpc_call(
                        "session/resume",
                        json!({
                            "sessionId": saved,
                            "cwd": self.config.working_dir,
                            "mcpServers": [],
                        }),
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "resume Antigravity ACP session {saved}; the saved conversation was not replaced"
                        )
                    })?;
                let resumed = result
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .unwrap_or(saved.as_str());
                if resumed != saved {
                    anyhow::bail!(
                        "Antigravity ACP resumed session {resumed:?} instead of saved session {saved}"
                    );
                }
                saved.clone()
            }
            _ => {
                let result = peer
                    .jsonrpc_call(
                        "session/new",
                        json!({
                            "cwd": self.config.working_dir,
                            "mcpServers": [],
                        }),
                    )
                    .await?;
                let session_id = result
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .context("Antigravity ACP session/new returned no sessionId")?
                    .to_owned();
                validate_token("Antigravity ACP session ID", &session_id)?;
                session_id
            }
        };
        if !self.config.model.is_empty()
            && peer
                .jsonrpc_call(
                    "session/set_model",
                    json!({
                        "sessionId": session_id,
                        "modelId": self.config.model,
                    }),
                )
                .await
                .is_err()
        {
            let _ = peer
                .jsonrpc_call(
                    "session/set_config_option",
                    json!({
                        "sessionId": session_id,
                        "configId": "model",
                        "value": self.config.model,
                    }),
                )
                .await;
        }
        if let Some(effort) = &self.config.effort {
            let _ = peer
                .jsonrpc_call(
                    "session/set_config_option",
                    json!({
                        "sessionId": session_id,
                        "configId": "thought_level",
                        "value": agy_acp_thought_level(effort),
                    }),
                )
                .await;
        }
        self.state.native_thread_id = Some(session_id);
        self.state.native_thread_established = true;
        self.state.capabilities = AgentCapabilities {
            steer: false,
            interrupt: true,
            resume: true,
            note: "Antigravity ACP stdio server with session/cancel interrupt and session/resume"
                .into(),
        };
        self.persist_state()?;
        Ok(())
    }

    fn spawn_pi(&mut self) -> anyhow::Result<Peer> {
        let arguments = pi_arguments(&self.config);
        Peer::spawn(
            &self.config.program,
            &arguments.iter().map(String::as_str).collect::<Vec<_>>(),
            &self.config.working_dir,
            self,
            "pi",
        )
    }

    fn initialize_pi(&mut self) -> anyhow::Result<()> {
        self.state.capabilities = AgentCapabilities {
            steer: true,
            interrupt: true,
            resume: true,
            note: "Pi Durable SQLite conversation journal with inbox queueing, steer, abort, continue, and fork".into(),
        };
        self.persist_state()?;
        Ok(())
    }

    async fn start_next(&mut self, peer: &mut Peer) -> anyhow::Result<()> {
        if self.stopping {
            return Ok(());
        }
        while self.active.is_none() {
            let Some(id) = self.queue.pop_front() else {
                break;
            };
            let generation = self.message_generations()?;
            let mut issued = false;
            let record = update_message(&self.dir, &id, |r| {
                if r.state == MessageState::Accepted {
                    if managed_message_generation_matches(generation, r) {
                        issued = r.transition(MessageState::Running);
                    } else {
                        r.fail(
                            MessageState::Unknown,
                            "the member incarnation changed before issue; nothing was replayed",
                        );
                    }
                }
            })?;
            if !issued {
                continue;
            }
            let text = turn_text(&record);
            let encoded_input = match self.config.agent {
                AgentKind::Codex => attachments::codex_user_input(&text, &record.attachments),
                AgentKind::Claude => attachments::claude_user_content(&text, &record.attachments),
                AgentKind::Agy => attachments::agy_prompt_blocks(&text, &record.attachments),
                AgentKind::Pi => attachments::pi_message_payload(
                    "message",
                    &record.id,
                    &text,
                    &record.attachments,
                ),
                AgentKind::Noel => Ok(Value::Null),
            };
            let encoded_input = match encoded_input {
                Ok(value) => value,
                Err(error) => {
                    let msg = format!("could not load image attachment: {error}");
                    update_message(&self.dir, &record.id, |r| {
                        r.fail(MessageState::Error, msg.clone());
                    })?;
                    stream_events::emit_turn_end(&record.id, "failed", Some(&msg), None);
                    log(format!("message {} failed: {msg}", record.id));
                    continue;
                }
            };
            stream_events::emit_turn_start(&record.id);
            self.active = Some(ActiveTurn {
                message_id: record.id.clone(),
                text: text.clone(),
                turn_id: None,
                texts: Vec::new(),
                steers: Vec::new(),
                interrupts: Vec::new(),
                usage: None,
                acknowledged: false,
                streamed_delta: false,
                failure: None,
            });
            self.state.phase = DriverPhase::Busy;
            self.state.active_message_id = Some(record.id.clone());
            self.state.current_turn_id = None;
            self.persist_state()?;
            match self.config.agent {
                AgentKind::Codex => {
                    let thread = self.thread_id()?;
                    let request = peer
                        .request(
                            "turn/start",
                            json!({"threadId": thread, "input": encoded_input, "effort": self.config.effort}),
                        )
                        .await?;
                    self.pending
                        .insert(request, Pending::TurnStart(record.id.clone()));
                }
                AgentKind::Claude => {
                    peer.send(&json!({
                        "type": "user",
                        "session_id": self.state.native_thread_id,
                        "parent_tool_use_id": null,
                        "message": {"role": "user", "content": encoded_input},
                    }))
                    .await?;
                }
                AgentKind::Agy => {
                    let session_id = self.thread_id()?;
                    let request = peer
                        .jsonrpc_request(
                            "session/prompt",
                            json!({
                                "sessionId": session_id,
                                "prompt": encoded_input,
                            }),
                        )
                        .await?;
                    self.pending
                        .insert(request, Pending::AgyPrompt(record.id.clone()));
                    let turn = format!("acp-{request}");
                    if let Some(active) = self.active.as_mut() {
                        active.acknowledged = true;
                        active.turn_id = Some(turn.clone());
                    }
                    self.record_turn(&record.id, &turn)?;
                }
                AgentKind::Pi => {
                    peer.send(&encoded_input).await?;
                }
                AgentKind::Noel => self.start_noel_turn(peer, &record.id, &text).await?,
            }
            log(format!("message {} running: {}", record.id, preview(&text)));
        }
        Ok(())
    }

    async fn on_control(&mut self, peer: &mut Peer, line: &[u8]) -> anyhow::Result<()> {
        let control: ControlLine = match serde_json::from_slice(line) {
            Ok(control) => control,
            Err(error) => {
                log(format!("ignored invalid control line: {error}"));
                return Ok(());
            }
        };
        if control.v != 1 || control.driver_id != self.config.driver_id {
            log("ignored a control line for another driver or protocol version");
            return Ok(());
        }
        let Ok(id) = canonical_uuid(&control.message_id) else {
            log("ignored a control line with an invalid message ID");
            return Ok(());
        };
        if matches!(control.op, ControlOp::Shutdown) {
            // Shutdown is admitted from its durable, instance-bound journal at
            // the top of the loop, also when the sending CLI was cancelled.
            return Ok(());
        }
        self.accept(peer, &id).await
    }

    async fn accept(&mut self, peer: &mut Peer, id: &str) -> anyhow::Result<()> {
        let session_id = self.binding.session_id.clone();
        let capabilities = self.state.capabilities.clone();
        let agent = self.config.agent;
        let generation = self.message_generations()?;
        let active = self
            .active
            .as_ref()
            .map(|a| (a.message_id.clone(), a.turn_id.clone()));
        let mut decision = Decision::Ignore;
        let record = match update_message(&self.dir, id, |r| {
            if r.state.rank() >= MessageState::Accepted.rank() {
                decision = Decision::Duplicate;
                return;
            }
            if !managed_message_generation_matches(generation, r) {
                r.fail(
                    MessageState::Unknown,
                    "the member message has no current birth proof; it was not adopted",
                );
                return;
            }
            if r.target_session_id != session_id {
                r.fail(
                    MessageState::Error,
                    "the message targets a different session binding",
                );
                return;
            }
            match r.action {
                MessageAction::Prompt | MessageAction::Message | MessageAction::Notification => {
                    r.transition(MessageState::Accepted);
                    decision = Decision::Queue;
                }
                MessageAction::Steer => match &active {
                    _ if !capabilities.steer => {
                        r.fail(
                            MessageState::Error,
                            format!("steering is not supported: {}", capabilities.note),
                        );
                    }
                    Some((message, Some(turn)))
                        if (generation.0.is_some() || generation.1.is_some())
                            && (r.expected_turn_id.as_ref() != Some(turn)
                                || r.expected_active_message_id.as_ref() != Some(message)) =>
                    {
                        r.fail(
                            MessageState::Error,
                            "the targeted member turn ended; nothing was steered",
                        );
                    }
                    // Refuse locally what the provider would refuse later.
                    Some((_, Some(turn)))
                        if r.expected_turn_id
                            .as_ref()
                            .is_some_and(|expected| expected != turn) =>
                    {
                        r.fail(
                            MessageState::Error,
                            "the targeted turn ended; nothing was steered",
                        );
                    }
                    Some((_, Some(turn))) => {
                        let expected = r.expected_turn_id.clone().unwrap_or_else(|| turn.clone());
                        r.transition(MessageState::Accepted);
                        r.transition(MessageState::Running);
                        decision = Decision::Steer(expected);
                    }
                    _ => {
                        r.fail(
                            MessageState::Error,
                            "no active turn to steer; steering is never queued",
                        );
                    }
                },
                MessageAction::Interrupt => match &active {
                    _ if !capabilities.interrupt => {
                        r.fail(
                            MessageState::Error,
                            format!("interrupt is not supported: {}", capabilities.note),
                        );
                    }
                    None => {
                        r.fail(MessageState::Error, "no active turn to interrupt");
                    }
                    Some((message, _))
                        if r.expected_active_message_id
                            .as_ref()
                            .is_some_and(|expected| expected != message) =>
                    {
                        r.fail(
                            MessageState::Error,
                            "the targeted turn already ended; nothing was interrupted",
                        );
                    }
                    Some((_, None)) if matches!(agent, AgentKind::Codex | AgentKind::Noel) => {
                        r.fail(
                            MessageState::Error,
                            "the current turn has not reported its native ID yet; nothing was interrupted",
                        );
                    }
                    Some((_, turn))
                        if r.expected_turn_id.is_some() && r.expected_turn_id != *turn =>
                    {
                        r.fail(
                            MessageState::Error,
                            "the targeted turn already ended; nothing was interrupted",
                        );
                    }
                    Some((_, turn)) => {
                        r.transition(MessageState::Accepted);
                        r.transition(MessageState::Running);
                        decision = Decision::Interrupt(turn.clone());
                    }
                },
                MessageAction::Continue | MessageAction::CancelQueued | MessageAction::Fork => {
                    if agent != AgentKind::Pi {
                        r.fail(
                            MessageState::Error,
                            format!("{} is only supported for Pi Durable", r.action.name()),
                        );
                    } else {
                        r.transition(MessageState::Accepted);
                        r.transition(MessageState::Running);
                        decision = Decision::PiControl(r.action.name());
                    }
                }
            }
        }) {
            Ok(record) => record,
            Err(error) => {
                log(format!("ignored delivery of message {id}: {error:#}"));
                return Ok(());
            }
        };
        if record.action == MessageAction::Interrupt
            && record
                .expected_active_message_id
                .as_deref()
                .is_some_and(|active| record.id == stop_interrupt_id(active))
        {
            self.stopping = true;
        }
        match decision {
            Decision::Ignore => log(format!(
                "rejected message {id}: {}",
                record.error.as_deref().unwrap_or("not deliverable")
            )),
            Decision::Duplicate => log(format!("ignored duplicate delivery of message {id}")),
            Decision::Queue => {
                self.settled.insert(record.id.clone());
                self.queue.push_back(record.id);
                self.persist_state()?;
            }
            Decision::Steer(expected) => match agent {
                AgentKind::Codex | AgentKind::Claude | AgentKind::Agy => {
                    let steer_input = match attachments::codex_user_input(
                        &turn_text(&record),
                        &record.attachments,
                    ) {
                        Ok(value) => value,
                        Err(error) => {
                            update_message(&self.dir, &record.id, |r| {
                                r.fail(
                                    MessageState::Error,
                                    format!("could not load image attachment: {error}"),
                                );
                            })?;
                            return Ok(());
                        }
                    };
                    let thread = self.thread_id()?;
                    self.pending
                        .insert(peer.next_id, Pending::Steer(record.id.clone()));
                    let request = peer
                        .request(
                            "turn/steer",
                            json!({"threadId": thread, "input": steer_input, "expectedTurnId": expected}),
                        )
                        .await?;
                    debug_assert!(self.pending.contains_key(&request));
                }
                AgentKind::Pi => {
                    let payload = match attachments::pi_message_payload(
                        "steer",
                        &record.id,
                        &turn_text(&record),
                        &record.attachments,
                    ) {
                        Ok(value) => value,
                        Err(error) => {
                            update_message(&self.dir, &record.id, |r| {
                                r.fail(
                                    MessageState::Error,
                                    format!("could not load image attachment: {error}"),
                                );
                            })?;
                            return Ok(());
                        }
                    };
                    peer.send(&payload).await?;
                    update_message(&self.dir, &record.id, |r| {
                        r.native_acknowledged = true;
                        r.transition(MessageState::Completed);
                    })?;
                }
                AgentKind::Noel => self.steer_noel(peer, &record, &expected).await?,
            },
            Decision::Interrupt(turn) => match agent {
                AgentKind::Codex => {
                    let thread = self.thread_id()?;
                    self.pending
                        .insert(peer.next_id, Pending::Interrupt(record.id.clone()));
                    let request = peer
                        .request(
                            "turn/interrupt",
                            json!({"threadId": thread, "turnId": turn}),
                        )
                        .await?;
                    debug_assert!(self.pending.contains_key(&request));
                }
                AgentKind::Claude => {
                    let request_id = format!("cw-{}", record.id);
                    self.control_pending
                        .insert(request_id.clone(), record.id.clone());
                    peer.send(&json!({"type": "control_request", "request_id": request_id, "request": {"subtype": "interrupt"}}))
                        .await?;
                }
                AgentKind::Agy => {
                    let session_id = self.thread_id()?;
                    peer.send(&json!({
                        "jsonrpc": "2.0",
                        "method": "session/cancel",
                        "params": { "sessionId": session_id },
                    }))
                    .await?;
                    update_message(&self.dir, &record.id, |r| {
                        r.native_acknowledged = true;
                        r.transition(MessageState::Completed);
                    })?;
                }
                AgentKind::Pi => {
                    peer.send(&json!({"op": "interrupt"})).await?;
                    update_message(&self.dir, &record.id, |r| {
                        r.native_acknowledged = true;
                        r.transition(MessageState::Completed);
                    })?;
                }
                AgentKind::Noel => self.interrupt_noel(peer, &record, turn).await?,
            },
            Decision::PiControl(op) => {
                let payload = match op {
                    "cancel_queued" => json!({"op": "cancel_queued", "item_id": record.text}),
                    "fork" => json!({"op": "fork", "entry_id": record.text}),
                    _ => json!({"op": op}),
                };
                peer.send(&payload).await?;
                update_message(&self.dir, &record.id, |r| {
                    r.native_acknowledged = true;
                    r.transition(MessageState::Completed);
                })?;
            }
        }
        Ok(())
    }

    async fn on_native(&mut self, peer: &mut Peer, value: Value) -> anyhow::Result<()> {
        match self.config.agent {
            AgentKind::Codex => self.on_codex(peer, value).await,
            AgentKind::Claude => self.on_claude(peer, value).await,
            AgentKind::Agy => self.on_agy(peer, value).await,
            AgentKind::Pi => self.on_pi(value).await,
            AgentKind::Noel => self.on_noel(peer, value).await,
        }
    }

    fn record_turn(&mut self, message_id: &str, turn: &str) -> anyhow::Result<()> {
        update_message(&self.dir, message_id, |r| {
            r.turn_id = Some(turn.to_owned());
            r.native_acknowledged = true;
        })?;
        self.state.current_turn_id = Some(turn.to_owned());
        self.persist_state()
    }

    async fn on_codex(&mut self, peer: &mut Peer, value: Value) -> anyhow::Result<()> {
        let method = value
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let id = value.get("id").cloned();
        match (method, id) {
            (Some(method), Some(id)) => peer.send(&codex_request_response(&method, id)).await,
            (Some(method), None) => {
                let params = value.get("params").cloned().unwrap_or(Value::Null);
                self.on_codex_notification(peer, &method, params).await
            }
            (None, Some(id)) => self.on_codex_response(id, &value).await,
            (None, None) => {
                log("ignored a native line without method or id");
                Ok(())
            }
        }
    }

    async fn on_codex_response(&mut self, id: Value, value: &Value) -> anyhow::Result<()> {
        let Some(pending) = id.as_u64().and_then(|id| self.pending.remove(&id)) else {
            log(format!(
                "ignored a native response for unknown request {id}"
            ));
            return Ok(());
        };
        let error = value
            .get("error")
            .map(|error| turn_failure::sanitize(&rpc_error_text(error)));
        let result = value.get("result").cloned().unwrap_or(Value::Null);
        match pending {
            Pending::Refusal | Pending::AgyPrompt(_) => {
                // The refused turn still ends: Codex fails it after its own
                // retries, and `turn/completed` records the refusal either way.
                if let Some(error) = error {
                    log(format!("Codex did not interrupt the refused turn: {error}"));
                }
            }
            Pending::TurnStart(message_id) => {
                let is_active = self
                    .active
                    .as_ref()
                    .is_some_and(|active| active.message_id == message_id);
                if let Some(error) = error {
                    if is_active {
                        return self
                            .finish_turn(
                                TurnStatus::Failed,
                                None,
                                Some(format!("Codex rejected turn/start: {error}")),
                                None,
                            )
                            .await;
                    }
                    update_message(&self.dir, &message_id, |r| {
                        r.fail(
                            MessageState::Error,
                            format!("Codex rejected turn/start: {error}"),
                        );
                    })?;
                    return Ok(());
                }
                let turn = result
                    .pointer("/turn/id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let started = match (turn, self.active.as_mut()) {
                    (Some(turn), Some(active)) if active.message_id == message_id => {
                        Some(active.turn_id.get_or_insert(turn).clone())
                    }
                    _ => None,
                };
                if let Some(turn) = started {
                    self.record_turn(&message_id, &turn)?;
                }
            }
            Pending::Steer(message_id) => {
                if let Some(error) = error {
                    update_message(&self.dir, &message_id, |r| {
                        r.fail(
                            MessageState::Error,
                            format!("Codex rejected the steer: {error}"),
                        );
                    })?;
                    return Ok(());
                }
                let turn = result
                    .get("turnId")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let record = load_message(&self.dir, &message_id)?;
                let joined = match self.active.as_mut() {
                    Some(active)
                        if active.turn_id == record.expected_turn_id
                            && (turn.is_none() || active.turn_id == turn) =>
                    {
                        active.steers.push(message_id.clone());
                        true
                    }
                    _ => false,
                };
                update_message(&self.dir, &message_id, |r| {
                    r.turn_id = turn.clone();
                    r.native_acknowledged = true;
                    if !joined {
                        r.result =
                            Some("the steer was accepted for a turn that had already ended".into());
                        r.transition(MessageState::Completed);
                    }
                })?;
            }
            Pending::Interrupt(message_id) => {
                if let Some(error) = error {
                    update_message(&self.dir, &message_id, |r| {
                        r.fail(
                            MessageState::Error,
                            format!("Codex rejected the interrupt: {error}"),
                        );
                    })?;
                    return Ok(());
                }
                let record = load_message(&self.dir, &message_id)?;
                match self.active.as_mut() {
                    Some(active) if control_targets_turn(&record, active) => {
                        active.interrupts.push(message_id.clone())
                    }
                    _ => {
                        update_message(&self.dir, &message_id, |r| {
                            r.result = Some("the turn had already ended".into());
                            r.transition(MessageState::Completed);
                        })?;
                        return Ok(());
                    }
                }
                update_message(&self.dir, &message_id, |r| r.native_acknowledged = true)?;
            }
        }
        Ok(())
    }

    async fn on_codex_notification(
        &mut self,
        peer: &mut Peer,
        method: &str,
        params: Value,
    ) -> anyhow::Result<()> {
        if matches!(
            method,
            "turn/started"
                | "turn/completed"
                | "item/started"
                | "item/completed"
                | "item/agentMessage/delta"
                | "thread/tokenUsage/updated"
        ) && params.get("threadId").and_then(Value::as_str)
            != self.state.native_thread_id.as_deref()
        {
            log(format!("ignored {method} for another native thread"));
            return Ok(());
        }
        match method {
            "turn/started" => {
                let turn = params
                    .pointer("/turn/id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let started = match (turn, self.active.as_mut()) {
                    (Some(turn), Some(active)) if active.turn_id.is_none() => {
                        active.turn_id = Some(turn.clone());
                        Some((active.message_id.clone(), turn))
                    }
                    _ => None,
                };
                if let Some((message_id, turn)) = started {
                    self.record_turn(&message_id, &turn)?;
                }
            }
            "item/agentMessage/delta" => {
                if let (Some(delta), Some(active)) =
                    (stream_events::codex_delta(&params), self.active.as_mut())
                {
                    let turn = params.get("turnId").and_then(Value::as_str);
                    if turn.is_none()
                        || active.turn_id.is_none()
                        || active.turn_id.as_deref() == turn
                    {
                        active.streamed_delta = true;
                        stream_events::emit_delta(&active.message_id, delta);
                    }
                }
            }
            "item/started" => {
                if let Some(item) = params.get("item") {
                    if let Some(line) = codex_activity(item, false) {
                        log(line);
                    }
                    if let (Some((id, kind, label)), Some(active)) =
                        (stream_events::codex_tool(item), self.active.as_ref())
                    {
                        stream_events::emit_tool_start(&active.message_id, &id, kind, &label);
                    }
                }
            }
            "item/completed" => {
                if let Some(item) = params.get("item") {
                    if let Some(line) = codex_activity(item, true) {
                        log(line);
                    }
                    if let (Some((id, _kind, label)), Some(active)) =
                        (stream_events::codex_tool(item), self.active.as_ref())
                    {
                        let ok = item.get("status").and_then(Value::as_str) != Some("failed");
                        stream_events::emit_tool_end(&active.message_id, &id, ok, &label);
                    }
                }
                if params.pointer("/item/type").and_then(Value::as_str) == Some("agentMessage")
                    && let Some(text) = params.pointer("/item/text").and_then(Value::as_str)
                {
                    log(format!("says: {}", preview(text)));
                }
                if params.pointer("/item/type").and_then(Value::as_str) == Some("agentMessage")
                    && let Some(text) = params.pointer("/item/text").and_then(Value::as_str)
                    && let Some(active) = self.active.as_mut()
                {
                    let turn = params.get("turnId").and_then(Value::as_str);
                    if turn.is_none()
                        || active.turn_id.is_none()
                        || active.turn_id.as_deref() == turn
                    {
                        active.texts.clear();
                        active.texts.push(text.to_owned());
                    }
                }
            }
            "thread/tokenUsage/updated" => {
                if let Some(active) = self.active.as_mut() {
                    active.usage = params.get("tokenUsage").cloned();
                }
            }
            "turn/completed" => {
                let turn = params
                    .pointer("/turn/id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let Some(active) = self.active.as_mut() else {
                    log(format!(
                        "ignored turn/completed for {turn:?} without an active turn"
                    ));
                    return Ok(());
                };
                if let (Some(expected), Some(turn)) = (&active.turn_id, &turn)
                    && expected != turn
                {
                    log(format!(
                        "ignored turn/completed for turn {turn}; the active turn is {expected}"
                    ));
                    return Ok(());
                }
                if active.turn_id.is_none() {
                    active.turn_id = turn;
                }
                let result = active.texts.last().cloned();
                let usage = active.usage.clone();
                let (status, error) = codex_turn_outcome(
                    &params,
                    active,
                    &self.config.model,
                    self.config.effort.as_deref(),
                );
                self.finish_turn(status, result, error, usage).await?;
            }
            "error" => self.on_codex_error(peer, &params).await?,
            _ => {}
        }
        Ok(())
    }

    /// Codex's `error` notification. Its reason, free of credential
    /// material, goes to the session log. A refusal Codex will retry ends the
    /// turn at once: the driver interrupts it, and the turn ends failed with
    /// that refusal ([`codex_turn_outcome`]). A final error is kept for a
    /// turn that then ends with no reply. Nothing is ever retried by the
    /// driver.
    async fn on_codex_error(&mut self, peer: &mut Peer, params: &Value) -> anyhow::Result<()> {
        if params
            .get("threadId")
            .and_then(Value::as_str)
            .is_some_and(|thread| Some(thread) != self.state.native_thread_id.as_deref())
        {
            log("ignored an error for another native thread");
            return Ok(());
        }
        let model = self.config.model.as_str();
        let effort = self.config.effort.as_deref();
        let error = params.get("error").cloned().unwrap_or(Value::Null);
        let reason = turn_failure::codex_failure(&error, model, effort);
        let will_retry = params.get("willRetry").and_then(Value::as_bool) == Some(true);
        let refusal = turn_failure::codex_retry_refusal(params, model, effort);
        log(match (&refusal, will_retry) {
            (Some(refusal), _) => format!("Codex reported a refusal; ending the turn: {refusal}"),
            (None, true) => format!("Codex is retrying after: {reason}"),
            (None, false) => format!("Codex reported: {reason}"),
        });
        let Some(active) = self.active.as_mut() else {
            return Ok(());
        };
        let turn = params.get("turnId").and_then(Value::as_str);
        if turn.is_some_and(|turn| active.turn_id.as_deref().is_some_and(|id| id != turn)) {
            return Ok(());
        }
        if !will_retry {
            active.failure.get_or_insert(reason);
            return Ok(());
        }
        let Some(refusal) = refusal else {
            return Ok(());
        };
        if active.failure.is_some() {
            return Ok(());
        }
        active.failure = Some(refusal);
        let Some(turn) = active.turn_id.clone().or_else(|| turn.map(str::to_owned)) else {
            return Ok(());
        };
        let thread = self.thread_id()?;
        self.pending.insert(peer.next_id, Pending::Refusal);
        let request = peer
            .request(
                "turn/interrupt",
                json!({"threadId": thread, "turnId": turn}),
            )
            .await?;
        debug_assert!(self.pending.contains_key(&request));
        Ok(())
    }

    async fn on_claude(&mut self, peer: &mut Peer, value: Value) -> anyhow::Result<()> {
        if let Some(session) = value.get("session_id").and_then(Value::as_str)
            && self.state.native_thread_id.as_deref() != Some(session)
        {
            anyhow::bail!(
                "Claude reported a different conversation ID; the saved conversation was not replaced"
            );
        }
        match value
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
        {
            "system" => {
                if value.get("subtype").and_then(Value::as_str) == Some("init")
                    && let Some(session) = value.get("session_id").and_then(Value::as_str)
                {
                    debug_assert_eq!(self.state.native_thread_id.as_deref(), Some(session));
                    self.state.native_thread_established = true;
                    self.persist_state()?;
                }
            }
            "user" => {
                let replay = content_text(&value);
                let acknowledged = match self.active.as_mut() {
                    Some(active)
                        if !active.acknowledged
                            && replay.as_deref() == Some(active.text.as_str()) =>
                    {
                        active.acknowledged = true;
                        Some(active.message_id.clone())
                    }
                    _ => None,
                };
                if let Some(message_id) = acknowledged {
                    update_message(&self.dir, &message_id, |r| r.native_acknowledged = true)?;
                }
            }
            "stream_event" => {
                if let (Some(event), Some(active)) = (
                    stream_events::claude_stream_event(&value),
                    self.active.as_mut(),
                ) {
                    match event {
                        stream_events::ClaudeStreamEvent::Delta(text) => {
                            active.streamed_delta = true;
                            stream_events::emit_delta(&active.message_id, &text);
                        }
                        stream_events::ClaudeStreamEvent::ToolStart { id, kind, label } => {
                            stream_events::emit_tool_start(&active.message_id, &id, kind, &label);
                        }
                        stream_events::ClaudeStreamEvent::ToolEnd { id } => {
                            stream_events::emit_tool_end(&active.message_id, &id, true, "");
                        }
                    }
                }
            }
            "assistant" => {
                for line in claude_activity(&value) {
                    log(line);
                }
                if let Some(active) = self.active.as_ref() {
                    for (id, kind, label) in stream_events::claude_assistant_tools(&value) {
                        stream_events::emit_tool_start(&active.message_id, &id, kind, &label);
                        stream_events::emit_tool_end(&active.message_id, &id, true, &label);
                    }
                }
                if let Some(text) = content_text(&value)
                    && let Some(active) = self.active.as_mut()
                {
                    active.texts.clear();
                    active.texts.push(text);
                }
            }
            "result" => {
                let Some(active) = self.active.as_ref() else {
                    log("ignored a Claude result without an active turn");
                    return Ok(());
                };
                let subtype = value
                    .get("subtype")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let is_error = value
                    .get("is_error")
                    .and_then(Value::as_bool)
                    .unwrap_or(subtype != "success");
                let text = value
                    .get("result")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| active.texts.last().cloned());
                let usage = json!({
                    "usage": value.get("usage"),
                    "total_cost_usd": value.get("total_cost_usd"),
                    "duration_ms": value.get("duration_ms"),
                    "num_turns": value.get("num_turns"),
                });
                let (status, error) = if subtype == "success" && !is_error {
                    (TurnStatus::Completed, None)
                } else if !active.interrupts.is_empty() {
                    (TurnStatus::Interrupted, None)
                } else {
                    let errors = value
                        .get("errors")
                        .and_then(Value::as_array)
                        .map(|errors| {
                            errors
                                .iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join("; ")
                        })
                        .filter(|errors| !errors.is_empty());
                    let detail = errors.or_else(|| text.clone()).unwrap_or_default();
                    (
                        TurnStatus::Failed,
                        Some(turn_failure::claude_failure(
                            subtype,
                            &detail,
                            &self.config.model,
                        )),
                    )
                };
                self.finish_turn(status, text, error, Some(usage)).await?;
            }
            "control_response" => {
                let response = value.get("response").cloned().unwrap_or(Value::Null);
                let Some(request_id) = response.get("request_id").and_then(Value::as_str) else {
                    return Ok(());
                };
                let Some(message_id) = self.control_pending.remove(request_id) else {
                    return Ok(());
                };
                if response.get("subtype").and_then(Value::as_str) == Some("success") {
                    let record = load_message(&self.dir, &message_id)?;
                    match self.active.as_mut() {
                        Some(active) if control_targets_turn(&record, active) => {
                            active.interrupts.push(message_id.clone());
                            update_message(&self.dir, &message_id, |r| {
                                r.native_acknowledged = true
                            })?;
                        }
                        _ => {
                            update_message(&self.dir, &message_id, |r| {
                                r.result = Some("the turn had already ended".into());
                                r.transition(MessageState::Completed);
                            })?;
                        }
                    }
                } else {
                    let error = response
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("rejected")
                        .to_owned();
                    update_message(&self.dir, &message_id, |r| {
                        r.fail(
                            MessageState::Error,
                            format!("Claude rejected the interrupt: {error}"),
                        );
                    })?;
                }
            }
            "control_request" => {
                let request_id = value.get("request_id").cloned().unwrap_or(Value::Null);
                let subtype = value
                    .pointer("/request/subtype")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                log(format!("declined Claude control request {subtype}"));
                peer.send(&json!({
                    "type": "control_response",
                    "response": {
                        "subtype": "error",
                        "request_id": request_id,
                        "error": format!("the Codewire driver does not handle {subtype}"),
                    },
                }))
                .await?;
            }
            _ => {}
        }
        Ok(())
    }

    async fn on_agy(&mut self, peer: &mut Peer, value: Value) -> anyhow::Result<()> {
        let method = value
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let id = value.get("id").cloned();

        // Server-to-client JSON-RPC request (e.g. session/request_permission).
        if let (Some(method), Some(request_id)) = (method.as_deref(), id.as_ref()) {
            peer.send(&agy_acp_request_response(method, request_id.clone()))
                .await?;
            return Ok(());
        }

        // JSON-RPC response to our `session/prompt` request.
        if method.is_none()
            && let Some(response_id) = id.as_ref().and_then(Value::as_u64)
        {
            match self.pending.remove(&response_id) {
                Some(Pending::AgyPrompt(message_id)) => {
                    let text = self
                        .active
                        .as_ref()
                        .filter(|active| active.message_id == message_id)
                        .and_then(|active| {
                            (!active.texts.is_empty()).then(|| active.texts.concat())
                        });
                    if let Some(error) = value.get("error") {
                        let detail = turn_failure::sanitize(&rpc_error_text(error));
                        return self
                            .finish_turn(TurnStatus::Failed, text, Some(detail), None)
                            .await;
                    }
                    let result = value.get("result").unwrap_or(&Value::Null);
                    let stop_reason = result
                        .get("stopReason")
                        .and_then(Value::as_str)
                        .unwrap_or("end_turn");
                    let usage = result.get("usage").cloned();
                    let (status, error) = match stop_reason {
                        "cancelled" => (TurnStatus::Interrupted, None),
                        "refusal" => (
                            TurnStatus::Failed,
                            Some("Antigravity refused the prompt".to_owned()),
                        ),
                        _ => (TurnStatus::Completed, None),
                    };
                    return self.finish_turn(status, text, error, usage).await;
                }
                _ => return Ok(()),
            }
        }

        // JSON-RPC `session/update` notification.
        if method.as_deref() == Some("session/update") {
            let Some(event) = stream_events::agy_acp_update(&value) else {
                return Ok(());
            };
            match event {
                stream_events::AgyStreamEvent::Delta(delta) => {
                    if let Some(active) = self.active.as_mut() {
                        active.streamed_delta = true;
                        stream_events::emit_delta(&active.message_id, &delta);
                        active.texts.push(delta);
                    }
                }
                stream_events::AgyStreamEvent::ToolStart { id, kind, label } => {
                    log(format!("tool {label}"));
                    if let Some(active) = self.active.as_ref() {
                        stream_events::emit_tool_start(&active.message_id, &id, kind, &label);
                    }
                }
                stream_events::AgyStreamEvent::ToolEnd {
                    id,
                    kind,
                    label,
                    ok,
                    summary,
                } => {
                    log(format!("tool {label}"));
                    if let Some(active) = self.active.as_ref() {
                        stream_events::emit_tool_start(&active.message_id, &id, kind, &label);
                        stream_events::emit_tool_end(&active.message_id, &id, ok, &summary);
                    }
                }
            }
        }
        Ok(())
    }

    async fn on_pi(&mut self, value: Value) -> anyhow::Result<()> {
        match value
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
        {
            "ready" => Ok(()),
            "turn_start" => {
                if let Some(turn_id) = value
                    .get("turn_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    && let Some(active) = self.active.as_mut()
                {
                    active.turn_id = Some(turn_id.clone());
                    active.acknowledged = true;
                    let msg_id = active.message_id.clone();
                    self.record_turn(&msg_id, &turn_id)?;
                }
                Ok(())
            }
            "delta" => {
                if let Some(delta) = value.get("text").and_then(Value::as_str)
                    && !delta.is_empty()
                    && let Some(active) = self.active.as_mut()
                {
                    active.streamed_delta = true;
                    stream_events::emit_delta(&active.message_id, delta);
                    active.texts.push(delta.to_owned());
                }
                Ok(())
            }
            "tool_start" => {
                let id = value
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .unwrap_or("tool");
                let name = value.get("name").and_then(Value::as_str).unwrap_or("tool");
                log(format!("tool {name}"));
                if let Some(active) = self.active.as_ref() {
                    stream_events::emit_tool_start(&active.message_id, id, "tool", name);
                }
                Ok(())
            }
            "tool_end" => {
                let id = value
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .unwrap_or("tool");
                let name = value.get("name").and_then(Value::as_str).unwrap_or("tool");
                let ok = !value
                    .get("failed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(active) = self.active.as_ref() {
                    stream_events::emit_tool_end(&active.message_id, id, ok, name);
                }
                Ok(())
            }
            "inbox" => {
                if let Some(items) = value.get("items") {
                    stream_events::emit_inbox(items);
                }
                Ok(())
            }
            "turn_end" => {
                let Some(active) = self.active.as_ref() else {
                    return Ok(());
                };
                let text = (!active.texts.is_empty()).then(|| active.texts.concat());
                let status_str = value
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("completed");
                let (status, error) = match status_str {
                    "completed" => (TurnStatus::Completed, None),
                    "interrupted" | "aborted" => (TurnStatus::Interrupted, None),
                    _ => {
                        let detail = value
                            .get("reason")
                            .and_then(Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or("Pi Durable turn failed");
                        (TurnStatus::Failed, Some(turn_failure::sanitize(detail)))
                    }
                };
                self.finish_turn(status, text, error, None).await
            }
            "error" => {
                let detail = value
                    .get("message")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("Pi Durable runner error");
                log(format!("pi error: {}", turn_failure::sanitize(detail)));
                if self.active.is_some() {
                    self.finish_turn(
                        TurnStatus::Failed,
                        None,
                        Some(turn_failure::sanitize(detail)),
                        None,
                    )
                    .await?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn finish_turn(
        &mut self,
        status: TurnStatus,
        result: Option<String>,
        error: Option<String>,
        usage: Option<Value>,
    ) -> anyhow::Result<()> {
        let Some(active) = self.active.take() else {
            return Ok(());
        };
        let state = status.message_state();
        let (result, truncated) = match result {
            Some(result) => {
                let (result, truncated) = truncate_utf8(&result, MAX_RESULT_BYTES);
                (Some(result), truncated)
            }
            None => (None, false),
        };
        let turn_id = active.turn_id.clone();
        let main = update_message(&self.dir, &active.message_id, |r| {
            if turn_id.is_some() {
                r.turn_id = turn_id.clone();
            }
            r.result = result.clone();
            r.result_truncated = truncated;
            r.usage = usage.clone();
            if let Some(error) = &error {
                r.error = Some(error.clone());
            }
            r.transition(state);
        })?;
        for steer in &active.steers {
            update_message(&self.dir, steer, |r| {
                r.result = result.clone();
                r.result_truncated = truncated;
                if let Some(error) = &error {
                    r.error = Some(error.clone());
                }
                r.transition(state);
            })?;
        }
        for interrupt in &active.interrupts {
            update_message(&self.dir, interrupt, |r| {
                r.result = Some(format!(
                    "turn {} ended as {}",
                    turn_id.as_deref().unwrap_or(active.message_id.as_str()),
                    state.name()
                ));
                r.transition(MessageState::Completed);
            })?;
        }
        self.state.phase = DriverPhase::Idle;
        self.state.active_message_id = None;
        self.state.current_turn_id = None;
        // The conversation's latest outcome: a failed turn names its reason
        // until a later turn completes (#2982).
        match state {
            MessageState::Error => self.state.last_error = error.clone(),
            MessageState::Completed => self.state.last_error = None,
            _ => {}
        }
        self.persist_state()?;
        if !active.streamed_delta
            && let Some(reply) = main.result.as_deref().filter(|reply| !reply.is_empty())
        {
            stream_events::emit_delta(&main.id, reply);
        }
        stream_events::emit_turn_end(
            &main.id,
            main.state.name(),
            main.error.as_deref(),
            main.usage.as_ref(),
        );
        log(format!("message {} {}", main.id, main.state.name()));
        if let Some(reply) = main
            .result
            .as_deref()
            .filter(|reply| !reply.trim().is_empty())
        {
            eprintln!("{reply}");
        }
        self.notify_parent(&main).await;
        Ok(())
    }

    async fn lose_peer(
        &mut self,
        peer: &mut Peer,
        reason: String,
        stopping: bool,
    ) -> anyhow::Result<()> {
        let status = peer.stop().await;
        let cleanup_confirmed = status.is_some();
        let reason = match status {
            Some(status) => format!("{reason} (native agent {status})"),
            None => format!(
                "{reason}; the agent's cleanup is unknown; it is not restarted while its processes may still be running. Stopping and starting the environment ends them, and then it can be restarted"
            ),
        };
        if self.config.agent == AgentKind::Noel {
            self.set_aside_unknown(&reason).await;
        }
        let mut issued: Vec<String> = self
            .pending
            .drain()
            .filter_map(|(_, pending)| match pending {
                Pending::Steer(id) | Pending::Interrupt(id) => Some(id),
                Pending::TurnStart(_) | Pending::AgyPrompt(_) | Pending::Refusal => None,
            })
            .collect();
        issued.extend(self.control_pending.drain().map(|(_, id)| id));
        let active = self.active.take();
        if let Some(active) = &active {
            issued.extend(active.steers.iter().cloned());
            issued.extend(active.interrupts.iter().cloned());
        }
        for id in issued {
            if let Err(error) = update_message(&self.dir, &id, |r| {
                r.fail(MessageState::Unknown, reason.clone());
            }) {
                log(format!(
                    "could not record message {id} as unknown: {error:#}"
                ));
            }
        }
        if let Some(active) = active {
            // A message the environment's takedown paused stays paused for
            // the next start.
            match update_message(&self.dir, &active.message_id, |r| {
                if r.state != MessageState::Paused {
                    r.fail(
                        MessageState::Unknown,
                        format!("{reason}; the turn outcome is unknown and is not replayed"),
                    );
                }
            }) {
                Ok(record) if record.state.is_terminal() => {
                    stream_events::emit_turn_end(
                        &record.id,
                        record.state.name(),
                        record.error.as_deref(),
                        None,
                    );
                    self.notify_parent(&record).await;
                }
                Ok(record) => log(format!(
                    "message {} stays {}",
                    record.id,
                    state_label(&record)
                )),
                Err(error) => log(format!(
                    "could not record message {} as unknown: {error:#}",
                    active.message_id
                )),
            }
        }
        // Queued messages were never issued; they stay accepted for the next start.
        self.state.phase = if stopping && cleanup_confirmed {
            DriverPhase::Stopped
        } else {
            DriverPhase::Failed
        };
        self.state.last_error = (!stopping || !cleanup_confirmed).then(|| reason.clone());
        self.state.active_message_id = None;
        self.state.current_turn_id = None;
        if let Err(error) = self.persist_state() {
            log(format!("could not persist driver state: {error:#}"));
        }
        log(&reason);
        if stopping && cleanup_confirmed {
            Ok(())
        } else {
            Err(anyhow::anyhow!(reason))
        }
    }

    fn notification_text(&self, source: &MessageRecord) -> String {
        pause::final_notice_text(self.environment.id(), &self.config, &self.binding, source)
    }

    fn set_notification(
        &self,
        source_id: &str,
        notification: &ParentNotification,
        state: NotificationState,
        detail: Option<String>,
    ) -> anyhow::Result<()> {
        update_message(&self.dir, source_id, |r| {
            let mut notification = notification.clone();
            notification.state = state;
            notification.detail = detail;
            notification.updated_at = now();
            r.notification = Some(notification);
        })?;
        Ok(())
    }

    async fn notify_parent(&mut self, source: &MessageRecord) {
        if let Err(error) = self.try_notify_parent(source).await {
            log(format!(
                "parent notification for message {} failed: {error:#}",
                source.id
            ));
            if let Some(parent) = &self.config.parent {
                let notification = ParentNotification {
                    message_id: notification_id(&source.id),
                    parent_session_id: parent.session_id.clone(),
                    parent_driver_id: parent.driver_id.clone(),
                    state: NotificationState::Error,
                    detail: None,
                    updated_at: now(),
                };
                let _ = self.set_notification(
                    &source.id,
                    &notification,
                    NotificationState::Error,
                    Some(format!("{error:#}")),
                );
            }
        }
    }

    async fn try_notify_parent(&mut self, source: &MessageRecord) -> anyhow::Result<()> {
        let Some(parent) = self.config.parent.clone() else {
            return Ok(());
        };
        if !source.action.starts_turn() || !source.state.is_terminal() {
            return Ok(());
        }
        if let Some(current) = self.member_generation()? {
            anyhow::ensure!(
                source
                    .member_launch_generation
                    .is_some_and(|g| g > 0 && g <= current),
                "member child result has no original birth proof"
            );
        }
        let notification = ParentNotification {
            message_id: notification_id(&source.id),
            parent_session_id: parent.session_id.clone(),
            parent_driver_id: parent.driver_id.clone(),
            state: NotificationState::Pending,
            detail: None,
            updated_at: now(),
        };
        let parent_dir = driver_dir(&self.environment, &parent.driver_id)?;
        #[cfg(target_os = "linux")]
        host_control::admit_parent_notification(
            &self.environment,
            &self.config.driver_id,
            &parent.driver_id,
        )?;
        #[cfg(target_os = "linux")]
        let platform_parent = platform_control::parent_generation(
            &self.environment,
            &self.config.driver_id,
            &parent.driver_id,
        )?;
        #[cfg(target_os = "linux")]
        if let Some(context) = &self.platform {
            anyhow::ensure!(
                source
                    .platform_launch_generation
                    .is_some_and(|g| g > 0 && g <= context.generation)
                    && source.member_launch_generation.is_none(),
                "platform child result has no original generation"
            );
        }
        // Deliver only to the canonical parent bound at launch; never via aliases.
        let binding: AgentBinding = read_record(&parent_dir.join("binding.json"))?;
        if binding.driver_id != parent.driver_id || binding.session_id != parent.session_id {
            anyhow::bail!(
                "the parent conversation binding changed; the notification was not redirected"
            );
        }
        let mut record = MessageRecord::new(
            &parent.driver_id,
            &parent.session_id,
            MessageAction::Notification,
            self.notification_text(source),
        );
        record.id = notification.message_id.clone();
        #[cfg(target_os = "linux")]
        {
            record.member_launch_generation = host_control::parent_generation(
                &self.environment,
                &self.config.driver_id,
                &parent.driver_id,
            )?;
            record.platform_launch_generation = platform_parent;
        }
        record.source = Some(MessageSource {
            session_id: self.binding.session_id.clone(),
            driver_id: self.config.driver_id.clone(),
            message_id: source.id.clone(),
        });
        if !create_message(&parent_dir, &record)? {
            self.set_notification(
                &source.id,
                &notification,
                NotificationState::Pending,
                Some(
                    "created by an earlier driver run; the parent adopts it from its inbox".into(),
                ),
            )?;
            return Ok(());
        }
        self.set_notification(&source.id, &notification, NotificationState::Pending, None)?;
        #[cfg(target_os = "linux")]
        if self.member_generation()?.is_some() {
            // The target-owned parent adopts this original-birth notification
            // from its inbox. Never start/contact a daemon from a member driver
            // or confuse durable queueing with pipe/native acceptance.
            self.set_notification(
                &source.id,
                &notification,
                NotificationState::Pending,
                Some(
                    "queued in the canonical member parent inbox; adoption remains pending".into(),
                ),
            )?;
            return Ok(());
        }
        let Some(environment) = self.environment.host() else {
            self.set_notification(
                &source.id,
                &notification,
                NotificationState::Pending,
                Some(
                    "queued in the canonical parent inbox; the guest parent adopts it when ready"
                        .into(),
                ),
            )?;
            return Ok(());
        };
        let parent_view = host_target(environment).get(&parent.session_id).await;
        let parent_state = match &parent_view {
            Ok(view) if session_running(view) => None,
            Ok(view) => Some(view.state.clone()),
            Err(error) => Some(format!("unavailable ({error:#})")),
        };
        if let Some(parent_state) = parent_state {
            update_message(&parent_dir, &record.id, |r| {
                r.transition(MessageState::Undelivered);
            })?;
            self.set_notification(
                &source.id,
                &notification,
                NotificationState::Undelivered,
                Some(format!(
                    "parent session is {parent_state}; the parent conversation adopts the notification when it runs again"
                )),
            )?;
            return Ok(());
        }
        let line = control_line(&parent.driver_id, &record.id)?;
        // The parent hears of a pause before the final state: a pause notice
        // it has not adopted yet is written to its pipe first.
        let pause_line = source
            .pause_notification
            .as_ref()
            .and_then(|notice| load_message(&parent_dir, &notice.message_id).ok())
            .filter(|notice| notice.state.rank() < MessageState::Accepted.rank())
            .map(|notice| control_line(&parent.driver_id, &notice.id))
            .transpose()?;
        let sent = match host_session_client(environment).await {
            Ok(client) => {
                if let Some(pause_line) = pause_line {
                    let _ = client.send_input(&parent.session_id, pause_line).await;
                }
                client
                    .send_input(&parent.session_id, line)
                    .await
                    .map_err(|error| {
                        let definitive = send_error_is_definitive(&error);
                        (definitive, error.to_string())
                    })
            }
            Err(error) => Err((true, format!("{error:#}"))),
        };
        match sent {
            Ok(()) => {
                update_message(&parent_dir, &record.id, |r| {
                    r.transition(MessageState::PipeWritten);
                })?;
                self.set_notification(
                    &source.id,
                    &notification,
                    NotificationState::PipeWritten,
                    None,
                )?;
            }
            Err((true, error)) => {
                update_message(&parent_dir, &record.id, |r| {
                    r.transition(MessageState::Undelivered);
                })?;
                self.set_notification(
                    &source.id,
                    &notification,
                    NotificationState::Undelivered,
                    Some(format!(
                        "not delivered ({error}); the parent adopts it from its inbox"
                    )),
                )?;
            }
            Err((false, error)) => {
                // The pipe line is never resent. The parent's single accepted
                // transition still admits the persisted record at most once.
                self.set_notification(
                    &source.id,
                    &notification,
                    NotificationState::Unknown,
                    Some(format!("pipe write outcome unknown ({error}); not resent")),
                )?;
            }
        }
        Ok(())
    }
}

async fn claude_control_probe(peer: &mut Peer, request_id: &str) -> anyhow::Result<bool> {
    loop {
        match peer.events.recv().await {
            Some(NativeLine::Json(value)) => {
                if value.get("type").and_then(Value::as_str) == Some("control_response")
                    && value
                        .pointer("/response/request_id")
                        .and_then(Value::as_str)
                        == Some(request_id)
                {
                    return Ok(value.pointer("/response/subtype").and_then(Value::as_str)
                        == Some("success"));
                }
            }
            Some(NativeLine::Invalid(reason)) => log(reason),
            Some(NativeLine::Closed(_)) | None => {
                anyhow::bail!(
                    "the installed Claude CLI exited during startup; inspect its stderr above"
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_running_command(command: &[&str]) -> EnvironmentSessionView {
        EnvironmentSessionView {
            session_id: "session".into(),
            name: String::new(),
            parent_session_id: String::new(),
            cleanup_unknown: false,
            started_at: String::new(),
            launch_generation: 1,
            state: "running".into(),
            command: command.iter().map(|arg| (*arg).to_owned()).collect(),
            working_dir: String::new(),
            pty: false,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            status_message: String::new(),
        }
    }

    /// #2710: a platform managed driver runs in its Linux Sandbox, so a cw on
    /// any OS, macOS included, sees its session as managed.
    #[test]
    fn a_platform_managed_driver_is_managed_on_every_client_os() {
        let environment = uuid::Uuid::new_v4().to_string();
        let driver = uuid::Uuid::new_v4().to_string();
        let platform = [
            "/codewire/bin/cw",
            "__platform-agent-driver",
            "--environment",
            environment.as_str(),
            "--driver-id",
            driver.as_str(),
        ];
        assert!(is_managed_session(&session_running_command(&platform)));
        assert!(is_managed_session(&session_running_command(&[
            "cw",
            DRIVER_COMMAND,
            "--environment",
            "env",
        ])));
        assert!(!is_managed_session(&session_running_command(&[
            "bash", "-l"
        ])));
    }

    #[cfg(target_os = "linux")]
    mod linux_tests {
        use super::*;

        #[test]
        fn only_noel_interrupts_its_run_before_a_stop() {
            assert!(AgentKind::Noel.interrupts_before_stop());
            assert!(!AgentKind::Codex.interrupts_before_stop());
            assert!(!AgentKind::Claude.interrupts_before_stop());
            assert!(!AgentKind::Agy.interrupts_before_stop());
        }

        #[tokio::test]
        async fn agy_acp_driver_handles_handshake_streaming_cancel_and_resume() {
            use std::os::unix::fs::PermissionsExt as _;

            let temp = tempfile::tempdir().expect("tempdir");
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let agents_root = temp.path().join("agents");
            fs::create_dir_all(&agents_root).unwrap();
            fs::set_permissions(&agents_root, fs::Permissions::from_mode(0o700)).unwrap();
            let driver_id = uuid::Uuid::new_v4().to_string();
            let session_id = format!("session-{driver_id}");
            let environment = DriverEnvironment::Host(HostEnvironment {
                id: uuid::Uuid::new_v4().to_string(),
                name: "synthetic-host".into(),
                path: temp.path().join("work"),
                created_at: now(),
                state: "running".into(),
                network: None,
                network_access: None,
                runtime_root: Some(temp.path().to_path_buf()),
            });
            let raw_dir = agents_root.join(&driver_id);
            fs::create_dir_all(raw_dir.join("messages")).unwrap();
            fs::create_dir_all(raw_dir.join("outbox")).unwrap();
            fs::set_permissions(&raw_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(raw_dir.join("messages"), fs::Permissions::from_mode(0o700))
                .unwrap();
            fs::set_permissions(raw_dir.join("outbox"), fs::Permissions::from_mode(0o700)).unwrap();
            let dir = driver_dir(&environment, &driver_id).unwrap();
            let work = temp.path().join("work");
            fs::create_dir_all(&work).unwrap();

            let fake_agy = temp.path().join("fake-agy");
            let log_file = temp.path().join("rpc.log");
            let script = format!(
                r#"#!/usr/bin/env python3
import json, sys

log_path = {log_path:?}
session_id = "9ec58bfd-4d67-4f5e-83a5-9d907e9c6b1f"
active_prompt_id = None

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    with open(log_path, "a") as f:
        f.write(msg.get("method", "") + "\n")
    method = msg.get("method")
    rid = msg.get("id")
    params = msg.get("params", {{}})
    if method == "initialize":
        send({{"jsonrpc": "2.0", "id": rid, "result": {{"protocolVersion": 1, "agentCapabilities": {{"loadSession": True}}}}}})
    elif method == "session/new":
        send({{"jsonrpc": "2.0", "id": rid, "result": {{"sessionId": session_id}}}})
    elif method == "session/resume":
        send({{"jsonrpc": "2.0", "id": rid, "result": {{"sessionId": params["sessionId"]}}}})
    elif method in ("session/set_model", "session/set_config_option"):
        send({{"jsonrpc": "2.0", "id": rid, "result": {{}}}})
    elif method == "session/prompt":
        text = params["prompt"][0]["text"]
        if "cancel-me" in text:
            active_prompt_id = rid
            send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": session_id, "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "partial..."}}}}}}}})
        else:
            send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": session_id, "update": {{"sessionUpdate": "tool_call", "toolCallId": "c1", "name": "read_file", "kind": "read", "status": "in_progress", "title": "File Cargo.toml"}}}}}})
            send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": session_id, "update": {{"sessionUpdate": "tool_call_update", "toolCallId": "c1", "name": "read_file", "kind": "read", "status": "completed", "title": "File Cargo.toml"}}}}}})
            send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": session_id, "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "Hello ACP"}}}}}}}})
            send({{"jsonrpc": "2.0", "id": rid, "result": {{"stopReason": "end_turn", "usage": {{"totalTokens": 42}}}}}})
    elif method == "session/cancel" and active_prompt_id is not None:
        send({{"jsonrpc": "2.0", "id": active_prompt_id, "result": {{"stopReason": "cancelled"}}}})
        active_prompt_id = None
"#,
                log_path = log_file.to_string_lossy().to_string(),
            );
            fs::write(&fake_agy, script).unwrap();
            fs::set_permissions(&fake_agy, fs::Permissions::from_mode(0o755)).unwrap();

            let mut config = claude_config(Some("max"));
            config.driver_id = driver_id.clone();
            config.agent = AgentKind::Agy;
            config.program = fake_agy;
            config.model = "gemini-4-neon-high".into();
            config.working_dir = work.to_string_lossy().into_owned();
            let binding = AgentBinding {
                driver_id: driver_id.clone(),
                session_id: session_id.clone(),
                bound_at: now(),
            };
            let state = DriverState {
                version: 1,
                driver_id: driver_id.clone(),
                agent: AgentKind::Agy,
                phase: DriverPhase::Starting,
                native_thread_id: None,
                native_thread_established: false,
                current_turn_id: None,
                active_message_id: None,
                queued: 0,
                capabilities: AgentCapabilities {
                    steer: false,
                    interrupt: false,
                    resume: false,
                    note: String::new(),
                },
                policy: AGY_POLICY.into(),
                last_error: None,
                started_at: now(),
                updated_at: now(),
            };
            write_private_json(&dir.join("config.json"), &config).unwrap();
            write_private_json(&dir.join("binding.json"), &binding).unwrap();
            write_private_json(&dir.join("state.json"), &state).unwrap();

            let mut driver = Driver {
                platform: None,
                environment,
                dir: dir.clone(),
                config: config.clone(),
                binding: binding.clone(),
                state,
                started_at: now(),
                active: None,
                queue: VecDeque::new(),
                pending: HashMap::new(),
                control_pending: HashMap::new(),
                settled: HashSet::new(),
                stopping: false,
                heartbeat: turn_heartbeat::TurnHeartbeat::default(),
                noel: noel::Recovery::default(),
                cw: None,
                takedown_marker_wait: crate::agents::pause::TAKEDOWN_MARKER_WAIT,
            };

            // 1. Handshake + normal prompt turn
            let mut peer = driver.spawn_peer().unwrap();
            driver.initialize_peer(&mut peer).await.unwrap();
            assert_eq!(
                driver.state.native_thread_id.as_deref(),
                Some("9ec58bfd-4d67-4f5e-83a5-9d907e9c6b1f")
            );
            assert!(driver.state.capabilities.interrupt);
            assert!(driver.state.capabilities.resume);

            let mut msg1 =
                MessageRecord::new(&driver_id, &session_id, MessageAction::Message, "hi".into());
            msg1.transition(MessageState::Accepted);
            write_private_json(&message_path(&dir, &msg1.id), &msg1).unwrap();
            driver.queue.push_back(msg1.id.clone());
            driver.start_next(&mut peer).await.unwrap();
            while driver.active.is_some() {
                if let Some(NativeLine::Json(val)) = peer.events.recv().await {
                    driver.on_native(&mut peer, val).await.unwrap();
                }
            }
            let done1 = load_message(&dir, &msg1.id).unwrap();
            assert_eq!(done1.state, MessageState::Completed);
            assert_eq!(done1.result.as_deref(), Some("Hello ACP"));

            // 2. Mid-turn interrupt via session/cancel
            let mut msg2 = MessageRecord::new(
                &driver_id,
                &session_id,
                MessageAction::Message,
                "cancel-me".into(),
            );
            msg2.transition(MessageState::Accepted);
            write_private_json(&message_path(&dir, &msg2.id), &msg2).unwrap();
            driver.queue.push_back(msg2.id.clone());
            driver.start_next(&mut peer).await.unwrap();
            if let Some(NativeLine::Json(val)) = peer.events.recv().await {
                driver.on_native(&mut peer, val).await.unwrap();
            }
            let mut intr = MessageRecord::new(
                &driver_id,
                &session_id,
                MessageAction::Interrupt,
                String::new(),
            );
            intr.expected_active_message_id = Some(msg2.id.clone());
            write_private_json(&message_path(&dir, &intr.id), &intr).unwrap();
            driver.accept(&mut peer, &intr.id).await.unwrap();
            while driver.active.is_some() {
                if let Some(NativeLine::Json(val)) = peer.events.recv().await {
                    driver.on_native(&mut peer, val).await.unwrap();
                }
            }
            let done2 = load_message(&dir, &msg2.id).unwrap();
            assert_eq!(done2.state, MessageState::Interrupted);
            assert_eq!(done2.result.as_deref(), Some("partial..."));
            let done_intr = load_message(&dir, &intr.id).unwrap();
            assert_eq!(done_intr.state, MessageState::Completed);
            assert!(done_intr.native_acknowledged);
            let _ = peer.stop().await;

            // 3. Restart uses session/resume instead of session/new
            let mut peer2 = driver.spawn_peer().unwrap();
            driver.initialize_peer(&mut peer2).await.unwrap();
            let _ = peer2.stop().await;

            let methods = fs::read_to_string(&log_file).unwrap();
            assert!(methods.contains("session/new"));
            assert!(methods.contains("session/set_model"));
            assert!(methods.contains("session/set_config_option"));
            assert!(methods.contains("session/prompt"));
            assert!(methods.contains("session/cancel"));
            assert!(methods.contains("session/resume"));
        }
    }

    #[test]
    fn a_stop_interrupt_has_one_id_per_active_message() {
        let active = uuid::Uuid::new_v4().to_string();
        let id = stop_interrupt_id(&active);
        assert_eq!(id, stop_interrupt_id(&active));
        assert_eq!(canonical_uuid(&id).unwrap(), id);
        assert_ne!(id, stop_interrupt_id(&uuid::Uuid::new_v4().to_string()));
        assert_ne!(id, notification_id(&active));
        // Notification IDs keep their established derivation.
        assert_eq!(
            notification_id("00000000-0000-4000-8000-000000000001"),
            derived_id("codewire-agent-notification:v1:00000000-0000-4000-8000-000000000001")
        );
        // A message's pause notice is one more record of its own.
        let pause = pause_notification_id(&active);
        assert_eq!(pause, pause_notification_id(&active));
        assert_eq!(canonical_uuid(&pause).unwrap(), pause);
        assert_ne!(pause, notification_id(&active));
        assert_ne!(pause, id);
        assert_ne!(
            pause,
            pause_notification_id(&uuid::Uuid::new_v4().to_string())
        );
    }

    fn running(action: MessageAction) -> MessageRecord {
        let mut record = MessageRecord::new("driver", "session", action, "task".into());
        assert!(record.transition(MessageState::Accepted));
        assert!(record.transition(MessageState::Running));
        record
    }

    #[test]
    fn only_a_running_turn_pauses_and_only_resume_takes_it_back() {
        let reason = PauseReason::EnvironmentStopped;
        // Not before it runs, and never by an ordinary transition.
        let mut record =
            MessageRecord::new("driver", "session", MessageAction::Message, "task".into());
        assert!(!record.pause(reason) && !record.transition(MessageState::Paused));
        assert!(record.transition(MessageState::Accepted));
        assert!(!record.pause(reason) && !record.transition(MessageState::Paused));
        assert_eq!(record.state, MessageState::Accepted);
        // A steer or an interrupt is no turn of its own.
        for action in [MessageAction::Steer, MessageAction::Interrupt] {
            let mut control = running(action);
            assert!(!control.pause(reason));
            assert_eq!(control.state, MessageState::Running);
        }
        for action in [
            MessageAction::Prompt,
            MessageAction::Message,
            MessageAction::Notification,
        ] {
            let mut record = running(action);
            assert!(!record.transition(MessageState::Paused));
            assert!(record.pause(reason));
            assert_eq!(record.state, MessageState::Paused);
            assert_eq!(record.state.name(), "paused");
            // Paused is decided and not an end.
            assert!(!record.state.is_terminal() && record.decided());
            assert!(record.finished_at.is_none() && record.error.is_none());
            assert!(!record.pause(reason));
            // Nothing but resume takes it back, and nothing moves it back.
            assert!(!record.transition(MessageState::Running));
            assert!(!record.transition(MessageState::Accepted));
            // It ends as a running message does.
            for end in [
                MessageState::Completed,
                MessageState::Error,
                MessageState::Interrupted,
                MessageState::Unknown,
            ] {
                let mut ended = record.clone();
                assert!(ended.transition(end));
                assert!(ended.finished_at.is_some());
                assert!(!ended.resume() && !ended.pause(reason));
            }
            assert!(record.clone().fail(MessageState::Unknown, "gone"));
            assert!(record.resume());
            assert_eq!(record.state, MessageState::Running);
            assert!(!record.resume());
            // Its pause stays on the record.
            assert_eq!(record.pause.as_ref().unwrap().reason, reason);
        }
    }

    #[test]
    fn records_that_never_paused_keep_their_bytes_and_a_pause_reads_back() {
        let mut record = running(MessageAction::Message);
        let never = serde_json::to_value(&record).unwrap();
        assert!(never.get("pause").is_none() && never.get("pause_notification").is_none());
        // Records written before these fields read as before.
        let old: MessageRecord = serde_json::from_value(never).unwrap();
        assert!(old.pause.is_none() && old.pause_notification.is_none());

        assert!(record.pause(PauseReason::EnvironmentStopped));
        let saved = serde_json::to_value(&record).unwrap();
        assert_eq!(saved["state"], "paused");
        assert_eq!(
            saved["pause"],
            json!({"reason": "environment_stopped", "paused_at": record.updated_at})
        );
        let read: MessageRecord = serde_json::from_value(saved.clone()).unwrap();
        assert_eq!(
            (read.state, &read.pause),
            (MessageState::Paused, &record.pause)
        );
        // The reason is closed, and so is the pause.
        let mut other = saved.clone();
        other["pause"]["reason"] = json!("driver_stopped");
        assert!(serde_json::from_value::<MessageRecord>(other).is_err());
        let mut extra = saved;
        extra["pause"]["until"] = json!("later");
        assert!(serde_json::from_value::<MessageRecord>(extra).is_err());
    }

    /// A conversation's records in a host environment that is stopped, with
    /// one running message.
    fn waited() -> (tempfile::TempDir, HostEnvironment, PathBuf, MessageRecord) {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("environment");
        let driver = uuid::Uuid::new_v4().to_string();
        let dir = root.join("agents").join(&driver);
        for path in [&root, &root.join("agents"), &dir, &dir.join("messages")] {
            private_directory(path).unwrap();
        }
        let environment = HostEnvironment {
            id: uuid::Uuid::new_v4().to_string(),
            name: "host".into(),
            path: root.clone(),
            created_at: now(),
            state: "stopped".into(),
            network: None,
            network_access: None,
            runtime_root: Some(root),
        };
        let mut record =
            MessageRecord::new(&driver, "session", MessageAction::Message, "task".into());
        record.transition(MessageState::Accepted);
        record.transition(MessageState::Running);
        assert!(create_message(&dir, &record).unwrap());
        (temporary, environment, dir, record)
    }

    #[tokio::test]
    async fn wait_goes_on_through_a_pause_and_returns_only_a_final_state() {
        let (_temporary, environment, dir, record) = waited();
        update_message(&dir, &record.id, |r| {
            assert!(r.pause(PauseReason::EnvironmentStopped));
        })
        .unwrap();
        // A pause is no outcome: the wait does not return on it. Its timeout
        // is still a failure, and says the message is paused.
        let (paused, end) =
            wait_for_message(&environment, &dir, &record.id, Duration::from_millis(400))
                .await
                .unwrap();
        assert!(matches!(end, WaitEnd::TimedOut));
        assert_eq!(paused.state, MessageState::Paused);
        assert_eq!(
            wait_failure(&paused, &end).unwrap().to_string(),
            format!(
                "timed out waiting for message {}; it is still paused: environment stopped and its outcome is unknown, not success",
                record.id
            )
        );
        assert!(message_failure(&paused).is_none());

        // The conversation starts again and the run ends while it waits.
        let resumed = {
            let (dir, id) = (dir.clone(), record.id.clone());
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                update_message(&dir, &id, |r| assert!(r.resume())).unwrap();
                std::thread::sleep(Duration::from_millis(400));
                update_message(&dir, &id, |r| {
                    r.result = Some("done".into());
                    r.transition(MessageState::Completed);
                })
                .unwrap();
            })
        };
        let started = Instant::now();
        let (done, end) = wait_for_message(&environment, &dir, &record.id, Duration::from_secs(60))
            .await
            .unwrap();
        resumed.join().unwrap();
        assert!(started.elapsed() >= Duration::from_millis(800));
        assert!(matches!(end, WaitEnd::Terminal));
        assert!(wait_failure(&done, &end).is_none() && message_failure(&done).is_none());
        // What `cw wait -o json` prints: a consumer that knows only the
        // final states reads one of them, as before.
        let printed = serde_json::to_value(&done).unwrap();
        assert!(
            ["completed", "error", "interrupted", "unknown"]
                .contains(&printed["state"].as_str().unwrap())
        );
        assert_eq!(printed["result"], "done");
    }

    #[tokio::test]
    async fn wait_ends_at_once_when_a_waiting_messages_environment_is_removed() {
        let (_temporary, environment, dir, record) = waited();
        update_message(&dir, &record.id, |r| {
            assert!(r.pause(PauseReason::EnvironmentStopped));
        })
        .unwrap();
        let removed = {
            let root = environment.root();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                fs::remove_dir_all(root).unwrap();
            })
        };
        let started = Instant::now();
        let (last, end) = wait_for_message(&environment, &dir, &record.id, Duration::from_secs(60))
            .await
            .unwrap();
        removed.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(20));
        assert!(matches!(end, WaitEnd::Gone("its environment was removed")));
        assert_eq!(
            wait_failure(&last, &end).unwrap().to_string(),
            format!(
                "message {} is paused: environment stopped, but its environment was removed; its outcome is unknown",
                record.id
            )
        );
    }

    #[test]
    fn only_a_missing_session_ends_the_wait_for_a_paused_message() {
        use codewire_daemon::client::SessionClientError as E;
        assert!(session_missing(&anyhow::Error::from(E::Status(
            tonic::Status::not_found("session not found")
        ))));
        for other in [
            anyhow::Error::from(E::Status(tonic::Status::unavailable("stopping"))),
            anyhow::Error::from(E::Connect),
            anyhow::anyhow!("host environment is stopped"),
        ] {
            assert!(!session_missing(&other), "{other:#}");
        }
    }

    #[test]
    fn only_a_host_users_own_conversation_knows_its_identity() {
        let host = DriverEnvironment::Host(HostEnvironment {
            id: "c0ffee00-0000-4000-8000-000000000001".into(),
            name: "host".into(),
            path: PathBuf::from("/workspace"),
            created_at: now(),
            state: "running".into(),
            network: None,
            network_access: None,
            runtime_root: Some(PathBuf::from(
                "/state/hosts/c0ffee00-0000-4000-8000-000000000001",
            )),
        });
        assert_eq!(
            conversation_identity(&host, "session-a", false),
            ConversationIdentity::Own([
                (
                    "CW_ENVIRONMENT",
                    "c0ffee00-0000-4000-8000-000000000001".into()
                ),
                ("CW_SESSION_ID", "session-a".into()),
            ])
        );
        // A member conversation's results return to its member.
        assert_eq!(
            conversation_identity(&host, "session-a", true),
            ConversationIdentity::Removed
        );
        // Off a host the agent's environment is its session's, as it was
        // before these names existed: a value the user declared stays.
        let guest = DriverEnvironment::Guest {
            id: "c0ffee00-0000-4000-8000-000000000002".into(),
            root: PathBuf::from("/home/codewire/.codewire"),
        };
        for member_custody in [false, true] {
            assert_eq!(
                conversation_identity(&guest, "session-a", member_custody),
                ConversationIdentity::Unchanged
            );
        }
    }

    #[test]
    fn a_claude_api_error_reads_as_a_failure() {
        // Claude Code 2.1.308 ends a turn the provider refused with
        // `"subtype":"success","is_error":true`.
        assert_eq!(
            turn_failure::claude_failure(
                "success",
                "API Error: 400 model not supported",
                "claude-opus-5-5"
            ),
            "Claude's turn failed: API Error: 400 model not supported"
        );
        assert_eq!(
            turn_failure::claude_failure(
                "error_max_turns",
                "reached the turn limit",
                "claude-opus-5-5"
            ),
            "Claude ended the turn with error_max_turns: reached the turn limit"
        );
    }

    #[test]
    fn effort_uses_native_provider_levels_and_preserves_configured_claude_default() {
        // Codex always gets an effort, `medium` unless one is named; never
        // `max` unless asked (#2982).
        assert_eq!(
            agent_effort(AgentKind::Codex, None).unwrap(),
            Some("medium".into())
        );
        for effort in ["low", "medium", "high", "xhigh", "max", "ultra"] {
            assert_eq!(
                agent_effort(AgentKind::Codex, Some(effort)).unwrap(),
                Some(effort.into())
            );
        }
        assert_eq!(agent_effort(AgentKind::Claude, None).unwrap(), None);
        assert_eq!(
            agent_effort(AgentKind::Claude, Some("xhigh")).unwrap(),
            Some("xhigh".into())
        );
        assert!(agent_effort(AgentKind::Claude, Some("ultra")).is_err());
    }

    #[test]
    fn lost_pipe_ack_preserves_receiver_acceptance_and_completion() {
        for state in [MessageState::Accepted, MessageState::Running] {
            let mut record =
                MessageRecord::new("driver", "session", MessageAction::Message, "task".into());
            record.transition(state);
            apply_delivery_failure(&mut record, false, "lost ACK");
            assert_eq!(record.state, state);
            assert!(record.transition(MessageState::Completed));
            assert!(record.error.is_none());
            apply_delivery_failure(&mut record, false, "late lost ACK");
            assert_eq!(record.state, MessageState::Completed);
            assert!(message_failure(&record).is_none());
        }
        let mut unaccepted =
            MessageRecord::new("driver", "session", MessageAction::Message, "task".into());
        apply_delivery_failure(&mut unaccepted, false, "lost ACK");
        assert_eq!(unaccepted.state, MessageState::Unknown);
        assert!(!unaccepted.transition(MessageState::Accepted));
    }

    #[test]
    fn provider_decides_steer_and_interrupt_but_the_driver_decides_a_message() {
        let mut message =
            MessageRecord::new("driver", "session", MessageAction::Message, "task".into());
        assert!(!message.decided());
        message.transition(MessageState::Accepted);
        assert!(message.decided());
        for action in [MessageAction::Steer, MessageAction::Interrupt] {
            let mut control = MessageRecord::new("driver", "session", action, String::new());
            control.transition(MessageState::Accepted);
            control.transition(MessageState::Running);
            assert!(!control.decided(), "driver admission alone decides nothing");
            let mut rejected = control.clone();
            rejected.fail(MessageState::Error, "Codex rejected the steer");
            assert!(rejected.decided() && message_failure(&rejected).is_some());
            control.native_acknowledged = true;
            assert!(control.decided() && message_failure(&control).is_none());
        }
    }

    #[test]
    fn post_write_failed_precondition_is_ambiguous_and_never_retried() {
        let status = codewire_daemon::client::SessionClientError::Status(
            tonic::Status::failed_precondition("stdin ACK lost"),
        );
        assert!(!send_error_is_definitive(&status));
    }

    #[test]
    fn late_interrupt_ack_cannot_attach_to_the_next_message_or_native_turn() {
        let mut record =
            MessageRecord::new("driver", "session", MessageAction::Interrupt, String::new());
        record.expected_active_message_id = Some("old-message".into());
        record.expected_turn_id = Some("old-turn".into());
        let mut active = ActiveTurn {
            message_id: "old-message".into(),
            text: String::new(),
            turn_id: Some("old-turn".into()),
            texts: Vec::new(),
            steers: Vec::new(),
            interrupts: Vec::new(),
            usage: None,
            acknowledged: true,
            streamed_delta: false,
            failure: None,
        };
        assert!(control_targets_turn(&record, &active));
        active.message_id = "next-message".into();
        assert!(!control_targets_turn(&record, &active));
        active.message_id = "old-message".into();
        active.turn_id = Some("next-turn".into());
        assert!(!control_targets_turn(&record, &active));
        record.expected_turn_id = None; // Claude identity is the original message.
        active.message_id = "next-message".into();
        assert!(!control_targets_turn(&record, &active));
    }

    #[test]
    fn oversized_native_outcome_remains_readable_after_atomic_persistence() {
        let temporary = tempfile::tempdir().unwrap();
        let driver = uuid::Uuid::new_v4().to_string();
        let dir = temporary.path().join(&driver);
        private_directory(&dir).unwrap();
        private_directory(&dir.join("messages")).unwrap();
        let record = MessageRecord::new(&driver, "session", MessageAction::Message, "task".into());
        create_message(&dir, &record).unwrap();
        update_message(&dir, &record.id, |r| {
            r.result = Some("\u{0001}".repeat(MAX_RESULT_BYTES));
            r.error = Some("error".repeat(2 * 1024 * 1024));
            r.usage = Some(json!({"provider_extra": "x".repeat(1024 * 1024)}));
            r.transition(MessageState::Error);
        })
        .unwrap();
        let saved = load_message(&dir, &record.id).unwrap();
        assert_eq!(saved.state, MessageState::Error);
        assert!(saved.result_truncated);
        assert!(saved.error.unwrap().len() <= 128 * 1024);
        assert_eq!(saved.usage, Some(json!({"truncated": true})));
        assert!(fs::metadata(message_path(&dir, &record.id)).unwrap().len() <= MAX_RECORD_BYTES);
    }

    #[test]
    fn session_log_names_agent_activity_in_bounded_lines() {
        let claude = json!({"type": "assistant", "message": {"content": [
            {"type": "text", "text": "Checking   the\nDockerfile."},
            {"type": "tool_use", "name": "Bash", "input": {"command": "git status --short", "description": "status"}},
            {"type": "tool_use", "name": "Edit", "input": {"file_path": "images/workspace/Dockerfile"}},
            {"type": "tool_use", "name": "TodoWrite", "input": {"todos": []}},
            {"type": "thinking", "thinking": "private"}
        ]}});
        assert_eq!(
            claude_activity(&claude),
            [
                "says: Checking the Dockerfile.",
                "tool Bash: git status --short",
                "tool Edit: images/workspace/Dockerfile",
                "tool TodoWrite",
            ]
        );
        assert!(claude_activity(&json!({"message": {"content": "plain"}})).is_empty());

        let item = |value: Value| codex_activity(&value, false);
        assert_eq!(
            item(json!({"type": "commandExecution", "command": "cargo test -p cw"})).as_deref(),
            Some("run: cargo test -p cw")
        );
        assert_eq!(
            item(json!({"type": "fileChange", "changes": [{"path": "a.rs"}, {"path": "b.rs"}]}))
                .as_deref(),
            Some("edit: a.rs b.rs")
        );
        assert_eq!(
            item(json!({"type": "mcpToolCall", "server": "docs", "tool": "search"})).as_deref(),
            Some("tool docs/search")
        );
        assert_eq!(item(json!({"type": "reasoning", "summary": []})), None);
        let search = json!({"type": "webSearch", "query": ""});
        assert_eq!(codex_activity(&search, false), None);
        assert_eq!(codex_activity(&search, true), None);
        assert_eq!(
            codex_activity(
                &json!({"type": "webSearch", "query": "go1.26.9 sha256"}),
                true
            )
            .as_deref(),
            Some("search: go1.26.9 sha256")
        );
        assert_eq!(
            codex_activity(&json!({"type": "commandExecution", "command": "ls"}), true),
            None
        );

        let long = "x".repeat(ACTIVITY_PREVIEW_BYTES + 50);
        let shown = preview(&long);
        assert!(shown.ends_with('…'));
        assert_eq!(shown.len(), ACTIVITY_PREVIEW_BYTES + '…'.len_utf8());
    }

    /// The configuration one `-c key=value` override sets, read as Codex
    /// 0.160.0 reads it: split at the first `=`, the key split at every `.`,
    /// and the value parsed as a TOML value.
    fn codex_override(raw: &str) -> toml::Table {
        let (key, value) = raw.split_once('=').unwrap();
        let mut value = toml::from_str::<toml::Table>(&format!("_x_ = {}", value.trim()))
            .unwrap()
            .remove("_x_")
            .unwrap();
        for segment in key.trim().split('.').rev() {
            value = toml::Value::Table(toml::Table::from_iter([(segment.to_owned(), value)]));
        }
        match value {
            toml::Value::Table(table) => table,
            other => panic!("override is not a table: {other}"),
        }
    }

    fn claude_config(effort: Option<&str>) -> AgentConfig {
        AgentConfig {
            version: 1,
            driver_id: uuid::Uuid::new_v4().to_string(),
            environment_id: uuid::Uuid::new_v4().to_string(),
            agent: AgentKind::Claude,
            program: PathBuf::from("/usr/bin/false"),
            program_fallback: None,
            model: "synthetic-model".into(),
            effort: effort.map(str::to_owned),
            working_dir: "/workspace".into(),
            name: String::new(),
            parent: None,
            initial_message_id: None,
            created_at: now(),
        }
    }

    /// Managed Claude starts in bypass permissions mode on a Sandbox placement
    /// (a local VM or a hosted Sandbox) and with no permission mode on a
    /// trusted host, where the user's own rules decide. No placement adds
    /// anything that hides the user's settings.
    #[test]
    fn claude_launch_uses_bypass_mode_on_sandbox_placements_only() {
        let session = "0b0f1a5e-6f0c-4f6e-9d53-0a4a4f1f7a10";
        let stream = [
            "-p",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--verbose",
            "--include-partial-messages",
            "--replay-user-messages",
            "--model",
            "synthetic-model",
        ];
        let host = claude_arguments(&claude_config(None), false, false, session);
        assert_eq!(host[..10], stream);
        assert_eq!(host[10..], ["--session-id", session]);
        let sandbox = claude_arguments(&claude_config(None), true, false, session);
        // The Sandbox launch is the host launch plus bypass mode, last.
        assert_eq!(sandbox[..host.len()], host[..]);
        assert_eq!(
            sandbox[host.len()..],
            ["--permission-mode", "bypassPermissions"]
        );
        // A saved conversation resumes, and effort keeps its place.
        assert_eq!(
            claude_arguments(&claude_config(Some("high")), true, true, session)[10..],
            [
                "--resume",
                session,
                "--effort",
                "high",
                "--permission-mode",
                "bypassPermissions"
            ]
        );
        assert_eq!(
            claude_arguments(&claude_config(Some("high")), false, true, session)[10..],
            ["--resume", session, "--effort", "high"]
        );
        for sandbox in [false, true] {
            for effort in [None, Some("max")] {
                let arguments = claude_arguments(&claude_config(effort), sandbox, sandbox, session);
                assert_eq!(
                    arguments
                        .iter()
                        .filter(|argument| *argument == "--permission-mode")
                        .count(),
                    usize::from(sandbox)
                );
                assert_eq!(
                    arguments
                        .iter()
                        .any(|argument| argument == "bypassPermissions"),
                    sandbox
                );
                for forbidden in [
                    "--dangerously-skip-permissions",
                    "--allow-dangerously-skip-permissions",
                    "auto",
                    "--setting-sources",
                    "--strict-mcp-config",
                    "--mcp-config",
                    "--disable-slash-commands",
                    "--settings",
                ] {
                    assert!(
                        !arguments.iter().any(|argument| argument == forbidden),
                        "{forbidden}"
                    );
                }
            }
        }
    }

    #[test]
    fn agy_launch_uses_acp_and_dangerously_skip_permissions_on_sandbox_placements_only() {
        assert_eq!(agy_arguments(false), ["acp"]);
        assert_eq!(
            agy_arguments(true),
            ["acp", "--dangerously-skip-permissions"]
        );
        assert_eq!(agy_acp_thought_level("low"), "low");
        assert_eq!(agy_acp_thought_level("xhigh"), "xhigh");
        assert_eq!(agy_acp_thought_level("max"), "xhigh");
        assert_eq!(
            agy_acp_request_response("session/request_permission", json!(7)),
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "result": { "outcome": { "outcome": "cancelled" } },
            })
        );
        assert_eq!(
            agy_acp_request_response("unknown/method", json!(8))
                .pointer("/error/code")
                .and_then(Value::as_i64),
            Some(-32601)
        );
        assert_eq!(agent_effort(AgentKind::Agy, None).unwrap(), None);
        assert_eq!(
            agent_effort(AgentKind::Agy, Some("xhigh")).unwrap(),
            Some("xhigh".into())
        );
        assert!(agent_effort(AgentKind::Agy, Some("ultra")).is_err());
    }

    #[test]
    fn agent_policy_names_what_each_placement_does() {
        assert_eq!(agent_policy(false, AgentKind::Codex), CODEX_POLICY);
        assert_eq!(agent_policy(false, AgentKind::Claude), CLAUDE_POLICY);
        // A trusted host passes no mode; a Sandbox names bypass mode.
        assert!(CLAUDE_POLICY.starts_with("trusted host execution"));
        assert!(CLAUDE_POLICY.contains("no permission mode is passed"));
        let sandbox = agent_policy(true, AgentKind::Claude);
        assert!(sandbox.starts_with("Sandbox execution"));
        assert!(sandbox.contains(&CLAUDE_SANDBOX_PERMISSION_MODE.join(" ")));
        assert!(agent_policy(true, AgentKind::Codex).contains("danger-full-access"));
        assert!(
            agent_policy(true, AgentKind::Codex)
                .ends_with("provider material remains outside the Sandbox")
        );
        // With no lockdown, the broker route is Claude's default and not a
        // guarantee: the policy says who can change it, and that no
        // Codewire-held material is in the Sandbox whichever is used.
        assert!(sandbox.contains("by default it uses the selected credential through the broker"));
        assert!(sandbox.contains("the user's and the repository's Claude settings"));
        assert!(sandbox.contains("can choose another provider or credential"));
        assert!(
            sandbox.ends_with("no Codewire-held credential material enters the Sandbox either way")
        );
        assert!(!sandbox.contains("remains outside"));
        let guest = DriverEnvironment::Guest {
            id: uuid::Uuid::new_v4().to_string(),
            root: PathBuf::from("/synthetic"),
        };
        assert!(guest.sandbox());
    }

    /// A trusted host is never a Sandbox placement, so managed Claude there
    /// can never be given bypass mode: its launch passes no permission mode,
    /// whatever else changes.
    #[test]
    fn a_trusted_host_is_not_a_sandbox_placement_and_never_gets_bypass_mode() {
        for runtime_root in [None, Some(PathBuf::from("/synthetic/runtime"))] {
            let host = DriverEnvironment::Host(HostEnvironment {
                id: uuid::Uuid::new_v4().to_string(),
                name: "synthetic-host".into(),
                path: PathBuf::from("/synthetic/project"),
                created_at: now(),
                state: "running".into(),
                network: None,
                network_access: None,
                runtime_root,
            });
            assert!(!host.sandbox());
            assert!(host.host().is_some());
            assert_eq!(
                agent_policy(host.sandbox(), AgentKind::Claude),
                CLAUDE_POLICY
            );
            let session = uuid::Uuid::new_v4().to_string();
            for established in [false, true] {
                let arguments = claude_arguments(
                    &claude_config(Some("high")),
                    host.sandbox(),
                    established,
                    &session,
                );
                assert!(
                    !arguments
                        .iter()
                        .any(|argument| argument == "--permission-mode"
                            || argument == "bypassPermissions"),
                    "{arguments:?}"
                );
            }
        }
    }

    #[test]
    fn codex_launch_trusts_exactly_its_working_directory_as_a_project() {
        let arguments = codex_app_server_arguments("/workspace/github");
        assert_eq!(
            arguments,
            [
                "-c",
                "projects={\"/workspace/github\"={trust_level=\"trusted\"}}",
                "app-server",
            ]
        );
        // The same settings as Codex's documented `config.toml` entry, for
        // paths whose dots, quotes, backslashes and spaces a dotted key or an
        // unescaped key would misread.
        for (working_dir, config_toml) in [
            (
                "/workspace",
                "[projects.\"/workspace\"]\ntrust_level = \"trusted\"\n",
            ),
            (
                "/workspace/github",
                "[projects.\"/workspace/github\"]\ntrust_level = \"trusted\"\n",
            ),
            (
                "/workspace/my.repo",
                "[projects.\"/workspace/my.repo\"]\ntrust_level = \"trusted\"\n",
            ),
            (
                "/workspace/quo\"te\\back slash",
                "[projects.\"/workspace/quo\\\"te\\\\back slash\"]\ntrust_level = \"trusted\"\n",
            ),
        ] {
            let arguments = codex_app_server_arguments(working_dir);
            assert_eq!(arguments[0], "-c");
            assert_eq!(arguments[2], "app-server");
            let expected: toml::Table = toml::from_str(config_toml).unwrap();
            assert_eq!(codex_override(&arguments[1]), expected, "{working_dir}");
        }
        // Control characters are escaped, so the value stays one TOML value
        // naming exactly the directory.
        for working_dir in [
            "/workspace/new\nline",
            "/workspace/tab\there",
            "/workspace/del\u{7f}ete",
            "/workspace/c1\u{85}next",
            "/workspace/ünïcode",
            "/workspace/=equals",
        ] {
            let projects = codex_override(&codex_app_server_arguments(working_dir)[1]);
            assert_eq!(projects.len(), 1);
            let projects = projects["projects"].as_table().unwrap();
            assert_eq!(
                projects.keys().map(String::as_str).collect::<Vec<_>>(),
                [working_dir]
            );
            assert_eq!(
                projects[working_dir],
                toml::Value::Table(toml::Table::from_iter([(
                    "trust_level".to_owned(),
                    toml::Value::String("trusted".to_owned())
                )]))
            );
        }
    }
}
