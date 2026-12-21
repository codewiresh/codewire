//! Bidirectional OSC session protocol bridge between durable VM sessions and
//! the host terminal or multiplexer (#8026).
//!
//! Generalizes the Rex-only status reporter (`#7039`) to any terminal that
//! supports OSC 7501 (Rex, Ghostty, Zellij, Herdr, or any terminal answering
//! the bounded 50 ms `OSC 7501 ; ?` capability probe), while preserving signed
//! OSC 7577 resume records, setting OSC 0 tab titles, and offering an optional
//! BEL fallback on `-> blocked` transitions when OSC 7501 is unsupported.

use std::ffi::OsString;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use base64::Engine as _;

use super::sessions::{ProgramStatusState, ProgramStatusView};

mod herdr;

/// Placement kind for the attached environment, surfaced in Herdr pane
/// metadata (`$cw_placement`) and restart-resume `cw attach` arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionPlacement {
    Local,
    Cloud,
    Host,
}

impl SessionPlacement {
    pub(crate) const fn as_token(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Cloud => "cloud",
            Self::Host => "host",
        }
    }

    pub(crate) const fn cli_flag(self) -> Option<&'static str> {
        match self {
            Self::Local => Some("--local"),
            Self::Cloud => Some("--cloud"),
            Self::Host => None,
        }
    }
}

/// Primary OSC 7501 record ID for the active attached session.
/// Read by the Rex Lua plugin (`rex/codewire.lua`).
pub(crate) const SESSION_RECORD_ID: &str = "codewire/session";
/// Secondary OSC 7501 record ID for background blocked sessions.
const INBOX_RECORD_ID: &str = "codewire/inbox";

const SESSION_WITHDRAWAL: &str = "\x1b]7501;id=codewire/session:state=clear\x1b\\";
const INBOX_WITHDRAWAL: &str = "\x1b]7501;id=codewire/inbox:state=clear\x1b\\";
const OSC7501_PROBE: &str = "\x1b]7501;?\x1b\\";
const PROBE_TIMEOUT: Duration = Duration::from_millis(50);
const MAX_PROBE_REPLY_BYTES: usize = 256;
const MAX_KIND_BYTES: usize = 32;
const MAX_TEXT_CHARS: usize = 180;

/// Navigation prefix key for `cw attach` and the interactive console
/// (`[cli] prefix` in `~/.config/codewire/config.toml`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
pub(crate) enum NavPrefix {
    #[default]
    #[serde(rename = "ctrl-]")]
    CtrlRightBracket,
    #[serde(rename = "ctrl-b")]
    CtrlB,
    #[serde(rename = "ctrl-g")]
    CtrlG,
    #[serde(rename = "none")]
    None,
}

impl NavPrefix {
    /// Control byte emitted without the kitty keyboard protocol.
    pub(crate) const fn control_byte(self) -> Option<u8> {
        match self {
            Self::CtrlRightBracket => Some(0x1d),
            Self::CtrlB => Some(0x02),
            Self::CtrlG => Some(0x07),
            Self::None => None,
        }
    }

    /// Kitty keyboard protocol Unicode codepoint paired with Ctrl.
    pub(crate) const fn kitty_codepoint(self) -> Option<u32> {
        match self {
            Self::CtrlRightBracket => Some(93), // ']'
            Self::CtrlB => Some(98),            // 'b'
            Self::CtrlG => Some(103),           // 'g'
            Self::None => None,
        }
    }

    /// Key pressed after the prefix to forward a literal prefix to the session.
    pub(crate) const fn passthrough_byte(self) -> Option<u8> {
        match self {
            Self::CtrlRightBracket => Some(b']'),
            Self::CtrlB => Some(b'b'),
            Self::CtrlG => Some(b'g'),
            Self::None => None,
        }
    }

    /// Human-readable label for hints and error messages (e.g. `Ctrl-]`).
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::CtrlRightBracket => "Ctrl-]",
            Self::CtrlB => "Ctrl-B",
            Self::CtrlG => "Ctrl-G",
            Self::None => "none",
        }
    }

    /// Compact caret label for the 1-row status bar (e.g. `^]`).
    pub(crate) const fn short_label(self) -> Option<&'static str> {
        match self {
            Self::CtrlRightBracket => Some("^]"),
            Self::CtrlB => Some("^B"),
            Self::CtrlG => Some("^G"),
            Self::None => None,
        }
    }
}

/// Preferred layout mode for `cw` / `cw ui` / `cw attach` (`[cli] view` or `--view`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ViewMode {
    /// Sidebar when terminal width >= 110 cols and not inside Herdr or Zellij; screen otherwise.
    #[default]
    Auto,
    /// Full-screen raw PTY passthrough with quiet 1-row status footer and overlay switcher.
    Screen,
    /// Persistent collapsible VM & sessions left rail beside a composited live PTY viewport.
    Sidebar,
}

/// Concrete active layout mode for an interactive attachment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActiveView {
    Screen,
    Sidebar,
}

pub(crate) const DEFAULT_SIDEBAR_WIDTH: u16 = 30;
pub(crate) const MIN_SIDEBAR_WIDTH: u16 = 22;
pub(crate) const MAX_SIDEBAR_WIDTH: u16 = 48;
pub(crate) const AUTO_SIDEBAR_MIN_COLS: u16 = 110;

const fn default_sidebar_width() -> u16 {
    DEFAULT_SIDEBAR_WIDTH
}

/// Resolves `--view` / `[cli] view` against terminal width and host multiplexer.
pub(crate) fn resolve_active_view(
    requested: Option<ViewMode>,
    config_view: ViewMode,
    columns: u16,
    var: &dyn Fn(&str) -> Option<OsString>,
) -> ActiveView {
    match requested.unwrap_or(config_view) {
        ViewMode::Screen => ActiveView::Screen,
        ViewMode::Sidebar => ActiveView::Sidebar,
        ViewMode::Auto => {
            if columns >= AUTO_SIDEBAR_MIN_COLS && !inside_nested_sidebar_host(var) {
                ActiveView::Sidebar
            } else {
                ActiveView::Screen
            }
        }
    }
}

/// True when `cw` is running inside a host that already owns an outer sidebar
/// or pane multiplexer (Herdr or Zellij), so `view = "auto"` stays in `screen`
/// mode instead of nesting sidebars.
fn inside_nested_sidebar_host(var: &dyn Fn(&str) -> Option<OsString>) -> bool {
    if herdr::inside_herdr(var)
        || var("ZELLIJ").is_some_and(|v| !v.is_empty())
        || var("ZELLIJ_SESSION_NAME").is_some_and(|v| !v.is_empty())
    {
        return true;
    }
    var("TERM_PROGRAM")
        .and_then(|v| v.into_string().ok())
        .is_some_and(|program| program.trim().eq_ignore_ascii_case("zellij"))
}

/// Full-screen status footer visibility (`[cli] status_bar` in `~/.config/codewire/config.toml`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum StatusBarMode {
    #[default]
    Auto,
    Always,
    Hidden,
}

/// User preference for OSC 7501 emission (`[cli] osc7501` in `~/.config/codewire/config.toml`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Osc7501Mode {
    #[default]
    Auto,
    Always,
    Never,
}

/// CLI terminal and navigation preferences read from `[cli]` in `~/.config/codewire/config.toml`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub(crate) struct CliOscConfig {
    #[serde(default)]
    pub(crate) view: ViewMode,
    #[serde(default = "default_sidebar_width")]
    pub(crate) sidebar_width: u16,
    #[serde(default)]
    pub(crate) prefix: NavPrefix,
    #[serde(default)]
    pub(crate) status_bar: StatusBarMode,
    #[serde(default)]
    pub(crate) osc7501: Osc7501Mode,
    #[serde(default)]
    pub(crate) bell_on_blocked: bool,
}

impl Default for CliOscConfig {
    fn default() -> Self {
        Self {
            view: ViewMode::Auto,
            sidebar_width: DEFAULT_SIDEBAR_WIDTH,
            prefix: NavPrefix::default(),
            status_bar: StatusBarMode::Auto,
            osc7501: Osc7501Mode::Auto,
            bell_on_blocked: false,
        }
    }
}

impl CliOscConfig {
    pub(crate) fn clamped_sidebar_width(&self) -> u16 {
        self.sidebar_width
            .clamp(MIN_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH)
    }
}

#[derive(Default, serde::Deserialize)]
struct UserConfigFile {
    #[serde(default)]
    cli: CliOscConfig,
}

/// Lifecycle state reported by an attachment to the host terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BridgeState {
    /// Attached to a running session.
    Attached,
    /// The connection was lost; cw is reconnecting.
    Reconnecting,
    /// The session exited with status 0.
    Done,
    /// The session failed or exited with another status.
    Failed,
}

enum EmitSink {
    Stdout,
    #[cfg(test)]
    Buffer(Vec<String>),
}

impl EmitSink {
    fn emit(&mut self, sequence: &str) {
        match self {
            Self::Stdout => {
                let mut stdout = std::io::stdout();
                // Terminal escape sequences are best-effort; a broken pipe does
                // not fail the session attachment.
                let _ = stdout.write_all(sequence.as_bytes());
                let _ = stdout.flush();
            }
            #[cfg(test)]
            Self::Buffer(buf) => buf.push(sequence.to_owned()),
        }
    }
}

/// Bridges durable session status and resume metadata to the host terminal via
/// OSC 7501 (Program Status), OSC 7577 (signed Program Resume), OSC 0 (window
/// title), and optional BEL fallback on `-> blocked`.
///
/// Outside a TTY or under `TERM=dumb`, it writes nothing.
pub(crate) struct OscSessionBridge {
    environment: String,
    session: String,
    session_id: String,
    command_hint: String,
    placement: Option<SessionPlacement>,
    title: String,
    location: String,
    is_tty: bool,
    osc7501_enabled: bool,
    bell_on_blocked: bool,
    attached: bool,
    session_reported: bool,
    inbox_reported: bool,
    osc7577_token: Option<zeroize::Zeroizing<String>>,
    osc7577_reported: bool,
    active_program_status: Option<ProgramStatusView>,
    other_blocked_count: usize,
    was_blocked: bool,
    herdr: Option<herdr::HerdrPaneReporter>,
    sink: EmitSink,
}

impl OscSessionBridge {
    pub(crate) fn new(environment: &str, session: &str) -> Self {
        use std::io::IsTerminal as _;
        let stdout_tty = std::io::stdout().is_terminal();
        let stdin_tty = std::io::stdin().is_terminal();
        let var = |name: &str| std::env::var_os(name);
        let config = load_cli_osc_config(&var);
        let is_dumb = is_dumb_term(&var);
        let is_tty = stdout_tty && !is_dumb;
        let osc7501_enabled = detect_osc7501_support(is_tty, config.osc7501, &var, || {
            stdin_tty && probe_osc7501_tty()
        });
        let osc7577_token = is_tty
            .then(|| {
                std::env::var("OSC7577_TOKEN")
                    .ok()
                    .filter(|token| !token.is_empty())
                    .map(zeroize::Zeroizing::new)
            })
            .flatten();
        let herdr = herdr::HerdrPaneReporter::from_env(is_tty, &var);
        Self {
            environment: environment.to_owned(),
            session: session.to_owned(),
            session_id: String::new(),
            command_hint: String::new(),
            placement: None,
            title: format!("{environment}/{session}"),
            location: String::new(),
            is_tty,
            osc7501_enabled,
            bell_on_blocked: config.bell_on_blocked,
            attached: false,
            session_reported: false,
            inbox_reported: false,
            osc7577_token,
            osc7577_reported: false,
            active_program_status: None,
            other_blocked_count: 0,
            was_blocked: false,
            herdr,
            sink: EmitSink::Stdout,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        environment: &str,
        session: &str,
        is_tty: bool,
        osc7501_enabled: bool,
        bell_on_blocked: bool,
        osc7577_token: Option<&str>,
    ) -> Self {
        Self {
            environment: environment.to_owned(),
            session: session.to_owned(),
            session_id: String::new(),
            command_hint: String::new(),
            placement: None,
            title: format!("{environment}/{session}"),
            location: String::new(),
            is_tty,
            osc7501_enabled,
            bell_on_blocked,
            attached: false,
            session_reported: false,
            inbox_reported: false,
            osc7577_token: osc7577_token
                .filter(|token| !token.is_empty())
                .map(|token| zeroize::Zeroizing::new(token.to_owned())),
            osc7577_reported: false,
            active_program_status: None,
            other_blocked_count: 0,
            was_blocked: false,
            herdr: None,
            sink: EmitSink::Buffer(Vec::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_herdr_test_pane(mut self, pane_id: &str) -> Self {
        self.herdr = Some(herdr::HerdrPaneReporter::for_test(pane_id));
        self
    }

    #[cfg(test)]
    pub(crate) fn take_herdr_commands(&mut self) -> Vec<Vec<String>> {
        self.herdr
            .as_mut()
            .map(herdr::HerdrPaneReporter::take_commands)
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn emitted(&self) -> &[String] {
        match &self.sink {
            EmitSink::Buffer(buf) => buf,
            EmitSink::Stdout => &[],
        }
    }

    #[cfg(test)]
    pub(crate) fn take_emitted(&mut self) -> Vec<String> {
        match &mut self.sink {
            EmitSink::Buffer(buf) => std::mem::take(buf),
            EmitSink::Stdout => Vec::new(),
        }
    }

    /// Switches the target session (e.g. after next/prev session or VM switch),
    /// clearing cached per-session program status so the new session starts clean.
    pub(crate) fn retitle(&mut self, environment: &str, session: &str) {
        self.environment = environment.to_owned();
        self.session = session.to_owned();
        self.title = format!("{environment}/{session}");
        self.active_program_status = None;
        self.was_blocked = false;
    }

    /// Updates optional placement, canonical session ID, and command hint
    /// metadata used for Herdr pane enrichment (`$cw_placement`, resume argv).
    pub(crate) fn set_session_context(
        &mut self,
        placement: SessionPlacement,
        session_id: &str,
        command_hint: &str,
    ) {
        self.placement = Some(placement);
        self.session_id = session_id.to_owned();
        self.command_hint = command_hint.to_owned();
    }

    /// Reports an attachment lifecycle transition (`Attached`, `Reconnecting`,
    /// `Done`, `Failed`).
    pub(crate) fn report(&mut self, state: BridgeState, message: &str) {
        match state {
            BridgeState::Attached => {
                self.attached = true;
                self.location = message.to_owned();
                self.emit_active_status();
                self.sync_inbox_record();
                self.emit_window_title();
                self.emit_osc7577_register();
                self.report_herdr(BridgeState::Attached, message);
            }
            BridgeState::Reconnecting => {
                self.attached = false;
                if self.osc7501_enabled {
                    let detail = if message.is_empty() {
                        "reconnecting"
                    } else {
                        message
                    };
                    let seq = session_status_record("working", "", &self.title, detail);
                    self.sink.emit(&seq);
                    self.session_reported = true;
                    self.clear_inbox_record();
                }
                self.report_herdr(BridgeState::Reconnecting, message);
            }
            BridgeState::Done => {
                self.attached = false;
                if self.osc7501_enabled {
                    let seq = session_status_record("done", "", &self.title, message);
                    self.sink.emit(&seq);
                    self.session_reported = true;
                    self.clear_inbox_record();
                }
                self.report_herdr(BridgeState::Done, message);
            }
            BridgeState::Failed => {
                self.attached = false;
                if self.osc7501_enabled {
                    let seq = session_status_record("error", "", &self.title, message);
                    self.sink.emit(&seq);
                    self.session_reported = true;
                    self.clear_inbox_record();
                }
                self.report_herdr(BridgeState::Failed, message);
            }
        }
    }

    /// Updates the active session's live OSC 7501 `program_status` from the
    /// daemon attach stream and bubbles changes to the host terminal.
    pub(crate) fn update_program_status(&mut self, status: Option<ProgramStatusView>) {
        if self.active_program_status == status {
            return;
        }
        let now_blocked = status
            .as_ref()
            .is_some_and(|ps| ps.state == ProgramStatusState::Blocked);
        let transitioned_to_blocked = now_blocked && !self.was_blocked;
        self.active_program_status = status;
        self.was_blocked = now_blocked;

        if !self.attached {
            return;
        }
        self.emit_active_status();
        self.sync_inbox_record();
        self.emit_window_title();
        let location = self.location.clone();
        self.report_herdr(BridgeState::Attached, &location);
        if transitioned_to_blocked && !self.osc7501_enabled && self.bell_on_blocked && self.is_tty {
            self.sink.emit("\x07");
        }
    }

    /// Updates the count of *other* watched sessions currently reporting
    /// `Blocked`, bubbling `codewire/inbox` when the active session is idle.
    pub(crate) fn update_other_blocked_count(&mut self, count: usize) {
        if self.other_blocked_count == count {
            return;
        }
        self.other_blocked_count = count;
        if !self.attached {
            return;
        }
        self.sync_inbox_record();
        self.emit_window_title();
    }

    pub(crate) fn other_blocked_count(&self) -> usize {
        self.other_blocked_count
    }

    /// Reports how the session ended, leaves the final OSC 7501 state visible
    /// in the host pane, clears the inbox record, and withdraws OSC 7577.
    pub(crate) fn finish(mut self, state: BridgeState, message: &str) {
        self.report(state, message);
        self.session_reported = false;
        self.clear_inbox_record();
        self.clear_osc7577();
    }

    fn active_is_idle(&self) -> bool {
        match &self.active_program_status {
            None => true,
            Some(ps) => ps.state == ProgramStatusState::Idle,
        }
    }

    fn emit_active_status(&mut self) {
        if !self.osc7501_enabled {
            return;
        }
        let seq = match &self.active_program_status {
            Some(ps) => {
                let msg = if ps.message.is_empty() {
                    self.location.as_str()
                } else {
                    ps.message.as_str()
                };
                session_status_record(ps.state.as_str(), &ps.kind, &self.title, msg)
            }
            None => session_status_record("idle", "", &self.title, &self.location),
        };
        self.sink.emit(&seq);
        self.session_reported = true;
    }

    fn sync_inbox_record(&mut self) {
        if !self.osc7501_enabled {
            return;
        }
        if self.attached && self.active_is_idle() && self.other_blocked_count > 0 {
            let seq = inbox_blocked_record(self.other_blocked_count);
            self.sink.emit(&seq);
            self.inbox_reported = true;
        } else {
            self.clear_inbox_record();
        }
    }

    fn clear_inbox_record(&mut self) {
        if self.inbox_reported {
            self.sink.emit(INBOX_WITHDRAWAL);
            self.inbox_reported = false;
        }
    }

    fn emit_window_title(&mut self) {
        if !self.is_tty {
            return;
        }
        let blocked = self
            .active_program_status
            .as_ref()
            .is_some_and(|ps| ps.state == ProgramStatusState::Blocked)
            || self.other_blocked_count > 0;
        let seq = osc0_title(&self.environment, &self.session, blocked);
        self.sink.emit(&seq);
    }

    fn emit_osc7577_register(&mut self) {
        if !self.is_tty {
            return;
        }
        let Some(token) = self.osc7577_token.as_ref() else {
            return;
        };
        let cwd = std::env::current_dir()
            .ok()
            .and_then(|p| p.into_os_string().into_string().ok())
            .unwrap_or_else(|| "/".into());
        if let Some(seq) = osc7577_register_record(
            token,
            std::process::id(),
            now_unix_seconds(),
            &self.environment,
            &self.session,
            &cwd,
        ) {
            self.sink.emit(&seq);
            self.osc7577_reported = true;
        }
    }

    fn report_herdr(&mut self, state: BridgeState, message: &str) {
        let Some(herdr) = self.herdr.as_mut() else {
            return;
        };
        if state == BridgeState::Attached {
            herdr.report_metadata(&self.environment, self.placement, &self.session);
        }
        herdr.report_agent(
            state,
            &self.environment,
            self.placement,
            &self.session,
            &self.session_id,
            &self.command_hint,
            self.active_program_status.as_ref(),
            message,
        );
    }

    fn clear_osc7577(&mut self) {
        if self.osc7577_reported {
            if let Some(token) = self.osc7577_token.as_ref() {
                let seq = osc7577_clear_record(token, std::process::id(), now_unix_seconds());
                self.sink.emit(&seq);
            }
            self.osc7577_reported = false;
        }
    }
}

impl Drop for OscSessionBridge {
    fn drop(&mut self) {
        if self.session_reported {
            self.sink.emit(SESSION_WITHDRAWAL);
            self.session_reported = false;
        }
        self.clear_inbox_record();
        self.clear_osc7577();
        if let Some(herdr) = self.herdr.as_mut() {
            herdr.clear_metadata();
        }
    }
}

fn is_dumb_term(var: &dyn Fn(&str) -> Option<OsString>) -> bool {
    var("TERM")
        .and_then(|v| v.into_string().ok())
        .is_some_and(|term| term.eq_ignore_ascii_case("dumb"))
}

/// Recognizes host terminals/multiplexers known to support OSC 7501 via
/// environment variables (`REX_BLOCK`, `REX_SESSION`, `HERDR_ENV`,
/// `HERDR_PANE_ID`, `HERDR_SESSION`, or `TERM_PROGRAM` in
/// `{rex, ghostty, zellij, herdr}`).
fn env_supports_osc7501(var: &dyn Fn(&str) -> Option<OsString>) -> bool {
    if herdr::inside_herdr(var)
        || var("REX_BLOCK").is_some_and(|v| !v.is_empty())
        || var("REX_SESSION").is_some_and(|v| !v.is_empty())
    {
        return true;
    }
    var("TERM_PROGRAM")
        .and_then(|v| v.into_string().ok())
        .is_some_and(|term| {
            matches!(
                term.trim().to_ascii_lowercase().as_str(),
                "rex" | "ghostty" | "zellij" | "herdr"
            )
        })
}

fn detect_osc7501_support(
    is_tty: bool,
    mode: Osc7501Mode,
    var: &dyn Fn(&str) -> Option<OsString>,
    probe: impl FnOnce() -> bool,
) -> bool {
    if !is_tty {
        return false;
    }
    match mode {
        Osc7501Mode::Never => false,
        Osc7501Mode::Always => true,
        Osc7501Mode::Auto => env_supports_osc7501(var) || probe(),
    }
}

/// Resolves `~/.config/codewire/config.toml` (honoring `XDG_CONFIG_HOME` on
/// Unix and `APPDATA` on Windows) and reads its `[cli]` table.
fn cli_config_path(var: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let set = |name: &str| var(name).filter(|value| !value.is_empty());
    if cfg!(windows) {
        return set("APPDATA").map(|dir| PathBuf::from(dir).join("codewire").join("config.toml"));
    }
    if let Some(xdg) = set("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("codewire").join("config.toml"));
    }
    set("HOME").map(|home| {
        PathBuf::from(home)
            .join(".config")
            .join("codewire")
            .join("config.toml")
    })
}

/// Loads `[cli]` preferences from `~/.config/codewire/config.toml` using the
/// process environment, falling back to defaults when absent or malformed.
pub(crate) fn load_cli_preferences() -> CliOscConfig {
    load_cli_osc_config(&|name| std::env::var_os(name))
}

fn load_cli_osc_config(var: &dyn Fn(&str) -> Option<OsString>) -> CliOscConfig {
    let Some(path) = cli_config_path(var) else {
        return CliOscConfig::default();
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        return CliOscConfig::default();
    };
    parse_cli_osc_config(&raw).unwrap_or_else(|error| {
        tracing::debug!(
            path = %path.display(),
            %error,
            "ignoring malformed [cli] preferences in config.toml"
        );
        CliOscConfig::default()
    })
}

fn parse_cli_osc_config(raw: &str) -> Result<CliOscConfig, toml::de::Error> {
    let parsed: UserConfigFile = toml::from_str(raw)?;
    Ok(parsed.cli)
}

/// Checks whether `bytes` contains a complete OSC 7501 capability probe reply:
/// `ESC ] 7501 ; ? ... (BEL | ESC \)`.
fn contains_osc7501_probe_reply(bytes: &[u8]) -> bool {
    const PREFIX: &[u8] = b"\x1b]7501;?";
    let mut offset = 0;
    while let Some(pos) = bytes[offset..]
        .windows(PREFIX.len())
        .position(|window| window == PREFIX)
    {
        let start = offset + pos + PREFIX.len();
        let rest = &bytes[start..];
        for (idx, &byte) in rest.iter().enumerate() {
            if byte == 0x07 {
                return true;
            }
            if byte == 0x1b && rest.get(idx + 1) == Some(&b'\\') {
                return true;
            }
        }
        offset = start;
    }
    false
}

/// Sends `ESC ] 7501 ; ? ESC \` on stdout and waits up to 50 ms for a reply on
/// stdin while temporarily in raw mode.
#[cfg(unix)]
fn probe_osc7501_tty() -> bool {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;

    let Ok(_raw) = crate::terminal_attach::RawModeGuard::enable() else {
        return false;
    };
    {
        let mut stdout = std::io::stdout();
        if stdout.write_all(OSC7501_PROBE.as_bytes()).is_err() || stdout.flush().is_err() {
            return false;
        }
    }

    let stdin = std::io::stdin();
    let fd = stdin.as_raw_fd();
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut collected = Vec::with_capacity(MAX_PROBE_REPLY_BYTES);
    let mut chunk = [0u8; 64];

    while collected.len() < MAX_PROBE_REPLY_BYTES {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if !poll_stdin_readable(fd, remaining) {
            break;
        }
        let max_read = (MAX_PROBE_REPLY_BYTES - collected.len()).min(chunk.len());
        match stdin.lock().read(&mut chunk[..max_read]) {
            Ok(0) => break,
            Ok(n) => {
                collected.extend_from_slice(&chunk[..n]);
                if contains_osc7501_probe_reply(&collected) {
                    return true;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    false
}

#[cfg(unix)]
fn poll_stdin_readable(fd: std::os::fd::RawFd, wait: Duration) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let timeout = libc::c_int::try_from(wait.as_millis()).unwrap_or(libc::c_int::MAX);
    loop {
        // SAFETY: `pfd` is a valid, stack-allocated `pollfd` for the duration of the call.
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout) };
        if ready > 0 {
            return (pfd.revents & libc::POLLIN) != 0;
        }
        if ready == 0 {
            return false;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

#[cfg(not(unix))]
fn probe_osc7501_tty() -> bool {
    false
}

fn encode_osc7501_text(text: &str) -> String {
    let clean: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT_CHARS)
        .collect();
    base64::engine::general_purpose::STANDARD.encode(clean)
}

fn sanitize_kind(kind: &str) -> String {
    kind.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(MAX_KIND_BYTES)
        .collect()
}

/// Formats an OSC 7501 `codewire/session` record.
fn session_status_record(state: &str, kind: &str, title: &str, message: &str) -> String {
    let mut record = format!("\x1b]7501;id={SESSION_RECORD_ID}:state={state}");
    let clean_kind = sanitize_kind(kind);
    if !clean_kind.is_empty() {
        record.push_str(&format!(":kind={clean_kind}"));
    }
    record.push_str(&format!(":app=cw:title={}", encode_osc7501_text(title)));
    if !message.is_empty() {
        record.push_str(&format!(":msg={}", encode_osc7501_text(message)));
    }
    record.push_str("\x1b\\");
    record
}

/// Formats an OSC 7501 `codewire/inbox` record for background blocked sessions.
fn inbox_blocked_record(blocked_count: usize) -> String {
    let title = if blocked_count == 1 {
        "1 session needs input".to_owned()
    } else {
        format!("{blocked_count} sessions need input")
    };
    format!(
        "\x1b]7501;id={INBOX_RECORD_ID}:state=blocked:app=cw:title={}\x1b\\",
        encode_osc7501_text(&title)
    )
}

/// Formats an OSC 0 terminal/tab title (`cw · <env>/<session>`, with `◆ ` prefix
/// when blocked). Control characters are stripped so titles cannot inject escapes.
fn osc0_title(environment: &str, session: &str, blocked: bool) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| !c.is_control())
            .take(MAX_TEXT_CHARS)
            .collect()
    };
    let env = clean(environment);
    let sess = clean(session);
    if blocked {
        format!(
            "\x1b]0;{} cw · {env}/{sess}\x1b\\",
            ProgramStatusState::Blocked.glyph()
        )
    } else {
        format!("\x1b]0;cw · {env}/{sess}\x1b\\")
    }
}

fn now_unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Computes the OSC 7577 suffix-keyed SHA-256 MAC (`SHA-256(body + ":" + token)`).
fn osc7577_mac_hex(body: &str, token: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    hasher.update(b":");
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        // Writing hex into a String never fails.
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn valid_resume_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Builds a signed OSC 7577 resume sequence targeting `cw attach <env> --session <id>`.
/// Carries only canonical environment and session identifiers, never credentials.
fn osc7577_register_record(
    token: &str,
    pid: u32,
    time_secs: i64,
    environment: &str,
    session: &str,
    cwd: &str,
) -> Option<String> {
    if token.is_empty()
        || !valid_resume_identifier(environment)
        || !valid_resume_identifier(session)
        || cwd.is_empty()
        || cwd.chars().any(char::is_control)
    {
        return None;
    }
    let argv = ["cw", "attach", environment, "--session", session];
    let argv_b64 = argv
        .iter()
        .map(|arg| base64::engine::general_purpose::STANDARD.encode(arg.as_bytes()))
        .collect::<Vec<_>>()
        .join(",");
    let cwd_b64 = base64::engine::general_purpose::STANDARD.encode(cwd.as_bytes());
    let body = format!("pid={pid}:time={time_secs}:argv={argv_b64}:cwd={cwd_b64}");
    let mac = osc7577_mac_hex(&body, token);
    Some(format!("\x1b]7577;{body}:mac={mac}\x1b\\"))
}

fn osc7577_clear_record(token: &str, pid: u32, time_secs: i64) -> String {
    let body = format!("pid={pid}:time={time_secs}:clear=1");
    let mac = osc7577_mac_hex(&body, token);
    format!("\x1b]7577;{body}:mac={mac}\x1b\\")
}

#[cfg(test)]
mod tests;
