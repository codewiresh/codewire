//! Native Rex split-rail mode (`cw ui --rail`) for #8026 Slice 4.
//!
//! Renders a standalone VM & durable-sessions rail designed to live inside a
//! docked Rex split pane (opened via `Codewire: Toggle Sidebar` from
//! `cw setup rex`). Selecting a session focuses an existing sibling Rex pane
//! carrying its OSC 7501 `codewire/session` record or opens a new native
//! sibling Rex pane running `cw attach <env> --session <id> --view screen`
//! — zero nested VT emulation.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::Context as _;
use base64::Engine as _;
use serde::Deserialize;

use super::console::{collect_switcher_environments, count_fleet_blocked};
use super::program_status::ProgramStatusState;
use super::sidebar::extract_sgr_mouse_events;
use super::switcher::SwitcherEnvironment;
use super::{
    environment_session_target_from_current, select_or_create_environment_session,
    wake_hibernated_session_target,
};
use crate::commands::inventory::Location;
use crate::commands::progress::terminal_text;
use crate::commands::{
    EnvCommand, EnvTargetArgs, EnvironmentPlacement, Globals, OutputFormat, current_cw_executable,
    handle_env_command,
};
use crate::config::{OsEnv, ResolvePaths};
use crate::output::{Capabilities, Key, OutputMode, Role, Style, decode_keys};
use crate::terminal_attach::{RawModeGuard, WindowSizeWatch, terminal_input, terminal_size};

const RAIL_RECORD_ID: &str = "codewire/rail";
const SESSION_RECORD_ID: &str = "codewire/session";
const TERMINAL_CREATOR: &str = "com.superlogical.terminal";
const FLEET_REFRESH_INTERVAL: Duration = Duration::from_secs(4);
const ALT_SCREEN_ENTER: &str = "\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h";
const ALT_SCREEN_LEAVE: &str = "\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l";

/// Emits the OSC 7501 `codewire/rail` marker while the rail is open and
/// withdraws it on drop so `Codewire: Toggle Sidebar` can find and close it.
struct RailOscGuard {
    active: bool,
}

impl RailOscGuard {
    fn enter() -> Self {
        let title_b64 = base64::engine::general_purpose::STANDARD.encode("Codewire");
        let seq =
            format!("\x1b]7501;id={RAIL_RECORD_ID}:state=idle:app=cw:title={title_b64}\x1b\\");
        let mut stdout = std::io::stdout();
        let _ = stdout.write_all(seq.as_bytes());
        let _ = stdout.flush();
        Self { active: true }
    }
}

impl Drop for RailOscGuard {
    fn drop(&mut self) {
        if self.active {
            let mut stdout = std::io::stdout();
            let _ = stdout
                .write_all(format!("\x1b]7501;id={RAIL_RECORD_ID}:state=clear\x1b\\").as_bytes());
            let _ = stdout.flush();
        }
    }
}

/// Restores alternate screen, cursor, and SGR mouse tracking on exit.
struct RailScreenGuard;

impl RailScreenGuard {
    fn enter() -> std::io::Result<Self> {
        let mut stdout = std::io::stdout();
        stdout.write_all(ALT_SCREEN_ENTER.as_bytes())?;
        stdout.flush()?;
        Ok(Self)
    }
}

impl Drop for RailScreenGuard {
    fn drop(&mut self) {
        let mut stdout = std::io::stdout();
        let _ = stdout.write_all(ALT_SCREEN_LEAVE.as_bytes());
        let _ = stdout.flush();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RailRow {
    LocationHeader(Location),
    Environment {
        env_index: usize,
    },
    Session {
        env_index: usize,
        session_index: usize,
    },
    NewSession {
        env_index: usize,
    },
}

impl RailRow {
    fn is_selectable(&self) -> bool {
        !matches!(self, Self::LocationHeader(_))
    }

    fn env_index(&self) -> Option<usize> {
        match self {
            Self::LocationHeader(_) => None,
            Self::Environment { env_index }
            | Self::Session { env_index, .. }
            | Self::NewSession { env_index } => Some(*env_index),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RailAction {
    None,
    Quit,
    Refresh,
    JumpBlocked,
    OpenSession {
        env_index: usize,
        session_index: usize,
    },
    WakeEnvironment {
        env_index: usize,
    },
    NewSession {
        env_index: usize,
    },
    NewVm,
}

struct RexRailState {
    environments: Vec<SwitcherEnvironment>,
    rows: Vec<RailRow>,
    cursor: usize,
    scroll_offset: usize,
    width: u16,
    height: u16,
    style: Style,
    notice: Option<String>,
}

impl RexRailState {
    fn new(environments: Vec<SwitcherEnvironment>, width: u16, height: u16, style: Style) -> Self {
        let mut state = Self {
            environments,
            rows: Vec::new(),
            cursor: 0,
            scroll_offset: 0,
            width,
            height,
            style,
            notice: None,
        };
        state.rebuild_rows();
        state
    }

    fn update_environments(&mut self, mut next: Vec<SwitcherEnvironment>) {
        for env in &mut next {
            if let Some(prev) = self
                .environments
                .iter()
                .find(|old| old.target.target_ref == env.target.target_ref)
            {
                env.collapsed = prev.collapsed;
            }
        }
        self.environments = next;
        self.rebuild_rows();
    }

    fn resize(&mut self, width: u16, height: u16) {
        self.width = width;
        self.height = height;
        self.ensure_cursor_visible();
    }

    fn set_notice(&mut self, message: impl Into<String>) {
        self.notice = Some(terminal_text(&message.into()));
    }

    fn rebuild_rows(&mut self) {
        self.rows.clear();
        for location in [Location::Local, Location::Cloud, Location::Host] {
            let group: Vec<usize> = self
                .environments
                .iter()
                .enumerate()
                .filter(|(_, env)| env.location == location)
                .map(|(idx, _)| idx)
                .collect();
            if group.is_empty() {
                continue;
            }
            self.rows.push(RailRow::LocationHeader(location));
            for env_index in group {
                self.rows.push(RailRow::Environment { env_index });
                let env = &self.environments[env_index];
                if !env.collapsed {
                    for session_index in 0..env.sessions.len() {
                        self.rows.push(RailRow::Session {
                            env_index,
                            session_index,
                        });
                    }
                    if is_running_state(&env.state) {
                        self.rows.push(RailRow::NewSession { env_index });
                    }
                }
            }
        }
        if self.rows.is_empty() {
            self.cursor = 0;
            self.scroll_offset = 0;
            return;
        }
        if self.cursor >= self.rows.len() || !self.rows[self.cursor].is_selectable() {
            self.cursor = self
                .rows
                .iter()
                .position(RailRow::is_selectable)
                .unwrap_or(0);
        }
        self.ensure_cursor_visible();
    }

    fn body_rows(&self) -> usize {
        usize::from(self.height).saturating_sub(2).max(1)
    }

    fn ensure_cursor_visible(&mut self) {
        let body = self.body_rows();
        if self.cursor < self.scroll_offset {
            self.scroll_offset = self.cursor;
        } else if self.cursor >= self.scroll_offset + body {
            self.scroll_offset = self.cursor + 1 - body;
        }
    }

    fn move_cursor(&mut self, delta: isize) {
        if self.rows.is_empty() {
            return;
        }
        let len = self.rows.len() as isize;
        let mut idx = self.cursor as isize;
        for _ in 0..self.rows.len() {
            idx = (idx + delta).rem_euclid(len);
            if self.rows[idx as usize].is_selectable() {
                self.cursor = idx as usize;
                self.ensure_cursor_visible();
                return;
            }
        }
    }

    fn handle_key(&mut self, key: Key) -> RailAction {
        match key {
            Key::Up | Key::Char('k') => {
                self.move_cursor(-1);
                RailAction::None
            }
            Key::Down | Key::Char('j') => {
                self.move_cursor(1);
                RailAction::None
            }
            Key::Left | Key::Char('h') => {
                if let Some(env_index) = self.rows.get(self.cursor).and_then(RailRow::env_index) {
                    self.environments[env_index].collapsed = true;
                    self.rebuild_rows();
                }
                RailAction::None
            }
            Key::Right | Key::Char('l') => {
                if let Some(env_index) = self.rows.get(self.cursor).and_then(RailRow::env_index) {
                    self.environments[env_index].collapsed = false;
                    self.rebuild_rows();
                }
                RailAction::None
            }
            Key::Enter => self.activate_cursor(),
            Key::Char('a') => RailAction::JumpBlocked,
            Key::Char('r') => RailAction::Refresh,
            Key::Char('c') => self
                .rows
                .get(self.cursor)
                .and_then(RailRow::env_index)
                .map_or(RailAction::None, |env_index| RailAction::NewSession {
                    env_index,
                }),
            Key::Char('n') => RailAction::NewVm,
            Key::Char('q') | Key::Escape | Key::CtrlC | Key::CtrlD => RailAction::Quit,
            _ => RailAction::None,
        }
    }

    fn handle_click(&mut self, row_1based: u16, col_1based: u16) -> RailAction {
        if row_1based == 1 {
            // Clicking right side of header triggers `+VM`.
            if col_1based >= self.width.saturating_sub(6) {
                return RailAction::NewVm;
            }
            return RailAction::None;
        }
        let body_row = usize::from(row_1based.saturating_sub(2));
        if body_row >= self.body_rows() {
            return RailAction::None;
        }
        let idx = self.scroll_offset + body_row;
        let Some(row) = self.rows.get(idx).cloned() else {
            return RailAction::None;
        };
        if !row.is_selectable() {
            return RailAction::None;
        }
        self.cursor = idx;
        self.ensure_cursor_visible();
        match row {
            RailRow::Environment { env_index } => {
                if is_running_state(&self.environments[env_index].state) {
                    self.environments[env_index].collapsed =
                        !self.environments[env_index].collapsed;
                    self.rebuild_rows();
                    RailAction::None
                } else {
                    RailAction::WakeEnvironment { env_index }
                }
            }
            RailRow::Session {
                env_index,
                session_index,
            } => RailAction::OpenSession {
                env_index,
                session_index,
            },
            RailRow::NewSession { env_index } => RailAction::NewSession { env_index },
            RailRow::LocationHeader(_) => RailAction::None,
        }
    }

    fn activate_cursor(&mut self) -> RailAction {
        let Some(row) = self.rows.get(self.cursor).cloned() else {
            return RailAction::NewVm;
        };
        match row {
            RailRow::Environment { env_index } => {
                let env = &self.environments[env_index];
                if !is_running_state(&env.state) {
                    RailAction::WakeEnvironment { env_index }
                } else if !env.sessions.is_empty() {
                    RailAction::OpenSession {
                        env_index,
                        session_index: 0,
                    }
                } else {
                    RailAction::NewSession { env_index }
                }
            }
            RailRow::Session {
                env_index,
                session_index,
            } => RailAction::OpenSession {
                env_index,
                session_index,
            },
            RailRow::NewSession { env_index } => RailAction::NewSession { env_index },
            RailRow::LocationHeader(_) => RailAction::None,
        }
    }

    fn render(&self) -> String {
        let width = usize::from(self.width.max(12));
        let body_rows = self.body_rows();
        let blocked = count_fleet_blocked(&self.environments, None, None);

        let mut out = String::with_capacity(width * usize::from(self.height) + 256);
        out.push_str("\x1b[H");

        // Header row
        let badge = if blocked > 0 {
            format!("◆ {blocked}")
        } else {
            "✓ 0".to_owned()
        };
        let header_left = format!(" CODEWIRE {badge}");
        let header_right = "[n:+VM] ";
        let header = format_two_col(&header_left, header_right, width);
        let _ = write!(
            out,
            "\x1b[1;1H{}\x1b[K",
            self.style.paint(Role::Strong, &header)
        );

        // Body rows
        if self.rows.is_empty() {
            let empty = clip_pad(" No VMs yet. Press n to create.", width);
            let _ = write!(
                out,
                "\x1b[2;1H{}\x1b[K",
                self.style.paint(Role::Dim, &empty)
            );
            for r in 1..body_rows {
                let _ = write!(out, "\x1b[{};1H\x1b[K", r + 2);
            }
        } else {
            for r in 0..body_rows {
                let row_num = r + 2;
                let idx = self.scroll_offset + r;
                let Some(row) = self.rows.get(idx) else {
                    let _ = write!(out, "\x1b[{row_num};1H\x1b[K");
                    continue;
                };
                let selected = idx == self.cursor;
                let rendered = self.render_row(row, width, selected);
                let _ = write!(out, "\x1b[{row_num};1H{rendered}\x1b[K");
            }
        }

        // Footer row
        let footer_row = usize::from(self.height.max(3));
        let footer_text = self.notice.as_deref().unwrap_or("↵ open · a blk · c/n · q");
        let footer = clip_pad(&format!(" {footer_text}"), width);
        let _ = write!(
            out,
            "\x1b[{footer_row};1H{}\x1b[K",
            self.style.paint(Role::Dim, &footer)
        );
        out
    }

    fn render_row(&self, row: &RailRow, width: usize, selected: bool) -> String {
        let (text, role) = match row {
            RailRow::LocationHeader(loc) => {
                let label = match loc {
                    Location::Local => " ▾ local",
                    Location::Cloud => " ▾ cloud",
                    Location::Host => " ▾ hosts",
                };
                (clip_pad(label, width), Role::Dim)
            }
            RailRow::Environment { env_index } => {
                let env = &self.environments[*env_index];
                let caret = if env.collapsed { "▸" } else { "▾" };
                let dot = if is_running_state(&env.state) {
                    "●"
                } else {
                    "◌"
                };
                let state_tag = short_env_state(&env.state);
                let left = format!("  {caret} {dot} {}", terminal_text(&env.name));
                (
                    format_two_col(&left, state_tag, width),
                    if is_running_state(&env.state) {
                        Role::Strong
                    } else {
                        Role::Dim
                    },
                )
            }
            RailRow::Session {
                env_index,
                session_index,
            } => {
                let sess = &self.environments[*env_index].sessions[*session_index];
                let label = if sess.name.is_empty() {
                    &sess.session_id
                } else {
                    &sess.name
                };
                let (glyph, tag, role) = session_badge(sess);
                let marker = if selected { "▸" } else { " " };
                let left = format!("   {marker} {glyph} {}", terminal_text(label));
                (format_two_col(&left, tag, width), role)
            }
            RailRow::NewSession { .. } => {
                let marker = if selected { "▸" } else { " " };
                (
                    clip_pad(&format!("   {marker} + new session"), width),
                    Role::Dim,
                )
            }
        };
        if selected {
            format!("\x1b[7m{text}\x1b[27m")
        } else {
            self.style.paint(role, &text)
        }
    }
}

fn session_badge(sess: &super::EnvironmentSessionView) -> (&'static str, &'static str, Role) {
    if let Some(status) = sess.program_status.as_ref() {
        return match status.state {
            ProgramStatusState::Blocked => ("◆", "blk", Role::Attention),
            ProgramStatusState::Working => ("●", "work", Role::Active),
            ProgramStatusState::Error => ("✕", "err", Role::Failure),
            ProgramStatusState::Done => ("✓", "done", Role::Success),
            ProgramStatusState::Idle => ("○", "idle", Role::Dim),
        };
    }
    match sess.state.as_str() {
        "Running" => ("○", "run", Role::Strong),
        "Exited" => ("✓", "done", Role::Success),
        "Failed" => ("✕", "err", Role::Failure),
        _ => ("◌", "end", Role::Dim),
    }
}

fn short_env_state(state: &str) -> &'static str {
    match state.to_ascii_lowercase().as_str() {
        "running" | "online" | "up" | "active" => "run",
        "hibernated" => "hib",
        "stopped" | "offline" => "stop",
        "starting" | "provisioning" => "boot",
        _ => "…",
    }
}

fn is_running_state(state: &str) -> bool {
    matches!(
        state.to_ascii_lowercase().as_str(),
        "running" | "online" | "up" | "active"
    )
}

fn clip_pad(text: &str, width: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    for ch in text.chars() {
        if count >= width {
            break;
        }
        out.push(ch);
        count += 1;
    }
    while count < width {
        out.push(' ');
        count += 1;
    }
    out
}

fn format_two_col(left: &str, right: &str, width: usize) -> String {
    let right_len = right.chars().count();
    if width <= right_len + 2 {
        return clip_pad(left, width);
    }
    let left_budget = width - right_len - 1;
    let left_clipped = clip_pad(left, left_budget);
    format!("{left_clipped} {right}")
}

/// Checks whether the current process is running inside a Rex pane.
fn inside_rex_env(var: &dyn Fn(&str) -> Option<OsString>) -> bool {
    var("REX_BLOCK").is_some_and(|v| !v.is_empty())
        || var("REX_SESSION").is_some_and(|v| !v.is_empty())
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct RexBlockList {
    #[serde(default)]
    blocks: Vec<RexBlock>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct RexBlock {
    #[serde(default)]
    block_id: String,
    #[serde(default)]
    creator_name: String,
    #[serde(default)]
    placement: String,
    #[serde(default)]
    window_id: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct RexProgramStatusResponse {
    #[serde(default)]
    records: Vec<RexProgramStatusRecord>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct RexProgramStatusRecord {
    #[serde(default)]
    id: String,
    #[serde(default)]
    title: String,
}

fn parse_rex_blocks(json: &str) -> Vec<RexBlock> {
    serde_json::from_str::<RexBlockList>(json)
        .map(|list| list.blocks)
        .unwrap_or_default()
}

fn parse_session_title_from_program_status(json: &str) -> Option<String> {
    let parsed = serde_json::from_str::<RexProgramStatusResponse>(json).ok()?;
    parsed
        .records
        .into_iter()
        .find(|r| r.id == SESSION_RECORD_ID && !r.title.is_empty())
        .map(|r| r.title)
}

/// Matches a `codewire/session` OSC 7501 title (`ENV/SESSION`) against the
/// target environment and session (accepting either display name or canonical ID).
fn title_matches_session(
    title: &str,
    env_name: &str,
    env_ref: &str,
    session_name: &str,
    session_id: &str,
) -> bool {
    let Some((t_env, t_sess)) = title.split_once('/') else {
        return false;
    };
    let env_ok = t_env == env_name || t_env == env_ref;
    let sess_ok = (!session_name.is_empty() && t_sess == session_name) || t_sess == session_id;
    env_ok && sess_ok
}

/// Finds an existing sibling Rex terminal block in the same window that is
/// already attached to `(env, session)`.
fn find_matching_sibling_block<F>(
    blocks: &[RexBlock],
    own_block_id: Option<&str>,
    env_name: &str,
    env_ref: &str,
    session_name: &str,
    session_id: &str,
    mut probe_title: F,
) -> Option<String>
where
    F: FnMut(&str) -> Option<String>,
{
    let own_window = own_block_id.and_then(|own| {
        blocks
            .iter()
            .find(|b| b.block_id == own)
            .map(|b| b.window_id.as_str())
    });
    for block in blocks {
        if own_block_id == Some(block.block_id.as_str()) {
            continue;
        }
        if block.creator_name != TERMINAL_CREATOR || block.placement != "placed" {
            continue;
        }
        if let Some(win) = own_window
            && !win.is_empty()
            && block.window_id != win
        {
            continue;
        }
        if let Some(title) = probe_title(&block.block_id)
            && title_matches_session(&title, env_name, env_ref, session_name, session_id)
        {
            return Some(block.block_id.clone());
        }
    }
    None
}

/// Builds credential-free `cw attach <env> --session <id> --view screen` args
/// for a native sibling Rex pane (zero nested sidebar, zero nested VT).
fn build_attach_argv(
    cw: &Path,
    location: Location,
    env_ref: &str,
    session_id: &str,
) -> Vec<OsString> {
    let mut argv = vec![cw.as_os_str().to_os_string()];
    match location {
        Location::Local => argv.push(OsString::from("--local")),
        Location::Cloud => argv.push(OsString::from("--cloud")),
        Location::Host => {}
    }
    argv.push(OsString::from("attach"));
    argv.push(OsString::from(env_ref));
    argv.push(OsString::from("--session"));
    argv.push(OsString::from(session_id));
    argv.push(OsString::from("--view"));
    argv.push(OsString::from("screen"));
    argv
}

fn build_new_session_argv(cw: &Path, location: Location, env_ref: &str) -> Vec<OsString> {
    let mut argv = vec![cw.as_os_str().to_os_string()];
    match location {
        Location::Local => argv.push(OsString::from("--local")),
        Location::Cloud => argv.push(OsString::from("--cloud")),
        Location::Host => {}
    }
    argv.push(OsString::from("shell"));
    argv.push(OsString::from(env_ref));
    argv.push(OsString::from("--durable"));
    argv
}

fn build_new_vm_argv(cw: &Path, placement: Option<EnvironmentPlacement>) -> Vec<OsString> {
    let mut argv = vec![cw.as_os_str().to_os_string()];
    match placement {
        Some(EnvironmentPlacement::Local) => argv.push(OsString::from("--local")),
        Some(EnvironmentPlacement::Platform) => argv.push(OsString::from("--cloud")),
        None => {}
    }
    argv.push(OsString::from("create"));
    argv
}

fn rex_list_blocks() -> Vec<RexBlock> {
    let output = crate::process::command("rex", &[])
        .args(["block", "ls", "--json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    match output {
        Ok(out) if out.status.success() => parse_rex_blocks(&String::from_utf8_lossy(&out.stdout)),
        _ => Vec::new(),
    }
}

fn rex_probe_session_title(block_id: &str) -> Option<String> {
    let output = crate::process::command("rex", &[])
        .args(["block", "call", "-b", block_id, "program_status"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_session_title_from_program_status(&String::from_utf8_lossy(&output.stdout))
}

fn rex_focus_block(block_id: &str) -> anyhow::Result<()> {
    let status = crate::process::command("rex", &[])
        .args(["focus", block_id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .context("run `rex focus`")?;
    if !status.success() {
        anyhow::bail!("`rex focus {block_id}` failed with status {status}");
    }
    Ok(())
}

fn rex_split_right(
    anchor_block: Option<&str>,
    label: &str,
    command_argv: &[OsString],
) -> anyhow::Result<()> {
    let mut cmd = crate::process::command("rex", &[]);
    cmd.arg("split")
        .arg("--split=right")
        .arg("--ratio=78")
        .arg("--label")
        .arg(label);
    if let Some(anchor) = anchor_block {
        cmd.arg("-b").arg(anchor);
    }
    cmd.arg("--");
    for arg in command_argv {
        cmd.arg(arg);
    }
    let output = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .context("run `rex split`")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("`rex split` failed: {}", stderr.trim());
    }
    Ok(())
}

fn open_or_focus_session_in_rex(
    cw: &Path,
    own_block_id: Option<&str>,
    env: &SwitcherEnvironment,
    session_index: usize,
) -> anyhow::Result<String> {
    let sess = env
        .sessions
        .get(session_index)
        .context("selected session is no longer present")?;
    let sess_label = if sess.name.is_empty() {
        sess.session_id.as_str()
    } else {
        sess.name.as_str()
    };
    let blocks = rex_list_blocks();
    if let Some(existing) = find_matching_sibling_block(
        &blocks,
        own_block_id,
        &env.name,
        &env.target.target_ref,
        &sess.name,
        &sess.session_id,
        rex_probe_session_title,
    ) {
        rex_focus_block(&existing)?;
        return Ok(format!("Focused {}/{sess_label}", env.name));
    }
    let argv = build_attach_argv(cw, env.location, &env.target.target_ref, &sess.session_id);
    let pane_label = format!("{}/{sess_label}", env.name);
    rex_split_right(own_block_id, &pane_label, &argv)?;
    Ok(format!("Opened {pane_label}"))
}

async fn wake_and_open_env(
    globals: &Globals,
    cw: &Path,
    own_block_id: Option<&str>,
    env: &SwitcherEnvironment,
) -> anyhow::Result<String> {
    let os_env = OsEnv;
    let paths = ResolvePaths::from_env(&os_env)?;
    let located = globals.with_org(env.organization_id.clone());
    if env.state.eq_ignore_ascii_case("hibernated") {
        let target =
            environment_session_target_from_current(&located, &paths, &os_env, env.target.clone())
                .await?;
        wake_hibernated_session_target(&located, &target).await?;
        let session = select_or_create_environment_session(&target).await?;
        let argv = build_attach_argv(
            cw,
            env.location,
            &env.target.target_ref,
            &session.session_id,
        );
        rex_split_right(own_block_id, &env.name, &argv)?;
        return Ok(format!("Woke {}", env.name));
    }
    let placement = match env.location {
        Location::Local => Some(EnvironmentPlacement::Local),
        Location::Cloud => Some(EnvironmentPlacement::Platform),
        Location::Host => None,
    };
    Box::pin(handle_env_command(
        &located,
        placement,
        EnvCommand::Start(
            EnvTargetArgs {
                environment: env.target.target_ref.clone(),
                output: OutputFormat::Text,
            }
            .into(),
        ),
    ))
    .await?;
    let target =
        environment_session_target_from_current(&located, &paths, &os_env, env.target.clone())
            .await?;
    let session = select_or_create_environment_session(&target).await?;
    let argv = build_attach_argv(
        cw,
        env.location,
        &env.target.target_ref,
        &session.session_id,
    );
    rex_split_right(own_block_id, &env.name, &argv)?;
    Ok(format!("Started {}", env.name))
}

/// Entrypoint for `cw ui --rail`: runs the docked VM & sessions rail inside Rex.
pub(crate) async fn handle_rex_rail_command(globals: &Globals) -> anyhow::Result<()> {
    if !inside_rex_env(&|name| std::env::var_os(name)) {
        anyhow::bail!(
            "`cw ui --rail` runs inside a Rex split pane. Outside Rex, use `cw ui --view sidebar`; inside Rex, run `cw setup rex` to add Codewire: Toggle Sidebar."
        );
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        anyhow::bail!("`cw ui --rail` requires an interactive terminal");
    }

    let cw: PathBuf = current_cw_executable()?;
    let own_block_id = std::env::var("REX_BLOCK").ok().filter(|v| !v.is_empty());
    let caps = Capabilities::from_process(OutputMode::Text);
    let (width, height) = terminal_size().unwrap_or((30, 24));
    let environments = collect_switcher_environments(globals).await?;

    let _osc_guard = RailOscGuard::enter();
    let _raw = RawModeGuard::enable()?;
    let _screen = RailScreenGuard::enter()?;

    let mut state = RexRailState::new(environments, width, height, caps.stdout_style());
    let mut input = terminal_input().await;
    let mut size_watch = WindowSizeWatch::new(true);
    let mut refresh = tokio::time::interval(FLEET_REFRESH_INTERVAL);
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    refresh.tick().await; // consume immediate first tick

    let draw = |st: &RexRailState| -> std::io::Result<()> {
        let frame = st.render();
        let mut stdout = std::io::stdout();
        stdout.write_all(frame.as_bytes())?;
        stdout.flush()
    };
    draw(&state)?;

    let mut buf = [0_u8; 256];
    let mut blocked_cursor: Option<(usize, usize)> = None;

    loop {
        tokio::select! {
            read = input.read(&mut buf) => {
                let n = read?;
                if n == 0 {
                    break;
                }
                let (mouse_events, rest) = extract_sgr_mouse_events(&buf[..n]);
                let mut actions = Vec::new();
                for ev in mouse_events {
                    if !ev.pressed {
                        continue;
                    }
                    match ev.button {
                        0 => actions.push(state.handle_click(ev.row, ev.col)),
                        64 => state.move_cursor(-1),
                        65 => state.move_cursor(1),
                        _ => {}
                    }
                }
                for key in decode_keys(&rest) {
                    actions.push(state.handle_key(key));
                }
                let mut should_quit = false;
                for action in actions {
                    match action {
                        RailAction::None => {}
                        RailAction::Quit => {
                            should_quit = true;
                            break;
                        }
                        RailAction::Refresh => {
                            if let Ok(next) = collect_switcher_environments(globals).await {
                                state.update_environments(next);
                                state.set_notice("Refreshed");
                            }
                        }
                        RailAction::JumpBlocked => {
                            if let Some((ei, si)) = next_blocked(&state.environments, blocked_cursor) {
                                blocked_cursor = Some((ei, si));
                                state.environments[ei].collapsed = false;
                                state.rebuild_rows();
                                match open_or_focus_session_in_rex(&cw, own_block_id.as_deref(), &state.environments[ei], si) {
                                    Ok(msg) => state.set_notice(msg),
                                    Err(err) => state.set_notice(format!("Error: {err}")),
                                }
                            } else {
                                state.set_notice("No blocked sessions");
                            }
                        }
                        RailAction::OpenSession { env_index, session_index } => {
                            if let Some(env) = state.environments.get(env_index) {
                                match open_or_focus_session_in_rex(&cw, own_block_id.as_deref(), env, session_index) {
                                    Ok(msg) => state.set_notice(msg),
                                    Err(err) => state.set_notice(format!("Error: {err}")),
                                }
                            }
                        }
                        RailAction::WakeEnvironment { env_index } => {
                            if let Some(env) = state.environments.get(env_index).cloned() {
                                state.set_notice(format!("Starting {}…", env.name));
                                draw(&state)?;
                                match wake_and_open_env(globals, &cw, own_block_id.as_deref(), &env).await {
                                    Ok(msg) => {
                                        state.set_notice(msg);
                                        if let Ok(next) = collect_switcher_environments(globals).await {
                                            state.update_environments(next);
                                        }
                                    }
                                    Err(err) => state.set_notice(format!("Start failed: {err}")),
                                }
                            }
                        }
                        RailAction::NewSession { env_index } => {
                            if let Some(env) = state.environments.get(env_index) {
                                let argv = build_new_session_argv(&cw, env.location, &env.target.target_ref);
                                match rex_split_right(own_block_id.as_deref(), &format!("{}/shell", env.name), &argv) {
                                    Ok(()) => state.set_notice(format!("New shell in {}", env.name)),
                                    Err(err) => state.set_notice(format!("Error: {err}")),
                                }
                            }
                        }
                        RailAction::NewVm => {
                            let argv = build_new_vm_argv(&cw, globals.placement);
                            match rex_split_right(own_block_id.as_deref(), "cw create", &argv) {
                                Ok(()) => state.set_notice("Opened cw create"),
                                Err(err) => state.set_notice(format!("Error: {err}")),
                            }
                        }
                    }
                }
                if should_quit {
                    break;
                }
                draw(&state)?;
            }
            Some((cols, rows)) = size_watch.changed() => {
                state.resize(cols, rows);
                draw(&state)?;
            }
            _ = refresh.tick() => {
                if let Ok(next) = collect_switcher_environments(globals).await {
                    state.update_environments(next);
                    draw(&state)?;
                }
            }
        }
    }

    Ok(())
}

fn next_blocked(
    environments: &[SwitcherEnvironment],
    after: Option<(usize, usize)>,
) -> Option<(usize, usize)> {
    let blocked: Vec<(usize, usize)> = environments
        .iter()
        .enumerate()
        .flat_map(|(ei, env)| {
            env.sessions.iter().enumerate().filter_map(move |(si, s)| {
                let is_blocked = s
                    .program_status
                    .as_ref()
                    .is_some_and(|st| st.state == ProgramStatusState::Blocked);
                is_blocked.then_some((ei, si))
            })
        })
        .collect();
    if blocked.is_empty() {
        return None;
    }
    match after.and_then(|cur| blocked.iter().position(|pair| *pair == cur)) {
        Some(idx) => Some(blocked[(idx + 1) % blocked.len()]),
        None => Some(blocked[0]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::sessions::EnvironmentSessionView;
    use crate::commands::sessions::program_status::ProgramStatusView;
    use crate::config::CurrentTargetConfig;
    use crate::output::Charset;

    fn mk_session(id: &str, name: &str, blocked: bool) -> EnvironmentSessionView {
        EnvironmentSessionView {
            session_id: id.into(),
            name: name.into(),
            parent_session_id: String::new(),
            cleanup_unknown: false,
            started_at: String::new(),
            launch_generation: 1,
            state: "Running".into(),
            command: vec!["claude".into()],
            working_dir: "/workspace".into(),
            pty: true,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            status_message: String::new(),
            program_status: blocked.then(|| ProgramStatusView {
                state: ProgramStatusState::Blocked,
                app: "claude".into(),
                kind: "permission".into(),
                title: "Approval".into(),
                message: "Run cargo test?".into(),
            }),
        }
    }

    fn mk_env(
        name: &str,
        state: &str,
        sessions: Vec<EnvironmentSessionView>,
    ) -> SwitcherEnvironment {
        SwitcherEnvironment {
            target: CurrentTargetConfig {
                kind: "local".into(),
                target_ref: name.into(),
                name: name.into(),
            },
            organization_id: None,
            name: name.into(),
            location: Location::Local,
            state: state.into(),
            sessions,
            collapsed: false,
        }
    }

    #[test]
    fn inside_rex_env_requires_rex_block_or_session() {
        assert!(!inside_rex_env(&|_| None));
        assert!(!inside_rex_env(
            &|k| (k == "REX_BLOCK").then(|| OsString::from(""))
        ));
        assert!(inside_rex_env(
            &|k| (k == "REX_BLOCK").then(|| OsString::from("block:1"))
        ));
        assert!(inside_rex_env(
            &|k| (k == "REX_SESSION").then(|| OsString::from("sess:1"))
        ));
    }

    #[test]
    fn find_matching_sibling_block_matches_same_window_osc_title_and_skips_self() {
        let json = r#"{
            "blocks": [
                {"block_id": "block:rail", "creator_name": "com.superlogical.terminal", "placement": "placed", "window_id": "win:1"},
                {"block_id": "block:other-win", "creator_name": "com.superlogical.terminal", "placement": "placed", "window_id": "win:2"},
                {"block_id": "block:match", "creator_name": "com.superlogical.terminal", "placement": "placed", "window_id": "win:1"}
            ]
        }"#;
        let blocks = parse_rex_blocks(json);
        let found = find_matching_sibling_block(
            &blocks,
            Some("block:rail"),
            "api-dev",
            "api-dev",
            "claude",
            "sess-1",
            |id| match id {
                "block:other-win" => Some("api-dev/claude".into()),
                "block:match" => Some("api-dev/claude".into()),
                _ => None,
            },
        );
        assert_eq!(found.as_deref(), Some("block:match"));
    }

    #[test]
    fn parse_program_status_extracts_codewire_session_title() {
        let json = r#"{
            "records": [
                {"id": "codewire/inbox", "title": "1 session blocked"},
                {"id": "codewire/session", "title": "api-dev/codex"}
            ]
        }"#;
        assert_eq!(
            parse_session_title_from_program_status(json).as_deref(),
            Some("api-dev/codex")
        );
    }

    #[test]
    fn build_attach_argv_uses_screen_view_and_zero_credentials() {
        let argv = build_attach_argv(Path::new("/usr/bin/cw"), Location::Local, "api-dev", "s-1");
        let strings: Vec<String> = argv
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            strings,
            vec![
                "/usr/bin/cw",
                "--local",
                "attach",
                "api-dev",
                "--session",
                "s-1",
                "--view",
                "screen"
            ]
        );
    }

    #[test]
    fn rail_state_navigation_and_blocked_jump_work() {
        let envs = vec![
            mk_env(
                "api-dev",
                "running",
                vec![
                    mk_session("s1", "claude", false),
                    mk_session("s2", "codex", true),
                ],
            ),
            mk_env("frontend", "stopped", vec![]),
        ];
        let mut state = RexRailState::new(envs, 30, 14, Style::new(false, Charset::Unicode));
        assert_eq!(state.handle_key(Key::Char('a')), RailAction::JumpBlocked);
        assert_eq!(next_blocked(&state.environments, None), Some((0, 1)));
        assert_eq!(
            next_blocked(&state.environments, Some((0, 1))),
            Some((0, 1))
        );
        let rendered = state.render();
        assert!(rendered.contains("CODEWIRE ◆ 1"));
        assert!(rendered.contains("api-dev"));
        assert!(rendered.contains("codex"));
        assert!(rendered.contains("frontend"));
    }
}
