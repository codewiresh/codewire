//! Herdr-style composited 2-pane Sidebar mode for `cw` (#8026 Slice 3).
//!
//! Renders a persistent, collapsible VM & sessions left rail alongside a live
//! composited terminal viewport backed by [`super::vt::VtScreen`], with live
//! `program_status` updates, `Ctrl-] w` focus toggling, `Ctrl-] s` layout
//! toggling, and SGR 1006 mouse click support.
//!
//! Purity invariant: only entered when `ActiveView::Sidebar` is active on an
//! interactive `cw attach` / `cw ui` / bare `cw` session. Plain `cw shell` and
//! `screen` mode never instantiate `VtScreen` or enter this module.

use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write};
use std::time::Duration;

use super::attach_mode::{self, AttachKind, TerminalMode};
use super::console::{collect_switcher_environments, count_fleet_blocked};
use super::navigation::AttachNavigationDecoder;
use super::place::{SessionPlace, session_reference};
use super::platform_attach::{
    AttachFailure, StdinSource, classify_client_error, recover_ended_precondition,
    send_stream_status,
};
use super::program_status::{ProgramStatusState, ProgramStatusView};
use super::reattach;
use super::switcher::{SwitcherAction, SwitcherEnvironment};
use super::vt::VtScreen;
use super::{
    AttachExit, EnvironmentSessionTarget, EnvironmentSessionView, platform_session_is_terminal,
};
use crate::commands::Globals;
use crate::commands::inventory::Location;
use crate::commands::osc_bridge::{
    MIN_SIDEBAR_WIDTH, NavPrefix, OscSessionBridge, load_cli_preferences,
};
use crate::commands::progress::terminal_text;
use crate::output::{Capabilities, Charset, Key, Line, OutputMode, Role, Style, decode_keys};
use anyhow::Context as _;
use codewire_client::hosted_shell::InputStream;

/// Minimum terminal dimensions required to render the 2-pane sidebar cleanly.
pub(crate) const MIN_SIDEBAR_TERMINAL_COLS: u16 = 60;
pub(crate) const MIN_SIDEBAR_TERMINAL_ROWS: u16 = 6;
const MIN_PTY_COLS: u16 = 24;
const FLEET_REFRESH_INTERVAL: Duration = Duration::from_secs(4);

/// Computed geometry for the 2-pane sidebar layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SidebarLayout {
    pub(crate) total_cols: u16,
    pub(crate) total_rows: u16,
    pub(crate) rail_width: u16,
    pub(crate) pty_cols: u16,
    pub(crate) pty_rows: u16,
}

impl SidebarLayout {
    /// Computes the 2-pane geometry, or `None` if the terminal is too small.
    pub(crate) fn compute(
        total_cols: u16,
        total_rows: u16,
        preferred_rail_width: u16,
    ) -> Option<Self> {
        if total_cols < MIN_SIDEBAR_TERMINAL_COLS || total_rows < MIN_SIDEBAR_TERMINAL_ROWS {
            return None;
        }
        let max_rail = total_cols.saturating_sub(MIN_PTY_COLS + 1);
        if max_rail < MIN_SIDEBAR_WIDTH {
            return None;
        }
        let rail_width = preferred_rail_width.clamp(MIN_SIDEBAR_WIDTH, max_rail);
        let pty_cols = total_cols.saturating_sub(rail_width + 1);
        let pty_rows = total_rows.saturating_sub(2);
        Some(Self {
            total_cols,
            total_rows,
            rail_width,
            pty_cols,
            pty_rows,
        })
    }

    pub(crate) fn pty_size(self) -> (u16, u16) {
        (self.pty_cols, self.pty_rows)
    }
}

/// Which pane currently receives keyboard input in sidebar mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SidebarFocus {
    Terminal,
    Rail,
}

/// Decoded SGR 1006 mouse event (1-based terminal coordinates).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MouseEvent {
    pub(crate) button: u16,
    pub(crate) col: u16,
    pub(crate) row: u16,
    pub(crate) pressed: bool,
}

/// Splits SGR 1006 mouse sequences (`CSI < Pb ; Px ; Py M/m`) out of raw stdin
/// bytes, returning `(mouse_events, remaining_non_mouse_bytes)`.
pub(crate) fn extract_sgr_mouse_events(input: &[u8]) -> (Vec<MouseEvent>, Vec<u8>) {
    let mut events = Vec::new();
    let mut rest = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i..].starts_with(b"\x1b[<")
            && let Some((event, len)) = parse_sgr_mouse_at(&input[i..])
        {
            events.push(event);
            i += len;
            continue;
        }
        rest.push(input[i]);
        i += 1;
    }
    (events, rest)
}

fn parse_sgr_mouse_at(bytes: &[u8]) -> Option<(MouseEvent, usize)> {
    // Format: ESC [ < Pb ; Px ; Py M (press) or m (release)
    let tail = bytes.strip_prefix(b"\x1b[<")?;
    let end = tail
        .iter()
        .take(32)
        .position(|b| matches!(b, b'M' | b'm'))?;
    let pressed = tail[end] == b'M';
    let body = std::str::from_utf8(&tail[..end]).ok()?;
    let mut parts = body.split(';');
    let button: u16 = parts.next()?.parse().ok()?;
    let col: u16 = parts.next()?.parse().ok()?;
    let row: u16 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((
        MouseEvent {
            button,
            col,
            row,
            pressed,
        },
        3 + end + 1,
    ))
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
struct ConfirmStop {
    env_index: usize,
    session_id: String,
    label: String,
}

/// Result of handling a rail key or mouse event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RailStep {
    Continue,
    ToggleSidebar,
    Action(SwitcherAction),
}

/// Complete state of the composited 2-pane sidebar view.
pub(crate) struct SidebarState {
    environments: Vec<SwitcherEnvironment>,
    rows: Vec<RailRow>,
    cursor: usize,
    scroll_offset: usize,
    focus: SidebarFocus,
    active_location: String,
    active_env_ref: String,
    active_env_name: String,
    active_session_id: String,
    active_session_label: String,
    active_program_status: Option<ProgramStatusView>,
    confirm_stop: Option<ConfirmStop>,
    prefix: NavPrefix,
    style: Style,
    layout: SidebarLayout,
    vt: VtScreen,
}

impl SidebarState {
    #[expect(
        clippy::too_many_arguments,
        reason = "constructs complete sidebar state from active attachment metadata"
    )]
    pub(crate) fn new(
        environments: Vec<SwitcherEnvironment>,
        active_location: String,
        active_env_ref: String,
        active_env_name: String,
        active_session_id: String,
        active_session_label: String,
        active_program_status: Option<ProgramStatusView>,
        prefix: NavPrefix,
        style: Style,
        layout: SidebarLayout,
    ) -> Self {
        let vt = VtScreen::new(layout.pty_cols, layout.pty_rows);
        let mut state = Self {
            environments,
            rows: Vec::new(),
            cursor: 0,
            scroll_offset: 0,
            focus: SidebarFocus::Terminal,
            active_location: terminal_text(&active_location),
            active_env_ref,
            active_env_name: terminal_text(&active_env_name),
            active_session_id,
            active_session_label: terminal_text(&active_session_label),
            active_program_status,
            confirm_stop: None,
            prefix,
            style,
            layout,
            vt,
        };
        state.rebuild_rows();
        state.focus_active_session_row();
        state
    }

    pub(crate) fn layout(&self) -> SidebarLayout {
        self.layout
    }

    pub(crate) fn focus(&self) -> SidebarFocus {
        self.focus
    }

    pub(crate) fn toggle_focus(&mut self) {
        self.focus = match self.focus {
            SidebarFocus::Terminal => SidebarFocus::Rail,
            SidebarFocus::Rail => SidebarFocus::Terminal,
        };
        self.confirm_stop = None;
    }

    pub(crate) fn feed_pty_output(&mut self, bytes: &[u8]) {
        self.vt.feed(bytes);
    }

    pub(crate) fn resize(&mut self, layout: SidebarLayout) {
        self.layout = layout;
        self.vt.resize(layout.pty_cols, layout.pty_rows);
        self.ensure_cursor_visible();
    }

    pub(crate) fn update_active_program_status(&mut self, status: Option<ProgramStatusView>) {
        self.active_program_status = status.clone();
        for env in &mut self.environments {
            if env.target.target_ref == self.active_env_ref {
                for sess in &mut env.sessions {
                    if sess.session_id == self.active_session_id {
                        sess.program_status = status.clone();
                    }
                }
            }
        }
    }

    /// Replaces the fleet snapshot while preserving collapsed state per VM.
    pub(crate) fn update_environments(&mut self, mut next: Vec<SwitcherEnvironment>) {
        for env in &mut next {
            if let Some(prev) = self
                .environments
                .iter()
                .find(|old| old.target.target_ref == env.target.target_ref)
            {
                env.collapsed = prev.collapsed;
            }
            if env.target.target_ref == self.active_env_ref
                && let Some(active) = env
                    .sessions
                    .iter_mut()
                    .find(|s| s.session_id == self.active_session_id)
                && self.active_program_status.is_some()
            {
                active.program_status = self.active_program_status.clone();
            }
        }
        self.environments = next;
        self.rebuild_rows();
    }

    pub(crate) fn other_blocked_count(&self) -> usize {
        count_fleet_blocked(
            &self.environments,
            Some(&self.active_env_ref),
            Some(&self.active_session_id),
        )
    }

    pub(crate) fn total_blocked_count(&self) -> usize {
        count_fleet_blocked(&self.environments, None, None)
    }

    pub(crate) fn handle_rail_key(&mut self, key: Key) -> RailStep {
        if let Some(confirm) = self.confirm_stop.take() {
            return match key {
                Key::Char('y' | 'Y') => RailStep::Action(SwitcherAction::StopSession {
                    env_index: confirm.env_index,
                    session_id: confirm.session_id,
                }),
                _ => RailStep::Continue,
            };
        }
        match key {
            Key::Up | Key::Char('k') => self.move_cursor(-1),
            Key::Down | Key::Char('j') => self.move_cursor(1),
            Key::Left => self.set_selected_collapsed(true),
            Key::Right => self.set_selected_collapsed(false),
            Key::Enter => return self.activate_row(self.cursor),
            Key::Char('c') => {
                if let Some(env_index) = self.target_env_for_new_session() {
                    return RailStep::Action(SwitcherAction::NewSession { env_index });
                }
            }
            Key::Char('n') => return RailStep::Action(SwitcherAction::NewEnvironment),
            Key::Char('x') => self.begin_stop_confirm(),
            Key::Char('s') => return RailStep::ToggleSidebar,
            Key::Escape | Key::Char('\t') => {
                self.focus = SidebarFocus::Terminal;
            }
            _ => {}
        }
        RailStep::Continue
    }

    pub(crate) fn handle_mouse(&mut self, event: MouseEvent) -> RailStep {
        if !event.pressed {
            return RailStep::Continue;
        }
        let rail_w = self.layout.rail_width;
        // Wheel up (64) / down (65) over the rail scrolls rail selection.
        if event.col <= rail_w {
            if event.button == 64 {
                self.move_cursor(-1);
                return RailStep::Continue;
            }
            if event.button == 65 {
                self.move_cursor(1);
                return RailStep::Continue;
            }
        }
        // Only left button (0) clicks trigger focus/selection.
        if event.button != 0 {
            return RailStep::Continue;
        }
        // Click in the right terminal viewport focuses the terminal.
        if event.col > rail_w + 1 {
            self.focus = SidebarFocus::Terminal;
            self.confirm_stop = None;
            return RailStep::Continue;
        }
        // Click on `[+VM]` button in top-left header (row 1).
        if event.row == 1 && event.col >= rail_w.saturating_sub(5) && event.col <= rail_w {
            return RailStep::Action(SwitcherAction::NewEnvironment);
        }
        // Click on a rail body row (rows 2..=1 + pty_rows).
        if event.row >= 2 && event.row < self.layout.total_rows {
            let body_offset = usize::from(event.row - 2);
            let row_idx = self.scroll_offset + body_offset;
            if let Some(row) = self.rows.get(row_idx).cloned()
                && row.is_selectable()
            {
                self.focus = SidebarFocus::Rail;
                self.cursor = row_idx;
                self.confirm_stop = None;
                return match row {
                    RailRow::Environment { env_index } => {
                        if self.environments[env_index].is_running() {
                            self.environments[env_index].collapsed =
                                !self.environments[env_index].collapsed;
                            self.rebuild_rows();
                            RailStep::Continue
                        } else {
                            RailStep::Action(SwitcherAction::WakeAndAttach { env_index })
                        }
                    }
                    RailRow::Session { .. } | RailRow::NewSession { .. } => {
                        self.activate_row(row_idx)
                    }
                    RailRow::LocationHeader(_) => RailStep::Continue,
                };
            }
        }
        RailStep::Continue
    }

    fn activate_row(&self, row_idx: usize) -> RailStep {
        let Some(row) = self.rows.get(row_idx) else {
            return RailStep::Continue;
        };
        match *row {
            RailRow::LocationHeader(_) => RailStep::Continue,
            RailRow::Session {
                env_index,
                session_index,
            } => RailStep::Action(SwitcherAction::AttachSession {
                env_index,
                session_id: self.environments[env_index].sessions[session_index]
                    .session_id
                    .clone(),
            }),
            RailRow::Environment { env_index } => {
                if self.environments[env_index].is_running() {
                    RailStep::Action(SwitcherAction::AttachEnvironment { env_index })
                } else {
                    RailStep::Action(SwitcherAction::WakeAndAttach { env_index })
                }
            }
            RailRow::NewSession { env_index } => {
                RailStep::Action(SwitcherAction::NewSession { env_index })
            }
        }
    }

    fn begin_stop_confirm(&mut self) {
        if let Some(&RailRow::Session {
            env_index,
            session_index,
        }) = self.rows.get(self.cursor)
        {
            let env = &self.environments[env_index];
            let session = &env.sessions[session_index];
            self.confirm_stop = Some(ConfirmStop {
                env_index,
                session_id: session.session_id.clone(),
                label: format!("{}/{}", env.name, session_reference(session)),
            });
        }
    }

    fn target_env_for_new_session(&self) -> Option<usize> {
        if let Some(env_index) = self.rows.get(self.cursor).and_then(RailRow::env_index)
            && self.environments[env_index].is_running()
        {
            return Some(env_index);
        }
        self.environments
            .iter()
            .position(SwitcherEnvironment::is_running)
    }

    fn set_selected_collapsed(&mut self, collapsed: bool) {
        let Some(env_index) = self.rows.get(self.cursor).and_then(RailRow::env_index) else {
            return;
        };
        if self.environments[env_index].collapsed == collapsed {
            return;
        }
        self.environments[env_index].collapsed = collapsed;
        self.rebuild_rows();
        if let Some(pos) = self
            .rows
            .iter()
            .position(|row| matches!(row, RailRow::Environment { env_index: i } if *i == env_index))
        {
            self.cursor = pos;
            self.ensure_cursor_visible();
        }
    }

    fn move_cursor(&mut self, delta: isize) {
        let selectable: Vec<usize> = self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(i, row)| row.is_selectable().then_some(i))
            .collect();
        if selectable.is_empty() {
            return;
        }
        let pos = selectable
            .iter()
            .position(|&i| i == self.cursor)
            .unwrap_or(0);
        let next = if delta < 0 {
            if pos == 0 {
                selectable.len() - 1
            } else {
                pos - 1
            }
        } else {
            (pos + 1) % selectable.len()
        };
        self.cursor = selectable[next];
        self.ensure_cursor_visible();
    }

    fn rebuild_rows(&mut self) {
        let mut rows = Vec::new();
        for location in [Location::Local, Location::Cloud, Location::Host] {
            let indices: Vec<usize> = self
                .environments
                .iter()
                .enumerate()
                .filter_map(|(idx, env)| (env.location == location).then_some(idx))
                .collect();
            if indices.is_empty() {
                continue;
            }
            rows.push(RailRow::LocationHeader(location));
            for env_index in indices {
                rows.push(RailRow::Environment { env_index });
                let env = &self.environments[env_index];
                if !env.collapsed {
                    for session_index in 0..env.sessions.len() {
                        rows.push(RailRow::Session {
                            env_index,
                            session_index,
                        });
                    }
                    if env.is_running() {
                        rows.push(RailRow::NewSession { env_index });
                    }
                }
            }
        }
        self.rows = rows;
        if self.cursor >= self.rows.len()
            || !self
                .rows
                .get(self.cursor)
                .is_some_and(RailRow::is_selectable)
        {
            self.cursor = self
                .rows
                .iter()
                .position(RailRow::is_selectable)
                .unwrap_or(0);
        }
        self.ensure_cursor_visible();
    }

    fn focus_active_session_row(&mut self) {
        if let Some(pos) = self.rows.iter().position(|row| match *row {
            RailRow::Session {
                env_index,
                session_index,
            } => {
                self.environments[env_index].target.target_ref == self.active_env_ref
                    && self.environments[env_index].sessions[session_index].session_id
                        == self.active_session_id
            }
            _ => false,
        }) {
            self.cursor = pos;
            self.ensure_cursor_visible();
        }
    }

    fn ensure_cursor_visible(&mut self) {
        let visible_rows = usize::from(self.layout.pty_rows).max(1);
        if self.cursor < self.scroll_offset {
            self.scroll_offset = self.cursor;
        } else if self.cursor >= self.scroll_offset + visible_rows {
            self.scroll_offset = self.cursor + 1 - visible_rows;
        }
    }

    /// Renders the complete 2-pane frame into an ANSI string wrapped in
    /// synchronized output (`DEC 2026`) so the host terminal paints atomically.
    pub(crate) fn render_frame(&self) -> String {
        let mut out = String::with_capacity(
            usize::from(self.layout.total_cols) * usize::from(self.layout.total_rows) * 2,
        );
        // Begin synchronized update + hide cursor while painting.
        out.push_str("\x1b[?2026h\x1b[?25l");

        let divider = match self.style.charset() {
            Charset::Unicode => "│",
            Charset::Ascii => "|",
        };
        let divider_role = match self.focus {
            SidebarFocus::Rail => Role::Active,
            SidebarFocus::Terminal => Role::Dim,
        };
        let divider_rendered = self.style.paint(divider_role, divider);

        // Row 1: top header bar (left rail header + divider + right session header).
        let _ = write!(out, "\x1b[1;1H\x1b[0m");
        out.push_str(&self.render_rail_header());
        out.push_str(&divider_rendered);
        out.push_str(&self.render_terminal_header());
        out.push_str("\x1b[0m");

        // Body rows (rows 2..=1 + pty_rows).
        let body_rows = usize::from(self.layout.pty_rows);
        for row_offset in 0..body_rows {
            let term_row = row_offset + 2;
            let _ = write!(out, "\x1b[{term_row};1H\x1b[0m");
            out.push_str(&self.render_rail_row(self.scroll_offset + row_offset));
            out.push_str("\x1b[0m");
            out.push_str(&divider_rendered);
            self.vt.render_row_into(row_offset, &mut out);
        }

        // Bottom row: footer hints (or stop confirmation prompt).
        let _ = write!(out, "\x1b[{};1H\x1b[0m", self.layout.total_rows);
        out.push_str(&self.render_footer());
        out.push_str("\x1b[0m");

        // Position cursor in the terminal pane when terminal has focus.
        if self.focus == SidebarFocus::Terminal && self.vt.cursor_visible() {
            let (vt_col, vt_row) = self.vt.cursor_position();
            let host_col = self.layout.rail_width + 2 + vt_col;
            let host_row = 2 + vt_row;
            let _ = write!(out, "\x1b[{host_row};{host_col}H\x1b[?25h");
        }
        // End synchronized update.
        out.push_str("\x1b[?2026l");
        out
    }

    fn render_rail_header(&self) -> String {
        let width = usize::from(self.layout.rail_width);
        let blocked = self.total_blocked_count();
        let blocked_text = if blocked > 0 {
            let glyph = match self.style.charset() {
                Charset::Unicode => "◆",
                Charset::Ascii => "!",
            };
            format!(" {glyph} {blocked}")
        } else {
            String::new()
        };
        let title_role = match self.focus {
            SidebarFocus::Rail => Role::Active,
            SidebarFocus::Terminal => Role::Strong,
        };
        let left_chars = " CODEWIRE".chars().count() + blocked_text.chars().count();
        let btn = "[+VM]";
        let pad = width.saturating_sub(left_chars + btn.len() + 1);
        let mut line = Line::new().styled(title_role, " CODEWIRE");
        if !blocked_text.is_empty() {
            line = line.styled(Role::Attention, blocked_text);
        }
        if pad > 0 {
            line = line.plain(" ".repeat(pad));
        }
        line = line.styled(Role::Active, btn).plain(" ");
        pad_line(line, width, self.style)
    }

    fn render_terminal_header(&self) -> String {
        let width = usize::from(self.layout.pty_cols);
        let mut line = Line::new().plain(format!(
            " {}: {} / {}",
            self.active_location, self.active_env_name, self.active_session_label
        ));
        if let Some(status) = &self.active_program_status {
            let (glyph, role) = status_glyph_and_role(status.state, self.style.charset());
            line = line
                .plain("  ")
                .styled(role, format!("{glyph} {}", status.table_label()));
        }
        pad_line(line, width, self.style)
    }

    fn render_rail_row(&self, row_idx: usize) -> String {
        let width = usize::from(self.layout.rail_width);
        let Some(row) = self.rows.get(row_idx) else {
            return " ".repeat(width);
        };
        let focused_selected = self.focus == SidebarFocus::Rail && row_idx == self.cursor;
        let line = match *row {
            RailRow::LocationHeader(location) => {
                let chevron = match self.style.charset() {
                    Charset::Unicode => "▾",
                    Charset::Ascii => "v",
                };
                let label = match location {
                    Location::Local => "local",
                    Location::Cloud => "cloud",
                    Location::Host => "hosts",
                };
                Line::new().styled(Role::Dim, format!(" {chevron} {label}"))
            }
            RailRow::Environment { env_index } => {
                let env = &self.environments[env_index];
                let chevron = match (env.collapsed, self.style.charset()) {
                    (true, Charset::Unicode) => "▸",
                    (false, Charset::Unicode) => "▾",
                    (true, Charset::Ascii) => ">",
                    (false, Charset::Ascii) => "v",
                };
                let (dot, dot_role, tag) = if env.is_running() {
                    (
                        match self.style.charset() {
                            Charset::Unicode => "●",
                            Charset::Ascii => "*",
                        },
                        Role::Success,
                        "[run]",
                    )
                } else {
                    (
                        match self.style.charset() {
                            Charset::Unicode => "◌",
                            Charset::Ascii => "o",
                        },
                        Role::Dim,
                        "[stop]",
                    )
                };
                let name = terminal_text(&env.name);
                let name_role = if focused_selected {
                    Role::Active
                } else if env.is_running() {
                    Role::Strong
                } else {
                    Role::Dim
                };
                let prefix = if focused_selected { "▸ " } else { "  " };
                Line::new()
                    .styled(
                        if focused_selected {
                            Role::Active
                        } else {
                            Role::Dim
                        },
                        format!("{prefix}{chevron} "),
                    )
                    .styled(dot_role, format!("{dot} "))
                    .styled(name_role, format!("{name} "))
                    .styled(Role::Dim, tag)
            }
            RailRow::Session {
                env_index,
                session_index,
            } => {
                let env = &self.environments[env_index];
                let session = &env.sessions[session_index];
                let is_active = env.target.target_ref == self.active_env_ref
                    && session.session_id == self.active_session_id;
                let marker = if focused_selected || is_active {
                    match self.style.charset() {
                        Charset::Unicode => "▸",
                        Charset::Ascii => ">",
                    }
                } else {
                    " "
                };
                let (glyph, status_role, badge) = match &session.program_status {
                    Some(st) => {
                        let (g, r) = status_glyph_and_role(st.state, self.style.charset());
                        (g, r, short_status_badge(st))
                    }
                    None => (
                        match self.style.charset() {
                            Charset::Unicode => "○",
                            Charset::Ascii => "o",
                        },
                        Role::Dim,
                        "idle",
                    ),
                };
                let label = terminal_text(&session_reference(session));
                let name_role = if focused_selected {
                    Role::Active
                } else if is_active {
                    Role::Strong
                } else {
                    Role::Dim
                };
                Line::new()
                    .styled(
                        if focused_selected || is_active {
                            Role::Active
                        } else {
                            Role::Dim
                        },
                        format!("   {marker} "),
                    )
                    .styled(status_role, format!("{glyph} "))
                    .styled(name_role, format!("{label} "))
                    .styled(status_role, badge)
            }
            RailRow::NewSession { .. } => {
                let role = if focused_selected {
                    Role::Active
                } else {
                    Role::Dim
                };
                let marker = if focused_selected { "▸" } else { " " };
                Line::new().styled(role, format!("   {marker} + new session"))
            }
        };
        if focused_selected && self.style.color() {
            // Subtle inverse highlight on the focused rail selection row.
            format!("\x1b[7m{}\x1b[0m", pad_line(line, width, self.style))
        } else {
            pad_line(line, width, self.style)
        }
    }

    fn render_footer(&self) -> String {
        let width = usize::from(self.layout.total_cols);
        if let Some(confirm) = &self.confirm_stop {
            let line = Line::new().styled(
                Role::Attention,
                format!(
                    " Stop session {}? [y] yes  [any other key] cancel",
                    confirm.label
                ),
            );
            return pad_line(line, width, self.style);
        }
        let sep = match self.style.charset() {
            Charset::Unicode => " │ ",
            Charset::Ascii => " | ",
        };
        let line = match self.focus {
            SidebarFocus::Terminal => {
                if let Some(short) = self.prefix.short_label() {
                    Line::new()
                        .styled(Role::Dim, format!(" {short} s hide rail"))
                        .styled(Role::Dim, sep)
                        .styled(Role::Dim, format!("{short} w focus rail"))
                        .styled(Role::Dim, sep)
                        .styled(Role::Dim, format!("{short} a next blocked"))
                        .styled(Role::Dim, sep)
                        .styled(Role::Dim, format!("{short} c new"))
                        .styled(Role::Dim, sep)
                        .styled(Role::Dim, format!("{short} d det"))
                } else {
                    Line::new().styled(Role::Dim, " Click rail to switch sessions")
                }
            }
            SidebarFocus::Rail => Line::new().styled(Role::Active, " [Rail] ").styled(
                Role::Dim,
                "↑/↓ move · ←/→ fold · Enter attach · c new · n VM · x stop · s hide · Esc term",
            ),
        };
        pad_line(line, width, self.style)
    }
}

fn pad_line(line: Line, width: usize, style: Style) -> String {
    let truncated = line.truncate(width);
    let rendered_width = truncated.width();
    let mut rendered = truncated.render(style);
    if rendered_width < width {
        rendered.push_str(&" ".repeat(width - rendered_width));
    }
    rendered
}

fn short_status_badge(status: &ProgramStatusView) -> &'static str {
    match status.state {
        ProgramStatusState::Working => "work",
        ProgramStatusState::Blocked => match status.kind.as_str() {
            "permission" => "perm",
            "question" => "ask",
            "auth" => "auth",
            _ => "wait",
        },
        ProgramStatusState::Done => "done",
        ProgramStatusState::Error => "err",
        ProgramStatusState::Idle => "idle",
    }
}

fn status_glyph_and_role(state: ProgramStatusState, charset: Charset) -> (&'static str, Role) {
    match (state, charset) {
        (ProgramStatusState::Working, Charset::Unicode) => ("●", Role::Active),
        (ProgramStatusState::Working, Charset::Ascii) => ("*", Role::Active),
        (ProgramStatusState::Blocked, Charset::Unicode) => ("◆", Role::Attention),
        (ProgramStatusState::Blocked, Charset::Ascii) => ("!", Role::Attention),
        (ProgramStatusState::Done, Charset::Unicode) => ("✓", Role::Success),
        (ProgramStatusState::Done, Charset::Ascii) => ("+", Role::Success),
        (ProgramStatusState::Error, Charset::Unicode) => ("✕", Role::Failure),
        (ProgramStatusState::Error, Charset::Ascii) => ("x", Role::Failure),
        (ProgramStatusState::Idle, Charset::Unicode) => ("○", Role::Dim),
        (ProgramStatusState::Idle, Charset::Ascii) => ("o", Role::Dim),
    }
}

/// RAII guard that enters alternate screen + SGR 1006 mouse tracking on enter
/// and restores the host terminal cleanly on drop.
struct SidebarTerminalGuard;

impl SidebarTerminalGuard {
    fn enter(out: &mut impl Write) -> Self {
        let _ = out.write_all(b"\x1b[?1049h\x1b[?1000h\x1b[?1006h");
        let _ = out.flush();
        Self
    }
}

impl Drop for SidebarTerminalGuard {
    fn drop(&mut self) {
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l");
        let _ = out.flush();
    }
}

/// Carries one platform or native-local attachment inside composited Sidebar mode.
/// Returns `Ok(None)` after recovering from `LivePtyPrecondition` when caller
/// should immediately reattach.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors carry_platform_attachment with sidebar fleet context"
)]
pub(super) async fn carry_sidebar_attachment(
    globals: &Globals,
    target: &EnvironmentSessionTarget,
    session: &mut EnvironmentSessionView,
    attachment: codewire_client::EnvironmentSessionAttachment,
    output_offset: &mut u64,
    input_stream: &mut InputStream,
    kind: AttachKind,
    screen: &mut crate::terminal_attach::SessionScreen,
    raw_mode: &mut Option<crate::terminal_attach::RawModeGuard>,
    bridge: &mut OscSessionBridge,
    tailnet_back: impl std::future::Future<Output = ()>,
    lost_output: &mut u64,
) -> anyhow::Result<Option<AttachExit>> {
    let mode = TerminalMode::for_session(session, kind);
    let mode = mode.with_tty(std::io::stdin().is_terminal() && std::io::stdout().is_terminal());
    if !mode.has_live_pty() || !mode.takes_terminal() || kind.plain() {
        return Ok(Some(AttachExit::ToggleSidebar));
    }
    let prefs = load_cli_preferences();
    let initial_size = crate::terminal_attach::terminal_size().unwrap_or((120, 40));
    let Some(layout) = SidebarLayout::compute(
        initial_size.0,
        initial_size.1,
        prefs.clamped_sidebar_width(),
    ) else {
        return Ok(Some(AttachExit::ToggleSidebar));
    };
    let environments = collect_switcher_environments(globals)
        .await
        .unwrap_or_default();
    let place = SessionPlace::of(target);
    let caps = Capabilities::from_process(OutputMode::Text);
    let mut sidebar = SidebarState::new(
        environments,
        place.location,
        target.current_target().target_ref.clone(),
        place.environment,
        session.session_id.clone(),
        session_reference(session),
        session.program_status.clone(),
        prefs.prefix,
        caps.stderr_style(),
        layout,
    );
    bridge.update_other_blocked_count(sidebar.other_blocked_count());

    mode.ensure_raw_mode(raw_mode)
        .context("enabling raw mode")?;
    let stdin = crate::terminal_attach::terminal_input().await;
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let _guard = SidebarTerminalGuard::enter(&mut stdout);
    let sizes = reattach::PtySizes::new(crate::terminal_attach::WindowSizeWatch::new(true), screen);
    match Box::pin(drive_sidebar_attachment(
        globals,
        attachment,
        *output_offset,
        input_stream,
        mode,
        kind,
        bridge,
        &mut sidebar,
        prefs.clamped_sidebar_width(),
        AttachNavigationDecoder::from_config(false),
        sizes,
        stdin,
        &mut stdout,
        &mut stderr,
        tailnet_back,
        lost_output,
    ))
    .await
    {
        Ok(exit) => Ok(Some(exit)),
        Err(failure) => {
            recover_ended_precondition(target, session, output_offset, failure).await?;
            Ok(None)
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "async select loop owns attachment streams, sidebar state, and terminal IO"
)]
async fn drive_sidebar_attachment(
    globals: &Globals,
    mut attachment: codewire_client::EnvironmentSessionAttachment,
    start_offset: u64,
    input_stream: &mut InputStream,
    mode: TerminalMode,
    kind: AttachKind,
    bridge: &mut OscSessionBridge,
    sidebar: &mut SidebarState,
    preferred_rail_width: u16,
    mut decoder: AttachNavigationDecoder,
    mut sizes: reattach::PtySizes,
    mut stdin: impl StdinSource,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    tailnet_back: impl std::future::Future<Output = ()>,
    lost_output: &mut u64,
) -> Result<AttachExit, AttachFailure> {
    tokio::pin!(tailnet_back);
    let input = attachment.input_handle();
    let mut stdin_buf = vec![0_u8; 4096];
    let mut output_offset = start_offset;
    let mut output_open = true;
    let mut stdin_closed = false;
    let mut terminal = false;

    // Initial PTY resize to sidebar viewport dimensions + initial frame paint.
    let _ = input
        .send(reattach::resize_request(sidebar.layout().pty_size()))
        .await;
    paint_frame(stdout, sidebar);
    input_stream.attaching();

    let mut refresh_tick = tokio::time::interval(FLEET_REFRESH_INTERVAL);
    refresh_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate first tick since we just collected environments.
    refresh_tick.tick().await;

    loop {
        if !output_open && stdin_closed {
            return Ok(if terminal {
                AttachExit::Terminal
            } else {
                AttachExit::StreamEnded { output_offset }
            });
        }
        tokio::select! {
            () = &mut tailnet_back, if output_open => {
                return Ok(AttachExit::TailnetBack { output_offset });
            }
            _ = refresh_tick.tick() => {
                if let Ok(next_envs) = collect_switcher_environments(globals).await {
                    sidebar.update_environments(next_envs);
                    bridge.update_other_blocked_count(sidebar.other_blocked_count());
                    paint_frame(stdout, sidebar);
                }
            }
            size = sizes.changed(), if output_open && !terminal => {
                if let Some((cols, rows)) = size {
                    let Some(next_layout) =
                        SidebarLayout::compute(cols, rows, preferred_rail_width)
                    else {
                        return Ok(AttachExit::ToggleSidebar);
                    };
                    sidebar.resize(next_layout);
                    let _ = input
                        .send(reattach::resize_request(next_layout.pty_size()))
                        .await;
                    paint_frame(stdout, sidebar);
                }
            }
            event = attachment.next_output(), if output_open => {
                let event = match event {
                    Ok(Some(event)) => event,
                    Ok(None) => {
                        if terminal {
                            output_open = false;
                            continue;
                        }
                        return Ok(AttachExit::StreamEnded { output_offset });
                    }
                    Err(error) if error.is_retryable_transport_interruption() => {
                        return Ok(AttachExit::StreamInterrupted { output_offset });
                    }
                    Err(error) => {
                        return Err(classify_client_error(mode, output_offset, error));
                    }
                };
                match event.event {
                    Some(codewire_client::attach_session_response::Event::HistoryGap(gap)) => {
                        *lost_output += gap.retained_start_offset.saturating_sub(output_offset);
                        output_offset = gap.retained_start_offset;
                    }
                    Some(codewire_client::attach_session_response::Event::Output(output)) => {
                        sizes.output(output.next_offset);
                        sidebar.feed_pty_output(&output.data);
                        output_offset = output.next_offset;
                        paint_frame(stdout, sidebar);
                    }
                    Some(codewire_client::attach_session_response::Event::Status(status))
                        if status
                            .session
                            .as_option()
                            .is_some_and(platform_session_is_terminal) =>
                    {
                        send_stream_status(&input, input_stream, &status, stderr).await;
                        terminal = true;
                        if kind.ends_with_program(true) {
                            return Ok(AttachExit::Terminal);
                        }
                        let prefix = decoder.prefix().label();
                        let notice = format!(
                            "\r\n[cw] session exited; {prefix} r restarts, Ctrl+C leaves\r\n"
                        );
                        sidebar.feed_pty_output(notice.as_bytes());
                        paint_frame(stdout, sidebar);
                    }
                    Some(codewire_client::attach_session_response::Event::Status(status)) => {
                        if let Some(session) = status.session.as_option() {
                            let program_status = session
                                .program_status
                                .as_option()
                                .cloned()
                                .and_then(ProgramStatusView::from_platform);
                            bridge.update_program_status(program_status.clone());
                            sidebar.update_active_program_status(program_status);
                            paint_frame(stdout, sidebar);
                        }
                        let sent = send_stream_status(&input, input_stream, &status, stderr).await;
                        sizes.answered(
                            status
                                .session
                                .as_option()
                                .map_or(0, |s| s.output_end_offset),
                        );
                        if !sent {
                            return Ok(AttachExit::StreamInterrupted { output_offset });
                        }
                    }
                    None => {}
                }
            }
            read = stdin.read(&mut stdin_buf), if !stdin_closed => {
                let read = read.context("read terminal input")?;
                if read == 0 {
                    stdin_closed = true;
                    continue;
                }
                let (mouse_events, key_bytes) = extract_sgr_mouse_events(&stdin_buf[..read]);
                for mouse in mouse_events {
                    match sidebar.handle_mouse(mouse) {
                        RailStep::Continue => paint_frame(stdout, sidebar),
                        RailStep::ToggleSidebar => return Ok(AttachExit::ToggleSidebar),
                        RailStep::Action(action) => return Ok(AttachExit::SidebarAction(action)),
                    }
                }
                if key_bytes.is_empty() {
                    continue;
                }
                let (action, forward) = decoder.feed(&key_bytes);
                if let Some(action) = action {
                    if matches!(action, AttachExit::OpenWorkspaces) {
                        sidebar.toggle_focus();
                        paint_frame(stdout, sidebar);
                        continue;
                    }
                    if matches!(action, AttachExit::Detached) && output_open {
                        let _ = input
                            .send(codewire_client::AttachSessionRequest {
                                input: Some(
                                    codewire_client::attach_session_request::Input::Detach(
                                        Box::default(),
                                    ),
                                ),
                                ..Default::default()
                            })
                            .await;
                    }
                    return Ok(action);
                }
                if sidebar.focus() == SidebarFocus::Rail {
                    for key in decode_keys(&forward) {
                        match sidebar.handle_rail_key(key) {
                            RailStep::Continue => {}
                            RailStep::ToggleSidebar => return Ok(AttachExit::ToggleSidebar),
                            RailStep::Action(action) => {
                                return Ok(AttachExit::SidebarAction(action));
                            }
                        }
                    }
                    paint_frame(stdout, sidebar);
                    continue;
                }
                let (forward, routed_action) =
                    match attach_mode::route_stdin(mode, terminal, None, forward) {
                        attach_mode::StdinOutcome::Exit(exit) => return Ok(exit),
                        attach_mode::StdinOutcome::Continue => continue,
                        attach_mode::StdinOutcome::Forward { bytes, action } => (bytes, action),
                    };
                if !forward.is_empty()
                    && let Some(request) = input_stream.typed(forward, std::time::Instant::now())
                {
                    reattach::send_keys(&input, request)
                        .await
                        .map_err(|error| classify_client_error(mode, output_offset, error))?;
                }
                if let Some(exit) = routed_action {
                    return Ok(exit);
                }
            }
        }
    }
}

fn paint_frame(out: &mut impl Write, sidebar: &SidebarState) {
    let frame = sidebar.render_frame();
    // Terminal chrome is best-effort; a closed pipe does not fail attach.
    let _ = out.write_all(frame.as_bytes());
    let _ = out.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CurrentTargetConfig;

    fn mk_sess(id: &str, name: &str, blocked: bool) -> EnvironmentSessionView {
        EnvironmentSessionView {
            session_id: id.into(),
            name: name.into(),
            parent_session_id: String::new(),
            cleanup_unknown: false,
            started_at: String::new(),
            launch_generation: 1,
            state: "Running".into(),
            command: vec!["bash".into()],
            working_dir: "/workspace".into(),
            pty: true,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            status_message: String::new(),
            program_status: blocked.then(|| ProgramStatusView {
                state: ProgramStatusState::Blocked,
                app: "codex".into(),
                kind: "permission".into(),
                title: String::new(),
                message: "Approve?".into(),
            }),
        }
    }

    fn mk_env(id: &str, state: &str, sessions: Vec<EnvironmentSessionView>) -> SwitcherEnvironment {
        SwitcherEnvironment {
            target: CurrentTargetConfig {
                kind: "local".into(),
                target_ref: id.into(),
                name: id.into(),
            },
            organization_id: None,
            name: id.into(),
            location: Location::Local,
            state: state.into(),
            sessions,
            collapsed: false,
        }
    }

    #[test]
    fn layout_compute_clamps_rail_and_rejects_narrow_terminals() {
        let wide = SidebarLayout::compute(120, 40, 30).expect("wide layout");
        assert_eq!(wide.rail_width, 30);
        assert_eq!(wide.pty_cols, 89);
        assert_eq!(wide.pty_rows, 38);

        assert!(SidebarLayout::compute(59, 40, 30).is_none());
        assert!(SidebarLayout::compute(120, 5, 30).is_none());

        // Caps rail width so PTY keeps at least MIN_PTY_COLS.
        let tight = SidebarLayout::compute(60, 20, 48).expect("tight layout");
        assert_eq!(tight.rail_width, 35);
        assert_eq!(tight.pty_cols, 24);
    }

    #[test]
    fn extracts_sgr_mouse_events_without_corrupting_keys() {
        let raw = b"a\x1b[<0;12;5M\x1b[<0;12;5mb";
        let (events, rest) = extract_sgr_mouse_events(raw);
        assert_eq!(rest, b"ab");
        assert_eq!(
            events,
            vec![
                MouseEvent {
                    button: 0,
                    col: 12,
                    row: 5,
                    pressed: true,
                },
                MouseEvent {
                    button: 0,
                    col: 12,
                    row: 5,
                    pressed: false,
                },
            ]
        );
    }

    #[test]
    fn sidebar_renders_two_panes_and_handles_focus_keys_and_mouse_clicks() {
        let envs = vec![
            mk_env(
                "api-dev",
                "running",
                vec![mk_sess("s1", "claude", false), mk_sess("s2", "codex", true)],
            ),
            mk_env("frontend-vm", "stopped", vec![]),
        ];
        let layout = SidebarLayout::compute(110, 20, 30).unwrap();
        let mut state = SidebarState::new(
            envs,
            "local".into(),
            "api-dev".into(),
            "api-dev".into(),
            "s1".into(),
            "claude".into(),
            None,
            NavPrefix::CtrlRightBracket,
            Style::new(false, Charset::Unicode),
            layout,
        );
        state.feed_pty_output(b"$ cargo test\r\nok");
        let frame = state.render_frame();
        assert!(frame.starts_with("\x1b[?2026h"));
        assert!(frame.ends_with("\x1b[?2026l"));
        assert!(frame.contains("CODEWIRE"));
        assert!(frame.contains("◆ 1"));
        assert!(frame.contains("[+VM]"));
        assert!(frame.contains("local: api-dev / claude"));
        assert!(frame.contains("$ cargo test"));
        assert!(frame.contains("codex perm"));

        // Click `[+VM]` in top-left header -> NewEnvironment.
        assert_eq!(
            state.handle_mouse(MouseEvent {
                button: 0,
                col: 28,
                row: 1,
                pressed: true,
            }),
            RailStep::Action(SwitcherAction::NewEnvironment)
        );

        // Row 2 = LocationHeader(Local), Row 3 = api-dev, Row 4 = claude, Row 5 = codex.
        assert_eq!(
            state.handle_mouse(MouseEvent {
                button: 0,
                col: 10,
                row: 5,
                pressed: true,
            }),
            RailStep::Action(SwitcherAction::AttachSession {
                env_index: 0,
                session_id: "s2".into(),
            })
        );

        // Clicking in the right terminal viewport returns focus to Terminal.
        assert_eq!(state.focus(), SidebarFocus::Rail);
        assert_eq!(
            state.handle_mouse(MouseEvent {
                button: 0,
                col: 50,
                row: 5,
                pressed: true,
            }),
            RailStep::Continue
        );
        assert_eq!(state.focus(), SidebarFocus::Terminal);

        // Keyboard toggle focus + `s` hides sidebar.
        state.toggle_focus();
        assert_eq!(state.focus(), SidebarFocus::Rail);
        assert_eq!(
            state.handle_rail_key(Key::Char('s')),
            RailStep::ToggleSidebar
        );
    }

    #[test]
    fn cli_parses_view_flag_on_attach_and_ui() {
        use crate::commands::osc_bridge::ViewMode;
        use clap::Parser as _;

        let attach = crate::Cli::try_parse_from(["cw", "attach", "api-dev", "--view", "sidebar"])
            .expect("attach --view sidebar");
        match attach.command {
            crate::Command::Attach(args) => assert_eq!(args.view, Some(ViewMode::Sidebar)),
            other => panic!("unexpected command: {other:?}"),
        }

        let ui =
            crate::Cli::try_parse_from(["cw", "ui", "--view", "screen"]).expect("ui --view screen");
        match ui.command {
            crate::Command::Ui(args) => assert_eq!(args.view, Some(ViewMode::Screen)),
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
