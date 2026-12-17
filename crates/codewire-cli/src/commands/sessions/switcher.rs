//! Claude `/resume`-style interactive fuzzy VM & Sessions overlay switcher (#8026).
//!
//! Pure state machine implementing [`crate::output::Widget`], rendered inside
//! the alternate screen buffer on `Ctrl-] w` (and from bare `cw` / `cw ui`)
//! using the existing `output/` primitives with zero new crate dependencies.

use super::EnvironmentSessionView;
use super::place::session_reference;
use super::program_status::ProgramStatusState;
use crate::commands::inventory::Location;
use crate::commands::progress::terminal_text;
use crate::config::CurrentTargetConfig;
use crate::output::{
    Capabilities, Charset, Interaction, Key, Line, Role, Status, Step, Style, Widget, range_line,
    run_in_alternate_screen, window,
};

/// One environment (Local VM, Cloud Sandbox, or Trusted Host) with its durable sessions.
#[derive(Clone, Debug)]
pub(crate) struct SwitcherEnvironment {
    pub(crate) target: CurrentTargetConfig,
    pub(crate) organization_id: Option<String>,
    pub(crate) name: String,
    pub(crate) location: Location,
    pub(crate) state: String,
    pub(crate) sessions: Vec<EnvironmentSessionView>,
    pub(crate) collapsed: bool,
}

impl SwitcherEnvironment {
    pub(crate) fn is_running(&self) -> bool {
        matches!(
            self.state.to_ascii_lowercase().as_str(),
            "running" | "online" | "up" | "active"
        )
    }
}

/// Action chosen by the user from the overlay switcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SwitcherAction {
    AttachSession {
        env_index: usize,
        session_id: String,
    },
    AttachEnvironment {
        env_index: usize,
    },
    WakeAndAttach {
        env_index: usize,
    },
    NewSession {
        env_index: usize,
    },
    NewEnvironment,
    StopSession {
        env_index: usize,
        session_id: String,
    },
    ToggleSidebar,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RowKind {
    SectionHeader(String),
    Attention {
        env_index: usize,
        session_index: usize,
    },
    Environment {
        env_index: usize,
    },
    Session {
        env_index: usize,
        session_index: usize,
    },
    NewSessionRow {
        env_index: usize,
    },
}

impl RowKind {
    fn is_selectable(&self) -> bool {
        !matches!(self, Self::SectionHeader(_))
    }

    fn env_index(&self) -> Option<usize> {
        match self {
            Self::SectionHeader(_) => None,
            Self::Attention { env_index, .. }
            | Self::Environment { env_index }
            | Self::Session { env_index, .. }
            | Self::NewSessionRow { env_index } => Some(*env_index),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ConfirmStop {
    env_index: usize,
    session_id: String,
    label: String,
}

/// Interactive fuzzy VM & Sessions overlay state machine.
pub(crate) struct WorkspaceSwitcher {
    environments: Vec<SwitcherEnvironment>,
    rows: Vec<RowKind>,
    cursor: usize,
    query: String,
    filtering: bool,
    confirm_stop: Option<ConfirmStop>,
    active_env_ref: Option<String>,
    active_session_id: Option<String>,
}

impl WorkspaceSwitcher {
    pub(crate) fn new(
        environments: Vec<SwitcherEnvironment>,
        active_env_ref: Option<String>,
        active_session_id: Option<String>,
    ) -> Self {
        let mut switcher = Self {
            environments,
            rows: Vec::new(),
            cursor: 0,
            query: String::new(),
            filtering: false,
            confirm_stop: None,
            active_env_ref,
            active_session_id,
        };
        switcher.rebuild_rows();
        switcher.focus_initial_row();
        switcher
    }

    #[cfg(test)]
    pub(crate) fn query(&self) -> &str {
        &self.query
    }

    #[cfg(test)]
    pub(crate) fn is_filtering(&self) -> bool {
        self.filtering
    }

    pub(crate) fn handle(&mut self, key: Key) -> Step<SwitcherAction> {
        if let Some(confirm) = self.confirm_stop.take() {
            return match key {
                Key::Char('y' | 'Y') => Step::Done(SwitcherAction::StopSession {
                    env_index: confirm.env_index,
                    session_id: confirm.session_id,
                }),
                _ => Step::Continue,
            };
        }
        if self.filtering {
            return self.handle_filter_key(key);
        }
        self.handle_normal_key(key)
    }

    fn handle_filter_key(&mut self, key: Key) -> Step<SwitcherAction> {
        match key {
            Key::Up => self.move_cursor(-1),
            Key::Down => self.move_cursor(1),
            Key::Enter => return self.activate_selected(),
            Key::Escape => {
                if !self.query.is_empty() {
                    self.query.clear();
                    self.rebuild_rows();
                }
                self.filtering = false;
            }
            Key::CtrlC | Key::CtrlD => return Step::Canceled,
            Key::Backspace => {
                if self.query.pop().is_some() {
                    self.rebuild_rows();
                }
            }
            Key::CtrlU => {
                if !self.query.is_empty() {
                    self.query.clear();
                    self.rebuild_rows();
                }
            }
            Key::Char(c) => {
                self.query.push(c);
                self.rebuild_rows();
            }
            Key::Left | Key::Right | Key::Other => {}
        }
        Step::Continue
    }

    fn handle_normal_key(&mut self, key: Key) -> Step<SwitcherAction> {
        match key {
            Key::Up | Key::Char('k') => self.move_cursor(-1),
            Key::Down | Key::Char('j') => self.move_cursor(1),
            Key::Left => self.set_selected_collapsed(true),
            Key::Right => self.set_selected_collapsed(false),
            Key::Char('/') => self.filtering = true,
            Key::Enter => return self.activate_selected(),
            Key::Char('c') => {
                if let Some(env_index) = self.target_env_for_new_session() {
                    return Step::Done(SwitcherAction::NewSession { env_index });
                }
            }
            Key::Char('n') => return Step::Done(SwitcherAction::NewEnvironment),
            Key::Char('x') => self.begin_stop_confirm(),
            Key::Char('s') => return Step::Done(SwitcherAction::ToggleSidebar),
            Key::Escape | Key::Char('q') | Key::CtrlC | Key::CtrlD => return Step::Canceled,
            Key::Backspace | Key::CtrlU | Key::Char(_) | Key::Other => {}
        }
        Step::Continue
    }

    fn activate_selected(&self) -> Step<SwitcherAction> {
        let Some(row) = self.rows.get(self.cursor) else {
            return Step::Continue;
        };
        match *row {
            RowKind::SectionHeader(_) => Step::Continue,
            RowKind::Attention {
                env_index,
                session_index,
            }
            | RowKind::Session {
                env_index,
                session_index,
            } => Step::Done(SwitcherAction::AttachSession {
                env_index,
                session_id: self.environments[env_index].sessions[session_index]
                    .session_id
                    .clone(),
            }),
            RowKind::Environment { env_index } => {
                if self.environments[env_index].is_running() {
                    Step::Done(SwitcherAction::AttachEnvironment { env_index })
                } else {
                    Step::Done(SwitcherAction::WakeAndAttach { env_index })
                }
            }
            RowKind::NewSessionRow { env_index } => {
                Step::Done(SwitcherAction::NewSession { env_index })
            }
        }
    }

    fn begin_stop_confirm(&mut self) {
        let Some(row) = self.rows.get(self.cursor) else {
            return;
        };
        if let &RowKind::Attention {
            env_index,
            session_index,
        }
        | &RowKind::Session {
            env_index,
            session_index,
        } = row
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
        if let Some(env_index) = self.rows.get(self.cursor).and_then(RowKind::env_index)
            && self.environments[env_index].is_running()
        {
            return Some(env_index);
        }
        self.environments
            .iter()
            .position(SwitcherEnvironment::is_running)
    }

    fn set_selected_collapsed(&mut self, collapsed: bool) {
        let Some(env_index) = self.rows.get(self.cursor).and_then(RowKind::env_index) else {
            return;
        };
        if self.environments[env_index].collapsed == collapsed {
            return;
        }
        self.environments[env_index].collapsed = collapsed;
        self.rebuild_rows();
        if let Some(pos) = self.rows.iter().position(
            |row| matches!(row, RowKind::Environment { env_index: idx } if *idx == env_index),
        ) {
            self.cursor = pos;
        }
    }

    fn move_cursor(&mut self, delta: isize) {
        let selectable: Vec<usize> = self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(idx, row)| row.is_selectable().then_some(idx))
            .collect();
        if selectable.is_empty() {
            self.cursor = 0;
            return;
        }
        let pos = selectable
            .iter()
            .position(|&idx| idx == self.cursor)
            .unwrap_or(0);
        let next = if delta < 0 {
            pos.saturating_sub(delta.unsigned_abs())
        } else {
            (pos + delta.unsigned_abs()).min(selectable.len() - 1)
        };
        self.cursor = selectable[next];
    }

    fn focus_initial_row(&mut self) {
        // Prefer the first Attention item if any session is blocked.
        if let Some(pos) = self
            .rows
            .iter()
            .position(|row| matches!(row, RowKind::Attention { .. }))
        {
            self.cursor = pos;
            return;
        }
        // Otherwise focus the active session if present.
        if let (Some(active_env), Some(active_sess)) =
            (&self.active_env_ref, &self.active_session_id)
            && let Some(pos) = self.rows.iter().position(|row| match row {
                RowKind::Session {
                    env_index,
                    session_index,
                } => {
                    self.environments[*env_index].target.target_ref == *active_env
                        && self.environments[*env_index].sessions[*session_index].session_id
                            == *active_sess
                }
                _ => false,
            })
        {
            self.cursor = pos;
            return;
        }
        self.cursor = self
            .rows
            .iter()
            .position(RowKind::is_selectable)
            .unwrap_or(0);
    }

    fn rebuild_rows(&mut self) {
        let query = self.query.trim().to_lowercase();
        let has_query = !query.is_empty();
        let mut rows = Vec::new();

        // 1. Virtual ATTENTION section (blocked sessions across all VMs).
        let mut attention = Vec::new();
        for (env_index, env) in self.environments.iter().enumerate() {
            for (session_index, session) in env.sessions.iter().enumerate() {
                if session
                    .program_status
                    .as_ref()
                    .is_some_and(|s| s.state == ProgramStatusState::Blocked)
                    && (!has_query || session_matches(env, session, &query))
                {
                    attention.push((env_index, session_index));
                }
            }
        }
        if !attention.is_empty() {
            rows.push(RowKind::SectionHeader(format!(
                "ATTENTION ({})",
                attention.len()
            )));
            for (env_index, session_index) in attention {
                rows.push(RowKind::Attention {
                    env_index,
                    session_index,
                });
            }
        }

        // 2. Grouped environments: LOCAL VMs, CLOUD SANDBOXES, TRUSTED HOSTS.
        let groups = [
            (Location::Local, "LOCAL VMs"),
            (Location::Cloud, "CLOUD SANDBOXES"),
            (Location::Host, "TRUSTED HOSTS"),
        ];
        for (location, heading) in groups {
            let mut group_rows = Vec::new();
            for (env_index, env) in self.environments.iter().enumerate() {
                if env.location != location {
                    continue;
                }
                let env_match = !has_query || env_matches(env, &query);
                let matching_sessions: Vec<usize> = env
                    .sessions
                    .iter()
                    .enumerate()
                    .filter(|(_, session)| {
                        !has_query || env_match || session_matches(env, session, &query)
                    })
                    .map(|(idx, _)| idx)
                    .collect();
                if has_query && !env_match && matching_sessions.is_empty() {
                    continue;
                }
                group_rows.push(RowKind::Environment { env_index });
                let show_children = !env.collapsed || has_query;
                if show_children {
                    for session_index in matching_sessions {
                        group_rows.push(RowKind::Session {
                            env_index,
                            session_index,
                        });
                    }
                    if env.is_running() && !has_query {
                        group_rows.push(RowKind::NewSessionRow { env_index });
                    }
                }
            }
            if !group_rows.is_empty() {
                rows.push(RowKind::SectionHeader(heading.to_owned()));
                rows.extend(group_rows);
            }
        }

        self.rows = rows;
        if !self
            .rows
            .get(self.cursor)
            .is_some_and(RowKind::is_selectable)
        {
            self.cursor = self
                .rows
                .iter()
                .position(RowKind::is_selectable)
                .unwrap_or(0);
        }
    }

    pub(crate) fn render(&self, style: Style, columns: u16, max_rows: usize) -> Vec<String> {
        let width = usize::from(columns).saturating_sub(1).max(1);
        let sep = style.separator();
        let mut lines = vec![
            Line::new().styled(Role::Strong, format!("Codewire{sep}VMs & Sessions")),
            if self.filtering {
                Line::new()
                    .styled(Role::Active, "  / ")
                    .plain(format!("{}_", self.query))
            } else if !self.query.is_empty() {
                Line::new()
                    .styled(Role::Dim, "  / ")
                    .plain(self.query.clone())
            } else {
                Line::new().styled(Role::Dim, "  > press / to filter VMs or sessions…")
            },
            Line::new(),
        ];

        if self.rows.is_empty() {
            let empty = if self.environments.is_empty() {
                "  No VMs yet. Press n to create a VM."
            } else {
                "  No matching VMs or sessions. Press / then Backspace to clear."
            };
            lines.push(Line::new().styled(Role::Dim, empty));
        } else {
            let (start, end) = window(self.cursor, self.rows.len(), max_rows);
            for idx in start..end {
                lines.push(self.render_row(idx, style));
            }
            if end - start < self.rows.len() {
                lines.push(range_line(style, start, end, self.rows.len()));
            }
        }

        lines.push(Line::new());
        if let Some(confirm) = &self.confirm_stop {
            lines.push(Line::new().styled(
                Role::Attention,
                format!("  Stop session {}? [y/N]", terminal_text(&confirm.label)),
            ));
        } else {
            let help = match (self.filtering, style.charset()) {
                (true, Charset::Unicode) => {
                    "  ↑/↓ move · Enter attach · Backspace delete · Esc done filtering"
                }
                (true, Charset::Ascii) => {
                    "  Up/Down move - Enter attach - Backspace delete - Esc done filtering"
                }
                (false, Charset::Unicode) => {
                    "  [Enter] Attach   [c] New session   [n] New VM   [s] Sidebar   [x] Stop   [/] Filter   [Esc] Back"
                }
                (false, Charset::Ascii) => {
                    "  [Enter] Attach   [c] New session   [n] New VM   [s] Sidebar   [x] Stop   [/] Filter   [Esc] Back"
                }
            };
            lines.push(Line::new().styled(Role::Dim, help));
        }

        lines
            .into_iter()
            .map(|line| line.truncate(width).render(style))
            .collect()
    }

    fn render_row(&self, idx: usize, style: Style) -> Line {
        let selected = idx == self.cursor;
        let pointer = if selected {
            Line::new().status(style, Status::Selected).plain(" ")
        } else {
            Line::new().plain("  ")
        };
        let charset = style.charset();
        match &self.rows[idx] {
            RowKind::SectionHeader(title) => Line::new().styled(Role::Strong, format!("  {title}")),
            RowKind::Attention {
                env_index,
                session_index,
            } => {
                let env = &self.environments[*env_index];
                let session = &env.sessions[*session_index];
                let glyph = match charset {
                    Charset::Unicode => "◆",
                    Charset::Ascii => "!",
                };
                let label = session
                    .program_status
                    .as_ref()
                    .map_or_else(|| "blocked".to_owned(), |s| s.table_label());
                let detail = session_detail(session);
                let mut line = pointer
                    .styled(Role::Attention, glyph)
                    .plain(format!(
                        " {} / {}  ",
                        terminal_text(&env.name),
                        session_reference(session)
                    ))
                    .styled(Role::Attention, label);
                if !detail.is_empty() {
                    line = line.styled(Role::Dim, format!("  {detail}"));
                }
                line
            }
            RowKind::Environment { env_index } => {
                let env = &self.environments[*env_index];
                let (glyph, role) = env_glyph_and_role(env, charset);
                let fold = if env.collapsed {
                    match charset {
                        Charset::Unicode => "▸",
                        Charset::Ascii => ">",
                    }
                } else {
                    match charset {
                        Charset::Unicode => "▾",
                        Charset::Ascii => "v",
                    }
                };
                let count = if env.is_running() {
                    let n = env.sessions.len();
                    let noun = if n == 1 { "session" } else { "sessions" };
                    format!("{}{} {n} {noun}", env.state, style.separator())
                } else {
                    env.state.clone()
                };
                pointer
                    .styled(Role::Dim, fold)
                    .plain(" ")
                    .styled(role, glyph)
                    .plain(" ")
                    .styled(Role::Strong, terminal_text(&env.name))
                    .styled(Role::Dim, format!("  {count}"))
            }
            RowKind::Session {
                env_index,
                session_index,
            } => {
                let session = &self.environments[*env_index].sessions[*session_index];
                let (glyph, role, status_text) = session_glyph_and_status(session, charset);
                let detail = session_detail(session);
                let mut line = pointer
                    .plain("    ")
                    .styled(role, glyph)
                    .plain(format!(" {}  ", session_reference(session)))
                    .styled(role, status_text);
                if !detail.is_empty() {
                    line = line.styled(Role::Dim, format!("  {detail}"));
                }
                line
            }
            RowKind::NewSessionRow { .. } => {
                pointer.plain("    ").styled(Role::Dim, "+ new session")
            }
        }
    }
}

impl Widget for WorkspaceSwitcher {
    type Output = SwitcherAction;
    const CHROME_LINES: usize = 6;

    fn on_key(&mut self, key: Key) -> Step<Self::Output> {
        self.handle(key)
    }

    fn frame(&self, style: Style, columns: u16, max_rows: usize) -> Vec<String> {
        self.render(style, columns, max_rows)
    }
}

/// Runs the fuzzy VM & Sessions overlay in the alternate screen buffer so the
/// underlying PTY screen is restored cleanly on exit.
pub(crate) fn run_switcher_overlay(
    switcher: &mut WorkspaceSwitcher,
    caps: &Capabilities,
) -> anyhow::Result<Interaction<SwitcherAction>> {
    run_in_alternate_screen(switcher, caps)
}

fn env_glyph_and_role(env: &SwitcherEnvironment, charset: Charset) -> (&'static str, Role) {
    let lower = env.state.to_ascii_lowercase();
    if env.is_running() {
        let g = match charset {
            Charset::Unicode => "●",
            Charset::Ascii => "*",
        };
        (g, Role::Success)
    } else if lower == "error" || lower == "failed" {
        let g = match charset {
            Charset::Unicode => "✕",
            Charset::Ascii => "x",
        };
        (g, Role::Failure)
    } else {
        let g = match charset {
            Charset::Unicode => "◌",
            Charset::Ascii => "o",
        };
        (g, Role::Dim)
    }
}

fn session_glyph_and_status(
    session: &EnvironmentSessionView,
    charset: Charset,
) -> (&'static str, Role, String) {
    if let Some(status) = &session.program_status {
        let (glyph, role) = match (status.state, charset) {
            (ProgramStatusState::Blocked, Charset::Unicode) => ("◆", Role::Attention),
            (ProgramStatusState::Blocked, Charset::Ascii) => ("!", Role::Attention),
            (ProgramStatusState::Working, Charset::Unicode) => ("●", Role::Active),
            (ProgramStatusState::Working, Charset::Ascii) => ("*", Role::Active),
            (ProgramStatusState::Done, Charset::Unicode) => ("✓", Role::Success),
            (ProgramStatusState::Done, Charset::Ascii) => ("+", Role::Success),
            (ProgramStatusState::Error, Charset::Unicode) => ("✕", Role::Failure),
            (ProgramStatusState::Error, Charset::Ascii) => ("x", Role::Failure),
            (ProgramStatusState::Idle, Charset::Unicode) => ("○", Role::Dim),
            (ProgramStatusState::Idle, Charset::Ascii) => ("o", Role::Dim),
        };
        return (glyph, role, status.table_label());
    }
    match session.state.as_str() {
        "Exited" if session.exit_code == Some(0) => (
            match charset {
                Charset::Unicode => "✓",
                Charset::Ascii => "+",
            },
            Role::Success,
            "done".to_owned(),
        ),
        "Failed" | "Exited" => (
            match charset {
                Charset::Unicode => "✕",
                Charset::Ascii => "x",
            },
            Role::Failure,
            session.state.to_lowercase(),
        ),
        _ => (
            match charset {
                Charset::Unicode => "○",
                Charset::Ascii => "o",
            },
            Role::Dim,
            "idle".to_owned(),
        ),
    }
}

fn session_detail(session: &EnvironmentSessionView) -> String {
    if let Some(status) = &session.program_status {
        if !status.message.is_empty() {
            return format!("\"{}\"", terminal_text(&status.message));
        }
        if !status.title.is_empty() {
            return format!("\"{}\"", terminal_text(&status.title));
        }
    }
    if let Some(code) = session.exit_code {
        return format!("exit {code}");
    }
    if !session.working_dir.is_empty() {
        return terminal_text(&session.working_dir);
    }
    String::new()
}

fn env_matches(env: &SwitcherEnvironment, query: &str) -> bool {
    fuzzy_match(&env.name, query)
        || fuzzy_match(env.location.label(), query)
        || fuzzy_match(&env.state, query)
}

fn session_matches(
    env: &SwitcherEnvironment,
    session: &EnvironmentSessionView,
    query: &str,
) -> bool {
    let haystack = format!(
        "{} {} {} {} {} {}",
        env.name,
        session_reference(session),
        session.state,
        session
            .program_status
            .as_ref()
            .map_or("", |s| s.state.as_str()),
        session
            .program_status
            .as_ref()
            .map_or("", |s| s.title.as_str()),
        session
            .program_status
            .as_ref()
            .map_or("", |s| s.message.as_str()),
    );
    fuzzy_match(&haystack, query)
}

/// Case-insensitive substring or subsequence fuzzy match.
pub(crate) fn fuzzy_match(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let haystack = haystack.to_lowercase();
    let needle = needle.to_lowercase();
    if haystack.contains(&needle) {
        return true;
    }
    let mut chars = haystack.chars();
    needle.chars().all(|want| chars.any(|c| c == want))
}

#[cfg(test)]
mod tests;
