//! Quiet 1-row bottom status bar for full-screen (`screen`) `cw attach` mode (#8026).
//!
//! Uses standard DECSTBM scroll margins (`CSI 1 ; R-1 r`) and DECSC/DECRC
//! cursor save/restore so the attached session keeps direct raw PTY
//! passthrough on rows `1..=R-1` while row `R` shows active VM/session,
//! program status, attention count, and the switcher hint.

use std::io::Write;

use super::program_status::{ProgramStatusState, ProgramStatusView};
use crate::commands::osc_bridge::{NavPrefix, StatusBarMode};
use crate::commands::progress::terminal_text;
use crate::output::{Capabilities, Charset, Line, OutputMode, Role, Style};

/// Minimum terminal height required to reserve 1 row for the status footer.
const MIN_ROWS_FOR_BAR: u16 = 4;

/// Snapshot of state rendered on the 1-row footer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StatusBarState {
    pub(crate) location: String,
    pub(crate) environment: String,
    pub(crate) session: String,
    pub(crate) program_status: Option<ProgramStatusView>,
    pub(crate) blocked_count: usize,
    pub(crate) prefix: NavPrefix,
}

impl StatusBarState {
    pub(crate) fn new(
        location: impl Into<String>,
        environment: impl Into<String>,
        session: impl Into<String>,
        prefix: NavPrefix,
    ) -> Self {
        Self {
            location: terminal_text(&location.into()),
            environment: terminal_text(&environment.into()),
            session: terminal_text(&session.into()),
            program_status: None,
            blocked_count: 0,
            prefix,
        }
    }

    /// Formats the quiet 1-row bar truncated to `columns` display characters.
    pub(crate) fn format(&self, style: Style, columns: u16) -> String {
        let width = usize::from(columns);
        if width == 0 {
            return String::new();
        }
        let sep = match style.charset() {
            Charset::Unicode => " │ ",
            Charset::Ascii => " | ",
        };
        let mut line = Line::new()
            .styled(Role::Strong, "cw")
            .styled(Role::Dim, sep)
            .plain(format!(
                "{}: {} / {}",
                self.location, self.environment, self.session
            ));
        if let Some(status) = &self.program_status {
            let (glyph, role) = status_glyph_and_role(status.state, style.charset());
            let label = status.table_label();
            line = line
                .plain(" (")
                .styled(role, format!("{glyph} {label}"))
                .plain(")");
        }
        if self.blocked_count > 0 {
            let glyph = match style.charset() {
                Charset::Unicode => "◆",
                Charset::Ascii => "!",
            };
            let hint = self
                .prefix
                .short_label()
                .map(|short| format!(" ({short} a)"))
                .unwrap_or_default();
            line = line.styled(Role::Dim, sep).styled(
                Role::Attention,
                format!("{glyph} {} blocked{hint}", self.blocked_count),
            );
        }
        if let Some(short) = self.prefix.short_label() {
            line = line
                .styled(Role::Dim, sep)
                .styled(Role::Dim, format!("{short} w list"));
        }
        line.truncate(width).render(style)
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

/// Manages DECSTBM scroll region and rendering for the 1-row bottom status bar.
pub(crate) struct ScreenStatusBar {
    enabled: bool,
    style: Style,
    state: StatusBarState,
    terminal_size: Option<(u16, u16)>,
}

impl ScreenStatusBar {
    pub(crate) fn new(
        mode: StatusBarMode,
        interactive_attach: bool,
        state: StatusBarState,
    ) -> Self {
        let caps = Capabilities::from_process(OutputMode::Text);
        let enabled = match mode {
            StatusBarMode::Hidden => false,
            StatusBarMode::Always => interactive_attach,
            StatusBarMode::Auto => interactive_attach && caps.live,
        };
        Self {
            enabled,
            style: caps.stderr_style(),
            state,
            terminal_size: None,
        }
    }

    pub(crate) fn disabled() -> Self {
        Self {
            enabled: false,
            style: Style::new(false, Charset::Ascii),
            state: StatusBarState::new("", "", "", NavPrefix::None),
            terminal_size: None,
        }
    }

    /// Whether the footer is active for the given terminal height.
    pub(crate) fn active_for(&self, rows: u16) -> bool {
        self.enabled && rows >= MIN_ROWS_FOR_BAR
    }

    /// Adjusts a terminal `(columns, rows)` to the PTY dimensions, reserving
    /// the bottom row when the status bar is active.
    pub(crate) fn pty_size(&self, (columns, rows): (u16, u16)) -> (u16, u16) {
        if self.active_for(rows) {
            (columns, rows.saturating_sub(1))
        } else {
            (columns, rows)
        }
    }

    /// Applies the scroll region for `(columns, rows)` and draws the footer.
    pub(crate) fn on_resize(&mut self, out: &mut impl Write, size: (u16, u16)) {
        self.terminal_size = Some(size);
        if !self.active_for(size.1) {
            return;
        }
        let seq = render_scroll_region_and_bar(size, &self.state, self.style);
        // Terminal chrome is best-effort; a broken pipe does not end attach.
        let _ = out.write_all(seq.as_bytes());
        let _ = out.flush();
    }

    /// Updates program status and redraws the footer if active.
    pub(crate) fn update_program_status(
        &mut self,
        out: &mut impl Write,
        status: Option<ProgramStatusView>,
    ) {
        if self.state.program_status == status {
            return;
        }
        self.state.program_status = status;
        self.redraw(out);
    }

    fn redraw(&self, out: &mut impl Write) {
        let Some(size) = self.terminal_size else {
            return;
        };
        if !self.active_for(size.1) {
            return;
        }
        let seq = render_bar_only(size, &self.state, self.style);
        let _ = out.write_all(seq.as_bytes());
        let _ = out.flush();
    }

    /// Resets the scroll region and clears the footer row.
    pub(crate) fn clear(&mut self, out: &mut impl Write) {
        let Some((_, rows)) = self.terminal_size.take() else {
            return;
        };
        if !self.active_for(rows) {
            return;
        }
        let seq = render_clear(rows);
        let _ = out.write_all(seq.as_bytes());
        let _ = out.flush();
    }
}

impl Drop for ScreenStatusBar {
    fn drop(&mut self) {
        // Best-effort cleanup when an attach future is cancelled (e.g. Ctrl-C
        // before any PTY output sets SessionScreen::drawn) so DECSTBM never
        // leaks onto the user's shell.
        if self.terminal_size.is_some() {
            let mut stdout = std::io::stdout();
            self.clear(&mut stdout);
        }
    }
}

fn render_scroll_region_and_bar(
    (columns, rows): (u16, u16),
    state: &StatusBarState,
    style: Style,
) -> String {
    let pty_rows = rows.saturating_sub(1);
    let bar = state.format(style, columns);
    // Reset any stale scroll region while keeping the cursor, then IND + CUU 1:
    // if the cursor sits on the bottom row (the normal state after leaving the
    // alternate-screen switcher or printing the connection line), IND scrolls
    // that row up into `1..=rows-1` and CUU 1 moves the cursor to `rows-1`; on
    // any row `< rows`, IND + CUU 1 is a no-op. DECSC/DECRC around DECSTBM is
    // then guaranteed to restore the cursor inside the scrollable region rather
    // than trapping it on the bottom footer row where newlines stop scrolling.
    format!(
        "\x1b7\x1b[r\x1b8\x1bD\x1b[1A\x1b7\x1b[1;{pty_rows}r\x1b[{rows};1H\x1b[0m\x1b[2K{bar}\x1b[0m\x1b8"
    )
}

fn render_bar_only((columns, rows): (u16, u16), state: &StatusBarState, style: Style) -> String {
    let bar = state.format(style, columns);
    format!("\x1b7\x1b[{rows};1H\x1b[0m\x1b[2K{bar}\x1b[0m\x1b8")
}

fn render_clear(rows: u16) -> String {
    format!("\x1b7\x1b[r\x1b[{rows};1H\x1b[0m\x1b[2K\x1b8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_working_and_blocked_footer_plain_and_ascii() {
        let mut state =
            StatusBarState::new("local", "api-dev", "claude", NavPrefix::CtrlRightBracket);
        state.program_status = Some(ProgramStatusView {
            state: ProgramStatusState::Working,
            app: "claude".into(),
            kind: String::new(),
            title: String::new(),
            message: String::new(),
        });
        state.blocked_count = 1;

        let unicode = state.format(Style::new(false, Charset::Unicode), 120);
        assert_eq!(
            unicode,
            "cw │ local: api-dev / claude (● working) │ ◆ 1 blocked (^] a) │ ^] w list"
        );
        assert!(!unicode.contains('\x1b'));

        let ascii = state.format(Style::new(false, Charset::Ascii), 120);
        assert_eq!(
            ascii,
            "cw | local: api-dev / claude (* working) | ! 1 blocked (^] a) | ^] w list"
        );
    }

    #[test]
    fn omits_blocked_segment_when_zero_and_truncates_narrow_terminals() {
        let state = StatusBarState::new("cloud", "staging-repro", "shell", NavPrefix::CtrlB);
        let full = state.format(Style::new(false, Charset::Unicode), 100);
        assert_eq!(full, "cw │ cloud: staging-repro / shell │ ^B w list");

        let narrow = state.format(Style::new(false, Charset::Unicode), 20);
        assert!(narrow.chars().count() <= 20, "got: {narrow}");
    }

    #[test]
    fn omits_prefix_hints_when_prefix_is_none() {
        let mut state = StatusBarState::new("local", "api-dev", "shell", NavPrefix::None);
        state.blocked_count = 2;
        let rendered = state.format(Style::new(false, Charset::Unicode), 100);
        assert_eq!(rendered, "cw │ local: api-dev / shell │ ◆ 2 blocked");
    }

    #[test]
    fn pty_size_reserves_one_row_only_when_enabled_and_tall_enough() {
        let active = ScreenStatusBar {
            enabled: true,
            style: Style::new(false, Charset::Unicode),
            state: StatusBarState::new("local", "vm", "sh", NavPrefix::CtrlRightBracket),
            terminal_size: None,
        };
        assert_eq!(active.pty_size((120, 40)), (120, 39));
        assert_eq!(active.pty_size((80, 3)), (80, 3));

        let disabled = ScreenStatusBar::disabled();
        assert_eq!(disabled.pty_size((120, 40)), (120, 40));
    }

    #[test]
    fn scroll_region_draw_and_clear_emit_decstbm_and_decsc_decrc() {
        let mut bar = ScreenStatusBar {
            enabled: true,
            style: Style::new(false, Charset::Unicode),
            state: StatusBarState::new("local", "api", "sh", NavPrefix::CtrlRightBracket),
            terminal_size: None,
        };
        let mut out = Vec::new();
        bar.on_resize(&mut out, (80, 24));
        let drawn = String::from_utf8(out).unwrap();
        assert!(drawn.starts_with("\x1b7\x1b[r\x1b8\x1bD\x1b[1A\x1b7\x1b[1;23r\x1b[24;1H"));
        assert!(drawn.contains("cw │ local: api / sh │ ^] w list"));
        assert!(drawn.ends_with("\x1b8"));

        let mut clear_out = Vec::new();
        bar.clear(&mut clear_out);
        let cleared = String::from_utf8(clear_out).unwrap();
        assert_eq!(cleared, "\x1b7\x1b[r\x1b[24;1H\x1b[0m\x1b[2K\x1b8");
    }

    #[test]
    fn attaching_from_bottom_row_keeps_cursor_inside_scroll_region_so_output_renders() {
        use super::super::vt::VtScreen;

        // Simulate a 60x6 terminal where the user ran bare `cw` at the bottom
        // row, picked a sandbox in the alternate-screen TUI, left alternate
        // screen, and `cw` printed `  via direct UDP\r\n`.
        let mut vt = VtScreen::new(60, 6);
        vt.feed(b"line1\r\nline2\r\nline3\r\nline4\r\nline5\r\n$ cw\r\n");
        vt.feed(b"\x1b[?1049h\x1b[H\x1b[2JCodewire picker\x1b[?1049l");
        vt.feed(b"  via direct UDP\r\n");
        assert_eq!(
            vt.cursor_position(),
            (0, 5),
            "cursor sits on the bottom row before attaching"
        );

        let mut bar = ScreenStatusBar {
            enabled: true,
            style: Style::new(false, Charset::Unicode),
            state: StatusBarState::new("cloud", "testcw2", "shell", NavPrefix::CtrlRightBracket),
            terminal_size: None,
        };
        let mut out = Vec::new();
        bar.on_resize(&mut out, (60, 6));
        vt.feed(&out);

        // Cursor must be moved inside rows 0..=4 (1-based 1..=5), never left
        // trapped on row 5 (the status bar row) below the DECSTBM margin.
        let (col, row) = vt.cursor_position();
        assert_eq!(col, 0);
        assert!(row < 5, "cursor trapped on status bar row: ({col}, {row})");
        assert!(vt.row_text(5).starts_with("cw │ cloud: testcw2 / shell"));

        // Running `ls -al` immediately without typing `clear` must render and
        // scroll every line cleanly inside rows 0..=4 while keeping row 5.
        vt.feed(
            b"/workspace > ls -al\r\ntotal 12\r\ndrwx------ .\r\ndrwxr-xr-x ..\r\n/workspace > ",
        );
        assert_eq!(vt.row_text(0), "/workspace > ls -al");
        assert_eq!(vt.row_text(1), "total 12");
        assert_eq!(vt.row_text(2), "drwx------ .");
        assert_eq!(vt.row_text(3), "drwxr-xr-x ..");
        assert_eq!(vt.row_text(4), "/workspace >");
        assert!(vt.row_text(5).starts_with("cw │ cloud: testcw2 / shell"));

        let mut clear_out = Vec::new();
        bar.clear(&mut clear_out);
    }

    #[test]
    fn on_resize_preserves_mid_screen_cursor_and_recovers_after_height_shrink() {
        use super::super::vt::VtScreen;

        let mut vt = VtScreen::new(60, 8);
        vt.feed(b"\x1b[3;5H");
        assert_eq!(vt.cursor_position(), (4, 2));

        let mut bar = ScreenStatusBar {
            enabled: true,
            style: Style::new(false, Charset::Unicode),
            state: StatusBarState::new("cloud", "testcw2", "shell", NavPrefix::CtrlRightBracket),
            terminal_size: None,
        };
        let mut out = Vec::new();
        bar.on_resize(&mut out, (60, 8));
        vt.feed(&out);
        assert_eq!(
            vt.cursor_position(),
            (4, 2),
            "mid-screen cursor stays at exact row/col with no spurious scroll"
        );

        // Shrink terminal height so cursor is clamped to the new bottom row.
        vt.feed(b"\x1b[6;1Hbottom");
        vt.resize(60, 6);
        assert_eq!(vt.cursor_position().1, 5);
        out.clear();
        bar.on_resize(&mut out, (60, 6));
        vt.feed(&out);
        assert_eq!(
            vt.cursor_position().1,
            4,
            "shrunk terminal moves cursor off the new footer row"
        );

        let mut clear_out = Vec::new();
        bar.clear(&mut clear_out);
    }
}
