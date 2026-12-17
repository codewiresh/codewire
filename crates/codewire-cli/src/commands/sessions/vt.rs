//! Pure-Rust VT100/xterm terminal grid emulator for `cw` Sidebar mode (#8026).
//!
//! Only instantiated while composited `sidebar` mode is active; plain `cw shell`
//! and full-screen `screen` mode keep direct raw PTY passthrough and never
//! touch this module.

use std::fmt::Write as _;

/// Foreground or background terminal color.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum VtColor {
    #[default]
    Default,
    /// Standard 8 colors (0..=7) and bright 8 colors (8..=15).
    Ansi(u8),
    /// 256-color palette index.
    Indexed(u8),
    /// 24-bit truecolor RGB.
    Rgb(u8, u8, u8),
}

/// Cell text attributes (bitflags packed into a `u8`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VtAttrs(u8);

impl VtAttrs {
    pub(crate) const BOLD: u8 = 1 << 0;
    pub(crate) const DIM: u8 = 1 << 1;
    pub(crate) const ITALIC: u8 = 1 << 2;
    pub(crate) const UNDERLINE: u8 = 1 << 3;
    pub(crate) const INVERSE: u8 = 1 << 4;
    pub(crate) const HIDDEN: u8 = 1 << 5;
    pub(crate) const STRIKE: u8 = 1 << 6;

    pub(crate) const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(crate) const fn contains(self, flag: u8) -> bool {
        self.0 & flag != 0
    }

    pub(crate) fn insert(&mut self, flag: u8) {
        self.0 |= flag;
    }

    pub(crate) fn remove(&mut self, flag: u8) {
        self.0 &= !flag;
    }
}

/// Visual style of a single cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VtStyle {
    pub(crate) fg: VtColor,
    pub(crate) bg: VtColor,
    pub(crate) attrs: VtAttrs,
}

/// One character cell in the terminal grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VtCell {
    pub(crate) ch: char,
    pub(crate) style: VtStyle,
}

impl Default for VtCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: VtStyle::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SavedCursor {
    row: usize,
    col: usize,
    style: VtStyle,
    pending_wrap: bool,
}

#[derive(Clone, Debug)]
struct ScreenBuffer {
    cols: usize,
    rows: usize,
    cells: Vec<VtCell>,
    cursor_row: usize,
    cursor_col: usize,
    pending_wrap: bool,
    scroll_top: usize,
    scroll_bottom: usize,
    saved_cursor: SavedCursor,
}

impl ScreenBuffer {
    fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        Self {
            cols,
            rows,
            cells: vec![VtCell::default(); cols * rows],
            cursor_row: 0,
            cursor_col: 0,
            pending_wrap: false,
            scroll_top: 0,
            scroll_bottom: rows - 1,
            saved_cursor: SavedCursor::default(),
        }
    }

    fn cell_index(&self, row: usize, col: usize) -> usize {
        row * self.cols + col
    }

    fn set_cell(&mut self, row: usize, col: usize, cell: VtCell) {
        if row < self.rows && col < self.cols {
            let idx = self.cell_index(row, col);
            self.cells[idx] = cell;
        }
    }

    fn clear_row(&mut self, row: usize, style: VtStyle) {
        if row >= self.rows {
            return;
        }
        let blank = VtCell { ch: ' ', style };
        let start = row * self.cols;
        self.cells[start..start + self.cols].fill(blank);
    }

    fn clear_all(&mut self, style: VtStyle) {
        let blank = VtCell { ch: ' ', style };
        self.cells.fill(blank);
    }

    fn scroll_up(&mut self, top: usize, bottom: usize, count: usize, style: VtStyle) {
        if top > bottom || bottom >= self.rows || count == 0 {
            return;
        }
        let region_height = bottom - top + 1;
        let shift = count.min(region_height);
        for row in top..=(bottom - shift) {
            let dst = row * self.cols;
            let src = (row + shift) * self.cols;
            self.cells.copy_within(src..src + self.cols, dst);
        }
        for row in (bottom + 1 - shift)..=bottom {
            self.clear_row(row, style);
        }
    }

    fn scroll_down(&mut self, top: usize, bottom: usize, count: usize, style: VtStyle) {
        if top > bottom || bottom >= self.rows || count == 0 {
            return;
        }
        let region_height = bottom - top + 1;
        let shift = count.min(region_height);
        for row in (top + shift..=bottom).rev() {
            let dst = row * self.cols;
            let src = (row - shift) * self.cols;
            self.cells.copy_within(src..src + self.cols, dst);
        }
        for row in top..(top + shift) {
            self.clear_row(row, style);
        }
    }

    fn resize(&mut self, new_cols: usize, new_rows: usize) {
        let new_cols = new_cols.max(1);
        let new_rows = new_rows.max(1);
        if new_cols == self.cols && new_rows == self.rows {
            return;
        }
        let mut next = vec![VtCell::default(); new_cols * new_rows];
        let copy_rows = self.rows.min(new_rows);
        let copy_cols = self.cols.min(new_cols);
        for r in 0..copy_rows {
            let old_start = r * self.cols;
            let new_start = r * new_cols;
            next[new_start..new_start + copy_cols]
                .copy_from_slice(&self.cells[old_start..old_start + copy_cols]);
        }
        self.cols = new_cols;
        self.rows = new_rows;
        self.cells = next;
        self.cursor_row = self.cursor_row.min(new_rows - 1);
        self.cursor_col = self.cursor_col.min(new_cols - 1);
        self.pending_wrap = false;
        self.scroll_top = 0;
        self.scroll_bottom = new_rows - 1;
        self.saved_cursor.row = self.saved_cursor.row.min(new_rows - 1);
        self.saved_cursor.col = self.saved_cursor.col.min(new_cols - 1);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ParserState {
    Ground,
    Escape,
    EscapeIntermediate,
    Csi,
    Osc,
    OscEscape,
    StringSkip,
    StringSkipEscape,
}

const MAX_CSI_BYTES: usize = 128;
const MAX_OSC_BYTES: usize = 512;

/// Compositable VT100/xterm terminal screen buffer.
pub(crate) struct VtScreen {
    primary: ScreenBuffer,
    alternate: Option<ScreenBuffer>,
    style: VtStyle,
    cursor_visible: bool,
    autowrap: bool,
    title: String,
    state: ParserState,
    csi_buf: Vec<u8>,
    osc_buf: Vec<u8>,
    utf8_buf: [u8; 4],
    utf8_len: usize,
    utf8_expected: usize,
}

impl VtScreen {
    pub(crate) fn new(cols: u16, rows: u16) -> Self {
        Self {
            primary: ScreenBuffer::new(usize::from(cols.max(1)), usize::from(rows.max(1))),
            alternate: None,
            style: VtStyle::default(),
            cursor_visible: true,
            autowrap: true,
            title: String::new(),
            state: ParserState::Ground,
            csi_buf: Vec::with_capacity(32),
            osc_buf: Vec::with_capacity(64),
            utf8_buf: [0; 4],
            utf8_len: 0,
            utf8_expected: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn size(&self) -> (u16, u16) {
        let buf = self.active();
        (
            u16::try_from(buf.cols).unwrap_or(u16::MAX),
            u16::try_from(buf.rows).unwrap_or(u16::MAX),
        )
    }

    pub(crate) fn resize(&mut self, cols: u16, rows: u16) {
        let cols = usize::from(cols.max(1));
        let rows = usize::from(rows.max(1));
        self.primary.resize(cols, rows);
        if let Some(alt) = self.alternate.as_mut() {
            alt.resize(cols, rows);
        }
    }

    pub(crate) fn cursor_position(&self) -> (u16, u16) {
        let buf = self.active();
        (
            u16::try_from(buf.cursor_col).unwrap_or(0),
            u16::try_from(buf.cursor_row).unwrap_or(0),
        )
    }

    pub(crate) fn cursor_visible(&self) -> bool {
        self.cursor_visible
    }

    #[cfg(test)]
    pub(crate) fn title(&self) -> &str {
        &self.title
    }

    #[cfg(test)]
    pub(crate) fn in_alternate_screen(&self) -> bool {
        self.alternate.is_some()
    }

    #[cfg(test)]
    pub(crate) fn row_text(&self, row: usize) -> String {
        let buf = self.active();
        if row >= buf.rows {
            return String::new();
        }
        let start = row * buf.cols;
        buf.cells[start..start + buf.cols]
            .iter()
            .map(|c| c.ch)
            .collect::<String>()
            .trim_end()
            .to_owned()
    }

    #[cfg(test)]
    pub(crate) fn cell(&self, row: usize, col: usize) -> VtCell {
        let buf = self.active();
        if row < buf.rows && col < buf.cols {
            buf.cells[row * buf.cols + col]
        } else {
            VtCell::default()
        }
    }

    /// Feeds raw PTY output bytes into the terminal state machine.
    pub(crate) fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.feed_byte(byte);
        }
    }

    /// Renders `row` (0-indexed) as ANSI-styled text of exact grid width,
    /// ending with `\x1b[0m` so attributes never bleed into adjacent panes.
    pub(crate) fn render_row_into(&self, row: usize, out: &mut String) {
        let buf = self.active();
        if row >= buf.rows {
            return;
        }
        let start = row * buf.cols;
        let cells = &buf.cells[start..start + buf.cols];
        let mut current_style = VtStyle::default();
        out.push_str("\x1b[0m");
        for cell in cells {
            if cell.style != current_style {
                write_sgr(out, cell.style);
                current_style = cell.style;
            }
            out.push(cell.ch);
        }
        if current_style != VtStyle::default() {
            out.push_str("\x1b[0m");
        }
    }

    fn active(&self) -> &ScreenBuffer {
        self.alternate.as_ref().unwrap_or(&self.primary)
    }

    fn active_mut(&mut self) -> &mut ScreenBuffer {
        self.alternate.as_mut().unwrap_or(&mut self.primary)
    }

    fn feed_byte(&mut self, byte: u8) {
        match self.state {
            ParserState::Ground => self.feed_ground(byte),
            ParserState::Escape => self.feed_escape(byte),
            ParserState::EscapeIntermediate => {
                if (0x30..=0x7e).contains(&byte) {
                    self.state = ParserState::Ground;
                }
            }
            ParserState::Csi => self.feed_csi(byte),
            ParserState::Osc => self.feed_osc(byte),
            ParserState::OscEscape => {
                if byte == b'\\' {
                    self.finish_osc();
                }
                self.state = ParserState::Ground;
            }
            ParserState::StringSkip => {
                if byte == 0x1b {
                    self.state = ParserState::StringSkipEscape;
                } else if byte == 0x07 {
                    self.state = ParserState::Ground;
                }
            }
            ParserState::StringSkipEscape => {
                self.state = if byte == b'\\' {
                    ParserState::Ground
                } else {
                    ParserState::StringSkip
                };
            }
        }
    }

    fn feed_ground(&mut self, byte: u8) {
        if self.utf8_expected > 0 {
            if byte & 0b1100_0000 == 0b1000_0000 {
                self.utf8_buf[self.utf8_len] = byte;
                self.utf8_len += 1;
                if self.utf8_len == self.utf8_expected {
                    let len = self.utf8_len;
                    let bytes = self.utf8_buf;
                    self.utf8_len = 0;
                    self.utf8_expected = 0;
                    if let Ok(text) = std::str::from_utf8(&bytes[..len]) {
                        for ch in text.chars() {
                            self.put_char(ch);
                        }
                    }
                }
                return;
            }
            self.utf8_len = 0;
            self.utf8_expected = 0;
        }

        match byte {
            0x1b => self.state = ParserState::Escape,
            b'\r' => {
                let buf = self.active_mut();
                buf.cursor_col = 0;
                buf.pending_wrap = false;
            }
            b'\n' | 0x0b | 0x0c => self.line_feed(),
            0x08 => {
                let buf = self.active_mut();
                buf.pending_wrap = false;
                buf.cursor_col = buf.cursor_col.saturating_sub(1);
            }
            b'\t' => {
                let buf = self.active_mut();
                buf.pending_wrap = false;
                let next = ((buf.cursor_col / 8) + 1) * 8;
                buf.cursor_col = next.min(buf.cols - 1);
            }
            0x00..=0x1f | 0x7f => {}
            0x20..=0x7e => self.put_char(char::from(byte)),
            _ => {
                let expected = if byte & 0b1110_0000 == 0b1100_0000 {
                    2
                } else if byte & 0b1111_0000 == 0b1110_0000 {
                    3
                } else if byte & 0b1111_1000 == 0b1111_0000 {
                    4
                } else {
                    0
                };
                if expected > 0 {
                    self.utf8_buf[0] = byte;
                    self.utf8_len = 1;
                    self.utf8_expected = expected;
                }
            }
        }
    }

    fn feed_escape(&mut self, byte: u8) {
        match byte {
            b'[' => {
                self.csi_buf.clear();
                self.state = ParserState::Csi;
            }
            b']' => {
                self.osc_buf.clear();
                self.state = ParserState::Osc;
            }
            b'P' | b'^' | b'_' => {
                self.state = ParserState::StringSkip;
            }
            b'7' => {
                self.save_cursor();
                self.state = ParserState::Ground;
            }
            b'8' => {
                self.restore_cursor();
                self.state = ParserState::Ground;
            }
            b'D' => {
                self.line_feed();
                self.state = ParserState::Ground;
            }
            b'E' => {
                self.active_mut().cursor_col = 0;
                self.active_mut().pending_wrap = false;
                self.line_feed();
                self.state = ParserState::Ground;
            }
            b'M' => {
                self.reverse_index();
                self.state = ParserState::Ground;
            }
            b'c' => {
                self.reset();
                self.state = ParserState::Ground;
            }
            0x20..=0x2f => {
                self.state = ParserState::EscapeIntermediate;
            }
            _ => {
                self.state = ParserState::Ground;
            }
        }
    }

    fn feed_csi(&mut self, byte: u8) {
        if (0x40..=0x7e).contains(&byte) {
            self.dispatch_csi(byte);
            self.csi_buf.clear();
            self.state = ParserState::Ground;
        } else if self.csi_buf.len() < MAX_CSI_BYTES {
            self.csi_buf.push(byte);
        }
    }

    fn feed_osc(&mut self, byte: u8) {
        match byte {
            0x07 => {
                self.finish_osc();
                self.state = ParserState::Ground;
            }
            0x1b => {
                self.state = ParserState::OscEscape;
            }
            _ => {
                if self.osc_buf.len() < MAX_OSC_BYTES {
                    self.osc_buf.push(byte);
                }
            }
        }
    }

    fn finish_osc(&mut self) {
        if let Ok(text) = std::str::from_utf8(&self.osc_buf)
            && let Some((code, value)) = text.split_once(';')
            && matches!(code, "0" | "2")
        {
            self.title = value.chars().filter(|c| !c.is_control()).collect();
        }
        self.osc_buf.clear();
    }

    fn put_char(&mut self, ch: char) {
        let style = self.style;
        let autowrap = self.autowrap;
        if self.active().pending_wrap {
            if autowrap {
                self.active_mut().cursor_col = 0;
                self.active_mut().pending_wrap = false;
                self.line_feed();
            } else {
                self.active_mut().pending_wrap = false;
            }
        }
        let buf = self.active_mut();
        let row = buf.cursor_row;
        let col = buf.cursor_col;
        buf.set_cell(row, col, VtCell { ch, style });
        if col + 1 < buf.cols {
            buf.cursor_col = col + 1;
        } else {
            buf.pending_wrap = autowrap;
        }
    }

    fn line_feed(&mut self) {
        let style = self.style;
        let buf = self.active_mut();
        buf.pending_wrap = false;
        if buf.cursor_row == buf.scroll_bottom {
            let (top, bottom) = (buf.scroll_top, buf.scroll_bottom);
            buf.scroll_up(top, bottom, 1, style);
        } else if buf.cursor_row + 1 < buf.rows {
            buf.cursor_row += 1;
        }
    }

    fn reverse_index(&mut self) {
        let style = self.style;
        let buf = self.active_mut();
        buf.pending_wrap = false;
        if buf.cursor_row == buf.scroll_top {
            let (top, bottom) = (buf.scroll_top, buf.scroll_bottom);
            buf.scroll_down(top, bottom, 1, style);
        } else if buf.cursor_row > 0 {
            buf.cursor_row -= 1;
        }
    }

    fn save_cursor(&mut self) {
        let style = self.style;
        let buf = self.active_mut();
        buf.saved_cursor = SavedCursor {
            row: buf.cursor_row,
            col: buf.cursor_col,
            style,
            pending_wrap: buf.pending_wrap,
        };
    }

    fn restore_cursor(&mut self) {
        let saved = self.active().saved_cursor;
        let buf = self.active_mut();
        buf.cursor_row = saved.row.min(buf.rows - 1);
        buf.cursor_col = saved.col.min(buf.cols - 1);
        buf.pending_wrap = saved.pending_wrap;
        self.style = saved.style;
    }

    fn reset(&mut self) {
        let (cols, rows) = (self.primary.cols, self.primary.rows);
        self.primary = ScreenBuffer::new(cols, rows);
        self.alternate = None;
        self.style = VtStyle::default();
        self.cursor_visible = true;
        self.autowrap = true;
        self.title.clear();
    }

    fn dispatch_csi(&mut self, final_byte: u8) {
        let csi = std::mem::take(&mut self.csi_buf);
        let raw = std::str::from_utf8(&csi).unwrap_or("");
        if let Some(private) = raw.strip_prefix('?') {
            self.dispatch_private_mode(private, final_byte);
            self.csi_buf = csi;
            return;
        }
        // Ignore secondary/intermediate CSI sequences we don't interpret.
        if raw.bytes().any(|b| !matches!(b, b'0'..=b'9' | b';' | b':')) {
            self.csi_buf = csi;
            return;
        }
        let params: Vec<u16> = if raw.is_empty() {
            Vec::new()
        } else {
            raw.split(';')
                .map(|part| {
                    part.split(':')
                        .next()
                        .unwrap_or("")
                        .parse::<u16>()
                        .unwrap_or(0)
                })
                .collect()
        };
        self.csi_buf = csi;
        let p = |idx: usize, default: u16| -> usize {
            let val = params.get(idx).copied().unwrap_or(0);
            usize::from(if val == 0 { default } else { val })
        };

        match final_byte {
            b'A' => {
                let n = p(0, 1);
                let buf = self.active_mut();
                buf.pending_wrap = false;
                buf.cursor_row = buf.cursor_row.saturating_sub(n);
            }
            b'B' => {
                let n = p(0, 1);
                let buf = self.active_mut();
                buf.pending_wrap = false;
                buf.cursor_row = (buf.cursor_row + n).min(buf.rows - 1);
            }
            b'C' => {
                let n = p(0, 1);
                let buf = self.active_mut();
                buf.pending_wrap = false;
                buf.cursor_col = (buf.cursor_col + n).min(buf.cols - 1);
            }
            b'D' => {
                let n = p(0, 1);
                let buf = self.active_mut();
                buf.pending_wrap = false;
                buf.cursor_col = buf.cursor_col.saturating_sub(n);
            }
            b'E' => {
                let n = p(0, 1);
                let buf = self.active_mut();
                buf.pending_wrap = false;
                buf.cursor_row = (buf.cursor_row + n).min(buf.rows - 1);
                buf.cursor_col = 0;
            }
            b'F' => {
                let n = p(0, 1);
                let buf = self.active_mut();
                buf.pending_wrap = false;
                buf.cursor_row = buf.cursor_row.saturating_sub(n);
                buf.cursor_col = 0;
            }
            b'G' => {
                let col = p(0, 1).saturating_sub(1);
                let buf = self.active_mut();
                buf.pending_wrap = false;
                buf.cursor_col = col.min(buf.cols - 1);
            }
            b'd' => {
                let row = p(0, 1).saturating_sub(1);
                let buf = self.active_mut();
                buf.pending_wrap = false;
                buf.cursor_row = row.min(buf.rows - 1);
            }
            b'H' | b'f' => {
                let row = p(0, 1).saturating_sub(1);
                let col = p(1, 1).saturating_sub(1);
                let buf = self.active_mut();
                buf.pending_wrap = false;
                buf.cursor_row = row.min(buf.rows - 1);
                buf.cursor_col = col.min(buf.cols - 1);
            }
            b'J' => {
                let mode = params.first().copied().unwrap_or(0);
                let style = self.style;
                let blank = VtCell { ch: ' ', style };
                let buf = self.active_mut();
                match mode {
                    0 => {
                        let start = buf.cell_index(buf.cursor_row, buf.cursor_col);
                        buf.cells[start..].fill(blank);
                    }
                    1 => {
                        let end = (buf.cell_index(buf.cursor_row, buf.cursor_col) + 1)
                            .min(buf.cells.len());
                        buf.cells[..end].fill(blank);
                    }
                    2 | 3 => buf.clear_all(style),
                    _ => {}
                }
            }
            b'K' => {
                let mode = params.first().copied().unwrap_or(0);
                let style = self.style;
                let blank = VtCell { ch: ' ', style };
                let buf = self.active_mut();
                let row_start = buf.cursor_row * buf.cols;
                let row_end = row_start + buf.cols;
                let cur = row_start + buf.cursor_col;
                match mode {
                    0 => buf.cells[cur..row_end].fill(blank),
                    1 => buf.cells[row_start..=(cur.min(row_end - 1))].fill(blank),
                    2 => buf.cells[row_start..row_end].fill(blank),
                    _ => {}
                }
            }
            b'X' => {
                let n = p(0, 1);
                let style = self.style;
                let blank = VtCell { ch: ' ', style };
                let buf = self.active_mut();
                let row_start = buf.cursor_row * buf.cols;
                let start = row_start + buf.cursor_col;
                let end = (start + n).min(row_start + buf.cols);
                buf.cells[start..end].fill(blank);
            }
            b'L' => {
                let n = p(0, 1);
                let style = self.style;
                let buf = self.active_mut();
                if buf.cursor_row >= buf.scroll_top && buf.cursor_row <= buf.scroll_bottom {
                    let top = buf.cursor_row;
                    let bottom = buf.scroll_bottom;
                    buf.scroll_down(top, bottom, n, style);
                }
            }
            b'M' => {
                let n = p(0, 1);
                let style = self.style;
                let buf = self.active_mut();
                if buf.cursor_row >= buf.scroll_top && buf.cursor_row <= buf.scroll_bottom {
                    let top = buf.cursor_row;
                    let bottom = buf.scroll_bottom;
                    buf.scroll_up(top, bottom, n, style);
                }
            }
            b'P' => {
                let n = p(0, 1);
                let style = self.style;
                let blank = VtCell { ch: ' ', style };
                let buf = self.active_mut();
                let row_start = buf.cursor_row * buf.cols;
                let col = buf.cursor_col;
                let shift = n.min(buf.cols - col);
                for c in col..(buf.cols - shift) {
                    buf.cells[row_start + c] = buf.cells[row_start + c + shift];
                }
                for c in (buf.cols - shift)..buf.cols {
                    buf.cells[row_start + c] = blank;
                }
            }
            b'@' => {
                let n = p(0, 1);
                let style = self.style;
                let blank = VtCell { ch: ' ', style };
                let buf = self.active_mut();
                let row_start = buf.cursor_row * buf.cols;
                let col = buf.cursor_col;
                let shift = n.min(buf.cols - col);
                for c in (col + shift..buf.cols).rev() {
                    buf.cells[row_start + c] = buf.cells[row_start + c - shift];
                }
                for c in col..(col + shift) {
                    buf.cells[row_start + c] = blank;
                }
            }
            b'S' => {
                let n = p(0, 1);
                let style = self.style;
                let buf = self.active_mut();
                let (top, bottom) = (buf.scroll_top, buf.scroll_bottom);
                buf.scroll_up(top, bottom, n, style);
            }
            b'T' => {
                let n = p(0, 1);
                let style = self.style;
                let buf = self.active_mut();
                let (top, bottom) = (buf.scroll_top, buf.scroll_bottom);
                buf.scroll_down(top, bottom, n, style);
            }
            b'r' => {
                let buf = self.active_mut();
                let top = p(0, 1).saturating_sub(1).min(buf.rows - 1);
                let bottom_raw = params.get(1).copied().unwrap_or(0);
                let bottom = if bottom_raw == 0 {
                    buf.rows - 1
                } else {
                    usize::from(bottom_raw - 1).min(buf.rows - 1)
                };
                if top < bottom {
                    buf.scroll_top = top;
                    buf.scroll_bottom = bottom;
                } else {
                    buf.scroll_top = 0;
                    buf.scroll_bottom = buf.rows - 1;
                }
                buf.cursor_row = 0;
                buf.cursor_col = 0;
                buf.pending_wrap = false;
            }
            b's' => self.save_cursor(),
            b'u' => self.restore_cursor(),
            b'm' => self.apply_sgr(&params),
            _ => {}
        }
    }

    fn dispatch_private_mode(&mut self, raw: &str, final_byte: u8) {
        let enable = match final_byte {
            b'h' => true,
            b'l' => false,
            _ => return,
        };
        for part in raw.split(';') {
            let Ok(mode) = part.parse::<u16>() else {
                continue;
            };
            match mode {
                7 => self.autowrap = enable,
                25 => self.cursor_visible = enable,
                47 | 1047 | 1049 => {
                    if enable {
                        if mode == 1049 {
                            self.save_cursor();
                        }
                        if self.alternate.is_none() {
                            self.alternate =
                                Some(ScreenBuffer::new(self.primary.cols, self.primary.rows));
                        }
                    } else if self.alternate.take().is_some() && mode == 1049 {
                        self.restore_cursor();
                    }
                }
                _ => {}
            }
        }
    }

    fn apply_sgr(&mut self, params: &[u16]) {
        if params.is_empty() {
            self.style = VtStyle::default();
            return;
        }
        let mut i = 0;
        while i < params.len() {
            match params[i] {
                0 => self.style = VtStyle::default(),
                1 => self.style.attrs.insert(VtAttrs::BOLD),
                2 => self.style.attrs.insert(VtAttrs::DIM),
                3 => self.style.attrs.insert(VtAttrs::ITALIC),
                4 => self.style.attrs.insert(VtAttrs::UNDERLINE),
                7 => self.style.attrs.insert(VtAttrs::INVERSE),
                8 => self.style.attrs.insert(VtAttrs::HIDDEN),
                9 => self.style.attrs.insert(VtAttrs::STRIKE),
                22 => {
                    self.style.attrs.remove(VtAttrs::BOLD);
                    self.style.attrs.remove(VtAttrs::DIM);
                }
                23 => self.style.attrs.remove(VtAttrs::ITALIC),
                24 => self.style.attrs.remove(VtAttrs::UNDERLINE),
                27 => self.style.attrs.remove(VtAttrs::INVERSE),
                28 => self.style.attrs.remove(VtAttrs::HIDDEN),
                29 => self.style.attrs.remove(VtAttrs::STRIKE),
                c @ 30..=37 => self.style.fg = VtColor::Ansi((c - 30) as u8),
                38 => {
                    if let Some((color, consumed)) = parse_extended_color(&params[i + 1..]) {
                        self.style.fg = color;
                        i += consumed;
                    }
                }
                39 => self.style.fg = VtColor::Default,
                c @ 40..=47 => self.style.bg = VtColor::Ansi((c - 40) as u8),
                48 => {
                    if let Some((color, consumed)) = parse_extended_color(&params[i + 1..]) {
                        self.style.bg = color;
                        i += consumed;
                    }
                }
                49 => self.style.bg = VtColor::Default,
                c @ 90..=97 => self.style.fg = VtColor::Ansi((c - 90 + 8) as u8),
                c @ 100..=107 => self.style.bg = VtColor::Ansi((c - 100 + 8) as u8),
                _ => {}
            }
            i += 1;
        }
    }
}

fn parse_extended_color(rest: &[u16]) -> Option<(VtColor, usize)> {
    match rest.first().copied()? {
        5 => {
            let idx = *rest.get(1)?;
            Some((VtColor::Indexed(idx.min(255) as u8), 2))
        }
        2 => {
            let r = rest.get(1)?.min(&255);
            let g = rest.get(2)?.min(&255);
            let b = rest.get(3)?.min(&255);
            Some((VtColor::Rgb(*r as u8, *g as u8, *b as u8), 4))
        }
        _ => None,
    }
}

fn write_sgr(out: &mut String, style: VtStyle) {
    out.push_str("\x1b[0");
    if !style.attrs.is_empty() {
        if style.attrs.contains(VtAttrs::BOLD) {
            out.push_str(";1");
        }
        if style.attrs.contains(VtAttrs::DIM) {
            out.push_str(";2");
        }
        if style.attrs.contains(VtAttrs::ITALIC) {
            out.push_str(";3");
        }
        if style.attrs.contains(VtAttrs::UNDERLINE) {
            out.push_str(";4");
        }
        if style.attrs.contains(VtAttrs::INVERSE) {
            out.push_str(";7");
        }
        if style.attrs.contains(VtAttrs::HIDDEN) {
            out.push_str(";8");
        }
        if style.attrs.contains(VtAttrs::STRIKE) {
            out.push_str(";9");
        }
    }
    match style.fg {
        VtColor::Default => {}
        VtColor::Ansi(c) if c < 8 => {
            let _ = write!(out, ";{}", 30 + c);
        }
        VtColor::Ansi(c) => {
            let _ = write!(out, ";{}", 90 + (c - 8));
        }
        VtColor::Indexed(n) => {
            let _ = write!(out, ";38;5;{n}");
        }
        VtColor::Rgb(r, g, b) => {
            let _ = write!(out, ";38;2;{r};{g};{b}");
        }
    }
    match style.bg {
        VtColor::Default => {}
        VtColor::Ansi(c) if c < 8 => {
            let _ = write!(out, ";{}", 40 + c);
        }
        VtColor::Ansi(c) => {
            let _ = write!(out, ";{}", 100 + (c - 8));
        }
        VtColor::Indexed(n) => {
            let _ = write!(out, ";48;5;{n}");
        }
        VtColor::Rgb(r, g, b) => {
            let _ = write!(out, ";48;2;{r};{g};{b}");
        }
    }
    out.push('m');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_text_wraps_and_scrolls() {
        let mut vt = VtScreen::new(10, 3);
        vt.feed(b"hello\r\nworld\r\nthird\r\nfourth");
        assert_eq!(vt.row_text(0), "world");
        assert_eq!(vt.row_text(1), "third");
        assert_eq!(vt.row_text(2), "fourth");
        assert_eq!(vt.cursor_position(), (6, 2));
    }

    #[test]
    fn decodes_split_utf8_across_chunks() {
        let mut vt = VtScreen::new(20, 2);
        let glyph = "◆ working".as_bytes();
        vt.feed(&glyph[..2]);
        vt.feed(&glyph[2..]);
        assert_eq!(vt.row_text(0), "◆ working");
    }

    #[test]
    fn handles_cursor_movement_and_erase() {
        let mut vt = VtScreen::new(12, 4);
        vt.feed(b"abcdef\x1b[1;3HXY\x1b[0K");
        assert_eq!(vt.row_text(0), "abXY");
        vt.feed(b"\x1b[2J\x1b[2;4Hok");
        assert_eq!(vt.row_text(0), "");
        assert_eq!(vt.row_text(1), "   ok");
    }

    #[test]
    fn tracks_sgr_colors_and_renders_ansi_row() {
        let mut vt = VtScreen::new(6, 1);
        vt.feed(b"\x1b[1;38;5;208;48;2;10;20;30mHi\x1b[0m!");
        let h = vt.cell(0, 0);
        assert_eq!(h.ch, 'H');
        assert!(h.style.attrs.contains(VtAttrs::BOLD));
        assert_eq!(h.style.fg, VtColor::Indexed(208));
        assert_eq!(h.style.bg, VtColor::Rgb(10, 20, 30));
        assert_eq!(vt.cell(0, 2).style, VtStyle::default());

        let mut rendered = String::new();
        vt.render_row_into(0, &mut rendered);
        assert!(rendered.contains("\x1b[0;1;38;5;208;48;2;10;20;30mHi\x1b[0m!"));
    }

    #[test]
    fn supports_scroll_regions_and_alternate_screen() {
        let mut vt = VtScreen::new(10, 4);
        vt.feed(b"header\r\nline1\r\nline2\r\nfooter");
        // Scroll only rows 2..3 (1-based).
        vt.feed(b"\x1b[2;3r\x1b[3;1H\nline3");
        assert_eq!(vt.row_text(0), "header");
        assert_eq!(vt.row_text(1), "line2");
        assert_eq!(vt.row_text(2), "line3");
        assert_eq!(vt.row_text(3), "footer");

        // Enter alternate screen, draw, then leave and verify primary restored.
        vt.feed(b"\x1b[?1049hALT");
        assert!(vt.in_alternate_screen());
        assert_eq!(vt.row_text(0), "ALT");
        vt.feed(b"\x1b[?1049l");
        assert!(!vt.in_alternate_screen());
        assert_eq!(vt.row_text(0), "header");
    }

    #[test]
    fn swallows_osc_sequences_and_captures_title() {
        let mut vt = VtScreen::new(20, 2);
        vt.feed(b"\x1b]0;cw-title\x07hello\x1b]7501;id=test:state=working\x1b\\ world");
        assert_eq!(vt.title(), "cw-title");
        assert_eq!(vt.row_text(0), "hello world");
    }

    #[test]
    fn resize_preserves_visible_content_and_clamps_cursor() {
        let mut vt = VtScreen::new(10, 4);
        vt.feed(b"\x1b[4;9HX");
        vt.resize(6, 2);
        assert_eq!(vt.size(), (6, 2));
        assert_eq!(vt.cursor_position(), (5, 1));
    }
}
