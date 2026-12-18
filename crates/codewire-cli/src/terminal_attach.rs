use std::io::IsTerminal as _;
#[cfg(not(windows))]
use std::process::Stdio;

#[cfg(not(windows))]
use anyhow::Context as _;

#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
pub(crate) fn terminal_size() -> anyhow::Result<(u16, u16)> {
    let output = crate::process::command("stty", &[])
        .arg("size")
        .stdin(Stdio::inherit())
        .stderr(Stdio::piped())
        .output()
        .context("run stty size")?;
    if !output.status.success() {
        anyhow::bail!(
            "stty size failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    parse_stty_size(&String::from_utf8(output.stdout)?)
}

#[cfg(windows)]
pub(crate) fn terminal_size() -> anyhow::Result<(u16, u16)> {
    windows::terminal_size()
}

/// Computes `(columns, rows)` from an inclusive console window rectangle.
#[cfg(any(windows, test))]
pub(crate) fn console_rect_size(
    left: i16,
    top: i16,
    right: i16,
    bottom: i16,
) -> Option<(u16, u16)> {
    let cols = i32::from(right) - i32::from(left) + 1;
    let rows = i32::from(bottom) - i32::from(top) + 1;
    if cols <= 0 || rows <= 0 {
        return None;
    }
    Some((u16::try_from(cols).ok()?, u16::try_from(rows).ok()?))
}

#[cfg(any(not(windows), test))]
fn parse_stty_size(raw: &str) -> anyhow::Result<(u16, u16)> {
    let mut parts = raw.split_whitespace();
    let rows: u16 = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing terminal rows"))?
        .parse()
        .map_err(|error| anyhow::anyhow!("parse terminal rows: {error}"))?;
    let cols: u16 = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing terminal cols"))?
        .parse()
        .map_err(|error| anyhow::anyhow!("parse terminal cols: {error}"))?;
    if parts.next().is_some() {
        anyhow::bail!("unexpected stty size output {raw:?}");
    }
    Ok((cols, rows))
}

/// The controlling terminal's size as (columns, rows), read from stdin.
#[cfg(unix)]
fn window_size() -> Option<(u16, u16)> {
    // SAFETY: TIOCGWINSZ fills exactly one `winsize`, which lives for the call.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: stdin is an open descriptor for the process's lifetime, and the
    // request writes only into `size`.
    let status = unsafe { libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ, &mut size) };
    (status == 0 && size.ws_col > 0 && size.ws_row > 0).then_some((size.ws_col, size.ws_row))
}

#[cfg(not(unix))]
fn window_size() -> Option<(u16, u16)> {
    terminal_size()
        .ok()
        .filter(|(columns, rows)| *columns > 0 && *rows > 0)
}

/// The terminal's keys, through one reader for the whole process. When an
/// attachment ends, a read of stdin is still in flight; every attachment, and
/// every reattachment after a drop, borrows this reader, so the keys that
/// read returns reach the next attachment.
pub(crate) async fn terminal_input() -> tokio::sync::MutexGuard<'static, TerminalInput> {
    static INPUT: std::sync::OnceLock<tokio::sync::Mutex<TerminalInput>> =
        std::sync::OnceLock::new();
    INPUT
        .get_or_init(|| tokio::sync::Mutex::new(TerminalInput::new()))
        .lock()
        .await
}

/// Stdin, read on a thread of its own. A read of a terminal can't be
/// cancelled, so a tokio stdin read on the runtime's blocking pool would keep
/// the runtime, and `cw`, from exiting until the next key (#3886); this
/// thread ends with the process. It starts at the first read: an attachment
/// that takes no input leaves stdin to whoever else is reading it.
pub(crate) struct TerminalInput {
    keys: Option<tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>>,
    /// The part of the last chunk a smaller buffer didn't take.
    pending: Vec<u8>,
}

impl TerminalInput {
    fn new() -> Self {
        Self {
            keys: None,
            pending: Vec::new(),
        }
    }

    /// The next keys, as `AsyncReadExt::read` returns them: 0 at end of
    /// input. Cancel safe: a read dropped before it completes loses nothing.
    pub(crate) async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.pending.is_empty() {
            let keys = self.keys.get_or_insert_with(start_reading_stdin);
            match keys.recv().await {
                Some(Ok(chunk)) => self.pending = chunk,
                Some(Err(error)) => return Err(error),
                None => return Ok(0),
            }
        }
        let taken = buffer.len().min(self.pending.len());
        buffer[..taken].copy_from_slice(&self.pending[..taken]);
        self.pending.drain(..taken);
        Ok(taken)
    }
}

fn start_reading_stdin() -> tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>> {
    let (sender, keys) = tokio::sync::mpsc::channel(1);
    let reader = std::thread::Builder::new()
        .name("cw-terminal-input".to_owned())
        .spawn(move || read_stdin(&sender));
    if let Err(error) = reader {
        // The closed channel reads as end of input; the attachment carries on
        // without keys, as it does when stdin closes.
        tracing::debug!(%error, "starting the terminal input thread");
    }
    keys
}

fn read_stdin(sender: &tokio::sync::mpsc::Sender<std::io::Result<Vec<u8>>>) {
    use std::io::Read as _;
    let mut buffer = [0_u8; 4096];
    loop {
        let chunk = match std::io::stdin().read(&mut buffer) {
            Ok(0) => return,
            Ok(read) => Ok(buffer[..read].to_vec()),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => Err(error),
        };
        let failed = chunk.is_err();
        if sender.blocking_send(chunk).is_err() || failed {
            return;
        }
    }
}

/// Follows the attached terminal's size for a session's PTY: the size when
/// the attachment opens, then each change (SIGWINCH), never the same size
/// twice in a row. Disabled, it reports nothing and never wakes.
pub(crate) struct WindowSizeWatch {
    #[cfg(unix)]
    signal: Option<tokio::signal::unix::Signal>,
    enabled: bool,
    last: Option<(u16, u16)>,
}

impl WindowSizeWatch {
    pub(crate) fn new(enabled: bool) -> Self {
        #[cfg(unix)]
        let signal = enabled
            .then(|| {
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok()
            })
            .flatten();
        Self {
            #[cfg(unix)]
            signal,
            enabled,
            last: None,
        }
    }

    /// The current size when it differs from the last one reported.
    pub(crate) fn current(&mut self) -> Option<(u16, u16)> {
        if !self.enabled {
            return None;
        }
        let size = window_size()?;
        self.report(size)
    }

    fn report(&mut self, size: (u16, u16)) -> Option<(u16, u16)> {
        (self.last != Some(size)).then(|| {
            self.last = Some(size);
            size
        })
    }

    /// Waits for the terminal to change size and returns the new size, or
    /// `None` when the change left it as last reported.
    pub(crate) async fn changed(&mut self) -> Option<(u16, u16)> {
        #[cfg(unix)]
        if let Some(signal) = self.signal.as_mut() {
            if signal.recv().await.is_some() {
                return self.current();
            }
            self.signal = None;
        }
        #[cfg(windows)]
        if self.enabled {
            loop {
                tokio::time::sleep(windows::RESIZE_POLL_INTERVAL).await;
                if let Some(size) = self.current() {
                    return Some(size);
                }
            }
        }
        std::future::pending().await
    }
}

/// Modes a session's program may leave set when it exits or is detached
/// mid-frame: scroll margins, attributes, a hidden cursor, autowrap, cursor
/// and keypad application modes, mouse and focus reporting, bracketed paste,
/// and the kitty and modifyOtherKeys keyboard protocols. Each resets to the
/// default. DECSC/DECRC (`\x1b7`/`\x1b8`) around DECSTBM (`\x1b[r`) keeps the
/// cursor position while clearing any TUI scroll region (e.g. tmux panes), and
/// `\x1b[0m` follows `\x1b8` so saved SGR attributes never leak.
const SESSION_MODE_RESET: &[u8] = b"\x1b7\x1b[r\x1b8\x1b[0m\x1b[?25h\x1b[?7h\x1b[?1l\x1b>\
\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1004l\x1b[?2004l\x1b[<u\x1b[>4m";
const ALTERNATE_SCREEN_ENTER: [&[u8]; 3] = [b"\x1b[?1049h", b"\x1b[?1047h", b"\x1b[?47h"];
const ALTERNATE_SCREEN_LEAVE: [&[u8]; 3] = [b"\x1b[?1049l", b"\x1b[?1047l", b"\x1b[?47l"];

/// Formats a CLI diagnostic line emitted during or right after an attached
/// session (such as `[cw] connection lost; reconnecting to the same shell`).
///
/// At a terminal, moves to a fresh line, resets SGR attributes and autowrap,
/// and clears the entire line (`\x1b[2K`) before printing so output never
/// truncates or collides with a guest TUI status bar (e.g. `tmux`, #6927).
/// When stderr is not a terminal, emits plain text with no ANSI escapes.
pub(crate) fn format_terminal_notice(line: &str, terminal: bool) -> String {
    if terminal {
        format!("\r\n\x1b[0m\x1b[?7h\x1b[2K{line}\r\n")
    } else {
        format!("{line}\n")
    }
}

/// Writes a formatted session diagnostic notice to `writer` and flushes it.
pub(crate) fn write_terminal_notice(writer: &mut impl std::io::Write, line: &str, terminal: bool) {
    let formatted = format_terminal_notice(line, terminal);
    let _ = writer.write_all(formatted.as_bytes());
    let _ = writer.flush();
}

/// Prints a session diagnostic notice to stderr, resetting and clearing the
/// current line when stderr is a terminal (#6927).
pub(crate) fn eprint_terminal_notice(line: &str) {
    let terminal = std::io::stderr().is_terminal();
    eprint!("{}", format_terminal_notice(line, terminal));
}

/// Gives the terminal back from an attached session's program, as tmux does
/// on detach: leaves its alternate screen, resets the modes it set, erases
/// its last frame below the cursor and starts a fresh line. It acts once per
/// stretch of output, so a reconnect that resumes the same output keeps the
/// program's screen.
pub(crate) struct SessionScreen {
    enabled: bool,
    drawn: bool,
    alternate: bool,
    tail: Vec<u8>,
}

impl SessionScreen {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            drawn: false,
            alternate: false,
            tail: Vec::new(),
        }
    }

    /// Records output written to the terminal.
    pub(crate) fn observe(&mut self, data: &[u8]) {
        if !self.enabled || data.is_empty() {
            return;
        }
        self.drawn = true;
        // A sequence may span two chunks, so the end of the last one is
        // scanned again; the last switch seen decides the screen.
        let mut window = std::mem::take(&mut self.tail);
        window.extend_from_slice(data);
        let last = |patterns: &[&[u8]]| {
            patterns
                .iter()
                .filter_map(|pattern| {
                    window
                        .windows(pattern.len())
                        .rposition(|candidate| candidate == *pattern)
                })
                .max()
        };
        match (last(&ALTERNATE_SCREEN_ENTER), last(&ALTERNATE_SCREEN_LEAVE)) {
            (Some(enter), Some(leave)) => self.alternate = enter > leave,
            (Some(_), None) => self.alternate = true,
            (None, Some(_)) => self.alternate = false,
            (None, None) => {}
        }
        let keep = window.len().min(ALTERNATE_SCREEN_ENTER[0].len() - 1);
        self.tail = window.split_off(window.len() - keep);
    }

    /// Whether any output has been observed since the last release.
    pub(crate) fn drawn(&self) -> bool {
        self.drawn
    }

    /// Whether the program holds the alternate screen, as its output since
    /// the last release says.
    pub(crate) fn alternate(&self) -> bool {
        self.alternate
    }

    /// The bytes that give the terminal back, or none when nothing was drawn
    /// since the last release.
    fn release_bytes(&mut self) -> Vec<u8> {
        if !self.drawn {
            return Vec::new();
        }
        let mut bytes = Vec::new();
        if self.alternate {
            bytes.extend_from_slice(b"\x1b[?1049l");
        }
        bytes.extend_from_slice(SESSION_MODE_RESET);
        bytes.extend_from_slice(b"\x1b[J\r\n");
        self.drawn = false;
        self.alternate = false;
        self.tail.clear();
        bytes
    }

    pub(crate) fn release_to(&mut self, writer: &mut impl std::io::Write) {
        let bytes = self.release_bytes();
        if bytes.is_empty() {
            return;
        }
        let _ = writer.write_all(&bytes);
        let _ = writer.flush();
    }

    pub(crate) fn release(&mut self) {
        let mut stdout = std::io::stdout();
        self.release_to(&mut stdout);
    }
}

impl Drop for SessionScreen {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RawModeKind {
    /// Full raw mode (`raw -echo`).
    Raw,
    /// Raw input without local echo while preserving output newline translation
    /// (`raw -echo opost onlcr`), so bare `\n` from non-PTY sessions renders at column 0.
    RawInput,
}

#[cfg(not(windows))]
impl RawModeKind {
    fn flags(self) -> &'static [&'static str] {
        match self {
            Self::Raw => &["raw", "-echo"],
            Self::RawInput => &["raw", "-echo", "opost", "onlcr"],
        }
    }
}

#[cfg(not(windows))]
pub(crate) struct RawModeGuard {
    state: String,
    kind: RawModeKind,
    restore: fn(&str),
}

#[cfg(not(windows))]
impl RawModeGuard {
    pub(crate) fn enable() -> anyhow::Result<Self> {
        Self::enable_kind(RawModeKind::Raw)
    }

    pub(crate) fn enable_kind(kind: RawModeKind) -> anyhow::Result<Self> {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("stdin is not a terminal");
        }
        let state = stty_capture(&["-g"])?;
        stty_status(kind.flags())?;
        Ok(Self {
            state,
            kind,
            restore: restore_terminal,
        })
    }

    /// Switches raw-mode flags in place without restoring cooked mode,
    /// keeping the original saved state for when the guard drops.
    pub(crate) fn set_kind(&mut self, kind: RawModeKind) -> anyhow::Result<()> {
        if self.kind == kind {
            return Ok(());
        }
        stty_status(kind.flags())?;
        self.kind = kind;
        Ok(())
    }
}

#[cfg(not(windows))]
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        (self.restore)(&self.state);
    }
}

#[cfg(windows)]
pub(crate) struct RawModeGuard {
    _inner: windows::WindowsRawMode,
}

#[cfg(windows)]
impl RawModeGuard {
    pub(crate) fn enable() -> anyhow::Result<Self> {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("stdin is not a terminal");
        }
        Ok(Self {
            _inner: windows::WindowsRawMode::enable()?,
        })
    }

    /// Windows raw mode keeps `ENABLE_PROCESSED_OUTPUT`, so both raw kinds use
    /// the same console mode.
    pub(crate) fn enable_kind(_kind: RawModeKind) -> anyhow::Result<Self> {
        Self::enable()
    }

    pub(crate) fn set_kind(&mut self, _kind: RawModeKind) -> anyhow::Result<()> {
        Ok(())
    }
}

#[cfg(not(windows))]
fn restore_terminal(state: &str) {
    let _ = crate::process::command("stty", &[])
        .arg(state.trim())
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(windows))]
fn stty_capture(args: &[&str]) -> anyhow::Result<String> {
    let output = crate::process::command("stty", &[])
        .args(args)
        .stdin(Stdio::inherit())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("run stty {}", args.join(" ")))?;
    if !output.status.success() {
        anyhow::bail!(
            "stty {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

#[cfg(not(windows))]
fn stty_status(args: &[&str]) -> anyhow::Result<()> {
    let output = crate::process::command("stty", &[])
        .args(args)
        .stdin(Stdio::inherit())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("run stty {}", args.join(" ")))?;
    if !output.status.success() {
        anyhow::bail!(
            "stty {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_size_is_reported_once_per_change() {
        let mut watch = WindowSizeWatch::new(false);
        assert_eq!(watch.current(), None, "disabled watches report nothing");
        assert_eq!(watch.report((80, 24)), Some((80, 24)));
        assert_eq!(watch.report((80, 24)), None);
        assert_eq!(watch.report((120, 40)), Some((120, 40)));
        assert_eq!(watch.report((80, 24)), Some((80, 24)));
    }

    #[test]
    fn a_session_screen_gives_the_terminal_back_once() {
        let mut screen = SessionScreen::new(true);
        assert!(screen.release_bytes().is_empty(), "nothing drawn yet");
        screen.observe(b"\x1b[?25lmenu");
        let bytes = screen.release_bytes();
        assert!(!bytes.starts_with(b"\x1b[?1049l"), "{bytes:?}");
        assert!(bytes.starts_with(SESSION_MODE_RESET), "{bytes:?}");
        assert!(bytes.ends_with(b"\x1b[J\r\n"), "{bytes:?}");
        assert!(screen.release_bytes().is_empty(), "released once");
        assert!(SessionScreen::new(false).release_bytes().is_empty());
    }

    #[test]
    fn a_session_screen_leaves_the_alternate_screen_its_program_entered() {
        let mut screen = SessionScreen::new(true);
        // The switch is split across two chunks.
        screen.observe(b"vim\x1b[?10");
        screen.observe(b"49hframe");
        assert!(screen.release_bytes().starts_with(b"\x1b[?1049l"));

        screen.observe(b"\x1b[?1049hframe\x1b[?1049lbye");
        assert!(!screen.release_bytes().starts_with(b"\x1b[?1049l"));

        screen.observe(b"\x1b[?1049l\x1b[?47h");
        assert!(screen.release_bytes().starts_with(b"\x1b[?1049l"));
    }

    #[test]
    fn a_session_screen_resets_scroll_margins_before_clearing_and_formats_notices_cleanly() {
        let mut screen = SessionScreen::new(true);
        // Guest tmux enters alternate screen and installs a pane scroll region
        // above its bottom status bar.
        screen.observe(b"\x1b[?1049h\x1b[1;23r\x1b[24;1H\"codewire\" 20:11 01-Dec-26");
        assert!(screen.drawn());
        assert!(screen.alternate());

        let mut restored = Vec::new();
        screen.release_to(&mut restored);
        assert!(restored.starts_with(b"\x1b[?1049l"), "{restored:?}");
        assert!(
            restored
                .windows(b"\x1b7\x1b[r\x1b8\x1b[0m".len())
                .any(|window| window == b"\x1b7\x1b[r\x1b8\x1b[0m"),
            "scroll region must be reset without clobbering cursor or leaking SGR: {restored:?}"
        );
        assert!(restored.ends_with(b"\x1b[J\r\n"), "{restored:?}");
        assert!(!screen.drawn());
        assert!(!screen.alternate());

        // Interactive stderr notices start on a fresh cleared line with SGR
        // and autowrap reset; piped stderr emits plain text with no escapes.
        let mut tty = Vec::new();
        write_terminal_notice(
            &mut tty,
            "[cw] connection lost; reconnecting to the same shell",
            true,
        );
        assert_eq!(
            String::from_utf8(tty).unwrap(),
            "\r\n\x1b[0m\x1b[?7h\x1b[2K[cw] connection lost; reconnecting to the same shell\r\n"
        );
        let mut piped = Vec::new();
        write_terminal_notice(
            &mut piped,
            "[cw] connection lost; reconnecting to the same shell",
            false,
        );
        assert_eq!(
            String::from_utf8(piped).unwrap(),
            "[cw] connection lost; reconnecting to the same shell\n"
        );
    }

    #[tokio::test]
    async fn every_attachment_reads_the_same_stdin_handle() {
        // A read left in flight by one attachment must hand its bytes to the
        // next, so both borrow one handle (the keys after a reconnect, #3827).
        async fn handle() -> *const TerminalInput {
            let input = terminal_input().await;
            &*input
        }
        assert_eq!(handle().await, handle().await);
    }

    #[tokio::test]
    async fn terminal_input_hands_over_a_chunk_across_reads_and_cancelled_reads() {
        let (sender, keys) = tokio::sync::mpsc::channel(4);
        let mut input = TerminalInput {
            keys: Some(keys),
            pending: Vec::new(),
        };
        sender.send(Ok(b"hello".to_vec())).await.unwrap();
        let mut buffer = [0_u8; 3];
        assert_eq!(input.read(&mut buffer).await.unwrap(), 3);
        assert_eq!(&buffer, b"hel");
        // A read given up before any key arrives takes nothing with it.
        let mut wide = [0_u8; 8];
        assert_eq!(input.read(&mut wide).await.unwrap(), 2);
        assert_eq!(&wide[..2], b"lo");
        let abandoned =
            tokio::time::timeout(std::time::Duration::from_millis(10), input.read(&mut wide)).await;
        assert!(abandoned.is_err(), "no keys yet");
        sender.send(Ok(b"next".to_vec())).await.unwrap();
        assert_eq!(input.read(&mut wide).await.unwrap(), 4);
        assert_eq!(&wide[..4], b"next");
        drop(sender);
        assert_eq!(input.read(&mut wide).await.unwrap(), 0, "end of input");
    }

    /// Names the child half of the test below.
    #[cfg(unix)]
    const UNREAD_CHILD_ENV: &str = "CW_TERMINAL_INPUT_UNREAD_CHILD";

    /// The child half: borrow the input as an attachment that takes no keys
    /// does, then read stdin directly. A no-op unless started by the test
    /// below.
    #[cfg(unix)]
    #[test]
    fn unread_terminal_input_child_process() {
        if std::env::var_os(UNREAD_CHILD_ENV).is_none() {
            return;
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            drop(terminal_input().await);
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });
        let mut rest = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut rest).unwrap();
        println!("REST {rest:?}");
    }

    #[cfg(unix)]
    #[test]
    fn an_attachment_that_takes_no_keys_leaves_stdin_unread() {
        use std::io::Write as _;
        // As in `while read line; do cw run ...; done < file`: the lines
        // after this command belong to the script.
        let mut child = crate::process::command(std::env::current_exe().unwrap(), &[])
            .args([
                "--exact",
                "terminal_attach::tests::unread_terminal_input_child_process",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(UNREAD_CHILD_ENV, "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"the next line\n").unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert!(stdout.contains(r#"REST "the next line\n""#), "{stdout}");
    }

    /// Names the child half of the test below.
    #[cfg(unix)]
    const INPUT_CHILD_ENV: &str = "CW_TERMINAL_INPUT_CHILD";

    /// The child half: on a real terminal, as `main` runs a command, read
    /// keys, leave a read in flight, and return. A no-op unless started by
    /// the test below.
    #[cfg(unix)]
    #[test]
    fn terminal_input_child_process() {
        if std::env::var_os(INPUT_CHILD_ENV).is_none() {
            return;
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut input = terminal_input().await;
            let mut buffer = [0_u8; 64];
            let read = input.read(&mut buffer).await.unwrap();
            println!("KEYS {:?}", String::from_utf8_lossy(&buffer[..read]));
            // As when the shell ends: its pump stops with a read pending.
            let pending = tokio::time::timeout(
                std::time::Duration::from_millis(100),
                input.read(&mut buffer),
            );
            assert!(pending.await.is_err(), "no keys were typed");
        });
        drop(runtime);
        println!("RETURNED");
    }

    #[cfg(unix)]
    #[test]
    fn a_command_returns_without_another_key_while_a_terminal_read_is_in_flight() {
        use std::io::{Read as _, Write as _};
        use std::time::{Duration, Instant};

        let pty = portable_pty::native_pty_system()
            .openpty(portable_pty::PtySize {
                rows: 24,
                cols: 80,
                pixel_width: 0,
                pixel_height: 0,
            })
            .expect("open a pseudo-terminal");
        let mut command = portable_pty::CommandBuilder::new(std::env::current_exe().unwrap());
        command.args([
            "--exact",
            "terminal_attach::tests::terminal_input_child_process",
            "--nocapture",
            "--test-threads=1",
            "--quiet",
        ]);
        command.cwd(std::env::current_dir().unwrap());
        command.env(INPUT_CHILD_ENV, "1");
        let mut child = pty.slave.spawn_command(command).expect("start the child");
        drop(pty.slave);
        let mut reader = pty.master.try_clone_reader().unwrap();
        let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&output);
        let (drained, output_ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            while let Ok(read @ 1..) = reader.read(&mut buffer) {
                sink.lock().unwrap().extend_from_slice(&buffer[..read]);
            }
            // The read ends once no process holds the terminal's other end:
            // everything the child wrote has been copied.
            let _ = drained.send(());
        });
        let mut writer = pty.master.take_writer().unwrap();
        writer.write_all(b"exit\r").unwrap();
        writer.flush().unwrap();

        // Nothing more is typed: the child must return on its own.
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() > deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let Some(status) = status else {
            child.kill().unwrap();
            let text = String::from_utf8_lossy(&output.lock().unwrap()).into_owned();
            panic!("the child waited for another key after its command ended:\n{text}");
        };
        // The child's exit can be seen before its last lines are read from
        // the terminal: on a loaded host the copy fell behind and the check
        // missed RETURNED (#4694). Read to the end first; 30 s is a hang guard.
        output_ended
            .recv_timeout(Duration::from_secs(30))
            .expect("the terminal output did not end after the child exited");
        let text = String::from_utf8_lossy(&output.lock().unwrap()).into_owned();
        assert!(status.success(), "{status}:\n{text}");
        assert!(text.contains("KEYS \"exit\\n\""), "{text}");
        assert!(text.contains("RETURNED"), "{text}");
    }

    #[test]
    fn stty_size_is_rows_then_columns() {
        assert_eq!(parse_stty_size("24 80\n").unwrap(), (80, 24));
        assert!(parse_stty_size("24").is_err());
        assert!(parse_stty_size("24 80 extra").is_err());
    }

    #[test]
    fn windows_console_rect_computes_inclusive_columns_and_rows() {
        assert_eq!(console_rect_size(0, 0, 119, 29), Some((120, 30)));
        assert_eq!(console_rect_size(5, 10, 84, 33), Some((80, 24)));
        assert_eq!(console_rect_size(10, 0, 5, 20), None);
        assert_eq!(console_rect_size(0, 10, 80, 5), None);
    }
}
