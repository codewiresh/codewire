//! The interactive widgets on a real pseudo-terminal.
//!
//! Each test starts this test binary again as a child on a new pseudo
//! terminal, running only [`interactive_child_process`], which opens the
//! requested widget on its real stdin and stderr. The parent waits for each
//! frame before it types, so every key arrives while the widget owns the
//! terminal in raw mode. The child compares `stty -g` before and after the
//! widget and prints the outcome.

use std::io::{Read as _, Write as _};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portable_pty::{CommandBuilder, PtySize, native_pty_system};

use super::caps::{Capabilities, OutputMode};
use super::checklist::{Checklist, ChecklistItem, run_checklist};
use super::picker::{Picker, PickerRow, run_picker};

/// Names the widget the child opens: `picker` or `checklist`.
const CHILD_ENV: &str = "CW_OUTPUT_PTY_CHILD";
const CHILD_TEST: &str = "output::pty_tests::interactive_child_process";
const RESULT: &str = "WIDGET-RESULT ";
const DEADLINE: Duration = Duration::from_secs(60);
/// How long a finished child's output may take to reach end of file.
const DRAIN_DEADLINE: Duration = Duration::from_secs(5);
const PICKER_TITLE: &str = "Choose an environment";
const CHECKLIST_TITLE: &str = "Upgrade Codewire";

fn environments() -> Picker {
    let row = |cells: [&str; 3]| {
        PickerRow::new(
            cells.iter().map(|cell| (*cell).to_owned()).collect(),
            cells.join(" "),
        )
    };
    Picker::new(
        PICKER_TITLE,
        ["NAME", "LOCATION", "STATE"].map(str::to_owned).to_vec(),
        vec![
            row(["app", "local", "running"]),
            row(["review", "cloud", "stopped"]),
            row(["scratch", "local", "stopped"]),
        ],
    )
}

fn upgrade() -> Checklist {
    Checklist::new(
        CHECKLIST_TITLE,
        vec![
            ChecklistItem::new("Codewire CLI v0.3.391 → v0.4.0", true),
            ChecklistItem::new("Restart 2 local VMs onto v0.4.0", false)
                .with_detail("ends the work running in them"),
        ],
    )
}

fn stty_state() -> String {
    let output = crate::process::command("stty", &[])
        .arg("-g")
        .stdin(Stdio::inherit())
        .output()
        .expect("run stty -g");
    assert!(output.status.success(), "stty -g failed");
    without_terminal_state_bits(String::from_utf8(output.stdout).unwrap().trim())
}

/// Darwin's `PENDIN`, "retype pending input (state)" in its termios.h.
const DARWIN_PENDIN: u64 = 0x2000_0000;

/// The terminal's settings without the bits the tty driver keeps as state.
/// Leaving raw mode for canonical mode on macOS sets `PENDIN`, which the
/// driver clears at its next read, so a restored terminal's BSD `stty -g`
/// (`gfmt1:…:lflag=<hex>:…`) can differ from the saved one in that bit
/// alone (#3809). Linux's `stty -g` is returned unchanged.
fn without_terminal_state_bits(state: &str) -> String {
    if !state.starts_with("gfmt1:") {
        return state.to_owned();
    }
    state
        .split(':')
        .map(|field| match field.strip_prefix("lflag=") {
            Some(hex) => match u64::from_str_radix(hex, 16) {
                Ok(flags) => format!("lflag={:x}", flags & !DARWIN_PENDIN),
                Err(_) => field.to_owned(),
            },
            None => field.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(":")
}

#[test]
fn a_restored_macos_terminal_compares_equal_without_its_pending_input_state() {
    // As observed on macOS after `stty raw -echo` and `stty <saved>` (#3809).
    let saved = "gfmt1:cflag=4b00:iflag=2b02:lflag=5cb:oflag=3:discard=f:dsusp=19:eof=4:eol=ff:\
        eol2=ff:erase=7f:intr=3:kill=15:lnext=16:min=1:quit=1c:reprint=12:start=11:status=14:\
        stop=13:susp=1a:time=0:werase=17:ispeed=9600:ospeed=9600";
    let restored = saved.replace("lflag=5cb", "lflag=200005cb");
    assert_eq!(
        without_terminal_state_bits(&restored),
        without_terminal_state_bits(saved)
    );
    // Any other difference still shows: echo left off (ECHO, 0x8) is not restored.
    let unrestored = saved.replace("lflag=5cb", "lflag=5c3");
    assert_ne!(
        without_terminal_state_bits(&unrestored),
        without_terminal_state_bits(saved)
    );
    // Linux's format is compared exactly.
    let linux = "500:5:bf:8a3b:3:1c:7f:15:4:0:1:0:11:13:1a:0:12:f:17:16:0:0:0";
    assert_eq!(without_terminal_state_bits(linux), linux);
}

/// The child half. A no-op unless started by a test below.
#[test]
fn interactive_child_process() {
    let Some(widget) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    // Help and hyperlink probes need no terminal state, and may run in a pipe.
    if widget == "help" {
        crate::cli_command().print_help().unwrap();
        return;
    }
    if widget == "hyperlink" {
        let style = Capabilities::from_process(OutputMode::Text).stdout_style();
        println!(
            "{}",
            style.hyperlink("https://codewire.sh/device?user_code=ABCD-1234")
        );
        return;
    }
    let before = stty_state();
    let caps = Capabilities::from_process(OutputMode::Text);
    let outcome = match widget.to_str() {
        Some("picker") => format!("{:?}", run_picker(environments(), &caps)),
        Some("checklist") => format!("{:?}", run_checklist(upgrade(), &caps)),
        other => panic!("unknown widget {other:?}"),
    };
    let after = stty_state();
    println!("{RESULT}{outcome} restored={}", before == after);
}

struct Session {
    title: &'static str,
    output: Arc<Mutex<Vec<u8>>>,
    /// Set once the reader has seen end of file: every byte the child wrote
    /// is in `output`.
    drained: Arc<AtomicBool>,
    writer: Box<dyn std::io::Write + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    _master: Box<dyn portable_pty::MasterPty + Send>,
}

impl Session {
    fn start(widget: &str, title: &'static str) -> Self {
        let pty = native_pty_system()
            .openpty(PtySize {
                rows: 24,
                cols: 100,
                pixel_width: 0,
                pixel_height: 0,
            })
            .expect("open a pseudo-terminal");
        let mut command = CommandBuilder::new(std::env::current_exe().unwrap());
        command.args([
            "--exact",
            CHILD_TEST,
            "--nocapture",
            "--test-threads=1",
            "--quiet",
        ]);
        command.cwd(std::env::current_dir().unwrap());
        command.env(CHILD_ENV, widget);
        command.env("TERM", "xterm-256color");
        command.env("NO_COLOR", "1");
        command.env("LC_ALL", "C.UTF-8");
        command.env_remove("CODEWIRE_REDUCED_MOTION");
        let child = pty.slave.spawn_command(command).expect("start the child");
        drop(pty.slave);
        let mut reader = pty.master.try_clone_reader().unwrap();
        let writer = pty.master.take_writer().unwrap();
        let output = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&output);
        let drained = Arc::new(AtomicBool::new(false));
        let eof = Arc::clone(&drained);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(read @ 1..) = reader.read(&mut buf) {
                sink.lock().unwrap().extend_from_slice(&buf[..read]);
            }
            eof.store(true, Ordering::Release);
        });
        Self {
            title,
            output,
            drained,
            writer,
            child,
            _master: pty.master,
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
    }

    /// Waits until `pattern` has appeared at least `count` times.
    fn wait_for(&mut self, pattern: &str, count: usize) {
        self.wait_until(&format!("{pattern:?} x{count}"), |text| {
            text.matches(pattern).count() >= count
        });
    }

    /// Waits until the most recent frame contains `pattern`. Each frame
    /// redraws every line from the title, so the last one shows the current
    /// state.
    fn wait_frame(&mut self, pattern: &str) {
        let title = self.title;
        self.wait_until(&format!("a frame with {pattern:?}"), |text| {
            text.rsplit_once(title)
                .is_some_and(|(_, frame)| frame.contains(pattern))
        });
    }

    fn wait_until(&mut self, what: &str, done: impl Fn(&str) -> bool) {
        let started = Instant::now();
        while !done(&self.text()) {
            if let Ok(Some(status)) = self.child.try_wait() {
                // The child may write its last bytes and exit between the
                // check above and this one; read to end of file before
                // deciding it exited early.
                self.wait_drained();
                if done(&self.text()) {
                    return;
                }
                panic!("child exited ({status:?}) before {what}: {:?}", self.text());
            }
            if started.elapsed() > DEADLINE {
                let _ = self.child.kill();
                panic!("timed out waiting for {what}: {:?}", self.text());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Waits, bounded, for the reader to reach end of file after the child
    /// exited.
    fn wait_drained(&self) {
        let started = Instant::now();
        while !self.drained.load(Ordering::Acquire) && started.elapsed() < DRAIN_DEADLINE {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).unwrap();
        self.writer.flush().unwrap();
    }

    /// Waits for the child's result line and its successful exit.
    fn finish(mut self) -> (String, String) {
        self.wait_for(RESULT, 1);
        let started = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > DEADLINE {
                let _ = self.child.kill();
                panic!("child did not exit: {:?}", self.text());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let text = self.text();
        assert!(status.success(), "child failed ({status:?}): {text:?}");
        let result = text
            .split_once(RESULT)
            .map(|(_, rest)| rest.lines().next().unwrap_or("").trim().to_owned())
            .unwrap();
        (result, text)
    }
}

/// The widget drew, then erased its lines and showed the cursor again
/// before the child printed its result.
fn assert_erased(text: &str, title: &str) {
    let last_frame = text.rfind(title).expect("a frame");
    let restore = text.rfind("\x1b[J\x1b[?25h\x1b[?7h").expect("a restore");
    let result = text.find(RESULT).unwrap();
    assert!(last_frame < restore && restore < result, "{text:?}");
    assert!(text.contains("\x1b[?25l"), "the cursor was hidden");
}

fn picker() -> Session {
    let mut session = Session::start("picker", PICKER_TITLE);
    session.wait_frame("Filter: type to search");
    session
}

fn checklist() -> Session {
    let mut session = Session::start("checklist", CHECKLIST_TITLE);
    session.wait_frame("› [x] Codewire CLI");
    session
}

#[test]
fn picker_filter_arrows_and_enter_select_the_original_row() {
    let mut session = picker();
    session.send(b"stopped");
    session.wait_frame("Filter: stopped");
    session.send(b"\x1b[B");
    session.wait_frame("› scratch");
    session.send(b"\x1bOA");
    session.wait_frame("› review");
    session.send(b"\x1b[B");
    session.wait_frame("› scratch");
    session.send(b"\r");
    let (result, text) = session.finish();
    assert_eq!(result, "Ok(Chosen(2)) restored=true", "{text:?}");
    assert_erased(&text, PICKER_TITLE);
}

#[test]
fn picker_escape_cancels_and_restores_the_terminal() {
    let mut session = picker();
    session.send(b"rev");
    session.wait_frame("Filter: rev");
    session.send(b"\x1b");
    let (result, text) = session.finish();
    assert_eq!(result, "Ok(Canceled) restored=true", "{text:?}");
    assert_erased(&text, PICKER_TITLE);
}

#[test]
fn picker_ctrl_c_cancels_without_a_signal_and_restores_the_terminal() {
    let mut session = picker();
    session.send(b"\x03");
    let (result, text) = session.finish();
    assert_eq!(result, "Ok(Canceled) restored=true", "{text:?}");
    assert_erased(&text, PICKER_TITLE);
}

#[test]
fn checklist_toggles_and_applies_the_checked_items() {
    let mut session = checklist();
    session.send(b"\x1b[B");
    session.wait_frame("› [ ] Restart");
    session.send(b" ");
    session.wait_frame("› [x] Restart");
    session.send(b"\x1bOA");
    session.wait_frame("› [x] Codewire CLI");
    session.send(b" ");
    session.wait_frame("› [ ] Codewire CLI");
    session.send(b"\r");
    let (result, text) = session.finish();
    assert_eq!(result, "Ok(Applied([1])) restored=true", "{text:?}");
    assert_erased(&text, CHECKLIST_TITLE);
}

#[test]
fn checklist_escape_cancels_after_a_toggle() {
    let mut session = checklist();
    session.send(b" ");
    session.wait_frame("› [ ] Codewire CLI");
    session.send(b"\x1b");
    let (result, text) = session.finish();
    assert_eq!(result, "Ok(Canceled) restored=true", "{text:?}");
    assert_erased(&text, CHECKLIST_TITLE);
}

#[test]
fn checklist_ctrl_c_cancels_and_restores_the_terminal() {
    let mut session = checklist();
    session.send(b"\x03");
    let (result, text) = session.finish();
    assert_eq!(result, "Ok(Canceled) restored=true", "{text:?}");
    assert_erased(&text, CHECKLIST_TITLE);
}

/// Runs a stateless child probe (`help` or `hyperlink`) on a pseudo-terminal
/// or into a pipe, with `env` added to a clean environment (#4578, #6926).
fn probe_output(widget: &str, env: &[(&str, &str)], terminal: bool) -> String {
    const CLEARED: [&str; 6] = [
        "NO_COLOR",
        "CLICOLOR",
        "CLICOLOR_FORCE",
        "TERM",
        "TMUX",
        "CI",
    ];
    let args = [
        "--exact",
        CHILD_TEST,
        "--nocapture",
        "--test-threads=1",
        "--quiet",
        "--color=never",
    ];
    let exe = std::env::current_exe().unwrap();
    if !terminal {
        let mut command = crate::process::command(exe, &[]);
        command
            .args(args)
            .env(CHILD_ENV, widget)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for name in CLEARED {
            command.env_remove(name);
        }
        command.env("TERM", "xterm-256color");
        command.envs(env.iter().copied());
        let out = command.output().unwrap();
        assert!(out.status.success(), "{out:?}");
        return String::from_utf8_lossy(&out.stdout).into_owned();
    }
    let pty = native_pty_system()
        .openpty(PtySize {
            rows: 40,
            cols: 120,
            pixel_width: 0,
            pixel_height: 0,
        })
        .expect("open a pseudo-terminal");
    let mut command = CommandBuilder::new(exe);
    command.args(args);
    command.cwd(std::env::current_dir().unwrap());
    command.env(CHILD_ENV, widget);
    for name in CLEARED {
        command.env_remove(name);
    }
    command.env("TERM", "xterm-256color");
    command.env("LC_ALL", "C.UTF-8");
    for (name, value) in env {
        command.env(name, value);
    }
    let mut child = pty.slave.spawn_command(command).expect("start the child");
    drop(pty.slave);
    let mut reader = pty.master.try_clone_reader().unwrap();
    // The read ends when the child's side of the terminal closes.
    let reading = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        // EIO once the child has gone is the end of its output.
        let _ = reader.read_to_end(&mut bytes);
        bytes
    });
    let status = child.wait().unwrap();
    let text = String::from_utf8_lossy(&reading.join().unwrap()).into_owned();
    assert!(status.success(), "{status}:\n{text}");
    text
}

fn help_output(env: &[(&str, &str)], terminal: bool) -> String {
    probe_output("help", env, terminal)
}

/// Help is coloured on a real terminal, and has no escape at all in a pipe
/// or wherever colour is off, whatever CLICOLOR or CI say (#4578).
#[test]
fn help_is_coloured_at_a_terminal_and_plain_in_a_pipe_or_with_colour_off() {
    const ESC: char = '\x1b';
    let at_terminal = help_output(&[], true);
    assert!(at_terminal.contains(ESC), "a terminal:\n{at_terminal:?}");
    for (case, env, terminal) in [
        ("a pipe", &[][..], false),
        (
            "a pipe with CLICOLOR_FORCE",
            &[("CLICOLOR_FORCE", "1")],
            false,
        ),
        ("NO_COLOR at a terminal", &[("NO_COLOR", "1")], true),
        (
            "TERM=dumb with CLICOLOR",
            &[("TERM", "dumb"), ("CLICOLOR", "1")],
            true,
        ),
        ("TERM=dumb in CI", &[("TERM", "dumb"), ("CI", "1")], true),
    ] {
        let text = help_output(env, terminal);
        assert!(text.contains("Get started:"), "{case}: no help:\n{text:?}");
        assert!(!text.contains(ESC), "{case}:\n{text:?}");
    }
}

/// OSC 8 hyperlinks are emitted on a capable TTY (including Ghostty and tmux)
/// and stay plain unwrapped URLs with zero escapes when piped, under
/// `NO_COLOR=1`, or with `TERM=dumb` (#6926).
#[test]
fn hyperlinks_emit_osc8_on_capable_tty_and_stay_plain_otherwise() {
    const URL: &str = "https://codewire.sh/device?user_code=ABCD-1234";
    let id = super::style::hyperlink_id(URL);
    let expected_osc8 = format!("\x1b]8;id={id};{URL}\x1b\\\x1b[36;4m{URL}\x1b[0m\x1b]8;;\x1b\\");

    for (case, env) in [
        ("bare Ghostty", &[("TERM", "xterm-ghostty")][..]),
        (
            "Ghostty inside tmux",
            &[
                ("TERM", "tmux-256color"),
                ("TMUX", "/tmp/tmux-1000/default,123,0"),
            ],
        ),
    ] {
        let text = probe_output("hyperlink", env, true);
        assert!(
            text.contains(&expected_osc8),
            "{case}: expected OSC 8 link:\n{text:?}"
        );
        assert!(
            !text.contains("\x1bPtmux;"),
            "{case}: must not use tmux DCS passthrough:\n{text:?}"
        );
    }

    for (case, env, terminal) in [
        ("piped stdout", &[][..], false),
        ("NO_COLOR=1 on PTY", &[("NO_COLOR", "1")], true),
        (
            "NO_COLOR=1 in tmux PTY",
            &[
                ("TERM", "tmux-256color"),
                ("TMUX", "/tmp/tmux-1000/default,123,0"),
                ("NO_COLOR", "1"),
            ],
            true,
        ),
        ("TERM=dumb on PTY", &[("TERM", "dumb")], true),
    ] {
        let text = probe_output("hyperlink", env, terminal);
        assert!(text.contains(URL), "{case}: missing plain URL:\n{text:?}");
        assert!(
            !text.contains('\x1b'),
            "{case}: unexpected escape sequences:\n{text:?}"
        );
    }
}
