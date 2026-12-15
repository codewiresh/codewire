//! Human-mode output filter for `cw logs` and `cw logs --follow`: strips ANSI
//! escape sequences, renders managed-agent `\x1eCW_AGENT_V1 {...}` events, and
//! suppresses redundant driver `says:` preview lines and legacy trailing reply
//! echoes once `CW_AGENT_V1` stream events are active (#7885).
//!
//! `--raw` bypasses this filter completely so raw output stays byte-exact.

const AGENT_STREAM_EVENT_PREFIX: &[u8] = b"\x1eCW_AGENT_V1 ";
const DRIVER_LOG_PREFIX: &[u8] = b"cw agent driver: ";
const DRIVER_SAYS_PREFIX: &[u8] = b"cw agent driver: says: ";
const DRIVER_MESSAGE_PREFIX: &[u8] = b"cw agent driver: message ";
const MAX_AGENT_EVENT_LINE_BYTES: usize = 64 * 1024;
const MAX_TRACKED_TURN_DELTA_BYTES: usize = 64 * 1024;

#[derive(Default)]
pub(super) struct LogsAnsiFilter {
    escape: bool,
    csi: bool,
}

impl LogsAnsiFilter {
    fn push_byte(&mut self, byte: u8, output: &mut Vec<u8>) {
        if self.csi {
            if (0x40..=0x7e).contains(&byte) {
                self.csi = false;
            }
        } else if self.escape {
            self.escape = false;
            self.csi = byte == b'[';
        } else if byte == 0x1b {
            self.escape = true;
        } else {
            output.push(byte);
        }
    }
}

/// Captures a candidate driver log line (`cw agent driver: ...`) or legacy
/// trailing reply echo right after `cw agent driver: message <id> completed`,
/// flushing immediately if incoming bytes diverge so normal interactive output
/// has no line-buffering delay.
enum LineProbe {
    None,
    DriverLine(Vec<u8>),
    TrailingReply { expected: Vec<u8>, matched: Vec<u8> },
}

pub(crate) struct LogsOutputFilter {
    ansi: LogsAnsiFilter,
    pending_event: Vec<u8>,
    probe: LineProbe,
    at_line_start: bool,
    in_delta: bool,
    seen_v1_stream: bool,
    turn_delta: Vec<u8>,
    pending_trailing_reply: Option<Vec<u8>>,
    capturing_post_complete: bool,
    post_complete_plain: Vec<u8>,
}

impl Default for LogsOutputFilter {
    fn default() -> Self {
        Self {
            ansi: LogsAnsiFilter::default(),
            pending_event: Vec::new(),
            probe: LineProbe::None,
            at_line_start: true,
            in_delta: false,
            seen_v1_stream: false,
            turn_delta: Vec::new(),
            pending_trailing_reply: None,
            capturing_post_complete: false,
            post_complete_plain: Vec::new(),
        }
    }
}

impl LogsOutputFilter {
    pub(crate) fn process(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &byte in data {
            if !self.pending_event.is_empty() {
                self.push_event_byte(byte, &mut out);
            } else if byte == AGENT_STREAM_EVENT_PREFIX[0] {
                self.handle_sentinel_start(&mut out);
            } else {
                self.push_normal_byte(byte, &mut out);
            }
        }
        out
    }

    pub(crate) fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.pending_event.is_empty() {
            let buffered = std::mem::take(&mut self.pending_event);
            if buffered.starts_with(AGENT_STREAM_EVENT_PREFIX) {
                self.render_event(&buffered, &mut out);
            } else {
                self.flush_plain_bytes(&buffered, &mut out);
            }
        }
        self.flush_probe_on_eof(&mut out);
        if self.in_delta {
            out.push(b'\n');
            self.in_delta = false;
        }
        out
    }

    fn push_event_byte(&mut self, byte: u8, out: &mut Vec<u8>) {
        self.pending_event.push(byte);
        if self.pending_event.len() <= AGENT_STREAM_EVENT_PREFIX.len() {
            if !AGENT_STREAM_EVENT_PREFIX.starts_with(&self.pending_event) {
                let buffered = std::mem::take(&mut self.pending_event);
                self.flush_plain_bytes(&buffered, out);
            }
        } else if byte == b'\n' || self.pending_event.len() >= MAX_AGENT_EVENT_LINE_BYTES {
            let buffered = std::mem::take(&mut self.pending_event);
            self.render_event(&buffered, out);
            self.at_line_start = byte == b'\n';
        }
    }

    fn handle_sentinel_start(&mut self, out: &mut Vec<u8>) {
        // Stdout (`\x1eCW_AGENT_V1 ...`) and stderr can interleave mid-line in
        // the merged session stream. Drop an interrupted `says:` preview line
        // when v1 events are active; flush any other partial line first.
        match std::mem::replace(&mut self.probe, LineProbe::None) {
            LineProbe::None => {
                if !self.at_line_start {
                    out.push(b'\n');
                }
            }
            LineProbe::DriverLine(buf) => {
                if !(self.seen_v1_stream && buf.starts_with(DRIVER_SAYS_PREFIX)) {
                    self.flush_plain_bytes(&buf, out);
                    if !self.at_line_start {
                        out.push(b'\n');
                    }
                }
            }
            LineProbe::TrailingReply { matched, .. } => {
                self.flush_plain_bytes(&matched, out);
                if !self.at_line_start {
                    out.push(b'\n');
                }
            }
        }
        self.pending_event.push(AGENT_STREAM_EVENT_PREFIX[0]);
        self.at_line_start = false;
        if self.capturing_post_complete {
            self.capturing_post_complete = false;
            self.post_complete_plain = normalize_crlf(&self.post_complete_plain);
        }
    }

    fn push_normal_byte(&mut self, byte: u8, out: &mut Vec<u8>) {
        // Handle an active line probe first.
        match std::mem::replace(&mut self.probe, LineProbe::None) {
            LineProbe::DriverLine(mut buf) => {
                buf.push(byte);
                if buf.len() <= DRIVER_LOG_PREFIX.len() {
                    if DRIVER_LOG_PREFIX.starts_with(&buf) {
                        self.probe = LineProbe::DriverLine(buf);
                        return;
                    }
                    self.flush_plain_bytes(&buf, out);
                    return;
                }
                if byte == b'\n' || buf.len() >= MAX_AGENT_EVENT_LINE_BYTES {
                    self.finish_driver_line(&buf, out);
                } else {
                    self.probe = LineProbe::DriverLine(buf);
                }
                return;
            }
            LineProbe::TrailingReply {
                expected,
                mut matched,
            } => {
                matched.push(byte);
                if trailing_reply_exact_match(&matched, &expected) {
                    // Suppressed duplicate trailing echo of the rendered turn delta.
                    self.at_line_start = true;
                    return;
                }
                if trailing_reply_prefix_match(&matched, &expected) {
                    self.probe = LineProbe::TrailingReply { expected, matched };
                    return;
                }
                // Diverged from the trailing reply: flush buffered bytes untouched.
                self.flush_plain_bytes(&matched, out);
                return;
            }
            LineProbe::None => {}
        }

        // At the start of a line, check whether we should arm a probe.
        if self.at_line_start {
            if let Some(expected) = self.pending_trailing_reply.take() {
                let candidate = vec![byte];
                if trailing_reply_exact_match(&candidate, &expected) {
                    self.at_line_start = true;
                    return;
                }
                if trailing_reply_prefix_match(&candidate, &expected) {
                    self.probe = LineProbe::TrailingReply {
                        expected,
                        matched: candidate,
                    };
                    return;
                }
                // Next line was not the legacy reply echo; keep checking driver line below.
            }
            if byte == DRIVER_LOG_PREFIX[0] {
                self.probe = LineProbe::DriverLine(vec![byte]);
                self.at_line_start = false;
                return;
            }
        }

        if self.in_delta && self.at_line_start && byte != b'\n' && byte != b'\r' {
            out.push(b'\n');
            self.in_delta = false;
        }
        let start = out.len();
        self.ansi.push_byte(byte, out);
        self.record_post_complete(&out[start..]);
        self.at_line_start = byte == b'\n';
    }

    fn finish_driver_line(&mut self, line: &[u8], out: &mut Vec<u8>) {
        if self.seen_v1_stream && line.starts_with(DRIVER_SAYS_PREFIX) {
            self.at_line_start = line.ends_with(b"\n");
            return;
        }
        self.capturing_post_complete = false;
        self.post_complete_plain.clear();
        self.flush_plain_bytes(line, out);
        if is_terminal_driver_message_line(line) {
            if self.seen_v1_stream && !self.turn_delta.is_empty() {
                let trimmed = normalize_crlf(trim_trailing_newlines(&self.turn_delta));
                if !trimmed.is_empty() {
                    self.pending_trailing_reply = Some(trimmed);
                }
                self.turn_delta.clear();
            } else if self.turn_delta.is_empty() {
                self.capturing_post_complete = true;
                self.post_complete_plain.clear();
            }
        }
    }

    fn flush_probe_on_eof(&mut self, out: &mut Vec<u8>) {
        match std::mem::replace(&mut self.probe, LineProbe::None) {
            LineProbe::None => {}
            LineProbe::DriverLine(buf) => {
                if !(self.seen_v1_stream && buf.starts_with(DRIVER_SAYS_PREFIX)) {
                    self.flush_plain_bytes(&buf, out);
                }
            }
            LineProbe::TrailingReply { expected, matched } => {
                if normalize_crlf(trim_trailing_newlines(&matched)) != expected {
                    self.flush_plain_bytes(&matched, out);
                }
            }
        }
    }

    fn flush_plain_bytes(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        if self.in_delta && !bytes.is_empty() && bytes[0] != b'\n' && bytes[0] != b'\r' {
            out.push(b'\n');
            self.in_delta = false;
        }
        let start = out.len();
        for &byte in bytes {
            self.ansi.push_byte(byte, out);
            self.at_line_start = byte == b'\n';
        }
        self.record_post_complete(&out[start..]);
    }

    fn record_post_complete(&mut self, bytes: &[u8]) {
        if !self.capturing_post_complete || bytes.is_empty() {
            return;
        }
        let remaining = MAX_TRACKED_TURN_DELTA_BYTES.saturating_sub(self.post_complete_plain.len());
        if remaining > 0 {
            let take = bytes.len().min(remaining);
            self.post_complete_plain.extend_from_slice(&bytes[..take]);
        }
    }

    fn render_event(&mut self, line: &[u8], out: &mut Vec<u8>) {
        let Some(rest) = line.strip_prefix(AGENT_STREAM_EVENT_PREFIX) else {
            return;
        };
        let trimmed = rest.trim_ascii_end();
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(trimmed) else {
            return;
        };
        self.seen_v1_stream = true;
        match payload.get("t").and_then(serde_json::Value::as_str) {
            Some("turn_start") => {
                self.turn_delta.clear();
                self.pending_trailing_reply = None;
            }
            Some("delta") => {
                if let Some(text) = payload.get("text").and_then(serde_json::Value::as_str)
                    && !text.is_empty()
                {
                    if !self.post_complete_plain.is_empty() {
                        let norm = normalize_crlf(text.as_bytes());
                        if self.post_complete_plain.starts_with(&norm) {
                            self.post_complete_plain.drain(..norm.len());
                            return;
                        }
                        self.post_complete_plain.clear();
                    }
                    out.extend_from_slice(text.as_bytes());
                    self.in_delta = !text.ends_with('\n');
                    let remaining =
                        MAX_TRACKED_TURN_DELTA_BYTES.saturating_sub(self.turn_delta.len());
                    if remaining > 0 {
                        let take = text.len().min(remaining);
                        self.turn_delta.extend_from_slice(&text.as_bytes()[..take]);
                    }
                }
            }
            Some("tool_start") => {
                let label = payload
                    .get("label")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let kind = payload
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(display) = label.or(kind) {
                    if self.in_delta {
                        out.push(b'\n');
                        self.in_delta = false;
                    }
                    out.extend_from_slice(format!("[tool] {display}\n").as_bytes());
                }
            }
            Some("tool_end") => {
                let ok = payload
                    .get("ok")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                if !ok {
                    let label = payload
                        .get("label")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let summary = payload
                        .get("summary")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if self.in_delta {
                        out.push(b'\n');
                        self.in_delta = false;
                    }
                    match (label, summary) {
                        (Some(label), Some(summary)) => {
                            out.extend_from_slice(
                                format!("[tool error] {label}: {summary}\n").as_bytes(),
                            );
                        }
                        (Some(detail), None) | (None, Some(detail)) => {
                            out.extend_from_slice(format!("[tool error] {detail}\n").as_bytes());
                        }
                        (None, None) => {
                            out.extend_from_slice(b"[tool error]\n");
                        }
                    }
                }
            }
            Some("turn_end") => {
                self.capturing_post_complete = false;
                self.post_complete_plain.clear();
                let error = payload
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(error) = error {
                    if self.in_delta {
                        out.push(b'\n');
                        self.in_delta = false;
                    }
                    out.extend_from_slice(format!("[turn error] {error}\n").as_bytes());
                } else if self.in_delta {
                    out.push(b'\n');
                    self.in_delta = false;
                }
            }
            _ => {}
        }
    }
}

fn trim_trailing_newlines(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &bytes[..end]
}

fn normalize_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'\r' && bytes.get(idx + 1) == Some(&b'\n') {
            idx += 1;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    out
}

fn trailing_reply_exact_match(matched: &[u8], expected: &[u8]) -> bool {
    matched.ends_with(b"\n") && normalize_crlf(trim_trailing_newlines(matched)) == expected
}

fn trailing_reply_prefix_match(matched: &[u8], expected: &[u8]) -> bool {
    if matched.last() == Some(&b'\r') {
        let norm = normalize_crlf(&matched[..matched.len() - 1]);
        return norm == expected
            || (norm.len() < expected.len()
                && expected.starts_with(&norm)
                && expected[norm.len()] == b'\n');
    }
    let norm = normalize_crlf(matched);
    expected.starts_with(&norm)
}

fn is_terminal_driver_message_line(line: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(trim_trailing_newlines(line)) else {
        return false;
    };
    let Some(rest) = text.strip_prefix(
        std::str::from_utf8(DRIVER_MESSAGE_PREFIX).unwrap_or("cw agent driver: message "),
    ) else {
        return false;
    };
    let mut parts = rest.split_whitespace();
    let (Some(_id), Some(state), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    matches!(state, "completed" | "error" | "interrupted")
}
