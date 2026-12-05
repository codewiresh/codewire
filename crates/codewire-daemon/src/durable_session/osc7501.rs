//! Bounded, streaming OSC 7501 (Program Status Protocol) parser for durable PTY
//! sessions (#7039).
//!
//! Reads raw PTY output bytes incrementally without screen scraping:
//! - Answers `OSC 7501 ; ? (BEL | ST)` capability probes using the same
//!   terminator as the incoming probe.
//! - Parses `id`, `state` (`idle`, `working`, `blocked`, `done`, `error`,
//!   `clear`), `kind`, `app`, and base64-encoded `title` / `msg` fields.
//! - Rejects or bounds oversized, malformed, and non-UTF-8 payloads without
//!   panicking or allocating unbounded memory.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use codewire_daemon_proto::daemon::v1;
use tokio::sync::watch;

use super::{SessionEngine, SessionError};

const MAX_OSC_BYTES: usize = 4096;
const MAX_TEXT_CHARS: usize = 180;
const MAX_TOKEN_BYTES: usize = 32;
const MAX_RECORDS_PER_SESSION: usize = 16;

const PREFIX: &[u8; 5] = b"7501;";
const PROBE_REPLY_BODY: &[u8] =
    b"\x1b]7501;?:states=idle,working,done,blocked,error:kinds=permission,question,auth";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Terminator {
    Bel,
    St,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParserState {
    Ground,
    Esc,
    OscPrefix(usize),
    OscBody,
    OscBodyEsc,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredRecord {
    state: v1::ProgramStatusState,
    app: String,
    kind: String,
    title: String,
    message: String,
    updated_at_seconds: i64,
    updated_at_nanos: i32,
    seq: u64,
}

#[derive(Debug, Default)]
pub(super) struct FeedResult {
    /// True when the session's active summarized `SessionProgramStatus`
    /// changed (including when cleared).
    pub(super) changed: bool,
    /// Capability replies to write back to the PTY master when the child
    /// emitted `OSC 7501 ; ?`.
    pub(super) probe_replies: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub(super) struct Osc7501State {
    tracker: Mutex<Osc7501Tracker>,
    revision: watch::Sender<u64>,
}

impl Default for Osc7501State {
    fn default() -> Self {
        let (revision, _) = watch::channel(0);
        Self {
            tracker: Mutex::new(Osc7501Tracker::default()),
            revision,
        }
    }
}

impl Osc7501State {
    pub(super) fn feed(&self, data: &[u8]) -> FeedResult {
        let result = self
            .tracker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .feed(data);
        if result.changed {
            self.revision.send_modify(|rev| *rev = rev.wrapping_add(1));
        }
        result
    }

    pub(super) fn clear_all(&self) -> bool {
        let changed = self
            .tracker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear_all();
        if changed {
            self.revision.send_modify(|rev| *rev = rev.wrapping_add(1));
        }
        changed
    }

    pub(super) fn active_status(&self) -> Option<v1::SessionProgramStatus> {
        self.tracker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active_status()
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<u64> {
        self.revision.subscribe()
    }
}

impl SessionEngine {
    /// Monotonic revision bumped whenever this session's summarized OSC 7501
    /// program status changes or clears (#7039).
    pub(crate) fn watch_program_status(
        &self,
        session_id: &str,
    ) -> Result<watch::Receiver<u64>, SessionError> {
        Ok(self.handle(session_id)?.osc7501.subscribe())
    }
}

#[derive(Debug)]
pub(super) struct Osc7501Tracker {
    parser: ParserState,
    buf: Vec<u8>,
    records: HashMap<String, StoredRecord>,
    seq: u64,
    active_snapshot: Option<v1::SessionProgramStatus>,
}

impl Default for Osc7501Tracker {
    fn default() -> Self {
        Self {
            parser: ParserState::Ground,
            buf: Vec::new(),
            records: HashMap::new(),
            seq: 0,
            active_snapshot: None,
        }
    }
}

impl Osc7501Tracker {
    pub(super) fn feed(&mut self, data: &[u8]) -> FeedResult {
        let mut result = FeedResult::default();
        let mut i = 0;
        while i < data.len() {
            if self.parser == ParserState::Ground {
                // Fast path: skip all non-ESC bytes in bulk.
                match data[i..].iter().position(|&byte| byte == 0x1b) {
                    Some(offset) => {
                        i += offset + 1;
                        self.parser = ParserState::Esc;
                    }
                    None => break,
                }
                continue;
            }

            let byte = data[i];
            i += 1;

            match self.parser {
                ParserState::Ground => unreachable!(),
                ParserState::Esc => {
                    if byte == b']' {
                        self.parser = ParserState::OscPrefix(0);
                    } else if byte == 0x1b {
                        self.parser = ParserState::Esc;
                    } else {
                        self.parser = ParserState::Ground;
                    }
                }
                ParserState::OscPrefix(pos) => {
                    if byte == PREFIX[pos] {
                        if pos + 1 == PREFIX.len() {
                            self.buf.clear();
                            self.parser = ParserState::OscBody;
                        } else {
                            self.parser = ParserState::OscPrefix(pos + 1);
                        }
                    } else if byte == 0x1b {
                        self.parser = ParserState::Esc;
                    } else {
                        self.parser = ParserState::Ground;
                    }
                }
                ParserState::OscBody => {
                    if byte == 0x07 {
                        self.finish_sequence(Terminator::Bel, &mut result);
                        self.parser = ParserState::Ground;
                    } else if byte == 0x1b {
                        self.parser = ParserState::OscBodyEsc;
                    } else if self.buf.len() < MAX_OSC_BYTES {
                        self.buf.push(byte);
                    } else {
                        // Oversized or unterminated OSC: drop safely and reset.
                        self.buf.clear();
                        self.parser = ParserState::Ground;
                    }
                }
                ParserState::OscBodyEsc => {
                    if byte == b'\\' {
                        self.finish_sequence(Terminator::St, &mut result);
                        self.parser = ParserState::Ground;
                    } else if byte == b']' {
                        // Previous OSC was abandoned and a new OSC started.
                        self.buf.clear();
                        self.parser = ParserState::OscPrefix(0);
                    } else if byte == 0x1b {
                        self.buf.clear();
                        self.parser = ParserState::Esc;
                    } else {
                        self.buf.clear();
                        self.parser = ParserState::Ground;
                    }
                }
            }
        }
        result
    }

    pub(super) fn clear_all(&mut self) -> bool {
        self.parser = ParserState::Ground;
        self.buf.clear();
        if self.records.is_empty() && self.active_snapshot.is_none() {
            return false;
        }
        self.records.clear();
        self.active_snapshot = None;
        true
    }

    pub(super) fn active_status(&self) -> Option<v1::SessionProgramStatus> {
        self.active_snapshot.clone()
    }

    fn finish_sequence(&mut self, terminator: Terminator, result: &mut FeedResult) {
        let raw = std::mem::take(&mut self.buf);
        let Ok(payload) = std::str::from_utf8(&raw) else {
            return;
        };
        let payload = payload.trim();
        if payload == "?" {
            let mut reply = Vec::with_capacity(PROBE_REPLY_BODY.len() + 2);
            reply.extend_from_slice(PROBE_REPLY_BODY);
            match terminator {
                Terminator::Bel => reply.push(0x07),
                Terminator::St => reply.extend_from_slice(b"\x1b\\"),
            }
            result.probe_replies.push(reply);
            return;
        }

        if self.apply_record(payload) {
            result.changed = true;
        }
    }

    fn apply_record(&mut self, payload: &str) -> bool {
        let mut id: Option<String> = None;
        let mut state_raw: Option<&str> = None;
        let mut app: Option<String> = None;
        let mut kind: Option<String> = None;
        let mut title: Option<String> = None;
        let mut message: Option<String> = None;

        for part in payload.split(':') {
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            match key.trim() {
                "id" => id = sanitize_token(value, true),
                "state" => state_raw = Some(value.trim()),
                "app" => app = sanitize_token(value, true).map(|v| v.to_ascii_lowercase()),
                "kind" => kind = sanitize_token(value, false).map(|v| v.to_ascii_lowercase()),
                "title" => title = decode_b64_text(value),
                "msg" => message = decode_b64_text(value),
                _ => {}
            }
        }

        let Some(state_str) = state_raw else {
            return false;
        };
        let record_id = id.unwrap_or_else(|| "default".to_owned());

        if state_str.eq_ignore_ascii_case("clear") {
            self.records.remove(&record_id);
            return self.recompute_active();
        }

        let Some(state) = parse_state(state_str) else {
            return false;
        };

        let (updated_at_seconds, updated_at_nanos) = now_timestamp();
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;

        let previous = self.records.get(&record_id);
        let stored = StoredRecord {
            state,
            app: app
                .or_else(|| previous.map(|prev| prev.app.clone()))
                .unwrap_or_default(),
            kind: kind.unwrap_or_default(),
            title: title
                .or_else(|| previous.map(|prev| prev.title.clone()))
                .unwrap_or_default(),
            message: message.unwrap_or_default(),
            updated_at_seconds,
            updated_at_nanos,
            seq,
        };

        if !self.records.contains_key(&record_id) && self.records.len() >= MAX_RECORDS_PER_SESSION {
            // Evict the oldest record to keep memory strictly bounded.
            if let Some(oldest_key) = self
                .records
                .iter()
                .min_by_key(|(_, rec)| rec.seq)
                .map(|(k, _)| k.clone())
            {
                self.records.remove(&oldest_key);
            }
        }
        self.records.insert(record_id, stored);
        self.recompute_active()
    }

    fn recompute_active(&mut self) -> bool {
        let next = self
            .records
            .values()
            .max_by_key(|rec| (state_priority(rec.state), rec.seq))
            .map(|rec| v1::SessionProgramStatus {
                state: rec.state as i32,
                app: rec.app.clone(),
                kind: rec.kind.clone(),
                title: rec.title.clone(),
                message: rec.message.clone(),
                updated_at: Some(prost_types::Timestamp {
                    seconds: rec.updated_at_seconds,
                    nanos: rec.updated_at_nanos,
                }),
            });

        let changed = !status_semantically_equal(self.active_snapshot.as_ref(), next.as_ref());
        self.active_snapshot = next;
        changed
    }
}

fn status_semantically_equal(
    left: Option<&v1::SessionProgramStatus>,
    right: Option<&v1::SessionProgramStatus>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.state == b.state
                && a.app == b.app
                && a.kind == b.kind
                && a.title == b.title
                && a.message == b.message
        }
        _ => false,
    }
}

fn parse_state(value: &str) -> Option<v1::ProgramStatusState> {
    match value.to_ascii_lowercase().as_str() {
        "idle" => Some(v1::ProgramStatusState::Idle),
        "working" => Some(v1::ProgramStatusState::Working),
        "blocked" => Some(v1::ProgramStatusState::Blocked),
        "done" => Some(v1::ProgramStatusState::Done),
        "error" => Some(v1::ProgramStatusState::Error),
        _ => None,
    }
}

fn state_priority(state: v1::ProgramStatusState) -> u8 {
    match state {
        v1::ProgramStatusState::Blocked => 5,
        v1::ProgramStatusState::Error => 4,
        v1::ProgramStatusState::Working => 3,
        v1::ProgramStatusState::Done => 2,
        v1::ProgramStatusState::Idle => 1,
        v1::ProgramStatusState::Unspecified => 0,
    }
}

fn sanitize_token(value: &str, allow_slash: bool) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TOKEN_BYTES {
        return None;
    }
    if trimmed.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.')
            || (allow_slash && byte == b'/')
    }) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn decode_b64_text(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Some(String::new());
    }
    let decoded = decode_base64(trimmed)?;
    let text = String::from_utf8(decoded).ok()?;
    let cleaned: String = text
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_TEXT_CHARS)
        .collect();
    Some(cleaned.trim().to_owned())
}

/// Strict RFC 4648 base64 decoder (standard `+/` and URL-safe `-_`, optional `=` padding).
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let unpadded_len = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if unpadded_len > 2 {
        return None;
    }
    let body = &bytes[..bytes.len() - unpadded_len];
    if body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((body.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in body {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn now_timestamp() -> (i64, i32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => (
            i64::try_from(duration.as_secs()).unwrap_or(0),
            i32::try_from(duration.subsec_nanos()).unwrap_or(0),
        ),
        Err(_) => (0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(s: &str) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn answers_capability_probe_matching_terminator() {
        let mut tracker = Osc7501Tracker::default();
        let st = tracker.feed(b"hello \x1b]7501;?\x1b\\ world");
        assert!(!st.changed);
        assert_eq!(st.probe_replies.len(), 1);
        assert!(st.probe_replies[0].starts_with(b"\x1b]7501;?:states="));
        assert!(st.probe_replies[0].ends_with(b"\x1b\\"));

        let bel = tracker.feed(b"\x1b]7501;?\x07");
        assert_eq!(bel.probe_replies.len(), 1);
        assert!(bel.probe_replies[0].ends_with(b"\x07"));
    }

    #[test]
    fn parses_split_chunks_and_all_states() {
        let mut tracker = Osc7501Tracker::default();
        let seq = format!(
            "\x1b]7501;id=agent:state=working:app=Claude:title={}:msg={}\x1b\\",
            b64("Fix sidebar layout"),
            b64("Editing dashboard.css")
        );
        let mut changed = false;
        for byte in seq.as_bytes() {
            if tracker.feed(&[*byte]).changed {
                changed = true;
            }
        }
        assert!(changed);
        let status = tracker.active_status().expect("status present");
        assert_eq!(status.state, v1::ProgramStatusState::Working as i32);
        assert_eq!(status.app, "claude");
        assert_eq!(status.title, "Fix sidebar layout");
        assert_eq!(status.message, "Editing dashboard.css");

        // Updating state preserves app & title when omitted.
        let blocked = format!(
            "\x1b]7501;id=agent:state=blocked:kind=permission:msg={}\x07",
            b64("Approve migration?")
        );
        assert!(tracker.feed(blocked.as_bytes()).changed);
        let status = tracker.active_status().expect("blocked status");
        assert_eq!(status.state, v1::ProgramStatusState::Blocked as i32);
        assert_eq!(status.app, "claude");
        assert_eq!(status.kind, "permission");
        assert_eq!(status.title, "Fix sidebar layout");
        assert_eq!(status.message, "Approve migration?");

        // Clear withdraws the record.
        assert!(
            tracker
                .feed(b"\x1b]7501;id=agent:state=clear\x1b\\")
                .changed
        );
        assert!(tracker.active_status().is_none());
    }

    #[test]
    fn prioritizes_blocked_over_working_and_clears_on_exit() {
        let mut tracker = Osc7501Tracker::default();
        tracker.feed(b"\x1b]7501;id=a:state=working:app=claude\x1b\\");
        tracker.feed(b"\x1b]7501;id=b:state=blocked:kind=question:app=codex\x1b\\");
        assert_eq!(
            tracker.active_status().unwrap().state,
            v1::ProgramStatusState::Blocked as i32
        );
        assert_eq!(tracker.active_status().unwrap().app, "codex");

        // Clearing b falls back to a (working).
        assert!(tracker.feed(b"\x1b]7501;id=b:state=clear\x1b\\").changed);
        assert_eq!(
            tracker.active_status().unwrap().state,
            v1::ProgramStatusState::Working as i32
        );
        assert_eq!(tracker.active_status().unwrap().app, "claude");

        // Process exit wipes everything.
        assert!(tracker.clear_all());
        assert!(tracker.active_status().is_none());
        assert!(!tracker.clear_all());
    }

    #[test]
    fn sanitizes_control_chars_bounds_length_and_recovers_from_oversized_osc() {
        let mut tracker = Osc7501Tracker::default();
        let huge = vec![b'a'; MAX_OSC_BYTES + 256];
        let mut payload = b"\x1b]7501;".to_vec();
        payload.extend_from_slice(&huge);
        payload.extend_from_slice(b"\x1b\\");
        assert!(!tracker.feed(&payload).changed);
        assert!(tracker.active_status().is_none());

        // Subsequent valid sequence still parses cleanly after oversized drop.
        let dirty = format!("line1\x1b[31m\n\t{}", "x".repeat(250));
        let valid = format!("\x1b]7501;state=done:app=claude:msg={}\x1b\\", b64(&dirty));
        assert!(tracker.feed(valid.as_bytes()).changed);
        let status = tracker.active_status().unwrap();
        assert_eq!(status.state, v1::ProgramStatusState::Done as i32);
        assert!(!status.message.chars().any(char::is_control));
        assert!(status.message.chars().count() <= MAX_TEXT_CHARS);
    }

    #[test]
    fn ignores_unknown_states_and_invalid_base64() {
        let mut tracker = Osc7501Tracker::default();
        assert!(
            !tracker
                .feed(b"\x1b]7501;state=bogus:app=claude\x1b\\")
                .changed
        );
        assert!(tracker.active_status().is_none());

        assert!(
            tracker
                .feed(b"\x1b]7501;state=working:app=claude:msg=!!!not-base64!!!\x1b\\")
                .changed
        );
        let status = tracker.active_status().unwrap();
        assert_eq!(status.state, v1::ProgramStatusState::Working as i32);
        assert_eq!(status.message, "");
    }

    #[test]
    fn state_notifies_watchers_on_semantic_change_and_clear_without_cross_session_leakage() {
        let session_a = Osc7501State::default();
        let session_b = Osc7501State::default();
        let mut rx_a = session_a.subscribe();
        let rx_b = session_b.subscribe();

        // Capability probe never bumps the status revision.
        let probe = session_a.feed(b"\x1b]7501;?\x1b\\");
        assert_eq!(probe.probe_replies.len(), 1);
        assert!(!rx_a.has_changed().unwrap());

        // Semantic transition bumps only session_a's revision.
        let working = format!(
            "\x1b]7501;id=agent:state=working:app=claude:title={}:msg={}\x1b\\",
            b64("Walk7039"),
            b64("Running tests")
        );
        assert!(session_a.feed(working.as_bytes()).changed);
        assert!(rx_a.has_changed().unwrap());
        let rev1 = *rx_a.borrow_and_update();
        assert_eq!(rev1, 1);
        assert!(!rx_b.has_changed().unwrap());

        // Identical semantic state does not emit a redundant notification.
        assert!(!session_a.feed(working.as_bytes()).changed);
        assert!(!rx_a.has_changed().unwrap());

        // Blocked transition bumps revision again.
        assert!(
            session_a
                .feed(b"\x1b]7501;id=agent:state=blocked:kind=permission\x1b\\")
                .changed
        );
        assert!(rx_a.has_changed().unwrap());
        let rev2 = *rx_a.borrow_and_update();
        assert_eq!(rev2, 2);

        // Clearing active status bumps revision once; second clear is a no-op.
        assert!(session_a.clear_all());
        assert!(rx_a.has_changed().unwrap());
        assert_eq!(*rx_a.borrow_and_update(), 3);
        assert!(session_a.active_status().is_none());
        assert!(!session_a.clear_all());
        assert!(!rx_a.has_changed().unwrap());
        assert!(!rx_b.has_changed().unwrap());
    }
}
