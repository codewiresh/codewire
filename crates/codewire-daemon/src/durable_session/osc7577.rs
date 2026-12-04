//! Bounded, streaming OSC 7577 (Program Resume Protocol) receiver and verifier
//! for durable PTY sessions (#7039).
//!
//! Security model:
//! - Every PTY launch receives a fresh cryptographic per-PTY `OSC7577_TOKEN`
//!   injected ONLY into the child PTY environment (never logged, never written
//!   to disk, never returned over RPC, zeroized on drop).
//! - Incoming `ESC ] 7577 ; ... (BEL | ST)` sequences are authenticated with
//!   constant-time HMAC-SHA256 over the canonical fields (`v`, `pid`, `time`,
//!   `argv`, `cwd` or `state=clear`), checked for timestamp freshness and PID
//!   plausibility, and checked against a strict executable + flag allowlist
//!   before persisting a sanitized `PersistedResumeSpec`.
//! - Persisted resume specs are re-validated against the allowlist and allowed
//!   working-directory roots before execution on session restart.

use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_OSC_BYTES: usize = 4096;
const MAX_ARGV_ITEMS: usize = 16;
const MAX_ARG_BYTES: usize = 256;
const MAX_CWD_BYTES: usize = 512;
const MAX_CLOCK_SKEW_SECS: i64 = 300;
const PREFIX: &[u8; 5] = b"7577;";

/// Per-PTY authentication token for OSC 7577. Zeroized on drop and redacted in
/// Debug output so it never enters logs, errors, or RPC payloads.
pub(super) struct PtyToken(Zeroizing<String>);

impl PtyToken {
    /// Generates 256 bits of random hex entropy using OS CSPRNG-backed UUID v4.
    pub(super) fn generate() -> Self {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut hex = String::with_capacity(64);
        for byte in a.as_bytes().iter().chain(b.as_bytes().iter()) {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        Self(Zeroizing::new(hex))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PtyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PtyToken(<redacted>)")
    }
}

/// Verified, sanitized resume specification persisted across Sandbox Stop+Start
/// and daemon restarts. Never stores `OSC7577_TOKEN`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PersistedResumeSpec {
    pub(super) argv: Vec<String>,
    pub(super) cwd: String,
    pub(super) recorded_at_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Osc7577Update {
    Registered(PersistedResumeSpec),
    Cleared,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ParserState {
    #[default]
    Ground,
    Esc,
    OscPrefix(usize),
    OscBody,
    OscBodyEsc,
}

#[derive(Debug, Default)]
pub(super) struct Osc7577Tracker {
    parser: ParserState,
    buf: Vec<u8>,
    token: Option<PtyToken>,
    root_pid: Option<u32>,
    allowed_roots: Vec<PathBuf>,
}

impl Osc7577Tracker {
    pub(super) fn arm(
        &mut self,
        token: PtyToken,
        root_pid: Option<u32>,
        allowed_roots: Vec<PathBuf>,
    ) {
        self.parser = ParserState::Ground;
        self.buf.clear();
        self.token = Some(token);
        self.root_pid = root_pid;
        self.allowed_roots = allowed_roots;
    }

    pub(super) fn disarm(&mut self) {
        self.parser = ParserState::Ground;
        self.buf.clear();
        self.token = None;
        self.root_pid = None;
    }

    pub(super) fn feed(&mut self, data: &[u8]) -> Option<Osc7577Update> {
        self.token.as_ref()?;
        let mut last_update = None;
        let mut i = 0;
        while i < data.len() {
            if self.parser == ParserState::Ground {
                match data[i..].iter().position(|&b| b == 0x1b) {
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
                        if let Some(update) = self.finish_sequence() {
                            last_update = Some(update);
                        }
                        self.parser = ParserState::Ground;
                    } else if byte == 0x1b {
                        self.parser = ParserState::OscBodyEsc;
                    } else if self.buf.len() < MAX_OSC_BYTES {
                        self.buf.push(byte);
                    } else {
                        self.buf.clear();
                        self.parser = ParserState::Ground;
                    }
                }
                ParserState::OscBodyEsc => {
                    if byte == b'\\' {
                        if let Some(update) = self.finish_sequence() {
                            last_update = Some(update);
                        }
                        self.parser = ParserState::Ground;
                    } else if byte == b']' {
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
        last_update
    }

    fn finish_sequence(&mut self) -> Option<Osc7577Update> {
        let raw = std::mem::take(&mut self.buf);
        let token = self.token.as_ref()?;
        let payload = std::str::from_utf8(&raw).ok()?.trim();
        let now = now_unix_seconds();
        verify_sequence(
            payload,
            token.as_str(),
            self.root_pid,
            &self.allowed_roots,
            now,
        )
    }
}

/// Computes HMAC-SHA256 (`RFC 2104`) without adding crate dependencies.
pub(super) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn decode_hex_32(input: &str) -> Option<[u8; 32]> {
    let bytes = input.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn verify_sequence(
    payload: &str,
    token: &str,
    root_pid: Option<u32>,
    allowed_roots: &[PathBuf],
    now_secs: i64,
) -> Option<Osc7577Update> {
    let mut version: Option<&str> = None;
    let mut pid_str: Option<&str> = None;
    let mut time_str: Option<&str> = None;
    let mut state_str: Option<&str> = None;
    let mut argv_b64: Option<&str> = None;
    let mut cwd_b64: Option<&str> = None;
    let mut mac_hex: Option<&str> = None;

    for part in payload.split(':') {
        let (key, value) = part.split_once('=')?;
        match key.trim() {
            "v" => version = Some(value.trim()),
            "pid" => pid_str = Some(value.trim()),
            "time" => time_str = Some(value.trim()),
            "state" => state_str = Some(value.trim()),
            "argv" => argv_b64 = Some(value.trim()),
            "cwd" => cwd_b64 = Some(value.trim()),
            "mac" => mac_hex = Some(value.trim()),
            _ => return None,
        }
    }

    if version != Some("1") {
        return None;
    }
    let pid_raw = pid_str?;
    let pid: u32 = pid_raw.parse().ok()?;
    if pid == 0 {
        return None;
    }
    if let Some(expected_root) = root_pid
        && !pid_allowed_for_session(pid, expected_root)
    {
        return None;
    }

    let time_raw = time_str?;
    let time_secs: i64 = time_raw.parse().ok()?;
    if (now_secs - time_secs).abs() > MAX_CLOCK_SKEW_SECS {
        return None;
    }

    let provided_mac = decode_hex_32(mac_hex?)?;

    if state_str == Some("clear") {
        if argv_b64.is_some() || cwd_b64.is_some() {
            return None;
        }
        let canonical = format!("v=1:pid={pid_raw}:time={time_raw}:state=clear");
        let expected_mac = hmac_sha256(token.as_bytes(), canonical.as_bytes());
        if !bool::from(expected_mac.ct_eq(&provided_mac)) {
            return None;
        }
        return Some(Osc7577Update::Cleared);
    }

    if state_str.is_some() {
        return None;
    }
    let argv_raw = argv_b64?;
    let cwd_raw = cwd_b64?;
    let canonical = format!("v=1:pid={pid_raw}:time={time_raw}:argv={argv_raw}:cwd={cwd_raw}");
    let expected_mac = hmac_sha256(token.as_bytes(), canonical.as_bytes());
    if !bool::from(expected_mac.ct_eq(&provided_mac)) {
        return None;
    }

    let argv_bytes = decode_base64(argv_raw)?;
    let cwd_bytes = decode_base64(cwd_raw)?;
    let cwd = std::str::from_utf8(&cwd_bytes).ok()?.trim().to_owned();
    let argv = parse_argv(&argv_bytes)?;

    if !validate_allowlisted_resume(&argv, &cwd, allowed_roots) {
        return None;
    }

    Some(Osc7577Update::Registered(PersistedResumeSpec {
        argv,
        cwd,
        recorded_at_seconds: now_secs,
    }))
}

fn pid_allowed_for_session(pid: u32, root_pid: u32) -> bool {
    if pid == root_pid {
        return true;
    }
    // On Linux, walk /proc/<pid>/stat parent links (bounded) to verify the
    // emitting process is actually a descendant of the PTY root process.
    #[cfg(target_os = "linux")]
    {
        let mut current = pid;
        for _ in 0..32 {
            let Some(ppid) = linux_ppid(current) else {
                return false;
            };
            if ppid == root_pid {
                return true;
            }
            if ppid <= 1 || ppid == current {
                return false;
            }
            current = ppid;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, root_pid);
        false
    }
}

#[cfg(target_os = "linux")]
fn linux_ppid(pid: u32) -> Option<u32> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = content.rsplit_once(") ")?.1;
    let mut fields = after_comm.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse().ok()
}

fn parse_argv(raw: &[u8]) -> Option<Vec<String>> {
    if raw.is_empty() || raw.len() > MAX_OSC_BYTES {
        return None;
    }
    let items: Vec<String> = if raw.first() == Some(&b'[') {
        serde_json::from_slice(raw).ok()?
    } else {
        let mut out = Vec::new();
        for slice in raw.split(|&b| b == 0) {
            if slice.is_empty() {
                continue;
            }
            out.push(std::str::from_utf8(slice).ok()?.to_owned());
        }
        out
    };
    if items.is_empty() || items.len() > MAX_ARGV_ITEMS {
        return None;
    }
    for arg in &items {
        if arg.is_empty()
            || arg.len() > MAX_ARG_BYTES
            || arg.chars().any(char::is_control)
            || arg.contains('\0')
        {
            return None;
        }
    }
    Some(items)
}

/// Strict executable + flag allowlist for verified OSC 7577 resume commands.
/// Also called as defense in depth before executing a persisted resume spec on
/// Sandbox restart.
pub(super) fn validate_allowlisted_resume(
    argv: &[String],
    cwd: &str,
    allowed_roots: &[PathBuf],
) -> bool {
    if argv.is_empty() || argv.len() > MAX_ARGV_ITEMS {
        return false;
    }
    if cwd.is_empty() || cwd.len() > MAX_CWD_BYTES || cwd.chars().any(char::is_control) {
        return false;
    }
    let cwd_path = Path::new(cwd);
    if !cwd_path.is_absolute()
        || cwd_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    if !allowed_roots.is_empty() && !allowed_roots.iter().any(|root| cwd_path.starts_with(root)) {
        return false;
    }

    let exe_raw = &argv[0];
    // Reject paths with traversal or unexpected separators; allow basename or
    // canonical system/local bin paths whose basename is allowlisted.
    let exe_name = if exe_raw.contains('/') {
        let p = Path::new(exe_raw);
        if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
            return false;
        }
        p.file_name().and_then(|n| n.to_str()).unwrap_or("")
    } else {
        exe_raw.as_str()
    };

    let args = &argv[1..];
    match exe_name {
        "claude" => validate_claude_args(args),
        "codex" => validate_codex_args(args),
        "pi" => validate_pi_args(args),
        "agy" => validate_agy_args(args),
        "nvim" => validate_nvim_args(args),
        _ => false,
    }
}

fn safe_id_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn safe_relative_or_abs_session_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 256 || s.starts_with('-') || s.chars().any(char::is_control) {
        return false;
    }
    !Path::new(s)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

fn validate_claude_args(args: &[String]) -> bool {
    match args {
        [] => true,
        [flag] if flag == "--continue" || flag == "-c" => true,
        [flag, id] if (flag == "--resume" || flag == "-r") && safe_id_token(id) => true,
        _ => false,
    }
}

fn validate_codex_args(args: &[String]) -> bool {
    match args {
        [] => true,
        [sub] if sub == "resume" => true,
        [sub, flag] if sub == "resume" && flag == "--last" => true,
        [sub, id] if sub == "resume" && safe_id_token(id) => true,
        _ => false,
    }
}

fn validate_pi_args(args: &[String]) -> bool {
    match args {
        [] => true,
        [flag] if flag == "--continue" || flag == "-c" => true,
        [flag, path]
            if (flag == "--session" || flag == "-s") && safe_relative_or_abs_session_path(path) =>
        {
            true
        }
        _ => false,
    }
}

fn validate_agy_args(args: &[String]) -> bool {
    match args {
        [] => true,
        [flag, id] if (flag == "--resume" || flag == "--session") && safe_id_token(id) => true,
        _ => false,
    }
}

fn validate_nvim_args(args: &[String]) -> bool {
    // Allow ONLY `nvim` or `nvim -S <session-file>` (never `-c`, `--cmd`, `-u`, etc.).
    match args {
        [] => true,
        [flag, path] if flag == "-S" && safe_relative_or_abs_session_path(path) => true,
        _ => false,
    }
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Strict RFC 4648 base64 decoder (standard `+/` and URL-safe `-_`, optional `=` padding).
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = &bytes[..bytes.len() - pad];
    if body.len() % 4 == 1 {
        return None;
    }
    if pad > 0 && !(body.len() + pad).is_multiple_of(4) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn sign_register(token: &str, pid: u32, time: i64, argv: &[&str], cwd: &str) -> String {
        let argv_json = serde_json::to_vec(argv).unwrap();
        let argv_b64 = b64(&argv_json);
        let cwd_b64 = b64(cwd.as_bytes());
        let canonical = format!("v=1:pid={pid}:time={time}:argv={argv_b64}:cwd={cwd_b64}");
        let mac = hex_encode(&hmac_sha256(token.as_bytes(), canonical.as_bytes()));
        format!("\x1b]7577;{canonical}:mac={mac}\x1b\\")
    }

    fn sign_clear(token: &str, pid: u32, time: i64) -> String {
        let canonical = format!("v=1:pid={pid}:time={time}:state=clear");
        let mac = hex_encode(&hmac_sha256(token.as_bytes(), canonical.as_bytes()));
        format!("\x1b]7577;{canonical}:mac={mac}\x07")
    }

    #[test]
    fn token_debug_redacts_secret_value() {
        let token = PtyToken::generate();
        assert_eq!(token.as_str().len(), 64);
        let debug = format!("{token:?}");
        assert!(!debug.contains(token.as_str()));
        assert!(debug.contains("redacted"));
    }

    #[test]
    fn accepts_valid_signed_allowlisted_resume_and_clear() {
        let token = PtyToken::generate();
        let token_copy = token.as_str().to_owned();
        let mut tracker = Osc7577Tracker::default();
        tracker.arm(token, Some(4242), vec![PathBuf::from("/workspace")]);

        let now = now_unix_seconds();
        let seq = sign_register(
            &token_copy,
            4242,
            now,
            &["claude", "--resume", "sess_123"],
            "/workspace/app",
        );
        let update = tracker
            .feed(seq.as_bytes())
            .expect("valid signed allowlisted sequence accepted");
        assert_eq!(
            update,
            Osc7577Update::Registered(PersistedResumeSpec {
                argv: vec!["claude".into(), "--resume".into(), "sess_123".into()],
                cwd: "/workspace/app".into(),
                recorded_at_seconds: now,
            })
        );

        let clear = sign_clear(&token_copy, 4242, now);
        assert_eq!(tracker.feed(clear.as_bytes()), Some(Osc7577Update::Cleared));
    }

    #[test]
    fn rejects_invalid_mac_wrong_pid_stale_time_and_disallowed_commands() {
        let token = PtyToken::generate();
        let token_copy = token.as_str().to_owned();
        let mut tracker = Osc7577Tracker::default();
        tracker.arm(token, Some(4242), vec![PathBuf::from("/workspace")]);
        let now = now_unix_seconds();

        // Wrong MAC (signed with wrong token).
        let bad_mac = sign_register(
            "wrong-token",
            4242,
            now,
            &["claude", "--resume", "abc"],
            "/workspace",
        );
        assert!(tracker.feed(bad_mac.as_bytes()).is_none());

        // Wrong PID (not root_pid and not a descendant).
        let bad_pid = sign_register(
            &token_copy,
            1,
            now,
            &["claude", "--resume", "abc"],
            "/workspace",
        );
        assert!(tracker.feed(bad_pid.as_bytes()).is_none());

        // Stale timestamp (> 300s old).
        let stale = sign_register(
            &token_copy,
            4242,
            now - 600,
            &["claude", "--resume", "abc"],
            "/workspace",
        );
        assert!(tracker.feed(stale.as_bytes()).is_none());

        // Non-allowlisted binary (/bin/sh).
        let shell = sign_register(
            &token_copy,
            4242,
            now,
            &["/bin/sh", "-c", "id"],
            "/workspace",
        );
        assert!(tracker.feed(shell.as_bytes()).is_none());

        // Disallowed flag on allowlisted binary (nvim -c).
        let nvim_eval = sign_register(&token_copy, 4242, now, &["nvim", "-c", "!id"], "/workspace");
        assert!(tracker.feed(nvim_eval.as_bytes()).is_none());

        // Path traversal in cwd.
        let bad_cwd = sign_register(
            &token_copy,
            4242,
            now,
            &["claude", "--continue"],
            "/workspace/../etc",
        );
        assert!(tracker.feed(bad_cwd.as_bytes()).is_none());

        // cwd outside allowed roots.
        let outside_cwd = sign_register(&token_copy, 4242, now, &["claude", "--continue"], "/etc");
        assert!(tracker.feed(outside_cwd.as_bytes()).is_none());
    }
}
