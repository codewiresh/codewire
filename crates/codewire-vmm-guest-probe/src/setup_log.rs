//! Bounded local-VM setup log codec, authenticated vsock frame, and terminal
//! sanitizer (#5475).
//!
//! Captures the exit status and last 64 KiB of combined stdout/stderr from a
//! local VM's `install_command` or `startup_script`. Kept strictly inside the
//! user's own local VM state directory (mode `0600`) and never mixed into
//! structured host diagnostic logs.

use std::collections::VecDeque;

use hmac::{Hmac, Mac as _};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;

use crate::progress::{PROGRESS_CHALLENGE_LEN, PROGRESS_REQUEST_LEN};

/// Maximum combined stdout/stderr bytes retained per setup log (64 KiB).
pub const MAX_SETUP_LOG_BYTES: usize = 64 * 1024;
/// Fixed length of a setup-log vsock request (matches [`PROGRESS_REQUEST_LEN`]).
pub const SETUP_LOG_REQUEST_LEN: usize = PROGRESS_REQUEST_LEN;
/// Magic prefix distinguishing a setup-log request on `GUEST_PROGRESS_VSOCK_PORT`.
pub const SETUP_LOG_REQUEST_MAGIC: &[u8; 8] = b"CWSLQ1\0\0";
/// Fixed length of the authenticated header preceding the setup-log payload.
pub const SETUP_LOG_HEADER_LEN: usize = 96;

const FRAME_MAGIC: &[u8; 8] = b"CWSLG1\0\0";
const FRAME_AUTHENTICATED_LEN: usize = 64;
const FRAME_DOMAIN: &[u8] = b"codewire-guest-setup-log-frame-v1\0";
const FILE_MAGIC: &[u8; 12] = b"CWSETUPLOG1\n";
/// Fixed header length of the on-disk `0600` setup log file.
pub const SETUP_LOG_FILE_HEADER_LEN: usize = 32;
/// Maximum total size of an on-disk setup log file.
pub const MAX_SETUP_LOG_FILE_BYTES: usize = SETUP_LOG_FILE_HEADER_LEN + MAX_SETUP_LOG_BYTES;

const TOKEN_MIN_LEN: usize = 32;
const TOKEN_MAX_LEN: usize = 512;

const FLAG_PRESENT: u16 = 1;
const FLAG_TRUNCATED: u16 = 2;

type HmacSha256 = Hmac<Sha256>;

/// Which setup step produced a [`SetupLogRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SetupPhase {
    Install = 1,
    Startup = 2,
}

impl SetupPhase {
    /// Human-readable name for CLI messages and setup log headers.
    pub fn label(self) -> &'static str {
        match self {
            Self::Install => "install_command",
            Self::Startup => "startup_script",
        }
    }
}

impl TryFrom<u8> for SetupPhase {
    type Error = SetupLogError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Install),
            2 => Ok(Self::Startup),
            _ => Err(SetupLogError::InvalidFraming),
        }
    }
}

/// How the setup command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupExitStatus {
    Exited(i32),
    Signaled(i32),
    FailedToStart,
}

impl SetupExitStatus {
    pub fn is_success(self) -> bool {
        matches!(self, Self::Exited(0))
    }

    pub fn describe(self) -> String {
        match self {
            Self::Exited(code) => format!("exited with status {code}"),
            Self::Signaled(signal) => format!("terminated by signal {signal}"),
            Self::FailedToStart => "failed to start".to_owned(),
        }
    }

    fn encode(self) -> (u8, i32) {
        match self {
            Self::Exited(code) => (1, code),
            Self::Signaled(signal) => (2, signal),
            Self::FailedToStart => (3, 0),
        }
    }

    fn decode(kind: u8, code: i32) -> Result<Self, SetupLogError> {
        match kind {
            1 => Ok(Self::Exited(code)),
            2 => Ok(Self::Signaled(code)),
            3 if code == 0 => Ok(Self::FailedToStart),
            _ => Err(SetupLogError::InvalidFraming),
        }
    }
}

/// Bounded tail accumulator keeping at most `limit` trailing bytes.
#[derive(Debug, Clone)]
pub struct BoundedTail {
    limit: usize,
    bytes: VecDeque<u8>,
    truncated: bool,
}

impl BoundedTail {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes: VecDeque::new(),
            truncated: false,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        if self.limit == 0 {
            self.truncated = true;
            return;
        }
        if chunk.len() >= self.limit {
            if !self.bytes.is_empty() || chunk.len() > self.limit {
                self.truncated = true;
            }
            self.bytes.clear();
            self.bytes.extend(&chunk[chunk.len() - self.limit..]);
            return;
        }
        let overflow = self
            .bytes
            .len()
            .saturating_add(chunk.len())
            .saturating_sub(self.limit);
        if overflow > 0 {
            self.truncated = true;
            self.bytes.drain(..overflow);
        }
        self.bytes.extend(chunk);
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn into_parts(self) -> (Vec<u8>, bool) {
        (self.bytes.into_iter().collect(), self.truncated)
    }
}

/// Bounded setup command outcome and trailing combined stdout/stderr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupLogRecord {
    pub phase: SetupPhase,
    pub status: SetupExitStatus,
    pub truncated: bool,
    pub output: Vec<u8>,
}

impl SetupLogRecord {
    /// Encodes this record for storage in a `0600` setup log file.
    pub fn encode_file(&self) -> Result<Vec<u8>, SetupLogError> {
        if self.output.len() > MAX_SETUP_LOG_BYTES {
            return Err(SetupLogError::PayloadTooLarge);
        }
        let payload_len =
            u32::try_from(self.output.len()).map_err(|_| SetupLogError::PayloadTooLarge)?;
        let (status_kind, status_code) = self.status.encode();
        let flags = u16::from(self.truncated) * FLAG_TRUNCATED;

        let mut bytes = Vec::with_capacity(SETUP_LOG_FILE_HEADER_LEN + self.output.len());
        bytes.extend_from_slice(FILE_MAGIC);
        bytes.push(self.phase as u8);
        bytes.push(status_kind);
        bytes.extend_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(&status_code.to_le_bytes());
        bytes.extend_from_slice(&payload_len.to_le_bytes());
        bytes.extend_from_slice(&[0_u8; 8]);
        debug_assert_eq!(bytes.len(), SETUP_LOG_FILE_HEADER_LEN);
        bytes.extend_from_slice(&self.output);
        Ok(bytes)
    }

    /// Decodes a record from a `0600` setup log file.
    pub fn decode_file(bytes: &[u8]) -> Result<Self, SetupLogError> {
        if bytes.len() < SETUP_LOG_FILE_HEADER_LEN || bytes.len() > MAX_SETUP_LOG_FILE_BYTES {
            return Err(SetupLogError::InvalidLength);
        }
        if &bytes[..12] != FILE_MAGIC {
            return Err(SetupLogError::InvalidMagic);
        }
        let phase = SetupPhase::try_from(bytes[12])?;
        let status_kind = bytes[13];
        let flags = u16::from_le_bytes([bytes[14], bytes[15]]);
        if flags & !FLAG_TRUNCATED != 0 {
            return Err(SetupLogError::InvalidFraming);
        }
        let status_code = i32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let payload_len = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if bytes[24..SETUP_LOG_FILE_HEADER_LEN]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(SetupLogError::InvalidFraming);
        }
        let payload_len =
            usize::try_from(payload_len).map_err(|_| SetupLogError::PayloadTooLarge)?;
        if payload_len > MAX_SETUP_LOG_BYTES
            || bytes.len() != SETUP_LOG_FILE_HEADER_LEN + payload_len
        {
            return Err(SetupLogError::InvalidLength);
        }
        let status = SetupExitStatus::decode(status_kind, status_code)?;
        Ok(Self {
            phase,
            status,
            truncated: flags & FLAG_TRUNCATED != 0,
            output: bytes[SETUP_LOG_FILE_HEADER_LEN..].to_vec(),
        })
    }
}

/// Host request sent on `GUEST_PROGRESS_VSOCK_PORT` to fetch the setup log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupLogRequest {
    pub vm_id: Uuid,
    pub generation: u64,
    pub challenge: [u8; PROGRESS_CHALLENGE_LEN],
}

impl SetupLogRequest {
    pub fn encode(self) -> [u8; SETUP_LOG_REQUEST_LEN] {
        let mut bytes = [0_u8; SETUP_LOG_REQUEST_LEN];
        bytes[..8].copy_from_slice(SETUP_LOG_REQUEST_MAGIC);
        bytes[8..24].copy_from_slice(self.vm_id.as_bytes());
        bytes[24..32].copy_from_slice(&self.generation.to_le_bytes());
        bytes[32..].copy_from_slice(&self.challenge);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SetupLogError> {
        if bytes.len() != SETUP_LOG_REQUEST_LEN {
            return Err(SetupLogError::InvalidLength);
        }
        if &bytes[..8] != SETUP_LOG_REQUEST_MAGIC {
            return Err(SetupLogError::InvalidMagic);
        }
        let vm_id = Uuid::from_slice(&bytes[8..24]).map_err(|_| SetupLogError::InvalidIdentity)?;
        let generation = u64::from_le_bytes(
            bytes[24..32]
                .try_into()
                .expect("fixed setup log request generation"),
        );
        let challenge: [u8; PROGRESS_CHALLENGE_LEN] = bytes[32..]
            .try_into()
            .expect("fixed setup log request challenge");
        if vm_id.is_nil() || generation == 0 || challenge.iter().all(|byte| *byte == 0) {
            return Err(SetupLogError::InvalidIdentity);
        }
        Ok(Self {
            vm_id,
            generation,
            challenge,
        })
    }
}

/// Authenticated setup-log response sent by the guest over vsock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupLogFrame {
    pub vm_id: Uuid,
    pub generation: u64,
    pub record: Option<SetupLogRecord>,
}

impl SetupLogFrame {
    /// Encodes header + payload authenticated with HMAC-SHA256.
    pub fn encode(
        &self,
        challenge: &[u8; PROGRESS_CHALLENGE_LEN],
        token: &str,
    ) -> Result<Vec<u8>, SetupLogError> {
        validate_token(token)?;
        if self.vm_id.is_nil() || self.generation == 0 {
            return Err(SetupLogError::InvalidIdentity);
        }
        let mut header = [0_u8; SETUP_LOG_HEADER_LEN];
        header[..8].copy_from_slice(FRAME_MAGIC);
        header[8..24].copy_from_slice(self.vm_id.as_bytes());
        header[24..32].copy_from_slice(&self.generation.to_le_bytes());

        let payload: &[u8] = if let Some(record) = &self.record {
            if record.output.len() > MAX_SETUP_LOG_BYTES {
                return Err(SetupLogError::PayloadTooLarge);
            }
            let payload_len =
                u32::try_from(record.output.len()).map_err(|_| SetupLogError::PayloadTooLarge)?;
            let (status_kind, status_code) = record.status.encode();
            let flags = FLAG_PRESENT | (u16::from(record.truncated) * FLAG_TRUNCATED);
            header[32] = record.phase as u8;
            header[33] = status_kind;
            header[34..36].copy_from_slice(&flags.to_le_bytes());
            header[36..40].copy_from_slice(&status_code.to_le_bytes());
            header[40..44].copy_from_slice(&payload_len.to_le_bytes());
            &record.output
        } else {
            &[]
        };

        let mut mac = frame_mac(token, challenge)?;
        mac.update(&header[..FRAME_AUTHENTICATED_LEN]);
        mac.update(payload);
        let tag = mac.finalize().into_bytes();
        header[FRAME_AUTHENTICATED_LEN..].copy_from_slice(&tag);

        let mut frame = Vec::with_capacity(SETUP_LOG_HEADER_LEN + payload.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    /// Reads the declared payload length from an unverified header after
    /// checking magic and length bounds so the caller can read the exact body
    /// before verifying the HMAC.
    pub fn declared_payload_len(header: &[u8]) -> Result<usize, SetupLogError> {
        if header.len() != SETUP_LOG_HEADER_LEN {
            return Err(SetupLogError::InvalidLength);
        }
        if &header[..8] != FRAME_MAGIC {
            return Err(SetupLogError::InvalidMagic);
        }
        let payload_len = u32::from_le_bytes([header[40], header[41], header[42], header[43]]);
        let payload_len =
            usize::try_from(payload_len).map_err(|_| SetupLogError::PayloadTooLarge)?;
        if payload_len > MAX_SETUP_LOG_BYTES {
            return Err(SetupLogError::PayloadTooLarge);
        }
        Ok(payload_len)
    }

    /// Verifies the HMAC and decodes the header + payload.
    pub fn decode(
        header: &[u8],
        payload: &[u8],
        challenge: &[u8; PROGRESS_CHALLENGE_LEN],
        token: &str,
        expected_vm_id: Uuid,
        expected_generation: u64,
    ) -> Result<Self, SetupLogError> {
        validate_token(token)?;
        let declared_len = Self::declared_payload_len(header)?;
        if payload.len() != declared_len {
            return Err(SetupLogError::InvalidLength);
        }
        let mut mac = frame_mac(token, challenge)?;
        mac.update(&header[..FRAME_AUTHENTICATED_LEN]);
        mac.update(payload);
        mac.verify_slice(&header[FRAME_AUTHENTICATED_LEN..])
            .map_err(|_| SetupLogError::AuthenticationFailed)?;

        if header[44..FRAME_AUTHENTICATED_LEN]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(SetupLogError::InvalidFraming);
        }
        let vm_id = Uuid::from_slice(&header[8..24]).map_err(|_| SetupLogError::InvalidIdentity)?;
        let generation = u64::from_le_bytes(
            header[24..32]
                .try_into()
                .expect("fixed setup log frame generation"),
        );
        if vm_id != expected_vm_id || generation != expected_generation {
            return Err(SetupLogError::InvalidIdentity);
        }
        let flags = u16::from_le_bytes([header[34], header[35]]);
        if flags & !(FLAG_PRESENT | FLAG_TRUNCATED) != 0 {
            return Err(SetupLogError::InvalidFraming);
        }
        if flags & FLAG_PRESENT == 0 {
            if header[32] != 0
                || header[33] != 0
                || flags != 0
                || header[36..40].iter().any(|byte| *byte != 0)
                || !payload.is_empty()
            {
                return Err(SetupLogError::InvalidFraming);
            }
            return Ok(Self {
                vm_id,
                generation,
                record: None,
            });
        }

        let phase = SetupPhase::try_from(header[32])?;
        let status_kind = header[33];
        let status_code = i32::from_le_bytes([header[36], header[37], header[38], header[39]]);
        let status = SetupExitStatus::decode(status_kind, status_code)?;
        Ok(Self {
            vm_id,
            generation,
            record: Some(SetupLogRecord {
                phase,
                status,
                truncated: flags & FLAG_TRUNCATED != 0,
                output: payload.to_vec(),
            }),
        })
    }
}

/// Converts raw setup command bytes to UTF-8 lossily and strips ANSI escape
/// sequences (CSI, OSC, DCS/SOS/PM/APC, 2-byte ESC, and 8-bit C1 CSI/OSC) and
/// terminal control characters (keeping `\n` and `\t`).
pub fn sanitize_terminal_output(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    skip_csi(&mut chars);
                }
                Some(']') => {
                    chars.next();
                    skip_string_sequence(&mut chars, true);
                }
                Some('P' | 'X' | '^' | '_') => {
                    chars.next();
                    skip_string_sequence(&mut chars, false);
                }
                Some(next) if next != '\n' && next != '\r' => {
                    chars.next();
                }
                _ => {}
            },
            '\u{009b}' => skip_csi(&mut chars),
            '\u{009d}' => skip_string_sequence(&mut chars, true),
            '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                skip_string_sequence(&mut chars, false);
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' | '\t' => out.push(ch),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn skip_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(next) = chars.peek().copied() {
        if (' '..='?').contains(&next) {
            chars.next();
        } else if ('@'..='~').contains(&next) {
            chars.next();
            break;
        } else {
            // Unterminated CSI (e.g. truncated before final byte or followed by newline).
            break;
        }
    }
}

fn skip_string_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, allow_bel: bool) {
    while let Some(next) = chars.peek().copied() {
        if next == '\n' || next == '\r' {
            // Never let an unterminated OSC/DCS/APC sequence swallow later lines.
            break;
        }
        chars.next();
        if (allow_bel && next == '\x07') || next == '\u{009c}' {
            break;
        }
        if next == '\x1b' && chars.peek() == Some(&'\\') {
            chars.next();
            break;
        }
    }
}

/// Returns up to the last `max_lines` lines of `text` (ignoring trailing empty
/// lines) and the count of earlier lines omitted.
pub fn last_lines(text: &str, max_lines: usize) -> (Vec<&str>, usize) {
    let mut lines: Vec<&str> = text.lines().collect();
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    if lines.len() <= max_lines {
        return (lines, 0);
    }
    let omitted = lines.len() - max_lines;
    (lines.split_off(omitted), omitted)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SetupLogError {
    #[error("setup log payload length is invalid")]
    InvalidLength,
    #[error("setup log magic header is invalid")]
    InvalidMagic,
    #[error("setup log identity is invalid")]
    InvalidIdentity,
    #[error("setup log framing is invalid")]
    InvalidFraming,
    #[error("setup log payload exceeds maximum bound")]
    PayloadTooLarge,
    #[error("setup log authentication token is invalid")]
    InvalidToken,
    #[error("setup log authentication failed")]
    AuthenticationFailed,
}

fn validate_token(token: &str) -> Result<(), SetupLogError> {
    if !(TOKEN_MIN_LEN..=TOKEN_MAX_LEN).contains(&token.len())
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(SetupLogError::InvalidToken);
    }
    Ok(())
}

fn frame_mac(
    token: &str,
    challenge: &[u8; PROGRESS_CHALLENGE_LEN],
) -> Result<HmacSha256, SetupLogError> {
    let mut mac =
        HmacSha256::new_from_slice(token.as_bytes()).map_err(|_| SetupLogError::InvalidToken)?;
    mac.update(FRAME_DOMAIN);
    mac.update(challenge);
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "setup-log-test-token-0123456789abcdef0123456789abcdef";

    #[test]
    fn bounded_tail_keeps_exact_trailing_bytes_and_marks_truncation() {
        let mut tail = BoundedTail::new(8);
        tail.push(b"1234");
        assert!(!tail.truncated());
        tail.push(b"5678");
        assert!(!tail.truncated());
        tail.push(b"90");
        assert!(tail.truncated());
        let (bytes, truncated) = tail.into_parts();
        assert_eq!(bytes, b"34567890");
        assert!(truncated);

        let mut single_large = BoundedTail::new(4);
        single_large.push(b"abcdef");
        assert_eq!(single_large.into_parts(), (b"cdef".to_vec(), true));
    }

    #[test]
    fn file_roundtrip_and_oversized_rejection() {
        let record = SetupLogRecord {
            phase: SetupPhase::Install,
            status: SetupExitStatus::Exited(42),
            truncated: true,
            output: b"line 1\nline 2\n".to_vec(),
        };
        let encoded = record.encode_file().unwrap();
        assert_eq!(SetupLogRecord::decode_file(&encoded).unwrap(), record);

        let oversized = SetupLogRecord {
            phase: SetupPhase::Install,
            status: SetupExitStatus::Exited(1),
            truncated: true,
            output: vec![b'x'; MAX_SETUP_LOG_BYTES + 1],
        };
        assert_eq!(oversized.encode_file(), Err(SetupLogError::PayloadTooLarge));
    }

    #[test]
    fn vsock_frame_authenticates_and_detects_tampering() {
        let vm_id = Uuid::new_v4();
        let challenge = [0x5a_u8; PROGRESS_CHALLENGE_LEN];
        let request = SetupLogRequest {
            vm_id,
            generation: 7,
            challenge,
        };
        assert_eq!(SetupLogRequest::decode(&request.encode()).unwrap(), request);

        let frame = SetupLogFrame {
            vm_id,
            generation: 7,
            record: Some(SetupLogRecord {
                phase: SetupPhase::Install,
                status: SetupExitStatus::Exited(127),
                truncated: false,
                output: b"sh: 1: missing: not found\n".to_vec(),
            }),
        };
        let bytes = frame.encode(&challenge, TOKEN).unwrap();
        let (header, payload) = bytes.split_at(SETUP_LOG_HEADER_LEN);
        assert_eq!(
            SetupLogFrame::declared_payload_len(header).unwrap(),
            payload.len()
        );
        let decoded = SetupLogFrame::decode(header, payload, &challenge, TOKEN, vm_id, 7).unwrap();
        assert_eq!(decoded, frame);

        let mut tampered_payload = payload.to_vec();
        tampered_payload[0] ^= 0xff;
        assert_eq!(
            SetupLogFrame::decode(header, &tampered_payload, &challenge, TOKEN, vm_id, 7),
            Err(SetupLogError::AuthenticationFailed)
        );

        let empty = SetupLogFrame {
            vm_id,
            generation: 7,
            record: None,
        };
        let empty_bytes = empty.encode(&challenge, TOKEN).unwrap();
        let (eh, ep) = empty_bytes.split_at(SETUP_LOG_HEADER_LEN);
        assert!(ep.is_empty());
        assert_eq!(
            SetupLogFrame::decode(eh, ep, &challenge, TOKEN, vm_id, 7).unwrap(),
            empty
        );
    }

    #[test]
    fn sanitize_strips_ansi_and_control_chars_and_handles_invalid_utf8() {
        let raw = b"\x1b[31merror:\x1b[0m \x1b]0;title\x07bad\x00byte\xff\r\nnext\tline\n";
        let clean = sanitize_terminal_output(raw);
        assert_eq!(clean, "error: badbyte\u{fffd}\nnext\tline\n");
    }

    #[test]
    fn sanitize_handles_unterminated_sequences_c1_controls_and_dcs() {
        let raw = concat!(
            "\x1b]0;unterminated-osc\n",
            "\x1b[31\n",
            "\u{009b}31mred\u{009b}0m ",
            "\u{009d}0;c1-osc\u{009c}",
            "\x1bP1$r\x1b\\",
            "real error line\n"
        );
        let clean = sanitize_terminal_output(raw.as_bytes());
        assert_eq!(clean, "\n\nred real error line\n");
    }

    #[test]
    fn last_lines_returns_bounded_tail_and_omitted_count() {
        let text = "a\nb\nc\nd\n\n";
        let (tail, omitted) = last_lines(text, 2);
        assert_eq!(tail, vec!["c", "d"]);
        assert_eq!(omitted, 2);
    }
}
