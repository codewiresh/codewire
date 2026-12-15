//! Owner-private environment passive mailbox ring buffer and explicit read/ack
//! cursor (`inbox-cursor.json`) for multi-agent orchestration (#7785).
//!
//! - Passive reports (`cw report`) append immutable JSON entries under
//!   `<env_root>/mailbox/` without interrupting any running agent turn or
//!   injecting terminal input.
//! - The mailbox is bounded as a ring buffer (500 entries / 16 MiB by default).
//! - Reading unread entries or waiting for inbox events never mutates
//!   `inbox-cursor.json`; coordinators acknowledge explicitly via `--ack` or
//!   `--ack-all`.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::commands::host::{private_directory, read_private, write_private_json};
use crate::commands::report_types::{
    ReportStatus, ReportValidationError, compute_report_fingerprint, validate_metadata,
    validate_report_text,
};

pub(crate) const DEFAULT_MAX_MAILBOX_ENTRIES: usize = 500;
pub(crate) const DEFAULT_MAX_MAILBOX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TRACKED_ACKED_IDS: usize = 2048;
const MAILBOX_VERSION: u32 = 1;
const CURSOR_VERSION: u32 = 1;

pub(crate) const SCOPE_ALL: &str = "all";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MailboxLimits {
    pub(crate) max_entries: usize,
    pub(crate) max_bytes: u64,
}

impl Default for MailboxLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_MAILBOX_ENTRIES,
            max_bytes: DEFAULT_MAX_MAILBOX_BYTES,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum MailboxError {
    #[error(transparent)]
    Validation(#[from] ReportValidationError),
    #[error("request_id {request_id:?} was already used with a different report payload")]
    ConflictingRequestId { request_id: String },
    #[error("invalid request_id {request_id:?}: expected a canonical UUID")]
    InvalidRequestId { request_id: String },
    #[error("mailbox storage error: {0}")]
    Storage(#[from] anyhow::Error),
    #[error("mailbox I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Immutable passive report entry written into `<env_root>/mailbox/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MailboxEntry {
    pub(crate) version: u32,
    pub(crate) seq: u64,
    pub(crate) id: String,
    pub(crate) request_id: String,
    pub(crate) created_at: String,
    pub(crate) from_peer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) from_session: Option<String>,
    pub(crate) to_peer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) to_session: Option<String>,
    pub(crate) status: ReportStatus,
    pub(crate) text: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) metadata: BTreeMap<String, String>,
    pub(crate) fingerprint_sha256: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MailboxState {
    version: u32,
    last_seq: u64,
}

/// Per-scope explicit acknowledgement state inside `inbox-cursor.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InboxCursor {
    pub(crate) acked_through_seq: u64,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) acked_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) acked_session_before: Option<String>,
    #[serde(default)]
    pub(crate) updated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxCursorFile {
    version: u32,
    #[serde(default)]
    scopes: BTreeMap<String, InboxCursor>,
}

impl Default for InboxCursorFile {
    fn default() -> Self {
        Self {
            version: CURSOR_VERSION,
            scopes: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct NewMailboxReport {
    pub(crate) request_id: String,
    pub(crate) from_peer: String,
    pub(crate) from_session: Option<String>,
    pub(crate) to_peer: String,
    pub(crate) to_session: Option<String>,
    pub(crate) status: ReportStatus,
    pub(crate) text: String,
    pub(crate) metadata: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub(crate) struct AppendOutcome {
    pub(crate) entry: MailboxEntry,
    pub(crate) deduplicated: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct MailboxFilter {
    pub(crate) unread_only: bool,
    pub(crate) status: Option<ReportStatus>,
    pub(crate) from_peer: Option<String>,
    pub(crate) session: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AckOutcome {
    pub(crate) scope: String,
    pub(crate) acked_count: usize,
    pub(crate) acked_through_seq: u64,
    pub(crate) acked_ids: Vec<String>,
}

/// Owner-private filesystem store for one environment's passive mailbox and
/// explicit read/ack cursor.
#[derive(Clone, Debug)]
pub(crate) struct EnvironmentMailbox {
    root: PathBuf,
    limits: MailboxLimits,
}

struct MailboxLock {
    _file: fs::File,
}

impl EnvironmentMailbox {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self::with_limits(root, MailboxLimits::default())
    }

    pub(crate) fn with_limits(root: PathBuf, limits: MailboxLimits) -> Self {
        Self { root, limits }
    }

    pub(crate) fn mailbox_dir(&self) -> PathBuf {
        self.root.join("mailbox")
    }

    pub(crate) fn cursor_path(&self) -> PathBuf {
        self.root.join("inbox-cursor.json")
    }

    fn state_path(&self) -> PathBuf {
        self.mailbox_dir().join("state.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join(".mailbox.lock")
    }

    fn acquire_lock(&self) -> Result<MailboxLock, MailboxError> {
        private_directory(&self.root)?;
        let path = self.lock_path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
        {
            return Err(MailboxError::Storage(anyhow::anyhow!(
                "mailbox lock path must not be a symlink: {}",
                path.display()
            )));
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        flock(&file, FlockOperation::LockExclusive).map_err(io::Error::from)?;
        Ok(MailboxLock { _file: file })
    }

    /// Appends a passive report to the environment's mailbox ring buffer.
    ///
    /// Idempotent on `request_id`: repeating the exact same payload returns the
    /// previously written entry without allocating a new `seq`.
    pub(crate) fn append(&self, report: NewMailboxReport) -> Result<AppendOutcome, MailboxError> {
        validate_report_text(&report.text)?;
        validate_metadata(&report.metadata)?;
        let request_id = canonical_uuid_strict(&report.request_id)?;
        let fingerprint = compute_report_fingerprint(report.status, &report.text, &report.metadata);

        let _lock = self.acquire_lock()?;
        let dir = self.mailbox_dir();
        private_directory(&dir)?;

        let mut existing = self.read_entries_with_sizes(&dir)?;
        if let Some((_, prior, _)) = existing
            .iter()
            .find(|(_, entry, _)| entry.request_id == request_id)
        {
            if prior.fingerprint_sha256 != fingerprint {
                return Err(MailboxError::ConflictingRequestId { request_id });
            }
            return Ok(AppendOutcome {
                entry: prior.clone(),
                deduplicated: true,
            });
        }

        let mut state = self.read_state(&dir)?;
        let max_existing_seq = existing
            .iter()
            .map(|(_, entry, _)| entry.seq)
            .max()
            .unwrap_or(0);
        let next_seq = state.last_seq.max(max_existing_seq).saturating_add(1);

        let entry = MailboxEntry {
            version: MAILBOX_VERSION,
            seq: next_seq,
            id: Uuid::new_v4().hyphenated().to_string(),
            request_id,
            created_at: now_rfc3339_millis(),
            from_peer: report.from_peer,
            from_session: report.from_session.filter(|s| !s.trim().is_empty()),
            to_peer: report.to_peer,
            to_session: report.to_session.filter(|s| !s.trim().is_empty()),
            status: report.status,
            text: report.text,
            metadata: report.metadata,
            fingerprint_sha256: fingerprint,
        };

        let entry_path = dir.join(entry_filename(entry.seq, &entry.id));
        write_private_json(&entry_path, &entry)?;
        let written_size = fs::metadata(&entry_path)?.len();

        state.version = MAILBOX_VERSION;
        state.last_seq = next_seq;
        write_private_json(&self.state_path(), &state)?;

        existing.push((entry_path, entry.clone(), written_size));
        existing.sort_by_key(|(_, e, _)| e.seq);

        let _evicted = self.enforce_ring_limits(&mut existing);
        Ok(AppendOutcome {
            entry,
            deduplicated: false,
        })
    }

    fn enforce_ring_limits(&self, entries: &mut Vec<(PathBuf, MailboxEntry, u64)>) -> usize {
        let mut total_bytes: u64 = entries.iter().map(|(_, _, size)| *size).sum();
        let mut evicted = 0usize;
        // Always retain at least the newest entry even if a test configures a tiny limit.
        while entries.len() > 1
            && (entries.len() > self.limits.max_entries || total_bytes > self.limits.max_bytes)
        {
            let (path, _, size) = entries.remove(0);
            total_bytes = total_bytes.saturating_sub(size);
            if fs::remove_file(&path).is_ok() {
                evicted += 1;
            }
        }
        evicted
    }

    fn read_state(&self, dir: &Path) -> Result<MailboxState, MailboxError> {
        let path = dir.join("state.json");
        match fs::symlink_metadata(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(MailboxState {
                version: MAILBOX_VERSION,
                last_seq: 0,
            }),
            Err(err) => Err(err.into()),
            Ok(_) => {
                let state: MailboxState = read_private(&path)?;
                Ok(state)
            }
        }
    }

    fn read_entries_with_sizes(
        &self,
        dir: &Path,
    ) -> Result<Vec<(PathBuf, MailboxEntry, u64)>, MailboxError> {
        let read_dir = match fs::read_dir(dir) {
            Ok(iter) => iter,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        let mut out = Vec::new();
        for item in read_dir {
            let Ok(dir_entry) = item else {
                continue;
            };
            let path = dir_entry.path();
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !is_entry_filename(file_name) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            if let Ok(entry) = read_private::<MailboxEntry>(&path) {
                out.push((path, entry, meta.len()));
            }
        }
        out.sort_by_key(|(_, entry, _)| entry.seq);
        Ok(out)
    }

    /// Lists all passive mailbox entries in ascending `seq` order without
    /// mutating the mailbox or cursor.
    pub(crate) fn list_entries(&self) -> Result<Vec<MailboxEntry>, MailboxError> {
        let dir = self.mailbox_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let entries = self.read_entries_with_sizes(&dir)?;
        Ok(entries.into_iter().map(|(_, entry, _)| entry).collect())
    }

    /// Reads the ack cursor for `scope` without creating or modifying
    /// `inbox-cursor.json`.
    pub(crate) fn read_cursor(&self, scope: &str) -> Result<InboxCursor, MailboxError> {
        let file = self.read_cursor_file()?;
        Ok(file.scopes.get(scope).cloned().unwrap_or_default())
    }

    fn read_cursor_file(&self) -> Result<InboxCursorFile, MailboxError> {
        let path = self.cursor_path();
        match fs::symlink_metadata(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(InboxCursorFile::default()),
            Err(err) => Err(err.into()),
            Ok(_) => Ok(read_private(&path)?),
        }
    }

    /// Lists entries matching `filter` alongside their read-only `acked` bit.
    /// Never mutates `inbox-cursor.json`.
    pub(crate) fn query_entries(
        &self,
        scope: &str,
        filter: &MailboxFilter,
    ) -> Result<Vec<(MailboxEntry, bool)>, MailboxError> {
        let cursor = self.read_cursor(scope)?;
        let entries = self.list_entries()?;
        Ok(entries
            .into_iter()
            .filter_map(|entry| {
                if let Some(wanted) = filter.status
                    && entry.status != wanted
                {
                    return None;
                }
                if let Some(from) = filter.from_peer.as_deref()
                    && !entry.from_peer.eq_ignore_ascii_case(from)
                {
                    return None;
                }
                if let Some(sess) = filter.session.as_deref()
                    && entry.to_session.as_deref() != Some(sess)
                {
                    return None;
                }
                let acked = is_mailbox_entry_acked(&cursor, &entry);
                if filter.unread_only && acked {
                    return None;
                }
                Some((entry, acked))
            })
            .collect())
    }

    /// Explicitly acknowledges one or more message IDs in `scope` (supporting
    /// out-of-order acknowledgement) and advances `acked_through_seq` across
    /// any contiguous acknowledged mailbox prefix.
    pub(crate) fn ack_ids(&self, scope: &str, ids: &[String]) -> Result<AckOutcome, MailboxError> {
        let _lock = self.acquire_lock()?;
        let mut file = self.read_cursor_file()?;
        let entries = self.list_entries()?;
        let cursor = file.scopes.entry(scope.to_owned()).or_default();

        let mut added = Vec::new();
        for raw_id in ids {
            let trimmed = raw_id.trim();
            if trimmed.is_empty() {
                continue;
            }
            let already_by_seq = entries
                .iter()
                .find(|e| e.id == trimmed)
                .is_some_and(|e| e.seq <= cursor.acked_through_seq);
            if !already_by_seq {
                cursor.acked_ids.insert(trimmed.to_owned());
            }
            added.push(trimmed.to_owned());
        }

        compact_cursor_with_entries(cursor, &entries);
        trim_acked_ids(cursor);
        cursor.updated_at = now_rfc3339_millis();
        let through = cursor.acked_through_seq;

        file.version = CURSOR_VERSION;
        write_private_json(&self.cursor_path(), &file)?;

        Ok(AckOutcome {
            scope: scope.to_owned(),
            acked_count: added.len(),
            acked_through_seq: through,
            acked_ids: added,
        })
    }

    /// Monotonically advances `acked_through_seq` in `scope` to cover all
    /// currently visible mailbox entries (O(1)) and records any visible
    /// managed-session message IDs + watermark timestamp.
    pub(crate) fn ack_all(
        &self,
        scope: &str,
        session_message_ids: &[String],
        session_watermark: Option<&str>,
    ) -> Result<AckOutcome, MailboxError> {
        let _lock = self.acquire_lock()?;
        let mut file = self.read_cursor_file()?;
        let entries = self.list_entries()?;
        let max_seq = entries.iter().map(|e| e.seq).max().unwrap_or(0);
        let cursor = file.scopes.entry(scope.to_owned()).or_default();

        let unread_mailbox_count = entries
            .iter()
            .filter(|e| !is_mailbox_entry_acked(cursor, e))
            .count();
        let mut newly_acked_sessions = 0usize;
        for id in session_message_ids {
            if cursor.acked_ids.insert(id.clone()) {
                newly_acked_sessions += 1;
            }
        }
        if let Some(wm) = session_watermark {
            let replace = cursor
                .acked_session_before
                .as_deref()
                .is_none_or(|existing| wm > existing);
            if replace {
                cursor.acked_session_before = Some(wm.to_owned());
            }
        }

        if max_seq > cursor.acked_through_seq {
            cursor.acked_through_seq = max_seq;
        }
        // Drop mailbox IDs now superseded by the monotonic watermark.
        let covered_ids: BTreeSet<&str> = entries
            .iter()
            .filter(|e| e.seq <= cursor.acked_through_seq)
            .map(|e| e.id.as_str())
            .collect();
        cursor
            .acked_ids
            .retain(|id| !covered_ids.contains(id.as_str()));
        trim_acked_ids(cursor);
        cursor.updated_at = now_rfc3339_millis();

        let through = cursor.acked_through_seq;
        file.version = CURSOR_VERSION;
        write_private_json(&self.cursor_path(), &file)?;

        Ok(AckOutcome {
            scope: scope.to_owned(),
            acked_count: unread_mailbox_count.saturating_add(newly_acked_sessions),
            acked_through_seq: through,
            acked_ids: Vec::new(),
        })
    }
}

pub(crate) fn is_mailbox_entry_acked(cursor: &InboxCursor, entry: &MailboxEntry) -> bool {
    entry.seq <= cursor.acked_through_seq || cursor.acked_ids.contains(&entry.id)
}

pub(crate) fn is_session_message_acked(
    cursor: &InboxCursor,
    message_id: &str,
    created_at: &str,
) -> bool {
    cursor.acked_ids.contains(message_id)
        || cursor
            .acked_session_before
            .as_deref()
            .is_some_and(|wm| !created_at.is_empty() && created_at < wm)
}

fn compact_cursor_with_entries(cursor: &mut InboxCursor, entries: &[MailboxEntry]) {
    for entry in entries {
        if entry.seq <= cursor.acked_through_seq {
            cursor.acked_ids.remove(&entry.id);
            continue;
        }
        if cursor.acked_ids.contains(&entry.id) {
            cursor.acked_through_seq = entry.seq;
            cursor.acked_ids.remove(&entry.id);
        } else {
            break;
        }
    }
}

fn trim_acked_ids(cursor: &mut InboxCursor) {
    while cursor.acked_ids.len() > MAX_TRACKED_ACKED_IDS {
        if let Some(first) = cursor.acked_ids.iter().next().cloned() {
            cursor.acked_ids.remove(&first);
        } else {
            break;
        }
    }
}

fn entry_filename(seq: u64, id: &str) -> String {
    format!("{seq:020}-{id}.json")
}

fn is_entry_filename(name: &str) -> bool {
    name.ends_with(".json") && name != "state.json" && name.contains('-') && !name.starts_with('.')
}

fn canonical_uuid_strict(raw: &str) -> Result<String, MailboxError> {
    let parsed = Uuid::parse_str(raw.trim()).map_err(|_| MailboxError::InvalidRequestId {
        request_id: raw.to_owned(),
    })?;
    Ok(parsed.hyphenated().to_string())
}

fn now_rfc3339_millis() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Host-side owner-private mailbox root for a Local VM environment.
pub(crate) fn local_vm_mailbox_root(environment_id: &str) -> anyhow::Result<PathBuf> {
    let id = canonical_uuid_strict(environment_id)
        .map_err(|_| anyhow::anyhow!("local VM environment ID {environment_id:?} is not a UUID"))?;
    let base = if let Some(explicit) = std::env::var_os("CW_LOCAL_MAILBOX_DIR") {
        PathBuf::from(explicit)
    } else if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
        PathBuf::from(xdg).join("codewire/local-mailboxes")
    } else {
        PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
            .join(".local/state/codewire/local-mailboxes")
    };
    Ok(base.join(id))
}

/// Host-side owner-private inbox cursor root for a Cloud environment when
/// read from the host CLI (Phase 1 client-side ack cursor; Phase 2 moves to
/// server-side `mesh_inbox_cursors`).
pub(crate) fn platform_cursor_root(environment_id: &str) -> anyhow::Result<PathBuf> {
    let id = canonical_uuid_strict(environment_id)
        .map_err(|_| anyhow::anyhow!("cloud environment ID {environment_id:?} is not a UUID"))?;
    let base = if let Some(explicit) = std::env::var_os("CW_LOCAL_MAILBOX_DIR") {
        PathBuf::from(explicit).join("platform-cursors")
    } else {
        crate::config::ResolvePaths::from_env(&crate::config::OsEnv)?
            .platform_config_dir
            .join("inbox-cursors-v1")
    };
    Ok(base.join(id))
}
