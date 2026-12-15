//! Bounded passive environment-level Mesh mailbox ring buffer (#7785).
//!
//! Stores passive worker-to-coordinator reports (`cw report`) strictly inside
//! the target Sandbox so report bodies and metadata values never touch
//! PostgreSQL. Persists best-effort to an owner-private (`0600`) JSONL file
//! under `<home_root>/.codewire/mesh-mailbox.jsonl` so entries survive a daemon
//! restart inside the Sandbox while keeping an atomic in-memory ring buffer
//! capped at [`MAX_MAILBOX_ENTRIES`].

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use codewire_daemon_proto::daemon::v1;
use serde::{Deserialize, Serialize};
use tonic::Status;

pub const MAX_MAILBOX_ENTRIES: usize = 500;
pub const MAX_MAILBOX_TEXT_BYTES: usize = 64 * 1024;
pub const MAX_MAILBOX_META_KEYS: usize = 16;
pub const MAX_MAILBOX_META_KEY_BYTES: usize = 64;
pub const MAX_MAILBOX_META_VALUE_BYTES: usize = 512;
pub const MAX_MAILBOX_META_TOTAL_BYTES: usize = 4 * 1024;
pub const DEFAULT_MAILBOX_READ_LIMIT: usize = 50;
pub const MAX_MAILBOX_READ_LIMIT: usize = 200;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedEntry {
    message_id: String,
    seq: u64,
    from_peer_name: String,
    from_session_id: String,
    status: String,
    text: String,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
    created_seconds: i64,
    created_nanos: i32,
}

impl From<&v1::DaemonMeshMailboxEntry> for PersistedEntry {
    fn from(entry: &v1::DaemonMeshMailboxEntry) -> Self {
        let (created_seconds, created_nanos) = entry
            .created_at
            .as_ref()
            .map_or((0, 0), |ts| (ts.seconds, ts.nanos));
        Self {
            message_id: entry.message_id.clone(),
            seq: entry.seq,
            from_peer_name: entry.from_peer_name.clone(),
            from_session_id: entry.from_session_id.clone(),
            status: entry.status.clone(),
            text: entry.text.clone(),
            metadata: entry
                .metadata
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            created_seconds,
            created_nanos,
        }
    }
}

impl From<PersistedEntry> for v1::DaemonMeshMailboxEntry {
    fn from(entry: PersistedEntry) -> Self {
        let created_at = if entry.created_seconds != 0 || entry.created_nanos != 0 {
            Some(prost_types::Timestamp {
                seconds: entry.created_seconds,
                nanos: entry.created_nanos,
            })
        } else {
            None
        };
        Self {
            message_id: entry.message_id,
            seq: entry.seq,
            from_peer_name: entry.from_peer_name,
            from_session_id: entry.from_session_id,
            status: entry.status,
            text: entry.text,
            metadata: entry.metadata.into_iter().collect(),
            created_at,
        }
    }
}

struct MailboxState {
    entries: VecDeque<v1::DaemonMeshMailboxEntry>,
    storage_path: Option<PathBuf>,
}

#[derive(Clone)]
pub struct MeshMailbox {
    state: Arc<Mutex<MailboxState>>,
}

impl MeshMailbox {
    pub fn for_home_root(home_root: &Path) -> Self {
        let storage_path = if home_root.is_dir() {
            Some(home_root.join(".codewire").join("mesh-mailbox.jsonl"))
        } else {
            None
        };
        let entries = storage_path
            .as_deref()
            .map(load_persisted)
            .unwrap_or_default();
        Self {
            state: Arc::new(Mutex::new(MailboxState {
                entries,
                storage_path,
            })),
        }
    }

    pub fn append(
        &self,
        mut entry: v1::DaemonMeshMailboxEntry,
    ) -> Result<v1::AppendMeshMailboxResponse, Status> {
        validate_entry(&entry)?;
        if entry.created_at.is_none()
            && let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        {
            entry.created_at = Some(prost_types::Timestamp {
                seconds: i64::try_from(dur.as_secs()).unwrap_or(0),
                nanos: i32::try_from(dur.subsec_nanos()).unwrap_or(0),
            });
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| Status::internal("mesh mailbox lock poisoned"))?;
        if guard
            .entries
            .iter()
            .any(|existing| existing.message_id == entry.message_id)
        {
            return Ok(v1::AppendMeshMailboxResponse {
                accepted: true,
                already_present: true,
            });
        }
        guard.entries.push_back(entry);
        while guard.entries.len() > MAX_MAILBOX_ENTRIES {
            guard.entries.pop_front();
        }
        if let Some(path) = guard.storage_path.as_deref() {
            let _ = persist_entries(path, &guard.entries);
        }
        Ok(v1::AppendMeshMailboxResponse {
            accepted: true,
            already_present: false,
        })
    }

    pub fn read(
        &self,
        request: &v1::ReadMeshMailboxRequest,
    ) -> Result<v1::ReadMeshMailboxResponse, Status> {
        let limit = if request.limit == 0 {
            DEFAULT_MAILBOX_READ_LIMIT
        } else {
            usize::try_from(request.limit)
                .unwrap_or(MAX_MAILBOX_READ_LIMIT)
                .min(MAX_MAILBOX_READ_LIMIT)
        };
        let status_filter = request.status_filter.trim().to_ascii_lowercase();
        let from_filter = request.from_peer_filter.trim();
        let guard = self
            .state
            .lock()
            .map_err(|_| Status::internal("mesh mailbox lock poisoned"))?;
        let filtered: Vec<v1::DaemonMeshMailboxEntry> = guard
            .entries
            .iter()
            .filter(|entry| {
                if !status_filter.is_empty() && entry.status != status_filter {
                    return false;
                }
                if !from_filter.is_empty() && entry.from_peer_name != from_filter {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        let start = filtered.len().saturating_sub(limit);
        Ok(v1::ReadMeshMailboxResponse {
            entries: filtered[start..].to_vec(),
        })
    }
}

fn validate_entry(entry: &v1::DaemonMeshMailboxEntry) -> Result<(), Status> {
    if entry.message_id.trim().is_empty() || entry.message_id.len() > 128 {
        return Err(Status::invalid_argument(
            "mailbox entry message_id must be 1..=128 bytes",
        ));
    }
    if entry.text.is_empty() || entry.text.len() > MAX_MAILBOX_TEXT_BYTES {
        return Err(Status::invalid_argument(format!(
            "mailbox entry text must be 1..={MAX_MAILBOX_TEXT_BYTES} bytes"
        )));
    }
    if !matches!(
        entry.status.as_str(),
        "done" | "blocked" | "waiting" | "progress" | "failed"
    ) {
        return Err(Status::invalid_argument(
            "mailbox entry status must be one of done, blocked, waiting, progress, failed",
        ));
    }
    if entry.metadata.len() > MAX_MAILBOX_META_KEYS {
        return Err(Status::invalid_argument(format!(
            "mailbox metadata exceeds maximum of {MAX_MAILBOX_META_KEYS} keys"
        )));
    }
    let mut total_meta_bytes = 0usize;
    for (key, value) in &entry.metadata {
        if key.is_empty()
            || key.len() > MAX_MAILBOX_META_KEY_BYTES
            || !key
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
        {
            return Err(Status::invalid_argument(
                "mailbox metadata key must be 1..=64 bytes matching [a-z0-9_.-]",
            ));
        }
        if value.len() > MAX_MAILBOX_META_VALUE_BYTES {
            return Err(Status::invalid_argument(format!(
                "mailbox metadata value exceeds {MAX_MAILBOX_META_VALUE_BYTES} bytes"
            )));
        }
        total_meta_bytes = total_meta_bytes.saturating_add(key.len() + value.len());
        if total_meta_bytes > MAX_MAILBOX_META_TOTAL_BYTES {
            return Err(Status::invalid_argument(format!(
                "mailbox metadata exceeds total limit of {MAX_MAILBOX_META_TOTAL_BYTES} bytes"
            )));
        }
    }
    Ok(())
}

fn load_persisted(path: &Path) -> VecDeque<v1::DaemonMeshMailboxEntry> {
    let Ok(raw) = fs::read_to_string(path) else {
        return VecDeque::new();
    };
    let mut entries = VecDeque::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<PersistedEntry>(trimmed) {
            entries.push_back(parsed.into());
            while entries.len() > MAX_MAILBOX_ENTRIES {
                entries.pop_front();
            }
        }
    }
    entries
}

fn persist_entries(
    path: &Path,
    entries: &VecDeque<v1::DaemonMeshMailboxEntry>,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension("jsonl.tmp");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    for entry in entries {
        let persisted = PersistedEntry::from(entry);
        let encoded = serde_json::to_string(&persisted)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        file.write_all(encoded.as_bytes())?;
        file.write_all(b"\n")?;
    }
    file.sync_all()?;
    fs::rename(tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn sample_entry(id: &str, seq: u64, status: &str, from: &str) -> v1::DaemonMeshMailboxEntry {
        let mut metadata = HashMap::new();
        metadata.insert("pr".into(), "7785".into());
        v1::DaemonMeshMailboxEntry {
            message_id: id.into(),
            seq,
            from_peer_name: from.into(),
            from_session_id: "session-1".into(),
            status: status.into(),
            text: format!("report {id}"),
            metadata,
            created_at: Some(prost_types::Timestamp {
                seconds: 1_797_350_000,
                nanos: 0,
            }),
        }
    }

    #[test]
    fn append_dedupes_persists_and_filters_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mailbox = MeshMailbox::for_home_root(dir.path());
        let first = mailbox
            .append(sample_entry("m-1", 1, "done", "worker-a"))
            .expect("append m-1");
        assert!(first.accepted && !first.already_present);
        let dup = mailbox
            .append(sample_entry("m-1", 1, "done", "worker-a"))
            .expect("dup m-1");
        assert!(dup.accepted && dup.already_present);
        mailbox
            .append(sample_entry("m-2", 2, "blocked", "worker-b"))
            .expect("append m-2");

        let reloaded = MeshMailbox::for_home_root(dir.path());
        let all = reloaded
            .read(&v1::ReadMeshMailboxRequest::default())
            .expect("read all");
        assert_eq!(all.entries.len(), 2);
        let blocked = reloaded
            .read(&v1::ReadMeshMailboxRequest {
                limit: 10,
                status_filter: "blocked".into(),
                from_peer_filter: String::new(),
            })
            .expect("read blocked");
        assert_eq!(blocked.entries.len(), 1);
        assert_eq!(blocked.entries[0].message_id, "m-2");
    }

    #[test]
    fn append_rejects_invalid_status_and_metadata_bounds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mailbox = MeshMailbox::for_home_root(dir.path());
        let err = mailbox
            .append(sample_entry("m-bad", 1, "unknown", "worker-a"))
            .expect_err("invalid status must fail");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let mut bad_key = sample_entry("m-key", 2, "done", "worker-a");
        bad_key.metadata.insert("BAD KEY".into(), "x".into());
        assert_eq!(
            mailbox.append(bad_key).expect_err("bad key").code(),
            tonic::Code::InvalidArgument
        );
    }
}
