//! Short-lived local `name -> (org_id, environment_id)` cache for `cw exec`
//! mux fast-path lookups.
//!
//! Stores only non-secret identifiers (`server_url`, `name`, `org_id`,
//! `environment_id`, expiry) in the owner-only `PrivateRoot` socket directory
//! with `0600` permissions and a 60 s TTL matching the mux worker's hard max
//! lifetime. Authorization is still enforced on every command by the mux
//! socket's peer-UID + `auth_digest_hex` check and coordinator `EXEC` touch.

use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_cw_release::sha256::Sha256;
use codewire_local_vmm::socket_dir::{PrivateRoot, predicted};
use serde::{Deserialize, Serialize};

use crate::config;

const NAME_CACHE_PREFIX: &str = "xmux-name-";
const NAME_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct CachedExecTarget {
    server_url: String,
    name: String,
    org_id: String,
    environment_id: String,
    expires_at_unix_secs: u64,
}

fn cache_file_name(server_url: &str, org_selector: Option<&str>, name: &str) -> String {
    let normalized_server = config::normalize_server_url(server_url);
    let org_scope = org_selector.map(str::trim).unwrap_or("");
    let key = format!("cw-exec-name-v1\0{normalized_server}\0{org_scope}\0{name}");
    let digest = format!("{:x}", Sha256::digest(key.as_bytes()));
    format!("{NAME_CACHE_PREFIX}{}.json", &digest[..24])
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Looks up a fresh cached `(org_id, environment_id)` for `name` on
/// `server_url`. Returns `None` if absent, expired, unreadable, or mismatched.
pub(super) fn lookup(
    config_dir: &Path,
    server_url: &str,
    org_selector: Option<&str>,
    name: &str,
) -> Option<(String, String)> {
    lookup_at(config_dir, server_url, org_selector, name, now_unix_secs())
}

fn lookup_at(
    config_dir: &Path,
    server_url: &str,
    org_selector: Option<&str>,
    name: &str,
    now_secs: u64,
) -> Option<(String, String)> {
    let dir = predicted(config_dir);
    let _root = PrivateRoot::open(&dir).ok()?;
    let path = dir.join(cache_file_name(server_url, org_selector, name));
    let bytes = std::fs::read(&path).ok()?;
    let entry: CachedExecTarget = serde_json::from_slice(&bytes).ok()?;
    let normalized_server = config::normalize_server_url(server_url);
    if entry.expires_at_unix_secs <= now_secs
        || entry.server_url != normalized_server
        || entry.name != name
        || uuid::Uuid::parse_str(&entry.environment_id).is_err()
    {
        // Best-effort cleanup of expired or stale entry.
        let _ = std::fs::remove_file(&path);
        return None;
    }
    Some((entry.org_id, entry.environment_id))
}

/// Records `name -> (org_id, environment_id)` for [`NAME_CACHE_TTL`].
/// Best-effort: failures are ignored so exec never fails due to cache I/O.
pub(super) fn store(
    config_dir: &Path,
    server_url: &str,
    org_selector: Option<&str>,
    name: &str,
    org_id: &str,
    environment_id: &str,
) {
    store_at(
        config_dir,
        server_url,
        org_selector,
        name,
        org_id,
        environment_id,
        now_unix_secs(),
    );
}

fn store_at(
    config_dir: &Path,
    server_url: &str,
    org_selector: Option<&str>,
    name: &str,
    org_id: &str,
    environment_id: &str,
    now_secs: u64,
) {
    let dir = predicted(config_dir);
    let Ok(_root) = PrivateRoot::open(&dir) else {
        return;
    };
    let entry = CachedExecTarget {
        server_url: config::normalize_server_url(server_url),
        name: name.to_owned(),
        org_id: org_id.to_owned(),
        environment_id: environment_id.to_owned(),
        expires_at_unix_secs: now_secs.saturating_add(NAME_CACHE_TTL.as_secs()),
    };
    let Ok(payload) = serde_json::to_vec(&entry) else {
        return;
    };
    let final_name = cache_file_name(server_url, org_selector, name);
    let tmp_name = format!(".{final_name}.{:016x}.tmp", rand::random::<u64>());
    let tmp_path = dir.join(&tmp_name);
    let final_path = dir.join(&final_name);
    let Ok(mut file) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
    else {
        return;
    };
    use std::io::Write as _;
    if file.write_all(&payload).is_err() || std::fs::rename(&tmp_path, &final_path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
}

/// Removes any cached entry for `name` on `server_url`.
pub(super) fn remove(config_dir: &Path, server_url: &str, org_selector: Option<&str>, name: &str) {
    let dir = predicted(config_dir);
    if PrivateRoot::open(&dir).is_err() {
        return;
    }
    let path = dir.join(cache_file_name(server_url, org_selector, name));
    // Best-effort eviction; absence is benign.
    let _ = std::fs::remove_file(&path);
}

/// Removes all cached exec target names for `config_dir` (called on login/logout).
pub(super) fn forget_all(config_dir: &Path) {
    let dir = predicted(config_dir);
    if PrivateRoot::open(&dir).is_err() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(text) = name.to_str()
            && text.starts_with(NAME_CACHE_PREFIX)
        {
            // Best-effort logout/login cache cleanup.
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt as _;

    fn private_config_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = predicted(dir.path());
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&sock_dir)
            .unwrap();
        dir
    }

    #[test]
    fn name_cache_round_trips_expires_and_forgets() {
        let dir = private_config_dir();
        let server = "https://codewire.example.test/";
        let env_id = "11111111-2222-3333-4444-555555555555";

        store_at(dir.path(), server, None, "dev-box", "org_123", env_id, 1000);
        assert_eq!(
            lookup_at(
                dir.path(),
                "https://codewire.example.test",
                None,
                "dev-box",
                1059
            ),
            Some(("org_123".to_owned(), env_id.to_owned()))
        );
        // Different org selector does not collide.
        assert_eq!(
            lookup_at(dir.path(), server, Some("org_other"), "dev-box", 1059),
            None
        );
        // Expired at TTL boundary.
        assert_eq!(lookup_at(dir.path(), server, None, "dev-box", 1060), None);

        store_at(dir.path(), server, None, "dev-box", "org_123", env_id, 2000);
        forget_all(dir.path());
        assert_eq!(lookup_at(dir.path(), server, None, "dev-box", 2001), None);
    }
}
