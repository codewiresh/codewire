//! Reads the host's saved public `https` server origin from the CLI config
//! directory so the supervisor can hand it to a local VM guest as
//! `CODEWIRE_SANDBOX_SERVER_URL` (#5103).
//!
//! Reads only `servers.json` and `config.json` (never `credentials.json`).
//! Anything that is not an absolute `https` origin without userinfo, path,
//! query, or fragment is ignored.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

const SERVERS_FILE: &str = "servers.json";
const CONFIG_FILE: &str = "config.json";
const SERVERS_VERSION: u32 = 1;
const MAX_CONFIG_FILE_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
struct ServersIndex {
    version: u32,
    #[serde(default)]
    active: Option<String>,
    #[serde(default)]
    servers: BTreeMap<String, ServerSlot>,
}

#[derive(Deserialize)]
struct ServerSlot {
    dir: String,
}

#[derive(Deserialize)]
struct SavedPlatformConfig {
    #[serde(default)]
    server_url: String,
}

/// Returns the host's active saved public `https` server origin, or `None`
/// when absent, unreadable, or not an absolute `https` origin.
pub(in crate::supervisor) fn saved_sandbox_server_url(
    platform_config_dir: &Path,
) -> Option<String> {
    let config_dir = active_server_dir(platform_config_dir)?;
    let bytes = read_bounded(&config_dir.join(CONFIG_FILE))?;
    let config: SavedPlatformConfig = serde_json::from_slice(&bytes).ok()?;
    let origin = codewire_daemon_proto::sandbox_server_origin(config.server_url.trim())?;
    (origin.len() <= codewire_vmm_guest_probe::MAX_SANDBOX_SERVER_URL_BYTES)
        .then(|| origin.to_owned())
}

fn active_server_dir(platform_config_dir: &Path) -> Option<PathBuf> {
    let index_path = platform_config_dir.join(SERVERS_FILE);
    let bytes = match fs::read(&index_path) {
        Ok(bytes) if bytes.len() <= MAX_CONFIG_FILE_BYTES => bytes,
        Ok(_) => return None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Some(platform_config_dir.to_path_buf());
        }
        Err(_) => return None,
    };
    let index: ServersIndex = serde_json::from_slice(&bytes).ok()?;
    if index.version != SERVERS_VERSION {
        return None;
    }
    let active = index.active.as_deref()?;
    let slot = index.servers.get(active)?;
    resolve_slot_dir(platform_config_dir, &slot.dir)
}

fn resolve_slot_dir(platform_config_dir: &Path, rel_dir: &str) -> Option<PathBuf> {
    if rel_dir == "." {
        return Some(platform_config_dir.to_path_buf());
    }
    let id = rel_dir.strip_prefix("servers/")?;
    if id.is_empty() || id == "." || id == ".." || id.contains(['/', '\\', '\0']) {
        return None;
    }
    Some(platform_config_dir.join("servers").join(id))
}

fn read_bounded(path: &Path) -> Option<Vec<u8>> {
    let bytes = fs::read(path).ok()?;
    (bytes.len() <= MAX_CONFIG_FILE_BYTES).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_legacy_root_config_https_origin() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("config.json"),
            r#"{"server_url":"https://codewire-dev.sh/","default_org":"acme"}"#,
        )
        .unwrap();

        assert_eq!(
            saved_sandbox_server_url(dir.path()).as_deref(),
            Some("https://codewire-dev.sh")
        );
    }

    #[test]
    fn reads_active_multi_server_slot_only() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("config.json"),
            r#"{"server_url":"https://codewire.sh"}"#,
        )
        .unwrap();
        let dev_dir = dir.path().join("servers").join("dev");
        fs::create_dir_all(&dev_dir).unwrap();
        fs::write(
            dev_dir.join("config.json"),
            r#"{"server_url":"https://codewire-dev.sh:8443"}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("servers.json"),
            r#"{"version":1,"active":"dev","servers":{"prod":{"dir":"."},"dev":{"dir":"servers/dev"}}}"#,
        )
        .unwrap();

        assert_eq!(
            saved_sandbox_server_url(dir.path()).as_deref(),
            Some("https://codewire-dev.sh:8443")
        );
    }

    #[test]
    fn rejects_non_https_credentialed_and_non_origin_urls() {
        for bad in [
            "",
            "http://codewire.sh",
            "http://localhost:8080",
            "https://user@codewire.sh",
            "https://user:secret@codewire.sh",
            "https://codewire.sh/api",
            "https://codewire.sh?token=secret",
            "https://codewire.sh#frag",
            "https://Codewire.sh",
        ] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(
                dir.path().join("config.json"),
                serde_json::json!({ "server_url": bad }).to_string(),
            )
            .unwrap();
            assert_eq!(saved_sandbox_server_url(dir.path()), None, "{bad:?}");
        }
    }

    #[test]
    fn refuses_slot_path_traversal_and_missing_config() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(saved_sandbox_server_url(dir.path()), None);

        fs::write(
            dir.path().join("servers.json"),
            r#"{"version":1,"active":"evil","servers":{"evil":{"dir":"servers/.."}}}"#,
        )
        .unwrap();
        assert_eq!(saved_sandbox_server_url(dir.path()), None);

        fs::write(
            dir.path().join("servers.json"),
            r#"{"version":1,"active":"evil","servers":{"evil":{"dir":"/etc"}}}"#,
        )
        .unwrap();
        assert_eq!(saved_sandbox_server_url(dir.path()), None);
    }
}
