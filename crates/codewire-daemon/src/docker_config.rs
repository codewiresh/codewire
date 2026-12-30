//! Managed Docker registry configuration (`~/.docker/config.json`) and
//! `docker-credential-codewire` helper protocol (#5967;
//! docs/dev/SECRETS-AND-CREDENTIALS.md, "Guest Docker projection and trust").
//!
//! Security boundaries:
//! - Only placeholders (`RegistryPlaceholder`) ever enter the helper output;
//!   real registry passwords and issued bearer tokens never reach the guest.
//! - `~/.docker/config.json` is merged safely with `O_NOFOLLOW` + atomic
//!   exclusive temp-file rename (`private_files::PrivateDirectory`), keeping
//!   user-owned `auths`, `credsStore`, `HttpHeaders`, and other `credHelpers`
//!   intact.
//! - Codewire tracks which `credHelpers` keys it added in a sibling state file
//!   (`.codewire-managed-registries.json`) so `~/.docker/config.json` stays
//!   pure standard Docker JSON and stale Codewire entries are removed cleanly
//!   without ever clobbering user overrides.

use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;

use codewire_access::{
    DOCKER_CREDENTIAL_HELPER_NAME, RegistryPlaceholder, docker_config_key_for_host,
    normalize_docker_server_url,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::private_files::{Entry, FileOwner, PrivateDirectory};

const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const DOCKER_CONFIG_FILE: &str = "config.json";
const MANAGED_STATE_FILE: &str = ".codewire-managed-registries.json";
const MANAGED_ENTRIES_FILE: &str = ".codewire-registry-entries.json";
const MAX_DOCKER_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_MANAGED_STATE_BYTES: u64 = 16 * 1024;
const MAX_MANAGED_ENTRIES_BYTES: u64 = 32 * 1024;

/// What one `~/.docker/config.json` sync did. Never names secret contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DockerConfigSync {
    /// No bound registries and no stale managed entries to remove.
    Unchanged,
    /// `config.json` was created or updated with managed `credHelpers` entries.
    Updated,
    /// Stale Codewire `credHelpers` entries were removed.
    Cleaned,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedRegistryState {
    keys: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredDockerEntry {
    registry_host: String,
    username: String,
    placeholder: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedRegistryEntries {
    entries: Vec<StoredDockerEntry>,
}

/// Manages Codewire's `credHelpers` entries inside a Docker config directory
/// (typically `~/.docker`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerRegistryConfig {
    directory: PathBuf,
    owner: Option<FileOwner>,
}

impl DockerRegistryConfig {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            owner: None,
        }
    }

    /// Create and validate the Docker config directory and its files as
    /// `owner` (used in local VMs where the guest daemon runs as root on
    /// behalf of the workload user).
    pub fn for_owner(mut self, owner: FileOwner) -> Self {
        self.owner = Some(owner);
        self
    }

    pub fn with_owner(mut self, owner: Option<FileOwner>) -> Self {
        self.owner = owner;
        self
    }

    fn open_directory(&self, create: bool) -> io::Result<Option<PrivateDirectory>> {
        let Some(parent) = self.directory.parent() else {
            return Err(foreign_owner());
        };
        let Some(leaf) = self.directory.file_name().and_then(|name| name.to_str()) else {
            return Err(foreign_owner());
        };
        let parent_dir = match PrivateDirectory::open_home_for(parent, self.owner) {
            Ok(Some(dir)) => dir,
            Ok(None) => return Err(foreign_owner()),
            Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if create {
            let child = parent_dir
                .open_or_create_child(leaf, DIRECTORY_MODE)?
                .ok_or_else(foreign_owner)?;
            child.set_mode(DIRECTORY_MODE)?;
            Ok(Some(child))
        } else {
            match parent_dir.open_child(leaf) {
                Ok(Some(child)) => Ok(Some(child)),
                Ok(None) => Err(foreign_owner()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
            }
        }
    }

    /// Converge `config.json`'s `credHelpers` entries to include every key in
    /// `managed_keys` pointing to `"codewire"` and remove any previously
    /// managed key that is no longer selected (only while it still points to
    /// `"codewire"`). Preserves all user-owned Docker configuration fields.
    pub fn sync(&self, managed_keys: &[String]) -> io::Result<DockerConfigSync> {
        let desired: BTreeSet<String> = managed_keys.iter().cloned().collect();
        let directory = if desired.is_empty() {
            match self.open_directory(false)? {
                Some(directory) => directory,
                None => return Ok(DockerConfigSync::Unchanged),
            }
        } else {
            self.open_directory(true)?.ok_or_else(foreign_owner)?
        };

        let previous = read_managed_state(&directory)?;
        if desired.is_empty() && previous.is_empty() {
            return Ok(DockerConfigSync::Unchanged);
        }

        let (mut root, config_existed) = read_docker_config(&directory)?;
        let mut changed = false;

        // Remove stale Codewire-managed keys without touching user overrides.
        if let Some(Value::Object(helpers)) = root.get_mut("credHelpers") {
            for old_key in &previous {
                if !desired.contains(old_key)
                    && helpers
                        .get(old_key)
                        .and_then(Value::as_str)
                        .is_some_and(|val| val == DOCKER_CREDENTIAL_HELPER_NAME)
                {
                    helpers.remove(old_key);
                    changed = true;
                }
            }
            if helpers.is_empty() && desired.is_empty() {
                root.remove("credHelpers");
                changed = true;
            }
        }

        // Insert or update desired Codewire-managed keys.
        if !desired.is_empty() {
            let helpers = match root.get_mut("credHelpers") {
                Some(Value::Object(map)) => map,
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Docker config.json has a non-object credHelpers field",
                    ));
                }
                None => {
                    root.insert("credHelpers".to_owned(), Value::Object(Map::new()));
                    let Some(Value::Object(map)) = root.get_mut("credHelpers") else {
                        unreachable!("credHelpers was just inserted as an object");
                    };
                    map
                }
            };
            for key in &desired {
                let already_set = helpers
                    .get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|val| val == DOCKER_CREDENTIAL_HELPER_NAME);
                if !already_set {
                    helpers.insert(
                        key.clone(),
                        Value::String(DOCKER_CREDENTIAL_HELPER_NAME.to_owned()),
                    );
                    changed = true;
                }
            }
        }

        if desired.is_empty() {
            directory.unlink(MANAGED_STATE_FILE)?;
            if config_existed && changed {
                let bytes = serialize_pretty(&root)?;
                write_file_atomically(&directory, DOCKER_CONFIG_FILE, &bytes)?;
                return Ok(DockerConfigSync::Cleaned);
            }
            return Ok(DockerConfigSync::Cleaned);
        }

        let state_bytes = serde_json::to_vec(&ManagedRegistryState {
            keys: desired.into_iter().collect(),
        })
        .map_err(io::Error::other)?;
        write_file_atomically(&directory, MANAGED_STATE_FILE, &state_bytes)?;

        if changed || !config_existed {
            let bytes = serialize_pretty(&root)?;
            write_file_atomically(&directory, DOCKER_CONFIG_FILE, &bytes)?;
            Ok(DockerConfigSync::Updated)
        } else {
            Ok(DockerConfigSync::Unchanged)
        }
    }

    /// Converge both `~/.docker/config.json` `credHelpers` entries and the
    /// private `0600` placeholder table read by `docker-credential-codewire`.
    /// Never writes a real password or issued bearer token; unlinks the table
    /// immediately when `entries` is empty.
    pub fn sync_with_entries(
        &self,
        entries: &[DockerCredentialEntry],
    ) -> io::Result<DockerConfigSync> {
        let keys: Vec<String> = entries
            .iter()
            .map(|entry| docker_config_key_for_host(&entry.registry_host).to_owned())
            .collect();
        let outcome = self.sync(&keys)?;
        if entries.is_empty() {
            if let Some(directory) = self.open_directory(false)? {
                directory.unlink(MANAGED_ENTRIES_FILE)?;
            }
            return Ok(outcome);
        }
        let directory = self.open_directory(true)?.ok_or_else(foreign_owner)?;
        let stored = ManagedRegistryEntries {
            entries: entries
                .iter()
                .map(|entry| StoredDockerEntry {
                    registry_host: entry.registry_host.clone(),
                    username: entry.username.clone(),
                    placeholder: entry.placeholder.as_str().to_owned(),
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&stored).map_err(io::Error::other)?;
        write_file_atomically(&directory, MANAGED_ENTRIES_FILE, &bytes)?;
        Ok(outcome)
    }

    /// Read the active per-environment placeholder entries for
    /// `docker-credential-codewire get`, failing closed on symlinks, foreign
    /// ownership, or malformed placeholders.
    pub fn read_entries(&self) -> io::Result<Vec<DockerCredentialEntry>> {
        let Some(directory) = self.open_directory(false)? else {
            return Ok(Vec::new());
        };
        match directory.read(MANAGED_ENTRIES_FILE, MAX_MANAGED_ENTRIES_BYTES)? {
            Entry::Absent => Ok(Vec::new()),
            Entry::Foreign => Err(foreign_owner()),
            Entry::Owned(file) => {
                let stored: ManagedRegistryEntries = serde_json::from_slice(&file.contents)
                    .map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("managed registry entries are invalid: {error}"),
                        )
                    })?;
                let mut out = Vec::with_capacity(stored.entries.len());
                for item in stored.entries {
                    let placeholder =
                        RegistryPlaceholder::parse(&item.placeholder).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "managed registry entry has an invalid placeholder",
                            )
                        })?;
                    out.push(DockerCredentialEntry {
                        registry_host: item.registry_host,
                        username: item.username,
                        placeholder,
                    });
                }
                Ok(out)
            }
        }
    }
}

/// One bound registry credential entry exposed to `docker-credential-codewire`.
/// Holds only the non-secret username and per-environment placeholder, never a
/// real password or issued token.
#[derive(Clone, Debug)]
pub struct DockerCredentialEntry {
    pub registry_host: String,
    pub username: String,
    pub placeholder: RegistryPlaceholder,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DockerHelperError {
    #[error("credentials not found in native keychain")]
    NotFound,
    #[error("docker-credential-codewire is read-only and does not support '{0}'")]
    UnsupportedAction(String),
    #[error("unknown docker-credential-codewire action '{0}'")]
    InvalidAction(String),
}

#[derive(Serialize)]
struct DockerHelperResponse<'a> {
    #[serde(rename = "ServerURL")]
    server_url: &'a str,
    #[serde(rename = "Username")]
    username: &'a str,
    #[serde(rename = "Secret")]
    secret: &'a str,
}

/// Pure handler for the Docker credential helper CLI protocol
/// (`docker-credential-codewire get|store|erase|list`).
///
/// - `get`: normalizes the `ServerURL` on stdin and returns JSON containing
///   the non-secret username and static `cwp1_` placeholder if and only if
///   the normalized host matches one of `entries`.
/// - `store`, `erase`, `list`: explicitly refused so credentials are never
///   written inside the environment or enumerated unexpectedly.
pub fn handle_docker_credential_helper(
    action: &str,
    stdin: &str,
    entries: &[DockerCredentialEntry],
) -> Result<String, DockerHelperError> {
    match action {
        "get" => {
            let server_url = stdin.trim();
            let normalized =
                normalize_docker_server_url(server_url).ok_or(DockerHelperError::NotFound)?;
            let entry = entries
                .iter()
                .find(|entry| entry.registry_host == normalized)
                .ok_or(DockerHelperError::NotFound)?;
            let payload = DockerHelperResponse {
                server_url,
                username: &entry.username,
                secret: entry.placeholder.as_str(),
            };
            serde_json::to_string(&payload).map_err(|_| DockerHelperError::NotFound)
        }
        "store" | "erase" | "list" => Err(DockerHelperError::UnsupportedAction(action.to_owned())),
        other => Err(DockerHelperError::InvalidAction(other.to_owned())),
    }
}

fn read_docker_config(directory: &PrivateDirectory) -> io::Result<(Map<String, Value>, bool)> {
    match directory.read(DOCKER_CONFIG_FILE, MAX_DOCKER_CONFIG_BYTES)? {
        Entry::Absent => Ok((Map::new(), false)),
        Entry::Foreign => Err(foreign_owner()),
        Entry::Owned(file) => {
            let parsed: Value = serde_json::from_slice(&file.contents).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Docker config.json is not valid JSON: {error}"),
                )
            })?;
            match parsed {
                Value::Object(map) => Ok((map, true)),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Docker config.json root must be a JSON object",
                )),
            }
        }
    }
}

fn read_managed_state(directory: &PrivateDirectory) -> io::Result<BTreeSet<String>> {
    match directory.read(MANAGED_STATE_FILE, MAX_MANAGED_STATE_BYTES)? {
        Entry::Absent => Ok(BTreeSet::new()),
        Entry::Foreign => Err(foreign_owner()),
        Entry::Owned(file) => {
            let state: ManagedRegistryState =
                serde_json::from_slice(&file.contents).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("managed registry state is invalid: {error}"),
                    )
                })?;
            Ok(state.keys.into_iter().collect())
        }
    }
}

fn serialize_pretty(root: &Map<String, Value>) -> io::Result<Vec<u8>> {
    let mut bytes =
        serde_json::to_vec_pretty(&Value::Object(root.clone())).map_err(io::Error::other)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_file_atomically(
    directory: &PrivateDirectory,
    name: &str,
    contents: &[u8],
) -> io::Result<()> {
    let temporary = format!(".{name}.{}.tmp", std::process::id());
    directory.unlink(&temporary)?;
    directory.write_new(&temporary, contents, FILE_MODE)?;
    if let Err(error) = directory.rename(&temporary, name) {
        // Best-effort cleanup of the staged file on rename failure.
        let _ = directory.unlink(&temporary);
        return Err(error);
    }
    Ok(())
}

fn foreign_owner() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Docker config directory or file is not owned by the current user or is a symlink",
    )
}

#[cfg(test)]
mod tests;
