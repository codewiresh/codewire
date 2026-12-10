//! Multi-server CLI configuration (`servers.json` and `servers/<id>/`).
//!
//! `docs/dev/AUTH-POLICY.md` ("CLI multi-server sign-ins") and journey
//! `docs/journeys/cli-servers.md` (#7534) define the invariants:
//! - Each saved server sign-in owns one directory holding `config.json`,
//!   `credentials.json` (`credentials.json.lock`), `account.json`, optional
//!   `deployment-ca.pem`, and `completion/` cache. Rotating OAuth tokens are
//!   never duplicated across paths.
//! - When `servers.json` is absent, `cw` reads and writes the root
//!   `CW_CONFIG_DIR` unchanged. Adding a second server adopts an existing root
//!   sign-in in place as `dir: "."` and places additional entries under
//!   `servers/<id>/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

use super::{
    ACCOUNT_FILE, CODEWIRE_API_URL_ENV, CODEWIRE_SERVER_URL_ENV, ConfigError, DEPLOYMENT_CA_FILE,
    Env, PlatformConfig, ResolvePaths, SavedAccount, delete_account, delete_deployment_ca,
    delete_platform_config, derive_hosted_mesh_url_for_server, harden_dir, load_account,
    load_platform_config, non_empty, normalize_server_url, oauth_credentials_path, same_mesh_url,
    same_server_url, sandbox_server_url, sync_directory, trim_opt,
};

pub const CODEWIRE_SERVER_ENV: &str = "CODEWIRE_SERVER";
pub const SERVERS_FILE: &str = "servers.json";
pub const SERVERS_DIR: &str = "servers";
const SERVERS_VERSION: u32 = 1;
const MAX_ALIAS_LEN: usize = 63;
const DEFAULT_HOSTED_SERVER_URL: &str = "https://codewire.sh";

/// Validated CLI server alias (`[a-z0-9][a-z0-9._-]{0,62}`, ending in
/// `[a-z0-9]`, with no `..`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerAlias(String);

impl ServerAlias {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let trimmed = raw.trim();
        if trimmed != raw || trimmed.is_empty() || trimmed.len() > MAX_ALIAS_LEN {
            return Err(invalid_alias(raw));
        }
        if trimmed.contains("://") {
            return Err(ConfigError::InvalidServerAlias {
                reason: format!(
                    "server name {raw:?} looks like a URL; pass the URL to `-s` and a short name to `--as`"
                ),
            });
        }
        let bytes = trimmed.as_bytes();
        let edge_ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let body_ok =
            |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_');
        if trimmed.contains("..")
            || !bytes.first().copied().is_some_and(edge_ok)
            || !bytes.last().copied().is_some_and(edge_ok)
            || !bytes.iter().copied().all(body_ok)
        {
            return Err(invalid_alias(raw));
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServerAlias {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn invalid_alias(raw: &str) -> ConfigError {
    ConfigError::InvalidServerAlias {
        reason: format!(
            "server name {raw:?} must be 1–63 lowercase letters, digits, '.', '-' or '_', starting and ending with a letter or digit"
        ),
    }
}

/// Deterministic default alias derived from a server URL's host (and
/// non-default port when present), e.g. `codewire-dev.sh` or `127.0.0.1-8443`.
pub fn default_alias_for_url(raw_url: &str) -> Option<ServerAlias> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let raw_host = parsed.host_str()?.to_ascii_lowercase();
    let cleaned_host: String = raw_host
        .trim_matches(['[', ']'])
        .chars()
        .map(|ch| {
            if ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let collapsed = collapse_dots_and_edges(&cleaned_host);
    let base = if collapsed.is_empty() {
        "server".to_owned()
    } else {
        collapsed
    };
    let candidate = match parsed.port() {
        Some(port) => {
            let suffix = format!("-{port}");
            let max_base = MAX_ALIAS_LEN.saturating_sub(suffix.len()).max(1);
            let prefix = trim_alias_edges(&base[..base.len().min(max_base)]);
            if prefix.is_empty() {
                format!("server{suffix}")
            } else {
                format!("{prefix}{suffix}")
            }
        }
        None => trim_alias_edges(&base[..base.len().min(MAX_ALIAS_LEN)]).to_owned(),
    };
    ServerAlias::parse(&candidate).ok()
}

fn collapse_dots_and_edges(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dot = false;
    for ch in input.chars() {
        if ch == '.' {
            if !prev_dot {
                out.push('.');
            }
            prev_dot = true;
        } else {
            prev_dot = false;
            out.push(ch);
        }
    }
    trim_alias_edges(&out).to_owned()
}

fn trim_alias_edges(input: &str) -> &str {
    input.trim_matches(|ch: char| !(ch.is_ascii_lowercase() || ch.is_ascii_digit()))
}

/// How `-s` / `--server` or `CODEWIRE_SERVER` names a target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerSelector {
    Url(String),
    Alias(ServerAlias),
}

impl ServerSelector {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let trimmed = raw.trim();
        if trimmed.contains("://") || trimmed.contains('/') {
            return Ok(Self::Url(trimmed.to_owned()));
        }
        ServerAlias::parse(trimmed).map(Self::Alias)
    }
}

pub fn unknown_server_alias_message(name: &str) -> String {
    if name.contains('.') {
        format!(
            "no saved server is named {name:?} (for a URL, write `https://{name}`; run `cw server list` to see saved servers)"
        )
    } else {
        format!(
            "no saved server is named {name:?} (run `cw server list` to see saved servers, or `cw login -s https://… --as {name}` to add it)"
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServersIndex {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<String>,
    #[serde(default)]
    pub servers: BTreeMap<String, ServerSlot>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerSlot {
    pub dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedServerEntry {
    pub alias: ServerAlias,
    /// True when named in `servers.json`; false when derived from legacy root `config.json`.
    pub explicit_alias: bool,
    pub rel_dir: String,
    pub dir: PathBuf,
    pub is_active: bool,
    pub config: Option<PlatformConfig>,
    pub has_oauth_credentials: bool,
    pub account: Option<SavedAccount>,
    pub account_label: Option<String>,
}

impl SavedServerEntry {
    pub fn server_url(&self) -> Option<&str> {
        self.config
            .as_ref()
            .map(|cfg| cfg.server_url.trim())
            .filter(|url| !url.is_empty())
    }

    pub fn default_org(&self) -> Option<&str> {
        self.config
            .as_ref()
            .map(|cfg| cfg.default_org.trim())
            .filter(|org| !org.is_empty())
    }

    pub fn is_signed_in(&self) -> bool {
        self.server_url().is_some() && self.has_oauth_credentials
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SavedServersView {
    pub has_index: bool,
    pub active: Option<ServerAlias>,
    pub entries: Vec<SavedServerEntry>,
}

impl SavedServersView {
    pub fn active_entry(&self) -> Option<&SavedServerEntry> {
        self.entries.iter().find(|entry| entry.is_active)
    }

    pub fn by_alias(&self, alias: &ServerAlias) -> Option<&SavedServerEntry> {
        self.entries.iter().find(|entry| &entry.alias == alias)
    }
}

pub fn load_servers_index(config_dir: &Path) -> Result<Option<ServersIndex>, ConfigError> {
    let path = config_dir.join(SERVERS_FILE);
    let data = match fs::read(&path) {
        Ok(data) => data,
        Err(reason) if reason.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(reason) => return Err(ConfigError::ReadConfig { path, reason }),
    };
    let index: ServersIndex =
        serde_json::from_slice(&data).map_err(|reason| ConfigError::ParsePlatform {
            path: path.clone(),
            reason,
        })?;
    validate_servers_index(&path, &index)?;
    Ok(Some(index))
}

fn validate_servers_index(path: &Path, index: &ServersIndex) -> Result<(), ConfigError> {
    if index.version != SERVERS_VERSION {
        return Err(ConfigError::InvalidServersIndex {
            path: path.to_path_buf(),
            reason: format!("unsupported version {}", index.version),
        });
    }
    let mut seen_dirs = BTreeSet::new();
    for (name, slot) in &index.servers {
        ServerAlias::parse(name).map_err(|_| ConfigError::InvalidServersIndex {
            path: path.to_path_buf(),
            reason: format!("invalid server alias {name:?}"),
        })?;
        validate_slot_dir(path, &slot.dir)?;
        if !seen_dirs.insert(slot.dir.as_str()) {
            return Err(ConfigError::InvalidServersIndex {
                path: path.to_path_buf(),
                reason: format!("duplicate server directory {:?}", slot.dir),
            });
        }
    }
    if let Some(active) = &index.active
        && !index.servers.contains_key(active)
    {
        return Err(ConfigError::InvalidServersIndex {
            path: path.to_path_buf(),
            reason: format!("active server {active:?} is not in servers"),
        });
    }
    Ok(())
}

fn validate_slot_dir(path: &Path, dir: &str) -> Result<(), ConfigError> {
    if dir == "." {
        return Ok(());
    }
    if let Some(slug) = dir.strip_prefix("servers/")
        && ServerAlias::parse(slug).is_ok()
    {
        return Ok(());
    }
    Err(ConfigError::InvalidServersIndex {
        path: path.to_path_buf(),
        reason: format!("invalid server directory {dir:?}"),
    })
}

pub fn save_servers_index(config_dir: &Path, index: &ServersIndex) -> Result<(), ConfigError> {
    let path = config_dir.join(SERVERS_FILE);
    validate_servers_index(&path, index)?;
    fs::create_dir_all(config_dir).map_err(|reason| ConfigError::CreateConfigDir {
        path: config_dir.to_path_buf(),
        reason,
    })?;
    harden_dir(config_dir)?;
    let mut data =
        serde_json::to_vec_pretty(index).map_err(|reason| ConfigError::SerializePlatform {
            path: path.clone(),
            reason,
        })?;
    data.push(b'\n');
    let temporary = config_dir.join(format!(
        ".{SERVERS_FILE}.{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let written = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, &path)?;
        sync_directory(config_dir)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary); // Best effort cleanup after a failed write.
    }
    written.map_err(|reason| ConfigError::WriteConfig { path, reason })
}

pub fn delete_servers_index(config_dir: &Path) -> Result<(), ConfigError> {
    let path = config_dir.join(SERVERS_FILE);
    match fs::remove_file(&path) {
        Ok(()) => {
            sync_directory(config_dir).map_err(|reason| ConfigError::WriteConfig { path, reason })
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(reason) => Err(ConfigError::WriteConfig { path, reason }),
    }
}

fn slot_path(config_dir: &Path, rel_dir: &str) -> PathBuf {
    if rel_dir == "." {
        config_dir.to_path_buf()
    } else {
        config_dir.join(rel_dir)
    }
}

fn load_optional_platform_config(dir: &Path) -> Result<Option<PlatformConfig>, ConfigError> {
    match load_platform_config(dir) {
        Ok(config) => Ok(Some(config)),
        Err(ConfigError::ReadConfig { reason, .. })
            if reason.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub fn list_saved_servers(config_dir: &Path) -> Result<SavedServersView, ConfigError> {
    if let Some(index) = load_servers_index(config_dir)? {
        let active = index
            .active
            .as_deref()
            .map(ServerAlias::parse)
            .transpose()?;
        let mut entries = Vec::with_capacity(index.servers.len());
        for (name, slot) in &index.servers {
            let alias = ServerAlias::parse(name)?;
            let dir = slot_path(config_dir, &slot.dir);
            let config = load_optional_platform_config(&dir)?;
            let has_oauth_credentials = oauth_credentials_path(&dir).is_file();
            let account = load_account(&dir);
            let is_active = active.as_ref() == Some(&alias);
            entries.push(SavedServerEntry {
                alias,
                explicit_alias: true,
                rel_dir: slot.dir.clone(),
                dir,
                is_active,
                config,
                has_oauth_credentials,
                account,
                account_label: slot.account_label.clone(),
            });
        }
        return Ok(SavedServersView {
            has_index: true,
            active,
            entries,
        });
    }

    let Some(config) = load_optional_platform_config(config_dir)? else {
        return Ok(SavedServersView::default());
    };
    let alias = default_alias_for_url(&config.server_url)
        .unwrap_or_else(|| ServerAlias("default".to_owned()));
    let has_oauth_credentials = oauth_credentials_path(config_dir).is_file();
    let account = load_account(config_dir);
    Ok(SavedServersView {
        has_index: false,
        active: Some(alias.clone()),
        entries: vec![SavedServerEntry {
            alias,
            explicit_alias: false,
            rel_dir: ".".to_owned(),
            dir: config_dir.to_path_buf(),
            is_active: true,
            config: Some(config),
            has_oauth_credentials,
            account,
            account_label: None,
        }],
    })
}

/// Reads the server override from the environment: `CODEWIRE_API_URL`, then
/// `CODEWIRE_SERVER_URL`, then `CODEWIRE_SERVER` (`<NAME_OR_URL>`).
pub fn env_server_override(env: &impl Env) -> Option<String> {
    trim_opt(env.var(CODEWIRE_API_URL_ENV))
        .or_else(|| trim_opt(env.var(CODEWIRE_SERVER_URL_ENV)))
        .or_else(|| trim_opt(env.var(CODEWIRE_SERVER_ENV)))
}

/// Find the saved entry matching `selector` (or the active entry when `None`).
pub fn resolve_saved_entry(
    explicit: Option<String>,
    paths: &ResolvePaths,
    env: &impl Env,
) -> Result<Option<SavedServerEntry>, ConfigError> {
    let view = list_saved_servers(&paths.platform_config_dir)?;
    let raw = trim_opt(explicit).or_else(|| env_server_override(env));
    let Some(raw) = raw else {
        return Ok(view.active_entry().cloned());
    };
    match ServerSelector::parse(&raw)? {
        ServerSelector::Alias(alias) => view.by_alias(&alias).cloned().map(Some).ok_or_else(|| {
            ConfigError::UnknownServerAlias {
                name: alias.0.clone(),
            }
        }),
        ServerSelector::Url(url) => match_entry_by_url(&view, &url),
    }
}

pub(crate) fn match_entry_by_url(
    view: &SavedServersView,
    url: &str,
) -> Result<Option<SavedServerEntry>, ConfigError> {
    if let Some(active) = view.active_entry()
        && active
            .server_url()
            .is_some_and(|saved| same_server_url(saved, url))
    {
        return Ok(Some(active.clone()));
    }
    let matching: Vec<&SavedServerEntry> = view
        .entries
        .iter()
        .filter(|entry| {
            entry
                .server_url()
                .is_some_and(|saved| same_server_url(saved, url))
        })
        .collect();
    match matching.as_slice() {
        [] => Ok(None),
        [sole] => Ok(Some((*sole).clone())),
        many => {
            let aliases = many
                .iter()
                .map(|entry| entry.alias.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            Err(ConfigError::AmbiguousPlatformServer {
                server_url: normalize_server_url(url),
                aliases,
            })
        }
    }
}

/// Resolve a `<NAME_OR_URL>` string to a concrete server URL using `view`.
pub fn resolve_selector_to_url(raw: &str, view: &SavedServersView) -> Result<String, ConfigError> {
    match ServerSelector::parse(raw)? {
        ServerSelector::Url(url) => Ok(url),
        ServerSelector::Alias(alias) => {
            let entry = view
                .by_alias(&alias)
                .ok_or_else(|| ConfigError::UnknownServerAlias {
                    name: alias.0.clone(),
                })?;
            entry
                .server_url()
                .and_then(|url| non_empty(normalize_server_url(url)))
                .ok_or_else(|| ConfigError::IncompletePlatformConfig {
                    path: entry.dir.join("config.json"),
                })
        }
    }
}

/// The active server's directory on disk (`config_dir` when `servers.json` is
/// absent). Used by host-side OIDC token minting (`NativeLocalIdentityClient`).
pub fn active_server_dir(config_dir: &Path) -> Result<PathBuf, ConfigError> {
    match load_servers_index(config_dir)? {
        None => Ok(config_dir.to_path_buf()),
        Some(index) => {
            let Some(active) = index.active.as_deref() else {
                return Err(missing_root_config_error(config_dir));
            };
            let Some(slot) = index.servers.get(active) else {
                return Err(ConfigError::InvalidServersIndex {
                    path: config_dir.join(SERVERS_FILE),
                    reason: format!("active server {active:?} is not in servers"),
                });
            };
            Ok(slot_path(config_dir, &slot.dir))
        }
    }
}

/// Resolve the host directory holding the saved OAuth credentials bound by a
/// local VM (`PlatformCredentialBinding`), matching `server_url` and, when
/// multiple aliases share `server_url`, `creator_user_id` from `account.json`.
pub fn resolve_bound_server_dir(
    config_dir: &Path,
    server_url: &str,
    creator_user_id: &str,
) -> Result<PathBuf, ConfigError> {
    let Some(_index) = load_servers_index(config_dir)? else {
        return Ok(config_dir.to_path_buf());
    };
    let view = list_saved_servers(config_dir)?;
    let candidates: Vec<&SavedServerEntry> = view
        .entries
        .iter()
        .filter(|entry| {
            entry.has_oauth_credentials
                && entry
                    .server_url()
                    .is_some_and(|saved| same_server_url(saved, server_url))
        })
        .collect();
    if candidates.len() == 1 {
        return Ok(candidates[0].dir.clone());
    }
    let by_creator: Vec<&SavedServerEntry> = candidates
        .iter()
        .copied()
        .filter(|entry| {
            entry
                .account
                .as_ref()
                .is_some_and(|acct| acct.user_id == creator_user_id)
        })
        .collect();
    if let [matched] = by_creator.as_slice() {
        return Ok(matched.dir.clone());
    }
    if let Some(active) = candidates.iter().copied().find(|entry| entry.is_active) {
        return Ok(active.dir.clone());
    }
    Err(missing_root_config_error(config_dir))
}

/// Resolve the host directory for a local VM's `HostedCurrent` Mesh attachment.
pub fn resolve_hosted_mesh_server_dir(
    config_dir: &Path,
    mesh_url: &str,
    organization_id: &str,
) -> Result<PathBuf, ConfigError> {
    let Some(_index) = load_servers_index(config_dir)? else {
        return Ok(config_dir.to_path_buf());
    };
    let view = list_saved_servers(config_dir)?;
    let matches_attachment = |entry: &&SavedServerEntry| {
        entry.has_oauth_credentials
            && entry.default_org() == Some(organization_id)
            && entry
                .server_url()
                .and_then(derive_hosted_mesh_url_for_server)
                .is_some_and(|hosted| same_mesh_url(&hosted, mesh_url))
    };
    if let Some(active) = view.active_entry()
        && matches_attachment(&active)
    {
        return Ok(active.dir.clone());
    }
    let matching: Vec<&SavedServerEntry> = view.entries.iter().filter(matches_attachment).collect();
    if let [sole] = matching.as_slice() {
        return Ok(sole.dir.clone());
    }
    Err(missing_root_config_error(config_dir))
}

pub(crate) fn missing_root_config_error(config_dir: &Path) -> ConfigError {
    let path = config_dir.join("config.json");
    ConfigError::ReadConfig {
        path,
        reason: std::io::Error::from(std::io::ErrorKind::NotFound),
    }
}

/// Planned destination for `cw login` / `cw setup`, computed before device OAuth
/// runs so invalid aliases or ambiguous targets fail immediately without
/// opening a browser flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginTarget {
    pub server_url: String,
    pub sandbox: bool,
    pub target_dir: PathBuf,
    pub rel_dir: String,
    pub alias_to_activate: Option<ServerAlias>,
    pub adopt_existing_root: Option<ServerAlias>,
    pub existing_config: Option<PlatformConfig>,
}

pub fn prepare_login_target(
    explicit_server: Option<&str>,
    as_name: Option<&str>,
    paths: &ResolvePaths,
    env: &impl Env,
) -> Result<LoginTarget, ConfigError> {
    let config_dir = &paths.platform_config_dir;
    let view = list_saved_servers(config_dir)?;
    let requested_alias = as_name
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ServerAlias::parse)
        .transpose()?;
    let raw_selector = explicit_server
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| env_server_override(env));
    let selector = raw_selector
        .as_deref()
        .map(ServerSelector::parse)
        .transpose()?;

    if let Some(alias) = requested_alias {
        return prepare_named_login(config_dir, &view, alias, selector, env);
    }
    match selector {
        Some(ServerSelector::Alias(alias)) => prepare_existing_alias_login(&view, alias),
        Some(ServerSelector::Url(raw_url)) => prepare_url_login(config_dir, &view, &raw_url),
        None => prepare_default_login(config_dir, &view, env),
    }
}

fn prepare_named_login(
    config_dir: &Path,
    view: &SavedServersView,
    alias: ServerAlias,
    selector: Option<ServerSelector>,
    env: &impl Env,
) -> Result<LoginTarget, ConfigError> {
    let existing = view.has_index.then(|| view.by_alias(&alias)).flatten();
    let (server_url, sandbox) = match selector {
        Some(ServerSelector::Url(url)) => (normalize_login_url(&url)?, false),
        Some(ServerSelector::Alias(source)) => {
            let entry = view
                .by_alias(&source)
                .ok_or_else(|| ConfigError::UnknownServerAlias {
                    name: source.0.clone(),
                })?;
            let url = entry
                .server_url()
                .ok_or_else(|| ConfigError::IncompletePlatformConfig {
                    path: entry.dir.join("config.json"),
                })?;
            (normalize_server_url(url), false)
        }
        None => {
            if let Some(entry) = existing
                && let Some(url) = entry.server_url()
            {
                (normalize_server_url(url), false)
            } else if let Some(sandbox_url) = sandbox_server_url(env) {
                (sandbox_url, true)
            } else {
                (DEFAULT_HOSTED_SERVER_URL.to_owned(), false)
            }
        }
    };

    if let Some(entry) = existing {
        return Ok(LoginTarget {
            server_url,
            sandbox,
            target_dir: entry.dir.clone(),
            rel_dir: entry.rel_dir.clone(),
            alias_to_activate: Some(alias),
            adopt_existing_root: None,
            existing_config: entry.config.clone(),
        });
    }

    // Adopting a legacy root setup when `--as` is used:
    if !view.has_index
        && let Some(root) = view.entries.first()
    {
        if root
            .server_url()
            .is_some_and(|saved| same_server_url(saved, &server_url))
        {
            return Ok(LoginTarget {
                server_url,
                sandbox,
                target_dir: root.dir.clone(),
                rel_dir: ".".to_owned(),
                alias_to_activate: Some(alias),
                adopt_existing_root: None,
                existing_config: root.config.clone(),
            });
        }
        if root.alias == alias {
            return Err(ConfigError::ServerAliasInUse {
                name: alias.0,
                existing_url: root.server_url().unwrap_or_default().to_owned(),
            });
        }
        let rel_dir = allocate_slot_dir(config_dir, view, &alias);
        return Ok(LoginTarget {
            server_url,
            sandbox,
            target_dir: slot_path(config_dir, &rel_dir),
            rel_dir,
            alias_to_activate: Some(alias),
            adopt_existing_root: Some(root.alias.clone()),
            existing_config: None,
        });
    }

    let rel_dir = allocate_slot_dir(config_dir, view, &alias);
    Ok(LoginTarget {
        server_url,
        sandbox,
        target_dir: slot_path(config_dir, &rel_dir),
        rel_dir,
        alias_to_activate: Some(alias),
        adopt_existing_root: None,
        existing_config: None,
    })
}

fn prepare_existing_alias_login(
    view: &SavedServersView,
    alias: ServerAlias,
) -> Result<LoginTarget, ConfigError> {
    let entry = view
        .by_alias(&alias)
        .ok_or_else(|| ConfigError::UnknownServerAlias {
            name: alias.0.clone(),
        })?;
    let url = entry
        .server_url()
        .ok_or_else(|| ConfigError::IncompletePlatformConfig {
            path: entry.dir.join("config.json"),
        })?;
    Ok(LoginTarget {
        server_url: normalize_server_url(url),
        sandbox: false,
        target_dir: entry.dir.clone(),
        rel_dir: entry.rel_dir.clone(),
        alias_to_activate: view.has_index.then(|| entry.alias.clone()),
        adopt_existing_root: None,
        existing_config: entry.config.clone(),
    })
}

fn prepare_url_login(
    config_dir: &Path,
    view: &SavedServersView,
    raw_url: &str,
) -> Result<LoginTarget, ConfigError> {
    let server_url = normalize_login_url(raw_url)?;
    if !view.has_index {
        let Some(root) = view.entries.first() else {
            return Ok(LoginTarget {
                server_url,
                sandbox: false,
                target_dir: config_dir.to_path_buf(),
                rel_dir: ".".to_owned(),
                alias_to_activate: None,
                adopt_existing_root: None,
                existing_config: None,
            });
        };
        if root
            .server_url()
            .is_some_and(|saved| same_server_url(saved, &server_url))
        {
            return Ok(LoginTarget {
                server_url,
                sandbox: false,
                target_dir: root.dir.clone(),
                rel_dir: ".".to_owned(),
                alias_to_activate: None,
                adopt_existing_root: None,
                existing_config: root.config.clone(),
            });
        }
        let new_alias =
            default_alias_for_url(&server_url).ok_or_else(|| ConfigError::InvalidServerAlias {
                reason: format!(
                    "server address {server_url:?} needs an explicit alias; pass `--as NAME`"
                ),
            })?;
        if new_alias == root.alias {
            return Err(ConfigError::ServerAliasInUse {
                name: new_alias.0,
                existing_url: root.server_url().unwrap_or_default().to_owned(),
            });
        }
        let rel_dir = allocate_slot_dir(config_dir, view, &new_alias);
        return Ok(LoginTarget {
            server_url,
            sandbox: false,
            target_dir: slot_path(config_dir, &rel_dir),
            rel_dir,
            alias_to_activate: Some(new_alias),
            adopt_existing_root: Some(root.alias.clone()),
            existing_config: None,
        });
    }

    if let Some(matched) = match_entry_by_url(view, &server_url)? {
        return Ok(LoginTarget {
            server_url,
            sandbox: false,
            target_dir: matched.dir.clone(),
            rel_dir: matched.rel_dir,
            alias_to_activate: Some(matched.alias),
            adopt_existing_root: None,
            existing_config: matched.config,
        });
    }

    let new_alias =
        default_alias_for_url(&server_url).ok_or_else(|| ConfigError::InvalidServerAlias {
            reason: format!(
                "server address {server_url:?} needs an explicit alias; pass `--as NAME`"
            ),
        })?;
    if let Some(existing) = view.by_alias(&new_alias) {
        return Err(ConfigError::ServerAliasInUse {
            name: new_alias.0,
            existing_url: existing.server_url().unwrap_or_default().to_owned(),
        });
    }
    let rel_dir = allocate_slot_dir(config_dir, view, &new_alias);
    Ok(LoginTarget {
        server_url,
        sandbox: false,
        target_dir: slot_path(config_dir, &rel_dir),
        rel_dir,
        alias_to_activate: Some(new_alias),
        adopt_existing_root: None,
        existing_config: None,
    })
}

fn prepare_default_login(
    config_dir: &Path,
    view: &SavedServersView,
    env: &impl Env,
) -> Result<LoginTarget, ConfigError> {
    if let Some(active) = view.active_entry()
        && let Some(url) = active.server_url()
    {
        return Ok(LoginTarget {
            server_url: normalize_server_url(url),
            sandbox: false,
            target_dir: active.dir.clone(),
            rel_dir: active.rel_dir.clone(),
            alias_to_activate: view.has_index.then(|| active.alias.clone()),
            adopt_existing_root: None,
            existing_config: active.config.clone(),
        });
    }
    let (server_url, sandbox) = match sandbox_server_url(env) {
        Some(url) => (url, true),
        None => (DEFAULT_HOSTED_SERVER_URL.to_owned(), false),
    };
    if !view.has_index {
        return Ok(LoginTarget {
            server_url,
            sandbox,
            target_dir: config_dir.to_path_buf(),
            rel_dir: ".".to_owned(),
            alias_to_activate: None,
            adopt_existing_root: None,
            existing_config: None,
        });
    }
    prepare_url_login(config_dir, view, &server_url).map(|mut target| {
        target.sandbox = sandbox;
        target
    })
}

fn normalize_login_url(raw_url: &str) -> Result<String, ConfigError> {
    let normalized = normalize_server_url(raw_url);
    if normalized.is_empty() {
        return Err(ConfigError::InvalidServerAlias {
            reason: "server URL must be non-empty".to_owned(),
        });
    }
    Ok(normalized)
}

fn allocate_slot_dir(config_dir: &Path, view: &SavedServersView, alias: &ServerAlias) -> String {
    let used: BTreeSet<&str> = view
        .entries
        .iter()
        .map(|entry| entry.rel_dir.as_str())
        .collect();
    let preferred = format!("{SERVERS_DIR}/{alias}");
    if !used.contains(preferred.as_str()) && !config_dir.join(&preferred).exists() {
        return preferred;
    }
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let max_prefix = MAX_ALIAS_LEN.saturating_sub(suffix.len() + 1).max(1);
    let prefix = trim_alias_edges(&alias.0[..alias.0.len().min(max_prefix)]);
    let base = if prefix.is_empty() { "server" } else { prefix };
    format!("{SERVERS_DIR}/{base}-{suffix}")
}

/// Commit `servers.json` after a login's files in `target.target_dir` have
/// been written. In single-server root mode (`alias_to_activate == None`),
/// `servers.json` stays absent.
pub fn commit_login_target(config_dir: &Path, target: &LoginTarget) -> Result<(), ConfigError> {
    commit_login_target_with_account(config_dir, target, None)
}

pub fn commit_login_target_with_account(
    config_dir: &Path,
    target: &LoginTarget,
    account_label: Option<&str>,
) -> Result<(), ConfigError> {
    let Some(alias) = &target.alias_to_activate else {
        return Ok(());
    };
    let mut index = load_servers_index(config_dir)?.unwrap_or(ServersIndex {
        version: SERVERS_VERSION,
        active: None,
        servers: BTreeMap::new(),
    });
    if let Some(root_alias) = &target.adopt_existing_root {
        index
            .servers
            .entry(root_alias.0.clone())
            .or_insert_with(|| ServerSlot {
                dir: ".".to_owned(),
                account_label: None,
            });
    }
    let clean_label = account_label
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
        .map(str::to_owned);
    index.servers.insert(
        alias.0.clone(),
        ServerSlot {
            dir: target.rel_dir.clone(),
            account_label: clean_label,
        },
    );
    index.active = Some(alias.0.clone());
    save_servers_index(config_dir, &index)
}

/// Switch the active server in `servers.json` to `alias`.
pub fn set_active_server(
    config_dir: &Path,
    alias: &ServerAlias,
) -> Result<SavedServerEntry, ConfigError> {
    let view = list_saved_servers(config_dir)?;
    let entry = view
        .by_alias(alias)
        .cloned()
        .ok_or_else(|| ConfigError::UnknownServerAlias {
            name: alias.0.clone(),
        })?;
    let mut index = materialize_index(&view);
    index.active = Some(alias.0.clone());
    save_servers_index(config_dir, &index)?;
    Ok(SavedServerEntry {
        is_active: true,
        explicit_alias: true,
        ..entry
    })
}

/// Rename a saved server alias in `servers.json` without moving its directory.
pub fn rename_server(
    config_dir: &Path,
    old: &ServerAlias,
    new: &ServerAlias,
) -> Result<SavedServerEntry, ConfigError> {
    let view = list_saved_servers(config_dir)?;
    let existing = view
        .by_alias(old)
        .cloned()
        .ok_or_else(|| ConfigError::UnknownServerAlias {
            name: old.0.clone(),
        })?;
    if old != new
        && let Some(conflict) = view.by_alias(new)
    {
        return Err(ConfigError::ServerAliasInUse {
            name: new.0.clone(),
            existing_url: conflict.server_url().unwrap_or_default().to_owned(),
        });
    }
    let mut index = materialize_index(&view);
    if let Some(slot) = index.servers.remove(old.as_str()) {
        index.servers.insert(new.0.clone(), slot);
    }
    if index.active.as_deref() == Some(old.as_str()) {
        index.active = Some(new.0.clone());
    }
    save_servers_index(config_dir, &index)?;
    Ok(SavedServerEntry {
        alias: new.clone(),
        explicit_alias: true,
        ..existing
    })
}

/// Remove `alias` from `servers.json` (and delete its saved files and slot
/// directory when under `servers/`). Returns the new active entry, if any.
pub fn remove_server_entry(
    config_dir: &Path,
    alias: &ServerAlias,
) -> Result<Option<SavedServerEntry>, ConfigError> {
    let view = list_saved_servers(config_dir)?;
    let entry = view
        .by_alias(alias)
        .cloned()
        .ok_or_else(|| ConfigError::UnknownServerAlias {
            name: alias.0.clone(),
        })?;
    clear_slot_files(&entry.dir)?;
    if entry.rel_dir != "." {
        let _ = fs::remove_dir_all(&entry.dir); // Best effort removal of the now-empty private slot directory.
    }
    if !view.has_index {
        return Ok(None);
    }
    let mut index = materialize_index(&view);
    index.servers.remove(alias.as_str());
    if index.servers.is_empty() {
        delete_servers_index(config_dir)?;
        let _ = fs::remove_dir(config_dir.join(SERVERS_DIR)); // Best effort cleanup when no named slots remain.
        return Ok(None);
    }
    if index.active.as_deref() == Some(alias.as_str()) {
        index.active = index.servers.keys().next().cloned();
    }
    save_servers_index(config_dir, &index)?;
    Ok(list_saved_servers(config_dir)?.active_entry().cloned())
}

fn clear_slot_files(dir: &Path) -> Result<(), ConfigError> {
    let creds = oauth_credentials_path(dir);
    for path in [
        creds.as_path(),
        &dir.join("credentials.json.lock"),
        &dir.join(ACCOUNT_FILE),
        &dir.join(DEPLOYMENT_CA_FILE),
    ] {
        if let Err(reason) = fs::remove_file(path)
            && reason.kind() != std::io::ErrorKind::NotFound
        {
            return Err(ConfigError::WriteConfig {
                path: path.to_path_buf(),
                reason,
            });
        }
    }
    delete_platform_config(dir)?;
    delete_deployment_ca(dir)?;
    delete_account(dir)?;
    Ok(())
}

fn materialize_index(view: &SavedServersView) -> ServersIndex {
    let mut servers = BTreeMap::new();
    for entry in &view.entries {
        servers.insert(
            entry.alias.0.clone(),
            ServerSlot {
                dir: entry.rel_dir.clone(),
                account_label: entry.account_label.clone(),
            },
        );
    }
    ServersIndex {
        version: SERVERS_VERSION,
        active: view.active.as_ref().map(|alias| alias.0.clone()),
        servers,
    }
}

#[cfg(test)]
mod tests;
