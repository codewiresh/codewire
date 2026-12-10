//! Offline verified account record (`account.json`) saved beside `config.json`.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{
    CODEWIRE_API_KEY_ENV, ConfigError, Env, ResolvePaths, harden_dir, normalize_server_url,
    oauth_credentials_path, same_server_url, servers, sync_directory, trim_opt,
};

/// The account a `cw login` verified, kept beside the platform config: its
/// server and user id, nothing secret. A separate file, so a `cw` that
/// predates it still reads `config.json`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SavedAccount {
    pub server_url: String,
    pub user_id: String,
}

pub(crate) const ACCOUNT_FILE: &str = "account.json";

/// Read `account.json` from `dir` when present and valid.
pub fn load_account(config_dir: &Path) -> Option<SavedAccount> {
    let data = fs::read(config_dir.join(ACCOUNT_FILE)).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Write `account.json` atomically: a private temporary file, synced, then
/// renamed over the old one and the directory synced, so a reader sees the
/// old record or the new one, never part of either.
pub fn save_account(config_dir: &Path, account: &SavedAccount) -> Result<(), ConfigError> {
    let path = config_dir.join(ACCOUNT_FILE);
    fs::create_dir_all(config_dir).map_err(|reason| ConfigError::CreateConfigDir {
        path: config_dir.to_path_buf(),
        reason,
    })?;
    harden_dir(config_dir)?;
    let mut data =
        serde_json::to_vec_pretty(account).map_err(|reason| ConfigError::SerializePlatform {
            path: path.clone(),
            reason,
        })?;
    data.push(b'\n');
    let temporary = config_dir.join(format!(
        ".{ACCOUNT_FILE}.{}.tmp",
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

pub fn delete_account(config_dir: &Path) -> Result<(), ConfigError> {
    let path = config_dir.join(ACCOUNT_FILE);
    match fs::remove_file(&path) {
        Ok(()) => {
            sync_directory(config_dir).map_err(|reason| ConfigError::WriteConfig { path, reason })
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(reason) => Err(ConfigError::WriteConfig { path, reason }),
    }
}

/// A platform account read from local login state alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAccount {
    pub server_url: String,
    pub organization_id: String,
    pub user_id: String,
}

/// The platform account this `cw` is signed in to, read from local login
/// state only, with no network call: the saved OAuth login, its verified
/// account record and its default organization, for the server in use.
/// `None` when an API key is in use, the server is overridden to another
/// one without a saved login, the saved login is absent, or any part is
/// missing, unreadable or not a value the supervisor accepts (1 to 256
/// characters, no control characters, no surrounding space): never an error,
/// so a capture or restore carries on with no account.
pub fn local_account(
    explicit_server: Option<String>,
    paths: &ResolvePaths,
    env: &impl Env,
) -> Option<LocalAccount> {
    if trim_opt(env.var(CODEWIRE_API_KEY_ENV)).is_some() {
        return None;
    }
    let resolved = servers::resolve_saved_entry(explicit_server, paths, env).ok()??;
    let config = resolved.config?;
    let server_url = normalize_server_url(&config.server_url);
    if !oauth_credentials_path(&resolved.dir).is_file() {
        return None;
    }
    let account = load_account(&resolved.dir)?;
    let organization_id = config.default_org;
    let user_id = account.user_id;
    if !same_server_url(&account.server_url, &server_url)
        || ![&server_url, &organization_id, &user_id]
            .into_iter()
            .all(|value| valid_account_value(value))
    {
        return None;
    }
    Some(LocalAccount {
        server_url,
        organization_id,
        user_id,
    })
}

/// The supervisor's rule for each part of a recorded platform account.
fn valid_account_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.trim() == value
        && !value.chars().any(char::is_control)
}
