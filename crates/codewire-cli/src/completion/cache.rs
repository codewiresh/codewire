//! The names cache for cloud completions (journey `complete-bounds`). It holds
//! names only: no ID, value, token or hash. One file serves one server and
//! one organization at a time, so a switch of either never offers the
//! previous one's names, and `cw login` and `cw logout` remove it, so a
//! different user never sees them either. A command line that signs in with an
//! API key reads and writes no cache: nothing ties its names to one account.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// A cached list is used as it is for this long.
pub(super) const FRESH_FOR: Duration = Duration::from_secs(30);
/// When the cloud cannot answer in time, a list this old is still offered.
pub(super) const STALE_LIMIT: Duration = Duration::from_secs(60 * 60);

const VERSION: u32 = 1;

/// What a read takes back from the file, and of each list. A cache that has
/// grown past either was not written by `cw`.
const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_NAMES: usize = 1000;

/// The names that are safe to hand to a shell: the rule every local
/// environment name follows. A hosted name is whatever the server sent, and
/// bash inserts a completion unquoted, so one with `;`, a space, `$(` or an
/// escape character would land on the user's command line.
pub(super) fn offerable(names: impl IntoIterator<Item = String>) -> Vec<String> {
    names
        .into_iter()
        .filter(|name| valid_environment_name(name))
        .take(MAX_NAMES)
        .collect()
}

/// Shell-safe filter for a specific completion family. Credentials may carry a
/// `PROVIDER/NAME` disambiguator (#4928) whose segments are each shell-safe.
pub(super) fn offerable_for(kind: Kind, names: impl IntoIterator<Item = String>) -> Vec<String> {
    names
        .into_iter()
        .filter(|name| valid_name_for(kind, name))
        .take(MAX_NAMES)
        .collect()
}

fn valid_name_for(kind: Kind, name: &str) -> bool {
    if valid_environment_name(name) {
        return true;
    }
    if kind == Kind::Credentials
        && let Some((provider, display)) = name.split_once('/')
    {
        return codewire_access::is_credential_name_provider(provider)
            && valid_environment_name(display);
    }
    false
}

/// Format `(provider, display_name)` rows for completion (#4928): bare `NAME`
/// when unique across providers, or `PROVIDER/NAME` when two providers share
/// the same name (case-insensitively). Hostile names are dropped.
pub(super) fn format_credential_names(
    entries: impl IntoIterator<Item = (String, String)>,
) -> Vec<String> {
    let entries: Vec<(String, String)> = entries.into_iter().collect();
    let mut providers_by_name: BTreeMap<String, std::collections::BTreeSet<String>> =
        BTreeMap::new();
    for (provider, display_name) in &entries {
        providers_by_name
            .entry(display_name.to_ascii_lowercase())
            .or_default()
            .insert(provider.to_ascii_lowercase());
    }
    let mut formatted = Vec::with_capacity(entries.len());
    for (provider, display_name) in entries {
        let shared = providers_by_name
            .get(&display_name.to_ascii_lowercase())
            .is_some_and(|providers| providers.len() > 1);
        let candidate = if shared {
            format!("{provider}/{display_name}")
        } else {
            display_name
        };
        if valid_name_for(Kind::Credentials, &candidate) && !formatted.contains(&candidate) {
            formatted.push(candidate);
        }
    }
    formatted.truncate(MAX_NAMES);
    formatted
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn valid_environment_name(name: &str) -> bool {
    codewire_local_vmm::valid_environment_name(name)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn valid_environment_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// A family of names the cache keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    Environments,
    Credentials,
    Profiles,
    Policies,
    Networks,
    Presets,
    Snapshots,
    Organizations,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Kind::Environments => "environments",
            Kind::Credentials => "credentials",
            Kind::Profiles => "profiles",
            Kind::Policies => "policies",
            Kind::Networks => "networks",
            Kind::Presets => "presets",
            Kind::Snapshots => "snapshots",
            Kind::Organizations => "organizations",
        }
    }
}

/// Whose names these are: a user of a server and the organization the command
/// line and the saved settings select.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Owner {
    pub(super) server: String,
    pub(super) user: String,
    pub(super) organization: String,
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    version: u32,
    server: String,
    user: String,
    organization: String,
    lists: BTreeMap<String, List>,
}

#[derive(Serialize, Deserialize)]
struct List {
    at_unix: u64,
    names: Vec<String>,
}

/// What the cache holds for one owner and family.
pub(super) enum Held {
    Fresh(Vec<String>),
    Stale(Vec<String>),
    Nothing,
}

impl Held {
    fn from_age(names: Vec<String>, age: Duration) -> Self {
        if age <= FRESH_FOR {
            Held::Fresh(names)
        } else if age <= STALE_LIMIT {
            Held::Stale(names)
        } else {
            Held::Nothing
        }
    }
}

/// Where the cache lives: beside the saved sign-in it belongs to.
pub(super) fn directory(config_dir: &Path) -> PathBuf {
    config_dir.join("completion")
}

fn file_in(directory: &Path) -> PathBuf {
    directory.join("names-v1.json")
}

fn unix(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |age| age.as_secs())
}

fn load(directory: &Path, owner: &Owner) -> Option<File> {
    let path = file_in(directory);
    if std::fs::metadata(&path).ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let file: File = serde_json::from_slice(&bytes).ok()?;
    (file.version == VERSION
        && file.server == owner.server
        && file.user == owner.user
        && file.organization == owner.organization)
        .then_some(file)
}

pub(super) fn read_in(directory: &Path, owner: &Owner, kind: Kind, now: SystemTime) -> Held {
    let Some(list) = load(directory, owner).and_then(|mut file| file.lists.remove(kind.key()))
    else {
        return Held::Nothing;
    };
    let age = Duration::from_secs(unix(now).saturating_sub(list.at_unix));
    Held::from_age(offerable_for(kind, list.names), age)
}

/// Keeps `names` for `owner`. A file that belongs to another owner is replaced,
/// never extended. Any failure leaves the cache as it was: completion has
/// nowhere to report one.
#[cfg(unix)]
pub(super) fn write_in(
    directory: &Path,
    owner: &Owner,
    kind: Kind,
    names: &[String],
    now: SystemTime,
) {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

    let mut file = load(directory, owner).unwrap_or_else(|| File {
        version: VERSION,
        server: owner.server.clone(),
        user: owner.user.clone(),
        organization: owner.organization.clone(),
        lists: BTreeMap::new(),
    });
    file.lists.insert(
        kind.key().to_owned(),
        List {
            at_unix: unix(now),
            names: offerable_for(kind, names.iter().cloned()),
        },
    );
    let Ok(bytes) = serde_json::to_vec(&file) else {
        return;
    };
    if std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .is_err()
    {
        return;
    }
    let target = file_in(directory);
    let staged = directory.join(format!("names-v1.json.{}", std::process::id()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)
        .and_then(|mut staged| staged.write_all(&bytes));
    if written.is_err() || std::fs::rename(&staged, &target).is_err() {
        let _ = std::fs::remove_file(&staged);
    }
}

#[cfg(not(unix))]
pub(super) fn write_in(_: &Path, _: &Owner, _: Kind, _: &[String], _: SystemTime) {}

/// Removes every cached name. `cw login` and `cw logout` call it with the
/// config directory they already hold.
pub(crate) fn remove(config_dir: &Path) {
    let _ = std::fs::remove_file(file_in(&directory(config_dir)));
}

#[cfg(test)]
mod tests;
