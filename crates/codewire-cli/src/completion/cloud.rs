//! Cloud names for completion (journeys `complete-environments`,
//! `complete-account-names`, `complete-snapshots`, `complete-sessions`, and
//! `complete-bounds`).
//!
//! It never signs in and never refreshes: a stored access token that has
//! expired makes no request, and only the names already cached are offered.

use std::future::Future;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_client::{
    CredentialStore as _, EnvironmentSession, FileCredentialStore, ListAccessProfilesRequest,
    ListCredentialsRequest, ListNetworkPoliciesRequest, ListSessionsRequest, SnapshotState,
};

use super::cache::{self, Held, Kind, Owner};
use crate::config::{
    self, Env, OsEnv, PlatformResolveOptions, ResolvePaths, ResolvedPlatformConfig,
};

/// One request to the cloud, from organization to list. Past it the cache's
/// stale names are offered, or none.
pub(super) const REQUEST_BOUND: Duration = Duration::from_millis(400);

/// Explicit `--server` / `--org` overrides typed on the command line before the
/// cursor, so completion queries the selected target without touching state.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Overrides<'a> {
    pub(super) server: Option<&'a str>,
    pub(super) org: Option<&'a str>,
}

impl<'a> Overrides<'a> {
    pub(super) fn from_words(words: &'a [String]) -> Self {
        Self {
            server: flag_value(words, "--server", Some("-s")),
            org: flag_value(words, "--org", None),
        }
    }
}

/// Extracts `--flag VALUE` or `--flag=VALUE` from command-line words.
pub(super) fn flag_value<'a>(
    words: &'a [String],
    long: &str,
    short: Option<&str>,
) -> Option<&'a str> {
    let mut index = 0;
    while index < words.len() {
        let word = words[index].as_str();
        if word == "--" {
            break;
        }
        if let Some(value) = word
            .strip_prefix(long)
            .and_then(|rest| rest.strip_prefix('='))
        {
            return (!value.is_empty()).then_some(value);
        }
        if word == long || short.is_some_and(|s| word == s) {
            return words
                .get(index + 1)
                .map(String::as_str)
                .filter(|value| !value.is_empty() && !value.starts_with('-'));
        }
        index += 1;
    }
    None
}

/// The platform as the command line selects it, with the stored access token
/// read as it is. `None` when signed out, or when the token has run out: a
/// refresh would rewrite the saved sign-in, and completion changes nothing.
fn read_only_platform(
    overrides: Overrides<'_>,
    paths: &ResolvePaths,
    env: &impl Env,
    now: SystemTime,
) -> Option<Resolved> {
    let options = PlatformResolveOptions {
        server_url: overrides.server.map(str::to_owned),
        org: overrides.org.map(str::to_owned),
    };
    let platform = config::resolve_platform(options, paths, env).ok()?;
    let Some(credentials_path) = platform.oauth_credentials_path.as_deref() else {
        // An API key from the environment: it names its own organization, and
        // nothing ties its names to one account for a cache to keep.
        return Some(Resolved {
            platform,
            cacheable: false,
            usable: true,
        });
    };
    let credentials = FileCredentialStore::at(credentials_path)
        .load()
        .ok()
        .flatten()?;
    let expires = UNIX_EPOCH + Duration::from_secs(credentials.expires_at_unix());
    let token = credentials.bearer_token().ok()?;
    let platform = ResolvedPlatformConfig::static_token(
        platform.server_url.clone(),
        token.expose_secret(),
        true,
        platform.default_org.clone(),
    )
    .with_deployment_ca(platform.deployment_ca().cloned());
    Some(Resolved {
        platform,
        cacheable: true,
        usable: expires > now,
    })
}

struct Resolved {
    platform: ResolvedPlatformConfig,
    cacheable: bool,
    /// False when the stored access token has expired.
    usable: bool,
}

/// The user ID the sign-in on this machine verified, read from local state
/// only. `None` when there is none.
fn saved_user_id(config_dir: &Path) -> Option<String> {
    let data = std::fs::read(config_dir.join(config::ACCOUNT_FILE)).ok()?;
    let account: config::SavedAccount = serde_json::from_slice(&data).ok()?;
    Some(account.user_id)
}

fn cached_names(
    kind: Kind,
    words: &[String],
    fetch: impl FnOnce(&ResolvedPlatformConfig) -> Option<Vec<String>>,
) -> Vec<String> {
    let Ok(paths) = ResolvePaths::from_env(&OsEnv) else {
        return Vec::new();
    };
    names_in(
        kind,
        Overrides::from_words(words),
        &paths,
        &OsEnv,
        SystemTime::now(),
        fetch,
    )
}

/// Cloud names for `kind` under the cache's rules. `fetch` is the one bounded
/// request; a test gives it a stand-in.
pub(super) fn names_in(
    kind: Kind,
    overrides: Overrides<'_>,
    paths: &ResolvePaths,
    env: &impl Env,
    now: SystemTime,
    fetch: impl FnOnce(&ResolvedPlatformConfig) -> Option<Vec<String>>,
) -> Vec<String> {
    let Some(resolved) = read_only_platform(overrides, paths, env, now) else {
        return Vec::new();
    };
    let config_dir = resolved
        .platform
        .config_dir
        .as_deref()
        .unwrap_or(&paths.platform_config_dir);
    let directory = cache::directory(config_dir);
    let user = saved_user_id(config_dir);
    let owner = Owner {
        server: resolved.platform.server_url.clone(),
        user: user.clone().unwrap_or_default(),
        organization: crate::commands::configured_org(&resolved.platform)
            .unwrap_or_default()
            .to_owned(),
    };
    let cacheable = resolved.cacheable && user.is_some();
    let held = if cacheable {
        cache::read_in(&directory, &owner, kind, now)
    } else {
        Held::Nothing
    };
    if let Held::Fresh(names) = held {
        return names;
    }
    // Every name from the cloud passes the rule here, so no source can offer
    // one a shell would run.
    let fetched = resolved
        .usable
        .then(|| fetch(&resolved.platform))
        .flatten()
        .map(|names| cache::offerable_for(kind, names));
    match (fetched, held) {
        (Some(names), _) => {
            if cacheable {
                cache::write_in(&directory, &owner, kind, &names, now);
            }
            names
        }
        (None, Held::Stale(names)) => names,
        (None, _) => Vec::new(),
    }
}

/// Runs one live, uncached cloud query (for IDs or ephemeral session/node
/// listings that must never be written to the names-only cache).
fn live_query<T>(
    words: &[String],
    fetch: impl FnOnce(&ResolvedPlatformConfig, &ResolvePaths) -> Option<T>,
) -> Option<T> {
    let paths = ResolvePaths::from_env(&OsEnv).ok()?;
    let resolved = read_only_platform(
        Overrides::from_words(words),
        &paths,
        &OsEnv,
        SystemTime::now(),
    )?;
    if !resolved.usable {
        return None;
    }
    fetch(&resolved.platform, &paths)
}

pub(super) fn run_bounded<T>(future: impl Future<Output = Option<T>>) -> Option<T> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    runtime.block_on(async {
        tokio::time::timeout(REQUEST_BOUND, future)
            .await
            .ok()
            .flatten()
    })
}

async fn resolve_org_id(platform: &ResolvedPlatformConfig) -> Option<String> {
    let organizations = crate::organization_client::OrganizationClient::new(platform)
        .ok()?
        .list_orgs()
        .await
        .ok()?;
    crate::commands::current_org_id(platform, &organizations).ok()
}

pub(super) fn environment_names(words: &[String]) -> Vec<String> {
    cached_names(Kind::Environments, words, fetch_environments)
}

pub(super) fn credential_names(words: &[String]) -> Vec<String> {
    cached_names(Kind::Credentials, words, fetch_credentials)
}

pub(super) fn profile_names(words: &[String]) -> Vec<String> {
    cached_names(Kind::Profiles, words, fetch_profiles)
}

pub(super) fn policy_names(words: &[String]) -> Vec<String> {
    cached_names(Kind::Policies, words, fetch_policies)
}

pub(super) fn network_names(words: &[String]) -> Vec<String> {
    cached_names(Kind::Networks, words, fetch_networks)
}

pub(super) fn preset_names(words: &[String]) -> Vec<String> {
    cached_names(Kind::Presets, words, fetch_presets)
}

pub(super) fn snapshot_names(words: &[String]) -> Vec<String> {
    cached_names(Kind::Snapshots, words, fetch_snapshots)
}

pub(super) fn organization_slugs(words: &[String]) -> Vec<String> {
    cached_names(Kind::Organizations, words, fetch_organization_slugs)
}

/// Organization IDs for flags that require an exact `ORG_ID` (`cw network --org`).
/// Fetched live and never written to the names-only cache.
pub(super) fn organization_ids(words: &[String]) -> Vec<String> {
    live_query(words, |platform, _| {
        run_bounded(async {
            let orgs = crate::organization_client::OrganizationClient::new(platform)
                .ok()?
                .list_orgs()
                .await
                .ok()?;
            Some(cache::offerable(orgs.into_iter().map(|org| org.id)))
        })
    })
    .unwrap_or_default()
}

/// Cloud Mesh node names for `network` (or across visible networks if `None`).
/// Fetched live within `REQUEST_BOUND` and never cached.
pub(super) fn network_node_names(words: &[String], network: Option<&str>) -> Vec<String> {
    let network = network.map(str::to_owned);
    live_query(words, |platform, paths| {
        run_bounded(async {
            let org_id = resolve_org_id(platform).await?;
            let mesh = cloud_mesh_client(platform, paths)?;
            let nodes = mesh.list_nodes(&org_id, network.as_deref()).await.ok()?;
            Some(cache::offerable(nodes.into_iter().map(|node| node.name)))
        })
    })
    .unwrap_or_default()
}

/// Live sessions of one cloud environment (by name or ID), bounded at
/// `REQUEST_BOUND` and never cached so command lines are never stored on disk.
pub(super) fn sessions_for_environment(
    words: &[String],
    environment: &str,
) -> Vec<EnvironmentSession> {
    let target = environment.to_owned();
    live_query(words, |platform, _| {
        run_bounded(async {
            let org_id = resolve_org_id(platform).await?;
            let env_client = crate::environment_client::EnvironmentClient::new(platform).ok()?;
            let environments = env_client.list_environments(&org_id, false).await.ok()?;
            let id_only = uuid::Uuid::parse_str(&target).is_ok();
            let matched = environments.into_iter().find(|env| {
                env.id == target || (!id_only && env.name.as_deref() == Some(target.as_str()))
            })?;
            let client = crate::commands::codewire_client(platform).ok()?;
            let response = client
                .list_sessions(ListSessionsRequest {
                    org_id,
                    environment_id: matched.id,
                    ..Default::default()
                })
                .await
                .ok()?;
            Some(response.sessions)
        })
    })
    .unwrap_or_default()
}

fn cloud_mesh_client(
    platform: &ResolvedPlatformConfig,
    paths: &ResolvePaths,
) -> Option<crate::mesh::MeshClient> {
    let mesh_url = config::derive_hosted_mesh_url_for_server(&platform.server_url)?;
    let auth_source = if platform.used_config_token {
        config::MeshAuthSource::PlatformConfig
    } else {
        config::MeshAuthSource::ApiKeyEnv
    };
    let resolved = config::resolve_mesh_with_token_provider(
        config::MeshResolveOptions {
            mesh_url: Some(mesh_url),
            auth_token: None,
            network_id: None,
            platform_server_url: Some(platform.server_url.clone()),
        },
        paths,
        &OsEnv,
        platform.token_provider().ok()?,
        auth_source,
    )
    .ok()?;
    crate::mesh::MeshClient::new(&resolved).ok()
}

fn fetch_environments(platform: &ResolvedPlatformConfig) -> Option<Vec<String>> {
    run_bounded(async {
        let organization = resolve_org_id(platform).await?;
        let environments = crate::environment_client::EnvironmentClient::new(platform)
            .ok()?
            .list_environments(&organization, false)
            .await
            .ok()?;
        Some(
            environments
                .into_iter()
                .filter_map(|environment| environment.name)
                .collect(),
        )
    })
}

fn fetch_credentials(platform: &ResolvedPlatformConfig) -> Option<Vec<String>> {
    run_bounded(async {
        let client = crate::commands::codewire_client(platform).ok()?;
        let page = client
            .list_credentials(ListCredentialsRequest {
                page_size: 100,
                ..Default::default()
            })
            .await
            .ok()?;
        let entries = page
            .credentials
            .into_iter()
            .map(|credential| (credential.provider, credential.name));
        Some(cache::format_credential_names(entries))
    })
}

fn fetch_profiles(platform: &ResolvedPlatformConfig) -> Option<Vec<String>> {
    run_bounded(async {
        let client = crate::commands::codewire_client(platform).ok()?;
        let page = client
            .list_access_profiles(ListAccessProfilesRequest {
                page_size: 100,
                ..Default::default()
            })
            .await
            .ok()?;
        Some(
            page.access_profiles
                .into_iter()
                .map(|profile| profile.name)
                .collect(),
        )
    })
}

fn fetch_policies(platform: &ResolvedPlatformConfig) -> Option<Vec<String>> {
    run_bounded(async {
        let org_id = resolve_org_id(platform).await?;
        let client = crate::commands::codewire_client(platform).ok()?;
        let response = client
            .list_network_policies(ListNetworkPoliciesRequest {
                org_id,
                ..Default::default()
            })
            .await
            .ok()?;
        Some(
            response
                .policies
                .into_iter()
                .map(|policy| policy.name)
                .collect(),
        )
    })
}

fn fetch_networks(platform: &ResolvedPlatformConfig) -> Option<Vec<String>> {
    let paths = ResolvePaths::from_env(&OsEnv).ok()?;
    run_bounded(async {
        let org_id = resolve_org_id(platform).await?;
        let mesh = cloud_mesh_client(platform, &paths)?;
        let networks = mesh.list_networks(&org_id).await.ok()?;
        Some(networks.into_iter().map(|network| network.id).collect())
    })
}

fn fetch_presets(platform: &ResolvedPlatformConfig) -> Option<Vec<String>> {
    run_bounded(async {
        let org_id = resolve_org_id(platform).await?;
        let presets = crate::organization_client::OrganizationClient::new(platform)
            .ok()?
            .list_presets(&org_id)
            .await
            .ok()?;
        Some(
            presets
                .into_iter()
                .filter_map(|preset| preset.slug)
                .collect(),
        )
    })
}

fn fetch_snapshots(platform: &ResolvedPlatformConfig) -> Option<Vec<String>> {
    run_bounded(async {
        let org_id = resolve_org_id(platform).await?;
        let snapshots = crate::environment_client::EnvironmentClient::new(platform)
            .ok()?
            .list_snapshots(&org_id)
            .await
            .ok()?;
        Some(
            snapshots
                .into_iter()
                .filter(|snapshot| snapshot.state.as_known() != Some(SnapshotState::Deleting))
                .map(|snapshot| snapshot.name)
                .collect(),
        )
    })
}

fn fetch_organization_slugs(platform: &ResolvedPlatformConfig) -> Option<Vec<String>> {
    run_bounded(async {
        let orgs = crate::organization_client::OrganizationClient::new(platform)
            .ok()?
            .list_orgs()
            .await
            .ok()?;
        Some(
            orgs.into_iter()
                .map(|org| org.slug)
                .filter(|slug| !slug.is_empty())
                .collect(),
        )
    })
}

#[cfg(test)]
mod tests;
