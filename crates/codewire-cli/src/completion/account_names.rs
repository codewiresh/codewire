//! Account, storage and infrastructure name completers: credentials,
//! credential profiles, network policies, mesh networks and nodes, presets,
//! disk snapshots, VM checkpoints and organizations (journeys
//! `complete-account-names` and `complete-snapshots`).

use std::ffi::OsStr;

use clap_complete::CompletionCandidate;

use super::cache;
use super::cloud;
use crate::config::{OsEnv, ResolvePaths};

const BUILTIN_POLICIES: [&str; 3] = ["open", "web", "locked"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placement {
    LocalOnly,
    CloudOnly,
    Both,
}

fn placement_from(words: &[String]) -> Placement {
    let local = words.iter().any(|word| word == "--local");
    let cloud = words.iter().any(|word| word == "--cloud");
    match (local, cloud) {
        (true, false) => Placement::LocalOnly,
        (false, true) => Placement::CloudOnly,
        _ => Placement::Both,
    }
}

/// For `cw policy ...`, omitting `--cloud` targets this computer's store
/// (`commands/policy.rs`: `uses_platform`).
fn policy_command_placement(words: &[String]) -> Placement {
    if words.iter().any(|word| word == "--cloud") {
        Placement::CloudOnly
    } else {
        Placement::LocalOnly
    }
}

fn push_unique(
    candidates: &mut Vec<CompletionCandidate>,
    prefix: &str,
    names: impl IntoIterator<Item = String>,
    help: Option<&'static str>,
) {
    for name in names.into_iter().filter(|name| name.starts_with(prefix)) {
        if !candidates
            .iter()
            .any(|offered| offered.get_value() == OsStr::new(&name))
        {
            let candidate = match help {
                Some(label) => CompletionCandidate::new(name).help(Some(label.into())),
                None => CompletionCandidate::new(name),
            };
            candidates.push(candidate);
        }
    }
}

fn placed_candidates(
    current: &OsStr,
    local: impl FnOnce() -> Vec<String>,
    cloud: impl FnOnce(&[String]) -> Vec<String>,
) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let words = super::words_before_cursor();
    let mut candidates = Vec::new();
    match placement_from(&words) {
        Placement::LocalOnly => push_unique(&mut candidates, prefix, local(), Some("local")),
        Placement::CloudOnly => {
            push_unique(&mut candidates, prefix, cloud(&words), Some("cloud"));
        }
        Placement::Both => {
            push_unique(&mut candidates, prefix, local(), Some("local"));
            push_unique(&mut candidates, prefix, cloud(&words), Some("cloud"));
        }
    }
    candidates
}

fn cloud_only_candidates(
    current: &OsStr,
    fetch: impl FnOnce(&[String]) -> Vec<String>,
) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let words = super::words_before_cursor();
    let mut candidates = Vec::new();
    push_unique(&mut candidates, prefix, fetch(&words), None);
    candidates
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_credential_index() -> Option<codewire_local_credentials::LocalCredentialNameIndex> {
    let root = crate::commands::local_credential_root(&OsEnv).ok()?;
    codewire_local_credentials::read_name_index(&root)
        .ok()
        .flatten()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_credential_names() -> Vec<String> {
    let Some(index) = local_credential_index() else {
        return Vec::new();
    };
    cache::format_credential_names(
        index
            .credentials
            .into_iter()
            .map(|entry| (entry.provider, entry.display_name)),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn local_credential_names() -> Vec<String> {
    Vec::new()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_profile_names() -> Vec<String> {
    let Some(index) = local_credential_index() else {
        return Vec::new();
    };
    cache::offerable(index.profiles)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn local_profile_names() -> Vec<String> {
    Vec::new()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_state_root() -> Option<std::path::PathBuf> {
    let paths = ResolvePaths::from_env(&OsEnv).ok()?;
    crate::commands::dev_store::state_root(&paths.mesh_data_dir).ok()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_policy_names() -> Vec<String> {
    let Some(root) = local_state_root() else {
        return Vec::new();
    };
    let policies = codewire_local_vmm::supervisor::network_policies::read_network_policies(&root)
        .ok()
        .flatten()
        .unwrap_or_default();
    cache::offerable(policies.into_iter().map(|policy| policy.name))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn local_policy_names() -> Vec<String> {
    Vec::new()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_snapshot_index() -> codewire_local_vmm::LocalSnapshotIndex {
    let Some(root) = local_state_root() else {
        return codewire_local_vmm::LocalSnapshotIndex::default();
    };
    codewire_local_vmm::read_snapshot_index(&root)
        .ok()
        .flatten()
        .unwrap_or_default()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn local_snapshot_names() -> Vec<String> {
    Vec::new()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_snapshot_names() -> Vec<String> {
    cache::offerable(local_snapshot_index().snapshots)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn local_checkpoint_names() -> Vec<String> {
    Vec::new()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_checkpoint_names() -> Vec<String> {
    cache::offerable(local_snapshot_index().checkpoints)
}

/// Running local Mesh service client, if one is already running. Never starts
/// `cw mesh up`.
fn running_local_mesh_client() -> Option<(crate::mesh::MeshClient, String)> {
    let paths = ResolvePaths::from_env(&OsEnv).ok()?;
    let service = crate::commands::running_local_mesh(&paths.mesh_data_dir)
        .ok()
        .flatten()?;
    let identity = crate::config::load_mesh_config(&paths.mesh_data_dir)
        .ok()?
        .local_identity
        .filter(|id| id.is_complete() && id.organization_id == service.organization_id)?;
    let resolved = crate::config::ResolvedMeshConfig::static_token_from(
        service.base_url,
        &identity.api_key,
        crate::config::MeshAuthSource::MeshConfig,
    )
    .ok()?;
    let client = crate::mesh::MeshClient::new(&resolved).ok()?;
    Some((client, service.organization_id))
}

fn local_network_names() -> Vec<String> {
    let Some((client, org_id)) = running_local_mesh_client() else {
        return Vec::new();
    };
    cloud::run_bounded(async {
        let networks = client.list_networks(&org_id).await.ok()?;
        Some(cache::offerable(networks.into_iter().map(|n| n.id)))
    })
    .unwrap_or_default()
}

fn local_network_node_names(network: Option<&str>) -> Vec<String> {
    let Some((client, org_id)) = running_local_mesh_client() else {
        return Vec::new();
    };
    let network = network.map(str::to_owned);
    cloud::run_bounded(async {
        let nodes = client.list_nodes(&org_id, network.as_deref()).await.ok()?;
        Some(cache::offerable(nodes.into_iter().map(|n| n.name)))
    })
    .unwrap_or_default()
}

pub(crate) fn credentials(current: &OsStr) -> Vec<CompletionCandidate> {
    placed_candidates(current, local_credential_names, cloud::credential_names)
}

pub(crate) fn profiles(current: &OsStr) -> Vec<CompletionCandidate> {
    placed_candidates(current, local_profile_names, cloud::profile_names)
}

/// `--policy` on `cw create` / `cw update`, and `cw policy check`: built-ins
/// plus stored policies for the active placement.
pub(crate) fn policies_select(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let words = super::words_before_cursor();
    let mut candidates = Vec::new();
    push_unique(
        &mut candidates,
        prefix,
        BUILTIN_POLICIES.into_iter().map(str::to_owned),
        Some("built-in"),
    );
    let placement = if words.iter().any(|word| word == "policy") {
        policy_command_placement(&words)
    } else {
        placement_from(&words)
    };
    match placement {
        Placement::LocalOnly => {
            push_unique(&mut candidates, prefix, local_policy_names(), Some("local"));
        }
        Placement::CloudOnly => {
            push_unique(
                &mut candidates,
                prefix,
                cloud::policy_names(&words),
                Some("cloud"),
            );
        }
        Placement::Both => {
            push_unique(&mut candidates, prefix, local_policy_names(), Some("local"));
            push_unique(
                &mut candidates,
                prefix,
                cloud::policy_names(&words),
                Some("cloud"),
            );
        }
    }
    candidates
}

/// `cw policy create --from`: `locked` plus stored policies in the target store.
pub(crate) fn policies_from(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let words = super::words_before_cursor();
    let mut candidates = Vec::new();
    push_unique(
        &mut candidates,
        prefix,
        std::iter::once("locked".to_owned()),
        Some("built-in"),
    );
    match policy_command_placement(&words) {
        Placement::CloudOnly => push_unique(
            &mut candidates,
            prefix,
            cloud::policy_names(&words),
            Some("cloud"),
        ),
        Placement::LocalOnly | Placement::Both => {
            push_unique(&mut candidates, prefix, local_policy_names(), Some("local"));
        }
    }
    candidates
}

/// `cw policy allow|rm|delete`: stored policies only (built-ins cannot be edited).
pub(crate) fn policies_stored(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let words = super::words_before_cursor();
    let mut candidates = Vec::new();
    match policy_command_placement(&words) {
        Placement::CloudOnly => push_unique(
            &mut candidates,
            prefix,
            cloud::policy_names(&words),
            Some("cloud"),
        ),
        Placement::LocalOnly | Placement::Both => {
            push_unique(&mut candidates, prefix, local_policy_names(), Some("local"));
        }
    }
    candidates
}

pub(crate) fn networks(current: &OsStr) -> Vec<CompletionCandidate> {
    placed_candidates(current, local_network_names, cloud::network_names)
}

pub(crate) fn network_nodes(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let words = super::words_before_cursor();
    let selected_network = cloud::flag_value(&words, "--network", None)
        .map(str::to_owned)
        .or_else(|| {
            let paths = ResolvePaths::from_env(&OsEnv).ok()?;
            crate::commands::load_network_selection(&paths.mesh_data_dir)
                .ok()
                .flatten()
                .map(|selection| selection.network_id)
        });
    let mut candidates = Vec::new();
    match placement_from(&words) {
        Placement::LocalOnly => push_unique(
            &mut candidates,
            prefix,
            local_network_node_names(selected_network.as_deref()),
            Some("local"),
        ),
        Placement::CloudOnly => push_unique(
            &mut candidates,
            prefix,
            cloud::network_node_names(&words, selected_network.as_deref()),
            Some("cloud"),
        ),
        Placement::Both => {
            push_unique(
                &mut candidates,
                prefix,
                local_network_node_names(selected_network.as_deref()),
                Some("local"),
            );
            push_unique(
                &mut candidates,
                prefix,
                cloud::network_node_names(&words, selected_network.as_deref()),
                Some("cloud"),
            );
        }
    }
    candidates
}

pub(crate) fn presets(current: &OsStr) -> Vec<CompletionCandidate> {
    cloud_only_candidates(current, cloud::preset_names)
}

pub(crate) fn snapshots(current: &OsStr) -> Vec<CompletionCandidate> {
    placed_candidates(current, local_snapshot_names, cloud::snapshot_names)
}

pub(crate) fn checkpoints(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let words = super::words_before_cursor();
    if words.iter().any(|word| word == "--cloud") {
        return Vec::new();
    }
    let mut candidates = Vec::new();
    push_unique(
        &mut candidates,
        prefix,
        local_checkpoint_names(),
        Some("local"),
    );
    candidates
}

pub(crate) fn servers(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Ok(paths) = ResolvePaths::from_env(&OsEnv) else {
        return Vec::new();
    };
    let Ok(view) = crate::config::servers::list_saved_servers(&paths.platform_config_dir) else {
        return Vec::new();
    };
    view.entries
        .into_iter()
        .filter(|entry| entry.alias.as_str().starts_with(prefix))
        .map(|entry| {
            let candidate = CompletionCandidate::new(entry.alias.as_str().to_owned());
            match entry.server_url() {
                Some(url) => candidate.help(Some(crate::config::normalize_server_url(url).into())),
                None => candidate,
            }
        })
        .collect()
}

pub(crate) fn organization_slugs(current: &OsStr) -> Vec<CompletionCandidate> {
    cloud_only_candidates(current, cloud::organization_slugs)
}

pub(crate) fn organization_ids(current: &OsStr) -> Vec<CompletionCandidate> {
    cloud_only_candidates(current, cloud::organization_ids)
}

#[cfg(test)]
mod tests;
