//! Live hot-sync helpers for the daemon's credential bridge (#6736):
//! parsing hot-synced epoch projection config from `CredentialBridgeOpen`,
//! applying it to per-launch configs, and dynamically managing `SshIngress`
//! when `ManagedCredentialClient::Ssh` is added or removed while running.

use std::io;

use codewire_access::{
    BoundCredentialEnvEntry, BoundCredentialEnvVar, BoundCredentialGitEntry,
    BoundCredentialPlaceholder, BoundHost, ManagedCredentialClient, ManagedCredentialClients,
    Presentation, ProjectedPlaceholders, RegistryPlaceholder, ReservedHosts,
};
use codewire_credential_bridge::{
    EpochBoundCredentialProjection, EpochProjection, EpochRegistryProjection,
};
use codewire_daemon_proto::codewire::bridge::v1;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tonic::Status;

use super::CredentialBridge;
use super::ssh_ingress::SshIngress;
use crate::CredentialBridgeConfig;

/// Parse and validate placeholders plus optional hot-synced managed clients
/// and projection selection digest from a `CredentialBridgeOpen` frame (#6736).
pub(super) fn parse_open_projection(
    open: &v1::CredentialBridgeOpen,
    intercepted: bool,
) -> Result<EpochProjection, Status> {
    if !intercepted
        && (!open.placeholders.is_empty()
            || !open.registry_credentials.is_empty()
            || !open.bound_credentials.is_empty())
    {
        return Err(Status::invalid_argument(
            "credential bridge placeholders are not projected here",
        ));
    }
    let placeholders = ProjectedPlaceholders::from_entries(
        open.placeholders
            .iter()
            .map(|entry| (entry.capability_slot.as_str(), entry.placeholder.as_str())),
    )
    .map_err(|_| Status::invalid_argument("credential bridge placeholders are invalid"))?;
    let managed_credential_clients = if open.managed_credential_clients.is_empty() {
        None
    } else {
        Some(
            ManagedCredentialClients::decode(&open.managed_credential_clients).map_err(|_| {
                Status::invalid_argument("credential bridge managed clients are invalid")
            })?,
        )
    };
    let projection_selection_sha256 = if open.projection_selection_sha256.is_empty() {
        None
    } else {
        let digest: [u8; 32] = open
            .projection_selection_sha256
            .as_slice()
            .try_into()
            .map_err(|_| {
                Status::invalid_argument("credential bridge projection selection digest is invalid")
            })?;
        Some(digest)
    };
    let mut registry_credentials = Vec::with_capacity(open.registry_credentials.len());
    let reserved = ReservedHosts::default();
    for entry in &open.registry_credentials {
        if entry.registry_hosts.is_empty() || entry.username.is_empty() {
            return Err(Status::invalid_argument(
                "credential bridge registry credential is invalid",
            ));
        }
        let mut hosts = Vec::with_capacity(entry.registry_hosts.len());
        for host in &entry.registry_hosts {
            let parsed = BoundHost::parse(host, &reserved).map_err(|_| {
                Status::invalid_argument("credential bridge registry host is invalid")
            })?;
            hosts.push(parsed.as_str().to_owned());
        }
        let placeholder = RegistryPlaceholder::parse(&entry.placeholder).map_err(|_| {
            Status::invalid_argument("credential bridge registry placeholder is invalid")
        })?;
        registry_credentials.push(EpochRegistryProjection {
            registry_hosts: hosts,
            username: entry.username.clone(),
            placeholder,
        });
    }
    let mut bound_credentials = Vec::with_capacity(open.bound_credentials.len());
    for entry in &open.bound_credentials {
        if entry.hosts.is_empty() {
            return Err(Status::invalid_argument(
                "credential bridge bound credential is invalid",
            ));
        }
        let mut hosts = Vec::with_capacity(entry.hosts.len());
        for host in &entry.hosts {
            let parsed = BoundHost::parse(host, &reserved).map_err(|_| {
                Status::invalid_argument("credential bridge bound credential host is invalid")
            })?;
            hosts.push(parsed.as_str().to_owned());
        }
        let (env_var, username) = match entry.presentation.as_str() {
            "header" => {
                if entry.username.is_some() {
                    return Err(Status::invalid_argument(
                        "credential bridge header bound credential cannot carry username",
                    ));
                }
                let env_var = entry
                    .env_var
                    .as_deref()
                    .map(BoundCredentialEnvVar::parse)
                    .transpose()
                    .map_err(|_| {
                        Status::invalid_argument(
                            "credential bridge bound credential env_var is invalid",
                        )
                    })?;
                (env_var, None)
            }
            "basic" => {
                if entry.env_var.is_some() {
                    return Err(Status::invalid_argument(
                        "credential bridge basic bound credential cannot carry env_var",
                    ));
                }
                let Presentation::Basic { username } =
                    Presentation::basic(entry.username.as_deref()).map_err(|_| {
                        Status::invalid_argument(
                            "credential bridge bound credential username is invalid",
                        )
                    })?
                else {
                    return Err(Status::invalid_argument(
                        "credential bridge bound credential username is invalid",
                    ));
                };
                (None, Some(username))
            }
            _ => {
                return Err(Status::invalid_argument(
                    "credential bridge bound credential presentation is invalid",
                ));
            }
        };
        let prefix = entry
            .prefix
            .as_deref()
            .map(codewire_access::PlaceholderPrefix::parse)
            .transpose()
            .map_err(|_| {
                Status::invalid_argument("credential bridge bound credential prefix is invalid")
            })?;
        let placeholder = BoundCredentialPlaceholder::parse(&entry.placeholder, prefix.as_ref())
            .map_err(|_| {
                Status::invalid_argument(
                    "credential bridge bound credential placeholder is invalid",
                )
            })?;
        bound_credentials.push(EpochBoundCredentialProjection {
            hosts,
            presentation: entry.presentation.clone(),
            env_var,
            username,
            placeholder,
        });
    }
    Ok(EpochProjection {
        placeholders,
        managed_credential_clients,
        projection_selection_sha256,
        registry_credentials,
        bound_credentials,
    })
}

/// Apply an active epoch's hot-synced projection config onto a base launch
/// `Config` (#6736).
pub(crate) fn apply_epoch_projection(
    config: &crate::Config,
    projection: &EpochProjection,
) -> crate::Config {
    let mut launch = config.clone();
    if let Some(clients) = projection.managed_credential_clients {
        launch.managed_credential_clients = clients;
    }
    if let Some(digest) = projection.projection_selection_sha256
        && let Some(launch_projection) = launch.launch_projection.as_mut()
    {
        launch_projection.selection_sha256 = digest;
    }
    launch.interception = apply_epoch_interception(
        config,
        &projection.placeholders,
        launch.managed_credential_clients,
    )
    .map(|interception| {
        if projection.bound_credentials.is_empty() {
            return interception;
        }
        let reserved = ReservedHosts::default();
        let mut bound_env = Vec::new();
        let mut bound_git = Vec::new();
        for entry in &projection.bound_credentials {
            match entry.presentation.as_str() {
                "header" => {
                    if let Some(env_var) = &entry.env_var {
                        bound_env.push(BoundCredentialEnvEntry {
                            env_var: env_var.clone(),
                            placeholder: entry.placeholder.clone(),
                        });
                    }
                }
                "basic" => {
                    let username = entry.username.as_deref().unwrap_or("x-access-token");
                    for host in &entry.hosts {
                        if let Ok(parsed_host) = BoundHost::parse(host, &reserved)
                            && let Ok(git_entry) = BoundCredentialGitEntry::new(
                                parsed_host,
                                username,
                                entry.placeholder.clone(),
                            )
                        {
                            bound_git.push(git_entry);
                        }
                    }
                }
                _ => {}
            }
        }
        let default_trust_bundle = match config
            .credential_bridge
            .as_ref()
            .map(|bridge| bridge.transport)
        {
            Some(crate::CredentialBridgeTransport::Local) => {
                codewire_daemon_proto::LOCAL_EGRESS_TRUST_BUNDLE_PATH
            }
            Some(crate::CredentialBridgeTransport::Hosted) | None => {
                codewire_daemon_proto::HOSTED_EGRESS_TRUST_BUNDLE_PATH
            }
        };
        let trust_bundle = interception
            .bound_trust_bundle()
            .or_else(|| interception.github_trust_bundle())
            .unwrap_or(default_trust_bundle);
        interception.with_bound_credentials(bound_env, bound_git, trust_bundle)
    });
    if launch.managed_credential_clients != config.managed_credential_clients
        && let crate::execution::ProcessExecution::Runc(runc) = &mut launch.process_execution
    {
        // Local VMs bake boot-selected managed client env vars into the
        // container's `base_environment` at PID 1 bootstrap; strip those
        // boot-projected keys when a live epoch changes the selection so
        // unset clients never leak stale placeholders into new launches.
        let placement = match config
            .credential_bridge
            .as_ref()
            .map(|bridge| bridge.transport)
        {
            Some(crate::CredentialBridgeTransport::Hosted) => {
                codewire_access::ManagedCredentialClientPlacement::Platform
            }
            Some(crate::CredentialBridgeTransport::Local) | None => {
                codewire_access::ManagedCredentialClientPlacement::Native
            }
        };
        let boot_projected = config
            .managed_credential_clients
            .for_placement_intercepted(placement, config.interception.as_ref());
        let boot_reserved = config
            .managed_credential_clients
            .reserved_environment_keys();
        runc.base_environment.retain(|entry| {
            entry.split_once('=').is_none_or(|(name, _)| {
                !boot_projected.environment.contains_key(name) && !boot_reserved.contains(&name)
            })
        });
    }
    launch
}

/// Apply an epoch's projected placeholders onto a base daemon `Interception`.
///
/// Hosted Sandboxes deliver every active placeholder on `CredentialBridgeOpen`,
/// so each epoch's set is authoritative and omitting a slot clears it (e.g.
/// live `unset`). Local VMs deliver placeholders in the boot seed
/// (`SeedPlaceholders`) while local broker epochs send empty `placeholders`, so
/// a local epoch preserves boot-seed placeholders for slots still selected by
/// `clients` and clears them when deselected.
pub(crate) fn apply_epoch_interception(
    config: &crate::Config,
    placeholders: &ProjectedPlaceholders,
    clients: ManagedCredentialClients,
) -> Option<codewire_access::Interception> {
    let base = config.interception.as_ref()?;
    let local = config
        .credential_bridge
        .as_ref()
        .is_some_and(|bridge| bridge.transport == crate::CredentialBridgeTransport::Local);

    let same_anthropic_form = clients.contains(ManagedCredentialClient::Anthropic)
        && !clients.anthropic_sign_in()
        && clients.anthropic_subscription_token()
            == config
                .managed_credential_clients
                .anthropic_subscription_token()
        && clients.anthropic_bedrock() == config.managed_credential_clients.anthropic_bedrock();
    let anthropic = placeholders.anthropic().cloned().or_else(|| {
        (local && same_anthropic_form)
            .then(|| base.anthropic().cloned())
            .flatten()
    });
    let mut interception = codewire_access::Interception::new(anthropic);
    if let Some(region) = placeholders.bedrock_region().or_else(|| {
        (local && same_anthropic_form && clients.anthropic_bedrock())
            .then(|| base.bedrock_region())
            .flatten()
    }) {
        interception = interception.with_bedrock_region(region);
    }
    if base.hosted_ca_installed() {
        interception = interception.with_hosted_ca_installed();
    }
    if let Some(github) = placeholders.github() {
        let trust_bundle = if local {
            codewire_daemon_proto::LOCAL_EGRESS_TRUST_BUNDLE_PATH
        } else {
            codewire_daemon_proto::HOSTED_EGRESS_TRUST_BUNDLE_PATH
        };
        interception = interception.with_github(github.clone(), trust_bundle);
    } else if local
        && clients.contains(ManagedCredentialClient::GitHub)
        && let (Some(github), Some(trust_bundle)) = (base.github(), base.github_trust_bundle())
    {
        interception = interception.with_github(github.clone(), trust_bundle);
    }
    if let Some(gemini) = placeholders.gemini().or_else(|| {
        (local && clients.contains(ManagedCredentialClient::Gemini))
            .then(|| base.gemini())
            .flatten()
    }) {
        interception = interception.with_gemini(gemini.clone());
    }
    if let Some(gmail) = placeholders.gmail().or_else(|| {
        (local && clients.contains(ManagedCredentialClient::Gmail))
            .then(|| base.gmail())
            .flatten()
    }) {
        interception = interception.with_gmail(gmail.clone());
    }
    if let Some(slack) = placeholders.slack().or_else(|| {
        (local && clients.contains(ManagedCredentialClient::Slack))
            .then(|| base.slack())
            .flatten()
    }) {
        interception = interception.with_slack(slack.clone());
    }
    if let Some(messaging) = placeholders.messaging().or_else(|| {
        (local && clients.contains(ManagedCredentialClient::Messaging))
            .then(|| base.messaging())
            .flatten()
    }) {
        interception = interception.with_messaging(messaging.clone());
    }
    if let Some(notion) = placeholders.notion().or_else(|| {
        (local && clients.contains(ManagedCredentialClient::Notion))
            .then(|| base.notion())
            .flatten()
    }) {
        interception = interception.with_notion(notion.clone());
    }
    if let Some(openai) = placeholders.openai().or_else(|| {
        (local && clients.contains(ManagedCredentialClient::OpenAi))
            .then(|| base.openai())
            .flatten()
    }) {
        interception = interception.with_openai(openai.clone());
    }
    if let Some(amp) = placeholders.amp().or_else(|| {
        (local && clients.contains(ManagedCredentialClient::Amp))
            .then(|| base.amp())
            .flatten()
    }) {
        interception = interception.with_amp(amp.clone());
    }
    if let Some(kimi) = placeholders.kimi().or_else(|| {
        (local && clients.contains(ManagedCredentialClient::Kimi))
            .then(|| base.kimi())
            .flatten()
    }) {
        interception = interception.with_kimi(kimi.clone());
    }
    if let Some(zai) = placeholders.zai().or_else(|| {
        (local && clients.contains(ManagedCredentialClient::Zai))
            .then(|| base.zai())
            .flatten()
    }) {
        interception = interception.with_zai(zai.clone());
    }
    Some(interception)
}

struct RunningSsh {
    stop: CancellationToken,
    task: JoinHandle<io::Result<()>>,
    boot_selected: bool,
}

/// Serve `SshIngress`, dynamically starting it when a hot-synced epoch selects
/// `ManagedCredentialClient::Ssh` and stopping (unlinking its socket) when a
/// later epoch deselects it (#6736).
pub(super) async fn serve_dynamic_ssh(
    initial: Option<SshIngress>,
    config: CredentialBridgeConfig,
    owner: CredentialBridge,
    shutdown: CancellationToken,
) -> io::Result<()> {
    let mut epochs = owner
        .shared_bridge()
        .map(|bridge| bridge.subscribe_epochs());
    let mut active = initial.map(|ssh| spawn_ssh(ssh, owner.clone(), &shutdown, true));
    // Apply an already-activated epoch before waiting on `epochs.changed()` so
    // an epoch that arrived before `serve_dynamic_ssh` began polling is never missed.
    if let Some(clients) = epochs.as_ref().and_then(|rx| {
        let current = rx.borrow();
        (current.epoch > 0)
            .then_some(current.projection.managed_credential_clients)
            .flatten()
    }) && !shutdown.is_cancelled()
    {
        reconcile_ssh(&mut active, clients, &config, &owner, &shutdown).await;
    }
    let result = loop {
        let next_clients = match (&mut active, &mut epochs) {
            (Some(running), Some(epochs)) => {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break Ok(()),
                    res = &mut running.task => {
                        let boot_selected = running.boot_selected;
                        active = None;
                        if let Err(error) = flatten_join(res) {
                            if boot_selected {
                                break Err(error);
                            }
                            tracing::warn!(%error, "hot-synced SSH ingress stopped");
                        }
                        continue;
                    }
                    changed = epochs.changed() => {
                        if changed.is_err() {
                            shutdown.cancelled().await;
                            break Ok(());
                        }
                        epochs.borrow().projection.managed_credential_clients
                    }
                }
            }
            (Some(running), None) => {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break Ok(()),
                    res = &mut running.task => {
                        active = None;
                        break flatten_join(res).and(Err(io::Error::other("SSH ingress stopped unexpectedly")));
                    }
                }
            }
            (None, Some(epochs)) => {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break Ok(()),
                    changed = epochs.changed() => {
                        if changed.is_err() {
                            shutdown.cancelled().await;
                            break Ok(());
                        }
                        epochs.borrow().projection.managed_credential_clients
                    }
                }
            }
            (None, None) => {
                shutdown.cancelled().await;
                break Ok(());
            }
        };
        let Some(clients) = next_clients else {
            continue;
        };
        reconcile_ssh(&mut active, clients, &config, &owner, &shutdown).await;
    };
    if let Some(running) = active {
        running.stop.cancel();
        let _ = running.task.await;
    }
    result
}

async fn reconcile_ssh(
    active: &mut Option<RunningSsh>,
    clients: ManagedCredentialClients,
    config: &CredentialBridgeConfig,
    owner: &CredentialBridge,
    shutdown: &CancellationToken,
) {
    let wants_ssh = clients.contains(ManagedCredentialClient::Ssh);
    if wants_ssh && active.is_none() {
        match SshIngress::prepare(config) {
            Ok(ssh) => {
                *active = Some(spawn_ssh(ssh, owner.clone(), shutdown, false));
            }
            Err(error) => {
                tracing::warn!(
                    error_kind = ?error.kind(),
                    "hot-synced SSH ingress could not start"
                );
            }
        }
    } else if !wants_ssh && let Some(running) = active.take() {
        running.stop.cancel();
        let _ = running.task.await;
    }
}

fn spawn_ssh(
    ssh: SshIngress,
    owner: CredentialBridge,
    parent_shutdown: &CancellationToken,
    boot_selected: bool,
) -> RunningSsh {
    let stop = parent_shutdown.child_token();
    let task_stop = stop.clone();
    let task = tokio::spawn(async move {
        let _socket = ssh.socket.clone();
        ssh.serve(owner, task_stop.cancelled_owned()).await
    });
    RunningSsh {
        stop,
        task,
        boot_selected,
    }
}

fn flatten_join(result: Result<io::Result<()>, tokio::task::JoinError>) -> io::Result<()> {
    match result {
        Ok(inner) => inner,
        Err(_) => Err(io::Error::other("SSH ingress task failed")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, CredentialBridgeTransport, LaunchProjectionConfig};
    use codewire_access::{CredentialPlaceholder, Interception};
    use codewire_daemon_proto::CREDENTIAL_BRIDGE_PROTOCOL_VERSION;
    use tokio_stream::wrappers::ReceiverStream;

    fn valid_placeholder(ch: char) -> String {
        // 32 bytes in unpadded base64url is 43 chars whose last char has 0 low bits ('A').
        format!("cwp1_{}A", std::iter::repeat_n(ch, 42).collect::<String>())
    }

    fn test_config() -> Config {
        Config {
            listen_addr: "127.0.0.1:0".to_owned(),
            workspace_root: std::path::PathBuf::from("/workspace"),
            home_root: std::path::PathBuf::from("/home/codewire"),
            mount_roots: Vec::new(),
            file_roots: Vec::new(),
            auth_token: crate::DaemonAuthToken::new("synthetic-hotsync-token").unwrap(),
            process_execution: crate::execution::ProcessExecution::Native,
            credential_bridge: None,
            managed_credential_clients: ManagedCredentialClients::default(),
            interception: Some(Interception::new(None)),
            launch_projection: Some(LaunchProjectionConfig {
                selection_sha256: [0x11; 32],
                native: None,
            }),
            host: None,
            session_working_dir: None,
            sandbox_server_url: None,
            cache_env: Vec::new(),
        }
    }

    #[test]
    fn parse_open_projection_validates_hotsync_fields_and_keeps_compat_when_empty() {
        let env_id = uuid::Uuid::new_v4().to_string();
        let clients =
            ManagedCredentialClients::from_profile_slots(["codex", "antigravity", "ssh"]).unwrap();
        let digest = [0x42_u8; 32];
        let open = v1::CredentialBridgeOpen {
            protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
            environment_id: env_id.clone(),
            environment_generation: 3,
            capabilities: Vec::new(),
            placeholders: vec![v1::CredentialBridgePlaceholder {
                capability_slot: "anthropic".to_owned(),
                placeholder: valid_placeholder('A'),
            }],
            managed_credential_clients: clients.encode().to_owned(),
            projection_selection_sha256: digest.to_vec(),
            registry_credentials: Vec::new(),
            bound_credentials: Vec::new(),
        };
        let parsed = parse_open_projection(&open, true).unwrap();
        assert_eq!(parsed.managed_credential_clients, Some(clients));
        assert_eq!(parsed.projection_selection_sha256, Some(digest));
        assert!(parsed.placeholders.anthropic().is_some());

        // Empty fields remain valid for older relays/brokers.
        let empty = v1::CredentialBridgeOpen {
            protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
            environment_id: env_id,
            environment_generation: 3,
            ..Default::default()
        };
        let parsed_empty = parse_open_projection(&empty, false).unwrap();
        assert_eq!(parsed_empty.managed_credential_clients, None);
        assert_eq!(parsed_empty.projection_selection_sha256, None);

        // Malformed managed_credential_clients is rejected.
        let mut bad_clients = open.clone();
        bad_clients.managed_credential_clients = "v99:bogus".to_owned();
        assert!(parse_open_projection(&bad_clients, true).is_err());

        // Wrong-length digest is rejected.
        let mut bad_digest = open.clone();
        bad_digest.projection_selection_sha256 = vec![1; 16];
        assert!(parse_open_projection(&bad_digest, true).is_err());

        // Placeholders on non-intercepted daemon are rejected.
        assert!(parse_open_projection(&open, false).is_err());

        // Registry credentials require interception and valid placeholders.
        let mut with_registry = empty.clone();
        let reg_ph = codewire_access::RegistryPlaceholder::derive(
            &codewire_access::PlaceholderKey::from_slice(
                &[7; codewire_access::PLACEHOLDER_KEY_BYTES],
            )
            .unwrap(),
            &codewire_access::EnvironmentId::parse("a94ef1b4-bbbc-45dd-aa7f-143b8d1f8417").unwrap(),
            &codewire_access::CredentialId::parse("0f8a4c1e-3b2d-4e5f-8a9b-1c2d3e4f0001").unwrap(),
        );
        with_registry
            .registry_credentials
            .push(v1::CredentialBridgeRegistryCredential {
                registry_hosts: vec!["ghcr.io".to_owned()],
                username: "octocat".to_owned(),
                placeholder: reg_ph.as_str().to_owned(),
            });
        let parsed_reg = parse_open_projection(&with_registry, true).unwrap();
        assert_eq!(parsed_reg.registry_credentials.len(), 1);
        assert_eq!(
            parsed_reg.registry_credentials[0].registry_hosts,
            vec!["ghcr.io".to_owned()]
        );
        assert_eq!(parsed_reg.registry_credentials[0].username, "octocat");
        assert!(parse_open_projection(&with_registry, false).is_err());
    }

    #[test]
    fn apply_epoch_projection_updates_clients_digest_and_placeholders() {
        let base = test_config();
        let updated_clients =
            ManagedCredentialClients::from_profile_slots(["anthropic", "gemini", "ssh"]).unwrap();
        let placeholder = valid_placeholder('B');
        let placeholders =
            ProjectedPlaceholders::from_entries([("anthropic", placeholder.as_str())]).unwrap();
        let projection = EpochProjection {
            placeholders,
            managed_credential_clients: Some(updated_clients),
            projection_selection_sha256: Some([0x22; 32]),
            registry_credentials: Vec::new(),
            bound_credentials: Vec::new(),
        };

        let applied = apply_epoch_projection(&base, &projection);
        assert_eq!(applied.managed_credential_clients, updated_clients);
        assert_eq!(
            applied.launch_projection.as_ref().unwrap().selection_sha256,
            [0x22; 32]
        );
        assert_eq!(
            applied
                .interception
                .as_ref()
                .and_then(|i| i.anthropic())
                .map(CredentialPlaceholder::as_str),
            Some(placeholder.as_str())
        );

        // Next epoch removes anthropic and ssh -> placeholders & clients update cleanly.
        let cleared = apply_epoch_projection(
            &base,
            &EpochProjection {
                placeholders: ProjectedPlaceholders::default(),
                managed_credential_clients: Some(ManagedCredentialClients::default()),
                projection_selection_sha256: Some([0x33; 32]),
                registry_credentials: Vec::new(),
                bound_credentials: Vec::new(),
            },
        );
        assert_eq!(
            cleared.managed_credential_clients,
            ManagedCredentialClients::default()
        );
        assert_eq!(
            cleared.launch_projection.as_ref().unwrap().selection_sha256,
            [0x33; 32]
        );
        assert!(
            cleared
                .interception
                .as_ref()
                .and_then(|i| i.anthropic())
                .is_none()
        );
    }

    #[tokio::test]
    async fn local_vm_epoch_preserves_boot_seed_anthropic_placeholder_and_clears_on_unset() {
        let temp = tempfile::tempdir().unwrap();
        let env_id = uuid::Uuid::new_v4();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let seed_anthropic = CredentialPlaceholder::parse(&valid_placeholder('A')).unwrap();
        let seed_github = CredentialPlaceholder::parse(&valid_placeholder('G')).unwrap();
        let seed_gemini = CredentialPlaceholder::parse(&valid_placeholder('M')).unwrap();
        let local_trust_bundle = "/run/codewire/egress-ca-bundle.pem";
        let initial_clients =
            ManagedCredentialClients::from_profile_slots(["anthropic", "github", "gemini"])
                .unwrap();

        let bridge_config = CredentialBridgeConfig {
            transport: CredentialBridgeTransport::Local,
            ingress_socket: temp.path().join("credentials.sock"),
            ingress_uid: uid,
            ingress_gid: gid,
            environment_id: env_id,
            environment_generation: 1,
        };
        let mut config = test_config();
        config.credential_bridge = Some(bridge_config.clone());
        config.managed_credential_clients = initial_clients;
        config.interception = Some(
            Interception::new(Some(seed_anthropic.clone()))
                .with_github(seed_github.clone(), local_trust_bundle)
                .with_gemini(seed_gemini.clone()),
        );
        // Mirror local VM PID 1 bootstrap, which bakes boot-selected managed
        // client variables into `RuncExecution.base_environment`.
        let boot_env = initial_clients
            .for_placement_intercepted(
                codewire_access::ManagedCredentialClientPlacement::Native,
                config.interception.as_ref(),
            )
            .environment;
        let mut base_environment: Vec<String> = boot_env
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        base_environment.push("USER_KEEP=1".to_owned());
        config.process_execution =
            crate::execution::ProcessExecution::Runc(Box::new(crate::execution::RuncExecution {
                helper_path: std::path::PathBuf::from("/sbin/init"),
                process_directory: temp.path().join("runc"),
                container_id: "workspace".to_owned(),
                process_wrapper: Vec::new(),
                default_shell: "/bin/sh".to_owned(),
                base_environment,
                uid,
                gid,
                additional_gids: Vec::new(),
                network_namespace: std::path::PathBuf::from("/proc/self/ns/net"),
                workload_may_become_root: false,
                workload_root: temp.path().to_path_buf(),
            }));

        let bridge = CredentialBridge::new(Some(bridge_config)).intercepting(true);
        let shared = bridge.shared_bridge().unwrap();

        // Local broker epoch 1: empty placeholders (local VMs carry them in the boot seed),
        // hot-synced managed_credential_clients still selects anthropic, github, and gemini.
        let (prep1, _out1) = shared.prepare_connection().unwrap();
        let (_tx1, rx1) = tokio::sync::mpsc::channel(2);
        let _conn1 = prep1
            .activate_with_projection(
                ReceiverStream::new(rx1),
                &[],
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(initial_clients),
                    projection_selection_sha256: None,
                    registry_credentials: Vec::new(),
                    bound_credentials: Vec::new(),
                },
                codewire_credential_bridge::EpochReplacement::Drain,
            )
            .await
            .unwrap();

        let launch1 = bridge.launch_config(&config).await;
        let interception1 = launch1.interception.as_ref().expect("interception");
        assert_eq!(
            interception1.anthropic().map(CredentialPlaceholder::as_str),
            Some(seed_anthropic.as_str()),
            "local VM epoch with empty placeholders must preserve boot-seed anthropic placeholder"
        );
        assert_eq!(
            interception1.github().map(CredentialPlaceholder::as_str),
            Some(seed_github.as_str())
        );
        assert_eq!(
            interception1.github_trust_bundle(),
            Some(local_trust_bundle)
        );
        assert_eq!(
            interception1.gemini().map(CredentialPlaceholder::as_str),
            Some(seed_gemini.as_str())
        );
        let env1 = crate::env::build_process_env(&launch1, &[], "").unwrap();
        assert!(
            env1.entries.iter().any(|e| {
                e == &format!(
                    "ANTHROPIC_AUTH_TOKEN={}",
                    seed_anthropic
                        .with_anthropic_prefix(codewire_access::AnthropicPlaceholderPrefix::OAuth)
                )
            }),
            "local VM session must project ANTHROPIC_AUTH_TOKEN from boot-seed placeholder"
        );
        assert!(
            !env1
                .entries
                .iter()
                .any(|e| e.starts_with("ANTHROPIC_BASE_URL=")),
            "intercepted local VM must not project ANTHROPIC_BASE_URL"
        );
        assert!(
            env1.entries
                .iter()
                .any(|e| e == &format!("GH_TOKEN={}", seed_github.as_str()))
        );
        assert!(
            env1.entries
                .iter()
                .any(|e| e == &format!("GEMINI_API_KEY={}", seed_gemini.as_str()))
        );

        // Local broker epoch 2: live `unset anthropic` drops Anthropic from managed clients.
        let unset_clients =
            ManagedCredentialClients::from_profile_slots(["github", "gemini"]).unwrap();
        let (prep2, _out2) = shared.prepare_connection().unwrap();
        let (_tx2, rx2) = tokio::sync::mpsc::channel(2);
        let _conn2 = prep2
            .activate_with_projection(
                ReceiverStream::new(rx2),
                &[],
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(unset_clients),
                    projection_selection_sha256: None,
                    registry_credentials: Vec::new(),
                    bound_credentials: Vec::new(),
                },
                codewire_credential_bridge::EpochReplacement::Drain,
            )
            .await
            .unwrap();

        let launch2 = bridge.launch_config(&config).await;
        let interception2 = launch2.interception.as_ref().expect("interception");
        assert!(
            interception2.anthropic().is_none(),
            "local VM live unset of anthropic must clear anthropic placeholder"
        );
        assert_eq!(
            interception2.github().map(CredentialPlaceholder::as_str),
            Some(seed_github.as_str())
        );
        assert_eq!(
            interception2.gemini().map(CredentialPlaceholder::as_str),
            Some(seed_gemini.as_str())
        );
        let env2 = crate::env::build_process_env(&launch2, &[], "").unwrap();
        assert!(
            !env2.entries.iter().any(|e| {
                e.starts_with("ANTHROPIC_AUTH_TOKEN=")
                    || e.starts_with("CLAUDE_CODE_OAUTH_TOKEN=")
                    || e.starts_with("ANTHROPIC_BASE_URL=")
            }),
            "unset anthropic must project no Anthropic env vars (including boot-baked Runc base_environment)"
        );
        assert!(
            env2.entries
                .iter()
                .any(|e| e == &format!("GH_TOKEN={}", seed_github.as_str())),
            "still-selected GitHub placeholder must remain projected after anthropic unset"
        );
        assert!(
            env2.entries
                .iter()
                .any(|e| e == &format!("GEMINI_API_KEY={}", seed_gemini.as_str())),
            "still-selected Gemini placeholder must remain projected after anthropic unset"
        );
        assert!(
            env2.entries.iter().any(|e| e == "USER_KEEP=1"),
            "non-managed workspace env vars must survive live profile unset"
        );

        // Local broker epoch 3: re-selecting anthropic restores the boot-seed placeholder.
        let (prep3, _out3) = shared.prepare_connection().unwrap();
        let (_tx3, rx3) = tokio::sync::mpsc::channel(2);
        let _conn3 = prep3
            .activate_with_projection(
                ReceiverStream::new(rx3),
                &[],
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(initial_clients),
                    projection_selection_sha256: None,
                    registry_credentials: Vec::new(),
                    bound_credentials: Vec::new(),
                },
                codewire_credential_bridge::EpochReplacement::Drain,
            )
            .await
            .unwrap();

        let launch3 = bridge.launch_config(&config).await;
        assert_eq!(
            launch3
                .interception
                .as_ref()
                .and_then(Interception::anthropic)
                .map(CredentialPlaceholder::as_str),
            Some(seed_anthropic.as_str())
        );

        bridge.shutdown().await;
    }

    #[test]
    fn hosted_epoch_unset_clears_omitted_placeholders_authoritatively() {
        let env_id = uuid::Uuid::new_v4();
        let anthropic = valid_placeholder('A');
        let github = valid_placeholder('G');
        let gemini = valid_placeholder('M');
        let all_clients =
            ManagedCredentialClients::from_profile_slots(["anthropic", "github", "gemini"])
                .unwrap();

        let mut base = test_config();
        base.credential_bridge = Some(CredentialBridgeConfig {
            transport: CredentialBridgeTransport::Hosted,
            ingress_socket: std::path::PathBuf::from("/tmp/hosted-test.sock"),
            ingress_uid: 1000,
            ingress_gid: 1000,
            environment_id: env_id,
            environment_generation: 1,
        });
        base.managed_credential_clients = all_clients;
        base.interception = Some(Interception::new(None).with_hosted_ca_installed());

        let epoch1 = EpochProjection {
            placeholders: ProjectedPlaceholders::from_entries([
                ("anthropic", anthropic.as_str()),
                ("github", github.as_str()),
                ("gemini", gemini.as_str()),
            ])
            .unwrap(),
            managed_credential_clients: Some(all_clients),
            projection_selection_sha256: Some([0x22; 32]),
            registry_credentials: Vec::new(),
            bound_credentials: Vec::new(),
        };
        let launch1 = apply_epoch_projection(&base, &epoch1);
        let i1 = launch1.interception.as_ref().unwrap();
        assert!(i1.hosted_ca_installed());
        assert_eq!(
            i1.anthropic().map(CredentialPlaceholder::as_str),
            Some(anthropic.as_str())
        );
        assert_eq!(
            i1.github().map(CredentialPlaceholder::as_str),
            Some(github.as_str())
        );
        assert_eq!(
            i1.gemini().map(CredentialPlaceholder::as_str),
            Some(gemini.as_str())
        );

        // Hosted live unset of anthropic and gemini: only github remains on the new epoch.
        let github_only = ManagedCredentialClients::from_profile_slots(["github"]).unwrap();
        let epoch2 = EpochProjection {
            placeholders: ProjectedPlaceholders::from_entries([("github", github.as_str())])
                .unwrap(),
            managed_credential_clients: Some(github_only),
            projection_selection_sha256: Some([0x33; 32]),
            registry_credentials: Vec::new(),
            bound_credentials: Vec::new(),
        };
        let launch2 = apply_epoch_projection(&base, &epoch2);
        let i2 = launch2.interception.as_ref().unwrap();
        assert!(i2.hosted_ca_installed());
        assert!(i2.anthropic().is_none());
        assert!(i2.gemini().is_none());
        assert_eq!(
            i2.github().map(CredentialPlaceholder::as_str),
            Some(github.as_str())
        );
        let env2 = crate::env::build_process_env(&launch2, &[], "").unwrap();
        assert!(!env2.entries.iter().any(|e| {
            e.starts_with("ANTHROPIC_AUTH_TOKEN=") || e.starts_with("GEMINI_API_KEY=")
        }));
        assert!(
            env2.entries
                .iter()
                .any(|e| e == &format!("GH_TOKEN={github}"))
        );

        // Even if a hosted base config had placeholders set, an empty hosted epoch clears all of them.
        let mut pre_populated = base;
        pre_populated.interception = Some(
            Interception::new(Some(CredentialPlaceholder::parse(&anthropic).unwrap()))
                .with_github(
                    CredentialPlaceholder::parse(&github).unwrap(),
                    codewire_daemon_proto::HOSTED_EGRESS_TRUST_BUNDLE_PATH,
                )
                .with_gemini(CredentialPlaceholder::parse(&gemini).unwrap())
                .with_hosted_ca_installed(),
        );
        let epoch_empty = EpochProjection {
            placeholders: ProjectedPlaceholders::default(),
            managed_credential_clients: Some(ManagedCredentialClients::default()),
            projection_selection_sha256: Some([0x44; 32]),
            registry_credentials: Vec::new(),
            bound_credentials: Vec::new(),
        };
        let cleared = apply_epoch_projection(&pre_populated, &epoch_empty);
        let i_cleared = cleared.interception.as_ref().unwrap();
        assert!(i_cleared.hosted_ca_installed());
        assert!(i_cleared.anthropic().is_none());
        assert!(i_cleared.github().is_none());
        assert!(i_cleared.gemini().is_none());
    }

    #[tokio::test]
    async fn serve_dynamic_ssh_starts_and_stops_socket_on_epoch_changes() {
        let temp = tempfile::tempdir().unwrap();
        let env_id = uuid::Uuid::new_v4();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let bridge_config = CredentialBridgeConfig {
            transport: CredentialBridgeTransport::Local,
            ingress_socket: temp.path().join("credentials.sock"),
            ingress_uid: uid,
            ingress_gid: gid,
            environment_id: env_id,
            environment_generation: 1,
        };
        let ssh_socket_path = temp.path().join("ssh-agent.sock");
        let owner = CredentialBridge::new(Some(bridge_config.clone()));
        let shared = owner.shared_bridge().unwrap();
        let shutdown = CancellationToken::new();

        let task = tokio::spawn(serve_dynamic_ssh(
            None,
            bridge_config,
            owner.clone(),
            shutdown.clone(),
        ));
        tokio::task::yield_now().await;
        assert!(!ssh_socket_path.exists());

        // Epoch 1 adds SSH -> socket appears dynamically.
        let (prepared1, _out1) = shared.prepare_connection().unwrap();
        let (_tx1, rx1) = tokio::sync::mpsc::channel(2);
        let _conn1 = prepared1
            .activate_with_projection(
                ReceiverStream::new(rx1),
                &[],
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(
                        ManagedCredentialClients::from_profile_slots(["ssh"]).unwrap(),
                    ),
                    projection_selection_sha256: None,
                    registry_credentials: Vec::new(),
                    bound_credentials: Vec::new(),
                },
                codewire_credential_bridge::EpochReplacement::Drain,
            )
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !ssh_socket_path.exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("SSH socket should appear when epoch adds SSH");

        // Epoch 2 removes SSH -> socket is cleaned up dynamically.
        let (prepared2, _out2) = shared.prepare_connection().unwrap();
        let (_tx2, rx2) = tokio::sync::mpsc::channel(2);
        let _conn2 = prepared2
            .activate_with_projection(
                ReceiverStream::new(rx2),
                &[],
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(ManagedCredentialClients::default()),
                    projection_selection_sha256: None,
                    registry_credentials: Vec::new(),
                    bound_credentials: Vec::new(),
                },
                codewire_credential_bridge::EpochReplacement::Drain,
            )
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while ssh_socket_path.exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("SSH socket should be removed when epoch removes SSH");

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn serve_dynamic_ssh_applies_already_activated_epoch_before_waiting() {
        let temp = tempfile::tempdir().unwrap();
        let env_id = uuid::Uuid::new_v4();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let bridge_config = CredentialBridgeConfig {
            transport: CredentialBridgeTransport::Local,
            ingress_socket: temp.path().join("credentials.sock"),
            ingress_uid: uid,
            ingress_gid: gid,
            environment_id: env_id,
            environment_generation: 1,
        };
        let ssh_socket_path = temp.path().join("ssh-agent.sock");
        let owner = CredentialBridge::new(Some(bridge_config.clone()));
        let shared = owner.shared_bridge().unwrap();

        // Activate epoch 1 with SSH BEFORE `serve_dynamic_ssh` begins polling.
        let (prepared, _out) = shared.prepare_connection().unwrap();
        let (_tx, rx) = tokio::sync::mpsc::channel(2);
        let _conn = prepared
            .activate_with_projection(
                ReceiverStream::new(rx),
                &[],
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(
                        ManagedCredentialClients::from_profile_slots(["ssh"]).unwrap(),
                    ),
                    projection_selection_sha256: None,
                    registry_credentials: Vec::new(),
                    bound_credentials: Vec::new(),
                },
                codewire_credential_bridge::EpochReplacement::Drain,
            )
            .await
            .unwrap();

        let shutdown = CancellationToken::new();
        let task = tokio::spawn(serve_dynamic_ssh(
            None,
            bridge_config,
            owner,
            shutdown.clone(),
        ));
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !ssh_socket_path.exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("SSH socket should start immediately for an already-activated epoch");

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn credential_ingress_serve_without_loopback_or_initial_ssh_hot_adds_ssh_socket() {
        let temp = tempfile::tempdir().unwrap();
        let env_id = uuid::Uuid::new_v4();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let bridge_config = CredentialBridgeConfig {
            transport: CredentialBridgeTransport::Local,
            ingress_socket: temp.path().join("credentials.sock"),
            ingress_uid: uid,
            ingress_gid: gid,
            environment_id: env_id,
            environment_generation: 1,
        };
        let ssh_socket_path = temp.path().join("ssh-agent.sock");
        // Boot without loopback and without SSH initially selected.
        let owner = CredentialBridge::new(Some(bridge_config));
        let shared = owner.shared_bridge().unwrap();
        let ingress = owner.prepare_ingress(false).unwrap().expect("ingress");
        assert!(ingress.loopback.is_none());
        assert!(ingress.ssh.is_none());

        let shutdown = CancellationToken::new();
        let task = tokio::spawn(ingress.serve(shutdown.clone().cancelled_owned()));
        tokio::task::yield_now().await;
        assert!(!ssh_socket_path.exists());

        // Hot-add SSH on a later epoch -> ssh-agent.sock is created even without loopback.
        let (prepared1, _out1) = shared.prepare_connection().unwrap();
        let (_tx1, rx1) = tokio::sync::mpsc::channel(2);
        let _conn1 = prepared1
            .activate_with_projection(
                ReceiverStream::new(rx1),
                &[],
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(
                        ManagedCredentialClients::from_profile_slots(["ssh"]).unwrap(),
                    ),
                    projection_selection_sha256: None,
                    registry_credentials: Vec::new(),
                    bound_credentials: Vec::new(),
                },
                codewire_credential_bridge::EpochReplacement::Drain,
            )
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !ssh_socket_path.exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("CredentialIngress::serve must hot-start ssh-agent.sock without loopback");

        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[test]
    fn local_vm_projects_bound_header_env_and_basic_git_helper_with_local_trust_bundle() {
        let key = codewire_access::PlaceholderKey::from_slice(&[0x55; 32]).unwrap();
        let env_id = codewire_access::EnvironmentId::parse("env-local-bound").unwrap();
        let header_id = codewire_access::CredentialId::parse("cred-header").unwrap();
        let basic_id = codewire_access::CredentialId::parse("cred-basic").unwrap();
        let prefix = codewire_access::PlaceholderPrefix::parse("vt_").unwrap();
        let header_ph =
            BoundCredentialPlaceholder::derive(&key, &env_id, &header_id, Some(&prefix));
        let basic_ph = BoundCredentialPlaceholder::derive(&key, &env_id, &basic_id, None);

        let open = v1::CredentialBridgeOpen {
            protocol_version: codewire_daemon_proto::CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
            environment_id: uuid::Uuid::new_v4().to_string(),
            environment_generation: 1,
            capabilities: Vec::new(),
            placeholders: Vec::new(),
            managed_credential_clients: String::new(),
            projection_selection_sha256: Vec::new(),
            registry_credentials: Vec::new(),
            bound_credentials: vec![
                v1::CredentialBridgeBoundCredential {
                    hosts: vec!["forge.vendor.com".into()],
                    presentation: "header".into(),
                    env_var: Some("WALK_VENDOR_TOKEN".into()),
                    username: None,
                    prefix: Some("vt_".into()),
                    placeholder: header_ph.as_str().to_owned(),
                },
                v1::CredentialBridgeBoundCredential {
                    hosts: vec!["forge.vendor.com".into()],
                    presentation: "basic".into(),
                    env_var: None,
                    username: Some("walk-git-bot".into()),
                    prefix: None,
                    placeholder: basic_ph.as_str().to_owned(),
                },
            ],
        };

        // Must fail closed if the local VM is not intercepted.
        assert!(parse_open_projection(&open, false).is_err());
        let projection = parse_open_projection(&open, true).unwrap();

        let mut base = test_config();
        base.credential_bridge = Some(CredentialBridgeConfig {
            transport: CredentialBridgeTransport::Local,
            ingress_socket: std::path::PathBuf::from("/run/credentials.sock"),
            ingress_uid: 0,
            ingress_gid: 0,
            environment_id: uuid::Uuid::new_v4(),
            environment_generation: 1,
        });
        // Boot seed had egress CA (bound-only profile, no GitHub/Anthropic placeholders).
        base.interception = Some(codewire_access::Interception::new(None));

        let launch = apply_epoch_projection(&base, &projection);
        let env = crate::env::build_process_env(&launch, &[], "").unwrap();
        let map: std::collections::BTreeMap<&str, &str> = env
            .entries
            .iter()
            .filter_map(|e| e.split_once('='))
            .collect();

        assert_eq!(map.get("WALK_VENDOR_TOKEN"), Some(&header_ph.as_str()));
        let count: usize = map
            .get("GIT_CONFIG_COUNT")
            .expect("GIT_CONFIG_COUNT projected for basic bound credential")
            .parse()
            .unwrap();
        assert_eq!(count, 3);
        let git_entries: Vec<(&str, &str)> = (0..count)
            .map(|i| {
                (
                    *map.get(format!("GIT_CONFIG_KEY_{i}").as_str()).unwrap(),
                    *map.get(format!("GIT_CONFIG_VALUE_{i}").as_str()).unwrap(),
                )
            })
            .collect();
        // Local VM must point Git sslCAInfo at the local VM trust bundle, not the hosted path.
        assert!(git_entries.contains(&(
            "http.https://forge.vendor.com/.sslCAInfo",
            codewire_daemon_proto::LOCAL_EGRESS_TRUST_BUNDLE_PATH,
        )));
        assert!(git_entries.contains(&("credential.https://forge.vendor.com.helper", "")));
        assert!(git_entries.iter().any(|(k, v)| {
            *k == "credential.https://forge.vendor.com.helper"
                && v.contains("walk-git-bot")
                && v.contains(basic_ph.as_str())
        }));
        assert!(
            !git_entries.iter().any(|(k, _)| k.contains("insteadOf")),
            "non-GitHub bound host must never get an insteadOf rewrite"
        );

        // When a successor epoch drops revoked/unset bound credentials, new launches stop projecting them.
        let empty = EpochProjection::default();
        let cleared_launch = apply_epoch_projection(&base, &empty);
        let cleared_env = crate::env::build_process_env(&cleared_launch, &[], "").unwrap();
        assert!(
            !cleared_env
                .entries
                .iter()
                .any(|e| e.starts_with("WALK_VENDOR_TOKEN=") || e.starts_with("GIT_CONFIG_COUNT="))
        );
    }
}
