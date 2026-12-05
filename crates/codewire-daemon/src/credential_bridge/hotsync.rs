//! Live hot-sync helpers for the daemon's credential bridge (#6736):
//! parsing hot-synced epoch projection config from `CredentialBridgeOpen`,
//! applying it to per-launch configs, and dynamically managing `SshIngress`
//! when `ManagedCredentialClient::Ssh` is added or removed while running.

use std::io;

use codewire_access::{
    BoundHost, ManagedCredentialClient, ManagedCredentialClients, ProjectedPlaceholders,
    RegistryPlaceholder, ReservedHosts,
};
use codewire_credential_bridge::{EpochProjection, EpochRegistryProjection};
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
    if !intercepted && (!open.placeholders.is_empty() || !open.registry_credentials.is_empty()) {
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
    Ok(EpochProjection {
        placeholders,
        managed_credential_clients,
        projection_selection_sha256,
        registry_credentials,
    })
}

/// Apply an active epoch's hot-synced projection config onto a base launch
/// `Config` (#6736).
pub(super) fn apply_epoch_projection(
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
    launch.interception = config.interception.as_ref().map(|interception| {
        let interception =
            interception.with_anthropic(projection.placeholders.anthropic().cloned());
        let interception = match projection.placeholders.github() {
            Some(github) => interception.with_github(
                github.clone(),
                codewire_daemon_proto::HOSTED_EGRESS_TRUST_BUNDLE_PATH,
            ),
            None => interception,
        };
        let interception = match projection.placeholders.gemini() {
            Some(gemini) => interception.with_gemini(gemini.clone()),
            None => interception,
        };
        let interception = match projection.placeholders.gmail() {
            Some(gmail) => interception.with_gmail(gmail.clone()),
            None => interception,
        };
        let interception = match projection.placeholders.slack() {
            Some(slack) => interception.with_slack(slack.clone()),
            None => interception,
        };
        let interception = match projection.placeholders.messaging() {
            Some(messaging) => interception.with_messaging(messaging.clone()),
            None => interception,
        };
        match projection.placeholders.notion() {
            Some(notion) => interception.with_notion(notion.clone()),
            None => interception,
        }
    });
    launch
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
}
