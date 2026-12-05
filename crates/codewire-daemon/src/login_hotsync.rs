//! Live hot-sync supervisor for managed agent homes and login writers (#6736).
//!
//! Runs alongside the daemon's gRPC and credential ingress loops. At startup it
//! initializes the exact same Codex, Claude, and Antigravity login writers and
//! `clear_unkept_logins` pass as before; whenever a new bridge epoch activates
//! with updated `managed_credential_clients` or placeholders, it:
//! - syncs `~/.codex/config.toml`, `~/.claude.json` onboarding/settings,
//!   `~/.ssh/known_hosts`, and `gh` config;
//! - starts login writers for newly selected agents;
//! - wakes already-running login writers immediately so updated credentials
//!   reach disk without waiting for the 2-minute check period;
//! - stops deselected login writers and clears Codewire's login files on disk
//!   (leaving user-owned logins untouched).

use std::sync::Arc;
use std::time::Duration;

use codewire_access::{ManagedCredentialClient, ManagedCredentialClients};
use codewire_credential_bridge::{CredentialBridge, EpochActivation};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::antigravity_home::{self, AntigravityHome};
use crate::claude_home::{self, ClaudeHome};
use crate::codex_home::{self, CodexHome};
use crate::config::Config;
use crate::gh_config::GhConfig;
use crate::login_cleanup::{
    clear_antigravity_login, clear_claude_login, clear_codex_login, clear_unkept_logins,
};
use crate::login_readiness::LoginReadiness;
use crate::ssh_known_hosts::SshKnownHosts;

struct RunningWriter {
    stop: watch::Sender<bool>,
    wakeup: Arc<Notify>,
    task: JoinHandle<()>,
}

impl RunningWriter {
    async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

struct ActiveWriters {
    codex: Option<RunningWriter>,
    claude: Option<RunningWriter>,
    antigravity: Option<RunningWriter>,
}

impl ActiveWriters {
    async fn stop_all(self) {
        if let Some(writer) = self.codex {
            writer.stop().await;
        }
        if let Some(writer) = self.claude {
            writer.stop().await;
        }
        if let Some(writer) = self.antigravity {
            writer.stop().await;
        }
    }
}

/// Synchronously initialize initial login writers (clearing any unkept logins
/// and registering readiness trackers before the daemon begins serving) and
/// return the background supervisor future that hot-syncs across bridge epoch
/// activations until `shutdown` turns true (#6736).
pub(crate) fn prepare_login_hotsync(
    base_config: Config,
    codex_home: CodexHome,
    check_period: Duration,
    bridge: Option<CredentialBridge>,
    gh_config: Option<GhConfig>,
    readiness: Option<&LoginReadiness>,
    mut shutdown: watch::Receiver<bool>,
) -> Option<impl std::future::Future<Output = ()> + Send + 'static> {
    let owner = codex_home.owner();
    let mut claude_home = ClaudeHome::new(&base_config.home_root, &base_config.workspace_root);
    let mut antigravity_home = AntigravityHome::new(&base_config.home_root);
    if let Some(owner) = owner {
        claude_home = claude_home.for_owner(owner);
        antigravity_home = antigravity_home.for_owner(owner);
    }

    let codex_w = codex_home::login::login_writer(&base_config, codex_home.clone());
    let claude_w = claude_home::login::login_writer(&base_config, owner);
    let antigravity_w = antigravity_home::login_writer(&base_config, owner);
    clear_unkept_logins(
        &codex_home,
        &claude_home,
        &antigravity_home,
        codex_w.is_some() && bridge.is_some(),
        claude_w.is_some() && bridge.is_some(),
        antigravity_w.is_some() && bridge.is_some(),
    );
    if let Err(error) = crate::assistant_channels::sync_assistant_channels(
        &base_config.home_root,
        owner,
        base_config.managed_credential_clients,
    ) {
        tracing::warn!(
            error_kind = ?error.kind(),
            "initial assistant channels CLI/skill sync failed"
        );
    }

    let bridge = bridge?;
    let track = |agent| readiness.map(|readiness| readiness.track(agent));
    let mut writers = ActiveWriters {
        codex: codex_w
            .map(|writer| spawn_codex(writer, bridge.clone(), check_period, track("codex"))),
        claude: claude_w
            .map(|writer| spawn_claude(writer, bridge.clone(), check_period, track("claude"))),
        antigravity: antigravity_w.map(|writer| {
            spawn_antigravity(writer, bridge.clone(), check_period, track("antigravity"))
        }),
    };
    let mut current_clients = base_config.managed_credential_clients;
    let mut epochs = bridge.subscribe_epochs();

    Some(async move {
        let mut last_epoch = epochs.borrow().epoch;
        if last_epoch > 0 {
            let snapshot = epochs.borrow().clone();
            apply_epoch(
                &base_config,
                &codex_home,
                &claude_home,
                &antigravity_home,
                gh_config.as_ref(),
                check_period,
                &bridge,
                &mut current_clients,
                &mut writers,
                &snapshot,
            )
            .await;
        }

        loop {
            tokio::select! {
                biased;
                () = crate::agent_login::stopped(&mut shutdown) => break,
                changed = epochs.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let snapshot = epochs.borrow_and_update().clone();
                    if snapshot.epoch == 0 || snapshot.epoch == last_epoch {
                        continue;
                    }
                    last_epoch = snapshot.epoch;
                    apply_epoch(
                        &base_config,
                        &codex_home,
                        &claude_home,
                        &antigravity_home,
                        gh_config.as_ref(),
                        check_period,
                        &bridge,
                        &mut current_clients,
                        &mut writers,
                        &snapshot,
                    )
                    .await;
                }
            }
        }

        writers.stop_all().await;
    })
}

#[allow(clippy::too_many_arguments)]
async fn apply_epoch(
    base_config: &Config,
    codex_home: &CodexHome,
    claude_home: &ClaudeHome,
    antigravity_home: &AntigravityHome,
    gh_config: Option<&GhConfig>,
    check_period: Duration,
    bridge: &CredentialBridge,
    current_clients: &mut ManagedCredentialClients,
    writers: &mut ActiveWriters,
    snapshot: &EpochActivation,
) {
    let next_clients = snapshot
        .projection
        .managed_credential_clients
        .unwrap_or(*current_clients);
    let clients_changed = next_clients != *current_clients;

    let mut effective_config = base_config.clone();
    effective_config.managed_credential_clients = next_clients;
    effective_config.interception = base_config.interception.as_ref().map(|interception| {
        let interception =
            interception.with_anthropic(snapshot.projection.placeholders.anthropic().cloned());
        let interception = match snapshot.projection.placeholders.github() {
            Some(github) => interception.with_github(
                github.clone(),
                codewire_daemon_proto::HOSTED_EGRESS_TRUST_BUNDLE_PATH,
            ),
            None => interception,
        };
        let interception = match snapshot.projection.placeholders.gemini() {
            Some(gemini) => interception.with_gemini(gemini.clone()),
            None => interception,
        };
        let interception = match snapshot.projection.placeholders.gmail() {
            Some(gmail) => interception.with_gmail(gmail.clone()),
            None => interception,
        };
        let interception = match snapshot.projection.placeholders.slack() {
            Some(slack) => interception.with_slack(slack.clone()),
            None => interception,
        };
        let interception = match snapshot.projection.placeholders.messaging() {
            Some(messaging) => interception.with_messaging(messaging.clone()),
            None => interception,
        };
        match snapshot.projection.placeholders.notion() {
            Some(notion) => interception.with_notion(notion.clone()),
            None => interception,
        }
    });

    let owner = codex_home.owner();
    let wants_codex = next_clients.contains(ManagedCredentialClient::Codex);
    let wants_claude = next_clients.anthropic_sign_in();
    let wants_antigravity = effective_config.interception.is_some()
        && next_clients.contains(ManagedCredentialClient::Antigravity);

    let generation = base_config
        .credential_bridge
        .as_ref()
        .map_or(0, |bridge| bridge.environment_generation);

    // Converge `~/.docker/config.json` and the `docker-credential-codewire`
    // placeholder table on every epoch activation (#5967). Only static
    // per-environment placeholders are written, never real registry passwords
    // or issued bearer tokens.
    let docker_entries: Vec<crate::docker_config::DockerCredentialEntry> = snapshot
        .projection
        .registry_credentials
        .iter()
        .flat_map(|entry| {
            entry
                .registry_hosts
                .iter()
                .map(|host| crate::docker_config::DockerCredentialEntry {
                    registry_host: host.clone(),
                    username: entry.username.clone(),
                    placeholder: entry.placeholder.clone(),
                })
        })
        .collect();
    if let Err(error) =
        crate::docker_config::DockerRegistryConfig::new(base_config.home_root.join(".docker"))
            .sync_with_entries(&docker_entries)
    {
        tracing::warn!(
            error = %error,
            "failed to converge managed Docker registry configuration for epoch"
        );
    }

    // Stop deselected writers first so they cannot race file cleanup, and
    // forget Codewire's written record so re-adding the slot later in the same
    // running sandbox is never mistaken for a user logout (#6736).
    if !wants_codex && let Some(running) = writers.codex.take() {
        running.stop().await;
        let _ = clear_codex_login(codex_home);
        crate::agent_login::LoginState::load(
            std::path::PathBuf::from(codex_home::CODEX_LOGIN_STATE_DIRECTORY),
            generation,
            "codex",
        )
        .forget_written();
    }
    if !wants_claude && let Some(running) = writers.claude.take() {
        running.stop().await;
        let _ = clear_claude_login(claude_home);
        crate::agent_login::LoginState::load(
            std::path::PathBuf::from(claude_home::CLAUDE_LOGIN_STATE_DIRECTORY),
            generation,
            "claude",
        )
        .forget_written();
    }
    if !wants_antigravity && let Some(running) = writers.antigravity.take() {
        running.stop().await;
        let _ = clear_antigravity_login(antigravity_home);
        crate::agent_login::LoginState::load(
            std::path::PathBuf::from(antigravity_home::ANTIGRAVITY_LOGIN_STATE_DIRECTORY),
            generation,
            "antigravity",
        )
        .forget_written();
    }

    // Sync home files on blocking pool when managed clients or gh config changed.
    let prev_clients = *current_clients;
    let sync_codex = codex_home.clone();
    let sync_claude = claude_home.clone();
    let sync_antigravity = antigravity_home.clone();
    let sync_home_root = base_config.home_root.clone();
    let sync_workspace_root = base_config.workspace_root.clone();
    let sync_gh = gh_config.cloned();
    let sync_interception = effective_config.interception.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if clients_changed {
            let codex_toggled = prev_clients.contains(ManagedCredentialClient::Codex)
                != next_clients.contains(ManagedCredentialClient::Codex);
            if codex_toggled && let Err(error) = sync_codex.sync(next_clients) {
                tracing::warn!(error_kind = ?error.kind(), "hot-sync Codex config failed");
            }
            if next_clients.contains(ManagedCredentialClient::Anthropic)
                && !prev_clients.contains(ManagedCredentialClient::Anthropic)
            {
                let _ = sync_claude.sync(next_clients);
            }
            if next_clients.contains(ManagedCredentialClient::Antigravity)
                && !prev_clients.contains(ManagedCredentialClient::Antigravity)
            {
                let _ = sync_antigravity.sync_settings(&sync_workspace_root);
            }
            if next_clients.contains(ManagedCredentialClient::Ssh)
                && !prev_clients.contains(ManagedCredentialClient::Ssh)
            {
                let _ = SshKnownHosts::new(&sync_home_root).sync(next_clients);
            }
            if let Err(error) = crate::assistant_channels::sync_assistant_channels(
                &sync_home_root,
                owner,
                next_clients,
            ) {
                tracing::warn!(
                    error_kind = ?error.kind(),
                    "hot-sync assistant channels CLI/skill sync failed"
                );
            }
        }
        if let Some(gh) = sync_gh {
            let _ = gh.sync_intercepted(next_clients, sync_interception.as_ref());
        }
    })
    .await;

    *current_clients = next_clients;

    // Start newly selected writers or immediately wake already-running writers.
    if wants_codex {
        if let Some(running) = &writers.codex {
            running.wakeup.notify_one();
        } else if let Some(writer) =
            codex_home::login::login_writer(&effective_config, codex_home.clone())
        {
            writers.codex = Some(spawn_codex(writer, bridge.clone(), check_period, None));
        }
    }
    if wants_claude {
        if let Some(running) = &writers.claude {
            running.wakeup.notify_one();
        } else if let Some(writer) = claude_home::login::login_writer(&effective_config, owner) {
            writers.claude = Some(spawn_claude(writer, bridge.clone(), check_period, None));
        }
    }
    if wants_antigravity {
        if let Some(running) = &writers.antigravity {
            running.wakeup.notify_one();
        } else if let Some(writer) = antigravity_home::login_writer(&effective_config, owner) {
            writers.antigravity = Some(spawn_antigravity(
                writer,
                bridge.clone(),
                check_period,
                None,
            ));
        }
    }
}

fn spawn_codex(
    writer: codex_home::login::CodexLoginWriter,
    bridge: CredentialBridge,
    check_period: Duration,
    settle: Option<crate::login_readiness::Settle>,
) -> RunningWriter {
    let (stop, stop_rx) = watch::channel(false);
    let wakeup = Arc::new(Notify::new());
    let task = tokio::spawn(codex_home::login::run_codex_login_writer_with_wakeup(
        writer,
        bridge,
        check_period,
        stop_rx,
        settle,
        Arc::clone(&wakeup),
    ));
    RunningWriter { stop, wakeup, task }
}

fn spawn_claude(
    writer: claude_home::login::ClaudeLoginWriter,
    bridge: CredentialBridge,
    check_period: Duration,
    settle: Option<crate::login_readiness::Settle>,
) -> RunningWriter {
    let (stop, stop_rx) = watch::channel(false);
    let wakeup = Arc::new(Notify::new());
    let task = tokio::spawn(claude_home::login::run_claude_login_writer_with_wakeup(
        writer,
        bridge,
        check_period,
        stop_rx,
        settle,
        Arc::clone(&wakeup),
    ));
    RunningWriter { stop, wakeup, task }
}

fn spawn_antigravity(
    writer: antigravity_home::AntigravityLoginWriter,
    bridge: CredentialBridge,
    check_period: Duration,
    settle: Option<crate::login_readiness::Settle>,
) -> RunningWriter {
    let (stop, stop_rx) = watch::channel(false);
    let wakeup = Arc::new(Notify::new());
    let task = tokio::spawn(antigravity_home::run_antigravity_login_writer_with_wakeup(
        writer,
        bridge,
        check_period,
        stop_rx,
        settle,
        Arc::clone(&wakeup),
    ));
    RunningWriter { stop, wakeup, task }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CredentialBridgeConfig, CredentialBridgeTransport};
    use codewire_access::{Interception, ProjectedPlaceholders};
    use codewire_credential_bridge::{EpochProjection, EpochReplacement};
    use codewire_daemon_proto::codewire::bridge::v1;
    use codewire_workload_secrets::{
        AntigravityLogin, CodexLoginBinding, CodexLoginContext, seal_antigravity_login,
    };
    use tokio_stream::{StreamExt as _, wrappers::ReceiverStream};
    use zeroize::Zeroizing;

    fn antigravity_placeholder(ch: char) -> String {
        format!("cwp1_{}A", std::iter::repeat_n(ch, 42).collect::<String>())
    }

    fn spawn_antigravity_host(
        env_id: uuid::Uuid,
        generation: u64,
        mut out: codewire_credential_bridge::CredentialBridgeOutput,
        tx: tokio::sync::mpsc::Sender<Result<v1::CredentialBridgeHostMessage, tonic::Status>>,
        credential_id: &'static str,
        material_generation: u64,
        placeholder: String,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(Ok(frame)) = out.next().await {
                if let Some(v1::credential_bridge_guest_message::Payload::AntigravityLogin(req)) =
                    frame.payload
                {
                    let recipient: [u8; 32] = req.recipient_public_key.try_into().unwrap();
                    let now_unix_ms = codewire_workload_secrets::launcher::now_unix_ms().unwrap();
                    let login = AntigravityLogin::new(
                        Zeroizing::new(placeholder.clone()),
                        Some("hotsync@example.test".to_owned()),
                        (now_unix_ms / 1000).max(1),
                    )
                    .unwrap();
                    let binding = CodexLoginBinding {
                        credential_id: credential_id.to_owned(),
                        revocation_generation: 1,
                        material_generation,
                    };
                    let request_uuid = uuid::Uuid::parse_str(&req.request_id).unwrap();
                    let context = CodexLoginContext {
                        environment_id: *env_id.as_bytes(),
                        environment_generation: generation,
                        request_id: *request_uuid.as_bytes(),
                        deadline_unix_ms: req.deadline_unix_ms,
                    };
                    let sealed =
                        seal_antigravity_login(&login, &binding, &context, recipient, now_unix_ms)
                            .unwrap();
                    let _ = tx
                        .send(Ok(v1::CredentialBridgeHostMessage {
                            payload: Some(
                                v1::credential_bridge_host_message::Payload::AntigravityLogin(
                                    v1::AntigravityLoginResponse {
                                        request_id: req.request_id,
                                        result: Some(
                                            v1::antigravity_login_response::Result::SealedLogin(
                                                sealed,
                                            ),
                                        ),
                                    },
                                ),
                            ),
                        }))
                        .await;
                }
            }
        })
    }

    #[tokio::test]
    async fn hotsync_starts_wakes_and_clears_antigravity_login_and_known_hosts() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let workspace = temp.path().join("workspace");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let env_id = uuid::Uuid::new_v4();
        let generation = (uuid::Uuid::new_v4().as_u128() as u64).max(1);
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let config = Config {
            listen_addr: "127.0.0.1:0".to_owned(),
            workspace_root: workspace.clone(),
            home_root: home.clone(),
            mount_roots: Vec::new(),
            auth_token: crate::DaemonAuthToken::new("synthetic-hotsync-token").unwrap(),
            process_execution: crate::execution::ProcessExecution::Native,
            credential_bridge: Some(CredentialBridgeConfig {
                transport: CredentialBridgeTransport::Hosted,
                ingress_socket: temp.path().join("credentials.sock"),
                ingress_uid: uid,
                ingress_gid: gid,
                environment_id: env_id,
                environment_generation: generation,
            }),
            managed_credential_clients: ManagedCredentialClients::default(),
            interception: Some(Interception::new(None)),
            launch_projection: None,
            host: None,
            session_working_dir: None,
            sandbox_server_url: None,
        };

        let bridge = CredentialBridge::new(env_id, generation).unwrap();
        let codex_home = CodexHome::at(home.join(".codex"));
        let token_path = AntigravityHome::new(&home).token_path();
        let known_hosts_path = SshKnownHosts::new(&home).path();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let supervisor = prepare_login_hotsync(
            config,
            codex_home,
            // Long check period proves hot-sync wakes immediately instead of polling.
            Duration::from_secs(3600),
            Some(bridge.clone()),
            None,
            None,
            shutdown_rx,
        )
        .expect("supervisor");
        let task = tokio::spawn(supervisor);
        assert!(!token_path.exists());
        assert!(!known_hosts_path.exists());

        let caps =
            vec![codewire_daemon_proto::CREDENTIAL_BRIDGE_CAPABILITY_ANTIGRAVITY_LOGIN.to_owned()];

        // Epoch 1: user adds Antigravity + SSH to their bound profile.
        let p1 = antigravity_placeholder('A');
        let (prep1, out1) = bridge.prepare_connection().unwrap();
        let (tx1, rx1) = tokio::sync::mpsc::channel(4);
        let host1 =
            spawn_antigravity_host(env_id, generation, out1, tx1, "cred-ag-1", 1, p1.clone());
        let conn1 = prep1
            .activate_with_projection(
                ReceiverStream::new(rx1),
                &caps,
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(
                        ManagedCredentialClients::from_profile_slots(["antigravity", "ssh"])
                            .unwrap(),
                    ),
                    projection_selection_sha256: Some([0x10; 32]),
                    registry_credentials: Vec::new(),
                },
                EpochReplacement::Drain,
            )
            .await
            .unwrap();
        let driver1 = tokio::spawn(conn1.run_until(std::future::pending()));

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(contents) = std::fs::read_to_string(&token_path)
                    && contents.contains(&p1)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("Antigravity token file should be written immediately on epoch 1");
        assert!(
            known_hosts_path.exists(),
            "SSH known_hosts should be synced"
        );

        // Epoch 2: user swaps Antigravity credential -> writer wakes immediately.
        let p2 = antigravity_placeholder('B');
        let (prep2, out2) = bridge.prepare_connection().unwrap();
        let (tx2, rx2) = tokio::sync::mpsc::channel(4);
        let host2 =
            spawn_antigravity_host(env_id, generation, out2, tx2, "cred-ag-2", 1, p2.clone());
        let conn2 = prep2
            .activate_with_projection(
                ReceiverStream::new(rx2),
                &caps,
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(
                        ManagedCredentialClients::from_profile_slots(["antigravity", "ssh"])
                            .unwrap(),
                    ),
                    projection_selection_sha256: Some([0x20; 32]),
                    registry_credentials: Vec::new(),
                },
                EpochReplacement::Drain,
            )
            .await
            .unwrap();
        let driver2 = tokio::spawn(conn2.run_until(std::future::pending()));

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(contents) = std::fs::read_to_string(&token_path)
                    && contents.contains(&p2)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("Antigravity token file should update immediately on epoch 2");

        // Epoch 3: user removes Antigravity from profile -> writer stops and clears file.
        let (prep3, _out3) = bridge.prepare_connection().unwrap();
        let (_tx3, rx3) = tokio::sync::mpsc::channel(4);
        let conn3 = prep3
            .activate_with_projection(
                ReceiverStream::new(rx3),
                &caps,
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(ManagedCredentialClients::default()),
                    projection_selection_sha256: Some([0x30; 32]),
                    registry_credentials: Vec::new(),
                },
                EpochReplacement::Drain,
            )
            .await
            .unwrap();
        let driver3 = tokio::spawn(conn3.run_until(std::future::pending()));

        tokio::time::timeout(Duration::from_secs(3), async {
            while token_path.exists() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("Antigravity token file should be cleared when removed from profile");

        // Epoch 4: user re-adds Antigravity (same cred-ag-2) -> NOT treated as logout!
        let p4 = antigravity_placeholder('C');
        let (prep4, out4) = bridge.prepare_connection().unwrap();
        let (tx4, rx4) = tokio::sync::mpsc::channel(4);
        let host4 =
            spawn_antigravity_host(env_id, generation, out4, tx4, "cred-ag-2", 2, p4.clone());
        let conn4 = prep4
            .activate_with_projection(
                ReceiverStream::new(rx4),
                &caps,
                EpochProjection {
                    placeholders: ProjectedPlaceholders::default(),
                    managed_credential_clients: Some(
                        ManagedCredentialClients::from_profile_slots(["antigravity"]).unwrap(),
                    ),
                    projection_selection_sha256: Some([0x40; 32]),
                    registry_credentials: Vec::new(),
                },
                EpochReplacement::Drain,
            )
            .await
            .unwrap();
        let driver4 = tokio::spawn(conn4.run_until(std::future::pending()));

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(contents) = std::fs::read_to_string(&token_path)
                    && contents.contains(&p4)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("Re-adding Antigravity in the same sandbox should write token again");

        let _ = shutdown_tx.send(true);
        task.await.unwrap();
        for handle in [driver1, driver2, driver3, driver4, host1, host2, host4] {
            handle.abort();
        }
        crate::agent_login::LoginState::load(
            std::path::PathBuf::from(antigravity_home::ANTIGRAVITY_LOGIN_STATE_DIRECTORY),
            generation,
            "antigravity",
        )
        .forget_written();
    }
}
