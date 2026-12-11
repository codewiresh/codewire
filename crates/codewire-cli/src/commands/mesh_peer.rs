//! CLI support for Agent-to-Agent Mesh (`codewire.v1.MeshPeerService`, #7478):
//!
//! - `cw network policy [NAME] [--access ports|managed|commands]`
//! - `cw network create NAME --access ports|managed|commands`
//! - `cw create --network NAME --network-access ports|managed|commands`
//! - In-sandbox commands via `/codewire/run/cw-api.sock` (`SandboxPrincipal`):
//!   `cw network nodes`, `cw msg`, `cw wait --message`, `cw inbox`, `cw exec`,
//!   `cw run --in`.

use std::io::Write as _;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use clap::ValueEnum;
use codewire_client::{
    ExecMeshPeerCommandRequest, GetMeshMessageRequest, GetMeshNetworkPolicyRequest,
    LaunchMeshPeerSessionRequest, ListMeshPeersRequest, MeshMessageState, MeshNetworkAccess,
    MeshPeer, MeshPeerMessage, MeshPeerPlacement, ReadSelfInboxRequest, SendMeshMessageRequest,
    UpdateMeshNetworkPolicyRequest,
};

use super::{
    AgentMessageArgs, EnvironmentRunArgs, ExecArgs, Globals, InboxArgs, NetworkPolicyArgs,
    OutputFormat, WaitArgs, resolve_platform, trimmed_required,
};
use crate::config::{OsEnv, ResolvePaths, ResolvedPlatformConfig};

fn build_platform_client(
    platform: &ResolvedPlatformConfig,
) -> anyhow::Result<codewire_client::CodewireClient> {
    let config = platform.client_config()?;
    let provider = platform.token_provider()?;
    codewire_client::CodewireClient::with_token_provider(config, provider)
        .context("build Codewire API client")
}

const LONG_POLL_STEP_SECONDS: u32 = 8;
const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(300);

/// CLI enum for `--access` and `--network-access`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum MeshNetworkAccessArg {
    /// Published TCP ports only (`cw network connect`); no peer messaging or commands.
    Ports,
    /// Published ports plus messaging running managed conversations (default).
    Managed,
    /// Managed messaging plus launching sessions, running commands, and terminal input.
    Commands,
}

impl MeshNetworkAccessArg {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ports => "ports",
            Self::Managed => "managed",
            Self::Commands => "commands",
        }
    }

    pub(crate) const fn to_proto(self) -> MeshNetworkAccess {
        match self {
            Self::Ports => MeshNetworkAccess::Ports,
            Self::Managed => MeshNetworkAccess::Managed,
            Self::Commands => MeshNetworkAccess::Commands,
        }
    }
}

pub(crate) fn access_label(access: MeshNetworkAccess) -> &'static str {
    match access {
        MeshNetworkAccess::Ports => "ports",
        MeshNetworkAccess::Managed => "managed",
        MeshNetworkAccess::Commands => "commands",
        MeshNetworkAccess::Unspecified => "unspecified",
    }
}

fn placement_label(placement: MeshPeerPlacement) -> &'static str {
    match placement {
        MeshPeerPlacement::Cloud => "cloud",
        MeshPeerPlacement::HostVm => "host-vm",
        MeshPeerPlacement::LocalVm => "local-vm",
        MeshPeerPlacement::Host => "host",
        MeshPeerPlacement::Unspecified => "unknown",
    }
}

fn message_state_label(state: MeshMessageState) -> &'static str {
    match state {
        MeshMessageState::Accepted => "accepted",
        MeshMessageState::Running => "running",
        MeshMessageState::Completed => "completed",
        MeshMessageState::Error => "error",
        MeshMessageState::Interrupted => "interrupted",
        MeshMessageState::Unknown => "unknown",
        MeshMessageState::Unspecified => "unspecified",
    }
}

fn is_terminal_message_state(state: MeshMessageState) -> bool {
    matches!(
        state,
        MeshMessageState::Completed
            | MeshMessageState::Error
            | MeshMessageState::Interrupted
            | MeshMessageState::Unknown
    )
}

/// Returns `(platform, org_id)` when running in in-sandbox API socket mode
/// (`/codewire/run/cw-api.sock` present and selected by `resolve_platform`),
/// or `None` when running with normal user credentials.
async fn sandbox_api_session(
    globals: &Globals,
) -> anyhow::Result<Option<(ResolvedPlatformConfig, String)>> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let Ok(platform) = resolve_platform(globals, &paths, &env) else {
        return Ok(None);
    };
    let Some(socket) = platform.sandbox_api_socket.as_deref() else {
        return Ok(None);
    };
    let self_ctx = crate::sandbox_api_client::fetch_sandbox_self_context(socket).await?;
    Ok(Some((platform, self_ctx.org_id)))
}

/// Applies `--access` after `cw network create` on Cloud Mesh.
pub(crate) async fn apply_network_policy_on_create(
    globals: &Globals,
    org_id: &str,
    network_id: &str,
    access: MeshNetworkAccessArg,
) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let platform = resolve_platform(globals, &paths, &env)?;
    let client = build_platform_client(&platform)?;
    client
        .update_mesh_network_policy(UpdateMeshNetworkPolicyRequest {
            org_id: org_id.to_owned(),
            network_id: network_id.to_owned(),
            peer_access: access.to_proto().into(),
            ..Default::default()
        })
        .await
        .with_context(|| format!("set peer access policy on network '{network_id}'"))?;
    Ok(())
}

async fn resolve_policy_org_id(
    platform: &ResolvedPlatformConfig,
    requested: Option<&str>,
) -> anyhow::Result<String> {
    if let Some(raw) = requested {
        let trimmed = trimmed_required(raw, "organization ID or slug")?;
        if super::looks_like_org_id(trimmed) {
            return Ok(trimmed.to_owned());
        }
        let orgs = super::organization_client(platform)?
            .list_orgs()
            .await
            .context("list organizations")?;
        return super::resolve_org_id(platform, &orgs, Some(trimmed))
            .map_err(|error| crate::error_report::with_next_step(error, "cw org list"));
    }
    if let Some(id) = super::direct_org_id(platform, None) {
        return Ok(id);
    }
    let orgs = super::organization_client(platform)?
        .list_orgs()
        .await
        .context("list organizations")?;
    super::resolve_org_id(platform, &orgs, None)
}

/// Handles `cw network policy [NAME] [--org ORG] [--access ports|managed|commands]`.
pub(crate) async fn handle_network_policy(
    globals: &Globals,
    args: NetworkPolicyArgs,
) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let platform = resolve_platform(globals, &paths, &env)?;
    let org_id = resolve_policy_org_id(&platform, args.org.as_deref()).await?;
    let network_id = match args.name.as_deref() {
        Some(raw) => trimmed_required(raw, "network name")?.to_owned(),
        None => {
            let selection = super::mesh_commands::load_network_selection(&paths.mesh_data_dir)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "specify a network name or select one with `cw network use NAME`"
                    )
                })?;
            selection.network_id
        }
    };
    let client = build_platform_client(&platform)?;
    let peer_access = if let Some(access) = args.access {
        let resp = client
            .update_mesh_network_policy(UpdateMeshNetworkPolicyRequest {
                org_id: org_id.clone(),
                network_id: network_id.clone(),
                peer_access: access.to_proto().into(),
                ..Default::default()
            })
            .await
            .context("update Mesh network policy")?;
        resp.peer_access
            .as_known()
            .unwrap_or(MeshNetworkAccess::Unspecified)
    } else {
        let resp = client
            .get_mesh_network_policy(GetMeshNetworkPolicyRequest {
                org_id: org_id.clone(),
                network_id: network_id.clone(),
                ..Default::default()
            })
            .await
            .context("get Mesh network policy")?;
        resp.peer_access
            .as_known()
            .unwrap_or(MeshNetworkAccess::Unspecified)
    };

    match args.output {
        OutputFormat::Json => {
            let payload = serde_json::json!({
                "org_id": org_id,
                "network_id": network_id,
                "peer_access": access_label(peer_access),
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        OutputFormat::Text => {
            println!("Network:     {network_id}");
            println!("Peer access: {}", access_label(peer_access));
        }
    }
    Ok(())
}

/// Handles `cw network nodes` when running inside a Sandbox via `/codewire/run/cw-api.sock`.
pub(crate) async fn try_handle_sandbox_network_nodes(
    globals: &Globals,
    output: OutputFormat,
) -> anyhow::Result<bool> {
    let Some((platform, org_id)) = sandbox_api_session(globals).await? else {
        return Ok(false);
    };
    let client = build_platform_client(&platform)?;
    let resp = client
        .list_mesh_peers(ListMeshPeersRequest {
            org_id,
            ..Default::default()
        })
        .await
        .context("list Mesh peers")?;
    match output {
        OutputFormat::Json => {
            let peers: Vec<_> = resp.peers.iter().map(peer_json).collect();
            let payload = serde_json::json!({
                "network_id": resp.network_id,
                "network_access": access_label(
                    resp.network_access
                        .as_known()
                        .unwrap_or(MeshNetworkAccess::Unspecified)
                ),
                "peers": peers,
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        OutputFormat::Text => {
            print!(
                "{}",
                format_peers_table(
                    &resp.network_id,
                    resp.network_access
                        .as_known()
                        .unwrap_or(MeshNetworkAccess::Unspecified),
                    &resp.peers
                )
            );
        }
    }
    Ok(true)
}

fn peer_json(peer: &MeshPeer) -> serde_json::Value {
    let sessions: Vec<_> = peer
        .sessions
        .iter()
        .map(|s| {
            serde_json::json!({
                "session_id": s.session_id,
                "name": s.name,
                "managed": s.managed,
                "state": s.state,
            })
        })
        .collect();
    serde_json::json!({
        "peer_id": peer.peer_id,
        "node_name": peer.node_name,
        "placement": placement_label(peer.placement.as_known().unwrap_or(MeshPeerPlacement::Unspecified)),
        "host_name": peer.host_name,
        "online": peer.online,
        "is_self": peer.is_self,
        "effective_access": access_label(peer.effective_access.as_known().unwrap_or(MeshNetworkAccess::Unspecified)),
        "sessions": sessions,
    })
}

pub(crate) fn format_peers_table(
    network_id: &str,
    network_access: MeshNetworkAccess,
    peers: &[MeshPeer],
) -> String {
    let mut out = format!(
        "Network: {network_id} (access: {})\n",
        access_label(network_access)
    );
    if peers.is_empty() {
        out.push_str("No peers found.\n");
        return out;
    }
    out.push_str(&format!(
        "{:<22} {:<10} {:<10} {:<10} {}\n",
        "NODE", "PLACEMENT", "STATE", "ACCESS", "SESSIONS"
    ));
    for peer in peers {
        let name = if peer.is_self {
            format!("{} (self)", peer.node_name)
        } else {
            peer.node_name.clone()
        };
        let state = if peer.online { "online" } else { "offline" };
        let sessions = if peer.sessions.is_empty() {
            "-".to_owned()
        } else {
            peer.sessions
                .iter()
                .map(|s| {
                    if s.name.is_empty() {
                        s.session_id.as_str()
                    } else {
                        s.name.as_str()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!(
            "{:<22} {:<10} {:<10} {:<10} {}\n",
            name,
            placement_label(
                peer.placement
                    .as_known()
                    .unwrap_or(MeshPeerPlacement::Unspecified)
            ),
            state,
            access_label(
                peer.effective_access
                    .as_known()
                    .unwrap_or(MeshNetworkAccess::Unspecified)
            ),
            sessions
        ));
    }
    out
}

/// Handles `cw msg <peer> TEXT` when running inside a Sandbox via `/codewire/run/cw-api.sock`.
pub(crate) async fn try_handle_sandbox_msg(
    globals: &Globals,
    args: &AgentMessageArgs,
) -> anyhow::Result<bool> {
    let Some((platform, org_id)) = sandbox_api_session(globals).await? else {
        return Ok(false);
    };
    let (target_peer, text) = if let Some(env_flag) = args.in_environment.as_deref() {
        let text = args.positionals.join(" ");
        (env_flag.trim().to_owned(), text)
    } else {
        let Some((first, rest)) = args.positionals.split_first() else {
            anyhow::bail!("usage: cw msg <PEER> <TEXT>");
        };
        (first.trim().to_owned(), rest.join(" "))
    };
    if target_peer.is_empty() || text.trim().is_empty() {
        anyhow::bail!("usage: cw msg <PEER> <TEXT>");
    }

    let request_id = args
        .request_id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().hyphenated().to_string());
    let notify_sender_session = std::env::var("CW_SESSION_ID")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let client = build_platform_client(&platform)?;
    let resp = client
        .send_mesh_message(SendMeshMessageRequest {
            org_id: org_id.clone(),
            target_peer,
            target_session: args.session.clone().unwrap_or_default(),
            text,
            request_id,
            reply_to: args.reply_to.clone(),
            notify_sender_session,
            allow_terminal: args.terminal,
            ..Default::default()
        })
        .await
        .context("send Mesh message")?;
    let mut message = resp
        .message
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("server returned empty Mesh message response"))?;

    if args.wait
        && !is_terminal_message_state(
            message
                .state
                .as_known()
                .unwrap_or(MeshMessageState::Unspecified),
        )
    {
        message =
            wait_for_mesh_message(&client, &org_id, &message.message_id, DEFAULT_WAIT_TIMEOUT)
                .await?;
    }

    render_mesh_message(&message, args.output)?;
    Ok(true)
}

/// Handles `cw wait --message ID` when running inside a Sandbox via `/codewire/run/cw-api.sock`.
pub(crate) async fn try_handle_sandbox_wait(
    globals: &Globals,
    args: &WaitArgs,
) -> anyhow::Result<bool> {
    let Some((platform, org_id)) = sandbox_api_session(globals).await? else {
        return Ok(false);
    };
    let message_id = args
        .message
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("inside a sandbox, specify `--message MESSAGE_ID`"))?;
    let timeout = codewire_client::parse_duration(&args.timeout).unwrap_or(DEFAULT_WAIT_TIMEOUT);
    let client = build_platform_client(&platform)?;
    let message = wait_for_mesh_message(&client, &org_id, message_id, timeout).await?;
    render_mesh_message(&message, args.output)?;
    Ok(true)
}

async fn wait_for_mesh_message(
    client: &codewire_client::CodewireClient,
    org_id: &str,
    message_id: &str,
    timeout: Duration,
) -> anyhow::Result<MeshPeerMessage> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let step = u32::try_from(remaining.as_secs().min(u64::from(LONG_POLL_STEP_SECONDS)))
            .unwrap_or(LONG_POLL_STEP_SECONDS);
        let resp = client
            .get_mesh_message(GetMeshMessageRequest {
                org_id: org_id.to_owned(),
                message_id: message_id.to_owned(),
                wait_up_to_seconds: step,
                ..Default::default()
            })
            .await
            .context("wait for Mesh message")?;
        let message = resp
            .message
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("server returned empty Mesh message response"))?;
        let state = message
            .state
            .as_known()
            .unwrap_or(MeshMessageState::Unspecified);
        if is_terminal_message_state(state) {
            return Ok(message);
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "timed out waiting for Mesh message {} (state: {})",
                message.message_id,
                message_state_label(state)
            );
        }
    }
}

fn render_mesh_message(message: &MeshPeerMessage, output: OutputFormat) -> anyhow::Result<()> {
    let state = message_state_label(
        message
            .state
            .as_known()
            .unwrap_or(MeshMessageState::Unspecified),
    );
    match output {
        OutputFormat::Json => {
            let payload = serde_json::json!({
                "message_id": message.message_id,
                "request_id": message.request_id,
                "from_peer": message.from_peer_name,
                "to_peer": message.to_peer_name,
                "to_session": message.to_session_id,
                "delivery": message.delivery,
                "state": state,
                "reply_text": message.reply_text,
                "error_reason": message.error_reason,
                "hop_count": message.hop_count,
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        OutputFormat::Text => {
            println!(
                "Message {} -> {} ({state})",
                message.message_id, message.to_peer_name
            );
            if !message.reply_text.is_empty() {
                println!("\n{}", message.reply_text);
            } else if !message.error_reason.is_empty() {
                println!("Error: {}", message.error_reason);
            }
        }
    }
    Ok(())
}

/// Handles `cw inbox` when running inside a Sandbox via `/codewire/run/cw-api.sock`.
pub(crate) async fn try_handle_sandbox_inbox(
    globals: &Globals,
    args: &InboxArgs,
) -> anyhow::Result<bool> {
    let Some((platform, org_id)) = sandbox_api_session(globals).await? else {
        return Ok(false);
    };
    let client = build_platform_client(&platform)?;
    let resp = client
        .read_self_inbox(ReadSelfInboxRequest {
            org_id,
            session_id: args.session.clone().unwrap_or_default(),
            limit: 20,
            ..Default::default()
        })
        .await
        .context("read sandbox inbox")?;
    match args.output {
        OutputFormat::Json => {
            let entries: Vec<_> = resp
                .entries
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "message_id": e.message_id,
                        "action": e.action,
                        "state": message_state_label(e.state.as_known().unwrap_or(MeshMessageState::Unspecified)),
                        "from_peer": e.from_peer_name,
                        "from_session": e.from_session_id,
                        "text": e.text,
                        "reply_text": e.reply_text,
                        "error_reason": e.error_reason,
                    })
                })
                .collect();
            let payload = serde_json::json!({
                "session_id": resp.session_id,
                "session_name": resp.session_name,
                "entries": entries,
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        OutputFormat::Text => {
            println!("Inbox for {} ({}):", resp.session_name, resp.session_id);
            if resp.entries.is_empty() {
                println!("(empty)");
            } else {
                for entry in &resp.entries {
                    let state = message_state_label(
                        entry
                            .state
                            .as_known()
                            .unwrap_or(MeshMessageState::Unspecified),
                    );
                    println!(
                        "- [{}] {} ({state}): {}",
                        entry.message_id, entry.action, entry.text
                    );
                }
            }
        }
    }
    Ok(true)
}

/// Handles `cw exec --in <peer> -- CMD...` when running inside a Sandbox via
/// `/codewire/run/cw-api.sock`.
pub(crate) async fn try_handle_sandbox_exec(
    globals: &Globals,
    args: &ExecArgs,
) -> anyhow::Result<bool> {
    let Some((platform, org_id)) = sandbox_api_session(globals).await? else {
        return Ok(false);
    };
    let target_peer = args
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("specify target peer with `--in PEER`"))?;
    if args.command.is_empty() {
        anyhow::bail!("command must not be empty");
    }
    let client = build_platform_client(&platform)?;
    let resp = client
        .exec_mesh_peer_command(ExecMeshPeerCommandRequest {
            org_id,
            target_peer: target_peer.to_owned(),
            command: args.command.clone(),
            working_dir: args.workdir.clone().unwrap_or_default(),
            timeout_seconds: 60,
            ..Default::default()
        })
        .await
        .context("execute command on Mesh peer")?;
    if !resp.stdout.is_empty() {
        let _ = std::io::stdout().write_all(&resp.stdout);
    }
    if !resp.stderr.is_empty() {
        let _ = std::io::stderr().write_all(&resp.stderr);
    }
    if resp.truncated {
        eprintln!("(output truncated at 1 MiB)");
    }
    if resp.exit_code != 0 {
        std::process::exit(resp.exit_code);
    }
    Ok(true)
}

/// Handles `cw run --in <peer> -- CMD...` when running inside a Sandbox via
/// `/codewire/run/cw-api.sock`.
pub(crate) async fn try_handle_sandbox_run(
    globals: &Globals,
    args: &EnvironmentRunArgs,
) -> anyhow::Result<bool> {
    let Some((platform, org_id)) = sandbox_api_session(globals).await? else {
        return Ok(false);
    };
    let target_peer = args
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("specify target peer with `--in PEER`"))?;
    let client = build_platform_client(&platform)?;
    let resp = client
        .launch_mesh_peer_session(LaunchMeshPeerSessionRequest {
            org_id,
            target_peer: target_peer.to_owned(),
            name: args.name.clone().unwrap_or_default(),
            command: args.command.clone(),
            working_dir: args.workdir.clone().unwrap_or_default(),
            pty: args.tty && !args.no_tty,
            ..Default::default()
        })
        .await
        .context("launch session on Mesh peer")?;
    let session = resp
        .session
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("server returned empty session record"))?;
    println!(
        "Launched session {} ({}) on {} [{}]",
        session.session_id, session.name, target_peer, session.state
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_network_access_arg_round_trips_labels() {
        assert_eq!(
            access_label(MeshNetworkAccessArg::Ports.to_proto()),
            MeshNetworkAccessArg::Ports.as_str()
        );
        assert_eq!(
            access_label(MeshNetworkAccessArg::Managed.to_proto()),
            MeshNetworkAccessArg::Managed.as_str()
        );
        assert_eq!(
            access_label(MeshNetworkAccessArg::Commands.to_proto()),
            MeshNetworkAccessArg::Commands.as_str()
        );
    }

    #[test]
    fn format_peers_table_renders_self_and_sessions() {
        let peers = vec![
            MeshPeer {
                peer_id: "env-1".into(),
                node_name: "frontend".into(),
                placement: MeshPeerPlacement::Cloud.into(),
                online: true,
                is_self: true,
                effective_access: MeshNetworkAccess::Managed.into(),
                sessions: vec![codewire_client::MeshPeerSession {
                    session_id: "sess-1".into(),
                    name: "agent".into(),
                    managed: true,
                    state: "running".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            MeshPeer {
                peer_id: "env-2".into(),
                node_name: "backend".into(),
                placement: MeshPeerPlacement::HostVm.into(),
                online: false,
                is_self: false,
                effective_access: MeshNetworkAccess::Ports.into(),
                ..Default::default()
            },
        ];
        let rendered = format_peers_table("team-net", MeshNetworkAccess::Managed, &peers);
        assert!(rendered.contains("Network: team-net (access: managed)"));
        assert!(rendered.contains("frontend (self)"));
        assert!(rendered.contains("agent"));
        assert!(rendered.contains("backend"));
        assert!(rendered.contains("host-vm"));
        assert!(rendered.contains("ports"));
    }

    #[test]
    fn network_nodes_parses_without_org_for_in_sandbox_use() {
        use clap::Parser;
        let cli = crate::commands::Cli::try_parse_from(["cw", "network", "nodes"])
            .expect("cw network nodes must parse without --org inside a Sandbox");
        match cli.command {
            crate::commands::Command::Network { command } => match command {
                crate::commands::NetworkCommand::Nodes(args) => {
                    assert!(args.org.is_none());
                }
                other => panic!("unexpected network subcommand: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[tokio::test]
    async fn resolve_policy_org_id_resolves_slug_and_skips_listing_for_ids() {
        use buffa::Message as _;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const ORG_UUID: &str = "d1573a66-b8cb-40b8-b00e-48ab97aa7c48";
        let server = MockServer::start().await;
        let body = codewire_client::ListOrganizationsResponse {
            organizations: vec![codewire_client::OrganizationMembership {
                organization: Some(codewire_client::Organization {
                    id: ORG_UUID.into(),
                    name: "Prod Smoke".into(),
                    slug: "codewire-prod-smoke".into(),
                    ..Default::default()
                })
                .into(),
                role: codewire_client::OrgRole::Owner.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_to_vec();
        Mock::given(method("POST"))
            .and(path("/codewire.v1.OrganizationService/ListOrganizations"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(body),
            )
            .expect(2)
            .mount(&server)
            .await;

        let platform = ResolvedPlatformConfig::static_token(
            server.uri(),
            "synthetic-policy-token",
            false,
            None,
        );
        assert_eq!(
            resolve_policy_org_id(&platform, Some(ORG_UUID))
                .await
                .unwrap(),
            ORG_UUID
        );
        assert_eq!(
            resolve_policy_org_id(&platform, Some("codewire-prod-smoke"))
                .await
                .unwrap(),
            ORG_UUID
        );
        let missing = resolve_policy_org_id(&platform, Some("unknown-slug"))
            .await
            .unwrap_err();
        assert_eq!(
            missing.root_cause().to_string(),
            "organization \"unknown-slug\" not found"
        );
        assert_eq!(
            crate::error_report::next_step(&missing).as_deref(),
            Some("cw org list")
        );
    }
}
