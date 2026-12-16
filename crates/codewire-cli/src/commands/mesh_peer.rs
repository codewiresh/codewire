//! CLI support for Agent-to-Agent Mesh (`codewire.v1.MeshPeerService`, #7478):
//!
//! - `cw network policy [NAME] [--access ports|managed|commands]`
//! - `cw network create NAME --access ports|managed|commands`
//! - `cw create --network NAME --network-access ports|managed|commands`
//! - In-sandbox commands via `/codewire/run/cw-api.sock` (`SandboxPrincipal`):
//!   `cw network nodes`, `cw msg`, `cw wait --message`, `cw inbox`, `cw exec`,
//!   `cw run --in`.

#[cfg(test)]
mod tests;

use std::io::Write as _;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use clap::ValueEnum;
use codewire_client::{
    AckSelfInboxRequest, ExecMeshPeerCommandRequest, ExecRequest, GetMeshMessageRequest,
    GetMeshNetworkPolicyRequest, LaunchMeshPeerSessionRequest, ListMeshPeersRequest,
    MeshInboxEntry, MeshMessageState, MeshNetworkAccess, MeshPeer, MeshPeerMessage,
    MeshPeerPlacement, MeshReportStatus, ReadSelfInboxRequest, SendMeshMessageRequest,
    UpdateMeshNetworkPolicyRequest, WaitMeshEventsRequest,
};

use super::report_types::{ReportStatus, parse_meta_pairs, validate_report_text};
use super::{
    AgentMessageArgs, EnvironmentRunArgs, ExecArgs, Globals, InboxArgs, NetworkPolicyArgs,
    OutputFormat, ReportArgs, WaitArgs, resolve_platform, trimmed_required,
};
use crate::config::{Env, OsEnv, ResolvePaths, ResolvedMeshConfig, ResolvedPlatformConfig};
use crate::sandbox_api_client::SandboxSelfContext;

fn build_platform_client(
    platform: &ResolvedPlatformConfig,
) -> anyhow::Result<codewire_client::CodewireClient> {
    let config = platform.client_config()?;
    let provider = platform.token_provider()?;
    codewire_client::CodewireClient::with_token_provider(config, provider)
        .context("build Codewire API client")
}

fn build_mesh_client(mesh: &ResolvedMeshConfig) -> anyhow::Result<codewire_client::CodewireClient> {
    let config = codewire_client::ClientConfig::new(&mesh.mesh_url)?;
    codewire_client::CodewireClient::with_token_provider(config, mesh.token_provider())
        .context("build Mesh API client")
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

/// True when an optional target environment flag/positional refers to the
/// calling sandbox itself (omitted, `"self"`, `self_ctx.environment_id`, or
/// `$CW_ENVIRONMENT`), so self-VM session commands pass through instead of
/// routing as cross-peer Mesh RPCs.
fn targets_self_sandbox(
    requested: Option<&str>,
    self_ctx: &SandboxSelfContext,
    env: &impl Env,
) -> bool {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if raw == "self"
        || raw == self_ctx.environment_id
        || self_ctx.environment_name.as_deref() == Some(raw)
    {
        return true;
    }
    env.var("CW_ENVIRONMENT")
        .map(|s| s.trim().to_owned())
        .is_some_and(|cw_env| !cw_env.is_empty() && raw == cw_env)
}

/// Returns `(platform, self_ctx)` when running in in-sandbox API socket mode
/// (`/codewire/run/cw-api.sock` or `CODEWIRE_SANDBOX_API_SOCKET`), or `None`
/// when running with normal user credentials.
async fn sandbox_api_session_with(
    globals: &Globals,
    env: &impl Env,
) -> anyhow::Result<Option<(ResolvedPlatformConfig, SandboxSelfContext)>> {
    let explicit_override = super::servers::has_explicit_platform_override(globals, env);
    if !explicit_override
        && let Some(socket) = crate::sandbox_api_client::discover_sandbox_api_socket(env)
    {
        let self_ctx = crate::sandbox_api_client::fetch_sandbox_self_context(&socket).await?;
        let platform = ResolvedPlatformConfig::static_token(
            "http://localhost",
            String::new(),
            false,
            Some(self_ctx.org_id.clone()),
        )
        .with_sandbox_api_socket(Some(socket));
        return Ok(Some((platform, self_ctx)));
    }
    let paths = ResolvePaths::from_env(env)?;
    let Ok(platform) = resolve_platform(globals, &paths, env) else {
        return Ok(None);
    };
    let Some(socket) = platform.sandbox_api_socket.as_deref() else {
        return Ok(None);
    };
    let self_ctx = crate::sandbox_api_client::fetch_sandbox_self_context(socket).await?;
    Ok(Some((platform, self_ctx)))
}

/// Applies `--access` after `cw network create` on Cloud or standalone Local Mesh.
pub(crate) async fn apply_network_policy_on_create(
    globals: &Globals,
    direct_endpoint: Option<&ResolvedMeshConfig>,
    org_id: &str,
    network_id: &str,
    access: MeshNetworkAccessArg,
) -> anyhow::Result<()> {
    let client = match direct_endpoint {
        Some(endpoint) => build_mesh_client(endpoint)?,
        None => {
            let env = OsEnv;
            let paths = ResolvePaths::from_env(&env)?;
            let platform = resolve_platform(globals, &paths, &env)?;
            build_platform_client(&platform)?
        }
    };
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

/// Handles `cw network policy [NAME] [--org ORG] [--access ports|managed|commands]`
/// across both Codewire Cloud Mesh and standalone Local Mesh (`cw mesh up`).
pub(crate) async fn handle_network_policy(
    globals: &Globals,
    args: NetworkPolicyArgs,
) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let selection = super::mesh_commands::load_network_selection(&paths.mesh_data_dir)?;
    let resolved_mesh =
        super::mesh_commands::resolve_network_mesh(globals, &paths, &env, None).ok();
    let use_local_mesh = resolved_mesh
        .as_ref()
        .is_some_and(|m| m.kind == Some(super::mesh_commands::MeshKind::Local));

    let (client, org_id, network_id) = if let Some(mesh) = resolved_mesh.filter(|_| use_local_mesh)
    {
        let org_id = match args.org.as_deref() {
            Some(raw) => {
                super::mesh_commands::resolve_network_org_id(globals, &paths, &env, &mesh, raw)
                    .await?
            }
            None => mesh
                .owner_organization
                .clone()
                .ok_or_else(|| anyhow::anyhow!("organization ID is required (--org <ID>)"))?,
        };
        let network_id =
            super::mesh_commands::network_for(&mesh, &paths, &env, &org_id, args.name)?;
        (build_mesh_client(&mesh.resolved)?, org_id, network_id)
    } else {
        let platform = resolve_platform(globals, &paths, &env)?;
        let org_id = resolve_policy_org_id(&platform, args.org.as_deref()).await?;
        let network_id = match args.name.as_deref() {
            Some(raw) => trimmed_required(raw, "network name")?.to_owned(),
            None => {
                let sel = selection.ok_or_else(|| {
                    anyhow::anyhow!(
                        "specify a network name or select one with `cw network use NAME`"
                    )
                })?;
                sel.network_id
            }
        };
        (build_platform_client(&platform)?, org_id, network_id)
    };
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
    let Some((platform, self_ctx)) = sandbox_api_session_with(globals, &OsEnv).await? else {
        return Ok(false);
    };
    let client = build_platform_client(&platform)?;
    let resp = client
        .list_mesh_peers(ListMeshPeersRequest {
            org_id: self_ctx.org_id,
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
                "agent_kind": s.agent_kind,
                "state": s.state,
                "busy": s.busy,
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
                    let label = if s.name.is_empty() {
                        s.session_id.as_str()
                    } else {
                        s.name.as_str()
                    };
                    if s.managed {
                        if s.agent_kind.is_empty() {
                            format!("{label} (managed)")
                        } else {
                            format!("{label} ({})", s.agent_kind)
                        }
                    } else {
                        label.to_owned()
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
    try_handle_sandbox_msg_with(globals, args, &OsEnv).await
}

async fn try_handle_sandbox_msg_with(
    globals: &Globals,
    args: &AgentMessageArgs,
    env: &impl Env,
) -> anyhow::Result<bool> {
    let Some((platform, self_ctx)) = sandbox_api_session_with(globals, env).await? else {
        return Ok(false);
    };
    let (target_peer, text) = if let Some(env_flag) = args.in_environment.as_deref() {
        if targets_self_sandbox(Some(env_flag), &self_ctx, env) {
            return Ok(false);
        }
        if args.key.is_some() {
            anyhow::bail!(
                "named keys are not supported for cross-sandbox mesh messages; send keys from the host with `cw msg --key`"
            );
        }
        let text = args.positionals.join(" ");
        (env_flag.trim().to_owned(), text)
    } else {
        if args.key.is_some() {
            let Some(first) = args.positionals.first() else {
                return Ok(false);
            };
            if targets_self_sandbox(Some(first), &self_ctx, env) {
                return Ok(false);
            }
            anyhow::bail!(
                "named keys are not supported for cross-sandbox mesh messages; send keys from the host with `cw msg --key`"
            );
        }
        if args.positionals.len() <= 1 {
            return Ok(false);
        }
        let Some((first, rest)) = args.positionals.split_first() else {
            return Ok(false);
        };
        if targets_self_sandbox(Some(first), &self_ctx, env) {
            return Ok(false);
        }
        (first.trim().to_owned(), rest.join(" "))
    };
    if target_peer.is_empty() || text.trim().is_empty() {
        anyhow::bail!("usage: cw msg <PEER> <TEXT>");
    }

    let request_id = args
        .request_id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().hyphenated().to_string());
    let notify_sender_session = env
        .var("CW_SESSION_ID")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let client = build_platform_client(&platform)?;
    let resp = client
        .send_mesh_message(SendMeshMessageRequest {
            org_id: self_ctx.org_id.clone(),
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
        message = wait_for_mesh_message(
            &client,
            &self_ctx.org_id,
            &message.message_id,
            None,
            DEFAULT_WAIT_TIMEOUT,
        )
        .await?;
    }

    render_mesh_message(&message, args.output)?;
    Ok(true)
}

fn report_status_to_proto(status: ReportStatus) -> MeshReportStatus {
    match status {
        ReportStatus::Done => MeshReportStatus::Done,
        ReportStatus::Blocked => MeshReportStatus::Blocked,
        ReportStatus::Waiting => MeshReportStatus::Waiting,
        ReportStatus::Progress => MeshReportStatus::Progress,
        ReportStatus::Failed => MeshReportStatus::Failed,
    }
}

fn report_status_label(status: MeshReportStatus) -> &'static str {
    match status {
        MeshReportStatus::Done => "done",
        MeshReportStatus::Blocked => "blocked",
        MeshReportStatus::Waiting => "waiting",
        MeshReportStatus::Progress => "progress",
        MeshReportStatus::Failed => "failed",
        MeshReportStatus::Unspecified => "unspecified",
    }
}

/// Handles `cw report [PEER] --status <enum> [--meta k=v] TEXT` when running
/// inside a Sandbox or Mesh-attached Trusted Host via `/codewire/run/cw-api.sock`.
pub(crate) async fn try_handle_sandbox_report(
    globals: &Globals,
    args: &ReportArgs,
) -> anyhow::Result<bool> {
    try_handle_sandbox_report_with(globals, args, &OsEnv).await
}

async fn try_handle_sandbox_report_with(
    globals: &Globals,
    args: &ReportArgs,
    env: &impl Env,
) -> anyhow::Result<bool> {
    let Some((platform, self_ctx)) = sandbox_api_session_with(globals, env).await? else {
        return Ok(false);
    };
    let parsed = args.target();
    let text = validate_report_text(&parsed.text)?;
    let metadata = parse_meta_pairs(&args.meta)?;
    let fallback_peer = if parsed.environment.is_none() {
        env.var("CW_PARENT_ENVIRONMENT")
            .or_else(|| env.var("CW_COORDINATOR_PEER"))
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    } else {
        None
    };
    let target_peer = parsed
        .environment
        .map(str::to_owned)
        .or(fallback_peer)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "specify a target peer: `cw report PEER --status {} \"...\"`",
                args.status.as_str()
            )
        })?;
    let request_id = match args
        .request_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => uuid::Uuid::parse_str(raw)
            .map_err(|_| anyhow::anyhow!("--request-id must be a canonical UUID"))?
            .hyphenated()
            .to_string(),
        None => uuid::Uuid::new_v4().hyphenated().to_string(),
    };
    let sender_session = env
        .var("CW_SESSION_ID")
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());

    let client = build_platform_client(&platform)?;
    let resp = client
        .send_mesh_message(SendMeshMessageRequest {
            org_id: self_ctx.org_id,
            target_peer: target_peer.clone(),
            target_session: args.session.clone().unwrap_or_default(),
            text: text.to_owned(),
            request_id,
            notify_sender_session: sender_session,
            report: true,
            status: report_status_to_proto(args.status).into(),
            metadata: metadata.into_iter().collect(),
            ..Default::default()
        })
        .await
        .with_context(|| format!("deliver report to Mesh peer '{target_peer}'"))?;
    let message = resp
        .message
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("server returned empty Mesh report response"))?;
    match args.output {
        OutputFormat::Json => {
            let mut payload = mesh_message_json(&message);
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "status".into(),
                    serde_json::json!(report_status_label(
                        message
                            .status
                            .as_known()
                            .unwrap_or(MeshReportStatus::Unspecified)
                    )),
                );
                obj.insert("seq".into(), serde_json::json!(message.seq));
                obj.insert("metadata".into(), serde_json::json!(message.metadata));
            }
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        OutputFormat::Text => {
            let status_str = report_status_label(
                message
                    .status
                    .as_known()
                    .unwrap_or(MeshReportStatus::Unspecified),
            );
            println!(
                "Report {} -> {} ({status_str}, seq={})",
                message.message_id, message.to_peer_name, message.seq
            );
        }
    }
    Ok(true)
}

/// Handles `cw wait --message ID`, `cw wait --any --message ...`, and
/// `cw wait --inbox` when running inside a Sandbox via `/codewire/run/cw-api.sock`.
pub(crate) async fn try_handle_sandbox_wait(
    globals: &Globals,
    args: &WaitArgs,
) -> anyhow::Result<bool> {
    try_handle_sandbox_wait_with(globals, args, &OsEnv).await
}

fn mesh_message_matches_environment(message: &MeshPeerMessage, expected: &str) -> bool {
    let expected = expected.trim();
    if expected.is_empty() {
        return true;
    }
    if uuid::Uuid::parse_str(expected).is_ok() {
        message.to_peer_id.eq_ignore_ascii_case(expected)
    } else {
        message.to_peer_name == expected || message.to_peer_id == expected
    }
}

async fn try_handle_sandbox_wait_with(
    globals: &Globals,
    args: &WaitArgs,
    env: &impl Env,
) -> anyhow::Result<bool> {
    let Some((platform, self_ctx)) = sandbox_api_session_with(globals, env).await? else {
        return Ok(false);
    };
    let message_ids: Vec<String> = args
        .message
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if !args.inbox && message_ids.is_empty() {
        if args.session.is_some() || args.environment.is_some() || args.in_environment.is_some() {
            return Ok(false);
        }
        anyhow::bail!(
            "inside a sandbox, specify `--inbox`, `--message MESSAGE_ID`, or `--session SESSION`"
        );
    }
    if message_ids.len() > 1 && !args.any {
        anyhow::bail!(
            "pass --any to wait for multiple messages: `cw wait --any --message ID1 --message ID2`"
        );
    }
    anyhow::ensure!(
        message_ids.len() <= super::report_types::MAX_WAIT_ANY_MESSAGES,
        "cannot wait on more than {} message IDs at once",
        super::report_types::MAX_WAIT_ANY_MESSAGES
    );
    if !message_ids.is_empty() {
        anyhow::ensure!(
            args.session.is_none() && args.retired_session.is_empty(),
            "a message ID already names its session; run `cw wait --message {}` without --session",
            message_ids[0]
        );
    }
    let expected_environment = super::flat::select_environment(
        "wait",
        args.environment.clone(),
        args.in_environment.clone(),
        &[],
    )?;
    let timeout = codewire_client::parse_duration(&args.timeout).unwrap_or(DEFAULT_WAIT_TIMEOUT);
    let client = build_platform_client(&platform)?;
    if args.inbox || args.any || message_ids.len() > 1 {
        let deadline = Instant::now() + timeout;
        let status_filter = args
            .status
            .map(report_status_to_proto)
            .unwrap_or(MeshReportStatus::Unspecified);
        let from_peer_filter = args.from.clone().unwrap_or_default();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let step = u32::try_from(remaining.as_secs().min(u64::from(LONG_POLL_STEP_SECONDS)))
                .unwrap_or(LONG_POLL_STEP_SECONDS);
            let resp = client
                .wait_mesh_events(WaitMeshEventsRequest {
                    org_id: self_ctx.org_id.clone(),
                    message_ids: message_ids.clone(),
                    watch_inbox: args.inbox,
                    all_sessions: args.session.is_none(),
                    session_id: args.session.clone().unwrap_or_default(),
                    status_filter: status_filter.into(),
                    from_peer_filter: from_peer_filter.clone(),
                    wait_up_to_seconds: step,
                    ..Default::default()
                })
                .await
                .context("wait for Mesh events")?;
            if let Some(first_msg) = resp.settled_messages.first() {
                if let Some(expected) = expected_environment.as_deref() {
                    anyhow::ensure!(
                        mesh_message_matches_environment(first_msg, expected),
                        "selected platform or environment differs from saved managed message"
                    );
                }
                render_mesh_message(first_msg, args.output)?;
                return Ok(true);
            }
            if !resp.inbox_entries.is_empty() {
                render_sandbox_inbox_entries(&resp.inbox_entries, None, args.output)?;
                return Ok(true);
            }
            if Instant::now() >= deadline {
                anyhow::bail!("timed out waiting for Mesh events");
            }
        }
    }
    let message = wait_for_mesh_message(
        &client,
        &self_ctx.org_id,
        &message_ids[0],
        expected_environment.as_deref(),
        timeout,
    )
    .await?;
    render_mesh_message(&message, args.output)?;
    Ok(true)
}

async fn wait_for_mesh_message(
    client: &codewire_client::CodewireClient,
    org_id: &str,
    message_id: &str,
    expected_environment: Option<&str>,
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
        if let Some(expected) = expected_environment {
            anyhow::ensure!(
                mesh_message_matches_environment(&message, expected),
                "selected platform or environment differs from saved managed message"
            );
        }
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

fn mesh_message_json(message: &MeshPeerMessage) -> serde_json::Value {
    let state = message_state_label(
        message
            .state
            .as_known()
            .unwrap_or(MeshMessageState::Unspecified),
    );
    serde_json::json!({
        "delivery": message.delivery,
        "message_id": message.message_id,
        "request_id": message.request_id,
        "session_id": message.to_session_id,
        "to_session": message.to_session_id,
        "from_peer": message.from_peer_name,
        "to_peer": message.to_peer_name,
        "state": state,
        "reply_text": message.reply_text,
        "error_reason": message.error_reason,
        "hop_count": message.hop_count,
    })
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
            let payload = mesh_message_json(message);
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
    try_handle_sandbox_inbox_with(globals, args, &OsEnv).await
}

async fn try_handle_sandbox_inbox_with(
    globals: &Globals,
    args: &InboxArgs,
    env: &impl Env,
) -> anyhow::Result<bool> {
    let Some((platform, self_ctx)) = sandbox_api_session_with(globals, env).await? else {
        return Ok(false);
    };
    let explicit_env = args
        .in_environment
        .as_deref()
        .or(args.environment.as_deref());
    if !targets_self_sandbox(explicit_env, &self_ctx, env) {
        anyhow::bail!(
            "a sandbox can only read its own inbox; use `cw wait --message MESSAGE_ID` to read a sent peer message"
        );
    }
    let client = build_platform_client(&platform)?;
    if !args.ack.is_empty() || args.ack_all {
        let resp = client
            .ack_self_inbox(AckSelfInboxRequest {
                org_id: self_ctx.org_id,
                session_id: args.session.clone().unwrap_or_default(),
                all_sessions: args.all || args.session.is_none(),
                message_ids: args.ack.clone(),
                ack_all: args.ack_all,
                ..Default::default()
            })
            .await
            .context("acknowledge sandbox inbox")?;
        match args.output {
            OutputFormat::Json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "acked_through_seq": resp.acked_through_seq,
                        "acked_count": resp.acked_count,
                    }))?
                );
            }
            OutputFormat::Text => {
                println!(
                    "Acknowledged {} inbox entr{} (cursor seq={})",
                    resp.acked_count,
                    if resp.acked_count == 1 { "y" } else { "ies" },
                    resp.acked_through_seq
                );
            }
        }
        return Ok(true);
    }

    let status_filter = args
        .status
        .map(report_status_to_proto)
        .unwrap_or(MeshReportStatus::Unspecified);
    let resp = client
        .read_self_inbox(ReadSelfInboxRequest {
            org_id: self_ctx.org_id,
            session_id: args.session.clone().unwrap_or_default(),
            limit: 50,
            unread_only: args.unread,
            all_sessions: args.all,
            status_filter: status_filter.into(),
            from_peer_filter: args.from.clone().unwrap_or_default(),
            ..Default::default()
        })
        .await
        .context("read sandbox inbox")?;
    render_sandbox_inbox_entries(
        &resp.entries,
        Some((&resp.session_id, &resp.session_name, resp.acked_through_seq)),
        args.output,
    )?;
    Ok(true)
}

fn render_sandbox_inbox_entries(
    entries: &[MeshInboxEntry],
    header: Option<(&str, &str, u64)>,
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => {
            let items: Vec<_> = entries
                .iter()
                .map(|e| {
                    let status = e
                        .status
                        .as_known()
                        .unwrap_or(MeshReportStatus::Unspecified);
                    serde_json::json!({
                        "message_id": e.message_id,
                        "action": e.action,
                        "state": message_state_label(e.state.as_known().unwrap_or(MeshMessageState::Unspecified)),
                        "status": report_status_label(status),
                        "from_peer": e.from_peer_name,
                        "from_session": e.from_session_id,
                        "text": e.text,
                        "reply_text": e.reply_text,
                        "error_reason": e.error_reason,
                        "metadata": e.metadata,
                        "seq": e.seq,
                        "acked": e.acked,
                    })
                })
                .collect();
            let payload = match header {
                Some((session_id, session_name, acked_through_seq)) => serde_json::json!({
                    "session_id": session_id,
                    "session_name": session_name,
                    "acked_through_seq": acked_through_seq,
                    "entries": items,
                }),
                None => serde_json::json!({
                    "entries": items,
                }),
            };
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        OutputFormat::Text => {
            if let Some((session_id, session_name, _)) = header {
                println!("Inbox for {session_name} ({session_id}):");
            }
            if entries.is_empty() {
                println!("(empty)");
            } else {
                for entry in entries {
                    let state = message_state_label(
                        entry
                            .state
                            .as_known()
                            .unwrap_or(MeshMessageState::Unspecified),
                    );
                    let status = entry
                        .status
                        .as_known()
                        .unwrap_or(MeshReportStatus::Unspecified);
                    if status != MeshReportStatus::Unspecified {
                        println!(
                            "- [{}] {} ({}, from {}): {}",
                            entry.message_id,
                            entry.action,
                            report_status_label(status),
                            entry.from_peer_name,
                            entry.text
                        );
                    } else {
                        println!(
                            "- [{}] {} ({state}): {}",
                            entry.message_id, entry.action, entry.text
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// Handles `cw exec --in <target> -- CMD...` when running inside a Sandbox via
/// `/codewire/run/cw-api.sock`.
///
/// Sandboxes with `sandbox:spawn` execute on their descendant sandboxes via
/// `ExecService/Exec`, while Mesh peers with `mesh-command` execute via
/// `MeshPeerService/ExecMeshPeerCommand`.
pub(crate) async fn try_handle_sandbox_exec(
    globals: &Globals,
    args: &ExecArgs,
) -> anyhow::Result<bool> {
    try_handle_sandbox_exec_with(globals, args, &OsEnv).await
}

async fn try_handle_sandbox_exec_with(
    globals: &Globals,
    args: &ExecArgs,
    env: &impl Env,
) -> anyhow::Result<bool> {
    let Some(exit_code) = try_run_sandbox_exec_with(globals, args, env).await? else {
        return Ok(false);
    };
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(true)
}

async fn try_run_sandbox_exec_with(
    globals: &Globals,
    args: &ExecArgs,
    env: &impl Env,
) -> anyhow::Result<Option<i32>> {
    let Some((platform, self_ctx)) = sandbox_api_session_with(globals, env).await? else {
        return Ok(None);
    };
    if targets_self_sandbox(args.environment.as_deref(), &self_ctx, env) {
        return Ok(None);
    }
    let target = args
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("specify target environment or peer with `--in TARGET`"))?;
    if args.command.is_empty() {
        anyhow::bail!("command must not be empty");
    }
    let has_spawn = self_ctx
        .capabilities
        .iter()
        .any(|cap| cap == "sandbox:spawn");
    let has_mesh_command = self_ctx
        .capabilities
        .iter()
        .any(|cap| cap == "mesh-command");
    let client = build_platform_client(&platform)?;

    if has_spawn {
        let descendant_id = if !has_mesh_command {
            Some(resolve_spawn_exec_target(&platform, &self_ctx.org_id, target).await?)
        } else {
            let env_client = crate::environment_client::EnvironmentClient::new(&platform)?;
            match env_client.list_environments(&self_ctx.org_id, false).await {
                Ok(environments) => {
                    super::find_environment_match(&environments, target)?.map(|(id, _)| id)
                }
                Err(_) => None,
            }
        };
        if let Some(environment_id) = descendant_id {
            let env_overrides = crate::parse_env_overrides(&args.env, env)?;
            let resp = client
                .exec(ExecRequest {
                    org_id: self_ctx.org_id,
                    environment_id,
                    command: args.command.clone(),
                    working_dir: args.workdir.clone().unwrap_or_default(),
                    env: env_overrides.into_iter().collect(),
                    ..Default::default()
                })
                .await
                .context("execute command in sandbox")?;
            if !resp.stdout.is_empty() {
                // Stdout pipe closure by the caller is non-fatal after remote command execution.
                let _ = std::io::stdout().write_all(&resp.stdout);
            }
            if !resp.stderr.is_empty() {
                // Stderr pipe closure by the caller is non-fatal after remote command execution.
                let _ = std::io::stderr().write_all(&resp.stderr);
            }
            return Ok(Some(resp.exit_code));
        }
    }

    let resp = client
        .exec_mesh_peer_command(ExecMeshPeerCommandRequest {
            org_id: self_ctx.org_id,
            target_peer: target.to_owned(),
            command: args.command.clone(),
            working_dir: args.workdir.clone().unwrap_or_default(),
            timeout_seconds: 60,
            ..Default::default()
        })
        .await
        .context("execute command on Mesh peer")?;
    if !resp.stdout.is_empty() {
        // Stdout pipe closure by the caller is non-fatal after remote command execution.
        let _ = std::io::stdout().write_all(&resp.stdout);
    }
    if !resp.stderr.is_empty() {
        // Stderr pipe closure by the caller is non-fatal after remote command execution.
        let _ = std::io::stderr().write_all(&resp.stderr);
    }
    if resp.truncated {
        eprintln!("(output truncated at 1 MiB)");
    }
    Ok(Some(resp.exit_code))
}

async fn resolve_spawn_exec_target(
    platform: &ResolvedPlatformConfig,
    org_id: &str,
    target: &str,
) -> anyhow::Result<String> {
    if uuid::Uuid::parse_str(target).is_ok() {
        return Ok(target.to_owned());
    }
    let env_client = crate::environment_client::EnvironmentClient::new(platform)?;
    let environments = env_client
        .list_environments(org_id, false)
        .await
        .context("list environments")?;
    super::resolve_environment_id_from_list(&environments, target)
}

/// Handles `cw run --in <peer> -- CMD...` when running inside a Sandbox via
/// `/codewire/run/cw-api.sock`.
pub(crate) async fn try_handle_sandbox_run(
    globals: &Globals,
    args: &EnvironmentRunArgs,
) -> anyhow::Result<bool> {
    try_handle_sandbox_run_with(globals, args, &OsEnv).await
}

async fn try_handle_sandbox_run_with(
    globals: &Globals,
    args: &EnvironmentRunArgs,
    env: &impl Env,
) -> anyhow::Result<bool> {
    let Some((platform, self_ctx)) = sandbox_api_session_with(globals, env).await? else {
        return Ok(false);
    };
    if targets_self_sandbox(args.environment.as_deref(), &self_ctx, env) {
        return Ok(false);
    }
    let target_peer = args
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("specify target peer with `--in PEER`"))?;
    let client = build_platform_client(&platform)?;
    let resp = client
        .launch_mesh_peer_session(LaunchMeshPeerSessionRequest {
            org_id: self_ctx.org_id,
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
