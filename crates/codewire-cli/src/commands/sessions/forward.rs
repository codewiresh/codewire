//! `cw forward`: hold one or more local loopback port forwards to a running
//! local VM or cloud environment through its managed OpenSSH alias.
//!
//! Defaults to matching local and remote ports (`cw forward ENV 8788` binds
//! `127.0.0.1:8788 -> 127.0.0.1:8788`), so loopback-only, DNS-rebinding-guarded
//! servers such as Pi Durable (`p2`), Pi Roam, Vite, or Jupyter work without
//! `Host`-header mismatches or manual SSH commands.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::process::Child;

use super::*;
use crate::commands::lifecycle_output::{ResultBlock, environment_command};
use crate::commands::progress::terminal_text;
use crate::error_report::with_next_step;
use crate::output::{Capabilities, OutputMode, Status, StatusLine, VmLocation};

/// How long `cw forward` waits for OpenSSH to bind the first local port.
const READY_WAIT: Duration = Duration::from_secs(45);
const READY_POLL: Duration = Duration::from_millis(200);
/// How long OpenSSH gets to end cleanly once signaled on Ctrl-C.
const CLOSE_WAIT: Duration = Duration::from_secs(3);

/// One local-to-remote TCP port forward (`local` on this machine -> `remote`
/// on the environment's loopback).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PortMapping {
    pub(crate) local: u16,
    pub(crate) remote: u16,
}

impl PortMapping {
    /// Parses `PORT` (`8788` -> `8788:8788`) or `LOCAL:REMOTE` (`9000:8788`).
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (local, remote) = match trimmed.split_once(':') {
            Some((left, right)) => {
                if right.contains(':') {
                    return Err(format!(
                        "invalid port mapping `{trimmed}`; use PORT or LOCAL:REMOTE"
                    ));
                }
                (parse_port(left, trimmed)?, parse_port(right, trimmed)?)
            }
            None => {
                let port = parse_port(trimmed, trimmed)?;
                (port, port)
            }
        };
        Ok(Self { local, remote })
    }
}

fn parse_port(part: &str, original: &str) -> Result<u16, String> {
    let port: u16 = part.parse().map_err(|_| {
        format!("invalid port mapping `{original}`; use a port number between 1 and 65535")
    })?;
    if port == 0 {
        return Err(format!(
            "invalid port mapping `{original}`; port must be between 1 and 65535"
        ));
    }
    Ok(port)
}

#[derive(Debug, Args)]
pub(crate) struct ForwardArgs {
    #[arg(
        value_name = "TARGET",
        required = true,
        num_args = 1..,
        help = "Optional environment name or ID followed by one or more PORT or LOCAL:REMOTE mappings (e.g. `cw forward ENV 8788 8799` or `cw forward 8788`)"
    )]
    pub(crate) targets: Vec<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (defaults to the selected environment when omitted)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "ADDR",
        default_value = "127.0.0.1",
        help = "Local bind address on this computer"
    )]
    pub(crate) bind: IpAddr,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default (`cw org set` changes that)"
    )]
    pub(crate) org: Option<String>,
}

/// Resolved positional arguments for `cw forward`.
#[derive(Debug, PartialEq, Eq)]
struct ParsedForward {
    environment: Option<String>,
    mappings: Vec<PortMapping>,
}

fn parse_forward_targets(
    in_environment: Option<String>,
    targets: &[String],
) -> anyhow::Result<ParsedForward> {
    if targets.is_empty() {
        anyhow::bail!("specify at least one port to forward (e.g. `cw forward ENV 8788`)");
    }

    let (environment, port_tokens) = match in_environment {
        Some(env) => (Some(env), targets),
        None => match PortMapping::parse(&targets[0]) {
            // First token is a port spec: use the selected current environment.
            Ok(_) => (None, targets),
            Err(_) => {
                if targets.len() < 2 {
                    anyhow::bail!(
                        "specify at least one port after environment `{}` (e.g. `cw forward {} 8788`)",
                        targets[0],
                        targets[0]
                    );
                }
                (Some(targets[0].clone()), &targets[1..])
            }
        },
    };

    let mut mappings = Vec::with_capacity(port_tokens.len());
    let mut seen_local = BTreeSet::new();
    for token in port_tokens {
        let mapping = PortMapping::parse(token).map_err(|msg| anyhow::anyhow!(msg))?;
        if !seen_local.insert(mapping.local) {
            anyhow::bail!("local port {} is mapped more than once", mapping.local);
        }
        mappings.push(mapping);
    }

    Ok(ParsedForward {
        environment,
        mappings,
    })
}

enum ForwardTarget {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Local {
        name: String,
        environment_id: String,
    },
    Cloud {
        name: String,
        host: Option<String>,
        environment_id: String,
    },
}

impl ForwardTarget {
    async fn resolve(globals: &Globals, environment: Option<&str>) -> anyhow::Result<Self> {
        match resolve_environment_session_target(globals, environment).await? {
            #[cfg(unix)]
            EnvironmentSessionTarget::Host { target, .. } => anyhow::bail!(
                "the folder {} is on this computer; its ports are already on localhost",
                terminal_text(&target.name)
            ),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            EnvironmentSessionTarget::NativeLocal {
                target,
                environment_id,
                ..
            } => {
                let env = native_environment(&environment_id).await?.ok_or_else(|| {
                    anyhow::anyhow!("local environment {} was not found", target.name)
                })?;
                ensure_native_running(&env)?;
                ensure_native_ssh().await?;
                Ok(Self::Local {
                    name: target.name,
                    environment_id,
                })
            }
            EnvironmentSessionTarget::Platform {
                target,
                host,
                environment_id,
                ..
            } => Ok(Self::Cloud {
                name: target.name,
                host,
                environment_id,
            }),
        }
    }

    fn name(&self) -> String {
        match self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Local { name, .. } => terminal_text(name),
            Self::Cloud { name, .. } => terminal_text(name),
        }
    }

    fn location(&self) -> VmLocation {
        match self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Local { .. } => VmLocation::Local,
            Self::Cloud { .. } => VmLocation::Cloud,
        }
    }

    fn alias(&self) -> String {
        match self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Local { environment_id, .. } => format!("{LOCAL_ALIAS_PREFIX}{environment_id}"),
            Self::Cloud {
                host: Some(host),
                environment_id,
                ..
            } if !host.is_empty() => host_ssh_alias(host, environment_id),
            Self::Cloud { environment_id, .. } => format!("{CLOUD_ALIAS_PREFIX}{environment_id}"),
        }
    }
}

pub(crate) async fn handle_forward_command(
    globals: &Globals,
    args: ForwardArgs,
) -> anyhow::Result<()> {
    let globals = &globals.with_org(args.org.clone());
    let parsed = parse_forward_targets(args.in_environment, &args.targets)?;
    let target = ForwardTarget::resolve(globals, parsed.environment.as_deref()).await?;
    let name = target.name();

    check_local_ports_free(args.bind, &parsed.mappings, &target).await?;
    install_default_managed_ssh_config().context("update ssh config")?;

    let left = leave_signal();
    tokio::pin!(left);

    let mut child = spawn_ssh_forward(&target.alias(), args.bind, &parsed.mappings)?;
    let caps = Capabilities::from_process(OutputMode::Text);
    let mut line = StatusLine::new(std::io::stderr(), &caps);
    let connecting = format!("Connecting to {name}");
    // Best-effort status line on stderr; terminal write failure never aborts forwarding.
    let _ = line.begin(&connecting);
    let first_addr = SocketAddr::new(args.bind, parsed.mappings[0].local);
    let ready = tokio::select! {
        biased;
        () = &mut left => None,
        res = wait_until_listening(&mut child, first_addr) => Some(res),
    };

    match ready {
        None => {
            // Best-effort status line cleanup on stderr.
            let _ = line.clear();
            close_ssh_child(child).await;
            return Ok(());
        }
        Some(Err(err)) => {
            // Best-effort status line cleanup on stderr.
            let _ = line.clear();
            close_ssh_child(child).await;
            return Err(err);
        }
        Some(Ok(())) => {
            // Best-effort status line cleanup on stderr.
            let _ = line.clear();
        }
    }

    print_forwarding_banner(&caps, &name, target.location(), args.bind, &parsed.mappings);

    let ended = tokio::select! {
        biased;
        () = &mut left => false,
        _ = child.wait() => true,
    };
    if ended {
        anyhow::bail!("the port forward connection to {name} ended");
    }
    close_ssh_child(child).await;
    Ok(())
}

async fn check_local_ports_free(
    bind: IpAddr,
    mappings: &[PortMapping],
    target: &ForwardTarget,
) -> anyhow::Result<()> {
    for mapping in mappings {
        let addr = SocketAddr::new(bind, mapping.local);
        if let Err(err) = TcpListener::bind(addr).await {
            let suggested_local = mapping.local.saturating_add(10_000).max(1024);
            let cmd = format!(
                "{} {suggested_local}:{}",
                environment_command(target.location(), "forward", &target.name()),
                mapping.remote
            );
            return Err(with_next_step(
                anyhow::anyhow!("local address {addr} is already in use ({err})"),
                cmd,
            ));
        }
    }
    Ok(())
}

fn ssh_forward_arguments(alias: &str, bind: IpAddr, mappings: &[PortMapping]) -> Vec<String> {
    let mut args = vec![
        "-N".to_owned(),
        "-o".to_owned(),
        "BatchMode=yes".to_owned(),
        "-o".to_owned(),
        "ExitOnForwardFailure=yes".to_owned(),
    ];
    let bind_str = match bind {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    for mapping in mappings {
        args.push("-L".to_owned());
        args.push(format!(
            "{bind_str}:{}:127.0.0.1:{}",
            mapping.local, mapping.remote
        ));
    }
    args.push(alias.to_owned());
    args
}

fn spawn_ssh_forward(alias: &str, bind: IpAddr, mappings: &[PortMapping]) -> anyhow::Result<Child> {
    let mut command = crate::process::tokio_command("ssh", &[]);
    command
        .args(ssh_forward_arguments(alias, bind, mappings))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    command.spawn().map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => {
            anyhow::anyhow!(
                "`cw forward` connects through OpenSSH, and no `ssh` is on PATH; install OpenSSH"
            )
        }
        _ => anyhow::anyhow!("start ssh port forward: {err}"),
    })
}

async fn wait_until_listening(child: &mut Child, addr: SocketAddr) -> anyhow::Result<()> {
    let probe_addr = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        }
        IpAddr::V6(v6) if v6.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), addr.port())
        }
        _ => addr,
    };
    let deadline = tokio::time::Instant::now() + READY_WAIT;
    loop {
        if !matches!(child.try_wait(), Ok(None)) {
            anyhow::bail!("the connection to the environment ended before forwarding became ready");
        }
        if TcpStream::connect(probe_addr).await.is_ok() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for the port forward to open");
        }
        tokio::time::sleep(READY_POLL).await;
    }
}

fn print_forwarding_banner(
    caps: &Capabilities,
    name: &str,
    location: VmLocation,
    bind: IpAddr,
    mappings: &[PortMapping],
) {
    let place = match location {
        VmLocation::Local => "local VM",
        VmLocation::Cloud => "cloud VM",
    };
    ResultBlock::new(Status::Done, format!("Forwarding {name} · {place}")).print(caps);
    let host = match bind {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    for mapping in mappings {
        println!("  http://{host}:{} -> :{}", mapping.local, mapping.remote);
    }
    eprintln!("  Ctrl-C to stop");
}

async fn close_ssh_child(mut child: Child) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(group) = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .and_then(rustix::process::Pid::from_raw)
    {
        // A group that is already gone needs no signal.
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::TERM);
        if tokio::time::timeout(CLOSE_WAIT, child.wait()).await.is_ok() {
            return;
        }
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    }
    let _ = child.kill().await;
}

/// Resolves when the user asks `cw forward` to stop (Ctrl-C or SIGTERM).
async fn leave_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match &mut terminate {
                    Some(sig) => {
                        sig.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests;
