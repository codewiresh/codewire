//! `cw proxy` — run any host process, shell, or container behind Codewire's
//! credential proxy (`run`, `shell`, `serve`).

use anyhow::Context as _;
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;

use super::{Globals, OutputFormat, StoragePlacementArg};

mod bootstrap;
mod session;
mod virtual_runner;

#[derive(Debug, Args)]
pub(crate) struct ProxyArgs {
    #[command(subcommand)]
    pub(crate) command: ProxyCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProxyCommand {
    #[command(
        about = "Run a command on this host behind the credential proxy",
        long_about = "Start an ephemeral host credential proxy for the selected profile and secrets, run COMMAND with placeholders and a name-constrained CA, and tear down all placeholders when COMMAND exits."
    )]
    Run(ProxyRunArgs),
    #[command(
        about = "Open an interactive shell on this host behind the credential proxy",
        long_about = "Start an ephemeral host credential proxy and open $SHELL inside it. Exiting the shell stops the proxy and invalidates all placeholders."
    )]
    Shell(ProxyShellArgs),
    #[command(
        about = "Run a foreground proxy session for containers, IDEs, or CI steps",
        long_about = "Start a foreground HTTP CONNECT credential proxy, write session.env and CA bundles, and serve until Ctrl-C (SIGINT/SIGTERM)."
    )]
    Serve(ProxyServeArgs),
}

#[derive(Debug, Clone, Args)]
pub(crate) struct ProxySelectionArgs {
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for cloud selections; overrides the saved default"
    )]
    pub(crate) org: Option<String>,
    #[arg(
        long,
        value_name = "PROFILE",
        help = "Credential profile (e.g. local:work or platform:work); otherwise uses codewire.yaml, then your default profile"
    )]
    pub(crate) profile: Option<String>,
    #[arg(
        long,
        alias = "no-credentials",
        conflicts_with = "profile",
        help = "Run without a credential profile, even when codewire.yaml names one or you have a default"
    )]
    pub(crate) no_profile: bool,
    #[arg(
        long,
        value_name = "PROJECT[/ENV]",
        help = "Application-secret project (and optional environment)"
    )]
    pub(crate) secrets: Option<String>,
    #[arg(
        long,
        value_enum,
        help = "Include personal application secrets from this store"
    )]
    pub(crate) user_secrets: Option<StoragePlacementArg>,
    #[arg(
        long,
        help = "Include the current platform organization's application secrets"
    )]
    pub(crate) org_secrets: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyRunArgs {
    #[command(flatten)]
    pub(crate) selection: ProxySelectionArgs,
    #[arg(
        short = 'e',
        long = "env",
        value_name = "KEY[=VALUE]",
        help = "Set an extra environment variable on the child process; repeatable"
    )]
    pub(crate) env: Vec<String>,
    #[arg(
        long,
        help = "Print resolved hosts, credentials, and secret sources without running the command"
    )]
    pub(crate) dry_run: bool,
    #[arg(
        long,
        help = "Print compact proxy metadata events to stderr (never headers, bodies, or values)"
    )]
    pub(crate) trace: bool,
    #[arg(
        last = true,
        required = true,
        value_name = "COMMAND",
        help = "Command and arguments to run behind the credential proxy"
    )]
    pub(crate) command: Vec<String>,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyShellArgs {
    #[command(flatten)]
    pub(crate) selection: ProxySelectionArgs,
    #[arg(
        short = 'e',
        long = "env",
        value_name = "KEY[=VALUE]",
        help = "Set an extra environment variable in the shell; repeatable"
    )]
    pub(crate) env: Vec<String>,
    #[arg(long, help = "Print resolved selection without opening a shell")]
    pub(crate) dry_run: bool,
    #[arg(long, help = "Print compact proxy metadata events to stderr")]
    pub(crate) trace: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum, Default)]
pub(crate) enum ProxyBindMode {
    #[default]
    Local,
    Container,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyServeArgs {
    #[command(flatten)]
    pub(crate) selection: ProxySelectionArgs,
    #[arg(
        short = 'e',
        long = "env",
        value_name = "KEY[=VALUE]",
        help = "Include an extra environment variable in session.env; repeatable"
    )]
    pub(crate) env: Vec<String>,
    #[arg(
        long,
        value_enum,
        default_value_t = ProxyBindMode::Local,
        help = "Listener bind scope: local (127.0.0.1) or container (host.docker.internal)"
    )]
    pub(crate) bind: ProxyBindMode,
    #[arg(long, help = "Print compact proxy metadata events to stderr")]
    pub(crate) trace: bool,
    #[arg(
        short = 'o',
        long = "output",
        value_enum,
        default_value_t = OutputFormat::Text,
        help = "Output format"
    )]
    pub(crate) output: OutputFormat,
}

#[derive(Serialize)]
struct ServeJsonOutput {
    proxy_url: Option<String>,
    ca_cert_path: Option<String>,
    ca_bundle_path: Option<String>,
    env_file: String,
    hosts: Vec<String>,
    pid: u32,
}

pub(crate) async fn handle_proxy_command(globals: &Globals, args: ProxyArgs) -> anyhow::Result<()> {
    match args.command {
        ProxyCommand::Run(run_args) => {
            run_wrapped(
                globals,
                &run_args.selection,
                &run_args.env,
                run_args.dry_run,
                run_args.trace,
                &run_args.command,
                false,
            )
            .await
        }
        ProxyCommand::Shell(shell_args) => {
            let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());
            run_wrapped(
                globals,
                &shell_args.selection,
                &shell_args.env,
                shell_args.dry_run,
                shell_args.trace,
                &[shell],
                true,
            )
            .await
        }
        ProxyCommand::Serve(serve_args) => run_serve(globals, serve_args).await,
    }
}

async fn run_wrapped(
    globals: &Globals,
    selection: &ProxySelectionArgs,
    extra_env: &[String],
    dry_run: bool,
    trace: bool,
    command: &[String],
    is_shell: bool,
) -> anyhow::Result<()> {
    let resolved = session::resolve_proxy_selection(globals, selection, extra_env).await?;
    if dry_run {
        print_dry_run(&resolved);
        return Ok(());
    }

    let mut proxy = session::start_proxy_session(resolved, ProxyBindMode::Local, trace).await?;
    if is_shell {
        proxy
            .env
            .insert("CW_PROXY_SESSION".to_owned(), "1".to_owned());
    }

    let (program, args) = command
        .split_first()
        .context("a command to run is required after --")?;

    let mut child = crate::process::tokio_command(program, &[])
        .args(args)
        .envs(&proxy.env)
        .spawn()
        .with_context(|| format!("spawn `{program}`"))?;

    let status = wait_with_signal_forwarding(&mut child).await;
    proxy.shutdown().await;

    let status = status.with_context(|| format!("wait for `{program}`"))?;
    if let Some(code) = status.code() {
        if code != 0 {
            std::process::exit(code);
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            if let Some(sig) = status.signal() {
                std::process::exit(128 + sig);
            }
        }
    }
    Ok(())
}

async fn run_serve(globals: &Globals, args: ProxyServeArgs) -> anyhow::Result<()> {
    let resolved = session::resolve_proxy_selection(globals, &args.selection, &args.env).await?;
    let proxy = session::start_proxy_session(resolved, args.bind, args.trace).await?;

    let env_file = proxy.session_dir.join("session.env");
    bootstrap::write_session_env_file(&env_file, &proxy.env)?;

    match args.output {
        OutputFormat::Json => {
            let payload = ServeJsonOutput {
                proxy_url: proxy.proxy_url.clone(),
                ca_cert_path: proxy
                    .ca_files
                    .as_ref()
                    .map(|f| f.ca_pem.to_string_lossy().into_owned()),
                ca_bundle_path: proxy
                    .ca_files
                    .as_ref()
                    .map(|f| f.ca_bundle_pem.to_string_lossy().into_owned()),
                env_file: env_file.to_string_lossy().into_owned(),
                hosts: proxy.bound_hosts.clone(),
                pid: std::process::id(),
            };
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        OutputFormat::Text => {
            if let Some(url) = &proxy.proxy_url {
                println!("Proxy:     {url}");
            }
            if let Some(ca) = &proxy.ca_files {
                println!("CA cert:   {}", ca.ca_pem.display());
                println!("CA bundle: {}", ca.ca_bundle_pem.display());
            }
            println!("Env file:  {}", env_file.display());
            if !proxy.bound_hosts.is_empty() {
                println!("Hosts:     {}", proxy.bound_hosts.join(", "));
            }
            println!("\nCtrl-C to stop and invalidate placeholders.");
        }
    }

    wait_for_shutdown_signal().await;
    proxy.shutdown().await;
    Ok(())
}

fn print_dry_run(resolved: &session::ResolvedProxySelection) {
    if let Some(profile) = &resolved.sources.profile {
        println!(
            "Profile:   {} (rev {})",
            profile.reference, profile.revision
        );
    }
    if let Some(project) = &resolved.sources.project_name {
        match &resolved.sources.project_environment_name {
            Some(env) => println!("Secrets:   {project}/{env}"),
            None => println!("Secrets:   {project}"),
        }
    }
    if !resolved.bound_hosts.is_empty() {
        println!("Proxied hosts (CA name-constrained):");
        for host in &resolved.bound_hosts {
            println!("  {host}");
        }
    }
    if !resolved.bound_suffixes.is_empty() {
        for suffix in &resolved.bound_suffixes {
            println!("  *.{suffix}");
        }
    }
}

async fn wait_with_signal_forwarding(
    child: &mut tokio::process::Child,
) -> std::io::Result<std::process::ExitStatus> {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            status = child.wait() => return status,
            _ = tokio::signal::ctrl_c() => {
                // Child in the same foreground process group receives SIGINT directly.
            }
            _ = sigterm.recv() => {
                if let Some(pid) = child.id() {
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGTERM);
                    }
                }
            }
        }
    }
}

async fn wait_for_shutdown_signal() {
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            if let Some(sig) = &mut sigterm {
                sig.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}
