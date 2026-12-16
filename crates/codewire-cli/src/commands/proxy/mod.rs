//! `cw proxy` — run any host process, shell, or container behind Codewire's
//! credential proxy (`run`, `shell`, `serve`).

use std::path::PathBuf;

use anyhow::Context as _;
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;

use super::{Globals, OutputFormat, StoragePlacementArg};

mod bootstrap;
mod render;
mod session;
#[cfg(test)]
mod tests;
mod virtual_runner;

const PROXY_RUN_LONG_ABOUT: &str = "\
Run one command on this computer behind Codewire's credential proxy.

Starts an ephemeral name-constrained TLS proxy for the selected profile and secrets, runs
COMMAND with `cwp1_…` placeholders and plain environment variables, forwards signals and
COMMAND's exact exit status, and invalidates all placeholders on exit. Stdout stays clean,
so `cw proxy run` drops directly into pipes and stdio MCP server configs.

Examples:
  cw proxy run claude
  cw proxy run --local --profile work -- claude --resume
  cw proxy run --cloud --profile work --secrets myapp/staging pytest
  cw proxy run --no-profile --secrets myapp/dev --env-file .env.local -e LOG_LEVEL=debug npm start
  cw proxy run --dry-run --profile work --secrets myapp/dev -- true
  cw proxy run --trace --secrets myapp/dev -- curl -sS https://api.stripe.com/v1/balance";

const PROXY_RUN_AFTER_HELP: &str = "\
What to do next:
  • Nothing stored yet? Run `cw credentials add` or `cw secrets set`.
  • Mixing stores? Prefix names explicitly: `--profile local:work --secrets cloud:myapp/dev`.
  • Wrapping a stdio MCP server? Use `\"command\": \"cw\", \"args\": [\"proxy\", \"run\", \"--no-profile\", \"--secrets\", \"mcp\", \"--\", \"npx\", \"-y\", \"@linear/mcp-server\"]`.";

const PROXY_SHELL_LONG_ABOUT: &str = "\
Open an interactive shell ($SHELL) on this computer behind Codewire's credential proxy.

Every command you run inside the shell inherits the session's `HTTPS_PROXY`, CA trust,
`cwp1_…` placeholders, isolated agent logins, `SSH_AUTH_SOCK`, and plain environment
variables (`CW_PROXY_SESSION=1` marks the subshell). Type `exit` or Ctrl-D to close the
shell and invalidate all placeholders.

Examples:
  cw proxy shell                                          # default profile or codewire.yaml
  cw proxy shell --local --profile work --secrets myapp/dev
  cw proxy shell --cloud --profile team --env-file .env.local
  cw proxy shell --trace --secrets myapp/dev              # watch proxy swaps live on stderr";

const PROXY_SHELL_AFTER_HELP: &str = "\
What to do next:
  • Inspect what is active inside the shell: `env | grep -E 'PROXY|cwp1_'` (real keys never appear).
  • Run a single command without an interactive shell: `cw proxy run … -- COMMAND`.";

const PROXY_SERVE_LONG_ABOUT: &str = "\
Run a foreground credential proxy session for Docker containers, Compose, IDEs, or CI steps.

Starts the authenticated HTTP CONNECT proxy, writes a `0600` `session.env` file (containing
`HTTPS_PROXY`, CA trust variables, `cwp1_…` placeholders, and plain secrets) plus `ca.pem`
and `ca-bundle.pem`, and serves until Ctrl-C (SIGINT/SIGTERM).

Examples:
  cw proxy serve --bind container --profile work --secrets myapp/dev
  cw proxy serve --cloud --bind container --secrets myapp/staging --output json
  cw proxy serve --local --secrets myapp/dev --env-file .env.local";

const PROXY_SERVE_AFTER_HELP: &str = "\
What to do next:
  • Start `cw proxy serve --bind container …`, then copy the printed `→ docker run …` command
    (it passes `--env-file` and mounts `ca.pem` and `ca-bundle.pem` read-only at matching paths).
  • In CI scripts, pass `--output json`, read `.env_file` and `.pid`, and `kill -TERM` on teardown.";

#[derive(Debug, Args)]
pub(crate) struct ProxyArgs {
    #[command(subcommand)]
    pub(crate) command: ProxyCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProxyCommand {
    #[command(
        about = "Run one command behind the credential proxy (stdout stays clean for pipes and MCP)",
        long_about = PROXY_RUN_LONG_ABOUT,
        after_help = PROXY_RUN_AFTER_HELP,
        override_usage = "cw proxy run [OPTIONS] [--] <COMMAND>..."
    )]
    Run(ProxyRunArgs),
    #[command(
        about = "Open an interactive shell ($SHELL) behind the credential proxy",
        long_about = PROXY_SHELL_LONG_ABOUT,
        after_help = PROXY_SHELL_AFTER_HELP
    )]
    Shell(ProxyShellArgs),
    #[command(
        about = "Run a foreground proxy session and write session.env for containers, IDEs, or CI",
        long_about = PROXY_SERVE_LONG_ABOUT,
        after_help = PROXY_SERVE_AFTER_HELP
    )]
    Serve(ProxyServeArgs),
}

#[derive(Debug, Clone, Args)]
pub(crate) struct ProxySelectionArgs {
    #[arg(
        long,
        value_name = "PROFILE",
        help_heading = "Credentials and secrets",
        help = "Profile to attach (e.g. work, local:work); defaults to codewire.yaml, then your default profile"
    )]
    pub(crate) profile: Option<String>,
    #[arg(
        long,
        alias = "no-credentials",
        conflicts_with = "profile",
        help_heading = "Credentials and secrets",
        help = "Attach no profile, ignoring codewire.yaml and defaults"
    )]
    pub(crate) no_profile: bool,
    #[arg(
        long,
        value_name = "PROJECT[/ENV]",
        help_heading = "Credentials and secrets",
        help = "Secret project (and optional environment) to inject; host-bound keys stay proxied as `cwp1_…`, plain keys enter plain"
    )]
    pub(crate) secrets: Option<String>,
    #[arg(
        long,
        value_enum,
        value_name = "STORE",
        help_heading = "Credentials and secrets",
        help = "Include your personal application secrets"
    )]
    pub(crate) user_secrets: Option<StoragePlacementArg>,
    #[arg(
        long,
        help_heading = "Credentials and secrets",
        help = "Include your organization's application secrets (cloud)"
    )]
    pub(crate) org_secrets: bool,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help_heading = "Credentials and secrets",
        help = "Organization for cloud selections; overrides saved default"
    )]
    pub(crate) org: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyRunArgs {
    #[command(flatten)]
    pub(crate) selection: ProxySelectionArgs,
    #[arg(
        long = "env-file",
        value_name = "FILE",
        help_heading = "Environment variables",
        help = "Load plain KEY=VALUE defaults from FILE; repeatable"
    )]
    pub(crate) env_file: Vec<PathBuf>,
    #[arg(
        short = 'e',
        long = "env",
        value_name = "KEY[=VALUE]",
        help_heading = "Environment variables",
        help = "Set a plain variable (KEY alone forwards its current value from this shell without putting it in argv); repeatable"
    )]
    pub(crate) env: Vec<String>,
    #[arg(
        long,
        help_heading = "Diagnostics",
        help = "Show resolved profile, proxied hosts/keys, and plain variable names without starting the proxy or running COMMAND"
    )]
    pub(crate) dry_run: bool,
    #[arg(
        long,
        help_heading = "Diagnostics",
        help = "Stream compact proxy events to stderr (hosts & status codes only; never headers, bodies, or secret values)"
    )]
    pub(crate) trace: bool,
    #[arg(
        last = true,
        required = true,
        value_name = "COMMAND",
        help = "Command and arguments to run (`--` is optional unless passing cw flags)"
    )]
    pub(crate) command: Vec<String>,
}

#[derive(Debug, Args)]
pub(crate) struct ProxyShellArgs {
    #[command(flatten)]
    pub(crate) selection: ProxySelectionArgs,
    #[arg(
        long = "env-file",
        value_name = "FILE",
        help_heading = "Environment variables",
        help = "Load plain KEY=VALUE defaults from FILE; repeatable"
    )]
    pub(crate) env_file: Vec<PathBuf>,
    #[arg(
        short = 'e',
        long = "env",
        value_name = "KEY[=VALUE]",
        help_heading = "Environment variables",
        help = "Set a plain variable in the shell (KEY alone forwards its current value); repeatable"
    )]
    pub(crate) env: Vec<String>,
    #[arg(
        long,
        help_heading = "Diagnostics",
        help = "Show resolved profile, proxied hosts/keys, and plain variable names without opening a shell"
    )]
    pub(crate) dry_run: bool,
    #[arg(
        long,
        help_heading = "Diagnostics",
        help = "Stream compact proxy events to stderr while the shell runs"
    )]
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
        long = "env-file",
        value_name = "FILE",
        help_heading = "Environment variables",
        help = "Include plain KEY=VALUE defaults from FILE in session.env"
    )]
    pub(crate) env_file: Vec<PathBuf>,
    #[arg(
        short = 'e',
        long = "env",
        value_name = "KEY[=VALUE]",
        help_heading = "Environment variables",
        help = "Include an extra variable in session.env; repeatable"
    )]
    pub(crate) env: Vec<String>,
    #[arg(
        long,
        value_enum,
        value_name = "MODE",
        default_value_t = ProxyBindMode::Local,
        help_heading = "Listener and output",
        help = "Where the proxy listens: `local` (127.0.0.1) or `container` (reachable via host.docker.internal)"
    )]
    pub(crate) bind: ProxyBindMode,
    #[arg(
        short = 'o',
        long = "output",
        value_enum,
        value_name = "FORMAT",
        default_value_t = OutputFormat::Text,
        help_heading = "Listener and output",
        help = "Output format (`json` prints proxy_url, ca_cert_path, ca_bundle_path, env_file, hosts, pid)"
    )]
    pub(crate) output: OutputFormat,
    #[arg(
        long,
        help_heading = "Listener and output",
        help = "Show resolved profile, proxied hosts/keys, and plain variable names without starting the listener"
    )]
    pub(crate) dry_run: bool,
    #[arg(
        long,
        help_heading = "Listener and output",
        help = "Stream compact proxy events to stderr"
    )]
    pub(crate) trace: bool,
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
                &run_args.env_file,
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
                &shell_args.env_file,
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

#[allow(clippy::too_many_arguments)]
async fn run_wrapped(
    globals: &Globals,
    selection: &ProxySelectionArgs,
    env_files: &[PathBuf],
    extra_env: &[String],
    dry_run: bool,
    trace: bool,
    command: &[String],
    is_shell: bool,
) -> anyhow::Result<()> {
    let subcommand = if is_shell { "shell" } else { "run" };
    let resolved =
        session::resolve_proxy_selection(globals, selection, env_files, extra_env, subcommand)
            .await?;
    if dry_run {
        print!(
            "{}",
            render::render_dry_run(&resolved, globals, selection, subcommand, command)
        );
        return Ok(());
    }

    let mut proxy =
        session::start_proxy_session(resolved, ProxyBindMode::Local, false, trace).await?;
    if is_shell {
        proxy
            .env
            .insert("CW_PROXY_SESSION".to_owned(), "1".to_owned());
    }

    let (program, args) = command
        .split_first()
        .context("a command to run is required")?;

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
    let resolved = session::resolve_proxy_selection(
        globals,
        &args.selection,
        &args.env_file,
        &args.env,
        "serve",
    )
    .await?;
    if args.dry_run {
        print!(
            "{}",
            render::render_dry_run(&resolved, globals, &args.selection, "serve", &[])
        );
        return Ok(());
    }

    let proxy = session::start_proxy_session(resolved, args.bind, true, args.trace).await?;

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
            print!(
                "{}",
                render::render_serve_text(
                    proxy.proxy_url.as_deref(),
                    proxy.ca_files.as_ref().map(|f| f.ca_pem.as_path()),
                    proxy.ca_files.as_ref().map(|f| f.ca_bundle_pem.as_path()),
                    &env_file,
                    &proxy.bound_hosts,
                    args.bind,
                )
            );
        }
    }

    wait_for_shutdown_signal().await;
    proxy.shutdown().await;
    Ok(())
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
