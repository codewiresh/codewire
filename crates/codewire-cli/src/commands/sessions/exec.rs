//! `cw exec`: run a command once, as `ssh HOST COMMAND` does.
//!
//! No session is made. In a local VM the command runs over the environment
//! daemon's `ExecService.Run` stream: output streams back, stdin is passed
//! through and closed explicitly, and when the stream goes away the daemon
//! ends the command's process group. A cloud environment's public edge
//! carries only its session streams full duplex, so there the command runs
//! over the environment's tailnet, the way `cw shell` reaches it, as an SSH
//! exec that ends with its channel. A trusted host is this machine as you,
//! and its daemon admits only durable sessions, so there the command runs
//! here, in the environment's folder.

use super::*;
use codewire_proto::codewire::v1::{
    RunRequest, RunResize, RunResponse, RunStart, run_request, run_response,
};

mod direct;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod mux;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod name_cache;

struct DirectCloudTarget {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    config_dir: std::path::PathBuf,
    platform: config::ResolvedPlatformConfig,
    org_id: String,
    environment_id: String,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    cached_name: Option<String>,
}

/// `cw exec [--in ENV] COMMAND...`: exits with the command's status.
pub(crate) async fn handle_exec_command(globals: &Globals, args: ExecArgs) -> anyhow::Result<()> {
    anyhow::ensure!(
        !args.command.is_empty(),
        "`cw exec` needs a command: `cw exec --in ENV COMMAND`"
    );
    let env = parse_env_overrides(&args.env, &OsEnv)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut direct_mux_failure: Option<mux::MuxConnectFailure> = None;
    let mut direct_inproc_attempted = false;
    let mut direct_stream_attempted = false;
    let mut replay_stdin: Vec<u8> = Vec::new();
    let mut stdin_touched = false;
    if let Some(direct) = try_direct_cloud_exec_target(globals, args.environment.as_deref()).await?
    {
        let mut direct_client: Option<codewire_client::CodewireClient> = None;
        if direct::enabled(&args) {
            direct_stream_attempted = true;
            let client = match direct_client.as_ref() {
                Some(client) => client,
                None => direct_client.insert(codewire_client(&direct.platform)?),
            };
            match direct::try_stream_exec(
                client,
                &direct.org_id,
                &direct.environment_id,
                &args,
                &env,
            )
            .await
            {
                direct::DirectExecOutcome::Executed(code) => return exit_with(code),
                direct::DirectExecOutcome::AuthDenied(error)
                | direct::DirectExecOutcome::StreamBroken(error) => return Err(error),
                direct::DirectExecOutcome::NotRunning(_)
                | direct::DirectExecOutcome::Fallback { .. } => {}
            }
        } else {
            let mut try_tailnet_fast_path = true;
            if direct::enabled_run(&direct.platform.server_url) {
                direct_stream_attempted = true;
                let client = match direct_client.as_ref() {
                    Some(client) => client,
                    None => direct_client.insert(codewire_client(&direct.platform)?),
                };
                match direct::try_run_exec(
                    client,
                    &direct.org_id,
                    &direct.environment_id,
                    &args,
                    &env,
                )
                .await
                {
                    direct::DirectExecOutcome::Executed(code) => return exit_with(code),
                    direct::DirectExecOutcome::AuthDenied(error)
                    | direct::DirectExecOutcome::StreamBroken(error) => return Err(error),
                    direct::DirectExecOutcome::NotRunning(_) => {
                        try_tailnet_fast_path = false;
                    }
                    direct::DirectExecOutcome::Fallback {
                        replay_stdin: replayed,
                        stdin_touched: touched,
                    } => {
                        replay_stdin = replayed;
                        stdin_touched = touched;
                    }
                }
            }
            if try_tailnet_fast_path {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                if !stdin_touched {
                    match mux::try_exec_via_mux(
                        &direct.config_dir,
                        &direct.platform,
                        &direct.org_id,
                        &direct.environment_id,
                        &args,
                        &env,
                    )
                    .await?
                    {
                        mux::MuxOutcome::Executed(code) => return exit_with(code),
                        mux::MuxOutcome::ConnectFailed(failure) => {
                            direct_mux_failure = Some(failure);
                        }
                        mux::MuxOutcome::Fallback => {}
                    }
                }
                if stdin_touched || !mux_attempted() {
                    direct_inproc_attempted = true;
                    let client = match direct_client.as_ref() {
                        Some(client) => client,
                        None => direct_client.insert(codewire_client(&direct.platform)?),
                    };
                    let connect_fut = async {
                        codewire_client::tailnet_session::EnvironmentTailnet::connect_exec(
                            client,
                            &direct.org_id,
                            &direct.environment_id,
                        )
                        .await
                        .context("reach the environment over its tailnet")
                    };
                    let dir_fut = async {
                        match args.workdir {
                            Some(_) => String::new(),
                            None => {
                                declared_working_dir(client, &direct.org_id, &direct.environment_id)
                                    .await
                            }
                        }
                    };
                    let (connected, default_dir) = tokio::join!(connect_fut, dir_fut);
                    if let Ok(tailnet) = connected {
                        let code = run_connected_platform_exec(
                            tailnet,
                            &args,
                            &env,
                            &default_dir,
                            std::mem::take(&mut replay_stdin),
                        )
                        .await?;
                        return exit_with(code);
                    }
                }
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(name) = direct.cached_name.as_deref() {
            name_cache::remove(
                &direct.config_dir,
                &direct.platform.server_url,
                globals.org.as_deref(),
                name,
            );
        }
        // Fall through to full target resolution + hibernate wake so missing
        // IDs, stale orgs, hibernated sandboxes, and stopped sandboxes keep
        // their exact existing behaviour and diagnostics.
    }
    let target = resolve_environment_session_target(globals, args.environment.as_deref())
        .await
        .map_err(crate::command_line::name_hint)?;
    super::wake_hibernated_session_target(globals, &target).await?;
    let code = match target {
        #[cfg(unix)]
        EnvironmentSessionTarget::Host { environment, .. } => {
            let api_socket = if environment.network.is_some() {
                let _ = super::host_session_client(&environment).await?;
                Some(environment.root().join("cw-api.sock"))
            } else {
                None
            };
            exec_on_host_with_socket(&environment.path, api_socket.as_deref(), &args, env).await?
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        EnvironmentSessionTarget::NativeLocal {
            target,
            environment_id,
            working_dir,
            ..
        } => {
            let ran = async {
                let client = super::native_environment_data_client(&environment_id).await?;
                let stream = client.run(run_start(&args, env, &working_dir)?).await?;
                drive(LocalStream(stream), args.tty).await
            };
            match ran.await {
                Ok(code) => code,
                Err(error) => {
                    return Err(crate::commands::explain_not_running(
                        globals,
                        Some(&target.name),
                        error,
                    )
                    .await);
                }
            }
        }
        EnvironmentSessionTarget::Platform {
            org_id,
            environment_id,
            hibernated,
            client,
            ..
        } => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if let Some(requested) = args.environment.as_deref().and_then(trimmed_str)
                && uuid::Uuid::parse_str(requested).is_err()
                && let Ok(paths) = ResolvePaths::from_env(&OsEnv)
                && let Ok(platform) = resolve_platform(globals, &paths, &OsEnv)
            {
                let config_dir = platform
                    .config_dir
                    .as_deref()
                    .unwrap_or(&paths.platform_config_dir);
                name_cache::store(
                    config_dir,
                    &platform.server_url,
                    globals.org.as_deref(),
                    requested,
                    &org_id,
                    &environment_id,
                );
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if !hibernated && let Some(failure) = direct_mux_failure {
                return Err(failure
                    .explain(
                        &client,
                        &org_id,
                        &environment_id,
                        args.environment.as_deref(),
                    )
                    .await);
            }
            let transport = PlatformExecTransport {
                allow_mux: !stdin_touched && (hibernated || !direct_inproc_attempted),
                allow_direct_stream: hibernated || !direct_stream_attempted,
                replay_stdin,
                stdin_touched,
            };
            exec_on_platform(
                globals,
                &client,
                &org_id,
                &environment_id,
                &args,
                &env,
                transport,
            )
            .await?
        }
    };
    exit_with(code)
}

fn mux_attempted() -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        mux::mux_enabled()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

async fn no_local_exec_conflict(requested: &str) -> bool {
    #[cfg(unix)]
    if host_environment(requested).ok().flatten().is_some() {
        return false;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        matches!(local_environment_named(requested).await, Ok(false))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = requested;
        true
    }
}

/// Attempts to resolve a cloud `cw exec` target purely from local state
/// (persisted `cw use` cloud UUID, explicit UUID, or short-lived local name
/// cache) so warm mux and direct `StreamExec` hits skip upfront HTTPS
/// target-resolution RPCs and TLS setup. Stopped, hibernated, missing, or
/// stale targets fall through to `resolve_environment_session_target` for
/// exact diagnostics (#4689, #6790, #8109).
async fn try_direct_cloud_exec_target(
    globals: &Globals,
    environment: Option<&str>,
) -> anyhow::Result<Option<DirectCloudTarget>> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let no_local_conflict = match (globals.placement, environment.and_then(trimmed_str)) {
        (Some(EnvironmentPlacement::Platform), _) => true,
        (Some(EnvironmentPlacement::Local), _) => false,
        (None, Some(requested)) => no_local_exec_conflict(requested).await,
        (None, None) => false,
    };
    try_direct_cloud_exec_target_with(globals, &paths, &env, environment, no_local_conflict)
}

fn try_direct_cloud_exec_target_with(
    globals: &Globals,
    paths: &ResolvePaths,
    env: &impl config::Env,
    environment: Option<&str>,
    no_local_conflict: bool,
) -> anyhow::Result<Option<DirectCloudTarget>> {
    if globals.placement == Some(EnvironmentPlacement::Local) {
        return Ok(None);
    }
    let explicit_cloud = globals.placement == Some(EnvironmentPlacement::Platform);
    let platform = match resolve_platform(globals, paths, env) {
        Ok(platform) => platform,
        Err(error) if explicit_cloud => return Err(error),
        Err(_) => return Ok(None),
    };
    if platform.sandbox_api_socket.is_some() {
        return Ok(None);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let config_dir = platform
        .config_dir
        .clone()
        .unwrap_or_else(|| paths.platform_config_dir.clone());

    let current_cloud_matches = |current: &config::CurrentTargetConfig| -> bool {
        current.kind == "env"
            && uuid::Uuid::parse_str(&current.target_ref).is_ok()
            && super::servers::ensure_current_cloud_target_matches_server(
                &paths.mesh_data_dir,
                &paths.platform_config_dir,
                &current.target_ref,
                &platform.server_url,
            )
            .is_ok()
    };

    let (org_id, environment_id, cached_name): (String, String, Option<String>) = match environment
        .and_then(trimmed_str)
    {
        None => {
            let selected = if explicit_cloud {
                super::target::select_current_for_placement(paths, EnvironmentPlacement::Platform)?
            } else {
                let Ok(current) = config::current_target(&paths.mesh_data_dir) else {
                    return Ok(None);
                };
                current
            };
            if !current_cloud_matches(&selected) {
                return Ok(None);
            }
            let Some(org_id) = direct_org_id(&platform, globals.org.as_deref()) else {
                return Ok(None);
            };
            (org_id, selected.target_ref, None)
        }
        Some(requested) if uuid::Uuid::parse_str(requested).is_ok() => {
            let Some(org_id) = direct_org_id(&platform, globals.org.as_deref()) else {
                return Ok(None);
            };
            let allow = explicit_cloud
                || no_local_conflict
                || config::current_target(&paths.mesh_data_dir)
                    .ok()
                    .is_some_and(|current| {
                        current_cloud_matches(&current) && current.target_ref == requested
                    });
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let allow = allow || mux::has_warm_socket(&config_dir, &platform, &org_id, requested);
            if !allow {
                return Ok(None);
            }
            (org_id, requested.to_owned(), None)
        }
        Some(requested) => {
            if let Some(org_id) = direct_org_id(&platform, globals.org.as_deref())
                && let Ok(current) = config::current_target(&paths.mesh_data_dir)
                && current_cloud_matches(&current)
                && current.name == requested
            {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let allow = explicit_cloud
                    || no_local_conflict
                    || mux::has_warm_socket(&config_dir, &platform, &org_id, &current.target_ref);
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let allow = explicit_cloud || no_local_conflict;
                if allow {
                    return Ok(Some(DirectCloudTarget {
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        config_dir,
                        platform,
                        org_id,
                        environment_id: current.target_ref,
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        cached_name: None,
                    }));
                }
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if (mux::mux_enabled() || direct::enabled_for_cache())
                && let Some((org_id, environment_id)) = name_cache::lookup(
                    &config_dir,
                    &platform.server_url,
                    globals.org.as_deref(),
                    requested,
                )
                && (explicit_cloud
                    || no_local_conflict
                    || mux::has_warm_socket(&config_dir, &platform, &org_id, &environment_id))
            {
                (org_id, environment_id, Some(requested.to_owned()))
            } else {
                return Ok(None);
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            return Ok(None);
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = cached_name;
    Ok(Some(DirectCloudTarget {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        config_dir,
        platform,
        org_id,
        environment_id,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        cached_name,
    }))
}

struct PlatformExecTransport {
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    allow_mux: bool,
    allow_direct_stream: bool,
    replay_stdin: Vec<u8>,
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    stdin_touched: bool,
}

async fn exec_on_platform(
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos")),
        allow(unused_variables)
    )]
    globals: &Globals,
    client: &codewire_client::CodewireClient,
    org_id: &str,
    environment_id: &str,
    args: &ExecArgs,
    env: &std::collections::BTreeMap<String, String>,
    mut transport: PlatformExecTransport,
) -> anyhow::Result<i32> {
    if transport.allow_direct_stream {
        if direct::enabled(args) {
            match direct::try_stream_exec(client, org_id, environment_id, args, env).await {
                direct::DirectExecOutcome::Executed(code) => return Ok(code),
                direct::DirectExecOutcome::AuthDenied(error)
                | direct::DirectExecOutcome::StreamBroken(error) => return Err(error),
                direct::DirectExecOutcome::NotRunning(error) => {
                    return Err(crate::commands::explain_by_state(
                        client,
                        org_id,
                        environment_id,
                        args.environment.as_deref(),
                        error,
                    )
                    .await);
                }
                direct::DirectExecOutcome::Fallback { .. } => {}
            }
        } else if direct::enabled_run(client.server_url().as_str()) {
            match direct::try_run_exec(client, org_id, environment_id, args, env).await {
                direct::DirectExecOutcome::Executed(code) => return Ok(code),
                direct::DirectExecOutcome::AuthDenied(error)
                | direct::DirectExecOutcome::StreamBroken(error) => return Err(error),
                direct::DirectExecOutcome::NotRunning(error) => {
                    return Err(crate::commands::explain_by_state(
                        client,
                        org_id,
                        environment_id,
                        args.environment.as_deref(),
                        error,
                    )
                    .await);
                }
                direct::DirectExecOutcome::Fallback {
                    replay_stdin,
                    stdin_touched,
                } => {
                    if !replay_stdin.is_empty() {
                        transport.replay_stdin = replay_stdin;
                    }
                    if stdin_touched {
                        transport.stdin_touched = true;
                        transport.allow_mux = false;
                    }
                }
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if transport.allow_mux
        && !transport.stdin_touched
        && let Ok(paths) = ResolvePaths::from_env(&OsEnv)
        && let Ok(platform) = resolve_platform(globals, &paths, &OsEnv)
    {
        let config_dir = platform
            .config_dir
            .as_deref()
            .unwrap_or(&paths.platform_config_dir);
        match mux::try_exec_via_mux(config_dir, &platform, org_id, environment_id, args, env)
            .await?
        {
            mux::MuxOutcome::Executed(code) => return Ok(code),
            mux::MuxOutcome::ConnectFailed(failure) => {
                return Err(failure
                    .explain(client, org_id, environment_id, args.environment.as_deref())
                    .await);
            }
            mux::MuxOutcome::Fallback => {}
        }
    }
    let connect_fut = async {
        codewire_client::tailnet_session::EnvironmentTailnet::connect_exec(
            client,
            org_id,
            environment_id,
        )
        .await
        .context("reach the environment over its tailnet")
    };
    let dir_fut = async {
        match args.workdir {
            Some(_) => String::new(),
            None => declared_working_dir(client, org_id, environment_id).await,
        }
    };
    let (connected, default_dir) = tokio::join!(connect_fut, dir_fut);
    // A stopped environment fails here, on its missing host key; the state is
    // asked only then (#4689).
    let tailnet = match connected {
        Ok(tailnet) => tailnet,
        Err(error) => {
            let error = match crate::commands::refusal::coordinator_answer(&error) {
                Some(answer) if !crate::commands::refusal::is_refusal(&answer) => {
                    return Err(answer);
                }
                Some(answer) => answer,
                None => error,
            };
            return Err(crate::commands::explain_by_state(
                client,
                org_id,
                environment_id,
                args.environment.as_deref(),
                error,
            )
            .await);
        }
    };
    run_connected_platform_exec(tailnet, args, env, &default_dir, transport.replay_stdin).await
}

async fn run_connected_platform_exec(
    tailnet: codewire_client::tailnet_session::EnvironmentTailnet,
    args: &ExecArgs,
    env: &std::collections::BTreeMap<String, String>,
    default_dir: &str,
    replay_stdin: Vec<u8>,
) -> anyhow::Result<i32> {
    let start = run_start(args, Default::default(), "")?;
    let tty = args
        .tty
        .then_some((start.term.as_str(), start.columns, start.rows));
    let channel = tailnet.exec(&ssh_line(args, env, default_dir), tty).await?;
    let code = drive_with_replay(SshStream(channel), args.tty, replay_stdin).await;
    // However the run ended, end the connection while this process can still
    // send: an interrupted command ends with it.
    tailnet.close(std::time::Duration::from_secs(5)).await;
    if let Some(refused) = tailnet.refusal() {
        return Err(crate::commands::platform_commands::display_client_error(
            refused,
        ));
    }
    code
}

/// Ends `cw` with the command's status once its output is written.
fn exit_with(code: i32) -> anyhow::Result<()> {
    use std::io::Write as _;
    if code == 0 {
        return Ok(());
    }
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code)
}

/// Without `-w` the command starts where `cw run` starts a session there:
/// `default_dir`, the environment's project folder in a local VM (#4437).
fn run_start(
    args: &ExecArgs,
    env: std::collections::BTreeMap<String, String>,
    default_dir: &str,
) -> anyhow::Result<RunStart> {
    let mut start = RunStart {
        command: args.command.clone(),
        working_dir: args
            .workdir
            .clone()
            .unwrap_or_else(|| default_dir.to_owned()),
        env: env.into_iter().collect(),
        allocate_tty: args.tty,
        ..Default::default()
    };
    if args.tty {
        let (columns, rows) = crate::terminal_attach::terminal_size().unwrap_or((80, 24));
        start.term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
        start.columns = u32::from(columns);
        start.rows = u32::from(rows);
    }
    Ok(start)
}

/// One `ExecService.Run` stream, however it is reached.
trait RunStream {
    async fn send(&self, request: RunRequest) -> anyhow::Result<()>;
    async fn next_output(&mut self) -> anyhow::Result<Option<RunResponse>>;
}

/// Where a cloud environment's daemon starts a session launched without a
/// working directory, as `cw run` does: the environment's declared directory,
/// or the workspace root when it declares none or it can't be read (#4437).
async fn declared_working_dir(
    client: &codewire_client::CodewireClient,
    org_id: &str,
    environment_id: &str,
) -> String {
    let declared = client
        .get_environment_project_spec(codewire_client::GetEnvironmentProjectSpecRequest {
            org_id: org_id.to_owned(),
            environment_id: environment_id.to_owned(),
            ..Default::default()
        })
        .await
        .ok()
        .and_then(|response| response.project_spec.into_option())
        .map(|spec| spec.working_directory)
        .filter(|directory| directory.starts_with('/'));
    declared.unwrap_or_else(|| WORKSPACE_ROOT.to_owned())
}

/// A cloud environment's workspace root, where its daemon starts a session
/// whose declared directory doesn't exist.
const WORKSPACE_ROOT: &str = "/workspace";

/// The command line for a cloud environment's SSH exec. `sh -c` changes to
/// the working directory and runs the command with its variables; every
/// word is quoted, so the daemon's `SHELL -c LINE` and its word-split form
/// read it the same way. Without `-w` it starts in `default_dir`, or the
/// workspace root while that doesn't exist, as the daemon starts a session.
fn ssh_line(
    args: &ExecArgs,
    env: &std::collections::BTreeMap<String, String>,
    default_dir: &str,
) -> String {
    const SCRIPT: &str = r#"d=$1; f=$2; r=$3; shift 3; if [ -n "$d" ]; then cd "$d" || exit 126; elif [ -n "$f" ]; then cd "$f" 2>/dev/null || cd "$r" 2>/dev/null; fi; exec "$@""#;
    let mut words = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        SCRIPT.to_owned(),
        "cw".to_owned(),
        args.workdir.clone().unwrap_or_default(),
        default_dir.to_owned(),
        WORKSPACE_ROOT.to_owned(),
    ];
    if !env.is_empty() {
        words.push("env".to_owned());
        words.extend(env.iter().map(|(key, value)| format!("{key}={value}")));
    }
    words.extend(args.command.iter().cloned());
    words
        .iter()
        .map(|word| format!("'{}'", word.replace('\'', r"'\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// An SSH exec channel over the environment's tailnet, as a run.
struct SshStream(codewire_client::tailnet_session::InteractiveShell);

impl RunStream for SshStream {
    async fn send(&self, request: RunRequest) -> anyhow::Result<()> {
        let input = &self.0.input;
        match request.input {
            Some(run_request::Input::Stdin(bytes)) => input.write(&bytes).await,
            Some(run_request::Input::CloseStdin(_)) => input.close().await,
            Some(run_request::Input::Resize(size)) => input.resize(size.columns, size.rows).await,
            _ => Ok(()),
        }
    }

    async fn next_output(&mut self) -> anyhow::Result<Option<RunResponse>> {
        use codewire_client::tailnet_session::ShellEvent;
        Ok(self.0.output.next().await.map(|event| RunResponse {
            event: Some(match event {
                ShellEvent::Stdout(bytes) => run_response::Event::Stdout(bytes),
                ShellEvent::Stderr(bytes) => run_response::Event::Stderr(bytes),
                ShellEvent::Exit(code) => run_response::Event::ExitCode(code as i32),
            }),
            ..Default::default()
        }))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct LocalStream(codewire_local_vmm::public_client::NativeRunStream);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl RunStream for LocalStream {
    async fn send(&self, request: RunRequest) -> anyhow::Result<()> {
        Ok(self.0.send(request).await?)
    }

    async fn next_output(&mut self) -> anyhow::Result<Option<RunResponse>> {
        self.0.next_output().await.map_err(local_run_error)
    }
}

/// A local run's failure. A launch whose values didn't arrive (#5866) says so
/// and offers `cw doctor`, whose own checks name the cause: the guest reports
/// this one, so its words give no advice of their own, such as unlocking a
/// keyring. Any other failure keeps its own words.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_run_error(
    error: codewire_local_vmm::public_client::NativePublicClientError,
) -> anyhow::Error {
    match error {
        codewire_local_vmm::public_client::NativePublicClientError::LaunchValuesUnavailable => {
            crate::error_report::with_next_step(
                anyhow::anyhow!(
                    "the VM didn't start the command because its credentials and secrets didn't \
                     arrive"
                ),
                "cw doctor",
            )
        }
        other => other.into(),
    }
}

const EXEC_DISCONNECT_MESSAGE: &str = "the connection to the environment ended before the command did; its outcome is unknown; ephemeral `cw exec` streams cannot reconnect, and automatic replay is unsafe if the command may have mutated state";
const EXEC_DISCONNECT_NEXT_STEP: &str = "for CI jobs and long-running commands that must survive disconnects, use durable sessions: `cw run --in <ENV> --detach -- <CMD>`, wait with `cw wait <ENV> --session <SESSION>`, and inspect output with `cw logs <ENV> --session <SESSION>`";

/// Error returned when an ephemeral `cw exec` stream drops before reporting an
/// exit status, carrying actionable durable-session guidance as its next step.
fn exec_disconnect_error() -> anyhow::Error {
    crate::error_report::with_next_step(
        anyhow::anyhow!(EXEC_DISCONNECT_MESSAGE),
        EXEC_DISCONNECT_NEXT_STEP,
    )
}

/// Attaches the durable-session next step to a mid-command transport error
/// unless the error already carries a more specific recovery step (such as
/// sign-in or egress policy refusal).
fn attach_exec_disconnect_guidance(error: anyhow::Error) -> anyhow::Error {
    if crate::error_report::next_step(&error).is_some() {
        return error;
    }
    crate::error_report::with_next_step(error, EXEC_DISCONNECT_NEXT_STEP)
}

fn request(input: run_request::Input) -> RunRequest {
    RunRequest {
        input: Some(input),
        ..Default::default()
    }
}

/// A readable stdin source for [`drive_with_io`].
trait InputSource {
    async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize>;
}

impl InputSource for crate::terminal_attach::TerminalInput {
    async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        crate::terminal_attach::TerminalInput::read(self, buffer).await
    }
}

/// Prepends stdin bytes read during a pre-output direct `ExecService.Run`
/// attempt before falling through to the live `InputSource`, so confidential
/// SEV-SNP fallback never drops piped stdin (#8838).
struct ReplayInputSource<'a, I> {
    replay: Vec<u8>,
    offset: usize,
    inner: &'a mut I,
}

impl<I: InputSource> InputSource for ReplayInputSource<'_, I> {
    async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.offset < self.replay.len() {
            let remaining = &self.replay[self.offset..];
            let n = remaining.len().min(buffer.len());
            buffer[..n].copy_from_slice(&remaining[..n]);
            self.offset += n;
            return Ok(n);
        }
        self.inner.read(buffer).await
    }
}

/// Carries this terminal through one run and returns its exit status.
/// Without `-t`, Ctrl-C ends the run here and the daemon ends the command;
/// with `-t` the terminal is raw, Ctrl-C reaches the command, and the end
/// of this side's input is not sent, as `ssh -t` does not send it: the
/// terminal owns the command's input, and closing a PTY master writer in
/// `portable-pty` writes a newline and EOT into the terminal, adding a blank
/// line before the command's output (docs/dev/CLI-PARITY.md, N1).
async fn drive(stream: impl RunStream, allocate_tty: bool) -> anyhow::Result<i32> {
    drive_with_replay(stream, allocate_tty, Vec::new()).await
}

async fn drive_with_replay(
    stream: impl RunStream,
    allocate_tty: bool,
    replay_stdin: Vec<u8>,
) -> anyhow::Result<i32> {
    let background = stdin_is_background_terminal();
    let raw_tty = allocate_tty && !background && std::io::stdin().is_terminal();
    let _raw = raw_tty
        .then(RawModeGuard::enable)
        .transpose()
        .context("enabling raw mode")?;
    let mut stdin = crate::terminal_attach::terminal_input().await;
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    if replay_stdin.is_empty() {
        drive_with_io(
            stream,
            &mut *stdin,
            &mut stdout,
            &mut stderr,
            allocate_tty,
            raw_tty,
            background,
        )
        .await
    } else {
        let mut replay = ReplayInputSource {
            replay: replay_stdin,
            offset: 0,
            inner: &mut *stdin,
        };
        drive_with_io(
            stream,
            &mut replay,
            &mut stdout,
            &mut stderr,
            allocate_tty,
            raw_tty,
            background,
        )
        .await
    }
}

async fn drive_with_io(
    mut stream: impl RunStream,
    stdin: &mut impl InputSource,
    stdout: &mut impl std::io::Write,
    stderr: &mut impl std::io::Write,
    allocate_tty: bool,
    raw_tty: bool,
    background: bool,
) -> anyhow::Result<i32> {
    let mut buffer = [0_u8; 8192];
    let mut stdin_open = !background;
    if background && !allocate_tty {
        stream
            .send(request(run_request::Input::CloseStdin(Box::default())))
            .await?;
    }
    let mut window = crate::terminal_attach::WindowSizeWatch::new(raw_tty);
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    loop {
        tokio::select! {
            read = stdin.read(&mut buffer), if stdin_open => match read {
                Ok(0) | Err(_) => {
                    stdin_open = false;
                    if !allocate_tty {
                        stream
                            .send(request(run_request::Input::CloseStdin(Box::default())))
                            .await?;
                    }
                }
                Ok(read) => {
                    stream
                        .send(request(run_request::Input::Stdin(buffer[..read].to_vec())))
                        .await?;
                }
            },
            Some((columns, rows)) = window.changed(), if raw_tty => {
                stream
                    .send(request(run_request::Input::Resize(Box::new(RunResize {
                        columns: u32::from(columns),
                        rows: u32::from(rows),
                        ..Default::default()
                    }))))
                    .await?;
            }
            _ = &mut interrupt, if !raw_tty => return Ok(130),
            output = stream.next_output() => match output? {
                Some(RunResponse {
                    event: Some(run_response::Event::Stdout(bytes)),
                    ..
                }) => {
                    stdout.write_all(&bytes)?;
                    stdout.flush()?;
                }
                Some(RunResponse {
                    event: Some(run_response::Event::Stderr(bytes)),
                    ..
                }) => {
                    stderr.write_all(&bytes)?;
                    stderr.flush()?;
                }
                Some(RunResponse {
                    event: Some(run_response::Event::ExitCode(code)),
                    ..
                }) => return Ok(code),
                // Empty keepalive frame emitted every 30 s for silent commands.
                Some(RunResponse { event: None, .. }) => continue,
                None => return Err(exec_disconnect_error()),
            },
        }
    }
}

/// Whether stdin is a terminal this process is in the background of, as
/// under `timeout` without `--foreground`. Reading it would stop `cw` with
/// SIGTTIN, so the run gets no input there, as `ssh -n` gives none (#4883).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn stdin_is_background_terminal() -> bool {
    let stdin = std::io::stdin();
    stdin.is_terminal()
        && in_terminal_background(
            rustix::termios::tcgetpgrp(&stdin).ok(),
            rustix::process::getpgrp(),
        )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn stdin_is_background_terminal() -> bool {
    false
}

/// A terminal whose foreground process group is known and is not `own`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn in_terminal_background(
    foreground: Option<rustix::process::Pid>,
    own: rustix::process::Pid,
) -> bool {
    foreground.is_some_and(|foreground| foreground != own)
}

/// A trusted host's command, run here as you in the environment's folder:
/// a relative `-w` is inside it. The terminal stays with the command, so
/// Ctrl-C reaches it and `cw` reports how it ended.
#[cfg(all(test, unix))]
async fn exec_on_host(
    folder: &std::path::Path,
    args: &ExecArgs,
    env: std::collections::BTreeMap<String, String>,
) -> anyhow::Result<i32> {
    exec_on_host_with_socket(folder, None, args, env).await
}

#[cfg(unix)]
async fn exec_on_host_with_socket(
    folder: &std::path::Path,
    api_socket: Option<&std::path::Path>,
    args: &ExecArgs,
    env: std::collections::BTreeMap<String, String>,
) -> anyhow::Result<i32> {
    use std::os::unix::process::ExitStatusExt as _;
    let dir = match args.workdir.as_deref() {
        Some(workdir) => folder.join(workdir),
        None => folder.to_owned(),
    };
    let mut cmd = crate::process::tokio_command(&args.command[0], &[]);
    cmd.args(&args.command[1..]).current_dir(&dir);
    if !env.contains_key(crate::sandbox_api_client::SANDBOX_API_SOCKET_ENV) {
        match api_socket {
            Some(sock) => {
                cmd.env(crate::sandbox_api_client::SANDBOX_API_SOCKET_ENV, sock);
            }
            None => {
                cmd.env_remove(crate::sandbox_api_client::SANDBOX_API_SOCKET_ENV);
            }
        }
    }
    cmd.envs(&env);
    let mut child = cmd
        .spawn()
        .with_context(|| format!("run {} in {}", args.command[0], dir.display()))?;
    // Ctrl-C is the command's to handle; cw only waits for how it ends.
    let interrupts = tokio::spawn(async { while tokio::signal::ctrl_c().await.is_ok() {} });
    let status = child.wait().await;
    interrupts.abort();
    let status = status.context("wait for the command")?;
    Ok(status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A local exec whose launch values didn't arrive says so, with no advice
    /// on the guest's word, and offers `cw doctor` (#5866).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_launch_without_its_values_says_what_to_do() {
        let error = local_run_error(
            codewire_local_vmm::public_client::NativePublicClientError::LaunchValuesUnavailable,
        );
        assert_eq!(
            error.root_cause().to_string(),
            "the VM didn't start the command because its credentials and secrets didn't arrive"
        );
        assert_eq!(
            crate::error_report::next_step(&error).as_deref(),
            Some("cw doctor")
        );
        let other = local_run_error(
            codewire_local_vmm::public_client::NativePublicClientError::ExecTimeout,
        );
        assert_eq!(crate::error_report::next_step(&other), None);
    }

    /// Only a known foreground group other than this process's is the
    /// background: no terminal, or a group that can't be read, still reads.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn stdin_is_left_unread_only_in_the_terminals_background() {
        let pid = |raw| rustix::process::Pid::from_raw(raw).unwrap();
        assert!(in_terminal_background(Some(pid(42)), pid(7)));
        assert!(!in_terminal_background(Some(pid(7)), pid(7)));
        assert!(!in_terminal_background(None, pid(7)));
    }

    fn exec_args(words: &[&str]) -> ExecArgs {
        let args = words.iter().map(Into::into).collect();
        let args = crate::command_line::separate_command(args).expect("separated");
        let crate::Command::Exec(args) = crate::Cli::try_parse_from(args).expect("parsed").command
        else {
            panic!("not cw exec");
        };
        args
    }

    fn line(text: &str) -> Vec<&str> {
        text.split(' ').collect()
    }

    #[test]
    fn exec_takes_its_options_then_a_bare_command() {
        let args = exec_args(&line(
            "cw exec --in app -w src -e A=1 -t make -j8 -- --in x",
        ));
        assert_eq!(args.environment.as_deref(), Some("app"));
        assert_eq!(args.workdir.as_deref(), Some("src"));
        assert_eq!(args.env, ["A=1"]);
        assert!(args.tty);
        assert_eq!(
            args.command,
            ["make", "-j8", "--", "--in", "x"].map(String::from)
        );
        // Without --, an option of cw's after the command is refused.
        let refused = crate::command_line::separate_command(
            line("cw exec npm test --in app")
                .into_iter()
                .map(Into::into)
                .collect(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            refused.starts_with("`--in` goes before the command: `cw exec --in app npm test`"),
            "{refused}"
        );
    }

    #[test]
    fn without_w_a_run_starts_where_cw_run_starts_a_session() {
        let start = run_start(
            &exec_args(&line("cw exec pwd")),
            Default::default(),
            "/workspace/app",
        )
        .unwrap();
        assert_eq!(start.working_dir, "/workspace/app");
    }

    #[test]
    fn a_run_start_carries_the_command_and_a_terminal_only_with_tty() {
        let args = exec_args(&line("cw exec -w src -e A=1 env"));
        let env = parse_env_overrides(&args.env, &crate::config::MapEnv::default()).unwrap();
        let start = run_start(&args, env, "/workspace/app").unwrap();
        assert_eq!(start.command, ["env"]);
        assert_eq!(start.working_dir, "src");
        assert_eq!(start.env.get("A").map(String::as_str), Some("1"));
        assert!(!start.allocate_tty);
        assert_eq!((start.columns, start.rows), (0, 0));
        let tty = run_start(&exec_args(&line("cw exec -t htop")), Default::default(), "").unwrap();
        assert!(tty.allocate_tty);
        assert!(tty.columns > 0 && tty.rows > 0);
    }

    /// A cloud environment's daemon runs the line as `SHELL -c LINE`; every
    /// word is single-quoted, so a word-split reading of it is the same.
    #[cfg(unix)]
    #[test]
    fn a_cloud_line_runs_the_command_in_its_folder_with_its_variables() {
        let folder = tempfile::tempdir().unwrap();
        let args = exec_args(&[
            "cw",
            "exec",
            "-w",
            &folder.path().to_string_lossy(),
            "-e",
            "K=it's",
            "sh",
            "-c",
            "printf '%s|%s|%s' \"$K\" \"$(pwd)\" \"$1\"",
            "x",
            "a b",
        ]);
        let env = parse_env_overrides(&args.env, &crate::config::MapEnv::default()).unwrap();
        let line = ssh_line(&args, &env, "/nonexistent-default");
        assert!(line.starts_with("'sh' '-c' "), "{line}");
        let output = crate::process::command("sh", &[])
            .arg("-c")
            .arg(&line)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!(
                "it's|{}|a b",
                folder.path().canonicalize().unwrap().display()
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn without_w_an_ssh_exec_starts_where_a_session_would() {
        let run = |default_dir: &str| {
            let args = exec_args(&["cw", "exec", "pwd"]);
            let line = ssh_line(&args, &Default::default(), default_dir);
            let output = crate::process::command("sh", &[])
                .arg("-c")
                .arg(&line)
                .output()
                .unwrap();
            (
                output.status.code(),
                String::from_utf8(output.stdout).unwrap(),
            )
        };
        let folder = tempfile::tempdir().unwrap();
        let declared = folder.path().canonicalize().unwrap();
        assert_eq!(
            run(&declared.to_string_lossy()),
            (Some(0), format!("{}\n", declared.display()))
        );
        // A declared directory that doesn't exist yet, as after a failed
        // clone, doesn't stop the command.
        assert_eq!(run(&declared.join("missing").to_string_lossy()).0, Some(0));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_host_command_runs_in_its_folder_and_reports_how_it_ended() {
        let folder = tempfile::tempdir().unwrap();
        std::fs::create_dir(folder.path().join("sub")).unwrap();
        let code = |words: &[&str]| {
            let args = exec_args(words);
            let env = parse_env_overrides(&args.env, &crate::config::MapEnv::default()).unwrap();
            let folder = folder.path().to_owned();
            async move { exec_on_host(&folder, &args, env).await.unwrap() }
        };
        assert_eq!(code(&["cw", "exec", "true"]).await, 0);
        assert_eq!(code(&["cw", "exec", "sh", "-c", "exit 3"]).await, 3);
        assert_eq!(
            code(&[
                "cw",
                "exec",
                "-w",
                "sub",
                "-e",
                "CODE=7",
                "sh",
                "-c",
                "test \"${PWD##*/}\" = sub && test \"$CODE\" = 7",
            ])
            .await,
            0
        );
        assert_eq!(
            code(&["cw", "exec", "sh", "-c", "kill -TERM $$"]).await,
            128 + 15
        );
        let missing = exec_on_host(
            folder.path(),
            &exec_args(&["cw", "exec", "no-such-command-here"]),
            Default::default(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            missing.starts_with("run no-such-command-here in "),
            "{missing}"
        );

        let sock = folder.path().join("cw-api.sock");
        let check_sock = exec_on_host_with_socket(
            folder.path(),
            Some(&sock),
            &exec_args(&[
                "cw",
                "exec",
                "sh",
                "-c",
                "test \"$CODEWIRE_SANDBOX_API_SOCKET\" = \"$EXPECTED_SOCK\"",
            ]),
            std::collections::BTreeMap::from([(
                "EXPECTED_SOCK".to_owned(),
                sock.to_string_lossy().into_owned(),
            )]),
        )
        .await
        .unwrap();
        assert_eq!(
            check_sock, 0,
            "mesh host exec must receive CODEWIRE_SANDBOX_API_SOCKET"
        );
    }

    struct SliceInput<'a>(&'a [u8]);

    impl InputSource for SliceInput<'_> {
        async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let take = buffer.len().min(self.0.len());
            buffer[..take].copy_from_slice(&self.0[..take]);
            self.0 = &self.0[take..];
            Ok(take)
        }
    }

    struct RecordingStream {
        sent: std::sync::Arc<std::sync::Mutex<Vec<run_request::Input>>>,
        outputs: std::collections::VecDeque<RunResponse>,
    }

    impl RunStream for RecordingStream {
        async fn send(&self, request: RunRequest) -> anyhow::Result<()> {
            if let Some(input) = request.input {
                self.sent.lock().unwrap().push(input);
            }
            Ok(())
        }

        async fn next_output(&mut self) -> anyhow::Result<Option<RunResponse>> {
            // Yield once so immediate stdin EOF is processed before exit, matching
            // a real remote command whose output arrives after local stdin closes.
            tokio::task::yield_now().await;
            Ok(self.outputs.pop_front())
        }
    }

    /// `exec -t` never sends CloseStdin on local EOF or in the background,
    /// matching `ssh -t` and avoiding the extra blank line from closing a
    /// PTY writer (docs/dev/CLI-PARITY.md, N1). Without `-t`, CloseStdin is
    /// sent as before (#4883).
    #[tokio::test]
    async fn tty_exec_does_not_close_stdin_on_eof_or_background() {
        let run = |allocate_tty: bool, background: bool| async move {
            let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let stream = RecordingStream {
                sent: sent.clone(),
                outputs: std::collections::VecDeque::from([
                    RunResponse {
                        event: Some(run_response::Event::Stdout(b"/dev/pts/0\r\n".to_vec())),
                        ..Default::default()
                    },
                    RunResponse {
                        event: Some(run_response::Event::ExitCode(0)),
                        ..Default::default()
                    },
                ]),
            };
            let mut stdin = SliceInput(b"");
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = drive_with_io(
                stream,
                &mut stdin,
                &mut stdout,
                &mut stderr,
                allocate_tty,
                false,
                background,
            )
            .await
            .unwrap();
            assert_eq!(code, 0);
            assert_eq!(stdout, b"/dev/pts/0\r\n");
            assert!(stderr.is_empty());
            let inputs = sent.lock().unwrap().clone();
            drop(sent);
            inputs
        };

        // With -t, neither EOF nor a background terminal sends CloseStdin.
        assert!(run(true, false).await.is_empty());
        assert!(run(true, true).await.is_empty());

        // Without -t, both EOF and a background terminal close stdin.
        assert!(matches!(
            run(false, false).await.as_slice(),
            [run_request::Input::CloseStdin(_)]
        ));
        assert!(matches!(
            run(false, true).await.as_slice(),
            [run_request::Input::CloseStdin(_)]
        ));
    }

    #[tokio::test]
    async fn exec_disconnect_explains_non_reconnectable_stream_and_durable_session_next_step() {
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let stream = RecordingStream {
            sent,
            outputs: std::collections::VecDeque::from([RunResponse {
                event: Some(run_response::Event::Stdout(b"partial output\n".to_vec())),
                ..Default::default()
            }]),
        };
        let mut stdin = SliceInput(b"");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let error = drive_with_io(
            stream,
            &mut stdin,
            &mut stdout,
            &mut stderr,
            false,
            false,
            false,
        )
        .await
        .expect_err("EOF before exit code must fail");

        assert_eq!(stdout, b"partial output\n");
        let plain = crate::error_report::render(
            &error,
            crate::output::Style::new(false, crate::output::Charset::Unicode),
        );
        assert!(
            !plain.contains("\u{1b}["),
            "piped error output must contain no ANSI escapes: {plain:?}"
        );
        assert_eq!(
            plain,
            "✗ The connection to the environment ended before the command did; its outcome is unknown; ephemeral `cw exec` streams cannot reconnect, and automatic replay is unsafe if the command may have mutated state\n\
             → for CI jobs and long-running commands that must survive disconnects, use durable sessions: `cw run --in <ENV> --detach -- <CMD>`, wait with `cw wait <ENV> --session <SESSION>`, and inspect output with `cw logs <ENV> --session <SESSION>`\n"
        );
        let ascii = crate::error_report::render(
            &error,
            crate::output::Style::new(false, crate::output::Charset::Ascii),
        );
        assert!(ascii.starts_with("x The connection to the environment ended"));
        assert!(ascii.contains("\n-> for CI jobs and long-running commands"));

        let preserved = attach_exec_disconnect_guidance(crate::error_report::with_next_step(
            anyhow::anyhow!("not signed in"),
            "cw login",
        ));
        assert_eq!(
            crate::error_report::next_step(&preserved).as_deref(),
            Some("cw login")
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn direct_cloud_exec_target_honors_persisted_cloud_selection_without_cloud_flag() {
        use std::os::unix::fs::DirBuilderExt as _;
        let dir = tempfile::tempdir().unwrap();
        let mesh_dir = dir.path().join("mesh");
        let cfg_dir = dir.path().join("config");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&mesh_dir)
            .unwrap();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cfg_dir)
            .unwrap();

        let env_id = "11111111-2222-3333-4444-555555555555";
        let server_url = "https://codewire.example.test";
        let org_id = "org_direct123";
        config::selection::save(
            &mesh_dir,
            &config::selection::EnvironmentSelection {
                location: config::selection::SelectionLocation::Cloud,
                id: env_id.into(),
                name: "dev-box".into(),
                organization_id: Some(org_id.into()),
                server_url: Some(server_url.into()),
            },
        )
        .unwrap();
        config::save_platform_config(
            &cfg_dir,
            &config::PlatformConfig {
                server_url: server_url.into(),
                default_org: org_id.into(),
                deployment_ca: None,
            },
        )
        .unwrap();

        let paths = ResolvePaths {
            mesh_data_dir: mesh_dir,
            platform_config_dir: cfg_dir.clone(),
        };
        let env =
            crate::config::MapEnv::new([("CODEWIRE_API_KEY", "cw_synthetic_exec_fast_path_key")]);

        // Persisted `cw use` cloud UUID works without `--cloud`.
        let unplaced = Globals {
            server: None,
            placement: None,
            org: Some(org_id.into()),
        };
        let direct = try_direct_cloud_exec_target_with(&unplaced, &paths, &env, None, false)
            .unwrap()
            .expect("persisted cloud UUID should take direct fast-path without --cloud");
        assert_eq!(direct.org_id, org_id);
        assert_eq!(direct.environment_id, env_id);

        // Explicit `--local` never takes the cloud fast-path.
        let local_globals = Globals {
            server: None,
            placement: Some(EnvironmentPlacement::Local),
            org: Some(org_id.into()),
        };
        assert!(
            try_direct_cloud_exec_target_with(&local_globals, &paths, &env, None, false)
                .unwrap()
                .is_none()
        );

        // `--cloud` with a cached name resolves from `name_cache` without HTTPS.
        let sock_dir = codewire_local_vmm::socket_dir::predicted(&cfg_dir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&sock_dir)
            .unwrap();
        let other_id = "22222222-3333-4444-5555-666666666666";
        name_cache::store(
            &cfg_dir,
            server_url,
            Some(org_id),
            "named-box",
            org_id,
            other_id,
        );
        let cloud_globals = Globals {
            server: None,
            placement: Some(EnvironmentPlacement::Platform),
            org: Some(org_id.into()),
        };
        let cached = try_direct_cloud_exec_target_with(
            &cloud_globals,
            &paths,
            &env,
            Some("named-box"),
            true,
        )
        .unwrap()
        .expect("--cloud with cached name should hit name_cache");
        assert_eq!(cached.org_id, org_id);
        assert_eq!(cached.environment_id, other_id);
        assert_eq!(cached.cached_name.as_deref(), Some("named-box"));

        // Unplaced `cw exec --in NAME` hits `name_cache` when no local conflict exists,
        // and falls through when a local conflict or unavailable store is reported.
        let unplaced_cached =
            try_direct_cloud_exec_target_with(&unplaced, &paths, &env, Some("named-box"), true)
                .unwrap()
                .expect("unplaced cached name should hit name_cache when no local conflict exists");
        assert_eq!(unplaced_cached.org_id, org_id);
        assert_eq!(unplaced_cached.environment_id, other_id);
        assert_eq!(unplaced_cached.cached_name.as_deref(), Some("named-box"));

        assert!(
            try_direct_cloud_exec_target_with(&unplaced, &paths, &env, Some("named-box"), false)
                .unwrap()
                .is_none(),
            "unplaced cached name must fall through when local conflict check is false"
        );

        // Unplaced `cw exec --in UUID` skips discovery when no local conflict exists,
        // and falls through when a local conflict or unavailable store is reported.
        let unplaced_uuid =
            try_direct_cloud_exec_target_with(&unplaced, &paths, &env, Some(other_id), true)
                .unwrap()
                .expect("unplaced UUID should take direct fast-path when no local conflict exists");
        assert_eq!(unplaced_uuid.org_id, org_id);
        assert_eq!(unplaced_uuid.environment_id, other_id);
        assert!(unplaced_uuid.cached_name.is_none());

        assert!(
            try_direct_cloud_exec_target_with(&unplaced, &paths, &env, Some(other_id), false)
                .unwrap()
                .is_none(),
            "unplaced UUID must fall through when local conflict check is false"
        );
    }
}
