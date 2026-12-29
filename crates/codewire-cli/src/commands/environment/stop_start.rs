//! `cw stop` and `cw start` on a cloud environment.

use super::shown::Shown;
use super::*;
use crate::commands::lifecycle_output::{Address, Already, already_line};

/// `cw stop ENV` in the cloud: the stop, the wait until it is stopped, and
/// the result.
pub(super) async fn stop(
    environment_client: &EnvironmentClient,
    org_id: &str,
    args: EnvTargetArgs,
) -> anyhow::Result<()> {
    let environment_id =
        resolve_environment_id(environment_client, org_id, &args.environment).await?;
    let caps = crate::commands::lifecycle_output::capabilities(args.output);
    let shown = display_name_for(
        environment_client,
        org_id,
        &environment_id,
        &args.environment,
        &caps,
    )
    .await;
    let name = shown.name.clone();
    let mut line = StatusLine::new(std::io::stderr(), &caps);
    line.begin(STOPPING_LABEL)?;
    let stopped = Box::pin(super::lifecycle::stop_cloud_environment(
        environment_client,
        org_id,
        &environment_id,
        &name,
        shown.host.as_deref(),
        &mut line,
        !caps.is_machine(),
        super::lifecycle::StopWait::default(),
    ))
    .await;
    match stopped {
        Ok(()) => line.clear()?,
        Err(error)
            if already(
                environment_client,
                org_id,
                &environment_id,
                &error,
                "stopped",
            )
            .await =>
        {
            line.clear()?;
            return print_already(&args, &name, Already::Stopped, &caps);
        }
        Err(error)
            if crate::commands::lifecycle_output::interrupted_exit_code(&error).is_some() =>
        {
            line.clear()?;
            return Err(error);
        }
        Err(error) => {
            line.fail(STOPPING_LABEL)?;
            return Err(error);
        }
    }
    match args.output {
        OutputFormat::Json => {
            let response = StatusResponse {
                status: "stopped".to_owned(),
            };
            print_env_status(&args.environment, &response, args.output)?;
        }
        OutputFormat::Text => {
            super::lifecycle::stop_result(&name, shown.host.as_deref()).print(&caps)
        }
    }
    Ok(())
}

const HIBERNATING_LABEL: &str = "Hibernating the sandbox";
const HIBERNATE_WAIT_TIMEOUT: Duration = Duration::from_secs(90);

/// `cw hibernate ENV` in the cloud: hibernates a running or suspended
/// `standard` Sandbox to its encrypted volume and waits until it lands in
/// `hibernated` (#6647, `docs/dev/SANDBOX-SLEEP.md`).
pub(super) async fn hibernate(
    environment_client: &EnvironmentClient,
    org_id: &str,
    args: EnvTargetArgs,
) -> anyhow::Result<()> {
    let environment_id =
        resolve_environment_id(environment_client, org_id, &args.environment).await?;
    let caps = crate::commands::lifecycle_output::capabilities(args.output);
    let shown = display_name_for(
        environment_client,
        org_id,
        &environment_id,
        &args.environment,
        &caps,
    )
    .await;
    let name = shown.name.clone();
    let response = environment_client
        .hibernate_environment(org_id, &environment_id)
        .await
        .context("hibernate environment")?;
    if response.status == "already_hibernated"
        || response.status.eq_ignore_ascii_case("already hibernated")
    {
        match args.output {
            OutputFormat::Json => print_env_status(&args.environment, &response, args.output)?,
            OutputFormat::Text => {
                if !caps.is_machine() {
                    println!(
                        "Environment {} is already hibernated.",
                        terminal_text(&name)
                    );
                }
            }
        }
        return Ok(());
    }
    let mut line = StatusLine::new(std::io::stderr(), &caps);
    line.begin(HIBERNATING_LABEL)?;
    let deadline = Instant::now() + HIBERNATE_WAIT_TIMEOUT;
    let final_env = loop {
        let env = environment_client
            .get_environment(org_id, &environment_id)
            .await
            .context("poll hibernating environment")?;
        if env.state == "stopped" || env.state == "error" || env.state == "destroyed" {
            break env;
        }
        if Instant::now() >= deadline {
            line.fail(HIBERNATING_LABEL)?;
            anyhow::bail!(
                "timed out waiting for {} to finish hibernating (current state: {})",
                terminal_text(&name),
                env.state
            );
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    line.clear()?;
    let status = if final_env.hibernated() {
        "hibernated"
    } else {
        final_env.state.as_str()
    };
    match args.output {
        OutputFormat::Json => {
            print_env_status(
                &args.environment,
                &StatusResponse {
                    status: status.to_owned(),
                },
                args.output,
            )?;
        }
        OutputFormat::Text => {
            let safe_name = terminal_text(&name);
            if final_env.hibernated() {
                println!(
                    "Hibernated {safe_name}. Processes and files are saved; run `cw start {safe_name}` or connect to restore it."
                );
            } else {
                println!(
                    "Environment {safe_name} landed in {status} (could not save a hibernate image; files are kept)."
                );
            }
        }
    }
    Ok(())
}

/// Wakes a hibernated cloud Sandbox on access (`cw shell`, `cw exec`,
/// `cw attach`, `cw run`, `ssh`) and waits until its daemon is ready (#6647).
/// A plain stopped (non-hibernated) or already running Sandbox is left alone.
pub(crate) async fn wake_hibernated_if_needed(
    client: &EnvironmentClient,
    org_id: &str,
    environment_id: &str,
) -> anyhow::Result<()> {
    let Ok(environment) = client.get_environment(org_id, environment_id).await else {
        return Ok(());
    };
    if !environment.hibernated() {
        return Ok(());
    }
    let name = super::lifecycle::display_name(&environment);
    let safe_name = terminal_text(&name);
    let began = Instant::now();
    let caps = crate::commands::lifecycle_output::capabilities(OutputFormat::Text);
    eprintln!("Restoring hibernated sandbox {safe_name}...");
    Box::pin(start_platform_environment_with_progress(
        client,
        org_id,
        environment_id,
        began,
        &caps,
        &InterruptNotice::new(VmLocation::Cloud, "start", &name),
    ))
    .await?;
    if let Ok(after) = client.get_environment(org_id, environment_id).await
        && let Some(reason) = after
            .hibernate_fallback_reason
            .as_deref()
            .and_then(trimmed_str)
    {
        eprintln!("Notice: {}", super::idle_hibernate::fallback_notice(reason));
    }
    Ok(())
}

/// `cw start ENV` in the cloud: the plan, the start's progress, and the
/// result.
pub(super) async fn start(
    platform: &config::ResolvedPlatformConfig,
    environment_client: &EnvironmentClient,
    org_id: &str,
    args: EnvTargetArgs,
) -> anyhow::Result<()> {
    let began = Instant::now();
    let environment_id =
        resolve_environment_id(environment_client, org_id, &args.environment).await?;
    if matches!(args.output, OutputFormat::Text) {
        let caps = crate::commands::lifecycle_output::capabilities(args.output);
        let environment = environment_client
            .get_environment(org_id, &environment_id)
            .await
            .context("get environment")?;
        let names = super::lifecycle::resolve_source_names(
            platform,
            environment_client,
            org_id,
            &environment,
        )
        .await;
        if environment.state == "running" {
            let name = super::lifecycle::display_name(&environment);
            return print_already(&args, &name, Already::Running, &caps);
        }
        let was_hibernated = environment.hibernated();
        let summary = super::lifecycle::cloud_summary(&environment, Outcome::Started, &names);
        crate::commands::lifecycle_output::print_context(&summary, &caps);
        let operation_id = Box::pin(start_platform_environment_with_progress(
            environment_client,
            org_id,
            &environment_id,
            began,
            &caps,
            &InterruptNotice::new(
                Address::platform(summary.host.as_deref()),
                "start",
                &summary.name,
            ),
        ))
        .await?;
        crate::commands::lifecycle_output::print_summary(&summary, &caps);
        if let Some(op_id) = operation_id.as_deref() {
            println!("Operation: {op_id}");
        }
        if was_hibernated {
            let after = environment_client
                .get_environment(org_id, &environment_id)
                .await
                .ok();
            if let Some(reason) = after
                .as_ref()
                .and_then(|env| env.hibernate_fallback_reason.as_deref())
                .and_then(trimmed_str)
            {
                eprintln!("Notice: {}", super::idle_hibernate::fallback_notice(reason));
            } else if !caps.is_machine() {
                eprintln!(
                    "Restored from hibernate in {:.1}s.",
                    began.elapsed().as_secs_f64()
                );
            }
        }
        return Ok(());
    }
    let caps = crate::commands::lifecycle_output::capabilities(args.output);
    let started = Box::pin(start_platform_environment_with_progress(
        environment_client,
        org_id,
        &environment_id,
        began,
        &caps,
        &InterruptNotice::new(VmLocation::Cloud, "start", &args.environment),
    ))
    .await;
    let operation_id = match started {
        Ok(op_id) => op_id,
        Err(error) => {
            if !already(
                environment_client,
                org_id,
                &environment_id,
                &error,
                "running",
            )
            .await
            {
                return Err(error);
            }
            None
        }
    };
    // The start has finished, so report its state, as stop does.
    match args.output {
        OutputFormat::Json => {
            let mut value = serde_json::json!({ "status": "running" });
            if let (Some(op_id), Some(obj)) = (operation_id.as_deref(), value.as_object_mut()) {
                obj.insert(
                    "operation_id".to_owned(),
                    serde_json::Value::String(op_id.to_owned()),
                );
            }
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        OutputFormat::Text => {
            let response = StatusResponse {
                status: "running".to_owned(),
            };
            print_env_status(&args.environment, &response, args.output)?;
            if let Some(op_id) = operation_id.as_deref() {
                println!("Operation: {op_id}");
            }
        }
    }
    Ok(())
}

const SUSPENDING_LABEL: &str = "Suspending environment";
const RESUMING_LABEL: &str = "Resuming environment";

/// Fast path for `cw suspend` / `cw resume` on cloud sandboxes (#8109):
/// checks the local `name_cache` (or direct UUID + configured org ID) so a
/// warm `cw suspend ENV` / `cw resume ENV` issues a single RPC instead of
/// `ListEnvironments` -> `ListOrganizations` -> `GetEnvironment` x2 -> RPC.
/// Returns `Ok(true)` when handled, `Ok(false)` to fall back to the full
/// unified local/cloud resolver.
pub(super) async fn try_fast_cloud_suspend_or_resume(
    globals: &Globals,
    placement: Option<EnvironmentPlacement>,
    is_suspend: bool,
    args: &EnvTargetArgs,
) -> anyhow::Result<bool> {
    if placement == Some(EnvironmentPlacement::Local) {
        return Ok(false);
    }
    let target_ref = args.environment.trim();
    if target_ref.is_empty() || target_ref == "self" {
        return Ok(false);
    }
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if placement != Some(EnvironmentPlacement::Platform) {
        match LocalAnswer::ask(target_ref).await {
            LocalAnswer::Found(_) | LocalAnswer::Unavailable(_) => return Ok(false),
            LocalAnswer::Absent => {}
        }
    }
    let Ok(platform) = resolve_platform(globals, &paths, &env) else {
        return Ok(false);
    };
    if platform.sandbox_api_socket.is_some() {
        return Ok(false);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let config_dir = platform
        .config_dir
        .clone()
        .unwrap_or_else(|| paths.platform_config_dir.clone());

    let cached_hit = if uuid::Uuid::parse_str(target_ref).is_ok() {
        direct_org_id(&platform, globals.org.as_deref())
            .map(|org_id| (org_id, target_ref.to_owned(), false))
    } else {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            crate::commands::sessions::exec::name_cache::lookup(
                &config_dir,
                &platform.server_url,
                globals.org.as_deref(),
                target_ref,
            )
            .map(|(org_id, env_id)| (org_id, env_id, true))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            None
        }
    };

    let Some((org_id, environment_id, from_name_cache)) = cached_hit else {
        return Ok(false);
    };
    let environment_client = EnvironmentClient::new(&platform)?;
    let result = if is_suspend {
        suspend_resolved(&environment_client, &org_id, &environment_id, args).await
    } else {
        resume_resolved(&environment_client, &org_id, &environment_id, args).await
    };
    match result {
        Ok(()) => Ok(true),
        Err(error)
            if from_name_cache
                && matches!(
                    super::cp::rpc_code(&error),
                    Some(
                        codewire_client::ErrorCode::NotFound
                            | codewire_client::ErrorCode::FailedPrecondition
                    )
                ) =>
        {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            crate::commands::sessions::exec::name_cache::remove(
                &config_dir,
                &platform.server_url,
                globals.org.as_deref(),
                target_ref,
            );
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// `cw suspend ENV` in the cloud: pauses a running `standard` sandbox's VM
/// inside its Pod, keeping every process, open file and connection (#5529).
pub(super) async fn suspend(
    environment_client: &EnvironmentClient,
    org_id: &str,
    args: EnvTargetArgs,
) -> anyhow::Result<()> {
    let environment_id =
        resolve_environment_id(environment_client, org_id, &args.environment).await?;
    let caps = crate::commands::lifecycle_output::capabilities(args.output);
    let shown = display_name_for(
        environment_client,
        org_id,
        &environment_id,
        &args.environment,
        &caps,
    )
    .await;
    suspend_with_shown(
        environment_client,
        org_id,
        &environment_id,
        &args,
        &shown,
        &caps,
    )
    .await
}

async fn suspend_resolved(
    environment_client: &EnvironmentClient,
    org_id: &str,
    environment_id: &str,
    args: &EnvTargetArgs,
) -> anyhow::Result<()> {
    let caps = crate::commands::lifecycle_output::capabilities(args.output);
    let shown = Shown {
        name: args.environment.clone(),
        host: None,
    };
    suspend_with_shown(
        environment_client,
        org_id,
        environment_id,
        args,
        &shown,
        &caps,
    )
    .await
}

async fn suspend_with_shown(
    environment_client: &EnvironmentClient,
    org_id: &str,
    environment_id: &str,
    args: &EnvTargetArgs,
    shown: &Shown,
    caps: &crate::output::Capabilities,
) -> anyhow::Result<()> {
    let name = shown.name.clone();
    let mut line = StatusLine::new(std::io::stderr(), caps);
    line.begin(SUSPENDING_LABEL)?;
    let response = environment_client
        .suspend_environment(org_id, environment_id)
        .await;
    let response = match response {
        Ok(response) => {
            line.clear()?;
            response
        }
        Err(error) => {
            line.fail(SUSPENDING_LABEL)?;
            return Err(error);
        }
    };
    if response.status == "already suspended" {
        return print_already(args, &name, Already::Suspended, caps);
    }
    match args.output {
        OutputFormat::Json => {
            let response = StatusResponse {
                status: "suspended".to_owned(),
            };
            print_env_status(&args.environment, &response, args.output)?;
        }
        OutputFormat::Text => {
            super::lifecycle::suspend_result(&name, shown.host.as_deref()).print(caps);
        }
    }
    Ok(())
}

/// `cw resume ENV` in the cloud: wakes a suspended `standard` sandbox's VM
/// inside its Pod (#5529).
pub(super) async fn resume(
    environment_client: &EnvironmentClient,
    org_id: &str,
    args: EnvTargetArgs,
) -> anyhow::Result<()> {
    let environment_id =
        resolve_environment_id(environment_client, org_id, &args.environment).await?;
    let caps = crate::commands::lifecycle_output::capabilities(args.output);
    let shown = display_name_for(
        environment_client,
        org_id,
        &environment_id,
        &args.environment,
        &caps,
    )
    .await;
    resume_with_shown(
        environment_client,
        org_id,
        &environment_id,
        &args,
        &shown,
        &caps,
    )
    .await
}

async fn resume_resolved(
    environment_client: &EnvironmentClient,
    org_id: &str,
    environment_id: &str,
    args: &EnvTargetArgs,
) -> anyhow::Result<()> {
    let caps = crate::commands::lifecycle_output::capabilities(args.output);
    let shown = Shown {
        name: args.environment.clone(),
        host: None,
    };
    resume_with_shown(
        environment_client,
        org_id,
        environment_id,
        args,
        &shown,
        &caps,
    )
    .await
}

async fn resume_with_shown(
    environment_client: &EnvironmentClient,
    org_id: &str,
    environment_id: &str,
    args: &EnvTargetArgs,
    shown: &Shown,
    caps: &crate::output::Capabilities,
) -> anyhow::Result<()> {
    let name = shown.name.clone();
    let mut line = StatusLine::new(std::io::stderr(), caps);
    line.begin(RESUMING_LABEL)?;
    let response = environment_client
        .resume_environment(org_id, environment_id)
        .await;
    let response = match response {
        Ok(response) => {
            line.clear()?;
            response
        }
        Err(error) => {
            line.fail(RESUMING_LABEL)?;
            return Err(error);
        }
    };
    if response.status == "already running" {
        return print_already(args, &name, Already::Running, caps);
    }
    match args.output {
        OutputFormat::Json => {
            let response = StatusResponse {
                status: "running".to_owned(),
            };
            print_env_status(&args.environment, &response, args.output)?;
        }
        OutputFormat::Text => {
            super::lifecycle::resume_result(&name, shown.host.as_deref()).print(caps);
        }
    }
    Ok(())
}

/// Whether the platform refused a stop or a start because the environment
/// is already `state`: it refuses either as `invalid_state` for every state
/// it can't act from, so the state is read once to tell them apart.
async fn already(
    client: &EnvironmentClient,
    org_id: &str,
    environment_id: &str,
    error: &anyhow::Error,
    state: &str,
) -> bool {
    super::lifecycle::error_has_reason(error, "invalid_state")
        && client
            .get_environment(org_id, environment_id)
            .await
            .is_ok_and(|environment| environment.state == state)
}

/// The result of a stop or start that found the environment as asked: the
/// one line in text, and in JSON the status a finished one reports.
fn print_already(
    args: &EnvTargetArgs,
    name: &str,
    already: Already,
    caps: &crate::output::Capabilities,
) -> anyhow::Result<()> {
    match args.output {
        OutputFormat::Json => {
            let status = match already {
                Already::Stopped => "stopped",
                Already::Running => "running",
                Already::Suspended => "suspended",
                Already::Hibernated => "hibernated",
            };
            let response = StatusResponse {
                status: status.to_owned(),
            };
            print_env_status(&args.environment, &response, args.output)
        }
        OutputFormat::Text => {
            if !caps.is_machine() {
                print!("{}", already_line(&terminal_text(name), already));
            }
            Ok(())
        }
    }
}

/// `cw start`: the start's stages, shown as `caps` allows, through its
/// startup script and daemon readiness. Exits non-zero when a stage fails.
pub(super) async fn start_platform_environment_with_progress(
    client: &EnvironmentClient,
    org_id: &str,
    environment_id: &str,
    began: Instant,
    caps: &crate::output::Capabilities,
    interrupt: &InterruptNotice,
) -> anyhow::Result<Option<String>> {
    let cursor = log_cursor(client, org_id, environment_id).await;
    let started = client
        .start_environment(org_id, environment_id)
        .await
        .context("start environment")?;
    if !caps.is_machine()
        && let Some(op_id) = started.operation_id.as_deref()
    {
        eprintln!("Operation: {op_id}");
    }
    let feed = progress::PlatformLogFeed {
        client,
        org_id,
        environment_id,
    };
    let view = StartProgress::new(std::io::stderr(), caps, began, "Starting");
    follow_platform_start(
        &feed,
        cursor,
        started.completes_with_log,
        view,
        caps,
        interrupt,
    )
    .await?;
    Ok(started.operation_id)
}

/// Where a start's own log rows begin: rows up to now belong to earlier
/// operations, including the terminal row that would otherwise end the
/// stream at once. Read before the request that starts it.
pub(super) async fn log_cursor(
    client: &EnvironmentClient,
    org_id: &str,
    environment_id: &str,
) -> anyhow::Result<Option<String>> {
    client
        .get_environment_logs(org_id, environment_id)
        .await
        .map(|logs| progress::last_log_id(&logs))
}

/// The wait for a start the platform has accepted, `cw start`'s or the one
/// a source update's restart ends with: its stages from the log rows after
/// `cursor`, then daemon readiness, within the daemon wait's bounds. With
/// `completes_with_log` the start ends with a `complete` row, and the
/// environment leaving the start path ends the wait at once. An interrupt
/// ends only the wait.
pub(super) async fn follow_platform_start(
    feed: &progress::PlatformLogFeed<'_>,
    cursor: anyhow::Result<Option<String>>,
    completes_with_log: bool,
    mut view: StartProgress<std::io::Stderr>,
    caps: &crate::output::Capabilities,
    interrupt: &InterruptNotice,
) -> anyhow::Result<()> {
    let (client, org_id, environment_id) = (feed.client, feed.org_id, feed.environment_id);
    let daemon_ready = async {
        wait_for_platform_environment_daemon_ready(client, org_id, environment_id)
            .await
            .context("wait for environment daemon readiness")
    };
    let waited = crate::commands::lifecycle_output::unless_interrupted(!caps.is_machine(), async {
        match cursor {
            Ok(cursor) => {
                progress::await_environment_start(
                    feed,
                    &mut view,
                    &FollowPolicy::default(),
                    environment_id,
                    cursor,
                    completes_with_log
                        .then(|| progress::watch_start_failure(client, org_id, environment_id)),
                    daemon_ready,
                )
                .await
            }
            Err(error) => {
                view.note(&format!("Start progress is unavailable: {error:#}"))?;
                progress::await_daemon_ready(&mut view, &FollowPolicy::default(), daemon_ready)
                    .await
            }
        }
    })
    .await;
    match waited {
        Some(result) => result,
        None => {
            view.finish()?;
            Err(interrupt.error(true))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const GET: &str = "/codewire.v1.EnvironmentService/GetEnvironment";
    const STOP: &str = "/codewire.v1.EnvironmentService/StopEnvironment";

    /// The platform's refusal of a stop of an environment that isn't
    /// running, as orchestration sends it: `invalid_state`, whatever the
    /// state.
    fn refused() -> ResponseTemplate {
        ResponseTemplate::new(400)
            .insert_header("content-type", "application/json")
            .set_body_json(serde_json::json!({
                "code": "failed_precondition",
                "message": "environment must be running to stop",
                "details": [connectrpc::ErrorDetail::from_message(
                    "google.rpc.ErrorInfo",
                    &codewire_proto::google::rpc::ErrorInfo {
                        reason: "invalid_state".into(),
                        domain: "codewire.sh".into(),
                        ..Default::default()
                    },
                )],
            }))
    }

    fn environment(state: codewire_client::EnvironmentState) -> ResponseTemplate {
        let response = codewire_client::GetEnvironmentResponse {
            environment: Some(codewire_client::Environment {
                id: "env_demo".into(),
                org_id: "org_demo".into(),
                name: "app".into(),
                state: state.into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        ResponseTemplate::new(200)
            .insert_header("content-type", "application/proto")
            .set_body_bytes(buffa::Message::encode_to_vec(&response))
    }

    /// Whether a refused stop is read as "already stopped" when the
    /// environment is `state`.
    async fn already_stopped_when(state: codewire_client::EnvironmentState) -> bool {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(STOP))
            .respond_with(refused())
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(GET))
            .respond_with(environment(state))
            .mount(&server)
            .await;
        let client = EnvironmentClient::new(&config::ResolvedPlatformConfig::static_token(
            server.uri(),
            "synthetic-lifecycle-token",
            true,
            None,
        ))
        .unwrap();
        let error = client
            .stop_environment("org_demo", "env_demo")
            .await
            .expect_err("the platform refuses the stop");
        already(&client, "org_demo", "env_demo", &error, "stopped").await
    }

    /// docs/dev/CLI-PARITY.md, L1: a stop of a stopped environment did what
    /// was asked; a refusal in any other state stays an error.
    #[tokio::test]
    async fn a_refused_stop_of_a_stopped_environment_is_already_done() {
        assert!(already_stopped_when(codewire_client::EnvironmentState::Stopped).await);
        assert!(!already_stopped_when(codewire_client::EnvironmentState::Starting).await);
        assert!(!already_stopped_when(codewire_client::EnvironmentState::Error).await);
    }

    #[tokio::test]
    async fn suspend_and_resume_call_their_rpcs_and_handle_idempotency() {
        const SUSPEND: &str = "/codewire.v1.EnvironmentService/SuspendEnvironment";
        const RESUME: &str = "/codewire.v1.EnvironmentService/ResumeEnvironment";
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(GET))
            .respond_with(environment(codewire_client::EnvironmentState::Running))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(SUSPEND))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(buffa::Message::encode_to_vec(
                        &codewire_client::SuspendEnvironmentResponse {
                            status: "suspended".into(),
                            ..Default::default()
                        },
                    )),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(RESUME))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(buffa::Message::encode_to_vec(
                        &codewire_client::ResumeEnvironmentResponse {
                            status: "already running".into(),
                            ..Default::default()
                        },
                    )),
            )
            .mount(&server)
            .await;
        let client = EnvironmentClient::new(&config::ResolvedPlatformConfig::static_token(
            server.uri(),
            "synthetic-lifecycle-token",
            true,
            None,
        ))
        .unwrap();
        const ENV_ID: &str = "11111111-1111-4111-8111-111111111111";
        suspend(
            &client,
            "org_demo",
            EnvTargetArgs {
                environment: ENV_ID.into(),
                output: OutputFormat::Json,
            },
        )
        .await
        .expect("suspend succeeds");
        resume(
            &client,
            "org_demo",
            EnvTargetArgs {
                environment: ENV_ID.into(),
                output: OutputFormat::Json,
            },
        )
        .await
        .expect("resume succeeds idempotently");
    }

    #[tokio::test]
    async fn suspend_resolved_and_resume_resolved_issue_single_rpc_without_preflight_lookups() {
        const SUSPEND: &str = "/codewire.v1.EnvironmentService/SuspendEnvironment";
        const RESUME: &str = "/codewire.v1.EnvironmentService/ResumeEnvironment";
        let server = MockServer::start().await;
        // Mount ONLY SuspendEnvironment and ResumeEnvironment; any stray
        // GetEnvironment / ListEnvironments / ListOrganizations would 404 and fail.
        Mock::given(method("POST"))
            .and(path(SUSPEND))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(buffa::Message::encode_to_vec(
                        &codewire_client::SuspendEnvironmentResponse {
                            status: "suspended".into(),
                            ..Default::default()
                        },
                    )),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(RESUME))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(buffa::Message::encode_to_vec(
                        &codewire_client::ResumeEnvironmentResponse {
                            status: "running".into(),
                            ..Default::default()
                        },
                    )),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = EnvironmentClient::new(&config::ResolvedPlatformConfig::static_token(
            server.uri(),
            "synthetic-lifecycle-token",
            true,
            None,
        ))
        .unwrap();
        const ENV_ID: &str = "22222222-2222-4222-8222-222222222222";
        suspend_resolved(
            &client,
            "org_demo",
            ENV_ID,
            &EnvTargetArgs {
                environment: "my-box".into(),
                output: OutputFormat::Text,
            },
        )
        .await
        .expect("suspend_resolved must succeed with 1 RPC");
        resume_resolved(
            &client,
            "org_demo",
            ENV_ID,
            &EnvTargetArgs {
                environment: "my-box".into(),
                output: OutputFormat::Text,
            },
        )
        .await
        .expect("resume_resolved must succeed with 1 RPC");
    }

    #[test]
    fn cli_parses_suspend_and_resume_top_level_commands() {
        use clap::Parser as _;
        let suspended = crate::Cli::try_parse_from(["cw", "suspend", "app"]).expect("cw suspend");
        assert!(matches!(suspended.command, crate::Command::Suspend(_)));
        let resumed = crate::Cli::try_parse_from(["cw", "resume", "app"]).expect("cw resume");
        assert!(matches!(resumed.command, crate::Command::Resume(_)));
    }
}
