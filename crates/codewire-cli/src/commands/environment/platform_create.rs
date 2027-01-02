//! `cw create` in the cloud.

use super::*;
use crate::commands::lifecycle_output::Address;

/// `cw create` in the cloud.
/// It lists organizations only if it needs one before it asks (#3747).
pub(super) async fn handle_platform_env_create(
    globals: &Globals,
    paths: &ResolvePaths,
    mut args: Box<EnvCreateArgs>,
) -> anyhow::Result<Option<Environment>> {
    // A create reads and checks its configuration, and names where it came
    // from, before it reads the platform settings or sends any request.
    let source = project_file::select_from(
        &project_file::invoking_directory()?,
        &args.file,
        args.no_file,
    )?;
    let mut prepared = prepare_platform_env_create(&args, &source)?;
    if matches!(args.output, OutputFormat::Text) {
        for notice in prepared.1.notices() {
            eprintln!("{notice}");
        }
    }
    let guided_flow = args.guided && super::super::guided::available(args.output) && !args.yes;
    let platform = &Box::pin(super::super::launch_setup::resolve_guided_platform(
        globals,
        paths,
        guided_flow,
    ))
    .await?;
    // A network a cloud create can never use is refused before any request.
    refuse_requested_cloud_mesh(args.network.as_deref(), args.no_network)?;
    // Validate --exec options before opening connections or creating anything.
    let initial_command = build_initial_exec_command(&args)?;
    let shared_client = codewire_client(platform)?;
    let environment_client = &EnvironmentClient::from_client(shared_client.clone());
    let organization_client = &OrganizationClient::from_client(platform, shared_client);
    let org = CreateOrganization::new(platform, organization_client, globals.org.as_deref());
    if guided_flow {
        let located = globals.with_org(Some(org.for_setup(globals).await?.to_owned()));
        Box::pin(super::super::launch_setup::edit_cloud_create(
            &located,
            &mut args,
            &prepared.0,
        ))
        .await?;
        // Apply edits through the same resolver and file precedence as
        // the original validated request, before any create request.
        let source = project_file::select_from(
            &project_file::invoking_directory()?,
            &args.file,
            args.no_file,
        )?;
        prepared = prepare_platform_env_create(&args, &source)?;
    }
    let (mut request, provenance) = prepared;
    request.source_snapshot_id = args.snapshot.clone();
    host_placement::apply(&args, &mut request)?;
    let env = OsEnv;
    let mesh = if create_mesh_needs_organization(
        paths,
        &env,
        platform,
        args.network.as_deref(),
        args.no_network,
    )? {
        resolve_env_create_mesh_bootstrap(
            paths,
            &env,
            platform,
            org.id().await?,
            args.yes,
            args.network.as_deref(),
            args.no_network,
        )?
    } else {
        if !args.no_network {
            print_legacy_selection_notice(&paths.mesh_data_dir);
        }
        None
    };
    if let Some(mesh) = mesh {
        Box::pin(require_cloud_network_membership(
            globals, paths, &env, &mesh,
        ))
        .await?;
        request.network = Some(mesh.network_id);
    }
    request.network_policy = args.policy.clone().map(String::from);
    if let Some(crate::presentation::CreateEnvironmentTailscale::Connection { connection_id }) =
        request.tailscale.as_mut()
    {
        let resolved = Box::pin(
            environment_client.resolve_tailscale_connection(org.id().await?, connection_id),
        )
        .await?;
        *connection_id = resolved.id;
    }
    let (names, card_shown) = Box::pin(sources::prepare_create_sources(
        platform,
        environment_client,
        &org,
        &args,
        &mut request,
        sources::CreateSourcesOptions {
            config_source: provenance.card_label(),
            file_chose_sources: provenance.file_chose_sources,
            guided_flow,
        },
    ))
    .await?;
    // Only the guided create reviews, and it already knows its organization.
    if guided_flow {
        let org_label = org.display_label().await?;
        let preset_resources = Box::pin(resolve_preset_resources_for_review(
            organization_client,
            org.id().await?,
            &request,
        ))
        .await;
        if !super::super::launch_setup::review_cloud_create(
            &args,
            &request,
            &names,
            &org_label,
            preset_resources.as_ref(),
        )? {
            return Ok(None);
        }
    }
    let began = Instant::now();
    let (created, initial_exec) = if let Some(initial_command) = initial_command {
        let outcome = Box::pin(create_and_exec_in_organization(
            environment_client,
            &org,
            &request,
            initial_command,
        ))
        .await?;
        (outcome.created, Some(outcome.exec))
    } else {
        let created = Box::pin(create_in_organization_with_withheld(
            environment_client,
            &org,
            &request,
        ))
        .await?;
        (created, None)
    };
    let request_accepted_at = Instant::now();
    let environment = created.environment;
    let create_withheld = created.withheld_credentials;
    let operation_id = created.operation_id;
    let server_timing = created.server_timing;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(name) = environment
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        && uuid::Uuid::parse_str(name).is_err()
    {
        let config_dir = platform
            .config_dir
            .clone()
            .unwrap_or_else(|| paths.platform_config_dir.clone());
        crate::commands::sessions::exec::name_cache::store(
            &config_dir,
            &platform.server_url,
            globals.org.as_deref(),
            name,
            &environment.org_id,
            &environment.id,
        );
    }
    if args.output == OutputFormat::Text
        && let Some(asked) = args.policy.as_deref()
    {
        report_create_policy_selection(
            asked,
            environment.name.as_deref().unwrap_or(&environment.id),
            environment.network_policy.as_ref(),
        );
    }
    if args.write_preset {
        write_resolved_codewire_yaml(Path::new("codewire.yaml"), &request)
            .context("write codewire.yaml")?;
        eprintln!("Preset written: codewire.yaml");
    }
    if let Some(preset_name) = trimmed_optional(args.save_preset.clone()) {
        let preset_request = create_preset_request_from_environment(&preset_name, &request)?;
        let preset = organization_client
            .create_preset(&environment.org_id, &preset_request)
            .await
            .context("save preset")?;
        eprintln!("Preset saved: {} ({}).", preset.name, preset.id);
    }
    match args.output {
        OutputFormat::Json => {
            // The credentials its agents can't use are part of the result (#5594).
            let withheld = lifecycle::withheld::resolve_withheld_credentials(
                environment_client.codewire(),
                environment.source_selection.as_ref(),
                create_withheld.as_deref(),
            )
            .await;
            let caps = super::super::lifecycle_output::capabilities(args.output);
            let mut value = provenance.add_to(serde_json::to_value(&environment)?);
            if let (Some(op_id), Some(obj)) = (operation_id.as_deref(), value.as_object_mut()) {
                obj.insert(
                    "operation_id".to_owned(),
                    serde_json::Value::String(op_id.to_owned()),
                );
            }
            if let (Some(exec), Some(obj)) = (initial_exec.as_ref(), value.as_object_mut()) {
                obj.insert(
                    "exec".to_owned(),
                    serde_json::json!({
                        "exit_code": exec.exit_code,
                        "stdout": String::from_utf8_lossy(&exec.stdout),
                        "stderr": String::from_utf8_lossy(&exec.stderr),
                    }),
                );
            }
            println!("{}", serde_json::to_string_pretty(&value)?);
            lifecycle::withheld::print_withheld(&withheld, &caps);
            if let Some(exec) = initial_exec.as_ref()
                && exec.exit_code != 0
            {
                std::process::exit(exec.exit_code);
            }
        }
        OutputFormat::Text if initial_exec.is_some() => {
            use std::io::Write as _;
            let exec = initial_exec.as_ref().expect("checked above");
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(&exec.stdout)?;
            stdout.flush()?;
            let mut stderr = std::io::stderr().lock();
            stderr.write_all(&exec.stderr)?;
            stderr.flush()?;
            if exec.exit_code != 0 {
                std::process::exit(exec.exit_code);
            }
        }
        OutputFormat::Text if args.follow && !args.no_wait => {
            let caps = super::super::lifecycle_output::capabilities(args.output);
            let summary = lifecycle::cloud_summary(&environment, Outcome::Created, &names);
            let address = Address::platform(summary.host.as_deref());
            let interrupted = InterruptNotice::new(address, "creation", &summary.name);
            if !card_shown && !caps.is_machine() {
                let server_label = crate::commands::servers::multi_server_target_label(
                    platform,
                    &paths.platform_config_dir,
                );
                let card = sources::cloud_create_card(
                    &summary.name,
                    summary.host.as_deref(),
                    summary.allocation,
                    provenance.card_label(),
                    environment.source_selection.as_ref(),
                    &names,
                    summary.network.clone(),
                )
                .with_server(server_label);
                eprintln!("{}", card.render(caps.stderr_style()));
            }
            let withheld = if create_already_ready(&environment) {
                // Inline warm create already proved SSH access, daemon
                // readiness, and setup completion before returning; skip the
                // redundant post-create StreamLogs WAN round trip (#6790) and
                // render the server-reported phase breakdown directly when
                // available.
                if let Some(timing) = server_timing {
                    // Best-effort stderr progress output; never fail a completed create.
                    let _ = progress::render_inline_create_timing(
                        std::io::stderr(),
                        &caps,
                        timing,
                        request_accepted_at.saturating_duration_since(began),
                    );
                }
                lifecycle::withheld::resolve_withheld_credentials(
                    environment_client.codewire(),
                    environment.source_selection.as_ref(),
                    create_withheld.as_deref(),
                )
                .await
            } else {
                // The platform holds the environment from here on: an
                // interrupt ends only the wait for its setup. Overlap the
                // best-effort withheld-credentials check with setup following
                // so profile lookups never add serial WAN RTTs before output.
                // Boxed: this command's future stays small enough for a
                // thread's default stack.
                let request_elapsed = (environment.state != "running")
                    .then(|| request_accepted_at.saturating_duration_since(began));
                let (setup_result, withheld) = Box::pin(
                    super::super::lifecycle_output::unless_interrupted(true, async {
                        tokio::join!(
                            wait_for_platform_environment_setup(
                                environment_client,
                                &environment.org_id,
                                &environment,
                                began,
                                request_elapsed,
                                &caps,
                                platform.sandbox_api_socket.is_some(),
                            ),
                            lifecycle::withheld::resolve_withheld_credentials(
                                environment_client.codewire(),
                                environment.source_selection.as_ref(),
                                create_withheld.as_deref(),
                            ),
                        )
                    }),
                )
                .await
                .ok_or_else(|| interrupted.error(true))?;
                setup_result?;
                withheld
            };
            let elapsed = progress::format_duration(began.elapsed(), true);
            print_created_with_withheld(summary, Some(&elapsed), &withheld, &caps);
            if let Some(op_id) = operation_id.as_deref() {
                println!("Operation: {op_id}");
            }
        }
        OutputFormat::Text => {
            let withheld = lifecycle::withheld::resolve_withheld_credentials(
                environment_client.codewire(),
                environment.source_selection.as_ref(),
                create_withheld.as_deref(),
            )
            .await;
            // Readiness was not observed: the result is pending.
            let caps = super::super::lifecycle_output::capabilities(args.output);
            print_with_withheld(
                lifecycle::cloud_summary(&environment, Outcome::Creating, &names),
                &withheld,
                &caps,
            );
            if let Some(op_id) = operation_id.as_deref() {
                println!("Operation: {op_id}");
            }
        }
    }
    if initial_exec.is_none() {
        super::idle_stop::note_after_create(&environment, args.output);
    }
    Ok(Some(environment))
}

const MAX_INITIAL_EXEC_TIMEOUT_SECONDS: i64 = 3_600;

fn build_initial_exec_command(
    args: &EnvCreateArgs,
) -> anyhow::Result<Option<codewire_client::CreateAndExecCommand>> {
    let Some(raw_cmd) = args.exec.as_deref() else {
        return Ok(None);
    };
    if raw_cmd.trim().is_empty() {
        anyhow::bail!("--exec command must not be empty");
    }
    let timeout = match args.exec_timeout.as_deref().and_then(trimmed_str) {
        Some(raw) => {
            let seconds =
                parse_go_duration_seconds(raw).context("invalid --exec-timeout duration")?;
            let seconds = i64::from(seconds);
            if seconds <= 0 || seconds > MAX_INITIAL_EXEC_TIMEOUT_SECONDS {
                anyhow::bail!("--exec-timeout must be between 1s and 1h");
            }
            Some(codewire_client::ProtoDuration::from_secs(seconds))
        }
        None => None,
    };
    let user = args
        .exec_user
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_owned();
    if !user.is_empty() && user != "root" {
        anyhow::bail!("--exec-user must be empty or \"root\"");
    }
    let working_dir = args
        .exec_workdir
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_owned();
    Ok(Some(codewire_client::CreateAndExecCommand {
        command: vec!["/bin/sh".into(), "-c".into(), raw_cmd.to_owned()],
        working_dir,
        timeout: timeout.into(),
        user,
        ..Default::default()
    }))
}

/// Whether `CreateEnvironment` already returned a platform-hosted Sandbox that
/// completed inline setup and daemon readiness, so `cw create` can skip the
/// post-create `StreamLogs` round trip (#6790). Host-placed environments set
/// `setup_complete` by default and keep following setup as before.
fn create_already_ready(environment: &Environment) -> bool {
    environment.host.is_none()
        && environment.state == "running"
        && environment.setup_complete
        && environment
            .setup_error
            .as_deref()
            .is_none_or(|error| error.trim().is_empty())
}

/// Best-effort lookup of preset-defined resource defaults for the guided review
/// card when a preset is selected and the create request leaves resources unset.
async fn resolve_preset_resources_for_review(
    client: &OrganizationClient,
    org_id: &str,
    request: &CreateEnvironmentRequest,
) -> Option<codewire_project::ResourceSpec> {
    let resources = &request.project_spec.resources;
    if resources.cpu_millicores.is_some()
        && resources.memory_mib.is_some()
        && resources.disk_gib.is_some()
    {
        return None;
    }
    let preset_id = request.preset_id.as_deref().and_then(trimmed_str);
    let preset_ref = trimmed_str(&request.project_spec.preset);
    if preset_id.is_none() && preset_ref.is_none() {
        return None;
    }
    let presets = client.list_presets(org_id).await.ok()?;
    presets
        .into_iter()
        .find(|preset| {
            preset_id.is_some_and(|id| preset.id == id)
                || preset_ref.is_some_and(|selector| {
                    preset.slug.as_deref() == Some(selector)
                        || preset.name == selector
                        || preset.id == selector
                })
        })
        .map(|preset| preset.project_spec.resources)
}

/// The outcome after progress, then the credentials its agents can't use,
/// then its next step.
fn print_created_with_withheld(
    mut summary: crate::output::LifecycleSummary,
    elapsed: Option<&str>,
    withheld: &[String],
    caps: &crate::output::Capabilities,
) {
    let next = summary.next.take();
    super::super::lifecycle_output::print_created_outcome(&summary, elapsed, caps);
    lifecycle::withheld::print_withheld(withheld, caps);
    if let Some(next) = next {
        print!("{}", crate::output::render_next(&next, caps.stdout_style()));
    }
}

/// The summary, then the credentials its agents can't use, then its next
/// step, as a local create prints them.
fn print_with_withheld(
    mut summary: crate::output::LifecycleSummary,
    withheld: &[String],
    caps: &crate::output::Capabilities,
) {
    let next = summary.next.take();
    super::super::lifecycle_output::print_summary(&summary, caps);
    lifecycle::withheld::print_withheld(withheld, caps);
    if let Some(next) = next {
        print!("{}", crate::output::render_next(&next, caps.stdout_style()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_already_ready_requires_running_complete_platform_sandbox_without_setup_error() {
        let mut env = Environment {
            id: "env-1".into(),
            org_id: "org-1".into(),
            state: "running".into(),
            setup_complete: true,
            ..Default::default()
        };
        assert!(create_already_ready(&env));

        env.setup_complete = false;
        assert!(!create_already_ready(&env));

        env.setup_complete = true;
        env.state = "creating".into();
        assert!(!create_already_ready(&env));

        env.state = "running".into();
        env.setup_error = Some("install failed".into());
        assert!(!create_already_ready(&env));

        env.setup_error = None;
        env.host = Some(crate::presentation::EnvironmentHost {
            id: "host-1".into(),
            name: "mac-mini".into(),
        });
        assert!(!create_already_ready(&env));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sandbox_api_socket_wait_skips_stream_logs_and_waits_for_daemon_ready() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::Router;
        use codewire_proto::codewire::v1 as proto;
        use connectrpc::{RequestContext, handler_fn};
        use tokio::net::UnixListener;

        let org_id = "org-spawn-1".to_owned();
        let child_id = "22222222-2222-4222-8222-222222222222".to_owned();
        let get_calls = Arc::new(AtomicUsize::new(0));
        let daemon_calls = Arc::new(AtomicUsize::new(0));

        let org_for_get = org_id.clone();
        let child_for_get = child_id.clone();
        let get_calls_handler = Arc::clone(&get_calls);
        let org_for_daemon = org_id.clone();
        let child_for_daemon = child_id.clone();
        let daemon_calls_handler = Arc::clone(&daemon_calls);

        let connect_router = connectrpc::Router::new()
            .route(
                "codewire.v1.EnvironmentService",
                "GetEnvironment",
                handler_fn(
                    move |_ctx: RequestContext, req: proto::GetEnvironmentRequest| {
                        let org = org_for_get.clone();
                        let child = child_for_get.clone();
                        let calls = Arc::clone(&get_calls_handler);
                        async move {
                            assert_eq!(req.org_id, org);
                            assert_eq!(req.environment_id, child);
                            calls.fetch_add(1, Ordering::SeqCst);
                            connectrpc::Response::ok(proto::GetEnvironmentResponse {
                                environment: Some(proto::Environment {
                                    id: child,
                                    org_id: org,
                                    name: "child-1".into(),
                                    state: proto::EnvironmentState::Running.into(),
                                    isolation_tier: proto::IsolationTier::Standard.into(),
                                    ..Default::default()
                                })
                                .into(),
                                ..Default::default()
                            })
                        }
                    },
                ),
            )
            .route(
                "codewire.v1.EnvironmentService",
                "GetEnvironmentDaemonStatus",
                handler_fn(
                    move |_ctx: RequestContext, req: proto::GetEnvironmentDaemonStatusRequest| {
                        let org = org_for_daemon.clone();
                        let child = child_for_daemon.clone();
                        let calls = Arc::clone(&daemon_calls_handler);
                        async move {
                            assert_eq!(req.org_id, org);
                            assert_eq!(req.environment_id, child);
                            calls.fetch_add(1, Ordering::SeqCst);
                            connectrpc::Response::ok(proto::GetEnvironmentDaemonStatusResponse {
                                status: Some(proto::EnvironmentDaemonStatus {
                                    state: proto::EnvironmentDaemonState::Ready.into(),
                                    ..Default::default()
                                })
                                .into(),
                                ..Default::default()
                            })
                        }
                    },
                ),
            );
        // Intentionally do NOT mount StreamLogs: any call to it returns 404.
        let connect_service = connectrpc::ConnectRpcService::new(connect_router);
        let app = Router::new()
            .route_service(
                "/codewire.v1.EnvironmentService/GetEnvironment",
                connect_service.clone(),
            )
            .route_service(
                "/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus",
                connect_service,
            );

        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("cw-api.sock");
        let listener = UnixListener::bind(&sock).expect("bind sock");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        let platform = config::ResolvedPlatformConfig::static_token(
            "http://localhost",
            String::new(),
            false,
            Some(org_id.clone()),
        )
        .with_sandbox_api_socket(Some(sock));
        let client = EnvironmentClient::new(&platform).expect("environment client");
        let environment = Environment {
            id: child_id,
            org_id: org_id.clone(),
            name: Some("child-1".into()),
            state: "creating".into(),
            setup_complete: false,
            ..Default::default()
        };
        let caps = super::super::lifecycle_output::capabilities(OutputFormat::Json);
        wait_for_platform_environment_setup(
            &client,
            &org_id,
            &environment,
            Instant::now(),
            None,
            &caps,
            true,
        )
        .await
        .expect("sandbox UDS wait should complete via GetEnvironment + GetEnvironmentDaemonStatus without StreamLogs");
        assert!(get_calls.load(Ordering::SeqCst) >= 1);
        assert!(daemon_calls.load(Ordering::SeqCst) >= 1);

        server.abort();
    }

    #[test]
    fn build_initial_exec_command_validates_flags_and_bounds() {
        use clap::Parser as _;
        let parse = |extra: &[&str]| -> EnvCreateArgs {
            let mut argv = vec!["cw", "create"];
            argv.extend_from_slice(extra);
            match crate::Cli::try_parse_from(argv).expect("parse").command {
                crate::commands::Command::Create(args) => *args,
                other => panic!("unexpected command: {other:?}"),
            }
        };

        assert!(build_initial_exec_command(&parse(&[])).unwrap().is_none());

        let cmd = build_initial_exec_command(&parse(&[
            "--exec",
            "echo ok",
            "--exec-timeout",
            "45s",
            "--exec-workdir",
            "/workspace/app",
            "--exec-user",
            "root",
        ]))
        .unwrap()
        .expect("initial command");
        assert_eq!(cmd.command, vec!["/bin/sh", "-c", "echo ok"]);
        assert_eq!(cmd.working_dir, "/workspace/app");
        assert_eq!(cmd.user, "root");
        assert_eq!(cmd.timeout.into_option().unwrap().seconds, 45);

        assert!(build_initial_exec_command(&parse(&["--exec", "   "])).is_err());
        assert!(
            build_initial_exec_command(&parse(&["--exec", "id", "--exec-timeout", "2h"])).is_err()
        );
        assert!(
            build_initial_exec_command(&parse(&["--exec", "id", "--exec-user", "nobody"])).is_err()
        );
    }

    #[tokio::test]
    async fn create_and_exec_in_organization_fast_path_fallback_and_confidential_refusal() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use codewire_proto::codewire::v1 as proto;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let org_id = "11111111-1111-4111-8111-111111111111".to_owned();
        let env_id = "22222222-2222-4222-8222-222222222222".to_owned();
        let make_env = |id: &str, org: &str| proto::Environment {
            id: id.to_owned(),
            org_id: org.to_owned(),
            name: "cae-cli".to_owned(),
            state: proto::EnvironmentState::Running.into(),
            setup_complete: true,
            source_selection: Some(proto::EnvironmentSourceSelection::default()).into(),
            ..Default::default()
        };
        fn unary(msg: &impl buffa::Message) -> ResponseTemplate {
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(msg.encode_to_vec())
        }
        let connect_err = |err: connectrpc::ConnectError| {
            ResponseTemplate::new(err.http_status().as_u16())
                .insert_header("content-type", "application/json")
                .set_body_bytes(err.to_json())
        };

        // 1. Happy single-RTT CreateAndExec path (RPC deadline includes provisioning wait + command timeout + 5s buffer).
        let server = MockServer::start().await;
        let seen_timeouts = Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
        let seen_timeouts_clone = Arc::clone(&seen_timeouts);
        let cae_resp = proto::CreateAndExecResponse {
            create: Some(proto::CreateEnvironmentResponse {
                environment: Some(make_env(&env_id, &org_id)).into(),
                withheld_credentials_checked: true,
                ..Default::default()
            })
            .into(),
            exec: Some(proto::ExecResponse {
                exit_code: 0,
                stdout: b"cli-cae-ok\n".to_vec(),
                stderr: Vec::new(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        };
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/CreateAndExec"))
            .respond_with(move |req: &wiremock::Request| {
                let hdr = req
                    .headers
                    .get("connect-timeout-ms")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                seen_timeouts_clone.lock().unwrap().push(hdr);
                unary(&cae_resp)
            })
            .expect(2)
            .mount(&server)
            .await;

        let platform = config::ResolvedPlatformConfig::static_token(
            server.uri(),
            "synthetic-cae-token",
            true,
            Some(org_id.clone()),
        );
        let shared = codewire_client(&platform).expect("shared client");
        let env_client = EnvironmentClient::from_client(shared.clone());
        let org_client = OrganizationClient::from_client(&platform, shared);
        let org = CreateOrganization::new(&platform, &org_client, Some(org_id.as_str()));
        let req = CreateEnvironmentRequest::default();
        let cmd = codewire_client::CreateAndExecCommand {
            command: vec!["/bin/sh".into(), "-c".into(), "echo cli-cae-ok".into()],
            ..Default::default()
        };
        let outcome = create_and_exec_in_organization(&env_client, &org, &req, cmd.clone())
            .await
            .expect("single-RTT CreateAndExec");
        assert_eq!(outcome.created.environment.id, env_id);
        assert_eq!(outcome.exec.exit_code, 0);
        assert_eq!(outcome.exec.stdout, b"cli-cae-ok\n");

        let timed_cmd = codewire_client::CreateAndExecCommand {
            command: vec!["/bin/sh".into(), "-c".into(), "echo cli-cae-ok".into()],
            timeout: Some(codewire_client::ProtoDuration::from_secs(25)).into(),
            ..Default::default()
        };
        create_and_exec_in_organization(&env_client, &org, &req, timed_cmd)
            .await
            .expect("single-RTT CreateAndExec with explicit --exec-timeout");
        assert_eq!(
            *seen_timeouts.lock().unwrap(),
            vec![Some("905000".to_owned()), Some("330000".to_owned())]
        );

        // 2. Older server UNIMPLEMENTED falls back cleanly to CreateEnvironment + Exec.
        let fallback_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/CreateAndExec"))
            .respond_with(connect_err(connectrpc::ConnectError::unimplemented(
                "CreateAndExec is not implemented",
            )))
            .expect(1)
            .mount(&fallback_server)
            .await;
        let create_resp = proto::CreateEnvironmentResponse {
            environment: Some(make_env(&env_id, &org_id)).into(),
            withheld_credentials_checked: true,
            ..Default::default()
        };
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/CreateEnvironment"))
            .respond_with(unary(&create_resp))
            .expect(1)
            .mount(&fallback_server)
            .await;
        let exec_resp = proto::ExecResponse {
            exit_code: 0,
            stdout: b"cli-fallback-ok\n".to_vec(),
            stderr: Vec::new(),
            ..Default::default()
        };
        let seen_fallback_exec_timeouts =
            Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
        let seen_fallback_exec_timeouts_clone = Arc::clone(&seen_fallback_exec_timeouts);
        Mock::given(method("POST"))
            .and(path("/codewire.v1.ExecService/Exec"))
            .respond_with(move |req: &wiremock::Request| {
                let hdr = req
                    .headers
                    .get("connect-timeout-ms")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                seen_fallback_exec_timeouts_clone.lock().unwrap().push(hdr);
                unary(&exec_resp)
            })
            .expect(1)
            .mount(&fallback_server)
            .await;

        let fb_platform = config::ResolvedPlatformConfig::static_token(
            fallback_server.uri(),
            "synthetic-cae-token",
            true,
            Some(org_id.clone()),
        );
        let fb_shared = codewire_client(&fb_platform).expect("shared client");
        let fb_env_client = EnvironmentClient::from_client(fb_shared.clone());
        let fb_org_client = OrganizationClient::from_client(&fb_platform, fb_shared);
        let fb_org = CreateOrganization::new(&fb_platform, &fb_org_client, Some(org_id.as_str()));
        let fb_cmd = codewire_client::CreateAndExecCommand {
            command: vec!["/bin/sh".into(), "-c".into(), "echo cli-cae-ok".into()],
            timeout: Some(codewire_client::ProtoDuration::from_secs(12)).into(),
            ..Default::default()
        };
        let fb_outcome = create_and_exec_in_organization(&fb_env_client, &fb_org, &req, fb_cmd)
            .await
            .expect("UNIMPLEMENTED fallback");
        assert_eq!(fb_outcome.exec.stdout, b"cli-fallback-ok\n");
        assert_eq!(
            *seen_fallback_exec_timeouts.lock().unwrap(),
            vec![Some("12000".to_owned())]
        );

        // 3. Confidential refusal fails closed without falling back.
        let conf_server = MockServer::start().await;
        let create_hits = Arc::new(AtomicUsize::new(0));
        let create_hits_clone = Arc::clone(&create_hits);
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/CreateAndExec"))
            .respond_with(connect_err(connectrpc::ConnectError::failed_precondition(
                "control-plane exec is disabled for confidential sandboxes",
            )))
            .expect(1)
            .mount(&conf_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/CreateEnvironment"))
            .respond_with(move |_req: &wiremock::Request| {
                create_hits_clone.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(500)
            })
            .expect(0)
            .mount(&conf_server)
            .await;

        let conf_platform = config::ResolvedPlatformConfig::static_token(
            conf_server.uri(),
            "synthetic-cae-token",
            true,
            Some(org_id.clone()),
        );
        let conf_shared = codewire_client(&conf_platform).expect("shared client");
        let conf_env_client = EnvironmentClient::from_client(conf_shared.clone());
        let conf_org_client = OrganizationClient::from_client(&conf_platform, conf_shared);
        let conf_org =
            CreateOrganization::new(&conf_platform, &conf_org_client, Some(org_id.as_str()));
        let conf_err = create_and_exec_in_organization(&conf_env_client, &conf_org, &req, cmd)
            .await
            .expect_err("confidential refusal must fail closed");
        assert!(
            format!("{conf_err:#}").contains("confidential"),
            "unexpected error: {conf_err:#}"
        );
        assert_eq!(create_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn shared_cli_clients_reuse_single_persistent_http2_connection() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::Router;
        use codewire_proto::codewire::v1 as proto;
        use connectrpc::{RequestContext, handler_fn};
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use hyper_util::service::TowerToHyperService;
        use tokio::net::TcpListener;

        let org_id = "11111111-1111-4111-8111-111111111111".to_owned();
        let env_id = "22222222-2222-4222-8222-222222222222".to_owned();
        let org_for_list = org_id.clone();
        let org_for_cae = org_id.clone();
        let env_for_cae = env_id.clone();
        let org_for_get = org_id.clone();
        let env_for_get = env_id.clone();

        let connect_router = connectrpc::Router::new()
            .route(
                "codewire.v1.OrganizationService",
                "ListOrganizations",
                handler_fn(
                    move |_ctx: RequestContext, _req: proto::ListOrganizationsRequest| {
                        let org = org_for_list.clone();
                        async move {
                            connectrpc::Response::ok(proto::ListOrganizationsResponse {
                                organizations: vec![proto::OrganizationMembership {
                                    organization: Some(proto::Organization {
                                        id: org,
                                        name: "Acme".into(),
                                        slug: "acme".into(),
                                        ..Default::default()
                                    })
                                    .into(),
                                    role: proto::OrgRole::Owner.into(),
                                    ..Default::default()
                                }],
                                ..Default::default()
                            })
                        }
                    },
                ),
            )
            .route(
                "codewire.v1.EnvironmentService",
                "CreateAndExec",
                handler_fn(
                    move |_ctx: RequestContext, _req: proto::CreateAndExecRequest| {
                        let org = org_for_cae.clone();
                        let env = env_for_cae.clone();
                        async move {
                            connectrpc::Response::ok(proto::CreateAndExecResponse {
                                create: Some(proto::CreateEnvironmentResponse {
                                    environment: Some(proto::Environment {
                                        id: env,
                                        org_id: org,
                                        name: "h2-reuse".into(),
                                        state: proto::EnvironmentState::Running.into(),
                                        setup_complete: true,
                                        source_selection: Some(
                                            proto::EnvironmentSourceSelection::default(),
                                        )
                                        .into(),
                                        ..Default::default()
                                    })
                                    .into(),
                                    withheld_credentials_checked: true,
                                    ..Default::default()
                                })
                                .into(),
                                exec: Some(proto::ExecResponse {
                                    exit_code: 0,
                                    stdout: b"h2-ok\n".to_vec(),
                                    ..Default::default()
                                })
                                .into(),
                                ..Default::default()
                            })
                        }
                    },
                ),
            )
            .route(
                "codewire.v1.EnvironmentService",
                "GetEnvironment",
                handler_fn(
                    move |_ctx: RequestContext, _req: proto::GetEnvironmentRequest| {
                        let org = org_for_get.clone();
                        let env = env_for_get.clone();
                        async move {
                            connectrpc::Response::ok(proto::GetEnvironmentResponse {
                                environment: Some(proto::Environment {
                                    id: env,
                                    org_id: org,
                                    name: "h2-reuse".into(),
                                    state: proto::EnvironmentState::Running.into(),
                                    ..Default::default()
                                })
                                .into(),
                                ..Default::default()
                            })
                        }
                    },
                ),
            )
            .route(
                "codewire.v1.SecretService",
                "ListSecretProjects",
                handler_fn(
                    |_ctx: RequestContext, _req: proto::ListSecretProjectsRequest| async move {
                        connectrpc::Response::ok(proto::ListSecretProjectsResponse::default())
                    },
                ),
            );
        let connect_service = connectrpc::ConnectRpcService::new(connect_router);
        let app = Router::new()
            .route_service(
                "/codewire.v1.OrganizationService/ListOrganizations",
                connect_service.clone(),
            )
            .route_service(
                "/codewire.v1.EnvironmentService/CreateAndExec",
                connect_service.clone(),
            )
            .route_service(
                "/codewire.v1.EnvironmentService/GetEnvironment",
                connect_service.clone(),
            )
            .route_service(
                "/codewire.v1.SecretService/ListSecretProjects",
                connect_service,
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_server = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accepts_server.fetch_add(1, Ordering::SeqCst);
                let svc = TowerToHyperService::new(app.clone());
                tokio::spawn(async move {
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let platform = config::ResolvedPlatformConfig::static_token(
            format!("http://{addr}"),
            "synthetic-h2-token",
            true,
            Some(org_id.clone()),
        );
        let shared = codewire_client(&platform).expect("shared client");
        let org_client = OrganizationClient::from_client(&platform, shared.clone());
        let env_client = EnvironmentClient::from_client(shared.clone());
        let secret_client = SecretClient::from_client(shared);

        let orgs = org_client.list_orgs().await.expect("list orgs");
        assert_eq!(orgs.len(), 1);
        let cae = env_client
            .create_and_exec_with_withheld(
                &org_id,
                &CreateEnvironmentRequest::default(),
                codewire_client::CreateAndExecCommand {
                    command: vec!["/bin/sh".into(), "-c".into(), "echo h2-ok".into()],
                    ..Default::default()
                },
            )
            .await
            .expect("create_and_exec");
        assert_eq!(cae.exec.stdout, b"h2-ok\n");
        let projects = secret_client
            .list_secret_projects(&org_id)
            .await
            .expect("list secret projects");
        assert!(projects.is_empty());
        let fetched = env_client
            .get_environment(&org_id, &env_id)
            .await
            .expect("get environment");
        assert_eq!(fetched.id, env_id);
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "all four RPCs across OrganizationClient, EnvironmentClient, and SecretClient must multiplex on one HTTP/2 TCP connection"
        );

        server.abort();
    }

    #[tokio::test]
    async fn create_environment_captures_server_timing_response_header() {
        use buffa::Message as _;
        use codewire_proto::codewire::v1 as proto;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let org_id = "org-timing-1".to_owned();
        let env_id = "44444444-4444-4444-8444-444444444444".to_owned();
        let server = MockServer::start().await;
        let body = proto::CreateEnvironmentResponse {
            environment: Some(proto::Environment {
                id: env_id.clone(),
                org_id: org_id.clone(),
                name: "timed-vm".into(),
                state: proto::EnvironmentState::Running.into(),
                setup_complete: true,
                isolation_tier: proto::IsolationTier::Standard.into(),
                source_selection: Some(proto::EnvironmentSourceSelection::default()).into(),
                ..Default::default()
            })
            .into(),
            withheld_credentials_checked: true,
            ..Default::default()
        }
        .encode_to_vec();
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/CreateEnvironment"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .insert_header(
                        "server-timing",
                        "control-plane;dur=95, vm-create;dur=387, connect;dur=14, total;dur=496",
                    )
                    .set_body_bytes(body),
            )
            .expect(1)
            .mount(&server)
            .await;

        let platform = config::ResolvedPlatformConfig::static_token(
            server.uri(),
            "synthetic-timing-token",
            true,
            Some(org_id.clone()),
        );
        let shared = codewire_client(&platform).expect("shared client");
        let env_client = EnvironmentClient::from_client(shared);
        let created = env_client
            .create_environment_with_withheld(&org_id, &CreateEnvironmentRequest::default())
            .await
            .expect("create_environment_with_withheld");
        assert_eq!(created.environment.id, env_id);
        assert_eq!(
            created.server_timing,
            Some(progress::CreateServerTiming {
                control_plane_ms: Some(95),
                vm_create_ms: Some(387),
                connect_ms: Some(14),
                total_ms: Some(496),
            })
        );
    }
}
