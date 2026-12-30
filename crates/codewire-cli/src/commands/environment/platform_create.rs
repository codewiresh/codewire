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
    let environment_client = &EnvironmentClient::new(platform)?;
    let organization_client = &organization_client(platform)?;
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
    let created = Box::pin(create_in_organization_with_withheld(
        environment_client,
        &org,
        &request,
    ))
    .await?;
    let request_accepted_at = Instant::now();
    let environment = created.environment;
    let create_withheld = created.withheld_credentials;
    let operation_id = created.operation_id;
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
                platform,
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
            println!("{}", serde_json::to_string_pretty(&value)?);
            lifecycle::withheld::print_withheld(&withheld, &caps);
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
                // redundant post-create StreamLogs WAN round trip (#6790).
                lifecycle::withheld::resolve_withheld_credentials(
                    platform,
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
                                platform,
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
                platform,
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
    super::idle_stop::note_after_create(&environment, args.output);
    Ok(Some(environment))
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
}
