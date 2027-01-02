//! Session environment target resolution. With an explicit `--local` or
//! `--cloud`, lookups stay strictly inside that placement and `--cloud` never
//! touches the local VM store (`dev_store::state_root`).

use super::*;

/// The environment a session operation addresses. With an explicit
/// `--local` or `--cloud` a named environment is looked up only there and
/// the selected environment must be there; it never falls back elsewhere.
/// Commands that do not read a placement reach here with none.
pub(super) async fn resolve_environment_session_target(
    globals: &Globals,
    environment: Option<&str>,
) -> anyhow::Result<EnvironmentSessionTarget> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    resolve_environment_session_target_with(globals, &paths, &env, environment).await
}

pub(super) async fn resolve_environment_session_target_with(
    globals: &Globals,
    paths: &ResolvePaths,
    env: &impl config::Env,
    environment: Option<&str>,
) -> anyhow::Result<EnvironmentSessionTarget> {
    if globals.placement != Some(EnvironmentPlacement::Local)
        && let Ok(platform) = resolve_platform(globals, paths, env)
        && let Some(socket) = platform.sandbox_api_socket.as_deref()
    {
        return resolve_sandbox_api_session_target(&platform, socket, environment).await;
    }
    let Some(placement) = globals.placement else {
        return resolve_unplaced_session_target(globals, paths, env, environment).await;
    };
    let target = match environment.and_then(trimmed_str) {
        Some(requested) => {
            let resolved =
                resolve_named_execution_target(globals, paths, env, requested, Some(placement))
                    .await?;
            environment_session_target_from_resolved(globals, paths, env, resolved).await?
        }
        None => {
            let selected = select_current_for_placement(paths, placement)?;
            environment_session_target_from_current(globals, paths, env, selected).await?
        }
    };
    let cloud = matches!(target, EnvironmentSessionTarget::Platform { .. });
    match placement {
        EnvironmentPlacement::Platform if !cloud => anyhow::bail!(
            "the selected environment {} is not a cloud environment; name one with ENV or `--in ENV`, or drop --cloud",
            target.current_target().name
        ),
        EnvironmentPlacement::Local if cloud => anyhow::bail!(
            "the selected environment {} is a cloud environment; name a local one with ENV or `--in ENV`, or drop --local",
            target.current_target().name
        ),
        _ => Ok(target),
    }
}

/// Validates the saved `current_target` against an explicit `--local` or
/// `--cloud` placement before any lookup runs, so `--cloud` never inspects the
/// local VM store (`dev_store::state_root`) when nothing or a non-cloud
/// environment is selected.
pub(super) fn select_current_for_placement(
    paths: &ResolvePaths,
    placement: EnvironmentPlacement,
) -> anyhow::Result<config::CurrentTargetConfig> {
    let current = config::current_target(&paths.mesh_data_dir)?;
    if is_unselected_target(&current) {
        return Err(no_environment_selected());
    }
    let name = trimmed_str(&current.name).unwrap_or(&current.target_ref);
    match (placement, current.kind.as_str()) {
        (EnvironmentPlacement::Platform, "env") => Ok(current),
        (EnvironmentPlacement::Platform, _) => anyhow::bail!(
            "the selected environment {name} is not a cloud environment; name one with ENV or `--in ENV`, or drop --cloud"
        ),
        (EnvironmentPlacement::Local, "env") => anyhow::bail!(
            "the selected environment {name} is a cloud environment; name a local one with ENV or `--in ENV`, or drop --local"
        ),
        (EnvironmentPlacement::Local, _) => Ok(current),
    }
}

fn is_unselected_target(target: &config::CurrentTargetConfig) -> bool {
    (target.kind == "local" && target.target_ref == "local")
        || trimmed_str(&target.target_ref).is_none()
}

async fn resolve_unplaced_session_target(
    globals: &Globals,
    paths: &ResolvePaths,
    env: &impl config::Env,
    environment: Option<&str>,
) -> anyhow::Result<EnvironmentSessionTarget> {
    #[cfg(unix)]
    if let Some(requested) = environment.and_then(trimmed_str) {
        if let Some(environment) = resolve_host_reference(globals, requested, None).await? {
            return Ok(EnvironmentSessionTarget::Host {
                target: environment.current_target(),
                environment,
            });
        }
    } else if let Some(environment) = selected_host_environment()? {
        return Ok(EnvironmentSessionTarget::Host {
            target: environment.current_target(),
            environment,
        });
    }
    // The selected local VM, named again, is answered without asking the
    // cloud. Guard against unrelated names so naming a cloud environment never
    // starts or dials the local VM supervisor when a local VM is selected
    // (#3560, #4156).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(requested) = environment.and_then(trimmed_str)
        && let Ok(target) = config::current_target(&paths.mesh_data_dir)
        && selected_local_target_may_match(&target, requested)
        && let Ok(Some(environment)) = native_environment(&target.target_ref).await
        && native_session_request_matches(&environment, requested)
    {
        return Ok(native_session_target(environment));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if environment.and_then(trimmed_str).is_none()
        && let Ok(target) = config::current_target(&paths.mesh_data_dir)
        && !is_unselected_target(&target)
    {
        if target.kind != "local" {
            return environment_session_target_from_current(globals, paths, env, target).await;
        }
        if let Some(environment) = native_environment(&target.target_ref).await? {
            return Ok(native_session_target(environment));
        }
    }
    match environment.and_then(trimmed_str) {
        Some(environment) => {
            let resolved =
                resolve_named_execution_target(globals, paths, env, environment, None).await?;
            environment_session_target_from_resolved(globals, paths, env, resolved).await
        }
        None => {
            let target = config::current_target(&paths.mesh_data_dir)?;
            environment_session_target_from_current(globals, paths, env, target).await
        }
    }
}

/// True only when a saved `local` selection could match `requested` (exact
/// name/ref match, or a UUID lookup since `target_ref` may hold the name).
/// Unrelated names skip `native_environment` so naming a cloud sandbox never
/// starts or connects to the local VM supervisor.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn selected_local_target_may_match(target: &config::CurrentTargetConfig, requested: &str) -> bool {
    target.kind == "local"
        && target.target_ref != "local"
        && (target.target_ref == requested
            || target.name == requested
            || uuid::Uuid::parse_str(requested).is_ok())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn native_session_request_matches(
    environment: &codewire_local_vmm::control::v1::Environment,
    requested: &str,
) -> bool {
    if uuid::Uuid::parse_str(requested).is_ok() {
        environment.id == requested
    } else {
        environment.name == requested || environment.id == requested
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn native_session_target(
    environment: codewire_local_vmm::control::v1::Environment,
) -> EnvironmentSessionTarget {
    let working_dir = native_environment_session_working_dir(&environment);
    let hibernated = environment.state
        == codewire_local_vmm::control::v1::EnvironmentState::Stopped as i32
        && environment.hibernated_at_unix_ms != 0;
    let name = environment.name;
    let environment_id = environment.id;
    EnvironmentSessionTarget::NativeLocal {
        target: config::CurrentTargetConfig {
            kind: "local".to_string(),
            target_ref: name.clone(),
            name: name.clone(),
        },
        environment_id,
        working_dir,
        hibernated,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn native_environment_session_working_dir(
    environment: &codewire_local_vmm::control::v1::Environment,
) -> String {
    trimmed_str(&environment.working_directory)
        .unwrap_or(LOCAL_WORKSPACE_PATH)
        .to_owned()
}

async fn environment_session_target_from_resolved(
    globals: &Globals,
    paths: &ResolvePaths,
    env: &impl config::Env,
    resolved: ResolvedExecutionTarget,
) -> anyhow::Result<EnvironmentSessionTarget> {
    match resolved {
        ResolvedExecutionTarget::Current(target) => {
            environment_session_target_from_current(globals, paths, env, target).await
        }
        ResolvedExecutionTarget::Cloud {
            target,
            org_id,
            environment,
            client,
        } => Ok(EnvironmentSessionTarget::Platform {
            target,
            org_id,
            environment_id: environment.id.clone(),
            host: environment.host.as_ref().map(|host| host.name.clone()),
            hibernated: environment.hibernated(),
            setup: Some(setup::SetupSnapshot::from_presentation(&environment)),
            client,
        }),
    }
}

pub(super) async fn environment_session_target_from_current(
    globals: &Globals,
    paths: &ResolvePaths,
    env: &impl config::Env,
    target: config::CurrentTargetConfig,
) -> anyhow::Result<EnvironmentSessionTarget> {
    if is_unselected_target(&target) {
        return Err(no_environment_selected());
    }
    match target.kind.as_str() {
        #[cfg(unix)]
        "host" => {
            let environment = host_environment(&target.target_ref)?
                .context("selected host environment no longer exists")?;
            Ok(EnvironmentSessionTarget::Host {
                target,
                environment,
            })
        }
        "local" => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let environment = native_environment(&target.target_ref)
                .await?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "the selected local VM {} no longer exists: select another with `cw use ENV`, or name one with `--in ENV`",
                        target.name
                    )
                })?;
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            return Ok(native_session_target(environment));
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            anyhow::bail!("native local environments currently require Linux or macOS")
        }
        "env" => {
            let platform = resolve_platform(globals, paths, env)?;
            super::servers::ensure_current_cloud_target_matches_server(
                &paths.mesh_data_dir,
                &paths.platform_config_dir,
                &target.target_ref,
                &platform.server_url,
            )?;
            let client = codewire_client(&platform)?;
            let environment_id = target.target_ref.clone();
            if let Some(org_id) = direct_org_id(&platform, globals.org.as_deref())
                && let Ok(environment) = EnvironmentClient::from_client(client.clone())
                    .get_environment(&org_id, &environment_id)
                    .await
            {
                return Ok(EnvironmentSessionTarget::Platform {
                    target,
                    org_id,
                    environment_id,
                    host: environment.host.as_ref().map(|host| host.name.clone()),
                    hibernated: environment.hibernated(),
                    setup: Some(setup::SetupSnapshot::from_presentation(&environment)),
                    client: Box::new(client),
                });
            }
            let orgs = OrganizationClient::from_client(&platform, client.clone())
                .list_orgs()
                .await?;
            let org_id = resolve_org_id(&platform, &orgs, globals.org.as_deref())?;
            let (host, hibernated) =
                place::environment_host_and_hibernated(&client, &org_id, &environment_id).await;
            Ok(EnvironmentSessionTarget::Platform {
                target,
                org_id,
                environment_id,
                host,
                hibernated,
                setup: None,
                client: Box::new(client),
            })
        }
        _ => Err(no_environment_selected()),
    }
}

async fn resolve_sandbox_api_session_target(
    platform: &config::ResolvedPlatformConfig,
    socket: &std::path::Path,
    environment: Option<&str>,
) -> anyhow::Result<EnvironmentSessionTarget> {
    let self_ctx = crate::sandbox_api_client::fetch_sandbox_self_context(socket).await?;
    let requested = match environment.and_then(trimmed_str) {
        None | Some("self") => self_ctx.environment_id.as_str(),
        Some(other) => other,
    };
    let client = codewire_client(platform)?;
    let env_record = EnvironmentClient::from_client(client.clone())
        .get_environment(&self_ctx.org_id, requested)
        .await?;
    let name = env_record
        .name
        .as_deref()
        .and_then(trimmed_str)
        .unwrap_or(&env_record.id)
        .to_owned();
    Ok(EnvironmentSessionTarget::Platform {
        target: config::CurrentTargetConfig {
            kind: "env".to_owned(),
            target_ref: env_record.id.clone(),
            name,
        },
        org_id: self_ctx.org_id,
        environment_id: env_record.id.clone(),
        host: env_record.host.as_ref().map(|host| host.name.clone()),
        hibernated: env_record.hibernated(),
        setup: Some(setup::SetupSnapshot::from_presentation(&env_record)),
        client: Box::new(client),
    })
}

/// The repair for a session command with no environment named or selected.
pub(super) fn no_environment_selected() -> anyhow::Error {
    anyhow::anyhow!(
        "no environment selected: select one with `cw use ENV`, or name it with `--in ENV`"
    )
}

/// Every accessible environment within `globals.placement`, sorted, with whether
/// it is running. `--cloud` never queries local VMs or host environments.
pub(super) async fn attachment_environment_targets(
    globals: &Globals,
    paths: &ResolvePaths,
    env: &impl config::Env,
) -> anyhow::Result<Vec<(config::CurrentTargetConfig, bool)>> {
    let mut targets = Vec::new();
    if globals.placement != Some(EnvironmentPlacement::Platform) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        targets.extend(native_environments().await?.into_iter().map(|environment| {
            let running = environment.state
                == codewire_local_vmm::control::v1::EnvironmentState::Running as i32;
            let target = config::CurrentTargetConfig {
                kind: "local".to_string(),
                target_ref: environment.name.clone(),
                name: environment.name,
            };
            (target, running)
        }));
        #[cfg(unix)]
        targets.extend(
            host_environments()?
                .into_iter()
                .map(|e| (e.current_target(), e.state == "running")),
        );
    }

    if globals.placement != Some(EnvironmentPlacement::Local) {
        match resolve_platform(globals, paths, env) {
            Ok(platform) => {
                let shared_client = codewire_client(&platform)?;
                let orgs = OrganizationClient::from_client(&platform, shared_client.clone())
                    .list_orgs()
                    .await?;
                let org_id = current_org_id(&platform, &orgs)?;
                let environments = shared_client
                    .list_environments(codewire_client::ListEnvironmentsRequest {
                        org_id,
                        ..Default::default()
                    })
                    .await
                    .map_err(display_client_error)?
                    .environments;
                targets.extend(environments.into_iter().map(|environment| {
                    let running = environment.state.as_known()
                        == Some(codewire_client::EnvironmentState::Running);
                    let target = config::CurrentTargetConfig {
                        kind: "env".to_string(),
                        target_ref: environment.id.clone(),
                        name: trimmed_str(&environment.name)
                            .unwrap_or(&environment.id)
                            .to_string(),
                    };
                    (target, running)
                }));
            }
            Err(error) if targets.is_empty() => return Err(error),
            Err(_) => {}
        }
    }

    targets.sort_by(|(left, _), (right, _)| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.target_ref.cmp(&right.target_ref))
    });
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::selection::{EnvironmentSelection, SelectionLocation};

    fn scratch_paths() -> (tempfile::TempDir, ResolvePaths) {
        let dir = tempfile::tempdir().unwrap();
        let mesh_data_dir = dir.path().join("mesh");
        let platform_config_dir = dir.path().join("platform");
        std::fs::create_dir_all(&mesh_data_dir).unwrap();
        std::fs::create_dir_all(&platform_config_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&mesh_data_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let paths = ResolvePaths {
            mesh_data_dir,
            platform_config_dir,
        };
        (dir, paths)
    }

    fn cloud_globals() -> Globals {
        Globals {
            server: None,
            placement: Some(EnvironmentPlacement::Platform),
            org: None,
        }
    }

    fn local_globals() -> Globals {
        Globals {
            server: None,
            placement: Some(EnvironmentPlacement::Local),
            org: None,
        }
    }

    #[tokio::test]
    async fn cloud_session_target_without_name_never_touches_dev_store() {
        let (_dir, paths) = scratch_paths();
        let env = config::MapEnv::default();

        // 1. Nothing selected: returns `no environment selected` without
        // calling `dev_store::state_root` (which would fail on a dev build).
        let error = resolve_environment_session_target_with(&cloud_globals(), &paths, &env, None)
            .await
            .err()
            .expect("expected unselected error")
            .to_string();
        assert!(error.contains("no environment selected"), "{error}");
        assert!(!error.contains("development build"), "{error}");
        assert!(!error.contains("native-v1"), "{error}");

        // 2. Local VM selected: refuses placement mismatch directly without
        // touching `dev_store::state_root`.
        config::selection::save(
            &paths.mesh_data_dir,
            &EnvironmentSelection {
                location: SelectionLocation::Local,
                id: "11111111-1111-1111-1111-111111111111".into(),
                name: "dev-vm".into(),
                organization_id: None,
                server_url: None,
            },
        )
        .unwrap();
        let error = resolve_environment_session_target_with(&cloud_globals(), &paths, &env, None)
            .await
            .err()
            .expect("expected placement mismatch error")
            .to_string();
        assert!(
            error.contains("the selected environment dev-vm is not a cloud environment"),
            "{error}"
        );
        assert!(!error.contains("development build"), "{error}");
        assert!(!error.contains("native-v1"), "{error}");

        // 3. Host environment selected: refuses placement mismatch directly.
        config::selection::save(
            &paths.mesh_data_dir,
            &EnvironmentSelection {
                location: SelectionLocation::Host,
                id: "host-1".into(),
                name: "workstation".into(),
                organization_id: None,
                server_url: None,
            },
        )
        .unwrap();
        let error = resolve_environment_session_target_with(&cloud_globals(), &paths, &env, None)
            .await
            .err()
            .expect("expected host placement mismatch error")
            .to_string();
        assert!(
            error.contains("the selected environment workstation is not a cloud environment"),
            "{error}"
        );
        assert!(!error.contains("development build"), "{error}");

        // 4. Cloud environment selected: proceeds to cloud config resolution
        // (fails as signed out here), never touching `dev_store::state_root`.
        config::selection::save(
            &paths.mesh_data_dir,
            &EnvironmentSelection {
                location: SelectionLocation::Cloud,
                id: "env-cloud-1".into(),
                name: "prod".into(),
                organization_id: Some("org-1".into()),
                server_url: None,
            },
        )
        .unwrap();
        let error = resolve_environment_session_target_with(&cloud_globals(), &paths, &env, None)
            .await
            .err()
            .expect("expected signed-out platform error")
            .to_string();
        assert!(!error.contains("development build"), "{error}");
        assert!(!error.contains("native-v1"), "{error}");
    }

    #[tokio::test]
    async fn cloud_session_target_with_name_never_touches_dev_store() {
        let (_dir, paths) = scratch_paths();
        let env = config::MapEnv::default();
        let error = resolve_environment_session_target_with(
            &cloud_globals(),
            &paths,
            &env,
            Some("my-cloud-env"),
        )
        .await
        .err()
        .expect("expected signed-out platform error")
        .to_string();
        assert!(!error.contains("development build"), "{error}");
        assert!(!error.contains("native-v1"), "{error}");
    }

    #[tokio::test]
    async fn cloud_attachment_targets_never_touches_dev_store() {
        let (_dir, paths) = scratch_paths();
        let env = config::MapEnv::default();
        let error = attachment_environment_targets(&cloud_globals(), &paths, &env)
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains("development build"), "{error}");
        assert!(!error.contains("native-v1"), "{error}");
    }

    #[tokio::test]
    async fn cloud_lifecycle_and_named_lookups_never_touch_dev_store() {
        let (_dir, paths) = scratch_paths();
        let env = config::MapEnv::default();
        let globals = cloud_globals();

        let error = resolve_named_execution_target(
            &globals,
            &paths,
            &env,
            "missing-cloud-env",
            Some(EnvironmentPlacement::Platform),
        )
        .await
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(!text.contains("development build"), "{text}");
        assert!(!text.contains("native-v1"), "{text}");

        for command in [
            "info", "start", "stop", "rm", "resize", "update", "cp", "export", "retry", "audit",
        ] {
            let error = environment::resolve_unified_environment_target_with(
                &globals,
                &paths,
                &env,
                Some(EnvironmentPlacement::Platform),
                "missing-cloud-env",
                command,
            )
            .await
            .unwrap_err();
            let text = format!("{error:#}");
            assert!(!text.contains("development build"), "{command}: {text}");
            assert!(!text.contains("native-v1"), "{command}: {text}");
        }
    }

    #[tokio::test]
    async fn local_and_unplaced_unselected_targets_return_no_environment_selected() {
        let (_dir, paths) = scratch_paths();
        let env = config::MapEnv::default();
        for globals in [
            local_globals(),
            Globals {
                server: None,
                placement: None,
                org: None,
            },
        ] {
            let error = resolve_environment_session_target_with(&globals, &paths, &env, None)
                .await
                .err()
                .expect("expected unselected error")
                .to_string();
            assert!(error.contains("no environment selected"), "{error}");
            assert!(!error.contains("development build"), "{error}");
        }

        // Local placement with a selected cloud environment reports the mismatch.
        config::selection::save(
            &paths.mesh_data_dir,
            &EnvironmentSelection {
                location: SelectionLocation::Cloud,
                id: "env-cloud-1".into(),
                name: "prod".into(),
                organization_id: Some("org-1".into()),
                server_url: None,
            },
        )
        .unwrap();
        let error = resolve_environment_session_target_with(&local_globals(), &paths, &env, None)
            .await
            .err()
            .expect("expected local placement mismatch error")
            .to_string();
        assert!(
            error.contains("the selected environment prod is a cloud environment"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sandbox_api_socket_defaults_session_target_to_self_and_refuses_non_self() {
        use axum::routing::get;
        use codewire_proto::codewire::v1 as proto;
        use connectrpc::{ConnectError, ConnectRpcService, RequestContext, handler_fn};
        use tokio::net::UnixListener;

        let (_dir, paths) = scratch_paths();
        let sock_dir = tempfile::tempdir().unwrap();
        let sock_path = sock_dir.path().join("cw-api.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let self_env_id = "00000000-0000-4000-8000-0000000000aa";
        let self_org_id = "org-sandbox-1";
        let connect_router = connectrpc::Router::new().route(
            "codewire.v1.EnvironmentService",
            "GetEnvironment",
            handler_fn(
                move |_ctx: RequestContext, req: proto::GetEnvironmentRequest| async move {
                    if req.environment_id == self_env_id
                        || req.environment_id == "self"
                        || req.environment_id == "my-sandbox"
                    {
                        connectrpc::Response::ok(proto::GetEnvironmentResponse {
                            environment: Some(proto::Environment {
                                id: self_env_id.to_owned(),
                                org_id: self_org_id.to_owned(),
                                name: "my-sandbox".to_owned(),
                                state: proto::EnvironmentState::Running.into(),
                                ..Default::default()
                            })
                            .into(),
                            ..Default::default()
                        })
                    } else {
                        Err(ConnectError::permission_denied(
                            "a sandbox token can only inspect its own sandbox",
                        ))
                    }
                },
            ),
        );
        let app = axum::Router::new()
            .route(
                "/_codewire/sandbox/self",
                get(move || async move {
                    axum::Json(serde_json::json!({
                        "environment_id": self_env_id,
                        "org_id": self_org_id,
                        "server_url": "https://codewire.example",
                        "capabilities": ["self-read"],
                    }))
                }),
            )
            .route_service(
                "/codewire.v1.EnvironmentService/GetEnvironment",
                ConnectRpcService::new(connect_router),
            );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let env =
            config::MapEnv::new([("CODEWIRE_SANDBOX_API_SOCKET", sock_path.to_str().unwrap())]);
        let globals = Globals {
            server: None,
            placement: None,
            org: None,
        };

        // Omitted ENV defaults to self.
        let target = resolve_environment_session_target_with(&globals, &paths, &env, None)
            .await
            .expect("omitted ENV should resolve to self");
        match target {
            EnvironmentSessionTarget::Platform {
                org_id,
                environment_id,
                target,
                ..
            } => {
                assert_eq!(org_id, self_org_id);
                assert_eq!(environment_id, self_env_id);
                assert_eq!(target.name, "my-sandbox");
            }
            _ => panic!("expected Platform target for sandbox API socket"),
        }

        // Explicit "self" and self name resolve to self.
        for alias in ["self", "my-sandbox", self_env_id] {
            let target =
                resolve_environment_session_target_with(&globals, &paths, &env, Some(alias))
                    .await
                    .unwrap_or_else(|err| panic!("expected {alias} to resolve to self: {err:#}"));
            assert_eq!(target.current_target().target_ref, self_env_id);
        }

        // Sibling environment is refused without calling ListEnvironments.
        let err = resolve_environment_session_target_with(
            &globals,
            &paths,
            &env,
            Some("00000000-0000-4000-8000-0000000000bb"),
        )
        .await
        .err()
        .expect("sibling env must be refused");
        assert!(
            format!("{err:#}").contains("can only inspect its own sandbox"),
            "unexpected error: {err:#}"
        );

        // Explicit --local ignores the sandbox API socket.
        let local_err =
            resolve_environment_session_target_with(&local_globals(), &paths, &env, None)
                .await
                .err()
                .expect("--local should not use sandbox API socket");
        assert!(
            format!("{local_err:#}").contains("no environment selected"),
            "unexpected --local error: {local_err:#}"
        );

        server.abort();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn selected_local_target_skips_unrelated_cloud_names() {
        let local = config::CurrentTargetConfig {
            kind: "local".into(),
            target_ref: "dev-vm".into(),
            name: "dev-vm".into(),
        };
        assert!(selected_local_target_may_match(&local, "dev-vm"));
        assert!(
            !selected_local_target_may_match(&local, "testcw2"),
            "unrelated cloud name must not start or dial the local VM supervisor"
        );
        assert!(selected_local_target_may_match(
            &local,
            "11111111-1111-4111-8111-111111111111"
        ));

        let cloud = config::CurrentTargetConfig {
            kind: "env".into(),
            target_ref: "testcw2".into(),
            name: "testcw2".into(),
        };
        assert!(!selected_local_target_may_match(&cloud, "testcw2"));
    }
}
