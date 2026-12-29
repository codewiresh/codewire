//! The entry of `cw cp`. A missing or refused remote path fails in the same
//! words in both placements (docs/dev/CLI-PARITY.md, W4).

use super::*;
use codewire_client::ErrorCode;

pub(super) struct ResolvedPlatformMatch {
    pub(super) org_id: String,
    pub(super) client: codewire_client::CodewireClient,
    pub(super) platform_match: Option<(String, EnvironmentMatchKind)>,
}

/// Resolves the org and environment match on the platform using a single
/// shared `CodewireClient`, skipping `list_orgs` when a concrete org ID is
/// already configured (falling back to `list_orgs` on error so stale-org
/// diagnostics stay unchanged).
pub(super) async fn resolve_platform_match(
    globals: &Globals,
    platform: &config::ResolvedPlatformConfig,
    placement: Option<EnvironmentPlacement>,
    target_ref: &str,
    command: &str,
) -> anyhow::Result<ResolvedPlatformMatch> {
    let client = codewire_client(platform)?;
    let environment_client = EnvironmentClient::from_client(client.clone());

    if let Some(org_id) = direct_org_id(platform, globals.org.as_deref()) {
        if placement == Some(EnvironmentPlacement::Platform)
            && uuid::Uuid::parse_str(target_ref).is_ok()
            && let Ok(environment) = environment_client
                .get_environment(&org_id, target_ref)
                .await
        {
            return Ok(ResolvedPlatformMatch {
                org_id,
                client,
                platform_match: Some((environment.id, EnvironmentMatchKind::ExactId)),
            });
        }
        if let Ok(environments) = environment_client.list_environments(&org_id, false).await {
            let platform_match = resolve_platform_match_from_list(
                &environment_client,
                &org_id,
                &environments,
                target_ref,
                command,
            )
            .await?;
            return Ok(ResolvedPlatformMatch {
                org_id,
                client,
                platform_match,
            });
        }
    }

    let organization_client = OrganizationClient::from_client(platform, client.clone());
    let orgs = organization_client.list_orgs().await.context("list orgs")?;
    let org_id = current_org_id(platform, &orgs)?;
    let environments = environment_client
        .list_environments(&org_id, false)
        .await
        .context("list environments")?;
    let platform_match = resolve_platform_match_from_list(
        &environment_client,
        &org_id,
        &environments,
        target_ref,
        command,
    )
    .await?;
    Ok(ResolvedPlatformMatch {
        org_id,
        client,
        platform_match,
    })
}

async fn resolve_platform_match_from_list(
    environment_client: &EnvironmentClient,
    org_id: &str,
    environments: &[Environment],
    target_ref: &str,
    command: &str,
) -> anyhow::Result<Option<(String, EnvironmentMatchKind)>> {
    let mut platform_match = find_environment_match(environments, target_ref)?;
    // `cw ls` shows a create the platform ended, so the two commands that can
    // answer for one find it too. A live environment of the same name wins.
    if platform_match.is_none() && matches!(command, "info" | "rm") {
        let failed: Vec<Environment> = environment_client
            .list_environments_and_failed_creates(org_id, false)
            .await
            .context("list environments")?
            .into_iter()
            .filter(Environment::failed_create)
            .collect();
        platform_match = find_environment_match(&failed, target_ref)?;
    }
    // Owners and admins read a deleted Sandbox's audit log by ID (SPEC.md
    // "Sandbox audit log"). When no live Sandbox matched, pass an ID-shaped
    // reference to orchestration so `AuditService` resolves it under its own
    // authorization rules.
    if platform_match.is_none()
        && matches!(command, "audit" | "policy log")
        && super::audit::looks_like_deleted_environment_id(target_ref)
    {
        platform_match = Some((target_ref.to_owned(), EnvironmentMatchKind::ExactId));
    }
    Ok(platform_match)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct CachedCpTarget {
    config_dir: std::path::PathBuf,
    server_url: String,
    name: String,
}

enum ResolvedCpTarget {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    NativeLocal(String),
    Platform {
        environment_id: String,
        org_id: Option<String>,
        client: Option<Box<codewire_client::CodewireClient>>,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        cached: Option<CachedCpTarget>,
    },
}

pub(super) async fn handle_unified_environment_cp(
    globals: &Globals,
    placement: Option<EnvironmentPlacement>,
    args: EnvCpArgs,
) -> anyhow::Result<()> {
    let (src_remote, dst_remote) = env_cp_remote_paths(&args.src, &args.dst)?;
    if let (Some((src_env, src_path)), Some((dst_env, dst_path))) = (src_remote, dst_remote) {
        return handle_direct_sandbox_cp(
            globals,
            placement,
            src_env,
            src_path,
            dst_env,
            dst_path,
            args.recursive,
        )
        .await;
    }
    let (direction, environment, path) = match (src_remote, dst_remote) {
        (Some((environment, path)), None) => ("download", environment.to_owned(), path.to_owned()),
        (None, Some((environment, path))) => ("upload", environment.to_owned(), path.to_owned()),
        (Some(_), Some(_)) | (None, None) => {
            unreachable!("validated single-remote copy direction")
        }
    };
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let target =
        resolve_cp_target_with(globals, &paths, &env, placement, &environment, true).await?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let cached_retry = match &target {
        ResolvedCpTarget::Platform {
            environment_id,
            cached: Some(cached),
            ..
        } => Some((
            environment_id.clone(),
            cached.config_dir.clone(),
            cached.server_url.clone(),
            cached.name.clone(),
        )),
        _ => None,
    };
    let result = copy(globals, target, args.clone()).await;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Err(error) = result {
        if let Some((stale_id, config_dir, server_url, cached_name)) = cached_retry
            && matches!(
                rpc_code(&error),
                Some(ErrorCode::NotFound | ErrorCode::FailedPrecondition)
            )
        {
            crate::commands::sessions::exec::name_cache::remove(
                &config_dir,
                &server_url,
                globals.org.as_deref(),
                &cached_name,
            );
            if let Ok(fresh) =
                resolve_cp_target_with(globals, &paths, &env, placement, &environment, false).await
                && matches!(
                    &fresh,
                    ResolvedCpTarget::Platform { environment_id, .. } if environment_id != &stale_id
                )
            {
                return copy(globals, fresh, args).await.map_err(|retry_err| {
                    transfer_failed(retry_err, direction, &environment, &path)
                });
            }
        }
        return Err(transfer_failed(error, direction, &environment, &path));
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    result.map_err(|error| transfer_failed(error, direction, &environment, &path))?;
    Ok(())
}

async fn resolve_cp_target_with(
    globals: &Globals,
    paths: &ResolvePaths,
    env: &impl config::Env,
    placement: Option<EnvironmentPlacement>,
    target_ref: &str,
    use_cache: bool,
) -> anyhow::Result<ResolvedCpTarget> {
    let target_ref = trimmed_required(target_ref, "environment")?;
    #[cfg(unix)]
    if resolve_host_reference(globals, target_ref, placement)
        .await?
        .is_some()
    {
        anyhow::bail!("trusted host environments don't support `cw cp`");
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let native = match placement {
        Some(EnvironmentPlacement::Platform) => LocalAnswer::Absent,
        Some(EnvironmentPlacement::Local) => match native_environment(target_ref).await? {
            Some(environment) => return Ok(ResolvedCpTarget::NativeLocal(environment.name)),
            None => return Err(lifecycle_output::no_local_environment(target_ref)),
        },
        None => LocalAnswer::ask(target_ref).await,
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if placement == Some(EnvironmentPlacement::Local) {
        anyhow::bail!("local environments need Linux or macOS");
    }

    let platform = match resolve_platform(globals, paths, env) {
        Ok(platform) => platform,
        Err(error) if placement.is_none() => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            match native {
                LocalAnswer::Found(environment) => {
                    return Ok(ResolvedCpTarget::NativeLocal(environment.name));
                }
                LocalAnswer::Unavailable(local) => return Err(local),
                LocalAnswer::Absent => {}
            }
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    if platform.sandbox_api_socket.is_some() {
        return Ok(ResolvedCpTarget::Platform {
            environment_id: target_ref.to_owned(),
            org_id: None,
            client: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            cached: None,
        });
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let config_dir = platform
        .config_dir
        .clone()
        .unwrap_or_else(|| paths.platform_config_dir.clone());
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let no_local_conflict =
        placement == Some(EnvironmentPlacement::Platform) || matches!(native, LocalAnswer::Absent);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let no_local_conflict = true;

    if use_cache && no_local_conflict {
        if uuid::Uuid::parse_str(target_ref).is_ok()
            && let Some(org_id) = direct_org_id(&platform, globals.org.as_deref())
        {
            return Ok(ResolvedCpTarget::Platform {
                environment_id: target_ref.to_owned(),
                org_id: Some(org_id),
                client: Some(Box::new(codewire_client(&platform)?)),
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                cached: None,
            });
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if uuid::Uuid::parse_str(target_ref).is_err()
            && let Some((org_id, environment_id)) =
                crate::commands::sessions::exec::name_cache::lookup(
                    &config_dir,
                    &platform.server_url,
                    globals.org.as_deref(),
                    target_ref,
                )
        {
            return Ok(ResolvedCpTarget::Platform {
                environment_id,
                org_id: Some(org_id),
                client: Some(Box::new(codewire_client(&platform)?)),
                cached: Some(CachedCpTarget {
                    config_dir,
                    server_url: platform.server_url.clone(),
                    name: target_ref.to_owned(),
                }),
            });
        }
    }

    let resolved = resolve_platform_match(globals, &platform, placement, target_ref, "cp").await?;

    if placement == Some(EnvironmentPlacement::Platform) {
        let Some((id, _)) = resolved.platform_match else {
            return Err(super::lifecycle_output::no_cloud_environment(target_ref));
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if uuid::Uuid::parse_str(target_ref).is_err() {
            crate::commands::sessions::exec::name_cache::store(
                &config_dir,
                &platform.server_url,
                globals.org.as_deref(),
                target_ref,
                &resolved.org_id,
                &id,
            );
        }
        return Ok(ResolvedCpTarget::Platform {
            environment_id: id,
            org_id: Some(resolved.org_id),
            client: Some(Box::new(resolved.client)),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            cached: None,
        });
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    match choose_placement(target_ref, native, resolved.platform_match, || {
        ambiguous_environment_placement_error("cp", target_ref)
    })? {
        PlacementChoice::Local(environment) => Ok(ResolvedCpTarget::NativeLocal(environment.name)),
        PlacementChoice::Cloud {
            id,
            local_unavailable,
        } => {
            if let Some(local) = &local_unavailable {
                report_cloud_answered(target_ref, local);
            }
            if uuid::Uuid::parse_str(target_ref).is_err() {
                crate::commands::sessions::exec::name_cache::store(
                    &config_dir,
                    &platform.server_url,
                    globals.org.as_deref(),
                    target_ref,
                    &resolved.org_id,
                    &id,
                );
            }
            Ok(ResolvedCpTarget::Platform {
                environment_id: id,
                org_id: Some(resolved.org_id),
                client: Some(Box::new(resolved.client)),
                cached: None,
            })
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    match resolved.platform_match {
        Some((id, _)) => Ok(ResolvedCpTarget::Platform {
            environment_id: id,
            org_id: Some(resolved.org_id),
            client: Some(Box::new(resolved.client)),
        }),
        None => Err(super::lifecycle_output::no_environment_anywhere(target_ref)),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_direct_sandbox_cp(
    globals: &Globals,
    placement: Option<EnvironmentPlacement>,
    src_env: &str,
    src_path: &str,
    dst_env: &str,
    dst_path: &str,
    recursive: bool,
) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let src_target =
        resolve_cp_target_with(globals, &paths, &env, placement, src_env, false).await?;
    let dst_target =
        resolve_cp_target_with(globals, &paths, &env, placement, dst_env, false).await?;

    match (src_target, dst_target) {
        (
            ResolvedCpTarget::Platform {
                environment_id: src_id,
                org_id: src_org,
                client: src_client,
                ..
            },
            ResolvedCpTarget::Platform {
                environment_id: dst_id,
                org_id: dst_org,
                client: dst_client,
                ..
            },
        ) => {
            let (org_id, client) = match (src_org, dst_org, src_client.or(dst_client)) {
                (Some(s), Some(d), Some(client)) if s == d => (s, *client),
                (Some(s), Some(d), _) if s != d => {
                    anyhow::bail!(
                        "copy: direct sandbox-to-sandbox transfer requires both sandboxes to be in the same organization"
                    );
                }
                _ => {
                    let platform = resolve_platform(globals, &paths, &env)?;
                    let client = codewire_client(&platform)?;
                    let org_id = match direct_org_id(&platform, globals.org.as_deref()) {
                        Some(org_id) => org_id,
                        None => {
                            let orgs = OrganizationClient::from_client(&platform, client.clone())
                                .list_orgs()
                                .await?;
                            current_org_id(&platform, &orgs)?
                        }
                    };
                    (org_id, client)
                }
            };
            let environment_client = EnvironmentClient::from_client(client);
            let result = copy_direct_cloud_resolved(
                &environment_client,
                &org_id,
                src_env,
                &src_id,
                src_path,
                dst_env,
                &dst_id,
                dst_path,
                recursive,
            )
            .await;
            match result {
                Err(error) => {
                    let error = transfer_failed(error, "copy", src_env, src_path);
                    Err(crate::commands::explain_not_running(globals, Some(src_env), error).await)
                }
                done => done,
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        (ResolvedCpTarget::NativeLocal(src_name), ResolvedCpTarget::NativeLocal(dst_name)) => {
            copy_direct_local(&src_name, src_path, &dst_name, dst_path, recursive)
                .await
                .map_err(|error| transfer_failed(error, "copy", src_env, src_path))
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        _ => anyhow::bail!(
            "copy: direct sandbox-to-sandbox transfer requires both environments to use the same placement (both cloud or both local)"
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn copy_direct_cloud_resolved(
    environment_client: &EnvironmentClient,
    org_id: &str,
    src_label: &str,
    src_env_id: &str,
    src_path: &str,
    dst_label: &str,
    dst_env_id: &str,
    dst_path: &str,
    recursive: bool,
) -> anyhow::Result<()> {
    let src_fs = CloudRemoteFs {
        environment_client,
        org_id,
        environment_id: src_env_id,
    };
    let dst_fs = CloudRemoteFs {
        environment_client,
        org_id,
        environment_id: dst_env_id,
    };
    let caps = transfer::direct::stderr_capabilities();
    let summary = transfer::direct::copy_direct(
        &src_fs,
        &dst_fs,
        src_label,
        src_path,
        dst_label,
        dst_path,
        recursive,
        |file_src, file_dst| async move {
            let responses = environment_client
                .copy_environment_file(org_id, src_env_id, &file_src, dst_env_id, &file_dst)
                .await
                .context("copy")?;
            let src_display = format!("{src_label}:{file_src}");
            let dst_display = format!("{dst_label}:{file_dst}");
            transfer::direct::consume_copy_stream(
                &src_display,
                &dst_display,
                responses,
                std::io::stderr(),
                &caps,
            )
            .await
        },
    )
    .await?;

    match summary {
        transfer::direct::DirectCopySummary::File(result) => {
            print!(
                "{}",
                transfer::direct::format_direct_copy_text(src_label, dst_label, &result)
            );
        }
        transfer::direct::DirectCopySummary::Directory {
            files,
            bytes,
            results,
        } => {
            print!(
                "{}",
                transfer::direct::format_direct_copy_dir_text(
                    src_label, src_path, dst_label, dst_path, files, bytes, &results,
                )
            );
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn copy_direct_local(
    src_name: &str,
    src_path: &str,
    dst_name: &str,
    dst_path: &str,
    recursive: bool,
) -> anyhow::Result<()> {
    let src_client = native_environment_data_client(src_name).await?;
    let dst_client = native_environment_data_client(dst_name).await?;
    let src_fs = LocalVmRemoteFs {
        client: &src_client,
    };
    let dst_fs = LocalVmRemoteFs {
        client: &dst_client,
    };
    let dst_env_id = dst_client.environment_id().to_owned();
    let caps = transfer::direct::stderr_capabilities();
    let summary = transfer::direct::copy_direct(
        &src_fs,
        &dst_fs,
        src_name,
        src_path,
        dst_name,
        dst_path,
        recursive,
        |file_src, file_dst| {
            let src_client = &src_client;
            let dst_env_id = dst_env_id.clone();
            async move {
                let responses = src_client
                    .copy_file_stream(file_src.clone(), dst_env_id, file_dst.clone())
                    .await
                    .context("copy")?;
                let src_display = format!("{src_name}:{file_src}");
                let dst_display = format!("{dst_name}:{file_dst}");
                transfer::direct::consume_copy_stream(
                    &src_display,
                    &dst_display,
                    responses,
                    std::io::stderr(),
                    &caps,
                )
                .await
            }
        },
    )
    .await?;

    match summary {
        transfer::direct::DirectCopySummary::File(result) => {
            print!(
                "{}",
                transfer::direct::format_direct_copy_text(src_name, dst_name, &result)
            );
        }
        transfer::direct::DirectCopySummary::Directory {
            files,
            bytes,
            results,
        } => {
            print!(
                "{}",
                transfer::direct::format_direct_copy_dir_text(
                    src_name, src_path, dst_name, dst_path, files, bytes, &results,
                )
            );
        }
    }
    Ok(())
}

pub(super) async fn copy_cloud_resolved(
    environment_client: &EnvironmentClient,
    org_id: &str,
    environment_id: &str,
    args: EnvCpArgs,
) -> anyhow::Result<()> {
    let (src_remote, dst_remote) = env_cp_remote_paths(&args.src, &args.dst)?;
    match (src_remote, dst_remote) {
        (Some(_), Some(_)) | (None, None) => unreachable!("validated copy direction"),
        (None, Some((dst_env, dst_path))) => {
            let remote = CloudRemoteFs {
                environment_client,
                org_id,
                environment_id,
            };
            let summary = transfer::directory::copy_upload(
                &remote,
                Path::new(&args.src),
                dst_env,
                dst_path,
                args.recursive,
            )
            .await?;
            match summary {
                transfer::directory::CopySummary::File { .. } => {
                    print!(
                        "{}",
                        format_env_cp_upload_text(&args.src, environment_id, dst_path)
                    );
                }
                transfer::directory::CopySummary::Directory { files, bytes } => {
                    print!(
                        "{}",
                        format_env_cp_upload_dir_text(
                            &args.src,
                            environment_id,
                            dst_path,
                            files,
                            bytes,
                        )
                    );
                }
            }
        }
        (Some((src_env, src_path)), None) => {
            let remote = CloudRemoteFs {
                environment_client,
                org_id,
                environment_id,
            };
            let summary = transfer::directory::copy_download(
                &remote,
                src_env,
                src_path,
                Path::new(&args.dst),
                args.recursive,
            )
            .await?;
            match summary {
                transfer::directory::CopySummary::File { bytes } => {
                    print!(
                        "{}",
                        format_env_cp_download_text(environment_id, src_path, &args.dst, bytes)
                    );
                }
                transfer::directory::CopySummary::Directory { files, bytes } => {
                    print!(
                        "{}",
                        format_env_cp_download_dir_text(
                            environment_id,
                            src_path,
                            &args.dst,
                            files,
                            bytes,
                        )
                    );
                }
            }
        }
    }
    Ok(())
}

pub(super) fn part_error_from_client(error: codewire_client::ClientError) -> transfer::PartError {
    if error.code() == ErrorCode::Unimplemented {
        return transfer::PartError::Unsupported;
    }
    if error.code() == ErrorCode::FailedPrecondition {
        if let Some(info) = error.error_info()
            && info.reason() == "UPLOAD_PART_OFFSET_MISMATCH"
        {
            let held = info
                .metadata()
                .get("held_bytes")
                .and_then(|value| value.parse::<u64>().ok());
            return transfer::PartError::OffsetMismatch { held };
        }
        if let Some(held) = parse_part_offset_mismatch_message(error.message()) {
            return transfer::PartError::OffsetMismatch { held: Some(held) };
        }
    }
    transfer::PartError::Failed(crate::environment_client::display_client_error(error))
}

fn parse_part_offset_mismatch_message(message: &str) -> Option<u64> {
    let rest = message.strip_prefix("the upload holds ")?;
    let digits = rest.split_once(" bytes")?.0;
    digits.parse::<u64>().ok()
}

/// `error` in the user's terms when the remote path is missing or refused:
/// the path as `ENV:PATH`, with no service code. Any other failure is left
/// as it came.
fn transfer_failed(
    error: anyhow::Error,
    direction: &str,
    environment: &str,
    path: &str,
) -> anyhow::Error {
    let remote = format!("{environment}:{path}");
    // A cloud answer keeps the id of the trace it named.
    let trace_id = crate::error_report::trace_id(&error);
    match rpc_code(&error) {
        Some(ErrorCode::NotFound) => {
            crate::reworded::reworded(format!("{direction}: there is no file {remote}"), trace_id)
        }
        Some(ErrorCode::InvalidArgument | ErrorCode::PermissionDenied) => {
            crate::reworded::reworded(
                format!("{direction}: cw can't copy {remote}: the path is invalid or not allowed"),
                trace_id,
            )
        }
        _ => error,
    }
}

/// The service code of the first service error in `error`'s chain, from
/// either placement.
pub(super) fn rpc_code(error: &anyhow::Error) -> Option<ErrorCode> {
    error.chain().find_map(|cause| {
        if let Some(error) = cause.downcast_ref::<codewire_client::ClientError>() {
            return Some(error.code());
        }
        if let Some(error) = cause.downcast_ref::<connectrpc::ConnectError>() {
            return Some(error.code);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(codewire_local_vmm::public_client::NativePublicClientError::Rpc(error)) =
            cause.downcast_ref::<codewire_local_vmm::public_client::NativePublicClientError>()
        {
            return Some(error.code);
        }
        None
    })
}

async fn copy(globals: &Globals, target: ResolvedCpTarget, args: EnvCpArgs) -> anyhow::Result<()> {
    let (src_remote, dst_remote) = env_cp_remote_paths(&args.src, &args.dst)?;
    let target_ref = src_remote
        .or(dst_remote)
        .map(|(environment, _)| environment)
        .expect("validated copy direction has one remote environment");
    match target {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        ResolvedCpTarget::NativeLocal(name) => {
            let client = native_environment_data_client(&name).await?;
            let remote = LocalVmRemoteFs { client: &client };
            match (src_remote, dst_remote) {
                (None, Some((_environment, remote_path))) => {
                    let summary = transfer::directory::copy_upload(
                        &remote,
                        Path::new(&args.src),
                        &name,
                        remote_path,
                        args.recursive,
                    )
                    .await?;
                    match summary {
                        transfer::directory::CopySummary::File { .. } => {
                            print!(
                                "{}",
                                format_env_cp_upload_text(&args.src, &name, remote_path)
                            );
                        }
                        transfer::directory::CopySummary::Directory { files, bytes } => {
                            print!(
                                "{}",
                                format_env_cp_upload_dir_text(
                                    &args.src,
                                    &name,
                                    remote_path,
                                    files,
                                    bytes,
                                )
                            );
                        }
                    }
                    Ok(())
                }
                (Some((_environment, remote_path)), None) => {
                    let summary = transfer::directory::copy_download(
                        &remote,
                        &name,
                        remote_path,
                        Path::new(&args.dst),
                        args.recursive,
                    )
                    .await?;
                    match summary {
                        transfer::directory::CopySummary::File { bytes } => {
                            print!(
                                "{}",
                                format_env_cp_download_text(&name, remote_path, &args.dst, bytes)
                            );
                        }
                        transfer::directory::CopySummary::Directory { files, bytes } => {
                            print!(
                                "{}",
                                format_env_cp_download_dir_text(
                                    &name,
                                    remote_path,
                                    &args.dst,
                                    files,
                                    bytes,
                                )
                            );
                        }
                    }
                    Ok(())
                }
                _ => unreachable!("validated copy direction"),
            }
        }
        ResolvedCpTarget::Platform {
            environment_id,
            org_id,
            client,
            ..
        } => {
            let named = target_ref.to_owned();
            let result = match (org_id, client) {
                (Some(org_id), Some(client)) => {
                    let environment_client = EnvironmentClient::from_client(*client);
                    copy_cloud_resolved(&environment_client, &org_id, &environment_id, args).await
                }
                _ => {
                    let env = OsEnv;
                    let paths = ResolvePaths::from_env(&env)?;
                    let platform = resolve_platform(globals, &paths, &env)?;
                    let client = codewire_client(&platform)?;
                    let environment_client = EnvironmentClient::from_client(client.clone());
                    let org_id = match direct_org_id(&platform, globals.org.as_deref()) {
                        Some(org_id) => org_id,
                        None => {
                            let orgs = OrganizationClient::from_client(&platform, client)
                                .list_orgs()
                                .await?;
                            current_org_id(&platform, &orgs)?
                        }
                    };
                    handle_env_cp_command(&environment_client, &org_id, args).await
                }
            };
            match result {
                Err(error) => {
                    Err(crate::commands::explain_not_running(globals, Some(&named), error).await)
                }
                done => done,
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct LocalVmRemoteFs<'a> {
    client: &'a codewire_local_vmm::public_client::NativePublicDataClient,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl transfer::directory::RemoteFs for LocalVmRemoteFs<'_> {
    async fn stat(&self, remote_path: &str) -> anyhow::Result<transfer::directory::RemoteStat> {
        match self.client.stat_file(remote_path).await {
            Ok(entry) => Ok(transfer::directory::RemoteStat::Found(entry)),
            Err(codewire_local_vmm::public_client::NativePublicClientError::Rpc(error))
                if error.code == ErrorCode::NotFound =>
            {
                Ok(transfer::directory::RemoteStat::NotFound(
                    anyhow::Error::new(
                        codewire_local_vmm::public_client::NativePublicClientError::Rpc(error),
                    ),
                ))
            }
            Err(codewire_local_vmm::public_client::NativePublicClientError::Rpc(error))
                if error.code == ErrorCode::Unimplemented =>
            {
                Ok(transfer::directory::RemoteStat::Unsupported)
            }
            Err(error) => Err(anyhow::Error::new(error)),
        }
    }

    async fn list(
        &self,
        remote_path: &str,
    ) -> anyhow::Result<Vec<codewire_proto::codewire::v1::FileEntry>> {
        self.client
            .list_files(remote_path)
            .await
            .map_err(anyhow::Error::new)
    }

    async fn mkdir(&self, remote_path: &str) -> anyhow::Result<()> {
        self.client
            .mkdir(remote_path, true)
            .await
            .map_err(anyhow::Error::new)
    }

    async fn upload_file(&self, local_path: &Path, remote_path: &str) -> anyhow::Result<u64> {
        let client = self.client;
        transfer::upload_from_file(local_path, |chunks| async move {
            let stored = client
                .upload_file_stream(remote_path, chunks)
                .await
                .context("upload")?;
            Ok(u64::try_from(stored.size).unwrap_or(0))
        })
        .await
    }

    async fn download_file(&self, remote_path: &str, local_path: &Path) -> anyhow::Result<u64> {
        let responses = self
            .client
            .download_file_stream(remote_path.to_owned())
            .await
            .context("download")?;
        transfer::download_to_file(local_path, responses)
            .await
            .context("download")
    }
}

#[cfg(test)]
#[path = "cp_tests.rs"]
mod tests;
