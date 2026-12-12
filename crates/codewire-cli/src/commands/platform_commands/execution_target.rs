use codewire_client::CodewireClient;

use super::*;

/// A name that is no local VM, with no cloud to look in: say that, not only
/// why the cloud is unavailable.
pub(super) fn unknown_environment_without_cloud(
    target_ref: &str,
    error: anyhow::Error,
) -> anyhow::Error {
    let cloud = match error.downcast_ref::<config::ConfigError>() {
        Some(config::ConfigError::NoPlatformServer { .. }) => {
            format!("no Codewire server is set up for cloud environments (`{NOT_SIGNED_IN_NEXT}`)")
        }
        Some(config::ConfigError::NoPlatformToken { .. }) => {
            format!("you are {NOT_SIGNED_IN} for cloud environments (`{NOT_SIGNED_IN_NEXT}`)")
        }
        _ => return error,
    };
    let local = if cfg!(any(target_os = "linux", target_os = "macos")) {
        "no local VM has that name (`cw --local ls` shows yours)"
    } else {
        "local VMs are not available on this platform"
    };
    anyhow::anyhow!("no environment named {target_ref:?}: {local}, and {cloud}")
}

pub(crate) enum ResolvedExecutionTarget {
    Current(config::CurrentTargetConfig),
    Cloud {
        target: config::CurrentTargetConfig,
        org_id: String,
        environment: Box<Environment>,
        client: Box<CodewireClient>,
    },
}

impl std::fmt::Debug for ResolvedExecutionTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Current(target) => f.debug_tuple("Current").field(target).finish(),
            Self::Cloud {
                target,
                org_id,
                environment,
                ..
            } => f
                .debug_struct("Cloud")
                .field("target", target)
                .field("org_id", org_id)
                .field("environment_id", &environment.id)
                .finish_non_exhaustive(),
        }
    }
}

pub(crate) async fn resolve_named_execution_target(
    globals: &Globals,
    paths: &ResolvePaths,
    env: &impl config::Env,
    target_ref: &str,
    placement: Option<EnvironmentPlacement>,
) -> anyhow::Result<ResolvedExecutionTarget> {
    let target_ref = trimmed_required(target_ref, "target")?;
    #[cfg(unix)]
    if let Some(host) = resolve_host_reference(globals, target_ref, placement).await? {
        return Ok(ResolvedExecutionTarget::Current(host.current_target()));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let local = match placement {
        Some(EnvironmentPlacement::Platform) => LocalAnswer::Absent,
        Some(EnvironmentPlacement::Local) => match native_environment(target_ref).await? {
            Some(environment) => {
                return Ok(ResolvedExecutionTarget::Current(local_execution_target(
                    &environment.name,
                )));
            }
            None => {
                return Err(super::super::lifecycle_output::no_local_environment(
                    target_ref,
                ));
            }
        },
        // Without a placement a local supervisor that cannot be asked never
        // blocks the cloud (#3560).
        None => LocalAnswer::ask(target_ref).await,
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if placement == Some(EnvironmentPlacement::Local) {
        return Err(super::super::lifecycle_output::no_local_environment(
            target_ref,
        ));
    }

    let platform = match resolve_platform(globals, paths, env) {
        Ok(platform) => platform,
        Err(error) if placement.is_none() => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            match local {
                LocalAnswer::Found(environment) => {
                    return Ok(ResolvedExecutionTarget::Current(local_execution_target(
                        &environment.name,
                    )));
                }
                // Neither side could answer: the local failure is the one
                // that applies, since the cloud is not set up here.
                LocalAnswer::Unavailable(local) => return Err(local),
                LocalAnswer::Absent => {}
            }
            return Err(unknown_environment_without_cloud(target_ref, error));
        }
        Err(error) => return Err(error),
    };
    let client = codewire_client(&platform)?;
    let organization_client = OrganizationClient::from_client(&platform, client.clone());
    let environment_client = EnvironmentClient::from_client(client.clone());

    // Skip `list_orgs` when the selected org is already a concrete org ID;
    // any error falls back to `list_orgs` so stale-org diagnostics are unchanged.
    if let Some(org_id) = direct_org_id(&platform, globals.org.as_deref()) {
        if placement == Some(EnvironmentPlacement::Platform)
            && uuid::Uuid::parse_str(target_ref).is_ok()
            && let Ok(environment) = environment_client
                .get_environment(&org_id, target_ref)
                .await
        {
            return Ok(ResolvedExecutionTarget::Cloud {
                target: current_target_from_environment(&environment),
                org_id,
                environment: Box::new(environment),
                client: Box::new(client),
            });
        }
        if let Ok(environments) = environment_client.list_environments(&org_id, false).await {
            let platform_match = find_environment_match(&environments, target_ref)?;
            return finish_named_execution_target(
                target_ref,
                placement,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                local,
                org_id,
                environments,
                platform_match,
                client,
            );
        }
    }

    let orgs = organization_client.list_orgs().await.context("list orgs")?;
    let org_id = resolve_org_id(&platform, &orgs, globals.org.as_deref())?;

    if placement == Some(EnvironmentPlacement::Platform)
        && uuid::Uuid::parse_str(target_ref).is_ok()
        && let Ok(environment) = environment_client
            .get_environment(&org_id, target_ref)
            .await
    {
        return Ok(ResolvedExecutionTarget::Cloud {
            target: current_target_from_environment(&environment),
            org_id,
            environment: Box::new(environment),
            client: Box::new(client),
        });
    }

    let environments = environment_client
        .list_environments(&org_id, false)
        .await
        .context("list environments")?;
    let platform_match = find_environment_match(&environments, target_ref)?;
    finish_named_execution_target(
        target_ref,
        placement,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        local,
        org_id,
        environments,
        platform_match,
        client,
    )
}

fn finish_named_execution_target(
    target_ref: &str,
    placement: Option<EnvironmentPlacement>,
    #[cfg(any(target_os = "linux", target_os = "macos"))] local: LocalAnswer<
        codewire_local_vmm::control::v1::Environment,
    >,
    org_id: String,
    environments: Vec<Environment>,
    platform_match: Option<(String, EnvironmentMatchKind)>,
    client: CodewireClient,
) -> anyhow::Result<ResolvedExecutionTarget> {
    let take_environment = |id: &str| {
        environments
            .into_iter()
            .find(|environment| environment.id == id)
            .ok_or_else(|| anyhow::anyhow!("environment {target_ref:?} not found"))
    };

    if placement == Some(EnvironmentPlacement::Platform) {
        let Some((environment_id, _)) = platform_match else {
            return Err(super::super::lifecycle_output::no_cloud_environment(
                target_ref,
            ));
        };
        let environment = take_environment(&environment_id)?;
        return Ok(ResolvedExecutionTarget::Cloud {
            target: current_target_from_environment(&environment),
            org_id,
            environment: Box::new(environment),
            client: Box::new(client),
        });
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    match choose_placement(target_ref, local, platform_match, || {
        anyhow::anyhow!(
            "environment {target_ref:?} exists in both placements; use `cw use --local {target_ref}` or `cw use --cloud {target_ref}`"
        )
    })? {
        PlacementChoice::Local(environment) => Ok(ResolvedExecutionTarget::Current(
            local_execution_target(&environment.name),
        )),
        PlacementChoice::Cloud {
            id,
            local_unavailable,
        } => {
            if let Some(local) = &local_unavailable {
                report_cloud_answered(target_ref, local);
            }
            let environment = take_environment(&id)?;
            Ok(ResolvedExecutionTarget::Cloud {
                target: current_target_from_environment(&environment),
                org_id,
                environment: Box::new(environment),
                client: Box::new(client),
            })
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    match platform_match {
        Some((environment_id, _)) => {
            let environment = take_environment(&environment_id)?;
            Ok(ResolvedExecutionTarget::Cloud {
                target: current_target_from_environment(&environment),
                org_id,
                environment: Box::new(environment),
                client: Box::new(client),
            })
        }
        None => anyhow::bail!("environment {target_ref:?} not found"),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_execution_target(name: &str) -> config::CurrentTargetConfig {
    config::CurrentTargetConfig {
        kind: "local".to_string(),
        target_ref: name.to_owned(),
        name: name.to_owned(),
    }
}

fn current_target_from_environment(environment: &Environment) -> config::CurrentTargetConfig {
    config::CurrentTargetConfig {
        kind: "env".to_string(),
        target_ref: environment.id.clone(),
        name: environment_display_name(environment).to_string(),
    }
}
