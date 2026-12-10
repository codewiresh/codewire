//! `cw create` in the cloud.

use super::*;
use crate::commands::lifecycle_output::Address;

/// `cw create` in the cloud.
/// It lists organizations only if it needs one before it asks (#3747).
pub(super) async fn handle_platform_env_create(
    globals: &Globals,
    paths: &ResolvePaths,
    mut args: EnvCreateArgs,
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
    let platform =
        &super::super::launch_setup::resolve_guided_platform(globals, paths, guided_flow).await?;
    // A network a cloud create can never use is refused before any request.
    refuse_requested_cloud_mesh(args.network.as_deref(), args.no_network)?;
    let environment_client = &EnvironmentClient::new(platform)?;
    let organization_client = &organization_client(platform)?;
    let org = CreateOrganization::new(platform, organization_client, globals.org.as_deref());
    if guided_flow {
        let located = globals.with_org(Some(org.for_setup(globals).await?.to_owned()));
        super::super::launch_setup::edit_cloud_create(&located, &mut args, &prepared.0).await?;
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
        require_cloud_network_membership(globals, paths, &env, &mesh).await?;
        request.network = Some(mesh.network_id);
    }
    request.network_policy = args.policy.clone().map(String::from);
    let (names, card_shown) = sources::prepare_create_sources(
        platform,
        environment_client,
        &org,
        &args,
        &mut request,
        provenance.card_label(),
        provenance.file_chose_sources,
    )
    .await?;
    // Only the guided create reviews, and it already knows its organization.
    if guided_flow {
        let org_label = org.display_label().await?;
        let preset_resources =
            resolve_preset_resources_for_review(organization_client, org.id().await?, &request)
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
    let environment = create_in_organization(environment_client, &org, &request).await?;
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
            let withheld = lifecycle::withheld::withheld_credentials(
                platform,
                environment.source_selection.as_ref(),
            )
            .await;
            let caps = super::super::lifecycle_output::capabilities(args.output);
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &provenance.add_to(serde_json::to_value(&environment)?)
                )?
            );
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
                lifecycle::withheld::withheld_credentials(
                    platform,
                    environment.source_selection.as_ref(),
                )
                .await
            } else {
                // The platform holds the environment from here on: an
                // interrupt ends only the wait for its setup. Overlap the
                // best-effort withheld-credentials check with setup following
                // so profile lookups never add serial WAN RTTs before output.
                // Boxed: this command's future stays small enough for a
                // thread's default stack.
                let (setup_result, withheld) = Box::pin(
                    super::super::lifecycle_output::unless_interrupted(true, async {
                        tokio::join!(
                            wait_for_platform_environment_setup(
                                environment_client,
                                &environment.org_id,
                                &environment,
                                began,
                                &caps,
                            ),
                            lifecycle::withheld::withheld_credentials(
                                platform,
                                environment.source_selection.as_ref(),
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
        }
        OutputFormat::Text => {
            let withheld = lifecycle::withheld::withheld_credentials(
                platform,
                environment.source_selection.as_ref(),
            )
            .await;
            // Readiness was not observed: the result is pending.
            let caps = super::super::lifecycle_output::capabilities(args.output);
            print_with_withheld(
                lifecycle::cloud_summary(&environment, Outcome::Creating, &names),
                &withheld,
                &caps,
            );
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
}
