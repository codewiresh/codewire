//! Guided setup around the existing create and launch operations. Choosing an
//! existing environment never reapplies creation inputs or selects a host.
use super::guided::{self, Choice};
use super::*;

pub(crate) fn prepare_create(
    placement: Option<EnvironmentPlacement>,
    args: &mut EnvCreateArgs,
) -> anyhow::Result<Option<EnvironmentPlacement>> {
    if !guided_create_available(args) || args.name.is_some() {
        return Ok(placement);
    }
    let placement = choose_placement(placement)?;
    args.name = Some(guided::text(
        "Environment name",
        Some(&directory_name()),
        |name| match placement {
            EnvironmentPlacement::Local => environment_name(name),
            EnvironmentPlacement::Platform => guided::required(name),
        },
    )?);
    args.guided = true;
    Ok(Some(placement))
}

pub(crate) async fn edit_cloud_create(
    globals: &Globals,
    args: &mut EnvCreateArgs,
    resolved: &CreateEnvironmentRequest,
) -> anyhow::Result<()> {
    let (default_cpu, default_memory, default_disk) =
        environment::cloud_default_resources(&resolved.isolation_tier);
    let resources = &resolved.project_spec.resources;
    let cpu = (f64::from(resources.cpu_millicores.unwrap_or(default_cpu)) / 1000.0).to_string();
    let memory = resources.memory_mib.unwrap_or(default_memory).to_string();
    let disk = resources.disk_gib.unwrap_or(default_disk).to_string();
    loop {
        match guided::choose(
            "Environment settings",
            &[
                Choice::new(
                    "Continue to review",
                    "Configuration file and supplied flags are preserved",
                ),
                Choice::new("Resources", "CPU, memory and disk"),
                Choice::new("Container image", ""),
                Choice::new(
                    "Repository",
                    "Clone committed files; local edits are excluded",
                ),
                Choice::new("Credential profile", "Explicit profile reference"),
                Choice::new("Application secrets", "Explicit project reference"),
                Choice::new("Idle lifecycle", "Idle stop, suspend, and hibernate"),
            ],
        )? {
            0 => return Ok(()),
            1 => {
                args.cpu = Some(guided::text(
                    "CPU cores",
                    args.cpu.as_deref().or(Some(cpu.as_str())),
                    |s| parse_resize_cpu(s).map(drop).map_err(|e| e.to_string()),
                )?);
                args.memory = Some(guided::text(
                    "Memory in MiB",
                    args.memory.as_deref().or(Some(memory.as_str())),
                    |s| {
                        environment::parse_create_memory(Some(s))
                            .map(drop)
                            .map_err(|e| e.to_string())
                    },
                )?);
                args.disk = Some(guided::text(
                    "Disk in GiB",
                    args.disk.as_deref().or(Some(disk.as_str())),
                    |s| {
                        let size = s
                            .parse::<i32>()
                            .map_err(|_| "Enter a whole number from 1 through 200".to_owned())?;
                        if (1..=200).contains(&size) {
                            Ok(())
                        } else {
                            Err("Enter a whole number from 1 through 200".into())
                        }
                    },
                )?);
            }
            2 => {
                args.image = Some(guided::text(
                    "Container image",
                    args.image.as_deref().or_else(|| {
                        let image = &resolved.project_spec.image;
                        (!image.is_empty()).then_some(image.as_str())
                    }),
                    guided::required,
                )?)
            }
            3 => {
                let repo = guided::text(
                    "Repository URL",
                    args.repo_flags.first().map(String::as_str),
                    |s| {
                        codewire_project::validate_repository_destinations([(s, "")])
                            .map(drop)
                            .map_err(|_| {
                                "Enter a repository URL without embedded credentials".into()
                            })
                    },
                )?;
                args.repo_urls.clear();
                args.repo_flags = vec![repo];
            }
            4 => {
                args.profile = choose_profile(globals, true).await?;
                args.no_profile = args.profile.is_none();
            }
            5 => args.secrets = Some(choose_secret_project(globals, true).await?),
            _ => edit_cloud_idle_lifecycle(args, resolved)?,
        }
    }
}

fn edit_cloud_idle_lifecycle(
    args: &mut EnvCreateArgs,
    resolved: &CreateEnvironmentRequest,
) -> anyhow::Result<()> {
    let default_stop = guided_idle_default(
        args.idle_stop.as_deref(),
        resolved.idle_stop_seconds,
        codewire_project::format_idle_stop,
    );
    let stop_input = guided::text(
        "Idle stop (5m-7d, on, off; empty to skip)",
        default_stop.as_deref(),
        validate_guided_idle_stop,
    )?;
    if !stop_input.trim().is_empty() {
        args.idle_stop = Some(stop_input);
    }

    let is_standard =
        resolved.isolation_tier.trim().is_empty() || resolved.isolation_tier.trim() == "standard";
    if is_standard {
        let default_suspend = guided_idle_default(
            args.idle_suspend.as_deref(),
            resolved.idle_suspend_seconds,
            codewire_project::format_idle_suspend,
        );
        let suspend_input = guided::text(
            "Idle suspend (5m-7d, on, off; empty to skip)",
            default_suspend.as_deref(),
            validate_guided_idle_suspend,
        )?;
        let effective_suspend_seconds = if !suspend_input.trim().is_empty() {
            let seconds = codewire_project::parse_idle_suspend(&suspend_input)?;
            args.idle_suspend = Some(suspend_input);
            seconds
        } else {
            args.idle_suspend
                .as_deref()
                .and_then(|value| codewire_project::parse_idle_suspend(value).ok())
                .or(resolved.idle_suspend_seconds)
                .unwrap_or(0)
        };

        let default_hibernate = guided_idle_default(
            args.idle_hibernate.as_deref(),
            resolved.idle_hibernate_seconds,
            codewire_project::format_idle_hibernate,
        );
        let hibernate_input = guided::text(
            "Idle hibernate (5m-7d, on, off; empty to skip)",
            default_hibernate.as_deref(),
            |value| validate_guided_idle_hibernate(value, effective_suspend_seconds),
        )?;
        if !hibernate_input.trim().is_empty() {
            args.idle_hibernate = Some(hibernate_input);
        }
    }
    Ok(())
}

pub(crate) fn guided_idle_default(
    explicit: Option<&str>,
    resolved_seconds: Option<i32>,
    formatter: fn(i32) -> String,
) -> Option<String> {
    if let Some(value) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return Some(value.to_owned());
    }
    resolved_seconds.map(formatter)
}

pub(crate) fn validate_guided_idle_stop(value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Ok(());
    }
    codewire_project::parse_idle_stop(value)
        .map(drop)
        .map_err(|error| error.to_string())
}

pub(crate) fn validate_guided_idle_suspend(value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Ok(());
    }
    codewire_project::parse_idle_suspend(value)
        .map(drop)
        .map_err(|error| error.to_string())
}

pub(crate) fn validate_guided_idle_hibernate(
    value: &str,
    idle_suspend_seconds: i32,
) -> Result<(), String> {
    if value.trim().is_empty() {
        return Ok(());
    }
    let hibernate_seconds =
        codewire_project::parse_idle_hibernate(value).map_err(|error| error.to_string())?;
    codewire_project::validate_idle_hibernate_after_suspend(idle_suspend_seconds, hibernate_seconds)
        .map_err(|error| error.to_string())
}

pub(crate) async fn choose_profile(
    globals: &Globals,
    cloud_only: bool,
) -> anyhow::Result<Option<String>> {
    if guided::choose(
        "Credential profile",
        &[
            Choice::new(
                "Choose or set up a profile",
                "Select exactly which credential identities to use",
            ),
            Choice::new("No credential profile", ""),
        ],
    )? == 1
    {
        return Ok(None);
    }
    let store = if cloud_only {
        storage_placement::StoragePlacement::Platform
    } else {
        storage_placement::resolve_credential_storage_placement(false, false, false)?
    };
    if store == storage_placement::StoragePlacement::Platform {
        resolve_guided_platform(globals, &ResolvePaths::from_env(&OsEnv)?, true).await?;
    }
    guided_credentials::choose_profile_reference(globals, store)
        .await
        .map(Some)
}

pub(crate) async fn choose_secret_project(
    globals: &Globals,
    cloud_only: bool,
) -> anyhow::Result<String> {
    let store = if cloud_only {
        storage_placement::StoragePlacement::Platform
    } else {
        storage_placement::resolve_storage_placement(false, false, false)?
    };
    let located = if store == storage_placement::StoragePlacement::Platform {
        let platform =
            resolve_guided_platform(globals, &ResolvePaths::from_env(&OsEnv)?, true).await?;
        let client = organization_client(&platform)?;
        let orgs = client.list_orgs().await?;
        let org_id = if cloud_only {
            organization_for_setup(globals, &platform, &client, &orgs, true).await?
        } else {
            // A portable reference cannot retain a newly selected organization.
            // Resolve in the invocation's existing context so later creation
            // uses the same authority as this metadata inventory.
            resolve_org_id(&platform, &orgs, globals.org.as_deref()).context(
                "select the secret project's organization with `cw org set ID_OR_SLUG` before editing this configuration",
            )?
        };
        globals.with_org(Some(org_id))
    } else {
        globals.clone()
    };
    secrets::choose_secret_project_reference(&located, store).await
}

fn guided_create_available(args: &EnvCreateArgs) -> bool {
    !args.yes
        && args.environment_type == EnvironmentTypeArg::Sandbox
        && args.snapshot.is_none()
        && args.checkpoint.is_none()
        && args.spec.is_none()
        && guided::available(args.output)
}

fn choose_placement(
    placement: Option<EnvironmentPlacement>,
) -> anyhow::Result<EnvironmentPlacement> {
    match placement {
        Some(placement) => Ok(placement),
        None => match guided::choose(
            "Where would you like to work?",
            &[
                Choice::new("On this computer", "Create a local VM"),
                Choice::new("In Codewire cloud", "Create a cloud environment"),
            ],
        )? {
            0 => Ok(EnvironmentPlacement::Local),
            _ => Ok(EnvironmentPlacement::Platform),
        },
    }
}

pub(crate) fn directory_name() -> String {
    std::env::current_dir()
        .ok()
        .and_then(|path| path.file_name().map(|s| s.to_string_lossy().into_owned()))
        .map(|name| {
            name.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect::<String>()
        })
        .map(|name| name.trim_matches('-').chars().take(48).collect::<String>())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "sandbox".to_owned())
}

pub(crate) fn environment_name(value: &str) -> Result<(), String> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if codewire_local_vmm::valid_environment_name(value) {
        return Ok(());
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if guided::required(value).is_ok() {
        return Ok(());
    }
    Err("Use 1 to 63 letters, digits, '-', '_' or '.', starting with a letter or digit.".into())
}

pub(crate) async fn choose_run_environment(
    globals: &Globals,
    run: &EnvironmentRunArgs,
) -> anyhow::Result<(config::CurrentTargetConfig, Option<String>)> {
    loop {
        #[derive(Clone, Copy)]
        enum Action {
            Create(EnvironmentPlacement),
            Existing,
        }
        let mut choices = Vec::new();
        let mut actions = Vec::new();
        if globals.placement != Some(EnvironmentPlacement::Platform) {
            choices.push(Choice::new(
                "Create a local environment",
                "Review before creating a VM on this computer",
            ));
            actions.push(Action::Create(EnvironmentPlacement::Local));
        }
        choices.push(Choice::new(
            "Choose an existing environment",
            "Local or cloud sandbox",
        ));
        actions.push(Action::Existing);
        if globals.placement != Some(EnvironmentPlacement::Local) {
            choices.push(Choice::new(
                "Create a cloud environment",
                "Review before creating an environment in Codewire cloud",
            ));
            actions.push(Action::Create(EnvironmentPlacement::Platform));
        }
        let chosen = actions[guided::choose("Where would you like to work?", &choices)?];
        if matches!(chosen, Action::Existing) {
            let inventory = inventory::environment_inventory(
                globals,
                globals.placement,
                &inventory::InventoryOptions {
                    environment_type: Some("sandbox".into()),
                    ..Default::default()
                },
            )
            .await?;
            for (location, reason) in inventory.unavailable() {
                eprintln!(
                    "{} could not be listed: {}",
                    location.listing(),
                    progress::terminal_text(reason)
                );
            }
            if inventory.entries.is_empty() {
                eprintln!("No environments are available to choose. You can create one instead.");
                continue;
            }
            let choices = inventory
                .entries
                .iter()
                .map(|entry| {
                    Choice::new(
                        entry.name(),
                        format!("{} · {}", entry.location.kind(), entry.state()),
                    )
                })
                .collect::<Vec<_>>();
            let index = guided::choose("Choose an environment", &choices)?;
            let chosen = &inventory.entries[index];
            validate_run_placement(run, chosen.location == inventory::Location::Cloud)?;
            if chosen.state().eq_ignore_ascii_case("stopped") {
                if !guided::confirm(&format!(
                    "Start {} and open your session?",
                    progress::terminal_text(chosen.name())
                ))? {
                    anyhow::bail!("canceled; no environment started");
                }
                let placement = match chosen.location {
                    inventory::Location::Local => EnvironmentPlacement::Local,
                    inventory::Location::Cloud => EnvironmentPlacement::Platform,
                    inventory::Location::Host => unreachable!("sandbox-only inventory"),
                };
                let located = globals.with_org(chosen.organization_id.clone());
                Box::pin(handle_env_command(
                    &located,
                    Some(placement),
                    EnvCommand::Start(
                        EnvTargetArgs {
                            environment: chosen.id().to_owned(),
                            output: OutputFormat::Text,
                        }
                        .into(),
                    ),
                ))
                .await?;
            }
            return Ok((chosen.selection().target(), chosen.organization_id.clone()));
        }
        let Action::Create(placement) = chosen else {
            unreachable!("existing choice returned");
        };
        validate_run_placement(run, placement == EnvironmentPlacement::Platform)?;
        // Read defaults from the command's own parser rather than maintaining
        // a second set of defaults for first launch.
        let Command::Create(mut args) = Cli::try_parse_from(["cw", "create"])?.command else {
            unreachable!("static create command");
        };
        prepare_create(Some(placement), &mut args)?;
        args.guided = true;
        let mut located = globals.clone();
        located.placement = Some(placement);
        match placement {
            EnvironmentPlacement::Local => {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                {
                    let caps = lifecycle_output::capabilities(args.output);
                    let created = Box::pin(create_native_environment(&located, *args, &caps))
                        .await?
                        .context("canceled; no environment created")?;
                    return Ok((
                        config::CurrentTargetConfig {
                            kind: "local".into(),
                            target_ref: created.environment.id,
                            name: created.environment.name,
                        },
                        None,
                    ));
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                anyhow::bail!("local VMs require Linux or macOS");
            }
            EnvironmentPlacement::Platform => {
                let created = Box::pin(environment::create_platform_environment_for_run(
                    &located, args,
                ))
                .await?;
                return Ok((
                    config::CurrentTargetConfig {
                        kind: "env".into(),
                        target_ref: created.id.clone(),
                        name: created.name.unwrap_or(created.id),
                    },
                    Some(created.org_id),
                ));
            }
        }
    }
}

fn validate_run_placement(run: &EnvironmentRunArgs, cloud: bool) -> anyhow::Result<()> {
    #[cfg(unix)]
    if cloud && run.agent.is_some() {
        sessions::agents::platform_host::validate_run_request(run)?;
    }
    Ok(())
}

pub(crate) async fn prepare_init(globals: &Globals, args: &mut InitArgs) -> anyhow::Result<bool> {
    if args.yes
        || !guided::available(OutputFormat::Text)
        || init_has_direct_yaml_inputs(args)
        || !args.repo_urls.is_empty()
        || !args.repo_flags.is_empty()
        || args.preset_slug.is_some()
        || args.preset_id.is_some()
        || args.branch.is_some()
    {
        return Ok(false);
    }
    let chosen = guided::choose(
        "Which workspace image?",
        &[
            Choice::new("Codewire workspace", "Tools for common development tasks"),
            Choice::new("Custom image", "Enter a container image reference"),
        ],
    )?;
    args.image = Some(if chosen == 0 {
        "workspace".into()
    } else {
        guided::text("Container image", None, guided::required)?
    });
    loop {
        match guided::choose(
            "Configuration settings",
            &[
                Choice::new("Review and write", ""),
                Choice::new("Resources", "CPU, memory and disk"),
                Choice::new("Install command", "Runs when creating an environment"),
                Choice::new("Startup command", "Runs when starting an environment"),
                Choice::new("Credential profile", "Explicit profile reference"),
                Choice::new("Application secrets", "Explicit project reference"),
                Choice::new("Idle lifecycle", "Idle stop, suspend, and hibernate"),
            ],
        )? {
            0 => break,
            1 => {
                args.cpu = Some(guided::text(
                    "CPU cores",
                    args.cpu.as_deref().or(Some("2")),
                    |s| parse_resize_cpu(s).map(drop).map_err(|e| e.to_string()),
                )?);
                let memory = guided::text(
                    "Memory in MiB",
                    Some(&args.memory.unwrap_or(4096).to_string()),
                    positive_quantity,
                )?;
                args.memory = Some(memory.parse()?);
                let disk = guided::text(
                    "Disk in GiB",
                    Some(&args.disk.unwrap_or(80).to_string()),
                    positive_quantity,
                )?;
                args.disk = Some(disk.parse()?);
            }
            2 => {
                args.install = Some(guided::text(
                    "Install command",
                    args.install.as_deref(),
                    guided::required,
                )?)
            }
            3 => {
                args.startup = Some(guided::text(
                    "Startup command",
                    args.startup.as_deref(),
                    guided::required,
                )?)
            }
            4 => {
                args.profile = choose_profile(globals, false).await?;
                args.no_profile = args.profile.is_none();
            }
            _ => args.secrets = Some(choose_secret_project(globals, false).await?),
        }
    }
    Ok(true)
}

fn positive_quantity(value: &str) -> Result<(), String> {
    value
        .parse::<i32>()
        .ok()
        .filter(|v| *v > 0)
        .map(drop)
        .ok_or_else(|| "Enter a positive whole number".into())
}

pub(crate) async fn organization_for_setup(
    globals: &Globals,
    platform: &config::ResolvedPlatformConfig,
    client: &OrganizationClient,
    orgs: &[OrgWithRole],
    can_ask: bool,
) -> anyhow::Result<String> {
    organization_for_setup_with_label(globals, platform, client, orgs, can_ask)
        .await
        .map(|(id, _)| id)
}

pub(crate) async fn organization_for_setup_with_label(
    globals: &Globals,
    platform: &config::ResolvedPlatformConfig,
    client: &OrganizationClient,
    orgs: &[OrgWithRole],
    can_ask: bool,
) -> anyhow::Result<(String, Option<String>)> {
    match resolve_org_id(platform, orgs, globals.org.as_deref()) {
        Ok(id) => {
            let label = orgs
                .iter()
                .find(|org| org.id == id)
                .and_then(environment::organization_display_label);
            return Ok((id, label));
        }
        Err(error) if !can_ask || globals.org.is_some() => return Err(error),
        Err(_) => {}
    }
    // Setup already owns explicit creation and selection; using only its
    // organization step neither signs in again nor changes the saved default.
    let Command::Setup(args) = Cli::try_parse_from(["cw", "setup"])?.command else {
        unreachable!("static setup command");
    };
    let org = setup_select_org(client, &args)
        .await?
        .context("canceled; no organization selected")?;
    let label = environment::organization_display_label(&org);
    Ok((org.id, label))
}

pub(crate) async fn resolve_guided_platform(
    globals: &Globals,
    paths: &ResolvePaths,
    guided_flow: bool,
) -> anyhow::Result<config::ResolvedPlatformConfig> {
    match resolve_platform(globals, paths, &OsEnv) {
        Ok(platform) => Ok(platform),
        Err(error)
            if guided_flow
                && matches!(
                    error.downcast_ref::<config::ConfigError>(),
                    Some(
                        config::ConfigError::NoPlatformToken { .. }
                            | config::ConfigError::NoPlatformServer { .. }
                    )
                ) =>
        {
            if !guided::confirm("Sign in to Codewire to continue cloud setup?")? {
                anyhow::bail!("canceled; no environment created");
            }
            handle_login_command(
                globals,
                LoginArgs {
                    org: globals.org.clone(),
                    as_name: None,
                    ca_file: None,
                },
            )
            .await?;
            resolve_platform(globals, paths, &OsEnv)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn review_cloud_create(
    args: &EnvCreateArgs,
    request: &CreateEnvironmentRequest,
    names: &super::environment::lifecycle::SourceNames,
    organization: &str,
    preset_resources: Option<&codewire_project::ResourceSpec>,
) -> anyhow::Result<bool> {
    if !args.guided || !guided::available(args.output) || args.yes {
        return Ok(true);
    }
    eprintln!(
        "{}",
        format_cloud_create_review(request, names, organization, preset_resources)
    );
    guided::confirm("Create this environment?")
}

pub(crate) fn format_cloud_create_review(
    request: &CreateEnvironmentRequest,
    names: &super::environment::lifecycle::SourceNames,
    organization: &str,
    preset_resources: Option<&codewire_project::ResourceSpec>,
) -> String {
    let mut out = configuration_summary_with_details(
        "Create a cloud environment",
        request,
        names,
        preset_resources,
    );
    out.push_str(&format!(
        "\n  Organization  {}",
        progress::terminal_text(organization)
    ));
    if request.project_spec.repositories.is_empty() {
        out.push_str("\n  Workspace     Empty workspace; no local files are uploaded");
    } else {
        out.push_str("\n  Workspace     Repository clone; local uncommitted changes are excluded");
    }
    out.push_str(&format!(
        "\n  Network       {}",
        progress::terminal_text(request.network.as_deref().unwrap_or("none"))
    ));
    out
}

pub(crate) fn configuration_summary(title: &str, request: &CreateEnvironmentRequest) -> String {
    configuration_summary_with_details(
        title,
        request,
        &super::environment::lifecycle::SourceNames::default(),
        None,
    )
}

pub(crate) fn configuration_summary_with_details(
    title: &str,
    request: &CreateEnvironmentRequest,
    names: &super::environment::lifecycle::SourceNames,
    preset_resources: Option<&codewire_project::ResourceSpec>,
) -> String {
    let spec = &request.project_spec;
    let image = format_review_image(&spec.image);
    let resources = format_review_resources(request, preset_resources);
    let credentials = format_review_credentials(request, names);
    let secrets = format_review_secrets(request, names);
    let name = request
        .name
        .as_deref()
        .map(|name| format!("  Name          {}\n", progress::terminal_text(name)))
        .unwrap_or_default();
    let idle = format_review_idle(request)
        .map(|idle| format!("\n  Idle          {}", progress::terminal_text(&idle)))
        .unwrap_or_default();
    format!(
        "{title}\n{name}  Image         {}\n  Resources     {resources}\n  Credentials   {}\n  App secrets   {}{idle}",
        progress::terminal_text(&image),
        progress::terminal_text(&credentials),
        progress::terminal_text(&secrets),
    )
}

pub(crate) fn format_review_idle(request: &CreateEnvironmentRequest) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(seconds) = request.idle_stop_seconds {
        parts.push(format!(
            "stop {}",
            codewire_project::format_idle_stop(seconds)
        ));
    }
    if let Some(seconds) = request.idle_suspend_seconds {
        parts.push(format!(
            "suspend {}",
            codewire_project::format_idle_suspend(seconds)
        ));
    }
    if let Some(seconds) = request.idle_hibernate_seconds {
        parts.push(format!(
            "hibernate {}",
            codewire_project::format_idle_hibernate(seconds)
        ));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

pub(crate) fn format_review_image(image: &str) -> String {
    let image = image.trim();
    if image.is_empty() {
        return "Resolved by Codewire".to_owned();
    }
    if image == CANONICAL_WORKSPACE_IMAGE {
        return "Codewire workspace (default)".to_owned();
    }
    if let Some((repo, digest_part)) = image.split_once('@')
        && let Some((algo, hex)) = digest_part.split_once(':')
        && hex.chars().count() > 12
    {
        let short: String = hex.chars().take(12).collect();
        return format!("{repo}@{algo}:{short}…");
    }
    image.to_owned()
}

pub(crate) fn format_review_resources(
    request: &CreateEnvironmentRequest,
    preset_resources: Option<&codewire_project::ResourceSpec>,
) -> String {
    let (default_cpu, default_memory, default_disk) =
        environment::cloud_default_resources(&request.isolation_tier);
    let resources = &request.project_spec.resources;
    let cpu = resources
        .cpu_millicores
        .or_else(|| preset_resources.and_then(|preset| preset.cpu_millicores))
        .unwrap_or(default_cpu);
    let memory = resources
        .memory_mib
        .or_else(|| preset_resources.and_then(|preset| preset.memory_mib))
        .unwrap_or(default_memory);
    let disk = resources
        .disk_gib
        .or_else(|| preset_resources.and_then(|preset| preset.disk_gib))
        .unwrap_or(default_disk);
    let allocation = crate::output::Allocation::cloud(
        i32::try_from(cpu).unwrap_or(i32::MAX),
        i32::try_from(memory).unwrap_or(i32::MAX),
        i32::try_from(disk).unwrap_or(i32::MAX),
    );
    allocation
        .render(crate::output::Style::new(
            false,
            crate::output::Charset::Unicode,
        ))
        .unwrap_or_else(|| "2 vCPU · 8 GiB RAM · 120 GiB disk".to_owned())
}

fn format_review_credentials(
    request: &CreateEnvironmentRequest,
    names: &super::environment::lifecycle::SourceNames,
) -> String {
    let Some(binding) = request.project_spec.credentials.as_ref() else {
        return "none".to_owned();
    };
    if let Some(name) = names.profile.as_deref().and_then(trimmed_str) {
        return name.to_owned();
    }
    shorten_platform_id_ref(&binding.profile)
}

fn format_review_secrets(
    request: &CreateEnvironmentRequest,
    names: &super::environment::lifecycle::SourceNames,
) -> String {
    let spec = &request.project_spec;
    let mut secrets = Vec::new();
    if !spec.secrets.project.is_empty() {
        let project = names
            .project
            .as_deref()
            .and_then(trimmed_str)
            .map(str::to_owned)
            .unwrap_or_else(|| shorten_platform_id_ref(&spec.secrets.project));
        if spec.secrets.environment.is_empty() {
            secrets.push(project);
        } else {
            let env = names
                .project_environment
                .as_deref()
                .and_then(trimmed_str)
                .map(str::to_owned)
                .unwrap_or_else(|| shorten_platform_id_ref(&spec.secrets.environment));
            secrets.push(format!("{project}/{env}"));
        }
    }
    if spec.secrets.organization {
        secrets.push("organization secrets".into());
    }
    if let Some(store) = spec.secrets.user {
        secrets.push(format!("{store:?} user secrets"));
    }
    if secrets.is_empty() {
        "none".to_owned()
    } else {
        secrets.join(", ")
    }
}

fn shorten_platform_id_ref(reference: &str) -> String {
    if let Some(id) = reference.strip_prefix("platform:id:") {
        let short: String = id.chars().take(12).collect();
        if id.chars().count() > 12 {
            return format!("{short}…");
        }
        return short;
    }
    reference.to_owned()
}

#[cfg(test)]
mod tests;
