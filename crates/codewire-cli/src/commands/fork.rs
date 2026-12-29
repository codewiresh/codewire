//! `cw fork` / `cw --cloud fork`: direct ephemeral live fork of a running or
//! suspended hosted `standard` Sandbox (#6819,
//! `docs/journeys/snapshots-and-forks.md` `fork-cloud-live`).
//!
//! Clones live VM memory, running processes, and disk directly into a new
//! Sandbox via `EnvironmentService.ForkEnvironment` without saving a named
//! Snapshot. Secrets and credential profiles are never silently inherited from
//! the source Sandbox; pass `--profile`, `--secrets`, `--user-secrets`, or
//! `--org-secrets` to attach sources explicitly.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use clap::Args;
use codewire_client::ClientError;
use serde::Serialize;

use super::lifecycle_output::{Address, InterruptNotice, unless_interrupted};
use super::progress::terminal_text;
use super::*;
use crate::environment_client::ForkEnvironmentInput;
use crate::error_report::with_next_step;
use crate::output::{Allocation, Capabilities, OutputMode, StatusLine, Style, render_next};
use crate::presentation::EnvironmentSourceSelection;

/// Live fork runs ephemeral capture + clearing + Cloud Hypervisor `--restore`.
const FORK_WAIT: Duration = Duration::from_secs(20 * 60);
const FORK_POLL: Duration = Duration::from_secs(1);

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Args)]
pub(crate) struct ForkArgs {
    #[arg(
        value_name = "ENV",
        help = "The running or suspended standard cloud Sandbox to fork (by name or ID)"
    )]
    pub(crate) environment: String,
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with = "name_prefix",
        help = "Name for the forked Sandbox (single fork only; default ENV-fork-XXXX)"
    )]
    pub(crate) name: Option<String>,
    #[arg(
        long,
        value_name = "N",
        default_value_t = 1,
        value_parser = clap::value_parser!(u32).range(1..=16),
        help = "How many forks to create (1 to 16; named ENV-fork-1, ENV-fork-2, ... unless --name-prefix)"
    )]
    pub(crate) count: u32,
    #[arg(
        long,
        value_name = "PREFIX",
        conflicts_with = "name",
        help = "With --count, name the forks PREFIX-1, PREFIX-2, ..."
    )]
    pub(crate) name_prefix: Option<String>,
    #[arg(long, value_name = "DURATION", help = "Time to live (e.g. 1h, 30m)")]
    pub(crate) ttl: Option<String>,
    #[arg(
        long,
        value_name = "DURATION",
        help = "Stop the forked Sandbox, keeping its disk, after this long with no activity: 5m to 7d, on (6h) or off (default inherits from source)"
    )]
    pub(crate) idle_stop: Option<String>,
    #[arg(
        long,
        value_name = "DURATION",
        help = "Pause the forked Sandbox, keeping its processes, after this long with no activity: 5m to 7d, on (15m) or off (default inherits from source)"
    )]
    pub(crate) idle_suspend: Option<String>,
    #[arg(
        long,
        value_name = "DURATION",
        help = "Hibernate the forked Sandbox to its encrypted volume after this long with no activity: 5m to 7d, on (6h) or off (default inherits from source)"
    )]
    pub(crate) idle_hibernate: Option<String>,
    #[arg(
        long = "label",
        value_name = "KEY=VALUE",
        value_parser = labels::parse_label,
        help = "Label the forked Sandbox, such as team=search, to find it with `cw ls --label`; repeatable"
    )]
    pub(crate) labels: Vec<(String, String)>,
    #[arg(
        long,
        value_name = "PROFILE",
        help = "Credential profile for the fork (for example platform:work); forks never inherit the source's profile"
    )]
    pub(crate) profile: Option<String>,
    #[arg(
        long,
        value_name = "PROJECT",
        help = "Application-secret project for the fork; forks never inherit the source's secrets"
    )]
    pub(crate) secrets: Option<String>,
    #[arg(
        long,
        value_enum,
        help = "Include personal application secrets from the platform store (`platform`)"
    )]
    pub(crate) user_secrets: Option<StoragePlacementArg>,
    #[arg(
        long,
        help = "Include the current platform organization's application secrets"
    )]
    pub(crate) org_secrets: bool,
    #[arg(
        long,
        value_name = "NETWORK",
        help = "Join a hosted Mesh network: cloud:NAME or NAME"
    )]
    pub(crate) network: Option<String>,
    #[arg(long, help = "Do not join any Mesh network")]
    pub(crate) no_network: bool,
    #[arg(
        long,
        value_name = "POLICY",
        help = "Network policy for outbound connections: open, web, locked, or a policy from `cw policy`"
    )]
    pub(crate) policy: Option<policy::PolicyName>,
    #[arg(
        long,
        help = "Return immediately after admitting the fork instead of waiting for it to finish starting"
    )]
    pub(crate) no_wait: bool,
    #[arg(short = 'y', long, help = "Skip confirmation prompts")]
    pub(crate) yes: bool,
    #[arg(
        short = 'o',
        long,
        value_enum,
        default_value_t = OutputFormat::Text,
        help = "Output format"
    )]
    pub(crate) output: OutputFormat,
}

/// Validated, pre-network fork options parsed from [`ForkArgs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ForkPlan {
    pub(crate) environment: String,
    pub(crate) name: Option<String>,
    pub(crate) name_prefix: Option<String>,
    pub(crate) count: u32,
    pub(crate) ttl_seconds: Option<i32>,
    pub(crate) idle_stop_seconds: Option<i32>,
    pub(crate) idle_suspend_seconds: Option<i32>,
    pub(crate) idle_hibernate_seconds: Option<i32>,
    pub(crate) labels: BTreeMap<String, String>,
    pub(crate) sources: EnvironmentSourceSelection,
    pub(crate) network: Option<String>,
    pub(crate) no_network: bool,
    pub(crate) network_policy: Option<String>,
}

/// `--output json` shape for one forked cloud Sandbox.
#[derive(Debug, Serialize)]
pub(crate) struct PlatformForkView {
    #[serde(flatten)]
    pub(crate) environment: Environment,
    pub(crate) source_environment_id: String,
    pub(crate) source_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) total_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) operation_id: Option<String>,
    pub(crate) location: &'static str,
}

impl PlatformForkView {
    fn new(
        environment: Environment,
        source_environment_id: &str,
        source_name: &str,
        total_ms: Option<u64>,
        operation_id: Option<String>,
    ) -> Self {
        Self {
            environment,
            source_environment_id: source_environment_id.to_owned(),
            source_name: source_name.to_owned(),
            total_ms,
            operation_id,
            location: "platform",
        }
    }
}

/// Refusal when `cw fork` targets a local VM (either via `--local` or by
/// resolving a local VM name without `--cloud`).
pub(crate) fn local_vm_fork_refusal(name: &str) -> anyhow::Error {
    let safe_name = terminal_text(name);
    with_next_step(
        anyhow::anyhow!(
            "live `cw fork` is available only for hosted standard cloud Sandboxes; {safe_name} is a local VM. To fork a local VM, take a VM checkpoint or disk snapshot and run `cw create --local --checkpoint NAME` or `cw create --local --snapshot NAME`"
        ),
        format!("cw --local checkpoint create {safe_name}"),
    )
}

/// Parses and validates all local CLI flags before any network or platform
/// configuration lookup.
pub(crate) fn prepare_fork_plan(args: &ForkArgs) -> anyhow::Result<ForkPlan> {
    let environment = trimmed_required(&args.environment, "environment")?.to_owned();
    let name = args
        .name
        .as_deref()
        .and_then(trimmed_str)
        .map(str::to_owned);
    if args.name.is_some() && name.is_none() {
        anyhow::bail!("--name cannot be empty");
    }
    let name_prefix = args
        .name_prefix
        .as_deref()
        .and_then(trimmed_str)
        .map(str::to_owned);
    if args.name_prefix.is_some() && name_prefix.is_none() {
        anyhow::bail!("--name-prefix cannot be empty");
    }
    anyhow::ensure!(
        (1..=16).contains(&args.count),
        "--count must be between 1 and 16"
    );
    anyhow::ensure!(
        name.is_none() || args.count == 1,
        "--name names one Sandbox; use --name-prefix with --count"
    );
    let ttl_seconds = args
        .ttl
        .as_deref()
        .and_then(trimmed_str)
        .map(parse_go_duration_seconds)
        .transpose()
        .context("invalid --ttl duration")?;
    let idle_stop_seconds = args
        .idle_stop
        .as_deref()
        .map(codewire_project::parse_idle_stop)
        .transpose()
        .context("invalid --idle-stop")?;
    let idle_suspend_seconds = args
        .idle_suspend
        .as_deref()
        .map(codewire_project::parse_idle_suspend)
        .transpose()
        .context("invalid --idle-suspend")?;
    let idle_hibernate_seconds = args
        .idle_hibernate
        .as_deref()
        .map(codewire_project::parse_idle_hibernate)
        .transpose()
        .context("invalid --idle-hibernate")?;
    let labels = labels::labels_from_args(&args.labels)?;
    refuse_requested_cloud_mesh(args.network.as_deref(), args.no_network)?;

    let mut sources = EnvironmentSourceSelection::default();
    if let Some(selector) = &args.secrets {
        let parsed = codewire_project::ProjectSecretSelector::parse(selector)?;
        sources.secrets.project = parsed.project_reference();
        sources.secrets.environment = parsed.environment.unwrap_or_default().to_owned();
    }
    if let Some(user) = args.user_secrets {
        sources.secrets.user = Some(cloud_user_secrets(user)?);
    }
    if args.org_secrets {
        sources.secrets.organization = true;
    }
    if let Some(profile) = &args.profile {
        let parsed = codewire_project::StorageReference::profile(profile)?;
        anyhow::ensure!(
            parsed.placement != Some(codewire_project::StoragePlacement::Local),
            "cloud Sandboxes cannot use local credential profiles; pass a platform profile such as platform:NAME"
        );
        sources.credentials = Some(codewire_project::CredentialBinding {
            profile: profile.clone(),
        });
    }
    if !sources.secrets.is_empty() || sources.credentials.is_some() {
        let probe = codewire_project::ProjectSpec {
            secrets: sources.secrets.clone(),
            credentials: sources.credentials.clone(),
            ..Default::default()
        };
        probe.ensure_platform_compatible()?;
    }

    Ok(ForkPlan {
        environment,
        name,
        name_prefix,
        count: args.count,
        ttl_seconds,
        idle_stop_seconds,
        idle_suspend_seconds,
        idle_hibernate_seconds,
        labels,
        sources,
        network: args.network.clone(),
        no_network: args.no_network,
        network_policy: args.policy.clone().map(String::from),
    })
}

/// Computes the target names for 1..=count forks.
///
/// For a single fork without `--name` or `--name-prefix`, returns `[None]` so
/// the server generates a unique `{source}-fork-{id}` name. For `--count N`
/// (`N > 1`), names them `{prefix}-1` through `{prefix}-N` where `prefix` is
/// `--name-prefix` or `{source_name}-fork`.
pub(crate) fn fork_target_names(
    source_name: &str,
    name: Option<&str>,
    name_prefix: Option<&str>,
    count: u32,
) -> anyhow::Result<Vec<Option<String>>> {
    anyhow::ensure!(
        (1..=16).contains(&count),
        "--count must be between 1 and 16"
    );
    if let Some(name) = name.and_then(trimmed_str) {
        anyhow::ensure!(
            count == 1,
            "--name names one Sandbox; use --name-prefix with --count"
        );
        return Ok(vec![Some(name.to_owned())]);
    }
    if count == 1 {
        return Ok(match name_prefix.and_then(trimmed_str) {
            Some(prefix) => vec![Some(format!("{prefix}-1"))],
            None => vec![None],
        });
    }
    let default_prefix = format!("{}-fork", source_name.trim());
    let prefix = name_prefix
        .and_then(trimmed_str)
        .unwrap_or(default_prefix.as_str());
    Ok((1..=count)
        .map(|index| Some(format!("{prefix}-{index}")))
        .collect())
}

fn error_reason(error: &anyhow::Error) -> Option<String> {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<ClientError>())
        .find_map(ClientError::reason)
        .map(str::to_owned)
}

/// Translates `EnvironmentService.ForkEnvironment` server refusals into clear
/// user-facing guidance with next steps, preserving trace IDs.
pub(crate) fn fork_refused(
    error: anyhow::Error,
    source_name: &str,
    target_name: Option<&str>,
) -> anyhow::Error {
    let reason = error_reason(&error);
    let source = terminal_text(source_name);
    let trace_id = crate::error_report::trace_id(&error);
    let message = error.to_string();
    match reason.as_deref() {
        Some("invalid_state") => {
            if message.contains("being deleted") {
                crate::reworded::reworded(
                    format!("Sandbox {source} is being deleted and cannot be forked"),
                    trace_id,
                )
            } else {
                with_next_step(
                    crate::reworded::reworded(
                        format!(
                            "Sandbox {source} must be running or suspended to live-fork it; take a disk snapshot to fork a stopped Sandbox"
                        ),
                        trace_id,
                    ),
                    format!("cw --cloud snapshot create {source}"),
                )
            }
        }
        Some("forks_unavailable") => {
            if message.contains("confidential") {
                crate::reworded::reworded(
                    format!(
                        "Sandbox {source} is confidential; confidential Sandboxes do not support live forks"
                    ),
                    trace_id,
                )
            } else if message.contains("only standard") {
                crate::reworded::reworded(
                    format!(
                        "Sandbox {source} is not on the standard runtime; live forks require a standard cloud Sandbox"
                    ),
                    trace_id,
                )
            } else if message.contains("this deployment") {
                crate::reworded::reworded(
                    "this deployment does not offer hosted live forks".to_owned(),
                    trace_id,
                )
            } else {
                crate::reworded::reworded(
                    format!(
                        "Sandbox {source} cannot capture a live VM fork; ensure it is a running or suspended standard Sandbox"
                    ),
                    trace_id,
                )
            }
        }
        Some("access_denied") => crate::reworded::reworded(
            format!("only Sandbox {source}'s creator can fork it"),
            trace_id,
        ),
        Some("restore_in_progress") => crate::reworded::reworded(
            format!(
                "Sandbox {source} is currently restoring a checkpoint; try again when the restore finishes"
            ),
            trace_id,
        ),
        Some("too_many_captures") => crate::reworded::reworded(
            "this organization has too many captures in progress; try again shortly".to_owned(),
            trace_id,
        ),
        Some("environment_name_taken" | "name_taken") => {
            let text = match target_name.and_then(trimmed_str) {
                Some(name) => format!(
                    "a Sandbox named {} already exists; choose another name with --name",
                    terminal_text(name)
                ),
                None => "that Sandbox name is already in use; choose another name with --name"
                    .to_owned(),
            };
            crate::reworded::reworded(text, trace_id)
        }
        _ => error,
    }
}

fn fork_stage_label(env: &Environment) -> Option<&'static str> {
    match env.state.as_str() {
        "pending" => Some("Capturing live state"),
        "creating" | "pulling_snapshot" => Some("Preparing forked sandbox"),
        "starting" => Some("Starting forked sandbox"),
        "running" if !env.setup_complete => Some("Finishing sandbox setup"),
        _ => None,
    }
}

fn fork_is_ready(env: &Environment) -> bool {
    env.state == "running"
        && env.setup_complete
        && env
            .setup_error
            .as_deref()
            .is_none_or(|error| error.trim().is_empty())
}

fn fork_terminal_error(env: &Environment, display_name: &str) -> Option<anyhow::Error> {
    let safe_name = terminal_text(display_name);
    if let Some(setup_error) = env.setup_error.as_deref().and_then(trimmed_str) {
        return Some(with_next_step(
            anyhow::anyhow!("fork {safe_name} failed: {}", terminal_text(setup_error)),
            format!("cw --cloud info {safe_name}"),
        ));
    }
    if matches!(
        env.state.as_str(),
        "error" | "build_failed" | "failed" | "stopped" | "stopping" | "destroying" | "destroyed"
    ) {
        let detail = env
            .error_reason
            .as_deref()
            .and_then(trimmed_str)
            .or_else(|| env.error_code.as_deref().and_then(trimmed_str))
            .map(terminal_text);
        let msg = match detail {
            Some(reason) => format!("fork {safe_name} failed ({}): {reason}", env.state),
            None => format!("fork {safe_name} entered state {}", env.state),
        };
        return Some(with_next_step(
            anyhow::anyhow!(msg),
            format!("cw --cloud info {safe_name}"),
        ));
    }
    None
}

fn poll_interrupted(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<ClientError>()
        .is_some_and(ClientError::is_retryable_transport_interruption)
}

pub(crate) async fn poll_fork_ready<Poll, Polled>(
    target_name: &str,
    mut on_stage: impl FnMut(&'static str),
    mut poll: Poll,
) -> anyhow::Result<Environment>
where
    Poll: FnMut() -> Polled,
    Polled: std::future::Future<Output = anyhow::Result<Environment>>,
{
    let mut last_stage: Option<&'static str> = None;
    let wait = async {
        loop {
            match poll().await {
                Ok(env) => {
                    if fork_is_ready(&env) {
                        return anyhow::Ok(env);
                    }
                    if let Some(error) = fork_terminal_error(&env, target_name) {
                        return Err(error);
                    }
                    if let Some(label) = fork_stage_label(&env)
                        && last_stage != Some(label)
                    {
                        last_stage = Some(label);
                        on_stage(label);
                    }
                }
                Err(error) if poll_interrupted(&error) => {}
                Err(error) => return Err(error),
            }
            tokio::time::sleep(FORK_POLL).await;
        }
    };
    tokio::time::timeout(FORK_WAIT, wait).await.map_err(|_| {
        let safe_name = terminal_text(target_name);
        with_next_step(
            anyhow::anyhow!("fork {safe_name} is still starting; check its status shortly"),
            format!("cw --cloud info {safe_name}"),
        )
    })?
}

fn format_allocation(env: &Environment, style: Style) -> Option<String> {
    Allocation::cloud(env.cpu_millicores, env.memory_mb, env.disk_gb).render(style)
}

fn format_elapsed_ms(ms: u64) -> String {
    progress::format_duration(Duration::from_millis(ms), true)
}

pub(crate) fn format_single_fork_text(
    view: &PlatformForkView,
    waited: bool,
    style: Style,
) -> String {
    let name = terminal_text(environment_display_name(&view.environment));
    let source = terminal_text(&view.source_name);
    let resources = format_allocation(&view.environment, style);
    let headline = if waited {
        let elapsed = view.total_ms.map(format_elapsed_ms);
        match (resources, elapsed) {
            (Some(resources), Some(elapsed)) => {
                format!("Forked {name} from {source} ({resources}) in {elapsed}.")
            }
            (Some(resources), None) => format!("Forked {name} from {source} ({resources})."),
            (None, Some(elapsed)) => format!("Forked {name} from {source} in {elapsed}."),
            (None, None) => format!("Forked {name} from {source}."),
        }
    } else {
        let state = terminal_text(&view.environment.state);
        match resources {
            Some(resources) => format!("Started fork {name} from {source} ({resources}; {state})."),
            None => format!("Started fork {name} from {source} ({state})."),
        }
    };
    let next_cmd = if waited {
        format!("cw shell {name}")
    } else {
        format!("cw --cloud info {name}")
    };
    let next = render_next(&next_cmd, style);
    if let Some(op_id) = view.operation_id.as_deref() {
        format!("{headline}\nOperation: {op_id}\n{next}")
    } else {
        format!("{headline}\n{next}")
    }
}

pub(crate) fn format_multi_fork_text(
    views: &[PlatformForkView],
    source_name: &str,
    waited: bool,
    style: Style,
) -> String {
    let source = terminal_text(source_name);
    let heading = if waited {
        format!("Forked {} sandboxes from {source}:", views.len())
    } else {
        format!("Started {} forks from {source}:", views.len())
    };
    let headers: Vec<&str> = if waited {
        vec!["NAME", "ID", "STATE", "RESOURCES", "TIME"]
    } else {
        vec!["NAME", "ID", "STATE", "RESOURCES"]
    };
    let rows: Vec<Vec<String>> = views
        .iter()
        .map(|view| {
            let mut row = vec![
                terminal_text(environment_display_name(&view.environment)),
                view.environment.id.clone(),
                terminal_text(&view.environment.state),
                format_allocation(&view.environment, style).unwrap_or_else(|| "-".to_owned()),
            ];
            if waited {
                row.push(
                    view.total_ms
                        .map(format_elapsed_ms)
                        .unwrap_or_else(|| "-".to_owned()),
                );
            }
            row
        })
        .collect();
    let widths: Vec<usize> = (0..headers.len())
        .map(|col| {
            rows.iter()
                .map(|row| row[col].chars().count())
                .chain([headers[col].len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let format_row = |cells: &[String]| {
        cells
            .iter()
            .zip(&widths)
            .map(|(cell, width)| format!("{cell:<width$}"))
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_owned()
    };
    let header_cells: Vec<String> = headers.iter().map(|h| (*h).to_owned()).collect();
    let table = std::iter::once(format_row(&header_cells))
        .chain(rows.iter().map(|row| format_row(row)))
        .collect::<Vec<_>>()
        .join("\n");
    format!("{heading}\n{table}")
}

fn print_fork_json(views: &[PlatformForkView], count: u32) -> anyhow::Result<()> {
    if count == 1 {
        let view = views
            .first()
            .context("fork returned no environment to serialize")?;
        println!("{}", serde_json::to_string_pretty(view)?);
    } else {
        println!("{}", serde_json::to_string_pretty(views)?);
    }
    Ok(())
}

pub(crate) async fn handle_fork_command(globals: &Globals, args: ForkArgs) -> anyhow::Result<()> {
    if globals.placement == Some(EnvironmentPlacement::Local) {
        return Err(local_vm_fork_refusal(&args.environment));
    }
    let plan = prepare_fork_plan(&args)?;
    let target =
        resolve_unified_environment_target(globals, globals.placement, &plan.environment, "fork")
            .await?;
    let source_env_id = match target {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        UnifiedEnvironmentTarget::NativeLocal(name) => {
            return Err(local_vm_fork_refusal(&name));
        }
        UnifiedEnvironmentTarget::Platform(id) => id,
    };

    let (org_id, _, client) = resolve_platform_context(globals).await?;
    let source_env = client
        .get_environment(&org_id, &source_env_id)
        .await
        .context("inspect source environment")?;
    let source_name = environment_display_name(&source_env).to_owned();

    let paths = ResolvePaths::from_env(&OsEnv)?;
    let env_vars = OsEnv;
    let platform = resolve_platform(globals, &paths, &env_vars)?;
    let mesh = if create_mesh_needs_organization(
        &paths,
        &env_vars,
        &platform,
        plan.network.as_deref(),
        plan.no_network,
    )? {
        resolve_env_create_mesh_bootstrap(
            &paths,
            &env_vars,
            &platform,
            &org_id,
            args.yes,
            plan.network.as_deref(),
            plan.no_network,
        )?
    } else {
        if !plan.no_network {
            print_legacy_selection_notice(&paths.mesh_data_dir);
        }
        None
    };
    let network = if let Some(mesh) = mesh {
        require_cloud_network_membership(globals, &paths, &env_vars, &mesh).await?;
        Some(mesh.network_id)
    } else {
        None
    };

    let (
        project_spec,
        expected_profile_revision,
        confirm_personal_credentials,
        confirm_personal_secrets,
    ) = resolve_fork_sources(&platform, &client, &org_id, plan.sources).await?;

    let target_names = fork_target_names(
        &source_name,
        plan.name.as_deref(),
        plan.name_prefix.as_deref(),
        plan.count,
    )?;

    let caps = Capabilities::from_process(match args.output {
        OutputFormat::Text => OutputMode::Text,
        OutputFormat::Json => OutputMode::Machine,
    });

    let mut views = Vec::with_capacity(target_names.len());
    let mut created_names: Vec<String> = Vec::new();
    let waited = !args.no_wait;

    for target_name in target_names {
        let began = Instant::now();
        let input = ForkEnvironmentInput {
            source_environment_id: source_env.id.clone(),
            name: target_name.clone(),
            ttl_seconds: plan.ttl_seconds,
            project_spec: project_spec.clone(),
            expected_profile_revision,
            confirm_personal_credentials,
            confirm_personal_secrets,
            omit_application_previews: false,
            network: network.clone(),
            network_policy: plan.network_policy.clone(),
            request_id: Some(uuid::Uuid::new_v4().simple().to_string()),
            idle_stop_seconds: plan.idle_stop_seconds,
            idle_suspend_seconds: plan.idle_suspend_seconds,
            idle_hibernate_seconds: plan.idle_hibernate_seconds,
            labels: plan.labels.clone(),
        };

        let (admitted, operation_id) = match client
            .fork_environment_with_operation(&org_id, &input)
            .await
        {
            Ok(res) => res,
            Err(error) => {
                if !created_names.is_empty() {
                    eprintln!("Already created: {}.", created_names.join(", "));
                }
                return Err(fork_refused(error, &source_name, target_name.as_deref()));
            }
        };
        if args.output == OutputFormat::Text
            && let Some(op_id) = operation_id.as_deref()
        {
            eprintln!("Operation: {op_id}");
        }

        let fork_display_name = environment_display_name(&admitted).to_owned();
        if args.output == OutputFormat::Text
            && let Some(asked) = args.policy.as_deref()
        {
            report_create_policy_selection(
                asked,
                &fork_display_name,
                admitted.network_policy.as_ref(),
            );
        }

        let (final_env, total_ms) = if args.no_wait {
            (admitted, None)
        } else {
            let mut status = StatusLine::new(std::io::stderr(), &caps);
            let mut active_stage = format!("Forking {}", terminal_text(&fork_display_name));
            let _ = status.begin(&active_stage);
            let interrupted = InterruptNotice::new(
                Address::platform(admitted.host.as_ref().map(|h| h.name.as_str())),
                "fork",
                &fork_display_name,
            );
            let wait_result = Box::pin(unless_interrupted(true, async {
                poll_fork_ready(
                    &fork_display_name,
                    |label| {
                        let stage = format!("{label} ({})", terminal_text(&fork_display_name));
                        if active_stage != stage {
                            let _ = status.done(&active_stage);
                            active_stage = stage;
                            let _ = status.begin(&active_stage);
                        }
                    },
                    || client.get_environment(&org_id, &admitted.id),
                )
                .await
            }))
            .await;
            let settled = match wait_result {
                Some(Ok(env)) => {
                    let _ = status.clear();
                    env
                }
                Some(Err(error)) => {
                    let _ = status.fail(&active_stage);
                    if !created_names.is_empty() {
                        eprintln!("Already created: {}.", created_names.join(", "));
                    }
                    return Err(error);
                }
                None => {
                    let _ = status.clear();
                    if !created_names.is_empty() {
                        eprintln!("Already created: {}.", created_names.join(", "));
                    }
                    return Err(interrupted.error(true));
                }
            };
            let elapsed_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
            (settled, Some(elapsed_ms))
        };

        created_names.push(environment_display_name(&final_env).to_owned());
        views.push(PlatformForkView::new(
            final_env,
            &source_env.id,
            &source_name,
            total_ms,
            operation_id,
        ));
    }

    match args.output {
        OutputFormat::Json => {
            print_fork_json(&views, plan.count)?;
            for view in &views {
                let withheld = lifecycle::withheld::withheld_credentials(
                    &platform,
                    view.environment.source_selection.as_ref(),
                )
                .await;
                lifecycle::withheld::print_withheld(&withheld, &caps);
            }
        }
        OutputFormat::Text => {
            let style = caps.stdout_style();
            if views.len() == 1 {
                let view = &views[0];
                print!("{}", format_single_fork_text(view, waited, style));
                let withheld = lifecycle::withheld::withheld_credentials(
                    &platform,
                    view.environment.source_selection.as_ref(),
                )
                .await;
                lifecycle::withheld::print_withheld(&withheld, &caps);
                idle_stop::note_after_create(&view.environment, args.output);
            } else {
                println!(
                    "{}",
                    format_multi_fork_text(&views, &source_name, waited, style)
                );
                if let Some(first) = views.first() {
                    let withheld = lifecycle::withheld::withheld_credentials(
                        &platform,
                        first.environment.source_selection.as_ref(),
                    )
                    .await;
                    lifecycle::withheld::print_withheld(&withheld, &caps);
                }
            }
        }
    }
    Ok(())
}
