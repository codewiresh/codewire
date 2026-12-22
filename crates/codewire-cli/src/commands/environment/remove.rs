//! `cw rm ENV` in the cloud, plus `cw rm --all` across local or cloud
//! environments (#2900).

use std::collections::HashSet;
use std::future::Future;

use super::*;

/// Prints the `cw rm --if-exists` result when the named environment is already
/// absent, and returns `Ok(())`.
pub(crate) fn print_already_absent(requested: &str, output: OutputFormat) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "environment": requested,
                    "deleted": false,
                    "not_found": true,
                }))?
            );
        }
        OutputFormat::Text => {
            print!(
                "{}",
                super::lifecycle_output::already_absent_line(&super::progress::terminal_text(
                    requested
                ))
            );
        }
    }
    Ok(())
}

/// `cw rm ENV` in the cloud: the confirmation, the removal and its result.
pub(super) async fn remove(
    platform: &config::ResolvedPlatformConfig,
    config_dir: &Path,
    environment_client: &EnvironmentClient,
    org_id: &str,
    args: EnvDeleteArgs,
) -> anyhow::Result<()> {
    let requested = args
        .environment
        .as_deref()
        .context("an environment name or ID is required")?;
    let environment_id = match resolve_environment_id(environment_client, org_id, requested).await {
        Ok(environment_id) => environment_id,
        Err(error)
            if args.if_exists && super::lifecycle_output::is_environment_not_found(&error) =>
        {
            return print_already_absent(requested, args.output);
        }
        Err(error) => return Err(error),
    };
    let caps = super::lifecycle_output::capabilities(args.output);
    let shown = display_name_for(
        environment_client,
        org_id,
        &environment_id,
        requested,
        &caps,
    )
    .await;
    let name = shown.name.clone();
    // Machine output names the environment by its ID; a refusal names
    // it as people do.
    let asked = if caps.is_machine() && !args.yes {
        display_name_for(
            environment_client,
            org_id,
            &environment_id,
            requested,
            &super::lifecycle_output::capabilities(OutputFormat::Text),
        )
        .await
    } else {
        shown.clone()
    };
    let base_place = super::lifecycle_output::platform_location_label(asked.host.as_deref());
    let place = match crate::commands::servers::multi_server_target_label(platform, config_dir) {
        Some(server) => format!("{base_place} on {server}"),
        None => base_place,
    };
    if !crate::commands::confirm_removal(&asked.name, &place, args.yes, args.output)? {
        return Ok(());
    }
    let mut line = StatusLine::new(std::io::stderr(), &caps);
    line.begin(REMOVING_LABEL)?;
    let Some(removal) = Box::pin(lifecycle::tick_while(
        &mut line,
        !caps.is_machine(),
        lifecycle::remove_cloud_environment(environment_client, org_id, &environment_id, &name),
    ))
    .await
    else {
        line.clear()?;
        return Err(InterruptNotice::new(VmLocation::Cloud, "removal", &name).error(false));
    };
    let removal = match removal {
        Ok(removal) => {
            line.clear()?;
            removal
        }
        Err(error) => {
            line.fail(REMOVING_LABEL)?;
            return Err(error);
        }
    };
    match args.output {
        OutputFormat::Json => print_env_delete_result(
            requested,
            &environment_id,
            !matches!(removal, lifecycle::CloudRemoval::Scheduled { .. }),
        )?,
        OutputFormat::Text => removal.result(&name, shown.host.as_deref()).print(&caps),
    }
    Ok(())
}

/// What kind of environment a `--all` target represents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RemoveAllKind {
    LocalVm,
    Host,
    Cloud,
}

impl RemoveAllKind {
    fn label(self) -> &'static str {
        match self {
            Self::LocalVm => "local VM",
            Self::Host => "host",
            Self::Cloud => "cloud",
        }
    }
}

/// One existing environment in the chosen placement considered by `cw rm --all`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RemoveAllCandidate {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) state: String,
    pub(crate) kind: RemoveAllKind,
    pub(crate) protected: bool,
}

/// Environments chosen for `cw rm --all` after applying `--except`,
/// `--include-hosts`, and protection checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RemoveAllSelection {
    pub(crate) targets: Vec<RemoveAllCandidate>,
    pub(crate) skipped_hosts: usize,
    pub(crate) skipped_protected: usize,
    pub(crate) kept_except: usize,
}

/// Outcome of attempting to remove one environment in `cw rm --all`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct RemoveAllItemResult {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) kind: RemoveAllKind,
    pub(crate) removed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

/// Aggregate result of a `cw rm --all` run.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct RemoveAllReport {
    pub(crate) results: Vec<RemoveAllItemResult>,
}

impl RemoveAllReport {
    pub(crate) fn removed_count(&self) -> usize {
        self.results.iter().filter(|item| item.removed).count()
    }

    pub(crate) fn failed_count(&self) -> usize {
        self.results.iter().filter(|item| !item.removed).count()
    }
}

fn validate_remove_all_scope(
    placement: Option<EnvironmentPlacement>,
    include_hosts: bool,
) -> anyhow::Result<EnvironmentPlacement> {
    let Some(placement) = placement else {
        anyhow::bail!(
            "`cw rm --all` requires `--local` or `--cloud` so both placements are never removed implicitly"
        );
    };
    if include_hosts && placement == EnvironmentPlacement::Platform {
        anyhow::bail!("--include-hosts applies only to `--local`");
    }
    Ok(placement)
}

/// Selects the environments `cw rm --all` will remove (#2900).
///
/// Requires an explicit placement (`--local` or `--cloud`). Every `--except`
/// name must match an existing environment in that placement so a typo never
/// removes the environment the user meant to keep. Host environments are kept
/// unless `include_hosts` is true, and protected environments are skipped.
pub(crate) fn select_remove_all_targets(
    candidates: &[RemoveAllCandidate],
    placement: Option<EnvironmentPlacement>,
    except: &[String],
    include_hosts: bool,
) -> anyhow::Result<RemoveAllSelection> {
    let placement = validate_remove_all_scope(placement, include_hosts)?;
    let scope_label = match placement {
        EnvironmentPlacement::Local => "local",
        EnvironmentPlacement::Platform => "cloud",
    };

    let mut normalized_except = Vec::with_capacity(except.len());
    for raw in except {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            anyhow::bail!("--except requires a non-empty environment name or ID");
        }
        normalized_except.push(trimmed);
    }

    let mut missing_except = Vec::new();
    let mut kept_indices = HashSet::new();
    for needle in &normalized_except {
        let mut matched = false;
        for (index, candidate) in candidates.iter().enumerate() {
            if candidate.name == *needle || candidate.id == *needle {
                kept_indices.insert(index);
                matched = true;
            }
        }
        if !matched {
            missing_except.push(*needle);
        }
    }
    if !missing_except.is_empty() {
        let quoted: Vec<String> = missing_except
            .iter()
            .map(|name| format!("{name:?}"))
            .collect();
        match quoted.as_slice() {
            [single] => {
                anyhow::bail!(
                    "--except {single} did not match any {scope_label} environment; nothing was removed"
                )
            }
            many => {
                anyhow::bail!(
                    "--except names {} did not match any {scope_label} environment; nothing was removed",
                    many.join(", ")
                )
            }
        }
    }

    let mut targets = Vec::new();
    let mut skipped_hosts = 0;
    let mut skipped_protected = 0;
    let mut kept_except = 0;

    for (index, candidate) in candidates.iter().enumerate() {
        if kept_indices.contains(&index) {
            kept_except += 1;
            continue;
        }
        if candidate.kind == RemoveAllKind::Host && !include_hosts {
            skipped_hosts += 1;
            continue;
        }
        if candidate.protected {
            skipped_protected += 1;
            continue;
        }
        targets.push(candidate.clone());
    }

    Ok(RemoveAllSelection {
        targets,
        skipped_hosts,
        skipped_protected,
        kept_except,
    })
}

pub(crate) fn format_remove_all_targets_text(targets: &[RemoveAllCandidate]) -> String {
    let mut out = String::from("NAME\tTYPE\tSTATE\n");
    for target in targets {
        out.push_str(&format!(
            "{}\t{}\t{}\n",
            target.name,
            target.kind.label(),
            target.state
        ));
    }
    out
}

pub(crate) fn confirm_remove_all(
    question: &str,
    yes: bool,
    output: OutputFormat,
) -> anyhow::Result<bool> {
    if yes {
        return Ok(true);
    }
    if matches!(output, OutputFormat::Json) {
        anyhow::bail!(
            "nothing was removed: `cw rm --output json` never asks; add `--yes` to remove"
        );
    }
    confirm_bulk_deletion(BulkDeletion::Rm, question, false)
}

/// Removes each target one at a time, continuing past individual failures and
/// recording every outcome.
pub(crate) async fn run_remove_all<F, Fut>(
    targets: &[RemoveAllCandidate],
    output: OutputFormat,
    mut remove_one: F,
) -> RemoveAllReport
where
    F: FnMut(&RemoveAllCandidate) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let mut results = Vec::with_capacity(targets.len());
    for target in targets {
        match remove_one(target).await {
            Ok(()) => {
                if matches!(output, OutputFormat::Text) {
                    println!("Removed {} ({}).", target.name, target.kind.label());
                }
                results.push(RemoveAllItemResult {
                    id: target.id.clone(),
                    name: target.name.clone(),
                    kind: target.kind,
                    removed: true,
                    error: None,
                });
            }
            Err(error) => {
                let message = format!("{error:#}");
                if matches!(output, OutputFormat::Text) {
                    eprintln!("Failed to remove {}: {message}", target.name);
                }
                results.push(RemoveAllItemResult {
                    id: target.id.clone(),
                    name: target.name.clone(),
                    kind: target.kind,
                    removed: false,
                    error: Some(message),
                });
            }
        }
    }
    RemoveAllReport { results }
}

fn finish_remove_all_report(report: &RemoveAllReport, output: OutputFormat) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(report)?);
        }
        OutputFormat::Text => {
            let removed = report.removed_count();
            let failed = report.failed_count();
            if failed == 0 {
                println!("Removed {removed} environment(s).");
            }
        }
    }
    let failed = report.failed_count();
    if failed > 0 {
        anyhow::bail!(
            "failed to remove {failed} of {} environment(s)",
            report.results.len()
        );
    }
    Ok(())
}

/// `cw rm --local|--cloud --all [--except NAME ...] [--include-hosts] [--yes]`.
pub(super) async fn remove_all(
    globals: &Globals,
    placement: Option<EnvironmentPlacement>,
    args: EnvDeleteArgs,
) -> anyhow::Result<()> {
    let placement = validate_remove_all_scope(placement, args.include_hosts)?;
    match placement {
        EnvironmentPlacement::Local => remove_all_local(args).await,
        EnvironmentPlacement::Platform => remove_all_cloud(globals, args).await,
    }
}

async fn remove_all_local(args: EnvDeleteArgs) -> anyhow::Result<()> {
    let mut candidates = Vec::new();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        for environment in native_environments().await? {
            candidates.push(RemoveAllCandidate {
                id: environment.id,
                name: environment.name,
                state: native_state_label(environment.state).to_owned(),
                kind: RemoveAllKind::LocalVm,
                protected: false,
            });
        }
    }
    #[cfg(unix)]
    let hosts: Vec<HostEnvironment> = {
        let hosts = host_environments()?;
        for host in &hosts {
            candidates.push(RemoveAllCandidate {
                id: host.id.clone(),
                name: host.name.clone(),
                state: host.state.clone(),
                kind: RemoveAllKind::Host,
                protected: false,
            });
        }
        hosts
    };

    let selection = select_remove_all_targets(
        &candidates,
        Some(EnvironmentPlacement::Local),
        &args.except,
        args.include_hosts,
    )?;

    if selection.skipped_hosts > 0 && matches!(args.output, OutputFormat::Text) {
        eprintln!(
            "  Kept {} host environment(s) (pass --include-hosts to remove them).",
            selection.skipped_hosts
        );
    }

    if selection.targets.is_empty() {
        match args.output {
            OutputFormat::Json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&RemoveAllReport::default())?
                );
            }
            OutputFormat::Text => println!("No local environments to remove."),
        }
        return Ok(());
    }

    if !args.yes && matches!(args.output, OutputFormat::Text) {
        print!("{}", format_remove_all_targets_text(&selection.targets));
        println!();
    }
    let question = format!(
        "Remove {} local environment(s) and everything on their disks?",
        selection.targets.len()
    );
    if !confirm_remove_all(&question, args.yes, args.output)? {
        println!("Aborted.");
        return Ok(());
    }

    let report = run_remove_all(&selection.targets, args.output, |target| {
        #[cfg(unix)]
        let host_match = if target.kind == RemoveAllKind::Host {
            hosts.iter().find(|host| host.id == target.id).cloned()
        } else {
            None
        };
        let name = target.name.clone();
        let kind = target.kind;
        async move {
            match kind {
                RemoveAllKind::LocalVm => {
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    {
                        remove_native_environment_confirmed(&name).await
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                    {
                        let _ = name;
                        anyhow::bail!("local VMs are not available on this platform")
                    }
                }
                RemoveAllKind::Host => {
                    #[cfg(unix)]
                    {
                        let host = host_match.with_context(|| {
                            format!("host environment {name:?} no longer exists")
                        })?;
                        remove_host_environment_confirmed(host).await
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = name;
                        anyhow::bail!("host environments are not available on this platform")
                    }
                }
                RemoveAllKind::Cloud => unreachable!("local remove_all never selects cloud"),
            }
        }
    })
    .await;

    finish_remove_all_report(&report, args.output)
}

async fn remove_all_cloud(globals: &Globals, args: EnvDeleteArgs) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let platform = resolve_platform(globals, &paths, &env)?;
    let (org_id, _, environment_client) = resolve_platform_context(globals).await?;
    let environments = environment_client
        .list_environments(&org_id, false)
        .await
        .context("list environments")?;

    let candidates: Vec<RemoveAllCandidate> = environments
        .iter()
        .map(|environment| RemoveAllCandidate {
            id: environment.id.clone(),
            name: environment_display_name(environment).to_owned(),
            state: env_state_label(environment).to_owned(),
            kind: RemoveAllKind::Cloud,
            protected: environment.protected,
        })
        .collect();

    let selection = select_remove_all_targets(
        &candidates,
        Some(EnvironmentPlacement::Platform),
        &args.except,
        args.include_hosts,
    )?;
    if matches!(args.output, OutputFormat::Text) {
        print_env_bulk_skipped(selection.skipped_protected);
    }

    if selection.targets.is_empty() {
        match args.output {
            OutputFormat::Json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&RemoveAllReport::default())?
                );
            }
            OutputFormat::Text => println!("No cloud environments to remove."),
        }
        return Ok(());
    }

    if !args.yes && matches!(args.output, OutputFormat::Text) {
        print!("{}", format_remove_all_targets_text(&selection.targets));
        println!();
    }
    let server_suffix =
        super::servers::multi_server_target_label(&platform, &paths.platform_config_dir)
            .map(|label| format!(" on {label}"))
            .unwrap_or_default();
    let question = format!(
        "Remove {} cloud environment(s){server_suffix}?",
        selection.targets.len()
    );
    if !confirm_remove_all(&question, args.yes, args.output)? {
        println!("Aborted.");
        return Ok(());
    }

    let report = run_remove_all(&selection.targets, args.output, |target| {
        let client = &environment_client;
        let org_id = &org_id;
        let mesh_data_dir = &paths.mesh_data_dir;
        let id = target.id.clone();
        let name = target.name.clone();
        async move {
            lifecycle::remove_cloud_environment(client, org_id, &id, &name).await?;
            let _ = config::selection::clear_if(mesh_data_dir, |selection| {
                selection.location == config::selection::SelectionLocation::Cloud
                    && selection.id == id
            });
            Ok(())
        }
    })
    .await;

    finish_remove_all_report(&report, args.output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(name: &str, kind: RemoveAllKind, protected: bool) -> RemoveAllCandidate {
        RemoveAllCandidate {
            id: format!("id-{name}"),
            name: name.to_owned(),
            state: "running".to_owned(),
            kind,
            protected,
        }
    }

    #[test]
    fn remove_all_requires_an_explicit_placement() {
        let candidates = vec![candidate("a", RemoveAllKind::LocalVm, false)];
        let error = select_remove_all_targets(&candidates, None, &[], false).unwrap_err();
        assert!(
            error.to_string().contains("--local") && error.to_string().contains("--cloud"),
            "{error}"
        );
    }

    #[test]
    fn remove_all_rejects_include_hosts_with_cloud() {
        let candidates = vec![candidate("a", RemoveAllKind::Cloud, false)];
        let error =
            select_remove_all_targets(&candidates, Some(EnvironmentPlacement::Platform), &[], true)
                .unwrap_err();
        assert!(error.to_string().contains("--include-hosts"), "{error}");
    }

    #[test]
    fn remove_all_errors_on_missing_except_name() {
        let candidates = vec![
            candidate("my-vm", RemoveAllKind::LocalVm, false),
            candidate("work", RemoveAllKind::LocalVm, false),
        ];
        let error = select_remove_all_targets(
            &candidates,
            Some(EnvironmentPlacement::Local),
            &["my-vm".to_owned(), "typo-vm".to_owned()],
            false,
        )
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("typo-vm"), "{message}");
        assert!(message.contains("nothing was removed"), "{message}");
    }

    #[test]
    fn remove_all_keeps_except_and_skips_hosts_unless_included() {
        let candidates = vec![
            candidate("my-vm", RemoveAllKind::LocalVm, false),
            candidate("scratch", RemoveAllKind::LocalVm, false),
            candidate("work", RemoveAllKind::LocalVm, false),
            candidate("my-host", RemoveAllKind::Host, false),
        ];

        let selection = select_remove_all_targets(
            &candidates,
            Some(EnvironmentPlacement::Local),
            &["my-vm".to_owned(), "work".to_owned()],
            false,
        )
        .unwrap();
        let names: Vec<&str> = selection.targets.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["scratch"]);
        assert_eq!(selection.skipped_hosts, 1);
        assert_eq!(selection.kept_except, 2);

        let with_hosts = select_remove_all_targets(
            &candidates,
            Some(EnvironmentPlacement::Local),
            &["my-vm".to_owned()],
            true,
        )
        .unwrap();
        let names: Vec<&str> = with_hosts.targets.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["scratch", "work", "my-host"]);
        assert_eq!(with_hosts.skipped_hosts, 0);
    }

    #[test]
    fn remove_all_skips_protected_cloud_environments() {
        let candidates = vec![
            candidate("prod-box", RemoveAllKind::Cloud, false),
            candidate("guarded", RemoveAllKind::Cloud, true),
            candidate("temp", RemoveAllKind::Cloud, false),
        ];
        let selection = select_remove_all_targets(
            &candidates,
            Some(EnvironmentPlacement::Platform),
            &["prod-box".to_owned()],
            false,
        )
        .unwrap();
        let names: Vec<&str> = selection.targets.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["temp"]);
        assert_eq!(selection.skipped_protected, 1);
    }

    #[tokio::test]
    async fn remove_all_continues_past_partial_failure_and_returns_error() {
        let targets = vec![
            candidate("first", RemoveAllKind::LocalVm, false),
            candidate("broken", RemoveAllKind::LocalVm, false),
            candidate("third", RemoveAllKind::LocalVm, false),
        ];
        let mut attempted = Vec::new();
        let report = run_remove_all(&targets, OutputFormat::Json, |target| {
            attempted.push(target.name.clone());
            let name = target.name.clone();
            async move {
                if name == "broken" {
                    anyhow::bail!("simulated delete failure");
                }
                Ok(())
            }
        })
        .await;

        assert_eq!(attempted, vec!["first", "broken", "third"]);
        assert_eq!(report.removed_count(), 2);
        assert_eq!(report.failed_count(), 1);
        assert_eq!(report.results[1].name, "broken");
        assert!(!report.results[1].removed);
        assert_eq!(
            report.results[1].error.as_deref(),
            Some("simulated delete failure")
        );

        let err = finish_remove_all_report(&report, OutputFormat::Json).unwrap_err();
        assert!(err.to_string().contains("failed to remove 1 of 3"), "{err}");
    }

    #[test]
    fn confirm_remove_all_refuses_json_without_yes() {
        let err = confirm_remove_all("Remove 2?", false, OutputFormat::Json).unwrap_err();
        assert!(err.to_string().contains("--yes"), "{err}");
        assert!(confirm_remove_all("Remove 2?", true, OutputFormat::Json).unwrap());
    }

    #[tokio::test]
    async fn cloud_remove_if_exists_succeeds_on_missing_and_preserves_other_errors() {
        use buffa::Message as _;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/ListEnvironments"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        codewire_client::ListEnvironmentsResponse::default().encode_to_vec(),
                    ),
            )
            .mount(&server)
            .await;

        let platform =
            config::ResolvedPlatformConfig::static_token(server.uri(), "test-token", false, None);
        let client = EnvironmentClient::new(&platform).unwrap();
        let config_dir = Path::new("/nonexistent");

        // Without --if-exists, missing environment fails with exit code 3.
        let err = remove(
            &platform,
            config_dir,
            &client,
            "org-1",
            EnvDeleteArgs {
                environment: Some("missing-env".to_owned()),
                all: false,
                except: Vec::new(),
                include_hosts: false,
                if_exists: false,
                yes: true,
                output: OutputFormat::Json,
            },
        )
        .await
        .unwrap_err();
        assert!(super::lifecycle_output::is_environment_not_found(&err));
        assert_eq!(
            crate::failure_exit_code(&err),
            super::lifecycle_output::ENVIRONMENT_NOT_FOUND_EXIT_CODE
        );

        // With --if-exists, missing environment succeeds without prompting even when --yes is false.
        remove(
            &platform,
            config_dir,
            &client,
            "org-1",
            EnvDeleteArgs {
                environment: Some("missing-env".to_owned()),
                all: false,
                except: Vec::new(),
                include_hosts: false,
                if_exists: true,
                yes: false,
                output: OutputFormat::Json,
            },
        )
        .await
        .unwrap();

        // Auth/server errors are never masked by --if-exists and keep exit code 1.
        let failing_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/ListEnvironments"))
            .respond_with(
                ResponseTemplate::new(500)
                    .insert_header("content-type", "application/json")
                    .set_body_json(serde_json::json!({
                        "code": "internal",
                        "message": "backend unavailable"
                    })),
            )
            .mount(&failing_server)
            .await;
        let failing_platform = config::ResolvedPlatformConfig::static_token(
            failing_server.uri(),
            "test-token",
            false,
            None,
        );
        let failing_client = EnvironmentClient::new(&failing_platform).unwrap();
        let err = remove(
            &failing_platform,
            config_dir,
            &failing_client,
            "org-1",
            EnvDeleteArgs {
                environment: Some("missing-env".to_owned()),
                all: false,
                except: Vec::new(),
                include_hosts: false,
                if_exists: true,
                yes: true,
                output: OutputFormat::Text,
            },
        )
        .await
        .unwrap_err();
        assert!(!super::lifecycle_output::is_environment_not_found(&err));
        assert_eq!(crate::failure_exit_code(&err), 1);
    }
}
