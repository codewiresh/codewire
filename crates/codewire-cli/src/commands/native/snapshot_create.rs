//! `cw create --local --snapshot` and `--checkpoint`: environments that start
//! from a local disk snapshot or a VM checkpoint instead of provisioning.

use super::*;

pub(super) async fn create_from_snapshot(
    globals: &Globals,
    args: EnvCreateArgs,
) -> anyhow::Result<()> {
    reject_snapshot_create_options(&args)?;
    host_support::require_local_vm_host()?;
    let client = native_boot_client().await?;
    // A fork of a VM checkpoint is created as a restore of its disk half,
    // which the supervisor resumes with the checkpoint's memory (#3046 R4).
    let fork = args.checkpoint.is_some();
    let snapshot = if let Some(selector) = args.checkpoint.as_deref().and_then(trimmed_str) {
        client
            .require_local_checkpoints()
            .map_err(|status| anyhow::anyhow!("{}", status.message()))?;
        anyhow::ensure!(
            args.cpu.is_none() && args.memory.is_none(),
            "a fork has its VM checkpoint's vCPUs and memory; a memory image cannot change shape"
        );
        let checkpoint = client
            .get_checkpoint(selector)
            .await
            .map_err(|status| anyhow::anyhow!("{}", status.message()))?;
        super::checkpoint::admit_fork(&client, &checkpoint, &args)?;
        checkpoint
            .snapshot
            .context("the supervisor described no VM checkpoint source")?
    } else {
        let selector = args
            .snapshot
            .as_deref()
            .and_then(trimmed_str)
            .context("name the snapshot to create from: --snapshot NAME")?
            .to_owned();
        client
            .require_local_snapshots()
            .map_err(|status| anyhow::anyhow!("{}", status.message()))?;
        client
            .get_snapshot(&selector)
            .await
            .map_err(|status| anyhow::anyhow!("{}", status.message()))?
    };
    let source_kind = if fork { "VM checkpoint" } else { "snapshot" };
    let existing = native_names().await;
    let names = snapshot_restore_names(
        &snapshot.name,
        args.name.as_deref(),
        args.name_prefix.as_deref(),
        args.count,
        &existing,
    )?;
    if snapshot.direct_mounts {
        if !args.share_mounts {
            anyhow::bail!(
                "the {source_kind} {} was taken from a VM that mounts host folders directly; an environment made from it mounts the same folders live, shared with every other one that does. Pass --share-mounts to accept that",
                terminal_text(&snapshot.name)
            );
        }
        eprintln!(
            "Warning: these environments mount the {source_kind} source's host folders directly and share them live."
        );
    }
    if snapshot.consistency == "crash" && !fork {
        eprintln!(
            "Note: snapshot {} holds what a power loss would have left (its VM was not shut down cleanly).",
            terminal_text(&snapshot.name)
        );
    }
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let mut spec: codewire_project::ProjectSpec =
        serde_json::from_slice(&snapshot.project_spec_json)
            .context("read the snapshot's project")?;
    let spec_resources = (
        spec.resources
            .cpu_millicores
            .map(|millicores| millicores / 1_000)
            .context("the snapshot's project names no CPU count")?,
        spec.resources
            .memory_mib
            .and_then(|memory| u32::try_from(memory).ok())
            .context("the snapshot's project names no memory size")?,
        spec.resources
            .disk_gib
            .and_then(|disk| disk.checked_mul(1024 * 1024 * 1024))
            .context("the snapshot's project names no disk size")?,
    );
    // The same source resolution as `cw create`: the snapshot's selectors are
    // only names, resolved here under this host's current sign-ins.
    let mut credentials = connect_native_credential_authority_if_required(
        native_project_requires_credential_authority(&spec),
        connect_local_credential_authority_for_boot,
    )
    .await?;
    let selected = sources::resolve_requested_sources(
        globals,
        &paths,
        &env,
        credentials.as_mut(),
        &mut spec,
        sources::SourceChanges::all(),
    )
    .await?;
    if native_project_requires_credential_authority(&spec) {
        sources::confirm_create_sources(&names[0], &spec, &selected, args.yes, args.output)?;
    }
    let account = sources::signed_in_account(globals, &paths, &env);
    let vcpus = match args.cpu.as_deref() {
        Some(value) => local_vm_vcpus(value)?,
        None => snapshot.vcpus,
    };
    let memory_mib = match args.memory.as_deref() {
        Some(value) => parse_native_memory(value)?,
        None => snapshot.memory_mib,
    };
    let (project_spec_json, project_spec_sha256) = canonical_native_project_intent(
        spec.clone(),
        spec_resources.0,
        spec_resources.1,
        spec_resources.2,
    )?;
    let network_policy = match args.policy.as_deref() {
        Some(policy) => policy.to_owned(),
        None if matches!(snapshot.network_policy.as_str(), "" | "open") => String::new(),
        None => snapshot.network_policy.clone(),
    };
    if !network_policy.is_empty() {
        client
            .require_network_policy_selection()
            .map_err(|status| anyhow::anyhow!("{}", status.message()))?;
    }
    let mesh_project = NativeProjectPlan {
        spec: spec.clone(),
        host_ports: Vec::new(),
        local_mounts: Vec::new(),
        vm_only: Vec::new(),
        vm_only_notes: Vec::new(),
        vcpus: None,
        memory_mib: None,
        disk_bytes: None,
        working_directory_explicit: false,
        path_mode: None,
        idle_suspend_seconds: None,
        idle_hibernate_seconds: None,
    };
    // Each takes only the labels this create names, never the source's.
    let labels: std::collections::HashMap<String, String> =
        super::super::labels::labels_from_args(&args.labels)?
            .into_iter()
            .collect();
    let mut requests = Vec::new();
    for name in &names {
        let mesh = resolve_native_mesh_attachment(
            &paths,
            &env,
            name,
            &mesh_project,
            RequestedNativeMesh {
                network: args.network.as_deref(),
                access: args.network_access.map(|access| access.as_str()),
                disable: args.no_network,
            },
            MeshJoinConsent::from_process(args.yes),
        )?;
        requests.push(v1::CreateEnvironmentRequest {
            name: name.clone(),
            source_path: snapshot.source_path.clone(),
            vcpus: spec_resources.0,
            memory_mib: spec_resources.1,
            disk_bytes: spec_resources.2,
            docker_disk_bytes: snapshot.docker_disk_bytes,
            request_id: Uuid::new_v4().to_string(),
            project_spec_json: project_spec_json.clone(),
            project_spec_sha256: project_spec_sha256.clone(),
            implicit_path_mode: snapshot.implicit_path_mode.clone(),
            local_mounts: snapshot.local_mounts.clone(),
            host_ports: Vec::new(),
            mesh,
            access_profile_id: selected
                .profile
                .as_ref()
                .map(|profile| profile.id.clone())
                .unwrap_or_default(),
            access_profile_revision: selected
                .profile
                .as_ref()
                .map(|profile| profile.revision)
                .unwrap_or_default(),
            access_profile_reference: selected
                .profile
                .as_ref()
                .map(|profile| profile.reference.clone())
                .unwrap_or_default(),
            platform_source_authority: selected.platform.clone(),
            implicit_vm_only: snapshot.implicit_vm_only.clone(),
            network_policy: network_policy.clone(),
            snapshot: Some(snapshot_restore::request(
                &args,
                &snapshot.id,
                (vcpus, memory_mib),
                &account,
            )),
            idle_suspend_seconds: 0,
            idle_hibernate_seconds: 0,
            labels: labels.clone(),
            host_credential_bridge: None,
            nested_kvm: false,
        });
    }
    if matches!(args.output, OutputFormat::Text) {
        eprintln!(
            "Creating {} from {source_kind} {} ({}, {} vCPU, {} MiB)...",
            names
                .iter()
                .map(|name| terminal_text(name))
                .collect::<Vec<_>>()
                .join(", "),
            terminal_text(&snapshot.name),
            snapshot.mode,
            vcpus,
            memory_mib
        );
    }
    let started = std::time::Instant::now();
    let mut clients = Vec::new();
    for _ in &requests {
        clients.push(native_boot_client().await?);
    }
    use futures::StreamExt as _;
    let snapshot_name = snapshot.name.clone();
    let outcomes = futures::stream::iter(clients.into_iter().zip(requests))
        .map(|(mut client, request)| async move {
            let begun = std::time::Instant::now();
            let result = client.create_observed(request.clone(), &mut |_| {}).await;
            (request, result, begun.elapsed())
        })
        .buffer_unordered(SNAPSHOT_RESTORE_PARALLELISM)
        .collect::<Vec<_>>()
        .await;
    let mut created = Vec::new();
    let mut failures = Vec::new();
    for (request, result, elapsed) in outcomes {
        match result {
            Ok(environment) => {
                sources::validate_created_environment(&environment, &request)?;
                if matches!(args.output, OutputFormat::Text) {
                    println!(
                        "Created {} from {source_kind} {} in {:.1} s",
                        terminal_text(&environment.name),
                        terminal_text(&snapshot_name),
                        elapsed.as_secs_f64()
                    );
                }
                created.push(SnapshotRestoreResult {
                    name: environment.name,
                    id: environment.id,
                    snapshot: snapshot_name.clone(),
                    state: "running".to_owned(),
                    seconds: elapsed.as_secs_f64(),
                });
            }
            Err(status) => failures.push(
                lifecycle::lifecycle_failure(
                    "create",
                    &request.name,
                    None,
                    native_status(status),
                    false,
                )
                .await,
            ),
        }
    }
    match args.output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&created)?),
        OutputFormat::Text if created.len() > 1 => println!(
            "{} environments from {source_kind} {} in {:.1} s",
            created.len(),
            terminal_text(&snapshot_name),
            started.elapsed().as_secs_f64()
        ),
        OutputFormat::Text => {}
    }
    if let Some(first) = failures.into_iter().next() {
        return Err(first);
    }
    Ok(())
}
