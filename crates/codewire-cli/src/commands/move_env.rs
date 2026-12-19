//! `cw move ENV --to <TARGET>`: move an environment between hosts
//! (`docs/journeys/local-vm-export.md`).
//!
//! v1 supports moving a local VM to Codewire Cloud (`--to cloud`) while
//! keeping the source local VM intact and stopped. `--to local` and
//! `--to host:<NAME>` are parsed in the same target grammar and fail fast
//! until reverse and host-to-host transfers land.

mod transfer;

#[cfg(test)]
mod tests;

use super::*;
use crate::commands::progress::terminal_text;
use crate::output::{Capabilities, OutputMode, Status, Style};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::presentation::{CreateEnvironmentImportSpec, CreateEnvironmentRequest};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use transfer::{
    ClientImportTransport, ResumeRecord, TransferConfig, TransferProgress, TransferRequest,
    check_resumable_import, execute_import_transfer, format_bytes, resume_record_path,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
const GIB: u64 = 1024 * 1024 * 1024;

/// Destination placement/host for `cw move`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MoveTarget {
    Cloud,
    Local,
    Host(String),
}

impl MoveTarget {
    pub(crate) fn parse(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("cloud") {
            return Ok(Self::Cloud);
        }
        if trimmed.eq_ignore_ascii_case("local") {
            return Ok(Self::Local);
        }
        if let Some(host) = trimmed
            .strip_prefix("host:")
            .or_else(|| trimmed.strip_prefix("HOST:"))
        {
            let host = host.trim();
            anyhow::ensure!(
                !host.is_empty(),
                "invalid --to target `{}`: expected `host:<NAME>` with a non-empty host name",
                terminal_text(trimmed)
            );
            return Ok(Self::Host(host.to_owned()));
        }
        anyhow::bail!(
            "unsupported --to target `{}`: expected `cloud`, `local`, or `host:<NAME>`",
            terminal_text(trimmed)
        );
    }
}

/// Resolve O1 (`--include-home` default): matching architecture (`x86_64` ->
/// `x86_64`) defaults to `true`; cross-architecture (`aarch64` -> `x86_64`)
/// defaults to `false`. Explicit flags always win.
pub(crate) fn resolve_include_home(
    include_home: bool,
    no_include_home: bool,
    source_arch: &str,
    target_arch: &str,
) -> bool {
    if include_home {
        true
    } else if no_include_home {
        false
    } else {
        source_arch.eq_ignore_ascii_case(target_arch)
    }
}

/// Pre-flight plan computed before mutating the source VM or touching the
/// destination host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MovePlan {
    pub(crate) source_name: String,
    pub(crate) destination_name: String,
    pub(crate) source_arch: String,
    pub(crate) target_arch: String,
    pub(crate) include_home: bool,
    pub(crate) exclude_ssh_private_keys: bool,
    pub(crate) include_mounts: bool,
    pub(crate) stop_source: bool,
    pub(crate) source_running: bool,
    pub(crate) notes: Vec<String>,
}

impl MovePlan {
    pub(crate) fn render(&self, style: Style) -> String {
        let mut out = String::new();
        let areas = if self.include_home {
            "/workspace, /home/codewire (scrubbed)"
        } else {
            "/workspace only"
        };
        out.push_str(&format!(
            "{} Move plan: local VM {} ({}) {} cloud Sandbox {} ({})\n",
            style.status(Status::Next),
            terminal_text(&self.source_name),
            terminal_text(&self.source_arch),
            style.glyph(Status::Next),
            terminal_text(&self.destination_name),
            terminal_text(&self.target_arch),
        ));
        out.push_str(&format!("  Included areas: {areas}\n"));
        out.push_str(&format!(
            "  SSH private keys (~/.ssh/id_*): {}\n",
            if self.exclude_ssh_private_keys {
                "excluded (bind an SSH key credential in your Codewire account)"
            } else {
                "included (--include-ssh-keys)"
            }
        ));
        out.push_str(&format!(
            "  Host-mounted folders: {}\n",
            if self.include_mounts {
                "materialized into /workspace (--include-mounts)"
            } else {
                "skipped (pass --include-mounts to include)"
            }
        ));
        if self.source_running {
            out.push_str(&format!(
                "  Source VM state: running ({})\n",
                if self.stop_source {
                    "will be stopped cleanly before capture; source VM is kept"
                } else {
                    "pass --stop or stop it first"
                }
            ));
        } else {
            out.push_str("  Source VM state: stopped (kept intact)\n");
        }
        for note in &self.notes {
            out.push_str(&format!(
                "{} {}\n",
                style.status(Status::Attention),
                terminal_text(note)
            ));
        }
        out
    }
}

pub(crate) async fn handle_move(globals: &Globals, args: MoveArgs) -> anyhow::Result<()> {
    let target = MoveTarget::parse(&args.to)?;
    match target {
        MoveTarget::Local => {
            anyhow::bail!("moving to a local VM is not supported yet");
        }
        MoveTarget::Host(ref host) => {
            anyhow::bail!(
                "moving to host:{} is not supported yet",
                terminal_text(host)
            );
        }
        MoveTarget::Cloud => {}
    }

    let environment = flat::select_environment(
        "move",
        args.environment.clone(),
        args.in_environment.clone(),
        &[],
    )?
    .ok_or_else(|| {
        anyhow::anyhow!(
            "missing environment: `cw move ENV --to cloud` moves a local VM into Codewire Cloud"
        )
    })?;

    match resolve_unified_environment_target(globals, globals.placement, &environment, "move")
        .await?
    {
        UnifiedEnvironmentTarget::Platform(_) => {
            anyhow::bail!(
                "moving a cloud environment is not supported yet (v1 moves local VMs to --to cloud)"
            );
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        UnifiedEnvironmentTarget::NativeLocal(name) => {
            handle_move_local_to_cloud(globals, args, &name).await
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn handle_move_local_to_cloud(
    globals: &Globals,
    args: MoveArgs,
    name: &str,
) -> anyhow::Result<()> {
    let env = get_native_environment(name).await?;
    let plan = build_move_plan(&env, &args);
    let caps = Capabilities::from_process(OutputMode::Text);

    if args.dry_run {
        print!("{}", plan.render(caps.stdout_style()));
        return Ok(());
    }

    if plan.source_running && !args.stop {
        anyhow::bail!(
            "local VM {} is running; stop it first (`cw --local stop {}`) or pass --stop",
            terminal_text(&env.name),
            terminal_text(&env.name),
        );
    }

    // Resolve cloud authentication and organization before mutating or
    // capturing the local VM so a signed-out user fails fast.
    let cloud_globals = globals.with_org(args.org.clone());
    let (org_id, _, client) = resolve_platform_context(&cloud_globals).await?;

    let stderr_style = caps.stderr_style();
    eprint!("{}", plan.render(stderr_style));

    if plan.source_running {
        eprintln!(
            "{} Stopping local VM {}…",
            stderr_style.status(Status::Active),
            terminal_text(&env.name)
        );
        let mut native = super::native::native_client().await?;
        native.stop(&env.name).await.map_err(|status| {
            anyhow::anyhow!("stop local VM {}: {}", env.name, status.message())
        })?;
        eprintln!(
            "{} Local VM {} stopped (kept intact)",
            stderr_style.status(Status::Done),
            terminal_text(&env.name)
        );
    }

    let runtime_config = super::native::native_runtime_config()?;
    let exports_dir = codewire_local_vmm::export_archive::exports_dir(&runtime_config.root);
    let resume_path = resume_record_path(&exports_dir, &env.id, &org_id, &plan.destination_name);
    let transport = ClientImportTransport::new(&client);

    let resumable = check_resumable_import(
        &transport,
        &exports_dir,
        &env.id,
        &org_id,
        &plan.destination_name,
        plan.include_home,
        plan.exclude_ssh_private_keys,
    )
    .await?;

    let (record, archive_path, create_request, initial_status) = if let Some(found) = resumable {
        let archive = codewire_local_vmm::export_archive::archive_path(
            &exports_dir,
            found.record.operation_id,
        );
        (found.record, archive, None, Some(found.status))
    } else {
        let source_vm_id = uuid::Uuid::parse_str(&env.id)
            .with_context(|| format!("local VM {} has an invalid UUID {}", env.name, env.id))?;
        let source_state_disk = codewire_local_vmm::export_archive::local_vm_state_disk_path(
            &runtime_config.root,
            source_vm_id,
        );
        let operation_id = uuid::Uuid::new_v4();
        let request_id = format!("move-{}", operation_id.simple());

        eprintln!(
            "{} Capturing scrubbed archive from local VM {}…",
            stderr_style.status(Status::Active),
            terminal_text(&env.name)
        );
        let manifest = codewire_local_vmm::export_archive::capture_local_vm_archive(
            &codewire_local_vmm::export_archive::CaptureLocalVmRequest {
                state_root: &runtime_config.root,
                artifact_root: &runtime_config.artifact_root,
                artifact_lock: &runtime_config.artifact_lock,
                exports_dir: &exports_dir,
                source_state_disk: &source_state_disk,
                operation_id,
                source_environment_id: source_vm_id,
                source_arch: &plan.source_arch,
                include_home: plan.include_home,
                exclude_ssh_private_keys: plan.exclude_ssh_private_keys,
                max_compressed_bytes:
                    codewire_local_vmm::export_archive::DEFAULT_MAX_EXPORT_COMPRESSED_BYTES,
                max_uncompressed_bytes:
                    codewire_local_vmm::export_archive::DEFAULT_MAX_EXPORT_UNCOMPRESSED_BYTES,
            },
        )
        .await
        .context("capture local VM archive")?;

        eprintln!(
            "{} Captured {} ({} uncompressed, {} entries)",
            stderr_style.status(Status::Done),
            format_bytes(manifest.compressed_bytes),
            format_bytes(manifest.uncompressed_bytes),
            manifest.entry_count,
        );
        for excluded in &manifest.excluded_ssh_keys {
            eprintln!(
                "{} Excluded SSH private key: {}",
                stderr_style.status(Status::Attention),
                terminal_text(excluded)
            );
        }
        for warning in &manifest.sensitive_warnings {
            eprintln!(
                "{} {}",
                stderr_style.status(Status::Attention),
                terminal_text(warning)
            );
        }

        let create_req = build_cloud_create_request(&env, &args, &plan, &manifest, &request_id)?;
        let archive =
            codewire_local_vmm::export_archive::archive_path(&exports_dir, manifest.operation_id);
        let record = ResumeRecord {
            operation_id: manifest.operation_id,
            source_environment_id: env.id.clone(),
            org_id: org_id.clone(),
            environment_id: String::new(),
            destination_name: plan.destination_name.clone(),
            request_id,
            archive_sha256: manifest.archive_sha256,
            compressed_bytes: manifest.compressed_bytes,
            uncompressed_bytes: manifest.uncompressed_bytes,
            entry_count: manifest.entry_count,
            include_home: manifest.include_home,
            exclude_ssh_private_keys: plan.exclude_ssh_private_keys,
            source_arch: manifest.source_arch,
        };
        (record, archive, Some(create_req), None)
    };

    let operation_id = record.operation_id;
    let ready_env = execute_import_transfer(
        &transport,
        TransferRequest {
            org_id: &org_id,
            archive_path: &archive_path,
            resume_path: &resume_path,
            record,
            create_request: create_request.as_ref(),
            initial_status,
            config: TransferConfig::default(),
        },
        |event| render_transfer_progress(stderr_style, &event),
    )
    .await?;

    let _ = codewire_local_vmm::export_archive::remove_export_archive(&exports_dir, operation_id);

    let dest_display = ready_env.name.as_deref().unwrap_or(&plan.destination_name);
    let stdout_style = caps.stdout_style();
    println!(
        "{} Moved local VM {} to cloud Sandbox {}",
        stdout_style.status(Status::Done),
        terminal_text(&env.name),
        terminal_text(dest_display),
    );
    println!(
        "{} cw --cloud shell {}",
        stdout_style.status(Status::Next),
        terminal_text(dest_display),
    );
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn build_move_plan(
    env: &codewire_local_vmm::control::v1::Environment,
    args: &MoveArgs,
) -> MovePlan {
    let source_arch = std::env::consts::ARCH.to_owned();
    let target_arch = "x86_64".to_owned();
    let include_home = resolve_include_home(
        args.include_home,
        args.no_include_home,
        &source_arch,
        &target_arch,
    );
    let source_running = matches!(
        codewire_local_vmm::control::v1::EnvironmentState::try_from(env.state),
        Ok(codewire_local_vmm::control::v1::EnvironmentState::Running
            | codewire_local_vmm::control::v1::EnvironmentState::Starting)
    );

    let mut notes = Vec::new();
    if source_arch != target_arch {
        if include_home {
            notes.push(format!(
                "Cross-architecture move ({source_arch} -> {target_arch}) with --include-home: compiled binaries under /home/codewire may not execute on {target_arch}"
            ));
        } else {
            notes.push(format!(
                "Cross-architecture move ({source_arch} -> {target_arch}): /home/codewire skipped by default (pass --include-home to include)"
            ));
        }
    }
    if env.workspace_input_count > 0 && !args.include_mounts {
        notes.push(
            "Host-mounted folders are skipped by default; pass --include-mounts to copy them into /workspace"
                .to_owned(),
        );
    }
    if !env.host_ports.is_empty() {
        notes.push(
            "Local host port bindings (127.0.0.1) do not transfer to cloud Sandboxes".to_owned(),
        );
    }
    if let Ok(spec) = super::export::saved_local_spec(env) {
        let local_cred = spec
            .credentials
            .as_ref()
            .is_some_and(|b| b.profile.starts_with("local:"));
        let local_sec = spec.secrets.project.starts_with("local:");
        if (local_cred && args.profile.is_none()) || (local_sec && args.secrets.is_none()) {
            notes.push(
                "Local-only `local:` credential/secret references do not transfer to cloud Sandboxes; pass --profile or --secrets to bind cloud equivalents"
                    .to_owned(),
            );
        }
    }

    MovePlan {
        source_name: env.name.clone(),
        destination_name: args.name.clone().unwrap_or_else(|| env.name.clone()),
        source_arch,
        target_arch,
        include_home,
        exclude_ssh_private_keys: !args.include_ssh_keys,
        include_mounts: args.include_mounts,
        stop_source: args.stop,
        source_running,
        notes,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn build_cloud_create_request(
    env: &codewire_local_vmm::control::v1::Environment,
    args: &MoveArgs,
    plan: &MovePlan,
    manifest: &codewire_local_vmm::export_archive::ExportArchiveManifest,
    request_id: &str,
) -> anyhow::Result<CreateEnvironmentRequest> {
    let mut spec = super::export::saved_local_spec(env)?;
    spec.environment.clear();
    if let Some(ref profile) = args.profile {
        spec.credentials = Some(codewire_project::CredentialBinding {
            profile: profile.clone(),
        });
    } else if spec
        .credentials
        .as_ref()
        .is_some_and(|b| b.profile.starts_with("local:"))
    {
        spec.credentials = None;
    }
    if let Some(ref project) = args.secrets {
        spec.secrets.project = project.clone();
    } else if spec.secrets.project.starts_with("local:") {
        spec.secrets.project.clear();
    }

    spec.resources = codewire_project::ResourceSpec {
        cpu_millicores: args
            .cpu_millicores
            .or_else(|| (env.vcpus > 0).then(|| env.vcpus.saturating_mul(1000))),
        memory_mib: args
            .memory_mb
            .map(u64::from)
            .or_else(|| (env.memory_mib > 0).then_some(u64::from(env.memory_mib))),
        disk_gib: args
            .disk_gb
            .map(u64::from)
            .or_else(|| (env.disk_bytes >= GIB).then_some(env.disk_bytes / GIB)),
    };

    Ok(CreateEnvironmentRequest {
        name: Some(plan.destination_name.clone()),
        isolation_tier: "standard".to_owned(),
        project_spec: spec,
        network: args.network.clone(),
        network_policy: args.policy.clone(),
        region: args.region.clone(),
        request_id: Some(request_id.to_owned()),
        import_spec: Some(CreateEnvironmentImportSpec {
            archive_sha256: manifest.archive_sha256.clone(),
            compressed_bytes: manifest.compressed_bytes,
            uncompressed_bytes: manifest.uncompressed_bytes,
            entry_count: manifest.entry_count,
            include_home: manifest.include_home,
            source_arch: manifest.source_arch.clone(),
        }),
        ..Default::default()
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn render_transfer_progress(style: Style, event: &TransferProgress) {
    match event {
        TransferProgress::Resuming {
            environment_id,
            received_bytes,
            total_bytes,
        } => {
            let short_id = &environment_id[..environment_id.len().min(12)];
            eprintln!(
                "{} Resuming upload to cloud Sandbox {} ({} / {})…",
                style.status(Status::Active),
                terminal_text(short_id),
                format_bytes(*received_bytes),
                format_bytes(*total_bytes),
            );
        }
        TransferProgress::Created { environment_id } => {
            let short_id = &environment_id[..environment_id.len().min(12)];
            eprintln!(
                "{} Provisioned cloud Sandbox {} in import mode",
                style.status(Status::Done),
                terminal_text(short_id),
            );
        }
        TransferProgress::UploadedPart {
            received_bytes,
            total_bytes,
        } => {
            let pct = (*received_bytes)
                .saturating_mul(100)
                .checked_div(*total_bytes)
                .unwrap_or(100);
            eprintln!(
                "{} Uploaded {} / {} ({pct}%)",
                style.status(Status::Active),
                format_bytes(*received_bytes),
                format_bytes(*total_bytes),
            );
        }
        TransferProgress::Completing => {
            eprintln!(
                "{} Finalizing archive upload…",
                style.status(Status::Active)
            );
        }
        TransferProgress::Hydrating => {
            eprintln!(
                "{} Verifying and hydrating archive inside destination VM…",
                style.status(Status::Active)
            );
        }
        TransferProgress::WaitingReady => {
            eprintln!(
                "{} Starting destination cloud Sandbox…",
                style.status(Status::Active)
            );
        }
    }
}
