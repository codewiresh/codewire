//! `cw checkpoint`: VM checkpoints of running local VMs (#3046 R4) and
//! hosted `standard` cloud Sandboxes (#6819). A VM checkpoint saves a running
//! VM's memory, device state and disks at one instant for in-place restore.

// VM checkpoints run on Linux and macOS, so most of this module is unused on
// other targets.
#![cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]

use clap::{Args, Subcommand};
use serde::Serialize;

use super::*;

#[cfg(target_os = "macos")]
mod filevault;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(in crate::commands) mod interception;
mod platform;

#[derive(Debug, Args)]
pub(crate) struct CheckpointArgs {
    #[command(subcommand)]
    pub(crate) command: CheckpointCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CheckpointCommand {
    #[command(
        visible_alias = "save",
        about = "Save a running VM's memory, device state and disks",
        after_help = "Examples:\n  cw --cloud checkpoint save app --name before-refactor\n  cw checkpoint create app --name before-refactor\n  cw checkpoint ls\n\nWith --cloud, captures a live memory + disk checkpoint of a running or suspended standard Sandbox (up to 10 per Sandbox; deleted automatically when the Sandbox is destroyed).\n\nLocally, the VM keeps running; it stands still for the moment its memory is written. A local VM checkpoint holds everything its memory held, delivered sign-ins included, until they expire; it stays on this host."
    )]
    Create(CheckpointCreateArgs),
    #[command(visible_alias = "list", about = "List VM checkpoints")]
    Ls(CheckpointListArgs),
    #[command(about = "Show one VM checkpoint: its state, memory, disks and restore eligibility")]
    Inspect(CheckpointTargetArgs),
    #[command(
        about = "Put an environment back at a VM checkpoint's instant",
        after_help = "Examples:\n  cw --cloud checkpoint restore before-refactor --env app --yes\n  cw --cloud checkpoint restore before-refactor --env app --allow-cold-fallback --yes\n  cw checkpoint restore before-refactor\n  cw checkpoint restore before-refactor --yes\n\nThe VM checkpoint's own environment goes back: its running processes and every disk change since the checkpoint are discarded. On a cloud Sandbox, pass --allow-cold-fallback to restore the checkpoint's disk via a clean cold boot if live memory restore is unavailable. Locally, to keep the source and run the checkpoint beside it, fork it with `cw create --local --checkpoint NAME`."
    )]
    Restore(CheckpointRestoreArgs),
    #[command(
        visible_alias = "remove",
        alias = "delete",
        about = "Remove a VM checkpoint"
    )]
    Rm(CheckpointTargetArgs),
}

impl CheckpointCommand {
    /// Whether the command boots a VM. After a cw upgrade such a command
    /// needs this cw's own supervisor, and is refused while a VM still runs
    /// on the previous cw's (`docs/dev/LINUX-LOCAL-VMS.md`, "After a cw
    /// upgrade"). The others reach a VM or a checkpoint where it is, through
    /// whichever supervisor serves.
    fn boots_a_vm(&self) -> bool {
        match self {
            Self::Restore(_) => true,
            Self::Create(_) | Self::Ls(_) | Self::Inspect(_) | Self::Rm(_) => false,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct CheckpointRestoreArgs {
    #[arg(value_name = "CHECKPOINT", help = "The VM checkpoint, by name or ID")]
    pub(crate) checkpoint: String,
    #[arg(
        long,
        value_name = "ENV",
        help = "The environment this checkpoint belongs to (scopes cloud checkpoints by Sandbox)"
    )]
    pub(crate) env: Option<String>,
    #[arg(
        short = 'y',
        long,
        help = "Confirm discarding the environment's current state and disk changes without asking; needed without a terminal or with --output json"
    )]
    pub(crate) yes: bool,
    #[arg(
        long,
        help = "With --cloud, restore the checkpoint's disk via a clean cold boot if live memory restore is unavailable"
    )]
    pub(crate) allow_cold_fallback: bool,
    #[arg(
        long,
        help = "Restore it once although its disk may hold a sign-in from before the VM's disk was cleared (sign the provider out first); not for a VM on a platform profile"
    )]
    pub(crate) start_with_uncleared_disk: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct CheckpointCreateArgs {
    #[arg(value_name = "ENV", help = "The running environment to checkpoint")]
    pub(crate) environment: String,
    #[arg(
        long,
        value_name = "NAME",
        help = "The VM checkpoint's name (default ENV-YYYYMMDDTHHMMSSZ)"
    )]
    pub(crate) name: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct CheckpointListArgs {
    #[arg(
        long,
        value_name = "ENV",
        help = "Only this environment's VM checkpoints"
    )]
    pub(crate) env: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct CheckpointTargetArgs {
    #[arg(value_name = "CHECKPOINT", help = "The VM checkpoint, by name or ID")]
    pub(crate) checkpoint: String,
    #[arg(
        long,
        value_name = "ENV",
        help = "The environment this checkpoint belongs to (scopes cloud checkpoints by Sandbox)"
    )]
    pub(crate) env: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

pub(crate) async fn handle_checkpoint_command(
    globals: &Globals,
    args: CheckpointArgs,
) -> anyhow::Result<()> {
    if globals.placement == Some(EnvironmentPlacement::Platform) {
        return platform::handle_platform_checkpoint_command(globals, args.command).await;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        handle_local_checkpoint_command(globals, args.command).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = args;
        anyhow::bail!(
            "local VM checkpoints need a Linux or macOS host; pass --cloud for hosted cloud checkpoints"
        )
    }
}

/// `cw checkpoint create`; the supervisor names it by the UTC time when no
/// name is given.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn create(
    client: &mut codewire_local_vmm::supervisor::NativeSupervisorClient,
    globals: &Globals,
    args: CheckpointCreateArgs,
    refused: impl FnOnce(tonic::Status) -> anyhow::Error,
) -> anyhow::Result<()> {
    let name = args
        .name
        .as_deref()
        .and_then(trimmed_str)
        .unwrap_or_default()
        .to_owned();
    let account = native_signed_in_account(globals);
    let checkpoint = client
        .create_checkpoint(&args.environment, &name, account)
        .await
        .map_err(refused)?;
    #[cfg(target_os = "macos")]
    let checkpoint = filevault::at_first_checkpoint(client, checkpoint).await;
    match args.output {
        OutputFormat::Json => print_json(&CheckpointView::from(&checkpoint)),
        OutputFormat::Text => {
            println!("{}", created_text(&checkpoint));
            print_warnings(&checkpoint);
            Ok(())
        }
    }
}

/// A fork of a VM checkpoint (`cw create --local --checkpoint`) needs this
/// host to take checkpoints.
pub(crate) fn require_local_checkpoints() -> anyhow::Result<()> {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        Ok(())
    } else {
        anyhow::bail!("VM checkpoints need a Linux or macOS host")
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn handle_local_checkpoint_command(
    globals: &Globals,
    command: CheckpointCommand,
) -> anyhow::Result<()> {
    let status = refused;
    // Taken before the restore looks at, asks about or stops anything, so a
    // refusal after an upgrade changes nothing (#5243).
    let mut client = if command.boots_a_vm() {
        native_boot_client().await?
    } else {
        native_client().await?
    };
    match command {
        CheckpointCommand::Create(args) => {
            create(
                &mut client,
                globals,
                args,
                status("create the VM checkpoint"),
            )
            .await
        }
        CheckpointCommand::Ls(args) => {
            let checkpoints = client
                .list_checkpoints(args.env.as_deref().unwrap_or_default())
                .await
                .map_err(status("list VM checkpoints"))?;
            match args.output {
                OutputFormat::Json => print_json(
                    &checkpoints
                        .iter()
                        .map(CheckpointView::from)
                        .collect::<Vec<_>>(),
                ),
                OutputFormat::Text => {
                    println!("{}", list_text(&checkpoints));
                    Ok(())
                }
            }
        }
        CheckpointCommand::Inspect(args) => {
            let checkpoint = client
                .get_checkpoint(&args.checkpoint)
                .await
                .map_err(status("read the VM checkpoint"))?;
            verify_local_checkpoint_env(&checkpoint, args.env.as_deref())?;
            match args.output {
                OutputFormat::Json => print_json(&CheckpointView::from(&checkpoint)),
                OutputFormat::Text => {
                    println!("{}", inspect_text(&checkpoint));
                    print_warnings(&checkpoint);
                    Ok(())
                }
            }
        }
        CheckpointCommand::Restore(args) => restore(&mut client, globals, args).await,
        CheckpointCommand::Rm(args) => {
            if let Some(env_filter) = args.env.as_deref() {
                let current = client
                    .get_checkpoint(&args.checkpoint)
                    .await
                    .map_err(status("remove the VM checkpoint"))?;
                verify_local_checkpoint_env(&current, Some(env_filter))?;
            }
            let checkpoint = client
                .delete_checkpoint(&args.checkpoint)
                .await
                .map_err(status("remove the VM checkpoint"))?;
            match args.output {
                OutputFormat::Json => print_json(&CheckpointView::from(&checkpoint)),
                OutputFormat::Text => {
                    println!("Removed VM checkpoint {}.", terminal_text(&checkpoint.name));
                    Ok(())
                }
            }
        }
    }
}

/// A supervisor's refusal of `action`, with the refusal's next step
/// where it applies.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn refused(action: &'static str) -> impl Fn(tonic::Status) -> anyhow::Error {
    move |status: tonic::Status| {
        let error = anyhow::anyhow!("couldn't {action}: {}", status.message());
        interception::with_refusal_step(error, &status)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_local_checkpoint_env(
    checkpoint: &v1::Checkpoint,
    env_filter: Option<&str>,
) -> anyhow::Result<()> {
    let Some(expected) = env_filter.and_then(trimmed_str) else {
        return Ok(());
    };
    if checkpoint.source_name == expected || checkpoint.source_environment_id == expected {
        return Ok(());
    }
    anyhow::bail!(
        "VM checkpoint {} belongs to {}, not {}",
        terminal_text(&checkpoint.name),
        terminal_text(&checkpoint.source_name),
        terminal_text(expected)
    )
}

/// `cw checkpoint restore`: refused before the source is stopped when the
/// checkpoint can't be restored here, or may intercept through a supervisor
/// too old to clear the VM's disk first (#6277).
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn restore(
    client: &mut codewire_local_vmm::supervisor::NativeSupervisorClient,
    globals: &Globals,
    args: CheckpointRestoreArgs,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !args.allow_cold_fallback,
        "the --allow-cold-fallback flag applies only to cloud VM checkpoints (`cw --cloud checkpoint restore`)"
    );
    let status = refused;
    let checkpoint = client
        .get_checkpoint(&args.checkpoint)
        .await
        .map_err(status("restore the VM checkpoint"))?;
    verify_local_checkpoint_env(&checkpoint, args.env.as_deref())?;
    // Refused before the source is stopped.
    refuse_unrestorable(&checkpoint, "restored")?;
    admit_checkpoint_boot(
        client,
        &checkpoint,
        UnclearedBootKind::Restore,
        args.start_with_uncleared_disk,
    )?;
    let source = checkpoint.source_name.clone();
    let started = std::time::Instant::now();
    let environment = client
        .get(&source)
        .await
        .map_err(status("restore the VM checkpoint"))?;
    let mut stopped = None;
    if environment.state != v1::EnvironmentState::Stopped as i32 {
        if !confirm_restore(&source, &checkpoint.name, args.yes)? {
            anyhow::bail!("restore cancelled; {source} is unchanged");
        }
        let stopping = std::time::Instant::now();
        // The restore discards the running state, so the source stops
        // without a graceful guest poweroff, once the supervisor has
        // checked the checkpoint as the restore will (#3046).
        client
            .stop_for_restore_observed(
                &checkpoint.name,
                &source,
                native_signed_in_account(globals),
                &mut |_| {},
            )
            .await
            .map_err(status("stop the VM for the restore"))?;
        stopped = Some(stopping.elapsed());
    }
    let restoring = std::time::Instant::now();
    let account = native_signed_in_account(globals);
    let environment = client
        .restore_checkpoint_observed(
            &checkpoint.name,
            &source,
            account,
            args.start_with_uncleared_disk,
            &mut |_| {},
        )
        .await
        .map_err(|error| {
            locked_restore_failure(&source, &error)
                .unwrap_or_else(|| status("restore the VM checkpoint")(error))
        })?;
    let restored = restoring.elapsed();
    match args.output {
        OutputFormat::Json => print_json(&serde_json::json!({
            "checkpoint": CheckpointView::from(&checkpoint),
            "environment": environment.name,
            "generation": environment.generation,
            "stop_ms": stopped.map(|elapsed| elapsed.as_millis() as u64),
            "restore_ms": restored.as_millis() as u64,
            "total_ms": started.elapsed().as_millis() as u64,
        })),
        OutputFormat::Text => {
            println!(
                "{}",
                restored_line(
                    &environment.name,
                    &checkpoint.name,
                    stopped,
                    restored,
                    started.elapsed()
                )
            );
            Ok(())
        }
    }
}

use crate::commands::progress::terminal_text;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use codewire_local_vmm::control::v1;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use codewire_local_vmm::supervisor_client::{
    UnclearedBoot, UnclearedBootAdmission, UnclearedBootKind,
};

fn print_json(value: &impl Serialize) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// A restore's line: the source's stop, when it was running, apart from the
/// restore, so a slow one shows which part took the time (#6124).
fn restored_line(
    environment: &str,
    checkpoint: &str,
    stopped: Option<std::time::Duration>,
    restored: std::time::Duration,
    total: std::time::Duration,
) -> String {
    format!(
        "Restored {} to VM checkpoint {}{} restore {:.2} s, total {:.2} s",
        terminal_text(environment),
        terminal_text(checkpoint),
        stopped
            .map(|elapsed| format!(": stop {:.2} s,", elapsed.as_secs_f64()))
            .unwrap_or_else(|| ":".to_owned()),
        restored.as_secs_f64(),
        total.as_secs_f64()
    )
}

/// Ask before discarding a running environment's state, unless `yes`.
fn confirm_restore(source: &str, checkpoint: &str, yes: bool) -> anyhow::Result<bool> {
    use std::io::{BufRead as _, IsTerminal as _, Write as _};
    if yes {
        return Ok(true);
    }
    anyhow::ensure!(
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
        "environment {source} is running; restoring discards its running state and every disk change since {checkpoint}: pass --yes to do it noninteractively"
    );
    let mut stderr = std::io::stderr().lock();
    write!(
        stderr,
        "Restore discards {source}'s running state and every disk change since {checkpoint}. Continue? [y/N]: "
    )?;
    stderr.flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "YES"))
}

/// A fork of `checkpoint` that `args` asks for: refused when the checkpoint
/// can't be restored here, or may intercept through a supervisor too old to
/// clear the VM's disk first (#6277).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn admit_fork(
    client: &codewire_local_vmm::supervisor::NativeSupervisorClient,
    checkpoint: &v1::Checkpoint,
    args: &EnvCreateArgs,
) -> anyhow::Result<()> {
    refuse_unrestorable(checkpoint, "forked")?;
    admit_checkpoint_boot(
        client,
        checkpoint,
        UnclearedBootKind::Fork,
        args.start_with_uncleared_disk,
    )
}

/// [`admit_uncleared_boot`] for a restore or fork of `checkpoint`, which may
/// intercept when its VM had a credential profile or project secrets, as a
/// start counts them; a source project this cw can't read counts as one.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn admit_checkpoint_boot(
    client: &codewire_local_vmm::supervisor::NativeSupervisorClient,
    checkpoint: &v1::Checkpoint,
    kind: UnclearedBootKind,
    start_with_uncleared_disk: bool,
) -> anyhow::Result<()> {
    let source = checkpoint.snapshot.as_ref();
    let platform = source.is_some_and(|source| source.platform_source_authority.is_some());
    admit_uncleared_boot(
        client,
        UnclearedBoot {
            kind,
            may_intercept: platform || source.is_none_or(source_may_intercept),
            platform,
            start_with_uncleared_disk,
        },
    )
}

/// Whether a checkpoint's source has a credential profile or project
/// secrets, so a broker, so its restore or fork may intercept.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn source_may_intercept(source: &v1::Snapshot) -> bool {
    !source.access_profile_reference.is_empty()
        || serde_json::from_slice::<codewire_project::ProjectSpec>(&source.project_spec_json)
            .map_or(true, |spec| {
                spec.credentials.is_some() || !spec.secrets.is_empty()
            })
}

/// Refuse a boot that may intercept through a local VM supervisor below
/// protocol 27, which doesn't clear the VM's disk of earlier sign-ins first
/// (#6277), unless this one command passed the override; then say so.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn admit_uncleared_boot(
    client: &codewire_local_vmm::supervisor::NativeSupervisorClient,
    boot: UnclearedBoot,
) -> anyhow::Result<()> {
    match client.admit_uncleared_boot(boot) {
        Ok(UnclearedBootAdmission::Admitted) => Ok(()),
        Ok(UnclearedBootAdmission::Overridden { protocol }) => {
            eprintln!(
                "Note: going ahead without clearing the VM's disk of earlier sign-ins, through an older local VM supervisor (protocol {protocol})."
            );
            Ok(())
        }
        Err(refusal) => Err(anyhow::Error::new(refusal)),
    }
}

/// Refuses a VM checkpoint this cw cannot restore, such as one taken under an
/// earlier runtime (#4980), with the command that removes it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn refuse_unrestorable(checkpoint: &v1::Checkpoint, verb: &str) -> anyhow::Result<()> {
    if checkpoint.unrestorable_reason.is_empty() {
        return Ok(());
    }
    let name = terminal_text(&checkpoint.name);
    Err(crate::error_report::with_next_step(
        anyhow::anyhow!(
            "VM checkpoint {name} cannot be {verb}: {}",
            terminal_text(&checkpoint.unrestorable_reason)
        ),
        format!("cw --local checkpoint rm {name}"),
    ))
}

/// A restore whose VM failed to start while this Mac is locked names the
/// lock (#5976): macOS releases the saved state's key only while the Mac is
/// unlocked, and the failed restore leaves the source in error until it is
/// stopped. A lock before the restore is refused up front by the supervisor.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn locked_restore_failure(source: &str, status: &tonic::Status) -> Option<anyhow::Error> {
    let vm_failed = codewire_local_vmm::supervisor_client::operation_error_code(status)
        == Some("start_vmm_start_failed");
    (vm_failed && codewire_local_vmm::console_lock::screen_locked()).then(|| {
        let source = terminal_text(source);
        crate::error_report::with_next_step(
            anyhow::anyhow!(
                "checkpoint restore: this Mac locked during the restore, and a VM checkpoint restores only while it is unlocked; unlock it, stop {source} and restore again"
            ),
            format!("cw --local stop {source}"),
        )
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn print_warnings(checkpoint: &v1::Checkpoint) {
    for warning in &checkpoint.warnings {
        eprintln!("Note: {}.", terminal_text(warning));
    }
}

const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / GIB)
}

fn milliseconds(micros: u64) -> String {
    format!("{:.0} ms", micros as f64 / 1000.0)
}

/// The VMM a checkpoint was taken with: a Mac's records the helper's
/// schema as `vz-N` (#4654), Linux's the Cloud Hypervisor version.
fn vmm_name(version: &str) -> &'static str {
    if version.starts_with("vz-") {
        "macOS virtualization helper"
    } else {
        "Cloud Hypervisor"
    }
}

fn created_at(unix_ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(unix_ms)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| unix_ms.to_string())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn created_text(checkpoint: &v1::Checkpoint) -> String {
    let timings = checkpoint.timings.unwrap_or_default();
    format!(
        "VM checkpoint {} of {}: VM paused {}, workload frozen {}, total {}; memory {}, disks {}",
        terminal_text(&checkpoint.name),
        terminal_text(&checkpoint.source_name),
        milliseconds(timings.vm_paused_us),
        milliseconds(timings.workload_frozen_us),
        milliseconds(timings.total_us),
        gib(checkpoint.memory_bytes),
        checkpoint.disks.len(),
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn list_text(checkpoints: &[v1::Checkpoint]) -> String {
    if checkpoints.is_empty() {
        return "No VM checkpoints. Make one of a running local VM with `cw checkpoint create ENV`."
            .to_owned();
    }
    let rows = checkpoints
        .iter()
        .map(|checkpoint| {
            [
                terminal_text(&checkpoint.name),
                terminal_text(&checkpoint.source_name),
                created_at(checkpoint.created_unix_ms),
                gib(checkpoint.memory_bytes),
                milliseconds(checkpoint.timings.unwrap_or_default().vm_paused_us),
                gib(checkpoint.memory_allocated_bytes
                    + checkpoint
                        .disks
                        .iter()
                        .map(|disk| disk.allocated_bytes)
                        .sum::<u64>()),
                if !checkpoint.unrestorable_reason.is_empty() {
                    "unrestorable".to_owned()
                } else if checkpoint.may_hold_sign_in {
                    "uncleared".to_owned()
                } else {
                    "ready".to_owned()
                },
            ]
        })
        .collect::<Vec<_>>();
    let header = [
        "NAME", "ENV", "CREATED", "MEMORY", "PAUSE", "BYTES", "STATE",
    ];
    let widths = (0..header.len())
        .map(|column| {
            rows.iter()
                .map(|row| row[column].chars().count())
                .chain([header[column].len()])
                .max()
                .unwrap_or(0)
        })
        .collect::<Vec<_>>();
    let line = |cells: Vec<String>| {
        cells
            .iter()
            .zip(&widths)
            .map(|(cell, width)| format!("{cell:<width$}"))
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_owned()
    };
    let table = std::iter::once(line(header.iter().map(|cell| (*cell).to_owned()).collect()))
        .chain(rows.into_iter().map(|row| line(row.to_vec())))
        .collect::<Vec<_>>()
        .join("\n");
    if checkpoints
        .iter()
        .any(|checkpoint| checkpoint.may_hold_sign_in)
    {
        format!(
            "{table}\n\nAn uncleared checkpoint may hold an earlier sign-in on its disk; remove it with `cw checkpoint rm NAME`."
        )
    } else {
        table
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn inspect_text(checkpoint: &v1::Checkpoint) -> String {
    let timings = checkpoint.timings.unwrap_or_default();
    let mut lines = vec![
        format!("VM checkpoint: {}", terminal_text(&checkpoint.name)),
        format!("ID:            {}", checkpoint.id),
        format!(
            "Source:        {} ({}), boot generation {}",
            terminal_text(&checkpoint.source_name),
            checkpoint.source_environment_id,
            checkpoint.source_generation
        ),
        format!("Created:       {}", created_at(checkpoint.created_unix_ms)),
        format!(
            "Consistency:   {} (its disks are exact with its memory)",
            checkpoint.consistency
        ),
        format!("Locations:     {}", checkpoint.locations.join(", ")),
        format!("Image:         {}", terminal_text(&checkpoint.image)),
        format!(
            "Resources:     {} vCPU, {} MiB, {} disk",
            checkpoint.vcpus,
            checkpoint.memory_mib,
            gib(checkpoint.disk_bytes)
        ),
        format!(
            "VMM:           {} {} (sha256 {})",
            vmm_name(&checkpoint.vmm_version),
            terminal_text(&checkpoint.vmm_version),
            terminal_text(&checkpoint.vmm_sha256)
        ),
        format!(
            "Memory:        {} apparent, {} allocated",
            gib(checkpoint.memory_bytes),
            gib(checkpoint.memory_allocated_bytes)
        ),
        "Disks:".to_owned(),
    ];
    for disk in &checkpoint.disks {
        let shared = disk
            .shared_bytes
            .map(|shared| format!(", {} shared", gib(shared)))
            .unwrap_or_default();
        lines.push(format!(
            "  {:<7} {} apparent, {} allocated{shared} ({})",
            disk.role,
            gib(disk.bytes),
            gib(disk.allocated_bytes),
            disk.mode
        ));
    }
    lines.push(format!(
        "Timings:       guest freeze {}, workload frozen {}, VM paused {}, memory write {}, disk clones {}, total {}",
        milliseconds(timings.guest_freeze_us),
        milliseconds(timings.workload_frozen_us),
        milliseconds(timings.vm_paused_us),
        milliseconds(timings.memory_write_us),
        milliseconds(timings.disk_clone_us),
        milliseconds(timings.total_us),
    ));
    lines.push(if checkpoint.unrestorable_reason.is_empty() {
        "State:         ready".to_owned()
    } else {
        format!(
            "State:         unrestorable: {}",
            terminal_text(&checkpoint.unrestorable_reason)
        )
    });
    lines.join("\n")
}

/// `--output json`.
#[derive(Debug, Serialize)]
struct CheckpointView {
    id: String,
    name: String,
    created_unix_ms: i64,
    source_environment_id: String,
    source_name: String,
    source_generation: u64,
    consistency: String,
    locations: Vec<String>,
    architecture: String,
    image: String,
    vcpus: u32,
    memory_mib: u32,
    memory_bytes: u64,
    memory_allocated_bytes: u64,
    disks: Vec<DiskView>,
    vmm_version: String,
    vmm_sha256: String,
    guest_checkpoint_abi: u32,
    timings: TimingsView,
    #[serde(skip_serializing_if = "String::is_empty")]
    unrestorable_reason: String,
    may_hold_sign_in: bool,
    warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DiskView {
    role: String,
    bytes: u64,
    mode: String,
    allocated_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    shared_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct TimingsView {
    guest_freeze_us: u64,
    workload_frozen_us: u64,
    vm_paused_us: u64,
    memory_write_us: u64,
    disk_clone_us: u64,
    total_us: u64,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl From<&v1::Checkpoint> for CheckpointView {
    fn from(checkpoint: &v1::Checkpoint) -> Self {
        let timings = checkpoint.timings.unwrap_or_default();
        Self {
            id: checkpoint.id.clone(),
            name: checkpoint.name.clone(),
            created_unix_ms: checkpoint.created_unix_ms,
            source_environment_id: checkpoint.source_environment_id.clone(),
            source_name: checkpoint.source_name.clone(),
            source_generation: checkpoint.source_generation,
            consistency: checkpoint.consistency.clone(),
            locations: checkpoint.locations.clone(),
            architecture: checkpoint.architecture.clone(),
            image: checkpoint.image.clone(),
            vcpus: checkpoint.vcpus,
            memory_mib: checkpoint.memory_mib,
            memory_bytes: checkpoint.memory_bytes,
            memory_allocated_bytes: checkpoint.memory_allocated_bytes,
            disks: checkpoint
                .disks
                .iter()
                .map(|disk| DiskView {
                    role: disk.role.clone(),
                    bytes: disk.bytes,
                    mode: disk.mode.clone(),
                    allocated_bytes: disk.allocated_bytes,
                    shared_bytes: disk.shared_bytes,
                })
                .collect(),
            vmm_version: checkpoint.vmm_version.clone(),
            vmm_sha256: checkpoint.vmm_sha256.clone(),
            guest_checkpoint_abi: checkpoint.guest_checkpoint_abi,
            timings: TimingsView {
                guest_freeze_us: timings.guest_freeze_us,
                workload_frozen_us: timings.workload_frozen_us,
                vm_paused_us: timings.vm_paused_us,
                memory_write_us: timings.memory_write_us,
                disk_clone_us: timings.disk_clone_us,
                total_us: timings.total_us,
            },
            unrestorable_reason: checkpoint.unrestorable_reason.clone(),
            may_hold_sign_in: checkpoint.may_hold_sign_in,
            warnings: checkpoint.warnings.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    /// A restore or fork counts a source's project secrets as a start does
    /// (#6277): secrets alone give the VM a broker, so it may intercept.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_checkpoint_source_with_secrets_or_a_profile_may_intercept() {
        let source = |profile: &str, spec: &codewire_project::ProjectSpec| super::v1::Snapshot {
            access_profile_reference: profile.into(),
            project_spec_json: serde_json::to_vec(spec).unwrap(),
            ..Default::default()
        };
        let plain = codewire_project::ProjectSpec::default();
        assert!(!super::source_may_intercept(&source("", &plain)));
        assert!(super::source_may_intercept(&source("local:work", &plain)));
        let mut with_secrets = plain.clone();
        with_secrets.secrets.project = "app".into();
        assert!(super::source_may_intercept(&source("", &with_secrets)));
        // A source project this cw can't read counts as one that may.
        let unreadable = super::v1::Snapshot {
            project_spec_json: b"not json".to_vec(),
            ..Default::default()
        };
        assert!(super::source_may_intercept(&unreadable));
    }

    #[test]
    fn an_unrestorable_checkpoint_is_refused_with_its_removal() {
        let mut checkpoint = v1::Checkpoint {
            name: "before".into(),
            ..Default::default()
        };
        assert!(refuse_unrestorable(&checkpoint, "restored").is_ok());
        checkpoint.unrestorable_reason = "it was taken under an earlier runtime".into();
        let error = refuse_unrestorable(&checkpoint, "restored").unwrap_err();
        assert_eq!(
            error.root_cause().to_string(),
            "VM checkpoint before cannot be restored: it was taken under an earlier runtime"
        );
        let step = error
            .downcast_ref::<crate::error_report::NextStep>()
            .unwrap();
        assert_eq!(step.to_string(), "cw --local checkpoint rm before");
    }

    use super::*;

    #[derive(Debug, clap::Parser)]
    struct Probe {
        #[command(subcommand)]
        command: CheckpointCommand,
    }

    #[test]
    fn cloud_flag_selects_platform_for_every_checkpoint_subcommand() {
        use clap::Parser as _;
        for argv in [
            &["cw", "--cloud", "checkpoint", "create", "app"][..],
            &["cw", "--cloud", "checkpoint", "save", "app", "--name", "c1"],
            &["cw", "--cloud", "checkpoint", "ls", "--env", "app"],
            &["cw", "--cloud", "checkpoint", "list", "-o", "json"],
            &[
                "cw",
                "--cloud",
                "checkpoint",
                "inspect",
                "c1",
                "--env",
                "app",
            ],
            &[
                "cw",
                "--cloud",
                "checkpoint",
                "restore",
                "c1",
                "--env",
                "app",
                "--yes",
                "--allow-cold-fallback",
            ],
            &["cw", "--cloud", "checkpoint", "rm", "c1", "--env", "app"],
            &["cw", "--cloud", "checkpoint", "remove", "c1"],
            &["cw", "--cloud", "checkpoint", "delete", "c1"],
        ] {
            let cli = crate::Cli::try_parse_from(argv)
                .unwrap_or_else(|error| panic!("{argv:?}: {error}"));
            assert_eq!(
                cli.placement().unwrap(),
                Some(EnvironmentPlacement::Platform),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn a_restore_line_splits_the_stop_from_the_restore() {
        let ms = std::time::Duration::from_millis;
        assert_eq!(
            restored_line("app", "t1", Some(ms(420)), ms(9_030), ms(9_450)),
            "Restored app to VM checkpoint t1: stop 0.42 s, restore 9.03 s, total 9.45 s"
        );
        // A stopped source has no stop to time.
        assert_eq!(
            restored_line("app", "t1", None, ms(8_870), ms(8_900)),
            "Restored app to VM checkpoint t1: restore 8.87 s, total 8.90 s"
        );
    }

    #[test]
    fn checkpoint_subcommands_parse() {
        let Probe {
            command: CheckpointCommand::Create(create),
        } = Probe::try_parse_from(["checkpoint", "create", "app", "--name", "c1"]).unwrap()
        else {
            panic!("create");
        };
        assert_eq!(create.environment, "app");
        assert_eq!(create.name.as_deref(), Some("c1"));
        assert!(matches!(
            Probe::try_parse_from(["checkpoint", "save", "app", "-o", "json"])
                .unwrap()
                .command,
            CheckpointCommand::Create(CheckpointCreateArgs {
                environment,
                output: OutputFormat::Json,
                ..
            }) if environment == "app"
        ));
        assert!(matches!(
            Probe::try_parse_from(["checkpoint", "ls", "--env", "app"])
                .unwrap()
                .command,
            CheckpointCommand::Ls(CheckpointListArgs { env: Some(env), .. }) if env == "app"
        ));
        assert!(matches!(
            Probe::try_parse_from(["checkpoint", "list"])
                .unwrap()
                .command,
            CheckpointCommand::Ls(_)
        ));
        assert!(matches!(
            Probe::try_parse_from(["checkpoint", "inspect", "c1", "--env", "app"])
                .unwrap()
                .command,
            CheckpointCommand::Inspect(CheckpointTargetArgs {
                checkpoint,
                env: Some(env),
                ..
            }) if checkpoint == "c1" && env == "app"
        ));
        assert!(matches!(
            Probe::try_parse_from(["checkpoint", "rm", "c1"])
                .unwrap()
                .command,
            CheckpointCommand::Rm(_)
        ));
        assert!(matches!(
            Probe::try_parse_from(["checkpoint", "remove", "c1"])
                .unwrap()
                .command,
            CheckpointCommand::Rm(_)
        ));
        assert!(matches!(
            Probe::try_parse_from(["checkpoint", "delete", "c1", "--env", "app"])
                .unwrap()
                .command,
            CheckpointCommand::Rm(CheckpointTargetArgs {
                checkpoint,
                env: Some(env),
                ..
            }) if checkpoint == "c1" && env == "app"
        ));
        assert!(matches!(
            Probe::try_parse_from([
                "checkpoint",
                "restore",
                "c1",
                "--env",
                "app",
                "-y",
                "--allow-cold-fallback",
                "-o",
                "json",
            ])
            .unwrap()
            .command,
            CheckpointCommand::Restore(CheckpointRestoreArgs {
                checkpoint,
                env: Some(env),
                yes: true,
                allow_cold_fallback: true,
                output: OutputFormat::Json,
                ..
            }) if checkpoint == "c1" && env == "app"
        ));
        assert!(Probe::try_parse_from(["checkpoint", "restore"]).is_err());
        assert!(Probe::try_parse_from(["checkpoint", "create"]).is_err());
    }

    /// After a cw upgrade, only a restore needs this cw's own supervisor:
    /// it boots a VM. Taking, listing, showing and removing a checkpoint
    /// reach it where it is, also on the previous cw's supervisor (#5243).
    #[test]
    fn only_a_restore_boots_a_vm() {
        let command = |arguments: &[&str]| Probe::try_parse_from(arguments).unwrap().command;
        assert!(command(&["checkpoint", "restore", "c1", "--yes"]).boots_a_vm());
        for served_where_it_is in [
            &["checkpoint", "create", "app"][..],
            &["checkpoint", "ls"],
            &["checkpoint", "inspect", "c1"],
            &["checkpoint", "rm", "c1"],
        ] {
            assert!(
                !command(served_where_it_is).boots_a_vm(),
                "{served_where_it_is:?}"
            );
        }
    }

    fn checkpoint() -> v1::Checkpoint {
        v1::Checkpoint {
            id: "6e3c1c39-0f5c-4b37-9d55-8d0e1f2a3b4c".to_owned(),
            name: "c1".to_owned(),
            source_name: "app".to_owned(),
            consistency: "paired".to_owned(),
            memory_bytes: 4 * 1024 * 1024 * 1024,
            memory_allocated_bytes: 1024 * 1024 * 1024,
            timings: Some(v1::CheckpointTimings {
                vm_paused_us: 412_000,
                workload_frozen_us: 431_000,
                total_us: 900_000,
                ..Default::default()
            }),
            disks: vec![v1::SnapshotDisk {
                role: "state".to_owned(),
                bytes: 20 * 1024 * 1024 * 1024,
                mode: "reflink".to_owned(),
                allocated_bytes: 1024 * 1024 * 1024,
                shared_bytes: Some(1024 * 1024 * 1024),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn text_output_names_the_pause_and_the_memory() {
        let text = created_text(&checkpoint());
        assert!(text.contains("VM paused 412 ms"), "{text}");
        assert!(text.contains("memory 4.0 GiB"), "{text}");
        let listing = list_text(&[checkpoint()]);
        assert!(listing.starts_with("NAME"), "{listing}");
        assert!(listing.contains("ready"), "{listing}");
        assert!(list_text(&[]).starts_with("No VM checkpoints"));
        let mut unrestorable = checkpoint();
        unrestorable.unrestorable_reason = "it was taken on another CPU".to_owned();
        assert!(list_text(&[unrestorable.clone()]).contains("unrestorable"));
        assert!(inspect_text(&unrestorable).contains("another CPU"));
        assert!(!listing.contains("uncleared"));
        let mut uncleared = checkpoint();
        uncleared.may_hold_sign_in = true;
        let flagged = list_text(&[uncleared]);
        assert!(flagged.contains("uncleared"), "{flagged}");
        assert!(flagged.contains("cw checkpoint rm"), "{flagged}");
        assert!(inspect_text(&checkpoint()).contains("paired"));
    }

    #[test]
    fn inspect_names_the_vmm_a_checkpoint_was_taken_with() {
        let mut mac = checkpoint();
        mac.vmm_version = "vz-3".to_owned();
        let text = inspect_text(&mac);
        assert!(
            text.contains("VMM:           macOS virtualization helper vz-3"),
            "{text}"
        );
        mac.vmm_version = "v48.0".to_owned();
        let text = inspect_text(&mac);
        assert!(
            text.contains("VMM:           Cloud Hypervisor v48.0"),
            "{text}"
        );
    }
}
