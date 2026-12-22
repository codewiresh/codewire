//! `cw --cloud checkpoint`: hosted per-Sandbox VM checkpoints (#6819).
//!
//! Each checkpoint is a live save point (memory + disk) attached to one
//! `standard` cloud Sandbox for in-place restore. Checkpoints never leave
//! their Sandbox and are deleted automatically when their Sandbox is
//! destroyed.

use std::time::{Duration, Instant};

use buffa_types::Timestamp;
use codewire_client::ClientError;
use codewire_proto::codewire::v1::{
    Checkpoint, CheckpointRestoreOperation, CheckpointRestoreState, CheckpointState,
    SnapshotLiveCheckpoint,
};
use futures::stream::{self, StreamExt as _};
use serde::Serialize;
use time::{OffsetDateTime, UtcOffset};

use super::super::*;
use super::{
    CheckpointCommand, CheckpointCreateArgs, CheckpointListArgs, CheckpointRestoreArgs,
    CheckpointTargetArgs, OutputFormat, gib, print_json,
};
use crate::commands::progress::terminal_text;
use crate::error_report::with_next_step;
use crate::output::{Allocation, Capabilities, OutputMode, Status, Style, render_next};

/// Capture runs in a Temporal workflow; wait well past the largest disk's capture.
const CAPTURE_WAIT: Duration = Duration::from_secs(20 * 60);
const CAPTURE_POLL: Duration = Duration::from_secs(1);

/// In-place restore runs through staged SandboxClaim swap + VM restore + access check.
const RESTORE_WAIT: Duration = Duration::from_secs(15 * 60);
const RESTORE_POLL: Duration = Duration::from_secs(1);

/// Bounded fan-out when `cw --cloud checkpoint ls` lists across all of the caller's Sandboxes.
const LIST_CONCURRENCY: usize = 8;

/// Maximum checkpoint name length accepted by the server (`valid_snapshot_name`).
const MAX_CHECKPOINT_NAME_CHARS: usize = 128;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone)]
struct ResolvedEnv {
    id: String,
    name: String,
}

#[derive(Debug, Clone)]
struct CheckpointEntry {
    environment_name: String,
    checkpoint: Checkpoint,
}

#[derive(Debug, Serialize)]
struct LiveCheckpointView {
    memory_bytes: u64,
    vcpu_count: u32,
    memory_mib: u32,
    disk_gib: u32,
    restorable_live: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    live_restore_unavailable_reason: String,
}

impl From<&SnapshotLiveCheckpoint> for LiveCheckpointView {
    fn from(live: &SnapshotLiveCheckpoint) -> Self {
        Self {
            memory_bytes: live.memory_bytes,
            vcpu_count: live.vcpu_count,
            memory_mib: live.memory_mib,
            disk_gib: live.disk_gib,
            restorable_live: live.restorable_live,
            live_restore_unavailable_reason: live.live_restore_unavailable_reason.clone(),
        }
    }
}

/// `--output json` shape for one hosted checkpoint.
#[derive(Debug, Serialize)]
struct PlatformCheckpointView {
    id: String,
    org_id: String,
    environment_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    environment_name: String,
    name: String,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    live_checkpoint: Option<LiveCheckpointView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
    location: &'static str,
}

impl PlatformCheckpointView {
    fn from_entry(checkpoint: &Checkpoint, environment_name: &str) -> Self {
        Self {
            id: checkpoint.id.clone(),
            org_id: checkpoint.org_id.clone(),
            environment_id: checkpoint.environment_id.clone(),
            environment_name: environment_name.to_owned(),
            name: checkpoint.name.clone(),
            state: checkpoint_state_name(checkpoint),
            failure_code: checkpoint.failure_code.clone(),
            size_bytes: checkpoint.size_bytes,
            live_checkpoint: checkpoint
                .live_checkpoint
                .as_option()
                .map(LiveCheckpointView::from),
            created_at: checkpoint
                .created_at
                .as_option()
                .and_then(timestamp_rfc3339),
            updated_at: checkpoint
                .updated_at
                .as_option()
                .and_then(timestamp_rfc3339),
            location: "platform",
        }
    }
}

/// `--output json` shape for a hosted checkpoint restore operation.
#[derive(Debug, Serialize)]
struct PlatformRestoreOperationView {
    id: String,
    org_id: String,
    environment_id: String,
    checkpoint_id: String,
    state: &'static str,
    previous_state: String,
    allow_cold_fallback: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    restored_live: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    completed_at: Option<String>,
}

impl From<&CheckpointRestoreOperation> for PlatformRestoreOperationView {
    fn from(op: &CheckpointRestoreOperation) -> Self {
        Self {
            id: op.id.clone(),
            org_id: op.org_id.clone(),
            environment_id: op.environment_id.clone(),
            checkpoint_id: op.checkpoint_id.clone(),
            state: restore_state_name(op),
            previous_state: op.previous_state.clone(),
            allow_cold_fallback: op.allow_cold_fallback,
            restored_live: op.restored_live,
            fallback_reason: op.fallback_reason.clone(),
            error_code: op.error_code.clone(),
            error_message: op.error_message.clone(),
            created_at: op.created_at.as_option().and_then(timestamp_rfc3339),
            updated_at: op.updated_at.as_option().and_then(timestamp_rfc3339),
            completed_at: op.completed_at.as_option().and_then(timestamp_rfc3339),
        }
    }
}

/// `--output json` shape for `cw --cloud checkpoint restore`.
#[derive(Debug, Serialize)]
struct PlatformRestoreView {
    checkpoint: PlatformCheckpointView,
    operation: PlatformRestoreOperationView,
    environment: String,
    total_ms: u64,
    location: &'static str,
}

fn checkpoint_state_name(checkpoint: &Checkpoint) -> &'static str {
    match checkpoint.state.as_known() {
        Some(CheckpointState::Capturing) => "capturing",
        Some(CheckpointState::Ready) => "ready",
        Some(CheckpointState::Failed) => "failed",
        Some(CheckpointState::Deleting) => "deleting",
        Some(CheckpointState::Unspecified) | None => "unknown",
    }
}

fn restore_state_name(op: &CheckpointRestoreOperation) -> &'static str {
    match op.state.as_known() {
        Some(CheckpointRestoreState::Pending) => "pending",
        Some(CheckpointRestoreState::Stopping) => "stopping",
        Some(CheckpointRestoreState::Staging) => "staging",
        Some(CheckpointRestoreState::Restoring) => "restoring",
        Some(CheckpointRestoreState::Succeeded) => "succeeded",
        Some(CheckpointRestoreState::Failed) => "failed",
        Some(CheckpointRestoreState::Unspecified) | None => "unknown",
    }
}

fn restore_stage_label(state: Option<CheckpointRestoreState>) -> Option<&'static str> {
    match state {
        Some(CheckpointRestoreState::Pending) => Some("Queued restore"),
        Some(CheckpointRestoreState::Stopping) => Some("Stopping the sandbox"),
        Some(CheckpointRestoreState::Staging) => Some("Preparing restored disk"),
        Some(CheckpointRestoreState::Restoring) => Some("Restoring the sandbox"),
        Some(
            CheckpointRestoreState::Succeeded
            | CheckpointRestoreState::Failed
            | CheckpointRestoreState::Unspecified,
        )
        | None => None,
    }
}

fn failure_text(code: Option<&str>) -> &'static str {
    match code {
        Some("environment_not_checkpointable") => {
            "the Sandbox was no longer running or eligible for a live VM checkpoint"
        }
        Some("live_checkpoint_unavailable") => {
            "the runtime could not capture a live memory checkpoint"
        }
        Some("clearing_failed") => "checkpoint verification failed",
        Some("capture_failed") => "the capture failed",
        _ => "the capture failed",
    }
}

fn unavailable_reason_text(reason: &str) -> String {
    match reason {
        "runtime_image_digest_mismatch" => "the Sandbox runtime was upgraded since capture".into(),
        "standard_runtime_unavailable" => "the standard VM runtime is not configured".into(),
        "vcpu_count_mismatch" => "the Sandbox vCPU count changed since capture".into(),
        "memory_mib_mismatch" => "the Sandbox memory size changed since capture".into(),
        "disk_gib_mismatch" => "the Sandbox disk size changed since capture".into(),
        "image_mismatch" => "the Sandbox image changed since capture".into(),
        "missing_live_checkpoint_metadata" => "the checkpoint has no live memory image".into(),
        other if !other.is_empty() => terminal_text(other),
        _ => "live memory restore is unavailable".into(),
    }
}

fn timestamp_utc(ts: &Timestamp) -> Option<OffsetDateTime> {
    let nanos = u32::try_from(ts.nanos).ok()?;
    crate::time_util::from_unix_timestamp_checked(ts.seconds, nanos)
}

fn timestamp_rfc3339(ts: &Timestamp) -> Option<String> {
    timestamp_utc(ts).map(crate::time_util::format_rfc3339_secs)
}

fn format_created_display(ts: Option<&Timestamp>, now: OffsetDateTime) -> String {
    const LOCAL_FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]");
    let Some(created) = ts.and_then(timestamp_utc) else {
        return "-".to_owned();
    };
    let elapsed = (now - created).whole_seconds();
    if elapsed < 0 {
        return crate::time_util::to_local(created)
            .format(LOCAL_FMT)
            .unwrap_or_default();
    }
    if elapsed < 60 {
        format!("{elapsed}s ago")
    } else if elapsed < 3600 {
        format!("{}m ago", elapsed / 60)
    } else if elapsed < 86_400 {
        format!("{}h ago", elapsed / 3600)
    } else if elapsed < 7 * 86_400 {
        format!("{}d ago", elapsed / 86_400)
    } else {
        crate::time_util::to_local(created)
            .format(LOCAL_FMT)
            .unwrap_or_default()
    }
}

/// Default name `ENV-YYYYMMDDTHHMMSSZ`, sanitized to satisfy the server's
/// `valid_snapshot_name` token rule (starts with ASCII alphanumeric, <= 128 chars).
pub(super) fn default_checkpoint_name(environment: &str, now: OffsetDateTime) -> String {
    const SUFFIX_FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
    let suffix = now
        .to_offset(UtcOffset::UTC)
        .format(SUFFIX_FMT)
        .unwrap_or_default();
    let mut prefix: String = environment
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    prefix = prefix.trim_matches('-').to_owned();
    if !prefix
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        prefix = "checkpoint".to_owned();
    }
    let max_prefix = MAX_CHECKPOINT_NAME_CHARS.saturating_sub(suffix.len() + 1);
    if prefix.len() > max_prefix {
        prefix.truncate(max_prefix);
        prefix = prefix.trim_end_matches('-').to_owned();
    }
    format!("{prefix}-{suffix}")
}

fn poll_interrupted(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<ClientError>()
        .is_some_and(ClientError::is_retryable_transport_interruption)
}

async fn poll_capture<Poll, Polled>(
    checkpoint_id: &str,
    env_name: &str,
    mut poll: Poll,
) -> anyhow::Result<Checkpoint>
where
    Poll: FnMut() -> Polled,
    Polled: std::future::Future<Output = anyhow::Result<Checkpoint>>,
{
    let wait = async {
        loop {
            match poll().await {
                Ok(checkpoint)
                    if checkpoint.state.as_known() != Some(CheckpointState::Capturing) =>
                {
                    return anyhow::Ok(checkpoint);
                }
                Ok(_) => {}
                Err(error) if poll_interrupted(&error) => {}
                Err(error) => return Err(error),
            }
            tokio::time::sleep(CAPTURE_POLL).await;
        }
    };
    tokio::time::timeout(CAPTURE_WAIT, wait)
        .await
        .map_err(|_| {
            with_next_step(
                anyhow::anyhow!(
                    "checkpoint {checkpoint_id} is still being captured; check it shortly"
                ),
                format!(
                    "cw --cloud checkpoint inspect {checkpoint_id} --env {}",
                    terminal_text(env_name)
                ),
            )
        })?
}

async fn poll_restore<Poll, Polled>(
    operation_id: &str,
    env_name: &str,
    mut on_stage: impl FnMut(&'static str),
    mut poll: Poll,
) -> anyhow::Result<CheckpointRestoreOperation>
where
    Poll: FnMut() -> Polled,
    Polled: std::future::Future<Output = anyhow::Result<CheckpointRestoreOperation>>,
{
    let mut last_stage: Option<&'static str> = None;
    let wait = async {
        loop {
            match poll().await {
                Ok(op) => {
                    let state = op.state.as_known();
                    if let Some(label) = restore_stage_label(state)
                        && last_stage != Some(label)
                    {
                        last_stage = Some(label);
                        on_stage(label);
                    }
                    if matches!(
                        state,
                        Some(CheckpointRestoreState::Succeeded | CheckpointRestoreState::Failed)
                    ) {
                        return anyhow::Ok(op);
                    }
                }
                Err(error) if poll_interrupted(&error) => {}
                Err(error) => return Err(error),
            }
            tokio::time::sleep(RESTORE_POLL).await;
        }
    };
    tokio::time::timeout(RESTORE_WAIT, wait)
        .await
        .map_err(|_| {
            with_next_step(
                anyhow::anyhow!(
                    "checkpoint restore operation {operation_id} is still running; check Sandbox state shortly"
                ),
                format!("cw --cloud info {}", terminal_text(env_name)),
            )
        })?
}

fn error_reason(error: &anyhow::Error) -> Option<String> {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<ClientError>())
        .find_map(ClientError::reason)
        .map(str::to_owned)
}

fn create_refused(error: anyhow::Error, environment: &str, name: &str) -> anyhow::Error {
    let reason = error_reason(&error);
    let (env, ckpt) = (terminal_text(environment), terminal_text(name));
    let trace_id = crate::error_report::trace_id(&error);
    match reason.as_deref() {
        Some("invalid_state") => {
            if error.to_string().contains("stopped sandboxes") {
                with_next_step(
                    crate::reworded::reworded(
                        format!(
                            "Sandbox {env} is stopped; a VM checkpoint needs a running or suspended standard Sandbox, or take a disk snapshot instead"
                        ),
                        trace_id,
                    ),
                    format!("cw --cloud snapshot create {env}"),
                )
            } else {
                with_next_step(
                    crate::reworded::reworded(
                        format!("Sandbox {env} must be running or suspended to checkpoint it"),
                        trace_id,
                    ),
                    format!("cw --cloud info {env}"),
                )
            }
        }
        Some("checkpoint_name_taken") => with_next_step(
            crate::reworded::reworded(
                format!(
                    "Sandbox {env} already has a VM checkpoint named {ckpt}; choose another name or remove it first"
                ),
                trace_id,
            ),
            format!("cw --cloud checkpoint rm {ckpt} --env {env}"),
        ),
        Some("checkpoint_limit_reached") => with_next_step(
            crate::reworded::reworded(
                format!(
                    "Sandbox {env} already holds the maximum 10 VM checkpoints; remove one first"
                ),
                trace_id,
            ),
            format!("cw --cloud checkpoint ls --env {env}"),
        ),
        Some("restore_in_progress") => crate::reworded::reworded(
            format!(
                "Sandbox {env} is currently restoring a checkpoint; try again when the restore finishes"
            ),
            trace_id,
        ),
        Some("too_many_captures") => crate::reworded::reworded(
            "this organization has too many captures in progress; try again shortly",
            trace_id,
        ),
        _ => error,
    }
}

fn delete_refused(error: anyhow::Error, name: &str) -> anyhow::Error {
    let reason = error_reason(&error);
    let ckpt = terminal_text(name);
    let trace_id = crate::error_report::trace_id(&error);
    match reason.as_deref() {
        Some("invalid_state") => crate::reworded::reworded(
            format!("VM checkpoint {ckpt} is still being captured; wait for it to finish first"),
            trace_id,
        ),
        Some("checkpoint_in_use") => crate::reworded::reworded(
            format!(
                "VM checkpoint {ckpt} is currently being restored; try again when the restore finishes"
            ),
            trace_id,
        ),
        _ => error,
    }
}

fn restore_refused(error: anyhow::Error, environment: &str, name: &str) -> anyhow::Error {
    let reason = error_reason(&error);
    let (env, ckpt) = (terminal_text(environment), terminal_text(name));
    let trace_id = crate::error_report::trace_id(&error);
    match reason.as_deref() {
        Some("checkpoint_not_live_restorable") => with_next_step(
            crate::reworded::reworded(
                format!(
                    "VM checkpoint {ckpt} cannot restore live memory onto {env}; pass --allow-cold-fallback to restore its disk via a clean cold boot"
                ),
                trace_id,
            ),
            format!("cw --cloud checkpoint restore {ckpt} --env {env} --allow-cold-fallback"),
        ),
        Some("checkpoint_not_ready") => crate::reworded::reworded(
            format!("VM checkpoint {ckpt} is not ready to restore yet"),
            trace_id,
        ),
        Some("checkpoint_disk_too_small") => crate::reworded::reworded(
            format!("Sandbox {env}'s disk is smaller than VM checkpoint {ckpt}'s disk"),
            trace_id,
        ),
        Some("restore_in_progress") => crate::reworded::reworded(
            format!("Sandbox {env} already has a checkpoint restore in progress"),
            trace_id,
        ),
        Some("checkpoint_in_progress") => crate::reworded::reworded(
            format!("Sandbox {env} has a capture in progress; wait for it to finish first"),
            trace_id,
        ),
        Some("confirmation_required") => with_next_step(
            crate::reworded::reworded(
                format!(
                    "restoring Sandbox {env} to VM checkpoint {ckpt} discards its current state; pass --yes to confirm"
                ),
                trace_id,
            ),
            format!("cw --cloud checkpoint restore {ckpt} --env {env} --yes"),
        ),
        _ => error,
    }
}

fn confirm_platform_restore(
    environment: &str,
    checkpoint: &str,
    yes: bool,
    output: OutputFormat,
) -> anyhow::Result<bool> {
    use std::io::IsTerminal as _;
    confirm_platform_restore_with(
        environment,
        checkpoint,
        yes,
        output,
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
        || {
            use std::io::{BufRead as _, Write as _};
            let mut stderr = std::io::stderr().lock();
            write!(
                stderr,
                "Restore discards {}'s current state and every disk change since {}. Continue? [y/N]: ",
                terminal_text(environment),
                terminal_text(checkpoint)
            )?;
            stderr.flush()?;
            let mut answer = String::new();
            std::io::stdin().lock().read_line(&mut answer)?;
            Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "YES"))
        },
    )
}

fn confirm_platform_restore_with(
    environment: &str,
    checkpoint: &str,
    yes: bool,
    output: OutputFormat,
    interactive: bool,
    prompt: impl FnOnce() -> anyhow::Result<bool>,
) -> anyhow::Result<bool> {
    if yes {
        return Ok(true);
    }
    let env = terminal_text(environment);
    let ckpt = terminal_text(checkpoint);
    if output == OutputFormat::Json || !interactive {
        return Err(with_next_step(
            anyhow::anyhow!(
                "restoring Sandbox {env} to VM checkpoint {ckpt} discards its current state and every disk change since the checkpoint; pass --yes to confirm noninteractively"
            ),
            format!("cw --cloud checkpoint restore {ckpt} --env {env} --yes"),
        ));
    }
    prompt()
}

async fn resolve_env(
    client: &EnvironmentClient,
    org_id: &str,
    target_ref: &str,
) -> anyhow::Result<ResolvedEnv> {
    let target = trimmed_required(target_ref, "environment reference")?;
    if target == "self" || (target.len() >= 36 && target.contains('-')) {
        match client.get_environment(org_id, target).await {
            Ok(env) => {
                let name = environment_display_name(&env).to_owned();
                return Ok(ResolvedEnv { id: env.id, name });
            }
            Err(error)
                if error
                    .to_string()
                    .contains("can only inspect its own sandbox") =>
            {
                return Err(error);
            }
            Err(_) => {}
        }
    }
    let environments = client
        .list_environments(org_id, false)
        .await
        .context("list environments")?;
    let id = resolve_environment_id_from_list(&environments, target)?;
    let name = environments
        .iter()
        .find(|env| env.id == id)
        .map(|env| environment_display_name(env).to_owned())
        .unwrap_or_else(|| id.clone());
    Ok(ResolvedEnv { id, name })
}

async fn list_entries(
    client: &EnvironmentClient,
    org_id: &str,
    env_filter: Option<&str>,
) -> anyhow::Result<(Option<ResolvedEnv>, Vec<CheckpointEntry>)> {
    if let Some(env_ref) = env_filter {
        let env = resolve_env(client, org_id, env_ref).await?;
        let checkpoints = client.list_checkpoints(org_id, &env.id).await?;
        let entries = checkpoints
            .into_iter()
            .map(|checkpoint| CheckpointEntry {
                environment_name: env.name.clone(),
                checkpoint,
            })
            .collect();
        return Ok((Some(env), entries));
    }
    let environments = client
        .list_environments(org_id, false)
        .await
        .context("list environments")?;
    let mut entries: Vec<CheckpointEntry> = stream::iter(environments)
        .map(|env| {
            let env_name = environment_display_name(&env).to_owned();
            let env_id = env.id;
            async move {
                let checkpoints = client.list_checkpoints(org_id, &env_id).await?;
                anyhow::Ok(
                    checkpoints
                        .into_iter()
                        .map(|checkpoint| CheckpointEntry {
                            environment_name: env_name.clone(),
                            checkpoint,
                        })
                        .collect::<Vec<_>>(),
                )
            }
        })
        .buffer_unordered(LIST_CONCURRENCY)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<anyhow::Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    entries.sort_by(|a, b| {
        let a_ts = a
            .checkpoint
            .created_at
            .as_option()
            .map(|t| (t.seconds, t.nanos));
        let b_ts = b
            .checkpoint
            .created_at
            .as_option()
            .map(|t| (t.seconds, t.nanos));
        b_ts.cmp(&a_ts)
            .then_with(|| a.checkpoint.id.cmp(&b.checkpoint.id))
    });
    Ok((None, entries))
}

fn select_target(
    entries: Vec<CheckpointEntry>,
    target: &str,
    env_filter: Option<&str>,
    exclude_deleting: bool,
) -> anyhow::Result<CheckpointEntry> {
    let matches: Vec<CheckpointEntry> = entries
        .into_iter()
        .filter(|entry| {
            !exclude_deleting
                || entry.checkpoint.state.as_known() != Some(CheckpointState::Deleting)
        })
        .filter(|entry| entry.checkpoint.id == target || entry.checkpoint.name == target)
        .collect();
    let target_clean = terminal_text(target);
    match matches.len() {
        1 => Ok(matches.into_iter().next().expect("checked len == 1")),
        0 => match env_filter {
            Some(env) => {
                let env_clean = terminal_text(env);
                Err(with_next_step(
                    anyhow::anyhow!(
                        "Sandbox {env_clean} has no cloud VM checkpoint named {target_clean}"
                    ),
                    format!("cw --cloud checkpoint ls --env {env_clean}"),
                ))
            }
            None => Err(with_next_step(
                anyhow::anyhow!("no cloud VM checkpoint is named {target_clean}"),
                "cw --cloud checkpoint ls",
            )),
        },
        _ => {
            let envs = matches
                .iter()
                .map(|entry| terminal_text(&entry.environment_name))
                .collect::<Vec<_>>()
                .join(", ");
            Err(with_next_step(
                anyhow::anyhow!(
                    "multiple cloud Sandboxes have a VM checkpoint named {target_clean} ({envs}); pass --env ENV to choose one"
                ),
                "cw --cloud checkpoint ls",
            ))
        }
    }
}

fn format_resources(live: &SnapshotLiveCheckpoint, style: Style) -> Option<String> {
    let cpu_millis = i32::try_from(live.vcpu_count.saturating_mul(1000)).unwrap_or(0);
    let mem_mib = i32::try_from(live.memory_mib).unwrap_or(0);
    let disk_gib = i32::try_from(live.disk_gib).unwrap_or(0);
    Allocation::cloud(cpu_millis, mem_mib, disk_gib).render(style)
}

fn created_text(checkpoint: &Checkpoint, env_name: &str, style: Style) -> String {
    let ckpt = terminal_text(&checkpoint.name);
    let env = terminal_text(env_name);
    let details = checkpoint
        .live_checkpoint
        .as_option()
        .and_then(|live| format_resources(live, style))
        .or_else(|| {
            checkpoint
                .size_bytes
                .map(|bytes| format!("{} disk", gib(bytes.max(0).unsigned_abs())))
        });
    let headline = match details {
        Some(details) => format!("Created VM checkpoint {ckpt} of {env} ({details})."),
        None => format!("Created VM checkpoint {ckpt} of {env}."),
    };
    let next = render_next(
        &format!("cw --cloud checkpoint restore {ckpt} --env {env}"),
        style,
    );
    format!(
        "{headline}\nIt stays with {env} for in-place restore and is deleted automatically when {env} is destroyed.\n{next}"
    )
}

fn display_state(checkpoint: &Checkpoint) -> &'static str {
    let base = checkpoint_state_name(checkpoint);
    if checkpoint.state.as_known() == Some(CheckpointState::Ready)
        && checkpoint
            .live_checkpoint
            .as_option()
            .is_some_and(|live| !live.restorable_live)
    {
        return "cold-only";
    }
    base
}

fn list_text(entries: &[CheckpointEntry], env_filter: Option<&str>, now: OffsetDateTime) -> String {
    if entries.is_empty() {
        return match env_filter {
            Some(env) => {
                let env_clean = terminal_text(env);
                format!(
                    "No cloud VM checkpoints for {env_clean}. Save one with `cw --cloud checkpoint save {env_clean}`."
                )
            }
            None => "No cloud VM checkpoints. Save one of a running standard Sandbox with `cw --cloud checkpoint save ENV`."
                .to_owned(),
        };
    }
    let has_cold_only = entries
        .iter()
        .any(|entry| display_state(&entry.checkpoint) == "cold-only");
    let rows: Vec<[String; 6]> = entries
        .iter()
        .map(|entry| {
            let ckpt = &entry.checkpoint;
            let memory = ckpt
                .live_checkpoint
                .as_option()
                .map_or_else(|| "-".to_owned(), |live| gib(live.memory_bytes));
            let size = ckpt
                .size_bytes
                .map_or_else(|| "-".to_owned(), |bytes| gib(bytes.max(0).unsigned_abs()));
            [
                terminal_text(&ckpt.name),
                terminal_text(&entry.environment_name),
                display_state(ckpt).to_owned(),
                memory,
                size,
                format_created_display(ckpt.created_at.as_option(), now),
            ]
        })
        .collect();
    let header = ["NAME", "ENV", "STATE", "MEMORY", "SIZE", "CREATED"];
    let widths: Vec<usize> = (0..header.len())
        .map(|col| {
            rows.iter()
                .map(|row| row[col].chars().count())
                .chain([header[col].len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let format_row = |cells: Vec<String>| {
        cells
            .iter()
            .zip(&widths)
            .map(|(cell, width)| format!("{cell:<width$}"))
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_owned()
    };
    let table = std::iter::once(format_row(header.iter().map(|h| (*h).to_owned()).collect()))
        .chain(rows.into_iter().map(|row| format_row(row.to_vec())))
        .collect::<Vec<_>>()
        .join("\n");
    if has_cold_only {
        format!(
            "{table}\n\nA cold-only checkpoint cannot restore live memory onto its current Sandbox; pass --allow-cold-fallback to restore its disk via a clean cold boot."
        )
    } else {
        table
    }
}

fn inspect_text(
    checkpoint: &Checkpoint,
    env_name: &str,
    now: OffsetDateTime,
    style: Style,
) -> String {
    let mut lines = vec![
        format!("VM checkpoint: {}", terminal_text(&checkpoint.name)),
        format!("ID:            {}", checkpoint.id),
        format!(
            "Sandbox:       {} ({})",
            terminal_text(env_name),
            checkpoint.environment_id
        ),
        format!("State:         {}", checkpoint_state_name(checkpoint)),
        format!(
            "Created:       {}",
            format_created_display(checkpoint.created_at.as_option(), now)
        ),
    ];
    if let Some(bytes) = checkpoint.size_bytes {
        lines.push(format!(
            "Disk size:     {}",
            gib(bytes.max(0).unsigned_abs())
        ));
    }
    if let Some(live) = checkpoint.live_checkpoint.as_option() {
        lines.push(format!("Memory:        {}", gib(live.memory_bytes)));
        if let Some(resources) = format_resources(live, style) {
            lines.push(format!("Resources:     {resources}"));
        }
        if live.restorable_live {
            lines.push("Live restore:  ready (memory + disk)".to_owned());
        } else {
            lines.push(format!(
                "Live restore:  unavailable ({}); pass --allow-cold-fallback to restore disk via cold boot",
                unavailable_reason_text(&live.live_restore_unavailable_reason)
            ));
        }
    }
    if checkpoint.state.as_known() == Some(CheckpointState::Failed) {
        lines.push(format!(
            "Failed:        {}",
            failure_text(checkpoint.failure_code.as_deref())
        ));
    }
    lines.join("\n")
}

fn restored_text(
    env_name: &str,
    checkpoint_name: &str,
    op: &CheckpointRestoreOperation,
    elapsed: Duration,
) -> String {
    let env = terminal_text(env_name);
    let ckpt = terminal_text(checkpoint_name);
    let mode = match op.restored_live {
        Some(true) => " (live memory + disk)".to_owned(),
        Some(false) => match op.fallback_reason.as_deref() {
            Some(reason) if !reason.is_empty() => format!(
                " (cold boot from checkpoint disk: {})",
                unavailable_reason_text(reason)
            ),
            _ => " (cold boot from checkpoint disk)".to_owned(),
        },
        None => String::new(),
    };
    format!(
        "Restored {env} to VM checkpoint {ckpt}{mode} in {:.1} s.",
        elapsed.as_secs_f64()
    )
}

async fn handle_create(
    client: &EnvironmentClient,
    org_id: &str,
    args: CheckpointCreateArgs,
) -> anyhow::Result<()> {
    let env = resolve_env(client, org_id, &args.environment).await?;
    let name = match args.name.as_deref().and_then(trimmed_str) {
        Some(name) => name.to_owned(),
        None => default_checkpoint_name(&env.name, OffsetDateTime::now_utc()),
    };
    let created = client
        .create_checkpoint(org_id, &env.id, &name)
        .await
        .map_err(|error| create_refused(error, &env.name, &name))?;
    let checkpoint = poll_capture(&created.id, &env.name, || {
        client.get_checkpoint(org_id, &env.id, &created.id)
    })
    .await?;
    if checkpoint.state.as_known() != Some(CheckpointState::Ready) {
        anyhow::bail!(
            "VM checkpoint {} was not kept: {}",
            terminal_text(&checkpoint.name),
            failure_text(checkpoint.failure_code.as_deref())
        );
    }
    match args.output {
        OutputFormat::Json => {
            print_json(&PlatformCheckpointView::from_entry(&checkpoint, &env.name))
        }
        OutputFormat::Text => {
            let style = Capabilities::from_process(OutputMode::Text).stdout_style();
            println!("{}", created_text(&checkpoint, &env.name, style));
            Ok(())
        }
    }
}

async fn handle_ls(
    client: &EnvironmentClient,
    org_id: &str,
    args: CheckpointListArgs,
) -> anyhow::Result<()> {
    let (resolved_env, entries) = list_entries(client, org_id, args.env.as_deref()).await?;
    match args.output {
        OutputFormat::Json => {
            let views: Vec<PlatformCheckpointView> = entries
                .iter()
                .map(|entry| {
                    PlatformCheckpointView::from_entry(&entry.checkpoint, &entry.environment_name)
                })
                .collect();
            print_json(&views)
        }
        OutputFormat::Text => {
            let filter_name = resolved_env
                .as_ref()
                .map(|e| e.name.as_str())
                .or(args.env.as_deref());
            println!(
                "{}",
                list_text(&entries, filter_name, OffsetDateTime::now_utc())
            );
            Ok(())
        }
    }
}

async fn handle_inspect(
    client: &EnvironmentClient,
    org_id: &str,
    args: CheckpointTargetArgs,
) -> anyhow::Result<()> {
    let (_, entries) = list_entries(client, org_id, args.env.as_deref()).await?;
    let target = select_target(entries, &args.checkpoint, args.env.as_deref(), false)?;
    let fresh = client
        .get_checkpoint(
            org_id,
            &target.checkpoint.environment_id,
            &target.checkpoint.id,
        )
        .await?;
    match args.output {
        OutputFormat::Json => print_json(&PlatformCheckpointView::from_entry(
            &fresh,
            &target.environment_name,
        )),
        OutputFormat::Text => {
            let style = Capabilities::from_process(OutputMode::Text).stdout_style();
            println!(
                "{}",
                inspect_text(
                    &fresh,
                    &target.environment_name,
                    OffsetDateTime::now_utc(),
                    style
                )
            );
            Ok(())
        }
    }
}

async fn handle_rm(
    client: &EnvironmentClient,
    org_id: &str,
    args: CheckpointTargetArgs,
) -> anyhow::Result<()> {
    let (_, entries) = list_entries(client, org_id, args.env.as_deref()).await?;
    let target = select_target(entries, &args.checkpoint, args.env.as_deref(), true)?;
    let deleted = client
        .delete_checkpoint(
            org_id,
            &target.checkpoint.environment_id,
            &target.checkpoint.id,
        )
        .await
        .map_err(|error| delete_refused(error, &target.checkpoint.name))?;
    match args.output {
        OutputFormat::Json => print_json(&PlatformCheckpointView::from_entry(
            &deleted,
            &target.environment_name,
        )),
        OutputFormat::Text => {
            println!(
                "Removing VM checkpoint {} of {}.",
                terminal_text(&deleted.name),
                terminal_text(&target.environment_name)
            );
            Ok(())
        }
    }
}

async fn handle_restore(
    client: &EnvironmentClient,
    org_id: &str,
    args: CheckpointRestoreArgs,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !args.start_with_uncleared_disk,
        "the --start-with-uncleared-disk flag applies only to local VM checkpoints"
    );
    let (_, entries) = list_entries(client, org_id, args.env.as_deref()).await?;
    let target = select_target(entries, &args.checkpoint, args.env.as_deref(), true)?;
    let checkpoint = client
        .get_checkpoint(
            org_id,
            &target.checkpoint.environment_id,
            &target.checkpoint.id,
        )
        .await?;
    let ckpt_name = terminal_text(&checkpoint.name);
    let env_name = terminal_text(&target.environment_name);
    if checkpoint.state.as_known() != Some(CheckpointState::Ready) {
        anyhow::bail!(
            "VM checkpoint {ckpt_name} is not ready to restore (state: {})",
            checkpoint_state_name(&checkpoint)
        );
    }
    if !args.allow_cold_fallback
        && let Some(live) = checkpoint.live_checkpoint.as_option()
        && !live.restorable_live
    {
        return Err(with_next_step(
            anyhow::anyhow!(
                "VM checkpoint {ckpt_name} cannot restore live memory onto {env_name} ({}); pass --allow-cold-fallback to restore its disk via a clean cold boot",
                unavailable_reason_text(&live.live_restore_unavailable_reason)
            ),
            format!(
                "cw --cloud checkpoint restore {ckpt_name} --env {env_name} --allow-cold-fallback"
            ),
        ));
    }
    if !confirm_platform_restore(
        &target.environment_name,
        &checkpoint.name,
        args.yes,
        args.output,
    )? {
        anyhow::bail!("restore cancelled; Sandbox {env_name} is unchanged");
    }
    let started = Instant::now();
    let op = client
        .restore_checkpoint(
            org_id,
            &checkpoint.environment_id,
            &checkpoint.id,
            true,
            args.allow_cold_fallback,
        )
        .await
        .map_err(|error| restore_refused(error, &target.environment_name, &checkpoint.name))?;
    let caps = Capabilities::from_process(match args.output {
        OutputFormat::Json => OutputMode::Machine,
        OutputFormat::Text => OutputMode::Text,
    });
    let style = caps.stderr_style();
    let finished = poll_restore(
        &op.id,
        &target.environment_name,
        |label| {
            if caps.live {
                eprintln!("{} {label}…", style.glyph(Status::Active));
            }
        },
        || client.get_checkpoint_restore_operation(org_id, &checkpoint.environment_id, &op.id),
    )
    .await?;
    if finished.state.as_known() != Some(CheckpointRestoreState::Succeeded) {
        let detail = finished
            .error_message
            .as_deref()
            .or(finished.error_code.as_deref())
            .map(terminal_text)
            .unwrap_or_else(|| "the restore failed".to_owned());
        anyhow::bail!("checkpoint restore of {env_name} to {ckpt_name} failed: {detail}");
    }
    let elapsed = started.elapsed();
    match args.output {
        OutputFormat::Json => print_json(&PlatformRestoreView {
            checkpoint: PlatformCheckpointView::from_entry(&checkpoint, &target.environment_name),
            operation: PlatformRestoreOperationView::from(&finished),
            environment: target.environment_name,
            total_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            location: "platform",
        }),
        OutputFormat::Text => {
            println!(
                "{}",
                restored_text(
                    &target.environment_name,
                    &checkpoint.name,
                    &finished,
                    elapsed
                )
            );
            Ok(())
        }
    }
}

pub(super) async fn handle_platform_checkpoint_command(
    globals: &Globals,
    command: CheckpointCommand,
) -> anyhow::Result<()> {
    let (org_id, _, client) = resolve_platform_context(globals).await?;
    run_platform_checkpoint_command(&client, &org_id, command).await
}

async fn run_platform_checkpoint_command(
    client: &EnvironmentClient,
    org_id: &str,
    command: CheckpointCommand,
) -> anyhow::Result<()> {
    match command {
        CheckpointCommand::Create(args) => handle_create(client, org_id, args).await,
        CheckpointCommand::Ls(args) => handle_ls(client, org_id, args).await,
        CheckpointCommand::Inspect(args) => handle_inspect(client, org_id, args).await,
        CheckpointCommand::Restore(args) => handle_restore(client, org_id, args).await,
        CheckpointCommand::Rm(args) => handle_rm(client, org_id, args).await,
    }
}
