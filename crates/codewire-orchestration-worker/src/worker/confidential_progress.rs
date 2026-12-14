//! Live observation of host-authored confidential SEV-SNP boot stage markers
//! emitted by `pod-runtime` on container stderr (`vm-boot-stage`), translated
//! into deduplicated `environment_logs` rows for the dashboard and CLI
//! (#76, #2321).

use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};

use serde::Deserialize;
use tokio_util::sync::CancellationToken;

use crate::runtime::{Placement, RuntimeDriver};

use super::{
    activity_authority::ActivityAuthority, env_log::emit_authoritative_environment_log_for_states,
};

const MARKER_PREFIX: &str = "confidential runtime: vm-boot-stage ";
const POLL_INTERVAL: Duration = Duration::from_millis(1200);
const LOG_READ_WINDOW: Duration = Duration::from_secs(300);
const LOG_READ_LIMIT_BYTES: i64 = 64 * 1024;

/// Closed allowlist of confidential boot stage phase names emitted into
/// `environment_logs` and mirrored by `BOOT_PHASES` in `setup-progress.js`.
pub const CONFIDENTIAL_BOOT_PHASES: &[&str] = &[
    "confidential_capacity",
    "confidential_storage_provision",
    "confidential_vm_boot",
    "confidential_attestation",
    "confidential_storage_unlock",
    "confidential_storage_format",
    "confidential_image_verify",
    "confidential_daemon_start",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBootStage {
    pub stage: &'static str,
    pub at_unix_ms: u64,
}

#[derive(Deserialize)]
struct RawBootStageRecord {
    stage: String,
    #[serde(default)]
    at_unix_ms: u64,
}

fn canonical_pod_boot_stage(raw: &str) -> Option<&'static str> {
    match raw {
        "confidential_vm_boot" => Some("confidential_vm_boot"),
        "confidential_attestation" => Some("confidential_attestation"),
        "confidential_storage_unlock" => Some("confidential_storage_unlock"),
        "confidential_storage_format" => Some("confidential_storage_format"),
        "confidential_image_verify" => Some("confidential_image_verify"),
        "confidential_daemon_start" => Some("confidential_daemon_start"),
        _ => None,
    }
}

/// Parses closed host-authored `vm-boot-stage` JSON markers from container
/// logs, silently ignoring all unrelated or malformed lines.
pub fn parse_boot_stages(log_bytes: &[u8]) -> Vec<ParsedBootStage> {
    let text = String::from_utf8_lossy(log_bytes);
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((_, tail)) = line.split_once(MARKER_PREFIX) else {
            continue;
        };
        let Ok(record) = serde_json::from_str::<RawBootStageRecord>(tail.trim()) else {
            continue;
        };
        let Some(stage) = canonical_pod_boot_stage(&record.stage) else {
            continue;
        };
        out.push(ParsedBootStage {
            stage,
            at_unix_ms: record.at_unix_ms,
        });
    }
    out
}

/// Guard that cancels the background confidential boot observer on drop.
pub struct ConfidentialBootObserverGuard {
    cancel: CancellationToken,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl ConfidentialBootObserverGuard {
    pub async fn finish(mut self) {
        self.cancel.cancel();
        if let Some(handle) = self.handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

impl Drop for ConfidentialBootObserverGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Spawns a best-effort observer that polls the confidential Pod's stderr for
/// `vm-boot-stage` markers and emits deduplicated `started`/`completed` rows
/// into `environment_logs` while `authority` owns `allowed_states`.
/// Never emits `"failed"` rows and never fails the parent workflow.
pub fn spawn_confidential_boot_observer(
    runtime: Arc<dyn RuntimeDriver>,
    placement: Placement,
    env_id: String,
    pod_name: Option<String>,
    authority: ActivityAuthority,
    allowed_states: &[&str],
) -> ConfidentialBootObserverGuard {
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let allowed_states: Vec<String> = allowed_states.iter().map(|s| (*s).to_owned()).collect();
    let handle = tokio::spawn(async move {
        let allowed_refs: Vec<&str> = allowed_states.iter().map(String::as_str).collect();
        let mut seen: HashSet<&'static str> = HashSet::new();
        let mut active: Option<(&'static str, Instant)> = None;
        let mut tick = tokio::time::interval(POLL_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                () = token.cancelled() => {
                    if let Some((prev_stage, prev_started)) = active.take() {
                        let meta = serde_json::json!({
                            "duration_ms": prev_started.elapsed().as_millis() as u64,
                        });
                        let _ = emit_authoritative_environment_log_for_states(
                            &authority,
                            &allowed_refs,
                            prev_stage,
                            "completed",
                            "",
                            Some(meta),
                        )
                        .await;
                    }
                    return;
                }
                _ = tick.tick() => {
                    let target_pod = match pod_name.as_deref() {
                        Some(name) => name.to_owned(),
                        None => {
                            let Ok(Some(member)) = runtime.current_member(&placement, &env_id).await else {
                                continue;
                            };
                            member.name
                        }
                    };
                    let Ok(log_bytes) = runtime
                        .runtime_log_since(
                            &placement,
                            &target_pod,
                            LOG_READ_WINDOW,
                            LOG_READ_LIMIT_BYTES,
                        )
                        .await
                    else {
                        continue;
                    };
                    for event in parse_boot_stages(&log_bytes) {
                        if !seen.insert(event.stage) {
                            continue;
                        }
                        if let Some((prev_stage, prev_started)) = active.take() {
                            let meta = serde_json::json!({
                                "duration_ms": prev_started.elapsed().as_millis() as u64,
                            });
                            let _ = emit_authoritative_environment_log_for_states(
                                &authority,
                                &allowed_refs,
                                prev_stage,
                                "completed",
                                "",
                                Some(meta),
                            )
                            .await;
                        }
                        let _ = emit_authoritative_environment_log_for_states(
                            &authority,
                            &allowed_refs,
                            event.stage,
                            "started",
                            "",
                            None,
                        )
                        .await;
                        active = Some((event.stage, Instant::now()));
                    }
                }
            }
        }
    });
    ConfidentialBootObserverGuard {
        cancel,
        handle: Some(handle),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_allowlisted_host_boot_stage_markers() {
        let log = concat!(
            "codewire-runner: normal log line\n",
            "confidential runtime: vm-boot-stage {\"stage\":\"confidential_vm_boot\",\"at_unix_ms\":100}\n",
            "confidential runtime: vm-boot-stage {\"stage\":\"unknown_guest_text\",\"at_unix_ms\":150}\n",
            "confidential runtime: vm-boot-stage not-json\n",
            "2026-12-13T12:00:01Z confidential runtime: vm-boot-stage {\"stage\":\"confidential_attestation\",\"at_unix_ms\":200}\n",
            "confidential runtime: vm-boot-stage {\"stage\":\"confidential_storage_unlock\",\"at_unix_ms\":300}\n",
            "confidential runtime: vm-boot-stage {\"stage\":\"confidential_daemon_start\",\"at_unix_ms\":400}\n",
        );
        let parsed = parse_boot_stages(log.as_bytes());
        assert_eq!(
            parsed,
            vec![
                ParsedBootStage {
                    stage: "confidential_vm_boot",
                    at_unix_ms: 100
                },
                ParsedBootStage {
                    stage: "confidential_attestation",
                    at_unix_ms: 200
                },
                ParsedBootStage {
                    stage: "confidential_storage_unlock",
                    at_unix_ms: 300
                },
                ParsedBootStage {
                    stage: "confidential_daemon_start",
                    at_unix_ms: 400
                },
            ]
        );
    }
}
