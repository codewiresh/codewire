//! Pi Durable (`codewire-pi-durable`) driver state machine and fork hydration.
//!
//! Keeps Pi-specific queueing, `Continue`, `CancelQueued`, and `Fork` logic
//! modular beside `agents.rs`:
//! - Follow-up prompts submitted while busy are forwarded directly to
//!   `codewire-pi-durable`'s durable inbox (`docs["pi.inbox"]`) so the browser
//!   receives live `inbox` updates and can cancel items with `CancelQueued`.
//! - `Continue` starts a durable turn on `self.active` while returning
//!   `native_acknowledged = true` immediately so the control RPC does not block
//!   for the full model turn.
//! - `Fork` waits for `codewire-pi-durable` to commit and clone the forked
//!   SQLite conversation before recording a scope-verified fork seed used by
//!   `platform_control::prepare` to hydrate the branched tab's transcript.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use codewire_daemon_proto::platform_managed::platform_managed_fork_driver_id;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    ActiveTurn, Driver, DriverEnvironment, DriverPhase, MessageAction, MessageRecord, MessageState,
    Peer, TurnStatus, agents_root, attachments, canonical_uuid, load_message, log, message_path,
    ordered_message_ids, private_directory, stream_events, turn_failure, turn_text, update_message,
    write_private_json,
};

const PI_FORKS_DIR: &str = ".pi-forks";

#[derive(Default)]
pub(super) struct PiState {
    /// Message IDs already submitted to `codewire-pi-durable`'s durable inbox
    /// while a turn was active.
    pub(super) queued: VecDeque<String>,
    /// In-flight `Fork` control requests awaiting `codewire-pi-durable`'s
    /// `forked` / `fork_error` response: `fork_request_id -> (source_msg_id, target_driver_id)`.
    pub(super) pending_forks: HashMap<String, (String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PiForkSeed {
    version: u32,
    parent_driver_id: String,
    fork_request_id: String,
    source_message_id: String,
}

fn fork_seed_path(agents_dir: &Path, child_driver_id: &str) -> PathBuf {
    agents_dir
        .join(PI_FORKS_DIR)
        .join(format!("{child_driver_id}.json"))
}

fn write_fork_seed(
    environment: &DriverEnvironment,
    parent_driver_id: &str,
    fork_request_id: &str,
    source_message_id: &str,
    target_driver_id: &str,
) -> anyhow::Result<()> {
    let agents = agents_root(environment);
    let forks_dir = agents.join(PI_FORKS_DIR);
    private_directory(&forks_dir)?;
    let seed = PiForkSeed {
        version: 1,
        parent_driver_id: parent_driver_id.to_owned(),
        fork_request_id: fork_request_id.to_owned(),
        source_message_id: source_message_id.to_owned(),
    };
    write_private_json(&fork_seed_path(&agents, target_driver_id), &seed)
}

impl Driver {
    /// Forward a follow-up prompt directly to `codewire-pi-durable`'s durable
    /// inbox while another turn is already running.
    pub(super) async fn pi_queue_follow_up(
        &mut self,
        peer: &mut Peer,
        record: &MessageRecord,
    ) -> anyhow::Result<()> {
        self.settled.insert(record.id.clone());
        let text = turn_text(record);
        let payload = match attachments::pi_message_payload(
            "message",
            &record.id,
            &text,
            &record.attachments,
        ) {
            Ok(value) => value,
            Err(error) => {
                update_message(&self.dir, &record.id, |r| {
                    r.fail(
                        MessageState::Error,
                        format!("could not load image attachment: {error}"),
                    );
                })?;
                return Ok(());
            }
        };
        peer.send(&payload).await?;
        self.pi.queued.push_back(record.id.clone());
        self.persist_state()?;
        log(format!(
            "queued Pi Durable follow-up {}: {}",
            record.id,
            super::preview(&text)
        ));
        Ok(())
    }

    /// Start a durable `Continue` run when idle, marking the record
    /// `native_acknowledged = true` so the control RPC settles immediately
    /// while live SSE deltas stream on `self.active`.
    pub(super) async fn pi_continue(
        &mut self,
        peer: &mut Peer,
        record: &MessageRecord,
    ) -> anyhow::Result<()> {
        stream_events::emit_turn_start(&record.id);
        self.active = Some(ActiveTurn {
            message_id: record.id.clone(),
            text: String::new(),
            turn_id: None,
            texts: Vec::new(),
            steers: Vec::new(),
            interrupts: Vec::new(),
            usage: None,
            acknowledged: true,
            streamed_delta: false,
            failure: None,
        });
        self.state.phase = DriverPhase::Busy;
        self.state.active_message_id = Some(record.id.clone());
        self.state.current_turn_id = None;
        self.persist_state()?;
        peer.send(&json!({"op": "continue", "message_id": record.id}))
            .await?;
        log(format!("message {} running (continue)", record.id));
        Ok(())
    }

    /// Withdraw a queued follow-up from `codewire-pi-durable`'s inbox and
    /// mark its pending `MessageRecord` interrupted so it never replays.
    pub(super) async fn pi_cancel_queued(
        &mut self,
        peer: &mut Peer,
        record: &MessageRecord,
    ) -> anyhow::Result<()> {
        let target = record.text.trim();
        peer.send(&json!({"op": "cancel_queued", "item_id": target}))
            .await?;
        self.pi.queued.retain(|id| id != target);
        self.queue.retain(|id| id != target);
        // Best-effort: message may already be terminal or removed.
        if let Ok(target_uuid) = canonical_uuid(target)
            && message_path(&self.dir, &target_uuid).exists()
        {
            let _ = update_message(&self.dir, &target_uuid, |r| {
                if r.state == MessageState::Accepted {
                    r.fail(MessageState::Interrupted, "cancelled while queued");
                }
            });
        }
        update_message(&self.dir, &record.id, |r| {
            r.native_acknowledged = true;
            r.transition(MessageState::Completed);
        })?;
        self.persist_state()?;
        Ok(())
    }

    /// Ask `codewire-pi-durable` to fork at `record.text` into the
    /// deterministic child driver ID. Completion is recorded once `forked`
    /// arrives from the guest runner.
    pub(super) async fn pi_fork(
        &mut self,
        peer: &mut Peer,
        record: &MessageRecord,
    ) -> anyhow::Result<()> {
        let target_driver_id = platform_managed_fork_driver_id(&record.id)
            .map_err(|reason| anyhow::anyhow!("invalid fork request ID: {reason}"))?;
        self.pi.pending_forks.insert(
            record.id.clone(),
            (record.text.clone(), target_driver_id.clone()),
        );
        peer.send(&json!({
            "op": "fork",
            "request_id": record.id,
            "entry_id": record.text,
            "target_driver_id": target_driver_id,
        }))
        .await?;
        Ok(())
    }

    pub(super) async fn handle_pi_event(&mut self, value: Value) -> anyhow::Result<()> {
        match value
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
        {
            "ready" => Ok(()),
            "turn_start" => self.on_pi_turn_start(&value),
            "delta" => self.on_pi_delta(&value),
            "tool_start" => {
                let id = value
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .unwrap_or("tool");
                let name = value.get("name").and_then(Value::as_str).unwrap_or("tool");
                log(format!("tool {name}"));
                if let Some(active) = self.active.as_ref() {
                    stream_events::emit_tool_start(&active.message_id, id, "tool", name);
                }
                Ok(())
            }
            "tool_end" => {
                let id = value
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .unwrap_or("tool");
                let name = value.get("name").and_then(Value::as_str).unwrap_or("tool");
                let ok = !value
                    .get("failed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(active) = self.active.as_ref() {
                    stream_events::emit_tool_end(&active.message_id, id, ok, name);
                }
                Ok(())
            }
            "inbox" => {
                if let Some(items) = value.get("items") {
                    stream_events::emit_inbox(items);
                }
                Ok(())
            }
            "usage" => {
                if let (Some(used), Some(size)) = (
                    value.get("used").and_then(Value::as_u64),
                    value.get("size").and_then(Value::as_u64),
                ) {
                    let usage_val = json!({"used": used, "size": size});
                    if let Some(active) = self.active.as_mut() {
                        active.usage = Some(usage_val);
                    }
                    stream_events::emit_usage(used, size);
                }
                Ok(())
            }
            "turn_end" => self.on_pi_turn_end(&value).await,
            "forked" => self.on_pi_forked(&value),
            "fork_error" => self.on_pi_fork_error(&value),
            "error" => self.on_pi_error(&value).await,
            _ => Ok(()),
        }
    }

    fn on_pi_turn_start(&mut self, value: &Value) -> anyhow::Result<()> {
        let turn_id = value
            .get("turn_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let event_msg_id = value
            .get("message_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        if self.active.is_none()
            && let Some(msg_id) = event_msg_id.as_deref()
            && let Ok(canonical) = canonical_uuid(msg_id)
            && message_path(&self.dir, &canonical).exists()
        {
            self.pi.queued.retain(|id| id != &canonical);
            let record = update_message(&self.dir, &canonical, |r| {
                r.transition(MessageState::Running);
                if let Some(turn) = &turn_id {
                    r.turn_id = Some(turn.clone());
                }
                r.native_acknowledged = true;
            })?;
            let text = turn_text(&record);
            if !text.is_empty() {
                stream_events::emit_user_message(&canonical, &text);
            }
            stream_events::emit_turn_start(&canonical);
            self.active = Some(ActiveTurn {
                message_id: canonical.clone(),
                text: text.clone(),
                turn_id: turn_id.clone(),
                texts: Vec::new(),
                steers: Vec::new(),
                interrupts: Vec::new(),
                usage: None,
                acknowledged: true,
                streamed_delta: false,
                failure: None,
            });
            self.state.phase = DriverPhase::Busy;
            self.state.active_message_id = Some(canonical.clone());
            self.state.current_turn_id = turn_id;
            self.persist_state()?;
            log(format!(
                "message {} running: {}",
                canonical,
                super::preview(&text)
            ));
            return Ok(());
        }

        if let (Some(turn), Some(active)) = (turn_id, self.active.as_mut()) {
            active.turn_id = Some(turn.clone());
            active.acknowledged = true;
            let msg_id = active.message_id.clone();
            self.record_turn(&msg_id, &turn)?;
        }
        Ok(())
    }

    fn on_pi_delta(&mut self, value: &Value) -> anyhow::Result<()> {
        let Some(delta) = value.get("text").and_then(Value::as_str) else {
            return Ok(());
        };
        if delta.is_empty() {
            return Ok(());
        }
        let event_msg_id = value
            .get("message_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        if let Some(active) = self.active.as_mut()
            && event_msg_id.is_none_or(|id| id == active.message_id)
        {
            active.streamed_delta = true;
            stream_events::emit_delta(&active.message_id, delta);
            active.texts.push(delta.to_owned());
        }
        Ok(())
    }

    async fn on_pi_turn_end(&mut self, value: &Value) -> anyhow::Result<()> {
        let event_msg_id = value
            .get("message_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let Some(active) = self.active.as_ref() else {
            return Ok(());
        };
        if let Some(msg_id) = event_msg_id
            && msg_id != active.message_id
        {
            return Ok(());
        }
        let text = (!active.texts.is_empty()).then(|| active.texts.concat());
        let usage = value.get("usage").cloned().or_else(|| active.usage.clone());
        let status_str = value
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("completed");
        let (status, error) = match status_str {
            "completed" => (TurnStatus::Completed, None),
            "interrupted" | "aborted" => (TurnStatus::Interrupted, None),
            _ => {
                let detail = value
                    .get("reason")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("Pi Durable turn failed");
                (TurnStatus::Failed, Some(turn_failure::sanitize(detail)))
            }
        };
        self.finish_turn(status, text, error, usage).await
    }

    fn on_pi_forked(&mut self, value: &Value) -> anyhow::Result<()> {
        let req_id = value
            .get("request_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                (self.pi.pending_forks.len() == 1)
                    .then(|| self.pi.pending_forks.keys().next().cloned())
                    .flatten()
            });
        let Some(req_id) = req_id else {
            return Ok(());
        };
        let Some((source_msg_id, target_driver_id)) = self.pi.pending_forks.remove(&req_id) else {
            return Ok(());
        };
        write_fork_seed(
            &self.environment,
            &self.config.driver_id,
            &req_id,
            &source_msg_id,
            &target_driver_id,
        )?;
        update_message(&self.dir, &req_id, |r| {
            r.native_acknowledged = true;
            r.result = Some(target_driver_id.clone());
            r.transition(MessageState::Completed);
        })?;
        log(format!(
            "forked conversation into driver {target_driver_id}"
        ));
        Ok(())
    }

    fn on_pi_fork_error(&mut self, value: &Value) -> anyhow::Result<()> {
        let req_id = value
            .get("request_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                (self.pi.pending_forks.len() == 1)
                    .then(|| self.pi.pending_forks.keys().next().cloned())
                    .flatten()
            });
        let Some(req_id) = req_id else {
            return Ok(());
        };
        if self.pi.pending_forks.remove(&req_id).is_none() {
            return Ok(());
        }
        let detail = value
            .get("message")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Pi Durable fork failed");
        update_message(&self.dir, &req_id, |r| {
            r.fail(MessageState::Error, turn_failure::sanitize(detail));
        })?;
        Ok(())
    }

    async fn on_pi_error(&mut self, value: &Value) -> anyhow::Result<()> {
        let detail = value
            .get("message")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Pi Durable runner error");
        let sanitized = turn_failure::sanitize(detail);
        log(format!("pi error: {sanitized}"));
        if self.active.is_some() {
            self.finish_turn(TurnStatus::Failed, None, Some(sanitized.clone()), None)
                .await?;
        } else if self.pi.pending_forks.len() == 1
            && let Some(req_id) = self.pi.pending_forks.keys().next().cloned()
        {
            self.pi.pending_forks.remove(&req_id);
            update_message(&self.dir, &req_id, |r| {
                r.fail(MessageState::Error, sanitized.clone());
            })?;
        }
        Ok(())
    }
}

/// Seed a newly prepared Pi Durable forked conversation's `stage/messages/`
/// directory with the parent conversation's chronological conversational
/// history up to and including the forked turn.
///
/// Returns the consumed seed file path so the caller can remove it once the
/// staged driver directory has been atomically renamed into place.
#[cfg(target_os = "linux")]
pub(super) fn hydrate_fork_messages(
    environment: &DriverEnvironment,
    agents: &Path,
    stage: &Path,
    origin: &super::platform_control::Origin,
    config: &super::AgentConfig,
    child_session_id: &str,
) -> anyhow::Result<Option<PathBuf>> {
    use anyhow::{Context as _, ensure};

    if config.agent != super::AgentKind::Pi || config.initial_message_id.is_some() {
        return Ok(None);
    }
    let seed_path = fork_seed_path(agents, &config.driver_id);
    match std::fs::symlink_metadata(&seed_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
        Ok(_) => {}
    }
    let seed: PiForkSeed = super::host_control::private_record(&seed_path)?;
    ensure!(seed.version == 1, "invalid Pi fork seed version");
    let parent_driver = canonical_uuid(&seed.parent_driver_id)?;
    let fork_req_id = canonical_uuid(&seed.fork_request_id)?;
    let derived = platform_managed_fork_driver_id(&fork_req_id)
        .map_err(|reason| anyhow::anyhow!("invalid Pi fork derivation: {reason}"))?;
    ensure!(
        derived == config.driver_id,
        "Pi fork seed does not match derived child driver"
    );
    let parent_origin = super::platform_control::marker(environment, &parent_driver)?
        .context("Pi fork parent origin missing")?;
    ensure!(
        super::platform_control::same_scope(origin, &parent_origin),
        "Pi fork parent scope differs"
    );
    let parent_dir = super::driver_dir(environment, &parent_driver)?;
    let fork_record = load_message(&parent_dir, &fork_req_id)?;
    ensure!(
        fork_record.action == MessageAction::Fork
            && fork_record.state == MessageState::Completed
            && fork_record.text == seed.source_message_id,
        "Pi fork parent record is not a completed fork matching the seed"
    );
    copy_parent_messages_up_to(
        &parent_dir,
        stage,
        &config.driver_id,
        child_session_id,
        &seed.source_message_id,
    )?;
    Ok(Some(seed_path))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn copy_parent_messages_up_to(
    parent_dir: &Path,
    stage: &Path,
    child_driver_id: &str,
    child_session_id: &str,
    source_message_id: &str,
) -> anyhow::Result<()> {
    for msg_id in ordered_message_ids(parent_dir)? {
        let mut record = load_message(parent_dir, &msg_id)?;
        let is_target = record.id == source_message_id;
        if matches!(
            record.action,
            MessageAction::Interrupt | MessageAction::CancelQueued | MessageAction::Fork
        ) {
            if is_target {
                break;
            }
            continue;
        }
        record.driver_id = child_driver_id.to_owned();
        record.target_session_id = child_session_id.to_owned();
        record.platform_launch_generation = Some(1);
        record.member_launch_generation = None;
        record.notification = None;
        record.pause_notification = None;
        record.source = None;
        write_private_json(&message_path(stage, &record.id), &record)?;
        if is_target {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "pi_tests.rs"]
mod tests;
