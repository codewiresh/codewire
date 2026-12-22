//! In-memory network policy, peer presence, bounded task queue, and
//! metadata-only message ledger for standalone Local Mesh (`cw mesh up`, #7478).
//!
//! Prompt bodies, reply text, and command output never persist in this ledger;
//! live payloads cross strictly over oneshot channels between the requesting
//! RPC and the target peer's active bridge.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use buffa_types::google::protobuf::Timestamp;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::{AppError, AppResult};
use time::OffsetDateTime;
use tokio::sync::{Notify, oneshot};
use uuid::Uuid;

pub(crate) const DEFAULT_OFFLINE_AFTER: Duration = Duration::from_secs(45);
pub(crate) const MAX_SENDS_PER_MINUTE: usize = 30;
pub(crate) const MAX_IN_FLIGHT_PER_PAIR: usize = 16;

type TaskOutput = Option<proto::complete_local_mesh_peer_task_request::Output>;

#[derive(Clone, Debug)]
pub(crate) struct PeerSnapshot {
    pub(crate) peer_id: String,
    pub(crate) org_id: String,
    pub(crate) network_id: String,
    pub(crate) node_name: String,
    pub(crate) placement: proto::MeshPeerPlacement,
    pub(crate) owner_principal_id: String,
    pub(crate) network_access: Option<String>,
    pub(crate) session_id: String,
    pub(crate) generation: u64,
    pub(crate) sessions: Vec<proto::MeshPeerSession>,
    pub(crate) online: bool,
}

struct PeerEntry {
    snapshot: PeerSnapshot,
    connected: bool,
    last_seen: Instant,
    pending_tasks: VecDeque<proto::LocalMeshPeerTask>,
    wake: Arc<Notify>,
}

struct InFlightTask {
    peer_id: String,
    session_id: String,
    tx: oneshot::Sender<Result<TaskOutput, String>>,
}

#[derive(Clone, Debug)]
pub(crate) struct StandaloneMessageRecord {
    pub(crate) message_id: String,
    pub(crate) request_id: String,
    pub(crate) org_id: String,
    pub(crate) from_peer_id: String,
    pub(crate) from_peer_name: String,
    pub(crate) from_principal_id: String,
    pub(crate) from_session_id: String,
    pub(crate) from_is_local: bool,
    pub(crate) to_peer_id: String,
    pub(crate) to_peer_name: String,
    pub(crate) to_session_id: String,
    pub(crate) to_session_name: String,
    pub(crate) to_driver_id: String,
    pub(crate) notify_sender_session: String,
    pub(crate) delivery: String,
    pub(crate) state: String,
    pub(crate) report_status: String,
    pub(crate) seq: u64,
    pub(crate) fingerprint_sha256: String,
    pub(crate) hop_count: i32,
    pub(crate) reply_delivered: bool,
    pub(crate) created_at: OffsetDateTime,
    pub(crate) settled_at: Option<OffsetDateTime>,
    pub(crate) wake: Arc<Notify>,
}

impl StandaloneMessageRecord {
    pub(crate) fn to_proto(
        &self,
        reply_text: String,
        error_reason: String,
    ) -> proto::MeshPeerMessage {
        proto::MeshPeerMessage {
            message_id: self.message_id.clone(),
            request_id: self.request_id.clone(),
            from_peer_id: self.from_peer_id.clone(),
            from_peer_name: self.from_peer_name.clone(),
            from_session_id: self.from_session_id.clone(),
            to_peer_id: self.to_peer_id.clone(),
            to_peer_name: self.to_peer_name.clone(),
            to_session_id: self.to_session_id.clone(),
            to_session_name: self.to_session_name.clone(),
            delivery: self.delivery.clone(),
            state: super::to_message_state_proto(&self.state).into(),
            reply_text,
            error_reason,
            hop_count: u32::try_from(self.hop_count).unwrap_or(0),
            created_at: Some(timestamp_from_dt(self.created_at)).into(),
            settled_at: self.settled_at.map(timestamp_from_dt).into(),
            status: super::events::report_status_to_proto(&self.report_status).into(),
            seq: self.seq,
            ..Default::default()
        }
    }
}

pub(crate) fn timestamp_from_dt(dt: OffsetDateTime) -> Timestamp {
    Timestamp {
        seconds: dt.unix_timestamp(),
        nanos: i32::try_from(dt.nanosecond()).unwrap_or(0),
        ..Default::default()
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct StandaloneInboxCursor {
    pub(crate) acked_through_seq: u64,
    pub(crate) acked_message_ids: HashSet<String>,
}

impl StandaloneInboxCursor {
    pub(crate) fn is_acked(&self, seq: u64, message_id: &str) -> bool {
        (seq > 0 && seq <= self.acked_through_seq) || self.acked_message_ids.contains(message_id)
    }
}

#[derive(Default)]
struct HubInner {
    policies: HashMap<(String, String), String>,
    peers: HashMap<String, PeerEntry>,
    in_flight_tasks: HashMap<String, InFlightTask>,
    messages: HashMap<String, StandaloneMessageRecord>,
    idempotency: HashMap<(String, String, String), String>,
    send_timestamps: HashMap<String, VecDeque<Instant>>,
    cursors: HashMap<(String, String, String), StandaloneInboxCursor>,
    inbox_wakes: HashMap<String, Arc<Notify>>,
}

#[derive(Clone)]
pub(crate) struct StandaloneMeshPeerHub {
    inner: Arc<Mutex<HubInner>>,
    offline_after: Duration,
    next_seq: Arc<AtomicU64>,
}

impl StandaloneMeshPeerHub {
    pub(crate) fn new() -> Self {
        Self::with_offline_after(DEFAULT_OFFLINE_AFTER)
    }

    pub(crate) fn with_offline_after(offline_after: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HubInner::default())),
            offline_after,
            next_seq: Arc::new(AtomicU64::new(1)),
        }
    }

    pub(crate) fn alloc_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn inbox_wake_for(&self, peer_id: &str) -> Arc<Notify> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .inbox_wakes
            .entry(peer_id.to_owned())
            .or_insert_with(|| Arc::new(Notify::new()))
            .clone()
    }

    pub(crate) fn notify_inbox(&self, peer_id: &str) {
        let wake = {
            let guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.inbox_wakes.get(peer_id).cloned()
        };
        if let Some(wake) = wake {
            wake.notify_waiters();
        }
    }

    pub(crate) fn load_cursor(
        &self,
        org_id: &str,
        peer_id: &str,
        scope: &str,
    ) -> StandaloneInboxCursor {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .cursors
            .get(&(org_id.to_owned(), peer_id.to_owned(), scope.to_owned()))
            .cloned()
            .unwrap_or_default()
    }

    pub(crate) fn ack_cursor(
        &self,
        org_id: &str,
        peer_id: &str,
        scope: &str,
        ack_all: bool,
        through_seq: u64,
        message_ids: &[String],
    ) -> (u64, u32) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let max_target_seq = guard
            .messages
            .values()
            .filter(|m| m.org_id == org_id && m.to_peer_id == peer_id)
            .map(|m| m.seq)
            .max()
            .unwrap_or(0);
        let cursor = guard
            .cursors
            .entry((org_id.to_owned(), peer_id.to_owned(), scope.to_owned()))
            .or_default();
        let mut acked_count: u32 = 0;
        if ack_all {
            let target = if through_seq > 0 {
                through_seq
            } else {
                max_target_seq
            };
            if target > cursor.acked_through_seq {
                acked_count = u32::try_from(target - cursor.acked_through_seq).unwrap_or(u32::MAX);
                cursor.acked_through_seq = target;
            }
        }
        for id in message_ids {
            if cursor.acked_message_ids.insert(id.clone()) {
                acked_count = acked_count.saturating_add(1);
            }
        }
        (cursor.acked_through_seq, acked_count)
    }

    fn is_entry_online(&self, entry: &PeerEntry, now: Instant) -> bool {
        entry.connected && now.saturating_duration_since(entry.last_seen) <= self.offline_after
    }

    pub(crate) fn network_policy(&self, org_id: &str, network_id: &str) -> String {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .policies
            .get(&(org_id.to_owned(), network_id.to_owned()))
            .cloned()
            .unwrap_or_else(|| "managed".to_owned())
    }

    pub(crate) fn set_network_policy(&self, org_id: &str, network_id: &str, access: String) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .policies
            .insert((org_id.to_owned(), network_id.to_owned()), access);
    }

    pub(crate) fn network_counts(&self, org_id: &str, network_id: &str) -> (u32, u32) {
        let now = Instant::now();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut attached: u32 = 0;
        let mut online: u32 = 0;
        for entry in guard.peers.values() {
            if entry.snapshot.org_id == org_id && entry.snapshot.network_id == network_id {
                attached = attached.saturating_add(1);
                if self.is_entry_online(entry, now) {
                    online = online.saturating_add(1);
                }
            }
        }
        (attached, online)
    }

    pub(crate) fn upsert_heartbeat(
        &self,
        incoming: PeerSnapshot,
        disconnect: bool,
    ) -> AppResult<()> {
        let now = Instant::now();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(existing) = guard.peers.get(&incoming.peer_id)
            && existing.snapshot.owner_principal_id != incoming.owner_principal_id
        {
            return Err(AppError::Forbidden);
        }

        let name_conflict = guard.peers.values().any(|entry| {
            entry.snapshot.peer_id != incoming.peer_id
                && entry.snapshot.org_id == incoming.org_id
                && entry.snapshot.network_id == incoming.network_id
                && entry.snapshot.node_name == incoming.node_name
                && self.is_entry_online(entry, now)
        });
        if name_conflict {
            return Err(AppError::Conflict(
                format!(
                    "another active local peer in network '{}' already uses node name '{}'",
                    incoming.network_id, incoming.node_name
                )
                .into(),
            ));
        }

        if disconnect {
            if let Some(mut removed) = guard.peers.remove(&incoming.peer_id) {
                removed.connected = false;
                removed.wake.notify_waiters();
            }
            fail_tasks_for_peer(&mut guard, &incoming.peer_id, "local peer disconnected");
            return Ok(());
        }

        match guard.peers.get_mut(&incoming.peer_id) {
            Some(entry) => {
                if incoming.generation < entry.snapshot.generation {
                    return Err(AppError::Precondition(
                        "stale local Mesh peer generation".into(),
                    ));
                }
                let session_changed = entry.snapshot.session_id != incoming.session_id;
                let peer_id = incoming.peer_id.clone();
                entry.snapshot = incoming;
                entry.snapshot.online = true;
                entry.connected = true;
                entry.last_seen = now;
                if session_changed {
                    entry.pending_tasks.clear();
                    entry.wake.notify_waiters();
                    fail_tasks_for_peer(
                        &mut guard,
                        &peer_id,
                        "local peer restarted its bridge session",
                    );
                }
            }
            None => {
                let peer_id = incoming.peer_id.clone();
                let mut snap = incoming;
                snap.online = true;
                guard.peers.insert(
                    peer_id,
                    PeerEntry {
                        snapshot: snap,
                        connected: true,
                        last_seen: now,
                        pending_tasks: VecDeque::new(),
                        wake: Arc::new(Notify::new()),
                    },
                );
            }
        }
        Ok(())
    }

    pub(crate) fn list_peers_for_owner(
        &self,
        org_id: &str,
        network_id: &str,
        owner_principal_id: &str,
    ) -> Vec<PeerSnapshot> {
        let now = Instant::now();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for entry in guard.peers.values() {
            if entry.snapshot.org_id == org_id
                && entry.snapshot.network_id == network_id
                && entry.snapshot.owner_principal_id == owner_principal_id
            {
                let mut snap = entry.snapshot.clone();
                snap.online = self.is_entry_online(entry, now);
                out.push(snap);
            }
        }
        out.sort_by(|a, b| a.node_name.cmp(&b.node_name));
        out
    }

    pub(crate) fn find_peer_by_id_for_owner(
        &self,
        org_id: &str,
        owner_principal_id: &str,
        peer_id: &str,
    ) -> Option<PeerSnapshot> {
        let now = Instant::now();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.peers.get(peer_id)?;
        if entry.snapshot.org_id != org_id
            || entry.snapshot.owner_principal_id != owner_principal_id
        {
            return None;
        }
        let mut snap = entry.snapshot.clone();
        snap.online = self.is_entry_online(entry, now);
        Some(snap)
    }

    pub(crate) fn resolve_target_peer(
        &self,
        org_id: &str,
        network_id: Option<&str>,
        owner_principal_id: &str,
        target: &str,
    ) -> Option<PeerSnapshot> {
        let now = Instant::now();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.peers.values().find(|entry| {
            entry.snapshot.org_id == org_id
                && network_id.is_none_or(|net| entry.snapshot.network_id == net)
                && entry.snapshot.owner_principal_id == owner_principal_id
                && (entry.snapshot.peer_id == target || entry.snapshot.node_name == target)
        })?;
        let mut snap = entry.snapshot.clone();
        snap.online = self.is_entry_online(entry, now);
        Some(snap)
    }

    pub(crate) async fn poll_task(
        &self,
        org_id: &str,
        owner_principal_id: &str,
        peer_id: &str,
        session_id: &str,
        wait_up_to: Duration,
    ) -> AppResult<Option<proto::LocalMeshPeerTask>> {
        let deadline = Instant::now() + wait_up_to;
        loop {
            let wake = {
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(entry) = guard.peers.get_mut(peer_id) else {
                    return Err(AppError::NotFound(
                        "local Mesh peer session is not registered".into(),
                    ));
                };
                if entry.snapshot.org_id != org_id
                    || entry.snapshot.owner_principal_id != owner_principal_id
                {
                    return Err(AppError::Forbidden);
                }
                if entry.snapshot.session_id != session_id || !entry.connected {
                    return Err(AppError::Precondition(
                        "local Mesh peer bridge session was superseded".into(),
                    ));
                }
                entry.last_seen = Instant::now();
                if let Some(task) = entry.pending_tasks.pop_front() {
                    return Ok(Some(task));
                }
                Arc::clone(&entry.wake)
            };

            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(now);
            if tokio::time::timeout(remaining, wake.notified())
                .await
                .is_err()
            {
                return Ok(None);
            }
        }
    }

    pub(crate) fn complete_task(
        &self,
        org_id: &str,
        owner_principal_id: &str,
        peer_id: &str,
        session_id: &str,
        task_id: &str,
        result: Result<TaskOutput, String>,
    ) -> AppResult<()> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.peers.get_mut(peer_id) {
            if entry.snapshot.org_id != org_id
                || entry.snapshot.owner_principal_id != owner_principal_id
            {
                return Err(AppError::Forbidden);
            }
            if entry.snapshot.session_id == session_id {
                entry.last_seen = Instant::now();
            }
        }
        if let Some(inflight) = guard.in_flight_tasks.remove(task_id)
            && inflight.peer_id == peer_id
            && inflight.session_id == session_id
        {
            let _ = inflight.tx.send(result); // Receiver may have timed out cleanly.
        }
        Ok(())
    }

    pub(crate) async fn dispatch_task(
        &self,
        org_id: &str,
        peer_id: &str,
        kind: proto::local_mesh_peer_task::Kind,
        timeout: Duration,
    ) -> AppResult<TaskOutput> {
        let task_id = Uuid::new_v4().hyphenated().to_string();
        let (tx, rx) = oneshot::channel();
        {
            let now = Instant::now();
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = guard.peers.get(peer_id) else {
                return Err(AppError::Precondition("target peer is offline".into()));
            };
            if entry.snapshot.org_id != org_id || !self.is_entry_online(entry, now) {
                return Err(AppError::Precondition("target peer is offline".into()));
            }
            let session_id = entry.snapshot.session_id.clone();
            let wake = Arc::clone(&entry.wake);
            if let Some(entry_mut) = guard.peers.get_mut(peer_id) {
                entry_mut.pending_tasks.push_back(proto::LocalMeshPeerTask {
                    task_id: task_id.clone(),
                    kind: Some(kind),
                    ..Default::default()
                });
            }
            guard.in_flight_tasks.insert(
                task_id.clone(),
                InFlightTask {
                    peer_id: peer_id.to_owned(),
                    session_id,
                    tx,
                },
            );
            wake.notify_waiters();
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(output))) => Ok(output),
            Ok(Ok(Err(err_msg))) => Err(map_task_error(&err_msg)),
            Ok(Err(_)) => Err(AppError::Precondition(
                "target peer disconnected while handling request".into(),
            )),
            Err(_) => {
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.in_flight_tasks.remove(&task_id);
                Err(AppError::Coded {
                    status: StatusCode::GATEWAY_TIMEOUT,
                    code: "mesh_peer_timeout",
                    detail: "timed out waiting for target Mesh peer".into(),
                })
            }
        }
    }

    pub(crate) fn check_and_record_send_rate(&self, sender_key: &str) -> AppResult<()> {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let timestamps = guard
            .send_timestamps
            .entry(sender_key.to_owned())
            .or_default();
        while timestamps
            .front()
            .is_some_and(|ts| now.saturating_duration_since(*ts) > window)
        {
            timestamps.pop_front();
        }
        if timestamps.len() >= MAX_SENDS_PER_MINUTE {
            return Err(AppError::Coded {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "rate_limited",
                detail: format!(
                    "Mesh peer send rate limit exceeded ({MAX_SENDS_PER_MINUTE} messages/minute)"
                )
                .into(),
            });
        }
        timestamps.push_back(now);
        Ok(())
    }

    pub(crate) fn count_in_flight_pair(
        &self,
        org_id: &str,
        sender_key: &str,
        to_peer_id: &str,
    ) -> usize {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .messages
            .values()
            .filter(|m| {
                let m_sender = if m.from_peer_id.is_empty() {
                    m.from_principal_id.as_str()
                } else {
                    m.from_peer_id.as_str()
                };
                m.org_id == org_id
                    && m_sender == sender_key
                    && m.to_peer_id == to_peer_id
                    && matches!(m.state.as_str(), "accepted" | "running")
            })
            .count()
    }

    pub(crate) fn lookup_idempotent_message(
        &self,
        org_id: &str,
        sender_key: &str,
        request_id: &str,
    ) -> Option<StandaloneMessageRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let msg_id = guard
            .idempotency
            .get(&(
                org_id.to_owned(),
                sender_key.to_owned(),
                request_id.to_owned(),
            ))?
            .clone();
        guard.messages.get(&msg_id).cloned()
    }

    pub(crate) fn get_message(
        &self,
        org_id: &str,
        message_id: &str,
    ) -> Option<StandaloneMessageRecord> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let msg = guard.messages.get(message_id)?;
        (msg.org_id == org_id).then(|| msg.clone())
    }

    pub(crate) fn insert_message(&self, sender_key: &str, msg: StandaloneMessageRecord) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.idempotency.insert(
            (
                msg.org_id.clone(),
                sender_key.to_owned(),
                msg.request_id.clone(),
            ),
            msg.message_id.clone(),
        );
        guard.messages.insert(msg.message_id.clone(), msg);
    }

    pub(crate) fn reconcile_message(
        &self,
        message_id: &str,
        observed_state: &str,
    ) -> Option<(StandaloneMessageRecord, bool)> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let msg = guard.messages.get_mut(message_id)?;
        let mut should_deliver_reply = false;
        if !super::is_terminal_state(&msg.state) {
            msg.state = observed_state.to_owned();
            if super::is_terminal_state(observed_state) {
                msg.settled_at = Some(OffsetDateTime::now_utc());
                if msg.from_is_local
                    && !msg.notify_sender_session.is_empty()
                    && !msg.reply_delivered
                {
                    msg.reply_delivered = true;
                    should_deliver_reply = true;
                }
                msg.wake.notify_waiters();
            }
        }
        Some((msg.clone(), should_deliver_reply))
    }
}

fn fail_tasks_for_peer(guard: &mut HubInner, peer_id: &str, reason: &str) {
    let matching: Vec<String> = guard
        .in_flight_tasks
        .iter()
        .filter(|(_, task)| task.peer_id == peer_id)
        .map(|(id, _)| id.clone())
        .collect();
    for id in matching {
        if let Some(inflight) = guard.in_flight_tasks.remove(&id) {
            let _ = inflight.tx.send(Err(reason.to_owned()));
        }
    }
}

fn map_task_error(raw: &str) -> AppError {
    if let Some(msg) = raw.strip_prefix("not_found:") {
        AppError::NotFound(msg.trim().to_owned().into())
    } else if let Some(msg) = raw.strip_prefix("bad_request:") {
        AppError::BadRequest(msg.trim().to_owned().into())
    } else if let Some(msg) = raw.strip_prefix("precondition:") {
        AppError::Precondition(msg.trim().to_owned().into())
    } else if let Some(msg) = raw.strip_prefix("timeout:") {
        AppError::Coded {
            status: StatusCode::GATEWAY_TIMEOUT,
            code: "mesh_peer_timeout",
            detail: msg.trim().to_owned().into(),
        }
    } else {
        AppError::ServiceUnavailable(raw.to_owned().into())
    }
}
