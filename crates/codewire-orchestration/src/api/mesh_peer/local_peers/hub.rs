//! In-memory registry, bounded task queue, and metadata-only message ledger for
//! Mesh-attached Local VMs and Trusted Local Hosts (#7478).
//!
//! Prompt bodies, reply text, and command output NEVER persist in this ledger
//! or in PostgreSQL; tasks carry live payloads strictly over oneshot channels
//! between the requesting RPC and the active host-side Mesh peer bridge.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::{AppError, AppResult};
use tokio::sync::{Notify, oneshot};
use uuid::Uuid;

use crate::api::mesh_peer::{
    MAX_SENDS_PER_MINUTE, ManagedRecordState, is_terminal_state, timestamp_from_dt,
    to_message_state_proto,
};
use crate::workspace_binding::MeshReplyTarget;

/// Maximum silence before a local Mesh peer bridge is treated as offline.
pub const LOCAL_PEER_OFFLINE_AFTER: Duration = Duration::from_secs(45);

type TaskOutput = Option<proto::complete_local_mesh_peer_task_request::Output>;

#[derive(Clone, Debug)]
pub struct LocalPeerSnapshot {
    pub peer_id: String,
    pub org_id: String,
    pub network_id: String,
    pub node_name: String,
    pub placement: proto::MeshPeerPlacement,
    pub owner_user_id: String,
    pub network_access: Option<String>,
    pub session_id: String,
    pub generation: u64,
    pub sessions: Vec<proto::MeshPeerSession>,
    pub online: bool,
}

struct LocalPeerEntry {
    snapshot: LocalPeerSnapshot,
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

/// Metadata-only message record when `to_peer` is a local peer (zero message or
/// reply text stored).
#[derive(Clone, Debug)]
pub(in crate::api::mesh_peer) struct LocalTargetMessage {
    pub(in crate::api::mesh_peer) message_id: String,
    pub(in crate::api::mesh_peer) request_id: String,
    pub(in crate::api::mesh_peer) org_id: String,
    pub(in crate::api::mesh_peer) network_id: String,
    pub(in crate::api::mesh_peer) from_peer_id: String,
    pub(in crate::api::mesh_peer) from_peer_name: String,
    pub(in crate::api::mesh_peer) from_user_id: String,
    pub(in crate::api::mesh_peer) from_session_id: String,
    pub(in crate::api::mesh_peer) from_is_local: bool,
    pub(in crate::api::mesh_peer) to_peer_id: String,
    pub(in crate::api::mesh_peer) to_peer_name: String,
    pub(in crate::api::mesh_peer) to_session_id: String,
    pub(in crate::api::mesh_peer) to_session_name: String,
    pub(in crate::api::mesh_peer) to_driver_id: String,
    pub(in crate::api::mesh_peer) notify_sender_session: String,
    pub(in crate::api::mesh_peer) delivery: String,
    pub(in crate::api::mesh_peer) state: String,
    pub(in crate::api::mesh_peer) report_status: String,
    pub(in crate::api::mesh_peer) seq: u64,
    pub(in crate::api::mesh_peer) fingerprint_sha256: String,
    pub(in crate::api::mesh_peer) hop_count: i32,
    pub(in crate::api::mesh_peer) reply_delivered: bool,
    pub(in crate::api::mesh_peer) created_at: chrono::DateTime<chrono::Utc>,
    pub(in crate::api::mesh_peer) settled_at: Option<chrono::DateTime<chrono::Utc>>,
    pub(in crate::api::mesh_peer) wake: Arc<Notify>,
}

impl LocalTargetMessage {
    pub(in crate::api::mesh_peer) fn to_proto(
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
            state: to_message_state_proto(&self.state).into(),
            reply_text,
            error_reason,
            hop_count: u32::try_from(self.hop_count).unwrap_or(0),
            created_at: Some(timestamp_from_dt(self.created_at)).into(),
            settled_at: self.settled_at.map(timestamp_from_dt).into(),
            status: crate::api::mesh_peer::mailbox::report_status_to_proto(&self.report_status)
                .into(),
            seq: self.seq,
            ..Default::default()
        }
    }
}

#[derive(Default)]
struct HubInner {
    peers: HashMap<String, LocalPeerEntry>,
    in_flight_tasks: HashMap<String, InFlightTask>,
    local_messages: HashMap<String, LocalTargetMessage>,
    /// `(org_id, from_peer_id, request_id) -> message_id` for local-target messages.
    local_idempotency: HashMap<(String, String, String), String>,
    /// `message_id -> from_local_peer_id` for messages sent by a local peer
    /// (including messages addressed to Cloud or BYOM Sandboxes where SQL
    /// `from_peer_id` is `NULL`).
    local_senders: HashMap<String, String>,
    /// `(org_id, from_local_peer_id, request_id) -> message_id` for messages sent
    /// by a local peer to a Cloud/BYOM Sandbox.
    local_sender_sql_idempotency: HashMap<(String, String, String), String>,
    /// Sliding 60-second send timestamps per `peer_id` for rate-limiting.
    send_timestamps: HashMap<String, VecDeque<Instant>>,
    /// Per-target inbox arrival wakeups for `WaitMeshEvents`.
    inbox_wakes: HashMap<String, Arc<Notify>>,
}

#[derive(Clone)]
pub struct LocalMeshPeerHub {
    inner: Arc<Mutex<HubInner>>,
    offline_after: Duration,
    next_seq: Arc<AtomicU64>,
}

impl Default for LocalMeshPeerHub {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalMeshPeerHub {
    pub fn new() -> Self {
        Self::with_offline_after(LOCAL_PEER_OFFLINE_AFTER)
    }

    pub fn with_offline_after(offline_after: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HubInner::default())),
            offline_after,
            next_seq: Arc::new(AtomicU64::new(1)),
        }
    }

    pub(in crate::api::mesh_peer) fn alloc_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(in crate::api::mesh_peer) fn max_seq_for_target(&self, target_peer_id: &str) -> u64 {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .local_messages
            .values()
            .filter(|m| m.to_peer_id == target_peer_id)
            .map(|m| m.seq)
            .max()
            .unwrap_or(0)
    }

    pub(in crate::api::mesh_peer) fn inbox_wake_for(&self, peer_id: &str) -> Arc<Notify> {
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

    pub(in crate::api::mesh_peer) fn notify_inbox(&self, peer_id: &str) {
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

    fn is_entry_online(&self, entry: &LocalPeerEntry, now: Instant) -> bool {
        entry.connected && now.saturating_duration_since(entry.last_seen) <= self.offline_after
    }

    pub(in crate::api::mesh_peer) fn upsert_heartbeat(
        &self,
        incoming: LocalPeerSnapshot,
        disconnect: bool,
    ) -> AppResult<()> {
        let now = Instant::now();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(existing) = guard.peers.get(&incoming.peer_id)
            && existing.snapshot.owner_user_id != incoming.owner_user_id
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
            fail_tasks_for_peer(
                &mut guard,
                &incoming.peer_id,
                None,
                "local peer disconnected",
            );
            return Ok(());
        }

        let rotated_from = guard
            .peers
            .get(&incoming.peer_id)
            .filter(|e| e.snapshot.session_id != incoming.session_id)
            .map(|e| e.snapshot.session_id.clone());
        if let Some(old_session) = rotated_from {
            fail_tasks_for_peer(
                &mut guard,
                &incoming.peer_id,
                Some(&old_session),
                "local peer session superseded",
            );
        }

        let mut online_snapshot = incoming;
        online_snapshot.online = true;
        match guard.peers.get_mut(&online_snapshot.peer_id) {
            Some(entry) => {
                if entry.snapshot.session_id != online_snapshot.session_id {
                    entry.pending_tasks.clear();
                }
                entry.snapshot = online_snapshot;
                entry.connected = true;
                entry.last_seen = now;
            }
            None => {
                let peer_id = online_snapshot.peer_id.clone();
                guard.peers.insert(
                    peer_id,
                    LocalPeerEntry {
                        snapshot: online_snapshot,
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

    pub(in crate::api::mesh_peer) fn verify_caller(
        &self,
        user_id: &str,
        requested_org_id: &str,
        peer_id: &str,
    ) -> AppResult<LocalPeerSnapshot> {
        let now = Instant::now();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = guard.peers.get(peer_id) else {
            return Err(AppError::Forbidden);
        };
        if entry.snapshot.owner_user_id != user_id {
            return Err(AppError::Forbidden);
        }
        if !requested_org_id.is_empty() && requested_org_id != entry.snapshot.org_id {
            return Err(AppError::Forbidden);
        }
        if !self.is_entry_online(entry, now) {
            return Err(AppError::Precondition(
                "local Mesh peer bridge is not currently connected".into(),
            ));
        }
        let mut snap = entry.snapshot.clone();
        snap.online = true;
        Ok(snap)
    }

    pub(in crate::api::mesh_peer) fn list_for_network(
        &self,
        org_id: &str,
        network_id: &str,
        caller_user_id: &str,
    ) -> Vec<LocalPeerSnapshot> {
        let now = Instant::now();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for entry in guard.peers.values() {
            if entry.snapshot.org_id == org_id
                && entry.snapshot.network_id == network_id
                && entry.snapshot.owner_user_id == caller_user_id
            {
                let mut snap = entry.snapshot.clone();
                snap.online = self.is_entry_online(entry, now);
                if !snap.online {
                    snap.sessions.clear();
                }
                out.push(snap);
            }
        }
        out
    }

    pub(in crate::api::mesh_peer) fn network_counts(
        &self,
        org_id: &str,
    ) -> HashMap<String, (i64, i64)> {
        let now = Instant::now();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut counts: HashMap<String, (i64, i64)> = HashMap::new();
        for entry in guard.peers.values() {
            if entry.snapshot.org_id != org_id {
                continue;
            }
            let slot = counts
                .entry(entry.snapshot.network_id.clone())
                .or_insert((0, 0));
            slot.0 += 1;
            if self.is_entry_online(entry, now) {
                slot.1 += 1;
            }
        }
        counts
    }

    pub(in crate::api::mesh_peer) fn resolve_target(
        &self,
        org_id: &str,
        network_id: &str,
        caller_user_id: &str,
        target_peer: &str,
    ) -> Option<LocalPeerSnapshot> {
        let now = Instant::now();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .peers
            .values()
            .find(|entry| {
                entry.snapshot.org_id == org_id
                    && entry.snapshot.network_id == network_id
                    && entry.snapshot.owner_user_id == caller_user_id
                    && (entry.snapshot.peer_id == target_peer
                        || entry.snapshot.node_name == target_peer)
            })
            .map(|entry| {
                let mut snap = entry.snapshot.clone();
                snap.online = self.is_entry_online(entry, now);
                snap
            })
    }

    pub(in crate::api::mesh_peer) fn is_peer_online(&self, peer_id: &str) -> bool {
        let now = Instant::now();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .peers
            .get(peer_id)
            .is_some_and(|entry| self.is_entry_online(entry, now))
    }

    pub(in crate::api::mesh_peer) async fn poll_task(
        &self,
        org_id: &str,
        user_id: &str,
        peer_id: &str,
        session_id: &str,
        wait: Duration,
    ) -> AppResult<Option<proto::LocalMeshPeerTask>> {
        let deadline = Instant::now() + wait;
        loop {
            let wake = {
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(entry) = guard.peers.get_mut(peer_id) else {
                    return Err(AppError::NotFound(
                        "local Mesh peer session not found".into(),
                    ));
                };
                if entry.snapshot.owner_user_id != user_id || entry.snapshot.org_id != org_id {
                    return Err(AppError::Forbidden);
                }
                if !entry.connected || entry.snapshot.session_id != session_id {
                    return Err(AppError::Precondition(
                        "local Mesh peer session was superseded".into(),
                    ));
                }
                entry.last_seen = Instant::now();
                if let Some(task) = entry.pending_tasks.pop_front() {
                    return Ok(Some(task));
                }
                Arc::clone(&entry.wake)
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let _ = tokio::time::timeout(remaining, wake.notified()).await;
        }
    }

    pub(in crate::api::mesh_peer) fn complete_task(
        &self,
        org_id: &str,
        user_id: &str,
        peer_id: &str,
        session_id: &str,
        req: proto::CompleteLocalMeshPeerTaskRequest,
    ) -> AppResult<()> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = guard.peers.get_mut(peer_id) else {
            return Err(AppError::NotFound(
                "local Mesh peer session not found".into(),
            ));
        };
        if entry.snapshot.owner_user_id != user_id || entry.snapshot.org_id != org_id {
            return Err(AppError::Forbidden);
        }
        if entry.snapshot.session_id != session_id {
            return Err(AppError::Precondition(
                "local Mesh peer session was superseded".into(),
            ));
        }
        entry.last_seen = Instant::now();
        if let Some(in_flight) = guard.in_flight_tasks.remove(&req.task_id)
            && in_flight.peer_id == peer_id
            && in_flight.session_id == session_id
        {
            let outcome = if req.error.trim().is_empty() {
                Ok(req.output)
            } else {
                Err(req.error)
            };
            let _ = in_flight.tx.send(outcome);
        }
        Ok(())
    }

    pub(in crate::api::mesh_peer) async fn dispatch_task(
        &self,
        peer_id: &str,
        kind: proto::local_mesh_peer_task::Kind,
        timeout: Duration,
    ) -> AppResult<TaskOutput> {
        let (task_id, rx) = {
            let now = Instant::now();
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = guard.peers.get(peer_id) else {
                return Err(AppError::Precondition(
                    "target local peer is offline".into(),
                ));
            };
            if !self.is_entry_online(entry, now) {
                return Err(AppError::Precondition(
                    "target local peer is offline".into(),
                ));
            }
            let session_id = entry.snapshot.session_id.clone();
            let wake = Arc::clone(&entry.wake);
            let task_id = Uuid::new_v4().hyphenated().to_string();
            let (tx, rx) = oneshot::channel();
            guard.in_flight_tasks.insert(
                task_id.clone(),
                InFlightTask {
                    peer_id: peer_id.to_owned(),
                    session_id,
                    tx,
                },
            );
            if let Some(entry_mut) = guard.peers.get_mut(peer_id) {
                entry_mut.pending_tasks.push_back(proto::LocalMeshPeerTask {
                    task_id: task_id.clone(),
                    kind: Some(kind),
                    ..Default::default()
                });
            }
            wake.notify_one();
            (task_id, rx)
        };

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(output))) => Ok(output),
            Ok(Ok(Err(err_msg))) => Err(map_bridge_task_error(&err_msg)),
            Ok(Err(_)) => Err(AppError::Upstream(
                "local Mesh peer disconnected before completing operation".into(),
            )),
            Err(_) => {
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.in_flight_tasks.remove(&task_id);
                Err(AppError::Coded {
                    status: StatusCode::GATEWAY_TIMEOUT,
                    code: "exec_timeout",
                    detail: "local Mesh peer operation timed out".into(),
                })
            }
        }
    }

    pub(in crate::api::mesh_peer) fn record_send_and_check_rate(
        &self,
        from_peer_id: &str,
        sql_recent: i64,
    ) -> AppResult<()> {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let queue = guard
            .send_timestamps
            .entry(from_peer_id.to_owned())
            .or_default();
        while queue
            .front()
            .is_some_and(|ts| now.saturating_duration_since(*ts) > window)
        {
            queue.pop_front();
        }
        let total = sql_recent.saturating_add(i64::try_from(queue.len()).unwrap_or(0));
        if total >= MAX_SENDS_PER_MINUTE {
            return Err(AppError::Coded {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "rate_limited",
                detail: "Mesh message rate limit exceeded (30/min per sandbox)".into(),
            });
        }
        queue.push_back(now);
        Ok(())
    }

    pub(in crate::api::mesh_peer) fn local_in_flight_count(
        &self,
        from_peer_id: &str,
        to_peer_id: &str,
    ) -> i64 {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        i64::try_from(
            guard
                .local_messages
                .values()
                .filter(|m| {
                    m.from_peer_id == from_peer_id
                        && m.to_peer_id == to_peer_id
                        && matches!(m.state.as_str(), "accepted" | "running")
                })
                .count(),
        )
        .unwrap_or(0)
    }

    pub(in crate::api::mesh_peer) fn lookup_local_hop(
        &self,
        org_id: &str,
        network_id: &str,
        message_id: &str,
    ) -> Option<i32> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .local_messages
            .get(message_id)
            .filter(|m| m.org_id == org_id && m.network_id == network_id)
            .map(|m| m.hop_count)
    }

    pub(in crate::api::mesh_peer) fn lookup_local_idempotent(
        &self,
        org_id: &str,
        from_peer_id: &str,
        request_id: &str,
    ) -> Option<LocalTargetMessage> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let msg_id = guard.local_idempotency.get(&(
            org_id.to_owned(),
            from_peer_id.to_owned(),
            request_id.to_owned(),
        ))?;
        guard.local_messages.get(msg_id).cloned()
    }

    pub(in crate::api::mesh_peer) fn insert_local_message(&self, msg: LocalTargetMessage) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.local_idempotency.insert(
            (
                msg.org_id.clone(),
                msg.from_peer_id.clone(),
                msg.request_id.clone(),
            ),
            msg.message_id.clone(),
        );
        if msg.from_is_local {
            guard
                .local_senders
                .insert(msg.message_id.clone(), msg.from_peer_id.clone());
        }
        guard.local_messages.insert(msg.message_id.clone(), msg);
    }

    pub(in crate::api::mesh_peer) fn record_local_sender_sql_message(
        &self,
        org_id: &str,
        from_local_peer_id: &str,
        request_id: &str,
        message_id: &str,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .local_senders
            .insert(message_id.to_owned(), from_local_peer_id.to_owned());
        guard.local_sender_sql_idempotency.insert(
            (
                org_id.to_owned(),
                from_local_peer_id.to_owned(),
                request_id.to_owned(),
            ),
            message_id.to_owned(),
        );
    }

    pub(in crate::api::mesh_peer) fn lookup_local_sender_sql_idempotent(
        &self,
        org_id: &str,
        from_local_peer_id: &str,
        request_id: &str,
    ) -> Option<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .local_sender_sql_idempotency
            .get(&(
                org_id.to_owned(),
                from_local_peer_id.to_owned(),
                request_id.to_owned(),
            ))
            .cloned()
    }

    pub(in crate::api::mesh_peer) fn local_sender_for_message(
        &self,
        message_id: &str,
    ) -> Option<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.local_senders.get(message_id).cloned()
    }

    pub(in crate::api::mesh_peer) fn get_local_message(
        &self,
        message_id: &str,
    ) -> Option<LocalTargetMessage> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.local_messages.get(message_id).cloned()
    }

    pub(in crate::api::mesh_peer) fn mark_local_message_running(&self, message_id: &str) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(msg) = guard.local_messages.get_mut(message_id)
            && msg.state == "accepted"
        {
            msg.state = "running".to_owned();
            msg.wake.notify_waiters();
        }
    }

    pub(in crate::api::mesh_peer) fn settle_local_message(
        &self,
        message_id: &str,
        terminal: ManagedRecordState,
    ) -> Option<(MeshReplyTarget, bool)> {
        if !terminal.is_terminal() {
            return None;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let msg = guard.local_messages.get_mut(message_id)?;
        let already_delivered = msg.reply_delivered;
        if !is_terminal_state(&msg.state) {
            msg.state = terminal.as_db_str().to_owned();
            msg.settled_at = Some(chrono::Utc::now());
        }
        msg.reply_delivered = true;
        msg.wake.notify_waiters();
        let target = MeshReplyTarget {
            message_id: msg.message_id.clone(),
            org_id: msg.org_id.clone(),
            from_peer_id: msg.from_peer_id.clone(),
            from_peer_creator_user_id: msg.from_user_id.clone(),
            to_peer_id: msg.to_peer_id.clone(),
            to_peer_name: msg.to_peer_name.clone(),
            to_session_id: msg.to_session_id.clone(),
            notify_sender_session: (!msg.notify_sender_session.is_empty())
                .then(|| msg.notify_sender_session.clone()),
            already_delivered,
        };
        Some((target, msg.from_is_local))
    }
}

fn fail_tasks_for_peer(
    guard: &mut HubInner,
    peer_id: &str,
    only_session: Option<&str>,
    reason: &str,
) {
    let matching: Vec<String> = guard
        .in_flight_tasks
        .iter()
        .filter(|(_, task)| {
            task.peer_id == peer_id && only_session.is_none_or(|s| task.session_id == s)
        })
        .map(|(id, _)| id.clone())
        .collect();
    for id in matching {
        if let Some(task) = guard.in_flight_tasks.remove(&id) {
            let _ = task.tx.send(Err(reason.to_owned()));
        }
    }
}

fn map_bridge_task_error(raw: &str) -> AppError {
    if let Some(rest) = raw.strip_prefix("not_found:") {
        AppError::NotFound(rest.trim().to_owned().into())
    } else if let Some(rest) = raw.strip_prefix("bad_request:") {
        AppError::BadRequest(rest.trim().to_owned().into())
    } else if let Some(rest) = raw.strip_prefix("precondition:") {
        AppError::Precondition(rest.trim().to_owned().into())
    } else if let Some(rest) = raw.strip_prefix("timeout:") {
        AppError::Coded {
            status: StatusCode::GATEWAY_TIMEOUT,
            code: "exec_timeout",
            detail: rest.trim().to_owned().into(),
        }
    } else {
        AppError::Upstream(raw.to_owned().into())
    }
}
