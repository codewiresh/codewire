//! Hosted front-door sessions through the credential relay (#4001).
//!
//! cw-egress's TLS front door reaches the credential broker only through the
//! relay epoch already running for its Pod's binding. Each admitted epoch
//! registers here a way to ask it to open one `FrontDoorBridge` stream, or to
//! have the front door's leaves signed; the relay token, the daemon's
//! workspace authorization and the epoch's handle never leave the epoch.
//! `EgressService.FrontDoorSession` and `SignInterceptionLeaves` find the
//! epoch by the Pod's live binding and ask. The newest admitted epoch of a
//! binding is the current one, so a session opened during a renewal joins the
//! successor and never the epoch that is draining.
//!
//! Frames cross unparsed, each exactly one front-door.v1 frame as on the
//! local socket: a four-byte big-endian length, then that many protobuf
//! bytes, at most [`CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES`]. Only that
//! length is read.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use codewire_daemon_proto::CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES;
use codewire_daemon_proto::broker::v1::SignInterceptionLeavesResponse;
use futures::stream::BoxStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tonic::Status;
use uuid::Uuid;

const LENGTH_BYTES: usize = 4;

/// The binding an epoch relays, exactly as the relay was started for it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BindingKey {
    pub environment_id: Uuid,
    pub pod_uid: String,
    pub generation: u64,
}

/// What may be asked of an admitted epoch.
pub enum EpochRequest {
    Join(Join),
    Sign(Sign),
}

/// A front-door session asking an epoch for one upstream stream.
pub struct Join {
    pub trace_context: codewire_server_core::obs::TraceContext,
    pub reply: oneshot::Sender<Result<Joined, Status>>,
}

/// cw-egress asking an epoch to have its front door's key signed. The
/// credential service signs for the epoch's own binding and hosts, found by
/// the epoch's credentials and handle; the request names neither.
pub struct Sign {
    /// The front door's P-256 public key, a DER SubjectPublicKeyInfo.
    pub leaf_public_key: Vec<u8>,
    pub trace_context: codewire_server_core::obs::TraceContext,
    pub reply: oneshot::Sender<Result<SignInterceptionLeavesResponse, Status>>,
}

/// One upstream: an epoch's `FrontDoorBridge` stream, already opened with
/// its binding's Ready. Messages cross unframed and unparsed. It ends with
/// its epoch.
pub struct Joined {
    /// Exactly what the broker listed for this stream.
    pub capabilities: Vec<String>,
    /// Guest messages toward the broker.
    pub guest: mpsc::Sender<Vec<u8>>,
    /// Host messages from the broker.
    pub host: BoxStream<'static, Result<Vec<u8>, Status>>,
    /// Ends the upstream when dropped.
    pub session: tokio_util::sync::DropGuard,
}

/// The Ready of a binding, unframed: the one encoding the hosted and local
/// carriers both check the front door's first frame against.
pub use codewire_credential_bridge::binding_ready;

/// The live epochs a front-door session may join, one current per binding.
#[derive(Default)]
pub struct FrontDoorEpochs {
    slots: Mutex<HashMap<BindingKey, Slot>>,
    /// The live session of each Pod, by its UID: at most one.
    sessions: Mutex<HashMap<String, LiveSession>>,
    next: AtomicU64,
    /// Woken at each registration, for a session waiting between epochs.
    registered: tokio::sync::Notify,
    /// The broker's last named refusal of each binding's epoch, and when
    /// (#6406): what a front door that finds no epoch is answered with.
    refused: Mutex<HashMap<BindingKey, (codewire_access::Refusal, tokio::time::Instant)>>,
}

/// How long a binding's named refusal is kept without a newer one: past the
/// relay's longest wait between admissions, as the daemon keeps its own.
pub const FRONT_DOOR_REFUSAL_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60);

struct LiveSession {
    id: u64,
    stop: CancellationToken,
    ended: watch::Receiver<()>,
}

/// A front-door session's place as its Pod's one live session, freed on
/// drop unless a newer session has taken it.
pub struct SessionPlace {
    epochs: Arc<FrontDoorEpochs>,
    pod_uid: String,
    id: u64,
    _ended: watch::Sender<()>,
}

impl Drop for SessionPlace {
    fn drop(&mut self) {
        let mut sessions = self
            .epochs
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if sessions
            .get(&self.pod_uid)
            .is_some_and(|live| live.id == self.id)
        {
            sessions.remove(&self.pod_uid);
        }
    }
}

struct Slot {
    id: u64,
    joins: mpsc::Sender<EpochRequest>,
}

/// An epoch's place, removed on drop unless a successor has replaced it.
pub struct Registration {
    epochs: Arc<FrontDoorEpochs>,
    key: BindingKey,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut slots = self
            .epochs
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if slots.get(&self.key).is_some_and(|slot| slot.id == self.id) {
            slots.remove(&self.key);
        }
    }
}

impl FrontDoorEpochs {
    /// Make `joins` the binding's current epoch, replacing any older one.
    pub fn register(
        self: &Arc<Self>,
        key: BindingKey,
        joins: mpsc::Sender<EpochRequest>,
    ) -> Registration {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone(), Slot { id, joins });
        self.refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        self.registered.notify_waiters();
        Registration {
            epochs: Arc::clone(self),
            key,
            id,
        }
    }

    /// Make a session that `stop` ends its Pod's one live session. An older
    /// one is stopped and counted, and this returns once it has let go of
    /// its epoch, or after `wait`: a `cw-egress` restarted before its old
    /// session stalled out is served, not refused `ALREADY_EXISTS`.
    pub async fn take_session(
        self: &Arc<Self>,
        pod_uid: &str,
        stop: CancellationToken,
        wait: std::time::Duration,
    ) -> SessionPlace {
        let (place, older) = self.place_session(pod_uid, stop);
        if let Some(mut older) = older {
            tracing::info!(
                outcome = "front_door_session_replaced",
                "a newer front-door session replaced its Pod's older one"
            );
            let _ =
                tokio::time::timeout(wait, async { while older.changed().await.is_ok() {} }).await;
        }
        place
    }

    fn place_session(
        self: &Arc<Self>,
        pod_uid: &str,
        stop: CancellationToken,
    ) -> (SessionPlace, Option<watch::Receiver<()>>) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (ended_sender, ended) = watch::channel(());
        let older = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(pod_uid.to_owned(), LiveSession { id, stop, ended });
        let older = older.map(|older| {
            older.stop.cancel();
            older.ended
        });
        let place = SessionPlace {
            epochs: Arc::clone(self),
            pod_uid: pod_uid.to_owned(),
            id,
            _ended: ended_sender,
        };
        (place, older)
    }

    /// Waits until `deadline` for `key` to have a current epoch; false when
    /// none was registered by then (#6099).
    pub async fn wait_for_epoch(&self, key: &BindingKey, deadline: tokio::time::Instant) -> bool {
        loop {
            // Register before looking, so a registration in between wakes it.
            let registered = self.registered.notified();
            tokio::pin!(registered);
            registered.as_mut().enable();
            if self.current(key).is_some() {
                return true;
            }
            if tokio::time::timeout_at(deadline, registered).await.is_err() {
                return false;
            }
        }
    }

    /// Waits until `deadline` for `key` to have either a current epoch or a
    /// recorded named refusal. Returns `true` when an epoch is registered,
    /// `false` on refusal or timeout.
    pub async fn wait_for_epoch_or_refusal(
        &self,
        key: &BindingKey,
        deadline: tokio::time::Instant,
    ) -> bool {
        loop {
            let registered = self.registered.notified();
            tokio::pin!(registered);
            registered.as_mut().enable();
            if self.current(key).is_some() {
                return true;
            }
            if self.refusal(key).is_some() {
                return false;
            }
            if tokio::time::timeout_at(deadline, registered).await.is_err() {
                return false;
            }
        }
    }

    /// Keep the broker's named refusal of `key`'s epoch (#6406), dropping
    /// any other binding's that has lapsed.
    pub fn refuse(&self, key: BindingKey, refusal: codewire_access::Refusal) {
        let now = tokio::time::Instant::now();
        let mut refused = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
        refused.retain(|_, (_, at)| now.duration_since(*at) < FRONT_DOOR_REFUSAL_LIFETIME);
        refused.insert(key, (refusal, now));
        drop(refused);
        self.registered.notify_waiters();
    }

    /// `key`'s named refusal, while it is fresh and no epoch has registered
    /// since.
    pub fn refusal(&self, key: &BindingKey) -> Option<codewire_access::Refusal> {
        self.refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .filter(|(_, at)| at.elapsed() < FRONT_DOOR_REFUSAL_LIFETIME)
            .map(|(refusal, _)| *refusal)
    }

    /// The binding's current epoch, if one is admitted on this process, and
    /// its id: a newer epoch has a greater one.
    pub fn current(&self, key: &BindingKey) -> Option<(u64, mpsc::Sender<EpochRequest>)> {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .map(|slot| (slot.id, slot.joins.clone()))
    }
}

/// The message inside one framed front-door frame: refused unless the length
/// is not zero, within the bridge's maximum, and exactly the bytes that
/// follow it.
pub fn frame_message(frame: &[u8]) -> Option<&[u8]> {
    let (prefix, message) = frame.split_first_chunk::<LENGTH_BYTES>()?;
    let length = usize::try_from(u32::from_be_bytes(*prefix)).ok()?;
    (length != 0 && length <= CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES && length == message.len())
        .then_some(message)
}

/// `message` as one framed front-door frame.
pub fn framed(message: &[u8]) -> Option<Vec<u8>> {
    if message.is_empty() || message.len() > CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES {
        return None;
    }
    let prefix = u32::try_from(message.len()).ok()?;
    let mut frame = Vec::with_capacity(LENGTH_BYTES + message.len());
    frame.extend_from_slice(&prefix.to_be_bytes());
    frame.extend_from_slice(message);
    Some(frame)
}

#[cfg(test)]
mod tests;
