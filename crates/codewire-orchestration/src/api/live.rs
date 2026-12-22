//! Live change notices for signed-in pages (#4762; private-docs
//! designs/live-updates.md).
//!
//! One process-wide `LISTEN` on `environment_changes`, `resize_changes`,
//! `credit_changes`, `audit_changes`, `session_changes` and
//! `network_policy_changes` fans each notice out over a broadcast
//! channel, as
//! [`super::log_notifications`] does for environment logs. Each watch keeps
//! the notices for the organizations its caller belonged to when it opened,
//! and passes on only identifiers: the page re-fetches what it shows, and
//! that read is authorized as usual. A watch never relies on a single notice:
//! it starts with a resync, and sends another after a listener reconnect or
//! when it fell behind the channel.
//!
//! The organizations, and whose audit logs the caller may read, are read once
//! per watch, so a member removed meanwhile keeps receiving that
//! organization's identifiers until the watch ends, at most
//! [`WATCH_LIFETIME`] later. That is safe only because every re-fetch
//! they lead to re-authorizes; a new watch no longer includes it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};
use sqlx::PgPool;
use sqlx::postgres::PgListener;
use time::OffsetDateTime;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::mpsc::{self, error::TrySendError};

pub(crate) const ENVIRONMENT_CHANGES_CHANNEL: &str = "environment_changes";
pub(crate) const RESIZE_CHANGES_CHANNEL: &str = "resize_changes";
pub(crate) const CREDIT_CHANGES_CHANNEL: &str = "credit_changes";
/// A Sandbox's audit log changed (#6189); `org:environment`, sent by the
/// audit log's writer.
pub(crate) const AUDIT_CHANGES_CHANNEL: &str = "audit_changes";
/// A Sandbox's sessions or OSC 7501 program status changed (#7039);
/// `org:environment`, sent by session mutations and status transitions.
pub(crate) const SESSION_CHANGES_CHANNEL: &str = "session_changes";
/// An organization's network policies or Sandbox selections changed (#5114);
/// `org`, sent by network policy and selection writes.
pub(crate) const NETWORK_POLICY_CHANGES_CHANNEL: &str =
    codewire_orchestration_core::network_policies::NETWORK_POLICY_CHANGES_CHANNEL;
/// An organization's Agent Mesh inbox messages or unread cursors changed (#7478);
/// `org`, sent by MeshPeerService sends and inbox cursor acknowledgements.
pub(crate) const MESH_MESSAGE_CHANGES_CHANNEL: &str = "mesh_message_changes";
/// A preview port was created, deleted, or had its access restricted;
/// `org:environment`, `org`, or `*`, used to invalidate `PreviewTargetCache`
/// across orchestration replicas.
pub(crate) const PREVIEW_TARGET_CHANGES_CHANNEL: &str = "preview_target_changes";
/// Watches one account may hold at once in this process: about one per open
/// signed-in tab.
pub const MAX_WATCHES_PER_ACCOUNT: usize = 16;
/// Watches this process holds for every account together. Each one holds a
/// task and a bounded queue, so this bounds what many accounts can add up to;
/// over it a page is told busy and falls back, as over its own limit.
pub const MAX_WATCHES_PER_PROCESS: usize = 4096;
/// How long one watch lasts before its caller opens a new one, which bounds
/// how long a removed member's cached organizations stay in use.
pub(crate) const WATCH_LIFETIME: Duration = Duration::from_secs(10 * 60);
pub(crate) const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
/// Events queued for one watch's reader. A reader this far behind gets one
/// resync when it catches up instead of every change it missed.
const QUEUE_CAPACITY: usize = 256;
/// Notices buffered for the slowest watch; one further behind resyncs.
const SIGNAL_CAPACITY: usize = 4096;
const LISTENER_RETRY: Duration = Duration::from_secs(1);
/// Organization and environment ids are short; anything longer is not one.
const MAX_ID_BYTES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LiveSignal {
    Sandbox {
        org: Arc<str>,
        environment: Arc<str>,
    },
    Resize {
        org: Arc<str>,
        environment: Arc<str>,
    },
    Credit {
        org: Arc<str>,
    },
    Audit {
        org: Arc<str>,
        environment: Arc<str>,
    },
    Session {
        org: Arc<str>,
        environment: Arc<str>,
    },
    NetworkPolicy {
        org: Arc<str>,
    },
    MeshMessage {
        org: Arc<str>,
    },
    PreviewTarget {
        org: Option<Arc<str>>,
        environment: Option<Arc<str>>,
    },
    /// Notices may have been missed while the listener was not listening.
    Resync,
}

impl LiveSignal {
    /// The signal a notice on `channel` carries, or `None` for a payload that
    /// is not one this migration's triggers send.
    pub(crate) fn from_notice(channel: &str, payload: &str) -> Option<Self> {
        match channel {
            CREDIT_CHANGES_CHANNEL => valid_id(payload).then(|| Self::Credit {
                org: payload.into(),
            }),
            NETWORK_POLICY_CHANGES_CHANNEL => valid_id(payload).then(|| Self::NetworkPolicy {
                org: payload.into(),
            }),
            MESH_MESSAGE_CHANGES_CHANNEL => valid_id(payload).then(|| Self::MeshMessage {
                org: payload.into(),
            }),
            PREVIEW_TARGET_CHANGES_CHANNEL => {
                if payload == "*" {
                    Some(Self::PreviewTarget {
                        org: None,
                        environment: None,
                    })
                } else if let Some((org, environment)) = payload.split_once(':') {
                    (valid_id(org) && valid_id(environment)).then(|| Self::PreviewTarget {
                        org: Some(org.into()),
                        environment: Some(environment.into()),
                    })
                } else {
                    valid_id(payload).then(|| Self::PreviewTarget {
                        org: Some(payload.into()),
                        environment: None,
                    })
                }
            }
            ENVIRONMENT_CHANGES_CHANNEL
            | RESIZE_CHANGES_CHANNEL
            | AUDIT_CHANGES_CHANNEL
            | SESSION_CHANGES_CHANNEL => {
                let (org, environment) = payload.split_once(':')?;
                if !valid_id(org) || !valid_id(environment) {
                    return None;
                }
                let (org, environment) = (org.into(), environment.into());
                Some(match channel {
                    RESIZE_CHANGES_CHANNEL => Self::Resize { org, environment },
                    AUDIT_CHANGES_CHANNEL => Self::Audit { org, environment },
                    SESSION_CHANGES_CHANNEL => Self::Session { org, environment },
                    _ => Self::Sandbox { org, environment },
                })
            }
            _ => None,
        }
    }
}

fn valid_id(value: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// What a watch sends its caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LiveEvent {
    Resync,
    Heartbeat(OffsetDateTime),
    Sandbox {
        org: Arc<str>,
        environment: Arc<str>,
    },
    Resize {
        org: Arc<str>,
        environment: Arc<str>,
    },
    Credit {
        org: Arc<str>,
    },
    Audit {
        org: Arc<str>,
        environment: Arc<str>,
    },
    Session {
        org: Arc<str>,
        environment: Arc<str>,
    },
    NetworkPolicy {
        org: Arc<str>,
    },
    MeshMessage {
        org: Arc<str>,
    },
}

/// Whose notices a watch passes on:
/// - `organizations`: organizations the caller belonged to when the watch
///   opened (`Credit` notices).
/// - `admin_organizations`: organizations where the caller is an owner or
///   admin, which grants org-wide `Sandbox`, `Resize`, and `Audit` notices.
/// - `visible_environments`: Sandboxes visible to a regular member in their
///   non-admin organizations (matching `list_environment_rows`: creator,
///   `organization` visibility, or any explicit `environment_access` grant),
///   gating `Sandbox` and `Resize` notices.
/// - `operator_environments`: Sandboxes where the caller holds `operator` or
///   `owner` access (creator, `organization` visibility, or an explicit
///   `operator`/`owner` grant) across all of their organizations, gating
///   `Audit` notices for regular members and `Session` notices for everyone
///   (including owners and admins, who cannot open sessions on another
///   member's `private` Sandbox without a grant).
///
/// Read once when the watch opens, so a member never learns about another
/// member's `private` Sandbox from live events.
#[derive(Default)]
pub(crate) struct Audience {
    organizations: HashSet<String>,
    admin_organizations: HashSet<String>,
    visible_environments: HashSet<String>,
    operator_environments: HashSet<String>,
}

impl From<HashSet<String>> for Audience {
    fn from(organizations: HashSet<String>) -> Self {
        Self {
            organizations,
            ..Self::default()
        }
    }
}

impl Audience {
    fn passes(&self, signal: &LiveSignal) -> bool {
        match signal {
            LiveSignal::Resync => true,
            LiveSignal::Credit { org }
            | LiveSignal::NetworkPolicy { org }
            | LiveSignal::MeshMessage { org } => self.organizations.contains(&**org),
            LiveSignal::Sandbox { org, environment } | LiveSignal::Resize { org, environment } => {
                self.organizations.contains(&**org)
                    && (self.admin_organizations.contains(&**org)
                        || self.visible_environments.contains(&**environment))
            }
            LiveSignal::Audit { org, environment } => {
                self.organizations.contains(&**org)
                    && (self.admin_organizations.contains(&**org)
                        || self.operator_environments.contains(&**environment))
            }
            LiveSignal::Session { org, environment } => {
                self.organizations.contains(&**org)
                    && self.operator_environments.contains(&**environment)
            }
            LiveSignal::PreviewTarget { .. } => false,
        }
    }
}

pub struct LiveNotifications {
    signals: broadcast::Sender<LiveSignal>,
    watches: Mutex<Watches>,
    watches_per_account: usize,
    watches_per_process: usize,
}

/// The watches held now: per account, and in all.
#[derive(Default)]
struct Watches {
    per_account: HashMap<String, usize>,
    total: usize,
}

impl LiveNotifications {
    pub fn new(watches_per_account: usize, watches_per_process: usize) -> Arc<Self> {
        Self::with_capacity(watches_per_account, watches_per_process, SIGNAL_CAPACITY)
    }

    pub(crate) fn with_capacity(
        watches_per_account: usize,
        watches_per_process: usize,
        capacity: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            signals: broadcast::channel(capacity).0,
            watches: Mutex::default(),
            watches_per_account,
            watches_per_process,
        })
    }

    pub(crate) fn notify(&self, channel: &str, payload: &str) {
        if let Some(signal) = LiveSignal::from_notice(channel, payload) {
            // No receiver simply means nobody is watching.
            let _ = self.signals.send(signal);
        }
    }

    pub(crate) fn resync(&self) {
        let _ = self.signals.send(LiveSignal::Resync);
    }

    /// Subscribes an internal process-level consumer (such as the preview
    /// target cache invalidator) without consuming a user watch permit.
    pub(crate) fn subscribe_signals(&self) -> broadcast::Receiver<LiveSignal> {
        self.signals.subscribe()
    }

    /// One watch for `account_id`, or `None` at the account's or the
    /// process's limit.
    pub(crate) fn acquire_watch(self: &Arc<Self>, account_id: &str) -> Option<WatchPermit> {
        let mut watches = self
            .watches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let held = watches.per_account.get(account_id).copied().unwrap_or(0);
        if held >= self.watches_per_account || watches.total >= self.watches_per_process {
            return None;
        }
        watches.per_account.insert(account_id.to_owned(), held + 1);
        watches.total += 1;
        Some(WatchPermit {
            notifications: self.clone(),
            account_id: account_id.to_owned(),
        })
    }

    #[cfg(test)]
    pub(crate) fn watches(&self, account_id: &str) -> usize {
        self.watches
            .lock()
            .unwrap()
            .per_account
            .get(account_id)
            .copied()
            .unwrap_or(0)
    }
}

/// A held watch. It releases the account's slot when dropped, which is when
/// the watch ends for any reason.
pub(crate) struct WatchPermit {
    notifications: Arc<LiveNotifications>,
    account_id: String,
}

impl WatchPermit {
    fn subscribe(&self) -> broadcast::Receiver<LiveSignal> {
        self.notifications.signals.subscribe()
    }
}

impl Drop for WatchPermit {
    fn drop(&mut self) {
        let mut watches = self
            .notifications
            .watches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        watches.total = watches.total.saturating_sub(1);
        match watches.per_account.get_mut(&self.account_id) {
            Some(held) if *held > 1 => *held -= 1,
            _ => {
                watches.per_account.remove(&self.account_id);
            }
        }
    }
}

/// The process's live notifications, with their listener running on `pool`.
pub fn start(pool: PgPool) -> Arc<LiveNotifications> {
    let notifications = LiveNotifications::new(MAX_WATCHES_PER_ACCOUNT, MAX_WATCHES_PER_PROCESS);
    spawn_live_listener(pool, notifications.clone());
    notifications
}

/// Runs the process-wide listener on `pool`, reconnecting after failures.
/// Every successful (re)subscription is followed by a resync, since changes
/// committed meanwhile sent no notice anyone heard.
pub fn spawn_live_listener(
    pool: PgPool,
    notifications: Arc<LiveNotifications>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Err(error) = listen(&pool, &notifications).await {
                tracing::warn!(error = %error, "live change listener failed");
            }
            tokio::time::sleep(LISTENER_RETRY).await;
        }
    })
}

async fn listen(pool: &PgPool, notifications: &LiveNotifications) -> anyhow::Result<()> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.eager_reconnect(false);
    listener
        .listen_all([
            ENVIRONMENT_CHANGES_CHANNEL,
            RESIZE_CHANGES_CHANNEL,
            CREDIT_CHANGES_CHANNEL,
            AUDIT_CHANGES_CHANNEL,
            SESSION_CHANGES_CHANNEL,
            NETWORK_POLICY_CHANGES_CHANNEL,
            MESH_MESSAGE_CHANGES_CHANNEL,
            PREVIEW_TARGET_CHANGES_CHANNEL,
        ])
        .await?;
    notifications.resync();
    loop {
        // `None` is a lost connection, failed/timed-out heartbeat probe, or
        // demoted standby. Reconnect here rather than inside sqlx, so the
        // resync above always follows the new subscription.
        let Some(notice) = codewire_server_core::db::recv_with_heartbeat(
            &mut listener,
            codewire_server_core::db::LISTENER_HEARTBEAT_INTERVAL,
            codewire_server_core::db::LISTENER_PROBE_TIMEOUT,
        )
        .await?
        else {
            anyhow::bail!("live change listener connection lost");
        };
        notifications.notify(notice.channel(), notice.payload());
    }
}

/// Opens a watch for `user` with the default production heartbeat interval.
#[cfg(test)]
pub(crate) async fn open_live_watch(
    pool: &PgPool,
    notifications: &Arc<LiveNotifications>,
    user: &AuthUser,
) -> AppResult<mpsc::Receiver<LiveEvent>> {
    open_live_watch_with_heartbeat(pool, notifications, user, HEARTBEAT_INTERVAL).await
}

/// Opens a watch for `user`: its organizations now, within the account's
/// limit. An API key sees only its own organization.
pub(crate) async fn open_live_watch_with_heartbeat(
    pool: &PgPool,
    notifications: &Arc<LiveNotifications>,
    user: &AuthUser,
    heartbeat: Duration,
) -> AppResult<mpsc::Receiver<LiveEvent>> {
    let permit = notifications
        .acquire_watch(&user.user_id)
        .ok_or_else(watch_limit_exceeded)?;
    let memberships: Vec<(String, String)> =
        sqlx::query_as("SELECT org_id, role FROM org_members WHERE user_id = $1")
            .bind(&user.user_id)
            .fetch_all(pool)
            .await?;
    let memberships: Vec<(String, String)> = memberships
        .into_iter()
        .filter(|(org, _)| user.permits_organization(org))
        .collect();
    let all_orgs: Vec<&str> = memberships.iter().map(|(org, _)| org.as_str()).collect();
    let member_of: Vec<&str> = memberships
        .iter()
        .filter(|(_, role)| role != "owner" && role != "admin")
        .map(|(org, _)| org.as_str())
        .collect();
    // Matching `list_environment_rows`: in organizations where the caller is a
    // regular member, only `organization` Sandboxes, Sandboxes they created,
    // and Sandboxes with an explicit `environment_access` grant are visible.
    let visible_environments: Vec<String> = sqlx::query_scalar(
        "SELECT e.id FROM environments e \
         WHERE e.org_id = ANY($2) AND e.state <> 'destroyed' AND (e.created_by = $1 \
           OR e.visibility = 'organization' \
           OR EXISTS (SELECT 1 FROM environment_access a WHERE a.environment_id = e.id \
                      AND a.user_id = $1))",
    )
    .bind(&user.user_id)
    .bind(&member_of)
    .fetch_all(pool)
    .await?;
    // As `require_environment_access` decides for `operator`: the creator,
    // an `organization`-visible Sandbox, or a grant of `operator` or `owner`.
    // Queried across all of the caller's organizations so even an owner or
    // admin only receives `Session` notices for Sandboxes they can open.
    let operator_environments: Vec<String> = sqlx::query_scalar(
        "SELECT e.id FROM environments e \
         WHERE e.org_id = ANY($2) AND e.state <> 'destroyed' AND (e.created_by = $1 \
           OR e.visibility = 'organization' \
           OR EXISTS (SELECT 1 FROM environment_access a WHERE a.environment_id = e.id \
                      AND a.user_id = $1 AND a.permission IN ('operator', 'owner')))",
    )
    .bind(&user.user_id)
    .bind(&all_orgs)
    .fetch_all(pool)
    .await?;
    let audience = Audience {
        admin_organizations: memberships
            .iter()
            .filter(|(_, role)| role == "owner" || role == "admin")
            .map(|(org, _)| org.clone())
            .collect(),
        organizations: memberships.into_iter().map(|(org, _)| org).collect(),
        visible_environments: visible_environments.into_iter().collect(),
        operator_environments: operator_environments.into_iter().collect(),
    };
    Ok(start_live_watch(
        audience,
        permit,
        WATCH_LIFETIME,
        heartbeat,
        QUEUE_CAPACITY,
    ))
}

fn watch_limit_exceeded() -> AppError {
    AppError::Coded {
        status: StatusCode::TOO_MANY_REQUESTS,
        code: "live_watch_limit_exceeded",
        detail: "too many live views are open for this account; close one and try again".into(),
    }
}

/// Starts a watch over `organizations`. It sends a resync first, a heartbeat
/// every `heartbeat`, the identifiers of each matching change, and another
/// resync after any gap; it ends after `lifetime` or when its reader goes.
/// At most `capacity` events wait for the reader: when the queue is full the
/// watch drops events and owes one resync, sent as soon as there is room, so a
/// reader that stops reading costs a bounded queue, not a growing one.
pub(crate) fn start_live_watch(
    audience: impl Into<Audience>,
    permit: WatchPermit,
    lifetime: Duration,
    heartbeat: Duration,
    capacity: usize,
) -> mpsc::Receiver<LiveEvent> {
    let audience = audience.into();
    let (tx, rx) = mpsc::channel(capacity.max(1));
    tokio::spawn(async move {
        // Subscribe before the first resync, so a change committed while the
        // page re-fetches still arrives.
        let mut signals = permit.subscribe();
        if tx.try_send(LiveEvent::Resync).is_err() {
            return;
        }
        let ends = tokio::time::sleep(lifetime);
        tokio::pin!(ends);
        let mut beat = tokio::time::interval(heartbeat);
        beat.tick().await; // the first tick is immediate; skip it
        let mut owes_resync = false;
        loop {
            let event = tokio::select! {
                () = tx.closed() => return,
                () = &mut ends => return,
                _ = beat.tick() => LiveEvent::Heartbeat(OffsetDateTime::now_utc()),
                signal = signals.recv() => match signal {
                    Ok(signal) => {
                        if !audience.passes(&signal) {
                            continue;
                        }
                        match signal {
                            LiveSignal::Sandbox { org, environment } => LiveEvent::Sandbox { org, environment },
                            LiveSignal::Resize { org, environment } => LiveEvent::Resize { org, environment },
                            LiveSignal::Credit { org } => LiveEvent::Credit { org },
                            LiveSignal::Audit { org, environment } => LiveEvent::Audit { org, environment },
                            LiveSignal::Session { org, environment } => LiveEvent::Session { org, environment },
                            LiveSignal::NetworkPolicy { org } => LiveEvent::NetworkPolicy { org },
                            LiveSignal::MeshMessage { org } => LiveEvent::MeshMessage { org },
                            LiveSignal::PreviewTarget { .. } => continue,
                            LiveSignal::Resync => LiveEvent::Resync,
                        }
                    }
                    Err(RecvError::Lagged(_)) => LiveEvent::Resync,
                    Err(RecvError::Closed) => return,
                },
            };
            if owes_resync {
                match tx.try_send(LiveEvent::Resync) {
                    Ok(()) => owes_resync = false,
                    Err(TrySendError::Full(_)) => continue,
                    Err(TrySendError::Closed(_)) => return,
                }
                if event == LiveEvent::Resync {
                    continue;
                }
            }
            match tx.try_send(event) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => owes_resync = true,
                Err(TrySendError::Closed(_)) => return,
            }
        }
    });
    rx
}

/// Tracks semantic `(lifecycle state, OSC 7501 program_status)` transitions
/// across daemon `SessionStatus` frames so callers publish `SessionChanged`
/// notices only when sidebar-visible state actually changes (#7039).
#[derive(Default)]
pub(crate) struct SessionStatusObserver {
    last: Option<ObservedSessionStatus>,
}

#[derive(PartialEq, Eq)]
struct ObservedProgramStatus {
    state: i32,
    app: String,
    kind: String,
    title: String,
    message: String,
}

#[derive(PartialEq, Eq)]
struct ObservedSessionStatus {
    state: i32,
    program_status: Option<ObservedProgramStatus>,
}

impl SessionStatusObserver {
    pub(crate) fn has_observed(&self) -> bool {
        self.last.is_some()
    }

    /// Returns `true` when `status` represents a semantic change after the
    /// attachment's initial status frame.
    pub(crate) fn observe(
        &mut self,
        status: &codewire_daemon_proto::daemon::v1::SessionStatus,
    ) -> bool {
        let fingerprint = ObservedSessionStatus {
            state: status.state,
            program_status: status
                .program_status
                .as_ref()
                .map(|ps| ObservedProgramStatus {
                    state: ps.state,
                    app: ps.app.clone(),
                    kind: ps.kind.clone(),
                    title: ps.title.clone(),
                    message: ps.message.clone(),
                }),
        };
        if self.last.as_ref() == Some(&fingerprint) {
            return false;
        }
        let had_prior = self.last.is_some();
        self.last = Some(fingerprint);
        had_prior
    }
}

/// Publishes an identifier-only `session_changes` notice across orchestration
/// replicas (best effort; a watch always resyncs on reconnect).
pub(crate) async fn notify_session_changed(pool: &PgPool, org_id: &str, environment_id: &str) {
    if !valid_id(org_id) || !valid_id(environment_id) {
        return;
    }
    let payload = format!("{org_id}:{environment_id}");
    if let Err(error) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(SESSION_CHANGES_CHANNEL)
        .bind(&payload)
        .execute(pool)
        .await
    {
        tracing::debug!(error = %error, "failed to publish session_changes live notice");
    }
}

/// Publishes a `preview_target_changes` notice across orchestration replicas
/// so peer `PreviewTargetCache` instances evict stale entries immediately.
pub(crate) async fn notify_preview_target_changed(
    pool: &PgPool,
    org_id: &str,
    environment_id: Option<&str>,
) {
    if !valid_id(org_id) {
        return;
    }
    let payload = match environment_id {
        Some(env_id) if valid_id(env_id) => format!("{org_id}:{env_id}"),
        Some(_) => return,
        None => org_id.to_owned(),
    };
    if let Err(error) = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(PREVIEW_TARGET_CHANGES_CHANNEL)
        .bind(&payload)
        .execute(pool)
        .await
    {
        tracing::debug!(error = %error, "failed to publish preview_target_changes live notice");
    }
}

/// Broadcasts a full `PreviewTargetCache` clear across orchestration replicas.
pub(crate) async fn notify_preview_targets_cleared(pool: &PgPool) {
    if let Err(error) = sqlx::query("SELECT pg_notify($1, '*')")
        .bind(PREVIEW_TARGET_CHANGES_CHANNEL)
        .execute(pool)
        .await
    {
        tracing::debug!(error = %error, "failed to publish preview_target_changes clear notice");
    }
}

#[cfg(test)]
mod database_tests;
#[cfg(test)]
mod tests;
