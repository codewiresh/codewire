//! Hosted Mesh's in-memory credential revocation fence and relay client (#3586).
//!
//! Hosted Mesh uses its own database (`codewire-mesh-db`) and cannot read the
//! platform's `credential_revocations` table directly. Instead, it connects to
//! orchestration's cluster-internal `MeshRevocationService` over verified TLS
//! with a derived service-only HMAC key, caches the retained revocation rows
//! in memory only, and fences every hosted Mesh Dial session against them.
//!
//! Security invariants (cw-security rulings on #3586):
//! - Carried admissions and relayed rows live in memory only, never on disk or
//!   in the Mesh store.
//! - Logs name only kinds and sequence positions, never user ids, credential
//!   ids, or token hashes.
//! - A carried position older than retention or beyond the log head is refused.
//! - While the relay is disconnected, live Dial sessions stay open so an
//!   orchestration rollout or failover does not cut every user's path; if Mesh's
//!   last applied position falls behind retention on reconnect, every live Dial
//!   session ends with `unavailable` so it dials and authenticates again.
//! - `codewire_mesh_revocation_relay_connected` reports relay health (`1` when
//!   synced, `0` otherwise), registered only when hosted authorization is set.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use axum::http::HeaderValue;
use axum::http::header::AUTHORIZATION;
use codewire_proto::codewire::internal::v1::{
    CredentialRevocationKind, CredentialRevocationRow, MeshCarriedAdmission,
    MeshCarriedCredentialKind, MeshRevocationServiceClient, RevocationLogSync,
    WatchCredentialRevocationsRequest, WatchCredentialRevocationsResponse,
    watch_credential_revocations_response,
};
use codewire_server_core::internal_hmac::{derive_internal_hmac_secret, issue_internal_hmac_token};
use codewire_server_core::revocation::Revocation;
use codewire_tls::ConnectOriginTransport;
use connectrpc::client::{CallOptions, ClientConfig};
use tokio::sync::watch;

use crate::config::MeshAuthorizationConfig;

/// Caller identity bound into this hop's HMAC credential.
pub(crate) const MESH_REVOCATION_CALLER: &str = "codewire-mesh";

/// Derivation label of this hop's HMAC signing key, shared with orchestration.
pub(crate) const MESH_REVOCATION_HMAC_LABEL: &str = "codewire/mesh-revocation/v1";

/// Exact generated procedure bound into this hop's HMAC credential.
pub(crate) const MESH_REVOCATION_METHOD: &str =
    "codewire.internal.v1.MeshRevocationService/WatchCredentialRevocations";

/// Longest identifier or hash accepted in a carried admission (matches
/// `codewire-server-core::revocation::carried`).
const MAX_ID_LEN: usize = 128;

/// Upper bound on in-memory retained revocation rows. If exceeded, the oldest
/// rows are evicted and `oldest_seq` advances so an evicted row is never read
/// as clean.
const MAX_RETAINED_ROWS: usize = 100_000;

/// Maximum lifetime of one relay stream before Mesh reconnects cleanly to
/// rotate its short-lived HMAC credential and re-read mounted TLS roots.
const WATCH_LIFETIME: Duration = Duration::from_secs(30 * 60);

/// Initial and maximum backoff between relay reconnect attempts.
const CONNECT_RETRY_MIN: Duration = Duration::from_secs(1);
const CONNECT_RETRY_MAX: Duration = Duration::from_secs(30);

/// How long a stream must stay synced before a disconnect resets retry backoff.
const HEALTHY_STREAM_MIN: Duration = Duration::from_secs(30);

/// How long `admit_carried` waits for the relay to catch up when a freshly
/// resolved admission's `through` is slightly ahead of Mesh's synced cursor.
const DEFAULT_AHEAD_WAIT: Duration = Duration::from_secs(2);

static RELAY_METRIC: OnceLock<codewire_server_core::metrics::IntGauge> = OnceLock::new();

/// `codewire_mesh_revocation_relay_connected` (#3586): 1 while hosted Mesh's
/// revocation relay stream from orchestration is connected and synced, 0
/// before initial sync and whenever the stream drops or fails to reconnect.
/// Standalone local Mesh never registers this gauge.
fn relay_metric() -> &'static codewire_server_core::metrics::IntGauge {
    RELAY_METRIC.get_or_init(|| {
        codewire_server_core::metrics::gauge(
            "codewire_mesh_revocation_relay_connected",
            "1 while hosted Mesh's revocation relay stream from orchestration is connected and synced; 0 otherwise.",
        )
    })
}

/// Why a live hosted Mesh Dial session ended through the revocation fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DialEnd {
    /// A matching revocation row arrived after the session's carried position.
    Revoked(Revocation),
    /// The relay resumed past the log's retention window; all live Dial
    /// sessions must end and dial again so no revocation can be hidden.
    RetentionGap,
}

/// Why admitting a carried Dial admission was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmitCarriedError {
    /// Malformed carried admission, stale/out-of-range position, or revoked.
    Refused,
    /// The relay has not completed its initial sync yet.
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TryAdmitError {
    Refused,
    Unavailable,
    AheadOfSync,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum AuthorityKey {
    User(String),
    Session(String),
    OAuthToken(String),
    OAuthGrant { user_id: String, client_id: String },
    ApiKey(String),
    UserToken(String),
    Membership { user_id: String, org_id: String },
    Organization(String),
}

struct RelayedRow {
    key: AuthorityKey,
    revocation: Revocation,
}

struct DialEntry {
    keys: Vec<AuthorityKey>,
    admitted_through: i64,
    ended: watch::Sender<Option<DialEnd>>,
}

#[derive(Default)]
struct FenceState {
    synced: bool,
    connected: bool,
    oldest_seq: i64,
    newest_seq: i64,
    through: i64,
    /// Floor raised if `retained_rows` ever hits [`MAX_RETAINED_ROWS`].
    evicted_before: i64,
    retained_rows: BTreeMap<i64, RelayedRow>,
    next_id: u64,
    by_key: HashMap<AuthorityKey, HashSet<u64>>,
    entries: HashMap<u64, DialEntry>,
}

impl FenceState {
    fn effective_oldest(&self) -> i64 {
        self.oldest_seq.max(self.evicted_before)
    }

    fn register(
        &mut self,
        keys: Vec<AuthorityKey>,
        admitted_through: i64,
    ) -> (u64, watch::Receiver<Option<DialEnd>>) {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let (ended, rx) = watch::channel(None);
        for key in &keys {
            self.by_key.entry(key.clone()).or_default().insert(id);
        }
        self.entries.insert(
            id,
            DialEntry {
                keys,
                admitted_through,
                ended,
            },
        );
        (id, rx)
    }

    fn remove(&mut self, id: u64) {
        let Some(entry) = self.entries.remove(&id) else {
            return;
        };
        for key in entry.keys {
            if let Some(ids) = self.by_key.get_mut(&key) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.by_key.remove(&key);
                }
            }
        }
    }

    fn dispatch_row(&self, seq: i64, row: &RelayedRow) {
        let Some(ids) = self.by_key.get(&row.key) else {
            return;
        };
        for entry in ids.iter().filter_map(|id| self.entries.get(id)) {
            if seq <= entry.admitted_through {
                continue;
            }
            entry.ended.send_if_modified(|current| {
                let first = current.is_none();
                if first {
                    *current = Some(DialEnd::Revoked(row.revocation));
                }
                first
            });
        }
    }

    fn end_all_for_retention_gap(&self) {
        for entry in self.entries.values() {
            entry.ended.send_if_modified(|current| {
                let first = current.is_none();
                if first {
                    *current = Some(DialEnd::RetentionGap);
                }
                first
            });
        }
    }
}

/// Registration for one live hosted Mesh Dial session. Dropping it removes the
/// registration from the fence.
pub(crate) struct MeshRevocationWatch {
    state: Arc<Mutex<FenceState>>,
    id: u64,
    rx: watch::Receiver<Option<DialEnd>>,
}

impl MeshRevocationWatch {
    /// Completes when this session's authority is revoked or the relay hits a
    /// retention gap.
    pub(crate) async fn ended(&mut self) -> DialEnd {
        if let Ok(end) = self.rx.wait_for(Option::is_some).await
            && let Some(end) = *end
        {
            return end;
        }
        std::future::pending().await
    }
}

impl Drop for MeshRevocationWatch {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.remove(self.id);
    }
}

/// Process-wide in-memory revocation fence for hosted Mesh Dial sessions.
#[derive(Clone)]
pub(crate) struct MeshRevocationFence {
    state: Arc<Mutex<FenceState>>,
    /// Broadcasts `(generation, synced, through)` on every `apply_sync`.
    sync_tx: Arc<watch::Sender<(u64, bool, i64)>>,
    ahead_wait: Duration,
}

impl Default for MeshRevocationFence {
    fn default() -> Self {
        Self::with_ahead_wait(DEFAULT_AHEAD_WAIT)
    }
}

impl MeshRevocationFence {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_ahead_wait(ahead_wait: Duration) -> Self {
        let (sync_tx, _) = watch::channel((0, false, 0));
        Self {
            state: Arc::new(Mutex::new(FenceState::default())),
            sync_tx: Arc::new(sync_tx),
            ahead_wait,
        }
    }

    /// Last applied sequence position to resume the relay from (`0` before
    /// initial sync).
    pub(crate) fn last_applied_seq(&self) -> i64 {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.synced { state.through } else { 0 }
    }

    /// Applies one relayed revocation row in memory and fires any matching
    /// live Dial sessions whose carried position precedes `row.seq`.
    pub(crate) fn apply_row(&self, row: &CredentialRevocationRow) {
        let Some(parsed) = parse_relayed_row(row) else {
            return;
        };
        tracing::debug!(
            seq = row.seq,
            kind = parsed.revocation.as_str(),
            "Mesh revocation relay applied row"
        );
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.dispatch_row(row.seq, &parsed);
        if !state.synced || row.seq >= state.effective_oldest() {
            state.retained_rows.insert(row.seq, parsed);
            while state.retained_rows.len() > MAX_RETAINED_ROWS {
                if let Some((evicted_seq, _)) = state.retained_rows.pop_first() {
                    state.evicted_before = state.evicted_before.max(evicted_seq.saturating_add(1));
                }
            }
        }
    }

    /// Applies one sync checkpoint from orchestration's relay.
    pub(crate) fn apply_sync(&self, sync: &RevocationLogSync) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if sync.retention_gap {
            tracing::warn!(
                oldest_seq = sync.oldest_seq,
                newest_seq = sync.newest_seq,
                through = sync.through,
                "Mesh revocation relay hit a retention gap; ending live dial sessions"
            );
            state.end_all_for_retention_gap();
            // Reset any prior eviction floor so a cursor reset (for example
            // onto a lower sequence range) never rejects future admissions.
            state.evicted_before = 0;
        }
        state.synced = true;
        state.connected = true;
        state.oldest_seq = sync.oldest_seq;
        state.newest_seq = sync.newest_seq;
        state.through = sync.through;
        let floor = state.effective_oldest();
        if floor > 0 {
            state.retained_rows.retain(|&seq, _| seq >= floor);
        }
        let through = state.through;
        drop(state);
        self.sync_tx.send_modify(|(generation, synced, pos)| {
            *generation = generation.wrapping_add(1);
            *synced = true;
            *pos = through;
        });
    }

    /// Marks the relay disconnected while keeping existing Dial sessions open
    /// (cw-security ruling 2 on #3586).
    pub(crate) fn set_disconnected(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.connected = false;
    }

    /// Admits a carried Dial admission against the in-memory revocation log,
    /// waiting briefly if the relay is still catching up to `carried.through`.
    pub(crate) async fn admit_carried(
        &self,
        carried: &MeshCarriedAdmission,
    ) -> Result<MeshRevocationWatch, AdmitCarriedError> {
        let deadline = tokio::time::Instant::now() + self.ahead_wait;
        let mut rx = self.sync_tx.subscribe();
        loop {
            match self.try_admit_carried(carried) {
                Ok(watch) => return Ok(watch),
                Err(TryAdmitError::Refused) => return Err(AdmitCarriedError::Refused),
                Err(TryAdmitError::Unavailable) => {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(AdmitCarriedError::Unavailable);
                    }
                    if tokio::time::timeout(remaining, rx.changed())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .is_none()
                    {
                        return Err(AdmitCarriedError::Unavailable);
                    }
                }
                Err(TryAdmitError::AheadOfSync) => {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(AdmitCarriedError::Refused);
                    }
                    if tokio::time::timeout(remaining, rx.changed())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .is_none()
                    {
                        return Err(AdmitCarriedError::Refused);
                    }
                }
            }
        }
    }

    fn try_admit_carried(
        &self,
        carried: &MeshCarriedAdmission,
    ) -> Result<MeshRevocationWatch, TryAdmitError> {
        let keys = carried_keys(carried).ok_or(TryAdmitError::Refused)?;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.synced {
            return Err(TryAdmitError::Unavailable);
        }
        let oldest = state.effective_oldest();
        let newest = state.newest_seq.max(state.through);
        if oldest > 0 && carried.through < oldest.saturating_sub(1) {
            return Err(TryAdmitError::Refused);
        }
        if carried.through > newest {
            return if state.connected {
                Err(TryAdmitError::AheadOfSync)
            } else {
                // While the relay is temporarily disconnected, treat a position
                // ahead of our last synced head as Unavailable rather than a
                // hard credential refusal (401).
                Err(TryAdmitError::Unavailable)
            };
        }
        let revoked = state
            .retained_rows
            .range((Bound::Excluded(carried.through), Bound::Unbounded))
            .any(|(_, row)| keys.contains(&row.key));
        if revoked {
            return Err(TryAdmitError::Refused);
        }
        let (id, rx) = state.register(keys, carried.through);
        Ok(MeshRevocationWatch {
            state: Arc::clone(&self.state),
            id,
            rx,
        })
    }

    /// Spawns the background relay loop against orchestration's internal
    /// `MeshRevocationService`, updating `codewire_mesh_revocation_relay_connected`.
    pub(crate) fn spawn_relay(
        &self,
        config: &MeshAuthorizationConfig,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let hmac_key =
            match derive_internal_hmac_secret(config.hmac_secret(), MESH_REVOCATION_HMAC_LABEL) {
                Ok(key) => key,
                Err(error) => {
                    tracing::error!(
                        %error,
                        "Mesh revocation relay failed to derive its internal HMAC key"
                    );
                    return None;
                }
            };
        let metric = relay_metric();
        metric.set(0);
        let client = RelayClient {
            url: config.url.clone(),
            hmac_key,
            tls_roots: config.tls_roots_file().to_path_buf(),
        };
        let fence = self.clone();
        Some(tokio::spawn(async move {
            run_relay_loop(client, fence, metric).await;
        }))
    }
}

/// Outcome of one relay stream attempt.
#[derive(Debug, PartialEq, Eq)]
enum StreamOutcome {
    /// Planned [`WATCH_LIFETIME`] rotation: reconnect promptly with reset backoff.
    Rotated,
    /// Server ended the stream with EOF; `healthy` is true when the stream
    /// stayed synced for at least [`HEALTHY_STREAM_MIN`].
    Ended { healthy: bool },
}

/// Next sleep delay and updated backoff after one relay attempt.
fn next_retry_delay(
    result: &Result<StreamOutcome, (String, bool)>,
    current_backoff: Duration,
) -> (Option<Duration>, Duration) {
    match result {
        Ok(StreamOutcome::Rotated) => (None, CONNECT_RETRY_MIN),
        Ok(StreamOutcome::Ended { healthy: true }) => (Some(CONNECT_RETRY_MIN), CONNECT_RETRY_MIN),
        Ok(StreamOutcome::Ended { healthy: false }) => (
            Some(current_backoff),
            (current_backoff * 2).min(CONNECT_RETRY_MAX),
        ),
        Err((_, true)) => (Some(CONNECT_RETRY_MIN), CONNECT_RETRY_MIN),
        Err((_, false)) => (
            Some(current_backoff),
            (current_backoff * 2).min(CONNECT_RETRY_MAX),
        ),
    }
}

struct RelayClient {
    url: String,
    hmac_key: String,
    tls_roots: PathBuf,
}

impl RelayClient {
    fn options(&self) -> Result<CallOptions, &'static str> {
        let token = issue_internal_hmac_token(
            &self.hmac_key,
            MESH_REVOCATION_CALLER,
            MESH_REVOCATION_METHOD,
            time::OffsetDateTime::now_utc(),
        )
        .map_err(|_| "HMAC token issuance failed")?;
        let mut value =
            HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| "invalid HMAC header")?;
        value.set_sensitive(true);
        CallOptions::default()
            .try_with_header(AUTHORIZATION, value)
            .map_err(|_| "failed to attach HMAC header")
    }

    async fn stream_once(
        &self,
        fence: &MeshRevocationFence,
        metric: &codewire_server_core::metrics::IntGauge,
    ) -> Result<StreamOutcome, (String, bool)> {
        let after_seq = fence.last_applied_seq();
        let config = ClientConfig::new(
            self.url
                .parse()
                .map_err(|_| ("invalid Mesh revocation relay URL".to_owned(), false))?,
        );
        // Re-reads mounted TLS roots on each reconnect so rotated internal CAs
        // are picked up without restarting Mesh.
        let transport = ConnectOriginTransport::for_origin(&self.url, &self.tls_roots)
            .map_err(|error| (format!("TLS transport setup failed: {error}"), false))?;
        let client = MeshRevocationServiceClient::new(transport, config);
        let options = self.options().map_err(|err| (err.to_owned(), false))?;
        let mut stream = client
            .watch_credential_revocations_with_options(
                WatchCredentialRevocationsRequest {
                    after_seq,
                    ..Default::default()
                },
                options,
            )
            .await
            .map_err(|error| (format!("watch RPC failed ({:?})", error.code), false))?;
        let mut synced_at: Option<tokio::time::Instant> = None;
        let rotate = tokio::time::sleep(WATCH_LIFETIME);
        tokio::pin!(rotate);
        loop {
            let next = tokio::select! {
                () = &mut rotate => return Ok(StreamOutcome::Rotated),
                next = stream.message::<WatchCredentialRevocationsResponse>() => next,
            };
            let Some(message) = next.map_err(|error| {
                let healthy = synced_at.is_some_and(|at| at.elapsed() >= HEALTHY_STREAM_MIN);
                (format!("relay stream failed ({:?})", error.code), healthy)
            })?
            else {
                let healthy = synced_at.is_some_and(|at| at.elapsed() >= HEALTHY_STREAM_MIN);
                return Ok(StreamOutcome::Ended { healthy });
            };
            match message.to_owned_message().event {
                Some(watch_credential_revocations_response::Event::Row(row)) => {
                    fence.apply_row(&row);
                }
                Some(watch_credential_revocations_response::Event::Sync(sync)) => {
                    fence.apply_sync(&sync);
                    if synced_at.is_none() {
                        synced_at = Some(tokio::time::Instant::now());
                        metric.set(1);
                        tracing::info!(
                            oldest_seq = sync.oldest_seq,
                            newest_seq = sync.newest_seq,
                            through = sync.through,
                            retention_gap = sync.retention_gap,
                            "Mesh revocation relay synced"
                        );
                    }
                }
                None => {}
            }
        }
    }
}

async fn run_relay_loop(
    client: RelayClient,
    fence: MeshRevocationFence,
    metric: &'static codewire_server_core::metrics::IntGauge,
) {
    let mut backoff = CONNECT_RETRY_MIN;
    loop {
        let outcome = client.stream_once(&fence, metric).await;
        metric.set(0);
        fence.set_disconnected();
        let (delay, next_backoff) = next_retry_delay(&outcome, backoff);
        backoff = next_backoff;
        match outcome {
            Ok(StreamOutcome::Rotated) => {
                tracing::info!(
                    after_seq = fence.last_applied_seq(),
                    "Mesh revocation relay rotating stream cleanly"
                );
            }
            Ok(StreamOutcome::Ended { healthy }) => {
                tracing::warn!(
                    after_seq = fence.last_applied_seq(),
                    healthy,
                    "Mesh revocation relay stream ended; reconnecting after backoff"
                );
            }
            Err((error, _)) => {
                tracing::warn!(
                    %error,
                    after_seq = fence.last_applied_seq(),
                    "Mesh revocation relay disconnected; keeping live dial sessions open and retrying"
                );
            }
        }
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
    }
}

fn bounded(value: &str) -> Option<String> {
    (!value.is_empty() && value.len() <= MAX_ID_LEN).then(|| value.to_owned())
}

fn carried_keys(carried: &MeshCarriedAdmission) -> Option<Vec<AuthorityKey>> {
    if carried.through < 0 {
        return None;
    }
    let user_id = bounded(&carried.user_id)?;
    let org_id = bounded(&carried.org_id)?;
    let authority_id = bounded(&carried.authority_id)?;
    let mut keys = vec![
        AuthorityKey::User(user_id.clone()),
        AuthorityKey::Membership {
            user_id: user_id.clone(),
            org_id: org_id.clone(),
        },
        AuthorityKey::Organization(org_id),
    ];
    match carried.credential_kind.as_known()? {
        MeshCarriedCredentialKind::Session => {
            keys.push(AuthorityKey::Session(authority_id));
        }
        MeshCarriedCredentialKind::OauthToken => {
            let client_id = bounded(&carried.client_id)?;
            keys.push(AuthorityKey::OAuthToken(authority_id));
            keys.push(AuthorityKey::OAuthGrant { user_id, client_id });
        }
        MeshCarriedCredentialKind::ApiKey => {
            keys.push(AuthorityKey::ApiKey(authority_id));
        }
        MeshCarriedCredentialKind::UserToken => {
            let client_id = bounded(&carried.client_id)?;
            keys.push(AuthorityKey::UserToken(authority_id));
            keys.push(AuthorityKey::OAuthGrant { user_id, client_id });
        }
        MeshCarriedCredentialKind::Unspecified => return None,
    }
    Some(keys)
}

fn parse_relayed_row(row: &CredentialRevocationRow) -> Option<RelayedRow> {
    let kind = row.kind.as_known()?;
    let (revocation, key) = match kind {
        CredentialRevocationKind::User => (
            Revocation::User,
            AuthorityKey::User(bounded(&row.authority_id)?),
        ),
        CredentialRevocationKind::Session => (
            Revocation::Session,
            AuthorityKey::Session(bounded(&row.authority_id)?),
        ),
        CredentialRevocationKind::OauthToken => (
            Revocation::OAuthToken,
            AuthorityKey::OAuthToken(bounded(&row.authority_id)?),
        ),
        CredentialRevocationKind::OauthGrant => (
            Revocation::OAuthGrant,
            AuthorityKey::OAuthGrant {
                user_id: bounded(&row.user_id)?,
                client_id: bounded(&row.authority_id)?,
            },
        ),
        CredentialRevocationKind::ApiKey => (
            Revocation::ApiKey,
            AuthorityKey::ApiKey(bounded(&row.authority_id)?),
        ),
        CredentialRevocationKind::UserToken => (
            Revocation::UserToken,
            AuthorityKey::UserToken(bounded(&row.authority_id)?),
        ),
        CredentialRevocationKind::Membership => (
            Revocation::Membership,
            AuthorityKey::Membership {
                user_id: bounded(&row.user_id)?,
                org_id: bounded(&row.org_id)?,
            },
        ),
        CredentialRevocationKind::Organization => (
            Revocation::Organization,
            AuthorityKey::Organization(bounded(&row.org_id)?),
        ),
        CredentialRevocationKind::Unspecified => return None,
    };
    Some(RelayedRow { key, revocation })
}

#[cfg(test)]
mod tests;
