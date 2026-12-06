//! Cluster-local credential revocation relay for hosted Mesh (#3586).
//!
//! Hosted Mesh runs against its own database and has no direct connection to
//! the platform's `credential_revocations` table. This internal streaming
//! service relays revocation rows (ids and hashes only, never a credential)
//! over the cluster-internal TLS listener behind a service-only HMAC key
//! derived for this hop.

use std::sync::Arc;
use std::time::Instant;

use codewire_proto::codewire::internal::v1::{
    CredentialRevocationKind, CredentialRevocationRow, MeshRevocationService, RevocationLogSync,
    WatchCredentialRevocationsRequest, WatchCredentialRevocationsResponse,
    watch_credential_revocations_response,
};
use codewire_server_core::connect::InternalServiceLayer;
use codewire_server_core::internal_hmac::derive_internal_hmac_secret;
use codewire_server_core::revocation::{BACKSTOP, Fence, LogCursor};
use connectrpc::{ConnectError, RequestContext, ServiceRequest, ServiceResult, ServiceStream};
use sqlx::PgPool;
use tokio::sync::mpsc;

/// Exact service identity bound into this hop's HMAC credential.
pub const MESH_REVOCATION_CALLER: &str = "codewire-mesh";

/// Derivation label of this hop's HMAC signing key, shared with hosted Mesh.
pub const MESH_REVOCATION_HMAC_LABEL: &str = "codewire/mesh-revocation/v1";

/// Exact generated procedure bound into this hop's HMAC credential.
pub const MESH_REVOCATION_METHOD: &str =
    "codewire.internal.v1.MeshRevocationService/WatchCredentialRevocations";

/// Builds the service-only HMAC authentication boundary for this mount.
pub fn internal_service_layer(internal_secret: &str) -> anyhow::Result<InternalServiceLayer> {
    let key = derive_internal_hmac_secret(internal_secret, MESH_REVOCATION_HMAC_LABEL)
        .map_err(|_| anyhow::anyhow!("the internal secret for Mesh revocation relay is not set"))?;
    Ok(InternalServiceLayer::new(
        key,
        MESH_REVOCATION_CALLER,
        [MESH_REVOCATION_METHOD],
    ))
}

/// Builds the generated private service router.
///
/// Mount only on orchestration's internal TLS listener via
/// `AppBuilder::with_connect_routes_internal_service`.
pub fn router(pool: PgPool, fence: Fence) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(MeshRevocationConnectService { pool, fence }))
}

struct MeshRevocationConnectService {
    pool: PgPool,
    fence: Fence,
}

#[allow(refining_impl_trait)]
impl MeshRevocationService for MeshRevocationConnectService {
    async fn watch_credential_revocations(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, WatchCredentialRevocationsRequest>,
    ) -> ServiceResult<ServiceStream<WatchCredentialRevocationsResponse>> {
        let after_seq = request.view().after_seq;
        if after_seq < 0 {
            return Err(ConnectError::invalid_argument(
                "after_seq must be non-negative",
            ));
        }

        let (tx, rx) = mpsc::channel(256);
        let pool = self.pool.clone();
        let fence = self.fence.clone();
        tokio::spawn(async move {
            relay_loop(pool, fence, after_seq, tx).await;
        });

        let output = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        connectrpc::Response::stream_ok(output)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
struct LogExtentRow {
    oldest: Option<i64>,
    newest: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct RelayLogRow {
    seq: i64,
    kind: String,
    credential_id: String,
    user_id: String,
    org_id: Option<String>,
}

impl RelayLogRow {
    fn to_proto(&self) -> Option<CredentialRevocationRow> {
        let kind = match self.kind.as_str() {
            "user" => CredentialRevocationKind::User,
            "session" => CredentialRevocationKind::Session,
            "oauth_token" => CredentialRevocationKind::OauthToken,
            "oauth_grant" => CredentialRevocationKind::OauthGrant,
            "api_key" => CredentialRevocationKind::ApiKey,
            "user_token" => CredentialRevocationKind::UserToken,
            "membership" => CredentialRevocationKind::Membership,
            "organization" => CredentialRevocationKind::Organization,
            // Mesh Dial sessions are not scoped to one Sandbox's visibility.
            "environment_visibility" => {
                tracing::debug!(
                    seq = self.seq,
                    kind = "environment_visibility",
                    "skipping non-Mesh revocation kind"
                );
                return None;
            }
            other => {
                tracing::warn!(
                    seq = self.seq,
                    kind = other,
                    "skipping unknown revocation kind"
                );
                return None;
            }
        };
        Some(CredentialRevocationRow {
            seq: self.seq,
            kind: kind.into(),
            authority_id: self.credential_id.clone(),
            user_id: self.user_id.clone(),
            org_id: self.org_id.clone().unwrap_or_default(),
            ..Default::default()
        })
    }
}

/// Whether `cursor_pos` can no longer be vouched for by `extent`: a non-zero
/// position on an empty log, older than `oldest - 1`, or beyond `newest`
/// matches `LogExtent::can_vouch_for` in `codewire-server-core`.
fn is_retention_gap(cursor_pos: i64, extent: &LogExtentRow) -> bool {
    cursor_pos > 0
        && match (extent.oldest, extent.newest) {
            (Some(oldest), Some(newest)) => {
                cursor_pos < oldest.saturating_sub(1) || cursor_pos > newest
            }
            _ => true,
        }
}

/// Initializes a cursor for a fresh or retention-reset snapshot.
///
/// When starting on an empty log (`newest` is `None`), starting at `Some(0)`
/// ensures `expected = 1` so an out-of-order `seq = 2` commit records `1` as a
/// gap rather than skipping it forever. When starting on a non-empty retained
/// log, `LogCursor::default()` starts from the oldest retained row without
/// manufacturing gaps for already-pruned earlier sequence numbers.
fn cursor_after_snapshot(
    after_seq: i64,
    retention_gap: bool,
    extent: &LogExtentRow,
    seqs: impl Iterator<Item = i64>,
    now: Instant,
) -> LogCursor {
    let mut seqs: Vec<i64> = seqs.collect();
    let mut cursor = if retention_gap || after_seq == 0 {
        if seqs.is_empty() {
            LogCursor::from_position(Some(extent.newest.unwrap_or(0)))
        } else {
            LogCursor::default()
        }
    } else {
        LogCursor::from_position(Some(after_seq))
    };
    if !seqs.is_empty() {
        cursor.record(seqs.drain(..), now);
    }
    cursor
}

async fn relay_loop(
    pool: PgPool,
    fence: Fence,
    after_seq: i64,
    tx: mpsc::Sender<Result<WatchCredentialRevocationsResponse, ConnectError>>,
) {
    let mut updates = fence.subscribe_updates();

    let (extent, retention_gap, rows) = match fetch_initial(&pool, after_seq).await {
        Ok(result) => result,
        Err(error) => {
            tracing::warn!(%error, after_seq, "Mesh revocation relay initial read failed");
            // Receiver may already have dropped; ignore send failure on teardown.
            let _ = tx
                .send(Err(ConnectError::unavailable(
                    "credential revocation log unavailable",
                )))
                .await;
            return;
        }
    };

    if !send_rows(&tx, &rows).await {
        return;
    }
    let mut cursor = cursor_after_snapshot(
        after_seq,
        retention_gap,
        &extent,
        rows.iter().map(|row| row.seq),
        Instant::now(),
    );
    let mut last_sync = RevocationLogSync {
        oldest_seq: extent.oldest.unwrap_or(0),
        newest_seq: extent.newest.unwrap_or(0),
        through: cursor.position(),
        retention_gap,
        ..Default::default()
    };
    if !send_sync(&tx, &last_sync).await {
        return;
    }

    let mut backstop = tokio::time::interval(BACKSTOP);
    backstop.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    backstop.tick().await;

    loop {
        let is_backstop = tokio::select! {
            () = tx.closed() => return,
            changed = updates.changed() => {
                if changed.is_err() {
                    return;
                }
                false
            }
            _ = backstop.tick() => true,
        };
        let (extent, retention_gap, rows) = match fetch_incremental(&pool, &cursor).await {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(
                    %error,
                    through = cursor.position(),
                    "Mesh revocation relay read failed"
                );
                // Receiver may already have dropped; ignore send failure on teardown.
                let _ = tx
                    .send(Err(ConnectError::unavailable(
                        "credential revocation log unavailable",
                    )))
                    .await;
                return;
            }
        };
        if !send_rows(&tx, &rows).await {
            return;
        }
        if retention_gap {
            cursor = cursor_after_snapshot(
                0,
                true,
                &extent,
                rows.iter().map(|row| row.seq),
                Instant::now(),
            );
        } else {
            cursor.record(rows.iter().map(|row| row.seq), Instant::now());
        }
        let next_sync = RevocationLogSync {
            oldest_seq: extent.oldest.unwrap_or(0),
            newest_seq: extent.newest.unwrap_or(0),
            through: cursor.position(),
            retention_gap,
            ..Default::default()
        };
        let changed = retention_gap
            || !rows.is_empty()
            || next_sync.oldest_seq != last_sync.oldest_seq
            || next_sync.newest_seq != last_sync.newest_seq
            || next_sync.through != last_sync.through;
        if changed || is_backstop {
            if !send_sync(&tx, &next_sync).await {
                return;
            }
            last_sync = next_sync;
        }
    }
}

async fn send_rows(
    tx: &mpsc::Sender<Result<WatchCredentialRevocationsResponse, ConnectError>>,
    rows: &[RelayLogRow],
) -> bool {
    for row in rows {
        if let Some(proto_row) = row.to_proto()
            && !send_event(
                tx,
                watch_credential_revocations_response::Event::Row(Box::new(proto_row)),
            )
            .await
        {
            return false;
        }
    }
    true
}

async fn send_sync(
    tx: &mpsc::Sender<Result<WatchCredentialRevocationsResponse, ConnectError>>,
    sync: &RevocationLogSync,
) -> bool {
    send_event(
        tx,
        watch_credential_revocations_response::Event::Sync(Box::new(sync.clone())),
    )
    .await
}

async fn send_event(
    tx: &mpsc::Sender<Result<WatchCredentialRevocationsResponse, ConnectError>>,
    event: watch_credential_revocations_response::Event,
) -> bool {
    tx.send(Ok(WatchCredentialRevocationsResponse {
        event: Some(event),
        ..Default::default()
    }))
    .await
    .is_ok()
}

/// Reads the log extent and initial rows from one `REPEATABLE READ READ ONLY`
/// snapshot so concurrent pruning cannot occur between the two queries.
async fn fetch_initial(
    pool: &PgPool,
    after_seq: i64,
) -> Result<(LogExtentRow, bool, Vec<RelayLogRow>), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let extent: LogExtentRow =
        sqlx::query_as("SELECT min(seq) AS oldest, max(seq) AS newest FROM credential_revocations")
            .fetch_one(&mut *tx)
            .await?;
    let retention_gap = is_retention_gap(after_seq, &extent);
    // On a retention gap (including after_seq > newest on a reset log), send
    // all currently retained rows so Mesh repopulates its lookback window.
    let query_after = if retention_gap { 0 } else { after_seq };
    let rows: Vec<RelayLogRow> = sqlx::query_as(
        "SELECT seq, kind, credential_id, user_id, org_id \
         FROM credential_revocations \
         WHERE seq > $1 \
         ORDER BY seq",
    )
    .bind(query_after)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((extent, retention_gap, rows))
}

/// Reads the log extent and incremental rows from one `REPEATABLE READ READ
/// ONLY` snapshot, detecting steady-state retention gaps (backpressure or a
/// tracked gap ageing past retention) in the same snapshot.
async fn fetch_incremental(
    pool: &PgPool,
    cursor: &LogCursor,
) -> Result<(LogExtentRow, bool, Vec<RelayLogRow>), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let extent: LogExtentRow =
        sqlx::query_as("SELECT min(seq) AS oldest, max(seq) AS newest FROM credential_revocations")
            .fetch_one(&mut *tx)
            .await?;
    let retention_gap = is_retention_gap(cursor.position(), &extent);
    let rows: Vec<RelayLogRow> = if retention_gap {
        sqlx::query_as(
            "SELECT seq, kind, credential_id, user_id, org_id \
             FROM credential_revocations \
             WHERE seq > 0 \
             ORDER BY seq",
        )
        .fetch_all(&mut *tx)
        .await?
    } else {
        let gaps = cursor.gap_seqs();
        sqlx::query_as(
            "SELECT seq, kind, credential_id, user_id, org_id \
             FROM credential_revocations \
             WHERE seq > $1 OR seq = ANY($2) \
             ORDER BY seq",
        )
        .bind(cursor.last_seq())
        .bind(&gaps)
        .fetch_all(&mut *tx)
        .await?
    };
    tx.commit().await?;
    Ok((extent, retention_gap, rows))
}

#[cfg(test)]
mod tests;
