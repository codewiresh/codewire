//! R2-backed portable disk snapshot upload, fresh-snapshot race handling, and
//! delete cleanup for Metal V2 snapshots (#8109).

use std::time::Duration;

use anyhow::Context as _;
use codewire_orchestration_core::ram_blob::{
    DEFAULT_PRESIGN_TTL, DiskSnapshotObjectKey, RamBlobRuntimeStore,
};
use codewire_orchestration_core::runtime::metal::{
    CaptureDiskR2MultipartGrant, UploadCaptureDiskR2Request,
};
use codewire_orchestration_core::runtime::{CaptureKind, Placement, RuntimeDriver};
use codewire_orchestration_core::sandbox::snapshots::kept_capture_name;
use codewire_orchestration_core::sandbox::template::RUNTIME_PROFILE_METAL_V2;
use codewire_orchestration_core::sandbox::{ClaimOpts, MetalSnapshotR2Download};
use sqlx::PgPool;

use super::super::WorkerContext;
use super::super::env_data::EnvironmentRow;
use super::placement_for_environment;

/// Bounded wait when restoring a freshly captured Metal V2 disk snapshot whose
/// originating node is unavailable/full while the R2 upload is still in flight.
pub const FRESH_SNAPSHOT_R2_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const FRESH_SNAPSHOT_R2_POLL_INTERVAL: Duration = Duration::from_millis(250);
const STALE_R2_UPLOAD_RETRY_MINS: i32 = 5;

#[derive(sqlx::FromRow)]
struct SnapshotR2UploadRow {
    org_id: String,
    state: String,
    r2_disk_status: String,
    size_bytes: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct SnapshotR2DownloadRow {
    r2_disk_status: String,
    r2_disk_object_key: Option<String>,
    r2_disk_wrapped_dek: Option<String>,
    r2_disk_sha256: Option<String>,
}

/// Spawn a non-blocking background upload of a newly `ready` Metal V2 disk
/// snapshot to R2 so the fast local XFS reflink capture commits immediately
/// while the durable portable R2 copy finishes asynchronously (#8109).
pub fn spawn_metal_disk_snapshot_r2_upload(ctx: &WorkerContext, snapshot_id: String) {
    let (Some(store), Some(runtime)) = (ctx.ram_blob_store.clone(), ctx.runtime.clone()) else {
        return;
    };
    let pool = ctx.pool.clone();
    let default_namespace = ctx.sandbox_cfg.sandbox_namespace.clone();
    tokio::spawn(async move {
        if let Err(err) = upload_metal_disk_snapshot_to_r2_inner(
            &pool,
            &default_namespace,
            runtime.as_ref(),
            store.as_ref(),
            &snapshot_id,
        )
        .await
        {
            tracing::warn!(
                snapshot_id = %snapshot_id,
                error = %format!("{err:#}"),
                "metal-v2 portable R2 disk snapshot upload failed; reconciler will retry"
            );
        }
    });
}

/// Seal and upload a `ready` Metal V2 disk snapshot's `state.raw` from its
/// originating `cw-metal-worker` node to R2 under OpenBao Transit DEK custody,
/// updating `hosted_snapshots.r2_disk_*` metadata in Postgres.
///
/// Returns `Ok(true)` when uploaded (or already `'ready'`), and `Ok(false)`
/// when R2 is unconfigured or the snapshot is not a ready Metal V2 snapshot.
pub async fn upload_metal_disk_snapshot_to_r2(
    ctx: &WorkerContext,
    snapshot_id: &str,
) -> anyhow::Result<bool> {
    let (Some(store), Some(runtime)) = (ctx.ram_blob_store.as_deref(), ctx.runtime.as_deref())
    else {
        return Ok(false);
    };
    upload_metal_disk_snapshot_to_r2_inner(
        &ctx.pool,
        &ctx.sandbox_cfg.sandbox_namespace,
        runtime,
        store,
        snapshot_id,
    )
    .await
}

async fn upload_metal_disk_snapshot_to_r2_inner(
    pool: &PgPool,
    default_namespace: &str,
    runtime: &dyn RuntimeDriver,
    store: &RamBlobRuntimeStore,
    snapshot_id: &str,
) -> anyhow::Result<bool> {
    let env_id: Option<String> =
        sqlx::query_scalar("SELECT source_environment_id FROM hosted_snapshots WHERE id = $1")
            .bind(snapshot_id)
            .fetch_optional(pool)
            .await?;
    let placement = match env_id {
        Some(env_id) => placement_for_environment(pool, default_namespace, &env_id).await?,
        None => Placement::new(default_namespace),
    };
    if placement.namespace != RUNTIME_PROFILE_METAL_V2 {
        return Ok(false);
    }

    let Some(row): Option<SnapshotR2UploadRow> = sqlx::query_as(
        "SELECT org_id, state, r2_disk_status, size_bytes \
           FROM hosted_snapshots \
          WHERE id = $1",
    )
    .bind(snapshot_id)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(false);
    };
    if row.state != "ready" {
        return Ok(false);
    }
    if row.r2_disk_status == "ready" {
        return Ok(true);
    }

    let kept_name = kept_capture_name(CaptureKind::Snapshot, snapshot_id);
    let key = DiskSnapshotObjectKey::new(&row.org_id, snapshot_id, &kept_name)
        .context("build Metal V2 disk snapshot R2 object key")?;
    let estimated_bytes = row.size_bytes.and_then(|b| u64::try_from(b).ok());
    let grant = store
        .prepare_disk_snapshot_upload(&key, DEFAULT_PRESIGN_TTL, estimated_bytes)
        .await
        .context("prepare R2 upload grant for Metal V2 disk snapshot")?;

    // Record the object key and wrapped DEK BEFORE uploading so a crash or
    // concurrent snapshot delete always knows which R2 object to clean up.
    let marked = sqlx::query(
        "UPDATE hosted_snapshots \
            SET r2_disk_status = 'uploading', \
                r2_disk_object_key = $2, \
                r2_disk_wrapped_dek = $3, \
                updated_at = now() \
          WHERE id = $1 \
            AND state = 'ready' \
            AND r2_disk_status <> 'ready'",
    )
    .bind(snapshot_id)
    .bind(&grant.object_key)
    .bind(&grant.wrapped_dek)
    .execute(pool)
    .await?;
    if marked.rows_affected() == 0 {
        return Ok(false);
    }

    let multipart = grant
        .multipart
        .as_ref()
        .map(|mp| CaptureDiskR2MultipartGrant {
            upload_id: mp.upload_id.clone(),
            part_size_bytes: mp.part_size_bytes,
            part_urls: mp.part_urls.iter().map(ToString::to_string).collect(),
            complete_url: mp.complete_url.to_string(),
            abort_url: mp.abort_url.as_ref().map(ToString::to_string),
        });
    let upload_req = UploadCaptureDiskR2Request {
        organization_id: row.org_id.clone(),
        presigned_put_url: grant.presigned_put_url.to_string(),
        dek_hex: grant.dek_hex.clone(),
        multipart,
        format: None,
        parent_capture_name: None,
    };

    let receipt = match runtime
        .upload_capture_disk_to_r2(&placement, CaptureKind::Snapshot, snapshot_id, &upload_req)
        .await
    {
        Ok(Some(receipt)) => receipt,
        Ok(None) => {
            mark_r2_upload_failed(pool, snapshot_id).await;
            return Ok(false);
        }
        Err(err) => {
            mark_r2_upload_failed(pool, snapshot_id).await;
            return Err(err);
        }
    };

    let ciphertext_bytes = i64::try_from(receipt.ciphertext_bytes).unwrap_or(i64::MAX);
    let plaintext_bytes = i64::try_from(receipt.logical_size_bytes).unwrap_or(i64::MAX);
    let committed = sqlx::query(
        "UPDATE hosted_snapshots \
            SET r2_disk_status = 'ready', \
                r2_disk_sha256 = $2, \
                r2_disk_ciphertext_bytes = $3, \
                r2_disk_plaintext_bytes = $4, \
                r2_disk_uploaded_at = now(), \
                storage_node = COALESCE(storage_node, $5), \
                updated_at = now() \
          WHERE id = $1 \
            AND state <> 'deleting'",
    )
    .bind(snapshot_id)
    .bind(&receipt.sha256_hex)
    .bind(ciphertext_bytes)
    .bind(plaintext_bytes)
    .bind(&receipt.node_name)
    .execute(pool)
    .await?;

    if committed.rows_affected() == 0 {
        // Snapshot was deleted while upload was in flight; clean up the R2 object.
        if let Err(err) = store.delete_object_key(&grant.object_key).await {
            tracing::warn!(
                snapshot_id,
                object_key = %grant.object_key,
                error = %err,
                "failed to clean up R2 disk snapshot uploaded for concurrently deleted snapshot"
            );
        }
        return Ok(false);
    }

    tracing::info!(
        snapshot_id,
        node = %receipt.node_name,
        ciphertext_bytes = receipt.ciphertext_bytes,
        logical_size_bytes = receipt.logical_size_bytes,
        chunks = receipt.chunk_count,
        "metal-v2 portable R2 disk snapshot upload completed"
    );
    Ok(true)
}

async fn mark_r2_upload_failed(pool: &PgPool, snapshot_id: &str) {
    let _ = sqlx::query(
        "UPDATE hosted_snapshots \
            SET r2_disk_status = 'failed', updated_at = now() \
          WHERE id = $1 AND r2_disk_status = 'uploading'",
    )
    .bind(snapshot_id)
    .execute(pool)
    .await;
}

/// Delete any R2 disk snapshot object recorded on `hosted_snapshots` before
/// deleting the snapshot row. Returns `Ok(())` when no R2 object exists or
/// after R2 confirms deletion (2xx or 404).
pub async fn delete_metal_disk_snapshot_r2_object(
    ctx: &WorkerContext,
    snapshot_id: &str,
) -> anyhow::Result<()> {
    let Some(store) = ctx.ram_blob_store.as_ref() else {
        return Ok(());
    };
    let object_key: Option<Option<String>> =
        sqlx::query_scalar("SELECT r2_disk_object_key FROM hosted_snapshots WHERE id = $1")
            .bind(snapshot_id)
            .fetch_optional(&ctx.pool)
            .await?;
    if let Some(Some(key)) = object_key
        && !key.trim().is_empty()
    {
        store
            .delete_object_key(&key)
            .await
            .with_context(|| format!("delete R2 disk snapshot object {key}"))?;
    }
    Ok(())
}

/// Retry failed or stale in-flight Metal V2 R2 disk snapshot uploads during
/// periodic snapshot reconciliation.
pub async fn reconcile_pending_metal_r2_uploads(ctx: &WorkerContext) -> anyhow::Result<()> {
    if ctx.ram_blob_store.is_none() || ctx.runtime.is_none() {
        return Ok(());
    }
    let pending_ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM hosted_snapshots \
          WHERE state = 'ready' \
            AND r2_disk_status IN ('uploading', 'failed') \
            AND updated_at <= now() - make_interval(mins => $1) \
          ORDER BY updated_at ASC \
          LIMIT 16",
    )
    .bind(STALE_R2_UPLOAD_RETRY_MINS)
    .fetch_all(&ctx.pool)
    .await?;
    for snapshot_id in pending_ids {
        spawn_metal_disk_snapshot_r2_upload(ctx, snapshot_id);
    }
    Ok(())
}

/// Populate `claim_opts.metal_snapshot_r2_download` for a Metal V2 disk
/// snapshot restore (#8109), handling the fresh-snapshot race cleanly:
/// - If `r2_disk_status == 'ready'`, immediately unwrap the DEK and mint a
///   single-object presigned `GET` URL so `MetalDriver` can fall back to R2
///   hydration on any healthy node if the originating node is full/cordoned/down.
/// - If `r2_disk_status == 'uploading'`:
///   - If the originating node is healthy and has capacity for an immediate
///     local XFS reflink restore, return immediately with zero wait.
///   - Otherwise, wait boundedly (up to `wait_timeout`) for `r2_disk_status` to
///     become `'ready'`, then mint the presigned `GET` URL.
pub async fn prepare_metal_snapshot_r2_download_for_claim(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    claim_opts: &mut ClaimOpts,
    wait_timeout: Duration,
) -> anyhow::Result<()> {
    if env.runtime_profile != RUNTIME_PROFILE_METAL_V2 || env.isolation_tier == "confidential" {
        return Ok(());
    }
    let Some(snapshot_id) = env.source_snapshot_id.as_deref() else {
        return Ok(());
    };
    let Some(store) = ctx.ram_blob_store.as_ref() else {
        return Ok(());
    };

    let Some(mut row) = load_snapshot_r2_download_row(&ctx.pool, snapshot_id, &env.org_id).await?
    else {
        return Ok(());
    };

    if row.r2_disk_status == "uploading" {
        // Fresh-snapshot race: if the originating node can serve a local XFS
        // reflink restore right now, don't block on the in-flight R2 upload.
        let local_ready = match ctx.runtime.as_deref() {
            Some(runtime) => runtime
                .can_serve_local_capture_restore(
                    &Placement::new(RUNTIME_PROFILE_METAL_V2),
                    CaptureKind::Snapshot,
                    snapshot_id,
                    &env.org_id,
                    claim_opts.cpu_millicores,
                    claim_opts.memory_mib,
                    claim_opts.disk_gib,
                    claim_opts.nested_kvm,
                    claim_opts.dedicated_cpu,
                )
                .await
                .unwrap_or(false),
            None => false,
        };
        if local_ready {
            return Ok(());
        }

        // Originating node cannot serve locally (full, cordoned, down, or
        // missing): wait boundedly for the in-flight R2 upload to commit.
        let deadline = tokio::time::Instant::now() + wait_timeout;
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(FRESH_SNAPSHOT_R2_POLL_INTERVAL).await;
            let Some(next) =
                load_snapshot_r2_download_row(&ctx.pool, snapshot_id, &env.org_id).await?
            else {
                return Ok(());
            };
            row = next;
            if row.r2_disk_status != "uploading" {
                break;
            }
        }
    }

    if row.r2_disk_status != "ready" {
        return Ok(());
    }
    let (Some(object_key), Some(wrapped_dek)) = (
        row.r2_disk_object_key.as_deref(),
        row.r2_disk_wrapped_dek.as_deref(),
    ) else {
        return Ok(());
    };

    let kept_name = kept_capture_name(CaptureKind::Snapshot, snapshot_id);
    let key = DiskSnapshotObjectKey::new(&env.org_id, snapshot_id, &kept_name)
        .context("build Metal V2 disk snapshot R2 object key for restore")?;
    if key.as_str() != object_key {
        anyhow::bail!("hosted_snapshots.r2_disk_object_key mismatch for snapshot {snapshot_id}");
    }
    let grant = store
        .prepare_disk_snapshot_download(&key, wrapped_dek, DEFAULT_PRESIGN_TTL)
        .await
        .context("prepare R2 download grant for Metal V2 disk snapshot restore")?;

    claim_opts.metal_snapshot_r2_download = Some(MetalSnapshotR2Download {
        presigned_get_url: grant.presigned_get_url.to_string(),
        dek_hex: grant.dek_hex,
        expected_sha256_hex: row.r2_disk_sha256,
    });
    Ok(())
}

async fn load_snapshot_r2_download_row(
    pool: &PgPool,
    snapshot_id: &str,
    org_id: &str,
) -> anyhow::Result<Option<SnapshotR2DownloadRow>> {
    Ok(sqlx::query_as(
        "SELECT r2_disk_status, r2_disk_object_key, r2_disk_wrapped_dek, r2_disk_sha256 \
           FROM hosted_snapshots \
          WHERE id = $1 AND org_id = $2",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?)
}
