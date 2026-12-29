//! What a create from a snapshot may be, and its admission.

use super::*;

/// What a create from a snapshot can't be, checked before anything is written.
/// Confidential environments never have snapshots (owner, 2026-10-29). A
/// repository would be cloned over the restored checkout, which fails.
pub(super) fn validate_source_snapshot_request(
    body: &CreateEnvironmentBody,
    isolation_tier: &str,
    volume_snapshot_class: &str,
) -> AppResult<()> {
    let Some(snapshot_id) = body.source_snapshot_id.as_deref() else {
        return Ok(());
    };
    if snapshot_id.trim().is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_source_snapshot",
            "source_snapshot_id must name a snapshot",
        ));
    }
    if volume_snapshot_class.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "snapshots_unavailable",
            "this deployment does not offer hosted snapshots",
        ));
    }
    if isolation_tier == "confidential" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "snapshot_source_confidential",
            "a confidential environment cannot start from a snapshot",
        ));
    }
    if !body.project_spec.repositories.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "snapshot_source_repository",
            "an environment started from a snapshot takes its files from the snapshot, not a repository",
        ));
    }
    Ok(())
}

/// A snapshot's size in whole GiB, rounded up: the smallest disk it restores to.
fn snapshot_disk_gib(size_bytes: i64) -> u64 {
    u64::try_from(size_bytes).unwrap_or(0).div_ceil(1 << 30)
}

/// Whether `snapshot_id`'s source environment was recorded as a systemd
/// workspace (`environments.systemd_workspace`). Matches
/// [`crate::sandbox::systemd_workspace::admit_create`].
pub(super) async fn source_snapshot_is_systemd(
    pool: &PgPool,
    org_id: &str,
    snapshot_id: &str,
) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT e.systemd_workspace FROM hosted_snapshots s
           JOIN environments e ON e.id = s.source_environment_id
          WHERE s.id = $1 AND s.org_id = $2",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or(false))
}

/// The runtime profile recorded on `snapshot_id`'s source environment
/// (`environments.runtime_profile`), when the snapshot belongs to `org_id`.
/// Used to route snapshot restores to the runtime backend that owns the kept
/// capture (`metal-v2` worker capture vs Kubernetes `VolumeSnapshot`; #8549).
pub(super) async fn source_snapshot_runtime_profile(
    pool: &PgPool,
    org_id: &str,
    snapshot_id: &str,
) -> AppResult<Option<String>> {
    let profile: Option<Option<String>> = sqlx::query_scalar(
        "SELECT NULLIF(BTRIM(COALESCE(e.runtime_profile, '')), '')
           FROM hosted_snapshots s
           LEFT JOIN environments e ON e.id = s.source_environment_id
          WHERE s.id = $1 AND s.org_id = $2",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    Ok(profile.flatten())
}

/// The workspace storage layout recorded on `hosted_snapshots` when
/// `snapshot_id` was captured (#8023). Restoring a `Block` VolumeSnapshot
/// requires a `Block` PVC (and vice versa for `Filesystem`) regardless of the
/// cluster's current `SANDBOX_STANDARD_STORAGE_LAYOUT` default.
pub(crate) async fn source_snapshot_storage_layout(
    pool: &PgPool,
    org_id: &str,
    snapshot_id: &str,
) -> AppResult<crate::sandbox::template::StandardStorageLayout> {
    let raw: Option<String> = sqlx::query_scalar(
        "SELECT storage_layout FROM hosted_snapshots WHERE id = $1 AND org_id = $2",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    match raw {
        Some(value) => crate::sandbox::template::StandardStorageLayout::parse(&value)
            .map_err(|err| AppError::Internal(anyhow::anyhow!("{err}"))),
        None => Ok(crate::sandbox::template::StandardStorageLayout::Filesystem),
    }
}

/// Whether `image` is empty or an unpinned workspace alias (such as
/// `"workspace"` sent by older CLIs on `cw --cloud create --snapshot`) that
/// should inherit the snapshot's captured image instead of moving to the
/// current default workspace release (#9028).
pub(super) fn is_unpinned_workspace_alias(image: &str) -> bool {
    let trimmed = image.trim();
    trimmed.is_empty()
        || matches!(
            trimmed,
            "workspace" | "codewiresh/workspace" | "ghcr.io/codewiresh/workspace"
        )
        || trimmed == crate::sandbox::runtime_images::configured().workspace_repository()
}

/// The image recorded on `snapshot_id` (falling back to its source environment
/// row for pre-#9028 snapshots, and to the canonical workspace image if neither
/// is present). Used when a snapshot create omits `project_spec.image` or sends
/// an unpinned workspace alias (#7133, #9028).
pub(super) async fn source_snapshot_image(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
    snapshot_id: &str,
) -> AppResult<Option<String>> {
    let row: Option<Option<String>> = sqlx::query_scalar(
        "SELECT COALESCE(
                    NULLIF(BTRIM(COALESCE(s.source_image, '')), ''),
                    NULLIF(BTRIM(COALESCE(e.project_spec->>'image', '')), '')
                )
           FROM hosted_snapshots s
           LEFT JOIN environments e ON e.id = s.source_environment_id
          WHERE s.id = $1 AND s.org_id = $2 AND s.created_by = $3 AND s.state = 'ready'",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|image| {
        image.unwrap_or_else(|| crate::sandbox::canonical_workspace_runtime_image().to_owned())
    }))
}

/// Source environment sizing joined onto a `hosted_snapshots` lookup so
/// snapshots captured before #7157 (whose `size_bytes` recorded the inflated
/// `standard` PVC `restoreSize` instead of billed `disk_gb`) still match
/// their source's billed disk without refusing matching `--disk` or inflating
/// omitted `--disk`.
#[derive(sqlx::FromRow)]
struct SnapshotDiskRow {
    size_bytes: Option<i64>,
    source_runtime_profile: Option<String>,
    source_disk_gb: Option<i32>,
    source_memory_mb: Option<i32>,
    source_image: Option<String>,
}

/// The minimum billed disk size (in GiB) required to restore a snapshot
/// (#6276, #7157). New `standard` snapshots record their billed disk size in
/// `size_bytes` directly; pre-#7157 `standard` snapshots whose `size_bytes`
/// matches the source's unbilled-headroom PVC size (`standard_pvc_gib` or
/// `oci-pull` PVC size) resolve to `source.disk_gb` while still refusing
/// genuinely smaller disks.
fn effective_snapshot_disk_gib(
    size_bytes: Option<i64>,
    source_runtime_profile: Option<&str>,
    source_disk_gb: Option<i32>,
    source_memory_mb: Option<i32>,
    source_image: Option<&str>,
    standard_runtime: Option<&crate::sandbox::template::StandardRuntime>,
) -> u64 {
    let recorded_gib = size_bytes.map(snapshot_disk_gib).unwrap_or(0);
    let (Some(profile), Some(disk_gb), Some(memory_mb)) =
        (source_runtime_profile, source_disk_gb, source_memory_mb)
    else {
        return recorded_gib;
    };
    if profile != crate::sandbox::template::RUNTIME_PROFILE_STANDARD || disk_gb <= 0 {
        return recorded_gib;
    }
    let source_disk_gib = u64::try_from(disk_gb).unwrap_or(0);
    if recorded_gib <= source_disk_gib {
        return recorded_gib;
    }
    let disk_pvc_gib = u64::try_from(
        crate::sandbox::template::workspace_pvc_target_gib_for_image_source(
            profile, disk_gb, memory_mb, false,
        ),
    )
    .unwrap_or(0);
    if recorded_gib == disk_pvc_gib {
        return source_disk_gib;
    }
    let oci_pull = source_image
        .is_some_and(|image| standard_runtime.is_some_and(|runtime| runtime.uses_oci_pull(image)));
    if oci_pull {
        let oci_pvc_gib = u64::try_from(
            crate::sandbox::template::workspace_pvc_target_gib_for_image_source(
                profile, disk_gb, memory_mb, true,
            ),
        )
        .unwrap_or(0);
        if recorded_gib == oci_pvc_gib {
            return source_disk_gib;
        }
    }
    recorded_gib
}

/// When creating from a ready snapshot carrying a verified
/// [`codewire_orchestration_core::snapshot_records::LiveCheckpointMetadata`],
/// inherit any unspecified CPU, memory, or disk resources from the checkpoint
/// so forks automatically match the exact VM shape required for Cloud
/// Hypervisor `--restore` (#6819). Explicit request or preset resources are
/// never overwritten.
pub(super) async fn apply_source_snapshot_live_shape(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
    body: &mut CreateEnvironmentBody,
) -> AppResult<()> {
    let Some(snapshot_id) = body.source_snapshot_id.as_deref() else {
        return Ok(());
    };
    let resources = &mut body.project_spec.resources;
    if resources.cpu_millicores.is_some()
        && resources.memory_mib.is_some()
        && resources.disk_gib.is_some()
    {
        return Ok(());
    }
    let record: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT live_checkpoint_record FROM hosted_snapshots
          WHERE id = $1 AND org_id = $2 AND created_by = $3 AND state = 'ready'",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .flatten();
    let Some(meta) = record.as_ref().and_then(
        codewire_orchestration_core::snapshot_records::LiveCheckpointMetadata::from_metadata_json,
    ) else {
        return Ok(());
    };
    if resources.cpu_millicores.is_none() {
        resources.cpu_millicores = Some(u32::from(meta.vcpu_count) * 1000);
    }
    if resources.memory_mib.is_none() {
        resources.memory_mib = Some(u64::from(meta.memory_mib));
    }
    if resources.disk_gib.is_none() {
        resources.disk_gib = Some(u64::from(meta.disk_gib));
    }
    Ok(())
}

/// A create from a snapshot whose request names no disk gets at least the
/// snapshot's size, so a plain restore of a disk larger than the default works
/// (#6276). A snapshot it can't read is left to the admission to refuse.
pub(super) async fn fit_disk_to_source_snapshot(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
    body: &mut CreateEnvironmentBody,
    standard_runtime: Option<&crate::sandbox::template::StandardRuntime>,
) -> AppResult<()> {
    let Some(snapshot_id) = body.source_snapshot_id.as_deref() else {
        return Ok(());
    };
    let row: Option<SnapshotDiskRow> = sqlx::query_as(
        "SELECT s.size_bytes,
                e.runtime_profile AS source_runtime_profile,
                e.disk_gb AS source_disk_gb,
                e.memory_mb AS source_memory_mb,
                NULLIF(BTRIM(COALESCE(e.project_spec->>'image', '')), '') AS source_image
           FROM hosted_snapshots s
           LEFT JOIN environments e ON e.id = s.source_environment_id
          WHERE s.id = $1 AND s.org_id = $2 AND s.created_by = $3 AND s.state = 'ready'",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    if let Some(row) = row
        && row.size_bytes.is_some()
    {
        let required_disk_gib = effective_snapshot_disk_gib(
            row.size_bytes,
            row.source_runtime_profile.as_deref(),
            row.source_disk_gb,
            row.source_memory_mb,
            row.source_image.as_deref(),
            standard_runtime,
        );
        let disk_gib = body.project_spec.resources.disk_gib.get_or_insert(0);
        *disk_gib = (*disk_gib).max(required_disk_gib);
    }
    Ok(())
}

/// A ready snapshot's row, as a create from it reads it.
#[derive(sqlx::FromRow)]
struct SourceSnapshotRow {
    state: String,
    size_bytes: Option<i64>,
    idle_stop_seconds: Option<i32>,
    idle_suspend_seconds: Option<i32>,
    idle_hibernate_seconds: Option<i32>,
    source_runtime_profile: Option<String>,
    source_disk_gb: Option<i32>,
    source_memory_mb: Option<i32>,
    source_image: Option<String>,
    region: String,
    cell_id: String,
}

/// The source snapshot's timeouts and immutable placement resolved during admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmittedSourceSnapshotPlacement {
    pub(crate) timeouts: SnapshotTimeouts,
    pub(crate) region: String,
    pub(crate) cell_id: String,
}

/// The source's timeouts when it was captured, which a fork takes unless its
/// create names its own. `None` for a snapshot captured before each existed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SnapshotTimeouts {
    pub(crate) idle_stop_seconds: Option<i32>,
    pub(crate) idle_suspend_seconds: Option<i32>,
    pub(crate) idle_hibernate_seconds: Option<i32>,
}

/// A snapshot is private to its creator, so another member's reads as absent.
/// The share lock holds off a delete until this create commits without
/// serializing concurrent forks from the same snapshot; `last_used_at` is
/// updated after commit via [`touch_source_snapshot_last_used`] so concurrent
/// forks never upgrade `FOR SHARE` to `FOR NO KEY UPDATE` and deadlock
/// (#7242). Admitted, it answers the idle timeouts its source had when it was
/// captured, which a fork takes unless its create names its own (#3384).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn admit_source_snapshot(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: &str,
    user_id: &str,
    snapshot_id: &str,
    disk_gib: i32,
    standard_runtime: Option<&crate::sandbox::template::StandardRuntime>,
    requested_region: Option<&str>,
) -> AppResult<AdmittedSourceSnapshotPlacement> {
    let row: Option<SourceSnapshotRow> = sqlx::query_as(
        "SELECT s.state, s.size_bytes, s.idle_stop_seconds, s.idle_suspend_seconds,
                s.idle_hibernate_seconds,
                e.runtime_profile AS source_runtime_profile,
                e.disk_gb AS source_disk_gb,
                e.memory_mb AS source_memory_mb,
                NULLIF(BTRIM(COALESCE(e.project_spec->>'image', '')), '') AS source_image,
                s.region, s.cell_id
           FROM hosted_snapshots s
           LEFT JOIN environments e ON e.id = s.source_environment_id
          WHERE s.id = $1 AND s.org_id = $2 AND s.created_by = $3
          FOR SHARE OF s",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(SourceSnapshotRow {
        state: snapshot_state,
        size_bytes,
        idle_stop_seconds,
        idle_suspend_seconds,
        idle_hibernate_seconds,
        source_runtime_profile,
        source_disk_gb,
        source_memory_mb,
        source_image,
        region,
        cell_id,
    }) = row
    else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "snapshot_not_found",
            "no such snapshot",
        ));
    };
    if snapshot_state != "ready" {
        return Err(coded(
            StatusCode::CONFLICT,
            "snapshot_not_ready",
            "this snapshot is not ready",
        ));
    }
    crate::api::regions::enforce_same_region(requested_region, &region, "snapshot")?;
    let required_disk_gib = effective_snapshot_disk_gib(
        size_bytes,
        source_runtime_profile.as_deref(),
        source_disk_gb,
        source_memory_mb,
        source_image.as_deref(),
        standard_runtime,
    );
    let requested_disk_gib = u64::try_from(disk_gib).unwrap_or(0);
    if required_disk_gib > requested_disk_gib {
        return Err(crate::api::environments::coded_owned(
            StatusCode::BAD_REQUEST,
            "snapshot_disk_too_small",
            format!("the disk must be at least as large as the snapshot, {required_disk_gib} GiB"),
        ));
    }
    Ok(AdmittedSourceSnapshotPlacement {
        timeouts: SnapshotTimeouts {
            idle_stop_seconds,
            idle_suspend_seconds,
            idle_hibernate_seconds,
        },
        region,
        cell_id,
    })
}

/// Record that a snapshot was used to fork an environment, after the create
/// transaction commits so concurrent forks holding `FOR SHARE` never upgrade
/// to `FOR NO KEY UPDATE` and deadlock (#7242). Best-effort: failure is logged
/// and never fails an already-committed create.
pub(crate) async fn touch_source_snapshot_last_used(
    pool: &PgPool,
    org_id: &str,
    snapshot_id: &str,
) {
    if let Err(error) = sqlx::query(
        "UPDATE hosted_snapshots SET last_used_at = now() WHERE id = $1 AND org_id = $2",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .execute(pool)
    .await
    {
        tracing::warn!(
            %error,
            org_id,
            snapshot_id,
            "failed to update hosted_snapshots.last_used_at after fork commit"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: i64 = 1 << 30;
    const RUNTIME_IMAGE: &str = "registry.example.invalid/codewire/pod-runtime@sha256:0000000000000000000000000000000000000000000000000000000000000001";
    const DISK_IMAGE: &str = "registry.example.invalid/codewire/workspace-disk@sha256:0000000000000000000000000000000000000000000000000000000000000002";
    const PUBLISHED_IMAGE: &str = "registry.example.invalid/codewire/disk-base@sha256:0000000000000000000000000000000000000000000000000000000000000003";
    const HASH_64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SALT_32: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn standard_runtime_with_oci_pull() -> crate::sandbox::template::StandardRuntime {
        crate::sandbox::template::StandardRuntime::parse(
            RUNTIME_IMAGE,
            &format!("{DISK_IMAGE} {HASH_64} {SALT_32} {PUBLISHED_IMAGE}"),
        )
        .unwrap()
        .unwrap()
        .with_arbitrary_images(true)
    }

    #[test]
    fn effective_snapshot_disk_handles_new_and_pre_fix_standard_and_commodity_snapshots() {
        let rt = standard_runtime_with_oci_pull();

        // Post-#7157 standard snapshot: size_bytes already holds billed 60 GiB
        // (works whether the source environment still exists or was deleted).
        assert_eq!(
            effective_snapshot_disk_gib(
                Some(60 * GIB),
                Some("standard"),
                Some(60),
                Some(4096),
                Some(PUBLISHED_IMAGE),
                Some(&rt),
            ),
            60
        );
        assert_eq!(
            effective_snapshot_disk_gib(Some(60 * GIB), None, None, None, None, Some(&rt)),
            60
        );

        // Pre-#7157 standard snapshot: size_bytes holds 65 GiB (60 + 5 GiB
        // hibernate headroom) -> resolves to billed 60 GiB.
        assert_eq!(
            effective_snapshot_disk_gib(
                Some(65 * GIB),
                Some("standard"),
                Some(60),
                Some(4096),
                Some(PUBLISHED_IMAGE),
                Some(&rt),
            ),
            60
        );

        // Pre-#7157 oci-pull standard snapshot: size_bytes holds 87 GiB
        // (60 + 5 hibernate + 22 oci-pull headroom) -> resolves to billed 60 GiB.
        assert_eq!(
            effective_snapshot_disk_gib(
                Some(87 * GIB),
                Some("standard"),
                Some(60),
                Some(4096),
                Some("ubuntu:24.04"),
                Some(&rt),
            ),
            60
        );

        // Commodity snapshot: PVC == disk_gb, so 65 GiB stays 65 GiB.
        assert_eq!(
            effective_snapshot_disk_gib(
                Some(65 * GIB),
                Some("commodity"),
                Some(60),
                Some(4096),
                Some(PUBLISHED_IMAGE),
                Some(&rt),
            ),
            65
        );

        // Non-aligned bytes still round up to whole GiB.
        assert_eq!(
            effective_snapshot_disk_gib(Some(140 * GIB + 1), None, None, None, None, Some(&rt)),
            141
        );
    }
}
