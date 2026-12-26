//! Shared persistent volume domain model, validation, plan quotas, and
//! environment attachment lifecycle helpers.

pub use codewire_metal_worker::types::VmVolumeAttachment;
pub use codewire_metal_worker::volumes::{EnsureVolumeRequest, WorkerVolumeInfo};
pub use codewire_vmm_guest_probe::volumes::{
    HostedVolumeMount, MAX_VOLUME_MOUNT_PATH_BYTES, MAX_VOLUME_MOUNTS, VOLUME_DISK_SERIALS,
    VolumeMountError, is_valid_volume_serial, validate_volume_mount_path, validate_volume_mounts,
};
use sqlx::PgPool;

/// Default provisioned volume size (GiB) when omitted on `CreateVolume`.
pub const DEFAULT_VOLUME_SIZE_GIB: i32 = 10;
/// Maximum single volume capacity (GiB).
pub const MAX_VOLUME_SIZE_GIB: i32 = 500;
/// Maximum volume name length (ASCII characters).
pub const MAX_VOLUME_NAME_CHARS: usize = 128;
/// Bytes per binary GiB.
pub const BYTES_PER_GIB: i64 = 1_073_741_824;

/// Per-organization persistent volume quotas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeOrgQuota {
    pub max_volumes: i64,
    pub max_total_gib: i64,
}

/// Returns the organization volume count and aggregate GiB caps for `plan_key`.
#[must_use]
pub fn volume_quota_for_plan(plan_key: Option<&str>) -> VolumeOrgQuota {
    match plan_key.map(str::trim) {
        Some("payg") => VolumeOrgQuota {
            max_volumes: 10,
            max_total_gib: 100,
        },
        Some("pro") => VolumeOrgQuota {
            max_volumes: 25,
            max_total_gib: 250,
        },
        Some("max") => VolumeOrgQuota {
            max_volumes: 50,
            max_total_gib: 500,
        },
        Some("ultra") => VolumeOrgQuota {
            max_volumes: 100,
            max_total_gib: 1_000,
        },
        _ => VolumeOrgQuota {
            max_volumes: 20,
            max_total_gib: 200,
        },
    }
}

/// Volume names are single visible CLI/API tokens (1..=128 ASCII chars).
#[must_use]
pub fn valid_volume_name(name: &str) -> bool {
    let mut chars = name.chars();
    let starts = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
    starts
        && name.len() <= MAX_VOLUME_NAME_CHARS
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Volume attachment loaded from PostgreSQL for VM provisioning on Metal V2.
#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub struct AttachedVolumeForCreate {
    pub volume_id: String,
    pub serial: String,
    pub mount_path: String,
    pub read_only: bool,
    pub size_gib: i32,
    pub home_node: Option<String>,
}

/// Loads all active (`attaching`/`attached`) volume attachments for an
/// environment, ordered deterministically by `serial`.
pub async fn load_active_volumes_for_environment(
    pool: &PgPool,
    environment_id: &str,
) -> Result<Vec<AttachedVolumeForCreate>, sqlx::Error> {
    sqlx::query_as(
        r#"SELECT va.volume_id,
                  va.serial,
                  va.mount_path,
                  va.read_only,
                  v.size_gib,
                  v.home_node
           FROM volume_attachments va
           JOIN volumes v ON v.id = va.volume_id
           WHERE va.environment_id = $1
             AND va.state IN ('attaching', 'attached')
             AND v.deleted_at IS NULL
           ORDER BY va.serial ASC"#,
    )
    .bind(environment_id)
    .fetch_all(pool)
    .await
}

/// Records the node where an environment's attached volumes were placed
/// (binding `volumes.home_node` on first attach) and marks attachments active.
pub async fn record_attached_volumes_node(
    pool: &PgPool,
    environment_id: &str,
    node_name: &str,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        r#"UPDATE volume_attachments
           SET node_name = $2,
               state = 'attached'
           WHERE environment_id = $1
             AND state IN ('attaching', 'attached')"#,
    )
    .bind(environment_id)
    .bind(node_name)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r#"UPDATE volumes
           SET home_node = COALESCE(home_node, $2),
               state = 'attached',
               last_attached_at = now(),
               updated_at = now()
           WHERE id IN (
               SELECT volume_id FROM volume_attachments
               WHERE environment_id = $1
                 AND state = 'attached'
           )
             AND deleted_at IS NULL"#,
    )
    .bind(environment_id)
    .bind(node_name)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Marks active volume attachments for `environment_id` as `detaching` before
/// tearing down the VM so concurrent callers observe retryable `volume_detaching`.
pub async fn mark_environment_volumes_detaching(
    pool: &PgPool,
    environment_id: &str,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        r#"UPDATE volume_attachments
           SET state = 'detaching'
           WHERE environment_id = $1
             AND state IN ('attaching', 'attached')"#,
    )
    .bind(environment_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r#"UPDATE volumes
           SET state = 'detaching',
               updated_at = now()
           WHERE id IN (
               SELECT volume_id FROM volume_attachments
               WHERE environment_id = $1
                 AND state = 'detaching'
           )
             AND deleted_at IS NULL
             AND state <> 'deleting'"#,
    )
    .bind(environment_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Releases all active or detaching volume leases held by `environment_id`
/// once the VM has stopped or been destroyed.
pub async fn release_environment_volumes(
    pool: &PgPool,
    environment_id: &str,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let released_ids: Vec<String> = sqlx::query_scalar(
        r#"UPDATE volume_attachments
           SET state = 'detached',
               detached_at = now()
           WHERE environment_id = $1
             AND state IN ('attaching', 'attached', 'detaching')
           RETURNING volume_id"#,
    )
    .bind(environment_id)
    .fetch_all(&mut *tx)
    .await?;
    if !released_ids.is_empty() {
        sqlx::query(
            r#"UPDATE volumes
               SET state = 'available',
                   updated_at = now()
               WHERE id = ANY($1)
                 AND deleted_at IS NULL
                 AND state <> 'deleting'"#,
        )
        .bind(&released_ids)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_volume_names_and_plan_quotas() {
        assert!(valid_volume_name("bench-vol-1"));
        assert!(valid_volume_name("my_data.v2"));
        assert!(!valid_volume_name(""));
        assert!(!valid_volume_name("-leading-dash"));
        assert!(!valid_volume_name("has space"));
        assert!(!valid_volume_name("../escape"));
        assert!(!valid_volume_name(&"a".repeat(129)));

        assert_eq!(volume_quota_for_plan(Some("payg")).max_volumes, 10);
        assert_eq!(volume_quota_for_plan(Some("ultra")).max_total_gib, 1_000);
        assert_eq!(volume_quota_for_plan(None).max_volumes, 20);
    }
}
