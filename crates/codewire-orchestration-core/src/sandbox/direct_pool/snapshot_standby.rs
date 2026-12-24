//! Zero-RAM copy-on-write standby `Bound` PVC staging for live hosted snapshots
//! (Option A, #7140).
//!
//! When a live `standard` snapshot reaches `'ready'` with a known
//! `storage_node`, stages up to `members` (default `2`) short-TTL
//! `cw-dpool-*-workspace` PVCs cloned from `cw-snap-<id>` with
//! `volume.kubernetes.io/selected-node: <storage_node>`. Each PVC is strictly
//! scoped to `(org_id, snapshot_id, pool_name, pool_revision)`, carries zero
//! guest memory or running Pod, and requires zero Pod/PVC admission policy
//! changes. Restores atomically lease a `'ready'` (`Bound`) or in-flight
//! `'warming'` standby PVC and attach it 1:1 to `<slot_name>`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::PersistentVolumeClaim;
use kube::api::{Api, DeleteParams, ListParams, PostParams, Preconditions};
use sqlx::PgPool;
use time::OffsetDateTime;

use super::snapshot_prebind::annotate_pvc_selected_node;
use super::snapshot_standby_store::{
    NewSnapshotStandbyPvc, SnapshotStandbyPvcRow, SnapshotStandbyPvcState,
    count_active_standby_pvcs_for_pool, delete_standby_pvc_row, insert_warming_standby_pvc,
    list_reconciler_standby_pvcs, mark_standby_pvc_draining,
    mark_standby_pvcs_draining_for_snapshot, promote_standby_pvc_ready, refresh_standby_pvcs_ttl,
    snapshot_is_ready,
};
use super::{cold_pool_name, generate_slot_name, render_direct_slot_objects};
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::sandbox::DIRECT_WARM_POOL_LABEL;
use crate::sandbox::template::{StandardStorageLayout, render_sandbox_template};
use crate::sandbox::warm_pool::{WorkspaceShape, pool_revision};
use crate::worker_config::SandboxWorkerCfg;

/// Optional configuration env var for standby snapshot PVCs.
/// Example: `"members=5,ttl_seconds=600,max_total=16"`. Set `members=0` to disable.
pub const SNAPSHOT_STANDBY_PVC_SPEC_ENV: &str = "CODEWIRE_SNAPSHOT_STANDBY_PVC_SPEC";

const DEFAULT_MEMBERS_PER_SNAPSHOT: usize = 5;
const MAX_MEMBERS_PER_SNAPSHOT: usize = 8;
const DEFAULT_TTL_SECONDS: i64 = 10 * 60;
const MIN_TTL_SECONDS: i64 = 60;
const MAX_TTL_SECONDS: i64 = 60 * 60;
const DEFAULT_MAX_TOTAL: usize = 16;
const MAX_TOTAL_CAP: usize = 64;
const WARMING_STUCK_AGE: Duration = Duration::from_secs(3 * 60);
const MAX_TEARDOWNS_PER_PASS: usize = 16;
/// Upper bound on coalesced re-check passes in a singleflight replenishment
/// loop so a continuous burst cannot starve a single background task.
const MAX_REPLENISH_PASSES: usize = 4;

type ReplenishKey = (String, String, String, String);

/// Per-`(namespace, snapshot_id, pool_name, pool_revision)` singleflight map
/// preventing concurrent burst leases from overshooting `members_per_snapshot`
/// or `max_total`, while keeping live-restore and cold-boot (`--profile`)
/// replenishment independent. Value is `true` when another caller requested a
/// follow-up check while a pass is in flight.
#[derive(Default)]
struct ReplenishCoalescer {
    in_flight: Mutex<HashMap<ReplenishKey, bool>>,
}

impl ReplenishCoalescer {
    fn try_acquire(&self, key: ReplenishKey) -> Option<ReplenishGuard<'_>> {
        let mut map = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(recheck) = map.get_mut(&key) {
            *recheck = true;
            return None;
        }
        map.insert(key.clone(), false);
        Some(ReplenishGuard {
            coalescer: self,
            key,
        })
    }

    fn take_recheck(&self, key: &ReplenishKey) -> bool {
        let mut map = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(recheck) = map.get_mut(key) {
            let pending = *recheck;
            *recheck = false;
            pending
        } else {
            false
        }
    }

    fn release(&self, key: &ReplenishKey) {
        let mut map = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.remove(key);
    }
}

struct ReplenishGuard<'a> {
    coalescer: &'a ReplenishCoalescer,
    key: ReplenishKey,
}

impl ReplenishGuard<'_> {
    fn take_recheck(&self) -> bool {
        self.coalescer.take_recheck(&self.key)
    }
}

impl Drop for ReplenishGuard<'_> {
    fn drop(&mut self) {
        self.coalescer.release(&self.key);
    }
}

fn replenish_coalescer() -> &'static ReplenishCoalescer {
    static COALESCER: OnceLock<ReplenishCoalescer> = OnceLock::new();
    COALESCER.get_or_init(ReplenishCoalescer::default)
}

/// Split `members_per_snapshot` between `(live_restore_target, cold_boot_target)`
/// when a snapshot has a live checkpoint. Credential-projected (`--profile` /
/// `--secrets`) snapshot creates intentionally cold-boot (`vm_restore_generation
/// = None`), producing a distinct `(pool_name, pool_revision)`. Reserving a
/// share of the per-snapshot budget for the cold-boot variant ensures the first
/// `--profile` create also hits a pre-Bound standby PVC.
pub(crate) fn standby_variant_budgets(
    members_per_snapshot: usize,
    has_live_checkpoint: bool,
) -> (usize, usize) {
    if !has_live_checkpoint {
        return (0, members_per_snapshot);
    }
    if members_per_snapshot < 2 {
        return (members_per_snapshot, 0);
    }
    let cold_target = (members_per_snapshot / 3).max(1);
    (members_per_snapshot - cold_target, cold_target)
}

/// Compute how many standby PVCs to create given current active counts,
/// per-variant target, and global cap (`max_total`).
pub(crate) fn standby_pvcs_needed_for_target(
    max_total: usize,
    target_for_pool: usize,
    total_active: i64,
    for_pool: i64,
) -> usize {
    let total_active = usize::try_from(total_active.max(0)).unwrap_or(usize::MAX);
    let for_pool = usize::try_from(for_pool.max(0)).unwrap_or(usize::MAX);
    let remaining_global = max_total.saturating_sub(total_active);
    target_for_pool
        .saturating_sub(for_pool)
        .min(remaining_global)
}

/// Parsed configuration for zero-RAM standby snapshot PVCs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotStandbyPvcConfig {
    pub members_per_snapshot: usize,
    pub ttl_seconds: i64,
    pub max_total: usize,
}

impl Default for SnapshotStandbyPvcConfig {
    fn default() -> Self {
        Self {
            members_per_snapshot: DEFAULT_MEMBERS_PER_SNAPSHOT,
            ttl_seconds: DEFAULT_TTL_SECONDS,
            max_total: DEFAULT_MAX_TOTAL,
        }
    }
}

/// Parse `CODEWIRE_SNAPSHOT_STANDBY_PVC_SPEC`. Returns `None` when explicitly
/// disabled (`members=0` or `max_total=0`).
pub fn parse_snapshot_standby_pvc_spec(raw: &str) -> Option<SnapshotStandbyPvcConfig> {
    let mut cfg = SnapshotStandbyPvcConfig::default();
    for token in raw.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let Some((key, val)) = token.split_once('=') else {
            tracing::warn!(token, "ignoring malformed snapshot standby PVC spec token");
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "members" => match val.parse::<usize>() {
                Ok(n) if n <= MAX_MEMBERS_PER_SNAPSHOT => cfg.members_per_snapshot = n,
                _ => tracing::warn!(val, "ignoring out-of-bounds snapshot standby members"),
            },
            "ttl_seconds" => match val.parse::<i64>() {
                Ok(n) if (MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&n) => cfg.ttl_seconds = n,
                _ => tracing::warn!(val, "ignoring out-of-bounds snapshot standby ttl_seconds"),
            },
            "max_total" => match val.parse::<usize>() {
                Ok(n) if n <= MAX_TOTAL_CAP => cfg.max_total = n,
                _ => tracing::warn!(val, "ignoring out-of-bounds snapshot standby max_total"),
            },
            _ => tracing::warn!(key, "ignoring unknown snapshot standby PVC spec key"),
        }
    }
    if cfg.members_per_snapshot == 0 || cfg.max_total == 0 {
        None
    } else {
        Some(cfg)
    }
}

/// Active standby snapshot PVC configuration from the process environment
/// (enabled by default when unset; set `members=0` to opt out).
pub fn configured_snapshot_standby_pvc_config() -> Option<SnapshotStandbyPvcConfig> {
    match std::env::var(SNAPSHOT_STANDBY_PVC_SPEC_ENV) {
        Ok(raw) if !raw.trim().is_empty() => parse_snapshot_standby_pvc_spec(&raw),
        _ => Some(SnapshotStandbyPvcConfig::default()),
    }
}

/// Inputs for staging CoW standby PVCs right after a live `standard` snapshot
/// reaches `'ready'`.
#[derive(Clone, Debug)]
pub struct StageSnapshotStandbyInput {
    pub namespace: String,
    pub org_id: String,
    pub snapshot_id: String,
    pub storage_node: String,
    pub shape: WorkspaceShape,
    pub image: String,
    pub systemd_workspace: bool,
    pub dedicated_cpu: bool,
    pub storage_layout: StandardStorageLayout,
    pub restore_size_gib: i64,
    pub vm_restore_generation: Option<u64>,
}

/// Pre-rendered inputs for replenishing standby CoW PVCs on lease or start of
/// an active `standard` snapshot.
#[derive(Clone, Debug)]
pub struct ReplenishSnapshotStandbyInput {
    pub namespace: String,
    pub org_id: String,
    pub snapshot_id: String,
    pub storage_node: String,
    pub pool_name: String,
    pub pool_revision: String,
    pub size_gib: i32,
    pub template: serde_json::Value,
}

/// Immediately stage up to `cfg.members_per_snapshot` standby CoW PVCs for a
/// newly-ready live `standard` snapshot, respecting `cfg.max_total`.
///
/// When `input.vm_restore_generation.is_some()`, splits the per-snapshot budget
/// between live-restore and cold-boot (`vm_restore_generation = None`) variants
/// so credential-projected (`--profile` / `--secrets`) snapshot creates also
/// lease a pre-Bound standby PVC instead of falling back to a fresh CSI clone.
pub async fn stage_standby_pvcs_for_snapshot(
    kube: &kube::Client,
    pool: &PgPool,
    worker_cfg: &SandboxWorkerCfg,
    input: &StageSnapshotStandbyInput,
) -> anyhow::Result<usize> {
    let Some(standby_cfg) = configured_snapshot_standby_pvc_config() else {
        return Ok(0);
    };
    if input.storage_node.trim().is_empty() || input.namespace.trim().is_empty() {
        return Ok(0);
    }

    let render_cfg = KubernetesRenderConfig::from(worker_cfg);
    let size_gib =
        i32::try_from(input.restore_size_gib.max(input.shape.disk_gib)).unwrap_or(i32::MAX);
    let (live_target, cold_target) = standby_variant_budgets(
        standby_cfg.members_per_snapshot,
        input.vm_restore_generation.is_some(),
    );

    let mut total_staged = 0usize;
    for (vm_gen, target) in [
        (input.vm_restore_generation, live_target),
        (None, cold_target),
    ] {
        if target == 0 {
            continue;
        }
        let opts = render_cfg.snapshot_standby_pvc_opts(
            &input.image,
            input.shape,
            &input.snapshot_id,
            input.restore_size_gib,
            vm_gen,
            input.systemd_workspace,
            input.dedicated_cpu,
            input.storage_layout,
        )?;
        let template = render_sandbox_template(&input.namespace, &opts);
        let revision = pool_revision(&template["spec"]);
        let pool_name = cold_pool_name(input.shape, &revision)?;
        let replenish = ReplenishSnapshotStandbyInput {
            namespace: input.namespace.clone(),
            org_id: input.org_id.clone(),
            snapshot_id: input.snapshot_id.clone(),
            storage_node: input.storage_node.clone(),
            pool_name,
            pool_revision: revision,
            size_gib,
            template,
        };
        total_staged +=
            stage_standby_pvcs_from_template(kube, pool, standby_cfg, target, &replenish).await?;
    }
    Ok(total_staged)
}

/// Asynchronously refresh TTL on active standby PVCs for `input.snapshot_id`
/// and replenish up to `cfg.members_per_snapshot` (bounded by `cfg.max_total`).
///
/// Coalesced per `(namespace, snapshot_id, pool_name, pool_revision)` so
/// concurrent burst leases never overshoot the configured per-variant or global
/// caps while keeping live-restore and `--profile` cold-boot variants
/// independent.
pub async fn replenish_standby_pvcs_for_snapshot(
    kube: &kube::Client,
    pool: &PgPool,
    input: &ReplenishSnapshotStandbyInput,
) -> anyhow::Result<usize> {
    let Some(standby_cfg) = configured_snapshot_standby_pvc_config() else {
        return Ok(0);
    };
    if input.storage_node.trim().is_empty() || input.namespace.trim().is_empty() {
        return Ok(0);
    }
    if !snapshot_is_ready(pool, &input.org_id, &input.snapshot_id).await? {
        return Ok(0);
    }

    if let Err(err) = refresh_standby_pvcs_ttl(
        pool,
        &input.namespace,
        &input.org_id,
        &input.snapshot_id,
        standby_cfg.ttl_seconds,
    )
    .await
    {
        tracing::warn!(
            snapshot_id = %input.snapshot_id,
            error = %format!("{err:#}"),
            "snapshot standby PVC: failed to refresh TTL on use"
        );
    }

    let key = (
        input.namespace.clone(),
        input.snapshot_id.clone(),
        input.pool_name.clone(),
        input.pool_revision.clone(),
    );
    let Some(guard) = replenish_coalescer().try_acquire(key) else {
        return Ok(0);
    };

    let mut total_staged = 0usize;
    for pass in 0..MAX_REPLENISH_PASSES {
        if pass > 0 && !snapshot_is_ready(pool, &input.org_id, &input.snapshot_id).await? {
            break;
        }
        total_staged += stage_standby_pvcs_from_template(
            kube,
            pool,
            standby_cfg,
            standby_cfg.members_per_snapshot,
            input,
        )
        .await?;
        if !guard.take_recheck() {
            break;
        }
    }
    Ok(total_staged)
}

async fn stage_standby_pvcs_from_template(
    kube: &kube::Client,
    pool: &PgPool,
    standby_cfg: SnapshotStandbyPvcConfig,
    target_for_pool: usize,
    input: &ReplenishSnapshotStandbyInput,
) -> anyhow::Result<usize> {
    let (total_active, for_pool) = count_active_standby_pvcs_for_pool(
        pool,
        &input.namespace,
        &input.snapshot_id,
        &input.pool_name,
        &input.pool_revision,
    )
    .await?;
    let needed = standby_pvcs_needed_for_target(
        standby_cfg.max_total,
        target_for_pool,
        total_active,
        for_pool,
    );
    if needed == 0 {
        return Ok(0);
    }

    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), &input.namespace);

    let mut futs = Vec::with_capacity(needed);
    for _ in 0..needed {
        let pvcs_api = pvcs_api.clone();
        let pool = pool.clone();
        let input = input.clone();
        futs.push(async move {
            let slot_name = generate_slot_name(&input.pool_name)?;
            let mut objects = render_direct_slot_objects(
                &input.namespace,
                &input.pool_name,
                &input.pool_revision,
                &slot_name,
                &input.template,
                None,
            )?;
            annotate_pvc_selected_node(&mut objects.pvc, &input.storage_node);
            let created = pvcs_api
                .create(&PostParams::default(), &objects.pvc)
                .await?;
            let pvc_uid = created
                .metadata
                .uid
                .filter(|u| !u.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "created snapshot standby PVC {} missing UID",
                        objects.pvc_name
                    )
                })?;
            if let Err(err) = insert_warming_standby_pvc(
                &pool,
                &NewSnapshotStandbyPvc {
                    pvc_uid: &pvc_uid,
                    namespace: &input.namespace,
                    org_id: &input.org_id,
                    snapshot_id: &input.snapshot_id,
                    pvc_name: &objects.pvc_name,
                    slot_name: &slot_name,
                    pool_name: &input.pool_name,
                    pool_revision: &input.pool_revision,
                    storage_node: &input.storage_node,
                    size_gib: input.size_gib,
                    ttl_seconds: standby_cfg.ttl_seconds,
                },
            )
            .await
            {
                let _ = delete_pvc_with_uid(&pvcs_api, &objects.pvc_name, &pvc_uid).await;
                return Err(err);
            }
            tracing::info!(
                snapshot_id = %input.snapshot_id,
                pvc = %objects.pvc_name,
                storage_node = %input.storage_node,
                "snapshot standby PVC: staged CoW clone"
            );
            Ok::<_, anyhow::Error>(())
        });
    }

    let mut staged = 0usize;
    for res in futures::future::join_all(futs).await {
        match res {
            Ok(()) => staged += 1,
            Err(err) => {
                tracing::warn!(
                    snapshot_id = %input.snapshot_id,
                    error = %format!("{err:#}"),
                    "snapshot standby PVC: failed to stage CoW clone"
                );
            }
        }
    }
    Ok(staged)
}

/// Immediately drain and delete any unleased standby PVCs for `snapshot_id`
/// before deleting its underlying CSI `VolumeSnapshot`.
pub async fn drain_and_delete_standby_pvcs_for_snapshot(
    kube: &kube::Client,
    pool: &PgPool,
    namespace: &str,
    snapshot_id: &str,
) -> anyhow::Result<usize> {
    let draining = mark_standby_pvcs_draining_for_snapshot(pool, namespace, snapshot_id).await?;
    if draining.is_empty() {
        return Ok(0);
    }
    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), namespace);
    let mut deleted = 0usize;
    for (pvc_name, pvc_uid) in draining {
        match delete_pvc_with_uid(&pvcs_api, &pvc_name, &pvc_uid).await {
            Ok(()) => {
                let _ = delete_standby_pvc_row(pool, &pvc_uid).await;
                deleted += 1;
            }
            Err(err) => {
                tracing::warn!(
                    snapshot_id,
                    pvc = %pvc_name,
                    error = %format!("{err:#}"),
                    "snapshot standby PVC: failed to delete during snapshot deletion; reconciler will retry"
                );
            }
        }
    }
    Ok(deleted)
}

/// Leader reconciliation pass for `public.snapshot_standby_pvcs`: promotes
/// `Bound` clones to `'ready'` and tears down expired, stuck, orphaned, or
/// draining standby PVCs.
pub async fn reconcile_snapshot_standby_pvcs(
    kube: &kube::Client,
    pool: &PgPool,
    namespace: &str,
    draining_cluster: bool,
) -> anyhow::Result<bool> {
    let rows = list_reconciler_standby_pvcs(pool, namespace).await?;
    if rows.is_empty() {
        return Ok(false);
    }
    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), namespace);
    let label_selector = ListParams::default().labels(DIRECT_WARM_POOL_LABEL);
    let live_pvcs: BTreeMap<String, PersistentVolumeClaim> = pvcs_api
        .list(&label_selector)
        .await?
        .items
        .into_iter()
        .filter_map(|p| Some((p.metadata.name.clone()?, p)))
        .collect();

    let now = OffsetDateTime::now_utc();
    let disabled = configured_snapshot_standby_pvc_config().is_none();
    let mut wrote = false;
    let mut to_teardown: Vec<&SnapshotStandbyPvcRow> = Vec::new();

    for row in &rows {
        let state = row.slot_state()?;
        let live = live_pvcs
            .get(&row.pvc_name)
            .filter(|p| p.metadata.uid.as_deref() == Some(row.pvc_uid.as_str()));
        match state {
            SnapshotStandbyPvcState::Draining | SnapshotStandbyPvcState::Leased => {
                // `list_reconciler_standby_pvcs` only returns `'leased'` rows
                // that are older than 60s and unreferenced by any backend row.
                to_teardown.push(row);
            }
            SnapshotStandbyPvcState::Warming => {
                let stuck = std::time::Duration::try_from(now - row.created_at)
                    .is_ok_and(|age| age > WARMING_STUCK_AGE);
                let should_drain = draining_cluster
                    || disabled
                    || !row.snapshot_ready
                    || row.expires_at <= now
                    || stuck
                    || live.is_none_or(|p| p.metadata.deletion_timestamp.is_some());
                if should_drain {
                    if mark_standby_pvc_draining(pool, &row.pvc_uid).await? {
                        wrote = true;
                        to_teardown.push(row);
                    }
                    continue;
                }
                if live.is_some_and(pvc_is_bound)
                    && promote_standby_pvc_ready(pool, &row.pvc_uid).await?
                {
                    wrote = true;
                    tracing::debug!(
                        snapshot_id = %row.snapshot_id,
                        pvc = %row.pvc_name,
                        "snapshot standby PVC: promoted Bound clone to ready"
                    );
                }
            }
            SnapshotStandbyPvcState::Ready => {
                let should_drain = draining_cluster
                    || disabled
                    || !row.snapshot_ready
                    || row.expires_at <= now
                    || live.is_none_or(|p| {
                        p.metadata.deletion_timestamp.is_some() || !pvc_is_bound(p)
                    });
                if should_drain && mark_standby_pvc_draining(pool, &row.pvc_uid).await? {
                    wrote = true;
                    to_teardown.push(row);
                }
            }
        }
    }

    for row in to_teardown.into_iter().take(MAX_TEARDOWNS_PER_PASS) {
        let still_present = live_pvcs
            .get(&row.pvc_name)
            .is_some_and(|p| p.metadata.uid.as_deref() == Some(row.pvc_uid.as_str()));
        if still_present {
            let deleting = live_pvcs
                .get(&row.pvc_name)
                .is_some_and(|p| p.metadata.deletion_timestamp.is_some());
            if !deleting {
                delete_pvc_with_uid(&pvcs_api, &row.pvc_name, &row.pvc_uid).await?;
                wrote = true;
            }
        } else {
            delete_standby_pvc_row(pool, &row.pvc_uid).await?;
            wrote = true;
        }
    }

    Ok(wrote)
}

fn pvc_is_bound(pvc: &PersistentVolumeClaim) -> bool {
    pvc.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Bound")
}

async fn delete_pvc_with_uid(
    pvcs_api: &Api<PersistentVolumeClaim>,
    name: &str,
    uid: &str,
) -> anyhow::Result<()> {
    let params = DeleteParams {
        preconditions: Some(Preconditions {
            uid: Some(uid.to_owned()),
            resource_version: None,
        }),
        ..Default::default()
    };
    match pvcs_api.delete(name, &params).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(err)) if err.code == 404 || err.code == 409 || err.code == 412 => {
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_snapshot_standby_pvc_spec_respects_bounds_and_opt_out() {
        assert!(parse_snapshot_standby_pvc_spec("members=0").is_none());
        assert!(parse_snapshot_standby_pvc_spec("max_total=0").is_none());
        let cfg =
            parse_snapshot_standby_pvc_spec("members=4,ttl_seconds=900,max_total=32").unwrap();
        assert_eq!(cfg.members_per_snapshot, 4);
        assert_eq!(cfg.ttl_seconds, 900);
        assert_eq!(cfg.max_total, 32);
    }

    #[test]
    fn standby_pvcs_needed_respects_per_snapshot_and_global_caps() {
        let cfg = SnapshotStandbyPvcConfig {
            members_per_snapshot: 5,
            ttl_seconds: 600,
            max_total: 16,
        };
        assert_eq!(
            standby_pvcs_needed_for_target(cfg.max_total, cfg.members_per_snapshot, 0, 0),
            5
        );
        assert_eq!(
            standby_pvcs_needed_for_target(cfg.max_total, cfg.members_per_snapshot, 4, 4),
            1
        );
        assert_eq!(
            standby_pvcs_needed_for_target(cfg.max_total, cfg.members_per_snapshot, 5, 5),
            0
        );
        // Global max_total caps replenishment even when snapshot has < members.
        assert_eq!(
            standby_pvcs_needed_for_target(cfg.max_total, cfg.members_per_snapshot, 14, 1),
            2
        );
        assert_eq!(
            standby_pvcs_needed_for_target(cfg.max_total, cfg.members_per_snapshot, 16, 0),
            0
        );
        assert_eq!(
            standby_pvcs_needed_for_target(cfg.max_total, cfg.members_per_snapshot, 20, 0),
            0
        );
    }

    #[test]
    fn standby_variant_budgets_reserves_cold_boot_share_for_live_snapshots() {
        assert_eq!(standby_variant_budgets(5, true), (4, 1));
        assert_eq!(standby_variant_budgets(6, true), (4, 2));
        assert_eq!(standby_variant_budgets(2, true), (1, 1));
        assert_eq!(standby_variant_budgets(1, true), (1, 0));
        assert_eq!(standby_variant_budgets(5, false), (0, 5));
    }

    #[test]
    fn replenish_coalescer_deduplicates_concurrent_keys_and_tracks_recheck() {
        let coalescer = ReplenishCoalescer::default();
        let key_live = (
            "sandboxes".to_owned(),
            "snap-a".to_owned(),
            "cw-pool-live".to_owned(),
            "rev-live".to_owned(),
        );
        let key_cold = (
            "sandboxes".to_owned(),
            "snap-a".to_owned(),
            "cw-pool-cold".to_owned(),
            "rev-cold".to_owned(),
        );

        let guard_live = coalescer
            .try_acquire(key_live.clone())
            .expect("first acquire succeeds");
        assert!(!guard_live.take_recheck());

        // Cold-boot (--profile) variant for the same snapshot can replenish concurrently.
        let guard_cold = coalescer
            .try_acquire(key_cold)
            .expect("independent variant acquires concurrently");
        drop(guard_cold);

        // Concurrent request for same variant coalesces into a single recheck.
        assert!(coalescer.try_acquire(key_live.clone()).is_none());
        assert!(coalescer.try_acquire(key_live.clone()).is_none());
        assert!(guard_live.take_recheck());
        assert!(!guard_live.take_recheck());

        drop(guard_live);
        assert!(
            coalescer.try_acquire(key_live).is_some(),
            "key must be released on drop"
        );
    }

    #[test]
    fn snapshot_standby_pvc_opts_matches_environment_pool_revision_bit_for_bit() {
        use crate::runtime::{Isolation, RenderingIdentity, RenderingIntent};
        use crate::sandbox::template::{RUNTIME_PROFILE_STANDARD, StandardRuntime};

        crate::egress::gateway_check::assume_verified();
        let canonical = crate::sandbox::canonical_workspace_runtime_image();
        let (_, digest) = canonical.rsplit_once('@').unwrap();
        let runtime = StandardRuntime::parse(
            "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            &format!(
                "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
                 3333333333333333333333333333333333333333333333333333333333333333 \
                 44444444444444444444444444444444 \
                 registry.example.invalid/codewire/workspace@{digest}"
            ),
        )
        .unwrap();
        let worker_cfg = SandboxWorkerCfg {
            runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
            standard_runtime: runtime,
            workspace_storage_class: "linstor-local".into(),
            standard_block_storage_class: "linstor-standard-block".into(),
            standard_storage_layout: StandardStorageLayout::Block,
            hosted_egress: crate::egress::own_mode::HostedEgress::on(
                crate::sandbox::template::HostedEgressTemplate {
                    stream_addr: "10.44.0.89:8089".into(),
                    binding_addr: "10.44.0.87:8087".into(),
                    fence_revision: "4".into(),
                    gateway: crate::sandbox::template::GatewayPeer {
                        namespace: "gateway-proxies".into(),
                        gateway_name: "public".into(),
                        gateway_namespace: "gateway".into(),
                        port: 10443,
                    },
                    derp_tls_port: 8443,
                    gateway_addr: "10.44.0.43:443".into(),
                    derp_addr: "derp.example.test=10.44.0.84:8443".into(),
                    cluster_dns_ip: "10.44.0.10".into(),
                    udp_relay_peers: Vec::new(),
                    oci_mirror_addr: None,
                },
            ),
            ..SandboxWorkerCfg::default()
        };
        let render_cfg = KubernetesRenderConfig::from(&worker_cfg);
        let shape = WorkspaceShape {
            cpu_millicores: 2000,
            memory_mib: 4096,
            disk_gib: 20,
        };
        let snap_id = "11111111-2222-3333-4444-555555555555";

        for (vm_gen, dedicated_cpu, snap_layout) in [
            (None, false, StandardStorageLayout::Filesystem),
            (Some(3), false, StandardStorageLayout::Filesystem),
            (Some(7), true, StandardStorageLayout::Filesystem),
            (None, false, StandardStorageLayout::Block),
            (Some(3), false, StandardStorageLayout::Block),
            (Some(7), true, StandardStorageLayout::Block),
        ] {
            let intent = RenderingIntent {
                image: canonical.to_owned(),
                template_base: "workspace".to_owned(),
                isolation: Isolation::Standard,
                dedicated_cpu,
                systemd_workspace: false,
                runtime_profile: RUNTIME_PROFILE_STANDARD.to_owned(),
                standard_storage_layout: snap_layout,
                systemd_opted_in: false,
                prewarm_browser: false,
                shape,
                identity: RenderingIdentity {
                    environment_id: "env-restore-1".to_owned(),
                    organization_id: "org-1".to_owned(),
                    operation_generation: 1,
                    projection_selection_sha256: None,
                    earlier_projection_selection_sha256: Vec::new(),
                    managed_credential_clients: Default::default(),
                    source_snapshot_id: Some(snap_id.to_owned()),
                    source_capture_kind: None,
                    vm_restore_generation: vm_gen,
                    confidential_storage_manifest_uri: String::new(),
                },
            };
            let mut env_opts = render_cfg.environment(&intent).unwrap();
            env_opts.workspace_source_snapshot_min_gib = Some(29);
            let env_tpl = render_sandbox_template("sandboxes", &env_opts);
            let env_rev = pool_revision(&env_tpl["spec"]);
            let env_pool = cold_pool_name(shape, &env_rev).unwrap();

            let standby_opts = render_cfg
                .snapshot_standby_pvc_opts(
                    canonical,
                    shape,
                    snap_id,
                    29,
                    vm_gen,
                    false,
                    dedicated_cpu,
                    snap_layout,
                )
                .unwrap();
            let standby_tpl = render_sandbox_template("sandboxes", &standby_opts);
            let standby_rev = pool_revision(&standby_tpl["spec"]);
            let standby_pool = cold_pool_name(shape, &standby_rev).unwrap();

            assert_eq!(
                standby_rev, env_rev,
                "standby pool_revision must equal restore environment pool_revision (vm_gen={vm_gen:?}, dedicated_cpu={dedicated_cpu}, layout={snap_layout:?})"
            );
            assert_eq!(standby_pool, env_pool);
            let expected_sc = match snap_layout {
                StandardStorageLayout::Block => "linstor-standard-block",
                StandardStorageLayout::Filesystem => "linstor-local",
            };
            assert_eq!(standby_opts.workspace_storage_class, expected_sc);
            assert_eq!(standby_opts.standard_storage_layout, snap_layout);
        }
    }
}
