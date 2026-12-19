//! Pre-provisioned blank PVC pool rendering and reconciliation (#7414).
//!
//! Opt-in via `CODEWIRE_BLANK_PVC_POOL_SPEC` (comma-separated `<size_gib>:<count>`,
//! e.g. `"151:4,129:2"`). Maintains already-`Bound` empty PVCs
//! (`cw-bpool-<size_gib>gi-<8hex>-workspace`) distributed evenly across healthy
//! runtime nodes via `volume.kubernetes.io/selected-node` so direct cold creates
//! (such as `oci-pull` custom images) skip 8–16s of on-demand CSI provisioning.
//!
//! Strict tenant isolation: a blank PVC is never mounted while in the pool,
//! moves one-way (`provisioning -> ready -> claimed`), and is destroyed with
//! its single claiming environment — never returned to the pool.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Node, PersistentVolumeClaim, Toleration};
use k8s_openapi::api::node::v1::RuntimeClass;
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, DeleteParams, ListParams, PostParams, Preconditions};
use prometheus::{IntGaugeVec, Opts, register_int_gauge_vec};
use serde_json::json;
use sqlx::PgPool;

use super::blank_pvc_store::{
    BlankPvcSlotRow, BlankPvcState, NewBlankPvcSlot, delete_blank_pvc_row, insert_provisioning_pvc,
    list_backend_pvc_uids, list_blank_pvc_slots, mark_blank_pvc_draining, promote_blank_pvc_ready,
};
use super::{MANAGED_BY_CODEWIRE, MANAGED_BY_LABEL};
use crate::runtime::kubernetes::warm_pools::node_unfit;
use crate::sandbox::LABEL_TYPE;
use crate::sandbox::template::{
    KVM_DEVICE_RESOURCE, RUNTIME_CLASS_STANDARD, RUNTIME_PROFILE_STANDARD, StandardStorageLayout,
};
use crate::worker_config::SandboxWorkerCfg;

/// Opt-in comma-separated `<size_gib>:<count>` target list (empty/unset disables pooling).
pub const BLANK_PVC_POOL_SPEC_ENV: &str = "CODEWIRE_BLANK_PVC_POOL_SPEC";

/// Blank PVC name prefix pinned by `codewire-orchestration-direct-warm-pool-pvc` VAP.
pub const BLANK_PVC_PREFIX: &str = "cw-bpool-";

/// `codewire.sh/type` label value for pre-provisioned blank pool PVCs.
pub const BLANK_PVC_TYPE: &str = "blank-pvc-pool";

/// Label recording the integer GiB size pinned in the blank PVC name and spec.
pub const BLANK_PVC_SIZE_LABEL: &str = "codewire.sh/blank-pvc-size-gib";

/// Standard Kubernetes annotation triggering immediate CSI binding on
/// `WaitForFirstConsumer` StorageClasses for the selected runtime node.
pub const SELECTED_NODE_ANNOTATION: &str = "volume.kubernetes.io/selected-node";

const MAX_BLANK_PVC_CREATES_PER_PASS: usize = 8;
const CSI_BUSY_MAX_BLANK_PVC_CREATES_PER_PASS: usize = 2;
const MAX_CONCURRENT_PROVISIONING: usize = 12;
const MAX_TARGET_PER_SIZE: usize = 64;
const MAX_SIZE_GIB: i32 = 4096;
/// Exceeds two 3-minute CSI CreateVolume attempts so burst storage retries
/// finish instead of triggering a blank-PVC create/delete thrash loop.
const PROVISIONING_STUCK_AGE: Duration = Duration::from_secs(8 * 60);
const ORPHAN_GRACE: Duration = Duration::from_secs(60);

static BLANK_PVC_POOL_SLOTS: OnceLock<IntGaugeVec> = OnceLock::new();

fn blank_pvc_pool_slots_metric() -> &'static IntGaugeVec {
    BLANK_PVC_POOL_SLOTS.get_or_init(|| {
        register_int_gauge_vec!(
            Opts::new(
                "codewire_blank_pvc_pool_slots",
                "Pre-provisioned blank workspace PVC pool slots by integer GiB size and state (target, ready, provisioning)."
            ),
            &["size_gib", "state"]
        )
        .expect("blank pvc pool slots metric registration must be unique")
    })
}

/// Parse `CODEWIRE_BLANK_PVC_POOL_SPEC` (e.g. `"151:4,129:2"`) into a map of
/// `size_gib -> target_count`. Invalid entries are skipped with a warning.
pub fn parse_blank_pvc_pool_spec(raw: &str) -> BTreeMap<i32, usize> {
    let mut targets = BTreeMap::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((size_raw, count_raw)) = trimmed.split_once(':') else {
            tracing::warn!(entry = trimmed, "ignoring malformed blank PVC pool entry");
            continue;
        };
        let Ok(size_gib) = size_raw.trim().parse::<i32>() else {
            tracing::warn!(entry = trimmed, "ignoring invalid blank PVC pool size_gib");
            continue;
        };
        let Ok(count) = count_raw.trim().parse::<usize>() else {
            tracing::warn!(entry = trimmed, "ignoring invalid blank PVC pool count");
            continue;
        };
        if !(1..=MAX_SIZE_GIB).contains(&size_gib) || count > MAX_TARGET_PER_SIZE {
            tracing::warn!(
                entry = trimmed,
                size_gib,
                count,
                "ignoring out-of-bounds blank PVC pool entry"
            );
            continue;
        }
        if count > 0 {
            targets.insert(size_gib, count);
        }
    }
    targets
}

/// Active blank PVC pool targets from the process environment.
pub fn configured_blank_pvc_targets() -> BTreeMap<i32, usize> {
    std::env::var(BLANK_PVC_POOL_SPEC_ENV)
        .ok()
        .map(|raw| parse_blank_pvc_pool_spec(&raw))
        .unwrap_or_default()
}

/// Generate a fresh blank PVC name `cw-bpool-<size_gib>gi-<8hex>-workspace`.
pub fn generate_blank_pvc_name(size_gib: i32) -> anyhow::Result<String> {
    anyhow::ensure!(
        (1..=MAX_SIZE_GIB).contains(&size_gib),
        "blank PVC size_gib {size_gib} out of bounds"
    );
    let hex = &uuid::Uuid::new_v4().simple().to_string()[..8];
    Ok(format!("{BLANK_PVC_PREFIX}{size_gib}gi-{hex}-workspace"))
}

/// Whether `name` matches `^cw-bpool-[1-9][0-9]{0,9}gi-[0-9a-f]{8}-workspace$`.
pub fn is_blank_pvc_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(BLANK_PVC_PREFIX) else {
        return false;
    };
    let Some(rest) = rest.strip_suffix("-workspace") else {
        return false;
    };
    let Some((size_part, suffix)) = rest.split_once("gi-") else {
        return false;
    };
    let valid_size = !size_part.is_empty()
        && size_part.len() <= 10
        && !size_part.starts_with('0')
        && size_part.bytes().all(|b| b.is_ascii_digit());
    let valid_suffix = suffix.len() == 8
        && suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    valid_size && valid_suffix
}

/// Extract `(storage_class, size_gib)` from a fresh (no `dataSource`) rendered
/// non-confidential direct workspace PVC (`Filesystem`/`ReadWriteOnce` or
/// `Block`/`ReadWriteMany`) so direct cold-create can attempt a blank-pool
/// lease.
pub fn blank_pvc_lease_key(pvc: &PersistentVolumeClaim) -> Option<(String, i32)> {
    if pvc
        .metadata
        .labels
        .as_ref()
        .is_some_and(|labels| labels.contains_key(super::ISOLATION_TIER_LABEL))
    {
        return None;
    }
    let spec = pvc.spec.as_ref()?;
    if spec.data_source.is_some() || spec.data_source_ref.is_some() {
        return None;
    }
    let expected_access_mode = match spec.volume_mode.as_deref() {
        None | Some("Filesystem") => "ReadWriteOnce",
        Some("Block") => "ReadWriteMany",
        _ => return None,
    };
    if spec.access_modes.as_deref() != Some(&[expected_access_mode.to_owned()]) {
        return None;
    }
    let storage_class = spec
        .storage_class_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let storage_qty = spec.resources.as_ref()?.requests.as_ref()?.get("storage")?;
    let gib_str = storage_qty.0.strip_suffix("Gi")?;
    let size_gib = gib_str.parse::<i32>().ok()?;
    if size_gib <= 0 {
        return None;
    }
    Some((storage_class, size_gib))
}

/// Render a pre-provisioned `Filesystem` blank workspace PVC matching
/// `codewire-orchestration-direct-warm-pool-pvc` VAP.
pub fn render_blank_pvc(
    namespace: &str,
    storage_class: &str,
    size_gib: i32,
    node_name: &str,
    pvc_name: &str,
) -> anyhow::Result<PersistentVolumeClaim> {
    render_blank_pvc_for_layout(
        namespace,
        storage_class,
        size_gib,
        node_name,
        pvc_name,
        StandardStorageLayout::Filesystem,
    )
}

/// Render a layout-aware pre-provisioned blank workspace PVC (`Filesystem` +
/// `ReadWriteOnce`, or `Block` + `ReadWriteMany`) matching
/// `codewire-orchestration-direct-warm-pool-pvc` VAP.
pub fn render_blank_pvc_for_layout(
    namespace: &str,
    storage_class: &str,
    size_gib: i32,
    node_name: &str,
    pvc_name: &str,
    layout: StandardStorageLayout,
) -> anyhow::Result<PersistentVolumeClaim> {
    anyhow::ensure!(
        is_blank_pvc_name(pvc_name),
        "invalid blank PVC name {pvc_name:?}"
    );
    anyhow::ensure!(
        !storage_class.trim().is_empty(),
        "blank PVC requires a non-empty storageClassName"
    );
    anyhow::ensure!(
        !node_name.trim().is_empty(),
        "blank PVC requires a non-empty selected node name"
    );
    let block_layout = layout == StandardStorageLayout::Block;
    let mut pvc_spec = json!({
        "accessModes": [if block_layout { "ReadWriteMany" } else { "ReadWriteOnce" }],
        "storageClassName": storage_class,
        "resources": {
            "requests": {
                "storage": format!("{size_gib}Gi"),
            },
        },
    });
    if block_layout {
        pvc_spec["volumeMode"] = json!("Block");
    }
    let pvc_json = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": pvc_name,
            "namespace": namespace,
            "labels": {
                MANAGED_BY_LABEL: MANAGED_BY_CODEWIRE,
                LABEL_TYPE: BLANK_PVC_TYPE,
                BLANK_PVC_SIZE_LABEL: size_gib.to_string(),
            },
            "annotations": {
                SELECTED_NODE_ANNOTATION: node_name,
            },
        },
        "spec": pvc_spec,
    });
    serde_json::from_value(pvc_json)
        .map_err(|err| anyhow::anyhow!("deserialize blank pool PVC {pvc_name}: {err}"))
}

pub(crate) fn pvc_matches_layout(
    pvc: &PersistentVolumeClaim,
    layout: StandardStorageLayout,
) -> bool {
    let Some(spec) = pvc.spec.as_ref() else {
        return false;
    };
    match layout {
        StandardStorageLayout::Filesystem => {
            spec.volume_mode
                .as_deref()
                .is_none_or(|m| m == "Filesystem")
                && spec.access_modes.as_deref() == Some(&["ReadWriteOnce".to_owned()])
        }
        StandardStorageLayout::Block => {
            spec.volume_mode.as_deref() == Some("Block")
                && spec.access_modes.as_deref() == Some(&["ReadWriteMany".to_owned()])
        }
    }
}

/// Whether a `'claimed'` blank PVC slot row is an orphan eligible for teardown:
/// past [`ORPHAN_GRACE`] and either never recorded on
/// `sandbox_environment_backend` (e.g. crash or failed `ensure_access` after
/// lease) or owned by an environment in a terminal (`destroyed` / `error`)
/// state. Does not require `claimed_environment_id.is_none()` because
/// environments are soft-deleted.
pub(crate) fn should_sweep_claimed_blank_pvc(
    row: &BlankPvcSlotRow,
    backend_uid_set: &BTreeSet<String>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    let updated_age = now
        .signed_duration_since(row.updated_at)
        .to_std()
        .unwrap_or_default();
    if updated_age < ORPHAN_GRACE {
        return false;
    }
    !backend_uid_set.contains(&row.pvc_uid) || row.claimed_environment_terminal
}

/// Reconcile pre-provisioned blank PVCs for `namespace` on the leader tick.
/// Returns `true` when any blank PVC was created, promoted, or torn down.
pub async fn reconcile_blank_pvc_pool(
    client: &kube::Client,
    pool: &PgPool,
    cfg: &SandboxWorkerCfg,
    namespace: &str,
    nodes_by_name: &BTreeMap<String, Node>,
    draining: bool,
    csi_busy: bool,
) -> anyhow::Result<bool> {
    let targets = if draining {
        BTreeMap::new()
    } else {
        configured_blank_pvc_targets()
    };
    let existing_rows = list_blank_pvc_slots(pool, namespace).await?;
    if targets.is_empty() && existing_rows.is_empty() {
        return Ok(false);
    }
    let mut wrote = false;

    let layout = cfg.standard_storage_layout;
    let storage_class = cfg.effective_standard_storage_class();
    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), namespace);
    let rc_api: Api<RuntimeClass> = Api::all(client.clone());
    let label_selector = ListParams::default().labels(&format!("{LABEL_TYPE}={BLANK_PVC_TYPE}"));
    let (live_list, backend_uids, standard_rc) = tokio::try_join!(
        async {
            pvcs_api
                .list(&label_selector)
                .await
                .map_err(anyhow::Error::from)
        },
        list_backend_pvc_uids(pool, namespace),
        async {
            rc_api
                .get_opt(RUNTIME_CLASS_STANDARD)
                .await
                .map_err(anyhow::Error::from)
        },
    )?;
    let scheduling = standard_rc.and_then(|rc| rc.scheduling);
    let tolerations: Vec<Toleration> = scheduling
        .as_ref()
        .and_then(|s| s.tolerations.clone())
        .unwrap_or_default();
    let node_selector: BTreeMap<String, String> =
        scheduling.and_then(|s| s.node_selector).unwrap_or_default();
    let require_kvm =
        cfg.runtime_profile == RUNTIME_PROFILE_STANDARD || cfg.standard_runtime.is_some();
    let live_by_uid: BTreeMap<String, &PersistentVolumeClaim> = live_list
        .items
        .iter()
        .filter_map(|pvc| pvc.metadata.uid.as_deref().map(|uid| (uid.to_owned(), pvc)))
        .collect();
    let backend_uid_set: BTreeSet<String> = backend_uids.into_iter().collect();

    let fit_nodes: Vec<String> = nodes_by_name
        .iter()
        .filter(|(_, node)| {
            node_eligible_for_blank_pvc(node, &tolerations, &node_selector, require_kvm)
        })
        .map(|(name, _)| name.clone())
        .collect();
    let fit_node_set: BTreeSet<&str> = fit_nodes.iter().map(String::as_str).collect();

    let now = chrono::Utc::now();
    let mut kept_per_size: BTreeMap<i32, usize> = BTreeMap::new();
    let mut ready_per_size: BTreeMap<i32, usize> = BTreeMap::new();
    let mut provisioning_per_size: BTreeMap<i32, usize> = BTreeMap::new();
    let mut active_per_node: BTreeMap<String, usize> = BTreeMap::new();
    let mut concurrent_provisioning = 0usize;
    let mut recorded_uids: BTreeSet<String> = BTreeSet::new();

    for row in &existing_rows {
        recorded_uids.insert(row.pvc_uid.clone());
        let state = row.slot_state()?;
        let live = live_by_uid.get(&row.pvc_uid).copied();
        let age = now
            .signed_duration_since(row.created_at)
            .to_std()
            .unwrap_or_default();

        match state {
            BlankPvcState::Provisioning => {
                let unfit = !fit_node_set.contains(row.node_name.as_str())
                    || row.storage_class != storage_class
                    || !targets.contains_key(&row.size_gib);
                let Some(pvc) = live else {
                    delete_blank_pvc_row(pool, &row.pvc_uid).await?;
                    continue;
                };
                if pvc.metadata.deletion_timestamp.is_some()
                    || unfit
                    || !pvc_matches_layout(pvc, layout)
                    || age >= PROVISIONING_STUCK_AGE
                {
                    if drain_and_delete_row(pool, &pvcs_api, row, Some(pvc)).await {
                        wrote = true;
                    }
                    continue;
                }
                if pvc_is_bound(pvc) {
                    if promote_blank_pvc_ready(pool, &row.pvc_uid).await? {
                        wrote = true;
                        tracing::info!(
                            pvc = %row.pvc_name,
                            size_gib = row.size_gib,
                            node = %row.node_name,
                            "blank pvc pool: promoted Bound PVC to ready"
                        );
                    }
                    *kept_per_size.entry(row.size_gib).or_default() += 1;
                    *ready_per_size.entry(row.size_gib).or_default() += 1;
                    *active_per_node.entry(row.node_name.clone()).or_default() += 1;
                } else {
                    concurrent_provisioning += 1;
                    *kept_per_size.entry(row.size_gib).or_default() += 1;
                    *provisioning_per_size.entry(row.size_gib).or_default() += 1;
                    *active_per_node.entry(row.node_name.clone()).or_default() += 1;
                }
            }
            BlankPvcState::Ready => {
                let Some(pvc) = live else {
                    delete_blank_pvc_row(pool, &row.pvc_uid).await?;
                    continue;
                };
                let target = targets.get(&row.size_gib).copied().unwrap_or(0);
                let already_kept = kept_per_size.get(&row.size_gib).copied().unwrap_or(0);
                let unfit = !fit_node_set.contains(row.node_name.as_str())
                    || row.storage_class != storage_class
                    || !pvc_matches_layout(pvc, layout)
                    || !pvc_is_bound(pvc)
                    || pvc.metadata.deletion_timestamp.is_some();
                if unfit || already_kept >= target {
                    if drain_and_delete_row(pool, &pvcs_api, row, Some(pvc)).await {
                        wrote = true;
                    }
                    continue;
                }
                *kept_per_size.entry(row.size_gib).or_default() += 1;
                *ready_per_size.entry(row.size_gib).or_default() += 1;
                *active_per_node.entry(row.node_name.clone()).or_default() += 1;
            }
            BlankPvcState::Draining => {
                if let Some(pvc) = live {
                    if pvc.metadata.deletion_timestamp.is_none() {
                        // Best-effort teardown; next reconcile pass retries if still present.
                        let _ = delete_pvc_with_uid(&pvcs_api, &row.pvc_name, &row.pvc_uid).await;
                        wrote = true;
                    }
                } else {
                    delete_blank_pvc_row(pool, &row.pvc_uid).await?;
                    wrote = true;
                }
            }
            BlankPvcState::Claimed => {
                if should_sweep_claimed_blank_pvc(row, &backend_uid_set, now) {
                    if let Some(pvc) = live {
                        if pvc.metadata.deletion_timestamp.is_none() {
                            // Best-effort orphan teardown; next reconcile pass retries if still present.
                            let _ =
                                delete_pvc_with_uid(&pvcs_api, &row.pvc_name, &row.pvc_uid).await;
                            wrote = true;
                        }
                    } else {
                        delete_blank_pvc_row(pool, &row.pvc_uid).await?;
                        wrote = true;
                    }
                }
            }
        }
    }

    // Sweep unrecorded orphaned cw-bpool-* PVCs older than ORPHAN_GRACE.
    let now_ts = Timestamp::now();
    for pvc in &live_list.items {
        let Some(uid) = pvc.metadata.uid.as_deref() else {
            continue;
        };
        let Some(name) = pvc.metadata.name.as_deref() else {
            continue;
        };
        if recorded_uids.contains(uid)
            || backend_uid_set.contains(uid)
            || pvc.metadata.deletion_timestamp.is_some()
        {
            continue;
        }
        let old_enough = pvc
            .metadata
            .creation_timestamp
            .as_ref()
            .and_then(|ts| now_ts.duration_since(ts.0).try_into().ok())
            .is_some_and(|age: Duration| age >= ORPHAN_GRACE);
        if old_enough {
            tracing::info!(pvc = name, uid, "blank pvc pool: deleting orphaned PVC");
            // Best-effort orphan sweep; next reconcile pass retries if still present.
            let _ = delete_pvc_with_uid(&pvcs_api, name, uid).await;
            wrote = true;
        }
    }

    if targets.is_empty() || storage_class.is_empty() || fit_nodes.is_empty() {
        return Ok(wrote);
    }

    let create_budget = blank_pvc_create_budget(concurrent_provisioning, csi_busy);
    let planned_sizes = plan_fair_blank_pvc_sizes(&targets, &kept_per_size, create_budget);
    for size_gib in planned_sizes {
        let node_name = pick_least_loaded_node(&fit_nodes, &active_per_node);
        let pvc_name = generate_blank_pvc_name(size_gib)?;
        let pvc_obj = render_blank_pvc_for_layout(
            namespace,
            storage_class,
            size_gib,
            &node_name,
            &pvc_name,
            layout,
        )?;
        match pvcs_api.create(&PostParams::default(), &pvc_obj).await {
            Ok(created_pvc) => {
                let Some(pvc_uid) = created_pvc.metadata.uid.filter(|u| !u.is_empty()) else {
                    tracing::warn!(pvc = %pvc_name, "created blank PVC missing UID");
                    break;
                };
                if let Err(err) = insert_provisioning_pvc(
                    pool,
                    &NewBlankPvcSlot {
                        pvc_uid: &pvc_uid,
                        namespace,
                        pvc_name: &pvc_name,
                        storage_class,
                        size_gib,
                        node_name: &node_name,
                    },
                )
                .await
                {
                    tracing::warn!(
                        pvc = %pvc_name,
                        error = %err,
                        "blank pvc pool: failed to record provisioning slot; deleting PVC"
                    );
                    // Best-effort rollback of unrecorded PVC; orphan sweep cleans up if delete fails.
                    let _ = delete_pvc_with_uid(&pvcs_api, &pvc_name, &pvc_uid).await;
                    break;
                }
                tracing::info!(
                    pvc = %pvc_name,
                    size_gib,
                    node = %node_name,
                    "blank pvc pool: created pre-provisioned PVC"
                );
                wrote = true;
                *provisioning_per_size.entry(size_gib).or_default() += 1;
                *active_per_node.entry(node_name).or_default() += 1;
            }
            Err(err) => {
                tracing::warn!(
                    pvc = %pvc_name,
                    size_gib,
                    node = %node_name,
                    error = %err,
                    "blank pvc pool: failed to create PVC"
                );
                break;
            }
        }
    }

    let gauge = blank_pvc_pool_slots_metric();
    let all_sizes: BTreeSet<i32> = targets
        .keys()
        .chain(ready_per_size.keys())
        .chain(provisioning_per_size.keys())
        .copied()
        .collect();
    for size_gib in all_sizes {
        let size_label = size_gib.to_string();
        let target = i64::try_from(targets.get(&size_gib).copied().unwrap_or(0)).unwrap_or(0);
        let ready = i64::try_from(ready_per_size.get(&size_gib).copied().unwrap_or(0)).unwrap_or(0);
        let provisioning =
            i64::try_from(provisioning_per_size.get(&size_gib).copied().unwrap_or(0)).unwrap_or(0);
        gauge
            .with_label_values(&[&size_label, "target"])
            .set(target);
        gauge.with_label_values(&[&size_label, "ready"]).set(ready);
        gauge
            .with_label_values(&[&size_label, "provisioning"])
            .set(provisioning);
    }

    Ok(wrote)
}

/// Compute the number of blank PVCs to create in this pass, throttling down
/// when the direct warm pool or CSI delete queue is actively busy.
fn blank_pvc_create_budget(concurrent_provisioning: usize, csi_busy: bool) -> usize {
    let per_pass = if csi_busy {
        CSI_BUSY_MAX_BLANK_PVC_CREATES_PER_PASS
    } else {
        MAX_BLANK_PVC_CREATES_PER_PASS
    };
    MAX_CONCURRENT_PROVISIONING
        .saturating_sub(concurrent_provisioning)
        .min(per_pass)
}

/// Distribute `budget` blank PVC creates fairly across configured sizes:
/// empty sizes first, then lowest fill ratio (`planned / target`), then
/// smallest target, then smallest `size_gib` for determinism.
fn plan_fair_blank_pvc_sizes(
    targets: &BTreeMap<i32, usize>,
    kept_per_size: &BTreeMap<i32, usize>,
    budget: usize,
) -> Vec<i32> {
    if budget == 0 || targets.is_empty() {
        return Vec::new();
    }
    let entries: Vec<(i32, usize)> = targets.iter().map(|(&s, &t)| (s, t)).collect();
    let mut planned: Vec<usize> = entries
        .iter()
        .map(|(size_gib, _)| kept_per_size.get(size_gib).copied().unwrap_or(0))
        .collect();
    let mut queue = Vec::with_capacity(budget);
    for _ in 0..budget {
        let best = entries
            .iter()
            .enumerate()
            .filter(|&(idx, &(_, target))| planned[idx] < target)
            .min_by(|&(ia, &(sa, ta)), &(ib, &(sb, tb))| {
                let pa = planned[ia];
                let pb = planned[ib];
                (pa > 0)
                    .cmp(&(pb > 0))
                    .then_with(|| {
                        (pa as u128)
                            .saturating_mul(tb as u128)
                            .cmp(&(pb as u128).saturating_mul(ta as u128))
                    })
                    .then_with(|| ta.cmp(&tb))
                    .then_with(|| sa.cmp(&sb))
            })
            .map(|(idx, _)| idx);
        let Some(idx) = best else {
            break;
        };
        planned[idx] += 1;
        queue.push(entries[idx].0);
    }
    queue
}

pub(crate) fn node_eligible_for_blank_pvc(
    node: &Node,
    tolerations: &[Toleration],
    node_selector: &BTreeMap<String, String>,
    require_kvm: bool,
) -> bool {
    if node_unfit(Some(node), tolerations) {
        return false;
    }
    if !node_selector.is_empty() {
        let labels = node.metadata.labels.as_ref();
        if !node_selector
            .iter()
            .all(|(k, v)| labels.and_then(|m| m.get(k)) == Some(v))
        {
            return false;
        }
    }
    if require_kvm {
        let kvm = node
            .status
            .as_ref()
            .and_then(|s| s.allocatable.as_ref())
            .and_then(|a| a.get(KVM_DEVICE_RESOURCE))
            .and_then(|q| q.0.trim().parse::<u64>().ok())
            .unwrap_or(0);
        if kvm == 0 {
            return false;
        }
    }
    true
}

fn pvc_is_bound(pvc: &PersistentVolumeClaim) -> bool {
    pvc.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Bound")
}

fn pick_least_loaded_node(
    fit_nodes: &[String],
    active_per_node: &BTreeMap<String, usize>,
) -> String {
    fit_nodes
        .iter()
        .min_by_key(|name| (active_per_node.get(*name).copied().unwrap_or(0), *name))
        .cloned()
        .expect("fit_nodes checked non-empty before pick_least_loaded_node")
}

async fn drain_if_transitioned<F, Fut>(
    pvc_name: &str,
    mark_draining: Result<bool, anyhow::Error>,
    teardown: F,
) -> bool
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    match mark_draining {
        Ok(true) => {
            teardown().await;
            true
        }
        Ok(false) => {
            // A concurrent `lease_ready_blank_pvc` transitioned the slot out of
            // `provisioning`/`ready` (e.g. `ready -> claimed`); never touch its PVC.
            tracing::debug!(
                pvc = pvc_name,
                "blank pvc pool: skipping teardown after concurrent state transition"
            );
            false
        }
        Err(err) => {
            tracing::warn!(pvc = pvc_name, error = %err, "blank pvc pool: mark draining failed");
            false
        }
    }
}

async fn drain_and_delete_row(
    pool: &PgPool,
    pvcs_api: &Api<PersistentVolumeClaim>,
    row: &BlankPvcSlotRow,
    live: Option<&PersistentVolumeClaim>,
) -> bool {
    let marked = mark_blank_pvc_draining(pool, &row.pvc_uid).await;
    drain_if_transitioned(&row.pvc_name, marked, || async {
        if let Some(pvc) = live {
            if pvc.metadata.deletion_timestamp.is_none() {
                // Best-effort teardown; Draining arm retries on next reconcile pass if still present.
                let _ = delete_pvc_with_uid(pvcs_api, &row.pvc_name, &row.pvc_uid).await;
            }
        } else {
            // Best-effort DB cleanup; next reconcile pass deletes the row once PVC is absent.
            let _ = delete_blank_pvc_row(pool, &row.pvc_uid).await;
        }
    })
    .await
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
        ..DeleteParams::default()
    };
    match pvcs_api.delete(name, &params).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(status)) if status.code == 404 || status.code == 409 => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_blank_pvc_pool_spec_accepts_valid_entries_and_ignores_invalid() {
        let parsed = parse_blank_pvc_pool_spec("151:4, 129:2, 0:3, bad, 122:0, 5000:1, 23:1");
        assert_eq!(parsed, BTreeMap::from([(23, 1), (129, 2), (151, 4)]));
        assert!(parse_blank_pvc_pool_spec("").is_empty());
    }

    #[test]
    fn blank_pvc_name_validation_and_rendering_match_vap_contract() {
        let name = generate_blank_pvc_name(151).unwrap();
        assert!(is_blank_pvc_name(&name));
        assert!(!is_blank_pvc_name("cw-bpool-0gi-a1b2c3d4-workspace"));
        assert!(!is_blank_pvc_name("cw-dpool-151gi-a1b2c3d4-workspace"));
        assert!(!is_blank_pvc_name("cw-bpool-151gi-A1B2C3D4-workspace"));

        let pvc = render_blank_pvc("dev-sandboxes", "linstor-local", 151, "node-1", &name).unwrap();
        assert_eq!(
            blank_pvc_lease_key(&pvc),
            Some(("linstor-local".to_owned(), 151))
        );
        assert_eq!(
            pvc.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(SELECTED_NODE_ANNOTATION))
                .map(String::as_str),
            Some("node-1")
        );
        assert_eq!(
            pvc.metadata
                .labels
                .as_ref()
                .and_then(|l| l.get(BLANK_PVC_SIZE_LABEL))
                .map(String::as_str),
            Some("151")
        );
    }

    #[test]
    fn blank_pvc_lease_key_returns_none_when_datasource_is_set() {
        let name = generate_blank_pvc_name(129).unwrap();
        let mut pvc =
            render_blank_pvc("dev-sandboxes", "linstor-local", 129, "node-1", &name).unwrap();
        pvc.spec.as_mut().unwrap().data_source =
            Some(k8s_openapi::api::core::v1::TypedLocalObjectReference {
                api_group: Some("snapshot.storage.k8s.io".to_owned()),
                kind: "VolumeSnapshot".to_owned(),
                name: "cw-snap-00000000-0000-0000-0000-000000000001".to_owned(),
            });
        assert_eq!(blank_pvc_lease_key(&pvc), None);
    }

    #[test]
    fn blank_pvc_block_layout_renders_block_rwx_and_matches_lease_key() {
        let name = generate_blank_pvc_name(120).unwrap();
        let pvc = render_blank_pvc_for_layout(
            "prod-sandboxes",
            "linstor-standard-block",
            120,
            "node-2",
            &name,
            StandardStorageLayout::Block,
        )
        .unwrap();
        let spec = pvc.spec.as_ref().unwrap();
        assert_eq!(spec.volume_mode.as_deref(), Some("Block"));
        assert_eq!(
            spec.access_modes.as_deref(),
            Some(&["ReadWriteMany".to_owned()][..])
        );
        assert_eq!(
            spec.storage_class_name.as_deref(),
            Some("linstor-standard-block")
        );
        assert!(pvc_matches_layout(&pvc, StandardStorageLayout::Block));
        assert!(!pvc_matches_layout(&pvc, StandardStorageLayout::Filesystem));
        assert_eq!(
            blank_pvc_lease_key(&pvc),
            Some(("linstor-standard-block".to_owned(), 120))
        );

        // Block + ReadWriteOnce (or ReadWriteOncePod) must NOT match blank pool.
        let mut bad_rwo = pvc.clone();
        bad_rwo.spec.as_mut().unwrap().access_modes = Some(vec!["ReadWriteOnce".to_owned()]);
        assert_eq!(blank_pvc_lease_key(&bad_rwo), None);

        let mut bad_rwop = pvc.clone();
        bad_rwop.spec.as_mut().unwrap().access_modes = Some(vec!["ReadWriteOncePod".to_owned()]);
        assert_eq!(blank_pvc_lease_key(&bad_rwop), None);

        // Confidential label must still be excluded even with Block + ReadWriteMany.
        let mut confidential = pvc;
        confidential.metadata.labels.as_mut().unwrap().insert(
            super::super::ISOLATION_TIER_LABEL.to_owned(),
            "confidential".to_owned(),
        );
        assert_eq!(blank_pvc_lease_key(&confidential), None);
    }

    #[tokio::test]
    async fn drain_if_transitioned_skips_teardown_when_slot_was_concurrently_claimed() {
        let mut torn_down = false;
        let drained =
            drain_if_transitioned("cw-bpool-151gi-a1b2c3d4-workspace", Ok(false), || async {
                torn_down = true;
            })
            .await;
        assert!(!drained);
        assert!(
            !torn_down,
            "concurrently claimed slot must not have its PVC torn down"
        );

        let mut err_torn_down = false;
        let err_drained = drain_if_transitioned(
            "cw-bpool-151gi-a1b2c3d4-workspace",
            Err(anyhow::anyhow!("db unavailable")),
            || async {
                err_torn_down = true;
            },
        )
        .await;
        assert!(!err_drained);
        assert!(!err_torn_down);

        let mut ok_torn_down = false;
        let ok_drained =
            drain_if_transitioned("cw-bpool-151gi-a1b2c3d4-workspace", Ok(true), || async {
                ok_torn_down = true;
            })
            .await;
        assert!(ok_drained);
        assert!(ok_torn_down);
    }

    #[test]
    fn node_eligible_for_blank_pvc_excludes_non_kvm_workers_and_selector_mismatches() {
        use k8s_openapi::api::core::v1::{NodeCondition, NodeStatus};
        use k8s_openapi::apimachinery::pkg::api::resource::Quantity;

        let make_node = |name: &str, kvm: Option<&str>, labels: &[(&str, &str)]| -> Node {
            let mut allocatable = BTreeMap::new();
            if let Some(v) = kvm {
                allocatable.insert(KVM_DEVICE_RESOURCE.to_owned(), Quantity(v.to_owned()));
            }
            Node {
                metadata: kube::api::ObjectMeta {
                    name: Some(name.to_owned()),
                    labels: Some(
                        labels
                            .iter()
                            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                            .collect(),
                    ),
                    ..Default::default()
                },
                status: Some(NodeStatus {
                    allocatable: Some(allocatable),
                    conditions: Some(vec![NodeCondition {
                        type_: "Ready".to_owned(),
                        status: "True".to_owned(),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            }
        };

        let worker = make_node("worker-0", None, &[]);
        let kvm_zero = make_node("runtime-zero", Some("0"), &[]);
        let runtime = make_node(
            "runtime-1",
            Some("240"),
            &[("katacontainers.io/kata-runtime", "true")],
        );
        let empty_sel = BTreeMap::new();

        assert!(!node_eligible_for_blank_pvc(&worker, &[], &empty_sel, true));
        assert!(!node_eligible_for_blank_pvc(
            &kvm_zero,
            &[],
            &empty_sel,
            true
        ));
        assert!(node_eligible_for_blank_pvc(&runtime, &[], &empty_sel, true));

        let mut kata_sel = BTreeMap::new();
        kata_sel.insert(
            "katacontainers.io/kata-runtime".to_owned(),
            "true".to_owned(),
        );
        assert!(node_eligible_for_blank_pvc(&runtime, &[], &kata_sel, true));
        assert!(!node_eligible_for_blank_pvc(&worker, &[], &kata_sel, false));
    }

    #[test]
    fn should_sweep_claimed_blank_pvc_handles_soft_deleted_and_unrecorded_claims() {
        use chrono::TimeDelta;

        let now = chrono::Utc::now();
        let make_row =
            |pvc_uid: &str, env_id: Option<&str>, terminal: bool, age_secs: i64| BlankPvcSlotRow {
                pvc_uid: pvc_uid.to_owned(),
                namespace: "sandboxes".to_owned(),
                pvc_name: "cw-bpool-120gi-01234567-workspace".to_owned(),
                storage_class: "linstor-local".to_owned(),
                size_gib: 120,
                node_name: "node-1".to_owned(),
                state: BlankPvcState::Claimed.as_str().to_owned(),
                claimed_environment_id: env_id.map(str::to_owned),
                claimed_environment_terminal: terminal,
                created_at: now - TimeDelta::seconds(age_secs + 10),
                updated_at: now - TimeDelta::seconds(age_secs),
            };

        let mut backend_uids = BTreeSet::new();
        backend_uids.insert("uid-live".to_owned());
        backend_uids.insert("uid-destroyed".to_owned());

        // Within ORPHAN_GRACE: never swept even when not yet recorded in backend.
        let fresh_unrecorded = make_row("uid-fresh", Some("env-creating"), false, 30);
        assert!(!should_sweep_claimed_blank_pvc(
            &fresh_unrecorded,
            &backend_uids,
            now
        ));

        // Past ORPHAN_GRACE and missing from backend (e.g. crash/ensure_access error
        // after lease): swept even though claimed_environment_id is still Some.
        let stale_unrecorded = make_row("uid-leaked", Some("env-creating"), false, 61);
        assert!(should_sweep_claimed_blank_pvc(
            &stale_unrecorded,
            &backend_uids,
            now
        ));

        // Past ORPHAN_GRACE and present in backend for a live env: preserved.
        let live_claimed = make_row("uid-live", Some("env-running"), false, 600);
        assert!(!should_sweep_claimed_blank_pvc(
            &live_claimed,
            &backend_uids,
            now
        ));

        // Past ORPHAN_GRACE and env soft-deleted (destroyed/error): swept even if
        // claimed_environment_id is Some and backend row was not cleared.
        let terminal_claimed = make_row("uid-destroyed", Some("env-destroyed"), true, 65);
        assert!(should_sweep_claimed_blank_pvc(
            &terminal_claimed,
            &backend_uids,
            now
        ));

        // Past ORPHAN_GRACE and hard-deleted env (claimed_environment_id = None): swept.
        let hard_deleted = make_row("uid-hard-deleted", None, false, 65);
        assert!(should_sweep_claimed_blank_pvc(
            &hard_deleted,
            &backend_uids,
            now
        ));
    }

    #[test]
    fn blank_pvc_create_budget_throttles_when_csi_is_busy() {
        assert_eq!(
            blank_pvc_create_budget(0, false),
            MAX_BLANK_PVC_CREATES_PER_PASS
        );
        assert_eq!(
            blank_pvc_create_budget(0, true),
            CSI_BUSY_MAX_BLANK_PVC_CREATES_PER_PASS
        );
        assert_eq!(
            blank_pvc_create_budget(MAX_CONCURRENT_PROVISIONING - 1, false),
            1
        );
        assert_eq!(
            blank_pvc_create_budget(MAX_CONCURRENT_PROVISIONING, false),
            0
        );
        assert_eq!(PROVISIONING_STUCK_AGE, Duration::from_secs(8 * 60));
    }

    #[test]
    fn plan_fair_blank_pvc_sizes_refills_empty_and_lowest_fill_ratio_first() {
        let targets = BTreeMap::from([(122, 32), (125, 24), (129, 16), (151, 4)]);
        // Cold start: every configured size gets at least one PVC in the first wave
        // instead of 122 GiB starving 125/129/151 GiB.
        let cold = plan_fair_blank_pvc_sizes(&targets, &BTreeMap::new(), 8);
        assert_eq!(cold.len(), 8);
        for size in [122, 125, 129, 151] {
            assert!(
                cold.contains(&size),
                "cold refill must include size {size}Gi: {cold:?}"
            );
        }

        // Burst drain on 122 GiB (0/32) while others are full: all budget goes to 122 GiB.
        let kept = BTreeMap::from([(122, 0), (125, 24), (129, 16), (151, 4)]);
        let burst = plan_fair_blank_pvc_sizes(&targets, &kept, 8);
        assert_eq!(burst, vec![122; 8]);
    }
}
