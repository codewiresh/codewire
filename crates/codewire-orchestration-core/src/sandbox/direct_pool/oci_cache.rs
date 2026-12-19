//! Pre-populated Linstor ThinSnapshot cache for public custom OCI images (#7140).
//!
//! Opt-in via `CODEWIRE_OCI_IMAGE_CACHE_SPEC`, e.g.:
//! `"max_entries=16,size_gib=20,refresh_hours=6,seed=ubuntu:24.04|alpine:3.21|python:3.12-slim|node:22-slim"`.
//!
//! For each cached public OCI image, the leader reconciler launches a short-lived
//! `CODEWIRE_OCI_PULL_ONLY=true` builder Pod (`cw-ocicache-<16hex>-build-<8hex>`)
//! that runs the isolated Phase 1 pull+unpack KVM VM over `cw-egress`
//! (`StreamPurpose::ImagePull`), seals `/state/runtime/image-disks/custom/{image.raw,record.json}`,
//! fsyncs, and exits `0`. Once `Succeeded`, the reconciler takes an immutable CSI
//! `VolumeSnapshot` (`cw-ocicache-<16hex>`), tears down the builder Pod and PVC,
//! and marks the cache entry `'ready'`.
//!
//! Direct cold `standard` `oci-pull` creates for public images with zero bound
//! registry credentials clone their own fresh writable PVC from `cw-ocicache-<16hex>`
//! copy-on-write, skipping the entire Phase 1 download + unpack.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use chrono::Utc;
use codewire_daemon_proto::POD_RUNTIME_OCI_PULL_ONLY_ENV;
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, DeleteParams, DynamicObject, GroupVersionKind, ListParams, PostParams};
use kube::discovery::ApiResource;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::oci_cache_store::{
    OCI_CACHE_PREFIX, OciCacheEntryRow, OciCacheRefreshState, OciCacheState, ReadyOciCacheHit,
    abort_oci_cache_refresh, clear_oci_cache_retiring_snapshot, delete_oci_cache_row,
    generate_oci_cache_build_pod_name, generate_oci_cache_refresh_snapshot_name,
    is_oci_cache_build_pod_name, is_oci_cache_key, list_oci_cache_entries, mark_oci_cache_building,
    mark_oci_cache_evicting, mark_oci_cache_ready, mark_oci_cache_refresh_building,
    mark_oci_cache_refresh_snapshotting, mark_oci_cache_retry_pending, mark_oci_cache_snapshotting,
    normalize_public_oci_image, oci_cache_build_pvc_name, record_oci_cache_demand,
    swap_oci_cache_refresh_ready,
};
use super::snapshot_prebind::resolve_pvc_storage_node;
use super::{
    EGRESS_MODE_LABEL, MANAGED_BY_CODEWIRE, MANAGED_BY_LABEL, attach_workspace_pvc_volume,
    strip_workspace_pool_revision_env,
};
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::kubernetes::warm_pools::deterministic_jitter;
use crate::sandbox::LABEL_TYPE;
use crate::sandbox::template::{
    RUNTIME_PROFILE_STANDARD, StandardStorageLayout, render_sandbox_template,
};
use crate::sandbox::warm_pool::WorkspaceShape;
use crate::worker_config::SandboxWorkerCfg;

/// Opt-in configuration env var (empty/unset disables OCI image caching).
pub const OCI_IMAGE_CACHE_SPEC_ENV: &str = "CODEWIRE_OCI_IMAGE_CACHE_SPEC";

/// `codewire.sh/type` label value on OCI cache builder Pods and PVCs.
pub const OCI_CACHE_BUILD_TYPE: &str = "oci-image-cache-build";

/// Label carrying the 16-hex cache key pinned in builder Pod/PVC names and VAPs.
pub const OCI_CACHE_KEY_LABEL: &str = "codewire.sh/oci-image-cache-key";

const DEFAULT_CACHE_SIZE_GIB: i32 = 20;
const DEFAULT_REFRESH_HOURS: u64 = 6;
const DEFAULT_SEEDED_WARM_MEMBERS: i32 = 2;
const MAX_SEEDED_WARM_MEMBERS: i32 = 16;
const MAX_CACHE_ENTRIES: usize = 128;
const MAX_CACHE_SIZE_GIB: i32 = 512;
const MAX_CONCURRENT_BUILDS: usize = 2;
const MAX_FAILURE_COUNT: i32 = 3;
const BUILD_STUCK_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const SNAPSHOT_STUCK_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const OCI_CACHE_ORPHAN_GRACE: Duration = Duration::from_secs(60);

/// Parsed opt-in OCI image cache configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OciCacheConfig {
    pub max_entries: usize,
    pub size_gib: i32,
    pub refresh_hours: u64,
    pub seed_images: Vec<String>,
    /// Number of pre-warmed direct `standard` warm-Pod slots maintained per
    /// ready seeded OCI image on the primary `standard` pool shape (`0` disables
    /// OCI warm-Pod pre-warming while keeping snapshot caching active).
    pub warm_members: i32,
}

/// Effective refresh TTL for a tag-only cached OCI image, jittered
/// deterministically by `cache_key` across `[75%, 100%]` of `refresh_hours`
/// so seeded images do not expire and drain their warm pools simultaneously.
pub fn oci_cache_refresh_ttl(refresh_hours: u64, cache_key: &str) -> Duration {
    let base_secs = refresh_hours.saturating_mul(3600);
    let jitter_window = Duration::from_secs(base_secs / 4);
    Duration::from_secs(base_secs).saturating_sub(deterministic_jitter(cache_key, jitter_window))
}

/// Whether a `Ready` OCI cache entry has exceeded its jittered refresh TTL.
pub fn is_oci_cache_entry_stale(
    row: &OciCacheEntryRow,
    refresh_hours: u64,
    now: chrono::DateTime<Utc>,
) -> bool {
    !row.is_digest_pinned()
        && refresh_hours > 0
        && row.built_at.is_some_and(|built| {
            now.signed_duration_since(built)
                .to_std()
                .unwrap_or_default()
                > oci_cache_refresh_ttl(refresh_hours, &row.cache_key)
        })
}

/// Parse `CODEWIRE_OCI_IMAGE_CACHE_SPEC`. Returns `None` when empty or
/// `max_entries=0`.
pub fn parse_oci_cache_spec(raw: &str) -> Option<OciCacheConfig> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut max_entries: usize = 0;
    let mut size_gib: i32 = DEFAULT_CACHE_SIZE_GIB;
    let mut refresh_hours: u64 = DEFAULT_REFRESH_HOURS;
    let mut seed_images: Vec<String> = Vec::new();
    let mut warm_members: Option<i32> = None;

    for entry in trimmed.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((key, val)) = entry.split_once('=') else {
            tracing::warn!(entry, "ignoring malformed OCI image cache spec token");
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "max_entries" => match val.parse::<usize>() {
                Ok(n) if n <= MAX_CACHE_ENTRIES => max_entries = n,
                _ => tracing::warn!(val, "ignoring out-of-bounds oci cache max_entries"),
            },
            "size_gib" => match val.parse::<i32>() {
                Ok(n) if (4..=MAX_CACHE_SIZE_GIB).contains(&n) => size_gib = n,
                _ => tracing::warn!(val, "ignoring out-of-bounds oci cache size_gib"),
            },
            "refresh_hours" => match val.parse::<u64>() {
                Ok(n) if n <= 24 * 30 => refresh_hours = n,
                _ => tracing::warn!(val, "ignoring out-of-bounds oci cache refresh_hours"),
            },
            "warm_members" => match val.parse::<i32>() {
                Ok(n) if (0..=MAX_SEEDED_WARM_MEMBERS).contains(&n) => warm_members = Some(n),
                _ => tracing::warn!(val, "ignoring out-of-bounds oci cache warm_members"),
            },
            "seed" => {
                for raw_img in val.split('|') {
                    let raw_img = raw_img.trim();
                    if raw_img.is_empty() {
                        continue;
                    }
                    if let Some(canonical) = normalize_public_oci_image(raw_img) {
                        if !seed_images.contains(&canonical) {
                            seed_images.push(canonical);
                        }
                    } else {
                        tracing::warn!(image = raw_img, "ignoring non-cacheable seed OCI image");
                    }
                }
            }
            _ => tracing::warn!(key, "ignoring unknown OCI image cache spec key"),
        }
    }

    if max_entries == 0 {
        return None;
    }
    let warm_members = warm_members.unwrap_or(if seed_images.is_empty() {
        0
    } else {
        DEFAULT_SEEDED_WARM_MEMBERS
    });
    Some(OciCacheConfig {
        max_entries,
        size_gib,
        refresh_hours,
        seed_images,
        warm_members,
    })
}

/// Active OCI image cache configuration from the process environment.
pub fn configured_oci_cache_config() -> Option<OciCacheConfig> {
    std::env::var(OCI_IMAGE_CACHE_SPEC_ENV)
        .ok()
        .and_then(|raw| parse_oci_cache_spec(&raw))
}

/// Returns the canonical image reference when `image_ref` resolves to one of
/// `cache_cfg.seed_images` and seeded OCI warm-Pod pre-warming is enabled.
pub fn match_seeded_oci_warm_image(cache_cfg: &OciCacheConfig, image_ref: &str) -> Option<String> {
    if cache_cfg.warm_members <= 0 || cache_cfg.seed_images.is_empty() {
        return None;
    }
    let canonical = normalize_public_oci_image(image_ref)?;
    cache_cfg
        .seed_images
        .iter()
        .any(|seed| seed == &canonical)
        .then_some(canonical)
}

/// Picks the primary configured `standard` warm-pool shape used for seeded OCI
/// image warm-Pod slots.
///
/// Prefers an active `standard` pool matching the hosted `standard` create
/// default (`2000m / 8192 MiB / 120 GiB`), then an active `standard` pool
/// matching the default CPU and memory (for clusters with a non-default disk
/// size), and falls back to the largest active `standard` pool when no
/// default-shape pool is configured.
pub fn primary_standard_oci_warm_shape<'a>(
    pools: impl IntoIterator<Item = (crate::sandbox::warm_pool::ConfiguredShape, Option<&'a str>)>,
    default_profile: &str,
) -> Option<WorkspaceShape> {
    let (default_cpu, default_mem, default_disk) =
        codewire_project::compute_defaults::cloud_default_resources(RUNTIME_PROFILE_STANDARD);
    let default_shape = WorkspaceShape {
        cpu_millicores: i64::from(default_cpu),
        memory_mib: i64::try_from(default_mem).unwrap_or(i64::MAX),
        disk_gib: i64::try_from(default_disk).unwrap_or(i64::MAX),
    };
    pools
        .into_iter()
        .filter(|(configured, profile_override)| {
            let profile = profile_override
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .unwrap_or(default_profile);
            configured.members > 0 && profile == RUNTIME_PROFILE_STANDARD
        })
        .max_by_key(|(configured, _)| {
            let exact_default = configured.shape == default_shape;
            let default_cpu_mem = configured.shape.cpu_millicores == default_shape.cpu_millicores
                && configured.shape.memory_mib == default_shape.memory_mib;
            (exact_default, default_cpu_mem, configured.members)
        })
        .map(|(configured, _)| configured.shape)
}

/// Renders identity-free [`TemplateOpts`] for a seeded public OCI image warm
/// pool slot on `shape` (keeping `workspace_source_snapshot = None` so its
/// `pool_revision` matches a plain user create for the same canonical image).
///
/// Seeded OCI images run in `oci-pull` mode, which always uses Filesystem
/// layout on `workspace_storage_class` (both admission VAPs and pod-runtime
/// forbid raw Block layout on `oci-pull` Pods).
pub fn render_seeded_oci_warm_pool_opts(
    render_cfg: &KubernetesRenderConfig,
    shape: WorkspaceShape,
    canonical_image: &str,
) -> anyhow::Result<crate::sandbox::template::TemplateOpts> {
    let mut opts = render_cfg.pool_for_profile(shape, Some(RUNTIME_PROFILE_STANDARD))?;
    opts.image = canonical_image.to_owned();
    opts.standard_storage_layout = StandardStorageLayout::Filesystem;
    opts.workspace_storage_class = render_cfg.workspace_storage_class.clone();
    opts.workspace_source_snapshot = None;
    opts.workspace_source_snapshot_min_gib = None;
    Ok(opts)
}

/// Look up a ready cached `VolumeSnapshot` (`cw-ocicache-<16hex>`) and its
/// recorded storage node for a public `standard` `oci-pull` direct cold create,
/// recording background build demand on cache miss. Never caches or serves
/// entries when `has_credentials` is true.
pub async fn resolve_oci_image_cache_snapshot(
    pool: &PgPool,
    namespace: &str,
    opts: &crate::sandbox::template::TemplateOpts,
    has_credentials: bool,
) -> Option<ReadyOciCacheHit> {
    if has_credentials || opts.workspace_source_snapshot.is_some() {
        return None;
    }
    if opts.runtime_profile_spec().profile != RUNTIME_PROFILE_STANDARD {
        return None;
    }
    if !opts
        .standard_runtime
        .as_ref()
        .is_some_and(|sr| sr.uses_oci_pull(&opts.image))
    {
        return None;
    }
    let cache_cfg = configured_oci_cache_config()?;
    let canonical = normalize_public_oci_image(&opts.image)?;
    let max_size_gib = i32::try_from(opts.disk_gib).ok()?;
    if max_size_gib < cache_cfg.size_gib {
        return None;
    }
    match super::oci_cache_store::lookup_ready_oci_cache(
        pool,
        namespace,
        &opts.workspace_storage_class,
        max_size_gib,
        &canonical,
    )
    .await
    {
        Ok(Some(hit)) => Some(hit),
        Ok(None) => {
            if let Err(err) = record_oci_cache_demand(
                pool,
                namespace,
                &opts.workspace_storage_class,
                cache_cfg.size_gib,
                &canonical,
            )
            .await
            {
                tracing::warn!(image = %canonical, error = %err, "oci image cache: failed to record demand");
            }
            None
        }
        Err(err) => {
            tracing::warn!(image = %canonical, error = %err, "oci image cache: lookup failed");
            None
        }
    }
}

/// Rendered builder Pod + PVC pair for one `CODEWIRE_OCI_PULL_ONLY=true` pass.
pub struct OciCacheBuildObjects {
    pub pod_name: String,
    pub pvc_name: String,
    pub pvc: PersistentVolumeClaim,
    pub pod: Pod,
}

/// Render the immutable `CODEWIRE_OCI_PULL_ONLY=true` builder PVC and Pod for
/// `canonical_image`, matching both `codewire-orchestration-direct-warm-pool`
/// VAPs and Kyverno's `standard-runtime-pod-shape`.
pub fn render_oci_cache_build_objects(
    cfg: &SandboxWorkerCfg,
    namespace: &str,
    cache_key: &str,
    canonical_image: &str,
    storage_class: &str,
    size_gib: i32,
    pod_name: &str,
) -> anyhow::Result<OciCacheBuildObjects> {
    anyhow::ensure!(
        is_oci_cache_key(cache_key),
        "invalid oci cache key {cache_key:?}"
    );
    anyhow::ensure!(
        is_oci_cache_build_pod_name(pod_name),
        "invalid oci cache build pod name {pod_name:?}"
    );
    anyhow::ensure!(
        pod_name.starts_with(&format!("cw-ocicache-{cache_key}-build-")),
        "oci cache build pod {pod_name:?} does not match cache_key {cache_key:?}"
    );
    let pvc_name = oci_cache_build_pvc_name(pod_name);

    let render_cfg = KubernetesRenderConfig::from(cfg);
    let shape = WorkspaceShape {
        cpu_millicores: 2000,
        memory_mib: 2048,
        disk_gib: i64::from(size_gib),
    };
    // OCI image cache builder Pods run in `oci-pull` mode, which always uses
    // Filesystem layout (both admission VAPs and pod-runtime forbid raw Block
    // layout on `oci-pull` Pods).
    let mut opts = render_cfg.pool_for_profile(shape, Some(RUNTIME_PROFILE_STANDARD))?;
    opts.image = canonical_image.to_owned();
    opts.standard_storage_layout = StandardStorageLayout::Filesystem;
    opts.workspace_storage_class = storage_class.to_owned();
    let template = render_sandbox_template(namespace, &opts);

    let pvc_spec = json!({
        "accessModes": ["ReadWriteOnce"],
        "storageClassName": storage_class,
        "resources": {
            "requests": {
                "storage": format!("{size_gib}Gi"),
            },
        },
    });
    let pvc_json = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": pvc_name,
            "namespace": namespace,
            "labels": {
                MANAGED_BY_LABEL: MANAGED_BY_CODEWIRE,
                LABEL_TYPE: OCI_CACHE_BUILD_TYPE,
                OCI_CACHE_KEY_LABEL: cache_key,
            },
        },
        "spec": pvc_spec,
    });
    let pvc: PersistentVolumeClaim = serde_json::from_value(pvc_json)
        .map_err(|err| anyhow::anyhow!("deserialize oci cache build PVC {pvc_name}: {err}"))?;

    let mut pod_spec = template
        .pointer("/spec/podTemplate/spec")
        .ok_or_else(|| anyhow::anyhow!("rendered template missing podTemplate.spec"))?
        .clone();
    attach_workspace_pvc_volume(&mut pod_spec, &pvc_name)?;
    strip_workspace_pool_revision_env(&mut pod_spec)?;
    configure_oci_pull_only_pod_spec(&mut pod_spec)?;

    let mut labels = BTreeMap::new();
    labels.insert(MANAGED_BY_LABEL.to_owned(), MANAGED_BY_CODEWIRE.to_owned());
    labels.insert(LABEL_TYPE.to_owned(), OCI_CACHE_BUILD_TYPE.to_owned());
    labels.insert(OCI_CACHE_KEY_LABEL.to_owned(), cache_key.to_owned());
    if let Some(egress_mode) = template
        .pointer("/spec/podTemplate/metadata/labels")
        .and_then(|m| m.get(EGRESS_MODE_LABEL))
        .and_then(Value::as_str)
    {
        labels.insert(EGRESS_MODE_LABEL.to_owned(), egress_mode.to_owned());
    }

    let mut annotations = BTreeMap::new();
    if let Some(template_annotations) = template
        .pointer("/spec/podTemplate/metadata/annotations")
        .and_then(Value::as_object)
    {
        for (k, v) in template_annotations {
            if let Some(v) = v.as_str() {
                annotations.insert(k.clone(), v.to_owned());
            }
        }
    }

    let pod_json = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": pod_name,
            "namespace": namespace,
            "labels": labels,
            "annotations": annotations,
        },
        "spec": pod_spec,
    });
    let pod: Pod = serde_json::from_value(pod_json)
        .map_err(|err| anyhow::anyhow!("deserialize oci cache build Pod {pod_name}: {err}"))?;

    Ok(OciCacheBuildObjects {
        pod_name: pod_name.to_owned(),
        pvc_name,
        pvc,
        pod,
    })
}

fn configure_oci_pull_only_pod_spec(pod_spec: &mut Value) -> anyhow::Result<()> {
    let spec_obj = pod_spec
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("oci cache build podTemplate.spec must be an object"))?;
    spec_obj.insert("restartPolicy".to_owned(), json!("Never"));
    // Ephemeral OCI cache build Pods are helper workloads, not user Sandboxes,
    // so they stay at default priority instead of inheriting codewire-sandbox.
    spec_obj.remove("priorityClassName");
    let containers = spec_obj
        .get_mut("containers")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("oci cache build podTemplate.spec missing containers"))?;
    let workspace = containers
        .iter_mut()
        .find(|c| c.get("name").and_then(Value::as_str) == Some("workspace"))
        .and_then(Value::as_object_mut)
        .ok_or_else(|| anyhow::anyhow!("oci cache build pod missing workspace container"))?;
    workspace.remove("readinessProbe");
    workspace.remove("livenessProbe");
    workspace.remove("startupProbe");
    let env = workspace
        .get_mut("env")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("oci cache build workspace container missing env"))?;
    env.retain(|e| e.get("name").and_then(Value::as_str) != Some(POD_RUNTIME_OCI_PULL_ONLY_ENV));
    env.push(json!({
        "name": POD_RUNTIME_OCI_PULL_ONLY_ENV,
        "value": "true",
    }));
    Ok(())
}

fn volume_snapshots_api(client: &kube::Client, namespace: &str) -> Api<DynamicObject> {
    let gvk = GroupVersionKind::gvk("snapshot.storage.k8s.io", "v1", "VolumeSnapshot");
    let resource = ApiResource::from_gvk_with_plural(&gvk, "volumesnapshots");
    Api::namespaced_with(client.clone(), namespace, &resource)
}

fn render_cache_volume_snapshot(
    namespace: &str,
    snapshot_name: &str,
    cache_key: &str,
    source_pvc: &str,
    snapshot_class: &str,
) -> anyhow::Result<DynamicObject> {
    let doc = json!({
        "apiVersion": "snapshot.storage.k8s.io/v1",
        "kind": "VolumeSnapshot",
        "metadata": {
            "name": snapshot_name,
            "namespace": namespace,
            "labels": {
                MANAGED_BY_LABEL: MANAGED_BY_CODEWIRE,
                LABEL_TYPE: OCI_CACHE_BUILD_TYPE,
                OCI_CACHE_KEY_LABEL: cache_key,
            },
        },
        "spec": {
            "volumeSnapshotClassName": snapshot_class,
            "source": {
                "persistentVolumeClaimName": source_pvc,
            },
        },
    });
    Ok(serde_json::from_value(doc)?)
}

fn snapshot_ready_to_use(snap: &DynamicObject) -> bool {
    snap.data
        .pointer("/status/readyToUse")
        .and_then(Value::as_bool)
        == Some(true)
}

async fn delete_if_present<K>(api: &Api<K>, name: &str) -> anyhow::Result<()>
where
    K: kube::Resource + serde::de::DeserializeOwned + Clone + std::fmt::Debug,
{
    match api.delete(name, &DeleteParams::default()).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(err)) if err.code == 404 => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Pure blue-green refresh decision for an entry whose active snapshot is
/// `'ready'`. The entry always stays `'ready'` while a replacement builds and
/// snapshots so seeded OCI warm-pool Pods and cold CoW clones never drain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadyRefreshAction {
    KeepReady,
    QueueBlueGreenRefresh,
    AdvanceRefreshBuilding,
    AdvanceRefreshSnapshotting,
}

pub(crate) fn plan_ready_entry_refresh(
    row: &OciCacheEntryRow,
    refresh_hours: u64,
    now: chrono::DateTime<Utc>,
) -> anyhow::Result<ReadyRefreshAction> {
    match row.refresh_entry_state()? {
        Some(OciCacheRefreshState::Building) => Ok(ReadyRefreshAction::AdvanceRefreshBuilding),
        Some(OciCacheRefreshState::Snapshotting) => {
            Ok(ReadyRefreshAction::AdvanceRefreshSnapshotting)
        }
        None => {
            if row.retiring_snapshot_name.is_some() {
                Ok(ReadyRefreshAction::KeepReady)
            } else if is_oci_cache_entry_stale(row, refresh_hours, now) {
                Ok(ReadyRefreshAction::QueueBlueGreenRefresh)
            } else {
                Ok(ReadyRefreshAction::KeepReady)
            }
        }
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct RecordedOciCacheNames {
    pub pods: BTreeSet<String>,
    pub pvcs: BTreeSet<String>,
    pub snapshots: BTreeSet<String>,
}

pub(crate) fn collect_recorded_oci_cache_names(rows: &[OciCacheEntryRow]) -> RecordedOciCacheNames {
    let mut recorded = RecordedOciCacheNames::default();
    for row in rows {
        if let Some(pod) = row.builder_pod_name.as_deref() {
            recorded.pods.insert(pod.to_owned());
        }
        if let Some(pod) = row.refresh_pod_name.as_deref() {
            recorded.pods.insert(pod.to_owned());
        }
        if let Some(pvc) = row.builder_pvc_name.as_deref() {
            recorded.pvcs.insert(pvc.to_owned());
        }
        if let Some(pvc) = row.refresh_pvc_name.as_deref() {
            recorded.pvcs.insert(pvc.to_owned());
        }
        recorded.snapshots.insert(row.snapshot_name.clone());
        if let Some(snap) = row.refresh_snapshot_name.as_deref() {
            recorded.snapshots.insert(snap.to_owned());
        }
        if let Some(snap) = row.retiring_snapshot_name.as_deref() {
            recorded.snapshots.insert(snap.to_owned());
        }
    }
    recorded
}

pub(crate) fn is_unrecorded_oci_cache_orphan(
    name: &str,
    labels: Option<&BTreeMap<String, String>>,
    deleting: bool,
    creation_ts: Option<&Time>,
    recorded: &BTreeSet<String>,
    now: Timestamp,
) -> bool {
    if deleting || !name.starts_with(OCI_CACHE_PREFIX) || recorded.contains(name) {
        return false;
    }
    let Some(labels) = labels else {
        return false;
    };
    let managed = labels.get(MANAGED_BY_LABEL).map(String::as_str) == Some(MANAGED_BY_CODEWIRE)
        && labels.get(LABEL_TYPE).map(String::as_str) == Some(OCI_CACHE_BUILD_TYPE);
    if !managed {
        return false;
    }
    creation_ts
        .and_then(|ts| now.duration_since(ts.0).try_into().ok())
        .is_some_and(|age: Duration| age >= OCI_CACHE_ORPHAN_GRACE)
}

async fn resolve_builder_storage_node(
    client: &kube::Client,
    namespace: &str,
    pvc_name: &str,
    pod: Option<&Pod>,
) -> Option<String> {
    if let Some(node) = resolve_pvc_storage_node(client, namespace, pvc_name).await {
        return Some(node);
    }
    pod.and_then(|p| p.spec.as_ref())
        .and_then(|s| s.node_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

async fn evict_oci_cache_entry(
    pool: &PgPool,
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    snaps_api: &Api<DynamicObject>,
    row: &OciCacheEntryRow,
) -> anyhow::Result<()> {
    if let Some(pod_name) = row.builder_pod_name.as_deref() {
        delete_if_present(pods_api, pod_name).await?;
    }
    if let Some(pvc_name) = row.builder_pvc_name.as_deref() {
        delete_if_present(pvcs_api, pvc_name).await?;
    }
    if let Some(pod_name) = row.refresh_pod_name.as_deref() {
        delete_if_present(pods_api, pod_name).await?;
    }
    if let Some(pvc_name) = row.refresh_pvc_name.as_deref() {
        delete_if_present(pvcs_api, pvc_name).await?;
    }
    if let Some(snap_name) = row.refresh_snapshot_name.as_deref() {
        delete_if_present(snaps_api, snap_name).await?;
    }
    if let Some(snap_name) = row.retiring_snapshot_name.as_deref() {
        delete_if_present(snaps_api, snap_name).await?;
    }
    delete_if_present(snaps_api, &row.snapshot_name).await?;
    delete_oci_cache_row(pool, &row.cache_key).await?;
    Ok(())
}

async fn sweep_unrecorded_oci_cache_orphans(
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    snaps_api: &Api<DynamicObject>,
    recorded: &RecordedOciCacheNames,
) -> bool {
    let selector = ListParams::default().labels(&format!(
        "{MANAGED_BY_LABEL}={MANAGED_BY_CODEWIRE},{LABEL_TYPE}={OCI_CACHE_BUILD_TYPE}"
    ));
    let now_ts = Timestamp::now();
    let mut swept = false;

    match pods_api.list(&selector).await {
        Ok(list) => {
            for pod in &list.items {
                let Some(name) = pod.metadata.name.as_deref() else {
                    continue;
                };
                if is_unrecorded_oci_cache_orphan(
                    name,
                    pod.metadata.labels.as_ref(),
                    pod.metadata.deletion_timestamp.is_some(),
                    pod.metadata.creation_timestamp.as_ref(),
                    &recorded.pods,
                    now_ts,
                ) {
                    tracing::info!(
                        pod = name,
                        "oci image cache: deleting unrecorded orphan Pod"
                    );
                    if let Err(err) = delete_if_present(pods_api, name).await {
                        tracing::warn!(pod = name, error = %err, "oci image cache: failed to delete orphan Pod");
                    } else {
                        swept = true;
                    }
                }
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "oci image cache: failed to list Pods for orphan sweep");
        }
    }

    match pvcs_api.list(&selector).await {
        Ok(list) => {
            for pvc in &list.items {
                let Some(name) = pvc.metadata.name.as_deref() else {
                    continue;
                };
                if is_unrecorded_oci_cache_orphan(
                    name,
                    pvc.metadata.labels.as_ref(),
                    pvc.metadata.deletion_timestamp.is_some(),
                    pvc.metadata.creation_timestamp.as_ref(),
                    &recorded.pvcs,
                    now_ts,
                ) {
                    tracing::info!(
                        pvc = name,
                        "oci image cache: deleting unrecorded orphan PVC"
                    );
                    if let Err(err) = delete_if_present(pvcs_api, name).await {
                        tracing::warn!(pvc = name, error = %err, "oci image cache: failed to delete orphan PVC");
                    } else {
                        swept = true;
                    }
                }
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "oci image cache: failed to list PVCs for orphan sweep");
        }
    }

    match snaps_api.list(&selector).await {
        Ok(list) => {
            for snap in &list.items {
                let Some(name) = snap.metadata.name.as_deref() else {
                    continue;
                };
                if is_unrecorded_oci_cache_orphan(
                    name,
                    snap.metadata.labels.as_ref(),
                    snap.metadata.deletion_timestamp.is_some(),
                    snap.metadata.creation_timestamp.as_ref(),
                    &recorded.snapshots,
                    now_ts,
                ) {
                    tracing::info!(
                        snapshot = name,
                        "oci image cache: deleting unrecorded orphan VolumeSnapshot"
                    );
                    if let Err(err) = delete_if_present(snaps_api, name).await {
                        tracing::warn!(snapshot = name, error = %err, "oci image cache: failed to delete orphan VolumeSnapshot");
                    } else {
                        swept = true;
                    }
                }
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "oci image cache: failed to list VolumeSnapshots for orphan sweep");
        }
    }

    swept
}

/// One leader reconcile pass over `oci_image_cache_entries` in `namespace`.
/// Returns `Ok(true)` if any Kubernetes or DB mutation occurred.
pub async fn reconcile_oci_image_cache(
    client: &kube::Client,
    pool: &PgPool,
    cfg: &SandboxWorkerCfg,
    namespace: &str,
    draining: bool,
) -> anyhow::Result<bool> {
    let cache_cfg = configured_oci_cache_config();
    let pods_api: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), namespace);
    let snaps_api = volume_snapshots_api(client, namespace);

    let Some(cache_cfg) = cache_cfg else {
        let rows = list_oci_cache_entries(pool, namespace).await?;
        if rows.is_empty() {
            return Ok(false);
        }
        for row in &rows {
            if row.entry_state().ok() != Some(OciCacheState::Evicting) {
                mark_oci_cache_evicting(pool, &row.cache_key).await?;
            }
            evict_oci_cache_entry(pool, &pods_api, &pvcs_api, &snaps_api, row).await?;
        }
        let remaining = list_oci_cache_entries(pool, namespace).await?;
        let recorded = collect_recorded_oci_cache_names(&remaining);
        sweep_unrecorded_oci_cache_orphans(&pods_api, &pvcs_api, &snaps_api, &recorded).await;
        return Ok(true);
    };
    if cfg.volume_snapshot_class.trim().is_empty()
        || cfg.standard_runtime.is_none()
        || cfg.hosted_egress.create().is_none()
    {
        return Ok(false);
    }

    let mut wrote = false;
    let now = Utc::now();

    // 1. Seed configured public images when not draining.
    // OCI image cache builder Pods run in `oci-pull` mode, which always uses
    // Filesystem layout on `workspace_storage_class` (never the raw-Block
    // StorageClass).
    let storage_class = cfg.workspace_storage_class.trim();
    if !draining && !storage_class.is_empty() {
        for canonical in &cache_cfg.seed_images {
            record_oci_cache_demand(
                pool,
                namespace,
                storage_class,
                cache_cfg.size_gib,
                canonical,
            )
            .await?;
        }
    }

    let rows = list_oci_cache_entries(pool, namespace).await?;
    let mut active_builds = 0usize;
    let mut ready_rows: Vec<&OciCacheEntryRow> = Vec::new();
    let mut pending_rows: Vec<&OciCacheEntryRow> = Vec::new();
    let mut stale_ready_rows: Vec<&OciCacheEntryRow> = Vec::new();

    // 2. Advance in-flight builds, snapshots, ready checks, and evictions.
    for row in &rows {
        let Ok(state) = row.entry_state() else {
            continue;
        };
        match state {
            OciCacheState::Building => {
                active_builds += 1;
                let Some(pod_name) = row.builder_pod_name.as_deref() else {
                    mark_oci_cache_retry_pending(pool, &row.cache_key).await?;
                    wrote = true;
                    continue;
                };
                let pod = pods_api.get_opt(pod_name).await?;
                let phase = pod
                    .as_ref()
                    .and_then(|p| p.status.as_ref())
                    .and_then(|s| s.phase.as_deref());
                let age = now
                    .signed_duration_since(row.updated_at)
                    .to_std()
                    .unwrap_or_default();
                if phase == Some("Succeeded") {
                    if let Some(pvc_name) = row.builder_pvc_name.as_deref() {
                        let storage_node =
                            resolve_builder_storage_node(client, namespace, pvc_name, pod.as_ref())
                                .await;
                        delete_if_present(&pods_api, pod_name).await?;
                        let snap = render_cache_volume_snapshot(
                            namespace,
                            &row.snapshot_name,
                            &row.cache_key,
                            pvc_name,
                            &cfg.volume_snapshot_class,
                        )?;
                        match snaps_api.create(&PostParams::default(), &snap).await {
                            Ok(_) => {}
                            Err(kube::Error::Api(err)) if err.code == 409 => {}
                            Err(err) => return Err(err.into()),
                        }
                        mark_oci_cache_snapshotting(pool, &row.cache_key, storage_node.as_deref())
                            .await?;
                        wrote = true;
                        tracing::info!(
                            cache_key = %row.cache_key,
                            image = %row.canonical_image,
                            snapshot = %row.snapshot_name,
                            storage_node = ?storage_node,
                            "oci image cache: builder Pod succeeded; snapshotting volume"
                        );
                    } else {
                        delete_if_present(&pods_api, pod_name).await?;
                    }
                } else if phase == Some("Failed") || pod.is_none() || age > BUILD_STUCK_TIMEOUT {
                    tracing::warn!(
                        cache_key = %row.cache_key,
                        image = %row.canonical_image,
                        phase = ?phase,
                        age_secs = age.as_secs(),
                        "oci image cache: cleaning up failed/stuck builder"
                    );
                    delete_if_present(&pods_api, pod_name).await?;
                    if let Some(pvc_name) = row.builder_pvc_name.as_deref() {
                        delete_if_present(&pvcs_api, pvc_name).await?;
                    }
                    delete_if_present(&snaps_api, &row.snapshot_name).await?;
                    if row.failure_count + 1 >= MAX_FAILURE_COUNT {
                        mark_oci_cache_evicting(pool, &row.cache_key).await?;
                    } else {
                        mark_oci_cache_retry_pending(pool, &row.cache_key).await?;
                    }
                    wrote = true;
                }
            }
            OciCacheState::Snapshotting => {
                active_builds += 1;
                let snap = snaps_api.get_opt(&row.snapshot_name).await?;
                let age = now
                    .signed_duration_since(row.updated_at)
                    .to_std()
                    .unwrap_or_default();
                if snap.as_ref().is_some_and(snapshot_ready_to_use) {
                    if let Some(pvc_name) = row.builder_pvc_name.as_deref() {
                        delete_if_present(&pvcs_api, pvc_name).await?;
                    }
                    mark_oci_cache_ready(pool, &row.cache_key).await?;
                    wrote = true;
                    tracing::info!(
                        cache_key = %row.cache_key,
                        image = %row.canonical_image,
                        snapshot = %row.snapshot_name,
                        "oci image cache: VolumeSnapshot ready for CoW cloning"
                    );
                } else if snap.is_none() || age > SNAPSHOT_STUCK_TIMEOUT {
                    tracing::warn!(
                        cache_key = %row.cache_key,
                        snapshot = %row.snapshot_name,
                        age_secs = age.as_secs(),
                        "oci image cache: VolumeSnapshot missing or stuck; resetting"
                    );
                    delete_if_present(&snaps_api, &row.snapshot_name).await?;
                    if let Some(pvc_name) = row.builder_pvc_name.as_deref() {
                        delete_if_present(&pvcs_api, pvc_name).await?;
                    }
                    mark_oci_cache_retry_pending(pool, &row.cache_key).await?;
                    wrote = true;
                }
            }
            OciCacheState::Ready => {
                if let Some(old_snap) = row.retiring_snapshot_name.as_deref() {
                    delete_if_present(&snaps_api, old_snap).await?;
                    clear_oci_cache_retiring_snapshot(pool, &row.cache_key).await?;
                    wrote = true;
                }
                let snap_exists = snaps_api.get_opt(&row.snapshot_name).await?.is_some();
                if !snap_exists {
                    tracing::warn!(
                        cache_key = %row.cache_key,
                        snapshot = %row.snapshot_name,
                        "oci image cache: VolumeSnapshot missing from cluster; removing row"
                    );
                    if let Some(pod_name) = row.refresh_pod_name.as_deref() {
                        delete_if_present(&pods_api, pod_name).await?;
                    }
                    if let Some(pvc_name) = row.refresh_pvc_name.as_deref() {
                        delete_if_present(&pvcs_api, pvc_name).await?;
                    }
                    if let Some(snap_name) = row.refresh_snapshot_name.as_deref() {
                        delete_if_present(&snaps_api, snap_name).await?;
                    }
                    delete_oci_cache_row(pool, &row.cache_key).await?;
                    wrote = true;
                    continue;
                }
                // Always keep ready entries in `ready_rows` during blue-green
                // refresh so seeded OCI warm-pool Pods never drain to zero.
                ready_rows.push(row);

                match plan_ready_entry_refresh(row, cache_cfg.refresh_hours, now)? {
                    ReadyRefreshAction::KeepReady => {}
                    ReadyRefreshAction::QueueBlueGreenRefresh => {
                        stale_ready_rows.push(row);
                    }
                    ReadyRefreshAction::AdvanceRefreshBuilding => {
                        active_builds += 1;
                        let Some(pod_name) = row.refresh_pod_name.as_deref() else {
                            if let Some(pvc_name) = row.refresh_pvc_name.as_deref() {
                                delete_if_present(&pvcs_api, pvc_name).await?;
                            }
                            if let Some(snap_name) = row.refresh_snapshot_name.as_deref() {
                                delete_if_present(&snaps_api, snap_name).await?;
                            }
                            abort_oci_cache_refresh(pool, &row.cache_key).await?;
                            wrote = true;
                            continue;
                        };
                        let pod = pods_api.get_opt(pod_name).await?;
                        let phase = pod
                            .as_ref()
                            .and_then(|p| p.status.as_ref())
                            .and_then(|s| s.phase.as_deref());
                        let started = row.refresh_started_at.unwrap_or(row.updated_at);
                        let age = now
                            .signed_duration_since(started)
                            .to_std()
                            .unwrap_or_default();
                        if phase == Some("Succeeded") {
                            if let (Some(pvc_name), Some(refresh_snap_name)) = (
                                row.refresh_pvc_name.as_deref(),
                                row.refresh_snapshot_name.as_deref(),
                            ) {
                                let storage_node = resolve_builder_storage_node(
                                    client,
                                    namespace,
                                    pvc_name,
                                    pod.as_ref(),
                                )
                                .await;
                                delete_if_present(&pods_api, pod_name).await?;
                                let snap = render_cache_volume_snapshot(
                                    namespace,
                                    refresh_snap_name,
                                    &row.cache_key,
                                    pvc_name,
                                    &cfg.volume_snapshot_class,
                                )?;
                                match snaps_api.create(&PostParams::default(), &snap).await {
                                    Ok(_) => {}
                                    Err(kube::Error::Api(err)) if err.code == 409 => {}
                                    Err(err) => return Err(err.into()),
                                }
                                mark_oci_cache_refresh_snapshotting(
                                    pool,
                                    &row.cache_key,
                                    storage_node.as_deref(),
                                )
                                .await?;
                                wrote = true;
                                tracing::info!(
                                    cache_key = %row.cache_key,
                                    image = %row.canonical_image,
                                    active_snapshot = %row.snapshot_name,
                                    refresh_snapshot = %refresh_snap_name,
                                    storage_node = ?storage_node,
                                    "oci image cache: blue-green refresh builder succeeded; snapshotting replacement"
                                );
                            } else {
                                delete_if_present(&pods_api, pod_name).await?;
                            }
                        } else if phase == Some("Failed")
                            || pod.is_none()
                            || age > BUILD_STUCK_TIMEOUT
                        {
                            tracing::warn!(
                                cache_key = %row.cache_key,
                                image = %row.canonical_image,
                                phase = ?phase,
                                age_secs = age.as_secs(),
                                "oci image cache: blue-green refresh builder failed/stuck; preserving active snapshot"
                            );
                            delete_if_present(&pods_api, pod_name).await?;
                            if let Some(pvc_name) = row.refresh_pvc_name.as_deref() {
                                delete_if_present(&pvcs_api, pvc_name).await?;
                            }
                            if let Some(snap_name) = row.refresh_snapshot_name.as_deref() {
                                delete_if_present(&snaps_api, snap_name).await?;
                            }
                            abort_oci_cache_refresh(pool, &row.cache_key).await?;
                            wrote = true;
                        }
                    }
                    ReadyRefreshAction::AdvanceRefreshSnapshotting => {
                        active_builds += 1;
                        let Some(refresh_snap_name) = row.refresh_snapshot_name.as_deref() else {
                            if let Some(pvc_name) = row.refresh_pvc_name.as_deref() {
                                delete_if_present(&pvcs_api, pvc_name).await?;
                            }
                            abort_oci_cache_refresh(pool, &row.cache_key).await?;
                            wrote = true;
                            continue;
                        };
                        let snap = snaps_api.get_opt(refresh_snap_name).await?;
                        let started = row.refresh_started_at.unwrap_or(row.updated_at);
                        let age = now
                            .signed_duration_since(started)
                            .to_std()
                            .unwrap_or_default();
                        if snap.as_ref().is_some_and(snapshot_ready_to_use) {
                            if let Some(pvc_name) = row.refresh_pvc_name.as_deref() {
                                delete_if_present(&pvcs_api, pvc_name).await?;
                            }
                            if let Some(retired_snap) =
                                swap_oci_cache_refresh_ready(pool, &row.cache_key).await?
                            {
                                delete_if_present(&snaps_api, &retired_snap).await?;
                                clear_oci_cache_retiring_snapshot(pool, &row.cache_key).await?;
                                wrote = true;
                                tracing::info!(
                                    cache_key = %row.cache_key,
                                    image = %row.canonical_image,
                                    new_snapshot = %refresh_snap_name,
                                    retired_snapshot = %retired_snap,
                                    "oci image cache: blue-green refresh swapped active snapshot and cleaned up old snapshot"
                                );
                            }
                        } else if snap.is_none() || age > SNAPSHOT_STUCK_TIMEOUT {
                            tracing::warn!(
                                cache_key = %row.cache_key,
                                refresh_snapshot = %refresh_snap_name,
                                age_secs = age.as_secs(),
                                "oci image cache: blue-green replacement VolumeSnapshot missing/stuck; preserving active snapshot"
                            );
                            delete_if_present(&snaps_api, refresh_snap_name).await?;
                            if let Some(pvc_name) = row.refresh_pvc_name.as_deref() {
                                delete_if_present(&pvcs_api, pvc_name).await?;
                            }
                            abort_oci_cache_refresh(pool, &row.cache_key).await?;
                            wrote = true;
                        }
                    }
                }
            }
            OciCacheState::Evicting => {
                evict_oci_cache_entry(pool, &pods_api, &pvcs_api, &snaps_api, row).await?;
                wrote = true;
            }
            OciCacheState::Pending => {
                let block_only_sc = !cfg.standard_block_storage_class.trim().is_empty()
                    && cfg.standard_block_storage_class.trim() != storage_class
                    && row.storage_class.trim() == cfg.standard_block_storage_class.trim();
                if row.failure_count >= MAX_FAILURE_COUNT || block_only_sc {
                    mark_oci_cache_evicting(pool, &row.cache_key).await?;
                    wrote = true;
                } else {
                    pending_rows.push(row);
                }
            }
        }
    }

    // 3. Enforce LRU max_entries cap on ready entries (list is ordered last_used_at DESC).
    if ready_rows.len() > cache_cfg.max_entries {
        for victim in ready_rows.iter().skip(cache_cfg.max_entries) {
            mark_oci_cache_evicting(pool, &victim.cache_key).await?;
            wrote = true;
        }
    }

    // 4. Launch bounded builder Pods for pending entries.
    if !draining && active_builds < MAX_CONCURRENT_BUILDS {
        for row in pending_rows {
            if active_builds >= MAX_CONCURRENT_BUILDS {
                break;
            }
            let pod_name = generate_oci_cache_build_pod_name(&row.cache_key)?;
            let objects = render_oci_cache_build_objects(
                cfg,
                namespace,
                &row.cache_key,
                &row.canonical_image,
                &row.storage_class,
                row.size_gib,
                &pod_name,
            )?;
            if !mark_oci_cache_building(pool, &row.cache_key, &objects.pod_name, &objects.pvc_name)
                .await?
            {
                continue;
            }
            if let Err(err) = pvcs_api.create(&PostParams::default(), &objects.pvc).await {
                tracing::warn!(
                    cache_key = %row.cache_key,
                    pvc = %objects.pvc_name,
                    error = %err,
                    "oci image cache: failed to create builder PVC"
                );
                mark_oci_cache_retry_pending(pool, &row.cache_key).await?;
                wrote = true;
                continue;
            }
            if let Err(err) = pods_api.create(&PostParams::default(), &objects.pod).await {
                tracing::warn!(
                    cache_key = %row.cache_key,
                    pod = %objects.pod_name,
                    error = %err,
                    "oci image cache: failed to create builder Pod"
                );
                if let Err(del_err) = delete_if_present(&pvcs_api, &objects.pvc_name).await {
                    tracing::warn!(
                        cache_key = %row.cache_key,
                        pvc = %objects.pvc_name,
                        error = %del_err,
                        "oci image cache: failed to delete builder PVC after Pod create error; orphan sweeper will retry"
                    );
                }
                mark_oci_cache_retry_pending(pool, &row.cache_key).await?;
                wrote = true;
                continue;
            }
            active_builds += 1;
            wrote = true;
            tracing::info!(
                cache_key = %row.cache_key,
                image = %row.canonical_image,
                pod = %objects.pod_name,
                pvc = %objects.pvc_name,
                "oci image cache: started pull-only builder Pod"
            );
        }

        // Launch bounded blue-green replacement builds for stale ready entries
        // while their existing VolumeSnapshots continue serving warm pools.
        for row in stale_ready_rows {
            if active_builds >= MAX_CONCURRENT_BUILDS {
                break;
            }
            let pod_name = generate_oci_cache_build_pod_name(&row.cache_key)?;
            let refresh_snap_name = generate_oci_cache_refresh_snapshot_name(&row.snapshot_name);
            let objects = render_oci_cache_build_objects(
                cfg,
                namespace,
                &row.cache_key,
                &row.canonical_image,
                &row.storage_class,
                row.size_gib,
                &pod_name,
            )?;
            if !mark_oci_cache_refresh_building(
                pool,
                &row.cache_key,
                &refresh_snap_name,
                &objects.pod_name,
                &objects.pvc_name,
            )
            .await?
            {
                continue;
            }
            if let Err(err) = pvcs_api.create(&PostParams::default(), &objects.pvc).await {
                tracing::warn!(
                    cache_key = %row.cache_key,
                    pvc = %objects.pvc_name,
                    error = %err,
                    "oci image cache: failed to create blue-green refresh PVC"
                );
                abort_oci_cache_refresh(pool, &row.cache_key).await?;
                wrote = true;
                continue;
            }
            if let Err(err) = pods_api.create(&PostParams::default(), &objects.pod).await {
                tracing::warn!(
                    cache_key = %row.cache_key,
                    pod = %objects.pod_name,
                    error = %err,
                    "oci image cache: failed to create blue-green refresh builder Pod"
                );
                if let Err(del_err) = delete_if_present(&pvcs_api, &objects.pvc_name).await {
                    tracing::warn!(
                        cache_key = %row.cache_key,
                        pvc = %objects.pvc_name,
                        error = %del_err,
                        "oci image cache: failed to delete blue-green refresh PVC after Pod create error; orphan sweeper will retry"
                    );
                }
                abort_oci_cache_refresh(pool, &row.cache_key).await?;
                wrote = true;
                continue;
            }
            active_builds += 1;
            wrote = true;
            tracing::info!(
                cache_key = %row.cache_key,
                image = %row.canonical_image,
                active_snapshot = %row.snapshot_name,
                refresh_snapshot = %refresh_snap_name,
                pod = %objects.pod_name,
                pvc = %objects.pvc_name,
                "oci image cache: started blue-green replacement builder Pod"
            );
        }
    }

    // 5. Sweep unrecorded orphaned cw-ocicache-* Pods, PVCs, and VolumeSnapshots
    // older than OCI_CACHE_ORPHAN_GRACE (e.g. crash between K8s create and DB
    // update, or transient delete failure during rollback).
    let current_rows = if wrote {
        list_oci_cache_entries(pool, namespace).await?
    } else {
        rows
    };
    let recorded = collect_recorded_oci_cache_names(&current_rows);
    if sweep_unrecorded_oci_cache_orphans(&pods_api, &pvcs_api, &snaps_api, &recorded).await {
        wrote = true;
    }

    Ok(wrote)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::template::StandardRuntime;

    #[test]
    fn parse_oci_cache_spec_parses_bounds_and_normalizes_seeds() {
        assert!(parse_oci_cache_spec("").is_none());
        assert!(parse_oci_cache_spec("max_entries=0,size_gib=20").is_none());

        let cfg = parse_oci_cache_spec(
            "max_entries=16,size_gib=20,refresh_hours=6,seed=ubuntu:24.04|alpine:3.21|localhost/bad:1|ubuntu:24.04",
        )
        .unwrap();
        assert_eq!(cfg.max_entries, 16);
        assert_eq!(cfg.size_gib, 20);
        assert_eq!(cfg.refresh_hours, 6);
        assert_eq!(cfg.warm_members, DEFAULT_SEEDED_WARM_MEMBERS);
        assert_eq!(
            cfg.seed_images,
            vec![
                "docker.io/library/ubuntu:24.04".to_owned(),
                "docker.io/library/alpine:3.21".to_owned(),
            ]
        );
        let explicit =
            parse_oci_cache_spec("max_entries=16,size_gib=20,warm_members=0,seed=ubuntu:24.04")
                .unwrap();
        assert_eq!(explicit.warm_members, 0);
        assert!(match_seeded_oci_warm_image(&explicit, "ubuntu:24.04").is_none());
        assert_eq!(
            match_seeded_oci_warm_image(&cfg, "ubuntu:24.04").as_deref(),
            Some("docker.io/library/ubuntu:24.04")
        );
    }

    #[test]
    fn render_oci_cache_build_objects_sets_pull_only_and_never_restart() {
        let cfg = SandboxWorkerCfg {
            pod_namespace: "prod".to_owned(),
            coordinator_url: "https://coord.example.com".to_owned(),
            hosted_egress: crate::egress::own_mode::HostedEgress::on(
                crate::sandbox::template::HostedEgressTemplate {
                    stream_addr: "10.96.0.10:8089".to_owned(),
                    binding_addr: "10.96.0.11:8087".to_owned(),
                    fence_revision: "rev-1".to_owned(),
                    derp_tls_port: 8443,
                    gateway: crate::sandbox::template::GatewayPeer {
                        namespace: "envoy-gateway".to_owned(),
                        gateway_name: "codewire".to_owned(),
                        gateway_namespace: "prod".to_owned(),
                        port: 443,
                    },
                    gateway_addr: "10.96.0.12:443".to_owned(),
                    derp_addr: "derp.example.com=10.96.0.13:8443".to_owned(),
                    cluster_dns_ip: "10.96.0.10".to_owned(),
                    udp_relay_peers: Vec::new(),
                    oci_mirror_addr: None,
                },
            ),
            standard_runtime: Some(
                StandardRuntime::from_config(
                    &format!("registry.example/pod-runtime@sha256:{}", "a".repeat(64)),
                    &[crate::sandbox::runtime_config::WorkspaceDiskConfig {
                        workspace_image: crate::sandbox::canonical_workspace_runtime_image()
                            .to_owned(),
                        disk_image: format!(
                            "registry.example/workspace-disk@sha256:{}",
                            "b".repeat(64)
                        ),
                        verity_root_hash: "c".repeat(64),
                        verity_salt: "d".repeat(32),
                        dm_verity_root_hash: None,
                        dm_verity_data_blocks: None,
                    }],
                )
                .unwrap()
                .with_arbitrary_images(true),
            ),
            ..Default::default()
        };
        let key = "0000000000000001";
        let pod_name = "cw-ocicache-0000000000000001-build-deadbeef";
        let objects = render_oci_cache_build_objects(
            &cfg,
            "sandboxes",
            key,
            "docker.io/library/ubuntu:24.04",
            "linstor-local",
            20,
            pod_name,
        )
        .unwrap();

        assert_eq!(objects.pvc_name, format!("{pod_name}-workspace"));
        let pod_spec = objects.pod.spec.as_ref().unwrap();
        assert_eq!(pod_spec.restart_policy.as_deref(), Some("Never"));
        assert_eq!(pod_spec.runtime_class_name.as_deref(), Some("standard"));
        assert_eq!(pod_spec.priority_class_name, None);
        let ws = &pod_spec.containers[0];
        assert_eq!(ws.name, "workspace");
        assert!(ws.readiness_probe.is_none());
        let env = ws.env.as_deref().unwrap();
        let find_env = |name: &str| {
            env.iter()
                .find(|e| e.name == name)
                .and_then(|e| e.value.as_deref())
        };
        assert_eq!(find_env("CODEWIRE_IMAGE_SOURCE"), Some("oci-pull"));
        assert_eq!(find_env("CODEWIRE_VM_STATE"), Some("new"));
        assert_eq!(find_env(POD_RUNTIME_OCI_PULL_ONLY_ENV), Some("true"));
        assert_eq!(find_env("CODEWIRE_WORKSPACE_POOL_REVISION"), None);
        assert_eq!(
            find_env("CODEWIRE_WORKSPACE_IMAGE"),
            Some("docker.io/library/ubuntu:24.04")
        );
        let labels = objects.pod.metadata.labels.as_ref().unwrap();
        assert_eq!(
            labels.get(LABEL_TYPE).map(String::as_str),
            Some(OCI_CACHE_BUILD_TYPE)
        );
        assert_eq!(
            labels.get(OCI_CACHE_KEY_LABEL).map(String::as_str),
            Some(key)
        );
    }

    #[test]
    fn render_oci_cache_build_and_seeded_pool_stay_filesystem_when_cluster_uses_block() {
        let mut cfg = SandboxWorkerCfg {
            pod_namespace: "prod".to_owned(),
            coordinator_url: "https://coord.example.com".to_owned(),
            workspace_storage_class: "linstor-local".to_owned(),
            standard_block_storage_class: "linstor-standard-block".to_owned(),
            standard_storage_layout: StandardStorageLayout::Block,
            hosted_egress: crate::egress::own_mode::HostedEgress::on(
                crate::sandbox::template::HostedEgressTemplate {
                    stream_addr: "10.96.0.10:8089".to_owned(),
                    binding_addr: "10.96.0.11:8087".to_owned(),
                    fence_revision: "rev-1".to_owned(),
                    derp_tls_port: 8443,
                    gateway: crate::sandbox::template::GatewayPeer {
                        namespace: "envoy-gateway".to_owned(),
                        gateway_name: "codewire".to_owned(),
                        gateway_namespace: "prod".to_owned(),
                        port: 443,
                    },
                    gateway_addr: "10.96.0.12:443".to_owned(),
                    derp_addr: "derp.example.com=10.96.0.13:8443".to_owned(),
                    cluster_dns_ip: "10.96.0.10".to_owned(),
                    udp_relay_peers: Vec::new(),
                    oci_mirror_addr: None,
                },
            ),
            standard_runtime: Some(
                StandardRuntime::from_config(
                    &format!("registry.example/pod-runtime@sha256:{}", "a".repeat(64)),
                    &[crate::sandbox::runtime_config::WorkspaceDiskConfig {
                        workspace_image: crate::sandbox::canonical_workspace_runtime_image()
                            .to_owned(),
                        disk_image: format!(
                            "registry.example/workspace-disk@sha256:{}",
                            "b".repeat(64)
                        ),
                        verity_root_hash: "c".repeat(64),
                        verity_salt: "d".repeat(32),
                        dm_verity_root_hash: None,
                        dm_verity_data_blocks: None,
                    }],
                )
                .unwrap()
                .with_arbitrary_images(true),
            ),
            ..Default::default()
        };
        let key = "0000000000000002";
        let pod_name = "cw-ocicache-0000000000000002-build-cafebabe";

        // Even when the cluster defaults standard workspaces to raw Block,
        // oci-pull cache builders stay on Filesystem + ReadWriteOnce without
        // volumeDevices or CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE.
        let fs_objects = render_oci_cache_build_objects(
            &cfg,
            "sandboxes",
            key,
            "docker.io/library/ubuntu:24.04",
            "linstor-local",
            20,
            pod_name,
        )
        .unwrap();
        let fs_pvc_spec = fs_objects.pvc.spec.as_ref().unwrap();
        assert_eq!(fs_pvc_spec.volume_mode, None);
        assert_eq!(
            fs_pvc_spec.access_modes.as_deref(),
            Some(&["ReadWriteOnce".to_owned()][..])
        );
        assert_eq!(
            fs_pvc_spec.storage_class_name.as_deref(),
            Some("linstor-local")
        );
        let fs_ws = &fs_objects.pod.spec.as_ref().unwrap().containers[0];
        assert!(
            fs_ws
                .volume_devices
                .as_deref()
                .unwrap_or_default()
                .is_empty(),
            "OCI cache builder Pod must not declare volumeDevices"
        );
        assert!(
            !fs_ws
                .env
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|e| e.name == "CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE"),
            "OCI cache builder Pod must not set CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE"
        );

        // Seeded OCI warm pool opts also stay Filesystem on workspace_storage_class.
        let render_cfg = KubernetesRenderConfig::from(&cfg);
        let seeded_opts = render_seeded_oci_warm_pool_opts(
            &render_cfg,
            WorkspaceShape {
                cpu_millicores: 2000,
                memory_mib: 4096,
                disk_gib: 120,
            },
            "docker.io/library/ubuntu:24.04",
        )
        .unwrap();
        assert_eq!(
            seeded_opts.standard_storage_layout,
            StandardStorageLayout::Filesystem
        );
        assert_eq!(seeded_opts.workspace_storage_class, "linstor-local");

        cfg.standard_storage_layout = StandardStorageLayout::Filesystem;
        assert_eq!(cfg.effective_standard_storage_class(), "linstor-local");
    }

    #[test]
    fn render_seeded_oci_warm_slot_omits_pool_revision_env_and_matches_env_revision() {
        crate::egress::gateway_check::assume_verified();
        let cfg = SandboxWorkerCfg {
            pod_namespace: "prod".to_owned(),
            coordinator_url: "https://coord.example.com".to_owned(),
            workspace_storage_class: "linstor-local".to_owned(),
            runtime_profile: RUNTIME_PROFILE_STANDARD.to_owned(),
            hosted_egress: crate::egress::own_mode::HostedEgress::on(
                crate::sandbox::template::HostedEgressTemplate {
                    stream_addr: "10.96.0.10:8089".to_owned(),
                    binding_addr: "10.96.0.11:8087".to_owned(),
                    fence_revision: "rev-1".to_owned(),
                    derp_tls_port: 8443,
                    gateway: crate::sandbox::template::GatewayPeer {
                        namespace: "envoy-gateway".to_owned(),
                        gateway_name: "codewire".to_owned(),
                        gateway_namespace: "prod".to_owned(),
                        port: 443,
                    },
                    gateway_addr: "10.96.0.12:443".to_owned(),
                    derp_addr: "derp.example.com=10.96.0.13:8443".to_owned(),
                    cluster_dns_ip: "10.96.0.10".to_owned(),
                    udp_relay_peers: Vec::new(),
                    oci_mirror_addr: None,
                },
            ),
            standard_runtime: Some(
                StandardRuntime::from_config(
                    &format!("registry.example/pod-runtime@sha256:{}", "a".repeat(64)),
                    &[crate::sandbox::runtime_config::WorkspaceDiskConfig {
                        workspace_image: crate::sandbox::canonical_workspace_runtime_image()
                            .to_owned(),
                        disk_image: format!(
                            "registry.example/workspace-disk@sha256:{}",
                            "b".repeat(64)
                        ),
                        verity_root_hash: "c".repeat(64),
                        verity_salt: "d".repeat(32),
                        dm_verity_root_hash: None,
                        dm_verity_data_blocks: None,
                    }],
                )
                .unwrap()
                .with_arbitrary_images(true),
            ),
            ..Default::default()
        };
        let render_cfg = KubernetesRenderConfig::from(&cfg);
        let shape = WorkspaceShape {
            cpu_millicores: 2000,
            memory_mib: 8192,
            disk_gib: 120,
        };
        let canonical = "docker.io/library/ubuntu:24.04";
        let opts = render_seeded_oci_warm_pool_opts(&render_cfg, shape, canonical).unwrap();
        let wanted = crate::runtime::WantedPool {
            configured: crate::sandbox::warm_pool::ConfiguredShape { shape, members: 2 },
            profile: Some(RUNTIME_PROFILE_STANDARD.to_owned()),
            prewarm_browser: false,
            allow_unpinned_images: false,
        };
        let desired =
            crate::runtime::kubernetes::warm_pools::render_pool_from("sandboxes", &opts, &wanted)
                .unwrap();
        let slot = super::super::generate_slot_name(&desired.objects.name).unwrap();
        let objects = super::super::render_direct_slot_objects(
            "sandboxes",
            &desired.objects.name,
            &desired.objects.revision,
            &slot,
            &desired.objects.template,
            None,
        )
        .unwrap();

        let pod_spec = objects.pod.spec.as_ref().unwrap();
        assert_eq!(
            pod_spec.priority_class_name.as_deref(),
            Some(crate::sandbox::template::SANDBOX_PRIORITY_CLASS_NAME)
        );
        let ws = &pod_spec.containers[0];
        let env = ws.env.as_deref().unwrap();
        let find_env = |name: &str| {
            env.iter()
                .find(|e| e.name == name)
                .and_then(|e| e.value.as_deref())
        };
        assert_eq!(find_env("CODEWIRE_IMAGE_SOURCE"), Some("oci-pull"));
        assert_eq!(find_env("CODEWIRE_VM_STATE"), Some("new"));
        assert_eq!(find_env("CODEWIRE_WORKSPACE_INIT"), Some("auto"));
        assert_eq!(find_env("CODEWIRE_WORKSPACE_IMAGE"), Some(canonical));
        assert_eq!(find_env("CODEWIRE_WORKSPACE_POOL_REVISION"), None);
        assert_eq!(find_env(POD_RUNTIME_OCI_PULL_ONLY_ENV), None);
        assert_eq!(
            objects
                .pod
                .metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(crate::sandbox::warm_pool::POOL_REVISION_ANNOTATION))
                .map(String::as_str),
            Some(desired.objects.revision.as_str())
        );
        // Unclaimed warm slot carries no identity labels.
        let labels = objects.pod.metadata.labels.as_ref().unwrap();
        assert!(!labels.contains_key(crate::sandbox::LABEL_ENV_ID));
    }

    #[test]
    fn primary_standard_oci_warm_shape_prefers_default_shape_over_larger_pools() {
        use crate::sandbox::warm_pool::ConfiguredShape;

        let default_shape = WorkspaceShape {
            cpu_millicores: 2000,
            memory_mib: 8192,
            disk_gib: 120,
        };
        let small_large_pool = WorkspaceShape {
            cpu_millicores: 1000,
            memory_mib: 1024,
            disk_gib: 120,
        };
        let browser_pool = WorkspaceShape {
            cpu_millicores: 4000,
            memory_mib: 4096,
            disk_gib: 120,
        };
        let default_custom_disk = WorkspaceShape {
            cpu_millicores: 2000,
            memory_mib: 8192,
            disk_gib: 50,
        };

        // Exact hosted default wins even when other shapes have far more members.
        let selected = primary_standard_oci_warm_shape(
            [
                (
                    ConfiguredShape {
                        shape: small_large_pool,
                        members: 100,
                    },
                    None,
                ),
                (
                    ConfiguredShape {
                        shape: default_shape,
                        members: 8,
                    },
                    None,
                ),
                (
                    ConfiguredShape {
                        shape: browser_pool,
                        members: 16,
                    },
                    None,
                ),
            ],
            RUNTIME_PROFILE_STANDARD,
        );
        assert_eq!(selected, Some(default_shape));

        // Non-standard or zero-member default pools are ignored; default CPU/mem
        // with custom disk still beats a larger non-default pool.
        let selected_custom_disk = primary_standard_oci_warm_shape(
            [
                (
                    ConfiguredShape {
                        shape: default_shape,
                        members: 8,
                    },
                    Some("gvisor"),
                ),
                (
                    ConfiguredShape {
                        shape: default_shape,
                        members: 0,
                    },
                    Some(RUNTIME_PROFILE_STANDARD),
                ),
                (
                    ConfiguredShape {
                        shape: small_large_pool,
                        members: 100,
                    },
                    None,
                ),
                (
                    ConfiguredShape {
                        shape: default_custom_disk,
                        members: 2,
                    },
                    None,
                ),
            ],
            RUNTIME_PROFILE_STANDARD,
        );
        assert_eq!(selected_custom_disk, Some(default_custom_disk));

        // Falls back to the largest active standard pool when no default-shape pool exists.
        let fallback = primary_standard_oci_warm_shape(
            [
                (
                    ConfiguredShape {
                        shape: small_large_pool,
                        members: 10,
                    },
                    None,
                ),
                (
                    ConfiguredShape {
                        shape: browser_pool,
                        members: 16,
                    },
                    None,
                ),
            ],
            RUNTIME_PROFILE_STANDARD,
        );
        assert_eq!(fallback, Some(browser_pool));

        // Returns None when no active standard pool exists.
        assert_eq!(
            primary_standard_oci_warm_shape(
                [(
                    ConfiguredShape {
                        shape: default_shape,
                        members: 8,
                    },
                    Some("gvisor"),
                )],
                RUNTIME_PROFILE_STANDARD,
            ),
            None
        );
    }

    #[test]
    fn oci_cache_refresh_ttl_jitters_deterministically_across_seed_images() {
        use std::collections::BTreeSet;

        use super::super::oci_cache_store::oci_cache_key;

        let seeds = [
            "ubuntu:24.04",
            "alpine:3.21",
            "python:3.12-slim",
            "node:22-slim",
        ];
        let min_ttl = Duration::from_secs(6 * 3600 - (6 * 3600) / 4);
        let max_ttl = Duration::from_secs(6 * 3600);
        let mut ttls = BTreeSet::new();

        for image in seeds {
            let canonical = normalize_public_oci_image(image).unwrap();
            let key = oci_cache_key("prod-sandboxes", "linstor-thin", 20, &canonical);
            let ttl = oci_cache_refresh_ttl(6, &key);
            // Deterministic across repeated calls.
            assert_eq!(ttl, oci_cache_refresh_ttl(6, &key));
            assert!(
                ttl >= min_ttl && ttl <= max_ttl,
                "ttl={ttl:?} out of bounds"
            );
            ttls.insert(ttl);
        }
        // All 4 seeded images get distinct refresh times so they do not expire in lockstep.
        assert_eq!(ttls.len(), seeds.len());
    }

    fn ready_row_fixture(
        cache_key: &str,
        canonical_image: &str,
        built_at: chrono::DateTime<Utc>,
    ) -> OciCacheEntryRow {
        OciCacheEntryRow {
            cache_key: cache_key.to_owned(),
            namespace: "prod".to_owned(),
            canonical_image: canonical_image.to_owned(),
            storage_class: "linstor-local".to_owned(),
            size_gib: 20,
            snapshot_name: format!("cw-ocicache-{cache_key}"),
            storage_node: Some("node-2".to_owned()),
            builder_pod_name: None,
            builder_pvc_name: None,
            state: OciCacheState::Ready.as_str().to_owned(),
            last_used_at: built_at,
            built_at: Some(built_at),
            failure_count: 0,
            created_at: built_at,
            updated_at: built_at,
            refresh_state: None,
            refresh_snapshot_name: None,
            refresh_storage_node: None,
            refresh_pod_name: None,
            refresh_pvc_name: None,
            refresh_started_at: None,
            retiring_snapshot_name: None,
        }
    }

    #[test]
    fn blue_green_refresh_plan_keeps_ready_entry_active_across_all_phases() {
        use chrono::TimeDelta;

        let now = Utc::now();
        let cache_key = "0000000000000001";
        let ttl_secs = i64::try_from(oci_cache_refresh_ttl(6, cache_key).as_secs()).unwrap();

        let fresh = ready_row_fixture(
            cache_key,
            "docker.io/library/ubuntu:24.04",
            now - TimeDelta::seconds(ttl_secs - 1),
        );
        assert!(!is_oci_cache_entry_stale(&fresh, 6, now));
        assert_eq!(
            plan_ready_entry_refresh(&fresh, 6, now).unwrap(),
            ReadyRefreshAction::KeepReady
        );

        // Stale tag-only entry queues blue-green replacement while remaining ready.
        let mut stale = ready_row_fixture(
            cache_key,
            "docker.io/library/ubuntu:24.04",
            now - TimeDelta::seconds(ttl_secs + 1),
        );
        assert!(is_oci_cache_entry_stale(&stale, 6, now));
        assert_eq!(
            plan_ready_entry_refresh(&stale, 6, now).unwrap(),
            ReadyRefreshAction::QueueBlueGreenRefresh
        );

        // In-flight building / snapshotting advance without evicting the active snapshot.
        let replacement = generate_oci_cache_refresh_snapshot_name(&stale.snapshot_name);
        assert_ne!(replacement, stale.snapshot_name);
        assert!(super::super::oci_cache_store::is_oci_cache_snapshot_name(
            &replacement
        ));
        stale.refresh_state = Some(OciCacheRefreshState::Building.as_str().to_owned());
        stale.refresh_snapshot_name = Some(replacement.clone());
        assert_eq!(
            plan_ready_entry_refresh(&stale, 6, now).unwrap(),
            ReadyRefreshAction::AdvanceRefreshBuilding
        );

        stale.refresh_state = Some(OciCacheRefreshState::Snapshotting.as_str().to_owned());
        assert_eq!(
            plan_ready_entry_refresh(&stale, 6, now).unwrap(),
            ReadyRefreshAction::AdvanceRefreshSnapshotting
        );

        // Once swapped and retiring old snapshot, do not queue another refresh until retired.
        stale.refresh_state = None;
        stale.refresh_snapshot_name = None;
        stale.retiring_snapshot_name = Some(stale.snapshot_name.clone());
        stale.snapshot_name = replacement;
        assert_eq!(
            plan_ready_entry_refresh(&stale, 6, now).unwrap(),
            ReadyRefreshAction::KeepReady
        );

        // Digest-pinned images never refresh even when older than refresh_hours.
        let digest_pinned = ready_row_fixture(
            "0000000000000002",
            &format!("docker.io/library/ubuntu@sha256:{}", "a".repeat(64)),
            now - chrono::Duration::hours(24),
        );
        assert_eq!(
            plan_ready_entry_refresh(&digest_pinned, 6, now).unwrap(),
            ReadyRefreshAction::KeepReady
        );
    }

    #[test]
    fn collect_recorded_names_and_unrecorded_orphan_predicate() {
        let now = Utc::now();
        let mut row = ready_row_fixture("0000000000000001", "docker.io/library/ubuntu:24.04", now);
        row.builder_pod_name = Some("cw-ocicache-0000000000000001-build-aaaaaaaa".to_owned());
        row.builder_pvc_name =
            Some("cw-ocicache-0000000000000001-build-aaaaaaaa-workspace".to_owned());
        row.refresh_pod_name = Some("cw-ocicache-0000000000000001-build-bbbbbbbb".to_owned());
        row.refresh_pvc_name =
            Some("cw-ocicache-0000000000000001-build-bbbbbbbb-workspace".to_owned());
        row.refresh_snapshot_name = Some("cw-ocicache-ffffffffffffffff".to_owned());
        row.retiring_snapshot_name = Some("cw-ocicache-eeeeeeeeeeeeeeee".to_owned());

        let recorded = collect_recorded_oci_cache_names(&[row]);
        assert!(
            recorded
                .pods
                .contains("cw-ocicache-0000000000000001-build-aaaaaaaa")
        );
        assert!(
            recorded
                .pods
                .contains("cw-ocicache-0000000000000001-build-bbbbbbbb")
        );
        assert!(
            recorded
                .pvcs
                .contains("cw-ocicache-0000000000000001-build-aaaaaaaa-workspace")
        );
        assert!(
            recorded
                .pvcs
                .contains("cw-ocicache-0000000000000001-build-bbbbbbbb-workspace")
        );
        assert!(recorded.snapshots.contains("cw-ocicache-0000000000000001"));
        assert!(recorded.snapshots.contains("cw-ocicache-ffffffffffffffff"));
        assert!(recorded.snapshots.contains("cw-ocicache-eeeeeeeeeeeeeeee"));

        let now_ts = Timestamp::now();
        let old_ts = Time(now_ts - k8s_openapi::jiff::SignedDuration::from_secs(65));
        let fresh_ts = Time(now_ts - k8s_openapi::jiff::SignedDuration::from_secs(15));
        let labels = BTreeMap::from([
            (MANAGED_BY_LABEL.to_owned(), MANAGED_BY_CODEWIRE.to_owned()),
            (LABEL_TYPE.to_owned(), OCI_CACHE_BUILD_TYPE.to_owned()),
        ]);

        // Unrecorded cw-ocicache-* object past grace with matching labels -> orphan.
        assert!(is_unrecorded_oci_cache_orphan(
            "cw-ocicache-0000000000000001-build-cccccccc-workspace",
            Some(&labels),
            false,
            Some(&old_ts),
            &recorded.pvcs,
            now_ts,
        ));
        // Recorded object -> never swept.
        assert!(!is_unrecorded_oci_cache_orphan(
            "cw-ocicache-0000000000000001-build-aaaaaaaa-workspace",
            Some(&labels),
            false,
            Some(&old_ts),
            &recorded.pvcs,
            now_ts,
        ));
        // Within 60s grace -> never swept.
        assert!(!is_unrecorded_oci_cache_orphan(
            "cw-ocicache-0000000000000001-build-cccccccc-workspace",
            Some(&labels),
            false,
            Some(&fresh_ts),
            &recorded.pvcs,
            now_ts,
        ));
        // Already deleting -> never swept again.
        assert!(!is_unrecorded_oci_cache_orphan(
            "cw-ocicache-0000000000000001-build-cccccccc-workspace",
            Some(&labels),
            true,
            Some(&old_ts),
            &recorded.pvcs,
            now_ts,
        ));
        // Non-ocicache prefix or missing/wrong labels -> never swept.
        assert!(!is_unrecorded_oci_cache_orphan(
            "cw-snap-0000000000000001",
            Some(&labels),
            false,
            Some(&old_ts),
            &recorded.snapshots,
            now_ts,
        ));
        assert!(!is_unrecorded_oci_cache_orphan(
            "cw-ocicache-9999999999999999",
            None,
            false,
            Some(&old_ts),
            &recorded.snapshots,
            now_ts,
        ));
    }
}
