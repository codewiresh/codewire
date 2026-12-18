//! Warm-pool rendering, RuntimeClass/node budget helpers, image-cache gating,
//! and leftover legacy `SandboxWarmPool` / `SandboxTemplate` draining.
//!
//! Direct warm-Pod pools (`sandbox::direct_pool::reconciler`) own all active
//! warm capacity. This module retains the shared pool rendering, RuntimeClass
//! overhead, node budget, and image-cache gate helpers alongside
//! [`drain_legacy_pools`], which drains and removes any remaining legacy
//! `SandboxWarmPool` / `SandboxTemplate` objects once no `SandboxClaim` or
//! `Sandbox` references them.

pub(crate) mod plan;

use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::node::v1::RuntimeClass;
use kube::api::{
    Api, ApiResource, DeleteParams, DynamicObject, ListParams, PostParams, Preconditions,
};
use kube::core::GroupVersionKind;
use serde_json::Value;

use super::super::{PoolPass, WantedPool, WantedPools};
use super::rendering::KubernetesRenderConfig;
use crate::sandbox::image_cache::IMAGE_CACHE_NAME;
pub(crate) use crate::sandbox::warm_pool::DesiredPool;
use crate::sandbox::warm_pool::{
    MEMBER_POOL_LABEL, TEMPLATE_REF_HASH_LABEL, is_warm_pool_name, pod_template_images,
    pool_label_selector,
};
use crate::sandbox::{CRD_VERSION, EXTENSIONS_GROUP, SANDBOX_GROUP};
pub use plan::{
    Budget, ClassOverheads, DrainWrite, HostMemorySample, MAX_AGE_ROTATIONS_PER_POOL_PER_PASS,
    MAX_HOST_MEMORY_PSI_FULL_AVG10, MAX_HOST_MEMORY_PSI_SOME_AVG10,
    MAX_HOST_MEMORY_RSS_PERCENT_WITH_WARM_POOL, MAX_TOTAL_NODE_PERCENT_WITH_WARM_POOL,
    MEMBER_MAX_AGE_JITTER, Reservation, age_rotation_drain_count, available_pool_budget,
    available_pool_budget_with_host_memory, budget_after, clamp_members, deterministic_jitter,
    host_memory_headroom_bytes, host_memory_psi_pressured, host_memory_rss_pressured,
    image_cache_warm, member_max_age_for_slot, member_reservation, node_budget,
    node_memory_pressured, node_unfit, plan_legacy_drain, pod_overhead, pod_reservation,
    quantity_millis, quantity_units, settle_budget, settle_effective_budget,
};

/// The wanted pools as this driver renders them: template/pool objects and
/// the share of the smallest runtime node they may reserve together.
#[derive(Clone, Debug, PartialEq)]
pub struct RenderedPools {
    pub pools: Vec<DesiredPool>,
    pub max_node_percent: u8,
    pub image_cache_namespace: Option<String>,
    pub draining: bool,
}

/// Render one wanted pool, exactly as configuration rendered it before
/// #3628 PR 5c.
pub fn render_pool(
    config: &KubernetesRenderConfig,
    namespace: &str,
    wanted: &WantedPool,
) -> anyhow::Result<DesiredPool> {
    render_pool_from(
        namespace,
        &config.pool_for_profile_and_preload(
            wanted.configured.shape,
            wanted.profile.as_deref(),
            wanted.prewarm_browser,
        )?,
        wanted,
    )
}

/// Render one wanted pool from the options `opts` of its shape.
pub fn render_pool_from(
    namespace: &str,
    opts: &crate::sandbox::template::TemplateOpts,
    wanted: &WantedPool,
) -> anyhow::Result<DesiredPool> {
    Ok(DesiredPool {
        objects: crate::sandbox::warm_pool::render_warm_pool(
            namespace,
            opts,
            wanted.configured.members,
            wanted.allow_unpinned_images,
        )?,
        configured: wanted.configured,
    })
}

/// Render every wanted pool, in their order.
pub fn render(
    config: &KubernetesRenderConfig,
    namespace: &str,
    wanted: &WantedPools,
) -> anyhow::Result<RenderedPools> {
    Ok(RenderedPools {
        pools: wanted
            .pools
            .iter()
            .map(|pool| render_pool(config, namespace, pool))
            .collect::<anyhow::Result<_>>()?,
        max_node_percent: wanted.max_host_percent,
        image_cache_namespace: wanted.image_cache_namespace.clone(),
        draining: wanted.draining,
    })
}

/// Every image the pools run or mount.
pub(crate) fn images(wanted: &RenderedPools) -> Vec<&str> {
    let mut images: Vec<&str> = Vec::new();
    for pool in &wanted.pools {
        for image in pod_template_images(&pool.objects.template["spec"]["podTemplate"]["spec"]) {
            if !images.contains(&image) {
                images.push(image);
            }
        }
    }
    images
}

/// The RuntimeClasses the pools render, once each, in configuration order.
/// They share this replica's runtime profile; a commodity pool's class is its
/// memory tier's.
pub fn runtime_classes(wanted: &RenderedPools) -> Vec<&str> {
    let mut classes: Vec<&str> = Vec::new();
    for pool in &wanted.pools {
        let class = pool
            .objects
            .template
            .pointer("/spec/podTemplate/spec/runtimeClassName")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty());
        if let Some(class) = class
            && !classes.contains(&class)
        {
            classes.push(class);
        }
    }
    classes
}

/// The fixed overhead of each named RuntimeClass, and the nodes the first
/// one schedules to. The commodity tiers differ only in overhead, so the
/// first class's nodes are every tier's.
pub async fn read_runtime_classes(
    client: &kube::Client,
    names: &[&str],
) -> kube::Result<(ClassOverheads, BTreeMap<String, String>)> {
    let api = Api::<RuntimeClass>::all(client.clone());
    let mut overheads = ClassOverheads::new();
    let mut node_selector = None;
    for name in names {
        let class = api.get(name).await?;
        let overhead = class
            .overhead
            .and_then(|overhead| overhead.pod_fixed)
            .unwrap_or_default()
            .into_iter()
            .map(|(resource, quantity)| (resource, quantity.0))
            .collect();
        overheads.insert((*name).to_owned(), overhead);
        node_selector.get_or_insert_with(|| {
            class
                .scheduling
                .and_then(|scheduling| scheduling.node_selector)
                .unwrap_or_default()
        });
    }
    Ok((overheads, node_selector.unwrap_or_default()))
}

fn dynamic(
    client: &kube::Client,
    namespace: &str,
    group: &str,
    kind: &str,
    plural: &str,
) -> Api<DynamicObject> {
    let gvk = GroupVersionKind::gvk(group, CRD_VERSION, kind);
    Api::namespaced_with(
        client.clone(),
        namespace,
        &ApiResource::from_gvk_with_plural(&gvk, plural),
    )
}

fn by_name(objects: Vec<DynamicObject>) -> BTreeMap<String, DynamicObject> {
    objects
        .into_iter()
        .filter_map(|object| {
            let name = object.metadata.name.clone()?;
            is_warm_pool_name(&name).then_some((name, object))
        })
        .collect()
}

pub fn selector_of(labels: &BTreeMap<String, String>) -> String {
    labels
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Drain and remove any leftover legacy `SandboxWarmPool` and
/// `SandboxTemplate` objects in `namespace`.
///
/// Short-circuits with `PoolPass::Unchanged` (avoiding Sandbox/SandboxClaim
/// list calls) when no managed `cw-pool-*` `SandboxWarmPool` or
/// `SandboxTemplate` objects remain.
pub(super) async fn drain_legacy_pools(
    client: &kube::Client,
    namespace: &str,
) -> anyhow::Result<PoolPass> {
    let templates_api = dynamic(
        client,
        namespace,
        EXTENSIONS_GROUP,
        "SandboxTemplate",
        "sandboxtemplates",
    );
    let pools_api = dynamic(
        client,
        namespace,
        EXTENSIONS_GROUP,
        "SandboxWarmPool",
        "sandboxwarmpools",
    );
    let pool_selector = ListParams::default().labels(&pool_label_selector());
    let pools = by_name(pools_api.list(&pool_selector).await?.items);
    let templates = by_name(templates_api.list(&pool_selector).await?.items);
    if pools.is_empty() && templates.is_empty() {
        return Ok(PoolPass::Unchanged);
    }

    let sandboxes_api = dynamic(client, namespace, SANDBOX_GROUP, "Sandbox", "sandboxes");
    let members = sandboxes_api
        .list(&ListParams::default().labels(MEMBER_POOL_LABEL))
        .await?
        .items;
    let template_users: BTreeSet<String> = sandboxes_api
        .list(&ListParams::default().labels(TEMPLATE_REF_HASH_LABEL))
        .await?
        .items
        .into_iter()
        .filter_map(|sandbox| {
            sandbox
                .metadata
                .labels?
                .get(TEMPLATE_REF_HASH_LABEL)
                .cloned()
        })
        .collect();
    let referenced_pools: BTreeSet<String> = dynamic(
        client,
        namespace,
        EXTENSIONS_GROUP,
        "SandboxClaim",
        "sandboxclaims",
    )
    .list(&ListParams::default())
    .await?
    .items
    .into_iter()
    .filter_map(|claim| {
        claim
            .data
            .pointer("/spec/warmPoolRef/name")
            .and_then(Value::as_str)
            .map(str::to_owned)
    })
    .collect();

    let writes = plan_legacy_drain(
        &templates,
        &pools,
        &members,
        &referenced_pools,
        &template_users,
    );
    let mut result = PoolPass::Unchanged;
    for write in writes {
        match execute_drain(&templates_api, &pools_api, &sandboxes_api, &write).await {
            Ok(()) => {
                result = PoolPass::Wrote;
                log_drain_write(&write);
            }
            Err(WriteError::Conflict) => {
                tracing::info!(
                    write = drain_write_kind(&write),
                    name = drain_write_name(&write),
                    "warm pools: legacy object changed after observation; re-planning next pass"
                );
                return Ok(PoolPass::Conflict);
            }
            Err(WriteError::Other(error)) => {
                return Err(error.context(format!(
                    "warm pools: legacy drain {} {}",
                    drain_write_kind(&write),
                    drain_write_name(&write)
                )));
            }
        }
    }
    Ok(result)
}

/// A2b's gate: whether every cacheable pool image is held and rolled out,
/// read where the cache's writer writes it. With the cache disabled (Kind)
/// it is open without a read.
pub(crate) async fn image_cache_gate(
    client: &kube::Client,
    wanted: &RenderedPools,
) -> anyhow::Result<bool> {
    let Some(namespace) = wanted.image_cache_namespace.as_deref() else {
        return Ok(true);
    };
    let daemon_set = dynamic_daemon_sets(client, namespace)
        .get_opt(IMAGE_CACHE_NAME)
        .await?
        .map(serde_json::to_value)
        .transpose()?;
    Ok(image_cache_warm(daemon_set.as_ref(), &images(wanted)))
}

fn dynamic_daemon_sets(client: &kube::Client, namespace: &str) -> Api<DynamicObject> {
    let gvk = GroupVersionKind::gvk("apps", "v1", "DaemonSet");
    Api::namespaced_with(
        client.clone(),
        namespace,
        &ApiResource::from_gvk_with_plural(&gvk, "daemonsets"),
    )
}

enum WriteError {
    Conflict,
    Other(anyhow::Error),
}

impl From<kube::Error> for WriteError {
    fn from(error: kube::Error) -> Self {
        match error {
            kube::Error::Api(status) if status.code == 409 => Self::Conflict,
            other => Self::Other(other.into()),
        }
    }
}

fn guarded(uid: &str, resource_version: &str) -> DeleteParams {
    DeleteParams {
        preconditions: Some(Preconditions {
            uid: Some(uid.to_owned()),
            resource_version: Some(resource_version.to_owned()),
        }),
        ..DeleteParams::default()
    }
}

/// A guarded delete that finds the object already gone succeeded.
fn absent_ok<T>(result: Result<T, kube::Error>) -> Result<(), WriteError> {
    match result {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(status)) if status.code == 404 => Ok(()),
        Err(error) => Err(error.into()),
    }
}

async fn execute_drain(
    templates: &Api<DynamicObject>,
    pools: &Api<DynamicObject>,
    sandboxes: &Api<DynamicObject>,
    write: &DrainWrite,
) -> Result<(), WriteError> {
    match write {
        DrainWrite::ScalePoolZero { name, body } => {
            let object: DynamicObject = serde_json::from_value(body.clone())
                .map_err(|error| WriteError::Other(error.into()))?;
            pools.replace(name, &PostParams::default(), &object).await?;
        }
        DrainWrite::DeleteMember {
            name,
            uid,
            resource_version,
            ..
        } => absent_ok(
            sandboxes
                .delete(name, &guarded(uid, resource_version))
                .await,
        )?,
        DrainWrite::DeletePool {
            name,
            uid,
            resource_version,
        } => absent_ok(pools.delete(name, &guarded(uid, resource_version)).await)?,
        DrainWrite::DeleteTemplate {
            name,
            uid,
            resource_version,
        } => absent_ok(
            templates
                .delete(name, &guarded(uid, resource_version))
                .await,
        )?,
    }
    Ok(())
}

const fn drain_write_kind(write: &DrainWrite) -> &'static str {
    match write {
        DrainWrite::ScalePoolZero { .. } => "scale pool to zero",
        DrainWrite::DeleteMember { .. } => "delete member",
        DrainWrite::DeletePool { .. } => "delete pool",
        DrainWrite::DeleteTemplate { .. } => "delete template",
    }
}

fn drain_write_name(write: &DrainWrite) -> &str {
    match write {
        DrainWrite::ScalePoolZero { name, .. }
        | DrainWrite::DeleteMember { name, .. }
        | DrainWrite::DeletePool { name, .. }
        | DrainWrite::DeleteTemplate { name, .. } => name,
    }
}

fn log_drain_write(write: &DrainWrite) {
    match write {
        DrainWrite::DeleteMember { pool, name, .. } => {
            tracing::info!(
                pool = %pool,
                member = %name,
                "warm pools: deleted an unclaimed legacy member"
            );
        }
        _ => tracing::info!(
            write = drain_write_kind(write),
            name = drain_write_name(write),
            "warm pools: legacy drain write applied"
        ),
    }
}

#[cfg(test)]
mod tests;
