//! Direct warm-Pod pool object rendering and slot naming (#7060).
//!
//! Orchestration manages warm workspace Pods and their 1:1 workspace PVCs
//! directly in the sandbox namespace instead of routing through
//! `SandboxWarmPool` / `SandboxClaim`.

pub mod attest;
pub mod blank_pvc;
pub mod blank_pvc_store;
pub mod cell_pool_db;
pub(crate) mod host_memory;
pub mod node_balance;
pub mod oci_cache;
pub mod oci_cache_store;
pub mod orphan_sweeper;
pub mod reconciler;
pub mod snapshot_prebind;
pub mod snapshot_standby;
pub mod snapshot_standby_store;
pub mod store;
#[cfg(test)]
mod tests;
mod warming_policy;

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{
    Affinity, EnvVar, NodeAffinity, NodeSelector, NodeSelectorRequirement, NodeSelectorTerm,
    PersistentVolumeClaim, Pod,
};
use serde_json::{Value, json};

use crate::sandbox::template::{
    MOUNT_WORKSPACE_CONTAINER, RUNTIME_CLASS_GVISOR, RUNTIME_PROFILE_GVISOR,
};
use crate::sandbox::warm_pool::{
    POOL_REVISION_ANNOTATION, WARM_POOL_NAME_PREFIX, is_warm_pool_name,
};
use crate::sandbox::{
    DIRECT_CLAIM_PREFIX, DIRECT_WARM_POOL_LABEL, LABEL_CLAIMED, LABEL_ENV_ID,
    LABEL_OPERATION_GENERATION, LABEL_ORG_ID, LABEL_TYPE, MIGRATION_TARGET_LABEL,
    RUNTIME_PROFILE_LABEL,
};

/// Slot name prefix pinned by `codewire-orchestration-direct-warm-pool` VAP.
pub const DIRECT_SLOT_PREFIX: &str = "cw-dpool-";

/// Maximum members per direct warm-Pod pool shape (supports Burst-100+ pools).
pub const MAX_DIRECT_POOL_MEMBERS: i32 = 256;

pub(crate) const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
pub(crate) const MANAGED_BY_CODEWIRE: &str = "codewire";
const WORKSPACE_VOLUME_NAME: &str = "workspace";
const EGRESS_MODE_LABEL: &str = "codewire.sh/egress";

/// Label marking a confidential SEV-SNP Pod or raw Block PVC (`#7414`).
pub const ISOLATION_TIER_LABEL: &str = "codewire.sh/isolation-tier";
pub const ISOLATION_TIER_CONFIDENTIAL: &str = "confidential";

/// Whether a direct workspace PVC carries labels matching one of the three
/// Codewire-managed direct PVC shapes:
/// 1. Standard direct pool/cold PVC (`codewire.sh/direct-warm-pool` set),
/// 2. Pre-provisioned blank-pool PVC (`cw-bpool-*`, `managed-by=codewire`,
///    `codewire.sh/type=blank-pvc-pool`),
/// 3. Confidential direct PVC (`cw-dpool-*`, `managed-by=codewire`,
///    `codewire.sh/isolation-tier=confidential`).
pub fn has_valid_direct_workspace_pvc_labels(
    pvc_name: &str,
    labels: &BTreeMap<String, String>,
) -> bool {
    if labels.contains_key(DIRECT_WARM_POOL_LABEL) {
        return true;
    }
    let managed_by_codewire =
        labels.get(MANAGED_BY_LABEL).map(String::as_str) == Some(MANAGED_BY_CODEWIRE);
    if !managed_by_codewire {
        return false;
    }
    let is_blank_pool_pvc = blank_pvc::is_blank_pvc_name(pvc_name)
        && labels.get(LABEL_TYPE).map(String::as_str) == Some(blank_pvc::BLANK_PVC_TYPE);
    let is_confidential_direct_pvc = pvc_name.starts_with(DIRECT_SLOT_PREFIX)
        && labels.get(ISOLATION_TIER_LABEL).map(String::as_str)
            == Some(ISOLATION_TIER_CONFIDENTIAL);
    is_blank_pool_pvc || is_confidential_direct_pvc
}

/// Synthetic `sandbox_claim_name` recorded for a direct warm-Pod environment.
pub fn direct_claim_name(env_id: &str) -> String {
    format!("{DIRECT_CLAIM_PREFIX}{env_id}")
}

/// Whether `claim_name` identifies a direct warm-Pod environment.
pub fn is_direct_claim_name(claim_name: &str) -> bool {
    claim_name.starts_with(DIRECT_CLAIM_PREFIX)
}

/// Synthetic pool label `cw-pool-<cpu>m-<mem>mi-<disk>gi-<h8>` for a direct
/// cold, custom-image, or snapshot-restore Pod + PVC pair (#7414).
///
/// Matches the exact `is_warm_pool_name` / VAP pattern so direct cold Pods
/// reuse the static `cw-direct-warm-pool` / `cw-direct-warm-claimed`
/// NetworkPolicies and the unified `lifecycle/direct.rs` stop/start/delete path.
pub fn cold_pool_name(
    shape: crate::sandbox::warm_pool::WorkspaceShape,
    revision: &str,
) -> anyhow::Result<String> {
    anyhow::ensure!(
        shape.cpu_millicores > 0 && shape.memory_mib > 0 && shape.disk_gib > 0,
        "direct cold pool shape must have positive cpu/memory/disk dimensions"
    );
    anyhow::ensure!(
        revision.len() == 64
            && revision
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "direct cold pool revision must be 64 lowercase hex characters"
    );
    let name = format!(
        "{WARM_POOL_NAME_PREFIX}{}m-{}mi-{}gi-{}",
        shape.cpu_millicores,
        shape.memory_mib,
        shape.disk_gib,
        &revision[..8]
    );
    anyhow::ensure!(
        is_warm_pool_name(&name),
        "rendered direct cold pool name {name:?} is invalid"
    );
    Ok(name)
}

/// Build the exact slot name `cw-dpool-<cpu>m-<mem>mi-<disk>gi-<h8>-<rand8>`
/// from a validated `cw-pool-...` name and an 8-character lowercase hex suffix.
pub fn slot_name(pool_name: &str, rand_hex8: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        is_warm_pool_name(pool_name),
        "direct warm pool name {pool_name:?} is not a valid cw-pool- name"
    );
    anyhow::ensure!(
        rand_hex8.len() == 8
            && rand_hex8
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "direct warm pool slot suffix {rand_hex8:?} must be 8 lowercase hex characters"
    );
    let suffix = pool_name
        .strip_prefix(WARM_POOL_NAME_PREFIX)
        .expect("validated by is_warm_pool_name");
    Ok(format!("{DIRECT_SLOT_PREFIX}{suffix}-{rand_hex8}"))
}

/// Generate a fresh slot name with 8 random lowercase hex characters.
pub fn generate_slot_name(pool_name: &str) -> anyhow::Result<String> {
    let raw = uuid::Uuid::new_v4().simple().to_string();
    slot_name(pool_name, &raw[..8])
}

/// 1:1 workspace PVC name tied to `slot` by the Pod and PVC admission policies.
pub fn slot_pvc_name(slot: &str) -> String {
    format!("{slot}-workspace")
}

/// Rewrites the `workspace` PVC volume's `claimName` on a rendered direct
/// warm-pool Pod so it mounts a leased pre-provisioned `cw-bpool-*` PVC
/// instead of creating a fresh `<slot>-workspace` PVC.
pub(crate) fn set_pod_workspace_pvc_claim_name(
    pod: &mut Pod,
    claim_name: &str,
) -> anyhow::Result<()> {
    let volumes = pod
        .spec
        .as_mut()
        .and_then(|spec| spec.volumes.as_mut())
        .ok_or_else(|| anyhow::anyhow!("rendered direct warm-pool Pod missing volumes"))?;
    let pvc_source = volumes
        .iter_mut()
        .find(|v| v.name == "workspace")
        .and_then(|v| v.persistent_volume_claim.as_mut())
        .ok_or_else(|| {
            anyhow::anyhow!("rendered direct warm-pool Pod missing workspace PVC volume")
        })?;
    pvc_source.claim_name = claim_name.to_owned();
    Ok(())
}

/// Identity stamped onto a direct warm-Pod at Start-from-stopped recreation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartIdentity<'a> {
    pub environment_id: &'a str,
    pub organization_id: &'a str,
    pub operation_generation: i64,
}

/// Rendered direct warm-Pod slot pair (PVC + Pod) matching both admission policies.
#[derive(Clone, Debug)]
pub struct DirectSlotObjects {
    pub slot_name: String,
    pub pvc_name: String,
    pub pvc: PersistentVolumeClaim,
    pub pod: Pod,
}

/// Render the exact 1:1 PVC (`<slot>-workspace`) and Pod (`<slot>`) from a
/// rendered identity-free warm-pool `SandboxTemplate` object (`WarmPoolObjects.template`).
///
/// When `start_identity` is `None`, renders pool mode (unlabeled, `new`/`new-subfolder`,
/// `CODEWIRE_VM_STATE=new`). When `Some`, renders Start-from-stopped mode (all 3
/// identity labels stamped at creation, `existing`/`existing-subfolder`,
/// `CODEWIRE_VM_STATE=existing`).
pub fn render_direct_slot_objects(
    namespace: &str,
    pool_name: &str,
    pool_revision: &str,
    slot: &str,
    template: &Value,
    start_identity: Option<StartIdentity<'_>>,
) -> anyhow::Result<DirectSlotObjects> {
    let force_existing_volume = start_identity.is_some();
    render_direct_slot_objects_inner(
        namespace,
        pool_name,
        pool_revision,
        slot,
        template,
        start_identity,
        force_existing_volume,
    )
}

/// Render the exact 1:1 PVC (`<slot>-workspace`) and Pod (`<slot>`) for a direct
/// cold create, custom-image (`oci-pull`) create, or snapshot-restore / ephemeral-fork
/// create (#7414).
///
/// Unlike [`render_direct_slot_objects`] in Start-from-stopped mode, this stamps
/// all 3 environment identity labels at creation while preserving the template's
/// own volume state (`new` for fresh cold/custom-image creates, `existing` +
/// `VolumeSnapshot` `dataSource` + optional `CODEWIRE_VM_RESTORE_GENERATION` for
/// snapshot restores and ephemeral forks).
pub fn render_direct_cold_slot_objects(
    namespace: &str,
    pool_name: &str,
    pool_revision: &str,
    slot: &str,
    template: &Value,
    identity: StartIdentity<'_>,
) -> anyhow::Result<DirectSlotObjects> {
    render_direct_slot_objects_inner(
        namespace,
        pool_name,
        pool_revision,
        slot,
        template,
        Some(identity),
        false,
    )
}

fn render_direct_slot_objects_inner(
    namespace: &str,
    pool_name: &str,
    pool_revision: &str,
    slot: &str,
    template: &Value,
    start_identity: Option<StartIdentity<'_>>,
    force_existing_volume: bool,
) -> anyhow::Result<DirectSlotObjects> {
    anyhow::ensure!(
        is_warm_pool_name(pool_name),
        "direct slot pool_name {pool_name:?} is invalid"
    );
    let expected_prefix = format!(
        "{DIRECT_SLOT_PREFIX}{}-",
        pool_name
            .strip_prefix(WARM_POOL_NAME_PREFIX)
            .expect("validated by is_warm_pool_name")
    );
    let suffix = slot.strip_prefix(&expected_prefix).ok_or_else(|| {
        anyhow::anyhow!("direct slot name {slot:?} does not match pool {pool_name:?}")
    })?;
    anyhow::ensure!(
        suffix.len() == 8
            && suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "direct slot name {slot:?} must end with 8 lowercase hex characters"
    );
    let pvc_name = slot_pvc_name(slot);

    let vct_spec = template
        .pointer("/spec/volumeClaimTemplates/0/spec")
        .ok_or_else(|| anyhow::anyhow!("warm pool template missing volumeClaimTemplates[0].spec"))?
        .clone();

    let mut pod_spec = template
        .pointer("/spec/podTemplate/spec")
        .ok_or_else(|| anyhow::anyhow!("warm pool template missing podTemplate.spec"))?
        .clone();

    let is_confidential = pod_spec.get("runtimeClassName").and_then(Value::as_str)
        == Some(crate::sandbox::template::RUNTIME_CLASS_CONFIDENTIAL);
    anyhow::ensure!(
        !is_confidential || start_identity.is_some(),
        "confidential direct Pods are never pooled"
    );

    let pvc_labels = if is_confidential {
        json!({
            MANAGED_BY_LABEL: MANAGED_BY_CODEWIRE,
            ISOLATION_TIER_LABEL: ISOLATION_TIER_CONFIDENTIAL,
        })
    } else {
        json!({
            MANAGED_BY_LABEL: MANAGED_BY_CODEWIRE,
            DIRECT_WARM_POOL_LABEL: pool_name,
        })
    };
    let pvc_json = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": pvc_name,
            "namespace": namespace,
            "labels": pvc_labels,
        },
        "spec": vct_spec,
    });
    let pvc: PersistentVolumeClaim = serde_json::from_value(pvc_json)
        .map_err(|err| anyhow::anyhow!("deserialize direct warm-pool PVC {pvc_name}: {err}"))?;

    attach_workspace_pvc_volume(&mut pod_spec, &pvc_name)?;
    // Kyverno's `standard-runtime-pod-shape` classifies any Pod carrying
    // `CODEWIRE_WORKSPACE_POOL_REVISION` as a warm-pool member and forbids
    // `oci-pull` on warm-pool Pods. Standard `oci-pull` direct Pods (including
    // seeded OCI cache warm-pool slots, which keep their revision in the Pod
    // annotation) and per-environment confidential Pods omit that env var.
    if is_standard_oci_pull_pod_spec(&pod_spec) || (start_identity.is_some() && is_confidential) {
        strip_workspace_pool_revision_env(&mut pod_spec)?;
    } else {
        ensure_workspace_pool_revision_env(&mut pod_spec, pool_revision)?;
    }
    if force_existing_volume {
        switch_pod_spec_to_existing_volume(&mut pod_spec);
    }
    if start_identity.is_none() && !is_confidential {
        attach_warm_pool_topology_spread(&mut pod_spec, pool_name)?;
    } else if let Some(id) = start_identity.as_ref()
        && !force_existing_volume
        && !is_snapshot_restore_vct(&vct_spec)
    {
        attach_org_topology_spread(&mut pod_spec, id.organization_id)?;
    }

    let mut labels = BTreeMap::new();
    labels.insert(MANAGED_BY_LABEL.to_owned(), MANAGED_BY_CODEWIRE.to_owned());
    labels.insert(LABEL_TYPE.to_owned(), "workspace".to_owned());
    if is_confidential {
        // Confidential direct Pods deliberately omit `codewire.sh/direct-warm-pool`
        // so the static warm-pool/claimed NetworkPolicies (which allow world UDP
        // 31000 and omit Trustee KBS egress) never select them; they are governed
        // exclusively by their per-environment `cw-daemon-net-<env>` NetworkPolicy.
        labels.insert(
            ISOLATION_TIER_LABEL.to_owned(),
            ISOLATION_TIER_CONFIDENTIAL.to_owned(),
        );
    } else {
        labels.insert(DIRECT_WARM_POOL_LABEL.to_owned(), pool_name.to_owned());
        if pod_spec.get("runtimeClassName").and_then(Value::as_str) == Some(RUNTIME_CLASS_GVISOR) {
            labels.insert(
                RUNTIME_PROFILE_LABEL.to_owned(),
                RUNTIME_PROFILE_GVISOR.to_owned(),
            );
        }
    }
    if let Some(egress_mode) = template
        .pointer("/spec/podTemplate/metadata/labels")
        .and_then(|m| m.get(EGRESS_MODE_LABEL))
        .and_then(Value::as_str)
    {
        labels.insert(EGRESS_MODE_LABEL.to_owned(), egress_mode.to_owned());
    }
    if let Some(id) = start_identity {
        if !is_confidential {
            labels.insert(LABEL_CLAIMED.to_owned(), "true".to_owned());
        }
        labels.insert(LABEL_ENV_ID.to_owned(), id.environment_id.to_owned());
        labels.insert(LABEL_ORG_ID.to_owned(), id.organization_id.to_owned());
        labels.insert(
            LABEL_OPERATION_GENERATION.to_owned(),
            id.operation_generation.to_string(),
        );
    }

    let mut annotations = BTreeMap::new();
    if let Some(template_annotations) = template
        .pointer("/spec/podTemplate/metadata/annotations")
        .and_then(Value::as_object)
    {
        for (key, value) in template_annotations {
            if let Some(value) = value.as_str() {
                annotations.insert(key.clone(), value.to_owned());
            }
        }
    }
    annotations.insert(
        POOL_REVISION_ANNOTATION.to_owned(),
        pool_revision.to_owned(),
    );

    let pod_json = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": slot,
            "namespace": namespace,
            "labels": labels,
            "annotations": annotations,
        },
        "spec": pod_spec,
    });
    let pod: Pod = serde_json::from_value(pod_json)
        .map_err(|err| anyhow::anyhow!("deserialize direct warm-pool Pod {slot}: {err}"))?;

    Ok(DirectSlotObjects {
        slot_name: slot.to_owned(),
        pvc_name,
        pvc,
        pod,
    })
}

fn is_snapshot_restore_vct(vct_spec: &Value) -> bool {
    vct_spec.get("dataSource").is_some_and(|v| !v.is_null())
        || vct_spec.get("dataSourceRef").is_some_and(|v| !v.is_null())
}

fn attach_org_topology_spread(pod_spec: &mut Value, org_id: &str) -> anyhow::Result<()> {
    let spec = pod_spec
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("direct cold podTemplate.spec is not a JSON object"))?;
    spec.insert(
        "topologySpreadConstraints".to_owned(),
        json!([
            {
                "maxSkew": 1,
                "topologyKey": "kubernetes.io/hostname",
                "whenUnsatisfiable": "ScheduleAnyway",
                "nodeAffinityPolicy": "Honor",
                "nodeTaintsPolicy": "Honor",
                "labelSelector": {
                    "matchLabels": {
                        LABEL_ORG_ID: org_id,
                    }
                }
            }
        ]),
    );
    Ok(())
}

fn attach_warm_pool_topology_spread(pod_spec: &mut Value, pool_name: &str) -> anyhow::Result<()> {
    let spec = pod_spec
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("direct warm-pool podTemplate.spec is not a JSON object"))?;
    spec.insert(
        "topologySpreadConstraints".to_owned(),
        json!([
            {
                "maxSkew": 2,
                "topologyKey": "kubernetes.io/hostname",
                "whenUnsatisfiable": "ScheduleAnyway",
                "nodeAffinityPolicy": "Honor",
                "nodeTaintsPolicy": "Honor",
                "labelSelector": {
                    "matchLabels": {
                        DIRECT_WARM_POOL_LABEL: pool_name,
                    }
                }
            }
        ]),
    );
    Ok(())
}

/// Derive the `cw-pool-...` name encoded in a `cw-dpool-<rest>-<8hex>` slot name.
pub fn pool_name_from_slot_name(slot_name: &str) -> Option<String> {
    let rest = slot_name.strip_prefix(DIRECT_SLOT_PREFIX)?;
    let (pool_body, suffix) = rest.rsplit_once('-')?;
    if suffix.len() != 8
        || !suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let pool_name = format!("{WARM_POOL_NAME_PREFIX}{pool_body}");
    is_warm_pool_name(&pool_name).then_some(pool_name)
}

/// Point the rendered Pod's `workspace` PVC volume at an existing claim name
/// (such as a leased pre-provisioned blank PVC or a preserved PVC on
/// Start-from-stopped).
pub fn set_pod_workspace_pvc_claim(pod: &mut Pod, pvc_name: &str) -> anyhow::Result<()> {
    let volumes = pod
        .spec
        .as_mut()
        .and_then(|spec| spec.volumes.as_mut())
        .ok_or_else(|| anyhow::anyhow!("direct Pod missing spec.volumes"))?;
    let workspace = volumes
        .iter_mut()
        .find(|v| v.name == WORKSPACE_VOLUME_NAME)
        .ok_or_else(|| anyhow::anyhow!("direct Pod missing workspace volume"))?;
    let claim = workspace
        .persistent_volume_claim
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("direct Pod workspace volume is not a PVC"))?;
    claim.claim_name = pvc_name.to_owned();
    Ok(())
}

fn attach_workspace_pvc_volume(pod_spec: &mut Value, pvc_name: &str) -> anyhow::Result<()> {
    let spec_obj = pod_spec
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("podTemplate.spec is not an object"))?;
    let volumes = spec_obj
        .entry("volumes")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("podTemplate.spec.volumes is not an array"))?;
    volumes.retain(|v| v.get("name").and_then(Value::as_str) != Some(WORKSPACE_VOLUME_NAME));
    volumes.push(json!({
        "name": WORKSPACE_VOLUME_NAME,
        "persistentVolumeClaim": {
            "claimName": pvc_name,
        },
    }));
    Ok(())
}

fn is_standard_oci_pull_pod_spec(pod_spec: &Value) -> bool {
    if pod_spec.get("runtimeClassName").and_then(Value::as_str)
        != Some(crate::sandbox::template::RUNTIME_CLASS_STANDARD)
    {
        return false;
    }
    pod_spec
        .get("containers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|c| c.get("name").and_then(Value::as_str) == Some("workspace"))
        .and_then(|c| c.get("env"))
        .and_then(Value::as_array)
        .is_some_and(|env| {
            env.iter().any(|e| {
                e.get("name").and_then(Value::as_str) == Some("CODEWIRE_IMAGE_SOURCE")
                    && e.get("value").and_then(Value::as_str) == Some("oci-pull")
            })
        })
}

fn strip_workspace_pool_revision_env(pod_spec: &mut Value) -> anyhow::Result<()> {
    let containers = pod_spec
        .get_mut("containers")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("podTemplate.spec.containers is missing"))?;
    let workspace = containers
        .iter_mut()
        .find(|c| c.get("name").and_then(Value::as_str) == Some("workspace"))
        .ok_or_else(|| anyhow::anyhow!("podTemplate.spec missing workspace container"))?;
    if let Some(env) = workspace.get_mut("env").and_then(Value::as_array_mut) {
        env.retain(|e| {
            e.get("name").and_then(Value::as_str)
                != Some(crate::sandbox::warm_pool::POOL_REVISION_ENV)
        });
    }
    Ok(())
}

fn ensure_workspace_pool_revision_env(
    pod_spec: &mut Value,
    pool_revision: &str,
) -> anyhow::Result<()> {
    let containers = pod_spec
        .get_mut("containers")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("podTemplate.spec.containers is missing"))?;
    let workspace = containers
        .iter_mut()
        .find(|c| c.get("name").and_then(Value::as_str) == Some("workspace"))
        .ok_or_else(|| anyhow::anyhow!("podTemplate.spec missing workspace container"))?;
    let ws_obj = workspace
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("workspace container is not an object"))?;
    let env = ws_obj
        .entry("env")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("workspace container env is not an array"))?;
    env.retain(|e| {
        e.get("name").and_then(Value::as_str) != Some(crate::sandbox::warm_pool::POOL_REVISION_ENV)
    });
    env.push(json!({
        "name": crate::sandbox::warm_pool::POOL_REVISION_ENV,
        "value": pool_revision,
    }));
    Ok(())
}

fn switch_pod_spec_to_existing_volume(pod_spec: &mut Value) {
    if let Some(inits) = pod_spec
        .get_mut("initContainers")
        .and_then(Value::as_array_mut)
    {
        for init in inits {
            if init.get("name").and_then(Value::as_str) == Some(MOUNT_WORKSPACE_CONTAINER)
                && let Some(cmd) = init.get_mut("command").and_then(Value::as_array_mut)
                && let Some(arg) = cmd.get_mut(4)
            {
                match arg.as_str() {
                    Some("new") => *arg = Value::from("existing"),
                    Some("new-subfolder") => *arg = Value::from("existing-subfolder"),
                    _ => {}
                }
            }
        }
    }
    if let Some(containers) = pod_spec.get_mut("containers").and_then(Value::as_array_mut) {
        for container in containers {
            if container.get("name").and_then(Value::as_str) == Some("workspace")
                && let Some(env) = container.get_mut("env").and_then(Value::as_array_mut)
            {
                for entry in env {
                    if entry.get("name").and_then(Value::as_str) == Some("CODEWIRE_VM_STATE")
                        && entry.get("value").and_then(Value::as_str) == Some("new")
                    {
                        entry["value"] = Value::from("existing");
                    }
                }
            }
        }
    }
}

/// JSON Patch operations that stamp the three environment identity labels and
/// the low-cardinality `codewire.sh/claimed=true` marker once on an unclaimed
/// direct warm-Pod, fenced by the observed `pod_uid`.
pub fn identity_label_json_patch(
    pod_uid: &str,
    env_id: &str,
    org_id: &str,
    operation_generation: i64,
) -> Value {
    let mut ops = Vec::with_capacity(5);
    ops.push(json!({
        "op": "test",
        "path": "/metadata/uid",
        "value": pod_uid,
    }));
    for (key, value) in [
        (LABEL_CLAIMED, "true".to_owned()),
        (LABEL_ENV_ID, env_id.to_owned()),
        (LABEL_ORG_ID, org_id.to_owned()),
        (LABEL_OPERATION_GENERATION, operation_generation.to_string()),
    ] {
        let escaped = key.replace('~', "~0").replace('/', "~1");
        ops.push(json!({
            "op": "add",
            "path": format!("/metadata/labels/{escaped}"),
            "value": value,
        }));
    }
    Value::Array(ops)
}

/// Extract `pod_uid` and `pod_ip` from a live Pod object returned by Kubernetes.
pub fn pod_live_identity(pod: &Pod) -> Option<(String, String)> {
    let uid = pod.metadata.uid.as_deref()?.trim();
    let ip = pod.status.as_ref()?.pod_ip.as_deref()?.trim();
    if uid.is_empty() || ip.is_empty() {
        return None;
    }
    Some((uid.to_owned(), ip.to_owned()))
}

/// Validates a Kubernetes runtime node name against the DNS-1123 subdomain
/// pattern pinned by the `codewire-orchestration-direct-warm-pool` VAP.
pub fn is_valid_target_node_name(node_name: &str) -> bool {
    let bytes = node_name.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|&b| is_alnum(b) || b == b'-' || b == b'.')
}

/// Pin a direct Start Pod to `target_node` via the VAP-admitted
/// `spec.affinity.nodeAffinity` shape (`kubernetes.io/hostname In [target_node]`).
///
/// Refuses fail-closed if `target_node` is invalid, if the Pod is not an
/// identity-labeled Start Pod, if the Pod is confidential, or if
/// `pod.spec.nodeName` is set (which the VAP unconditionally forbids).
pub fn set_pod_target_node_affinity(pod: &mut Pod, target_node: &str) -> anyhow::Result<()> {
    let node = target_node.trim();
    anyhow::ensure!(
        is_valid_target_node_name(node),
        "target node name {target_node:?} is not a valid Kubernetes node name"
    );
    let labels = pod.metadata.labels.as_ref();
    let is_start_mode = labels.is_some_and(|l| l.contains_key(LABEL_ENV_ID));
    anyhow::ensure!(
        is_start_mode,
        "target node affinity is only permitted on identity-labeled direct Start Pods"
    );
    let spec = pod
        .spec
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("direct Start Pod missing spec"))?;
    anyhow::ensure!(
        spec.runtime_class_name.as_deref()
            != Some(crate::sandbox::template::RUNTIME_CLASS_CONFIDENTIAL),
        "target node affinity is refused for confidential Pods"
    );
    anyhow::ensure!(
        spec.node_name.is_none(),
        "direct Start Pod must never set spec.nodeName"
    );

    spec.affinity = Some(Affinity {
        node_affinity: Some(NodeAffinity {
            required_during_scheduling_ignored_during_execution: Some(NodeSelector {
                node_selector_terms: vec![NodeSelectorTerm {
                    match_expressions: Some(vec![NodeSelectorRequirement {
                        key: "kubernetes.io/hostname".to_owned(),
                        operator: "In".to_owned(),
                        values: Some(vec![node.to_owned()]),
                    }]),
                    match_fields: None,
                }],
            }),
            preferred_during_scheduling_ignored_during_execution: None,
        }),
        pod_affinity: None,
        pod_anti_affinity: None,
    });
    Ok(())
}

/// Host-only one-shot encrypted RAM blob download environment injected onto a
/// restoring raw Block PVC direct Start Pod (#8320).
#[derive(Clone)]
pub struct PodRamBlobDownloadEnv {
    pub download_url: String,
    pub dek_b64: zeroize::Zeroizing<String>,
    pub org_id: String,
    pub env_id: String,
    pub checkpoint_id: uuid::Uuid,
    pub operation_generation: u64,
}

impl std::fmt::Debug for PodRamBlobDownloadEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PodRamBlobDownloadEnv")
            .field("download_url", &"<redacted>")
            .field("dek_b64", &"<redacted>")
            .field("org_id", &self.org_id)
            .field("env_id", &self.env_id)
            .field("checkpoint_id", &self.checkpoint_id)
            .field("operation_generation", &self.operation_generation)
            .finish()
    }
}

/// Injects `CODEWIRE_RAM_BLOB_*` download environment variables into a
/// Start-mode `standard` raw Block PVC direct Pod's `workspace` container
/// (#8320). Refused on unclaimed pool Pods and confidential Pods.
pub fn set_pod_ram_blob_download_env(
    pod: &mut Pod,
    download: &PodRamBlobDownloadEnv,
) -> anyhow::Result<()> {
    let labels = pod.metadata.labels.as_ref();
    let is_start_mode = labels.is_some_and(|l| l.contains_key(LABEL_ENV_ID));
    anyhow::ensure!(
        is_start_mode,
        "RAM blob download env is only permitted on identity-labeled direct Start Pods"
    );
    let spec = pod
        .spec
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("direct Start Pod missing spec"))?;
    anyhow::ensure!(
        spec.runtime_class_name.as_deref()
            != Some(crate::sandbox::template::RUNTIME_CLASS_CONFIDENTIAL),
        "RAM blob download env is refused for confidential Pods"
    );
    let ws = spec
        .containers
        .iter_mut()
        .find(|c| c.name == "workspace")
        .ok_or_else(|| anyhow::anyhow!("direct Start Pod missing workspace container"))?;
    let env = ws.env.get_or_insert_with(Vec::new);
    let entries = [
        (
            "CODEWIRE_RAM_BLOB_DOWNLOAD_URL",
            download.download_url.clone(),
        ),
        (
            "CODEWIRE_RAM_BLOB_DEK_B64",
            download.dek_b64.as_str().to_owned(),
        ),
        ("CODEWIRE_RAM_BLOB_ORG_ID", download.org_id.clone()),
        ("CODEWIRE_RAM_BLOB_ENV_ID", download.env_id.clone()),
        (
            "CODEWIRE_RAM_BLOB_CHECKPOINT_ID",
            download.checkpoint_id.to_string(),
        ),
        (
            "CODEWIRE_RAM_BLOB_OPERATION_GENERATION",
            download.operation_generation.to_string(),
        ),
    ];
    for (name, value) in entries {
        env.retain(|e| e.name != name);
        env.push(EnvVar {
            name: name.to_owned(),
            value: Some(value),
            value_from: None,
        });
    }
    Ok(())
}

/// Parameters for configuring a `standard` raw Block live-migration target Pod
/// (`CODEWIRE_VM_STATE=receive-migration`, #8023).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveMigrationTargetSpec<'a> {
    pub target_node: &'a str,
    pub source_pvc_name: &'a str,
    pub operation_generation: u64,
    pub migration_port: u16,
    pub source_peer_cert_sha256: Option<&'a str>,
}

/// Validates a migrating workspace PVC name admitted by the
/// `codewire-orchestration-direct-warm-pool` VAP for `migration-target` Pods
/// (`cw-dpool-...-workspace` or `cw-bpool-...-workspace`).
pub fn is_valid_migrating_workspace_pvc_name(pvc_name: &str) -> bool {
    if blank_pvc::is_blank_pvc_name(pvc_name) {
        return true;
    }
    let Some(slot) = pvc_name.strip_suffix("-workspace") else {
        return false;
    };
    let Some(rest) = slot.strip_prefix(DIRECT_SLOT_PREFIX) else {
        return false;
    };
    let Some((pool_suffix, rand8)) = rest.rsplit_once('-') else {
        return false;
    };
    rand8.len() == 8
        && rand8
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && is_warm_pool_name(&format!("{WARM_POOL_NAME_PREFIX}{pool_suffix}"))
}

fn set_or_replace_env(env: &mut Vec<EnvVar>, name: &str, value: String) {
    if let Some(existing) = env.iter_mut().find(|entry| entry.name == name) {
        existing.value = Some(value);
        existing.value_from = None;
    } else {
        env.push(EnvVar {
            name: name.to_owned(),
            value: Some(value),
            value_from: None,
        });
    }
}

/// Configure an identity-labeled `standard` raw Block direct Pod as a
/// live-migration receiver (`CODEWIRE_VM_STATE=receive-migration`, #8023).
///
/// Enforces Guardrail #2 fail-closed:
/// - refuses non-`standard` or confidential Pods;
/// - refuses `Filesystem` Pods (requires `volumeDevices` at
///   `/dev/codewire-workspace`, `CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE`,
///   `runtime-state` mounted at `/state`, and no `workspace` `volumeMount`);
/// - requires `operation_generation >= 1` matching the Pod's
///   `codewire.sh/environment-operation-generation` label;
/// - pins scheduling strictly via VAP-admitted `nodeAffinity` (never
///   `pod.spec.nodeName`);
/// - stamps `codewire.sh/migration-target=true` and attaches `source_pvc_name`.
pub fn configure_live_migration_target_pod(
    pod: &mut Pod,
    target: &LiveMigrationTargetSpec<'_>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        target.operation_generation >= 1,
        "live migration operation_generation must be >= 1"
    );
    anyhow::ensure!(
        target.migration_port >= 1,
        "live migration port must be >= 1"
    );
    let source_pvc = target.source_pvc_name.trim();
    anyhow::ensure!(
        is_valid_migrating_workspace_pvc_name(source_pvc),
        "migrating workspace PVC {source_pvc:?} does not match a direct or blank-pool workspace PVC name"
    );
    if let Some(pin) = target.source_peer_cert_sha256 {
        anyhow::ensure!(
            pin.len() == 64 && pin.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "live migration peer cert SHA-256 pin must be 64 lowercase hex characters"
        );
    }

    let expected_gen = target.operation_generation.to_string();
    {
        let labels = pod
            .metadata
            .labels
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("live migration target Pod missing labels"))?;
        anyhow::ensure!(
            labels.contains_key(LABEL_ENV_ID)
                && labels.contains_key(LABEL_ORG_ID)
                && labels.get(LABEL_OPERATION_GENERATION).map(String::as_str)
                    == Some(expected_gen.as_str()),
            "live migration target Pod must carry all three identity labels matching operation_generation={expected_gen}"
        );
        anyhow::ensure!(
            !labels.contains_key(ISOLATION_TIER_LABEL),
            "live migration is forbidden for confidential Pods"
        );
    }

    {
        let spec = pod
            .spec
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("live migration target Pod missing spec"))?;
        anyhow::ensure!(
            spec.runtime_class_name.as_deref()
                == Some(crate::sandbox::template::RUNTIME_CLASS_STANDARD),
            "live migration target Pod must use runtimeClassName=standard"
        );
        anyhow::ensure!(
            spec.node_name.is_none(),
            "live migration target Pod must never set spec.nodeName"
        );
        let ws = spec
            .containers
            .iter()
            .find(|c| c.name == "workspace")
            .ok_or_else(|| {
                anyhow::anyhow!("live migration target Pod missing workspace container")
            })?;
        let has_block_device = ws.volume_devices.as_ref().is_some_and(|devices| {
            devices.len() == 1
                && devices[0].name == WORKSPACE_VOLUME_NAME
                && devices[0].device_path
                    == codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_PATH
        });
        anyhow::ensure!(
            has_block_device,
            "live migration target Pod requires raw Block volumeDevices at /dev/codewire-workspace (Filesystem PVCs are forbidden)"
        );
        let mounts_workspace_fs = ws
            .volume_mounts
            .as_ref()
            .is_some_and(|mounts| mounts.iter().any(|m| m.name == WORKSPACE_VOLUME_NAME));
        anyhow::ensure!(
            !mounts_workspace_fs,
            "live migration target Pod must not mount workspace as a Filesystem volumeMount"
        );
        let has_block_env = ws.env.as_ref().is_some_and(|env| {
            env.iter().any(|e| {
                e.name == codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV
                    && e.value.as_deref()
                        == Some(codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_PATH)
                    && e.value_from.is_none()
            })
        });
        anyhow::ensure!(
            has_block_env,
            "live migration target Pod requires CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE=/dev/codewire-workspace"
        );
    }

    set_pod_target_node_affinity(pod, target.target_node)?;

    pod.metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(MIGRATION_TARGET_LABEL.to_owned(), "true".to_owned());

    let spec = pod.spec.as_mut().expect("validated above");
    let volumes = spec
        .volumes
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("live migration target Pod missing volumes"))?;
    let ws_vol = volumes
        .iter_mut()
        .find(|v| v.name == WORKSPACE_VOLUME_NAME)
        .ok_or_else(|| anyhow::anyhow!("live migration target Pod missing workspace volume"))?;
    let pvc = ws_vol
        .persistent_volume_claim
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("workspace volume missing persistentVolumeClaim"))?;
    pvc.claim_name = source_pvc.to_owned();

    let ws = spec
        .containers
        .iter_mut()
        .find(|c| c.name == "workspace")
        .expect("validated above");
    let env = ws.env.get_or_insert_with(Vec::new);
    set_or_replace_env(
        env,
        codewire_daemon_proto::POD_RUNTIME_VM_STATE_ENV,
        codewire_daemon_proto::POD_RUNTIME_VM_STATE_RECEIVE_MIGRATION.to_owned(),
    );
    set_or_replace_env(
        env,
        codewire_daemon_proto::POD_RUNTIME_MIGRATION_GENERATION_ENV,
        expected_gen,
    );
    set_or_replace_env(
        env,
        codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT_ENV,
        target.migration_port.to_string(),
    );
    if let Some(pin) = target.source_peer_cert_sha256 {
        set_or_replace_env(
            env,
            codewire_daemon_proto::POD_RUNTIME_MIGRATION_PEER_CERT_SHA256_ENV,
            pin.to_owned(),
        );
    }
    Ok(())
}
