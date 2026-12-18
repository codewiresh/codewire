//! Warm-pool shape keys and identity-free pool templates (Program #2238 C1).
//!
//! A warm pool is one shared SandboxTemplate and one SandboxWarmPool per exact
//! workspace shape. Kata VMs are sized at boot (A6), so a member serves only a
//! claim of exactly its CPU, memory and disk. Each pool renders from its shape
//! and this process's cluster configuration alone, through the B2
//! identity-free renderer: no environment row, identity, credential or secret
//! reaches it (design invariant 1, §13). Its template spec equals the
//! per-environment identity-free rendering of the same shape, so a cold start
//! is a pool miss (invariant 10).
//!
//! Names are `cw-pool-<cpu>m-<mem>mi-<disk>gi-<h8>`. `h8` hashes the storage
//! class, both namespaces (the sandbox namespace that holds the pool and the
//! orchestration namespace its members bind through) and the template
//! revision, so a different placement or revision is a different pool. A
//! release that changes the revision therefore adds a pool beside the old one
//! instead of replacing its template, and the old pool keeps serving the
//! outgoing replicas until the new one has members (#3572). The prefix is disjoint from the per-environment
//! `shadow-pool-` objects and from old releases' `sandbox-warmpool-` objects
//! (none remain on Dev or Production, #3628).
//!
//! `codewire.sh/pool-revision` is the SHA-256 of the rendered template spec.
//! The spec names every image a member runs (workspace, DinD, and the support
//! image behind `codewire-bin`), and outside diagnostic runtimes each must be
//! digest-pinned, so a new digest is a new revision. Replicas are not part of
//! the revision: resizing a pool never rotates its members.
//!
//! Which shapes are kept warm, and how many unclaimed members each holds, is
//! `SANDBOX_WARM_POOL_SHAPES` ([`parse_warm_pool_shapes`]). Empty or unset
//! configures no pool, and then nothing in Codewire creates, routes to or
//! reconciles one: the leader reconciler (C2, `worker::warm_pool`) returns
//! before it builds a Kubernetes client. Confidential environments are never
//! pooled.

use codewire_daemon_proto::{
    POD_RUNTIME_IMAGE_DIGEST_ENV, POD_RUNTIME_IMAGE_DISK_BUILD_ID_ENV,
    POD_RUNTIME_IMAGE_DISK_ID_ENV, POD_RUNTIME_STATE_MOUNT_PATH,
    POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV, POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_PATH,
    POD_RUNTIME_WORKSPACE_IMAGE_ENV,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::template::{
    RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_STANDARD, TemplateOpts, render_sandbox_template,
};
use super::{EXTENSIONS_API_VERSION, LABEL_TYPE};

/// Every warm pool and its template carry this prefix, and nothing else does.
pub const WARM_POOL_NAME_PREFIX: &str = "cw-pool-";
/// The SHA-256 of the pool template's rendered spec, on both objects.
pub const POOL_REVISION_ANNOTATION: &str = "codewire.sh/pool-revision";
/// `codewire.sh/type` of a warm pool and its template.
pub const WARM_POOL_TYPE: &str = "workspace-pool";
const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
/// Domain separation for the name hash; bump it only with a migration of
/// existing pool names. (#3572 added the revision to the hashed parts, so its
/// release renamed every pool once, through the rotation it introduced.)
const PLACEMENT_HASH_DOMAIN: &str = "codewire.sh/warm-pool/placement/v1";
const PLACEMENT_HASH_HEX: usize = 8;
/// The agent-sandbox fork labels each member Sandbox, and its Pod, with the
/// FNV-1a name hash of the pool that created it. Adoption removes it.
pub const MEMBER_POOL_LABEL: &str = "agents.x-k8s.io/warm-pool-sandbox";
/// The fork's launch-type label: `warm` once a claim adopted a pool member.
pub const LAUNCH_TYPE_LABEL: &str = "agents.x-k8s.io/launch-type";
pub const LAUNCH_TYPE_WARM: &str = "warm";
/// The fork's template-reference label: the FNV-1a hash of the template a
/// Sandbox was built from. It survives adoption.
pub const TEMPLATE_REF_HASH_LABEL: &str = "agents.x-k8s.io/sandbox-template-ref-hash";
/// The warm-pool configuration key.
pub const WARM_POOL_SHAPES_ENV: &str = "SANDBOX_WARM_POOL_SHAPES";
/// Optional runtime profile override for warm pools (defaults to
/// `SANDBOX_RUNTIME_PROFILE`). Lets a `commodity`-default deployment pool
/// `standard` members for organizations opted into `standard` (#5602).
pub const WARM_POOL_RUNTIME_PROFILE_ENV: &str = "SANDBOX_WARM_POOL_RUNTIME_PROFILE";
/// The most unclaimed members one shape may hold, whatever the node cap
/// allows. The admission policy pins the same bound.
pub const MAX_POOL_MEMBERS: i32 = 16;

/// One configured pool: an exact shape and its unclaimed member count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfiguredShape {
    pub shape: WorkspaceShape,
    pub members: i32,
}

/// Parse `SANDBOX_WARM_POOL_SHAPES`: comma-separated
/// `<cpu>m/<memory>Mi/<disk>Gi=<members>` entries, for example
/// `1000m/4096Mi/10Gi=2,2000m/8192Mi/10Gi=2`. Dimensions are positive
/// decimal integers without leading zeros, exactly the units a workspace is
/// sized in; members are 0 to [`MAX_POOL_MEMBERS`]. A shape may appear once.
/// Empty or whitespace configures no pool.
pub fn parse_warm_pool_shapes(value: &str) -> anyhow::Result<Vec<ConfiguredShape>> {
    parse_warm_pool_shapes_with_cap(value, crate::sandbox::direct_pool::MAX_DIRECT_POOL_MEMBERS)
}

pub fn parse_warm_pool_shapes_with_cap(
    value: &str,
    max_members: i32,
) -> anyhow::Result<Vec<ConfiguredShape>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut configured: Vec<ConfiguredShape> = Vec::new();
    for (index, entry) in value.split(',').enumerate() {
        let entry = entry.trim();
        let parsed = parse_shape_entry(entry, max_members).ok_or_else(|| {
            anyhow::anyhow!(
                "{WARM_POOL_SHAPES_ENV} entry {} must be <cpu>m/<memory>Mi/<disk>Gi=<members> \
                 with members 0..={max_members}",
                index + 1
            )
        })?;
        anyhow::ensure!(
            !configured.iter().any(|seen| seen.shape == parsed.shape),
            "{WARM_POOL_SHAPES_ENV} entry {} repeats an earlier shape",
            index + 1
        );
        configured.push(parsed);
    }
    Ok(configured)
}

fn parse_shape_entry(entry: &str, max_members: i32) -> Option<ConfiguredShape> {
    let (shape, members) = entry.split_once('=')?;
    let mut dimensions = shape.split('/');
    let cpu = positive_decimal(dimensions.next()?.strip_suffix('m')?)?;
    let memory = positive_decimal(dimensions.next()?.strip_suffix("Mi")?)?;
    let disk = positive_decimal(dimensions.next()?.strip_suffix("Gi")?)?;
    if dimensions.next().is_some() {
        return None;
    }
    let members = match members {
        "0" => 0,
        other => i32::try_from(positive_decimal(other)?).ok()?,
    };
    (members <= max_members).then_some(ConfiguredShape {
        shape: WorkspaceShape {
            cpu_millicores: cpu,
            memory_mib: memory,
            disk_gib: disk,
        },
        members,
    })
}

fn positive_decimal(text: &str) -> Option<i64> {
    (!text.is_empty() && !text.starts_with('0') && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse::<i64>().ok())
        .flatten()
        .filter(|value| *value <= i64::from(i32::MAX))
}

/// The bounded metric label of a shape: `<cpu>m-<mem>mi-<disk>gi`. It names
/// configuration, never an environment.
pub fn shape_label(shape: WorkspaceShape) -> String {
    let WorkspaceShape {
        cpu_millicores,
        memory_mib,
        disk_gib,
    } = shape;
    format!("{cpu_millicores}m-{memory_mib}mi-{disk_gib}gi")
}

/// The shape a warm pool name encodes, when `name` is one.
pub fn warm_pool_name_shape(name: &str) -> Option<WorkspaceShape> {
    if !is_warm_pool_name(name) {
        return None;
    }
    let mut fields = name.strip_prefix(WARM_POOL_NAME_PREFIX)?.split('-');
    let cpu = fields.next()?.strip_suffix('m')?.parse().ok()?;
    let memory = fields.next()?.strip_suffix("mi")?.parse().ok()?;
    let disk = fields.next()?.strip_suffix("gi")?.parse().ok()?;
    Some(WorkspaceShape {
        cpu_millicores: cpu,
        memory_mib: memory,
        disk_gib: disk,
    })
}

/// The exact resources a workspace renders with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceShape {
    pub cpu_millicores: i64,
    pub memory_mib: i64,
    pub disk_gib: i64,
}

impl WorkspaceShape {
    /// The shape a template rendering uses.
    pub fn of(opts: &TemplateOpts) -> Self {
        Self {
            cpu_millicores: opts.cpu_millicores,
            memory_mib: opts.memory_mib,
            disk_gib: opts.disk_gib,
        }
    }
}

/// One pool's identity: its exact shape and its placement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmPoolKey {
    shape: WorkspaceShape,
    storage_class: String,
    sandbox_namespace: String,
    server_namespace: String,
}

impl WarmPoolKey {
    /// A pool member pre-provisions its volume, so every dimension, the disk
    /// included, is a positive environment-sized value.
    pub fn new(
        shape: WorkspaceShape,
        storage_class: &str,
        sandbox_namespace: &str,
        server_namespace: &str,
    ) -> anyhow::Result<Self> {
        for (dimension, value) in [
            ("CPU millicores", shape.cpu_millicores),
            ("memory MiB", shape.memory_mib),
            ("disk GiB", shape.disk_gib),
        ] {
            anyhow::ensure!(
                (1..=i64::from(i32::MAX)).contains(&value),
                "warm pool {dimension} must be positive, got {value}"
            );
        }
        for (field, value) in [
            ("storage class", storage_class),
            ("sandbox namespace", sandbox_namespace),
            ("orchestration namespace", server_namespace),
        ] {
            anyhow::ensure!(
                kubernetes_name(value),
                "warm pool {field} must be a Kubernetes name"
            );
        }
        Ok(Self {
            shape,
            storage_class: storage_class.to_owned(),
            sandbox_namespace: sandbox_namespace.to_owned(),
            server_namespace: server_namespace.to_owned(),
        })
    }

    pub fn shape(&self) -> WorkspaceShape {
        self.shape
    }

    /// `cw-pool-<cpu>m-<mem>mi-<disk>gi-<h8>` at `revision`, at most 54
    /// characters.
    pub fn name(&self, revision: &str) -> String {
        let WorkspaceShape {
            cpu_millicores,
            memory_mib,
            disk_gib,
        } = self.shape;
        format!(
            "{WARM_POOL_NAME_PREFIX}{cpu_millicores}m-{memory_mib}mi-{disk_gib}gi-{}",
            self.placement_hash(revision)
        )
    }

    fn placement_hash(&self, revision: &str) -> String {
        let mut hasher = Sha256::new();
        for part in [
            PLACEMENT_HASH_DOMAIN,
            self.storage_class.as_str(),
            self.sandbox_namespace.as_str(),
            self.server_namespace.as_str(),
            revision,
        ] {
            hasher.update(part.as_bytes());
            hasher.update([0]);
        }
        hex(&hasher.finalize())[..PLACEMENT_HASH_HEX].to_owned()
    }
}

/// Whether `name` is exactly a warm pool name: the prefix, three positive
/// decimal dimensions without leading zeros, and an eight-digit lowercase hex
/// placement and revision hash.
pub fn is_warm_pool_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(WARM_POOL_NAME_PREFIX) else {
        return false;
    };
    let fields: Vec<&str> = rest.split('-').collect();
    let [cpu, memory, disk, hash] = fields.as_slice() else {
        return false;
    };
    let dimension = |field: &str, unit: &str| {
        field.strip_suffix(unit).is_some_and(|number| {
            !number.is_empty()
                && !number.starts_with('0')
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && number
                    .parse::<i64>()
                    .is_ok_and(|value| value <= i64::from(i32::MAX))
        })
    };
    dimension(cpu, "m")
        && dimension(memory, "mi")
        && dimension(disk, "gi")
        && hash.len() == PLACEMENT_HASH_HEX
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The pool revision of a rendered SandboxTemplate spec: the SHA-256 of its
/// serialization without the revision marker ([`POOL_REVISION_ENV`]), so a
/// marked pool spec and the unmarked per-environment rendering of the same
/// shape share one revision. serde_json maps are sorted, so equal specs hash
/// equally.
pub fn pool_revision(template_spec: &Value) -> String {
    hex(&Sha256::digest(
        serde_json::to_vec(&without_revision_marker(template_spec))
            .expect("rendered template spec serializes"),
    ))
}

/// Environment variable controlling the warm-pool rollout compatibility epoch
/// (#7979). Bumping this value (or setting it to `"strict"` / `"off"`) forces
/// an immediate hard cutover on security releases so stale-revision warm slots
/// cannot be leased.
pub const WARM_POOL_ROLLOUT_EPOCH_ENV: &str = "CODEWIRE_WARM_POOL_ROLLOUT_EPOCH";

/// Default rollout compatibility epoch for routine releases.
pub const DEFAULT_WARM_POOL_ROLLOUT_EPOCH: &str = "v1";

/// Read the active warm-pool rollout compatibility epoch from the process
/// environment, defaulting to [`DEFAULT_WARM_POOL_ROLLOUT_EPOCH`].
pub fn configured_rollout_epoch() -> String {
    std::env::var(WARM_POOL_ROLLOUT_EPOCH_ENV)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_WARM_POOL_ROLLOUT_EPOCH.to_owned())
}

/// Stable compatibility family hash for a rendered SandboxTemplate spec
/// (#7979): hashes only semantic compatibility invariants (`epoch`,
/// `runtime_profile`, `runtimeClassName`, egress mode, guest CPU/memory/disk
/// sizing, `prewarm_browser`, DinD presence, and image identity) so routine
/// releases (image tag/digest bumps, scheduling metadata, probes, annotations,
/// sharing ratios, storage layout cutover, or new tuning env vars) never rotate
/// `rollout_family` and always rotate via surge-before-drain.
///
/// Returns `""` (exact `pool_revision` only, no rollout fallback) for
/// `confidential` profiles or when `epoch` is empty / `"strict"` / `"off"`.
pub fn pool_rollout_family(template_spec: &Value, runtime_profile: &str, epoch: &str) -> String {
    let epoch = epoch.trim();
    if rollout_family_disabled(runtime_profile, epoch) {
        return String::new();
    }
    let identity = rollout_family_identity(template_spec, runtime_profile, epoch);
    hex(&Sha256::digest(
        serde_json::to_vec(&identity).expect("rollout family identity serializes"),
    ))
}

/// Previous-generation compatibility family hash (normalized-spec SHA-256)
/// retained so a cluster upgrading from older `rollout_family` hashes keeps
/// existing Ready slots leasable and drains them 1-for-1 via surge-before-drain
/// instead of emptying warm pools on rollout (#7979).
///
/// Returns `""` whenever [`pool_rollout_family`] is disabled (`confidential`,
/// empty, `"strict"`, or `"off"`).
pub fn previous_pool_rollout_family(
    template_spec: &Value,
    runtime_profile: &str,
    epoch: &str,
) -> String {
    let epoch = epoch.trim();
    if rollout_family_disabled(runtime_profile, epoch) {
        return String::new();
    }
    let normalized = normalize_spec_for_rollout_family(template_spec, runtime_profile);
    let payload = serde_json::json!({
        "epoch": epoch,
        "spec": normalized,
    });
    hex(&Sha256::digest(
        serde_json::to_vec(&payload).expect("normalized rollout family spec serializes"),
    ))
}

fn rollout_family_disabled(runtime_profile: &str, epoch: &str) -> bool {
    runtime_profile == "confidential"
        || epoch.is_empty()
        || epoch.eq_ignore_ascii_case("strict")
        || epoch.eq_ignore_ascii_case("off")
}

fn strip_image_digest(image: &str) -> &str {
    match image.split_once("@sha256:") {
        Some((prefix, digest))
            if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            prefix
        }
        _ => image,
    }
}

fn strip_image_tag_and_digest(image: &str) -> &str {
    let without_digest = strip_image_digest(image);
    let last_slash = without_digest.rfind('/').unwrap_or(0);
    match without_digest[last_slash..].find(':') {
        Some(rel_colon) => &without_digest[..last_slash + rel_colon],
        None => without_digest,
    }
}

fn rollout_family_identity(template_spec: &Value, runtime_profile: &str, epoch: &str) -> Value {
    let pod_spec = template_spec.pointer("/podTemplate/spec");
    let runtime_class = pod_spec
        .and_then(|s| s.get("runtimeClassName"))
        .and_then(Value::as_str);
    let egress = template_spec
        .pointer("/podTemplate/metadata/labels/codewire.sh~1egress")
        .and_then(Value::as_str);
    let containers = pod_spec
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array);
    let workspace = containers.and_then(|list| {
        list.iter()
            .find(|c| c.get("name").and_then(Value::as_str) == Some("workspace"))
    });
    let has_dind = containers.is_some_and(|list| {
        list.iter()
            .any(|c| c.get("name").and_then(Value::as_str) == Some("dind"))
    });
    let limits = workspace
        .and_then(|c| c.pointer("/resources/limits"))
        .map(|val| {
            if runtime_profile == RUNTIME_PROFILE_STANDARD
                && let Some(obj) = val.as_object()
            {
                let mut filtered = obj.clone();
                // On `standard`, Block layout scales `ephemeral-storage` limit
                // to cover the disk-backed `/state` emptyDir for VM RAM dumps.
                filtered.remove("ephemeral-storage");
                Value::Object(filtered)
            } else {
                val.clone()
            }
        });
    let env_val = |name: &str| -> Option<&str> {
        workspace?
            .get("env")?
            .as_array()?
            .iter()
            .find(|e| e.get("name").and_then(Value::as_str) == Some(name))?
            .get("value")?
            .as_str()
    };

    let vm_vcpus = env_val("CODEWIRE_VM_VCPUS");
    let vm_memory_mib = env_val("CODEWIRE_VM_MEMORY_MIB");
    let vm_state_disk_mib = env_val("CODEWIRE_VM_STATE_DISK_MIB");
    let vm_root_disk_mib = env_val("CODEWIRE_VM_ROOT_DISK_MIB");
    let vm_docker_disk_mib = env_val("CODEWIRE_VM_DOCKER_DISK_MIB");
    let vm_egress_mode = env_val("CODEWIRE_VM_EGRESS_MODE");
    let has_vm_disk_sizing =
        vm_state_disk_mib.is_some() || vm_root_disk_mib.is_some() || vm_docker_disk_mib.is_some();

    let workspace_storage = if runtime_profile == RUNTIME_PROFILE_STANDARD && has_vm_disk_sizing {
        // On `standard`, guest disk sizing is pinned in `CODEWIRE_VM_*_DISK_MIB`
        // while PVC storage requests vary across Filesystem <-> Block layout.
        None
    } else {
        template_spec
            .get("volumeClaimTemplates")
            .and_then(Value::as_array)
            .and_then(|vcts| {
                vcts.iter().find(|vct| {
                    vct.pointer("/metadata/name").and_then(Value::as_str) == Some("workspace")
                })
            })
            .and_then(|vct| vct.pointer("/spec/resources/requests/storage"))
            .and_then(Value::as_str)
    };

    let prewarm_browser = env_val("CODEWIRE_PREWARM_BROWSER") == Some("true");
    let image_source = env_val("CODEWIRE_IMAGE_SOURCE");
    let workspace_image = if image_source == Some("oci-pull") {
        env_val(POD_RUNTIME_WORKSPACE_IMAGE_ENV).map(str::to_owned)
    } else {
        env_val(POD_RUNTIME_WORKSPACE_IMAGE_ENV)
            .or_else(|| {
                workspace
                    .and_then(|c| c.get("image"))
                    .and_then(Value::as_str)
            })
            .map(|img| strip_image_tag_and_digest(img).to_owned())
    };

    serde_json::json!({
        "schema": "v2",
        "epoch": epoch,
        "runtime_profile": runtime_profile,
        "runtime_class": runtime_class,
        "egress": egress,
        "limits": limits,
        "vm_vcpus": vm_vcpus,
        "vm_memory_mib": vm_memory_mib,
        "vm_state_disk_mib": vm_state_disk_mib,
        "vm_root_disk_mib": vm_root_disk_mib,
        "vm_docker_disk_mib": vm_docker_disk_mib,
        "vm_egress_mode": vm_egress_mode,
        "workspace_storage": workspace_storage,
        "prewarm_browser": prewarm_browser,
        "has_dind": has_dind,
        "image_source": image_source,
        "workspace_image": workspace_image,
    })
}

fn normalize_spec_for_rollout_family(template_spec: &Value, runtime_profile: &str) -> Value {
    let mut spec = without_revision_marker(template_spec);
    let is_standard = runtime_profile == RUNTIME_PROFILE_STANDARD;

    if is_standard
        && let Some(vcts) = spec
            .get_mut("volumeClaimTemplates")
            .and_then(Value::as_array_mut)
    {
        for vct in vcts {
            if vct.pointer("/metadata/name").and_then(Value::as_str) == Some("workspace")
                && let Some(vct_spec) = vct.get_mut("spec").and_then(Value::as_object_mut)
            {
                // Standard Filesystem vs raw Block differ in PVC accessModes,
                // volumeMode, storageClassName, and hibernate-headroom PVC size
                // while keeping guest disk sizing pinned in `CODEWIRE_VM_*_DISK_MIB`.
                // `warm_pool_slots.storage_layout` propagates the leased slot's
                // exact layout into `environments.storage_layout` atomically (#8177).
                vct_spec.remove("accessModes");
                vct_spec.remove("volumeMode");
                vct_spec.remove("storageClassName");
                if let Some(requests) = vct_spec
                    .get_mut("resources")
                    .and_then(|r| r.get_mut("requests"))
                    .and_then(Value::as_object_mut)
                {
                    requests.remove("storage");
                }
            }
        }
    }

    let Some(pod_spec) = spec.pointer_mut("/podTemplate/spec") else {
        return spec;
    };

    // Strip @sha256:... digests from container & initContainer images (keeps
    // exact registry/repository/tag so switching repos/tags changes family).
    for field in ["containers", "initContainers"] {
        if let Some(containers) = pod_spec.get_mut(field).and_then(Value::as_array_mut) {
            for container in containers {
                if let Some(img) = container.get("image").and_then(Value::as_str) {
                    let stripped = strip_image_digest(img).to_owned();
                    container["image"] = Value::String(stripped);
                }
                if container.get("name").and_then(Value::as_str) == Some("workspace") {
                    // Strip K8s scheduler reservation hints (`requests.cpu` /
                    // `requests.memory`) that vary only with host sharing ratios
                    // (`CpuSharingRatio` / `MemorySharingRatio`) while keeping
                    // `resources.limits` and guest `CODEWIRE_VM_*` sizing exact.
                    if let Some(requests) = container
                        .pointer_mut("/resources/requests")
                        .and_then(Value::as_object_mut)
                    {
                        requests.remove("cpu");
                        requests.remove("memory");
                    }
                    if is_standard {
                        if let Some(limits) = container
                            .pointer_mut("/resources/limits")
                            .and_then(Value::as_object_mut)
                        {
                            limits.remove("ephemeral-storage");
                        }
                        if let Some(mounts) = container
                            .get_mut("volumeMounts")
                            .and_then(Value::as_array_mut)
                        {
                            for mount in mounts {
                                if mount.get("name").and_then(Value::as_str)
                                    == Some("runtime-state")
                                    && mount.get("mountPath").and_then(Value::as_str)
                                        == Some(POD_RUNTIME_STATE_MOUNT_PATH)
                                {
                                    mount["name"] = Value::String("workspace".to_owned());
                                }
                            }
                        }
                        let is_standard_block_device = container
                            .get("volumeDevices")
                            .and_then(Value::as_array)
                            .is_some_and(|devices| {
                                devices.len() == 1
                                    && devices[0].get("name").and_then(Value::as_str)
                                        == Some("workspace")
                                    && devices[0].get("devicePath").and_then(Value::as_str)
                                        == Some(POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_PATH)
                            });
                        if is_standard_block_device && let Some(obj) = container.as_object_mut() {
                            obj.remove("volumeDevices");
                        }
                    }
                    if let Some(env) = container.get_mut("env").and_then(Value::as_array_mut) {
                        let is_image_disk = env
                            .iter()
                            .any(|entry| entry["name"] == POD_RUNTIME_IMAGE_DISK_ID_ENV);
                        env.retain(|entry| {
                            !matches!(
                                entry["name"].as_str(),
                                Some(name)
                                    if name == POD_RUNTIME_IMAGE_DISK_ID_ENV
                                        || name == POD_RUNTIME_IMAGE_DISK_BUILD_ID_ENV
                                        || name == POD_RUNTIME_IMAGE_DIGEST_ENV
                                        || (is_standard
                                            && name == POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV)
                            )
                        });
                        if is_image_disk {
                            for entry in env.iter_mut() {
                                if entry["name"] == POD_RUNTIME_WORKSPACE_IMAGE_ENV
                                    && let Some(val) = entry.get("value").and_then(Value::as_str)
                                {
                                    entry["value"] =
                                        Value::String(strip_image_digest(val).to_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Strip @sha256:... digest on the published workspace `image-disk` volume,
    // and strip the Block-only `runtime-state` emptyDir volume on `standard`.
    if let Some(volumes) = pod_spec.get_mut("volumes").and_then(Value::as_array_mut) {
        if is_standard {
            volumes.retain(|v| v.get("name").and_then(Value::as_str) != Some("runtime-state"));
        }
        for volume in volumes {
            if volume.get("name").and_then(Value::as_str) == Some("image-disk")
                && let Some(reference) = volume.pointer("/image/reference").and_then(Value::as_str)
            {
                let stripped = strip_image_digest(reference).to_owned();
                volume["image"]["reference"] = Value::String(stripped);
            }
        }
    }

    // Strip non-security Kubernetes Pod scheduling/lifecycle metadata so adding
    // or tuning e.g. `priorityClassName` rotates slots via #7979 surge-before-drain
    // instead of draining every warm pool at once.
    if let Some(pod_obj) = pod_spec.as_object_mut() {
        // Filesystem-layout standard Pods set `hostUsers: false` while raw
        // Block standard Pods omit `hostUsers` (Kubernetes forbids
        // `volumeDevices` under `hostUsers: false`, #8023). Normalize only the
        // `false` value so Filesystem <-> Block cutovers keep the same
        // `rollout_family` for surge-before-drain.
        if is_standard && pod_obj.get("hostUsers") == Some(&Value::Bool(false)) {
            pod_obj.remove("hostUsers");
        }
        for field in [
            "priorityClassName",
            "preemptionPolicy",
            "tolerations",
            "topologySpreadConstraints",
            "terminationGracePeriodSeconds",
        ] {
            pod_obj.remove(field);
        }
    }

    spec
}

/// Program #2238 C3 review M1: every pool member's workspace container
/// carries its pool revision in its environment. A Pod's spec is immutable,
/// so the bind reads the revision the Pod booted with from the Pod itself;
/// adoption rewrites only the Sandbox's Pod-template metadata.
pub const POOL_REVISION_ENV: &str = "CODEWIRE_WORKSPACE_POOL_REVISION";

/// `spec` (a SandboxTemplate or Sandbox spec) without the revision marker.
pub fn without_revision_marker(spec: &Value) -> Value {
    let mut spec = spec.clone();
    if let Some(containers) = spec
        .pointer_mut("/podTemplate/spec/containers")
        .and_then(Value::as_array_mut)
    {
        for container in containers {
            if let Some(env) = container.get_mut("env").and_then(Value::as_array_mut) {
                env.retain(|entry| entry["name"] != POOL_REVISION_ENV);
            }
        }
    }
    spec
}

/// The pool revision a Pod spec's workspace container booted with, when it
/// carries exactly one literal marker.
pub fn pod_spec_pool_revision(pod_spec: &Value) -> Option<&str> {
    let workspace = pod_spec["containers"]
        .as_array()?
        .iter()
        .find(|container| container["name"] == "workspace")?;
    let mut markers = workspace["env"]
        .as_array()?
        .iter()
        .filter(|entry| entry["name"] == POOL_REVISION_ENV);
    match (markers.next(), markers.next()) {
        (Some(marker), None) if marker.get("valueFrom").is_none() => marker["value"].as_str(),
        _ => None,
    }
}

/// One rendered pool: the shared SandboxTemplate and its SandboxWarmPool.
#[derive(Clone, Debug, PartialEq)]
pub struct WarmPoolObjects {
    pub key: WarmPoolKey,
    pub name: String,
    pub revision: String,
    pub template: Value,
    pub pool: Value,
}

/// One configured pool, rendered by this replica from its own configuration.
#[derive(Clone, Debug, PartialEq)]
pub struct DesiredPool {
    pub configured: ConfiguredShape,
    pub objects: WarmPoolObjects,
}

impl DesiredPool {
    pub fn label(&self) -> String {
        shape_label(self.configured.shape)
    }
}

/// Render one pool from identity-free shape inputs.
///
/// `opts` must carry no environment identity: no name, environment or
/// organization, operation generation, token, projection digest, managed
/// client selection or confidential storage manifest. They must select the
/// identity-free (binding) workspace and a non-confidential runtime. Unless
/// `allow_unpinned_images` (diagnostic runtimes only), every image the Pod
/// names must be digest-pinned, so the revision covers each digest.
pub fn render_warm_pool(
    namespace: &str,
    opts: &TemplateOpts,
    replicas: i32,
    allow_unpinned_images: bool,
) -> anyhow::Result<WarmPoolObjects> {
    validate_pool_template_opts(opts)?;
    anyhow::ensure!(replicas >= 0, "warm pool replicas must not be negative");
    let key = WarmPoolKey::new(
        WorkspaceShape::of(opts),
        opts.effective_workspace_storage_class(),
        namespace,
        &opts.server_namespace,
    )?;
    // The spec never names its template, so the revision is computed before
    // the name it is part of.
    let mut template = render_sandbox_template(namespace, opts);
    if !allow_unpinned_images {
        for image in pod_template_images(&template["spec"]["podTemplate"]["spec"]) {
            anyhow::ensure!(
                digest_pinned(image),
                "warm pool image {image:?} is not digest-pinned"
            );
        }
    }
    let revision = pool_revision(&template["spec"]);
    let name = key.name(&revision);
    template["metadata"]["name"] = Value::from(name.clone());
    let workspace = template["spec"]["podTemplate"]["spec"]["containers"]
        .as_array_mut()
        .and_then(|containers| {
            containers
                .iter_mut()
                .find(|container| container["name"] == "workspace")
        })
        .ok_or_else(|| anyhow::anyhow!("warm pool rendering has no workspace container"))?;
    match workspace.get_mut("env").and_then(Value::as_array_mut) {
        Some(env) => env.push(json!({ "name": POOL_REVISION_ENV, "value": revision })),
        None => workspace["env"] = json!([{ "name": POOL_REVISION_ENV, "value": revision }]),
    }
    let metadata = &mut template["metadata"];
    metadata["labels"] = pool_labels();
    metadata["annotations"] = json!({ POOL_REVISION_ANNOTATION: revision });
    let pool = json!({
        "apiVersion": EXTENSIONS_API_VERSION,
        "kind": "SandboxWarmPool",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": pool_labels(),
            "annotations": { POOL_REVISION_ANNOTATION: revision },
        },
        "spec": {
            "replicas": replicas,
            "sandboxTemplateRef": { "name": name },
            // A changed template replaces every unclaimed member at once, so
            // the reconciler (C2) may change it only once the image cache is
            // warm.
            "updateStrategy": { "type": "Recreate" },
        },
    });
    Ok(WarmPoolObjects {
        key,
        name,
        revision,
        template,
        pool,
    })
}

/// The fork removes this from an adopted Sandbox when the pool set it.
const SAFE_TO_EVICT_ANNOTATION: &str = "cluster-autoscaler.kubernetes.io/safe-to-evict";

/// Program #2238 C3: whether a pool-born Sandbox carries `rendered` (a
/// SandboxTemplate rendering): an equivalent Pod spec, Pod annotations and
/// volume claim templates ([`spec_equivalent`]), and every rendered Pod
/// label. Adoption adds labels and may remove the pool's safe-to-evict
/// annotation. Anything else that is extra, missing or different refuses
/// with its JSON path.
pub fn sandbox_matches_rendering(sandbox: &Value, rendered: &Value) -> Result<(), String> {
    for path in ["/spec/podTemplate/spec", "/spec/volumeClaimTemplates"] {
        spec_equivalent(
            rendered.pointer(path).unwrap_or(&Value::Null),
            sandbox.pointer(path).unwrap_or(&Value::Null),
            path,
        )?;
    }
    let annotations = |object: &Value| -> Value {
        let mut annotations = object
            .pointer("/spec/podTemplate/metadata/annotations")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if let Some(map) = annotations.as_object_mut() {
            map.remove(SAFE_TO_EVICT_ANNOTATION);
        }
        annotations
    };
    spec_equivalent(
        &annotations(rendered),
        &annotations(sandbox),
        "/spec/podTemplate/metadata/annotations",
    )?;
    let live_labels = sandbox.pointer("/spec/podTemplate/metadata/labels");
    for (key, value) in rendered
        .pointer("/spec/podTemplate/metadata/labels")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if live_labels.and_then(|labels| labels.get(key)) != Some(value) {
            return Err(format!("/spec/podTemplate/metadata/labels/{key}"));
        }
    }
    Ok(())
}

/// Whether `live` is the stored form of `expected`, a rendered Pod spec
/// fragment. The API server and the agent-sandbox controller store a spec
/// differently from its rendering without changing it: the controller copies
/// a template through typed Go structs, which canonicalize quantities
/// (`1000m` as `1`, `4096Mi` as `4Gi`) and drop empty `omitempty` fields (an
/// empty env value), and the CRD may add its scalar defaults (an empty name,
/// `false`, protocol `TCP`). Anything else that is extra, missing or
/// different refuses with its JSON path.
pub fn spec_equivalent(expected: &Value, live: &Value, path: &str) -> Result<(), String> {
    match (expected, live) {
        (Value::Object(expected), Value::Object(live)) => {
            for (key, value) in expected {
                let at = format!("{path}/{key}");
                match live.get(key) {
                    Some(live) => spec_equivalent(value, live, &at)?,
                    None if omitted_when_empty(value) => {}
                    None => return Err(at),
                }
            }
            for (key, value) in live {
                if !expected.contains_key(key) && !crd_default(key, value) {
                    return Err(format!("{path}/{key}"));
                }
            }
            Ok(())
        }
        (Value::Array(expected), Value::Array(live)) if expected.len() == live.len() => expected
            .iter()
            .zip(live)
            .enumerate()
            .try_for_each(|(index, (expected, live))| {
                spec_equivalent(expected, live, &format!("{path}/{index}"))
            }),
        (Value::String(expected), Value::String(live))
            if quantity_path(path) && super::client::quantities_equal(expected, live) =>
        {
            Ok(())
        }
        (expected, live) if expected == live => Ok(()),
        _ => Err(path.to_owned()),
    }
}

/// A rendered value a Go `omitempty` field drops. A rendered `false` is never
/// one: Kubernetes keeps security-relevant booleans such as
/// `automountServiceAccountToken` as pointers, so absent means the API
/// default, which may be `true` (review L1).
fn omitted_when_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

/// A value the API server may add with its CRD default.
fn crd_default(key: &str, value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty() || (key == "protocol" && text == "TCP"),
        Value::Bool(flag) => !flag,
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        Value::Number(_) => false,
    }
}

/// Resource quantities, which the controller may store canonicalized.
fn quantity_path(path: &str) -> bool {
    path.contains("/resources/requests/")
        || path.contains("/resources/limits/")
        || path.ends_with("/sizeLimit")
}

/// Refuse shape inputs that carry any environment state, no binding
/// listener, the confidential runtime, or a workload entrypoint.
pub fn validate_pool_template_opts(opts: &TemplateOpts) -> anyhow::Result<()> {
    anyhow::ensure!(
        opts.runtime_profile_spec().profile != RUNTIME_PROFILE_CONFIDENTIAL,
        "confidential workspaces are never pooled"
    );
    opts.validate_hosted_egress()?;
    // The template admits orchestration to a member's 7777 and 2222 from
    // birth (codewire#3626). That is safe only while nothing in an unbound
    // member listens: a pool runs the canonical first-party image under the
    // managed supervisor, beside at most the platform keepalive (`sleep
    // infinity`, which a deployment whose workspace repository is not a
    // `codewiresh/` one renders), never a workload entrypoint that could
    // listen on either port before the bind.
    anyhow::ensure!(
        opts.image_command.is_empty()
            || opts.image_command == super::template::WORKSPACE_KEEPALIVE_COMMAND,
        "warm pools run only the managed supervisor and the platform keepalive, never a workload entrypoint"
    );
    anyhow::ensure!(
        !opts.workspace_binding_url.trim().is_empty(),
        "warm pools render only workspaces that bind"
    );
    let environment_state = [
        ("name", !opts.name.is_empty()),
        ("environment ID", !opts.environment_id.is_empty()),
        ("organization ID", !opts.organization_id.is_empty()),
        ("operation generation", opts.operation_generation != 0),
        (
            "projection digest",
            opts.projection_selection_sha256.is_some(),
        ),
        (
            "managed credential clients",
            opts.managed_credential_clients != Default::default(),
        ),
        (
            "confidential storage manifest",
            !opts.confidential_storage_manifest_uri.is_empty(),
        ),
    ];
    for (field, present) in environment_state {
        anyhow::ensure!(!present, "warm pool inputs carry an environment {field}");
    }
    Ok(())
}

fn pool_labels() -> Value {
    json!({
        MANAGED_BY_LABEL: "codewire",
        LABEL_TYPE: WARM_POOL_TYPE,
    })
}

/// Selects every warm pool and pool template Codewire owns.
pub fn pool_label_selector() -> String {
    format!("{MANAGED_BY_LABEL}=codewire,{LABEL_TYPE}={WARM_POOL_TYPE}")
}

/// Whether a live object carries the pool labels (other labels, such as the
/// fork's template-reference hash, may be added beside them).
pub fn has_pool_labels(labels: Option<&std::collections::BTreeMap<String, String>>) -> bool {
    labels.is_some_and(|labels| {
        labels.get(MANAGED_BY_LABEL).map(String::as_str) == Some("codewire")
            && labels.get(LABEL_TYPE).map(String::as_str) == Some(WARM_POOL_TYPE)
    })
}

/// Every image a Pod spec runs or mounts: containers, init containers and
/// image volumes.
pub fn pod_template_images(pod_spec: &Value) -> Vec<&str> {
    let containers = ["containers", "initContainers"]
        .into_iter()
        .filter_map(|field| pod_spec[field].as_array())
        .flatten()
        .filter_map(|container| container["image"].as_str());
    let volumes = pod_spec["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|volume| volume["image"]["reference"].as_str());
    containers.chain(volumes).collect()
}

/// An image reference that names an exact `@sha256:` manifest digest, with or
/// without a tag.
pub(crate) fn digest_pinned(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(name, digest)| {
        !name.is_empty()
            && !name.contains(char::is_whitespace)
            && digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn kubernetes_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
        && value.starts_with(|ch: char| ch.is_ascii_alphanumeric())
        && value.ends_with(|ch: char| ch.is_ascii_alphanumeric())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(any(test, feature = "test-support"))]
pub fn controller_copy(rendered: &Value) -> Value {
    fn walk(value: &mut Value, path: &str) {
        match value {
            Value::Object(fields) => {
                fields.retain(|key, field| !(key == "value" && field.as_str() == Some("")));
                for (key, field) in fields.iter_mut() {
                    walk(field, &format!("{path}/{key}"));
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter_mut().enumerate() {
                    walk(item, &format!("{path}/{index}"));
                }
            }
            Value::String(text) if path.contains("/resources/") => {
                let canonical = match text.as_str() {
                    "1000m" => "1",
                    "2000m" => "2",
                    "4096Mi" => "4Gi",
                    "8192Mi" => "8Gi",
                    other => other,
                };
                *text = canonical.to_owned();
            }
            _ => {}
        }
    }
    let mut copy = rendered.clone();
    walk(&mut copy, "");
    copy
}

#[cfg(test)]
#[path = "warm_pool_tests.rs"]
pub(crate) mod tests;
