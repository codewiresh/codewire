//! Names and rendered objects of a hosted disk snapshot (#3046 H1).
//!
//! Every Kubernetes name derives from the snapshot's id, never a user string.
//! The clearing Sandbox has no environment label, so an environment's destroy
//! and residue proof never see it, and no binding, network, credential or
//! service-account token, so it can do nothing but clear its own volume.

use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use serde_json::{Value, json};

use super::template::SANDBOX_SERVICE_ACCOUNT;
use super::{EXTENSIONS_API_VERSION, LABEL_TYPE};

const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
const MANAGED_BY_CODEWIRE: &str = "codewire";

pub const VOLUME_SNAPSHOT_API_VERSION: &str = "snapshot.storage.k8s.io/v1";
pub const LABEL_SNAPSHOT_ID: &str = "codewire.sh/snapshot-id";
/// The raw snapshot's record of its source's volume mode, which decides how
/// its restore is cleared. A raw snapshot without it is a Filesystem one: a
/// release before this label took no other.
pub const LABEL_SOURCE_VOLUME_MODE: &str = "codewire.sh/source-volume-mode";
const NAME_PREFIX: &str = "cw-snap-";
const CHECKPOINT_NAME_PREFIX: &str = "cw-ckpt-";
const FORK_NAME_PREFIX: &str = "cw-fork-";

/// Which hosted capture surface owns a set of CSI VolumeSnapshot and clearing
/// Sandbox objects (#6819). Every kind reuses the same capture/verification
/// pipeline while keeping Kubernetes object names strictly disjoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureKind {
    /// Durable, reusable hosted Snapshot (`hosted_snapshots`, `cw-snap-<id>`).
    Snapshot,
    /// Per-Sandbox in-place VM Checkpoint (`environment_checkpoints`, `cw-ckpt-<id>`).
    Checkpoint,
    /// Ephemeral internal live-fork capture (`environment_fork_captures`, `cw-fork-<id>`).
    EphemeralFork,
}

impl CaptureKind {
    pub const ALL: [Self; 3] = [Self::Snapshot, Self::Checkpoint, Self::EphemeralFork];

    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Snapshot => NAME_PREFIX,
            Self::Checkpoint => CHECKPOINT_NAME_PREFIX,
            Self::EphemeralFork => FORK_NAME_PREFIX,
        }
    }
}
/// The role a clearing object carries in `codewire.sh/type`.
const CLEARING_TYPE: &str = "snapshot-clearing";
/// Where the clearing container mounts the volume.
pub const CLEARING_MOUNT_PATH: &str = "/workspace";
/// The hidden `cw` command clearing runs (`codewire-cli-bin`).
pub const CLEARING_COMMAND: &str = "__snapshot-clear";
/// Where a Block restore appears in the clearing container.
pub const CLEARING_DEVICE_PATH: &str = "/dev/codewire-clearing";
/// Where a Block clearing writes its report line, which Kubernetes keeps as the
/// container's termination message for the worker to log.
pub const CLEARING_REPORT_PATH: &str = "/dev/termination-log";
/// `cw` in the support image, as `DAEMON_INIT_CONTAINER` copies it.
const SUPPORT_IMAGE_CW: &str = "/usr/local/bin/cw";

/// Whether creating a `VolumeSnapshot` created a fresh snapshot or observed a
/// preexisting one (HTTP 409 Conflict).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotCreateOutcome {
    Created,
    AlreadyExists,
}

/// The kept `VolumeSnapshot` for `kind` + `capture_id`.
pub fn kept_capture_name(kind: CaptureKind, capture_id: &str) -> String {
    format!("{}{capture_id}", kind.prefix())
}

/// The uncleared raw `VolumeSnapshot` for `kind` + `capture_id`.
pub fn raw_capture_name(kind: CaptureKind, capture_id: &str) -> String {
    format!("{}{capture_id}-raw", kind.prefix())
}

/// The clearing template and claim (and thus Sandbox/Pod) for `kind` + `capture_id`.
pub fn clearing_capture_name(kind: CaptureKind, capture_id: &str) -> String {
    format!("{}{capture_id}-clear", kind.prefix())
}

/// The clearing PVC created from the clearing template for `kind` + `capture_id`.
pub fn clearing_capture_volume_name(kind: CaptureKind, capture_id: &str) -> String {
    format!("workspace-{}", clearing_capture_name(kind, capture_id))
}

/// The kept snapshot.
pub fn kept_snapshot_name(snapshot_id: &str) -> String {
    kept_capture_name(CaptureKind::Snapshot, snapshot_id)
}

/// The uncleared copy of the source's disk. It holds delivered sign-ins whole
/// and never outlives its capture.
pub fn raw_snapshot_name(snapshot_id: &str) -> String {
    raw_capture_name(CaptureKind::Snapshot, snapshot_id)
}

/// The clearing template and claim, and so its Sandbox and Pod.
pub fn clearing_name(snapshot_id: &str) -> String {
    clearing_capture_name(CaptureKind::Snapshot, snapshot_id)
}

/// The volume the controller creates from the clearing template.
pub fn clearing_volume_name(snapshot_id: &str) -> String {
    clearing_capture_volume_name(CaptureKind::Snapshot, snapshot_id)
}

/// Whether a Sandbox is a clearing Sandbox (for any [`CaptureKind`]), which no
/// environment owns and no bill covers. An environment's Sandbox is named
/// `sandbox-<id>`, a pool member's `cw-pool-*`.
pub fn is_clearing_sandbox(name: &str) -> bool {
    CaptureKind::ALL
        .iter()
        .any(|kind| name.starts_with(kind.prefix()))
}

/// A source volume's clearing layout, recorded on its raw snapshot so
/// clearing knows how to scrub it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeMode {
    /// A volume the node formats and the guest reaches over virtio-fs, so a
    /// guest never reads its free blocks. Clearing zeroes the current token
    /// files only (option A). Removed with the virtio-fs workspace path at
    /// the Block cutover (#3718), together with every branch on it.
    Filesystem,
    /// A volume the guest formats and reads block by block, so clearing also
    /// wipes every block its guest cannot read through the filesystem.
    Block,
    /// A `standard` runtime Filesystem volume whose guest home and workspace
    /// live inside `runtime/vms/<vm>/disks/state.raw` (#5602). Clearing
    /// scrubs logins and wipes free blocks inside `state.raw` without
    /// mounting it (`cw __snapshot-clear --standard-vm`).
    StandardVm,
    /// A live `standard` runtime Filesystem volume from an intercepted source
    /// (`interception = true`, #4002) carrying a host-verified Cloud Hypervisor
    /// `vm.snapshot` checkpoint (#7242). Clearing verifies the sealed
    /// checkpoint digests and strips hibernate artifacts without mutating
    /// `state.raw` (`cw __snapshot-clear --standard-vm-live-checkpoint`).
    StandardVmLiveCheckpoint,
    /// A `standard` runtime raw Block PVC (#8023) whose block device directly
    /// holds the unified ext4 state disk (`agent-homes/codex`, `home/.codex`,
    /// `home/.claude`, `home/.gemini/antigravity-cli`, `codewire/cw-runtime`).
    /// Clearing runs non-root on `runtimeClassName: standard` (since gVisor
    /// cannot open raw `volumeDevices`) without mounting the device
    /// (`cw __snapshot-clear --standard-vm-block`).
    StandardVmBlock,
}

impl VolumeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Filesystem => "Filesystem",
            Self::Block => "Block",
            Self::StandardVm => "StandardVm",
            Self::StandardVmLiveCheckpoint => "StandardVmLiveCheckpoint",
            Self::StandardVmBlock => "StandardVmBlock",
        }
    }

    /// The mode a raw snapshot's label records; an absent label is
    /// Filesystem, and anything else is refused.
    pub fn from_label(label: Option<&str>) -> Option<Self> {
        match label {
            None | Some("Filesystem") => Some(Self::Filesystem),
            Some("Block") => Some(Self::Block),
            Some("StandardVm") => Some(Self::StandardVm),
            Some("StandardVmLiveCheckpoint") => Some(Self::StandardVmLiveCheckpoint),
            Some("StandardVmBlock") => Some(Self::StandardVmBlock),
            Some(_) => None,
        }
    }

    /// Whether this mode restores into a raw `volumeMode: Block` PVC.
    pub fn is_raw_block(self) -> bool {
        matches!(self, Self::Block | Self::StandardVmBlock)
    }
}

/// A VolumeSnapshot of `source_pvc`. A raw snapshot records its source's
/// volume mode; the kept snapshot passes `None`.
pub fn render_volume_snapshot(
    namespace: &str,
    name: &str,
    snapshot_id: &str,
    source_pvc: &str,
    snapshot_class: &str,
    source_mode: Option<VolumeMode>,
) -> Value {
    let mut labels = json!({ LABEL_SNAPSHOT_ID: snapshot_id });
    if let Some(mode) = source_mode {
        labels[LABEL_SOURCE_VOLUME_MODE] = mode.as_str().into();
    }
    json!({
        "apiVersion": VOLUME_SNAPSHOT_API_VERSION,
        "kind": "VolumeSnapshot",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": labels,
        },
        "spec": {
            "volumeSnapshotClassName": snapshot_class,
            "source": { "persistentVolumeClaimName": source_pvc },
        },
    })
}

/// What a clearing Sandbox needs from the deployment and the raw snapshot.
pub struct ClearingOpts<'a> {
    pub kind: CaptureKind,
    pub snapshot_id: &'a str,
    pub support_image: &'a str,
    pub runtime_class: &'a str,
    pub storage_class: &'a str,
    /// The raw snapshot's `status.restoreSize`.
    pub restore_size: &'a str,
    /// The raw snapshot's source volume mode, which its restore keeps.
    pub volume_mode: VolumeMode,
}

/// The template of a clearing Sandbox: one container that clears a restore of
/// the raw snapshot and exits.
///
/// A Block restore reaches the container as a device. The container clears its
/// files through debugfs without mounting it, and wipes every block its guest
/// cannot read (`cw __snapshot-clear --block`), all inside the clearing VM, so
/// the host never parses the guest's filesystem. Nothing mounts it, so the
/// container holds no `SYS_ADMIN` (#4013).
pub fn render_clearing_template(namespace: &str, opts: &ClearingOpts<'_>) -> Value {
    let name = clearing_capture_name(opts.kind, opts.snapshot_id);
    let (command, storage) = match opts.volume_mode {
        VolumeMode::Filesystem => (
            json!([SUPPORT_IMAGE_CW, CLEARING_COMMAND, CLEARING_MOUNT_PATH]),
            json!({
                "volumeMounts": [{ "name": "workspace", "mountPath": CLEARING_MOUNT_PATH }],
            }),
        ),
        VolumeMode::Block => (
            json!([
                SUPPORT_IMAGE_CW,
                CLEARING_COMMAND,
                "--block",
                CLEARING_DEVICE_PATH,
                "--report",
                CLEARING_REPORT_PATH
            ]),
            json!({
                "volumeDevices": [{ "name": "workspace", "devicePath": CLEARING_DEVICE_PATH }],
                "terminationMessagePath": CLEARING_REPORT_PATH,
            }),
        ),
        VolumeMode::StandardVm => (
            json!([
                SUPPORT_IMAGE_CW,
                CLEARING_COMMAND,
                "--standard-vm",
                CLEARING_MOUNT_PATH,
                "--report",
                CLEARING_REPORT_PATH
            ]),
            json!({
                "volumeMounts": [{ "name": "workspace", "mountPath": CLEARING_MOUNT_PATH }],
                "terminationMessagePath": CLEARING_REPORT_PATH,
            }),
        ),
        VolumeMode::StandardVmLiveCheckpoint => (
            json!([
                SUPPORT_IMAGE_CW,
                CLEARING_COMMAND,
                "--standard-vm-live-checkpoint",
                CLEARING_MOUNT_PATH,
                "--report",
                CLEARING_REPORT_PATH
            ]),
            json!({
                "volumeMounts": [{ "name": "workspace", "mountPath": CLEARING_MOUNT_PATH }],
                "terminationMessagePath": CLEARING_REPORT_PATH,
            }),
        ),
        VolumeMode::StandardVmBlock => (
            json!([
                SUPPORT_IMAGE_CW,
                CLEARING_COMMAND,
                "--standard-vm-block",
                CLEARING_DEVICE_PATH,
                "--report",
                CLEARING_REPORT_PATH
            ]),
            json!({
                "volumeDevices": [{ "name": "workspace", "devicePath": CLEARING_DEVICE_PATH }],
                "terminationMessagePath": CLEARING_REPORT_PATH,
            }),
        ),
    };
    let is_standard_vm = matches!(
        opts.volume_mode,
        VolumeMode::StandardVm | VolumeMode::StandardVmLiveCheckpoint | VolumeMode::StandardVmBlock
    );
    let container_security_context = if is_standard_vm {
        json!({
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": { "drop": ["ALL"] },
            "seccompProfile": { "type": "RuntimeDefault" },
        })
    } else {
        json!({
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": { "drop": ["ALL"], "add": ["DAC_OVERRIDE", "FOWNER"] },
            "seccompProfile": { "type": "RuntimeDefault" },
        })
    };
    let mut container = json!({
        "name": "clear",
        "image": opts.support_image,
        "command": command,
        "resources": {
            "requests": { "cpu": "250m", "memory": "256Mi" },
            "limits": { "cpu": "1", "memory": "512Mi" },
        },
        "securityContext": container_security_context,
    });
    for (key, value) in storage.as_object().expect("an object") {
        container[key] = value.clone();
    }
    let pod_security_context = match opts.volume_mode {
        VolumeMode::StandardVmBlock => {
            // Non-root with fsGroup 1000 so kubelet grants group RW on the raw
            // Block device without root or Linux capabilities (#8023).
            json!({
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "runAsNonRoot": true,
                "fsGroup": 1000,
                "seccompProfile": { "type": "RuntimeDefault" },
            })
        }
        VolumeMode::StandardVm | VolumeMode::StandardVmLiveCheckpoint => {
            // Every file on a `standard` Filesystem PVC is written by
            // `pod-runtime` as 1000:1000, so clearing runs non-root with zero
            // Linux capabilities and OnRootMismatch (#8110).
            json!({
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "runAsNonRoot": true,
                "fsGroup": 1000,
                "fsGroupChangePolicy": "OnRootMismatch",
                "seccompProfile": { "type": "RuntimeDefault" },
            })
        }
        VolumeMode::Filesystem | VolumeMode::Block => {
            // Root, because a tenant's files may have any mode, with only the
            // capabilities that needs. No fsGroup: the kubelet changes nothing on
            // the volume.
            json!({ "runAsUser": 0, "runAsGroup": 0 })
        }
    };
    let mut pod_spec = json!({
        "restartPolicy": "Never",
        "serviceAccountName": SANDBOX_SERVICE_ACCOUNT,
        "automountServiceAccountToken": false,
        "enableServiceLinks": false,
        "securityContext": pod_security_context,
        "containers": [container],
    });
    // Kubernetes forbids raw Block `volumeDevices` when `hostUsers: false`, so
    // only Filesystem `standard` clearing Pods isolate the user namespace
    // (#8110, #8023).
    if matches!(
        opts.volume_mode,
        VolumeMode::StandardVm | VolumeMode::StandardVmLiveCheckpoint
    ) {
        pod_spec["hostUsers"] = json!(false);
    }
    if !opts.runtime_class.is_empty() {
        pod_spec["runtimeClassName"] = opts.runtime_class.into();
    }
    let mut claim_spec = json!({
        "accessModes": ["ReadWriteOnce"],
        "storageClassName": opts.storage_class,
        "resources": { "requests": { "storage": opts.restore_size } },
        "dataSource": {
            "apiGroup": "snapshot.storage.k8s.io",
            "kind": "VolumeSnapshot",
            "name": raw_capture_name(opts.kind, opts.snapshot_id),
        },
    });
    if opts.volume_mode.is_raw_block() {
        claim_spec["volumeMode"] = "Block".into();
    }
    json!({
        "apiVersion": EXTENSIONS_API_VERSION,
        "kind": "SandboxTemplate",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                LABEL_TYPE: CLEARING_TYPE,
                LABEL_SNAPSHOT_ID: opts.snapshot_id,
            },
        },
        "spec": {
            "podTemplate": {
                "metadata": {
                    "labels": {
                        LABEL_TYPE: CLEARING_TYPE,
                        LABEL_SNAPSHOT_ID: opts.snapshot_id,
                    },
                },
                "spec": pod_spec,
            },
            "volumeClaimTemplates": [{
                "metadata": { "name": "workspace" },
                "spec": claim_spec,
            }],
            // No ingress and no egress: the controller manages a policy that
            // admits nothing either way.
            "networkPolicy": { "ingress": [], "egress": [] },
        },
    })
}

/// Rendered direct clearing PVC + Pod pair (#7414) — replaces the legacy
/// `SandboxTemplate` + shadow `SandboxWarmPool` + `SandboxClaim` clearing path
/// with identical container spec, VM `runtimeClassName`, securityContext, and
/// zero-egress `cw-snapshot-clearing` NetworkPolicy isolation.
#[derive(Clone, Debug)]
pub struct DirectClearingObjects {
    pub pod_name: String,
    pub pvc_name: String,
    pub pvc: PersistentVolumeClaim,
    pub pod: Pod,
}

/// Render the direct clearing PVC (`workspace-cw-(snap|ckpt|fork)-<id>-clear`)
/// and Pod (`cw-(snap|ckpt|fork)-<id>-clear`) from [`render_clearing_template`].
pub fn render_direct_clearing_objects(
    namespace: &str,
    opts: &ClearingOpts<'_>,
) -> anyhow::Result<DirectClearingObjects> {
    let pod_name = clearing_capture_name(opts.kind, opts.snapshot_id);
    let pvc_name = clearing_capture_volume_name(opts.kind, opts.snapshot_id);
    let template = render_clearing_template(namespace, opts);

    let claim_spec = template
        .pointer("/spec/volumeClaimTemplates/0/spec")
        .ok_or_else(|| anyhow::anyhow!("clearing template missing volumeClaimTemplates[0].spec"))?
        .clone();
    let pvc_json = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": pvc_name,
            "namespace": namespace,
            "labels": {
                MANAGED_BY_LABEL: MANAGED_BY_CODEWIRE,
                LABEL_TYPE: CLEARING_TYPE,
                LABEL_SNAPSHOT_ID: opts.snapshot_id,
            },
        },
        "spec": claim_spec,
    });
    let pvc: PersistentVolumeClaim = serde_json::from_value(pvc_json)
        .map_err(|err| anyhow::anyhow!("deserialize direct clearing PVC {pvc_name}: {err}"))?;

    let mut pod_spec = template
        .pointer("/spec/podTemplate/spec")
        .ok_or_else(|| anyhow::anyhow!("clearing template missing podTemplate.spec"))?
        .clone();
    pod_spec["volumes"] = json!([{
        "name": "workspace",
        "persistentVolumeClaim": {
            "claimName": pvc_name,
        },
    }]);

    let pod_json = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": pod_name,
            "namespace": namespace,
            "labels": {
                MANAGED_BY_LABEL: MANAGED_BY_CODEWIRE,
                LABEL_TYPE: CLEARING_TYPE,
                LABEL_SNAPSHOT_ID: opts.snapshot_id,
            },
        },
        "spec": pod_spec,
    });
    let pod: Pod = serde_json::from_value(pod_json)
        .map_err(|err| anyhow::anyhow!("deserialize direct clearing Pod {pod_name}: {err}"))?;

    Ok(DirectClearingObjects {
        pod_name,
        pvc_name,
        pvc,
        pod,
    })
}

/// A Kubernetes quantity in bytes, for the binary and plain forms a volume's
/// size takes.
pub fn quantity_bytes(quantity: &str) -> Option<i64> {
    let quantity = quantity.trim();
    let (digits, unit) = match quantity.find(|c: char| !c.is_ascii_digit()) {
        Some(split) => quantity.split_at(split),
        None => (quantity, ""),
    };
    let scale: i64 = match unit {
        "" => 1,
        "Ki" => 1 << 10,
        "Mi" => 1 << 20,
        "Gi" => 1 << 30,
        "Ti" => 1 << 40,
        _ => return None,
    };
    digits.parse::<i64>().ok()?.checked_mul(scale)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::shadow_warm_pool_name;

    const ID: &str = "550e8400-e29b-41d4-a716-446655440000";

    fn opts() -> ClearingOpts<'static> {
        ClearingOpts {
            kind: CaptureKind::Snapshot,
            snapshot_id: ID,
            support_image: "registry.example/daemon@sha256:abc",
            runtime_class: "commodity",
            storage_class: "linstor-local",
            restore_size: "80Gi",
            volume_mode: VolumeMode::Filesystem,
        }
    }

    #[test]
    fn names_fit_kubernetes_and_derive_only_from_the_id() {
        for name in [
            kept_snapshot_name(ID),
            raw_snapshot_name(ID),
            clearing_name(ID),
            clearing_volume_name(ID),
            shadow_warm_pool_name(&clearing_name(ID)),
        ] {
            assert!(name.len() <= 63, "{name}");
            assert!(name.contains(&ID[..8]), "{name}");
        }
        assert_eq!(
            clearing_volume_name(ID),
            format!("workspace-{}", clearing_name(ID)),
            "the controller names a claim template's PVC <template>-<sandbox>"
        );
    }

    #[test]
    fn a_clearing_sandbox_is_told_apart_from_every_other_sandbox() {
        assert!(is_clearing_sandbox(&clearing_name(ID)));
        assert!(!is_clearing_sandbox(&super::super::claim_name(ID)));
        assert!(!is_clearing_sandbox("cw-pool-1000m-4096mi-80gi-add3f0f3-x"));
    }

    #[test]
    fn the_clearing_template_restores_the_raw_snapshot_and_holds_no_authority() {
        let template = render_clearing_template("dev-sandboxes", &opts());
        let claim = &template["spec"]["volumeClaimTemplates"][0]["spec"];
        assert_eq!(claim["dataSource"]["name"], raw_snapshot_name(ID));
        assert_eq!(claim["dataSource"]["kind"], "VolumeSnapshot");
        assert_eq!(claim["storageClassName"], "linstor-local");
        assert_eq!(claim["resources"]["requests"]["storage"], "80Gi");

        assert_eq!(template["spec"]["networkPolicy"]["ingress"], json!([]));
        assert_eq!(template["spec"]["networkPolicy"]["egress"], json!([]));
        let pod = &template["spec"]["podTemplate"]["spec"];
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert_eq!(pod["runtimeClassName"], "commodity");
        assert_eq!(pod["restartPolicy"], "Never");
        assert!(pod["securityContext"].get("fsGroup").is_none());
        let containers = pod["containers"].as_array().unwrap();
        assert_eq!(containers.len(), 1);
        let container = &containers[0];
        assert!(container.get("env").is_none());
        assert!(container.get("envFrom").is_none());
        assert_eq!(
            container["command"],
            json!(["/usr/local/bin/cw", "__snapshot-clear", "/workspace"])
        );
        assert_eq!(
            container["securityContext"]["capabilities"]["add"],
            json!(["DAC_OVERRIDE", "FOWNER"])
        );
        assert_eq!(pod["volumes"], Value::Null);
    }

    #[test]
    fn no_clearing_object_carries_an_environment_or_organization_label_of_the_source() {
        let template = render_clearing_template("dev-sandboxes", &opts());
        for object in [
            &template["metadata"]["labels"],
            &template["spec"]["podTemplate"]["metadata"]["labels"],
        ] {
            assert!(object.get(super::super::LABEL_ENV_ID).is_none());
            assert!(object.get(super::super::LABEL_ORG_ID).is_none());
            assert_eq!(object[LABEL_SNAPSHOT_ID], ID);
        }
    }

    #[test]
    fn a_filesystem_restore_is_mounted_by_the_node_and_gets_no_sys_admin() {
        let template = render_clearing_template("dev-sandboxes", &opts());
        let claim = &template["spec"]["volumeClaimTemplates"][0]["spec"];
        assert!(claim.get("volumeMode").is_none());
        let pod = &template["spec"]["podTemplate"]["spec"];
        let container = &pod["containers"][0];
        assert!(container.get("volumeDevices").is_none());
        assert_eq!(
            container["volumeMounts"],
            json!([{ "name": "workspace", "mountPath": "/workspace" }])
        );
        assert!(pod.get("volumes").is_none());
    }

    #[test]
    fn a_block_restore_is_a_device_the_clearing_vm_mounts_and_wipes() {
        let template = render_clearing_template(
            "dev-sandboxes",
            &ClearingOpts {
                volume_mode: VolumeMode::Block,
                ..opts()
            },
        );
        let claim = &template["spec"]["volumeClaimTemplates"][0]["spec"];
        assert_eq!(claim["volumeMode"], "Block");
        assert_eq!(claim["dataSource"]["name"], raw_snapshot_name(ID));
        assert_eq!(claim["resources"]["requests"]["storage"], "80Gi");

        assert_eq!(template["spec"]["networkPolicy"]["ingress"], json!([]));
        assert_eq!(template["spec"]["networkPolicy"]["egress"], json!([]));
        let pod = &template["spec"]["podTemplate"]["spec"];
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert_eq!(pod["runtimeClassName"], "commodity");
        let containers = pod["containers"].as_array().unwrap();
        assert_eq!(containers.len(), 1);
        let container = &containers[0];
        assert!(container.get("env").is_none());
        assert_eq!(
            container["command"],
            json!([
                "/usr/local/bin/cw",
                "__snapshot-clear",
                "--block",
                "/dev/codewire-clearing",
                "--report",
                "/dev/termination-log"
            ])
        );
        assert_eq!(container["terminationMessagePath"], "/dev/termination-log");
        assert_eq!(
            container["volumeDevices"],
            json!([{ "name": "workspace", "devicePath": "/dev/codewire-clearing" }])
        );
        // Nothing mounts the volume, the node or the container, so the
        // container holds no SYS_ADMIN (#4013).
        assert!(container.get("volumeMounts").is_none());
        assert!(pod.get("volumes").is_none());
        let security = &container["securityContext"];
        assert_eq!(
            security["capabilities"],
            json!({ "drop": ["ALL"], "add": ["DAC_OVERRIDE", "FOWNER"] })
        );
        assert_eq!(security["allowPrivilegeEscalation"], false);
        assert_eq!(security["readOnlyRootFilesystem"], true);
        assert!(security.get("privileged").is_none());
    }

    #[test]
    fn only_a_raw_snapshot_records_its_source_mode_and_an_unknown_one_is_refused() {
        let raw = render_volume_snapshot(
            "dev-sandboxes",
            &raw_snapshot_name(ID),
            ID,
            "workspace-sandbox-x",
            "linstor-local",
            Some(VolumeMode::Block),
        );
        assert_eq!(raw["metadata"]["labels"][LABEL_SOURCE_VOLUME_MODE], "Block");
        assert_eq!(raw["metadata"]["labels"][LABEL_SNAPSHOT_ID], ID);
        let kept = render_volume_snapshot(
            "dev-sandboxes",
            &kept_snapshot_name(ID),
            ID,
            &clearing_volume_name(ID),
            "linstor-local",
            None,
        );
        assert!(
            kept["metadata"]["labels"]
                .get(LABEL_SOURCE_VOLUME_MODE)
                .is_none()
        );

        assert_eq!(
            VolumeMode::from_label(Some("Block")),
            Some(VolumeMode::Block)
        );
        assert_eq!(
            VolumeMode::from_label(Some("Filesystem")),
            Some(VolumeMode::Filesystem)
        );
        assert_eq!(
            VolumeMode::from_label(Some("StandardVm")),
            Some(VolumeMode::StandardVm)
        );
        assert_eq!(
            VolumeMode::from_label(Some("StandardVmLiveCheckpoint")),
            Some(VolumeMode::StandardVmLiveCheckpoint)
        );
        assert_eq!(
            VolumeMode::from_label(Some("StandardVmBlock")),
            Some(VolumeMode::StandardVmBlock)
        );
        assert!(VolumeMode::Block.is_raw_block());
        assert!(VolumeMode::StandardVmBlock.is_raw_block());
        assert!(!VolumeMode::Filesystem.is_raw_block());
        assert!(!VolumeMode::StandardVm.is_raw_block());
        assert!(!VolumeMode::StandardVmLiveCheckpoint.is_raw_block());
        // A raw snapshot from a release before the label.
        assert_eq!(VolumeMode::from_label(None), Some(VolumeMode::Filesystem));
        assert_eq!(VolumeMode::from_label(Some("block")), None);
        assert_eq!(VolumeMode::from_label(Some("standard")), None);
    }

    #[test]
    fn a_standard_vm_restore_mounts_filesystem_and_runs_standard_vm_clear() {
        let template = render_clearing_template(
            "dev-sandboxes",
            &ClearingOpts {
                runtime_class: "standard",
                volume_mode: VolumeMode::StandardVm,
                ..opts()
            },
        );
        let claim = &template["spec"]["volumeClaimTemplates"][0]["spec"];
        // A standard Sandbox volume is a Filesystem PVC holding state.raw.
        assert!(claim.get("volumeMode").is_none());
        assert_eq!(claim["dataSource"]["name"], raw_snapshot_name(ID));
        assert_eq!(claim["resources"]["requests"]["storage"], "80Gi");

        let pod = &template["spec"]["podTemplate"]["spec"];
        assert_eq!(pod["runtimeClassName"], "standard");
        assert_eq!(pod["hostUsers"], false);
        assert_eq!(
            pod["securityContext"],
            json!({
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "runAsNonRoot": true,
                "fsGroup": 1000,
                "fsGroupChangePolicy": "OnRootMismatch",
                "seccompProfile": { "type": "RuntimeDefault" },
            })
        );
        let container = &pod["containers"][0];
        assert_eq!(
            container["command"],
            json!([
                "/usr/local/bin/cw",
                "__snapshot-clear",
                "--standard-vm",
                "/workspace",
                "--report",
                "/dev/termination-log"
            ])
        );
        assert_eq!(container["terminationMessagePath"], "/dev/termination-log");
        assert_eq!(
            container["volumeMounts"],
            json!([{ "name": "workspace", "mountPath": "/workspace" }])
        );
        assert!(container.get("volumeDevices").is_none());
        let security = &container["securityContext"];
        assert_eq!(security["capabilities"], json!({ "drop": ["ALL"] }));
        assert_eq!(security["allowPrivilegeEscalation"], false);
        assert_eq!(security["readOnlyRootFilesystem"], true);
        assert!(security.get("privileged").is_none());
    }

    #[test]
    fn a_standard_vm_live_checkpoint_restore_runs_live_checkpoint_verification() {
        let template = render_clearing_template(
            "dev-sandboxes",
            &ClearingOpts {
                kind: CaptureKind::Checkpoint,
                runtime_class: "standard",
                volume_mode: VolumeMode::StandardVmLiveCheckpoint,
                ..opts()
            },
        );
        assert_eq!(
            template["metadata"]["name"],
            clearing_capture_name(CaptureKind::Checkpoint, ID)
        );
        assert_eq!(
            template["spec"]["volumeClaimTemplates"][0]["spec"]["dataSource"]["name"],
            raw_capture_name(CaptureKind::Checkpoint, ID)
        );

        let template = render_clearing_template(
            "dev-sandboxes",
            &ClearingOpts {
                runtime_class: "standard",
                volume_mode: VolumeMode::StandardVmLiveCheckpoint,
                ..opts()
            },
        );
        let claim = &template["spec"]["volumeClaimTemplates"][0]["spec"];
        assert!(claim.get("volumeMode").is_none());
        assert_eq!(claim["dataSource"]["name"], raw_snapshot_name(ID));
        assert_eq!(claim["resources"]["requests"]["storage"], "80Gi");

        let pod = &template["spec"]["podTemplate"]["spec"];
        assert_eq!(pod["runtimeClassName"], "standard");
        assert_eq!(pod["hostUsers"], false);
        assert_eq!(
            pod["securityContext"],
            json!({
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "runAsNonRoot": true,
                "fsGroup": 1000,
                "fsGroupChangePolicy": "OnRootMismatch",
                "seccompProfile": { "type": "RuntimeDefault" },
            })
        );
        let container = &pod["containers"][0];
        assert_eq!(
            container["command"],
            json!([
                "/usr/local/bin/cw",
                "__snapshot-clear",
                "--standard-vm-live-checkpoint",
                "/workspace",
                "--report",
                "/dev/termination-log"
            ])
        );
        assert_eq!(container["terminationMessagePath"], "/dev/termination-log");
        assert_eq!(
            container["volumeMounts"],
            json!([{ "name": "workspace", "mountPath": "/workspace" }])
        );
        assert!(container.get("volumeDevices").is_none());
        let security = &container["securityContext"];
        assert_eq!(security["capabilities"], json!({ "drop": ["ALL"] }));
        assert_eq!(security["allowPrivilegeEscalation"], false);
        assert_eq!(security["readOnlyRootFilesystem"], true);
        assert!(security.get("privileged").is_none());
    }

    #[test]
    fn a_standard_vm_block_restore_uses_non_root_block_device_and_standard_vm_block_flag() {
        let template = render_clearing_template(
            "dev-sandboxes",
            &ClearingOpts {
                runtime_class: "standard",
                storage_class: "linstor-standard-block",
                volume_mode: VolumeMode::StandardVmBlock,
                ..opts()
            },
        );
        let claim = &template["spec"]["volumeClaimTemplates"][0]["spec"];
        assert_eq!(claim["volumeMode"], "Block");
        assert_eq!(claim["storageClassName"], "linstor-standard-block");
        assert_eq!(claim["dataSource"]["name"], raw_snapshot_name(ID));
        assert_eq!(claim["resources"]["requests"]["storage"], "80Gi");

        let pod = &template["spec"]["podTemplate"]["spec"];
        assert_eq!(pod["runtimeClassName"], "standard");
        assert!(pod.get("hostUsers").is_none());
        assert_eq!(
            pod["securityContext"],
            json!({
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "runAsNonRoot": true,
                "fsGroup": 1000,
                "seccompProfile": { "type": "RuntimeDefault" },
            })
        );
        let container = &pod["containers"][0];
        assert_eq!(
            container["command"],
            json!([
                "/usr/local/bin/cw",
                "__snapshot-clear",
                "--standard-vm-block",
                "/dev/codewire-clearing",
                "--report",
                "/dev/termination-log"
            ])
        );
        assert_eq!(container["terminationMessagePath"], "/dev/termination-log");
        assert_eq!(
            container["volumeDevices"],
            json!([{ "name": "workspace", "devicePath": "/dev/codewire-clearing" }])
        );
        assert!(container.get("volumeMounts").is_none());
        let security = &container["securityContext"];
        assert_eq!(security["capabilities"], json!({ "drop": ["ALL"] }));
        assert_eq!(security["allowPrivilegeEscalation"], false);
        assert_eq!(security["readOnlyRootFilesystem"], true);
        assert!(security.get("privileged").is_none());
    }

    #[test]
    fn quantities_read_as_bytes() {
        assert_eq!(quantity_bytes("80Gi"), Some(85_899_345_920));
        assert_eq!(quantity_bytes("85899345920"), Some(85_899_345_920));
        assert_eq!(quantity_bytes("512Mi"), Some(536_870_912));
        assert_eq!(quantity_bytes("1G"), None);
        assert_eq!(quantity_bytes(""), None);
    }

    #[test]
    fn capture_kinds_produce_disjoint_names_and_clearing_recognition() {
        assert_eq!(
            kept_capture_name(CaptureKind::Snapshot, ID),
            format!("cw-snap-{ID}")
        );
        assert_eq!(
            raw_capture_name(CaptureKind::Snapshot, ID),
            format!("cw-snap-{ID}-raw")
        );
        assert_eq!(
            kept_capture_name(CaptureKind::Checkpoint, ID),
            format!("cw-ckpt-{ID}")
        );
        assert_eq!(
            raw_capture_name(CaptureKind::Checkpoint, ID),
            format!("cw-ckpt-{ID}-raw")
        );
        assert_eq!(
            clearing_capture_name(CaptureKind::Checkpoint, ID),
            format!("cw-ckpt-{ID}-clear")
        );
        assert_eq!(
            clearing_capture_volume_name(CaptureKind::Checkpoint, ID),
            format!("workspace-cw-ckpt-{ID}-clear")
        );
        assert_eq!(
            kept_capture_name(CaptureKind::EphemeralFork, ID),
            format!("cw-fork-{ID}")
        );
        assert_eq!(
            clearing_capture_name(CaptureKind::EphemeralFork, ID),
            format!("cw-fork-{ID}-clear")
        );

        assert!(is_clearing_sandbox(&clearing_capture_name(
            CaptureKind::Snapshot,
            ID
        )));
        assert!(is_clearing_sandbox(&clearing_capture_name(
            CaptureKind::Checkpoint,
            ID
        )));
        assert!(is_clearing_sandbox(&clearing_capture_name(
            CaptureKind::EphemeralFork,
            ID
        )));
        assert!(!is_clearing_sandbox("sandbox-env-1"));
        assert!(!is_clearing_sandbox("cw-pool-2000m-4096mi-120gi-abcd1234"));
    }

    #[test]
    fn render_direct_clearing_objects_matches_all_kinds_and_volume_modes() {
        for kind in CaptureKind::ALL {
            for (mode, runtime_class) in [
                (VolumeMode::Filesystem, "gvisor"),
                (VolumeMode::Block, "gvisor"),
                (VolumeMode::StandardVm, "standard"),
                (VolumeMode::StandardVmLiveCheckpoint, "standard"),
                (VolumeMode::StandardVmBlock, "standard"),
            ] {
                let clearing_opts = ClearingOpts {
                    kind,
                    runtime_class,
                    volume_mode: mode,
                    ..opts()
                };
                let rendered =
                    render_direct_clearing_objects("dev-sandboxes", &clearing_opts).unwrap();
                assert_eq!(rendered.pod_name, clearing_capture_name(kind, ID));
                assert_eq!(rendered.pvc_name, clearing_capture_volume_name(kind, ID));
                assert!(rendered.pvc.metadata.owner_references.is_none());
                assert!(rendered.pod.metadata.owner_references.is_none());

                let pvc_labels = rendered.pvc.metadata.labels.as_ref().unwrap();
                assert_eq!(
                    pvc_labels.get(MANAGED_BY_LABEL).map(String::as_str),
                    Some(MANAGED_BY_CODEWIRE)
                );
                assert_eq!(
                    pvc_labels.get(LABEL_TYPE).map(String::as_str),
                    Some(CLEARING_TYPE)
                );
                assert_eq!(
                    pvc_labels.get(LABEL_SNAPSHOT_ID).map(String::as_str),
                    Some(ID)
                );

                let ds = rendered
                    .pvc
                    .spec
                    .as_ref()
                    .unwrap()
                    .data_source
                    .as_ref()
                    .unwrap();
                assert_eq!(ds.api_group.as_deref(), Some("snapshot.storage.k8s.io"));
                assert_eq!(ds.kind, "VolumeSnapshot");
                assert_eq!(ds.name, raw_capture_name(kind, ID));

                let pod_spec = rendered.pod.spec.as_ref().unwrap();
                assert_eq!(pod_spec.restart_policy.as_deref(), Some("Never"));
                assert_eq!(
                    pod_spec.service_account_name.as_deref(),
                    Some(SANDBOX_SERVICE_ACCOUNT)
                );
                assert_eq!(pod_spec.automount_service_account_token, Some(false));
                assert_eq!(pod_spec.enable_service_links, Some(false));
                assert_eq!(pod_spec.runtime_class_name.as_deref(), Some(runtime_class));
                let volumes = pod_spec.volumes.as_deref().unwrap();
                assert_eq!(volumes.len(), 1);
                assert_eq!(volumes[0].name, "workspace");
                assert_eq!(
                    volumes[0]
                        .persistent_volume_claim
                        .as_ref()
                        .unwrap()
                        .claim_name,
                    rendered.pvc_name
                );
                assert_eq!(pod_spec.containers.len(), 1);
                assert_eq!(pod_spec.containers[0].name, "clear");
                if runtime_class == "standard" {
                    let pod_sc = pod_spec.security_context.as_ref().unwrap();
                    assert_eq!(pod_sc.run_as_non_root, Some(true));
                    assert_eq!(pod_sc.run_as_user, Some(1000));
                    assert_eq!(pod_sc.run_as_group, Some(1000));
                    let caps = pod_spec.containers[0]
                        .security_context
                        .as_ref()
                        .unwrap()
                        .capabilities
                        .as_ref()
                        .unwrap();
                    assert_eq!(caps.drop.as_deref(), Some(&["ALL".to_owned()][..]));
                    assert!(caps.add.is_none());
                    if mode.is_raw_block() {
                        assert!(pod_spec.host_users.is_none());
                    } else {
                        assert_eq!(pod_spec.host_users, Some(false));
                    }
                }
            }
        }
    }

    #[test]
    fn standard_clearing_admission_contract_matches_kustomize_and_helm_vap() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
        let vap_paths = [
            repo_root.join("deployments/k8s/orchestration/direct-warm-pool-authz.yaml"),
            repo_root.join(
                "deployments/helm/codewire/templates/orchestration-direct-warm-pool-authz.yaml",
            ),
        ];
        for path in &vap_paths {
            let content = std::fs::read_to_string(path)
                .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
            let compact: String = content.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(
                compact.contains(
                    "!variables.isCreate || variables.isClearing || !variables.standardPod || ( size(variables.pod.containers) == 1 && variables.pod.containers[0].name == 'workspace'"
                ),
                "{}: non-clearing standard Pods must keep strict workspace/KVM admission rules",
                path.display()
            );
            assert!(
                compact.contains(
                    "(variables.gvisorPod || variables.standardPod || (has(variables.pod.runtimeClassName) ? variables.pod.runtimeClassName : '') in variables.runtimeClasses)"
                ),
                "{}: clearing Pods must admit standard and gvisor RuntimeClasses",
                path.display()
            );
            assert!(
                compact.contains(
                    "(!variables.standardPod || ( has(variables.pod.securityContext) && has(variables.pod.securityContext.runAsNonRoot) && variables.pod.securityContext.runAsNonRoot && has(variables.pod.securityContext.runAsUser) && variables.pod.securityContext.runAsUser == 1000 && has(variables.pod.securityContext.runAsGroup) && variables.pod.securityContext.runAsGroup == 1000))"
                ),
                "{}: standard clearing Pods must require non-root 1000:1000 Pod securityContext",
                path.display()
            );
            assert!(
                compact.contains(
                    "(variables.standardPod ? ( c.command == ['/usr/local/bin/cw', '__snapshot-clear', '--standard-vm-block', '/dev/codewire-clearing', '--report', '/dev/termination-log'] || c.command == ['/usr/local/bin/cw', '__snapshot-clear', '--standard-vm', '/workspace', '--report', '/dev/termination-log'] || c.command == ['/usr/local/bin/cw', '__snapshot-clear', '--standard-vm-live-checkpoint', '/workspace', '--report', '/dev/termination-log'] )"
                ),
                "{}: standard clearing Pods must only admit --standard-vm* clearing entrypoints",
                path.display()
            );
            assert!(
                compact.contains(
                    "(!variables.standardPod && c.securityContext.capabilities.add == ['DAC_OVERRIDE', 'FOWNER'])"
                ),
                "{}: standard clearing Pods must never add Linux capabilities",
                path.display()
            );
            assert!(
                compact.contains(
                    "(!variables.standardPod || has(c.volumeDevices) || (has(variables.pod.hostUsers) && !variables.pod.hostUsers))"
                ),
                "{}: Filesystem standard clearing Pods must require hostUsers: false",
                path.display()
            );
        }
    }
}
