//! The `standard` workspace Pod (#5602): one container of Codewire's runtime
//! image, whose entrypoint boots the workspace's VM over the workspace image's
//! published disk. `SPEC.md` section 4 states what the Pod holds, and "The
//! `standard` profile" in `docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md` what
//! admission requires of it.

use std::net::SocketAddrV4;

use serde_json::{Map, Value, json};

use codewire_daemon_proto::{
    POD_RUNTIME_DOCKER_DISK_MIB_ENV, POD_RUNTIME_EGRESS_MODE_BROKER, POD_RUNTIME_EGRESS_MODE_ENV,
    POD_RUNTIME_IMAGE_DIGEST_ENV, POD_RUNTIME_IMAGE_DISK_BUILD_ID_ENV,
    POD_RUNTIME_IMAGE_DISK_ID_ENV, POD_RUNTIME_IMAGE_DISK_MOUNT_PATH, POD_RUNTIME_MEMORY_MIB_ENV,
    POD_RUNTIME_PLATFORM_PEERS_ENV, POD_RUNTIME_RESTORE_GENERATION_ENV,
    POD_RUNTIME_STATE_DISK_MIB_ENV, POD_RUNTIME_STATE_MOUNT_PATH, POD_RUNTIME_UDP_PEERS_ENV,
    POD_RUNTIME_VCPUS_ENV, POD_RUNTIME_VM_STATE_ENV, POD_RUNTIME_VM_STATE_EXISTING,
    POD_RUNTIME_VM_STATE_NEW, POD_RUNTIME_WORKSPACE_IMAGE_ENV, POD_RUNTIME_WORKSPACE_INIT_ENV,
    POD_RUNTIME_WORKSPACE_INIT_IMAGE, POD_RUNTIME_WORKSPACE_INIT_SYSTEMD,
};

use crate::sandbox::runtime_config::{SANDBOX_RUNTIME_CONFIG_JSON_ENV, WorkspaceDiskConfig};
use crate::sandbox::runtime_images::{RuntimeImages, SystemdWorkspaceImage};

use super::runtime_policy::{
    RUNTIME_CLASS_STANDARD, STANDARD_VMM_CPU_MILLICORES, STANDARD_VMM_MEMORY_MIB,
};
use super::workspace::{apply_daemon_ready_probes, build_workspace_env, run_volume};
use super::{
    HostedEgressTemplate, SANDBOX_SERVICE_ACCOUNT, TemplateOpts, WORKSPACE_DAEMON_PORT,
    WORKSPACE_EPHEMERAL_STORAGE_GI, hosted_egress, identity,
};

/// The runtime image every `standard` workspace runs, by digest.
pub const STANDARD_RUNTIME_IMAGE_ENV: &str = "SANDBOX_STANDARD_RUNTIME_IMAGE";
/// The workspace image's published disk, as the line its publish step
/// prints: `<disk reference>@sha256:<digest> <image disk id> <build id>
/// <workspace image>@sha256:<manifest digest>`. The runtime refuses a
/// workspace image other than the one the disk was built from, so both come
/// from this one value.
pub const STANDARD_IMAGE_DISK_ENV: &str = "SANDBOX_STANDARD_IMAGE_DISK";
/// The one device a `standard` Pod is given, by the node's device plugin.
pub(crate) const KVM_DEVICE_RESOURCE: &str = "codewire.sh/kvm";
/// The runtime bounds the guest's power-off at 45 s, inside this.
const TERMINATION_GRACE_SECONDS: i64 = 60;
const IMAGE_DISK_VOLUME: &str = "image-disk";
/// The share of the Sandbox's volume its filesystem keeps for itself, which
/// the VM process cannot use: it is not root, so ext4's reserved blocks are
/// not its. The disks are sparse files of the rest, so the guest can never
/// fill the volume under them.
const STATE_DISK_RESERVE_PERCENT: i64 = 7;
const STATE_DISK_RESERVE_MIB: i64 = 256;
/// The VM's root disk, its changes over the image, which `cw __pod-runtime`
/// also keeps on the Sandbox's volume. It costs the user this much of their
/// disk against `commodity` until it moves to the Pod's own storage (#5602).
const STANDARD_ROOT_DISK_MIB: i64 = 4_096;
/// The Docker data disk's share of the room the VM's disks have on the
/// volume; the state disk has the rest. The disks are never larger together
/// than that room, so the guest can never fill the volume under them.
const DOCKER_DISK_SHARE_PERCENT: i64 = 50;
/// The smallest Docker data disk `cw __pod-runtime` takes.
pub(super) const MIN_DOCKER_DISK_MIB: i64 = 1_024;
/// The smallest disk a `standard` workspace takes: its state and Docker disks
/// are then about 1.6 GiB each.
pub(super) const MIN_DISK_GIB: i64 = 8;
/// What `cw __pod-runtime` accepts (`crates/codewire-local-vmm`).
const MAX_VCPUS: i64 = 32;
const MEMORY_MIB_RANGE: std::ops::RangeInclusive<i64> = 128..=65_536;

/// One published dm-verity workspace disk for the `standard` runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandardWorkspaceDisk {
    workspace_image: String,
    disk_image: String,
    verity_root_hash: String,
    verity_salt: String,
    /// Whether this disk's workspace image boots systemd as its container's
    /// first process ([`StandardRuntime::with_systemd_repository`]).
    boots_systemd: bool,
}

impl StandardWorkspaceDisk {
    /// [`POD_RUNTIME_WORKSPACE_INIT_ENV`] for this disk.
    pub fn workspace_init(&self) -> &'static str {
        if self.boots_systemd {
            POD_RUNTIME_WORKSPACE_INIT_SYSTEMD
        } else {
            POD_RUNTIME_WORKSPACE_INIT_IMAGE
        }
    }

    /// The workspace image this disk was built from, by digest.
    pub fn workspace_image(&self) -> &str {
        &self.workspace_image
    }

    /// The published workspace disk image, by digest.
    pub fn disk_image(&self) -> &str {
        &self.disk_image
    }

    /// The 64-hex dm-verity root hash (`CODEWIRE_IMAGE_DISK_ID`).
    pub fn verity_root_hash(&self) -> &str {
        &self.verity_root_hash
    }

    /// The 32-hex dm-verity salt (`CODEWIRE_IMAGE_DISK_BUILD_ID`).
    pub fn verity_salt(&self) -> &str {
        &self.verity_salt
    }

    /// Whether this disk boots systemd as its container's first process.
    pub fn boots_systemd(&self) -> bool {
        self.boots_systemd
    }

    /// The Pod's one image volume for this workspace disk, exactly as rendered.
    pub fn image_disk_volume(&self) -> Value {
        json!({
            "name": IMAGE_DISK_VOLUME,
            "image": { "reference": self.disk_image, "pullPolicy": "IfNotPresent" },
        })
    }
}

/// The runtime image and the published workspace image disks a deployment's
/// `standard` workspaces run, parsed once at startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandardRuntime {
    runtime_image: String,
    /// Non-empty list of published dm-verity disks keyed by `workspace_image`.
    workspace_disks: Vec<StandardWorkspaceDisk>,
}

impl StandardRuntime {
    /// Construct from typed JSON configuration (`SANDBOX_RUNTIME_CONFIG_JSON`).
    pub fn from_config(
        runtime_image: &str,
        workspace_disks: &[WorkspaceDiskConfig],
    ) -> Result<Self, String> {
        let runtime_image = runtime_image.trim();
        if !crate::sandbox::warm_pool::digest_pinned(runtime_image) {
            return Err(
                "standard.runtime_image must name the runtime image by digest, such as \
                 registry.example.com/codewire/pod-runtime@sha256:<digest>; see docs/CONFIGURATION.md"
                    .to_owned(),
            );
        }
        if workspace_disks.is_empty() {
            return Err(
                "standard.workspace_disks must contain at least one workspace disk entry"
                    .to_owned(),
            );
        }
        let mut parsed_disks = Vec::with_capacity(workspace_disks.len());
        let mut seen_digests = std::collections::BTreeSet::new();
        for (index, entry) in workspace_disks.iter().enumerate() {
            let entry_num = index + 1;
            let workspace_image = entry.workspace_image.trim();
            let disk_image = entry.disk_image.trim();
            let verity_root_hash = entry.verity_root_hash.trim();
            let verity_salt = entry.verity_salt.trim();
            if !crate::sandbox::warm_pool::digest_pinned(workspace_image) {
                return Err(format!(
                    "standard.workspace_disks[{entry_num}].workspace_image must be pinned by @sha256:<64 hex>"
                ));
            }
            if !crate::sandbox::warm_pool::digest_pinned(disk_image) {
                return Err(format!(
                    "standard.workspace_disks[{entry_num}].disk_image must be pinned by @sha256:<64 hex>"
                ));
            }
            if !lowercase_hex(verity_root_hash, 64) {
                return Err(format!(
                    "standard.workspace_disks[{entry_num}].verity_root_hash must be 64 lowercase hex characters"
                ));
            }
            if !lowercase_hex(verity_salt, 32) {
                return Err(format!(
                    "standard.workspace_disks[{entry_num}].verity_salt must be 32 lowercase hex characters"
                ));
            }
            let Some(digest) = manifest_digest(workspace_image) else {
                return Err(format!(
                    "standard.workspace_disks[{entry_num}].workspace_image must be pinned by @sha256:<64 hex>"
                ));
            };
            if !seen_digests.insert(digest.to_owned()) {
                return Err(format!(
                    "standard.workspace_disks[{entry_num}] duplicates workspace_image digest sha256:{digest}"
                ));
            }
            parsed_disks.push(StandardWorkspaceDisk {
                workspace_image: workspace_image.to_owned(),
                disk_image: disk_image.to_owned(),
                verity_root_hash: verity_root_hash.to_owned(),
                verity_salt: verity_salt.to_owned(),
                boots_systemd: false,
            });
        }
        Ok(Self {
            runtime_image: runtime_image.to_owned(),
            workspace_disks: parsed_disks,
        })
    }

    /// [`STANDARD_RUNTIME_IMAGE_ENV`] and [`STANDARD_IMAGE_DISK_ENV`]: both,
    /// or neither for a deployment with no `standard` workspace. Anything
    /// else is refused, so a typo stops orchestration instead of rendering a
    /// Pod the node cannot start.
    pub fn parse(runtime_image: &str, image_disk: &str) -> Result<Option<Self>, String> {
        let runtime_image = runtime_image.trim();
        let image_disk = image_disk.trim();
        if runtime_image.is_empty() && image_disk.is_empty() {
            return Ok(None);
        }
        if !crate::sandbox::warm_pool::digest_pinned(runtime_image) {
            return Err(format!(
                "{STANDARD_RUNTIME_IMAGE_ENV} must name the runtime image by digest, such as \
                 registry.example.com/codewire/pod-runtime@sha256:<digest>; see docs/CONFIGURATION.md"
            ));
        }
        let fields: Vec<&str> = image_disk.split_whitespace().collect();
        let [reference, image_disk_id, build_id, workspace_image] = fields[..] else {
            return Err(image_disk_error());
        };
        if !crate::sandbox::warm_pool::digest_pinned(reference)
            || !lowercase_hex(image_disk_id, 64)
            || !lowercase_hex(build_id, 32)
            || !crate::sandbox::warm_pool::digest_pinned(workspace_image)
        {
            return Err(image_disk_error());
        }
        Ok(Some(Self {
            runtime_image: runtime_image.to_owned(),
            workspace_disks: vec![StandardWorkspaceDisk {
                workspace_image: workspace_image.to_owned(),
                disk_image: reference.to_owned(),
                verity_root_hash: image_disk_id.to_owned(),
                verity_salt: build_id.to_owned(),
                boots_systemd: false,
            }],
        }))
    }

    /// This runtime, booting systemd for every disk built from a
    /// digest-pinned image of the systemd workspace repository: a disk is the
    /// kind of the image it holds, by the rule a `commodity` create follows
    /// (docs/dev/SYSTEMD-WORKSPACE.md, "On the `standard` profile").
    pub fn with_systemd_repository(mut self, images: &RuntimeImages) -> Self {
        for disk in &mut self.workspace_disks {
            disk.boots_systemd =
                images.systemd_workspace(&disk.workspace_image) == SystemdWorkspaceImage::Pinned;
        }
        self
    }

    /// All configured workspace disks, in configuration order.
    pub fn workspace_disks(&self) -> &[StandardWorkspaceDisk] {
        &self.workspace_disks
    }

    /// The primary (first configured) workspace disk.
    pub fn primary_disk(&self) -> &StandardWorkspaceDisk {
        self.workspace_disks
            .first()
            .expect("StandardRuntime always holds at least one workspace disk")
    }

    /// Look up the published disk whose workspace image shares `image`'s
    /// manifest digest, whatever registry it names.
    pub fn disk_for(&self, image: &str) -> Option<&StandardWorkspaceDisk> {
        let digest = manifest_digest(image)?;
        self.workspace_disks
            .iter()
            .find(|disk| manifest_digest(&disk.workspace_image) == Some(digest))
    }

    /// The disk matching `image` by manifest digest, or [`Self::primary_disk`]
    /// when rendering against an arbitrary test image.
    pub fn disk_for_or_primary(&self, image: &str) -> &StandardWorkspaceDisk {
        self.disk_for(image).unwrap_or_else(|| self.primary_disk())
    }

    /// [`POD_RUNTIME_WORKSPACE_INIT_ENV`] for this runtime's primary disk.
    pub fn workspace_init(&self) -> &'static str {
        self.primary_disk().workspace_init()
    }

    /// The workspace image the primary disk was built from, by digest.
    pub fn workspace_image(&self) -> &str {
        self.primary_disk().workspace_image()
    }

    /// Whether the primary disk boots systemd as its container's first process
    /// ([`Self::with_systemd_repository`]).
    pub fn boots_systemd(&self) -> bool {
        self.primary_disk().boots_systemd()
    }

    /// The runtime image the Pod's one container runs, by digest.
    pub fn runtime_image(&self) -> &str {
        &self.runtime_image
    }

    /// The `sha256:<64 hex>` digest suffix of [`Self::runtime_image`].
    pub fn runtime_image_digest(&self) -> Option<&str> {
        self.runtime_image
            .rsplit_once('@')
            .map(|(_, digest)| digest)
            .filter(|digest| {
                digest
                    .strip_prefix("sha256:")
                    .is_some_and(|hex| lowercase_hex(hex, 64))
            })
    }

    /// The primary published workspace disk the Pod mounts read-only, by digest.
    pub fn image_disk(&self) -> &str {
        self.primary_disk().disk_image()
    }

    /// The Pod's one image volume for the primary workspace disk, exactly as
    /// rendered. A warm member's first bind admits this volume and no other
    /// image volume (#5602).
    pub fn image_disk_volume(&self) -> Value {
        self.primary_disk().image_disk_volume()
    }

    /// Whether the VM boots `image`: some configured workspace disk has the
    /// manifest digest of `image`, whatever registry it names.
    pub fn boots(&self, image: &str) -> bool {
        self.disk_for(image).is_some()
    }

    /// [`Self::parse`] of this process's environment, with its configured
    /// systemd workspace repository.
    pub fn from_env() -> Result<Option<Self>, String> {
        let read = |name: &str| std::env::var(name).unwrap_or_default();
        let images = crate::sandbox::runtime_images::configured();
        Ok(Self::parse(
            &read(STANDARD_RUNTIME_IMAGE_ENV),
            &read(STANDARD_IMAGE_DISK_ENV),
        )?
        .map(|runtime| runtime.with_systemd_repository(images)))
    }
}

/// The runtime profile a Pod of `image` renders on, on a deployment of
/// `deployment_profile`. A `standard` VM boots only the image its disk was
/// built from, so an environment that names any other image, a user's own or
/// a workspace image the disk was not republished for, renders on
/// `commodity` (`SPEC.md` section 4), which is a VM too.
pub fn runtime_profile_of<'a>(
    deployment_profile: &'a str,
    runtime: Option<&StandardRuntime>,
    image: &str,
) -> &'a str {
    if deployment_profile.trim() == super::RUNTIME_PROFILE_STANDARD
        && !runtime.is_some_and(|runtime| runtime.boots(image))
    {
        return super::RUNTIME_PROFILE_COMMODITY;
    }
    deployment_profile
}

/// The workspace image a `standard`-profile create or warm pool uses by
/// default: the `standard` disk's systemd workspace image when `profile` is
/// `standard` and the disk boots systemd, otherwise `canonical`
/// (`docs/dev/SYSTEMD-WORKSPACE.md`, "On the `standard` profile").
pub fn default_workspace_image<'a>(
    profile: &str,
    runtime: Option<&'a StandardRuntime>,
    canonical: &'a str,
) -> &'a str {
    if profile.trim() == super::RUNTIME_PROFILE_STANDARD
        && let Some(runtime) = runtime
        && runtime.boots_systemd()
    {
        return runtime.workspace_image();
    }
    canonical
}

fn image_disk_error() -> String {
    format!(
        "{STANDARD_IMAGE_DISK_ENV} must be the published disk's line: \
         <reference>@sha256:<digest>, its 64-hex image disk id, its 32-hex build id and \
         the workspace image it was built from by digest, separated by spaces; see \
         docs/CONFIGURATION.md"
    )
}

fn manifest_digest(image: &str) -> Option<&str> {
    image
        .rsplit_once("@sha256:")
        .map(|(_, digest)| digest)
        .filter(|digest| lowercase_hex(digest, 64))
}

fn lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Unbilled PVC headroom (in GiB) reserved on a `standard` Sandbox's thin-LVM
/// volume for the hibernate memory image and device state (#6647,
/// `docs/dev/SANDBOX-SLEEP.md`, "Volume space"). Never counted in `disk_gib`
/// billing and never given to the guest's state/Docker sparse disks.
pub(crate) fn hibernate_memory_headroom_gib(memory_mib: i64) -> i64 {
    memory_mib.max(0).saturating_add(512).saturating_add(1_023) / 1_024
}

/// Total PVC storage request (in GiB) for a `standard` Sandbox: the user's
/// billed `disk_gib` plus unbilled [`hibernate_memory_headroom_gib`].
pub(crate) fn standard_pvc_gib(disk_gib: i64, memory_mib: i64) -> i64 {
    disk_gib.saturating_add(hibernate_memory_headroom_gib(memory_mib))
}

/// Physical PVC storage request (in GiB) for a Sandbox of `runtime_profile`:
/// `standard` reserves unbilled hibernate memory headroom on top of `disk_gb`;
/// other profiles (`commodity`, `confidential`) request `disk_gb` directly (#6647).
pub(crate) fn workspace_pvc_target_gib(runtime_profile: &str, disk_gb: i32, memory_mb: i32) -> i32 {
    if runtime_profile == super::RUNTIME_PROFILE_STANDARD {
        i32::try_from(standard_pvc_gib(i64::from(disk_gb), i64::from(memory_mb))).unwrap_or(disk_gb)
    } else {
        disk_gb
    }
}

/// The room in MiB the VM's state and Docker disks share on a volume of
/// `disk_gib`, which also holds its root disk.
pub(super) fn disks_mib(disk_gib: i64) -> i64 {
    let volume = disk_gib.saturating_mul(1_024);
    volume.saturating_mul(100 - STATE_DISK_RESERVE_PERCENT) / 100
        - STATE_DISK_RESERVE_MIB
        - STANDARD_ROOT_DISK_MIB
}

/// The VM's Docker data disk, in MiB, on a volume of `disk_gib`.
pub(super) fn docker_disk_mib(disk_gib: i64) -> i64 {
    (disks_mib(disk_gib) * DOCKER_DISK_SHARE_PERCENT / 100).max(MIN_DOCKER_DISK_MIB)
}

/// The VM's home and workspace disk, in MiB, on a volume of `disk_gib`: the
/// room its Docker disk leaves.
pub(super) fn state_disk_mib(disk_gib: i64) -> i64 {
    disks_mib(disk_gib) - docker_disk_mib(disk_gib)
}

/// The VM's whole vCPUs for a CPU size in millicores.
fn vcpus(cpu_millicores: i64) -> i64 {
    cpu_millicores.saturating_add(999) / 1_000
}

/// Whether `data` is a `standard` Sandbox or SandboxTemplate object.
pub(crate) fn is_standard_runtime_object(data: &Value) -> bool {
    data.pointer("/spec/podTemplate/spec/runtimeClassName")
        .and_then(Value::as_str)
        == Some(RUNTIME_CLASS_STANDARD)
}

/// Validate the VM sizing bounds `cw __pod-runtime` enforces. Shared by fresh
/// template rendering and environment resize so neither can emit values the
/// runtime container rejects at boot.
pub(crate) fn validate_sizing(
    cpu_millicores: i64,
    memory_mib: i64,
    disk_gib: i64,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        disk_gib >= MIN_DISK_GIB,
        "a standard workspace keeps its VM's disks on its own volume, so it needs a disk of at least {MIN_DISK_GIB} GiB"
    );
    anyhow::ensure!(
        cpu_millicores > 0 && vcpus(cpu_millicores) <= MAX_VCPUS,
        "a standard workspace takes from 1 to {MAX_VCPUS} vCPUs"
    );
    anyhow::ensure!(
        MEMORY_MIB_RANGE.contains(&memory_mib),
        "a standard workspace takes from {} to {} MiB of memory",
        MEMORY_MIB_RANGE.start(),
        MEMORY_MIB_RANGE.end()
    );
    Ok(())
}

/// Rendered Pod container resources and `CODEWIRE_VM_*` sizing settings for
/// one `standard` workspace size. Both fresh rendering ([`pod_spec`]) and
/// resize mutation ([`apply_sizing_to_runtime_object`]) derive from this
/// single source of truth (#6816).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StandardSizing {
    pub cpu_request: String,
    pub cpu_limit: String,
    pub memory_request: String,
    pub memory_limit: String,
    pub vcpus: i64,
    pub memory_mib: i64,
    pub state_disk_mib: i64,
    pub docker_disk_mib: i64,
    pub disk_gib: i64,
}

impl StandardSizing {
    pub(crate) fn compute(
        cpu_millicores: i64,
        memory_mib: i64,
        disk_gib: i64,
        cpu_sharing: super::CpuSharingRatio,
    ) -> Self {
        Self {
            cpu_request: format!("{}m", cpu_sharing.request_millicores(cpu_millicores)),
            cpu_limit: format!(
                "{}m",
                cpu_millicores + i64::from(STANDARD_VMM_CPU_MILLICORES)
            ),
            memory_request: format!("{memory_mib}Mi"),
            memory_limit: format!("{}Mi", memory_mib + i64::from(STANDARD_VMM_MEMORY_MIB)),
            vcpus: vcpus(cpu_millicores),
            memory_mib,
            state_disk_mib: state_disk_mib(disk_gib),
            docker_disk_mib: docker_disk_mib(disk_gib),
            disk_gib,
        }
    }
}

/// Update a `standard` Sandbox or SandboxTemplate's `CODEWIRE_VM_*` sizing
/// environment variables and `codewire.sh/disk-gib` annotation to match
/// `sizing`. Disk sizes and the disk annotation only ever grow so an existing
/// VM's sparse disk files are never asked to shrink.
pub(crate) fn apply_sizing_to_runtime_object(
    data: &mut Value,
    sizing: &StandardSizing,
) -> anyhow::Result<()> {
    let containers = data
        .pointer_mut("/spec/podTemplate/spec/containers")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("standard runtime object has no PodTemplate containers"))?;
    let workspace = containers
        .iter_mut()
        .find(|container| container.get("name").and_then(Value::as_str) == Some("workspace"))
        .ok_or_else(|| anyhow::anyhow!("standard runtime object has no workspace container"))?;
    let env = workspace
        .get_mut("env")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("standard workspace container has no env array"))?;

    set_required_env_value(env, POD_RUNTIME_VCPUS_ENV, &sizing.vcpus.to_string())?;
    set_required_env_value(
        env,
        POD_RUNTIME_MEMORY_MIB_ENV,
        &sizing.memory_mib.to_string(),
    )?;
    grow_env_i64(
        env,
        POD_RUNTIME_STATE_DISK_MIB_ENV,
        sizing.state_disk_mib,
        true,
    )?;
    grow_env_i64(
        env,
        POD_RUNTIME_DOCKER_DISK_MIB_ENV,
        sizing.docker_disk_mib,
        false,
    )?;

    grow_disk_gib_annotation(data, sizing.disk_gib);
    Ok(())
}

/// Raise `codewire.sh/disk-gib` on a Sandbox or SandboxTemplate when the
/// annotation map exists, never shrinking below its recorded value.
pub(crate) fn grow_disk_gib_annotation(data: &mut Value, disk_gib: i64) {
    let Some(annotations) = data
        .pointer_mut("/spec/podTemplate/metadata/annotations")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let Some(current_val) = annotations.get(super::WORKSPACE_DISK_GIB_ANNOTATION_KEY) else {
        return;
    };
    let current = current_val
        .as_str()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(0);
    let target = disk_gib.max(current);
    annotations.insert(
        super::WORKSPACE_DISK_GIB_ANNOTATION_KEY.to_owned(),
        Value::String(target.to_string()),
    );
}

fn set_required_env_value(env: &mut [Value], name: &str, value: &str) -> anyhow::Result<()> {
    let entry = env
        .iter_mut()
        .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name))
        .ok_or_else(|| anyhow::anyhow!("standard workspace container has no {name}"))?;
    entry
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("standard workspace env {name} is not an object"))?
        .insert("value".into(), Value::String(value.to_owned()));
    Ok(())
}

fn grow_env_i64(env: &mut [Value], name: &str, desired: i64, required: bool) -> anyhow::Result<()> {
    let Some(entry) = env
        .iter_mut()
        .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name))
    else {
        if required {
            anyhow::bail!("standard workspace container has no {name}");
        }
        return Ok(());
    };
    let current = entry
        .get("value")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(0);
    let target = desired.max(current);
    entry
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("standard workspace env {name} is not an object"))?
        .insert("value".into(), Value::String(target.to_string()));
    Ok(())
}

/// The platform peers the guest's daemon may reach: cw-egress, the binding
/// Service, the public gateway and DERP. DERP's TLS name stays in
/// `CODEWIRE_DERP_ADDR`, which the daemon reads as on `commodity`.
fn platform_peers(egress: &HostedEgressTemplate) -> [&str; 4] {
    let derp = egress
        .derp_addr
        .split_once('=')
        .map_or(egress.derp_addr.as_str(), |(_, address)| address);
    [
        &egress.stream_addr,
        &egress.binding_addr,
        &egress.gateway_addr,
        derp,
    ]
}

/// A `standard` workspace renders only with its runtime, with hosted egress,
/// which is its VM's only network, and at a size its VM can take.
pub(super) fn validate(opts: &TemplateOpts) -> anyhow::Result<()> {
    let Some(egress) = &opts.hosted_egress else {
        anyhow::bail!(
            "the standard runtime profile needs hosted egress on: its VM has no other network"
        );
    };
    anyhow::ensure!(
        opts.standard_runtime.is_some(),
        "the standard runtime profile needs {SANDBOX_RUNTIME_CONFIG_JSON_ENV} (standard section) \
         or {STANDARD_RUNTIME_IMAGE_ENV} and {STANDARD_IMAGE_DISK_ENV}; see docs/CONFIGURATION.md"
    );
    validate_sizing(opts.cpu_millicores, opts.memory_mib, opts.disk_gib)?;
    for peer in platform_peers(egress) {
        let literal = peer.parse::<SocketAddrV4>().ok().filter(|address| {
            let ip = address.ip();
            address.port() != 0
                && !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_broadcast())
        });
        anyhow::ensure!(
            literal.is_some(),
            "a standard workspace reaches its platform peers by literal IPv4 address and port; {peer:?} is not one"
        );
    }
    const MAX_UDP_PEERS: usize = 8;
    anyhow::ensure!(
        egress.udp_relay_peers.len() <= MAX_UDP_PEERS,
        "a standard workspace takes at most {MAX_UDP_PEERS} UDP relay peers"
    );
    for peer in &egress.udp_relay_peers {
        anyhow::ensure!(
            codewire_egress_policy::platform_peer(peer).is_ok(),
            "a standard workspace reaches its UDP relay peers by literal IPv4 address and port; {peer:?} is not one"
        );
    }
    Ok(())
}

/// The one container and its Pod. The container's requests are the user's
/// size, as on the other profiles, because billing reads them; its limits add
/// the VM process and the runtime beside the guest.
pub(super) fn pod_spec(
    opts: &TemplateOpts,
    runtime: &StandardRuntime,
    egress: &HostedEgressTemplate,
) -> Value {
    let sizing = StandardSizing::compute(
        opts.cpu_millicores,
        opts.memory_mib,
        opts.disk_gib,
        opts.cpu_sharing,
    );
    let mut ws = json!({
        "name": "workspace",
        "image": runtime.runtime_image,
        "env": build_workspace_env(opts),
        "ports": [
            { "name": "daemon", "containerPort": WORKSPACE_DAEMON_PORT, "protocol": "TCP" },
        ],
        "resources": {
            "requests": {
                "cpu": sizing.cpu_request,
                "memory": sizing.memory_request,
                "ephemeral-storage": format!("{WORKSPACE_EPHEMERAL_STORAGE_GI}Gi"),
            },
            "limits": {
                "cpu": sizing.cpu_limit,
                "memory": sizing.memory_limit,
                "ephemeral-storage": format!("{WORKSPACE_EPHEMERAL_STORAGE_GI}Gi"),
                KVM_DEVICE_RESOURCE: "1",
            },
        },
        "securityContext": {
            "allowPrivilegeEscalation": false,
            "capabilities": { "drop": ["ALL"] },
        },
        "volumeMounts": [
            { "name": "workspace", "mountPath": POD_RUNTIME_STATE_MOUNT_PATH },
            {
                "name": IMAGE_DISK_VOLUME,
                "mountPath": POD_RUNTIME_IMAGE_DISK_MOUNT_PATH,
                "readOnly": true,
            },
            { "name": "codewire-run", "mountPath": "/codewire/run" },
        ],
    });
    let disk = runtime.disk_for_or_primary(&opts.image);
    let mut volumes = vec![disk.image_disk_volume(), run_volume()];
    identity::mount_identity(opts, &mut ws, &mut volumes, hosted_egress::mount_identity);
    ws["env"]
        .as_array_mut()
        .expect("workspace env")
        .extend(settings(opts, &sizing, runtime, disk, egress));
    apply_daemon_ready_probes(&mut ws, &opts.runtime_profile_spec());

    let mut spec = Map::new();
    spec.insert("restartPolicy".into(), "Never".into());
    spec.insert("serviceAccountName".into(), SANDBOX_SERVICE_ACCOUNT.into());
    spec.insert("automountServiceAccountToken".into(), false.into());
    spec.insert("enableServiceLinks".into(), false.into());
    spec.insert(
        "securityContext".into(),
        json!({
            "runAsUser": 1000,
            "runAsGroup": 1000,
            "runAsNonRoot": true,
            "fsGroup": 1000,
            "fsGroupChangePolicy": "OnRootMismatch",
            "seccompProfile": { "type": "RuntimeDefault" },
        }),
    );
    // The Pod resolves nothing: the runtime dials literal addresses only.
    hosted_egress::resolver(&mut spec);
    spec.insert("runtimeClassName".into(), RUNTIME_CLASS_STANDARD.into());
    spec.insert(
        "terminationGracePeriodSeconds".into(),
        TERMINATION_GRACE_SECONDS.into(),
    );
    spec.insert("containers".into(), json!([ws]));
    spec.insert("volumes".into(), Value::Array(volumes));
    Value::Object(spec)
}

/// How the guest's workload reaches the network (#5602): every `standard`
/// template (both per-environment and shared warm pool) runs hosted broker
/// mode inside the VM so its daemon carries the workload over `cwegress0` to
/// `cw-egress`. While unbound, `cw-egress` holds a warm member at
/// `Assignment::Unbound` (zero workload egress) and records its interception
/// trust (#6200), so an adopted member matches an environment's rendering
/// one-for-one.
fn egress_mode(_opts: &TemplateOpts) -> &'static str {
    POD_RUNTIME_EGRESS_MODE_BROKER
}

/// What `cw __pod-runtime` reads, by its fixed names.
fn settings(
    opts: &TemplateOpts,
    sizing: &StandardSizing,
    runtime: &StandardRuntime,
    disk: &StandardWorkspaceDisk,
    egress: &HostedEgressTemplate,
) -> Vec<Value> {
    let mut entries = vec![
        (POD_RUNTIME_VCPUS_ENV, sizing.vcpus.to_string()),
        (POD_RUNTIME_MEMORY_MIB_ENV, sizing.memory_mib.to_string()),
        (
            POD_RUNTIME_STATE_DISK_MIB_ENV,
            sizing.state_disk_mib.to_string(),
        ),
        (
            POD_RUNTIME_DOCKER_DISK_MIB_ENV,
            sizing.docker_disk_mib.to_string(),
        ),
        (
            POD_RUNTIME_VM_STATE_ENV,
            if opts.workspace_source_snapshot.is_some() {
                POD_RUNTIME_VM_STATE_EXISTING
            } else {
                POD_RUNTIME_VM_STATE_NEW
            }
            .to_owned(),
        ),
        (POD_RUNTIME_EGRESS_MODE_ENV, egress_mode(opts).to_owned()),
        (
            POD_RUNTIME_WORKSPACE_IMAGE_ENV,
            disk.workspace_image().to_owned(),
        ),
        (
            POD_RUNTIME_WORKSPACE_INIT_ENV,
            disk.workspace_init().to_owned(),
        ),
        (
            POD_RUNTIME_IMAGE_DISK_ID_ENV,
            disk.verity_root_hash().to_owned(),
        ),
        (
            POD_RUNTIME_IMAGE_DISK_BUILD_ID_ENV,
            disk.verity_salt().to_owned(),
        ),
        (
            POD_RUNTIME_PLATFORM_PEERS_ENV,
            platform_peers(egress).join(","),
        ),
    ];
    if !egress.udp_relay_peers.is_empty() {
        entries.push((POD_RUNTIME_UDP_PEERS_ENV, egress.udp_relay_peers.join(",")));
    }
    if let Some(digest) = runtime.runtime_image_digest() {
        entries.push((POD_RUNTIME_IMAGE_DIGEST_ENV, digest.to_owned()));
    }
    entries
        .into_iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect()
}

/// JSON Patch operations that set or clear [`POD_RUNTIME_RESTORE_GENERATION_ENV`]
/// on a `standard` Sandbox's `workspace` container env (#6647), fenced by
/// `test`s of the Sandbox's UID and any replaced/removed entry. Returns an
/// empty list for non-`standard` Sandboxes or when the env already matches.
pub(crate) fn vm_restore_generation(
    sandbox: &Value,
    generation: Option<u64>,
) -> anyhow::Result<Vec<Value>> {
    let spec = "/spec/podTemplate/spec";
    if sandbox
        .pointer(&format!("{spec}/runtimeClassName"))
        .and_then(Value::as_str)
        != Some(RUNTIME_CLASS_STANDARD)
    {
        return Ok(Vec::new());
    }
    let uid = sandbox
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .filter(|uid| !uid.is_empty())
        .ok_or_else(|| anyhow::anyhow!("the standard Sandbox has no UID"))?;
    let containers = sandbox
        .pointer(&format!("{spec}/containers"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let (index, workspace) = containers
        .iter()
        .enumerate()
        .find(|(_, container)| container["name"] == "workspace")
        .ok_or_else(|| anyhow::anyhow!("the standard Sandbox has no workspace container"))?;
    let env_list = workspace["env"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("the standard Sandbox's workspace has no env array"))?;
    let existing = env_list
        .iter()
        .enumerate()
        .find(|(_, variable)| variable["name"] == POD_RUNTIME_RESTORE_GENERATION_ENV)
        .map(|(entry, variable)| (entry, variable.get("value").and_then(Value::as_str)));

    match (generation, existing) {
        (None, None) => Ok(Vec::new()),
        (None, Some((entry, _))) => {
            let path = format!("{spec}/containers/{index}/env/{entry}");
            Ok(vec![
                json!({"op": "test", "path": "/metadata/uid", "value": uid}),
                json!({"op": "test", "path": format!("{path}/name"), "value": POD_RUNTIME_RESTORE_GENERATION_ENV}),
                json!({"op": "remove", "path": path}),
            ])
        }
        (Some(gen_value), Some((entry, current))) => {
            let desired = gen_value.to_string();
            if current == Some(desired.as_str()) {
                return Ok(Vec::new());
            }
            let path = format!("{spec}/containers/{index}/env/{entry}");
            Ok(vec![
                json!({"op": "test", "path": "/metadata/uid", "value": uid}),
                json!({"op": "test", "path": format!("{path}/name"), "value": POD_RUNTIME_RESTORE_GENERATION_ENV}),
                json!({"op": "replace", "path": format!("{path}/value"), "value": desired}),
            ])
        }
        (Some(gen_value), None) => Ok(vec![
            json!({"op": "test", "path": "/metadata/uid", "value": uid}),
            json!({
                "op": "add",
                "path": format!("{spec}/containers/{index}/env/-"),
                "value": {
                    "name": POD_RUNTIME_RESTORE_GENERATION_ENV,
                    "value": gen_value.to_string(),
                },
            }),
        ]),
    }
}

/// The JSON Patch operations that turn a `standard` Sandbox's rendered
/// [`POD_RUNTIME_VM_STATE_ENV`] from `new` into `existing` (#5602), fenced by
/// `test`s of the Sandbox's UID and of the entry's name and value, so no
/// later Pod of it creates its state disk. Empty for a Sandbox of another
/// class, or once it is `existing`. Only the next Pod reads it: the
/// controller never rewrites a running one.
pub(crate) fn vm_state_existing(sandbox: &Value) -> anyhow::Result<Vec<Value>> {
    let spec = "/spec/podTemplate/spec";
    if sandbox
        .pointer(&format!("{spec}/runtimeClassName"))
        .and_then(Value::as_str)
        != Some(RUNTIME_CLASS_STANDARD)
    {
        return Ok(Vec::new());
    }
    let uid = sandbox
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .filter(|uid| !uid.is_empty())
        .ok_or_else(|| anyhow::anyhow!("the standard Sandbox has no UID"))?;
    let containers = sandbox
        .pointer(&format!("{spec}/containers"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let (index, workspace) = containers
        .iter()
        .enumerate()
        .find(|(_, container)| container["name"] == "workspace")
        .ok_or_else(|| anyhow::anyhow!("the standard Sandbox has no workspace container"))?;
    let (entry, value) = workspace["env"]
        .as_array()
        .and_then(|env| {
            env.iter()
                .enumerate()
                .find(|(_, variable)| variable["name"] == POD_RUNTIME_VM_STATE_ENV)
        })
        .map(|(entry, variable)| (entry, variable.get("value").and_then(Value::as_str)))
        .ok_or_else(|| {
            anyhow::anyhow!("the standard Sandbox's workspace has no {POD_RUNTIME_VM_STATE_ENV}")
        })?;
    let path = format!("{spec}/containers/{index}/env/{entry}");
    match value {
        Some(POD_RUNTIME_VM_STATE_EXISTING) => Ok(Vec::new()),
        Some(POD_RUNTIME_VM_STATE_NEW) => Ok(vec![
            json!({"op": "test", "path": "/metadata/uid", "value": uid}),
            json!({"op": "test", "path": format!("{path}/name"), "value": POD_RUNTIME_VM_STATE_ENV}),
            json!({"op": "test", "path": format!("{path}/value"), "value": POD_RUNTIME_VM_STATE_NEW}),
            json!({
                "op": "replace",
                "path": format!("{path}/value"),
                "value": POD_RUNTIME_VM_STATE_EXISTING,
            }),
        ]),
        _ => anyhow::bail!(
            "the standard Sandbox's {POD_RUNTIME_VM_STATE_ENV} is neither {POD_RUNTIME_VM_STATE_NEW} nor {POD_RUNTIME_VM_STATE_EXISTING}"
        ),
    }
}
