//! Admission and rewrite of a VM checkpoint's Cloud Hypervisor
//! configuration, and the restore command (#3046 R4).
//!
//! A VM checkpoint's `config.json` is written by the VMM, which runs the
//! guest, so it is input, never trusted. Before a restore the runner admits
//! it against exactly what [`crate::cloud_hypervisor::CloudHypervisorConfig`]
//! produces for a local or hosted VM: the Codewire disks by id with their
//! read-only flags, one hybrid vsock device, no network, filesystem or
//! passthrough device, private or expected shared anonymous memory without
//! hugepages or zones, a discarded serial console, Landlock with one or two
//! `rw` path rules. It then rewrites every host path to the restoring VM's own,
//! and refuses the result if any absolute path in it is not one of those.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use codewire_vmm_guest_probe::cw_runtime::CW_RUNTIME_DISK_SERIAL;
use codewire_vmm_guest_probe::image_disk::IMAGE_DISK_SERIAL;
use codewire_vmm_guest_probe::{
    DOCKER_DISK_SERIAL, ROOT_DISK_SERIAL, SEED_DISK_SERIAL, SETUP_DISK_SERIAL, STATE_DISK_SERIAL,
};
use serde_json::Value;

/// The largest `config.json` admitted.
pub(crate) const MAXIMUM_CONFIG_BYTES: usize = 1024 * 1024;
const MIB: u64 = 1024 * 1024;

/// Devices the local VM command never creates. Each must be absent, null or
/// empty in an admitted configuration. `balloon` is admitted separately under a
/// strict free-page-reporting-only rule for hosted `standard` VMs (#8073).
const ABSENT_DEVICES: [&str; 9] = [
    "net",
    "pmem",
    "devices",
    "user_devices",
    "vdpa",
    "tpm",
    "sgx_epc",
    "numa",
    "preserved_fds",
];

/// One Codewire disk: its device id, serial and whether it is read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestoreDisk {
    State,
    Docker,
    Root,
    Seed,
    Setup,
    CwRuntime,
    /// The shared image disk (#4646); a checkpoint made before it has none.
    Image,
    /// Read-only per-layer EROFS disk (`CWLAYER0..CWLAYER7`, `For #8109`).
    ErofsLayer(u8),
}

impl RestoreDisk {
    fn id(self) -> &'static str {
        match self {
            Self::State => "cw-state",
            Self::Docker => "cw-docker",
            Self::Root => "cw-root",
            Self::Seed => "cw-seed",
            Self::Setup => "cw-setup",
            Self::CwRuntime => "cw-runtime",
            Self::Image => "cw-image",
            Self::ErofsLayer(idx) => {
                codewire_vmm_guest_probe::erofs_layer::erofs_layer_disk_id(usize::from(idx))
                    .unwrap_or("cw-layer-0")
            }
        }
    }

    fn serial(self) -> &'static str {
        match self {
            Self::State => STATE_DISK_SERIAL,
            Self::Docker => DOCKER_DISK_SERIAL,
            Self::Root => ROOT_DISK_SERIAL,
            Self::Seed => SEED_DISK_SERIAL,
            Self::Setup => SETUP_DISK_SERIAL,
            Self::CwRuntime => CW_RUNTIME_DISK_SERIAL,
            Self::Image => IMAGE_DISK_SERIAL,
            Self::ErofsLayer(idx) => {
                codewire_vmm_guest_probe::erofs_layer::erofs_layer_disk_serial(usize::from(idx))
                    .unwrap_or("CWLAYER0")
            }
        }
    }

    fn readonly(self) -> bool {
        matches!(
            self,
            Self::Seed | Self::Setup | Self::CwRuntime | Self::Image | Self::ErofsLayer(_)
        )
    }

    fn from_id(id: &str) -> Option<Self> {
        if let Some(pos) = codewire_vmm_guest_probe::erofs_layer::EROFS_LAYER_DISK_IDS
            .iter()
            .position(|candidate| *candidate == id)
        {
            return u8::try_from(pos).ok().map(Self::ErofsLayer);
        }
        [
            Self::State,
            Self::Docker,
            Self::Root,
            Self::Seed,
            Self::Setup,
            Self::CwRuntime,
            Self::Image,
        ]
        .into_iter()
        .find(|disk| disk.id() == id)
    }
}

/// What the captured VM must have been, and the restoring VM's own paths.
#[derive(Debug, Clone)]
pub(crate) struct RestoreTarget {
    pub(crate) vcpus: u8,
    pub(crate) memory_mib: u32,
    /// Whether this restoring VM backs guest RAM with a `MAP_SHARED` anonymous
    /// `memfd` (`true` for VMs with virtio-fs direct shares or hosted
    /// `standard` VMs using sparse `vm.snapshot` capture, #7264). Without
    /// virtio-fs, `true` admits both `memory.shared: true` and legacy
    /// `memory.shared: false` checkpoints for upgrade compatibility.
    pub(crate) shared_memory: bool,
    /// Whether this restoring VM attaches the fixed `virtio-balloon`
    /// free-page-reporting device (`true` only for hosted non-confidential
    /// `standard` VMs, #8073). When `true`, admits both the exact
    /// free-page-reporting balloon object and legacy `balloon: null`
    /// checkpoints for upgrade compatibility.
    pub(crate) free_page_reporting: bool,
    /// Whether this restoring VM enables nested KVM virtualization
    /// (`--cpus ...,nested=on` and `codewire.nested_kvm=1`). Must match the
    /// checkpoint's `cpus.nested` and `payload.cmdline` so `nested=on` and
    /// `nested=off` checkpoints never cross-restore.
    pub(crate) nested_kvm: bool,
    pub(crate) vsock_cid: u32,
    /// Every disk the captured VM had, and where the restoring VM's is.
    pub(crate) disks: BTreeMap<&'static str, (RestoreDisk, PathBuf)>,
    pub(crate) vsock_socket: PathBuf,
    pub(crate) checkpoint_dir: PathBuf,
    /// Optional host persistent-volumes directory pre-allowed in Landlock so
    /// restored golden VMs can hotplug persistent volumes via `vm.add-disk`.
    pub(crate) hotplug_volumes_dir: Option<PathBuf>,
    pub(crate) kernel: PathBuf,
    pub(crate) initramfs: PathBuf,
    /// Each direct share's tag and the restoring VM's virtiofsd socket for
    /// it, in the order the VM was made with.
    pub(crate) virtiofs: Vec<(String, PathBuf)>,
}

impl RestoreTarget {
    pub(crate) fn with_disk(mut self, disk: RestoreDisk, path: PathBuf) -> Self {
        self.disks.insert(disk.id(), (disk, path));
        self
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum RestoreConfigError {
    #[error("the VM checkpoint's VMM configuration is not admitted: {0}")]
    Refused(&'static str),
}

fn refuse<T>(reason: &'static str) -> Result<T, RestoreConfigError> {
    Err(RestoreConfigError::Refused(reason))
}

/// Admit `balloon` only as `null`/absent, or—for hosted non-confidential
/// `standard` VMs—exactly the fixed zero-size free-page-reporting device
/// (`size=0, deflate_on_oom=true, free_page_reporting=true`, #8073).
fn admit_balloon(
    balloon: Option<&Value>,
    allow_free_page_reporting: bool,
) -> Result<(), RestoreConfigError> {
    match balloon {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Object(fields)) if allow_free_page_reporting => {
            let allowed_keys = [
                "size",
                "deflate_on_oom",
                "free_page_reporting",
                "free_page_hinting",
                "pci_segment",
            ];
            let unknown_key = fields
                .keys()
                .any(|key| !allowed_keys.contains(&key.as_str()));
            let size_ok = fields.get("size").and_then(Value::as_u64) == Some(0);
            let deflate_ok = fields.get("deflate_on_oom").and_then(Value::as_bool) == Some(true);
            let reporting_ok =
                fields.get("free_page_reporting").and_then(Value::as_bool) == Some(true);
            let hinting_ok = matches!(
                fields.get("free_page_hinting"),
                None | Some(Value::Null) | Some(Value::Bool(false))
            );
            let segment_ok = matches!(fields.get("pci_segment"), None | Some(Value::Null))
                || fields.get("pci_segment").and_then(Value::as_u64) == Some(0);
            if !unknown_key && size_ok && deflate_ok && reporting_ok && hinting_ok && segment_ok {
                Ok(())
            } else {
                refuse("its balloon device is not the admitted free-page-reporting configuration")
            }
        }
        Some(_) => refuse("it has a device the local VM never has"),
    }
}

/// Guest-memory restore mode passed to Cloud Hypervisor `--restore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestoreMemoryMode {
    CopyOnWrite,
    Copy,
}

impl RestoreMemoryMode {
    pub(crate) fn as_cli_value(self) -> &'static str {
        match self {
            Self::CopyOnWrite => "copyonwrite",
            Self::Copy => "copy",
        }
    }
}

/// Admitted and rewritten `config.json` plus the exact Cloud Hypervisor memory
/// restore mode compatible with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmittedRestoreConfig {
    pub(crate) config_json: Vec<u8>,
    pub(crate) memory_restore_mode: RestoreMemoryMode,
}

/// Admit `config` against `target` and return it with every host path the
/// restoring VM's own, together with the exact memory restore mode.
pub(crate) fn admit_and_rewrite(
    config: &[u8],
    target: &RestoreTarget,
) -> Result<AdmittedRestoreConfig, RestoreConfigError> {
    if config.len() > MAXIMUM_CONFIG_BYTES {
        return refuse("it is too large");
    }
    let mut value: Value =
        serde_json::from_slice(config).map_err(|_| RestoreConfigError::Refused("not JSON"))?;
    let root = value
        .as_object_mut()
        .ok_or(RestoreConfigError::Refused("not an object"))?;
    for device in ABSENT_DEVICES {
        match root.get(device) {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) if items.is_empty() => {}
            Some(_) => return refuse("it has a device the local VM never has"),
        }
    }
    admit_balloon(root.get("balloon"), target.free_page_reporting)?;
    // Memory: no KSM (`mergeable`), hugepages, or zones, and exact recorded
    // size. `shared` admission:
    // - direct virtio-fs shares always require `shared: true`;
    // - local private VMs (`!target.shared_memory`) require `shared: false`;
    // - hosted `standard` VMs (`target.shared_memory`, no virtio-fs) admit both
    //   `shared: true` (sparse memfd) and legacy `shared: false` checkpoints.
    let memory = root
        .get_mut("memory")
        .and_then(Value::as_object_mut)
        .ok_or(RestoreConfigError::Refused("no memory"))?;
    let shared_admitted = match (target.virtiofs.is_empty(), target.shared_memory) {
        (false, _) => memory.get("shared").and_then(Value::as_bool) == Some(true),
        (true, false) => memory.get("shared").and_then(Value::as_bool) == Some(false),
        (true, true) => memory.get("shared").and_then(Value::as_bool).is_some(),
    };
    let Some(base_memory_bytes) = memory
        .get("size")
        .and_then(Value::as_u64)
        .filter(|&b| b > 0)
    else {
        return refuse("its memory is not the local VM's memory of the recorded size");
    };
    let hotplugged_bytes = match memory.get("hotplugged_size") {
        None | Some(Value::Null) => 0,
        Some(value) => match value.as_u64() {
            Some(bytes) => bytes,
            None => return refuse("its memory is not the local VM's memory of the recorded size"),
        },
    };
    if hotplugged_bytes > 0 {
        let hotplug_method_ok =
            memory.get("hotplug_method").and_then(Value::as_str) == Some("VirtioMem");
        let hotplug_bound_ok = memory
            .get("hotplug_size")
            .and_then(Value::as_u64)
            .is_some_and(|max_hotplug| hotplugged_bytes <= max_hotplug);
        if !hotplug_method_ok || !hotplug_bound_ok {
            return refuse("its memory is not the local VM's memory of the recorded size");
        }
    }
    if base_memory_bytes.checked_add(hotplugged_bytes) != Some(u64::from(target.memory_mib) * MIB)
        || !shared_admitted
        || memory.get("mergeable").and_then(Value::as_bool) != Some(false)
        || memory.get("hugepages").and_then(Value::as_bool) != Some(false)
        || !matches!(memory.get("zones"), None | Some(Value::Null))
    {
        return refuse("its memory is not the local VM's memory of the recorded size");
    }
    // Cloud Hypervisor's `memory_restore_mode=copyonwrite` requires private
    // guest RAM (`shared: false`). Hosted VMs without virtio-fs now boot with
    // `shared: false`, and legacy `shared: true` checkpoints are always
    // rewritten to `shared: false` — including when idle `virtio-mem` hotplug
    // headroom is configured (#8109, #8534).
    if target.virtiofs.is_empty() {
        memory.insert("shared".to_owned(), Value::Bool(false));
    }
    let has_plugged_hotplug = hotplugged_bytes > 0;
    let has_non_virtio_mem_hotplug = memory.get("hotplug_size").is_some_and(|v| !v.is_null())
        && memory.get("hotplug_method").and_then(Value::as_str) != Some("VirtioMem");
    let memory_restore_mode =
        if !target.virtiofs.is_empty() || has_plugged_hotplug || has_non_virtio_mem_hotplug {
            RestoreMemoryMode::Copy
        } else {
            if memory.get("shared").and_then(Value::as_bool) != Some(false)
                || memory.get("mergeable").and_then(Value::as_bool) != Some(false)
                || memory.get("hugepages").and_then(Value::as_bool) != Some(false)
            {
                return refuse("checkpoint memory cannot be restored copy-on-write");
            }
            RestoreMemoryMode::CopyOnWrite
        };
    // Direct shares: exactly the recorded virtio-fs devices, by tag, each
    // rewritten to the restoring VM's own virtiofsd socket.
    match root.get_mut("fs") {
        None | Some(Value::Null) if target.virtiofs.is_empty() => {}
        Some(Value::Array(devices)) if devices.is_empty() && target.virtiofs.is_empty() => {}
        Some(Value::Array(devices)) if devices.len() == target.virtiofs.len() => {
            for (device, (tag, socket)) in devices.iter_mut().zip(&target.virtiofs) {
                let device = device.as_object_mut().ok_or(RestoreConfigError::Refused(
                    "a filesystem device is not an object",
                ))?;
                if device.get("tag").and_then(Value::as_str) != Some(tag.as_str())
                    || !device.get("socket").is_some_and(Value::is_string)
                {
                    return refuse("a filesystem device is not a recorded direct share");
                }
                device.insert("socket".to_owned(), path_value(socket)?);
            }
        }
        _ => return refuse("its filesystem devices are not the recorded direct shares"),
    }
    let cpus = root
        .get("cpus")
        .and_then(Value::as_object)
        .ok_or(RestoreConfigError::Refused("no cpus"))?;
    if cpus.get("boot_vcpus").and_then(Value::as_u64) != Some(u64::from(target.vcpus)) {
        return refuse("its vCPU count is not the recorded one");
    }
    let nested_admitted = if target.nested_kvm {
        cpus.get("nested").and_then(Value::as_bool) == Some(true)
    } else {
        matches!(
            cpus.get("nested"),
            None | Some(Value::Null) | Some(Value::Bool(false))
        )
    };
    if !nested_admitted {
        return refuse("its nested KVM setting does not match the restoring VM");
    }
    if root.get("landlock_enable").and_then(Value::as_bool) != Some(true) {
        return refuse("Landlock is off");
    }
    let mode = |name: &str| {
        root.get(name)
            .and_then(|device| device.get("mode"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    if mode("serial").as_deref() != Some("Null") || mode("console").as_deref() != Some("Off") {
        return refuse("its serial console is not discarded");
    }
    if root
        .get("rng")
        .and_then(|rng| rng.get("src"))
        .and_then(Value::as_str)
        != Some("/dev/urandom")
    {
        return refuse("its RNG is not the host's /dev/urandom");
    }

    // Disks: exactly the recorded set, by id, each with its serial and
    // read-only flag, rewritten to the restoring VM's paths.
    let disks = root
        .get_mut("disks")
        .and_then(Value::as_array_mut)
        .ok_or(RestoreConfigError::Refused("no disks"))?;
    let mut seen = BTreeSet::new();
    for disk in disks.iter_mut() {
        let object = disk
            .as_object_mut()
            .ok_or(RestoreConfigError::Refused("a disk is not an object"))?;
        let id = object
            .get("id")
            .and_then(Value::as_str)
            .ok_or(RestoreConfigError::Refused("a disk has no id"))?
            .to_owned();
        let kind = RestoreDisk::from_id(&id)
            .ok_or(RestoreConfigError::Refused("a disk is not a Codewire disk"))?;
        let (_, path) = target
            .disks
            .get(kind.id())
            .ok_or(RestoreConfigError::Refused("a disk was not recorded"))?;
        if !seen.insert(kind.id())
            || object.get("serial").and_then(Value::as_str) != Some(kind.serial())
            || object.get("readonly").and_then(Value::as_bool) != Some(kind.readonly())
            || object.get("vhost_user").and_then(Value::as_bool) == Some(true)
            || !object.get("path").is_some_and(Value::is_string)
        {
            return refuse("a disk is not the one the local VM command makes");
        }
        object.insert("path".to_owned(), path_value(path)?);
    }
    if seen.len() != target.disks.len() {
        return refuse("a recorded disk is missing");
    }

    // One hybrid vsock device, its CID kept: the guest cached it at probe.
    let vsock = root
        .get_mut("vsock")
        .and_then(Value::as_object_mut)
        .ok_or(RestoreConfigError::Refused("no vsock device"))?;
    if vsock.get("id").and_then(Value::as_str) != Some("cw-vsock")
        || vsock.get("cid").and_then(Value::as_u64) != Some(u64::from(target.vsock_cid))
        || !vsock.get("socket").is_some_and(Value::is_string)
    {
        return refuse("its vsock device is not the local VM's");
    }
    vsock.insert("socket".to_owned(), path_value(&target.vsock_socket)?);

    // Landlock rules: admit 1 (checkpoint dir) or 2 (checkpoint dir +
    // warm-standby hotplug volumes dir) valid `rw` path rules, then replace
    // them strictly with `[target.checkpoint_dir]` (or `[target.checkpoint_dir,
    // volumes_dir]` when `hotplug_volumes_dir` is `Some`) so unused hotplug
    // rules are stripped on restore.
    let rules = root
        .get_mut("landlock_rules")
        .and_then(Value::as_array_mut)
        .ok_or(RestoreConfigError::Refused("no Landlock rule"))?;
    if rules.is_empty() || rules.len() > 2 {
        return refuse("it has other Landlock rules");
    }
    for rule in rules.iter() {
        let obj = rule.as_object().ok_or(RestoreConfigError::Refused(
            "a Landlock rule is not an object",
        ))?;
        if obj.get("access").and_then(Value::as_str) != Some("rw")
            || obj.len() != 2
            || !obj.get("path").is_some_and(Value::is_string)
        {
            return refuse("its Landlock rule is not a valid rw path rule");
        }
    }
    let mut rewritten_rules = vec![serde_json::json!({
        "path": path_value(&target.checkpoint_dir)?,
        "access": "rw",
    })];
    if let Some(volumes_dir) = &target.hotplug_volumes_dir {
        rewritten_rules.push(serde_json::json!({
            "path": path_value(volumes_dir)?,
            "access": "rw",
        }));
    }
    *rules = rewritten_rules;

    // The pinned kernel and initramfs; no firmware.
    let payload = root
        .get_mut("payload")
        .and_then(Value::as_object_mut)
        .ok_or(RestoreConfigError::Refused("no payload"))?;
    if !matches!(payload.get("firmware"), None | Some(Value::Null))
        || !payload.get("kernel").is_some_and(Value::is_string)
        || !payload.get("initramfs").is_some_and(Value::is_string)
    {
        return refuse("its payload is not a direct kernel boot");
    }
    let cmdline = payload.get("cmdline").and_then(Value::as_str);
    let has_nested_cmdline =
        cmdline.is_some_and(codewire_vmm_guest_probe::hosted_control::nested_kvm_from_command_line);
    let raw_has_nested_cmdline = cmdline.is_some_and(|text| {
        text.split_whitespace()
            .any(|token| token == codewire_vmm_guest_probe::hosted_control::NESTED_KVM_PARAMETER)
    });
    if has_nested_cmdline != target.nested_kvm || raw_has_nested_cmdline != target.nested_kvm {
        return refuse(
            "its kernel command line nested KVM setting does not match the restoring VM",
        );
    }
    payload.insert("kernel".to_owned(), path_value(&target.kernel)?);
    payload.insert("initramfs".to_owned(), path_value(&target.initramfs)?);

    // Closed: every absolute path left is one of the restoring VM's own.
    let mut allowed = BTreeSet::from([
        "/dev/urandom".to_owned(),
        path_text(&target.vsock_socket)?,
        path_text(&target.checkpoint_dir)?,
        path_text(&target.kernel)?,
        path_text(&target.initramfs)?,
    ]);
    if let Some(volumes_dir) = &target.hotplug_volumes_dir {
        allowed.insert(path_text(volumes_dir)?);
    }
    for (_, path) in target.disks.values() {
        allowed.insert(path_text(path)?);
    }
    for (_, socket) in &target.virtiofs {
        allowed.insert(path_text(socket)?);
    }
    if !only_allowed_paths(&value, &allowed) {
        return refuse("it names a host path the restoring VM does not own");
    }
    serde_json::to_vec(&value)
        .map(|config_json| AdmittedRestoreConfig {
            config_json,
            memory_restore_mode,
        })
        .map_err(|_| RestoreConfigError::Refused("not re-encodable"))
}

fn path_text(path: &Path) -> Result<String, RestoreConfigError> {
    path.to_str()
        .filter(|text| text.starts_with('/'))
        .map(str::to_owned)
        .ok_or(RestoreConfigError::Refused(
            "a target path is not absolute UTF-8",
        ))
}

fn path_value(path: &Path) -> Result<Value, RestoreConfigError> {
    path_text(path).map(Value::String)
}

fn only_allowed_paths(value: &Value, allowed: &BTreeSet<String>) -> bool {
    match value {
        Value::String(text) => !text.starts_with('/') || allowed.contains(text),
        Value::Array(items) => items.iter().all(|item| only_allowed_paths(item, allowed)),
        Value::Object(fields) => fields
            .values()
            .all(|field| only_allowed_paths(field, allowed)),
        _ => true,
    }
}

/// Target host paths and resource identity for restoring a golden Phase-1 OCI
/// pull VM (`cw-seed`, `cw-runtime`, `cw-image` only; always `MAP_PRIVATE` CoW).
#[derive(Debug, Clone)]
pub(crate) struct PullRestoreTarget {
    pub(crate) vcpus: u8,
    pub(crate) memory_mib: u32,
    pub(crate) vsock_cid: u32,
    pub(crate) seed_disk: PathBuf,
    pub(crate) cw_runtime_disk: PathBuf,
    pub(crate) image_disk: PathBuf,
    pub(crate) vsock_socket: PathBuf,
    pub(crate) kernel: PathBuf,
    pub(crate) initramfs: PathBuf,
}

/// Admit a captured Phase-1 OCI pull VM `config.json` against `target`,
/// rewrite every host path to the disposable forked pull VM's own paths,
/// strip capture-time `landlock_rules`, and require `RestoreMemoryMode::CopyOnWrite`.
pub(crate) fn admit_and_rewrite_pull_vm(
    config: &[u8],
    target: &PullRestoreTarget,
) -> Result<AdmittedRestoreConfig, RestoreConfigError> {
    if config.len() > MAXIMUM_CONFIG_BYTES {
        return refuse("it is too large");
    }
    let mut value: Value =
        serde_json::from_slice(config).map_err(|_| RestoreConfigError::Refused("not JSON"))?;
    let root = value
        .as_object_mut()
        .ok_or(RestoreConfigError::Refused("not an object"))?;
    for device in ABSENT_DEVICES {
        match root.get(device) {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) if items.is_empty() => {}
            Some(_) => return refuse("it has a device the pull VM never has"),
        }
    }
    if !matches!(root.get("balloon"), None | Some(Value::Null)) {
        return refuse("pull VM snapshot must not have a balloon device");
    }
    match root.get("fs") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) if items.is_empty() => {}
        _ => return refuse("pull VM snapshot must not have virtio-fs devices"),
    }

    let memory = root
        .get("memory")
        .and_then(Value::as_object)
        .ok_or(RestoreConfigError::Refused("no memory"))?;
    let expected_bytes = u64::from(target.memory_mib) * MIB;
    if memory.get("size").and_then(Value::as_u64) != Some(expected_bytes)
        || memory.get("shared").and_then(Value::as_bool) != Some(false)
        || memory.get("mergeable").and_then(Value::as_bool) != Some(false)
        || memory.get("hugepages").and_then(Value::as_bool) != Some(false)
        || !matches!(memory.get("zones"), None | Some(Value::Null))
        || !matches!(memory.get("hotplug_size"), None | Some(Value::Null))
    {
        return refuse("pull VM memory cannot be restored copy-on-write");
    }

    let cpus = root
        .get("cpus")
        .and_then(Value::as_object)
        .ok_or(RestoreConfigError::Refused("no cpus"))?;
    if cpus.get("boot_vcpus").and_then(Value::as_u64) != Some(u64::from(target.vcpus)) {
        return refuse("pull VM vCPU count does not match golden manifest");
    }
    if !matches!(
        cpus.get("nested"),
        None | Some(Value::Null) | Some(Value::Bool(false))
    ) {
        return refuse("pull VM snapshot must not enable nested KVM");
    }

    if root.get("landlock_enable").and_then(Value::as_bool) != Some(true) {
        return refuse("Landlock is off");
    }
    let mode = |name: &str| {
        root.get(name)
            .and_then(|device| device.get("mode"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    if mode("serial").as_deref() != Some("Null") || mode("console").as_deref() != Some("Off") {
        return refuse("pull VM serial console is not discarded");
    }
    if root
        .get("rng")
        .and_then(|rng| rng.get("src"))
        .and_then(Value::as_str)
        != Some("/dev/urandom")
    {
        return refuse("pull VM RNG is not /dev/urandom");
    }

    // Rewrite exactly the 3 pull VM disks: cw-seed (ro), cw-runtime (ro), cw-image (rw).
    let disks = root
        .get_mut("disks")
        .and_then(Value::as_array_mut)
        .ok_or(RestoreConfigError::Refused("no disks"))?;
    if disks.len() != 3 {
        return refuse("pull VM snapshot must have exactly 3 disks");
    }
    let mut seen = BTreeSet::new();
    for disk in disks.iter_mut() {
        let object = disk
            .as_object_mut()
            .ok_or(RestoreConfigError::Refused("a disk is not an object"))?;
        let id = object
            .get("id")
            .and_then(Value::as_str)
            .ok_or(RestoreConfigError::Refused("a disk has no id"))?
            .to_owned();
        let (expected_serial, expected_readonly, target_path) = match id.as_str() {
            "cw-seed" => (
                codewire_vmm_guest_probe::SEED_DISK_SERIAL,
                true,
                &target.seed_disk,
            ),
            "cw-runtime" => (
                codewire_vmm_guest_probe::cw_runtime::CW_RUNTIME_DISK_SERIAL,
                true,
                &target.cw_runtime_disk,
            ),
            "cw-image" => (
                codewire_vmm_guest_probe::image_disk::IMAGE_DISK_SERIAL,
                false,
                &target.image_disk,
            ),
            _ => return refuse("pull VM snapshot contains unexpected disk id"),
        };
        if !seen.insert(id)
            || object.get("serial").and_then(Value::as_str) != Some(expected_serial)
            || object.get("readonly").and_then(Value::as_bool) != Some(expected_readonly)
            || object.get("vhost_user").and_then(Value::as_bool) == Some(true)
            || !object.get("path").is_some_and(Value::is_string)
        {
            return refuse("pull VM disk does not match expected pull contract");
        }
        object.insert("path".to_owned(), path_value(target_path)?);
    }
    if seen.len() != 3 {
        return refuse("pull VM snapshot is missing a required disk");
    }

    let vsock = root
        .get_mut("vsock")
        .and_then(Value::as_object_mut)
        .ok_or(RestoreConfigError::Refused("no vsock device"))?;
    if vsock.get("id").and_then(Value::as_str) != Some("cw-vsock")
        || vsock.get("cid").and_then(Value::as_u64) != Some(u64::from(target.vsock_cid))
        || !vsock.get("socket").is_some_and(Value::is_string)
    {
        return refuse("pull VM vsock device does not match golden manifest");
    }
    vsock.insert("socket".to_owned(), path_value(&target.vsock_socket)?);

    // Forked pull VMs never write another snapshot; strip capture-time Landlock
    // write rules so least privilege holds.
    root.insert("landlock_rules".to_owned(), Value::Array(Vec::new()));

    let payload = root
        .get_mut("payload")
        .and_then(Value::as_object_mut)
        .ok_or(RestoreConfigError::Refused("no payload"))?;
    if !matches!(payload.get("firmware"), None | Some(Value::Null))
        || !payload.get("kernel").is_some_and(Value::is_string)
        || !payload.get("initramfs").is_some_and(Value::is_string)
    {
        return refuse("pull VM payload is not a direct kernel boot");
    }
    payload.insert("kernel".to_owned(), path_value(&target.kernel)?);
    payload.insert("initramfs".to_owned(), path_value(&target.initramfs)?);

    let allowed = BTreeSet::from([
        "/dev/urandom".to_owned(),
        path_text(&target.seed_disk)?,
        path_text(&target.cw_runtime_disk)?,
        path_text(&target.image_disk)?,
        path_text(&target.vsock_socket)?,
        path_text(&target.kernel)?,
        path_text(&target.initramfs)?,
    ]);
    if !only_allowed_paths(&value, &allowed) {
        return refuse("pull VM config names a host path the forked pull VM does not own");
    }
    serde_json::to_vec(&value)
        .map(|config_json| AdmittedRestoreConfig {
            config_json,
            memory_restore_mode: RestoreMemoryMode::CopyOnWrite,
        })
        .map_err(|_| RestoreConfigError::Refused("not re-encodable"))
}

/// `cloud-hypervisor --api-socket path=API --restore
/// source_url=file://IN,prefault=off,memory_restore_mode=<mode>,resume=true
/// --seccomp true`, and nothing else.
pub(crate) fn restore_arguments(
    api_socket: &Path,
    source: &Path,
    memory_restore_mode: RestoreMemoryMode,
) -> Result<Vec<OsString>, RestoreConfigError> {
    let api = path_text(api_socket)?;
    let source = path_text(source)?;
    if api.contains(',') || source.contains(',') {
        return refuse("a path holds a comma");
    }
    let mode = memory_restore_mode.as_cli_value();
    Ok(vec![
        "--api-socket".into(),
        format!("path={api}").into(),
        "--restore".into(),
        format!("source_url=file://{source},prefault=off,memory_restore_mode={mode},resume=true")
            .into(),
        "--seccomp".into(),
        "true".into(),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> RestoreTarget {
        RestoreTarget {
            vcpus: 2,
            memory_mib: 512,
            shared_memory: false,
            free_page_reporting: false,
            nested_kvm: false,
            vsock_cid: 9,
            disks: BTreeMap::new(),
            vsock_socket: "/sock/new/vsock/vsock.sock".into(),
            checkpoint_dir: "/state/vms/new/checkpoints".into(),
            hotplug_volumes_dir: None,
            kernel: "/artifacts/kernel".into(),
            initramfs: "/artifacts/initramfs".into(),
            virtiofs: Vec::new(),
        }
        .with_disk(RestoreDisk::State, "/state/vms/new/disks/state.raw".into())
        .with_disk(
            RestoreDisk::Root,
            "/state/vms/new/generations/g/root.raw".into(),
        )
        .with_disk(RestoreDisk::Seed, "/state/vms/new/seed/seed.raw".into())
    }

    fn disk(id: &str, serial: &str, readonly: bool, path: &str) -> Value {
        serde_json::json!({
            "path": path, "readonly": readonly, "direct": false, "iommu": false,
            "num_queues": 1, "queue_size": 128, "vhost_user": false, "vhost_socket": null,
            "id": id, "serial": serial, "image_type": "Raw", "sparse": true,
            "lock_granularity": "Full", "backing_files": false, "pci_segment": 0
        })
    }

    fn captured() -> Value {
        serde_json::json!({
            "cpus": {"boot_vcpus": 2, "max_vcpus": 2},
            "memory": {"size": 512 * MIB, "mergeable": false, "shared": false,
                       "hugepages": false, "zones": null, "thp": true},
            "payload": {"firmware": null, "kernel": "/artifacts/old/kernel",
                        "cmdline": "console=ttyS0 rdinit=/init panic=-1",
                        "initramfs": "/artifacts/old/initramfs"},
            "disks": [
                disk("cw-state", "CWSTATE1", false, "/state/vms/old/disks/state.raw"),
                disk("cw-root", "CWROOT1", false, "/state/vms/old/generations/g/root.raw"),
                disk("cw-seed", "CWSEED1", true, "/state/vms/old/seed/seed.raw"),
            ],
            "net": null, "rng": {"src": "/dev/urandom", "iommu": false},
            "balloon": null, "fs": null, "pmem": null,
            "serial": {"file": null, "mode": "Null", "iommu": false, "socket": null},
            "console": {"file": null, "mode": "Off", "iommu": false, "socket": null},
            "devices": null, "user_devices": null, "vdpa": null,
            "vsock": {"cid": 9, "socket": "/sock/old/vsock/vsock.sock", "iommu": false,
                      "id": "cw-vsock", "pci_segment": 0},
            "iommu": false, "sgx_epc": null, "numa": null, "watchdog": false,
            "platform": null, "tpm": null, "preserved_fds": null,
            "landlock_enable": true,
            "landlock_rules": [{"path": "/state/vms/old/checkpoints", "access": "rw"}]
        })
    }

    fn admit(config: &Value) -> Result<Value, RestoreConfigError> {
        admit_and_rewrite(&serde_json::to_vec(config).unwrap(), &target())
            .map(|admitted| serde_json::from_slice(&admitted.config_json).unwrap())
    }

    #[test]
    fn a_local_vm_configuration_is_rewritten_to_the_restoring_vms_paths() {
        let rewritten = admit(&captured()).unwrap();
        assert_eq!(
            rewritten["disks"][0]["path"],
            "/state/vms/new/disks/state.raw"
        );
        assert_eq!(
            rewritten["disks"][2]["path"],
            "/state/vms/new/seed/seed.raw"
        );
        assert_eq!(rewritten["vsock"]["socket"], "/sock/new/vsock/vsock.sock");
        assert_eq!(rewritten["vsock"]["cid"], 9);
        assert_eq!(
            rewritten["landlock_rules"][0]["path"],
            "/state/vms/new/checkpoints"
        );
        assert_eq!(rewritten["payload"]["kernel"], "/artifacts/kernel");
        assert_eq!(rewritten["memory"]["thp"], true);
    }

    #[test]
    fn an_image_disk_restores_read_only_and_only_onto_a_vm_that_names_one() {
        let mut config = captured();
        config["disks"].as_array_mut().unwrap().push(disk(
            "cw-image",
            "CWIMAGE1",
            true,
            "/engine/image-disks/disks/i/image.raw",
        ));
        let with_image = target().with_disk(
            RestoreDisk::Image,
            "/engine/image-disks/disks/i/image.raw".into(),
        );
        let rewritten: Value = serde_json::from_slice(
            &admit_and_rewrite(&serde_json::to_vec(&config).unwrap(), &with_image)
                .unwrap()
                .config_json,
        )
        .unwrap();
        assert_eq!(
            rewritten["disks"][3]["path"],
            "/engine/image-disks/disks/i/image.raw"
        );
        assert_eq!(rewritten["disks"][3]["readonly"], true);
        // A VM that names no image disk refuses a checkpoint that had one,
        // and a writable image disk is never admitted.
        assert!(admit(&config).is_err());
        config["disks"][3]["readonly"] = false.into();
        assert!(admit_and_rewrite(&serde_json::to_vec(&config).unwrap(), &with_image).is_err());
    }

    #[test]
    fn anything_the_local_vm_command_never_makes_is_refused() {
        type Case = Box<dyn Fn(&mut Value)>;
        let cases: Vec<Case> = vec![
            Box::new(|config| config["net"] = serde_json::json!([{"tap": "tap0"}])),
            Box::new(|config| config["fs"] = serde_json::json!([{"tag": "x"}])),
            Box::new(|config| config["memory"]["shared"] = true.into()),
            Box::new(|config| config["memory"]["mergeable"] = true.into()),
            Box::new(|config| {
                config["memory"]
                    .as_object_mut()
                    .unwrap()
                    .remove("mergeable");
            }),
            Box::new(|config| config["memory"]["hugepages"] = true.into()),
            Box::new(|config| config["memory"]["size"] = (1024 * MIB).into()),
            Box::new(|config| config["memory"]["zones"] = serde_json::json!([])),
            Box::new(|config| config["cpus"]["boot_vcpus"] = 4.into()),
            Box::new(|config| config["landlock_enable"] = false.into()),
            Box::new(|config| {
                let rules = config["landlock_rules"].as_array_mut().unwrap();
                rules.push(serde_json::json!({"path": "/old/volumes", "access": "rw"}));
                rules.push(serde_json::json!({"path": "/", "access": "rw"}));
            }),
            Box::new(|config| config["serial"]["mode"] = "File".into()),
            Box::new(|config| config["rng"]["src"] = "/dev/random".into()),
            Box::new(|config| config["vsock"]["cid"] = 10.into()),
            Box::new(|config| config["disks"][2]["readonly"] = false.into()),
            Box::new(|config| config["disks"][0]["serial"] = "OTHER".into()),
            Box::new(|config| config["disks"][0]["id"] = "cw-docker".into()),
            Box::new(|config| {
                config["disks"].as_array_mut().unwrap().pop();
            }),
            Box::new(|config| {
                let extra = config["disks"][0].clone();
                config["disks"].as_array_mut().unwrap().push(extra);
            }),
            Box::new(|config| config["payload"]["firmware"] = "/fw".into()),
            Box::new(|config| config["platform"] = serde_json::json!({"oem": "/etc/passwd"})),
            Box::new(|config| config["devices"] = serde_json::json!([{"path": "/sys/x"}])),
        ];
        for (index, case) in cases.iter().enumerate() {
            let mut config = captured();
            case(&mut config);
            assert!(admit(&config).is_err(), "case {index} was admitted");
        }
        assert!(admit_and_rewrite(b"[]", &target()).is_err());
        assert!(admit_and_rewrite(&vec![b' '; MAXIMUM_CONFIG_BYTES + 1], &target()).is_err());
    }

    #[test]
    fn direct_shares_are_rewritten_to_the_restoring_vms_virtiofsd() {
        let mut target = target();
        target.virtiofs = vec![("cw-direct-00".to_owned(), "/sock/new/fs/00.sock".into())];
        let mut config = captured();
        config["memory"]["shared"] = true.into();
        config["fs"] = serde_json::json!([{
            "tag": "cw-direct-00", "socket": "/sock/old/fs/00.sock",
            "num_queues": 1, "queue_size": 1024, "id": "cw-fs-00", "pci_segment": 0
        }]);
        let admitted_cfg =
            admit_and_rewrite(&serde_json::to_vec(&config).unwrap(), &target).unwrap();
        assert_eq!(admitted_cfg.memory_restore_mode, RestoreMemoryMode::Copy);
        let admitted: Value = serde_json::from_slice(&admitted_cfg.config_json).unwrap();
        assert_eq!(admitted["fs"][0]["socket"], "/sock/new/fs/00.sock");
        assert_eq!(admitted["memory"]["shared"], true);
        // Private memory with a share, another tag, or a missing share are refused.
        let mut private = config.clone();
        private["memory"]["shared"] = false.into();
        assert!(admit_and_rewrite(&serde_json::to_vec(&private).unwrap(), &target).is_err());
        let mut tagged = config.clone();
        tagged["fs"][0]["tag"] = "other".into();
        assert!(admit_and_rewrite(&serde_json::to_vec(&tagged).unwrap(), &target).is_err());
        assert!(admit_and_rewrite(&serde_json::to_vec(&captured()).unwrap(), &target).is_err());
    }

    #[test]
    fn hosted_shared_memory_target_admits_shared_and_legacy_private_but_refuses_ksm() {
        let mut hosted_target = target();
        hosted_target.shared_memory = true;
        let mut shared_config = captured();
        shared_config["memory"]["shared"] = true.into();

        // Case 1: hosted standard target admits sparse memfd (`shared: true`)
        // and rewrites it to `shared: false` (when virtio-fs and hotplug_size
        // are absent) so `memory_restore_mode=copyonwrite` maps `memory-ranges`
        // lazily instead of falling back to an eager full-RAM copy (#8534).
        let admitted_shared_cfg =
            admit_and_rewrite(&serde_json::to_vec(&shared_config).unwrap(), &hosted_target)
                .unwrap();
        assert_eq!(
            admitted_shared_cfg.memory_restore_mode,
            RestoreMemoryMode::CopyOnWrite
        );
        let admitted_shared: Value =
            serde_json::from_slice(&admitted_shared_cfg.config_json).unwrap();
        assert_eq!(admitted_shared["memory"]["shared"], false);
        assert_eq!(admitted_shared["memory"]["mergeable"], false);
        assert_eq!(
            admitted_shared["disks"][0]["path"],
            "/state/vms/new/disks/state.raw"
        );

        // Case 2: hosted standard target remains backward compatible with
        // legacy pre-#7264 checkpoints (`shared: false`).
        let admitted_legacy_cfg =
            admit_and_rewrite(&serde_json::to_vec(&captured()).unwrap(), &hosted_target).unwrap();
        assert_eq!(
            admitted_legacy_cfg.memory_restore_mode,
            RestoreMemoryMode::CopyOnWrite
        );
        let admitted_legacy: Value =
            serde_json::from_slice(&admitted_legacy_cfg.config_json).unwrap();
        assert_eq!(admitted_legacy["memory"]["shared"], false);
        assert_eq!(admitted_legacy["memory"]["mergeable"], false);

        // Missing/non-boolean `shared` or KSM (`mergeable: true`) are refused.
        let mut null_shared = shared_config.clone();
        null_shared["memory"]["shared"] = Value::Null;
        assert!(
            admit_and_rewrite(&serde_json::to_vec(&null_shared).unwrap(), &hosted_target).is_err()
        );
        let mut ksm_config = shared_config.clone();
        ksm_config["memory"]["mergeable"] = true.into();
        assert!(
            admit_and_rewrite(&serde_json::to_vec(&ksm_config).unwrap(), &hosted_target).is_err()
        );

        // Case 3: private local target still refuses `shared: true`, and a
        // virtio-fs target still requires `shared: true` even when
        // `shared_memory` is set.
        assert!(admit(&shared_config).is_err());
        let mut virtiofs_target = hosted_target.clone();
        virtiofs_target.virtiofs = vec![("cw-direct-00".to_owned(), "/sock/new/fs/00.sock".into())];
        let mut virtiofs_private = captured();
        virtiofs_private["fs"] = serde_json::json!([{
            "tag": "cw-direct-00", "socket": "/sock/old/fs/00.sock",
            "num_queues": 1, "queue_size": 1024, "id": "cw-fs-00", "pci_segment": 0
        }]);
        assert!(
            admit_and_rewrite(
                &serde_json::to_vec(&virtiofs_private).unwrap(),
                &virtiofs_target
            )
            .is_err()
        );
    }

    #[test]
    fn hosted_standard_restore_admits_fixed_balloon_and_refuses_unsafe_variants() {
        let mut hosted_target = target();
        hosted_target.shared_memory = true;
        hosted_target.free_page_reporting = true;

        let mut with_balloon = captured();
        with_balloon["memory"]["shared"] = true.into();
        with_balloon["balloon"] = serde_json::json!({
            "size": 0,
            "deflate_on_oom": true,
            "free_page_reporting": true,
            "free_page_hinting": false,
            "pci_segment": 0
        });

        // Hosted standard target admits the exact fixed free-page-reporting balloon.
        let admitted: Value = serde_json::from_slice(
            &admit_and_rewrite(&serde_json::to_vec(&with_balloon).unwrap(), &hosted_target)
                .unwrap()
                .config_json,
        )
        .unwrap();
        assert_eq!(admitted["balloon"]["size"], 0);
        assert_eq!(admitted["balloon"]["deflate_on_oom"], true);
        assert_eq!(admitted["balloon"]["free_page_reporting"], true);

        // Hosted standard target remains backward compatible with legacy `balloon: null`.
        assert!(
            admit_and_rewrite(&serde_json::to_vec(&captured()).unwrap(), &hosted_target).is_ok()
        );

        // Local target (`free_page_reporting: false`) refuses any non-null balloon.
        assert!(admit(&with_balloon).is_err());

        // Unsafe balloon variants are refused even on hosted standard targets.
        for bad_balloon in [
            serde_json::json!({"size": 1024, "deflate_on_oom": true, "free_page_reporting": true}),
            serde_json::json!({"size": 0, "deflate_on_oom": false, "free_page_reporting": true}),
            serde_json::json!({"size": 0, "deflate_on_oom": true, "free_page_reporting": false}),
            serde_json::json!({"size": 0, "deflate_on_oom": true, "free_page_reporting": true, "free_page_hinting": true}),
            serde_json::json!({"size": 0, "deflate_on_oom": true, "free_page_reporting": true, "pci_segment": 1}),
            serde_json::json!({"size": 0, "deflate_on_oom": true, "free_page_reporting": true, "extra": true}),
        ] {
            let mut tampered = with_balloon.clone();
            tampered["balloon"] = bad_balloon.clone();
            assert!(
                admit_and_rewrite(&serde_json::to_vec(&tampered).unwrap(), &hosted_target).is_err(),
                "expected refusal for balloon {bad_balloon}"
            );
        }
    }

    #[test]
    fn the_restore_command_is_exact() {
        let arguments = restore_arguments(
            Path::new("/sock/new/api/api.sock"),
            Path::new("/state/vms/new/checkpoints/in"),
            RestoreMemoryMode::CopyOnWrite,
        )
        .unwrap();
        assert_eq!(
            arguments,
            [
                "--api-socket",
                "path=/sock/new/api/api.sock",
                "--restore",
                "source_url=file:///state/vms/new/checkpoints/in,prefault=off,memory_restore_mode=copyonwrite,resume=true",
                "--seccomp",
                "true",
            ]
            .map(OsString::from)
        );
        let copy_arguments = restore_arguments(
            Path::new("/sock/new/api/api.sock"),
            Path::new("/state/vms/new/checkpoints/in"),
            RestoreMemoryMode::Copy,
        )
        .unwrap();
        assert_eq!(
            copy_arguments[3],
            OsString::from(
                "source_url=file:///state/vms/new/checkpoints/in,prefault=off,memory_restore_mode=copy,resume=true"
            )
        );
        assert!(
            restore_arguments(
                Path::new("/a,b"),
                Path::new("/in"),
                RestoreMemoryMode::CopyOnWrite
            )
            .is_err()
        );
        assert!(
            restore_arguments(
                Path::new("relative"),
                Path::new("/in"),
                RestoreMemoryMode::CopyOnWrite
            )
            .is_err()
        );
    }

    #[test]
    fn unified_checkpoint_restores_without_root_or_docker_and_refuses_cross_layout_mismatch() {
        let unified_target = RestoreTarget {
            vcpus: 2,
            memory_mib: 512,
            shared_memory: true,
            free_page_reporting: true,
            nested_kvm: false,
            vsock_cid: 9,
            disks: BTreeMap::new(),
            vsock_socket: "/sock/new/vsock/vsock.sock".into(),
            checkpoint_dir: "/state/vms/new/checkpoints".into(),
            hotplug_volumes_dir: None,
            kernel: "/artifacts/kernel".into(),
            initramfs: "/artifacts/initramfs".into(),
            virtiofs: Vec::new(),
        }
        .with_disk(RestoreDisk::State, "/state/vms/new/disks/state.raw".into())
        .with_disk(RestoreDisk::Seed, "/state/vms/new/seed/seed.raw".into())
        .with_disk(
            RestoreDisk::Image,
            "/engine/image-disks/disks/i/image.raw".into(),
        );

        let mut unified_config = captured();
        unified_config["memory"]["shared"] = true.into();
        unified_config["disks"] = serde_json::json!([
            disk(
                "cw-state",
                "CWSTATE1",
                false,
                "/state/vms/old/disks/state.raw"
            ),
            disk("cw-seed", "CWSEED1", true, "/state/vms/old/seed/seed.raw"),
            disk(
                "cw-image",
                "CWIMAGE1",
                true,
                "/engine/image-disks/disks/i/image.raw"
            ),
        ]);

        let rewritten: Value = serde_json::from_slice(
            &admit_and_rewrite(
                &serde_json::to_vec(&unified_config).unwrap(),
                &unified_target,
            )
            .unwrap()
            .config_json,
        )
        .unwrap();
        assert_eq!(rewritten["disks"].as_array().unwrap().len(), 3);
        assert_eq!(
            rewritten["disks"][0]["path"],
            "/state/vms/new/disks/state.raw"
        );
        assert_eq!(
            rewritten["disks"][1]["path"],
            "/state/vms/new/seed/seed.raw"
        );

        // Cross-layout restore (unified config vs legacy target, or legacy config
        // vs unified target) must always be refused, even with matching shared memory.
        let mut legacy_hosted_target = target();
        legacy_hosted_target.shared_memory = true;
        assert!(
            admit_and_rewrite(
                &serde_json::to_vec(&unified_config).unwrap(),
                &legacy_hosted_target,
            )
            .is_err()
        );
        assert!(
            admit_and_rewrite(&serde_json::to_vec(&captured()).unwrap(), &unified_target).is_err()
        );
    }

    #[test]
    fn admits_live_resize_hotplug_headroom_in_checkpoint_config_with_cow_restore() {
        let mut with_hotplug = captured();
        with_hotplug["cpus"]["max_vcpus"] = 32.into();
        with_hotplug["memory"]["shared"] = true.into();
        with_hotplug["memory"]["hotplug_method"] = "VirtioMem".into();
        with_hotplug["memory"]["hotplug_size"] = (32_256 * MIB).into();

        let mut hosted_target = target();
        hosted_target.shared_memory = true;
        let admitted =
            admit_and_rewrite(&serde_json::to_vec(&with_hotplug).unwrap(), &hosted_target).unwrap();
        assert_eq!(admitted.memory_restore_mode, RestoreMemoryMode::CopyOnWrite);
        let rewritten: Value = serde_json::from_slice(&admitted.config_json).unwrap();
        assert_eq!(rewritten["cpus"]["boot_vcpus"], 2);
        assert_eq!(rewritten["cpus"]["max_vcpus"], 32);
        assert_eq!(rewritten["memory"]["shared"], false);
        assert_eq!(rewritten["memory"]["hotplug_method"], "VirtioMem");
        assert_eq!(rewritten["memory"]["hotplug_size"], 32_256 * MIB);

        // Once virtio-mem blocks have actually been hotplugged (`hotplugged_size > 0`),
        // effective guest RAM is `size + hotplugged_size` and restore explicitly
        // selects `Copy` instead of requesting `CopyOnWrite` (which fails closed
        // in Cloud Hypervisor).
        let mut with_plugged = with_hotplug.clone();
        with_plugged["memory"]["hotplugged_size"] = (128 * MIB).into();
        // Unupdated target (512 MiB != 512 + 128 MiB) must fail closed.
        assert!(
            admit_and_rewrite(&serde_json::to_vec(&with_plugged).unwrap(), &hosted_target).is_err()
        );
        let mut plugged_target = hosted_target.clone();
        plugged_target.memory_mib = 512 + 128;
        let plugged_admitted =
            admit_and_rewrite(&serde_json::to_vec(&with_plugged).unwrap(), &plugged_target)
                .unwrap();
        assert_eq!(
            plugged_admitted.memory_restore_mode,
            RestoreMemoryMode::Copy
        );
        let plugged_rewritten: Value =
            serde_json::from_slice(&plugged_admitted.config_json).unwrap();
        assert_eq!(plugged_rewritten["memory"]["shared"], false);
        assert_eq!(plugged_rewritten["memory"]["size"], 512 * MIB);
        assert_eq!(plugged_rewritten["memory"]["hotplugged_size"], 128 * MIB);
    }

    #[test]
    fn admits_and_preserves_disk_num_queues_for_standby_and_multiqueue_checkpoints() {
        // 1. Resized warm standby checkpoint: booted with 1 vCPU (num_queues=1),
        //    resized to 4 vCPUs before capture -> restore keeps num_queues=1
        //    so Cloud Hypervisor vring_bases match.
        let mut standby_resized = captured();
        standby_resized["cpus"]["boot_vcpus"] = 4.into();
        standby_resized["cpus"]["max_vcpus"] = 32.into();
        standby_resized["disks"][0]["num_queues"] = 1.into();
        let mut standby_target = target();
        standby_target.vcpus = 4;
        let admitted_standby = admit_and_rewrite(
            &serde_json::to_vec(&standby_resized).unwrap(),
            &standby_target,
        )
        .unwrap();
        let rewritten_standby: Value =
            serde_json::from_slice(&admitted_standby.config_json).unwrap();
        assert_eq!(rewritten_standby["disks"][0]["num_queues"], 1);

        // 2. Cold-boot 4-vCPU checkpoint with multi-queue cw-state (num_queues=4)
        //    is admitted cleanly and preserves num_queues=4.
        let mut cold_mq = standby_resized;
        cold_mq["disks"][0]["num_queues"] = 4.into();
        let admitted_mq =
            admit_and_rewrite(&serde_json::to_vec(&cold_mq).unwrap(), &standby_target).unwrap();
        let rewritten_mq: Value = serde_json::from_slice(&admitted_mq.config_json).unwrap();
        assert_eq!(rewritten_mq["disks"][0]["num_queues"], 4);
    }

    #[test]
    fn admits_universal_warm_pool_hotplugged_vm_checkpoint_and_rejects_mismatches() {
        // Universal warm pool standby boots at 1 vCPU / 1024 MiB with
        // max_vcpus=32 and 31744 MiB virtio-mem headroom, then hotplugs via
        // `PUT /api/v1/vm.resize` to 2 vCPU / 8192 MiB (For #9041).
        let mut hotplugged = captured();
        hotplugged["cpus"]["boot_vcpus"] = 2.into();
        hotplugged["cpus"]["max_vcpus"] = 32.into();
        hotplugged["memory"]["size"] = (1024 * MIB).into();
        hotplugged["memory"]["shared"] = false.into();
        hotplugged["memory"]["hotplug_method"] = "VirtioMem".into();
        hotplugged["memory"]["hotplug_size"] = (31_744 * MIB).into();
        hotplugged["memory"]["hotplugged_size"] = (7_168 * MIB).into();

        let mut restore_target = target();
        restore_target.shared_memory = true;
        restore_target.vcpus = 2;
        restore_target.memory_mib = 8_192;

        let admitted =
            admit_and_rewrite(&serde_json::to_vec(&hotplugged).unwrap(), &restore_target).unwrap();
        assert_eq!(admitted.memory_restore_mode, RestoreMemoryMode::Copy);
        let rewritten: Value = serde_json::from_slice(&admitted.config_json).unwrap();
        assert_eq!(rewritten["cpus"]["boot_vcpus"], 2);
        assert_eq!(rewritten["memory"]["size"], 1024 * MIB);
        assert_eq!(rewritten["memory"]["hotplugged_size"], 7_168 * MIB);

        // Wrong target memory or vCPU count still fails closed.
        for bad_mem in [1024, 4096, 16_384] {
            let mut wrong = restore_target.clone();
            wrong.memory_mib = bad_mem;
            assert!(
                admit_and_rewrite(&serde_json::to_vec(&hotplugged).unwrap(), &wrong).is_err(),
                "expected mismatch for memory_mib={bad_mem}"
            );
        }
        let mut wrong_vcpus = restore_target.clone();
        wrong_vcpus.vcpus = 4;
        assert!(
            admit_and_rewrite(&serde_json::to_vec(&hotplugged).unwrap(), &wrong_vcpus).is_err()
        );

        // Hotplugged memory exceeding `hotplug_size` or using non-VirtioMem fails closed.
        let mut over_cap = hotplugged.clone();
        over_cap["memory"]["hotplug_size"] = (4_096 * MIB).into();
        assert!(
            admit_and_rewrite(&serde_json::to_vec(&over_cap).unwrap(), &restore_target).is_err()
        );

        let mut wrong_method = hotplugged.clone();
        wrong_method["memory"]["hotplug_method"] = "Acpi".into();
        assert!(
            admit_and_rewrite(&serde_json::to_vec(&wrong_method).unwrap(), &restore_target)
                .is_err()
        );

        let mut bad_type = hotplugged;
        bad_type["memory"]["hotplugged_size"] = "7168M".into();
        assert!(
            admit_and_rewrite(&serde_json::to_vec(&bad_type).unwrap(), &restore_target).is_err()
        );
    }

    #[test]
    fn nested_kvm_restore_requires_exact_cpus_nested_and_cmdline_match() {
        let mut nested_target = target();
        nested_target.shared_memory = true;
        nested_target.nested_kvm = true;

        let mut nested_config = captured();
        nested_config["cpus"]["nested"] = true.into();
        nested_config["payload"]["cmdline"] =
            "console=ttyS0 rdinit=/init panic=-1 codewire.nested_kvm=1".into();

        // Matching nested_kvm=true checkpoint is admitted with CopyOnWrite.
        let admitted =
            admit_and_rewrite(&serde_json::to_vec(&nested_config).unwrap(), &nested_target)
                .unwrap();
        assert_eq!(admitted.memory_restore_mode, RestoreMemoryMode::CopyOnWrite);
        let rewritten: Value = serde_json::from_slice(&admitted.config_json).unwrap();
        assert_eq!(rewritten["cpus"]["nested"], true);

        // Matching nested_kvm=false checkpoint admits explicit false, null, or omitted cpus.nested.
        for non_nested in [Some(Value::Bool(false)), Some(Value::Null), None] {
            let mut config = captured();
            match non_nested {
                Some(val) => {
                    config["cpus"]["nested"] = val;
                }
                None => {
                    config["cpus"].as_object_mut().unwrap().remove("nested");
                }
            }
            assert!(admit(&config).is_ok());
        }

        // Fail closed: nested_kvm=false target MUST refuse a nested_kvm=true checkpoint.
        assert_eq!(
            admit(&nested_config).unwrap_err(),
            RestoreConfigError::Refused("its nested KVM setting does not match the restoring VM")
        );
        let mut nested_cpus_only = captured();
        nested_cpus_only["cpus"]["nested"] = true.into();
        assert_eq!(
            admit(&nested_cpus_only).unwrap_err(),
            RestoreConfigError::Refused("its nested KVM setting does not match the restoring VM")
        );
        let mut nested_cmdline_only = captured();
        nested_cmdline_only["payload"]["cmdline"] =
            "console=ttyS0 rdinit=/init panic=-1 codewire.nested_kvm=1".into();
        assert_eq!(
            admit(&nested_cmdline_only).unwrap_err(),
            RestoreConfigError::Refused(
                "its kernel command line nested KVM setting does not match the restoring VM"
            )
        );
        let mut bad_type_nested = captured();
        bad_type_nested["cpus"]["nested"] = "false".into();
        assert!(admit(&bad_type_nested).is_err());

        // Fail closed: nested_kvm=true target MUST refuse nested_kvm=false, omitted, null, or mismatched cmdline.
        for bad_nested in [
            Some(Value::Bool(false)),
            Some(Value::Null),
            Some(Value::String("true".into())),
            None,
        ] {
            let mut config = nested_config.clone();
            match bad_nested {
                Some(val) => {
                    config["cpus"]["nested"] = val;
                }
                None => {
                    config["cpus"].as_object_mut().unwrap().remove("nested");
                }
            }
            assert_eq!(
                admit_and_rewrite(&serde_json::to_vec(&config).unwrap(), &nested_target)
                    .unwrap_err(),
                RestoreConfigError::Refused(
                    "its nested KVM setting does not match the restoring VM"
                )
            );
        }
        let mut missing_cmdline_flag = nested_config.clone();
        missing_cmdline_flag["payload"]["cmdline"] = "console=ttyS0 rdinit=/init panic=-1".into();
        assert_eq!(
            admit_and_rewrite(
                &serde_json::to_vec(&missing_cmdline_flag).unwrap(),
                &nested_target
            )
            .unwrap_err(),
            RestoreConfigError::Refused(
                "its kernel command line nested KVM setting does not match the restoring VM"
            )
        );
    }

    #[test]
    fn rewrite_restore_config_admits_one_or_two_landlock_rules_and_rewrites_to_target() {
        let none_target = target();
        let mut with_vols = target();
        with_vols.hotplug_volumes_dir = Some(PathBuf::from("/var/lib/cw-metal-worker/volumes"));

        let expected_one = serde_json::json!([
            { "path": "/state/vms/new/checkpoints", "access": "rw" },
        ]);
        let expected_two = serde_json::json!([
            { "path": "/state/vms/new/checkpoints", "access": "rw" },
            { "path": "/var/lib/cw-metal-worker/volumes", "access": "rw" },
        ]);

        // 1-rule snapshot -> None target succeeds and rewrites to 1 rule.
        let one_to_none =
            admit_and_rewrite(&serde_json::to_vec(&captured()).unwrap(), &none_target)
                .expect("1-rule snapshot -> None target must succeed");
        let one_to_none_json: Value = serde_json::from_slice(&one_to_none.config_json).unwrap();
        assert_eq!(one_to_none_json["landlock_rules"], expected_one);

        // 1-rule snapshot -> Some target succeeds and rewrites to 2 rules.
        let one_to_some = admit_and_rewrite(&serde_json::to_vec(&captured()).unwrap(), &with_vols)
            .expect("1-rule snapshot -> Some target must succeed");
        let one_to_some_json: Value = serde_json::from_slice(&one_to_some.config_json).unwrap();
        assert_eq!(one_to_some_json["landlock_rules"], expected_two);

        // 2-rule warm-standby snapshot -> None target succeeds, rewrites to 1
        // rule, and strips the unused hotplug volumes rule.
        let mut two_rule_captured = captured();
        two_rule_captured["landlock_rules"] = serde_json::json!([
            { "path": "/state/vms/old/checkpoints", "access": "rw" },
            { "path": "/old/volumes", "access": "rw" },
        ]);
        let two_to_none = admit_and_rewrite(
            &serde_json::to_vec(&two_rule_captured).unwrap(),
            &none_target,
        )
        .expect("2-rule warm-standby snapshot -> None target must succeed");
        let two_to_none_json: Value = serde_json::from_slice(&two_to_none.config_json).unwrap();
        assert_eq!(two_to_none_json["landlock_rules"], expected_one);

        // 2-rule snapshot -> Some target succeeds and rewrites both paths.
        let two_to_some =
            admit_and_rewrite(&serde_json::to_vec(&two_rule_captured).unwrap(), &with_vols)
                .expect("2-rule snapshot -> Some target must succeed");
        let two_to_some_json: Value = serde_json::from_slice(&two_to_some.config_json).unwrap();
        assert_eq!(two_to_some_json["landlock_rules"], expected_two);

        // 0-rule, 3-rule, non-rw, extra-key, and malformed rules are refused
        // for both None and Some targets.
        let bad_rule_sets = [
            serde_json::json!([]),
            serde_json::json!([
                { "path": "/state/vms/old/checkpoints", "access": "rw" },
                { "path": "/old/volumes", "access": "rw" },
                { "path": "/etc", "access": "rw" },
            ]),
            serde_json::json!([
                { "path": "/state/vms/old/checkpoints", "access": "ro" },
            ]),
            serde_json::json!([
                { "path": "/state/vms/old/checkpoints", "access": "rw" },
                { "path": "/old/volumes", "access": "ro" },
            ]),
            serde_json::json!([
                { "path": "/state/vms/old/checkpoints", "access": "rw", "extra": true },
            ]),
            serde_json::json!([
                { "path": "/state/vms/old/checkpoints", "access": "rw" },
                { "path": "/old/volumes", "access": "rw", "extra": true },
            ]),
            serde_json::json!([
                { "path": 123, "access": "rw" },
            ]),
            serde_json::json!(["not-an-object",]),
        ];
        for bad_rules in bad_rule_sets {
            let mut bad_config = captured();
            bad_config["landlock_rules"] = bad_rules.clone();
            let encoded = serde_json::to_vec(&bad_config).unwrap();
            assert!(
                admit_and_rewrite(&encoded, &none_target).is_err(),
                "expected refusal on None target for {bad_rules}"
            );
            assert!(
                admit_and_rewrite(&encoded, &with_vols).is_err(),
                "expected refusal on Some target for {bad_rules}"
            );
        }
    }

    #[test]
    fn admit_and_rewrite_pull_vm_rewrites_paths_strips_landlock_rules_and_forces_cow() {
        let captured = serde_json::json!({
            "cpus": {"boot_vcpus": 4, "max_vcpus": 4},
            "memory": {"size": 2048 * MIB, "mergeable": false, "shared": false,
                       "hugepages": false, "zones": null},
            "payload": {"firmware": null, "kernel": "/old/vmlinux",
                        "initramfs": "/old/initramfs.cpio",
                        "cmdline": "console=ttyS0 rdinit=/init panic=-1"},
            "disks": [
                disk("cw-seed", codewire_vmm_guest_probe::SEED_DISK_SERIAL, true, "/old/seed.raw"),
                disk("cw-runtime", codewire_vmm_guest_probe::cw_runtime::CW_RUNTIME_DISK_SERIAL, true, "/old/cw-runtime.raw"),
                disk("cw-image", codewire_vmm_guest_probe::image_disk::IMAGE_DISK_SERIAL, false, "/old/image.raw"),
            ],
            "vsock": {"cid": 77, "socket": "/old/vsock.sock", "id": "cw-vsock"},
            "serial": {"mode": "Null"},
            "console": {"mode": "Off"},
            "rng": {"src": "/dev/urandom"},
            "landlock_enable": true,
            "landlock_rules": [{"path": "/old/snapshot", "access": "rw"}],
        });
        let target = PullRestoreTarget {
            vcpus: 4,
            memory_mib: 2048,
            vsock_cid: 77,
            seed_disk: "/new/seed.raw".into(),
            cw_runtime_disk: "/new/cw-runtime.raw".into(),
            image_disk: "/new/image.raw".into(),
            vsock_socket: "/new/vsock.sock".into(),
            kernel: "/new/vmlinux".into(),
            initramfs: "/new/initramfs.cpio".into(),
        };

        let admitted =
            admit_and_rewrite_pull_vm(&serde_json::to_vec(&captured).unwrap(), &target).unwrap();
        assert_eq!(admitted.memory_restore_mode, RestoreMemoryMode::CopyOnWrite);
        let rewritten: Value = serde_json::from_slice(&admitted.config_json).unwrap();
        assert_eq!(rewritten["disks"][0]["path"], "/new/seed.raw");
        assert_eq!(rewritten["disks"][1]["path"], "/new/cw-runtime.raw");
        assert_eq!(rewritten["disks"][2]["path"], "/new/image.raw");
        assert_eq!(rewritten["vsock"]["socket"], "/new/vsock.sock");
        assert_eq!(rewritten["payload"]["kernel"], "/new/vmlinux");
        assert_eq!(rewritten["payload"]["initramfs"], "/new/initramfs.cpio");
        assert_eq!(rewritten["landlock_rules"], serde_json::json!([]));

        // Refuses shared=true (would break MAP_PRIVATE CoW).
        let mut bad_shared = captured.clone();
        bad_shared["memory"]["shared"] = Value::Bool(true);
        assert!(
            admit_and_rewrite_pull_vm(&serde_json::to_vec(&bad_shared).unwrap(), &target).is_err()
        );

        // Refuses unexpected extra device (balloon).
        let mut bad_balloon = captured.clone();
        bad_balloon["balloon"] = serde_json::json!({"size": 0});
        assert!(
            admit_and_rewrite_pull_vm(&serde_json::to_vec(&bad_balloon).unwrap(), &target).is_err()
        );

        // Refuses mismatched vsock CID.
        let mut bad_cid = target.clone();
        bad_cid.vsock_cid = 78;
        assert!(
            admit_and_rewrite_pull_vm(&serde_json::to_vec(&captured).unwrap(), &bad_cid).is_err()
        );
    }
}
