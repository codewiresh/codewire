//! Environment-derived settings for a `standard` sandbox Pod (#5602).

use std::path::PathBuf;

use crate::image_disk::ImageDiskAttachment;

use super::{IMAGE_DISK_DIRECTORY, PodRuntimeError, hibernate, hosted};

/// Default size of the VM's root overlay disk (`CWROOT1` / `root.raw`) when
/// `CODEWIRE_VM_ROOT_DISK_MIB` is absent on Sandboxes rendered before scaled
/// root disks (#5602, #7118).
pub(super) const DEFAULT_ROOT_DISK_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// How a `standard` Pod obtains its workspace image disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PodImageSource {
    /// Pre-built dm-verity disk mounted read-only at `/image`.
    ImageDisk {
        image_disk_id: String,
        build_id: String,
    },
    /// Arbitrary OCI image pulled and unpacked inside a disposable Phase 1 KVM
    /// VM onto `/state/runtime/image-disks/custom/image.raw` (`0400`).
    OciPull,
}

/// What one sandbox's VM is, from the template's environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodSettings {
    pub vcpus: u8,
    pub memory_mib: u32,
    pub state_disk_bytes: u64,
    /// The VM's rootfs overlay upper disk (`CWROOT1` / `root.raw`), from
    /// `CODEWIRE_VM_ROOT_DISK_MIB` or [`DEFAULT_ROOT_DISK_BYTES`] when unset.
    pub root_disk_bytes: u64,
    /// The workspace's own Docker data disk, when the sandbox has Docker.
    pub docker_disk_bytes: Option<u64>,
    pub workspace_image: String,
    pub image_source: PodImageSource,
    /// The platform peers the host end may dial for the hosted daemon.
    pub platform_peers: Vec<std::net::SocketAddrV4>,
    /// Optional explicit literal `IPv4:port` tailnet UDP peers bridged on Pod
    /// `:31000` (#6637). Empty leaves the bridge disabled.
    pub udp_peers: Vec<std::net::SocketAddrV4>,
    /// `CODEWIRE_VM_STATE`: whether this sandbox's state disk may be made.
    pub vm_state: VmState,
    /// `CODEWIRE_VM_EGRESS_MODE`, which orchestration renders on every
    /// standard Pod. The runtime never defaults it.
    pub egress_mode: EgressMode,
    /// `CODEWIRE_WORKSPACE_INIT`, which orchestration renders on every
    /// standard Pod (`image` or `systemd`; `auto` is admitted only with
    /// `CODEWIRE_IMAGE_SOURCE=oci-pull`). The runtime never defaults it.
    pub workspace_init: codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit,
    /// `CODEWIRE_VM_RESTORE_GENERATION`: when set, this Pod attempts to
    /// restore the matching hibernate memory image once, falling back to a
    /// clean cold boot from disks on any mismatch or error (#6647).
    pub restore_generation: Option<u64>,
    /// `CODEWIRE_STANDARD_RUNTIME_IMAGE_DIGEST`: the digest of this Pod's
    /// runtime image (`sha256:<64 hex>`), recorded beside a hibernate image
    /// and checked before restore (#6647).
    pub runtime_image_digest: Option<String>,
    /// `CODEWIRE_OCI_PULL_ONLY`: when true, run only the isolated Phase 1
    /// OCI pull+unpack VM to seal `image.raw` + `record.json` and exit 0
    /// without formatting `state.raw` or starting Phase 2. Admitted only with
    /// `CODEWIRE_IMAGE_SOURCE=oci-pull`, `CODEWIRE_VM_STATE=new`, and no
    /// `CODEWIRE_VM_RESTORE_GENERATION`.
    pub oci_pull_only: bool,
    /// `CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE`: optional raw Block PVC device path
    /// (e.g. `/dev/codewire-workspace`) for `standard` Block layout (#8023).
    /// When set, the VM boots in unified single-disk mode directly over this
    /// block device without a `state.raw` wrapper file.
    pub workspace_block_device: Option<PathBuf>,
    /// `CODEWIRE_VM_MIGRATION_GENERATION`: monotonic `operation_generation`
    /// pinning the ephemeral one-shot mTLS live-migration session when
    /// `CODEWIRE_VM_STATE=receive-migration` (#8023).
    pub migration_generation: Option<u64>,
    /// `CODEWIRE_VM_MIGRATION_PORT`: Pod TCP port for the ephemeral one-shot
    /// mTLS live-migration listener (defaults to
    /// [`codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT`]).
    pub migration_listen_port: u16,
    /// `CODEWIRE_VM_MIGRATION_PEER_CERT_SHA256`: optional lowercase 64-hex
    /// SHA-256 fingerprint pinning the source peer leaf certificate during
    /// `CODEWIRE_VM_STATE=receive-migration` (#8023).
    pub migration_peer_cert_sha256: Option<String>,
}

/// How the guest's workload reaches the network (#5602).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressMode {
    /// The workload has no egress, and the daemon reaches only the platform
    /// peers. The runtime marks the guest with `codewire.guest_carried=1`.
    GuestCarried,
    /// Hosted broker mode inside the VM: the daemon carries the workload over
    /// `cwegress0` to `cw-egress` with the Pod's egress token, which crosses
    /// into the guest in this mode alone. The guest is marked
    /// `codewire.hosted_broker=1`.
    Broker,
}

impl EgressMode {
    pub(super) fn hosted(self) -> codewire_vmm_guest_probe::hosted_control::HostedEgressMode {
        match self {
            Self::GuestCarried => {
                codewire_vmm_guest_probe::hosted_control::HostedEgressMode::GuestCarried
            }
            Self::Broker => codewire_vmm_guest_probe::hosted_control::HostedEgressMode::Broker,
        }
    }
}

/// Orchestration renders `new` and sets `existing` once the sandbox's
/// daemon has bound, so a later Pod never boots a fresh, empty disk where the
/// sandbox's work was (change 7, #5602).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmState {
    /// Made if absent; used if present.
    New,
    /// Must be present; a missing disk fails the boot.
    Existing,
    /// Target Pod receiving a Cloud Hypervisor live migration over an
    /// ephemeral one-shot mTLS tunnel (#8023). Requires a raw Block PVC and a
    /// pinned `CODEWIRE_VM_MIGRATION_GENERATION`.
    ReceiveMigration,
}

impl PodSettings {
    /// Reads the settings by fixed names. Nothing else in the environment is
    /// read.
    pub fn from_environment(
        variable: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, PodRuntimeError> {
        let read = |name: &'static str| variable(name).ok_or(PodRuntimeError::Setting(name));
        let number = |name: &'static str| -> Result<u64, PodRuntimeError> {
            read(name)?
                .parse()
                .map_err(|_| PodRuntimeError::Setting(name))
        };
        let vcpus = u8::try_from(number("CODEWIRE_VM_VCPUS")?)
            .ok()
            .filter(|count| (1..=32).contains(count))
            .ok_or(PodRuntimeError::Setting("CODEWIRE_VM_VCPUS"))?;
        let memory_mib = u32::try_from(number("CODEWIRE_VM_MEMORY_MIB")?)
            .ok()
            .filter(|mib| (128..=65_536).contains(mib))
            .ok_or(PodRuntimeError::Setting("CODEWIRE_VM_MEMORY_MIB"))?;
        let state_disk_bytes = number("CODEWIRE_VM_STATE_DISK_MIB")?
            .checked_mul(1024 * 1024)
            .ok_or(PodRuntimeError::Setting("CODEWIRE_VM_STATE_DISK_MIB"))?;
        let root_disk_bytes = parse_root_disk_bytes(variable(
            codewire_daemon_proto::POD_RUNTIME_ROOT_DISK_MIB_ENV,
        ))?;
        // Docker is optional: unset means none, and a set size must be one the
        // runner admits.
        let docker_disk_bytes = variable("CODEWIRE_VM_DOCKER_DISK_MIB")
            .map(|mib| {
                mib.parse::<u64>()
                    .ok()
                    .and_then(|mib| mib.checked_mul(1024 * 1024))
                    .filter(|bytes| *bytes >= crate::state::MINIMUM_DOCKER_DISK_BYTES)
                    .ok_or(PodRuntimeError::Setting("CODEWIRE_VM_DOCKER_DISK_MIB"))
            })
            .transpose()?;
        let image_source =
            match variable(codewire_daemon_proto::POD_RUNTIME_IMAGE_SOURCE_ENV).as_deref() {
                None | Some(codewire_daemon_proto::POD_RUNTIME_IMAGE_SOURCE_IMAGE_DISK) => {
                    PodImageSource::ImageDisk {
                        image_disk_id: read("CODEWIRE_IMAGE_DISK_ID")?,
                        build_id: read("CODEWIRE_IMAGE_DISK_BUILD_ID")?,
                    }
                }
                Some(codewire_daemon_proto::POD_RUNTIME_IMAGE_SOURCE_OCI_PULL) => {
                    PodImageSource::OciPull
                }
                Some(_) => {
                    return Err(PodRuntimeError::Setting(
                        codewire_daemon_proto::POD_RUNTIME_IMAGE_SOURCE_ENV,
                    ));
                }
            };
        let workspace_image = read("CODEWIRE_WORKSPACE_IMAGE")?;
        let egress_mode = match read("CODEWIRE_VM_EGRESS_MODE")?.as_str() {
            "guest-carried" => EgressMode::GuestCarried,
            "broker" => EgressMode::Broker,
            _ => return Err(PodRuntimeError::Setting("CODEWIRE_VM_EGRESS_MODE")),
        };
        let workspace_init =
            match read(codewire_daemon_proto::POD_RUNTIME_WORKSPACE_INIT_ENV)?.as_str() {
                "image" => codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Image,
                "systemd" => codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Systemd,
                "auto" if matches!(image_source, PodImageSource::OciPull) => {
                    codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Auto
                }
                _ => {
                    return Err(PodRuntimeError::Setting(
                        codewire_daemon_proto::POD_RUNTIME_WORKSPACE_INIT_ENV,
                    ));
                }
            };
        match &image_source {
            PodImageSource::ImageDisk {
                image_disk_id,
                build_id,
            } => {
                let attachment = ImageDiskAttachment::Published {
                    directory: PathBuf::from(IMAGE_DISK_DIRECTORY),
                    image_disk_id: image_disk_id.clone(),
                    build_id: build_id.clone(),
                };
                if !attachment.is_valid() {
                    return Err(PodRuntimeError::Setting("CODEWIRE_IMAGE_DISK_ID"));
                }
            }
            PodImageSource::OciPull => {
                if egress_mode != EgressMode::Broker {
                    return Err(PodRuntimeError::Setting("CODEWIRE_VM_EGRESS_MODE"));
                }
                if crate::oci::RegistryReference::parse_normalized(&workspace_image).is_err() {
                    return Err(PodRuntimeError::Setting("CODEWIRE_WORKSPACE_IMAGE"));
                }
            }
        }
        let vm_state = match read("CODEWIRE_VM_STATE")?.as_str() {
            "new" => VmState::New,
            "existing" => VmState::Existing,
            codewire_daemon_proto::POD_RUNTIME_VM_STATE_RECEIVE_MIGRATION => {
                VmState::ReceiveMigration
            }
            _ => return Err(PodRuntimeError::Setting("CODEWIRE_VM_STATE")),
        };
        let restore_generation =
            match variable(codewire_daemon_proto::POD_RUNTIME_RESTORE_GENERATION_ENV).as_deref() {
                None | Some("") => None,
                Some(raw) => Some(
                    raw.parse::<u64>()
                        .ok()
                        .filter(|generation| *generation >= 1)
                        .ok_or(PodRuntimeError::Setting(
                            codewire_daemon_proto::POD_RUNTIME_RESTORE_GENERATION_ENV,
                        ))?,
                ),
            };
        let oci_pull_only =
            match variable(codewire_daemon_proto::POD_RUNTIME_OCI_PULL_ONLY_ENV).as_deref() {
                None | Some("") | Some("false") => false,
                Some("true")
                    if matches!(image_source, PodImageSource::OciPull)
                        && vm_state == VmState::New
                        && restore_generation.is_none() =>
                {
                    true
                }
                Some(_) => {
                    return Err(PodRuntimeError::Setting(
                        codewire_daemon_proto::POD_RUNTIME_OCI_PULL_ONLY_ENV,
                    ));
                }
            };
        let workspace_block_device = match variable(
            codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV,
        )
        .as_deref()
        {
            None | Some("") => None,
            Some(raw) => {
                if matches!(image_source, PodImageSource::OciPull) {
                    return Err(PodRuntimeError::Setting(
                        codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV,
                    ));
                }
                if !is_normal_absolute_path_str(raw) {
                    return Err(PodRuntimeError::Setting(
                        codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV,
                    ));
                }
                Some(PathBuf::from(raw))
            }
        };
        let migration_generation = match variable(
            codewire_daemon_proto::POD_RUNTIME_MIGRATION_GENERATION_ENV,
        )
        .as_deref()
        {
            None | Some("") => None,
            Some(raw) => Some(
                raw.parse::<u64>()
                    .ok()
                    .filter(|generation| *generation >= 1)
                    .ok_or(PodRuntimeError::Setting(
                        codewire_daemon_proto::POD_RUNTIME_MIGRATION_GENERATION_ENV,
                    ))?,
            ),
        };
        let migration_listen_port =
            match variable(codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT_ENV).as_deref() {
                None | Some("") => codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
                Some(raw) => raw.parse::<u16>().ok().filter(|port| *port > 0).ok_or(
                    PodRuntimeError::Setting(codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT_ENV),
                )?,
            };
        let migration_peer_cert_sha256 =
            match variable(codewire_daemon_proto::POD_RUNTIME_MIGRATION_PEER_CERT_SHA256_ENV)
                .as_deref()
            {
                None | Some("") => None,
                Some(raw) if is_valid_sha256_hex(raw) => Some(raw.to_owned()),
                Some(_) => {
                    return Err(PodRuntimeError::Setting(
                        codewire_daemon_proto::POD_RUNTIME_MIGRATION_PEER_CERT_SHA256_ENV,
                    ));
                }
            };
        if vm_state == VmState::ReceiveMigration {
            if workspace_block_device.is_none() {
                return Err(PodRuntimeError::Setting(
                    codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV,
                ));
            }
            if migration_generation.is_none() {
                return Err(PodRuntimeError::Setting(
                    codewire_daemon_proto::POD_RUNTIME_MIGRATION_GENERATION_ENV,
                ));
            }
            if restore_generation.is_some() {
                return Err(PodRuntimeError::Setting(
                    codewire_daemon_proto::POD_RUNTIME_RESTORE_GENERATION_ENV,
                ));
            }
        } else if migration_generation.is_some() {
            return Err(PodRuntimeError::Setting(
                codewire_daemon_proto::POD_RUNTIME_MIGRATION_GENERATION_ENV,
            ));
        } else if migration_peer_cert_sha256.is_some() {
            return Err(PodRuntimeError::Setting(
                codewire_daemon_proto::POD_RUNTIME_MIGRATION_PEER_CERT_SHA256_ENV,
            ));
        }
        let settings = Self {
            vcpus,
            memory_mib,
            state_disk_bytes,
            root_disk_bytes,
            docker_disk_bytes,
            workspace_image,
            image_source,
            platform_peers: match variable("CODEWIRE_POD_PLATFORM_PEERS") {
                Some(peers) => hosted::parse_platform_peers(&peers)?,
                None => Vec::new(),
            },
            udp_peers: match variable(codewire_daemon_proto::POD_RUNTIME_UDP_PEERS_ENV) {
                Some(peers) => hosted::parse_udp_peers(&peers)?,
                None => Vec::new(),
            },
            vm_state,
            egress_mode,
            workspace_init,
            restore_generation,
            runtime_image_digest: match variable(
                codewire_daemon_proto::POD_RUNTIME_IMAGE_DIGEST_ENV,
            )
            .as_deref()
            {
                None | Some("") => None,
                Some(raw) if hibernate::is_valid_runtime_image_digest(raw) => Some(raw.to_owned()),
                Some(_) => {
                    return Err(PodRuntimeError::Setting(
                        codewire_daemon_proto::POD_RUNTIME_IMAGE_DIGEST_ENV,
                    ));
                }
            },
            oci_pull_only,
            workspace_block_device,
            migration_generation,
            migration_listen_port,
            migration_peer_cert_sha256,
        };
        Ok(settings)
    }

    /// Total writable disk budget in bytes across workspace/state, root
    /// generation overlay, and optional Docker data (#7265).
    ///
    /// - In unified 1-disk layout (new `standard` Sandboxes), the single
    ///   sparse ext4 `state.raw` image receives this entire budget so all
    ///   mounts share PVC headroom without premature per-sub-image ENOSPC.
    /// - In legacy 3-disk layout, `state.raw`, `root.raw`, and optional
    ///   `docker.raw` retain their separate per-disk budgets whose sum equals
    ///   this value.
    pub fn unified_disk_bytes(&self) -> u64 {
        self.state_disk_bytes
            .saturating_add(self.docker_disk_bytes.unwrap_or(0))
            .saturating_add(self.root_disk_bytes)
    }
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_normal_absolute_path_str(raw: &str) -> bool {
    if !raw.starts_with('/') || raw.len() < 2 || raw.ends_with('/') {
        return false;
    }
    raw[1..]
        .split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn parse_root_disk_bytes(value: Option<String>) -> Result<u64, PodRuntimeError> {
    match value {
        Some(mib) => mib
            .parse::<u64>()
            .ok()
            .and_then(|mib| mib.checked_mul(1024 * 1024))
            .filter(|bytes| crate::generation::valid_root_disk_bytes(*bytes))
            .ok_or(PodRuntimeError::Setting(
                codewire_daemon_proto::POD_RUNTIME_ROOT_DISK_MIB_ENV,
            )),
        None => Ok(DEFAULT_ROOT_DISK_BYTES),
    }
}

/// The writable disk budget (whether split across 3 legacy disks or unified in
/// one sparse `state.raw`) fits within `volume` bytes.
pub(super) fn disks_fit(settings: &PodSettings, volume: u64) -> Result<(), PodRuntimeError> {
    let needed = settings.unified_disk_bytes();
    if needed > volume {
        return Err(PodRuntimeError::DisksExceedVolume { needed, volume });
    }
    Ok(())
}
