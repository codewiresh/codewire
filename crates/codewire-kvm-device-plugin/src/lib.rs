//! The node's virtualization device plugin for the `standard` and
//! `confidential` runtime profiles
//! (`docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md`, "The device").
//!
//! In default KVM mode it registers `codewire.sh/kvm` and gives each container
//! `/dev/kvm` read-write. In `--sev-snp` mode it registers
//! `codewire.sh/sev-snp` and gives each container `/dev/kvm` and `/dev/sev`
//! read-write and nothing else.
#![forbid(unsafe_code)]

mod plugin;
mod serve;

pub use serve::{Config, DeviceTarget, Error, run};

/// The kubelet's device plugin protocol, compiled from
/// `proto/deviceplugin/v1beta1/api.proto`.
pub mod v1beta1 {
    tonic::include_proto!("v1beta1");
}

/// The extended resource a `standard` Pod requests to be given `/dev/kvm`.
pub const RESOURCE_NAME: &str = "codewire.sh/kvm";

/// The extended resource a `confidential` Pod requests to be given `/dev/kvm`
/// and `/dev/sev` on an AMD SEV-SNP node.
pub const SEV_SNP_RESOURCE_NAME: &str = "codewire.sh/sev-snp";

/// The extended resource a `cw-metal-worker` Pod requests to be given
/// `/dev/userfaultfd` for cross-node lazy wake (#8109, #8538).
pub const UFFD_RESOURCE_NAME: &str = "codewire.sh/userfaultfd";

/// The kubelet's device plugin directory on a node: its registration socket
/// and every plugin's own socket.
pub const KUBELET_PLUGIN_DIR: &str = "/var/lib/kubelet/device-plugins";

/// The kubelet's registration socket, in [`KUBELET_PLUGIN_DIR`].
pub const KUBELET_SOCKET: &str = "kubelet.sock";

/// The KVM plugin's socket, in [`KUBELET_PLUGIN_DIR`].
pub const PLUGIN_SOCKET: &str = "codewire-kvm.sock";

/// The SEV-SNP plugin's socket, in [`KUBELET_PLUGIN_DIR`].
pub const SEV_SNP_PLUGIN_SOCKET: &str = "codewire-sev-snp.sock";

/// The userfaultfd plugin's socket, in [`KUBELET_PLUGIN_DIR`].
pub const UFFD_PLUGIN_SOCKET: &str = "codewire-uffd.sock";

/// Where the KVM device appears in a container, whatever the node's path.
pub const CONTAINER_DEVICE: &str = "/dev/kvm";

/// Where the AMD SEV device appears in a container, whatever the node's path.
pub const SEV_CONTAINER_DEVICE: &str = "/dev/sev";

/// Where the userfaultfd device appears in a container, whatever the node's path.
pub const UFFD_CONTAINER_DEVICE: &str = "/dev/userfaultfd";
