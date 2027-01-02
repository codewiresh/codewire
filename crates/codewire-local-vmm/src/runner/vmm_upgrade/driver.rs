//! VMM-agnostic same-node in-place binary upgrade seam (#8109 Pillar 3).
//!
//! Cloud Hypervisor implements sparse `MAP_PRIVATE` local `unix:` pre-copy via
//! [`CloudHypervisorUnixUpgradeDriver`]. `wirevm` plugs into the exact same
//! [`InPlaceVmmUpgradeDriver`] trait so future zero-copy `memfd` +
//! `virtio-vsock` FD-passing upgrades drop in without changing `RunningVm`,
//! supervisor IPC, or `cw-metal-worker` orchestration.

use std::future::Future;
use std::pin::Pin;

use super::{RunningVm, VmmUpgradeError, VmmUpgradeOptions, VmmUpgradeReport};

/// Host VMM backend kind participating in same-node in-place binary upgrades.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VmmUpgradeBackendKind {
    #[default]
    CloudHypervisor,
    Wirevm,
}

impl VmmUpgradeBackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudHypervisor => "cloud-hypervisor",
            Self::Wirevm => "wirevm",
        }
    }
}

/// Pluggable same-node VMM binary upgrade driver seam (#8109 Pillar 3).
pub trait InPlaceVmmUpgradeDriver: Send + Sync {
    /// Host VMM backend handled by this driver.
    fn backend_kind(&self) -> VmmUpgradeBackendKind;

    /// Short machine-readable transport name for diagnostics and telemetry.
    fn transport_name(&self) -> &'static str;

    /// Whether this driver can currently execute in-place upgrades.
    fn is_supported(&self) -> bool;

    /// Upgrade `vm` in place to the confined target binary specified by `options`.
    fn upgrade<'a>(
        &'a self,
        vm: &'a mut RunningVm,
        options: VmmUpgradeOptions,
    ) -> Pin<Box<dyn Future<Output = Result<VmmUpgradeReport, VmmUpgradeError>> + Send + 'a>>;
}

/// Same-node Cloud Hypervisor upgrade driver streaming sparse `MAP_PRIVATE`
/// guest RAM and device state over local `checkpoints/upgrade-rx.sock`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CloudHypervisorUnixUpgradeDriver;

impl InPlaceVmmUpgradeDriver for CloudHypervisorUnixUpgradeDriver {
    fn backend_kind(&self) -> VmmUpgradeBackendKind {
        VmmUpgradeBackendKind::CloudHypervisor
    }

    fn transport_name(&self) -> &'static str {
        "unix-sparse-precopy"
    }

    fn is_supported(&self) -> bool {
        true
    }

    fn upgrade<'a>(
        &'a self,
        vm: &'a mut RunningVm,
        options: VmmUpgradeOptions,
    ) -> Pin<Box<dyn Future<Output = Result<VmmUpgradeReport, VmmUpgradeError>> + Send + 'a>> {
        Box::pin(vm.upgrade_cloud_hypervisor_unix_in_place(options))
    }
}

/// Pluggable `wirevm` same-node upgrade driver slot reserved for zero-copy
/// `memfd` + `virtio-vsock` FD-passing (`SCM_RIGHTS`). Fails closed until the
/// `wirevm` handoff protocol is wired in.
#[derive(Clone, Copy, Debug, Default)]
pub struct WirevmMemfdUpgradeDriver;

impl InPlaceVmmUpgradeDriver for WirevmMemfdUpgradeDriver {
    fn backend_kind(&self) -> VmmUpgradeBackendKind {
        VmmUpgradeBackendKind::Wirevm
    }

    fn transport_name(&self) -> &'static str {
        "memfd-vsock-fdpass"
    }

    fn is_supported(&self) -> bool {
        false
    }

    fn upgrade<'a>(
        &'a self,
        _vm: &'a mut RunningVm,
        _options: VmmUpgradeOptions,
    ) -> Pin<Box<dyn Future<Output = Result<VmmUpgradeReport, VmmUpgradeError>> + Send + 'a>> {
        Box::pin(async {
            Err(VmmUpgradeError::UnsupportedBackend {
                backend: VmmUpgradeBackendKind::Wirevm,
                detail: "wirevm memfd + virtio-vsock FD-passing upgrade driver is not yet wired"
                    .to_owned(),
            })
        })
    }
}

static CLOUD_HYPERVISOR_DRIVER: CloudHypervisorUnixUpgradeDriver = CloudHypervisorUnixUpgradeDriver;
static WIREVM_DRIVER: WirevmMemfdUpgradeDriver = WirevmMemfdUpgradeDriver;

/// Returns the default built-in [`InPlaceVmmUpgradeDriver`] for `kind`.
pub fn default_upgrade_driver(kind: VmmUpgradeBackendKind) -> &'static dyn InPlaceVmmUpgradeDriver {
    match kind {
        VmmUpgradeBackendKind::CloudHypervisor => &CLOUD_HYPERVISOR_DRIVER,
        VmmUpgradeBackendKind::Wirevm => &WIREVM_DRIVER,
    }
}
