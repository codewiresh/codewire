//! Split-Pod `cw-metal-holder` TC egress policing backend.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use codewire_metal_holder::protocol::HolderCapability;

use super::{EffectiveEgressShaping, LinuxTcBackend, TcQdiscBackend};
use crate::error::WorkerError;
use crate::holder_client::HolderBridge;

/// Split-Pod TC egress policing backend that delegates `HostEgressUid`
/// `cls_bpf` + `act_police` install/detach to `cw-metal-holder` over
/// `holder.sock` so filters run in `cw-metal-vmm-holder`'s Pod network
/// namespace (where `__network-worker` sockets live), while keeping TAP
/// ingress policing local via [`LinuxTcBackend`].
#[derive(Debug)]
pub struct HolderTcBackend {
    holder: Arc<HolderBridge>,
    local: LinuxTcBackend,
    /// Resolved holder-side egress interface name recorded per `(ifindex, owner_uid)`
    /// on successful attach/update so subsequent resize and detach RPCs target
    /// the exact interface where the filter was installed.
    resolved_ifnames: Mutex<HashMap<(u32, u32), String>>,
}

impl HolderTcBackend {
    pub fn new(holder: Arc<HolderBridge>) -> Self {
        Self {
            holder,
            local: LinuxTcBackend,
            resolved_ifnames: Mutex::new(HashMap::new()),
        }
    }

    fn normalize_ifname(ifname: Option<&str>) -> Option<String> {
        ifname
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    fn record_resolved_ifname(
        &self,
        ifindex: u32,
        owner_uid: u32,
        resp_ifname: &str,
        fallback: Option<String>,
    ) {
        if let Some(name) = Self::normalize_ifname(Some(resp_ifname)).or(fallback) {
            self.resolved_ifnames
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert((ifindex, owner_uid), name);
        }
    }
}

impl TcQdiscBackend for HolderTcBackend {
    fn install_qdisc(
        &self,
        ifindex: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError> {
        self.local.install_qdisc(ifindex, shaping)
    }

    fn remove_qdisc(&self, ifindex: u32) -> Result<(), WorkerError> {
        self.local.remove_qdisc(ifindex)
    }

    fn install_host_egress_uid(
        &self,
        ifindex: u32,
        owner_uid: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<(), WorkerError> {
        let req_ifname = self
            .resolved_ifnames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(ifindex, owner_uid))
            .cloned();
        let resp = self.holder.set_vm_egress_shaping(
            owner_uid,
            shaping.rate_bytes_per_sec,
            shaping.burst_bytes,
            req_ifname.clone(),
        )?;
        self.record_resolved_ifname(ifindex, owner_uid, &resp.ifname, req_ifname);
        Ok(())
    }

    fn remove_host_egress_uid(&self, ifindex: u32, owner_uid: u32) -> Result<(), WorkerError> {
        let ifname = self
            .resolved_ifnames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(ifindex, owner_uid))
            .cloned();
        self.holder.clear_vm_egress_shaping(owner_uid, ifname)?;
        self.resolved_ifnames
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(ifindex, owner_uid));
        Ok(())
    }

    fn supports_host_egress_uid(&self) -> bool {
        self.holder
            .supports_capability(HolderCapability::VmEgressShaping)
    }

    fn install_host_egress_uid_by_name(
        &self,
        ifname: Option<&str>,
        owner_uid: u32,
        shaping: EffectiveEgressShaping,
    ) -> Result<u32, WorkerError> {
        let req_ifname = Self::normalize_ifname(ifname);
        let resp = self.holder.set_vm_egress_shaping(
            owner_uid,
            shaping.rate_bytes_per_sec,
            shaping.burst_bytes,
            req_ifname.clone(),
        )?;
        self.record_resolved_ifname(resp.ifindex, owner_uid, &resp.ifname, req_ifname);
        Ok(resp.ifindex)
    }
}
