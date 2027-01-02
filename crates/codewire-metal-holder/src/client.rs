//! Synchronous client for the `holder.sock` 6-RPC protocol.

#[cfg(target_os = "linux")]
pub mod linux {
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    use crate::error::HolderError;
    use crate::protocol::{
        AdoptInventoryResponse, BindVsockApiRequest, BindVsockApiResponse,
        ClearVmEgressShapingRequest, ClearVmEgressShapingResponse, DEFAULT_TEARDOWN_GRACE_MS,
        HealthResponse, HolderRequest, HolderResponse, HotUpgradeRequest, HotUpgradeResponse,
        MAX_TEARDOWN_GRACE_MS, MemoryTelemetryResponse, NegotiatedHolderProtocol,
        ReattachFdsRequest, ReattachFdsResponse, SetVmEgressShapingRequest,
        SetVmEgressShapingResponse, SignalVmRequest, SignalVmResponse, SpawnVmRequest,
        SpawnVmResponse, TeardownVmRequest, TeardownVmResponse, UpdateCgroupRequest,
        UpdateCgroupResponse, UpgradeVmmRequest, UpgradeVmmResponse, VmSignal, VmStatusRequest,
        VmStatusResponse,
    };
    use crate::wire::linux as wire_linux;

    const DEFAULT_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

    /// Synchronous Unix domain socket client for `cw-metal-holder`.
    pub struct HolderClient {
        stream: UnixStream,
    }

    impl HolderClient {
        /// Connect to `holder.sock`.
        pub fn connect(socket_path: &Path) -> Result<Self, HolderError> {
            let stream = UnixStream::connect(socket_path)?;
            stream.set_read_timeout(Some(DEFAULT_CLIENT_TIMEOUT))?;
            stream.set_write_timeout(Some(DEFAULT_CLIENT_TIMEOUT))?;
            Ok(Self { stream })
        }

        /// RPC 1: `Ping` / health check.
        pub fn ping(&mut self) -> Result<HealthResponse, HolderError> {
            match self.call(&HolderRequest::Ping)?.0 {
                HolderResponse::Pong(resp) => Ok(resp),
                other => Err(unexpected_response("Pong", other)),
            }
        }

        /// Probe `Ping` and negotiate protocol version + capability set.
        pub fn negotiate(
            &mut self,
        ) -> Result<(HealthResponse, NegotiatedHolderProtocol), HolderError> {
            let health = self.ping()?;
            let negotiated = NegotiatedHolderProtocol::negotiate(&health)?;
            Ok((health, negotiated))
        }

        /// Send a raw JSON request frame over `holder.sock` and decode the reply.
        pub fn call_raw_json(
            &mut self,
            bytes: &[u8],
        ) -> Result<(HolderResponse, Vec<OwnedFd>), HolderError> {
            wire_linux::send_frame_with_fds(self.stream.as_fd(), bytes, &[])?;
            let Some((resp_bytes, fds)) = wire_linux::recv_frame_with_fds(self.stream.as_fd())?
            else {
                return Err(HolderError::Protocol(
                    "holder closed connection without reply".to_owned(),
                ));
            };
            let response: HolderResponse = serde_json::from_slice(&resp_bytes)
                .map_err(|err| HolderError::Protocol(format!("invalid holder reply: {err}")))?;
            if let HolderResponse::Error { code, message } = response {
                return Err(HolderError::Remote { code, message });
            }
            Ok((response, fds))
        }

        /// RPC 2: `SpawnVm`.
        pub fn spawn_vm(&mut self, req: SpawnVmRequest) -> Result<SpawnVmResponse, HolderError> {
            match self.call(&HolderRequest::SpawnVm(Box::new(req)))?.0 {
                HolderResponse::SpawnVm(resp) => Ok(resp),
                other => Err(unexpected_response("SpawnVm", other)),
            }
        }

        /// RPC 3: `AdoptInventory`.
        pub fn adopt_inventory(&mut self) -> Result<AdoptInventoryResponse, HolderError> {
            match self.call(&HolderRequest::AdoptInventory)?.0 {
                HolderResponse::AdoptInventory(resp) => Ok(resp),
                other => Err(unexpected_response("AdoptInventory", other)),
            }
        }

        /// RPC 4: `ReattachFds` — returns descriptor metadata and matching
        /// `SCM_RIGHTS` file descriptors in 1:1 order.
        pub fn reattach_fds(
            &mut self,
            vm_id: impl Into<String>,
        ) -> Result<(ReattachFdsResponse, Vec<OwnedFd>), HolderError> {
            let (resp, fds) = self.call(&HolderRequest::ReattachFds(ReattachFdsRequest {
                vm_id: vm_id.into(),
            }))?;
            match resp {
                HolderResponse::ReattachFds(meta) => {
                    if meta.fds.len() != fds.len() {
                        return Err(HolderError::Protocol(format!(
                            "ReattachFds metadata declared {} fds but SCM_RIGHTS delivered {}",
                            meta.fds.len(),
                            fds.len()
                        )));
                    }
                    Ok((meta, fds))
                }
                other => Err(unexpected_response("ReattachFds", other)),
            }
        }

        /// RPC 5: `SignalVm`.
        pub fn signal_vm(
            &mut self,
            vm_id: impl Into<String>,
            signal: VmSignal,
        ) -> Result<SignalVmResponse, HolderError> {
            match self
                .call(&HolderRequest::SignalVm(SignalVmRequest {
                    vm_id: vm_id.into(),
                    signal,
                }))?
                .0
            {
                HolderResponse::SignalVm(resp) => Ok(resp),
                other => Err(unexpected_response("SignalVm", other)),
            }
        }

        /// RPC 6: `TeardownVm`.
        pub fn teardown_vm(
            &mut self,
            vm_id: impl Into<String>,
            grace_timeout_ms: Option<u64>,
        ) -> Result<TeardownVmResponse, HolderError> {
            let clamped_grace_ms = grace_timeout_ms
                .unwrap_or(DEFAULT_TEARDOWN_GRACE_MS)
                .min(MAX_TEARDOWN_GRACE_MS);
            let read_timeout =
                Duration::from_millis(clamped_grace_ms).saturating_add(DEFAULT_CLIENT_TIMEOUT);
            self.stream.set_read_timeout(Some(read_timeout))?;
            let result = self.call(&HolderRequest::TeardownVm(TeardownVmRequest {
                vm_id: vm_id.into(),
                grace_timeout_ms,
            }));
            // Restore the default RPC timeout before returning.
            let _ = self.stream.set_read_timeout(Some(DEFAULT_CLIENT_TIMEOUT));
            match result?.0 {
                HolderResponse::TeardownVm(resp) => Ok(resp),
                other => Err(unexpected_response("TeardownVm", other)),
            }
        }

        /// RPC 7: `GetMemoryTelemetry` — aggregate holder cgroup memory/PSI
        /// and per-VM cgroup memory stats.
        pub fn get_memory_telemetry(&mut self) -> Result<MemoryTelemetryResponse, HolderError> {
            match self.call(&HolderRequest::GetMemoryTelemetry)?.0 {
                HolderResponse::MemoryTelemetry(resp) => Ok(resp),
                other => Err(unexpected_response("MemoryTelemetry", other)),
            }
        }

        /// RPC 8: `VmStatus` — query liveness, UID, and Cloud Hypervisor child
        /// identity for a single VM in the holder's PID namespace.
        pub fn vm_status(
            &mut self,
            vm_id: impl Into<String>,
        ) -> Result<VmStatusResponse, HolderError> {
            match self
                .call(&HolderRequest::VmStatus(VmStatusRequest {
                    vm_id: vm_id.into(),
                }))?
                .0
            {
                HolderResponse::VmStatus(resp) => Ok(resp),
                other => Err(unexpected_response("VmStatus", other)),
            }
        }

        /// RPC 9: `BindVsockApi` — bind and retain `<vsock_socket>_7785` on an
        /// already-spawned VM so the listener survives worker restarts.
        pub fn bind_vsock_api(
            &mut self,
            req: BindVsockApiRequest,
        ) -> Result<BindVsockApiResponse, HolderError> {
            match self.call(&HolderRequest::BindVsockApi(req))?.0 {
                HolderResponse::BindVsockApi(resp) => Ok(resp),
                other => Err(unexpected_response("BindVsockApi", other)),
            }
        }

        /// RPC 10: `UpdateCgroup` — update bounded cgroup v2 limits on an
        /// already-spawned holder-owned VM.
        pub fn update_cgroup(
            &mut self,
            req: UpdateCgroupRequest,
        ) -> Result<UpdateCgroupResponse, HolderError> {
            match self.call(&HolderRequest::UpdateCgroup(req))?.0 {
                HolderResponse::UpdateCgroup(resp) => Ok(resp),
                other => Err(unexpected_response("UpdateCgroup", other)),
            }
        }

        /// RPC 11: `SetVmEgressShaping` — install or update per-VM UID-scoped
        /// `cls_bpf` + `act_police` egress policing in the holder Pod's netns.
        pub fn set_vm_egress_shaping(
            &mut self,
            req: SetVmEgressShapingRequest,
        ) -> Result<SetVmEgressShapingResponse, HolderError> {
            match self.call(&HolderRequest::SetVmEgressShaping(req))?.0 {
                HolderResponse::SetVmEgressShaping(resp) => Ok(resp),
                other => Err(unexpected_response("SetVmEgressShaping", other)),
            }
        }

        /// RPC 12: `ClearVmEgressShaping` — remove a single VM's UID-scoped
        /// `cls_bpf` + `act_police` egress filter from the holder Pod's netns.
        pub fn clear_vm_egress_shaping(
            &mut self,
            req: ClearVmEgressShapingRequest,
        ) -> Result<ClearVmEgressShapingResponse, HolderError> {
            match self.call(&HolderRequest::ClearVmEgressShaping(req))?.0 {
                HolderResponse::ClearVmEgressShaping(resp) => Ok(resp),
                other => Err(unexpected_response("ClearVmEgressShaping", other)),
            }
        }

        /// RPC 13: `HotUpgrade` — verify and hot-swap PID 2 `cw-metal-holder`
        /// via `cw-holder-init` without killing any VMM children.
        pub fn hot_upgrade(
            &mut self,
            req: HotUpgradeRequest,
        ) -> Result<HotUpgradeResponse, HolderError> {
            match self.call(&HolderRequest::HotUpgrade(req))?.0 {
                HolderResponse::HotUpgrade(resp) => Ok(resp),
                other => Err(unexpected_response("HotUpgrade", other)),
            }
        }

        /// RPC 14: `UpgradeVmm` — coordinate a bounded same-node in-place VMM
        /// upgrade lease (`begin` / `commit` / `rollback`) with concurrency
        /// limit and automatic cgroup headroom rollback on timeout/error.
        pub fn upgrade_vmm(
            &mut self,
            req: UpgradeVmmRequest,
        ) -> Result<UpgradeVmmResponse, HolderError> {
            match self.call(&HolderRequest::UpgradeVmm(req))?.0 {
                HolderResponse::UpgradeVmm(resp) => Ok(resp),
                other => Err(unexpected_response("UpgradeVmm", other)),
            }
        }

        fn call(
            &mut self,
            request: &HolderRequest,
        ) -> Result<(HolderResponse, Vec<OwnedFd>), HolderError> {
            let bytes = serde_json::to_vec(request)
                .map_err(|err| HolderError::Protocol(err.to_string()))?;
            wire_linux::send_frame_with_fds(self.stream.as_fd(), &bytes, &[])?;
            let Some((resp_bytes, fds)) = wire_linux::recv_frame_with_fds(self.stream.as_fd())?
            else {
                return Err(HolderError::Protocol(
                    "holder closed connection without reply".to_owned(),
                ));
            };
            let response: HolderResponse = serde_json::from_slice(&resp_bytes)
                .map_err(|err| HolderError::Protocol(format!("invalid holder reply: {err}")))?;
            if let HolderResponse::Error { code, message } = response {
                return Err(HolderError::Remote { code, message });
            }
            Ok((response, fds))
        }
    }

    fn unexpected_response(expected: &str, got: HolderResponse) -> HolderError {
        HolderError::Protocol(format!("expected {expected} response, got {got:?}"))
    }
}
