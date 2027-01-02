//! `MetalDriver` suspend/resume and hibernate/restore HTTP helpers
//! (#8109 Gate 1).

use std::time::Duration;

use anyhow::{Context as _, anyhow};
use codewire_metal_types::types::{SetRestoreGenerationRequest, VmRecord};

use super::MetalDriver;
use super::MetalTraceExt as _;
use crate::runtime::{DirectVmSleepOutcome, RuntimeProbe};

/// Per-request timeout for `POST /v1/vms/{vm_id}/stop` so an armed hibernate
/// stop on a large-RAM VM completes without tripping the default short
/// control-plane request timeout.
pub(super) const HIBERNATE_STOP_HTTP_TIMEOUT: Duration = Duration::from_secs(390);
/// Per-request timeout for `POST /v1/vms/{vm_id}/start` so a hibernate restore
/// plus post-restore `rebind-ok` completes cleanly.
pub(super) const RESTORE_START_HTTP_TIMEOUT: Duration = Duration::from_secs(120);
/// Per-request timeout for direct `POST /v1/vms/{vm_id}/suspend` and `/resume`
/// (#8109 L4).
pub(super) const DIRECT_SLEEP_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

impl MetalDriver {
    pub(super) async fn direct_sleep_vm_http(
        &self,
        environment_id: &str,
        action: &str,
    ) -> anyhow::Result<DirectVmSleepOutcome> {
        let Some((node_name, record)) = self.resolve_vm_for_env(environment_id).await else {
            return Ok(DirectVmSleepOutcome::NotFound);
        };
        let vm_id = record.vm_id;
        // Defense-in-depth fail-closed rejection for confidential SEV-SNP VMs
        // before even dispatching `/suspend` or `/resume` to `cw-metal-worker`.
        if record.confidential {
            return Ok(DirectVmSleepOutcome::Forbidden {
                reason: format!("VM {action} is forbidden for confidential SEV-SNP VMs"),
            });
        }
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/{action}",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .post(&url)
            .timeout(DIRECT_SLEEP_HTTP_TIMEOUT)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        if status.is_success() {
            let _: VmRecord = resp.json().await.with_context(|| format!("decode {url}"))?;
            self.invalidate_verified_claim(&vm_id);
            return Ok(DirectVmSleepOutcome::Applied);
        }
        let body = resp.text().await.unwrap_or_default();
        let reason = extract_worker_error_reason(&body, status);
        match status {
            reqwest::StatusCode::BAD_REQUEST | reqwest::StatusCode::FORBIDDEN => {
                Ok(DirectVmSleepOutcome::Forbidden { reason })
            }
            reqwest::StatusCode::NOT_FOUND => Ok(DirectVmSleepOutcome::NotFound),
            reqwest::StatusCode::CONFLICT => Ok(DirectVmSleepOutcome::Conflict { reason }),
            _ => Err(anyhow!("POST {url} failed with {status}: {reason}")),
        }
    }

    pub(super) async fn post_vm_action_with_timeout(
        &self,
        vm_id: &str,
        action: &str,
        timeout: Duration,
    ) -> anyhow::Result<VmRecord> {
        let (node_name, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/{action}",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .post(&url)
            .timeout(timeout)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        let rec: VmRecord = resp.json().await.with_context(|| format!("decode {url}"))?;
        self.invalidate_verified_claim(vm_id);
        Ok(rec)
    }

    /// Restart a stopped VM strictly on the node holding its persistent
    /// workspace volume (`CWCONFWS` for confidential VMs), failing closed if
    /// the owning node is unavailable rather than creating a blank disk on
    /// another node. For confidential SEV-SNP VMs, requires a freshly
    /// RVPS-authorized [`ConfidentialLaunchSpec`] staged via
    /// `refresh_bootstrap` and sends it in [`StartVmRequest`] (#8399).
    pub(super) async fn post_vm_start_with_timeout(
        &self,
        vm_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<VmRecord> {
        let (node_name, existing) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found on owning node"))?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/start?async=true",
            ep.base_url.trim_end_matches('/')
        );
        let mut req = self
            .control_client()
            .post(&url)
            .timeout(timeout)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context();
        if existing.confidential {
            let fresh_spec = self
                .prepared_confidential
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(vm_id)
                .ok_or_else(|| {
                    anyhow!(
                        "confidential metal-v2 restart for {vm_id} requires fresh RVPS-authorized init_data via refresh_bootstrap"
                    )
                })?;
            req = req.json(&codewire_metal_types::types::StartVmRequest {
                confidential: Some(fresh_spec),
            });
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        let rec: VmRecord = resp.json().await.with_context(|| format!("decode {url}"))?;
        self.invalidate_verified_claim(vm_id);
        Ok(rec)
    }

    pub(super) async fn set_vm_restore_generation_http(
        &self,
        vm_id: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        let (node_name, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/restore-generation",
            ep.base_url.trim_end_matches('/')
        );
        self.control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&SetRestoreGenerationRequest {
                restore_generation: generation,
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        self.invalidate_verified_claim(vm_id);
        Ok(())
    }

    pub(super) async fn runtime_log_since_http(
        &self,
        vm_id: &str,
        since: Duration,
        limit_bytes: i64,
    ) -> anyhow::Result<Vec<u8>> {
        let since_secs = since.as_secs().max(1);
        let limit = usize::try_from(limit_bytes.max(0)).unwrap_or(8 * 1024 * 1024);

        // Fast path: hit the cached worker endpoint directly so 5ms snapshot
        // pause-log polling does not pay an extra `GET /v1/vms/{vm_id}` round-
        // trip on every single poll. Fall back to `find_vm` on cache miss, 404,
        // or transport error.
        let cached_node = match self.endpoint_for_vm(vm_id) {
            Some(node) => Some(node),
            None => self.lookup_cached_endpoint_for_vm(vm_id).await,
        };
        if let Some(ref node_name) = cached_node
            && let Some(ep) = self.endpoints.get(node_name)
        {
            let url = format!(
                "{}/v1/vms/{vm_id}/runtime-logs?since_secs={since_secs}&limit_bytes={limit}",
                ep.base_url.trim_end_matches('/')
            );
            if let Ok(resp) = self
                .control_client()
                .get(&url)
                .bearer_auth(&self.config.auth_token)
                .with_trace_context()
                .send()
                .await
            {
                if resp.status().is_success() {
                    let bytes = resp.bytes().await.with_context(|| format!("read {url}"))?;
                    return Ok(bytes.to_vec());
                }
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    self.route_cache.invalidate_vm(vm_id);
                }
            }
        }

        let (node_name, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/runtime-logs?since_secs={since_secs}&limit_bytes={limit}",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .get(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .send()
            .await
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("GET {url} status"))?;
        let bytes = resp.bytes().await.with_context(|| format!("read {url}"))?;
        Ok(bytes.to_vec())
    }

    pub(super) async fn workspace_logs_http(
        &self,
        vm_id: &str,
        tail_lines: i64,
    ) -> anyhow::Result<Vec<u8>> {
        codewire_metal_types::types::validate_vm_id(vm_id)
            .map_err(|err| anyhow!("invalid metal VM id: {err}"))?;
        let tail = usize::try_from(tail_lines.max(0))
            .unwrap_or(codewire_metal_types::vm_logs::MAX_VM_LOG_TAIL_LINES)
            .min(codewire_metal_types::vm_logs::MAX_VM_LOG_TAIL_LINES);

        let cached_node = match self.endpoint_for_vm(vm_id) {
            Some(node) => Some(node),
            None => self.lookup_cached_endpoint_for_vm(vm_id).await,
        };
        if let Some(ref node_name) = cached_node
            && let Some(ep) = self.endpoints.get(node_name)
        {
            let url = format!(
                "{}/v1/vms/{vm_id}/logs?tail={tail}",
                ep.base_url.trim_end_matches('/')
            );
            if let Ok(resp) = self
                .control_client()
                .get(&url)
                .bearer_auth(&self.config.auth_token)
                .with_trace_context()
                .send()
                .await
            {
                if resp.status().is_success() {
                    let bytes = resp.bytes().await.with_context(|| format!("read {url}"))?;
                    return Ok(bytes.to_vec());
                }
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    self.route_cache.invalidate_vm(vm_id);
                } else if resp.status().is_client_error() {
                    return Err(anyhow!("GET {url} status {}", resp.status()));
                }
            }
        }

        let (node_name, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/logs?tail={tail}",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .get(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .send()
            .await
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("GET {url} status"))?;
        let bytes = resp.bytes().await.with_context(|| format!("read {url}"))?;
        Ok(bytes.to_vec())
    }

    /// Returns the workspace disk creation timestamp for `probe` from the
    /// owning VM's `VmRecord.created_at`.
    ///
    /// On Metal V2, a VM's workspace root/state disk is provisioned atomically
    /// with the VM rather than via a separate Kubernetes PVC (user-attached
    /// persistent volumes track their own creation timestamps in Postgres).
    /// Returns `Ok(None)` when `probe.pod_name` is empty, the VM is absent, or
    /// the VM's `pod_uid` does not match `probe.pod_uid`.
    pub(super) async fn volume_created_at_http(
        &self,
        probe: &RuntimeProbe,
    ) -> anyhow::Result<Option<k8s_openapi::jiff::Timestamp>> {
        if probe.pod_name.is_empty() {
            return Ok(None);
        }
        let Some((_, rec)) = self.find_vm(&probe.pod_name).await? else {
            return Ok(None);
        };
        if !probe.pod_uid.is_empty() && rec.pod_uid() != probe.pod_uid {
            return Ok(None);
        }
        let nanos = i32::try_from(rec.created_at.nanosecond())
            .map_err(|_| anyhow!("invalid nanosecond component on VM created_at"))?;
        let ts = k8s_openapi::jiff::Timestamp::new(rec.created_at.unix_timestamp(), nanos)
            .map_err(|err| anyhow!("convert VM created_at timestamp: {err}"))?;
        Ok(Some(ts))
    }
}

fn extract_worker_error_reason(body: &str, status: reqwest::StatusCode) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body)
        && let Some(msg) = val
            .get("error")
            .or_else(|| val.get("message"))
            .and_then(|v| v.as_str())
    {
        let trimmed = msg.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        status.to_string()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use codewire_metal_worker::cgroup::InMemoryCgroupManager;
    use codewire_metal_worker::error::WorkerError;
    use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
    use codewire_metal_worker::netns::InMemoryNetnsManager;
    use codewire_metal_worker::server::{ServerState, build_router};
    use codewire_metal_worker::vmm::{
        MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec,
    };

    use super::*;
    use crate::runtime::{
        Placement, RuntimeAccess, RuntimeClaims, RuntimeLifecycle, RuntimeObservations,
    };
    use crate::sandbox::ClaimOpts;
    use crate::sandbox::template::{MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2};

    struct RecordingSleepVmm {
        launched_restore_gens: Mutex<Vec<Option<u64>>>,
        logs: Mutex<Vec<u8>>,
        pause_count: Mutex<usize>,
        resume_count: Mutex<usize>,
    }

    impl RecordingSleepVmm {
        fn new(logs: Vec<u8>) -> Self {
            Self {
                launched_restore_gens: Mutex::new(Vec::new()),
                logs: Mutex::new(logs),
                pause_count: Mutex::new(0),
                resume_count: Mutex::new(0),
            }
        }
    }

    #[async_trait]
    impl VmmBackend for RecordingSleepVmm {
        async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            self.launched_restore_gens
                .lock()
                .unwrap()
                .push(spec.restore_generation);
            Ok(VmmHandle {
                pid: 4242,
                api_socket: spec.vm_state_dir.join("ch.sock"),
            })
        }

        async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            *self.pause_count.lock().unwrap() += 1;
            Ok(())
        }

        async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            *self.resume_count.lock().unwrap() += 1;
            Ok(())
        }

        async fn snapshot(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_dir: &std::path::Path,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _receiver_url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: true,
            })
        }

        async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }

        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }

        fn runtime_logs_since(
            &self,
            _vm_id: &str,
            _since: Duration,
            _limit_bytes: usize,
        ) -> Vec<u8> {
            self.logs.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn metal_driver_propagates_restore_generation_and_reads_pause_and_hibernate_logs() {
        let tmp = tempfile::tempdir().unwrap();
        let sample_log = format!(
            "2026-12-22T10:00:00Z standard runtime: vm-pause-record {{\"event\":\"paused\",\"generation\":1,\"sequence\":1,\"at_unix_ms\":1797933600000}}\n\
             2026-12-22T10:01:00Z standard runtime: vm-hibernate-record {{\"event\":\"hibernated\",\"restore_generation\":7,\"vmm_sha256\":\"{}\",\"runtime_image_digest\":\"sha256:{}\",\"image_disk_id\":\"{}\",\"build_id\":\"{}\",\"memory_bytes\":1073741824,\"at_unix_ms\":1797933660000}}\n",
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(32),
        );
        let vmm = Arc::new(RecordingSleepVmm::new(sample_log.into_bytes()));
        let manager = Arc::new(
            MetalVmManager::new(
                WorkerConfig {
                    node_name: "metal-sleep-test".into(),
                    state_root: tmp.path().join("state"),
                    kernel_path: tmp.path().join("vmlinux"),
                    snapshot_root: tmp.path().join("snaps"),
                    total_vcpus: 8,
                    total_memory_mib: 16_384,
                    max_vms: 8,
                    uid_base: 200_000,
                },
                Arc::new(InMemoryCgroupManager::default()),
                Arc::new(InMemoryNetnsManager::default()),
                vmm.clone(),
            )
            .unwrap(),
        );
        let router = build_router(ServerState {
            manager,
            auth_token: Arc::new("test-token".into()),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let driver = MetalDriver::new(super::super::MetalDriverConfig {
            endpoints: vec![super::super::MetalWorkerEndpoint {
                node_name: "metal-sleep-test".into(),
                base_url: format!("http://{addr}"),
            }],
            discovery: None,
            auth_token: "test-token".into(),
            org_gate: MetalV2OrgGate::parse("org-metal").unwrap(),
            default_golden_snapshot_id: None,
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        })
        .unwrap();

        let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
        let claim = driver
            .claim(
                &placement,
                &ClaimOpts {
                    environment_id: "env-sleep-1".into(),
                    org_id: "org-metal".into(),
                    operation_generation: 1,
                    template_ref: String::new(),
                    warm_pool_ref: String::new(),
                    env_overrides: BTreeMap::new(),
                    additional_pod_labels: BTreeMap::new(),
                    cpu_millicores: 1_000,
                    memory_mib: 512,
                    disk_gib: 10,
                    dedicated_cpu: false,
                    nested_kvm: false,
                    image_ref: None,
                    claim_name_override: None,
                    inline_binding: None,
                    volumes: Vec::new(),
                    required_node: None,
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // 1. Runtime logs parse cleanly through both pause_records and hibernate_records.
        let raw_logs = driver
            .runtime_log_since(
                &placement,
                &claim.name,
                Duration::from_secs(120),
                8 * 1024 * 1024,
            )
            .await
            .unwrap();
        let parsed_pause = crate::pause_records::read(&raw_logs);
        assert_eq!(parsed_pause.refused, 0);
        assert_eq!(parsed_pause.logged.len(), 1);
        let parsed_hib = crate::hibernate_records::read(&raw_logs);
        assert_eq!(parsed_hib.refused, 0);
        let (_, hib) = parsed_hib.last_hibernated().expect("hibernated record");
        assert_eq!(hib.restore_generation, 7);

        // 2. stop -> set_vm_restore_generation(Some(7)) -> start passes generation 7 to VMM.
        driver.scale_down(&claim).await.unwrap();
        driver
            .set_vm_restore_generation(&placement, "env-sleep-1", Some(7))
            .await
            .unwrap();
        let scaled_down = driver
            .wait_scaled_down(&claim, &claim.name, &[], Duration::from_secs(5))
            .await
            .unwrap();
        driver
            .scale_up(&claim, &scaled_down, "unused")
            .await
            .unwrap();

        // 3. Clearing restore generation clears it for the next cold start.
        driver
            .set_vm_restore_generation(&placement, "env-sleep-1", None)
            .await
            .unwrap();
        driver.scale_down(&claim).await.unwrap();
        driver
            .scale_up(&claim, &scaled_down, "unused")
            .await
            .unwrap();

        let gens = vmm.launched_restore_gens.lock().unwrap().clone();
        assert_eq!(gens, vec![None, Some(7), None]);

        server.abort();
    }

    #[tokio::test]
    async fn metal_driver_direct_suspend_and_resume_hits_worker_endpoints_and_emits_pause_records()
    {
        let tmp = tempfile::tempdir().unwrap();
        let vmm = Arc::new(RecordingSleepVmm::new(Vec::new()));
        let manager = Arc::new(
            MetalVmManager::new(
                WorkerConfig {
                    node_name: "metal-direct-l4-test".into(),
                    state_root: tmp.path().join("state"),
                    kernel_path: tmp.path().join("vmlinux"),
                    snapshot_root: tmp.path().join("snaps"),
                    total_vcpus: 8,
                    total_memory_mib: 16_384,
                    max_vms: 8,
                    uid_base: 205_000,
                },
                Arc::new(InMemoryCgroupManager::default()),
                Arc::new(InMemoryNetnsManager::default()),
                vmm.clone(),
            )
            .unwrap(),
        );
        let router = build_router(ServerState {
            manager,
            auth_token: Arc::new("test-token".into()),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let driver = MetalDriver::new(super::super::MetalDriverConfig {
            endpoints: vec![super::super::MetalWorkerEndpoint {
                node_name: "metal-direct-l4-test".into(),
                base_url: format!("http://{addr}"),
            }],
            discovery: None,
            auth_token: "test-token".into(),
            org_gate: MetalV2OrgGate::parse("org-metal").unwrap(),
            default_golden_snapshot_id: None,
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        })
        .unwrap();

        let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
        let claim = driver
            .claim(
                &placement,
                &ClaimOpts {
                    environment_id: "env-direct-l4".into(),
                    org_id: "org-metal".into(),
                    operation_generation: 1,
                    template_ref: String::new(),
                    warm_pool_ref: String::new(),
                    env_overrides: BTreeMap::new(),
                    additional_pod_labels: BTreeMap::new(),
                    cpu_millicores: 1_000,
                    memory_mib: 512,
                    disk_gib: 10,
                    dedicated_cpu: false,
                    nested_kvm: false,
                    image_ref: None,
                    claim_name_override: None,
                    inline_binding: None,
                    volumes: Vec::new(),
                    required_node: None,
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // Direct suspend hits POST /v1/vms/{vm_id}/suspend and records pause state.
        assert_eq!(
            driver
                .direct_suspend_vm(&placement, "env-direct-l4")
                .await
                .unwrap(),
            DirectVmSleepOutcome::Applied
        );
        assert_eq!(*vmm.pause_count.lock().unwrap(), 1);
        let paused_logs = driver
            .runtime_log_since(
                &placement,
                &claim.name,
                Duration::from_secs(90),
                8 * 1024 * 1024,
            )
            .await
            .unwrap();
        let parsed = crate::pause_records::read(&paused_logs);
        assert_eq!(parsed.refused, 0);
        assert!(matches!(
            parsed.records().last(),
            Some(crate::pause_records::Record::State(s))
                if s.state == crate::pause_records::VmState::Paused
        ));

        // Direct resume hits POST /v1/vms/{vm_id}/resume and records running state.
        assert_eq!(
            driver
                .direct_resume_vm(&placement, "env-direct-l4")
                .await
                .unwrap(),
            DirectVmSleepOutcome::Applied
        );
        assert_eq!(*vmm.resume_count.lock().unwrap(), 1);
        let resumed_logs = driver
            .runtime_log_since(
                &placement,
                &claim.name,
                Duration::from_secs(90),
                8 * 1024 * 1024,
            )
            .await
            .unwrap();
        let parsed = crate::pause_records::read(&resumed_logs);
        assert_eq!(parsed.refused, 0);
        assert!(matches!(
            parsed.records().last(),
            Some(crate::pause_records::Record::State(s))
                if s.state == crate::pause_records::VmState::Running
        ));

        // Unknown VM returns NotFound cleanly.
        assert_eq!(
            driver
                .direct_suspend_vm(&placement, "env-missing")
                .await
                .unwrap(),
            DirectVmSleepOutcome::NotFound
        );

        // Stopped VM returns Conflict on direct suspend/resume.
        driver.scale_down(&claim).await.unwrap();
        let _ = driver
            .wait_scaled_down(&claim, &claim.name, &[], Duration::from_secs(5))
            .await
            .unwrap();
        assert!(matches!(
            driver
                .direct_suspend_vm(&placement, "env-direct-l4")
                .await
                .unwrap(),
            DirectVmSleepOutcome::Conflict { .. }
        ));
        assert!(matches!(
            driver
                .direct_resume_vm(&placement, "env-direct-l4")
                .await
                .unwrap(),
            DirectVmSleepOutcome::Conflict { .. }
        ));

        server.abort();
    }

    #[tokio::test]
    async fn metal_driver_direct_sleep_fails_closed_for_confidential_vm() {
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use codewire_metal_worker::types::VmPhase;

        let post_hits = Arc::new(Mutex::new(0usize));
        let post_hits_suspend = Arc::clone(&post_hits);
        let post_hits_resume = Arc::clone(&post_hits);

        let confidential_record = VmRecord {
            vm_id: "sandbox-env-conf-l4".into(),
            environment_id: "env-conf-l4".into(),
            organization_id: "org-metal".into(),
            claim_uid: "claim-conf-l4".into(),
            incarnation_uid: None,
            operation_generation: 1,
            node_name: "metal-conf-node".into(),
            phase: VmPhase::Running,
            resources: codewire_metal_worker::types::VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            burst_vcpus: None,
            uid: 200_001,
            gid: 200_001,
            cgroup_path: "/sys/fs/cgroup/sandbox-env-conf-l4".into(),
            netns_name: "ns-conf-l4".into(),
            guest_ip: "10.99.0.2".into(),
            virtual_ip: std::net::Ipv4Addr::new(10, 99, 0, 2),
            worker_ip: None,
            tenant_vni: 100,
            migration_epoch: 1,
            daemon_addr: "10.99.0.2:7777".into(),
            ssh_addr: "10.99.0.2:2222".into(),
            shared_memory_disabled: true,
            pagemap_verified: true,
            image_digest: None,
            image_ref: None,
            created_at: time::OffsetDateTime::now_utc(),
            stopped_at: None,
            inline_bound: false,
            inline_interception: None,
            host_public_key_openssh: None,
            defaults_generation: None,
            daemon_ready: false,
            restore_generation: None,
            confidential: true,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            desired_resources: None,
            transport_zone: None,
            direct_udp_endpoint: None,
        };
        let rec_get = confidential_record.clone();
        let app = Router::new()
            .route(
                "/v1/vms/{vm_id}",
                get(move || {
                    let rec = rec_get.clone();
                    async move { Json(rec) }
                }),
            )
            .route(
                "/v1/vms/{vm_id}/suspend",
                post(move || {
                    *post_hits_suspend.lock().unwrap() += 1;
                    async move {
                        (
                            axum::http::StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": "confidential suspend forbidden"})),
                        )
                    }
                }),
            )
            .route(
                "/v1/vms/{vm_id}/resume",
                post(move || {
                    *post_hits_resume.lock().unwrap() += 1;
                    async move {
                        (
                            axum::http::StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": "confidential resume forbidden"})),
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let driver = MetalDriver::new(super::super::MetalDriverConfig {
            endpoints: vec![super::super::MetalWorkerEndpoint {
                node_name: "metal-conf-node".into(),
                base_url: format!("http://{addr}"),
            }],
            discovery: None,
            auth_token: "test-token".into(),
            org_gate: MetalV2OrgGate::parse("org-metal").unwrap(),
            default_golden_snapshot_id: None,
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        })
        .unwrap();

        let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
        assert!(matches!(
            driver
                .direct_suspend_vm(&placement, "env-conf-l4")
                .await
                .unwrap(),
            DirectVmSleepOutcome::Forbidden { ref reason } if reason.contains("confidential")
        ));
        assert!(matches!(
            driver
                .direct_resume_vm(&placement, "env-conf-l4")
                .await
                .unwrap(),
            DirectVmSleepOutcome::Forbidden { ref reason } if reason.contains("confidential")
        ));
        // Fail-closed at MetalDriver before even posting to /suspend or /resume.
        assert_eq!(*post_hits.lock().unwrap(), 0);

        server.abort();
    }

    #[tokio::test]
    async fn runtime_log_since_http_uses_cached_endpoint_without_redundant_find_vm() {
        use axum::routing::get;
        use axum::{Json, Router};

        let get_vm_hits = Arc::new(Mutex::new(0usize));
        let get_log_hits = Arc::new(Mutex::new(0usize));
        let vm_hits_h = Arc::clone(&get_vm_hits);
        let log_hits_h = Arc::clone(&get_log_hits);

        let vm_record = VmRecord {
            vm_id: "sandbox-env-log-fast".into(),
            environment_id: "env-log-fast".into(),
            organization_id: "org-metal".into(),
            claim_uid: "claim-log-fast".into(),
            incarnation_uid: None,
            operation_generation: 1,
            node_name: "metal-log-node".into(),
            phase: codewire_metal_worker::types::VmPhase::Running,
            resources: codewire_metal_worker::types::VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            burst_vcpus: None,
            uid: 200_001,
            gid: 200_001,
            cgroup_path: "/sys/fs/cgroup/sandbox-env-log-fast".into(),
            netns_name: "ns-log-fast".into(),
            guest_ip: "10.99.0.3".into(),
            virtual_ip: std::net::Ipv4Addr::new(10, 99, 0, 3),
            worker_ip: None,
            tenant_vni: 100,
            migration_epoch: 1,
            daemon_addr: "10.99.0.3:7777".into(),
            ssh_addr: "10.99.0.3:2222".into(),
            shared_memory_disabled: true,
            pagemap_verified: true,
            image_digest: None,
            image_ref: None,
            created_at: time::OffsetDateTime::now_utc(),
            stopped_at: None,
            inline_bound: false,
            inline_interception: None,
            host_public_key_openssh: None,
            defaults_generation: None,
            daemon_ready: true,
            restore_generation: None,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            desired_resources: None,
            transport_zone: None,
            direct_udp_endpoint: None,
        };
        let app = Router::new()
            .route(
                "/v1/vms/{vm_id}",
                get(move || {
                    *vm_hits_h.lock().unwrap() += 1;
                    let rec = vm_record.clone();
                    async move { Json(rec) }
                }),
            )
            .route(
                "/v1/vms/{vm_id}/runtime-logs",
                get(move || {
                    *log_hits_h.lock().unwrap() += 1;
                    async move { "2026-12-28T00:00:00Z standard runtime: vm-pause-record {\"event\":\"paused\",\"generation\":1,\"sequence\":1,\"at_unix_ms\":1}\n" }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let driver = MetalDriver::new(super::super::MetalDriverConfig {
            endpoints: vec![super::super::MetalWorkerEndpoint {
                node_name: "metal-log-node".into(),
                base_url: format!("http://{addr}"),
            }],
            discovery: None,
            auth_token: "test-token".into(),
            org_gate: MetalV2OrgGate::parse("org-metal").unwrap(),
            default_golden_snapshot_id: None,
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        })
        .unwrap();

        // First call populates endpoint cache via `find_vm` (1 GET /v1/vms/{vm_id}).
        let first = driver
            .runtime_log_since_http("sandbox-env-log-fast", Duration::from_secs(60), 8192)
            .await
            .unwrap();
        assert!(!first.is_empty());
        assert_eq!(*get_vm_hits.lock().unwrap(), 1);
        assert_eq!(*get_log_hits.lock().unwrap(), 1);

        // Subsequent polls hit `/runtime-logs` directly with ZERO extra `GET /v1/vms/{vm_id}`.
        for _ in 0..5 {
            let bytes = driver
                .runtime_log_since_http("sandbox-env-log-fast", Duration::from_secs(60), 8192)
                .await
                .unwrap();
            assert!(!bytes.is_empty());
        }
        assert_eq!(*get_vm_hits.lock().unwrap(), 1);
        assert_eq!(*get_log_hits.lock().unwrap(), 6);

        server.abort();
    }

    #[tokio::test]
    async fn workspace_logs_fetches_tail_uses_cache_and_fails_closed_on_missing_or_invalid_vm() {
        use axum::extract::{Path, Query};
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::get;
        use axum::{Json, Router};

        #[derive(serde::Deserialize)]
        struct TailQ {
            tail: usize,
        }

        let get_vm_hits = Arc::new(Mutex::new(0usize));
        let last_tail = Arc::new(Mutex::new(None::<usize>));
        let vm_hits_h = Arc::clone(&get_vm_hits);
        let tail_h = Arc::clone(&last_tail);

        let vm_record = VmRecord {
            vm_id: "sandbox-env-ws-logs".into(),
            environment_id: "env-ws-logs".into(),
            organization_id: "org-metal".into(),
            claim_uid: "claim-ws-logs".into(),
            incarnation_uid: Some("inc-ws-logs".into()),
            operation_generation: 1,
            node_name: "metal-log-node".into(),
            phase: codewire_metal_worker::types::VmPhase::Running,
            resources: codewire_metal_worker::types::VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            burst_vcpus: None,
            uid: 200_002,
            gid: 200_002,
            cgroup_path: "/sys/fs/cgroup/sandbox-env-ws-logs".into(),
            netns_name: "ns-ws-logs".into(),
            guest_ip: "10.99.0.4".into(),
            virtual_ip: std::net::Ipv4Addr::new(10, 99, 0, 4),
            worker_ip: None,
            tenant_vni: 100,
            migration_epoch: 1,
            daemon_addr: "10.99.0.4:7777".into(),
            ssh_addr: "10.99.0.4:2222".into(),
            shared_memory_disabled: true,
            pagemap_verified: true,
            image_digest: None,
            image_ref: None,
            created_at: time::OffsetDateTime::from_unix_timestamp(1_735_000_123).unwrap(),
            stopped_at: None,
            inline_bound: false,
            inline_interception: None,
            host_public_key_openssh: None,
            defaults_generation: None,
            daemon_ready: true,
            restore_generation: None,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            desired_resources: None,
            transport_zone: None,
            direct_udp_endpoint: None,
        };
        let app = Router::new()
            .route(
                "/v1/vms/{vm_id}",
                get(move |Path(id): Path<String>| {
                    *vm_hits_h.lock().unwrap() += 1;
                    let rec = vm_record.clone();
                    async move {
                        if id == rec.vm_id {
                            Ok(Json(rec))
                        } else {
                            Err(StatusCode::NOT_FOUND)
                        }
                    }
                }),
            )
            .route(
                "/v1/vms/{vm_id}/logs",
                get(
                    move |headers: HeaderMap, Path(id): Path<String>, Query(q): Query<TailQ>| {
                        let tail_h = Arc::clone(&tail_h);
                        async move {
                            let auth = headers
                                .get(axum::http::header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok());
                            if auth != Some("Bearer test-token") {
                                return Err(StatusCode::UNAUTHORIZED);
                            }
                            if id != "sandbox-env-ws-logs" {
                                return Err(StatusCode::NOT_FOUND);
                            }
                            *tail_h.lock().unwrap() = Some(q.tail);
                            Ok("2026-12-29T00:00:00Z guest-daemon: ready\n")
                        }
                    },
                ),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let driver = MetalDriver::new(super::super::MetalDriverConfig {
            endpoints: vec![super::super::MetalWorkerEndpoint {
                node_name: "metal-log-node".into(),
                base_url: format!("http://{addr}"),
            }],
            discovery: None,
            auth_token: "test-token".into(),
            org_gate: MetalV2OrgGate::parse("org-metal").unwrap(),
            default_golden_snapshot_id: None,
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        })
        .unwrap();

        let placement = crate::runtime::Placement::new("dev-sandboxes");

        // 1. Valid VM returns non-empty logs and forwards tail param.
        let logs = crate::runtime::RuntimeAccess::workspace_logs(
            &driver,
            &placement,
            "sandbox-env-ws-logs",
            250,
        )
        .await
        .expect("workspace_logs");
        assert_eq!(
            std::str::from_utf8(&logs).unwrap(),
            "2026-12-29T00:00:00Z guest-daemon: ready\n"
        );
        assert_eq!(*last_tail.lock().unwrap(), Some(250));
        assert_eq!(*get_vm_hits.lock().unwrap(), 1);

        // 2. Second call reuses cached endpoint without extra GET /v1/vms/{id}.
        let logs2 = crate::runtime::RuntimeAccess::workspace_logs(
            &driver,
            &placement,
            "sandbox-env-ws-logs",
            50,
        )
        .await
        .expect("cached workspace_logs");
        assert!(!logs2.is_empty());
        assert_eq!(*last_tail.lock().unwrap(), Some(50));
        assert_eq!(*get_vm_hits.lock().unwrap(), 1);

        // 3. Missing VM fails closed.
        let missing_err = crate::runtime::RuntimeAccess::workspace_logs(
            &driver,
            &placement,
            "sandbox-does-not-exist",
            100,
        )
        .await
        .expect_err("missing VM must fail");
        assert!(missing_err.to_string().contains("not found"));

        // 4. Invalid VM ID fails closed without making a request.
        let invalid_err =
            crate::runtime::RuntimeAccess::workspace_logs(&driver, &placement, "../evil", 100)
                .await
                .expect_err("invalid VM ID must fail");
        assert!(invalid_err.to_string().contains("invalid metal VM id"));

        // 5. volume_created_at returns VM created_at for matching incarnation
        //    and None for empty pod_name, unknown VM, or mismatched pod_uid.
        let empty_probe = RuntimeProbe::default();
        assert_eq!(
            crate::runtime::RuntimeObservations::volume_created_at(
                &driver,
                &placement,
                &empty_probe
            )
            .await
            .unwrap(),
            None
        );

        let mismatch_probe = RuntimeProbe {
            pod_name: "sandbox-env-ws-logs".into(),
            pod_uid: "wrong-uid".into(),
            ..Default::default()
        };
        assert_eq!(
            crate::runtime::RuntimeObservations::volume_created_at(
                &driver,
                &placement,
                &mismatch_probe
            )
            .await
            .unwrap(),
            None
        );

        let matching_probe = RuntimeProbe {
            pod_name: "sandbox-env-ws-logs".into(),
            pod_uid: "inc-ws-logs".into(),
            ..Default::default()
        };
        let created_at = crate::runtime::RuntimeObservations::volume_created_at(
            &driver,
            &placement,
            &matching_probe,
        )
        .await
        .unwrap()
        .expect("matching incarnation must return created_at");
        assert_eq!(created_at.as_second(), 1_735_000_123);

        server.abort();
    }
}
