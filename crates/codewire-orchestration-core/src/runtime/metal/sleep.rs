//! `MetalDriver` suspend/resume and hibernate/restore HTTP helpers
//! (#8109 Gate 1).

use std::time::Duration;

use anyhow::{Context as _, anyhow};
use codewire_metal_worker::types::{SetRestoreGenerationRequest, VmRecord};

use super::MetalDriver;

/// Per-request timeout for `POST /v1/vms/{vm_id}/stop` so an armed hibernate
/// stop on a large-RAM VM completes without tripping the default short
/// control-plane request timeout.
pub(super) const HIBERNATE_STOP_HTTP_TIMEOUT: Duration = Duration::from_secs(390);
/// Per-request timeout for `POST /v1/vms/{vm_id}/start` so a hibernate restore
/// plus post-restore `rebind-ok` completes cleanly.
pub(super) const RESTORE_START_HTTP_TIMEOUT: Duration = Duration::from_secs(120);

impl MetalDriver {
    pub(super) async fn post_vm_action_with_timeout(
        &self,
        vm_id: &str,
        action: &str,
        timeout: Duration,
    ) -> anyhow::Result<VmRecord> {
        let (idx, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = &self.config.endpoints[idx];
        let url = format!(
            "{}/v1/vms/{vm_id}/{action}",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .client
            .post(&url)
            .timeout(timeout)
            .bearer_auth(&self.config.auth_token)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        resp.json().await.with_context(|| format!("decode {url}"))
    }

    pub(super) async fn set_vm_restore_generation_http(
        &self,
        vm_id: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        let (idx, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = &self.config.endpoints[idx];
        let url = format!(
            "{}/v1/vms/{vm_id}/restore-generation",
            ep.base_url.trim_end_matches('/')
        );
        self.client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .json(&SetRestoreGenerationRequest {
                restore_generation: generation,
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        Ok(())
    }

    pub(super) async fn runtime_log_since_http(
        &self,
        vm_id: &str,
        since: Duration,
        limit_bytes: i64,
    ) -> anyhow::Result<Vec<u8>> {
        let (idx, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = &self.config.endpoints[idx];
        let since_secs = since.as_secs().max(1);
        let limit = usize::try_from(limit_bytes.max(0)).unwrap_or(8 * 1024 * 1024);
        let url = format!(
            "{}/v1/vms/{vm_id}/runtime-logs?since_secs={since_secs}&limit_bytes={limit}",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.config.auth_token)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("GET {url} status"))?;
        let bytes = resp.bytes().await.with_context(|| format!("read {url}"))?;
        Ok(bytes.to_vec())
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
    }

    impl RecordingSleepVmm {
        fn new(logs: Vec<u8>) -> Self {
            Self {
                launched_restore_gens: Mutex::new(Vec::new()),
                logs: Mutex::new(logs),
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
            Ok(())
        }

        async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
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
            auth_token: "test-token".into(),
            org_gate: MetalV2OrgGate::parse("org-metal").unwrap(),
            default_golden_snapshot_id: None,
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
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
                    image_ref: None,
                    claim_name_override: None,
                    inline_binding: None,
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
}
