//! Native snapshot, checkpoint, and live-fork capture support for
//! [`MetalDriver`] (#8549).

use std::sync::PoisonError;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_worker::types::{
    CaptureClearingState, CaptureRecord, CaptureStageKind, CaptureVolumeMode, ClearCaptureRequest,
    CreateCaptureRequest, CreateVmRequest, VmRecord,
};

use super::MetalDriver;
use super::scheduler::CreateVmAttemptOutcome;
use crate::runtime::{
    CaptureStage, ClearingOpts, ClearingProgress, KeptSnapshot, SnapshotCreateOutcome,
    VolumeIdentity, VolumeMode, VolumeRef,
};
use crate::sandbox::snapshots::{
    CaptureKind, clearing_capture_name, kept_capture_name, raw_capture_name,
};

pub(super) const METAL_V2_STORAGE_CLASS: &str = "metal-v2-local";

/// Staged capture restore request recorded by `prepare_cold_claim` and consumed
/// by `claim_with_details` so `CreateVmRequest` boots from a kept capture on
/// the owning `cw-metal-worker` node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PreparedMetalRestore {
    pub(super) capture_name: String,
    pub(super) restore_generation: Option<u64>,
}

fn to_worker_volume_mode(mode: VolumeMode) -> anyhow::Result<CaptureVolumeMode> {
    match mode {
        VolumeMode::StandardVm
        | VolumeMode::StandardVmBlock
        | VolumeMode::Filesystem
        | VolumeMode::Block => Ok(CaptureVolumeMode::StandardVm),
        VolumeMode::StandardVmLiveCheckpoint => Ok(CaptureVolumeMode::StandardVmLiveCheckpoint),
    }
}

fn from_worker_volume_mode(mode: CaptureVolumeMode) -> VolumeMode {
    match mode {
        CaptureVolumeMode::StandardVm => VolumeMode::StandardVm,
        CaptureVolumeMode::StandardVmLiveCheckpoint => VolumeMode::StandardVmLiveCheckpoint,
    }
}

fn capture_name_for_stage(kind: CaptureKind, capture_id: &str, stage: CaptureStage) -> String {
    match stage {
        CaptureStage::Raw => raw_capture_name(kind, capture_id),
        CaptureStage::Kept => kept_capture_name(kind, capture_id),
    }
}

impl MetalDriver {
    pub(super) fn record_capture_endpoint(&self, capture_name: &str, idx: usize) {
        self.capture_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(capture_name.to_owned(), idx);
    }

    pub(super) fn forget_capture_endpoints(&self, kept_name: &str) {
        let mut idx = self
            .capture_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        idx.remove(kept_name);
        idx.remove(&format!("{kept_name}-raw"));
        idx.remove(&format!("{kept_name}-clear"));
    }

    pub(super) async fn find_capture(
        &self,
        capture_name: &str,
    ) -> anyhow::Result<Option<(usize, CaptureRecord)>> {
        let cached = self
            .capture_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(capture_name)
            .copied();
        if let Some(idx) = cached
            && idx < self.config.endpoints.len()
            && let Some(rec) = self.fetch_capture_on(idx, capture_name).await?
        {
            return Ok(Some((idx, rec)));
        }
        for idx in 0..self.config.endpoints.len() {
            if cached == Some(idx) {
                continue;
            }
            if let Some(rec) = self.fetch_capture_on(idx, capture_name).await? {
                self.record_capture_endpoint(capture_name, idx);
                return Ok(Some((idx, rec)));
            }
        }
        Ok(None)
    }

    async fn fetch_capture_on(
        &self,
        idx: usize,
        capture_name: &str,
    ) -> anyhow::Result<Option<CaptureRecord>> {
        let ep = &self.config.endpoints[idx];
        let url = format!(
            "{}/v1/captures/{capture_name}",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.config.auth_token)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let rec: CaptureRecord = resp
            .error_for_status()
            .with_context(|| format!("GET {url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {url}"))?;
        Ok(Some(rec))
    }

    pub(super) async fn create_vm_on_endpoint(
        &self,
        idx: usize,
        req: &CreateVmRequest,
    ) -> anyhow::Result<CreateVmAttemptOutcome> {
        let ep = &self.config.endpoints[idx];
        let receipt = self
            .scheduler
            .reserve(idx, req.resources, req.image_ref.as_deref());
        self.record_vm_endpoint(&req.vm_id, idx);
        let url = format!("{}/v1/vms", ep.base_url.trim_end_matches('/'));
        let resp = match self
            .client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .json(req)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                self.scheduler.release_reservation(receipt);
                self.forget_vm_endpoint(&req.vm_id);
                return Err(err).with_context(|| format!("POST {url}"));
            }
        };
        if resp.status() == reqwest::StatusCode::CONFLICT {
            self.scheduler.release_reservation(receipt);
            return Ok(CreateVmAttemptOutcome::Conflict);
        }
        let resp = match resp.error_for_status() {
            Ok(resp) => resp,
            Err(err) => {
                self.scheduler.release_reservation(receipt);
                self.forget_vm_endpoint(&req.vm_id);
                return Err(err).with_context(|| format!("POST {url} status"));
            }
        };
        let record: VmRecord = match resp.json().await {
            Ok(record) => record,
            Err(err) => {
                self.scheduler.release_reservation(receipt);
                self.forget_vm_endpoint(&req.vm_id);
                return Err(err).with_context(|| format!("decode {url}"));
            }
        };
        self.scheduler.release_reservation(receipt);
        Ok(CreateVmAttemptOutcome::Created {
            idx,
            record: Box::new(record),
        })
    }

    pub(super) async fn metal_volume(&self, volume: &VolumeRef) -> anyhow::Result<VolumeIdentity> {
        let vm_id = if !volume.claim_name.trim().is_empty() {
            volume.claim_name.clone()
        } else if let Some(recorded) = volume
            .recorded_pvc_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            recorded.to_owned()
        } else {
            bail!("metal volume lookup requires claim_name or recorded_pvc_name")
        };
        let (_, rec) = self
            .find_vm(&vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found for volume lookup"))?;
        let disk_gb = i32::try_from(rec.resources.disk_gib).unwrap_or(i32::MAX);
        Ok(VolumeIdentity {
            pvc_name: rec.vm_id,
            pvc_uid: rec.claim_uid,
            storage_class_name: METAL_V2_STORAGE_CLASS.to_owned(),
            requested_disk_gb: disk_gb,
            applied_disk_gb: Some(disk_gb),
            filesystem_resize_pending: false,
            expansion_allowed: false,
            raw_block: false,
            confidential: rec.confidential,
        })
    }

    pub(super) async fn metal_create_capture(
        &self,
        kind: CaptureKind,
        capture_id: &str,
        source: &VolumeIdentity,
        stage: CaptureStageKind,
        source_mode: VolumeMode,
    ) -> anyhow::Result<SnapshotCreateOutcome> {
        let (idx, vm) = self
            .find_vm(&source.pvc_name)
            .await?
            .ok_or_else(|| anyhow!("metal VM {} not found for capture", source.pvc_name))?;
        self.require_org_allowed(&vm.organization_id)?;
        let capture_name = match stage {
            CaptureStageKind::Raw => raw_capture_name(kind, capture_id),
            CaptureStageKind::Kept => kept_capture_name(kind, capture_id),
            CaptureStageKind::Clearing => clearing_capture_name(kind, capture_id),
        };
        let ep = &self.config.endpoints[idx];
        let url = format!("{}/v1/captures", ep.base_url.trim_end_matches('/'));
        let req = CreateCaptureRequest {
            source_vm_id: vm.vm_id,
            capture_name: capture_name.clone(),
            organization_id: vm.organization_id,
            stage,
            volume_mode: to_worker_volume_mode(source_mode)?,
        };
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .json(&req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        let record: CaptureRecord = resp.json().await.with_context(|| format!("decode {url}"))?;
        self.record_capture_endpoint(&capture_name, idx);
        if record.already_exists {
            Ok(SnapshotCreateOutcome::AlreadyExists)
        } else {
            Ok(SnapshotCreateOutcome::Created)
        }
    }

    pub(super) async fn metal_wait_snapshot(
        &self,
        kind: CaptureKind,
        capture_id: &str,
        stage: CaptureStage,
        timeout: Duration,
    ) -> anyhow::Result<String> {
        let capture_name = capture_name_for_stage(kind, capture_id, stage);
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some((_, rec)) = self.find_capture(&capture_name).await? {
                return Ok(rec.size_bytes.to_string());
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("metal capture {capture_name} did not become ready within {timeout:?}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub(super) async fn metal_raw_snapshot_mode(
        &self,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<VolumeMode> {
        let raw_name = raw_capture_name(kind, capture_id);
        let (_, rec) = self
            .find_capture(&raw_name)
            .await?
            .ok_or_else(|| anyhow!("raw metal capture {raw_name} not found"))?;
        Ok(from_worker_volume_mode(rec.volume_mode))
    }

    pub(super) async fn metal_start_clearing(&self, opts: &ClearingOpts<'_>) -> anyhow::Result<()> {
        let raw_name = raw_capture_name(opts.kind, opts.snapshot_id);
        let kept_name = kept_capture_name(opts.kind, opts.snapshot_id);
        let clear_name = clearing_capture_name(opts.kind, opts.snapshot_id);
        let (idx, _) = self
            .find_capture(&raw_name)
            .await?
            .ok_or_else(|| anyhow!("raw metal capture {raw_name} not found for clearing"))?;
        let ep = &self.config.endpoints[idx];
        let url = format!(
            "{}/v1/captures/{kept_name}/clear",
            ep.base_url.trim_end_matches('/')
        );
        let req = ClearCaptureRequest {
            volume_mode: to_worker_volume_mode(opts.volume_mode)?,
        };
        self.client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .json(&req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        self.record_capture_endpoint(&clear_name, idx);
        Ok(())
    }

    pub(super) async fn metal_clearing_progress(
        &self,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<ClearingProgress> {
        let clear_name = clearing_capture_name(kind, capture_id);
        let Some((_, rec)) = self.find_capture(&clear_name).await? else {
            return Ok(ClearingProgress::Pending);
        };
        match rec.clearing_state {
            CaptureClearingState::NotStarted | CaptureClearingState::Pending => {
                Ok(ClearingProgress::Pending)
            }
            CaptureClearingState::Succeeded { report } => {
                Ok(ClearingProgress::Succeeded { report })
            }
            CaptureClearingState::Failed { error } => {
                if let Some(error) = error {
                    tracing::warn!(
                        capture_name = %clear_name,
                        error = %error,
                        "metal capture clearing failed"
                    );
                }
                Ok(ClearingProgress::Failed)
            }
        }
    }

    pub(super) async fn metal_stop_clearing(
        &self,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<()> {
        let kept_name = kept_capture_name(kind, capture_id);
        let clear_name = clearing_capture_name(kind, capture_id);
        let Some((idx, _)) = self.find_capture(&clear_name).await? else {
            return Ok(());
        };
        let ep = &self.config.endpoints[idx];
        let url = format!(
            "{}/v1/captures/{kept_name}/stop-clearing",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        if resp.status() != reqwest::StatusCode::NOT_FOUND {
            resp.error_for_status()
                .with_context(|| format!("POST {url} status"))?;
        }
        Ok(())
    }

    pub(super) async fn metal_keep_cleared_volume(
        &self,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<()> {
        let kept_name = kept_capture_name(kind, capture_id);
        let clear_name = clearing_capture_name(kind, capture_id);
        if self.find_capture(&kept_name).await?.is_some() {
            return Ok(());
        }
        let (idx, _) = self
            .find_capture(&clear_name)
            .await?
            .ok_or_else(|| anyhow!("cleared metal capture {clear_name} not found to promote"))?;
        let ep = &self.config.endpoints[idx];
        let url = format!(
            "{}/v1/captures/{kept_name}/promote",
            ep.base_url.trim_end_matches('/')
        );
        self.client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        self.record_capture_endpoint(&kept_name, idx);
        Ok(())
    }

    pub(super) async fn metal_delete_capture(
        &self,
        kind: CaptureKind,
        capture_id: &str,
        kept: KeptSnapshot,
    ) -> anyhow::Result<()> {
        let kept_name = kept_capture_name(kind, capture_id);
        let keep_kept = matches!(kept, KeptSnapshot::Retain);
        for ep in &self.config.endpoints {
            let url = format!(
                "{}/v1/captures/{kept_name}?keep_kept={keep_kept}",
                ep.base_url.trim_end_matches('/')
            );
            let resp = self
                .client
                .delete(&url)
                .bearer_auth(&self.config.auth_token)
                .send()
                .await
                .with_context(|| format!("DELETE {url}"))?;
            if resp.status() != reqwest::StatusCode::NOT_FOUND {
                resp.error_for_status()
                    .with_context(|| format!("DELETE {url} status"))?;
            }
        }
        if !keep_kept {
            self.forget_capture_endpoints(&kept_name);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use codewire_metal_worker::cgroup::InMemoryCgroupManager;
    use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
    use codewire_metal_worker::netns::InMemoryNetnsManager;
    use codewire_metal_worker::server::{ServerState, build_router};
    use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
    use codewire_metal_worker::vmm::InProcessVmmBackend;

    use super::*;
    use crate::runtime::metal::{MetalDriver, MetalDriverConfig, MetalWorkerEndpoint};
    use crate::runtime::{Isolation, Placement, RenderingIdentity, RenderingIntent, RuntimeDriver};
    use crate::sandbox::ClaimOpts;
    use crate::sandbox::template::{MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2};
    use crate::sandbox::warm_pool::WorkspaceShape;

    async fn spawn_worker_with_clearer(auth_token: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = WorkerConfig {
            node_name: "metal-snap-node-0".to_owned(),
            state_root: dir.path().to_path_buf(),
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 64,
            total_memory_mib: 131_072,
            max_vms: 256,
            uid_base: DEFAULT_UID_BASE,
        };
        let manager = Arc::new(
            MetalVmManager::new(
                cfg,
                Arc::new(InMemoryCgroupManager::default()),
                Arc::new(InMemoryNetnsManager::default()),
                Arc::new(InProcessVmmBackend::new()),
            )
            .expect("init MetalVmManager")
            .with_capture_clearer(Arc::new(|_dir, _mode| {
                Ok(Some("cleared logins=1 trees=0 ms=2".to_owned()))
            })),
        );
        let app = build_router(ServerState {
            manager,
            auth_token: Arc::new(auth_token.to_owned()),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (dir, format!("http://{addr}"))
    }

    fn make_driver(base_url: String, auth_token: &str) -> Arc<dyn RuntimeDriver> {
        MetalDriver::shared(MetalDriverConfig {
            endpoints: vec![MetalWorkerEndpoint {
                node_name: "metal-snap-node-0".into(),
                base_url,
            }],
            auth_token: auth_token.into(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-metal").expect("parse gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            confidential_render: None,
        })
        .expect("construct MetalDriver")
    }

    fn claim_opts(env_id: &str, claim_override: Option<&str>) -> ClaimOpts {
        ClaimOpts {
            environment_id: env_id.to_owned(),
            org_id: "org-metal".to_owned(),
            operation_generation: 1,
            template_ref: String::new(),
            warm_pool_ref: String::new(),
            env_overrides: BTreeMap::new(),
            additional_pod_labels: BTreeMap::new(),
            cpu_millicores: 2_000,
            memory_mib: 2_048,
            disk_gib: 20,
            dedicated_cpu: false,
            image_ref: None,
            claim_name_override: claim_override.map(str::to_owned),
            inline_binding: None,
        }
    }

    fn restore_intent(
        env_id: &str,
        snapshot_id: &str,
        kind: CaptureKind,
        restore_gen: Option<u64>,
    ) -> RenderingIntent {
        RenderingIntent {
            image: "registry.example/workspace:latest".to_owned(),
            template_base: String::new(),
            isolation: Isolation::Standard,
            dedicated_cpu: false,
            systemd_workspace: true,
            runtime_profile: RUNTIME_PROFILE_METAL_V2.to_owned(),
            standard_storage_layout: crate::sandbox::template::StandardStorageLayout::Filesystem,
            systemd_opted_in: false,
            prewarm_browser: false,
            shape: WorkspaceShape {
                cpu_millicores: 2_000,
                memory_mib: 2_048,
                disk_gib: 20,
            },
            identity: RenderingIdentity {
                environment_id: env_id.to_owned(),
                organization_id: "org-metal".to_owned(),
                operation_generation: 2,
                projection_selection_sha256: None,
                earlier_projection_selection_sha256: Vec::new(),
                managed_credential_clients: Default::default(),
                source_snapshot_id: Some(snapshot_id.to_owned()),
                source_capture_kind: Some(kind),
                vm_restore_generation: restore_gen,
                confidential_storage_manifest_uri: String::new(),
            },
        }
    }

    #[tokio::test]
    async fn metal_driver_full_snapshot_clear_promote_and_restore_lifecycle() {
        let (_dir, base_url) = spawn_worker_with_clearer("snap-token").await;
        let runtime = make_driver(base_url, "snap-token");
        let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);

        // 1. Create source VM and look up its volume identity.
        let src_claim = runtime
            .claim_with_details(&placement, &claim_opts("env-src", None))
            .await
            .expect("create source VM");
        let vol = runtime
            .volume(
                &placement,
                &VolumeRef {
                    claim_name: src_claim.claim.name.clone(),
                    claim_uid: src_claim.claim.uid.clone(),
                    recorded_pvc_name: None,
                    recorded_pvc_uid: None,
                },
            )
            .await
            .expect("volume lookup");
        assert_eq!(vol.pvc_name, src_claim.claim.name);
        assert!(!vol.raw_block);

        // 2. Capture raw snapshot (idempotent on retry).
        let first = runtime
            .snapshot_volume_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-1",
                &vol,
                VolumeMode::StandardVm,
                "",
            )
            .await
            .expect("raw snapshot");
        assert_eq!(first, SnapshotCreateOutcome::Created);
        let retry = runtime
            .snapshot_volume_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-1",
                &vol,
                VolumeMode::StandardVm,
                "",
            )
            .await
            .expect("raw snapshot retry");
        assert_eq!(retry, SnapshotCreateOutcome::AlreadyExists);

        let raw_size = runtime
            .wait_snapshot_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-1",
                CaptureStage::Raw,
                Duration::from_secs(5),
            )
            .await
            .expect("wait raw");
        assert!(raw_size.parse::<u64>().unwrap_or(0) > 0);
        assert_eq!(
            runtime
                .raw_snapshot_mode_for(&placement, CaptureKind::Snapshot, "snap-1")
                .await
                .expect("raw mode"),
            VolumeMode::StandardVm
        );

        // 3. Clear, stop clearing, promote to kept, and clean raw+clear while retaining kept.
        runtime
            .start_clearing(
                &placement,
                &ClearingOpts {
                    kind: CaptureKind::Snapshot,
                    snapshot_id: "snap-1",
                    support_image: "",
                    runtime_class: RUNTIME_PROFILE_METAL_V2,
                    storage_class: METAL_V2_STORAGE_CLASS,
                    restore_size: &raw_size,
                    volume_mode: VolumeMode::StandardVm,
                },
            )
            .await
            .expect("start clearing");

        let mut report = None;
        for _ in 0..50 {
            match runtime
                .clearing_progress_for(&placement, CaptureKind::Snapshot, "snap-1")
                .await
                .expect("clearing progress")
            {
                ClearingProgress::Succeeded { report: r } => {
                    report = r;
                    break;
                }
                ClearingProgress::Pending => tokio::time::sleep(Duration::from_millis(10)).await,
                ClearingProgress::Failed => panic!("unexpected clearing failure"),
            }
        }
        assert_eq!(report.as_deref(), Some("cleared logins=1 trees=0 ms=2"));

        runtime
            .stop_clearing_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-1",
                Duration::from_secs(5),
            )
            .await
            .expect("stop clearing");
        runtime
            .keep_cleared_volume_for(&placement, CaptureKind::Snapshot, "snap-1", "")
            .await
            .expect("keep cleared");
        let kept_size = runtime
            .wait_snapshot_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-1",
                CaptureStage::Kept,
                Duration::from_secs(5),
            )
            .await
            .expect("wait kept");
        assert!(kept_size.parse::<u64>().unwrap_or(0) > 0);

        runtime
            .delete_capture_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-1",
                KeptSnapshot::Retain,
                Duration::from_secs(5),
            )
            .await
            .expect("retain kept");

        // 4. Create a new VM from the kept snapshot via prepare_cold_claim + claim_with_details.
        let dst_opts = claim_opts("env-dst", None);
        let dst_intent = restore_intent("env-dst", "snap-1", CaptureKind::Snapshot, None);
        runtime
            .prepare_cold_claim(&placement, &dst_intent, &dst_opts, None)
            .await
            .expect("prepare restore claim");
        let dst_claim = runtime
            .claim_with_details(&placement, &dst_opts)
            .await
            .expect("claim restored VM");
        assert!(dst_claim.freshly_created);
        runtime
            .wait_claim_ready(
                &placement,
                "env-dst",
                &dst_claim.claim.name,
                Duration::from_secs(5),
            )
            .await
            .expect("restored VM ready");

        // 5. Direct-kept checkpoint + staged incarnation swap + delete_incarnation.
        let ckpt_out = runtime
            .keep_direct_volume_for(&placement, CaptureKind::Checkpoint, "ckpt-1", &vol, "")
            .await
            .expect("direct keep checkpoint");
        assert_eq!(ckpt_out, SnapshotCreateOutcome::Created);

        let staged_opts = claim_opts("env-src", Some("sandbox-env-src-r2"));
        let staged_intent = restore_intent("env-src", "ckpt-1", CaptureKind::Checkpoint, Some(3));
        runtime
            .prepare_cold_claim(&placement, &staged_intent, &staged_opts, None)
            .await
            .expect("prepare checkpoint restore");
        let staged_claim = runtime
            .claim_with_details(&placement, &staged_opts)
            .await
            .expect("claim checkpoint restore");
        assert_eq!(staged_claim.claim.name, "sandbox-env-src-r2");
        runtime
            .wait_claim_ready(
                &placement,
                "env-src",
                "sandbox-env-src-r2",
                Duration::from_secs(5),
            )
            .await
            .expect("staged incarnation ready");
        runtime
            .set_claim_vm_restore_generation(&placement, "sandbox-env-src-r2", None)
            .await
            .expect("clear restore generation on staged claim");
        runtime
            .delete_incarnation(
                &placement,
                &src_claim.claim.name,
                &src_claim.claim.name,
                None,
                Duration::from_secs(5),
            )
            .await
            .expect("delete old incarnation");
        assert!(
            !runtime
                .probe_claim(&placement, "env-src", &src_claim.claim.name)
                .await
                .expect("probe old")
                .claim_exists
        );
        assert!(
            runtime
                .probe_claim(&placement, "env-src", "sandbox-env-src-r2")
                .await
                .expect("probe staged")
                .claim_exists
        );

        // 6. Delete both captures completely.
        runtime
            .delete_capture_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-1",
                KeptSnapshot::Delete,
                Duration::from_secs(5),
            )
            .await
            .expect("delete snapshot");
        runtime
            .delete_capture_for(
                &placement,
                CaptureKind::Checkpoint,
                "ckpt-1",
                KeptSnapshot::Delete,
                Duration::from_secs(5),
            )
            .await
            .expect("delete checkpoint");
    }
}
