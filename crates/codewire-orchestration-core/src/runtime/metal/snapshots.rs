//! Native snapshot, checkpoint, and live-fork capture support for
//! [`MetalDriver`] (#8549).

use std::sync::PoisonError;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_types::types::{
    CaptureClearingState, CaptureRecord, CaptureStageKind, CaptureVolumeMode, ClearCaptureRequest,
    CreateCaptureRequest, CreateVmRequest, HydrateCaptureDiskR2Request, LaunchMode,
    UploadCaptureDiskR2Request, UploadCaptureDiskR2Response, VmPhase, VmRecord, VmResources,
};

use super::MetalDriver;
use super::MetalTraceExt as _;
use super::scheduler::CreateVmAttemptOutcome;
use crate::runtime::{
    CaptureStage, ClearingOpts, ClearingProgress, KeptSnapshot, SnapshotCreateOutcome,
    VolumeIdentity, VolumeMode,
};
use crate::sandbox::MetalSnapshotR2Download;
use crate::sandbox::snapshots::{
    CaptureKind, clearing_capture_name, kept_capture_name, raw_capture_name,
};

pub(super) const METAL_V2_STORAGE_CLASS: &str = "metal-v2-local";
const R2_DISK_TRANSFER_HTTP_TIMEOUT: Duration = Duration::from_secs(300);

/// Staged capture restore request recorded by `prepare_cold_claim` and consumed
/// by `claim_with_details` so `CreateVmRequest` boots from a kept capture on
/// the owning `cw-metal-worker` node (or hydrates from R2 on any healthy node
/// for portable disk snapshots).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PreparedMetalRestore {
    pub(super) capture_kind: CaptureKind,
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
    pub(super) fn record_env_vm(&self, environment_id: &str, vm_id: &str) {
        self.env_vm_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(environment_id.to_owned(), vm_id.to_owned());
        if let Some(node_name) = self.endpoint_for_vm(vm_id) {
            self.route_cache
                .record_env(environment_id, vm_id, &node_name);
        }
    }

    pub(super) fn forget_env_vm(&self, vm_id: &str) {
        let mut removed_envs = Vec::new();
        self.env_vm_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|env_id, cached| {
                if cached == vm_id {
                    removed_envs.push(env_id.clone());
                    false
                } else {
                    true
                }
            });
        for env_id in removed_envs {
            self.route_cache.invalidate_env(&env_id);
        }
    }

    /// Resolve the active `vm_id` for `environment_id`.
    ///
    /// Most metal-v2 sandboxes run under `sandbox-<env_id>`, but an in-place
    /// checkpoint restore swaps the environment onto a staged incarnation
    /// (`sandbox-<env_id>-r<n>`) and deletes the old VM (#8549). This checks
    /// the cached `env_vm_index`, then the default `sandbox-<env_id>`, and
    /// falls back to scanning worker VM listings for a non-terminated VM with
    /// matching `environment_id` (preferring active phases over `Stopped`).
    /// Resolve the active `(endpoint_idx, VmRecord)` for `environment_id` in
    /// one pass so callers like `direct_sleep_vm_http` do not issue a second
    /// `GET /v1/vms/{vm_id}` right after resolving `vm_id`.
    pub(super) async fn resolve_vm_for_env(
        &self,
        environment_id: &str,
    ) -> Option<(String, VmRecord)> {
        let cached = self
            .env_vm_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(environment_id)
            .cloned();
        if let Some(vm_id) = cached {
            if let Ok(Some((node_name, rec))) = self.find_vm(&vm_id).await
                && rec.phase != VmPhase::Terminated
            {
                if rec.environment_id == environment_id {
                    return Some((node_name, rec));
                }
                tracing::warn!(
                    environment_id,
                    vm_id = %rec.vm_id,
                    actual_environment_id = %rec.environment_id,
                    "cached metal vm environment_id mismatch; evicting route and falling back"
                );
                self.route_cache.invalidate_env(environment_id);
            }
            self.forget_env_vm(&vm_id);
        }

        let default_vm_id = Self::vm_id_for_env(environment_id);
        let mut stopped_default: Option<(String, VmRecord)> = None;
        if let Ok(Some((node_name, rec))) = self.find_vm(&default_vm_id).await
            && rec.phase != VmPhase::Terminated
            && rec.environment_id == environment_id
        {
            if rec.phase != VmPhase::Stopped {
                self.record_env_vm(environment_id, &rec.vm_id);
                return Some((node_name, rec));
            }
            stopped_default = Some((node_name, rec));
        }

        // Scan active workers for a restored incarnation (`sandbox-<env_id>-r<n>`).
        let mut best: Option<(String, VmRecord)> = None;
        for ep in self.endpoints.all_endpoints() {
            let url = format!("{}/v1/vms", ep.base_url.trim_end_matches('/'));
            let Ok(resp) = self
                .control_client()
                .get(&url)
                .bearer_auth(&self.config.auth_token)
                .with_trace_context()
                .send()
                .await
            else {
                continue;
            };
            let Ok(resp) = resp.error_for_status() else {
                continue;
            };
            let Ok(records) = resp.json::<Vec<VmRecord>>().await else {
                continue;
            };
            for rec in records {
                if rec.environment_id != environment_id || rec.phase == VmPhase::Terminated {
                    continue;
                }
                let replace = match &best {
                    None => true,
                    Some((_, cur)) => {
                        let rec_active = rec.phase != VmPhase::Stopped;
                        let cur_active = cur.phase != VmPhase::Stopped;
                        (rec_active, rec.operation_generation, rec.vm_id.as_str())
                            > (cur_active, cur.operation_generation, cur.vm_id.as_str())
                    }
                };
                if replace {
                    best = Some((ep.node_name.clone(), rec));
                }
            }
        }
        if let Some((node_name, rec)) = best {
            self.record_vm_endpoint(&rec.vm_id, &node_name);
            self.record_env_vm(environment_id, &rec.vm_id);
            return Some((node_name, rec));
        }
        if let Some((node_name, rec)) = stopped_default {
            self.record_env_vm(environment_id, &rec.vm_id);
            return Some((node_name, rec));
        }
        None
    }

    pub(super) async fn resolve_vm_id_for_env(&self, environment_id: &str) -> String {
        self.resolve_vm_for_env(environment_id)
            .await
            .map(|(_, rec)| rec.vm_id)
            .unwrap_or_else(|| Self::vm_id_for_env(environment_id))
    }

    pub(super) fn record_capture_endpoint(&self, capture_name: &str, node_name: &str) {
        self.capture_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(capture_name.to_owned(), node_name.to_owned());
    }

    pub(super) fn cache_capture_record(&self, capture_name: &str, record: CaptureRecord) {
        let mut cache = self
            .capture_record_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= 1024 && !cache.contains_key(capture_name) {
            cache.clear();
        }
        cache.insert(capture_name.to_owned(), record);
    }

    pub(super) fn cached_capture_record(&self, capture_name: &str) -> Option<CaptureRecord> {
        self.capture_record_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(capture_name)
            .cloned()
    }

    pub(super) fn forget_capture_endpoints(&self, kept_name: &str) {
        let mut idx = self
            .capture_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        idx.remove(kept_name);
        idx.remove(&format!("{kept_name}-raw"));
        idx.remove(&format!("{kept_name}-clear"));
        let mut cache = self
            .capture_record_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.remove(kept_name);
        cache.remove(&format!("{kept_name}-raw"));
        cache.remove(&format!("{kept_name}-clear"));
    }

    pub(super) async fn find_capture(
        &self,
        capture_name: &str,
    ) -> anyhow::Result<Option<(String, CaptureRecord)>> {
        let cached = self
            .capture_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(capture_name)
            .cloned();
        if let Some(ref node_name) = cached
            && self.endpoints.contains(node_name)
            && let Some(rec) = self.fetch_capture_on(node_name, capture_name).await?
        {
            return Ok(Some((node_name.clone(), rec)));
        }
        for ep in self.endpoints.all_endpoints() {
            if cached.as_deref() == Some(ep.node_name.as_str()) {
                continue;
            }
            if let Some(rec) = self.fetch_capture_on(&ep.node_name, capture_name).await? {
                self.record_capture_endpoint(capture_name, &ep.node_name);
                return Ok(Some((ep.node_name, rec)));
            }
        }
        Ok(None)
    }

    /// Best-effort capture lookup that tolerates unreachable/down worker nodes
    /// so a single offline node never blocks finding a capture on another node
    /// or falling back to cross-node R2 hydration (#8109).
    pub(super) async fn find_capture_best_effort(
        &self,
        capture_name: &str,
    ) -> Option<(String, CaptureRecord)> {
        let cached = self
            .capture_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(capture_name)
            .cloned();
        if let Some(ref node_name) = cached
            && self.endpoints.contains(node_name)
        {
            match self.fetch_capture_on(node_name, capture_name).await {
                Ok(Some(rec)) => return Some((node_name.clone(), rec)),
                Ok(None) => {}
                Err(err) => {
                    tracing::debug!(
                        capture_name,
                        node = %node_name,
                        error = %err,
                        "best-effort capture probe failed on cached worker"
                    );
                }
            }
        }
        for ep in self.endpoints.all_endpoints() {
            if cached.as_deref() == Some(ep.node_name.as_str()) {
                continue;
            }
            match self.fetch_capture_on(&ep.node_name, capture_name).await {
                Ok(Some(rec)) => {
                    self.record_capture_endpoint(capture_name, &ep.node_name);
                    return Some((ep.node_name, rec));
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::debug!(
                        capture_name,
                        node = %ep.node_name,
                        error = %err,
                        "best-effort capture probe failed on worker"
                    );
                }
            }
        }
        None
    }

    async fn fetch_capture_on(
        &self,
        node_name: &str,
        capture_name: &str,
    ) -> anyhow::Result<Option<CaptureRecord>> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/captures/{capture_name}",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .get(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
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

    pub(super) async fn create_vm_on_endpoint_with_sync(
        &self,
        node_name: &str,
        req: &CreateVmRequest,
        sync_live_restore: bool,
    ) -> anyhow::Result<CreateVmAttemptOutcome> {
        let scheduling_started = std::time::Instant::now();
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let receipt = self.scheduler.reserve(
            node_name,
            &req.organization_id,
            req.resources,
            req.image_ref.as_deref(),
            req.nested_kvm,
            req.dedicated_cpu || req.confidential.is_some(),
        );
        self.record_vm_endpoint(&req.vm_id, node_name);
        let (effective_req, inline_binding_skipped_for_capability) = if req.inline_binding.is_some()
            && !self
                .scheduler
                .node_supports_inline_async_access(&self.control_client(), &self.config, node_name)
                .await
        {
            tracing::warn!(
                vm_id = %req.vm_id,
                environment_id = %req.environment_id,
                node = %ep.node_name,
                "metal worker does not advertise inline_async_access; stripping SignedInlineBinding to fall back to BindWorkspace"
            );
            let mut stripped = req.clone();
            stripped.inline_binding = None;
            (std::borrow::Cow::Owned(stripped), true)
        } else {
            (std::borrow::Cow::Borrowed(req), false)
        };
        let scheduling_ms =
            u64::try_from(scheduling_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let vm_create_started = std::time::Instant::now();
        let url = if sync_live_restore {
            format!(
                "{}/v1/vms?sync_live_restore=true",
                ep.base_url.trim_end_matches('/')
            )
        } else {
            format!("{}/v1/vms", ep.base_url.trim_end_matches('/'))
        };
        let create_timeout = super::confidential::create_vm_http_timeout(
            self.config.request_timeout,
            req.confidential.is_some(),
        );
        let resp = match self
            .control_client()
            .post(&url)
            .timeout(create_timeout)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(effective_req.as_ref())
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
        let vm_create_ms =
            u64::try_from(vm_create_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.scheduler.release_reservation(receipt);
        Ok(CreateVmAttemptOutcome::Created {
            node_name: node_name.to_owned(),
            record: Box::new(record),
            inline_binding_skipped_for_capability,
            scheduling_ms,
            vm_create_ms,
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
        let t_total = std::time::Instant::now();
        let t_find_vm = std::time::Instant::now();
        let (node_name, vm) = self
            .find_vm(&source.pvc_name)
            .await?
            .ok_or_else(|| anyhow!("metal VM {} not found for capture", source.pvc_name))?;
        let find_vm_ms = u64::try_from(t_find_vm.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.require_org_allowed(&vm.organization_id)?;
        let capture_name = match stage {
            CaptureStageKind::Raw => raw_capture_name(kind, capture_id),
            CaptureStageKind::Kept => kept_capture_name(kind, capture_id),
            CaptureStageKind::Clearing => clearing_capture_name(kind, capture_id),
        };
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!("{}/v1/captures", ep.base_url.trim_end_matches('/'));
        let req = CreateCaptureRequest {
            source_vm_id: vm.vm_id,
            capture_name: capture_name.clone(),
            organization_id: vm.organization_id,
            stage,
            volume_mode: to_worker_volume_mode(source_mode)?,
        };
        let t_post = std::time::Instant::now();
        let resp = self
            .control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        let record: CaptureRecord = resp.json().await.with_context(|| format!("decode {url}"))?;
        let post_capture_ms = u64::try_from(t_post.elapsed().as_millis()).unwrap_or(u64::MAX);
        let already_exists = record.already_exists;
        self.record_capture_endpoint(&capture_name, &node_name);
        self.cache_capture_record(&capture_name, record);
        tracing::info!(
            capture_name = %capture_name,
            node = %ep.node_name,
            stage = ?stage,
            already_exists,
            find_vm_ms,
            post_capture_ms,
            total_ms = u64::try_from(t_total.elapsed().as_millis()).unwrap_or(u64::MAX),
            "metal-v2 capture HTTP request completed"
        );
        if already_exists {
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
        let expected_stage = match stage {
            CaptureStage::Raw => CaptureStageKind::Raw,
            CaptureStage::Kept => CaptureStageKind::Kept,
        };
        if let Some(rec) = self.cached_capture_record(&capture_name)
            && rec.stage == expected_stage
        {
            return Ok(rec.size_bytes.to_string());
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some((_, rec)) = self.find_capture(&capture_name).await? {
                self.cache_capture_record(&capture_name, rec.clone());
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
        let (node_name, _) = self
            .find_capture(&raw_name)
            .await?
            .ok_or_else(|| anyhow!("raw metal capture {raw_name} not found for clearing"))?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/captures/{kept_name}/clear",
            ep.base_url.trim_end_matches('/')
        );
        let req = ClearCaptureRequest {
            volume_mode: to_worker_volume_mode(opts.volume_mode)?,
        };
        self.control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        self.record_capture_endpoint(&clear_name, &node_name);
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
        let Some((node_name, _)) = self.find_capture(&clear_name).await? else {
            return Ok(());
        };
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/captures/{kept_name}/stop-clearing",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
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
        let (node_name, _) = self
            .find_capture(&clear_name)
            .await?
            .ok_or_else(|| anyhow!("cleared metal capture {clear_name} not found to promote"))?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/captures/{kept_name}/promote",
            ep.base_url.trim_end_matches('/')
        );
        self.control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        self.record_capture_endpoint(&kept_name, &node_name);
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
        let mut reachable = 0usize;
        let mut last_err: Option<anyhow::Error> = None;
        let active = self.endpoints.all_endpoints();
        for ep in &active {
            let url = format!(
                "{}/v1/captures/{kept_name}?keep_kept={keep_kept}",
                ep.base_url.trim_end_matches('/')
            );
            let resp = match self
                .control_client()
                .delete(&url)
                .bearer_auth(&self.config.auth_token)
                .with_trace_context()
                .send()
                .await
            {
                Ok(resp) => resp,
                Err(err) => {
                    tracing::warn!(
                        capture_name = %kept_name,
                        node = %ep.node_name,
                        error = %err,
                        "metal capture delete skipped unreachable worker"
                    );
                    last_err = Some(anyhow!(err).context(format!("DELETE {url}")));
                    continue;
                }
            };
            reachable += 1;
            if resp.status() != reqwest::StatusCode::NOT_FOUND {
                resp.error_for_status()
                    .with_context(|| format!("DELETE {url} status"))?;
            }
        }
        if reachable == 0
            && !active.is_empty()
            && let Some(err) = last_err
        {
            return Err(err);
        }
        if !keep_kept {
            self.forget_capture_endpoints(&kept_name);
        }
        Ok(())
    }

    pub(super) async fn metal_capture_storage_node(
        &self,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<Option<String>> {
        let kept_name = kept_capture_name(kind, capture_id);
        if let Some(rec) = self.cached_capture_record(&kept_name) {
            return Ok(Some(rec.node_name));
        }
        Ok(self
            .find_capture_best_effort(&kept_name)
            .await
            .map(|(_, rec)| rec.node_name))
    }

    pub(super) async fn metal_upload_capture_disk_to_r2(
        &self,
        kind: CaptureKind,
        capture_id: &str,
        req: &UploadCaptureDiskR2Request,
    ) -> anyhow::Result<Option<UploadCaptureDiskR2Response>> {
        self.require_org_allowed(&req.organization_id)?;
        let kept_name = kept_capture_name(kind, capture_id);
        let (node_name, _) = self
            .find_capture_best_effort(&kept_name)
            .await
            .ok_or_else(|| {
                anyhow!(
                    "kept metal capture {kept_name} not found on any reachable worker for R2 upload"
                )
            })?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/captures/{kept_name}/upload-r2",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .post(&url)
            .timeout(R2_DISK_TRANSFER_HTTP_TIMEOUT)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        let receipt: UploadCaptureDiskR2Response =
            resp.json().await.with_context(|| format!("decode {url}"))?;
        Ok(Some(receipt))
    }

    pub(super) async fn metal_hydrate_capture_disk_from_r2(
        &self,
        node_name: &str,
        capture_name: &str,
        req: &HydrateCaptureDiskR2Request,
    ) -> anyhow::Result<CaptureRecord> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/captures/{capture_name}/hydrate-r2",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .post(&url)
            .timeout(R2_DISK_TRANSFER_HTTP_TIMEOUT)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        let record: CaptureRecord = resp.json().await.with_context(|| format!("decode {url}"))?;
        self.record_capture_endpoint(capture_name, node_name);
        self.cache_capture_record(capture_name, record.clone());
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn metal_can_serve_local_capture_restore(
        &self,
        kind: CaptureKind,
        capture_id: &str,
        org_id: &str,
        cpu_millicores: i64,
        memory_mib: i64,
        disk_gib: i64,
        nested_kvm: bool,
        dedicated_cpu: bool,
    ) -> anyhow::Result<bool> {
        let kept_name = kept_capture_name(kind, capture_id);
        let Some((node_name, _)) = self.find_capture_best_effort(&kept_name).await else {
            return Ok(false);
        };
        let resources = VmResources {
            vcpus: u32::try_from((cpu_millicores.max(1_000) + 999) / 1_000).unwrap_or(1),
            memory_mib: u32::try_from(memory_mib.max(512)).unwrap_or(512),
            disk_gib: u32::try_from(disk_gib.max(1)).unwrap_or(1),
        };
        Ok(self
            .scheduler
            .is_node_eligible(
                &self.control_client(),
                &self.config,
                &node_name,
                org_id,
                resources,
                None,
                nested_kvm,
                dedicated_cpu,
                false,
            )
            .await)
    }

    /// Place and boot a VM from a portable Metal V2 disk snapshot (#8109):
    /// 1. Prefer the originating node holding the local XFS reflink capture
    ///    whenever it is healthy, uncordoned, and has capacity (sub-second
    ///    local CoW fast path).
    /// 2. If the originating node lacks capacity, is cordoned/down, returns
    ///    `503`/transport error, or lacks the local capture, hydrate the
    ///    encrypted disk snapshot from R2 into local XFS storage on any
    ///    healthy Metal V2 node and boot cleanly from that disk.
    pub(super) async fn create_vm_from_portable_snapshot(
        &self,
        req: &CreateVmRequest,
        restore: &PreparedMetalRestore,
        r2_download: &MetalSnapshotR2Download,
        local_node: Option<&str>,
        required_node: Option<&str>,
        sync_live_restore: bool,
    ) -> anyhow::Result<CreateVmAttemptOutcome> {
        let mut last_err: Option<anyhow::Error> = None;
        let mut tried_local: Option<String> = None;

        // 1. Local-hit fast path: prefer originating node if eligible BEFORE
        // ranking all remote candidates so same-node restores skip multi-node
        // scheduler work.
        if let Some(lnode) = local_node
            && required_node.is_none_or(|r| r == lnode)
            && self
                .scheduler
                .is_node_eligible(
                    &self.control_client(),
                    &self.config,
                    lnode,
                    &req.organization_id,
                    req.resources,
                    req.image_ref.as_deref(),
                    req.nested_kvm,
                    req.dedicated_cpu,
                    false,
                )
                .await
        {
            tried_local = Some(lnode.to_owned());
            match self
                .create_vm_on_endpoint_with_sync(lnode, req, sync_live_restore)
                .await
            {
                Ok(outcome) => return Ok(outcome),
                Err(err) => {
                    self.scheduler.mark_node_degraded(lnode);
                    tracing::warn!(
                        vm_id = %req.vm_id,
                        capture_name = %restore.capture_name,
                        node = %lnode,
                        error = %err,
                        "local metal disk snapshot restore failed on originating node; falling back to cross-node R2 hydration"
                    );
                    last_err = Some(err);
                }
            }
        }

        let cursor = self.pick_tie_break_cursor();
        let mut candidates = match required_node {
            Some(req_node) => vec![req_node.to_owned()],
            None => {
                self.scheduler
                    .rank_candidates(
                        &self.control_client(),
                        &self.config,
                        &req.organization_id,
                        req.resources,
                        req.image_ref.as_deref(),
                        req.nested_kvm,
                        req.dedicated_cpu,
                        false,
                        cursor,
                    )
                    .await
            }
        };

        // Remove the originating node if we already tried and failed it.
        if let Some(ref lnode) = tried_local {
            candidates.retain(|node| node != lnode);
        }

        // 2. Cross-node R2 hydration fallback across remaining healthy nodes.
        let hydrate_req = HydrateCaptureDiskR2Request {
            organization_id: req.organization_id.clone(),
            presigned_get_url: r2_download.presigned_get_url.clone(),
            dek_hex: r2_download.dek_hex.clone(),
            expected_sha256_hex: r2_download.expected_sha256_hex.clone(),
            parent_capture_name: None,
        };
        let mut cold_req = req.clone();
        cold_req.launch_mode = LaunchMode::CaptureRestore {
            capture_name: restore.capture_name.clone(),
            restore_generation: None,
        };

        for node_name in candidates {
            if let Err(err) = self
                .metal_hydrate_capture_disk_from_r2(&node_name, &restore.capture_name, &hydrate_req)
                .await
            {
                self.scheduler.mark_node_degraded(&node_name);
                tracing::warn!(
                    vm_id = %req.vm_id,
                    capture_name = %restore.capture_name,
                    node = %node_name,
                    error = %err,
                    "cross-node R2 disk snapshot hydration failed on worker; trying next node"
                );
                last_err = Some(err);
                continue;
            }
            match self
                .create_vm_on_endpoint_with_sync(&node_name, &cold_req, false)
                .await
            {
                Ok(outcome) => {
                    tracing::info!(
                        vm_id = %req.vm_id,
                        capture_name = %restore.capture_name,
                        node = %node_name,
                        "restored portable metal disk snapshot via cross-node R2 hydration"
                    );
                    return Ok(outcome);
                }
                Err(err) => {
                    self.scheduler.mark_node_degraded(&node_name);
                    tracing::warn!(
                        vm_id = %req.vm_id,
                        capture_name = %restore.capture_name,
                        node = %node_name,
                        error = %err,
                        "VM launch after cross-node R2 hydration failed on worker; trying next node"
                    );
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            anyhow!(
                "no eligible metal worker node available to restore portable disk snapshot {}",
                restore.capture_name
            )
        }))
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
    use crate::runtime::{
        Isolation, Placement, RenderingIdentity, RenderingIntent, RuntimeClaims, RuntimeDriver,
        RuntimeSnapshots, RuntimeStorage, VolumeRef,
    };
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
            discovery: None,
            auth_token: auth_token.into(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-metal").expect("parse gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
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
            nested_kvm: false,
            image_ref: None,
            claim_name_override: claim_override.map(str::to_owned),
            inline_binding: None,
            volumes: Vec::new(),
            required_node: None,
            ..Default::default()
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

    #[tokio::test]
    async fn metal_driver_resolves_checkpoint_restored_incarnation_across_fresh_driver() {
        let (_dir, base_url) = spawn_worker_with_clearer("resolve-token").await;
        let driver_a = make_driver(base_url.clone(), "resolve-token");
        let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);

        let src_claim = driver_a
            .claim_with_details(&placement, &claim_opts("env-ckpt-res", None))
            .await
            .expect("create source VM");
        let vol = driver_a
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
        driver_a
            .keep_direct_volume_for(&placement, CaptureKind::Checkpoint, "ckpt-res", &vol, "")
            .await
            .expect("direct keep checkpoint");

        let staged_opts = claim_opts("env-ckpt-res", Some("sandbox-env-ckpt-res-r1"));
        let staged_intent =
            restore_intent("env-ckpt-res", "ckpt-res", CaptureKind::Checkpoint, Some(4));
        driver_a
            .prepare_cold_claim(&placement, &staged_intent, &staged_opts, None)
            .await
            .expect("prepare checkpoint restore");
        driver_a
            .claim_with_details(&placement, &staged_opts)
            .await
            .expect("claim checkpoint restore");
        driver_a
            .wait_claim_ready(
                &placement,
                "env-ckpt-res",
                "sandbox-env-ckpt-res-r1",
                Duration::from_secs(5),
            )
            .await
            .expect("staged incarnation ready");
        driver_a
            .delete_incarnation(
                &placement,
                &src_claim.claim.name,
                &src_claim.claim.name,
                None,
                Duration::from_secs(5),
            )
            .await
            .expect("delete old incarnation");

        // Fresh MetalDriver with empty in-memory caches (simulating another
        // orchestration replica) must still resolve all environment_id-keyed
        // operations to `sandbox-env-ckpt-res-r1`.
        let driver_b = make_driver(base_url, "resolve-token");
        assert_eq!(
            driver_b
                .member_name(&placement, "env-ckpt-res")
                .await
                .expect("member_name"),
            "sandbox-env-ckpt-res-r1"
        );
        let member = driver_b
            .current_member(&placement, "env-ckpt-res")
            .await
            .expect("current_member")
            .expect("member present");
        assert_eq!(member.name, "sandbox-env-ckpt-res-r1");
        let probe = driver_b
            .probe(&placement, "env-ckpt-res")
            .await
            .expect("probe");
        assert!(probe.claim_exists);
        assert!(probe.claim_ready);
        let addr = driver_b
            .member_address(&placement, "env-ckpt-res")
            .await
            .expect("member_address");
        assert!(!addr.is_empty());
        driver_b
            .scale_down_current(&placement, "env-ckpt-res")
            .await
            .expect("scale_down_current on restored incarnation");
    }

    #[tokio::test]
    async fn claim_uid_override_and_sync_live_restore_converge_synchronously() {
        let (_dir, base_url) = spawn_worker_with_clearer("sync-override-token").await;
        let driver = make_driver(base_url, "sync-override-token");
        let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);

        let src_opts = claim_opts("env-sync-src", None);
        let src_claim = driver
            .claim_with_details(&placement, &src_opts)
            .await
            .expect("create source VM");
        let volume = driver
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
            .expect("source volume");
        driver
            .keep_direct_volume_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-sync-1",
                &volume,
                "",
            )
            .await
            .expect("direct keep capture");

        let mut dst_opts = claim_opts("env-sync-dst", None);
        dst_opts.claim_uid_override = Some("precommitted-uid-42".to_owned());
        dst_opts.sync_live_restore = true;
        let intent = restore_intent(
            "env-sync-dst",
            "snap-sync-1",
            CaptureKind::Snapshot,
            Some(7),
        );

        driver
            .prepare_cold_claim(&placement, &intent, &dst_opts, None)
            .await
            .expect("prepare restore");
        let created = driver
            .claim_with_details(&placement, &dst_opts)
            .await
            .expect("synchronous live restore claim");
        assert_eq!(created.claim.uid, "precommitted-uid-42");

        let probe = driver
            .probe(&placement, "env-sync-dst")
            .await
            .expect("probe restored VM");
        assert!(
            probe.claim_ready,
            "sync_live_restore=true must return an already-Running VM on the first probe"
        );
    }

    struct InMemoryTransitWrapper;

    #[async_trait::async_trait]
    impl crate::ram_blob::RamBlobKeyWrapper for InMemoryTransitWrapper {
        async fn wrap_dek(
            &self,
            dek: &[u8; 32],
            context: &[u8],
        ) -> Result<String, crate::ram_blob::RamBlobStoreError> {
            use base64::Engine as _;
            let mut combined = Vec::with_capacity(32 + context.len());
            combined.extend_from_slice(dek);
            combined.extend_from_slice(context);
            Ok(format!(
                "vault:v1:{}",
                base64::engine::general_purpose::STANDARD.encode(combined)
            ))
        }

        async fn unwrap_dek(
            &self,
            wrapped_dek: &str,
            context: &[u8],
        ) -> Result<zeroize::Zeroizing<[u8; 32]>, crate::ram_blob::RamBlobStoreError> {
            use base64::Engine as _;
            let encoded = wrapped_dek.strip_prefix("vault:v1:").ok_or_else(|| {
                crate::ram_blob::RamBlobStoreError::Transit("bad prefix".to_owned())
            })?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|e| crate::ram_blob::RamBlobStoreError::Transit(e.to_string()))?;
            if bytes.len() < 32 || &bytes[32..] != context {
                return Err(crate::ram_blob::RamBlobStoreError::Transit(
                    "transit context mismatch".to_owned(),
                ));
            }
            let mut dek = [0u8; 32];
            dek.copy_from_slice(&bytes[..32]);
            Ok(zeroize::Zeroizing::new(dek))
        }
    }

    #[derive(Default)]
    struct MockR2State {
        objects: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
        puts: std::sync::atomic::AtomicUsize,
        gets: std::sync::atomic::AtomicUsize,
        deletes: std::sync::atomic::AtomicUsize,
    }

    async fn spawn_mock_r2_server() -> (Arc<MockR2State>, String) {
        use axum::body::Bytes;
        use axum::extract::{Path as AxumPath, State};
        use axum::http::StatusCode;
        use axum::routing::put;

        async fn handle_put(
            State(state): State<Arc<MockR2State>>,
            AxumPath((bucket, key)): AxumPath<(String, String)>,
            body: Bytes,
        ) -> StatusCode {
            state.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            state
                .objects
                .lock()
                .expect("lock")
                .insert(format!("{bucket}/{key}"), body.to_vec());
            StatusCode::OK
        }

        async fn handle_get(
            State(state): State<Arc<MockR2State>>,
            AxumPath((bucket, key)): AxumPath<(String, String)>,
        ) -> Result<Vec<u8>, StatusCode> {
            state.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            state
                .objects
                .lock()
                .expect("lock")
                .get(&format!("{bucket}/{key}"))
                .cloned()
                .ok_or(StatusCode::NOT_FOUND)
        }

        async fn handle_delete(
            State(state): State<Arc<MockR2State>>,
            AxumPath((bucket, key)): AxumPath<(String, String)>,
        ) -> StatusCode {
            state
                .deletes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            state
                .objects
                .lock()
                .expect("lock")
                .remove(&format!("{bucket}/{key}"));
            StatusCode::NO_CONTENT
        }

        let state = Arc::new(MockR2State::default());
        let app = axum::Router::new()
            .route(
                "/{bucket}/{*key}",
                put(handle_put).get(handle_get).delete(handle_delete),
            )
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock R2");
        let addr = listener.local_addr().expect("mock R2 addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (state, format!("http://{addr}"))
    }

    async fn spawn_named_worker(
        node_name: &str,
        auth_token: &str,
        max_vms: u32,
    ) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = WorkerConfig {
            node_name: node_name.to_owned(),
            state_root: dir.path().to_path_buf(),
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 64,
            total_memory_mib: 131_072,
            max_vms,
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
            .with_capture_clearer(Arc::new(|_, _| {
                Ok(Some("cleared logins=0 trees=0 ms=1".to_owned()))
            })),
        );
        let state = ServerState {
            manager,
            auth_token: Arc::new(auth_token.to_owned()),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind worker");
        let addr = listener.local_addr().expect("worker addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });
        (dir, format!("http://{addr}"))
    }

    fn make_multi_node_driver(endpoints: Vec<(&str, String)>, auth_token: &str) -> MetalDriver {
        let cfg = MetalDriverConfig {
            endpoints: endpoints
                .into_iter()
                .map(|(name, base_url)| MetalWorkerEndpoint {
                    node_name: name.to_owned(),
                    base_url,
                })
                .collect(),
            discovery: None,
            auth_token: auth_token.to_owned(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-metal").expect("org gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        };
        MetalDriver::new(cfg).expect("driver")
    }

    fn make_mock_r2_store(r2_endpoint: &str) -> crate::ram_blob::RamBlobRuntimeStore {
        let presigner = crate::ram_blob::RamBlobPresigner::new(crate::ram_blob::RamBlobR2Config {
            endpoint: r2_endpoint.to_owned(),
            bucket: "test-metal-snaps".to_owned(),
            region: "auto".to_owned(),
            access_key_id: "test-akid".to_owned(),
            secret_access_key: zeroize::Zeroizing::new("test-secret-never-logged".to_owned()),
        })
        .expect("presigner");
        crate::ram_blob::RamBlobRuntimeStore::new(presigner, Arc::new(InMemoryTransitWrapper))
    }

    #[tokio::test]
    async fn portable_disk_snapshot_local_hit_fast_path_and_cross_node_r2_fallback() {
        let (r2_state, r2_url) = spawn_mock_r2_server().await;
        let r2_store = make_mock_r2_store(&r2_url);

        let (dir0, url0) = spawn_named_worker("metal-node-0", "tok-r2", 32).await;
        let (dir1, url1) = spawn_named_worker("metal-node-1", "tok-r2", 32).await;

        let driver = make_multi_node_driver(
            vec![
                ("metal-node-0", url0.clone()),
                ("metal-node-1", url1.clone()),
            ],
            "tok-r2",
        );
        let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);

        // 1. Create a source VM on node-0 (cordon node-1 briefly so placement is deterministic).
        driver
            .cordon_node("metal-node-1")
            .await
            .expect("cordon node-1");
        let src_opts = claim_opts("env-r2-src", None);
        let src_claim = driver
            .claim_with_details(&placement, &src_opts)
            .await
            .expect("create source VM on node-0");
        assert_eq!(src_claim.node_name.as_deref(), Some("metal-node-0"));
        driver
            .uncordon_node("metal-node-1")
            .await
            .expect("uncordon node-1");

        // Write a recognizable marker into the source VM's sparse disk.
        let src_disk = dir0
            .path()
            .join("vms")
            .join(&src_claim.claim.name)
            .join("disk.raw");
        let marker = b"metal-v2-portable-r2-disk-snapshot-marker-8109";
        {
            use std::os::unix::fs::FileExt as _;
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(&src_disk)
                .expect("open src disk");
            f.write_all_at(marker, 8192).expect("write marker");
            f.sync_all().expect("sync");
        }

        // 2. Capture and promote a kept snapshot on node-0.
        let volume = driver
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
            .expect("source volume");
        driver
            .keep_direct_volume_for(&placement, CaptureKind::Snapshot, "snap-r2-1", &volume, "")
            .await
            .expect("keep capture");
        assert_eq!(
            driver
                .capture_storage_node(&placement, CaptureKind::Snapshot, "snap-r2-1")
                .await
                .expect("storage node")
                .as_deref(),
            Some("metal-node-0")
        );

        // 3. Upload the kept disk snapshot to R2 under Transit DEK custody.
        let kept_name = kept_capture_name(CaptureKind::Snapshot, "snap-r2-1");
        let obj_key =
            crate::ram_blob::DiskSnapshotObjectKey::new("org-metal", "snap-r2-1", &kept_name)
                .expect("object key");
        let upload_grant = r2_store
            .prepare_disk_snapshot_upload(&obj_key, crate::ram_blob::DEFAULT_PRESIGN_TTL, None)
            .await
            .expect("prepare upload grant");
        // Verify Debug redacts secrets.
        let debug_str = format!("{upload_grant:?}");
        assert!(!debug_str.contains(upload_grant.dek_hex.as_str()));
        assert!(!debug_str.contains(upload_grant.presigned_put_url.as_str()));

        let upload_req = UploadCaptureDiskR2Request {
            organization_id: "org-metal".to_owned(),
            presigned_put_url: upload_grant.presigned_put_url.to_string(),
            dek_hex: upload_grant.dek_hex.clone(),
            multipart: None,
            format: None,
            parent_capture_name: None,
        };
        let receipt = driver
            .upload_capture_disk_to_r2(&placement, CaptureKind::Snapshot, "snap-r2-1", &upload_req)
            .await
            .expect("upload to R2")
            .expect("receipt");
        assert_eq!(receipt.node_name, "metal-node-0");
        assert_eq!(r2_state.puts.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 4. Local-hit fast path: originating node-0 is healthy & eligible ->
        //    restores on node-0 with ZERO R2 GET requests!
        let dl_grant = r2_store
            .prepare_disk_snapshot_download(
                &obj_key,
                &upload_grant.wrapped_dek,
                crate::ram_blob::DEFAULT_PRESIGN_TTL,
            )
            .await
            .expect("prepare download grant");
        let mut local_opts = claim_opts("env-r2-local", None);
        local_opts.metal_snapshot_r2_download = Some(MetalSnapshotR2Download {
            presigned_get_url: dl_grant.presigned_get_url.to_string(),
            dek_hex: dl_grant.dek_hex.clone(),
            expected_sha256_hex: Some(receipt.sha256_hex.clone()),
        });
        let local_intent = restore_intent("env-r2-local", "snap-r2-1", CaptureKind::Snapshot, None);
        driver
            .prepare_cold_claim(&placement, &local_intent, &local_opts, None)
            .await
            .expect("prepare local restore");
        let local_created = driver
            .claim_with_details(&placement, &local_opts)
            .await
            .expect("local restore claim");
        assert_eq!(local_created.node_name.as_deref(), Some("metal-node-0"));
        assert_eq!(
            r2_state.gets.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "local-hit fast path must not download from R2"
        );

        // 5. Cross-node R2 fallback when originating node-0 is cordoned ->
        //    hydrates onto node-1 from R2 and boots cleanly with exact disk contents!
        driver
            .cordon_node("metal-node-0")
            .await
            .expect("cordon node-0");
        assert!(
            !driver
                .can_serve_local_capture_restore(
                    &placement,
                    CaptureKind::Snapshot,
                    "snap-r2-1",
                    "org-metal",
                    1_000,
                    1_024,
                    4,
                    false,
                    false,
                )
                .await
                .expect("local check"),
            "cordoned originating node must report cannot serve locally"
        );

        let mut xnode_opts = claim_opts("env-r2-xnode", None);
        xnode_opts.metal_snapshot_r2_download = Some(MetalSnapshotR2Download {
            presigned_get_url: dl_grant.presigned_get_url.to_string(),
            dek_hex: dl_grant.dek_hex.clone(),
            expected_sha256_hex: Some(receipt.sha256_hex.clone()),
        });
        let xnode_intent = restore_intent("env-r2-xnode", "snap-r2-1", CaptureKind::Snapshot, None);
        driver
            .prepare_cold_claim(&placement, &xnode_intent, &xnode_opts, None)
            .await
            .expect("prepare cross-node restore");
        let xnode_created = driver
            .claim_with_details(&placement, &xnode_opts)
            .await
            .expect("cross-node restore claim");
        assert_eq!(xnode_created.node_name.as_deref(), Some("metal-node-1"));
        assert_eq!(
            r2_state.gets.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "cross-node fallback must hydrate from R2 once"
        );

        // Verify exact disk contents hydrated into node-1's VM state.raw!
        let restored_disk = dir1
            .path()
            .join("vms")
            .join(&xnode_created.claim.name)
            .join("vms")
            .join("5ead0001-0000-4000-8000-000000000001")
            .join("disks")
            .join("state.raw");
        {
            use std::os::unix::fs::FileExt as _;
            let f = std::fs::File::open(&restored_disk).expect("open hydrated disk on node-1");
            let mut got = vec![0u8; marker.len()];
            f.read_exact_at(&mut got, 8192).expect("read marker");
            assert_eq!(got, marker);
        }

        // 6. Integrity check: wrong SHA-256 fails closed on a fresh node-2!
        let (_dir2, url2) = spawn_named_worker("metal-node-2", "tok-r2", 32).await;
        let driver_bad = make_multi_node_driver(vec![("metal-node-2", url2.clone())], "tok-r2");
        let mut bad_opts = claim_opts("env-r2-badsha", None);
        bad_opts.metal_snapshot_r2_download = Some(MetalSnapshotR2Download {
            presigned_get_url: dl_grant.presigned_get_url.to_string(),
            dek_hex: dl_grant.dek_hex.clone(),
            expected_sha256_hex: Some("0".repeat(64)),
        });
        let bad_intent = restore_intent("env-r2-badsha", "snap-r2-1", CaptureKind::Snapshot, None);
        driver_bad
            .prepare_cold_claim(&placement, &bad_intent, &bad_opts, None)
            .await
            .expect("prepare bad sha");
        driver_bad
            .claim_with_details(&placement, &bad_opts)
            .await
            .expect_err("corrupted SHA-256 must fail closed");

        // 7. Originating node DOWN/unreachable: fresh driver with dead node-0
        //    and healthy node-2 still hydrates from R2 cleanly!
        let dead_url = "http://127.0.0.1:1".to_owned();
        let driver_down = make_multi_node_driver(
            vec![("metal-node-0", dead_url), ("metal-node-2", url2)],
            "tok-r2",
        );
        let mut down_opts = claim_opts("env-r2-down", None);
        down_opts.metal_snapshot_r2_download = Some(MetalSnapshotR2Download {
            presigned_get_url: dl_grant.presigned_get_url.to_string(),
            dek_hex: dl_grant.dek_hex.clone(),
            expected_sha256_hex: Some(receipt.sha256_hex.clone()),
        });
        let down_intent = restore_intent("env-r2-down", "snap-r2-1", CaptureKind::Snapshot, None);
        driver_down
            .prepare_cold_claim(&placement, &down_intent, &down_opts, None)
            .await
            .expect("prepare down restore");
        let down_created = driver_down
            .claim_with_details(&placement, &down_opts)
            .await
            .expect("restore succeeds on node-2 even when originating node-0 is down");
        assert_eq!(down_created.node_name.as_deref(), Some("metal-node-2"));

        // 8. Delete cleanup: deletes local captures on reachable nodes (tolerating
        //    down node-0) and removes the R2 object cleanly!
        driver_down
            .delete_capture_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-r2-1",
                KeptSnapshot::Delete,
                Duration::from_secs(5),
            )
            .await
            .expect("delete capture tolerating down node");
        r2_store
            .delete_object_key(obj_key.as_str())
            .await
            .expect("delete R2 object");
        assert_eq!(
            r2_state.deletes.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(r2_state.objects.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn portable_disk_snapshot_falls_back_to_r2_when_origin_node_is_full() {
        let (r2_state, r2_url) = spawn_mock_r2_server().await;
        let r2_store = make_mock_r2_store(&r2_url);

        // node-0 has max_vms = 1 (occupied by the source VM itself -> full!).
        let (_dir0, url0) = spawn_named_worker("metal-full-0", "tok-full", 1).await;
        let (_dir1, url1) = spawn_named_worker("metal-full-1", "tok-full", 8).await;

        let driver = make_multi_node_driver(
            vec![("metal-full-0", url0), ("metal-full-1", url1)],
            "tok-full",
        );
        let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);

        driver
            .cordon_node("metal-full-1")
            .await
            .expect("cordon node-1");
        let src_claim = driver
            .claim_with_details(&placement, &claim_opts("env-full-src", None))
            .await
            .expect("create source VM filling node-0");
        assert_eq!(src_claim.node_name.as_deref(), Some("metal-full-0"));
        driver
            .uncordon_node("metal-full-1")
            .await
            .expect("uncordon node-1");

        let volume = driver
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
            .expect("source volume");
        driver
            .keep_direct_volume_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-full-1",
                &volume,
                "",
            )
            .await
            .expect("keep capture");

        let kept_name = kept_capture_name(CaptureKind::Snapshot, "snap-full-1");
        let obj_key =
            crate::ram_blob::DiskSnapshotObjectKey::new("org-metal", "snap-full-1", &kept_name)
                .expect("object key");
        let upload_grant = r2_store
            .prepare_disk_snapshot_upload(&obj_key, crate::ram_blob::DEFAULT_PRESIGN_TTL, None)
            .await
            .expect("prepare upload");
        let receipt = driver
            .upload_capture_disk_to_r2(
                &placement,
                CaptureKind::Snapshot,
                "snap-full-1",
                &UploadCaptureDiskR2Request {
                    organization_id: "org-metal".to_owned(),
                    presigned_put_url: upload_grant.presigned_put_url.to_string(),
                    dek_hex: upload_grant.dek_hex.clone(),
                    multipart: None,
                    format: None,
                    parent_capture_name: None,
                },
            )
            .await
            .expect("upload")
            .expect("receipt");
        let dl_grant = r2_store
            .prepare_disk_snapshot_download(
                &obj_key,
                &upload_grant.wrapped_dek,
                crate::ram_blob::DEFAULT_PRESIGN_TTL,
            )
            .await
            .expect("prepare download");

        // node-0 is full (1/1 VMs); restore must hydrate from R2 onto node-1!
        let mut dst_opts = claim_opts("env-full-dst", None);
        dst_opts.metal_snapshot_r2_download = Some(MetalSnapshotR2Download {
            presigned_get_url: dl_grant.presigned_get_url.to_string(),
            dek_hex: dl_grant.dek_hex.clone(),
            expected_sha256_hex: Some(receipt.sha256_hex),
        });
        let dst_intent = restore_intent("env-full-dst", "snap-full-1", CaptureKind::Snapshot, None);
        driver
            .prepare_cold_claim(&placement, &dst_intent, &dst_opts, None)
            .await
            .expect("prepare restore");
        let created = driver
            .claim_with_details(&placement, &dst_opts)
            .await
            .expect("restore must fall back to node-1 via R2 when node-0 is full");
        assert_eq!(created.node_name.as_deref(), Some("metal-full-1"));
        assert_eq!(r2_state.gets.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn metal_create_capture_caches_record_for_zero_hop_wait_and_storage_node() {
        let (_dir, url) = spawn_named_worker("metal-cache-node", "tok-cache", 4).await;
        let driver = make_multi_node_driver(vec![("metal-cache-node", url)], "tok-cache");
        let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
        let claim = driver
            .claim_with_details(&placement, &claim_opts("env-cache-src", None))
            .await
            .expect("create source VM");
        let volume = driver
            .volume(
                &placement,
                &VolumeRef {
                    claim_name: claim.claim.name.clone(),
                    claim_uid: claim.claim.uid.clone(),
                    recorded_pvc_name: None,
                    recorded_pvc_uid: None,
                },
            )
            .await
            .expect("source volume");

        let outcome = driver
            .keep_direct_volume_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-cache-1",
                &volume,
                "",
            )
            .await
            .expect("direct keep capture");
        assert_eq!(outcome, SnapshotCreateOutcome::Created);

        let kept_name = kept_capture_name(CaptureKind::Snapshot, "snap-cache-1");
        let cached = driver
            .cached_capture_record(&kept_name)
            .expect("POST /v1/captures must populate capture_record_cache");
        assert_eq!(cached.stage, CaptureStageKind::Kept);
        assert_eq!(cached.node_name, "metal-cache-node");

        let wait_size = driver
            .wait_snapshot_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-cache-1",
                CaptureStage::Kept,
                Duration::from_secs(5),
            )
            .await
            .expect("wait_snapshot served from cache");
        assert_eq!(wait_size, cached.size_bytes.to_string());

        let node = driver
            .capture_storage_node(&placement, CaptureKind::Snapshot, "snap-cache-1")
            .await
            .expect("capture_storage_node served from cache");
        assert_eq!(node.as_deref(), Some("metal-cache-node"));

        driver
            .delete_capture_for(
                &placement,
                CaptureKind::Snapshot,
                "snap-cache-1",
                KeptSnapshot::Delete,
                Duration::from_secs(5),
            )
            .await
            .expect("delete capture");
        assert!(
            driver.cached_capture_record(&kept_name).is_none(),
            "delete_capture must evict capture_record_cache"
        );
    }
}
