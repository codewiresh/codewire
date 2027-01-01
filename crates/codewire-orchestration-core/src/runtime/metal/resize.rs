//! `MetalDriver` implementations of [`RuntimeResize`](super::RuntimeResize),
//! [`RuntimeStorage`](super::RuntimeStorage), and UID-fenced member
//! replacement (`replace_member` / `wait_replacement`) (#8550).

use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_types::types::{
    GrowDiskRequest, GrowDiskResponse, ReplaceVmRequest, ReplaceVmResponse, ReplaceVmStatus,
    ResizeVmRequest, SetDesiredSizeRequest, VmPhase, VmRecord,
};

use super::{
    FailedLiveResize, Incarnation, MemberReplacement, MetalDriver, MetalTraceExt as _, ResizeState,
    VolumeGrowth, VolumeIdentity, VolumeRef,
};
use crate::runtime::PodResizeInfeasible;
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;

const METAL_POLL_INTERVAL: Duration = Duration::from_millis(100);

fn millicores_to_vcpus(cpu_millicores: i32) -> anyhow::Result<u32> {
    anyhow::ensure!(
        cpu_millicores > 0,
        "workspace CPU must be greater than zero"
    );
    u32::try_from((cpu_millicores.max(1_000) + 999) / 1_000)
        .map_err(|_| anyhow!("workspace CPU {cpu_millicores}m out of range"))
}

fn memory_mb_to_mib(memory_mb: i32) -> anyhow::Result<u32> {
    anyhow::ensure!(memory_mb > 0, "workspace memory must be greater than zero");
    u32::try_from(memory_mb).map_err(|_| anyhow!("workspace memory {memory_mb} MiB out of range"))
}

fn disk_gb_to_gib(disk_gb: i32) -> anyhow::Result<u32> {
    anyhow::ensure!(disk_gb > 0, "workspace disk must be greater than zero");
    u32::try_from(disk_gb).map_err(|_| anyhow!("workspace disk {disk_gb} GiB out of range"))
}

fn record_to_resize_state(rec: &VmRecord) -> ResizeState {
    let (live_resize_compatible, incompatibility_reason) = if rec.confidential {
        (
            false,
            Some("confidential SEV-SNP VMs require restart to change resources".into()),
        )
    } else if rec.phase != VmPhase::Running {
        (
            false,
            Some(format!(
                "metal VM is in phase {}; must be running for live resize",
                rec.phase.as_str()
            )),
        )
    } else {
        (true, None)
    };
    ResizeState {
        identity: Incarnation {
            name: rec.vm_id.clone(),
            uid: rec.pod_uid().to_owned(),
        },
        runtime_class_name: RUNTIME_PROFILE_METAL_V2.to_owned(),
        restart_count: 0,
        live_resize_compatible,
        incompatibility_reason,
    }
}

fn verify_volume_anchor(volume: &VolumeRef, rec: &VmRecord) -> anyhow::Result<()> {
    if !volume.claim_uid.trim().is_empty() && rec.claim_uid != volume.claim_uid {
        bail!(
            "metal VM {} claim UID mismatch: expected {}, got {}",
            rec.vm_id,
            volume.claim_uid,
            rec.claim_uid
        );
    }
    if let Some(recorded_uid) = volume.recorded_pvc_uid.as_deref()
        && !recorded_uid.trim().is_empty()
        && rec.claim_uid != recorded_uid
    {
        bail!(
            "metal VM {} volume UID mismatch: expected {}, got {}",
            rec.vm_id,
            recorded_uid,
            rec.claim_uid
        );
    }
    Ok(())
}

fn resolve_volume_vm_id(volume: &VolumeRef) -> anyhow::Result<&str> {
    if !volume.claim_name.trim().is_empty() {
        Ok(volume.claim_name.as_str())
    } else if let Some(recorded) = volume
        .recorded_pvc_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Ok(recorded)
    } else {
        bail!("metal volume lookup requires claim_name or recorded_pvc_name")
    }
}

fn record_to_volume_identity(rec: &VmRecord) -> VolumeIdentity {
    let applied_gib = rec.resources.disk_gib;
    let requested_gib = rec
        .desired_resources
        .map_or(applied_gib, |desired| desired.disk_gib.max(applied_gib));
    VolumeIdentity {
        pvc_name: rec.vm_id.clone(),
        pvc_uid: rec.claim_uid.clone(),
        storage_class_name: super::snapshots::METAL_V2_STORAGE_CLASS.to_owned(),
        requested_disk_gb: i32::try_from(requested_gib).unwrap_or(i32::MAX),
        applied_disk_gb: Some(i32::try_from(applied_gib).unwrap_or(i32::MAX)),
        filesystem_resize_pending: requested_gib > applied_gib,
        expansion_allowed: !rec.confidential,
        raw_block: false,
        confidential: rec.confidential,
    }
}

impl MetalDriver {
    pub(super) async fn resize_state_impl(
        &self,
        environment_id: &str,
    ) -> anyhow::Result<ResizeState> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let (_, rec) = self
            .find_vm(&vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        Ok(record_to_resize_state(&rec))
    }

    pub(super) async fn set_desired_size_impl(
        &self,
        environment_id: &str,
        cpu_millicores: i32,
        memory_mb: i32,
        disk_gb: i32,
    ) -> anyhow::Result<()> {
        let vcpus = millicores_to_vcpus(cpu_millicores)?;
        let memory_mib = memory_mb_to_mib(memory_mb)?;
        let disk_gib = disk_gb_to_gib(disk_gb)?;
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let (node_name, _) = self
            .find_vm(&vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/desired-size",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&SetDesiredSizeRequest {
                vcpus,
                memory_mib,
                disk_gib,
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("POST {url} returned {status}: {body}");
        }
        let _: VmRecord = resp.json().await.with_context(|| format!("decode {url}"))?;
        Ok(())
    }

    pub(super) async fn resize_in_place_impl(
        &self,
        environment_id: &str,
        member_uid: &str,
        cpu_millicores: i32,
        memory_mb: i32,
        timeout: Duration,
    ) -> anyhow::Result<ResizeState> {
        anyhow::ensure!(
            !member_uid.trim().is_empty(),
            "expected workspace member UID is required"
        );
        let vcpus = millicores_to_vcpus(cpu_millicores)?;
        let memory_mib = memory_mb_to_mib(memory_mb)?;
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let (node_name, _) = self
            .find_vm(&vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/resize",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .post(&url)
            .timeout(timeout.max(self.config.request_timeout))
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&ResizeVmRequest {
                vcpus,
                memory_mib,
                expected_incarnation_uid: Some(member_uid.to_owned()),
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            let body = resp.text().await.unwrap_or_default();
            return Err(PodResizeInfeasible(body).into());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("POST {url} returned {status}: {body}");
        }
        let rec: VmRecord = resp.json().await.with_context(|| format!("decode {url}"))?;
        if rec.pod_uid() != member_uid {
            bail!(
                "metal VM {vm_id} was replaced during live resize: expected UID {member_uid}, got {}",
                rec.pod_uid()
            );
        }
        Ok(record_to_resize_state(&rec))
    }

    pub(super) async fn settle_failed_resize_impl(
        &self,
        environment_id: &str,
        member_uid: &str,
        previous: (i32, i32),
        requested: (i32, i32),
        timeout: Duration,
    ) -> FailedLiveResize {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let rec = match self.find_vm(&vm_id).await {
            Ok(Some((_, rec))) => rec,
            Ok(None) => {
                return FailedLiveResize::Unknown(format!("metal VM {vm_id} no longer exists"));
            }
            Err(err) => return FailedLiveResize::Unknown(format!("{err:#}")),
        };
        if rec.pod_uid() != member_uid {
            return FailedLiveResize::Unknown(format!(
                "metal VM {vm_id} was replaced (expected UID {member_uid}, got {})",
                rec.pod_uid()
            ));
        }
        if rec.phase == VmPhase::Terminated {
            return FailedLiveResize::Unknown(format!("metal VM {vm_id} is terminated"));
        }
        let (Ok(prev_vcpus), Ok(prev_mem)) = (
            millicores_to_vcpus(previous.0),
            memory_mb_to_mib(previous.1),
        ) else {
            return FailedLiveResize::Unknown("invalid previous compute resources".into());
        };
        let (Ok(req_vcpus), Ok(req_mem)) = (
            millicores_to_vcpus(requested.0),
            memory_mb_to_mib(requested.1),
        ) else {
            return FailedLiveResize::Unknown("invalid requested compute resources".into());
        };
        if rec.resources.vcpus == req_vcpus && rec.resources.memory_mib == req_mem {
            return FailedLiveResize::Applied;
        }
        if rec.resources.vcpus == prev_vcpus && rec.resources.memory_mib == prev_mem {
            return FailedLiveResize::Settled;
        }
        match self
            .resize_in_place_impl(environment_id, member_uid, previous.0, previous.1, timeout)
            .await
        {
            Ok(_) => FailedLiveResize::Settled,
            Err(err) => FailedLiveResize::Unknown(format!(
                "restoring previous resources on metal VM {vm_id} failed: {err:#}"
            )),
        }
    }

    pub(super) async fn volume_impl(&self, volume: &VolumeRef) -> anyhow::Result<VolumeIdentity> {
        let vm_id = resolve_volume_vm_id(volume)?;
        let (_, rec) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found for volume lookup"))?;
        verify_volume_anchor(volume, &rec)?;
        Ok(record_to_volume_identity(&rec))
    }

    pub(super) async fn check_volume_growth_impl(
        &self,
        volume: &VolumeRef,
        disk_gb: i32,
    ) -> anyhow::Result<VolumeIdentity> {
        let target_gib = disk_gb_to_gib(disk_gb)?;
        let identity = self.volume_impl(volume).await?;
        if identity.confidential {
            bail!("confidential SEV-SNP workspace volumes cannot be grown");
        }
        let current_gb = identity
            .applied_disk_gb
            .unwrap_or(identity.requested_disk_gb)
            .max(identity.requested_disk_gb);
        if i32::try_from(target_gib).unwrap_or(i32::MAX) < current_gb {
            bail!("workspace disk cannot be shrunk from {current_gb} GiB to {target_gib} GiB");
        }
        Ok(identity)
    }

    pub(super) async fn grow_volume_impl(
        &self,
        volume: &VolumeRef,
        disk_gb: i32,
    ) -> anyhow::Result<()> {
        let disk_gib = disk_gb_to_gib(disk_gb)?;
        let vm_id = resolve_volume_vm_id(volume)?;
        let (node_name, rec) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        verify_volume_anchor(volume, &rec)?;
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{}/grow-disk",
            ep.base_url.trim_end_matches('/'),
            rec.vm_id
        );
        let expected_claim_uid =
            (!volume.claim_uid.trim().is_empty()).then(|| volume.claim_uid.clone());
        let resp = self
            .control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&GrowDiskRequest {
                disk_gib,
                expected_claim_uid,
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("POST {url} returned {status}: {body}");
        }
        let _: GrowDiskResponse = resp.json().await.with_context(|| format!("decode {url}"))?;
        Ok(())
    }

    pub(super) async fn wait_volume_growth_impl(
        &self,
        volume: &VolumeRef,
        disk_gb: i32,
        _timeout: Duration,
    ) -> anyhow::Result<VolumeGrowth> {
        let target_gib = disk_gb_to_gib(disk_gb)?;
        let vm_id = resolve_volume_vm_id(volume)?;
        let (_, rec) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        verify_volume_anchor(volume, &rec)?;
        if rec.resources.disk_gib >= target_gib {
            return Ok(VolumeGrowth::Applied);
        }
        if rec
            .desired_resources
            .is_some_and(|desired| desired.disk_gib >= target_gib)
        {
            return Ok(VolumeGrowth::RequiresPodRestart);
        }
        bail!(
            "metal VM {} disk growth to {target_gib} GiB was not recorded (current {} GiB)",
            rec.vm_id,
            rec.resources.disk_gib
        )
    }

    pub(super) async fn wait_volume_capacity_impl(
        &self,
        volume: &VolumeRef,
        disk_gb: i32,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let target_gib = disk_gb_to_gib(disk_gb)?;
        let vm_id = resolve_volume_vm_id(volume)?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some((_, rec)) = self.find_vm(vm_id).await? {
                verify_volume_anchor(volume, &rec)?;
                if rec.resources.disk_gib >= target_gib {
                    return Ok(());
                }
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "timeout waiting for metal VM {vm_id} disk capacity to reach {target_gib} GiB"
                );
            }
            tokio::time::sleep(METAL_POLL_INTERVAL).await;
        }
    }

    pub(super) async fn replace_member_impl(
        &self,
        environment_id: &str,
        member: &Incarnation,
        support_image: &str,
    ) -> anyhow::Result<MemberReplacement> {
        anyhow::ensure!(!member.name.trim().is_empty(), "member name is required");
        anyhow::ensure!(!member.uid.trim().is_empty(), "member UID is required");

        let vm_id = if member.name.trim().is_empty() {
            self.resolve_vm_id_for_env(environment_id).await
        } else {
            member.name.clone()
        };
        let Some((node_name, rec)) = self.find_vm(&vm_id).await? else {
            return Ok(MemberReplacement::AlreadyReplaced);
        };
        if rec.pod_uid() != member.uid {
            return Ok(MemberReplacement::AlreadyReplaced);
        }
        if rec.confidential {
            bail!("VM member replacement is forbidden for confidential SEV-SNP VMs");
        }

        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/replace?async=true",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&ReplaceVmRequest {
                expected_incarnation_uid: member.uid.clone(),
                support_image: (!support_image.trim().is_empty()).then(|| support_image.to_owned()),
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(MemberReplacement::AlreadyReplaced);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("POST {url} returned {status}: {body}");
        }
        let decoded: ReplaceVmResponse =
            resp.json().await.with_context(|| format!("decode {url}"))?;
        self.invalidate_verified_claim(&vm_id);
        Ok(match decoded.status {
            ReplaceVmStatus::Replaced => MemberReplacement::Replaced,
            ReplaceVmStatus::AlreadyReplaced => MemberReplacement::AlreadyReplaced,
        })
    }

    pub(super) async fn wait_replacement_impl(
        &self,
        previous: &Incarnation,
        timeout: Duration,
    ) -> anyhow::Result<Incarnation> {
        anyhow::ensure!(
            !previous.name.trim().is_empty(),
            "previous member name is required"
        );
        anyhow::ensure!(
            !previous.uid.trim().is_empty(),
            "previous member UID is required"
        );

        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some((_, rec)) = self.find_vm(&previous.name).await? {
                let uid = rec.pod_uid().to_owned();
                if rec.phase == VmPhase::Running && !uid.is_empty() && uid != previous.uid {
                    return Ok(Incarnation {
                        name: rec.vm_id,
                        uid,
                    });
                }
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("timeout waiting for replacement metal VM {}", previous.name);
            }
            tokio::time::sleep(METAL_POLL_INTERVAL).await;
        }
    }
}
