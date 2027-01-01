//! Host-side telemetry retrieval and anti-abuse containment (`throttle` /
//! `quarantine` / `unquarantine`) client methods on [`MetalDriver`] (#8552).

use anyhow::{Context as _, bail};
use codewire_metal_types::telemetry::{
    QuarantineVmRequest, QuarantineVmResponse, ThrottleVmRequest, ThrottleVmResponse,
    UnquarantineVmRequest, VmTelemetrySnapshot,
};

use super::MetalDriver;
use super::MetalTraceExt as _;
use super::anti_abuse::{AbuseScoreInput, AbuseVerdict, AntiAbuseScorer, ContainmentAction};

impl MetalDriver {
    /// Poll fresh host-side cgroup v2, PSI, Cloud Hypervisor `vm.counters`, and
    /// TAP drop telemetry for one `metal-v2` sandbox.
    pub async fn fetch_vm_telemetry(
        &self,
        environment_id: &str,
    ) -> anyhow::Result<VmTelemetrySnapshot> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let Some((node_name, _)) = self.find_vm(&vm_id).await? else {
            bail!("metal-v2 VM {vm_id} not found on any active worker");
        };
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow::anyhow!("metal-v2 worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/telemetry",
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
        resp.json().await.with_context(|| format!("decode {url}"))
    }

    /// Fetch host-side telemetry snapshots for all VMs on `node_name`.
    pub async fn list_node_telemetry(
        &self,
        node_name: &str,
    ) -> anyhow::Result<Vec<VmTelemetrySnapshot>> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow::anyhow!("unknown metal-v2 worker node {node_name:?}"))?;
        let url = format!("{}/v1/telemetry", ep.base_url.trim_end_matches('/'));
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
        resp.json().await.with_context(|| format!("decode {url}"))
    }

    /// Fetch host-side telemetry snapshots across every configured `metal-v2`
    /// worker node, skipping unreachable nodes with a warning so one degraded
    /// worker never blinds telemetry or containment for healthy nodes.
    pub async fn list_all_telemetry(&self) -> Vec<VmTelemetrySnapshot> {
        let active = self.endpoints.all_endpoints();
        let futs = active.into_iter().map(|ep| async move {
            let node_name = ep.node_name;
            let res = self.list_node_telemetry(&node_name).await;
            (node_name, res)
        });
        let results = futures::future::join_all(futs).await;
        let mut all = Vec::new();
        for (node_name, outcome) in results {
            match outcome {
                Ok(mut snaps) => all.append(&mut snaps),
                Err(error) => {
                    tracing::warn!(
                        node = %node_name,
                        %error,
                        "metal-v2 telemetry poll failed for worker node"
                    );
                }
            }
        }
        all.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
        all
    }

    /// Apply host-enforced live cgroup v2 `cpu.max` throttling (or restore
    /// `100%` quota) on a `metal-v2` sandbox.
    pub async fn throttle_vm(
        &self,
        environment_id: &str,
        req: ThrottleVmRequest,
    ) -> anyhow::Result<ThrottleVmResponse> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let Some((node_name, _)) = self.find_vm(&vm_id).await? else {
            bail!("metal-v2 VM {vm_id} not found on any active worker");
        };
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow::anyhow!("metal-v2 worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/throttle",
            ep.base_url.trim_end_matches('/')
        );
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
        resp.json().await.with_context(|| format!("decode {url}"))
    }

    /// Apply host-enforced quarantine containment (TAP eBPF lockdown, `vm.pause`,
    /// optional forensic snapshot) on a `metal-v2` sandbox.
    pub async fn quarantine_vm(
        &self,
        environment_id: &str,
        req: QuarantineVmRequest,
    ) -> anyhow::Result<QuarantineVmResponse> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let Some((node_name, _)) = self.find_vm(&vm_id).await? else {
            bail!("metal-v2 VM {vm_id} not found on any active worker");
        };
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow::anyhow!("metal-v2 worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/quarantine",
            ep.base_url.trim_end_matches('/')
        );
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
        let quarantined: QuarantineVmResponse =
            resp.json().await.with_context(|| format!("decode {url}"))?;
        self.invalidate_verified_claim(&vm_id);
        Ok(quarantined)
    }

    /// Lift host-enforced quarantine on a `metal-v2` sandbox.
    pub async fn unquarantine_vm(
        &self,
        environment_id: &str,
        req: UnquarantineVmRequest,
    ) -> anyhow::Result<QuarantineVmResponse> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let Some((node_name, _)) = self.find_vm(&vm_id).await? else {
            bail!("metal-v2 VM {vm_id} not found on any active worker");
        };
        let ep = self
            .endpoints
            .get(&node_name)
            .ok_or_else(|| anyhow::anyhow!("metal-v2 worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/unquarantine",
            ep.base_url.trim_end_matches('/')
        );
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
        let unquarantined: QuarantineVmResponse =
            resp.json().await.with_context(|| format!("decode {url}"))?;
        self.invalidate_verified_claim(&vm_id);
        Ok(unquarantined)
    }

    /// Score correlated host-side telemetry + egress signals and execute the
    /// resulting containment action (`throttle` or `quarantine`) when policy
    /// enforcement is enabled.
    pub async fn evaluate_and_contain_vm(
        &self,
        environment_id: &str,
        scorer: &AntiAbuseScorer,
        input: &AbuseScoreInput,
    ) -> anyhow::Result<AbuseVerdict> {
        let verdict = scorer.evaluate(input);
        match verdict.effective_action {
            ContainmentAction::None | ContainmentAction::ObserveAlert => {}
            ContainmentAction::Throttle { cpu_quota_percent } => {
                let reason = format!(
                    "anti-abuse score={} reasons={:?}",
                    verdict.score, verdict.reasons
                );
                let _ = self
                    .throttle_vm(
                        environment_id,
                        ThrottleVmRequest {
                            cpu_quota_percent,
                            reason: Some(reason),
                        },
                    )
                    .await?;
            }
            ContainmentAction::Quarantine {
                pause_vm,
                lock_tap,
                capture_forensic_snapshot,
            } => {
                let reason = format!(
                    "anti-abuse score={} reasons={:?}",
                    verdict.score, verdict.reasons
                );
                let _ = self
                    .quarantine_vm(
                        environment_id,
                        QuarantineVmRequest {
                            pause_vm,
                            lock_tap,
                            capture_forensic_snapshot,
                            snapshot_id: None,
                            reason: Some(reason),
                        },
                    )
                    .await?;
            }
        }
        Ok(verdict)
    }
}
