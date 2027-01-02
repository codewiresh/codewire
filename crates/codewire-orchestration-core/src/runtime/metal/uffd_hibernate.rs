//! Live Metal V2 R2 UFFD hibernate and cross-host wake orchestration for
//! [`MetalDriver`] (#8538, #8539, #8109).
//!
//! Wires `cw-metal-worker`'s sparse snapshot (`POST /v1/vms/{id}/snapshot`),
//! AEAD R2 chunk upload (`POST /v1/snapshots/{id}/upload-r2`), and
//! `LaunchMode::UffdLazyWake` (`POST /v1/vms`) RPCs into the live Metal V2
//! hibernate/wake lifecycle:
//! - Strictly gated behind `CW_METAL_R2_GATEWAY_URL` (`r2_uffd_enabled()`):
//!   when unconfigured, callers receive [`MetalUffdHibernateOutcome::Unconfigured`]
//!   / [`MetalUffdWakeOutcome::UnconfiguredOrNoSnapshot`] and fall back cleanly
//!   to local hibernate/restore.
//! - Confidential SEV-SNP VMs and disallowed organizations are unconditionally
//!   refused fail-closed before any suspend, snapshot, upload, or UFFD wake RPC
//!   is dispatched.
//! - Per-hibernate AES-256-GCM DEKs are generated from OS CSPRNG, held in
//!   [`zeroize::Zeroizing`] memory, redacted from `Debug`, and cleared on wake
//!   or teardown.

use std::sync::PoisonError;
use std::time::Duration;

use anyhow::{Context as _, anyhow};
use codewire_metal_types::types::{
    SnapshotVmRequest, SnapshotVmResponse, VmPhase, VmResources, validate_vm_id,
};
use codewire_metal_types::uffd::ChunkManifest;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::MetalDriver;
use super::MetalTraceExt as _;
use super::sleep::DIRECT_SLEEP_HTTP_TIMEOUT;
use super::uffd_wake::{
    UffdLazyWakeReceipt, UffdLazyWakeRequest, UploadSnapshotR2Params, UploadSnapshotR2Response,
};

/// Per-request timeout for `POST /v1/vms/{vm_id}/snapshot` during R2 hibernate.
const UFFD_SNAPSHOT_HTTP_TIMEOUT: Duration = Duration::from_secs(120);

/// Request to hibernate a running `metal-v2` VM by capturing a sparse indexed
/// snapshot and streaming its AEAD-encrypted RAM chunks to R2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetalUffdHibernateRequest {
    pub environment_id: String,
    pub organization_id: String,
    pub operation_generation: i64,
    /// Optional R2 bucket/key prefix. Defaults to
    /// `metal-v2/uffd/{organization_id}/{environment_id}` when `None`.
    pub key_prefix: Option<String>,
}

/// Verifiable receipt returned when a `metal-v2` VM's sparse snapshot has been
/// encrypted and uploaded to R2 for subsequent cross-host UFFD lazy wake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetalUffdHibernateReceipt {
    pub vm_id: String,
    pub environment_id: String,
    pub organization_id: String,
    pub snapshot_id: String,
    pub source_node: String,
    pub key_prefix: String,
    pub manifest: ChunkManifest,
    pub uploaded_chunks: usize,
    pub total_ciphertext_bytes: u64,
    pub resources: VmResources,
}

/// Outcome of attempting to hibernate a `metal-v2` VM via R2 UFFD snapshot
/// upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetalUffdHibernateOutcome {
    /// `CW_METAL_R2_GATEWAY_URL` is not configured; fall back cleanly to local
    /// hibernate/stop.
    Unconfigured,
    /// Target VM was not found on any configured metal worker.
    NotFound,
    /// Confidential SEV-SNP VM, organization mismatch, or disallowed org:
    /// unconditionally refused fail-closed.
    Forbidden { reason: String },
    /// Sparse snapshot captured and uploaded to R2; staged for subsequent
    /// cross-host UFFD lazy wake.
    Uploaded(Box<MetalUffdHibernateReceipt>),
    /// Snapshot capture or R2 upload did not complete; fall back cleanly to
    /// local hibernate/stop.
    Fallback { reason: String },
}

/// Request to wake a hibernated `metal-v2` VM from its staged R2 UFFD snapshot
/// via `LaunchMode::UffdLazyWake`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetalUffdWakeRequest {
    pub environment_id: String,
    pub organization_id: String,
    pub operation_generation: i64,
    /// Optional explicit target metal worker node. When `None`, prefers a
    /// healthy worker other than the hibernate source node (cross-host wake).
    pub target_node_name: Option<String>,
    pub image_digest: Option<String>,
    pub claim_name_override: Option<String>,
}

/// Outcome of attempting to wake a hibernated `metal-v2` VM via R2 UFFD lazy
/// paging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetalUffdWakeOutcome {
    /// `CW_METAL_R2_GATEWAY_URL` is not configured or no R2 UFFD hibernate
    /// snapshot is staged for this environment; fall back cleanly to local
    /// `scale_up`.
    UnconfiguredOrNoSnapshot,
    /// Confidential SEV-SNP VM, organization mismatch, or disallowed org:
    /// unconditionally refused fail-closed.
    Forbidden { reason: String },
    /// VM launched via `LaunchMode::UffdLazyWake` and ready for demand paging.
    Woken(Box<UffdLazyWakeReceipt>),
    /// UFFD lazy wake failed; fall back cleanly to local `scale_up`/cold boot.
    Fallback { reason: String },
}

/// Staged R2 UFFD hibernate metadata held in memory by [`MetalDriver`] between
/// hibernate and wake. DEK material is zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub(super) struct StagedUffdHibernate {
    pub(super) vm_id: String,
    pub(super) organization_id: String,
    pub(super) snapshot_id: String,
    pub(super) source_node: String,
    pub(super) resources: VmResources,
    pub(super) upload: UploadSnapshotR2Response,
    pub(super) dek_hex: Zeroizing<String>,
    pub(super) image_digest: Option<String>,
    pub(super) dedicated_cpu: bool,
}

impl std::fmt::Debug for StagedUffdHibernate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedUffdHibernate")
            .field("vm_id", &self.vm_id)
            .field("organization_id", &self.organization_id)
            .field("snapshot_id", &self.snapshot_id)
            .field("source_node", &self.source_node)
            .field("resources", &self.resources)
            .field("uploaded_chunks", &self.upload.uploaded_chunks)
            .field("dek_hex", &"[REDACTED]")
            .field("image_digest", &self.image_digest)
            .finish()
    }
}

fn generate_r2_dek_hex() -> anyhow::Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut raw[..]).map_err(|err| anyhow!("CSPRNG DEK generation failed: {err}"))?;
    let mut hex = String::with_capacity(64);
    for byte in raw.iter() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(Zeroizing::new(hex))
}

/// Build a valid `cw-metal-worker` snapshot ID (`1..=64` ASCII `[A-Za-z0-9_-]`,
/// starting with alphanumeric) for a Metal V2 hibernate snapshot.
fn make_hibernate_snapshot_id(environment_id: &str, operation_generation: i64) -> String {
    let suffix = Uuid::new_v4().simple().to_string();
    let short_suffix = &suffix[..8];
    let generation = u64::try_from(operation_generation).unwrap_or(0);
    let sanitized_env: String = environment_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let prefix = format!("hib-{generation}-");
    let max_env_len = 64usize.saturating_sub(prefix.len() + 1 + short_suffix.len());
    let env_part = if sanitized_env.len() > max_env_len {
        &sanitized_env[..max_env_len]
    } else {
        sanitized_env.as_str()
    };
    let candidate = if env_part.is_empty() {
        format!("{prefix}{short_suffix}")
    } else {
        format!("{prefix}{env_part}-{short_suffix}")
    };
    if validate_vm_id(&candidate).is_ok() {
        candidate
    } else {
        format!("hib-{generation}-{short_suffix}")
    }
}

/// Build a fresh incarnation VM ID (`<= 64` ASCII chars) when waking via UFFD
/// so the woken incarnation gets its own epoch-1 overlay route and never
/// collides with the prior stopped VM on either the same node or another node.
fn make_uffd_incarnation_vm_id(environment_id: &str, operation_generation: i64) -> String {
    let suffix = Uuid::new_v4().simple().to_string();
    let short_suffix = &suffix[..6];
    let generation = u64::try_from(operation_generation).unwrap_or(0);
    let tail = format!("-u{generation}-{short_suffix}");
    let sanitized_env: String = environment_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let prefix = "sandbox-";
    let max_env_len = 64usize.saturating_sub(prefix.len() + tail.len());
    let env_part = if sanitized_env.len() > max_env_len {
        &sanitized_env[..max_env_len]
    } else {
        sanitized_env.as_str()
    };
    let candidate = format!("{prefix}{env_part}{tail}");
    if validate_vm_id(&candidate).is_ok() {
        candidate
    } else {
        format!("sandbox-u{generation}-{short_suffix}")
    }
}

impl MetalDriver {
    /// Remove any staged R2 UFFD hibernate metadata for `environment_id`.
    pub(super) fn forget_hibernated_uffd(&self, environment_id: &str) {
        self.hibernated_uffd
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(environment_id);
    }

    /// Capture a sparse indexed snapshot on the owning `cw-metal-worker` and
    /// upload its AEAD-encrypted RAM chunks to the configured R2 gateway.
    ///
    /// Returns [`MetalUffdHibernateOutcome::Unconfigured`] when
    /// `CW_METAL_R2_GATEWAY_URL` is unset, and
    /// [`MetalUffdHibernateOutcome::Forbidden`] fail-closed for confidential
    /// SEV-SNP VMs or disallowed/mismatched organizations.
    pub async fn hibernate_vm_to_r2(
        &self,
        req: MetalUffdHibernateRequest,
    ) -> anyhow::Result<MetalUffdHibernateOutcome> {
        if !self.r2_uffd_enabled() {
            return Ok(MetalUffdHibernateOutcome::Unconfigured);
        }
        if !self.config.org_gate.is_allowed(&req.organization_id) {
            return Ok(MetalUffdHibernateOutcome::Forbidden {
                reason: format!(
                    "organization {:?} is not allowed for metal-v2 R2 UFFD hibernate",
                    req.organization_id
                ),
            });
        }

        let vm_id = self.resolve_vm_id_for_env(&req.environment_id).await;
        let Some((source_node, record)) = self.find_vm(&vm_id).await? else {
            return Ok(MetalUffdHibernateOutcome::NotFound);
        };
        if record.confidential {
            return Ok(MetalUffdHibernateOutcome::Forbidden {
                reason: "R2 UFFD hibernate is forbidden for confidential SEV-SNP VMs".into(),
            });
        }
        if record.organization_id != req.organization_id {
            return Ok(MetalUffdHibernateOutcome::Forbidden {
                reason: format!(
                    "organization mismatch for metal VM {vm_id}: expected {:?}, found {:?}",
                    req.organization_id, record.organization_id
                ),
            });
        }
        if matches!(record.phase, VmPhase::Stopped | VmPhase::Terminated) {
            return Ok(MetalUffdHibernateOutcome::Fallback {
                reason: format!("vm-not-running:{}", record.phase.as_str()),
            });
        }

        let was_running = record.phase != VmPhase::Paused;
        if was_running {
            match self
                .direct_sleep_vm_http(&req.environment_id, "suspend")
                .await
            {
                Ok(crate::runtime::DirectVmSleepOutcome::Applied) => {}
                Ok(crate::runtime::DirectVmSleepOutcome::Forbidden { reason }) => {
                    return Ok(MetalUffdHibernateOutcome::Forbidden { reason });
                }
                Ok(crate::runtime::DirectVmSleepOutcome::NotFound) => {
                    return Ok(MetalUffdHibernateOutcome::NotFound);
                }
                Ok(crate::runtime::DirectVmSleepOutcome::Conflict { reason }) => {
                    return Ok(MetalUffdHibernateOutcome::Fallback {
                        reason: format!("suspend-before-r2-snapshot:{reason}"),
                    });
                }
                Ok(crate::runtime::DirectVmSleepOutcome::Unsupported) => {
                    return Ok(MetalUffdHibernateOutcome::Fallback {
                        reason: "suspend-before-r2-snapshot:unsupported".into(),
                    });
                }
                Err(err) => {
                    return Ok(MetalUffdHibernateOutcome::Fallback {
                        reason: format!("suspend-before-r2-snapshot-error:{err}"),
                    });
                }
            }
        }

        let snapshot_id = make_hibernate_snapshot_id(&req.environment_id, req.operation_generation);
        let snap_resp = match self
            .snapshot_vm_on_endpoint(&source_node, &vm_id, &snapshot_id)
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                if was_running {
                    let _ = self
                        .direct_sleep_vm_http(&req.environment_id, "resume")
                        .await;
                }
                return Ok(MetalUffdHibernateOutcome::Fallback {
                    reason: format!("snapshot-vm-failed:{err}"),
                });
            }
        };

        if snap_resp.uffd_present_chunks.is_none() {
            let _ = self
                .delete_snapshot_on_endpoint(&source_node, &snapshot_id)
                .await;
            if was_running {
                let _ = self
                    .direct_sleep_vm_http(&req.environment_id, "resume")
                    .await;
            }
            return Ok(MetalUffdHibernateOutcome::Fallback {
                reason: "snapshot-missing-uffd-chunks".into(),
            });
        }

        let key_prefix = req
            .key_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                format!(
                    "metal-v2/uffd/{}/{}",
                    req.organization_id, req.environment_id
                )
            });
        let dek_hex = generate_r2_dek_hex()?;

        let upload = match self
            .upload_snapshot_to_r2(UploadSnapshotR2Params {
                organization_id: req.organization_id.clone(),
                snapshot_id: snapshot_id.clone(),
                source_node_name: Some(source_node.clone()),
                key_prefix: key_prefix.clone(),
                dek_hex: dek_hex.as_str().to_owned(),
            })
            .await
        {
            Ok(upload) => upload,
            Err(err) => {
                let _ = self
                    .delete_snapshot_on_endpoint(&source_node, &snapshot_id)
                    .await;
                if was_running {
                    let _ = self
                        .direct_sleep_vm_http(&req.environment_id, "resume")
                        .await;
                }
                return Ok(MetalUffdHibernateOutcome::Fallback {
                    reason: format!("upload-snapshot-to-r2-failed:{err}"),
                });
            }
        };

        let receipt = MetalUffdHibernateReceipt {
            vm_id: vm_id.clone(),
            environment_id: req.environment_id.clone(),
            organization_id: req.organization_id.clone(),
            snapshot_id: snapshot_id.clone(),
            source_node: source_node.clone(),
            key_prefix,
            manifest: upload.manifest.clone(),
            uploaded_chunks: upload.uploaded_chunks,
            total_ciphertext_bytes: upload.total_ciphertext_bytes,
            resources: record.resources,
        };

        self.hibernated_uffd
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                req.environment_id,
                StagedUffdHibernate {
                    vm_id,
                    organization_id: req.organization_id,
                    snapshot_id,
                    source_node,
                    resources: record.resources,
                    upload,
                    dek_hex,
                    image_digest: record.image_digest,
                    dedicated_cpu: record.dedicated_cpu,
                },
            );

        Ok(MetalUffdHibernateOutcome::Uploaded(Box::new(receipt)))
    }

    /// Wake a hibernated `metal-v2` VM from its staged R2 UFFD snapshot via
    /// `LaunchMode::UffdLazyWake`, preferring a different metal worker node
    /// when multiple nodes are configured (cross-host wake).
    pub async fn wake_vm_from_r2_uffd(
        &self,
        req: MetalUffdWakeRequest,
    ) -> anyhow::Result<MetalUffdWakeOutcome> {
        if !self.r2_uffd_enabled() {
            return Ok(MetalUffdWakeOutcome::UnconfiguredOrNoSnapshot);
        }
        if !self.config.org_gate.is_allowed(&req.organization_id) {
            return Ok(MetalUffdWakeOutcome::Forbidden {
                reason: format!(
                    "organization {:?} is not allowed for metal-v2 R2 UFFD lazy wake",
                    req.organization_id
                ),
            });
        }

        // Defense-in-depth: refuse confidential SEV-SNP VMs fail-closed even
        // before consulting staged UFFD state.
        let existing_vm_id = self.resolve_vm_id_for_env(&req.environment_id).await;
        if let Ok(Some((_, existing))) = self.find_vm(&existing_vm_id).await
            && existing.confidential
        {
            self.forget_hibernated_uffd(&req.environment_id);
            return Ok(MetalUffdWakeOutcome::Forbidden {
                reason: "R2 UFFD lazy wake is forbidden for confidential SEV-SNP VMs".into(),
            });
        }

        let staged = self
            .hibernated_uffd
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&req.environment_id)
            .cloned();
        let Some(staged) = staged else {
            return Ok(MetalUffdWakeOutcome::UnconfiguredOrNoSnapshot);
        };
        if staged.organization_id != req.organization_id {
            return Ok(MetalUffdWakeOutcome::Forbidden {
                reason: format!(
                    "organization mismatch for staged UFFD hibernate of {:?}: expected {:?}, found {:?}",
                    req.environment_id, req.organization_id, staged.organization_id
                ),
            });
        }

        let r2_source = match self.build_r2_wake_source(&staged.upload, staged.dek_hex.as_str()) {
            Ok(src) => src,
            Err(err) => {
                return Ok(MetalUffdWakeOutcome::Fallback {
                    reason: format!("build-r2-wake-source-failed:{err}"),
                });
            }
        };

        let source_active = self.endpoints.contains(&staged.source_node);
        let target_node_name = match req.target_node_name {
            Some(name) => name,
            None => match self
                .pick_target_node_avoiding(source_active.then_some(staged.source_node.as_str()))
            {
                Some(name) => name,
                None => {
                    return Ok(MetalUffdWakeOutcome::Fallback {
                        reason: "no-active-metal-worker-endpoints".into(),
                    });
                }
            },
        };

        let claim_name_override = Some(req.claim_name_override.unwrap_or_else(|| {
            make_uffd_incarnation_vm_id(&req.environment_id, req.operation_generation)
        }));

        let wake_req = UffdLazyWakeRequest {
            environment_id: req.environment_id.clone(),
            organization_id: req.organization_id,
            snapshot_id: staged.snapshot_id.clone(),
            resources: staged.resources,
            source_node_name: None,
            peer_worker_url: None,
            r2_source: Some(r2_source),
            target_node_name: Some(target_node_name),
            operation_generation: req.operation_generation,
            image_digest: req.image_digest.or(staged.image_digest),
            claim_name_override,
            dedicated_cpu: staged.dedicated_cpu,
        };

        match self.uffd_lazy_wake_vm(wake_req).await {
            Ok(receipt) => {
                self.forget_hibernated_uffd(&req.environment_id);
                // Best-effort cleanup of the old stopped VM and its overlay
                // route on the source node so cross-host or fresh-incarnation
                // wakes never leave orphans.
                if source_active
                    && (staged.source_node != receipt.target_node || staged.vm_id != receipt.vm_id)
                {
                    if let Ok(Some(old_rec)) =
                        self.fetch_vm_on(&staged.source_node, &staged.vm_id).await
                    {
                        self.remove_overlay_route_for_vm(&old_rec).await;
                    }
                    if let Err(err) = self
                        .delete_vm_on_endpoint(&staged.source_node, &staged.vm_id)
                        .await
                    {
                        tracing::debug!(
                            environment_id = %req.environment_id,
                            old_vm_id = %staged.vm_id,
                            source_node = %staged.source_node,
                            error = %err,
                            "best-effort cleanup of prior stopped VM after UFFD wake failed"
                        );
                    }
                    self.forget_vm_endpoint(&staged.vm_id);
                }
                Ok(MetalUffdWakeOutcome::Woken(Box::new(receipt)))
            }
            Err(err) => Ok(MetalUffdWakeOutcome::Fallback {
                reason: format!("uffd-lazy-wake-failed:{err}"),
            }),
        }
    }

    async fn snapshot_vm_on_endpoint(
        &self,
        node_name: &str,
        vm_id: &str,
        snapshot_id: &str,
    ) -> anyhow::Result<SnapshotVmResponse> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/vms/{vm_id}/snapshot",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .post(&url)
            .timeout(UFFD_SNAPSHOT_HTTP_TIMEOUT)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&SnapshotVmRequest {
                snapshot_id: snapshot_id.to_owned(),
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        resp.json().await.with_context(|| format!("decode {url}"))
    }

    async fn delete_snapshot_on_endpoint(
        &self,
        node_name: &str,
        snapshot_id: &str,
    ) -> anyhow::Result<()> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!(
            "{}/v1/snapshots/{snapshot_id}",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .control_client()
            .delete(&url)
            .timeout(DIRECT_SLEEP_HTTP_TIMEOUT)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .send()
            .await
            .with_context(|| format!("DELETE {url}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        resp.error_for_status()
            .with_context(|| format!("DELETE {url} status"))?;
        Ok(())
    }

    async fn delete_vm_on_endpoint(&self, node_name: &str, vm_id: &str) -> anyhow::Result<()> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!("{}/v1/vms/{vm_id}", ep.base_url.trim_end_matches('/'));
        let resp = self
            .control_client()
            .delete(&url)
            .timeout(DIRECT_SLEEP_HTTP_TIMEOUT)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .send()
            .await
            .with_context(|| format!("DELETE {url}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        resp.error_for_status()
            .with_context(|| format!("DELETE {url} status"))?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "uffd_hibernate_tests.rs"]
mod tests;
