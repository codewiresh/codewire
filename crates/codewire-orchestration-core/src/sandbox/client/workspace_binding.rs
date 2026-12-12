//! Binding-time reads (Program #2238 B1 and B2, design §5 and §12): the live
//! Claim → Sandbox → Pod chain for the binding recorder, and the one Pod-less
//! resolver for the workspace PVC. The resolver walks the recorded Claim UID to
//! its Sandbox and that Sandbox's `workspace` volume claim template. The name is
//! only a lookup key; the UID decides. Destroy, resize, backups and restore use
//! the same resolver, because they run while a stopped environment has no Pod.

use super::*;

const SANDBOX_API_VERSION: &str = "agents.x-k8s.io/v1beta1";
const WORKSPACE_VOLUME: &str = "workspace";
/// The agent-sandbox fork's PVC tracking label (`sandboxLabel` in
/// `controllers/sandbox_controller.go`). `reconcilePVCs` adopts an unowned
/// same-name PVC that carries it with the Sandbox's name hash.
pub(crate) const SANDBOX_NAME_HASH_LABEL: &str = "agents.x-k8s.io/sandbox-name-hash";

/// The fork's `NameHash`: FNV-1a 32 of the object name as 8 lowercase hex
/// digits.
pub fn sandbox_name_hash(name: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in name.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}")
}

/// What the database recorded for one environment's workspace storage: the
/// exact Claim and, once resolved, the exact PVC UID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePvcAnchor {
    pub claim_name: String,
    pub claim_uid: String,
    pub recorded_pvc_name: Option<String>,
    pub recorded_pvc_uid: Option<String>,
}

/// The workspace PVC the environment's Sandbox owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspacePvc {
    /// The Sandbox has no `workspace` volume claim template (`disk_gb = 0`).
    VolumeLess,
    Claim {
        name: String,
        uid: String,
        bound: bool,
    },
}

/// The live chain observed for one binding attempt.
pub struct BindableRuntime {
    /// The Claim as this read saw it; [`SandboxClient::wait_for_claim_change`]
    /// waits from its revision.
    pub claim: DynamicObject,
    pub sandbox: DynamicObject,
    pub pod: Pod,
    pub observation: RuntimeIdentityObservation,
    /// Claim and Sandbox Ready at the current generation, the Pod Running and
    /// Ready, and identity labels converged on Claim, Sandbox template and Pod.
    /// Claim Ready alone never counts.
    pub converged: bool,
    /// The amended record trigger (design §10): labels converged, the Sandbox
    /// status current, the Pod Running with every container started from a
    /// resolved image. Claim and Pod readiness are not required.
    pub bind_ready: bool,
    /// The SandboxWarmPool the Claim selects: an environment's zero-replica
    /// shadow, or a shared `cw-pool-` pool for a pool-born environment.
    pub warm_pool_ref: String,
}

impl RuntimeIdentityObservation {
    pub fn sandbox_uid(&self) -> &str {
        &self.sandbox_uid
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(sandbox_uid: &str, pod_name: &str, pod_uid: &str) -> Self {
        Self {
            sandbox_uid: sandbox_uid.to_owned(),
            pod: WorkspacePodIdentity {
                name: pod_name.to_owned(),
                uid: pod_uid.to_owned(),
            },
        }
    }
}

impl SandboxClient {
    /// Read the exact Claim → Sandbox → Pod chain once, without waiting.
    pub async fn read_bindable_runtime(
        &self,
        opts: &ClaimOpts,
        expected_claim_name: &str,
        expected_claim_uid: &str,
    ) -> anyhow::Result<BindableRuntime> {
        let claim = self
            .claims
            .get(expected_claim_name)
            .await
            .map_err(|_| anyhow::anyhow!("runtime identity Claim is unavailable"))?;
        self.read_bindable_runtime_from_claim(claim, opts, expected_claim_name, expected_claim_uid)
            .await
    }

    /// Read Claim, Sandbox and Pod in a single parallel round trip when the
    /// adopted Sandbox name is already known (#6790). Every object is read
    /// live and verified; if the Claim now names another Sandbox or the
    /// Sandbox names another Pod, this falls back to reading that live object.
    pub async fn read_bindable_runtime_with_hint(
        &self,
        opts: &ClaimOpts,
        expected_claim_name: &str,
        expected_claim_uid: &str,
        expected_sandbox_name: &str,
    ) -> anyhow::Result<BindableRuntime> {
        if expected_sandbox_name.is_empty() {
            return self
                .read_bindable_runtime(opts, expected_claim_name, expected_claim_uid)
                .await;
        }
        let sandboxes = self.sandboxes();
        let pods = self.pods();
        let (claim_res, sandbox_res, pod_res) = tokio::join!(
            self.claims.get(expected_claim_name),
            sandboxes.get_opt(expected_sandbox_name),
            pods.get_opt(expected_sandbox_name),
        );
        let claim =
            claim_res.map_err(|_| anyhow::anyhow!("runtime identity Claim is unavailable"))?;
        let sandbox_name = claim
            .data
            .pointer("/status/sandbox/name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty());
        if sandbox_name != Some(expected_sandbox_name) {
            return self
                .read_bindable_runtime_from_claim(
                    claim,
                    opts,
                    expected_claim_name,
                    expected_claim_uid,
                )
                .await;
        }
        let Ok(Some(sandbox)) = sandbox_res else {
            return self
                .read_bindable_runtime_from_claim(
                    claim,
                    opts,
                    expected_claim_name,
                    expected_claim_uid,
                )
                .await;
        };
        require_runtime_claim(
            &claim,
            &self.namespace,
            opts,
            expected_claim_name,
            expected_claim_uid,
        )?;
        anyhow::ensure!(
            sandbox.types.as_ref().is_some_and(
                |types| types.api_version == SANDBOX_API_VERSION && types.kind == "Sandbox"
            ),
            "runtime identity Sandbox type does not match"
        );
        let sandbox_uid =
            runtime_object_uid(&sandbox.metadata, &self.namespace, expected_sandbox_name)?
                .to_owned();
        require_runtime_controller(
            &sandbox.metadata,
            super::super::EXTENSIONS_API_VERSION,
            "SandboxClaim",
            expected_claim_name,
            expected_claim_uid,
        )?;
        let pod_name = sandbox
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get("agents.x-k8s.io/pod-name"))
            .map(String::as_str)
            .unwrap_or(expected_sandbox_name)
            .to_owned();
        let pod = if pod_name == expected_sandbox_name {
            pod_res
                .map_err(|_| anyhow::anyhow!("runtime identity Pod is unavailable"))?
                .ok_or_else(|| anyhow::anyhow!("runtime identity Pod is unavailable"))?
        } else {
            pods.get(&pod_name)
                .await
                .map_err(|_| anyhow::anyhow!("runtime identity Pod is unavailable"))?
        };
        let pod_uid = runtime_object_uid(&pod.metadata, &self.namespace, &pod_name)?.to_owned();
        require_runtime_controller(
            &pod.metadata,
            SANDBOX_API_VERSION,
            "Sandbox",
            expected_sandbox_name,
            &sandbox_uid,
        )?;
        let converged = runtime_identity_converged(&claim, &sandbox, &pod, opts);
        let bind_ready = runtime_bind_ready(&claim, &sandbox, &pod, opts);
        let warm_pool_ref = claim
            .data
            .pointer("/spec/warmPoolRef/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let observation = RuntimeIdentityObservation {
            sandbox_uid,
            pod: WorkspacePodIdentity {
                name: pod_name,
                uid: pod_uid,
            },
        };
        Ok(BindableRuntime {
            claim,
            sandbox,
            pod,
            observation,
            converged,
            bind_ready,
            warm_pool_ref,
        })
    }

    /// Read Sandbox and Pod in parallel for an already-fetched `SandboxClaim`.
    /// When the Pod name equals the Sandbox name (the standard agent-sandbox
    /// convention), both GETs complete in one round trip.
    pub async fn read_bindable_runtime_from_claim(
        &self,
        claim: DynamicObject,
        opts: &ClaimOpts,
        expected_claim_name: &str,
        expected_claim_uid: &str,
    ) -> anyhow::Result<BindableRuntime> {
        require_runtime_claim(
            &claim,
            &self.namespace,
            opts,
            expected_claim_name,
            expected_claim_uid,
        )?;
        let sandbox_name = claim
            .data
            .pointer("/status/sandbox/name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| anyhow::anyhow!("runtime identity Sandbox is not bound"))?
            .to_owned();
        let sandboxes = self.sandboxes();
        let pods = self.pods();
        let (sandbox_res, optimistic_pod_res) =
            tokio::join!(sandboxes.get(&sandbox_name), pods.get_opt(&sandbox_name));
        let sandbox =
            sandbox_res.map_err(|_| anyhow::anyhow!("runtime identity Sandbox is unavailable"))?;
        anyhow::ensure!(
            sandbox.types.as_ref().is_some_and(
                |types| types.api_version == SANDBOX_API_VERSION && types.kind == "Sandbox"
            ),
            "runtime identity Sandbox type does not match"
        );
        let sandbox_uid =
            runtime_object_uid(&sandbox.metadata, &self.namespace, &sandbox_name)?.to_owned();
        require_runtime_controller(
            &sandbox.metadata,
            super::super::EXTENSIONS_API_VERSION,
            "SandboxClaim",
            expected_claim_name,
            expected_claim_uid,
        )?;
        let pod_name = sandbox
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get("agents.x-k8s.io/pod-name"))
            .map(String::as_str)
            .unwrap_or(&sandbox_name)
            .to_owned();
        let pod = if pod_name == sandbox_name {
            optimistic_pod_res
                .map_err(|_| anyhow::anyhow!("runtime identity Pod is unavailable"))?
                .ok_or_else(|| anyhow::anyhow!("runtime identity Pod is unavailable"))?
        } else {
            pods.get(&pod_name)
                .await
                .map_err(|_| anyhow::anyhow!("runtime identity Pod is unavailable"))?
        };
        let pod_uid = runtime_object_uid(&pod.metadata, &self.namespace, &pod_name)?.to_owned();
        require_runtime_controller(
            &pod.metadata,
            SANDBOX_API_VERSION,
            "Sandbox",
            &sandbox_name,
            &sandbox_uid,
        )?;
        let converged = runtime_identity_converged(&claim, &sandbox, &pod, opts);
        let bind_ready = runtime_bind_ready(&claim, &sandbox, &pod, opts);
        let warm_pool_ref = claim
            .data
            .pointer("/spec/warmPoolRef/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let observation = RuntimeIdentityObservation {
            sandbox_uid,
            pod: WorkspacePodIdentity {
                name: pod_name,
                uid: pod_uid,
            },
        };
        Ok(BindableRuntime {
            claim,
            sandbox,
            pod,
            observation,
            converged,
            bind_ready,
            warm_pool_ref,
        })
    }
}

pub(super) struct RuntimeIdentitySnapshot {
    pub(super) claim: DynamicObject,
    pub(super) sandbox: DynamicObject,
    pub(super) pod: Pod,
    pub(super) observation: RuntimeIdentityObservation,
}

pub(super) async fn replace_dynamic(
    api: Api<DynamicObject>,
    name: &str,
    mut obj: DynamicObject,
    mut existing: DynamicObject,
    is_service: bool,
) -> anyhow::Result<()> {
    for _ in 0..3 {
        obj.metadata.resource_version = existing.metadata.resource_version.clone();
        if is_service {
            preserve_service_allocated_fields(&mut obj, &existing);
            preserve_direct_udp_service_port(&mut obj, &existing);
        }
        match api.replace(name, &PostParams::default(), &obj).await {
            Ok(_) => return Ok(()),
            Err(kube::Error::Api(e)) if e.code == 409 => {
                existing = api
                    .get(name)
                    .await
                    .map_err(|e| anyhow::anyhow!("re-get {name}: {e}"))?;
            }
            Err(e) => return Err(anyhow::anyhow!("update {name}: {e}")),
        }
    }
    anyhow::bail!("update {name}: too many conflicts")
}

/// Preserves an existing direct-UDP LoadBalancer Service's allocated UDP port
/// when a conflict update targets the same Cilium LB-IPAM VIP, so a retry or
/// concurrent create with a different `WarmPoolCache` port never churns a live
/// port out from under a bound workspace (#6925).
fn preserve_direct_udp_service_port(obj: &mut DynamicObject, existing: &DynamicObject) {
    let is_direct_udp = |service: &DynamicObject| {
        service
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get("codewire.sh/runtime-network"))
            .map(String::as_str)
            == Some("direct-udp")
    };
    if !is_direct_udp(obj) || !is_direct_udp(existing) {
        return;
    }
    let Some(existing_port) = direct_udp_service_port(existing) else {
        return;
    };
    let Some(desired_ip) = obj
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get("lbipam.cilium.io/ips"))
        .and_then(|raw| raw.split(',').map(str::trim).find(|ip| !ip.is_empty()))
    else {
        return;
    };
    if !direct_udp_service_ip_matches(existing, desired_ip) {
        return;
    }
    if let Some(ports) = obj
        .data
        .pointer_mut("/spec/ports")
        .and_then(Value::as_array_mut)
        && let Some(port_entry) = ports.iter_mut().find(|port| {
            port["protocol"].as_str() == Some("UDP")
                && port["targetPort"].as_i64()
                    == Some(i64::from(codewire_daemon_proto::WORKSPACE_TAILNET_UDP_PORT))
        })
        && let Some(port_obj) = port_entry.as_object_mut()
    {
        port_obj.insert("port".to_owned(), Value::from(existing_port));
    }
}

impl SandboxClient {
    pub(super) async fn read_claim_runtime_identity(
        &self,
        opts: &ClaimOpts,
        expected_claim_name: &str,
        expected_claim_uid: &str,
    ) -> anyhow::Result<RuntimeIdentitySnapshot> {
        let (claim, sandbox) = self
            .read_owned_claim_sandbox(opts, expected_claim_name, expected_claim_uid)
            .await?;
        let sandbox_name = sandbox
            .metadata
            .name
            .as_deref()
            .expect("validated Sandbox name");
        let sandbox_uid = sandbox
            .metadata
            .uid
            .as_deref()
            .expect("validated Sandbox UID");
        let pod_name = sandbox
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get("agents.x-k8s.io/pod-name"))
            .map(String::as_str)
            .unwrap_or(sandbox_name);
        let pod = self
            .pods()
            .get(pod_name)
            .await
            .map_err(|_| anyhow::anyhow!("runtime identity Pod is unavailable"))?;
        let pod_uid = runtime_object_uid(&pod.metadata, &self.namespace, pod_name)?;
        require_runtime_controller(
            &pod.metadata,
            SANDBOX_API_VERSION,
            "Sandbox",
            sandbox_name,
            sandbox_uid,
        )?;
        let observation = RuntimeIdentityObservation {
            sandbox_uid: sandbox_uid.to_owned(),
            pod: WorkspacePodIdentity {
                name: pod_name.to_owned(),
                uid: pod_uid.to_owned(),
            },
        };
        Ok(RuntimeIdentitySnapshot {
            claim,
            sandbox,
            pod,
            observation,
        })
    }

    /// Observe propagation through the exact Claim -> Sandbox -> Pod chain.
    /// This must run outside the SQL mutation lock. Replacing any pinned UID
    /// requires a fresh lifecycle observation, never relabeling another Pod.
    #[tracing::instrument(level = "debug", skip_all, fields(environment_id = %opts.environment_id))]
    pub async fn wait_for_claim_runtime_identity(
        &self,
        opts: &ClaimOpts,
        expected_claim_name: &str,
        expected_claim_uid: &str,
        expected: &RuntimeIdentityObservation,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        const POLLS: [Duration; 6] = [
            Duration::from_millis(5),
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(50),
            Duration::from_millis(100),
            Duration::from_millis(250),
        ];
        tokio::time::timeout(timeout, async {
            let mut attempt: usize = 0;
            loop {
                let snapshot = self
                    .read_claim_runtime_identity(opts, expected_claim_name, expected_claim_uid)
                    .await?;
                anyhow::ensure!(
                    &snapshot.observation == expected,
                    "runtime identity Sandbox or Pod was replaced"
                );
                if runtime_identity_converged(
                    &snapshot.claim,
                    &snapshot.sandbox,
                    &snapshot.pod,
                    opts,
                ) {
                    return Ok(());
                }
                let delay = POLLS[attempt.min(POLLS.len() - 1)];
                attempt = attempt.saturating_add(1);
                tokio::time::sleep(delay).await;
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("runtime identity metadata propagation timed out"))?
    }

    /// As [`Self::wait_for_claim_runtime_identity`], reading Claim, Sandbox,
    /// and Pod in one parallel round trip when `expected.pod.name` matches the
    /// live Sandbox name (#6790), and falling back cleanly when names differ.
    #[tracing::instrument(level = "debug", skip_all, fields(environment_id = %opts.environment_id))]
    pub async fn wait_for_claim_runtime_identity_parallel(
        &self,
        opts: &ClaimOpts,
        expected_claim_name: &str,
        expected_claim_uid: &str,
        expected: &RuntimeIdentityObservation,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        const POLLS: [Duration; 6] = [
            Duration::from_millis(5),
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(50),
            Duration::from_millis(100),
            Duration::from_millis(250),
        ];
        tokio::time::timeout(timeout, async {
            let mut attempt: usize = 0;
            loop {
                let runtime = self
                    .read_bindable_runtime_with_hint(
                        opts,
                        expected_claim_name,
                        expected_claim_uid,
                        &expected.pod.name,
                    )
                    .await?;
                anyhow::ensure!(
                    &runtime.observation == expected,
                    "runtime identity Sandbox or Pod was replaced"
                );
                if runtime.converged {
                    return Ok(());
                }
                let delay = POLLS[attempt.min(POLLS.len() - 1)];
                attempt = attempt.saturating_add(1);
                tokio::time::sleep(delay).await;
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("runtime identity metadata propagation timed out"))?
    }

    /// Watches `claim_name` starting at `resource_version` until
    /// `agent-sandbox-controller` populates `status.sandbox.name`, returning
    /// the updated Claim immediately without sleeping on `EARLY_BIND_FAST_POLL`.
    pub async fn wait_for_claim_adoption(
        &self,
        claim_name: &str,
        resource_version: Option<&str>,
        fallback: Duration,
    ) -> Option<DynamicObject> {
        use futures::StreamExt;
        use kube::api::{WatchEvent, WatchParams};

        let watched = async {
            let rv = resource_version.unwrap_or("");
            let params = WatchParams::default()
                .fields(&format!("metadata.name={claim_name}"))
                .timeout(fallback.as_secs().clamp(1, 290) as u32)
                .disable_bookmarks();
            let Ok(events) = self.claims.watch(&params, rv).await else {
                return std::future::pending::<Option<DynamicObject>>().await;
            };
            let mut events = std::pin::pin!(events);
            while let Some(event) = events.next().await {
                match event {
                    Ok(WatchEvent::Added(obj) | WatchEvent::Modified(obj)) => {
                        let bound = obj
                            .data
                            .pointer("/status/sandbox/name")
                            .and_then(Value::as_str)
                            .is_some_and(|name| !name.is_empty());
                        if bound {
                            return Some(obj);
                        }
                    }
                    Ok(WatchEvent::Deleted(_)) => return None,
                    _ => {}
                }
            }
            None
        };
        tokio::time::timeout(fallback, watched).await.ok().flatten()
    }

    /// Returns once the observed workspace Pod changed (another revision or
    /// UID, or gone), re-reading only that Pod every `poll`, or once
    /// `fallback` elapses. A cold Pod's bind readiness turns on its own status
    /// (Running, every container started), so the early bind re-reads the
    /// whole chain as that status lands instead of on its slower cadence. A
    /// failed read counts as unchanged, so an unavailable API never turns this
    /// into a faster full re-read. Orchestration may not watch Pods.
    pub async fn wait_for_workspace_pod_revision(
        &self,
        observed: &Pod,
        poll: Duration,
        fallback: Duration,
    ) {
        let deadline = tokio::time::Instant::now() + fallback;
        let (Some(name), Some(revision)) = (
            observed.metadata.name.as_deref(),
            observed.metadata.resource_version.as_deref(),
        ) else {
            tokio::time::sleep_until(deadline).await;
            return;
        };
        loop {
            let next = tokio::time::Instant::now() + poll;
            if next >= deadline {
                // The caller re-reads the whole chain at the deadline.
                tokio::time::sleep_until(deadline).await;
                return;
            }
            tokio::time::sleep_until(next).await;
            match self.pods().get_opt(name).await {
                Ok(Some(pod))
                    if pod.metadata.uid == observed.metadata.uid
                        && pod.metadata.resource_version.as_deref() == Some(revision) => {}
                Ok(_) => return,
                Err(_) => {}
            }
        }
    }

    /// Returns on the first change to the Claim after the observed revision,
    /// or once `fallback` elapses. A warm member's adoption ends with the
    /// Claim turning Ready within a few tens of milliseconds of the Pod's
    /// labels converging, so the early bind re-reads the chain on that change
    /// instead of on a timer (#3629). Orchestration may watch Claims, not Pods
    /// or Sandboxes. A watch that cannot open waits out `fallback`.
    pub async fn wait_for_claim_change(&self, observed: &DynamicObject, fallback: Duration) {
        let Some(name) = observed.metadata.name.as_deref() else {
            tokio::time::sleep(fallback).await;
            return;
        };
        wait_for_object_change(&self.claims, name, observed, fallback).await;
    }

    /// The workspace Pod by name, or `None` when it is gone.
    pub async fn get_workspace_pod(&self, name: &str) -> anyhow::Result<Option<Pod>> {
        self.pods()
            .get_opt(name)
            .await
            .map_err(|_| anyhow::anyhow!("workspace Pod is unavailable"))
    }

    /// Resolve the workspace PVC owned by an already-read Sandbox (used when
    /// pre-attesting idle warm-pool members before any SandboxClaim exists).
    pub async fn resolve_sandbox_workspace_pvc(
        &self,
        sandbox: &DynamicObject,
        recorded_uid: Option<&str>,
    ) -> anyhow::Result<WorkspacePvc> {
        let sandbox_name = sandbox
            .metadata
            .name
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("workspace PVC Sandbox has no name"))?;
        let sandbox_uid = runtime_object_uid(&sandbox.metadata, &self.namespace, sandbox_name)?;
        let has_workspace = sandbox
            .data
            .pointer("/spec/volumeClaimTemplates")
            .and_then(Value::as_array)
            .is_some_and(|templates| {
                templates.iter().any(|template| {
                    template.pointer("/metadata/name").and_then(Value::as_str)
                        == Some(WORKSPACE_VOLUME)
                })
            });
        if !has_workspace {
            return Ok(WorkspacePvc::VolumeLess);
        }
        let pvc_name = format!("{WORKSPACE_VOLUME}-{sandbox_name}");
        let pvc = self
            .persistent_volume_claims()
            .get_opt(&pvc_name)
            .await
            .map_err(|_| anyhow::anyhow!("workspace PVC is unavailable"))?
            .ok_or_else(|| anyhow::anyhow!("workspace PVC is missing"))?;
        workspace_pvc_identity(
            &pvc,
            &self.namespace,
            &pvc_name,
            sandbox_name,
            sandbox_uid,
            recorded_uid,
        )
    }

    /// Resolve the workspace PVC with or without a Pod. When `recorded_uid` is
    /// set the PVC must carry it; otherwise this is a first resolution, which
    /// requires the Sandbox's controller reference on the PVC.
    pub async fn resolve_workspace_pvc(
        &self,
        expected_claim_name: &str,
        expected_claim_uid: &str,
        recorded_uid: Option<&str>,
    ) -> anyhow::Result<WorkspacePvc> {
        Ok(self
            .resolve_workspace_pvc_object(expected_claim_name, expected_claim_uid, recorded_uid)
            .await?
            .map_or(WorkspacePvc::VolumeLess, |(_, pvc)| pvc))
    }

    /// The resolved PVC object with its identity, or `None` for a volume-less
    /// Sandbox. Callers that need the PVC's spec or status (resize, destroy)
    /// use this instead of computing a name.
    pub async fn resolve_workspace_pvc_object(
        &self,
        expected_claim_name: &str,
        expected_claim_uid: &str,
        recorded_uid: Option<&str>,
    ) -> anyhow::Result<Option<(PersistentVolumeClaim, WorkspacePvc)>> {
        let claim = self
            .claims
            .get(expected_claim_name)
            .await
            .map_err(|_| anyhow::anyhow!("workspace PVC Claim is unavailable"))?;
        let sandbox_name = workspace_claim_sandbox(
            &claim,
            &self.namespace,
            expected_claim_name,
            expected_claim_uid,
        )?;
        let sandbox = self
            .sandboxes()
            .get(&sandbox_name)
            .await
            .map_err(|_| anyhow::anyhow!("workspace PVC Sandbox is unavailable"))?;
        let Some(pvc_name) = workspace_pvc_name(
            &sandbox,
            &self.namespace,
            expected_claim_name,
            expected_claim_uid,
        )?
        else {
            return Ok(None);
        };
        let pvc = self
            .persistent_volume_claims()
            .get_opt(&pvc_name)
            .await
            .map_err(|_| anyhow::anyhow!("workspace PVC is unavailable"))?
            .ok_or_else(|| anyhow::anyhow!("workspace PVC is missing"))?;
        let sandbox_uid = sandbox.metadata.uid.as_deref().unwrap_or_default();
        let identity = workspace_pvc_identity(
            &pvc,
            &self.namespace,
            &pvc_name,
            &sandbox_name,
            sandbox_uid,
            recorded_uid,
        )?;
        Ok(Some((pvc, identity)))
    }

    /// The resolver for a recorded anchor.
    pub async fn resolve_anchored_workspace_pvc(
        &self,
        anchor: &WorkspacePvcAnchor,
    ) -> anyhow::Result<Option<(PersistentVolumeClaim, WorkspacePvc)>> {
        if crate::sandbox::direct_pool::is_direct_claim_name(&anchor.claim_name) {
            return self.resolve_direct_workspace_pvc_object(anchor).await;
        }
        self.resolve_workspace_pvc_object(
            &anchor.claim_name,
            &anchor.claim_uid,
            anchor.recorded_pvc_uid.as_deref(),
        )
        .await
    }

    async fn resolve_direct_workspace_pvc_object(
        &self,
        anchor: &WorkspacePvcAnchor,
    ) -> anyhow::Result<Option<(PersistentVolumeClaim, WorkspacePvc)>> {
        let pvc_name = anchor
            .recorded_pvc_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| anyhow::anyhow!("direct workspace PVC name is not recorded"))?;
        let recorded_uid = anchor
            .recorded_pvc_uid
            .as_deref()
            .map(str::trim)
            .filter(|uid| !uid.is_empty())
            .ok_or_else(|| anyhow::anyhow!("direct workspace PVC UID is not recorded"))?;
        let pvc = self
            .persistent_volume_claims()
            .get_opt(pvc_name)
            .await
            .map_err(|_| anyhow::anyhow!("direct workspace PVC is unavailable"))?
            .ok_or_else(|| anyhow::anyhow!("direct workspace PVC is missing"))?;
        if pvc.metadata.namespace.as_deref() != Some(self.namespace.as_str())
            || pvc.metadata.name.as_deref() != Some(pvc_name)
            || pvc.metadata.uid.as_deref() != Some(recorded_uid)
            || !pvc
                .metadata
                .owner_references
                .as_deref()
                .unwrap_or_default()
                .is_empty()
            || !pvc.metadata.labels.as_ref().is_some_and(|l| {
                crate::sandbox::direct_pool::has_valid_direct_workspace_pvc_labels(pvc_name, l)
            })
        {
            anyhow::bail!("direct workspace PVC does not match recorded identity");
        }
        let bound = pvc.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Bound");
        let identity = WorkspacePvc::Claim {
            name: pvc_name.to_owned(),
            uid: recorded_uid.to_owned(),
            bound,
        };
        Ok(Some((pvc, identity)))
    }

    /// Marks the `standard` Sandbox `sandbox`, as its daemon's bind read it,
    /// as having held its workspace
    /// ([`vm_state_existing`](crate::sandbox::template::vm_state_existing)).
    /// Nothing is written for any other Sandbox or once it is marked; a
    /// Sandbox changed since the read fails a `test` and is read again at the
    /// daemon's next bind.
    pub async fn mark_vm_state_existing(&self, sandbox: &Value) -> anyhow::Result<()> {
        let operations = crate::sandbox::template::vm_state_existing(sandbox)?;
        if operations.is_empty() {
            return Ok(());
        }
        let name = sandbox
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("the standard Sandbox has no name"))?;
        let patch = Patch::Json::<()>(serde_json::from_value(Value::Array(operations))?);
        self.sandboxes()
            .patch(name, &PatchParams::default(), &patch)
            .await
            .map_err(|error| anyhow::anyhow!("mark Sandbox {name} existing: {error}"))?;
        Ok(())
    }

    /// Mirrors `ClientBackend.ProbeEnvironment`, overlapping Claim, Sandbox,
    /// and Pod reads into one parallel round trip when `hint_name` matches the
    /// live Sandbox and Pod names, and falling back to live follow-up reads
    /// whenever the bound Sandbox or custom Pod name differs.
    #[tracing::instrument(level = "debug", skip_all, fields(environment_id = %env_id))]
    pub async fn probe_environment_with_hint(
        &self,
        env_id: &str,
        hint_name: &str,
    ) -> anyhow::Result<ProbeResult> {
        let claim = claim_name(env_id);
        let hint = hint_name.trim();
        // Direct warm-Pod slots have no SandboxClaim or Sandbox CR; probe the
        // Pod alone first to avoid two guaranteed-404 kube-apiserver reads.
        if hint.starts_with(crate::sandbox::direct_pool::DIRECT_SLOT_PREFIX) {
            let hinted_pod = self.pods().get_opt(hint).await.ok().flatten();
            if let Some(direct_probe) = self.probe_direct_warm_pod(env_id, hinted_pod).await? {
                return Ok(direct_probe);
            }
        }
        let (claim_res, hinted_sb, mut hinted_pod) = if !hint.is_empty() {
            let sandboxes = self.sandboxes();
            let pods = self.pods();
            let (c, sb, pod) = tokio::join!(
                self.claims.get(&claim),
                sandboxes.get_opt(hint),
                pods.get_opt(hint),
            );
            (c, sb.ok().flatten(), pod.ok().flatten())
        } else {
            (self.claims.get(&claim).await, None, None)
        };
        let claim_obj = match claim_res {
            Ok(obj) => obj,
            Err(kube::Error::Api(e)) if e.code == 404 => {
                if let Some(restored_claim) = super::pick_preferred_sandbox_claim(
                    self.list_environment_sandbox_claims(env_id).await?,
                ) {
                    restored_claim
                } else {
                    let check_direct = crate::sandbox::direct_pool::direct_pods_enabled()
                        || hint.starts_with(crate::sandbox::direct_pool::DIRECT_SLOT_PREFIX);
                    if check_direct
                        && let Some(direct_probe) = self
                            .probe_direct_warm_pod(env_id, hinted_pod.take())
                            .await?
                    {
                        return Ok(direct_probe);
                    }
                    return Ok(ProbeResult::default());
                }
            }
            Err(e) => return Err(anyhow::anyhow!("probe get claim status: {e}")),
        };
        self.probe_claim_object(claim_obj, hint, hinted_sb, hinted_pod)
            .await
    }

    /// Probe one exact `SandboxClaim` by name (e.g. a staged restore claim
    /// `sandbox-<env_id>-r<gen>`), never falling back to `sandbox-<env_id>`.
    pub async fn probe_named_sandbox_claim(&self, claim_name: &str) -> anyhow::Result<ProbeResult> {
        let Some(claim_obj) = self.get_sandbox_claim_named(claim_name).await? else {
            return Ok(ProbeResult::default());
        };
        self.probe_claim_object(claim_obj, claim_name, None, None)
            .await
    }

    async fn probe_claim_object(
        &self,
        claim_obj: DynamicObject,
        hint: &str,
        hinted_sb: Option<DynamicObject>,
        mut hinted_pod: Option<Pod>,
    ) -> anyhow::Result<ProbeResult> {
        let (ready, reason) = claim_ready_status(&claim_obj);
        let mut result = ProbeResult {
            claim_exists: true,
            claim_ready: ready,
            claim_reason: reason,
            ..Default::default()
        };

        let claim_created_at = claim_obj
            .metadata
            .creation_timestamp
            .as_ref()
            .map(|time| time.0);
        let sandbox_name = claim_bound_sandbox_name(&claim_obj)
            .unwrap_or_default()
            .to_string();
        let mut pod_lookup = sandbox_name.clone();
        let (sandbox_obj, mut prefetched_pod) = if sandbox_name.is_empty() {
            (None, None)
        } else if sandbox_name == hint && hinted_sb.is_some() {
            (hinted_sb, hinted_pod.take())
        } else {
            (self.sandboxes().get(&sandbox_name).await.ok(), None)
        };

        if let Some(sb) = sandbox_obj {
            // Like getSandboxReplicas: Suspended reads 0; any other existing
            // Sandbox is treated as one running slot.
            result.sandbox_suspended = sb
                .data
                .pointer("/spec/operatingMode")
                .and_then(Value::as_str)
                == Some("Suspended");
            result.replicas = if result.sandbox_suspended { 0 } else { 1 };
            result.launch_type = sb
                .metadata
                .labels
                .as_ref()
                .and_then(|labels| labels.get(crate::sandbox::warm_pool::LAUNCH_TYPE_LABEL))
                .cloned()
                .unwrap_or_default();
            pod_lookup = sandbox_pod_name(&sb, &sandbox_name).to_owned();
        }

        let pod_obj = if pod_lookup.is_empty() {
            None
        } else if pod_lookup == sandbox_name && prefetched_pod.is_some() {
            prefetched_pod.take()
        } else if pod_lookup == hint && hinted_pod.is_some() {
            hinted_pod
        } else {
            self.pods().get(&pod_lookup).await.ok()
        };

        if let Some(pod) = pod_obj {
            result.pod_exists = true;
            result.pod_timeline = PodStartTimeline {
                claim_created_at,
                ..PodStartTimeline::from_pod(&pod)
            };
            result.workspace_pvc_name = workspace_pvc_claim_name(&pod).unwrap_or_default();
            result.pod_uid = pod.metadata.uid.clone().unwrap_or_default();
            result.pod_deleting_at = pod.metadata.deletion_timestamp.as_ref().map(|time| time.0);
            if let Some(status) = &pod.status {
                result.pod_phase = status.phase.clone().unwrap_or_default();
                result.pod_ip = status.pod_ip.clone().unwrap_or_default();
            }
            if let Some(spec) = &pod.spec {
                result.node_name = spec.node_name.clone().unwrap_or_default();
            }
            result.pod_name = pod.metadata.name.clone().unwrap_or_default();
        }

        Ok(result)
    }

    /// Find the unique live direct warm-Pod bound to `env_id` (`direct-*`), if
    /// one exists. Fails closed if multiple non-terminating direct Pods claim
    /// the same environment.
    pub async fn find_direct_warm_pod(
        &self,
        env_id: &str,
        hinted: Option<Pod>,
    ) -> anyhow::Result<Option<Pod>> {
        if let Some(pod) = hinted
            && is_valid_direct_warm_pod_for_env(&pod, &self.namespace, env_id)
        {
            return Ok(Some(pod));
        }
        let selector = format!("{LABEL_ENV_ID}={env_id},{LABEL_TYPE}=workspace");
        let pods = self
            .pods()
            .list(&ListParams::default().labels(&selector))
            .await
            .map_err(|error| anyhow::anyhow!("list direct warm Pods for {env_id}: {error}"))?
            .items;
        let mut live: Vec<Pod> = pods
            .into_iter()
            .filter(|pod| is_valid_direct_warm_pod_for_env(pod, &self.namespace, env_id))
            .collect();
        if live.len() > 1 {
            anyhow::bail!("multiple live direct warm Pods found for environment {env_id}");
        }
        Ok(live.pop())
    }

    /// Mirrors `GetSandboxClaimReadyStatus`: `(exists, ready, reason)`.
    ///
    /// Falls back to the unique live direct warm-Pod (`cw-dpool-*`) bound to
    /// `env_id` when no `SandboxClaim` exists (#7142).
    pub async fn get_sandbox_claim_ready_status(
        &self,
        env_id: &str,
    ) -> anyhow::Result<(bool, bool, String)> {
        if let Some(claim) = self.get_sandbox_claim(env_id).await? {
            let (ready, reason) = claim_ready_status(&claim);
            return Ok((true, ready, reason));
        }
        match self.find_direct_warm_pod(env_id, None).await? {
            None => Ok((false, false, String::new())),
            Some(pod) => {
                let (ready, reason) = direct_warm_pod_ready_status(&pod);
                Ok((true, ready, reason))
            }
        }
    }

    async fn probe_direct_warm_pod(
        &self,
        env_id: &str,
        hinted: Option<Pod>,
    ) -> anyhow::Result<Option<ProbeResult>> {
        let Some(pod) = self.find_direct_warm_pod(env_id, hinted).await? else {
            return Ok(None);
        };
        let (ready, claim_reason) = direct_warm_pod_ready_status(&pod);
        let mut result = ProbeResult {
            claim_exists: true,
            claim_ready: ready,
            claim_reason,
            replicas: 1,
            launch_type: crate::sandbox::warm_pool::LAUNCH_TYPE_WARM.to_owned(),
            pod_exists: true,
            pod_timeline: PodStartTimeline::from_pod(&pod),
            workspace_pvc_name: workspace_pvc_claim_name(&pod).unwrap_or_default(),
            pod_uid: pod.metadata.uid.clone().unwrap_or_default(),
            pod_deleting_at: pod.metadata.deletion_timestamp.as_ref().map(|time| time.0),
            pod_name: pod.metadata.name.clone().unwrap_or_default(),
            ..Default::default()
        };
        if let Some(status) = &pod.status {
            result.pod_phase = status.phase.clone().unwrap_or_default();
            result.pod_ip = status.pod_ip.clone().unwrap_or_default();
        }
        if let Some(spec) = &pod.spec {
            result.node_name = spec.node_name.clone().unwrap_or_default();
        }
        Ok(Some(result))
    }

    /// Sets or clears `CODEWIRE_VM_RESTORE_GENERATION` on a `standard`
    /// Sandbox's workspace container env (#6647). No-op for non-`standard`
    /// Sandboxes or when the env already matches.
    pub async fn set_vm_restore_generation(
        &self,
        environment_id: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        let Some(claim) = self.get_sandbox_claim(environment_id).await? else {
            return Ok(());
        };
        self.set_vm_restore_generation_for_claim(&claim, generation)
            .await
    }

    /// Sets or clears `CODEWIRE_VM_RESTORE_GENERATION` on the `Sandbox` bound
    /// to one exact `SandboxClaim` name (avoiding dual-claim ambiguity during
    /// staged checkpoint restores, #6819).
    pub async fn set_vm_restore_generation_named(
        &self,
        claim_name: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        let Some(claim) = self.get_sandbox_claim_named(claim_name).await? else {
            return Ok(());
        };
        self.set_vm_restore_generation_for_claim(&claim, generation)
            .await
    }

    async fn set_vm_restore_generation_for_claim(
        &self,
        claim: &DynamicObject,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        let Some(name) = claim
            .data
            .pointer("/status/sandbox/name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
        else {
            return Ok(());
        };
        let sandbox = self.sandboxes().get(name).await?;
        let raw = serde_json::to_value(&sandbox)?;
        let operations = crate::sandbox::template::vm_restore_generation(&raw, generation)?;
        if operations.is_empty() {
            return Ok(());
        }
        let patch = Patch::Json::<()>(serde_json::from_value(Value::Array(operations))?);
        self.sandboxes()
            .patch(name, &PatchParams::default(), &patch)
            .await
            .map_err(|error| anyhow::anyhow!("set Sandbox {name} restore generation: {error}"))?;
        Ok(())
    }
}

/// The Claim is the recorded one, live, and names its bound Sandbox.
pub(super) fn workspace_claim_sandbox(
    claim: &DynamicObject,
    namespace: &str,
    claim_name: &str,
    claim_uid: &str,
) -> anyhow::Result<String> {
    anyhow::ensure!(
        claim.types.as_ref().is_some_and(|types| types.api_version
            == super::super::EXTENSIONS_API_VERSION
            && types.kind == "SandboxClaim"),
        "workspace PVC Claim type does not match"
    );
    anyhow::ensure!(
        !claim_uid.is_empty()
            && runtime_object_uid(&claim.metadata, namespace, claim_name)? == claim_uid,
        "workspace PVC Claim was replaced"
    );
    claim
        .data
        .pointer("/status/sandbox/name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("workspace PVC Sandbox is not bound"))
}

/// The Sandbox is live, its single controller is the recorded Claim, and its
/// `workspace` volume claim template names the PVC `workspace-<sandbox>`.
pub(super) fn workspace_pvc_name(
    sandbox: &DynamicObject,
    namespace: &str,
    claim_name: &str,
    claim_uid: &str,
) -> anyhow::Result<Option<String>> {
    anyhow::ensure!(
        sandbox.types.as_ref().is_some_and(
            |types| types.api_version == SANDBOX_API_VERSION && types.kind == "Sandbox"
        ),
        "workspace PVC Sandbox type does not match"
    );
    let sandbox_name = sandbox
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace PVC Sandbox has no name"))?;
    runtime_object_uid(&sandbox.metadata, namespace, sandbox_name)?;
    require_runtime_controller(
        &sandbox.metadata,
        super::super::EXTENSIONS_API_VERSION,
        "SandboxClaim",
        claim_name,
        claim_uid,
    )?;
    let has_workspace = sandbox
        .data
        .pointer("/spec/volumeClaimTemplates")
        .and_then(Value::as_array)
        .is_some_and(|templates| {
            templates.iter().any(|template| {
                template.pointer("/metadata/name").and_then(Value::as_str) == Some(WORKSPACE_VOLUME)
            })
        });
    Ok(has_workspace.then(|| format!("{WORKSPACE_VOLUME}-{sandbox_name}")))
}

/// The PVC is live, controlled by the Sandbox UID, and carries the recorded
/// UID when one exists. A same-name PVC that no fenced write recorded fails.
///
/// The one exception is the window between a restore adoption and resume
/// (design §12): an unowned PVC is accepted only when it carries the fork's
/// tracking label for this Sandbox *and* the UID that
/// `adopt_restored_workspace_pvc` recorded. First resolution (no recorded UID)
/// always requires the Sandbox's controller reference.
pub(super) fn workspace_pvc_identity(
    pvc: &PersistentVolumeClaim,
    namespace: &str,
    name: &str,
    sandbox_name: &str,
    sandbox_uid: &str,
    recorded_uid: Option<&str>,
) -> anyhow::Result<WorkspacePvc> {
    let uid = runtime_object_uid(&pvc.metadata, namespace, name)?;
    let unowned = pvc
        .metadata
        .owner_references
        .as_deref()
        .unwrap_or_default()
        .iter()
        .all(|owner| owner.controller != Some(true));
    let adoption_window = unowned
        && recorded_uid == Some(uid)
        && pvc
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(SANDBOX_NAME_HASH_LABEL))
            .is_some_and(|hash| *hash == sandbox_name_hash(sandbox_name));
    if !adoption_window {
        require_runtime_controller(
            &pvc.metadata,
            SANDBOX_API_VERSION,
            "Sandbox",
            sandbox_name,
            sandbox_uid,
        )?;
    }
    anyhow::ensure!(
        recorded_uid.is_none_or(|recorded| recorded == uid),
        "workspace PVC does not carry the recorded UID"
    );
    Ok(WorkspacePvc::Claim {
        name: name.to_owned(),
        uid: uid.to_owned(),
        bound: pvc
            .status
            .as_ref()
            .and_then(|status| status.phase.as_deref())
            == Some("Bound"),
    })
}

pub(super) fn direct_warm_pod_ready_status(pod: &Pod) -> (bool, String) {
    if crate::sandbox::direct_pool::attest::pod_is_ready(pod) {
        return (true, String::new());
    }
    let status = pod.status.as_ref();
    // Terminal Pod phases take precedence over generic Ready=False condition
    // reasons (such as `ContainersNotReady`) so liveness and claim readiness
    // classify failed/succeeded direct warm-Pods identically to SandboxClaims.
    if let Some(phase) = status
        .and_then(|s| s.phase.as_deref())
        .filter(|p| matches!(*p, "Failed" | "Succeeded"))
    {
        let reason = status
            .and_then(|s| s.reason.as_deref())
            .filter(|r| !r.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("Pod{phase}"));
        return (false, reason);
    }
    // Node-lifecycle and kubelet eviction set `status.reason` (`NodeLost`,
    // `NodeDeleted`, `Evicted`) even while `phase` stays `Running` and the
    // `Ready` condition still says `ContainersNotReady` (#5997, #6104).
    if let Some(reason) = status
        .and_then(|s| s.reason.as_deref())
        .filter(|r| matches!(*r, "NodeLost" | "NodeDeleted" | "Evicted"))
    {
        return (false, reason.to_owned());
    }
    let condition_reason = status
        .and_then(|s| s.conditions.as_deref())
        .unwrap_or_default()
        .iter()
        .find(|c| c.type_ == "Ready")
        .and_then(|c| c.reason.as_deref())
        .filter(|r| !r.is_empty());
    if let Some(reason) = condition_reason {
        return (false, reason.to_owned());
    }
    if let Some(reason) = status
        .and_then(|s| s.reason.as_deref())
        .filter(|r| !r.is_empty())
    {
        return (false, reason.to_owned());
    }
    if let Some(phase) = status
        .and_then(|s| s.phase.as_deref())
        .filter(|p| !p.is_empty() && *p != "Running")
    {
        return (false, phase.to_owned());
    }
    (false, "DirectPodNotReady".to_owned())
}

fn is_valid_direct_warm_pod_for_env(pod: &Pod, namespace: &str, env_id: &str) -> bool {
    if pod.metadata.namespace.as_deref() != Some(namespace)
        || pod.metadata.deletion_timestamp.is_some()
        || pod.metadata.uid.as_deref().is_none_or(str::is_empty)
        || !pod
            .metadata
            .owner_references
            .as_deref()
            .unwrap_or_default()
            .is_empty()
    {
        return false;
    }
    let Some(labels) = pod.metadata.labels.as_ref() else {
        return false;
    };
    let is_direct_warm = labels
        .get(crate::sandbox::DIRECT_WARM_POOL_LABEL)
        .is_some_and(|pool| !pool.is_empty());
    let is_direct_confidential = pod
        .metadata
        .name
        .as_deref()
        .is_some_and(|name| name.starts_with(crate::sandbox::direct_pool::DIRECT_SLOT_PREFIX))
        && labels
            .get(crate::sandbox::direct_pool::ISOLATION_TIER_LABEL)
            .map(String::as_str)
            == Some(crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL)
        && !labels.contains_key(crate::sandbox::DIRECT_WARM_POOL_LABEL);
    if !(is_direct_warm || is_direct_confidential)
        || labels.get(LABEL_ENV_ID).map(String::as_str) != Some(env_id)
        || labels.get(LABEL_TYPE).map(String::as_str) != Some("workspace")
    {
        return false;
    }
    pod.spec
        .as_ref()
        .and_then(|s| s.service_account_name.as_deref())
        == Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT)
}

#[cfg(test)]
#[path = "workspace_binding_tests.rs"]
mod tests;
