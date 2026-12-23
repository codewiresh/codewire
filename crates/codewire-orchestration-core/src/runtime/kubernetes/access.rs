//! [`RuntimeAccess`] implementation for [`KubernetesDriver`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, AttachParams, LogParams};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::super::{
    BoundPodHint, ClaimReadiness, DeferredDaemonServiceOp, ExecTarget, MemberEvidence, Placement,
    PostBindAccess, PreBindAccess, RenderingIntent, RuntimeAccess, RuntimeExec, RuntimeStream,
};
use super::{KubernetesDriver, WORKSPACE_DAEMON_PORT, evidence, warm_pool_cache};
use crate::sandbox::host_keys::HostKeyStore;
use crate::sandbox::sidecar::WORKSPACE_SSH_PORT;

#[async_trait]
impl RuntimeAccess for KubernetesDriver {
    async fn member_evidence(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> Option<MemberEvidence> {
        evidence::member(&self.client, &placement.namespace, member_name).await
    }

    async fn member_address(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<String> {
        self.sandbox_client(placement)
            .get_pod_ip(environment_id)
            .await
    }

    async fn claim_member_address(
        &self,
        placement: &Placement,
        claim_name: &str,
    ) -> anyhow::Result<String> {
        self.sandbox_client(placement)
            .get_pod_ip_named(claim_name)
            .await
    }

    async fn ensure_access(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        let rendering = self.render_existing(placement, intent).await?;
        self.sandbox_client(placement)
            .ensure_access_stack(&rendering)
            .await?;
        self.warm_pool_cache.clear_deferred_direct_udp_endpoint(
            &placement.namespace,
            &intent.identity.environment_id,
        );
        Ok(())
    }

    async fn ensure_direct_access(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        let rendering = self.render_existing(placement, intent).await?;
        let skip_network_policy = warm_pool_cache::direct_warm_claimed_policy_current(
            &self.warm_pool_cache,
            &self.client,
            &placement.namespace,
            &rendering,
        )
        .await;
        self.sandbox_client(placement)
            .ensure_access_stack_with_policy(&rendering, !skip_network_policy)
            .await?;
        self.warm_pool_cache.clear_deferred_direct_udp_endpoint(
            &placement.namespace,
            &intent.identity.environment_id,
        );
        Ok(())
    }

    async fn ensure_access_for_create(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        let rendering = self.render(intent)?;
        warm_pool_cache::ensure_create_access(
            &self.warm_pool_cache,
            &self.client,
            &placement.namespace,
            rendering,
        )
        .await
    }

    async fn ensure_pre_bind_access_for_create(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<PreBindAccess> {
        let rendering = self.render(intent)?;
        warm_pool_cache::ensure_pre_bind_create_access(
            &self.warm_pool_cache,
            &self.client,
            &placement.namespace,
            rendering,
        )
        .await
    }

    async fn ensure_daemon_service_for_create(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<PostBindAccess> {
        let rendering = self.render(intent)?;
        if warm_pool_cache::direct_warm_claimed_policy_current(
            &self.warm_pool_cache,
            &self.client,
            &placement.namespace,
            &rendering,
        )
        .await
        {
            return Ok(PostBindAccess::DaemonServiceDeferred);
        }
        self.sandbox_client(placement)
            .ensure_post_bind_access_stack(&rendering, true)
            .await?;
        Ok(PostBindAccess::Complete)
    }

    async fn apply_deferred_daemon_service(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        op: DeferredDaemonServiceOp,
    ) -> anyhow::Result<()> {
        match op {
            DeferredDaemonServiceOp::Ensure => {
                let rendering = self.render(intent)?;
                self.sandbox_client(placement)
                    .ensure_daemon_service_background(&rendering)
                    .await
            }
            DeferredDaemonServiceOp::Delete => {
                self.sandbox_client(placement)
                    .delete_daemon_service(&intent.identity.environment_id)
                    .await
            }
        }
    }

    async fn apply_deferred_direct_udp_service(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        op: DeferredDaemonServiceOp,
    ) -> anyhow::Result<()> {
        match op {
            DeferredDaemonServiceOp::Ensure => {
                let rendering = self.render(intent)?;
                warm_pool_cache::ensure_deferred_direct_udp_service(
                    &self.warm_pool_cache,
                    &self.client,
                    &placement.namespace,
                    rendering,
                )
                .await
            }
            DeferredDaemonServiceOp::Delete => {
                let env_id = &intent.identity.environment_id;
                self.sandbox_client(placement)
                    .delete_direct_udp_service(env_id)
                    .await?;
                self.warm_pool_cache
                    .release_direct_udp_port(&placement.namespace, env_id);
                Ok(())
            }
        }
    }

    async fn reapply_broker_policy(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<crate::egress::reapply::PolicyReapply> {
        self.reapply_policy(placement, intent).await
    }

    async fn delete_access(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<()> {
        self.attestation_cache
            .invalidate_environment(Some(&placement.namespace), environment_id);
        self.sandbox_client(placement)
            .delete_access_stack(environment_id)
            .await?;
        self.warm_pool_cache
            .release_direct_udp_port(&placement.namespace, environment_id);
        self.attestation_cache
            .invalidate_environment(Some(&placement.namespace), environment_id);
        Ok(())
    }

    async fn wait_access_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .wait_for_workspace_access_ready(environment_id, timeout, host_keys)
            .await
    }

    async fn prove_access(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<String> {
        self.sandbox_client(placement)
            .prove_workspace_access(environment_id, timeout, host_keys)
            .await
    }

    async fn prove_access_fast(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
        host_key_notifications: Option<Arc<crate::workspace_binding::HostKeyNotifications>>,
        bound_pod_hint: Option<tokio::sync::watch::Receiver<Option<BoundPodHint>>>,
    ) -> anyhow::Result<String> {
        self.sandbox_client(placement)
            .prove_workspace_access_fast(
                environment_id,
                timeout,
                host_keys,
                host_key_notifications,
                bound_pod_hint,
            )
            .await
    }

    async fn ssh_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()> {
        self.sandbox_client(placement)
            .check_sidecar_ready(environment_id, WORKSPACE_SSH_PORT, host_keys)
            .await
    }

    async fn start_exec(
        &self,
        placement: &Placement,
        target: &ExecTarget<'_>,
        command: &[String],
        work_dir: &str,
        env: &BTreeMap<String, String>,
    ) -> anyhow::Result<RuntimeExec> {
        let client = self.sandbox_client(placement);
        // Only a deployment that offers `standard` (by default or per-organization,
        // #6333) has Pods whose workspace container sits outside their VM.
        if self.rendering.may_have_standard_pods()
            && client.is_standard_pod(target.member_name).await?
        {
            let credential = target.daemon_credential.ok_or_else(|| {
                anyhow::anyhow!("workspace exec: no daemon credential for the Pod")
            })?;
            return client
                .start_daemon_exec_on_pod(target.member_name, credential, command, work_dir, env)
                .await;
        }
        client
            .start_workspace_exec_on_pod(target.member_name, command, work_dir, env)
            .await
    }

    async fn claim_readiness(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<ClaimReadiness> {
        let (exists, ready, reason) = self
            .sandbox_client(placement)
            .get_sandbox_claim_ready_status(environment_id)
            .await?;
        Ok(match (exists, ready) {
            (false, _) => ClaimReadiness::Absent,
            (true, true) => ClaimReadiness::Ready,
            (true, false) => ClaimReadiness::NotReady { reason },
        })
    }

    async fn workspace_logs(
        &self,
        placement: &Placement,
        member_name: &str,
        tail_lines: i64,
    ) -> anyhow::Result<Vec<u8>> {
        let pods: Api<Pod> = Api::namespaced(self.client.clone(), &placement.namespace);
        let logs = pods
            .logs(
                member_name,
                &LogParams {
                    container: Some("workspace".into()),
                    tail_lines: Some(tail_lines),
                    timestamps: true,
                    ..Default::default()
                },
            )
            .await?;
        Ok(logs.into_bytes())
    }

    async fn runtime_log_since(
        &self,
        placement: &Placement,
        member_name: &str,
        since: std::time::Duration,
        limit_bytes: i64,
    ) -> anyhow::Result<Vec<u8>> {
        let pods: Api<Pod> = Api::namespaced(self.client.clone(), &placement.namespace);
        let logs = pods
            .logs(
                member_name,
                &LogParams {
                    container: Some("workspace".into()),
                    since_seconds: Some(i64::try_from(since.as_secs()).unwrap_or(i64::MAX)),
                    limit_bytes: Some(limit_bytes),
                    timestamps: true,
                    ..Default::default()
                },
            )
            .await?;
        Ok(logs.into_bytes())
    }

    async fn stage_ram_blob_upload_grant(
        &self,
        placement: &Placement,
        member_name: &str,
        grant_json: &[u8],
    ) -> anyhow::Result<()> {
        exec_workspace_stdin_helper(
            &self.client,
            &placement.namespace,
            member_name,
            "__pod-runtime-stage-ram-blob-grant",
            "stage RAM blob upload grant",
            grant_json,
        )
        .await
    }

    async fn stage_live_migration_receive(
        &self,
        placement: &Placement,
        member_name: &str,
        payload_json: &[u8],
    ) -> anyhow::Result<()> {
        exec_workspace_stdin_helper(
            &self.client,
            &placement.namespace,
            member_name,
            "__pod-runtime-stage-live-migration-receive",
            "stage live-migration receive bundle",
            payload_json,
        )
        .await
    }

    async fn stage_live_migration_send(
        &self,
        placement: &Placement,
        member_name: &str,
        payload_json: &[u8],
    ) -> anyhow::Result<()> {
        exec_workspace_stdin_helper(
            &self.client,
            &placement.namespace,
            member_name,
            "__pod-runtime-stage-live-migration-send",
            "stage live-migration send request",
            payload_json,
        )
        .await
    }

    async fn ssh_stream(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        self.sandbox_client(placement)
            .workspace_ssh_stream(environment_id, WORKSPACE_SSH_PORT)
            .await
    }

    async fn daemon_stream(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        self.sandbox_client(placement)
            .port_forward_stream(environment_id, WORKSPACE_DAEMON_PORT)
            .await
    }
}

async fn exec_workspace_stdin_helper(
    client: &kube::Client,
    namespace: &str,
    member_name: &str,
    subcommand: &str,
    action_label: &str,
    payload_json: &[u8],
) -> anyhow::Result<()> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    let params = AttachParams {
        container: Some("workspace".into()),
        stdin: true,
        stdout: false,
        stderr: true,
        tty: false,
        ..Default::default()
    };
    let mut attached = pods
        .exec(member_name, ["/usr/local/bin/cw", subcommand], &params)
        .await?;
    let status_fut = attached.take_status();
    let mut stderr_reader = attached.stderr();
    let stderr_task = async {
        let mut buf = Vec::new();
        if let Some(reader) = stderr_reader.as_mut() {
            let _ = reader.take(8 * 1024).read_to_end(&mut buf).await;
        }
        buf
    };
    let write_task = async {
        let mut stdin = attached
            .stdin()
            .ok_or_else(|| anyhow::anyhow!("pods/exec stdin unavailable"))?;
        stdin.write_all(payload_json).await?;
        stdin.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    };
    let (write_res, stderr_bytes, status) = match status_fut {
        Some(status_fut) => {
            let (w, err, st) = tokio::join!(write_task, stderr_task, status_fut);
            (w, err, st)
        }
        None => {
            let (w, err) = tokio::join!(write_task, stderr_task);
            (w, err, None)
        }
    };
    attached.join().await?;
    write_res?;
    if let Some(status) = status
        && status.status.as_deref() != Some("Success")
    {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        anyhow::bail!(
            "{action_label} failed ({:?}): {}",
            status.message,
            stderr.trim()
        );
    }
    Ok(())
}
