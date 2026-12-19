//! Concurrency pacing and bounded `429 TooManyRequests` retries for burst
//! Kubernetes mutations (direct warm-Pod identity patches and access-stack
//! creates).
//!
//! Under a 100-way burst, firing 400+ mutating kube-apiserver calls at once
//! saturates API Priority & Fairness seats and starves concurrent `TokenReview`
//! and Pod reads in `BindWorkspace` / `Admit`. Bounding in-flight burst writes
//! keeps APF headroom for guest binds while retrying transient `429` responses
//! with bounded jittered backoff.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use kube::api::{Api, DynamicObject, PostParams};
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::super::template::{
    TemplateOpts, direct_udp_service_name, render_direct_udp_service,
    render_workspace_daemon_network_policy, render_workspace_daemon_service,
    workspace_daemon_network_policy_name, workspace_daemon_service_name,
};
use super::{SandboxClient, workspace_binding};

/// Maximum concurrent paced pre-bind Kubernetes mutations across a burst,
/// leaving APF headroom for concurrent `TokenReview` and Pod reads from waking
/// guests. Direct warm creates now issue only a single `PATCH Pod` pre-bind
/// (deferring `cw-tailnet-udp-<env>` and `cw-daemon-<env>` post-`running`), so
/// 64 permits remove burst queueing without saturating APF.
const K8S_MUTATION_MAX_IN_FLIGHT: usize = 64;
/// Dedicated concurrency lane for synchronous post-bind access fallback
/// (`cw-daemon-<env>` Service and `cw-daemon-net-<env>` NetworkPolicy when
/// `cw-direct-warm-claimed` is absent) so already-bound Sandboxes finishing
/// `prove_access_fast` never starve behind newly arriving pre-bind mutations
/// without doubling kube-apiserver write saturation.
const K8S_POST_BIND_MUTATION_MAX_IN_FLIGHT: usize = 16;
/// Low-concurrency lane for deferred post-`running` `cw-daemon-<env>` Service
/// writes so background completion never competes with burst creates or reads.
const K8S_BACKGROUND_MUTATION_MAX_IN_FLIGHT: usize = 8;
/// Default concurrency cap for environment PVC teardowns per orchestration
/// replica. Holding a permit from PVC `DELETE` until the PVC disappears keeps
/// mass sandbox deletion from filling all CSI `csi-provisioner` worker threads
/// with `DeleteVolume` RPCs and starving concurrent `CreateVolume` calls into
/// gRPC timeouts.
const K8S_PVC_DELETE_MAX_IN_FLIGHT_DEFAULT: usize = 4;
const K8S_PVC_DELETE_MAX_IN_FLIGHT_MAX: usize = 32;
const K8S_PVC_DELETE_MAX_IN_FLIGHT_ENV: &str = "CODEWIRE_K8S_PVC_DELETE_MAX_IN_FLIGHT";

const K8S_429_RETRY_BASE_DELAYS: [Duration; 4] = [
    Duration::from_millis(50),
    Duration::from_millis(150),
    Duration::from_millis(350),
    Duration::from_millis(700),
];
const K8S_429_JITTER_MAX_MS: u64 = 40;

fn parse_pvc_delete_max_in_flight(raw: Option<&str>) -> usize {
    raw.and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|&limit| limit > 0)
        .map_or(K8S_PVC_DELETE_MAX_IN_FLIGHT_DEFAULT, |limit| {
            limit.min(K8S_PVC_DELETE_MAX_IN_FLIGHT_MAX)
        })
}

fn k8s_mutation_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(K8S_MUTATION_MAX_IN_FLIGHT)))
}

fn k8s_post_bind_mutation_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(K8S_POST_BIND_MUTATION_MAX_IN_FLIGHT)))
}

fn k8s_background_mutation_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(K8S_BACKGROUND_MUTATION_MAX_IN_FLIGHT)))
}

fn k8s_pvc_delete_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| {
        let limit = parse_pvc_delete_max_in_flight(
            std::env::var(K8S_PVC_DELETE_MAX_IN_FLIGHT_ENV)
                .ok()
                .as_deref(),
        );
        Arc::new(Semaphore::new(limit))
    })
}

/// Acquires a bounded PVC-teardown permit before issuing PVC `DELETE` calls and
/// waiting for CSI `DeleteVolume` completion, returning `None` if `deadline`
/// expires before a slot opens.
pub(super) async fn acquire_pvc_delete_permit(
    deadline: tokio::time::Instant,
) -> Option<OwnedSemaphorePermit> {
    acquire_pvc_delete_permit_from(k8s_pvc_delete_semaphore(), deadline).await
}

async fn acquire_pvc_delete_permit_from(
    semaphore: &Arc<Semaphore>,
    deadline: tokio::time::Instant,
) -> Option<OwnedSemaphorePermit> {
    if let Ok(permit) = Arc::clone(semaphore).try_acquire_owned() {
        return Some(permit);
    }
    tokio::time::timeout_at(deadline, Arc::clone(semaphore).acquire_owned())
        .await
        .ok()
        .and_then(Result::ok)
}

/// Whether `error` is a Kubernetes API `429 TooManyRequests` throttling status.
pub fn is_k8s_too_many_requests(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(resp) if resp.code == 429)
}

fn jittered_retry_delay(base: Duration, attempt: usize) -> Duration {
    if base.is_zero() {
        return Duration::ZERO;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()));
    let attempt_u64 = u64::try_from(attempt).unwrap_or(u64::MAX);
    let jitter_ms = nanos.wrapping_add(attempt_u64.wrapping_mul(17)) % (K8S_429_JITTER_MAX_MS + 1);
    base + Duration::from_millis(jitter_ms)
}

/// Runs one Kubernetes mutation under the shared write-concurrency semaphore,
/// retrying transient `429 TooManyRequests` responses with bounded jittered
/// backoff and releasing the semaphore permit while sleeping.
pub async fn retry_paced_k8s_mutation<T, F, Fut>(
    operation: &str,
    resource: &str,
    op: F,
) -> Result<T, kube::Error>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, kube::Error>>,
{
    retry_paced_k8s_mutation_with(
        k8s_mutation_semaphore(),
        operation,
        resource,
        &K8S_429_RETRY_BASE_DELAYS,
        op,
    )
    .await
}

async fn retry_paced_k8s_mutation_with<T, F, Fut>(
    semaphore: &Arc<Semaphore>,
    operation: &str,
    resource: &str,
    base_delays: &[Duration],
    mut op: F,
) -> Result<T, kube::Error>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, kube::Error>>,
{
    let mut attempt = 0;
    loop {
        let result = {
            let _permit = semaphore.acquire().await.ok();
            op().await
        };
        match result {
            Ok(value) => return Ok(value),
            Err(error) if is_k8s_too_many_requests(&error) && attempt < base_delays.len() => {
                let delay = jittered_retry_delay(base_delays[attempt], attempt);
                attempt += 1;
                let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
                tracing::warn!(
                    operation,
                    resource,
                    attempt,
                    delay_ms,
                    "k8s mutation received 429 TooManyRequests; retrying"
                );
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
            Err(error) => return Err(error),
        }
    }
}

impl SandboxClient {
    async fn ensure_dynamic_create_first_on(
        &self,
        semaphore: &Arc<Semaphore>,
        api: Api<DynamicObject>,
        name: &str,
        rendered: Value,
    ) -> anyhow::Result<()> {
        let is_service = rendered.get("kind").and_then(Value::as_str) == Some("Service");
        let obj: DynamicObject = serde_json::from_value(rendered)?;
        let post_params = PostParams::default();
        let existing = match retry_paced_k8s_mutation_with(
            semaphore,
            "create",
            name,
            &K8S_429_RETRY_BASE_DELAYS,
            || api.create(&post_params, &obj),
        )
        .await
        {
            Ok(_) => return Ok(()),
            Err(kube::Error::Api(e)) if e.code == 409 => retry_paced_k8s_mutation_with(
                semaphore,
                "get",
                name,
                &K8S_429_RETRY_BASE_DELAYS,
                || api.get(name),
            )
            .await
            .map_err(|e| anyhow::anyhow!("get {name}: {e}"))?,
            Err(e) => return Err(anyhow::anyhow!("create {name}: {e}")),
        };
        workspace_binding::replace_dynamic(api, name, obj, existing, is_service).await
    }

    pub(super) async fn ensure_dynamic_create_first_paced(
        &self,
        api: Api<DynamicObject>,
        name: &str,
        rendered: Value,
    ) -> anyhow::Result<()> {
        self.ensure_dynamic_create_first_on(k8s_mutation_semaphore(), api, name, rendered)
            .await
    }

    /// Ensures only the bind-required direct-UDP LoadBalancer Service before
    /// `BindWorkspace` on a fresh direct warm-Pod create (skipped altogether
    /// when direct-UDP LB is disabled, avoiding a no-op `DELETE`). Direct warm
    /// Pods are already governed by the pool-level `cw-direct-warm-pool`
    /// NetworkPolicy covering egress and orchestration `7777`/`2222` ingress,
    /// so `cw-daemon-<env>` and `cw-daemon-net-<env>` run overlapped with
    /// `bound -> access_ready` via [`Self::ensure_post_bind_access_stack`].
    pub async fn ensure_pre_bind_access_stack(&self, opts: &TemplateOpts) -> anyhow::Result<()> {
        if opts.environment_id.trim().is_empty() {
            anyhow::bail!("ensure pre-bind access stack: environment_id is required");
        }
        let opts = self.resolve_direct_udp_service_opts(opts).await?;
        if let Some(service) = render_direct_udp_service(&self.namespace, &opts) {
            self.ensure_dynamic_create_first_paced(
                self.services(),
                &direct_udp_service_name(&opts.environment_id),
                service,
            )
            .await?;
        }
        Ok(())
    }

    /// Ensures the post-bind per-environment access objects (`cw-daemon-<env>`
    /// ClusterIP Service, and `cw-daemon-net-<env>` NetworkPolicy when
    /// `create_network_policy` is true) on a dedicated concurrency semaphore,
    /// overlapped with `bound -> access_ready` and awaited before transitioning
    /// to `running`. When the static cluster-owned `cw-direct-warm-claimed`
    /// policy is verified current, direct warm creates pass
    /// `create_network_policy = false` to skip the redundant per-environment
    /// NetworkPolicy (#7140).
    pub async fn ensure_post_bind_access_stack(
        &self,
        opts: &TemplateOpts,
        create_network_policy: bool,
    ) -> anyhow::Result<()> {
        if opts.environment_id.trim().is_empty() {
            anyhow::bail!("ensure post-bind access stack: environment_id is required");
        }
        let sem = k8s_post_bind_mutation_semaphore();
        let daemon_service_name = workspace_daemon_service_name(&opts.environment_id);
        let daemon_service = self.ensure_dynamic_create_first_on(
            sem,
            self.services(),
            &daemon_service_name,
            render_workspace_daemon_service(&self.namespace, opts),
        );
        let network_policy = async {
            if create_network_policy
                && (opts.network_policy_management.is_empty()
                    || opts.network_policy_management == "Managed")
            {
                self.ensure_dynamic_create_first_on(
                    sem,
                    self.network_policies(),
                    &workspace_daemon_network_policy_name(&opts.environment_id),
                    render_workspace_daemon_network_policy(&self.namespace, opts),
                )
                .await
            } else {
                Ok(())
            }
        };
        tokio::try_join!(daemon_service, network_policy)?;
        Ok(())
    }

    /// Creates only `cw-daemon-<env>` ClusterIP Service on the low-concurrency
    /// background lane after a direct warm create has already transitioned to
    /// `running` under the static `cw-direct-warm-claimed` NetworkPolicy.
    pub async fn ensure_daemon_service_background(
        &self,
        opts: &TemplateOpts,
    ) -> anyhow::Result<()> {
        if opts.environment_id.trim().is_empty() {
            anyhow::bail!("ensure background daemon service: environment_id is required");
        }
        let daemon_service_name = workspace_daemon_service_name(&opts.environment_id);
        self.ensure_dynamic_create_first_on(
            k8s_background_mutation_semaphore(),
            self.services(),
            &daemon_service_name,
            render_workspace_daemon_service(&self.namespace, opts),
        )
        .await
    }

    /// Deletes only `cw-daemon-<env>` ClusterIP Service (404 is success), used
    /// when a deferred post-running create raced with environment teardown.
    pub async fn delete_daemon_service(&self, env_id: &str) -> anyhow::Result<()> {
        if env_id.trim().is_empty() {
            anyhow::bail!("delete daemon service: environment_id is required");
        }
        super::delete_dynamic(&self.services(), &workspace_daemon_service_name(env_id)).await
    }

    /// Creates only `cw-tailnet-udp-<env>` LoadBalancer Service on the
    /// low-concurrency background lane after a broker-mode `standard` direct
    /// warm create has already transitioned to `running`.
    pub async fn ensure_direct_udp_service_background(
        &self,
        opts: &TemplateOpts,
    ) -> anyhow::Result<()> {
        if opts.environment_id.trim().is_empty() {
            anyhow::bail!("ensure background direct-UDP service: environment_id is required");
        }
        let opts = self.resolve_direct_udp_service_opts(opts).await?;
        if let Some(service) = render_direct_udp_service(&self.namespace, &opts) {
            self.ensure_dynamic_create_first_on(
                k8s_background_mutation_semaphore(),
                self.services(),
                &direct_udp_service_name(&opts.environment_id),
                service,
            )
            .await?;
        }
        Ok(())
    }

    /// Deletes only `cw-tailnet-udp-<env>` LoadBalancer Service (404 is
    /// success), used when a deferred post-running create raced with
    /// environment teardown.
    pub async fn delete_direct_udp_service(&self, env_id: &str) -> anyhow::Result<()> {
        if env_id.trim().is_empty() {
            anyhow::bail!("delete direct-UDP service: environment_id is required");
        }
        super::delete_dynamic(&self.services(), &direct_udp_service_name(env_id)).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn k8s_api_error(code: u16, reason: &str) -> kube::Error {
        kube::Error::Api(
            kube::core::Status {
                metadata: Default::default(),
                status: Some(kube::core::response::StatusSummary::Failure),
                message: format!("status {code}"),
                reason: reason.to_owned(),
                details: None,
                code,
            }
            .boxed(),
        )
    }

    #[tokio::test]
    async fn paced_mutation_retries_transient_429_and_succeeds() {
        let sem = Arc::new(Semaphore::new(4));
        let attempts = AtomicUsize::new(0);
        let delays = [Duration::ZERO; 3];
        let result = retry_paced_k8s_mutation_with(&sem, "create", "cw-svc-test", &delays, || {
            let n = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if n < 2 {
                    Err(k8s_api_error(429, "TooManyRequests"))
                } else {
                    Ok("created")
                }
            }
        })
        .await;

        assert_eq!(result.unwrap(), "created");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn paced_mutation_does_not_retry_non_429_errors() {
        let sem = Arc::new(Semaphore::new(4));
        let attempts = AtomicUsize::new(0);
        let delays = [Duration::ZERO; 3];
        let result: Result<(), kube::Error> =
            retry_paced_k8s_mutation_with(&sem, "create", "cw-svc-test", &delays, || {
                attempts.fetch_add(1, Ordering::SeqCst);
                async { Err(k8s_api_error(409, "Conflict")) }
            })
            .await;

        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn paced_mutation_stops_after_bounded_429_retries() {
        let sem = Arc::new(Semaphore::new(4));
        let attempts = AtomicUsize::new(0);
        let delays = [Duration::ZERO; 3];
        let result: Result<(), kube::Error> =
            retry_paced_k8s_mutation_with(&sem, "create", "cw-svc-test", &delays, || {
                attempts.fetch_add(1, Ordering::SeqCst);
                async { Err(k8s_api_error(429, "TooManyRequests")) }
            })
            .await;

        assert!(is_k8s_too_many_requests(&result.unwrap_err()));
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn paced_mutation_bounds_concurrent_in_flight_calls() {
        let sem = Arc::new(Semaphore::new(3));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for i in 0..12 {
            let sem = Arc::clone(&sem);
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            tasks.push(tokio::spawn(async move {
                let delays = [Duration::ZERO; 1];
                retry_paced_k8s_mutation_with(&sem, "create", &format!("svc-{i}"), &delays, || {
                    let active = Arc::clone(&active);
                    let peak = Arc::clone(&peak);
                    async move {
                        let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(current, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        active.fetch_sub(1, Ordering::SeqCst);
                        Ok::<(), kube::Error>(())
                    }
                })
                .await
                .unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(peak.load(Ordering::SeqCst) <= 3);
        assert!(peak.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn pre_bind_access_stack_defers_workspace_daemon_cluster_service() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, Response, StatusCode};
        use std::sync::Mutex;

        let created = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let created_srv = Arc::clone(&created);
        let service = Router::new().fallback(move |request: Request<Body>| {
            let created = Arc::clone(&created_srv);
            async move {
                let path = request.uri().path().to_owned();
                let body_bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let doc: Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
                let kind = doc
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let name = doc
                    .pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if !name.is_empty() {
                    created.lock().unwrap().push((kind, name));
                }
                let resp_body = if path.contains("/services") {
                    serde_json::json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "ok"}})
                } else {
                    serde_json::json!({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "ok"}})
                };
                Response::builder()
                    .status(StatusCode::CREATED)
                    .header("content-type", "application/json")
                    .body(Body::from(resp_body.to_string()))
                    .unwrap()
            }
        });
        let client = SandboxClient::new(kube::Client::new(service, "default"), "dev-sandboxes");
        let opts = TemplateOpts {
            environment_id: "1d214e0a-9808-49f9-9a69-9615faf820f7".to_owned(),
            direct_udp_lb_enabled: true,
            direct_udp_lb_ip: "203.0.113.10".to_owned(),
            direct_udp_lb_port: 41001,
            ..Default::default()
        };

        client.ensure_pre_bind_access_stack(&opts).await.unwrap();
        let pre_bind = std::mem::take(&mut *created.lock().unwrap());
        assert_eq!(
            pre_bind,
            vec![(
                "Service".to_owned(),
                direct_udp_service_name(&opts.environment_id)
            )],
            "pre-bind access stack must create only direct-UDP Service before bind"
        );

        client
            .ensure_post_bind_access_stack(&opts, true)
            .await
            .unwrap();
        let post_bind: std::collections::BTreeSet<_> =
            std::mem::take(&mut *created.lock().unwrap())
                .into_iter()
                .collect();
        assert_eq!(
            post_bind,
            std::collections::BTreeSet::from([
                (
                    "Service".to_owned(),
                    workspace_daemon_service_name(&opts.environment_id),
                ),
                (
                    "NetworkPolicy".to_owned(),
                    workspace_daemon_network_policy_name(&opts.environment_id),
                ),
            ]),
            "post-bind access stack with create_network_policy=true must create cw-daemon-<env> Service and NetworkPolicy"
        );

        // When cw-direct-warm-claimed covers the claimed direct-warm Pod,
        // post-bind access stack skips cw-daemon-net-<env> and creates only
        // the cw-daemon-<env> Service.
        client
            .ensure_post_bind_access_stack(&opts, false)
            .await
            .unwrap();
        let post_bind_shared = std::mem::take(&mut *created.lock().unwrap());
        assert_eq!(
            post_bind_shared,
            vec![(
                "Service".to_owned(),
                workspace_daemon_service_name(&opts.environment_id),
            )],
            "post-bind access stack with create_network_policy=false must skip cw-daemon-net-<env>"
        );

        // Fresh create with direct-UDP disabled must perform zero K8s calls pre-bind.
        let no_udp_opts = TemplateOpts {
            environment_id: "1d214e0a-9808-49f9-9a69-9615faf820f7".to_owned(),
            direct_udp_lb_enabled: false,
            ..Default::default()
        };
        client
            .ensure_pre_bind_access_stack(&no_udp_opts)
            .await
            .unwrap();
        assert!(
            created.lock().unwrap().is_empty(),
            "pre-bind access stack with direct-UDP disabled must not issue K8s mutations"
        );

        // Background daemon service helper creates only cw-daemon-<env> Service.
        client
            .ensure_daemon_service_background(&opts)
            .await
            .unwrap();
        let bg = std::mem::take(&mut *created.lock().unwrap());
        assert_eq!(
            bg,
            vec![(
                "Service".to_owned(),
                workspace_daemon_service_name(&opts.environment_id),
            )]
        );
    }

    #[test]
    fn parse_pvc_delete_max_in_flight_clamps_and_defaults() {
        assert_eq!(
            parse_pvc_delete_max_in_flight(None),
            K8S_PVC_DELETE_MAX_IN_FLIGHT_DEFAULT
        );
        assert_eq!(
            parse_pvc_delete_max_in_flight(Some("")),
            K8S_PVC_DELETE_MAX_IN_FLIGHT_DEFAULT
        );
        assert_eq!(
            parse_pvc_delete_max_in_flight(Some("0")),
            K8S_PVC_DELETE_MAX_IN_FLIGHT_DEFAULT
        );
        assert_eq!(
            parse_pvc_delete_max_in_flight(Some("invalid")),
            K8S_PVC_DELETE_MAX_IN_FLIGHT_DEFAULT
        );
        assert_eq!(parse_pvc_delete_max_in_flight(Some(" 6 ")), 6);
        assert_eq!(
            parse_pvc_delete_max_in_flight(Some("999")),
            K8S_PVC_DELETE_MAX_IN_FLIGHT_MAX
        );
    }

    #[tokio::test]
    async fn pvc_delete_permit_caps_concurrency_and_isolates_create_lane() {
        let sem = Arc::new(Semaphore::new(2));
        let far_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let p1 = acquire_pvc_delete_permit_from(&sem, far_deadline)
            .await
            .expect("first permit");
        let p2 = acquire_pvc_delete_permit_from(&sem, far_deadline)
            .await
            .expect("second permit");

        // Third concurrent PVC delete must time out when the lane is full.
        let short_deadline = tokio::time::Instant::now() + Duration::from_millis(20);
        assert!(
            acquire_pvc_delete_permit_from(&sem, short_deadline)
                .await
                .is_none(),
            "third concurrent PVC delete must wait behind the semaphore cap"
        );

        // Create mutations use an independent semaphore and proceed immediately
        // even while the PVC delete lane is saturated.
        let create_ok = retry_paced_k8s_mutation("create", "burst-slot", || async {
            Ok::<_, kube::Error>(42usize)
        })
        .await
        .expect("create lane must not block on saturated PVC delete lane");
        assert_eq!(create_ok, 42);

        // Releasing one PVC delete permit immediately unblocks the next waiter.
        let waiter_sem = Arc::clone(&sem);
        let waiter = tokio::spawn(async move {
            acquire_pvc_delete_permit_from(
                &waiter_sem,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await
            .is_some()
        });
        tokio::task::yield_now().await;
        drop(p1);
        assert!(waiter.await.unwrap());
        drop(p2);
    }
}
