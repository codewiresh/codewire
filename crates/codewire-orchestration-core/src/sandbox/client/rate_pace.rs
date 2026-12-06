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
use tokio::sync::Semaphore;

use super::{SandboxClient, workspace_binding};

/// Maximum concurrent paced Kubernetes mutations across a burst, leaving APF
/// headroom for concurrent `TokenReview` and Pod reads from waking guests.
const K8S_MUTATION_MAX_IN_FLIGHT: usize = 32;

const K8S_429_RETRY_BASE_DELAYS: [Duration; 4] = [
    Duration::from_millis(50),
    Duration::from_millis(150),
    Duration::from_millis(350),
    Duration::from_millis(700),
];
const K8S_429_JITTER_MAX_MS: u64 = 40;

fn k8s_mutation_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(K8S_MUTATION_MAX_IN_FLIGHT)))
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
    pub(super) async fn ensure_dynamic_create_first_paced(
        &self,
        api: Api<DynamicObject>,
        name: &str,
        rendered: Value,
    ) -> anyhow::Result<()> {
        let is_service = rendered.get("kind").and_then(Value::as_str) == Some("Service");
        let obj: DynamicObject = serde_json::from_value(rendered)?;
        let post_params = PostParams::default();
        let existing =
            match retry_paced_k8s_mutation("create", name, || api.create(&post_params, &obj)).await
            {
                Ok(_) => return Ok(()),
                Err(kube::Error::Api(e)) if e.code == 409 => {
                    retry_paced_k8s_mutation("get", name, || api.get(name))
                        .await
                        .map_err(|e| anyhow::anyhow!("get {name}: {e}"))?
                }
                Err(e) => return Err(anyhow::anyhow!("create {name}: {e}")),
            };
        workspace_binding::replace_dynamic(api, name, obj, existing, is_service).await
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
}
