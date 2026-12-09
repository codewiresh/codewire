//! Zero-TTL single-flight coalescing for namespace `NetworkPolicy` lists and
//! memoization of immutable static direct-warm rendered policies (#7140).
//!
//! Security invariants:
//! - `workspace_network_policies` keeps a strict 0 ms cache TTL: every caller
//!   receives a live Kubernetes `LIST NetworkPolicies` snapshot whose fetch was
//!   already in progress when the caller arrived (or started by the caller).
//!   The in-flight entry is removed before waking waiters so subsequent callers
//!   always issue a fresh live `LIST`.
//! - Static rendered direct-warm policies (`cw-direct-warm-pool` and
//!   `cw-direct-warm-claimed`) depend exclusively on immutable process-wide
//!   `KubernetesRenderConfig` plus `(Isolation, Option<runtime_class>)` and
//!   hold zero cluster state.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::watch;

use super::super::Isolation;
use super::super::observation::{NamedNetworkPolicy, NetworkPolicyFacts};

type FlightOutcome = Option<Result<Arc<Vec<NamedNetworkPolicy>>, String>>;
type FlightMap = Mutex<HashMap<String, watch::Receiver<FlightOutcome>>>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DirectClaimedKey {
    isolation: Isolation,
    runtime_class: Option<String>,
}

/// Bounded upper limit on memoized `(Isolation, runtime_class)` combinations
/// (`O(1)` memory even under arbitrary Pod `runtimeClassName` labels).
const MAX_STATIC_RENDERED_POLICIES: usize = 32;

/// Coalesces concurrent live `LIST NetworkPolicies` calls per namespace and
/// memoizes immutable static direct-warm rendered `NetworkPolicyFacts`.
#[derive(Default)]
pub(super) struct NetworkPolicyFlight {
    in_flight: FlightMap,
    direct_pool_rendered: Mutex<HashMap<Isolation, Option<NetworkPolicyFacts>>>,
    direct_claimed_rendered: Mutex<HashMap<DirectClaimedKey, Option<NetworkPolicyFacts>>>,
}

struct LeaderGuard<'a> {
    in_flight: &'a FlightMap,
    namespace: String,
    sender: Option<watch::Sender<FlightOutcome>>,
}

impl<'a> LeaderGuard<'a> {
    fn complete(mut self, outcome: Result<Arc<Vec<NamedNetworkPolicy>>, String>) {
        // Remove the map entry BEFORE waking waiters so any caller arriving
        // after this live LIST completes starts a fresh live LIST (0 ms TTL).
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.namespace);
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(Some(outcome));
        }
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            // Leader was cancelled before completing; remove entry and drop
            // sender so waiters observe closure and retry cleanly.
            self.in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.namespace);
            drop(sender);
        }
    }
}

impl NetworkPolicyFlight {
    pub(super) async fn list_workspace_policies(
        &self,
        client: &kube::Client,
        namespace: &str,
    ) -> anyhow::Result<Vec<NamedNetworkPolicy>> {
        self.coalesce_list(namespace, || {
            super::attestation::network_policies(client, namespace)
        })
        .await
    }

    pub(super) fn direct_pool_policy(
        &self,
        rendering: &super::rendering::KubernetesRenderConfig,
        isolation: Isolation,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        self.memoize_direct_pool(isolation, || {
            rendering
                .direct_warm_pool_network_policy(isolation)
                .map(super::attestation::rendered_network_policy)
                .transpose()
        })
    }

    pub(super) fn direct_claimed_policy(
        &self,
        rendering: &super::rendering::KubernetesRenderConfig,
        isolation: Isolation,
        runtime_class: Option<&str>,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        self.memoize_direct_claimed(isolation, runtime_class, || {
            rendering
                .direct_warm_claimed_network_policy(isolation, runtime_class)
                .map(super::attestation::rendered_network_policy)
                .transpose()
        })
    }

    /// Runs `fetch` at most once concurrently per `namespace`, sharing the live
    /// result across all callers that arrive while that single `LIST` is in
    /// flight.
    pub(super) async fn coalesce_list<F, Fut>(
        &self,
        namespace: &str,
        fetch: F,
    ) -> anyhow::Result<Vec<NamedNetworkPolicy>>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = anyhow::Result<Vec<NamedNetworkPolicy>>>,
    {
        loop {
            let role = {
                let mut map = self
                    .in_flight
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(receiver) = map.get(namespace) {
                    Ok(receiver.clone())
                } else {
                    let (sender, receiver) = watch::channel(None);
                    map.insert(namespace.to_owned(), receiver);
                    Err(LeaderGuard {
                        in_flight: &self.in_flight,
                        namespace: namespace.to_owned(),
                        sender: Some(sender),
                    })
                }
            };
            match role {
                Err(guard) => {
                    let result = fetch().await;
                    match result {
                        Ok(policies) => {
                            let shared = Arc::new(policies);
                            guard.complete(Ok(Arc::clone(&shared)));
                            return Ok(Arc::try_unwrap(shared).unwrap_or_else(|arc| (*arc).clone()));
                        }
                        Err(error) => {
                            let message = error.to_string();
                            guard.complete(Err(message));
                            return Err(error);
                        }
                    }
                }
                Ok(mut receiver) => {
                    loop {
                        if let Some(outcome) = receiver.borrow_and_update().clone() {
                            return match outcome {
                                Ok(shared) => Ok((*shared).clone()),
                                Err(message) => Err(anyhow::anyhow!(message)),
                            };
                        }
                        if receiver.changed().await.is_err() {
                            // Leader was cancelled before publishing a result;
                            // retry the loop so one waiter becomes the leader.
                            break;
                        }
                    }
                }
            }
        }
    }

    pub(super) fn memoize_direct_pool<F>(
        &self,
        isolation: Isolation,
        render: F,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>>
    where
        F: FnOnce() -> anyhow::Result<Option<NetworkPolicyFacts>>,
    {
        if let Some(cached) = self
            .direct_pool_rendered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&isolation)
            .cloned()
        {
            return Ok(cached);
        }
        let rendered = render()?;
        let mut cache = self
            .direct_pool_rendered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if cache.len() < MAX_STATIC_RENDERED_POLICIES {
            cache.insert(isolation, rendered.clone());
        }
        Ok(rendered)
    }

    pub(super) fn memoize_direct_claimed<F>(
        &self,
        isolation: Isolation,
        runtime_class: Option<&str>,
        render: F,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>>
    where
        F: FnOnce() -> anyhow::Result<Option<NetworkPolicyFacts>>,
    {
        let key = DirectClaimedKey {
            isolation,
            runtime_class: runtime_class.map(str::to_owned),
        };
        if let Some(cached) = self
            .direct_claimed_rendered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned()
        {
            return Ok(cached);
        }
        let rendered = render()?;
        let mut cache = self
            .direct_claimed_rendered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if cache.len() < MAX_STATIC_RENDERED_POLICIES {
            cache.insert(key, rendered.clone());
        }
        Ok(rendered)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::Barrier;

    use super::*;

    fn sample_policy(name: &str) -> NamedNetworkPolicy {
        NamedNetworkPolicy {
            name: name.to_owned(),
            facts: NetworkPolicyFacts {
                spec: serde_json::json!({"podSelector": {}}),
            },
        }
    }

    #[tokio::test]
    async fn concurrent_list_callers_share_one_live_fetch_and_next_call_refetches() {
        let flight = Arc::new(NetworkPolicyFlight::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Barrier::new(2));
        let release = Arc::new(tokio::sync::Notify::new());

        let f1 = {
            let flight = Arc::clone(&flight);
            let calls = Arc::clone(&calls);
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            tokio::spawn(async move {
                flight
                    .coalesce_list("prod-sandboxes", || {
                        let calls = Arc::clone(&calls);
                        let started = Arc::clone(&started);
                        let release = Arc::clone(&release);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            started.wait().await;
                            release.notified().await;
                            Ok(vec![sample_policy("cw-direct-warm-claimed")])
                        }
                    })
                    .await
            })
        };

        // Wait until leader has entered fetch.
        started.wait().await;

        let mut waiters = Vec::new();
        for _ in 0..8 {
            let flight = Arc::clone(&flight);
            let calls = Arc::clone(&calls);
            waiters.push(tokio::spawn(async move {
                flight
                    .coalesce_list("prod-sandboxes", || {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok(vec![sample_policy("unexpected-second-fetch")])
                        }
                    })
                    .await
            }));
        }

        // Let waiter tasks subscribe to the in-flight watch channel.
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        release.notify_one();

        let leader_res = f1.await.unwrap().unwrap();
        assert_eq!(leader_res.len(), 1);
        assert_eq!(leader_res[0].name, "cw-direct-warm-claimed");
        for waiter in waiters {
            let res = waiter.await.unwrap().unwrap();
            assert_eq!(res.len(), 1);
            assert_eq!(res[0].name, "cw-direct-warm-claimed");
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "all concurrent callers must share one live LIST"
        );

        // Next call after completion must issue a fresh live LIST (0 ms TTL).
        let after = flight
            .coalesce_list("prod-sandboxes", || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![sample_policy("fresh-live-policy")])
                }
            })
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(after[0].name, "fresh-live-policy");
    }

    #[tokio::test]
    async fn cancelled_leader_wakes_waiter_to_run_fresh_fetch() {
        let flight = Arc::new(NetworkPolicyFlight::default());
        let entered = Arc::new(Barrier::new(2));

        let leader = {
            let flight = Arc::clone(&flight);
            let entered = Arc::clone(&entered);
            tokio::spawn(async move {
                let _ = flight
                    .coalesce_list("prod-sandboxes", || {
                        let entered = Arc::clone(&entered);
                        async move {
                            entered.wait().await;
                            std::future::pending::<anyhow::Result<Vec<NamedNetworkPolicy>>>().await
                        }
                    })
                    .await;
            })
        };

        entered.wait().await;

        let waiter = {
            let flight = Arc::clone(&flight);
            tokio::spawn(async move {
                flight
                    .coalesce_list("prod-sandboxes", || async {
                        Ok(vec![sample_policy("recovered")])
                    })
                    .await
            })
        };

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        leader.abort();
        let _ = leader.await;

        let res = waiter.await.unwrap().unwrap();
        assert_eq!(res[0].name, "recovered");
    }
}
