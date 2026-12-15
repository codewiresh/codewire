//! Zero-staleness in-flight request coalescing (`SingleFlight`) for concurrent
//! read-only identity and organization-list lookups triggered by parallel HTMX
//! fragment bursts (#7903).
//!
//! Entries exist in memory ONLY while an upstream call is actively in flight
//! and are removed *before* waiters are woken (and on leader drop/cancel), so
//! revocation, sign-out, 2FA changes, and org membership updates are visible
//! immediately on the very next request (0 ms staleness). Keys are SHA-256
//! hashes of the canonical session cookie so raw session tokens are never
//! retained in map keys.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex},
};

use connectrpc::{ConnectError, ErrorCode};
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;

use crate::error::WebError;

/// Compact cloneable projection of [`WebError`] for in-flight coalescing.
#[derive(Clone, Debug)]
pub(crate) enum CoalescedError {
    Unauthorized,
    IdentityUnavailable,
    Connect {
        code: ErrorCode,
        message: Option<String>,
    },
}

impl From<&WebError> for CoalescedError {
    fn from(error: &WebError) -> Self {
        match error {
            WebError::Unauthorized => Self::Unauthorized,
            WebError::Connect(connect) => Self::Connect {
                code: connect.code,
                message: connect.message.clone(),
            },
            _ => Self::IdentityUnavailable,
        }
    }
}

impl From<CoalescedError> for WebError {
    fn from(error: CoalescedError) -> Self {
        match error {
            CoalescedError::Unauthorized => Self::Unauthorized,
            CoalescedError::IdentityUnavailable => Self::IdentityUnavailable,
            CoalescedError::Connect { code, message } => {
                Self::Connect(ConnectError::new(code, message.unwrap_or_default()))
            }
        }
    }
}

/// Hash a canonical session cookie header value into a fixed-size coalescing key.
pub(crate) fn cookie_flight_key(cookie_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(cookie_bytes).into()
}

type Slot<T, E> = watch::Receiver<Option<Result<T, E>>>;
type FlightMap<T, E> = Arc<Mutex<HashMap<[u8; 32], Slot<T, E>>>>;

/// Coalesces concurrent identical in-flight futures under the same `[u8; 32]` key.
pub(crate) struct SingleFlight<T, E> {
    inflight: FlightMap<T, E>,
}

impl<T, E> Default for SingleFlight<T, E> {
    fn default() -> Self {
        Self {
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

struct CleanupGuard<T, E> {
    inflight: FlightMap<T, E>,
    key: [u8; 32],
    active: bool,
}

impl<T, E> CleanupGuard<T, E> {
    fn remove_now(&mut self) {
        if self.active {
            self.active = false;
            if let Ok(mut map) = self.inflight.lock() {
                map.remove(&self.key);
            }
        }
    }
}

impl<T, E> Drop for CleanupGuard<T, E> {
    fn drop(&mut self) {
        self.remove_now();
    }
}

impl<T, E> SingleFlight<T, E>
where
    T: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
{
    /// Execute `work` if no call for `key` is currently in flight, or await the
    /// active leader's result. If the leader is cancelled mid-flight, the waiter
    /// transparently retries `work` itself.
    pub(crate) async fn run<F, Fut>(&self, key: [u8; 32], work: F) -> Result<T, E>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        loop {
            let role = {
                let mut map = self
                    .inflight
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(rx) = map.get(&key) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(None);
                    map.insert(key, rx);
                    Ok(tx)
                }
            };

            match role {
                Ok(tx) => {
                    let mut guard = CleanupGuard {
                        inflight: Arc::clone(&self.inflight),
                        key,
                        active: true,
                    };
                    let result = work().await;
                    // Remove before broadcasting so requests arriving after
                    // completion always start a fresh upstream call (0 ms TTL).
                    guard.remove_now();
                    let _ = tx.send(Some(result.clone()));
                    return result;
                }
                Err(mut rx) => {
                    loop {
                        if let Some(result) = rx.borrow().clone() {
                            return result;
                        }
                        if rx.changed().await.is_err() {
                            // Leader was cancelled before producing a result;
                            // retry as a fresh leader/waiter.
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::sync::Notify;

    use super::*;

    #[tokio::test]
    async fn concurrent_calls_for_same_key_coalesce_and_next_call_is_fresh() {
        let flight: Arc<SingleFlight<String, CoalescedError>> = Arc::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let key = cookie_flight_key(b"codewire.session_token=same");

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let flight = Arc::clone(&flight);
            let calls = Arc::clone(&calls);
            let release = Arc::clone(&release);
            tasks.push(tokio::spawn(async move {
                flight
                    .run(key, || {
                        let calls = Arc::clone(&calls);
                        let release = Arc::clone(&release);
                        async move {
                            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                            release.notified().await;
                            Ok(format!("v{n}"))
                        }
                    })
                    .await
            }));
        }

        // Wait until the single leader is in flight, then release it.
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        release.notify_waiters();

        for task in tasks {
            assert_eq!(task.await.unwrap().unwrap(), "v1");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Immediately after completion, a subsequent call must NOT see a cached
        // value (0 ms staleness).
        let fresh = flight
            .run(key, || {
                let calls = Arc::clone(&calls);
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok(format!("v{n}"))
                }
            })
            .await
            .unwrap();
        assert_eq!(fresh, "v2");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn distinct_cookies_never_coalesce() {
        let flight: Arc<SingleFlight<String, CoalescedError>> = Arc::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let k1 = cookie_flight_key(b"codewire.session_token=alice");
        let k2 = cookie_flight_key(b"codewire.session_token=bob");

        let (r1, r2) = tokio::join!(
            flight.run(k1, || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok("alice".to_owned())
                }
            }),
            flight.run(k2, || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok("bob".to_owned())
                }
            })
        );
        assert_eq!(r1.unwrap(), "alice");
        assert_eq!(r2.unwrap(), "bob");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cancelled_leader_wakes_waiter_cleanly() {
        let flight: Arc<SingleFlight<String, CoalescedError>> = Arc::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let key = cookie_flight_key(b"codewire.session_token=cancel");

        let leader = {
            let flight = Arc::clone(&flight);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move {
                flight
                    .run(key, || {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            std::future::pending::<Result<String, CoalescedError>>().await
                        }
                    })
                    .await
            })
        };
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let waiter = {
            let flight = Arc::clone(&flight);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move {
                flight
                    .run(key, || {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok("recovered".to_owned())
                        }
                    })
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        leader.abort();
        let recovered = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(recovered, "recovered");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
