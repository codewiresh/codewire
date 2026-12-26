//! Claim-time wake knock for a paused `standard` warm-pool Pod (#5602, #6718,
//! `docs/dev/IDLE-STOP.md`, "Suspend"): once orchestration records a binding
//! for a `standard` Pod — or reconciles an already-recorded binding during
//! create, start or resize — one best-effort TCP connect to its port `7777`
//! trips `pod-runtime`'s `serve_published` wake path (`~50 ms`), resuming
//! vCPUs, delivering any renewed kubelet tokens while frozen, and thawing the
//! guest daemon so its `BindWorkspace` call completes immediately.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::super::env_data::EnvironmentRow;
use super::WriteOutcome;
use crate::sandbox::template::{RUNTIME_PROFILE_STANDARD, WORKSPACE_DAEMON_PORT};

/// Bound on one best-effort claim wake knock so an unreachable Pod never
/// leaks a background task.
const CLAIM_WAKE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum per-attempt connect bound so a SYN dropped during warm-member policy
/// regeneration retries on a fresh socket instead of waiting for the kernel's
/// 1 s TCP SYN RTO.
const CLAIM_WAKE_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(250);
/// Adaptive connect-timeout ladder for claim wake knocks: a healthy in-cluster
/// SYN/SYN-ACK finishes in < 2 ms, while a SYN dropped during Cilium BPF
/// endpoint reload after `PATCH Pod` stalls until the attempt timeout expires.
/// Starting at 50 ms recovers ~200 ms earlier on a first-attempt drop and backs
/// off to [`CLAIM_WAKE_ATTEMPT_TIMEOUT`] on later attempts.
const CLAIM_WAKE_ATTEMPT_TIMEOUT_STEPS: [Duration; 4] = [
    Duration::from_millis(35),
    Duration::from_millis(60),
    Duration::from_millis(100),
    CLAIM_WAKE_ATTEMPT_TIMEOUT,
];
/// Interval between follow-up claim wake knocks while a create is still
/// waiting for the bound `standard` Pod's daemon to record its SSH host key.
///
/// Guards against the TOCTOU race where the VM was still running when the
/// initial wake knock connected (making that connect a no-op), then entered
/// its unbound `WARM_IDLE_PAUSE_GRACE` suspend a few hundred milliseconds
/// later before its `BindWorkspace` poll observed the binding. Dropped as soon
/// as access is proven, so normal warm hits (~50-150 ms) never send a second
/// knock.
const CLAIM_WAKE_REKNOCK_INTERVAL: Duration = Duration::from_millis(400);

/// Scoped guard returned by [`wake_bound_standard_pod_until_ready`]. Aborts
/// its background re-knock task on drop so no wake knocks are ever sent after
/// the caller finishes proving access, loses authority, or times out.
pub(crate) struct ClaimWakeGuard(Option<tokio::task::JoinHandle<()>>);

impl Drop for ClaimWakeGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}
/// Short adaptive backoff after an immediate connect error (for example
/// `ECONNREFUSED` or `EHOSTUNREACH` while Cilium reloads the claimed Pod's BPF
/// program) so transient claim-time races retry promptly instead of leaving the
/// VM paused (codewire#7825).
const CLAIM_WAKE_ERROR_BACKOFF_STEPS: [Duration; 3] = [
    Duration::from_millis(10),
    Duration::from_millis(20),
    Duration::from_millis(40),
];

fn claim_wake_attempt_timeout(attempt_index: u32, max_timeout: Duration) -> Duration {
    CLAIM_WAKE_ATTEMPT_TIMEOUT_STEPS
        .get(attempt_index as usize)
        .copied()
        .unwrap_or(max_timeout)
        .min(max_timeout)
}

fn claim_wake_error_backoff(error_index: u32) -> Duration {
    CLAIM_WAKE_ERROR_BACKOFF_STEPS
        .get(error_index as usize)
        .copied()
        .unwrap_or(
            *CLAIM_WAKE_ERROR_BACKOFF_STEPS
                .last()
                .unwrap_or(&Duration::from_millis(50)),
        )
}

/// Non-running bindable states in which an already-recorded
/// (`WriteOutcome::Unchanged`) `standard` binding still wakes on retry or
/// reconcile (#6718).
///
/// Only `running` Sandboxes can be user- or idle-suspended (`suspended_at`),
/// so excluding `running` (and any unknown state) guarantees an intentionally
/// suspended Sandbox is never woken by an unchanged reconcile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetryWakeState {
    Pending,
    Creating,
    Starting,
    Resizing,
    Restoring,
}

impl RetryWakeState {
    fn parse(state: &str) -> Option<Self> {
        match state {
            "pending" => Some(Self::Pending),
            "creating" => Some(Self::Creating),
            "starting" => Some(Self::Starting),
            "resizing" => Some(Self::Resizing),
            "restoring" => Some(Self::Restoring),
            _ => None,
        }
    }
}

/// How often [`super::bind_before_ready`] re-reads the whole chain past the
/// fast window while the caller waits.
pub(super) const EARLY_BIND_POLL: Duration = Duration::from_millis(500);
/// Warm adoption converges within a few hundred milliseconds of its claim.
pub(super) const EARLY_BIND_FAST_WINDOW: Duration = Duration::from_secs(2);
pub(super) const EARLY_BIND_FAST_POLL: Duration = Duration::from_millis(100);

pub(super) fn early_bind_poll(waited: Duration) -> Duration {
    if waited < EARLY_BIND_FAST_WINDOW {
        EARLY_BIND_FAST_POLL
    } else {
        EARLY_BIND_POLL
    }
}

/// Whether a committed binding write should send a wake knock to a `standard`
/// Pod.
///
/// - `WriteOutcome::Recorded` always wakes: this call just bound a fresh Pod
///   UID that may be paused in the warm pool waiting for its claim.
/// - `WriteOutcome::Unchanged` wakes only when both `env_state` and every
///   fenced state in `states` are non-running startup/recovery states. Because
///   the fenced transaction already verified `environments.state IN states`,
///   requiring every allowed state to exclude `running` guarantees a suspended
///   `running` Sandbox is never woken.
pub(super) fn should_wake_bound_standard_pod(
    outcome: WriteOutcome,
    env_state: &str,
    states: &[&str],
) -> bool {
    match outcome {
        WriteOutcome::Recorded => true,
        WriteOutcome::Unchanged => {
            !states.is_empty()
                && RetryWakeState::parse(env_state).is_some()
                && states
                    .iter()
                    .all(|state| RetryWakeState::parse(state).is_some())
        }
    }
}

/// Returns the `(pod_ip, port)` socket address to knock for a `standard` Pod,
/// or `None` for any other runtime profile or an invalid IP.
pub(super) fn claim_wake_target(runtime_profile: &str, pod_ip: &str) -> Option<SocketAddr> {
    let port = u16::try_from(WORKSPACE_DAEMON_PORT).ok()?;
    claim_wake_target_on_port(runtime_profile, pod_ip, port)
}

fn claim_wake_target_on_port(runtime_profile: &str, pod_ip: &str, port: u16) -> Option<SocketAddr> {
    if runtime_profile != RUNTIME_PROFILE_STANDARD {
        return None;
    }
    let ip: IpAddr = pod_ip.trim().parse().ok()?;
    Some(SocketAddr::new(ip, port))
}

/// Returns the wake socket address for a committed binding write, or `None`
/// when this outcome/state must not wake, for any non-`standard` runtime
/// profile, or for an invalid IP.
pub(super) fn claim_wake_target_for_bind(
    outcome: WriteOutcome,
    env_state: &str,
    states: &[&str],
    runtime_profile: &str,
    pod_ip: &str,
) -> Option<SocketAddr> {
    if !should_wake_bound_standard_pod(outcome, env_state, states) {
        return None;
    }
    claim_wake_target(runtime_profile, pod_ip)
}

#[cfg(test)]
tokio::task_local! {
    static TEST_WAKE_OBSERVER: std::sync::Arc<std::sync::Mutex<Vec<(String, SocketAddr)>>>;
}

/// Runs `future` while capturing every wake target [`wake_bound_standard_pod`]
/// would knock in this task instead of dialing the network.
#[cfg(test)]
pub(super) async fn capture_wake_knocks<F, T>(future: F) -> (T, Vec<(String, SocketAddr)>)
where
    F: std::future::Future<Output = T>,
{
    let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let value = TEST_WAKE_OBSERVER
        .scope(std::sync::Arc::clone(&recorded), future)
        .await;
    let knocks = recorded
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    (value, knocks)
}

/// Fires one detached, best-effort TCP connect to `pod_ip:7777` right after
/// TX1 atomically leases an exclusive `standard` direct warm-Pod slot,
/// overlapping Cloud Hypervisor VM unpause and guest `BindWorkspace` reconnect
/// with the K8s Pod identity label patch and TX2 binding commit (#8009).
///
/// Security: TX1 already exclusively leased the slot to `env.id`, and
/// `BindWorkspace` still requires both the stamped Pod identity labels and the
/// committed TX2 binding before issuing any workspace credentials.
pub(crate) fn pre_wake_leased_standard_pod(env: &EnvironmentRow, states: &[&str], pod_ip: &str) {
    let Some(target) = claim_wake_target_for_bind(
        WriteOutcome::Unchanged,
        &env.state,
        states,
        &env.runtime_profile,
        pod_ip,
    ) else {
        return;
    };
    #[cfg(test)]
    if TEST_WAKE_OBSERVER
        .try_with(|recorded| {
            recorded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((env.id.clone(), target));
        })
        .is_ok()
    {
        return;
    }
    spawn_claim_wake_knock(env.id.clone(), target);
}

/// Fires one detached, best-effort TCP connect to `pod_ip:7777` when `env` is
/// a `standard` Sandbox whose binding write should wake a paused warm-pool
/// member.
pub(crate) fn wake_bound_standard_pod(
    outcome: WriteOutcome,
    env: &EnvironmentRow,
    states: &[&str],
    pod_ip: &str,
) {
    let Some(target) =
        claim_wake_target_for_bind(outcome, &env.state, states, &env.runtime_profile, pod_ip)
    else {
        return;
    };
    #[cfg(test)]
    if TEST_WAKE_OBSERVER
        .try_with(|recorded| {
            recorded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((env.id.clone(), target));
        })
        .is_ok()
    {
        return;
    }
    spawn_claim_wake_knock(env.id.clone(), target);
}

/// Fires an immediate claim wake knock to `pod_ip:7777` and repeats it every
/// [`CLAIM_WAKE_REKNOCK_INTERVAL`] until the returned [`ClaimWakeGuard`] is
/// dropped.
///
/// Only runs when [`claim_wake_target_for_bind`] authorizes waking `env` (so
/// non-`standard` profiles and `running` Sandboxes return an inert guard).
pub(crate) fn wake_bound_standard_pod_until_ready(
    outcome: WriteOutcome,
    env: &EnvironmentRow,
    states: &[&str],
    pod_ip: &str,
) -> ClaimWakeGuard {
    let Some(target) =
        claim_wake_target_for_bind(outcome, &env.state, states, &env.runtime_profile, pod_ip)
    else {
        return ClaimWakeGuard(None);
    };
    #[cfg(test)]
    if TEST_WAKE_OBSERVER
        .try_with(|recorded| {
            recorded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((env.id.clone(), target));
        })
        .is_ok()
    {
        return ClaimWakeGuard(None);
    }
    spawn_periodic_claim_wake_knock(env.id.clone(), target, CLAIM_WAKE_REKNOCK_INTERVAL)
}

fn spawn_periodic_claim_wake_knock(
    environment_id: String,
    target: SocketAddr,
    reknock_interval: Duration,
) -> ClaimWakeGuard {
    ClaimWakeGuard(Some(tokio::spawn(async move {
        loop {
            let _ = send_claim_wake_knock(
                &environment_id,
                target,
                CLAIM_WAKE_ATTEMPT_TIMEOUT,
                CLAIM_WAKE_CONNECT_TIMEOUT,
            )
            .await;
            tokio::time::sleep(reknock_interval).await;
        }
    })))
}

#[cfg(test)]
fn wake_bound_standard_pod_on_port(
    outcome: WriteOutcome,
    env_id: &str,
    env_state: &str,
    states: &[&str],
    runtime_profile: &str,
    pod_ip: &str,
    port: u16,
) -> Option<tokio::task::JoinHandle<bool>> {
    if !should_wake_bound_standard_pod(outcome, env_state, states) {
        return None;
    }
    let target = claim_wake_target_on_port(runtime_profile, pod_ip, port)?;
    Some(spawn_claim_wake_knock(env_id.to_owned(), target))
}

pub(super) fn spawn_claim_wake_knock(
    environment_id: String,
    target: SocketAddr,
) -> tokio::task::JoinHandle<bool> {
    tokio::spawn(async move {
        send_claim_wake_knock(
            &environment_id,
            target,
            CLAIM_WAKE_ATTEMPT_TIMEOUT,
            CLAIM_WAKE_CONNECT_TIMEOUT,
        )
        .await
    })
}

async fn send_claim_wake_knock(
    environment_id: &str,
    target: SocketAddr,
    attempt_timeout: Duration,
    total_timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + total_timeout;
    let mut attempts = 0_u32;
    let mut connect_errors = 0_u32;
    let mut last_error: Option<String> = None;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            tracing::warn!(
                environment_id,
                %target,
                attempts,
                last_error = last_error.as_deref().unwrap_or("timeout"),
                "claim wake knock exhausted budget connecting to bound standard pod"
            );
            return false;
        }
        let step = claim_wake_attempt_timeout(attempts, attempt_timeout).min(remaining);
        attempts = attempts.saturating_add(1);
        match tokio::time::timeout(step, tokio::net::TcpStream::connect(target)).await {
            Ok(Ok(_stream)) => {
                tracing::debug!(
                    environment_id,
                    %target,
                    attempts,
                    "sent claim wake knock to bound standard pod"
                );
                return true;
            }
            Ok(Err(error)) => {
                last_error = Some(error.to_string());
                tracing::debug!(
                    environment_id,
                    %target,
                    attempts,
                    %error,
                    "claim wake knock connect error; retrying until deadline"
                );
                let backoff = claim_wake_error_backoff(connect_errors);
                connect_errors = connect_errors.saturating_add(1);
                let remaining_after =
                    deadline.saturating_duration_since(tokio::time::Instant::now());
                if !remaining_after.is_zero() {
                    tokio::time::sleep(backoff.min(remaining_after)).await;
                }
            }
            Err(_) => {
                last_error = Some("attempt_timeout".to_owned());
                // Dropped SYN: close the half-open socket and try a fresh SYN
                // instead of waiting for the kernel's 1 s retransmission timer.
                tracing::debug!(
                    environment_id,
                    %target,
                    attempts,
                    "claim wake knock attempt timed out; retrying connect"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn claim_wake_adaptive_ladders_start_fast_and_cap_at_bounds() {
        assert_eq!(
            claim_wake_attempt_timeout(0, CLAIM_WAKE_ATTEMPT_TIMEOUT),
            Duration::from_millis(35)
        );
        assert_eq!(
            claim_wake_attempt_timeout(1, CLAIM_WAKE_ATTEMPT_TIMEOUT),
            Duration::from_millis(60)
        );
        assert_eq!(
            claim_wake_attempt_timeout(2, CLAIM_WAKE_ATTEMPT_TIMEOUT),
            Duration::from_millis(100)
        );
        assert_eq!(
            claim_wake_attempt_timeout(3, CLAIM_WAKE_ATTEMPT_TIMEOUT),
            Duration::from_millis(250)
        );
        assert_eq!(
            claim_wake_attempt_timeout(9, CLAIM_WAKE_ATTEMPT_TIMEOUT),
            Duration::from_millis(250)
        );
        // Never exceeds a smaller caller-provided cap.
        assert_eq!(
            claim_wake_attempt_timeout(0, Duration::from_millis(25)),
            Duration::from_millis(25)
        );
        assert_eq!(claim_wake_error_backoff(0), Duration::from_millis(10));
        assert_eq!(claim_wake_error_backoff(1), Duration::from_millis(20));
        assert_eq!(claim_wake_error_backoff(2), Duration::from_millis(40));
        assert_eq!(claim_wake_error_backoff(9), Duration::from_millis(40));
    }

    #[test]
    fn claim_wake_target_selects_standard_profile_with_valid_ip_only() {
        assert_eq!(
            claim_wake_target("standard", "10.244.0.15"),
            Some(SocketAddr::from((Ipv4Addr::new(10, 244, 0, 15), 7777)))
        );
        assert_eq!(claim_wake_target("commodity", "10.244.0.15"), None);
        assert_eq!(claim_wake_target("", "10.244.0.15"), None);
        assert_eq!(claim_wake_target("standard", ""), None);
        assert_eq!(claim_wake_target("standard", "pod.example.internal"), None);
    }

    #[test]
    fn unchanged_binding_wakes_only_on_create_start_and_resize_states_for_standard() {
        let expected = Some(SocketAddr::from((Ipv4Addr::new(10, 244, 0, 15), 7777)));
        // Freshly recorded bindings always wake for a standard Pod.
        for state in [
            "pending",
            "creating",
            "starting",
            "resizing",
            "restoring",
            "running",
        ] {
            assert_eq!(
                claim_wake_target_for_bind(
                    WriteOutcome::Recorded,
                    state,
                    &[state],
                    "standard",
                    "10.244.0.15",
                ),
                expected,
                "Recorded should wake in state {state}"
            );
        }

        // #6718: retry/reconcile with an already-committed binding wakes on
        // create, start and resize paths so a re-paused warm-pool member wakes.
        for (state, states) in [
            ("pending", &["pending"][..]),
            ("creating", &["creating"][..]),
            ("creating", &["pending", "creating", "starting"][..]),
            ("starting", &["starting"][..]),
            ("resizing", &["resizing"][..]),
            ("restoring", &["restoring"][..]),
        ] {
            assert_eq!(
                claim_wake_target_for_bind(
                    WriteOutcome::Unchanged,
                    state,
                    states,
                    "standard",
                    "10.244.0.15",
                ),
                expected,
                "Unchanged should wake for state={state} states={states:?}"
            );
        }

        // Never wake a running (potentially user- or idle-suspended) Sandbox or
        // any non-startup state on WriteOutcome::Unchanged, nor when the fenced
        // state set allows `running`.
        for (state, states) in [
            ("running", &["running"][..]),
            ("creating", &["creating", "running"][..]),
            ("creating", &[][..]),
            ("suspended", &["suspended"][..]),
            ("suspending", &["suspending"][..]),
            ("stopped", &["stopped"][..]),
            ("stopping", &["stopping"][..]),
            ("error", &["error"][..]),
            ("destroyed", &["destroyed"][..]),
        ] {
            assert_eq!(
                claim_wake_target_for_bind(
                    WriteOutcome::Unchanged,
                    state,
                    states,
                    "standard",
                    "10.244.0.15",
                ),
                None,
                "Unchanged must not wake for state={state} states={states:?}"
            );
        }

        // Non-standard profiles and invalid/empty IPs never wake on Unchanged.
        for (profile, ip) in [
            ("commodity", "10.244.0.15"),
            ("confidential", "10.244.0.15"),
            ("", "10.244.0.15"),
            ("standard", ""),
            ("standard", "not-an-ip"),
        ] {
            assert_eq!(
                claim_wake_target_for_bind(
                    WriteOutcome::Unchanged,
                    "creating",
                    &["creating"],
                    profile,
                    ip,
                ),
                None,
                "Unchanged must not wake for profile={profile:?} ip={ip:?}"
            );
        }
    }

    #[tokio::test]
    async fn claim_wake_knock_connects_to_target_port() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.is_ok() });

        let knocked = spawn_claim_wake_knock("env-warm-wake".to_owned(), addr)
            .await
            .unwrap();
        assert!(knocked);
        assert!(accept.await.unwrap());
    }

    #[tokio::test]
    async fn periodic_claim_wake_guard_reknocks_until_dropped() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let guard = spawn_periodic_claim_wake_knock(
            "env-warm-reknock".to_owned(),
            addr,
            Duration::from_millis(30),
        );
        // Initial knock + at least one periodic re-knock while held.
        let first = tokio::time::timeout(Duration::from_secs(1), listener.accept()).await;
        assert!(first.is_ok(), "initial wake knock must connect");
        let second = tokio::time::timeout(Duration::from_secs(1), listener.accept()).await;
        assert!(second.is_ok(), "periodic re-knock must connect while held");

        // Dropping the guard aborts the task so no further knocks arrive.
        drop(guard);
        tokio::time::sleep(Duration::from_millis(20)).await;
        while tokio::time::timeout(Duration::from_millis(5), listener.accept())
            .await
            .is_ok()
        {}
        let after_drop = tokio::time::timeout(Duration::from_millis(120), listener.accept()).await;
        assert!(
            after_drop.is_err(),
            "no wake knocks may be sent after ClaimWakeGuard is dropped"
        );
    }

    #[tokio::test]
    async fn unchanged_create_reconcile_fires_tcp_wake_knock_and_running_does_not() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.is_ok() });

        let handle = wake_bound_standard_pod_on_port(
            WriteOutcome::Unchanged,
            "env-warm-retry",
            "creating",
            &["creating"],
            "standard",
            "127.0.0.1",
            port,
        )
        .expect("unchanged standard create reconcile must dispatch a wake knock");
        assert!(handle.await.unwrap());
        assert!(accept.await.unwrap());

        assert!(
            wake_bound_standard_pod_on_port(
                WriteOutcome::Unchanged,
                "env-suspended-running",
                "running",
                &["running"],
                "standard",
                "127.0.0.1",
                port,
            )
            .is_none(),
            "unchanged running reconcile must not dispatch a wake knock"
        );
        assert!(
            wake_bound_standard_pod_on_port(
                WriteOutcome::Unchanged,
                "env-commodity-retry",
                "creating",
                &["creating"],
                "commodity",
                "127.0.0.1",
                port,
            )
            .is_none(),
            "commodity create reconcile must not dispatch a wake knock"
        );
    }

    #[tokio::test]
    async fn claim_wake_knock_attempt_timeout_bounds_single_syn_below_rto() {
        assert!(CLAIM_WAKE_ATTEMPT_TIMEOUT < Duration::from_secs(1));
        assert!(CLAIM_WAKE_ATTEMPT_TIMEOUT < CLAIM_WAKE_CONNECT_TIMEOUT);

        // A persistently closed port retries until total_timeout and returns false
        // without exceeding its bounded wake budget.
        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let budget = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let knocked = send_claim_wake_knock(
            "env-closed",
            closed_addr,
            CLAIM_WAKE_ATTEMPT_TIMEOUT,
            budget,
        )
        .await;
        assert!(!knocked);
        assert!(started.elapsed() >= budget);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn claim_wake_knock_retries_transient_connection_refused_until_pod_accepts() {
        // Reserve an ephemeral port, drop it so initial connect attempts get
        // ECONNREFUSED, then re-bind after 120 ms to simulate Cilium BPF
        // program reload finishing right after bind (codewire#7825).
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let delayed_server = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let listener = TcpListener::bind(addr).await.unwrap();
            listener.accept().await.is_ok()
        });

        let knocked = send_claim_wake_knock(
            "env-transient-refused",
            addr,
            CLAIM_WAKE_ATTEMPT_TIMEOUT,
            Duration::from_secs(2),
        )
        .await;
        assert!(
            knocked,
            "wake knock must retry ECONNREFUSED and succeed once target accepts"
        );
        assert!(delayed_server.await.unwrap());
    }

    #[tokio::test]
    async fn pre_wake_leased_standard_pod_knocks_only_for_creating_standard_pods() {
        use crate::worker::env_data::PlainInlineEnvironmentInput;

        let make_row = |id: &str, state: &str, runtime_profile: &str| {
            EnvironmentRow::from_plain_inline_create(PlainInlineEnvironmentInput {
                id: id.to_owned(),
                org_id: "org-test".to_owned(),
                created_by: "user-test".to_owned(),
                preset_id: None,
                env_type: "sandbox".to_owned(),
                state: state.to_owned(),
                desired_state: "started".to_owned(),
                cpu_millicores: 2000,
                memory_mb: 4096,
                disk_gb: 20,
                isolation_tier: "standard".to_owned(),
                dedicated_cpu: false,
                systemd_workspace: false,
                runtime_profile: runtime_profile.to_owned(),
                storage_layout: Default::default(),
                systemd_environments_enabled: false,
                nested_kvm_enabled: false,
                ttl_seconds: None,
                project_spec: codewire_project::ProjectSpec::default(),
            })
            .expect("plain inline row")
        };

        let standard_creating = make_row("env-prewake-std", "creating", "standard");
        let commodity_creating = make_row("env-prewake-com", "creating", "commodity");
        let standard_running = make_row("env-prewake-run", "running", "standard");

        let (_, recorded) = capture_wake_knocks(async {
            pre_wake_leased_standard_pod(&standard_creating, &["creating"], "10.42.1.5");
            pre_wake_leased_standard_pod(&commodity_creating, &["creating"], "10.42.1.6");
            pre_wake_leased_standard_pod(&standard_running, &["creating"], "10.42.1.7");
            pre_wake_leased_standard_pod(&standard_creating, &["creating"], "not-an-ip");
        })
        .await;

        assert_eq!(
            recorded,
            vec![(
                "env-prewake-std".to_owned(),
                SocketAddr::from((Ipv4Addr::new(10, 42, 1, 5), 7777)),
            )],
            "pre_wake_leased_standard_pod must knock only creating standard pods with a valid IP"
        );
    }
}
