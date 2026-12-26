//! cw-egress's admission (#4000): the stream listener, the guest's hello,
//! the start limit, orchestration's `Admit`, the stream key and the Pod's
//! assignment watch. Each admitted stream goes to the supervisor. A session
//! version cw-egress does not accept gets the one constant version answer;
//! every other refusal is a close with no answer.
//!
//! Authenticated starts count against a per-VM limit keyed by the attested
//! Pod/VM UID (`claim_uid` on Metal V2, Pod UID on Kubernetes), so sibling VMs
//! sharing a host worker's Pod IP have independent budgets (#8577). Refused
//! unauthenticated attempts are limited per peer IP so an invalid-token flood
//! stops reaching orchestration.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use codewire_network_session::hosted::hello::{
    self, GuestHello, NONCE_LEN, PREFIX_LEN, StreamPurpose, TOKEN_LEN_LEN, VERSION_ANSWER,
    encode_answer,
};
use codewire_network_session::hosted::key::{StreamKeyInput, stream_key};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::admitted::AdmittedStream;
use crate::orchestration::{Admitted, Assignment, AssignmentError, CallError, Orchestration};
use crate::replacement::AdmissionLimiter;
use crate::reporter::Reporter;

/// How long a guest has to send its hello, and cw-egress to answer it.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// The first wait before a lost assignment watch is opened again.
const WATCH_RETRY_MIN: Duration = Duration::from_secs(1);
/// The longest wait before a lost assignment watch is opened again.
const WATCH_RETRY_MAX: Duration = Duration::from_secs(30);

/// What admission asks orchestration: orchestration itself, or a test's.
pub trait Admits: Send + Sync + 'static {
    fn admit(
        &self,
        guest_token: &str,
        peer: IpAddr,
        purpose: StreamPurpose,
    ) -> impl Future<Output = Result<Admitted, CallError>> + Send;

    /// Follows the Pod's assignment until orchestration ends it.
    fn watch(
        &self,
        pod_uid: &str,
        pod_name: &str,
        purpose: StreamPurpose,
        on_change: impl FnMut(Result<Assignment, AssignmentError>) + Send,
    ) -> impl Future<Output = Result<(), CallError>> + Send;
}

impl Admits for Orchestration {
    fn admit(
        &self,
        guest_token: &str,
        peer: IpAddr,
        purpose: StreamPurpose,
    ) -> impl Future<Output = Result<Admitted, CallError>> + Send {
        Orchestration::admit(self, guest_token, peer, purpose)
    }

    fn watch(
        &self,
        pod_uid: &str,
        pod_name: &str,
        purpose: StreamPurpose,
        on_change: impl FnMut(Result<Assignment, AssignmentError>) + Send,
    ) -> impl Future<Output = Result<(), CallError>> + Send {
        Orchestration::watch(self, pod_uid, pod_name, purpose, on_change)
    }
}

/// Accepts guest streams until `stop` fires, then drops its sender, so the
/// supervisor returns once its last pair is gone.
pub async fn serve<A: Admits>(
    listener: TcpListener,
    admits: Arc<A>,
    reporter: Reporter,
    admitted: mpsc::Sender<AdmittedStream>,
    stop: CancellationToken,
) {
    let limiter = Arc::new(Mutex::new(AdmissionLimiter::<Uuid>::with_limit(
        crate::replacement::starts_per_window_from_env(),
    )));
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(%error, "accepting a guest stream failed");
                        continue;
                    }
                };
                tokio::spawn(admit_one(
                    stream,
                    peer,
                    Arc::clone(&admits),
                    Arc::clone(&limiter),
                    reporter.clone(),
                    admitted.clone(),
                ));
            }
        }
    }
}

async fn admit_one<A: Admits>(
    mut stream: TcpStream,
    peer: SocketAddr,
    admits: Arc<A>,
    limiter: Arc<Mutex<AdmissionLimiter<Uuid>>>,
    reporter: Reporter,
    admitted: mpsc::Sender<AdmittedStream>,
) {
    use tracing::Instrument as _;

    let span = tracing::debug_span!(
        "egress.admit",
        otel.name = "egress.admit",
        otel.kind = "server",
        purpose = tracing::field::Empty,
        pod_uid = tracing::field::Empty,
        environment_id = tracing::field::Empty,
        outcome = tracing::field::Empty,
    );
    async move {
        let hello = match tokio::time::timeout(HELLO_TIMEOUT, read_hello(&mut stream)).await {
            Ok(Ok(hello)) => hello,
            Ok(Err(hello::HelloError::Version(version))) => {
                tracing::Span::current().record("outcome", "unsupported_version");
                tracing::info!(%peer, version, "a guest stream speaks a session version cw-egress does not accept");
                // The guest learns why only if the answer arrives; it is closed
                // either way.
                let _ = tokio::time::timeout(HELLO_TIMEOUT, stream.write_all(&VERSION_ANSWER)).await;
                return;
            }
            _ => {
                tracing::Span::current().record("outcome", "invalid_hello");
                tracing::info!(%peer, "a guest stream sent no valid hello");
                return;
            }
        };
        let purpose = match hello.purpose {
            StreamPurpose::Workload => "workload",
            StreamPurpose::ImagePull => "image_pull",
        };
        tracing::Span::current().record("purpose", purpose);
        let Some(verified) = admit_with_limit(peer, &hello, admits.as_ref(), &limiter).await else {
            return;
        };
        let VerifiedAdmission {
            pod_uid,
            pod_uid_str,
            pod_name,
            assignment,
            trust,
        } = verified;
        // An ImagePull hello may only carry an ImagePull assignment, and a Workload
        // hello must never carry an ImagePull assignment.
        let purpose_matches = matches!(
            (hello.purpose, &assignment),
            (StreamPurpose::ImagePull, Assignment::ImagePull { .. })
                | (
                    StreamPurpose::Workload,
                    Assignment::Unbound { .. } | Assignment::Bound { .. }
                )
        );
        if !purpose_matches {
            tracing::Span::current().record("outcome", "purpose_mismatch");
            tracing::warn!(%peer, %pod_uid, purpose = ?hello.purpose, "assignment did not match stream purpose");
            return;
        }
        let Ok(node_nonce) = nonce() else {
            tracing::Span::current().record("outcome", "nonce_failed");
            tracing::warn!(%peer, "no nonce could be drawn for a guest stream");
            return;
        };
        let key = match stream_key(&StreamKeyInput {
            token: &hello.token,
            guest_nonce: &hello.nonce,
            node_nonce: &node_nonce,
            pod_uid,
        }) {
            Ok(key) => key,
            Err(_) => {
                tracing::Span::current().record("outcome", "key_failed");
                return;
            }
        };
        let answer = encode_answer(&node_nonce);
        let answered = tokio::time::timeout(HELLO_TIMEOUT, stream.write_all(&answer)).await;
        if !matches!(answered, Ok(Ok(()))) {
            tracing::Span::current().record("outcome", "answer_failed");
            return;
        }
        tracing::Span::current().record("outcome", "admitted");
        // The watch starts from the assignment `Admit` returned and runs
        // outside this span so it never holds the admission trace open.
        let (changes, assignment_changes) = watch::channel(Ok(assignment.clone()));
        tokio::spawn(follow_assignment(
            admits,
            pod_uid_str,
            pod_name.clone(),
            hello.purpose,
            changes,
        ));
        let events = reporter.admit(pod_uid, pod_name.clone());
        let trace_context = codewire_server_core::obs::TraceContext::current();
        let stream_admitted = AdmittedStream {
            pod_uid,
            pod_name,
            peer,
            stream,
            key,
            assignment,
            trust,
            changes: assignment_changes,
            events,
            trace_context,
        };
        // A supervisor that stopped taking streams closes the guest's.
        let _ = admitted.send(stream_admitted).await;
    }
    .instrument(span)
    .await
}

struct VerifiedAdmission {
    pod_uid: Uuid,
    pod_uid_str: String,
    pod_name: String,
    assignment: Assignment,
    trust: codewire_network_session::EgressTrust,
}

async fn admit_with_limit<A: Admits>(
    peer: SocketAddr,
    hello: &GuestHello,
    admits: &A,
    limiter: &Mutex<AdmissionLimiter<Uuid>>,
) -> Option<VerifiedAdmission> {
    if !limiter
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pre_admit_allow(peer.ip(), &hello.token, std::time::Instant::now())
    {
        tracing::Span::current().record("outcome", "rate_limited");
        tracing::info!(%peer, "a guest stream was refused by the start limit");
        return None;
    }
    let admission = match admits.admit(&hello.token, peer.ip(), hello.purpose).await {
        Ok(admission) => admission,
        Err(CallError::Refused) => {
            limiter
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .record_unauthenticated_failure(peer.ip(), &hello.token, std::time::Instant::now());
            tracing::Span::current().record("outcome", "refused");
            tracing::info!(%peer, error = %CallError::Refused, "orchestration did not admit a guest stream");
            return None;
        }
        Err(CallError::Limited) => {
            tracing::Span::current().record("outcome", "rate_limited");
            tracing::info!(%peer, "orchestration limited a guest stream start");
            return None;
        }
        Err(error) => {
            tracing::Span::current().record("outcome", "refused");
            tracing::info!(%peer, %error, "orchestration did not admit a guest stream");
            return None;
        }
    };
    let (assignment, pod_uid) = match (admission.assignment, Uuid::parse_str(&admission.pod_uid)) {
        (Ok(assignment), Ok(pod_uid)) => (assignment, pod_uid),
        (Err(error), _) => {
            tracing::Span::current().record("outcome", "invalid_assignment");
            tracing::warn!(%peer, pod = %admission.pod_uid, %error, "an admitted Pod's assignment does not parse");
            return None;
        }
        (_, Err(_)) => {
            tracing::Span::current().record("outcome", "missing_pod_uid");
            tracing::warn!(%peer, "orchestration admitted a stream without a Pod UID");
            return None;
        }
    };
    tracing::Span::current().record("pod_uid", tracing::field::display(pod_uid));
    if let Assignment::Bound { environment_id, .. } = &assignment {
        tracing::Span::current().record("environment_id", environment_id.as_str());
    }
    if !limiter
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .allow_authenticated(peer.ip(), pod_uid, &hello.token, std::time::Instant::now())
    {
        tracing::Span::current().record("outcome", "rate_limited");
        tracing::info!(%peer, %pod_uid, "a guest stream was refused by the start limit");
        return None;
    }
    Some(VerifiedAdmission {
        pod_uid,
        pod_uid_str: admission.pod_uid,
        pod_name: admission.pod_name,
        assignment,
        trust: admission.trust,
    })
}

/// Reads the prefix alone before deciding on the version, so a version
/// refusal never depends on bytes after it.
async fn read_hello(stream: &mut TcpStream) -> Result<GuestHello, hello::HelloError> {
    let mut prefix = [0_u8; PREFIX_LEN];
    stream
        .read_exact(&mut prefix)
        .await
        .map_err(|_| hello::HelloError::Magic)?;
    let (purpose, version) = hello::decode_prefix(&prefix)?;
    let mut token_len = [0_u8; TOKEN_LEN_LEN];
    stream
        .read_exact(&mut token_len)
        .await
        .map_err(|_| hello::HelloError::Magic)?;
    let mut body = vec![0_u8; hello::body_len(&token_len)?];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|_| hello::HelloError::Length {
            actual: 0,
            expected: body.len(),
        })?;
    hello::decode_body(purpose, version, &body)
}

/// Follows the Pod's assignment into `changes` until orchestration ends the
/// Pod or the supervisor drops the stream. Through an orchestration outage
/// the stream keeps its last assignment, and the watch is opened again. The
/// backoff starts over after a watch that delivered, so one outage doesn't
/// slow every later reopening.
async fn follow_assignment<A: Admits>(
    admits: Arc<A>,
    pod_uid: String,
    pod_name: String,
    purpose: StreamPurpose,
    changes: watch::Sender<Result<Assignment, AssignmentError>>,
) {
    let mut retry = WATCH_RETRY_MIN;
    loop {
        let mut delivered = false;
        let watched = tokio::select! {
            () = changes.closed() => return,
            watched = admits.watch(&pod_uid, &pod_name, purpose, |assignment| {
                delivered = true;
                // A receiver that is gone is noticed by `closed` above.
                let _ = changes.send(assignment);
            }) => watched,
        };
        if delivered {
            retry = WATCH_RETRY_MIN;
        }
        match watched {
            // Orchestration ended the Pod's stream: the Pod is gone, and the
            // closed channel tells the supervisor.
            Ok(()) | Err(CallError::Refused) => return,
            // A working stream reached its lifetime.
            Err(CallError::Expired) if delivered => {}
            Err(error) => {
                tracing::warn!(pod = %pod_uid, %error, "the assignment watch was lost; retrying");
                tokio::select! {
                    () = changes.closed() => return,
                    () = tokio::time::sleep(retry) => {}
                }
                retry = (retry * 2).min(WATCH_RETRY_MAX);
            }
        }
    }
}

/// A nonce from the kernel's random source, never reused across streams.
fn nonce() -> std::io::Result<[u8; NONCE_LEN]> {
    let mut nonce = [0_u8; NONCE_LEN];
    let mut filled = 0;
    while filled < NONCE_LEN {
        filled +=
            rustix::rand::getrandom(&mut nonce[filled..], rustix::rand::GetRandomFlags::empty())?;
    }
    Ok(nonce)
}

#[cfg(test)]
mod tests;
