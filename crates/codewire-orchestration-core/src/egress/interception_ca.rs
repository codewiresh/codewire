//! An intercepting sandbox's CA certificate at admission (#4001; N4 in
//! private-docs `designs/hosted-egress.md`, "The Sandbox's interception
//! trust"). The credential service makes the CA at its first ask and keeps
//! its key; orchestration asks with its relay token alone, the one call that
//! takes it (`EnsureInterceptionCa`), and hands cw-egress the certificate for
//! the guest's trust frame.

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use codewire_daemon_proto::broker::v1::EnsureInterceptionCaRequest;
use codewire_daemon_proto::broker::v1::credential_broker_service_client::CredentialBrokerServiceClient;
use codewire_tls::ClientTlsEndpoint;
use tonic::metadata::MetadataValue;
use zeroize::Zeroizing;

use crate::credential_relay_client::read_relay_token;

/// The longest the credential service may take; an admission waits for it.
const ENSURE_TIMEOUT: Duration = Duration::from_secs(10);
/// Base delays between bounded retries on transient connect/transport failures
/// (e.g. rolling restarts while EndpointSlice/Cilium drains the old Pod).
const ENSURE_RETRY_BASE_DELAYS: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(300),
    Duration::from_millis(700),
];
/// Maximum positive jitter added to each retry backoff delay.
const ENSURE_RETRY_JITTER_MAX_MS: u64 = 50;
/// The largest certificate the trust frame carries
/// (`codewire_network_session::protocol`'s bound).
pub const MAX_CA_CERTIFICATE_BYTES: usize = 4096;

/// Where an intercepting sandbox's CA certificate comes from.
#[async_trait]
pub trait InterceptionCaSource: Send + Sync {
    /// The Pod's CA certificate in DER, made at the first ask and the same for
    /// the Pod's life.
    async fn ensure(&self, pod_uid: &str, pod_name: &str) -> Result<Vec<u8>, CaUnavailable>;
}

/// No CA certificate could be had. It names no Pod and no reason beyond its
/// class, so it may be logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CaUnavailable {
    #[error("the relay token could not be read")]
    Token,
    #[error("the credential service could not be reached")]
    Connect,
    #[error("the credential service denied the interception CA")]
    Denied,
    #[error("interception CA requests are rate-limited")]
    RateLimited,
    #[error("the credential service refused or failed the request")]
    Refused,
    #[error("the credential service's certificate is empty or too large")]
    Malformed,
}

/// The credential service's `EnsureInterceptionCa`, asked over the relay's
/// private TLS endpoint with orchestration's relay token and nothing else.
///
/// Reuses a single HTTP/2 TLS channel across concurrent admissions (with
/// bounded jittered reconnect retries on transport/connect failure) so 100-way
/// burst wakes multiplex over one connection instead of opening a fresh TLS
/// handshake per admission.
pub struct RelayInterceptionCas {
    pub broker: ClientTlsEndpoint,
    pub relay_token: PathBuf,
    channel: tokio::sync::RwLock<CachedChannel>,
}

#[derive(Default)]
struct CachedChannel {
    generation: u64,
    channel: Option<tonic::transport::Channel>,
}

impl RelayInterceptionCas {
    pub fn new(broker: ClientTlsEndpoint, relay_token: PathBuf) -> Self {
        Self {
            broker,
            relay_token,
            channel: tokio::sync::RwLock::new(CachedChannel::default()),
        }
    }

    async fn channel(&self) -> Result<(u64, tonic::transport::Channel), CaUnavailable> {
        {
            let guard = self.channel.read().await;
            if let Some(existing) = guard.channel.clone() {
                return Ok((guard.generation, existing));
            }
        }
        let mut guard = self.channel.write().await;
        if let Some(existing) = guard.channel.clone() {
            return Ok((guard.generation, existing));
        }
        let fresh = self
            .broker
            .connect()
            .await
            .map_err(|_| CaUnavailable::Connect)?;
        guard.generation = guard.generation.wrapping_add(1);
        guard.channel = Some(fresh.clone());
        Ok((guard.generation, fresh))
    }

    async fn reset_channel_if(&self, failed_generation: u64) {
        let mut guard = self.channel.write().await;
        if guard.generation == failed_generation {
            guard.channel = None;
        }
    }

    async fn send_ensure(
        channel: tonic::transport::Channel,
        pod_uid: &str,
        pod_name: &str,
        bearer: MetadataValue<tonic::metadata::Ascii>,
    ) -> Result<Vec<u8>, tonic::Status> {
        let mut request = tonic::Request::new(EnsureInterceptionCaRequest {
            pod_uid: pod_uid.to_owned(),
            pod_name: pod_name.to_owned(),
        });
        request.metadata_mut().insert("authorization", bearer);
        crate::credential_relay_client::inject_broker_trace_metadata(request.metadata_mut());
        let response = CredentialBrokerServiceClient::new(channel)
            .ensure_interception_ca(request)
            .await?;
        Ok(response.into_inner().ca_certificate_der)
    }
}

fn is_transport_retryable(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unavailable | tonic::Code::Unknown | tonic::Code::Internal
    )
}

fn classify_ensure_status(status: &tonic::Status, generation: u64) -> EnsureAttemptError {
    if is_transport_retryable(status) {
        return EnsureAttemptError::RetryableStatus { generation };
    }
    match status.code() {
        tonic::Code::PermissionDenied | tonic::Code::NotFound | tonic::Code::FailedPrecondition => {
            EnsureAttemptError::Denied
        }
        tonic::Code::ResourceExhausted => EnsureAttemptError::RateLimited,
        _ => EnsureAttemptError::Refused,
    }
}

fn jittered_retry_delay(base: Duration, attempt: usize) -> Duration {
    if base.is_zero() {
        return Duration::ZERO;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()));
    let attempt_u64 = u64::try_from(attempt).unwrap_or(u64::MAX);
    let jitter_ms =
        nanos.wrapping_add(attempt_u64.wrapping_mul(17)) % (ENSURE_RETRY_JITTER_MAX_MS + 1);
    base + Duration::from_millis(jitter_ms)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnsureAttemptError {
    Connect,
    RetryableStatus { generation: u64 },
    Denied,
    RateLimited,
    Refused,
}

async fn retry_ensure_with<F, Fut, R, RFut>(
    base_delays: &[Duration],
    mut attempt_op: F,
    mut reset_channel: R,
) -> Result<Vec<u8>, CaUnavailable>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>, EnsureAttemptError>>,
    R: FnMut(u64) -> RFut,
    RFut: std::future::Future<Output = ()>,
{
    let mut attempt = 0;
    loop {
        match attempt_op().await {
            Ok(der) => return Ok(der),
            Err(EnsureAttemptError::Denied) => return Err(CaUnavailable::Denied),
            Err(EnsureAttemptError::RateLimited) => return Err(CaUnavailable::RateLimited),
            Err(EnsureAttemptError::Refused) => return Err(CaUnavailable::Refused),
            Err(EnsureAttemptError::Connect) => {
                if attempt >= base_delays.len() {
                    return Err(CaUnavailable::Connect);
                }
                let delay = jittered_retry_delay(base_delays[attempt], attempt);
                attempt += 1;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
            Err(EnsureAttemptError::RetryableStatus { generation }) => {
                reset_channel(generation).await;
                if attempt >= base_delays.len() {
                    return Err(CaUnavailable::Refused);
                }
                let delay = jittered_retry_delay(base_delays[attempt], attempt);
                attempt += 1;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

#[async_trait]
impl InterceptionCaSource for RelayInterceptionCas {
    async fn ensure(&self, pod_uid: &str, pod_name: &str) -> Result<Vec<u8>, CaUnavailable> {
        let token = read_relay_token(&self.relay_token)
            .await
            .map_err(|()| CaUnavailable::Token)?;
        let authorization = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let mut bearer =
            MetadataValue::try_from(authorization.as_str()).map_err(|_| CaUnavailable::Token)?;
        bearer.set_sensitive(true);
        let ask = retry_ensure_with(
            &ENSURE_RETRY_BASE_DELAYS,
            || {
                let bearer = bearer.clone();
                async move {
                    let (generation, channel) = match self.channel().await {
                        Ok(pair) => pair,
                        Err(_) => {
                            tracing::warn!(
                                pod_uid,
                                pod_name,
                                "failed to connect to credential service for interception CA"
                            );
                            return Err(EnsureAttemptError::Connect);
                        }
                    };
                    match Self::send_ensure(channel, pod_uid, pod_name, bearer).await {
                        Ok(der) => Ok(der),
                        Err(status) => {
                            let classified = classify_ensure_status(&status, generation);
                            match classified {
                                EnsureAttemptError::Denied => tracing::info!(
                                    pod_uid,
                                    pod_name,
                                    grpc_code = ?status.code(),
                                    grpc_message = %status.message(),
                                    "credential service denied interception CA"
                                ),
                                EnsureAttemptError::RateLimited => tracing::warn!(
                                    pod_uid,
                                    pod_name,
                                    grpc_code = ?status.code(),
                                    grpc_message = %status.message(),
                                    "credential service rate-limited interception CA"
                                ),
                                EnsureAttemptError::RetryableStatus { .. }
                                | EnsureAttemptError::Refused
                                | EnsureAttemptError::Connect => tracing::warn!(
                                    pod_uid,
                                    pod_name,
                                    grpc_code = ?status.code(),
                                    grpc_message = %status.message(),
                                    "credential service failed interception CA request"
                                ),
                            }
                            Err(classified)
                        }
                    }
                }
            },
            |generation| self.reset_channel_if(generation),
        );
        let der = tokio::time::timeout(ENSURE_TIMEOUT, ask)
            .await
            .map_err(|_| CaUnavailable::Connect)??;
        checked(der)
    }
}

/// A certificate the trust frame can carry: present and within its bound.
pub fn checked(certificate: Vec<u8>) -> Result<Vec<u8>, CaUnavailable> {
    if certificate.is_empty() || certificate.len() > MAX_CA_CERTIFICATE_BYTES {
        return Err(CaUnavailable::Malformed);
    }
    Ok(certificate)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn a_certificate_the_trust_frame_cannot_carry_is_refused() {
        assert_eq!(checked(Vec::new()), Err(CaUnavailable::Malformed));
        assert_eq!(
            checked(vec![1; MAX_CA_CERTIFICATE_BYTES + 1]),
            Err(CaUnavailable::Malformed)
        );
        assert_eq!(
            checked(vec![1; MAX_CA_CERTIFICATE_BYTES]).map(|certificate| certificate.len()),
            Ok(MAX_CA_CERTIFICATE_BYTES)
        );
    }

    #[test]
    fn jittered_retry_delay_stays_within_bounds() {
        assert_eq!(jittered_retry_delay(Duration::ZERO, 0), Duration::ZERO);
        for (attempt, base) in ENSURE_RETRY_BASE_DELAYS.iter().copied().enumerate() {
            let delay = jittered_retry_delay(base, attempt);
            assert!(delay >= base, "delay {delay:?} must be >= base {base:?}");
            assert!(
                delay <= base + Duration::from_millis(ENSURE_RETRY_JITTER_MAX_MS),
                "delay {delay:?} exceeded max jitter bound for {base:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn transient_failures_retry_with_backoff_and_channel_reset_until_success() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let resets = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let started = tokio::time::Instant::now();

        let result = retry_ensure_with(
            &ENSURE_RETRY_BASE_DELAYS,
            {
                let attempts = Arc::clone(&attempts);
                move || {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    async move {
                        match n {
                            0 => Err(EnsureAttemptError::RetryableStatus { generation: 1 }),
                            1 => Err(EnsureAttemptError::Connect),
                            2 => Err(EnsureAttemptError::RetryableStatus { generation: 2 }),
                            _ => Ok(vec![0x30, 0x82]),
                        }
                    }
                }
            },
            {
                let resets = Arc::clone(&resets);
                move |generation| {
                    let resets = Arc::clone(&resets);
                    async move {
                        resets.lock().await.push(generation);
                    }
                }
            },
        )
        .await;

        assert_eq!(result, Ok(vec![0x30, 0x82]));
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
        assert_eq!(*resets.lock().await, vec![1, 2]);
        let min_total: Duration = ENSURE_RETRY_BASE_DELAYS.iter().copied().sum();
        let max_total = min_total
            + Duration::from_millis(
                ENSURE_RETRY_JITTER_MAX_MS
                    * u64::try_from(ENSURE_RETRY_BASE_DELAYS.len()).unwrap_or(0),
            );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= min_total && elapsed <= max_total,
            "elapsed {elapsed:?} outside [{min_total:?}, {max_total:?}]"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn non_retryable_refusal_fails_immediately_without_retry_or_reset() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let resets = Arc::new(AtomicUsize::new(0));
        let started = tokio::time::Instant::now();

        let result = retry_ensure_with(
            &ENSURE_RETRY_BASE_DELAYS,
            {
                let attempts = Arc::clone(&attempts);
                move || {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    async { Err(EnsureAttemptError::Refused) }
                }
            },
            {
                let resets = Arc::clone(&resets);
                move |_| {
                    resets.fetch_add(1, Ordering::SeqCst);
                    async {}
                }
            },
        )
        .await;

        assert_eq!(result, Err(CaUnavailable::Refused));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(resets.load(Ordering::SeqCst), 0);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn exhausted_retries_return_final_error_after_bounded_attempts() {
        let connect_attempts = Arc::new(AtomicUsize::new(0));
        let connect_result = retry_ensure_with(
            &ENSURE_RETRY_BASE_DELAYS,
            {
                let connect_attempts = Arc::clone(&connect_attempts);
                move || {
                    connect_attempts.fetch_add(1, Ordering::SeqCst);
                    async { Err(EnsureAttemptError::Connect) }
                }
            },
            |_| async {},
        )
        .await;
        assert_eq!(connect_result, Err(CaUnavailable::Connect));
        assert_eq!(
            connect_attempts.load(Ordering::SeqCst),
            1 + ENSURE_RETRY_BASE_DELAYS.len()
        );

        let status_attempts = Arc::new(AtomicUsize::new(0));
        let status_resets = Arc::new(AtomicUsize::new(0));
        let status_result = retry_ensure_with(
            &ENSURE_RETRY_BASE_DELAYS,
            {
                let status_attempts = Arc::clone(&status_attempts);
                move || {
                    let n = status_attempts.fetch_add(1, Ordering::SeqCst);
                    async move {
                        Err(EnsureAttemptError::RetryableStatus {
                            generation: u64::try_from(n + 1).unwrap_or(1),
                        })
                    }
                }
            },
            {
                let status_resets = Arc::clone(&status_resets);
                move |_| {
                    status_resets.fetch_add(1, Ordering::SeqCst);
                    async {}
                }
            },
        )
        .await;
        assert_eq!(status_result, Err(CaUnavailable::Refused));
        assert_eq!(
            status_attempts.load(Ordering::SeqCst),
            1 + ENSURE_RETRY_BASE_DELAYS.len()
        );
        assert_eq!(
            status_resets.load(Ordering::SeqCst),
            1 + ENSURE_RETRY_BASE_DELAYS.len()
        );
    }

    #[test]
    fn grpc_status_classification_separates_denial_rate_limit_and_upstream_failure() {
        assert_eq!(
            classify_ensure_status(&tonic::Status::permission_denied("denied"), 1),
            EnsureAttemptError::Denied
        );
        assert_eq!(
            classify_ensure_status(&tonic::Status::not_found("gone"), 1),
            EnsureAttemptError::Denied
        );
        assert_eq!(
            classify_ensure_status(&tonic::Status::failed_precondition("terminating"), 1),
            EnsureAttemptError::Denied
        );
        assert_eq!(
            classify_ensure_status(&tonic::Status::resource_exhausted("rate limited"), 1),
            EnsureAttemptError::RateLimited
        );
        assert_eq!(
            classify_ensure_status(&tonic::Status::unavailable("down"), 7),
            EnsureAttemptError::RetryableStatus { generation: 7 }
        );
        assert_eq!(
            classify_ensure_status(&tonic::Status::unauthenticated("bad token"), 1),
            EnsureAttemptError::Refused
        );
    }

    #[tokio::test(start_paused = true)]
    async fn denied_and_rate_limited_fail_immediately_without_retry_or_reset() {
        for (attempt_err, expected) in [
            (EnsureAttemptError::Denied, CaUnavailable::Denied),
            (EnsureAttemptError::RateLimited, CaUnavailable::RateLimited),
        ] {
            let attempts = Arc::new(AtomicUsize::new(0));
            let resets = Arc::new(AtomicUsize::new(0));
            let started = tokio::time::Instant::now();
            let result = retry_ensure_with(
                &ENSURE_RETRY_BASE_DELAYS,
                {
                    let attempts = Arc::clone(&attempts);
                    move || {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        async move { Err(attempt_err) }
                    }
                },
                {
                    let resets = Arc::clone(&resets);
                    move |_| {
                        resets.fetch_add(1, Ordering::SeqCst);
                        async {}
                    }
                },
            )
            .await;
            assert_eq!(result, Err(expected));
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            assert_eq!(resets.load(Ordering::SeqCst), 0);
            assert_eq!(started.elapsed(), Duration::ZERO);
        }
    }
}
