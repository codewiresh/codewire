//! SSRF-safe OTLP/HTTP transport for organization-level OpenTelemetry export (`#7761`).
//!
//! Enforces:
//! - HTTPS-only transport (`https_only(true)`)
//! - In-band DNS validation with fail-closed mixed-record rejection
//!   (`codewire_egress_policy::classify_address`)
//! - Redirects disabled (`Policy::none()`) so 3xx responses never bypass SSRF
//!   or leak custom headers
//! - Proxy disabled (`no_proxy()`)
//! - Short bounded timeouts (3 s connect, 5 s total)
//! - Closed-enum error codes (customer response bodies are never echoed)

use std::error::Error as StdError;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use codewire_egress_policy::{canonicalize_hostname, classify_address};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use thiserror::Error;
use zeroize::Zeroizing;

use super::is_blocked_hostname;

/// Connect timeout for outbound OTLP/HTTP requests (`SPEC.md` §12).
pub const OTEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Total request timeout for outbound OTLP/HTTP requests (`SPEC.md` §12).
pub const OTEL_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// OTLP/HTTP binary protobuf content type.
pub const OTLP_PROTOBUF_CONTENT_TYPE: &str = "application/x-protobuf";

/// Signal type routed to `<endpoint_url>/v1/{metrics,traces,logs}`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OtelSignal {
    Metrics,
    Traces,
    Logs,
}

impl OtelSignal {
    pub const fn path_suffix(self) -> &'static str {
        match self {
            Self::Metrics => "/v1/metrics",
            Self::Traces => "/v1/traces",
            Self::Logs => "/v1/logs",
        }
    }
}

/// Closed-enum error classification persisted in `org_otel_configs.last_error_code`
/// and returned to callers. Customer receiver error bodies are never echoed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OtelDeliveryErrorCode {
    SsrfBlocked,
    DnsFailed,
    TlsError,
    ConnectTimeout,
    RequestTimeout,
    HttpRedirectRefused,
    Http4xx,
    Http5xx,
    TransportError,
}

impl OtelDeliveryErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SsrfBlocked => "ssrf_blocked",
            Self::DnsFailed => "dns_failed",
            Self::TlsError => "tls_error",
            Self::ConnectTimeout => "connect_timeout",
            Self::RequestTimeout => "request_timeout",
            Self::HttpRedirectRefused => "http_redirect_refused",
            Self::Http4xx => "http_4xx",
            Self::Http5xx => "http_5xx",
            Self::TransportError => "transport_error",
        }
    }

    pub const fn summary(self) -> &'static str {
        match self {
            Self::SsrfBlocked => {
                "endpoint resolved to a blocked or non-public address and was refused"
            }
            Self::DnsFailed => "DNS lookup failed for the configured OTLP endpoint",
            Self::TlsError => "TLS handshake failed with the configured OTLP endpoint",
            Self::ConnectTimeout => "timed out connecting to the configured OTLP endpoint",
            Self::RequestTimeout => "timed out waiting for a response from the OTLP endpoint",
            Self::HttpRedirectRefused => {
                "OTLP endpoint returned an HTTP redirect, which is refused for security"
            }
            Self::Http4xx => "OTLP endpoint rejected the request with a 4xx status",
            Self::Http5xx => "OTLP endpoint returned a 5xx server error",
            Self::TransportError => "outbound OTLP request failed due to a transport error",
        }
    }

    /// Whether a single bounded retry is appropriate on the background batcher.
    pub const fn is_transient(self) -> bool {
        matches!(
            self,
            Self::ConnectTimeout | Self::RequestTimeout | Self::Http5xx
        )
    }
}

/// Outcome of a single OTLP/HTTP POST attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OtelSendOutcome {
    pub ok: bool,
    pub http_status: Option<i32>,
    pub latency_ms: u32,
    pub error_code: Option<OtelDeliveryErrorCode>,
    pub error_summary: String,
}

/// Sentinel error returned by [`SsrfSafeDnsResolver`] so reqwest error
/// classification can distinguish SSRF blocks from ordinary DNS failures.
#[derive(Debug, Error)]
#[error("ssrf_blocked: destination host or resolved IP is not permitted")]
pub struct SsrfBlockedError;

/// Pluggable DNS lookup backend for [`SsrfSafeDnsResolver`].
pub trait DnsLookup: Send + Sync + 'static {
    fn lookup(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static>>;
}

/// Default system DNS lookup using `tokio::net::lookup_host`.
pub struct SystemDnsLookup;

impl DnsLookup for SystemDnsLookup {
    fn lookup(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0)).await?;
            Ok(addrs.map(|sa| sa.ip()).collect())
        })
    }
}

/// In-band DNS resolver that enforces hostname rules and fail-closed mixed-record
/// IP validation right before `reqwest` opens a TCP connection.
pub struct SsrfSafeDnsResolver {
    reserved_hosts: Arc<[String]>,
    lookup: Arc<dyn DnsLookup>,
}

impl SsrfSafeDnsResolver {
    pub fn new(reserved_hosts: Vec<String>) -> Self {
        Self::with_lookup(reserved_hosts, Arc::new(SystemDnsLookup))
    }

    pub fn with_lookup(reserved_hosts: Vec<String>, lookup: Arc<dyn DnsLookup>) -> Self {
        Self {
            reserved_hosts: reserved_hosts.into(),
            lookup,
        }
    }

    /// Validates `host` and every resolved IP; rejects the entire result if empty
    /// or if any address falls into a protected/non-public CIDR.
    pub async fn resolve_and_validate(&self, host: &str) -> Result<Vec<SocketAddr>, io::Error> {
        let trimmed = host.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            if classify_address(ip).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    SsrfBlockedError,
                ));
            }
            return Ok(vec![SocketAddr::new(ip, 0)]);
        }

        let canonical = canonicalize_hostname(trimmed)
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, SsrfBlockedError))?;
        if is_blocked_hostname(&canonical, &self.reserved_hosts) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                SsrfBlockedError,
            ));
        }

        let ips = self.lookup.lookup(canonical).await?;
        if ips.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "DNS lookup returned no addresses",
            ));
        }

        // Fail-closed mixed-record rejection: if *any* A/AAAA record points to a
        // private/loopback/link-local/metadata/Tailscale/reserved IP, refuse the
        // entire resolution so a dual-homed or rebinding record cannot slip through.
        for ip in &ips {
            if classify_address(*ip).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    SsrfBlockedError,
                ));
            }
        }

        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
    }
}

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let reserved_hosts = Arc::clone(&self.reserved_hosts);
        let lookup = Arc::clone(&self.lookup);
        Box::pin(async move {
            let resolver = SsrfSafeDnsResolver {
                reserved_hosts,
                lookup,
            };
            let addrs = resolver.resolve_and_validate(&host).await?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Isolated per-organization SSRF-safe OTLP/HTTP client.
#[derive(Clone)]
pub struct OtelHttpClient {
    client: reqwest::Client,
}

impl OtelHttpClient {
    /// Builds a fresh, isolated HTTPS-only OTLP/HTTP client with no redirects,
    /// no proxy, bounded timeouts, and in-band SSRF DNS validation.
    pub fn new(reserved_hosts: Vec<String>) -> Result<Self, reqwest::Error> {
        let resolver = Arc::new(SsrfSafeDnsResolver::new(reserved_hosts));
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(OTEL_CONNECT_TIMEOUT)
            .timeout(OTEL_REQUEST_TIMEOUT)
            .dns_resolver(resolver)
            .user_agent(concat!("codewire-otel/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { client })
    }

    #[cfg(test)]
    pub(crate) fn new_for_loopback_test(timeout: Duration) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(timeout)
            .timeout(timeout)
            .user_agent(concat!("codewire-otel-test/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { client })
    }

    /// Sends one OTLP/HTTP protobuf payload to `<endpoint_url><signal.path_suffix()>`.
    ///
    /// Custom header values are carried in `Zeroizing<String>` and applied only
    /// to this single request; response bodies are drained/ignored and never echoed.
    pub async fn send_signal(
        &self,
        endpoint_url: &str,
        signal: OtelSignal,
        custom_headers: &[(String, Zeroizing<String>)],
        body: Vec<u8>,
    ) -> OtelSendOutcome {
        let started = Instant::now();
        let url = format!(
            "{}{}",
            endpoint_url.trim_end_matches('/'),
            signal.path_suffix()
        );

        let mut headers = HeaderMap::with_capacity(custom_headers.len() + 1);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(OTLP_PROTOBUF_CONTENT_TYPE),
        );
        for (name, value) in custom_headers {
            let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) else {
                return OtelSendOutcome {
                    ok: false,
                    http_status: None,
                    latency_ms: elapsed_ms(started),
                    error_code: Some(OtelDeliveryErrorCode::TransportError),
                    error_summary: OtelDeliveryErrorCode::TransportError.summary().to_owned(),
                };
            };
            let Ok(mut header_value) = HeaderValue::from_str(value.as_str()) else {
                return OtelSendOutcome {
                    ok: false,
                    http_status: None,
                    latency_ms: elapsed_ms(started),
                    error_code: Some(OtelDeliveryErrorCode::TransportError),
                    error_summary: OtelDeliveryErrorCode::TransportError.summary().to_owned(),
                };
            };
            header_value.set_sensitive(true);
            headers.insert(header_name, header_value);
        }

        let response = self
            .client
            .post(&url)
            .headers(headers)
            .body(body)
            .send()
            .await;
        let latency_ms = elapsed_ms(started);

        match response {
            Ok(resp) => {
                let status = resp.status();
                let status_i32 = i32::from(status.as_u16());
                if status.is_success() {
                    OtelSendOutcome {
                        ok: true,
                        http_status: Some(status_i32),
                        latency_ms,
                        error_code: None,
                        error_summary: String::new(),
                    }
                } else if status.is_redirection() {
                    OtelSendOutcome {
                        ok: false,
                        http_status: Some(status_i32),
                        latency_ms,
                        error_code: Some(OtelDeliveryErrorCode::HttpRedirectRefused),
                        error_summary: OtelDeliveryErrorCode::HttpRedirectRefused
                            .summary()
                            .to_owned(),
                    }
                } else if status.is_client_error() {
                    OtelSendOutcome {
                        ok: false,
                        http_status: Some(status_i32),
                        latency_ms,
                        error_code: Some(OtelDeliveryErrorCode::Http4xx),
                        error_summary: OtelDeliveryErrorCode::Http4xx.summary().to_owned(),
                    }
                } else {
                    OtelSendOutcome {
                        ok: false,
                        http_status: Some(status_i32),
                        latency_ms,
                        error_code: Some(OtelDeliveryErrorCode::Http5xx),
                        error_summary: OtelDeliveryErrorCode::Http5xx.summary().to_owned(),
                    }
                }
            }
            Err(err) => {
                let code = classify_reqwest_error(&err);
                OtelSendOutcome {
                    ok: false,
                    http_status: None,
                    latency_ms,
                    error_code: Some(code),
                    error_summary: code.summary().to_owned(),
                }
            }
        }
    }
}

fn elapsed_ms(started: Instant) -> u32 {
    u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX)
}

fn classify_reqwest_error(err: &reqwest::Error) -> OtelDeliveryErrorCode {
    if has_ssrf_blocked_in_chain(err) {
        return OtelDeliveryErrorCode::SsrfBlocked;
    }
    if err.is_redirect() {
        return OtelDeliveryErrorCode::HttpRedirectRefused;
    }
    if err.is_timeout() {
        return if err.is_connect() {
            OtelDeliveryErrorCode::ConnectTimeout
        } else {
            OtelDeliveryErrorCode::RequestTimeout
        };
    }
    let lower = err.to_string().to_ascii_lowercase();
    if lower.contains("dns") || lower.contains("failed to lookup address") {
        return OtelDeliveryErrorCode::DnsFailed;
    }
    if lower.contains("tls")
        || lower.contains("certificate")
        || lower.contains("handshake")
        || lower.contains("ssl")
    {
        return OtelDeliveryErrorCode::TlsError;
    }
    OtelDeliveryErrorCode::TransportError
}

fn has_ssrf_blocked_in_chain(err: &(dyn StdError + 'static)) -> bool {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(source) = current {
        if source.is::<SsrfBlockedError>() {
            return true;
        }
        if source.to_string().contains("ssrf_blocked") {
            return true;
        }
        current = source.source();
    }
    false
}
