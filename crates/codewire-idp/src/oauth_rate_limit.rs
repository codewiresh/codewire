//! In-memory defense-in-depth rate limiting for unauthenticated OAuth
//! initiation and dynamic client registration endpoints:
//! `/api/oauth/authorize`, `/api/oauth/device_authorization`, and
//! `/api/oauth/register`.
//!
//! Enforced per client IP unit (IPv4 or IPv6 `/64`, derived from
//! [`codewire_server_core::client_address::forwarded_client_ip`]) and globally
//! per IdP replica without touching PostgreSQL, preventing unauthenticated
//! traffic from amplifying database writes.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use codewire_server_core::client_address::forwarded_client_ip;

const WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_IPS: usize = 4_096;

/// Default per-IP requests/minute for `/api/oauth/authorize`.
pub const DEFAULT_AUTHORIZE_IP_PER_MINUTE: usize = 30;
/// Default global requests/minute (per replica) for `/api/oauth/authorize`.
pub const DEFAULT_AUTHORIZE_GLOBAL_PER_MINUTE: usize = 300;
/// Default per-IP requests/minute for `/api/oauth/device_authorization`.
pub const DEFAULT_DEVICE_AUTH_IP_PER_MINUTE: usize = 20;
/// Default global requests/minute (per replica) for `/api/oauth/device_authorization`.
pub const DEFAULT_DEVICE_AUTH_GLOBAL_PER_MINUTE: usize = 120;
/// Default per-IP requests/minute for `/api/oauth/register`.
pub const DEFAULT_REGISTER_IP_PER_MINUTE: usize = 10;
/// Default global requests/minute (per replica) for `/api/oauth/register`.
pub const DEFAULT_REGISTER_GLOBAL_PER_MINUTE: usize = 20;
/// Default per-IP requests/minute for `/api/oauth/token`.
pub const DEFAULT_TOKEN_IP_PER_MINUTE: usize = 60;
/// Default global requests/minute (per replica) for `/api/oauth/token`.
pub const DEFAULT_TOKEN_GLOBAL_PER_MINUTE: usize = 600;
/// Default per-IP requests/minute for `/api/oauth/introspect`.
pub const DEFAULT_INTROSPECT_IP_PER_MINUTE: usize = 60;
/// Default global requests/minute (per replica) for `/api/oauth/introspect`.
pub const DEFAULT_INTROSPECT_GLOBAL_PER_MINUTE: usize = 600;
/// Default per-IP requests/minute for `/api/oauth/revoke`.
pub const DEFAULT_REVOKE_IP_PER_MINUTE: usize = 30;
/// Default global requests/minute (per replica) for `/api/oauth/revoke`.
pub const DEFAULT_REVOKE_GLOBAL_PER_MINUTE: usize = 300;
/// Default per-IP requests/minute for `/api/auth/sign-in`.
pub const DEFAULT_SIGN_IN_IP_PER_MINUTE: usize = 20;
/// Default global requests/minute (per replica) for `/api/auth/sign-in`.
pub const DEFAULT_SIGN_IN_GLOBAL_PER_MINUTE: usize = 200;

/// Per-endpoint sliding-window quotas (requests per minute).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointQuota {
    /// Maximum requests per minute from a single client IP unit.
    pub per_ip_per_minute: usize,
    /// Maximum total requests per minute across all callers on this replica.
    pub global_per_minute: usize,
}

/// Configurable rate limits for OAuth endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OAuthInitiationRateLimits {
    /// Limits for `GET|POST /api/oauth/authorize`.
    pub authorize: EndpointQuota,
    /// Limits for `POST /api/oauth/device_authorization`.
    pub device_authorization: EndpointQuota,
    /// Limits for `POST /api/oauth/register`.
    pub register: EndpointQuota,
    /// Limits for `POST /api/oauth/token`.
    pub token: EndpointQuota,
    /// Limits for `POST /api/oauth/introspect`.
    pub introspect: EndpointQuota,
    /// Limits for `POST /api/oauth/revoke`.
    pub revoke: EndpointQuota,
}

impl Default for OAuthInitiationRateLimits {
    fn default() -> Self {
        Self {
            authorize: EndpointQuota {
                per_ip_per_minute: DEFAULT_AUTHORIZE_IP_PER_MINUTE,
                global_per_minute: DEFAULT_AUTHORIZE_GLOBAL_PER_MINUTE,
            },
            device_authorization: EndpointQuota {
                per_ip_per_minute: DEFAULT_DEVICE_AUTH_IP_PER_MINUTE,
                global_per_minute: DEFAULT_DEVICE_AUTH_GLOBAL_PER_MINUTE,
            },
            register: EndpointQuota {
                per_ip_per_minute: DEFAULT_REGISTER_IP_PER_MINUTE,
                global_per_minute: DEFAULT_REGISTER_GLOBAL_PER_MINUTE,
            },
            token: EndpointQuota {
                per_ip_per_minute: DEFAULT_TOKEN_IP_PER_MINUTE,
                global_per_minute: DEFAULT_TOKEN_GLOBAL_PER_MINUTE,
            },
            introspect: EndpointQuota {
                per_ip_per_minute: DEFAULT_INTROSPECT_IP_PER_MINUTE,
                global_per_minute: DEFAULT_INTROSPECT_GLOBAL_PER_MINUTE,
            },
            revoke: EndpointQuota {
                per_ip_per_minute: DEFAULT_REVOKE_IP_PER_MINUTE,
                global_per_minute: DEFAULT_REVOKE_GLOBAL_PER_MINUTE,
            },
        }
    }
}

impl OAuthInitiationRateLimits {
    /// Parse overrides from an environment-lookup closure, keeping defaults
    /// when a variable is absent or blank.
    pub(crate) fn from_values(
        mut value: impl FnMut(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        let mut limits = Self::default();
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_AUTHORIZE_IP_PER_MINUTE")? {
            limits.authorize.per_ip_per_minute = v;
        }
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_AUTHORIZE_GLOBAL_PER_MINUTE")?
        {
            limits.authorize.global_per_minute = v;
        }
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_DEVICE_AUTH_IP_PER_MINUTE")? {
            limits.device_authorization.per_ip_per_minute = v;
        }
        if let Some(v) =
            parse_positive_usize(&mut value, "IDP_OAUTH_DEVICE_AUTH_GLOBAL_PER_MINUTE")?
        {
            limits.device_authorization.global_per_minute = v;
        }
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_REGISTER_IP_PER_MINUTE")? {
            limits.register.per_ip_per_minute = v;
        }
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_REGISTER_GLOBAL_PER_MINUTE")? {
            limits.register.global_per_minute = v;
        }
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_TOKEN_IP_PER_MINUTE")? {
            limits.token.per_ip_per_minute = v;
        }
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_TOKEN_GLOBAL_PER_MINUTE")? {
            limits.token.global_per_minute = v;
        }
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_INTROSPECT_IP_PER_MINUTE")? {
            limits.introspect.per_ip_per_minute = v;
        }
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_INTROSPECT_GLOBAL_PER_MINUTE")?
        {
            limits.introspect.global_per_minute = v;
        }
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_REVOKE_IP_PER_MINUTE")? {
            limits.revoke.per_ip_per_minute = v;
        }
        if let Some(v) = parse_positive_usize(&mut value, "IDP_OAUTH_REVOKE_GLOBAL_PER_MINUTE")? {
            limits.revoke.global_per_minute = v;
        }
        Ok(limits)
    }
}

fn parse_positive_usize(
    value: &mut impl FnMut(&str) -> Option<String>,
    key: &str,
) -> anyhow::Result<Option<usize>> {
    let Some(raw) = value(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let parsed = raw
        .parse::<usize>()
        .map_err(|_| anyhow::anyhow!("{key} must be a positive integer"))?;
    if parsed == 0 {
        anyhow::bail!("{key} must be a positive integer");
    }
    Ok(Some(parsed))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OAuthInitiationEndpoint {
    Authorize,
    DeviceAuthorization,
    Register,
    Token,
    Introspect,
    Revoke,
}

impl OAuthInitiationEndpoint {
    fn from_path(path: &str) -> Option<Self> {
        match path {
            "/api/oauth/authorize" => Some(Self::Authorize),
            "/api/oauth/device_authorization" => Some(Self::DeviceAuthorization),
            "/api/oauth/register" => Some(Self::Register),
            "/api/oauth/token" => Some(Self::Token),
            "/api/oauth/introspect" => Some(Self::Introspect),
            "/api/oauth/revoke" => Some(Self::Revoke),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Authorize => "authorize",
            Self::DeviceAuthorization => "device_authorization",
            Self::Register => "register",
            Self::Token => "token",
            Self::Introspect => "introspect",
            Self::Revoke => "revoke",
        }
    }
}

/// Client address unit: exact IPv4 (including IPv4-mapped IPv6) or IPv6 `/64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ClientIpBucket {
    V4(Ipv4Addr),
    V6Prefix([u16; 4]),
}

impl ClientIpBucket {
    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4),
                None => {
                    let s = v6.segments();
                    Self::V6Prefix([s[0], s[1], s[2], s[3]])
                }
            },
        }
    }
}

struct EndpointWindow {
    quota: EndpointQuota,
    per_ip: HashMap<ClientIpBucket, VecDeque<Instant>>,
    global: VecDeque<Instant>,
}

impl EndpointWindow {
    fn new(quota: EndpointQuota) -> Self {
        Self {
            quota,
            per_ip: HashMap::new(),
            global: VecDeque::new(),
        }
    }

    /// Returns `Ok(())` if admitted, or `Err(retry_after_secs)` if rejected.
    /// Per-IP is checked before global so a single abusive client cannot
    /// exhaust the global allowance for other callers.
    fn check(&mut self, ip: Option<IpAddr>, now: Instant) -> Result<(), u64> {
        if let Some(bucket) = ip.map(ClientIpBucket::from_ip) {
            if let Some(entries) = self.per_ip.get_mut(&bucket) {
                prune_window(entries, now);
                if entries.len() >= self.quota.per_ip_per_minute {
                    return Err(retry_after_secs(entries.front().copied(), now));
                }
            }
            prune_window(&mut self.global, now);
            if self.global.len() >= self.quota.global_per_minute {
                return Err(retry_after_secs(self.global.front().copied(), now));
            }
            self.evict_ip_capacity_if_needed(&bucket, now);
            self.per_ip.entry(bucket).or_default().push_back(now);
            self.global.push_back(now);
            return Ok(());
        }

        prune_window(&mut self.global, now);
        if self.global.len() >= self.quota.global_per_minute {
            return Err(retry_after_secs(self.global.front().copied(), now));
        }
        self.global.push_back(now);
        Ok(())
    }

    fn evict_ip_capacity_if_needed(&mut self, incoming: &ClientIpBucket, now: Instant) {
        if self.per_ip.contains_key(incoming) || self.per_ip.len() < MAX_TRACKED_IPS {
            return;
        }
        self.per_ip.retain(|_, entries| {
            entries
                .back()
                .is_some_and(|&last| now.duration_since(last) <= WINDOW)
        });
        if self.per_ip.len() >= MAX_TRACKED_IPS
            && let Some(oldest_key) = self
                .per_ip
                .iter()
                .min_by_key(|(_, entries)| entries.back().copied())
                .map(|(k, _)| *k)
        {
            self.per_ip.remove(&oldest_key);
        }
    }
}

fn prune_window(entries: &mut VecDeque<Instant>, now: Instant) {
    while let Some(&front) = entries.front() {
        if now.duration_since(front) >= WINDOW {
            entries.pop_front();
        } else {
            break;
        }
    }
}

fn retry_after_secs(oldest: Option<Instant>, now: Instant) -> u64 {
    let remaining = oldest
        .and_then(|first| WINDOW.checked_sub(now.duration_since(first)))
        .unwrap_or(Duration::from_secs(1));
    remaining.as_secs().max(1)
}

/// Shared in-memory limiter state for the OAuth rate-limit middleware.
#[derive(Clone)]
pub struct OAuthInitiationRateLimiter {
    authorize: Arc<Mutex<EndpointWindow>>,
    device_authorization: Arc<Mutex<EndpointWindow>>,
    register: Arc<Mutex<EndpointWindow>>,
    token: Arc<Mutex<EndpointWindow>>,
    introspect: Arc<Mutex<EndpointWindow>>,
    revoke: Arc<Mutex<EndpointWindow>>,
}

impl OAuthInitiationRateLimiter {
    /// Construct a limiter with the configured quotas.
    pub fn new(limits: OAuthInitiationRateLimits) -> Self {
        Self {
            authorize: Arc::new(Mutex::new(EndpointWindow::new(limits.authorize))),
            device_authorization: Arc::new(Mutex::new(EndpointWindow::new(
                limits.device_authorization,
            ))),
            register: Arc::new(Mutex::new(EndpointWindow::new(limits.register))),
            token: Arc::new(Mutex::new(EndpointWindow::new(limits.token))),
            introspect: Arc::new(Mutex::new(EndpointWindow::new(limits.introspect))),
            revoke: Arc::new(Mutex::new(EndpointWindow::new(limits.revoke))),
        }
    }

    pub(crate) fn check(
        &self,
        endpoint: OAuthInitiationEndpoint,
        ip: Option<IpAddr>,
        now: Instant,
    ) -> Result<(), u64> {
        let mutex = match endpoint {
            OAuthInitiationEndpoint::Authorize => &self.authorize,
            OAuthInitiationEndpoint::DeviceAuthorization => &self.device_authorization,
            OAuthInitiationEndpoint::Register => &self.register,
            OAuthInitiationEndpoint::Token => &self.token,
            OAuthInitiationEndpoint::Introspect => &self.introspect,
            OAuthInitiationEndpoint::Revoke => &self.revoke,
        };
        let mut window = mutex.lock().unwrap_or_else(PoisonError::into_inner);
        window.check(ip, now)
    }
}

/// Shared in-memory per-IP and global sliding-window limiter for
/// `POST /api/auth/sign-in`, protecting Argon2id verification against
/// single-account or credential-stuffing DoS.
#[derive(Clone)]
pub(crate) struct SignInRateLimiter {
    window: Arc<Mutex<EndpointWindow>>,
}

impl Default for SignInRateLimiter {
    fn default() -> Self {
        Self::new(EndpointQuota {
            per_ip_per_minute: DEFAULT_SIGN_IN_IP_PER_MINUTE,
            global_per_minute: DEFAULT_SIGN_IN_GLOBAL_PER_MINUTE,
        })
    }
}

impl SignInRateLimiter {
    pub(crate) fn new(quota: EndpointQuota) -> Self {
        Self {
            window: Arc::new(Mutex::new(EndpointWindow::new(quota))),
        }
    }

    pub(crate) fn check(&self, ip: Option<IpAddr>, now: Instant) -> Result<(), u64> {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        window.check(ip, now)
    }
}

/// Axum middleware enforcing per-IP and global sliding-window limits on
/// `/api/oauth/{authorize,device_authorization,register}`.
pub(crate) async fn middleware(
    State(limiter): State<OAuthInitiationRateLimiter>,
    request: Request,
    next: Next,
) -> Response {
    let Some(endpoint) = OAuthInitiationEndpoint::from_path(request.uri().path()) else {
        return next.run(request).await;
    };
    let ip = forwarded_client_ip(request.headers());
    if let Err(retry_after) = limiter.check(endpoint, ip, Instant::now()) {
        tracing::warn!(
            endpoint = endpoint.as_str(),
            retry_after_secs = retry_after,
            "oauth initiation request refused by rate limit"
        );
        return rate_limited_response(retry_after);
    }
    next.run(request).await
}

fn rate_limited_response(retry_after_secs: u64) -> Response {
    let body = serde_json::json!({
        "error": "temporarily_unavailable",
        "error_description": "rate limit exceeded; try again shortly",
    });
    let mut response = (StatusCode::TOO_MANY_REQUESTS, axum::Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_ip_limit_rejects_noisy_caller_without_exhausting_global_quota() {
        let limiter = OAuthInitiationRateLimiter::new(OAuthInitiationRateLimits {
            authorize: EndpointQuota {
                per_ip_per_minute: 2,
                global_per_minute: 4,
            },
            ..Default::default()
        });
        let start = Instant::now();
        let noisy: IpAddr = "203.0.113.10".parse().unwrap();
        let other: IpAddr = "203.0.113.11".parse().unwrap();

        assert!(
            limiter
                .check(OAuthInitiationEndpoint::Authorize, Some(noisy), start)
                .is_ok()
        );
        assert!(
            limiter
                .check(OAuthInitiationEndpoint::Authorize, Some(noisy), start)
                .is_ok()
        );
        // Noisy caller is blocked on the 3rd..5th attempts; none of them
        // should spend the global quota.
        for _ in 0..3 {
            assert!(
                limiter
                    .check(OAuthInitiationEndpoint::Authorize, Some(noisy), start)
                    .is_err()
            );
        }
        // Another caller still gets its full per-IP allowance within global=4.
        assert!(
            limiter
                .check(OAuthInitiationEndpoint::Authorize, Some(other), start)
                .is_ok()
        );
        assert!(
            limiter
                .check(OAuthInitiationEndpoint::Authorize, Some(other), start)
                .is_ok()
        );
    }

    #[test]
    fn ipv6_addresses_in_same_slash_64_share_bucket() {
        let limiter = OAuthInitiationRateLimiter::new(OAuthInitiationRateLimits {
            register: EndpointQuota {
                per_ip_per_minute: 1,
                global_per_minute: 10,
            },
            ..Default::default()
        });
        let start = Instant::now();
        let a: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
        let b: IpAddr = "2001:db8:abcd:1:ffff::2".parse().unwrap();
        let c: IpAddr = "2001:db8:abcd:2::1".parse().unwrap();

        assert!(
            limiter
                .check(OAuthInitiationEndpoint::Register, Some(a), start)
                .is_ok()
        );
        assert!(
            limiter
                .check(OAuthInitiationEndpoint::Register, Some(b), start)
                .is_err()
        );
        assert!(
            limiter
                .check(OAuthInitiationEndpoint::Register, Some(c), start)
                .is_ok()
        );
    }

    #[test]
    fn global_limit_caps_distributed_callers_and_recovers_after_window() {
        let limiter = OAuthInitiationRateLimiter::new(OAuthInitiationRateLimits {
            device_authorization: EndpointQuota {
                per_ip_per_minute: 5,
                global_per_minute: 2,
            },
            ..Default::default()
        });
        let start = Instant::now();
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "198.51.100.2".parse().unwrap();
        let ip3: IpAddr = "198.51.100.3".parse().unwrap();

        assert!(
            limiter
                .check(
                    OAuthInitiationEndpoint::DeviceAuthorization,
                    Some(ip1),
                    start
                )
                .is_ok()
        );
        assert!(
            limiter
                .check(
                    OAuthInitiationEndpoint::DeviceAuthorization,
                    Some(ip2),
                    start
                )
                .is_ok()
        );
        assert!(
            limiter
                .check(
                    OAuthInitiationEndpoint::DeviceAuthorization,
                    Some(ip3),
                    start
                )
                .is_err()
        );

        let after_window = start + WINDOW + Duration::from_secs(1);
        assert!(
            limiter
                .check(
                    OAuthInitiationEndpoint::DeviceAuthorization,
                    Some(ip3),
                    after_window
                )
                .is_ok()
        );
    }

    #[test]
    fn env_overrides_parse_and_reject_zero_or_invalid() {
        let parsed = OAuthInitiationRateLimits::from_values(|key| match key {
            "IDP_OAUTH_AUTHORIZE_IP_PER_MINUTE" => Some("45".into()),
            "IDP_OAUTH_REGISTER_GLOBAL_PER_MINUTE" => Some("15".into()),
            _ => None,
        })
        .expect("valid overrides parse");
        assert_eq!(parsed.authorize.per_ip_per_minute, 45);
        assert_eq!(
            parsed.authorize.global_per_minute,
            DEFAULT_AUTHORIZE_GLOBAL_PER_MINUTE
        );
        assert_eq!(parsed.register.global_per_minute, 15);

        let zero = OAuthInitiationRateLimits::from_values(|key| {
            (key == "IDP_OAUTH_REGISTER_IP_PER_MINUTE").then(|| "0".into())
        });
        assert!(zero.is_err());

        let invalid = OAuthInitiationRateLimits::from_values(|key| {
            (key == "IDP_OAUTH_DEVICE_AUTH_IP_PER_MINUTE").then(|| "abc".into())
        });
        assert!(invalid.is_err());
    }

    #[test]
    fn oauth_token_introspect_revoke_and_sign_in_endpoints_are_rate_limited() {
        assert_eq!(
            OAuthInitiationEndpoint::from_path("/api/oauth/token"),
            Some(OAuthInitiationEndpoint::Token)
        );
        assert_eq!(
            OAuthInitiationEndpoint::from_path("/api/oauth/introspect"),
            Some(OAuthInitiationEndpoint::Introspect)
        );
        assert_eq!(
            OAuthInitiationEndpoint::from_path("/api/oauth/revoke"),
            Some(OAuthInitiationEndpoint::Revoke)
        );

        let limiter = OAuthInitiationRateLimiter::new(OAuthInitiationRateLimits {
            token: EndpointQuota {
                per_ip_per_minute: 1,
                global_per_minute: 5,
            },
            ..Default::default()
        });
        let ip: IpAddr = "203.0.113.55".parse().unwrap();
        let now = Instant::now();
        assert!(
            limiter
                .check(OAuthInitiationEndpoint::Token, Some(ip), now)
                .is_ok()
        );
        assert!(
            limiter
                .check(OAuthInitiationEndpoint::Token, Some(ip), now)
                .is_err()
        );

        let sign_in = SignInRateLimiter::new(EndpointQuota {
            per_ip_per_minute: 1,
            global_per_minute: 5,
        });
        assert!(sign_in.check(Some(ip), now).is_ok());
        assert!(sign_in.check(Some(ip), now).is_err());
    }
}
