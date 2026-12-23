//! MCP OAuth 2.1 client onboarding: Client ID Metadata Documents (CIMD) and
//! rate-limited RFC 7591 Dynamic Client Registration (DCR) for public PKCE
//! clients, backed by `oidc_clients`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use codewire_oidc::registration::{
    MAX_CIMD_DOCUMENT_BYTES, RegisteredClient, ValidatedClientRegistration, parse_cimd_document,
    validate_cimd_client_id_url,
};
use codewire_oidc::{
    Client, ClientRegistrar, ClientStore, ErrorCode, OAuthError, StoreError, StoreResult,
};
use rand::RngCore;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::PgClientStore;

/// Maximum number of CIMD documents kept in memory.
const CIMD_CACHE_MAX_ENTRIES: usize = 256;
/// Lifetime of a cached CIMD document before re-validation.
const CIMD_CACHE_TTL: Duration = Duration::from_secs(300);
/// Outbound HTTP timeout when fetching a CIMD metadata document.
const CIMD_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum RFC 7591 dynamic client registrations permitted per sliding window.
const DCR_MAX_PER_WINDOW: usize = 20;
/// Sliding window for DCR rate limiting.
const DCR_WINDOW: Duration = Duration::from_secs(60);
/// Default grace period before an unused `mcp_dcr_*` client is eligible for GC.
pub const DEFAULT_DCR_UNUSED_GRACE_SECS: i64 = 24 * 3600;
/// Default cap on total active unclaimed `mcp_dcr_*` rows in `oidc_clients`.
pub const DEFAULT_DCR_MAX_UNCLAIMED_CLIENTS: i64 = 1_000;
/// Periodic GC sweep interval for unused `mcp_dcr_*` clients.
const DCR_SWEEP_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// Maximum batches removed per periodic sweep tick.
const DCR_MAX_SWEEP_BATCHES: usize = 20;
/// Maximum outbound CIMD fetches permitted per sliding window.
const CIMD_MAX_FETCHES_PER_WINDOW: usize = 30;
/// Sliding window for CIMD fetch rate limiting.
const CIMD_FETCH_WINDOW: Duration = Duration::from_secs(60);

/// Scopes granted to dynamically registered and CIMD MCP public clients.
const MCP_CLIENT_SCOPES: &[&str] = &[
    "openid",
    "profile",
    "email",
    "offline_access",
    "codewire.api",
];

struct CachedCimdClient {
    client: Client,
    expires_at: Instant,
}

/// [`ClientStore`] + [`ClientRegistrar`] supporting static `oidc_clients`,
/// RFC 7591 public PKCE DCR, and SSRF-checked CIMD URLs.
pub struct McpClientStore {
    pg: PgClientStore,
    pool: PgPool,
    cimd_cache: Mutex<HashMap<String, CachedCimdClient>>,
    cimd_fetch_timestamps: Mutex<VecDeque<Instant>>,
    dcr_timestamps: Mutex<VecDeque<Instant>>,
    dcr_unused_grace_secs: i64,
    dcr_max_unclaimed_clients: i64,
}

impl McpClientStore {
    /// Wrap a Postgres pool with CIMD resolution and rate-limited DCR.
    pub fn new(pool: PgPool) -> Self {
        Self {
            pg: PgClientStore::new(pool.clone()),
            pool,
            cimd_cache: Mutex::new(HashMap::new()),
            cimd_fetch_timestamps: Mutex::new(VecDeque::new()),
            dcr_timestamps: Mutex::new(VecDeque::new()),
            dcr_unused_grace_secs: DEFAULT_DCR_UNUSED_GRACE_SECS,
            dcr_max_unclaimed_clients: DEFAULT_DCR_MAX_UNCLAIMED_CLIENTS,
        }
    }

    /// Override the unused-client GC grace window and total unclaimed DCR cap.
    pub fn with_dcr_limits(mut self, unused_grace_secs: i64, max_unclaimed_clients: i64) -> Self {
        self.dcr_unused_grace_secs = unused_grace_secs.max(0);
        self.dcr_max_unclaimed_clients = max_unclaimed_clients.max(1);
        self
    }

    async fn count_unclaimed_dcr_clients(&self) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM oidc_clients c
            WHERE c.id LIKE 'mcp\_dcr\_%' ESCAPE '\'
              AND NOT c.disabled
              AND NOT EXISTS (
                  SELECT 1 FROM oidc_access_tokens t
                  WHERE t.client_id = c.id AND t.expires_at > NOW()
              )
              AND NOT EXISTS (
                  SELECT 1 FROM oidc_refresh_tokens t
                  WHERE t.client_id = c.id
                    AND (t.expires_at IS NULL OR t.expires_at > NOW())
              )
              AND NOT EXISTS (
                  SELECT 1 FROM oidc_user_tokens t
                  WHERE t.client_id = c.id
                    AND (t.expires_at IS NULL OR t.expires_at > NOW())
              )
            "#,
        )
        .fetch_one(&self.pool)
        .await
    }

    fn get_cached_cimd(&self, client_id: &str) -> Option<Client> {
        let now = Instant::now();
        let mut cache = self
            .cimd_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = cache.get(client_id) {
            if entry.expires_at > now {
                return Some(entry.client.clone());
            }
            cache.remove(client_id);
        }
        None
    }

    fn put_cached_cimd(&self, client_id: String, client: Client) {
        let now = Instant::now();
        let mut cache = self
            .cimd_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= CIMD_CACHE_MAX_ENTRIES {
            cache.retain(|_, v| v.expires_at > now);
            if cache.len() >= CIMD_CACHE_MAX_ENTRIES
                && let Some(oldest_key) = cache
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_key);
            }
        }
        cache.insert(
            client_id,
            CachedCimdClient {
                client,
                expires_at: now + CIMD_CACHE_TTL,
            },
        );
    }

    fn check_dcr_rate_limit(&self) -> Result<(), OAuthError> {
        if check_sliding_window(&self.dcr_timestamps, DCR_MAX_PER_WINDOW, DCR_WINDOW) {
            Ok(())
        } else {
            Err(OAuthError::new(
                ErrorCode::TemporarilyUnavailable,
                "too many client registrations; try again shortly",
            ))
        }
    }

    fn check_cimd_fetch_rate_limit(&self) -> bool {
        check_sliding_window(
            &self.cimd_fetch_timestamps,
            CIMD_MAX_FETCHES_PER_WINDOW,
            CIMD_FETCH_WINDOW,
        )
    }

    async fn fetch_cimd_client(&self, client_id: &str) -> Result<Option<Client>, StoreError> {
        let parsed = match validate_cimd_client_id_url(client_id) {
            Ok(u) => u,
            Err(_) => return Ok(None),
        };
        if let Some(cached) = self.get_cached_cimd(client_id) {
            return Ok(Some(cached));
        }
        if !self.check_cimd_fetch_rate_limit() {
            tracing::warn!(client_id, "refused CIMD fetch: rate limit exceeded");
            return Ok(None);
        }
        let Some(host) = parsed.host_str() else {
            return Ok(None);
        };
        let port = parsed.port_or_known_default().unwrap_or(443);

        let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host, port)).await {
            Ok(iter) => iter.collect(),
            Err(_) => return Ok(None),
        };
        let Some(resolved) = addrs.into_iter().find(|a| is_globally_routable_ip(a.ip())) else {
            tracing::warn!(host, "refused CIMD fetch: no globally routable IP");
            return Ok(None);
        };

        let http = reqwest::Client::builder()
            .timeout(CIMD_FETCH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .resolve(host, resolved)
            .build()
            .map_err(StoreError::new)?;

        let resp = match http
            .get(parsed)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                tracing::debug!(status = %r.status(), "CIMD document fetch returned non-2xx");
                return Ok(None);
            }
            Err(err) => {
                tracing::debug!(error = %err, "CIMD document fetch failed");
                return Ok(None);
            }
        };

        let mut body = Vec::new();
        let mut stream = resp;
        while let Some(chunk) = stream.chunk().await.map_err(StoreError::new)? {
            if body.len().saturating_add(chunk.len()) > MAX_CIMD_DOCUMENT_BYTES {
                return Ok(None);
            }
            body.extend_from_slice(&chunk);
        }

        let scopes = MCP_CLIENT_SCOPES.iter().map(|s| (*s).to_string()).collect();
        let client = match parse_cimd_document(client_id, &body, scopes) {
            Ok(c) => c,
            Err(err) => {
                tracing::debug!(error = %err, "CIMD document validation failed");
                return Ok(None);
            }
        };

        // Persist into `oidc_clients` so `codewire-server-core`'s token lookup
        // (`JOIN oidc_clients`) succeeds and operators can disable the client
        // in Postgres if needed.
        self.upsert_public_client_row(&client).await?;
        self.put_cached_cimd(client_id.to_string(), client.clone());
        Ok(Some(client))
    }

    async fn upsert_public_client_row(&self, client: &Client) -> StoreResult<()> {
        let grant_types: Vec<&str> = client
            .grant_types
            .iter()
            .map(|g| match g {
                codewire_oidc::GrantType::AuthorizationCode => "authorization_code",
                codewire_oidc::GrantType::RefreshToken => "refresh_token",
                codewire_oidc::GrantType::DeviceCode => {
                    "urn:ietf:params:oauth:grant-type:device_code"
                }
                codewire_oidc::GrantType::TokenExchange => {
                    "urn:ietf:params:oauth:grant-type:token-exchange"
                }
            })
            .collect();
        let response_types: Vec<&str> = vec!["code"];
        sqlx::query(
            r#"
            INSERT INTO oidc_clients (
                id, secret, name, application_type, auth_method,
                redirect_uris, post_logout_redirect_uris,
                grant_types, response_types, scopes,
                skip_consent, access_token_lifetime, refresh_token_lifetime,
                id_token_lifetime, clock_skew, disabled
            )
            VALUES (
                $1, NULL, $2, 'native', 'none',
                $3, ARRAY[]::text[],
                $4, $5, $6,
                false, '01:00:00'::interval, '720:00:00'::interval,
                '01:00:00'::interval, '00:00:00'::interval, false
            )
            ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                redirect_uris = EXCLUDED.redirect_uris,
                grant_types = EXCLUDED.grant_types,
                updated_at = NOW()
            WHERE NOT oidc_clients.disabled
            "#,
        )
        .bind(&client.id)
        .bind(&client.name)
        .bind(&client.redirect_uris)
        .bind(&grant_types)
        .bind(&response_types)
        .bind(&client.scopes.0)
        .execute(&self.pool)
        .await
        .map_err(StoreError::new)?;
        Ok(())
    }
}

#[async_trait]
impl ClientStore for McpClientStore {
    async fn get(&self, client_id: &str) -> StoreResult<Option<Client>> {
        if client_id.starts_with("https://") {
            // Honor explicit operator disablement in Postgres immediately.
            if let Some(existing) = self.pg.get(client_id).await?
                && existing.disabled
            {
                return Ok(Some(existing));
            }
            // Otherwise resolve through the TTL-bounded CIMD cache + refresh path
            // so rotated or revoked redirect_uris take effect on TTL expiry.
            return self.fetch_cimd_client(client_id).await;
        }
        self.pg.get(client_id).await
    }

    async fn verify_secret(&self, client_id: &str, secret: &str) -> StoreResult<bool> {
        self.pg.verify_secret(client_id, secret).await
    }
}

#[async_trait]
impl ClientRegistrar for McpClientStore {
    async fn register_public_client(
        &self,
        registration: ValidatedClientRegistration,
    ) -> Result<RegisteredClient, OAuthError> {
        self.check_dcr_rate_limit()?;

        // Opportunistically reclaim stale unused DCR rows before checking the
        // global unclaimed cap so legitimate registrations are not blocked by
        // expired abandonments.
        crate::expired_rows::unused_dcr_clients(&self.pool, self.dcr_unused_grace_secs)
            .await
            .map_err(|_| OAuthError::server_error("failed to prune expired clients"))?;

        let unclaimed = self
            .count_unclaimed_dcr_clients()
            .await
            .map_err(|_| OAuthError::server_error("failed to check registered client capacity"))?;
        if unclaimed >= self.dcr_max_unclaimed_clients {
            tracing::warn!(
                unclaimed,
                cap = self.dcr_max_unclaimed_clients,
                "refused DCR: unclaimed dynamic client cap reached"
            );
            return Err(OAuthError::new(
                ErrorCode::TemporarilyUnavailable,
                "too many unclaimed client registrations; try again later",
            ));
        }

        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let mut client_id = String::with_capacity(8 + 32);
        client_id.push_str("mcp_dcr_");
        for b in bytes {
            client_id.push_str(&format!("{b:02x}"));
        }

        let scopes = MCP_CLIENT_SCOPES.iter().map(|s| (*s).to_string()).collect();
        let client = Client {
            id: client_id.clone(),
            name: registration.client_name.clone(),
            application_type: codewire_oidc::ApplicationType::Native,
            auth_method: codewire_oidc::AuthMethod::None,
            redirect_uris: registration.redirect_uris.clone(),
            post_logout_redirect_uris: Vec::new(),
            grant_types: registration.grant_types.clone(),
            response_types: registration.response_types.clone(),
            scopes: codewire_oidc::Scopes(scopes),
            skip_consent: false,
            access_token_lifetime_secs: 3600,
            id_token_lifetime_secs: 3600,
            refresh_token_lifetime_secs: Some(30 * 24 * 3600),
            clock_skew_secs: 0,
            disabled: false,
        };

        self.upsert_public_client_row(&client)
            .await
            .map_err(|_| OAuthError::server_error("failed to persist registered client"))?;

        Ok(RegisteredClient {
            client_id,
            client_name: registration.client_name,
            redirect_uris: registration.redirect_uris,
            grant_types: registration.grant_types,
            response_types: registration.response_types,
            client_id_issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        })
    }
}

/// Spawn a background task that periodically removes unused `mcp_dcr_*`
/// clients older than `grace_secs` with no active tokens or in-flight auth
/// requests.
pub fn spawn_unused_dcr_client_sweeper(pool: PgPool, grace_secs: i64) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(DCR_SWEEP_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match sweep_unused_dcr_clients(&pool, grace_secs).await {
                Ok(removed) if removed > 0 => {
                    tracing::info!(removed, "pruned unused dynamic OAuth clients");
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "unused dynamic OAuth client sweep failed");
                }
            }
        }
    });
}

/// Run one bounded sweep of unused `mcp_dcr_*` clients older than `grace_secs`,
/// returning the total number of rows deleted.
pub async fn sweep_unused_dcr_clients(pool: &PgPool, grace_secs: i64) -> Result<u64, sqlx::Error> {
    let mut total = 0u64;
    for _ in 0..DCR_MAX_SWEEP_BATCHES {
        let (removed, full) = crate::expired_rows::unused_dcr_clients(pool, grace_secs).await?;
        total = total.saturating_add(removed);
        if !full {
            break;
        }
    }
    Ok(total)
}

fn check_sliding_window(
    timestamps: &Mutex<VecDeque<Instant>>,
    max_per_window: usize,
    window_duration: Duration,
) -> bool {
    let now = Instant::now();
    let mut window = timestamps.lock().unwrap_or_else(PoisonError::into_inner);
    while let Some(&front) = window.front() {
        if now.duration_since(front) > window_duration {
            window.pop_front();
        } else {
            break;
        }
    }
    if window.len() >= max_per_window {
        return false;
    }
    window.push_back(now);
    true
}

/// Returns `true` only for globally routable IP addresses (SSRF defense for
/// outbound CIMD metadata fetches).
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

fn is_globally_routable_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_this_network = o[0] == 0;
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 0b0100_0000;
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_reserved = o[0] >= 240;
    !(is_this_network
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_cgnat
        || is_benchmark
        || is_reserved)
}

fn is_globally_routable_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    // Strict 2000::/3 Global Unicast allowlist: automatically excludes NAT64
    // (64:ff9b::/96), IPv4-compatible (::/96), IPv4-mapped (::ffff:0:0/96),
    // discard-only (100::/64), ULA (fc00::/7), link-local (fe80::/10),
    // site-local (fec0::/10), loopback (::1), and multicast (ff00::/8).
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    let is_documentation = seg[0] == 0x2001 && seg[1] == 0x0db8; // 2001:db8::/32
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000; // 2001::/32
    let is_6to4 = seg[0] == 0x2002; // 2002::/16
    let is_benchmarking = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000; // 2001:2::/48
    let is_orchidv2 = seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020; // 2001:20::/28
    !(is_documentation || is_teredo || is_6to4 || is_benchmarking || is_orchidv2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_ip_filter_rejects_private_and_special_ranges_and_accepts_public() {
        // IPv4 blocked ranges
        for v4 in [
            Ipv4Addr::new(0, 0, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
        ] {
            assert!(
                !is_globally_routable_ip(IpAddr::V4(v4)),
                "should reject {v4}"
            );
        }
        assert!(is_globally_routable_ip(IpAddr::V4(Ipv4Addr::new(
            1, 1, 1, 1
        ))));

        // IPv6 blocked ranges (non-2000::/3 + special sub-ranges inside 2000::/3)
        for v6 in [
            "::1",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "64:ff9b::127.0.0.1",
            "100::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "2001:db8::1",
            "2001::1",
            "2002:7f00:1::1",
            "2001:2::1",
        ] {
            let addr: Ipv6Addr = v6.parse().expect("valid ipv6");
            assert!(
                !is_globally_routable_ip(IpAddr::V6(addr)),
                "should reject {v6}"
            );
        }
        // ORCHIDv2 (2001:20::/28), constructed numerically to satisfy public-address-literals.
        assert!(!is_globally_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0020, 0, 0, 0, 0, 0, 1
        ))));
        assert!(is_globally_routable_ip(IpAddr::V6(
            "2606:4700:4700::1111".parse().expect("valid ipv6")
        )));
    }

    #[test]
    fn sliding_window_rate_limit_caps_bursts() {
        let timestamps = Mutex::new(VecDeque::new());
        for _ in 0..3 {
            assert!(check_sliding_window(
                &timestamps,
                3,
                Duration::from_secs(60)
            ));
        }
        assert!(!check_sliding_window(
            &timestamps,
            3,
            Duration::from_secs(60)
        ));
    }
}
