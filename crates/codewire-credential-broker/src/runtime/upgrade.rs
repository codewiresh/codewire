//! A front door's WebSocket handshake (#3999, #8472).
//!
//! Only allowlisted intercepted provider endpoints and host-bound
//! credentials/secrets may upgrade; any other path, token endpoint, GitHub, or
//! OCI registry is refused before a lease. The handshake is an ordinary
//! front-door request under each route's swap rule: with this environment's
//! placeholder its credential is swapped, a 401 on an OAuth sign-in (Codex,
//! Claude, Antigravity) is refreshed and retried once, and a refusal's reply is
//! redacted. Without one it follows `untouched_forward_allowed`. The swap
//! applies to the handshake only: once the provider answers `101`, the socket's
//! bytes are never read. The `101`'s headers pass the route's response policy,
//! keep only what a client needs to finish its handshake, and fail the upgrade
//! if any echoes the injected credential. A swapped socket carries a
//! [`SocketGrant`] that the bridge leases again while the socket is open.

mod bound;
mod providers;

use av_credential_proxy::RedactionSet;
use base64::Engine as _;
use bytes::Bytes;
use codewire_access::{
    BrokerOperationId, BrokerRouteId, CapabilitySlot, CredentialId, FirstBindSecret,
};
use codewire_daemon_proto::codewire::bridge::v1;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use url::Url;
use uuid::Uuid;

use super::claude_token::CLAUDE_TOKEN_ROUTE;
use super::openai_serve::redacted_openai;
use super::swap::{Presented, SwapCarrier, credential_conflict_response, forwarded_body};
use super::{
    BrokerHttpResponse, BrokerLeaseProvider, BrokerRequestError, BrokerUpgradedStream,
    BrokerUpstreamRequest, BrokerUpstreamResponse, BrokerUpstreamTransport, BrokerUpstreamUpgrade,
    OPENAI_OPERATION, OPENAI_ROUTE, OpenAiBroker, Phase, ValidatedGuestRequest, map_adapter_error,
    map_lease_error, map_upstream_error, timing, validate_http_lease_coordinates,
};
use crate::bridge::BridgeEntry;
use crate::network::RouteHost;
use crate::openai::{ForwardedOpenAiRequest, ValidatedOpenAiRequest};
use crate::transparent::without_framing;
use crate::{BrokerCredentialLease as _, PreparedOpenAiRequest, PreparedOpenAiResponse};

/// The handshake headers the client sends and the provider must see. The
/// broker frames the request itself: `Connection` and `Upgrade` are its own.
const HANDSHAKE_REQUEST_HEADERS: [HeaderName; 4] = [
    header::SEC_WEBSOCKET_KEY,
    header::SEC_WEBSOCKET_VERSION,
    header::SEC_WEBSOCKET_PROTOCOL,
    header::SEC_WEBSOCKET_EXTENSIONS,
];

/// The `101` headers a client needs to finish its handshake, kept whatever
/// the route's response policy allows.
const HANDSHAKE_RESPONSE_HEADERS: [HeaderName; 3] = [
    header::SEC_WEBSOCKET_ACCEPT,
    header::SEC_WEBSOCKET_PROTOCOL,
    header::SEC_WEBSOCKET_EXTENSIONS,
];

/// Headers a built-in provider adapter may inject its credential into, checked
/// for credential echo on a `101` reply.
const INJECTED_CREDENTIAL_HEADERS: [&str; 3] = ["authorization", "x-api-key", "x-goog-api-key"];

/// Whether `(slot, host, path)` is an allowlisted built-in provider WebSocket
/// endpoint. Token endpoints, userinfo, GitHub, and non-API paths are always
/// refused before any lease.
pub(super) fn is_upgradable_provider_path(
    slot: &str,
    host: RouteHost,
    route: &str,
    path: &str,
) -> bool {
    match (slot, host) {
        ("codex", RouteHost::ChatGpt) => path == "/backend-api/codex/responses",
        ("openai", RouteHost::OpenAiApi) => matches!(path, "/responses" | "/realtime"),
        ("anthropic", RouteHost::AnthropicApi) if route != CLAUDE_TOKEN_ROUTE => {
            path.starts_with("/v1/")
        }
        ("gemini", RouteHost::GeminiApi) => path.starts_with("/ws/"),
        ("antigravity", RouteHost::AntigravityDaily | RouteHost::AntigravityProd) => {
            path.starts_with("/v1internal:")
        }
        ("amp", RouteHost::AmpApi) => path.starts_with("/api/"),
        ("kimi", RouteHost::KimiApi | RouteHost::KimiCoding | RouteHost::KimiCnApi) => {
            path.starts_with("/v1/") || path.starts_with("/coding/v1/")
        }
        ("zai", RouteHost::ZaiApi | RouteHost::BigModelApi) => path.starts_with("/api/"),
        _ => false,
    }
}

/// Whose credential a swapped socket was opened with. While the socket is
/// open the bridge leases it again; a refusal, another credential or a newer
/// revocation ends it.
pub(crate) enum SocketGrant {
    Slot {
        slot: CapabilitySlot,
        operation: BrokerOperationId,
        route: BrokerRouteId,
        credential: CredentialId,
        revocation_generation: u64,
    },
    BoundCredential {
        credential_id: CredentialId,
        host: String,
    },
    BoundSecret {
        record: FirstBindSecret,
        host: String,
    },
}

#[cfg(test)]
impl SocketGrant {
    /// A Codex grant, for tests of the bridge that renews it.
    pub(crate) fn for_tests() -> Self {
        Self::Slot {
            slot: CapabilitySlot::codex(),
            operation: BrokerOperationId::parse(OPENAI_OPERATION).expect("operation"),
            route: BrokerRouteId::parse(OPENAI_ROUTE).expect("route"),
            credential: CredentialId::parse("11111111-1111-4111-8111-111111111111")
                .expect("credential"),
            revocation_generation: 7,
        }
    }
}

/// How a front door's handshake ended.
pub(crate) enum BrokerUpgradeOutcome {
    /// The provider switched: the headers for the client's `101`, the
    /// provider's socket, and the grant to renew when the credential is ours.
    Switched {
        headers: HeaderMap,
        stream: BrokerUpgradedStream,
        grant: Option<SocketGrant>,
    },
    /// Any other answer, as the reply to an ordinary request.
    Response(BrokerHttpResponse),
}

/// A swapped OpenAI/Codex handshake as the provider answered it.
enum Sent {
    Switched {
        headers: HeaderMap,
        stream: BrokerUpgradedStream,
        policy: PreparedOpenAiResponse,
        injected: Vec<HeaderValue>,
    },
    Refused(BrokerUpstreamResponse, PreparedOpenAiResponse),
}

impl<P, U> OpenAiBroker<P, U>
where
    P: BrokerLeaseProvider + 'static,
    U: BrokerUpstreamTransport + 'static,
{
    /// A WebSocket handshake on a front-door session. Only the front-door
    /// bridge runner calls it.
    pub(crate) async fn execute_front_door_upgrade(
        &self,
        upgrade: v1::CredentialBridgeUpgrade,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        if upgrade.method != "GET" {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let mut request = ValidatedGuestRequest::parse(
            BridgeEntry::FrontDoor,
            v1::CredentialBridgeRequest {
                request_id: upgrade.request_id,
                method: upgrade.method,
                path: upgrade.path,
                query: upgrade.query,
                headers: upgrade.headers,
                body: Vec::new(),
                capability_slot: upgrade.capability_slot,
                route: upgrade.route,
                intercepted_host: upgrade.intercepted_host,
                destination_ip: upgrade.destination_ip,
                streamed_body: false,
                intercept_decision: upgrade.intercept_decision,
            },
            false,
        )?;
        // As for a request: a provider with no address is not asked (#5286).
        if self.upstream.slot_unserved(request.slot.as_str()) {
            return Err(BrokerRequestError::UpstreamFailed);
        }
        let handshake = take_handshake(&mut request.headers)?;

        // Host-bound credentials and secrets take their own pinned-IP path.
        if let Some(dial) = request.bound.clone() {
            return self.execute_bound_upgrade(dial, request, &handshake).await;
        }

        let Some(host) = request.intercepted_host else {
            return Err(BrokerRequestError::InvalidRequest);
        };
        if !is_upgradable_provider_path(
            request.slot.as_str(),
            host,
            request.route.as_str(),
            &request.path,
        ) {
            return Err(BrokerRequestError::InvalidRequest);
        }

        // A generic host-bound credential placeholder replayed on any built-in
        // provider host fails closed with `credential_not_bound_to_host`.
        let bound_grants = self
            .leases
            .bound_credentials()
            .map_err(|_| BrokerRequestError::AuthorityUnavailable)?;
        if !bound_grants.is_empty() {
            let target_host = request
                .routed
                .as_ref()
                .map_or(host.as_str(), |dial| dial.host.as_str());
            if let Some(refusal) = self.check_bound_credential_replay_on_provider_host(
                &request,
                target_host,
                bound_grants,
            ) {
                return Ok(BrokerUpgradeOutcome::Response(refusal));
            }
        }

        match (request.slot.as_str(), host) {
            ("codex", RouteHost::ChatGpt) | ("openai", RouteHost::OpenAiApi) => {
                self.execute_openai_or_codex_upgrade(request, &handshake)
                    .await
            }
            ("anthropic", RouteHost::AnthropicApi) => {
                self.execute_anthropic_upgrade(request, &handshake).await
            }
            ("gemini", RouteHost::GeminiApi) => {
                self.execute_gemini_upgrade(request, &handshake).await
            }
            ("antigravity", host @ (RouteHost::AntigravityDaily | RouteHost::AntigravityProd)) => {
                self.execute_antigravity_upgrade(host, request, &handshake)
                    .await
            }
            ("amp", RouteHost::AmpApi) => self.execute_amp_upgrade(request, &handshake).await,
            (
                "kimi",
                host @ (RouteHost::KimiApi | RouteHost::KimiCoding | RouteHost::KimiCnApi),
            ) => self.execute_kimi_upgrade(host, request, &handshake).await,
            ("zai", host @ (RouteHost::ZaiApi | RouteHost::BigModelApi)) => {
                self.execute_zai_upgrade(host, request, &handshake).await
            }
            _ => Err(BrokerRequestError::InvalidRequest),
        }
    }

    async fn execute_openai_or_codex_upgrade(
        &self,
        request: ValidatedGuestRequest,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        let is_openai_api = request.slot == CapabilitySlot::openai();
        if is_openai_api && super::entry::carries_openai_stand_in(&request.headers) {
            return Err(BrokerRequestError::SelectedCredentialOnly);
        }
        let presented = if is_openai_api {
            Presented::of_for(&request.headers, SwapCarrier::Standard)
        } else {
            Presented::of(&request.headers)
        };
        let presented = match presented {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => {
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
            Presented::Foreign => None,
            Presented::Placeholder(placeholder) => Some(placeholder),
        };
        let provider_request = if is_openai_api {
            self.api_key_adapter.validate_request(
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
        } else {
            self.oauth_adapter.validate_front_door(
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
        }
        .map_err(map_adapter_error)?;
        let Some(presented) = presented else {
            return self
                .forward_upgrade(provider_request, handshake, is_openai_api)
                .await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return self
                .forward_upgrade(provider_request, handshake, is_openai_api)
                .await;
        }
        let operation = BrokerOperationId::parse(OPENAI_OPERATION)
            .map_err(|_| BrokerRequestError::InvalidRequest)?;
        let route =
            BrokerRouteId::parse(OPENAI_ROUTE).map_err(|_| BrokerRequestError::InvalidRequest)?;
        let lease = self
            .leases
            .lease_operation(
                request.request_id,
                request.slot.clone(),
                operation.clone(),
                route.clone(),
            )
            .await
            .map_err(map_lease_error)?;
        validate_http_lease_coordinates(&lease, &request.slot, &operation, &route)?;
        if lease.placeholder_failed() {
            drop(lease);
            return Err(BrokerRequestError::AuthorityUnavailable);
        }
        self.placeholders
            .remember(&request.slot, lease.placeholder());
        if !lease
            .placeholder()
            .is_some_and(|ours| ours.ct_eq(&presented))
        {
            drop(lease);
            return self
                .forward_upgrade(provider_request, handshake, is_openai_api)
                .await;
        }
        let expected_auth_kind = if is_openai_api {
            codewire_access::CredentialAuthKind::ApiKey
        } else {
            codewire_access::CredentialAuthKind::OAuth
        };
        if lease.credential_metadata().authentication_kind != expected_auth_kind {
            return Err(BrokerRequestError::Denied);
        }
        let credential = lease.credential_metadata().id.clone();
        let revocation_generation = lease.credential_metadata().revocation_generation;
        let (prepared, retry) = self
            .prepare_openai(
                request.request_id,
                &request.slot,
                &operation,
                &route,
                lease,
                provider_request,
            )
            .await?;
        let mut sent = self.upgrade_prepared(prepared, handshake).await?;
        if let Some(retry) = retry {
            sent = match sent {
                Sent::Refused(upstream, policy)
                    if upstream.status() == StatusCode::UNAUTHORIZED =>
                {
                    match self
                        .after_unauthorized(
                            request.request_id,
                            operation.clone(),
                            route.clone(),
                            retry,
                            upstream,
                        )
                        .await?
                    {
                        (_, Some(prepared)) => self.upgrade_prepared(prepared, handshake).await?,
                        (upstream, None) => Sent::Refused(upstream, policy),
                    }
                }
                sent => sent,
            };
        }
        match sent {
            Sent::Switched {
                headers,
                stream,
                policy,
                injected,
            } => Ok(BrokerUpgradeOutcome::Switched {
                headers: switched_headers(&headers, policy, &injected)?,
                stream,
                grant: Some(SocketGrant::Slot {
                    slot: request.slot,
                    operation,
                    route,
                    credential,
                    revocation_generation,
                }),
            }),
            Sent::Refused(upstream, policy) => Ok(BrokerUpgradeOutcome::Response(redacted_openai(
                upstream, policy,
            )?)),
        }
    }

    /// Whether `grant` still leases the credential its socket was opened
    /// with. Any doubt is a no: a refused lease, an error, another credential,
    /// or a revocation since.
    pub(crate) async fn socket_grant_holds(&self, grant: &SocketGrant) -> bool {
        match grant {
            SocketGrant::Slot {
                slot,
                operation,
                route,
                credential,
                revocation_generation,
            } => match self
                .leases
                .lease_operation(
                    Uuid::new_v4(),
                    slot.clone(),
                    operation.clone(),
                    route.clone(),
                )
                .await
            {
                Ok(lease) => {
                    validate_http_lease_coordinates(&lease, slot, operation, route).is_ok()
                        && lease.credential_metadata().id == *credential
                        && lease.credential_metadata().revocation_generation
                            == *revocation_generation
                }
                Err(_) => false,
            },
            SocketGrant::BoundCredential {
                credential_id,
                host,
            } => self
                .leases
                .lease_bound_credential_value(credential_id, host)
                .await
                .is_ok(),
            SocketGrant::BoundSecret { record, host } => self
                .leases
                .lease_bound_secret_row(record, host)
                .await
                .is_ok(),
        }
    }

    /// A swapped OpenAI/Codex handshake sent to the provider.
    async fn upgrade_prepared(
        &self,
        prepared: PreparedOpenAiRequest,
        handshake: &HeaderMap,
    ) -> Result<Sent, BrokerRequestError> {
        let (method, target, headers, _body, policy) = prepared.into_parts();
        let injected = injected_credentials(&headers);
        let upgraded = timing::timed(
            Phase::Provider,
            self.upstream.upgrade(BrokerUpstreamRequest {
                method,
                target,
                headers: handshake_request(&headers, handshake),
                body: Vec::new(),
                body_stream: None,
                pinned: None,
            }),
        )
        .await
        .map_err(map_upstream_error)?;
        Ok(match upgraded {
            BrokerUpstreamUpgrade::Switched { headers, stream } => Sent::Switched {
                headers,
                stream,
                policy,
                injected,
            },
            BrokerUpstreamUpgrade::Response(response) => Sent::Refused(response, policy),
        })
    }

    /// A handshake carrying no placeholder of this environment's: sent as the
    /// environment sent it, framing aside, and answered unredacted, since
    /// nothing of ours was injected. Its socket carries no grant.
    async fn forward_upgrade(
        &self,
        provider_request: ValidatedOpenAiRequest,
        handshake: &HeaderMap,
        is_openai_api: bool,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        let ForwardedOpenAiRequest {
            method,
            target,
            headers,
            pinned,
            ..
        } = if is_openai_api {
            provider_request.into_forwarded_api()
        } else {
            provider_request.into_forwarded()
        }
        .map_err(map_adapter_error)?;
        self.forward_raw_upgrade(
            method,
            target,
            &headers,
            pinned,
            handshake,
            crate::openai::MAX_RESPONSE_BYTES,
        )
        .await
    }

    /// Send an untouched provider upgrade (carrying no placeholder of ours)
    /// once `untouched_forward_allowed` permits it.
    pub(super) async fn forward_raw_upgrade(
        &self,
        method: http::Method,
        target: Url,
        headers: &HeaderMap,
        pinned: Option<std::net::SocketAddr>,
        handshake: &HeaderMap,
        max_response_bytes: usize,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        self.untouched_forward_allowed(&target, false)?;
        let upgraded = timing::timed(
            Phase::Provider,
            self.upstream.upgrade(BrokerUpstreamRequest {
                method,
                target,
                headers: handshake_request(headers, handshake),
                body: Vec::new(),
                body_stream: None,
                pinned,
            }),
        )
        .await
        .map_err(map_upstream_error)?;
        Ok(match upgraded {
            BrokerUpstreamUpgrade::Switched { headers, stream } => BrokerUpgradeOutcome::Switched {
                headers: with_handshake(without_framing(&headers), &headers)?,
                stream,
                grant: None,
            },
            BrokerUpstreamUpgrade::Response(response) => {
                let (status, headers, body) = response.into_parts();
                BrokerUpgradeOutcome::Response(BrokerHttpResponse::new(
                    status,
                    without_framing(&headers),
                    forwarded_body(body, max_response_bytes),
                ))
            }
        })
    }
}

/// The client's handshake headers, taken out of `headers` so the route's
/// request checks see an ordinary GET. A key and a version are required.
fn take_handshake(headers: &mut HeaderMap) -> Result<HeaderMap, BrokerRequestError> {
    let mut handshake = HeaderMap::new();
    for name in HANDSHAKE_REQUEST_HEADERS {
        for value in headers.get_all(&name) {
            handshake.append(name.clone(), value.clone());
        }
        headers.remove(&name);
    }
    if handshake.get_all(header::SEC_WEBSOCKET_KEY).iter().count() != 1
        || handshake.get(header::SEC_WEBSOCKET_VERSION).is_none()
    {
        return Err(BrokerRequestError::InvalidRequest);
    }
    Ok(handshake)
}

/// The provider request for a handshake: `prepared` without framing, plus
/// the broker's own `Connection` and `Upgrade` and the client's handshake.
pub(super) fn handshake_request(prepared: &HeaderMap, handshake: &HeaderMap) -> HeaderMap {
    let mut headers = without_framing(prepared);
    for name in [header::HOST, header::CONTENT_LENGTH, header::CONTENT_TYPE] {
        headers.remove(name);
    }
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    for (name, value) in handshake {
        headers.append(name.clone(), value.clone());
    }
    headers
}

/// Every injected credential value in `headers` on a built-in provider route.
pub(super) fn injected_credentials(headers: &HeaderMap) -> Vec<HeaderValue> {
    INJECTED_CREDENTIAL_HEADERS
        .iter()
        .flat_map(|name| headers.get_all(*name).iter().cloned())
        .collect()
}

/// Refuse a `101` whose headers echo any injected credential value (raw,
/// base64, percent-encoded, or JSON-escaped).
pub(super) fn check_no_credential_echo(
    raw: &HeaderMap,
    injected: &[HeaderValue],
) -> Result<(), BrokerRequestError> {
    let mut secrets: Vec<Bytes> = Vec::with_capacity(injected.len() * 2);
    for value in injected {
        let full = value.as_bytes();
        if !full.is_empty() {
            secrets.push(Bytes::copy_from_slice(full));
        }
        let token = credential_value(value);
        if !token.is_empty() && token.as_ref() != full {
            secrets.push(token);
        }
    }
    if secrets.is_empty() {
        return Ok(());
    }
    let redaction = RedactionSet::new(secrets.iter().map(Bytes::as_ref));
    for candidate in raw.values() {
        if secrets
            .iter()
            .any(|secret| contains(candidate.as_bytes(), secret))
        {
            return Err(BrokerRequestError::UpstreamFailed);
        }
        match redaction.redact_header(candidate) {
            Some(redacted) if redacted.as_bytes() == candidate.as_bytes() => {}
            _ => return Err(BrokerRequestError::UpstreamFailed),
        }
    }
    Ok(())
}

/// The `101` headers sent to the front door for a swapped socket: echo check,
/// then the route's response policy, then the handshake's own headers.
pub(super) fn switched_headers(
    raw: &HeaderMap,
    policy: PreparedOpenAiResponse,
    injected: &[HeaderValue],
) -> Result<HeaderMap, BrokerRequestError> {
    check_no_credential_echo(raw, injected)?;
    let (mut headers, _redactor) = policy.begin(raw).map_err(map_adapter_error)?;
    headers.remove(header::SET_COOKIE);
    with_handshake(headers, raw)
}

/// `headers` with the provider's handshake headers from `raw`. `Connection`
/// and `Upgrade` never cross the bridge: the front door frames the client's
/// `101` itself. Fails closed if `Sec-WebSocket-Accept` is malformed or if
/// response redaction altered a kept handshake header.
pub(super) fn with_handshake(
    mut headers: HeaderMap,
    raw: &HeaderMap,
) -> Result<HeaderMap, BrokerRequestError> {
    validate_websocket_accept(raw)?;
    headers.remove(header::CONNECTION);
    headers.remove(header::UPGRADE);
    for name in HANDSHAKE_RESPONSE_HEADERS {
        if headers.contains_key(&name) {
            let kept: Vec<&[u8]> = headers
                .get_all(&name)
                .iter()
                .map(HeaderValue::as_bytes)
                .collect();
            let orig: Vec<&[u8]> = raw
                .get_all(&name)
                .iter()
                .map(HeaderValue::as_bytes)
                .collect();
            if kept != orig {
                return Err(BrokerRequestError::UpstreamFailed);
            }
        }
        headers.remove(&name);
        for value in raw.get_all(&name) {
            headers.append(name.clone(), value.clone());
        }
    }
    Ok(headers)
}

fn validate_websocket_accept(raw: &HeaderMap) -> Result<(), BrokerRequestError> {
    let mut values = raw.get_all(header::SEC_WEBSOCKET_ACCEPT).iter();
    let Some(accept) = values.next() else {
        return Err(BrokerRequestError::UpstreamFailed);
    };
    if values.next().is_some() || !is_valid_websocket_accept(accept.as_bytes()) {
        return Err(BrokerRequestError::UpstreamFailed);
    }
    Ok(())
}

fn is_valid_websocket_accept(bytes: &[u8]) -> bool {
    if bytes.len() != 28 {
        return false;
    }
    base64::engine::general_purpose::STANDARD
        .decode(bytes)
        .is_ok_and(|decoded| decoded.len() == 20)
}

/// The credential in an `authorization` or API-key header value, without its
/// scheme prefix if any.
fn credential_value(value: &HeaderValue) -> Bytes {
    let bytes = value.as_bytes();
    let token = bytes
        .iter()
        .position(|byte| *byte == b' ')
        .map_or(bytes, |space| &bytes[space + 1..]);
    Bytes::copy_from_slice(token)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[cfg(test)]
mod tests;
