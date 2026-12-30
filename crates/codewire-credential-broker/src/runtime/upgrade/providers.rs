//! Front-door WebSocket handshakes for Anthropic, Gemini, Antigravity, Amp,
//! Kimi, and Z.ai (#8472).

use codewire_access::{BrokerOperationId, CredentialAuthKind};
use http::{HeaderMap, HeaderValue, StatusCode, header};

use super::super::anthropic_route::anthropic_operation;
use super::super::forced_refresh::{after_failed_refresh, forced_refresh_due, hold_rejection};
use super::super::swap::{
    Presented, SwapCarrier, credential_conflict_response, query_carries_placeholder_tag,
    query_has_google_credential_param,
};
use super::super::{
    ANTIGRAVITY_REFRESH_PROVIDER, BrokerHttpResponse, BrokerLeaseProvider, BrokerRedactedBody,
    BrokerRequestError, BrokerUpstreamRequest, BrokerUpstreamTransport, BrokerUpstreamUpgrade,
    CLAUDE_REFRESH_PROVIDER, OAuthPurpose, OpenAiBroker, Phase, ProviderStreamingResponse,
    ValidatedGuestRequest, current_unix_time, map_adapter_error, map_lease_error,
    map_upstream_error, timing, validate_http_lease_coordinates,
};
use super::{
    BrokerUpgradeOutcome, SocketGrant, check_no_credential_echo, handshake_request,
    injected_credentials, with_handshake,
};
use crate::BrokerCredentialLease as _;
use crate::anthropic::PreparedAnthropicRequest;
use crate::antigravity::PreparedAntigravityRequest;
use crate::network::RouteHost;

impl<P, U> OpenAiBroker<P, U>
where
    P: BrokerLeaseProvider + 'static,
    U: BrokerUpstreamTransport + 'static,
{
    pub(super) async fn execute_anthropic_upgrade(
        &self,
        request: ValidatedGuestRequest,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Anthropic) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => {
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
            Presented::Foreign => None,
            Presented::Placeholder(placeholder) => Some(placeholder),
        };
        let validated = self.validate_anthropic(
            &request.method,
            &request.path,
            request.query.as_deref(),
            request.headers,
            request.body,
        )?;
        let Some(presented) = presented else {
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::anthropic::MAX_RESPONSE_BYTES,
                )
                .await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::anthropic::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let operation = anthropic_operation()?;
        let lease = self
            .leases
            .lease_operation(
                request.request_id,
                request.slot.clone(),
                operation.clone(),
                request.route.clone(),
            )
            .await
            .map_err(map_lease_error)?;
        validate_http_lease_coordinates(&lease, &request.slot, &operation, &request.route)?;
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
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::anthropic::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let credential = lease.credential_metadata().id.clone();
        let revocation_generation = lease.credential_metadata().revocation_generation;
        let (prepared, retry) = match lease.credential_metadata().authentication_kind {
            CredentialAuthKind::ApiKey => (
                self.anthropic_adapter
                    .prepare_validated(lease, validated)
                    .map_err(map_adapter_error)?,
                None,
            ),
            CredentialAuthKind::OAuth => (
                self.anthropic_subscription_adapter
                    .prepare_validated(lease, validated)
                    .map_err(map_adapter_error)?,
                None,
            ),
            CredentialAuthKind::ClaudeSignIn => {
                let purpose = OAuthPurpose::Operation {
                    slot: request.slot.clone(),
                    operation: operation.clone(),
                    route: request.route.clone(),
                };
                let (prepared, retry) = self
                    .prepare_sign_in(request.request_id, purpose, lease, validated)
                    .await?;
                (prepared, Some(retry))
            }
            _ => return Err(BrokerRequestError::Denied),
        };
        let (mut upgraded, mut policy, mut injected) =
            self.upgrade_anthropic_prepared(prepared, handshake).await?;
        if let Some(retry) = retry
            && forced_refresh_due(retry.rejected_refreshed_at_unix, current_unix_time()?)
        {
            upgraded = match upgraded {
                BrokerUpstreamUpgrade::Response(response)
                    if response.status() == StatusCode::UNAUTHORIZED =>
                {
                    let (held, whole) = hold_rejection(response).await;
                    if whole {
                        match self.prepare_sign_in_retry(request.request_id, retry).await {
                            Ok(prepared) => {
                                let (retried, retried_policy, retried_injected) =
                                    self.upgrade_anthropic_prepared(prepared, handshake).await?;
                                policy = retried_policy;
                                injected = retried_injected;
                                retried
                            }
                            Err(failure) => {
                                after_failed_refresh(failure, CLAUDE_REFRESH_PROVIDER)?;
                                BrokerUpstreamUpgrade::Response(held)
                            }
                        }
                    } else {
                        BrokerUpstreamUpgrade::Response(held)
                    }
                }
                other => other,
            };
        }
        match upgraded {
            BrokerUpstreamUpgrade::Switched { headers, stream } => {
                check_no_credential_echo(&headers, &injected)?;
                let (mut cleaned, _redactor) = policy.begin(&headers).map_err(map_adapter_error)?;
                cleaned.remove(header::SET_COOKIE);
                Ok(BrokerUpgradeOutcome::Switched {
                    headers: with_handshake(cleaned, &headers)?,
                    stream,
                    grant: Some(SocketGrant::Slot {
                        slot: request.slot,
                        operation,
                        route: request.route,
                        credential,
                        revocation_generation,
                    }),
                })
            }
            BrokerUpstreamUpgrade::Response(response) => {
                let (status, headers, body) = response.into_parts();
                if status.is_informational() {
                    return Err(BrokerRequestError::UpstreamFailed);
                }
                let (headers, redactor) = policy.begin(&headers).map_err(map_adapter_error)?;
                Ok(BrokerUpgradeOutcome::Response(BrokerHttpResponse::new(
                    status,
                    headers,
                    Box::pin(BrokerRedactedBody {
                        upstream: body,
                        redactor: Some(ProviderStreamingResponse::Anthropic(redactor)),
                        finished: false,
                    }),
                )))
            }
        }
    }

    async fn upgrade_anthropic_prepared(
        &self,
        prepared: PreparedAnthropicRequest,
        handshake: &HeaderMap,
    ) -> Result<
        (
            BrokerUpstreamUpgrade,
            crate::anthropic::PreparedAnthropicResponse,
            Vec<HeaderValue>,
        ),
        BrokerRequestError,
    > {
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
        Ok((upgraded, policy, injected))
    }

    pub(super) async fn execute_gemini_upgrade(
        &self,
        request: ValidatedGuestRequest,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::GeminiApiKey) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => {
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
            Presented::Foreign => None,
            Presented::Placeholder(placeholder) => Some(placeholder),
        };
        if presented.is_some() && query_has_google_credential_param(request.query.as_deref()) {
            return Ok(BrokerUpgradeOutcome::Response(
                credential_conflict_response(),
            ));
        }
        let validated = self
            .gemini_adapter
            .validate_request(
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        let Some(presented) = presented else {
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::gemini::MAX_RESPONSE_BYTES,
                )
                .await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::gemini::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let operation = BrokerOperationId::parse(crate::gemini::OPERATION)
            .map_err(|_| BrokerRequestError::InvalidRequest)?;
        let lease = self
            .leases
            .lease_operation(
                request.request_id,
                request.slot.clone(),
                operation.clone(),
                request.route.clone(),
            )
            .await
            .map_err(map_lease_error)?;
        validate_http_lease_coordinates(&lease, &request.slot, &operation, &request.route)?;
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
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::gemini::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let grant = SocketGrant::Slot {
            slot: request.slot,
            operation,
            route: request.route,
            credential: lease.credential_metadata().id.clone(),
            revocation_generation: lease.credential_metadata().revocation_generation,
        };
        let prepared = self
            .gemini_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        let (method, target, headers, _body, policy) = prepared.into_parts();
        let injected = injected_credentials(&headers);
        let upgraded = self
            .send_provider_upgrade(method, target, &headers, handshake)
            .await?;
        finish_simple_upgrade(
            upgraded,
            &injected,
            grant,
            |raw| policy.begin(raw).map_err(map_adapter_error),
            ProviderStreamingResponse::Gemini,
        )
    }

    pub(super) async fn execute_antigravity_upgrade(
        &self,
        host: RouteHost,
        request: ValidatedGuestRequest,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        let host_name = host.as_str();
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = Presented::of_for(&request.headers, SwapCarrier::AntigravityBearer);
        let validated = self
            .antigravity_adapter
            .validate_request(
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        let presented = match presented {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => {
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
            Presented::Foreign => {
                let (method, target, headers, _body) = validated
                    .into_forwarded(host_name)
                    .map_err(map_adapter_error)?;
                return self
                    .forward_raw_upgrade(
                        method,
                        target,
                        &headers,
                        None,
                        handshake,
                        crate::antigravity::MAX_RESPONSE_BYTES,
                    )
                    .await;
            }
            Presented::Placeholder(placeholder) => placeholder,
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            let (method, target, headers, _body) = validated
                .into_forwarded(host_name)
                .map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::antigravity::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let operation = BrokerOperationId::parse(crate::antigravity::OPERATION)
            .map_err(|_| BrokerRequestError::InvalidRequest)?;
        let lease = self
            .leases
            .lease_operation(
                request.request_id,
                request.slot.clone(),
                operation.clone(),
                request.route.clone(),
            )
            .await
            .map_err(map_lease_error)?;
        validate_http_lease_coordinates(&lease, &request.slot, &operation, &request.route)?;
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
            let (method, target, headers, _body) = validated
                .into_forwarded(host_name)
                .map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::antigravity::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        if query_has_google_credential_param(request.query.as_deref()) {
            return Ok(BrokerUpgradeOutcome::Response(
                credential_conflict_response(),
            ));
        }
        let credential = lease.credential_metadata().id.clone();
        let revocation_generation = lease.credential_metadata().revocation_generation;
        let purpose = OAuthPurpose::Operation {
            slot: request.slot.clone(),
            operation: operation.clone(),
            route: request.route.clone(),
        };
        let (prepared, retry) = self
            .prepare_antigravity(host_name, request.request_id, purpose, lease, validated)
            .await?;
        let (mut upgraded, mut policy, mut injected) = self
            .upgrade_antigravity_prepared(prepared, handshake)
            .await?;
        if forced_refresh_due(retry.rejected_refreshed_at_unix, current_unix_time()?) {
            upgraded = match upgraded {
                BrokerUpstreamUpgrade::Response(response)
                    if response.status() == StatusCode::UNAUTHORIZED =>
                {
                    let (held, whole) = hold_rejection(response).await;
                    if whole {
                        match self
                            .prepare_antigravity_retry(request.request_id, retry)
                            .await
                        {
                            Ok(prepared) => {
                                let (retried, retried_policy, retried_injected) = self
                                    .upgrade_antigravity_prepared(prepared, handshake)
                                    .await?;
                                policy = retried_policy;
                                injected = retried_injected;
                                retried
                            }
                            Err(failure) => {
                                after_failed_refresh(failure, ANTIGRAVITY_REFRESH_PROVIDER)?;
                                BrokerUpstreamUpgrade::Response(held)
                            }
                        }
                    } else {
                        BrokerUpstreamUpgrade::Response(held)
                    }
                }
                other => other,
            };
        }
        finish_simple_upgrade(
            upgraded,
            &injected,
            SocketGrant::Slot {
                slot: request.slot,
                operation,
                route: request.route,
                credential,
                revocation_generation,
            },
            |raw| policy.begin(raw).map_err(map_adapter_error),
            ProviderStreamingResponse::Antigravity,
        )
    }

    async fn upgrade_antigravity_prepared(
        &self,
        prepared: PreparedAntigravityRequest,
        handshake: &HeaderMap,
    ) -> Result<
        (
            BrokerUpstreamUpgrade,
            crate::antigravity::PreparedAntigravityResponse,
            Vec<HeaderValue>,
        ),
        BrokerRequestError,
    > {
        let (method, target, headers, _body, policy) = prepared.into_parts();
        let injected = injected_credentials(&headers);
        let upgraded = self
            .send_provider_upgrade(method, target, &headers, handshake)
            .await?;
        Ok((upgraded, policy, injected))
    }

    pub(super) async fn execute_amp_upgrade(
        &self,
        request: ValidatedGuestRequest,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => {
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
            Presented::Foreign => None,
            Presented::Placeholder(placeholder) => Some(placeholder),
        };
        let validated = self
            .amp_adapter
            .validate_request(
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        let Some(presented) = presented else {
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::amp::MAX_RESPONSE_BYTES,
                )
                .await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::amp::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let operation = BrokerOperationId::parse(crate::amp::OPERATION)
            .map_err(|_| BrokerRequestError::InvalidRequest)?;
        let lease = self
            .leases
            .lease_operation(
                request.request_id,
                request.slot.clone(),
                operation.clone(),
                request.route.clone(),
            )
            .await
            .map_err(map_lease_error)?;
        validate_http_lease_coordinates(&lease, &request.slot, &operation, &request.route)?;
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
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::amp::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let grant = SocketGrant::Slot {
            slot: request.slot,
            operation,
            route: request.route,
            credential: lease.credential_metadata().id.clone(),
            revocation_generation: lease.credential_metadata().revocation_generation,
        };
        let prepared = self
            .amp_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        let (method, target, headers, _body, policy) = prepared.into_parts();
        let injected = injected_credentials(&headers);
        let upgraded = self
            .send_provider_upgrade(method, target, &headers, handshake)
            .await?;
        finish_simple_upgrade(
            upgraded,
            &injected,
            grant,
            |raw| policy.begin(raw).map_err(map_adapter_error),
            ProviderStreamingResponse::Amp,
        )
    }

    pub(super) async fn execute_kimi_upgrade(
        &self,
        host: RouteHost,
        request: ValidatedGuestRequest,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => {
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
            Presented::Foreign => None,
            Presented::Placeholder(placeholder) => Some(placeholder),
        };
        let validated = self
            .kimi_adapter
            .validate_request(
                host.as_str(),
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        let Some(presented) = presented else {
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::kimi::MAX_RESPONSE_BYTES,
                )
                .await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::kimi::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let operation = BrokerOperationId::parse(crate::kimi::OPERATION)
            .map_err(|_| BrokerRequestError::InvalidRequest)?;
        let lease = self
            .leases
            .lease_operation(
                request.request_id,
                request.slot.clone(),
                operation.clone(),
                request.route.clone(),
            )
            .await
            .map_err(map_lease_error)?;
        validate_http_lease_coordinates(&lease, &request.slot, &operation, &request.route)?;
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
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::kimi::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let grant = SocketGrant::Slot {
            slot: request.slot,
            operation,
            route: request.route,
            credential: lease.credential_metadata().id.clone(),
            revocation_generation: lease.credential_metadata().revocation_generation,
        };
        let prepared = self
            .kimi_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        let (method, target, headers, _body, policy) = prepared.into_parts();
        let injected = injected_credentials(&headers);
        let upgraded = self
            .send_provider_upgrade(method, target, &headers, handshake)
            .await?;
        finish_simple_upgrade(
            upgraded,
            &injected,
            grant,
            |raw| policy.begin(raw).map_err(map_adapter_error),
            ProviderStreamingResponse::Kimi,
        )
    }

    pub(super) async fn execute_zai_upgrade(
        &self,
        host: RouteHost,
        request: ValidatedGuestRequest,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => {
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
            Presented::Foreign => None,
            Presented::Placeholder(placeholder) => Some(placeholder),
        };
        let validated = self
            .zai_adapter
            .validate_request(
                host.as_str(),
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        let Some(presented) = presented else {
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::zai::MAX_RESPONSE_BYTES,
                )
                .await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::zai::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let operation = BrokerOperationId::parse(crate::zai::OPERATION)
            .map_err(|_| BrokerRequestError::InvalidRequest)?;
        let lease = self
            .leases
            .lease_operation(
                request.request_id,
                request.slot.clone(),
                operation.clone(),
                request.route.clone(),
            )
            .await
            .map_err(map_lease_error)?;
        validate_http_lease_coordinates(&lease, &request.slot, &operation, &request.route)?;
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
            let (method, target, headers, _body) =
                validated.into_forwarded().map_err(map_adapter_error)?;
            return self
                .forward_raw_upgrade(
                    method,
                    target,
                    &headers,
                    None,
                    handshake,
                    crate::zai::MAX_RESPONSE_BYTES,
                )
                .await;
        }
        let grant = SocketGrant::Slot {
            slot: request.slot,
            operation,
            route: request.route,
            credential: lease.credential_metadata().id.clone(),
            revocation_generation: lease.credential_metadata().revocation_generation,
        };
        let prepared = self
            .zai_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        let (method, target, headers, _body, policy) = prepared.into_parts();
        let injected = injected_credentials(&headers);
        let upgraded = self
            .send_provider_upgrade(method, target, &headers, handshake)
            .await?;
        finish_simple_upgrade(
            upgraded,
            &injected,
            grant,
            |raw| policy.begin(raw).map_err(map_adapter_error),
            ProviderStreamingResponse::Zai,
        )
    }

    async fn send_provider_upgrade(
        &self,
        method: http::Method,
        target: url::Url,
        headers: &HeaderMap,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpstreamUpgrade, BrokerRequestError> {
        timing::timed(
            Phase::Provider,
            self.upstream.upgrade(BrokerUpstreamRequest {
                method,
                target,
                headers: handshake_request(headers, handshake),
                body: Vec::new(),
                body_stream: None,
                pinned: None,
            }),
        )
        .await
        .map_err(map_upstream_error)
    }
}

fn finish_simple_upgrade<R>(
    upgraded: BrokerUpstreamUpgrade,
    injected: &[HeaderValue],
    grant: SocketGrant,
    begin: impl FnOnce(&HeaderMap) -> Result<(HeaderMap, R), BrokerRequestError>,
    wrap_redactor: impl FnOnce(R) -> ProviderStreamingResponse,
) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
    match upgraded {
        BrokerUpstreamUpgrade::Switched { headers, stream } => {
            check_no_credential_echo(&headers, injected)?;
            let (mut cleaned, _redactor) = begin(&headers)?;
            cleaned.remove(header::SET_COOKIE);
            Ok(BrokerUpgradeOutcome::Switched {
                headers: with_handshake(cleaned, &headers)?,
                stream,
                grant: Some(grant),
            })
        }
        BrokerUpstreamUpgrade::Response(response) => {
            let (status, headers, body) = response.into_parts();
            if status.is_informational() {
                return Err(BrokerRequestError::UpstreamFailed);
            }
            let (headers, redactor) = begin(&headers)?;
            Ok(BrokerUpgradeOutcome::Response(BrokerHttpResponse::new(
                status,
                headers,
                Box::pin(BrokerRedactedBody {
                    upstream: body,
                    redactor: Some(wrap_redactor(redactor)),
                    finished: false,
                }),
            )))
        }
    }
}
