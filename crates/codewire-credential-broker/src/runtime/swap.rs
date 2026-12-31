//! The swap rule for front-door requests (#3999).
//!
//! A request the front door intercepted carries whatever credential the
//! environment put in it. The broker swaps it for the real one only when it is
//! this environment's placeholder for the leased credential, in one of three
//! shapes: the whole `authorization` or `x-api-key` value, `Bearer` or `Token`
//! followed by it, or the password of `Basic`. A request that carries no
//! placeholder takes no lease and is forwarded untouched, so a user's own key
//! works as theirs; a placeholder sent with any other credential header is
//! refused. Loopback requests never come here: their credential is always
//! dropped and the leased one injected.
//!
//! The rule covers the Anthropic route, and Codex on a ChatGPT sign-in at
//! `chatgpt.com`, whose paths are the ones the pinned Codex sends its
//! credential to.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use codewire_access::{
    BrokerOperationId, BrokerRouteId, CREDENTIAL_PLACEHOLDER_TAG, CapabilitySlot,
    CredentialAuthKind, CredentialPlaceholder, Refusal,
};
use futures::{Stream, StreamExt as _, stream};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use tokio::time::Instant;

use super::anthropic_route::anthropic_operation;
use super::bounded_stream::{bound_llm_stream, check_llm_content_length};
use super::routed::{self, ACCOUNTS_CHECK_PATH, Carried, FrontDoorSession};
use super::{
    BrokerHttpResponse, BrokerLeaseProvider, BrokerRedactedBody, BrokerRequestBodyStream,
    BrokerRequestError, BrokerResponseBody, BrokerUpstreamBody, BrokerUpstreamRequest,
    BrokerUpstreamTransport, OPENAI_OPERATION, OPENAI_ROUTE, OpenAiBroker, Phase,
    ProviderStreamingResponse, ValidatedGuestRequest, map_adapter_error, map_lease_error,
    map_upstream_error, timing, validate_http_lease_coordinates,
};
use crate::BrokerCredentialLease as _;
use crate::amp::ValidatedAmpRequest;
use crate::anthropic::ValidatedAnthropicRequest;
use crate::bedrock::ValidatedBedrockRequest;
use crate::gemini::ValidatedGeminiRequest;
use crate::kimi::ValidatedKimiRequest;
use crate::network::RouteHost;
use crate::openai::ValidatedOpenAiRequest;
use crate::transparent::without_framing;
use crate::zai::ValidatedZaiRequest;

/// How long a lease's placeholder is trusted without a new lease. A
/// placeholder-shaped value that is not this environment's is forwarded
/// without a lease while the remembered one is this fresh; a rebind takes
/// effect within the same 60 seconds (#3999).
const PLACEHOLDER_FRESH_FOR: Duration = Duration::from_secs(60);

impl<P, U> OpenAiBroker<P, U>
where
    P: BrokerLeaseProvider + 'static,
    U: BrokerUpstreamTransport + 'static,
{
    /// A front-door Anthropic request under the swap rule.
    pub(super) async fn execute_swap(
        &self,
        request: ValidatedGuestRequest,
        body_stream: Option<BrokerRequestBodyStream>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if body_stream.is_some() {
            check_llm_content_length(&request.headers)?;
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Anthropic) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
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
            return self.forward_anthropic(validated, body_stream).await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return self.forward_anthropic(validated, body_stream).await;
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
            // This environment's key could not be read, so neither ours nor a
            // foreign value can be told: refused, and never remembered, so
            // every request reads the key again until it can (#4001 step C3).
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
            return self.forward_anthropic(validated, body_stream).await;
        }
        self.serve_anthropic(
            request.request_id,
            request.slot,
            request.route,
            operation,
            lease,
            validated,
            body_stream,
        )
        .await
    }

    /// A front-door OpenAI API request to `api.openai.com` under the swap rule
    /// (#4002): the fixed stand-in (`codewire-managed`) is always refused so
    /// it never leaks upstream, this environment's placeholder is swapped for
    /// the leased OpenAI API key, and any non-placeholder request follows the
    /// untouched-forward policy (refused on hosted, network policy locally).
    pub(super) async fn execute_openai_swap(
        &self,
        request: ValidatedGuestRequest,
        body_stream: Option<BrokerRequestBodyStream>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if body_stream.is_some() {
            check_llm_content_length(&request.headers)?;
        }
        if super::entry::carries_openai_stand_in(&request.headers) {
            return Err(BrokerRequestError::SelectedCredentialOnly);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
            Presented::Foreign => None,
            Presented::Placeholder(placeholder) => Some(placeholder),
        };
        let validated = self
            .api_key_adapter
            .validate_request(
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        let Some(presented) = presented else {
            return self.forward_openai_api(validated, body_stream).await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return self.forward_openai_api(validated, body_stream).await;
        }
        let operation = BrokerOperationId::parse(OPENAI_OPERATION)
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
            return self.forward_openai_api(validated, body_stream).await;
        }
        if lease.credential_metadata().authentication_kind != CredentialAuthKind::ApiKey {
            return Err(BrokerRequestError::Denied);
        }
        self.serve_openai(
            request.request_id,
            &request.slot,
            operation,
            request.route,
            lease,
            validated,
            body_stream,
        )
        .await
    }

    async fn forward_openai_api(
        &self,
        validated: ValidatedOpenAiRequest,
        body_stream: Option<BrokerRequestBodyStream>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let forwarded = validated.into_forwarded_api().map_err(map_adapter_error)?;
        self.forward_streamed(
            forwarded.method,
            forwarded.target,
            &forwarded.headers,
            forwarded.body,
            body_stream,
            None,
            crate::openai::MAX_RESPONSE_BYTES,
        )
        .await
    }

    /// A front-door Codex request to `chatgpt.com` under the swap rule. Only a
    /// ChatGPT sign-in is swapped in; a key never goes to `chatgpt.com`.
    ///
    /// A name under a routed suffix is served only at the origin `session`
    /// recorded for the kind of credential the request carries, on Codex's
    /// model path, dialled at its admitted address: checked before any lease
    /// (`runtime/routed.rs`). An `accounts/check` reply served at
    /// `chatgpt.com` records the origin it names: swapped, for the account
    /// the broker itself sent; forwarded, for the one the environment named.
    pub(super) async fn execute_codex_swap(
        &self,
        request: ValidatedGuestRequest,
        session: &Arc<FrontDoorSession>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let presented = match Presented::of(&request.headers) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
            Presented::Foreign => None,
            Presented::Placeholder(placeholder) => Some(placeholder),
        };
        let carried = match presented {
            Some(_) => Carried::Swapped,
            None => Carried::Forwarded,
        };
        // Codex names its account in every request; a forwarded reply's
        // entry is found by it, a swapped one's by the credential's own.
        let named_account = request
            .headers
            .get("chatgpt-account-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let records = request.routed.is_none()
            && request.method == http::Method::GET
            && request.path == ACCOUNTS_CHECK_PATH;
        let routed = request.routed.clone();
        let path = request.path.clone();
        let provider_request = match &routed {
            None => self.oauth_adapter.validate_front_door(
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            ),
            Some(dial) => {
                let pinned = session
                    .recorded_origin_admits(carried, &dial.host, &path, dial.destination)
                    .ok()
                    .flatten()
                    .ok_or(BrokerRequestError::Denied)?;
                self.oauth_adapter.validate_routed(
                    &dial.host,
                    pinned,
                    &request.method,
                    &request.path,
                    request.query.as_deref(),
                    request.headers,
                    request.body,
                )
            }
        }
        .map_err(map_adapter_error)?;
        // A placeholder that proves not to be ours is forwarded at a routed
        // origin only as the forwarded record allows, never on the swapped
        // record's say.
        let forward_allowed = || {
            routed.as_ref().is_none_or(|dial| {
                session
                    .recorded_origin_admits(Carried::Forwarded, &dial.host, &path, dial.destination)
                    .is_ok_and(|admitted| admitted.is_some())
            })
        };
        let (response, served) = self
            .serve_codex_front_door(
                request.request_id,
                &request.slot,
                presented,
                provider_request,
                forward_allowed,
                (session, routed.is_some()),
            )
            .await?;
        if !records || !response.status().is_success() {
            return Ok(response);
        }
        let (carried, account) = match served {
            Served::Swapped { account } => (Carried::Swapped, account),
            Served::Forwarded => (Carried::Forwarded, named_account),
        };
        let (status, headers, body) = response.into_parts();
        Ok(BrokerHttpResponse::new(
            status,
            headers,
            routed::recording(body, Arc::clone(session), carried, account),
        ))
    }

    /// [`Self::execute_codex_swap`] once the request is admitted: forwarded
    /// untouched unless it presents this environment's placeholder, and
    /// then only while `forward_allowed`. `(session, routed)` is the
    /// session and whether the request is to a routed origin, admitted on
    /// the session's swapped record: a lease for another credential than
    /// that record was read for clears it, and refuses a routed request.
    async fn serve_codex_front_door(
        &self,
        request_id: uuid::Uuid,
        slot: &CapabilitySlot,
        presented: Option<CredentialPlaceholder>,
        provider_request: ValidatedOpenAiRequest,
        forward_allowed: impl Fn() -> bool,
        (session, routed): (&FrontDoorSession, bool),
    ) -> Result<(BrokerHttpResponse, Served), BrokerRequestError> {
        let forwarded = |response: BrokerHttpResponse| (response, Served::Forwarded);
        let Some(presented) = presented else {
            return self.forward_chatgpt(provider_request).await.map(forwarded);
        };
        if self.placeholders.known_foreign(slot, &presented) {
            if !forward_allowed() {
                return Err(BrokerRequestError::Denied);
            }
            return self.forward_chatgpt(provider_request).await.map(forwarded);
        }
        let operation = BrokerOperationId::parse(OPENAI_OPERATION)
            .map_err(|_| BrokerRequestError::InvalidRequest)?;
        let route =
            BrokerRouteId::parse(OPENAI_ROUTE).map_err(|_| BrokerRequestError::InvalidRequest)?;
        let lease = self
            .leases
            .lease_operation(request_id, slot.clone(), operation.clone(), route.clone())
            .await
            .map_err(map_lease_error)?;
        validate_http_lease_coordinates(&lease, slot, &operation, &route)?;
        if lease.placeholder_failed() {
            drop(lease);
            return Err(BrokerRequestError::AuthorityUnavailable);
        }
        self.placeholders.remember(slot, lease.placeholder());
        if !lease
            .placeholder()
            .is_some_and(|ours| ours.ct_eq(&presented))
        {
            drop(lease);
            if !forward_allowed() {
                return Err(BrokerRequestError::Denied);
            }
            return self.forward_chatgpt(provider_request).await.map(forwarded);
        }
        if lease.credential_metadata().authentication_kind != CredentialAuthKind::OAuth {
            return Err(BrokerRequestError::Denied);
        }
        if session.credential_changed(&lease.credential_metadata().id) && routed {
            return Err(BrokerRequestError::Denied);
        }
        let (response, account) = self
            .serve_openai_for_account(
                request_id,
                slot,
                operation,
                route,
                lease,
                provider_request,
                None,
            )
            .await?;
        Ok((response, Served::Swapped { account }))
    }

    /// A front-door Codex request that carries no placeholder of this
    /// environment's: sent to `chatgpt.com` as the environment sent it,
    /// framing aside, and its reply returned unredacted. No header is logged.
    async fn forward_chatgpt(
        &self,
        provider_request: ValidatedOpenAiRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let forwarded = provider_request
            .into_forwarded()
            .map_err(map_adapter_error)?;
        self.forward(
            forwarded.method,
            forwarded.target,
            &forwarded.headers,
            forwarded.body,
            forwarded.pinned,
            crate::openai::MAX_RESPONSE_BYTES,
        )
        .await
    }

    /// A front-door Gemini API request under the swap rule (#6555).
    ///
    /// Only `x-goog-api-key` carrying this environment's `cwp1_` placeholder
    /// triggers a swap. Any `cwp1_` tag in a raw or percent-decoded query
    /// parameter or in a disallowed credential header fails closed (`400`)
    /// before any lease or untouched-forward check; a swap beside a `key` or
    /// `access_token` query parameter or another credential header is refused
    /// as `400 credential_conflict`.
    pub(super) async fn execute_gemini_swap(
        &self,
        request: ValidatedGuestRequest,
        body_stream: Option<BrokerRequestBodyStream>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if body_stream.is_some() {
            check_llm_content_length(&request.headers)?;
        }
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::GeminiApiKey) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
            Presented::Foreign => None,
            Presented::Placeholder(placeholder) => Some(placeholder),
        };
        if presented.is_some() && query_has_google_credential_param(request.query.as_deref()) {
            return Ok(credential_conflict_response());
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
            return self.forward_gemini(validated, body_stream).await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return self.forward_gemini(validated, body_stream).await;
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
            return self.forward_gemini(validated, body_stream).await;
        }
        self.serve_gemini(lease, validated, body_stream).await
    }

    async fn serve_gemini(
        &self,
        lease: P::Lease,
        validated: ValidatedGeminiRequest,
        body_stream: Option<BrokerRequestBodyStream>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let prepared = self
            .gemini_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        let (method, target, headers, body, policy) = prepared.into_parts();
        let (body_stream, exceeded) = match body_stream {
            Some(stream) => {
                let (bounded, exceeded) = bound_llm_stream(stream);
                (Some(bounded), Some(exceeded))
            }
            None => (None, None),
        };
        let response = timing::timed(
            Phase::Provider,
            self.upstream.execute(BrokerUpstreamRequest {
                method,
                target,
                headers,
                body,
                body_stream,
                pinned: None,
            }),
        )
        .await
        .map_err(|error| {
            let mapped = map_upstream_error(error);
            exceeded.map_or(mapped, |flag| flag.map_error(mapped))
        })?;
        let (status, headers, body) = response.into_parts();
        if status.is_informational() {
            return Err(BrokerRequestError::UpstreamFailed);
        }
        let (headers, redactor) = policy.begin(&headers).map_err(map_adapter_error)?;
        Ok(BrokerHttpResponse::new(
            status,
            headers,
            Box::pin(BrokerRedactedBody {
                upstream: body,
                redactor: Some(ProviderStreamingResponse::Gemini(redactor)),
                finished: false,
            }),
        ))
    }

    async fn forward_gemini(
        &self,
        validated: ValidatedGeminiRequest,
        body_stream: Option<BrokerRequestBodyStream>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let (method, target, headers, body) =
            validated.into_forwarded().map_err(map_adapter_error)?;
        self.forward_streamed(
            method,
            target,
            &headers,
            body,
            body_stream,
            None,
            crate::gemini::MAX_RESPONSE_BYTES,
        )
        .await
    }

    /// A front-door AWS Bedrock request to
    /// `bedrock-runtime.<region>.amazonaws.com` under the swap rule:
    /// `x-codewire-bedrock-auth: <cwp1_...>` triggers a SigV4-signed call
    /// using the leased Bedrock IAM credentials; requests without a
    /// placeholder (such as a user's own AWS SigV4 credentials) are forwarded
    /// untouched according to network policy; a placeholder beside another
    /// credential header (`Authorization`, `x-amz-security-token`, etc.) is
    /// refused with `400 credential_conflict`.
    pub(super) async fn execute_bedrock_swap(
        &self,
        intercepted_host: &'static str,
        request: ValidatedGuestRequest,
        session: &FrontDoorSession,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Bedrock) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
            Presented::Foreign => None,
            Presented::Placeholder(placeholder) => Some(placeholder),
        };
        let validated = self
            .bedrock_adapter
            .validate_request(
                intercepted_host,
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        let Some(presented) = presented else {
            return self.forward_bedrock(validated).await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return self.forward_bedrock(validated).await;
        }
        let operation = BrokerOperationId::parse(crate::bedrock::OPERATION)
            .map_err(|_| BrokerRequestError::InvalidRequest)?;
        let lease = match self
            .leases
            .lease_operation(
                request.request_id,
                request.slot.clone(),
                operation.clone(),
                request.route.clone(),
            )
            .await
        {
            Ok(lease) => lease,
            Err(error) => {
                session.aws_sts.clear();
                return Err(map_lease_error(error));
            }
        };
        if let Err(error) =
            validate_http_lease_coordinates(&lease, &request.slot, &operation, &request.route)
        {
            session.aws_sts.clear();
            return Err(error);
        }
        if lease.placeholder_failed() {
            session.aws_sts.clear();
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
            return self.forward_bedrock(validated).await;
        }
        self.serve_bedrock(lease, validated, session).await
    }

    async fn serve_bedrock(
        &self,
        lease: P::Lease,
        validated: ValidatedBedrockRequest,
        session: &FrontDoorSession,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let prepared = if lease.credential_metadata().authentication_kind
            == CredentialAuthKind::AwsWebIdentity
        {
            let credential_id = lease.credential_metadata().id.clone();
            let region = match crate::bedrock::validate_lease(&lease) {
                Ok(region) => region,
                Err(error) => {
                    session.aws_sts.evict_credential(&credential_id);
                    return Err(map_adapter_error(error));
                }
            };
            if region != validated.region() {
                session.aws_sts.evict_credential(&credential_id);
                return Err(BrokerRequestError::Denied);
            }
            let revocation_generation = lease.credential_metadata().revocation_generation;
            let environment_id = lease.grant().environment_id.clone();
            // Consume and drop the lease before awaiting STS exchange.
            let config = lease
                .with_material(|raw| {
                    crate::bedrock_sts::BedrockWebIdentityMaterial::from_json_bytes(raw)
                })
                .map_err(|error| {
                    session.aws_sts.evict_credential(&credential_id);
                    map_adapter_error(error)
                })?;
            let role_session_name =
                codewire_access::bedrock_role_session_name(environment_id.as_str());
            let sts_material = session
                .aws_sts
                .get_or_refresh(
                    &credential_id,
                    revocation_generation,
                    region,
                    &config.role_arn,
                    Instant::now(),
                    || async {
                        let jwt = self
                            .leases
                            .mint_bedrock_web_identity_token(&credential_id, &environment_id)
                            .await
                            .map_err(map_lease_error)?;
                        crate::bedrock_sts::exchange_assume_role_with_web_identity(
                            self.upstream.as_ref(),
                            region,
                            &config.role_arn,
                            &role_session_name,
                            jwt.as_str(),
                            config.session_duration_seconds,
                            std::time::SystemTime::now(),
                            Instant::now(),
                        )
                        .await
                        .map_err(|error| match error {
                            crate::bedrock_sts::StsExchangeError::InvalidInput => {
                                BrokerRequestError::InvalidRequest
                            }
                            crate::bedrock_sts::StsExchangeError::Upstream(upstream) => {
                                map_upstream_error(upstream)
                            }
                            crate::bedrock_sts::StsExchangeError::Rejected => {
                                BrokerRequestError::Denied
                            }
                            crate::bedrock_sts::StsExchangeError::InvalidResponse => {
                                BrokerRequestError::UpstreamFailed
                            }
                        })
                    },
                )
                .await?;
            self.bedrock_adapter
                .prepare_validated_web_identity(region, validated, &sts_material)
                .map_err(map_adapter_error)?
        } else {
            self.bedrock_adapter
                .prepare_validated(lease, validated)
                .map_err(map_adapter_error)?
        };
        let (method, target, headers, body, policy) = prepared.into_parts();
        let response = timing::timed(
            Phase::Provider,
            self.upstream.execute(BrokerUpstreamRequest {
                method,
                target,
                headers,
                body,
                body_stream: None,
                pinned: None,
            }),
        )
        .await
        .map_err(map_upstream_error)?;
        let (status, headers, body) = response.into_parts();
        if status.is_informational() {
            return Err(BrokerRequestError::UpstreamFailed);
        }
        let (headers, redactor) = policy.begin(&headers).map_err(map_adapter_error)?;
        Ok(BrokerHttpResponse::new(
            status,
            headers,
            Box::pin(BrokerRedactedBody {
                upstream: body,
                redactor: Some(ProviderStreamingResponse::Bedrock(redactor)),
                finished: false,
            }),
        ))
    }

    async fn forward_bedrock(
        &self,
        validated: ValidatedBedrockRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let (method, target, headers, body) =
            validated.into_forwarded().map_err(map_adapter_error)?;
        self.forward(
            method,
            target,
            &headers,
            body,
            None,
            crate::bedrock::MAX_RESPONSE_BYTES,
        )
        .await
    }

    /// A front-door Amp API request under the swap rule.
    ///
    /// Only `Authorization: Bearer <cwp1_...>` (or standard swap carrier)
    /// matching this environment's `amp` slot placeholder triggers a swap.
    /// Any `cwp1_` tag in a query parameter or disallowed header fails closed
    /// (`400`) before any lease or untouched-forward check; conflicting
    /// credential headers are refused as `400 credential_conflict`.
    pub(super) async fn execute_amp_swap(
        &self,
        request: ValidatedGuestRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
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
            return self.forward_amp(validated).await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return self.forward_amp(validated).await;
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
            return self.forward_amp(validated).await;
        }
        self.serve_amp(lease, validated).await
    }

    async fn serve_amp(
        &self,
        lease: P::Lease,
        validated: ValidatedAmpRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let prepared = self
            .amp_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        let (method, target, headers, body, policy) = prepared.into_parts();
        let response = timing::timed(
            Phase::Provider,
            self.upstream.execute(BrokerUpstreamRequest {
                method,
                target,
                headers,
                body,
                body_stream: None,
                pinned: None,
            }),
        )
        .await
        .map_err(map_upstream_error)?;
        let (status, headers, body) = response.into_parts();
        if status.is_informational() {
            return Err(BrokerRequestError::UpstreamFailed);
        }
        let (headers, redactor) = policy.begin(&headers).map_err(map_adapter_error)?;
        Ok(BrokerHttpResponse::new(
            status,
            headers,
            Box::pin(BrokerRedactedBody {
                upstream: body,
                redactor: Some(ProviderStreamingResponse::Amp(redactor)),
                finished: false,
            }),
        ))
    }

    async fn forward_amp(
        &self,
        validated: ValidatedAmpRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let (method, target, headers, body) =
            validated.into_forwarded().map_err(map_adapter_error)?;
        self.forward(
            method,
            target,
            &headers,
            body,
            None,
            crate::amp::MAX_RESPONSE_BYTES,
        )
        .await
    }

    /// A front-door Kimi (Moonshot AI) request under the swap rule.
    ///
    /// Accepts `Authorization: Bearer <cwp1_...>` (OpenAI-compatible routes)
    /// and `x-api-key: <cwp1_...>` (Anthropic-compatible routes) matching this
    /// environment's `kimi` slot placeholder. Any `cwp1_` tag in a query
    /// parameter or disallowed header fails closed (`400`); conflicting
    /// credential headers are refused as `400 credential_conflict`.
    pub(super) async fn execute_kimi_swap(
        &self,
        host: RouteHost,
        request: ValidatedGuestRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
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
            return self.forward_kimi(validated).await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return self.forward_kimi(validated).await;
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
            return self.forward_kimi(validated).await;
        }
        self.serve_kimi(lease, validated).await
    }

    async fn serve_kimi(
        &self,
        lease: P::Lease,
        validated: ValidatedKimiRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let prepared = self
            .kimi_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        let (method, target, headers, body, policy) = prepared.into_parts();
        let response = timing::timed(
            Phase::Provider,
            self.upstream.execute(BrokerUpstreamRequest {
                method,
                target,
                headers,
                body,
                body_stream: None,
                pinned: None,
            }),
        )
        .await
        .map_err(map_upstream_error)?;
        let (status, headers, body) = response.into_parts();
        if status.is_informational() {
            return Err(BrokerRequestError::UpstreamFailed);
        }
        let (headers, redactor) = policy.begin(&headers).map_err(map_adapter_error)?;
        Ok(BrokerHttpResponse::new(
            status,
            headers,
            Box::pin(BrokerRedactedBody {
                upstream: body,
                redactor: Some(ProviderStreamingResponse::Kimi(redactor)),
                finished: false,
            }),
        ))
    }

    async fn forward_kimi(
        &self,
        validated: ValidatedKimiRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let (method, target, headers, body) =
            validated.into_forwarded().map_err(map_adapter_error)?;
        self.forward(
            method,
            target,
            &headers,
            body,
            None,
            crate::kimi::MAX_RESPONSE_BYTES,
        )
        .await
    }

    /// A front-door Z.ai / GLM request under the swap rule.
    ///
    /// Accepts `Authorization: Bearer <cwp1_...>` (standard and Coding Plan
    /// PaaS routes) and `x-api-key: <cwp1_...>` (Anthropic-compatible routes)
    /// matching this environment's `zai` slot placeholder. Any `cwp1_` tag in
    /// a query parameter or disallowed header fails closed (`400`);
    /// conflicting credential headers are refused as `400 credential_conflict`.
    pub(super) async fn execute_zai_swap(
        &self,
        host: RouteHost,
        request: ValidatedGuestRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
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
            return self.forward_zai(validated).await;
        };
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return self.forward_zai(validated).await;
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
            return self.forward_zai(validated).await;
        }
        self.serve_zai(lease, validated).await
    }

    async fn serve_zai(
        &self,
        lease: P::Lease,
        validated: ValidatedZaiRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let prepared = self
            .zai_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        let (method, target, headers, body, policy) = prepared.into_parts();
        let response = timing::timed(
            Phase::Provider,
            self.upstream.execute(BrokerUpstreamRequest {
                method,
                target,
                headers,
                body,
                body_stream: None,
                pinned: None,
            }),
        )
        .await
        .map_err(map_upstream_error)?;
        let (status, headers, body) = response.into_parts();
        if status.is_informational() {
            return Err(BrokerRequestError::UpstreamFailed);
        }
        let (headers, redactor) = policy.begin(&headers).map_err(map_adapter_error)?;
        Ok(BrokerHttpResponse::new(
            status,
            headers,
            Box::pin(BrokerRedactedBody {
                upstream: body,
                redactor: Some(ProviderStreamingResponse::Zai(redactor)),
                finished: false,
            }),
        ))
    }

    async fn forward_zai(
        &self,
        validated: ValidatedZaiRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let (method, target, headers, body) =
            validated.into_forwarded().map_err(map_adapter_error)?;
        self.forward(
            method,
            target,
            &headers,
            body,
            None,
            crate::zai::MAX_RESPONSE_BYTES,
        )
        .await
    }

    /// A front-door Gmail & Calendar request under the swap rule (#6875).
    /// Requires `Authorization: Bearer <cwp1_...>` matching this environment's
    /// `gmail` slot placeholder; enforces Read/Draft vs Read/Draft/Send and
    /// Calendar opt-in outside the VM before injecting the OAuth token.
    pub(super) async fn execute_gmail_swap(
        &self,
        host: RouteHost,
        request: ValidatedGuestRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
            Presented::Foreign => return Err(BrokerRequestError::SelectedCredentialOnly),
            Presented::Placeholder(placeholder) => placeholder,
        };
        if query_has_google_credential_param(request.query.as_deref()) {
            return Ok(credential_conflict_response());
        }
        let validated = self
            .gmail_adapter
            .validate_request(
                host.as_str(),
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return Err(BrokerRequestError::SelectedCredentialOnly);
        }
        let operation = BrokerOperationId::parse(crate::gmail::OPERATION)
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
            return Err(BrokerRequestError::SelectedCredentialOnly);
        }
        let prepared = self
            .gmail_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        self.send_redacted_channel_request(
            prepared.method,
            prepared.target,
            prepared.headers,
            prepared.body,
            prepared.response,
        )
        .await
    }

    /// A front-door Slack Web API request under the swap rule (#6875).
    pub(super) async fn execute_slack_swap(
        &self,
        request: ValidatedGuestRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
            Presented::Foreign => return Err(BrokerRequestError::SelectedCredentialOnly),
            Presented::Placeholder(placeholder) => placeholder,
        };
        let validated = self
            .slack_adapter
            .validate_request(
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return Err(BrokerRequestError::SelectedCredentialOnly);
        }
        let operation = BrokerOperationId::parse(crate::slack::OPERATION)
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
            return Err(BrokerRequestError::SelectedCredentialOnly);
        }
        let prepared = self
            .slack_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        self.send_redacted_channel_request(
            prepared.method,
            prepared.target,
            prepared.headers,
            prepared.body,
            prepared.response,
        )
        .await
    }

    /// A front-door Notion REST API request under the swap rule (#6875).
    pub(super) async fn execute_notion_swap(
        &self,
        request: ValidatedGuestRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
            Presented::Foreign => return Err(BrokerRequestError::SelectedCredentialOnly),
            Presented::Placeholder(placeholder) => placeholder,
        };
        let validated = self
            .notion_adapter
            .validate_request(
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return Err(BrokerRequestError::SelectedCredentialOnly);
        }
        let operation = BrokerOperationId::parse(crate::notion::OPERATION)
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
            return Err(BrokerRequestError::SelectedCredentialOnly);
        }
        let prepared = self
            .notion_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        self.send_redacted_channel_request(
            prepared.method,
            prepared.target,
            prepared.headers,
            prepared.body,
            prepared.response,
        )
        .await
    }

    /// A front-door BYO messaging (Linq / Blooio) request under the swap rule
    /// (#6875), enforcing the E.164 outbound recipient allowlist outside the VM.
    pub(super) async fn execute_messaging_swap(
        &self,
        host: RouteHost,
        request: ValidatedGuestRequest,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if query_carries_placeholder_tag(request.query.as_deref()) {
            return Err(BrokerRequestError::InvalidRequest);
        }
        let presented = match Presented::of_for(&request.headers, SwapCarrier::Standard) {
            Presented::DisallowedPlaceholder => return Err(BrokerRequestError::InvalidRequest),
            Presented::Conflict => return Ok(credential_conflict_response()),
            Presented::Foreign => return Err(BrokerRequestError::SelectedCredentialOnly),
            Presented::Placeholder(placeholder) => placeholder,
        };
        let validated = self
            .messaging_adapter
            .validate_request(
                host.as_str(),
                &request.method,
                &request.path,
                request.query.as_deref(),
                request.headers,
                request.body,
            )
            .map_err(map_adapter_error)?;
        if self.placeholders.known_foreign(&request.slot, &presented) {
            return Err(BrokerRequestError::SelectedCredentialOnly);
        }
        let operation = BrokerOperationId::parse(crate::messaging::OPERATION)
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
            return Err(BrokerRequestError::SelectedCredentialOnly);
        }
        let prepared = self
            .messaging_adapter
            .prepare_validated(lease, validated)
            .map_err(map_adapter_error)?;
        self.send_redacted_channel_request(
            prepared.method,
            prepared.target,
            prepared.headers,
            prepared.body,
            prepared.response,
        )
        .await
    }

    async fn send_redacted_channel_request(
        &self,
        method: Method,
        target: url::Url,
        headers: HeaderMap,
        body: Vec<u8>,
        policy: crate::gemini::PreparedGeminiResponse,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let response = timing::timed(
            Phase::Provider,
            self.upstream.execute(BrokerUpstreamRequest {
                method,
                target,
                headers,
                body,
                body_stream: None,
                pinned: None,
            }),
        )
        .await
        .map_err(map_upstream_error)?;
        let (status, headers, body) = response.into_parts();
        if status.is_informational() {
            return Err(BrokerRequestError::UpstreamFailed);
        }
        let (headers, redactor) = policy.begin(&headers).map_err(map_adapter_error)?;
        Ok(BrokerHttpResponse::new(
            status,
            headers,
            Box::pin(BrokerRedactedBody {
                upstream: body,
                redactor: Some(ProviderStreamingResponse::Gemini(redactor)),
                finished: false,
            }),
        ))
    }

    /// A front-door Anthropic request that carries no placeholder of this
    /// environment's: sent to the pinned origin as the environment sent it,
    /// framing aside, and its reply returned unredacted, since nothing of
    /// ours was injected. No header is logged.
    async fn forward_anthropic(
        &self,
        validated: ValidatedAnthropicRequest,
        body_stream: Option<BrokerRequestBodyStream>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let (method, target, headers, body) =
            validated.into_forwarded().map_err(map_adapter_error)?;
        self.forward_streamed(
            method,
            target,
            &headers,
            body,
            body_stream,
            None,
            crate::anthropic::MAX_RESPONSE_BYTES,
        )
        .await
    }

    /// One forwarded request, framing aside both ways, its reply bounded at
    /// `max_bytes` and not redacted.
    pub(super) async fn forward(
        &self,
        method: http::Method,
        target: url::Url,
        headers: &HeaderMap,
        body: Vec<u8>,
        pinned: Option<std::net::SocketAddr>,
        max_bytes: usize,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        self.forward_streamed(method, target, headers, body, None, pinned, max_bytes)
            .await
    }

    /// [`Self::forward`] with an optional bounded streamed request body.
    #[allow(clippy::too_many_arguments)]
    async fn forward_streamed(
        &self,
        method: http::Method,
        target: url::Url,
        headers: &HeaderMap,
        body: Vec<u8>,
        body_stream: Option<BrokerRequestBodyStream>,
        pinned: Option<std::net::SocketAddr>,
        max_bytes: usize,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        self.untouched_forward_allowed(&target, pinned.is_some())?;
        let (body_stream, exceeded) = match body_stream {
            Some(stream) => {
                let (bounded, exceeded) = bound_llm_stream(stream);
                (Some(bounded), Some(exceeded))
            }
            None => (None, None),
        };
        let response = timing::timed(
            Phase::Provider,
            self.upstream.execute(BrokerUpstreamRequest {
                method,
                target,
                headers: crate::transparent::untouched_request_headers(headers),
                body,
                body_stream,
                pinned,
            }),
        )
        .await
        .map_err(|error| {
            let mapped = map_upstream_error(error);
            exceeded.map_or(mapped, |flag| flag.map_error(mapped))
        })?;
        let (status, headers, body) = response.into_parts();
        if status.is_informational() {
            return Err(BrokerRequestError::UpstreamFailed);
        }
        Ok(BrokerHttpResponse::new(
            status,
            without_framing(&headers),
            forwarded_body(body, max_bytes),
        ))
    }
}

/// How a front-door Codex request was served.
enum Served {
    /// With the credential swapped in, which sent `account`.
    Swapped { account: Option<String> },
    /// As the environment sent it.
    Forwarded,
}

/// Each slot's placeholder as its last lease named it, so a value that is
/// not this environment's costs no lease while that is fresh.
#[derive(Default)]
pub(super) struct PlaceholderCache(
    Mutex<HashMap<CapabilitySlot, (Option<CredentialPlaceholder>, Instant)>>,
);

impl PlaceholderCache {
    pub(super) fn known_foreign(
        &self,
        slot: &CapabilitySlot,
        presented: &CredentialPlaceholder,
    ) -> bool {
        let remembered = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        remembered.get(slot).is_some_and(|(ours, at)| {
            at.elapsed() < PLACEHOLDER_FRESH_FOR
                && !ours.as_ref().is_some_and(|ours| ours.ct_eq(presented))
        })
    }

    pub(super) fn remember(&self, slot: &CapabilitySlot, ours: Option<&CredentialPlaceholder>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(slot.clone(), (ours.cloned(), Instant::now()));
    }
}

/// The answer to a placeholder sent beside another credential: the client
/// must send one or the other. 400 is final, so it is shown at once.
pub(super) fn credential_conflict_response() -> BrokerHttpResponse {
    let mut headers = HeaderMap::new();
    let refusal = Refusal::CredentialConflict;
    for (name, value) in refusal.headers() {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    let body = Bytes::from(refusal.body(None, None));
    BrokerHttpResponse::new(
        StatusCode::BAD_REQUEST,
        headers,
        Box::pin(stream::once(async move { Ok(body) })),
    )
}

/// Headers that carry a credential. Each route's [`SwapCarrier`] selects which
/// headers may trigger a swap; every other header in this list counts toward
/// conflicts and fails closed when carrying a placeholder on a disallowed route.
pub(super) const CREDENTIAL_HEADERS: [HeaderName; 7] = [
    header::AUTHORIZATION,
    HeaderName::from_static("x-api-key"),
    HeaderName::from_static("x-goog-api-key"),
    HeaderName::from_static(codewire_access::BEDROCK_AUTH_HEADER),
    HeaderName::from_static("x-amz-security-token"),
    header::PROXY_AUTHORIZATION,
    header::COOKIE,
];

/// Which credential headers a route accepts as a swap carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SwapCarrier {
    /// `authorization` and `x-api-key` for Anthropic (`api.anthropic.com`),
    /// accepting `sk-ant-oat01-cwp1_…`, `sk-ant-api03-cwp1_…`, and the bare
    /// `cwp1_…` form during the one-release changeover (#5159).
    Anthropic,
    /// `x-codewire-bedrock-auth` only (`bedrock-runtime.<region>.amazonaws.com`).
    Bedrock,
    /// `authorization` and `x-api-key` (Codex, GitHub, assistant channels).
    Standard,
    /// `x-goog-api-key` only (`generativelanguage.googleapis.com`).
    GeminiApiKey,
    /// `authorization: Bearer <cwp1_...>` only (`daily-cloudcode-pa.googleapis.com`,
    /// `cloudcode-pa.googleapis.com`).
    AntigravityBearer,
}

/// What credential a front-door request presents.
#[derive(Debug)]
pub(super) enum Presented {
    /// One placeholder-shaped value, in a swap shape admitted for this route,
    /// and no other credential header. Whether it is this environment's is
    /// decided after the lease.
    Placeholder(CredentialPlaceholder),
    /// No placeholder in a swap shape: forwarded untouched, without a lease.
    Foreign,
    /// A placeholder beside another credential header, or more than one.
    Conflict,
    /// A `cwp1_` placeholder in a credential header disallowed on this route:
    /// refused (`400`), never swapped and never forwarded.
    DisallowedPlaceholder,
}

impl Presented {
    pub(super) fn of(headers: &HeaderMap) -> Self {
        Self::of_for(headers, SwapCarrier::Standard)
    }

    pub(super) fn of_for(headers: &HeaderMap, carrier: SwapCarrier) -> Self {
        let mut credential_values = 0_usize;
        let mut placeholders = Vec::new();
        let mut disallowed = false;
        for name in &CREDENTIAL_HEADERS {
            for value in headers.get_all(name) {
                credential_values += 1;
                if let Some(placeholder) = swap_shape_for(carrier, name, value.as_bytes()) {
                    placeholders.push(placeholder);
                } else if disallowed_placeholder_for(carrier, name, value.as_bytes()) {
                    disallowed = true;
                }
            }
        }
        if disallowed {
            return Self::DisallowedPlaceholder;
        }
        match (placeholders.len(), credential_values) {
            (0, _) => Self::Foreign,
            (1, 1) => Self::Placeholder(placeholders.remove(0)),
            _ => Self::Conflict,
        }
    }
}

fn contains_placeholder_tag(bytes: &[u8]) -> bool {
    let needle = CREDENTIAL_PLACEHOLDER_TAG.as_bytes();
    bytes.windows(needle.len()).any(|window| window == needle)
}

fn disallowed_placeholder_for(carrier: SwapCarrier, name: &HeaderName, value: &[u8]) -> bool {
    match carrier {
        // Non-Gemini routes never accept `x-goog-api-key` as a swap trigger and
        // refuse a `cwp1_` placeholder placed there.
        SwapCarrier::Anthropic => {
            (name.as_str() == "x-goog-api-key"
                || name.as_str() == codewire_access::BEDROCK_AUTH_HEADER)
                && contains_placeholder_tag(value)
        }
        SwapCarrier::Standard => {
            ((name.as_str() == "x-goog-api-key"
                || name.as_str() == codewire_access::BEDROCK_AUTH_HEADER)
                && contains_placeholder_tag(value))
                || std::str::from_utf8(value)
                    .ok()
                    .and_then(|text| standard_swap_candidate(name, text))
                    .is_some_and(|candidate| {
                        CredentialPlaceholder::looks_like_anthropic_prefixed(&candidate)
                    })
        }
        // On Bedrock, Gemini, and Antigravity, any `cwp1_` placeholder in any
        // disallowed credential header fails closed (`400`).
        SwapCarrier::Bedrock | SwapCarrier::GeminiApiKey | SwapCarrier::AntigravityBearer => {
            if contains_placeholder_tag(value) {
                return true;
            }
            if *name == header::AUTHORIZATION
                && let Ok(text) = std::str::from_utf8(value)
                && let Some((scheme, rest)) = text.split_once(' ')
                && scheme.eq_ignore_ascii_case("basic")
                && let Ok(decoded) = STANDARD.decode(rest)
            {
                return contains_placeholder_tag(&decoded);
            }
            false
        }
    }
}

/// Whether raw or percent-decoded query parameter names or values carry the
/// `cwp1_` placeholder tag (matching `marked_encoded` in `token_host.rs`).
pub(super) fn query_carries_placeholder_tag(query: Option<&str>) -> bool {
    let Some(query) = query else {
        return false;
    };
    contains_placeholder_tag(query.as_bytes())
        || url::form_urlencoded::parse(query.as_bytes()).any(|(name, value)| {
            contains_placeholder_tag(name.as_bytes()) || contains_placeholder_tag(value.as_bytes())
        })
}

/// Whether any decoded query parameter carries a Google API credential
/// parameter (`key` or `access_token`), which conflicts with a swapped header.
pub(super) fn query_has_google_credential_param(query: Option<&str>) -> bool {
    query.is_some_and(|query| {
        url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| {
            name.eq_ignore_ascii_case("key") || name.eq_ignore_ascii_case("access_token")
        })
    })
}

/// Extract the candidate token from an `authorization` or `x-api-key` header.
fn standard_swap_candidate(name: &HeaderName, value: &str) -> Option<String> {
    if *name == header::AUTHORIZATION {
        match value.split_once(' ') {
            None => Some(value.to_owned()),
            // Exactly one space after the scheme, as RFC 9110 writes it; a
            // value with more is not a swap shape and is forwarded untouched.
            Some((scheme, rest)) => {
                if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("token") {
                    Some(rest.to_owned())
                } else if scheme.eq_ignore_ascii_case("basic") {
                    let decoded = String::from_utf8(STANDARD.decode(rest).ok()?).ok()?;
                    Some(decoded.split_once(':')?.1.to_owned())
                } else {
                    None
                }
            }
        }
    } else if name.as_str() == "x-api-key" {
        Some(value.to_owned())
    } else {
        None
    }
}

/// The placeholder `value` carries in one of the swap shapes admitted for
/// `(carrier, name)`.
fn swap_shape_for(
    carrier: SwapCarrier,
    name: &HeaderName,
    value: &[u8],
) -> Option<CredentialPlaceholder> {
    let value = std::str::from_utf8(value).ok()?;
    match carrier {
        SwapCarrier::Anthropic => {
            let candidate = standard_swap_candidate(name, value)?;
            CredentialPlaceholder::looks_like_anthropic(&candidate)
                .then(|| CredentialPlaceholder::parse_anthropic(&candidate).ok())
                .flatten()
        }
        SwapCarrier::Bedrock => {
            if name.as_str() != codewire_access::BEDROCK_AUTH_HEADER {
                return None;
            }
            CredentialPlaceholder::looks_like(value)
                .then(|| CredentialPlaceholder::parse(value).ok())
                .flatten()
        }
        SwapCarrier::GeminiApiKey => {
            if name.as_str() != "x-goog-api-key" {
                return None;
            }
            CredentialPlaceholder::looks_like(value)
                .then(|| CredentialPlaceholder::parse(value).ok())
                .flatten()
        }
        SwapCarrier::AntigravityBearer => {
            if *name == header::AUTHORIZATION
                && let Some((scheme, rest)) = value.split_once(' ')
                && scheme.eq_ignore_ascii_case("bearer")
            {
                CredentialPlaceholder::looks_like(rest)
                    .then(|| CredentialPlaceholder::parse(rest).ok())
                    .flatten()
            } else {
                None
            }
        }
        SwapCarrier::Standard => {
            let candidate = standard_swap_candidate(name, value)?;
            CredentialPlaceholder::looks_like(&candidate)
                .then(|| CredentialPlaceholder::parse(&candidate).ok())
                .flatten()
        }
    }
}

/// A forwarded reply's body as it came, bounded at `max_bytes`. Nothing of
/// ours was injected, so there is nothing to redact.
pub(super) fn forwarded_body(upstream: BrokerUpstreamBody, max_bytes: usize) -> BrokerResponseBody {
    Box::pin(Bounded {
        upstream,
        remaining: max_bytes,
        finished: false,
    })
}

struct Bounded {
    upstream: BrokerUpstreamBody,
    remaining: usize,
    finished: bool,
}

impl Stream for Bounded {
    type Item = Result<Bytes, BrokerRequestError>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::task::Poll;
        if self.finished {
            return Poll::Ready(None);
        }
        match self.upstream.poll_next_unpin(cx) {
            Poll::Ready(Some(Ok(chunk))) => match self.remaining.checked_sub(chunk.len()) {
                Some(remaining) => {
                    self.remaining = remaining;
                    Poll::Ready(Some(Ok(chunk)))
                }
                None => {
                    self.finished = true;
                    Poll::Ready(Some(Err(BrokerRequestError::ResponseTooLarge)))
                }
            },
            Poll::Ready(Some(Err(error))) => {
                self.finished = true;
                Poll::Ready(Some(Err(map_upstream_error(error))))
            }
            Poll::Ready(None) => {
                self.finished = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests;
