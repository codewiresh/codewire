//! Front-door swap and OCI Distribution v2 token exchange for host-bound
//! registry credentials (#5967; docs/dev/SECRETS-AND-CREDENTIALS.md, "Registry
//! (Docker/OCI) credentials (#5967)").
//!
//! Security boundaries enforced here:
//! - Static Basic placeholders are swapped ONLY at the binding's exact
//!   `token_endpoint` (or on `registry_hosts` when `token_endpoint` is absent).
//!   The proxy never follows a `realm` from a `WWW-Authenticate` challenge.
//! - Issued bearer tokens from `token_endpoint` are held ONLY in the owning
//!   [`FrontDoorSession`]'s [`EpochRegistryTokenStore`] for at most
//!   `min(expires_in, 300s)` and never reach the guest; the guest receives a
//!   per-epoch `cwp1_` token placeholder.
//! - Every Bearer swap verifies host scope, expiry, and current credential
//!   liveness; revocation/deletion immediately purges all held tokens for that
//!   credential.
//! - All upstream responses are forced to `accept-encoding: identity` and
//!   redacted of both the static credential and the issued token (raw,
//!   JSON-escaped, percent-encoded, and base64 forms).

pub(crate) mod protocol;
#[cfg(test)]
mod tests;
pub(crate) mod token_store;

use std::collections::BTreeSet;
use std::time::Duration;

use av_credential_proxy::RedactionSet;
use bytes::Bytes;
use codewire_access::{
    CREDENTIAL_PLACEHOLDER_TAG, CredentialId, CredentialPlaceholder, REFUSAL_HEADER, RefusalCode,
    extract_audit_repository,
};
use futures::{StreamExt as _, stream};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::bound_secret::{self, BoundDial};
use super::routed::FrontDoorSession;
use super::swap::{CREDENTIAL_HEADERS, credential_conflict_response};
use super::{
    BrokerHttpResponse, BrokerLeaseProvider, BrokerRequestError, BrokerUpstreamBody,
    BrokerUpstreamTransport, OpenAiBroker, ValidatedGuestRequest, map_adapter_error,
};
use crate::PreparedOpenAiResponse;
use crate::registry::{
    EpochRegistryCredential, RegistryCredentialLeaseError, RegistryCredentialSwap,
};
use crate::transparent::without_framing;
use protocol::{
    ExtractedRegistryToken, MAX_REGISTRY_TOKEN_RESPONSE_BYTES, extract_basic_password,
    extract_bearer_token, has_any_credential_header, is_unauthenticated_oci_probe,
    is_valid_token_endpoint_request,
};
use token_store::{EpochRegistryTokenStore, TokenLookup};

/// How much of a request body is scanned for leaked placeholders.
const SCANNED_BODY_BYTES: usize = 64 * 1024;
const REGISTRY_PRESENTATION: &str = "registry";

impl<P, U> OpenAiBroker<P, U>
where
    P: BrokerLeaseProvider + 'static,
    U: BrokerUpstreamTransport + 'static,
{
    /// Dispatch a front-door request on the shared bound-host route to the
    /// host-bound registry credential swap (#5967), the generic host-bound
    /// credential swap (#5043), or the host-bound application secret swap
    /// (#4003), enforcing zero host or placeholder overlap across the three
    /// families.
    pub(super) async fn execute_bound_or_registry(
        &self,
        dial: BoundDial,
        request: ValidatedGuestRequest,
        session: &FrontDoorSession,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let registry_grants = self
            .leases
            .registry_credentials()
            .map_err(|_| BrokerRequestError::AuthorityUnavailable)?;
        let bound_grants = self
            .leases
            .bound_credentials()
            .map_err(|_| BrokerRequestError::AuthorityUnavailable)?;
        if registry_grants.is_empty() && bound_grants.is_empty() {
            return self.execute_bound_secret(dial, request).await;
        }
        let secret_grants = self
            .leases
            .bound_secrets()
            .map_err(|_| BrokerRequestError::AuthorityUnavailable)?;

        let registry_names_host = registry_grants
            .iter()
            .any(|grant| grant.binding.names_any_host(&dial.host));
        let bound_names_host = bound_grants
            .iter()
            .any(|grant| grant.binding.names(&dial.host));
        let secret_names_host = secret_grants
            .iter()
            .any(|grant| grant.record.names(&dial.host));
        let host_families = usize::from(registry_names_host)
            + usize::from(bound_names_host)
            + usize::from(secret_names_host);
        if host_families > 1 {
            return Ok(credential_conflict_response());
        }

        let carries_registry = request_carries_registry_placeholder(
            &request,
            registry_grants,
            &session.registry_tokens,
        );
        let carries_bound = super::bound_credential::request_carries_bound_credential_placeholder(
            &request,
            bound_grants,
        );
        let carries_secret = request_carries_any_secret_placeholder(&request, secret_grants);
        let carried_families = usize::from(carries_registry)
            + usize::from(carries_bound)
            + usize::from(carries_secret);
        if carried_families > 1 {
            return Ok(credential_conflict_response());
        }

        // Dispatch by carried placeholder family first so a cross-family
        // placeholder replayed on another family's host reaches its own
        // handler and fails closed (`credential_not_bound_to_host` /
        // `secret_not_bound_to_host`) rather than looking uncarried. Fall back
        // to host ownership only when no family's placeholder is carried.
        if carries_registry {
            self.execute_registry_credential(dial, request, session, registry_grants)
                .await
        } else if carries_bound {
            self.execute_bound_credential(dial, request, bound_grants)
                .await
        } else if carries_secret {
            self.execute_bound_secret(dial, request).await
        } else if registry_names_host {
            self.execute_registry_credential(dial, request, session, registry_grants)
                .await
        } else if bound_names_host {
            self.execute_bound_credential(dial, request, bound_grants)
                .await
        } else {
            self.execute_bound_secret(dial, request).await
        }
    }

    async fn execute_registry_credential(
        &self,
        dial: BoundDial,
        request: ValidatedGuestRequest,
        session: &FrontDoorSession,
        grants: &[EpochRegistryCredential],
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let query_str = request.query.as_deref();
        let repository = extract_audit_repository(query_str);
        // 1. Scan for static placeholders and epoch token placeholders across
        //    headers, query, and body to fail closed on any leak or conflict.
        let static_hits = find_static_placeholders(&request, grants);
        let leaked_token = find_token_placeholder_outside_auth(&request, &session.registry_tokens);
        if let Some(credential_id) = leaked_token {
            self.audit_registry(
                credential_id.as_str(),
                &dial.host,
                repository.as_deref(),
                RefusalCode::PlaceholderOutsideBinding.as_str(),
            );
            return Ok(registry_refusal(
                StatusCode::FORBIDDEN,
                RefusalCode::PlaceholderOutsideBinding,
                "This registry token placeholder may only be sent in Authorization: Bearer to its bound registry host.",
            ));
        }

        if let Some(decision) = check_static_hits(&static_hits, &request.headers) {
            return match decision {
                StaticScan::Conflict => Ok(credential_conflict_response()),
                StaticScan::Outside(index) => {
                    self.audit_registry(
                        grants[index].credential_id.as_str(),
                        &dial.host,
                        repository.as_deref(),
                        RefusalCode::PlaceholderOutsideBinding.as_str(),
                    );
                    Ok(registry_refusal(
                        StatusCode::FORBIDDEN,
                        RefusalCode::PlaceholderOutsideBinding,
                        "This registry credential placeholder was sent outside its binding, so it was not sent.",
                    ))
                }
                StaticScan::AuthHeader(index) => {
                    self.handle_static_placeholder(
                        &dial,
                        request,
                        session,
                        &grants[index],
                        repository.as_deref(),
                    )
                    .await
                }
            };
        }

        // 2. No static placeholder: check if any `cwp1_` marker leaked into
        //    query, body, or a non-Authorization header.
        if has_raw_marker_outside_auth(&request) {
            return Ok(registry_refusal(
                StatusCode::FORBIDDEN,
                RefusalCode::PlaceholderOutsideBinding,
                "A Codewire placeholder was sent outside Authorization on a bound registry host, so it was not sent.",
            ));
        }

        // 3. Check Authorization: Bearer <cwp1_...> token placeholder.
        if let Some(bearer) = inspect_bearer_placeholder(&request.headers) {
            return match bearer {
                BearerScan::Conflict => Ok(credential_conflict_response()),
                BearerScan::Token(presented) => {
                    self.handle_bearer_token(
                        &dial,
                        request,
                        session,
                        grants,
                        &presented,
                        repository.as_deref(),
                    )
                    .await
                }
            };
        }

        // 4. No Codewire placeholder carried: handle untouched forward or
        //    hosted refusal.
        self.handle_unauthenticated_or_foreign(&dial, request, grants)
            .await
    }

    async fn handle_static_placeholder(
        &self,
        dial: &BoundDial,
        request: ValidatedGuestRequest,
        session: &FrontDoorSession,
        grant: &EpochRegistryCredential,
        repository: Option<&str>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let Some(auth_value) = single_auth_without_conflict(&request.headers) else {
            return Ok(credential_conflict_response());
        };
        let is_exact_basic = extract_basic_password(auth_value)
            .is_some_and(|password| grant.placeholder.ct_eq(&password));
        if !is_exact_basic {
            self.audit_registry(
                grant.credential_id.as_str(),
                &dial.host,
                repository,
                RefusalCode::PlaceholderOutsideBinding.as_str(),
            );
            return Ok(registry_refusal(
                StatusCode::FORBIDDEN,
                RefusalCode::PlaceholderOutsideBinding,
                "This registry credential placeholder must be sent as the HTTP Basic password.",
            ));
        }

        if grant.binding.token_endpoint().is_some() {
            if !grant.binding.is_token_endpoint(&dial.host, &request.path) {
                self.audit_registry(
                    grant.credential_id.as_str(),
                    &dial.host,
                    repository,
                    RefusalCode::PlaceholderOutsideBinding.as_str(),
                );
                return Ok(registry_refusal(
                    StatusCode::FORBIDDEN,
                    RefusalCode::PlaceholderOutsideBinding,
                    "This registry credential may only exchange HTTP Basic auth at its bound token endpoint.",
                ));
            }
            self.exchange_token_endpoint(dial, request, session, grant, repository)
                .await
        } else {
            if !grant.binding.allows_registry_host(&dial.host) {
                self.audit_registry(
                    grant.credential_id.as_str(),
                    &dial.host,
                    repository,
                    RefusalCode::SecretNotBoundToHost.as_str(),
                );
                return Ok(registry_refusal(
                    StatusCode::FORBIDDEN,
                    RefusalCode::SecretNotBoundToHost,
                    "This registry credential is not bound to this host.",
                ));
            }
            self.swap_basic_registry(dial, request, session, grant, repository)
                .await
        }
    }

    async fn exchange_token_endpoint(
        &self,
        dial: &BoundDial,
        request: ValidatedGuestRequest,
        session: &FrontDoorSession,
        grant: &EpochRegistryCredential,
        repository: Option<&str>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        if !is_valid_token_endpoint_request(
            &request.method,
            request.query.as_deref(),
            &request.body,
        ) {
            self.audit_registry(
                grant.credential_id.as_str(),
                &dial.host,
                repository,
                RefusalCode::PlaceholderOutsideBinding.as_str(),
            );
            return Ok(registry_refusal(
                StatusCode::FORBIDDEN,
                RefusalCode::PlaceholderOutsideBinding,
                "This registry token endpoint only accepts GET requests with standard OCI token query parameters.",
            ));
        }
        let secret = match self
            .leases
            .lease_registry_credential_value(&grant.credential_id, &dial.host)
            .await
        {
            Ok(value) => value,
            Err(error) => {
                session
                    .registry_tokens
                    .evict_credential(&grant.credential_id);
                return self.registry_lease_failed(
                    grant.credential_id.as_str(),
                    &dial.host,
                    repository,
                    error,
                );
            }
        };
        let basic_header = basic_auth_header(grant.binding.username(), &secret)?;
        let target =
            bound_secret::bound_target(&dial.host, &request.path, request.query.as_deref())?;
        let (status, headers, body) = self
            .send(dial, target, request, |guest| {
                let mut outbound = without_framing(guest);
                outbound.insert(header::AUTHORIZATION, basic_header.clone());
                outbound
            })
            .await?;
        if !status.is_success() {
            let redaction = RedactionSet::new([secret.as_slice(), basic_header.as_bytes()]);
            self.audit_registry(
                grant.credential_id.as_str(),
                &dial.host,
                repository,
                "token_endpoint_rejected",
            );
            return bound_secret::redacted(status, &headers, body, redaction);
        }

        // Reject any compressed token response before parsing so redaction is
        // never bypassed.
        let initial_redaction = RedactionSet::new([secret.as_slice(), basic_header.as_bytes()]);
        let policy = PreparedOpenAiResponse::transparent(
            initial_redaction,
            MAX_REGISTRY_TOKEN_RESPONSE_BYTES,
        );
        let (_, _) = policy.begin(&headers).map_err(map_adapter_error)?;

        let raw_body = collect_bounded_body(body, MAX_REGISTRY_TOKEN_RESPONSE_BYTES).await?;
        let extracted = ExtractedRegistryToken::parse(&raw_body)
            .map_err(|_| BrokerRequestError::UpstreamFailed)?;
        let real_token = extracted.real_token.clone();
        let extra_secrets = extracted.extra_secrets.clone();
        let ttl = Duration::from_secs(extracted.ttl_seconds);
        let allowed_hosts: BTreeSet<String> = grant
            .binding
            .registry_hosts()
            .map(|h| h.as_str().to_owned())
            .collect();
        let token_placeholder = session.registry_tokens.issue(
            &grant.environment_id,
            &grant.credential_id,
            allowed_hosts,
            repository.map(str::to_owned),
            real_token.clone(),
            ttl,
            Instant::now(),
        );
        let rewritten = extracted.rewrite_body(&token_placeholder);

        // Defense in depth: redact the static password, the real issued token,
        // and any discarded upstream secret fields (`refresh_token`, `id_token`)
        // from every response header and from the allowlisted response body.
        let mut redaction_items: Vec<&[u8]> = vec![
            secret.as_slice(),
            basic_header.as_bytes(),
            real_token.as_slice(),
        ];
        for extra in &extra_secrets {
            redaction_items.push(extra.as_slice());
        }
        let full_redaction = RedactionSet::new(redaction_items);
        let full_policy =
            PreparedOpenAiResponse::transparent(full_redaction, MAX_REGISTRY_TOKEN_RESPONSE_BYTES);
        let (mut clean_headers, mut redactor) =
            full_policy.begin(&headers).map_err(map_adapter_error)?;
        let mut final_body = Vec::with_capacity(rewritten.len());
        final_body.extend_from_slice(&redactor.push(&rewritten).map_err(map_adapter_error)?);
        final_body.extend_from_slice(&redactor.finish().map_err(map_adapter_error)?);
        clean_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(final_body.len()));
        clean_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        self.audit_registry(
            grant.credential_id.as_str(),
            &dial.host,
            repository,
            "token_issued",
        );
        Ok(BrokerHttpResponse::new(
            status,
            clean_headers,
            Box::pin(stream::once(async move { Ok(Bytes::from(final_body)) })),
        ))
    }

    async fn swap_basic_registry(
        &self,
        dial: &BoundDial,
        request: ValidatedGuestRequest,
        session: &FrontDoorSession,
        grant: &EpochRegistryCredential,
        repository: Option<&str>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let secret = match self
            .leases
            .lease_registry_credential_value(&grant.credential_id, &dial.host)
            .await
        {
            Ok(value) => value,
            Err(error) => {
                session
                    .registry_tokens
                    .evict_credential(&grant.credential_id);
                return self.registry_lease_failed(
                    grant.credential_id.as_str(),
                    &dial.host,
                    repository,
                    error,
                );
            }
        };
        let basic_header = basic_auth_header(grant.binding.username(), &secret)?;
        let target =
            bound_secret::bound_target(&dial.host, &request.path, request.query.as_deref())?;
        let redaction = RedactionSet::new([secret.as_slice(), basic_header.as_bytes()]);
        let (status, headers, body) = self
            .send(dial, target, request, |guest| {
                let mut outbound = without_framing(guest);
                outbound.insert(header::AUTHORIZATION, basic_header.clone());
                outbound
            })
            .await?;
        self.audit_registry(
            grant.credential_id.as_str(),
            &dial.host,
            repository,
            "basic_swapped",
        );
        bound_secret::redacted(status, &headers, body, redaction)
    }

    async fn handle_bearer_token(
        &self,
        dial: &BoundDial,
        request: ValidatedGuestRequest,
        session: &FrontDoorSession,
        grants: &[EpochRegistryCredential],
        presented: &[u8],
        repository: Option<&str>,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        match session
            .registry_tokens
            .lookup(presented, &dial.host, Instant::now())
        {
            TokenLookup::WrongHost {
                credential_id,
                repository_scope,
            } => {
                self.audit_registry(
                    credential_id.as_str(),
                    &dial.host,
                    repository_scope.as_deref().or(repository),
                    "token_wrong_host",
                );
                Ok(registry_refusal(
                    StatusCode::FORBIDDEN,
                    RefusalCode::SecretNotBoundToHost,
                    "This registry token placeholder is not valid for this host.",
                ))
            }
            TokenLookup::Expired {
                credential_id,
                repository_scope,
            } => {
                self.audit_registry(
                    credential_id.as_str(),
                    &dial.host,
                    repository_scope.as_deref().or(repository),
                    "token_expired",
                );
                Ok(registry_reauth_response())
            }
            TokenLookup::Unknown => {
                let host_grant_id = grants
                    .iter()
                    .find(|grant| grant.binding.names_any_host(&dial.host))
                    .map_or("unknown", |grant| grant.credential_id.as_str());
                self.audit_registry(host_grant_id, &dial.host, repository, "token_unknown");
                Ok(registry_reauth_response())
            }
            TokenLookup::Valid(held) => {
                // Verify the held token's credential and environment still
                // match one of this epoch's grants before reusing it.
                let matching_grant = grants.iter().any(|grant| {
                    grant.credential_id == held.credential_id
                        && grant.environment_id == held.environment_id
                });
                if !matching_grant {
                    session
                        .registry_tokens
                        .evict_credential(&held.credential_id);
                    self.audit_registry(
                        held.credential_id.as_str(),
                        &dial.host,
                        held.repository_scope.as_deref().or(repository),
                        "denied",
                    );
                    return Err(BrokerRequestError::Denied);
                }
                // Recheck that the underlying credential is still active and
                // still binds this host; revocation purges all held tokens.
                if let Err(error) = self
                    .leases
                    .lease_registry_credential_active(&held.credential_id, &dial.host)
                    .await
                {
                    session
                        .registry_tokens
                        .evict_credential(&held.credential_id);
                    return self.registry_lease_failed(
                        held.credential_id.as_str(),
                        &dial.host,
                        held.repository_scope.as_deref().or(repository),
                        error,
                    );
                }
                let bearer_header = bearer_auth_header(&held.token)?;
                let target = bound_secret::bound_target(
                    &dial.host,
                    &request.path,
                    request.query.as_deref(),
                )?;
                let redaction =
                    RedactionSet::new([held.token.as_slice(), bearer_header.as_bytes()]);
                let (status, headers, body) = self
                    .send(dial, target, request, |guest| {
                        let mut outbound = without_framing(guest);
                        outbound.insert(header::AUTHORIZATION, bearer_header.clone());
                        outbound
                    })
                    .await?;
                self.audit_registry(
                    held.credential_id.as_str(),
                    &dial.host,
                    held.repository_scope.as_deref().or(repository),
                    "token_swapped",
                );
                bound_secret::redacted(status, &headers, body, redaction)
            }
        }
    }

    async fn handle_unauthenticated_or_foreign(
        &self,
        dial: &BoundDial,
        request: ValidatedGuestRequest,
        grants: &[EpochRegistryCredential],
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let target =
            bound_secret::bound_target(&dial.host, &request.path, request.query.as_deref())?;
        let grant = grants
            .iter()
            .find(|grant| grant.binding.names_any_host(&dial.host));
        let oci_probe = !has_any_credential_header(&request.headers)
            && grant.is_some_and(|grant| {
                is_unauthenticated_oci_probe(
                    &grant.binding,
                    &dial.host,
                    &request.method,
                    &request.path,
                )
            });
        // Non-Codewire credential headers (such as a guest's own `docker login`)
        // and non-OCI paths always follow the untouched-forward rule (hosted:
        // refused `403 selected_credential_only`). Unauthenticated OCI `/v2`
        // probes and `GET <token_endpoint>` carry zero credentials; locally
        // they still check the network policy, and hosted `cw-egress` already
        // admitted the dial under the Sandbox's network policy.
        if !oci_probe || !self.untouched_forwards.is_hosted_refused() {
            self.untouched_forward_allowed(&target, false)?;
        }
        let (status, headers, body) = self.send(dial, target, request, without_framing).await?;
        Ok(BrokerHttpResponse::new(
            status,
            without_framing(&headers),
            super::swap::forwarded_body(body, crate::openai::MAX_RESPONSE_BYTES),
        ))
    }

    fn audit_registry(
        &self,
        credential_id: &str,
        host: &str,
        repository: Option<&str>,
        outcome: &'static str,
    ) {
        self.leases.audit_registry_swap(RegistryCredentialSwap {
            credential_id,
            host,
            presentation: REGISTRY_PRESENTATION,
            repository,
            outcome,
        });
    }

    fn registry_lease_failed(
        &self,
        credential_id: &str,
        host: &str,
        repository: Option<&str>,
        error: RegistryCredentialLeaseError,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        match error {
            RegistryCredentialLeaseError::NotBoundToHost => {
                self.audit_registry(
                    credential_id,
                    host,
                    repository,
                    RefusalCode::SecretNotBoundToHost.as_str(),
                );
                Ok(registry_refusal(
                    StatusCode::FORBIDDEN,
                    RefusalCode::SecretNotBoundToHost,
                    "This registry credential is not bound to this host.",
                ))
            }
            RegistryCredentialLeaseError::Revoked => {
                self.audit_registry(
                    credential_id,
                    host,
                    repository,
                    RefusalCode::CredentialRevoked.as_str(),
                );
                Ok(registry_refusal(
                    StatusCode::FORBIDDEN,
                    RefusalCode::CredentialRevoked,
                    "This registry credential was revoked.",
                ))
            }
            RegistryCredentialLeaseError::Expired => {
                self.audit_registry(
                    credential_id,
                    host,
                    repository,
                    RefusalCode::CredentialExpired.as_str(),
                );
                Ok(registry_refusal(
                    StatusCode::FORBIDDEN,
                    RefusalCode::CredentialExpired,
                    "This registry credential expired.",
                ))
            }
            RegistryCredentialLeaseError::Deleted => {
                self.audit_registry(
                    credential_id,
                    host,
                    repository,
                    RefusalCode::SecretDeleted.as_str(),
                );
                Ok(registry_refusal(
                    StatusCode::FORBIDDEN,
                    RefusalCode::SecretDeleted,
                    "This registry credential was deleted.",
                ))
            }
            RegistryCredentialLeaseError::OwnerDeparted => {
                self.audit_registry(
                    credential_id,
                    host,
                    repository,
                    RefusalCode::CredentialOwnerDeparted.as_str(),
                );
                Err(BrokerRequestError::CreatorDeparted)
            }
            RegistryCredentialLeaseError::OwnerDisabled => {
                self.audit_registry(
                    credential_id,
                    host,
                    repository,
                    RefusalCode::CredentialOwnerDisabled.as_str(),
                );
                Err(BrokerRequestError::CreatorDisabled)
            }
            RegistryCredentialLeaseError::Denied => {
                self.audit_registry(credential_id, host, repository, "denied");
                Err(BrokerRequestError::Denied)
            }
            RegistryCredentialLeaseError::Unavailable => {
                self.audit_registry(credential_id, host, repository, "credential_unavailable");
                Err(BrokerRequestError::AuthorityUnavailable)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StaticHit {
    grant_index: usize,
    in_auth_only: bool,
}

enum StaticScan {
    Conflict,
    Outside(usize),
    AuthHeader(usize),
}

enum BearerScan {
    Conflict,
    Token(Vec<u8>),
}

fn find_static_placeholders(
    request: &ValidatedGuestRequest,
    grants: &[EpochRegistryCredential],
) -> Vec<StaticHit> {
    let mut hits = Vec::new();
    let scanned_body = &request.body[..request.body.len().min(SCANNED_BODY_BYTES)];
    for (index, grant) in grants.iter().enumerate() {
        let needle = grant.placeholder.as_str().as_bytes();
        for (name, value) in &request.headers {
            if header_contains_placeholder(name, value.as_bytes(), needle) {
                hits.push(StaticHit {
                    grant_index: index,
                    in_auth_only: *name == header::AUTHORIZATION,
                });
            }
        }
        if request
            .query
            .as_deref()
            .is_some_and(|query| query_contains_bytes(query, needle))
            || contains_bytes(scanned_body, needle)
        {
            hits.push(StaticHit {
                grant_index: index,
                in_auth_only: false,
            });
        }
    }
    hits
}

fn check_static_hits(hits: &[StaticHit], headers: &HeaderMap) -> Option<StaticScan> {
    let first = hits.first()?;
    if hits.iter().any(|hit| hit.grant_index != first.grant_index) {
        return Some(StaticScan::Conflict);
    }
    if hits.iter().any(|hit| !hit.in_auth_only) {
        return Some(StaticScan::Outside(first.grant_index));
    }
    // Check multiple Authorization lines or other credential headers.
    if single_auth_without_conflict(headers).is_none() {
        return Some(StaticScan::Conflict);
    }
    Some(StaticScan::AuthHeader(first.grant_index))
}

fn find_token_placeholder_outside_auth(
    request: &ValidatedGuestRequest,
    store: &EpochRegistryTokenStore,
) -> Option<CredentialId> {
    for (name, value) in &request.headers {
        if *name != header::AUTHORIZATION
            && let Some(id) = store.find_in_bytes(value.as_bytes())
        {
            return Some(id);
        }
    }
    if let Some(query) = request.query.as_deref() {
        if let Some(id) = store.find_in_bytes(query.as_bytes()) {
            return Some(id);
        }
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if let Some(id) = store
                .find_in_bytes(k.as_bytes())
                .or_else(|| store.find_in_bytes(v.as_bytes()))
            {
                return Some(id);
            }
        }
    }
    let scanned_body = &request.body[..request.body.len().min(SCANNED_BODY_BYTES)];
    store.find_in_bytes(scanned_body)
}

fn has_raw_marker_outside_auth(request: &ValidatedGuestRequest) -> bool {
    let tag = CREDENTIAL_PLACEHOLDER_TAG.as_bytes();
    for (name, value) in &request.headers {
        if *name != header::AUTHORIZATION && contains_bytes(value.as_bytes(), tag) {
            return true;
        }
    }
    if request
        .query
        .as_deref()
        .is_some_and(|query| query_contains_bytes(query, tag))
    {
        return true;
    }
    let scanned_body = &request.body[..request.body.len().min(SCANNED_BODY_BYTES)];
    contains_bytes(scanned_body, tag)
}

fn inspect_bearer_placeholder(headers: &HeaderMap) -> Option<BearerScan> {
    let mut lines = headers.get_all(header::AUTHORIZATION).iter();
    let first = lines.next()?;
    let has_extra_auth = lines.next().is_some();
    let token = extract_bearer_token(first.as_bytes())?;
    let looks_like_placeholder = std::str::from_utf8(token)
        .ok()
        .is_some_and(CredentialPlaceholder::looks_like);
    if !looks_like_placeholder {
        return None;
    }
    if has_extra_auth
        || first.as_bytes().contains(&b',')
        || CREDENTIAL_HEADERS
            .iter()
            .any(|name| *name != header::AUTHORIZATION && headers.contains_key(name))
    {
        return Some(BearerScan::Conflict);
    }
    Some(BearerScan::Token(token.to_vec()))
}

fn single_auth_without_conflict(headers: &HeaderMap) -> Option<&[u8]> {
    let mut lines = headers.get_all(header::AUTHORIZATION).iter();
    let first = lines.next()?;
    if lines.next().is_some() || first.as_bytes().contains(&b',') {
        return None;
    }
    if CREDENTIAL_HEADERS
        .iter()
        .any(|name| *name != header::AUTHORIZATION && headers.contains_key(name))
    {
        return None;
    }
    Some(first.as_bytes())
}

fn request_carries_registry_placeholder(
    request: &ValidatedGuestRequest,
    grants: &[EpochRegistryCredential],
    store: &EpochRegistryTokenStore,
) -> bool {
    if !find_static_placeholders(request, grants).is_empty() {
        return true;
    }
    if find_token_placeholder_outside_auth(request, store).is_some() {
        return true;
    }
    request
        .headers
        .get_all(header::AUTHORIZATION)
        .iter()
        .any(|value| {
            extract_bearer_token(value.as_bytes())
                .is_some_and(|token| store.find_in_bytes(token).is_some())
        })
}

fn request_carries_any_secret_placeholder(
    request: &ValidatedGuestRequest,
    grants: &[crate::bound_secret::EpochBoundSecret],
) -> bool {
    if grants.is_empty() {
        return false;
    }
    let carried = bound_secret::scan::Carried {
        headers: &request.headers,
        query: request.query.as_deref(),
        body: &request.body,
    };
    let needles: Vec<&[u8]> = grants
        .iter()
        .map(|grant| grant.placeholder.as_str().as_bytes())
        .collect();
    !bound_secret::scan::find_needles(&carried, &needles).is_empty()
}

fn header_contains_placeholder(name: &HeaderName, value: &[u8], needle: &[u8]) -> bool {
    contains_bytes(value, needle)
        || (*name == header::AUTHORIZATION
            && extract_basic_password(value)
                .is_some_and(|password| contains_bytes(&password, needle)))
}

fn query_contains_bytes(query: &str, needle: &[u8]) -> bool {
    contains_bytes(query.as_bytes(), needle)
        || url::form_urlencoded::parse(query.as_bytes()).any(|(k, v)| {
            contains_bytes(k.as_bytes(), needle) || contains_bytes(v.as_bytes(), needle)
        })
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn basic_auth_header(username: &str, secret: &[u8]) -> Result<HeaderValue, BrokerRequestError> {
    let raw = Zeroizing::new(bound_secret::basic(
        &[username.as_bytes(), b":", secret].concat(),
    ));
    let mut header_value = HeaderValue::from_bytes(&raw).map_err(|_| BrokerRequestError::Denied)?;
    header_value.set_sensitive(true);
    Ok(header_value)
}

fn bearer_auth_header(token: &[u8]) -> Result<HeaderValue, BrokerRequestError> {
    let raw = Zeroizing::new([b"Bearer ".as_slice(), token].concat());
    let mut header_value = HeaderValue::from_bytes(&raw).map_err(|_| BrokerRequestError::Denied)?;
    header_value.set_sensitive(true);
    Ok(header_value)
}

async fn collect_bounded_body(
    mut body: BrokerUpstreamBody,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, BrokerRequestError> {
    let mut buffer = Zeroizing::new(Vec::new());
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|_| BrokerRequestError::UpstreamFailed)?;
        if buffer.len().saturating_add(chunk.len()) > limit {
            return Err(BrokerRequestError::UpstreamFailed);
        }
        buffer.extend_from_slice(&chunk);
    }
    Ok(buffer)
}

fn registry_refusal(status: StatusCode, code: RefusalCode, message: &str) -> BrokerHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static(REFUSAL_HEADER),
        HeaderValue::from_static(code.as_str()),
    );
    let body = Bytes::from(format!("Codewire: {message}\n"));
    BrokerHttpResponse::new(
        status,
        headers,
        Box::pin(stream::once(async move { Ok(body) })),
    )
}

/// Answer an expired or unknown Bearer token placeholder with `401 Unauthorized`
/// and `WWW-Authenticate: Bearer` so Docker re-requests the token endpoint
/// without forwarding any placeholder upstream.
fn registry_reauth_response() -> BrokerHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let body = Bytes::from_static(
        br#"{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}"#,
    );
    BrokerHttpResponse::new(
        StatusCode::UNAUTHORIZED,
        headers,
        Box::pin(stream::once(async move { Ok(body) })),
    )
}
