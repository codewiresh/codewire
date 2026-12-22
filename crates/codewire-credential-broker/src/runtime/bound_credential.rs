//! Front-door swap for generic host-bound `header` and `basic` credentials
//! (#5043; docs/dev/SECRETS-AND-CREDENTIALS.md, "Host-bound credentials:
//! generic bearer and basic (#5043)").
//!
//! Shares the exact placeholder scanning, header-shape validation, swap,
//! `accept-encoding: identity` enforcement, and streaming response redaction
//! engine built for host-bound application secrets (`runtime/bound_secret.rs`).
//!
//! Security boundaries enforced here:
//! - A request carrying no placeholder on a bound host follows
//!   `untouched_forward_allowed` (`403 selected_credential_only` hosted/platform,
//!   untouched forward locally without swapping).
//! - Two bound credential placeholders, duplicate bound headers, or a second
//!   credential header beside the placeholder fail closed (`400 credential_conflict`).
//! - A placeholder sent on another intercepted host fails closed
//!   (`403 credential_not_bound_to_host`).
//! - A placeholder sent in the wrong header, wrong scheme, wrong presentation
//!   (`header` in `Authorization: Basic` or `basic` in `Authorization: Bearer`),
//!   query string, or first 64 KiB of body fails closed
//!   (`403 placeholder_outside_binding`).
//! - One non-`Authorization: Basic` `header` credential and one `basic`
//!   credential may share a single forge host; any other same-host overlap
//!   fails closed (`400 credential_conflict`).
//! - Every swap and refusal writes one closed audit line naming credential ID,
//!   canonical bound host, presentation (`header` or `basic`), and outcome —
//!   never a token value, placeholder, path, query string, or header value.

#[cfg(test)]
mod tests;

use bytes::Bytes;
use codewire_access::{BoundCredentialRefusal, BoundHostTable};
use futures::stream;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};

use super::bound_secret::{self, BoundDial, scan};
use super::swap::{CREDENTIAL_HEADERS, credential_conflict_response};
use super::untouched;
use super::{
    BrokerHttpResponse, BrokerLeaseProvider, BrokerRequestError, BrokerUpstreamTransport,
    OpenAiBroker, ValidatedGuestRequest,
};
use crate::bound_credential::{
    BoundCredentialLeaseError, BoundCredentialSwap, EpochBoundCredential,
};
use crate::transparent::without_framing;

const MAX_RESPONSE_BYTES: usize = crate::openai::MAX_RESPONSE_BYTES;

impl<P, U> OpenAiBroker<P, U>
where
    P: BrokerLeaseProvider + 'static,
    U: BrokerUpstreamTransport + 'static,
{
    /// Execute a front-door request targeting a host owned by (or carrying a
    /// placeholder for) one of this epoch's generic host-bound credentials.
    pub(super) async fn execute_bound_credential(
        &self,
        dial: BoundDial,
        request: ValidatedGuestRequest,
        grants: &[EpochBoundCredential],
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let carried = scan::Carried {
            headers: &request.headers,
            query: request.query.as_deref(),
            body: &request.body,
        };
        let needles: Vec<&[u8]> = grants
            .iter()
            .map(|grant| grant.placeholder.as_str().as_bytes())
            .collect();
        let found = scan::find_needles(&carried, &needles);

        let grant = match scan::candidate(&found) {
            scan::Candidate::None => {
                // Hosted Git over HTTPS (#5043): an unauthenticated Git
                // smart-HTTP probe on a `basic` bound credential's host gets a
                // local 401 Basic challenge (never sent upstream, nothing
                // leased) so Git invokes its per-host credential helper and
                // retries with the placeholder. Any request carrying a foreign
                // credential header still hits `selected_credential_only`.
                let has_basic_on_host = grants
                    .iter()
                    .any(|grant| grant.binding.is_basic() && grant.binding.names(&dial.host));
                let has_any_cred_header = CREDENTIAL_HEADERS
                    .iter()
                    .any(|name| request.headers.contains_key(name));
                if self.untouched_forwards.is_hosted_refused()
                    && has_basic_on_host
                    && !has_any_cred_header
                    && untouched::git_smart_http(
                        &request.method,
                        &request.path,
                        request.query.as_deref(),
                    )
                {
                    return Ok(git_basic_challenge_response());
                }
                let target = bound_secret::bound_target(
                    &dial.host,
                    &request.path,
                    request.query.as_deref(),
                )?;
                self.untouched_forward_allowed(&target, false)?;
                let (status, headers, body) =
                    self.send(&dial, target, request, without_framing).await?;
                return Ok(BrokerHttpResponse::new(
                    status,
                    without_framing(&headers),
                    super::swap::forwarded_body(body, MAX_RESPONSE_BYTES),
                ));
            }
            scan::Candidate::Conflict => return Ok(credential_conflict_response()),
            scan::Candidate::Secret(index) => &grants[index],
        };

        let presentation = grant.binding.presentation_name();
        let credential_id = grant.credential_id.as_str();

        // Cross-host replay: placeholder presented on an intercepted host that
        // this credential's binding does not name.
        if !grant.binding.names(&dial.host) {
            let refusal = BoundCredentialRefusal::NotBoundToHost {
                host: dial.host.clone(),
            };
            self.audit_bound_cred(
                credential_id,
                &dial.host,
                presentation,
                refusal.code().as_str(),
            );
            return Ok(refusal_response(&refusal));
        }

        // Runtime backstop against ambiguous same-host grants in one epoch:
        // allows at most one non-Basic `header` + one `basic` on `dial.host`.
        if !host_grants_are_unambiguous(grants, &dial.host) {
            self.audit_bound_cred(
                credential_id,
                &dial.host,
                presentation,
                "credential_conflict",
            );
            return Ok(credential_conflict_response());
        }

        let swapped = match scan::decide_for_binding(
            &carried,
            &found,
            grant.placeholder.as_str().as_bytes(),
            |bytes| grant.placeholder.ct_eq(bytes),
            grant.binding.host_binding(),
        ) {
            scan::Decision::Swap(swapped) => swapped,
            scan::Decision::Outside(_) => {
                let refusal = BoundCredentialRefusal::OutsideBinding {
                    host: dial.host.clone(),
                };
                self.audit_bound_cred(
                    credential_id,
                    &dial.host,
                    presentation,
                    refusal.code().as_str(),
                );
                return Ok(refusal_response(&refusal));
            }
            scan::Decision::Conflict => {
                self.audit_bound_cred(
                    credential_id,
                    &dial.host,
                    presentation,
                    "credential_conflict",
                );
                return Ok(credential_conflict_response());
            }
        };

        let value = match self
            .leases
            .lease_bound_credential_value(&grant.credential_id, &dial.host)
            .await
        {
            Ok(value) => value,
            Err(error) => {
                return self.handle_bound_cred_lease_error(
                    error,
                    credential_id,
                    &dial.host,
                    presentation,
                );
            }
        };

        let response = self
            .swap_and_send(
                &dial,
                request,
                grant.binding.host_binding(),
                &swapped,
                &value,
            )
            .await;
        self.audit_bound_cred(
            credential_id,
            &dial.host,
            presentation,
            match &response {
                Ok(_) => "swapped",
                Err(_) => "upstream_failed",
            },
        );
        response
    }

    pub(super) fn audit_bound_cred(
        &self,
        credential_id: &str,
        host: &str,
        presentation: &'static str,
        outcome: &'static str,
    ) {
        self.leases.audit_bound_credential(BoundCredentialSwap {
            credential_id,
            host,
            presentation,
            outcome,
        });
    }

    pub(super) fn handle_bound_cred_lease_error(
        &self,
        error: BoundCredentialLeaseError,
        credential_id: &str,
        host: &str,
        presentation: &'static str,
    ) -> Result<BrokerHttpResponse, BrokerRequestError> {
        let refusal = match error {
            BoundCredentialLeaseError::NotBoundToHost => BoundCredentialRefusal::NotBoundToHost {
                host: host.to_owned(),
            },
            BoundCredentialLeaseError::Revoked => BoundCredentialRefusal::Revoked,
            BoundCredentialLeaseError::Expired => BoundCredentialRefusal::Expired,
            BoundCredentialLeaseError::NotSelected => BoundCredentialRefusal::NotSelected,
            BoundCredentialLeaseError::OwnerDeparted => BoundCredentialRefusal::OwnerDeparted,
            BoundCredentialLeaseError::OwnerDisabled => BoundCredentialRefusal::OwnerDisabled,
            BoundCredentialLeaseError::Denied => {
                self.audit_bound_cred(credential_id, host, presentation, "denied");
                return Err(BrokerRequestError::Denied);
            }
            BoundCredentialLeaseError::Unavailable => {
                self.audit_bound_cred(credential_id, host, presentation, "credential_unavailable");
                return Err(BrokerRequestError::AuthorityUnavailable);
            }
        };
        self.audit_bound_cred(credential_id, host, presentation, refusal.code().as_str());
        Ok(refusal_response(&refusal))
    }

    /// Fail closed if a front-door request targeting a built-in provider host
    /// replays any generic host-bound credential placeholder (#5043).
    ///
    /// Built-in provider hosts are always reserved and cannot be named by a
    /// `bound` credential, so carrying one of its placeholders here is always
    /// a cross-host replay (`403 credential_not_bound_to_host`) or conflict.
    pub(super) fn check_bound_credential_replay_on_provider_host(
        &self,
        request: &ValidatedGuestRequest,
        host: &str,
        grants: &[EpochBoundCredential],
    ) -> Option<BrokerHttpResponse> {
        let carried = scan::Carried {
            headers: &request.headers,
            query: request.query.as_deref(),
            body: &request.body,
        };
        let needles: Vec<&[u8]> = grants
            .iter()
            .map(|grant| grant.placeholder.as_str().as_bytes())
            .collect();
        let found = scan::find_needles(&carried, &needles);
        match scan::candidate(&found) {
            scan::Candidate::None => None,
            scan::Candidate::Conflict => Some(credential_conflict_response()),
            scan::Candidate::Secret(index) => {
                let grant = &grants[index];
                let refusal = BoundCredentialRefusal::NotBoundToHost {
                    host: host.to_owned(),
                };
                self.audit_bound_cred(
                    grant.credential_id.as_str(),
                    host,
                    grant.binding.presentation_name(),
                    refusal.code().as_str(),
                );
                Some(refusal_response(&refusal))
            }
        }
    }
}

/// Returns whether `request` carries any placeholder belonging to `grants`
/// (in headers, decoded Basic auth, query, or first 64 KiB of body).
pub(super) fn request_carries_bound_credential_placeholder(
    request: &ValidatedGuestRequest,
    grants: &[EpochBoundCredential],
) -> bool {
    if grants.is_empty() {
        return false;
    }
    let carried = scan::Carried {
        headers: &request.headers,
        query: request.query.as_deref(),
        body: &request.body,
    };
    let needles: Vec<&[u8]> = grants
        .iter()
        .map(|grant| grant.placeholder.as_str().as_bytes())
        .collect();
    !scan::find_needles(&carried, &needles).is_empty()
}

/// Checks that the subset of `grants` naming `host` obeys the `#5043`
/// same-host conflict rule via [`BoundHostTable`].
pub(super) fn host_grants_are_unambiguous(grants: &[EpochBoundCredential], host: &str) -> bool {
    let mut table = BoundHostTable::new();
    for grant in grants.iter().filter(|grant| grant.binding.names(host)) {
        if table.insert_bound_credential(&grant.binding).is_err() {
            return false;
        }
    }
    true
}

fn git_basic_challenge_response() -> BrokerHttpResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"Codewire\""),
    );
    headers.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    BrokerHttpResponse::new(StatusCode::UNAUTHORIZED, headers, Box::pin(stream::empty()))
}

pub(super) fn refusal_response(refusal: &BoundCredentialRefusal) -> BrokerHttpResponse {
    let mut headers = HeaderMap::new();
    for (name, value) in refusal.headers() {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    let body = Bytes::from(refusal.body());
    BrokerHttpResponse::new(
        StatusCode::from_u16(refusal.status()).unwrap_or(StatusCode::FORBIDDEN),
        headers,
        Box::pin(stream::once(async move { Ok(body) })),
    )
}
