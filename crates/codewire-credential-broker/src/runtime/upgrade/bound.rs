//! Front-door WebSocket handshakes for host-bound credentials and host-bound
//! secrets (#8472). OCI registry hosts never upgrade.

use std::net::SocketAddr;

use av_credential_proxy::RedactionSet;
use codewire_access::{BoundCredentialRefusal, BoundSecretRefusal, HostBinding};
use http::{HeaderMap, HeaderName, HeaderValue, header};

use super::super::bound_credential::{
    host_grants_are_unambiguous, refusal_response as bound_cred_refusal_response,
    request_carries_bound_credential_placeholder,
};
use super::super::bound_secret::{
    self, Audit, BoundDial, bound_header_name, bound_target, kind, not_bound, presentation_name,
    presented_value, scan,
};
use super::super::swap::{credential_conflict_response, forwarded_body};
use super::super::{
    BrokerHttpResponse, BrokerLeaseProvider, BrokerRequestError, BrokerUpstreamRequest,
    BrokerUpstreamTransport, BrokerUpstreamUpgrade, OpenAiBroker, Phase, ValidatedGuestRequest,
    map_upstream_error, timing,
};
use super::{
    BrokerUpgradeOutcome, SocketGrant, handshake_request, switched_headers, with_handshake,
};
use crate::PreparedOpenAiResponse;
use crate::bound_credential::EpochBoundCredential;
use crate::transparent::without_framing;

const BOUND_PORT: u16 = 443;
const MAX_RESPONSE_BYTES: usize = crate::openai::MAX_RESPONSE_BYTES;

impl<P, U> OpenAiBroker<P, U>
where
    P: BrokerLeaseProvider + 'static,
    U: BrokerUpstreamTransport + 'static,
{
    pub(super) async fn execute_bound_upgrade(
        &self,
        dial: BoundDial,
        request: ValidatedGuestRequest,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        let registry_grants = self
            .leases
            .registry_credentials()
            .map_err(|_| BrokerRequestError::AuthorityUnavailable)?;
        let bound_grants = self
            .leases
            .bound_credentials()
            .map_err(|_| BrokerRequestError::AuthorityUnavailable)?;
        let secret_grants = self
            .leases
            .bound_secrets()
            .map_err(|_| BrokerRequestError::AuthorityUnavailable)?;

        // OCI registries never upgrade to WebSockets.
        if registry_grants
            .iter()
            .any(|grant| grant.binding.names_any_host(&dial.host))
        {
            return Err(BrokerRequestError::InvalidRequest);
        }

        let bound_names_host = bound_grants
            .iter()
            .any(|grant| grant.binding.names(&dial.host));
        let secret_names_host = secret_grants
            .iter()
            .any(|grant| grant.record.names(&dial.host));
        if bound_names_host && secret_names_host {
            return Ok(BrokerUpgradeOutcome::Response(
                credential_conflict_response(),
            ));
        }

        let carries_bound = request_carries_bound_credential_placeholder(&request, bound_grants);
        let carries_secret = !scan::find(
            &scan::Carried {
                headers: &request.headers,
                query: request.query.as_deref(),
                body: &request.body,
            },
            secret_grants,
        )
        .is_empty();
        if carries_bound && carries_secret {
            return Ok(BrokerUpgradeOutcome::Response(
                credential_conflict_response(),
            ));
        }

        if carries_bound || (!carries_secret && bound_names_host) {
            self.execute_bound_credential_upgrade(dial, request, bound_grants, handshake)
                .await
        } else {
            self.execute_bound_secret_upgrade(dial, request, handshake)
                .await
        }
    }

    async fn execute_bound_credential_upgrade(
        &self,
        dial: BoundDial,
        request: ValidatedGuestRequest,
        grants: &[EpochBoundCredential],
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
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
                let target = bound_target(&dial.host, &request.path, request.query.as_deref())?;
                self.untouched_forward_allowed(&target, false)?;
                return self
                    .send_bound_upgrade_untouched(&dial, target, &request.headers, handshake)
                    .await;
            }
            scan::Candidate::Conflict => {
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
            scan::Candidate::Secret(index) => &grants[index],
        };

        let presentation = grant.binding.presentation_name();
        let credential_id = grant.credential_id.as_str();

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
            return Ok(BrokerUpgradeOutcome::Response(bound_cred_refusal_response(
                &refusal,
            )));
        }

        if !host_grants_are_unambiguous(grants, &dial.host) {
            self.audit_bound_cred(
                credential_id,
                &dial.host,
                presentation,
                "credential_conflict",
            );
            return Ok(BrokerUpgradeOutcome::Response(
                credential_conflict_response(),
            ));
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
                return Ok(BrokerUpgradeOutcome::Response(bound_cred_refusal_response(
                    &refusal,
                )));
            }
            scan::Decision::Conflict => {
                self.audit_bound_cred(
                    credential_id,
                    &dial.host,
                    presentation,
                    "credential_conflict",
                );
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
        };

        let value = match self
            .leases
            .lease_bound_credential_value(&grant.credential_id, &dial.host)
            .await
        {
            Ok(value) => value,
            Err(error) => {
                return self
                    .handle_bound_cred_lease_error(error, credential_id, &dial.host, presentation)
                    .map(BrokerUpgradeOutcome::Response);
            }
        };

        let outcome = self
            .swap_and_upgrade_bound(
                &dial,
                &request,
                grant.binding.host_binding(),
                &swapped,
                &value,
                handshake,
                SocketGrant::BoundCredential {
                    credential_id: grant.credential_id.clone(),
                    host: dial.host.clone(),
                },
            )
            .await;
        self.audit_bound_cred(
            credential_id,
            &dial.host,
            presentation,
            match &outcome {
                Ok(_) => "swapped",
                Err(_) => "upstream_failed",
            },
        );
        outcome
    }

    async fn execute_bound_secret_upgrade(
        &self,
        dial: BoundDial,
        request: ValidatedGuestRequest,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        let grants = self
            .leases
            .bound_secrets()
            .map_err(|_| BrokerRequestError::AuthorityUnavailable)?;
        let carried = scan::Carried {
            headers: &request.headers,
            query: request.query.as_deref(),
            body: &request.body,
        };
        let found = scan::find(&carried, grants);
        let grant = match scan::candidate(&found) {
            scan::Candidate::None => {
                let target = bound_target(&dial.host, &request.path, request.query.as_deref())?;
                self.untouched_forward_allowed(&target, false)?;
                return self
                    .send_bound_upgrade_untouched(&dial, target, &request.headers, handshake)
                    .await;
            }
            scan::Candidate::Conflict => {
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
            scan::Candidate::Secret(index) => &grants[index],
        };
        let audit = Audit::new(&self.leases, &grant.record, &dial.host);
        if !grant.record.names(&dial.host) {
            return Ok(BrokerUpgradeOutcome::Response(
                audit.refused(not_bound(&grant.record, &dial.host), "unread"),
            ));
        }
        let row = match self
            .leases
            .lease_bound_secret_row(&grant.record, &dial.host)
            .await
        {
            Ok(row) => row,
            Err(error) => {
                return audit
                    .lease_failed(error, &dial.host, "unread")
                    .map(BrokerUpgradeOutcome::Response);
            }
        };
        let presentation = presentation_name(row.binding.presentation());
        let swapped = match scan::decide(&carried, &found, grant, &row.binding) {
            scan::Decision::Swap(swapped) => swapped,
            scan::Decision::Outside(sent) => {
                let refusal = BoundSecretRefusal::OutsideBinding {
                    key: grant.record.key.clone(),
                    kind: kind(&grant.record),
                    host: dial.host.clone(),
                    bound_header: bound_header_name(&row.binding),
                    sent,
                };
                return Ok(BrokerUpgradeOutcome::Response(
                    audit.refused(refusal, presentation),
                ));
            }
            scan::Decision::Conflict => {
                audit.write(presentation, "credential_conflict");
                return Ok(BrokerUpgradeOutcome::Response(
                    credential_conflict_response(),
                ));
            }
        };
        let value = match self
            .leases
            .lease_bound_secret_value(&grant.record, &dial.host, &row)
            .await
        {
            Ok(value) => value,
            Err(error) => {
                return audit
                    .lease_failed(error, &dial.host, presentation)
                    .map(BrokerUpgradeOutcome::Response);
            }
        };
        let outcome = self
            .swap_and_upgrade_bound(
                &dial,
                &request,
                &row.binding,
                &swapped,
                &value,
                handshake,
                SocketGrant::BoundSecret {
                    record: grant.record.clone(),
                    host: dial.host.clone(),
                },
            )
            .await;
        audit.write(
            presentation,
            match &outcome {
                Ok(_) => "swapped",
                Err(_) => "upstream_failed",
            },
        );
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    async fn swap_and_upgrade_bound(
        &self,
        dial: &BoundDial,
        request: &ValidatedGuestRequest,
        binding: &HostBinding,
        swapped: &[HeaderName],
        value: &[u8],
        handshake: &HeaderMap,
        grant: SocketGrant,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        let destination = dial.destination.ok_or(BrokerRequestError::UpstreamFailed)?;
        let presented = presented_value(binding.presentation(), value)?;
        let target = bound_target(&dial.host, &request.path, request.query.as_deref())?;
        let redaction = RedactionSet::new([value, presented.as_bytes()]);
        let mut outbound = without_framing(&request.headers);
        for name in swapped {
            outbound.insert(name.clone(), presented.clone());
        }
        outbound.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        let injected = vec![
            presented.clone(),
            HeaderValue::from_bytes(value).unwrap_or_else(|_| presented.clone()),
        ];
        let upgraded = timing::timed(
            Phase::Provider,
            self.upstream.upgrade_bound_secret(BrokerUpstreamRequest {
                method: request.method.clone(),
                target,
                headers: handshake_request(&outbound, handshake),
                body: Vec::new(),
                body_stream: None,
                pinned: Some(SocketAddr::new(destination, BOUND_PORT)),
            }),
        )
        .await
        .map_err(map_upstream_error)?;
        match upgraded {
            BrokerUpstreamUpgrade::Switched { headers, stream } => {
                let policy = PreparedOpenAiResponse::transparent(redaction, MAX_RESPONSE_BYTES);
                Ok(BrokerUpgradeOutcome::Switched {
                    headers: switched_headers(&headers, policy, &injected)?,
                    stream,
                    grant: Some(grant),
                })
            }
            BrokerUpstreamUpgrade::Response(response) => {
                let (status, headers, body) = response.into_parts();
                if status.is_informational() {
                    return Err(BrokerRequestError::UpstreamFailed);
                }
                Ok(BrokerUpgradeOutcome::Response(bound_secret::redacted(
                    status, &headers, body, redaction,
                )?))
            }
        }
    }

    async fn send_bound_upgrade_untouched(
        &self,
        dial: &BoundDial,
        target: url::Url,
        guest_headers: &HeaderMap,
        handshake: &HeaderMap,
    ) -> Result<BrokerUpgradeOutcome, BrokerRequestError> {
        let destination = dial.destination.ok_or(BrokerRequestError::UpstreamFailed)?;
        let mut outbound = without_framing(guest_headers);
        outbound.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        let upgraded = timing::timed(
            Phase::Provider,
            self.upstream.upgrade_bound_secret(BrokerUpstreamRequest {
                method: http::Method::GET,
                target,
                headers: handshake_request(&outbound, handshake),
                body: Vec::new(),
                body_stream: None,
                pinned: Some(SocketAddr::new(destination, BOUND_PORT)),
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
                    forwarded_body(body, MAX_RESPONSE_BYTES),
                ))
            }
        })
    }
}
