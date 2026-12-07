//! End-to-end local broker runtime tests for generic host-bound (`header` and
//! `basic`) credentials (#5043): wires a real `LocalCredentialAuthority` +
//! `LocalCredentialBrokerLeaseClient` into `OpenAiBroker` and verifies swap,
//! redaction, cross-host / outside-binding / conflict refusals, local untouched
//! passthrough vs policy denial, in-place rotation, live revocation, and
//! post-revocation renewal parity (#7251).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use codewire_access::{
    AccessProfileName, BoundCredentialSlot, EnvironmentAccessBinding, EnvironmentId,
    REFUSAL_HEADER, StoredBoundCredentialBinding, StoredPresentation, builtin_provider_catalog,
};
use codewire_daemon_proto::codewire::bridge::v1;
use codewire_local_credentials::{
    LocalCredentialAuthority, LocalCredentialBrokerLeaseClient, NewBoundCredential,
    serve_broker_lease_channel,
};
use codewire_protected_store::{
    EphemeralProtectedStore, ProtectedEntryId, ProtectedStore, ProtectedStoreError,
    ProtectedStorePersistence, ProtectedValue,
};
use futures::StreamExt as _;
use http::{HeaderMap, HeaderValue, StatusCode};
use uuid::Uuid;

#[derive(Clone, Default)]
struct SharedStore(Arc<EphemeralProtectedStore>);

impl ProtectedStore for SharedStore {
    fn persistence(&self) -> ProtectedStorePersistence {
        self.0.persistence()
    }

    fn get(&self, id: &ProtectedEntryId) -> Result<Option<ProtectedValue>, ProtectedStoreError> {
        self.0.get(id)
    }

    fn put(
        &self,
        id: &ProtectedEntryId,
        value: &ProtectedValue,
    ) -> Result<(), ProtectedStoreError> {
        self.0.put(id, value)
    }

    fn delete(&self, id: &ProtectedEntryId) -> Result<(), ProtectedStoreError> {
        self.0.delete(id)
    }
}

use crate::bound_secret::{BOUND_SECRET_ROUTE, BOUND_SECRET_SLOT};
use crate::{
    BrokerUpstreamError, BrokerUpstreamRequest, BrokerUpstreamResponse, BrokerUpstreamTransport,
    OpenAiBroker,
};

const FORGE_HOST: &str = "forge.vendor.com";
const SECOND_HOST: &str = "second.vendor.com";
const DESTINATION: &str = "203.0.113.55";
const HEADER_TOKEN_V1: &[u8] = b"syn-header-token-v1";
const HEADER_TOKEN_V2: &[u8] = b"syn-header-token-v2";
const BASIC_TOKEN: &[u8] = b"syn-basic-token-v1";
const SECOND_TOKEN: &[u8] = b"syn-second-token-v1";

#[derive(Default)]
struct RecordingUpstream {
    seen: Mutex<Vec<(String, HeaderMap)>>,
}

#[async_trait]
impl BrokerUpstreamTransport for Arc<RecordingUpstream> {
    async fn execute(
        &self,
        _request: BrokerUpstreamRequest,
    ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
        panic!("bound credential request must use send_bound_secret")
    }

    async fn send_bound_secret(
        &self,
        request: BrokerUpstreamRequest,
    ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
        let (_method, target, headers, _body) = request.into_parts();
        let auth_echo = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let api_key_echo = headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        self.seen
            .lock()
            .unwrap()
            .push((target.to_string(), headers));
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert("content-type", HeaderValue::from_static("text/plain"));
        if !auth_echo.is_empty() {
            resp_headers.insert("x-echo-auth", HeaderValue::from_str(&auth_echo).unwrap());
        }
        let body = format!("echo auth={auth_echo} api_key={api_key_echo}");
        Ok(BrokerUpstreamResponse::new(
            StatusCode::OK,
            resp_headers,
            Box::pin(futures::stream::once(async move { Ok(Bytes::from(body)) })),
        ))
    }
}

fn bound_request(host: &str, headers: &[(&str, &str)]) -> v1::CredentialBridgeRequest {
    v1::CredentialBridgeRequest {
        request_id: Uuid::new_v4().to_string(),
        capability_slot: BOUND_SECRET_SLOT.to_owned(),
        route: BOUND_SECRET_ROUTE.to_owned(),
        method: "GET".to_owned(),
        path: "/echo".to_owned(),
        query: String::new(),
        headers: headers
            .iter()
            .map(|(name, value)| v1::CredentialHttpHeader {
                name: (*name).to_owned(),
                value: value.as_bytes().to_vec(),
            })
            .collect(),
        body: Vec::new(),
        intercepted_host: host.to_owned(),
        destination_ip: DESTINATION.to_owned(),
        ..Default::default()
    }
}

async fn read_body(response: crate::BrokerHttpResponse) -> (StatusCode, HeaderMap, String) {
    let (status, headers, mut body) = response.into_parts();
    let mut out = Vec::new();
    while let Some(chunk) = body.next().await {
        out.extend_from_slice(&chunk.unwrap());
    }
    (status, headers, String::from_utf8(out).unwrap())
}

async fn connect_local_broker(
    authority: &Arc<LocalCredentialAuthority<SharedStore>>,
    store: &SharedStore,
    env_id: &EnvironmentId,
    binding: &EnvironmentAccessBinding,
    allowed_hosts: &[&str],
) -> (
    OpenAiBroker<LocalCredentialBrokerLeaseClient<SharedStore>, Arc<RecordingUpstream>>,
    Arc<RecordingUpstream>,
    tokio::task::JoinHandle<Result<(), codewire_local_credentials::BrokerLeaseChannelError>>,
) {
    let (server_stream, client_stream) = tokio::net::UnixStream::pair().unwrap();
    let server = tokio::spawn(serve_broker_lease_channel(
        Arc::clone(authority),
        server_stream,
        env_id.clone(),
        1,
        Some(binding.clone()),
    ));
    let leases =
        LocalCredentialBrokerLeaseClient::connect(client_stream, store.clone(), env_id.clone(), 1)
            .await
            .unwrap();
    let upstream = Arc::new(RecordingUpstream::default());
    let allowed: Vec<String> = allowed_hosts.iter().map(|h| (*h).to_owned()).collect();
    let broker = OpenAiBroker::new(leases, Arc::clone(&upstream))
        .unwrap()
        .with_network_policy_allowing_hosts(&allowed);
    (broker, upstream, server)
}

#[tokio::test]
async fn local_broker_swaps_redacts_rotates_and_revokes_host_bound_credentials() {
    let temp = tempfile::tempdir().unwrap();
    let store = SharedStore::default();
    let authority = Arc::new(
        LocalCredentialAuthority::open(
            &temp.path().join("authority"),
            store.clone(),
            builtin_provider_catalog(),
        )
        .unwrap(),
    );
    let header_cred = authority
        .add_bound_credential(
            NewBoundCredential {
                display_name: "forge-api".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec![FORGE_HOST.into()],
                    presentation: StoredPresentation::Header {
                        headers: vec!["Authorization".into()],
                        scheme: Some("Bearer".into()),
                    },
                    env_var: Some("WALK_VENDOR_TOKEN".into()),
                    prefix: Some("vt_".into()),
                },
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(HEADER_TOKEN_V1).unwrap(),
        )
        .unwrap();
    let basic_cred = authority
        .add_bound_credential(
            NewBoundCredential {
                display_name: "forge-git".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec![FORGE_HOST.into()],
                    presentation: StoredPresentation::Basic {
                        username: "walk-git-bot".into(),
                    },
                    env_var: None,
                    prefix: None,
                },
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(BASIC_TOKEN).unwrap(),
        )
        .unwrap();
    let second_cred = authority
        .add_bound_credential(
            NewBoundCredential {
                display_name: "second-api".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec![SECOND_HOST.into()],
                    presentation: StoredPresentation::Header {
                        headers: vec!["X-Api-Key".into()],
                        scheme: None,
                    },
                    env_var: Some("WALK_SECOND_TOKEN".into()),
                    prefix: None,
                },
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(SECOND_TOKEN).unwrap(),
        )
        .unwrap();
    let profile = authority
        .create_profile_with_bound(
            AccessProfileName::parse("walk-5043").unwrap(),
            BTreeMap::new(),
            BTreeMap::from([
                (
                    BoundCredentialSlot::new(header_cred.metadata.id.clone()),
                    header_cred.metadata.id.clone(),
                ),
                (
                    BoundCredentialSlot::new(basic_cred.metadata.id.clone()),
                    basic_cred.metadata.id.clone(),
                ),
                (
                    BoundCredentialSlot::new(second_cred.metadata.id.clone()),
                    second_cred.metadata.id.clone(),
                ),
            ]),
        )
        .unwrap();
    let env_id = EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap();
    let binding = authority
        .create_environment_access_binding(EnvironmentAccessBinding {
            environment_id: env_id.clone(),
            profile_id: profile.profile.id,
            profile_revision: profile.profile.revision,
        })
        .unwrap()
        .binding;

    let (broker, upstream, server) =
        connect_local_broker(&authority, &store, &env_id, &binding, &[FORGE_HOST]).await;

    let grants = broker.leases.bound_credential_grants().unwrap();
    let header_ph = grants
        .iter()
        .find(|g| g.credential_id == header_cred.metadata.id)
        .unwrap()
        .placeholder
        .as_str()
        .to_owned();
    let basic_ph = grants
        .iter()
        .find(|g| g.credential_id == basic_cred.metadata.id)
        .unwrap()
        .placeholder
        .as_str()
        .to_owned();
    let second_ph = grants
        .iter()
        .find(|g| g.credential_id == second_cred.metadata.id)
        .unwrap()
        .placeholder
        .as_str()
        .to_owned();

    // 1. Header Bearer swap + identity encoding + response redaction.
    let resp = broker
        .execute_front_door(bound_request(
            FORGE_HOST,
            &[("authorization", &format!("Bearer {header_ph}"))],
        ))
        .await
        .unwrap();
    let (status, resp_headers, body) = read_body(resp).await;
    assert_eq!(status, StatusCode::OK);
    let echo_header = resp_headers
        .get("x-echo-auth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(!body.contains(std::str::from_utf8(HEADER_TOKEN_V1).unwrap()));
    assert!(!echo_header.contains(std::str::from_utf8(HEADER_TOKEN_V1).unwrap()));
    {
        let seen = upstream.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].1.get("authorization").unwrap(),
            &format!("Bearer {}", std::str::from_utf8(HEADER_TOKEN_V1).unwrap())
        );
        assert_eq!(seen[0].1.get("accept-encoding").unwrap(), "identity");
    }

    // 2. Basic swap on the same forge host + response redaction.
    let basic_in = format!(
        "Basic {}",
        STANDARD.encode(format!("ignored-user:{basic_ph}"))
    );
    let expected_basic_out = format!(
        "Basic {}",
        STANDARD.encode(format!(
            "walk-git-bot:{}",
            std::str::from_utf8(BASIC_TOKEN).unwrap()
        ))
    );
    let resp = broker
        .execute_front_door(bound_request(FORGE_HOST, &[("authorization", &basic_in)]))
        .await
        .unwrap();
    let (status, _, body) = read_body(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains(std::str::from_utf8(BASIC_TOKEN).unwrap()));
    assert_eq!(
        upstream
            .seen
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .1
            .get("authorization")
            .unwrap(),
        expected_basic_out.as_str()
    );

    // 3. Second host scheme=none swap (X-Api-Key).
    let resp = broker
        .execute_front_door(bound_request(SECOND_HOST, &[("x-api-key", &second_ph)]))
        .await
        .unwrap();
    let (status, _, body) = read_body(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains(std::str::from_utf8(SECOND_TOKEN).unwrap()));
    assert_eq!(
        upstream
            .seen
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .1
            .get("x-api-key")
            .unwrap(),
        std::str::from_utf8(SECOND_TOKEN).unwrap()
    );

    // 4. Cross-host replay refused (403 credential_not_bound_to_host), upstream untouched.
    let before = upstream.seen.lock().unwrap().len();
    let resp = broker
        .execute_front_door(bound_request(
            SECOND_HOST,
            &[("authorization", &format!("Bearer {header_ph}"))],
        ))
        .await
        .unwrap();
    let (status, resp_headers, _) = read_body(resp).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        resp_headers.get(REFUSAL_HEADER).unwrap(),
        "credential_not_bound_to_host"
    );
    assert_eq!(upstream.seen.lock().unwrap().len(), before);

    // 5. Wrong header refused (403 placeholder_outside_binding).
    let resp = broker
        .execute_front_door(bound_request(FORGE_HOST, &[("x-custom-token", &header_ph)]))
        .await
        .unwrap();
    let (status, resp_headers, _) = read_body(resp).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        resp_headers.get(REFUSAL_HEADER).unwrap(),
        "placeholder_outside_binding"
    );
    assert_eq!(upstream.seen.lock().unwrap().len(), before);

    // 6. Local untouched passthrough: allowed on FORGE_HOST (in allowed_hosts),
    //    refused on SECOND_HOST (not in allowed_hosts), never injects real token.
    let resp = broker
        .execute_front_door(bound_request(FORGE_HOST, &[("x-plain", "hello")]))
        .await
        .unwrap();
    let (status, _, _) = read_body(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        upstream
            .seen
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .1
            .get("authorization")
            .is_none()
    );

    let denied_untouched = broker
        .execute_front_door(bound_request(SECOND_HOST, &[("x-plain", "hello")]))
        .await;
    assert!(denied_untouched.is_err());

    // 7. In-place rotation takes effect immediately on the next request.
    let current = authority.get_credential(&header_cred.metadata.id).unwrap();
    authority
        .rotate_credential_material(
            &header_cred.metadata.id,
            current.metadata.revocation_generation,
            ProtectedValue::from_slice(HEADER_TOKEN_V2).unwrap(),
            None,
            None,
        )
        .unwrap();
    let resp = broker
        .execute_front_door(bound_request(
            FORGE_HOST,
            &[("authorization", &format!("Bearer {header_ph}"))],
        ))
        .await
        .unwrap();
    let (status, _, _) = read_body(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        upstream
            .seen
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .1
            .get("authorization")
            .unwrap(),
        &format!("Bearer {}", std::str::from_utf8(HEADER_TOKEN_V2).unwrap())
    );

    // 8. Live revocation immediately returns 403 credential_revoked.
    let before = upstream.seen.lock().unwrap().len();
    authority
        .revoke_credential(&header_cred.metadata.id)
        .unwrap();
    let resp = broker
        .execute_front_door(bound_request(
            FORGE_HOST,
            &[("authorization", &format!("Bearer {header_ph}"))],
        ))
        .await
        .unwrap();
    let (status, resp_headers, _) = read_body(resp).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        resp_headers.get(REFUSAL_HEADER).unwrap(),
        "credential_revoked"
    );
    assert_eq!(upstream.seen.lock().unwrap().len(), before);

    drop(broker);
    server.await.unwrap().unwrap();

    // 9. Post-revocation rollover parity (#7251): revoking the LAST active
    //    bound credential on FORGE_HOST and starting a new broker epoch still
    //    refuses the stale Basic placeholder with 403 credential_revoked.
    authority
        .revoke_credential(&basic_cred.metadata.id)
        .unwrap();
    let (broker2, upstream2, server2) =
        connect_local_broker(&authority, &store, &env_id, &binding, &[FORGE_HOST]).await;
    let resp = broker2
        .execute_front_door(bound_request(FORGE_HOST, &[("authorization", &basic_in)]))
        .await
        .unwrap();
    let (status, resp_headers, _) = read_body(resp).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        resp_headers.get(REFUSAL_HEADER).unwrap(),
        "credential_revoked"
    );
    assert!(upstream2.seen.lock().unwrap().is_empty());

    drop(broker2);
    server2.await.unwrap().unwrap();
}
