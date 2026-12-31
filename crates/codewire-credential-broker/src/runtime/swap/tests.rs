use http::{HeaderMap, HeaderValue};

use super::*;

const OURS: &str = "cwp1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn headers(pairs: &[(&'static str, String)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.append(*name, HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn placeholder(presented: Presented) -> Option<String> {
    match presented {
        Presented::Placeholder(placeholder) => Some(placeholder.as_str().to_owned()),
        _ => None,
    }
}

/// Each swap shape yields the placeholder, scheme case aside.
#[test]
fn every_swap_shape_presents_the_placeholder() {
    let basic = STANDARD.encode(format!("user:{OURS}"));
    for (name, value) in [
        ("authorization", OURS.to_owned()),
        ("authorization", format!("Bearer {OURS}")),
        ("authorization", format!("bearer {OURS}")),
        ("authorization", format!("Token {OURS}")),
        ("authorization", format!("Basic {basic}")),
        ("x-api-key", OURS.to_owned()),
    ] {
        assert_eq!(
            placeholder(Presented::of(&headers(&[(name, value.clone())]))).as_deref(),
            Some(OURS),
            "{name}: {value}"
        );
    }
}

/// A value that is not exactly a placeholder in a swap shape is foreign: a
/// user's own key, a placeholder inside a longer value or under another
/// scheme, one in a header the rule doesn't swap, or no credential at all.
#[test]
fn anything_but_a_swap_shape_is_foreign() {
    for pairs in [
        vec![],
        vec![("authorization", "Bearer sk-ant-users-own-key".to_owned())],
        vec![("x-api-key", "sk-ant-users-own-key".to_owned())],
        vec![("authorization", format!("Bearer {OURS}x"))],
        vec![("authorization", format!("Bearer {OURS} trailing"))],
        vec![("authorization", format!("Digest {OURS}"))],
        vec![("authorization", format!("Bearer  {OURS}"))],
        vec![("authorization", format!("Token  {OURS}"))],
        vec![("x-api-key", format!(" {OURS}"))],
        vec![("cookie", format!("session={OURS}"))],
        vec![("proxy-authorization", format!("Bearer {OURS}"))],
        vec![("authorization", "Basic !!!".to_owned())],
        vec![("x-other", OURS.to_owned())],
    ] {
        assert!(
            matches!(Presented::of(&headers(&pairs)), Presented::Foreign),
            "{pairs:?}"
        );
    }
}

/// A placeholder beside any other credential header, or twice, is refused.
#[test]
fn a_placeholder_with_another_credential_is_a_conflict() {
    for pairs in [
        vec![
            ("authorization", format!("Bearer {OURS}")),
            ("x-api-key", "sk-ant-users-own-key".to_owned()),
        ],
        vec![
            ("x-api-key", OURS.to_owned()),
            ("cookie", "session=1".to_owned()),
        ],
        vec![
            ("x-api-key", OURS.to_owned()),
            ("proxy-authorization", "Basic dTpw".to_owned()),
        ],
        vec![
            ("authorization", format!("Bearer {OURS}")),
            ("authorization", "Bearer other".to_owned()),
        ],
        vec![
            ("authorization", format!("Bearer {OURS}")),
            ("x-api-key", OURS.to_owned()),
        ],
    ] {
        assert!(
            matches!(Presented::of(&headers(&pairs)), Presented::Conflict),
            "{pairs:?}"
        );
    }
}

/// Framing goes, as do the headers `connection` names; credentials,
/// `accept-encoding` and cookies stay.
#[test]
fn forwarding_strips_framing_only() {
    let kept = without_framing(&headers(&[
        ("host", "api.anthropic.com".into()),
        ("content-length", "2".into()),
        ("connection", "keep-alive, x-hop".into()),
        ("x-hop", "1".into()),
        ("transfer-encoding", "chunked".into()),
        ("authorization", "Bearer sk-ant-users-own-key".into()),
        ("accept-encoding", "gzip".into()),
        ("set-cookie", "a=b".into()),
        ("anthropic-version", "2023-06-01".into()),
    ]));
    let mut names: Vec<_> = kept.keys().map(|name| name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "accept-encoding",
            "anthropic-version",
            "authorization",
            "set-cookie"
        ]
    );
}

const THEIRS: &str = "cwp1_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";

/// The cache remembers this environment's placeholder for
/// `PLACEHOLDER_FRESH_FOR` only. After that a foreign value costs a lease
/// again, so a rebind is seen within the window. Forcing the freshness check
/// to always hold fails this test.
#[tokio::test(start_paused = true)]
async fn the_placeholder_cache_forgets_after_its_window() {
    let cache = PlaceholderCache::default();
    let slot = CapabilitySlot::parse("anthropic").unwrap();
    let ours = CredentialPlaceholder::parse(OURS).unwrap();
    let theirs = CredentialPlaceholder::parse(THEIRS).unwrap();
    cache.remember(&slot, Some(&ours));
    assert!(cache.known_foreign(&slot, &theirs));
    assert!(!cache.known_foreign(&slot, &ours));
    tokio::time::advance(PLACEHOLDER_FRESH_FOR - Duration::from_secs(1)).await;
    assert!(cache.known_foreign(&slot, &theirs));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(!cache.known_foreign(&slot, &theirs));
}

/// A forwarded reply is bounded: past `max_bytes` the stream ends with
/// `ResponseTooLarge` instead of passing more bytes.
#[tokio::test]
async fn a_forwarded_reply_past_its_bound_is_refused() {
    use futures::StreamExt as _;
    let upstream: BrokerUpstreamBody = Box::pin(futures::stream::iter([
        Ok(bytes::Bytes::from_static(b"abcd")),
        Ok(bytes::Bytes::from_static(b"efgh")),
    ]));
    let mut body = forwarded_body(upstream, 6);
    assert_eq!(body.next().await.unwrap().unwrap(), &b"abcd"[..]);
    assert!(matches!(
        body.next().await,
        Some(Err(BrokerRequestError::ResponseTooLarge))
    ));
}

/// Swap carriers are scoped per route: Gemini accepts `x-goog-api-key` alone
/// and refuses `cwp1_` in any other credential header; non-Gemini routes never
/// swap `x-goog-api-key` and refuse `cwp1_` placed there (#6555).
#[test]
fn gemini_swap_carrier_is_scoped_per_route_and_fails_closed() {
    let basic = STANDARD.encode(format!("user:{OURS}"));
    // Gemini swaps exact `x-goog-api-key` placeholder alone.
    assert_eq!(
        placeholder(Presented::of_for(
            &headers(&[("x-goog-api-key", OURS.to_owned())]),
            SwapCarrier::GeminiApiKey,
        ))
        .as_deref(),
        Some(OURS)
    );
    // Non-Gemini routes never accept `x-goog-api-key` as a swap trigger and
    // refuse a `cwp1_` placeholder in it, while counting a foreign value as a
    // conflict beside a standard placeholder.
    assert!(matches!(
        Presented::of(&headers(&[("x-goog-api-key", OURS.to_owned())])),
        Presented::DisallowedPlaceholder
    ));
    assert!(matches!(
        Presented::of(&headers(&[
            ("x-api-key", OURS.to_owned()),
            ("x-goog-api-key", "foreign-key".to_owned()),
        ])),
        Presented::Conflict
    ));
    // Gemini refuses any `cwp1_` placeholder in a disallowed credential header
    // or malformed `x-goog-api-key` (never forwarded).
    for pairs in [
        vec![("authorization", format!("Bearer {OURS}"))],
        vec![("authorization", format!("Basic {basic}"))],
        vec![("x-api-key", OURS.to_owned())],
        vec![("cookie", format!("session={OURS}"))],
        vec![("proxy-authorization", format!("Bearer {OURS}"))],
        vec![("x-goog-api-key", format!("Bearer {OURS}"))],
        vec![("x-goog-api-key", format!(" {OURS}"))],
    ] {
        assert!(
            matches!(
                Presented::of_for(&headers(&pairs), SwapCarrier::GeminiApiKey),
                Presented::DisallowedPlaceholder
            ),
            "{pairs:?}"
        );
    }
    // Gemini refuses a placeholder beside another credential header as Conflict.
    for pairs in [
        vec![
            ("x-goog-api-key", OURS.to_owned()),
            ("authorization", "Bearer user-key".to_owned()),
        ],
        vec![
            ("x-goog-api-key", OURS.to_owned()),
            ("x-api-key", "user-key".to_owned()),
        ],
        vec![
            ("x-goog-api-key", OURS.to_owned()),
            ("cookie", "s=1".to_owned()),
        ],
        vec![
            ("x-goog-api-key", OURS.to_owned()),
            ("x-goog-api-key", "second".to_owned()),
        ],
    ] {
        assert!(
            matches!(
                Presented::of_for(&headers(&pairs), SwapCarrier::GeminiApiKey),
                Presented::Conflict
            ),
            "{pairs:?}"
        );
    }
    // Foreign credentials without `cwp1_` follow the untouched-forward rule.
    for pairs in [
        vec![],
        vec![("x-goog-api-key", "user-own-key".to_owned())],
        vec![("authorization", "Bearer user-own-token".to_owned())],
    ] {
        assert!(
            matches!(
                Presented::of_for(&headers(&pairs), SwapCarrier::GeminiApiKey),
                Presented::Foreign
            ),
            "{pairs:?}"
        );
    }
}

/// Raw and percent-decoded query parameters carrying `cwp1_` fail closed, and
/// `key` / `access_token` query parameters conflict with a swapped Gemini header.
#[test]
fn gemini_query_placeholder_and_conflict_checks_decode_percent_escapes() {
    for raw in [
        format!("key={OURS}"),
        format!("key=cwp1%5F{}", &OURS[5..]),
        format!("alt=sse&other=%63wp1%5F{}", &OURS[5..]),
        "cwp1%5Fname=1".to_string(),
    ] {
        assert!(query_carries_placeholder_tag(Some(&raw)), "{raw}");
    }
    for clean in [None, Some(""), Some("alt=sse"), Some("key=user-key")] {
        assert!(!query_carries_placeholder_tag(clean), "{clean:?}");
    }
    for conflict in [
        "key=user-key",
        "alt=sse&key=user-key",
        "access_token=ya29.user",
        "%6bey=user-key",
        "access%5Ftoken=tok",
        "KEY=user-key",
    ] {
        assert!(
            query_has_google_credential_param(Some(conflict)),
            "{conflict}"
        );
    }
    for ok in [None, Some(""), Some("alt=sse"), Some("apikey=1")] {
        assert!(!query_has_google_credential_param(ok), "{ok:?}");
    }
}

/// Anthropic's swap carrier recognises `sk-ant-oat01-cwp1_…`,
/// `sk-ant-api03-cwp1_…`, and the bare `cwp1_…` form (one-release changeover)
/// by exact length and charset, never by starts-with, while non-Anthropic
/// carriers refuse Anthropic-prefixed placeholders (#5159).
#[test]
fn anthropic_prefixed_placeholders_follow_exact_shape_and_route_scoping() {
    let oauth = format!("sk-ant-oat01-{OURS}");
    let api_key = format!("sk-ant-api03-{OURS}");
    for prefixed in [&oauth, &api_key] {
        let basic = STANDARD.encode(format!("user:{prefixed}"));
        for (name, value) in [
            ("authorization", prefixed.clone()),
            ("authorization", format!("Bearer {prefixed}")),
            ("authorization", format!("bearer {prefixed}")),
            ("authorization", format!("Token {prefixed}")),
            ("authorization", format!("Basic {basic}")),
            ("x-api-key", prefixed.clone()),
        ] {
            assert_eq!(
                placeholder(Presented::of_for(
                    &headers(&[(name, value.clone())]),
                    SwapCarrier::Anthropic,
                ))
                .as_deref(),
                Some(OURS),
                "{name}: {value}"
            );
        }
        // Bare transition form also matches on Anthropic.
        assert_eq!(
            placeholder(Presented::of_for(
                &headers(&[("authorization", format!("Bearer {OURS}"))]),
                SwapCarrier::Anthropic,
            ))
            .as_deref(),
            Some(OURS)
        );
        // Conflict beside another credential header.
        assert!(matches!(
            Presented::of_for(
                &headers(&[
                    ("authorization", format!("Bearer {prefixed}")),
                    ("x-api-key", "sk-ant-users-own-key".to_owned()),
                ]),
                SwapCarrier::Anthropic,
            ),
            Presented::Conflict
        ));
        // Disallowed on x-goog-api-key even on Anthropic.
        assert!(matches!(
            Presented::of_for(
                &headers(&[("x-goog-api-key", prefixed.clone())]),
                SwapCarrier::Anthropic,
            ),
            Presented::DisallowedPlaceholder
        ));
        // Non-Anthropic carriers refuse Anthropic-prefixed placeholders.
        for carrier in [
            SwapCarrier::Standard,
            SwapCarrier::GeminiApiKey,
            SwapCarrier::AntigravityBearer,
        ] {
            for pairs in [
                vec![("authorization", format!("Bearer {prefixed}"))],
                vec![("authorization", format!("Basic {basic}"))],
                vec![("x-api-key", prefixed.clone())],
            ] {
                assert!(
                    matches!(
                        Presented::of_for(&headers(&pairs), carrier),
                        Presented::DisallowedPlaceholder
                    ),
                    "{carrier:?} {pairs:?}"
                );
            }
        }
    }
    // Near-misses and real keys are foreign, never matched by starts-with.
    for pairs in [
        vec![("authorization", format!("Bearer {oauth}x"))],
        vec![("x-api-key", format!("{api_key}x"))],
        vec![("authorization", format!("Bearer sk-ant-ort01-{OURS}"))],
        vec![("authorization", format!("Bearer sk-ant-oat01-{oauth}"))],
        vec![("x-api-key", format!("sk-ant-api03-{}", "A".repeat(48)))],
    ] {
        assert!(
            matches!(
                Presented::of_for(&headers(&pairs), SwapCarrier::Anthropic),
                Presented::Foreign
            ),
            "{pairs:?}"
        );
    }
}

#[test]
fn bedrock_swap_carrier_admits_placeholder_forwards_user_sigv4_and_refuses_conflicts() {
    // 1. Exact placeholder in x-codewire-bedrock-auth triggers swap.
    assert_eq!(
        placeholder(Presented::of_for(
            &headers(&[("x-codewire-bedrock-auth", OURS.to_owned())]),
            SwapCarrier::Bedrock,
        ))
        .as_deref(),
        Some(OURS)
    );

    // 2. User's own AWS SigV4 request (no placeholder) is Foreign -> forwarded untouched.
    assert!(matches!(
        Presented::of_for(
            &headers(&[
                (
                    "authorization",
                    "AWS4-HMAC-SHA256 Credential=AKIAUSEROWNKEY/20261229/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef".to_owned(),
                ),
                ("x-amz-security-token", "user-sts-session-token".to_owned()),
            ]),
            SwapCarrier::Bedrock,
        ),
        Presented::Foreign
    ));

    // 3. Placeholder + Authorization or x-amz-security-token is Conflict (400).
    for conflict_header in [
        (
            "authorization",
            "AWS4-HMAC-SHA256 Credential=AKIAUSER/20261229/us-east-1/bedrock/aws4_request"
                .to_owned(),
        ),
        ("x-amz-security-token", "user-sts-token".to_owned()),
        ("x-api-key", "sk-user-key".to_owned()),
    ] {
        assert!(
            matches!(
                Presented::of_for(
                    &headers(&[
                        ("x-codewire-bedrock-auth", OURS.to_owned()),
                        conflict_header.clone(),
                    ]),
                    SwapCarrier::Bedrock,
                ),
                Presented::Conflict
            ),
            "expected Conflict for {conflict_header:?}"
        );
    }

    // 4. Placeholder in any disallowed header on Bedrock fails closed (400).
    for disallowed in [
        ("authorization", format!("Bearer {OURS}")),
        ("x-api-key", OURS.to_owned()),
        ("x-amz-security-token", OURS.to_owned()),
    ] {
        assert!(
            matches!(
                Presented::of_for(
                    &headers(std::slice::from_ref(&disallowed)),
                    SwapCarrier::Bedrock,
                ),
                Presented::DisallowedPlaceholder
            ),
            "expected DisallowedPlaceholder for {disallowed:?}"
        );
    }

    // 5. Bedrock placeholder header sent to Anthropic or Standard fails closed (400).
    for carrier in [SwapCarrier::Anthropic, SwapCarrier::Standard] {
        assert!(
            matches!(
                Presented::of_for(
                    &headers(&[("x-codewire-bedrock-auth", OURS.to_owned())]),
                    carrier,
                ),
                Presented::DisallowedPlaceholder
            ),
            "expected DisallowedPlaceholder on {carrier:?}"
        );
    }
}

#[tokio::test]
async fn swap_bedrock_oidc_exchanges_minted_jwt_caches_and_clears_on_lease_failure() {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use bytes::Bytes;
    use codewire_access::{
        BEDROCK_AUTH_HEADER, BrokerOperationId, BrokerRouteId, CapabilitySlot, CredentialAuthKind,
        CredentialId, CredentialMetadata, CredentialPlaceholder, CredentialStatus, DerivedGrant,
        EnvironmentId, GrantPermission, GrantProfile, Owner, OwnerId, Placement, ProviderId,
    };
    use futures::stream;
    use http::{HeaderMap, HeaderValue, Method, StatusCode};
    use zeroize::Zeroizing;

    use crate::bedrock_sts::BedrockWebIdentityMaterial;
    use crate::commit_failure::CommitFailure;
    use crate::runtime::{
        BrokerCredentialRefreshRequest, BrokerLeaseError, BrokerLeaseProvider,
        BrokerRefreshAdmission, BrokerRefreshError, BrokerRequestError, BrokerUpstreamError,
        BrokerUpstreamRequest, BrokerUpstreamResponse, BrokerUpstreamTransport, FrontDoorSession,
        OpenAiBroker,
    };
    use crate::{BrokerCredentialLease, CanonicalCodexOAuthBundle};

    struct OidcLease {
        metadata: CredentialMetadata,
        grant: DerivedGrant,
        permission: GrantPermission,
        material: Vec<u8>,
        placeholder: CredentialPlaceholder,
    }

    impl BrokerCredentialLease for OidcLease {
        fn credential_metadata(&self) -> &CredentialMetadata {
            &self.metadata
        }
        fn grant(&self) -> &DerivedGrant {
            &self.grant
        }
        fn permission(&self) -> &GrantPermission {
            &self.permission
        }
        fn material_generation(&self) -> u64 {
            1
        }
        fn with_material<T>(self, operation: impl FnOnce(&[u8]) -> T) -> T {
            operation(&self.material)
        }
        fn placeholder(&self) -> Option<&CredentialPlaceholder> {
            Some(&self.placeholder)
        }
    }

    struct MockOidcLeases {
        revoked: Arc<AtomicBool>,
        mint_calls: Arc<AtomicUsize>,
        placeholder: CredentialPlaceholder,
    }

    #[async_trait]
    impl BrokerLeaseProvider for MockOidcLeases {
        type Lease = OidcLease;
        type RefreshReservation = ();
        type StartedRefresh = ();

        async fn lease_operation(
            &self,
            _request_id: uuid::Uuid,
            _slot: CapabilitySlot,
            operation: BrokerOperationId,
            route: BrokerRouteId,
        ) -> Result<Self::Lease, BrokerLeaseError> {
            if self.revoked.load(Ordering::SeqCst) {
                return Err(BrokerLeaseError::Denied);
            }
            let cred_id = CredentialId::parse("cred-bedrock-oidc-swap").unwrap();
            let permission = GrantPermission { operation, route };
            let config = BedrockWebIdentityMaterial {
                role_arn: "arn:aws:iam::123456789012:role/codewire-bedrock".into(),
                session_duration_seconds: 900,
            };
            Ok(OidcLease {
                metadata: CredentialMetadata {
                    id: cred_id.clone(),
                    placement: Placement::Platform,
                    owner: Owner::User(OwnerId::parse("user-1").unwrap()),
                    provider: ProviderId::parse("anthropic").unwrap(),
                    authentication_kind: CredentialAuthKind::AwsWebIdentity,
                    display_name: "work-bedrock-oidc".into(),
                    account_hint: Some("us-east-1".into()),
                    ssh_public_key: None,
                    registry_binding: None,
                    bound_binding: None,
                    status: CredentialStatus::Active,
                    expires_at_unix: None,
                    revocation_generation: 1,
                },
                grant: DerivedGrant {
                    environment_id: EnvironmentId::parse("env-bedrock-1").unwrap(),
                    environment_generation: 1,
                    profile: Some(GrantProfile {
                        id: codewire_access::AccessProfileId::parse("prof-1").unwrap(),
                        revision: 1,
                    }),
                    capability_slot: CapabilitySlot::anthropic(),
                    credential_id: cred_id,
                    credential_revocation_generation: 1,
                    expires_at_unix: None,
                    permissions: BTreeSet::from([permission.clone()]),
                },
                permission,
                material: config.to_json_bytes().unwrap(),
                placeholder: self.placeholder.clone(),
            })
        }

        async fn mint_bedrock_web_identity_token(
            &self,
            _credential_id: &CredentialId,
            _environment_id: &EnvironmentId,
        ) -> Result<Zeroizing<String>, BrokerLeaseError> {
            self.mint_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Zeroizing::new(
                "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJzcGlmZmU6Ly9zYW5kYm94ZXMuY29kZXdpcmUuc2gvb3JnL29yZy0xL2NyZWRlbnRpYWwvY3JlZC0xIn0.sig"
                    .to_owned(),
            ))
        }

        async fn begin_credential_refresh(
            &self,
            _request: BrokerCredentialRefreshRequest,
        ) -> Result<BrokerRefreshAdmission<Self::RefreshReservation>, BrokerRefreshError> {
            Err(BrokerRefreshError::Denied)
        }

        async fn start_credential_refresh(
            &self,
            _reservation: Self::RefreshReservation,
        ) -> Result<Self::StartedRefresh, BrokerRefreshError> {
            Err(BrokerRefreshError::Denied)
        }

        async fn commit_credential_refresh(
            &self,
            _permit: Self::StartedRefresh,
            _material: CanonicalCodexOAuthBundle,
        ) -> Result<(), CommitFailure<Self::StartedRefresh>> {
            Ok(())
        }

        async fn abort_credential_refresh(
            &self,
            _reservation: Self::RefreshReservation,
        ) -> Result<(), BrokerRefreshError> {
            Ok(())
        }

        async fn fail_credential_refresh(
            &self,
            _permit: Self::StartedRefresh,
        ) -> Result<(), BrokerRefreshError> {
            Ok(())
        }

        async fn wait_for_active_operations(&self) -> Result<(), BrokerRefreshError> {
            Ok(())
        }
    }

    struct DualTransport {
        sts_calls: Arc<AtomicUsize>,
        bedrock_calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl BrokerUpstreamTransport for DualTransport {
        async fn execute(
            &self,
            request: BrokerUpstreamRequest,
        ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
            let (_method, target, headers, _body) = request.into_parts();
            if target.host_str() == Some("sts.us-east-1.amazonaws.com") {
                self.sts_calls.fetch_add(1, Ordering::SeqCst);
                let xml = br#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <Credentials>
      <AccessKeyId>ASIAIOSFODNN7EXAMPLE</AccessKeyId>
      <SecretAccessKey>wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY</SecretAccessKey>
      <SessionToken>FwoGZXIvYXdzEBYaDExampleSessionToken1234567890==</SessionToken>
      <Expiration>2099-01-01T00:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>"#;
                let payload = Bytes::from_static(xml);
                return Ok(BrokerUpstreamResponse::new(
                    StatusCode::OK,
                    HeaderMap::new(),
                    Box::pin(stream::once(async move { Ok(payload) })),
                ));
            }
            assert_eq!(
                target.host_str(),
                Some("bedrock-runtime.us-east-1.amazonaws.com")
            );
            assert!(!headers.contains_key(BEDROCK_AUTH_HEADER));
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .expect("SigV4 authorization header");
            assert!(auth.contains("/us-east-1/bedrock/aws4_request,"));
            assert_eq!(
                headers
                    .get("x-amz-security-token")
                    .and_then(|v| v.to_str().ok()),
                Some("FwoGZXIvYXdzEBYaDExampleSessionToken1234567890==")
            );
            self.bedrock_calls.fetch_add(1, Ordering::SeqCst);
            let payload = Bytes::from_static(br#"{"ok":true}"#);
            Ok(BrokerUpstreamResponse::new(
                StatusCode::OK,
                HeaderMap::new(),
                Box::pin(stream::once(async move { Ok(payload) })),
            ))
        }
    }

    let placeholder = CredentialPlaceholder::parse(OURS).unwrap();
    let revoked = Arc::new(AtomicBool::new(false));
    let mint_calls = Arc::new(AtomicUsize::new(0));
    let sts_calls = Arc::new(AtomicUsize::new(0));
    let bedrock_calls = Arc::new(AtomicUsize::new(0));

    let broker = OpenAiBroker::new(
        MockOidcLeases {
            revoked: Arc::clone(&revoked),
            mint_calls: Arc::clone(&mint_calls),
            placeholder: placeholder.clone(),
        },
        DualTransport {
            sts_calls: Arc::clone(&sts_calls),
            bedrock_calls: Arc::clone(&bedrock_calls),
        },
    )
    .unwrap();
    let session = FrontDoorSession::default();

    let make_req = || {
        let mut headers = HeaderMap::new();
        headers.insert(
            BEDROCK_AUTH_HEADER,
            HeaderValue::from_str(placeholder.as_str()).unwrap(),
        );
        crate::runtime::guest_request::ValidatedGuestRequest {
            request_id: uuid::Uuid::new_v4(),
            slot: CapabilitySlot::anthropic(),
            route: BrokerRouteId::parse(crate::bedrock::ROUTE).unwrap(),
            method: Method::POST,
            path: "/model/us.anthropic.claude-sonnet-4-20250514-v1:0/invoke".into(),
            query: None,
            headers,
            body: br#"{"max_tokens":16}"#.to_vec(),
            intercepted_host: None,
            routed: None,
            bound: None,
        }
    };

    // 1. Cold request mints OIDC JWT, exchanges via STS, caches, and signs Bedrock.
    let resp1 = broker
        .execute_bedrock_swap(
            "bedrock-runtime.us-east-1.amazonaws.com",
            make_req(),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(mint_calls.load(Ordering::SeqCst), 1);
    assert_eq!(sts_calls.load(Ordering::SeqCst), 1);
    assert_eq!(bedrock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(session.aws_sts.len(), 1);

    // 2. Second request reuses cached STS creds without another mint or STS call.
    let resp2 = broker
        .execute_bedrock_swap(
            "bedrock-runtime.us-east-1.amazonaws.com",
            make_req(),
            &session,
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(mint_calls.load(Ordering::SeqCst), 1);
    assert_eq!(sts_calls.load(Ordering::SeqCst), 1);
    assert_eq!(bedrock_calls.load(Ordering::SeqCst), 2);
    assert_eq!(session.aws_sts.len(), 1);

    // 3. Revocation (lease_operation returns Denied) immediately evicts and
    //    zeroizes session.aws_sts.
    revoked.store(true, Ordering::SeqCst);
    let err = broker
        .execute_bedrock_swap(
            "bedrock-runtime.us-east-1.amazonaws.com",
            make_req(),
            &session,
        )
        .await
        .err();
    assert_eq!(err, Some(BrokerRequestError::Denied));
    assert_eq!(session.aws_sts.len(), 0);
}
