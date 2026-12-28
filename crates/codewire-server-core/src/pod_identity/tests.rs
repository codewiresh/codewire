use std::collections::{BTreeMap, VecDeque};
use std::error::Error as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::HeaderValue;
use k8s_openapi::api::authentication::v1::UserInfo;
use tokio::sync::Notify;

use super::*;

const PURPOSES: [PodIdentityPurpose; 9] = [
    PodIdentityPurpose::CredentialRelay,
    PodIdentityPurpose::CredentialWorkspace,
    PodIdentityPurpose::WorkspaceBinding,
    PodIdentityPurpose::SandboxApiProxy,
    PodIdentityPurpose::Egress,
    PodIdentityPurpose::MetalWorkerImagePull,
    PodIdentityPurpose::EgressNode,
    PodIdentityPurpose::CredentialService,
    PodIdentityPurpose::Coordinator,
];
const CANARY: &str = "synthetic-sensitive-pod-token-canary";

struct FakeReviewer {
    requests: Mutex<Vec<TokenReviewSpec>>,
    replies: Mutex<VecDeque<Result<TokenReview, PodIdentityError>>>,
}

impl FakeReviewer {
    fn reply(reply: Result<TokenReview, PodIdentityError>) -> Arc<Self> {
        Arc::new(Self {
            requests: Mutex::new(Vec::new()),
            replies: Mutex::new(VecDeque::from([reply])),
        })
    }

    fn status(status: TokenReviewStatus) -> Arc<Self> {
        Self::reply(Ok(TokenReview {
            status: Some(status),
            ..Default::default()
        }))
    }
}

#[async_trait]
impl TokenReviewer for FakeReviewer {
    async fn review(&self, request: &TokenReview) -> Result<TokenReview, PodIdentityError> {
        self.requests.lock().unwrap().push(request.spec.clone());
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(PodIdentityError::Unavailable))
    }
}

fn status(purpose: PodIdentityPurpose) -> TokenReviewStatus {
    TokenReviewStatus {
        authenticated: Some(true),
        audiences: Some(vec![purpose.audience().into()]),
        user: Some(UserInfo {
            username: Some(format!(
                "system:serviceaccount:runtime:{}",
                purpose.service_account()
            )),
            extra: Some(BTreeMap::from([
                (POD_NAME_EXTRA.into(), vec!["workspace-pod".into()]),
                (
                    POD_UID_EXTRA.into(),
                    vec!["7e7b20f6-0bd2-4f11-8b16-9c239851eb52".into()],
                ),
            ])),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn token(payload: &str) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#),
        URL_SAFE_NO_PAD.encode(payload),
        URL_SAFE_NO_PAD.encode(CANARY)
    )
}

fn future_token() -> String {
    token(&format!(r#"{{"exp":{}}}"#, unix_now().unwrap() + 600))
}

fn headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    headers
}

#[tokio::test]
async fn fixed_purposes_are_pairwise_separated_and_record_exact_review_input() {
    let exp = unix_now().unwrap() + 600;
    let token = token(&format!(r#"{{"exp":{exp}}}"#));
    for purpose in PURPOSES {
        for reviewed_purpose in PURPOSES {
            let reviewer = FakeReviewer::status(status(reviewed_purpose));
            let verifier = KubernetesPodIdentityVerifier::for_test(reviewer.clone(), purpose);
            let result = verifier.authenticate(&headers(&token)).await;
            if purpose != reviewed_purpose {
                assert_eq!(result, Err(PodIdentityError::Unauthenticated));
            } else {
                let identity = result.unwrap();
                assert_eq!(identity.namespace(), "runtime");
                assert_eq!(identity.pod_name(), "workspace-pod");
                assert_eq!(identity.pod_uid(), "7e7b20f6-0bd2-4f11-8b16-9c239851eb52");
                assert_eq!(identity.purpose(), purpose);
                assert_eq!(identity.expires_at_unix(), exp);
                assert!(!format!("{identity:?}").contains(CANARY));
            }
            let requests = reviewer.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(
                requests[0].audiences.as_deref(),
                Some(&[purpose.audience().to_owned()][..])
            );
            assert_eq!(requests[0].token.as_str(), token.as_str());
        }
    }
}

#[tokio::test]
async fn duplicate_noncanonical_and_oversize_bearers_never_reach_review() {
    let purpose = PodIdentityPurpose::CredentialWorkspace;
    let reviewer = FakeReviewer::status(status(purpose));
    let verifier = KubernetesPodIdentityVerifier::for_test(reviewer.clone(), purpose);
    let mut duplicate = headers(&future_token());
    duplicate.append(AUTHORIZATION, HeaderValue::from_static("Bearer second"));
    let mut basic = HeaderMap::new();
    basic.insert(AUTHORIZATION, HeaderValue::from_static("Basic synthetic"));
    for invalid in [
        HeaderMap::new(),
        headers(""),
        headers("two words"),
        headers("tab\there"),
        headers(&"a".repeat(MAX_TOKEN_BYTES + 1)),
        duplicate,
        basic,
    ] {
        assert_eq!(
            verifier.authenticate(&invalid).await,
            Err(PodIdentityError::Unauthenticated)
        );
    }
    assert!(reviewer.requests.lock().unwrap().is_empty());
}

#[test]
fn pre_review_filter_discards_garbage_without_authenticating() {
    // A well-formed future-dated compact JWS passes the filter; it is still
    // unauthenticated until TokenReview accepts it.
    assert_eq!(pre_review_bearer_filter(&headers(&future_token())), Ok(()));
    let now = unix_now().unwrap();
    let mut duplicate = headers(&future_token());
    duplicate.append(AUTHORIZATION, HeaderValue::from_static("Bearer second"));
    for invalid in [
        HeaderMap::new(),
        headers(""),
        headers("opaque-codewire-oauth-bearer"),
        headers("a.b"),
        headers(&format!("{}.extra", future_token())),
        headers(&format!(".{}", future_token().split_once('.').unwrap().1)),
        headers(&future_token().replacen('.', "*.", 1)),
        headers(&future_token().replace(&URL_SAFE_NO_PAD.encode(CANARY), "c2l=")),
        headers(&token(&format!(r#"{{"exp":{now}}}"#))),
        headers(&token(r#"{"exp":1}"#)),
        headers(&token("{}")),
        headers(&token(CANARY)),
        headers(&"a".repeat(MAX_TOKEN_BYTES + 1)),
        duplicate,
    ] {
        assert_eq!(
            pre_review_bearer_filter(&invalid),
            Err(PodIdentityError::Unauthenticated)
        );
    }
}

#[tokio::test]
async fn review_authentication_and_single_exact_audience_are_mandatory() {
    let purpose = PodIdentityPurpose::CredentialRelay;
    for mutate in [
        |s: &mut TokenReviewStatus| s.authenticated = None,
        |s: &mut TokenReviewStatus| s.authenticated = Some(false),
        |s: &mut TokenReviewStatus| s.audiences = None,
        |s: &mut TokenReviewStatus| s.audiences = Some(Vec::new()),
        |s: &mut TokenReviewStatus| {
            s.audiences = Some(vec![
                CREDENTIAL_RELAY_TOKEN_AUDIENCE.into(),
                CREDENTIAL_RELAY_TOKEN_AUDIENCE.into(),
            ])
        },
        |s: &mut TokenReviewStatus| s.error = Some(CANARY.into()),
        |s: &mut TokenReviewStatus| s.user = None,
        |s: &mut TokenReviewStatus| s.user.as_mut().unwrap().username = None,
    ] {
        let mut reviewed = status(purpose);
        mutate(&mut reviewed);
        let verifier =
            KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(reviewed), purpose);
        assert_eq!(
            verifier.authenticate(&headers(&future_token())).await,
            Err(PodIdentityError::Unauthenticated)
        );
    }
}

/// The relay purpose belongs to orchestration's account alone: a workspace or
/// gateway Pod (the sandbox account) presenting the relay audience is refused,
/// and orchestration cannot present a workspace purpose.
#[tokio::test]
async fn the_credential_relay_is_only_orchestrations_service_account() {
    let relay = PodIdentityPurpose::CredentialRelay;
    assert_eq!(relay.service_account(), "codewire-orchestration");
    let mut sandbox = status(relay);
    sandbox.user.as_mut().unwrap().username = Some(format!(
        "system:serviceaccount:runtime:{}",
        SANDBOX_SERVICE_ACCOUNT
    ));
    assert_eq!(
        KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(sandbox), relay)
            .authenticate(&headers(&future_token()))
            .await,
        Err(PodIdentityError::PermissionDenied)
    );
    for purpose in [
        PodIdentityPurpose::CredentialWorkspace,
        PodIdentityPurpose::WorkspaceBinding,
    ] {
        let mut orchestration = status(purpose);
        orchestration.user.as_mut().unwrap().username = Some(format!(
            "system:serviceaccount:runtime:{}",
            relay.service_account()
        ));
        assert_eq!(
            KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(orchestration), purpose)
                .authenticate(&headers(&future_token()))
                .await,
            Err(PodIdentityError::PermissionDenied)
        );
    }
}

#[tokio::test]
async fn the_egress_node_is_only_cw_egress_service_account_and_a_sandbox_cannot_present_it() {
    let node = PodIdentityPurpose::EgressNode;
    assert_eq!(node.service_account(), "codewire-egress");
    // A guest reading its own projected token cannot call EgressService as
    // cw-egress, whatever audience its token was projected for.
    let mut sandbox = status(node);
    sandbox.user.as_mut().unwrap().username = Some(format!(
        "system:serviceaccount:runtime:{}",
        SANDBOX_SERVICE_ACCOUNT
    ));
    assert_eq!(
        KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(sandbox), node)
            .authenticate(&headers(&future_token()))
            .await,
        Err(PodIdentityError::PermissionDenied)
    );
    // And cw-egress cannot present a guest's egress purpose.
    let mut egress_node = status(PodIdentityPurpose::Egress);
    egress_node.user.as_mut().unwrap().username = Some(format!(
        "system:serviceaccount:runtime:{}",
        node.service_account()
    ));
    assert_eq!(
        KubernetesPodIdentityVerifier::for_test(
            FakeReviewer::status(egress_node),
            PodIdentityPurpose::Egress
        )
        .authenticate(&headers(&future_token()))
        .await,
        Err(PodIdentityError::PermissionDenied)
    );
}

#[tokio::test]
async fn metal_worker_image_pull_purpose_is_strictly_scoped_to_cw_metal_worker() {
    let purpose = PodIdentityPurpose::MetalWorkerImagePull;
    assert_eq!(purpose.service_account(), METAL_WORKER_SERVICE_ACCOUNT);
    assert_eq!(purpose.audience(), METAL_WORKER_IMAGE_PULL_TOKEN_AUDIENCE);
    assert!(
        KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(status(purpose)), purpose)
            .authenticate_token_in(&future_token(), "runtime")
            .await
            .is_ok()
    );
    // A sandbox token cannot present MetalWorkerImagePull.
    let mut sandbox = status(purpose);
    sandbox.user.as_mut().unwrap().username = Some(format!(
        "system:serviceaccount:runtime:{}",
        SANDBOX_SERVICE_ACCOUNT
    ));
    assert_eq!(
        KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(sandbox), purpose)
            .authenticate_token_in(&future_token(), "runtime")
            .await,
        Err(PodIdentityError::PermissionDenied)
    );
    // And cw-metal-worker cannot present a guest's workload Egress purpose.
    let mut metal_as_guest = status(PodIdentityPurpose::Egress);
    metal_as_guest.user.as_mut().unwrap().username = Some(format!(
        "system:serviceaccount:runtime:{}",
        METAL_WORKER_SERVICE_ACCOUNT
    ));
    assert_eq!(
        KubernetesPodIdentityVerifier::for_test(
            FakeReviewer::status(metal_as_guest),
            PodIdentityPurpose::Egress
        )
        .authenticate_token_in(&future_token(), "runtime")
        .await,
        Err(PodIdentityError::PermissionDenied)
    );
}

#[tokio::test]
async fn only_the_credential_service_account_reports_credential_uses() {
    let purpose = PodIdentityPurpose::CredentialService;
    assert_eq!(purpose.service_account(), "codewire-credential-service");
    let verify =
        |status| KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(status), purpose);
    assert!(
        verify(status(purpose))
            .authenticate_in(&headers(&future_token()), "runtime")
            .await
            .is_ok()
    );
    // Orchestration itself, cw-egress or a Sandbox holding a token for this
    // audience is not the credential service.
    for account in [
        CREDENTIAL_RELAY_SERVICE_ACCOUNT,
        EGRESS_NODE_SERVICE_ACCOUNT,
        SANDBOX_SERVICE_ACCOUNT,
    ] {
        let mut other = status(purpose);
        other.user.as_mut().unwrap().username =
            Some(format!("system:serviceaccount:runtime:{account}"));
        assert_eq!(
            verify(other)
                .authenticate_in(&headers(&future_token()), "runtime")
                .await,
            Err(PodIdentityError::PermissionDenied)
        );
    }
    // The credential service's token for its relay purpose is not this one.
    let mut relay_audience = status(purpose);
    relay_audience.audiences = Some(vec![CREDENTIAL_RELAY_TOKEN_AUDIENCE.into()]);
    assert_eq!(
        verify(relay_audience)
            .authenticate_in(&headers(&future_token()), "runtime")
            .await,
        Err(PodIdentityError::Unauthenticated)
    );
}

#[tokio::test]
async fn only_the_coordinator_account_reports_coordinator_access() {
    let purpose = PodIdentityPurpose::Coordinator;
    assert_eq!(purpose.service_account(), "codewire-coordinator");
    let verify =
        |status| KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(status), purpose);
    assert!(
        verify(status(purpose))
            .authenticate_in(&headers(&future_token()), "runtime")
            .await
            .is_ok()
    );
    for account in [
        CREDENTIAL_SERVICE_SERVICE_ACCOUNT,
        CREDENTIAL_RELAY_SERVICE_ACCOUNT,
        EGRESS_NODE_SERVICE_ACCOUNT,
        SANDBOX_SERVICE_ACCOUNT,
    ] {
        let mut other = status(purpose);
        other.user.as_mut().unwrap().username =
            Some(format!("system:serviceaccount:runtime:{account}"));
        assert_eq!(
            verify(other)
                .authenticate_in(&headers(&future_token()), "runtime")
                .await,
            Err(PodIdentityError::PermissionDenied)
        );
    }
    let mut other_audience = status(purpose);
    other_audience.audiences = Some(vec![CREDENTIAL_SERVICE_TOKEN_AUDIENCE.into()]);
    assert_eq!(
        verify(other_audience)
            .authenticate_in(&headers(&future_token()), "runtime")
            .await,
        Err(PodIdentityError::Unauthenticated)
    );
}

#[tokio::test]
async fn a_pinned_namespace_refuses_a_pod_anywhere_else() {
    let purpose = PodIdentityPurpose::EgressNode;
    let verifier =
        || KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(status(purpose)), purpose);
    let token = future_token();
    assert!(
        verifier()
            .authenticate_in(&headers(&token), "runtime")
            .await
            .is_ok()
    );
    assert!(
        verifier()
            .authenticate_token_in(&token, "runtime")
            .await
            .is_ok()
    );
    for other in ["elsewhere", ""] {
        assert_eq!(
            verifier().authenticate_in(&headers(&token), other).await,
            Err(PodIdentityError::PermissionDenied)
        );
        assert_eq!(
            verifier().authenticate_token_in(&token, other).await,
            Err(PodIdentityError::PermissionDenied)
        );
    }
}

#[tokio::test]
async fn a_body_token_is_reviewed_exactly_as_a_bearer_is() {
    let purpose = PodIdentityPurpose::Egress;
    let token = future_token();
    let reviewer = FakeReviewer::status(status(purpose));
    let verifier = KubernetesPodIdentityVerifier::for_test(reviewer.clone(), purpose);
    let identity = verifier.authenticate_token(&token).await.unwrap();
    assert_eq!(identity.purpose(), purpose);
    assert_eq!(
        reviewer.requests.lock().unwrap()[0].token.as_str(),
        token.as_str()
    );

    for garbage in ["", " leading", "trailing ", "two\nlines"] {
        let reviewer = FakeReviewer::status(status(purpose));
        let verifier = KubernetesPodIdentityVerifier::for_test(reviewer.clone(), purpose);
        assert_eq!(
            verifier.authenticate_token(garbage).await,
            Err(PodIdentityError::Unauthenticated)
        );
        assert!(
            reviewer.requests.lock().unwrap().is_empty(),
            "{garbage:?} reached review"
        );
    }
}

#[tokio::test]
async fn service_account_and_pod_coordinates_cannot_be_selected_by_the_caller() {
    let purpose = PodIdentityPurpose::WorkspaceBinding;
    for username in [
        "system:serviceaccount:runtime:other",
        "system:serviceaccount::codewire-sandbox",
        "system:serviceaccount:bad:namespace:codewire-sandbox",
        "runtime:codewire-sandbox",
    ] {
        let mut reviewed = status(purpose);
        reviewed.user.as_mut().unwrap().username = Some(username.into());
        assert_eq!(
            KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(reviewed), purpose)
                .authenticate(&headers(&future_token()))
                .await,
            Err(PodIdentityError::PermissionDenied)
        );
    }
    for key in [POD_NAME_EXTRA, POD_UID_EXTRA] {
        for values in [
            None,
            Some(vec![]),
            Some(vec!["one".into(), "two".into()]),
            Some(vec!["".into()]),
            Some(vec!["bad value".into()]),
            Some(vec!["a".repeat(254)]),
        ] {
            let mut reviewed = status(purpose);
            let extra = reviewed.user.as_mut().unwrap().extra.as_mut().unwrap();
            if let Some(values) = values {
                extra.insert(key.into(), values);
            } else {
                extra.remove(key);
            }
            assert_eq!(
                KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(reviewed), purpose)
                    .authenticate(&headers(&future_token()))
                    .await,
                Err(PodIdentityError::PermissionDenied)
            );
        }
    }
}

#[tokio::test]
async fn only_the_exact_reviewed_request_supplies_expiry_not_echo_or_payload_coordinates() {
    let purpose = PodIdentityPurpose::CredentialWorkspace;
    let exp = unix_now().unwrap() + 300;
    let original = token(&format!(
        r#"{{"exp":{exp},"pod_name":"attacker","namespace":"attacker"}}"#
    ));
    let reviewer = FakeReviewer::reply(Ok(TokenReview {
        spec: TokenReviewSpec {
            token: token(r#"{"exp":9999999999}"#),
            audiences: None,
        },
        status: Some(status(purpose)),
        ..Default::default()
    }));
    let identity = KubernetesPodIdentityVerifier::for_test(reviewer, purpose)
        .authenticate(&headers(&original))
        .await
        .unwrap();
    assert_eq!(identity.expires_at_unix(), exp);
    assert_eq!(identity.namespace(), "runtime");
    assert_eq!(identity.pod_name(), "workspace-pod");
}

#[tokio::test]
async fn authenticated_review_still_requires_strict_future_original_expiry() {
    let purpose = PodIdentityPurpose::CredentialWorkspace;
    let now = unix_now().unwrap();
    for payload in [
        "{}".to_owned(),
        r#"{"exp":null}"#.into(),
        r#"{"exp":"9999999999"}"#.into(),
        r#"{"exp":true}"#.into(),
        r#"{"exp":1.5}"#.into(),
        r#"{"exp":-1}"#.into(),
        r#"{"exp":0}"#.into(),
        format!(r#"{{"exp":{now}}}"#),
        r#"{"exp":18446744073709551615}"#.into(),
        r#"{"exp":18446744073709551616}"#.into(),
        r#"{"exp":9999999999,"exp":9999999999}"#.into(),
        CANARY.into(),
    ] {
        let verifier =
            KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(status(purpose)), purpose);
        assert_eq!(
            verifier.authenticate(&headers(&token(&payload))).await,
            Err(PodIdentityError::Unauthenticated)
        );
    }
}

#[tokio::test]
async fn padded_noncanonical_and_malformed_jwt_payloads_are_rejected() {
    let purpose = PodIdentityPurpose::CredentialRelay;
    let encoded = URL_SAFE_NO_PAD.encode(br#"{"exp":9999999999}"#);
    // Alter only unused final bits of an otherwise valid JSON payload. A lax
    // base64 decoder would yield the same bytes; the canonical decoder rejects it.
    let mut noncanonical = URL_SAFE_NO_PAD.encode(br#"{"exp":9999999999} "#);
    let last = noncanonical.pop().unwrap() as u8;
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let index = alphabet.iter().position(|value| *value == last).unwrap();
    noncanonical.push(char::from(alphabet[index + 1]));
    for invalid in [
        "opaque-codewire-oauth-bearer".to_owned(),
        "a.b".into(),
        "a.b.c.d".into(),
        ".e30.c2ln".into(),
        "e30..c2ln".into(),
        "e30.e30.".into(),
        format!("e30.{encoded}=.c2ln"),
        format!("e30.{noncanonical}.c2ln"),
        "e30._x.c2ln".into(),
        "e30.***.c2ln".into(),
    ] {
        let verifier =
            KubernetesPodIdentityVerifier::for_test(FakeReviewer::status(status(purpose)), purpose);
        assert_eq!(
            verifier.authenticate(&headers(&invalid)).await,
            Err(PodIdentityError::Unauthenticated)
        );
    }
}

#[tokio::test]
async fn unauthenticated_payload_never_supplies_identity_or_expiry() {
    let purpose = PodIdentityPurpose::CredentialWorkspace;
    let reviewer = FakeReviewer::reply(Err(PodIdentityError::Unavailable));
    let result = KubernetesPodIdentityVerifier::for_test(reviewer.clone(), purpose)
        .authenticate(&headers("malformed-but-bounded"))
        .await;
    assert_eq!(result, Err(PodIdentityError::Unavailable));
    assert_eq!(reviewer.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn missing_client_status_and_review_failures_are_closed() {
    let purpose = PodIdentityPurpose::WorkspaceBinding;
    let token = future_token();
    assert_eq!(
        KubernetesPodIdentityVerifier::new(None, purpose)
            .authenticate(&headers(&token))
            .await,
        Err(PodIdentityError::Unavailable)
    );
    for (reply, expected) in [
        (
            Err(PodIdentityError::Unavailable),
            PodIdentityError::Unavailable,
        ),
        (
            Ok(TokenReview::default()),
            PodIdentityError::Unauthenticated,
        ),
    ] {
        assert_eq!(
            KubernetesPodIdentityVerifier::for_test(FakeReviewer::reply(reply), purpose)
                .authenticate(&headers(&token))
                .await,
            Err(expected)
        );
    }
}

#[derive(Default)]
struct PendingReviewer {
    entered: Notify,
    dropped: AtomicBool,
}

struct PendingReviewGuard<'a>(&'a AtomicBool);
impl Drop for PendingReviewGuard<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl TokenReviewer for PendingReviewer {
    async fn review(&self, _: &TokenReview) -> Result<TokenReview, PodIdentityError> {
        let _guard = PendingReviewGuard(&self.dropped);
        self.entered.notify_one();
        std::future::pending().await
    }
}

#[tokio::test]
async fn review_timeout_and_request_cancellation_leave_no_detached_review() {
    let reviewer = Arc::new(PendingReviewer::default());
    let mut verifier = KubernetesPodIdentityVerifier::for_test(
        reviewer.clone(),
        PodIdentityPurpose::WorkspaceBinding,
    );
    verifier.timeout = Duration::from_millis(1);
    assert_eq!(
        verifier.authenticate(&headers(&future_token())).await,
        Err(PodIdentityError::Unavailable)
    );
    assert!(reviewer.dropped.load(Ordering::SeqCst));
    let reviewer = Arc::new(PendingReviewer::default());
    let verifier = KubernetesPodIdentityVerifier::for_test(
        reviewer.clone(),
        PodIdentityPurpose::CredentialRelay,
    );
    let request =
        tokio::spawn(async move { verifier.authenticate(&headers(&future_token())).await });
    tokio::time::timeout(Duration::from_secs(1), reviewer.entered.notified())
        .await
        .unwrap();
    request.abort();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), request)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled()
    );
    assert!(reviewer.dropped.load(Ordering::SeqCst));
}

#[test]
fn expiry_boundary_is_checked_without_inventing_a_projection_lifetime() {
    let token = token(r#"{"exp":2000}"#);
    assert_eq!(reviewed_expiry(&token, 1), Ok(2000));
    assert_eq!(reviewed_expiry(&token, 1999), Ok(2000));
    assert_eq!(
        reviewed_expiry(&token, 2000),
        Err(PodIdentityError::Unauthenticated)
    );
    assert_eq!(
        reviewed_expiry(&token, 2001),
        Err(PodIdentityError::Unauthenticated)
    );
}

#[test]
fn token_review_owner_clears_request_and_echo_tokens() {
    for original in [CANARY.to_owned(), future_token()] {
        let mut owned = SensitiveReview(TokenReview {
            spec: TokenReviewSpec {
                token: original,
                audiences: None,
            },
            ..Default::default()
        });
        // This same zeroization runs from Drop on every return and cancellation.
        owned.zeroize();
        assert_eq!(owned.0.spec.token.as_str(), "");
    }
}

#[test]
fn identity_errors_are_value_blind_and_have_no_source() {
    for error in [
        PodIdentityError::Unauthenticated,
        PodIdentityError::PermissionDenied,
        PodIdentityError::Unavailable,
    ] {
        assert!(error.source().is_none());
        assert!(!error.to_string().contains(CANARY));
        assert!(!format!("{error:?}").contains(CANARY));
    }
}

#[test]
fn token_digests_are_audience_bound_and_reject_malformed_or_expired_tokens() {
    let valid = future_token();
    let hdrs = headers(&valid);
    let bind_digest = bearer_token_digest(&hdrs, PodIdentityPurpose::WorkspaceBinding).unwrap();
    let exact_bind_digest =
        exact_token_digest(&valid, PodIdentityPurpose::WorkspaceBinding).unwrap();
    assert_eq!(bind_digest, exact_bind_digest);

    let egress_digest = exact_token_digest(&valid, PodIdentityPurpose::Egress).unwrap();
    assert_ne!(
        bind_digest, egress_digest,
        "identical token under different audiences must produce distinct digests"
    );

    let expired = token(r#"{"exp":1}"#);
    assert_eq!(
        bearer_token_digest(&headers(&expired), PodIdentityPurpose::WorkspaceBinding),
        Err(PodIdentityError::Unauthenticated)
    );
    assert_eq!(
        exact_token_digest(&expired, PodIdentityPurpose::Egress),
        Err(PodIdentityError::Unauthenticated)
    );
    assert_eq!(
        exact_token_digest("not-a-jwt", PodIdentityPurpose::Egress),
        Err(PodIdentityError::Unauthenticated)
    );
}

fn sa_status(username: &str, audience: &str) -> TokenReviewStatus {
    TokenReviewStatus {
        authenticated: Some(true),
        audiences: Some(vec![audience.into()]),
        user: Some(UserInfo {
            username: Some(username.into()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn short_lived_token(ttl_secs: u64) -> String {
    let exp = unix_now().unwrap() + ttl_secs;
    token(&format!(r#"{{"exp":{exp}}}"#))
}

#[tokio::test]
async fn service_account_verifier_accepts_exact_sa_and_audience_without_pod_extra() {
    let expected = "system:serviceaccount:prod:codewire-node-maintenance";
    let reviewer = FakeReviewer::status(sa_status(expected, NODE_MAINTENANCE_TOKEN_AUDIENCE));
    let verifier = KubernetesServiceAccountVerifier::for_test(
        reviewer.clone(),
        expected,
        NODE_MAINTENANCE_TOKEN_AUDIENCE,
    );
    let jwt = short_lived_token(900);
    let identity = verifier.authenticate(&headers(&jwt)).await.unwrap();
    assert_eq!(identity.username(), expected);
    assert_eq!(identity.namespace(), "prod");
    assert_eq!(identity.service_account(), "codewire-node-maintenance");
    assert!(identity.expires_at_unix() > unix_now().unwrap());

    let requests = reviewer.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].audiences.as_deref(),
        Some(&[NODE_MAINTENANCE_TOKEN_AUDIENCE.to_owned()][..])
    );
    assert_eq!(requests[0].token, jwt);
}

#[tokio::test]
async fn service_account_verifier_rejects_wrong_audience_wrong_sa_error_and_unauthenticated() {
    let expected = "system:serviceaccount:prod:codewire-node-maintenance";
    let jwt = short_lived_token(900);

    // Wrong service account (different namespace or different name) -> PermissionDenied.
    for wrong_sa in [
        "system:serviceaccount:dev:codewire-node-maintenance",
        "system:serviceaccount:prod:codewire-orchestration",
        "system:serviceaccount:prod:other",
        "admin-user",
    ] {
        let reviewer = FakeReviewer::status(sa_status(wrong_sa, NODE_MAINTENANCE_TOKEN_AUDIENCE));
        let verifier = KubernetesServiceAccountVerifier::for_test(
            reviewer,
            expected,
            NODE_MAINTENANCE_TOKEN_AUDIENCE,
        );
        assert_eq!(
            verifier.authenticate(&headers(&jwt)).await,
            Err(PodIdentityError::PermissionDenied),
            "wrong SA must be refused: {wrong_sa}"
        );
    }

    // Wrong or non-singleton audience, unauthenticated, or status.error -> Unauthenticated.
    let mut cases: Vec<TokenReviewStatus> = Vec::new();
    for mutate in [
        |s: &mut TokenReviewStatus| s.authenticated = None,
        |s: &mut TokenReviewStatus| s.authenticated = Some(false),
        |s: &mut TokenReviewStatus| s.audiences = None,
        |s: &mut TokenReviewStatus| s.audiences = Some(vec![]),
        |s: &mut TokenReviewStatus| s.audiences = Some(vec!["wrong-audience".into()]),
        |s: &mut TokenReviewStatus| {
            s.audiences = Some(vec![
                NODE_MAINTENANCE_TOKEN_AUDIENCE.into(),
                "https://kubernetes.default.svc".into(),
            ]);
        },
        |s: &mut TokenReviewStatus| s.error = Some("token rejected".into()),
        |s: &mut TokenReviewStatus| s.user = None,
    ] {
        let mut s = sa_status(expected, NODE_MAINTENANCE_TOKEN_AUDIENCE);
        mutate(&mut s);
        cases.push(s);
    }
    for bad in cases {
        let reviewer = FakeReviewer::status(bad);
        let verifier = KubernetesServiceAccountVerifier::for_test(
            reviewer,
            expected,
            NODE_MAINTENANCE_TOKEN_AUDIENCE,
        );
        assert_eq!(
            verifier.authenticate(&headers(&jwt)).await,
            Err(PodIdentityError::Unauthenticated)
        );
    }
}

#[tokio::test]
async fn service_account_verifier_rejects_expired_and_overlong_ttl_before_review() {
    let expected = "system:serviceaccount:prod:codewire-node-maintenance";
    for bad_jwt in [
        token(r#"{"exp":1}"#),
        short_lived_token(MAX_SERVICE_ACCOUNT_TOKEN_TTL_SECS + 120),
        "not-a-jwt".to_owned(),
    ] {
        let reviewer = FakeReviewer::status(sa_status(expected, NODE_MAINTENANCE_TOKEN_AUDIENCE));
        let verifier = KubernetesServiceAccountVerifier::for_test(
            reviewer.clone(),
            expected,
            NODE_MAINTENANCE_TOKEN_AUDIENCE,
        );
        assert_eq!(
            verifier.authenticate(&headers(&bad_jwt)).await,
            Err(PodIdentityError::Unauthenticated)
        );
        assert!(
            reviewer.requests.lock().unwrap().is_empty(),
            "malformed/expired/overlong token must be rejected before calling TokenReview"
        );
    }
}

#[test]
fn service_account_username_parser_rejects_malformed_inputs() {
    assert_eq!(
        parse_service_account_username("system:serviceaccount:prod:codewire-node-maintenance"),
        Ok(("prod", "codewire-node-maintenance"))
    );
    for bad in [
        "",
        "prod:codewire-node-maintenance",
        "system:serviceaccount:",
        "system:serviceaccount:prod",
        "system:serviceaccount::name",
        "system:serviceaccount:prod:",
        "system:serviceaccount:prod:name:extra",
        "system:serviceaccount:prod:name with space",
    ] {
        assert!(
            parse_service_account_username(bad).is_err(),
            "malformed username must fail: {bad:?}"
        );
    }
}

#[test]
fn looks_like_compact_jws_distinguishes_jwts_from_opaque_codewire_tokens() {
    assert!(looks_like_compact_jws(&short_lived_token(900)));
    assert!(!looks_like_compact_jws("cw_ut_opaque_token_without_dots"));
    assert!(!looks_like_compact_jws("cw_live_api_key_without_dots"));
    assert!(!looks_like_compact_jws("two.parts"));
    assert!(!looks_like_compact_jws("a..c"));
    assert!(!looks_like_compact_jws("a.b.c.d"));
    assert!(!looks_like_compact_jws("a.b.c with space"));
}
