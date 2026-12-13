use std::{collections::VecDeque, sync::Mutex};

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::{SignedDuration, Timestamp};

use super::*;

#[test]
fn token_request_api_errors_discard_upstream_text() {
    let response = kube::core::Status::failure(
        "synthetic-sensitive-upstream-message",
        "synthetic-sensitive-upstream-reason\nforged-log-field=true",
    )
    .with_code(403);
    let error = map_token_request_error(kube::Error::Api(response.boxed()));

    assert!(matches!(
        error,
        WorkloadIdentityError::RequestRejected { code: 403, .. }
    ));
    assert_eq!(error.failure_class(), "openbao-tokenrequest-rejected");
    for rendered in [
        error.to_string(),
        format!("{error:?}"),
        format!("{error:#?}"),
    ] {
        assert!(!rendered.contains("synthetic-sensitive-upstream-message"));
        assert!(!rendered.contains("synthetic-sensitive-upstream-reason"));
        assert!(!rendered.contains("forged-log-field"));
    }
    assert_eq!(
        error.to_string(),
        "Kubernetes TokenRequest was rejected (403)"
    );
    assert_eq!(format!("{error:?}"), "RequestRejected { code: 403 }");
    assert!(std::error::Error::source(&error).is_none());
}

struct FakeRequester {
    requests: Mutex<Vec<(String, TokenRequest)>>,
    responses: Mutex<VecDeque<Result<TokenRequest, WorkloadIdentityError>>>,
}

impl FakeRequester {
    fn with_responses(responses: Vec<Result<TokenRequest, WorkloadIdentityError>>) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into()),
        }
    }
}

#[async_trait]
impl TokenRequester for FakeRequester {
    async fn request(
        &self,
        service_account_name: &str,
        request: &TokenRequest,
    ) -> Result<TokenRequest, WorkloadIdentityError> {
        self.requests
            .lock()
            .unwrap()
            .push((service_account_name.to_owned(), request.clone()));
        self.responses.lock().unwrap().pop_front().unwrap()
    }
}

fn config() -> WorkloadIdentityConfig {
    WorkloadIdentityConfig::new(
        "dev".to_owned(),
        "codewire-orchestration".to_owned(),
        "codewire-orchestration-abc".to_owned(),
        "6c2c791e-f0ad-49db-b754-bb7d25b12989".to_owned(),
        "https://192.0.2.100:6443".to_owned(),
        "openbao-codewire-tenant-example-cluster".to_owned(),
    )
    .unwrap()
}

fn response(token: &str, expires_in_seconds: i64) -> TokenRequest {
    TokenRequest {
        metadata: Default::default(),
        spec: None,
        status: Some(k8s_openapi::api::authentication::v1::TokenRequestStatus {
            expiration_timestamp: Some(Time(
                Timestamp::now()
                    .checked_add(SignedDuration::from_secs(expires_in_seconds))
                    .unwrap(),
            )),
            token: Some(token.to_owned()),
        }),
    }
}

#[tokio::test]
async fn requests_exact_dual_audience_pod_bound_identity_without_caching_jwt() {
    let requester = Arc::new(FakeRequester::with_responses(vec![
        Ok(response("jwt-one", 600)),
        Ok(response("jwt-two", 600)),
    ]));
    let identity = KubernetesOpenBaoWorkloadIdentity::new_for_test(config(), requester.clone());

    assert_eq!(identity.token().await.unwrap().as_str(), "jwt-one");
    assert_eq!(identity.token().await.unwrap().as_str(), "jwt-two");

    let requests = requester.requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "workload JWTs must not be retained");
    let (service_account, request) = &requests[0];
    assert_eq!(service_account, "codewire-orchestration");
    let spec = request.spec.as_ref().expect("the request names its spec");
    assert_eq!(
        spec.audiences.as_deref(),
        Some(
            &[
                "https://192.0.2.100:6443".to_owned(),
                "openbao-codewire-tenant-example-cluster".to_owned()
            ][..]
        )
    );
    assert_eq!(spec.expiration_seconds, Some(600));
    assert_eq!(
        spec.bound_object_ref,
        Some(BoundObjectReference {
            api_version: Some("v1".to_owned()),
            kind: Some("Pod".to_owned()),
            name: Some("codewire-orchestration-abc".to_owned()),
            uid: Some("6c2c791e-f0ad-49db-b754-bb7d25b12989".to_owned()),
        })
    );
}

#[tokio::test]
async fn rejects_missing_invalid_or_out_of_range_responses() {
    let missing = TokenRequest {
        metadata: Default::default(),
        spec: None,
        status: None,
    };
    // k8s-openapi 0.28 makes the token and its expiry optional; an
    // absent one is refused, never defaulted.
    let mut no_token = response("unused", 600);
    no_token.status.as_mut().unwrap().token = None;
    let mut no_expiry = response("jwt", 600);
    no_expiry.status.as_mut().unwrap().expiration_timestamp = None;
    let requester = Arc::new(FakeRequester::with_responses(vec![
        Ok(missing),
        Ok(no_token),
        Ok(no_expiry),
        Ok(response("", 600)),
        Ok(response("short", 30)),
        Ok(response("long", 3600)),
    ]));
    let identity = KubernetesOpenBaoWorkloadIdentity::new_for_test(config(), requester);

    assert_eq!(
        identity.token().await.unwrap_err(),
        WorkloadIdentityError::InvalidResponse("missing status")
    );
    assert_eq!(
        identity.token().await.unwrap_err(),
        WorkloadIdentityError::InvalidResponse("missing token")
    );
    assert_eq!(
        identity.token().await.unwrap_err(),
        WorkloadIdentityError::InvalidResponse("missing expiration")
    );
    assert_eq!(
        identity.token().await.unwrap_err(),
        WorkloadIdentityError::InvalidResponse("invalid token")
    );
    assert_eq!(
        identity.token().await.unwrap_err(),
        WorkloadIdentityError::InvalidResponse("invalid lifetime")
    );
    assert_eq!(
        identity.token().await.unwrap_err(),
        WorkloadIdentityError::InvalidResponse("invalid lifetime")
    );
}

#[test]
fn rejects_ambiguous_or_non_exact_configuration() {
    let mut same_audience = config();
    same_audience.openbao_audience = same_audience.kubernetes_api_audience.clone();
    assert!(matches!(
        WorkloadIdentityConfig::new(
            same_audience.namespace,
            same_audience.service_account_name,
            same_audience.pod_name,
            same_audience.pod_uid,
            same_audience.kubernetes_api_audience,
            same_audience.openbao_audience,
        ),
        Err(WorkloadIdentityError::Configuration(_))
    ));
    assert!(!valid_exact_value(" audience", 1024));
    assert!(!valid_exact_value("audience\n", 1024));
}

struct BlackholedFirstRequester {
    attempts: std::sync::atomic::AtomicUsize,
    recovered: TokenRequest,
}

#[async_trait]
impl TokenRequester for BlackholedFirstRequester {
    async fn request(
        &self,
        _service_account_name: &str,
        _request: &TokenRequest,
    ) -> Result<TokenRequest, WorkloadIdentityError> {
        let attempt = self
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if attempt == 0 {
            std::future::pending::<Result<TokenRequest, WorkloadIdentityError>>().await
        } else {
            Ok(self.recovered.clone())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn retries_blackholed_or_unavailable_attempt_and_succeeds_within_budget() {
    let blackholed = Arc::new(BlackholedFirstRequester {
        attempts: std::sync::atomic::AtomicUsize::new(0),
        recovered: response("jwt-after-blackhole", 600),
    });
    let identity = KubernetesOpenBaoWorkloadIdentity::new_for_test(config(), blackholed.clone());
    let started = tokio::time::Instant::now();
    let token = identity
        .token()
        .await
        .expect("second attempt on a fresh connection must recover");
    assert_eq!(token.as_str(), "jwt-after-blackhole");
    assert_eq!(
        blackholed
            .attempts
            .load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    assert!(started.elapsed() < TOKEN_REQUEST_TIMEOUT);

    let unavailable = Arc::new(FakeRequester::with_responses(vec![
        Err(WorkloadIdentityError::RequestUnavailable),
        Ok(response("jwt-after-unavailable", 600)),
    ]));
    let identity = KubernetesOpenBaoWorkloadIdentity::new_for_test(config(), unavailable.clone());
    assert_eq!(
        identity.token().await.unwrap().as_str(),
        "jwt-after-unavailable"
    );
    assert_eq!(unavailable.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn does_not_retry_rejected_token_request() {
    let requester = Arc::new(FakeRequester::with_responses(vec![
        Err(WorkloadIdentityError::RequestRejected { code: 403 }),
        Ok(response("unreachable-second-jwt", 600)),
    ]));
    let identity = KubernetesOpenBaoWorkloadIdentity::new_for_test(config(), requester.clone());
    assert_eq!(
        identity.token().await.unwrap_err(),
        WorkloadIdentityError::RequestRejected { code: 403 }
    );
    assert_eq!(requester.requests.lock().unwrap().len(), 1);
}
