use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::sync::Mutex;

use super::*;
use crate::secret_envelope::{SecretCoordinates, TestKekProvider, decrypt_secret, encrypt_secret};

const TEST_KEY_ARN: &str =
    "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000001";
const TEST_OTHER_KEY_ARN: &str =
    "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000002";

fn test_creds(session_token: Option<&str>) -> Arc<dyn AwsCredentialsProvider> {
    Arc::new(StaticAwsCredentialsProvider::new(
        AwsCredentials::new(
            "TESTACCESSKEYID00001",
            "test-secret-access-key-0000000000000001",
            session_token.map(str::to_owned),
            None,
        )
        .unwrap(),
    ))
}

type MockKmsBlobEntry = (Vec<u8>, BTreeMap<String, String>);
type MockKmsStore = Arc<Mutex<BTreeMap<String, MockKmsBlobEntry>>>;

#[derive(Clone)]
struct MockKmsState {
    key_arn: String,
    response_key_arn: Arc<Mutex<String>>,
    enabled: Arc<AtomicBool>,
    key_state: Arc<Mutex<String>>,
    key_usage: Arc<Mutex<String>>,
    fail_next_with_403: Arc<AtomicBool>,
    hang_requests: Arc<AtomicBool>,
    require_session_token: bool,
    store: MockKmsStore,
    counter: Arc<AtomicUsize>,
}

impl MockKmsState {
    fn new(key_arn: &str, require_session_token: bool) -> Self {
        Self {
            key_arn: key_arn.to_owned(),
            response_key_arn: Arc::new(Mutex::new(key_arn.to_owned())),
            enabled: Arc::new(AtomicBool::new(true)),
            key_state: Arc::new(Mutex::new("Enabled".to_owned())),
            key_usage: Arc::new(Mutex::new("ENCRYPT_DECRYPT".to_owned())),
            fail_next_with_403: Arc::new(AtomicBool::new(false)),
            hang_requests: Arc::new(AtomicBool::new(false)),
            require_session_token,
            store: Arc::new(Mutex::new(BTreeMap::new())),
            counter: Arc::new(AtomicUsize::new(0)),
        }
    }
}

async fn mock_kms_handler(
    State(state): State<MockKmsState>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, axum::Json<Value>) {
    if state.hang_requests.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    if state.fail_next_with_403.swap(false, Ordering::SeqCst) {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({"__type": "ExpiredTokenException"})),
        );
    }

    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !auth.starts_with("AWS4-HMAC-SHA256 ") || !auth.contains("/us-east-1/kms/aws4_request") {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({"__type": "InvalidSignatureException"})),
        );
    }
    if headers.get("x-amz-date").is_none() {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({"__type": "MissingAuthenticationTokenException"})),
        );
    }
    if state.require_session_token && headers.get("x-amz-security-token").is_none() {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({"__type": "UnrecognizedClientException"})),
        );
    }
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if content_type != "application/x-amz-json-1.1" {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"__type": "SerializationException"})),
        );
    }

    let target = headers
        .get("x-amz-target")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let req: Value = serde_json::from_slice(&body).unwrap_or_default();
    let resp_arn = state.response_key_arn.lock().await.clone();

    match target {
        "TrentService.GenerateDataKey" => {
            if req["KeyId"].as_str() != Some(state.key_arn.as_str())
                || req["KeySpec"].as_str() != Some("AES_256")
            {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"__type": "ValidationException"})),
                );
            }
            let ctx: BTreeMap<String, String> =
                serde_json::from_value(req["EncryptionContext"].clone()).unwrap_or_default();
            let seq = state.counter.fetch_add(1, Ordering::SeqCst) + 1;
            let mut dek = vec![0_u8; DEK_BYTES];
            for (idx, byte) in dek.iter_mut().enumerate() {
                *byte = u8::try_from((seq.wrapping_mul(31) + idx) % 256).unwrap();
            }
            let blob = STANDARD.encode(format!("kms-blob-{seq}"));
            state
                .store
                .lock()
                .await
                .insert(blob.clone(), (dek.clone(), ctx));
            (
                StatusCode::OK,
                axum::Json(json!({
                    "KeyId": resp_arn,
                    "Plaintext": STANDARD.encode(&dek),
                    "CiphertextBlob": blob,
                })),
            )
        }
        "TrentService.Decrypt" => {
            if req["KeyId"].as_str() != Some(state.key_arn.as_str()) {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"__type": "IncorrectKeyException"})),
                );
            }
            let Some(blob) = req["CiphertextBlob"].as_str() else {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"__type": "InvalidCiphertextException"})),
                );
            };
            let ctx: BTreeMap<String, String> =
                serde_json::from_value(req["EncryptionContext"].clone()).unwrap_or_default();
            let guard = state.store.lock().await;
            let Some((dek, expected_ctx)) = guard.get(blob) else {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"__type": "InvalidCiphertextException"})),
                );
            };
            if expected_ctx != &ctx {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"__type": "InvalidCiphertextException"})),
                );
            }
            (
                StatusCode::OK,
                axum::Json(json!({
                    "KeyId": resp_arn,
                    "Plaintext": STANDARD.encode(dek),
                })),
            )
        }
        "TrentService.ReEncrypt" => {
            if req["SourceKeyId"].as_str() != Some(state.key_arn.as_str())
                || req["DestinationKeyId"].as_str() != Some(state.key_arn.as_str())
            {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"__type": "IncorrectKeyException"})),
                );
            }
            let Some(blob) = req["CiphertextBlob"].as_str() else {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"__type": "InvalidCiphertextException"})),
                );
            };
            let src_ctx: BTreeMap<String, String> =
                serde_json::from_value(req["SourceEncryptionContext"].clone()).unwrap_or_default();
            let dst_ctx: BTreeMap<String, String> =
                serde_json::from_value(req["DestinationEncryptionContext"].clone())
                    .unwrap_or_default();
            let mut guard = state.store.lock().await;
            let Some((dek, expected_ctx)) = guard.get(blob).cloned() else {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"__type": "InvalidCiphertextException"})),
                );
            };
            if expected_ctx != src_ctx {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"__type": "InvalidCiphertextException"})),
                );
            }
            let seq = state.counter.fetch_add(1, Ordering::SeqCst) + 1;
            let new_blob = STANDARD.encode(format!("kms-rewrapped-{seq}"));
            guard.insert(new_blob.clone(), (dek, dst_ctx));
            (
                StatusCode::OK,
                axum::Json(json!({
                    "KeyId": resp_arn,
                    "SourceKeyId": state.key_arn,
                    "CiphertextBlob": new_blob,
                })),
            )
        }
        "TrentService.DescribeKey" => {
            if req["KeyId"].as_str() != Some(state.key_arn.as_str()) {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"__type": "NotFoundException"})),
                );
            }
            (
                StatusCode::OK,
                axum::Json(json!({
                    "KeyMetadata": {
                        "Arn": resp_arn,
                        "Enabled": state.enabled.load(Ordering::SeqCst),
                        "KeyState": state.key_state.lock().await.clone(),
                        "KeyUsage": state.key_usage.lock().await.clone(),
                    }
                })),
            )
        }
        _ => (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"__type": "UnknownOperationException"})),
        ),
    }
}

async fn spawn_mock_kms(state: MockKmsState) -> (Url, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/", post(mock_kms_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let url = Url::parse(&format!("http://{addr}/")).unwrap();
    (url, handle)
}

#[test]
fn validates_key_arn_partition_region_and_endpoint() {
    let std_cfg = AwsKmsConfig::new(TEST_KEY_ARN).unwrap();
    assert_eq!(std_cfg.region(), "us-east-1");
    assert_eq!(
        std_cfg.endpoint().as_str(),
        "https://kms.us-east-1.amazonaws.com/"
    );
    assert_eq!(
        std_cfg.authority_id(),
        "arn:aws:kms:us-east-1:123456789012:key:00000000-0000-0000-0000-000000000001"
    );

    let cn_cfg = AwsKmsConfig::new(
        "arn:aws-cn:kms:cn-north-1:123456789012:key/mrk-00000000000000000000000000000001",
    )
    .unwrap();
    assert_eq!(
        cn_cfg.endpoint().as_str(),
        "https://kms.cn-north-1.amazonaws.com.cn/"
    );

    let gov_cfg = AwsKmsConfig::new(
        "arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/00000000-0000-0000-0000-000000000001",
    )
    .unwrap();
    assert_eq!(
        gov_cfg.endpoint().as_str(),
        "https://kms.us-gov-west-1.amazonaws.com/"
    );

    for invalid in [
        "",
        "1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:us-east-1:123456789012:alias/codewire",
        "arn:aws:s3:us-east-1:123456789012:key/1234abcd",
        "arn:aws-fake:kms:us-east-1:123456789012:key/1234abcd",
        "arn:aws:kms:us-gov-west-1:123456789012:key/1234abcd",
        "arn:aws-cn:kms:us-east-1:123456789012:key/1234abcd",
        "arn:aws-us-gov:kms:us-east-1:123456789012:key/1234abcd",
        "arn:aws:kms:us-east-1:12345:key/1234abcd",
        "arn:aws:kms:US-EAST-1:123456789012:key/1234abcd",
        "arn:aws:kms:us--east-1:123456789012:key/1234abcd",
        "arn:aws:kms:us-east-1:123456789012:key/",
        "arn:aws:kms:us-east-1:123456789012:key/abc/def",
    ] {
        let err = AwsKmsConfig::new(invalid).unwrap_err();
        assert_eq!(err.failure_class(), "invalid-aws-kms-key-arn", "{invalid}");
    }

    for bad_endpoint in [
        "http://kms.us-east-1.amazonaws.com/",
        "https://user:pass@kms.us-east-1.amazonaws.com/",
        "https://kms.us-east-1.amazonaws.com/v1",
        "https://kms.us-east-1.amazonaws.com/?a=1",
        "https://kms.us-east-1.amazonaws.com/#frag",
    ] {
        let url = Url::parse(bad_endpoint).unwrap();
        let err = AwsKmsConfig::with_endpoint(TEST_KEY_ARN, url).unwrap_err();
        assert_eq!(
            err.failure_class(),
            "invalid-aws-kms-endpoint",
            "{bad_endpoint}"
        );
    }
}

#[test]
fn debug_output_never_leaks_credentials_or_key_arn() {
    let config = AwsKmsConfig::new(TEST_KEY_ARN).unwrap();
    let cfg_debug = format!("{config:?}");
    assert!(!cfg_debug.contains("123456789012"));
    assert!(!cfg_debug.contains("00000000-0000"));

    let creds = AwsCredentials::new(
        "TESTACCESSKEYID99999",
        "test-secret-access-key-redacted",
        Some("test-session-token-redacted".to_owned()),
        None,
    )
    .unwrap();
    let creds_debug = format!("{creds:?}");
    assert!(!creds_debug.contains("TESTACCESSKEYID99999"));
    assert!(!creds_debug.contains("test-secret-access-key-redacted"));
    assert!(!creds_debug.contains("test-session-token-redacted"));
}

#[test]
fn kind_persisted_round_trip() {
    assert_eq!(KekProviderKind::AwsKms.as_str(), "aws-kms");
    assert_eq!(
        KekProviderKind::from_persisted("aws-kms"),
        Some(KekProviderKind::AwsKms)
    );
}

#[tokio::test]
async fn mock_kms_full_lifecycle_and_context_binding() {
    let state = MockKmsState::new(TEST_KEY_ARN, true);
    let (endpoint, server) = spawn_mock_kms(state.clone()).await;
    let config = AwsKmsConfig::with_endpoint(TEST_KEY_ARN, endpoint).unwrap();
    let provider = AwsKmsProvider::new(config.clone(), test_creds(Some("session-tok-1"))).unwrap();

    assert_eq!(provider.kind(), KekProviderKind::AwsKms);
    assert_eq!(
        provider.authority_id().await.unwrap().as_deref(),
        Some(config.authority_id())
    );

    let ctx_a = DekContext::from_secret_path("/org-secrets/org_alpha").unwrap();
    let ctx_b = DekContext::from_secret_path("/org-secrets/org_beta").unwrap();

    let generated = provider.generate(&ctx_a).await.unwrap();
    assert_eq!(generated.wrapped.provider, KekProviderKind::AwsKms);
    assert_eq!(generated.wrapped.key_name, DEFAULT_TRANSIT_KEY);
    assert_eq!(generated.wrapped.key_version, 1);
    assert_eq!(generated.wrapped.format, WRAPPED_DEK_FORMAT_V1);
    assert!(generated.wrapped.nonce.is_none());
    assert!(
        std::str::from_utf8(&generated.wrapped.ciphertext)
            .unwrap()
            .starts_with("aws-kms:v1:")
    );

    // End-to-end envelope encryption + unwrap + decryption.
    let coords = SecretCoordinates {
        context: &ctx_a,
        path: "/org-secrets/org_alpha",
        key: "API_TOKEN",
    };
    let encrypted = encrypt_secret(&generated.plaintext, &coords, b"secret-value-42").unwrap();
    let unwrapped = provider.unwrap(&ctx_a, &generated.wrapped).await.unwrap();
    assert_eq!(*unwrapped, *generated.plaintext);
    let decrypted = decrypt_secret(&unwrapped, &coords, &encrypted).unwrap();
    assert_eq!(&*decrypted, b"secret-value-42");

    // Wrong tenant context must fail closed via KMS EncryptionContext binding.
    let wrong_ctx = provider
        .unwrap(&ctx_b, &generated.wrapped)
        .await
        .unwrap_err();
    assert_eq!(wrong_ctx.failure_class(), "aws-kms-decrypt-failed");

    // Rewrap produces a new ciphertext blob that still unwraps to the same DEK.
    let rewrapped = provider.rewrap(&ctx_a, &generated.wrapped).await.unwrap();
    assert_ne!(rewrapped.ciphertext, generated.wrapped.ciphertext);
    assert_eq!(rewrapped.key_version, generated.wrapped.key_version);
    let unwrapped_after_rewrap = provider.unwrap(&ctx_a, &rewrapped).await.unwrap();
    assert_eq!(*unwrapped_after_rewrap, *generated.plaintext);

    server.abort();
}

#[tokio::test]
async fn rejects_cross_provider_and_malformed_envelopes() {
    let state = MockKmsState::new(TEST_KEY_ARN, false);
    let (endpoint, server) = spawn_mock_kms(state).await;
    let config = AwsKmsConfig::with_endpoint(TEST_KEY_ARN, endpoint).unwrap();
    let provider = AwsKmsProvider::new(config, test_creds(None)).unwrap();
    let ctx = DekContext::from_secret_path("/users/user_1").unwrap();

    // OpenBao envelope cannot be unwrapped by AwsKmsProvider even if provider is relabeled.
    let bao_wrapped = TestKekProvider.generate(&ctx).await.unwrap().wrapped;
    assert_eq!(
        provider
            .unwrap(&ctx, &bao_wrapped)
            .await
            .unwrap_err()
            .failure_class(),
        "invalid-aws-kms-envelope"
    );
    let mut relabeled = bao_wrapped;
    relabeled.provider = KekProviderKind::AwsKms;
    assert_eq!(
        provider
            .unwrap(&ctx, &relabeled)
            .await
            .unwrap_err()
            .failure_class(),
        "invalid-aws-kms-envelope"
    );

    // Version mismatch between struct field and ciphertext prefix is rejected.
    let mismatch = WrappedDek {
        provider: KekProviderKind::AwsKms,
        key_name: DEFAULT_TRANSIT_KEY.into(),
        key_version: 2,
        ciphertext: format!("aws-kms:v1:{}", STANDARD.encode(b"blob")).into_bytes(),
        nonce: None,
        format: WRAPPED_DEK_FORMAT_V1,
    };
    assert_eq!(
        provider
            .unwrap(&ctx, &mismatch)
            .await
            .unwrap_err()
            .failure_class(),
        "aws-kms-version-mismatch"
    );

    // Nonce present is rejected.
    let with_nonce = WrappedDek {
        provider: KekProviderKind::AwsKms,
        key_name: DEFAULT_TRANSIT_KEY.into(),
        key_version: 1,
        ciphertext: format!("aws-kms:v1:{}", STANDARD.encode(b"blob")).into_bytes(),
        nonce: Some(vec![1, 2, 3]),
        format: WRAPPED_DEK_FORMAT_V1,
    };
    assert_eq!(
        provider
            .unwrap(&ctx, &with_nonce)
            .await
            .unwrap_err()
            .failure_class(),
        "invalid-aws-kms-envelope"
    );

    server.abort();
}

#[tokio::test]
async fn rejects_disabled_or_mismatched_kms_key() {
    let state = MockKmsState::new(TEST_KEY_ARN, false);
    let (endpoint, server) = spawn_mock_kms(state.clone()).await;
    let config = AwsKmsConfig::with_endpoint(TEST_KEY_ARN, endpoint).unwrap();
    let provider = AwsKmsProvider::new(config, test_creds(None)).unwrap();
    let ctx = DekContext::canary();

    // Disabled key fails authority_id.
    state.enabled.store(false, Ordering::SeqCst);
    assert_eq!(
        provider.authority_id().await.unwrap_err().failure_class(),
        "aws-kms-authority-mismatch"
    );
    state.enabled.store(true, Ordering::SeqCst);

    // Wrong KeyUsage fails authority_id.
    *state.key_usage.lock().await = "SIGN_VERIFY".to_owned();
    assert_eq!(
        provider.authority_id().await.unwrap_err().failure_class(),
        "aws-kms-authority-mismatch"
    );
    *state.key_usage.lock().await = "ENCRYPT_DECRYPT".to_owned();

    // Mismatched response KeyId fails generate and authority_id.
    *state.response_key_arn.lock().await = TEST_OTHER_KEY_ARN.to_owned();
    assert_eq!(
        provider.authority_id().await.unwrap_err().failure_class(),
        "aws-kms-authority-mismatch"
    );
    assert_eq!(
        provider.generate(&ctx).await.err().unwrap().failure_class(),
        "aws-kms-key-mismatch"
    );

    server.abort();
}

#[tokio::test]
async fn hung_kms_request_times_out_with_exact_failure_class() {
    let state = MockKmsState::new(TEST_KEY_ARN, false);
    state.hang_requests.store(true, Ordering::SeqCst);
    let (endpoint, server) = spawn_mock_kms(state).await;
    let config = AwsKmsConfig::with_endpoint(TEST_KEY_ARN, endpoint).unwrap();
    let provider = AwsKmsProvider::new_with_request_timeout(
        config,
        test_creds(None),
        Duration::from_millis(100),
    )
    .unwrap();

    let err = provider
        .generate(&DekContext::canary())
        .await
        .err()
        .unwrap();
    assert_eq!(err.failure_class(), "aws-kms-datakey-failed");
    server.abort();
}

#[tokio::test]
async fn pod_identity_credentials_and_ssrf_guard() {
    // Reject arbitrary cleartext HTTP Pod Identity URI.
    let bad_uri = Url::parse("http://10.0.0.1/v1/credentials").unwrap();
    assert_eq!(
        DefaultAwsCredentialsProvider::pod_identity(bad_uri, PathBuf::from("/tmp/unused"))
            .err()
            .unwrap()
            .failure_class(),
        "invalid-aws-pod-identity-uri"
    );

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("pod-token");
    std::fs::write(&token_path, "eks-pod-identity-jwt-token\n").unwrap();

    let app = Router::new().route(
        "/v1/credentials",
        get(|headers: HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if auth != "eks-pod-identity-jwt-token" {
                return (StatusCode::FORBIDDEN, axum::Json(json!({})));
            }
            let exp = (OffsetDateTime::now_utc() + TimeDuration::hours(1))
                .format(&Rfc3339)
                .unwrap();
            (
                StatusCode::OK,
                axum::Json(json!({
                    "AccessKeyId": "TESTPODIDENTITY00001",
                    "SecretAccessKey": "pod-identity-secret-key",
                    "Token": "pod-identity-session-token",
                    "Expiration": exp,
                })),
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cred_server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cred_uri = Url::parse(&format!("http://{addr}/v1/credentials")).unwrap();
    let creds_provider =
        Arc::new(DefaultAwsCredentialsProvider::pod_identity(cred_uri, token_path).unwrap());

    let kms_state = MockKmsState::new(TEST_KEY_ARN, true);
    let (kms_endpoint, kms_server) = spawn_mock_kms(kms_state).await;
    let config = AwsKmsConfig::with_endpoint(TEST_KEY_ARN, kms_endpoint).unwrap();
    let kms = AwsKmsProvider::new(config, creds_provider).unwrap();

    let generated = kms.generate(&DekContext::canary()).await.unwrap();
    let plain = kms
        .unwrap(&DekContext::canary(), &generated.wrapped)
        .await
        .unwrap();
    assert_eq!(*plain, *generated.plaintext);

    kms_server.abort();
    cred_server.abort();
}

#[tokio::test]
async fn irsa_web_identity_supports_json_and_xml_sts_responses() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("web-identity-token");
    std::fs::write(&token_path, "oidc-jwt-value").unwrap();

    let return_xml = Arc::new(AtomicBool::new(false));
    let return_xml_handler = return_xml.clone();
    let app = Router::new().route(
        "/",
        post(move |body: Bytes| {
            let return_xml = return_xml_handler.clone();
            async move {
                let text = std::str::from_utf8(&body).unwrap_or_default();
                if !text.contains("Action=AssumeRoleWithWebIdentity")
                    || !text.contains("WebIdentityToken=oidc-jwt-value")
                    || !text.contains("RoleSessionName=codewire-kms")
                {
                    return (StatusCode::BAD_REQUEST, String::new());
                }
                let exp = (OffsetDateTime::now_utc() + TimeDuration::hours(1))
                    .format(&Rfc3339)
                    .unwrap();
                if return_xml.load(Ordering::SeqCst) {
                    let xml = format!(
                        "<AssumeRoleWithWebIdentityResponse>\
                         <AssumeRoleWithWebIdentityResult>\
                         <Credentials>\
                         <AccessKeyId>TESTIRSAXML000000001</AccessKeyId>\
                         <SecretAccessKey>irsa-xml-secret</SecretAccessKey>\
                         <SessionToken>irsa-xml-token</SessionToken>\
                         <Expiration>{exp}</Expiration>\
                         </Credentials>\
                         </AssumeRoleWithWebIdentityResult>\
                         </AssumeRoleWithWebIdentityResponse>"
                    );
                    (StatusCode::OK, xml)
                } else {
                    let body = json!({
                        "AssumeRoleWithWebIdentityResponse": {
                            "AssumeRoleWithWebIdentityResult": {
                                "Credentials": {
                                    "AccessKeyId": "TESTIRSAJSON00000001",
                                    "SecretAccessKey": "irsa-json-secret",
                                    "SessionToken": "irsa-json-token",
                                    "Expiration": exp,
                                }
                            }
                        }
                    })
                    .to_string();
                    (StatusCode::OK, body)
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sts_server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let sts_url = Url::parse(&format!("http://{addr}/")).unwrap();
    let provider = DefaultAwsCredentialsProvider::web_identity(
        sts_url,
        "arn:aws:iam::123456789012:role/codewire-kms-role".to_owned(),
        "codewire-kms".to_owned(),
        token_path,
    )
    .unwrap();

    // JSON response path.
    let json_creds = provider.credentials().await.unwrap();
    assert_eq!(json_creds.access_key_id, "TESTIRSAJSON00000001");
    assert!(json_creds.session_token.is_some());

    // XML response fallback path.
    return_xml.store(true, Ordering::SeqCst);
    let xml_creds = provider.credentials().await.unwrap();
    assert_eq!(xml_creds.access_key_id, "TESTIRSAXML000000001");
    assert!(xml_creds.session_token.is_some());

    sts_server.abort();
}

#[tokio::test]
async fn imds_v2_enforces_session_token_and_never_falls_back_to_v1() {
    let reject_token = Arc::new(AtomicBool::new(false));
    let reject_token_handler = reject_token.clone();

    let app = Router::new()
        .route(
            "/latest/api/token",
            put(move |headers: HeaderMap| {
                let reject = reject_token_handler.clone();
                async move {
                    if reject.load(Ordering::SeqCst) {
                        return (StatusCode::FORBIDDEN, String::new());
                    }
                    if headers
                        .get("x-aws-ec2-metadata-token-ttl-seconds")
                        .is_none()
                    {
                        return (StatusCode::BAD_REQUEST, String::new());
                    }
                    (StatusCode::OK, "imds-v2-session-token".to_owned())
                }
            }),
        )
        .route(
            "/latest/meta-data/iam/security-credentials/",
            get(|headers: HeaderMap| async move {
                if headers
                    .get("x-aws-ec2-metadata-token")
                    .and_then(|v| v.to_str().ok())
                    != Some("imds-v2-session-token")
                {
                    return (StatusCode::UNAUTHORIZED, String::new());
                }
                (StatusCode::OK, "codewire-node-role\n".to_owned())
            }),
        )
        .route(
            "/latest/meta-data/iam/security-credentials/codewire-node-role",
            get(|headers: HeaderMap| async move {
                if headers
                    .get("x-aws-ec2-metadata-token")
                    .and_then(|v| v.to_str().ok())
                    != Some("imds-v2-session-token")
                {
                    return (StatusCode::UNAUTHORIZED, String::new());
                }
                let exp = (OffsetDateTime::now_utc() + TimeDuration::hours(1))
                    .format(&Rfc3339)
                    .unwrap();
                (
                    StatusCode::OK,
                    json!({
                        "Code": "Success",
                        "AccessKeyId": "TESTIMDSV2ROLE000001",
                        "SecretAccessKey": "imds-v2-secret",
                        "Token": "imds-v2-token",
                        "Expiration": exp,
                    })
                    .to_string(),
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let imds_server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base_url = Url::parse(&format!("http://{addr}/")).unwrap();
    let provider = DefaultAwsCredentialsProvider::imds_v2(base_url).unwrap();

    let creds = provider.credentials().await.unwrap();
    assert_eq!(creds.access_key_id, "TESTIMDSV2ROLE000001");

    // If IMDSv2 token PUT is rejected, fail closed without attempting IMDSv1.
    reject_token.store(true, Ordering::SeqCst);
    let err = provider.credentials().await.unwrap_err();
    assert_eq!(err.failure_class(), "aws-imds-token-rejected");

    imds_server.abort();
}

struct CountingCredentialsProvider {
    fetches: AtomicUsize,
    ttl: Duration,
}

#[async_trait]
impl AwsCredentialsProvider for CountingCredentialsProvider {
    async fn credentials(&self) -> Result<AwsCredentials, SecretEnvelopeError> {
        let n = self.fetches.fetch_add(1, Ordering::SeqCst) + 1;
        AwsCredentials::new(
            format!("TESTCOUNT{n:011}"),
            "counting-secret-key",
            Some(format!("session-token-{n}")),
            Some(Instant::now() + self.ttl),
        )
    }
}

#[tokio::test]
async fn caches_fresh_credentials_and_invalidates_on_auth_rejection() {
    let kms_state = MockKmsState::new(TEST_KEY_ARN, true);
    let (kms_endpoint, kms_server) = spawn_mock_kms(kms_state.clone()).await;
    let config = AwsKmsConfig::with_endpoint(TEST_KEY_ARN, kms_endpoint).unwrap();
    let creds = Arc::new(CountingCredentialsProvider {
        fetches: AtomicUsize::new(0),
        ttl: Duration::from_secs(3600),
    });
    let provider = AwsKmsProvider::new(config, creds.clone()).unwrap();

    // Two consecutive calls reuse cached credentials (1 fetch total).
    let _ = provider.authority_id().await.unwrap();
    let _ = provider.authority_id().await.unwrap();
    assert_eq!(creds.fetches.load(Ordering::SeqCst), 1);

    // A 403 from KMS invalidates the cache so the next call fetches fresh credentials.
    kms_state.fail_next_with_403.store(true, Ordering::SeqCst);
    assert_eq!(
        provider.authority_id().await.unwrap_err().failure_class(),
        "aws-kms-authority-unavailable"
    );
    let _ = provider.authority_id().await.unwrap();
    assert_eq!(creds.fetches.load(Ordering::SeqCst), 2);

    kms_server.abort();
}
