//! AWS KMS KEK provider for tenant-secret envelopes.
//!
//! Uses direct SigV4-signed JSON-RPC 1.1 calls against AWS KMS (`GenerateDataKey`,
//! `Decrypt`, `ReEncrypt`, `DescribeKey`) with strict CMK ARN + region validation
//! and `EncryptionContext` binding to each [`DekContext`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use aws_sigv4::http_request::{
    SignableBody, SignableRequest, SigningParams, SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use aws_smithy_runtime_api::client::identity::Identity;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures_util::StreamExt;
use reqwest::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use super::{
    DEFAULT_TRANSIT_KEY, DEK_BYTES, DekContext, GeneratedDek, KekProvider, KekProviderKind,
    SecretEnvelopeError, WRAPPED_DEK_FORMAT_V1, WrappedDek, parse_version, valid_authority_id,
};

mod credentials;
pub use credentials::{
    AwsCredentials, AwsCredentialsProvider, DefaultAwsCredentialsProvider,
    StaticAwsCredentialsProvider,
};

/// Environment variable holding the AWS KMS CMK ARN (`arn:aws:kms:<region>:<account>:key/<id>`).
pub const AWS_KMS_KEY_ARN_ENV: &str = "CODEWIRE_AWS_KMS_KEY_ARN";
/// Optional environment variable overriding the KMS HTTPS endpoint (e.g. VPC interface endpoint).
pub const AWS_KMS_ENDPOINT_ENV: &str = "CODEWIRE_AWS_KMS_ENDPOINT";

const AWS_REGION_ENV: &str = "AWS_REGION";
const AWS_DEFAULT_REGION_ENV: &str = "AWS_DEFAULT_REGION";

const KMS_ENCRYPTION_CONTEXT_DOMAIN_KEY: &str = "codewire:domain";
const KMS_ENCRYPTION_CONTEXT_DOMAIN_V1: &str = "codewire/tenant-dek-context/v1";
const KMS_ENCRYPTION_CONTEXT_SCOPE_KEY: &str = "codewire:scope";
const KMS_ENCRYPTION_CONTEXT_SCOPE_ID_KEY: &str = "codewire:scope_id";

const KMS_WRAPPED_PREFIX: &str = "aws-kms";
const KMS_INITIAL_KEY_VERSION: u32 = 1;
/// AWS KMS limits `CiphertextBlob` to 6,144 bytes.
const MAX_KMS_CIPHERTEXT_BLOB_BYTES: usize = 6144;
const MAX_AWS_RESPONSE_BYTES: usize = 64 * 1024;

const KMS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Strictly below `SecretReadinessPolicy::default().timeout` (20 s) so a hung
/// KMS call surfaces its exact `failure_class` rather than an opaque readiness timeout.
const KMS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const KMS_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KMS_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum AwsPartition {
    Aws,
    AwsCn,
    AwsUsGov,
}

impl AwsPartition {
    pub(super) fn parse(value: &str) -> Option<Self> {
        match value {
            "aws" => Some(Self::Aws),
            "aws-cn" => Some(Self::AwsCn),
            "aws-us-gov" => Some(Self::AwsUsGov),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::AwsCn => "aws-cn",
            Self::AwsUsGov => "aws-us-gov",
        }
    }

    pub(super) fn dns_suffix(self) -> &'static str {
        match self {
            Self::Aws | Self::AwsUsGov => "amazonaws.com",
            Self::AwsCn => "amazonaws.com.cn",
        }
    }

    fn region_matches(self, region: &str) -> bool {
        match self {
            Self::Aws => !region.starts_with("cn-") && !region.starts_with("us-gov-"),
            Self::AwsCn => region.starts_with("cn-"),
            Self::AwsUsGov => region.starts_with("us-gov-"),
        }
    }
}

/// Validated AWS KMS configuration bound to one exact symmetric CMK ARN and region.
#[derive(Clone, Eq, PartialEq)]
pub struct AwsKmsConfig {
    key_arn: String,
    partition: AwsPartition,
    region: String,
    endpoint: Url,
    authority_id: String,
}

impl fmt::Debug for AwsKmsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsConfig")
            .field("partition", &self.partition.as_str())
            .field("region", &self.region)
            .field("key_arn", &"[redacted]")
            .finish()
    }
}

impl AwsKmsConfig {
    /// Builds configuration from `CODEWIRE_AWS_KMS_KEY_ARN`, validating any
    /// `AWS_REGION` / `AWS_DEFAULT_REGION` against the ARN's region and any
    /// optional `CODEWIRE_AWS_KMS_ENDPOINT` as an HTTPS origin.
    pub fn from_env() -> Result<Self, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let key_arn = read_non_empty_env(AWS_KMS_KEY_ARN_ENV)?.ok_or_else(|| {
            SecretEnvelopeError::configuration("missing-aws-kms-configuration", provider)
        })?;
        let config = Self::new(key_arn)?;

        for env_name in [AWS_REGION_ENV, AWS_DEFAULT_REGION_ENV] {
            if let Some(env_region) = read_non_empty_env(env_name)?
                && env_region != config.region
            {
                return Err(SecretEnvelopeError::configuration(
                    "invalid-aws-kms-region-mismatch",
                    provider,
                ));
            }
        }

        if let Some(raw_endpoint) = read_non_empty_env(AWS_KMS_ENDPOINT_ENV)? {
            let endpoint: Url = raw_endpoint.parse().map_err(|_| {
                SecretEnvelopeError::configuration("invalid-aws-kms-endpoint", provider)
            })?;
            if endpoint.scheme() != "https" {
                return Err(SecretEnvelopeError::configuration(
                    "invalid-aws-kms-endpoint",
                    provider,
                ));
            }
            return Self::with_endpoint(config.key_arn, endpoint);
        }

        Ok(config)
    }

    /// Builds configuration for `key_arn` using the canonical regional AWS KMS HTTPS endpoint.
    pub fn new(key_arn: impl Into<String>) -> Result<Self, SecretEnvelopeError> {
        let key_arn = key_arn.into();
        let parsed = parse_kms_key_arn(&key_arn)?;
        let endpoint = Url::parse(&format!(
            "https://kms.{}.{}/",
            parsed.region,
            parsed.partition.dns_suffix()
        ))
        .map_err(|_| {
            SecretEnvelopeError::configuration("invalid-aws-kms-endpoint", KekProviderKind::AwsKms)
        })?;
        Ok(Self {
            key_arn,
            partition: parsed.partition,
            region: parsed.region,
            endpoint,
            authority_id: parsed.authority_id,
        })
    }

    /// Builds configuration for `key_arn` targeting an explicit endpoint origin.
    /// Accepts `https://` origins, or `http://127.0.0.1` / `http://[::1]` for local testing.
    pub fn with_endpoint(
        key_arn: impl Into<String>,
        mut endpoint: Url,
    ) -> Result<Self, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let key_arn = key_arn.into();
        let parsed = parse_kms_key_arn(&key_arn)?;
        let loopback_http = endpoint.scheme() == "http"
            && endpoint
                .host_str()
                .is_some_and(|host| matches!(host, "127.0.0.1" | "[::1]"));
        if endpoint.host_str().is_none()
            || (endpoint.scheme() != "https" && !loopback_http)
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.path() != "/"
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(SecretEnvelopeError::configuration(
                "invalid-aws-kms-endpoint",
                provider,
            ));
        }
        endpoint.set_query(None);
        endpoint.set_fragment(None);
        Ok(Self {
            key_arn,
            partition: parsed.partition,
            region: parsed.region,
            endpoint,
            authority_id: parsed.authority_id,
        })
    }

    pub fn key_arn(&self) -> &str {
        &self.key_arn
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// Canonical authority identifier derived from the KMS CMK ARN, using `:`
    /// in place of `/` so it satisfies the persisted canary character contract.
    pub fn authority_id(&self) -> &str {
        &self.authority_id
    }

    pub(super) fn partition(&self) -> AwsPartition {
        self.partition
    }
}

struct ParsedKmsKeyArn {
    partition: AwsPartition,
    region: String,
    authority_id: String,
}

fn parse_kms_key_arn(arn: &str) -> Result<ParsedKmsKeyArn, SecretEnvelopeError> {
    let invalid =
        || SecretEnvelopeError::configuration("invalid-aws-kms-key-arn", KekProviderKind::AwsKms);
    let parts: Vec<&str> = arn.split(':').collect();
    if parts.len() != 6 || parts[0] != "arn" || parts[2] != "kms" {
        return Err(invalid());
    }
    let partition = AwsPartition::parse(parts[1]).ok_or_else(invalid)?;
    let region = parts[3];
    if !valid_aws_region(region) || !partition.region_matches(region) {
        return Err(invalid());
    }
    let account_id = parts[4];
    if account_id.len() != 12 || !account_id.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let Some(key_id) = parts[5].strip_prefix("key/") else {
        return Err(invalid());
    };
    if !valid_kms_key_id(key_id) {
        return Err(invalid());
    }
    let authority_id = format!(
        "arn:{}:kms:{}:{}:key:{}",
        partition.as_str(),
        region,
        account_id,
        key_id
    );
    if !valid_authority_id(&authority_id) {
        return Err(invalid());
    }
    Ok(ParsedKmsKeyArn {
        partition,
        region: region.to_owned(),
        authority_id,
    })
}

fn valid_aws_region(region: &str) -> bool {
    !region.is_empty()
        && region.len() <= 64
        && region.contains('-')
        && !region.contains("--")
        && region
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && region
            .bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn valid_kms_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= 128
        && key_id
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && key_id
            .bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && key_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

pub(super) fn read_non_empty_env(name: &str) -> Result<Option<String>, SecretEnvelopeError> {
    match std::env::var(name) {
        Ok(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(SecretEnvelopeError::configuration(
            "invalid-aws-kms-configuration",
            KekProviderKind::AwsKms,
        )),
    }
}

/// AWS KMS-backed [`KekProvider`] using direct SigV4-signed JSON-RPC 1.1 calls.
pub struct AwsKmsProvider {
    config: AwsKmsConfig,
    credentials: Arc<dyn AwsCredentialsProvider>,
    http: reqwest::Client,
    cached_credentials: Mutex<Option<AwsCredentials>>,
}

impl AwsKmsProvider {
    /// Creates an [`AwsKmsProvider`] with default bounded timeouts.
    pub fn new(
        config: AwsKmsConfig,
        credentials: Arc<dyn AwsCredentialsProvider>,
    ) -> Result<Self, SecretEnvelopeError> {
        Self::new_with_request_timeout(config, credentials, KMS_REQUEST_TIMEOUT)
    }

    /// Creates an [`AwsKmsProvider`] from environment configuration and default
    /// AWS credential discovery (static env -> EKS Pod Identity -> IRSA -> IMDSv2).
    pub fn from_env() -> Result<Self, SecretEnvelopeError> {
        let config = AwsKmsConfig::from_env()?;
        let credentials = Arc::new(DefaultAwsCredentialsProvider::from_env(&config)?);
        Self::new(config, credentials)
    }

    pub(crate) fn new_with_request_timeout(
        config: AwsKmsConfig,
        credentials: Arc<dyn AwsCredentialsProvider>,
        request_timeout: Duration,
    ) -> Result<Self, SecretEnvelopeError> {
        let https_only = config.endpoint.scheme() == "https";
        let http = reqwest::Client::builder()
            .https_only(https_only)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(KMS_CONNECT_TIMEOUT.min(request_timeout))
            .timeout(request_timeout)
            .http2_keep_alive_interval(KMS_HTTP2_KEEP_ALIVE_INTERVAL)
            .http2_keep_alive_timeout(KMS_HTTP2_KEEP_ALIVE_TIMEOUT)
            .http2_keep_alive_while_idle(true)
            .build()
            .map_err(|_| {
                SecretEnvelopeError::configuration(
                    "aws-kms-client-construction-failed",
                    KekProviderKind::AwsKms,
                )
            })?;
        Ok(Self {
            config,
            credentials,
            http,
            cached_credentials: Mutex::new(None),
        })
    }

    async fn active_credentials(&self) -> Result<AwsCredentials, SecretEnvelopeError> {
        let mut cached = self.cached_credentials.lock().await;
        let now = Instant::now();
        if let Some(creds) = cached.as_ref()
            && creds.is_fresh(now)
        {
            return Ok(creds.clone());
        }
        let fresh = self.credentials.credentials().await?;
        if fresh.is_fresh(Instant::now()) {
            *cached = Some(fresh.clone());
        } else {
            *cached = None;
        }
        Ok(fresh)
    }

    async fn invalidate_cached_credentials(&self) {
        *self.cached_credentials.lock().await = None;
    }

    async fn kms_request<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        operation: &'static str,
        payload: &Req,
        class: &'static str,
    ) -> Result<Resp, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let creds = self.active_credentials().await?;
        let body = Zeroizing::new(
            serde_json::to_vec(payload)
                .map_err(|_| SecretEnvelopeError::provider(class, provider, None, None))?,
        );
        let request = self.build_signed_request(operation, &creds, &body, class)?;
        let response = self.http.execute(request).await.map_err(|error| {
            tracing::warn!(
                failure_class = class,
                timed_out = error.is_timeout(),
                connect = error.is_connect(),
                "AWS KMS request failed"
            );
            SecretEnvelopeError::provider(class, provider, None, None)
        })?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            // Clear cached temporary credentials on client/auth failures so rotated
            // or revoked STS/Pod Identity tokens are never retained.
            if matches!(status, 400 | 401 | 403) {
                self.invalidate_cached_credentials().await;
            }
            tracing::warn!(
                failure_class = class,
                status,
                "AWS KMS request was rejected"
            );
            return Err(SecretEnvelopeError::provider(class, provider, None, None));
        }
        decode_aws_json_response(response, class).await
    }

    fn build_signed_request(
        &self,
        operation: &'static str,
        creds: &AwsCredentials,
        body: &[u8],
        class: &'static str,
    ) -> Result<reqwest::Request, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let target = format!("TrentService.{operation}");
        let mut request = self
            .http
            .post(self.config.endpoint.clone())
            .header(CONTENT_TYPE, "application/x-amz-json-1.1")
            .header("x-amz-target", target)
            .build()
            .map_err(|_| SecretEnvelopeError::provider(class, provider, None, None))?;

        let headers = request
            .headers()
            .iter()
            .map(|(name, value)| {
                let value_str = value
                    .to_str()
                    .map_err(|_| SecretEnvelopeError::provider(class, provider, None, None))?;
                Ok((name.as_str(), value_str))
            })
            .collect::<Result<Vec<_>, SecretEnvelopeError>>()?;
        let method = request.method().as_str().to_owned();
        let signable = SignableRequest::new(
            &method,
            request.url().as_str(),
            headers.iter().copied(),
            SignableBody::Bytes(body),
        )
        .map_err(|_| SecretEnvelopeError::provider(class, provider, None, None))?;

        let identity: Identity = creds.to_signing_credentials().into();
        let signing_params: SigningParams<'_> = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.config.region)
            .name("kms")
            .time(SystemTime::now())
            .settings(SigningSettings::default())
            .build()
            .map_err(|_| SecretEnvelopeError::provider(class, provider, None, None))?
            .into();
        let (instructions, _) = sign(signable, &signing_params)
            .map_err(|_| SecretEnvelopeError::provider(class, provider, None, None))?
            .into_parts();
        let (signed_headers, query_params) = instructions.into_parts();
        if !query_params.is_empty() {
            return Err(SecretEnvelopeError::provider(class, provider, None, None));
        }
        for header in signed_headers {
            let mut value = HeaderValue::from_str(header.value())
                .map_err(|_| SecretEnvelopeError::provider(class, provider, None, None))?;
            value.set_sensitive(
                header.sensitive()
                    || matches!(header.name(), "authorization" | "x-amz-security-token"),
            );
            request
                .headers_mut()
                .insert(HeaderName::from_static(header.name()), value);
        }
        *request.body_mut() = Some(body.to_vec().into());
        Ok(request)
    }

    fn validate_kms_wrapped<'a>(
        &self,
        wrapped: &'a WrappedDek,
    ) -> Result<&'a str, SecretEnvelopeError> {
        let error = |class| {
            SecretEnvelopeError::provider(
                class,
                KekProviderKind::AwsKms,
                Some(wrapped.key_version),
                Some(wrapped.format),
            )
        };
        if wrapped.provider != KekProviderKind::AwsKms
            || wrapped.key_name != DEFAULT_TRANSIT_KEY
            || wrapped.key_version == 0
            || wrapped.format != WRAPPED_DEK_FORMAT_V1
            || wrapped.nonce.is_some()
        {
            return Err(error("invalid-aws-kms-envelope"));
        }
        let encoded = std::str::from_utf8(&wrapped.ciphertext)
            .map_err(|_| error("invalid-aws-kms-envelope"))?;
        let (observed_version, blob_b64) =
            parse_kms_wrapped(encoded).ok_or_else(|| error("invalid-aws-kms-envelope"))?;
        if observed_version != wrapped.key_version {
            return Err(error("aws-kms-version-mismatch"));
        }
        validate_ciphertext_blob_b64(blob_b64, "invalid-aws-kms-envelope")?;
        Ok(blob_b64)
    }

    fn wrapped_from_blob(
        &self,
        blob_b64: &str,
        key_version: u32,
    ) -> Result<WrappedDek, SecretEnvelopeError> {
        validate_ciphertext_blob_b64(blob_b64, "invalid-aws-kms-ciphertext")?;
        let encoded = format!("{KMS_WRAPPED_PREFIX}:v{key_version}:{blob_b64}");
        Ok(WrappedDek {
            provider: KekProviderKind::AwsKms,
            key_name: DEFAULT_TRANSIT_KEY.into(),
            key_version,
            ciphertext: encoded.into_bytes(),
            nonce: None,
            format: WRAPPED_DEK_FORMAT_V1,
        })
    }
}

#[derive(Serialize)]
struct KmsGenerateDataKeyRequest<'a> {
    #[serde(rename = "KeyId")]
    key_id: &'a str,
    #[serde(rename = "KeySpec")]
    key_spec: &'static str,
    #[serde(rename = "EncryptionContext")]
    encryption_context: BTreeMap<&'static str, &'a str>,
}

#[derive(Deserialize)]
struct KmsGenerateDataKeyResponse {
    #[serde(rename = "KeyId")]
    key_id: String,
    #[serde(rename = "Plaintext")]
    plaintext: Zeroizing<String>,
    #[serde(rename = "CiphertextBlob")]
    ciphertext_blob: String,
}

#[derive(Serialize)]
struct KmsDecryptRequest<'a> {
    #[serde(rename = "KeyId")]
    key_id: &'a str,
    #[serde(rename = "CiphertextBlob")]
    ciphertext_blob: &'a str,
    #[serde(rename = "EncryptionContext")]
    encryption_context: BTreeMap<&'static str, &'a str>,
}

#[derive(Deserialize)]
struct KmsDecryptResponse {
    #[serde(rename = "KeyId")]
    key_id: String,
    #[serde(rename = "Plaintext")]
    plaintext: Zeroizing<String>,
}

#[derive(Serialize)]
struct KmsReEncryptRequest<'a> {
    #[serde(rename = "CiphertextBlob")]
    ciphertext_blob: &'a str,
    #[serde(rename = "SourceKeyId")]
    source_key_id: &'a str,
    #[serde(rename = "DestinationKeyId")]
    destination_key_id: &'a str,
    #[serde(rename = "SourceEncryptionContext")]
    source_encryption_context: BTreeMap<&'static str, &'a str>,
    #[serde(rename = "DestinationEncryptionContext")]
    destination_encryption_context: BTreeMap<&'static str, &'a str>,
}

#[derive(Deserialize)]
struct KmsReEncryptResponse {
    #[serde(rename = "KeyId")]
    key_id: String,
    #[serde(rename = "SourceKeyId")]
    source_key_id: String,
    #[serde(rename = "CiphertextBlob")]
    ciphertext_blob: String,
}

#[derive(Serialize)]
struct KmsDescribeKeyRequest<'a> {
    #[serde(rename = "KeyId")]
    key_id: &'a str,
}

#[derive(Deserialize)]
struct KmsDescribeKeyResponse {
    #[serde(rename = "KeyMetadata")]
    key_metadata: KmsKeyMetadata,
}

#[derive(Deserialize)]
struct KmsKeyMetadata {
    #[serde(rename = "Arn")]
    arn: String,
    #[serde(rename = "Enabled")]
    enabled: bool,
    #[serde(rename = "KeyState")]
    key_state: String,
    #[serde(rename = "KeyUsage")]
    key_usage: String,
}

fn kms_encryption_context(context: &DekContext) -> BTreeMap<&'static str, &str> {
    BTreeMap::from([
        (
            KMS_ENCRYPTION_CONTEXT_DOMAIN_KEY,
            KMS_ENCRYPTION_CONTEXT_DOMAIN_V1,
        ),
        (KMS_ENCRYPTION_CONTEXT_SCOPE_KEY, context.scope.as_str()),
        (
            KMS_ENCRYPTION_CONTEXT_SCOPE_ID_KEY,
            context.scope_id.as_str(),
        ),
    ])
}

#[async_trait]
impl KekProvider for AwsKmsProvider {
    fn kind(&self) -> KekProviderKind {
        KekProviderKind::AwsKms
    }

    async fn generate(&self, context: &DekContext) -> Result<GeneratedDek, SecretEnvelopeError> {
        let response: KmsGenerateDataKeyResponse = self
            .kms_request(
                "GenerateDataKey",
                &KmsGenerateDataKeyRequest {
                    key_id: &self.config.key_arn,
                    key_spec: "AES_256",
                    encryption_context: kms_encryption_context(context),
                },
                "aws-kms-datakey-failed",
            )
            .await?;
        if response.key_id != self.config.key_arn {
            return Err(SecretEnvelopeError::provider(
                "aws-kms-key-mismatch",
                KekProviderKind::AwsKms,
                None,
                Some(WRAPPED_DEK_FORMAT_V1),
            ));
        }
        let plaintext = decode_kms_dek(&response.plaintext, "aws-kms-datakey-invalid")?;
        let wrapped = self.wrapped_from_blob(&response.ciphertext_blob, KMS_INITIAL_KEY_VERSION)?;
        Ok(GeneratedDek { plaintext, wrapped })
    }

    async fn unwrap(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<Zeroizing<[u8; DEK_BYTES]>, SecretEnvelopeError> {
        let blob_b64 = self.validate_kms_wrapped(wrapped)?;
        let response: KmsDecryptResponse = self
            .kms_request(
                "Decrypt",
                &KmsDecryptRequest {
                    key_id: &self.config.key_arn,
                    ciphertext_blob: blob_b64,
                    encryption_context: kms_encryption_context(context),
                },
                "aws-kms-decrypt-failed",
            )
            .await?;
        if response.key_id != self.config.key_arn {
            return Err(SecretEnvelopeError::provider(
                "aws-kms-key-mismatch",
                KekProviderKind::AwsKms,
                Some(wrapped.key_version),
                Some(wrapped.format),
            ));
        }
        decode_kms_dek(&response.plaintext, "aws-kms-decrypt-invalid")
    }

    async fn rewrap(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<WrappedDek, SecretEnvelopeError> {
        let blob_b64 = self.validate_kms_wrapped(wrapped)?;
        let enc_ctx = kms_encryption_context(context);
        let response: KmsReEncryptResponse = self
            .kms_request(
                "ReEncrypt",
                &KmsReEncryptRequest {
                    ciphertext_blob: blob_b64,
                    source_key_id: &self.config.key_arn,
                    destination_key_id: &self.config.key_arn,
                    source_encryption_context: enc_ctx.clone(),
                    destination_encryption_context: enc_ctx,
                },
                "aws-kms-rewrap-failed",
            )
            .await?;
        if response.key_id != self.config.key_arn || response.source_key_id != self.config.key_arn {
            return Err(SecretEnvelopeError::provider(
                "aws-kms-key-mismatch",
                KekProviderKind::AwsKms,
                Some(wrapped.key_version),
                Some(wrapped.format),
            ));
        }
        self.wrapped_from_blob(&response.ciphertext_blob, wrapped.key_version)
    }

    async fn authority_id(&self) -> Result<Option<String>, SecretEnvelopeError> {
        let response: KmsDescribeKeyResponse = self
            .kms_request(
                "DescribeKey",
                &KmsDescribeKeyRequest {
                    key_id: &self.config.key_arn,
                },
                "aws-kms-authority-unavailable",
            )
            .await?;
        let meta = response.key_metadata;
        if meta.arn != self.config.key_arn
            || !meta.enabled
            || meta.key_state != "Enabled"
            || meta.key_usage != "ENCRYPT_DECRYPT"
        {
            return Err(SecretEnvelopeError::provider(
                "aws-kms-authority-mismatch",
                KekProviderKind::AwsKms,
                None,
                None,
            ));
        }
        Ok(Some(self.config.authority_id.clone()))
    }
}

pub(super) async fn read_bounded_response_bytes(
    response: reqwest::Response,
    class: &'static str,
) -> Result<Zeroizing<Vec<u8>>, SecretEnvelopeError> {
    let provider = KekProviderKind::AwsKms;
    let mut body = Zeroizing::new(Vec::new());
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk =
            chunk.map_err(|_| SecretEnvelopeError::provider(class, provider, None, None))?;
        if chunk.len() > MAX_AWS_RESPONSE_BYTES.saturating_sub(body.len()) {
            return Err(SecretEnvelopeError::provider(class, provider, None, None));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub(super) async fn decode_aws_json_response<T: for<'de> Deserialize<'de>>(
    response: reqwest::Response,
    class: &'static str,
) -> Result<T, SecretEnvelopeError> {
    let body = read_bounded_response_bytes(response, class).await?;
    serde_json::from_slice(&body)
        .map_err(|_| SecretEnvelopeError::provider(class, KekProviderKind::AwsKms, None, None))
}

fn decode_kms_dek(
    encoded: &str,
    class: &'static str,
) -> Result<Zeroizing<[u8; DEK_BYTES]>, SecretEnvelopeError> {
    let decoded =
        Zeroizing::new(STANDARD.decode(encoded).map_err(|_| {
            SecretEnvelopeError::provider(class, KekProviderKind::AwsKms, None, None)
        })?);
    let dek: [u8; DEK_BYTES] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| SecretEnvelopeError::provider(class, KekProviderKind::AwsKms, None, None))?;
    Ok(Zeroizing::new(dek))
}

fn parse_kms_wrapped(ciphertext: &str) -> Option<(u32, &str)> {
    let mut fields = ciphertext.splitn(3, ':');
    if fields.next()? != KMS_WRAPPED_PREFIX {
        return None;
    }
    let version = parse_version(fields.next()?)?;
    let payload = fields.next()?;
    if payload.is_empty() {
        return None;
    }
    Some((version, payload))
}

fn validate_ciphertext_blob_b64(
    blob_b64: &str,
    class: &'static str,
) -> Result<(), SecretEnvelopeError> {
    let decoded = STANDARD.decode(blob_b64).map_err(|_| {
        SecretEnvelopeError::provider(
            class,
            KekProviderKind::AwsKms,
            None,
            Some(WRAPPED_DEK_FORMAT_V1),
        )
    })?;
    if decoded.is_empty() || decoded.len() > MAX_KMS_CIPHERTEXT_BLOB_BYTES {
        return Err(SecretEnvelopeError::provider(
            class,
            KekProviderKind::AwsKms,
            None,
            Some(WRAPPED_DEK_FORMAT_V1),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
