//! AWS credential loading for [`super::AwsKmsProvider`].
//!
//! Supports explicit static credentials, EKS Pod Identity, IRSA (STS
//! `AssumeRoleWithWebIdentity`), and EC2 IMDSv2 (strictly v2, never v1).

use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use aws_credential_types::Credentials;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;
use zeroize::Zeroizing;

use super::{
    AwsKmsConfig, AwsPartition, decode_aws_json_response, read_bounded_response_bytes,
    read_non_empty_env,
};
use crate::secret_envelope::{KekProviderKind, SecretEnvelopeError};

const AWS_ACCESS_KEY_ID_ENV: &str = "AWS_ACCESS_KEY_ID";
const AWS_SECRET_ACCESS_KEY_ENV: &str = "AWS_SECRET_ACCESS_KEY";
const AWS_SESSION_TOKEN_ENV: &str = "AWS_SESSION_TOKEN";
const AWS_CONTAINER_CREDENTIALS_FULL_URI_ENV: &str = "AWS_CONTAINER_CREDENTIALS_FULL_URI";
const AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE_ENV: &str = "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE";
const AWS_CONTAINER_AUTHORIZATION_TOKEN_ENV: &str = "AWS_CONTAINER_AUTHORIZATION_TOKEN";
const AWS_WEB_IDENTITY_TOKEN_FILE_ENV: &str = "AWS_WEB_IDENTITY_TOKEN_FILE";
const AWS_ROLE_ARN_ENV: &str = "AWS_ROLE_ARN";
const AWS_ROLE_SESSION_NAME_ENV: &str = "AWS_ROLE_SESSION_NAME";
const AWS_EC2_METADATA_DISABLED_ENV: &str = "AWS_EC2_METADATA_DISABLED";

const DEFAULT_ROLE_SESSION_NAME: &str = "codewire-kms";
const DEFAULT_IMDS_BASE_URL: &str = "http://169.254.169.254";
const IMDS_TOKEN_TTL_HEADER: &str = "X-aws-ec2-metadata-token-ttl-seconds";
const IMDS_TOKEN_HEADER: &str = "X-aws-ec2-metadata-token";
const IMDS_TOKEN_TTL_SECONDS: &str = "21600";

const MAX_TOKEN_FILE_BYTES: usize = 64 * 1024;
const CREDENTIALS_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CREDENTIALS_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const CREDENTIALS_REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// Short-lived or static AWS credentials held strictly in memory with zeroized
/// secret fields and a redacted `Debug` implementation.
#[derive(Clone)]
pub struct AwsCredentials {
    pub(super) access_key_id: String,
    secret_access_key: Zeroizing<String>,
    pub(super) session_token: Option<Zeroizing<String>>,
    expires_at: Option<Instant>,
}

impl fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &"[redacted]")
            .field("secret_access_key", &"[redacted]")
            .field("has_session_token", &self.session_token.is_some())
            .field("has_expiry", &self.expires_at.is_some())
            .finish()
    }
}

impl AwsCredentials {
    /// Constructs validated AWS credentials.
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: Option<String>,
        expires_at: Option<Instant>,
    ) -> Result<Self, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let access_key_id = access_key_id.into();
        let secret_access_key = Zeroizing::new(secret_access_key.into());
        let session_token = session_token
            .filter(|token| !token.is_empty())
            .map(Zeroizing::new);
        if !valid_credential_field(&access_key_id)
            || !valid_credential_field(&secret_access_key)
            || session_token
                .as_ref()
                .is_some_and(|token| !valid_credential_field(token))
        {
            return Err(SecretEnvelopeError::provider(
                "aws-kms-credentials-invalid",
                provider,
                None,
                None,
            ));
        }
        Ok(Self {
            access_key_id,
            secret_access_key,
            session_token,
            expires_at,
        })
    }

    pub(super) fn is_fresh(&self, now: Instant) -> bool {
        match self.expires_at {
            None => true,
            Some(expires_at) => expires_at > now + CREDENTIALS_REFRESH_MARGIN,
        }
    }

    pub(super) fn to_signing_credentials(&self) -> Credentials {
        Credentials::new(
            self.access_key_id.clone(),
            (*self.secret_access_key).clone(),
            self.session_token.as_ref().map(|token| (**token).clone()),
            None,
            "codewire-aws-kms",
        )
    }
}

/// Source of AWS credentials for SigV4-signing KMS requests.
#[async_trait]
pub trait AwsCredentialsProvider: Send + Sync {
    async fn credentials(&self) -> Result<AwsCredentials, SecretEnvelopeError>;
}

/// Explicit in-memory AWS credentials provider for direct wiring and unit tests.
pub struct StaticAwsCredentialsProvider {
    credentials: AwsCredentials,
}

impl StaticAwsCredentialsProvider {
    pub fn new(credentials: AwsCredentials) -> Self {
        Self { credentials }
    }
}

#[async_trait]
impl AwsCredentialsProvider for StaticAwsCredentialsProvider {
    async fn credentials(&self) -> Result<AwsCredentials, SecretEnvelopeError> {
        Ok(self.credentials.clone())
    }
}

#[derive(Clone)]
enum PodIdentityAuth {
    TokenFile(PathBuf),
    StaticToken(Zeroizing<String>),
}

enum CredentialSource {
    Static(AwsCredentials),
    PodIdentity {
        uri: Url,
        auth: PodIdentityAuth,
    },
    WebIdentity {
        sts_endpoint: Url,
        role_arn: String,
        role_session_name: String,
        token_file: PathBuf,
    },
    ImdsV2 {
        base_url: Url,
    },
}

/// AWS credential provider supporting static env, EKS Pod Identity, IRSA
/// (`AssumeRoleWithWebIdentity`), and EC2 IMDSv2 (strictly v2, never v1).
pub struct DefaultAwsCredentialsProvider {
    source: CredentialSource,
    http: reqwest::Client,
}

impl DefaultAwsCredentialsProvider {
    /// Selects one explicit credential source from the process environment for `config`:
    /// 1. Static environment credentials (`AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY`),
    /// 2. EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI`),
    /// 3. IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`),
    /// 4. EC2 IMDSv2 (unless `AWS_EC2_METADATA_DISABLED=true`).
    ///
    /// Partial or invalid configuration in any selected source fails closed without
    /// falling back to a lower-precedence source.
    pub fn from_env(config: &AwsKmsConfig) -> Result<Self, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let access_key = read_non_empty_env(AWS_ACCESS_KEY_ID_ENV)?;
        let secret_key = read_non_empty_env(AWS_SECRET_ACCESS_KEY_ENV)?;
        if access_key.is_some() || secret_key.is_some() {
            let (Some(access_key), Some(secret_key)) = (access_key, secret_key) else {
                return Err(SecretEnvelopeError::configuration(
                    "invalid-aws-kms-credentials-config",
                    provider,
                ));
            };
            let session_token = read_non_empty_env(AWS_SESSION_TOKEN_ENV)?;
            let creds = AwsCredentials::new(access_key, secret_key, session_token, None)?;
            return Self::from_source(CredentialSource::Static(creds));
        }

        if let Some(raw_uri) = read_non_empty_env(AWS_CONTAINER_CREDENTIALS_FULL_URI_ENV)? {
            let uri: Url = raw_uri.parse().map_err(|_| {
                SecretEnvelopeError::configuration("invalid-aws-pod-identity-uri", provider)
            })?;
            let token_file = read_non_empty_env(AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE_ENV)?;
            let inline_token = read_non_empty_env(AWS_CONTAINER_AUTHORIZATION_TOKEN_ENV)?;
            let auth = match (token_file, inline_token) {
                (Some(path), _) => PodIdentityAuth::TokenFile(PathBuf::from(path)),
                (None, Some(token)) => PodIdentityAuth::StaticToken(Zeroizing::new(token)),
                (None, None) => {
                    return Err(SecretEnvelopeError::configuration(
                        "missing-aws-pod-identity-token",
                        provider,
                    ));
                }
            };
            return Self::pod_identity_with_auth(uri, auth);
        }

        let token_file = read_non_empty_env(AWS_WEB_IDENTITY_TOKEN_FILE_ENV)?;
        let role_arn = read_non_empty_env(AWS_ROLE_ARN_ENV)?;
        if token_file.is_some() || role_arn.is_some() {
            let (Some(token_file), Some(role_arn)) = (token_file, role_arn) else {
                return Err(SecretEnvelopeError::configuration(
                    "invalid-aws-web-identity-config",
                    provider,
                ));
            };
            let session_name = read_non_empty_env(AWS_ROLE_SESSION_NAME_ENV)?
                .unwrap_or_else(|| DEFAULT_ROLE_SESSION_NAME.to_owned());
            let sts_endpoint = Url::parse(&format!(
                "https://sts.{}.{}/",
                config.region(),
                config.partition().dns_suffix()
            ))
            .map_err(|_| {
                SecretEnvelopeError::configuration("invalid-aws-sts-endpoint", provider)
            })?;
            return Self::web_identity(
                sts_endpoint,
                role_arn,
                session_name,
                PathBuf::from(token_file),
            );
        }

        if read_non_empty_env(AWS_EC2_METADATA_DISABLED_ENV)?.as_deref() == Some("true") {
            return Err(SecretEnvelopeError::configuration(
                "missing-aws-kms-credentials",
                provider,
            ));
        }

        let imds_url = Url::parse(DEFAULT_IMDS_BASE_URL).map_err(|_| {
            SecretEnvelopeError::configuration("invalid-aws-imds-endpoint", provider)
        })?;
        Self::imds_v2(imds_url)
    }

    /// Constructs an EKS Pod Identity credential provider backed by a projected token file.
    pub fn pod_identity(uri: Url, token_file: PathBuf) -> Result<Self, SecretEnvelopeError> {
        Self::pod_identity_with_auth(uri, PodIdentityAuth::TokenFile(token_file))
    }

    fn pod_identity_with_auth(
        uri: Url,
        auth: PodIdentityAuth,
    ) -> Result<Self, SecretEnvelopeError> {
        validate_pod_identity_uri(&uri)?;
        Self::from_source(CredentialSource::PodIdentity { uri, auth })
    }

    /// Constructs an IRSA (`AssumeRoleWithWebIdentity`) credential provider.
    pub fn web_identity(
        sts_endpoint: Url,
        role_arn: String,
        role_session_name: String,
        token_file: PathBuf,
    ) -> Result<Self, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        validate_sts_endpoint(&sts_endpoint)?;
        if !valid_aws_role_arn(&role_arn) || !valid_role_session_name(&role_session_name) {
            return Err(SecretEnvelopeError::configuration(
                "invalid-aws-web-identity-config",
                provider,
            ));
        }
        Self::from_source(CredentialSource::WebIdentity {
            sts_endpoint,
            role_arn,
            role_session_name,
            token_file,
        })
    }

    /// Constructs an EC2 IMDSv2 credential provider (strictly IMDSv2; never falls back to IMDSv1).
    pub fn imds_v2(base_url: Url) -> Result<Self, SecretEnvelopeError> {
        validate_imds_base_url(&base_url)?;
        Self::from_source(CredentialSource::ImdsV2 { base_url })
    }

    fn from_source(source: CredentialSource) -> Result<Self, SecretEnvelopeError> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CREDENTIALS_CONNECT_TIMEOUT)
            .timeout(CREDENTIALS_REQUEST_TIMEOUT)
            .build()
            .map_err(|_| {
                SecretEnvelopeError::configuration(
                    "aws-kms-client-construction-failed",
                    KekProviderKind::AwsKms,
                )
            })?;
        Ok(Self { source, http })
    }

    async fn fetch_pod_identity(
        &self,
        uri: &Url,
        auth: &PodIdentityAuth,
    ) -> Result<AwsCredentials, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let token = match auth {
            PodIdentityAuth::TokenFile(path) => read_bounded_token_file(path).await?,
            PodIdentityAuth::StaticToken(token) => token.clone(),
        };
        let mut auth_header = HeaderValue::from_str(token.as_str()).map_err(|_| {
            SecretEnvelopeError::provider("aws-pod-identity-token-invalid", provider, None, None)
        })?;
        auth_header.set_sensitive(true);
        let response = self
            .http
            .get(uri.clone())
            .header(AUTHORIZATION, auth_header)
            .send()
            .await
            .map_err(|error| {
                tracing::warn!(
                    failure_class = "aws-pod-identity-unavailable",
                    timed_out = error.is_timeout(),
                    connect = error.is_connect(),
                    "AWS Pod Identity credential request failed"
                );
                SecretEnvelopeError::provider("aws-pod-identity-unavailable", provider, None, None)
            })?;
        if !response.status().is_success() {
            tracing::warn!(
                failure_class = "aws-pod-identity-rejected",
                status = response.status().as_u16(),
                "AWS Pod Identity credential request was rejected"
            );
            return Err(SecretEnvelopeError::provider(
                "aws-pod-identity-rejected",
                provider,
                None,
                None,
            ));
        }
        let payload: PodIdentityResponse =
            decode_aws_json_response(response, "aws-pod-identity-response-invalid").await?;
        let expires_at = parse_aws_expiration(
            payload.expiration.as_deref(),
            "aws-pod-identity-response-invalid",
        )?;
        AwsCredentials::new(
            payload.access_key_id,
            payload.secret_access_key.to_string(),
            Some(payload.token.to_string()),
            expires_at,
        )
    }

    async fn fetch_web_identity(
        &self,
        sts_endpoint: &Url,
        role_arn: &str,
        role_session_name: &str,
        token_file: &PathBuf,
    ) -> Result<AwsCredentials, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let web_identity_token = read_bounded_token_file(token_file).await?;
        let body = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("Action", "AssumeRoleWithWebIdentity")
                .append_pair("Version", "2011-06-15")
                .append_pair("RoleArn", role_arn)
                .append_pair("RoleSessionName", role_session_name)
                .append_pair("WebIdentityToken", web_identity_token.as_str())
                .finish(),
        );
        let response = self
            .http
            .post(sts_endpoint.clone())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(reqwest::header::ACCEPT, "application/json")
            .body(body.as_bytes().to_vec())
            .send()
            .await
            .map_err(|error| {
                tracing::warn!(
                    failure_class = "aws-sts-unavailable",
                    timed_out = error.is_timeout(),
                    connect = error.is_connect(),
                    "AWS STS web identity request failed"
                );
                SecretEnvelopeError::provider("aws-sts-unavailable", provider, None, None)
            })?;
        if !response.status().is_success() {
            tracing::warn!(
                failure_class = "aws-sts-rejected",
                status = response.status().as_u16(),
                "AWS STS web identity request was rejected"
            );
            return Err(SecretEnvelopeError::provider(
                "aws-sts-rejected",
                provider,
                None,
                None,
            ));
        }
        let raw = read_bounded_response_bytes(response, "aws-sts-response-invalid").await?;
        parse_sts_web_identity_credentials(&raw)
    }

    async fn fetch_imds_v2(&self, base_url: &Url) -> Result<AwsCredentials, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let token_header = self.fetch_imds_v2_token(base_url).await?;
        let role_name = self.fetch_imds_role_name(base_url, &token_header).await?;
        let creds_url = join_url_path(
            base_url,
            &[
                "latest",
                "meta-data",
                "iam",
                "security-credentials",
                &role_name,
            ],
        )?;
        let creds_response = self
            .http
            .get(creds_url)
            .header(IMDS_TOKEN_HEADER, token_header)
            .send()
            .await
            .map_err(|_| {
                SecretEnvelopeError::provider(
                    "aws-imds-credentials-unavailable",
                    provider,
                    None,
                    None,
                )
            })?;
        if !creds_response.status().is_success() {
            return Err(SecretEnvelopeError::provider(
                "aws-imds-credentials-rejected",
                provider,
                None,
                None,
            ));
        }
        let payload: ImdsCredentialsResponse =
            decode_aws_json_response(creds_response, "aws-imds-response-invalid").await?;
        if payload.code != "Success" {
            return Err(SecretEnvelopeError::provider(
                "aws-imds-response-invalid",
                provider,
                None,
                None,
            ));
        }
        let expires_at =
            parse_aws_expiration(payload.expiration.as_deref(), "aws-imds-response-invalid")?;
        AwsCredentials::new(
            payload.access_key_id,
            payload.secret_access_key.to_string(),
            Some(payload.token.to_string()),
            expires_at,
        )
    }

    async fn fetch_imds_v2_token(
        &self,
        base_url: &Url,
    ) -> Result<HeaderValue, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let token_url = join_url_path(base_url, &["latest", "api", "token"])?;
        let token_response = self
            .http
            .put(token_url)
            .header(IMDS_TOKEN_TTL_HEADER, IMDS_TOKEN_TTL_SECONDS)
            .send()
            .await
            .map_err(|error| {
                tracing::warn!(
                    failure_class = "aws-imds-token-unavailable",
                    timed_out = error.is_timeout(),
                    connect = error.is_connect(),
                    "AWS IMDSv2 token request failed"
                );
                SecretEnvelopeError::provider("aws-imds-token-unavailable", provider, None, None)
            })?;
        if !token_response.status().is_success() {
            return Err(SecretEnvelopeError::provider(
                "aws-imds-token-rejected",
                provider,
                None,
                None,
            ));
        }
        let token_bytes =
            read_bounded_response_bytes(token_response, "aws-imds-token-invalid").await?;
        let imds_token = Zeroizing::new(
            std::str::from_utf8(&token_bytes)
                .map_err(|_| {
                    SecretEnvelopeError::provider("aws-imds-token-invalid", provider, None, None)
                })?
                .trim()
                .to_owned(),
        );
        if !valid_credential_field(&imds_token) {
            return Err(SecretEnvelopeError::provider(
                "aws-imds-token-invalid",
                provider,
                None,
                None,
            ));
        }
        let mut token_header = HeaderValue::from_str(&imds_token).map_err(|_| {
            SecretEnvelopeError::provider("aws-imds-token-invalid", provider, None, None)
        })?;
        token_header.set_sensitive(true);
        Ok(token_header)
    }

    async fn fetch_imds_role_name(
        &self,
        base_url: &Url,
        token_header: &HeaderValue,
    ) -> Result<String, SecretEnvelopeError> {
        let provider = KekProviderKind::AwsKms;
        let role_list_url = join_url_path(
            base_url,
            &["latest", "meta-data", "iam", "security-credentials", ""],
        )?;
        let role_list_response = self
            .http
            .get(role_list_url)
            .header(IMDS_TOKEN_HEADER, token_header.clone())
            .send()
            .await
            .map_err(|_| {
                SecretEnvelopeError::provider("aws-imds-role-unavailable", provider, None, None)
            })?;
        if !role_list_response.status().is_success() {
            return Err(SecretEnvelopeError::provider(
                "aws-imds-role-unavailable",
                provider,
                None,
                None,
            ));
        }
        let role_bytes =
            read_bounded_response_bytes(role_list_response, "aws-imds-role-invalid").await?;
        let role_name = std::str::from_utf8(&role_bytes)
            .map_err(|_| {
                SecretEnvelopeError::provider("aws-imds-role-invalid", provider, None, None)
            })?
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .ok_or_else(|| {
                SecretEnvelopeError::provider("aws-imds-role-invalid", provider, None, None)
            })?;
        if !valid_imds_role_name(role_name) {
            return Err(SecretEnvelopeError::provider(
                "aws-imds-role-invalid",
                provider,
                None,
                None,
            ));
        }
        Ok(role_name.to_owned())
    }
}

#[async_trait]
impl AwsCredentialsProvider for DefaultAwsCredentialsProvider {
    async fn credentials(&self) -> Result<AwsCredentials, SecretEnvelopeError> {
        match &self.source {
            CredentialSource::Static(creds) => Ok(creds.clone()),
            CredentialSource::PodIdentity { uri, auth } => self.fetch_pod_identity(uri, auth).await,
            CredentialSource::WebIdentity {
                sts_endpoint,
                role_arn,
                role_session_name,
                token_file,
            } => {
                self.fetch_web_identity(sts_endpoint, role_arn, role_session_name, token_file)
                    .await
            }
            CredentialSource::ImdsV2 { base_url } => self.fetch_imds_v2(base_url).await,
        }
    }
}

fn valid_aws_role_arn(arn: &str) -> bool {
    let parts: Vec<&str> = arn.split(':').collect();
    if parts.len() != 6 || parts[0] != "arn" || parts[2] != "iam" || !parts[3].is_empty() {
        return false;
    }
    if AwsPartition::parse(parts[1]).is_none() {
        return false;
    }
    let account_id = parts[4];
    if account_id.len() != 12 || !account_id.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Some(role_path) = parts[5].strip_prefix("role/") else {
        return false;
    };
    !role_path.is_empty()
        && role_path.len() <= 512
        && role_path
            .bytes()
            .all(|byte| !byte.is_ascii_control() && !byte.is_ascii_whitespace())
}

fn valid_credential_field(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && value
            .bytes()
            .all(|byte| !byte.is_ascii_control() && !byte.is_ascii_whitespace())
}

fn valid_role_session_name(value: &str) -> bool {
    value.len() >= 2
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'=' | b',' | b'.' | b'@' | b'-' | b'_')
        })
}

fn valid_imds_role_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.contains("..")
        && value.bytes().all(|byte| {
            !byte.is_ascii_control()
                && !byte.is_ascii_whitespace()
                && !matches!(byte, b'/' | b'?' | b'#' | b'\\')
        })
}

fn validate_pod_identity_uri(uri: &Url) -> Result<(), SecretEnvelopeError> {
    let invalid = || {
        SecretEnvelopeError::configuration("invalid-aws-pod-identity-uri", KekProviderKind::AwsKms)
    };
    let Some(host) = uri.host_str() else {
        return Err(invalid());
    };
    if !uri.username().is_empty() || uri.password().is_some() || uri.fragment().is_some() {
        return Err(invalid());
    }
    let allowed_http_host = matches!(
        host,
        "169.254.170.23" | "169.254.170.2" | "[fd00:ec2::23]" | "127.0.0.1" | "[::1]" | "localhost"
    );
    if uri.scheme() != "https" && !(uri.scheme() == "http" && allowed_http_host) {
        return Err(invalid());
    }
    Ok(())
}

fn validate_sts_endpoint(uri: &Url) -> Result<(), SecretEnvelopeError> {
    let invalid =
        || SecretEnvelopeError::configuration("invalid-aws-sts-endpoint", KekProviderKind::AwsKms);
    let Some(host) = uri.host_str() else {
        return Err(invalid());
    };
    let loopback_http = uri.scheme() == "http" && matches!(host, "127.0.0.1" | "[::1]");
    if (uri.scheme() != "https" && !loopback_http)
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.path() != "/"
        || uri.query().is_some()
        || uri.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_imds_base_url(uri: &Url) -> Result<(), SecretEnvelopeError> {
    let invalid =
        || SecretEnvelopeError::configuration("invalid-aws-imds-endpoint", KekProviderKind::AwsKms);
    let Some(host) = uri.host_str() else {
        return Err(invalid());
    };
    let allowed_host = matches!(
        host,
        "169.254.169.254" | "[fd00:ec2::254]" | "127.0.0.1" | "[::1]"
    );
    if uri.scheme() != "http"
        || !allowed_host
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.path() != "/"
        || uri.query().is_some()
        || uri.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(())
}

async fn read_bounded_token_file(path: &PathBuf) -> Result<Zeroizing<String>, SecretEnvelopeError> {
    let provider = KekProviderKind::AwsKms;
    let metadata = tokio::fs::metadata(path).await.map_err(|_| {
        SecretEnvelopeError::provider("aws-identity-token-unreadable", provider, None, None)
    })?;
    if !metadata.is_file() || metadata.len() > MAX_TOKEN_FILE_BYTES as u64 {
        return Err(SecretEnvelopeError::provider(
            "aws-identity-token-invalid",
            provider,
            None,
            None,
        ));
    }
    let bytes = Zeroizing::new(tokio::fs::read(path).await.map_err(|_| {
        SecretEnvelopeError::provider("aws-identity-token-unreadable", provider, None, None)
    })?);
    if bytes.len() > MAX_TOKEN_FILE_BYTES {
        return Err(SecretEnvelopeError::provider(
            "aws-identity-token-invalid",
            provider,
            None,
            None,
        ));
    }
    let token = Zeroizing::new(
        std::str::from_utf8(&bytes)
            .map_err(|_| {
                SecretEnvelopeError::provider("aws-identity-token-invalid", provider, None, None)
            })?
            .trim()
            .to_owned(),
    );
    if token.is_empty()
        || token
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(SecretEnvelopeError::provider(
            "aws-identity-token-invalid",
            provider,
            None,
            None,
        ));
    }
    Ok(token)
}

#[derive(Deserialize)]
struct PodIdentityResponse {
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: Zeroizing<String>,
    #[serde(rename = "Token")]
    token: Zeroizing<String>,
    #[serde(rename = "Expiration")]
    expiration: Option<String>,
}

#[derive(Deserialize)]
struct ImdsCredentialsResponse {
    #[serde(rename = "Code")]
    code: String,
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: Zeroizing<String>,
    #[serde(rename = "Token")]
    token: Zeroizing<String>,
    #[serde(rename = "Expiration")]
    expiration: Option<String>,
}

#[derive(Deserialize)]
struct StsJsonEnvelope {
    #[serde(rename = "AssumeRoleWithWebIdentityResponse")]
    response: StsJsonResponse,
}

#[derive(Deserialize)]
struct StsJsonResponse {
    #[serde(rename = "AssumeRoleWithWebIdentityResult")]
    result: StsJsonResult,
}

#[derive(Deserialize)]
struct StsJsonResult {
    #[serde(rename = "Credentials")]
    credentials: StsJsonCredentials,
}

#[derive(Deserialize)]
struct StsJsonCredentials {
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: Zeroizing<String>,
    #[serde(rename = "SessionToken")]
    session_token: Zeroizing<String>,
    #[serde(rename = "Expiration")]
    expiration: Option<StsExpirationValue>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StsExpirationValue {
    Rfc3339(String),
    EpochSeconds(f64),
}

fn parse_sts_web_identity_credentials(raw: &[u8]) -> Result<AwsCredentials, SecretEnvelopeError> {
    let class = "aws-sts-response-invalid";
    if let Ok(envelope) = serde_json::from_slice::<StsJsonEnvelope>(raw) {
        let creds = envelope.response.result.credentials;
        let expires_at = match creds.expiration {
            Some(StsExpirationValue::Rfc3339(ref ts)) => {
                parse_aws_expiration(Some(ts.as_str()), class)?
            }
            Some(StsExpirationValue::EpochSeconds(secs)) => parse_epoch_expiration(secs, class)?,
            None => None,
        };
        return AwsCredentials::new(
            creds.access_key_id,
            creds.secret_access_key.to_string(),
            Some(creds.session_token.to_string()),
            expires_at,
        );
    }

    // Standard AWS STS XML fallback when an STS endpoint returns XML despite `Accept: application/json`.
    let text = std::str::from_utf8(raw)
        .map_err(|_| SecretEnvelopeError::provider(class, KekProviderKind::AwsKms, None, None))?;
    let access_key_id = extract_xml_tag(text, "AccessKeyId")
        .ok_or_else(|| SecretEnvelopeError::provider(class, KekProviderKind::AwsKms, None, None))?;
    let secret_access_key = extract_xml_tag(text, "SecretAccessKey")
        .ok_or_else(|| SecretEnvelopeError::provider(class, KekProviderKind::AwsKms, None, None))?;
    let session_token = extract_xml_tag(text, "SessionToken")
        .ok_or_else(|| SecretEnvelopeError::provider(class, KekProviderKind::AwsKms, None, None))?;
    let expiration = extract_xml_tag(text, "Expiration");
    let expires_at = parse_aws_expiration(expiration, class)?;
    AwsCredentials::new(
        access_key_id.to_owned(),
        secret_access_key.to_owned(),
        Some(session_token.to_owned()),
        expires_at,
    )
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    let value = rest[..end].trim();
    if value.is_empty() { None } else { Some(value) }
}

fn parse_aws_expiration(
    raw: Option<&str>,
    class: &'static str,
) -> Result<Option<Instant>, SecretEnvelopeError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let parsed = OffsetDateTime::parse(raw, &Rfc3339)
        .map_err(|_| SecretEnvelopeError::provider(class, KekProviderKind::AwsKms, None, None))?;
    let target: SystemTime = parsed.into();
    let remaining = target
        .duration_since(SystemTime::now())
        .unwrap_or(Duration::ZERO);
    Ok(Some(Instant::now() + remaining))
}

fn parse_epoch_expiration(
    secs: f64,
    class: &'static str,
) -> Result<Option<Instant>, SecretEnvelopeError> {
    if !secs.is_finite() || secs < 0.0 {
        return Err(SecretEnvelopeError::provider(
            class,
            KekProviderKind::AwsKms,
            None,
            None,
        ));
    }
    let target = SystemTime::UNIX_EPOCH + Duration::from_secs_f64(secs);
    let remaining = target
        .duration_since(SystemTime::now())
        .unwrap_or(Duration::ZERO);
    Ok(Some(Instant::now() + remaining))
}

fn join_url_path(base: &Url, segments: &[&str]) -> Result<Url, SecretEnvelopeError> {
    let mut url = base.clone();
    let mut path = url.path_segments_mut().map_err(|_| {
        SecretEnvelopeError::configuration(
            "aws-kms-url-construction-failed",
            KekProviderKind::AwsKms,
        )
    })?;
    path.pop_if_empty().extend(segments);
    drop(path);
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::UtcOffset;

    #[test]
    fn parse_aws_expiration_handles_rfc3339_variants_and_rejects_invalid() {
        assert!(
            parse_aws_expiration(None, "test-invalid")
                .unwrap()
                .is_none()
        );
        assert!(
            parse_aws_expiration(Some("   "), "test-invalid")
                .unwrap()
                .is_none()
        );

        let future_utc = OffsetDateTime::now_utc() + time::Duration::hours(2);
        let z_str = future_utc.format(&Rfc3339).unwrap();
        let parsed_z = parse_aws_expiration(Some(&z_str), "test-invalid")
            .unwrap()
            .expect("future UTC RFC3339 timestamp should produce an Instant");
        let remaining_z = parsed_z.saturating_duration_since(Instant::now());
        assert!(
            remaining_z > Duration::from_secs(7000) && remaining_z <= Duration::from_secs(7205)
        );

        let offset = UtcOffset::from_hms(2, 0, 0).unwrap();
        let offset_str = future_utc.to_offset(offset).format(&Rfc3339).unwrap();
        let parsed_offset = parse_aws_expiration(Some(&offset_str), "test-invalid")
            .unwrap()
            .expect("future offset RFC3339 timestamp should produce an Instant");
        let remaining_offset = parsed_offset.saturating_duration_since(Instant::now());
        assert!(
            remaining_offset > Duration::from_secs(7000)
                && remaining_offset <= Duration::from_secs(7205)
        );

        let past = parse_aws_expiration(Some("2020-01-01T00:00:00Z"), "test-invalid")
            .unwrap()
            .expect("past RFC3339 timestamp should clamp to Instant::now()");
        assert!(past.saturating_duration_since(Instant::now()) <= Duration::from_secs(1));

        assert!(parse_aws_expiration(Some("not-a-timestamp"), "test-invalid").is_err());
    }
}
