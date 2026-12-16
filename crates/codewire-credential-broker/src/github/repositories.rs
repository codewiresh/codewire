//! Finite account-owned repository discovery. This is not an environment grant
//! or a general provider proxy. Its isolated caller owns original account,
//! current profile and credential-version admission before and after this call.

use std::collections::BTreeSet;

use av_credential_proxy::RedactionSet;
use base64::Engine as _;
use codewire_access::{CredentialAuthKind, CredentialMetadata, CredentialStatus};
use futures::StreamExt as _;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde::Deserialize;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use super::GitHubOAuthAdapter;
use crate::github_app::GitHubOAuthCredential;
use crate::{BrokerUpstreamRequest, BrokerUpstreamTransport};

pub const MAX_PAGE: u32 = 10_000;
pub const MAX_PAGE_SIZE: u16 = 100;
/// Maximum decoded `codewire.yaml` document size (matches `codewire_project::MAX_PROJECT_DOCUMENT_BYTES`).
pub const MAX_PROJECT_YAML_BYTES: usize = 256 * 1024;
const MAX_PROJECT_YAML_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_GIT_REF_BYTES: usize = 256;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Trusted account-operation lease, deliberately distinct from runtime grants.
/// Only the isolated authority may implement this for an owner/profile-admitted
/// exact protected version. No constructor accepts public request metadata.
pub trait GithubRepositoryAccountLease: Sized {
    fn metadata(&self) -> &CredentialMetadata;
    fn with_material<T>(self, operation: impl FnOnce(&[u8]) -> T) -> T;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepositoryDiscoveryError {
    InvalidRequest,
    Unauthorized,
    Denied,
    RateLimited,
    Unavailable,
    InvalidResponse,
}

/// Explicit response allowlist: no provider URLs, token fields or raw JSON.
#[derive(Debug, Eq, PartialEq)]
pub struct Repository {
    pub repository_id: String,
    pub full_name: String,
    pub default_branch: String,
    pub clone_url: String,
    pub is_private: bool,
    pub archived: bool,
    pub disabled: bool,
}

pub struct RepositoryPage {
    pub repositories: Vec<Repository>,
    pub has_more: bool,
}

pub async fn list_repositories(
    upstream: &dyn BrokerUpstreamTransport,
    lease: impl GithubRepositoryAccountLease,
    page: u32,
    page_size: u16,
) -> Result<RepositoryPage, RepositoryDiscoveryError> {
    use RepositoryDiscoveryError as Error;
    if page == 0 || page > MAX_PAGE || page_size == 0 || page_size > MAX_PAGE_SIZE {
        return Err(Error::InvalidRequest);
    }
    let metadata = lease.metadata();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    if metadata.provider.as_str() != "github"
        || metadata.authentication_kind != CredentialAuthKind::OAuth
        || metadata.status != CredentialStatus::Active
        || metadata.revocation_generation == 0
        || metadata.expires_at_unix.is_some_and(|expiry| expiry <= now)
    {
        return Err(Error::Denied);
    }
    let adapter = GitHubOAuthAdapter::new().map_err(|_| Error::Unavailable)?;
    // The only request is a fixed provider path with server-generated numeric
    // pagination. Never accept a caller URL, query, headers, or Link target.
    let query = format!("per_page={page_size}&page={page}&sort=full_name&direction=asc");
    let request = adapter
        .validate_request(
            "github-api",
            &Method::GET,
            "/user/repos",
            Some(&query),
            HeaderMap::from_iter([(
                http::header::ACCEPT,
                HeaderValue::from_static("application/vnd.github+json"),
            )]),
            Vec::new(),
        )
        .map_err(|_| Error::InvalidRequest)?;
    let (prepared, decoded_redaction) = lease
        .with_material(|material| {
            let credential = GitHubOAuthCredential::parse(material)
                .map_err(|_| crate::CredentialBrokerError::InvalidCredentialMaterial)?;
            let prepared = adapter.prepare_credential(request, &credential)?;
            let authorization = prepared
                .headers
                .get(http::header::AUTHORIZATION)
                .ok_or(crate::CredentialBrokerError::InvalidCredentialMaterial)?;
            // JSON escape spellings are unbounded. Retain only broker-local,
            // zeroizing matchers and check decoded allowlisted strings too. A
            // canonical App bundle serializes its token fields, so redacting
            // only the whole envelope would miss JSON-escaped bare tokens.
            let components = credential
                .redaction_components()
                .map_err(|_| crate::CredentialBrokerError::InvalidCredentialMaterial)?;
            let mut patterns = components
                .iter()
                .map(|component| component.as_slice())
                .collect::<Vec<_>>();
            patterns.push(material);
            patterns.push(authorization.as_bytes());
            let decoded_redaction = RedactionSet::new(patterns);
            Ok::<_, crate::CredentialBrokerError>((prepared, decoded_redaction))
        })
        .map_err(|_| Error::Denied)?;
    let (method, target, headers, body, filter) = prepared.into_parts();
    let response = upstream
        .execute(BrokerUpstreamRequest::new(method, target, headers, body))
        .await
        .map_err(|_| Error::Unavailable)?;
    let (status, headers, mut body) = response.into_parts();
    // Error bodies may contain sensitive provider diagnostics. Never poll them.
    if status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN
            && (headers
                .get("x-ratelimit-remaining")
                .is_some_and(|value| value == "0")
                || headers.get("retry-after").is_some_and(|value| {
                    value
                        .to_str()
                        .ok()
                        .and_then(|value| value.parse::<u32>().ok())
                        .is_some_and(|seconds| seconds <= 86_400)
                })))
    {
        return Err(Error::RateLimited);
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err(Error::Unauthorized);
    }
    if status == StatusCode::FORBIDDEN {
        return Err(Error::Denied);
    }
    if status != StatusCode::OK {
        return Err(Error::Unavailable);
    }
    let (_, mut redactor) = filter
        .begin(status, &headers)
        .map_err(|_| Error::InvalidResponse)?;
    let mut bytes = Zeroizing::new(Vec::new());
    let mut received = 0_usize;
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|_| Error::Unavailable)?;
        received = received
            .checked_add(chunk.len())
            .filter(|size| *size <= MAX_RESPONSE_BYTES)
            .ok_or(Error::InvalidResponse)?;
        bytes.extend(redactor.push(&chunk).map_err(|_| Error::InvalidResponse)?);
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(Error::InvalidResponse);
        }
    }
    bytes.extend(redactor.finish().map_err(|_| Error::InvalidResponse)?);
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(Error::InvalidResponse);
    }
    parse_repositories(&bytes, page_size, &decoded_redaction)
}

#[derive(Deserialize)]
struct ProviderRepository {
    id: u64,
    full_name: String,
    default_branch: Option<String>,
    private: bool,
    archived: bool,
    disabled: bool,
}

impl Drop for ProviderRepository {
    fn drop(&mut self) {
        self.full_name.zeroize();
        self.default_branch.zeroize();
    }
}

fn parse_repositories(
    bytes: &[u8],
    page_size: u16,
    decoded_redaction: &RedactionSet,
) -> Result<RepositoryPage, RepositoryDiscoveryError> {
    use RepositoryDiscoveryError::InvalidResponse;
    let values: Vec<ProviderRepository> =
        serde_json::from_slice(bytes).map_err(|_| InvalidResponse)?;
    if values.len() > usize::from(page_size) {
        return Err(InvalidResponse);
    }
    let has_more = values.len() == usize::from(page_size);
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let repositories = values
        .into_iter()
        .map(|mut value| {
            let branch = Zeroizing::new(value.default_branch.take().unwrap_or_default());
            let repository_id = Zeroizing::new(value.id.to_string());
            let clone_url = Zeroizing::new(format!("https://github.com/{}.git", value.full_name));
            for field in [
                value.full_name.as_bytes(),
                branch.as_bytes(),
                repository_id.as_bytes(),
                clone_url.as_bytes(),
            ] {
                if Zeroizing::new(decoded_redaction.redact_bytes(field)).as_slice() != field {
                    return Err(InvalidResponse);
                }
            }
            let Some((owner, repository)) = value.full_name.split_once('/') else {
                return Err(InvalidResponse);
            };
            let valid_owner = !owner.is_empty()
                && owner.len() <= 39
                && !owner.starts_with('-')
                && !owner.ends_with('-')
                && !owner.contains("--")
                && owner
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
            let valid_repository = !repository.is_empty()
                && repository.len() <= 100
                && !matches!(repository, "." | "..")
                && repository
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
            if value.id == 0
                || !ids.insert(value.id)
                || !names.insert(value.full_name.to_ascii_lowercase())
                || !valid_owner
                || !valid_repository
                || branch.len() > 512
                || branch.starts_with('-')
                || branch.trim() != branch.as_str()
                || branch.chars().any(char::is_control)
            {
                return Err(InvalidResponse);
            }
            Ok(Repository {
                repository_id: repository_id.to_string(),
                clone_url: clone_url.to_string(),
                full_name: std::mem::take(&mut value.full_name),
                default_branch: branch.to_string(),
                is_private: value.private,
                archived: value.archived,
                disabled: value.disabled,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    // A full last page may require one extra empty request. This deliberate
    // bounded rule avoids retaining or following a provider-controlled Link.
    Ok(RepositoryPage {
        repositories,
        has_more,
    })
}

pub fn valid_github_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 39
        && !owner.starts_with('-')
        && !owner.ends_with('-')
        && !owner.contains("--")
        && owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

pub fn valid_github_repo(repository: &str) -> bool {
    !repository.is_empty()
        && repository.len() <= 100
        && !matches!(repository, "." | "..")
        && repository
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub fn valid_github_ref(git_ref: &str) -> bool {
    if git_ref.is_empty() {
        return true;
    }
    git_ref.len() <= MAX_GIT_REF_BYTES
        && !git_ref.starts_with('-')
        && !git_ref.starts_with('/')
        && !git_ref.starts_with('.')
        && !git_ref.ends_with('/')
        && !git_ref.ends_with('.')
        && !git_ref.ends_with(".lock")
        && !git_ref.contains("..")
        && !git_ref.contains("//")
        && !git_ref.contains("@{")
        && !git_ref.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte.is_ascii_whitespace()
                || matches!(byte, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\' | b'#')
        })
}

/// Reads the root `codewire.yaml` from a GitHub repository using the
/// authenticated owner's active GitHub OAuth connection. Rejects symlinks,
/// directories, submodules, and files larger than [`MAX_PROJECT_YAML_BYTES`].
pub async fn read_project_yaml(
    upstream: &dyn BrokerUpstreamTransport,
    lease: impl GithubRepositoryAccountLease,
    owner: &str,
    repo: &str,
    git_ref: Option<&str>,
) -> Result<Option<Vec<u8>>, RepositoryDiscoveryError> {
    use RepositoryDiscoveryError as Error;
    let git_ref = git_ref.map(str::trim).filter(|value| !value.is_empty());
    if !valid_github_owner(owner)
        || !valid_github_repo(repo)
        || !git_ref.is_none_or(valid_github_ref)
    {
        return Err(Error::InvalidRequest);
    }
    let metadata = lease.metadata();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    if metadata.provider.as_str() != "github"
        || metadata.authentication_kind != CredentialAuthKind::OAuth
        || metadata.status != CredentialStatus::Active
        || metadata.revocation_generation == 0
        || metadata.expires_at_unix.is_some_and(|expiry| expiry <= now)
    {
        return Err(Error::Denied);
    }
    let mut target = Url::parse(&format!(
        "https://api.github.com/repos/{owner}/{repo}/contents/codewire.yaml"
    ))
    .map_err(|_| Error::InvalidRequest)?;
    if let Some(git_ref) = git_ref {
        target.query_pairs_mut().append_pair("ref", git_ref);
    }
    let (headers, decoded_redaction) = lease
        .with_material(|material| {
            let credential = GitHubOAuthCredential::parse(material)
                .map_err(|_| crate::CredentialBrokerError::InvalidCredentialMaterial)?;
            let token = credential
                .access_token()
                .map_err(|_| crate::CredentialBrokerError::InvalidCredentialMaterial)?;
            let authorization = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
                .map_err(|_| crate::CredentialBrokerError::InvalidCredentialMaterial)?;
            let components = credential
                .redaction_components()
                .map_err(|_| crate::CredentialBrokerError::InvalidCredentialMaterial)?;
            let mut patterns = components
                .iter()
                .map(|component| component.as_slice())
                .collect::<Vec<_>>();
            patterns.push(material);
            patterns.push(authorization.as_bytes());
            let decoded_redaction = RedactionSet::new(patterns);
            let mut headers = HeaderMap::new();
            headers.insert(http::header::AUTHORIZATION, authorization);
            headers.insert(
                http::header::ACCEPT,
                HeaderValue::from_static("application/vnd.github+json"),
            );
            headers.insert(
                http::header::USER_AGENT,
                HeaderValue::from_static("codewire-credential-broker"),
            );
            headers.insert(
                http::header::HeaderName::from_static("x-github-api-version"),
                HeaderValue::from_static("2022-11-28"),
            );
            Ok::<_, crate::CredentialBrokerError>((headers, decoded_redaction))
        })
        .map_err(|_| Error::Denied)?;

    let response = upstream
        .execute(BrokerUpstreamRequest::new(
            Method::GET,
            target,
            headers,
            Vec::new(),
        ))
        .await
        .map_err(|_| Error::Unavailable)?;
    let (status, headers, mut body) = response.into_parts();
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN
            && (headers
                .get("x-ratelimit-remaining")
                .is_some_and(|value| value == "0")
                || headers.get("retry-after").is_some_and(|value| {
                    value
                        .to_str()
                        .ok()
                        .and_then(|value| value.parse::<u32>().ok())
                        .is_some_and(|seconds| seconds <= 86_400)
                })))
    {
        return Err(Error::RateLimited);
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err(Error::Unauthorized);
    }
    if status == StatusCode::FORBIDDEN {
        return Err(Error::Denied);
    }
    if status != StatusCode::OK {
        return Err(Error::Unavailable);
    }

    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|_| Error::Unavailable)?;
        bytes
            .len()
            .checked_add(chunk.len())
            .filter(|size| *size <= MAX_PROJECT_YAML_RESPONSE_BYTES)
            .ok_or(Error::InvalidResponse)?;
        bytes.extend_from_slice(&chunk);
    }
    parse_project_yaml_response(&bytes, &decoded_redaction).map(Some)
}

#[derive(Deserialize)]
struct ProviderContentFile {
    #[serde(rename = "type")]
    kind: String,
    size: Option<u64>,
    encoding: Option<String>,
    content: Option<String>,
}

fn parse_project_yaml_response(
    bytes: &[u8],
    decoded_redaction: &RedactionSet,
) -> Result<Vec<u8>, RepositoryDiscoveryError> {
    use RepositoryDiscoveryError::InvalidResponse;
    let file: ProviderContentFile = serde_json::from_slice(bytes).map_err(|_| InvalidResponse)?;
    if file.kind != "file" || file.encoding.as_deref() != Some("base64") {
        return Err(InvalidResponse);
    }
    let max_bytes = u64::try_from(MAX_PROJECT_YAML_BYTES).map_err(|_| InvalidResponse)?;
    if file.size.is_none_or(|size| size > max_bytes) {
        return Err(InvalidResponse);
    }
    let encoded = file.content.as_deref().ok_or(InvalidResponse)?;
    let compact: Vec<u8> = encoded
        .bytes()
        .filter(|byte| !matches!(byte, b'\n' | b'\r'))
        .collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .map_err(|_| InvalidResponse)?;
    if decoded.len() > MAX_PROJECT_YAML_BYTES {
        return Err(InvalidResponse);
    }
    if Zeroizing::new(decoded_redaction.redact_bytes(&decoded)).as_slice() != decoded.as_slice() {
        return Err(InvalidResponse);
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests;
