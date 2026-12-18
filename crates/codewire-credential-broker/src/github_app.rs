//! GitHub App user-to-server authorization inside the isolated credential
//! authority.
//!
//! A browser callback carries an OAuth authorization code from a GitHub App
//! installation, which this owner exchanges only from the credential authority
//! that holds the App client secret.  The resulting user token never reaches
//! the dashboard or a Sandbox.  The App's own device login
//! (`provider_oauth::github`) needs no secret and ends in the same identity
//! checks and import.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures::StreamExt as _;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use zeroize::{Zeroize as _, Zeroizing};

use crate::{BrokerUpstreamRequest, BrokerUpstreamTransport};

const TOKEN_EXCHANGE_URL: &str = "https://github.com/login/oauth/access_token";
const USER_URL: &str = "https://api.github.com/user";
const INSTALLATIONS_URL: &str = "https://api.github.com/user/installations";
const MAX_AUTHORIZATION_CODE_BYTES: usize = 1024;
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_TOKEN_BYTES: usize = 4096;
const MAX_ACCOUNT_BYTES: usize = 39;
const MAX_INSTALLATION_PAGES: u32 = 10;
const GITHUB_APP_BUNDLE_PREFIX: &[u8] = b"codewire-github-app-user-v1:";
const GITHUB_APP_BUNDLE_VERSION: u8 = 1;
const ACCESS_TOKEN_RENEWAL_SKEW_SECONDS: u64 = 5 * 60;
/// How long GitHub issues a GitHub App user access token for: eight hours
/// (GitHub's documentation, "Refreshing user access tokens"). The bundle
/// stores the token's expiry and not when it was issued, so the time of a
/// sign-in's last rotation is its expiry less this
/// ([`GitHubAppUserOAuthBundle::rotated_at_unix`], #5078). If GitHub issues
/// another lifetime, that time is off by the difference, and
/// [`bundle_from_expiring_tokens`] logs it.
pub(crate) const GITHUB_APP_USER_TOKEN_LIFETIME_SECONDS: u64 = 8 * 60 * 60;
const MIN_ACCESS_TOKEN_LIFETIME_SECONDS: u64 = 60;
const MAX_ACCESS_TOKEN_LIFETIME_SECONDS: u64 = 24 * 60 * 60;
const MIN_REFRESH_TOKEN_LIFETIME_SECONDS: u64 = 60;
const MAX_REFRESH_TOKEN_LIFETIME_SECONDS: u64 = 366 * 24 * 60 * 60;

/// Deliberately non-Debug configuration for one registered GitHub App.
/// `client_secret` is only ever used to build the fixed token-exchange body
/// and the Basic authorization of a token revocation.
pub struct GitHubAppAuthorizationConfig {
    client_id: String,
    client_secret: Zeroizing<String>,
    app_slug: String,
    callback_url: String,
}

impl GitHubAppAuthorizationConfig {
    pub fn new(
        client_id: String,
        client_secret: Zeroizing<String>,
        app_slug: String,
        callback_url: String,
    ) -> Result<Self, GitHubAppAuthorizationError> {
        if !valid_client_value(&client_id)
            || !valid_client_value(&client_secret)
            || !valid_app_slug(&app_slug)
            || !valid_callback_url(&callback_url)
        {
            return Err(GitHubAppAuthorizationError::Configuration);
        }
        Ok(Self {
            client_id,
            client_secret,
            app_slug,
            callback_url,
        })
    }

    /// Revokes the user's token in a stored App bundle at GitHub when its
    /// credential is deleted (#4717 C6); the token never leaves this crate,
    /// over a transport that admits only that request
    /// (`HttpProvider::GitHubAppTokenRevocation`).
    pub async fn revoke_user_token(
        &self,
        upstream: &std::sync::Arc<dyn crate::BrokerUpstreamTransport>,
        bundle: &GitHubAppUserOAuthBundle,
    ) -> crate::provider_oauth::ProviderRevocation {
        use crate::provider_oauth::{ProviderRevocation, RevocationFailure};
        let Ok(payload) = parse_bundle_payload(&bundle.bytes) else {
            return ProviderRevocation::Failed(RevocationFailure::Unreadable);
        };
        // GitHub cannot be asked with an expired access token; refreshing
        // first is #4896.
        if unix_now().map_or(true, |now| payload.access_expires_at_unix <= now) {
            return ProviderRevocation::Failed(RevocationFailure::Expired);
        }
        crate::provider_oauth::github::revoke_app_token(
            upstream,
            &self.client_id,
            &self.client_secret,
            &payload.access_token,
        )
        .await
    }

    /// The same App's public identity for its device login, which needs no
    /// client secret.
    pub fn device_login_config(
        &self,
    ) -> Result<crate::provider_oauth::github::GitHubDeviceLoginConfig, GitHubAppAuthorizationError>
    {
        crate::provider_oauth::github::GitHubDeviceLoginConfig::new(
            self.client_id.clone(),
            self.app_slug.clone(),
        )
    }
}

/// Canonical protected material for a rotating GitHub App user-to-server
/// credential. The versioned envelope is deliberately distinct from legacy raw
/// GitHub CLI token bytes. It has no Debug, Clone, or serialization surface.
pub struct GitHubAppUserOAuthBundle {
    bytes: Zeroizing<Vec<u8>>,
}

impl GitHubAppUserOAuthBundle {
    /// Whether material claims to use the versioned GitHub App form. Callers
    /// use this only to choose the closed App refresh path; they must parse it
    /// successfully before treating it as a credential.
    pub fn is_tagged(bytes: &[u8]) -> bool {
        bytes.starts_with(GITHUB_APP_BUNDLE_PREFIX)
    }

    /// Decode only the tagged canonical form. Callers must never fall back to a
    /// raw token when bytes claim to be a GitHub App bundle but fail validation.
    pub fn parse(bytes: &[u8]) -> Result<Self, GitHubAppAuthorizationError> {
        let payload = parse_bundle_payload(bytes)?;
        Self::from_payload(payload)
    }

    pub fn into_bytes(mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(std::mem::take(&mut *self.bytes))
    }

    pub(crate) fn access_token(&self) -> Result<Zeroizing<String>, GitHubAppAuthorizationError> {
        Ok(parse_bundle_payload(&self.bytes)?.access_token)
    }

    pub fn should_refresh(&self, now_unix: u64) -> Result<bool, GitHubAppAuthorizationError> {
        let payload = parse_bundle_payload(&self.bytes)?;
        if payload.refresh_expires_at_unix <= now_unix {
            return Err(GitHubAppAuthorizationError::Denied);
        }
        Ok(payload.access_expires_at_unix
            <= now_unix.saturating_add(ACCESS_TOKEN_RENEWAL_SKEW_SECONDS))
    }

    /// When this sign-in was last rotated, in Unix seconds: its access
    /// token's stored expiry less the lifetime GitHub issues such a token
    /// for. Every exchange writes that expiry with the rotated tokens, so
    /// the time holds for one sign-in across every broker that serves it and
    /// across their restarts, with no change to the stored form (#5078). An
    /// expiry earlier than one lifetime reads as the beginning of time.
    pub(crate) fn rotated_at_unix(&self) -> Result<u64, GitHubAppAuthorizationError> {
        Ok(parse_bundle_payload(&self.bytes)?
            .access_expires_at_unix
            .saturating_sub(GITHUB_APP_USER_TOKEN_LIFETIME_SECONDS))
    }

    /// Access- and refresh-token expiry, in Unix seconds, from the validated
    /// bundle. Neither value is material; both were derived at rotation time.
    #[cfg(feature = "platform")]
    pub(crate) fn expiry_times(&self) -> Result<(u64, u64), GitHubAppAuthorizationError> {
        let payload = parse_bundle_payload(&self.bytes)?;
        Ok((
            payload.access_expires_at_unix,
            payload.refresh_expires_at_unix,
        ))
    }

    pub(crate) fn redaction_components(
        &self,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, GitHubAppAuthorizationError> {
        let payload = parse_bundle_payload(&self.bytes)?;
        Ok(vec![
            Zeroizing::new(payload.access_token.as_bytes().to_vec()),
            Zeroizing::new(payload.refresh_token.as_bytes().to_vec()),
        ])
    }

    fn from_initial_response(
        response: TokenResponse,
        now_unix: u64,
        user_id: u64,
        app_slug: String,
        installation_id: u64,
    ) -> Result<GitHubAppAuthorizationMaterial, GitHubAppAuthorizationError> {
        response.into_initial_material(now_unix, user_id, app_slug, installation_id)
    }

    fn from_refresh_response(
        response: TokenResponse,
        now_unix: u64,
        expected: GitHubAppRefreshExpectation,
    ) -> Result<Self, GitHubAppAuthorizationError> {
        response.into_refresh_bundle(now_unix, expected)
    }

    fn refresh_expectation(
        &self,
    ) -> Result<(Zeroizing<String>, GitHubAppRefreshExpectation), GitHubAppAuthorizationError> {
        let payload = parse_bundle_payload(&self.bytes)?;
        Ok((
            payload.refresh_token,
            GitHubAppRefreshExpectation {
                user_id: payload.user_id,
                app_slug: payload.app_slug,
                installation_id: payload.installation_id,
            },
        ))
    }

    fn from_payload(
        payload: GitHubAppUserOAuthPayload,
    ) -> Result<Self, GitHubAppAuthorizationError> {
        validate_bundle_payload(&payload)?;
        let mut json = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|_| GitHubAppAuthorizationError::InvalidResponse)?,
        );
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            GITHUB_APP_BUNDLE_PREFIX
                .len()
                .checked_add(json.len())
                .ok_or(GitHubAppAuthorizationError::InvalidResponse)?,
        ));
        bytes.extend_from_slice(GITHUB_APP_BUNDLE_PREFIX);
        bytes.extend_from_slice(&json);
        json.zeroize();
        Ok(Self { bytes })
    }
}

/// The access token in stored GitHub OAuth material, for host-side Git such as
/// a repository checkout: a raw token as stored, or an App bundle's access
/// token while it is not due for renewal. A token due for renewal returns
/// `Unavailable` (refresh it first); an expired refresh token, `Denied`.
pub fn github_access_token(
    material: &[u8],
    now_unix: u64,
) -> Result<Zeroizing<String>, GitHubAppAuthorizationError> {
    let credential = GitHubOAuthCredential::parse(material)?;
    if credential.should_refresh(now_unix)? {
        return Err(GitHubAppAuthorizationError::Unavailable);
    }
    credential.access_token()
}

/// Closed GitHub credential material accepted by the fixed GitHub proxy. Raw
/// material remains for the CLI device flow and existing non-expiring user
/// tokens. A malformed tagged App bundle is never interpreted as raw bytes.
pub(crate) enum GitHubOAuthCredential {
    Raw(Zeroizing<Vec<u8>>),
    App(GitHubAppUserOAuthBundle),
}

impl GitHubOAuthCredential {
    pub(crate) fn parse(material: &[u8]) -> Result<Self, GitHubAppAuthorizationError> {
        if GitHubAppUserOAuthBundle::is_tagged(material) {
            return GitHubAppUserOAuthBundle::parse(material).map(Self::App);
        }
        if material.is_empty()
            || material.len() > MAX_TOKEN_BYTES
            || !material.iter().all(|byte| byte.is_ascii_graphic())
        {
            return Err(GitHubAppAuthorizationError::InvalidResponse);
        }
        Ok(Self::Raw(Zeroizing::new(material.to_vec())))
    }

    pub(crate) fn access_token(&self) -> Result<Zeroizing<String>, GitHubAppAuthorizationError> {
        match self {
            Self::Raw(token) => String::from_utf8(token.to_vec())
                .map(Zeroizing::new)
                .map_err(|_| GitHubAppAuthorizationError::InvalidResponse),
            Self::App(bundle) => bundle.access_token(),
        }
    }

    pub(crate) fn should_refresh(
        &self,
        now_unix: u64,
    ) -> Result<bool, GitHubAppAuthorizationError> {
        match self {
            Self::Raw(_) => Ok(false),
            Self::App(bundle) => bundle.should_refresh(now_unix),
        }
    }

    pub(crate) fn into_app(self) -> Option<GitHubAppUserOAuthBundle> {
        match self {
            Self::Raw(_) => None,
            Self::App(bundle) => Some(bundle),
        }
    }

    /// When a rotating sign-in was last rotated
    /// ([`GitHubAppUserOAuthBundle::rotated_at_unix`]), or `None` for a raw
    /// token, which has nothing to rotate with and is never rotated.
    pub(crate) fn rotated_at_unix(&self) -> Result<Option<u64>, GitHubAppAuthorizationError> {
        match self {
            Self::Raw(_) => Ok(None),
            Self::App(bundle) => bundle.rotated_at_unix().map(Some),
        }
    }

    pub(crate) fn redaction_components(
        &self,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, GitHubAppAuthorizationError> {
        match self {
            Self::Raw(token) => Ok(vec![Zeroizing::new(token.to_vec())]),
            Self::App(bundle) => bundle.redaction_components(),
        }
    }
}

enum GitHubAppAuthorizationMaterial {
    Raw(Zeroizing<Vec<u8>>),
    Bundle(GitHubAppUserOAuthBundle),
}

impl GitHubAppAuthorizationMaterial {
    fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Raw(bytes) => bytes,
            Self::Bundle(bundle) => bundle.into_bytes(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GitHubAppUserOAuthPayload {
    version: u8,
    access_token: Zeroizing<String>,
    access_expires_at_unix: u64,
    refresh_token: Zeroizing<String>,
    refresh_expires_at_unix: u64,
    user_id: u64,
    app_slug: String,
    installation_id: u64,
    /// Reserved, and never written yet: when the sign-in was last rotated.
    /// Readers shipped before this field refuse a bundle that has it, so
    /// this reader accepts it for one release before any writer stores it
    /// (#5078). Until then the time is derived from the access token's
    /// expiry. Every other unknown field is still refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refreshed_at_unix: Option<u64>,
}

struct GitHubAppRefreshExpectation {
    user_id: u64,
    app_slug: String,
    installation_id: u64,
}

/// One account (user or organization) where the App is installed, as public
/// metadata: GitHub shows the same on the App's installation pages.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitHubAppInstallationReach {
    pub account: String,
    /// All of the account's repositories, or only the ones selected for it.
    pub all_repositories: bool,
    /// Set when this installation has not granted every permission Codewire
    /// needs, usually because its owner has not yet accepted the App's
    /// updated permission request. Reported at connect time, never stored.
    pub pending_permissions: Option<GitHubAppPendingPermissions>,
}

/// Where an installation's owner accepts the permissions Codewire needs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GitHubAppPendingPermissions {
    pub installation_id: u64,
    pub account_kind: GitHubAccountKind,
}

/// The kind of account a GitHub App installation belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitHubAccountKind {
    User,
    Organization,
    /// Accepted in the enterprise's own settings, which have no
    /// per-installation page Codewire can link.
    Enterprise,
}

impl GitHubAccountKind {
    fn from_type(value: &str) -> Self {
        match value {
            "Organization" => Self::Organization,
            "Enterprise" => Self::Enterprise,
            _ => Self::User,
        }
    }
}

/// The permissions Codewire's GitHub route needs, with the lowest level that
/// serves each: push and pull requests through the proxy, and repository
/// metadata for every listing.
const REQUIRED_PERMISSIONS: [(&str, PermissionLevel); 3] = [
    ("contents", PermissionLevel::Write),
    ("pull_requests", PermissionLevel::Write),
    ("metadata", PermissionLevel::Read),
];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum PermissionLevel {
    Read,
    Write,
    Admin,
}

impl PermissionLevel {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

/// Whether GitHub's granted permissions for an installation fall short of
/// what Codewire needs. GitHub always lists an installation's permissions; a
/// listing without them is treated as falling short, so the one case this
/// check exists for (an installation still on an earlier grant) is never
/// passed over in silence.
fn permissions_fall_short(granted: Option<&std::collections::BTreeMap<String, String>>) -> bool {
    let Some(granted) = granted else {
        return true;
    };
    REQUIRED_PERMISSIONS.iter().any(|(name, needed)| {
        granted
            .get(*name)
            .and_then(|level| PermissionLevel::parse(level))
            .is_none_or(|level| level < *needed)
    })
}

impl GitHubAppPendingPermissions {
    /// GitHub's settings page for this installation, where its owner reviews
    /// and accepts the App's permission request. Built from the numeric
    /// installation ID and a validated login, never from response URLs. An
    /// enterprise has no such page to link.
    pub fn settings_url(&self, account: &str) -> Option<String> {
        match self.account_kind {
            GitHubAccountKind::User => Some(format!(
                "https://github.com/settings/installations/{}",
                self.installation_id
            )),
            GitHubAccountKind::Organization => Some(format!(
                "https://github.com/organizations/{account}/settings/installations/{}",
                self.installation_id
            )),
            GitHubAccountKind::Enterprise => None,
        }
    }
}

/// A protected GitHub user token plus the verified GitHub login.  This type
/// intentionally has no Debug/Clone/serialization implementation.
pub struct GitHubAppAuthorizationImport {
    material: Zeroizing<Vec<u8>>,
    account_hint: String,
    reach: Vec<GitHubAppInstallationReach>,
}

impl GitHubAppAuthorizationImport {
    /// The verified GitHub login is public credential metadata, not provider
    /// material. It lets the authority keep a reconnect bound to the identity
    /// that existing profiles already reference.
    pub fn account_hint(&self) -> &str {
        &self.account_hint
    }

    /// The accounts whose repositories this login can reach through the App.
    pub fn reach(&self) -> &[GitHubAppInstallationReach] {
        &self.reach
    }

    pub fn take_import(
        &mut self,
    ) -> Result<(Zeroizing<Vec<u8>>, Option<String>), GitHubAppAuthorizationError> {
        if self.material.is_empty() || self.account_hint.is_empty() {
            return Err(GitHubAppAuthorizationError::InvalidResponse);
        }
        Ok((
            Zeroizing::new(std::mem::take(&mut *self.material)),
            Some(std::mem::take(&mut self.account_hint)),
        ))
    }
}

/// The only owner permitted to exchange browser callback codes or rotate user
/// tokens for the configured App.  Its upstream transport must be resolved
/// with the separate GitHub App authorization destination family, never the
/// Sandbox bridge transport.
pub struct GitHubAppAuthorizationOwner {
    client: AppClient,
    upstream: Arc<dyn BrokerUpstreamTransport>,
}

impl GitHubAppAuthorizationOwner {
    /// Whether the App's refresh endpoint has no address here (#5286): a
    /// refresh is then not begun.
    pub(crate) fn unserved(&self) -> bool {
        self.upstream.slot_unserved("github")
    }
}

/// Credential-service holds the App's client secret and exchanges browser
/// callback codes. A local `cw` is a public client: it only rotates tokens
/// from the App's device login, which GitHub accepts with the client ID alone.
enum AppClient {
    Confidential(GitHubAppAuthorizationConfig),
    Public(crate::provider_oauth::github::GitHubDeviceLoginConfig),
}

impl GitHubAppAuthorizationOwner {
    pub fn new(
        config: GitHubAppAuthorizationConfig,
        upstream: Arc<dyn BrokerUpstreamTransport>,
    ) -> Self {
        Self {
            client: AppClient::Confidential(config),
            upstream,
        }
    }

    /// A refresh-only owner without the client secret, for device-login
    /// tokens on a local placement. It cannot complete a browser callback.
    pub fn public_client(
        config: crate::provider_oauth::github::GitHubDeviceLoginConfig,
        upstream: Arc<dyn BrokerUpstreamTransport>,
    ) -> Self {
        Self {
            client: AppClient::Public(config),
            upstream,
        }
    }

    /// Revokes the user's token in `bundle` at GitHub with this App's secret
    /// (#4717 C6), over `revocation`, a transport admitting only that request.
    /// `None` for a public client: it holds no secret, so GitHub cannot be
    /// asked, and the caller says where the person revokes it instead.
    pub async fn revoke_user_token(
        &self,
        revocation: &Arc<dyn BrokerUpstreamTransport>,
        bundle: &GitHubAppUserOAuthBundle,
    ) -> Option<crate::provider_oauth::ProviderRevocation> {
        match &self.client {
            AppClient::Confidential(config) => {
                Some(config.revoke_user_token(revocation, bundle).await)
            }
            AppClient::Public(_) => None,
        }
    }

    fn client_id(&self) -> &str {
        match &self.client {
            AppClient::Confidential(config) => &config.client_id,
            AppClient::Public(config) => config.client_id(),
        }
    }

    fn app_slug(&self) -> &str {
        match &self.client {
            AppClient::Confidential(config) => &config.app_slug,
            AppClient::Public(config) => config.app_slug(),
        }
    }

    /// Exchange one browser callback code, verify its GitHub user identity,
    /// and prove the user has an installation of this exact App.  The caller
    /// owns browser-state validation and durable publication fences.
    pub async fn complete(
        &self,
        mut authorization_code: Zeroizing<Vec<u8>>,
    ) -> Result<GitHubAppAuthorizationImport, GitHubAppAuthorizationError> {
        if !valid_authorization_code(&authorization_code) {
            authorization_code.zeroize();
            return Err(GitHubAppAuthorizationError::InvalidAuthorizationCode);
        }
        let response = self.exchange_authorization_code(&authorization_code).await;
        authorization_code.zeroize();
        import_initial_authorization(self.upstream.as_ref(), self.app_slug(), response?).await
    }

    /// Rotate an already-validated expiring GitHub App user credential. This
    /// owner is configured only inside credential-service, which is the sole
    /// holder of the App client secret and the private finite provider route.
    /// Durable reservation, promotion, and current-caller admission stay with
    /// the surrounding authority; this method never publishes material.
    pub async fn refresh(
        &self,
        bundle: GitHubAppUserOAuthBundle,
    ) -> Result<GitHubAppUserOAuthBundle, GitHubAppRefreshError> {
        let (refresh_token, expected) = bundle
            .refresh_expectation()
            .map_err(GitHubAppRefreshError::permanent)?;
        let response = self.exchange_refresh(&refresh_token).await?;
        let user = user(self.upstream.as_ref(), &response.access_token)
            .await
            .map_err(GitHubAppRefreshError::from_authorization)?;
        if user.id != expected.user_id {
            return Err(GitHubAppRefreshError::Permanent);
        }
        let installation_id = verify_installation(
            self.upstream.as_ref(),
            self.app_slug(),
            &response.access_token,
            Some(expected.installation_id),
        )
        .await
        .map_err(GitHubAppRefreshError::from_authorization)?;
        if installation_id != expected.installation_id || expected.app_slug != self.app_slug() {
            return Err(GitHubAppRefreshError::Permanent);
        }
        GitHubAppUserOAuthBundle::from_refresh_response(response, unix_now_refresh()?, expected)
            .map_err(GitHubAppRefreshError::permanent)
    }

    /// The installations of this App that the connection's user can see and
    /// that fall short of what Codewire needs: connect's own
    /// `/user/installations` comparison, on the first page of 100 (#2712).
    /// `material` is the stored connection, an App bundle or a non-expiring
    /// token. Read only: it never rotates anything. Each entry carries a
    /// validated login, the numeric installation ID and the account kind,
    /// nothing else from GitHub. A 401 is `Unauthorized`, so the caller may
    /// renew an App bundle once and ask again; any other answer that is not
    /// a listing is `Unavailable`.
    pub async fn pending_permissions(
        &self,
        material: &[u8],
    ) -> Result<Vec<GitHubAppInstallationReach>, GitHubAppStatusError> {
        let token = GitHubOAuthCredential::parse(material)
            .and_then(|credential| credential.access_token())
            .map_err(|_| GitHubAppStatusError::Unavailable)?;
        let response = request(
            self.upstream.as_ref(),
            Method::GET,
            &format!("{INSTALLATIONS_URL}?per_page=100&page=1"),
            authorization_headers(&token).map_err(|_| GitHubAppStatusError::Unavailable)?,
            Vec::new(),
        )
        .await
        .map_err(|_| GitHubAppStatusError::Unavailable)?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(GitHubAppStatusError::Unauthorized);
        }
        let listing: InstallationsResponse = response_json(response)
            .await
            .map_err(|_| GitHubAppStatusError::Unavailable)?;
        let mut pending: Vec<_> = listing
            .installations
            .into_iter()
            .filter(|installation| installation.id > 0 && installation.app_slug == self.app_slug())
            .filter_map(installation_reach)
            .filter(|reach| reach.pending_permissions.is_some())
            .collect();
        pending.sort_by(|left, right| left.account.cmp(&right.account));
        pending.dedup();
        Ok(pending)
    }

    async fn exchange_authorization_code(
        &self,
        authorization_code: &[u8],
    ) -> Result<TokenResponse, GitHubAppAuthorizationError> {
        let AppClient::Confidential(config) = &self.client else {
            return Err(GitHubAppAuthorizationError::Configuration);
        };
        let code = std::str::from_utf8(authorization_code)
            .map_err(|_| GitHubAppAuthorizationError::InvalidAuthorizationCode)?;
        let mut body = {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            serializer.append_pair("client_id", &config.client_id);
            serializer.append_pair("client_secret", &config.client_secret);
            serializer.append_pair("code", code);
            serializer.append_pair("redirect_uri", &config.callback_url);
            Zeroizing::new(serializer.finish().into_bytes())
        };
        let response = request(
            self.upstream.as_ref(),
            Method::POST,
            TOKEN_EXCHANGE_URL,
            HeaderMap::from_iter([
                (header::ACCEPT, HeaderValue::from_static("application/json")),
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                ),
                (
                    header::USER_AGENT,
                    HeaderValue::from_static("Codewire-Credential-Service"),
                ),
            ]),
            std::mem::take(&mut *body),
        )
        .await?;
        let response: TokenResponse = response_json(response).await?;
        if !response.is_user_token() {
            return Err(GitHubAppAuthorizationError::InvalidResponse);
        }
        Ok(response)
    }

    async fn exchange_refresh(
        &self,
        refresh_token: &str,
    ) -> Result<TokenResponse, GitHubAppRefreshError> {
        if !valid_refresh_token(refresh_token) {
            return Err(GitHubAppRefreshError::Permanent);
        }
        let mut body = {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            serializer.append_pair("client_id", self.client_id());
            // GitHub requires the secret except for device-flow tokens, so
            // a public client sends only its client ID.
            if let AppClient::Confidential(config) = &self.client {
                serializer.append_pair("client_secret", &config.client_secret);
            }
            serializer.append_pair("grant_type", "refresh_token");
            serializer.append_pair("refresh_token", refresh_token);
            Zeroizing::new(serializer.finish().into_bytes())
        };
        let target = Url::parse(TOKEN_EXCHANGE_URL).map_err(|_| {
            GitHubAppRefreshError::NotSent(crate::BrokerUpstreamError::DestinationDenied)
        })?;
        let response = self
            .upstream
            .execute(BrokerUpstreamRequest::new(
                Method::POST,
                target,
                HeaderMap::from_iter([
                    (header::ACCEPT, HeaderValue::from_static("application/json")),
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/x-www-form-urlencoded"),
                    ),
                    (
                        header::USER_AGENT,
                        HeaderValue::from_static("Codewire-Credential-Service"),
                    ),
                ]),
                std::mem::take(&mut *body),
            ))
            .await
            .map_err(|error| {
                if error.is_not_sent() {
                    GitHubAppRefreshError::NotSent(error)
                } else {
                    GitHubAppRefreshError::Uncertain
                }
            })?;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            return Err(rate_limited(response).await);
        }
        let response: TokenResponse = response_json(response)
            .await
            .map_err(GitHubAppRefreshError::from_authorization)?;
        if !response.is_user_token() {
            return Err(GitHubAppRefreshError::Permanent);
        }
        Ok(response)
    }
}

/// Verify a fresh token's GitHub user and that user's installation of this
/// App, then build the canonical import. Every initial authorization, from
/// the browser callback or a device login, passes through here.
pub(crate) async fn import_initial_authorization(
    upstream: &dyn BrokerUpstreamTransport,
    app_slug: &str,
    response: TokenResponse,
) -> Result<GitHubAppAuthorizationImport, GitHubAppAuthorizationError> {
    let user = user(upstream, &response.access_token).await?;
    let (installation_id, reach) =
        app_installations(upstream, app_slug, &response.access_token).await?;
    let material = GitHubAppUserOAuthBundle::from_initial_response(
        response,
        unix_now()?,
        user.id,
        app_slug.to_owned(),
        installation_id,
    )
    .map(GitHubAppAuthorizationMaterial::into_bytes)?;
    Ok(GitHubAppAuthorizationImport {
        material,
        account_hint: user.login,
        reach,
    })
}

/// The first installation of this App the login can use (the one a bundle
/// binds, as `verify_installation` finds it) and every account it is
/// installed on, for the person connecting to see what Codewire can reach.
/// Accounts without a valid login are omitted from the reach; they never
/// widen access.
async fn app_installations(
    upstream: &dyn BrokerUpstreamTransport,
    app_slug: &str,
    token: &str,
) -> Result<(u64, Vec<GitHubAppInstallationReach>), GitHubAppAuthorizationError> {
    let mut first = None;
    let mut reach = Vec::new();
    for page in 1..=MAX_INSTALLATION_PAGES {
        let target = format!("{INSTALLATIONS_URL}?per_page=100&page={page}");
        let response = request(
            upstream,
            Method::GET,
            &target,
            authorization_headers(token)?,
            Vec::new(),
        )
        .await?;
        let response: InstallationsResponse = response_json(response).await?;
        let last = response.installations.len() < 100;
        for installation in response.installations {
            if installation.id == 0 || installation.app_slug != app_slug {
                continue;
            }
            first.get_or_insert(installation.id);
            reach.extend(installation_reach(installation));
        }
        if last {
            let installation_id = first.ok_or(GitHubAppAuthorizationError::InstallationRequired)?;
            reach.sort_by(|left, right| left.account.cmp(&right.account));
            reach.dedup();
            return Ok((installation_id, reach));
        }
    }
    // Exhausting the bounded listing is not proof that the App is absent.
    match first {
        Some(installation_id) => Ok((installation_id, reach)),
        None => Err(GitHubAppAuthorizationError::Unavailable),
    }
}

/// What one installation of this App reaches, compared with what Codewire
/// needs. Connect and the live status check share it (#2712). An account
/// without a valid login is omitted; it never widens access.
fn installation_reach(installation: Installation) -> Option<GitHubAppInstallationReach> {
    let account = installation.account?;
    if !valid_login(&account.login) {
        return None;
    }
    let pending_permissions =
        permissions_fall_short(installation.permissions.as_ref()).then(|| {
            GitHubAppPendingPermissions {
                installation_id: installation.id,
                account_kind: GitHubAccountKind::from_type(&account.kind),
            }
        });
    Some(GitHubAppInstallationReach {
        account: account.login,
        all_repositories: installation.repository_selection == "all",
        pending_permissions,
    })
}

async fn user(
    upstream: &dyn BrokerUpstreamTransport,
    token: &str,
) -> Result<VerifiedUser, GitHubAppAuthorizationError> {
    let response = request(
        upstream,
        Method::GET,
        USER_URL,
        authorization_headers(token)?,
        Vec::new(),
    )
    .await?;
    let response: UserResponse = response_json(response).await?;
    if response.id == 0 || !valid_login(&response.login) {
        return Err(GitHubAppAuthorizationError::InvalidResponse);
    }
    Ok(VerifiedUser {
        id: response.id,
        login: response.login,
    })
}

async fn verify_installation(
    upstream: &dyn BrokerUpstreamTransport,
    app_slug: &str,
    token: &str,
    expected_installation_id: Option<u64>,
) -> Result<u64, GitHubAppAuthorizationError> {
    for page in 1..=MAX_INSTALLATION_PAGES {
        let target = format!("{INSTALLATIONS_URL}?per_page=100&page={page}");
        let response = request(
            upstream,
            Method::GET,
            &target,
            authorization_headers(token)?,
            Vec::new(),
        )
        .await?;
        let response: InstallationsResponse = response_json(response).await?;
        if let Some(installation) = response.installations.iter().find(|installation| {
            installation.id > 0
                && installation.app_slug == app_slug
                && expected_installation_id.is_none_or(|expected| expected == installation.id)
        }) {
            return Ok(installation.id);
        }
        if response.installations.len() < 100 {
            return Err(GitHubAppAuthorizationError::InstallationRequired);
        }
    }
    // Exhausting the bounded listing is not proof that the App is absent.
    Err(GitHubAppAuthorizationError::Unavailable)
}

async fn request(
    upstream: &dyn BrokerUpstreamTransport,
    method: Method,
    target: &str,
    headers: HeaderMap,
    body: Vec<u8>,
) -> Result<crate::BrokerUpstreamResponse, GitHubAppAuthorizationError> {
    let target = Url::parse(target).map_err(|_| GitHubAppAuthorizationError::Configuration)?;
    upstream
        .execute(BrokerUpstreamRequest::new(method, target, headers, body))
        .await
        .map_err(|_| GitHubAppAuthorizationError::Unavailable)
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum GitHubAppAuthorizationError {
    #[error("GitHub App authorization configuration is invalid")]
    Configuration,
    #[error("GitHub App callback code is invalid")]
    InvalidAuthorizationCode,
    #[error("GitHub App authorization was denied")]
    Denied,
    #[error("GitHub App repository access is not installed for this account")]
    InstallationRequired,
    #[error("GitHub App authorization is unavailable")]
    Unavailable,
    #[error("GitHub App authorization response is invalid")]
    InvalidResponse,
}

/// Why the live permission status could not be read. Carries nothing from
/// GitHub.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitHubAppStatusError {
    /// GitHub refused the access token: renew it once, then ask again.
    Unauthorized,
    Unavailable,
}

/// Refresh outcome classification used only by the credential authority after
/// durable Start. It contains no provider response, material, or retry permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GitHubAppRefreshError {
    Permanent,
    Uncertain,
    /// The transport failed before any request byte was written (#5290).
    NotSent(crate::BrokerUpstreamError),
    /// The token endpoint answered 429 and its whole bounded response was
    /// read: not processed, so the attempt waits this long (#4975).
    RateLimited {
        wait_seconds: u64,
    },
}

impl GitHubAppRefreshError {
    fn permanent(_: GitHubAppAuthorizationError) -> Self {
        Self::Permanent
    }

    fn from_authorization(error: GitHubAppAuthorizationError) -> Self {
        match error {
            GitHubAppAuthorizationError::Unavailable => Self::Uncertain,
            GitHubAppAuthorizationError::Configuration
            | GitHubAppAuthorizationError::InvalidAuthorizationCode
            | GitHubAppAuthorizationError::Denied
            | GitHubAppAuthorizationError::InstallationRequired
            | GitHubAppAuthorizationError::InvalidResponse => Self::Permanent,
        }
    }
}

/// A GitHub token endpoint answer: authorization-code, device-code and
/// refresh grants share it.
#[derive(Deserialize)]
pub(crate) struct TokenResponse {
    access_token: Zeroizing<String>,
    token_type: String,
    expires_in: Option<u64>,
    refresh_token: Option<Zeroizing<String>>,
    refresh_token_expires_in: Option<u64>,
}

impl TokenResponse {
    /// A bearer GitHub App user token (`ghu_`), the only kind an App issues.
    pub(crate) fn is_user_token(&self) -> bool {
        self.token_type.eq_ignore_ascii_case("bearer") && valid_user_token(&self.access_token)
    }

    fn into_initial_material(
        self,
        now_unix: u64,
        user_id: u64,
        app_slug: String,
        installation_id: u64,
    ) -> Result<GitHubAppAuthorizationMaterial, GitHubAppAuthorizationError> {
        match (
            self.expires_in,
            self.refresh_token,
            self.refresh_token_expires_in,
        ) {
            (None, None, None) => Ok(GitHubAppAuthorizationMaterial::Raw(Zeroizing::new(
                self.access_token.as_bytes().to_vec(),
            ))),
            (Some(access_lifetime), Some(refresh_token), Some(refresh_lifetime)) => {
                let bundle = bundle_from_expiring_tokens(
                    self.access_token,
                    access_lifetime,
                    refresh_token,
                    refresh_lifetime,
                    now_unix,
                    GitHubAppRefreshExpectation {
                        user_id,
                        app_slug,
                        installation_id,
                    },
                )?;
                Ok(GitHubAppAuthorizationMaterial::Bundle(bundle))
            }
            _ => Err(GitHubAppAuthorizationError::InvalidResponse),
        }
    }

    fn into_refresh_bundle(
        self,
        now_unix: u64,
        expected: GitHubAppRefreshExpectation,
    ) -> Result<GitHubAppUserOAuthBundle, GitHubAppAuthorizationError> {
        let (Some(access_lifetime), Some(refresh_token), Some(refresh_lifetime)) = (
            self.expires_in,
            self.refresh_token,
            self.refresh_token_expires_in,
        ) else {
            return Err(GitHubAppAuthorizationError::InvalidResponse);
        };
        bundle_from_expiring_tokens(
            self.access_token,
            access_lifetime,
            refresh_token,
            refresh_lifetime,
            now_unix,
            expected,
        )
    }
}

#[derive(Deserialize)]
struct UserResponse {
    id: u64,
    login: String,
}

struct VerifiedUser {
    id: u64,
    login: String,
}

#[derive(Deserialize)]
struct InstallationsResponse {
    installations: Vec<Installation>,
}

#[derive(Deserialize)]
struct Installation {
    id: u64,
    app_slug: String,
    #[serde(default)]
    account: Option<InstallationAccount>,
    #[serde(default)]
    repository_selection: String,
    /// The permissions this installation has granted, by name. GitHub keeps
    /// an installation on its earlier grant until its owner accepts an
    /// updated permission request.
    #[serde(default)]
    permissions: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct InstallationAccount {
    login: String,
    /// `User`, `Organization` or `Enterprise`.
    #[serde(rename = "type", default)]
    kind: String,
}

fn bundle_from_expiring_tokens(
    access_token: Zeroizing<String>,
    access_lifetime: u64,
    refresh_token: Zeroizing<String>,
    refresh_lifetime: u64,
    now_unix: u64,
    expected: GitHubAppRefreshExpectation,
) -> Result<GitHubAppUserOAuthBundle, GitHubAppAuthorizationError> {
    if !valid_user_token(&access_token)
        || !valid_refresh_token(&refresh_token)
        || !(MIN_ACCESS_TOKEN_LIFETIME_SECONDS..=MAX_ACCESS_TOKEN_LIFETIME_SECONDS)
            .contains(&access_lifetime)
        || !(MIN_REFRESH_TOKEN_LIFETIME_SECONDS..=MAX_REFRESH_TOKEN_LIFETIME_SECONDS)
            .contains(&refresh_lifetime)
        || refresh_lifetime <= access_lifetime
    {
        return Err(GitHubAppAuthorizationError::InvalidResponse);
    }
    if unexpected_access_lifetime(access_lifetime) {
        // The bound on forced rotations is then off by the difference
        // (#5078). The line names no lifetime, token or account.
        tracing::warn!(
            event = "github_app_token_lifetime_changed",
            "GitHub issued an App user token for another lifetime than eight hours"
        );
    }
    let access_expires_at_unix = now_unix
        .checked_add(access_lifetime)
        .filter(|expiry| *expiry > now_unix)
        .ok_or(GitHubAppAuthorizationError::InvalidResponse)?;
    let refresh_expires_at_unix = now_unix
        .checked_add(refresh_lifetime)
        .filter(|expiry| *expiry > access_expires_at_unix)
        .ok_or(GitHubAppAuthorizationError::InvalidResponse)?;
    GitHubAppUserOAuthBundle::from_payload(GitHubAppUserOAuthPayload {
        version: GITHUB_APP_BUNDLE_VERSION,
        access_token,
        access_expires_at_unix,
        refresh_token,
        refresh_expires_at_unix,
        user_id: expected.user_id,
        app_slug: expected.app_slug,
        installation_id: expected.installation_id,
        refreshed_at_unix: None,
    })
}

/// Whether GitHub issued an access token for another lifetime than the one
/// the time of a sign-in's last rotation is derived from.
fn unexpected_access_lifetime(access_lifetime: u64) -> bool {
    access_lifetime != GITHUB_APP_USER_TOKEN_LIFETIME_SECONDS
}

fn parse_bundle_payload(
    bytes: &[u8],
) -> Result<GitHubAppUserOAuthPayload, GitHubAppAuthorizationError> {
    let json = bytes
        .strip_prefix(GITHUB_APP_BUNDLE_PREFIX)
        .ok_or(GitHubAppAuthorizationError::InvalidResponse)?;
    if json.is_empty() || json.len() > MAX_RESPONSE_BYTES {
        return Err(GitHubAppAuthorizationError::InvalidResponse);
    }
    let payload: GitHubAppUserOAuthPayload =
        serde_json::from_slice(json).map_err(|_| GitHubAppAuthorizationError::InvalidResponse)?;
    validate_bundle_payload(&payload)?;
    Ok(payload)
}

fn validate_bundle_payload(
    payload: &GitHubAppUserOAuthPayload,
) -> Result<(), GitHubAppAuthorizationError> {
    if payload.version != GITHUB_APP_BUNDLE_VERSION
        || !valid_user_token(&payload.access_token)
        || !valid_refresh_token(&payload.refresh_token)
        || payload.access_expires_at_unix == 0
        || payload.refresh_expires_at_unix <= payload.access_expires_at_unix
        || payload.user_id == 0
        || !valid_app_slug(&payload.app_slug)
        || payload.installation_id == 0
    {
        return Err(GitHubAppAuthorizationError::InvalidResponse);
    }
    Ok(())
}

fn unix_now() -> Result<u64, GitHubAppAuthorizationError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| GitHubAppAuthorizationError::Unavailable)
}

fn unix_now_refresh() -> Result<u64, GitHubAppRefreshError> {
    unix_now().map_err(GitHubAppRefreshError::from_authorization)
}

/// The token endpoint's 429, read in full within the bound: the provider did
/// not process the refresh (#4975). A body that breaks off or overruns leaves
/// it uncertain, as any other failure after the send.
async fn rate_limited(response: crate::BrokerUpstreamResponse) -> GitHubAppRefreshError {
    let (_, headers, mut body) = response.into_parts();
    let wait_seconds =
        crate::refresh_failure::rate_limit_wait(&headers, std::time::SystemTime::now());
    let mut read = 0_usize;
    while let Some(chunk) = body.next().await {
        let Ok(chunk) = chunk else {
            return GitHubAppRefreshError::Uncertain;
        };
        read = read.saturating_add(chunk.len());
        if read > MAX_RESPONSE_BYTES {
            return GitHubAppRefreshError::Uncertain;
        }
    }
    GitHubAppRefreshError::RateLimited { wait_seconds }
}

async fn response_json<T>(
    response: crate::BrokerUpstreamResponse,
) -> Result<T, GitHubAppAuthorizationError>
where
    T: serde::de::DeserializeOwned,
{
    let (status, headers, mut body) = response.into_parts();
    if !status.is_success() {
        return Err(
            if matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ) {
                GitHubAppAuthorizationError::Denied
            } else {
                GitHubAppAuthorizationError::Unavailable
            },
        );
    }
    if !headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return Err(GitHubAppAuthorizationError::InvalidResponse);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|_| GitHubAppAuthorizationError::Unavailable)?;
        let next = bytes
            .len()
            .checked_add(chunk.len())
            .filter(|size| *size <= MAX_RESPONSE_BYTES)
            .ok_or(GitHubAppAuthorizationError::InvalidResponse)?;
        let additional_capacity = next.saturating_sub(bytes.len());
        bytes
            .try_reserve(additional_capacity)
            .map_err(|_| GitHubAppAuthorizationError::InvalidResponse)?;
        bytes.extend_from_slice(&chunk);
    }
    let parsed =
        serde_json::from_slice(&bytes).map_err(|_| GitHubAppAuthorizationError::InvalidResponse);
    bytes.zeroize();
    parsed
}

fn authorization_headers(token: &str) -> Result<HeaderMap, GitHubAppAuthorizationError> {
    let authorization = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| GitHubAppAuthorizationError::InvalidResponse)?;
    Ok(HeaderMap::from_iter([
        (header::AUTHORIZATION, authorization),
        (
            header::ACCEPT,
            HeaderValue::from_static("application/vnd.github+json"),
        ),
        (
            header::USER_AGENT,
            HeaderValue::from_static("Codewire-Credential-Service"),
        ),
    ]))
}

pub(crate) fn valid_client_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024 && value.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(crate) fn valid_app_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn valid_callback_url(value: &str) -> bool {
    Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/api/v1/github/oauth/callback"
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

fn valid_authorization_code(value: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= MAX_AUTHORIZATION_CODE_BYTES
        && value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~'))
}

fn valid_user_token(value: &str) -> bool {
    value.starts_with("ghu_")
        && value.len() > 4
        && value.len() <= MAX_TOKEN_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_refresh_token(value: &str) -> bool {
    value.starts_with("ghr_")
        && value.len() > 4
        && value.len() <= MAX_TOKEN_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_login(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ACCOUNT_BYTES
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    use async_trait::async_trait;
    use bytes::Bytes;
    use http::StatusCode;

    use super::*;
    use crate::{BrokerUpstreamError, BrokerUpstreamResponse};

    type RecordedRequest = (Method, String, HeaderMap, Vec<u8>);

    #[derive(Default)]
    struct Provider {
        requests: Mutex<Vec<RecordedRequest>>,
        missing_installation: AtomicBool,
        full_installation_pages: bool,
    }

    #[async_trait]
    impl BrokerUpstreamTransport for Provider {
        async fn execute(
            &self,
            request: BrokerUpstreamRequest,
        ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
            let (method, target, headers, body) = request.into_parts();
            let index = self.requests.lock().unwrap().len();
            self.requests
                .lock()
                .unwrap()
                .push((method, target.as_str().to_owned(), headers, body));
            let value = match index {
                0 => serde_json::json!({
                    "access_token": "ghu_synthetic_user_token_1234567890",
                    "token_type": "bearer"
                }),
                1 => serde_json::json!({"id": 73, "login": "octo-user", "private": "ignored"}),
                2.. if self.missing_installation.load(Ordering::SeqCst) => serde_json::json!({
                    "installations": if self.full_installation_pages {
                        vec![serde_json::json!({"id": 42, "app_slug": "another-app"}); 100]
                    } else {
                        Vec::new()
                    }
                }),
                2 => serde_json::json!({
                    "installations": [{"id": 41, "app_slug": "codewire"}]
                }),
                _ => return Err(BrokerUpstreamError::Protocol),
            };
            Ok(BrokerUpstreamResponse::new(
                StatusCode::OK,
                HeaderMap::from_iter([(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                )]),
                Box::pin(futures::stream::once(async move {
                    Ok(Bytes::from(serde_json::to_vec(&value).unwrap()))
                })),
            ))
        }
    }

    #[tokio::test]
    async fn missing_installation_returns_no_import_and_allows_a_fresh_attempt() {
        let provider = Arc::new(Provider {
            missing_installation: AtomicBool::new(true),
            ..Default::default()
        });
        let owner = GitHubAppAuthorizationOwner::new(config(), provider.clone());
        assert!(matches!(
            owner.complete(Zeroizing::new(b"first-code".to_vec())).await,
            Err(GitHubAppAuthorizationError::InstallationRequired)
        ));
        assert_eq!(provider.requests.lock().unwrap().len(), 3);
        // Installation is a separate provider action. A fresh authorization
        // code must pass the complete exchange and identity checks again.
        provider.missing_installation.store(false, Ordering::SeqCst);
        provider.requests.lock().unwrap().clear();
        assert!(
            owner
                .complete(Zeroizing::new(b"fresh-code".to_vec()))
                .await
                .is_ok()
        );
        assert_eq!(provider.requests.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn bounded_installation_listing_does_not_claim_absence() {
        let provider = Arc::new(Provider {
            missing_installation: AtomicBool::new(true),
            full_installation_pages: true,
            ..Default::default()
        });
        let owner = GitHubAppAuthorizationOwner::new(config(), provider.clone());
        assert!(matches!(
            owner
                .complete(Zeroizing::new(b"synthetic-code".to_vec()))
                .await,
            Err(GitHubAppAuthorizationError::Unavailable)
        ));
        assert_eq!(
            provider.requests.lock().unwrap().len(),
            2 + MAX_INSTALLATION_PAGES as usize
        );
    }

    struct ExpiringProvider {
        requests: Mutex<Vec<RecordedRequest>>,
        refreshed_user_id: u64,
        refreshed_installation_id: u64,
        refreshed_app_slug: &'static str,
    }

    impl Default for ExpiringProvider {
        fn default() -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                refreshed_user_id: 73,
                refreshed_installation_id: 41,
                refreshed_app_slug: "codewire",
            }
        }
    }

    #[async_trait]
    impl BrokerUpstreamTransport for ExpiringProvider {
        async fn execute(
            &self,
            request: BrokerUpstreamRequest,
        ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
            let (method, target, headers, body) = request.into_parts();
            let index = self.requests.lock().unwrap().len();
            self.requests
                .lock()
                .unwrap()
                .push((method, target.as_str().to_owned(), headers, body));
            let value = match index {
                0 => serde_json::json!({
                    "access_token": "ghu_synthetic_user_token_1234567890",
                    "token_type": "bearer",
                    "expires_in": 28_800,
                    "refresh_token": "ghr_synthetic_refresh_token_1234567890",
                    "refresh_token_expires_in": 15_897_600
                }),
                1 => serde_json::json!({"id": 73, "login": "octo-user"}),
                2 => serde_json::json!({
                    "installations": [{"id": 41, "app_slug": "codewire"}]
                }),
                3 => serde_json::json!({
                    "access_token": "ghu_rotated_user_token_1234567890",
                    "token_type": "bearer",
                    "expires_in": 28_800,
                    "refresh_token": "ghr_rotated_refresh_token_1234567890",
                    "refresh_token_expires_in": 15_897_600
                }),
                4 => {
                    serde_json::json!({"id": self.refreshed_user_id, "login": "renamed-octo-user"})
                }
                5 => serde_json::json!({
                    "installations": [{"id": self.refreshed_installation_id, "app_slug": self.refreshed_app_slug}]
                }),
                _ => return Err(BrokerUpstreamError::Protocol),
            };
            Ok(BrokerUpstreamResponse::new(
                StatusCode::OK,
                HeaderMap::from_iter([(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )]),
                Box::pin(futures::stream::once(async move {
                    Ok(Bytes::from(serde_json::to_vec(&value).unwrap()))
                })),
            ))
        }
    }

    fn config() -> GitHubAppAuthorizationConfig {
        GitHubAppAuthorizationConfig::new(
            "Iv1.syntheticclient".into(),
            Zeroizing::new("synthetic-client-secret".into()),
            "codewire".into(),
            "https://codewire.example/api/v1/github/oauth/callback".into(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn exchanges_browser_code_and_verifies_the_exact_app_installation() {
        let provider = Arc::new(Provider::default());
        let owner = GitHubAppAuthorizationOwner::new(config(), provider.clone());
        let mut imported = owner
            .complete(Zeroizing::new(b"synthetic-code-123".to_vec()))
            .await
            .unwrap();
        let (material, account) = imported.take_import().unwrap();
        assert_eq!(account.as_deref(), Some("octo-user"));
        assert_eq!(material.as_slice(), b"ghu_synthetic_user_token_1234567890");
        let requests = provider.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].0, Method::POST);
        assert_eq!(requests[0].1, TOKEN_EXCHANGE_URL);
        assert_eq!(
            std::str::from_utf8(&requests[0].3).unwrap(),
            "client_id=Iv1.syntheticclient&client_secret=synthetic-client-secret&code=synthetic-code-123&redirect_uri=https%3A%2F%2Fcodewire.example%2Fapi%2Fv1%2Fgithub%2Foauth%2Fcallback"
        );
        assert_eq!(requests[1].1, USER_URL);
        assert_eq!(
            requests[1].2.get(header::AUTHORIZATION).unwrap(),
            "Bearer ghu_synthetic_user_token_1234567890"
        );
        assert_eq!(
            requests[2].1,
            "https://api.github.com/user/installations?per_page=100&page=1"
        );
    }

    #[tokio::test]
    async fn expiring_user_tokens_use_a_canonical_bundle_and_rotate_on_the_fixed_route() {
        let provider = Arc::new(ExpiringProvider::default());
        let owner = GitHubAppAuthorizationOwner::new(config(), provider.clone());
        let mut imported = owner
            .complete(Zeroizing::new(b"synthetic-code-123".to_vec()))
            .await
            .unwrap();
        let (material, account) = imported.take_import().unwrap();
        assert_eq!(account.as_deref(), Some("octo-user"));
        let bundle = GitHubAppUserOAuthBundle::parse(&material).unwrap();
        assert_eq!(
            bundle.access_token().unwrap().as_str(),
            "ghu_synthetic_user_token_1234567890"
        );
        assert!(!bundle.should_refresh(unix_now().unwrap()).unwrap());
        let rotated = owner.refresh(bundle).await.unwrap();
        assert_eq!(
            rotated.access_token().unwrap().as_str(),
            "ghu_rotated_user_token_1234567890"
        );
        let requests = provider.requests.lock().unwrap();
        assert_eq!(requests.len(), 6);
        assert_eq!(requests[3].0, Method::POST);
        assert_eq!(requests[3].1, TOKEN_EXCHANGE_URL);
        assert_eq!(
            std::str::from_utf8(&requests[3].3).unwrap(),
            "client_id=Iv1.syntheticclient&client_secret=synthetic-client-secret&grant_type=refresh_token&refresh_token=ghr_synthetic_refresh_token_1234567890"
        );
        assert_eq!(
            requests[5].1,
            "https://api.github.com/user/installations?per_page=100&page=1"
        );
    }

    /// Answers `/user/installations` with one fixed status and body.
    struct StatusProvider {
        status: StatusCode,
        body: serde_json::Value,
        requests: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl BrokerUpstreamTransport for StatusProvider {
        async fn execute(
            &self,
            request: BrokerUpstreamRequest,
        ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
            let (method, target, headers, _) = request.into_parts();
            assert_eq!(method, Method::GET);
            assert_eq!(
                headers.get(header::AUTHORIZATION).unwrap(),
                "Bearer ghu_synthetic_user_token_1234567890"
            );
            self.requests
                .lock()
                .unwrap()
                .push(target.as_str().to_owned());
            let body = serde_json::to_vec(&self.body).unwrap();
            Ok(BrokerUpstreamResponse::new(
                self.status,
                HeaderMap::from_iter([(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )]),
                Box::pin(futures::stream::once(async move { Ok(Bytes::from(body)) })),
            ))
        }
    }

    #[tokio::test]
    async fn the_live_status_names_only_installations_short_of_the_grant() {
        // #2712: connect's own comparison, read live with a stored bundle.
        let mut imported =
            GitHubAppAuthorizationOwner::new(config(), Arc::new(ExpiringProvider::default()))
                .complete(Zeroizing::new(b"synthetic-code-123".to_vec()))
                .await
                .unwrap();
        let material = imported.take_import().unwrap().0;
        assert!(GitHubAppUserOAuthBundle::is_tagged(&material));
        let full =
            serde_json::json!({"contents": "write", "pull_requests": "write", "metadata": "read"});
        let earlier = serde_json::json!({"contents": "read", "metadata": "read"});
        let status = |status: StatusCode, body: serde_json::Value| {
            Arc::new(StatusProvider {
                status,
                body,
                requests: Mutex::new(Vec::new()),
            })
        };
        let provider = status(
            StatusCode::OK,
            serde_json::json!({"installations": [
                {"id": 41, "app_slug": "codewire", "permissions": full,
                    "account": {"login": "octo-user", "type": "User"}},
                {"id": 43, "app_slug": "codewire", "permissions": earlier,
                    "account": {"login": "octo-org", "type": "Organization"}},
                {"id": 44, "app_slug": "another-app", "permissions": earlier,
                    "account": {"login": "elsewhere", "type": "User"}},
                {"id": 45, "app_slug": "codewire", "permissions": earlier,
                    "account": {"login": "bad/login", "type": "User"}},
                {"id": 46, "app_slug": "codewire", "permissions": earlier,
                    "account": {"login": "octo-ent", "type": "Enterprise"}},
            ]}),
        );
        let owner = GitHubAppAuthorizationOwner::new(config(), provider.clone());
        let pending = owner.pending_permissions(&material).await.unwrap();
        assert_eq!(
            pending
                .iter()
                .map(|reach| (
                    reach.account.as_str(),
                    reach.pending_permissions.as_ref().unwrap().installation_id,
                    reach.pending_permissions.as_ref().unwrap().account_kind,
                ))
                .collect::<Vec<_>>(),
            [
                ("octo-ent", 46, GitHubAccountKind::Enterprise),
                ("octo-org", 43, GitHubAccountKind::Organization),
            ]
        );
        assert_eq!(
            *provider.requests.lock().unwrap(),
            ["https://api.github.com/user/installations?per_page=100&page=1"]
        );
        // Everything granted: nothing to name.
        let provider = status(
            StatusCode::OK,
            serde_json::json!({"installations": [{"id": 41, "app_slug": "codewire",
                "permissions": full, "account": {"login": "octo-user", "type": "User"}}]}),
        );
        let owner = GitHubAppAuthorizationOwner::new(config(), provider);
        assert!(
            owner
                .pending_permissions(&material)
                .await
                .unwrap()
                .is_empty()
        );
        // A non-expiring token is read the same way.
        assert!(
            owner
                .pending_permissions(b"ghu_synthetic_user_token_1234567890")
                .await
                .unwrap()
                .is_empty()
        );
        // A refused token may be renewed once; any other answer is unavailable.
        for (code, expected) in [
            (StatusCode::UNAUTHORIZED, GitHubAppStatusError::Unauthorized),
            (StatusCode::FORBIDDEN, GitHubAppStatusError::Unavailable),
            (
                StatusCode::TOO_MANY_REQUESTS,
                GitHubAppStatusError::Unavailable,
            ),
            (StatusCode::BAD_GATEWAY, GitHubAppStatusError::Unavailable),
            (StatusCode::OK, GitHubAppStatusError::Unavailable),
        ] {
            let body = if code == StatusCode::OK {
                serde_json::json!({"unexpected": true})
            } else {
                serde_json::json!({"message": "synthetic"})
            };
            let owner = GitHubAppAuthorizationOwner::new(config(), status(code, body));
            assert_eq!(
                owner.pending_permissions(&material).await,
                Err(expected),
                "{code}"
            );
        }
    }

    #[tokio::test]
    async fn an_expired_user_token_is_reported_without_asking_github() {
        let bundle = GitHubAppUserOAuthBundle::parse(
            &bundle_from_expiring_tokens(
                Zeroizing::new("ghu_synthetic_access_token".into()),
                28_800,
                Zeroizing::new("ghr_synthetic_refresh_token".into()),
                15_897_600,
                1_700_000_000,
                GitHubAppRefreshExpectation {
                    user_id: 7,
                    app_slug: "codewire-sh".into(),
                    installation_id: 9,
                },
            )
            .unwrap()
            .into_bytes(),
        )
        .unwrap();
        let revocation = Arc::new(crate::provider_oauth::test_support::ScriptedProvider::default());
        let upstream: Arc<dyn BrokerUpstreamTransport> = revocation.clone();
        assert_eq!(
            config().revoke_user_token(&upstream, &bundle).await,
            crate::provider_oauth::ProviderRevocation::Failed(
                crate::provider_oauth::RevocationFailure::Expired
            )
        );
        assert!(revocation.sent().is_empty(), "GitHub is not asked");
    }

    #[tokio::test]
    async fn only_the_confidential_client_revokes_a_user_token_at_github() {
        let provider = Arc::new(ExpiringProvider::default());
        let owner = GitHubAppAuthorizationOwner::new(config(), provider.clone());
        let mut imported = owner
            .complete(Zeroizing::new(b"synthetic-code-123".to_vec()))
            .await
            .unwrap();
        let (material, _) = imported.take_import().unwrap();
        let bundle = GitHubAppUserOAuthBundle::parse(&material).unwrap();
        let revocation = Arc::new(crate::provider_oauth::test_support::ScriptedProvider::default());
        revocation.answer_bytes(StatusCode::NO_CONTENT, Vec::new());
        let upstream: Arc<dyn BrokerUpstreamTransport> = revocation.clone();
        assert_eq!(
            owner.revoke_user_token(&upstream, &bundle).await,
            Some(crate::provider_oauth::ProviderRevocation::Confirmed)
        );
        {
            let sent = revocation.sent();
            assert_eq!(sent.len(), 1);
            assert_eq!(
                sent[0].target,
                "https://api.github.com/applications/Iv1.syntheticclient/token"
            );
            assert_eq!(
                sent[0].json(),
                serde_json::json!({ "access_token": "ghu_synthetic_user_token_1234567890" })
            );
        }
        let public = GitHubAppAuthorizationOwner::public_client(
            config().device_login_config().unwrap(),
            provider,
        );
        assert_eq!(public.revoke_user_token(&upstream, &bundle).await, None);
        assert_eq!(
            revocation.sent().len(),
            1,
            "a public client asks GitHub nothing"
        );
    }

    #[tokio::test]
    async fn a_public_client_rotates_device_tokens_without_the_secret() {
        let provider = Arc::new(ExpiringProvider::default());
        let confidential = GitHubAppAuthorizationOwner::new(config(), provider.clone());
        let mut imported = confidential
            .complete(Zeroizing::new(b"synthetic-code-123".to_vec()))
            .await
            .unwrap();
        let (material, _) = imported.take_import().unwrap();
        let bundle = GitHubAppUserOAuthBundle::parse(&material).unwrap();
        let public = GitHubAppAuthorizationOwner::public_client(
            crate::provider_oauth::github::GitHubDeviceLoginConfig::new(
                "Iv1.syntheticclient".into(),
                "codewire".into(),
            )
            .unwrap(),
            provider.clone(),
        );
        let rotated = public.refresh(bundle).await.unwrap();
        assert_eq!(
            rotated.access_token().unwrap().as_str(),
            "ghu_rotated_user_token_1234567890"
        );
        assert_eq!(
            std::str::from_utf8(&provider.requests.lock().unwrap()[3].3).unwrap(),
            "client_id=Iv1.syntheticclient&grant_type=refresh_token&refresh_token=ghr_synthetic_refresh_token_1234567890"
        );
        // Without the secret it cannot complete a browser callback.
        assert!(matches!(
            public
                .complete(Zeroizing::new(b"synthetic-code-123".to_vec()))
                .await,
            Err(GitHubAppAuthorizationError::Configuration)
        ));
    }

    /// The refresh exchange's own 429, read in full, or one whose body
    /// breaks off; every other request goes to the expiring provider.
    struct RateLimitedRefresh {
        inner: ExpiringProvider,
        retry_after: &'static str,
        breaks_off: bool,
    }

    #[async_trait]
    impl BrokerUpstreamTransport for RateLimitedRefresh {
        async fn execute(
            &self,
            request: BrokerUpstreamRequest,
        ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
            // The fourth request is the refresh exchange, after the sign-in's
            // three.
            if self.inner.requests.lock().unwrap().len() != 3 {
                return self.inner.execute(request).await;
            }
            self.inner.requests.lock().unwrap().push({
                let (method, target, headers, body) = request.into_parts();
                (method, target.as_str().to_owned(), headers, body)
            });
            let chunks: Vec<Result<Bytes, BrokerUpstreamError>> = if self.breaks_off {
                vec![
                    Ok(Bytes::from_static(b"{\"message\":")),
                    Err(BrokerUpstreamError::Protocol),
                ]
            } else {
                vec![Ok(Bytes::from_static(
                    b"{\"message\":\"synthetic rate limit\"}",
                ))]
            };
            Ok(BrokerUpstreamResponse::new(
                StatusCode::TOO_MANY_REQUESTS,
                HeaderMap::from_iter([
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ),
                    (
                        header::RETRY_AFTER,
                        HeaderValue::from_static(self.retry_after),
                    ),
                ]),
                Box::pin(futures::stream::iter(chunks)),
            ))
        }
    }

    /// The token endpoint's 429 read in full waits, with its Retry-After
    /// clamped; one whose body breaks off stays uncertain (#4975).
    #[tokio::test]
    async fn a_refresh_the_token_endpoint_rate_limited_waits_unless_its_answer_broke_off() {
        for (retry_after, breaks_off, expected) in [
            (
                "90",
                false,
                GitHubAppRefreshError::RateLimited { wait_seconds: 90 },
            ),
            (
                "1",
                false,
                GitHubAppRefreshError::RateLimited { wait_seconds: 60 },
            ),
            ("90", true, GitHubAppRefreshError::Uncertain),
        ] {
            let provider = Arc::new(RateLimitedRefresh {
                inner: ExpiringProvider::default(),
                retry_after,
                breaks_off,
            });
            let owner = GitHubAppAuthorizationOwner::new(config(), provider.clone());
            let mut imported = owner
                .complete(Zeroizing::new(b"synthetic-code-123".to_vec()))
                .await
                .unwrap();
            let (material, _) = imported.take_import().unwrap();
            let bundle = GitHubAppUserOAuthBundle::parse(&material).unwrap();
            assert_eq!(
                owner.refresh(bundle).await.err(),
                Some(expected),
                "{retry_after} {breaks_off}"
            );
            let requests = provider.inner.requests.lock().unwrap();
            assert_eq!(requests.len(), 4, "nothing after the refresh exchange");
            assert_eq!(requests[3].1, TOKEN_EXCHANGE_URL);
        }
    }

    #[tokio::test]
    async fn refresh_rejects_a_different_github_user_or_app_installation() {
        for (user_id, installation_id, app_slug) in [
            (74, 41, "codewire"),
            (73, 42, "codewire"),
            (73, 41, "other-app"),
        ] {
            let provider = Arc::new(ExpiringProvider {
                requests: Mutex::new(Vec::new()),
                refreshed_user_id: user_id,
                refreshed_installation_id: installation_id,
                refreshed_app_slug: app_slug,
            });
            let owner = GitHubAppAuthorizationOwner::new(config(), provider);
            let mut imported = owner
                .complete(Zeroizing::new(b"synthetic-code-123".to_vec()))
                .await
                .unwrap();
            let (material, _) = imported.take_import().unwrap();
            let bundle = GitHubAppUserOAuthBundle::parse(&material).unwrap();
            assert!(matches!(
                owner.refresh(bundle).await,
                Err(GitHubAppRefreshError::Permanent)
            ));
        }
    }

    #[test]
    fn host_git_gets_the_bundles_access_token_never_the_bundle() {
        let now = 1_800_000_000;
        let bundle = bundle_from_expiring_tokens(
            Zeroizing::new("ghu_synthetic_access_token".into()),
            28_800,
            Zeroizing::new("ghr_synthetic_refresh_token".into()),
            15_897_600,
            now,
            GitHubAppRefreshExpectation {
                user_id: 7,
                app_slug: "codewire-sh".into(),
                installation_id: 9,
            },
        )
        .unwrap()
        .into_bytes();
        assert_eq!(
            github_access_token(&bundle, now).unwrap().as_str(),
            "ghu_synthetic_access_token"
        );
        // Due for renewal: refused, never sent stale.
        assert!(matches!(
            github_access_token(&bundle, now + 28_800),
            Err(GitHubAppAuthorizationError::Unavailable)
        ));
        // An expired refresh token needs a new login.
        assert!(matches!(
            github_access_token(&bundle, now + 15_897_600),
            Err(GitHubAppAuthorizationError::Denied)
        ));
        assert_eq!(
            github_access_token(b"gho_synthetic_raw_token", now)
                .unwrap()
                .as_str(),
            "gho_synthetic_raw_token"
        );
        assert!(github_access_token(b"codewire-github-app-user-v1:not-json", now).is_err());
    }

    fn bundle_issued(now: u64, access_lifetime: u64) -> GitHubAppUserOAuthBundle {
        bundle_from_expiring_tokens(
            Zeroizing::new("ghu_synthetic_access_token".into()),
            access_lifetime,
            Zeroizing::new("ghr_synthetic_refresh_token".into()),
            15_897_600,
            now,
            GitHubAppRefreshExpectation {
                user_id: 7,
                app_slug: "codewire-sh".into(),
                installation_id: 9,
            },
        )
        .unwrap()
    }

    /// #5078: the time of a sign-in's last rotation is its access token's
    /// stored expiry less GitHub's eight hours. GitHub documents that
    /// lifetime; if it changes, this constant and its warning change with it.
    #[test]
    fn a_sign_ins_last_rotation_is_its_expiry_less_githubs_eight_hours() {
        assert_eq!(GITHUB_APP_USER_TOKEN_LIFETIME_SECONDS, 28_800);
        let now = 1_800_000_000;
        assert_eq!(bundle_issued(now, 28_800).rotated_at_unix().unwrap(), now);
        // A shorter lifetime reads as rotated earlier, a longer one as later:
        // the bound moves by the difference and nothing else changes.
        assert_eq!(
            bundle_issued(now, 28_800 - 660).rotated_at_unix().unwrap(),
            now - 660
        );
        assert_eq!(
            bundle_issued(now, 9 * 60 * 60).rotated_at_unix().unwrap(),
            now + 60 * 60
        );
        // An expiry earlier than one lifetime is the beginning of time.
        assert_eq!(bundle_issued(100, 60).rotated_at_unix().unwrap(), 0);

        let app = GitHubOAuthCredential::parse(&bundle_issued(now, 28_800).into_bytes()).unwrap();
        assert_eq!(app.rotated_at_unix().unwrap(), Some(now));
        // A raw token has nothing to rotate with.
        let raw = GitHubOAuthCredential::parse(b"gho_synthetic_raw_token").unwrap();
        assert_eq!(raw.rotated_at_unix().unwrap(), None);
    }

    #[test]
    fn only_another_lifetime_than_eight_hours_is_unexpected() {
        assert!(!unexpected_access_lifetime(28_800));
        for other in [60, 28_799, 28_801, 86_400] {
            assert!(unexpected_access_lifetime(other), "{other}");
        }
    }

    /// The stored form does not change (#5078): nothing writes the reserved
    /// field, a reader accepts it so a later release may, and any other
    /// unknown field is still refused.
    #[test]
    fn the_reserved_rotation_time_is_accepted_and_never_written() {
        let bytes = bundle_issued(1_800_000_000, 28_800).into_bytes();
        let json = bytes.strip_prefix(GITHUB_APP_BUNDLE_PREFIX).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(json).unwrap();
        let object = value.as_object_mut().unwrap();
        assert!(!object.contains_key("refreshed_at_unix"));
        assert_eq!(object["version"], 1);

        let tagged = |value: &serde_json::Value| {
            let mut bytes = GITHUB_APP_BUNDLE_PREFIX.to_vec();
            bytes.extend(serde_json::to_vec(value).unwrap());
            bytes
        };
        object.insert("refreshed_at_unix".into(), 1_800_000_000_u64.into());
        let with_time = tagged(&value);
        let parsed = GitHubAppUserOAuthBundle::parse(&with_time).expect("the reserved field");
        // It is not read yet: the time still comes from the expiry.
        assert_eq!(parsed.rotated_at_unix().unwrap(), 1_800_000_000);

        let object = value.as_object_mut().unwrap();
        object.remove("refreshed_at_unix");
        object.insert("rotated_at_unix".into(), 1_u64.into());
        assert!(GitHubAppUserOAuthBundle::parse(&tagged(&value)).is_err());
    }

    #[test]
    fn malformed_tagged_bundles_never_fall_back_to_raw_cli_material() {
        assert!(matches!(
            GitHubOAuthCredential::parse(b"codewire-github-app-user-v1:not-json"),
            Err(GitHubAppAuthorizationError::InvalidResponse)
        ));
        let response = TokenResponse {
            access_token: Zeroizing::new("ghu_synthetic_user_token".into()),
            token_type: "bearer".into(),
            expires_in: Some(28_800),
            refresh_token: None,
            refresh_token_expires_in: Some(15_897_600),
        };
        assert!(matches!(
            response.into_initial_material(1, 73, "codewire".into(), 41,),
            Err(GitHubAppAuthorizationError::InvalidResponse)
        ));
    }

    #[test]
    fn configuration_and_callback_inputs_are_closed() {
        assert!(valid_callback_url(
            "https://codewire.example/api/v1/github/oauth/callback"
        ));
        assert!(valid_callback_url(
            "http://127.0.0.1:5173/api/v1/github/oauth/callback"
        ));
        for value in [
            "https://codewire.example/settings/credentials/github/callback",
            "https://codewire.example/api/v1/github/oauth/callback?next=bad",
            "https://user@example.test/api/v1/github/oauth/callback",
            "https://codewire.example/other",
            "file:///api/v1/github/oauth/callback",
        ] {
            assert!(!valid_callback_url(value), "accepted {value}");
        }
        assert!(valid_authorization_code(b"code_123-abc.~"));
        assert!(!valid_authorization_code(b"code&injected"));
        assert!(!valid_user_token("gho_device_token"));
        assert!(valid_user_token("ghu_user_token_123"));
        assert!(valid_refresh_token("ghr_refresh_token_123"));
        assert!(!valid_refresh_token("ghu_user_token_123"));
    }

    #[test]
    fn installation_permissions_fall_short_only_below_what_codewire_needs() {
        let granted = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(name, level)| ((*name).to_owned(), (*level).to_owned()))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let full = [
            ("contents", "write"),
            ("pull_requests", "write"),
            ("metadata", "read"),
        ];
        assert!(!permissions_fall_short(Some(&granted(&full))));
        // A higher level, and permissions Codewire does not use, still serve.
        assert!(!permissions_fall_short(Some(&granted(&[
            ("contents", "admin"),
            ("pull_requests", "write"),
            ("metadata", "write"),
            ("issues", "read"),
        ]))));
        // The grant from before the App asked for write access.
        assert!(permissions_fall_short(Some(&granted(&[
            ("contents", "read"),
            ("metadata", "read"),
        ]))));
        assert!(permissions_fall_short(Some(&granted(&[
            ("contents", "write"),
            ("metadata", "read"),
        ]))));
        assert!(permissions_fall_short(Some(&granted(&[
            ("contents", "write"),
            ("pull_requests", "write"),
        ]))));
        assert!(permissions_fall_short(Some(&granted(&[
            ("contents", "write"),
            ("pull_requests", "maintain"),
            ("metadata", "read"),
        ]))));
        assert!(permissions_fall_short(Some(&granted(&[]))));
        // GitHub always lists permissions; a listing without them is flagged.
        assert!(permissions_fall_short(None));
    }

    /// The App's permission set bounds what the managed GitHub credential
    /// can do anywhere it is served: with these three it can push and open
    /// pull requests, and cannot create a repository. `administration` would
    /// bring repository creation back, and with it a way to carry data out
    /// to a new repository (#4926). Widening this set is a security
    /// decision, not a routine edit: change this test only with that review.
    #[test]
    fn the_app_asks_for_exactly_three_permissions() {
        assert_eq!(
            REQUIRED_PERMISSIONS,
            [
                ("contents", PermissionLevel::Write),
                ("pull_requests", PermissionLevel::Write),
                ("metadata", PermissionLevel::Read),
            ]
        );
    }

    #[test]
    fn pending_permissions_link_to_the_installation_settings_page() {
        let pending = |installation_id, account_kind| GitHubAppPendingPermissions {
            installation_id,
            account_kind,
        };
        assert_eq!(
            pending(12345, GitHubAccountKind::User)
                .settings_url("octo-user")
                .as_deref(),
            Some("https://github.com/settings/installations/12345")
        );
        assert_eq!(
            pending(678, GitHubAccountKind::Organization)
                .settings_url("octo-org")
                .as_deref(),
            Some("https://github.com/organizations/octo-org/settings/installations/678")
        );
        // An enterprise accepts in its own settings: no link is invented.
        assert_eq!(
            pending(9, GitHubAccountKind::Enterprise).settings_url("octo-enterprise"),
            None
        );
        assert_eq!(
            GitHubAccountKind::from_type("User"),
            GitHubAccountKind::User
        );
        assert_eq!(
            GitHubAccountKind::from_type("Organization"),
            GitHubAccountKind::Organization
        );
        assert_eq!(
            GitHubAccountKind::from_type("Enterprise"),
            GitHubAccountKind::Enterprise
        );
        assert_eq!(GitHubAccountKind::from_type(""), GitHubAccountKind::User);
    }
}
