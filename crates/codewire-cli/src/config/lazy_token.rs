//! Lazy-refreshing OAuth [`TokenProvider`] for CLI invocations (#8109).
//!
//! `RefreshingTokenProvider::from_store` requires a constructed `OAuthClient`
//! (and therefore a `reqwest::Client` + `rustls` root store) up front even
//! when the saved OAuth access token is still fresh. Short-lived CLI commands
//! such as `cw exec` and `cw cp` would otherwise build two HTTP/TLS clients
//! per invocation.
//!
//! This provider validates the stored credentials and issuer synchronously at
//! construction, serves fresh access tokens with zero HTTP/TLS setup, and
//! constructs `OAuthClient` + `RefreshingTokenProvider` lazily only if a
//! token is expired or refused.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_client::{
    BearerToken, ClientConfig, ClientError, CredentialStore as _, DeploymentCa, ErrorCode,
    FileCredentialStore, OAuthClient, OAuthCredentials, RefreshingTokenProvider, TokenProvider,
};
use tokio::sync::{Mutex, OnceCell};

/// Matches `codewire_client::auth::REFRESH_AHEAD` (docs/dev/AUTH-POLICY.md,
/// "Native sign-in lifetimes"): renew before the final 10 minutes of lifetime.
const REFRESH_AHEAD: Duration = Duration::from_secs(10 * 60);

fn credentials_are_fresh(credentials: &OAuthCredentials) -> bool {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    credentials.expires_at_unix() > now_unix.saturating_add(REFRESH_AHEAD.as_secs())
}

/// A `TokenProvider` backed by `FileCredentialStore` that defers building an
/// `OAuthClient` until a refresh is actually needed.
pub(super) struct LazyRefreshingTokenProvider {
    server_url: String,
    deployment_ca: Option<DeploymentCa>,
    credentials_path: PathBuf,
    initial: Mutex<Option<OAuthCredentials>>,
    refreshing: OnceCell<RefreshingTokenProvider<FileCredentialStore>>,
}

impl LazyRefreshingTokenProvider {
    pub(super) fn from_file(
        server_url: String,
        deployment_ca: Option<DeploymentCa>,
        credentials_path: PathBuf,
    ) -> Result<Self, ClientError> {
        let client_config = ClientConfig::new(&server_url)?;
        let expected_issuer = client_config
            .server_url()
            .as_str()
            .trim_end_matches('/')
            .to_owned();
        let store = FileCredentialStore::at(&credentials_path);
        let credentials = store.load()?.ok_or_else(|| {
            ClientError::new(ErrorCode::Unauthenticated, "OAuth credentials unavailable")
        })?;
        if credentials.issuer() != expected_issuer {
            return Err(ClientError::new(
                ErrorCode::Unauthenticated,
                "OAuth credentials are not for this Codewire server",
            ));
        }
        Ok(Self {
            server_url,
            deployment_ca,
            credentials_path,
            initial: Mutex::new(Some(credentials)),
            refreshing: OnceCell::new(),
        })
    }

    async fn refreshing_provider(
        &self,
    ) -> Result<&RefreshingTokenProvider<FileCredentialStore>, ClientError> {
        self.refreshing
            .get_or_try_init(|| async {
                let mut config = ClientConfig::new(&self.server_url)?;
                if let Some(ca) = &self.deployment_ca {
                    config = config.with_deployment_ca(ca.clone())?;
                }
                let http = config.http_client_builder()?.build().map_err(|error| {
                    ClientError::new(
                        ErrorCode::Internal,
                        format!("build Codewire HTTP client: {error}"),
                    )
                })?;
                let oauth = OAuthClient::for_server_url_with_http(&self.server_url, http)?;
                let store = FileCredentialStore::at(&self.credentials_path);
                if let Some(credentials) = self.initial.lock().await.take() {
                    RefreshingTokenProvider::new(oauth, store, credentials)
                } else {
                    RefreshingTokenProvider::from_store(oauth, store)
                }
            })
            .await
    }
}

impl TokenProvider for LazyRefreshingTokenProvider {
    fn token<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = Result<BearerToken, ClientError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            if let Some(provider) = self.refreshing.get() {
                return provider.token().await;
            }
            {
                let guard = self.initial.lock().await;
                if let Some(credentials) = guard.as_ref()
                    && credentials_are_fresh(credentials)
                {
                    return credentials.bearer_token();
                }
            }
            self.refreshing_provider().await?.token().await
        })
    }

    fn after_refusal<'life0, 'life1, 'async_trait>(
        &'life0 self,
        rejected: &'life1 BearerToken,
    ) -> Pin<Box<dyn Future<Output = Result<Option<BearerToken>, ClientError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.refreshing_provider()
                .await?
                .after_refusal(rejected)
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn write_credentials(
        dir: &std::path::Path,
        issuer: &str,
        access_token: &str,
        expires_at_unix: u64,
    ) -> PathBuf {
        let path = dir.join("credentials.json");
        let creds = OAuthCredentials::new(
            issuer.to_owned(),
            codewire_client::CODEWIRE_CLI_OAUTH_CLIENT_ID.to_owned(),
            access_token.to_owned(),
            "rt_synthetic_refresh_token".to_owned(),
            expires_at_unix,
            "openid",
        )
        .unwrap();
        FileCredentialStore::at(&path).save(&creds).unwrap();
        path
    }

    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    #[tokio::test]
    async fn fresh_credentials_return_token_without_initializing_refresh_client() {
        let dir = tempfile::tempdir().unwrap();
        let issuer = "https://codewire.example.test";
        let path = write_credentials(
            dir.path(),
            issuer,
            "at_synthetic_fresh_token",
            now_unix_secs() + 3600,
        );
        let provider =
            LazyRefreshingTokenProvider::from_file(format!("{issuer}/"), None, path).unwrap();

        let token = provider.token().await.unwrap();
        assert_eq!(token.expose_secret(), "at_synthetic_fresh_token");
        assert!(
            provider.refreshing.get().is_none(),
            "fresh token must not construct OAuthClient/reqwest::Client"
        );
    }

    #[test]
    fn mismatched_issuer_fails_synchronously_at_construction() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_credentials(
            dir.path(),
            "https://other.example.test",
            "at_synthetic_token",
            now_unix_secs() + 3600,
        );
        let err = LazyRefreshingTokenProvider::from_file(
            "https://codewire.example.test".to_owned(),
            None,
            path,
        )
        .err()
        .expect("mismatched issuer must fail");
        assert_eq!(err.code(), ErrorCode::Unauthenticated);
        assert!(err.message().contains("not for this Codewire server"));
    }

    #[tokio::test]
    async fn expired_credentials_lazily_refresh_and_persist() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/oauth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "at_synthetic_refreshed_token",
                "refresh_token": "rt_synthetic_rotated_token",
                "token_type": "Bearer",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let path = write_credentials(
            dir.path(),
            &server.uri(),
            "at_synthetic_expired_token",
            now_unix_secs().saturating_sub(300),
        );
        let provider =
            LazyRefreshingTokenProvider::from_file(server.uri(), None, path.clone()).unwrap();
        assert!(provider.refreshing.get().is_none());

        let token = provider.token().await.unwrap();
        assert_eq!(token.expose_secret(), "at_synthetic_refreshed_token");
        assert!(provider.refreshing.get().is_some());

        let persisted = FileCredentialStore::at(&path).load().unwrap().unwrap();
        assert_eq!(
            persisted.bearer_token().unwrap().expose_secret(),
            "at_synthetic_refreshed_token"
        );
    }
}
