//! Managed sandbox browser (`codewire.v1.EnvironmentBrowserService`) and
//! single-call ephemeral browser sessions (`codewire.v1.BrowserSessionService`)
//! (`docs/dev/SANDBOX-BROWSER.md`, #7566).
//!
//! Responses that mint a CDP `connect_url` carry a short-lived `cwb_` connect
//! ticket; those fields are redacted in debug output (`debug_redact = true`).

use std::time::Duration;

pub use codewire_proto::codewire::v1::{
    BrowserSession, BrowserSessionStatus, CreateBrowserSessionRequest,
    CreateBrowserSessionResponse, DestroyBrowserSessionRequest, DestroyBrowserSessionResponse,
    EnvironmentBrowser, EnvironmentBrowserRunning, EnvironmentBrowserState, GetBrowserRequest,
    GetBrowserResponse, GetBrowserSessionConnectUrlRequest, GetBrowserSessionConnectUrlResponse,
    GetBrowserSessionRequest, GetBrowserSessionResponse, ListBrowserSessionsRequest,
    ListBrowserSessionsResponse, MintBrowserConnectUrlRequest, MintBrowserConnectUrlResponse,
    StartBrowserRequest, StartBrowserResponse, StopBrowserRequest, StopBrowserResponse,
};
use codewire_proto::codewire::v1::{BrowserSessionServiceClient, EnvironmentBrowserServiceClient};

use crate::{ClientError, CodewireClient, ReqwestConnectTransport};

/// Starting Chromium inside a running Sandbox waits until port 9222 serves a
/// live page target; give slightly more headroom than the server's 40s launch
/// budget so server errors arrive cleanly.
const START_TIMEOUT: Duration = Duration::from_secs(45);

/// Creating a browser session may fall back to a cold Sandbox boot (up to 60s
/// server readiness wait) before launching Chromium.
const CREATE_SESSION_TIMEOUT: Duration = Duration::from_secs(75);

impl CodewireClient {
    fn environment_browser_client(
        &self,
    ) -> Result<EnvironmentBrowserServiceClient<ReqwestConnectTransport>, ClientError> {
        Ok(EnvironmentBrowserServiceClient::new(
            self.transport(),
            self.inner.config.connect_config()?,
        ))
    }

    fn browser_session_client(
        &self,
    ) -> Result<BrowserSessionServiceClient<ReqwestConnectTransport>, ClientError> {
        Ok(BrowserSessionServiceClient::new(
            self.transport(),
            self.inner.config.connect_config()?,
        ))
    }

    /// Starts the managed browser inside a running environment and returns a
    /// freshly minted CDP `connect_url`.
    pub async fn start_browser(
        &self,
        request: StartBrowserRequest,
    ) -> Result<StartBrowserResponse, ClientError> {
        let options = self.auth_options().await?.with_timeout(START_TIMEOUT);
        self.environment_browser_client()?
            .start_browser_with_options(request, options)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Reads the managed browser's state without minting a connect URL.
    pub async fn get_browser(
        &self,
        request: GetBrowserRequest,
    ) -> Result<GetBrowserResponse, ClientError> {
        self.environment_browser_client()?
            .get_browser_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Mints a fresh short-lived CDP WebSocket connect URL for a running
    /// environment browser.
    pub async fn mint_browser_connect_url(
        &self,
        request: MintBrowserConnectUrlRequest,
    ) -> Result<MintBrowserConnectUrlResponse, ClientError> {
        self.environment_browser_client()?
            .mint_browser_connect_url_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Stops the managed browser inside an environment. Stopping one that does
    /// not run succeeds.
    pub async fn stop_browser(
        &self,
        request: StopBrowserRequest,
    ) -> Result<StopBrowserResponse, ClientError> {
        self.environment_browser_client()?
            .stop_browser_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Creates a dedicated ephemeral browser session in one round trip and
    /// returns a connectable CDP WebSocket URL.
    pub async fn create_browser_session(
        &self,
        request: CreateBrowserSessionRequest,
    ) -> Result<CreateBrowserSessionResponse, ClientError> {
        let options = self
            .auth_options()
            .await?
            .with_timeout(CREATE_SESSION_TIMEOUT);
        self.browser_session_client()?
            .create_browser_session_with_options(request, options)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Retrieves a browser session by ID.
    pub async fn get_browser_session(
        &self,
        request: GetBrowserSessionRequest,
    ) -> Result<GetBrowserSessionResponse, ClientError> {
        self.browser_session_client()?
            .get_browser_session_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Lists browser sessions in an organization. Never returns `connect_url`.
    pub async fn list_browser_sessions(
        &self,
        request: ListBrowserSessionsRequest,
    ) -> Result<ListBrowserSessionsResponse, ClientError> {
        self.browser_session_client()?
            .list_browser_sessions_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Destroys a browser session and its underlying environment idempotently.
    pub async fn destroy_browser_session(
        &self,
        request: DestroyBrowserSessionRequest,
    ) -> Result<DestroyBrowserSessionResponse, ClientError> {
        self.browser_session_client()?
            .destroy_browser_session_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Mints a fresh short-lived CDP WebSocket connect URL for a running
    /// browser session.
    pub async fn get_browser_session_connect_url(
        &self,
        request: GetBrowserSessionConnectUrlRequest,
    ) -> Result<GetBrowserSessionConnectUrlResponse, ClientError> {
        self.browser_session_client()?
            .get_browser_session_connect_url_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }
}

#[cfg(test)]
#[path = "browser_tests.rs"]
mod tests;
