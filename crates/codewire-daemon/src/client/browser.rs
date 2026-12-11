//! The environment's managed browser through the daemon (`browser.cdp.v1`,
//! `docs/dev/SANDBOX-BROWSER.md`). A caller checks the capability first: a
//! daemon without it answers these calls `Unimplemented`.

use super::{SessionClient, SessionClientError, v1};

impl SessionClient {
    /// Starts the managed browser, or returns the one already running.
    pub async fn start_browser(
        &self,
        request: v1::StartBrowserRequest,
    ) -> Result<v1::Browser, SessionClientError> {
        let mut client = self.inner.clone();
        browser(
            client
                .start_browser(self.authorized(request))
                .await?
                .into_inner()
                .browser,
        )
    }

    pub async fn get_browser(&self) -> Result<v1::Browser, SessionClientError> {
        let mut client = self.inner.clone();
        browser(
            client
                .get_browser(self.authorized(v1::GetBrowserRequest {}))
                .await?
                .into_inner()
                .browser,
        )
    }

    pub async fn stop_browser(&self) -> Result<v1::Browser, SessionClientError> {
        let mut client = self.inner.clone();
        browser(
            client
                .stop_browser(self.authorized(v1::StopBrowserRequest {}))
                .await?
                .into_inner()
                .browser,
        )
    }
}

fn browser(answer: Option<v1::Browser>) -> Result<v1::Browser, SessionClientError> {
    answer.ok_or_else(|| {
        SessionClientError::Status(tonic::Status::internal(
            "the environment daemon answered a browser call with no browser",
        ))
    })
}
