//! Host-side platform client for local VM OIDC sandbox identity (#6755).
//!
//! Uses the host's saved `cw login` OAuth session and active organization from
//! `platform_config_dir` (never ambient environment variables or `cw_` API
//! keys) to mint short-lived ES256 OIDC tokens and list `--file` audiences.
//! When the host is signed out or has no active organization selected, fails
//! closed with [`LocalIdentityMintError::LoginRequired`].

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use codewire_client::sandbox_identity::{
    ListIdentityAudiencesRequest, MintLocalIdentityTokenRequest,
};
use codewire_client::{
    ClientConfig, ClientError, CodewireClient, ErrorCode, FileCredentialStore, OAuthClient,
    RefreshingTokenProvider, StaticTokenProvider, TokenProvider as _,
};
use codewire_daemon::identity_socket::IdentityRefusal;
use codewire_local_vmm::supervisor::identity::{
    LocalIdentityFileAudience, LocalIdentityMintError, LocalIdentityMintResult,
    LocalIdentityPlatformClient,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{canonical_private_auth_root, validate_private_auth_file};
use crate::config;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

pub(super) struct NativeLocalIdentityClient {
    platform_config_dir: PathBuf,
}

impl NativeLocalIdentityClient {
    pub(super) fn new(platform_config_dir: PathBuf) -> Self {
        Self {
            platform_config_dir,
        }
    }

    async fn authenticated_client(
        &self,
    ) -> Result<(CodewireClient, String), LocalIdentityMintError> {
        let root = canonical_private_auth_root(self.platform_config_dir.clone())
            .map_err(|()| LocalIdentityMintError::LoginRequired)?;
        let active_dir = config::servers::active_server_dir(&root)
            .map_err(|_| LocalIdentityMintError::LoginRequired)?;
        let dir = canonical_private_auth_root(active_dir)
            .map_err(|()| LocalIdentityMintError::LoginRequired)?;
        let config_path = dir.join("config.json");
        let credentials_path = config::oauth_credentials_path(&dir);
        validate_private_auth_file(&config_path)
            .map_err(|()| LocalIdentityMintError::LoginRequired)?;
        validate_private_auth_file(&credentials_path)
            .map_err(|()| LocalIdentityMintError::LoginRequired)?;
        let saved = config::load_platform_config(&dir)
            .map_err(|_| LocalIdentityMintError::LoginRequired)?;
        let server_url = saved.server_url.trim();
        let org_id = saved.default_org.trim();
        if server_url.is_empty() || org_id.is_empty() {
            return Err(LocalIdentityMintError::LoginRequired);
        }
        let ca = saved
            .deployment_ca
            .as_ref()
            .map(|pinned| config::load_deployment_ca(&dir, pinned))
            .transpose()
            .map_err(|_| LocalIdentityMintError::Refused(IdentityRefusal::IdentityUnavailable))?;
        let client_config = match ca {
            Some(ca) => ClientConfig::new(server_url)
                .and_then(|cfg| cfg.with_deployment_ca(ca))
                .map_err(|_| {
                    LocalIdentityMintError::Refused(IdentityRefusal::IdentityUnavailable)
                })?,
            None => ClientConfig::new(server_url).map_err(|_| {
                LocalIdentityMintError::Refused(IdentityRefusal::IdentityUnavailable)
            })?,
        };
        let http = client_config
            .http_client_builder()
            .map_err(|_| LocalIdentityMintError::Refused(IdentityRefusal::IdentityUnavailable))?
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| LocalIdentityMintError::Refused(IdentityRefusal::IdentityUnavailable))?;
        let oauth = OAuthClient::for_server_url_with_http(server_url, http.clone())
            .map_err(|_| LocalIdentityMintError::Refused(IdentityRefusal::IdentityUnavailable))?;
        let provider =
            RefreshingTokenProvider::from_store(oauth, FileCredentialStore::at(credentials_path))
                .map_err(|_| LocalIdentityMintError::LoginRequired)?;
        let token = provider
            .token()
            .await
            .map_err(|_| LocalIdentityMintError::LoginRequired)?;
        // Local VM OIDC identity requires an active user OAuth login (`cw login`),
        // never an organization API key.
        if token.expose_secret().starts_with("cw_") {
            return Err(LocalIdentityMintError::LoginRequired);
        }
        let client =
            CodewireClient::with_http(client_config, StaticTokenProvider::from_token(token), http)
                .map_err(|_| {
                    LocalIdentityMintError::Refused(IdentityRefusal::IdentityUnavailable)
                })?;
        Ok((client, org_id.to_owned()))
    }
}

#[async_trait]
impl LocalIdentityPlatformClient for NativeLocalIdentityClient {
    async fn mint_local_identity_token(
        &self,
        vm_id: Uuid,
        environment_name: &str,
        resource: &str,
    ) -> Result<LocalIdentityMintResult, LocalIdentityMintError> {
        let (client, org_id) = self.authenticated_client().await?;
        let response = client
            .mint_local_identity_token(MintLocalIdentityTokenRequest {
                org_id,
                vm_id: vm_id.to_string(),
                resource: resource.to_owned(),
                environment_name: (!environment_name.is_empty())
                    .then(|| environment_name.to_owned()),
                ..Default::default()
            })
            .await
            .map_err(map_client_error)?;
        if response.token.is_empty() || response.expires_at <= 0 {
            return Err(LocalIdentityMintError::Refused(
                IdentityRefusal::IdentityUnavailable,
            ));
        }
        Ok(LocalIdentityMintResult {
            token: Zeroizing::new(response.token),
            expires_at: response.expires_at,
        })
    }

    async fn list_file_audiences(
        &self,
    ) -> Result<Vec<LocalIdentityFileAudience>, LocalIdentityMintError> {
        let (client, org_id) = self.authenticated_client().await?;
        let response = client
            .list_identity_audiences(ListIdentityAudiencesRequest {
                org_id,
                ..Default::default()
            })
            .await
            .map_err(map_client_error)?;
        Ok(response
            .audiences
            .into_iter()
            .filter_map(|audience| {
                let file_name = audience.file_name?;
                Some(LocalIdentityFileAudience {
                    audience: audience.audience,
                    file_name,
                })
            })
            .collect())
    }
}

fn map_client_error(error: ClientError) -> LocalIdentityMintError {
    if error.code() == ErrorCode::Unauthenticated {
        return LocalIdentityMintError::LoginRequired;
    }
    let message = error.message().trim();
    if let Some(refusal) = IdentityRefusal::from_name(message) {
        return LocalIdentityMintError::Refused(refusal);
    }
    let fallback = match error.code() {
        ErrorCode::InvalidArgument => IdentityRefusal::InvalidTarget,
        ErrorCode::PermissionDenied => IdentityRefusal::IdentityStopped,
        ErrorCode::ResourceExhausted => IdentityRefusal::ResourceExhausted,
        _ => IdentityRefusal::IdentityUnavailable,
    };
    LocalIdentityMintError::Refused(fallback)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[tokio::test]
    async fn missing_config_dir_fails_closed_with_login_required() {
        let dir = tempfile::tempdir().unwrap();
        let client = NativeLocalIdentityClient::new(dir.path().join("missing"));
        assert_eq!(
            client
                .mint_local_identity_token(Uuid::new_v4(), "dev", "https://k8s.walk.example")
                .await
                .err(),
            Some(LocalIdentityMintError::LoginRequired)
        );
        assert_eq!(
            client.list_file_audiences().await.err(),
            Some(LocalIdentityMintError::LoginRequired)
        );
    }

    #[tokio::test]
    async fn config_without_default_org_fails_closed_with_login_required() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let config_path = dir.path().join("config.json");
        std::fs::write(&config_path, r#"{"server_url":"https://codewire.example"}"#).unwrap();
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let creds_path = config::oauth_credentials_path(dir.path());
        std::fs::write(
            &creds_path,
            r#"{"access_token":"tok","refresh_token":"ref"}"#,
        )
        .unwrap();
        std::fs::set_permissions(&creds_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let client = NativeLocalIdentityClient::new(dir.path().to_path_buf());
        assert_eq!(
            client
                .mint_local_identity_token(Uuid::new_v4(), "dev", "https://k8s.walk.example")
                .await
                .err(),
            Some(LocalIdentityMintError::LoginRequired)
        );
    }

    #[test]
    fn maps_platform_errors_to_login_required_or_named_refusals() {
        assert_eq!(
            map_client_error(ClientError::new(ErrorCode::Unauthenticated, "expired")),
            LocalIdentityMintError::LoginRequired
        );
        assert_eq!(
            map_client_error(ClientError::new(
                ErrorCode::InvalidArgument,
                "invalid_target"
            )),
            LocalIdentityMintError::Refused(IdentityRefusal::InvalidTarget)
        );
        assert_eq!(
            map_client_error(ClientError::new(
                ErrorCode::PermissionDenied,
                "identity_stopped"
            )),
            LocalIdentityMintError::Refused(IdentityRefusal::IdentityStopped)
        );
        assert_eq!(
            map_client_error(ClientError::new(
                ErrorCode::Unavailable,
                "key_not_yet_published"
            )),
            LocalIdentityMintError::Refused(IdentityRefusal::KeyNotYetPublished)
        );
    }
}
