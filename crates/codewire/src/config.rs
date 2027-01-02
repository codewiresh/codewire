mod deployment_ca;

use std::env;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::time::Duration;

use connectrpc::{ErrorCode, Protocol};
use http::{HeaderMap, HeaderValue, header};
use rustls::pki_types::ServerName;
use url::{Host, Url};

use crate::ClientError;
use deployment_ca::DeploymentTrust;
pub use deployment_ca::{DeploymentCa, DeploymentCaError};

pub const CODEWIRE_API_URL_ENV: &str = "CODEWIRE_API_URL";
pub const CODEWIRE_SERVER_URL_ENV: &str = "CODEWIRE_SERVER_URL";
pub const CODEWIRE_URL_ENV: &str = "CODEWIRE_URL";
pub const DEFAULT_CODEWIRE_URL: &str = "https://codewire.sh";
pub const DEFAULT_UNARY_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP2_INITIAL_STREAM_WINDOW_BYTES: u32 = 16 * 1024 * 1024;
const HTTP2_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 32 * 1024 * 1024;
const HTTP2_MAX_FRAME_SIZE_BYTES: u32 = 256 * 1024;

/// Connection settings shared by every generated Connect service client.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    server_url: Url,
    mesh_url: Option<Url>,
    unary_timeout: Duration,
    user_agent: Option<HeaderValue>,
    deployment_trust: Option<DeploymentTrust>,
    #[cfg(unix)]
    unix_socket: Option<PathBuf>,
}

impl ClientConfig {
    /// Accept an explicit normalized CLI URL or any equivalent HTTP(S) base.
    pub fn new(server_url: impl AsRef<str>) -> Result<Self, ClientError> {
        let server_url = server_url.as_ref().trim().trim_end_matches('/');
        let parsed = Url::parse(server_url).map_err(|_| {
            ClientError::new(ErrorCode::InvalidArgument, "invalid Codewire server URL")
        })?;
        match parsed.scheme() {
            "http" | "https" => {}
            _ => {
                return Err(ClientError::new(
                    ErrorCode::InvalidArgument,
                    "Codewire server URL must use http or https",
                ));
            }
        }
        if parsed.cannot_be_a_base() || parsed.host_str().is_none() {
            return Err(ClientError::new(
                ErrorCode::InvalidArgument,
                "Codewire server URL must be an absolute HTTP URL",
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(ClientError::new(
                ErrorCode::InvalidArgument,
                "Codewire server URL must not contain a query or fragment",
            ));
        }

        Ok(Self {
            server_url: parsed,
            mesh_url: None,
            unary_timeout: DEFAULT_UNARY_TIMEOUT,
            user_agent: None,
            deployment_trust: None,
            #[cfg(unix)]
            unix_socket: None,
        })
    }

    /// Resolves `CODEWIRE_API_URL` → `CODEWIRE_SERVER_URL` → `CODEWIRE_URL` →
    /// production default without coupling the wrapper to any app.
    pub fn from_env() -> Result<Self, ClientError> {
        Self::from_env_values(
            env::var(CODEWIRE_API_URL_ENV).ok(),
            env::var(CODEWIRE_SERVER_URL_ENV).ok(),
            env::var(CODEWIRE_URL_ENV).ok(),
        )
    }

    pub fn with_unary_timeout(mut self, timeout: Duration) -> Self {
        self.unary_timeout = timeout;
        self
    }

    pub fn with_user_agent(mut self, user_agent: impl AsRef<str>) -> Result<Self, ClientError> {
        let user_agent = HeaderValue::try_from(user_agent.as_ref()).map_err(|_| {
            ClientError::new(
                ErrorCode::InvalidArgument,
                "Codewire client user-agent contains invalid header characters",
            )
        })?;
        self.user_agent = Some(user_agent);
        Ok(self)
    }

    /// Configure the separately deployed Mesh origin used by Mesh service
    /// handles. Other generated services continue to use `server_url`.
    pub fn with_mesh_url(mut self, mesh_url: impl AsRef<str>) -> Result<Self, ClientError> {
        self.mesh_url = Some(parse_server_url(mesh_url.as_ref(), "Mesh")?);
        Ok(self)
    }

    /// Trust `ca`, and only `ca`, for the server URL's exact host (#4121).
    /// The URL must use HTTPS. Every other host, the Mesh origin included,
    /// keeps the public WebPKI roots.
    pub fn with_deployment_ca(mut self, ca: DeploymentCa) -> Result<Self, ClientError> {
        if self.server_url.scheme() != "https" {
            return Err(ClientError::new(
                ErrorCode::InvalidArgument,
                "a deployment CA needs an https server URL",
            ));
        }
        let host = server_name(&self.server_url)?;
        self.deployment_trust = Some(DeploymentTrust::new(ca, host));
        Ok(self)
    }

    pub fn deployment_ca(&self) -> Option<&DeploymentCa> {
        self.deployment_trust.as_ref().map(DeploymentTrust::ca)
    }

    /// Route Connect/gRPC requests over a local Unix domain socket using HTTP/2
    /// prior knowledge (`h2c`), omitting client-side `Authorization` headers
    /// when host `pod-runtime` injects authentication (#6978).
    #[cfg(unix)]
    pub fn with_unix_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.unix_socket = Some(path.into());
        self
    }

    #[cfg(unix)]
    pub fn unix_socket(&self) -> Option<&Path> {
        self.unix_socket.as_deref()
    }

    /// The HTTP client builder every client of this deployment starts from.
    /// Without a deployment CA it is reqwest's own, whose roots are the
    /// bundled WebPKI set; with one, its TLS trusts that CA alone for the
    /// pinned host and WebPKI elsewhere. Neither reads `SSL_CERT_FILE`,
    /// `SSL_CERT_DIR` or a native store. Callers add their own timeouts,
    /// proxy and redirect rules.
    pub fn http_client_builder(&self) -> Result<reqwest::ClientBuilder, ClientError> {
        // Use fixed 16 MiB / 32 MiB HTTP/2 flow-control windows instead of
        // `http2_adaptive_window(true)`, because reqwest applies adaptive
        // window after initial window sizes and resets both to 64 KiB,
        // stalling multi-MB transfers across many WINDOW_UPDATE round trips.
        let builder = reqwest::Client::builder()
            .http2_initial_stream_window_size(Some(HTTP2_INITIAL_STREAM_WINDOW_BYTES))
            .http2_initial_connection_window_size(Some(HTTP2_INITIAL_CONNECTION_WINDOW_BYTES))
            .http2_max_frame_size(Some(HTTP2_MAX_FRAME_SIZE_BYTES))
            .http2_keep_alive_interval(Some(Duration::from_secs(30)))
            .http2_keep_alive_timeout(Duration::from_secs(15))
            .http2_keep_alive_while_idle(true)
            .pool_idle_timeout(Some(Duration::from_secs(90)))
            .tcp_nodelay(true);
        let Some(trust) = &self.deployment_trust else {
            return Ok(builder);
        };
        let tls = trust
            .tls_config()
            .map_err(|error| ClientError::new(ErrorCode::InvalidArgument, error.to_string()))?;
        Ok(builder.use_preconfigured_tls(tls))
    }

    pub fn server_url(&self) -> &Url {
        &self.server_url
    }

    pub fn mesh_url(&self) -> &Url {
        self.mesh_url.as_ref().unwrap_or(&self.server_url)
    }

    pub fn unary_timeout(&self) -> Duration {
        self.unary_timeout
    }

    #[doc(hidden)]
    pub fn connect_config(&self) -> Result<connectrpc::client::ClientConfig, ClientError> {
        Ok(self
            .base_connect_config(self.server_url())?
            .with_default_timeout(self.unary_timeout))
    }

    pub(crate) fn mesh_connect_config(
        &self,
    ) -> Result<connectrpc::client::ClientConfig, ClientError> {
        Ok(self
            .base_connect_config(self.mesh_url())?
            .with_default_timeout(self.unary_timeout))
    }

    fn base_connect_config(
        &self,
        server_url: &Url,
    ) -> Result<connectrpc::client::ClientConfig, ClientError> {
        let base_uri = server_url
            .as_str()
            .trim_end_matches('/')
            .parse()
            .map_err(|_| {
                ClientError::new(
                    ErrorCode::InvalidArgument,
                    "Codewire server URL is not a valid Connect URI",
                )
            })?;
        let mut headers = HeaderMap::new();
        if let Some(user_agent) = &self.user_agent {
            headers.insert(header::USER_AGENT, user_agent.clone());
        }
        Ok(connectrpc::client::ClientConfig::new(base_uri).with_default_headers(headers))
    }

    /// Environment sessions are bidirectional. The public TLS edge uses native
    /// gRPC to preserve request-stream progress through Cloudflare and
    /// ingress-nginx; direct/local cleartext endpoints retain Connect. The
    /// generated service has no default whole-call deadline because durable
    /// attachments are intentionally long-lived. Facade unary calls apply the
    /// configured unary timeout explicitly.
    #[doc(hidden)]
    pub fn environment_session_connect_config(
        &self,
    ) -> Result<connectrpc::client::ClientConfig, ClientError> {
        Ok(self
            .base_connect_config(self.server_url())?
            .with_protocol(self.environment_session_protocol()))
    }

    /// File transfers stream a file of any size each way, so, like
    /// environment sessions, they carry no whole-call deadline: a large file
    /// on a slow link takes as long as it takes (#3968). They stay on Connect,
    /// which the public edge routes for FileService. Unary file calls apply
    /// the unary timeout explicitly.
    pub(crate) fn file_transfer_connect_config(
        &self,
    ) -> Result<connectrpc::client::ClientConfig, ClientError> {
        self.base_connect_config(self.server_url())
    }

    /// ExecService owns both unary `Exec` (which applies `DEFAULT_EXEC_TIMEOUT`
    /// or the request timeout explicitly) and long-lived streaming `StreamExec`
    /// and `Run` calls. Omit the 30s unary default timeout here so streaming
    /// commands are not cut off early.
    pub(crate) fn exec_connect_config(
        &self,
    ) -> Result<connectrpc::client::ClientConfig, ClientError> {
        self.base_connect_config(self.server_url())
    }

    fn environment_session_protocol(&self) -> Protocol {
        match self.server_url.scheme() {
            "https" => Protocol::Grpc,
            "http" => Protocol::Connect,
            _ => unreachable!("ClientConfig validates the server URL scheme"),
        }
    }

    fn from_env_values(
        api_url: Option<String>,
        server_url: Option<String>,
        codewire_url: Option<String>,
    ) -> Result<Self, ClientError> {
        let server_url = api_url
            .filter(|value| !value.trim().is_empty())
            .or_else(|| server_url.filter(|value| !value.trim().is_empty()))
            .or_else(|| codewire_url.filter(|value| !value.trim().is_empty()))
            .unwrap_or_else(|| DEFAULT_CODEWIRE_URL.to_owned());
        Self::new(server_url)
    }
}

/// The TLS server name of a URL's host, as a client connecting to it sends.
fn server_name(url: &Url) -> Result<ServerName<'static>, ClientError> {
    let invalid = || ClientError::new(ErrorCode::InvalidArgument, "invalid Codewire server host");
    match url.host() {
        Some(Host::Domain(domain)) => {
            ServerName::try_from(domain.to_owned()).map_err(|_| invalid())
        }
        Some(Host::Ipv4(address)) => Ok(ServerName::from(std::net::IpAddr::from(address))),
        Some(Host::Ipv6(address)) => Ok(ServerName::from(std::net::IpAddr::from(address))),
        None => Err(invalid()),
    }
}

fn parse_server_url(raw: &str, label: &str) -> Result<Url, ClientError> {
    let raw = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(raw).map_err(|_| {
        ClientError::new(ErrorCode::InvalidArgument, format!("invalid {label} URL"))
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(ClientError::new(
                ErrorCode::InvalidArgument,
                format!("{label} URL must use http or https"),
            ));
        }
    }
    if parsed.cannot_be_a_base() || parsed.host_str().is_none() {
        return Err(ClientError::new(
            ErrorCode::InvalidArgument,
            format!("{label} URL must be an absolute HTTP URL"),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ClientError::new(
            ErrorCode::InvalidArgument,
            format!("{label} URL must not contain a query or fragment"),
        ));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_url_is_normalized_and_validated() {
        let config = ClientConfig::new("  https://example.test/base/  ").expect("valid URL");
        assert_eq!(config.server_url().as_str(), "https://example.test/base");
        assert_eq!(config.unary_timeout(), DEFAULT_UNARY_TIMEOUT);

        assert!(ClientConfig::new("file:///tmp/codewire").is_err());
        assert!(ClientConfig::new("https://example.test/?token=nope").is_err());
    }

    #[test]
    fn mesh_origin_is_independent_and_validated() {
        let config = ClientConfig::new("https://codewire.test/control")
            .expect("primary URL")
            .with_mesh_url(" https://mesh.codewire.test/base/ ")
            .expect("Mesh URL");
        assert_eq!(
            config.server_url().as_str(),
            "https://codewire.test/control"
        );
        assert_eq!(
            config.mesh_url().as_str(),
            "https://mesh.codewire.test/base"
        );

        assert!(config.clone().with_mesh_url("file:///tmp/mesh").is_err());
        assert!(
            config
                .with_mesh_url("https://mesh.codewire.test/?token=nope")
                .is_err()
        );
    }

    #[test]
    fn desktop_environment_precedence_and_default_are_preserved() {
        let direct = ClientConfig::from_env_values(
            Some("https://api.example.test".into()),
            Some("https://server.example.test".into()),
            Some("https://edge.example.test".into()),
        )
        .expect("direct URL");
        assert_eq!(direct.server_url().host_str(), Some("api.example.test"));

        let server = ClientConfig::from_env_values(
            Some("  ".into()),
            Some("https://server.example.test".into()),
            Some("https://edge.example.test".into()),
        )
        .expect("server URL");
        assert_eq!(server.server_url().host_str(), Some("server.example.test"));

        let edge = ClientConfig::from_env_values(
            Some("  ".into()),
            None,
            Some("https://edge.example.test".into()),
        )
        .expect("edge URL");
        assert_eq!(edge.server_url().host_str(), Some("edge.example.test"));

        let default = ClientConfig::from_env_values(None, None, None).expect("default URL");
        assert_eq!(default.server_url().as_str(), "https://codewire.sh/");
    }

    #[test]
    fn environment_sessions_use_grpc_only_for_secure_public_urls() {
        let direct = ClientConfig::new("http://127.0.0.1:8084").expect("direct URL");
        assert_eq!(direct.environment_session_protocol(), Protocol::Connect);
        assert_eq!(
            direct
                .environment_session_connect_config()
                .expect("direct session config")
                .default_timeout(),
            None,
            "durable attachments must not inherit the unary whole-call deadline"
        );

        let public = ClientConfig::new("https://codewire-dev.sh").expect("public URL");
        assert_eq!(public.environment_session_protocol(), Protocol::Grpc);
        assert_eq!(
            public
                .environment_session_connect_config()
                .expect("public session config")
                .default_timeout(),
            None
        );
    }
}
