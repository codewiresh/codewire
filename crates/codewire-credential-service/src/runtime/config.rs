//! Explicit isolated-service inputs, never shared service defaults.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use codewire_credential_broker::GitHubAppAuthorizationConfig;
use codewire_credential_broker::platform::keepalive::{
    OAuthKeepAliveConfig, OAuthKeepAliveConfigError,
};
use codewire_protected_store::secret_envelope::{
    AWS_KMS_ENDPOINT_ENV, AWS_KMS_KEY_ARN_ENV, AwsKmsConfig, OpenBaoTransitConfig,
};
use codewire_tls::ServerTlsFiles;
use url::Url;
use zeroize::Zeroizing;

use super::RuntimeError;

// SQLx 0.8 consults libpq environment defaults even for a complete URI. Reject
// these inputs before constructing its options; never allow pgpass/client-key
// discovery, a host override, or ambient SQL options in this isolated process.
const LIBPQ_ENVIRONMENT: &[&str] = &[
    "PGPORT",
    "PGHOSTADDR",
    "PGHOST",
    "PGUSER",
    "PGDATABASE",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGSSLMODE",
    "PGAPPNAME",
    "PGOPTIONS",
    "PGSERVICE",
    "PGSERVICEFILE",
];

// Existing OpenBao and Kubernetes primitives stay unchanged. This isolated
// Linux process has no ambient proxy route for its Pod identity or envelope.
const PROXY_ENVIRONMENT: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

/// Configuration has no Debug/serialization implementation: the explicit
/// restricted PostgreSQL URI is secret and is never a diagnostic source.
pub struct CredentialServiceConfig {
    pub(super) database_url: Zeroizing<String>,
    pub(super) public_listen: SocketAddr,
    pub(super) public_origin: http::HeaderValue,
    pub(super) private_listen: SocketAddr,
    pub(super) private_tls: ServerTlsFiles,
    pub(super) github_app_authorization: Option<GitHubAppAuthorizationConfig>,
    pub(super) runtime_directory: PathBuf,
    pub(super) keks: KekAuthorityConfig,
    /// `None` when explicitly disabled.
    pub(super) oauth_keepalive: Option<OAuthKeepAliveConfig>,
    /// This service's own namespace, from the downward API: the server
    /// namespace it shares with orchestration, the only credential relay.
    pub(super) relay_namespace: String,
    /// The namespace hosted Sandbox Pods run in, which the interception CA
    /// check and sweep read Pods from (#5030, #4002).
    pub(super) sandbox_namespace: String,
    /// Where credential uses are reported (#6189); `None` reports none.
    pub(super) credential_uses: Option<super::credential_uses::OrchestrationAudit>,
    /// The database pool's cap ([`DATABASE_MAX_CONNECTIONS`]).
    pub(super) database_max_connections: u32,
    /// How long a stopping process lets admitted mutations finish
    /// ([`SHUTDOWN_DRAIN_SECONDS`]).
    pub(super) shutdown_drain: Duration,
    /// Optional Gmail OAuth Web App configuration (#6875).
    pub(super) gmail_oauth:
        Option<codewire_credential_broker::provider_oauth::gmail::GmailOAuthAppConfig>,
    /// Optional Slack OAuth v2 App configuration (#6875).
    pub(super) slack_oauth:
        Option<codewire_credential_broker::provider_oauth::slack::SlackOAuthAppConfig>,
    /// Optional Notion OAuth 2.0 public integration configuration (#6875).
    pub(super) notion_oauth:
        Option<codewire_credential_broker::provider_oauth::notion::NotionOAuthAppConfig>,
    /// Deployment-owned hostnames refused for host-bound and registry
    /// credentials (#5967): `CREDENTIAL_PUBLIC_ORIGIN`'s exact DNS host plus
    /// every entry of `CODEWIRE_BOUND_HOST_RESERVED_NAMES`.
    pub(super) reserved_hosts: codewire_access::ReservedHosts,
}

/// Where the credential-service's key-encryption keys come from.
pub(super) enum KekAuthorityConfig {
    /// OpenBao Transit: the default authority in hosted deployments.
    OpenBao {
        credential: Box<OpenBaoTransitConfig>,
        application: Box<OpenBaoTransitConfig>,
        /// The local-boot seal key (#4003), on `credential`'s login.
        local_boot_seal: Option<LocalBootSealConfig>,
    },
    /// AWS KMS CMK authority for self-hosted EKS deployments (#6706).
    AwsKms(Box<AwsKmsConfig>),
    /// The in-memory test provider, compiled only into the non-promotable Kind
    /// image (as orchestration's tenant-secret test provider is). It does not
    /// really encrypt; it lets the production service run in a local cluster
    /// that has no OpenBao.
    #[cfg(feature = "kind-e2e")]
    KindTest,
}

/// Explicit inputs for `codewire-credential-service rewrap-keks` (#7042).
///
/// Requires only the database URI and the two distinct OpenBao Transit KEK
/// authorities; never binds network listeners, reads shared service secrets,
/// or honours ambient libpq/proxy overrides.
pub struct RewrapConfig {
    pub(super) database_url: Zeroizing<String>,
    pub(super) keks: KekAuthorityConfig,
    pub(super) database_max_connections: u32,
}

impl RewrapConfig {
    pub fn from_env() -> Result<Self, RuntimeError> {
        Self::from_lookup(|name| std::env::var_os(name))
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<OsString>) -> Result<Self, RuntimeError> {
        reject_ambient_overrides(&lookup)?;
        let database_url = Zeroizing::new(required_env(&lookup, "CREDENTIAL_DATABASE_URL")?);
        validate_database_url(&database_url)?;
        let keks = kek_authority_config(&lookup, false)?;
        let database_max_connections = database_max_connections(&lookup)?;
        Ok(Self {
            database_url,
            keks,
            database_max_connections,
        })
    }
}

fn reject_ambient_overrides(
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<(), RuntimeError> {
    if LIBPQ_ENVIRONMENT.iter().any(|name| lookup(name).is_some()) {
        return Err(RuntimeError::Configuration("libpq environment overrides"));
    }
    if PROXY_ENVIRONMENT.iter().any(|name| lookup(name).is_some()) {
        return Err(RuntimeError::Configuration("ambient proxy overrides"));
    }
    Ok(())
}

fn required_env(
    lookup: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
) -> Result<String, RuntimeError> {
    lookup(name)
        .and_then(|value| value.into_string().ok())
        .filter(|value| !value.is_empty() && value.len() <= 16 * 1024)
        .ok_or(RuntimeError::Configuration(name))
}

const SECRET_KEK_PROVIDER_ENV: &str = "CODEWIRE_SECRET_KEK_PROVIDER";
const OPENBAO_KEK_ENV_VARS: &[&str] = &[
    "CREDENTIAL_BAO_ADDR",
    "CREDENTIAL_BAO_AUTH_MOUNT",
    "CREDENTIAL_BAO_ROLE",
    "CREDENTIAL_BAO_TRANSIT_MOUNT",
    "CREDENTIAL_APPLICATION_BAO_ROLE",
    "CREDENTIAL_APPLICATION_BAO_TRANSIT_MOUNT",
    "CREDENTIAL_BAO_EXPECTED_CLUSTER_ID",
    "CREDENTIAL_BAO_AUDIENCE",
];

fn optional_non_empty_env(
    lookup: &impl Fn(&str) -> Option<OsString>,
    name: &'static str,
) -> Result<Option<String>, RuntimeError> {
    match lookup(name) {
        None => Ok(None),
        Some(raw) => {
            let value = raw
                .into_string()
                .map_err(|_| RuntimeError::Configuration(name))?;
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else if trimmed.len() <= 16 * 1024 {
                Ok(Some(trimmed.to_owned()))
            } else {
                Err(RuntimeError::Configuration(name))
            }
        }
    }
}

fn aws_kms_authority_config(
    lookup: &impl Fn(&str) -> Option<OsString>,
    include_local_boot_seal: bool,
) -> Result<KekAuthorityConfig, RuntimeError> {
    if OPENBAO_KEK_ENV_VARS
        .iter()
        .any(|name| lookup(name).is_some())
    {
        return Err(RuntimeError::Configuration(
            "OpenBao settings cannot be combined with aws-kms",
        ));
    }
    if include_local_boot_seal && local_boot_seal_config(lookup)?.is_some() {
        return Err(RuntimeError::Configuration(LOCAL_BOOT_SEAL_KEY));
    }
    let key_arn = required_env(lookup, AWS_KMS_KEY_ARN_ENV)?;
    let config =
        AwsKmsConfig::new(key_arn).map_err(|_| RuntimeError::Configuration(AWS_KMS_KEY_ARN_ENV))?;
    for region_env in ["AWS_REGION", "AWS_DEFAULT_REGION"] {
        if let Some(env_region) = optional_non_empty_env(lookup, region_env)?
            && env_region != config.region()
        {
            return Err(RuntimeError::Configuration(region_env));
        }
    }
    if let Some(raw_endpoint) = optional_non_empty_env(lookup, AWS_KMS_ENDPOINT_ENV)? {
        let endpoint: Url = raw_endpoint
            .parse()
            .map_err(|_| RuntimeError::Configuration(AWS_KMS_ENDPOINT_ENV))?;
        if endpoint.scheme() != "https" {
            return Err(RuntimeError::Configuration(AWS_KMS_ENDPOINT_ENV));
        }
        let with_ep = AwsKmsConfig::with_endpoint(config.key_arn(), endpoint)
            .map_err(|_| RuntimeError::Configuration(AWS_KMS_ENDPOINT_ENV))?;
        return Ok(KekAuthorityConfig::AwsKms(Box::new(with_ep)));
    }
    Ok(KekAuthorityConfig::AwsKms(Box::new(config)))
}

fn kek_authority_config(
    lookup: &impl Fn(&str) -> Option<OsString>,
    include_local_boot_seal: bool,
) -> Result<KekAuthorityConfig, RuntimeError> {
    match lookup("CODEWIRE_KIND_CREDENTIAL_TEST_KEK") {
        None => {
            let provider = optional_non_empty_env(lookup, SECRET_KEK_PROVIDER_ENV)?;
            match provider.as_deref() {
                None | Some("openbao-transit") => {
                    if optional_non_empty_env(lookup, AWS_KMS_KEY_ARN_ENV)?.is_some()
                        || optional_non_empty_env(lookup, AWS_KMS_ENDPOINT_ENV)?.is_some()
                    {
                        return Err(RuntimeError::Configuration(SECRET_KEK_PROVIDER_ENV));
                    }
                }
                Some("aws-kms") => {
                    return aws_kms_authority_config(lookup, include_local_boot_seal);
                }
                Some(_) => {
                    return Err(RuntimeError::Configuration(SECRET_KEK_PROVIDER_ENV));
                }
            }
            let openbao_address: Url = required_env(lookup, "CREDENTIAL_BAO_ADDR")?
                .parse()
                .map_err(|_| RuntimeError::Configuration("CREDENTIAL_BAO_ADDR"))?;
            let openbao_auth_mount = required_env(lookup, "CREDENTIAL_BAO_AUTH_MOUNT")?;
            let openbao_expected_cluster_id =
                required_env(lookup, "CREDENTIAL_BAO_EXPECTED_CLUSTER_ID")?;
            let credential_transit_mount = required_env(lookup, "CREDENTIAL_BAO_TRANSIT_MOUNT")?;
            let application_transit_mount =
                required_env(lookup, "CREDENTIAL_APPLICATION_BAO_TRANSIT_MOUNT")?;
            if credential_transit_mount == application_transit_mount {
                return Err(RuntimeError::Configuration(
                    "distinct credential and application OpenBao authorities",
                ));
            }
            let credential_openbao = OpenBaoTransitConfig::new(
                openbao_address.clone(),
                openbao_auth_mount.clone(),
                required_env(lookup, "CREDENTIAL_BAO_ROLE")?,
                credential_transit_mount,
                // The existing derived tenant-dek primitive, in its dedicated
                // credential Transit mount: not a new envelope or generic secret.
                "tenant-dek".to_owned(),
                openbao_expected_cluster_id.clone(),
            )
            .map_err(|_| RuntimeError::Configuration("credential OpenBao authority"))?;
            let application_openbao = OpenBaoTransitConfig::new(
                openbao_address,
                openbao_auth_mount,
                required_env(lookup, "CREDENTIAL_APPLICATION_BAO_ROLE")?,
                application_transit_mount,
                // Application projections use the existing tenant-secret envelope
                // key in the independently authorized tenant Transit mount.
                "tenant-dek".to_owned(),
                openbao_expected_cluster_id,
            )
            .map_err(|_| RuntimeError::Configuration("application OpenBao authority"))?;
            let local_boot_seal = if include_local_boot_seal {
                local_boot_seal_config(lookup)?
            } else {
                None
            };
            Ok(KekAuthorityConfig::OpenBao {
                credential: Box::new(credential_openbao),
                application: Box::new(application_openbao),
                local_boot_seal,
            })
        }
        #[cfg(feature = "kind-e2e")]
        Some(value) if value == "true" => {
            // The Kind provider has no OpenBao to seal with.
            if include_local_boot_seal && local_boot_seal_config(lookup)?.is_some() {
                return Err(RuntimeError::Configuration(LOCAL_BOOT_SEAL_KEY));
            }
            Ok(KekAuthorityConfig::KindTest)
        }
        // Outside the Kind image the flag is never honoured, and any value
        // is a startup error rather than a silent OpenBao fallback.
        Some(_) => Err(RuntimeError::Configuration(
            "CODEWIRE_KIND_CREDENTIAL_TEST_KEK",
        )),
    }
}

impl CredentialServiceConfig {
    /// Read only explicit service inputs and check the presence of forbidden
    /// libpq overrides. No shared DATABASE_URL, DB_*, SESSION_SECRET, provider
    /// credential, kubeconfig, or user-home file is read.
    pub fn from_env() -> Result<Self, RuntimeError> {
        Self::from_lookup(|name| std::env::var_os(name))
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<OsString>) -> Result<Self, RuntimeError> {
        reject_ambient_overrides(&lookup)?;
        let required = |name: &'static str| required_env(&lookup, name);
        let path = |name| {
            let value = PathBuf::from(required(name)?);
            if !value.is_absolute() {
                return Err(RuntimeError::Configuration(name));
            }
            Ok(value)
        };
        let database_url = Zeroizing::new(required("CREDENTIAL_DATABASE_URL")?);
        validate_database_url(&database_url)?;
        let public_listen = required("CREDENTIAL_HTTP_LISTEN_ADDR")?
            .parse::<SocketAddr>()
            .map_err(|_| RuntimeError::Configuration("CREDENTIAL_HTTP_LISTEN_ADDR"))?;
        let private_listen = required("CREDENTIAL_BROKER_TLS_LISTEN_ADDR")?
            .parse::<SocketAddr>()
            .map_err(|_| RuntimeError::Configuration("CREDENTIAL_BROKER_TLS_LISTEN_ADDR"))?;
        if public_listen.port() != 8086 || private_listen.port() != 9443 {
            return Err(RuntimeError::Configuration("credential listener ports"));
        }
        let public_origin = parse_public_origin(&required("CREDENTIAL_PUBLIC_ORIGIN")?)?;
        // The credential relay must be orchestration in this same namespace.
        let relay_namespace = required("POD_NAMESPACE")?;
        if !crate::objects::valid_name(&relay_namespace, true) {
            return Err(RuntimeError::Configuration("POD_NAMESPACE"));
        }
        let github_app_authorization = github_app_authorization_config(&lookup, &public_origin)?;
        let private_tls = ServerTlsFiles::new(
            path("CREDENTIAL_BROKER_TLS_CERT_FILE")?,
            path("CREDENTIAL_BROKER_TLS_KEY_FILE")?,
        )
        .map_err(|_| RuntimeError::Configuration("credential broker TLS files"))?;
        let keks = kek_authority_config(&lookup, true)?;
        let gmail_oauth = gmail_oauth_config(&lookup, &public_origin)?;
        let slack_oauth = slack_oauth_config(&lookup, &public_origin)?;
        let notion_oauth = notion_oauth_config(&lookup, &public_origin)?;
        let reserved_hosts = reserved_hosts_config(&lookup, &public_origin)?;
        Ok(Self {
            database_url,
            public_listen,
            public_origin,
            private_listen,
            private_tls,
            github_app_authorization,
            runtime_directory: path("CREDENTIAL_RUNTIME_DIR")?,
            keks,
            oauth_keepalive: oauth_keepalive_config(&lookup)?,
            relay_namespace,
            sandbox_namespace: sandbox_namespace(&lookup)?,
            credential_uses: super::credential_uses::config(&lookup)?,
            database_max_connections: database_max_connections(&lookup)?,
            shutdown_drain: shutdown_drain(&lookup)?,
            gmail_oauth,
            slack_oauth,
            notion_oauth,
            reserved_hosts,
        })
    }
}

const LOCAL_BOOT_SEAL_MOUNT: &str = "CREDENTIAL_LOCAL_BOOT_SEAL_TRANSIT_MOUNT";
const LOCAL_BOOT_SEAL_KEY: &str = "CREDENTIAL_LOCAL_BOOT_SEAL_KEY";

/// The OpenBao transit key that seals a local VM's boot record of its
/// platform bound secrets (#4003), on the credential service's own login.
pub(super) struct LocalBootSealConfig {
    pub(super) mount: String,
    pub(super) key: String,
}

/// The local-boot seal key: both settings or neither. Neither leaves the
/// boot question unserved (UNIMPLEMENTED); one alone, or a value the
/// transit client refuses, stops startup.
fn local_boot_seal_config(
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<LocalBootSealConfig>, RuntimeError> {
    let read = |name: &'static str| {
        lookup(name)
            .map(|value| {
                value
                    .into_string()
                    .map_err(|_| RuntimeError::Configuration(name))
            })
            .transpose()
    };
    match (read(LOCAL_BOOT_SEAL_MOUNT)?, read(LOCAL_BOOT_SEAL_KEY)?) {
        (None, None) => Ok(None),
        (Some(mount), Some(key)) => {
            let plain = |value: &str| {
                !value.is_empty()
                    && value.len() <= 63
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            };
            if !plain(&mount) {
                return Err(RuntimeError::Configuration(LOCAL_BOOT_SEAL_MOUNT));
            }
            // The envelope key is used for nothing but DEKs.
            if !plain(&key) || key == "tenant-dek" {
                return Err(RuntimeError::Configuration(LOCAL_BOOT_SEAL_KEY));
            }
            Ok(Some(LocalBootSealConfig { mount, key }))
        }
        (None, Some(_)) => Err(RuntimeError::Configuration(LOCAL_BOOT_SEAL_MOUNT)),
        (Some(_), None) => Err(RuntimeError::Configuration(LOCAL_BOOT_SEAL_KEY)),
    }
}

const SANDBOX_NAMESPACE: &str = "CREDENTIAL_SANDBOX_NAMESPACE";

/// The sandbox namespace hosted Sandboxes run in: a required Kubernetes
/// namespace name, from this service's own configuration, never from a
/// request. Hosted placeholders are always on (#4002), and every intercepted
/// admission requires the interception CAs and sweep wired to this namespace.
pub(super) fn sandbox_namespace(
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<String, RuntimeError> {
    lookup(SANDBOX_NAMESPACE)
        .and_then(|value| value.into_string().ok())
        .filter(|namespace| crate::objects::valid_name(namespace, true))
        .ok_or(RuntimeError::Configuration(SANDBOX_NAMESPACE))
}

const DATABASE_MAX_CONNECTIONS: &str = "CREDENTIAL_DATABASE_MAX_CONNECTIONS";

/// The pool's cap when [`DATABASE_MAX_CONNECTIONS`] is unset.
pub(super) const DEFAULT_DATABASE_MAX_CONNECTIONS: u32 = 16;

/// The database pool's cap, sized with every other service's so each Pod
/// fits the database during a rollout (#6262).
fn database_max_connections(
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<u32, RuntimeError> {
    let invalid = RuntimeError::Configuration(DATABASE_MAX_CONNECTIONS);
    let value = lookup(DATABASE_MAX_CONNECTIONS)
        .map(|value| value.into_string().map_err(|_| invalid))
        .transpose()?;
    codewire_server_core::db::max_connections(value.as_deref(), DEFAULT_DATABASE_MAX_CONNECTIONS)
        .map_err(|_| invalid)
}

const SHUTDOWN_DRAIN_SECONDS: &str = "CREDENTIAL_SHUTDOWN_DRAIN_SECONDS";

/// The drain when [`SHUTDOWN_DRAIN_SECONDS`] is unset. It fits the base
/// Deployment's 300-second termination grace with room for the transport grace
/// and the cancellation that follows.
pub(super) const DEFAULT_SHUTDOWN_DRAIN: Duration = Duration::from_secs(270);

/// How long a stopping process waits for pending device approvals (#6535). An
/// overlay that lengthens the Pod's termination grace sets this beside it, so
/// the kubelet never kills the process before the drain's own cancellation.
fn shutdown_drain(lookup: &impl Fn(&str) -> Option<OsString>) -> Result<Duration, RuntimeError> {
    let Some(value) = lookup(SHUTDOWN_DRAIN_SECONDS) else {
        return Ok(DEFAULT_SHUTDOWN_DRAIN);
    };
    value
        .into_string()
        .ok()
        .filter(|value| !value.starts_with('+'))
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .filter(|drain| !drain.is_zero() && *drain <= crate::mutation::LONGEST_DRAIN)
        .ok_or(RuntimeError::Configuration(SHUTDOWN_DRAIN_SECONDS))
}

const KEEPALIVE_ENABLED: &str = "CREDENTIAL_OAUTH_KEEPALIVE_ENABLED";
const KEEPALIVE_INTERVAL: &str = "CREDENTIAL_OAUTH_KEEPALIVE_INTERVAL_SECONDS";
const KEEPALIVE_CODEX_AGE: &str = "CREDENTIAL_OAUTH_KEEPALIVE_CODEX_AGE_SECONDS";
const KEEPALIVE_GITHUB_AGE: &str = "CREDENTIAL_OAUTH_KEEPALIVE_GITHUB_AGE_SECONDS";
const KEEPALIVE_CLAUDE_AGE: &str = "CREDENTIAL_OAUTH_KEEPALIVE_CLAUDE_AGE_SECONDS";
const KEEPALIVE_ANTIGRAVITY_AGE: &str = "CREDENTIAL_OAUTH_KEEPALIVE_ANTIGRAVITY_AGE_SECONDS";

/// Optional OAuth keep-alive inputs. It is enabled with the broker defaults
/// unless `CREDENTIAL_OAUTH_KEEPALIVE_ENABLED=false`. A present value must be
/// exact and in range, even when disabled: a typo stops startup instead of
/// silently running with defaults.
pub(super) fn oauth_keepalive_config(
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<OAuthKeepAliveConfig>, RuntimeError> {
    let enabled = match lookup(KEEPALIVE_ENABLED).map(OsString::into_string) {
        None => true,
        Some(Ok(value)) if value == "true" => true,
        Some(Ok(value)) if value == "false" => false,
        Some(_) => return Err(RuntimeError::Configuration(KEEPALIVE_ENABLED)),
    };
    let seconds = |name: &'static str, default: Duration| match lookup(name) {
        None => Ok(default),
        Some(value) => value
            .into_string()
            .ok()
            .filter(|value| {
                !value.is_empty() && value.len() <= 10 && value.bytes().all(|b| b.is_ascii_digit())
            })
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_secs)
            .ok_or(RuntimeError::Configuration(name)),
    };
    let defaults = OAuthKeepAliveConfig::default();
    let config = OAuthKeepAliveConfig {
        interval: seconds(KEEPALIVE_INTERVAL, defaults.interval)?,
        codex_age: seconds(KEEPALIVE_CODEX_AGE, defaults.codex_age)?,
        github_age: seconds(KEEPALIVE_GITHUB_AGE, defaults.github_age)?,
        claude_age: seconds(KEEPALIVE_CLAUDE_AGE, defaults.claude_age)?,
        antigravity_age: seconds(KEEPALIVE_ANTIGRAVITY_AGE, defaults.antigravity_age)?,
    }
    .validate()
    .map_err(|error| {
        RuntimeError::Configuration(match error {
            OAuthKeepAliveConfigError::Interval => KEEPALIVE_INTERVAL,
            OAuthKeepAliveConfigError::CodexAge => KEEPALIVE_CODEX_AGE,
            OAuthKeepAliveConfigError::GitHubAge => KEEPALIVE_GITHUB_AGE,
            OAuthKeepAliveConfigError::ClaudeAge => KEEPALIVE_CLAUDE_AGE,
            OAuthKeepAliveConfigError::AntigravityAge => KEEPALIVE_ANTIGRAVITY_AGE,
        })
    })?;
    Ok(enabled.then_some(config))
}

fn github_app_authorization_config(
    lookup: &impl Fn(&str) -> Option<OsString>,
    public_origin: &http::HeaderValue,
) -> Result<Option<GitHubAppAuthorizationConfig>, RuntimeError> {
    let value = |name: &'static str| {
        lookup(name)
            .and_then(|value| value.into_string().ok())
            .filter(|value| !value.is_empty() && value.len() <= 16 * 1024)
    };
    let (client_id, client_secret, app_slug) = (
        value("CREDENTIAL_GITHUB_APP_CLIENT_ID"),
        value("CREDENTIAL_GITHUB_APP_CLIENT_SECRET"),
        value("CREDENTIAL_GITHUB_APP_SLUG"),
    );
    let invalid = RuntimeError::Configuration("GitHub App authorization configuration");
    match (client_id, client_secret, app_slug) {
        (None, None, None) => Ok(None),
        (Some(client_id), Some(client_secret), Some(app_slug)) => {
            let callback = format!(
                "{}/api/v1/github/oauth/callback",
                public_origin.to_str().map_err(|_| invalid)?
            );
            GitHubAppAuthorizationConfig::new(
                client_id,
                Zeroizing::new(client_secret),
                app_slug,
                callback,
            )
            .map(Some)
            .map_err(|_| invalid)
        }
        _ => Err(invalid),
    }
}

fn gmail_oauth_config(
    lookup: &impl Fn(&str) -> Option<OsString>,
    public_origin: &http::HeaderValue,
) -> Result<
    Option<codewire_credential_broker::provider_oauth::gmail::GmailOAuthAppConfig>,
    RuntimeError,
> {
    let value = |name: &'static str| {
        lookup(name)
            .and_then(|v| v.into_string().ok())
            .filter(|v| !v.is_empty() && v.len() <= 16 * 1024)
    };
    let (client_id, client_secret) = (
        value("CREDENTIAL_GMAIL_OAUTH_CLIENT_ID"),
        value("CREDENTIAL_GMAIL_OAUTH_CLIENT_SECRET"),
    );
    let invalid = RuntimeError::Configuration("Gmail OAuth configuration");
    match (client_id, client_secret) {
        (None, None) => Ok(None),
        (Some(client_id), Some(client_secret)) => {
            let redirect_uri = format!(
                "{}/settings/credentials/_actions/gmail/callback",
                public_origin.to_str().map_err(|_| invalid)?
            );
            Ok(Some(
                codewire_credential_broker::provider_oauth::gmail::GmailOAuthAppConfig {
                    client_id,
                    client_secret: Zeroizing::new(client_secret),
                    redirect_uri,
                },
            ))
        }
        _ => Err(invalid),
    }
}

fn slack_oauth_config(
    lookup: &impl Fn(&str) -> Option<OsString>,
    public_origin: &http::HeaderValue,
) -> Result<
    Option<codewire_credential_broker::provider_oauth::slack::SlackOAuthAppConfig>,
    RuntimeError,
> {
    let value = |name: &'static str| {
        lookup(name)
            .and_then(|v| v.into_string().ok())
            .filter(|v| !v.is_empty() && v.len() <= 16 * 1024)
    };
    let (client_id, client_secret) = (
        value("CREDENTIAL_SLACK_OAUTH_CLIENT_ID"),
        value("CREDENTIAL_SLACK_OAUTH_CLIENT_SECRET"),
    );
    let invalid = RuntimeError::Configuration("Slack OAuth configuration");
    match (client_id, client_secret) {
        (None, None) => Ok(None),
        (Some(client_id), Some(client_secret)) => {
            let redirect_uri = format!(
                "{}/settings/credentials/_actions/slack/callback",
                public_origin.to_str().map_err(|_| invalid)?
            );
            Ok(Some(
                codewire_credential_broker::provider_oauth::slack::SlackOAuthAppConfig {
                    client_id,
                    client_secret: Zeroizing::new(client_secret),
                    redirect_uri,
                },
            ))
        }
        _ => Err(invalid),
    }
}

fn notion_oauth_config(
    lookup: &impl Fn(&str) -> Option<OsString>,
    public_origin: &http::HeaderValue,
) -> Result<
    Option<codewire_credential_broker::provider_oauth::notion::NotionOAuthAppConfig>,
    RuntimeError,
> {
    let value = |name: &'static str| {
        lookup(name)
            .and_then(|v| v.into_string().ok())
            .filter(|v| !v.is_empty() && v.len() <= 16 * 1024)
    };
    let (client_id, client_secret) = (
        value("CREDENTIAL_NOTION_OAUTH_CLIENT_ID"),
        value("CREDENTIAL_NOTION_OAUTH_CLIENT_SECRET"),
    );
    let invalid = RuntimeError::Configuration("Notion OAuth configuration");
    match (client_id, client_secret) {
        (None, None) => Ok(None),
        (Some(client_id), Some(client_secret)) => {
            let redirect_uri = format!(
                "{}/settings/credentials/_actions/notion/callback",
                public_origin.to_str().map_err(|_| invalid)?
            );
            Ok(Some(
                codewire_credential_broker::provider_oauth::notion::NotionOAuthAppConfig {
                    client_id,
                    client_secret: Zeroizing::new(client_secret),
                    redirect_uri,
                },
            ))
        }
        _ => Err(invalid),
    }
}

fn parse_public_origin(input: &str) -> Result<http::HeaderValue, RuntimeError> {
    let invalid = RuntimeError::Configuration("CREDENTIAL_PUBLIC_ORIGIN");
    let url = Url::parse(input.trim_end_matches('/')).map_err(|_| invalid)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid);
    }
    http::HeaderValue::from_str(url.as_str().trim_end_matches('/')).map_err(|_| invalid)
}

const BOUND_HOST_RESERVED_NAMES_ENV: &str = "CODEWIRE_BOUND_HOST_RESERVED_NAMES";

fn reserved_hosts_config(
    lookup: &impl Fn(&str) -> Option<OsString>,
    public_origin: &http::HeaderValue,
) -> Result<codewire_access::ReservedHosts, RuntimeError> {
    let origin_host = public_origin
        .to_str()
        .ok()
        .and_then(|value| Url::parse(value).ok())
        .and_then(|url| match url.host() {
            Some(url::Host::Domain(host)) => Some(host.to_owned()),
            _ => None,
        })
        .filter(|host| codewire_access::ReservedHosts::new([host.as_str()]).is_ok());

    let configured = match lookup(BOUND_HOST_RESERVED_NAMES_ENV) {
        None => Vec::new(),
        Some(raw) => {
            let value = raw
                .into_string()
                .map_err(|_| RuntimeError::Configuration(BOUND_HOST_RESERVED_NAMES_ENV))?;
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                trimmed
                    .split(',')
                    .map(|entry| entry.trim().to_owned())
                    .collect()
            }
        }
    };

    let names: Vec<String> = origin_host.into_iter().chain(configured).collect();
    codewire_access::ReservedHosts::new(names.iter().map(String::as_str))
        .map_err(|_| RuntimeError::Configuration(BOUND_HOST_RESERVED_NAMES_ENV))
}

fn validate_database_url(input: &str) -> Result<(), RuntimeError> {
    let invalid = RuntimeError::Configuration("CREDENTIAL_DATABASE_URL");
    let url = Url::parse(input).map_err(|_| invalid)?;
    if !matches!(url.scheme(), "postgres" | "postgresql")
        || url
            .host_str()
            .is_none_or(|host| host.is_empty() || host.contains('%'))
        || url.port().is_none_or(|port| port == 0)
        || url.username().is_empty()
        || url.password().is_none_or(str::is_empty)
        || url
            .path()
            .strip_prefix('/')
            .is_none_or(|db| db.is_empty() || db.contains('/'))
        || url.fragment().is_some()
    {
        return Err(invalid);
    }
    let mut ssl_mode = None;
    let mut roots = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "sslmode"
                if ssl_mode.is_none() && matches!(value.as_ref(), "require" | "verify-full") =>
            {
                ssl_mode = Some(value);
            }
            "sslrootcert" if roots.is_none() && PathBuf::from(value.as_ref()).is_absolute() => {
                roots = Some(value);
            }
            // No second host/user/password, socket, SQL option, client key,
            // unknown query logging, or silently ignored spelling.
            _ => return Err(invalid),
        }
    }
    if ssl_mode.is_none() || (ssl_mode.as_deref() == Some("verify-full") && roots.is_none()) {
        return Err(invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn inputs() -> BTreeMap<&'static str, OsString> {
        [
            (
                "CREDENTIAL_DATABASE_URL",
                "postgres://broker:synthetic-password@postgres.test:5432/codewire?sslmode=require",
            ),
            ("CREDENTIAL_HTTP_LISTEN_ADDR", "0.0.0.0:8086"),
            ("CREDENTIAL_PUBLIC_ORIGIN", "https://codewire.example"),
            ("CREDENTIAL_BROKER_TLS_LISTEN_ADDR", "0.0.0.0:9443"),
            ("CREDENTIAL_BROKER_TLS_CERT_FILE", "/mounted/broker/tls.crt"),
            ("CREDENTIAL_BROKER_TLS_KEY_FILE", "/mounted/broker/tls.key"),
            ("CREDENTIAL_RUNTIME_DIR", "/run/codewire-credentials"),
            (
                "CREDENTIAL_BAO_ADDR",
                "http://bao.openbao.svc.cluster.local",
            ),
            ("CREDENTIAL_BAO_AUTH_MOUNT", "kubernetes"),
            ("CREDENTIAL_BAO_ROLE", "credential-service"),
            ("CREDENTIAL_BAO_TRANSIT_MOUNT", "credentials"),
            (
                "CREDENTIAL_APPLICATION_BAO_ROLE",
                "credential-service-application",
            ),
            (
                "CREDENTIAL_APPLICATION_BAO_TRANSIT_MOUNT",
                "codewire-tenant-test",
            ),
            ("CREDENTIAL_BAO_EXPECTED_CLUSTER_ID", "synthetic-cluster"),
            ("POD_NAMESPACE", "codewire-server"),
            (SANDBOX_NAMESPACE, "prod-sandboxes"),
        ]
        .into_iter()
        .map(|(key, value)| (key, value.into()))
        .collect()
    }

    #[test]
    fn explicit_complete_inputs_and_no_shared_credentials() {
        let mut values = inputs();
        values.insert("DATABASE_URL", "must-not-be-read".into());
        values.insert("SESSION_SECRET", "must-not-be-read".into());
        let config = CredentialServiceConfig::from_lookup(|name| {
            assert!(!matches!(
                name,
                "DATABASE_URL" | "SESSION_SECRET" | "HOME" | "KUBECONFIG"
            ));
            values.get(name).cloned()
        })
        .unwrap();
        assert_eq!(config.public_listen.port(), 8086);
        assert_eq!(
            config.public_origin.to_str().unwrap(),
            "https://codewire.example"
        );
        assert_eq!(config.private_listen.port(), 9443);
        assert_eq!(config.relay_namespace, "codewire-server");
        for malformed in ["", "Codewire", "a.b", "-server", "server-"] {
            let mut values = inputs();
            values.insert("POD_NAMESPACE", malformed.into());
            assert!(
                CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).is_err(),
                "relay namespace {malformed:?} was accepted"
            );
        }
        for name in inputs().keys() {
            let mut partial = inputs();
            partial.remove(name);
            assert!(
                CredentialServiceConfig::from_lookup(|name| partial.get(name).cloned()).is_err()
            );
        }
    }

    /// The interception CA's sandbox namespace is required and must be a valid
    /// Kubernetes namespace name (#5030, #4002).
    #[test]
    fn the_sandbox_namespace_is_required_and_a_namespace_name() {
        let config =
            CredentialServiceConfig::from_lookup(|name| inputs().get(name).cloned()).unwrap();
        assert_eq!(config.sandbox_namespace, "prod-sandboxes");
        let mut missing = inputs();
        missing.remove(SANDBOX_NAMESPACE);
        assert_eq!(
            CredentialServiceConfig::from_lookup(|name| missing.get(name).cloned()).err(),
            Some(RuntimeError::Configuration(SANDBOX_NAMESPACE))
        );
        let mut values = inputs();
        for malformed in ["", "Sandboxes", "a.b", "-sandboxes", "sandboxes-"] {
            values.insert(SANDBOX_NAMESPACE, malformed.into());
            assert_eq!(
                CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).err(),
                Some(RuntimeError::Configuration(SANDBOX_NAMESPACE)),
                "sandbox namespace {malformed:?} was accepted"
            );
        }
    }

    /// The pool keeps its cap of 16 when unset; a set cap is a whole number
    /// above zero (#6262).
    #[test]
    fn the_database_pool_cap_is_optional_and_above_zero() {
        let config =
            CredentialServiceConfig::from_lookup(|name| inputs().get(name).cloned()).unwrap();
        assert_eq!(config.database_max_connections, 16);
        let mut values = inputs();
        values.insert(DATABASE_MAX_CONNECTIONS, "6".into());
        let config =
            CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).unwrap();
        assert_eq!(config.database_max_connections, 6);
        for malformed in ["", "0", "six", "-6"] {
            values.insert(DATABASE_MAX_CONNECTIONS, malformed.into());
            assert_eq!(
                CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).err(),
                Some(RuntimeError::Configuration(DATABASE_MAX_CONNECTIONS)),
                "pool cap {malformed:?} was accepted"
            );
        }
    }

    /// The drain defaults inside the base termination grace; a set drain is
    /// whole seconds, above zero and no longer than a device enrollment's
    /// (#6535).
    #[test]
    fn the_shutdown_drain_is_optional_and_bounded() {
        let config =
            CredentialServiceConfig::from_lookup(|name| inputs().get(name).cloned()).unwrap();
        assert_eq!(config.shutdown_drain, Duration::from_secs(270));
        let mut values = inputs();
        values.insert(SHUTDOWN_DRAIN_SECONDS, "930".into());
        let config =
            CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).unwrap();
        assert_eq!(config.shutdown_drain, Duration::from_secs(930));
        for malformed in ["", "0", "931", "+60", "-60", "1.5", "ten"] {
            values.insert(SHUTDOWN_DRAIN_SECONDS, malformed.into());
            assert_eq!(
                CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).err(),
                Some(RuntimeError::Configuration(SHUTDOWN_DRAIN_SECONDS)),
                "drain {malformed:?} was accepted"
            );
        }
    }

    #[cfg(not(feature = "kind-e2e"))]
    #[test]
    fn kind_test_kek_flag_is_rejected_outside_the_kind_build() {
        for value in ["true", "false", ""] {
            let mut values = inputs();
            values.insert("CODEWIRE_KIND_CREDENTIAL_TEST_KEK", value.into());
            assert!(
                CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).is_err()
            );
        }
    }

    #[cfg(feature = "kind-e2e")]
    #[test]
    fn kind_test_kek_replaces_only_the_openbao_inputs() {
        let mut values = inputs();
        values.retain(|name, _| !name.contains("_BAO_"));
        values.insert("CODEWIRE_KIND_CREDENTIAL_TEST_KEK", "true".into());
        let config =
            CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).unwrap();
        assert!(matches!(config.keks, KekAuthorityConfig::KindTest));
        for name in values.keys() {
            let mut partial = values.clone();
            partial.remove(name);
            if *name != "CODEWIRE_KIND_CREDENTIAL_TEST_KEK" {
                assert!(
                    CredentialServiceConfig::from_lookup(|name| partial.get(name).cloned())
                        .is_err(),
                    "{name}"
                );
            }
        }
        values.insert("CODEWIRE_KIND_CREDENTIAL_TEST_KEK", "yes".into());
        assert!(CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).is_err());
    }

    #[test]
    fn public_origin_is_exact_and_path_free() {
        assert_eq!(
            parse_public_origin("https://codewire.example/")
                .unwrap()
                .to_str()
                .unwrap(),
            "https://codewire.example"
        );
        for value in [
            "http://user@example.test",
            "https://example.test/path",
            "https://example.test/?query=1",
            "file:///tmp/codewire",
        ] {
            assert!(parse_public_origin(value).is_err(), "accepted {value}");
        }
    }

    #[test]
    fn credential_and_application_transit_mounts_must_be_distinct() {
        let mut values = inputs();
        let credential_mount = values["CREDENTIAL_BAO_TRANSIT_MOUNT"].clone();
        values.insert("CREDENTIAL_APPLICATION_BAO_TRANSIT_MOUNT", credential_mount);
        assert_eq!(
            CredentialServiceConfig::from_lookup(|name| values.get(name).cloned())
                .err()
                .unwrap(),
            RuntimeError::Configuration("distinct credential and application OpenBao authorities")
        );
    }

    #[test]
    fn github_app_authorization_is_optional_but_must_be_complete_and_exact() {
        let values = inputs();
        let public = parse_public_origin("https://codewire.example").unwrap();
        assert!(
            github_app_authorization_config(&|name| values.get(name).cloned(), &public)
                .unwrap()
                .is_none()
        );
        let mut complete = inputs();
        complete.insert("CREDENTIAL_GITHUB_APP_CLIENT_ID", "Iv1.synthetic".into());
        complete.insert(
            "CREDENTIAL_GITHUB_APP_CLIENT_SECRET",
            "synthetic-client-secret".into(),
        );
        complete.insert("CREDENTIAL_GITHUB_APP_SLUG", "codewire".into());
        assert!(
            github_app_authorization_config(&|name| complete.get(name).cloned(), &public)
                .unwrap()
                .is_some()
        );
        for name in [
            "CREDENTIAL_GITHUB_APP_CLIENT_ID",
            "CREDENTIAL_GITHUB_APP_CLIENT_SECRET",
            "CREDENTIAL_GITHUB_APP_SLUG",
        ] {
            let mut partial = complete.clone();
            partial.remove(name);
            assert!(matches!(
                github_app_authorization_config(&|key| partial.get(key).cloned(), &public),
                Err(RuntimeError::Configuration(
                    "GitHub App authorization configuration"
                ))
            ));
        }
    }

    /// The local-boot seal key is both settings or neither (#4003).
    #[test]
    fn the_local_boot_seal_is_both_settings_or_neither() {
        let config =
            CredentialServiceConfig::from_lookup(|name| inputs().get(name).cloned()).unwrap();
        assert!(matches!(
            config.keks,
            KekAuthorityConfig::OpenBao {
                local_boot_seal: None,
                ..
            }
        ));
        let mut values = inputs();
        values.insert(LOCAL_BOOT_SEAL_MOUNT, "codewire-credentials-test".into());
        values.insert(LOCAL_BOOT_SEAL_KEY, "local-boot-seal".into());
        let config =
            CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).unwrap();
        let KekAuthorityConfig::OpenBao {
            local_boot_seal: Some(seal),
            ..
        } = config.keks
        else {
            panic!("both settings configure the seal");
        };
        assert_eq!(
            (seal.mount.as_str(), seal.key.as_str()),
            ("codewire-credentials-test", "local-boot-seal")
        );
        for (name, value) in [
            (LOCAL_BOOT_SEAL_KEY, "tenant-dek"),
            (LOCAL_BOOT_SEAL_KEY, "a/b"),
            (LOCAL_BOOT_SEAL_KEY, ""),
            (LOCAL_BOOT_SEAL_MOUNT, "a b"),
        ] {
            let mut refused = values.clone();
            refused.insert(name, value.into());
            assert!(
                CredentialServiceConfig::from_lookup(|name| refused.get(name).cloned()).is_err(),
                "{name}={value}"
            );
        }
        for alone in [LOCAL_BOOT_SEAL_MOUNT, LOCAL_BOOT_SEAL_KEY] {
            let mut partial = values.clone();
            partial.remove(alone);
            assert!(
                CredentialServiceConfig::from_lookup(|name| partial.get(name).cloned()).is_err(),
                "without {alone}"
            );
        }
    }

    #[test]
    fn oauth_keepalive_is_on_by_default_and_overrides_are_exact() {
        let config =
            CredentialServiceConfig::from_lookup(|name| inputs().get(name).cloned()).unwrap();
        assert_eq!(
            config.oauth_keepalive,
            Some(OAuthKeepAliveConfig::default())
        );

        let lookup = |pairs: &[(&'static str, &str)]| {
            let mut values = inputs();
            for (name, value) in pairs {
                values.insert(name, (*value).into());
            }
            move |name: &str| values.get(name).cloned()
        };
        assert_eq!(
            oauth_keepalive_config(&lookup(&[(KEEPALIVE_ENABLED, "false")])).unwrap(),
            None
        );
        assert_eq!(
            oauth_keepalive_config(&lookup(&[
                (KEEPALIVE_ENABLED, "true"),
                (KEEPALIVE_INTERVAL, "15"),
                (KEEPALIVE_CODEX_AGE, "60"),
                (KEEPALIVE_GITHUB_AGE, "120"),
                (KEEPALIVE_CLAUDE_AGE, "180"),
                (KEEPALIVE_ANTIGRAVITY_AGE, "240"),
            ]))
            .unwrap(),
            Some(OAuthKeepAliveConfig {
                interval: Duration::from_secs(15),
                codex_age: Duration::from_secs(60),
                github_age: Duration::from_secs(120),
                claude_age: Duration::from_secs(180),
                antigravity_age: Duration::from_secs(240),
            })
        );
        for (name, value) in [
            (KEEPALIVE_ENABLED, "yes"),
            (KEEPALIVE_ENABLED, ""),
            (KEEPALIVE_INTERVAL, ""),
            (KEEPALIVE_INTERVAL, "-1"),
            (KEEPALIVE_INTERVAL, "1e3"),
            (KEEPALIVE_INTERVAL, " 60"),
            (KEEPALIVE_INTERVAL, "5"),
            (KEEPALIVE_INTERVAL, "86401"),
            (KEEPALIVE_CODEX_AGE, "59"),
            // Never later than Codex CLI's own 8-day refresh habit.
            (KEEPALIVE_CODEX_AGE, "691201"),
            (KEEPALIVE_GITHUB_AGE, "7776001"),
            (KEEPALIVE_GITHUB_AGE, "99999999999"),
            (KEEPALIVE_CLAUDE_AGE, "59"),
            (KEEPALIVE_CLAUDE_AGE, "691201"),
        ] {
            assert_eq!(
                CredentialServiceConfig::from_lookup(lookup(&[(name, value)]))
                    .err()
                    .unwrap(),
                RuntimeError::Configuration(name),
                "{name}={value:?}"
            );
        }
        // A bad value is rejected even when the keep-alive is disabled.
        assert!(
            oauth_keepalive_config(&lookup(&[
                (KEEPALIVE_ENABLED, "false"),
                (KEEPALIVE_CODEX_AGE, "0"),
            ]))
            .is_err()
        );
    }

    #[test]
    fn libpq_overrides_are_closed_before_uri_parsing() {
        for name in LIBPQ_ENVIRONMENT {
            let mut values = inputs();
            values.insert(name, "private-canary".into());
            let error = CredentialServiceConfig::from_lookup(|key| values.get(key).cloned())
                .err()
                .unwrap();
            assert_eq!(
                error,
                RuntimeError::Configuration("libpq environment overrides")
            );
            assert!(!format!("{error:?} {error}").contains("private-canary"));
        }
    }

    #[test]
    fn ambient_proxy_routes_are_rejected_before_dependency_construction() {
        for name in PROXY_ENVIRONMENT {
            for value in ["", "http://private-proxy-canary.example:8080"] {
                let mut values = inputs();
                values.insert(name, value.into());
                let error = CredentialServiceConfig::from_lookup(|key| values.get(key).cloned())
                    .err()
                    .unwrap();
                assert_eq!(
                    error,
                    RuntimeError::Configuration("ambient proxy overrides")
                );
                assert!(!format!("{error:?} {error}").contains("private-proxy-canary"));
            }
        }
    }

    #[test]
    fn database_input_is_complete_encrypted_and_has_no_override_paths() {
        let base = "postgres://broker:synthetic-password@postgres.test:5432/codewire";
        for suffix in [
            "",
            "?sslmode=prefer",
            "?sslmode=disable",
            "?sslmode=verify-full",
            "?sslmode=require&host=elsewhere",
            "?sslmode=require&sslkey=/private/key",
            "?sslmode=require&options=private-canary",
            "?sslmode=require&sslmode=require",
        ] {
            let error = validate_database_url(&format!("{base}{suffix}")).unwrap_err();
            assert!(!format!("{error:?} {error}").contains("synthetic-password"));
        }
        for input in [
            "postgres://broker@postgres.test:5432/codewire?sslmode=require",
            "postgres://broker:password@postgres.test/codewire?sslmode=require",
            "postgres://broker:password@postgres.test:5432/?sslmode=require",
        ] {
            assert!(validate_database_url(input).is_err());
        }
        assert!(
            validate_database_url(&format!(
                "{base}?sslmode=verify-full&sslrootcert=/mounted/db/ca.crt"
            ))
            .is_ok()
        );
    }

    #[test]
    fn fixed_ports_and_absolute_administrator_paths() {
        for (name, value) in [
            ("CREDENTIAL_HTTP_LISTEN_ADDR", "0.0.0.0:9443"),
            ("CREDENTIAL_BROKER_TLS_LISTEN_ADDR", "0.0.0.0:8086"),
            ("CREDENTIAL_RUNTIME_DIR", "relative"),
        ] {
            let mut values = inputs();
            values.insert(name, value.into());
            assert!(CredentialServiceConfig::from_lookup(|key| values.get(key).cloned()).is_err());
        }
    }

    #[test]
    fn rewrap_config_requires_only_database_and_distinct_openbao_authorities() {
        let mut minimal: BTreeMap<&'static str, OsString> = [
            (
                "CREDENTIAL_DATABASE_URL",
                "postgres://rewrap:synthetic-password@postgres.test:5432/codewire?sslmode=require",
            ),
            (
                "CREDENTIAL_BAO_ADDR",
                "http://bao.openbao.svc.cluster.local",
            ),
            ("CREDENTIAL_BAO_AUTH_MOUNT", "kubernetes"),
            ("CREDENTIAL_BAO_ROLE", "credential-service"),
            ("CREDENTIAL_BAO_TRANSIT_MOUNT", "credentials"),
            (
                "CREDENTIAL_APPLICATION_BAO_ROLE",
                "credential-service-application",
            ),
            (
                "CREDENTIAL_APPLICATION_BAO_TRANSIT_MOUNT",
                "codewire-tenant-test",
            ),
            ("CREDENTIAL_BAO_EXPECTED_CLUSTER_ID", "synthetic-cluster"),
        ]
        .into_iter()
        .map(|(key, value)| (key, value.into()))
        .collect();
        minimal.insert("DATABASE_URL", "must-not-be-read".into());
        minimal.insert("SESSION_SECRET", "must-not-be-read".into());

        let config = RewrapConfig::from_lookup(|name| {
            assert!(!matches!(
                name,
                "DATABASE_URL" | "SESSION_SECRET" | "HOME" | "KUBECONFIG"
            ));
            minimal.get(name).cloned()
        })
        .unwrap();
        assert_eq!(config.database_max_connections, 16);

        // Removing any required key fails closed.
        for key in [
            "CREDENTIAL_DATABASE_URL",
            "CREDENTIAL_BAO_ADDR",
            "CREDENTIAL_BAO_AUTH_MOUNT",
            "CREDENTIAL_BAO_ROLE",
            "CREDENTIAL_BAO_TRANSIT_MOUNT",
            "CREDENTIAL_APPLICATION_BAO_ROLE",
            "CREDENTIAL_APPLICATION_BAO_TRANSIT_MOUNT",
            "CREDENTIAL_BAO_EXPECTED_CLUSTER_ID",
        ] {
            let mut partial = minimal.clone();
            partial.remove(key);
            assert!(
                RewrapConfig::from_lookup(|name| partial.get(name).cloned()).is_err(),
                "missing {key} should fail"
            );
        }

        // Identical transit mounts fail closed.
        let mut same_mount = minimal.clone();
        same_mount.insert(
            "CREDENTIAL_APPLICATION_BAO_TRANSIT_MOUNT",
            "credentials".into(),
        );
        assert_eq!(
            RewrapConfig::from_lookup(|name| same_mount.get(name).cloned())
                .err()
                .unwrap(),
            RuntimeError::Configuration("distinct credential and application OpenBao authorities")
        );

        // Ambient libpq and proxy overrides fail closed.
        for override_key in ["PGPASSWORD", "HTTP_PROXY"] {
            let mut overridden = minimal.clone();
            overridden.insert(override_key, "private-canary".into());
            let error = RewrapConfig::from_lookup(|name| overridden.get(name).cloned())
                .err()
                .unwrap();
            assert!(!format!("{error:?} {error}").contains("private-canary"));
        }
    }

    #[test]
    fn reserved_hosts_derives_public_origin_and_configured_names() {
        let mut values = inputs();
        values.insert("CREDENTIAL_PUBLIC_ORIGIN", "https://codewire-dev.sh".into());
        values.insert(
            "CODEWIRE_BOUND_HOST_RESERVED_NAMES",
            "identity.codewire-dev.sh, *.internal.codewire-dev.sh".into(),
        );
        let config =
            CredentialServiceConfig::from_lookup(|name| values.get(name).cloned()).unwrap();
        assert!(
            codewire_access::BoundHost::parse("codewire-dev.sh", &config.reserved_hosts).is_err()
        );
        assert!(
            codewire_access::BoundHost::parse("identity.codewire-dev.sh", &config.reserved_hosts)
                .is_err()
        );
        assert!(
            codewire_access::BoundHost::parse(
                "api.internal.codewire-dev.sh",
                &config.reserved_hosts
            )
            .is_err()
        );
        assert!(
            codewire_access::BoundHost::parse("echo-walk.codewire-dev.sh", &config.reserved_hosts)
                .is_ok()
        );

        // Invalid entry fails closed at startup.
        let mut bad = inputs();
        bad.insert("CODEWIRE_BOUND_HOST_RESERVED_NAMES", "bad host!".into());
        assert_eq!(
            CredentialServiceConfig::from_lookup(|name| bad.get(name).cloned())
                .err()
                .unwrap(),
            RuntimeError::Configuration("CODEWIRE_BOUND_HOST_RESERVED_NAMES")
        );
    }

    #[test]
    fn aws_kms_kek_authority_is_explicit_and_fails_closed() {
        let key_arn = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012";
        let mut aws_inputs = inputs();
        for bao_key in OPENBAO_KEK_ENV_VARS {
            aws_inputs.remove(bao_key);
        }
        aws_inputs.insert(SECRET_KEK_PROVIDER_ENV, "aws-kms".into());
        aws_inputs.insert(AWS_KMS_KEY_ARN_ENV, key_arn.into());
        aws_inputs.insert("AWS_REGION", "us-east-1".into());

        let config =
            CredentialServiceConfig::from_lookup(|name| aws_inputs.get(name).cloned()).unwrap();
        match config.keks {
            KekAuthorityConfig::AwsKms(kms) => {
                assert_eq!(kms.key_arn(), key_arn);
                assert_eq!(kms.region(), "us-east-1");
            }
            _ => panic!("expected AwsKms authority"),
        }

        // RewrapConfig also accepts aws-kms without OpenBao variables.
        let mut rewrap_inputs: BTreeMap<&'static str, OsString> = [
            (
                "CREDENTIAL_DATABASE_URL",
                "postgres://rewrap:synthetic-password@postgres.test:5432/codewire?sslmode=require",
            ),
            (SECRET_KEK_PROVIDER_ENV, "aws-kms"),
            (AWS_KMS_KEY_ARN_ENV, key_arn),
        ]
        .into_iter()
        .map(|(k, v)| (k, v.into()))
        .collect();
        assert!(RewrapConfig::from_lookup(|name| rewrap_inputs.get(name).cloned()).is_ok());

        // Missing or invalid key ARN fails closed.
        rewrap_inputs.remove(AWS_KMS_KEY_ARN_ENV);
        assert_eq!(
            RewrapConfig::from_lookup(|name| rewrap_inputs.get(name).cloned())
                .err()
                .unwrap(),
            RuntimeError::Configuration(AWS_KMS_KEY_ARN_ENV)
        );

        let mut bad_arn = aws_inputs.clone();
        bad_arn.insert(AWS_KMS_KEY_ARN_ENV, "alias/not-a-key-arn".into());
        assert_eq!(
            CredentialServiceConfig::from_lookup(|name| bad_arn.get(name).cloned())
                .err()
                .unwrap(),
            RuntimeError::Configuration(AWS_KMS_KEY_ARN_ENV)
        );

        // Region mismatch fails closed.
        let mut bad_region = aws_inputs.clone();
        bad_region.insert("AWS_REGION", "eu-west-1".into());
        assert_eq!(
            CredentialServiceConfig::from_lookup(|name| bad_region.get(name).cloned())
                .err()
                .unwrap(),
            RuntimeError::Configuration("AWS_REGION")
        );

        // Non-HTTPS KMS endpoint fails closed.
        let mut bad_endpoint = aws_inputs.clone();
        bad_endpoint.insert(
            AWS_KMS_ENDPOINT_ENV,
            "http://kms.us-east-1.amazonaws.com".into(),
        );
        assert_eq!(
            CredentialServiceConfig::from_lookup(|name| bad_endpoint.get(name).cloned())
                .err()
                .unwrap(),
            RuntimeError::Configuration(AWS_KMS_ENDPOINT_ENV)
        );

        // Mixing OpenBao settings with aws-kms fails closed.
        let mut mixed = aws_inputs.clone();
        mixed.insert(
            "CREDENTIAL_BAO_ADDR",
            "http://bao.openbao.svc.cluster.local".into(),
        );
        assert_eq!(
            CredentialServiceConfig::from_lookup(|name| mixed.get(name).cloned())
                .err()
                .unwrap(),
            RuntimeError::Configuration("OpenBao settings cannot be combined with aws-kms")
        );

        // Setting AWS KMS key ARN without explicit provider never falls back.
        let mut implicit = inputs();
        implicit.insert(AWS_KMS_KEY_ARN_ENV, key_arn.into());
        assert_eq!(
            CredentialServiceConfig::from_lookup(|name| implicit.get(name).cloned())
                .err()
                .unwrap(),
            RuntimeError::Configuration(SECRET_KEK_PROVIDER_ENV)
        );

        // Unsupported provider (such as local-keyring) fails closed.
        let mut unsupported = aws_inputs;
        unsupported.insert(SECRET_KEK_PROVIDER_ENV, "local-keyring".into());
        assert_eq!(
            CredentialServiceConfig::from_lookup(|name| unsupported.get(name).cloned())
                .err()
                .unwrap(),
            RuntimeError::Configuration(SECRET_KEK_PROVIDER_ENV)
        );
    }
}
