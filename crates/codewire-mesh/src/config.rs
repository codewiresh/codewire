use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use codewire_tls::{ConnectOriginTransport, ServerTlsFiles};

use url::Host;

pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8080";
pub const DEFAULT_INTERNAL_TLS_ADDR: &str = "0.0.0.0:8443";
pub const MESH_URL_ENV: &str = "CODEWIRE_MESH_URL";
pub const LISTEN_ADDR_ENV: &str = "CODEWIRE_MESH_LISTEN_ADDR";
/// Cluster-internal HTTPS listener for in-cluster callers such as
/// orchestration's CreateEnvironment network admission (#5639).
pub const INTERNAL_TLS_ADDR_ENV: &str = "CODEWIRE_MESH_INTERNAL_TLS_ADDR";
pub const INTERNAL_TLS_CERT_FILE_ENV: &str = "CODEWIRE_MESH_INTERNAL_TLS_CERT_FILE";
pub const INTERNAL_TLS_KEY_FILE_ENV: &str = "CODEWIRE_MESH_INTERNAL_TLS_KEY_FILE";
pub const DERP_URL_ENV: &str = "CODEWIRE_MESH_DERP_URL";
/// Optional JSON array of multi-region DERP relays and per-region STUN servers.
pub const DERP_REGIONS_JSON_ENV: &str = "CODEWIRE_MESH_DERP_REGIONS_JSON";
/// The internal listener DERP asks whether a node key belongs to a
/// registered Mesh node (#2844). Unset serves no lookup.
pub const DERP_VERIFY_ADDR_ENV: &str = "CODEWIRE_MESH_DERP_VERIFY_ADDR";
pub const STUN_SERVERS_ENV: &str = "CODEWIRE_MESH_STUN_SERVERS";
pub const DATABASE_URL_ENV: &str = "DATABASE_URL";
pub const MESH_AUTHORIZATION_URL_ENV: &str = "CODEWIRE_MESH_AUTHORIZATION_URL";
pub const MESH_AUTHORIZATION_HMAC_SECRET_ENV: &str = "CODEWIRE_MESH_AUTHORIZATION_HMAC_SECRET";
/// Public roots verifying the https authorization URL; required with it.
pub const MESH_AUTHORIZATION_TLS_ROOTS_FILE_ENV: &str =
    "CODEWIRE_MESH_AUTHORIZATION_TLS_ROOTS_FILE";
pub const LOCAL_ORGANIZATION_ID_ENV: &str = "CODEWIRE_MESH_LOCAL_ORGANIZATION_ID";
pub const LOCAL_API_KEY_HASH_ENV: &str = "CODEWIRE_MESH_LOCAL_API_KEY_HASH";
/// NATS shared by Mesh replicas for their live registry (#3542). Unset runs
/// one replica on its own registry.
pub const NATS_URL_ENV: &str = "NATS_URL";
pub const NATS_TOKEN_ENV: &str = "NATS_TOKEN";
/// Mesh's own NATS user, set together; used instead of the token (#3542).
pub const NATS_USER_ENV: &str = "NATS_USER";
pub const NATS_PASSWORD_ENV: &str = "NATS_PASSWORD";
pub const NATS_KV_REPLICAS_ENV: &str = "NATS_KV_REPLICAS";

const DEFAULT_STUN_PORT: u16 = 3478;
const MAX_STUN_SERVERS: usize = 8;
const MAX_STUN_HOST_BYTES: usize = 253;
const MAX_DERP_REGIONS: usize = 64;

/// Configuration for the one cluster-local Mesh-to-primary authorization hop.
///
/// The HMAC secret is the existing shared service credential. It is never a
/// product credential and its debug representation is deliberately redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct MeshAuthorizationConfig {
    pub url: String,
    hmac_secret: String,
    tls_roots_file: PathBuf,
}

impl MeshAuthorizationConfig {
    #[cfg(test)]
    pub(crate) fn for_test(url: &str, hmac_secret: &str, tls_roots_file: &std::path::Path) -> Self {
        Self {
            url: url.to_owned(),
            hmac_secret: hmac_secret.to_owned(),
            tls_roots_file: tls_roots_file.to_path_buf(),
        }
    }

    pub(crate) fn hmac_secret(&self) -> &str {
        &self.hmac_secret
    }

    pub(crate) fn tls_roots_file(&self) -> &std::path::Path {
        &self.tls_roots_file
    }
}

impl fmt::Debug for MeshAuthorizationConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MeshAuthorizationConfig")
            .field("url", &self.url)
            .field("hmac_secret", &"[redacted]")
            .field("tls_roots_file", &self.tls_roots_file)
            .finish()
    }
}

/// Hash-only standalone Mesh authorization record supplied by the local
/// launcher. The local credential values themselves remain in the hardened
/// local CLI configuration; the Mesh process receives only verification data.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalMeshAuthorizationConfig {
    pub organization_id: String,
    pub api_key_hash: String,
}

impl fmt::Debug for LocalMeshAuthorizationConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocalMeshAuthorizationConfig")
            .field("organization_id", &self.organization_id)
            .field("api_key_hash", &"[redacted]")
            .finish()
    }
}

/// The NATS server Mesh replicas share their live registry through (#3542).
#[derive(Clone, PartialEq, Eq)]
pub struct NatsConfig {
    pub url: String,
    token: Option<String>,
    /// Mesh's own NATS user and password, used instead of the token.
    login: Option<(String, String)>,
    /// Replicas of the shared bucket: 1, 3 or 5.
    pub kv_replicas: usize,
}

impl NatsConfig {
    pub(crate) fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub(crate) fn login(&self) -> Option<(&str, &str)> {
        self.login
            .as_ref()
            .map(|(user, password)| (user.as_str(), password.as_str()))
    }

    #[cfg(test)]
    pub(crate) fn for_test(url: &str) -> Self {
        Self {
            url: url.to_owned(),
            token: None,
            login: None,
            kv_replicas: 1,
        }
    }
}

impl fmt::Debug for NatsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NatsConfig")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[redacted]"))
            .field(
                "login",
                &self.login.as_ref().map(|(user, _)| (user, "[redacted]")),
            )
            .field("kv_replicas", &self.kv_replicas)
            .finish()
    }
}

/// One STUN-only node advertised beside the configured DERP relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunServerConfig {
    pub host: String,
    pub port: u16,
}

/// One DERP region advertised in a multi-region `DerpMap`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerpRegionConfig {
    pub region_id: u16,
    pub region_code: String,
    pub region_name: String,
    pub host: String,
    pub port: u16,
    pub insecure: bool,
    pub stun_servers: Vec<StunServerConfig>,
}

/// Cluster-internal TLS listener identity and bind address (#5639).
///
/// The certificate and key files are reloaded from disk on every new TLS
/// handshake by `codewire_tls::TlsListener`; there is no plaintext fallback.
#[derive(Clone, PartialEq, Eq)]
pub struct InternalTlsConfig {
    pub bind_addr: SocketAddr,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

impl InternalTlsConfig {
    pub fn server_tls_files(&self) -> Result<ServerTlsFiles, codewire_tls::TlsError> {
        ServerTlsFiles::new(self.cert_file.clone(), self.key_file.clone())
    }
}

impl fmt::Debug for InternalTlsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InternalTlsConfig")
            .field("bind_addr", &self.bind_addr)
            .field("cert_file", &self.cert_file)
            .field("key_file", &"[redacted]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub bind_addr: SocketAddr,
    /// Optional cluster-internal TLS listener serving the Mesh Connect API
    /// over verified HTTPS (#5639).
    pub internal_tls: Option<InternalTlsConfig>,
    pub base_url: String,
    pub derp_url: Option<String>,
    pub derp_regions: Vec<DerpRegionConfig>,
    pub stun_servers: Vec<StunServerConfig>,
    /// The DERP client admission lookup listener (#2844); no ingress routes
    /// to it.
    pub derp_verify_addr: Option<SocketAddr>,
    pub database_url: Option<String>,
    /// Present for the hosted deployment. It is mandatory whenever Mesh owns
    /// a PostgreSQL database, so a hosted request can never fall back to
    /// legacy Mesh-local credentials.
    pub mesh_authorization: Option<MeshAuthorizationConfig>,
    /// Present for the explicit standalone-local identity. Hosted and local
    /// authorization configurations are mutually exclusive.
    pub local_authorization: Option<LocalMeshAuthorizationConfig>,
    /// Present when replicas share their live registry through NATS.
    pub nats: Option<NatsConfig>,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("bind_addr", &self.bind_addr)
            .field("internal_tls", &self.internal_tls)
            .field("base_url", &self.base_url)
            .field("derp_url", &self.derp_url)
            .field("derp_regions", &self.derp_regions)
            .field("stun_servers", &self.stun_servers)
            .field("derp_verify_addr", &self.derp_verify_addr)
            .field(
                "database_url",
                &self.database_url.as_ref().map(|_| "[redacted]"),
            )
            .field("mesh_authorization", &self.mesh_authorization)
            .field("local_authorization", &self.local_authorization)
            .field("nats", &self.nats)
            .finish()
    }
}

impl Config {
    pub fn from_env_and_args() -> Result<Self, ConfigError> {
        Self::from_sources(std::env::args().skip(1), |key| std::env::var(key).ok())
    }

    pub fn from_sources<I, S, F>(args: I, getenv: F) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        F: Fn(&str) -> Option<String>,
    {
        let args = Args::parse(args)?;
        let base_url = first_non_empty([args.base_url, getenv(MESH_URL_ENV)])
            .ok_or(ConfigError::MissingBaseUrl)?;
        validate_base_url(&base_url)?;

        let bind_addr = match first_non_empty([args.listen, getenv(LISTEN_ADDR_ENV)]) {
            Some(raw) => parse_listen_addr("listen", &raw)?,
            None => match trim(getenv("PORT")) {
                Some(port) => parse_port(&port)?,
                None => parse_listen_addr("listen", DEFAULT_LISTEN_ADDR)?,
            },
        };

        let derp_url = first_non_empty([args.derp_url, getenv(DERP_URL_ENV)]);
        if let Some(url) = derp_url.as_deref() {
            validate_base_url(url)?;
        }
        let derp_regions =
            match first_non_empty([args.derp_regions_json, getenv(DERP_REGIONS_JSON_ENV)]) {
                Some(raw) => parse_derp_regions_json(&raw)?,
                None => Vec::new(),
            };
        let stun_servers = stun_server_config(args.stun_servers, getenv(STUN_SERVERS_ENV))?;
        let derp_verify_addr = trim(getenv(DERP_VERIFY_ADDR_ENV))
            .map(|raw| parse_listen_addr("DERP verify", &raw))
            .transpose()?;
        let internal_tls = internal_tls_config(
            getenv(INTERNAL_TLS_ADDR_ENV),
            getenv(INTERNAL_TLS_CERT_FILE_ENV),
            getenv(INTERNAL_TLS_KEY_FILE_ENV),
        )?;
        let database_url = trim(getenv(DATABASE_URL_ENV));
        let mesh_authorization = mesh_authorization_config(
            getenv(MESH_AUTHORIZATION_URL_ENV),
            getenv(MESH_AUTHORIZATION_HMAC_SECRET_ENV),
            getenv(MESH_AUTHORIZATION_TLS_ROOTS_FILE_ENV),
        )?;
        let local_authorization = local_authorization_config(
            getenv(LOCAL_ORGANIZATION_ID_ENV),
            getenv(LOCAL_API_KEY_HASH_ENV),
        )?;
        if database_url.is_some() && mesh_authorization.is_none() {
            return Err(ConfigError::HostedMeshAuthorizationRequired);
        }
        if mesh_authorization.is_some() && local_authorization.is_some() {
            return Err(ConfigError::AmbiguousMeshAuthorization);
        }
        let nats = trim(getenv(NATS_URL_ENV))
            .map(|url| {
                let kv_replicas = match trim(getenv(NATS_KV_REPLICAS_ENV)) {
                    Some(raw) => codewire_server_core::nats::parse_kv_replicas(&raw)
                        .map_err(|_| ConfigError::InvalidNatsKvReplicas(raw))?,
                    None => codewire_server_core::nats::DEFAULT_KV_REPLICAS,
                };
                let login = match (trim(getenv(NATS_USER_ENV)), trim(getenv(NATS_PASSWORD_ENV))) {
                    (Some(user), Some(password)) => Some((user, password)),
                    (None, None) => None,
                    _ => return Err(ConfigError::IncompleteNatsLogin),
                };
                Ok(NatsConfig {
                    url,
                    token: trim(getenv(NATS_TOKEN_ENV)),
                    login,
                    kv_replicas,
                })
            })
            .transpose()?;

        Ok(Self {
            bind_addr,
            internal_tls,
            base_url,
            derp_url,
            derp_regions,
            stun_servers,
            derp_verify_addr,
            database_url,
            mesh_authorization,
            local_authorization,
            nats,
        })
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("required --base-url or {MESH_URL_ENV} is not set")]
    MissingBaseUrl,
    #[error("unknown flag {0}")]
    UnknownFlag(String),
    #[error("missing value for {0}")]
    MissingFlagValue(&'static str),
    #[error("invalid base URL {value:?}: {message}")]
    InvalidBaseUrl { value: String, message: String },
    #[error("invalid listen address {value:?}: {message}")]
    InvalidListenAddr { value: String, message: String },
    #[error("invalid PORT {value:?}: {message}")]
    InvalidPort { value: String, message: String },
    #[error("invalid STUN server {0:?}")]
    InvalidStunServer(String),
    #[error("at most {MAX_STUN_SERVERS} STUN servers may be configured")]
    TooManyStunServers,
    #[error("{DERP_REGIONS_JSON_ENV} is invalid: {0}")]
    InvalidDerpRegions(String),
    #[error(
        "{MESH_AUTHORIZATION_URL_ENV} and {MESH_AUTHORIZATION_HMAC_SECRET_ENV} must be set together"
    )]
    IncompleteMeshAuthorization,
    #[error(
        "{MESH_AUTHORIZATION_URL_ENV} must be an exact https origin, set together with {MESH_AUTHORIZATION_TLS_ROOTS_FILE_ENV}"
    )]
    InvalidMeshAuthorizationTls,
    #[error("{LOCAL_ORGANIZATION_ID_ENV} and {LOCAL_API_KEY_HASH_ENV} must be set together")]
    IncompleteLocalMeshAuthorization,
    #[error(
        "hosted Mesh requires {MESH_AUTHORIZATION_URL_ENV} and {MESH_AUTHORIZATION_HMAC_SECRET_ENV}"
    )]
    HostedMeshAuthorizationRequired,
    #[error("hosted and standalone Mesh authorization configuration are mutually exclusive")]
    AmbiguousMeshAuthorization,
    #[error("{NATS_KV_REPLICAS_ENV} must be 1, 3 or 5, not {0:?}")]
    InvalidNatsKvReplicas(String),
    #[error("{NATS_USER_ENV} and {NATS_PASSWORD_ENV} must be set together")]
    IncompleteNatsLogin,
    #[error("{INTERNAL_TLS_CERT_FILE_ENV} and {INTERNAL_TLS_KEY_FILE_ENV} must be set together")]
    IncompleteInternalTls,
    #[error(
        "{INTERNAL_TLS_CERT_FILE_ENV} and {INTERNAL_TLS_KEY_FILE_ENV} must be distinct absolute files"
    )]
    InvalidInternalTls,
}

#[derive(Default)]
struct Args {
    base_url: Option<String>,
    listen: Option<String>,
    derp_url: Option<String>,
    derp_regions_json: Option<String>,
    stun_servers: Vec<String>,
}

impl Args {
    fn parse<I, S>(args: I) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Self::default();
        let mut iter = args.into_iter().map(|arg| arg.as_ref().to_string());
        while let Some(arg) = iter.next() {
            match flag_value(&arg, "--base-url", &mut iter)? {
                FlagValue::Matched(value) => {
                    parsed.base_url = Some(value);
                    continue;
                }
                FlagValue::NotMatched => {}
            }
            match flag_value(&arg, "--listen", &mut iter)? {
                FlagValue::Matched(value) => {
                    parsed.listen = Some(value);
                    continue;
                }
                FlagValue::NotMatched => {}
            }
            match flag_value(&arg, "--derp-url", &mut iter)? {
                FlagValue::Matched(value) => {
                    parsed.derp_url = Some(value);
                    continue;
                }
                FlagValue::NotMatched => {}
            }
            match flag_value(&arg, "--derp-regions-json", &mut iter)? {
                FlagValue::Matched(value) => {
                    parsed.derp_regions_json = Some(value);
                    continue;
                }
                FlagValue::NotMatched => {}
            }
            match flag_value(&arg, "--stun-server", &mut iter)? {
                FlagValue::Matched(value) => {
                    parsed.stun_servers.push(value);
                    continue;
                }
                FlagValue::NotMatched => {}
            }
            let flag = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
            return Err(ConfigError::UnknownFlag(flag.to_owned()));
        }
        Ok(parsed)
    }
}

enum FlagValue {
    Matched(String),
    NotMatched,
}

fn flag_value<I>(arg: &str, name: &'static str, iter: &mut I) -> Result<FlagValue, ConfigError>
where
    I: Iterator<Item = String>,
{
    if arg == name {
        return iter
            .next()
            .map(FlagValue::Matched)
            .ok_or(ConfigError::MissingFlagValue(name));
    }
    if let Some(value) = arg.strip_prefix(&format!("{name}=")) {
        return Ok(FlagValue::Matched(value.to_string()));
    }
    Ok(FlagValue::NotMatched)
}

fn first_non_empty<const N: usize>(values: [Option<String>; N]) -> Option<String> {
    values.into_iter().find_map(trim)
}

fn trim(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn mesh_authorization_config(
    url: Option<String>,
    hmac_secret: Option<String>,
    tls_roots_file: Option<String>,
) -> Result<Option<MeshAuthorizationConfig>, ConfigError> {
    let tls_roots_file = trim(tls_roots_file).map(PathBuf::from);
    match (trim(url), trim(hmac_secret)) {
        (None, None) if tls_roots_file.is_some() => Err(ConfigError::InvalidMeshAuthorizationTls),
        (None, None) => Ok(None),
        (Some(url), Some(hmac_secret)) => {
            validate_base_url(&url)?;
            // Orchestration's internal listener is TLS-only.
            let tls_roots_file = tls_roots_file.ok_or(ConfigError::InvalidMeshAuthorizationTls)?;
            ConnectOriginTransport::for_origin(&url, &tls_roots_file)
                .map_err(|_| ConfigError::InvalidMeshAuthorizationTls)?;
            Ok(Some(MeshAuthorizationConfig {
                url,
                hmac_secret,
                tls_roots_file,
            }))
        }
        _ => Err(ConfigError::IncompleteMeshAuthorization),
    }
}

fn internal_tls_config(
    addr: Option<String>,
    cert_file: Option<String>,
    key_file: Option<String>,
) -> Result<Option<InternalTlsConfig>, ConfigError> {
    let addr = trim(addr);
    let cert_file = trim(cert_file).map(PathBuf::from);
    let key_file = trim(key_file).map(PathBuf::from);
    match (addr, cert_file, key_file) {
        (None, None, None) => Ok(None),
        (Some(_), None, None) | (_, Some(_), None) | (_, None, Some(_)) => {
            Err(ConfigError::IncompleteInternalTls)
        }
        (addr, Some(cert_file), Some(key_file)) => {
            ServerTlsFiles::new(cert_file.clone(), key_file.clone())
                .map_err(|_| ConfigError::InvalidInternalTls)?;
            let bind_addr = match addr {
                Some(raw) => parse_listen_addr("internal TLS", &raw)?,
                None => parse_listen_addr("internal TLS", DEFAULT_INTERNAL_TLS_ADDR)?,
            };
            Ok(Some(InternalTlsConfig {
                bind_addr,
                cert_file,
                key_file,
            }))
        }
    }
}

fn local_authorization_config(
    organization_id: Option<String>,
    api_key_hash: Option<String>,
) -> Result<Option<LocalMeshAuthorizationConfig>, ConfigError> {
    match (trim(organization_id), trim(api_key_hash)) {
        (None, None) => Ok(None),
        (Some(organization_id), Some(api_key_hash)) => Ok(Some(LocalMeshAuthorizationConfig {
            organization_id,
            api_key_hash,
        })),
        _ => Err(ConfigError::IncompleteLocalMeshAuthorization),
    }
}

fn stun_server_config(
    args: Vec<String>,
    environment: Option<String>,
) -> Result<Vec<StunServerConfig>, ConfigError> {
    let values = if args.is_empty() {
        trim(environment)
            .map(|value| value.split(',').map(str::to_owned).collect())
            .unwrap_or_default()
    } else {
        args
    };
    let mut servers = Vec::new();
    for value in values {
        let server = parse_stun_server(&value)?;
        if servers.iter().any(|existing: &StunServerConfig| {
            existing.host == server.host && existing.port == server.port
        }) {
            continue;
        }
        if servers.len() >= MAX_STUN_SERVERS {
            return Err(ConfigError::TooManyStunServers);
        }
        servers.push(server);
    }
    Ok(servers)
}

#[derive(serde::Deserialize)]
struct DerpRegionJson {
    region_id: u16,
    region_code: String,
    #[serde(default)]
    region_name: Option<String>,
    host: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    insecure: bool,
    #[serde(default)]
    stun_servers: Vec<String>,
}

fn parse_derp_regions_json(raw: &str) -> Result<Vec<DerpRegionConfig>, ConfigError> {
    let entries: Vec<DerpRegionJson> = serde_json::from_str(raw)
        .map_err(|err| ConfigError::InvalidDerpRegions(err.to_string()))?;
    if entries.is_empty() {
        return Err(ConfigError::InvalidDerpRegions(
            "must declare at least one DERP region".into(),
        ));
    }
    if entries.len() > MAX_DERP_REGIONS {
        return Err(ConfigError::InvalidDerpRegions(format!(
            "at most {MAX_DERP_REGIONS} DERP regions are allowed, found {}",
            entries.len()
        )));
    }
    let mut regions: Vec<DerpRegionConfig> = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.region_id == 0 {
            return Err(ConfigError::InvalidDerpRegions(
                "region_id must be >= 1".into(),
            ));
        }
        let region_code = entry.region_code.trim().to_owned();
        if region_code.is_empty() {
            return Err(ConfigError::InvalidDerpRegions(format!(
                "region {} requires a non-empty region_code",
                entry.region_id
            )));
        }
        let region_name = entry
            .region_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| region_code.clone());
        let host = entry.host.trim().to_owned();
        if host.is_empty() {
            return Err(ConfigError::InvalidDerpRegions(format!(
                "region {} ({region_code}) requires a non-empty host",
                entry.region_id
            )));
        }
        let port = match entry.port {
            Some(0) => {
                return Err(ConfigError::InvalidDerpRegions(format!(
                    "region {} ({region_code}) port must be non-zero",
                    entry.region_id
                )));
            }
            Some(port) => port,
            None => 443,
        };
        if regions
            .iter()
            .any(|existing| existing.region_id == entry.region_id)
        {
            return Err(ConfigError::InvalidDerpRegions(format!(
                "duplicate region_id {}",
                entry.region_id
            )));
        }
        if regions
            .iter()
            .any(|existing| existing.region_code.eq_ignore_ascii_case(&region_code))
        {
            return Err(ConfigError::InvalidDerpRegions(format!(
                "duplicate region_code {region_code:?}"
            )));
        }
        let mut stun_servers = Vec::new();
        for raw_stun in &entry.stun_servers {
            let server = parse_stun_server(raw_stun).map_err(|err| {
                ConfigError::InvalidDerpRegions(format!(
                    "region {} ({region_code}): {err}",
                    entry.region_id
                ))
            })?;
            if stun_servers.iter().any(|existing: &StunServerConfig| {
                existing.host == server.host && existing.port == server.port
            }) {
                continue;
            }
            if stun_servers.len() >= MAX_STUN_SERVERS {
                return Err(ConfigError::TooManyStunServers);
            }
            stun_servers.push(server);
        }
        regions.push(DerpRegionConfig {
            region_id: entry.region_id,
            region_code,
            region_name,
            host,
            port,
            insecure: entry.insecure,
            stun_servers,
        });
    }
    Ok(regions)
}

fn parse_stun_server(value: &str) -> Result<StunServerConfig, ConfigError> {
    let original = value.trim();
    let value = original
        .strip_prefix("stun://")
        .or_else(|| original.strip_prefix("stun:"))
        .unwrap_or(original)
        .trim();
    if value.is_empty() {
        return Err(ConfigError::InvalidStunServer(original.to_owned()));
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, suffix) = rest
            .split_once(']')
            .ok_or_else(|| ConfigError::InvalidStunServer(original.to_owned()))?;
        let port = match suffix.strip_prefix(':') {
            Some(port) => parse_stun_port(port, original)?,
            None if suffix.is_empty() => DEFAULT_STUN_PORT,
            _ => return Err(ConfigError::InvalidStunServer(original.to_owned())),
        };
        (host, port)
    } else if value.matches(':').count() > 1 {
        (value, DEFAULT_STUN_PORT)
    } else {
        match value.rsplit_once(':') {
            Some((host, port)) => (host, parse_stun_port(port, original)?),
            None => (value, DEFAULT_STUN_PORT),
        }
    };
    Ok(StunServerConfig {
        host: canonical_stun_host(host, original)?,
        port,
    })
}

fn parse_stun_port(value: &str, original: &str) -> Result<u16, ConfigError> {
    value
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| ConfigError::InvalidStunServer(original.to_owned()))
}

fn canonical_stun_host(value: &str, original: &str) -> Result<String, ConfigError> {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty() || !value.is_ascii() || value.len() > MAX_STUN_HOST_BYTES {
        return Err(ConfigError::InvalidStunServer(original.to_owned()));
    }
    if let Ok(address) = value.parse::<IpAddr>() {
        return Ok(address.to_string());
    }
    match Host::parse(value).map_err(|_| ConfigError::InvalidStunServer(original.to_owned()))? {
        Host::Ipv4(_) | Host::Ipv6(_) => unreachable!("IP literals were parsed above"),
        Host::Domain(domain)
            if domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }) =>
        {
            Ok(domain.to_ascii_lowercase())
        }
        Host::Domain(_) => Err(ConfigError::InvalidStunServer(original.to_owned())),
    }
}

fn validate_base_url(value: &str) -> Result<(), ConfigError> {
    url::Url::parse(value)
        .map(|_| ())
        .map_err(|source| ConfigError::InvalidBaseUrl {
            value: value.to_string(),
            message: source.to_string(),
        })
}

fn parse_listen_addr(name: &str, value: &str) -> Result<SocketAddr, ConfigError> {
    let normalized = if value.starts_with(':') {
        format!("0.0.0.0{value}")
    } else {
        value.to_string()
    };
    normalized
        .parse::<SocketAddr>()
        .map_err(|source| ConfigError::InvalidListenAddr {
            value: format!("{name}={value}"),
            message: source.to_string(),
        })
}

fn parse_port(value: &str) -> Result<SocketAddr, ConfigError> {
    let port = value
        .parse::<u16>()
        .map_err(|source| ConfigError::InvalidPort {
            value: value.to_string(),
            message: source.to_string(),
        })?;
    Ok(([0, 0, 0, 0], port).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        move |key| vars.get(key).cloned()
    }

    #[test]
    fn reads_mesh_url() {
        let cfg = Config::from_sources(
            Vec::<String>::new(),
            env(&[(MESH_URL_ENV, "https://mesh.codewire.sh")]),
        )
        .unwrap();
        assert_eq!(cfg.base_url, "https://mesh.codewire.sh");
    }

    #[test]
    fn standalone_authorization_requires_exactly_the_org_and_api_key_hash() {
        let cfg = Config::from_sources(
            Vec::<String>::new(),
            env(&[
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (LOCAL_ORGANIZATION_ID_ENV, "local-org"),
                (LOCAL_API_KEY_HASH_ENV, "api-key-hash"),
            ]),
        )
        .unwrap();
        let local = cfg.local_authorization.unwrap();
        assert_eq!(local.organization_id, "local-org");
        assert_eq!(local.api_key_hash, "api-key-hash");
        assert!(!format!("{local:?}").contains("api-key-hash"));

        for incomplete in [
            &[(LOCAL_ORGANIZATION_ID_ENV, "local-org")][..],
            &[(LOCAL_API_KEY_HASH_ENV, "api-key-hash")][..],
        ] {
            assert_eq!(
                Config::from_sources(Vec::<String>::new(), move |key| {
                    (key == MESH_URL_ENV)
                        .then(|| "https://mesh.codewire.sh".to_owned())
                        .or_else(|| {
                            incomplete
                                .iter()
                                .find(|(name, _)| *name == key)
                                .map(|(_, value)| (*value).to_owned())
                        })
                },)
                .unwrap_err(),
                ConfigError::IncompleteLocalMeshAuthorization
            );
        }
    }

    #[test]
    fn retained_cli_flags_win_over_mesh_env() {
        let cfg = Config::from_sources(
            [
                "--base-url=https://flag.example",
                "--listen",
                ":18080",
                "--derp-url",
                "https://derp.flag",
                "--stun-server=stun://STUN.FLAG.:19302",
            ],
            env(&[
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (LISTEN_ADDR_ENV, "127.0.0.1:1"),
                (DERP_URL_ENV, "https://derp.env"),
                (STUN_SERVERS_ENV, "stun.env:3478"),
                (DATABASE_URL_ENV, "postgres://env/db"),
                (
                    MESH_AUTHORIZATION_URL_ENV,
                    "https://orchestration.internal:8088",
                ),
                (
                    MESH_AUTHORIZATION_TLS_ROOTS_FILE_ENV,
                    "/run/codewire-mesh-authorization-roots/ca.crt",
                ),
                (MESH_AUTHORIZATION_HMAC_SECRET_ENV, "test-hmac"),
            ]),
        )
        .unwrap();

        assert_eq!(cfg.base_url, "https://flag.example");
        assert_eq!(cfg.bind_addr, "0.0.0.0:18080".parse().unwrap());
        assert_eq!(cfg.derp_url.as_deref(), Some("https://derp.flag"));
        assert_eq!(
            cfg.stun_servers,
            vec![StunServerConfig {
                host: "stun.flag".to_owned(),
                port: 19_302,
            }]
        );
        assert_eq!(cfg.database_url.as_deref(), Some("postgres://env/db"));
        assert_eq!(
            cfg.mesh_authorization
                .as_ref()
                .map(|config| config.url.as_str()),
            Some("https://orchestration.internal:8088")
        );
    }

    #[test]
    fn authorization_url_is_an_https_origin_set_with_its_roots() {
        let https = "https://codewire-orchestration.dev.svc.cluster.local:8088";
        let roots = "/run/codewire-mesh-authorization-roots/ca.crt";
        let hosted = |vars: &[(&str, &str)]| {
            let mut all = vec![
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (MESH_AUTHORIZATION_HMAC_SECRET_ENV, "test-hmac"),
            ];
            all.extend_from_slice(vars);
            Config::from_sources(Vec::<String>::new(), env(&all))
        };
        let cfg = hosted(&[
            (MESH_AUTHORIZATION_URL_ENV, https),
            (MESH_AUTHORIZATION_TLS_ROOTS_FILE_ENV, roots),
        ])
        .unwrap();
        let authorization = cfg.mesh_authorization.unwrap();
        assert_eq!(authorization.url, https);
        assert_eq!(authorization.tls_roots_file(), std::path::Path::new(roots));
        for invalid in [
            &[(MESH_AUTHORIZATION_URL_ENV, https)][..],
            &[(
                MESH_AUTHORIZATION_URL_ENV,
                "http://orchestration.internal:8085",
            )],
            &[
                (
                    MESH_AUTHORIZATION_URL_ENV,
                    "http://orchestration.internal:8085",
                ),
                (MESH_AUTHORIZATION_TLS_ROOTS_FILE_ENV, roots),
            ],
            &[
                (MESH_AUTHORIZATION_URL_ENV, https),
                (MESH_AUTHORIZATION_TLS_ROOTS_FILE_ENV, "ca.crt"),
            ],
        ] {
            assert_eq!(
                hosted(invalid).unwrap_err(),
                ConfigError::InvalidMeshAuthorizationTls,
                "{invalid:?}"
            );
        }
        assert_eq!(
            Config::from_sources(
                Vec::<String>::new(),
                env(&[
                    (MESH_URL_ENV, "https://mesh.codewire.sh"),
                    (MESH_AUTHORIZATION_TLS_ROOTS_FILE_ENV, roots),
                ]),
            )
            .unwrap_err(),
            ConfigError::InvalidMeshAuthorizationTls
        );
    }

    #[test]
    fn rejects_database_url_flag_without_exposing_its_value() {
        const MARKER: &str = "postgres://synthetic-user:synthetic-secret@database.invalid/db";

        for args in [
            vec![format!("--database-url={MARKER}")],
            vec!["--database-url".to_owned(), MARKER.to_owned()],
        ] {
            let error =
                Config::from_sources(args, env(&[(MESH_URL_ENV, "https://mesh.codewire.sh")]))
                    .unwrap_err();
            assert_eq!(error, ConfigError::UnknownFlag("--database-url".to_owned()));
            assert!(!error.to_string().contains(MARKER));
        }
    }

    #[test]
    fn config_debug_redacts_database_url() {
        const MARKER: &str = "postgres://synthetic-user:synthetic-secret@database.invalid/db";
        let config = Config::from_sources(
            Vec::<String>::new(),
            env(&[
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (DATABASE_URL_ENV, MARKER),
                (
                    MESH_AUTHORIZATION_URL_ENV,
                    "https://orchestration.internal:8088",
                ),
                (
                    MESH_AUTHORIZATION_TLS_ROOTS_FILE_ENV,
                    "/run/codewire-mesh-authorization-roots/ca.crt",
                ),
                (MESH_AUTHORIZATION_HMAC_SECRET_ENV, "synthetic-hmac"),
            ]),
        )
        .unwrap();

        let debug = format!("{config:?}");
        assert!(debug.contains("database_url: Some(\"[redacted]\")"));
        assert!(!debug.contains(MARKER));
        assert!(!debug.contains("synthetic-hmac"));
    }

    #[test]
    fn reads_mesh_derp_url_env() {
        let cfg = Config::from_sources(
            Vec::<String>::new(),
            env(&[
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (DERP_URL_ENV, "https://derp.codewire.sh"),
            ]),
        )
        .unwrap();

        assert_eq!(cfg.derp_url.as_deref(), Some("https://derp.codewire.sh"));
    }

    #[test]
    fn rejects_invalid_derp_url() {
        let err = Config::from_sources(
            Vec::<String>::new(),
            env(&[
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (DERP_URL_ENV, "not a url"),
            ]),
        )
        .unwrap_err();

        assert_eq!(
            err,
            ConfigError::InvalidBaseUrl {
                value: "not a url".to_string(),
                message: "relative URL without a base".to_string(),
            }
        );
    }

    #[test]
    fn reads_bounded_canonical_stun_servers() {
        let cfg = Config::from_sources(
            Vec::<String>::new(),
            env(&[
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (
                    STUN_SERVERS_ENV,
                    "stun://STUN.EXAMPLE.COM.:19302, [2001:db8::1]:3478, stun.example.com:19302",
                ),
            ]),
        )
        .unwrap();
        assert_eq!(
            cfg.stun_servers,
            vec![
                StunServerConfig {
                    host: "stun.example.com".to_owned(),
                    port: 19_302,
                },
                StunServerConfig {
                    host: "2001:db8::1".to_owned(),
                    port: 3_478,
                },
            ]
        );

        for invalid in ["https://stun.example.com/path", "stün.example.com", ":0"] {
            assert!(matches!(
                Config::from_sources(
                    Vec::<String>::new(),
                    env(&[
                        (MESH_URL_ENV, "https://mesh.codewire.sh"),
                        (STUN_SERVERS_ENV, invalid)
                    ])
                ),
                Err(ConfigError::InvalidStunServer(_))
            ));
        }
    }

    #[test]
    fn rejects_more_than_the_stun_server_bound() {
        let value = (0..=MAX_STUN_SERVERS)
            .map(|index| format!("stun-{index}.example.com"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            Config::from_sources(Vec::<String>::new(), move |key| match key {
                MESH_URL_ENV => Some("https://mesh.codewire.sh".to_owned()),
                STUN_SERVERS_ENV => Some(value.clone()),
                _ => None,
            })
            .unwrap_err(),
            ConfigError::TooManyStunServers
        );
    }

    /// Mesh signs in to NATS as its own user, a user and password together
    /// (#3542).
    #[test]
    fn a_nats_login_is_a_user_and_password_together() {
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut all = vec![
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (NATS_URL_ENV, "nats://nats:4222"),
            ];
            all.extend_from_slice(extra);
            Config::from_sources(Vec::<String>::new(), env(&all))
        };
        let cfg = with(&[(NATS_USER_ENV, "mesh"), (NATS_PASSWORD_ENV, "secret")]).unwrap();
        let nats = cfg.nats.unwrap();
        assert_eq!(nats.login(), Some(("mesh", "secret")));
        assert!(!format!("{nats:?}").contains("secret"));
        assert!(with(&[]).unwrap().nats.unwrap().login().is_none());
        for half in [(NATS_USER_ENV, "mesh"), (NATS_PASSWORD_ENV, "secret")] {
            assert_eq!(with(&[half]).unwrap_err(), ConfigError::IncompleteNatsLogin);
        }
    }

    #[test]
    fn port_env_derives_go_style_bind_addr() {
        let cfg = Config::from_sources(
            Vec::<String>::new(),
            env(&[(MESH_URL_ENV, "https://mesh.codewire.sh"), ("PORT", "9090")]),
        )
        .unwrap();
        assert_eq!(cfg.bind_addr, "0.0.0.0:9090".parse().unwrap());
    }

    #[test]
    fn derp_regions_json_parses_multi_region_config_and_rejects_invalid() {
        let raw = r#"[
            {
                "region_id": 1,
                "region_code": "eu",
                "region_name": "Europe",
                "host": "derp.codewire.sh",
                "stun_servers": ["stun.codewire.sh:3478"]
            },
            {
                "region_id": 2,
                "region_code": "us",
                "region_name": "US East",
                "host": "derp-us.codewire.sh",
                "port": 443,
                "stun_servers": ["stun-us.codewire.sh:3478"]
            }
        ]"#;
        let cfg = Config::from_sources(
            Vec::<String>::new(),
            env(&[
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (DERP_REGIONS_JSON_ENV, raw),
            ]),
        )
        .unwrap();
        assert_eq!(cfg.derp_regions.len(), 2);
        assert_eq!(cfg.derp_regions[0].region_id, 1);
        assert_eq!(cfg.derp_regions[0].region_code, "eu");
        assert_eq!(cfg.derp_regions[0].host, "derp.codewire.sh");
        assert_eq!(cfg.derp_regions[0].port, 443);
        assert_eq!(cfg.derp_regions[1].region_id, 2);
        assert_eq!(cfg.derp_regions[1].region_code, "us");
        assert_eq!(cfg.derp_regions[1].host, "derp-us.codewire.sh");

        for bad in [
            "not-json",
            "[]",
            r#"[{"region_id":0,"region_code":"eu","host":"derp.example.test"}]"#,
            r#"[{"region_id":1,"region_code":"eu","host":"a"},{"region_id":1,"region_code":"us","host":"b"}]"#,
            r#"[{"region_id":1,"region_code":"eu","host":"a","port":0}]"#,
        ] {
            let err = Config::from_sources(
                Vec::<String>::new(),
                env(&[
                    (MESH_URL_ENV, "https://mesh.codewire.sh"),
                    (DERP_REGIONS_JSON_ENV, bad),
                ]),
            )
            .expect_err(bad);
            assert!(
                matches!(err, ConfigError::InvalidDerpRegions(_)),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn internal_tls_config_requires_distinct_absolute_files_and_defaults_port() {
        let cfg = Config::from_sources(
            Vec::<String>::new(),
            env(&[(MESH_URL_ENV, "https://mesh.codewire.sh")]),
        )
        .unwrap();
        assert!(cfg.internal_tls.is_none());

        let cfg = Config::from_sources(
            Vec::<String>::new(),
            env(&[
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (INTERNAL_TLS_CERT_FILE_ENV, "/run/tls/tls.crt"),
                (INTERNAL_TLS_KEY_FILE_ENV, "/run/tls/tls.key"),
            ]),
        )
        .unwrap();
        let tls = cfg.internal_tls.expect("internal TLS configured");
        assert_eq!(tls.bind_addr, DEFAULT_INTERNAL_TLS_ADDR.parse().unwrap());
        assert_eq!(tls.cert_file, PathBuf::from("/run/tls/tls.crt"));
        assert_eq!(tls.key_file, PathBuf::from("/run/tls/tls.key"));
        assert!(!format!("{tls:?}").contains("/run/tls/tls.key"));

        let custom = Config::from_sources(
            Vec::<String>::new(),
            env(&[
                (MESH_URL_ENV, "https://mesh.codewire.sh"),
                (INTERNAL_TLS_ADDR_ENV, "127.0.0.1:18443"),
                (INTERNAL_TLS_CERT_FILE_ENV, "/run/tls/tls.crt"),
                (INTERNAL_TLS_KEY_FILE_ENV, "/run/tls/tls.key"),
            ]),
        )
        .unwrap();
        assert_eq!(
            custom.internal_tls.unwrap().bind_addr,
            "127.0.0.1:18443".parse().unwrap()
        );

        for incomplete in [
            vec![(INTERNAL_TLS_CERT_FILE_ENV, "/run/tls/tls.crt")],
            vec![(INTERNAL_TLS_KEY_FILE_ENV, "/run/tls/tls.key")],
            vec![(INTERNAL_TLS_ADDR_ENV, "0.0.0.0:8443")],
            vec![
                (INTERNAL_TLS_ADDR_ENV, "0.0.0.0:8443"),
                (INTERNAL_TLS_CERT_FILE_ENV, "/run/tls/tls.crt"),
            ],
        ] {
            let mut vars = vec![(MESH_URL_ENV, "https://mesh.codewire.sh")];
            vars.extend(incomplete);
            assert_eq!(
                Config::from_sources(Vec::<String>::new(), env(&vars)).unwrap_err(),
                ConfigError::IncompleteInternalTls
            );
        }

        for (cert, key) in [
            ("relative/tls.crt", "/run/tls/tls.key"),
            ("/run/tls/tls.crt", "relative/tls.key"),
            ("/run/tls/tls.crt", "/run/tls/tls.crt"),
        ] {
            assert_eq!(
                Config::from_sources(
                    Vec::<String>::new(),
                    env(&[
                        (MESH_URL_ENV, "https://mesh.codewire.sh"),
                        (INTERNAL_TLS_CERT_FILE_ENV, cert),
                        (INTERNAL_TLS_KEY_FILE_ENV, key),
                    ]),
                )
                .unwrap_err(),
                ConfigError::InvalidInternalTls
            );
        }

        assert!(matches!(
            Config::from_sources(
                Vec::<String>::new(),
                env(&[
                    (MESH_URL_ENV, "https://mesh.codewire.sh"),
                    (INTERNAL_TLS_ADDR_ENV, "not-an-addr"),
                    (INTERNAL_TLS_CERT_FILE_ENV, "/run/tls/tls.crt"),
                    (INTERNAL_TLS_KEY_FILE_ENV, "/run/tls/tls.key"),
                ]),
            ),
            Err(ConfigError::InvalidListenAddr { .. })
        ));
    }
}
