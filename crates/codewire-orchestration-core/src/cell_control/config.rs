//! Cell role, identity, and wiring configuration for `codewire-orchestration` (#7669).
//!
//! `codewire-orchestration` runs in one of two roles:
//!
//! - [`CellRole::Primary`] (default, EU): owns the canonical primary database,
//!   public API, global loops, optional mTLS `CellControlService` listener for
//!   remote execution cells, and optional mTLS `CellDispatcher` to forward
//!   remote-cell lifecycle commands to execution cells.
//! - [`CellRole::Execution`] (`CODEWIRE_CELL_ROLE=execution`, e.g. US cell):
//!   holds **zero** SQL credentials to the primary database. Connects only to
//!   its local `cell-pool-db` (`CELL_POOL_DATABASE_URL`), its local Temporal
//!   server, its local Kubernetes API, and EU's `CellControlService` over mTLS.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::client::DEFAULT_CELL_CONTROL_TIMEOUT;
use super::{CellControlError, CellId};

/// Default primary cell ID when `CODEWIRE_CELL_ID` is unset in primary mode.
pub const DEFAULT_PRIMARY_CELL_ID: &str = "eu-1";

/// Legacy EU orchestration advisory lock ID (`"codewire"`).
/// Preserved in [`CellRole::Primary`] mode for zero-disruption rolling upgrades.
pub const PRIMARY_ADVISORY_LOCK_ID: i64 = 0x636F_6465_7769_7265;

/// Default internal mTLS listen port for EU `CellControlService`.
pub const DEFAULT_CELL_CONTROL_LISTEN_PORT: u16 = 8091;

/// Default internal mTLS listen port for an execution cell's EU->US dispatch API.
pub const DEFAULT_CELL_DISPATCH_LISTEN_PORT: u16 = 8092;

pub const CELL_ID_ENV: &str = "CODEWIRE_CELL_ID";
pub const CELL_ROLE_ENV: &str = "CODEWIRE_CELL_ROLE";
pub const CELL_POOL_DATABASE_URL_ENV: &str = "CELL_POOL_DATABASE_URL";

pub const CELL_CONTROL_URL_ENV: &str = "CODEWIRE_CELL_CONTROL_URL";
pub const CELL_CONTROL_CA_FILE_ENV: &str = "CODEWIRE_CELL_CONTROL_CA_FILE";
pub const CELL_CONTROL_CERT_FILE_ENV: &str = "CODEWIRE_CELL_CONTROL_CERT_FILE";
pub const CELL_CONTROL_KEY_FILE_ENV: &str = "CODEWIRE_CELL_CONTROL_KEY_FILE";

pub const CELL_CONTROL_LISTEN_PORT_ENV: &str = "CODEWIRE_CELL_CONTROL_LISTEN_PORT";
pub const CELL_CONTROL_SERVER_CERT_FILE_ENV: &str = "CODEWIRE_CELL_CONTROL_SERVER_CERT_FILE";
pub const CELL_CONTROL_SERVER_KEY_FILE_ENV: &str = "CODEWIRE_CELL_CONTROL_SERVER_KEY_FILE";
pub const CELL_CONTROL_CLIENT_CA_FILE_ENV: &str = "CODEWIRE_CELL_CONTROL_CLIENT_CA_FILE";
pub const CELL_CONTROL_ALLOWED_CELLS_ENV: &str = "CODEWIRE_CELL_CONTROL_ALLOWED_CELLS";
pub const CELL_CONTROL_DNS_SUFFIX_ENV: &str = "CODEWIRE_CELL_CONTROL_DNS_SUFFIX";

pub const REMOTE_CELLS_JSON_ENV: &str = "CODEWIRE_REMOTE_CELLS_JSON";
pub const CELL_DISPATCH_CA_FILE_ENV: &str = "CODEWIRE_CELL_DISPATCH_CA_FILE";
pub const CELL_DISPATCH_CERT_FILE_ENV: &str = "CODEWIRE_CELL_DISPATCH_CERT_FILE";
pub const CELL_DISPATCH_KEY_FILE_ENV: &str = "CODEWIRE_CELL_DISPATCH_KEY_FILE";

pub const CELL_DISPATCH_LISTEN_PORT_ENV: &str = "CODEWIRE_CELL_DISPATCH_LISTEN_PORT";
pub const CELL_DISPATCH_SERVER_CERT_FILE_ENV: &str = "CODEWIRE_CELL_DISPATCH_SERVER_CERT_FILE";
pub const CELL_DISPATCH_SERVER_KEY_FILE_ENV: &str = "CODEWIRE_CELL_DISPATCH_SERVER_KEY_FILE";
pub const CELL_DISPATCH_CLIENT_CA_FILE_ENV: &str = "CODEWIRE_CELL_DISPATCH_CLIENT_CA_FILE";
pub const CELL_DISPATCH_ALLOWED_PRIMARY_DNS_ENV: &str =
    "CODEWIRE_CELL_DISPATCH_ALLOWED_PRIMARY_DNS";

/// Worker loops permitted to run inside an execution cell (`CODEWIRE_CELL_ROLE=execution`).
///
/// Global EU-only loops (`env-reconciler`, `sandbox-liveness`, `billing-session`,
/// `credential-relay`, `abandoned-leases`, `audit-log`, `automations`) are
/// disabled in execution-cell mode so a remote cell never queries or mutates
/// global control-plane tables.
pub const EXECUTION_CELL_ALLOWED_LOOPS: &[&str] = &["warm-pool", "image-cache"];

/// Deployment role of this `codewire-orchestration` process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum CellRole {
    /// Global control plane (EU): owns primary `codewire-db` and public API.
    #[default]
    Primary,
    /// Regional execution cell (e.g. US): owns local `cell-pool-db`, local
    /// Temporal, local Kubernetes, and talks to primary exclusively via mTLS.
    Execution,
}

impl CellRole {
    pub fn parse(raw: Option<&str>) -> Result<Self, CellControlError> {
        match raw.map(str::trim).filter(|value| !value.is_empty()) {
            None | Some("primary") => Ok(Self::Primary),
            Some("execution") => Ok(Self::Execution),
            Some(other) => Err(CellControlError::InvalidArgument(format!(
                "invalid {CELL_ROLE_ENV} '{other}': expected 'primary' or 'execution'"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Execution => "execution",
        }
    }

    pub const fn is_execution(self) -> bool {
        matches!(self, Self::Execution)
    }
}

/// Outbound mTLS settings used by an execution cell to call EU `CellControlService`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellControlClientConfig {
    pub origin: String,
    pub ca_roots: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    pub timeout: Duration,
}

/// Inbound mTLS listener settings used by EU primary to serve `CellControlService`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellControlServerConfig {
    pub port: u16,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub client_ca_file: PathBuf,
    /// Exact `(dns_san, cell_id)` bindings permitted to call `CellControlService`.
    pub allowed_identities: Vec<(String, CellId)>,
}

/// Outbound mTLS endpoint for one remote execution cell's dispatch listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteCellDispatchConfig {
    pub cell_id: CellId,
    pub origin: String,
    pub ca_roots: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    pub timeout: Duration,
}

/// Inbound mTLS listener settings used by an execution cell to accept EU->US dispatch RPCs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellDispatchServerConfig {
    pub port: u16,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub client_ca_file: PathBuf,
    /// Exact DNS SANs authorized to dispatch commands from the primary control plane.
    pub allowed_primary_dns: Vec<String>,
}

/// Resolved cell configuration for this `codewire-orchestration` process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellConfig {
    pub cell_id: CellId,
    pub role: CellRole,
    /// Local `cell-pool-db` Postgres URL (`CELL_POOL_DATABASE_URL`).
    /// Mandatory in [`CellRole::Execution`] mode; optional in [`CellRole::Primary`].
    pub cell_pool_database_url: Option<String>,
    /// Outbound EU `CellControlService` mTLS client config (mandatory in execution mode).
    pub cell_control_client: Option<CellControlClientConfig>,
    /// Inbound EU `CellControlService` mTLS server config (primary mode only).
    pub cell_control_server: Option<CellControlServerConfig>,
    /// Remote execution cells EU primary can dispatch lifecycle commands to.
    pub remote_cells: BTreeMap<CellId, RemoteCellDispatchConfig>,
    /// Inbound EU->US dispatch mTLS server config (execution mode).
    pub cell_dispatch_server: Option<CellDispatchServerConfig>,
}

impl CellConfig {
    /// Default single-cell primary configuration (`eu-1`, no remote cells).
    pub fn default_primary() -> Self {
        Self {
            cell_id: CellId::parse(DEFAULT_PRIMARY_CELL_ID)
                .expect("DEFAULT_PRIMARY_CELL_ID is a valid CellId"),
            role: CellRole::Primary,
            cell_pool_database_url: None,
            cell_control_client: None,
            cell_control_server: None,
            remote_cells: BTreeMap::new(),
            cell_dispatch_server: None,
        }
    }

    /// Parses and validates cell configuration from process environment variables.
    pub fn from_env() -> Result<Self, CellControlError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Parses and validates cell configuration using a caller-provided env lookup.
    pub fn from_lookup(getenv: impl Fn(&str) -> Option<String>) -> Result<Self, CellControlError> {
        let role = CellRole::parse(getenv(CELL_ROLE_ENV).as_deref())?;
        let raw_cell_id = non_empty(getenv(CELL_ID_ENV));
        let cell_id = match (role, raw_cell_id) {
            (CellRole::Primary, None) => CellId::parse(DEFAULT_PRIMARY_CELL_ID)?,
            (CellRole::Execution, None) => {
                return Err(CellControlError::InvalidArgument(format!(
                    "{CELL_ID_ENV} is required when {CELL_ROLE_ENV}=execution"
                )));
            }
            (_, Some(value)) => CellId::parse(&value)?,
        };

        let cell_pool_database_url = non_empty(getenv(CELL_POOL_DATABASE_URL_ENV));
        let cell_control_client = parse_cell_control_client(&getenv)?;
        let cell_control_server = parse_cell_control_server(&getenv)?;
        let remote_cells = parse_remote_cells(&getenv, &cell_id)?;
        let cell_dispatch_server = parse_cell_dispatch_server(&getenv)?;

        match role {
            CellRole::Execution => {
                if cell_pool_database_url.is_none() {
                    return Err(CellControlError::InvalidArgument(format!(
                        "{CELL_POOL_DATABASE_URL_ENV} is required when {CELL_ROLE_ENV}=execution"
                    )));
                }
                if cell_control_client.is_none() {
                    return Err(CellControlError::InvalidArgument(format!(
                        "{CELL_CONTROL_URL_ENV}, {CELL_CONTROL_CA_FILE_ENV}, \
                         {CELL_CONTROL_CERT_FILE_ENV}, and {CELL_CONTROL_KEY_FILE_ENV} \
                         are required when {CELL_ROLE_ENV}=execution"
                    )));
                }
                if cell_control_server.is_some() {
                    return Err(CellControlError::InvalidArgument(format!(
                        "{CELL_CONTROL_SERVER_CERT_FILE_ENV} cannot be enabled when \
                         {CELL_ROLE_ENV}=execution"
                    )));
                }
                if !remote_cells.is_empty() {
                    return Err(CellControlError::InvalidArgument(format!(
                        "{REMOTE_CELLS_JSON_ENV} cannot be set when {CELL_ROLE_ENV}=execution"
                    )));
                }
            }
            CellRole::Primary => {
                if cell_dispatch_server.is_some() {
                    return Err(CellControlError::InvalidArgument(format!(
                        "{CELL_DISPATCH_SERVER_CERT_FILE_ENV} is only valid when \
                         {CELL_ROLE_ENV}=execution"
                    )));
                }
            }
        }

        Ok(Self {
            cell_id,
            role,
            cell_pool_database_url,
            cell_control_client,
            cell_control_server,
            remote_cells,
            cell_dispatch_server,
        })
    }

    /// Deterministic Postgres advisory-lock key for leader election.
    ///
    /// Primary mode preserves [`PRIMARY_ADVISORY_LOCK_ID`] for seamless rolling
    /// upgrades; execution cells derive a cell-scoped key so they never collide
    /// with EU or another cell.
    pub fn advisory_lock_id(&self) -> i64 {
        advisory_lock_id_for_cell(&self.cell_id, self.role)
    }

    /// Filters requested worker loops according to [`Self::role`].
    ///
    /// Primary mode runs all requested loops. Execution mode allows only
    /// cell-local loops ([`EXECUTION_CELL_ALLOWED_LOOPS`]) and disables global
    /// EU-only loops (`env-reconciler`, `sandbox-liveness`, `billing-session`,
    /// `credential-relay`, `abandoned-leases`, `audit-log`, `automations`).
    pub fn filter_worker_loops(&self, requested: &[String]) -> (Vec<String>, Vec<String>) {
        match self.role {
            CellRole::Primary => (requested.to_vec(), Vec::new()),
            CellRole::Execution => {
                let mut allowed = Vec::new();
                let mut disabled = Vec::new();
                for name in requested {
                    if EXECUTION_CELL_ALLOWED_LOOPS.contains(&name.as_str()) {
                        allowed.push(name.clone());
                    } else {
                        disabled.push(name.clone());
                    }
                }
                (allowed, disabled)
            }
        }
    }
}

/// Computes the Postgres advisory lock ID for `(cell_id, role)`.
pub fn advisory_lock_id_for_cell(cell_id: &CellId, role: CellRole) -> i64 {
    match role {
        CellRole::Primary => PRIMARY_ADVISORY_LOCK_ID,
        CellRole::Execution => {
            let mut hasher = Sha256::new();
            hasher.update(b"codewire-cell-leader:");
            hasher.update(cell_id.as_str().as_bytes());
            let digest = hasher.finalize();
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&digest[..8]);
            let derived = i64::from_be_bytes(bytes);
            if derived == PRIMARY_ADVISORY_LOCK_ID {
                derived.wrapping_add(1)
            } else {
                derived
            }
        }
    }
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|raw| raw.trim().to_owned())
        .filter(|trimmed| !trimmed.is_empty())
}

fn parse_port(raw: Option<String>, env_name: &str, default: u16) -> Result<u16, CellControlError> {
    let Some(raw) = non_empty(raw) else {
        return Ok(default);
    };
    raw.parse::<u16>()
        .ok()
        .filter(|&port| port > 0)
        .ok_or_else(|| {
            CellControlError::InvalidArgument(format!(
                "{env_name} must be a valid TCP port between 1 and 65535"
            ))
        })
}

fn validate_mtls_client_paths(
    ca: &Path,
    cert: &Path,
    key: &Path,
    label: &str,
) -> Result<(), CellControlError> {
    if !ca.is_absolute() || !cert.is_absolute() || !key.is_absolute() || cert == key {
        return Err(CellControlError::InvalidArgument(format!(
            "{label} mTLS files must be distinct absolute paths"
        )));
    }
    Ok(())
}

fn validate_mtls_server_paths(
    cert: &Path,
    key: &Path,
    client_ca: &Path,
    label: &str,
) -> Result<(), CellControlError> {
    if !cert.is_absolute() || !key.is_absolute() || !client_ca.is_absolute() || cert == key {
        return Err(CellControlError::InvalidArgument(format!(
            "{label} server TLS files must be distinct absolute paths"
        )));
    }
    Ok(())
}

fn validate_https_origin(origin: &str, env_name: &str) -> Result<(), CellControlError> {
    let uri: axum::http::Uri = origin.parse().map_err(|_| {
        CellControlError::InvalidArgument(format!("{env_name} must be a valid https origin URI"))
    })?;
    if uri.scheme_str() != Some("https") || uri.authority().is_none() {
        return Err(CellControlError::InvalidArgument(format!(
            "{env_name} must use https:// with an explicit host"
        )));
    }
    Ok(())
}

fn parse_cell_control_client(
    getenv: &impl Fn(&str) -> Option<String>,
) -> Result<Option<CellControlClientConfig>, CellControlError> {
    let origin = non_empty(getenv(CELL_CONTROL_URL_ENV));
    let ca = non_empty(getenv(CELL_CONTROL_CA_FILE_ENV)).map(PathBuf::from);
    let cert = non_empty(getenv(CELL_CONTROL_CERT_FILE_ENV)).map(PathBuf::from);
    let key = non_empty(getenv(CELL_CONTROL_KEY_FILE_ENV)).map(PathBuf::from);
    match (origin, ca, cert, key) {
        (None, None, None, None) => Ok(None),
        (Some(origin), Some(ca_roots), Some(client_cert), Some(client_key)) => {
            validate_https_origin(&origin, CELL_CONTROL_URL_ENV)?;
            validate_mtls_client_paths(&ca_roots, &client_cert, &client_key, "cell-control")?;
            Ok(Some(CellControlClientConfig {
                origin,
                ca_roots,
                client_cert,
                client_key,
                timeout: DEFAULT_CELL_CONTROL_TIMEOUT,
            }))
        }
        _ => Err(CellControlError::InvalidArgument(format!(
            "{CELL_CONTROL_URL_ENV}, {CELL_CONTROL_CA_FILE_ENV}, {CELL_CONTROL_CERT_FILE_ENV}, \
             and {CELL_CONTROL_KEY_FILE_ENV} must be set together"
        ))),
    }
}

fn parse_cell_control_server(
    getenv: &impl Fn(&str) -> Option<String>,
) -> Result<Option<CellControlServerConfig>, CellControlError> {
    let cert = non_empty(getenv(CELL_CONTROL_SERVER_CERT_FILE_ENV)).map(PathBuf::from);
    let key = non_empty(getenv(CELL_CONTROL_SERVER_KEY_FILE_ENV)).map(PathBuf::from);
    let client_ca = non_empty(getenv(CELL_CONTROL_CLIENT_CA_FILE_ENV)).map(PathBuf::from);
    let allowed_raw = non_empty(getenv(CELL_CONTROL_ALLOWED_CELLS_ENV));
    let dns_suffix = non_empty(getenv(CELL_CONTROL_DNS_SUFFIX_ENV));

    match (cert, key, client_ca) {
        (None, None, None) => Ok(None),
        (Some(cert_file), Some(key_file), Some(client_ca_file)) => {
            validate_mtls_server_paths(&cert_file, &key_file, &client_ca_file, "cell-control")?;
            let port = parse_port(
                getenv(CELL_CONTROL_LISTEN_PORT_ENV),
                CELL_CONTROL_LISTEN_PORT_ENV,
                DEFAULT_CELL_CONTROL_LISTEN_PORT,
            )?;
            let allowed_identities =
                parse_allowed_cell_identities(allowed_raw.as_deref(), dns_suffix.as_deref())?;
            Ok(Some(CellControlServerConfig {
                port,
                cert_file,
                key_file,
                client_ca_file,
                allowed_identities,
            }))
        }
        _ => Err(CellControlError::InvalidArgument(format!(
            "{CELL_CONTROL_SERVER_CERT_FILE_ENV}, {CELL_CONTROL_SERVER_KEY_FILE_ENV}, and \
             {CELL_CONTROL_CLIENT_CA_FILE_ENV} must be set together"
        ))),
    }
}

/// Parses `CODEWIRE_CELL_CONTROL_ALLOWED_CELLS` in either explicit
/// `cell_id=dns_san,cell_id2=dns_san2` form or `cell_id1,cell_id2` form paired
/// with `CODEWIRE_CELL_CONTROL_DNS_SUFFIX`.
fn parse_allowed_cell_identities(
    raw: Option<&str>,
    dns_suffix: Option<&str>,
) -> Result<Vec<(String, CellId)>, CellControlError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Err(CellControlError::InvalidArgument(format!(
            "{CELL_CONTROL_ALLOWED_CELLS_ENV} must list at least one allowed execution cell"
        )));
    };
    let mut entries = Vec::new();
    for item in raw
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        if let Some((raw_cell, raw_dns)) = item.split_once('=') {
            let cell_id = CellId::parse(raw_cell)?;
            let dns = raw_dns.trim().to_owned();
            if dns.is_empty() {
                return Err(CellControlError::InvalidArgument(format!(
                    "empty DNS SAN for cell '{}' in {CELL_CONTROL_ALLOWED_CELLS_ENV}",
                    cell_id.as_str()
                )));
            }
            entries.push((dns, cell_id));
        } else {
            let cell_id = CellId::parse(item)?;
            let suffix = dns_suffix
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    CellControlError::InvalidArgument(format!(
                        "{CELL_CONTROL_DNS_SUFFIX_ENV} is required when \
                         {CELL_CONTROL_ALLOWED_CELLS_ENV} omits '=dns_san'"
                    ))
                })?;
            entries.push((format!("{}.{suffix}", cell_id.as_str()), cell_id));
        }
    }
    if entries.is_empty() {
        return Err(CellControlError::InvalidArgument(format!(
            "{CELL_CONTROL_ALLOWED_CELLS_ENV} must list at least one allowed execution cell"
        )));
    }
    Ok(entries)
}

#[derive(Debug, Deserialize)]
struct RemoteCellJsonEntry {
    cell_id: String,
    origin: String,
    #[serde(default)]
    ca_file: Option<String>,
    #[serde(default)]
    cert_file: Option<String>,
    #[serde(default)]
    key_file: Option<String>,
}

fn parse_remote_cells(
    getenv: &impl Fn(&str) -> Option<String>,
    local_cell_id: &CellId,
) -> Result<BTreeMap<CellId, RemoteCellDispatchConfig>, CellControlError> {
    let Some(raw) = non_empty(getenv(REMOTE_CELLS_JSON_ENV)) else {
        return Ok(BTreeMap::new());
    };
    let entries: Vec<RemoteCellJsonEntry> = serde_json::from_str(&raw).map_err(|error| {
        CellControlError::InvalidArgument(format!("invalid {REMOTE_CELLS_JSON_ENV}: {error}"))
    })?;
    let default_ca = non_empty(getenv(CELL_DISPATCH_CA_FILE_ENV)).map(PathBuf::from);
    let default_cert = non_empty(getenv(CELL_DISPATCH_CERT_FILE_ENV)).map(PathBuf::from);
    let default_key = non_empty(getenv(CELL_DISPATCH_KEY_FILE_ENV)).map(PathBuf::from);

    let mut map = BTreeMap::new();
    for entry in entries {
        let cell_id = CellId::parse(&entry.cell_id)?;
        if &cell_id == local_cell_id {
            return Err(CellControlError::InvalidArgument(format!(
                "{REMOTE_CELLS_JSON_ENV} must not list local cell '{}'",
                local_cell_id.as_str()
            )));
        }
        let origin = entry.origin.trim().to_owned();
        validate_https_origin(&origin, REMOTE_CELLS_JSON_ENV)?;
        let ca_roots = non_empty(entry.ca_file)
            .map(PathBuf::from)
            .or_else(|| default_ca.clone())
            .ok_or_else(|| {
                CellControlError::InvalidArgument(format!(
                    "missing ca_file / {CELL_DISPATCH_CA_FILE_ENV} for remote cell '{}'",
                    cell_id.as_str()
                ))
            })?;
        let client_cert = non_empty(entry.cert_file)
            .map(PathBuf::from)
            .or_else(|| default_cert.clone())
            .ok_or_else(|| {
                CellControlError::InvalidArgument(format!(
                    "missing cert_file / {CELL_DISPATCH_CERT_FILE_ENV} for remote cell '{}'",
                    cell_id.as_str()
                ))
            })?;
        let client_key = non_empty(entry.key_file)
            .map(PathBuf::from)
            .or_else(|| default_key.clone())
            .ok_or_else(|| {
                CellControlError::InvalidArgument(format!(
                    "missing key_file / {CELL_DISPATCH_KEY_FILE_ENV} for remote cell '{}'",
                    cell_id.as_str()
                ))
            })?;
        validate_mtls_client_paths(&ca_roots, &client_cert, &client_key, "cell-dispatch")?;
        if map
            .insert(
                cell_id.clone(),
                RemoteCellDispatchConfig {
                    cell_id: cell_id.clone(),
                    origin,
                    ca_roots,
                    client_cert,
                    client_key,
                    timeout: DEFAULT_CELL_CONTROL_TIMEOUT,
                },
            )
            .is_some()
        {
            return Err(CellControlError::InvalidArgument(format!(
                "duplicate remote cell '{}' in {REMOTE_CELLS_JSON_ENV}",
                cell_id.as_str()
            )));
        }
    }
    Ok(map)
}

fn parse_cell_dispatch_server(
    getenv: &impl Fn(&str) -> Option<String>,
) -> Result<Option<CellDispatchServerConfig>, CellControlError> {
    let cert = non_empty(getenv(CELL_DISPATCH_SERVER_CERT_FILE_ENV)).map(PathBuf::from);
    let key = non_empty(getenv(CELL_DISPATCH_SERVER_KEY_FILE_ENV)).map(PathBuf::from);
    let client_ca = non_empty(getenv(CELL_DISPATCH_CLIENT_CA_FILE_ENV)).map(PathBuf::from);
    match (cert, key, client_ca) {
        (None, None, None) => Ok(None),
        (Some(cert_file), Some(key_file), Some(client_ca_file)) => {
            validate_mtls_server_paths(&cert_file, &key_file, &client_ca_file, "cell-dispatch")?;
            let port = parse_port(
                getenv(CELL_DISPATCH_LISTEN_PORT_ENV),
                CELL_DISPATCH_LISTEN_PORT_ENV,
                DEFAULT_CELL_DISPATCH_LISTEN_PORT,
            )?;
            let allowed_primary_dns: Vec<String> =
                non_empty(getenv(CELL_DISPATCH_ALLOWED_PRIMARY_DNS_ENV))
                    .map(|raw| {
                        raw.split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
            if allowed_primary_dns.is_empty() {
                return Err(CellControlError::InvalidArgument(format!(
                    "{CELL_DISPATCH_ALLOWED_PRIMARY_DNS_ENV} must list at least one authorized primary DNS SAN"
                )));
            }
            Ok(Some(CellDispatchServerConfig {
                port,
                cert_file,
                key_file,
                client_ca_file,
                allowed_primary_dns,
            }))
        }
        _ => Err(CellControlError::InvalidArgument(format!(
            "{CELL_DISPATCH_SERVER_CERT_FILE_ENV}, {CELL_DISPATCH_SERVER_KEY_FILE_ENV}, and \
             {CELL_DISPATCH_CLIENT_CA_FILE_ENV} must be set together"
        ))),
    }
}
