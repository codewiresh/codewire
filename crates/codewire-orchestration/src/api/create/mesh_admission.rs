//! Server-side Mesh network admission for `CreateEnvironment` and
//! `ForkEnvironment` (#5639).
//!
//! When `CODEWIRE_MESH_INTERNAL_URL` and `CODEWIRE_MESH_INTERNAL_TLS_ROOTS_FILE`
//! are configured and a create names a hosted Mesh network, orchestration calls
//! Mesh's `ListMeshNetworks` as the caller before writing any environment,
//! attachment, idempotency, rate-limit, or runtime state.
//!
//! Security boundary:
//! - Exactly one presented credential (either the `codewire_session` cookie or
//!   the `Authorization` header) is forwarded on a single `ListMeshNetworks`
//!   call.
//! - The call uses `ConnectOriginTransport::for_origin`, which enforces the
//!   configured `https` origin, verifies against the mounted internal TLS roots
//!   (reread per call), and never follows redirects.
//! - Presented credentials are always redacted in `Debug` output and never
//!   written to logs, spans, or errors.

use std::fmt;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use codewire_proto::codewire::v1::{ListMeshNetworksRequest, MeshNetworkServiceClient};
use codewire_server_core::auth::SESSION_COOKIE_NAME;
use codewire_server_core::{AppError, AppResult};
use codewire_tls::ConnectOriginTransport;
use connectrpc::ErrorCode;
use connectrpc::client::{CallOptions, ClientConfig};
use thiserror::Error;

use crate::api::environments::coded;

/// Cluster-internal HTTPS origin of the hosted Mesh service.
pub const MESH_INTERNAL_URL_ENV: &str = "CODEWIRE_MESH_INTERNAL_URL";

/// Absolute path to the PEM root bundle verifying [`MESH_INTERNAL_URL_ENV`].
pub const MESH_INTERNAL_TLS_ROOTS_FILE_ENV: &str = "CODEWIRE_MESH_INTERNAL_TLS_ROOTS_FILE";

/// Upper bound on waiting for Mesh's `ListMeshNetworks` response during create
/// admission.
const MESH_ADMISSION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MeshAdmissionConfigError {
    #[error("{MESH_INTERNAL_URL_ENV} and {MESH_INTERNAL_TLS_ROOTS_FILE_ENV} must be set together")]
    IncompleteTlsConfig,
    #[error(
        "{MESH_INTERNAL_URL_ENV} must be an exact https origin and {MESH_INTERNAL_TLS_ROOTS_FILE_ENV} must be an absolute file path"
    )]
    InvalidTlsOrigin,
}

/// Configured client for checking caller Mesh network membership before
/// allocating environment or runtime state.
#[derive(Clone)]
pub struct MeshNetworkAdmissionClient {
    url: String,
    tls_roots: PathBuf,
    timeout: Duration,
}

impl fmt::Debug for MeshNetworkAdmissionClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MeshNetworkAdmissionClient")
            .field("url", &self.url)
            .field("tls_roots", &self.tls_roots)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl MeshNetworkAdmissionClient {
    /// Reads `CODEWIRE_MESH_INTERNAL_URL` and
    /// `CODEWIRE_MESH_INTERNAL_TLS_ROOTS_FILE` from the process environment.
    ///
    /// Returns `Ok(None)` when both are unset or blank, leaving the check off
    /// until deploy enables the in-cluster route. Fails closed if only one is
    /// set or if the origin/roots fail validation.
    pub fn from_env() -> Result<Option<Self>, MeshAdmissionConfigError> {
        Self::from_values(
            std::env::var(MESH_INTERNAL_URL_ENV).ok().as_deref(),
            std::env::var(MESH_INTERNAL_TLS_ROOTS_FILE_ENV)
                .ok()
                .as_deref(),
        )
    }

    pub fn from_values(
        url: Option<&str>,
        tls_roots_file: Option<&str>,
    ) -> Result<Option<Self>, MeshAdmissionConfigError> {
        let url = trim_non_empty(url);
        let tls_roots_file = trim_non_empty(tls_roots_file).map(PathBuf::from);
        match (url, tls_roots_file) {
            (None, None) => Ok(None),
            (Some(_), None) | (None, Some(_)) => Err(MeshAdmissionConfigError::IncompleteTlsConfig),
            (Some(url), Some(tls_roots)) => {
                // Validate exact https origin and absolute roots path at
                // startup so misconfiguration fails fast rather than at create.
                ConnectOriginTransport::for_origin(&url, &tls_roots)
                    .map_err(|_| MeshAdmissionConfigError::InvalidTlsOrigin)?;
                url.parse::<Uri>()
                    .map_err(|_| MeshAdmissionConfigError::InvalidTlsOrigin)?;
                Ok(Some(Self {
                    url,
                    tls_roots,
                    timeout: MESH_ADMISSION_TIMEOUT,
                }))
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(url: &str, tls_roots: &Path) -> Self {
        Self::for_test_with_timeout(url, tls_roots, MESH_ADMISSION_TIMEOUT)
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_timeout(url: &str, tls_roots: &Path, timeout: Duration) -> Self {
        let mut client = Self::from_values(Some(url), tls_roots.to_str())
            .expect("test MeshNetworkAdmissionClient config must be valid")
            .expect("test MeshNetworkAdmissionClient must be present");
        client.timeout = timeout;
        client
    }

    /// Verifies that `network_id` exists in `org_id` and that the caller
    /// represented by `credential` is a member of it.
    pub async fn verify_network_membership(
        &self,
        org_id: &str,
        network_id: &str,
        credential: PresentedMeshCredential,
    ) -> AppResult<()> {
        let uri = self.url.parse::<Uri>().map_err(|_| mesh_unavailable())?;
        let transport = ConnectOriginTransport::for_origin(&self.url, &self.tls_roots)
            .map_err(|_| mesh_unavailable())?;
        let config = ClientConfig::new(uri).with_default_timeout(self.timeout);
        let client = MeshNetworkServiceClient::new(transport, config);
        let options = call_options(credential)?;

        let call = client.list_mesh_networks_with_options(
            ListMeshNetworksRequest {
                org_id: org_id.to_owned(),
                ..Default::default()
            },
            options,
        );
        let response = match tokio::time::timeout(self.timeout, call).await {
            Ok(Ok(response)) => response.into_owned(),
            Ok(Err(error)) => return Err(map_mesh_rpc_error(&error)),
            Err(_elapsed) => {
                tracing::warn!(
                    org_id,
                    network_id,
                    timeout_ms = self.timeout.as_millis(),
                    "Mesh network admission timed out"
                );
                return Err(mesh_unavailable());
            }
        };

        if response
            .networks
            .iter()
            .any(|network| network.id == network_id)
        {
            Ok(())
        } else {
            Err(network_not_found())
        }
    }
}

/// The single product credential presented by the caller on the incoming
/// request, forwarded verbatim to Mesh's `ListMeshNetworks` and never logged.
#[derive(Clone, PartialEq, Eq)]
pub enum PresentedMeshCredential {
    Session(String),
    Authorization(String),
}

impl fmt::Debug for PresentedMeshCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(_) => formatter.write_str("PresentedMeshCredential::Session([redacted])"),
            Self::Authorization(_) => {
                formatter.write_str("PresentedMeshCredential::Authorization([redacted])")
            }
        }
    }
}

/// Extracts the single credential the caller presented on the request.
///
/// Multiple session cookies, multiple `Authorization` headers, or a mixture
/// are ambiguous and return `None`. Unrelated cookies are discarded so only
/// the session cookie value is forwarded.
pub fn extract_presented_credential(headers: &HeaderMap) -> Option<PresentedMeshCredential> {
    let sessions = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .filter_map(|cookie| {
            let cookie = cookie.trim();
            let value = cookie
                .strip_prefix(SESSION_COOKIE_NAME)?
                .strip_prefix('=')?;
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_owned())
        })
        .collect::<Vec<_>>();

    let mut authorizations = Vec::new();
    for value in headers.get_all(AUTHORIZATION) {
        let Ok(raw) = value.to_str() else {
            return None;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        authorizations.push(trimmed.to_owned());
    }

    match (sessions.as_slice(), authorizations.as_slice()) {
        ([session], []) => Some(PresentedMeshCredential::Session(session.clone())),
        ([], [authorization]) => Some(PresentedMeshCredential::Authorization(
            authorization.clone(),
        )),
        _ => None,
    }
}

/// Runs server-side Mesh network admission when both a target `network` and an
/// internal Mesh admission client are configured.
pub(crate) async fn admit_mesh_network(
    client: Option<&MeshNetworkAdmissionClient>,
    org_id: &str,
    network: Option<&str>,
    credential: Option<PresentedMeshCredential>,
) -> AppResult<()> {
    let (Some(client), Some(network)) = (client, network) else {
        return Ok(());
    };
    let Some(credential) = credential else {
        tracing::warn!(
            org_id,
            network_id = network,
            "Mesh network admission refused: request had no forwardable caller credential"
        );
        return Err(mesh_unavailable());
    };
    client
        .verify_network_membership(org_id, network, credential)
        .await
}

fn call_options(credential: PresentedMeshCredential) -> AppResult<CallOptions> {
    let (header_name, raw_value) = match credential {
        PresentedMeshCredential::Session(session) => {
            (COOKIE, format!("{SESSION_COOKIE_NAME}={session}"))
        }
        PresentedMeshCredential::Authorization(authorization) => (AUTHORIZATION, authorization),
    };
    let mut header_value = HeaderValue::from_str(&raw_value).map_err(|_| mesh_unavailable())?;
    header_value.set_sensitive(true);
    CallOptions::default()
        .try_with_header(header_name, header_value)
        .map_err(|_| mesh_unavailable())
}

fn map_mesh_rpc_error(error: &connectrpc::ConnectError) -> AppError {
    match error.code {
        ErrorCode::NotFound | ErrorCode::PermissionDenied => network_not_found(),
        ErrorCode::Unauthenticated => AppError::Unauthorized,
        _ => {
            tracing::warn!(
                connect_code = ?error.code,
                "Mesh network admission call failed"
            );
            mesh_unavailable()
        }
    }
}

fn network_not_found() -> AppError {
    coded(
        StatusCode::NOT_FOUND,
        "network_not_found",
        "mesh network does not exist or you are not a member of it",
    )
}

fn mesh_unavailable() -> AppError {
    coded(
        StatusCode::SERVICE_UNAVAILABLE,
        "mesh_unavailable",
        "mesh service is unavailable; no environment was created",
    )
}

fn trim_non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod database_tests;
