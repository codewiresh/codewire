//! HTTP/TLS client for the narrowly scoped `linstor-replica-sync` boundary
//! (`infra#3452`, `codewire#8021`, `codewire#8022`).
//!
//! Authenticates with a kubelet-rotated projected ServiceAccount token
//! (`audience: linstor-replica-sync`), pins TLS verification strictly to the
//! dedicated `linstor-replica-sync` CA root PEM file, and identifies volumes
//! exclusively by Kubernetes `(namespace, pvc_name, node)`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::SharedStorageReplicaSyncClient;
use super::storage_sync::{
    BoxFuture, DualPrimaryLease, MAX_DUAL_PRIMARY_TTL, ReplicaSyncState, StorageReplicaSyncClient,
    StorageSyncError,
};

/// Base HTTPS URL of the scoped replica-sync service
/// (e.g. `https://linstor-replica-sync.piraeus-datastore.svc:8443`).
pub const STORAGE_REPLICA_SYNC_URL_ENV: &str = "CODEWIRE_STORAGE_REPLICA_SYNC_URL";
/// Path to the PEM-encoded public CA root certificate(s) for the replica-sync
/// service (never a private key).
pub const STORAGE_REPLICA_SYNC_CA_FILE_ENV: &str = "CODEWIRE_STORAGE_REPLICA_SYNC_CA_FILE";
/// Path to the kubelet-projected ServiceAccount token file with audience
/// `linstor-replica-sync`.
pub const STORAGE_REPLICA_SYNC_TOKEN_FILE_ENV: &str = "CODEWIRE_STORAGE_REPLICA_SYNC_TOKEN_FILE";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ERROR_BODY_BYTES: usize = 4096;

/// Startup configuration errors for [`HttpStorageReplicaSyncClient`].
#[derive(Debug, Error)]
pub enum StorageSyncConfigError {
    #[error(
        "{STORAGE_REPLICA_SYNC_URL_ENV}, {STORAGE_REPLICA_SYNC_CA_FILE_ENV}, and \
         {STORAGE_REPLICA_SYNC_TOKEN_FILE_ENV} must be set together"
    )]
    PartialConfig,
    #[error("invalid {STORAGE_REPLICA_SYNC_URL_ENV}: {0}")]
    InvalidUrl(String),
    #[error("failed to read CA certificate file {path}: {source}")]
    ReadCaFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid CA certificate PEM in {path}: {detail}")]
    InvalidCaPem { path: PathBuf, detail: String },
    #[error("failed to read projected token file {path}: {source}")]
    ReadTokenFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("projected token file {path} is empty")]
    EmptyTokenFile { path: PathBuf },
    #[error("failed to construct HTTP client: {0}")]
    BuildHttpClient(String),
}

/// Configuration for [`HttpStorageReplicaSyncClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpStorageReplicaSyncConfig {
    pub base_url: String,
    pub ca_cert_file: PathBuf,
    pub token_file: PathBuf,
}

impl HttpStorageReplicaSyncConfig {
    /// Load configuration from environment variables.
    ///
    /// Returns `Ok(None)` when all three environment variables are unset or
    /// blank, and fails closed with [`StorageSyncConfigError::PartialConfig`]
    /// if only a subset is set.
    pub fn from_env() -> Result<Option<Self>, StorageSyncConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub(crate) fn from_lookup<F>(mut lookup: F) -> Result<Option<Self>, StorageSyncConfigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let read = |val: Option<String>| val.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let url = read(lookup(STORAGE_REPLICA_SYNC_URL_ENV));
        let ca = read(lookup(STORAGE_REPLICA_SYNC_CA_FILE_ENV));
        let token = read(lookup(STORAGE_REPLICA_SYNC_TOKEN_FILE_ENV));

        match (url, ca, token) {
            (None, None, None) => Ok(None),
            (Some(base_url), Some(ca_cert_file), Some(token_file)) => {
                let normalized = validate_https_base_url(&base_url)?;
                Ok(Some(Self {
                    base_url: normalized,
                    ca_cert_file: PathBuf::from(ca_cert_file),
                    token_file: PathBuf::from(token_file),
                }))
            }
            _ => Err(StorageSyncConfigError::PartialConfig),
        }
    }
}

fn validate_https_base_url(raw: &str) -> Result<String, StorageSyncConfigError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.starts_with("https://") {
        return Err(StorageSyncConfigError::InvalidUrl(
            "base URL must use https://".to_owned(),
        ));
    }
    let rest = &trimmed["https://".len()..];
    if rest.is_empty() || rest.contains('?') || rest.contains('#') {
        return Err(StorageSyncConfigError::InvalidUrl(
            "base URL must contain a host without query or fragment".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_k8s_segment(label: &str, value: &str) -> Result<(), StorageSyncError> {
    let valid = !value.is_empty()
        && value.len() <= 253
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    if !valid {
        return Err(StorageSyncError::InvalidInput(format!(
            "invalid {label}: {value:?}"
        )));
    }
    Ok(())
}

/// Live HTTP/TLS implementation of [`StorageReplicaSyncClient`].
#[derive(Debug, Clone)]
pub struct HttpStorageReplicaSyncClient {
    base_url: String,
    token_file: PathBuf,
    http: reqwest::Client,
}

impl HttpStorageReplicaSyncClient {
    /// Construct a client from environment variables, returning `Ok(None)` when
    /// unconfigured.
    pub fn from_env() -> Result<Option<SharedStorageReplicaSyncClient>, StorageSyncConfigError> {
        let Some(cfg) = HttpStorageReplicaSyncConfig::from_env()? else {
            return Ok(None);
        };
        let client = Self::new(cfg)?;
        Ok(Some(Arc::new(client)))
    }

    /// Construct a TLS-pinned client from [`HttpStorageReplicaSyncConfig`].
    pub fn new(config: HttpStorageReplicaSyncConfig) -> Result<Self, StorageSyncConfigError> {
        let base_url = validate_https_base_url(&config.base_url)?;
        let ca_pem = std::fs::read(&config.ca_cert_file).map_err(|source| {
            StorageSyncConfigError::ReadCaFile {
                path: config.ca_cert_file.clone(),
                source,
            }
        })?;
        let certs = reqwest::Certificate::from_pem_bundle(&ca_pem).map_err(|err| {
            StorageSyncConfigError::InvalidCaPem {
                path: config.ca_cert_file.clone(),
                detail: err.to_string(),
            }
        })?;
        if certs.is_empty() {
            return Err(StorageSyncConfigError::InvalidCaPem {
                path: config.ca_cert_file.clone(),
                detail: "no PEM certificates found".to_owned(),
            });
        }

        // Verify the projected token file is readable at startup without
        // holding its bytes in memory (each request reads fresh bytes so
        // kubelet token rotation takes effect immediately).
        let initial_token = std::fs::read_to_string(&config.token_file).map_err(|source| {
            StorageSyncConfigError::ReadTokenFile {
                path: config.token_file.clone(),
                source,
            }
        })?;
        if initial_token.trim().is_empty() {
            return Err(StorageSyncConfigError::EmptyTokenFile {
                path: config.token_file.clone(),
            });
        }

        let mut builder = reqwest::Client::builder()
            .tls_built_in_root_certs(false)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
        let http = builder
            .build()
            .map_err(|err| StorageSyncConfigError::BuildHttpClient(err.to_string()))?;

        Ok(Self {
            base_url,
            token_file: config.token_file,
            http,
        })
    }

    #[cfg(test)]
    fn new_for_loopback_test(base_url: String, token_file: PathBuf) -> Self {
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("loopback test reqwest client");
        Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            token_file,
            http,
        }
    }

    async fn read_bearer_token(&self) -> Result<String, StorageSyncError> {
        read_token_file(&self.token_file).await
    }

    async fn add_replica_inner(
        &self,
        namespace: &str,
        pvc_name: &str,
        target_node: &str,
    ) -> Result<(), StorageSyncError> {
        validate_k8s_segment("namespace", namespace)?;
        validate_k8s_segment("pvc_name", pvc_name)?;
        validate_k8s_segment("target_node", target_node)?;

        let token = self.read_bearer_token().await?;
        let url = format!(
            "{}/v1/namespaces/{namespace}/pvcs/{pvc_name}/replicas",
            self.base_url
        );
        let resp = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&AddReplicaRequest { target_node })
            .send()
            .await
            .map_err(|err| StorageSyncError::Transport(format!("add_replica request: {err}")))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        Err(classify_error_response("add_replica", status, resp).await)
    }

    async fn replica_state_inner(
        &self,
        namespace: &str,
        pvc_name: &str,
        node: &str,
    ) -> Result<ReplicaSyncState, StorageSyncError> {
        validate_k8s_segment("namespace", namespace)?;
        validate_k8s_segment("pvc_name", pvc_name)?;
        validate_k8s_segment("node", node)?;

        let token = self.read_bearer_token().await?;
        let url = format!(
            "{}/v1/namespaces/{namespace}/pvcs/{pvc_name}/replicas",
            self.base_url
        );
        let resp = self
            .http
            .get(url)
            .query(&[("target_node", node)])
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| StorageSyncError::Transport(format!("replica_state request: {err}")))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(classify_error_response("replica_state", status, resp).await);
        }
        let body: ReplicaStatusResponse = resp.json().await.map_err(|err| {
            StorageSyncError::Transport(format!("decode replica_state response: {err}"))
        })?;
        Ok(map_replica_status(&body, node))
    }

    async fn remove_replica_inner(
        &self,
        namespace: &str,
        pvc_name: &str,
        node: &str,
    ) -> Result<(), StorageSyncError> {
        validate_k8s_segment("namespace", namespace)?;
        validate_k8s_segment("pvc_name", pvc_name)?;
        validate_k8s_segment("node", node)?;

        let token = self.read_bearer_token().await?;
        let url = format!(
            "{}/v1/namespaces/{namespace}/pvcs/{pvc_name}/replicas/{node}",
            self.base_url
        );
        let resp = self
            .http
            .delete(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| StorageSyncError::Transport(format!("remove_replica request: {err}")))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        Err(classify_error_response("remove_replica", status, resp).await)
    }

    async fn enable_dual_primary_inner(
        &self,
        namespace: &str,
        pvc_name: &str,
        operation_generation: u64,
        ttl: Duration,
    ) -> Result<DualPrimaryLease, StorageSyncError> {
        validate_k8s_segment("namespace", namespace)?;
        validate_k8s_segment("pvc_name", pvc_name)?;
        if operation_generation == 0 {
            return Err(StorageSyncError::InvalidInput(
                "operation_generation must be >= 1".to_owned(),
            ));
        }
        let ttl_seconds = ttl.as_secs();
        if ttl.is_zero() || ttl > MAX_DUAL_PRIMARY_TTL || ttl_seconds == 0 {
            return Err(StorageSyncError::InvalidInput(format!(
                "dual-primary TTL must be between 1s and {}s",
                MAX_DUAL_PRIMARY_TTL.as_secs()
            )));
        }

        let token = self.read_bearer_token().await?;
        let url = format!(
            "{}/v1/namespaces/{namespace}/pvcs/{pvc_name}/dual-primary",
            self.base_url
        );
        let resp = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&EnableDualPrimaryRequest {
                operation_generation,
                ttl_seconds,
            })
            .send()
            .await
            .map_err(|err| {
                StorageSyncError::Transport(format!("enable_dual_primary request: {err}"))
            })?;

        let status = resp.status();
        if !status.is_success() {
            return Err(classify_error_response("enable_dual_primary", status, resp).await);
        }
        let body: EnableDualPrimaryResponse = resp.json().await.map_err(|err| {
            StorageSyncError::Transport(format!("decode enable_dual_primary response: {err}"))
        })?;
        if !body.dual_primary_enabled {
            return Err(StorageSyncError::Transport(
                "enable_dual_primary returned dual_primary_enabled=false".to_owned(),
            ));
        }
        let expires_at = codewire_orchestration_core::time_util::from_unix_timestamp_parts(
            body.expires_at_unix_secs,
            0,
        )
        .ok_or_else(|| {
            StorageSyncError::Transport(format!(
                "invalid expires_at_unix_secs {} in enable_dual_primary response",
                body.expires_at_unix_secs
            ))
        })?;
        Ok(DualPrimaryLease {
            namespace: namespace.to_owned(),
            pvc_name: pvc_name.to_owned(),
            operation_generation,
            expires_at,
        })
    }

    async fn disable_dual_primary_inner(
        &self,
        namespace: &str,
        pvc_name: &str,
        operation_generation: u64,
    ) -> Result<(), StorageSyncError> {
        validate_k8s_segment("namespace", namespace)?;
        validate_k8s_segment("pvc_name", pvc_name)?;
        if operation_generation == 0 {
            return Err(StorageSyncError::InvalidInput(
                "operation_generation must be >= 1".to_owned(),
            ));
        }

        let token = self.read_bearer_token().await?;
        let url = format!(
            "{}/v1/namespaces/{namespace}/pvcs/{pvc_name}/dual-primary",
            self.base_url
        );
        let resp = self
            .http
            .delete(url)
            .query(&[("operation_generation", operation_generation.to_string())])
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| {
                StorageSyncError::Transport(format!("disable_dual_primary request: {err}"))
            })?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        Err(classify_error_response("disable_dual_primary", status, resp).await)
    }

    async fn reconcile_expired_dual_primaries_inner(&self) -> Result<usize, StorageSyncError> {
        let token = self.read_bearer_token().await?;
        let url = format!("{}/v1/dual-primary/reconcile", self.base_url);
        let resp = self
            .http
            .post(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|err| {
                StorageSyncError::Transport(format!(
                    "reconcile_expired_dual_primaries request: {err}"
                ))
            })?;

        let status = resp.status();
        if !status.is_success() {
            return Err(
                classify_error_response("reconcile_expired_dual_primaries", status, resp).await,
            );
        }
        let body: ReconcileDualPrimaryResponse = resp.json().await.map_err(|err| {
            StorageSyncError::Transport(format!(
                "decode reconcile_expired_dual_primaries response: {err}"
            ))
        })?;
        Ok(body.reconciled)
    }
}

impl StorageReplicaSyncClient for HttpStorageReplicaSyncClient {
    fn add_replica<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        target_node: &'a str,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        Box::pin(self.add_replica_inner(namespace, pvc_name, target_node))
    }

    fn replica_state<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        node: &'a str,
    ) -> BoxFuture<'a, Result<ReplicaSyncState, StorageSyncError>> {
        Box::pin(self.replica_state_inner(namespace, pvc_name, node))
    }

    fn remove_replica<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        node: &'a str,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        Box::pin(self.remove_replica_inner(namespace, pvc_name, node))
    }

    fn enable_dual_primary<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        operation_generation: u64,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<DualPrimaryLease, StorageSyncError>> {
        Box::pin(self.enable_dual_primary_inner(namespace, pvc_name, operation_generation, ttl))
    }

    fn disable_dual_primary<'a>(
        &'a self,
        namespace: &'a str,
        pvc_name: &'a str,
        operation_generation: u64,
    ) -> BoxFuture<'a, Result<(), StorageSyncError>> {
        Box::pin(self.disable_dual_primary_inner(namespace, pvc_name, operation_generation))
    }

    fn reconcile_expired_dual_primaries(&self) -> BoxFuture<'_, Result<usize, StorageSyncError>> {
        Box::pin(self.reconcile_expired_dual_primaries_inner())
    }
}

async fn read_token_file(path: &Path) -> Result<String, StorageSyncError> {
    let raw = tokio::fs::read_to_string(path).await.map_err(|err| {
        StorageSyncError::Transport(format!(
            "read projected token file {}: {err}",
            path.display()
        ))
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StorageSyncError::Transport(format!(
            "projected token file {} is empty",
            path.display()
        )));
    }
    Ok(trimmed.to_owned())
}

#[derive(Debug, Serialize)]
struct AddReplicaRequest<'a> {
    target_node: &'a str,
}

#[derive(Debug, Serialize)]
struct EnableDualPrimaryRequest {
    operation_generation: u64,
    ttl_seconds: u64,
}

#[derive(Debug, Deserialize)]
struct EnableDualPrimaryResponse {
    dual_primary_enabled: bool,
    expires_at_unix_secs: i64,
}

#[derive(Debug, Deserialize)]
struct ReconcileDualPrimaryResponse {
    reconciled: usize,
}

#[derive(Debug, Deserialize)]
struct ReplicaStatusResponse {
    #[serde(default)]
    replicas: Vec<ReplicaStatusEntry>,
    #[serde(default)]
    target_up_to_date: Option<bool>,
    #[serde(default)]
    target_schedulable: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ReplicaStatusEntry {
    node: String,
    #[serde(default)]
    disk_state: String,
    #[serde(default)]
    sync_percent: Option<f64>,
    #[serde(default)]
    deleting: bool,
}

#[derive(Debug, Deserialize)]
struct ApiErrorPayload {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

fn percent_to_u8(raw: f64) -> Option<u8> {
    if !raw.is_finite() {
        return None;
    }
    let clamped = raw.clamp(0.0, 100.0).round();
    (0..=100u8).find(|&value| (f64::from(value) - clamped).abs() < 0.5)
}

fn map_replica_status(resp: &ReplicaStatusResponse, node: &str) -> ReplicaSyncState {
    let Some(entry) = resp.replicas.iter().find(|r| r.node == node) else {
        return ReplicaSyncState::Absent;
    };
    if entry.deleting {
        return ReplicaSyncState::Degraded {
            detail: "replica is deleting".to_owned(),
        };
    }
    if matches!(
        entry.disk_state.as_str(),
        "Failed" | "FailedToOpen" | "Detaching"
    ) {
        return ReplicaSyncState::Degraded {
            detail: format!("disk_state={}", entry.disk_state),
        };
    }
    // Require both DRBD UpToDate AND PV.spec.nodeAffinity inclusion
    // (`target_schedulable`) before reporting ready for cutover.
    if resp.target_up_to_date == Some(true) && resp.target_schedulable == Some(true) {
        return ReplicaSyncState::UpToDate;
    }
    ReplicaSyncState::Syncing {
        progress_percent: entry.sync_percent.and_then(percent_to_u8),
    }
}

async fn classify_error_response(
    op: &str,
    status: reqwest::StatusCode,
    resp: reqwest::Response,
) -> StorageSyncError {
    let bytes = resp.bytes().await.unwrap_or_default();
    let slice = &bytes[..bytes.len().min(MAX_ERROR_BODY_BYTES)];
    let detail = serde_json::from_slice::<ApiErrorPayload>(slice)
        .ok()
        .filter(|p| !p.code.is_empty() || !p.message.is_empty())
        .map_or_else(
            || String::from_utf8_lossy(slice).trim().to_owned(),
            |p| match (p.code.is_empty(), p.message.is_empty()) {
                (false, false) => format!("{}: {}", p.code, p.message),
                (false, true) => p.code,
                (true, false) => p.message,
                (true, true) => String::new(),
            },
        );
    let summary = if detail.is_empty() {
        format!("{op} HTTP {status}")
    } else {
        format!("{op} HTTP {status}: {detail}")
    };
    if status == reqwest::StatusCode::BAD_REQUEST {
        StorageSyncError::InvalidInput(summary)
    } else {
        StorageSyncError::Transport(summary)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method_and_path: String,
        auth_header: Option<String>,
        body: String,
    }

    async fn spawn_mock_server(
        responses: Vec<(&'static str, &'static str)>,
    ) -> (String, Arc<Mutex<Vec<RecordedRequest>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);

        tokio::spawn(async move {
            for (status_line, body) in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (head, req_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let mut lines = head.lines();
                let method_and_path = lines.next().unwrap_or_default().to_owned();
                let auth_header = lines.find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("authorization") {
                        Some(v.trim().to_owned())
                    } else {
                        None
                    }
                });
                recorded_bg.lock().unwrap().push(RecordedRequest {
                    method_and_path,
                    auth_header,
                    body: req_body.to_owned(),
                });
                let response = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        (format!("http://{addr}"), recorded)
    }

    #[test]
    fn config_from_lookup_accepts_unset_refuses_partial_and_requires_https() {
        assert!(
            HttpStorageReplicaSyncConfig::from_lookup(|_| None)
                .unwrap()
                .is_none()
        );

        let partial = HttpStorageReplicaSyncConfig::from_lookup(|k| match k {
            STORAGE_REPLICA_SYNC_URL_ENV => Some("https://sync.example:8443".to_owned()),
            _ => None,
        });
        assert!(matches!(
            partial,
            Err(StorageSyncConfigError::PartialConfig)
        ));

        let plaintext = HttpStorageReplicaSyncConfig::from_lookup(|k| match k {
            STORAGE_REPLICA_SYNC_URL_ENV => Some("http://sync.example:8443".to_owned()),
            STORAGE_REPLICA_SYNC_CA_FILE_ENV => Some("/etc/ca.crt".to_owned()),
            STORAGE_REPLICA_SYNC_TOKEN_FILE_ENV => Some("/var/run/token".to_owned()),
            _ => None,
        });
        assert!(matches!(
            plaintext,
            Err(StorageSyncConfigError::InvalidUrl(_))
        ));

        let valid = HttpStorageReplicaSyncConfig::from_lookup(|k| match k {
            STORAGE_REPLICA_SYNC_URL_ENV => {
                Some("https://linstor-replica-sync.piraeus-datastore.svc:8443/".to_owned())
            }
            STORAGE_REPLICA_SYNC_CA_FILE_ENV => Some("/etc/ca.crt".to_owned()),
            STORAGE_REPLICA_SYNC_TOKEN_FILE_ENV => Some("/var/run/token".to_owned()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            valid.base_url,
            "https://linstor-replica-sync.piraeus-datastore.svc:8443"
        );
    }

    #[test]
    fn segment_validation_rejects_traversal_and_invalid_chars() {
        assert!(validate_k8s_segment("pvc", "cw-dpool-abc-workspace").is_ok());
        assert!(validate_k8s_segment("pvc", "../other").is_err());
        assert!(validate_k8s_segment("pvc", "a/b").is_err());
        assert!(validate_k8s_segment("pvc", "BAD_UPPER").is_err());
        assert!(validate_k8s_segment("pvc", "").is_err());
    }

    #[tokio::test]
    async fn http_client_covers_add_poll_schedulable_remove_conflict_and_token_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("token");
        std::fs::write(&token_path, "token-v1\n").unwrap();

        let (base_url, recorded) = spawn_mock_server(vec![
            ("201 Created", r#"{"target_node":"worker-2"}"#),
            (
                "200 OK",
                r#"{"replicas":[{"node":"worker-2","disk_state":"SyncTarget(64.2%)","sync_percent":64.2,"deleting":false}],"target_up_to_date":false,"target_schedulable":false}"#,
            ),
            (
                "200 OK",
                r#"{"replicas":[{"node":"worker-2","disk_state":"UpToDate","sync_percent":100.0,"deleting":false}],"target_up_to_date":true,"target_schedulable":false}"#,
            ),
            (
                "200 OK",
                r#"{"replicas":[{"node":"worker-2","disk_state":"UpToDate","sync_percent":100.0,"deleting":false}],"target_up_to_date":true,"target_schedulable":true}"#,
            ),
            ("200 OK", r#"{"removed":true,"already_absent":false}"#),
            (
                "409 Conflict",
                r#"{"code":"last_healthy_replica","message":"refusing to delete last UpToDate replica"}"#,
            ),
        ])
        .await;

        let client =
            HttpStorageReplicaSyncClient::new_for_loopback_test(base_url, token_path.clone());

        client
            .add_replica("prod-sandboxes", "cw-dpool-1", "worker-2")
            .await
            .unwrap();
        assert_eq!(
            client
                .replica_state("prod-sandboxes", "cw-dpool-1", "worker-2")
                .await
                .unwrap(),
            ReplicaSyncState::Syncing {
                progress_percent: Some(64)
            }
        );
        // UpToDate but not yet in PV.spec.nodeAffinity -> stays Syncing.
        assert_eq!(
            client
                .replica_state("prod-sandboxes", "cw-dpool-1", "worker-2")
                .await
                .unwrap(),
            ReplicaSyncState::Syncing {
                progress_percent: Some(100)
            }
        );

        // Rotate projected token on disk and verify next request uses token-v2.
        std::fs::write(&token_path, "token-v2").unwrap();
        assert_eq!(
            client
                .replica_state("prod-sandboxes", "cw-dpool-1", "worker-2")
                .await
                .unwrap(),
            ReplicaSyncState::UpToDate
        );

        client
            .remove_replica("prod-sandboxes", "cw-dpool-1", "worker-1")
            .await
            .unwrap();

        let err = client
            .remove_replica("prod-sandboxes", "cw-dpool-1", "worker-2")
            .await
            .unwrap_err();
        assert!(
            matches!(err, StorageSyncError::Transport(ref msg) if msg.contains("last_healthy_replica"))
        );

        let log = recorded.lock().unwrap();
        assert_eq!(log.len(), 6);
        assert_eq!(
            log[0].method_and_path,
            "POST /v1/namespaces/prod-sandboxes/pvcs/cw-dpool-1/replicas HTTP/1.1"
        );
        assert_eq!(log[0].auth_header.as_deref(), Some("Bearer token-v1"));
        assert!(log[0].body.contains(r#""target_node":"worker-2""#));
        assert_eq!(log[3].auth_header.as_deref(), Some("Bearer token-v2"));
        assert_eq!(
            log[4].method_and_path,
            "DELETE /v1/namespaces/prod-sandboxes/pvcs/cw-dpool-1/replicas/worker-1 HTTP/1.1"
        );
    }

    #[test]
    fn map_replica_status_handles_absent_and_degraded_states() {
        let empty = ReplicaStatusResponse {
            replicas: Vec::new(),
            target_up_to_date: Some(false),
            target_schedulable: Some(false),
        };
        assert_eq!(
            map_replica_status(&empty, "worker-2"),
            ReplicaSyncState::Absent
        );

        let failed = ReplicaStatusResponse {
            replicas: vec![ReplicaStatusEntry {
                node: "worker-2".to_owned(),
                disk_state: "Failed".to_owned(),
                sync_percent: Some(0.0),
                deleting: false,
            }],
            target_up_to_date: Some(false),
            target_schedulable: Some(false),
        };
        assert!(matches!(
            map_replica_status(&failed, "worker-2"),
            ReplicaSyncState::Degraded { .. }
        ));

        let deleting = ReplicaStatusResponse {
            replicas: vec![ReplicaStatusEntry {
                node: "worker-2".to_owned(),
                disk_state: "UpToDate".to_owned(),
                sync_percent: Some(100.0),
                deleting: true,
            }],
            target_up_to_date: Some(false),
            target_schedulable: Some(false),
        };
        assert!(matches!(
            map_replica_status(&deleting, "worker-2"),
            ReplicaSyncState::Degraded { .. }
        ));
    }

    #[tokio::test]
    async fn http_client_covers_dual_primary_enable_disable_reconcile_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("token");
        std::fs::write(&token_path, "token-dual-primary\n").unwrap();

        let (base_url, recorded) = spawn_mock_server(vec![
            (
                "200 OK",
                r#"{"dual_primary_enabled":true,"expires_at_unix_secs":1766000090}"#,
            ),
            (
                "403 Forbidden",
                r#"{"error":"dual_primary_requires_block_pvc","message":"DRBD allow-two-primaries is permitted only for raw Block PVCs"}"#,
            ),
            ("200 OK", r#"{"dual_primary_enabled":false}"#),
            ("200 OK", r#"{"reconciled":2}"#),
        ])
        .await;

        let client = HttpStorageReplicaSyncClient::new_for_loopback_test(base_url, token_path);

        // Local fail-closed validation rejects zero generation and out-of-bounds TTL before network I/O.
        assert!(matches!(
            client
                .enable_dual_primary(
                    "dev-sandboxes",
                    "cw-dpool-1-workspace",
                    0,
                    Duration::from_secs(60)
                )
                .await,
            Err(StorageSyncError::InvalidInput(_))
        ));
        assert!(matches!(
            client
                .enable_dual_primary(
                    "dev-sandboxes",
                    "cw-dpool-1-workspace",
                    7,
                    Duration::from_secs(0)
                )
                .await,
            Err(StorageSyncError::InvalidInput(_))
        ));
        assert!(matches!(
            client
                .enable_dual_primary(
                    "dev-sandboxes",
                    "cw-dpool-1-workspace",
                    7,
                    Duration::from_secs(301)
                )
                .await,
            Err(StorageSyncError::InvalidInput(_))
        ));

        let lease = client
            .enable_dual_primary(
                "dev-sandboxes",
                "cw-dpool-1-workspace",
                7,
                Duration::from_secs(90),
            )
            .await
            .unwrap();
        assert_eq!(lease.namespace, "dev-sandboxes");
        assert_eq!(lease.pvc_name, "cw-dpool-1-workspace");
        assert_eq!(lease.operation_generation, 7);
        assert_eq!(lease.expires_at.unix_timestamp(), 1_766_000_090);

        let err = client
            .enable_dual_primary(
                "dev-sandboxes",
                "cw-dpool-fs-workspace",
                7,
                Duration::from_secs(90),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            StorageSyncError::Transport(ref msg) if msg.contains("403")
        ));

        client
            .disable_dual_primary("dev-sandboxes", "cw-dpool-1-workspace", 7)
            .await
            .unwrap();

        let reconciled = client.reconcile_expired_dual_primaries().await.unwrap();
        assert_eq!(reconciled, 2);

        let reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 4);
        assert_eq!(
            reqs[0].method_and_path,
            "POST /v1/namespaces/dev-sandboxes/pvcs/cw-dpool-1-workspace/dual-primary HTTP/1.1"
        );
        assert!(reqs[0].body.contains(r#""operation_generation":7"#));
        assert!(reqs[0].body.contains(r#""ttl_seconds":90"#));
        assert_eq!(
            reqs[2].method_and_path,
            "DELETE /v1/namespaces/dev-sandboxes/pvcs/cw-dpool-1-workspace/dual-primary?operation_generation=7 HTTP/1.1"
        );
        assert_eq!(
            reqs[3].method_and_path,
            "POST /v1/dual-primary/reconcile HTTP/1.1"
        );
    }
}
