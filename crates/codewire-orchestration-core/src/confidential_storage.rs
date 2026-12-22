//! Guest-held confidential workspace key lifecycle.
//!
//! The recovery key lives only in OpenBao KV v2 and Trustee KBS. PostgreSQL
//! stores lifecycle metadata and a SHA-256 fingerprint, never key bytes.
//! Provider errors are deliberately reduced to a stage and HTTP status before
//! they cross this module so response bodies and credentials cannot enter logs
//! or durable error fields.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures_util::StreamExt as _;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};

use crate::openbao::{
    parse_https_origin, parse_openbao_origin, required_env, restricted_http_client,
    valid_openbao_authority, valid_openbao_role, valid_openbao_segment,
};

use codewire_protected_store::openbao_workload_identity::{
    KubernetesOpenBaoWorkloadIdentity, OpenBaoWorkloadIdentity,
};
use codewire_trustee_custody::auth::{AuthScope, DEFAULT_TOKEN_TTL_SECS, ScopedJwtSigner};
use codewire_trustee_custody::tmwk::GeneratedDekResult;

pub(crate) const KEY_BYTES: usize = 32;
#[cfg(test)]
pub(crate) const KEY_NAME: &str = "LUKS_KEY_V1";
const KEY_VERSION: i32 = 1;
const OPENBAO_AUTH_MOUNT: &str = "kubernetes-codewire";
pub(crate) const KBS_RESOURCE_PREFIX: &str = "default/codewire-workspace-luks";
const KBS_MANIFEST_RESOURCE_PREFIX: &str = "default/codewire-storage-manifests";
const KBS_BINDING_RESOURCE_TYPE: &str = "codewire-workspace-binding";
const OPENBAO_PARENT_PATH: &str = "confidential-storage";
const MAX_PROVIDER_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_INIT_DATA_BYTES: usize = 1024 * 1024;
const CPV_INIT_DATA_AUTHORIZATION_PREFIX: &str = "codewire_cpv_init_data";
const MANIFEST_SCHEMA_VERSION: i32 = 3;
const PROTECTION_PROFILE: &str = "luks2-integrity-rw";
const PROTECTION_PROFILE_VERSION: i32 = 1;
const BACKING_CLAIM_NAME: &str = "workspace";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureFlags {
    pub enabled: bool,
}

impl FeatureFlags {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_settings(env_setting("SANDBOX_CONFIDENTIAL_STORAGE_ENABLED")?.as_deref())
    }

    /// The deployment's confidential-storage switch. It is off unless a
    /// deployment turns it on: one that names nothing, as Production does,
    /// refuses every confidential create and start.
    fn from_settings(enabled: Option<&str>) -> anyhow::Result<Self> {
        Ok(Self {
            enabled: parse_bool("SANDBOX_CONFIDENTIAL_STORAGE_ENABLED", enabled, false)?,
        })
    }
}

/// Authoritative product gate for confidential create and interactive
/// operations (#2497). A confidential environment is served only when:
/// - the deployment's confidential-storage switch is on;
/// - its organization has opted in, which only a global administrator sets;
/// - the caller is a member of that active organization, by user session or
///   by an API key bound to it.
///
/// Stop, destroy, and system reconciliation deliberately do not call this
/// gate, so turning confidential off never orphans resources.
pub async fn require_confidential_access<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    flags: FeatureFlags,
    user: &AuthUser,
    org_id: &str,
    isolation_tier: &str,
) -> AppResult<()> {
    if isolation_tier != "confidential" {
        return Ok(());
    }
    if !flags.enabled {
        return Err(AppError::Coded {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: codewire_server_core::connect_error::RefusalReason::ConfidentialStorageDisabled
                .as_coded_str(),
            detail: "confidential persistent storage is disabled".into(),
        });
    }
    let organization: Option<(bool, bool)> = if user.permits_organization(org_id) {
        sqlx::query_as(
            r#"SELECT o.confidential_environments_enabled,
                      EXISTS (SELECT 1 FROM org_members m
                               WHERE m.org_id = o.id AND m.user_id = $2)
                 FROM organizations o
                WHERE o.id = $1 AND o.deletion_state = 'active'"#,
        )
        .bind(org_id)
        .bind(&user.user_id)
        .fetch_optional(executor)
        .await?
    } else {
        None
    };
    match organization {
        Some((true, true)) => Ok(()),
        Some((false, true)) => Err(AppError::Coded {
            status: StatusCode::FORBIDDEN,
            code: codewire_server_core::connect_error::RefusalReason::ConfidentialNotEnabled
                .as_coded_str(),
            detail: "confidential environments are not enabled for this organization".into(),
        }),
        _ => Err(AppError::Coded {
            status: StatusCode::FORBIDDEN,
            code: "CONFIDENTIAL_MEMBERSHIP_REQUIRED",
            detail: "confidential environments need a member of the organization".into(),
        }),
    }
}

/// The fixed, user-facing reason for a refusal from
/// [`require_confidential_access`], by its code.
pub fn confidential_refusal_reason(code: &str) -> &'static str {
    match code {
        "CONFIDENTIAL_STORAGE_DISABLED" => "confidential persistent storage is disabled",
        "CONFIDENTIAL_NOT_ENABLED" => {
            "confidential environments are not enabled for this organization"
        }
        _ => "confidential environments need a member of the organization",
    }
}

pub(crate) fn env_setting(name: &str) -> anyhow::Result<Option<String>> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!("{name} must be valid UTF-8"),
    }
}

pub(crate) fn parse_bool(name: &str, value: Option<&str>, default: bool) -> anyhow::Result<bool> {
    match value {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(value) => anyhow::bail!("{name} must be true or false, got {value:?}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub environment_id: String,
    pub kbs_uri: String,
    pub openbao_path: String,
    pub version: i32,
    pub sha256_fingerprint: Option<String>,
    pub state: String,
    pub last_redacted_error: Option<String>,
    pub manifest_uri: Option<String>,
    pub volume_id: String,
    pub volume_version: String,
    pub manifest_schema_version: i32,
    pub device_size_bytes: u64,
    pub luks_uuid: String,
    pub protection_profile: String,
    pub protection_profile_version: i32,
    pub backing_claim_name: String,
    pub manifest_sha256_fingerprint: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StorageManifest<'a> {
    schema_version: i32,
    volume_id: &'a str,
    volume_version: &'a str,
    device_size_bytes: u64,
    access: &'static str,
    protection: StorageProtection<'a>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StorageProtection<'a> {
    #[serde(rename = "type")]
    protection_type: &'a str,
    profile_version: i32,
    key_uri: &'a str,
    key_sha256: &'a str,
    luks_uuid: &'a str,
}

#[derive(Debug, thiserror::Error)]
#[error("confidential storage {stage} failed{status_suffix}")]
pub struct ProviderError {
    stage: &'static str,
    status: Option<u16>,
    status_suffix: String,
}

impl ProviderError {
    fn new(stage: &'static str, status: Option<reqwest::StatusCode>) -> Self {
        let status = status.map(|value| value.as_u16());
        let status_suffix = status
            .map(|value| format!(" (HTTP {value})"))
            .unwrap_or_default();
        Self {
            stage,
            status,
            status_suffix,
        }
    }

    fn redacted(&self) -> String {
        match self.status {
            Some(status) => format!("{} failed (HTTP {status})", self.stage),
            None => format!("{} failed", self.stage),
        }
    }
}

#[async_trait]
pub trait RecoveryKeyStore: Send + Sync {
    async fn read_existing(
        &self,
        environment_id: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ProviderError>;
    async fn get_or_create(
        &self,
        environment_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError>;
    async fn delete(&self, environment_id: &str) -> Result<(), ProviderError>;
}

#[async_trait]
pub trait KbsAdmin: Send + Sync {
    async fn set_key_resource(&self, environment_id: &str, key: &[u8])
    -> Result<(), ProviderError>;
    async fn set_manifest_resource(
        &self,
        manifest_uri: &str,
        manifest: &[u8],
    ) -> Result<(), ProviderError>;
    async fn set_binding_secret_resource(
        &self,
        environment_id: &str,
        secret: &[u8],
    ) -> Result<(), ProviderError>;
    async fn set_init_data_authorization(
        &self,
        environment_id: &str,
        storage_manifest_tag: &str,
        init_data_sha256: &str,
    ) -> Result<(), ProviderError>;
    async fn revoke_init_data_authorization(
        &self,
        environment_id: &str,
    ) -> Result<(), ProviderError>;
    async fn delete_binding_secret_resource(
        &self,
        environment_id: &str,
    ) -> Result<(), ProviderError>;
    async fn delete_manifest_resource(&self, manifest_uri: &str) -> Result<(), ProviderError>;
    async fn delete_key_resource(&self, environment_id: &str) -> Result<(), ProviderError>;
}

#[async_trait]
pub trait MetadataStore: Send + Sync {
    async fn begin_core(
        &self,
        environment_id: &str,
        device_size_bytes: u64,
    ) -> anyhow::Result<Metadata>;
    async fn bind_content(
        &self,
        environment_id: &str,
        key_fingerprint: &str,
        manifest_uri: &str,
        manifest_fingerprint: &str,
    ) -> anyhow::Result<Metadata>;
    async fn mark_ready(&self, environment_id: &str) -> anyhow::Result<()>;
    async fn mark_error(&self, environment_id: &str, error: &str) -> anyhow::Result<()>;
    async fn mark_deleting(&self, environment_id: &str) -> anyhow::Result<Option<String>>;
    async fn mark_deleted(&self, environment_id: &str) -> anyhow::Result<()>;
    async fn record_init_data_authorization(
        &self,
        _environment_id: &str,
        _init_data_sha256: &str,
        _binding_secret_sha256: &str,
    ) -> anyhow::Result<()> {
        Ok(())
    }
    async fn clear_init_data_sha256(&self, _environment_id: &str) -> anyhow::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
pub struct ConfidentialStorageManager {
    metadata: Arc<dyn MetadataStore>,
    recovery: Arc<dyn RecoveryKeyStore>,
    kbs: Arc<dyn KbsAdmin>,
}

impl ConfidentialStorageManager {
    pub fn new(
        metadata: Arc<dyn MetadataStore>,
        recovery: Arc<dyn RecoveryKeyStore>,
        kbs: Arc<dyn KbsAdmin>,
    ) -> Self {
        Self {
            metadata,
            recovery,
            kbs,
        }
    }

    fn from_parts(
        metadata: Arc<dyn MetadataStore>,
        recovery: Arc<dyn RecoveryKeyStore>,
        kbs: Arc<dyn KbsAdmin>,
    ) -> Self {
        Self {
            metadata,
            recovery,
            kbs,
        }
    }

    /// Build the manager when creation is enabled or provider configuration is
    /// retained for cleanup. This lets operators disable new confidential
    /// workspaces first while keeping stop/destroy reconciliation available.
    /// There is no local or tenant-secret fallback: partial platform
    /// configuration is fatal.
    pub fn from_env(
        pool: PgPool,
        flags: FeatureFlags,
        kube: Option<kube::Client>,
    ) -> anyhow::Result<Option<Self>> {
        let provider_env = [
            "CONFIDENTIAL_STORAGE_BAO_ADDR",
            "CONFIDENTIAL_STORAGE_BAO_ROLE",
            "CONFIDENTIAL_STORAGE_BAO_KV_MOUNT",
            "CONFIDENTIAL_STORAGE_BAO_EXPECTED_CLUSTER_ID",
            "CONFIDENTIAL_STORAGE_KBS_URL",
        ];
        let any_provider_configured = provider_env.iter().any(|name| {
            std::env::var(name)
                .ok()
                .is_some_and(|value| !value.trim().is_empty())
        });
        if !flags.enabled && !any_provider_configured {
            return Ok(None);
        }
        let kube = kube.ok_or_else(|| {
            anyhow::anyhow!("confidential-storage OpenBao requires a Kubernetes client")
        })?;
        Ok(Some(Self::from_parts(
            Arc::new(PgMetadataStore { pool: pool.clone() }),
            Arc::new(OpenBaoKvRecoveryKeyStore::from_env(kube)?),
            Arc::new(TrusteeKbsClient::from_env()?),
        )))
    }

    /// Reconcile the recovery copy and KBS resource. This runs before a
    /// SandboxClaim is created and before a stopped confidential sandbox is
    /// scaled back up. Repeated calls always recover the existing key.
    pub async fn ensure_ready(
        &self,
        environment_id: &str,
        disk_gib: i32,
    ) -> anyhow::Result<String> {
        validate_environment_id(environment_id)?;
        let device_size_bytes = device_size_bytes(disk_gib)?;
        let existing = self
            .metadata
            .begin_core(environment_id, device_size_bytes)
            .await?;
        if existing.state == "deleting" || existing.state == "deleted" {
            anyhow::bail!("confidential storage key is being deleted");
        }
        validate_metadata_core(&existing, environment_id, device_size_bytes)?;

        let recovery_result = if existing.sha256_fingerprint.is_some() {
            self.recovery
                .read_existing(environment_id)
                .await
                .and_then(|value| {
                    value.ok_or_else(|| ProviderError::new("recovery key missing", None))
                })
        } else {
            self.recovery.get_or_create(environment_id).await
        };
        let key = match recovery_result {
            Ok(key) => key,
            Err(error) => {
                self.record_provider_error(environment_id, &error).await;
                return Err(error.into());
            }
        };
        if key.len() != KEY_BYTES {
            let error = ProviderError::new("recovery key validation", None);
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }

        let fingerprint = hex_sha256(&key);
        if existing
            .sha256_fingerprint
            .as_deref()
            .is_some_and(|stored| stored != fingerprint)
        {
            let error = ProviderError::new("recovery key fingerprint validation", None);
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        let manifest = StorageManifest {
            schema_version: existing.manifest_schema_version,
            volume_id: &existing.volume_id,
            volume_version: &existing.volume_version,
            device_size_bytes: existing.device_size_bytes,
            access: "readWrite",
            protection: StorageProtection {
                protection_type: &existing.protection_profile,
                profile_version: existing.protection_profile_version,
                key_uri: &existing.kbs_uri,
                key_sha256: &fingerprint,
                luks_uuid: &existing.luks_uuid,
            },
        };
        let manifest = serde_json::to_vec(&manifest)?;
        let manifest_fingerprint = hex_sha256(&manifest);
        let manifest_uri = manifest_uri(&manifest_fingerprint)?;
        let bound = self
            .metadata
            .bind_content(
                environment_id,
                &fingerprint,
                &manifest_uri,
                &manifest_fingerprint,
            )
            .await?;
        anyhow::ensure!(
            bound.manifest_uri.as_deref() == Some(manifest_uri.as_str())
                && bound.sha256_fingerprint.as_deref() == Some(fingerprint.as_str())
                && bound.manifest_sha256_fingerprint.as_deref()
                    == Some(manifest_fingerprint.as_str()),
            "confidential storage content binding changed"
        );

        if let Err(error) = self.kbs.set_key_resource(environment_id, &key).await {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        if let Err(error) = self
            .kbs
            .set_manifest_resource(&manifest_uri, &manifest)
            .await
        {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        self.metadata.mark_ready(environment_id).await?;
        Ok(manifest_uri)
    }

    /// Atomically replace the single owner authorization for an environment
    /// with the digest of the exact raw init-data bytes rendered into its
    /// SandboxTemplate. Resources are provisioned first and the workload is
    /// mutated only after this succeeds, so every partial ordering denies
    /// access rather than authorizing an unmeasured tuple.
    pub async fn authorize_init_data(
        &self,
        environment_id: &str,
        manifest_uri: &str,
        init_data: &[u8],
    ) -> anyhow::Result<String> {
        validate_environment_id(environment_id)?;
        anyhow::ensure!(
            !init_data.is_empty() && init_data.len() <= MAX_INIT_DATA_BYTES,
            "confidential init-data size is invalid"
        );
        let storage_manifest_tag = manifest_resource_tag(manifest_uri)
            .ok_or_else(|| anyhow::anyhow!("confidential storage manifest URI is invalid"))?;
        let init_data_sha256 = hex_sha256(init_data);
        let mut binding_secret = Zeroizing::new([0u8; KEY_BYTES]);
        rand::rngs::OsRng.fill_bytes(&mut *binding_secret);
        let binding_secret_sha256 =
            codewire_daemon_proto::confidential_attested_binding_secret_sha256_hex(&binding_secret);

        // Upload the per-boot binding secret BEFORE authorizing init_data in
        // RVPS so an attested SEV-SNP guest always finds its secret present.
        if let Err(error) = self
            .kbs
            .set_binding_secret_resource(environment_id, &*binding_secret)
            .await
        {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        if let Err(error) = self
            .kbs
            .set_init_data_authorization(environment_id, storage_manifest_tag, &init_data_sha256)
            .await
        {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        self.metadata
            .record_init_data_authorization(
                environment_id,
                &init_data_sha256,
                &binding_secret_sha256,
            )
            .await?;

        Ok(init_data_sha256)
    }

    /// Withdraw the environment's init-data authorization once its Pod is
    /// gone (Program #2238 B2c). A stopped confidential environment then
    /// authorizes no guest, so no VM booted from its last init-data receives
    /// its key or binding secret until the next start authorizes again. Idempotent.
    #[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
    pub async fn revoke_init_data(&self, environment_id: &str) -> anyhow::Result<()> {
        validate_environment_id(environment_id)?;
        if let Err(error) = self
            .kbs
            .revoke_init_data_authorization(environment_id)
            .await
        {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        if let Err(error) = self
            .kbs
            .delete_binding_secret_resource(environment_id)
            .await
        {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        self.metadata.clear_init_data_sha256(environment_id).await?;
        Ok(())
    }

    /// Delete both key copies after the caller has proved that Sandbox, PVC
    /// and PV resources are absent. Every provider operation
    /// is idempotent, so Temporal retries resume safely.
    #[tracing::instrument(level = "debug", skip_all, fields(environment_id = %environment_id))]
    pub async fn delete_after_storage_absent(&self, environment_id: &str) -> anyhow::Result<()> {
        validate_environment_id(environment_id)?;
        let manifest_uri = self.metadata.mark_deleting(environment_id).await?;
        if let Err(error) = self
            .kbs
            .revoke_init_data_authorization(environment_id)
            .await
        {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        if let Err(error) = self
            .kbs
            .delete_binding_secret_resource(environment_id)
            .await
        {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        if let Some(manifest_uri) = manifest_uri
            && let Err(error) = self.kbs.delete_manifest_resource(&manifest_uri).await
        {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        if let Err(error) = self.kbs.delete_key_resource(environment_id).await {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        if let Err(error) = self.recovery.delete(environment_id).await {
            self.record_provider_error(environment_id, &error).await;
            return Err(error.into());
        }
        self.metadata.mark_deleted(environment_id).await?;
        Ok(())
    }

    async fn record_provider_error(&self, environment_id: &str, error: &ProviderError) {
        if let Err(metadata_error) = self
            .metadata
            .mark_error(environment_id, &error.redacted())
            .await
        {
            tracing::error!(
                environment_id,
                stage = error.stage,
                error = %metadata_error,
                "failed to record redacted confidential storage error"
            );
        }
    }
}

pub(crate) fn validate_environment_id(environment_id: &str) -> anyhow::Result<()> {
    let parsed = Uuid::parse_str(environment_id)
        .map_err(|_| anyhow::anyhow!("confidential storage environment ID must be a UUID"))?;
    if parsed.to_string() != environment_id {
        anyhow::bail!("confidential storage environment ID must use canonical UUID form");
    }
    Ok(())
}

fn validate_metadata_core(
    metadata: &Metadata,
    environment_id: &str,
    device_size_bytes: u64,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        metadata.environment_id == environment_id
            && metadata.kbs_uri == kbs_uri(environment_id)
            && metadata.openbao_path == openbao_path(environment_id)
            && metadata.version == KEY_VERSION
            && metadata.volume_id == environment_id
            && metadata.volume_version == manifest_volume_version(environment_id)
            && metadata.manifest_schema_version == MANIFEST_SCHEMA_VERSION
            && metadata.device_size_bytes == device_size_bytes
            && metadata.protection_profile == PROTECTION_PROFILE
            && metadata.protection_profile_version == PROTECTION_PROFILE_VERSION
            && metadata.backing_claim_name == BACKING_CLAIM_NAME,
        "confidential storage persisted contract changed"
    );
    let luks_uuid = Uuid::parse_str(&metadata.luks_uuid)
        .map_err(|_| anyhow::anyhow!("confidential storage persisted LUKS UUID is invalid"))?;
    anyhow::ensure!(
        luks_uuid.to_string() == metadata.luks_uuid,
        "confidential storage persisted LUKS UUID is not canonical"
    );
    Ok(())
}

pub fn kbs_uri(environment_id: &str) -> String {
    format!("kbs:///{KBS_RESOURCE_PREFIX}/{environment_id}")
}

pub fn manifest_volume_version(environment_id: &str) -> String {
    format!("{environment_id}-v{MANIFEST_SCHEMA_VERSION}")
}

pub fn manifest_uri(manifest_fingerprint: &str) -> anyhow::Result<String> {
    if manifest_fingerprint.len() != 64
        || !manifest_fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        anyhow::bail!("confidential storage manifest fingerprint is invalid");
    }
    Ok(format!(
        "kbs:///{KBS_MANIFEST_RESOURCE_PREFIX}/sha256-{manifest_fingerprint}"
    ))
}

pub fn validate_manifest_uri(value: &str) -> bool {
    manifest_resource_tag(value).is_some()
}

pub(crate) fn manifest_resource_tag(value: &str) -> Option<&str> {
    let prefix = format!("kbs:///{KBS_MANIFEST_RESOURCE_PREFIX}/");
    let tag = value.strip_prefix(&prefix)?;
    let fingerprint = tag.strip_prefix("sha256-")?;
    manifest_uri(fingerprint)
        .ok()
        .filter(|canonical| canonical == value)
        .map(|_| tag)
}

pub fn openbao_path(environment_id: &str) -> String {
    format!("{OPENBAO_PARENT_PATH}/{environment_id}")
}

pub(crate) fn hex_sha256(value: &[u8]) -> String {
    Sha256::digest(value)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn device_size_bytes(disk_gib: i32) -> anyhow::Result<u64> {
    let disk_gib = u64::try_from(disk_gib)
        .map_err(|_| anyhow::anyhow!("confidential storage size must be positive"))?;
    if disk_gib == 0 {
        anyhow::bail!("confidential storage size must be positive");
    }
    disk_gib
        .checked_mul(1024 * 1024 * 1024)
        .ok_or_else(|| anyhow::anyhow!("confidential storage size overflows bytes"))
}

struct PgMetadataStore {
    pool: PgPool,
}

#[async_trait]
impl MetadataStore for PgMetadataStore {
    async fn begin_core(
        &self,
        environment_id: &str,
        device_size_bytes: u64,
    ) -> anyhow::Result<Metadata> {
        let device_size_bytes = i64::try_from(device_size_bytes)
            .map_err(|_| anyhow::anyhow!("confidential storage size exceeds PostgreSQL bigint"))?;
        let volume_version = manifest_volume_version(environment_id);
        let luks_uuid = Uuid::new_v4().to_string();
        let row = sqlx::query(
            r#"INSERT INTO confidential_storage_keys
                   (environment_id, kbs_uri, openbao_path, version, state, updated_at,
                    volume_id, volume_version, manifest_schema_version,
                    device_size_bytes, luks_uuid, protection_profile,
                    protection_profile_version, backing_claim_name)
               VALUES ($1, $2, $3, $4, 'provisioning', NOW(),
                       $1, $5, $6, $7, $8, $9, $10, $11)
               ON CONFLICT (environment_id) DO UPDATE SET
                   openbao_path = COALESCE(
                       confidential_storage_keys.openbao_path,
                       EXCLUDED.openbao_path
                   ),
                   state = CASE
                       WHEN confidential_storage_keys.state IN ('deleting', 'deleted')
                           THEN confidential_storage_keys.state
                       ELSE 'provisioning'
                   END,
                   last_redacted_error = CASE
                       WHEN confidential_storage_keys.state IN ('deleting', 'deleted')
                           THEN confidential_storage_keys.last_redacted_error
                       ELSE NULL
                   END,
                   volume_id = COALESCE(confidential_storage_keys.volume_id, EXCLUDED.volume_id),
                   volume_version = COALESCE(confidential_storage_keys.volume_version, EXCLUDED.volume_version),
                   manifest_schema_version = COALESCE(confidential_storage_keys.manifest_schema_version, EXCLUDED.manifest_schema_version),
                   device_size_bytes = COALESCE(confidential_storage_keys.device_size_bytes, EXCLUDED.device_size_bytes),
                   luks_uuid = COALESCE(confidential_storage_keys.luks_uuid, EXCLUDED.luks_uuid),
                   protection_profile = COALESCE(confidential_storage_keys.protection_profile, EXCLUDED.protection_profile),
                   protection_profile_version = COALESCE(confidential_storage_keys.protection_profile_version, EXCLUDED.protection_profile_version),
                   backing_claim_name = COALESCE(confidential_storage_keys.backing_claim_name, EXCLUDED.backing_claim_name),
                   updated_at = NOW()
               WHERE (confidential_storage_keys.volume_id IS NULL OR confidential_storage_keys.volume_id = EXCLUDED.volume_id)
                 AND (confidential_storage_keys.volume_version IS NULL OR confidential_storage_keys.volume_version = EXCLUDED.volume_version)
                 AND (confidential_storage_keys.manifest_schema_version IS NULL OR confidential_storage_keys.manifest_schema_version = EXCLUDED.manifest_schema_version)
                 AND (confidential_storage_keys.device_size_bytes IS NULL OR confidential_storage_keys.device_size_bytes = EXCLUDED.device_size_bytes)
                 AND (confidential_storage_keys.protection_profile IS NULL OR confidential_storage_keys.protection_profile = EXCLUDED.protection_profile)
                 AND (confidential_storage_keys.protection_profile_version IS NULL OR confidential_storage_keys.protection_profile_version = EXCLUDED.protection_profile_version)
                 AND (confidential_storage_keys.backing_claim_name IS NULL OR confidential_storage_keys.backing_claim_name = EXCLUDED.backing_claim_name)
               RETURNING environment_id, kbs_uri, openbao_path, version,
                         sha256_fingerprint, state, last_redacted_error,
                         manifest_uri, volume_id, volume_version,
                         manifest_schema_version, device_size_bytes,
                         luks_uuid, protection_profile, protection_profile_version,
                         backing_claim_name,
                         manifest_sha256_fingerprint"#,
        )
        .bind(environment_id)
        .bind(kbs_uri(environment_id))
        .bind(openbao_path(environment_id))
        .bind(KEY_VERSION)
        .bind(volume_version)
        .bind(MANIFEST_SCHEMA_VERSION)
        .bind(device_size_bytes)
        .bind(luks_uuid)
        .bind(PROTECTION_PROFILE)
        .bind(PROTECTION_PROFILE_VERSION)
        .bind(BACKING_CLAIM_NAME)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "confidential storage manifest identity, size, or lifecycle contract changed"
            )
        })?;
        metadata_from_row(&row)
    }

    async fn bind_content(
        &self,
        environment_id: &str,
        key_fingerprint: &str,
        manifest_uri: &str,
        manifest_fingerprint: &str,
    ) -> anyhow::Result<Metadata> {
        let row = sqlx::query(
            r#"UPDATE confidential_storage_keys
               SET sha256_fingerprint = COALESCE(sha256_fingerprint, $2),
                   manifest_uri = COALESCE(manifest_uri, $3),
                   manifest_sha256_fingerprint = COALESCE(manifest_sha256_fingerprint, $4),
                   updated_at = NOW()
               WHERE environment_id = $1
                 AND (sha256_fingerprint IS NULL OR sha256_fingerprint = $2)
                 AND (manifest_uri IS NULL OR manifest_uri = $3)
                 AND (manifest_sha256_fingerprint IS NULL OR manifest_sha256_fingerprint = $4)
                 AND volume_id IS NOT NULL
                 AND state NOT IN ('deleting', 'deleted')
               RETURNING environment_id, kbs_uri, openbao_path, version,
                         sha256_fingerprint, state, last_redacted_error,
                         manifest_uri, volume_id, volume_version,
                         manifest_schema_version, device_size_bytes,
                         luks_uuid, protection_profile, protection_profile_version,
                         backing_claim_name,
                         manifest_sha256_fingerprint"#,
        )
        .bind(environment_id)
        .bind(key_fingerprint)
        .bind(manifest_uri)
        .bind(manifest_fingerprint)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| anyhow::anyhow!("confidential storage content binding changed"))?;
        metadata_from_row(&row)
    }

    async fn mark_ready(&self, environment_id: &str) -> anyhow::Result<()> {
        update_metadata_state(&self.pool, environment_id, "ready", None).await
    }

    async fn mark_error(&self, environment_id: &str, error: &str) -> anyhow::Result<()> {
        let redacted = truncate_redacted_error(error);
        update_metadata_state(&self.pool, environment_id, "error", Some(&redacted)).await
    }

    async fn mark_deleting(&self, environment_id: &str) -> anyhow::Result<Option<String>> {
        let row = sqlx::query(
            r#"INSERT INTO confidential_storage_keys
                   (environment_id, kbs_uri, openbao_path, version,
                    state, deleting_at, updated_at)
               VALUES ($1, $2, $3, $4, 'deleting', NOW(), NOW())
               ON CONFLICT (environment_id) DO UPDATE SET
                   openbao_path = COALESCE(
                       confidential_storage_keys.openbao_path,
                       EXCLUDED.openbao_path
                   ),
                   state = CASE WHEN confidential_storage_keys.state = 'deleted'
                                THEN 'deleted' ELSE 'deleting' END,
                   deleting_at = COALESCE(confidential_storage_keys.deleting_at, NOW()),
                   updated_at = NOW(), last_redacted_error = NULL
               RETURNING manifest_uri"#,
        )
        .bind(environment_id)
        .bind(kbs_uri(environment_id))
        .bind(openbao_path(environment_id))
        .bind(KEY_VERSION)
        .fetch_one(&self.pool)
        .await?;
        row.try_get("manifest_uri").map_err(Into::into)
    }

    async fn mark_deleted(&self, environment_id: &str) -> anyhow::Result<()> {
        update_metadata_state(&self.pool, environment_id, "deleted", None).await
    }

    async fn record_init_data_authorization(
        &self,
        environment_id: &str,
        init_data_sha256: &str,
        binding_secret_sha256: &str,
    ) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE confidential_storage_keys
               SET init_data_sha256 = $2,
                   binding_secret_sha256 = $3,
                   updated_at = NOW()
               WHERE environment_id = $1
                 AND state NOT IN ('deleting', 'deleted')"#,
        )
        .bind(environment_id)
        .bind(init_data_sha256)
        .bind(binding_secret_sha256)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn clear_init_data_sha256(&self, environment_id: &str) -> anyhow::Result<()> {
        sqlx::query(
            r#"UPDATE confidential_storage_keys
               SET init_data_sha256 = NULL,
                   binding_secret_sha256 = NULL,
                   updated_at = NOW()
               WHERE environment_id = $1"#,
        )
        .bind(environment_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

fn metadata_from_row(row: &sqlx::postgres::PgRow) -> anyhow::Result<Metadata> {
    let device_size_bytes: i64 = row.try_get("device_size_bytes")?;
    Ok(Metadata {
        environment_id: row.try_get("environment_id")?,
        kbs_uri: row.try_get("kbs_uri")?,
        openbao_path: row.try_get("openbao_path")?,
        version: row.try_get("version")?,
        sha256_fingerprint: row.try_get("sha256_fingerprint")?,
        state: row.try_get("state")?,
        last_redacted_error: row.try_get("last_redacted_error")?,
        manifest_uri: row.try_get("manifest_uri")?,
        volume_id: row.try_get("volume_id")?,
        volume_version: row.try_get("volume_version")?,
        manifest_schema_version: row.try_get("manifest_schema_version")?,
        device_size_bytes: u64::try_from(device_size_bytes)
            .map_err(|_| anyhow::anyhow!("stored confidential storage size is invalid"))?,
        luks_uuid: row.try_get("luks_uuid")?,
        protection_profile: row.try_get("protection_profile")?,
        protection_profile_version: row.try_get("protection_profile_version")?,
        backing_claim_name: row.try_get("backing_claim_name")?,
        manifest_sha256_fingerprint: row.try_get("manifest_sha256_fingerprint")?,
    })
}

async fn update_metadata_state(
    pool: &PgPool,
    environment_id: &str,
    state: &str,
    error: Option<&str>,
) -> anyhow::Result<()> {
    let result = sqlx::query(
        r#"UPDATE confidential_storage_keys
           SET state = $2, last_redacted_error = $3, updated_at = NOW(),
               ready_at = CASE WHEN $2 = 'ready' THEN NOW() ELSE ready_at END,
               deleted_at = CASE WHEN $2 = 'deleted' THEN NOW() ELSE deleted_at END
           WHERE environment_id = $1"#,
    )
    .bind(environment_id)
    .bind(state)
    .bind(error)
    .execute(pool)
    .await?;
    if result.rows_affected() != 1 {
        anyhow::bail!("confidential storage lifecycle metadata is missing");
    }
    Ok(())
}

fn truncate_redacted_error(error: &str) -> String {
    error.chars().take(256).collect()
}

struct CachedToken {
    value: Zeroizing<String>,
    expires_at: Instant,
}

struct OpenBaoKvConfig {
    address: Url,
    auth_mount: String,
    role: String,
    kv_mount: String,
    expected_cluster_id: String,
}

pub struct OpenBaoKvRecoveryKeyStore {
    config: OpenBaoKvConfig,
    identity: Arc<dyn OpenBaoWorkloadIdentity>,
    http: reqwest::Client,
    token: Mutex<Option<CachedToken>>,
}

#[derive(Serialize)]
struct OpenBaoAuthRequest<'a> {
    role: &'a str,
    jwt: &'a str,
}

#[derive(Deserialize)]
struct OpenBaoAuthResponse {
    auth: OpenBaoAuth,
}

#[derive(Deserialize)]
struct OpenBaoAuth {
    client_token: Zeroizing<String>,
    #[serde(default)]
    lease_duration: u64,
}

#[derive(Deserialize)]
struct OpenBaoHealthResponse {
    cluster_id: String,
}

#[derive(Deserialize)]
struct OpenBaoDataResponse<T> {
    data: T,
}

#[derive(Deserialize)]
struct OpenBaoKvEnvelope {
    data: OpenBaoKvSecret,
}

#[derive(Deserialize)]
struct OpenBaoKvSecret {
    #[serde(rename = "LUKS_KEY_V1")]
    key: Option<Zeroizing<String>>,
}

#[derive(Serialize)]
struct OpenBaoKvWriteRequest<'a> {
    options: OpenBaoKvWriteOptions,
    data: OpenBaoKvWriteData<'a>,
}

#[derive(Serialize)]
struct OpenBaoKvWriteOptions {
    cas: u8,
}

#[derive(Serialize)]
struct OpenBaoKvWriteData<'a> {
    #[serde(rename = "LUKS_KEY_V1")]
    key: &'a str,
}

impl OpenBaoKvRecoveryKeyStore {
    pub(crate) fn from_env(kube: kube::Client) -> anyhow::Result<Self> {
        let address = required_env("CONFIDENTIAL_STORAGE_BAO_ADDR")?;
        let address = parse_openbao_origin("CONFIDENTIAL_STORAGE_BAO_ADDR", &address)?;
        let auth_mount = std::env::var("CONFIDENTIAL_STORAGE_BAO_AUTH_MOUNT")
            .unwrap_or_else(|_| OPENBAO_AUTH_MOUNT.to_owned());
        let role = required_env("CONFIDENTIAL_STORAGE_BAO_ROLE")?;
        let kv_mount = required_env("CONFIDENTIAL_STORAGE_BAO_KV_MOUNT")?;
        let expected_cluster_id = required_env("CONFIDENTIAL_STORAGE_BAO_EXPECTED_CLUSTER_ID")?;
        if !valid_openbao_segment(&auth_mount)
            || !valid_openbao_segment(&kv_mount)
            || !valid_openbao_role(&role)
            || !valid_openbao_authority(&expected_cluster_id)
        {
            anyhow::bail!("invalid confidential storage OpenBao configuration");
        }
        let https_only = address.scheme() == "https";
        let identity = Arc::new(KubernetesOpenBaoWorkloadIdentity::from_env(
            kube,
            "CONFIDENTIAL_STORAGE_BAO_AUDIENCE",
        )?);
        Ok(Self {
            config: OpenBaoKvConfig {
                address,
                auth_mount,
                role,
                kv_mount,
                expected_cluster_id,
            },
            identity,
            http: restricted_http_client(Duration::from_secs(30), https_only, None)?,
            token: Mutex::new(None),
        })
    }

    #[cfg(test)]
    fn for_test(address: Url, expected_cluster_id: &str) -> Self {
        Self {
            config: OpenBaoKvConfig {
                address,
                auth_mount: OPENBAO_AUTH_MOUNT.to_owned(),
                role: "codewire-orchestration".to_owned(),
                kv_mount: "codewire-confidential-dev".to_owned(),
                expected_cluster_id: expected_cluster_id.to_owned(),
            },
            identity: codewire_protected_store::openbao_workload_identity::static_workload_identity(
                "projected-jwt",
            ),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            token: Mutex::new(None),
        }
    }

    fn endpoint(&self, segments: &[&str]) -> Result<Url, ProviderError> {
        let mut url = self.config.address.clone();
        let mut path = url
            .path_segments_mut()
            .map_err(|_| ProviderError::new("OpenBao URL construction", None))?;
        path.pop_if_empty().extend(segments);
        drop(path);
        Ok(url)
    }

    async fn verify_authority(&self) -> Result<(), ProviderError> {
        let mut url = self.endpoint(&["v1", "sys", "health"])?;
        url.query_pairs_mut()
            .append_pair("standbyok", "true")
            .append_pair("perfstandbyok", "true");
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|_| ProviderError::new("OpenBao authority validation", None))?;
        if !response.status().is_success() {
            return Err(ProviderError::new(
                "OpenBao authority validation",
                Some(response.status()),
            ));
        }
        let response: OpenBaoHealthResponse =
            decode_provider_response(response, "OpenBao authority validation").await?;
        if response.cluster_id != self.config.expected_cluster_id {
            return Err(ProviderError::new("OpenBao authority validation", None));
        }
        Ok(())
    }

    async fn authenticate(&self) -> Result<Zeroizing<String>, ProviderError> {
        // Bind every secret operation to the configured cluster, including
        // operations that can reuse a still-valid workload token.
        self.verify_authority().await?;
        let mut cached = self.token.lock().await;
        if let Some(token) = cached.as_ref()
            && token.expires_at > Instant::now()
        {
            return Ok(Zeroizing::new(token.value.to_string()));
        }
        let jwt = self.identity.token().await.map_err(|error| {
            tracing::warn!(
                failure_class = error.failure_class(),
                error = %error,
                "confidential-storage OpenBao workload identity request failed"
            );
            ProviderError::new("OpenBao workload identity request", None)
        })?;
        let response = self
            .http
            .post(self.endpoint(&["v1", "auth", &self.config.auth_mount, "login"])?)
            .json(&OpenBaoAuthRequest {
                role: &self.config.role,
                jwt: jwt.as_str(),
            })
            .send()
            .await
            .map_err(|_| ProviderError::new("OpenBao workload authentication", None))?;
        if !response.status().is_success() {
            return Err(ProviderError::new(
                "OpenBao workload authentication",
                Some(response.status()),
            ));
        }
        let response: OpenBaoAuthResponse =
            decode_provider_response(response, "OpenBao workload authentication").await?;
        if response.auth.client_token.is_empty() {
            return Err(ProviderError::new("OpenBao workload authentication", None));
        }
        let refresh_after = response.auth.lease_duration.saturating_sub(60).min(60 * 60);
        let result = Zeroizing::new(response.auth.client_token.to_string());
        *cached = Some(CachedToken {
            value: response.auth.client_token,
            expires_at: Instant::now() + Duration::from_secs(refresh_after),
        });
        Ok(result)
    }

    pub(crate) async fn read_existing(
        &self,
        environment_id: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ProviderError> {
        validate_environment_id(environment_id)
            .map_err(|_| ProviderError::new("OpenBao key path validation", None))?;
        let token = self.authenticate().await?;
        let response = self
            .http
            .get(self.endpoint(&[
                "v1",
                &self.config.kv_mount,
                "data",
                OPENBAO_PARENT_PATH,
                environment_id,
            ])?)
            .header("X-Vault-Token", token.as_str())
            .send()
            .await
            .map_err(|_| ProviderError::new("OpenBao key read", None))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(ProviderError::new(
                "OpenBao key read",
                Some(response.status()),
            ));
        }
        let response: OpenBaoDataResponse<OpenBaoKvEnvelope> =
            decode_provider_response(response, "OpenBao key read").await?;
        let encoded = response
            .data
            .data
            .key
            .ok_or_else(|| ProviderError::new("OpenBao key validation", None))?;
        let decoded = STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| ProviderError::new("OpenBao key validation", None))?;
        if decoded.len() != KEY_BYTES {
            return Err(ProviderError::new("OpenBao key validation", None));
        }
        Ok(Some(Zeroizing::new(decoded)))
    }

    async fn create_key(&self, environment_id: &str, key: &[u8]) -> Result<bool, ProviderError> {
        if key.len() != KEY_BYTES {
            return Err(ProviderError::new("OpenBao key validation", None));
        }
        let token = self.authenticate().await?;
        let encoded = Zeroizing::new(STANDARD.encode(key));
        let response = self
            .http
            .post(self.endpoint(&[
                "v1",
                &self.config.kv_mount,
                "data",
                OPENBAO_PARENT_PATH,
                environment_id,
            ])?)
            .header("X-Vault-Token", token.as_str())
            .json(&OpenBaoKvWriteRequest {
                options: OpenBaoKvWriteOptions { cas: 0 },
                data: OpenBaoKvWriteData {
                    key: encoded.as_str(),
                },
            })
            .send()
            .await
            .map_err(|_| ProviderError::new("OpenBao key create", None))?;
        if response.status().is_success() {
            return Ok(true);
        }
        if matches!(
            response.status(),
            reqwest::StatusCode::BAD_REQUEST | reqwest::StatusCode::CONFLICT
        ) {
            return Ok(false);
        }
        Err(ProviderError::new(
            "OpenBao key create",
            Some(response.status()),
        ))
    }

    pub(crate) async fn create_exact_with_status(
        &self,
        environment_id: &str,
        key: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, bool), ProviderError> {
        validate_environment_id(environment_id)
            .map_err(|_| ProviderError::new("OpenBao key path validation", None))?;
        if let Some(existing) = self.read_existing(environment_id).await? {
            return Ok((existing, false));
        }
        if self.create_key(environment_id, key).await? {
            return Ok((Zeroizing::new(key.to_vec()), true));
        }
        let existing = self
            .read_existing(environment_id)
            .await?
            .ok_or_else(|| ProviderError::new("OpenBao create conflict recovery", None))?;
        Ok((existing, false))
    }

    pub(crate) async fn create_exact(
        &self,
        environment_id: &str,
        key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        self.create_exact_with_status(environment_id, key)
            .await
            .map(|(value, _created)| value)
    }

    pub(crate) async fn delete_exact(&self, environment_id: &str) -> Result<(), ProviderError> {
        validate_environment_id(environment_id)
            .map_err(|_| ProviderError::new("OpenBao key path validation", None))?;
        let token = self.authenticate().await?;
        let response = self
            .http
            .delete(self.endpoint(&[
                "v1",
                &self.config.kv_mount,
                "metadata",
                OPENBAO_PARENT_PATH,
                environment_id,
            ])?)
            .header("X-Vault-Token", token.as_str())
            .send()
            .await
            .map_err(|_| ProviderError::new("OpenBao key delete", None))?;
        if response.status().is_success() || response.status() == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(ProviderError::new(
                "OpenBao key delete",
                Some(response.status()),
            ))
        }
    }
}

#[async_trait]
impl RecoveryKeyStore for OpenBaoKvRecoveryKeyStore {
    async fn read_existing(
        &self,
        environment_id: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ProviderError> {
        OpenBaoKvRecoveryKeyStore::read_existing(self, environment_id).await
    }

    async fn get_or_create(
        &self,
        environment_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        if let Some(key) = self.read_existing(environment_id).await? {
            return Ok(key);
        }
        let mut generated = Zeroizing::new(vec![0_u8; KEY_BYTES]);
        rand::rngs::OsRng.fill_bytes(&mut generated);
        self.create_exact(environment_id, &generated).await
    }

    async fn delete(&self, environment_id: &str) -> Result<(), ProviderError> {
        self.delete_exact(environment_id).await
    }
}

enum TrusteeAuthSource {
    /// Preferred Phase 3 mode: mints short-lived (5-minute), single-scope
    /// Ed25519 JWTs per request, retiring the 10-year static admin JWT.
    ShortLivedScoped(Box<ScopedJwtSigner>),
    /// Transitional static bearer file used only before SEV-SNP Trustee VM
    /// cutover.
    StaticTokenFile(PathBuf),
}

impl TrusteeAuthSource {
    fn from_env() -> anyhow::Result<Self> {
        if let Some(key_file) = env_setting("CONFIDENTIAL_STORAGE_KBS_SIGNING_KEY_FILE")?
            .filter(|value| !value.trim().is_empty())
        {
            let encoded = Zeroizing::new(std::fs::read_to_string(&key_file).map_err(|error| {
                anyhow::anyhow!("failed to read KBS signing key at {key_file}: {error}")
            })?);
            let decoded = Zeroizing::new(
                STANDARD
                    .decode(encoded.trim())
                    .map_err(|_| anyhow::anyhow!("KBS signing key must be base64-encoded"))?,
            );
            if decoded.len() != 32 {
                anyhow::bail!("KBS Ed25519 signing key seed must be 32 bytes");
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(decoded.as_slice());
            let issuer = env_setting("CONFIDENTIAL_STORAGE_KBS_JWT_ISSUER")?
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "CodewireOrchestration".to_owned());
            let subject = env_setting("CONFIDENTIAL_STORAGE_KBS_JWT_SUBJECT")?
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "codewire-orchestration".to_owned());
            let audience = env_setting("CONFIDENTIAL_STORAGE_KBS_JWT_AUDIENCE")?
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "KBS".to_owned());
            let signer = ScopedJwtSigner::from_seed(
                &seed,
                issuer,
                subject,
                audience,
                DEFAULT_TOKEN_TTL_SECS,
            )
            .map_err(|err| anyhow::anyhow!("invalid KBS JWT signer config: {err}"))?;
            return Ok(Self::ShortLivedScoped(Box::new(signer)));
        }
        Ok(Self::StaticTokenFile(PathBuf::from(required_env(
            "CONFIDENTIAL_STORAGE_KBS_ADMIN_TOKEN_FILE",
        )?)))
    }

    fn bearer_token(&self, scope: AuthScope) -> Result<Zeroizing<String>, ProviderError> {
        match self {
            Self::ShortLivedScoped(signer) => signer
                .mint(scope, time::OffsetDateTime::now_utc().unix_timestamp())
                .map_err(|_| ProviderError::new("KBS scoped JWT signing", None)),
            Self::StaticTokenFile(path) => {
                let value = Zeroizing::new(
                    std::fs::read_to_string(path)
                        .map_err(|_| ProviderError::new("KBS admin authentication", None))?,
                );
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Err(ProviderError::new("KBS admin authentication", None));
                }
                Ok(Zeroizing::new(trimmed.to_owned()))
            }
        }
    }
}

pub struct TrusteeKbsClient {
    base_url: Url,
    custody_url: Option<Url>,
    auth: TrusteeAuthSource,
    http: reqwest::Client,
}

impl TrusteeKbsClient {
    fn from_env() -> anyhow::Result<Self> {
        let base_url = required_env("CONFIDENTIAL_STORAGE_KBS_URL")?;
        let custody_url = env_setting("CONFIDENTIAL_STORAGE_TRUSTEE_CUSTODY_URL")?
            .filter(|v| !v.trim().is_empty())
            .map(|url| parse_https_origin("CONFIDENTIAL_STORAGE_TRUSTEE_CUSTODY_URL", &url))
            .transpose()?;
        let ca_path = PathBuf::from(required_env("CONFIDENTIAL_STORAGE_KBS_CA_PATH")?);
        let ca_pem = std::fs::read(&ca_path).map_err(|error| {
            anyhow::anyhow!(
                "failed to read public KBS CA at {}: {error}",
                ca_path.display()
            )
        })?;
        Ok(Self {
            base_url: parse_https_origin("CONFIDENTIAL_STORAGE_KBS_URL", &base_url)?,
            custody_url,
            auth: TrusteeAuthSource::from_env()?,
            http: restricted_http_client(Duration::from_secs(30), true, Some(&ca_pem))?,
        })
    }

    #[cfg(test)]
    fn for_test(base_url: Url, admin_token_file: PathBuf) -> Self {
        Self {
            base_url,
            custody_url: None,
            auth: TrusteeAuthSource::StaticTokenFile(admin_token_file),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
        }
    }

    #[cfg(test)]
    fn for_test_scoped(base_url: Url, custody_url: Url, signer: ScopedJwtSigner) -> Self {
        Self {
            base_url,
            custody_url: Some(custody_url),
            auth: TrusteeAuthSource::ShortLivedScoped(Box::new(signer)),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
        }
    }

    /// Requests Trustee to generate a fresh 32-byte workspace LUKS DEK strictly
    /// inside SEV-SNP RAM and return only public metadata (`key_uri`,
    /// `key_sha256`) plus the `TMWK`-AEAD-wrapped ciphertext envelope.
    pub async fn generate_key_in_tee(
        &self,
        environment_id: &str,
    ) -> Result<GeneratedDekResult, ProviderError> {
        validate_environment_id(environment_id)
            .map_err(|_| ProviderError::new("KBS in-TEE key generation validation", None))?;
        let mut url = self
            .custody_url
            .clone()
            .unwrap_or_else(|| self.base_url.clone());
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| ProviderError::new("KBS custody URL construction", None))?;
            path.pop_if_empty().extend(["v1", "keys", "generate"]);
        }
        let token = self.auth.bearer_token(AuthScope::DekGenerate)?;
        let response = self
            .http
            .post(url)
            .bearer_auth(token.as_str())
            .json(&serde_json::json!({
                "environmentId": environment_id,
                "keyVersion": KEY_VERSION,
            }))
            .send()
            .await
            .map_err(|_| ProviderError::new("KBS in-TEE key generation", None))?;
        if !response.status().is_success() {
            return Err(ProviderError::new(
                "KBS in-TEE key generation",
                Some(response.status()),
            ));
        }
        decode_provider_response(response, "KBS in-TEE key generation").await
    }

    fn resource_url(&self, collection: &'static str, tag: &str) -> Result<Url, ProviderError> {
        if tag.is_empty()
            || tag.len() > 253
            || !tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(ProviderError::new("KBS resource path validation", None));
        }
        let mut url = self.base_url.clone();
        let mut path = url
            .path_segments_mut()
            .map_err(|_| ProviderError::new("KBS URL construction", None))?;
        path.pop_if_empty()
            .extend(["kbs", "v0", "resource", "default", collection, tag]);
        drop(path);
        Ok(url)
    }

    fn key_resource_url(&self, environment_id: &str) -> Result<Url, ProviderError> {
        validate_environment_id(environment_id)
            .map_err(|_| ProviderError::new("KBS resource path validation", None))?;
        self.resource_url("codewire-workspace-luks", environment_id)
    }

    fn binding_secret_resource_url(&self, environment_id: &str) -> Result<Url, ProviderError> {
        validate_environment_id(environment_id)
            .map_err(|_| ProviderError::new("KBS binding secret path validation", None))?;
        self.resource_url(KBS_BINDING_RESOURCE_TYPE, environment_id)
    }

    fn manifest_resource_url(&self, uri: &str) -> Result<Url, ProviderError> {
        let prefix = format!("kbs:///{KBS_MANIFEST_RESOURCE_PREFIX}/sha256-");
        let fingerprint = uri
            .strip_prefix(&prefix)
            .ok_or_else(|| ProviderError::new("KBS manifest path validation", None))?;
        let canonical = manifest_uri(fingerprint)
            .map_err(|_| ProviderError::new("KBS manifest path validation", None))?;
        if canonical != uri {
            return Err(ProviderError::new("KBS manifest path validation", None));
        }
        self.resource_url(
            "codewire-storage-manifests",
            &format!("sha256-{fingerprint}"),
        )
    }

    fn reference_value_url(&self) -> Result<Url, ProviderError> {
        let mut url = self.base_url.clone();
        let mut path = url
            .path_segments_mut()
            .map_err(|_| ProviderError::new("KBS authorization URL construction", None))?;
        path.pop_if_empty().extend(["kbs", "v0", "reference-value"]);
        drop(path);
        Ok(url)
    }

    async fn set_reference_value(
        &self,
        reference_id: String,
        value: serde_json::Value,
        scope: AuthScope,
        stage: &'static str,
    ) -> Result<(), ProviderError> {
        let mut references = serde_json::Map::new();
        references.insert(reference_id, value);
        let provenance =
            serde_json::to_vec(&references).map_err(|_| ProviderError::new(stage, None))?;
        let message = serde_json::json!({
            "version": "0.1.0",
            "type": "sample",
            "payload": STANDARD.encode(provenance),
        });
        let token = self.auth.bearer_token(scope)?;
        let response = self
            .http
            .post(self.reference_value_url()?)
            .bearer_auth(token.as_str())
            .json(&message)
            .send()
            .await
            .map_err(|_| ProviderError::new(stage, None))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(ProviderError::new(stage, Some(response.status())))
        }
    }
}

#[async_trait]
impl KbsAdmin for TrusteeKbsClient {
    async fn set_key_resource(
        &self,
        environment_id: &str,
        key: &[u8],
    ) -> Result<(), ProviderError> {
        if key.len() != KEY_BYTES {
            return Err(ProviderError::new("KBS key validation", None));
        }
        let token = self.auth.bearer_token(AuthScope::DekGenerate)?;
        let response = self
            .http
            .post(self.key_resource_url(environment_id)?)
            .bearer_auth(token.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(key.to_vec())
            .send()
            .await
            .map_err(|_| ProviderError::new("KBS resource provision", None))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(ProviderError::new(
                "KBS resource provision",
                Some(response.status()),
            ))
        }
    }

    async fn set_binding_secret_resource(
        &self,
        environment_id: &str,
        secret: &[u8],
    ) -> Result<(), ProviderError> {
        if secret.len() != KEY_BYTES {
            return Err(ProviderError::new("KBS binding secret validation", None));
        }
        let token = self.auth.bearer_token(AuthScope::ManifestWrite)?;
        let response = self
            .http
            .post(self.binding_secret_resource_url(environment_id)?)
            .bearer_auth(token.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(secret.to_vec())
            .send()
            .await
            .map_err(|_| ProviderError::new("KBS binding secret provision", None))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(ProviderError::new(
                "KBS binding secret provision",
                Some(response.status()),
            ))
        }
    }

    async fn set_manifest_resource(
        &self,
        manifest_uri: &str,
        manifest: &[u8],
    ) -> Result<(), ProviderError> {
        if manifest.is_empty() || manifest.len() > 64 * 1024 {
            return Err(ProviderError::new("KBS manifest validation", None));
        }
        let expected_uri = crate::confidential_storage::manifest_uri(&hex_sha256(manifest))
            .map_err(|_| ProviderError::new("KBS manifest validation", None))?;
        if expected_uri != manifest_uri {
            return Err(ProviderError::new("KBS manifest validation", None));
        }
        let token = self.auth.bearer_token(AuthScope::ManifestWrite)?;
        let response = self
            .http
            .post(self.manifest_resource_url(manifest_uri)?)
            .bearer_auth(token.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(manifest.to_vec())
            .send()
            .await
            .map_err(|_| ProviderError::new("KBS manifest provision", None))?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(ProviderError::new(
                "KBS manifest provision",
                Some(response.status()),
            ))
        }
    }

    async fn set_init_data_authorization(
        &self,
        environment_id: &str,
        storage_manifest_tag: &str,
        init_data_sha256: &str,
    ) -> Result<(), ProviderError> {
        validate_environment_id(environment_id)
            .map_err(|_| ProviderError::new("KBS init-data authorization validation", None))?;
        storage_manifest_tag
            .strip_prefix("sha256-")
            .filter(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            })
            .ok_or_else(|| ProviderError::new("KBS init-data authorization validation", None))?;
        if init_data_sha256.len() != 64
            || !init_data_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(ProviderError::new(
                "KBS init-data authorization validation",
                None,
            ));
        }

        self.set_reference_value(
            format!("{CPV_INIT_DATA_AUTHORIZATION_PREFIX}/{environment_id}"),
            serde_json::json!({
                "schema_version": 1,
                "state": "authorized",
                "environment_id": environment_id,
                "storage_manifest_tag": storage_manifest_tag,
                "init_data_sha256": init_data_sha256,
            }),
            AuthScope::RvpsAuthorize,
            "KBS init-data authorization provision",
        )
        .await
    }

    async fn revoke_init_data_authorization(
        &self,
        environment_id: &str,
    ) -> Result<(), ProviderError> {
        validate_environment_id(environment_id)
            .map_err(|_| ProviderError::new("KBS init-data authorization validation", None))?;
        self.set_reference_value(
            format!("{CPV_INIT_DATA_AUTHORIZATION_PREFIX}/{environment_id}"),
            serde_json::json!({
                "schema_version": 1,
                "state": "revoked",
                "environment_id": environment_id,
            }),
            AuthScope::RvpsRevoke,
            "KBS init-data authorization revoke",
        )
        .await
    }

    async fn delete_binding_secret_resource(
        &self,
        environment_id: &str,
    ) -> Result<(), ProviderError> {
        let token = self.auth.bearer_token(AuthScope::ResourceDelete)?;
        let response = self
            .http
            .delete(self.binding_secret_resource_url(environment_id)?)
            .bearer_auth(token.as_str())
            .send()
            .await
            .map_err(|_| ProviderError::new("KBS binding secret delete", None))?;
        if response.status().is_success() || response.status() == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(ProviderError::new(
                "KBS binding secret delete",
                Some(response.status()),
            ))
        }
    }

    async fn delete_manifest_resource(&self, manifest_uri: &str) -> Result<(), ProviderError> {
        let token = self.auth.bearer_token(AuthScope::ResourceDelete)?;
        let response = self
            .http
            .delete(self.manifest_resource_url(manifest_uri)?)
            .bearer_auth(token.as_str())
            .send()
            .await
            .map_err(|_| ProviderError::new("KBS manifest delete", None))?;
        if response.status().is_success() || response.status() == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(ProviderError::new(
                "KBS manifest delete",
                Some(response.status()),
            ))
        }
    }

    async fn delete_key_resource(&self, environment_id: &str) -> Result<(), ProviderError> {
        let token = self.auth.bearer_token(AuthScope::ResourceDelete)?;
        let response = self
            .http
            .delete(self.key_resource_url(environment_id)?)
            .bearer_auth(token.as_str())
            .send()
            .await
            .map_err(|_| ProviderError::new("KBS resource delete", None))?;
        if response.status().is_success() || response.status() == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(ProviderError::new(
                "KBS resource delete",
                Some(response.status()),
            ))
        }
    }
}

async fn decode_provider_response<T: for<'de> Deserialize<'de>>(
    response: reqwest::Response,
    stage: &'static str,
) -> Result<T, ProviderError> {
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ProviderError::new(stage, None))?;
        if body.len().saturating_add(chunk.len()) > MAX_PROVIDER_RESPONSE_BYTES {
            return Err(ProviderError::new(stage, None));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| ProviderError::new(stage, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::to_bytes;
    use axum::extract::Request;
    use axum::response::IntoResponse;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::sync::Mutex as StdMutex;

    const ENVIRONMENT_ID: &str = "be31063a-8ec8-46d5-aa17-75cda1729370";

    fn user(is_admin: bool, via_api_key: bool) -> AuthUser {
        AuthUser {
            user_id: "test-user".into(),
            org_id: Some("test-org".into()),
            is_admin,
            via_api_key,
        }
    }

    struct MemoryMetadata {
        values: Mutex<BTreeMap<String, Metadata>>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    #[async_trait]
    impl MetadataStore for MemoryMetadata {
        async fn begin_core(
            &self,
            environment_id: &str,
            device_size_bytes: u64,
        ) -> anyhow::Result<Metadata> {
            self.events.lock().await.push("metadata.core");
            let mut values = self.values.lock().await;
            let volume_version = manifest_volume_version(environment_id);
            let value = values
                .entry(environment_id.into())
                .or_insert_with(|| Metadata {
                    environment_id: environment_id.into(),
                    kbs_uri: kbs_uri(environment_id),
                    openbao_path: openbao_path(environment_id),
                    version: 1,
                    sha256_fingerprint: None,
                    state: "provisioning".into(),
                    last_redacted_error: None,
                    manifest_uri: None,
                    volume_id: environment_id.into(),
                    volume_version,
                    manifest_schema_version: MANIFEST_SCHEMA_VERSION,
                    device_size_bytes,
                    luks_uuid: "f617a73e-b03d-4b58-b1ae-354c72276ea0".into(),
                    protection_profile: PROTECTION_PROFILE.into(),
                    protection_profile_version: PROTECTION_PROFILE_VERSION,
                    backing_claim_name: BACKING_CLAIM_NAME.into(),
                    manifest_sha256_fingerprint: None,
                });
            if value.device_size_bytes != device_size_bytes {
                anyhow::bail!("confidential storage size changed");
            }
            if !matches!(value.state.as_str(), "deleting" | "deleted") {
                value.state = "provisioning".into();
                value.last_redacted_error = None;
            }
            Ok(value.clone())
        }

        async fn bind_content(
            &self,
            id: &str,
            key_fingerprint: &str,
            manifest_uri: &str,
            manifest_fingerprint: &str,
        ) -> anyhow::Result<Metadata> {
            self.events.lock().await.push("metadata.bind");
            let mut values = self.values.lock().await;
            let value = values.get_mut(id).unwrap();
            if value
                .sha256_fingerprint
                .as_deref()
                .is_some_and(|old| old != key_fingerprint)
                || value
                    .manifest_uri
                    .as_deref()
                    .is_some_and(|old| old != manifest_uri)
                || value
                    .manifest_sha256_fingerprint
                    .as_deref()
                    .is_some_and(|old| old != manifest_fingerprint)
            {
                anyhow::bail!("content binding mismatch");
            }
            value.sha256_fingerprint = Some(key_fingerprint.into());
            value.manifest_uri = Some(manifest_uri.into());
            value.manifest_sha256_fingerprint = Some(manifest_fingerprint.into());
            Ok(value.clone())
        }

        async fn mark_ready(&self, id: &str) -> anyhow::Result<()> {
            self.events.lock().await.push("metadata.ready");
            self.values.lock().await.get_mut(id).unwrap().state = "ready".into();
            Ok(())
        }

        async fn mark_error(&self, id: &str, error: &str) -> anyhow::Result<()> {
            self.events.lock().await.push("metadata.error");
            let mut values = self.values.lock().await;
            let value = values.get_mut(id).unwrap();
            value.state = "error".into();
            value.last_redacted_error = Some(error.into());
            Ok(())
        }

        async fn mark_deleting(&self, id: &str) -> anyhow::Result<Option<String>> {
            self.events.lock().await.push("metadata.deleting");
            let mut values = self.values.lock().await;
            let value = values.entry(id.into()).or_insert_with(|| Metadata {
                environment_id: id.into(),
                kbs_uri: kbs_uri(id),
                openbao_path: openbao_path(id),
                version: 1,
                sha256_fingerprint: None,
                state: "deleting".into(),
                last_redacted_error: None,
                manifest_uri: None,
                volume_id: id.into(),
                volume_version: manifest_volume_version(id),
                manifest_schema_version: MANIFEST_SCHEMA_VERSION,
                device_size_bytes: 20 * 1024 * 1024 * 1024,
                luks_uuid: "f617a73e-b03d-4b58-b1ae-354c72276ea0".into(),
                protection_profile: PROTECTION_PROFILE.into(),
                protection_profile_version: PROTECTION_PROFILE_VERSION,
                backing_claim_name: BACKING_CLAIM_NAME.into(),
                manifest_sha256_fingerprint: None,
            });
            value.state = "deleting".into();
            Ok(value.manifest_uri.clone())
        }

        async fn mark_deleted(&self, id: &str) -> anyhow::Result<()> {
            self.events.lock().await.push("metadata.deleted");
            self.values.lock().await.get_mut(id).unwrap().state = "deleted".into();
            Ok(())
        }
    }

    struct MemoryRecovery {
        key: Mutex<Option<Zeroizing<Vec<u8>>>>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    #[async_trait]
    impl RecoveryKeyStore for MemoryRecovery {
        async fn read_existing(
            &self,
            _: &str,
        ) -> Result<Option<Zeroizing<Vec<u8>>>, ProviderError> {
            self.events.lock().await.push("openbao.read");
            Ok(self
                .key
                .lock()
                .await
                .as_ref()
                .map(|key| Zeroizing::new(key.to_vec())))
        }

        async fn get_or_create(&self, _: &str) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
            self.events.lock().await.push("openbao.get-or-create");
            let mut key = self.key.lock().await;
            Ok(Zeroizing::new(
                key.get_or_insert_with(|| Zeroizing::new(vec![0x5a; KEY_BYTES]))
                    .to_vec(),
            ))
        }

        async fn delete(&self, _: &str) -> Result<(), ProviderError> {
            self.events.lock().await.push("openbao.delete");
            *self.key.lock().await = None;
            Ok(())
        }
    }

    struct MemoryKbs {
        values: Mutex<Vec<Zeroizing<Vec<u8>>>>,
        manifests: Mutex<Vec<(String, Vec<u8>)>>,
        authorizations: Mutex<Vec<(String, String, String)>>,
        fail: bool,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    #[async_trait]
    impl KbsAdmin for MemoryKbs {
        async fn set_key_resource(&self, _: &str, key: &[u8]) -> Result<(), ProviderError> {
            self.events.lock().await.push("kbs.key-set");
            if self.fail {
                return Err(ProviderError::new("KBS resource provision", None));
            }
            self.values.lock().await.push(Zeroizing::new(key.to_vec()));
            Ok(())
        }

        async fn set_manifest_resource(
            &self,
            uri: &str,
            manifest: &[u8],
        ) -> Result<(), ProviderError> {
            self.events.lock().await.push("kbs.manifest-set");
            self.manifests
                .lock()
                .await
                .push((uri.into(), manifest.to_vec()));
            Ok(())
        }

        async fn set_binding_secret_resource(
            &self,
            _: &str,
            secret: &[u8],
        ) -> Result<(), ProviderError> {
            self.events.lock().await.push("kbs.binding-secret-set");
            if self.fail || secret.len() != KEY_BYTES {
                return Err(ProviderError::new("KBS binding secret provision", None));
            }
            Ok(())
        }

        async fn set_init_data_authorization(
            &self,
            environment_id: &str,
            storage_manifest_tag: &str,
            init_data_sha256: &str,
        ) -> Result<(), ProviderError> {
            self.events.lock().await.push("kbs.authorization-set");
            self.authorizations.lock().await.push((
                environment_id.into(),
                storage_manifest_tag.into(),
                init_data_sha256.into(),
            ));
            Ok(())
        }

        async fn revoke_init_data_authorization(&self, _: &str) -> Result<(), ProviderError> {
            self.events.lock().await.push("kbs.authorization-revoke");
            self.authorizations.lock().await.clear();
            Ok(())
        }

        async fn delete_binding_secret_resource(&self, _: &str) -> Result<(), ProviderError> {
            self.events.lock().await.push("kbs.binding-secret-delete");
            Ok(())
        }

        async fn delete_manifest_resource(&self, _: &str) -> Result<(), ProviderError> {
            self.events.lock().await.push("kbs.manifest-delete");
            self.manifests.lock().await.clear();
            Ok(())
        }

        async fn delete_key_resource(&self, _: &str) -> Result<(), ProviderError> {
            self.events.lock().await.push("kbs.key-delete");
            self.values.lock().await.clear();
            Ok(())
        }
    }

    struct MemoryHarness {
        manager: ConfidentialStorageManager,
        metadata: Arc<MemoryMetadata>,
        kbs: Arc<MemoryKbs>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    fn manager(fail_kbs: bool) -> MemoryHarness {
        let events = Arc::new(Mutex::new(Vec::new()));
        let metadata = Arc::new(MemoryMetadata {
            values: Mutex::new(BTreeMap::new()),
            events: events.clone(),
        });
        let recovery = Arc::new(MemoryRecovery {
            key: Mutex::new(None),
            events: events.clone(),
        });
        let kbs = Arc::new(MemoryKbs {
            values: Mutex::new(Vec::new()),
            manifests: Mutex::new(Vec::new()),
            authorizations: Mutex::new(Vec::new()),
            fail: fail_kbs,
            events: events.clone(),
        });
        MemoryHarness {
            manager: ConfidentialStorageManager::new(metadata.clone(), recovery, kbs.clone()),
            metadata,
            kbs,
            events,
        }
    }

    #[tokio::test]
    async fn create_retries_reuse_one_key_and_reconcile_kbs() {
        let MemoryHarness {
            manager,
            metadata,
            kbs,
            events,
        } = manager(false);
        manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap();
        let first = metadata.values.lock().await[ENVIRONMENT_ID]
            .sha256_fingerprint
            .clone();
        manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap();
        let second = metadata.values.lock().await[ENVIRONMENT_ID]
            .sha256_fingerprint
            .clone();
        assert_eq!(first, second);
        assert_eq!(metadata.values.lock().await[ENVIRONMENT_ID].state, "ready");
        let manifests = kbs.manifests.lock().await;
        assert_eq!(manifests.len(), 2);
        assert_eq!(manifests[0], manifests[1], "retry changed the manifest");
        let (uri, manifest_bytes) = &manifests[0];
        let documented_fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../codewire-orchestration/tests/fixtures/codewire-cpv-manifest-v3.fixture.json"
        ))
        .unwrap();
        assert_eq!(
            manifest_bytes.as_slice(),
            documented_fixture["canonicalManifest"]
                .as_str()
                .unwrap()
                .as_bytes(),
            "serialized manifest drifted from the documented exact bytes"
        );
        assert_eq!(
            uri,
            documented_fixture["manifestUri"].as_str().unwrap(),
            "manifest URI drifted from the documented content address"
        );
        assert_eq!(
            uri,
            &manifest_uri(&hex_sha256(manifest_bytes)).unwrap(),
            "manifest resource is not content addressed"
        );
        let manifest: serde_json::Value = serde_json::from_slice(manifest_bytes).unwrap();
        let key_fingerprint = hex_sha256(&[0x5a; KEY_BYTES]);
        assert_eq!(
            manifest,
            serde_json::json!({
                "schemaVersion": 3,
                "volumeId": ENVIRONMENT_ID,
                "volumeVersion": "be31063a-8ec8-46d5-aa17-75cda1729370-v3",
                "deviceSizeBytes": 20_u64 * 1024 * 1024 * 1024,
                "access": "readWrite",
                "protection": {
                    "type": "luks2-integrity-rw",
                    "profileVersion": 1,
                    "keyUri": "kbs:///default/codewire-workspace-luks/be31063a-8ec8-46d5-aa17-75cda1729370",
                    "keySha256": key_fingerprint,
                    "luksUuid": "f617a73e-b03d-4b58-b1ae-354c72276ea0",
                },
            })
        );
        assert!(
            !String::from_utf8_lossy(manifest_bytes).contains("WlpaWlpa"),
            "manifest must not contain the encoded recovery key"
        );
        drop(manifests);
        assert_eq!(
            events.lock().await.as_slice(),
            [
                "metadata.core",
                "openbao.get-or-create",
                "metadata.bind",
                "kbs.key-set",
                "kbs.manifest-set",
                "metadata.ready",
                "metadata.core",
                "openbao.read",
                "metadata.bind",
                "kbs.key-set",
                "kbs.manifest-set",
                "metadata.ready",
            ]
        );
    }

    #[tokio::test]
    async fn init_data_authorization_binds_exact_bytes_and_manifest() {
        let MemoryHarness {
            manager,
            kbs,
            events,
            ..
        } = manager(false);
        let manifest_uri = manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap();
        events.lock().await.clear();
        let init_data = b"exact raw init-data TOML bytes\n";

        let digest = manager
            .authorize_init_data(ENVIRONMENT_ID, &manifest_uri, init_data)
            .await
            .unwrap();

        assert_eq!(digest, hex_sha256(init_data));
        assert_eq!(
            events.lock().await.as_slice(),
            ["kbs.binding-secret-set", "kbs.authorization-set"]
        );
        assert_eq!(
            kbs.authorizations.lock().await.as_slice(),
            [(
                ENVIRONMENT_ID.to_string(),
                manifest_resource_tag(&manifest_uri).unwrap().to_string(),
                hex_sha256(init_data),
            )]
        );

        let count = kbs.authorizations.lock().await.len();
        assert!(
            manager
                .authorize_init_data(
                    ENVIRONMENT_ID,
                    "kbs:///default/not-approved/value",
                    init_data
                )
                .await
                .is_err()
        );
        assert_eq!(kbs.authorizations.lock().await.len(), count);
    }

    #[tokio::test]
    async fn a_stop_withdraws_the_init_data_authorization() {
        let MemoryHarness {
            manager,
            kbs,
            events,
            ..
        } = manager(false);
        let manifest_uri = manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap();
        manager
            .authorize_init_data(ENVIRONMENT_ID, &manifest_uri, b"init-data\n")
            .await
            .unwrap();
        events.lock().await.clear();

        manager.revoke_init_data(ENVIRONMENT_ID).await.unwrap();
        assert_eq!(
            events.lock().await.as_slice(),
            ["kbs.authorization-revoke", "kbs.binding-secret-delete"]
        );
        assert!(kbs.authorizations.lock().await.is_empty());
        // Idempotent, and only for a canonical environment UUID.
        manager.revoke_init_data(ENVIRONMENT_ID).await.unwrap();
        assert!(manager.revoke_init_data("env-1").await.is_err());
        assert_eq!(
            events.lock().await.as_slice(),
            [
                "kbs.authorization-revoke",
                "kbs.binding-secret-delete",
                "kbs.authorization-revoke",
                "kbs.binding-secret-delete",
            ]
        );
    }

    #[tokio::test]
    async fn existing_fingerprint_never_recreates_a_missing_recovery_key() {
        let MemoryHarness {
            manager,
            metadata,
            events,
            ..
        } = manager(false);
        metadata.values.lock().await.insert(
            ENVIRONMENT_ID.into(),
            Metadata {
                environment_id: ENVIRONMENT_ID.into(),
                kbs_uri: kbs_uri(ENVIRONMENT_ID),
                openbao_path: openbao_path(ENVIRONMENT_ID),
                version: 1,
                sha256_fingerprint: Some(hex_sha256(&[0x5a; KEY_BYTES])),
                state: "ready".into(),
                last_redacted_error: None,
                manifest_uri: None,
                volume_id: ENVIRONMENT_ID.into(),
                volume_version: manifest_volume_version(ENVIRONMENT_ID),
                manifest_schema_version: MANIFEST_SCHEMA_VERSION,
                device_size_bytes: 20 * 1024 * 1024 * 1024,
                luks_uuid: "f617a73e-b03d-4b58-b1ae-354c72276ea0".into(),
                protection_profile: PROTECTION_PROFILE.into(),
                protection_profile_version: PROTECTION_PROFILE_VERSION,
                backing_claim_name: BACKING_CLAIM_NAME.into(),
                manifest_sha256_fingerprint: None,
            },
        );

        let error = manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "confidential storage recovery key missing failed"
        );
        assert_eq!(
            events.lock().await.as_slice(),
            ["metadata.core", "openbao.read", "metadata.error"]
        );
        assert_eq!(metadata.values.lock().await[ENVIRONMENT_ID].state, "error");
    }

    #[tokio::test]
    async fn size_change_is_rejected_before_any_provider_mutation() {
        let MemoryHarness {
            manager,
            metadata,
            kbs,
            events,
        } = manager(false);
        manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap();
        events.lock().await.clear();
        let key_publications = kbs.values.lock().await.len();
        let manifest_publications = kbs.manifests.lock().await.len();

        let error = manager.ensure_ready(ENVIRONMENT_ID, 40).await.unwrap_err();

        assert_eq!(error.to_string(), "confidential storage size changed");
        assert_eq!(events.lock().await.as_slice(), ["metadata.core"]);
        assert_eq!(kbs.values.lock().await.len(), key_publications);
        assert_eq!(kbs.manifests.lock().await.len(), manifest_publications);
        assert_eq!(
            metadata.values.lock().await[ENVIRONMENT_ID].device_size_bytes,
            20 * 1024 * 1024 * 1024
        );
    }

    #[tokio::test]
    async fn persisted_schema_or_profile_drift_is_rejected_before_provider_mutation() {
        let MemoryHarness {
            manager,
            metadata,
            kbs,
            events,
        } = manager(false);
        manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap();
        let key_publications = kbs.values.lock().await.len();
        let manifest_publications = kbs.manifests.lock().await.len();

        let mutations: [fn(&mut Metadata); 2] = [
            |value: &mut Metadata| value.manifest_schema_version = 2,
            |value: &mut Metadata| value.protection_profile_version = 2,
        ];
        for mutate in mutations {
            {
                let mut values = metadata.values.lock().await;
                let value = values.get_mut(ENVIRONMENT_ID).unwrap();
                mutate(value);
            }
            events.lock().await.clear();

            let error = manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                "confidential storage persisted contract changed"
            );
            assert_eq!(events.lock().await.as_slice(), ["metadata.core"]);
            assert_eq!(kbs.values.lock().await.len(), key_publications);
            assert_eq!(kbs.manifests.lock().await.len(), manifest_publications);

            let mut values = metadata.values.lock().await;
            let value = values.get_mut(ENVIRONMENT_ID).unwrap();
            value.manifest_schema_version = MANIFEST_SCHEMA_VERSION;
            value.protection_profile_version = PROTECTION_PROFILE_VERSION;
        }
    }

    #[tokio::test]
    async fn stored_content_substitution_is_rejected_before_kbs_mutation() {
        let MemoryHarness {
            manager,
            metadata,
            kbs,
            events,
        } = manager(false);
        manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap();
        events.lock().await.clear();
        let key_publications = kbs.values.lock().await.len();
        let manifest_publications = kbs.manifests.lock().await.len();
        metadata
            .values
            .lock()
            .await
            .get_mut(ENVIRONMENT_ID)
            .expect("confidential storage metadata")
            .manifest_uri = Some(
            "kbs:///default/codewire-storage-manifests/sha256-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                .into(),
        );

        let error = manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap_err();

        assert_eq!(error.to_string(), "content binding mismatch");
        assert_eq!(
            events.lock().await.as_slice(),
            ["metadata.core", "openbao.read", "metadata.bind"]
        );
        assert_eq!(kbs.values.lock().await.len(), key_publications);
        assert_eq!(kbs.manifests.lock().await.len(), manifest_publications);
    }

    #[tokio::test]
    async fn kbs_failure_is_redacted_and_never_marks_ready() {
        let MemoryHarness {
            manager, metadata, ..
        } = manager(true);
        let error = manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "confidential storage KBS resource provision failed"
        );
        let value = &metadata.values.lock().await[ENVIRONMENT_ID];
        assert_eq!(value.state, "error");
        assert_eq!(
            value.last_redacted_error.as_deref(),
            Some("KBS resource provision failed")
        );
    }

    #[tokio::test]
    async fn deletion_order_keeps_recovery_until_kbs_is_gone() {
        let MemoryHarness {
            manager,
            metadata,
            events,
            ..
        } = manager(false);
        manager.ensure_ready(ENVIRONMENT_ID, 20).await.unwrap();
        events.lock().await.clear();
        manager
            .delete_after_storage_absent(ENVIRONMENT_ID)
            .await
            .unwrap();
        assert_eq!(
            events.lock().await.as_slice(),
            [
                "metadata.deleting",
                "kbs.authorization-revoke",
                "kbs.binding-secret-delete",
                "kbs.manifest-delete",
                "kbs.key-delete",
                "openbao.delete",
                "metadata.deleted",
            ]
        );
        assert_eq!(
            metadata.values.lock().await[ENVIRONMENT_ID].state,
            "deleted"
        );
    }

    #[test]
    fn identifiers_and_provider_urls_fail_closed() {
        assert!(validate_environment_id(ENVIRONMENT_ID).is_ok());
        assert!(validate_environment_id("not-a-uuid").is_err());
        assert_eq!(
            kbs_uri(ENVIRONMENT_ID),
            "kbs:///default/codewire-workspace-luks/be31063a-8ec8-46d5-aa17-75cda1729370"
        );
        assert_eq!(
            manifest_volume_version(ENVIRONMENT_ID),
            "be31063a-8ec8-46d5-aa17-75cda1729370-v3"
        );
        let manifest_resource_uri = "kbs:///default/codewire-storage-manifests/sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            super::manifest_uri("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .unwrap(),
            manifest_resource_uri
        );
        assert_eq!(
            manifest_resource_tag(manifest_resource_uri),
            Some("sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            manifest_resource_tag(&format!("{manifest_resource_uri}?query=1")),
            None
        );
        assert!(manifest_uri("not-a-digest").is_err());
        assert_eq!(device_size_bytes(20).unwrap(), 20 * 1024 * 1024 * 1024);
        assert!(device_size_bytes(0).is_err());
    }

    /// Production sets no confidential-storage switch and opts no
    /// organization in, so it refuses every confidential create and start, to
    /// administrators and API keys alike, before reading any organization.
    #[tokio::test]
    async fn a_deployment_without_the_switch_refuses_confidential_to_everyone() {
        let production = FeatureFlags::from_settings(None).unwrap();
        assert!(!production.enabled);
        // Never connected: the refusal comes before any database read.
        let pool = PgPool::connect_lazy("postgres://unreachable.invalid/none").unwrap();
        for user in [
            user(true, false),
            user(false, false),
            user(true, true),
            user(false, true),
        ] {
            let refusal =
                require_confidential_access(&pool, production, &user, "test-org", "confidential")
                    .await
                    .unwrap_err();
            assert!(
                matches!(
                    refusal,
                    AppError::Coded {
                        code: "CONFIDENTIAL_STORAGE_DISABLED",
                        ..
                    }
                ),
                "{refusal:?}"
            );
            require_confidential_access(&pool, production, &user, "test-org", "standard")
                .await
                .unwrap();
        }
        assert!(FeatureFlags::from_settings(Some("true")).unwrap().enabled);
        assert!(FeatureFlags::from_settings(Some("yes")).is_err());
    }

    /// With the switch on, only a member of an opted-in, active organization
    /// is served, by user session or by an API key bound to that organization;
    /// global administration grants nothing by itself.
    #[tokio::test]
    #[ignore = "requires checked-in disposable TEST_DATABASE_URL"]
    async fn only_members_of_an_opted_in_organization_reach_confidential() -> anyhow::Result<()> {
        use crate::test_database_support::TestDatabase;
        let database = TestDatabase::create().await?;
        let result = async {
            let pool = &database.pool;
            database.user("confidential-member").await?;
            database.user("confidential-outsider").await?;
            database.organization("confidential-in").await?;
            database.organization("confidential-out").await?;
            sqlx::query(
                "INSERT INTO org_members (id,org_id,user_id,role) VALUES \
                 ('m-in','confidential-in','confidential-member','member'), \
                 ('m-out','confidential-out','confidential-member','member')",
            )
            .execute(pool)
            .await?;
            sqlx::query(
                "UPDATE organizations SET confidential_environments_enabled=true \
                 WHERE id='confidential-in'",
            )
            .execute(pool)
            .await?;
            let on = FeatureFlags { enabled: true };
            let caller = |user_id: &str, org: &str, is_admin: bool, via_api_key: bool| AuthUser {
                user_id: user_id.into(),
                org_id: Some(org.into()),
                is_admin,
                via_api_key,
            };
            let code = |result: AppResult<()>| match result {
                Ok(()) => "ok",
                Err(AppError::Coded { code, .. }) => code,
                Err(_) => "other",
            };
            let cases = [
                // A member, by session or by an API key for this organization.
                (
                    caller("confidential-member", "confidential-in", false, false),
                    "confidential-in",
                    "ok",
                ),
                (
                    caller("confidential-member", "confidential-in", false, true),
                    "confidential-in",
                    "ok",
                ),
                // The same member's organization that has not opted in.
                (
                    caller("confidential-member", "confidential-out", false, false),
                    "confidential-out",
                    "CONFIDENTIAL_NOT_ENABLED",
                ),
                // A non-member, even a global administrator.
                (
                    caller("confidential-outsider", "confidential-in", true, false),
                    "confidential-in",
                    "CONFIDENTIAL_MEMBERSHIP_REQUIRED",
                ),
                // An API key bound to another organization.
                (
                    caller("confidential-member", "confidential-out", false, true),
                    "confidential-in",
                    "CONFIDENTIAL_MEMBERSHIP_REQUIRED",
                ),
            ];
            for (user, org, want) in cases {
                let got =
                    code(require_confidential_access(pool, on, &user, org, "confidential").await);
                anyhow::ensure!(got == want, "{user:?} in {org}: {got}, want {want}");
            }
            // An organization being deleted serves no one.
            sqlx::query(
                "UPDATE organizations SET deletion_state='deleting', deletion_generation=1, \
                 deletion_operation_id='op', deletion_workflow_id='wf', \
                 deletion_requested_at=now(), deletion_phase='start' WHERE id='confidential-in'",
            )
            .execute(pool)
            .await?;
            let member = caller("confidential-member", "confidential-in", false, false);
            let got = code(
                require_confidential_access(pool, on, &member, "confidential-in", "confidential")
                    .await,
            );
            anyhow::ensure!(got == "CONFIDENTIAL_MEMBERSHIP_REQUIRED", "{got}");
            Ok(())
        }
        .await;
        database.finish(result).await
    }

    #[tokio::test]
    async fn openbao_kv_uses_exact_create_only_path_and_metadata_delete() {
        #[derive(Default)]
        struct FakeOpenBao {
            key: StdMutex<Option<String>>,
            requests: StdMutex<Vec<(reqwest::Method, String, String)>>,
        }

        let state = Arc::new(FakeOpenBao::default());
        let captured = state.clone();
        let app = Router::new().fallback(move |request: Request| {
            let captured = captured.clone();
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_owned();
                let token = request
                    .headers()
                    .get("X-Vault-Token")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                captured.requests.lock().unwrap().push((
                    method.clone(),
                    path.clone(),
                    token.clone(),
                ));
                match (method, path.as_str()) {
                    (reqwest::Method::GET, "/v1/sys/health") => {
                        axum::Json(json!({"cluster_id": "cluster-test"})).into_response()
                    }
                    (reqwest::Method::POST, "/v1/auth/kubernetes-codewire/login") => {
                        let body = to_bytes(request.into_body(), 4096).await.unwrap();
                        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        if body
                            != json!({
                                "role": "codewire-orchestration",
                                "jwt": "projected-jwt"
                            })
                        {
                            return StatusCode::BAD_REQUEST.into_response();
                        }
                        axum::Json(json!({
                            "auth": {"client_token": "bao-token", "lease_duration": 120}
                        }))
                        .into_response()
                    }
                    (
                        reqwest::Method::GET,
                        "/v1/codewire-confidential-dev/data/confidential-storage/be31063a-8ec8-46d5-aa17-75cda1729370",
                    ) if token == "bao-token" => match captured.key.lock().unwrap().clone() {
                        Some(key) => axum::Json(json!({"data": {"data": {(KEY_NAME): key}}}))
                            .into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    },
                    (
                        reqwest::Method::POST,
                        "/v1/codewire-confidential-dev/data/confidential-storage/be31063a-8ec8-46d5-aa17-75cda1729370",
                    ) if token == "bao-token" => {
                        let body = to_bytes(request.into_body(), 4096).await.unwrap();
                        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        if body["options"]["cas"] != 0
                            || body["data"].as_object().map(|data| data.len()) != Some(1)
                            || body["data"][KEY_NAME].as_str().is_none()
                        {
                            return StatusCode::BAD_REQUEST.into_response();
                        }
                        let mut key = captured.key.lock().unwrap();
                        if key.is_some() {
                            return StatusCode::BAD_REQUEST.into_response();
                        }
                        *key = body["data"][KEY_NAME].as_str().map(str::to_owned);
                        StatusCode::NO_CONTENT.into_response()
                    }
                    (
                        reqwest::Method::DELETE,
                        "/v1/codewire-confidential-dev/metadata/confidential-storage/be31063a-8ec8-46d5-aa17-75cda1729370",
                    ) if token == "bao-token" => {
                        *captured.key.lock().unwrap() = None;
                        StatusCode::NO_CONTENT.into_response()
                    }
                    _ => StatusCode::FORBIDDEN.into_response(),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = OpenBaoKvRecoveryKeyStore::for_test(
            Url::parse(&format!("http://{address}")).unwrap(),
            "cluster-test",
        );
        let key = Zeroizing::new(vec![0x5a; KEY_BYTES]);

        assert!(
            client
                .read_existing(ENVIRONMENT_ID)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            client.create_exact(ENVIRONMENT_ID, &key).await.unwrap(),
            key
        );
        assert_eq!(
            client
                .create_exact(ENVIRONMENT_ID, &[0x33; KEY_BYTES])
                .await
                .unwrap(),
            key
        );
        client.delete_exact(ENVIRONMENT_ID).await.unwrap();
        assert!(
            client
                .read_existing(ENVIRONMENT_ID)
                .await
                .unwrap()
                .is_none()
        );
        server.abort();

        let requests = state.requests.lock().unwrap();
        assert_eq!(
            requests
                .iter()
                .filter(|(method, path, _)| {
                    *method == reqwest::Method::POST && path.contains("/data/")
                })
                .count(),
            1
        );
        assert!(requests.iter().any(|(method, path, _)| {
            *method == reqwest::Method::DELETE && path.contains("/metadata/")
        }));
        assert_eq!(
            requests
                .iter()
                .filter(|(method, path, _)| {
                    *method == reqwest::Method::GET && path == "/v1/sys/health"
                })
                .count(),
            6,
            "every OpenBao secret request must first bind to the expected cluster"
        );
    }

    #[tokio::test]
    async fn kbs_client_uses_authenticated_exact_resource_endpoint_without_logging_body() {
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let captured = requests.clone();
        let app = Router::new().fallback(move |request: Request| {
            let captured = captured.clone();
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_string();
                let authorization = request
                    .headers()
                    .get(reqwest::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                let content_type = request
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                let body = to_bytes(request.into_body(), 64 * 1024 + 1)
                    .await
                    .unwrap()
                    .to_vec();
                captured
                    .lock()
                    .unwrap()
                    .push((method, path, authorization, content_type, body));
                StatusCode::OK
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let token_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(token_file.path(), "admin-token\n").unwrap();
        let client = TrusteeKbsClient::for_test(
            Url::parse(&format!("http://{address}")).unwrap(),
            token_file.path().to_path_buf(),
        );
        let key = Zeroizing::new(vec![0x5a; KEY_BYTES]);
        let manifest = br#"{"schemaVersion":3}"#;
        let manifest_uri = manifest_uri(&hex_sha256(manifest)).unwrap();

        let mismatch = client
            .set_manifest_resource(&manifest_uri, br#"{"schemaVersion":4}"#)
            .await
            .unwrap_err();
        assert_eq!(
            mismatch.to_string(),
            "confidential storage KBS manifest validation failed"
        );

        client.set_key_resource(ENVIRONMENT_ID, &key).await.unwrap();
        client
            .set_manifest_resource(&manifest_uri, manifest)
            .await
            .unwrap();
        let manifest_tag = manifest_resource_tag(&manifest_uri).unwrap();
        let init_data_sha256 = hex_sha256(b"exact init-data");
        client
            .set_init_data_authorization(ENVIRONMENT_ID, manifest_tag, &init_data_sha256)
            .await
            .unwrap();
        client
            .revoke_init_data_authorization(ENVIRONMENT_ID)
            .await
            .unwrap();
        client
            .delete_manifest_resource(&manifest_uri)
            .await
            .unwrap();
        client.delete_key_resource(ENVIRONMENT_ID).await.unwrap();
        server.abort();

        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 6);
        for (_, _, authorization, _, _) in requests.iter() {
            assert_eq!(authorization, "Bearer admin-token");
        }
        assert_eq!(requests[0].0, reqwest::Method::POST);
        assert_eq!(
            requests[0].1,
            "/kbs/v0/resource/default/codewire-workspace-luks/be31063a-8ec8-46d5-aa17-75cda1729370"
        );
        assert_eq!(requests[0].3, "application/octet-stream");
        assert_eq!(requests[0].4, *key);
        assert_eq!(requests[1].0, reqwest::Method::POST);
        assert_eq!(
            requests[1].1,
            format!(
                "/kbs/v0/resource/default/codewire-storage-manifests/sha256-{}",
                hex_sha256(manifest)
            )
        );
        assert_eq!(requests[1].3, "application/octet-stream");
        assert_eq!(requests[1].4, manifest);
        for (index, expected_state) in [(2, "authorized"), (3, "revoked")] {
            assert_eq!(requests[index].0, reqwest::Method::POST);
            assert_eq!(requests[index].1, "/kbs/v0/reference-value");
            assert_eq!(requests[index].3, "application/json");
            let message: serde_json::Value = serde_json::from_slice(&requests[index].4).unwrap();
            assert_eq!(message["version"], "0.1.0");
            assert_eq!(message["type"], "sample");
            let payload = STANDARD
                .decode(message["payload"].as_str().unwrap())
                .unwrap();
            let values: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            let record = &values[format!("{CPV_INIT_DATA_AUTHORIZATION_PREFIX}/{ENVIRONMENT_ID}")];
            assert_eq!(record["schema_version"], 1);
            assert_eq!(record["state"], expected_state);
            assert_eq!(record["environment_id"], ENVIRONMENT_ID);
            if expected_state == "authorized" {
                assert_eq!(record["storage_manifest_tag"], manifest_tag);
                assert_eq!(record["init_data_sha256"], init_data_sha256);
            } else {
                assert!(record.get("storage_manifest_tag").is_none());
                assert!(record.get("init_data_sha256").is_none());
            }
        }
        assert_eq!(requests[4].0, reqwest::Method::DELETE);
        assert_eq!(requests[4].1, requests[1].1);
        assert!(requests[4].4.is_empty());
        assert_eq!(requests[5].0, reqwest::Method::DELETE);
        assert_eq!(requests[5].1, requests[0].1);
        assert!(requests[5].4.is_empty());
    }

    #[tokio::test]
    async fn trustee_client_generates_in_tee_dek_with_short_lived_scoped_jwt() {
        use codewire_trustee_custody::auth::ScopedJwtVerifier;
        use codewire_trustee_custody::peer_sync::{
            PeerSyncError, SNP_REPORT_LEN, SnpAttestationReport, SnpVcekVerifier,
            UpgradeTrustPolicy,
        };
        use codewire_trustee_custody::server::{CustodyState, external_router};
        use codewire_trustee_custody::tmwk::Tmwk;

        struct AcceptVcek;
        impl SnpVcekVerifier for AcceptVcek {
            fn verify_vcek_signature(
                &self,
                _raw_report: &[u8; SNP_REPORT_LEN],
                _parsed: &SnpAttestationReport,
            ) -> Result<(), PeerSyncError> {
                Ok(())
            }
        }

        let signer = ScopedJwtSigner::new(
            [0x33; 32],
            "CodewireOrchestration",
            "codewire-orchestration",
            "KBS",
            DEFAULT_TOKEN_TTL_SECS,
        )
        .unwrap();
        let verifier = Arc::new(
            ScopedJwtVerifier::new(signer.verifying_key_bytes(), "CodewireOrchestration", "KBS")
                .unwrap(),
        );
        let tmwk = Tmwk::generate(1);
        let state = Arc::new(CustodyState::new(
            "a".repeat(96),
            Some(tmwk.clone()),
            verifier,
            Arc::new(AcceptVcek),
            UpgradeTrustPolicy {
                maintainer_pubkeys: BTreeMap::new(),
                threshold: 0,
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, external_router(state)).await.unwrap();
        });

        let base = Url::parse(&format!("http://{addr}")).unwrap();
        let client = TrusteeKbsClient::for_test_scoped(base.clone(), base, signer);
        let generated = client.generate_key_in_tee(ENVIRONMENT_ID).await.unwrap();
        server.abort();

        assert_eq!(generated.key_uri, kbs_uri(ENVIRONMENT_ID));
        assert_eq!(generated.key_sha256.len(), 64);
        assert_eq!(generated.wrapped_dek.environment_id, ENVIRONMENT_ID);
        // Only the TEE holding TMWK can unwrap the ciphertext; verify round-trip.
        let unwrapped = tmwk.unwrap_dek(&generated.wrapped_dek).unwrap();
        assert_eq!(hex_sha256(unwrapped.as_slice()), generated.key_sha256);
    }
}
