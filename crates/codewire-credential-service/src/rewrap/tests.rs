use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use anyhow::{Context as _, Result, ensure};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use codewire_access::{
    CapabilitySlot, CredentialAuthKind, CredentialPlaceholder, EnvironmentId, Owner, OwnerId,
    ProviderId, builtin_provider_catalog,
};
use codewire_platform_credentials::{
    CredentialRegistration, InterceptedPod, PlatformCredentialStore,
};
use codewire_protected_store::ProtectedValue;
use codewire_protected_store::secret_envelope::{
    DEK_BYTES, DekContext, EncryptedTenantSecret, GeneratedDek, KekProvider, KekProviderKind,
    SECRET_FORMAT_V1, SecretCoordinates, SecretEnvelopeError, TenantSecretScope,
    WRAPPED_DEK_FORMAT_V1, WrappedDek, decrypt_secret, dek_fingerprint, encrypt_secret,
    verify_dek_fingerprint,
};
use sha2::{Digest as _, Sha256};
use tokio::sync::Notify;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::*;
use crate::platform_test_support::{HANG_GUARD, TestDatabase};

/// Deterministic in-memory OpenBao Transit simulator supporting key rotation
/// (`latest_version`), old-version retirement (`min_decryption_version`),
/// context binding, and an optional pause gate during `rewrap` for CAS races.
struct RotatingTransitProvider {
    authority: String,
    latest_version: AtomicU32,
    min_decryption_version: AtomicU32,
    unwrap_calls: AtomicUsize,
    rewrap_calls: AtomicUsize,
    downgrade_version: AtomicU32,
    pause_gate: Option<Arc<RewrapGate>>,
}

struct RewrapGate {
    target_call: usize,
    reached: Notify,
    release: Notify,
}

impl RewrapGate {
    fn new(target_call: usize) -> Arc<Self> {
        Arc::new(Self {
            target_call,
            reached: Notify::new(),
            release: Notify::new(),
        })
    }
}

impl RotatingTransitProvider {
    fn new(authority: &str, latest_version: u32) -> Self {
        Self {
            authority: authority.to_owned(),
            latest_version: AtomicU32::new(latest_version),
            min_decryption_version: AtomicU32::new(1),
            unwrap_calls: AtomicUsize::new(0),
            rewrap_calls: AtomicUsize::new(0),
            downgrade_version: AtomicU32::new(0),
            pause_gate: None,
        }
    }

    fn with_gate(mut self, gate: Arc<RewrapGate>) -> Self {
        self.pause_gate = Some(gate);
        self
    }

    fn rotate_to(&self, version: u32) {
        self.latest_version.store(version, Ordering::SeqCst);
    }

    fn set_min_decryption_version(&self, version: u32) {
        self.min_decryption_version.store(version, Ordering::SeqCst);
    }

    fn mask(&self, context: &DekContext, version: u32) -> [u8; DEK_BYTES] {
        let mut hasher = Sha256::new();
        hasher.update(self.authority.as_bytes());
        hasher.update(b"\0");
        hasher.update(context.scope.as_str().as_bytes());
        hasher.update(b"\0");
        hasher.update(context.scope_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(version.to_be_bytes());
        hasher.finalize().into()
    }

    fn seal(&self, context: &DekContext, plaintext: &[u8; DEK_BYTES], version: u32) -> WrappedDek {
        let mask = self.mask(context, version);
        let mut xored = [0_u8; DEK_BYTES];
        for (idx, byte) in xored.iter_mut().enumerate() {
            *byte = plaintext[idx] ^ mask[idx];
        }
        let ciphertext = format!("vault:v{version}:{}", STANDARD.encode(xored)).into_bytes();
        WrappedDek {
            provider: KekProviderKind::OpenBaoTransit,
            key_name: EXPECTED_TRANSIT_KEY_NAME.to_owned(),
            key_version: version,
            ciphertext,
            nonce: None,
            format: WRAPPED_DEK_FORMAT_V1,
        }
    }

    fn open_internal(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<Zeroizing<[u8; DEK_BYTES]>, SecretEnvelopeError> {
        let err = || DekContext::from_secret_path("invalid").unwrap_err();
        if wrapped.provider != KekProviderKind::OpenBaoTransit
            || wrapped.key_name != EXPECTED_TRANSIT_KEY_NAME
            || wrapped.format != WRAPPED_DEK_FORMAT_V1
            || wrapped.nonce.is_some()
        {
            return Err(err());
        }
        let text = std::str::from_utf8(&wrapped.ciphertext).map_err(|_| err())?;
        let rest = text.strip_prefix("vault:v").ok_or_else(err)?;
        let (ver_str, encoded) = rest.split_once(':').ok_or_else(err)?;
        let version: u32 = ver_str.parse().map_err(|_| err())?;
        if version != wrapped.key_version
            || version < self.min_decryption_version.load(Ordering::SeqCst)
        {
            return Err(err());
        }
        let decoded = STANDARD.decode(encoded).map_err(|_| err())?;
        let xored: [u8; DEK_BYTES] = decoded.as_slice().try_into().map_err(|_| err())?;
        let mask = self.mask(context, version);
        let mut plaintext = Zeroizing::new([0_u8; DEK_BYTES]);
        for (idx, byte) in plaintext.iter_mut().enumerate() {
            *byte = xored[idx] ^ mask[idx];
        }
        Ok(plaintext)
    }
}

#[async_trait]
impl KekProvider for RotatingTransitProvider {
    fn kind(&self) -> KekProviderKind {
        KekProviderKind::OpenBaoTransit
    }

    async fn generate(&self, context: &DekContext) -> Result<GeneratedDek, SecretEnvelopeError> {
        let mut plaintext = Zeroizing::new([0_u8; DEK_BYTES]);
        let seed = Uuid::new_v4();
        plaintext[..16].copy_from_slice(seed.as_bytes());
        let seed2 = Uuid::new_v4();
        plaintext[16..].copy_from_slice(seed2.as_bytes());
        let version = self.latest_version.load(Ordering::SeqCst);
        let wrapped = self.seal(context, &plaintext, version);
        Ok(GeneratedDek { plaintext, wrapped })
    }

    async fn unwrap(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<Zeroizing<[u8; DEK_BYTES]>, SecretEnvelopeError> {
        self.unwrap_calls.fetch_add(1, Ordering::SeqCst);
        self.open_internal(context, wrapped)
    }

    async fn rewrap(
        &self,
        context: &DekContext,
        wrapped: &WrappedDek,
    ) -> Result<WrappedDek, SecretEnvelopeError> {
        let call = self.rewrap_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(gate) = &self.pause_gate
            && call == gate.target_call
        {
            gate.reached.notify_one();
            gate.release.notified().await;
        }
        let plaintext = self.open_internal(context, wrapped)?;
        let downgrade = self.downgrade_version.load(Ordering::SeqCst);
        let target = if downgrade > 0 {
            downgrade
        } else {
            self.latest_version.load(Ordering::SeqCst)
        };
        Ok(self.seal(context, &plaintext, target))
    }

    async fn authority_id(&self) -> Result<Option<String>, SecretEnvelopeError> {
        Ok(Some(self.authority.clone()))
    }
}

#[test]
fn report_json_is_strictly_value_blind_and_sums_all_tables() {
    let report = KekRewrapReport {
        platform_credential_material: TableRewrapCounts {
            scanned: 4,
            rewrapped: 2,
            already_current: 1,
            skipped_concurrent: 1,
            ..Default::default()
        },
        platform_credential_refresh_material: TableRewrapCounts {
            scanned: 2,
            rewrapped: 1,
            skipped_in_flight: 1,
            ..Default::default()
        },
        platform_placeholder_keys: TableRewrapCounts {
            scanned: 1,
            rewrapped: 1,
            ..Default::default()
        },
        platform_local_placeholder_roots: TableRewrapCounts {
            scanned: 1,
            rewrapped: 1,
            ..Default::default()
        },
        platform_interception_cas: TableRewrapCounts {
            scanned: 2,
            rewrapped: 2,
            ..Default::default()
        },
        tenant_secret_deks: TableRewrapCounts {
            scanned: 3,
            rewrapped: 1,
            already_current: 1,
            skipped_non_matching: 1,
            ..Default::default()
        },
        tenant_secret_kek_canary: TableRewrapCounts {
            scanned: 1,
            rewrapped: 1,
            ..Default::default()
        },
    };

    let totals = report.totals();
    assert_eq!(totals.scanned, 14);
    assert_eq!(totals.rewrapped, 9);
    assert_eq!(totals.skipped(), 5);
    assert_eq!(totals.already_current, 2);
    assert_eq!(totals.skipped_non_matching, 1);
    assert_eq!(totals.skipped_in_flight, 1);
    assert_eq!(totals.skipped_concurrent, 1);
    assert_eq!(totals.failed, 0);

    let json = report.format_json();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["event"], "credential-kek-rewrap");
    assert_eq!(parsed["totals"]["scanned"], 14);
    assert_eq!(parsed["totals"]["rewrapped"], 9);
    assert_eq!(parsed["totals"]["skipped"], 5);
    assert_eq!(parsed["totals"]["failed"], 0);
    assert_eq!(
        parsed["tables"]["platform_credential_material"]["skipped"],
        2
    );
    assert_eq!(
        parsed["tables"]["platform_credential_refresh_material"]["skipped_in_flight"],
        1
    );
    assert_eq!(
        parsed["tables"]["tenant_secret_deks"]["skipped_non_matching"],
        1
    );
    assert!(!json.contains('\n'));
}

#[test]
fn prepare_wrapped_classifies_matching_non_matching_and_corrupt_rows() {
    let ok = prepare_wrapped(
        &PersistedWrapped {
            provider_name: "openbao-transit",
            key_name: "tenant-dek",
            key_version: 1,
            wrapped_dek: b"vault:v1:AAAA",
            wrapped_format: 1,
        },
        KekProviderKind::OpenBaoTransit,
        MAX_BINARY_WRAPPED_DEK_BYTES,
    );
    assert!(matches!(ok, RewrapCandidate::Ready(_)));

    let local_keyring = prepare_wrapped(
        &PersistedWrapped {
            provider_name: "local-keyring",
            key_name: "tenant-dek",
            key_version: 1,
            wrapped_dek: b"local:v1:AAAA",
            wrapped_format: 1,
        },
        KekProviderKind::OpenBaoTransit,
        MAX_TEXT_WRAPPED_DEK_BYTES,
    );
    assert!(matches!(local_keyring, RewrapCandidate::SkippedNonMatching));

    let other_key = prepare_wrapped(
        &PersistedWrapped {
            provider_name: "openbao-transit",
            key_name: "other-key",
            key_version: 1,
            wrapped_dek: b"vault:v1:AAAA",
            wrapped_format: 1,
        },
        KekProviderKind::OpenBaoTransit,
        MAX_BINARY_WRAPPED_DEK_BYTES,
    );
    assert!(matches!(other_key, RewrapCandidate::SkippedNonMatching));

    for (provider, version, bytes, format) in [
        ("unknown-provider", 1, b"vault:v1:AAAA".as_slice(), 1),
        ("openbao-transit", 0, b"vault:v1:AAAA".as_slice(), 1),
        ("openbao-transit", -1, b"vault:v1:AAAA".as_slice(), 1),
        ("openbao-transit", 1, b"".as_slice(), 1),
        ("openbao-transit", 1, b"vault:v1:AAAA".as_slice(), 2),
    ] {
        let result = prepare_wrapped(
            &PersistedWrapped {
                provider_name: provider,
                key_name: "tenant-dek",
                key_version: version,
                wrapped_dek: bytes,
                wrapped_format: format,
            },
            KekProviderKind::OpenBaoTransit,
            MAX_BINARY_WRAPPED_DEK_BYTES,
        );
        assert!(matches!(result, RewrapCandidate::Corrupt));
    }
}

#[tokio::test]
async fn rewrap_one_handles_upgrade_already_current_and_refuses_downgrade() {
    let provider = RotatingTransitProvider::new("cluster-unit", 1);
    let context = DekContext {
        scope: TenantSecretScope::User,
        scope_id: "user-unit".into(),
    };
    let generated = provider.generate(&context).await.unwrap();

    // Still at v1 -> AlreadyCurrent, never unwraps.
    let same = rewrap_one(
        &provider,
        &context,
        &PersistedWrapped {
            provider_name: "openbao-transit",
            key_name: "tenant-dek",
            key_version: 1,
            wrapped_dek: &generated.wrapped.ciphertext,
            wrapped_format: 1,
        },
        MAX_BINARY_WRAPPED_DEK_BYTES,
    )
    .await;
    assert!(matches!(same, RewrapRowOutcome::AlreadyCurrent));

    // Rotate to v2 -> Rewrapped to v2.
    provider.rotate_to(2);
    let upgraded = rewrap_one(
        &provider,
        &context,
        &PersistedWrapped {
            provider_name: "openbao-transit",
            key_name: "tenant-dek",
            key_version: 1,
            wrapped_dek: &generated.wrapped.ciphertext,
            wrapped_format: 1,
        },
        MAX_BINARY_WRAPPED_DEK_BYTES,
    )
    .await;
    let RewrapRowOutcome::Rewrapped(v2) = upgraded else {
        panic!("expected Rewrapped");
    };
    assert_eq!(v2.key_version, 2);

    // Simulate a misbehaving authority returning v1 for a v2 ciphertext -> Failed.
    provider.downgrade_version.store(1, Ordering::SeqCst);
    let downgraded = rewrap_one(
        &provider,
        &context,
        &PersistedWrapped {
            provider_name: "openbao-transit",
            key_name: "tenant-dek",
            key_version: 2,
            wrapped_dek: &v2.ciphertext,
            wrapped_format: 1,
        },
        MAX_BINARY_WRAPPED_DEK_BYTES,
    )
    .await;
    assert!(matches!(downgraded, RewrapRowOutcome::Failed));
    assert_eq!(provider.unwrap_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn rewrap_error_display_is_closed_and_value_blind() {
    for error in [
        RewrapError::RequiredSchemaAbsent,
        RewrapError::CredentialAuthorityUnavailable,
        RewrapError::ApplicationAuthorityUnavailable,
        RewrapError::DatabaseQueryFailed,
        RewrapError::Incomplete,
    ] {
        assert_eq!(
            error.to_string(),
            format!(
                "credential-kek-rewrap failure_class={}",
                error.failure_class()
            )
        );
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn database_rewrap_all_seven_tables_survives_old_version_retirement_and_is_idempotent()
-> Result<()> {
    tokio::time::timeout(HANG_GUARD, async {
        let db = TestDatabase::create().await?;
        let result = async {
            let cred_provider = Arc::new(RotatingTransitProvider::new("cred-cluster", 1));
            let app_provider = Arc::new(RotatingTransitProvider::new("app-cluster", 1));
            let store = PlatformCredentialStore::new(
                db.pool.clone(),
                cred_provider.clone(),
                builtin_provider_catalog(),
            );

            // Seed user, org, and two environments.
            let user_id = "rewrap-user-1";
            let org_id = "rewrap-org-1";
            let env_live_id = "rewrap-env-live";
            let env_hib_id = "rewrap-env-hib";
            sqlx::query(
                "INSERT INTO users (id, email) VALUES ($1, 'rewrap-user@example.test')",
            )
            .bind(user_id)
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by) \
                 VALUES ($1, 'Rewrap Org', 'rewrap-org-1', $2)",
            )
            .bind(org_id)
            .bind(user_id)
            .execute(&db.pool)
            .await?;
            for env_id in [env_live_id, env_hib_id] {
                sqlx::query(
                    "INSERT INTO environments \
                     (id, org_id, created_by, type, runtime_profile, state, desired_state, project_spec) \
                     VALUES ($1, $2, $3, 'sandbox', 'standard', 'running', 'started', '{}'::jsonb)",
                )
                .bind(env_id)
                .bind(org_id)
                .bind(user_id)
                .execute(&db.pool)
                .await?;
            }

            // 1. platform_credential_material: user OAuth + org API key under v1.
            let user_owner = Owner::User(OwnerId::parse(user_id)?);
            let org_owner = Owner::Organization(OwnerId::parse(org_id)?);
            let user_secret = b"synthetic-user-oauth-secret-never-logged";
            let org_secret = b"synthetic-org-apikey-secret-never-logged";
            let user_cred = store
                .create(
                    &user_owner,
                    CredentialRegistration {
                        provider: ProviderId::parse("openai")?,
                        authentication_kind: CredentialAuthKind::OAuth,
                        display_name: "rewrap-codex".into(),
                        account_hint: None,
                        expires_at_unix: None,
                    },
                    &ProtectedValue::from_slice(user_secret)?,
                )
                .await?;
            let org_cred = store
                .create(
                    &org_owner,
                    CredentialRegistration {
                        provider: ProviderId::parse("openai")?,
                        authentication_kind: CredentialAuthKind::ApiKey,
                        display_name: "rewrap-openai".into(),
                        account_hint: None,
                        expires_at_unix: None,
                    },
                    &ProtectedValue::from_slice(org_secret)?,
                )
                .await?;

            // 2. platform_credential_refresh_material:
            //    - one staged refresh row under v1 (rewrapped)
            //    - one reserved in-flight refresh row under v1 (skipped_in_flight)
            let staged_value = b"synthetic-staged-oauth-refresh-secret";
            let staged_attempt_id = Uuid::new_v4();
            let prepared_staged = store
                .begin_oauth_refresh(
                    &user_owner,
                    &user_cred.metadata.id,
                    user_cred.version,
                    staged_attempt_id,
                )
                .await?;
            let started_staged = store.start_oauth_refresh(prepared_staged).await?;
            let staged_result = started_staged
                .prepare_result(&ProtectedValue::from_slice(staged_value)?)?;
            store.stage_oauth_refresh(&staged_result).await?;

            // Second user OAuth credential with an in-flight reserved attempt (ciphertext IS NULL).
            let inflight_cred = store
                .create(
                    &user_owner,
                    CredentialRegistration {
                        provider: ProviderId::parse("openai")?,
                        authentication_kind: CredentialAuthKind::OAuth,
                        display_name: "rewrap-codex-inflight".into(),
                        account_hint: None,
                        expires_at_unix: None,
                    },
                    &ProtectedValue::from_slice(b"synthetic-inflight-initial-secret")?,
                )
                .await?;
            let inflight_attempt_id = Uuid::new_v4();
            let _prepared_inflight = store
                .begin_oauth_refresh(
                    &user_owner,
                    &inflight_cred.metadata.id,
                    inflight_cred.version,
                    inflight_attempt_id,
                )
                .await?;

            // 3. platform_placeholder_keys under v1.
            let env_live = EnvironmentId::parse(env_live_id)?;
            let placeholder_before = store.environment_placeholder_key(&env_live).await?;

            // 4. platform_local_placeholder_roots under v1.
            let local_env = EnvironmentId::parse("local-vm-env-1")?;
            let local_placeholder_before = store
                .owner_local_placeholder_key(&OwnerId::parse(user_id)?, &local_env)
                .await?;

            // 5. platform_interception_cas under v1:
            //    - live Pod CA
            //    - hibernate-restored CA where key_pod_uid != pod_uid
            let pod_live = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
            let pod_hib_orig = "0f8fad5b-d9cb-469f-a165-70867728950e";
            let pod_hib_restored = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
            sqlx::query(
                "INSERT INTO sandbox_workspace_bindings \
                 (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid, \
                  operation_generation, managed_credential_clients, credential_scope) \
                 VALUES ($1, $2, 'sandboxes', 'ws-live', $3, $4, 1, '', 'environment')",
            )
            .bind(pod_live)
            .bind(env_live_id)
            .bind(Uuid::new_v4().to_string())
            .bind(Uuid::new_v4().to_string())
            .execute(&db.pool)
            .await?;
            let cert_live = store
                .ensure_interception_ca(InterceptedPod {
                    uid: pod_live,
                    namespace: "sandboxes",
                    name: "ws-live",
                    restoring: false,
                })
                .await?;

            // Hibernate cycle for env_hib_id so key_pod_uid = pod_hib_orig and pod_uid = pod_hib_restored.
            sqlx::query(
                "INSERT INTO sandbox_workspace_bindings \
                 (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid, \
                  operation_generation, managed_credential_clients, credential_scope) \
                 VALUES ($1, $2, 'sandboxes', 'ws-hib-1', $3, $4, 1, '', 'environment')",
            )
            .bind(pod_hib_orig)
            .bind(env_hib_id)
            .bind(Uuid::new_v4().to_string())
            .bind(Uuid::new_v4().to_string())
            .execute(&db.pool)
            .await?;
            let cert_hib = store
                .ensure_interception_ca(InterceptedPod {
                    uid: pod_hib_orig,
                    namespace: "sandboxes",
                    name: "ws-hib-1",
                    restoring: false,
                })
                .await?;
            sqlx::query(
                "UPDATE environments \
                    SET state = 'stopping', desired_state = 'stopped', \
                        stop_reason = 'hibernate_user' \
                  WHERE id = $1",
            )
            .bind(env_hib_id)
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "UPDATE sandbox_workspace_bindings SET released_at = GREATEST(now(), bound_at) \
                  WHERE pod_uid = $1",
            )
            .bind(pod_hib_orig)
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "UPDATE environments \
                    SET state = 'stopped', hibernated_at = now(), \
                        hibernate_reason = 'user', \
                        hibernate_record = '{\"restore_generation\":1}'::jsonb \
                  WHERE id = $1",
            )
            .bind(env_hib_id)
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO sandbox_workspace_bindings \
                 (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid, \
                  operation_generation, managed_credential_clients, credential_scope) \
                 VALUES ($1, $2, 'sandboxes', 'ws-hib-2', $3, $4, 2, '', 'environment')",
            )
            .bind(pod_hib_restored)
            .bind(env_hib_id)
            .bind(Uuid::new_v4().to_string())
            .bind(Uuid::new_v4().to_string())
            .execute(&db.pool)
            .await?;

            // 6. tenant_secret_deks:
            //    - org v1 openbao-transit DEK + encrypted tenant_secret
            //    - user v1 openbao-transit DEK + encrypted tenant_secret
            //    - already-v2 openbao-transit DEK (already_current)
            //    - local-keyring DEK (skipped_non_matching)
            let app_org_ctx = DekContext {
                scope: TenantSecretScope::Organization,
                scope_id: org_id.into(),
            };
            let app_org_dek = app_provider.generate(&app_org_ctx).await?;
            let app_org_secret_plain = b"synthetic-app-org-secret-never-logged";
            let app_org_path = format!("/org-secrets/{org_id}");
            let app_org_enc = encrypt_secret(
                &app_org_dek.plaintext,
                &SecretCoordinates {
                    context: &app_org_ctx,
                    path: &app_org_path,
                    key: "DATABASE_URL",
                },
                app_org_secret_plain,
            )?;
            sqlx::query(
                "INSERT INTO tenant_secret_deks \
                 (dek_id, scope, scope_id, provider, key_name, key_version, wrapped_dek, format) \
                 VALUES ('dek-org-v1', 'org', $1, 'openbao-transit', 'tenant-dek', 1, $2, 1)",
            )
            .bind(org_id)
            .bind(std::str::from_utf8(&app_org_dek.wrapped.ciphertext)?)
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO tenant_secrets \
                 (path, key, dek_id, scope, scope_id, ciphertext, nonce, format, storage_contract_version) \
                 VALUES ($1, 'DATABASE_URL', 'dek-org-v1', 'org', $2, $3, $4, $5, 1)",
            )
            .bind(&app_org_path)
            .bind(org_id)
            .bind(&app_org_enc.ciphertext)
            .bind(&app_org_enc.nonce)
            .bind(SECRET_FORMAT_V1)
            .execute(&db.pool)
            .await?;

            let app_user_ctx = DekContext {
                scope: TenantSecretScope::User,
                scope_id: user_id.into(),
            };
            let app_user_dek = app_provider.generate(&app_user_ctx).await?;
            sqlx::query(
                "INSERT INTO tenant_secret_deks \
                 (dek_id, scope, scope_id, provider, key_name, key_version, wrapped_dek, format) \
                 VALUES ('dek-user-v1', 'user', $1, 'openbao-transit', 'tenant-dek', 1, $2, 1)",
            )
            .bind(user_id)
            .bind(std::str::from_utf8(&app_user_dek.wrapped.ciphertext)?)
            .execute(&db.pool)
            .await?;

            // Already-v2 DEK row.
            let already_v2_ctx = DekContext {
                scope: TenantSecretScope::User,
                scope_id: "rewrap-user-already-v2".into(),
            };
            let already_v2_wrapped = app_provider.seal(&already_v2_ctx, &[0x42; DEK_BYTES], 2);
            let already_v2_text = std::str::from_utf8(&already_v2_wrapped.ciphertext)?.to_owned();
            sqlx::query(
                "INSERT INTO tenant_secret_deks \
                 (dek_id, scope, scope_id, provider, key_name, key_version, wrapped_dek, format) \
                 VALUES ('dek-user-v2', 'user', 'rewrap-user-already-v2', 'openbao-transit', 'tenant-dek', 2, $1, 1)",
            )
            .bind(&already_v2_text)
            .execute(&db.pool)
            .await?;

            // Non-matching local-keyring DEK row.
            sqlx::query(
                "INSERT INTO tenant_secret_deks \
                 (dek_id, scope, scope_id, provider, key_name, key_version, wrapped_dek, format) \
                 VALUES ('dek-local-1', 'org', 'local-only-org', 'local-keyring', 'tenant-dek', 1, 'local:v1:QUFBQUFBQUFBQQ==', 1)",
            )
            .execute(&db.pool)
            .await?;

            // 7. tenant_secret_kek_canary under v1.
            let canary_gen = app_provider.generate(&DekContext::canary()).await?;
            let canary_fp = dek_fingerprint(&canary_gen.plaintext);
            sqlx::query(
                "INSERT INTO tenant_secret_kek_canary \
                 (provider, key_name, key_version, wrapped_dek, format, expected_authority_id, plaintext_sha256) \
                 VALUES ('openbao-transit', 'tenant-dek', 1, $1, 1, 'app-cluster', $2)",
            )
            .bind(std::str::from_utf8(&canary_gen.wrapped.ciphertext)?)
            .bind(canary_fp.as_slice())
            .execute(&db.pool)
            .await?;

            // Rotate BOTH OpenBao Transit authorities to version 2 and reset unwrap counters.
            cred_provider.rotate_to(2);
            app_provider.rotate_to(2);
            cred_provider.unwrap_calls.store(0, Ordering::SeqCst);
            app_provider.unwrap_calls.store(0, Ordering::SeqCst);

            let report = rewrap_all_envelopes(
                &db.pool,
                cred_provider.as_ref(),
                app_provider.as_ref(),
            )
            .await?;

            // Strictly value-blind: ZERO unwrap calls during rewrap!
            ensure!(cred_provider.unwrap_calls.load(Ordering::SeqCst) == 0);
            ensure!(app_provider.unwrap_calls.load(Ordering::SeqCst) == 0);

            ensure!(report.platform_credential_material.scanned == 3);
            ensure!(report.platform_credential_material.rewrapped == 3);
            ensure!(report.platform_credential_material.failed == 0);

            ensure!(report.platform_credential_refresh_material.scanned == 2);
            ensure!(report.platform_credential_refresh_material.rewrapped == 1);
            ensure!(report.platform_credential_refresh_material.skipped_in_flight == 1);
            ensure!(report.platform_credential_refresh_material.failed == 0);

            ensure!(report.platform_placeholder_keys.scanned == 1);
            ensure!(report.platform_placeholder_keys.rewrapped == 1);

            ensure!(report.platform_local_placeholder_roots.scanned == 1);
            ensure!(report.platform_local_placeholder_roots.rewrapped == 1);

            ensure!(report.platform_interception_cas.scanned == 2);
            ensure!(report.platform_interception_cas.rewrapped == 2);

            ensure!(report.tenant_secret_deks.scanned == 4);
            ensure!(report.tenant_secret_deks.rewrapped == 2);
            ensure!(report.tenant_secret_deks.already_current == 1);
            ensure!(report.tenant_secret_deks.skipped_non_matching == 1);
            ensure!(report.tenant_secret_deks.failed == 0);

            ensure!(report.tenant_secret_kek_canary.scanned == 1);
            ensure!(report.tenant_secret_kek_canary.rewrapped == 1);

            ensure!(report.totals().failed == 0);

            // Report JSON must be strictly value-blind.
            let report_json = report.format_json();
            for forbidden in [
                user_id,
                org_id,
                env_live_id,
                pod_live,
                "dek-org-v1",
                "vault:v1:",
                "vault:v2:",
                "synthetic-user-oauth-secret",
                "synthetic-app-org-secret",
                "cred-cluster",
                "app-cluster",
            ] {
                ensure!(
                    !report_json.contains(forbidden),
                    "report leaked sensitive token {forbidden:?}"
                );
            }

            // Already-v2 DEK was not touched (revision stays 1, exact ciphertext preserved).
            let (v2_rev, v2_wrapped): (i64, String) = sqlx::query_as(
                "SELECT revision, wrapped_dek FROM tenant_secret_deks WHERE dek_id = 'dek-user-v2'",
            )
            .fetch_one(&db.pool)
            .await?;
            ensure!(v2_rev == 1 && v2_wrapped == already_v2_text);

            // In-flight refresh attempt remained untouched at v1.
            let inflight_ver: i64 = sqlx::query_scalar(
                "SELECT key_version FROM platform_credential_refresh_material WHERE attempt_id = $1",
            )
            .bind(inflight_attempt_id)
            .fetch_one(&db.pool)
            .await?;
            ensure!(inflight_ver == 1);

            // Retire v1 (`min_decryption_version = 2`) on BOTH authorities!
            cred_provider.set_min_decryption_version(2);
            app_provider.set_min_decryption_version(2);

            // Prove EVERY rewrapped row across all 7 tables still decrypts/verifies after v1 retirement!
            let opened_org = store
                .read_for_broker(&org_owner, &org_cred.metadata.id, org_cred.version)
                .await?;
            ensure!(opened_org.expose_secret() == org_secret);

            let opened_user = store
                .read_for_broker(&user_owner, &user_cred.metadata.id, user_cred.version)
                .await?;
            ensure!(opened_user.expose_secret() == user_secret);

            // Promote the staged refresh under v2 (proves platform_credential_refresh_material works after v1 retirement).
            let promoted_ver = store
                .promote_oauth_refresh(
                    &user_owner,
                    &user_cred.metadata.id,
                    user_cred.version,
                    staged_attempt_id,
                )
                .await?;
            let opened_staged = store
                .read_for_broker(&user_owner, &user_cred.metadata.id, promoted_ver)
                .await?;
            ensure!(opened_staged.expose_secret() == staged_value);

            // Hosted placeholder key derives the exact same placeholder after v1 retirement.
            let slot = CapabilitySlot::parse("codex")?;
            let placeholder_after = store.environment_placeholder_key(&env_live).await?;
            ensure!(
                CredentialPlaceholder::derive(&placeholder_after, &env_live, &slot)
                    .ct_eq(&CredentialPlaceholder::derive(&placeholder_before, &env_live, &slot))
            );

            // Owner-local placeholder root derives the exact same placeholder after v1 retirement.
            let local_placeholder_after = store
                .owner_local_placeholder_key(&OwnerId::parse(user_id)?, &local_env)
                .await?;
            ensure!(
                CredentialPlaceholder::derive(&local_placeholder_after, &local_env, &slot)
                    .ct_eq(&CredentialPlaceholder::derive(
                        &local_placeholder_before,
                        &local_env,
                        &slot,
                    ))
            );

            // Both live and hibernate-restored interception CAs open after v1 retirement.
            let opened_live_ca = store.open_interception_ca(pod_live, env_live_id).await?;
            ensure!(opened_live_ca.certificate_der() == cert_live.as_slice());
            let opened_hib_ca = store
                .open_interception_ca(pod_hib_restored, env_hib_id)
                .await?;
            ensure!(opened_hib_ca.certificate_der() == cert_hib.as_slice());

            // Application secret DEK decrypts the original tenant_secrets ciphertext after v1 retirement.
            let (org_dek_ver, org_dek_wrapped, org_dek_rev): (i64, String, i64) = sqlx::query_as(
                "SELECT key_version, wrapped_dek, revision FROM tenant_secret_deks WHERE dek_id = 'dek-org-v1'",
            )
            .fetch_one(&db.pool)
            .await?;
            ensure!(org_dek_ver == 2 && org_dek_rev == 2);
            let unwrapped_app_dek = app_provider
                .unwrap(
                    &app_org_ctx,
                    &WrappedDek {
                        provider: KekProviderKind::OpenBaoTransit,
                        key_name: EXPECTED_TRANSIT_KEY_NAME.into(),
                        key_version: 2,
                        ciphertext: org_dek_wrapped.into_bytes(),
                        nonce: None,
                        format: WRAPPED_DEK_FORMAT_V1,
                    },
                )
                .await?;
            let decrypted_app_secret = decrypt_secret(
                &unwrapped_app_dek,
                &SecretCoordinates {
                    context: &app_org_ctx,
                    path: &app_org_path,
                    key: "DATABASE_URL",
                },
                &EncryptedTenantSecret {
                    ciphertext: app_org_enc.ciphertext,
                    nonce: app_org_enc.nonce,
                    format: SECRET_FORMAT_V1,
                },
            )?;
            ensure!(decrypted_app_secret.as_slice() == app_org_secret_plain);

            // Canary unwraps and matches original plaintext_sha256 after v1 retirement.
            let (canary_ver, canary_wrapped, stored_fp): (i64, String, Vec<u8>) = sqlx::query_as(
                "SELECT key_version, wrapped_dek, plaintext_sha256 \
                   FROM tenant_secret_kek_canary WHERE singleton = true",
            )
            .fetch_one(&db.pool)
            .await?;
            ensure!(canary_ver == 2);
            let canary_dek = app_provider
                .unwrap(
                    &DekContext::canary(),
                    &WrappedDek {
                        provider: KekProviderKind::OpenBaoTransit,
                        key_name: EXPECTED_TRANSIT_KEY_NAME.into(),
                        key_version: 2,
                        ciphertext: canary_wrapped.into_bytes(),
                        nonce: None,
                        format: WRAPPED_DEK_FORMAT_V1,
                    },
                )
                .await?;
            verify_dek_fingerprint(&canary_dek, &stored_fp, KekProviderKind::OpenBaoTransit)?;

            // Second pass is completely idempotent: rewrapped == 0, revision stays 2.
            let second = rewrap_all_envelopes(
                &db.pool,
                cred_provider.as_ref(),
                app_provider.as_ref(),
            )
            .await?;
            ensure!(second.totals().rewrapped == 0);
            ensure!(second.totals().failed == 0);
            ensure!(second.tenant_secret_deks.already_current == 3);
            ensure!(second.tenant_secret_deks.skipped_non_matching == 1);
            let org_dek_rev_after: i64 = sqlx::query_scalar(
                "SELECT revision FROM tenant_secret_deks WHERE dek_id = 'dek-org-v1'",
            )
            .fetch_one(&db.pool)
            .await?;
            ensure!(org_dek_rev_after == 2);

            Ok(())
        }
        .await;
        db.finish(result).await
    })
    .await
    .context("database rewrap test timed out")?
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn database_rewrap_cas_does_not_clobber_concurrent_writes() -> Result<()> {
    tokio::time::timeout(HANG_GUARD, async {
        let db = TestDatabase::create().await?;
        let result = async {
            let cred_gate = RewrapGate::new(1);
            let app_gate = RewrapGate::new(1);
            let cred_provider =
                Arc::new(RotatingTransitProvider::new("cred-cas", 1).with_gate(cred_gate.clone()));
            let app_provider =
                Arc::new(RotatingTransitProvider::new("app-cas", 1).with_gate(app_gate.clone()));

            let store = PlatformCredentialStore::new(
                db.pool.clone(),
                cred_provider.clone(),
                builtin_provider_catalog(),
            );

            let user_id = "cas-user-1";
            sqlx::query("INSERT INTO users (id, email) VALUES ($1, 'cas@example.test')")
                .bind(user_id)
                .execute(&db.pool)
                .await?;
            let owner = Owner::User(OwnerId::parse(user_id)?);
            let enrolled = store
                .create(
                    &owner,
                    CredentialRegistration {
                        provider: ProviderId::parse("openai")?,
                        authentication_kind: CredentialAuthKind::ApiKey,
                        display_name: "cas-openai".into(),
                        account_hint: None,
                        expires_at_unix: None,
                    },
                    &ProtectedValue::from_slice(b"synthetic-cas-v1-secret")?,
                )
                .await?;

            // Seed one v1 application DEK.
            let app_ctx = DekContext {
                scope: TenantSecretScope::User,
                scope_id: user_id.into(),
            };
            let v1_dek = app_provider.generate(&app_ctx).await?;
            sqlx::query(
                "INSERT INTO tenant_secret_deks \
                 (dek_id, scope, scope_id, provider, key_name, key_version, wrapped_dek, format) \
                 VALUES ('dek-cas-1', 'user', $1, 'openbao-transit', 'tenant-dek', 1, $2, 1)",
            )
            .bind(user_id)
            .bind(std::str::from_utf8(&v1_dek.wrapped.ciphertext)?)
            .execute(&db.pool)
            .await?;

            cred_provider.rotate_to(2);
            app_provider.rotate_to(2);

            let pool_task = db.pool.clone();
            let cred_task = cred_provider.clone();
            let app_task = app_provider.clone();
            let task = tokio::spawn(async move {
                rewrap_all_envelopes(&pool_task, cred_task.as_ref(), app_task.as_ref()).await
            });

            // Wait for credential rewrap to pause between SELECT and UPDATE, then concurrently rotate the credential.
            cred_gate.reached.notified().await;
            let replacement_secret = b"synthetic-cas-concurrent-v2-secret";
            let rotated = store
                .replace(
                    &owner,
                    &enrolled.metadata.id,
                    enrolled.version,
                    &ProtectedValue::from_slice(replacement_secret)?,
                    None,
                )
                .await?;
            let concurrent_cred_wrapped: Vec<u8> = sqlx::query_scalar(
                "SELECT wrapped_dek FROM platform_credential_material WHERE credential_id = $1",
            )
            .bind(enrolled.metadata.id.as_str())
            .fetch_one(&db.pool)
            .await?;
            cred_gate.release.notify_one();

            // Wait for application DEK rewrap to pause, then concurrently advance the DEK row.
            app_gate.reached.notified().await;
            let concurrent_dek = app_provider.generate(&app_ctx).await?;
            let concurrent_dek_text =
                std::str::from_utf8(&concurrent_dek.wrapped.ciphertext)?.to_owned();
            sqlx::query(
                "UPDATE tenant_secret_deks \
                    SET key_version = 2, wrapped_dek = $1, revision = revision + 1 \
                  WHERE dek_id = 'dek-cas-1'",
            )
            .bind(&concurrent_dek_text)
            .execute(&db.pool)
            .await?;
            app_gate.release.notify_one();

            let report = task.await??;
            ensure!(report.platform_credential_material.skipped_concurrent == 1);
            ensure!(report.platform_credential_material.rewrapped == 0);
            ensure!(report.platform_credential_material.failed == 0);
            ensure!(report.tenant_secret_deks.skipped_concurrent == 1);
            ensure!(report.tenant_secret_deks.rewrapped == 0);
            ensure!(report.tenant_secret_deks.failed == 0);

            // Prove neither concurrent write was clobbered!
            let final_cred_wrapped: Vec<u8> = sqlx::query_scalar(
                "SELECT wrapped_dek FROM platform_credential_material WHERE credential_id = $1",
            )
            .bind(enrolled.metadata.id.as_str())
            .fetch_one(&db.pool)
            .await?;
            ensure!(final_cred_wrapped == concurrent_cred_wrapped);
            let opened = store
                .read_for_broker(&owner, &enrolled.metadata.id, rotated.version)
                .await?;
            ensure!(opened.expose_secret() == replacement_secret);

            let (final_dek_rev, final_dek_wrapped): (i64, String) = sqlx::query_as(
                "SELECT revision, wrapped_dek FROM tenant_secret_deks WHERE dek_id = 'dek-cas-1'",
            )
            .fetch_one(&db.pool)
            .await?;
            ensure!(final_dek_rev == 2 && final_dek_wrapped == concurrent_dek_text);

            Ok(())
        }
        .await;
        db.finish(result).await
    })
    .await
    .context("database CAS race test timed out")?
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn database_rewrap_reports_failures_without_blocking_valid_rows() -> Result<()> {
    tokio::time::timeout(HANG_GUARD, async {
        let db = TestDatabase::create().await?;
        let result = async {
            let cred_provider = Arc::new(RotatingTransitProvider::new("cred-partial", 2));
            let app_provider = Arc::new(RotatingTransitProvider::new("app-partial", 2));
            // Retire v1 on app_provider so a v1 row fails to rewrap while a v2 row stays current
            // and a valid credential v1 row on cred_provider still succeeds.
            app_provider.set_min_decryption_version(2);

            let user_id = "partial-user-1";
            sqlx::query("INSERT INTO users (id, email) VALUES ($1, 'partial@example.test')")
                .bind(user_id)
                .execute(&db.pool)
                .await?;

            // Valid v1 credential placeholder root (cred_provider still decrypts v1 -> rewraps to v2).
            let v1_root = cred_provider.seal(
                &DekContext {
                    scope: TenantSecretScope::User,
                    scope_id: user_id.into(),
                },
                &[0x11; DEK_BYTES],
                1,
            );
            sqlx::query(
                "INSERT INTO platform_local_placeholder_roots \
                 (user_id, kek_provider, key_name, key_version, wrapped_dek, wrapped_format, \
                  ciphertext, nonce, format) \
                 VALUES ($1, 'openbao-transit', 'tenant-dek', 1, $2, 1, \
                         decode(repeat('00', 48), 'hex'), decode(repeat('00', 12), 'hex'), 1)",
            )
            .bind(user_id)
            .bind(&v1_root.ciphertext)
            .execute(&db.pool)
            .await?;

            // Unrewrappable v1 app DEK (min_decryption_version = 2 rejects v1) + mismatched canary.
            let bad_v1_dek = app_provider.seal(
                &DekContext {
                    scope: TenantSecretScope::User,
                    scope_id: user_id.into(),
                },
                &[0x22; DEK_BYTES],
                1,
            );
            sqlx::query(
                "INSERT INTO tenant_secret_deks \
                 (dek_id, scope, scope_id, provider, key_name, key_version, wrapped_dek, format) \
                 VALUES ('dek-retired-v1', 'user', $1, 'openbao-transit', 'tenant-dek', 1, $2, 1)",
            )
            .bind(user_id)
            .bind(std::str::from_utf8(&bad_v1_dek.ciphertext)?)
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO tenant_secret_kek_canary \
                 (provider, key_name, key_version, wrapped_dek, format, expected_authority_id, plaintext_sha256) \
                 VALUES ('openbao-transit', 'tenant-dek', 1, $1, 1, 'wrong-cluster', decode(repeat('00', 32), 'hex'))",
            )
            .bind(std::str::from_utf8(&bad_v1_dek.ciphertext)?)
            .execute(&db.pool)
            .await?;

            let report = rewrap_all_envelopes(
                &db.pool,
                cred_provider.as_ref(),
                app_provider.as_ref(),
            )
            .await?;

            ensure!(report.platform_local_placeholder_roots.rewrapped == 1);
            ensure!(report.tenant_secret_deks.failed == 1);
            ensure!(report.tenant_secret_kek_canary.failed == 1);
            ensure!(report.totals().failed == 2);

            let report_json = report.format_json();
            ensure!(!report_json.contains("dek-retired-v1"));
            ensure!(!report_json.contains("wrong-cluster"));
            ensure!(!report_json.contains(user_id));

            Ok(())
        }
        .await;
        db.finish(result).await
    })
    .await
    .context("database partial failure test timed out")?
}
