use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use axum::body::to_bytes;
use axum::extract::Request;
use axum::response::IntoResponse as _;
use axum::{Json, Router};
use serde_json::{Value, json};

use super::*;

fn sample_config() -> RamBlobR2Config {
    RamBlobR2Config {
        endpoint: "https://example.r2.cloudflarestorage.com".to_owned(),
        bucket: "codewire-ram-blobs-dev".to_owned(),
        region: "auto".to_owned(),
        access_key_id: "AKIAEXAMPLE0000000000".to_owned(),
        secret_access_key: Zeroizing::new("super-secret-r2-key-never-printed".to_owned()),
    }
}

#[test]
fn config_debug_redacts_r2_credentials() {
    let rendered = format!("{:?}", sample_config());
    assert!(!rendered.contains("AKIAEXAMPLE0000000000"));
    assert!(!rendered.contains("super-secret-r2-key-never-printed"));
    assert!(rendered.contains("<redacted>"));
}

#[test]
fn object_key_validates_segments_and_rejects_traversal() {
    let ckpt = Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888);
    let key = RamBlobObjectKey::new("org_1", "env-2", ckpt, 3).expect("valid key");
    assert_eq!(
        key.as_str(),
        format!("ram-blobs/orgs/org_1/envs/env-2/checkpoints/{ckpt}/gen-3.cwram")
    );

    assert!(RamBlobObjectKey::new("", "env-2", ckpt, 1).is_err());
    assert!(RamBlobObjectKey::new("org/evil", "env-2", ckpt, 1).is_err());
    assert!(RamBlobObjectKey::new("org_1", "../escape", ckpt, 1).is_err());
    assert!(RamBlobObjectKey::new("org_1", "env-2", ckpt, 0).is_err());
}

#[test]
fn presigns_single_object_put_and_get_with_bounded_ttl() {
    let presigner = RamBlobPresigner::new(sample_config()).expect("build presigner");
    let ckpt = Uuid::from_u128(0xaaaa_bbbb_cccc_dddd_eeee_ffff_0000_1111);
    let key = RamBlobObjectKey::new("org-1", "env-1", ckpt, 9).expect("valid key");
    let fixed_now = UNIX_EPOCH + Duration::from_secs(1_765_900_000);

    let put = presigner
        .presign_at("PUT", &key, Duration::from_secs(300), fixed_now)
        .expect("presign PUT");
    assert_eq!(put.object_key, key.as_str());
    assert_eq!(put.expires_at, fixed_now + Duration::from_secs(300));
    let put_query: HashMap<String, String> = put.url.query_pairs().into_owned().collect();
    assert_eq!(
        put_query.get("X-Amz-Algorithm").map(String::as_str),
        Some("AWS4-HMAC-SHA256")
    );
    assert_eq!(
        put_query.get("X-Amz-Expires").map(String::as_str),
        Some("300")
    );
    assert!(put_query.contains_key("X-Amz-Signature"));
    assert!(put_query.contains_key("X-Amz-Credential"));
    assert!(put.url.path().ends_with(key.as_str()));

    let get = presigner
        .presign_at("GET", &key, Duration::from_secs(120), fixed_now)
        .expect("presign GET");
    assert_ne!(
        put.url.as_str(),
        get.url.as_str(),
        "PUT and GET signatures must differ"
    );

    assert!(matches!(
        presigner.presign_at("PUT", &key, Duration::ZERO, fixed_now),
        Err(RamBlobStoreError::InvalidTtl(_))
    ));
    assert!(matches!(
        presigner.presign_at(
            "PUT",
            &key,
            MAX_PRESIGN_TTL + Duration::from_secs(1),
            fixed_now
        ),
        Err(RamBlobStoreError::InvalidTtl(_))
    ));
}

struct StaticWorkloadIdentity;

#[async_trait]
impl OpenBaoWorkloadIdentity for StaticWorkloadIdentity {
    async fn token(
        &self,
    ) -> Result<
        Zeroizing<String>,
        codewire_protected_store::openbao_workload_identity::WorkloadIdentityError,
    > {
        Ok(Zeroizing::new("test-sa-jwt".to_owned()))
    }
}

type TransitCiphertextStore = Arc<Mutex<HashMap<String, (String, String)>>>;

#[tokio::test]
async fn openbao_transit_wrapper_binds_context_on_wrap_and_unwrap() {
    let store: TransitCiphertextStore = Arc::new(Mutex::new(HashMap::new()));
    let handler_store = store.clone();

    let app = Router::new().fallback(move |request: Request| {
        let store = handler_store.clone();
        async move {
            let call = format!("{} {}", request.method(), request.uri().path());
            let raw = to_bytes(request.into_body(), 16 * 1024).await.unwrap();
            let body: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            match call.as_str() {
                "POST /v1/auth/kubernetes/login" => Json(json!({
                    "auth": {
                        "client_token": "s.test-vault-token",
                        "lease_duration": 3600
                    }
                }))
                .into_response(),
                "POST /v1/transit/encrypt/sandbox-ram-blob-kek" => {
                    let pt = body["plaintext"].as_str().unwrap().to_owned();
                    let ctx = body["context"].as_str().unwrap().to_owned();
                    let ct = format!("vault:v1:wrapped-{}", pt.len());
                    store.lock().unwrap().insert(ct.clone(), (pt, ctx));
                    Json(json!({ "data": { "ciphertext": ct } })).into_response()
                }
                "POST /v1/transit/decrypt/sandbox-ram-blob-kek" => {
                    let ct = body["ciphertext"].as_str().unwrap();
                    let ctx = body["context"].as_str().unwrap();
                    let guard = store.lock().unwrap();
                    match guard.get(ct) {
                        Some((pt, stored_ctx)) if stored_ctx == ctx => (
                            axum::http::StatusCode::OK,
                            Json(json!({ "data": { "plaintext": pt } })),
                        )
                            .into_response(),
                        _ => (
                            axum::http::StatusCode::BAD_REQUEST,
                            Json(json!({ "errors": ["context mismatch"] })),
                        )
                            .into_response(),
                    }
                }
                _ => axum::http::StatusCode::NOT_FOUND.into_response(),
            }
        }
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await; // Test server stops when aborted at test end.
    });

    let wrapper = OpenBaoTransitRamBlobKeyWrapper::new(
        OpenBaoRamBlobTransitConfig {
            address: Url::parse(&format!("http://{addr}")).unwrap(),
            transit_mount: "transit".to_owned(),
            key_name: DEFAULT_RAM_BLOB_TRANSIT_KEY.to_owned(),
            auth_mount: "kubernetes".to_owned(),
            auth_role: "orchestration".to_owned(),
        },
        Arc::new(StaticWorkloadIdentity),
    )
    .expect("build transit wrapper");

    let key = RamBlobObjectKey::new("org-1", "env-1", Uuid::new_v4(), 4).unwrap();
    let ctx = key.transit_context();
    let dek = [0x5A_u8; 32];
    let wrapped = wrapper.wrap_dek(&dek, &ctx).await.expect("wrap DEK");
    assert!(wrapped.starts_with("vault:v1:"));

    let unwrapped = wrapper
        .unwrap_dek(&wrapped, &ctx)
        .await
        .expect("unwrap DEK with matching context");
    assert_eq!(*unwrapped, dek);

    let wrong_key = RamBlobObjectKey::new("org-1", "env-1", key.checkpoint_id, 5).unwrap();
    let err = wrapper
        .unwrap_dek(&wrapped, &wrong_key.transit_context())
        .await
        .expect_err("wrong operation_generation context must fail unwrap");
    assert!(matches!(err, RamBlobStoreError::Transit(_)));

    server.abort();
}

#[derive(Default)]
struct SpyDeleter {
    deleted: Mutex<Vec<String>>,
}

#[async_trait]
impl RamBlobObjectDeleter for SpyDeleter {
    async fn delete_object(&self, object_key: &str) -> Result<(), RamBlobStoreError> {
        self.deleted.lock().unwrap().push(object_key.to_owned());
        Ok(())
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn orphan_blob_gc_sweeps_expired_deleting_and_missing_env_blobs() -> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        sqlx::query("INSERT INTO users (id, email) VALUES ('u-gc', 'u-gc@example.test')")
            .execute(pool)
            .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ('org-gc', 'Org GC', 'org-gc', 'u-gc')",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, name, project_spec, storage_layout) \
             VALUES ('env-live', 'org-gc', 'u-gc', 'sandbox', 'env-live', '{}'::jsonb, 'block')",
        )
        .execute(pool)
        .await?;

        let now = chrono::Utc::now();
        let active_key = RamBlobObjectKey::new("org-gc", "env-live", Uuid::new_v4(), 1)?;
        let active_id =
            register_ram_blob_upload(pool, &active_key, "vault:v1:active", now + chrono::Duration::minutes(10))
                .await?;
        assert!(mark_ram_blob_ready(pool, active_id, 2048, 2000).await?);

        // 1. Expired aborted upload
        let expired_key = RamBlobObjectKey::new("org-gc", "env-live", Uuid::new_v4(), 2)?;
        register_ram_blob_upload(pool, &expired_key, "vault:v1:expired", now - chrono::Duration::seconds(5))
            .await?;

        // 2. Explicitly marked deleting checkpoint
        let del_ckpt = Uuid::new_v4();
        let deleting_key = RamBlobObjectKey::new("org-gc", "env-live", del_ckpt, 3)?;
        let deleting_id =
            register_ram_blob_upload(pool, &deleting_key, "vault:v1:deleting", now + chrono::Duration::minutes(10))
                .await?;
        assert!(mark_ram_blob_ready(pool, deleting_id, 4096, 4000).await?);
        assert_eq!(mark_checkpoint_ram_blobs_deleting(pool, "org-gc", "env-live", del_ckpt).await?, 1);

        // 3. Blob whose environment no longer exists
        let orphan_env_key = RamBlobObjectKey::new("org-gc", "env-gone", Uuid::new_v4(), 1)?;
        let orphan_env_id =
            register_ram_blob_upload(pool, &orphan_env_key, "vault:v1:orphan", now + chrono::Duration::minutes(10))
                .await?;
        assert!(mark_ram_blob_ready(pool, orphan_env_id, 1024, 1000).await?);

        let deleter = SpyDeleter::default();
        let summary = sweep_orphan_ram_blobs(pool, &deleter, 50).await?;
        assert_eq!(
            summary,
            OrphanSweepSummary {
                inspected: 3,
                deleted: 3,
                failed: 0,
            }
        );

        let deleted_keys = deleter.deleted.lock().unwrap().clone();
        assert!(deleted_keys.contains(&expired_key.as_str().to_owned()));
        assert!(deleted_keys.contains(&deleting_key.as_str().to_owned()));
        assert!(deleted_keys.contains(&orphan_env_key.as_str().to_owned()));
        assert!(!deleted_keys.contains(&active_key.as_str().to_owned()));

        // Active blob remains intact until environment deletion marks it deleting.
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM checkpoint_ram_blobs")
            .fetch_one(pool)
            .await?;
        assert_eq!(remaining, 1);

        assert_eq!(mark_environment_ram_blobs_deleting(pool, "org-gc", "env-live").await?, 1);
        let second = sweep_orphan_ram_blobs(pool, &deleter, 50).await?;
        assert_eq!(second.deleted, 1);
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM checkpoint_ram_blobs")
            .fetch_one(pool)
            .await?;
        assert_eq!(remaining, 0);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[test]
fn ram_blob_env_configs_allow_unset_refuse_partial_and_accept_valid() {
    assert!(RamBlobR2Config::from_lookup(|_| None).unwrap().is_none());
    assert!(
        OpenBaoRamBlobTransitConfig::from_lookup(|_| None)
            .unwrap()
            .is_none()
    );

    assert!(
        RamBlobR2Config::from_lookup(|k| match k {
            RAM_BLOB_R2_BUCKET_ENV => Some("checkpoint-ram-blobs-dev".to_owned()),
            _ => None,
        })
        .is_err()
    );

    let r2 = RamBlobR2Config::from_lookup(|k| match k {
        RAM_BLOB_R2_ENDPOINT_ENV => Some("https://acct.r2.cloudflarestorage.com".to_owned()),
        RAM_BLOB_R2_BUCKET_ENV => Some("checkpoint-ram-blobs-dev".to_owned()),
        RAM_BLOB_R2_ACCESS_KEY_ID_ENV => Some("akid".to_owned()),
        RAM_BLOB_R2_SECRET_ACCESS_KEY_ENV => Some("secret".to_owned()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    assert_eq!(r2.bucket, "checkpoint-ram-blobs-dev");
    assert_eq!(r2.region, "auto");

    assert!(
        OpenBaoRamBlobTransitConfig::from_lookup(|k| match k {
            RAM_BLOB_BAO_TRANSIT_MOUNT_ENV => Some("codewire-tenant-dev".to_owned()),
            _ => None,
        })
        .is_err()
    );

    let transit = OpenBaoRamBlobTransitConfig::from_lookup(|k| match k {
        "BAO_ADDR" => Some("https://openbao.example.invalid".to_owned()),
        RAM_BLOB_BAO_TRANSIT_MOUNT_ENV => Some("codewire-tenant-test".to_owned()),
        RAM_BLOB_BAO_AUTH_MOUNT_ENV => Some("test-cluster-k8s".to_owned()),
        RAM_BLOB_BAO_ROLE_ENV => Some("ram-blob-test-cluster".to_owned()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    assert_eq!(transit.key_name, DEFAULT_RAM_BLOB_TRANSIT_KEY);
    assert_eq!(transit.transit_mount, "codewire-tenant-test");
}
