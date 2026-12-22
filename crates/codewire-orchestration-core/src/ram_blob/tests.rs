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
    failing_keys: Mutex<std::collections::HashSet<String>>,
}

impl SpyDeleter {
    fn fail_key(&self, object_key: &str) {
        self.failing_keys
            .lock()
            .unwrap()
            .insert(object_key.to_owned());
    }

    fn clear_failing_key(&self, object_key: &str) {
        self.failing_keys.lock().unwrap().remove(object_key);
    }
}

#[async_trait]
impl RamBlobObjectDeleter for SpyDeleter {
    async fn delete_object(&self, object_key: &str) -> Result<(), RamBlobStoreError> {
        if self.failing_keys.lock().unwrap().contains(object_key) {
            return Err(RamBlobStoreError::StorageBackend(format!(
                "simulated R2 delete failure for {object_key}"
            )));
        }
        self.deleted.lock().unwrap().push(object_key.to_owned());
        Ok(())
    }
}

#[test]
fn gc_backoff_secs_doubles_and_caps_at_one_hour() {
    assert_eq!(gc_backoff_secs(0), 30);
    assert_eq!(gc_backoff_secs(-5), 30);
    assert_eq!(gc_backoff_secs(1), 30);
    assert_eq!(gc_backoff_secs(2), 60);
    assert_eq!(gc_backoff_secs(3), 120);
    assert_eq!(gc_backoff_secs(4), 240);
    assert_eq!(gc_backoff_secs(7), 1920);
    assert_eq!(gc_backoff_secs(8), 3600);
    assert_eq!(gc_backoff_secs(20), 3600);
    assert_eq!(gc_backoff_secs(i32::MAX), 3600);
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

        let now = time::OffsetDateTime::now_utc();
        let active_key = RamBlobObjectKey::new("org-gc", "env-live", Uuid::new_v4(), 1)?;
        let active_id =
            register_ram_blob_upload(pool, &active_key, "vault:v1:active", now + time::Duration::minutes(10))
                .await?;
        assert!(mark_ram_blob_ready(pool, active_id, 2048, 2000).await?);

        // 1. Expired aborted upload past the 5-minute GC grace buffer
        let expired_key = RamBlobObjectKey::new("org-gc", "env-live", Uuid::new_v4(), 2)?;
        register_ram_blob_upload(
            pool,
            &expired_key,
            "vault:v1:expired",
            now - time::Duration::minutes(6),
        )
        .await?;

        // 1b. Recently expired upload still inside the 5-minute grace buffer (must NOT be swept)
        let grace_key = RamBlobObjectKey::new("org-gc", "env-live", Uuid::new_v4(), 5)?;
        register_ram_blob_upload(
            pool,
            &grace_key,
            "vault:v1:in-grace",
            now - time::Duration::seconds(5),
        )
        .await?;

        // 2. Explicitly marked deleting checkpoint
        let del_ckpt = Uuid::new_v4();
        let deleting_key = RamBlobObjectKey::new("org-gc", "env-live", del_ckpt, 3)?;
        let deleting_id =
            register_ram_blob_upload(pool, &deleting_key, "vault:v1:deleting", now + time::Duration::minutes(10))
                .await?;
        assert!(mark_ram_blob_ready(pool, deleting_id, 4096, 4000).await?);
        assert_eq!(mark_checkpoint_ram_blobs_deleting(pool, "org-gc", "env-live", del_ckpt).await?, 1);

        // 3. Blob whose environment no longer exists and is not referenced by a snapshot
        let orphan_env_key = RamBlobObjectKey::new("org-gc", "env-gone", Uuid::new_v4(), 1)?;
        let orphan_env_id =
            register_ram_blob_upload(pool, &orphan_env_key, "vault:v1:orphan", now + time::Duration::minutes(10))
                .await?;
        assert!(mark_ram_blob_ready(pool, orphan_env_id, 1024, 1000).await?);

        // 4. Hosted snapshot RAM blob whose source environment was deleted (must NOT be swept)
        let snap_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO hosted_snapshots (id, org_id, created_by, source_environment_id, name, state) \
             VALUES ($1, 'org-gc', 'u-gc', 'env-gone', 'kept-snap', 'ready')",
        )
        .bind(snap_id.to_string())
        .execute(pool)
        .await?;
        let snap_key = RamBlobObjectKey::new("org-gc", "env-gone", snap_id, 1)?;
        let snap_blob_id = register_ram_blob_upload_with_purpose(
            pool,
            &snap_key,
            RamBlobPurpose::Snapshot,
            "vault:v1:snap",
            now + time::Duration::minutes(10),
        )
        .await?;
        assert!(mark_ram_blob_ready(pool, snap_blob_id, 4096, 4000).await?);

        // 5. Hosted snapshot RAM blob on live env (must survive mark_environment_ram_blobs_deleting)
        let live_snap_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO hosted_snapshots (id, org_id, created_by, source_environment_id, name, state) \
             VALUES ($1, 'org-gc', 'u-gc', 'env-live', 'live-snap', 'ready')",
        )
        .bind(live_snap_id.to_string())
        .execute(pool)
        .await?;
        let live_snap_key = RamBlobObjectKey::new("org-gc", "env-live", live_snap_id, 6)?;
        let live_snap_blob_id = register_ram_blob_upload_with_purpose(
            pool,
            &live_snap_key,
            RamBlobPurpose::Snapshot,
            "vault:v1:live-snap",
            now + time::Duration::minutes(10),
        )
        .await?;
        assert!(mark_ram_blob_ready(pool, live_snap_blob_id, 4096, 4000).await?);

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
        assert!(!deleted_keys.contains(&grace_key.as_str().to_owned()));
        assert!(!deleted_keys.contains(&snap_key.as_str().to_owned()));
        assert!(!deleted_keys.contains(&live_snap_key.as_str().to_owned()));

        // Active hibernate blob, grace-period upload, and both snapshot blobs remain intact.
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM checkpoint_ram_blobs")
            .fetch_one(pool)
            .await?;
        assert_eq!(remaining, 4);

        // Deleting env-live marks only its non-snapshot blobs (active + grace = 2),
        // preserving live_snap_blob_id.
        assert_eq!(
            mark_environment_ram_blobs_deleting(pool, "org-gc", "env-live").await?,
            2
        );
        let second = sweep_orphan_ram_blobs(pool, &deleter, 50).await?;
        assert_eq!(second.deleted, 2);
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM checkpoint_ram_blobs")
            .fetch_one(pool)
            .await?;
        assert_eq!(remaining, 2);
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn sweep_orphan_ram_blobs_backs_off_failing_blob_without_head_of_line_stall()
-> anyhow::Result<()> {
    let db = crate::test_database_support::TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        let now = time::OffsetDateTime::now_utc();

        // Insert an older failing blob and a newer healthy blob, both orphaned
        // (no environment row). With limit = 1, a failing blob without backoff
        // would permanently head-of-line stall sweeping the newer blob.
        let failing_key = RamBlobObjectKey::new("org-hol", "env-gone", Uuid::new_v4(), 1)?;
        let failing_id = register_ram_blob_upload(
            pool,
            &failing_key,
            "vault:v1:fail",
            now + time::Duration::minutes(10),
        )
        .await?;
        assert!(mark_ram_blob_ready(pool, failing_id, 4096, 4000).await?);
        sqlx::query(
            "UPDATE checkpoint_ram_blobs SET created_at = now() - interval '10 minutes' WHERE id = $1",
        )
        .bind(failing_id)
        .execute(pool)
        .await?;

        let healthy_key = RamBlobObjectKey::new("org-hol", "env-gone", Uuid::new_v4(), 2)?;
        let healthy_id = register_ram_blob_upload(
            pool,
            &healthy_key,
            "vault:v1:ok",
            now + time::Duration::minutes(10),
        )
        .await?;
        assert!(mark_ram_blob_ready(pool, healthy_id, 4096, 4000).await?);

        let deleter = SpyDeleter::default();
        deleter.fail_key(failing_key.as_str());

        // Pass 1 (limit = 1): picks the older failing blob, records gc_attempts = 1
        // and defers gc_next_attempt_at into the future.
        let first = sweep_orphan_ram_blobs(pool, &deleter, 1).await?;
        assert_eq!(
            first,
            OrphanSweepSummary {
                inspected: 1,
                deleted: 0,
                failed: 1,
            }
        );
        let (attempts_1, remaining_secs_1): (i32, f64) = sqlx::query_as(
            "SELECT gc_attempts, EXTRACT(EPOCH FROM (gc_next_attempt_at - now()))::double precision \
             FROM checkpoint_ram_blobs WHERE id = $1",
        )
        .bind(failing_id)
        .fetch_one(pool)
        .await?;
        assert_eq!(attempts_1, 1);
        assert!(
            remaining_secs_1 > 10.0 && remaining_secs_1 <= 35.0,
            "expected ~30s first backoff, got {remaining_secs_1}s"
        );

        // Pass 2 (limit = 1): skips the backed-off failing blob and sweeps the newer
        // healthy blob cleanly, proving no head-of-line stall.
        let second = sweep_orphan_ram_blobs(pool, &deleter, 1).await?;
        assert_eq!(
            second,
            OrphanSweepSummary {
                inspected: 1,
                deleted: 1,
                failed: 0,
            }
        );
        assert_eq!(
            deleter.deleted.lock().unwrap().as_slice(),
            &[healthy_key.as_str().to_owned()]
        );

        // Pass 3 (limit = 1): nothing eligible while the failing blob is still in backoff.
        let third = sweep_orphan_ram_blobs(pool, &deleter, 1).await?;
        assert_eq!(
            third,
            OrphanSweepSummary {
                inspected: 0,
                deleted: 0,
                failed: 0,
            }
        );

        // Once backoff expires while R2 still fails, gc_attempts increments to 2
        // and backoff doubles (~60s).
        sqlx::query(
            "UPDATE checkpoint_ram_blobs SET gc_next_attempt_at = now() - interval '1 second' WHERE id = $1",
        )
        .bind(failing_id)
        .execute(pool)
        .await?;
        let fourth = sweep_orphan_ram_blobs(pool, &deleter, 1).await?;
        assert_eq!(
            fourth,
            OrphanSweepSummary {
                inspected: 1,
                deleted: 0,
                failed: 1,
            }
        );
        let (attempts_2, remaining_secs_2): (i32, f64) = sqlx::query_as(
            "SELECT gc_attempts, EXTRACT(EPOCH FROM (gc_next_attempt_at - now()))::double precision \
             FROM checkpoint_ram_blobs WHERE id = $1",
        )
        .bind(failing_id)
        .fetch_one(pool)
        .await?;
        assert_eq!(attempts_2, 2);
        assert!(
            remaining_secs_2 > 40.0 && remaining_secs_2 <= 65.0,
            "expected ~60s second backoff, got {remaining_secs_2}s"
        );

        // Once R2 recovers and backoff expires, the failing blob is deleted cleanly.
        deleter.clear_failing_key(failing_key.as_str());
        sqlx::query(
            "UPDATE checkpoint_ram_blobs SET gc_next_attempt_at = now() - interval '1 second' WHERE id = $1",
        )
        .bind(failing_id)
        .execute(pool)
        .await?;
        let fifth = sweep_orphan_ram_blobs(pool, &deleter, 1).await?;
        assert_eq!(
            fifth,
            OrphanSweepSummary {
                inspected: 1,
                deleted: 1,
                failed: 0,
            }
        );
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

#[tokio::test]
async fn presigner_prepare_multipart_upload_signs_parts_complete_and_abort_urls() {
    let app = Router::new().fallback(|req: Request| async move {
        assert_eq!(req.method(), axum::http::Method::POST);
        assert!(
            req.uri().query().unwrap_or_default().contains("uploads"),
            "CreateMultipartUpload must include ?uploads query"
        );
        (
            axum::http::StatusCode::OK,
            "<InitiateMultipartUploadResult><UploadId>upload-xyz-123</UploadId></InitiateMultipartUploadResult>",
        )
            .into_response()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = RamBlobR2Config {
        endpoint: format!("http://{addr}"),
        bucket: "codewire-ram-blobs-test".to_owned(),
        region: "auto".to_owned(),
        access_key_id: "AKIAEXAMPLE0000000000".to_owned(),
        secret_access_key: Zeroizing::new("secret-test-key".to_owned()),
    };
    let presigner = RamBlobPresigner::new(cfg).expect("presigner");
    let key = RamBlobObjectKey::new("org-1", "env-1", Uuid::new_v4(), 7).expect("key");
    let grant = presigner
        .prepare_multipart_upload(&key, 3, DEFAULT_MULTIPART_PART_BYTES, DEFAULT_PRESIGN_TTL)
        .await
        .expect("multipart grant");
    assert_eq!(grant.upload_id, "upload-xyz-123");
    assert_eq!(grant.part_urls.len(), 3);
    for (idx, u) in grant.part_urls.iter().enumerate() {
        let q = u.query().unwrap_or_default();
        assert!(q.contains(&format!("partNumber={}", idx + 1)));
        assert!(q.contains("uploadId=upload-xyz-123"));
        assert!(q.contains("X-Amz-Signature="));
    }
    let complete_q = grant.complete_url.query().unwrap_or_default();
    assert!(complete_q.contains("uploadId=upload-xyz-123"));
    assert!(complete_q.contains("X-Amz-Signature="));
    let abort_q = grant
        .abort_url
        .as_ref()
        .expect("abort_url")
        .query()
        .unwrap_or_default();
    assert!(abort_q.contains("uploadId=upload-xyz-123"));
    assert!(abort_q.contains("X-Amz-Signature="));

    server.abort();
}
