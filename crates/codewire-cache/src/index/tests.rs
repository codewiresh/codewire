use super::*;

struct ThrowawayDatabase {
    admin_url: String,
    db_name: String,
    db_url: String,
}

impl ThrowawayDatabase {
    async fn create(base_url: &str) -> anyhow::Result<Self> {
        let db_name = format!("cw_cache_idx_{}", uuid::Uuid::new_v4().simple());
        let mut parsed = url::Url::parse(base_url)?;
        parsed.set_path(&format!("/{db_name}"));
        let db_url = parsed.to_string();

        let admin_pool = codewire_server_core::db::checked_pool_options()
            .max_connections(2)
            .connect(base_url)
            .await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"CREATE DATABASE "{db_name}""#
        )))
        .execute(&admin_pool)
        .await?;
        admin_pool.close().await;

        Ok(Self {
            admin_url: base_url.to_owned(),
            db_name,
            db_url,
        })
    }

    async fn drop(self) -> anyhow::Result<()> {
        let admin_pool = codewire_server_core::db::checked_pool_options()
            .max_connections(2)
            .connect(&self.admin_url)
            .await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"DROP DATABASE IF EXISTS "{}" WITH (FORCE)"#,
            self.db_name
        )))
        .execute(&admin_pool)
        .await?;
        admin_pool.close().await;
        Ok(())
    }
}

/// Runs against a throwaway PostgreSQL database when `TEST_DATABASE_URL` is set.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing at a PostgreSQL server"]
async fn pg_cache_index_migrations_overwrite_expiry_and_gc_roundtrip() -> anyhow::Result<()> {
    let base_url = std::env::var("TEST_DATABASE_URL")?;
    let test_db = ThrowawayDatabase::create(&base_url).await?;

    let result: anyhow::Result<()> = async {
        let pool = codewire_server_core::db::checked_pool_options()
            .max_connections(4)
            .connect(&test_db.db_url)
            .await?;
        let store = PgCacheIndexStore::new(pool.clone());
        store.run_migrations().await?;
        // Second run must be a clean no-op.
        store.run_migrations().await?;

        let now = OffsetDateTime::now_utc();
        let future = now + time::Duration::hours(1);
        let past = now - time::Duration::seconds(30);
        let org = format!("test-org-{}", uuid::Uuid::new_v4());
        let blob1 = format!("orgs/{org}/blobs/01testblob0000000000000001");
        let blob2 = format!("orgs/{org}/blobs/01testblob0000000000000002");
        let blob_exp = format!("orgs/{org}/blobs/01testblob0000000000000003");

        let first = store
            .put_object(PutObjectInput {
                org_id: org.clone(),
                scope: "main".to_owned(),
                protocol: "turbo".to_owned(),
                cache_key: "hash-abc".to_owned(),
                blob_key: blob1.clone(),
                size_bytes: 120,
                artifact_tag: Some("tag-1".to_owned()),
                artifact_duration_ms: Some(42),
                now,
                expires_at: Some(future),
            })
            .await?;
        assert_eq!(first.overwritten_blob_key, None);
        assert_eq!(store.org_usage_bytes(&org, now).await?, 120);

        let rec = store
            .get_object(&org, "main", "turbo", "hash-abc", now)
            .await?
            .expect("indexed object");
        assert_eq!(rec.blob_key, blob1);
        assert_eq!(rec.artifact_tag.as_deref(), Some("tag-1"));
        assert_eq!(rec.artifact_duration_ms, Some(42));

        // Overwrite enqueues blob1 in cache_blob_deletions.
        let second = store
            .put_object(PutObjectInput {
                org_id: org.clone(),
                scope: "main".to_owned(),
                protocol: "turbo".to_owned(),
                cache_key: "hash-abc".to_owned(),
                blob_key: blob2.clone(),
                size_bytes: 200,
                artifact_tag: Some("tag-2".to_owned()),
                artifact_duration_ms: Some(99),
                now,
                expires_at: Some(future),
            })
            .await?;
        assert_eq!(second.overwritten_blob_key.as_deref(), Some(blob1.as_str()));
        assert_eq!(store.org_usage_bytes(&org, now).await?, 200);

        // Expired entry is excluded from reads/accounting and evicted into cache_blob_deletions.
        store
            .put_object(PutObjectInput {
                org_id: org.clone(),
                scope: "main".to_owned(),
                protocol: "turbo".to_owned(),
                cache_key: "hash-expired".to_owned(),
                blob_key: blob_exp.clone(),
                size_bytes: 50,
                artifact_tag: None,
                artifact_duration_ms: None,
                now: past,
                expires_at: Some(past),
            })
            .await?;
        assert!(
            store
                .get_object(&org, "main", "turbo", "hash-expired", now)
                .await?
                .is_none()
        );
        assert_eq!(store.org_usage_bytes(&org, now).await?, 200);
        assert_eq!(store.evict_expired(now, 32).await?, 1);

        let pending = store.claim_pending_deletions(now, 32).await?;
        let overwritten = pending
            .iter()
            .find(|p| p.blob_key == blob1)
            .expect("overwritten blob queued");
        assert_eq!(overwritten.reason, "overwritten");
        let expired = pending
            .iter()
            .find(|p| p.blob_key == blob_exp)
            .expect("expired blob queued");
        assert_eq!(expired.reason, "expired");

        store.complete_blob_deletion(overwritten.id).await?;
        store.complete_blob_deletion(expired.id).await?;
        assert!(store.claim_pending_deletions(now, 32).await?.is_empty());

        // Exercise GHA v2 upload session + block allocation + prefix lookup.
        let gha_blob = format!("orgs/{org}/blobs/01testblob0000000000000004");
        let session = store
            .create_gha_upload_session(CreateGhaUploadSessionInput {
                session_id: "01ghasession00000000000001".to_owned(),
                org_id: org.clone(),
                scope: "main".to_owned(),
                cache_key: "Linux-cargo-123".to_owned(),
                version: "v1sha".to_owned(),
                blob_key: gha_blob.clone(),
                s3_upload_id: "s3-up-1".to_owned(),
                now,
                expires_at: future,
            })
            .await?;
        let p1 = store
            .allocate_gha_block_part(&session.session_id, "YmxvY2sx", Some(2))
            .await?;
        assert_eq!(p1, 2);
        // Retry of same block_id reuses part 2.
        assert_eq!(
            store
                .allocate_gha_block_part(&session.session_id, "YmxvY2sx", Some(2))
                .await?,
            2
        );
        store
            .record_gha_block(&session.session_id, "YmxvY2sx", p1, "\"etag1\"", 10)
            .await?;
        assert_eq!(store.list_gha_blocks(&session.session_id).await?.len(), 1);
        assert!(
            store
                .mark_gha_session_uploaded(&session.session_id, &org, 10)
                .await?
        );
        let fin = store
            .finalize_gha_session(&org, "main", "Linux-cargo-123", "v1sha", now)
            .await?
            .expect("finalized gha session");
        assert_eq!(fin.entry_id, session.entry_id);
        store
            .put_object(PutObjectInput {
                org_id: org.clone(),
                scope: "main".to_owned(),
                protocol: "gha".to_owned(),
                cache_key: "v1sha/Linux-cargo-123".to_owned(),
                blob_key: gha_blob,
                size_bytes: 10,
                artifact_tag: Some("v1sha".to_owned()),
                artifact_duration_ms: None,
                now,
                expires_at: Some(future),
            })
            .await?;
        let prefixed = store
            .find_object_by_prefix(&org, "main", "gha", "v1sha/Linux-cargo-", now)
            .await?
            .expect("prefix match");
        assert_eq!(prefixed.cache_key, "v1sha/Linux-cargo-123");

        // Exercise advisory lock mutual exclusion, FOR UPDATE SKIP LOCKED LRU
        // eviction, and leased deletion claiming against real Postgres.
        use sqlx::Connection as _;
        let mut leader_a = sqlx::PgConnection::connect(&test_db.db_url).await?;
        let mut leader_b = sqlx::PgConnection::connect(&test_db.db_url).await?;
        assert!(
            crate::sweeper::try_acquire_advisory_lock(
                &mut leader_a,
                crate::sweeper::SWEEPER_ADVISORY_LOCK_ID
            )
            .await?
        );
        assert!(
            !crate::sweeper::try_acquire_advisory_lock(
                &mut leader_b,
                crate::sweeper::SWEEPER_ADVISORY_LOCK_ID
            )
            .await?
        );
        assert!(crate::sweeper::is_primary_alive(&mut leader_a).await?);
        leader_a.close().await?;
        // `PgConnection::close` returns once the client sends Terminate and
        // closes its socket, before the Postgres backend finishes session
        // teardown and releases session-scoped advisory locks.
        let lock_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut acquired = false;
        while tokio::time::Instant::now() < lock_deadline {
            if crate::sweeper::try_acquire_advisory_lock(
                &mut leader_b,
                crate::sweeper::SWEEPER_ADVISORY_LOCK_ID,
            )
            .await?
            {
                acquired = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            acquired,
            "leader_b did not acquire advisory lock after leader_a closed"
        );
        leader_b.close().await?;

        let lru_org = format!("lru-org-{}", uuid::Uuid::new_v4());
        store
            .put_object(PutObjectInput {
                org_id: lru_org.clone(),
                scope: "pr/1".to_owned(),
                protocol: "webdav".to_owned(),
                cache_key: "oldest-locked".to_owned(),
                blob_key: format!("orgs/{lru_org}/blobs/01lru000000000000000000001"),
                size_bytes: 100,
                artifact_tag: None,
                artifact_duration_ms: None,
                now: now - time::Duration::seconds(120),
                expires_at: Some(future),
            })
            .await?;
        store
            .put_object(PutObjectInput {
                org_id: lru_org.clone(),
                scope: "sandbox/s1".to_owned(),
                protocol: "webdav".to_owned(),
                cache_key: "second-oldest".to_owned(),
                blob_key: format!("orgs/{lru_org}/blobs/01lru000000000000000000002"),
                size_bytes: 100,
                artifact_tag: None,
                artifact_duration_ms: None,
                now: now - time::Duration::seconds(60),
                expires_at: Some(future),
            })
            .await?;

        // Lock the oldest row in a separate transaction; FOR UPDATE SKIP LOCKED
        // must skip it and evict the next unlocked row without blocking.
        let mut locker_tx = pool.begin().await?;
        sqlx::query(
            "SELECT 1 FROM cache_objects \
              WHERE org_id = $1 AND scope = 'pr/1' AND cache_key = 'oldest-locked' \
                FOR UPDATE",
        )
        .bind(&lru_org)
        .fetch_one(&mut *locker_tx)
        .await?;

        let evict_res = store
            .evict_lru_bytes(&lru_org, EvictionScopeClass::NonProtected, 100, now, 10)
            .await?;
        assert_eq!(evict_res.evicted_count, 1);
        assert_eq!(evict_res.evicted_bytes, 100);
        locker_tx.rollback().await?;

        // The locked row survived while the unlocked row was evicted and enqueued.
        assert!(
            store
                .get_object(&lru_org, "pr/1", "webdav", "oldest-locked", now)
                .await?
                .is_some()
        );
        assert!(
            store
                .get_object(&lru_org, "sandbox/s1", "webdav", "second-oldest", now)
                .await?
                .is_none()
        );
        assert_eq!(store.pending_deletion_count().await?, 1);
        let claimed = store.claim_pending_deletions(now, 10).await?;
        assert_eq!(claimed.len(), 1);
        // Second immediate claim sees 0 rows because the visibility lease moved next_attempt_at forward.
        assert!(store.claim_pending_deletions(now, 10).await?.is_empty());
        store.complete_blob_deletion(claimed[0].id).await?;
        assert_eq!(store.pending_deletion_count().await?, 0);

        // Exercise purge_scope (prefix + whole scope) and verify org/scope isolation.
        let purge_org_a = format!("test-purge-a-{}", uuid::Uuid::new_v4());
        let purge_org_b = format!("test-purge-b-{}", uuid::Uuid::new_v4());
        let blob_a_cargo1 = format!("orgs/{purge_org_a}/blobs/01purge0000000000000000001");
        let blob_a_cargo2 = format!("orgs/{purge_org_a}/blobs/01purge0000000000000000002");
        let blob_a_other = format!("orgs/{purge_org_a}/blobs/01purge0000000000000000003");
        let blob_a_main = format!("orgs/{purge_org_a}/blobs/01purge0000000000000000004");
        let blob_b_pr = format!("orgs/{purge_org_b}/blobs/01purge0000000000000000005");

        for (org_id, scope, protocol, cache_key, blob_key, size_bytes) in [
            (
                &purge_org_a,
                "pr/42",
                "webdav",
                "cargo_1/a",
                &blob_a_cargo1,
                111u64,
            ),
            (
                &purge_org_a,
                "pr/42",
                "gha",
                "cargo_1/b",
                &blob_a_cargo2,
                222u64,
            ),
            (
                &purge_org_a,
                "pr/42",
                "turbo",
                "cargoX1/c",
                &blob_a_other,
                333u64,
            ),
            (
                &purge_org_a,
                "main",
                "webdav",
                "cargo_1/a",
                &blob_a_main,
                444u64,
            ),
            (
                &purge_org_b,
                "pr/42",
                "webdav",
                "cargo_1/a",
                &blob_b_pr,
                555u64,
            ),
        ] {
            store
                .put_object(PutObjectInput {
                    org_id: org_id.clone(),
                    scope: scope.to_owned(),
                    protocol: protocol.to_owned(),
                    cache_key: cache_key.to_owned(),
                    blob_key: blob_key.clone(),
                    size_bytes,
                    artifact_tag: None,
                    artifact_duration_ms: None,
                    now,
                    expires_at: Some(future),
                })
                .await?;
        }

        // Prefix containing '_' must match literally, not as a SQL single-char wildcard.
        let purged_prefix = store
            .purge_scope(&purge_org_a, "pr/42", "cargo_1/", now)
            .await?;
        assert_eq!(purged_prefix, 2);
        assert!(
            store
                .get_object(&purge_org_a, "pr/42", "webdav", "cargo_1/a", now)
                .await?
                .is_none()
        );
        assert!(
            store
                .get_object(&purge_org_a, "pr/42", "gha", "cargo_1/b", now)
                .await?
                .is_none()
        );
        assert!(
            store
                .get_object(&purge_org_a, "pr/42", "turbo", "cargoX1/c", now)
                .await?
                .is_some()
        );

        let purged_rest = store.purge_scope(&purge_org_a, "pr/42", "", now).await?;
        assert_eq!(purged_rest, 1);
        assert_eq!(store.purge_scope(&purge_org_a, "pr/42", "", now).await?, 0);

        // Other scopes and other orgs must remain untouched.
        assert!(
            store
                .get_object(&purge_org_a, "main", "webdav", "cargo_1/a", now)
                .await?
                .is_some()
        );
        assert!(
            store
                .get_object(&purge_org_b, "pr/42", "webdav", "cargo_1/a", now)
                .await?
                .is_some()
        );

        let purged_tombstones = store.claim_pending_deletions(now, 10).await?;
        assert_eq!(purged_tombstones.len(), 3);
        for item in &purged_tombstones {
            assert_eq!(item.org_id, purge_org_a);
            assert_eq!(item.reason, "purged");
            store.complete_blob_deletion(item.id).await?;
        }
        assert_eq!(store.pending_deletion_count().await?, 0);

        pool.close().await;
        Ok(())
    }
    .await;

    let cleanup = test_db.drop().await;
    result?;
    cleanup
}

#[tokio::test]
async fn memory_index_purge_scope_deletes_rows_enqueues_tombstones_and_preserves_isolation() {
    let store = MemoryCacheIndexStore::new();
    let now = OffsetDateTime::now_utc();
    let future = now + time::Duration::hours(1);

    for (org_id, scope, protocol, cache_key, blob_key, size_bytes) in [
        (
            "org-a",
            "pr/7",
            "webdav",
            "rust/crate-a",
            "orgs/org-a/blobs/b1",
            100u64,
        ),
        (
            "org-a",
            "pr/7",
            "turbo",
            "rust/crate-b",
            "orgs/org-a/blobs/b2",
            200u64,
        ),
        (
            "org-a",
            "pr/7",
            "cas",
            "node/pkg-a",
            "orgs/org-a/blobs/b3",
            300u64,
        ),
        (
            "org-a",
            "main",
            "webdav",
            "rust/crate-a",
            "orgs/org-a/blobs/b4",
            400u64,
        ),
        (
            "org-b",
            "pr/7",
            "webdav",
            "rust/crate-a",
            "orgs/org-b/blobs/b5",
            500u64,
        ),
    ] {
        store
            .put_object(PutObjectInput {
                org_id: org_id.to_owned(),
                scope: scope.to_owned(),
                protocol: protocol.to_owned(),
                cache_key: cache_key.to_owned(),
                blob_key: blob_key.to_owned(),
                size_bytes,
                artifact_tag: None,
                artifact_duration_ms: None,
                now,
                expires_at: Some(future),
            })
            .await
            .expect("put object");
    }

    let deleted_prefix = store
        .purge_scope("org-a", "pr/7", "rust/", now)
        .await
        .expect("purge prefix");
    assert_eq!(deleted_prefix, 2);
    assert!(
        store
            .get_object("org-a", "pr/7", "webdav", "rust/crate-a", now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_object("org-a", "pr/7", "cas", "node/pkg-a", now)
            .await
            .unwrap()
            .is_some()
    );

    let deleted_rest = store
        .purge_scope("org-a", "pr/7", "", now)
        .await
        .expect("purge whole scope");
    assert_eq!(deleted_rest, 1);
    assert_eq!(
        store.purge_scope("org-a", "pr/7", "", now).await.unwrap(),
        0
    );

    // Other scopes and orgs are preserved.
    assert!(
        store
            .get_object("org-a", "main", "webdav", "rust/crate-a", now)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .get_object("org-b", "pr/7", "webdav", "rust/crate-a", now)
            .await
            .unwrap()
            .is_some()
    );

    let pending = store.pending_deletions();
    assert_eq!(pending.len(), 3);
    assert!(
        pending
            .iter()
            .all(|d| d.org_id == "org-a" && d.reason == "purged")
    );
    let mut keys: Vec<&str> = pending.iter().map(|d| d.blob_key.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "orgs/org-a/blobs/b1",
            "orgs/org-a/blobs/b2",
            "orgs/org-a/blobs/b3",
        ]
    );
}
