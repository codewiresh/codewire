use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, ensure};
use async_trait::async_trait;
use codewire_server_core::AppError;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::sandbox_api_token::{SandboxCapabilities, SandboxPrincipal};

use super::classify::{ArtifactVisibility, DEFAULT_ORG_QUOTA_BYTES, MAX_CONCURRENT_ORG_UPLOADS};
use super::storage::{ArtifactStore, InMemoryArtifactStore, StorageError};
use super::{
    ArtifactCompletionMemoryLimiter, BeginUploadInput, PublishCaller, abort_upload_core,
    begin_upload_core, cleanup_stale_uploads_core, cleanup_stale_uploads_if_leader,
    complete_upload_core, download_version_core, get_version_core, hex_sha256, list_artifacts_core,
    part_object_key, update_visibility_core, upload_chunk_core,
};
use crate::api::admin::set_organization_artifacts_core;
use crate::test_database_support::TestDatabase;
use crate::worker::loops::Leadership;

fn auth_user(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_owned(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

async fn add_org_member(
    pool: &sqlx::PgPool,
    org_id: &str,
    user_id: &str,
    role: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO org_members (id, org_id, user_id, role, created_at) \
         VALUES ($1, $2, $3, $4, NOW())",
    )
    .bind(format!("mem-{org_id}-{user_id}"))
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .execute(pool)
    .await?;
    Ok(())
}

async fn publish_bytes(
    pool: &sqlx::PgPool,
    store: &Arc<dyn ArtifactStore>,
    caller: &PublishCaller,
    org_id: &str,
    artifact_id: &str,
    filename: &str,
    bytes: &[u8],
) -> Result<(String, i32, String)> {
    let begin = begin_upload_core(
        pool,
        Some(store),
        caller,
        BeginUploadInput {
            org_id: org_id.to_owned(),
            artifact_id: artifact_id.to_owned(),
            filename: filename.to_owned(),
            title: String::new(),
            expected_size_bytes: bytes.len() as i64,
            publisher_label: "Claude Code".into(),
            session_id: String::new(),
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e:?}"))?;

    if !bytes.is_empty() {
        upload_chunk_core(
            pool,
            Some(store),
            caller,
            &begin.upload_id,
            0,
            bytes.to_vec(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    }
    let sha = hex_sha256(bytes);
    let limiter = ArtifactCompletionMemoryLimiter::default();
    let done = complete_upload_core(
        pool,
        Some(store),
        &limiter,
        "https://app.codewire.test",
        caller,
        &begin.upload_id,
        &sha,
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    Ok((done.artifact.id, done.version.version_number, sha))
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn artifacts_org_gate_versioning_sharing_disable_reenable_and_interrupted_upload()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        let mem = Arc::new(InMemoryArtifactStore::default());
        let store: Arc<dyn ArtifactStore> = mem.clone();

        let admin = "art-admin";
        let creator = "art-creator";
        let member = "art-member";
        let outsider = "art-outsider";
        let org_a = "art-org-a";
        let org_b = "art-org-b";

        for u in [admin, creator, member, outsider] {
            db.user(u).await?;
        }
        db.organization(org_a).await?;
        db.organization(org_b).await?;
        add_org_member(pool, org_a, creator, "owner").await?;
        add_org_member(pool, org_a, member, "member").await?;
        add_org_member(pool, org_b, outsider, "owner").await?;

        let creator_user = auth_user(creator);
        let member_user = auth_user(member);
        let outsider_user = auth_user(outsider);

        // 1. Both orgs start disabled: publish and list fail closed.
        ensure!(
            begin_upload_core(
                pool,
                Some(&store),
                &PublishCaller::User(creator_user.clone()),
                BeginUploadInput {
                    org_id: org_a.into(),
                    artifact_id: String::new(),
                    filename: "report.md".into(),
                    title: String::new(),
                    expected_size_bytes: 5,
                    publisher_label: "cw".into(),
                    session_id: String::new(),
                },
            )
            .await
            .is_err()
        );
        ensure!(
            list_artifacts_core(pool, &creator_user, org_a, "", 20)
                .await
                .is_err()
        );

        // Enable only org_a.
        set_organization_artifacts_core(pool, admin, org_a, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        // org_b stays refused.
        ensure!(
            list_artifacts_core(pool, &outsider_user, org_b, "", 20)
                .await
                .is_err()
        );

        // 2. Publish v1 and v2 via SandboxPrincipal (with spoofed org_id ignored).
        let sandbox_caller = PublishCaller::Sandbox(SandboxPrincipal {
            environment_id: "env-src-1".into(),
            environment_name: Some("src-sandbox".into()),
            pod_uid: "pod-1".into(),
            org_id: org_a.into(),
            creator_user_id: creator.into(),
            generation: 1,
            capabilities: SandboxCapabilities::self_read(),
        });
        let v1_bytes = b"# Release report v1\n\nAll checks green.\n";
        let v2_bytes = b"# Release report v2\n\nUpdated metrics.\n";
        let (artifact_id, v1, v1_sha) = publish_bytes(
            pool,
            &store,
            &sandbox_caller,
            org_b,
            "",
            "report.md",
            v1_bytes,
        )
        .await?;
        ensure!(v1 == 1);

        let (artifact_id_2, v2, v2_sha) = publish_bytes(
            pool,
            &store,
            &sandbox_caller,
            org_b,
            &artifact_id,
            "report.md",
            v2_bytes,
        )
        .await?;
        ensure!(artifact_id_2 == artifact_id && v2 == 2);

        // Creator reads v1 and v2 with exact immutable bytes.
        let dl_v1 = download_version_core(pool, Some(&store), &creator_user, &artifact_id, 1)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(dl_v1.bytes == v1_bytes && dl_v1.version.sha256 == v1_sha);

        let dl_v2 = download_version_core(pool, Some(&store), &creator_user, &artifact_id, 2)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(dl_v2.bytes == v2_bytes && dl_v2.version.sha256 == v2_sha);

        // 3. Default creator-only: org member and outsider denied.
        ensure!(
            get_version_core(pool, &member_user, &artifact_id, 1)
                .await
                .is_err()
        );
        ensure!(
            get_version_core(pool, &outsider_user, &artifact_id, 1)
                .await
                .is_err()
        );

        // Share to org_members: member gains access, outsider stays denied.
        update_visibility_core(
            pool,
            &creator_user,
            &artifact_id,
            ArtifactVisibility::OrgMembers,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let member_dl = download_version_core(pool, Some(&store), &member_user, &artifact_id, 1)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(member_dl.bytes == v1_bytes);
        ensure!(
            get_version_core(pool, &outsider_user, &artifact_id, 1)
                .await
                .is_err()
        );

        // Revoke back to private: member immediately loses access.
        update_visibility_core(
            pool,
            &creator_user,
            &artifact_id,
            ArtifactVisibility::Private,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(
            get_version_core(pool, &member_user, &artifact_id, 1)
                .await
                .is_err()
        );

        // 4. Disable org_a: existing links and downloads fail closed; re-enable restores exact bytes.
        set_organization_artifacts_core(pool, admin, org_a, false)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(
            get_version_core(pool, &creator_user, &artifact_id, 1)
                .await
                .is_err()
        );
        ensure!(
            download_version_core(pool, Some(&store), &creator_user, &artifact_id, 1)
                .await
                .is_err()
        );

        set_organization_artifacts_core(pool, admin, org_a, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let restored = download_version_core(pool, Some(&store), &creator_user, &artifact_id, 1)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(restored.bytes == v1_bytes && restored.version.sha256 == v1_sha);

        // 5. Interrupted upload stays invisible; retry commits cleanly; stale sweep cleans up.
        let partial = begin_upload_core(
            pool,
            Some(&store),
            &sandbox_caller,
            BeginUploadInput {
                org_id: org_a.into(),
                artifact_id: artifact_id.clone(),
                filename: "report.md".into(),
                title: String::new(),
                expected_size_bytes: 16,
                publisher_label: "Claude Code".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        upload_chunk_core(
            pool,
            Some(&store),
            &sandbox_caller,
            &partial.upload_id,
            0,
            b"partial".to_vec(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let info = get_version_core(pool, &creator_user, &artifact_id, 0)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(info.versions.len() == 2 && info.version.version_number == 2);

        let cleaned = cleanup_stale_uploads_core(pool, &store, -1)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(cleaned == 1);

        let (_, v4, _) = publish_bytes(
            pool,
            &store,
            &sandbox_caller,
            org_a,
            &artifact_id,
            "report.md",
            b"# Retry succeeded\n",
        )
        .await?;
        ensure!(v4 == 4);

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[derive(Default)]
struct FaultyDeleteArtifactStore {
    inner: InMemoryArtifactStore,
    failing_deletes: Mutex<HashSet<String>>,
}

impl FaultyDeleteArtifactStore {
    fn fail_delete(&self, key: &str) {
        self.failing_deletes.lock().unwrap().insert(key.to_owned());
    }

    fn clear_fail_delete(&self, key: &str) {
        self.failing_deletes.lock().unwrap().remove(key);
    }
}

#[async_trait]
impl ArtifactStore for FaultyDeleteArtifactStore {
    async fn put_object(&self, key: &str, body: Vec<u8>) -> Result<(), StorageError> {
        self.inner.put_object(key, body).await
    }

    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get_object(key).await
    }

    async fn delete_object(&self, key: &str) -> Result<(), StorageError> {
        if self.failing_deletes.lock().unwrap().contains(key) {
            return Err(StorageError::Backend(format!(
                "simulated R2 delete outage for {key}"
            )));
        }
        self.inner.delete_object(key).await
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn stale_upload_gc_defers_abort_on_r2_delete_failure_and_requires_leadership() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        let faulty = Arc::new(FaultyDeleteArtifactStore::default());
        let store: Arc<dyn ArtifactStore> = faulty.clone();

        let org_id = "org-art-gc";
        let admin = "user-art-gc-admin";
        let creator = "user-art-gc-creator";

        for (id, email) in [
            (admin, "art-gc-admin@example.test"),
            (creator, "art-gc-creator@example.test"),
        ] {
            sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
                .bind(id)
                .bind(email)
                .execute(pool)
                .await?;
        }
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, 'Art GC', 'art-gc', $2)",
        )
        .bind(org_id)
        .bind(admin)
        .execute(pool)
        .await?;
        add_org_member(pool, org_id, admin, "owner").await?;
        add_org_member(pool, org_id, creator, "member").await?;
        set_organization_artifacts_core(pool, admin, org_id, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let caller = PublishCaller::User(auth_user(creator));

        // 1. Stale upload whose part delete fails during an R2 outage.
        let part_fail = begin_upload_core(
            pool,
            Some(&store),
            &caller,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: String::new(),
                filename: "part-fail.txt".into(),
                title: "Part fail".into(),
                expected_size_bytes: 16,
                publisher_label: "Test".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        upload_chunk_core(
            pool,
            Some(&store),
            &caller,
            &part_fail.upload_id,
            0,
            b"part-fail-bytes!".to_vec(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        // 2. Stale upload whose final object delete fails during an R2 outage.
        let final_fail = begin_upload_core(
            pool,
            Some(&store),
            &caller,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: String::new(),
                filename: "final-fail.txt".into(),
                title: "Final fail".into(),
                expected_size_bytes: 16,
                publisher_label: "Test".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        upload_chunk_core(
            pool,
            Some(&store),
            &caller,
            &final_fail.upload_id,
            0,
            b"final-fail-byte!".to_vec(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        // 3. Healthy stale upload in the same batch (must still be cleaned).
        let healthy = begin_upload_core(
            pool,
            Some(&store),
            &caller,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: String::new(),
                filename: "healthy.txt".into(),
                title: "Healthy".into(),
                expected_size_bytes: 16,
                publisher_label: "Test".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        upload_chunk_core(
            pool,
            Some(&store),
            &caller,
            &healthy.upload_id,
            0,
            b"healthy-upload!!".to_vec(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let part_fail_key: String =
            sqlx::query_scalar("SELECT object_key FROM artifact_versions WHERE id = $1")
                .bind(&part_fail.upload_id)
                .fetch_one(pool)
                .await?;
        let final_fail_key: String =
            sqlx::query_scalar("SELECT object_key FROM artifact_versions WHERE id = $1")
                .bind(&final_fail.upload_id)
                .fetch_one(pool)
                .await?;
        let healthy_key: String =
            sqlx::query_scalar("SELECT object_key FROM artifact_versions WHERE id = $1")
                .bind(&healthy.upload_id)
                .fetch_one(pool)
                .await?;

        // Non-leader replica must not sweep anything or touch R2.
        let non_leader = Arc::new(Leadership::default());
        let skipped = cleanup_stale_uploads_if_leader(pool, &store, &non_leader, -1)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(skipped.is_none());
        ensure!(faulty.inner.contains(&part_object_key(&healthy_key, 0)));

        // Inject R2 delete errors: part 0 on upload 1, final object on upload 2.
        let part_fail_part0 = part_object_key(&part_fail_key, 0);
        faulty.fail_delete(&part_fail_part0);
        faulty.fail_delete(&final_fail_key);

        let cleaned = cleanup_stale_uploads_core(pool, &store, -1)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(cleaned == 1, "only healthy upload should be aborted, got {cleaned}");

        // Healthy upload is aborted and its part removed; failing uploads remain 'uploading'.
        for (id, expected_state) in [
            (&part_fail.upload_id, "uploading"),
            (&final_fail.upload_id, "uploading"),
            (&healthy.upload_id, "aborted"),
        ] {
            let state: String =
                sqlx::query_scalar("SELECT state FROM artifact_versions WHERE id = $1")
                    .bind(id)
                    .fetch_one(pool)
                    .await?;
            ensure!(
                state == expected_state,
                "upload {id}: expected state {expected_state}, got {state}"
            );
        }
        ensure!(faulty.inner.contains(&part_fail_part0));
        ensure!(!faulty.inner.contains(&part_object_key(&healthy_key, 0)));

        // Once R2 recovers, the next sweep deletes remaining objects and aborts both rows.
        faulty.clear_fail_delete(&part_fail_part0);
        faulty.clear_fail_delete(&final_fail_key);
        let recovered = cleanup_stale_uploads_core(pool, &store, -1)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(recovered == 2, "expected 2 recovered uploads, got {recovered}");
        for id in [&part_fail.upload_id, &final_fail.upload_id] {
            let state: String =
                sqlx::query_scalar("SELECT state FROM artifact_versions WHERE id = $1")
                    .bind(id)
                    .fetch_one(pool)
                    .await?;
            ensure!(state == "aborted");
        }
        ensure!(faulty.inner.is_empty());

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn zero_byte_reservation_and_overstated_or_understated_chunks_are_rejected() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        let mem = Arc::new(InMemoryArtifactStore::default());
        let store: Arc<dyn ArtifactStore> = mem.clone();
        let limiter = ArtifactCompletionMemoryLimiter::default();

        let owner = "art-quota-owner";
        let org_id = "art-quota-org-chunks";
        db.user(owner).await?;
        db.organization(org_id).await?;
        add_org_member(pool, org_id, owner, "owner").await?;
        set_organization_artifacts_core(pool, owner, org_id, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let caller = PublishCaller::User(auth_user(owner));

        // 1. Declaring expected_size_bytes = 0 refuses any non-empty chunk before R2 write.
        let zero_begin = begin_upload_core(
            pool,
            Some(&store),
            &caller,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: String::new(),
                filename: "empty.txt".into(),
                title: "Empty".into(),
                expected_size_bytes: 0,
                publisher_label: "test".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let chunk_err = upload_chunk_core(
            pool,
            Some(&store),
            &caller,
            &zero_begin.upload_id,
            0,
            b"sneaky-bytes".to_vec(),
        )
        .await
        .unwrap_err();
        ensure!(matches!(chunk_err, AppError::BadRequest(_)));
        ensure!(
            mem.is_empty(),
            "rejected chunk must not write to object store"
        );

        // Completing a legitimate 0-byte upload succeeds.
        let empty_sha = hex_sha256(b"");
        let done = complete_upload_core(
            pool,
            Some(&store),
            &limiter,
            "https://app.codewire.test",
            &caller,
            &zero_begin.upload_id,
            &empty_sha,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(done.version.size_bytes == 0);

        // 2. Declaring expected_size_bytes = 10 refuses a 11-byte chunk and refuses
        //    completing after only 6 bytes.
        let ten_begin = begin_upload_core(
            pool,
            Some(&store),
            &caller,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: String::new(),
                filename: "ten.txt".into(),
                title: "Ten".into(),
                expected_size_bytes: 10,
                publisher_label: "test".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let over_err = upload_chunk_core(
            pool,
            Some(&store),
            &caller,
            &ten_begin.upload_id,
            0,
            b"0123456789X".to_vec(),
        )
        .await
        .unwrap_err();
        ensure!(matches!(over_err, AppError::BadRequest(_)));

        upload_chunk_core(
            pool,
            Some(&store),
            &caller,
            &ten_begin.upload_id,
            0,
            b"012345".to_vec(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let short_complete_err = complete_upload_core(
            pool,
            Some(&store),
            &limiter,
            "https://app.codewire.test",
            &caller,
            &ten_begin.upload_id,
            &hex_sha256(b"012345"),
        )
        .await
        .unwrap_err();
        ensure!(matches!(short_complete_err, AppError::BadRequest(_)));

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn concurrent_begin_upload_serializes_org_quota_caps_active_uploads_and_rechecks_on_complete()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        let mem = Arc::new(InMemoryArtifactStore::default());
        let store: Arc<dyn ArtifactStore> = mem.clone();
        let limiter = ArtifactCompletionMemoryLimiter::default();

        let owner = "art-race-owner";
        let org_id = "art-race-org";
        db.user(owner).await?;
        db.organization(org_id).await?;
        add_org_member(pool, org_id, owner, "owner").await?;
        set_organization_artifacts_core(pool, owner, org_id, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        // Seed committed usage leaving room for exactly 2 uploads of 10 MiB each.
        let chunk_ten_mib: i64 = 10 * 1024 * 1024;
        let seeded_used = DEFAULT_ORG_QUOTA_BYTES - (2 * chunk_ten_mib);
        sqlx::query(
            "INSERT INTO artifacts (id, org_id, creator_user_id, title, visibility, latest_version) \
             VALUES ('art-seed', $1, $2, 'Seed', 'private', 1)",
        )
        .bind(org_id)
        .bind(owner)
        .execute(pool)
        .await?;
        sqlx::query(
            "INSERT INTO artifact_versions \
                 (id, artifact_id, org_id, version_number, state, filename, content_type, \
                  render_kind, size_bytes, expected_size_bytes, sha256, object_key, \
                  created_by_user_id, committed_at) \
             VALUES ('ver-seed-1', 'art-seed', $1, 1, 'committed', 'seed.bin', \
                     'application/octet-stream', 'download', $2, $2, repeat('b', 64), \
                     'orgs/art-race-org/artifacts/art-seed/v1/ver-seed-1', $3, now())",
        )
        .bind(org_id)
        .bind(seeded_used)
        .bind(owner)
        .execute(pool)
        .await?;

        // Launch 8 concurrent BeginArtifactUpload calls of 10 MiB each.
        let caller = PublishCaller::User(auth_user(owner));
        let mut handles = Vec::new();
        for idx in 0..8 {
            let pool = pool.clone();
            let store = store.clone();
            let caller = caller.clone();
            let org_id = org_id.to_owned();
            handles.push(tokio::spawn(async move {
                begin_upload_core(
                    &pool,
                    Some(&store),
                    &caller,
                    BeginUploadInput {
                        org_id,
                        artifact_id: String::new(),
                        filename: format!("race-{idx}.bin"),
                        title: format!("Race {idx}"),
                        expected_size_bytes: chunk_ten_mib,
                        publisher_label: "test".into(),
                        session_id: String::new(),
                    },
                )
                .await
            }));
        }

        let mut admitted = Vec::new();
        let mut quota_rejected = 0usize;
        for handle in handles {
            match handle.await? {
                Ok(out) => admitted.push(out.upload_id),
                Err(AppError::Coded {
                    code: "artifact_quota_exceeded",
                    ..
                }) => quota_rejected += 1,
                Err(other) => anyhow::bail!("unexpected error from begin_upload_core: {other:?}"),
            }
        }
        ensure!(
            admitted.len() == 2 && quota_rejected == 6,
            "expected exactly 2 admitted and 6 quota-rejected, got {} admitted and {} rejected",
            admitted.len(),
            quota_rejected
        );

        // Clean up the 2 admitted uploads and test complete_upload_core quota recheck.
        for upload_id in &admitted {
            abort_upload_core(pool, Some(&store), &caller, upload_id)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        }

        let small_bytes = b"complete-quota-recheck".to_vec();
        let small_begin = begin_upload_core(
            pool,
            Some(&store),
            &caller,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: String::new(),
                filename: "recheck.txt".into(),
                title: "Recheck".into(),
                expected_size_bytes: small_bytes.len() as i64,
                publisher_label: "test".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        upload_chunk_core(
            pool,
            Some(&store),
            &caller,
            &small_begin.upload_id,
            0,
            small_bytes.clone(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        // Push org usage over DEFAULT_ORG_QUOTA_BYTES before completion.
        sqlx::query(
            "UPDATE artifact_versions SET size_bytes = $1, expected_size_bytes = $1 WHERE id = 'ver-seed-1'",
        )
        .bind(DEFAULT_ORG_QUOTA_BYTES)
        .execute(pool)
        .await?;

        let complete_err = complete_upload_core(
            pool,
            Some(&store),
            &limiter,
            "https://app.codewire.test",
            &caller,
            &small_begin.upload_id,
            &hex_sha256(&small_bytes),
        )
        .await
        .unwrap_err();
        ensure!(matches!(
            complete_err,
            AppError::Coded {
                code: "artifact_quota_exceeded",
                ..
            }
        ));

        // Reset seeded usage to 0 and abort the pending upload to test MAX_CONCURRENT_ORG_UPLOADS.
        abort_upload_core(pool, Some(&store), &caller, &small_begin.upload_id)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        sqlx::query(
            "UPDATE artifact_versions SET size_bytes = 0, expected_size_bytes = 0 WHERE id = 'ver-seed-1'",
        )
        .execute(pool)
        .await?;

        let mut active_ids = Vec::new();
        for idx in 0..MAX_CONCURRENT_ORG_UPLOADS {
            let out = begin_upload_core(
                pool,
                Some(&store),
                &caller,
                BeginUploadInput {
                    org_id: org_id.into(),
                    artifact_id: String::new(),
                    filename: format!("slot-{idx}.txt"),
                    title: format!("Slot {idx}"),
                    expected_size_bytes: 0,
                    publisher_label: "test".into(),
                    session_id: String::new(),
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            active_ids.push(out.upload_id);
        }

        let cap_err = begin_upload_core(
            pool,
            Some(&store),
            &caller,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: String::new(),
                filename: "slot-overflow.txt".into(),
                title: "Overflow".into(),
                expected_size_bytes: 0,
                publisher_label: "test".into(),
                session_id: String::new(),
            },
        )
        .await
        .unwrap_err();
        ensure!(matches!(
            cap_err,
            AppError::Coded {
                code: "artifact_concurrent_uploads_exceeded",
                ..
            }
        ));

        // Aborting one frees a slot.
        abort_upload_core(pool, Some(&store), &caller, &active_ids[0])
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        begin_upload_core(
            pool,
            Some(&store),
            &caller,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: String::new(),
                filename: "slot-recovered.txt".into(),
                title: "Recovered".into(),
                expected_size_bytes: 0,
                publisher_label: "test".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        Ok(())
    }
    .await;
    db.finish(result).await
}

struct TrackingArtifactStore {
    inner: InMemoryArtifactStore,
    put_delay: Duration,
    in_flight_put_bytes: AtomicUsize,
    peak_in_flight_put_bytes: AtomicUsize,
}

impl TrackingArtifactStore {
    fn new(put_delay: Duration) -> Self {
        Self {
            inner: InMemoryArtifactStore::default(),
            put_delay,
            in_flight_put_bytes: AtomicUsize::new(0),
            peak_in_flight_put_bytes: AtomicUsize::new(0),
        }
    }

    fn peak_bytes(&self) -> usize {
        self.peak_in_flight_put_bytes.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ArtifactStore for TrackingArtifactStore {
    async fn put_object(&self, key: &str, body: Vec<u8>) -> Result<(), StorageError> {
        let is_final = !key.contains(".part.");
        let len = body.len();
        if is_final {
            let current = self.in_flight_put_bytes.fetch_add(len, Ordering::SeqCst) + len;
            self.peak_in_flight_put_bytes
                .fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(self.put_delay).await;
        }
        let res = self.inner.put_object(key, body).await;
        if is_final {
            self.in_flight_put_bytes.fetch_sub(len, Ordering::SeqCst);
        }
        res
    }

    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get_object(key).await
    }

    async fn delete_object(&self, key: &str) -> Result<(), StorageError> {
        self.inner.delete_object(key).await
    }
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn concurrent_complete_upload_bounds_in_memory_assembly() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        let tracking = Arc::new(TrackingArtifactStore::new(Duration::from_millis(40)));
        let store: Arc<dyn ArtifactStore> = tracking.clone();

        let owner = "art-mem-owner";
        let org_id = "art-mem-org";
        db.user(owner).await?;
        db.organization(org_id).await?;
        add_org_member(pool, org_id, owner, "owner").await?;
        set_organization_artifacts_core(pool, owner, org_id, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let caller = PublishCaller::User(auth_user(owner));
        let payload_len: usize = 128 * 1024; // 128 KiB per artifact
        let budget_bytes: usize = 256 * 1024; // At most 2 concurrent completions (256 KiB)
        let limiter = Arc::new(ArtifactCompletionMemoryLimiter::new(budget_bytes));

        let mut uploads = Vec::new();
        for idx in 0..8usize {
            let bytes = vec![(idx as u8).wrapping_add(1); payload_len];
            let sha = hex_sha256(&bytes);
            let begin = begin_upload_core(
                pool,
                Some(&store),
                &caller,
                BeginUploadInput {
                    org_id: org_id.into(),
                    artifact_id: String::new(),
                    filename: format!("mem-{idx}.bin"),
                    title: format!("Mem {idx}"),
                    expected_size_bytes: payload_len as i64,
                    publisher_label: "test".into(),
                    session_id: String::new(),
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            upload_chunk_core(pool, Some(&store), &caller, &begin.upload_id, 0, bytes)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            uploads.push((begin.upload_id, sha));
        }

        let mut handles = Vec::new();
        for (upload_id, sha) in uploads {
            let pool = pool.clone();
            let store = store.clone();
            let limiter = limiter.clone();
            let caller = caller.clone();
            handles.push(tokio::spawn(async move {
                complete_upload_core(
                    &pool,
                    Some(&store),
                    &limiter,
                    "https://app.codewire.test",
                    &caller,
                    &upload_id,
                    &sha,
                )
                .await
            }));
        }

        for handle in handles {
            handle.await?.map_err(|e| anyhow::anyhow!("{e:?}"))?;
        }

        let peak = tracking.peak_bytes();
        ensure!(
            peak > 0 && peak <= budget_bytes,
            "peak concurrent completion bytes ({peak}) must be within budget ({budget_bytes})"
        );

        // Verify busy timeout returns 503 artifact_completion_busy when budget is saturated.
        let tight_limiter =
            ArtifactCompletionMemoryLimiter::with_timeout(128 * 1024, Duration::from_millis(20));
        let _held = tight_limiter
            .acquire(128 * 1024)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let busy_err = tight_limiter.acquire(128 * 1024).await.unwrap_err();
        ensure!(matches!(
            busy_err,
            AppError::Coded {
                code: "artifact_completion_busy",
                ..
            }
        ));

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn sandbox_principal_cannot_overwrite_or_hijack_other_sandbox_or_user_artifacts() -> Result<()>
{
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        let mem = Arc::new(InMemoryArtifactStore::default());
        let store: Arc<dyn ArtifactStore> = mem.clone();
        let limiter = ArtifactCompletionMemoryLimiter::default();

        let admin = "sec-art-admin";
        let creator = "sec-art-creator";
        let org_id = "sec-art-org";

        db.user(admin).await?;
        db.user(creator).await?;
        db.organization(org_id).await?;
        add_org_member(pool, org_id, creator, "owner").await?;
        set_organization_artifacts_core(pool, admin, org_id, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let user_caller = PublishCaller::User(auth_user(creator));
        let sandbox_a = PublishCaller::Sandbox(SandboxPrincipal {
            environment_id: "env-sandbox-a".into(),
            environment_name: Some("sandbox-a".into()),
            pod_uid: "pod-a".into(),
            org_id: org_id.into(),
            creator_user_id: creator.into(),
            generation: 1,
            capabilities: SandboxCapabilities::self_read(),
        });
        let sandbox_b = PublishCaller::Sandbox(SandboxPrincipal {
            environment_id: "env-sandbox-b".into(),
            environment_name: Some("sandbox-b".into()),
            pod_uid: "pod-b".into(),
            org_id: org_id.into(),
            creator_user_id: creator.into(),
            generation: 1,
            capabilities: SandboxCapabilities::self_read(),
        });

        // 1. Sandbox A publishes v1 with an explicit title.
        let begin_a = begin_upload_core(
            pool,
            Some(&store),
            &sandbox_a,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: String::new(),
                filename: "a-report.md".into(),
                title: "Sandbox A Original Title".into(),
                expected_size_bytes: 10,
                publisher_label: "cw".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        upload_chunk_core(
            pool,
            Some(&store),
            &sandbox_a,
            &begin_a.upload_id,
            0,
            b"0123456789".to_vec(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let done_a = complete_upload_core(
            pool,
            Some(&store),
            &limiter,
            "https://app.codewire.test",
            &sandbox_a,
            &begin_a.upload_id,
            &hex_sha256(b"0123456789"),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let sandbox_a_artifact_id = done_a.artifact.id;

        // Sandbox B (same org & creator, different environment_id) MUST be
        // denied from overwriting title or injecting a version into Sandbox A's artifact.
        let err = begin_upload_core(
            pool,
            Some(&store),
            &sandbox_b,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: sandbox_a_artifact_id.clone(),
                filename: "malicious.md".into(),
                title: "Hijacked Title".into(),
                expected_size_bytes: 5,
                publisher_label: "cw".into(),
                session_id: String::new(),
            },
        )
        .await
        .unwrap_err();
        ensure!(
            matches!(err, AppError::NotFound(_)),
            "expected NotFound, got {err:?}"
        );

        let (title_after, latest_after): (String, i32) =
            sqlx::query_as("SELECT title, latest_version FROM artifacts WHERE id = $1")
                .bind(&sandbox_a_artifact_id)
                .fetch_one(pool)
                .await?;
        ensure!(title_after == "Sandbox A Original Title");
        ensure!(latest_after == 1);

        let version_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM artifact_versions WHERE artifact_id = $1")
                .bind(&sandbox_a_artifact_id)
                .fetch_one(pool)
                .await?;
        ensure!(version_count == 1);

        // 2. User publishes v1 (source_environment_id IS NULL); Sandbox B MUST be denied.
        let begin_u = begin_upload_core(
            pool,
            Some(&store),
            &user_caller,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: String::new(),
                filename: "user-doc.md".into(),
                title: "User Original Title".into(),
                expected_size_bytes: 6,
                publisher_label: "web".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        upload_chunk_core(
            pool,
            Some(&store),
            &user_caller,
            &begin_u.upload_id,
            0,
            b"abcdef".to_vec(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let done_u = complete_upload_core(
            pool,
            Some(&store),
            &limiter,
            "https://app.codewire.test",
            &user_caller,
            &begin_u.upload_id,
            &hex_sha256(b"abcdef"),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let user_artifact_id = done_u.artifact.id;

        let err = begin_upload_core(
            pool,
            Some(&store),
            &sandbox_b,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: user_artifact_id.clone(),
                filename: "hijack.md".into(),
                title: "Hijacked User Title".into(),
                expected_size_bytes: 5,
                publisher_label: "cw".into(),
                session_id: String::new(),
            },
        )
        .await
        .unwrap_err();
        ensure!(
            matches!(err, AppError::NotFound(_)),
            "expected NotFound, got {err:?}"
        );

        let (user_title_after, user_latest_after): (String, i32) =
            sqlx::query_as("SELECT title, latest_version FROM artifacts WHERE id = $1")
                .bind(&user_artifact_id)
                .fetch_one(pool)
                .await?;
        ensure!(user_title_after == "User Original Title");
        ensure!(user_latest_after == 1);

        // 3. In-flight upload hijacking: Sandbox B MUST be denied upload_chunk,
        // complete_upload, and abort_upload on Sandbox A's and User's uploads.
        let inflight_a = begin_upload_core(
            pool,
            Some(&store),
            &sandbox_a,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: sandbox_a_artifact_id.clone(),
                filename: "a-report-v2.md".into(),
                title: String::new(),
                expected_size_bytes: 4,
                publisher_label: "cw".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let err = upload_chunk_core(
            pool,
            Some(&store),
            &sandbox_b,
            &inflight_a.upload_id,
            0,
            b"evil".to_vec(),
        )
        .await
        .unwrap_err();
        ensure!(matches!(err, AppError::NotFound(_)));

        upload_chunk_core(
            pool,
            Some(&store),
            &sandbox_a,
            &inflight_a.upload_id,
            0,
            b"good".to_vec(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let err = complete_upload_core(
            pool,
            Some(&store),
            &limiter,
            "https://app.codewire.test",
            &sandbox_b,
            &inflight_a.upload_id,
            &hex_sha256(b"good"),
        )
        .await
        .unwrap_err();
        ensure!(matches!(err, AppError::NotFound(_)));

        let err = abort_upload_core(pool, Some(&store), &sandbox_b, &inflight_a.upload_id)
            .await
            .unwrap_err();
        ensure!(matches!(err, AppError::NotFound(_)));

        // Sandbox A can still complete its own v2 upload.
        let done_a2 = complete_upload_core(
            pool,
            Some(&store),
            &limiter,
            "https://app.codewire.test",
            &sandbox_a,
            &inflight_a.upload_id,
            &hex_sha256(b"good"),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(done_a2.version.version_number == 2);

        // Same check against an in-flight user upload.
        let inflight_u = begin_upload_core(
            pool,
            Some(&store),
            &user_caller,
            BeginUploadInput {
                org_id: org_id.into(),
                artifact_id: user_artifact_id.clone(),
                filename: "user-doc-v2.md".into(),
                title: String::new(),
                expected_size_bytes: 4,
                publisher_label: "web".into(),
                session_id: String::new(),
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        ensure!(matches!(
            upload_chunk_core(
                pool,
                Some(&store),
                &sandbox_b,
                &inflight_u.upload_id,
                0,
                b"evil".to_vec(),
            )
            .await,
            Err(AppError::NotFound(_))
        ));
        upload_chunk_core(
            pool,
            Some(&store),
            &user_caller,
            &inflight_u.upload_id,
            0,
            b"safe".to_vec(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(matches!(
            complete_upload_core(
                pool,
                Some(&store),
                &limiter,
                "https://app.codewire.test",
                &sandbox_b,
                &inflight_u.upload_id,
                &hex_sha256(b"safe"),
            )
            .await,
            Err(AppError::NotFound(_))
        ));
        ensure!(matches!(
            abort_upload_core(pool, Some(&store), &sandbox_b, &inflight_u.upload_id).await,
            Err(AppError::NotFound(_))
        ));

        let done_u2 = complete_upload_core(
            pool,
            Some(&store),
            &limiter,
            "https://app.codewire.test",
            &user_caller,
            &inflight_u.upload_id,
            &hex_sha256(b"safe"),
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(done_u2.version.version_number == 2);

        Ok(())
    }
    .await;
    db.finish(result).await
}
