use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use anyhow::{Result, ensure};
use async_trait::async_trait;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::sandbox_api_token::{SandboxCapabilities, SandboxPrincipal};

use super::classify::ArtifactVisibility;
use super::storage::{ArtifactStore, InMemoryArtifactStore, StorageError};
use super::{
    BeginUploadInput, PublishCaller, begin_upload_core, cleanup_stale_uploads_core,
    cleanup_stale_uploads_if_leader, complete_upload_core, download_version_core, get_version_core,
    hex_sha256, list_artifacts_core, part_object_key, update_visibility_core, upload_chunk_core,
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
    let done = complete_upload_core(
        pool,
        Some(store),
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
