//! A create from a snapshot gets a disk at least as large as the snapshot
//! unless its request names a smaller one, which is refused with the
//! snapshot's size (#6276), through the whole create.

use super::*;
use crate::test_database_support::TestDatabase;

const GIB: i64 = 1 << 30;

fn session(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_owned(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

/// A ready snapshot of `size_bytes` that `created_by` made.
async fn snapshot(
    db: &TestDatabase,
    id: &str,
    created_by: &str,
    size_bytes: i64,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO hosted_snapshots (id, org_id, created_by, source_environment_id, name, \
         state, size_bytes) VALUES ($1, 'disk-org', $2, 'disk-source', $1, 'ready', $3)",
    )
    .bind(id)
    .bind(created_by)
    .bind(size_bytes)
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// A create from `snapshot_id`, and the disk its environment row holds. The
/// offline Temporal can't start the environment, so the create ends in
/// "failed to start environment lifecycle" after its row is written.
async fn fork(
    state: &ApiState,
    preset_id: &str,
    snapshot_id: &str,
    name: &str,
    disk_gib: Option<u64>,
) -> AppResult<i32> {
    let mut body = CreateEnvironmentBody {
        name: Some(name.to_owned()),
        preset_id: Some(preset_id.to_owned()),
        source_snapshot_id: Some(snapshot_id.to_owned()),
        ..Default::default()
    };
    body.project_spec.resources.disk_gib = disk_gib;
    let user = session("disk-alice");
    // The whole create's future is too large for a test thread's stack.
    let create = Box::pin(create_environment_core(state, &user, "disk-org", body));
    let created = tokio::time::timeout(std::time::Duration::from_secs(60), create)
        .await
        .map_err(|_| AppError::InternalMsg("the create took longer than 60 s".into()))?;
    if let Err(error) = created {
        let detail = error.to_string();
        if !detail.contains("failed to start environment lifecycle") {
            return Err(error);
        }
    }
    Ok(
        sqlx::query_scalar("SELECT disk_gb FROM environments WHERE name = $1")
            .bind(name)
            .fetch_one(&state.pool)
            .await?,
    )
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_restore_without_a_disk_gets_the_snapshots_size() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.organization("disk-org").await?;
        db.user("disk-alice").await?;
        db.user("disk-bob").await?;
        for user_id in ["disk-alice", "disk-bob"] {
            sqlx::query(
                "INSERT INTO org_members (id, org_id, user_id, role) \
                 VALUES ($1, 'disk-org', $2, 'member')",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(user_id)
            .execute(&db.pool)
            .await?;
        }
        // One preset names no disk, so the create default (120 GiB) applies;
        // the other names 50 GiB.
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) VALUES \
             ('disk-default', 'disk-org', 'Default', 'ready', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb), \
             ('disk-50', 'disk-org', 'Fifty', 'ready', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\",\
                \"resources\":{\"disk_gib\":50}}'::jsonb)",
        )
        .execute(&db.pool)
        .await?;
        snapshot(&db, "snap-140", "disk-alice", 140 * GIB).await?;
        snapshot(&db, "snap-over-140", "disk-alice", 140 * GIB + 1).await?;
        snapshot(&db, "snap-60", "disk-alice", 60 * GIB).await?;
        snapshot(&db, "snap-bob", "disk-bob", 150 * GIB).await?;

        let mut state = crate::api::test_state::offline(db.pool.clone()).await;
        state.sandbox_cfg.volume_snapshot_class = "snapshots".to_owned();

        // No disk named: the snapshot's size, rounded up to a whole GiB,
        // over the create default and a preset's smaller disk alike.
        sqlx::query(
            "UPDATE hosted_snapshots SET last_used_at = now() - interval '1 day' WHERE id = 'snap-140'",
        )
        .execute(&db.pool)
        .await?;
        anyhow::ensure!(fork(&state, "disk-default", "snap-140", "plain", None).await? == 140);
        let touched: bool = sqlx::query_scalar(
            "SELECT last_used_at > now() - interval '1 minute' FROM hosted_snapshots WHERE id = 'snap-140'",
        )
        .fetch_one(&db.pool)
        .await?;
        anyhow::ensure!(
            touched,
            "create_environment_core must update hosted_snapshots.last_used_at after commit"
        );
        anyhow::ensure!(fork(&state, "disk-50", "snap-140", "preset", None).await? == 140);
        anyhow::ensure!(
            fork(&state, "disk-default", "snap-over-140", "rounded", None).await? == 141
        );
        // A default already larger than the snapshot stays.
        anyhow::ensure!(fork(&state, "disk-default", "snap-60", "larger", None).await? == 120);
        // A named disk is the request's: at least the snapshot works...
        anyhow::ensure!(fork(&state, "disk-default", "snap-140", "named", Some(160)).await? == 160);
        // ...and smaller is refused with the snapshot's size.
        let refused = fork(&state, "disk-default", "snap-140", "small", Some(120))
            .await
            .expect_err("a named disk smaller than the snapshot is refused");
        anyhow::ensure!(
            matches!(&refused, AppError::Coded { code, .. } if *code == "snapshot_disk_too_small"),
            "unexpected refusal: {refused:?}"
        );
        anyhow::ensure!(
            refused
                .to_string()
                .contains("the disk must be at least as large as the snapshot, 140 GiB"),
            "unexpected refusal: {refused}"
        );
        // Another member's snapshot reads as absent, and its size isn't used.
        let absent = fork(&state, "disk-default", "snap-bob", "other", None)
            .await
            .expect_err("another member's snapshot is refused");
        anyhow::ensure!(
            matches!(&absent, AppError::Coded { code, .. } if *code == "snapshot_not_found"),
            "unexpected refusal: {absent:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_standard_snapshot_restores_at_billed_disk_without_pvc_inflation() -> anyhow::Result<()>
{
    let db = TestDatabase::create().await?;
    let result = async {
        db.organization("disk-org").await?;
        db.user("disk-alice").await?;
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) \
             VALUES ($1, 'disk-org', 'disk-alice', 'member')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) VALUES \
             ('disk-default', 'disk-org', 'Default', 'ready', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb), \
             ('disk-50', 'disk-org', 'Fifty', 'ready', \
              '{\"schema_version\":1,\"working_directory\":\"/workspace\",\
                \"resources\":{\"disk_gib\":50}}'::jsonb)",
        )
        .execute(&db.pool)
        .await?;

        // #7157: a `standard` source with 60 GiB billed disk and 4 GiB RAM
        // allocates a 65 GiB PVC (+5 GiB hibernate headroom). Both a post-fix
        // snapshot (60 GiB) and a pre-fix snapshot whose size_bytes holds the
        // inflated 65 GiB PVC restoreSize accept --disk 60, do not inflate
        // omitted --disk, and still refuse genuinely smaller --disk 59.
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, name, type, state, desired_state, \
             project_spec, runtime_profile, disk_gb, memory_mb) VALUES \
             ('std-src-60', 'disk-org', 'disk-alice', 'std-src-60', 'sandbox', 'running', 'started', \
              '{}'::jsonb, 'standard', 60, 4096), \
             ('std-src-140', 'disk-org', 'disk-alice', 'std-src-140', 'sandbox', 'running', 'started', \
              '{}'::jsonb, 'standard', 140, 4096)",
        )
        .execute(&db.pool)
        .await?;
        for (id, source_id, size_bytes) in [
            ("snap-std-60-billed", "std-src-60", 60 * GIB),
            ("snap-std-60-legacy-pvc", "std-src-60", 65 * GIB),
            ("snap-std-140-legacy-pvc", "std-src-140", 145 * GIB),
        ] {
            sqlx::query(
                "INSERT INTO hosted_snapshots (id, org_id, created_by, source_environment_id, \
                 name, state, size_bytes) VALUES ($1, 'disk-org', 'disk-alice', $2, $1, 'ready', $3)",
            )
            .bind(id)
            .bind(source_id)
            .bind(size_bytes)
            .execute(&db.pool)
            .await?;
        }

        let mut state = crate::api::test_state::offline(db.pool.clone()).await;
        state.sandbox_cfg.volume_snapshot_class = "snapshots".to_owned();

        for (snap_id, prefix) in [
            ("snap-std-60-billed", "std60-billed"),
            ("snap-std-60-legacy-pvc", "std60-legacy"),
        ] {
            anyhow::ensure!(
                fork(&state, "disk-default", snap_id, &format!("{prefix}-exact"), Some(60)).await?
                    == 60
            );
            anyhow::ensure!(
                fork(&state, "disk-50", snap_id, &format!("{prefix}-omitted"), None).await? == 60
            );
            let small = fork(&state, "disk-default", snap_id, &format!("{prefix}-small"), Some(59))
                .await
                .expect_err("a disk smaller than the standard snapshot's billed disk is refused");
            anyhow::ensure!(
                matches!(&small, AppError::Coded { code, .. } if *code == "snapshot_disk_too_small"),
                "unexpected refusal: {small:?}"
            );
            anyhow::ensure!(
                small
                    .to_string()
                    .contains("the disk must be at least as large as the snapshot, 60 GiB"),
                "unexpected refusal: {small}"
            );
        }
        anyhow::ensure!(
            fork(&state, "disk-default", "snap-std-140-legacy-pvc", "std140-omitted", None).await?
                == 140
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}
