//! Hosted per-Sandbox VM checkpoints, in-place restore operations, and
//! ephemeral live-fork captures (0099, #6819): upgrading from pre-0099 creates
//! `environment_checkpoints`, `environment_restore_operations`, and
//! `environment_fork_captures`, enforces their check/unique/partial-unique and
//! non-cascading foreign-key invariants, and rolls back cleanly to the exact
//! pre-0099 schema fingerprint.

use super::*;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

fn through(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|migration| migration.version <= version)
                .cloned()
                .collect(),
        ),
        ..sqlx::migrate::Migrator::DEFAULT
    }
}

async fn refused_by(pool: &PgPool, statement: &str, constraint: &str) -> anyhow::Result<bool> {
    Ok(match sqlx::query(statement).execute(pool).await {
        Err(sqlx::Error::Database(error)) => error.constraint() == Some(constraint),
        Err(error) => return Err(error.into()),
        Ok(_) => false,
    })
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn hosted_checkpoints_and_restores_upgrade_constrains_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        // `through(98)` runs every migration before 0099 whether or not 0098 is present.
        through(98).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('ckpt-org','Org','ckpt-org','credential-user-a'); \
             INSERT INTO environments(id,org_id,created_by,name,type,state,desired_state,project_spec,runtime_profile) \
             VALUES ('ckpt-env-a','ckpt-org','credential-user-a','env-a','sandbox','running','started','{}'::jsonb,'standard'), \
                    ('ckpt-env-b','ckpt-org','credential-user-a','env-b','sandbox','running','started','{}'::jsonb,'standard');",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(99).run(&pool).await?;
        anyhow::ensure!(
            fingerprint(&pool).await? != previous,
            "0099 changes the schema"
        );

        // 1. environment_checkpoints: same name allowed across distinct Sandboxes,
        // duplicate refused within one Sandbox, and CHECK constraints hold.
        sqlx::raw_sql(
            "INSERT INTO environment_checkpoints(id,org_id,environment_id,created_by,name,state,size_bytes,live_checkpoint_record) \
             VALUES ('ckpt-1','ckpt-org','ckpt-env-a','credential-user-a','before-refactor','ready',64424509440,'{\"restore_generation\":1}'::jsonb), \
                    ('ckpt-2','ckpt-org','ckpt-env-b','credential-user-a','before-refactor','capturing',NULL,NULL);",
        )
        .execute(&pool)
        .await?;

        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_checkpoints(id,org_id,environment_id,created_by,name) \
                 VALUES ('ckpt-dup','ckpt-org','ckpt-env-a','credential-user-a','before-refactor')",
                "environment_checkpoints_env_name_key",
            )
            .await?,
            "duplicate checkpoint name in same Sandbox must be refused"
        );
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_checkpoints(id,org_id,environment_id,created_by,name,state) \
                 VALUES ('ckpt-bad-state','ckpt-org','ckpt-env-a','credential-user-a','s1','unknown')",
                "environment_checkpoints_state_check",
            )
            .await?,
            "invalid checkpoint state must be refused"
        );
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_checkpoints(id,org_id,environment_id,created_by,name,state) \
                 VALUES ('ckpt-fail-no-code','ckpt-org','ckpt-env-a','credential-user-a','s2','failed')",
                "environment_checkpoints_failure_check",
            )
            .await?,
            "failed checkpoint without failure_code must be refused"
        );
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_checkpoints(id,org_id,environment_id,created_by,name,live_checkpoint_record) \
                 VALUES ('ckpt-bad-json','ckpt-org','ckpt-env-a','credential-user-a','s3','[]'::jsonb)",
                "environment_checkpoints_live_checkpoint_record_check",
            )
            .await?,
            "non-object live_checkpoint_record must be refused"
        );
        // Non-cascading FK on environment_id prevents silent orphan VolumeSnapshots.
        anyhow::ensure!(
            refused_by(
                &pool,
                "DELETE FROM environments WHERE id = 'ckpt-env-a'",
                "environment_checkpoints_environment_id_fkey",
            )
            .await?,
            "deleting environment with checkpoints still present must be refused"
        );

        // 2. environment_restore_operations: at most one active restore per Sandbox,
        // and completed restores allow a subsequent active restore and checkpoint deletion.
        sqlx::raw_sql(
            "INSERT INTO environment_restore_operations \
             (id,environment_id,org_id,checkpoint_id,requested_by,state,previous_state,operation_generation,previous_backend) \
             VALUES ('restore-1','ckpt-env-a','ckpt-org','ckpt-1','credential-user-a','restoring','running',2,'{\"pod_name\":\"sandbox-a\"}'::jsonb);",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_restore_operations \
                 (id,environment_id,org_id,checkpoint_id,requested_by,state,previous_state,operation_generation) \
                 VALUES ('restore-dup','ckpt-env-a','ckpt-org','ckpt-1','credential-user-a','pending','running',3)",
                "environment_restore_operations_active_env_uidx",
            )
            .await?,
            "concurrent active restore for the same Sandbox must be refused"
        );
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_restore_operations \
                 (id,environment_id,org_id,checkpoint_id,requested_by,state,previous_state,operation_generation) \
                 VALUES ('restore-bad-gen','ckpt-env-b','ckpt-org','ckpt-2','credential-user-a','pending','running',0)",
                "environment_restore_operations_generation_check",
            )
            .await?,
            "operation_generation < 1 must be refused"
        );
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_restore_operations \
                 (id,environment_id,org_id,checkpoint_id,requested_by,state,previous_state,operation_generation) \
                 VALUES ('restore-bad-prev','ckpt-env-b','ckpt-org','ckpt-2','credential-user-a','pending','creating',1)",
                "environment_restore_operations_previous_state_check",
            )
            .await?,
            "invalid previous_state must be refused"
        );
        sqlx::query(
            "UPDATE environment_restore_operations \
                SET state = 'succeeded', restored_live = true, completed_at = now() \
              WHERE id = 'restore-1'",
        )
        .execute(&pool)
        .await?;
        // Deleting the checkpoint after restore completion is allowed (no FK lock-in).
        sqlx::query("DELETE FROM environment_checkpoints WHERE id = 'ckpt-1'")
            .execute(&pool)
            .await?;
        // A new active restore for the same Sandbox now succeeds.
        sqlx::raw_sql(
            "INSERT INTO environment_restore_operations \
             (id,environment_id,org_id,checkpoint_id,requested_by,state,previous_state,operation_generation) \
             VALUES ('restore-2','ckpt-env-a','ckpt-org','ckpt-next','credential-user-a','pending','stopped',3);",
        )
        .execute(&pool)
        .await?;

        // 3. environment_fork_captures: ephemeral capture table + non-cascading org FK.
        sqlx::raw_sql(
            "INSERT INTO environment_fork_captures \
             (id,org_id,source_environment_id,created_by,state,live_checkpoint_record) \
             VALUES ('fork-1','ckpt-org','ckpt-env-a','credential-user-a','ready','{\"restore_generation\":2}'::jsonb);",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_fork_captures(id,org_id,source_environment_id,created_by,state) \
                 VALUES ('fork-bad-fail','ckpt-org','ckpt-env-a','credential-user-a','failed')",
                "environment_fork_captures_failure_check",
            )
            .await?,
            "failed fork capture without failure_code must be refused"
        );
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO environment_fork_captures(id,org_id,source_environment_id,created_by,live_checkpoint_record) \
                 VALUES ('fork-bad-json','ckpt-org','ckpt-env-a','credential-user-a','123'::jsonb)",
                "environment_fork_captures_live_checkpoint_record_check",
            )
            .await?,
            "non-object fork live_checkpoint_record must be refused"
        );
        // Remove remaining checkpoints and environments, leaving only the fork capture
        // row, and prove deleting the organization is still blocked by the non-cascading
        // org FK on environment_fork_captures.
        sqlx::raw_sql(
            "DELETE FROM environment_checkpoints WHERE id = 'ckpt-2'; \
             DELETE FROM environments WHERE org_id = 'ckpt-org';",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            refused_by(
                &pool,
                "DELETE FROM organizations WHERE id = 'ckpt-org'",
                "environment_fork_captures_org_id_fkey",
            )
            .await?,
            "deleting organization with active fork captures must be refused"
        );

        // Rollback drops the three new tables and restores the exact pre-0099 fingerprint.
        sqlx::raw_sql(
            "DROP TABLE public.environment_fork_captures; \
             DROP TABLE public.environment_restore_operations; \
             DROP TABLE public.environment_checkpoints;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore pre-0099 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
