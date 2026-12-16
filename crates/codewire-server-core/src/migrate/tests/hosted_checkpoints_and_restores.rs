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
    Ok(
        match sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(pool)
            .await
        {
            Err(sqlx::Error::Database(error)) => error.constraint() == Some(constraint),
            Err(error) => return Err(error.into()),
            Ok(_) => false,
        },
    )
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

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn checkpoint_restore_interception_ca_parks_hands_off_mismatches_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(100).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        through(101).run(&pool).await?;
        let trigger_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_trigger
                  WHERE tgname = 'codewire_interception_ca_clear_restore' AND NOT tgisinternal
             )",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            trigger_exists,
            "0101 must install codewire_interception_ca_clear_restore"
        );

        let pod_1 = "7c9e6679-7425-40de-944b-e07fc1f90ae1";
        let pod_2 = "0f8fad5b-d9cb-469f-a165-708677289502";
        let pod_3 = "3f2504e0-4f89-41d3-9a0c-0305e82c3303";
        let pod_4 = "9a1f8f0c-2f2e-4f17-9e6d-1234567890a4";
        let cert_hex = "30aa";

        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('ca-restore-org','Org','ca-restore-org','credential-user-a'); \
             INSERT INTO environments(id,org_id,created_by,name,type,state,desired_state,project_spec,runtime_profile) \
             VALUES ('ca-restore-env','ca-restore-org','credential-user-a','env','sandbox','running','started','{}'::jsonb,'standard');",
        )
        .execute(&pool)
        .await?;

        let ca_sql = |pod: &str, hex: &str| {
            format!(
                "INSERT INTO platform_interception_cas (pod_uid, pod_namespace, pod_name, \
                 certificate_der, not_before, not_after, kek_provider, key_name, key_version, \
                 wrapped_dek, wrapped_format, ciphertext, nonce, format) VALUES ('{pod}', 'sandboxes', \
                 'workspace', decode('{hex}', 'hex'), now(), now() + interval '1 day', \
                 'openbao-transit', 'codewire-credentials', 1, '\\x01', 1, \
                 decode(repeat('00', 154), 'hex'), decode(repeat('00', 12), 'hex'), 1)"
            )
        };
        let bind_sql = |pod: &str| {
            format!(
                "INSERT INTO sandbox_workspace_bindings(pod_uid, environment_id, namespace, pod_name, \
                 claim_uid, sandbox_uid, operation_generation, managed_credential_clients, \
                 credential_scope) VALUES ('{pod}', 'ca-restore-env', 'sandboxes', 'pod-{pod}', \
                 '{}', '{}', 7, '', 'pod')",
                uuid::Uuid::new_v4(),
                uuid::Uuid::new_v4()
            )
        };

        // 1. Matching ca_cert_sha256: releasing POD_1 while restoring parks the CA,
        //    and binding POD_2 hands it off atomically with key_pod_uid = POD_1.
        sqlx::query(sqlx::AssertSqlSafe(ca_sql(pod_1, cert_hex))).execute(&pool).await?;
        sqlx::query(sqlx::AssertSqlSafe(bind_sql(pod_1))).execute(&pool).await?;
        let cert_sha: String = sqlx::query_scalar(
            "SELECT encode(sha256(certificate_der), 'hex') FROM platform_interception_cas WHERE pod_uid = $1",
        )
        .bind(pod_1)
        .fetch_one(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO environment_checkpoints(id,org_id,environment_id,created_by,name,state,live_checkpoint_record) \
             VALUES ('ca-ckpt-match','ca-restore-org','ca-restore-env','credential-user-a','match','ready',jsonb_build_object('ca_cert_sha256', $1))",
        )
        .bind(&cert_sha)
        .execute(&pool)
        .await?;
        sqlx::raw_sql(
            "UPDATE environments SET state = 'restoring' WHERE id = 'ca-restore-env'; \
             INSERT INTO environment_restore_operations(id,environment_id,org_id,checkpoint_id,requested_by,state,previous_state,operation_generation) \
             VALUES ('ca-op-1','ca-restore-env','ca-restore-org','ca-ckpt-match','credential-user-a','stopping','running',2);",
        )
        .execute(&pool)
        .await?;
        sqlx::query("UPDATE sandbox_workspace_bindings SET released_at = now() WHERE pod_uid = $1")
            .bind(pod_1)
            .execute(&pool)
            .await?;

        let parked: (String, bool) = sqlx::query_as(
            "SELECT pod_uid, hibernated_at IS NOT NULL FROM platform_interception_cas WHERE environment_id = 'ca-restore-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(parked == (pod_1.to_owned(), true), "matching CA must park on release");

        sqlx::query("UPDATE environment_restore_operations SET state = 'restoring' WHERE id = 'ca-op-1'")
            .execute(&pool)
            .await?;
        sqlx::query(sqlx::AssertSqlSafe(bind_sql(pod_2))).execute(&pool).await?;
        let handed: (String, Option<String>, bool) = sqlx::query_as(
            "SELECT pod_uid, key_pod_uid, hibernated_at IS NULL FROM platform_interception_cas WHERE environment_id = 'ca-restore-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            handed == (pod_2.to_owned(), Some(pod_1.to_owned()), true),
            "matching parked CA must hand off to restoring Pod: {handed:?}"
        );
        sqlx::query("UPDATE environment_restore_operations SET state = 'succeeded', completed_at = now() WHERE id = 'ca-op-1'")
            .execute(&pool)
            .await?;

        // 2. Failed restore clears any parked CA so rollback never strands it.
        sqlx::raw_sql(
            "INSERT INTO environment_restore_operations(id,environment_id,org_id,checkpoint_id,requested_by,state,previous_state,operation_generation) \
             VALUES ('ca-op-fail','ca-restore-env','ca-restore-org','ca-ckpt-match','credential-user-a','stopping','running',3);",
        )
        .execute(&pool)
        .await?;
        sqlx::query("UPDATE sandbox_workspace_bindings SET released_at = now() WHERE pod_uid = $1")
            .bind(pod_2)
            .execute(&pool)
            .await?;
        let parked_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM platform_interception_cas WHERE environment_id = 'ca-restore-env' AND hibernated_at IS NOT NULL",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(parked_count == 1);
        sqlx::query("UPDATE environment_restore_operations SET state = 'failed', completed_at = now() WHERE id = 'ca-op-fail'")
            .execute(&pool)
            .await?;
        let after_fail: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM platform_interception_cas WHERE environment_id = 'ca-restore-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(after_fail == 0, "failed restore must clear parked CA");

        // 3. Mismatched ca_cert_sha256: releasing POD_3 deletes the CA immediately (never parks).
        sqlx::query(sqlx::AssertSqlSafe(ca_sql(pod_3, "30bb"))).execute(&pool).await?;
        sqlx::query(sqlx::AssertSqlSafe(bind_sql(pod_3))).execute(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO environment_restore_operations(id,environment_id,org_id,checkpoint_id,requested_by,state,previous_state,operation_generation) \
             VALUES ('ca-op-mismatch','ca-restore-env','ca-restore-org','ca-ckpt-match','credential-user-a','stopping','running',4);",
        )
        .execute(&pool)
        .await?;
        sqlx::query("UPDATE sandbox_workspace_bindings SET released_at = now() WHERE pod_uid = $1")
            .bind(pod_3)
            .execute(&pool)
            .await?;
        let after_mismatch: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM platform_interception_cas WHERE environment_id = 'ca-restore-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(after_mismatch == 0, "mismatched CA must be deleted, never parked");
        sqlx::query("UPDATE environment_restore_operations SET state = 'failed', completed_at = now() WHERE id = 'ca-op-mismatch'")
            .execute(&pool)
            .await?;

        // 4. Hibernated Sandbox with parked CA_hib restoring a checkpoint with a
        //    mismatched ca_cert_sha256:
        //    - binding the staged Pod must NOT hand off CA_hib and must NOT delete CA_hib;
        //    - minting and releasing a fresh staged CA on pre-commit rollback must delete
        //      only the staged CA and keep CA_hib intact;
        //    - committing a subsequent restore (clearing hibernated_at = NULL) clears CA_hib.
        let pod_hib = "11111111-7425-40de-944b-e07fc1f90ae1";
        let pod_staged_2 = "22222222-7425-40de-944b-e07fc1f90ae2";
        sqlx::raw_sql(
            "UPDATE environments \
                SET state = 'stopped', desired_state = 'stopped', \
                    hibernated_at = now(), hibernate_record = '{\"v\":1}'::jsonb, \
                    hibernate_reason = 'user' \
              WHERE id = 'ca-restore-env'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(sqlx::AssertSqlSafe(ca_sql(pod_hib, "30cc"))).execute(&pool).await?;
        sqlx::query(sqlx::AssertSqlSafe(bind_sql(pod_hib))).execute(&pool).await?;
        sqlx::query("UPDATE sandbox_workspace_bindings SET released_at = now() WHERE pod_uid = $1")
            .bind(pod_hib)
            .execute(&pool)
            .await?;
        // Enter restoring against ca-ckpt-match (which expects cert_hex "30aa", NOT "30cc").
        sqlx::raw_sql(
            "UPDATE environments SET state = 'restoring' WHERE id = 'ca-restore-env'; \
             INSERT INTO environment_restore_operations(id,environment_id,org_id,checkpoint_id,requested_by,state,previous_state,operation_generation) \
             VALUES ('ca-op-hib-mismatch','ca-restore-env','ca-restore-org','ca-ckpt-match','credential-user-a','restoring','stopped',5);",
        )
        .execute(&pool)
        .await?;
        // Staged Pod binds without pre-existing CA -> ELSE branch: no handoff, CA_hib preserved.
        sqlx::query(sqlx::AssertSqlSafe(bind_sql(pod_4))).execute(&pool).await?;
        let hib_row: (String, bool) = sqlx::query_as(
            "SELECT pod_uid, hibernated_at IS NOT NULL FROM platform_interception_cas WHERE environment_id = 'ca-restore-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            hib_row == (pod_hib.to_owned(), true),
            "mismatched restore on hibernated Sandbox must not hand off or delete CA_hib: {hib_row:?}"
        );
        // Release pod_4 before testing branch 1 with pod_staged_2 (unique live binding per env).
        sqlx::query("UPDATE sandbox_workspace_bindings SET released_at = now() WHERE pod_uid = $1")
            .bind(pod_4)
            .execute(&pool)
            .await?;
        // Even if the staged Pod already minted its own CA before binding (branch 1) and
        // then rolls back, CA_hib must stay untouched and only the staged CA is deleted.
        sqlx::query(sqlx::AssertSqlSafe(ca_sql(pod_staged_2, "30dd"))).execute(&pool).await?;
        sqlx::query(sqlx::AssertSqlSafe(bind_sql(pod_staged_2))).execute(&pool).await?;
        sqlx::query("UPDATE sandbox_workspace_bindings SET released_at = now() WHERE pod_uid = $1")
            .bind(pod_staged_2)
            .execute(&pool)
            .await?;
        sqlx::query("UPDATE environment_restore_operations SET state = 'failed', completed_at = now() WHERE id = 'ca-op-hib-mismatch'")
            .execute(&pool)
            .await?;
        let after_hib_rollback: Vec<(String, bool)> = sqlx::query_as(
            "SELECT pod_uid, hibernated_at IS NOT NULL FROM platform_interception_cas WHERE environment_id = 'ca-restore-env'",
        )
        .fetch_all(&pool)
        .await?;
        anyhow::ensure!(
            after_hib_rollback == vec![(pod_hib.to_owned(), true)],
            "rollback on hibernated Sandbox must preserve CA_hib and delete staged CA: {after_hib_rollback:?}"
        );
        // Commit clears hibernated_at = NULL -> 0086 trigger discards unused CA_hib.
        sqlx::raw_sql(
            "UPDATE environments SET state = 'running', hibernated_at = NULL, \
                    hibernate_record = NULL, hibernate_reason = NULL \
              WHERE id = 'ca-restore-env'",
        )
        .execute(&pool)
        .await?;
        let after_hib_commit: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM platform_interception_cas WHERE environment_id = 'ca-restore-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(after_hib_commit == 0, "commit clearing hibernated_at must discard unused CA_hib");

        // 5. Rollback drops the new trigger/function and restores 0086's two functions,
        //    matching the exact pre-0101 schema fingerprint.
        sqlx::raw_sql(
            "DROP TRIGGER codewire_interception_ca_clear_restore ON public.environment_restore_operations; \
             DROP FUNCTION public.codewire_interception_ca_clear_restore();",
        )
        .execute(&pool)
        .await?;
        // Re-apply 0086's exact attach and release function definitions.
        let m0086 = include_str!("../../../migrations/0086_hibernate_interception_ca.sql");
        let start = m0086
            .find("CREATE OR REPLACE FUNCTION public.codewire_interception_ca_attach()")
            .expect("attach in 0086");
        let end = m0086
            .find("-- Sweep: never forget a parked hibernate CA.")
            .expect("sweep in 0086");
        sqlx::raw_sql(&m0086[start..end]).execute(&pool).await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore pre-0101 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
