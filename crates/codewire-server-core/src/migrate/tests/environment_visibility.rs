//! Sandbox visibility (0094, docs/journeys/sandbox-settings.md
//! `sandbox-visibility`): upgrading from 0093 adds `environments.visibility`
//! defaulting to `'private'`, enforces `private`/`organization`, and logs an
//! `environment_visibility` revocation row whenever a Sandbox moves from
//! `organization` to `private`. Rollback restores the 0093 schema fingerprint.

use super::*;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn environment_visibility_upgrade_backfills_revokes_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        // The shape before 0094.
        let before = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(93).cloned().collect()),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        let mut connection = PgConnection::connect(&db.url).await?;
        before.run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('vis-org','Org','vis-org','credential-user-a'); \
             INSERT INTO environments(id,org_id,created_by,preset_id,type,state,desired_state,project_spec) \
             VALUES ('vis-env-existing','vis-org','credential-user-a',NULL,'sandbox','running','started', \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb);",
        )
        .execute(&pool)
        .await?;

        let previous = fingerprint(&pool).await?;
        anyhow::ensure!(previous != ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT);

        let through_0094 = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(94).cloned().collect()),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        through_0094.run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Existing rows backfill to private.
        let existing_vis: String =
            sqlx::query_scalar("SELECT visibility FROM environments WHERE id = 'vis-env-existing'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(existing_vis == "private");

        // Invalid visibility values are refused by environments_visibility_check.
        let invalid = sqlx::query(
            "UPDATE environments SET visibility = 'public' WHERE id = 'vis-env-existing'",
        )
        .execute(&pool)
        .await
        .expect_err("invalid visibility must be refused");
        anyhow::ensure!(invalid.to_string().contains("environments_visibility_check"));

        // Moving private -> organization writes no revocation row.
        sqlx::query(
            "UPDATE environments SET visibility = 'organization' WHERE id = 'vis-env-existing'",
        )
        .execute(&pool)
        .await?;
        let count_after_org: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM credential_revocations WHERE kind = 'environment_visibility'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(count_after_org == 0);

        // Moving organization -> private writes an environment_visibility revocation row
        // naming the environment, org, and creator.
        sqlx::query("UPDATE environments SET visibility = 'private' WHERE id = 'vis-env-existing'")
            .execute(&pool)
            .await?;
        let row: (String, String, Option<String>) = sqlx::query_as(
            "SELECT credential_id, user_id, org_id FROM credential_revocations \
             WHERE kind = 'environment_visibility'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(row.0 == "vis-env-existing");
        anyhow::ensure!(row.1 == "credential-user-a");
        anyhow::ensure!(row.2.as_deref() == Some("vis-org"));

        // Rollback restores the exact 0093 schema fingerprint.
        sqlx::raw_sql(
            "DROP TRIGGER environments_live_changes_visibility ON public.environments; \
             DROP TRIGGER environments_revoke_streams_on_private ON public.environments; \
             DROP FUNCTION public.codewire_revoke_environment_visibility_streams(); \
             DROP FUNCTION public.codewire_record_environment_visibility_revocation(text, text, text); \
             DELETE FROM public.credential_revocations WHERE kind = 'environment_visibility'; \
             ALTER TABLE public.credential_revocations \
               DROP CONSTRAINT credential_revocations_kind_columns_check, \
               ADD CONSTRAINT credential_revocations_kind_columns_check CHECK ( \
                 CASE kind \
                   WHEN 'membership' THEN org_id IS NOT NULL AND credential_id = org_id AND user_id <> '' \
                   WHEN 'organization' THEN org_id IS NOT NULL AND credential_id = org_id AND user_id = '' \
                   ELSE org_id IS NULL \
                 END \
               ); \
             ALTER TABLE public.credential_revocations \
               DROP CONSTRAINT credential_revocations_kind_check, \
               ADD CONSTRAINT credential_revocations_kind_check CHECK ( \
                 kind IN ('user', 'session', 'oauth_token', 'oauth_grant', 'api_key', \
                          'membership', 'organization', 'user_token') \
               ); \
             ALTER TABLE public.environments DROP COLUMN visibility;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore pre-0094 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
