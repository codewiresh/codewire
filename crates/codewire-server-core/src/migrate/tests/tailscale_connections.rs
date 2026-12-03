//! Organization Tailscale / Headscale connections and per-Sandbox tailnet
//! state (0083, #5741): constraints enforce provider/control_url and
//! auth_mode/oidc field invariants, status updates emit `environment_changes`,
//! deleting a connection nulls environment references, and rollback restores
//! the pre-0083 schema fingerprint.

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

fn constraint(error: &sqlx::Error) -> Option<&str> {
    error
        .as_database_error()
        .and_then(|error| error.constraint())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn tailscale_connections_upgrade_enforces_invariants_notifies_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(82).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&db.url)
            .await?;

        sqlx::raw_sql(
            "INSERT INTO users(id, email, enabled) VALUES ('ts-user', 'ts@example.test', true); \
             INSERT INTO organizations(id, name, slug, created_by) \
             VALUES ('ts-org', 'TS Org', 'ts-org', 'ts-user'); \
             INSERT INTO environments(id, org_id, created_by, type, name, project_spec) \
             VALUES ('ts-env', 'ts-org', 'ts-user', 'sandbox', 'api-refactor', '{}'::jsonb);",
        )
        .execute(&pool)
        .await?;

        let previous = fingerprint(&pool).await?;
        through(83).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Headscale requires an https:// control_url.
        let bad_headscale = sqlx::query(
            "INSERT INTO platform_tailscale_connections \
             (org_id, name, provider, control_url, auth_mode, client_id, audience, tag) \
             VALUES ('ts-org', 'bad-hs', 'headscale', 'http://insecure.example.com', \
                 'oidc_wif', 'abc123', 'https://hs.example.com/abc123', 'tag:cw-vm')",
        )
        .execute(&pool)
        .await
        .expect_err("non-https headscale control_url must be refused");
        anyhow::ensure!(
            constraint(&bad_headscale) == Some("platform_tailscale_connections_control_url_check"),
            "{bad_headscale}"
        );

        // OIDC WIF requires client_id, https audience, and tag: prefix.
        let bad_tag = sqlx::query(
            "INSERT INTO platform_tailscale_connections \
             (org_id, name, provider, control_url, auth_mode, client_id, audience, tag) \
             VALUES ('ts-org', 'bad-tag', 'tailscale', NULL, \
                 'oidc_wif', 'k123CNTRL', 'https://api.tailscale.com/k123CNTRL', 'no-prefix')",
        )
        .execute(&pool)
        .await
        .expect_err("tag without tag: prefix must be refused");
        anyhow::ensure!(
            constraint(&bad_tag) == Some("platform_tailscale_connections_oidc_fields_check"),
            "{bad_tag}"
        );

        // Valid Headscale WIF connection succeeds.
        let conn_id: String = sqlx::query_scalar(
            "INSERT INTO platform_tailscale_connections \
             (org_id, name, provider, control_url, auth_mode, client_id, audience, tag, required_group, created_by) \
             VALUES ('ts-org', 'dogfood-hs', 'headscale', 'https://hs.example.com', \
                 'oidc_wif', 'e590cb14db73', 'https://hs.example.com/e590cb14db73', 'tag:cw-vm', 'tailnet-cw-vm', 'ts-user') \
             RETURNING id",
        )
        .fetch_one(&pool)
        .await?;

        // Inserting and updating platform_environment_tailscale emits environment_changes.
        let mut listener = sqlx::postgres::PgListener::connect_with(&pool).await?;
        listener.listen("environment_changes").await?;

        sqlx::query(
            "INSERT INTO platform_environment_tailscale \
             (environment_id, connection_id, provider, control_url, auth_mode, client_id, audience, tag) \
             VALUES ('ts-env', $1, 'headscale', 'https://hs.example.com', 'oidc_wif', \
                 'e590cb14db73', 'https://hs.example.com/e590cb14db73', 'tag:cw-vm')",
        )
        .bind(&conn_id)
        .execute(&pool)
        .await?;

        let inserted_note =
            tokio::time::timeout(std::time::Duration::from_secs(5), listener.recv()).await??;
        anyhow::ensure!(inserted_note.payload() == "ts-org:ts-env");

        sqlx::query(
            "UPDATE platform_environment_tailscale \
             SET status = 'connected', tailnet_name = 'hs.example.com', tailscale_ip = '100.64.0.88' \
             WHERE environment_id = 'ts-env'",
        )
        .execute(&pool)
        .await?;

        let updated_note =
            tokio::time::timeout(std::time::Duration::from_secs(5), listener.recv()).await??;
        anyhow::ensure!(updated_note.payload() == "ts-org:ts-env");

        // Deleting the org connection preserves the environment row with connection_id = NULL.
        sqlx::query("DELETE FROM platform_tailscale_connections WHERE id = $1")
            .bind(&conn_id)
            .execute(&pool)
            .await?;
        let remaining_conn_id: Option<String> = sqlx::query_scalar(
            "SELECT connection_id FROM platform_environment_tailscale WHERE environment_id = 'ts-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(remaining_conn_id.is_none());

        drop(listener);

        // Rollback restores the pre-0083 schema fingerprint.
        sqlx::raw_sql(
            "DROP TABLE public.platform_environment_tailscale; \
             DROP FUNCTION public.codewire_notify_environment_tailscale_change(); \
             DROP TABLE public.platform_tailscale_connections;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);

        pool.close().await;
        Ok(())
    }
    .await;
    let drop_result = db.drop().await;
    result?;
    drop_result
}
