//! Organization-level OpenTelemetry export schema (0138, #7761; SPEC.md §12):
//! upgrading from 0137 adds `org_otel_configs`, `org_otel_headers`, and
//! `idx_audit_logs_org_timestamp`, enforces URL/header/envelope checks and FK
//! cascades, and rolls back cleanly to 0137's exact schema fingerprint.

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
async fn org_otel_export_upgrade_enforces_checks_cascades_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(137).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        sqlx::raw_sql(
            "INSERT INTO organizations(id,name,slug,created_by) \
             VALUES ('otel-org','OTel Org','otel-org','credential-user-a');",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO tenant_secret_deks \
             (dek_id, scope, scope_id, provider, key_name, key_version, wrapped_dek) \
             VALUES ('otel-dek-1', 'org', 'otel-org', 'openbao-transit', 'tenant-dek', 1, \
                     'vault:v1:dGVzdC13cmFwcGVkLWRlaw==')",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(138).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Valid HTTPS config inserts with default flags.
        sqlx::query(
            "INSERT INTO org_otel_configs (org_id, endpoint_url, created_by, updated_by) \
             VALUES ('otel-org', 'https://otlp.example.com', 'credential-user-a', 'credential-user-a')",
        )
        .execute(&pool)
        .await?;
        let (enabled, metrics, traces, logs, failures): (bool, bool, bool, bool, i32) =
            sqlx::query_as(
                "SELECT enabled, metrics_enabled, traces_enabled, logs_enabled, consecutive_failures \
                 FROM org_otel_configs WHERE org_id = 'otel-org'",
            )
            .fetch_one(&pool)
            .await?;
        anyhow::ensure!(!enabled && metrics && traces && logs && failures == 0);

        // Plain HTTP endpoint is refused.
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO org_otel_configs (org_id, endpoint_url) \
                 VALUES ('credential-org-a', 'http://otlp.example.com')",
                "org_otel_configs_endpoint_url_check",
            )
            .await?
        );

        // Invalid HTTP status is refused.
        anyhow::ensure!(
            refused_by(
                &pool,
                "UPDATE org_otel_configs SET last_http_status = 99 WHERE org_id = 'otel-org'",
                "org_otel_configs_last_http_status_check",
            )
            .await?
        );

        // Valid encrypted header inserts and binds to tenant_secret_deks.
        sqlx::query(
            "INSERT INTO org_otel_headers \
             (org_id, header_name, header_name_lower, dek_id, ciphertext, nonce) \
             VALUES ('otel-org', 'DD-API-KEY', 'dd-api-key', 'otel-dek-1', \
                     decode('00112233445566778899aabbccddeeff00', 'hex'), \
                     decode('00112233445566778899aabb', 'hex'))",
        )
        .execute(&pool)
        .await?;

        // Duplicate case-insensitive header name is refused.
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO org_otel_headers \
                 (org_id, header_name, header_name_lower, dek_id, ciphertext, nonce) \
                 VALUES ('otel-org', 'dd-api-key', 'dd-api-key', 'otel-dek-1', \
                         decode('00112233445566778899aabbccddeeff00', 'hex'), \
                         decode('00112233445566778899aabb', 'hex'))",
                "org_otel_headers_pkey",
            )
            .await?
        );

        // Mismatched header_name_lower is refused.
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO org_otel_headers \
                 (org_id, header_name, header_name_lower, dek_id, ciphertext, nonce) \
                 VALUES ('otel-org', 'Authorization', 'Authorization', 'otel-dek-1', \
                         decode('00112233445566778899aabbccddeeff00', 'hex'), \
                         decode('00112233445566778899aabb', 'hex'))",
                "org_otel_headers_name_lower_check",
            )
            .await?
        );

        // Wrong nonce length is refused.
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO org_otel_headers \
                 (org_id, header_name, header_name_lower, dek_id, ciphertext, nonce) \
                 VALUES ('otel-org', 'X-Api-Key', 'x-api-key', 'otel-dek-1', \
                         decode('00112233445566778899aabbccddeeff00', 'hex'), \
                         decode('00112233', 'hex'))",
                "org_otel_headers_nonce_length_check",
            )
            .await?
        );

        // Cross-org DEK reference is refused by composite FK.
        anyhow::ensure!(
            refused_by(
                &pool,
                "INSERT INTO org_otel_headers \
                 (org_id, header_name, header_name_lower, dek_id, ciphertext, nonce) \
                 VALUES ('otel-org', 'X-Other', 'x-other', 'missing-dek', \
                         decode('00112233445566778899aabbccddeeff00', 'hex'), \
                         decode('00112233445566778899aabb', 'hex'))",
                "org_otel_headers_dek_scope_fkey",
            )
            .await?
        );

        // Deleting org_otel_configs cascades to org_otel_headers and unblocks DEK cleanup.
        sqlx::query("DELETE FROM org_otel_configs WHERE org_id = 'otel-org'")
            .execute(&pool)
            .await?;
        let remaining_headers: i64 =
            sqlx::query_scalar("SELECT count(*) FROM org_otel_headers WHERE org_id = 'otel-org'")
                .fetch_one(&pool)
                .await?;
        anyhow::ensure!(remaining_headers == 0);
        sqlx::query("DELETE FROM tenant_secret_deks WHERE dek_id = 'otel-dek-1'")
            .execute(&pool)
            .await?;

        // Rollback SQL restores 0137's exact schema fingerprint.
        sqlx::raw_sql(
            "DROP INDEX public.idx_audit_logs_org_timestamp; \
             DROP INDEX public.org_otel_configs_enabled_idx; \
             DROP TABLE public.org_otel_headers; \
             DROP TABLE public.org_otel_configs;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore 0137's exact schema fingerprint"
        );
        Ok(())
    }
    .await;
    db.drop().await?;
    result
}
