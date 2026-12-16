//! Interception CA KEK rewrap migration (0090, #7042):
//! - allows strictly advancing `key_version` and `wrapped_dek` when every other
//!   column stays identical;
//! - continues refusing same-version rewrites, version downgrades, ciphertext
//!   changes, and direct binding/hibernate tampering;
//! - keeps the 0089 schema fingerprint unchanged and restores 0086's exact
//!   trigger body on rollback.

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

async fn refused(pool: &PgPool, sql: &str) -> Option<String> {
    match sqlx::query(sqlx::AssertSqlSafe(sql)).execute(pool).await {
        Ok(_) => None,
        Err(sqlx::Error::Database(error)) => Some(error.code().unwrap_or_default().into_owned()),
        Err(error) => Some(error.to_string()),
    }
}

const POD_1: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn interception_ca_kek_rewrap_allows_version_advance_only_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(89).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;

        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "INSERT INTO platform_interception_cas (pod_uid, pod_namespace, pod_name, \
             certificate_der, not_before, not_after, kek_provider, key_name, key_version, \
             wrapped_dek, wrapped_format, ciphertext, nonce, format) VALUES ('{POD_1}', \
             'sandboxes', 'workspace', '\\x30aa', now(), now() + interval '1 day', \
             'openbao-transit', 'tenant-dek', 1, convert_to('vault:v1:AAAA', 'UTF8'), 1, \
             decode(repeat('00', 154), 'hex'), decode(repeat('00', 12), 'hex'), 1);"
        )))
        .execute(&pool)
        .await?;

        // Before 0090, advancing key_version/wrapped_dek is refused.
        anyhow::ensure!(
            refused(
                &pool,
                &format!(
                    "UPDATE platform_interception_cas \
                     SET key_version = 2, wrapped_dek = convert_to('vault:v2:BBBB', 'UTF8') \
                     WHERE pod_uid = '{POD_1}'"
                ),
            )
            .await
            .as_deref()
                == Some("23514")
        );

        let previous = fingerprint(&pool).await?;
        through(90).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);

        // After 0090, strictly advancing key_version + wrapped_dek succeeds.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE platform_interception_cas \
             SET key_version = 2, wrapped_dek = convert_to('vault:v2:BBBB', 'UTF8') \
             WHERE pod_uid = '{POD_1}'"
        )))
        .execute(&pool)
        .await?;

        // Same-version rewrite, downgrade, ciphertext edit, and key_name edit remain refused.
        for bad_sql in [
            format!(
                "UPDATE platform_interception_cas \
                 SET wrapped_dek = convert_to('vault:v2:CCCC', 'UTF8') \
                 WHERE pod_uid = '{POD_1}'"
            ),
            format!(
                "UPDATE platform_interception_cas \
                 SET key_version = 1, wrapped_dek = convert_to('vault:v1:AAAA', 'UTF8') \
                 WHERE pod_uid = '{POD_1}'"
            ),
            format!(
                "UPDATE platform_interception_cas \
                 SET key_version = 3, wrapped_dek = convert_to('vault:v3:DDDD', 'UTF8'), \
                     ciphertext = decode(repeat('11', 154), 'hex') \
                 WHERE pod_uid = '{POD_1}'"
            ),
            format!(
                "UPDATE platform_interception_cas \
                 SET key_version = 3, wrapped_dek = convert_to('vault:v3:DDDD', 'UTF8'), \
                     key_name = 'other-key' \
                 WHERE pod_uid = '{POD_1}'"
            ),
        ] {
            anyhow::ensure!(
                refused(&pool, &bad_sql).await.as_deref() == Some("23514"),
                "expected 23514 for {bad_sql}"
            );
        }

        // Rollback restores 0086's exact trigger body and refuses key_version updates again.
        sqlx::raw_sql(
            "CREATE OR REPLACE FUNCTION public.codewire_interception_ca_immutable() RETURNS trigger \
             LANGUAGE plpgsql \
             SET search_path TO 'pg_catalog', 'pg_temp' \
             AS $_$ \
             BEGIN \
                 IF ROW(NEW.certificate_der, NEW.not_before, NEW.not_after, \
                        NEW.kek_provider, NEW.key_name, NEW.key_version, NEW.wrapped_dek, \
                        NEW.wrapped_format, NEW.ciphertext, NEW.nonce, NEW.format, NEW.created_at) \
                    IS DISTINCT FROM \
                    ROW(OLD.certificate_der, OLD.not_before, OLD.not_after, \
                        OLD.kek_provider, OLD.key_name, OLD.key_version, OLD.wrapped_dek, \
                        OLD.wrapped_format, OLD.ciphertext, OLD.nonce, OLD.format, OLD.created_at) \
                 THEN \
                     RAISE EXCEPTION USING \
                         ERRCODE = '23514', \
                         MESSAGE = 'an interception CA is attached to its environment once and otherwise never changes'; \
                 END IF; \
                 IF OLD.environment_id IS NULL \
                    AND NEW.environment_id IS NOT NULL \
                    AND OLD.hibernated_at IS NULL \
                    AND NEW.hibernated_at IS NULL \
                    AND NEW.pod_uid = OLD.pod_uid \
                    AND NEW.pod_namespace = OLD.pod_namespace \
                    AND NEW.pod_name = OLD.pod_name \
                    AND NEW.key_pod_uid IS NOT DISTINCT FROM OLD.key_pod_uid \
                 THEN \
                     RETURN NEW; \
                 END IF; \
                 IF pg_catalog.pg_trigger_depth() > 1 \
                    AND OLD.environment_id IS NOT NULL \
                    AND NEW.environment_id = OLD.environment_id \
                    AND OLD.hibernated_at IS NULL \
                    AND NEW.hibernated_at IS NOT NULL \
                    AND NEW.pod_uid = OLD.pod_uid \
                    AND NEW.pod_namespace = OLD.pod_namespace \
                    AND NEW.pod_name = OLD.pod_name \
                    AND NEW.attached_at IS NOT DISTINCT FROM OLD.attached_at \
                    AND NEW.key_pod_uid IS NOT DISTINCT FROM OLD.key_pod_uid \
                 THEN \
                     RETURN NEW; \
                 END IF; \
                 IF pg_catalog.pg_trigger_depth() > 1 \
                    AND OLD.environment_id IS NOT NULL \
                    AND NEW.environment_id = OLD.environment_id \
                    AND OLD.hibernated_at IS NOT NULL \
                    AND NEW.hibernated_at IS NULL \
                    AND NEW.pod_uid <> OLD.pod_uid \
                    AND NEW.key_pod_uid = COALESCE(OLD.key_pod_uid, OLD.pod_uid) \
                 THEN \
                     RETURN NEW; \
                 END IF; \
                 RAISE EXCEPTION USING \
                     ERRCODE = '23514', \
                     MESSAGE = 'an interception CA is attached to its environment once and otherwise never changes'; \
             END; \
             $_$;",
        )
        .execute(&pool)
        .await?;

        anyhow::ensure!(
            refused(
                &pool,
                &format!(
                    "UPDATE platform_interception_cas \
                     SET key_version = 3, wrapped_dek = convert_to('vault:v3:DDDD', 'UTF8') \
                     WHERE pod_uid = '{POD_1}'"
                ),
            )
            .await
            .as_deref()
                == Some("23514")
        );
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;
        Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result.and(cleanup)
}
