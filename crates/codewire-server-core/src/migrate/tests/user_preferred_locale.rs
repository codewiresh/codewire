//! User preferred locale (0116): an upgrade from 0115 leaves existing users
//! with `NULL` preferred_locale, constrains non-null values to the supported
//! locales (`en`, `ja`, `zh-CN`), and rolls back cleanly by dropping the
//! column to restore the 0115 schema.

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
async fn user_preferred_locale_upgrade_constrains_values_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        // The shape before 0116: the baseline and 0002 to 0115, with existing users.
        let before = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(115).cloned().collect()),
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
        let previous = fingerprint(&pool).await?;
        anyhow::ensure!(previous != ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT);
        let users: i64 = sqlx::query_scalar("SELECT count(*) FROM public.users")
            .fetch_one(&pool)
            .await?;
        anyhow::ensure!(users > 0, "the upgrade needs existing users");

        // Through 0116 only, so its rollback restores the 0115 shape.
        let through_0116 = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(116).cloned().collect()),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        through_0116.run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? == ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT);

        // Existing users start with NULL preferred_locale.
        let non_null: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.users WHERE preferred_locale IS NOT NULL",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            non_null == 0,
            "{non_null} existing users had non-null preferred_locale"
        );

        // Supported locales and NULL are accepted.
        for locale in [Some("ja"), Some("zh-CN"), Some("en"), None] {
            sqlx::query("UPDATE public.users SET preferred_locale = $1 WHERE id = $2")
                .bind(locale)
                .bind("credential-user-a")
                .execute(&pool)
                .await?;
            let stored: Option<String> =
                sqlx::query_scalar("SELECT preferred_locale FROM public.users WHERE id = $1")
                    .bind("credential-user-a")
                    .fetch_one(&pool)
                    .await?;
            anyhow::ensure!(stored.as_deref() == locale);
        }

        // Unsupported locales are rejected by the CHECK constraint.
        let rejected = sqlx::query("UPDATE public.users SET preferred_locale = $1 WHERE id = $2")
            .bind("fr")
            .bind("credential-user-a")
            .execute(&pool)
            .await
            .expect_err("unsupported locale must fail CHECK constraint");
        anyhow::ensure!(
            rejected
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref()
                == Some("23514")
        );

        // Rollback: dropping the column restores the 0115 schema.
        sqlx::raw_sql("ALTER TABLE public.users DROP COLUMN preferred_locale;")
            .execute(&pool)
            .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
