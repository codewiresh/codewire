//! Host-bound generic bearer (`header`) and HTTP Basic (`basic`) credential
//! metadata (0095, #5043): upgrading from 0094 adds nullable
//! `platform_credentials.bound_binding` with
//! `platform_credentials_bound_binding_check`, accepts valid `bound` rows,
//! refuses mismatched/oversized rows, and rolls back cleanly to the exact 0094
//! schema fingerprint.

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
async fn bound_credentials_upgrade_enforces_constraint_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        // The shape before 0095 (0001..=0094).
        let before = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(94).cloned().collect()),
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

        let through_0095 = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(95).cloned().collect()),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        through_0095.run(&pool).await?;
        let after = fingerprint(&pool).await?;
        anyhow::ensure!(
            after == ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT,
            "0095 schema fingerprint mismatch: got {after}, expected {ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT}"
        );

        // Valid bound credential row is accepted.
        sqlx::query(
            "INSERT INTO public.platform_credentials \
             (id, user_id, provider, authentication_kind, display_name, status, \
              revocation_generation, material_generation, bound_binding) \
             VALUES ('cred-bound-ok', 'credential-user-a', 'bound', 'access_token', \
                     'vendor-api', 'active', 1, 1, \
                     '{\"hosts\":[\"api.vendor.example.com\"],\"presentation\":{\"kind\":\"header\",\"headers\":[\"authorization\"],\"scheme\":\"Bearer\"}}'::jsonb)",
        )
        .execute(&pool)
        .await?;

        // `bound` provider without `bound_binding` is refused.
        let missing = sqlx::query(
            "INSERT INTO public.platform_credentials \
             (id, user_id, provider, authentication_kind, display_name, status, \
              revocation_generation, material_generation, bound_binding) \
             VALUES ('cred-bound-missing', 'credential-user-a', 'bound', 'access_token', \
                     'missing', 'active', 1, 1, NULL)",
        )
        .execute(&pool)
        .await
        .expect_err("bound without bound_binding must be refused");
        anyhow::ensure!(
            missing
                .to_string()
                .contains("platform_credentials_bound_binding_check")
        );

        // Non-`bound` provider with `bound_binding` is refused.
        let non_bound = sqlx::query(
            "INSERT INTO public.platform_credentials \
             (id, user_id, provider, authentication_kind, display_name, status, \
              revocation_generation, material_generation, bound_binding) \
             VALUES ('cred-openai-bound', 'credential-user-a', 'openai', 'api_key', \
                     'bad', 'active', 1, 1, '{}'::jsonb)",
        )
        .execute(&pool)
        .await
        .expect_err("non-bound with bound_binding must be refused");
        anyhow::ensure!(
            non_bound
                .to_string()
                .contains("platform_credentials_bound_binding_check")
        );

        // `bound` provider with wrong authentication_kind is refused.
        let wrong_kind = sqlx::query(
            "INSERT INTO public.platform_credentials \
             (id, user_id, provider, authentication_kind, display_name, status, \
              revocation_generation, material_generation, bound_binding) \
             VALUES ('cred-bound-apikey', 'credential-user-a', 'bound', 'api_key', \
                     'wrong-kind', 'active', 1, 1, '{}'::jsonb)",
        )
        .execute(&pool)
        .await
        .expect_err("bound with api_key kind must be refused");
        anyhow::ensure!(
            wrong_kind
                .to_string()
                .contains("platform_credentials_bound_binding_check")
        );

        // Rollback restores the exact pre-0095 schema fingerprint.
        sqlx::raw_sql(
            "DELETE FROM public.platform_credentials WHERE id = 'cred-bound-ok'; \
             ALTER TABLE public.platform_credentials \
               DROP CONSTRAINT platform_credentials_bound_binding_check, \
               DROP COLUMN bound_binding;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore pre-0095 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
