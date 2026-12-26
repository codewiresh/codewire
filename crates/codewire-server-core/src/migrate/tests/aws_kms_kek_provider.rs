//! AWS KMS KEK provider support (0168, #6706):
//! widens `tenant_secret_deks` and `tenant_secret_kek_canary` constraints to
//! accept `'aws-kms'` bound strictly to `aws-kms:vN:...` wrapped DEKs (and up
//! to 8,224-char KMS CiphertextBlobs), and widens the five credential-service
//! envelope tables to accept `'aws-kms'` alongside `'openbao-transit'` while
//! continuing to reject `'local-keyring'` and cross-provider prefix mixing.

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
async fn aws_kms_kek_provider_widens_constraints_without_allowing_mixing() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let before = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(
                MIGRATOR
                    .iter()
                    .filter(|migration| migration.version < 168)
                    .cloned()
                    .collect(),
            ),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        let mut connection = PgConnection::connect(&db.url).await?;
        before.run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;
        anyhow::ensure!(previous != ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT);

        let through_0168 = sqlx::migrate::Migrator {
            migrations: std::borrow::Cow::Owned(
                MIGRATOR
                    .iter()
                    .filter(|migration| migration.version <= 168)
                    .cloned()
                    .collect(),
            ),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        through_0168.run(&pool).await?;
        let upgraded = fingerprint(&pool).await?;
        anyhow::ensure!(upgraded != previous);
        anyhow::ensure!(
            upgraded == "1981f0e8fd35d4f74f8528bcebf4d7aaed085119c8f2b17a164f03fe29c74c4c",
            "0168 measured fingerprint: {upgraded}"
        );

        // AWS KMS DEK and canary rows are accepted with matching `aws-kms:vN:` shape
        // and canonical `:`-delimited KMS CMK authority ID.
        sqlx::query(
            "INSERT INTO tenant_secret_deks \
             (dek_id, scope, scope_id, provider, key_name, key_version, wrapped_dek) \
             VALUES ('dek-kms-1', 'org', 'org_kms', 'aws-kms', 'tenant-dek', 1, \
                     'aws-kms:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO tenant_secret_kek_canary \
             (provider, key_name, key_version, wrapped_dek, expected_authority_id, plaintext_sha256) \
             VALUES ('aws-kms', 'tenant-dek', 1, \
                     'aws-kms:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', \
                     'arn:aws:kms:us-east-1:123456789012:key:12345678-1234-1234-1234-123456789012', \
                     decode(repeat('22', 32), 'hex'))",
        )
        .execute(&pool)
        .await?;

        // Cross-provider prefix mixing must be rejected by CHECK constraints.
        for (dek_id, provider, wrapped_dek) in [
            (
                "dek-mix-kms-vault",
                "aws-kms",
                "vault:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            (
                "dek-mix-kms-local",
                "aws-kms",
                "local:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            (
                "dek-mix-bao-kms",
                "openbao-transit",
                "aws-kms:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            (
                "dek-mix-local-kms",
                "local-keyring",
                "aws-kms:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            (
                "dek-bad-provider",
                "plaintext",
                "aws-kms:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
        ] {
            let err = sqlx::query(
                "INSERT INTO tenant_secret_deks \
                 (dek_id, scope, scope_id, provider, key_name, key_version, wrapped_dek) \
                 VALUES ($1, 'org', $1, $2, 'tenant-dek', 1, $3)",
            )
            .bind(dek_id)
            .bind(provider)
            .bind(wrapped_dek)
            .execute(&pool)
            .await;
            anyhow::ensure!(
                err.is_err(),
                "expected CHECK rejection for {dek_id} ({provider})"
            );
        }

        // Credential-service envelope tables accept `aws-kms` and still reject `local-keyring`.
        sqlx::query(
            "INSERT INTO platform_interception_cas \
             (pod_uid, pod_namespace, pod_name, certificate_der, not_before, not_after, \
              kek_provider, key_name, key_version, wrapped_dek, wrapped_format, \
              ciphertext, nonce, format) \
             VALUES ('11111111-1111-4111-8111-111111111111', 'codewire-sandboxes', 'sandbox-kms-1', \
                     '\\x30', now(), now() + interval '1 day', 'aws-kms', \
                     'tenant-dek', 1, '\\x01', 1, \
                     decode(repeat('aa', 32), 'hex'), decode(repeat('bb', 12), 'hex'), 1)",
        )
        .execute(&pool)
        .await?;
        let local_in_cred = sqlx::query(
            "INSERT INTO platform_interception_cas \
             (pod_uid, pod_namespace, pod_name, certificate_der, not_before, not_after, \
              kek_provider, key_name, key_version, wrapped_dek, wrapped_format, \
              ciphertext, nonce, format) \
             VALUES ('22222222-2222-4222-8222-222222222222', 'codewire-sandboxes', 'sandbox-local-bad', \
                     '\\x30', now(), now() + interval '1 day', 'local-keyring', \
                     'tenant-dek', 1, '\\x01', 1, \
                     decode(repeat('aa', 32), 'hex'), decode(repeat('bb', 12), 'hex'), 1)",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(local_in_cred.is_err());

        // Clean up aws-kms test rows before proving constraint rollback.
        sqlx::query("DELETE FROM tenant_secret_deks WHERE dek_id = 'dek-kms-1'")
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM tenant_secret_kek_canary")
            .execute(&pool)
            .await?;
        sqlx::query(
            "DELETE FROM platform_interception_cas \
             WHERE pod_uid = '11111111-1111-4111-8111-111111111111'",
        )
        .execute(&pool)
        .await?;

        // Rollback restores the pre-0168 constraint definitions and schema fingerprint.
        sqlx::raw_sql(
            "ALTER TABLE public.tenant_secret_deks \
                 DROP CONSTRAINT tenant_secret_deks_provider_check, \
                 DROP CONSTRAINT tenant_secret_deks_wrapped_shape_check, \
                 ADD CONSTRAINT tenant_secret_deks_provider_check \
                     CHECK ((provider = ANY (ARRAY['openbao-transit'::text, 'local-keyring'::text]))), \
                 ADD CONSTRAINT tenant_secret_deks_wrapped_shape_check \
                     CHECK ((length(wrapped_dek) >= 12) \
                             AND (length(wrapped_dek) <= 4096) \
                             AND (((provider = 'openbao-transit'::text) AND (wrapped_dek ~ '^vault:v[1-9][0-9]*:[A-Za-z0-9+/]+={0,2}$'::text)) \
                                  OR ((provider = 'local-keyring'::text) AND (wrapped_dek ~ '^local:v[1-9][0-9]*:[A-Za-z0-9+/]+={0,2}$'::text))) \
                             AND (split_part(wrapped_dek, ':'::text, 2) = ('v'::text || (key_version)::text))); \
             ALTER TABLE public.tenant_secret_kek_canary \
                 DROP CONSTRAINT tenant_secret_kek_canary_provider_check, \
                 DROP CONSTRAINT tenant_secret_kek_canary_wrapped_shape_check, \
                 ADD CONSTRAINT tenant_secret_kek_canary_provider_check \
                     CHECK ((provider = ANY (ARRAY['openbao-transit'::text, 'local-keyring'::text]))), \
                 ADD CONSTRAINT tenant_secret_kek_canary_wrapped_shape_check \
                     CHECK ((length(expected_authority_id) >= 1) \
                             AND (length(expected_authority_id) <= 255) \
                             AND (expected_authority_id ~ '^[A-Za-z0-9_.:-]+$'::text) \
                             AND (length(wrapped_dek) >= 12) \
                             AND (length(wrapped_dek) <= 4096) \
                             AND (((provider = 'openbao-transit'::text) AND (wrapped_dek ~ '^vault:v[1-9][0-9]*:[A-Za-z0-9+/]+={0,2}$'::text)) \
                                  OR ((provider = 'local-keyring'::text) AND (wrapped_dek ~ '^local:v[1-9][0-9]*:[A-Za-z0-9+/]+={0,2}$'::text))) \
                             AND (split_part(wrapped_dek, ':'::text, 2) = ('v'::text || (key_version)::text))); \
             ALTER TABLE public.platform_credential_material \
                 DROP CONSTRAINT platform_credential_material_kek_provider_check, \
                 ADD CONSTRAINT platform_credential_material_kek_provider_check \
                     CHECK ((kek_provider = 'openbao-transit'::text)); \
             ALTER TABLE public.platform_credential_refresh_material \
                 DROP CONSTRAINT platform_credential_refresh_material_kek_provider_check, \
                 ADD CONSTRAINT platform_credential_refresh_material_kek_provider_check \
                     CHECK ((kek_provider = 'openbao-transit'::text)); \
             ALTER TABLE public.platform_interception_cas \
                 DROP CONSTRAINT platform_interception_cas_kek_provider_check, \
                 ADD CONSTRAINT platform_interception_cas_kek_provider_check \
                     CHECK ((kek_provider = 'openbao-transit'::text)); \
             ALTER TABLE public.platform_placeholder_keys \
                 DROP CONSTRAINT platform_placeholder_keys_kek_provider_check, \
                 ADD CONSTRAINT platform_placeholder_keys_kek_provider_check \
                     CHECK ((kek_provider = 'openbao-transit'::text)); \
             ALTER TABLE public.platform_local_placeholder_roots \
                 DROP CONSTRAINT platform_local_placeholder_roots_kek_provider_check, \
                 ADD CONSTRAINT platform_local_placeholder_roots_kek_provider_check \
                     CHECK ((kek_provider = 'openbao-transit'::text));",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
