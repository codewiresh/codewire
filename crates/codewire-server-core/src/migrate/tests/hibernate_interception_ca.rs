//! Hibernate interception CA continuity migration (0086, #7009):
//! - parks a `standard` Sandbox's interception CA on hibernate release
//!   (`hibernated_at` set, unopenable while hibernated, untouched by sweep);
//! - hands the parked CA atomically to the same environment's restoring Pod on
//!   `sandbox_workspace_bindings` insert (`key_pod_uid` preserving the original
//!   Pod's DEK/AAD scope across multiple hibernate cycles);
//! - deletes the CA on plain stop, `cw stop`/resize clearing `hibernated_at`,
//!   deletion request, or environment delete;
//! - refuses forged `key_pod_uid`/`hibernated_at` inserts and direct updates;
//! - rolls back cleanly to the exact 0085 schema fingerprint.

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
const POD_2: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
const POD_3: &str = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
const POD_4: &str = "9a1f8f0c-2f2e-4f17-9e6d-1234567890ab";

fn ca(pod: &str, cert_hex: &str) -> String {
    format!(
        "INSERT INTO platform_interception_cas (pod_uid, pod_namespace, pod_name, \
         certificate_der, not_before, not_after, kek_provider, key_name, key_version, \
         wrapped_dek, wrapped_format, ciphertext, nonce, format) VALUES ('{pod}', 'sandboxes', \
         'workspace', decode('{cert_hex}', 'hex'), now(), now() + interval '1 day', \
         'openbao-transit', 'codewire-credentials', 1, '\\x01', 1, \
         decode(repeat('00', 154), 'hex'), decode(repeat('00', 12), 'hex'), 1)"
    )
}

fn binding(pod: &str, environment: &str) -> String {
    format!(
        "INSERT INTO sandbox_workspace_bindings(pod_uid, environment_id, namespace, pod_name, \
         claim_uid, sandbox_uid, operation_generation, managed_credential_clients, \
         credential_scope) VALUES ('{pod}', '{environment}', 'sandboxes', 'pod-{pod}', \
         '{}', '{}', 7, '', 'environment')",
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4()
    )
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn hibernate_interception_ca_upgrade_parks_hands_off_and_rolls_back() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(85).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        sqlx::raw_sql(
            "INSERT INTO users (id, email) VALUES ('hib-ca-admin', 'hib-ca@example.test'); \
             INSERT INTO organizations (id, name, slug, created_by) VALUES \
               ('hib-ca-org', 'HibCA', 'hib-ca-org', 'hib-ca-admin'); \
             INSERT INTO environments (id, org_id, created_by, type, runtime_profile, state, \
               desired_state, project_spec) VALUES \
               ('hib-ca-env', 'hib-ca-org', 'hib-ca-admin', 'sandbox', 'standard', 'running', \
                'started', '{}'::jsonb), \
               ('hib-ca-plain', 'hib-ca-org', 'hib-ca-admin', 'sandbox', 'standard', 'running', \
                'started', '{}'::jsonb);",
        )
        .execute(&pool)
        .await?;
        let previous = fingerprint(&pool).await?;

        through(86).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Forged key_pod_uid or hibernated_at on INSERT is refused.
        let forged_key = format!(
            "INSERT INTO platform_interception_cas (pod_uid, pod_namespace, pod_name, \
             key_pod_uid, certificate_der, not_before, not_after, kek_provider, key_name, \
             key_version, wrapped_dek, wrapped_format, ciphertext, nonce, format) \
             VALUES ('{POD_1}', 'sandboxes', 'workspace', '{POD_2}', '\\x30', now(), \
             now() + interval '1 day', 'openbao-transit', 'codewire-credentials', 1, '\\x01', 1, \
             decode(repeat('00', 154), 'hex'), decode(repeat('00', 12), 'hex'), 1)"
        );
        anyhow::ensure!(refused(&pool, &forged_key).await.as_deref() == Some("42501"));

        // 1. Hibernate cycle 1: POD_1 -> park -> POD_2.
        sqlx::query(sqlx::AssertSqlSafe(ca(POD_1, "30aa"))).execute(&pool).await?;
        sqlx::query(sqlx::AssertSqlSafe(binding(POD_1, "hib-ca-env"))).execute(&pool).await?;

        // Direct UPDATE to park or rebind is refused outside triggers.
        anyhow::ensure!(
            refused(
                &pool,
                &format!(
                    "UPDATE platform_interception_cas SET hibernated_at = now() \
                     WHERE pod_uid = '{POD_1}'"
                )
            )
            .await
            .as_deref()
                == Some("23514")
        );

        // Hibernate stop parks the CA row on release.
        sqlx::query(
            "UPDATE environments SET state = 'stopping', desired_state = 'stopped', \
             stop_reason = 'hibernate_user' WHERE id = 'hib-ca-env'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "UPDATE sandbox_workspace_bindings SET released_at = GREATEST(now(), bound_at) \
             WHERE pod_uid = $1",
        )
        .bind(POD_1)
        .execute(&pool)
        .await?;
        let parked: (String, Option<String>, bool) = sqlx::query_as(
            "SELECT pod_uid, key_pod_uid, hibernated_at IS NOT NULL \
             FROM platform_interception_cas WHERE environment_id = 'hib-ca-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(parked == (POD_1.to_owned(), None, true));

        // Sweep's forget_interception_ca never deletes a parked hibernate CA.
        let forgotten: bool = sqlx::query_scalar("SELECT forget_interception_ca($1)")
            .bind(POD_1)
            .fetch_one(&pool)
            .await?;
        anyhow::ensure!(!forgotten);

        // Mark environment hibernated, then restore into POD_2.
        sqlx::query(
            "UPDATE environments SET state = 'stopped', hibernated_at = now(), \
             hibernate_reason = 'user', hibernate_record = '{\"restore_generation\":1}'::jsonb \
             WHERE id = 'hib-ca-env'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(sqlx::AssertSqlSafe(binding(POD_2, "hib-ca-env"))).execute(&pool).await?;
        let handed_off: (String, Option<String>, bool, Vec<u8>) = sqlx::query_as(
            "SELECT pod_uid, key_pod_uid, hibernated_at IS NOT NULL, certificate_der \
             FROM platform_interception_cas WHERE environment_id = 'hib-ca-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            handed_off == (POD_2.to_owned(), Some(POD_1.to_owned()), false, vec![0x30, 0xaa])
        );

        // Clearing environments.hibernated_at after restore leaves POD_2's live CA intact.
        sqlx::query(
            "UPDATE environments SET state = 'running', desired_state = 'started', \
             hibernated_at = NULL, hibernate_reason = NULL, hibernate_record = NULL \
             WHERE id = 'hib-ca-env'",
        )
        .execute(&pool)
        .await?;
        let still_live: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM platform_interception_cas WHERE pod_uid = $1 AND hibernated_at IS NULL",
        )
        .bind(POD_2)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(still_live == 1);

        // 2. Second consecutive hibernate -> restore (POD_2 -> POD_3) keeps key_pod_uid = POD_1.
        sqlx::query(
            "UPDATE environments SET state = 'stopping', desired_state = 'stopped', \
             stop_reason = 'hibernate_maintenance' WHERE id = 'hib-ca-env'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "UPDATE sandbox_workspace_bindings SET released_at = GREATEST(now(), bound_at) \
             WHERE pod_uid = $1",
        )
        .bind(POD_2)
        .execute(&pool)
        .await?;
        sqlx::query(
            "UPDATE environments SET state = 'stopped', hibernated_at = now(), \
             hibernate_reason = 'maintenance', hibernate_record = '{\"restore_generation\":2}'::jsonb \
             WHERE id = 'hib-ca-env'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(sqlx::AssertSqlSafe(binding(POD_3, "hib-ca-env"))).execute(&pool).await?;
        let second_handoff: (String, Option<String>, bool) = sqlx::query_as(
            "SELECT pod_uid, key_pod_uid, hibernated_at IS NOT NULL \
             FROM platform_interception_cas WHERE environment_id = 'hib-ca-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(second_handoff == (POD_3.to_owned(), Some(POD_1.to_owned()), false));

        // 3. Clearing hibernated_at while parked (e.g. cw stop on hibernated Sandbox) deletes it.
        sqlx::query(
            "UPDATE environments SET state = 'stopping', desired_state = 'stopped', \
             stop_reason = 'hibernate_idle', hibernated_at = NULL, hibernate_reason = NULL, \
             hibernate_record = NULL WHERE id = 'hib-ca-env'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "UPDATE sandbox_workspace_bindings SET released_at = GREATEST(now(), bound_at) \
             WHERE pod_uid = $1",
        )
        .bind(POD_3)
        .execute(&pool)
        .await?;
        sqlx::query(
            "UPDATE environments SET state = 'stopped', hibernated_at = now(), \
             hibernate_reason = 'idle', hibernate_record = '{\"restore_generation\":3}'::jsonb \
             WHERE id = 'hib-ca-env'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "UPDATE environments SET hibernated_at = NULL, hibernate_reason = NULL, \
             hibernate_record = NULL WHERE id = 'hib-ca-env'",
        )
        .execute(&pool)
        .await?;
        let remaining: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM platform_interception_cas WHERE environment_id = 'hib-ca-env'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(remaining == 0);

        // 4. Plain stop deletes immediately on release (never parks).
        sqlx::query(sqlx::AssertSqlSafe(ca(POD_4, "30bb"))).execute(&pool).await?;
        sqlx::query(sqlx::AssertSqlSafe(binding(POD_4, "hib-ca-plain"))).execute(&pool).await?;
        sqlx::query(
            "UPDATE environments SET state = 'stopping', desired_state = 'stopped', \
             stop_reason = 'user' WHERE id = 'hib-ca-plain'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "UPDATE sandbox_workspace_bindings SET released_at = GREATEST(now(), bound_at) \
             WHERE pod_uid = $1",
        )
        .bind(POD_4)
        .execute(&pool)
        .await?;
        let plain_remaining: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM platform_interception_cas WHERE environment_id = 'hib-ca-plain'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(plain_remaining == 0);

        // Security check on the new trigger function.
        let (security_definer, config, source, public_execute): (
            bool,
            Option<Vec<String>>,
            String,
            bool,
        ) = sqlx::query_as(
            "SELECT p.prosecdef, p.proconfig, p.prosrc, \
             has_function_privilege('public', p.oid, 'EXECUTE') \
             FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
             WHERE n.nspname = 'public' AND p.proname = 'codewire_interception_ca_clear_hibernated'",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(security_definer);
        anyhow::ensure!(
            config.as_deref() == Some(&["search_path=pg_catalog, pg_temp".to_owned()][..])
        );
        anyhow::ensure!(!public_execute);
        anyhow::ensure!(!source.to_lowercase().contains("execute "));

        // Rollback cleanly to exact 0085 fingerprint.
        sqlx::raw_sql(
            "DROP TRIGGER codewire_interception_ca_clear_hibernated ON public.environments; \
             DROP FUNCTION public.codewire_interception_ca_clear_hibernated(); \
             DROP INDEX public.platform_interception_cas_hibernated_env_uidx; \
             ALTER TABLE ONLY public.platform_interception_cas \
                 DROP CONSTRAINT platform_interception_cas_hibernated_attached_check, \
                 DROP CONSTRAINT platform_interception_cas_key_pod_uid_check, \
                 DROP COLUMN hibernated_at, \
                 DROP COLUMN key_pod_uid; \
             CREATE OR REPLACE FUNCTION public.codewire_interception_ca_insert() RETURNS trigger \
                 LANGUAGE plpgsql SECURITY DEFINER \
                 SET search_path TO 'pg_catalog', 'pg_temp' \
                 AS $_$ \
             BEGIN \
                 IF NEW.environment_id IS NOT NULL OR NEW.attached_at IS NOT NULL THEN \
                     RAISE EXCEPTION USING \
                         ERRCODE = '42501', \
                         MESSAGE = 'an interception CA''s environment comes only from its Pod''s binding'; \
                 END IF; \
                 PERFORM public.codewire_interception_ca_lock(NEW.pod_uid); \
                 IF EXISTS ( \
                     SELECT 1 FROM public.sandbox_workspace_bindings AS w \
                     WHERE w.pod_uid = NEW.pod_uid AND w.released_at IS NOT NULL \
                 ) THEN \
                     RAISE EXCEPTION USING \
                         ERRCODE = '23514', \
                         MESSAGE = 'the Pod''s binding was released'; \
                 END IF; \
                 SELECT w.environment_id, pg_catalog.now() INTO NEW.environment_id, NEW.attached_at \
                 FROM public.sandbox_workspace_bindings AS w \
                 WHERE w.pod_uid = NEW.pod_uid AND w.released_at IS NULL; \
                 RETURN NEW; \
             END; \
             $_$; \
             CREATE OR REPLACE FUNCTION public.codewire_interception_ca_immutable() RETURNS trigger \
                 LANGUAGE plpgsql \
                 SET search_path TO 'pg_catalog', 'pg_temp' \
                 AS $_$ \
             BEGIN \
                 IF OLD.environment_id IS NOT NULL \
                    OR NEW.environment_id IS NULL \
                    OR ROW(NEW.pod_uid, NEW.pod_namespace, NEW.pod_name, NEW.certificate_der, \
                           NEW.not_before, NEW.not_after, \
                           NEW.kek_provider, NEW.key_name, NEW.key_version, NEW.wrapped_dek, \
                           NEW.wrapped_format, NEW.ciphertext, NEW.nonce, NEW.format, NEW.created_at) \
                       IS DISTINCT FROM \
                       ROW(OLD.pod_uid, OLD.pod_namespace, OLD.pod_name, OLD.certificate_der, \
                           OLD.not_before, OLD.not_after, \
                           OLD.kek_provider, OLD.key_name, OLD.key_version, OLD.wrapped_dek, \
                           OLD.wrapped_format, OLD.ciphertext, OLD.nonce, OLD.format, OLD.created_at) \
                 THEN \
                     RAISE EXCEPTION USING \
                         ERRCODE = '23514', \
                         MESSAGE = 'an interception CA is attached to its environment once and otherwise never changes'; \
                 END IF; \
                 RETURN NEW; \
             END; \
             $_$; \
             CREATE OR REPLACE FUNCTION public.codewire_interception_ca_attach() RETURNS trigger \
                 LANGUAGE plpgsql SECURITY DEFINER \
                 SET search_path TO 'pg_catalog', 'pg_temp' \
                 AS $_$ \
             BEGIN \
                 PERFORM public.codewire_interception_ca_lock(NEW.pod_uid); \
                 IF EXISTS ( \
                     SELECT 1 FROM public.platform_interception_cas AS c \
                     WHERE c.pod_uid = NEW.pod_uid AND c.environment_id IS NOT NULL \
                       AND c.environment_id <> NEW.environment_id \
                 ) THEN \
                     RAISE EXCEPTION USING \
                         ERRCODE = '23514', \
                         MESSAGE = 'the Pod''s interception CA is attached to another environment'; \
                 END IF; \
                 UPDATE public.platform_interception_cas \
                 SET environment_id = NEW.environment_id, attached_at = pg_catalog.now() \
                 WHERE pod_uid = NEW.pod_uid AND environment_id IS NULL; \
                 RETURN NULL; \
             END; \
             $_$; \
             CREATE OR REPLACE FUNCTION public.codewire_interception_ca_release() RETURNS trigger \
                 LANGUAGE plpgsql SECURITY DEFINER \
                 SET search_path TO 'pg_catalog', 'pg_temp' \
                 AS $_$ \
             BEGIN \
                 PERFORM public.codewire_interception_ca_lock(NEW.pod_uid); \
                 DELETE FROM public.platform_interception_cas WHERE pod_uid = NEW.pod_uid; \
                 RETURN NULL; \
             END; \
             $_$; \
             CREATE OR REPLACE FUNCTION public.forget_interception_ca(pod_uid text) RETURNS boolean \
                 LANGUAGE plpgsql SECURITY DEFINER \
                 SET search_path TO 'pg_catalog', 'pg_temp' \
                 AS $_$ \
             BEGIN \
                 PERFORM public.codewire_interception_ca_lock($1); \
                 DELETE FROM public.platform_interception_cas AS c \
                 WHERE c.pod_uid = $1 \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM public.sandbox_workspace_bindings AS w \
                       WHERE w.pod_uid = $1 AND w.released_at IS NULL \
                   ); \
                 RETURN FOUND; \
             END; \
             $_$;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0085 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
