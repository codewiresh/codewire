//! Secret project environments (#6314): an upgrade leaves existing projects
//! with zero environments; the table enforces case-insensitive per-project name
//! uniqueness, the canonical name grammar, and same-org parent ownership;
//! `tenant_secrets_path_scope_check` admits project-environment paths; the
//! three SECURITY DEFINER authority/metadata functions preserve their exact
//! signatures while encoding and locking project environments; and rollback
//! restores the exact 0073 schema fingerprint.

use super::*;

const VERSION: i64 = 74;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

fn constraint<T>(result: Result<T, sqlx::Error>) -> Option<String> {
    match result {
        Err(sqlx::Error::Database(error)) => error.constraint().map(str::to_owned),
        _ => None,
    }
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

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn secret_project_environments_upgrade_constraints_functions_and_rollback()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(VERSION - 1).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;

        seed_platform_credential_owners(&pool).await?;
        sqlx::query(
            "INSERT INTO org_members(id, org_id, user_id, role) \
             VALUES('member-a', 'credential-org-a', 'credential-user-a', 'owner')",
        )
        .execute(&pool)
        .await?;
        let project_id = "11111111-1111-4111-8111-111111111111";
        let env_id = "22222222-2222-4222-8222-222222222222";
        sqlx::query("INSERT INTO secret_projects(id, org_id, name) VALUES($1, $2, 'myapp')")
            .bind(project_id)
            .bind("credential-org-a")
            .execute(&pool)
            .await?;
        seed_test_tenant_secret_dek(&pool, "org-a-dek", "org", "credential-org-a").await?;
        let previous = fingerprint(&pool).await?;

        through(VERSION).run(&pool).await?;
        let upgraded = fingerprint(&pool).await?;
        anyhow::ensure!(upgraded != previous);

        // Existing projects start with zero environments.
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM secret_project_environments WHERE secret_project_id = $1",
        )
        .bind(project_id)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(count == 0);

        // Valid environment row succeeds.
        sqlx::query(
            "INSERT INTO secret_project_environments(id, secret_project_id, org_id, name) \
             VALUES($1, $2, $3, 'prod')",
        )
        .bind(env_id)
        .bind(project_id)
        .bind("credential-org-a")
        .execute(&pool)
        .await?;

        // Case-insensitive duplicate name in the same project is refused.
        let dup = constraint(
            sqlx::query(
                "INSERT INTO secret_project_environments(secret_project_id, org_id, name) \
                 VALUES($1, $2, 'PROD')",
            )
            .bind(project_id)
            .bind("credential-org-a")
            .execute(&pool)
            .await,
        );
        anyhow::ensure!(
            dup.as_deref() == Some("secret_project_environments_project_name_lower_key"),
            "duplicate name not refused: {dup:?}"
        );

        // Invalid name grammar is refused.
        for bad in ["-prod", "prod/sub", ""] {
            let refused = constraint(
                sqlx::query(
                    "INSERT INTO secret_project_environments(secret_project_id, org_id, name) \
                     VALUES($1, $2, $3)",
                )
                .bind(project_id)
                .bind("credential-org-a")
                .bind(bad)
                .execute(&pool)
                .await,
            );
            anyhow::ensure!(
                refused.as_deref() == Some("secret_project_environments_name_check"),
                "bad name {bad:?} not refused: {refused:?}"
            );
        }

        // Cross-org FK is refused.
        let cross_org = constraint(
            sqlx::query(
                "INSERT INTO secret_project_environments(secret_project_id, org_id, name) \
                 VALUES($1, 'credential-org-b', 'stg')",
            )
            .bind(project_id)
            .execute(&pool)
            .await,
        );
        anyhow::ensure!(
            cross_org.as_deref() == Some("secret_project_environments_project_org_fkey"),
            "cross-org env not refused: {cross_org:?}"
        );

        // tenant_secrets_path_scope_check admits project-environment paths and rejects malformed ones.
        let env_path = format!("/projects/credential-org-a/{project_id}/environments/{env_id}");
        sqlx::query(
            "INSERT INTO tenant_secrets(path,key,dek_id,scope,scope_id,ciphertext,nonce,format,storage_contract_version) \
             VALUES($1,'DB_URL','org-a-dek','org','credential-org-a',\
             decode(repeat('01',32),'hex'),decode(repeat('02',12),'hex'),1,1)",
        )
        .bind(&env_path)
        .execute(&pool)
        .await?;

        for bad_path in [
            format!("/projects/credential-org-a/{project_id}/environments/"),
            format!("/projects/credential-org-a/{project_id}/environments/{env_id}/extra"),
        ] {
            let refused = constraint(
                sqlx::query(
                    "INSERT INTO tenant_secrets(path,key,dek_id,scope,scope_id,ciphertext,nonce,format,storage_contract_version) \
                     VALUES($1,'BAD','org-a-dek','org','credential-org-a',\
                     decode(repeat('01',32),'hex'),decode(repeat('02',12),'hex'),1,1)",
                )
                .bind(&bad_path)
                .execute(&pool)
                .await,
            );
            anyhow::ensure!(
                refused.as_deref() == Some("tenant_secrets_path_scope_check"),
                "bad path {bad_path:?} not refused: {refused:?}"
            );
        }

        // Owner source authority locks project and project/env and rejects unknown env.
        let ok_proj: bool = sqlx::query_scalar(
            "SELECT public.codewire_platform_lock_owner_source_authority($1,$2,$3)",
        )
        .bind("credential-user-a")
        .bind("credential-org-a")
        .bind(project_id)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(ok_proj);
        let ok_env: bool = sqlx::query_scalar(
            "SELECT public.codewire_platform_lock_owner_source_authority($1,$2,$3)",
        )
        .bind("credential-user-a")
        .bind("credential-org-a")
        .bind(format!("{project_id}/{env_id}"))
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(ok_env);
        let bad_env: bool = sqlx::query_scalar(
            "SELECT public.codewire_platform_lock_owner_source_authority($1,$2,$3)",
        )
        .bind("credential-user-a")
        .bind("credential-org-a")
        .bind(format!("{project_id}/33333333-3333-4333-8333-333333333333"))
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(!bad_env);

        // Projection metadata encodes project/environment and rejects an environment without a project.
        let sandbox_id = "44444444-4444-4444-8444-444444444444";
        sqlx::query(
            "INSERT INTO environment_presets(id, org_id, name, build_status, project_spec) \
             VALUES('proj-env-preset', 'credential-org-a', 'proj-env-preset', 'ready', '{}'::jsonb)",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO environments(id, org_id, name, type, preset_id, state, desired_state, created_by, \
                 environment_operation_generation, project_spec) \
             VALUES($1, 'credential-org-a', 'web', 'sandbox', 'proj-env-preset', 'running', 'started', 'credential-user-a', 1, \
                 jsonb_build_object('secrets', jsonb_build_object(\
                     'project', 'platform:id:' || $2::text, \
                     'environment', 'platform:id:' || $3::text)))",
        )
        .bind(sandbox_id)
        .bind(project_id)
        .bind(env_id)
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO sandbox_environment_backend(environment_id, namespace, sandbox_claim_name, pod_name, pod_ip, sandbox_claim_uid, setup_phase, setup_complete) \
             VALUES($1, 'dev-sandboxes', 'claim-1', 'pod-1', '10.0.0.10', '6f2d8c1a-0e4b-4f7a-9c3d-5b8e2a1f0c41', 4, true)",
        )
        .bind(sandbox_id)
        .execute(&pool)
        .await?;
        let (project_ref, valid): (Option<String>, bool) = sqlx::query_as(
            "SELECT project_reference, selection_valid \
             FROM public.codewire_platform_projection_metadata($1)",
        )
        .bind(sandbox_id)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            valid
                && project_ref.as_deref()
                    == Some(&format!("platform:id:{project_id}/platform:id:{env_id}")),
            "unexpected projection metadata: {project_ref:?} valid={valid}"
        );
        let lock_ok: bool = sqlx::query_scalar(
            "SELECT public.codewire_platform_lock_projection_authority($1,$2,$3,$4)",
        )
        .bind(sandbox_id)
        .bind("credential-user-a")
        .bind("credential-org-a")
        .bind(format!("{project_id}/{env_id}"))
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(lock_ok);
        let lock_project_only: bool = sqlx::query_scalar(
            "SELECT public.codewire_platform_lock_projection_authority($1,$2,$3,$4)",
        )
        .bind(sandbox_id)
        .bind("credential-user-a")
        .bind("credential-org-a")
        .bind(project_id)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(!lock_project_only);

        // Rollback restores the exact 0073 schema fingerprint.
        sqlx::query("DELETE FROM tenant_secrets WHERE path = $1")
            .bind(&env_path)
            .execute(&pool)
            .await?;
        sqlx::raw_sql(
            "DROP TABLE public.secret_project_environments;
             ALTER TABLE ONLY public.secret_projects
                 DROP CONSTRAINT secret_projects_id_org_id_key;
             ALTER TABLE public.tenant_secrets
                 DROP CONSTRAINT tenant_secrets_path_scope_check,
                 ADD CONSTRAINT tenant_secrets_path_scope_check CHECK (
                     (
                         (scope = 'org'::text)
                         AND (
                             (path = ('/org-secrets/'::text || scope_id))
                             OR (path ~ (('^/projects/'::text || scope_id) || '/[A-Za-z0-9_-]{1,255}$'::text))
                         )
                     )
                     OR (
                         (scope = 'user'::text)
                         AND (path = ('/users/'::text || scope_id))
                     )
                 );
             CREATE OR REPLACE FUNCTION public.codewire_platform_projection_metadata(environment_id text)
                 RETURNS TABLE(organization_selected boolean, user_placement text, project_reference text, credential_reference text, ordinary_keys text[], selection_valid boolean)
                 LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
                 SET search_path TO 'pg_catalog', 'pg_temp'
                 AS $_$
                 SELECT
                     CASE WHEN jsonb_typeof(s->'organization') = 'boolean'
                          THEN (s->>'organization')::boolean ELSE false END,
                     CASE WHEN jsonb_typeof(s->'user') = 'string' THEN left(s->>'user', 129) END,
                     CASE WHEN jsonb_typeof(s->'project') = 'string' THEN left(s->>'project', 129) END,
                     CASE WHEN jsonb_typeof(c->'profile') = 'string' THEN left(c->>'profile', 129) END,
                     ARRAY(SELECT left(k, 256) FROM jsonb_object_keys(
                         CASE WHEN jsonb_typeof(e.project_spec->'environment') = 'object'
                              THEN e.project_spec->'environment' ELSE '{}'::jsonb END
                     ) AS keys(k) ORDER BY k LIMIT 257),
                     coalesce(
                         jsonb_typeof(e.project_spec) = 'object'
                         AND NOT e.project_spec ? 'access'
                         AND (e.project_spec->'secrets' IS NULL OR e.project_spec->'secrets' = 'null'::jsonb
                              OR (jsonb_typeof(s) = 'object' AND s - ARRAY['organization','user','project'] = '{}'::jsonb))
                         AND (s->'organization' IS NULL OR jsonb_typeof(s->'organization') = 'boolean')
                         AND (s->'user' IS NULL OR s->'user' = 'null'::jsonb OR s->'user' = '\"platform\"'::jsonb)
                         AND (s->'project' IS NULL OR s->'project' = 'null'::jsonb OR jsonb_typeof(s->'project') = 'string')
                         AND (s->'project' IS NULL OR s->'project' = 'null'::jsonb OR EXISTS (
                             SELECT 1 FROM public.secret_projects AS p
                             WHERE p.org_id=e.org_id AND 'platform:id:' || p.id = s->>'project'))
                         AND (e.project_spec->'credentials' IS NULL OR e.project_spec->'credentials' = 'null'::jsonb
                              OR (jsonb_typeof(c) = 'object' AND c - ARRAY['profile'] = '{}'::jsonb
                                  AND jsonb_typeof(c->'profile') = 'string'))
                         AND (e.project_spec->'environment' IS NULL OR jsonb_typeof(e.project_spec->'environment') = 'object'),
                         false)
                 FROM public.environments AS e
                 CROSS JOIN LATERAL (SELECT e.project_spec->'secrets' AS s, e.project_spec->'credentials' AS c) AS selectors
                 WHERE e.id = $1;
             $_$;
             CREATE OR REPLACE FUNCTION public.codewire_platform_lock_projection_authority(environment_id text, creator_id text, organization_id text, project_id text)
                 RETURNS boolean
                 LANGUAGE plpgsql SECURITY DEFINER
                 SET search_path TO 'pg_catalog', 'pg_temp'
                 AS $_$
             DECLARE
                 selected record;
             BEGIN
                 -- Lock order is shared by capture and final release: user, organization,
                 -- membership, environment, selected project, then per-tenant scope locks.
                 -- SHARE (not KEY SHARE) fences non-key revocation/state changes.
                 PERFORM u.id FROM public.users AS u WHERE u.id = $2 FOR SHARE;
                 IF NOT FOUND THEN RETURN false; END IF;
                 PERFORM o.id FROM public.organizations AS o
                     WHERE o.id = $3 AND o.deletion_state = 'active' FOR SHARE;
                 IF NOT FOUND THEN RETURN false; END IF;
                 PERFORM m.id FROM public.org_members AS m
                     WHERE m.org_id = $3 AND m.user_id = $2 AND m.role <> '' FOR SHARE;
                 IF NOT FOUND THEN RETURN false; END IF;
                 PERFORM e.id FROM public.environments AS e
                     WHERE e.id = $1 AND e.created_by = $2 AND e.org_id = $3
                       AND e.type = 'sandbox' AND e.state = 'running' AND e.desired_state = 'started'
                       AND e.deletion_requested_at IS NULL AND e.environment_operation_generation > 0
                     FOR SHARE;
                 IF NOT FOUND THEN RETURN false; END IF;
                 SELECT * INTO selected FROM public.codewire_platform_projection_metadata($1);
                 IF NOT FOUND OR NOT selected.selection_valid THEN RETURN false; END IF;
                 PERFORM s.environment_id FROM public.sandbox_environment_backend AS s
                     WHERE s.environment_id = $1 FOR SHARE;
                 IF NOT FOUND THEN RETURN false; END IF;
                 PERFORM b.environment_id FROM public.platform_environment_access_bindings AS b
                     WHERE b.environment_id = $1 FOR SHARE;
                 PERFORM p.id FROM public.platform_access_profiles AS p
                     JOIN public.platform_environment_access_bindings AS b ON b.profile_id = p.id
                     WHERE b.environment_id = $1 FOR SHARE OF p;
                 IF $4 IS NULL THEN
                     IF selected.project_reference IS NOT NULL THEN RETURN false; END IF;
                 ELSE
                     IF selected.project_reference IS DISTINCT FROM 'platform:id:' || $4 THEN RETURN false; END IF;
                     PERFORM p.id FROM public.secret_projects AS p WHERE p.id = $4 AND p.org_id = $3 FOR SHARE;
                     IF NOT FOUND THEN RETURN false; END IF;
                 END IF;
                 RETURN true;
             END;
             $_$;
             CREATE OR REPLACE FUNCTION public.codewire_platform_lock_owner_source_authority(user_id text, organization_id text, project_id text)
                 RETURNS boolean
                 LANGUAGE plpgsql SECURITY DEFINER
                 SET search_path TO 'pg_catalog', 'pg_temp'
                 AS $_$
             BEGIN
                 -- SHARE also fences non-key changes to membership and deletion state.
                 -- Preserve the owner-first order after the original OAuth authority fence.
                 PERFORM u.id FROM public.users AS u WHERE u.id = $1 FOR SHARE;
                 IF NOT FOUND THEN RETURN false; END IF;

                 PERFORM o.id FROM public.organizations AS o
                     WHERE o.id = $2 AND o.deletion_state = 'active' FOR SHARE;
                 IF NOT FOUND THEN RETURN false; END IF;

                 PERFORM m.id FROM public.org_members AS m
                     WHERE m.org_id = $2 AND m.user_id = $1 AND m.role <> '' FOR SHARE;
                 IF NOT FOUND THEN RETURN false; END IF;

                 -- NULL means no selected project, never a wildcard project selection.
                 IF $3 IS NOT NULL THEN
                     PERFORM p.id FROM public.secret_projects AS p
                         WHERE p.id = $3 AND p.org_id = $2 FOR SHARE;
                     IF NOT FOUND THEN RETURN false; END IF;
                 END IF;
                 RETURN true;
             END;
             $_$;",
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
