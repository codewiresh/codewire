//! Host credential-bridge admission and projection-lock upgrades (0110, 0119,
//! #3609 slice 3b).

use super::*;

async fn fingerprint(pool: &PgPool) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(include_str!(
        "../../../tests/data/application_schema_fingerprint.sql"
    ))
    .fetch_one(pool)
    .await?)
}

async fn prosrc_hashes(pool: &PgPool) -> anyhow::Result<(String, String)> {
    let lock_owner: String = sqlx::query_scalar(
        "SELECT encode(pg_catalog.sha256(convert_to(p.prosrc,'UTF8')),'hex') \
           FROM pg_catalog.pg_proc p \
          WHERE p.oid = pg_catalog.to_regprocedure('public.codewire_platform_lock_owner(text,text)')",
    )
    .fetch_one(pool)
    .await?;
    let lock_proj: String = sqlx::query_scalar(
        "SELECT encode(pg_catalog.sha256(convert_to(p.prosrc,'UTF8')),'hex') \
           FROM pg_catalog.pg_proc p \
          WHERE p.oid = pg_catalog.to_regprocedure('public.codewire_platform_lock_projection_authority(text,text,text,text)')",
    )
    .fetch_one(pool)
    .await?;
    Ok((lock_owner, lock_proj))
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

const RESTORE_0074_LOCK_PROJECTION_AUTHORITY: &str = r#"
CREATE OR REPLACE FUNCTION public.codewire_platform_lock_projection_authority(
    environment_id text,
    creator_id text,
    organization_id text,
    project_id text
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    selected record;
    parts text[];
BEGIN
    -- Lock order is shared by capture and final release: user, organization,
    -- membership, environment, selected project, selected project environment,
    -- then per-tenant scope locks.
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
    ELSIF strpos($4, '/') > 0 THEN
        parts := string_to_array($4, '/');
        IF array_length(parts, 1) IS DISTINCT FROM 2 OR parts[1] = '' OR parts[2] = '' THEN
            RETURN false;
        END IF;
        IF selected.project_reference IS DISTINCT FROM
            ('platform:id:' || parts[1] || '/platform:id:' || parts[2])
        THEN
            RETURN false;
        END IF;
        PERFORM p.id FROM public.secret_projects AS p
            WHERE p.id = parts[1] AND p.org_id = $3 FOR SHARE;
        IF NOT FOUND THEN RETURN false; END IF;
        PERFORM pe.id FROM public.secret_project_environments AS pe
            WHERE pe.id = parts[2] AND pe.secret_project_id = parts[1] AND pe.org_id = $3
            FOR SHARE;
        IF NOT FOUND THEN RETURN false; END IF;
    ELSE
        IF selected.project_reference IS DISTINCT FROM 'platform:id:' || $4 THEN RETURN false; END IF;
        PERFORM p.id FROM public.secret_projects AS p WHERE p.id = $4 AND p.org_id = $3 FOR SHARE;
        IF NOT FOUND THEN RETURN false; END IF;
    END IF;
    RETURN true;
END;
$_$;
"#;

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn host_environment_platform_lock_owner_admits_only_live_providing_cap4_hosts()
-> anyhow::Result<()> {
    let admin_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL is required for migration tests")?;
    let test_db = TestDatabase::create(&admin_url).await?;
    let result = async {
        ensure_schema(&test_db.url).await?;
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&test_db.url)
            .await?;

        let env_id = "11111111-1111-4111-8111-111111111111";
        let host_id = "22222222-2222-4222-8222-222222222222";
        sqlx::query("INSERT INTO users (id, email) VALUES ('h-user', 'h@example.test')")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) \
             VALUES ('h-org', 'Host Org', 'host-org', 'h-user')",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) \
             VALUES ('h-mem', 'h-org', 'h-user', 'owner')",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO hosts \
                (id, org_id, owner_user_id, name, platform, capability_version, public_key, provide, max_vms) \
             VALUES ($1, 'h-org', 'h-user', 'build-box', 'linux-x86_64-kvm', 4, $2, TRUE, 4)",
        )
        .bind(host_id)
        .bind([7u8; 32].as_slice())
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO environments \
                (id, org_id, name, type, state, desired_state, created_by, runtime_backend, host_id, \
                 environment_operation_generation, project_spec) \
             VALUES ($1, 'h-org', 'app', 'sandbox', 'running', 'started', 'h-user', 'host', $2, 2, \
                     '{\"repositories\":[{\"source\":\"https://github.com/org/repo\"}]}'::jsonb)",
        )
        .bind(env_id)
        .bind(host_id)
        .execute(&pool)
        .await?;

        let admit = |arg: String| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, bool>(
                    "SELECT public.codewire_platform_lock_owner('host_environment:admit', $1)",
                )
                .bind(arg)
                .fetch_one(&pool)
                .await
            }
        };

        anyhow::ensure!(admit(format!("{env_id}|{host_id}|2")).await?);
        anyhow::ensure!(!admit(format!("{env_id}|{host_id}|1")).await?);
        anyhow::ensure!(!admit(format!("{env_id}|{host_id}|0")).await?);
        anyhow::ensure!(!admit(format!("{env_id}|{host_id}|2|extra")).await?);

        let managed_github: bool = sqlx::query_scalar(
            "SELECT public.codewire_platform_lock_owner('host_environment:managed_github', $1)",
        )
        .bind(env_id)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(managed_github);

        // Capability < 4 is refused.
        sqlx::query("UPDATE hosts SET capability_version = 3 WHERE id = $1")
            .bind(host_id)
            .execute(&pool)
            .await?;
        anyhow::ensure!(!admit(format!("{env_id}|{host_id}|2")).await?);

        // Restoring capability 4, then revoking the host refuses immediately.
        sqlx::query("UPDATE hosts SET capability_version = 4, revoked_at = NOW() WHERE id = $1")
            .bind(host_id)
            .execute(&pool)
            .await?;
        anyhow::ensure!(!admit(format!("{env_id}|{host_id}|2")).await?);

        Ok(())
    }
    .await;
    test_db.drop().await?;
    result
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn host_credential_bridge_starting_and_projection_authority_upgrade_and_roll_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = sqlx::PgConnection::connect(&db.url).await?;
        through(118).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&db.url)
            .await?;

        let host_env = "11111111-1111-4111-8111-111111111111";
        let pod_env = "33333333-3333-4333-8333-333333333333";
        let host_id = "22222222-2222-4222-8222-222222222222";
        sqlx::raw_sql(
            "INSERT INTO users (id, email) VALUES ('h-user', 'h@example.test'); \
             INSERT INTO organizations (id, name, slug, created_by) \
               VALUES ('h-org', 'Host Org', 'host-org', 'h-user'); \
             INSERT INTO org_members (id, org_id, user_id, role) \
               VALUES ('h-mem', 'h-org', 'h-user', 'owner');",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO hosts \
                (id, org_id, owner_user_id, name, platform, capability_version, public_key, provide, max_vms) \
             VALUES ($1, 'h-org', 'h-user', 'build-box', 'linux-x86_64-kvm', 4, $2, TRUE, 4)",
        )
        .bind(host_id)
        .bind([7u8; 32].as_slice())
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO environments \
                (id, org_id, name, type, state, desired_state, created_by, runtime_backend, host_id, \
                 environment_operation_generation, project_spec) \
             VALUES \
                ($1, 'h-org', 'host-app', 'sandbox', 'creating', 'started', 'h-user', 'host', $2, 1, \
                 '{\"schema_version\":1,\"working_directory\":\"/workspace\",\"secrets\":{\"user\":\"platform\"}}'::jsonb), \
                ($3, 'h-org', 'pod-app', 'sandbox', 'running', 'started', 'h-user', 'kubernetes', NULL, 1, \
                 '{\"schema_version\":1,\"working_directory\":\"/workspace\",\"secrets\":{\"user\":\"platform\"}}'::jsonb)",
        )
        .bind(host_env)
        .bind(host_id)
        .bind(pod_env)
        .execute(&pool)
        .await?;

        let previous = fingerprint(&pool).await?;
        let previous_prosrc = prosrc_hashes(&pool).await?;

        let admit = |env: &str| {
            let pool = pool.clone();
            let arg = format!("{env}|{host_id}|1");
            async move {
                sqlx::query_scalar::<_, bool>(
                    "SELECT public.codewire_platform_lock_owner('host_environment:admit', $1)",
                )
                .bind(arg)
                .fetch_one(&pool)
                .await
            }
        };
        let lock_proj = |env: &str| {
            let pool = pool.clone();
            let env = env.to_owned();
            async move {
                sqlx::query_scalar::<_, bool>(
                    "SELECT public.codewire_platform_lock_projection_authority($1, 'h-user', 'h-org', NULL)",
                )
                .bind(env)
                .fetch_one(&pool)
                .await
            }
        };

        // Pre-0119 behavior: creating host env is refused by admit, and even a
        // running host env without sandbox_environment_backend is refused by
        // codewire_platform_lock_projection_authority.
        anyhow::ensure!(!admit(host_env).await?);
        sqlx::query("UPDATE environments SET state = 'running' WHERE id = $1")
            .bind(host_env)
            .execute(&pool)
            .await?;
        anyhow::ensure!(!lock_proj(host_env).await?);

        // Apply 0119: preserves exact function signatures/ACLs while updating prosrc.
        through(119).run(&pool).await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "0119 preserves function signatures, attributes, and ACLs"
        );
        let updated_prosrc = prosrc_hashes(&pool).await?;
        anyhow::ensure!(
            updated_prosrc.0 != previous_prosrc.0 && updated_prosrc.1 != previous_prosrc.1,
            "0119 updates both helper definitions"
        );

        // Host-placed Sandbox (no sandbox_environment_backend row) is admitted
        // across creating, starting, and running while desired_state='started'.
        for allowed in ["creating", "starting", "running"] {
            sqlx::query(
                "UPDATE environments SET state = $2, desired_state = 'started', deletion_requested_at = NULL WHERE id = $1",
            )
            .bind(host_env)
            .bind(allowed)
            .execute(&pool)
            .await?;
            anyhow::ensure!(admit(host_env).await?, "admit {allowed}");
            anyhow::ensure!(lock_proj(host_env).await?, "lock_proj {allowed}");
        }

        // Stopping, stopped, error, destroying, destroyed, desired_state='stopped',
        // and deletion_requested_at IS NOT NULL all fail closed immediately.
        for refused in ["stopping", "stopped", "error", "destroying", "destroyed"] {
            sqlx::query("UPDATE environments SET state = $2 WHERE id = $1")
                .bind(host_env)
                .bind(refused)
                .execute(&pool)
                .await?;
            anyhow::ensure!(!admit(host_env).await?, "refuse admit {refused}");
            anyhow::ensure!(!lock_proj(host_env).await?, "refuse lock_proj {refused}");
        }
        sqlx::query(
            "UPDATE environments SET state = 'running', desired_state = 'stopped' WHERE id = $1",
        )
        .bind(host_env)
        .execute(&pool)
        .await?;
        anyhow::ensure!(!admit(host_env).await?);
        anyhow::ensure!(!lock_proj(host_env).await?);

        sqlx::query(
            "UPDATE environments SET state = 'running', desired_state = 'started', deletion_requested_at = NOW() WHERE id = $1",
        )
        .bind(host_env)
        .execute(&pool)
        .await?;
        anyhow::ensure!(!admit(host_env).await?);
        anyhow::ensure!(!lock_proj(host_env).await?);

        // Hosted Kubernetes Sandboxes retain strict running-only + backend-row checks.
        anyhow::ensure!(
            !lock_proj(pod_env).await?,
            "kubernetes sandbox without sandbox_environment_backend must be refused"
        );
        sqlx::query(
            "INSERT INTO sandbox_environment_backend (environment_id, namespace, sandbox_claim_name) \
             VALUES ($1, 'sandboxes', 'claim-pod-app')",
        )
        .bind(pod_env)
        .execute(&pool)
        .await?;
        anyhow::ensure!(lock_proj(pod_env).await?);
        for non_running in ["creating", "starting", "stopping", "stopped"] {
            sqlx::query("UPDATE environments SET state = $2 WHERE id = $1")
                .bind(pod_env)
                .bind(non_running)
                .execute(&pool)
                .await?;
            anyhow::ensure!(
                !lock_proj(pod_env).await?,
                "kubernetes sandbox in {non_running} must remain refused"
            );
        }

        // Rollback proof: restoring 0110 lock_owner and 0074 lock_projection_authority
        // restores the exact 0118 fingerprint.
        sqlx::raw_sql(include_str!(
            "../../../migrations/0110_host_credential_bridge_admission.sql"
        ))
        .execute(&pool)
        .await?;
        sqlx::raw_sql(RESTORE_0074_LOCK_PROJECTION_AUTHORITY)
            .execute(&pool)
            .await?;
        anyhow::ensure!(fingerprint(&pool).await? == previous);
        anyhow::ensure!(prosrc_hashes(&pool).await? == previous_prosrc);
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
