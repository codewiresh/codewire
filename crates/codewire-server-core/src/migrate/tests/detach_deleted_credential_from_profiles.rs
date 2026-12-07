//! Automatic profile detach on credential deletion (0098, #7263): upgrading
//! from 0097 installs a SECURITY DEFINER BEFORE DELETE trigger on
//! `platform_credentials` and extends `codewire_platform_lock_owner` to pre-lock
//! same-owner profiles in `id` order. Unbound profiles advance to a new revision
//! without the deleted credential (including multi-slot profiles), current or
//! earlier-revision Sandbox bindings refuse deletion without mutating other
//! profiles, user and organization cascades stay clean, and rollback restores
//! the exact 0097 schema fingerprint and 0001 lock helper body.

use super::*;

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct FunctionSecurityRow {
    prosecdef: bool,
    public_exec: bool,
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct ProfileRevisionRow {
    id: String,
    current_revision: i64,
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct ProfileEntryRow {
    capability_slot: String,
    credential_id: String,
}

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

async fn trigger_exists(pool: &PgPool) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS ( \
           SELECT 1 FROM pg_catalog.pg_trigger t \
           JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid \
           WHERE c.relname = 'platform_credentials' \
             AND t.tgname = 'codewire_detach_deleted_credential_from_profiles' \
             AND NOT t.tgisinternal \
         )",
    )
    .fetch_one(pool)
    .await?)
}

async fn assert_private_secdef(pool: &PgPool, proname: &str) -> anyhow::Result<()> {
    let row: FunctionSecurityRow = sqlx::query_as(
        "SELECT p.prosecdef, \
                pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec \
         FROM pg_catalog.pg_proc AS p \
         JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'public' AND p.proname = $1",
    )
    .bind(proname)
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(row.prosecdef && !row.public_exec, "{proname}: {row:?}");
    Ok(())
}

async fn assert_delete_refused_fk(pool: &PgPool, credential_id: &str) -> anyhow::Result<()> {
    let refused = sqlx::query("DELETE FROM public.platform_credentials WHERE id = $1")
        .bind(credential_id)
        .execute(pool)
        .await
        .expect_err("bound credential delete must be refused");
    anyhow::ensure!(
        refused
            .as_database_error()
            .and_then(|err| err.code())
            .as_deref()
            == Some("23503"),
        "unexpected error for {credential_id}: {refused}"
    );
    Ok(())
}

async fn assert_user_detach_and_binding_refusals(pool: &PgPool) -> anyhow::Result<()> {
    // Seed credentials and two profiles: `prof-a` selects `cred-del` in two
    // slots plus `cred-keep` (testing multi-slot detach), while `prof-b` selects
    // `cred-del` and `cred-hist`.
    sqlx::raw_sql(
        "INSERT INTO public.platform_credentials \
           (id, user_id, provider, authentication_kind, display_name, status, \
            revocation_generation, material_generation) \
         VALUES \
           ('cred-del', 'credential-user-a', 'openai', 'api_key', 'Del', 'revoked', 2, 1), \
           ('cred-keep', 'credential-user-a', 'anthropic', 'api_key', 'Keep', 'active', 1, 1), \
           ('cred-hist', 'credential-user-a', 'openai', 'api_key', 'Hist', 'revoked', 2, 1); \
         INSERT INTO public.platform_access_profiles \
           (id, user_id, name, current_revision) \
         VALUES \
           ('prof-a', 'credential-user-a', 'default', 1), \
           ('prof-b', 'credential-user-a', 'work', 1); \
         INSERT INTO public.platform_access_profile_revisions (profile_id, revision) \
         VALUES ('prof-a', 1), ('prof-b', 1); \
         INSERT INTO public.platform_access_profile_entries \
           (profile_id, revision, capability_slot, credential_id) \
         VALUES \
           ('prof-a', 1, 'openai', 'cred-del'), \
           ('prof-a', 1, 'codex', 'cred-del'), \
           ('prof-a', 1, 'anthropic', 'cred-keep'), \
           ('prof-b', 1, 'openai', 'cred-del'), \
           ('prof-b', 1, 'codex', 'cred-hist');",
    )
    .execute(pool)
    .await?;

    // Deleting `cred-del` atomically detaches both slots on `prof-a` and the
    // single slot on `prof-b` while keeping other slots and rev 1 immutable.
    sqlx::query("DELETE FROM public.platform_credentials WHERE id = 'cred-del'")
        .execute(pool)
        .await?;
    let revs: Vec<ProfileRevisionRow> = sqlx::query_as(
        "SELECT id, current_revision FROM public.platform_access_profiles \
         WHERE id IN ('prof-a', 'prof-b') ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    anyhow::ensure!(
        revs == vec![
            ProfileRevisionRow {
                id: "prof-a".into(),
                current_revision: 2,
            },
            ProfileRevisionRow {
                id: "prof-b".into(),
                current_revision: 2,
            },
        ]
    );
    let prof_a_v2: Vec<ProfileEntryRow> = sqlx::query_as(
        "SELECT capability_slot, credential_id FROM public.platform_access_profile_entries \
         WHERE profile_id = 'prof-a' AND revision = 2 ORDER BY capability_slot",
    )
    .fetch_all(pool)
    .await?;
    anyhow::ensure!(
        prof_a_v2
            == vec![ProfileEntryRow {
                capability_slot: "anthropic".into(),
                credential_id: "cred-keep".into(),
            }]
    );
    let prof_b_v2: Vec<ProfileEntryRow> = sqlx::query_as(
        "SELECT capability_slot, credential_id FROM public.platform_access_profile_entries \
         WHERE profile_id = 'prof-b' AND revision = 2 ORDER BY capability_slot",
    )
    .fetch_all(pool)
    .await?;
    anyhow::ensure!(
        prof_b_v2
            == vec![ProfileEntryRow {
                capability_slot: "codex".into(),
                credential_id: "cred-hist".into(),
            }]
    );
    let prof_a_v1: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.platform_access_profile_entries \
         WHERE profile_id = 'prof-a' AND revision = 1",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(prof_a_v1 == 3, "historical revision 1 stays immutable");

    // Bind `detach-env` to `prof-a` rev 2 (current) AND `detach-env-hist` to
    // `prof-b` rev 2, then advance `prof-b` to rev 3 without `cred-hist` while
    // adding an unbound `prof-c` selecting `cred-hist`. Deleting `cred-hist`
    // must be refused by the earlier-revision binding and must NOT advance
    // `prof-c`.
    sqlx::raw_sql(
        "INSERT INTO public.organizations (id, name, slug, created_by) \
         VALUES ('detach-org', 'Org', 'detach-org', 'credential-user-a'); \
         INSERT INTO public.environments \
           (id, org_id, name, type, state, desired_state, created_by, project_spec) \
         VALUES \
           ('detach-env', 'detach-org', 'env', 'sandbox', 'running', 'started', 'credential-user-a', \
            '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb), \
           ('detach-env-hist', 'detach-org', 'env-hist', 'sandbox', 'running', 'started', 'credential-user-a', \
            '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb); \
         INSERT INTO public.platform_environment_access_bindings \
           (environment_id, profile_id, profile_revision) \
         VALUES \
           ('detach-env', 'prof-a', 2), \
           ('detach-env-hist', 'prof-b', 2); \
         INSERT INTO public.platform_access_profile_revisions (profile_id, revision) \
         VALUES ('prof-b', 3); \
         UPDATE public.platform_access_profiles SET current_revision = 3 WHERE id = 'prof-b'; \
         INSERT INTO public.platform_access_profiles (id, user_id, name, current_revision) \
         VALUES ('prof-c', 'credential-user-a', 'unbound-hist', 1); \
         INSERT INTO public.platform_access_profile_revisions (profile_id, revision) \
         VALUES ('prof-c', 1); \
         INSERT INTO public.platform_access_profile_entries \
           (profile_id, revision, capability_slot, credential_id) \
         VALUES ('prof-c', 1, 'codex', 'cred-hist');",
    )
    .execute(pool)
    .await?;

    assert_delete_refused_fk(pool, "cred-keep").await?;
    assert_delete_refused_fk(pool, "cred-hist").await?;
    let prof_c_rev: i64 = sqlx::query_scalar(
        "SELECT current_revision FROM public.platform_access_profiles WHERE id = 'prof-c'",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(
        prof_c_rev == 1,
        "refused delete must not advance unbound profile prof-c"
    );
    Ok(())
}

async fn assert_org_detach_and_cascades(pool: &PgPool) -> anyhow::Result<()> {
    // Organization-owned profile detaches cleanly on credential delete, and
    // `DELETE FROM organizations` cascades org credentials/profiles without
    // firing a spurious detach revision.
    sqlx::raw_sql(
        "INSERT INTO public.platform_credentials \
           (id, organization_id, provider, authentication_kind, display_name, status, \
            revocation_generation, material_generation) \
         VALUES \
           ('org-cred-del', 'detach-org', 'openai', 'api_key', 'OrgDel', 'revoked', 2, 1), \
           ('org-cred-keep', 'detach-org', 'anthropic', 'api_key', 'OrgKeep', 'active', 1, 1); \
         INSERT INTO public.platform_access_profiles \
           (id, organization_id, name, current_revision) \
         VALUES ('org-prof', 'detach-org', 'team', 1); \
         INSERT INTO public.platform_access_profile_revisions (profile_id, revision) \
         VALUES ('org-prof', 1); \
         INSERT INTO public.platform_access_profile_entries \
           (profile_id, revision, capability_slot, credential_id) \
         VALUES \
           ('org-prof', 1, 'openai', 'org-cred-del'), \
           ('org-prof', 1, 'anthropic', 'org-cred-keep');",
    )
    .execute(pool)
    .await?;

    let locked_org: bool = sqlx::query_scalar(
        "SELECT public.codewire_platform_lock_owner('organization:delete_profiles', 'detach-org')",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(locked_org);

    sqlx::query("DELETE FROM public.platform_credentials WHERE id = 'org-cred-del'")
        .execute(pool)
        .await?;
    let org_rev: i64 = sqlx::query_scalar(
        "SELECT current_revision FROM public.platform_access_profiles WHERE id = 'org-prof'",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(org_rev == 2);

    // Tear down environments first (environments_org_id_fkey is RESTRICT), then
    // verify both organization and user cascades succeed cleanly.
    sqlx::query("DELETE FROM public.environments WHERE id IN ('detach-env', 'detach-env-hist')")
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM public.organizations WHERE id = 'detach-org'")
        .execute(pool)
        .await?;
    let remaining_org_creds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.platform_credentials WHERE id = 'org-cred-keep'",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(remaining_org_creds == 0);

    sqlx::query("DELETE FROM public.users WHERE id = 'credential-user-a'")
        .execute(pool)
        .await?;
    let remaining_user_creds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.platform_credentials WHERE id IN ('cred-keep', 'cred-hist')",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(remaining_user_creds == 0);
    Ok(())
}

async fn rollback_0098(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::raw_sql(
        "DROP TRIGGER codewire_detach_deleted_credential_from_profiles \
           ON public.platform_credentials; \
         DROP FUNCTION public.codewire_detach_deleted_credential_from_profiles(); \
         CREATE OR REPLACE FUNCTION public.codewire_platform_lock_owner(owner_kind text, owner_id text) RETURNS boolean \
             LANGUAGE plpgsql SECURITY DEFINER \
             SET search_path TO 'pg_catalog', 'pg_temp' \
             AS $_$ \
         BEGIN \
             IF $1 = 'user' THEN \
                 PERFORM u.id FROM public.users AS u WHERE u.id = $2 FOR SHARE; \
                 RETURN FOUND; \
             ELSIF $1 = 'organization' THEN \
                 PERFORM o.id FROM public.organizations AS o \
                 WHERE o.id = $2 AND o.deletion_state = 'active' FOR SHARE; \
                 RETURN FOUND; \
             END IF; \
             RETURN false; \
         END; \
         $_$;",
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn detach_deleted_credential_from_profiles_upgrade_enforces_and_rolls_back()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(97).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;

        let previous = fingerprint(&pool).await?;
        anyhow::ensure!(!trigger_exists(&pool).await?);

        through(98).run(&pool).await?;
        anyhow::ensure!(trigger_exists(&pool).await?);
        anyhow::ensure!(
            fingerprint(&pool).await? == ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT,
            "0098 keeps table/constraint fingerprint intact"
        );
        assert_private_secdef(&pool, "codewire_detach_deleted_credential_from_profiles").await?;
        assert_private_secdef(&pool, "codewire_platform_lock_owner").await?;

        let locked_user: bool = sqlx::query_scalar(
            "SELECT public.codewire_platform_lock_owner('user:delete_profiles', 'credential-user-a')",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(locked_user);

        assert_user_detach_and_binding_refusals(&pool).await?;
        assert_org_detach_and_cascades(&pool).await?;

        // Re-seed one user so rollback genuinely proves the 0098-added
        // `user:delete_profiles` / `user:create_profile` branches are gone
        // while `user` still returns true for a real user.
        sqlx::query(
            "INSERT INTO public.users (id, email, name) \
             VALUES ('rollback-check-user', 'rollback@example.test', 'Rollback')",
        )
        .execute(&pool)
        .await?;
        for mode in ["user:delete_profiles", "user:create_profile"] {
            let accepted_before: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner($1, 'rollback-check-user')",
            )
            .bind(mode)
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(accepted_before, "{mode} must succeed before rollback");
        }

        rollback_0098(&pool).await?;
        anyhow::ensure!(!trigger_exists(&pool).await?);
        let user_still_works: bool = sqlx::query_scalar(
            "SELECT public.codewire_platform_lock_owner('user', 'rollback-check-user')",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(user_still_works, "user mode must keep working after rollback");
        for mode in ["user:delete_profiles", "user:create_profile"] {
            let rejected_after: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner($1, 'rollback-check-user')",
            )
            .bind(mode)
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(!rejected_after, "{mode} must be rejected after rollback");
        }
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore pre-0098 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
