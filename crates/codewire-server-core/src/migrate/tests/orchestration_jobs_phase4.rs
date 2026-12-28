//! D3B Phase 4 orchestration_jobs kinds (0174, #8840): upgrading from 0173
//! widens `orchestration_jobs_kind_check` to accept resize, retry_setup,
//! restart_sources, organization/account deletion, and billing teardown kinds,
//! continues to reject unknown kinds, and rollback restores the exact 0173
//! schema fingerprint.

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

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn orchestration_jobs_phase4_kinds_upgrade_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(173).run(&mut connection).await?;
        connection.close().await?;

        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        let previous = fingerprint(&pool).await?;

        through(174).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        let phase4_kinds = [
            "environment_resize",
            "retry_setup",
            "restart_sources",
            "organization_deletion",
            "account_deletion",
            "org_billing_teardown",
            "account_stripe_cleanup",
            "account_deleted_mail",
        ];
        for (idx, kind) in phase4_kinds.iter().enumerate() {
            sqlx::query(
                "INSERT INTO public.orchestration_jobs (id, kind, subject_id, step)
                 VALUES ($1, $2, $3, 'execute')",
            )
            .bind(format!("p4-job-{idx}"))
            .bind(kind)
            .bind(format!("subj-{idx}"))
            .execute(&pool)
            .await?;
        }

        // Unknown kinds must still be rejected.
        let bad_kind = sqlx::query(
            "INSERT INTO public.orchestration_jobs (id, kind, subject_id, step)
             VALUES ('p4-job-bad', 'still_unknown_kind', 'subj-bad', 'execute')",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(bad_kind.is_err(), "unknown job kind must be refused");

        // Documented rollback restores exact 0173 schema fingerprint.
        sqlx::raw_sql(
            "DELETE FROM public.orchestration_jobs
              WHERE kind IN (
                  'environment_resize',
                  'retry_setup',
                  'restart_sources',
                  'organization_deletion',
                  'account_deletion',
                  'org_billing_teardown',
                  'account_stripe_cleanup',
                  'account_deleted_mail'
              );
             ALTER TABLE public.orchestration_jobs
                 DROP CONSTRAINT orchestration_jobs_kind_check,
                 ADD CONSTRAINT orchestration_jobs_kind_check
                     CHECK (kind = ANY (ARRAY[
                         'snapshot_capture'::text,
                         'snapshot_delete'::text,
                         'checkpoint_capture'::text,
                         'checkpoint_delete'::text,
                         'fork_capture'::text,
                         'fork_delete'::text,
                         'checkpoint_restore'::text,
                         'live_migration'::text,
                         'r2_hibernate'::text,
                         'r2_uffd_wake'::text,
                         'cold_oci_pull'::text,
                         'node_drain'::text,
                         'destroy_gc'::text,
                         'sev_snp_boot'::text
                     ]));",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0173 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
