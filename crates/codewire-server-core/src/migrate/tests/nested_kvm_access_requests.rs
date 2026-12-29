//! Nested KVM access requests and per-sandbox opt-in (0175): upgrading from
//! 0174 defaults `environments.nested_kvm` to `false`, enforces one pending
//! request per organization and status/reason bounds on
//! `nested_kvm_access_requests`, and rollback restores the exact 0174 schema
//! fingerprint.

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
async fn nested_kvm_access_requests_upgrade_constraints_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let mut connection = PgConnection::connect(&db.url).await?;
        through(174).run(&mut connection).await?;
        connection.close().await?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url)
            .await?;
        seed_platform_credential_owners(&pool).await?;
        let previous = fingerprint(&pool).await?;

        through(175).run(&pool).await?;
        anyhow::ensure!(fingerprint(&pool).await? != previous);

        // Blank reason and invalid status must be refused.
        let blank_err = sqlx::query(
            "INSERT INTO nested_kvm_access_requests (org_id, requester_user_id, reason) \
             VALUES ('credential-org-a', 'credential-user-a', '   ')",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(blank_err.is_err(), "blank reason must be refused");

        let bad_status_err = sqlx::query(
            "INSERT INTO nested_kvm_access_requests (org_id, requester_user_id, reason, status) \
             VALUES ('credential-org-a', 'credential-user-a', 'KVM workload', 'unknown')",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(bad_status_err.is_err(), "invalid status must be refused");

        // At most one pending request per org.
        sqlx::query(
            "INSERT INTO nested_kvm_access_requests (id, org_id, requester_user_id, reason) \
             VALUES ('req-1', 'credential-org-a', 'credential-user-a', 'Run nested microVM tests')",
        )
        .execute(&pool)
        .await?;
        let dup_err = sqlx::query(
            "INSERT INTO nested_kvm_access_requests (id, org_id, requester_user_id, reason) \
             VALUES ('req-2', 'credential-org-a', 'credential-user-a', 'Duplicate pending')",
        )
        .execute(&pool)
        .await;
        anyhow::ensure!(dup_err.is_err(), "duplicate pending request must be refused");

        // Once resolved, another pending request is permitted.
        sqlx::query(
            "UPDATE nested_kvm_access_requests \
                SET status = 'denied', reviewer_user_id = 'credential-user-a', \
                    review_note = 'Need more detail', reviewed_at = now(), updated_at = now() \
              WHERE id = 'req-1'",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "INSERT INTO nested_kvm_access_requests (id, org_id, requester_user_id, reason) \
             VALUES ('req-2', 'credential-org-a', 'credential-user-a', 'Second request with details')",
        )
        .execute(&pool)
        .await?;

        // Rollback restores the exact 0174 schema fingerprint.
        sqlx::raw_sql(
            "DROP TABLE IF EXISTS public.nested_kvm_access_requests; \
             ALTER TABLE public.environments DROP COLUMN nested_kvm;",
        )
        .execute(&pool)
        .await?;
        anyhow::ensure!(
            fingerprint(&pool).await? == previous,
            "rollback must restore exact 0174 schema fingerprint"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    result.and(db.drop().await)
}
