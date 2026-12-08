//! Disposable-PostgreSQL proof of which environments the stuck-state sweep
//! reconciles (#3384): every one not in its desired state and quiet for the
//! window, a running Sandbox whose desired state is `started` included, since
//! the sweep is what recovers its stale bootstrap. Its trigger says so (#5913).

use anyhow::{Result, ensure};
use serde_json::to_value;

use crate::test_database_support::TestDatabase;
use crate::worker::loops::stuck_environment_ids;

const CREATOR: &str = "stuck-creator";
const ORGANIZATION: &str = "stuck-organization";
const PRESET: &str = "stuck-preset";

/// (id, state, desired state, the reason the sweep takes it with, if it does)
const CASES: [(&str, &str, &str, Option<&str>); 6] = [
    (
        "1b7e0c52-6a1d-4f0e-9d3a-000000000001",
        "running",
        "started",
        Some("running bootstrap check"),
    ),
    (
        "1b7e0c52-6a1d-4f0e-9d3a-000000000002",
        "stopped",
        "stopped",
        None,
    ),
    (
        "1b7e0c52-6a1d-4f0e-9d3a-000000000003",
        "running",
        "stopped",
        Some("stuck-state recovery"),
    ),
    (
        "1b7e0c52-6a1d-4f0e-9d3a-000000000004",
        "stopped",
        "started",
        Some("stuck-state recovery"),
    ),
    (
        "1b7e0c52-6a1d-4f0e-9d3a-000000000005",
        "error",
        "started",
        Some("stuck-state recovery"),
    ),
    (
        "1b7e0c52-6a1d-4f0e-9d3a-000000000006",
        "creating",
        "started",
        Some("stuck-state recovery"),
    ),
];

async fn seed(db: &TestDatabase) -> Result<()> {
    db.user(CREATOR).await?;
    db.organization(ORGANIZATION).await?;
    let project = to_value(codewire_project::ProjectSpec::default())?;
    sqlx::query(
        "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
         VALUES ($1,$2,'Stuck','stuck',$3)",
    )
    .bind(PRESET)
    .bind(ORGANIZATION)
    .bind(&project)
    .execute(&db.pool)
    .await?;
    for (id, state, desired_state, _) in CASES {
        // Quiet for ten minutes, past the five-minute recovery window.
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,type,preset_id,state,desired_state,\
             project_spec,state_changed_at) \
             VALUES ($1,$2,$3,'sandbox',$4,$5,$6,$7,NOW() - interval '10 minutes')",
        )
        .bind(id)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(PRESET)
        .bind(state)
        .bind(desired_state)
        .bind(&project)
        .execute(&db.pool)
        .await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_every_quiet_mismatch_is_swept_a_running_sandbox_included() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let swept = stuck_environment_ids(&db.pool).await?;
        for (id, state, desired_state, expected) in CASES {
            let reason = swept
                .iter()
                .find(|(swept, _)| swept == id)
                .map(|(_, reason)| *reason);
            ensure!(
                reason == expected,
                "{state} with desired {desired_state}: swept with {reason:?}, expected {expected:?}"
            );
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_recent_change_is_not_swept() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        sqlx::query("UPDATE environments SET state_changed_at = NOW()")
            .execute(&db.pool)
            .await?;
        let swept = stuck_environment_ids(&db.pool).await?;
        ensure!(swept.is_empty(), "swept within the window: {swept:?}");
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A suspended running Sandbox's bootstrap check waits for its wake: its SSH
/// login would wake the VM (#5529, `docs/dev/IDLE-STOP.md`, "Calls that must
/// not wake a suspended Sandbox"). A stop of one, and a mark left on one in
/// error, are still swept.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_suspended_running_sandbox_is_not_swept_for_its_bootstrap_check() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        sqlx::query("UPDATE environments SET suspended_at = NOW() - interval '6 minutes'")
            .execute(&db.pool)
            .await?;
        let swept = stuck_environment_ids(&db.pool).await?;
        for (id, state, desired_state, expected) in CASES {
            let expected = expected.filter(|_| !(state == "running" && desired_state == "started"));
            let reason = swept
                .iter()
                .find(|(swept, _)| swept == id)
                .map(|(_, reason)| *reason);
            ensure!(
                reason == expected,
                "suspended {state} with desired {desired_state}: swept with {reason:?}, expected {expected:?}"
            );
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A pending target Sandbox whose ephemeral live fork capture (`cw-fork-*`) is
/// still `'capturing'` must not be swept into premature `Action::Create` after
/// the 5-minute stuck-state window (#6819).
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_an_ephemeral_fork_waiting_on_capture_is_not_swept() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed(&db).await?;
        let source_id = CASES[0].0;
        let target_id = "1b7e0c52-6a1d-4f0e-9d3a-000000000099";
        let project = to_value(codewire_project::ProjectSpec::default())?;
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,type,preset_id,state,desired_state,\
             project_spec,state_changed_at) \
             VALUES ($1,$2,$3,'sandbox',$4,'pending','started',$5,NOW() - interval '10 minutes')",
        )
        .bind(target_id)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(PRESET)
        .bind(&project)
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "INSERT INTO environment_fork_captures(org_id,source_environment_id,\
             target_environment_id,created_by,state) \
             VALUES ($1,$2,$3,$4,'capturing')",
        )
        .bind(ORGANIZATION)
        .bind(source_id)
        .bind(target_id)
        .bind(CREATOR)
        .execute(&db.pool)
        .await?;

        let swept = stuck_environment_ids(&db.pool).await?;
        ensure!(
            !swept.iter().any(|(id, _)| id == target_id),
            "pending target waiting on capturing fork must not be swept: {swept:?}"
        );

        // Once the fork capture turns ready, the target becomes eligible for
        // stuck-state recovery if its create signal was lost.
        sqlx::query(
            "UPDATE environment_fork_captures SET state = 'ready' WHERE target_environment_id = $1",
        )
        .bind(target_id)
        .execute(&db.pool)
        .await?;
        let swept = stuck_environment_ids(&db.pool).await?;
        ensure!(
            swept.iter().any(|(id, _)| id == target_id),
            "pending target with ready fork capture should be swept: {swept:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}
