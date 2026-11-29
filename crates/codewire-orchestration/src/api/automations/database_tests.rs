//! Database-backed verification for organization-gated Sandbox automations
//! (#6750): organization enablement gate, cross-organization isolation,
//! preset scope enforcement, owner-only edit and manual `Run now`, scheduled
//! run admission checks (flag disabled, owner removed/suspended, quota),
//! idempotent scheduled occurrence retries, and preset snapshot semantics.

use anyhow::{Result, ensure};

use super::*;
use crate::api::admin::set_organization_automations_core;
use crate::test_database_support::TestDatabase;

#[path = "runner_database_tests.rs"]
mod runner;

fn session(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_owned(),
        org_id: None,
        is_admin: false,
        via_api_key: false,
    }
}

fn org_api_key(user_id: &str, org_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_owned(),
        org_id: Some(org_id.to_owned()),
        is_admin: false,
        via_api_key: true,
    }
}

async fn add_member(db: &TestDatabase, user_id: &str, org_id: &str, role: &str) -> Result<()> {
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING")
        .bind(user_id)
        .bind(format!("{user_id}@example.test"))
        .execute(&db.pool)
        .await?;
    sqlx::query(
        "INSERT INTO org_members (id, org_id, user_id, role) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (org_id, user_id) DO NOTHING",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .execute(&db.pool)
    .await?;
    Ok(())
}

async fn seed_org_with_unlimited_quota(db: &TestDatabase, org_id: &str) -> Result<()> {
    db.organization(org_id).await?;
    sqlx::query(
        "UPDATE organizations SET rate_card = 'unlimited', billing_plan = 'max', billing_status = 'active' \
         WHERE id = $1",
    )
    .bind(org_id)
    .execute(&db.pool)
    .await?;
    Ok(())
}

async fn seed_preset(
    db: &TestDatabase,
    preset_id: &str,
    org_id: Option<&str>,
    official: bool,
    image: &str,
) -> Result<()> {
    let spec = serde_json::json!({
        "schema_version": 1,
        "image": image,
        "working_directory": "/workspace"
    });
    sqlx::query(
        "INSERT INTO environment_presets (id, org_id, official, name, slug, project_spec) \
         VALUES ($1, $2, $3, $1, $1, $4)",
    )
    .bind(preset_id)
    .bind(org_id)
    .bind(official)
    .bind(spec)
    .execute(&db.pool)
    .await?;
    Ok(())
}

fn error_code(error: AppError) -> String {
    match error {
        AppError::Coded { code, .. } => code.to_owned(),
        other => format!("{other:?}"),
    }
}

fn sample_command_body(name: &str, preset_id: Option<&str>) -> CreateAutomationBody {
    CreateAutomationBody {
        name: name.to_owned(),
        action_kind: AutomationActionKind::Command,
        action_agent: None,
        action_input: "echo automation-smoke".to_owned(),
        preset_id: preset_id.map(str::to_owned),
        project_spec: None,
        cadence: AutomationCadence::Daily,
        weekday: None,
        local_time: "09:00".to_owned(),
        timezone: "Europe/Amsterdam".to_owned(),
    }
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn organization_gate_and_cross_organization_isolation() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let admin = "auto-gate-admin";
        let alice = "auto-gate-alice";
        let outsider = "auto-gate-outsider";
        let org_a = "auto-gate-org-a";
        let org_b = "auto-gate-org-b";

        db.user(admin).await?;
        seed_org_with_unlimited_quota(&db, org_a).await?;
        seed_org_with_unlimited_quota(&db, org_b).await?;
        add_member(&db, alice, org_a, "member").await?;
        add_member(&db, alice, org_b, "member").await?;
        db.user(outsider).await?;

        seed_preset(
            &db,
            "preset-org-a",
            Some(org_a),
            false,
            "ghcr.io/example/a:1",
        )
        .await?;
        seed_preset(
            &db,
            "preset-org-b",
            Some(org_b),
            false,
            "ghcr.io/example/b:1",
        )
        .await?;
        seed_preset(
            &db,
            "preset-official",
            None,
            true,
            "ghcr.io/example/official:1",
        )
        .await?;

        // Enable only Org A; Org B stays disabled by default.
        set_organization_automations_core(&db.pool, admin, org_a, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let alice_user = session(alice);
        let outsider_user = session(outsider);

        // Non-member receives org_not_found.
        let err = list_automations_in_pool(&db.pool, &outsider_user, org_a)
            .await
            .unwrap_err();
        ensure!(error_code(err) == "org_not_found");

        // Disabled Org B refuses listing and creation.
        let err = list_automations_in_pool(&db.pool, &alice_user, org_b)
            .await
            .unwrap_err();
        ensure!(error_code(err) == "automations_disabled");
        let err = create_automation_in_pool(
            &db.pool,
            &alice_user,
            org_b,
            sample_command_body("Nope", None),
        )
        .await
        .unwrap_err();
        ensure!(error_code(err) == "automations_disabled");

        // Creating in Org A with Org B's private preset is rejected and saves nothing.
        let err = create_automation_in_pool(
            &db.pool,
            &alice_user,
            org_a,
            sample_command_body("Cross-org preset", Some("preset-org-b")),
        )
        .await
        .unwrap_err();
        ensure!(error_code(err) == "preset_not_found");
        ensure!(
            list_automations_in_pool(&db.pool, &alice_user, org_a)
                .await?
                .is_empty()
        );

        // Creating in Org A with Org A's preset succeeds and snapshots the preset image.
        let created = create_automation_in_pool(
            &db.pool,
            &alice_user,
            org_a,
            sample_command_body("Nightly smoke", Some("preset-org-a")),
        )
        .await?;
        ensure!(created.org_id == org_a);
        ensure!(created.owner_user_id.as_deref() == Some(alice));
        ensure!(created.project_spec.image == "ghcr.io/example/a:1");
        ensure!(created.next_run_at.is_some());

        // Owner starts one manual run in Org A.
        let run = run_automation_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            &alice_user,
            org_a,
            &created.id,
        )
        .await?;
        ensure!(run.org_id == org_a);
        ensure!(run.trigger == AutomationRunTrigger::Manual);

        // Disabled Org B refuses direct access to Org A's automation and run IDs before doing work.
        for err in [
            get_automation_in_pool(&db.pool, &alice_user, org_b, &created.id)
                .await
                .unwrap_err(),
            run_automation_in_pool(
                &db.pool,
                CreditEnforcement::Off,
                &alice_user,
                org_b,
                &created.id,
            )
            .await
            .unwrap_err(),
            list_automation_runs_in_pool(&db.pool, &alice_user, org_b, &created.id)
                .await
                .unwrap_err(),
            get_automation_run_in_pool(&db.pool, &alice_user, org_b, &created.id, &run.id)
                .await
                .unwrap_err(),
        ] {
            ensure!(error_code(err) == "automations_disabled");
        }

        // Enable Org B: Org B's list is empty and direct cross-org lookups return not found.
        set_organization_automations_core(&db.pool, admin, org_b, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        ensure!(
            list_automations_in_pool(&db.pool, &alice_user, org_b)
                .await?
                .is_empty()
        );
        ensure!(
            error_code(
                get_automation_in_pool(&db.pool, &alice_user, org_b, &created.id)
                    .await
                    .unwrap_err()
            ) == "automation_not_found"
        );
        ensure!(
            error_code(
                run_automation_in_pool(
                    &db.pool,
                    CreditEnforcement::Off,
                    &alice_user,
                    org_b,
                    &created.id
                )
                .await
                .unwrap_err()
            ) == "automation_not_found"
        );
        ensure!(
            error_code(
                get_automation_run_in_pool(&db.pool, &alice_user, org_b, &created.id, &run.id)
                    .await
                    .unwrap_err()
            ) == "automation_run_not_found"
        );

        // Org-scoped API key bound to Org A cannot access Org B even when both are enabled.
        let key_a = org_api_key(alice, org_a);
        ensure!(
            list_automations_in_pool(&db.pool, &key_a, org_a)
                .await?
                .len()
                == 1
        );
        ensure!(
            error_code(
                list_automations_in_pool(&db.pool, &key_a, org_b)
                    .await
                    .unwrap_err()
            ) == "org_not_found"
        );

        // Org A's automation and single run remain intact.
        let runs = list_automation_runs_in_pool(&db.pool, &alice_user, org_a, &created.id).await?;
        ensure!(runs.len() == 1);
        ensure!(runs[0].id == run.id);

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn owner_only_edit_and_manual_run_and_preset_snapshot_semantics() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let admin = "auto-owner-global-admin";
        let owner = "auto-owner-alice";
        let peer_admin = "auto-owner-bob";
        let org = "auto-owner-org";

        db.user(admin).await?;
        seed_org_with_unlimited_quota(&db, org).await?;
        add_member(&db, owner, org, "member").await?;
        add_member(&db, peer_admin, org, "admin").await?;
        seed_preset(&db, "preset-snap", Some(org), false, "ghcr.io/example/v1:1").await?;

        set_organization_automations_core(&db.pool, admin, org, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let owner_user = session(owner);
        let peer_user = session(peer_admin);

        let created = create_automation_in_pool(
            &db.pool,
            &owner_user,
            org,
            sample_command_body("Owner job", Some("preset-snap")),
        )
        .await?;

        // Another member (even an org admin) cannot edit or manually run the owner's automation.
        let edit_err = update_automation_in_pool(
            &db.pool,
            &peer_user,
            org,
            &created.id,
            UpdateAutomationBody {
                action_input: Some("echo hijacked".to_owned()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        ensure!(error_code(edit_err) == "forbidden");

        let run_err = run_automation_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            &peer_user,
            org,
            &created.id,
        )
        .await
        .unwrap_err();
        ensure!(error_code(run_err) == "forbidden");

        // Verify definition and run count stayed untouched.
        let unchanged = get_automation_in_pool(&db.pool, &peer_user, org, &created.id).await?;
        ensure!(unchanged.action_input == "echo automation-smoke");
        ensure!(
            list_automation_runs_in_pool(&db.pool, &peer_user, org, &created.id)
                .await?
                .is_empty()
        );

        // Mutating the preset does NOT change the automation's saved Sandbox settings
        // until the owner explicitly applies the current preset.
        sqlx::query(
            "UPDATE environment_presets \
             SET project_spec = '{\"schema_version\":1,\"image\":\"ghcr.io/example/v2:2\",\"working_directory\":\"/workspace\"}'::jsonb \
             WHERE id = 'preset-snap'",
        )
        .execute(&db.pool)
        .await?;

        let edited = update_automation_in_pool(
            &db.pool,
            &owner_user,
            org,
            &created.id,
            UpdateAutomationBody {
                name: Some("Owner job v2".to_owned()),
                ..Default::default()
            },
        )
        .await?;
        ensure!(edited.name == "Owner job v2");
        ensure!(edited.project_spec.image == "ghcr.io/example/v1:1");

        let applied = update_automation_in_pool(
            &db.pool,
            &owner_user,
            org,
            &created.id,
            UpdateAutomationBody {
                apply_preset: true,
                ..Default::default()
            },
        )
        .await?;
        ensure!(applied.project_spec.image == "ghcr.io/example/v2:2");

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn run_admission_blocks_disabled_org_departed_or_suspended_owner_and_deduplicates_retries()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let admin = "auto-admit-admin";
        let owner = "auto-admit-owner";
        let org = "auto-admit-org";

        db.user(admin).await?;
        seed_org_with_unlimited_quota(&db, org).await?;
        add_member(&db, owner, org, "member").await?;
        set_organization_automations_core(&db.pool, admin, org, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let owner_user = session(owner);
        let created = create_automation_in_pool(
            &db.pool,
            &owner_user,
            org,
            sample_command_body("Scheduled job", None),
        )
        .await?;

        // 1. Disable organization: both manual Run now and queued scheduled tick are refused.
        set_organization_automations_core(&db.pool, admin, org, false)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let manual_err = run_automation_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            &owner_user,
            org,
            &created.id,
        )
        .await
        .unwrap_err();
        ensure!(error_code(manual_err) == "automations_disabled");

        let scheduled_err = admit_automation_run_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            org,
            &created.id,
            AutomationRunTrigger::Scheduled,
            Some("occ-disabled-1"),
            None,
        )
        .await
        .unwrap_err();
        ensure!(error_code(scheduled_err) == "automations_disabled");

        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM automation_runs WHERE automation_id = $1")
                .bind(&created.id)
                .fetch_one(&db.pool)
                .await?;
        ensure!(count == 0, "blocked occurrences must create zero runs");

        // 2. Re-enable organization: one regular scheduled occurrence succeeds, and
        //    retrying the same occurrence key returns the exact same run ID.
        set_organization_automations_core(&db.pool, admin, org, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let first = admit_automation_run_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            org,
            &created.id,
            AutomationRunTrigger::Scheduled,
            Some("occ-enabled-1"),
            None,
        )
        .await?;
        ensure!(first.trigger == AutomationRunTrigger::Scheduled);

        let retry = admit_automation_run_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            org,
            &created.id,
            AutomationRunTrigger::Scheduled,
            Some("occ-enabled-1"),
            None,
        )
        .await?;
        ensure!(
            retry.id == first.id,
            "retry must keep the same run identity"
        );

        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM automation_runs WHERE automation_id = $1")
                .bind(&created.id)
                .fetch_one(&db.pool)
                .await?;
        ensure!(count == 1);

        // 3. Suspend the owner: scheduled run admission refuses while org is enabled.
        sqlx::query("UPDATE users SET enabled = FALSE WHERE id = $1")
            .bind(owner)
            .execute(&db.pool)
            .await?;
        let suspended_err = admit_automation_run_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            org,
            &created.id,
            AutomationRunTrigger::Scheduled,
            Some("occ-owner-suspended"),
            None,
        )
        .await
        .unwrap_err();
        ensure!(error_code(suspended_err) == "owner_not_authorized");

        // Re-enable user, then remove them from the organization: scheduled run refuses.
        sqlx::query("UPDATE users SET enabled = TRUE WHERE id = $1")
            .bind(owner)
            .execute(&db.pool)
            .await?;
        sqlx::query("DELETE FROM org_members WHERE org_id = $1 AND user_id = $2")
            .bind(org)
            .bind(owner)
            .execute(&db.pool)
            .await?;
        let departed_err = admit_automation_run_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            org,
            &created.id,
            AutomationRunTrigger::Scheduled,
            Some("occ-owner-departed"),
            None,
        )
        .await
        .unwrap_err();
        ensure!(error_code(departed_err) == "owner_not_authorized");

        let final_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM automation_runs WHERE automation_id = $1")
                .bind(&created.id)
                .fetch_one(&db.pool)
                .await?;
        ensure!(
            final_count == 1,
            "blocked occurrences must not grow run count"
        );

        Ok(())
    }
    .await;
    db.finish(result).await
}
