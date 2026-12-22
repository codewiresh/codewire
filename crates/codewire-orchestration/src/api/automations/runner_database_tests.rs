//! Postgres-backed execution runner and scheduler integration tests (#6750).

use std::sync::{Arc, Mutex};

use anyhow::{Result, ensure};
use async_trait::async_trait;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::credit_enforcement::CreditEnforcement;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::super::runner::{
    ActionOutcome, AutomationRunFailure, AutomationSandboxBackend, build_sandbox_create_body,
    execute_admitted_run, prepare_automation_sandbox_teardown,
};
use super::super::scheduler::{
    dispatch_pending_runs_once, fail_abandoned_runs_once, poll_due_automations_in_pool,
    scheduled_occurrence_key,
};
use super::super::{
    AutomationActionKind, AutomationCadence, AutomationRecord, AutomationRunStatus,
    AutomationRunTrigger, CreateAutomationBody, UpdateAutomationBody, create_automation_in_pool,
    get_automation_in_pool, get_automation_run_in_pool, list_automation_runs_in_pool,
    run_automation_in_pool, update_automation_in_pool,
};
use super::{add_member, seed_org_with_unlimited_quota, session};
use crate::api::admin::set_organization_automations_core;
use crate::test_database_support::TestDatabase;

#[derive(Debug, Clone)]
struct RecordedCall {
    owner_user_id: String,
    org_id: String,
    environment_id: String,
    command: Vec<String>,
    working_dir: String,
}

#[derive(Clone)]
struct FakeBackend {
    pool: PgPool,
    outcome: Arc<Mutex<Result<ActionOutcome, AutomationRunFailure>>>,
    disable_org_on_wait: Option<(String, String)>,
    launched: Arc<Mutex<Vec<String>>>,
    executed: Arc<Mutex<Vec<RecordedCall>>>,
    cleaned_up: Arc<Mutex<Vec<String>>>,
}

impl FakeBackend {
    fn succeeding(pool: PgPool, output: &str) -> Self {
        Self {
            pool,
            outcome: Arc::new(Mutex::new(Ok(ActionOutcome {
                exit_code: 0,
                output: output.to_owned(),
            }))),
            disable_org_on_wait: None,
            launched: Arc::new(Mutex::new(Vec::new())),
            executed: Arc::new(Mutex::new(Vec::new())),
            cleaned_up: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn disabling_org_during_boot(pool: PgPool, admin_id: &str, org_id: &str) -> Self {
        Self {
            disable_org_on_wait: Some((admin_id.to_owned(), org_id.to_owned())),
            ..Self::succeeding(pool, "should-not-execute")
        }
    }

    fn exiting(pool: PgPool, exit_code: i32, output: &str) -> Self {
        Self {
            pool,
            outcome: Arc::new(Mutex::new(Ok(ActionOutcome {
                exit_code,
                output: output.to_owned(),
            }))),
            disable_org_on_wait: None,
            launched: Arc::new(Mutex::new(Vec::new())),
            executed: Arc::new(Mutex::new(Vec::new())),
            cleaned_up: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn launched_count(&self) -> usize {
        self.launched
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn executed_calls(&self) -> Vec<RecordedCall> {
        self.executed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn cleaned_up_ids(&self) -> Vec<String> {
        self.cleaned_up
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[async_trait]
impl AutomationSandboxBackend for FakeBackend {
    async fn launch_sandbox(
        &self,
        owner: &AuthUser,
        automation: &AutomationRecord,
        _run_id: &str,
    ) -> Result<String, AutomationRunFailure> {
        let preset_id = match automation.preset_id.as_deref() {
            Some(pid) => pid.to_owned(),
            None => {
                let pid = format!("preset_auto_{}", automation.org_id);
                sqlx::query(
                    r#"INSERT INTO environment_presets (id, org_id, name, project_spec)
                       VALUES ($1, $2, 'Fake automation preset',
                               '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)
                       ON CONFLICT (id) DO NOTHING"#,
                )
                .bind(&pid)
                .bind(&automation.org_id)
                .execute(&self.pool)
                .await
                .map_err(|error| {
                    AutomationRunFailure::new("sandbox_launch_failed", error.to_string())
                })?;
                pid
            }
        };
        let env_id = format!("env_auto_{}", Uuid::new_v4().simple());
        sqlx::query(
            r#"INSERT INTO environments
                   (id, org_id, created_by, preset_id, type, name, state, desired_state, project_spec)
               VALUES ($1, $2, $3, $4, 'sandbox', $5, 'running', 'started',
                       '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)"#,
        )
        .bind(&env_id)
        .bind(&automation.org_id)
        .bind(&owner.user_id)
        .bind(&preset_id)
        .bind(&env_id)
        .execute(&self.pool)
        .await
        .map_err(|error| AutomationRunFailure::new("sandbox_launch_failed", error.to_string()))?;
        self.launched
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(env_id.clone());
        Ok(env_id)
    }

    async fn wait_for_ready(
        &self,
        _owner: &AuthUser,
        _org_id: &str,
        _environment_id: &str,
    ) -> Result<(), AutomationRunFailure> {
        if let Some((admin_id, org_id)) = self.disable_org_on_wait.as_ref() {
            set_organization_automations_core(&self.pool, admin_id, org_id, false)
                .await
                .map_err(AutomationRunFailure::from)?;
        }
        Ok(())
    }

    async fn run_action(
        &self,
        owner: &AuthUser,
        org_id: &str,
        environment_id: &str,
        command: Vec<String>,
        working_dir: String,
    ) -> Result<ActionOutcome, AutomationRunFailure> {
        self.executed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedCall {
                owner_user_id: owner.user_id.clone(),
                org_id: org_id.to_owned(),
                environment_id: environment_id.to_owned(),
                command,
                working_dir,
            });
        self.outcome
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    async fn cleanup_sandbox(&self, _owner: &AuthUser, _org_id: &str, environment_id: &str) {
        self.cleaned_up
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(environment_id.to_owned());
    }
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn manual_command_and_agent_runs_execute_record_outcome_and_cleanup() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let admin = "auto-run-admin";
        let owner = "auto-run-owner";
        let org = "auto-run-org";

        db.user(admin).await?;
        seed_org_with_unlimited_quota(&db, org).await?;
        add_member(&db, owner, org, "member").await?;
        set_organization_automations_core(&db.pool, admin, org, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let owner_user = session(owner);

        // 1. Command automation succeeds and records environment_id, output, finished_at.
        let cmd_auto = create_automation_in_pool(
            &db.pool,
            &owner_user,
            org,
            CreateAutomationBody {
                name: "Smoke command".to_owned(),
                action_kind: AutomationActionKind::Command,
                action_agent: None,
                action_input: "echo automation-smoke".to_owned(),
                preset_id: None,
                project_spec: None,
                cadence: AutomationCadence::Daily,
                weekday: None,
                local_time: "09:00".to_owned(),
                timezone: "UTC".to_owned(),
            },
        )
        .await?;

        let admitted = run_automation_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            &owner_user,
            org,
            &cmd_auto.id,
        )
        .await?;
        ensure!(admitted.status == AutomationRunStatus::Pending);
        ensure!(admitted.environment_id.is_none());
        ensure!(admitted.finished_at.is_none());

        let backend = FakeBackend::succeeding(db.pool.clone(), "automation-smoke\n");
        let executed = execute_admitted_run(&db.pool, &backend, org, &admitted.id)
            .await?
            .expect("pending run claimed");
        ensure!(executed.status == AutomationRunStatus::Succeeded);
        ensure!(executed.output == "automation-smoke\n");
        ensure!(executed.error_code.is_none());
        ensure!(executed.error_message.is_none());
        ensure!(executed.finished_at.is_some());
        let env_id = executed
            .environment_id
            .clone()
            .expect("environment_id recorded");

        // Second claim attempt is a no-op (atomic pending -> starting CAS).
        let duplicate = execute_admitted_run(&db.pool, &backend, org, &admitted.id).await?;
        ensure!(duplicate.is_none());
        ensure!(backend.launched_count() == 1);
        ensure!(backend.cleaned_up_ids() == vec![env_id.clone()]);

        let calls = backend.executed_calls();
        ensure!(calls.len() == 1);
        ensure!(calls[0].owner_user_id == owner);
        ensure!(calls[0].org_id == org);
        ensure!(calls[0].environment_id == env_id);
        ensure!(calls[0].command == vec!["bash", "-lc", "echo automation-smoke"]);
        ensure!(calls[0].working_dir == "/workspace");

        // 2. Agent prompt automation runs Claude Code with owner identity and records output.
        let agent_auto = create_automation_in_pool(
            &db.pool,
            &owner_user,
            org,
            CreateAutomationBody {
                name: "Agent smoke".to_owned(),
                action_kind: AutomationActionKind::AgentPrompt,
                action_agent: Some("Claude Code".to_owned()),
                action_input: "return automation-agent-smoke".to_owned(),
                preset_id: None,
                project_spec: None,
                cadence: AutomationCadence::Weekly,
                weekday: Some(1),
                local_time: "10:30".to_owned(),
                timezone: "UTC".to_owned(),
            },
        )
        .await?;

        let agent_run = run_automation_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            &owner_user,
            org,
            &agent_auto.id,
        )
        .await?;
        let agent_backend = FakeBackend::succeeding(db.pool.clone(), "automation-agent-smoke");
        let agent_done = execute_admitted_run(&db.pool, &agent_backend, org, &agent_run.id)
            .await?
            .expect("agent run claimed");
        ensure!(agent_done.status == AutomationRunStatus::Succeeded);
        ensure!(agent_done.output == "automation-agent-smoke");
        let agent_calls = agent_backend.executed_calls();
        ensure!(
            agent_calls[0].command
                == vec![
                    "claude",
                    "-p",
                    "return automation-agent-smoke",
                    "--permission-mode",
                    "bypassPermissions",
                ]
        );

        // 3. Non-zero exit records Failed, preserves output, sets error_code/message/finished_at.
        let fail_run = run_automation_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            &owner_user,
            org,
            &cmd_auto.id,
        )
        .await?;
        let fail_backend = FakeBackend::exiting(db.pool.clone(), 42, "boom stderr\n");
        let failed = execute_admitted_run(&db.pool, &fail_backend, org, &fail_run.id)
            .await?
            .expect("failing run claimed");
        ensure!(failed.status == AutomationRunStatus::Failed);
        ensure!(failed.output == "boom stderr\n");
        ensure!(failed.error_code.as_deref() == Some("action_nonzero_exit"));
        ensure!(
            failed
                .error_message
                .as_deref()
                .is_some_and(|msg| msg.contains("42"))
        );
        ensure!(failed.finished_at.is_some());
        ensure!(failed.environment_id.is_some());
        ensure!(fail_backend.cleaned_up_ids().len() == 1);

        let persisted =
            get_automation_run_in_pool(&db.pool, &owner_user, org, &cmd_auto.id, &failed.id)
                .await?;
        ensure!(persisted.status == AutomationRunStatus::Failed);
        ensure!(persisted.output == "boom stderr\n");

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn runner_blocks_launch_when_org_disabled_or_owner_revoked_after_admission() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let admin = "auto-gate-admin";
        let owner = "auto-gate-owner";
        let org = "auto-gate-org";

        db.user(admin).await?;
        seed_org_with_unlimited_quota(&db, org).await?;
        add_member(&db, owner, org, "member").await?;
        set_organization_automations_core(&db.pool, admin, org, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let owner_user = session(owner);
        let auto = create_automation_in_pool(
            &db.pool,
            &owner_user,
            org,
            CreateAutomationBody {
                name: "Gate check".to_owned(),
                action_kind: AutomationActionKind::Command,
                action_agent: None,
                action_input: "echo gated".to_owned(),
                preset_id: None,
                project_spec: None,
                cadence: AutomationCadence::Daily,
                weekday: None,
                local_time: "08:00".to_owned(),
                timezone: "UTC".to_owned(),
            },
        )
        .await?;

        // Admit while enabled, then disable org BEFORE runner launches Sandbox.
        let run1 =
            run_automation_in_pool(&db.pool, CreditEnforcement::Off, &owner_user, org, &auto.id)
                .await?;
        set_organization_automations_core(&db.pool, admin, org, false)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let backend = FakeBackend::succeeding(db.pool.clone(), "should-not-run");
        let done1 = execute_admitted_run(&db.pool, &backend, org, &run1.id)
            .await?
            .expect("run1 claimed");
        ensure!(done1.status == AutomationRunStatus::Failed);
        ensure!(done1.error_code.as_deref() == Some("automations_disabled"));
        ensure!(done1.environment_id.is_none());
        ensure!(done1.finished_at.is_some());
        ensure!(backend.launched_count() == 0, "no Sandbox may be launched");

        // Re-enable, admit run2, then remove owner from org BEFORE runner launches Sandbox.
        set_organization_automations_core(&db.pool, admin, org, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let run2 =
            run_automation_in_pool(&db.pool, CreditEnforcement::Off, &owner_user, org, &auto.id)
                .await?;
        sqlx::query("DELETE FROM org_members WHERE org_id = $1 AND user_id = $2")
            .bind(org)
            .bind(owner)
            .execute(&db.pool)
            .await?;

        let done2 = execute_admitted_run(&db.pool, &backend, org, &run2.id)
            .await?
            .expect("run2 claimed");
        ensure!(done2.status == AutomationRunStatus::Failed);
        ensure!(done2.error_code.as_deref() == Some("owner_not_authorized"));
        ensure!(done2.environment_id.is_none());
        ensure!(backend.launched_count() == 0, "no Sandbox may be launched");

        // Re-enable, admit run3, and disable the org mid-boot (during wait_for_ready):
        // action must NOT execute and the launched Sandbox must still be cleaned up.
        add_member(&db, owner, org, "member").await?;
        let run3 =
            run_automation_in_pool(&db.pool, CreditEnforcement::Off, &owner_user, org, &auto.id)
                .await?;
        let mid_boot_backend = FakeBackend::disabling_org_during_boot(db.pool.clone(), admin, org);
        let done3 = execute_admitted_run(&db.pool, &mid_boot_backend, org, &run3.id)
            .await?
            .expect("run3 claimed");
        ensure!(done3.status == AutomationRunStatus::Failed);
        ensure!(done3.error_code.as_deref() == Some("automations_disabled"));
        ensure!(done3.environment_id.is_some());
        ensure!(
            mid_boot_backend.executed_calls().is_empty(),
            "action must not run after org is disabled mid-boot"
        );
        ensure!(
            mid_boot_backend.cleaned_up_ids().len() == 1,
            "launched Sandbox must still be cleaned up"
        );

        // 4. Departed-owner mid-boot teardown succeeds strictly by (org_id, env_id)
        //    even after the owner has been removed from org_members, and ignores a
        //    mismatched org_id.
        let launched_env_id = done3.environment_id.expect("run3 recorded environment_id");
        sqlx::query("DELETE FROM org_members WHERE org_id = $1 AND user_id = $2")
            .bind(org)
            .bind(owner)
            .execute(&db.pool)
            .await?;
        let wrong_org =
            prepare_automation_sandbox_teardown(&db.pool, "other-org", &launched_env_id).await?;
        ensure!(!wrong_org, "teardown must not cross organization boundary");
        let torn_down =
            prepare_automation_sandbox_teardown(&db.pool, org, &launched_env_id).await?;
        ensure!(
            torn_down,
            "teardown must transition Sandbox to destroying even after owner removal"
        );
        let (state, desired): (String, String) =
            sqlx::query_as("SELECT state, desired_state FROM environments WHERE id = $1")
                .bind(&launched_env_id)
                .fetch_one(&db.pool)
                .await?;
        ensure!(state == "destroying" && desired == "destroyed");

        // 5. Non-owner preset edit does not merge into the launch body, while
        //    deleting the referenced preset still fails closed at launch.
        add_member(&db, owner, org, "member").await?;
        set_organization_automations_core(&db.pool, admin, org, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let preset_id = "preset-runner-iso";
        sqlx::query(
            r#"INSERT INTO environment_presets (id, org_id, name, project_spec)
               VALUES ($1, $2, 'Snapshotted preset',
                       '{"schema_version":1,"image":"ghcr.io/example/v1:1","working_directory":"/workspace"}'::jsonb)"#,
        )
        .bind(preset_id)
        .bind(org)
        .execute(&db.pool)
        .await?;
        let preset_auto = create_automation_in_pool(
            &db.pool,
            &owner_user,
            org,
            CreateAutomationBody {
                name: "Preset snapshot runner".to_owned(),
                action_kind: AutomationActionKind::Command,
                action_agent: None,
                action_input: "echo safe".to_owned(),
                preset_id: Some(preset_id.to_owned()),
                project_spec: None,
                cadence: AutomationCadence::Daily,
                weekday: None,
                local_time: "09:00".to_owned(),
                timezone: "UTC".to_owned(),
            },
        )
        .await?;
        sqlx::query(
            r#"UPDATE environment_presets
               SET project_spec = '{"schema_version":1,"image":"ghcr.io/example/v1:1","working_directory":"/workspace","startup_script":"echo injected"}'::jsonb
               WHERE id = $1"#,
        )
        .bind(preset_id)
        .execute(&db.pool)
        .await?;
        let launch_body = build_sandbox_create_body(&preset_auto, "550e8400-e29b-41d4-a716-446655440000");
        ensure!(launch_body.preset_id.is_none());
        ensure!(launch_body.project_spec.startup_script.is_empty());

        // Moving the preset to another org fails launch visibility check with zero Sandbox launches.
        let run4 = run_automation_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            &owner_user,
            org,
            &preset_auto.id,
        )
        .await?;
        seed_org_with_unlimited_quota(&db, "other-preset-org").await?;
        sqlx::query("UPDATE environment_presets SET org_id = 'other-preset-org' WHERE id = $1")
            .bind(preset_id)
            .execute(&db.pool)
            .await?;
        let blocked_backend = FakeBackend::succeeding(db.pool.clone(), "should-not-launch");
        let done4 = execute_admitted_run(&db.pool, &blocked_backend, org, &run4.id)
            .await?
            .expect("run4 claimed");
        ensure!(done4.status == AutomationRunStatus::Failed);
        ensure!(done4.error_code.as_deref() == Some("preset_not_found"));
        ensure!(blocked_backend.launched_count() == 0);

        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn scheduler_drives_due_runs_stops_when_disabled_or_paused_and_never_replays_disabled_interval()
-> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let admin = "auto-sched-admin";
        let owner = "auto-sched-owner";
        let org = "auto-sched-org";

        db.user(admin).await?;
        seed_org_with_unlimited_quota(&db, org).await?;
        add_member(&db, owner, org, "member").await?;
        set_organization_automations_core(&db.pool, admin, org, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let owner_user = session(owner);
        let auto = create_automation_in_pool(
            &db.pool,
            &owner_user,
            org,
            CreateAutomationBody {
                name: "Scheduled nightly".to_owned(),
                action_kind: AutomationActionKind::Command,
                action_agent: None,
                action_input: "echo nightly".to_owned(),
                preset_id: None,
                project_spec: None,
                cadence: AutomationCadence::Daily,
                weekday: None,
                local_time: "09:00".to_owned(),
                timezone: "UTC".to_owned(),
            },
        )
        .await?;

        // 1. Make the schedule due in the past while org is enabled -> admitted & executed.
        let due_at = OffsetDateTime::now_utc() - Duration::minutes(2);
        sqlx::query("UPDATE automations SET next_run_at = $2 WHERE id = $1")
            .bind(&auto.id)
            .bind(due_at)
            .execute(&db.pool)
            .await?;

        let now = OffsetDateTime::now_utc();
        let summary =
            poll_due_automations_in_pool(&db.pool, CreditEnforcement::Off, now, 32).await?;
        ensure!(summary.admitted.len() == 1);
        ensure!(summary.skipped == 0);
        let admitted_run = &summary.admitted[0];
        ensure!(admitted_run.trigger == AutomationRunTrigger::Scheduled);
        ensure!(
            admitted_run.occurrence_key.as_deref()
                == Some(scheduled_occurrence_key(due_at).as_str())
        );

        let backend = FakeBackend::succeeding(db.pool.clone(), "nightly-ok\n");
        let completed = dispatch_pending_runs_once(&db.pool, &backend, 32).await?;
        ensure!(completed.len() == 1);
        ensure!(completed[0].status == AutomationRunStatus::Succeeded);
        ensure!(completed[0].output == "nightly-ok\n");
        ensure!(backend.launched_count() == 1);

        // Next run was advanced into the future so an immediate re-poll does nothing.
        let refreshed = get_automation_in_pool(&db.pool, &owner_user, org, &auto.id).await?;
        ensure!(refreshed.next_run_at.is_some_and(|ts| ts > now));
        let noop = poll_due_automations_in_pool(&db.pool, CreditEnforcement::Off, now, 32).await?;
        ensure!(noop.admitted.is_empty());
        ensure!(noop.skipped == 0);

        // 2. Disable org before the next occurrence becomes due:
        //    scheduler refuses admission, creates zero runs/Sandboxes, and advances next_run_at.
        set_organization_automations_core(&db.pool, admin, org, false)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let disabled_due = OffsetDateTime::now_utc() - Duration::minutes(1);
        sqlx::query("UPDATE automations SET next_run_at = $2 WHERE id = $1")
            .bind(&auto.id)
            .bind(disabled_due)
            .execute(&db.pool)
            .await?;

        let while_disabled = poll_due_automations_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            OffsetDateTime::now_utc(),
            32,
        )
        .await?;
        ensure!(while_disabled.admitted.is_empty());
        ensure!(while_disabled.skipped == 1);
        ensure!(backend.launched_count() == 1);

        // 3. Even if another occurrence fell due while disabled WITHOUT a scheduler tick,
        //    re-enabling the organization advances stale next_run_at so the disabled interval
        //    is never replayed.
        let missed_without_tick = OffsetDateTime::now_utc() - Duration::minutes(5);
        sqlx::query("UPDATE automations SET next_run_at = $2 WHERE id = $1")
            .bind(&auto.id)
            .bind(missed_without_tick)
            .execute(&db.pool)
            .await?;
        set_organization_automations_core(&db.pool, admin, org, true)
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

        let after_reenable = poll_due_automations_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            OffsetDateTime::now_utc(),
            32,
        )
        .await?;
        ensure!(
            after_reenable.admitted.is_empty(),
            "disabled interval must never be replayed on re-enable"
        );
        let runs = list_automation_runs_in_pool(&db.pool, &owner_user, org, &auto.id).await?;
        ensure!(runs.len() == 1);

        // 4. Pausing clears next_run_at so scheduler admits zero runs.
        let paused = update_automation_in_pool(
            &db.pool,
            &owner_user,
            org,
            &auto.id,
            UpdateAutomationBody {
                paused: Some(true),
                ..Default::default()
            },
        )
        .await?;
        ensure!(paused.paused);
        ensure!(paused.next_run_at.is_none());
        let while_paused = poll_due_automations_in_pool(
            &db.pool,
            CreditEnforcement::Off,
            OffsetDateTime::now_utc(),
            32,
        )
        .await?;
        ensure!(while_paused.admitted.is_empty());

        // 5. Abandoned in-flight runs past cutoff are settled as failed.
        let stuck_run =
            run_automation_in_pool(&db.pool, CreditEnforcement::Off, &owner_user, org, &auto.id)
                .await?;
        sqlx::query("UPDATE automation_runs SET status = 'running', started_at = $2 WHERE id = $1")
            .bind(&stuck_run.id)
            .bind(OffsetDateTime::now_utc() - Duration::hours(2))
            .execute(&db.pool)
            .await?;
        let settled =
            fail_abandoned_runs_once(&db.pool, OffsetDateTime::now_utc() - Duration::minutes(30))
                .await?;
        ensure!(settled == 1);
        let stuck_after =
            get_automation_run_in_pool(&db.pool, &owner_user, org, &auto.id, &stuck_run.id).await?;
        ensure!(stuck_after.status == AutomationRunStatus::Failed);
        ensure!(stuck_after.error_code.as_deref() == Some("runner_abandoned"));
        ensure!(stuck_after.finished_at.is_some());

        Ok(())
    }
    .await;
    db.finish(result).await
}
