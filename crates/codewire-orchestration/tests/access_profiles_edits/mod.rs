//! A personal profile edit and what it reaches (#6339): an edit that moves a
//! slot to a different directly delivered credential commits only with its
//! owner's confirmation of exactly the environments it reaches at commit, and
//! every committed edit says where it applied, writes one `audit_logs` row, and
//! records per-Sandbox `sandbox_audit_events` for each live-applied Sandbox.

use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use codewire_access::{CapabilitySlot, CredentialId};
use codewire_orchestration::access_profiles::edit::{EditReach, Reached};
use codewire_orchestration::access_profiles::{AccessProfiles, ProfileUpdate};
use serde_json::json;

use super::support::*;

const CLAUDE: &str = "synthetic-alice-claude";
const SECOND_ENV: &str = "synthetic-second-environment";

fn entries(slots: &[(&str, &str)]) -> Result<BTreeMap<CapabilitySlot, CredentialId>> {
    slots
        .iter()
        .map(|(slot, id)| Ok((CapabilitySlot::parse(*slot)?, CredentialId::parse(*id)?)))
        .collect()
}

/// Binds `environment` to `profile` as a personal binding.
async fn bound(h: &Harness, environment: &str, profile: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO platform_environment_access_bindings \
         (environment_id,profile_id,profile_revision,personal_owner_confirmed_by) \
         VALUES ($1,$2,1,$3)",
    )
    .bind(environment)
    .bind(profile)
    .bind(ALICE)
    .execute(&h.db)
    .await?;
    Ok(())
}

fn ids(
    reached: &[codewire_orchestration::access_profiles::edit::ReachedEnvironment],
) -> Vec<String> {
    reached
        .iter()
        .map(|environment| environment.id.clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn a_sign_in_edit_needs_confirmation_of_exactly_what_it_reaches() -> Result<()> {
    let h = Harness::create().await?;
    let result = async {
        sqlx::query(
            "INSERT INTO platform_credentials(id,user_id,provider,authentication_kind,display_name,status,revocation_generation,material_generation) \
             VALUES ($1,$2,'anthropic','claude_sign_in',$1,'active',1,1)",
        )
        .bind(CLAUDE)
        .bind(ALICE)
        .execute(&h.db)
        .await?;
        let created = h.rpc.create("work", CREDENTIAL).await?;
        let profile = id(&created)?.to_owned();
        bound(&h, ENV, &profile).await?;
        let profiles = AccessProfiles::new(h.service_pool.clone());
        let alice = source_actor(ALICE);
        let with_claude = entries(&[("codex", CREDENTIAL), ("anthropic", CLAUDE)])?;

        // Unconfirmed: refused, listing the one environment, nothing written.
        let ProfileUpdate::ConfirmationRequired(first) = profiles
            .update(&alice, &profile, 1, with_claude.clone(), None)
            .await?
        else {
            anyhow::bail!("an unconfirmed sign-in edit committed");
        };
        ensure!(ids(&first) == [ENV] && first[0].reached == Reached::Applied && !first[0].shared);
        // The public wire refuses it the same way, for any client that sends
        // no confirmation.
        h.rpc
            .error(
                "UpdateAccessProfile",
                Auth::Alice,
                json!({"accessProfileId":profile,"expectedRevision":"1",
                       "entries":[{"capabilitySlot":"codex","credentialId":CREDENTIAL},
                                  {"capabilitySlot":"anthropic","credentialId":CLAUDE}]}),
                "failed_precondition",
            )
            .await?;

        // Another environment, stopped and organization-visible (shared), comes
        // to select the profile after the listing: the earlier confirmation no
        // longer matches. Promoting Bob to org admin does not make Alice's
        // private ENV shared because admins cannot open private Sandboxes.
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,type,preset_id,state,desired_state,visibility,environment_operation_generation,project_spec) \
             VALUES ($1,$2,$3,'sandbox','profile-preset','stopped','stopped','organization',1, \
             '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .bind(SECOND_ENV)
        .bind(ORG)
        .bind(ALICE)
        .execute(&h.db)
        .await?;
        bound(&h, SECOND_ENV, &profile).await?;
        sqlx::query("UPDATE org_members SET role='admin' WHERE user_id=$1 AND org_id=$2")
            .bind(BOB)
            .bind(ORG)
            .execute(&h.db)
            .await?;
        let ProfileUpdate::ConfirmationRequired(second) = profiles
            .update(&alice, &profile, 1, with_claude.clone(), Some(&ids(&first)))
            .await?
        else {
            anyhow::bail!("a stale confirmation committed");
        };
        ensure!(ids(&second) == [ENV, SECOND_ENV]);
        ensure!(
            !second[0].shared && second[1].shared,
            "private ENV stays unshared even with an org admin; organization-visible SECOND_ENV is shared: {second:?}"
        );
        ensure!(
            second
                .iter()
                .map(|environment| environment.reached)
                .collect::<Vec<_>>()
                == [Reached::Applied, Reached::Stopped]
        );
        let revision: i64 = sqlx::query_scalar(
            "SELECT current_revision FROM platform_access_profiles WHERE id=$1",
        )
        .bind(&profile)
        .fetch_one(&h.db)
        .await?;
        ensure!(revision == 1, "a refused edit wrote a revision");

        // Confirmed as listed: committed, with its reach, one audit_logs row,
        // and a per-Sandbox sandbox_audit_events row on the running Sandbox.
        let ProfileUpdate::Updated {
            profile: updated,
            reach,
            ..
        } = profiles
            .update(&alice, &profile, 1, with_claude, Some(&ids(&second)))
            .await?
        else {
            anyhow::bail!("a confirmed edit was refused");
        };
        ensure!(updated.revision == 2);
        ensure!(
            reach
                == EditReach {
                    applied: 1,
                    at_next_restart: 0,
                    stopped: 1
                }
        );
        let audit: serde_json::Value = sqlx::query_scalar(
            "SELECT metadata FROM audit_logs WHERE action='access_profile.updated' AND user_id=$1",
        )
        .bind(ALICE)
        .fetch_one(&h.db)
        .await?;
        ensure!(audit["revision"] == 2 && audit["confirmation_required"] == true);
        ensure!(audit["confirmation_given"] == true);
        ensure!(
            audit["slots"]
                == json!([{"slot":"anthropic","before":null,
                           "after":{"credential_id":CLAUDE,"kind":"claude_sign_in"}}])
        );

        let sandbox_events: Vec<(String, String, serde_json::Value)> = sqlx::query_as(
            "SELECT environment_id, action, detail FROM sandbox_audit_events \
             WHERE kind='credentials' ORDER BY environment_id, id",
        )
        .fetch_all(&h.db)
        .await?;
        ensure!(
            sandbox_events.len() == 1
                && sandbox_events[0].0 == ENV
                && sandbox_events[0].1 == "attached"
                && sandbox_events[0].2["provider"] == "anthropic"
                && sandbox_events[0].2["name"] == CLAUDE,
            "expected per-Sandbox attached audit event on running ENV only, got {sandbox_events:?}"
        );

        // Moving the slot away from the sign-in needs no confirmation and
        // records a per-Sandbox detached audit event on the running Sandbox.
        let ProfileUpdate::Updated { .. } = profiles
            .update(&alice, &profile, 2, entries(&[("codex", CREDENTIAL)])?, None)
            .await?
        else {
            anyhow::bail!("an edit away from a sign-in needed confirmation");
        };
        let audits: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs WHERE action='access_profile.updated'",
        )
        .fetch_one(&h.db)
        .await?;
        ensure!(audits == 2, "one audit row per committed edit");
        let detached: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sandbox_audit_events \
             WHERE environment_id=$1 AND kind='credentials' AND action='detached'",
        )
        .bind(ENV)
        .fetch_one(&h.db)
        .await?;
        ensure!(detached == 1, "expected per-Sandbox detached audit event");
        Ok(())
    }
    .await;
    h.finish(result).await
}
