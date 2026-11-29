//! Binding authorization now belongs to complete source admission, not a
//! competing public binding-only RPC. These are explicit helper/SQL proofs;
//! public profile CRUD and authentication remain in access_profiles.rs.

use anyhow::{Context, Result, ensure};
use codewire_server_core::AppError;
use serde_json::json;

use super::support::*;

async fn stopped(h: &Harness) -> Result<()> {
    sqlx::query("UPDATE environments SET state='stopped',desired_state='stopped' WHERE id=$1")
        .bind(ENV)
        .execute(&h.db)
        .await?;
    Ok(())
}

/// A selection a user token confirmed (#5688) binds the creator's profile with
/// the user token's confirmation, which the sign-in column never holds, so its
/// delivery gets none of the direct delivery exceptions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn a_user_tokens_confirmation_binds_apart_from_a_sign_ins() -> Result<()> {
    let h = Harness::create().await?;
    let result = async {
        stopped(&h).await?;
        let profile = h.rpc.create("user-token-binding", CREDENTIAL).await?;
        let mut request = source_replacement(Default::default(), source_binding(&profile));
        request.confirmed_with = codewire_platform_credentials::ConfirmedWith::UserToken;
        admit_sources(&h.db, &source_actor(ALICE), ENV, &request).await?;
        let confirmed: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT personal_owner_confirmed_by, personal_owner_confirmed_by_user_token \
             FROM platform_environment_access_bindings WHERE environment_id=$1",
        )
        .bind(ENV)
        .fetch_one(&h.db)
        .await?;
        ensure!(confirmed == (None, Some(ALICE.into())), "{confirmed:?}");
        let metadata = h
            .rpc
            .ok(
                "GetEnvironmentAccessProfile",
                Auth::Cookie,
                json!({"environmentId":ENV}),
            )
            .await?;
        ensure!(metadata["personalCredentialsConfirmed"] == true);
        Ok(())
    }
    .await;
    h.finish(result).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn source_binding_requires_exact_consent_creator_member_and_active_generation() -> Result<()>
{
    let h = Harness::create().await?;
    let result = async {
        stopped(&h).await?;
        let alice = source_actor(ALICE);
        let profile = h.rpc.create("binding", CREDENTIAL).await?;
        let first = source_binding(&profile);
        let mut request = source_replacement(Default::default(), first.clone());
        request.confirm_personal_credentials = false;
        ensure!(matches!(admit_sources(&h.db, &alice, ENV, &request).await, Err(AppError::Precondition(_))));
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_environment_access_bindings")
            .fetch_one(&h.db).await?;
        ensure!(count == 0);
        request.confirm_personal_credentials = true;
        let mut machine = alice.clone();
        machine.via_api_key = true;
        machine.org_id = Some(ORG.into());
        ensure!(admit_sources(&h.db, &machine, ENV, &request).await.unwrap_err().is_forbidden());

        // Explicit owner ACL and global administrator status still cannot
        // borrow the immutable creator's personal identity or same-name profile.
        sqlx::query("INSERT INTO environment_access(environment_id,user_id,permission,granted_by) VALUES ($1,$2,'owner',$3)")
            .bind(ENV).bind(BOB).bind(ALICE).execute(&h.db).await?;
        let bob = h.rpc.ok("CreateAccessProfile", Auth::Bob,
            json!({"name":"bob-binding","entries":entries(OTHER_CREDENTIAL)})).await?;
        let foreign = source_replacement(Default::default(), source_binding(&bob["accessProfile"]));
        for (actor, body) in [(source_actor(BOB), &foreign), (alice.clone(), &foreign)] {
            ensure!(matches!(admit_sources(&h.db, &actor, ENV, body).await, Err(AppError::NotFound(_))));
        }
        admit_sources(&h.db, &alice, ENV, &request).await?;
        let confirmed: Option<String> = sqlx::query_scalar("SELECT personal_owner_confirmed_by FROM platform_environment_access_bindings WHERE environment_id=$1")
            .bind(ENV).fetch_one(&h.db).await?;
        ensure!(confirmed.as_deref() == Some(ALICE));
        let metadata = h.rpc.ok("GetEnvironmentAccessProfile", Auth::Cookie, json!({"environmentId":ENV})).await?;
        ensure!(metadata["binding"] == binding(&profile) && metadata["personalCredentialsConfirmed"] == true);
        h.rpc.error("GetEnvironmentAccessProfile", Auth::Bob, json!({"environmentId":ENV}), "not_found").await?;
        ensure!(matches!(admit_sources(&h.db, &alice, ENV, &request).await, Err(AppError::Conflict(_))));

        let updated = h.rpc.ok("UpdateAccessProfile", Auth::Alice,
            json!({"accessProfileId":id(&profile)?,"expectedRevision":"1","entries":[]})).await?;
        let second = source_binding(&updated["accessProfile"]);
        let metadata = h.rpc.ok("GetEnvironmentAccessProfile", Auth::Alice, json!({"environmentId":ENV})).await?;
        // Personal profile edits atomically advance bound environments (#6736).
        ensure!(metadata["binding"] == binding(&updated["accessProfile"]) && metadata["personalCredentialsConfirmed"] == true);
        h.rpc.error("DeleteAccessProfile", Auth::Alice,
            json!({"accessProfileId":id(&profile)?,"expectedRevision":"2"}), "failed_precondition").await?;
        // Changing sources while keeping a personal profile still requires
        // explicit personal confirmation; a stale expected revision conflicts.
        let mut with_org_secrets = second.clone();
        with_org_secrets.secrets.organization = true;
        request = source_replacement(second.clone(), with_org_secrets.clone());
        request.confirm_personal_credentials = false;
        ensure!(matches!(admit_sources(&h.db, &alice, ENV, &request).await, Err(AppError::Precondition(_))));
        request.confirm_personal_credentials = true;
        request.expected = first.clone();
        ensure!(matches!(admit_sources(&h.db, &alice, ENV, &request).await, Err(AppError::Conflict(_))));
        request.expected = second.clone();
        admit_sources(&h.db, &alice, ENV, &request).await?;
        let mut clear_org = source_replacement(first.clone(), Default::default());
        ensure!(matches!(admit_sources(&h.db, &alice, ENV, &clear_org).await, Err(AppError::Conflict(_))));
        clear_org.expected = with_org_secrets;
        ensure!(matches!(admit_sources(&h.db, &source_actor(BOB), ENV, &clear_org).await, Err(AppError::NotFound(_))));
        admit_sources(&h.db, &alice, ENV, &clear_org).await?;
        let mut clear = source_replacement(second.clone(), Default::default());
        h.rpc.error("GetEnvironmentAccessProfile", Auth::Alice, json!({"environmentId":ENV}), "not_found").await?;

        // A newly selected stale revision now fails; only an already-pinned
        // revision may survive an application-only edit. No legacy fallback.
        request = source_replacement(Default::default(), first);
        ensure!(matches!(admit_sources(&h.db, &alice, ENV, &request).await, Err(AppError::Conflict(_))));
        request.replacement = second.clone();
        admit_sources(&h.db, &alice, ENV, &request).await?;
        sqlx::query("UPDATE platform_environment_access_bindings SET personal_owner_confirmed_by=NULL WHERE environment_id=$1")
            .bind(ENV).execute(&h.db).await?;
        let metadata = h.rpc.ok("GetEnvironmentAccessProfile", Auth::Alice, json!({"environmentId":ENV})).await?;
        ensure!(!metadata["personalCredentialsConfirmed"].as_bool().unwrap_or(false));
        // Inspecting or clearing cannot synthesize fresh personal confirmation.
        clear.confirm_personal_credentials = false;
        admit_sources(&h.db, &alice, ENV, &clear).await?;

        sqlx::query("DELETE FROM org_members WHERE user_id=$1 AND org_id=$2")
            .bind(ALICE).bind(ORG).execute(&h.db).await?;
        ensure!(matches!(admit_sources(&h.db, &alice, ENV, &request).await, Err(AppError::NotFound(_))));
        h.member().await?;
        for generation in [0, 8] {
            sqlx::query("UPDATE environments SET environment_operation_generation=$2 WHERE id=$1")
                .bind(ENV).bind(generation).execute(&h.db).await?;
            ensure!(matches!(admit_sources(&h.db, &alice, ENV, &request).await, Err(AppError::Conflict(_))));
        }
        sqlx::query("UPDATE environments SET environment_operation_generation=7 WHERE id=$1")
            .bind(ENV).execute(&h.db).await?;
        for (state, desired, deletion) in [("destroying", "started", false), ("running", "destroyed", false), ("running", "started", true)] {
            sqlx::query("UPDATE environments SET state=$2,desired_state=$3,deletion_requested_at=CASE WHEN $4 THEN now() ELSE NULL END WHERE id=$1")
                .bind(ENV).bind(state).bind(desired).bind(deletion).execute(&h.db).await?;
            ensure!(matches!(admit_sources(&h.db, &alice, ENV, &request).await, Err(AppError::NotFound(_))));
        }
        sqlx::query("UPDATE environments SET state='stopped',desired_state='stopped',deletion_requested_at=NULL WHERE id=$1")
            .bind(ENV).execute(&h.db).await?;
        admit_sources(&h.db, &alice, ENV, &request).await?;
        sqlx::query("UPDATE organizations SET deletion_state='deleting',deletion_generation=1,deletion_requested_by=$2,deletion_requested_at=now(),deletion_operation_id='synthetic-delete',deletion_workflow_id='synthetic-delete',deletion_phase='write_fenced' WHERE id=$1")
            .bind(ORG).bind(ALICE).execute(&h.db).await?;
        h.rpc.error("GetEnvironmentAccessProfile", Auth::Alice, json!({"environmentId":ENV}), "not_found").await?;
        for body in [source_replacement(second.clone(), second), clear] {
            ensure!(matches!(admit_sources(&h.db, &alice, ENV, &body).await, Err(AppError::NotFound(_))));
        }
        Ok(())
    }.await;
    h.finish(result).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn source_binding_membership_and_exact_cas_are_one_transaction() -> Result<()> {
    let h = Harness::create().await?;
    let result = async {
        stopped(&h).await?;
        let role: String = sqlx::query_scalar("SELECT current_user::text").fetch_one(&h.db).await?;
        let profile = h.rpc.create("races", CREDENTIAL).await?;
        let selection = source_binding(&profile);
        let request = source_replacement(Default::default(), selection.clone());

        let mut removal = h.db.begin().await?;
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *removal).await?;
        sqlx::query("DELETE FROM org_members WHERE user_id=$1 AND org_id=$2")
            .bind(ALICE).bind(ORG).execute(&mut *removal).await?;
        let pool = h.db.clone();
        let body = request.clone();
        let pending = spawn(async move { Ok(admit_sources(&pool, &source_actor(ALICE), ENV, &body).await) });
        let barrier = blocked_service(&h.db, &role, holder, 1).await;
        removal.commit().await?;
        let response = joined(pending).await?;
        barrier?;
        ensure!(matches!(response, Err(AppError::NotFound(_))));
        h.member().await?;

        let mut credential = h.db.begin().await?;
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *credential).await?;
        sqlx::query("SELECT id FROM platform_credentials WHERE id=$1 FOR UPDATE")
            .bind(CREDENTIAL).fetch_one(&mut *credential).await?;
        let pool = h.db.clone();
        let body = request.clone();
        let pending = spawn(async move { Ok(admit_sources(&pool, &source_actor(ALICE), ENV, &body).await) });
        let waiting = blocked_service(&h.db, &role, holder, 1).await?;
        let writer = *waiting.first().context("missing source writer")?;
        let mut removal = h.db.begin().await?;
        let remover: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *removal).await?;
        let remove = spawn(async move {
            sqlx::query("DELETE FROM org_members WHERE user_id=$1 AND org_id=$2")
                .bind(ALICE).bind(ORG).execute(&mut *removal).await?;
            removal.commit().await?;
            Ok(())
        });
        let barrier = blocked_pid(&h.db, remover, writer).await;
        credential.commit().await?;
        let response = joined(pending).await?;
        let removed = joined(remove).await;
        barrier?;
        removed?;
        response?;
        let confirmed: Option<String> = sqlx::query_scalar("SELECT personal_owner_confirmed_by FROM platform_environment_access_bindings WHERE environment_id=$1")
            .bind(ENV).fetch_one(&h.db).await?;
        ensure!(confirmed.as_deref() == Some(ALICE));
        h.rpc.error("GetEnvironmentAccessProfile", Auth::Alice, json!({"environmentId":ENV}), "not_found").await?;
        h.member().await?;
        admit_sources(&h.db, &source_actor(ALICE), ENV, &source_replacement(selection, Default::default())).await?;

        let mut environment = h.db.begin().await?;
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *environment).await?;
        sqlx::query("SELECT id FROM environments WHERE id=$1 FOR UPDATE").bind(ENV).fetch_one(&mut *environment).await?;
        let mut pending = Vec::new();
        for _ in 0..2 {
            let pool = h.db.clone();
            let body = request.clone();
            pending.push(spawn(async move { Ok(admit_sources(&pool, &source_actor(ALICE), ENV, &body).await) }));
        }
        let barrier = blocked_service(&h.db, &role, holder, 2).await;
        environment.commit().await?;
        let mut responses = Vec::new();
        for task in pending { responses.push(joined(task).await?); }
        barrier?;
        ensure!(responses.iter().filter(|result| result.is_ok()).count() == 1);
        ensure!(responses.iter().filter(|result| matches!(result, Err(AppError::Conflict(_)))).count() == 1);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_environment_access_bindings").fetch_one(&h.db).await?;
        ensure!(count == 1);
        Ok(())
    }.await;
    h.finish(result).await
}

/// Editing a personal access profile while a bound Sandbox is running with an
/// active Pod-scoped `sandbox_workspace_bindings` row must atomically advance
/// `platform_environment_access_bindings.profile_revision` and update
/// `sandbox_workspace_bindings.{managed_credential_clients,projection_selection_sha256}`
/// under the real `codewire_workspace_binding_immutable` trigger (#6736).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn personal_profile_edit_hot_syncs_live_pod_workspace_binding() -> Result<()> {
    const CLAUDE_CREDENTIAL: &str = "synthetic-alice-claude-sign-in";
    const POD_UID: &str = "7a1e2b3c-4d5e-4f6a-8b9c-0d1e2f3a4b5c";
    const CLAIM_UID: &str = "7a1e2b3c-4d5e-4f6a-8b9c-0d1e2f3a4b5d";
    const SANDBOX_UID: &str = "7a1e2b3c-4d5e-4f6a-8b9c-0d1e2f3a4b5e";

    let h = Harness::create().await?;
    let result = async {
        sqlx::query(
            "INSERT INTO platform_credentials(id,user_id,provider,authentication_kind,display_name,status,revocation_generation,material_generation) \
             VALUES ($1,$2,'anthropic','claude_sign_in','Claude Sign-In','active',1,1)",
        )
        .bind(CLAUDE_CREDENTIAL)
        .bind(ALICE)
        .execute(&h.db)
        .await?;

        stopped(&h).await?;
        let profile = h.rpc.create("hot-sync", CREDENTIAL).await?;
        let first = source_binding(&profile);
        let request = source_replacement(Default::default(), first);
        admit_sources(&h.db, &source_actor(ALICE), ENV, &request).await?;

        // Simulate the Sandbox running with an active Pod-scoped workspace binding.
        sqlx::query("UPDATE environments SET state='running', desired_state='started' WHERE id=$1")
            .bind(ENV)
            .execute(&h.db)
            .await?;
        let initial_digest = "0".repeat(64);
        sqlx::query(
            "INSERT INTO sandbox_workspace_bindings(\
                pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid,\
                operation_generation, projection_selection_sha256, managed_credential_clients,\
                credential_scope, interception\
             ) VALUES ($1, $2, 'codewire-sandboxes', 'sandbox-hot-sync', $3, $4, 7, $5, $6, 'pod', true)",
        )
        .bind(POD_UID)
        .bind(ENV)
        .bind(CLAIM_UID)
        .bind(SANDBOX_UID)
        .bind(&initial_digest)
        .bind("v1:codex")
        .execute(&h.db)
        .await?;

        // Edit the bound personal profile to add Claude sign-in while the Sandbox is live.
        let updated = h
            .rpc
            .ok(
                "UpdateAccessProfile",
                Auth::Alice,
                json!({
                    "accessProfileId": id(&profile)?,
                    "expectedRevision": "1",
                    "entries": [
                        { "capabilitySlot": "codex", "credentialId": CREDENTIAL },
                        { "capabilitySlot": "anthropic", "credentialId": CLAUDE_CREDENTIAL }
                    ],
                    "directDeliveryConfirmation": { "environmentIds": [ENV] }
                }),
            )
            .await?;
        ensure!(updated["accessProfile"]["revision"] == "2");

        let (revision, clients, digest): (i64, String, Option<String>) = sqlx::query_as(
            "SELECT b.profile_revision, w.managed_credential_clients, w.projection_selection_sha256 \
             FROM platform_environment_access_bindings b \
             JOIN sandbox_workspace_bindings w ON w.environment_id = b.environment_id \
             WHERE b.environment_id = $1 AND w.pod_uid = $2 AND w.released_at IS NULL",
        )
        .bind(ENV)
        .bind(POD_UID)
        .fetch_one(&h.db)
        .await?;
        ensure!(revision == 2, "expected profile revision 2, got {revision}");
        let decoded = codewire_access::ManagedCredentialClients::decode(&clients)
            .context("decode hot-synced managed_credential_clients")?;
        ensure!(
            decoded.contains(codewire_access::ManagedCredentialClient::Codex)
                && decoded.contains(codewire_access::ManagedCredentialClient::Anthropic)
                && decoded.anthropic_sign_in(),
            "expected codex + anthropic sign-in clients, got {clients:?}"
        );
        let digest = digest.context("expected non-null projection_selection_sha256")?;
        ensure!(
            digest != initial_digest && digest.len() == 64,
            "expected updated 64-hex projection digest, got {digest}"
        );

        // Removing the Anthropic entry clears active projection clients while
        // keeping previously projected hosts intercepted for this Pod's
        // lifetime (#6339), so stale in-memory `cwp1_` placeholders fail closed
        // with 403 `no_credential_selected` instead of leaking upstream.
        let reverted = h
            .rpc
            .ok(
                "UpdateAccessProfile",
                Auth::Alice,
                json!({
                    "accessProfileId": id(&profile)?,
                    "expectedRevision": "2",
                    "entries": [
                        { "capabilitySlot": "codex", "credentialId": CREDENTIAL }
                    ]
                }),
            )
            .await?;
        ensure!(reverted["accessProfile"]["revision"] == "3");
        let (clients_after, digest_after): (String, Option<String>) = sqlx::query_as(
            "SELECT managed_credential_clients, projection_selection_sha256 \
             FROM sandbox_workspace_bindings WHERE pod_uid = $1",
        )
        .bind(POD_UID)
        .fetch_one(&h.db)
        .await?;
        let decoded_after = codewire_access::WorkspaceBindingClients::decode(&clients_after)
            .context("decode reverted WorkspaceBindingClients")?;
        ensure!(
            decoded_after
                .active
                .contains(codewire_access::ManagedCredentialClient::Codex)
                && !decoded_after
                    .active
                    .contains(codewire_access::ManagedCredentialClient::Anthropic)
                && !decoded_after.active.anthropic_sign_in(),
            "expected anthropic cleared from active clients after hot-sync, got {clients_after:?}"
        );
        ensure!(
            decoded_after
                .intercepted
                .contains(codewire_access::ManagedCredentialClient::Codex)
                && decoded_after
                    .intercepted
                    .contains(codewire_access::ManagedCredentialClient::Anthropic)
                && decoded_after.intercepted.anthropic_sign_in(),
            "expected anthropic sign-in hosts retained in intercepted clients after live unset, got {clients_after:?}"
        );
        let intercepts_after =
            codewire_orchestration::egress::assignment::interception_bindings(
                true,
                decoded_after.intercepted,
            )?;
        ensure!(
            intercepts_after
                .iter()
                .any(|item| item.binding.hostname() == "api.anthropic.com")
                && intercepts_after
                    .iter()
                    .any(|item| item.binding.hostname() == "platform.claude.com"),
            "expected api.anthropic.com and platform.claude.com to remain intercepted after unset"
        );
        ensure!(digest_after.as_deref() != Some(digest.as_str()));
        Ok(())
    }
    .await;
    h.finish(result).await
}
