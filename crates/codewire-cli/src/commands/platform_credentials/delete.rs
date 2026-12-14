//! `cw credentials --cloud delete` (#4717 C6, #6211, #7263, #7819).

use anyhow::Context as _;
use codewire_client::{self as rpc, CodewireClient};

use super::super::OutputFormat;
use super::super::credentials::confirm;
use super::super::credentials::output::{self, refusal};
use super::super::platform_profiles;
use super::{provider_answer, service_reason};

/// `cw credentials --cloud delete` (#4717 C6, #6211, #7263, #7819), as the
/// local delete: profiles whose current revision selects the credential are
/// named in the confirmation prompt and detached automatically in the delete
/// transaction, even when Sandboxes still reference an earlier revision. An
/// active credential is revoked and deleted in one step on the service, which
/// asks its provider too; then the provider's answer is said.
pub(super) async fn delete_credential(
    client: &CodewireClient,
    current: rpc::Credential,
    server: Option<&str>,
    yes: bool,
) -> anyhow::Result<()> {
    let profiles = platform_profiles::list_profiles(client)
        .await
        .context("list cloud profiles before deleting a credential")?;
    let mut selected_profiles: Vec<String> = profiles
        .iter()
        .filter(|profile| profile_selects(profile, &current.id))
        .map(|profile| profile.name.clone())
        .collect();
    selected_profiles.sort();
    selected_profiles.dedup();
    let active = current.status != rpc::CredentialStatus::Revoked;
    let change = confirm::Change::Delete {
        active,
        profiles: &selected_profiles,
    };
    if !confirm::confirm_on_server(
        "cloud",
        &current.name,
        server,
        change,
        yes,
        OutputFormat::Text,
    )? {
        return Ok(());
    }
    let deleted = client
        .delete_credential(rpc::DeleteCredentialRequest {
            credential_id: current.id.clone(),
            expected_revocation_generation: current.revocation_generation,
            revoke_first: active,
            ..Default::default()
        })
        .await;
    let answer = match deleted {
        Ok(response) => provider_answer(response.provider_revocation.as_option()),
        Err(error) if active && refuses_active_delete(&error) => {
            anyhow::bail!(refusal::server_too_old(&current.name))
        }
        Err(error) => {
            return Err(anyhow::Error::from(error).context(
                "delete exact cloud credential revision; inspect metadata before retrying an uncertain result",
            ));
        }
    };
    output::print_done(&output::deleted("cloud", &current.name));
    // It is deleted: a kind this cw cannot name only drops the line after.
    if let Some(line) = output::CredentialView::cloud(&current)
        .ok()
        .and_then(|view| output::after_deleted(view.provider(), view.authentication_kind(), answer))
    {
        eprintln!("{line}");
    }
    Ok(())
}

fn profile_selects(profile: &rpc::AccessProfile, credential_id: &str) -> bool {
    profile
        .entries
        .iter()
        .any(|entry| entry.credential_id == credential_id)
}

/// A service that predates `revoke_first` refuses an active credential's
/// delete, with no reason, and changes nothing.
fn refuses_active_delete(error: &rpc::ClientError) -> bool {
    error.code() == rpc::ErrorCode::FailedPrecondition
        && service_reason(error).is_none()
        && error.message() == "credential must be revoked before deletion"
}
