//! `cw credentials --cloud delete` (#4717 C6, #6211, #7263).

use std::collections::BTreeMap;

use anyhow::Context as _;
use codewire_client::{self as rpc, CodewireClient};

use super::super::OutputFormat;
use super::super::credentials::confirm;
use super::super::credentials::output::{
    self, BoundHolder, BoundRevision, ProviderAnswer, refusal,
};
use super::super::platform_profiles;
use super::{provider_answer, service_reason};

/// The service's in-use refusal (#6211); nothing changed.
pub(super) const CREDENTIAL_IN_USE: &str = "CREDENTIAL_IN_USE";

/// `cw credentials --cloud delete` (#4717 C6, #6211, #7263), as the local
/// delete: a credential a Sandbox still uses (bound to a current or earlier
/// profile revision) is refused before the question, naming what frees it.
/// Profiles with no bound Sandbox are detached automatically in the delete
/// transaction. An active credential is revoked and deleted in one step on the
/// service, which refuses it unchanged if a Sandbox still uses it, and asks
/// its provider too; then the provider's answer is said.
pub(super) async fn delete_credential(
    client: &CodewireClient,
    current: rpc::Credential,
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
    let sandboxes = held_by_sandboxes(client, &current.id, &profiles).await?;
    if !sandboxes.is_empty() {
        anyhow::bail!(refusal::held_by_vms("cloud", &current.name, &sandboxes));
    }
    let active = current.status != rpc::CredentialStatus::Revoked;
    let change = confirm::Change::Delete {
        active,
        profiles: &selected_profiles,
    };
    if !confirm::confirm("cloud", &current.name, change, yes, OutputFormat::Text)? {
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
        Err(error) if service_reason(&error) == Some(CREDENTIAL_IN_USE) => {
            anyhow::bail!(refusal::still_in_use("cloud", &current.name))
        }
        // A service from before `revoke_first` also predates automatic profile
        // detach: refuse before revoking when a profile still selects the
        // credential so we do not leave it revoked on an in-use delete failure.
        Err(error) if active && refuses_active_delete(&error) => {
            if !selected_profiles.is_empty() {
                anyhow::bail!(refusal::in_profiles_on_older_server(
                    "cloud",
                    &current.name,
                    &selected_profiles
                ));
            }
            revoke_then_delete(client, &current).await?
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

/// The two steps a service that predates `revoke_first` needs: the revoke
/// asks the provider, and a delete that then fails says to run it again.
async fn revoke_then_delete(
    client: &CodewireClient,
    current: &rpc::Credential,
) -> anyhow::Result<ProviderAnswer> {
    // Codewire's own revoke failing stops here: nothing is deleted.
    let revoked = client.revoke_credential(rpc::RevokeCredentialRequest {
        credential_id: current.id.clone(),
        expected_revocation_generation: current.revocation_generation,
        ..Default::default()
    }).await.context("revoke exact cloud credential revision; inspect metadata before retrying an uncertain result")?;
    let revision = revoked
        .credential
        .as_option()
        .context("the cloud omitted revoked metadata")?
        .revocation_generation;
    client
        .delete_credential(rpc::DeleteCredentialRequest {
            credential_id: current.id.clone(),
            expected_revocation_generation: revision,
            ..Default::default()
        })
        .await
        .context(refusal::revoked_not_deleted(
            "cloud",
            &current.provider,
            &current.name,
        ))?;
    Ok(provider_answer(revoked.provider_revocation.as_option()))
}

/// The Sandboxes, by name with their profile's and whether that profile's
/// current revision still selects the credential (#6211, #7263). Each
/// organization's environments are listed once, and a profile's revisions only
/// when a Sandbox is on an earlier one.
async fn held_by_sandboxes(
    client: &CodewireClient,
    credential_id: &str,
    profiles: &[rpc::AccessProfile],
) -> anyhow::Result<Vec<BoundHolder>> {
    let organizations = client
        .list_organizations(rpc::ListOrganizationsRequest::default())
        .await
        .context("list organizations before deleting a credential")?
        .organizations;
    let mut holders = Vec::new();
    let mut earlier = Vec::new();
    for organization in organizations
        .into_iter()
        .filter_map(|membership| membership.organization.into_option())
    {
        let environments = client
            .list_environments(rpc::ListEnvironmentsRequest {
                org_id: organization.id,
                ..Default::default()
            })
            .await
            .context("list Sandboxes before deleting a credential")?
            .environments;
        for environment in environments {
            let Some(selection) = environment.source_selection.as_option() else {
                continue;
            };
            let (Some(binding), Some(revision)) = (
                selection.credentials.as_option(),
                selection.profile_revision,
            ) else {
                continue;
            };
            let Some(profile) = profiles.iter().find(|profile| {
                binding.profile.strip_prefix("platform:id:") == Some(profile.id.as_str())
            }) else {
                continue;
            };
            if revision == profile.revision {
                if profile_selects(profile, credential_id) {
                    holders.push(BoundHolder {
                        environment: environment.name,
                        profile: profile.name.clone(),
                        revision: BoundRevision::Current,
                    });
                }
            } else {
                earlier.push((environment.name, profile, revision));
            }
        }
    }
    let mut revisions = BTreeMap::new();
    for (environment, profile, revision) in earlier {
        if !revisions.contains_key(&profile.id) {
            let listed = platform_profiles::list_revisions(client, &profile.id).await?;
            revisions.insert(profile.id.clone(), listed);
        }
        let selects = revisions[&profile.id]
            .iter()
            .filter_map(|listed| listed.access_profile.as_option())
            .any(|listed| listed.revision == revision && profile_selects(listed, credential_id));
        if selects {
            holders.push(BoundHolder {
                environment,
                profile: profile.name.clone(),
                revision: if profile_selects(profile, credential_id) {
                    BoundRevision::Current
                } else {
                    BoundRevision::Earlier
                },
            });
        }
    }
    Ok(holders)
}
