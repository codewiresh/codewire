//! `cw credentials --local delete` (#4717 C6, #7263, #7819). An active
//! credential is asked about once, then revoked and deleted as one step;
//! profiles whose current revision selects it are detached automatically, even
//! when local VMs still reference an earlier revision. What its provider still
//! holds is said after, in the sentences the cloud's delete uses too.

use anyhow::Context as _;
use codewire_access::{CredentialId, CredentialStatus};
use codewire_local_credentials::{
    AuthorityFeature, CredentialRecord, LocalCredentialClient, LocalProviderRevocation,
    LocalProviderRevocationFailure as Failure, LocalProviderRevocationOutcome as Outcome,
};

use super::super::{CredentialDeleteArgs, OutputFormat};
use super::confirm::{self, Change};
use super::output::{self, ProviderAnswer, refusal};
use super::resolve_credential;

pub(super) async fn delete_credential(
    client: &mut LocalCredentialClient,
    args: CredentialDeleteArgs,
) -> anyhow::Result<()> {
    let record = resolve_credential(
        client,
        args.credential
            .as_deref()
            .context("delete requires a credential selector")?,
        None,
    )
    .await?;
    let name = &record.metadata.display_name;
    let active = record.metadata.status != CredentialStatus::Revoked;
    let gate = AuthorityFeature::DeleteGate;
    if active && !gate.served_by(client.info().protocol_version) {
        *client = super::super::connect_local_credential_authority_serving(
            gate,
            "revoke and delete a credential in one step",
        )
        .await?;
    }
    let profiles = selected_profiles(client, &record.metadata.id)
        .await
        .unwrap_or_default();
    let change = Change::Delete {
        active,
        profiles: &profiles,
    };
    if !confirm::confirm("local", name, change, args.yes, OutputFormat::Text)? {
        return Ok(());
    }
    let deleted = if active {
        client
            .delete_credential_revoking_first(&record.metadata.id)
            .await
            .map(|reported| provider_answer(reported.as_ref()))
    } else {
        client
            .delete_credential(&record.metadata.id)
            .await
            .map(|()| ProviderAnswer::NotAsked)
    };
    let answer = match deleted {
        Ok(answer) => answer,
        Err(status) => return Err(failed_delete(client, &record, status).await),
    };
    output::print_done(&output::deleted("local", name));
    if let Some(line) = output::after_deleted(
        record.metadata.provider.as_str(),
        output::authentication_kind_label(record.metadata.authentication_kind),
        answer,
    ) {
        eprintln!("{line}");
    }
    Ok(())
}

/// What a failed delete says. A credential the delete revoked and still lists
/// is finished by running it again; one it no longer lists is pending delete,
/// which the store finishes when it next starts.
async fn failed_delete(
    client: &mut LocalCredentialClient,
    record: &CredentialRecord,
    status: tonic::Status,
) -> anyhow::Error {
    let name = &record.metadata.display_name;
    let failed = anyhow::Error::from(status);
    if record.metadata.status != CredentialStatus::Revoked
        && let Ok(listed) = client.list_credentials().await
    {
        match listed
            .iter()
            .find(|now| now.metadata.id == record.metadata.id)
        {
            None => return failed.context(refusal::revoked_pending_removal(name)),
            Some(now) if now.metadata.status == CredentialStatus::Revoked => {
                return failed.context(refusal::revoked_not_deleted(
                    "local",
                    record.metadata.provider.as_str(),
                    name,
                ));
            }
            Some(_) => {}
        }
    }
    failed.context("delete local credential")
}

/// Profiles whose current revision selects `id` (sorted, unique), detached
/// automatically on delete (#7263).
async fn selected_profiles(
    client: &mut LocalCredentialClient,
    id: &CredentialId,
) -> Result<Vec<String>, tonic::Status> {
    let profiles = client.list_profiles().await?;
    let mut selected: Vec<String> = profiles
        .iter()
        .filter(|profile| {
            profile
                .profile
                .all_credential_ids()
                .any(|selected| selected == id)
        })
        .map(|profile| profile.profile.name.to_string())
        .collect();
    selected.sort();
    selected.dedup();
    Ok(selected)
}

/// Whether an authority at `protocol_version` asks the provider. One from
/// before `ProviderRevocation` revokes without asking, and `cw` says the
/// provider wasn't asked.
pub(super) fn authority_asks_provider(protocol_version: u32) -> bool {
    AuthorityFeature::ProviderRevocation.served_by(protocol_version)
}

/// What the authority reported the provider said; unset means not asked.
/// The same answers as the cloud's (#4908): a token Codewire couldn't read
/// to send means the provider wasn't asked.
pub(super) fn provider_answer(reported: Option<&LocalProviderRevocation>) -> ProviderAnswer {
    use output::NotConfirmedBecause as Because;
    let Some(reported) = reported else {
        return ProviderAnswer::NotAsked;
    };
    match Outcome::try_from(reported.outcome) {
        Ok(Outcome::Confirmed) => ProviderAnswer::Confirmed,
        Ok(Outcome::Failed) => {
            ProviderAnswer::NotConfirmed(match Failure::try_from(reported.failure) {
                Ok(Failure::NotRead) => return ProviderAnswer::NotAsked,
                Ok(Failure::Refused) => {
                    Because::Refused(u16::try_from(reported.http_status).unwrap_or(0))
                }
                Ok(Failure::Unreadable) => Because::Unreadable,
                Ok(Failure::Expired) => Because::Expired,
                _ => Because::Unreachable,
            })
        }
        _ => ProviderAnswer::NotAsked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reported(outcome: Outcome, failure: Failure, http_status: u32) -> LocalProviderRevocation {
        LocalProviderRevocation {
            outcome: outcome.into(),
            failure: failure.into(),
            http_status,
        }
    }

    #[test]
    fn every_reported_outcome_and_failure_maps_to_its_answer() {
        assert!(matches!(provider_answer(None), ProviderAnswer::NotAsked));
        assert!(matches!(
            provider_answer(Some(&reported(Outcome::Confirmed, Failure::Unspecified, 0))),
            ProviderAnswer::Confirmed
        ));
        assert!(matches!(
            provider_answer(Some(&reported(
                Outcome::NotAvailable,
                Failure::Unspecified,
                0
            ))),
            ProviderAnswer::NotAsked
        ));
        assert!(matches!(
            provider_answer(Some(&reported(Outcome::Failed, Failure::NotRead, 0))),
            ProviderAnswer::NotAsked
        ));
        use output::NotConfirmedBecause as Because;
        for (failure, http_status, because) in [
            (Failure::Refused, 400, Because::Refused(400)),
            (Failure::Refused, 70_000, Because::Refused(0)),
            (Failure::Unreadable, 0, Because::Unreadable),
            (Failure::Expired, 0, Because::Expired),
            (Failure::Unavailable, 0, Because::Unreachable),
        ] {
            assert!(
                matches!(
                    provider_answer(Some(&reported(Outcome::Failed, failure, http_status))),
                    ProviderAnswer::NotConfirmed(said) if said == because
                ),
                "{failure:?}"
            );
        }
    }

    #[test]
    fn an_authority_before_provider_revocation_revokes_without_asking() {
        let since = AuthorityFeature::ProviderRevocation.since();
        assert!(!authority_asks_provider(since - 1));
        assert!(authority_asks_provider(since));
        // What such a delete then says of a ChatGPT sign-in.
        let line = output::at_provider("openai", "oauth", ProviderAnswer::NotAsked).unwrap();
        assert!(line.contains("stays valid"), "{line}");
    }
}
