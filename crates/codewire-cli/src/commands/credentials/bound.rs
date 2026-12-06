//! `cw credentials --local add bound`: add a generic host-bound `header`
//! (bearer / custom header) or `basic` (HTTP Basic / Git over HTTPS)
//! credential to the local credential authority (#5043).

use codewire_access::{
    BoundCredentialBinding, CredentialAuthKind, ReservedHosts, StoredBoundCredentialBinding,
};
use codewire_local_credentials::{
    AuthorityFeature, CredentialRecord, LocalCredentialClient, NewBoundCredential,
};
use codewire_protected_store::ProtectedValue;

use super::names::local_kind;
use super::output::save_refusal::{Kind, Save};
use super::{
    CredentialAddArgs, CredentialProfileCommand, CredentialsCommand, OutputFormat,
    local_save_error, print_credentials, remember_local, store_wait,
};
use crate::commands::credential_input::{
    AddKind, CredentialExecution, CredentialOperation, add_kind, admit_name, is_bound_slot,
    prompt_credential_material,
};
use crate::commands::platform_credentials::resolve_bound_input;

/// Whether `operation` requires [`AuthorityFeature::BoundCredentials`].
pub(super) fn required_feature(
    operation: &CredentialOperation,
) -> Option<(AuthorityFeature, &'static str)> {
    let needed = match operation {
        CredentialOperation::Credential(command) => matches!(
            command.as_ref(),
            CredentialsCommand::Add(add) if add.provider.as_deref().and_then(add_kind) == Some(AddKind::Bound)
        ),
        CredentialOperation::Profile(CredentialProfileCommand::Set(args)) => {
            args.slot.as_deref().is_some_and(is_bound_slot)
        }
        CredentialOperation::Profile(CredentialProfileCommand::Unset(args)) => {
            is_bound_slot(&args.slot)
        }
        _ => false,
    };
    needed.then_some((
        AuthorityFeature::BoundCredentials,
        "a host-bound credential",
    ))
}

/// Validate new token bytes against a local bound credential's fixed binding
/// before sending a rotation RPC.
pub(super) fn validate_rotated_material(
    record: &CredentialRecord,
    material: &ProtectedValue,
) -> anyhow::Result<()> {
    if let Some(binding) = record.metadata.bound_binding.as_ref() {
        let parsed = binding
            .parse(&ReservedHosts::default())
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        parsed
            .validate_value(material.expose_secret())
            .map_err(|err| anyhow::anyhow!("{err}"))?;
    }
    Ok(())
}

/// Add a generic host-bound credential in the local credential store.
pub(super) async fn add_bound(
    client: &mut LocalCredentialClient,
    args: &CredentialAddArgs,
    execution: &mut CredentialExecution,
) -> anyhow::Result<()> {
    let (input, parsed) = resolve_bound_input(args)?;
    // Admit the name before asking for the hidden token value, as in the cloud.
    let records = store_wait::waiting_on_store(false, client.list_credentials()).await?;
    admit_name("bound", &input.name, &records, None, local_kind)?;
    let material = prompt_credential_material("bound", CredentialAuthKind::AccessToken)?;
    let record = save_bound(
        client,
        input.name,
        &parsed,
        material,
        args.expires_at,
        execution,
    )
    .await?;
    print_credentials(&[record], OutputFormat::Text)
}

pub(super) async fn save_bound(
    client: &mut LocalCredentialClient,
    name: String,
    parsed: &BoundCredentialBinding,
    material: ProtectedValue,
    expires_at_unix: Option<u64>,
    execution: &mut CredentialExecution,
) -> anyhow::Result<CredentialRecord> {
    parsed
        .validate_value(material.expose_secret())
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let save = Save {
        placement: "local",
        kind: Kind::Write {
            command: "add bound",
            provider: "bound",
            what: "Host-bound token",
        },
        name: &name,
    };
    let input = NewBoundCredential {
        display_name: name.clone(),
        binding: StoredBoundCredentialBinding::from(parsed),
        expires_at_unix,
    };
    let record = store_wait::waiting_on_store(false, client.add_bound_credential(input, material))
        .await
        .map_err(|status| local_save_error(save, &status))?;
    remember_local(&record, execution);
    Ok(record)
}

#[cfg(test)]
pub(super) async fn add_bound_with_material_for_test(
    client: &mut LocalCredentialClient,
    args: &CredentialAddArgs,
    material: ProtectedValue,
    execution: &mut CredentialExecution,
) -> anyhow::Result<CredentialRecord> {
    let (input, parsed) = resolve_bound_input(args)?;
    let records = store_wait::waiting_on_store(false, client.list_credentials()).await?;
    admit_name("bound", &input.name, &records, None, local_kind)?;
    save_bound(
        client,
        input.name,
        &parsed,
        material,
        args.expires_at,
        execution,
    )
    .await
}
