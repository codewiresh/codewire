//! The credentials a hosted Sandbox's profile selects that its agents can't
//! use, named as a local VM's are (#5594). A Sandbox withholds only those
//! capabilities and keeps the rest (#5545), so the result says which, before
//! its next step.

use codewire_client as rpc;
use codewire_project::StoragePlacement;

use crate::commands::credentials::output::CredentialView;
use crate::commands::credentials::output::withheld::{print_withheld_lines, withheld_line};
use crate::commands::lifecycle_output::{bounded, exact_reference_id};
use crate::config::ResolvedPlatformConfig;
use crate::presentation::EnvironmentSourceSelection;

/// One line per withheld credential in the Sandbox's pinned profile
/// revision, in the profile's entry order. Best effort and bounded: a
/// Sandbox that was created or updated is never failed by this notice, so a
/// read that fails or runs out says nothing.
pub(crate) async fn withheld_credentials(
    platform: &ResolvedPlatformConfig,
    selection: Option<&EnvironmentSourceSelection>,
) -> Vec<String> {
    let Some(selection) = selection else {
        return Vec::new();
    };
    bounded(withheld_lines(platform, selection))
        .await
        .unwrap_or_default()
}

/// Uses server-evaluated `withheld_credentials` from `CreateEnvironmentResponse`
/// when available (`Some`), avoiding extra `GetAccessProfile` + `ListCredentials`
/// round trips. Falls back to [`withheld_lines_with_client`] on older servers
/// (`None`), reusing the caller's persistent HTTP/2 `CodewireClient`.
pub(crate) async fn resolve_withheld_credentials(
    client: &rpc::CodewireClient,
    selection: Option<&EnvironmentSourceSelection>,
    from_create_response: Option<&[rpc::WithheldCredential]>,
) -> Vec<String> {
    if let Some(entries) = from_create_response {
        return withheld_credentials_from_response(entries);
    }
    let Some(selection) = selection else {
        return Vec::new();
    };
    bounded(withheld_lines_with_client(client, selection))
        .await
        .unwrap_or_default()
}

/// Formats server-returned withheld credentials with the exact same wording
/// and `--cloud` fix commands as [`withheld_credentials`].
pub(crate) fn withheld_credentials_from_response(
    entries: &[rpc::WithheldCredential],
) -> Vec<String> {
    let Ok(now) = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
    else {
        return Vec::new();
    };
    lines_from_entries(entries, now)
}

fn lines_from_entries(entries: &[rpc::WithheldCredential], now: u64) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| {
            let credential = entry.credential.as_option()?;
            withheld_line(
                &CredentialView::cloud(credential).ok()?,
                &entry.profile_name,
                &entry.capability_slot,
                now,
            )
        })
        .collect()
}

/// Prints `lines` on stderr, before the result's next step.
pub(crate) fn print_withheld(lines: &[String], caps: &crate::output::Capabilities) {
    print_withheld_lines(lines, caps);
}

async fn withheld_lines(
    platform: &ResolvedPlatformConfig,
    selection: &EnvironmentSourceSelection,
) -> anyhow::Result<Vec<String>> {
    let client = crate::environment_client::connect_client(platform)?;
    withheld_lines_with_client(&client, selection).await
}

async fn withheld_lines_with_client(
    client: &rpc::CodewireClient,
    selection: &EnvironmentSourceSelection,
) -> anyhow::Result<Vec<String>> {
    let (Some(binding), Some(revision)) = (&selection.credentials, selection.profile_revision)
    else {
        return Ok(Vec::new());
    };
    let Some((StoragePlacement::Platform, profile_id)) = exact_reference_id(&binding.profile)
    else {
        return Ok(Vec::new());
    };
    let (profile_res, credentials) = tokio::try_join!(
        async {
            client
                .get_access_profile(rpc::GetAccessProfileRequest {
                    selector: Some(rpc::get_access_profile_request::Selector::AccessProfileId(
                        profile_id.to_owned(),
                    )),
                    revision: Some(revision),
                    ..Default::default()
                })
                .await
                .map_err(anyhow::Error::from)
        },
        crate::commands::platform_credentials::list_all(client),
    )?;
    let profile = profile_res
        .access_profile
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("platform omitted credential profile metadata"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    Ok(lines(&profile, &credentials, now))
}

/// The lines for `profile`'s entries among `credentials`. An entry whose
/// credential isn't listed, or has a kind or status this cw doesn't know,
/// says nothing.
fn lines(profile: &rpc::AccessProfile, credentials: &[rpc::Credential], now: u64) -> Vec<String> {
    profile
        .entries
        .iter()
        .filter_map(|entry| {
            let credential = credentials
                .iter()
                .find(|credential| credential.id == entry.credential_id)?;
            withheld_line(
                &CredentialView::cloud(credential).ok()?,
                &profile.name,
                &entry.capability_slot,
                now,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential(
        id: &str,
        provider: &str,
        kind: rpc::CredentialAuthenticationKind,
        status: rpc::CredentialStatus,
    ) -> rpc::Credential {
        rpc::Credential {
            id: id.into(),
            name: "walk".into(),
            provider: provider.into(),
            authentication_kind: kind.into(),
            status: status.into(),
            revocation_generation: 2,
            ..Default::default()
        }
    }

    /// A Sandbox names each credential of its profile its agents can't use,
    /// with the `--cloud` fix, as a local VM does with `--local` (#5594).
    #[test]
    fn a_sandbox_names_each_withheld_credential_with_its_cloud_fix() {
        use rpc::CredentialAuthenticationKind as Kind;
        use rpc::CredentialStatus as Status;
        let profile = rpc::AccessProfile {
            id: "prof_1".into(),
            name: "team work".into(),
            revision: 3,
            entries: vec![
                rpc::AccessProfileEntry {
                    capability_slot: "anthropic".into(),
                    credential_id: "sign_in".into(),
                    ..Default::default()
                },
                rpc::AccessProfileEntry {
                    capability_slot: "openai".into(),
                    credential_id: "key".into(),
                    ..Default::default()
                },
                rpc::AccessProfileEntry {
                    capability_slot: "codex".into(),
                    credential_id: "codex".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let credentials = [
            credential("sign_in", "anthropic", Kind::ClaudeSignIn, Status::Revoked),
            credential("key", "openai", Kind::ApiKey, Status::Expired),
            credential("codex", "openai", Kind::Oauth, Status::Active),
        ];
        assert_eq!(
            lines(&profile, &credentials, 100),
            [
                "! Claude (sign-in) 'walk' in profile 'team work' is revoked\n  cw credentials --cloud connect claude --name walk",
                "! OpenAI API key 'walk' in profile 'team work' has expired\n  cw credentials --cloud --profile 'team work' set openai NAME",
            ]
        );
        assert!(lines(&profile, &credentials[2..], 100).is_empty());
    }

    #[test]
    fn server_withheld_entries_match_legacy_formatting() {
        use rpc::CredentialAuthenticationKind as Kind;
        use rpc::CredentialStatus as Status;
        let entries = vec![
            rpc::WithheldCredential {
                profile_name: "team work".into(),
                capability_slot: "anthropic".into(),
                credential: Some(credential(
                    "sign_in",
                    "anthropic",
                    Kind::ClaudeSignIn,
                    Status::Revoked,
                ))
                .into(),
                ..Default::default()
            },
            rpc::WithheldCredential {
                profile_name: "team work".into(),
                capability_slot: "openai".into(),
                credential: Some(credential("key", "openai", Kind::ApiKey, Status::Expired)).into(),
                ..Default::default()
            },
        ];
        assert_eq!(
            lines_from_entries(&entries, 100),
            [
                "! Claude (sign-in) 'walk' in profile 'team work' is revoked\n  cw credentials --cloud connect claude --name walk",
                "! OpenAI API key 'walk' in profile 'team work' has expired\n  cw credentials --cloud --profile 'team work' set openai NAME",
            ]
        );
        assert!(lines_from_entries(&[], 100).is_empty());
    }
}
