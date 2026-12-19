//! Profile slot parsing, normalization, and provider/kind compatibility.
//!
//! `claude` is accepted as a case-insensitive CLI input alias for the canonical
//! `anthropic` profile slot (#6820); stored and wire slots stay canonical.

use anyhow::Context as _;
use clap::builder::{PossibleValue, PossibleValuesParser, StringValueParser, TypedValueParser};
use codewire_access::{CapabilitySlot, CredentialAuthKind, ProviderId, builtin_provider_catalog};

use super::GITHUB_ALWAYS_INCLUDED;
use crate::commands::{CredentialProfileSetArgs, trimmed_required};

/// Canonical profile slots, in `set`'s picker order.
pub(in crate::commands) const PROFILE_SLOTS: [&str; 12] = [
    "codex",
    "openai",
    "github",
    "anthropic",
    "gemini",
    "amp",
    "kimi",
    "zai",
    "antigravity",
    "ssh",
    "registry",
    "bound",
];

/// CLI input alias for the canonical `anthropic` profile slot (#6820).
pub(in crate::commands) const CLAUDE_SLOT_ALIAS: &str = "claude";

/// A profile slot, in `set` and `unset`.
pub(in crate::commands) const SLOT_HELP: &str =
    "Which of the profile's providers (claude is an alias for anthropic)";

/// Error message naming every supported profile slot.
pub(in crate::commands) const UNSUPPORTED_PROFILE_SLOT: &str = "unsupported provider; use codex, openai, github, anthropic (or claude), gemini, amp, kimi, zai, antigravity, ssh, registry or bound";

/// The providers whose credentials a profile may hold.
pub(super) const PROFILE_PROVIDERS: [&str; 10] = [
    "openai",
    "anthropic",
    "github",
    "google",
    "amp",
    "kimi",
    "zai",
    "ssh",
    "registry",
    "bound",
];

/// Canonical profile slot for user input, accepting `claude` as a
/// case-insensitive alias for `anthropic` (#6820).
pub(in crate::commands) fn canonical_profile_slot(value: &str) -> Option<&'static str> {
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case(CLAUDE_SLOT_ALIAS) {
        return Some("anthropic");
    }
    PROFILE_SLOTS
        .into_iter()
        .find(|slot| slot.eq_ignore_ascii_case(trimmed))
}

/// Clap value parser for profile slots (`set` and `unset`), normalizing
/// `claude` and case variants to the canonical slot name at the CLI edge.
#[derive(Clone, Debug)]
pub(in crate::commands) struct ProfileSlotParser;

impl TypedValueParser for ProfileSlotParser {
    type Value = String;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<Self::Value, clap::Error> {
        let raw = StringValueParser::new().parse_ref(cmd, arg, value)?;
        if let Some(canonical) = canonical_profile_slot(&raw) {
            return Ok(canonical.to_owned());
        }
        PossibleValuesParser::new(profile_slot_possible_values()).parse_ref(cmd, arg, value)
    }

    fn possible_values(&self) -> Option<Box<dyn Iterator<Item = PossibleValue> + '_>> {
        Some(Box::new(profile_slot_possible_values().into_iter()))
    }
}

fn profile_slot_possible_values() -> Vec<PossibleValue> {
    PROFILE_SLOTS
        .into_iter()
        .map(|slot| {
            let value = PossibleValue::new(slot);
            if slot == "anthropic" {
                value.alias(CLAUDE_SLOT_ALIAS)
            } else {
                value
            }
        })
        .collect()
}

/// What `--profile P use NAME` does for a credential's provider and kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::commands) enum UseSlotChoice {
    /// GitHub is included in every profile; `use` creates a new profile with no
    /// entries, or leaves an existing profile unchanged.
    GitHubOnly,
    /// A single canonical profile slot.
    Slot(&'static str),
    /// An OpenAI API key fits both `codex` and `openai`.
    OpenAiApiKey,
}

/// Infer the profile entry for `--profile P use NAME` from a credential's
/// provider and authentication kind (#5480, #4944).
pub(in crate::commands) fn use_slot_for(
    provider: &ProviderId,
    kind: CredentialAuthKind,
) -> anyhow::Result<UseSlotChoice> {
    match provider.as_str() {
        "github" => return Ok(UseSlotChoice::GitHubOnly),
        "registry" => return Ok(UseSlotChoice::Slot("registry")),
        "bound" => return Ok(UseSlotChoice::Slot("bound")),
        "openai" if kind == CredentialAuthKind::ApiKey => return Ok(UseSlotChoice::OpenAiApiKey),
        _ => {}
    }
    if let Some(row) = codewire_access::CREDENTIAL_TYPES
        .iter()
        .find(|row| row.provider == provider.as_str() && row.form == kind)
        && let [slot] = row.slots
    {
        return Ok(UseSlotChoice::Slot(slot));
    }
    match (provider.as_str(), kind) {
        ("anthropic", _) => Ok(UseSlotChoice::Slot("anthropic")),
        ("ssh", CredentialAuthKind::SshKey) => Ok(UseSlotChoice::Slot("ssh")),
        _ => anyhow::bail!("this credential can't be placed in a profile"),
    }
}

/// Choose between `codex` and `openai` for an OpenAI API key passed to `use`.
pub(in crate::commands) fn resolve_openai_api_key_slot(
    profile: &str,
    name: &str,
    placement: crate::commands::storage_placement::StoragePlacement,
    output: crate::commands::OutputFormat,
) -> anyhow::Result<&'static str> {
    if matches!(output, crate::commands::OutputFormat::Text)
        && crate::commands::guided::available(output)
    {
        let index = crate::commands::guided::choose(
            "Which entry should this OpenAI API key fill?",
            &[
                crate::commands::guided::Choice::new("Codex", "the `codex` command"),
                crate::commands::guided::Choice::new(
                    "OpenAI API",
                    "your own code and other tools that call the OpenAI API",
                ),
            ],
        )?;
        return Ok(if index == 0 { "codex" } else { "openai" });
    }
    let prefix = if placement == crate::commands::storage_placement::StoragePlacement::Local {
        "cw credentials --local"
    } else {
        "cw credentials"
    };
    let next = format!(
        "{prefix} --profile {} set codex {}",
        crate::commands::platform_commands::shell_word(profile),
        crate::commands::platform_commands::shell_word(name),
    );
    Err(crate::error_report::with_next_step(
        anyhow::anyhow!("credential {name:?} fits Codex and OpenAI API; choose one with `set`"),
        next,
    ))
}

/// Refusal when `set github` is attempted, pointing to `use` when a GitHub
/// connection exists or `connect github` when none does (#5480).
pub(in crate::commands) fn github_set_refusal(
    placement: Option<crate::commands::storage_placement::StoragePlacement>,
    profile: Option<&str>,
    credential_name: Option<&str>,
    has_github_connection: bool,
) -> anyhow::Error {
    if has_github_connection && let Some(name) = credential_name {
        let profile_arg = profile.unwrap_or("PROFILE");
        let prefix =
            if placement == Some(crate::commands::storage_placement::StoragePlacement::Local) {
                "cw credentials --local"
            } else {
                "cw credentials"
            };
        let next = format!(
            "{prefix} --profile {} use {}",
            crate::commands::platform_commands::shell_word(profile_arg),
            crate::commands::platform_commands::shell_word(name),
        );
        return crate::error_report::with_next_step(
            anyhow::anyhow!(
                "every profile includes your one GitHub connection; to make a profile with only GitHub:"
            ),
            next,
        );
    }
    crate::error_report::with_next_step(
        anyhow::anyhow!(GITHUB_ALWAYS_INCLUDED),
        "cw credentials connect github",
    )
}

/// The credential a `profile set` selects; every slot names exactly one.
pub(in crate::commands) fn profile_set_credential(
    args: &CredentialProfileSetArgs,
) -> anyhow::Result<&str> {
    if args.slot.as_deref().and_then(canonical_profile_slot) == Some("github") {
        return Err(github_set_refusal(
            None,
            (!args.profile.is_empty()).then_some(args.profile.as_str()),
            args.credential.as_deref(),
            false,
        ));
    }
    args.credential
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("select a credential for this provider"))
}

/// Whether `slot` selects the multi-entry container registry binding surface.
pub(in crate::commands) fn is_registry_slot(slot: &str) -> bool {
    canonical_profile_slot(slot) == Some("registry")
}

/// Whether `slot` selects the multi-entry host-bound token binding surface.
pub(in crate::commands) fn is_bound_slot(slot: &str) -> bool {
    canonical_profile_slot(slot) == Some("bound")
}

/// The provider whose credentials a profile slot takes, so `set SLOT NAME`
/// needs no `PROVIDER/` (#4928): derived from `CREDENTIAL_TYPES` for every
/// selectable slot (GitHub has no profile slot).
pub(in crate::commands) fn slot_provider(slot: &str) -> Option<&'static str> {
    let canonical = canonical_profile_slot(slot)?;
    if canonical == "github" {
        return None;
    }
    if canonical == "registry" {
        return Some("registry");
    }
    if canonical == "bound" {
        return Some("bound");
    }
    codewire_access::CREDENTIAL_TYPES
        .iter()
        .find(|row| row.slots.contains(&canonical))
        .map(|row| row.provider)
}

/// Validate a credential being attached via `set bound NAME` and return its
/// bound profile entry slot (`bound/<credential_id>`).
pub(in crate::commands) fn profile_bound_slot_for(
    name: &str,
    provider: &ProviderId,
    kind: CredentialAuthKind,
    credential_id: &str,
) -> anyhow::Result<String> {
    if provider.as_str() == "bound" && kind == CredentialAuthKind::AccessToken {
        let bound = codewire_access::BoundCredentialSlot::new(
            codewire_access::CredentialId::parse(credential_id)
                .context("invalid host-bound credential id")?,
        );
        return Ok(bound.to_string());
    }
    let label = crate::commands::credentials::output::authentication_kind_label;
    let kind_name =
        crate::commands::credentials::output::kind_label(provider.as_str(), label(kind));
    anyhow::bail!(crate::commands::credentials::output::refusal::wrong_kind(
        name,
        &kind_name,
        "bound",
        &["Host-bound token".to_owned()],
    ))
}

/// Validate a credential being attached via `set registry NAME` and return its
/// bound profile entry slot (`bound/<credential_id>`).
pub(in crate::commands) fn profile_registry_slot_for(
    name: &str,
    provider: &ProviderId,
    kind: CredentialAuthKind,
    credential_id: &str,
) -> anyhow::Result<String> {
    if provider.as_str() == "registry" && kind == CredentialAuthKind::AccessToken {
        let bound = codewire_access::BoundCredentialSlot::new(
            codewire_access::CredentialId::parse(credential_id)
                .context("invalid registry credential id")?,
        );
        return Ok(bound.to_string());
    }
    let label = crate::commands::credentials::output::authentication_kind_label;
    let kind_name =
        crate::commands::credentials::output::kind_label(provider.as_str(), label(kind));
    anyhow::bail!(crate::commands::credentials::output::refusal::wrong_kind(
        name,
        &kind_name,
        "registry",
        &["Container registry".to_owned()],
    ))
}

pub(in crate::commands) fn supported_profile_slot(
    value: &str,
    provider: &ProviderId,
    kind: CredentialAuthKind,
) -> anyhow::Result<CapabilitySlot> {
    let canonical = canonical_profile_slot(value).context(UNSUPPORTED_PROFILE_SLOT)?;
    let slot = CapabilitySlot::parse(canonical).context(UNSUPPORTED_PROFILE_SLOT)?;
    let catalog = builtin_provider_catalog();
    let policy = catalog
        .get(provider)
        .and_then(|definition| definition.capabilities.get(&slot))
        .context("this credential can't serve that provider")?;
    anyhow::ensure!(
        policy.authentication_kinds.contains(&kind),
        "credential authentication kind is unsupported for this capability"
    );
    Ok(slot)
}

/// The slot `value` names in a profile, for the credential `name`; a
/// credential of a kind the slot doesn't take is refused in one sentence
/// that names the kinds it does take (#4938).
pub(in crate::commands) fn profile_slot_for(
    name: &str,
    value: &str,
    provider: &ProviderId,
    kind: CredentialAuthKind,
) -> anyhow::Result<CapabilitySlot> {
    supported_profile_slot(value, provider, kind).map_err(|error| {
        match canonical_profile_slot(value).and_then(|slot| CapabilitySlot::parse(slot).ok()) {
            Some(slot) => {
                let label = crate::commands::credentials::output::authentication_kind_label;
                let kind = crate::commands::credentials::output::kind_label(
                    provider.as_str(),
                    label(kind),
                );
                anyhow::anyhow!(crate::commands::credentials::output::refusal::wrong_kind(
                    name,
                    &kind,
                    slot.as_str(),
                    &slot_takes(&slot),
                ))
            }
            None => error,
        }
    })
}

/// Canonical profile slot for `unset`, refusing `github` and unknown slots
/// and normalizing aliases such as `claude` -> `anthropic` (#6820).
pub(in crate::commands) fn profile_unset_slot(value: &str) -> anyhow::Result<CapabilitySlot> {
    let value = trimmed_required(value, "provider")?;
    let canonical = canonical_profile_slot(value).context(UNSUPPORTED_PROFILE_SLOT)?;
    anyhow::ensure!(canonical != "github", GITHUB_ALWAYS_INCLUDED);
    CapabilitySlot::parse(canonical).context(UNSUPPORTED_PROFILE_SLOT)
}

/// The kinds a profile's `slot` takes, by name, from the provider catalog.
fn slot_takes(slot: &CapabilitySlot) -> Vec<String> {
    let catalog = builtin_provider_catalog();
    let mut takes = Vec::new();
    for provider in PROFILE_PROVIDERS {
        let Ok(id) = ProviderId::parse(provider) else {
            continue;
        };
        let Some(policy) = catalog
            .get(&id)
            .and_then(|definition| definition.capabilities.get(slot))
        else {
            continue;
        };
        for kind in &policy.authentication_kinds {
            let label = crate::commands::credentials::output::authentication_kind_label(*kind);
            takes.push(crate::commands::credentials::output::kind_label(
                provider, label,
            ));
        }
    }
    takes
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::commands::{CredentialsArgs, CredentialsCommand};
    use crate::{Cli, Command};

    #[test]
    fn claude_alias_normalizes_case_insensitively_to_anthropic() {
        for input in [
            "claude",
            "Claude",
            "CLAUDE",
            " claude ",
            "anthropic",
            "ANTHROPIC",
        ] {
            assert_eq!(
                canonical_profile_slot(input),
                Some("anthropic"),
                "{input:?}"
            );
            assert_eq!(slot_provider(input), Some("anthropic"), "{input:?}");
            assert_eq!(
                profile_unset_slot(input).unwrap().as_str(),
                "anthropic",
                "{input:?}"
            );
        }
        assert_eq!(canonical_profile_slot("unknown"), None);
        assert!(
            profile_unset_slot("github")
                .unwrap_err()
                .to_string()
                .contains("credentials connect github")
        );
        assert!(
            profile_unset_slot("gitlab")
                .unwrap_err()
                .to_string()
                .contains("anthropic (or claude)")
        );
    }

    #[test]
    fn each_selectable_slot_maps_to_one_registry_provider() {
        for slot in PROFILE_SLOTS {
            if slot == "github" {
                assert_eq!(slot_provider(slot), None);
                continue;
            }
            let providers: std::collections::BTreeSet<&str> = codewire_access::CREDENTIAL_TYPES
                .iter()
                .filter(|row| {
                    row.slots.contains(&slot)
                        || (slot == "registry"
                            && row.flow == codewire_access::CredentialFlow::Registry)
                        || (slot == "bound" && row.flow == codewire_access::CredentialFlow::Bound)
                })
                .map(|row| row.provider)
                .collect();
            assert_eq!(providers.len(), 1, "slot {slot} maps to {providers:?}");
            let expected = *providers.iter().next().unwrap();
            assert_eq!(slot_provider(slot), Some(expected), "{slot}");
        }
    }

    #[test]
    fn claude_alias_accepts_every_anthropic_kind_and_refuses_other_providers() {
        let anthropic = ProviderId::parse("anthropic").unwrap();
        for kind in [
            CredentialAuthKind::ApiKey,
            CredentialAuthKind::OAuth,
            CredentialAuthKind::ClaudeSignIn,
        ] {
            for input in ["claude", "CLAUDE", "anthropic"] {
                let slot = profile_slot_for("my-claude", input, &anthropic, kind).unwrap();
                assert_eq!(slot.as_str(), "anthropic", "{input} {kind:?}");
            }
        }
        let openai = ProviderId::parse("openai").unwrap();
        let err = profile_slot_for("work", "claude", &openai, CredentialAuthKind::ApiKey)
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("\"work\" is an OpenAI API key; a profile's anthropic slot takes "),
            "{err}"
        );
    }

    #[test]
    fn cli_parses_claude_slot_alias_to_canonical_anthropic_in_both_placements() {
        for placement in ["--local", "--cloud"] {
            for input in ["claude", "Claude", "CLAUDE"] {
                let cli = Cli::try_parse_from([
                    "cw",
                    "credentials",
                    placement,
                    "--profile=work",
                    "set",
                    input,
                    "my-claude",
                ])
                .unwrap();
                let Command::Credentials(CredentialsArgs {
                    command: Some(CredentialsCommand::Set(args)),
                    ..
                }) = cli.command
                else {
                    panic!("expected credentials set");
                };
                assert_eq!(
                    args.slot.as_deref(),
                    Some("anthropic"),
                    "{placement} {input}"
                );

                let cli = Cli::try_parse_from([
                    "cw",
                    "credentials",
                    placement,
                    "--profile=work",
                    "unset",
                    input,
                ])
                .unwrap();
                let Command::Credentials(CredentialsArgs {
                    command: Some(CredentialsCommand::Unset(args)),
                    ..
                }) = cli.command
                else {
                    panic!("expected credentials unset");
                };
                assert_eq!(args.slot, "anthropic", "{placement} {input}");
            }
        }
    }

    #[test]
    fn use_slot_infers_github_only_and_every_credential_kind() {
        let cases = [
            (
                "github",
                CredentialAuthKind::GitHubApp,
                UseSlotChoice::GitHubOnly,
            ),
            (
                "github",
                CredentialAuthKind::OAuth,
                UseSlotChoice::GitHubOnly,
            ),
            (
                "openai",
                CredentialAuthKind::OAuth,
                UseSlotChoice::Slot("codex"),
            ),
            (
                "openai",
                CredentialAuthKind::ApiKey,
                UseSlotChoice::OpenAiApiKey,
            ),
            (
                "anthropic",
                CredentialAuthKind::ApiKey,
                UseSlotChoice::Slot("anthropic"),
            ),
            (
                "anthropic",
                CredentialAuthKind::AccessToken,
                UseSlotChoice::Slot("anthropic"),
            ),
            (
                "anthropic",
                CredentialAuthKind::ClaudeSignIn,
                UseSlotChoice::Slot("anthropic"),
            ),
            (
                "google",
                CredentialAuthKind::ApiKey,
                UseSlotChoice::Slot("gemini"),
            ),
            (
                "google",
                CredentialAuthKind::OAuth,
                UseSlotChoice::Slot("antigravity"),
            ),
            (
                "amp",
                CredentialAuthKind::ApiKey,
                UseSlotChoice::Slot("amp"),
            ),
            (
                "ssh",
                CredentialAuthKind::SshKey,
                UseSlotChoice::Slot("ssh"),
            ),
            (
                "registry",
                CredentialAuthKind::AccessToken,
                UseSlotChoice::Slot("registry"),
            ),
            (
                "bound",
                CredentialAuthKind::AccessToken,
                UseSlotChoice::Slot("bound"),
            ),
        ];
        for (provider, kind, expected) in cases {
            let provider_id = ProviderId::parse(provider).unwrap();
            assert_eq!(
                use_slot_for(&provider_id, kind).unwrap(),
                expected,
                "{provider} {kind:?}"
            );
        }
    }

    #[test]
    fn github_set_refusal_guides_to_use_when_connected_and_connect_when_not() {
        let with_conn = github_set_refusal(
            Some(crate::commands::storage_placement::StoragePlacement::Platform),
            Some("walk-gh-two"),
            Some("walk-gh"),
            true,
        );
        assert!(format!("{with_conn:#}").contains(
            "every profile includes your one GitHub connection; to make a profile with only GitHub:"
        ));
        assert_eq!(
            crate::error_report::next_step(&with_conn).as_deref(),
            Some("cw credentials --profile walk-gh-two use walk-gh")
        );

        let local_with_conn = github_set_refusal(
            Some(crate::commands::storage_placement::StoragePlacement::Local),
            Some("walk-gh-two"),
            Some("walk-gh"),
            true,
        );
        assert_eq!(
            crate::error_report::next_step(&local_with_conn).as_deref(),
            Some("cw credentials --local --profile walk-gh-two use walk-gh")
        );

        let without_conn = github_set_refusal(
            Some(crate::commands::storage_placement::StoragePlacement::Platform),
            Some("walk-gh-x"),
            Some("walk-gh"),
            false,
        );
        assert!(
            format!("{without_conn:#}")
                .contains("every profile includes your one GitHub connection")
        );
        assert_eq!(
            crate::error_report::next_step(&without_conn).as_deref(),
            Some("cw credentials connect github")
        );
    }

    #[test]
    fn openai_api_key_use_refuses_in_json_mode_with_set_next_step() {
        let err = resolve_openai_api_key_slot(
            "work",
            "oa-key",
            crate::commands::storage_placement::StoragePlacement::Platform,
            crate::commands::OutputFormat::Json,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("fits Codex and OpenAI API; choose one with `set`"));
        assert_eq!(
            crate::error_report::next_step(&err).as_deref(),
            Some("cw credentials --profile work set codex oa-key")
        );
    }
}
