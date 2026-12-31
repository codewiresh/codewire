//! What `cw credentials` prints for a credential or a profile, in both
//! placements (#4717 C1): one table and one JSON shape, with the placement
//! as a field, so the same script reads `--local` and `--cloud`. The local
//! store's own facts (owner, protected store, timestamps) appear only in its
//! JSON. Nothing here prints secret material.

use std::collections::BTreeMap;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use codewire_access::Owner;
use codewire_access::{CredentialAuthKind, CredentialStatus};
use codewire_client as rpc;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use codewire_local_credentials::{
    AccessProfileRecord, AccessProfileRevisionRecord, CredentialRecord,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use codewire_protected_store::{ProtectedStoreBackend, ProtectedStorePersistence};
use serde::Serialize;

use super::super::OutputFormat;

/// One credential as both placements show it.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub(in crate::commands) struct CredentialView {
    id: String,
    placement: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
    provider: String,
    authentication_kind: &'static str,
    name: String,
    account_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_public_key: Option<codewire_access::SshPublicKeyMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registry_binding: Option<codewire_access::StoredRegistryBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bound_binding: Option<codewire_access::StoredBoundCredentialBinding>,
    status: &'static str,
    expires_at_unix: Option<u64>,
    revocation_generation: u64,
    /// The profiles that select it, by name.
    profiles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protected_store_persistence: Option<&'static str>,
    /// The local store's backend, where the listing knows it: `file` is not
    /// encrypted by cw (#5255).
    #[serde(skip_serializing_if = "Option::is_none")]
    protected_store: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cleanup_pending: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at_unix_ms: Option<u64>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl From<&CredentialRecord> for CredentialView {
    fn from(record: &CredentialRecord) -> Self {
        Self {
            id: record.metadata.id.to_string(),
            placement: "local",
            owner: Some(owner_label(&record.metadata.owner)),
            provider: record.metadata.provider.to_string(),
            authentication_kind: authentication_kind_label(record.metadata.authentication_kind),
            name: record.metadata.display_name.clone(),
            account_hint: record.metadata.account_hint.clone(),
            ssh_public_key: record.metadata.ssh_public_key.clone(),
            registry_binding: record.metadata.registry_binding.clone(),
            bound_binding: record.metadata.bound_binding.clone(),
            status: status_label(record.metadata.status),
            expires_at_unix: record.metadata.expires_at_unix,
            revocation_generation: record.metadata.revocation_generation,
            profiles: Vec::new(),
            protected_store_persistence: Some(persistence_label(record.persistence)),
            protected_store: None,
            cleanup_pending: Some(record.protected_store_cleanup_pending),
            created_at_unix_ms: Some(record.created_at_unix_ms),
            updated_at_unix_ms: Some(record.updated_at_unix_ms),
        }
    }
}

/// What kind of credential a provider and authentication kind make, as a
/// person names it: the registry type's label (#6286). A form no type has,
/// such as GitHub's App form, is named by its provider.
pub(in crate::commands) fn kind_label(provider: &str, authentication_kind: &str) -> String {
    let catalog_provider = if provider == "codex" {
        "openai"
    } else {
        provider
    };
    if let Some(row) = codewire_access::CREDENTIAL_TYPES.iter().find(|row| {
        row.provider == catalog_provider
            && authentication_kind_label(row.form) == authentication_kind
    }) {
        return row.label.to_owned();
    }
    match (provider, authentication_kind) {
        ("github", _) => "GitHub".to_owned(),
        (_, "ssh_key") => "SSH key".to_owned(),
        (provider, kind) => format!("{provider} {}", kind.replace('_', " ")),
    }
}

impl CredentialView {
    /// A cloud credential, refused when the service sent a kind or status
    /// this cw doesn't know.
    pub(in crate::commands) fn cloud(credential: &rpc::Credential) -> anyhow::Result<Self> {
        Ok(Self {
            id: credential.id.clone(),
            placement: "cloud",
            owner: None,
            provider: credential.provider.clone(),
            authentication_kind: cloud_kind(credential),
            name: credential.name.clone(),
            account_hint: credential.account_hint.clone(),
            ssh_public_key: credential.ssh_public_key.as_option().map(|key| {
                codewire_access::SshPublicKeyMetadata {
                    openssh: key.openssh.clone(),
                    fingerprint: key.fingerprint.clone(),
                }
            }),
            registry_binding: credential.registry_binding.as_option().map(|binding| {
                codewire_access::StoredRegistryBinding {
                    registry_hosts: binding.registry_hosts.clone(),
                    username: binding.username.clone(),
                    token_endpoint: binding.token_endpoint.clone(),
                    preset: binding.preset.clone(),
                }
            }),
            bound_binding: credential.bound_binding.as_option().map(|binding| {
                let presentation = match binding.presentation.as_str() {
                    "basic" => codewire_access::StoredPresentation::Basic {
                        username: binding
                            .username
                            .clone()
                            .unwrap_or_else(|| "x-access-token".to_owned()),
                    },
                    "basic-user" => codewire_access::StoredPresentation::BasicUser,
                    _ => codewire_access::StoredPresentation::Header {
                        headers: binding.headers.clone(),
                        scheme: binding.scheme.clone(),
                    },
                };
                codewire_access::StoredBoundCredentialBinding {
                    hosts: binding.hosts.clone(),
                    presentation,
                    env_var: binding.env_var.clone(),
                    prefix: binding.prefix.clone(),
                }
            }),
            status: cloud_status(credential)?,
            expires_at_unix: credential.expires_at_unix,
            revocation_generation: credential.revocation_generation,
            profiles: Vec::new(),
            protected_store_persistence: None,
            protected_store: None,
            cleanup_pending: None,
            created_at_unix_ms: None,
            updated_at_unix_ms: None,
        })
    }

    /// What kind of credential it is, as a person names it.
    pub(in crate::commands) fn kind_label(&self) -> String {
        kind_label(&self.provider, self.authentication_kind)
    }

    /// The profiles that select it, from `uses`.
    pub(in crate::commands) fn using(mut self, uses: &Uses) -> Self {
        self.profiles = uses.get(&self.id).cloned().unwrap_or_default();
        self
    }

    /// The PROFILES cell: the cloud's GitHub connection is in every profile.
    fn profiles_cell(&self) -> String {
        if self.placement == "cloud" && self.authentication_kind == "github_app" {
            "every profile".to_owned()
        } else if self.profiles.is_empty() {
            "-".to_owned()
        } else {
            self.profiles.join(", ")
        }
    }

    /// The status a person reads: an active credential past its recorded
    /// hard expiry is withheld by the broker, so it reads expired.
    pub(in crate::commands) fn status_at(&self, now_unix: u64) -> &'static str {
        match (self.status, self.expires_at_unix) {
            ("active", Some(expiry)) if expiry <= now_unix => "expired",
            (status, _) => status,
        }
    }

    pub(in crate::commands) fn provider(&self) -> &str {
        &self.provider
    }

    /// The authentication kind's label, as [`authentication_kind_label`].
    pub(in crate::commands) fn authentication_kind(&self) -> &'static str {
        self.authentication_kind
    }
}

fn cloud_kind(credential: &rpc::Credential) -> &'static str {
    use rpc::CredentialAuthenticationKind as Kind;
    let kind = credential.authentication_kind;
    if kind == Kind::ApiKey {
        "api_key"
    } else if kind == Kind::Oauth {
        "oauth"
    } else if kind == Kind::AccessToken {
        "access_token"
    } else if kind == Kind::GithubApp {
        "github_app"
    } else if kind == Kind::SshKey {
        "ssh_key"
    } else if kind == Kind::ClaudeSignIn {
        "claude_sign_in"
    } else if kind == Kind::AwsAccessKey {
        "aws_access_key"
    } else if kind == Kind::AwsWebIdentity {
        "aws_web_identity"
    } else {
        // A kind a newer service added still lists.
        "unknown"
    }
}

fn cloud_status(credential: &rpc::Credential) -> anyhow::Result<&'static str> {
    use rpc::CredentialStatus as Status;
    let status = credential.status;
    Ok(if status == Status::Active {
        "active"
    } else if status == Status::Revoked {
        "revoked"
    } else if status == Status::Expired {
        "expired"
    } else if status == Status::RefreshFailed {
        "refresh_failed"
    } else {
        // A status a newer service added still lists, as a kind does.
        "unknown"
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(in crate::commands) fn owner_label(value: &Owner) -> String {
    match value {
        Owner::User(id) => format!("user/{id}"),
        Owner::Organization(id) => format!("organization/{id}"),
    }
}

pub(in crate::commands) fn authentication_kind_label(value: CredentialAuthKind) -> &'static str {
    match value {
        CredentialAuthKind::OAuth => "oauth",
        CredentialAuthKind::ApiKey => "api_key",
        CredentialAuthKind::AccessToken => "access_token",
        CredentialAuthKind::GitHubApp => "github_app",
        CredentialAuthKind::SshKey => "ssh_key",
        CredentialAuthKind::ClaudeSignIn => "claude_sign_in",
        CredentialAuthKind::AwsAccessKey => "aws_access_key",
        CredentialAuthKind::AwsWebIdentity => "aws_web_identity",
    }
}

pub(in crate::commands) fn status_label(value: CredentialStatus) -> &'static str {
    match value {
        CredentialStatus::Active => "active",
        CredentialStatus::Expired => "expired",
        CredentialStatus::RefreshFailed => "refresh_failed",
        CredentialStatus::Revoked => "revoked",
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn persistence_label(value: ProtectedStorePersistence) -> &'static str {
    match value {
        ProtectedStorePersistence::OperatingSystem => "operating_system",
        ProtectedStorePersistence::ProcessLifetime => "process_lifetime",
    }
}

/// The line after a credential is deleted, the same in both placements.
pub(in crate::commands) fn deleted(placement: &str, name: &str) -> String {
    let placement = capitalised(placement);
    format!("{placement} credential {name:?} deleted.")
}

#[cfg(test)]
pub(in crate::commands) use delete_refusal::delete_question;
pub(in crate::commands) use delete_refusal::delete_question_on;

/// The question before `revoke`, the same in both placements.
#[cfg(test)]
pub(in crate::commands) fn revoke_question(placement: &str, name: &str) -> String {
    revoke_question_on(placement, name, None)
}

pub(in crate::commands) fn revoke_question_on(
    placement: &str,
    name: &str,
    server: Option<&str>,
) -> String {
    match server {
        Some(server) => {
            format!("Revoke {placement} credential {name:?} on {server}? Codewire stops using it.")
        }
        None => format!("Revoke {placement} credential {name:?}? Codewire stops using it."),
    }
}

/// The line after a credential is revoked, the same in both placements;
/// `at_provider` says what its provider still holds.
pub(in crate::commands) fn revoked(placement: &str, name: &str) -> String {
    let placement = capitalised(placement);
    format!("{placement} credential {name:?} revoked in Codewire.")
}

/// Where a person ends every ChatGPT session (OpenAI help article 9243857).
/// OpenAI doesn't document that it ends a Codex sign-in, so `cw` names where
/// it is without claiming that, and without a link (#4908).
const CHATGPT_SIGN_OUT: &str =
    "you can sign out of all ChatGPT devices in ChatGPT under Settings → Security";

/// Where a person revokes Codewire's GitHub App authorization.
const GITHUB_AUTHORIZED_APPS: &str = "https://github.com/settings/apps/authorizations";

/// What a deleted credential's provider said when Codewire asked it to
/// revoke the credential too (#4717 C6).
pub(in crate::commands) enum ProviderAnswer {
    /// The provider confirmed it revoked the token.
    Confirmed,
    /// The provider didn't confirm, and why.
    NotConfirmed(NotConfirmedBecause),
    /// Codewire did not ask: the provider offers no revocation it can ask
    /// for, or this placement does not ask yet.
    NotAsked,
}

/// Why a provider didn't confirm a revocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::commands) enum NotConfirmedBecause {
    /// It answered with this HTTP status; 0 when none was reported.
    Refused(u16),
    /// It couldn't be reached.
    Unreachable,
    /// Codewire couldn't read the stored token to send.
    Unreadable,
    /// The stored sign-in had expired.
    Expired,
}

/// The reason in words; the status code only in parentheses (#4908).
fn not_confirmed_because(provider: &str, because: NotConfirmedBecause) -> String {
    match because {
        NotConfirmedBecause::Refused(0) => format!("{provider} refused the request"),
        NotConfirmedBecause::Refused(status) => {
            format!("{provider} refused the request (HTTP {status})")
        }
        NotConfirmedBecause::Unreachable => format!("{provider} couldn't be reached"),
        NotConfirmedBecause::Unreadable => "its stored token couldn't be read".to_owned(),
        NotConfirmedBecause::Expired => "the stored sign-in had expired".to_owned(),
    }
}

/// The line after `revoked` or `deleted`: what the provider still holds,
/// the same sentences in both placements. It says a provider revoked a token only when
/// the provider confirmed it. Until #4896 shows whether a GitHub sign-in ends
/// with its access token, GitHub is said to keep it whatever it answered.
pub(in crate::commands) fn at_provider(
    provider: &str,
    kind: &str,
    answer: ProviderAnswer,
) -> Option<String> {
    let line = match (provider, kind, answer) {
        (_, "ssh_key", _) => return None,
        ("github", _, ProviderAnswer::Confirmed) => format!(
            "GitHub revoked its access token, but may keep its sign-in until you revoke Codewire at {GITHUB_AUTHORIZED_APPS}."
        ),
        ("github", _, _) => format!(
            "GitHub keeps its sign-in until you revoke Codewire at {GITHUB_AUTHORIZED_APPS}."
        ),
        ("openai", "oauth", ProviderAnswer::Confirmed) => {
            "OpenAI confirmed it revoked the ChatGPT sign-in.".to_owned()
        }
        ("openai", "oauth", ProviderAnswer::NotConfirmed(because)) => format!(
            "OpenAI didn't confirm revoking the ChatGPT sign-in: {}. It may stay valid until it expires; {CHATGPT_SIGN_OUT}.",
            not_confirmed_because("OpenAI", because)
        ),
        ("openai", "oauth", ProviderAnswer::NotAsked) => format!(
            "The ChatGPT sign-in stays valid at OpenAI until it expires; {CHATGPT_SIGN_OUT}."
        ),
        ("openai", "api_key", _) => {
            "The key still works at OpenAI until you revoke it at https://platform.openai.com/api-keys.".to_owned()
        }
        ("anthropic", "api_key", _) => {
            "The key still works at Anthropic until you revoke it at https://console.anthropic.com/settings/keys.".to_owned()
        }
        ("google", "api_key", _) => {
            "The key still works at Google until you revoke it at https://aistudio.google.com/apikey.".to_owned()
        }
        ("google", "oauth", ProviderAnswer::Confirmed) => {
            "Google confirmed it revoked the Antigravity sign-in.".to_owned()
        }
        ("google", "oauth", ProviderAnswer::NotConfirmed(because)) => format!(
            "Google didn't confirm revoking the Antigravity sign-in: {}. You can remove it in your Google Account permissions (https://myaccount.google.com/permissions).",
            not_confirmed_because("Google", because)
        ),
        ("google", "oauth", ProviderAnswer::NotAsked) => {
            "The Antigravity sign-in stays valid at Google until you remove it in your Google Account permissions (https://myaccount.google.com/permissions).".to_owned()
        }
        // A Claude subscription token (`claude setup-token`).
        ("anthropic", "oauth", _) => {
            "The token keeps working at Anthropic until it expires, or until you revoke it in your Claude account.".to_owned()
        }
        ("anthropic", _, _) => {
            "The Claude sign-in still works at Anthropic until it expires or you sign out of Claude.".to_owned()
        }
        _ => return None,
    };
    Some(line)
}

/// The line after `deleted`. A Claude token's is the connect screens'
/// sentence (#4985), which says only Codewire's copy is gone; every other
/// credential's is `at_provider`'s.
pub(in crate::commands) fn after_deleted(
    provider: &str,
    kind: &str,
    answer: ProviderAnswer,
) -> Option<String> {
    if (provider, kind) == ("anthropic", "oauth") {
        return Some(super::super::credential_input::connect::CLAUDE_TOKEN_DELETED.to_owned());
    }
    at_provider(provider, kind, answer)
}

/// The line after a credential profile is deleted, the same in both
/// placements.
pub(in crate::commands) fn profile_deleted(placement: &str, name: &str) -> String {
    let placement = capitalised(placement);
    format!("{placement} profile {name:?} deleted.")
}

fn capitalised(word: &str) -> String {
    let mut chars = word.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// What a key's rotation does, said before the replacement is read, the
/// same in both placements.
pub(in crate::commands) fn rotation_notice(
    placement: &str,
    name: &str,
    id: &str,
    revision: u64,
    expiry: Option<u64>,
) -> String {
    let deadline = expiry.map_or_else(
        || "clears the expiry date".to_owned(),
        |expiry| format!("sets the expiry date to {}", expiry_date(expiry)),
    );
    format!(
        "Rotating {placement} API key {name:?} ({id}, revision {revision}) sets its status to Active (including if revoked) and {deadline}. Enter the replacement key to proceed."
    )
}

pub(in crate::commands) mod delete_refusal;
pub(in crate::commands) mod save_refusal;
pub(in crate::commands) mod withheld;

/// The refusals both placements share (#4717 C4): one sentence each, with
/// the placement word the only difference, and the command that helps.
pub(in crate::commands) mod refusal {
    /// The person stopped: one sentence wherever a credentials command is
    /// cancelled (#4938).
    pub(in crate::commands) const CANCELLED: &str = "Cancelled; nothing was changed.";

    /// A prompt answered with nothing.
    pub(in crate::commands) const NOTHING_ENTERED: &str = "nothing was entered; nothing was saved";

    /// A profile slot given a credential of a kind it doesn't take.
    pub(in crate::commands) fn wrong_kind(
        name: &str,
        kind: &str,
        slot: &str,
        takes: &[String],
    ) -> String {
        let takes = takes.iter().map(|kind| a_kind(kind)).collect::<Vec<_>>();
        let takes = match takes.split_last() {
            Some((last, [])) => last.clone(),
            Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
            None => "no credential".to_owned(),
        };
        format!(
            "{name:?} is {}; a profile's {slot} slot takes {takes}",
            a_kind(kind)
        )
    }

    /// A kind with its article: "an OpenAI API key", "a Codex credential".
    fn a_kind(kind: &str) -> String {
        if !kind.ends_with("key") {
            return format!("a {kind} credential");
        }
        let article = if kind.starts_with(['A', 'E', 'I', 'O', 'U', 'S']) {
            "an"
        } else {
            "a"
        };
        format!("{article} {kind}")
    }

    /// No credential by that name.
    pub(in crate::commands) fn not_found(placement: &str, name: &str) -> String {
        format!(
            "no {placement} credential is named {name:?}; `cw credentials --{placement} list` shows them"
        )
    }

    /// No profile by that name.
    pub(in crate::commands) fn profile_not_found(placement: &str, name: &str) -> String {
        format!(
            "no {placement} profile is named {name:?}; `cw credentials --{placement} profiles list` shows them"
        )
    }

    /// A name that matches more than one credential, refused before anything
    /// changes, the same in both placements (#4928). `matches` are each
    /// match's provider and name, sorted. When every match has the typed name
    /// only the providers are listed; when a name also reads as
    /// `PROVIDER/NAME` each match is named. The example names the first
    /// match that has the typed name, which `PROVIDER/NAME` then picks out.
    pub(in crate::commands) fn ambiguous_name(name: &str, matches: &[(String, String)]) -> String {
        let one_name = matches
            .iter()
            .all(|(_, held)| held.eq_ignore_ascii_case(name));
        let listed = matches
            .iter()
            .map(|(provider, held)| {
                if one_name {
                    provider.clone()
                } else {
                    format!("{provider} {held:?}")
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        let example = matches
            .iter()
            .find(|(_, held)| held.eq_ignore_ascii_case(name))
            .or(matches.first())
            .map(|(provider, held)| format!("{provider}/{held}"))
            .unwrap_or_default();
        format!(
            "{name:?} names more than one credential ({listed}); name one, for example {example}"
        )
    }

    /// A new or renamed credential's name that another credential of the
    /// same provider holds (#4928): which one, and a name that is free in
    /// that provider. Another provider's credential may share the name.
    pub(in crate::commands) fn name_taken(
        provider: &str,
        held: &str,
        kind: &str,
        free: Option<&str>,
    ) -> String {
        let example = free.map_or_else(String::new, |free| format!(", for example {free}"));
        format!(
            "{held:?} is in use in {provider} by {}; choose another name{example}",
            a_kind(kind)
        )
    }

    /// The store refused a name as taken in `provider` when this command
    /// could read no credential that holds it, such as an organization's
    /// credential the caller may not read (cw-security on #4928): the
    /// provider only, never the holder.
    pub(in crate::commands) fn name_in_use(provider: &str) -> String {
        format!("that name is in use in {provider}; choose another name")
    }

    /// A new or renamed credential's name that starts with a provider id and
    /// `/`, which `PROVIDER/NAME` would read as another credential (#4928).
    pub(in crate::commands) fn reserved_name(name: &str) -> String {
        let prefix = name.split_once('/').map_or(name, |(prefix, _)| prefix);
        format!(
            "a credential's name can't start with {prefix}/, which reads as a provider; choose another name"
        )
    }

    /// `add` takes this provider's key from neither placement.
    pub(in crate::commands) fn add_unsupported(provider: &str) -> String {
        use crate::commands::credential_input::types::is_cli_credential_type;
        let api_keys = join_or(
            codewire_access::credential_types_for(codewire_access::CredentialVerb::Add)
                .filter(|row| is_cli_credential_type(row))
                .filter(|row| row.flow == codewire_access::CredentialFlow::Paste)
                .map(|row| row.word.to_owned())
                .collect(),
        );
        let connect_types = join_or(
            codewire_access::credential_types_for(codewire_access::CredentialVerb::Connect)
                .filter(|row| is_cli_credential_type(row))
                .filter(|row| row.form != codewire_access::CredentialAuthKind::ClaudeSignIn)
                .map(|row| {
                    if row.word == "claude-token" {
                        format!("{} (`connect {}`)", row.label, row.word)
                    } else {
                        row.label.to_owned()
                    }
                })
                .collect(),
        );
        format!(
            "{provider} has no key to add; `add` takes an API key ({api_keys}), a container registry with `add registry`, a host-bound token with `add bound`, or an SSH key with `add ssh --key-file PATH`. Use `connect` for {connect_types}"
        )
    }

    fn join_or(items: Vec<String>) -> String {
        match items.split_last() {
            Some((last, [])) => last.clone(),
            Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
            None => String::new(),
        }
    }

    /// `--account-hint` on `add`, which neither placement records (#4717 C5).
    pub(in crate::commands) const ACCOUNT_HINT: &str = "`add` doesn't take --account-hint; a credential's account comes from its provider when you `connect`";

    /// `rotate` on an SSH key.
    pub(in crate::commands) const ROTATE_SSH: &str = "an SSH key isn't rotated in place; make a new one with `cw credentials generate ssh` or `add ssh`, then put it in the profile";

    /// `rotate` on a container registry credential.
    pub(in crate::commands) const ROTATE_REGISTRY: &str = "a container registry credential isn't rotated in place; add a new one with `cw credentials add registry`, then put it in the profile";

    /// `rotate` on a credential that comes from a provider sign-in.
    pub(in crate::commands) const ROTATE_CONNECTED: &str = "this credential comes from a provider sign-in, so it isn't pasted; reconnect it with `cw credentials connect` and its --name";

    pub(in crate::commands) use super::delete_refusal::{
        revoked_not_deleted, revoked_pending_removal, server_too_old,
    };

    /// `revoke`, `delete`, or a sign-in profile `set` with nobody to ask and no
    /// `--yes`, as `cw rm` refuses.
    /// `what` is "credential" or "profile"; `command` is what
    /// follows the placement flag, ending in the verb.
    pub(in crate::commands) fn unconfirmed(
        placement: &str,
        what: &str,
        name: &str,
        command: &str,
        json: bool,
    ) -> String {
        let verb = command.rsplit(' ').next().unwrap_or(command);
        let (past, action) = match verb {
            "set" => ("updated", "update"),
            "revoke" => ("revoked", "revoke"),
            "delete" => ("deleted", "delete"),
            other => (other, other),
        };
        let why = if json {
            format!("`cw credentials --{placement} {command} --output json` never asks")
        } else {
            format!(
                "`cw credentials --{placement} {command}` asks first, and there is no terminal to ask at"
            )
        };
        format!("{placement} {what} {name:?} was not {past}: {why}; add `--yes` to {action} it")
    }

    /// `unset` of a slot the profile doesn't select.
    pub(in crate::commands) fn slot_not_selected(
        placement: &str,
        profile: &str,
        slot: &str,
    ) -> String {
        format!("{placement} profile {profile:?} has no {slot} credential to unset")
    }
}

/// Which profiles select each credential: credential id to profile names.
pub(in crate::commands) type Uses = BTreeMap<String, Vec<String>>;

/// The heading over a placement's credentials.
pub(in crate::commands) fn heading(placement: &str) -> &'static str {
    if placement == "cloud" {
        "In your Codewire account"
    } else {
        "On this computer"
    }
}

/// Print credentials on stdout: the table, or JSON. A list of every store
/// puts each placement's heading over it. Ids, the provider, the account and
/// the revision are in the JSON. Without `uses` (a command's result, not a
/// listing) the PROFILES column is left out rather than guessed.
pub(in crate::commands) fn print_credentials(
    views: &[CredentialView],
    with_profiles: bool,
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(views)?),
        OutputFormat::Text => {
            let style = crate::output::Capabilities::from_process(crate::output::OutputMode::Text)
                .stdout_style();
            print!(
                "{}",
                format_credentials_text_with_style(views, with_profiles, now_unix(), style)
            );
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(in crate::commands) fn print_local_credentials(
    records: &[CredentialRecord],
    store: Option<ProtectedStoreBackend>,
    uses: Option<&Uses>,
    output: OutputFormat,
) -> anyhow::Result<()> {
    print_credentials(&local_views(records, store, uses), uses.is_some(), output)
}

/// Local records as listed, each naming its store's backend where the
/// listing knows it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(in crate::commands) fn local_views(
    records: &[CredentialRecord],
    store: Option<ProtectedStoreBackend>,
    uses: Option<&Uses>,
) -> Vec<CredentialView> {
    let empty = Uses::new();
    records
        .iter()
        .map(|record| CredentialView {
            protected_store: store.map(ProtectedStoreBackend::as_str),
            ..CredentialView::from(record).using(uses.unwrap_or(&empty))
        })
        .collect()
}

pub(in crate::commands) fn print_cloud_credentials(
    credentials: &[rpc::Credential],
    uses: Option<&Uses>,
    output: OutputFormat,
) -> anyhow::Result<()> {
    let empty = Uses::new();
    let views = credentials
        .iter()
        .map(|credential| {
            CredentialView::cloud(credential).map(|view| view.using(uses.unwrap_or(&empty)))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    print_credentials(&views, uses.is_some(), output)
}

/// Which local credentials each local profile selects.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(in crate::commands) fn local_uses(profiles: &[AccessProfileRecord]) -> Uses {
    let mut uses = Uses::new();
    for record in profiles {
        for credential in record.profile.all_credential_ids() {
            uses.entry(credential.to_string())
                .or_default()
                .push(record.profile.name.to_string());
        }
    }
    uses
}

/// Which cloud credentials each cloud profile selects.
pub(in crate::commands) fn cloud_uses(profiles: &[rpc::AccessProfile]) -> Uses {
    let mut uses = Uses::new();
    for profile in profiles {
        for entry in &profile.entries {
            uses.entry(entry.credential_id.clone())
                .or_default()
                .push(profile.name.clone());
        }
    }
    uses
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A recorded hard expiry as a UTC date and time.
fn expiry_date(expiry: u64) -> String {
    const FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
    i64::try_from(expiry)
        .ok()
        .and_then(|expiry| time::OffsetDateTime::from_unix_timestamp(expiry).ok())
        .and_then(|at| at.format(FMT).ok())
        .unwrap_or_else(|| expiry.to_string())
}

/// The EXPIRES cell: how long a credential with a hard expiry has left.
fn expires_in(expiry: Option<u64>, now_unix: u64) -> String {
    match expiry {
        None => "-".to_owned(),
        Some(expiry) if expiry <= now_unix => "expired".to_owned(),
        Some(expiry) => match (expiry - now_unix) / 86_400 {
            0 => "today".to_owned(),
            1 => "in 1 day".to_owned(),
            days => format!("in {days} days"),
        },
    }
}

/// Rows as columns as wide as their content, two spaces apart.
fn table<const N: usize>(header: [&str; N], rows: &[[String; N]]) -> String {
    let mut widths = header.map(|title| title.chars().count());
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: [&str; N]| {
        let mut text = String::new();
        for (index, (cell, width)) in cells.iter().zip(widths).enumerate() {
            if index + 1 == N {
                text.push_str(cell);
            } else {
                text.push_str(&format!("{cell:<width$}  "));
            }
        }
        text.push('\n');
        text
    };
    let mut output = line(header);
    for row in rows {
        output.push_str(&line(row.each_ref().map(String::as_str)));
    }
    output
}

/// The table: name first, sorted by name then kind, no ids. One SSH key
/// shown alone gets its public key and fingerprint under it.
#[cfg(test)]
fn format_credentials_text(views: &[CredentialView], with_profiles: bool, now_unix: u64) -> String {
    format_credentials_text_with_style(
        views,
        with_profiles,
        now_unix,
        crate::output::Style::new(false, crate::output::Charset::Unicode),
    )
}

pub(in crate::commands) fn format_credentials_text_with_style(
    views: &[CredentialView],
    with_profiles: bool,
    now_unix: u64,
    style: crate::output::Style,
) -> String {
    if views.is_empty() {
        return format!(
            "No credentials yet.\n{} cw credentials connect\n",
            style.status(crate::output::Status::Next)
        );
    }
    let mut sorted: Vec<&CredentialView> = views.iter().collect();
    sorted.sort_by_key(|view| (view.name.to_lowercase(), view.kind_label()));
    let cells = |view: &CredentialView| {
        [
            view.name.clone(),
            view.kind_label(),
            view.status_at(now_unix).to_owned(),
            expires_in(view.expires_at_unix, now_unix),
        ]
    };
    let mut output = if with_profiles {
        let rows: Vec<[String; 5]> = sorted
            .iter()
            .map(|view| {
                let [name, kind, status, expires] = cells(view);
                [name, kind, status, expires, view.profiles_cell()]
            })
            .collect();
        table(["NAME", "KIND", "STATUS", "EXPIRES", "PROFILES"], &rows)
    } else {
        let rows: Vec<[String; 4]> = sorted.iter().map(|view| cells(view)).collect();
        table(["NAME", "KIND", "STATUS", "EXPIRES"], &rows)
    };
    if let [view] = views {
        if let Some(key) = &view.ssh_public_key {
            output.push_str(&format!("  {}\n  {}\n", key.openssh, key.fingerprint));
        }
        if let Some(binding) = &view.registry_binding {
            output.push_str(&format!(
                "  hosts: {}  username: {}\n",
                binding.registry_hosts.join(", "),
                binding.username
            ));
        }
        if let Some(binding) = &view.bound_binding {
            match &binding.presentation {
                codewire_access::StoredPresentation::Header { headers, scheme } => {
                    let scheme_text = scheme.as_deref().unwrap_or("none");
                    let var_text = binding
                        .env_var
                        .as_deref()
                        .map(|v| format!("  env: {v}"))
                        .unwrap_or_default();
                    output.push_str(&format!(
                        "  hosts: {}  header: {} ({scheme_text}){var_text}\n",
                        binding.hosts.join(", "),
                        headers.join(", "),
                    ));
                }
                codewire_access::StoredPresentation::Basic { username } => {
                    output.push_str(&format!(
                        "  hosts: {}  basic username: {username}\n",
                        binding.hosts.join(", "),
                    ));
                }
                codewire_access::StoredPresentation::BasicUser => {
                    output.push_str(&format!(
                        "  hosts: {}  basic-user\n",
                        binding.hosts.join(", ")
                    ));
                }
            }
        }
    }
    output
}

/// One credential profile, or one revision of it, as both placements show it.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub(in crate::commands) struct AccessProfileView {
    id: String,
    placement: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
    name: String,
    revision: u64,
    /// The default profile, which `cw create` uses when no profile is
    /// named.
    #[serde(skip_serializing_if = "Option::is_none")]
    is_default: Option<bool>,
    /// Slot to credential id.
    entries: BTreeMap<String, String>,
    /// A cloud profile always includes the account's GitHub connection,
    /// which has no credential id.
    #[serde(skip_serializing_if = "Option::is_none")]
    github_connection: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_created_at_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision_created_at_unix_ms: Option<u64>,
}

impl AccessProfileView {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(in crate::commands) fn current(record: &AccessProfileRecord) -> Self {
        Self::local(
            &record.profile,
            record.created_at_unix_ms,
            record.updated_at_unix_ms,
            record.is_default,
        )
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(in crate::commands) fn revision(record: &AccessProfileRevisionRecord) -> Self {
        Self::local(
            &record.profile,
            record.profile_created_at_unix_ms,
            record.revision_created_at_unix_ms,
            record.is_default,
        )
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn local(
        profile: &codewire_access::AccessProfile,
        profile_created_at_unix_ms: u64,
        revision_created_at_unix_ms: u64,
        is_default: bool,
    ) -> Self {
        Self {
            id: profile.id.to_string(),
            placement: "local",
            owner: Some(owner_label(&profile.owner)),
            name: profile.name.to_string(),
            revision: profile.revision,
            is_default: Some(is_default),
            entries: profile
                .entries
                .iter()
                .map(|(slot, credential)| (slot.to_string(), credential.to_string()))
                .chain(
                    profile
                        .bound_entries
                        .iter()
                        .map(|(slot, credential)| (slot.to_string(), credential.to_string())),
                )
                .collect(),
            github_connection: None,
            profile_created_at_unix_ms: Some(profile_created_at_unix_ms),
            revision_created_at_unix_ms: Some(revision_created_at_unix_ms),
        }
    }

    /// A cloud profile: each selected slot's credential id, and the
    /// account's GitHub connection, which every personal profile includes.
    pub(in crate::commands) fn cloud(profile: &rpc::AccessProfile) -> Self {
        let entries = profile
            .entries
            .iter()
            .map(|entry| (entry.capability_slot.clone(), entry.credential_id.clone()))
            .collect();
        Self {
            id: profile.id.clone(),
            placement: "cloud",
            owner: None,
            name: profile.name.clone(),
            revision: profile.revision,
            is_default: Some(profile.is_default),
            entries,
            github_connection: Some(true),
            profile_created_at_unix_ms: None,
            revision_created_at_unix_ms: None,
        }
    }

    /// One revision of a cloud profile, with when the profile and this
    /// revision were made (#4717 C7).
    pub(in crate::commands) fn cloud_revision(
        profile: &rpc::AccessProfile,
        profile_created_at_unix_ms: u64,
        revision_created_at_unix_ms: u64,
    ) -> Self {
        Self {
            profile_created_at_unix_ms: Some(profile_created_at_unix_ms),
            revision_created_at_unix_ms: Some(revision_created_at_unix_ms),
            ..Self::cloud(profile)
        }
    }
}

/// Each credential's name, as a profile shows what it holds: its kind and
/// name, by credential id.
pub(in crate::commands) type Names = BTreeMap<String, String>;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(in crate::commands) fn local_names(records: &[CredentialRecord]) -> Names {
    records
        .iter()
        .map(|record| {
            let view = CredentialView::from(record);
            (
                view.id.clone(),
                format!("{}: {}", view.kind_label(), view.name),
            )
        })
        .collect()
}

pub(in crate::commands) fn cloud_names(credentials: &[rpc::Credential]) -> Names {
    credentials
        .iter()
        .filter_map(|credential| CredentialView::cloud(credential).ok())
        .map(|view| {
            (
                view.id.clone(),
                format!("{}: {}", view.kind_label(), view.name),
            )
        })
        .collect()
}

pub(in crate::commands) fn print_cloud_profiles(
    profiles: &[rpc::AccessProfile],
    names: &Names,
    output: OutputFormat,
) -> anyhow::Result<()> {
    let views = profiles
        .iter()
        .map(AccessProfileView::cloud)
        .collect::<Vec<_>>();
    print_profile_views(&views, names, output)
}

/// Local profiles with the default first, as the cloud lists them.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(in crate::commands) fn print_local_profiles(
    records: &[AccessProfileRecord],
    names: &Names,
    output: OutputFormat,
) -> anyhow::Result<()> {
    let mut views = records
        .iter()
        .map(AccessProfileView::current)
        .collect::<Vec<_>>();
    // The default first, as the cloud lists it.
    views.sort_by_key(|view| view.is_default != Some(true));
    print_profile_views(&views, names, output)
}

/// One profile's revisions: the revision first, then what each held.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(in crate::commands) fn print_local_profile_revisions(
    records: &[AccessProfileRevisionRecord],
    names: &Names,
    output: OutputFormat,
) -> anyhow::Result<()> {
    let views = records
        .iter()
        .map(AccessProfileView::revision)
        .collect::<Vec<_>>();
    print_profile_revisions(&views, names, output)
}

/// One profile's revisions in either placement, oldest first.
pub(in crate::commands) fn print_profile_revisions(
    views: &[AccessProfileView],
    names: &Names,
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(views)?),
        OutputFormat::Text => {
            let style = crate::output::Capabilities::from_process(crate::output::OutputMode::Text)
                .stdout_style();
            print!("{}", format_revisions_text_with_style(views, names, style));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(in crate::commands) fn format_revisions_text(
    views: &[AccessProfileView],
    names: &Names,
) -> String {
    format_revisions_text_with_style(
        views,
        names,
        crate::output::Style::new(false, crate::output::Charset::Unicode),
    )
}

pub(in crate::commands) fn format_revisions_text_with_style(
    views: &[AccessProfileView],
    names: &Names,
    style: crate::output::Style,
) -> String {
    if views.is_empty() {
        return format!(
            "No profile revisions yet.\n{} {PROFILE_SET}\n",
            style.status(crate::output::Status::Next)
        );
    }
    let rows: Vec<[String; 2]> = views
        .iter()
        .map(|view| [view.revision.to_string(), view.holds(names)])
        .collect();
    table(["REVISION", "CREDENTIALS"], &rows)
}

pub(in crate::commands) fn print_profile_views(
    views: &[AccessProfileView],
    names: &Names,
    output: OutputFormat,
) -> anyhow::Result<()> {
    match output {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(views)?),
        OutputFormat::Text => {
            let style = crate::output::Capabilities::from_process(crate::output::OutputMode::Text)
                .stdout_style();
            print!("{}", format_profiles_text_with_style(views, names, style));
        }
    }
    Ok(())
}

impl AccessProfileView {
    /// The profile's name, marked when it is the default: `NAME (default)`,
    /// the one form everywhere a profile is named.
    fn label(&self) -> String {
        if self.is_default == Some(true) {
            format!("{} (default)", self.name)
        } else {
            self.name.clone()
        }
    }

    /// What it holds, by credential kind and name; an unknown id as itself.
    fn holds(&self, names: &Names) -> String {
        let mut held: Vec<String> = self
            .entries
            .iter()
            .map(|(slot, credential)| match names.get(credential) {
                Some(name) => name.clone(),
                None => format!("{slot}: {credential}"),
            })
            .collect();
        if self.github_connection == Some(true) && !self.entries.contains_key("github") {
            held.push("GitHub: account connection".to_owned());
        }
        if held.is_empty() {
            "none yet".to_owned()
        } else {
            held.join(", ")
        }
    }
}

/// The command that creates a profile, by putting a credential in it.
const PROFILE_SET: &str = "cw credentials --profile NAME set PROVIDER CREDENTIAL";

/// Profiles by name, default marked, with what each holds by name.
#[cfg(test)]
fn format_profiles_text(views: &[AccessProfileView], names: &Names) -> String {
    format_profiles_text_with_style(
        views,
        names,
        crate::output::Style::new(false, crate::output::Charset::Unicode),
    )
}

pub(in crate::commands) fn format_profiles_text_with_style(
    views: &[AccessProfileView],
    names: &Names,
    style: crate::output::Style,
) -> String {
    if views.is_empty() {
        return format!(
            "No profiles yet.\n{} {PROFILE_SET}\n",
            style.status(crate::output::Status::Next)
        );
    }
    let rows: Vec<[String; 2]> = views
        .iter()
        .map(|view| [view.label(), view.holds(names)])
        .collect();
    table(["NAME", "CREDENTIALS"], &rows)
}

/// What a `set` that created the profile says.
pub(in crate::commands) fn profile_created(name: &str, credential: &str) -> String {
    format!("Created profile {name:?} with {credential}")
}

/// What `use` says when the profile already exists and the credential is GitHub.
pub(in crate::commands) fn github_profile_already_included(name: &str) -> String {
    format!("{name:?} already includes GitHub, as every profile does")
}

/// What `use` says when the profile's entry already holds that credential.
pub(in crate::commands) fn profile_already_uses(name: &str, credential: &str) -> String {
    format!("{name:?} already uses {credential}")
}

/// What `connect github` says when at least one profile already exists in that store.
pub(in crate::commands) const GITHUB_EVERY_PROFILE_INCLUDES: &str =
    "Every profile includes your GitHub connection.";

/// Next command after `connect github` when no profile exists yet.
pub(in crate::commands) fn next_step_after_github_without_profile(
    placement: super::super::storage_placement::StoragePlacement,
    saved_name: &str,
) -> String {
    let prefix = if placement == super::super::storage_placement::StoragePlacement::Local {
        "cw credentials --local"
    } else {
        "cw credentials"
    };
    let name = super::super::platform_commands::shell_word(saved_name);
    format!("{prefix} --profile PROFILE use {name}")
}

/// Next command to create an environment with a newly created GitHub-only
/// profile (omits `--profile` when the profile is the store's default).
pub(in crate::commands) fn next_step_after_default_profile(
    placement: super::super::storage_placement::StoragePlacement,
    profile: &str,
    is_default: bool,
) -> String {
    if is_default {
        if placement == super::super::storage_placement::StoragePlacement::Local {
            "cw create --local".to_owned()
        } else {
            "cw create".to_owned()
        }
    } else {
        next_step_after_profile_change(placement, Some(profile))
    }
}

/// What a `set` into an existing profile says.
pub(in crate::commands) fn profile_now_holds(name: &str, credential: &str) -> String {
    format!("{credential} is now in profile {name:?}")
}

/// What an `unset` says.
pub(in crate::commands) fn profile_removed(name: &str, slot: &str) -> String {
    format!("Profile {name:?} no longer has a credential for {slot}")
}

fn reached_label(environment: &crate::commands::platform_profiles::ReachedEnvironment) -> &str {
    if environment.name.is_empty() {
        environment.id.as_str()
    } else {
        environment.name.as_str()
    }
}

/// The list of reached environments shown before the sign-in confirmation
/// question, naming every environment and marking those others can open
/// (#6339).
pub(in crate::commands) fn sign_in_reached_list(
    reached: &[crate::commands::platform_profiles::ReachedEnvironment],
) -> Option<String> {
    if reached.is_empty() {
        return None;
    }
    let heading = if reached.len() == 1 {
        "Reaches 1 environment:".to_owned()
    } else {
        format!("Reaches {} environments:", reached.len())
    };
    let mut lines = Vec::with_capacity(reached.len() + 1);
    lines.push(heading);
    for environment in reached {
        let label = reached_label(environment);
        if environment.shared {
            lines.push(format!("  {label} (others can open)"));
        } else {
            lines.push(format!("  {label}"));
        }
    }
    Some(lines.join("\n"))
}

/// The question before a `set` that puts a sign-in into the environments
/// using profile `name`, naming those others can open (#6339; the owner's
/// wording).
pub(in crate::commands) fn sign_in_question(
    name: &str,
    reached: &[crate::commands::platform_profiles::ReachedEnvironment],
) -> String {
    let shared: Vec<&str> = reached
        .iter()
        .filter(|environment| environment.shared)
        .map(reached_label)
        .collect();
    let including = match shared.as_slice() {
        [] => String::new(),
        [one] => format!(", including {one}, which others can open"),
        [rest @ .., last] => format!(
            ", including {} and {last}, which others can open",
            rest.join(", ")
        ),
    };
    format!(
        "Anyone who can open an environment using profile {name:?} will be able to read this sign-in{including}. Continue?"
    )
}

/// The list of reached environments shown before an organization profile edit
/// confirmation, naming each Sandbox and its owner (#6354).
pub(in crate::commands) fn org_edit_reached_list(
    reached: &[crate::commands::platform_profiles::ReachedEnvironment],
) -> Option<String> {
    if reached.is_empty() {
        return None;
    }
    let heading = if reached.len() == 1 {
        "Reaches 1 Sandbox:".to_owned()
    } else {
        format!("Reaches {} Sandboxes:", reached.len())
    };
    let mut lines = Vec::with_capacity(reached.len() + 1);
    lines.push(heading);
    for environment in reached {
        let label = reached_label(environment);
        let owner = if !environment.owner_email.is_empty() {
            environment.owner_email.as_str()
        } else if !environment.owner_id.is_empty() {
            environment.owner_id.as_str()
        } else {
            "unknown"
        };
        let state = if environment.running {
            "running"
        } else {
            "stopped"
        };
        lines.push(format!("  {label} ({owner}, {state})"));
    }
    Some(lines.join("\n"))
}

/// The question before an organization profile edit commits, naming how many
/// running (and stopped) Sandboxes it reaches and whose they are (#6354).
pub(in crate::commands) fn org_edit_question(
    name: &str,
    reached: &[crate::commands::platform_profiles::ReachedEnvironment],
) -> String {
    let running: Vec<&crate::commands::platform_profiles::ReachedEnvironment> =
        reached.iter().filter(|env| env.running).collect();
    let stopped_count = reached.len().saturating_sub(running.len());
    let breakdown = |envs: &[&crate::commands::platform_profiles::ReachedEnvironment]| -> String {
        let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for env in envs {
            let owner = if !env.owner_email.is_empty() {
                env.owner_email.as_str()
            } else if !env.owner_id.is_empty() {
                env.owner_id.as_str()
            } else {
                "unknown"
            };
            *counts.entry(owner).or_insert(0) += 1;
        }
        counts
            .into_iter()
            .map(|(owner, count)| format!("{count} of {owner}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let noun = |n: usize| if n == 1 { "Sandbox" } else { "Sandboxes" };
    if !running.is_empty() {
        let running_summary = format!(
            "Applies to {} running {}: {}",
            running.len(),
            noun(running.len()),
            breakdown(&running)
        );
        if stopped_count > 0 {
            format!(
                "{running_summary} (and {stopped_count} stopped {} on next start) using organization profile {name:?}. Continue?",
                noun(stopped_count)
            )
        } else {
            format!("{running_summary} using organization profile {name:?}. Continue?")
        }
    } else if stopped_count > 0 {
        let all: Vec<&crate::commands::platform_profiles::ReachedEnvironment> =
            reached.iter().collect();
        format!(
            "Applies to {stopped_count} stopped {}: {} when they start using organization profile {name:?}. Continue?",
            noun(stopped_count),
            breakdown(&all)
        )
    } else {
        format!("Update organization profile {name:?}? Continue?")
    }
}

/// Where a profile edit applied, or nothing when no environment uses it
/// (#6339; the owner's wording).
pub(in crate::commands) fn edit_reach(
    applied: u32,
    at_next_restart: u32,
    stopped: u32,
) -> Option<String> {
    let mut later = Vec::new();
    if stopped > 0 {
        later.push(if stopped == 1 {
            "1 stopped one gets it when it starts".to_owned()
        } else {
            format!("{stopped} stopped ones get it when they start")
        });
    }
    if at_next_restart > 0 {
        later.push(if at_next_restart == 1 {
            "1 at its next restart".to_owned()
        } else {
            format!("{at_next_restart} at their next restart")
        });
    }
    let later = later.join(", and ");
    match (applied, later.is_empty()) {
        (0, true) => None,
        (0, false) => Some(format!("{}{}.", later[..1].to_uppercase(), &later[1..])),
        (applied, true) => Some(format!("Applied to {}.", running(applied))),
        (applied, false) => Some(format!(
            "Applied to {}. {}{}.",
            running(applied),
            later[..1].to_uppercase(),
            &later[1..]
        )),
    }
}

fn running(applied: u32) -> String {
    if applied == 1 {
        "1 running environment".to_owned()
    } else {
        format!("{applied} running environments")
    }
}

/// A command's one-line result on stdout, marked done.
pub(in crate::commands) fn print_done(line: &str) {
    let style =
        crate::output::Capabilities::from_process(crate::output::OutputMode::Text).stdout_style();
    println!("{} {line}", style.status(crate::output::Status::Done));
}

/// One next-step command line on stdout.
pub(in crate::commands) fn print_next(command: &str) {
    let style =
        crate::output::Capabilities::from_process(crate::output::OutputMode::Text).stdout_style();
    println!("{} {command}", style.status(crate::output::Status::Next));
}

/// First-run screen for bare `cw credentials` when nothing is stored yet
/// (approved screen 1, #4937).
pub(in crate::commands) fn format_credentials_first_run(style: crate::output::Style) -> String {
    format!(
        "No credentials yet.\n\n\
         A credential is a sign-in or a key for a provider.\n\
         A profile is the set of credentials a sandbox or VM may use.\n\n\
         {} cw credentials connect\n",
        style.status(crate::output::Status::Next)
    )
}

/// Signed-out lines for credential reads (approved screen 7, #4937).
pub(in crate::commands) fn format_signed_out_credentials(style: crate::output::Style) -> String {
    format!(
        "Not signed in\n{} {}\n",
        style.status(crate::output::Status::Next),
        super::super::NOT_SIGNED_IN_NEXT,
    )
}

/// Next command after saving a credential (`connect`, `add`, `generate`): put
/// it in a profile, or create an environment when every profile already
/// includes it (GitHub).
pub(in crate::commands) fn next_step_after_save(
    placement: super::super::storage_placement::StoragePlacement,
    slot: Option<&str>,
    saved_name: &str,
) -> String {
    let flag = placement_flag(placement);
    match slot {
        Some(slot) => {
            let name = super::super::platform_commands::shell_word(saved_name);
            format!("cw credentials {flag} --profile PROFILE set {slot} {name}")
        }
        None => format!("cw create {flag}"),
    }
}

/// Next command after changing a profile (`set`, `unset`, `profiles default`):
/// create an environment using it.
pub(in crate::commands) fn next_step_after_profile_change(
    placement: super::super::storage_placement::StoragePlacement,
    profile: Option<&str>,
) -> String {
    let flag = placement_flag(placement);
    match profile {
        Some(name) => {
            let reference = if placement == super::super::storage_placement::StoragePlacement::Local
            {
                format!("local:{name}")
            } else {
                name.to_owned()
            };
            let quoted = super::super::platform_commands::shell_word(&reference);
            format!("cw create {flag} --profile {quoted}")
        }
        None => format!("cw create {flag}"),
    }
}

fn placement_flag(placement: super::super::storage_placement::StoragePlacement) -> &'static str {
    if placement == super::super::storage_placement::StoragePlacement::Local {
        "--local"
    } else {
        "--cloud"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cloud_credential(kind: rpc::CredentialAuthenticationKind) -> rpc::Credential {
        rpc::Credential {
            id: "cred_1".into(),
            name: "work".into(),
            provider: "anthropic".into(),
            authentication_kind: kind.into(),
            account_hint: Some("person@example.test".into()),
            status: rpc::CredentialStatus::Active.into(),
            expires_at_unix: Some(2_000_000_000),
            revocation_generation: 3,
            ..Default::default()
        }
    }

    #[test]
    fn a_cloud_credential_has_the_local_json_fields_and_says_cloud() {
        let view =
            CredentialView::cloud(&cloud_credential(rpc::CredentialAuthenticationKind::ApiKey))
                .unwrap();
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "id": "cred_1",
                "placement": "cloud",
                "provider": "anthropic",
                "authentication_kind": "api_key",
                "name": "work",
                "account_hint": "person@example.test",
                "status": "active",
                "expires_at_unix": 2_000_000_000u64,
                "revocation_generation": 3,
                "profiles": [],
            })
        );
    }

    #[test]
    fn the_list_is_names_kinds_status_expiry_and_profiles_with_no_ids() {
        let now = 2_000_000_000 - 364 * 86_400 - 100;
        let token =
            CredentialView::cloud(&cloud_credential(rpc::CredentialAuthenticationKind::Oauth))
                .unwrap()
                .using(&Uses::from([(
                    "cred_1".to_owned(),
                    vec!["personal".to_owned(), "work".to_owned()],
                )]));
        let mut github = cloud_credential(rpc::CredentialAuthenticationKind::GithubApp);
        github.id = "cred_2".into();
        github.name = "octocat".into();
        github.provider = "github".into();
        github.expires_at_unix = None;
        let github = CredentialView::cloud(&github).unwrap();
        assert_eq!(
            format_credentials_text(&[token, github], true, now),
            "NAME     KIND            STATUS  EXPIRES      PROFILES\n\
             octocat  GitHub          active  -            every profile\n\
             work     Claude (token)  active  in 364 days  personal, work\n"
        );
    }

    #[test]
    fn a_result_leaves_out_the_profiles_column_and_an_empty_list_says_so() {
        let sign_in = CredentialView::cloud(&cloud_credential(
            rpc::CredentialAuthenticationKind::ClaudeSignIn,
        ))
        .unwrap();
        let text = format_credentials_text(&[sign_in], false, 2_000_000_001);
        assert_eq!(
            text,
            "NAME  KIND              STATUS   EXPIRES\nwork  Claude (sign-in)  expired  expired\n"
        );
        assert!(!text.contains("cred_1"), "no ids: {text}");
        assert_eq!(
            format_credentials_text(&[], true, 0),
            "No credentials yet.\n→ cw credentials connect\n"
        );
        assert_eq!(heading("local"), "On this computer");
        assert_eq!(heading("cloud"), "In your Codewire account");
    }

    #[test]
    fn each_kind_reads_as_a_person_names_it() {
        let label = |provider: &str, kind| {
            let mut credential = cloud_credential(kind);
            credential.provider = provider.into();
            CredentialView::cloud(&credential).unwrap().kind_label()
        };
        use rpc::CredentialAuthenticationKind as Kind;
        assert_eq!(label("anthropic", Kind::ClaudeSignIn), "Claude (sign-in)");
        assert_eq!(label("anthropic", Kind::Oauth), "Claude (token)");
        assert_eq!(label("anthropic", Kind::ApiKey), "Anthropic API key");
        assert_eq!(label("openai", Kind::ApiKey), "OpenAI API key");
        assert_eq!(label("openai", Kind::Oauth), "Codex");
        assert_eq!(label("github", Kind::GithubApp), "GitHub");
        assert_eq!(label("google", Kind::ApiKey), "Gemini API key");
        assert_eq!(label("amp", Kind::ApiKey), "Amp API key");
        assert_eq!(label("kimi", Kind::ApiKey), "Kimi API key");
        assert_eq!(label("zai", Kind::ApiKey), "Z.ai / GLM API key");
        assert_eq!(label("google", Kind::Oauth), "Antigravity");
        assert_eq!(label("ssh", Kind::SshKey), "SSH key");
        assert_eq!(label("registry", Kind::AccessToken), "Container registry");
        assert_eq!(label("bound", Kind::AccessToken), "Host-bound token");
        for row in &codewire_access::CREDENTIAL_TYPES {
            assert_eq!(
                kind_label(row.provider, authentication_kind_label(row.form)),
                row.label,
                "{}",
                row.word
            );
        }
        assert_eq!(
            refusal::add_unsupported("mistral"),
            "mistral has no key to add; `add` takes an API key (anthropic, openai, gemini, amp, kimi or zai), a container registry with `add registry`, a host-bound token with `add bound`, or an SSH key with `add ssh --key-file PATH`. Use `connect` for Codex, GitHub, Claude (token) (`connect claude-token`) or Antigravity"
        );
    }

    /// The broker withholds a credential past its recorded hard expiry
    /// whatever its stored status, so an active one past it reads expired.
    #[test]
    fn listed_status_reads_expired_past_the_recorded_expiry_with_a_date() {
        let mut credential = cloud_credential(rpc::CredentialAuthenticationKind::Oauth);
        credential.expires_at_unix = Some(1_800_000_000);
        let view = CredentialView::cloud(&credential).unwrap();
        assert_eq!(view.status_at(1_799_999_999), "active");
        assert_eq!(view.status_at(1_800_000_000), "expired");
        credential.status = rpc::CredentialStatus::Revoked.into();
        assert_eq!(
            CredentialView::cloud(&credential)
                .unwrap()
                .status_at(1_900_000_000),
            "revoked"
        );
        credential.expires_at_unix = None;
        credential.status = rpc::CredentialStatus::Active.into();
        assert_eq!(
            CredentialView::cloud(&credential)
                .unwrap()
                .status_at(u64::MAX),
            "active"
        );
        assert_eq!(expiry_date(1_800_000_000), "2027-01-15 08:00 UTC");
        assert_eq!(expiry_date(u64::MAX), u64::MAX.to_string());
    }

    #[test]
    fn a_deleted_credential_is_one_sentence_naming_its_placement() {
        assert_eq!(
            deleted("local", "work"),
            "Local credential \"work\" deleted."
        );
        assert_eq!(
            deleted("cloud", "work"),
            "Cloud credential \"work\" deleted."
        );
    }

    #[test]
    fn an_unknown_cloud_status_lists_as_unknown() {
        let mut credential = cloud_credential(rpc::CredentialAuthenticationKind::ApiKey);
        credential.status = rpc::CredentialStatus::Unspecified.into();
        assert_eq!(
            CredentialView::cloud(&credential).unwrap().status,
            "unknown"
        );
    }

    #[test]
    fn a_cloud_profile_lists_its_slots_in_the_same_shape() {
        let profile = rpc::AccessProfile {
            id: "prof_1".into(),
            name: "work".into(),
            revision: 4,
            is_default: true,
            entries: vec![rpc::AccessProfileEntry {
                capability_slot: "anthropic".into(),
                credential_id: "cred_1".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let view = AccessProfileView::cloud(&profile);
        assert_eq!(
            serde_json::to_value(&view).unwrap(),
            serde_json::json!({
                "id": "prof_1",
                "placement": "cloud",
                "name": "work",
                "revision": 4,
                "is_default": true,
                "entries": {"anthropic": "cred_1"},
                "github_connection": true,
            })
        );
        let names = cloud_names(&[cloud_credential(
            rpc::CredentialAuthenticationKind::ClaudeSignIn,
        )]);
        assert_eq!(
            format_profiles_text(&[view], &names),
            "NAME            CREDENTIALS\n\
             work (default)  Claude (sign-in): work, GitHub: account connection\n"
        );
        assert_eq!(
            format_profiles_text(&[], &names),
            "No profiles yet.\n→ cw credentials --profile NAME set PROVIDER CREDENTIAL\n"
        );
    }

    #[test]
    fn the_shared_sentences_read_as_the_glossary_says() {
        assert_eq!(refusal::CANCELLED, "Cancelled; nothing was changed.");
        assert_eq!(
            refusal::wrong_kind("ci", "Claude (token)", "ssh", &["SSH key".to_owned()]),
            "\"ci\" is a Claude (token) credential; a profile's ssh slot takes an SSH key"
        );
        assert_eq!(
            refusal::wrong_kind(
                "k",
                "SSH key",
                "codex",
                &["Codex".to_owned(), "OpenAI API key".to_owned()]
            ),
            "\"k\" is an SSH key; a profile's codex slot takes a Codex credential or an OpenAI API key"
        );
    }

    #[test]
    fn a_set_says_whether_it_created_the_profile() {
        assert_eq!(
            profile_created("work", "ci"),
            "Created profile \"work\" with ci"
        );
        assert_eq!(
            profile_now_holds("work", "ci"),
            "ci is now in profile \"work\""
        );
        assert_eq!(
            profile_removed("work", "anthropic"),
            "Profile \"work\" no longer has a credential for anthropic"
        );
    }
}

#[cfg(test)]
mod delete_tests {
    use super::*;

    #[test]
    fn a_deleted_credentials_provider_line_claims_only_what_the_provider_confirmed() {
        // GitHub keeps its sign-in in every case until #4896 is observed.
        for answer in [
            ProviderAnswer::Confirmed,
            ProviderAnswer::NotConfirmed(NotConfirmedBecause::Refused(404)),
            ProviderAnswer::NotAsked,
        ] {
            let line = at_provider("github", "oauth", answer).unwrap();
            assert!(line.contains(GITHUB_AUTHORIZED_APPS), "{line}");
            assert!(line.contains("keep"), "{line}");
        }
        assert_eq!(
            at_provider("openai", "oauth", ProviderAnswer::Confirmed).unwrap(),
            "OpenAI confirmed it revoked the ChatGPT sign-in."
        );
        let line = at_provider(
            "openai",
            "oauth",
            ProviderAnswer::NotConfirmed(NotConfirmedBecause::Refused(400)),
        )
        .unwrap();
        assert_eq!(
            line,
            "OpenAI didn't confirm revoking the ChatGPT sign-in: OpenAI refused the request (HTTP 400). It may stay valid until it expires; you can sign out of all ChatGPT devices in ChatGPT under Settings → Security."
        );
        // A refusal reported without a status names none.
        let line = at_provider(
            "openai",
            "oauth",
            ProviderAnswer::NotConfirmed(NotConfirmedBecause::Refused(0)),
        )
        .unwrap();
        assert!(
            line.contains("OpenAI refused the request. It may") && !line.contains("HTTP"),
            "{line}"
        );
        // Every answer short of a confirmation names where to sign out.
        assert!(line.contains(CHATGPT_SIGN_OUT), "{line}");
        assert!(
            at_provider("openai", "oauth", ProviderAnswer::NotAsked)
                .unwrap()
                .contains(CHATGPT_SIGN_OUT)
        );
        assert!(
            at_provider("openai", "oauth", ProviderAnswer::NotAsked)
                .unwrap()
                .contains("stays valid")
        );
        assert!(
            at_provider("openai", "api_key", ProviderAnswer::NotAsked)
                .unwrap()
                .contains("https://platform.openai.com/api-keys")
        );
        assert!(
            at_provider("anthropic", "api_key", ProviderAnswer::NotAsked)
                .unwrap()
                .contains("https://console.anthropic.com/settings/keys")
        );
        assert!(
            at_provider("anthropic", "claude_sign_in", ProviderAnswer::NotAsked)
                .unwrap()
                .contains("still works at Anthropic")
        );
        assert!(at_provider("github", "ssh_key", ProviderAnswer::NotAsked).is_none());
    }

    #[test]
    fn a_claude_token_says_only_codewires_copy_is_gone() {
        // Revoked: the token itself still works until it expires or is revoked.
        assert_eq!(
            at_provider("anthropic", "oauth", ProviderAnswer::NotAsked).unwrap(),
            "The token keeps working at Anthropic until it expires, or until you revoke it in your Claude account."
        );
        // Deleted: the connect screens' sentence, word for word (#4985).
        assert_eq!(
            after_deleted("anthropic", "oauth", ProviderAnswer::NotAsked).unwrap(),
            "That removed Codewire's copy only: the token keeps working at Anthropic until it expires, or until you revoke it in your Claude account."
        );
        // Every other credential's line after a delete is at_provider's.
        for (provider, kind) in [
            ("anthropic", "api_key"),
            ("anthropic", "claude_sign_in"),
            ("openai", "oauth"),
        ] {
            assert_eq!(
                after_deleted(provider, kind, ProviderAnswer::NotAsked),
                at_provider(provider, kind, ProviderAnswer::NotAsked)
            );
        }
    }

    #[test]
    fn delete_asks_and_refuses_in_the_placements_words() {
        assert_eq!(
            delete_question("local", "work", true, &[]),
            "Revoke and delete local credential \"work\"?"
        );
        assert_eq!(
            delete_question("cloud", "work", false, &[]),
            "Delete cloud credential \"work\"?"
        );
        assert_eq!(
            delete_question("cloud", "work", true, &["default".to_owned()]),
            "Revoke and delete cloud credential \"work\"? It will also be removed from profile \"default\"."
        );
        assert_eq!(
            delete_question(
                "local",
                "work",
                false,
                &["default".to_owned(), "work".to_owned()]
            ),
            "Delete local credential \"work\"? It will also be removed from profiles \"default\", \"work\"."
        );
        assert_eq!(
            revoke_question("cloud", "work"),
            "Revoke cloud credential \"work\"? Codewire stops using it."
        );
        assert_eq!(
            revoked("local", "work"),
            "Local credential \"work\" revoked in Codewire."
        );
        assert_eq!(
            refusal::revoked_not_deleted("local", "openai", "work"),
            "local credential \"work\" was revoked, but may not have been deleted; run `cw credentials --local delete openai/work` again"
        );
        assert_eq!(
            refusal::server_too_old("work"),
            "cloud credential \"work\" was not deleted: this server is too old to revoke and delete an active credential in one step, and it was not revoked"
        );
    }
}
