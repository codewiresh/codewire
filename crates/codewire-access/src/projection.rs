use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

mod bound_credentials;
pub use bound_credentials::{BoundCredentialEnvEntry, BoundCredentialGitEntry};

use crate::AnthropicPlaceholderPrefix;
use crate::CredentialAuthKind;
use crate::CredentialPlaceholder;

const CODEX_PROVIDER_ID: &str = "codewire_openai";
const CODEX_OPENAI_API_PROVIDER_ID: &str = "codewire_openai_api";
const MIN_UNPRIVILEGED_PORT: u16 = 1024;

/// Relative path for the generated credential-free Codex provider config.
pub const CODEX_CONFIG_FILE_NAME: &str = "config.toml";

/// Projected, purpose-bound workspace capability, never provider material.
pub const CODEX_PLATFORM_TOKEN_FILE: &str = "/run/codewire-credentials/workspace/token";
/// Codex's own default home (`~/.codex`) for the hosted workspace user, on the
/// persistent home volume, so sessions and history survive Stop/Start.
pub const CODEX_PLATFORM_HOME: &str = "/home/codewire/.codex";
/// First line of the `config.toml` the hosted daemon keeps in
/// [`CODEX_PLATFORM_HOME`]. The daemon replaces or removes that file only
/// while this is still its first line; deleting the line hands the file to
/// the user.
pub const CODEX_MANAGED_CONFIG_HEADER: &str =
    "# Managed by Codewire. Delete this line to manage this file yourself.";
/// Native Codex state mounted at the existing isolated guest path.
pub const CODEX_NATIVE_HOME: &str = "/run/codewire-agent/codex";
/// Native workspace path for the distinct selected-key OpenSSH agent ingress.
pub const SSH_NATIVE_AUTH_SOCK: &str = "/run/codewire-host/ssh-agent.sock";
/// Hosted workspace path for the distinct selected-key OpenSSH agent ingress.
pub const SSH_PLATFORM_AUTH_SOCK: &str = "/codewire/run/ssh-agent.sock";
/// Fixed per-environment HTTP ingress; callers own listener authentication and readiness.
pub const MANAGED_HTTP_PORT: u16 = 38_081;
/// Hosted workspace path of the same ingress as a Unix socket. Stock `gh`
/// reaches the GitHub API route through it.
pub const MANAGED_HTTP_PLATFORM_SOCKET: &str = "/codewire/run/credentials.sock";
/// Native workspace path of the same ingress as a Unix socket.
pub const MANAGED_HTTP_NATIVE_SOCKET: &str = "/run/codewire-host/credential.sock";
/// Hosted workspace directory holding Codewire's `gh` configuration. It is
/// written and owned by the workspace daemon, never the user's `~/.config/gh`.
pub const GH_PLATFORM_CONFIG_DIR: &str = "/codewire/run/gh";
/// Native workspace directory holding Codewire's `gh` configuration, on the
/// guest's read-only control mount.
pub const GH_NATIVE_CONFIG_DIR: &str = "/run/codewire-host/gh";
/// Relative path of the generated `gh` configuration in that directory.
pub const GH_CONFIG_FILE_NAME: &str = "config.yml";
/// Public placeholder that makes stock `gh` send requests at all. It is not a
/// credential: the broker drops the guest's authorization and adds the
/// owner's GitHub login outside the workspace.
pub const GH_TOKEN_PLACEHOLDER: &str = "codewire-managed";
/// `OPENAI_API_KEY`'s value for a selected OpenAI API key: a Codewire value
/// only the base URL's loopback route accepts, never sent upstream (#5215).
pub const OPENAI_API_KEY_STAND_IN: &str = "codewire-managed";
/// Workspace environment variable carrying the managed clients orchestration
/// rendered for one Pod, in [`ManagedCredentialClients::encode`] form.
pub const MANAGED_CREDENTIAL_CLIENTS_ENV: &str = "CODEWIRE_MANAGED_CREDENTIAL_CLIENTS";
/// Base-URL path for the distinct OpenAI API-key profile slot. Every request
/// under it reaches the OpenAI API unchanged except for its credential;
/// ordinary Codex configuration retains its own route.
pub const MANAGED_OPENAI_API_PREFIX: &str = "/_codewire/openai/v1";
/// Base-URL path for the Anthropic profile slot. Every request under it
/// reaches the Anthropic API unchanged except for its credential.
pub const MANAGED_ANTHROPIC_API_PREFIX: &str = "/_codewire/anthropic";
/// Base path of Claude's token host on the managed ingress. Only the front
/// door reaches it, for `platform.claude.com`, which it binds only while the
/// Anthropic slot holds a Claude sign-in. The broker answers a
/// `POST /v1/oauth/token` refresh that carries Codewire's managed marker and
/// forwards every other request untouched (#3999).
pub const MANAGED_ANTHROPIC_OAUTH_PREFIX: &str = "/_codewire/anthropic-oauth";
/// Smart Git prefix on the existing managed HTTP ingress. Only the selected
/// GitHub adapter may resolve this route to an upstream provider.
pub const MANAGED_GITHUB_GIT_PREFIX: &str = "/_codewire/github/";
/// The four forms of a github.com remote that Git accepts, as the prefixes
/// Git's `url.<base>.insteadOf` matches: HTTPS, the anonymous `git://`
/// protocol GitHub has retired, and the two SSH spellings. Each is followed by
/// `<owner>/<repository>`. Only these are rewritten; other hosts never are.
pub const GITHUB_HTTPS_URL: &str = "https://github.com/";
pub const GITHUB_GIT_URL: &str = "git://github.com/";
pub const GITHUB_SCP_URL: &str = "git@github.com:";
pub const GITHUB_SSH_URL: &str = "ssh://git@github.com/";
/// GitHub's published SSH host keys (`ssh_keys` at
/// <https://api.github.com/meta>), as canonical `known_hosts` lines in the
/// order `codewire_project::canonical_repository_known_hosts` returns them. A test binds each
/// key to the SHA256 fingerprint GitHub documents, so this is trust from a
/// published channel, never from a first connection.
pub const GITHUB_SSH_KNOWN_HOSTS: [&str; 3] = [
    "github.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
    "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
    "github.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
];

/// The bytes to append to a `known_hosts` file holding `existing` so that it
/// lists every line of [`GITHUB_SSH_KNOWN_HOSTS`]. Each missing line is added
/// on its own line, after a newline when `existing` does not end in one. The
/// result is empty when every line is already present, compared as whole
/// lines. Existing lines are never rewritten or reordered.
pub fn github_known_hosts_additions(existing: &[u8]) -> Vec<u8> {
    let mut additions = Vec::new();
    for line in GITHUB_SSH_KNOWN_HOSTS {
        let present = existing
            .split(|byte| *byte == b'\n')
            .any(|current| current.strip_suffix(b"\r").unwrap_or(current) == line.as_bytes());
        if present {
            continue;
        }
        if additions.is_empty() && !existing.is_empty() && !existing.ends_with(b"\n") {
            additions.push(b'\n');
        }
        additions.extend_from_slice(line.as_bytes());
        additions.push(b'\n');
    }
    additions
}

/// The HTTPS and `git://` forms, which the managed route serves beside an SSH
/// key.
const GITHUB_HTTP_FORMS: [&str; 2] = [GITHUB_HTTPS_URL, GITHUB_GIT_URL];
/// The one form an SSH key alone takes over: GitHub no longer serves
/// `git://`. HTTPS stays anonymous, so a key GitHub does not accept (a deploy
/// key, another host's key) never breaks a public HTTPS fetch.
const GITHUB_GIT_PROTOCOL_FORM: [&str; 1] = [GITHUB_GIT_URL];
/// Every form, in the order of their `GIT_CONFIG_*` index: the HTTPS form is
/// always index 0, which is the name the GitHub client reserves.
const GITHUB_ALL_FORMS: [&str; 4] = [
    GITHUB_HTTPS_URL,
    GITHUB_GIT_URL,
    GITHUB_SCP_URL,
    GITHUB_SSH_URL,
];
/// The forms rewritten to HTTPS for an intercepted environment without an
/// SSH key, so the front door serves them: `git://`, which GitHub retired,
/// and the two SSH spellings, which nothing in the environment could sign.
const GITHUB_NON_HTTPS_FORMS: [&str; 3] = [GITHUB_GIT_URL, GITHUB_SCP_URL, GITHUB_SSH_URL];
/// Git's credential setting for `https://github.com` alone: no other host
/// is ever offered the placeholder.
const GITHUB_CREDENTIAL_HELPER_KEY: &str = "credential.https://github.com.helper";
/// Git's trust setting for `https://github.com/` URLs alone: the bundle that
/// holds the front door's CA, while GitHub's hosts are bound (#4001).
const GITHUB_SSL_CA_INFO_KEY: &str = "http.https://github.com/.sslCAInfo";
/// The user name GitHub expects beside an App or OAuth token as a password.
const GITHUB_TOKEN_USERNAME: &str = "x-access-token";
/// Destinations a workspace process must reach directly, whatever proxy it is
/// told to use: every managed HTTP route is the workspace's own loopback
/// ingress, and a request to it carries prompts and repository content.
pub const MANAGED_NO_PROXY: [&str; 3] = ["127.0.0.1", "localhost", "::1"];
/// Both spellings of the proxy exemption list that HTTP clients read.
pub const NO_PROXY_NAMES: [&str; 2] = ["NO_PROXY", "no_proxy"];

/// The coding agent a managed conversation runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedAgent {
    Codex,
    Claude,
    Agy,
    Pi,
}

/// Stock clients configured by selected profile slots, not credential auth
/// kinds. The Anthropic client alone has three forms: the API key, and see
/// [`ManagedCredentialClients::with_anthropic_subscription_token`] and
/// [`ManagedCredentialClients::with_anthropic_sign_in`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedCredentialClient {
    Codex,
    OpenAi,
    Anthropic,
    Ssh,
    GitHub,
    Gemini,
    Antigravity,
    Gmail,
    Slack,
    Messaging,
    Notion,
    Amp,
    Kimi,
    Zai,
}

impl ManagedCredentialClient {
    const fn bit(self) -> u16 {
        match self {
            Self::Codex => 1,
            Self::OpenAi => 2,
            Self::Anthropic => 4,
            Self::Ssh => 8,
            Self::GitHub => 16,
            Self::Gemini => 128,
            Self::Antigravity => 256,
            Self::Gmail => 512,
            Self::Slack => 1024,
            Self::Messaging => 2048,
            Self::Notion => 4096,
            Self::Amp => 8192,
            Self::Kimi => 16384,
            Self::Zai => 32768,
        }
    }

    fn environment_keys(self) -> &'static [&'static str] {
        match self {
            Self::Codex => &["CODEX_HOME"],
            Self::OpenAi => &["OPENAI_BASE_URL", "OPENAI_API_KEY"],
            Self::Anthropic => &[
                "ANTHROPIC_BASE_URL",
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_AUTH_TOKEN",
                "CLAUDE_CODE_OAUTH_TOKEN",
            ],
            // The Git configuration an SSH-only selection projects (see
            // `ManagedCredentialClients::github_git_rewrite`) is deliberately
            // not listed, for the same reason as the GitHub client's
            // further names below: the projected value wins instead.
            Self::Ssh => &["SSH_AUTH_SOCK"],
            // Git's environment configuration routes github.com through the
            // managed GitHub route; never a provider token or a written file.
            // This replaces the former checkout-only rewrite, so git in the
            // workspace keeps working after checkout. A declared variable of
            // these names is refused, never merged or overwritten.
            //
            // The other names the client projects (`GIT_CONFIG_KEY_1` and
            // up, `GIT_CONFIG_VALUE_1` and up, and the `gh` names) are
            // deliberately not listed. This set is bound into every
            // environment's projection selection digest, so adding a name
            // would refuse the launches of running environments until they
            // restart. Every placement lets the projected value win over a
            // declared one of those names instead. `GH_TOKEN` is already
            // refused with the GitHub provider's own names
            // (`HttpProvider::reserved_environment_keys`).
            Self::GitHub => &["GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"],
            Self::Gemini => &["GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GEMINI_BASE_URL"],
            Self::Antigravity => &[],
            Self::Gmail => &["CODEWIRE_GMAIL_TOKEN"],
            Self::Slack => &["CODEWIRE_SLACK_TOKEN"],
            Self::Messaging => &["CODEWIRE_MESSAGING_TOKEN"],
            Self::Notion => &["CODEWIRE_NOTION_TOKEN"],
            Self::Amp => &["AMP_API_KEY"],
            Self::Kimi => &["MOONSHOT_API_KEY", "KIMI_API_KEY"],
            Self::Zai => &["ZAI_API_KEY", "ZHIPU_API_KEY"],
        }
    }
}

/// Closed layouts for the existing native and hosted client bootstrap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedCredentialClientPlacement {
    Native,
    Platform,
}

const MANAGED_CLIENT_ENCODINGS: [&str; 32] = [
    "v1:none",
    "v1:codex",
    "v1:openai",
    "v1:codex,openai",
    "v1:anthropic",
    "v1:codex,anthropic",
    "v1:openai,anthropic",
    "v1:codex,openai,anthropic",
    "v1:ssh",
    "v1:codex,ssh",
    "v1:openai,ssh",
    "v1:codex,openai,ssh",
    "v1:anthropic,ssh",
    "v1:codex,anthropic,ssh",
    "v1:openai,anthropic,ssh",
    "v1:codex,openai,anthropic,ssh",
    // Preserve every existing v1 byte. GitHub combinations use a finite v2
    // hexadecimal bitset so every encoding still fits the native seed's
    // existing 32-byte, NUL-terminated field without changing its ABI.
    "v2:10",
    "v2:11",
    "v2:12",
    "v2:13",
    "v2:14",
    "v2:15",
    "v2:16",
    "v2:17",
    "v2:18",
    "v2:19",
    "v2:1a",
    "v2:1b",
    "v2:1c",
    "v2:1d",
    "v2:1e",
    "v2:1f",
];

/// The Anthropic client's subscription-token form, valid only with the
/// Anthropic client itself. It is never set from slot names alone.
const ANTHROPIC_SUBSCRIPTION_TOKEN_BIT: u16 = 32;
/// The Anthropic client's sign-in form, under the same rule, and never with
/// the subscription-token form.
const ANTHROPIC_SIGN_IN_BIT: u16 = 64;
/// Mask over the 2-bit Anthropic form field:
/// - `0` -> API key
/// - `32` -> Claude subscription token
/// - `64` -> Claude sign-in
/// - `96` (`32 | 64`) -> AWS Bedrock
const ANTHROPIC_FORM_MASK: u16 = ANTHROPIC_SUBSCRIPTION_TOKEN_BIT | ANTHROPIC_SIGN_IN_BIT;
/// The Anthropic client's AWS Bedrock form: both Anthropic form bits set.
const ANTHROPIC_BEDROCK_BITS: u16 = ANTHROPIC_FORM_MASK;

mod binding_clients;
mod v3_tables;
pub use binding_clients::WorkspaceBindingClients;
use v3_tables::{
    V3_ANTIGRAVITY_ANTHROPIC_SIGN_IN_ENCODINGS, V3_ANTIGRAVITY_ANTHROPIC_SUBSCRIPTION_ENCODINGS,
    V3_ANTIGRAVITY_ENCODINGS, V3_GEMINI_ANTHROPIC_SIGN_IN_ENCODINGS,
    V3_GEMINI_ANTHROPIC_SUBSCRIPTION_ENCODINGS, V3_GEMINI_ANTIGRAVITY_ANTHROPIC_SIGN_IN_ENCODINGS,
    V3_GEMINI_ANTIGRAVITY_ANTHROPIC_SUBSCRIPTION_ENCODINGS, V3_GEMINI_ANTIGRAVITY_ENCODINGS,
    V3_GEMINI_ENCODINGS,
};

/// The 16 selections with the Anthropic client in its subscription-token form,
/// in the same finite v2 hexadecimal bitset. Every earlier encoding keeps its
/// exact bytes; each of these fits the native seed's 32-byte field.
const ANTHROPIC_SUBSCRIPTION_ENCODINGS: [&str; 16] = [
    "v2:24", "v2:25", "v2:26", "v2:27", "v2:2c", "v2:2d", "v2:2e", "v2:2f", "v2:34", "v2:35",
    "v2:36", "v2:37", "v2:3c", "v2:3d", "v2:3e", "v2:3f",
];

/// The 16 selections with the Anthropic client in its sign-in form, in the
/// same bitset and field.
const ANTHROPIC_SIGN_IN_ENCODINGS: [&str; 16] = [
    "v2:44", "v2:45", "v2:46", "v2:47", "v2:4c", "v2:4d", "v2:4e", "v2:4f", "v2:54", "v2:55",
    "v2:56", "v2:57", "v2:5c", "v2:5d", "v2:5e", "v2:5f",
];

/// Index into [`ANTHROPIC_SUBSCRIPTION_ENCODINGS`] or
/// [`ANTHROPIC_SIGN_IN_ENCODINGS`] of a selection with the Anthropic client in
/// that form: the four other low client bits.
const fn anthropic_form_index(bits: u16) -> usize {
    ((bits & 0b0000_0011) | ((bits & 0b0001_1000) >> 1)) as usize
}

/// Inverse of [`anthropic_form_index`] for the form bit `form`.
const fn anthropic_form_bits(form: u16, index: usize) -> u16 {
    let index = index as u16;
    ManagedCredentialClient::Anthropic.bit() | form | (index & 0b0011) | ((index & 0b1100) << 1)
}

/// Material-free stock-client selection. This is not a grant, a credential,
/// or an upstream transport selection. The caller supplies an authenticated,
/// exact bound profile revision; neither names nor this encoding prove authority.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ManagedCredentialClients(u16);

impl ManagedCredentialClients {
    /// Validate exact closed profile slot names, including duplicates.
    /// Processing fails by the seventh item at the latest; no unbounded
    /// collection of caller strings or credential metadata is retained.
    pub fn from_profile_slots<'a>(
        slots: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, ProjectionError> {
        let mut seen = 0_u16;
        let mut clients = 0_u16;
        for slot in slots {
            let bit = match slot {
                "codex" => ManagedCredentialClient::Codex.bit(),
                "openai" => ManagedCredentialClient::OpenAi.bit(),
                "anthropic" => ManagedCredentialClient::Anthropic.bit(),
                "ssh" => ManagedCredentialClient::Ssh.bit(),
                "github" => ManagedCredentialClient::GitHub.bit(),
                "gemini" => ManagedCredentialClient::Gemini.bit(),
                "antigravity" => ManagedCredentialClient::Antigravity.bit(),
                "gmail" => ManagedCredentialClient::Gmail.bit(),
                "slack" => ManagedCredentialClient::Slack.bit(),
                "messaging" => ManagedCredentialClient::Messaging.bit(),
                "notion" => ManagedCredentialClient::Notion.bit(),
                "amp" => ManagedCredentialClient::Amp.bit(),
                "kimi" => ManagedCredentialClient::Kimi.bit(),
                "zai" => ManagedCredentialClient::Zai.bit(),
                _ => return Err(ProjectionError::InvalidManagedClientSelection),
            };
            if seen & bit != 0 {
                return Err(ProjectionError::InvalidManagedClientSelection);
            }
            seen |= bit;
            clients |= bit;
        }
        Ok(Self(clients))
    }

    /// The same selection with its Anthropic client in the subscription-token
    /// form: the bound profile revision's Anthropic slot holds a Claude
    /// subscription token (the provider's OAuth kind) rather than an API key.
    /// The caller derives this from the exact bound revision's credential,
    /// whose kind never changes; it is client configuration, not authority.
    /// Selections without the Anthropic client are rejected.
    pub fn with_anthropic_subscription_token(self) -> Result<Self, ProjectionError> {
        if !self.contains(ManagedCredentialClient::Anthropic)
            || self.anthropic_sign_in()
            || self.anthropic_bedrock()
        {
            return Err(ProjectionError::InvalidManagedClientSelection);
        }
        Ok(Self(self.0 | ANTHROPIC_SUBSCRIPTION_TOKEN_BIT))
    }

    /// Whether the Anthropic client uses its subscription-token form.
    pub fn anthropic_subscription_token(self) -> bool {
        (self.0 & ANTHROPIC_FORM_MASK) == ANTHROPIC_SUBSCRIPTION_TOKEN_BIT
    }

    /// The same selection with its Anthropic client in the sign-in form: the
    /// bound profile revision's Anthropic slot holds a Claude sign-in, which
    /// the workspace daemon writes as Claude Code's own login (a listed direct
    /// delivery exception). Derived like
    /// [`Self::with_anthropic_subscription_token`], and never combined with
    /// it.
    pub fn with_anthropic_sign_in(self) -> Result<Self, ProjectionError> {
        if !self.contains(ManagedCredentialClient::Anthropic)
            || self.anthropic_subscription_token()
            || self.anthropic_bedrock()
        {
            return Err(ProjectionError::InvalidManagedClientSelection);
        }
        Ok(Self(self.0 | ANTHROPIC_SIGN_IN_BIT))
    }

    /// Whether the Anthropic client uses its sign-in form.
    pub fn anthropic_sign_in(self) -> bool {
        (self.0 & ANTHROPIC_FORM_MASK) == ANTHROPIC_SIGN_IN_BIT
    }

    /// The same selection with its Anthropic client in the AWS Bedrock form:
    /// the bound profile revision's Anthropic slot holds static AWS IAM keys
    /// for Amazon Bedrock. Front-door-only; never combined with other
    /// Anthropic forms.
    pub fn with_anthropic_bedrock(self) -> Result<Self, ProjectionError> {
        if !self.contains(ManagedCredentialClient::Anthropic)
            || self.anthropic_subscription_token()
            || self.anthropic_sign_in()
        {
            return Err(ProjectionError::InvalidManagedClientSelection);
        }
        Ok(Self(self.0 | ANTHROPIC_BEDROCK_BITS))
    }

    /// Whether the Anthropic client uses its AWS Bedrock form.
    pub fn anthropic_bedrock(self) -> bool {
        (self.0 & ANTHROPIC_FORM_MASK) == ANTHROPIC_BEDROCK_BITS
    }

    /// The same selection with its Anthropic client in the form the Anthropic
    /// slot's credential kind fixes: an API key keeps the default, a Claude
    /// subscription token (the provider's OAuth kind) its token form, a
    /// Claude sign-in its sign-in form, and an AWS access key its Bedrock form.
    /// Any other kind cannot fill the slot.
    pub fn with_anthropic_kind(self, kind: CredentialAuthKind) -> Result<Self, ProjectionError> {
        match kind {
            CredentialAuthKind::ApiKey => Ok(self),
            CredentialAuthKind::OAuth => self.with_anthropic_subscription_token(),
            CredentialAuthKind::ClaudeSignIn => self.with_anthropic_sign_in(),
            CredentialAuthKind::AwsAccessKey | CredentialAuthKind::AwsWebIdentity => {
                self.with_anthropic_bedrock()
            }
            CredentialAuthKind::AccessToken
            | CredentialAuthKind::GitHubApp
            | CredentialAuthKind::SshKey => Err(ProjectionError::InvalidManagedClientSelection),
        }
    }

    /// Canonical token for private bootstrap metadata. Selections using only
    /// v1/v2/v3 bits keep their exact historic bytes; selections with assistant
    /// channel bits (`>= 0x0200`) or the AWS Bedrock Anthropic form use the
    /// fixed-width `v4:<4-hex>` bitset.
    pub fn encode(self) -> String {
        debug_assert!(
            ((self.0 & ANTHROPIC_FORM_MASK) == 0)
                || self.contains(ManagedCredentialClient::Anthropic)
        );
        if self.0 > 0x01ff || self.anthropic_bedrock() {
            return format!("v4:{:04x}", self.0);
        }
        let gemini = self.contains(ManagedCredentialClient::Gemini);
        let antigravity = self.contains(ManagedCredentialClient::Antigravity);
        let sub = self.anthropic_subscription_token();
        let sign_in = self.anthropic_sign_in();
        let static_str = match (antigravity, gemini, sub, sign_in) {
            (false, false, false, false) => MANAGED_CLIENT_ENCODINGS[usize::from(self.0)],
            (false, false, true, false) => {
                ANTHROPIC_SUBSCRIPTION_ENCODINGS[anthropic_form_index(self.0)]
            }
            (false, false, false, true) => {
                ANTHROPIC_SIGN_IN_ENCODINGS[anthropic_form_index(self.0)]
            }
            (false, true, false, false) => V3_GEMINI_ENCODINGS[usize::from(self.0 & 0x1f)],
            (false, true, true, false) => {
                V3_GEMINI_ANTHROPIC_SUBSCRIPTION_ENCODINGS[anthropic_form_index(self.0)]
            }
            (false, true, false, true) => {
                V3_GEMINI_ANTHROPIC_SIGN_IN_ENCODINGS[anthropic_form_index(self.0)]
            }
            (true, false, false, false) => V3_ANTIGRAVITY_ENCODINGS[usize::from(self.0 & 0x1f)],
            (true, false, true, false) => {
                V3_ANTIGRAVITY_ANTHROPIC_SUBSCRIPTION_ENCODINGS[anthropic_form_index(self.0)]
            }
            (true, false, false, true) => {
                V3_ANTIGRAVITY_ANTHROPIC_SIGN_IN_ENCODINGS[anthropic_form_index(self.0)]
            }
            (true, true, false, false) => {
                V3_GEMINI_ANTIGRAVITY_ENCODINGS[usize::from(self.0 & 0x1f)]
            }
            (true, true, true, false) => {
                V3_GEMINI_ANTIGRAVITY_ANTHROPIC_SUBSCRIPTION_ENCODINGS[anthropic_form_index(self.0)]
            }
            (true, true, false, true) => {
                V3_GEMINI_ANTIGRAVITY_ANTHROPIC_SIGN_IN_ENCODINGS[anthropic_form_index(self.0)]
            }
            (_, _, true, true) => {
                unreachable!("subscription token and sign-in are mutually exclusive")
            }
        };
        static_str.to_owned()
    }

    /// Accept only the current exact private encoding, without legacy fallback.
    pub fn decode(value: &str) -> Result<Self, ProjectionError> {
        if let Some(hex) = value.strip_prefix("v4:") {
            if hex.len() != 4
                || !hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
            {
                return Err(ProjectionError::InvalidManagedClientSelection);
            }
            let bits = u16::from_str_radix(hex, 16)
                .map_err(|_| ProjectionError::InvalidManagedClientSelection)?;
            let selection = Self(bits);
            if bits <= 0x01ff && !selection.anthropic_bedrock() {
                return Err(ProjectionError::InvalidManagedClientSelection);
            }
            if (bits & ANTHROPIC_FORM_MASK) != 0
                && !selection.contains(ManagedCredentialClient::Anthropic)
            {
                return Err(ProjectionError::InvalidManagedClientSelection);
            }
            return Ok(selection);
        }
        let gemini = ManagedCredentialClient::Gemini.bit();
        let antigravity = ManagedCredentialClient::Antigravity.bit();
        for (table, high) in [
            (&MANAGED_CLIENT_ENCODINGS, 0_u16),
            (&V3_GEMINI_ENCODINGS, gemini),
            (&V3_ANTIGRAVITY_ENCODINGS, antigravity),
            (&V3_GEMINI_ANTIGRAVITY_ENCODINGS, gemini | antigravity),
        ] {
            if let Some(low) = table.iter().position(|candidate| *candidate == value) {
                return Ok(Self(high | (low as u16)));
            }
        }
        for (table, extra) in [
            (
                &ANTHROPIC_SUBSCRIPTION_ENCODINGS,
                ANTHROPIC_SUBSCRIPTION_TOKEN_BIT,
            ),
            (&ANTHROPIC_SIGN_IN_ENCODINGS, ANTHROPIC_SIGN_IN_BIT),
            (
                &V3_GEMINI_ANTHROPIC_SUBSCRIPTION_ENCODINGS,
                gemini | ANTHROPIC_SUBSCRIPTION_TOKEN_BIT,
            ),
            (
                &V3_GEMINI_ANTHROPIC_SIGN_IN_ENCODINGS,
                gemini | ANTHROPIC_SIGN_IN_BIT,
            ),
            (
                &V3_ANTIGRAVITY_ANTHROPIC_SUBSCRIPTION_ENCODINGS,
                antigravity | ANTHROPIC_SUBSCRIPTION_TOKEN_BIT,
            ),
            (
                &V3_ANTIGRAVITY_ANTHROPIC_SIGN_IN_ENCODINGS,
                antigravity | ANTHROPIC_SIGN_IN_BIT,
            ),
            (
                &V3_GEMINI_ANTIGRAVITY_ANTHROPIC_SUBSCRIPTION_ENCODINGS,
                gemini | antigravity | ANTHROPIC_SUBSCRIPTION_TOKEN_BIT,
            ),
            (
                &V3_GEMINI_ANTIGRAVITY_ANTHROPIC_SIGN_IN_ENCODINGS,
                gemini | antigravity | ANTHROPIC_SIGN_IN_BIT,
            ),
        ] {
            if let Some(index) = table.iter().position(|candidate| *candidate == value) {
                return Ok(Self(anthropic_form_bits(extra, index)));
            }
        }
        Err(ProjectionError::InvalidManagedClientSelection)
    }

    pub fn contains(self, client: ManagedCredentialClient) -> bool {
        self.0 & client.bit() != 0
    }

    /// This selection without the GitHub client: a launch whose account has
    /// no usable GitHub connection omits it, never fabricates it. GitHub's
    /// reserved names stay with the profile, which still selects it.
    pub fn without_github(self) -> Self {
        Self(self.0 & !ManagedCredentialClient::GitHub.bit())
    }

    /// This selection without the Gemini client: a boot without a Gemini
    /// placeholder binds no Gemini host.
    pub fn without_gemini(self) -> Self {
        Self(self.0 & !ManagedCredentialClient::Gemini.bit())
    }

    /// This selection without the Antigravity client: a non-intercepted boot
    /// binds no Antigravity host and delivers no Antigravity login (#6555).
    pub fn without_antigravity(self) -> Self {
        Self(self.0 & !ManagedCredentialClient::Antigravity.bit())
    }

    /// This selection without the Gmail client (#6875).
    pub fn without_gmail(self) -> Self {
        Self(self.0 & !ManagedCredentialClient::Gmail.bit())
    }

    /// This selection without the Slack client (#6875).
    pub fn without_slack(self) -> Self {
        Self(self.0 & !ManagedCredentialClient::Slack.bit())
    }

    /// This selection without the Messaging client (#6875).
    pub fn without_messaging(self) -> Self {
        Self(self.0 & !ManagedCredentialClient::Messaging.bit())
    }

    /// This selection without the Notion client (#6875).
    pub fn without_notion(self) -> Self {
        Self(self.0 & !ManagedCredentialClient::Notion.bit())
    }

    /// This selection without the Amp client.
    pub fn without_amp(self) -> Self {
        Self(self.0 & !ManagedCredentialClient::Amp.bit())
    }

    /// This selection without the Kimi client.
    pub fn without_kimi(self) -> Self {
        Self(self.0 & !ManagedCredentialClient::Kimi.bit())
    }

    /// This selection without the Z.ai client.
    pub fn without_zai(self) -> Self {
        Self(self.0 & !ManagedCredentialClient::Zai.bit())
    }

    /// Provider names owned only while their client is selected. Generic
    /// runtime and GitHub names remain their adapters' responsibility.
    pub fn reserved_environment_keys(self) -> BTreeSet<&'static str> {
        [
            ManagedCredentialClient::Codex,
            ManagedCredentialClient::OpenAi,
            ManagedCredentialClient::Anthropic,
            ManagedCredentialClient::Ssh,
            ManagedCredentialClient::GitHub,
            ManagedCredentialClient::Gemini,
            ManagedCredentialClient::Antigravity,
            ManagedCredentialClient::Gmail,
            ManagedCredentialClient::Slack,
            ManagedCredentialClient::Messaging,
            ManagedCredentialClient::Notion,
            ManagedCredentialClient::Amp,
            ManagedCredentialClient::Kimi,
            ManagedCredentialClient::Zai,
        ]
        .into_iter()
        .filter(|client| self.contains(*client))
        .flat_map(|client| client.environment_keys().iter().copied())
        .collect()
    }

    /// Reject collisions using names alone, before accepting values or spawning
    /// a child. Callers retain ordinary environment syntax and size validation.
    pub fn check_collisions<'a>(
        self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), ProjectionError> {
        let reserved = self.reserved_environment_keys();
        if names.into_iter().any(|name| reserved.contains(name)) {
            return Err(ProjectionError::ManagedEnvironmentCollision);
        }
        Ok(())
    }

    /// The selected client a managed agent reaches its provider through, on
    /// every placement, or `None` when the selection has none for it. Codex
    /// uses the Codex slot, as Codex's own configuration does, and the OpenAI
    /// API-key slot only without one; Claude uses the Anthropic slot; Antigravity
    /// (`agy`) uses the Antigravity sign-in slot and falls back to the Gemini
    /// API-key slot only without one. Hosted and local VM managed agents both
    /// qualify and route by this rule, with either a platform or a local profile;
    /// a VM's native Codex home is configured for the client it picks.
    pub fn managed_agent_client(self, agent: ManagedAgent) -> Option<ManagedCredentialClient> {
        match agent {
            ManagedAgent::Codex if self.contains(ManagedCredentialClient::Codex) => {
                Some(ManagedCredentialClient::Codex)
            }
            ManagedAgent::Codex if self.contains(ManagedCredentialClient::OpenAi) => {
                Some(ManagedCredentialClient::OpenAi)
            }
            ManagedAgent::Claude if self.contains(ManagedCredentialClient::Anthropic) => {
                Some(ManagedCredentialClient::Anthropic)
            }
            ManagedAgent::Agy if self.contains(ManagedCredentialClient::Antigravity) => {
                Some(ManagedCredentialClient::Antigravity)
            }
            ManagedAgent::Agy if self.contains(ManagedCredentialClient::Gemini) => {
                Some(ManagedCredentialClient::Gemini)
            }
            ManagedAgent::Pi if self.contains(ManagedCredentialClient::Anthropic) => {
                Some(ManagedCredentialClient::Anthropic)
            }
            ManagedAgent::Pi if self.contains(ManagedCredentialClient::Codex) => {
                Some(ManagedCredentialClient::Codex)
            }
            ManagedAgent::Pi if self.contains(ManagedCredentialClient::OpenAi) => {
                Some(ManagedCredentialClient::OpenAi)
            }
            ManagedAgent::Pi if self.contains(ManagedCredentialClient::Gemini) => {
                Some(ManagedCredentialClient::Gemini)
            }
            ManagedAgent::Pi if self.contains(ManagedCredentialClient::Antigravity) => {
                Some(ManagedCredentialClient::Antigravity)
            }
            _ => None,
        }
    }

    /// Whether a selected client reaches its route over the loopback HTTP
    /// ingress: every client but SSH, whose signer is a Unix socket.
    pub fn uses_loopback_http(self) -> bool {
        [
            ManagedCredentialClient::Codex,
            ManagedCredentialClient::OpenAi,
            ManagedCredentialClient::Anthropic,
            ManagedCredentialClient::GitHub,
        ]
        .into_iter()
        .any(|client| self.contains(client))
    }

    /// The value of [`NO_PROXY_NAMES`] for a process of this selection, given
    /// the value `current` it would otherwise have. While an HTTP client is
    /// selected, [`MANAGED_NO_PROXY`] is appended to it, so a declared
    /// `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` never receives a managed
    /// route's loopback request. The declared entries stay as written and in
    /// order, and an entry already listed is not repeated. Without an HTTP
    /// client the value is the caller's, unchanged.
    ///
    /// The names are deliberately not reserved: a declared list is extended,
    /// never refused, and the reserved set is bound into every environment's
    /// projection selection digest.
    pub fn no_proxy(self, current: Option<&str>) -> Option<String> {
        if !self.uses_loopback_http() {
            return current.map(str::to_owned);
        }
        let mut value = current.unwrap_or_default().to_owned();
        for destination in MANAGED_NO_PROXY {
            if value
                .split(',')
                .any(|entry| entry.trim().eq_ignore_ascii_case(destination))
            {
                continue;
            }
            if !value.is_empty() && !value.ends_with(',') {
                value.push(',');
            }
            value.push_str(destination);
        }
        Some(value)
    }

    /// Where Git in the workspace sends each github.com remote form: the
    /// rewrite base and the forms rewritten to it, or `None` without GitHub
    /// or an SSH key. `origin` is the managed HTTP ingress.
    ///
    /// | Selected | Rewritten |
    /// |---|---|
    /// | GitHub connection only | every form to the managed GitHub route |
    /// | SSH key only | `git://` to `git@github.com:`, for the key; HTTPS stays anonymous |
    /// | both | HTTPS and `git://` to the managed GitHub route; SSH forms keep the key |
    ///
    /// The managed route is the broker's, which adds the owner's GitHub login
    /// outside the workspace; the SSH key stays behind the signer. Neither
    /// rewrite delivers a credential.
    fn github_git_rewrite(self, origin: &str) -> Option<(String, &'static [&'static str])> {
        let managed = || format!("{origin}{MANAGED_GITHUB_GIT_PREFIX}");
        match (
            self.contains(ManagedCredentialClient::GitHub),
            self.contains(ManagedCredentialClient::Ssh),
        ) {
            (true, false) => Some((managed(), &GITHUB_ALL_FORMS)),
            (true, true) => Some((managed(), &GITHUB_HTTP_FORMS)),
            (false, true) => Some((GITHUB_SCP_URL.to_owned(), &GITHUB_GIT_PROTOCOL_FORM)),
            (false, false) => None,
        }
    }

    /// Generate only fixed public routing inputs for the selected clients.
    /// Placeholder strings are not authentication: the admitted local or hosted
    /// ingress and broker grants remain responsible for authority. Both layouts
    /// use the existing loopback ingress; no caller URL, token or path is accepted.
    pub fn for_placement(
        self,
        placement: ManagedCredentialClientPlacement,
    ) -> ManagedCredentialClientProjection {
        let mut environment = BTreeMap::new();
        let origin = format!("http://127.0.0.1:{MANAGED_HTTP_PORT}");
        let codex = match placement {
            // A local VM configures Codex only through Codewire's own native
            // home, so the home routes the client a managed Codex agent uses
            // (`managed_agent_client`): the Codex slot's route, or the OpenAI
            // API-key slot's without one, byte for byte as a hosted managed
            // Codex agent's private home is configured.
            ManagedCredentialClientPlacement::Native => self
                .managed_agent_client(ManagedAgent::Codex)
                .and_then(CodexProviderProjection::for_managed_client)
                .map(|projection| (CODEX_NATIVE_HOME, projection)),
            // The hosted home is the user's `~/.codex`, configured only for
            // the Codex slot, so its file carries the ownership header.
            ManagedCredentialClientPlacement::Platform => Some(ManagedCredentialClient::Codex)
                .filter(|client| self.contains(*client))
                .and_then(CodexProviderProjection::for_managed_client)
                .map(|projection| (CODEX_PLATFORM_HOME, projection.with_managed_header())),
        }
        .map(|(home, projection)| {
            environment.insert("CODEX_HOME".into(), home.into());
            projection
        });
        if self.contains(ManagedCredentialClient::OpenAi) {
            environment.insert(
                "OPENAI_BASE_URL".into(),
                format!("{origin}{MANAGED_OPENAI_API_PREFIX}"),
            );
            environment.insert("OPENAI_API_KEY".into(), OPENAI_API_KEY_STAND_IN.into());
        }
        if self.contains(ManagedCredentialClient::Anthropic) && !self.anthropic_bedrock() {
            environment.insert(
                "ANTHROPIC_BASE_URL".into(),
                format!("{origin}{MANAGED_ANTHROPIC_API_PREFIX}"),
            );
            // Only the selected form's variable is projected. The other
            // Anthropic names are reserved while the client is selected, so
            // every placement removes an inherited value of them instead of
            // projecting it as an empty string, which a newer Claude Code
            // could read as set.
            if self.anthropic_subscription_token() {
                // Claude Code's subscription mode: the placeholder makes it
                // send its own OAuth form (bearer plus the OAuth beta) to
                // the managed route, where the broker replaces it with the
                // owner's Claude subscription token. The token itself never
                // enters the Sandbox.
                environment.insert("CLAUDE_CODE_OAUTH_TOKEN".into(), "codewire-managed".into());
            } else if self.anthropic_sign_in() {
                // The sign-in form projects the base URL alone. Claude Code
                // reads its own claude.ai login, which the workspace daemon
                // writes (a listed direct delivery exception), and sends its
                // OAuth form to the managed route, where the broker replaces
                // the bearer with the same or a fresher token. Every other
                // Anthropic name stays reserved: each would outrank the
                // delivered login.
            } else {
                // The API-key form: a bearer the broker replaces with the
                // selected API key.
                environment.insert("ANTHROPIC_AUTH_TOKEN".into(), "codewire-managed".into());
            }
        }
        if let Some((base, forms)) = self.github_git_rewrite(&origin) {
            // Git 2.31+ reads configuration from the environment. Each entry
            // is one value of Git's own `url.<base>.insteadOf`, a multi-valued
            // key: a github.com remote written in that form is fetched from
            // and pushed to `<base>` instead. Only the destination changes;
            // the remote keeps the URL as written. No token, helper or file.
            environment.insert("GIT_CONFIG_COUNT".into(), forms.len().to_string());
            for (index, form) in forms.iter().enumerate() {
                environment.insert(
                    format!("GIT_CONFIG_KEY_{index}"),
                    format!("url.{base}.insteadOf"),
                );
                environment.insert(format!("GIT_CONFIG_VALUE_{index}"), (*form).into());
            }
        }
        let gh = self.contains(ManagedCredentialClient::GitHub).then(|| {
            // Stock `gh` speaks HTTPS to api.github.com unless its own
            // configuration names a Unix socket. Its directory is Codewire's,
            // so the user's `~/.config/gh` is neither read nor written while
            // GitHub is selected. The placeholder only makes `gh` send; the
            // route, its grants and its closed operations are the broker's.
            let (directory, socket) = match placement {
                ManagedCredentialClientPlacement::Native => {
                    (GH_NATIVE_CONFIG_DIR, MANAGED_HTTP_NATIVE_SOCKET)
                }
                ManagedCredentialClientPlacement::Platform => {
                    (GH_PLATFORM_CONFIG_DIR, MANAGED_HTTP_PLATFORM_SOCKET)
                }
            };
            environment.insert("GH_TOKEN".into(), GH_TOKEN_PLACEHOLDER.into());
            environment.insert("GH_CONFIG_DIR".into(), directory.into());
            GhConfigProjection::for_socket(socket)
        });
        if self.contains(ManagedCredentialClient::Ssh) {
            let socket = match placement {
                ManagedCredentialClientPlacement::Native => SSH_NATIVE_AUTH_SOCK,
                ManagedCredentialClientPlacement::Platform => SSH_PLATFORM_AUTH_SOCK,
            };
            environment.insert("SSH_AUTH_SOCK".into(), socket.into());
        }
        ManagedCredentialClientProjection {
            environment,
            codex,
            gh,
        }
    }
}

/// Nonsecret generated values only. Publishing these does not prove delivery,
/// listener readiness, or immunity to a workload changing its own client config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedCredentialClientProjection {
    pub environment: BTreeMap<String, String>,
    pub codex: Option<CodexProviderProjection>,
    /// The file the placement writes as [`GH_CONFIG_FILE_NAME`] in the
    /// projected `GH_CONFIG_DIR`, while the GitHub client is selected.
    pub gh: Option<GhConfigProjection>,
}

/// An environment whose agent hosts the TLS front door intercepts (#3999),
/// with the placeholder of its selected Anthropic form, if that form takes
/// one: the API-key and subscription-token forms do; the sign-in form's
/// placeholder travels in its delivered login instead. With GitHub's hosts
/// bound, it also holds the `github` slot's placeholder (#4001).
#[derive(Clone, Debug)]
pub struct Interception {
    anthropic: Option<CredentialPlaceholder>,
    bedrock_region: Option<&'static str>,
    openai: Option<CredentialPlaceholder>,
    github: Option<GitHubInterception>,
    gemini: Option<CredentialPlaceholder>,
    gmail: Option<CredentialPlaceholder>,
    slack: Option<CredentialPlaceholder>,
    messaging: Option<CredentialPlaceholder>,
    notion: Option<CredentialPlaceholder>,
    amp: Option<CredentialPlaceholder>,
    kimi: Option<CredentialPlaceholder>,
    zai: Option<CredentialPlaceholder>,
    hosted_ca_installed: bool,
    bound_env: Vec<BoundCredentialEnvEntry>,
    bound_git: Vec<BoundCredentialGitEntry>,
    bound_trust_bundle: Option<&'static str>,
}

/// GitHub's part of an [`Interception`]: the placeholder, and the trust
/// bundle Git names for `https://github.com/`, which each placement
/// publishes at its own path.
#[derive(Clone, Debug)]
struct GitHubInterception {
    placeholder: CredentialPlaceholder,
    trust_bundle: &'static str,
}

impl Interception {
    pub fn new(anthropic: Option<CredentialPlaceholder>) -> Self {
        Self {
            anthropic,
            bedrock_region: None,
            openai: None,
            github: None,
            gemini: None,
            gmail: None,
            slack: None,
            messaging: None,
            notion: None,
            amp: None,
            kimi: None,
            zai: None,
            hosted_ca_installed: false,
            bound_env: Vec::new(),
            bound_git: Vec::new(),
            bound_trust_bundle: None,
        }
    }

    pub fn anthropic(&self) -> Option<&CredentialPlaceholder> {
        self.anthropic.as_ref()
    }

    /// The same interception with another Anthropic placeholder, as a
    /// launch takes its active epoch's.
    pub fn with_anthropic(&self, anthropic: Option<CredentialPlaceholder>) -> Self {
        Self {
            anthropic,
            bedrock_region: self.bedrock_region,
            openai: self.openai.clone(),
            github: self.github.clone(),
            gemini: self.gemini.clone(),
            gmail: self.gmail.clone(),
            slack: self.slack.clone(),
            messaging: self.messaging.clone(),
            notion: self.notion.clone(),
            amp: self.amp.clone(),
            kimi: self.kimi.clone(),
            zai: self.zai.clone(),
            hosted_ca_installed: self.hosted_ca_installed,
            bound_env: self.bound_env.clone(),
            bound_git: self.bound_git.clone(),
            bound_trust_bundle: self.bound_trust_bundle,
        }
    }

    /// The same interception with the `openai` slot's placeholder (#4002).
    pub fn with_openai(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.openai = Some(placeholder);
        self
    }

    pub fn openai(&self) -> Option<&CredentialPlaceholder> {
        self.openai.as_ref()
    }

    /// The same interception with the validated AWS Bedrock region for the
    /// `anthropic` slot's Bedrock credential.
    pub fn with_bedrock_region(mut self, region: &'static str) -> Self {
        self.bedrock_region = Some(region);
        self
    }

    pub fn bedrock_region(&self) -> Option<&'static str> {
        self.bedrock_region
    }

    /// Attach generic host-bound `header` env entries and `basic` per-host Git
    /// credential helpers for this intercepted epoch (#5043).
    pub fn with_bound_credentials(
        mut self,
        bound_env: Vec<BoundCredentialEnvEntry>,
        bound_git: Vec<BoundCredentialGitEntry>,
        trust_bundle: &'static str,
    ) -> Self {
        self.bound_env = bound_env;
        self.bound_git = bound_git;
        self.bound_trust_bundle = Some(trust_bundle);
        self
    }

    pub fn bound_env(&self) -> &[BoundCredentialEnvEntry] {
        &self.bound_env
    }

    pub fn bound_git(&self) -> &[BoundCredentialGitEntry] {
        &self.bound_git
    }

    pub fn bound_trust_bundle(&self) -> Option<&'static str> {
        self.bound_trust_bundle
    }

    /// The same interception with GitHub's hosts bound: `placeholder` is
    /// the `github` slot's, and `trust_bundle` the placement's published
    /// bundle of the image's roots and the front door's CA (#4001).
    pub fn with_github(
        mut self,
        placeholder: CredentialPlaceholder,
        trust_bundle: &'static str,
    ) -> Self {
        self.github = Some(GitHubInterception {
            placeholder,
            trust_bundle,
        });
        self
    }

    pub fn github(&self) -> Option<&CredentialPlaceholder> {
        self.github.as_ref().map(|github| &github.placeholder)
    }

    pub fn github_trust_bundle(&self) -> Option<&'static str> {
        self.github.as_ref().map(|github| github.trust_bundle)
    }

    /// The same interception with the `gemini` slot's placeholder (#6555).
    pub fn with_gemini(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.gemini = Some(placeholder);
        self
    }

    pub fn gemini(&self) -> Option<&CredentialPlaceholder> {
        self.gemini.as_ref()
    }

    /// The same interception with the `gmail` slot's placeholder (#6875).
    pub fn with_gmail(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.gmail = Some(placeholder);
        self
    }

    pub fn gmail(&self) -> Option<&CredentialPlaceholder> {
        self.gmail.as_ref()
    }

    /// The same interception with the `slack` slot's placeholder (#6875).
    pub fn with_slack(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.slack = Some(placeholder);
        self
    }

    pub fn slack(&self) -> Option<&CredentialPlaceholder> {
        self.slack.as_ref()
    }

    /// The same interception with the `messaging` slot's placeholder (#6875).
    pub fn with_messaging(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.messaging = Some(placeholder);
        self
    }

    pub fn messaging(&self) -> Option<&CredentialPlaceholder> {
        self.messaging.as_ref()
    }

    /// The same interception with the `notion` slot's placeholder (#6875).
    pub fn with_notion(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.notion = Some(placeholder);
        self
    }

    pub fn notion(&self) -> Option<&CredentialPlaceholder> {
        self.notion.as_ref()
    }

    /// The same interception with the `amp` slot's placeholder.
    pub fn with_amp(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.amp = Some(placeholder);
        self
    }

    pub fn amp(&self) -> Option<&CredentialPlaceholder> {
        self.amp.as_ref()
    }

    /// The same interception with the `kimi` slot's placeholder.
    pub fn with_kimi(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.kimi = Some(placeholder);
        self
    }

    pub fn kimi(&self) -> Option<&CredentialPlaceholder> {
        self.kimi.as_ref()
    }

    /// The same interception with the `zai` slot's placeholder.
    pub fn with_zai(mut self, placeholder: CredentialPlaceholder) -> Self {
        self.zai = Some(placeholder);
        self
    }

    pub fn zai(&self) -> Option<&CredentialPlaceholder> {
        self.zai.as_ref()
    }

    /// A hosted daemon installed its egress CA before serving (#6072), so
    /// its launches name it. A local guest's PID 1 names its own.
    pub fn with_hosted_ca_installed(mut self) -> Self {
        self.hosted_ca_installed = true;
        self
    }

    pub fn hosted_ca_installed(&self) -> bool {
        self.hosted_ca_installed
    }
}

/// Placeholders compare in constant time, never with `==` on their text.
impl PartialEq for Interception {
    fn eq(&self, other: &Self) -> bool {
        self.hosted_ca_installed == other.hosted_ca_installed
            && self.bedrock_region == other.bedrock_region
            && same_placeholder(self.anthropic(), other.anthropic())
            && same_placeholder(self.openai(), other.openai())
            && same_placeholder(self.github(), other.github())
            && self.github_trust_bundle() == other.github_trust_bundle()
            && same_placeholder(self.gemini(), other.gemini())
            && same_placeholder(self.gmail(), other.gmail())
            && same_placeholder(self.slack(), other.slack())
            && same_placeholder(self.messaging(), other.messaging())
            && same_placeholder(self.notion(), other.notion())
            && same_placeholder(self.amp(), other.amp())
            && same_placeholder(self.kimi(), other.kimi())
            && same_placeholder(self.zai(), other.zai())
    }
}

fn same_placeholder(
    left: Option<&CredentialPlaceholder>,
    right: Option<&CredentialPlaceholder>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => left.ct_eq(right),
        _ => false,
    }
}

impl Eq for Interception {}

impl ManagedCredentialClients {
    /// [`Self::for_placement`], then, for an environment whose agent hosts
    /// are intercepted, [`ManagedCredentialClientProjection::intercepted`],
    /// and [`ManagedCredentialClientProjection::intercepted_github`] too
    /// when it holds GitHub's placeholder. Without an interception the
    /// projection is exactly [`Self::for_placement`]'s.
    pub fn for_placement_intercepted(
        self,
        placement: ManagedCredentialClientPlacement,
        interception: Option<&Interception>,
    ) -> ManagedCredentialClientProjection {
        let projection = self.for_placement(placement);
        let Some(interception) = interception else {
            return projection;
        };
        let projection = projection
            .intercepted(self, interception.anthropic())
            .intercepted_bedrock(
                self,
                interception.anthropic(),
                interception.bedrock_region(),
            )
            .intercepted_openai(self, interception.openai());
        let projection = match &interception.github {
            Some(github) => {
                projection.intercepted_github(self, Some(&github.placeholder), github.trust_bundle)
            }
            None => projection,
        };
        projection
            .intercepted_gemini(self, interception.gemini())
            .intercepted_channel(
                self,
                ManagedCredentialClient::Gmail,
                "CODEWIRE_GMAIL_TOKEN",
                interception.gmail(),
            )
            .intercepted_channel(
                self,
                ManagedCredentialClient::Slack,
                "CODEWIRE_SLACK_TOKEN",
                interception.slack(),
            )
            .intercepted_channel(
                self,
                ManagedCredentialClient::Messaging,
                "CODEWIRE_MESSAGING_TOKEN",
                interception.messaging(),
            )
            .intercepted_channel(
                self,
                ManagedCredentialClient::Notion,
                "CODEWIRE_NOTION_TOKEN",
                interception.notion(),
            )
            .intercepted_channel(
                self,
                ManagedCredentialClient::Amp,
                "AMP_API_KEY",
                interception.amp(),
            )
            .intercepted_channel(
                self,
                ManagedCredentialClient::Kimi,
                "MOONSHOT_API_KEY",
                interception.kimi(),
            )
            .intercepted_channel(
                self,
                ManagedCredentialClient::Kimi,
                "KIMI_API_KEY",
                interception.kimi(),
            )
            .intercepted_channel(
                self,
                ManagedCredentialClient::Zai,
                "ZAI_API_KEY",
                interception.zai(),
            )
            .intercepted_channel(
                self,
                ManagedCredentialClient::Zai,
                "ZHIPU_API_KEY",
                interception.zai(),
            )
    }
}

impl ManagedCredentialClientProjection {
    /// This projection for an environment whose agent hosts the TLS front
    /// door intercepts (#3999), where `clients` is the selection it was made
    /// from. Claude Code then talks to the real Anthropic API through the
    /// front door, so the managed base URL is not projected, and its bearer
    /// is `anthropic`, this environment's placeholder for the selected
    /// Anthropic credential, which the broker swaps for the credential. The
    /// sign-in form projects no variable: its login carries the placeholder.
    /// Without a placeholder no Anthropic bearer is projected at all, so the
    /// fixed managed value never reaches the real host. Nothing else changes.
    pub fn intercepted(
        mut self,
        clients: ManagedCredentialClients,
        anthropic: Option<&CredentialPlaceholder>,
    ) -> Self {
        if !clients.contains(ManagedCredentialClient::Anthropic) {
            return self;
        }
        self.environment.remove("ANTHROPIC_BASE_URL");
        for name in ["ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"] {
            if self.environment.contains_key(name) {
                match anthropic {
                    Some(placeholder) => {
                        // Both bearer variables take the OAuth prefix so Claude
                        // Code does not emit a second header on telemetry (#5159).
                        self.environment.insert(
                            name.into(),
                            placeholder.with_anthropic_prefix(AnthropicPlaceholderPrefix::OAuth),
                        );
                    }
                    None => {
                        self.environment.remove(name);
                    }
                }
            }
        }
        self
    }

    /// [`Self::intercepted`] for the Anthropic slot's AWS Bedrock form:
    /// projects `CLAUDE_CODE_USE_BEDROCK=1`, `AWS_REGION=<region>`,
    /// `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1`, and
    /// `ANTHROPIC_CUSTOM_HEADERS="x-codewire-bedrock-auth: <placeholder>"`.
    /// Never projects `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
    /// `AWS_SESSION_TOKEN`, `ANTHROPIC_BASE_URL`, or
    /// `ANTHROPIC_BEDROCK_BASE_URL`.
    pub fn intercepted_bedrock(
        mut self,
        clients: ManagedCredentialClients,
        anthropic: Option<&CredentialPlaceholder>,
        region: Option<&'static str>,
    ) -> Self {
        if !clients.contains(ManagedCredentialClient::Anthropic) || !clients.anthropic_bedrock() {
            return self;
        }
        for name in [
            "ANTHROPIC_BASE_URL",
            "ANTHROPIC_BEDROCK_BASE_URL",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
        ] {
            self.environment.remove(name);
        }
        if let (Some(placeholder), Some(region)) = (anthropic, region) {
            self.environment
                .insert("CLAUDE_CODE_USE_BEDROCK".into(), "1".into());
            self.environment.insert("AWS_REGION".into(), region.into());
            self.environment
                .insert("CLAUDE_CODE_SKIP_BEDROCK_AUTH".into(), "1".into());
            self.environment.insert(
                "ANTHROPIC_CUSTOM_HEADERS".into(),
                format!("{}: {}", crate::BEDROCK_AUTH_HEADER, placeholder.as_str()),
            );
        }
        self
    }
    /// provider (#4002): removes `OPENAI_BASE_URL` so OpenAI SDKs and Codex
    /// talk directly to `api.openai.com` through the TLS front door, and sets
    /// `OPENAI_API_KEY` to `openai`, this environment's placeholder for the
    /// `openai` slot. Without a placeholder, `OPENAI_API_KEY` is removed so
    /// the fixed stand-in never reaches the real host.
    ///
    /// Also retires the loopback managed provider (`codewire_openai` /
    /// `codewire_openai_api`) from `self.codex` when present, leaving only
    /// Codewire's sandbox setting so Codex talks directly to its real provider
    /// hosts through the front door.
    pub fn intercepted_openai(
        mut self,
        clients: ManagedCredentialClients,
        openai: Option<&CredentialPlaceholder>,
    ) -> Self {
        if clients.contains(ManagedCredentialClient::OpenAi) {
            self.environment.remove("OPENAI_BASE_URL");
            match openai {
                Some(placeholder) => {
                    self.environment
                        .insert("OPENAI_API_KEY".into(), placeholder.as_str().into());
                }
                None => {
                    self.environment.remove("OPENAI_API_KEY");
                }
            }
        }
        if let Some(codex) = self.codex.take() {
            self.codex = Some(codex.without_managed_provider());
        }
        self
    }

    /// [`Self::intercepted`] for the GitHub client, in an environment whose
    /// front door binds `github.com` and `api.github.com` (#3999). Git and
    /// `gh` then use GitHub's own names, so nothing routes them to the
    /// loopback ingress, and `git remote -v` prints an HTTPS remote as
    /// written (Git prints a rewritten form after its rewrite; the stored
    /// URL never changes):
    ///
    /// - the rewrite to the managed route is dropped. HTTPS remotes go to
    ///   GitHub as they are. Without an SSH key the other three forms are
    ///   rewritten to HTTPS, so the same connection serves them; with one,
    ///   the SSH forms keep the key and only `git://` moves to HTTPS;
    /// - Git's credential helper for `https://github.com` alone answers with
    ///   `github`, this environment's placeholder for the selected GitHub
    ///   credential, which the broker swaps for the credential. An earlier
    ///   helper for that URL is cleared first, so nothing else is asked;
    /// - `GH_TOKEN` is the placeholder, and `gh`'s configuration names no
    ///   socket;
    /// - Git trusts `trust_bundle`, the image's roots and the front door's
    ///   CA, for `https://github.com/` URLs alone
    ///   (`http.https://github.com/.sslCAInfo`), so no other host's trust
    ///   changes. `gh`'s trust is the guest's `SSL_CERT_DIR`.
    ///
    /// Without a placeholder neither the helper nor `GH_TOKEN` is projected,
    /// so the fixed managed value never reaches the real host; Git and `gh`
    /// then act as an anonymous client. A selection without GitHub is
    /// unchanged.
    pub fn intercepted_github(
        mut self,
        clients: ManagedCredentialClients,
        github: Option<&CredentialPlaceholder>,
        trust_bundle: &str,
    ) -> Self {
        if !clients.contains(ManagedCredentialClient::GitHub) {
            return self;
        }
        self.environment.retain(|name, _| {
            name != "GIT_CONFIG_COUNT"
                && !name.starts_with("GIT_CONFIG_KEY_")
                && !name.starts_with("GIT_CONFIG_VALUE_")
        });
        let forms: &[&str] = if clients.contains(ManagedCredentialClient::Ssh) {
            &GITHUB_GIT_PROTOCOL_FORM
        } else {
            &GITHUB_NON_HTTPS_FORMS
        };
        let mut entries: Vec<(String, String)> = forms
            .iter()
            .map(|form| {
                (
                    format!("url.{GITHUB_HTTPS_URL}.insteadOf"),
                    (*form).to_owned(),
                )
            })
            .collect();
        // Entries passed this way override every Git config file, for
        // `https://github.com/` URLs only. Only `GIT_SSL_CAINFO` in the
        // environment beats it; the guest logs one the image sets.
        entries.push((GITHUB_SSL_CA_INFO_KEY.into(), trust_bundle.into()));
        match github {
            Some(placeholder) => {
                // An empty value clears the helpers configured before it.
                entries.push((GITHUB_CREDENTIAL_HELPER_KEY.into(), String::new()));
                entries.push((
                    GITHUB_CREDENTIAL_HELPER_KEY.into(),
                    github_credential_helper(placeholder),
                ));
                self.environment
                    .insert("GH_TOKEN".into(), placeholder.as_str().into());
            }
            None => {
                self.environment.remove("GH_TOKEN");
            }
        }
        self.environment
            .insert("GIT_CONFIG_COUNT".into(), entries.len().to_string());
        for (index, (key, value)) in entries.into_iter().enumerate() {
            self.environment
                .insert(format!("GIT_CONFIG_KEY_{index}"), key);
            self.environment
                .insert(format!("GIT_CONFIG_VALUE_{index}"), value);
        }
        self.gh = Some(GhConfigProjection::direct());
        self
    }

    /// [`Self::intercepted`] for the Gemini API-key client (#6555): projects
    /// `GEMINI_API_KEY` only when front-door interception carries a
    /// placeholder for the `gemini` slot. Without interception or without a
    /// placeholder, nothing is projected (front-door-only, no loopback route).
    pub fn intercepted_gemini(
        mut self,
        clients: ManagedCredentialClients,
        gemini: Option<&CredentialPlaceholder>,
    ) -> Self {
        if !clients.contains(ManagedCredentialClient::Gemini) {
            return self;
        }
        match gemini {
            Some(placeholder) => {
                self.environment
                    .insert("GEMINI_API_KEY".into(), placeholder.as_str().into());
            }
            None => {
                self.environment.remove("GEMINI_API_KEY");
            }
        }
        self
    }

    /// Project a front-door-only assistant channel placeholder into `env_name`
    /// when `client` is selected (#6875). Without a placeholder, nothing is
    /// projected.
    pub fn intercepted_channel(
        mut self,
        clients: ManagedCredentialClients,
        client: ManagedCredentialClient,
        env_name: &str,
        placeholder: Option<&CredentialPlaceholder>,
    ) -> Self {
        if !clients.contains(client) {
            return self;
        }
        match placeholder {
            Some(placeholder) => {
                self.environment
                    .insert(env_name.into(), placeholder.as_str().into());
            }
            None => {
                self.environment.remove(env_name);
            }
        }
        self
    }
}

/// A Git credential helper, as a shell snippet Git runs itself, that answers
/// a `get` with GitHub's token user name and `placeholder` as the password
/// and does nothing for `store` and `erase`. The placeholder's alphabet
/// (letters, digits, `_` and `-`) needs no quoting. It is not a credential:
/// it names, to this environment's broker, the one it stands for.
fn github_credential_helper(placeholder: &CredentialPlaceholder) -> String {
    format!(
        "!f() {{ test \"$1\" = get && printf 'username=%s\\npassword=%s\\n' {GITHUB_TOKEN_USERNAME} {}; }}; f",
        placeholder.as_str()
    )
}

/// Deterministic machine-owned `gh` configuration: where the managed ingress
/// listens, and nothing else. It names no host, account, token or helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhConfigProjection {
    config_yml: String,
}

impl GhConfigProjection {
    /// `socket` is one of this crate's fixed ingress paths, which need no
    /// YAML quoting. The version line is `gh`'s current schema, so the pinned
    /// client reads the file without migrating or rewriting it.
    fn for_socket(socket: &str) -> Self {
        Self {
            config_yml: format!("version: 1\nhttp_unix_socket: {socket}\n"),
        }
    }

    /// For an intercepted environment: `gh` speaks HTTPS to `api.github.com`
    /// itself, so the file names no socket.
    fn direct() -> Self {
        Self {
            config_yml: "version: 1\n".to_owned(),
        }
    }

    /// Return the complete UTF-8 contents to install as
    /// [`GH_CONFIG_FILE_NAME`].
    pub fn config_yml(&self) -> &str {
        &self.config_yml
    }
}

/// Deterministic machine-owned Codex configuration for a protected provider
/// route.
///
/// The projection contains no provider credential. Every placement uses the
/// guest loopback listener and keeps material in its broker boundary. The
/// Codex slot's provider names no environment key; the OpenAI API-key slot's
/// names only the session's public `OPENAI_API_KEY` placeholder.
///
/// Every Codex Codewire configures runs with `sandbox_mode =
/// "danger-full-access"`: the environment is the boundary, and Codex's own
/// sandbox would deny the SSH agent socket and the network (#4956). The
/// approval policy stays Codex's default here; managed Codex sets its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodexProviderProjection {
    config_toml: String,
    signed_in_config_toml: String,
    overrides: Vec<String>,
}

/// The one setting every Codewire `config.toml` holds, with or without a
/// provider.
const CODEX_SANDBOX_SETTING: (&str, &str) = ("sandbox_mode", "\"danger-full-access\"");

impl CodexProviderProjection {
    /// Create a Responses-only provider projection for one unprivileged IPv4
    /// loopback port owned by the guest-side Codewire listener. This is the
    /// Codex slot's route: the broker adds the ChatGPT sign-in, or the API key
    /// held in that slot.
    pub fn for_loopback_port(port: u16) -> Result<Self, ProjectionError> {
        Self::provider(port, CODEX_PROVIDER_ID, "Codewire OpenAI", "/v1", None)
    }

    /// The provider configuration for `client`, the client a managed Codex
    /// agent uses ([`ManagedCredentialClients::managed_agent_client`]) on the
    /// fixed managed port: the Codex slot's route, or the OpenAI API-key
    /// slot's. A hosted managed Codex agent's private home and a local VM's
    /// native Codex home both take it from here, so they hold the same bytes.
    /// `None` for a client Codex does not use.
    pub fn for_managed_client(client: ManagedCredentialClient) -> Option<Self> {
        let projection = match client {
            ManagedCredentialClient::Codex => Self::for_loopback_port(MANAGED_HTTP_PORT),
            ManagedCredentialClient::OpenAi => {
                Self::for_openai_api_loopback_port(MANAGED_HTTP_PORT)
            }
            ManagedCredentialClient::Anthropic
            | ManagedCredentialClient::Ssh
            | ManagedCredentialClient::GitHub
            | ManagedCredentialClient::Gemini
            | ManagedCredentialClient::Antigravity
            | ManagedCredentialClient::Gmail
            | ManagedCredentialClient::Slack
            | ManagedCredentialClient::Messaging
            | ManagedCredentialClient::Notion
            | ManagedCredentialClient::Amp
            | ManagedCredentialClient::Kimi
            | ManagedCredentialClient::Zai => return None,
        };
        Some(projection.expect("fixed managed HTTP port is unprivileged"))
    }

    /// The same for Codex through the distinct OpenAI API-key slot: that
    /// slot's managed base path, with Codex sending the session's
    /// `OPENAI_API_KEY` placeholder, which the broker replaces. A managed
    /// agent uses it when its profile has no Codex slot, hosted or in a local
    /// VM.
    pub fn for_openai_api_loopback_port(port: u16) -> Result<Self, ProjectionError> {
        Self::provider(
            port,
            CODEX_OPENAI_API_PROVIDER_ID,
            "Codewire OpenAI API",
            MANAGED_OPENAI_API_PREFIX,
            Some("OPENAI_API_KEY"),
        )
    }

    /// One provider as a configuration file and as the equivalent overrides,
    /// rendered from the same settings. Every value is a fixed ASCII token
    /// that needs no TOML escaping.
    fn provider(
        port: u16,
        id: &str,
        name: &str,
        base_path: &str,
        env_key: Option<&str>,
    ) -> Result<Self, ProjectionError> {
        if port < MIN_UNPRIVILEGED_PORT {
            return Err(ProjectionError::InvalidGuestEndpoint);
        }
        let mut settings = vec![
            ("name", format!("\"{name}\"")),
            (
                "base_url",
                format!("\"http://127.0.0.1:{port}{base_path}\""),
            ),
        ];
        if let Some(env_key) = env_key {
            settings.push(("env_key", format!("\"{env_key}\"")));
        }
        settings.extend([
            ("wire_api", "\"responses\"".to_owned()),
            ("requires_openai_auth", "false".to_owned()),
            ("supports_websockets", "false".to_owned()),
        ]);
        let lines: String = settings
            .iter()
            .map(|(key, value)| format!("{key} = {value}\n"))
            .collect();
        let inline = settings
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(",");
        let (sandbox_key, sandbox_value) = CODEX_SANDBOX_SETTING;
        let sandbox = format!("{sandbox_key} = {sandbox_value}\n");
        Ok(Self {
            config_toml: format!(
                concat!(
                    "{sandbox}",
                    "model_provider = \"{id}\"\n",
                    "\n",
                    "[model_providers.{id}]\n",
                    "{lines}",
                    "\n",
                    "[features]\n",
                    "enable_request_compression = false\n",
                ),
                sandbox = sandbox,
                id = id,
                lines = lines,
            ),
            signed_in_config_toml: sandbox,
            overrides: vec![
                format!("{sandbox_key}={sandbox_value}"),
                format!("model_provider=\"{id}\""),
                format!("model_providers.{id}={{{inline}}}"),
                "features.enable_request_compression=false".to_owned(),
            ],
        })
    }

    /// This projection with its loopback managed provider retired (#4002):
    /// Codex talks directly to its real provider hosts through the TLS front
    /// door, keeping only Codewire's sandbox setting (and managed header on
    /// hosted placement) in `config.toml` and in `-c` overrides.
    pub fn without_managed_provider(self) -> Self {
        let (sandbox_key, sandbox_value) = CODEX_SANDBOX_SETTING;
        Self {
            config_toml: self.signed_in_config_toml.clone(),
            signed_in_config_toml: self.signed_in_config_toml,
            overrides: vec![format!("{sandbox_key}={sandbox_value}")],
        }
    }

    /// The same configuration with [`CODEX_MANAGED_CONFIG_HEADER`] as its
    /// first line, for a home the user also owns.
    fn with_managed_header(self) -> Self {
        Self {
            config_toml: format!("{CODEX_MANAGED_CONFIG_HEADER}\n{}", self.config_toml),
            signed_in_config_toml: format!(
                "{CODEX_MANAGED_CONFIG_HEADER}\n{}",
                self.signed_in_config_toml
            ),
            ..self
        }
    }

    /// Return the complete UTF-8 contents to install as
    /// [`CODEX_CONFIG_FILE_NAME`] inside the selected `CODEX_HOME`.
    pub fn config_toml(&self) -> &str {
        &self.config_toml
    }

    /// Consume the projection and return its complete UTF-8 contents.
    pub fn into_config_toml(self) -> String {
        self.config_toml
    }

    /// The `config.toml` for the same home while a ChatGPT sign-in is
    /// delivered: no provider, so Codex uses its own, and only the sandbox
    /// setting every Codewire configuration holds.
    pub fn signed_in_config_toml(&self) -> &str {
        &self.signed_in_config_toml
    }

    /// The same settings as Codex `-c` override values, each one `key=value`
    /// whose value is TOML. A launch that must keep this provider whatever
    /// its configuration file later holds passes every one after `-c`.
    pub fn overrides(&self) -> &[String] {
        &self.overrides
    }
}

/// Stable material-free projection validation errors.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ProjectionError {
    #[error("credential broker guest endpoint is invalid")]
    InvalidGuestEndpoint,
    #[error("managed credential client selection is invalid")]
    InvalidManagedClientSelection,
    #[error("environment configuration collides with selected managed client routing")]
    ManagedEnvironmentCollision,
}

#[cfg(test)]
#[path = "projection/managed_tests.rs"]
mod managed_tests;

#[cfg(test)]
mod tests {
    use toml::Value;

    use super::*;

    /// A launch that takes its epoch's placeholder keeps the hosted
    /// daemon's installed CA (#6072), and the mark is part of equality.
    #[test]
    fn an_interception_keeps_its_installed_ca_across_placeholders() {
        let placeholder =
            CredentialPlaceholder::parse(&format!("cwp1_{}A", "C".repeat(42))).unwrap();
        let installed = Interception::new(None).with_hosted_ca_installed();
        let launch = installed.with_anthropic(Some(placeholder.clone()));
        assert!(launch.hosted_ca_installed());
        assert!(
            launch
                .anthropic()
                .is_some_and(|kept| kept.ct_eq(&placeholder))
        );
        assert!(!Interception::new(None).hosted_ca_installed());
        assert_ne!(Interception::new(None), installed);
    }

    #[test]
    fn projects_one_credential_free_responses_provider() {
        let projection =
            CodexProviderProjection::for_loopback_port(38_081).expect("Codex projection");
        let config = projection.config_toml();
        assert_eq!(
            config,
            concat!(
                "sandbox_mode = \"danger-full-access\"\n",
                "model_provider = \"codewire_openai\"\n",
                "\n",
                "[model_providers.codewire_openai]\n",
                "name = \"Codewire OpenAI\"\n",
                "base_url = \"http://127.0.0.1:38081/v1\"\n",
                "wire_api = \"responses\"\n",
                "requires_openai_auth = false\n",
                "supports_websockets = false\n",
                "\n",
                "[features]\n",
                "enable_request_compression = false\n",
            )
        );
        let parsed = toml::from_str::<Value>(config).expect("valid TOML projection");

        assert_eq!(
            parsed.get("model_provider").and_then(Value::as_str),
            Some(CODEX_PROVIDER_ID)
        );
        let provider = parsed
            .get("model_providers")
            .and_then(Value::as_table)
            .and_then(|providers| providers.get(CODEX_PROVIDER_ID))
            .and_then(Value::as_table)
            .expect("Codewire provider");
        assert_eq!(provider.len(), 5);
        assert_eq!(
            provider.get("name").and_then(Value::as_str),
            Some("Codewire OpenAI")
        );
        assert_eq!(
            provider.get("base_url").and_then(Value::as_str),
            Some("http://127.0.0.1:38081/v1")
        );
        assert_eq!(
            provider.get("wire_api").and_then(Value::as_str),
            Some("responses")
        );
        assert_eq!(
            provider
                .get("requires_openai_auth")
                .and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            provider.get("supports_websockets").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            parsed
                .get("features")
                .and_then(Value::as_table)
                .and_then(|features| features.get("enable_request_compression"))
                .and_then(Value::as_bool),
            Some(false)
        );
        for forbidden in [
            "env_key",
            "experimental_bearer_token",
            "auth.command",
            "OPENAI_API_KEY",
            "Bearer ",
        ] {
            assert!(!config.contains(forbidden));
        }
        assert_eq!(CODEX_CONFIG_FILE_NAME, "config.toml");
        assert_eq!(projection.clone().into_config_toml(), config);
    }

    /// The `-c` override values merged into one table, as Codex applies them.
    fn overrides_table(projection: &CodexProviderProjection) -> toml::Table {
        fn merge(into: &mut toml::Table, from: toml::Table) {
            for (key, value) in from {
                match (into.get_mut(&key), value) {
                    (Some(Value::Table(existing)), Value::Table(table)) => merge(existing, table),
                    (_, value) => {
                        into.insert(key, value);
                    }
                }
            }
        }
        let mut table = toml::Table::new();
        for value in projection.overrides() {
            merge(
                &mut table,
                toml::from_str(value).expect("valid TOML override"),
            );
        }
        table
    }

    #[test]
    fn overrides_are_the_configuration_file_as_codex_command_line_values() {
        let codex = CodexProviderProjection::for_loopback_port(38_081).unwrap();
        assert_eq!(
            codex.overrides(),
            [
                "sandbox_mode=\"danger-full-access\"",
                "model_provider=\"codewire_openai\"",
                concat!(
                    "model_providers.codewire_openai={name=\"Codewire OpenAI\",",
                    "base_url=\"http://127.0.0.1:38081/v1\",wire_api=\"responses\",",
                    "requires_openai_auth=false,supports_websockets=false}"
                ),
                "features.enable_request_compression=false",
            ]
        );
        for projection in [
            codex,
            CodexProviderProjection::for_openai_api_loopback_port(38_081).unwrap(),
        ] {
            assert_eq!(
                overrides_table(&projection),
                toml::from_str::<toml::Table>(projection.config_toml()).unwrap()
            );
            // The ownership header changes the file only.
            assert_eq!(
                projection.clone().with_managed_header().overrides(),
                projection.overrides()
            );
        }
    }

    /// Codewire's Codex runs without Codex's own sandbox in every
    /// configuration it writes, provider or none, and never sets the approval
    /// policy: a person in Codex's terminal UI keeps its prompts (#4956).
    #[test]
    fn every_codewire_codex_configuration_turns_off_codexs_own_sandbox() {
        for projection in [
            CodexProviderProjection::for_loopback_port(38_081).unwrap(),
            CodexProviderProjection::for_openai_api_loopback_port(38_081).unwrap(),
        ] {
            for config in [projection.config_toml(), projection.signed_in_config_toml()] {
                let parsed = toml::from_str::<toml::Table>(config).unwrap();
                assert_eq!(
                    parsed.get("sandbox_mode").and_then(Value::as_str),
                    Some("danger-full-access"),
                    "{config}"
                );
                assert!(!parsed.contains_key("approval_policy"), "{config}");
            }
            assert_eq!(
                projection.signed_in_config_toml(),
                "sandbox_mode = \"danger-full-access\"\n"
            );
            let hosted = projection.clone().with_managed_header();
            assert_eq!(
                hosted.signed_in_config_toml(),
                format!("{CODEX_MANAGED_CONFIG_HEADER}\nsandbox_mode = \"danger-full-access\"\n")
            );
        }
    }

    #[test]
    fn openai_api_slot_provider_names_its_managed_base_and_the_public_placeholder() {
        let projection = CodexProviderProjection::for_openai_api_loopback_port(38_081).unwrap();
        assert_eq!(
            projection.config_toml(),
            concat!(
                "sandbox_mode = \"danger-full-access\"\n",
                "model_provider = \"codewire_openai_api\"\n",
                "\n",
                "[model_providers.codewire_openai_api]\n",
                "name = \"Codewire OpenAI API\"\n",
                "base_url = \"http://127.0.0.1:38081/_codewire/openai/v1\"\n",
                "env_key = \"OPENAI_API_KEY\"\n",
                "wire_api = \"responses\"\n",
                "requires_openai_auth = false\n",
                "supports_websockets = false\n",
                "\n",
                "[features]\n",
                "enable_request_compression = false\n",
            )
        );
        // The base and the key name are the OpenAI client's own projection:
        // Codex reads the placeholder the session already has.
        let environment = ManagedCredentialClients::from_profile_slots(["openai"])
            .unwrap()
            .for_placement(ManagedCredentialClientPlacement::Platform)
            .environment;
        assert!(projection.config_toml().contains(&format!(
            "base_url = \"{}\"\n",
            environment["OPENAI_BASE_URL"]
        )));
        assert!(environment.contains_key("OPENAI_API_KEY"));
        for forbidden in ["experimental_bearer_token", "auth.command", "Bearer "] {
            assert!(!projection.config_toml().contains(forbidden));
        }
        assert_eq!(
            CodexProviderProjection::for_openai_api_loopback_port(MIN_UNPRIVILEGED_PORT - 1),
            Err(ProjectionError::InvalidGuestEndpoint)
        );
    }

    #[test]
    fn hosted_projection_marks_the_users_home_file_as_codewire_managed() {
        let clients = ManagedCredentialClients::from_profile_slots(["codex"]).unwrap();
        let hosted = clients
            .for_placement(ManagedCredentialClientPlacement::Platform)
            .codex
            .unwrap();
        assert_eq!(
            hosted.config_toml(),
            concat!(
                "# Managed by Codewire. Delete this line to manage this file yourself.\n",
                "sandbox_mode = \"danger-full-access\"\n",
                "model_provider = \"codewire_openai\"\n",
                "\n",
                "[model_providers.codewire_openai]\n",
                "name = \"Codewire OpenAI\"\n",
                "base_url = \"http://127.0.0.1:38081/v1\"\n",
                "wire_api = \"responses\"\n",
                "requires_openai_auth = false\n",
                "supports_websockets = false\n",
                "\n",
                "[features]\n",
                "enable_request_compression = false\n",
            )
        );
        assert_eq!(
            hosted.config_toml().lines().next(),
            Some(CODEX_MANAGED_CONFIG_HEADER)
        );
        // The header is a TOML comment; the configuration is unchanged.
        assert_eq!(
            toml::from_str::<Value>(hosted.config_toml()).unwrap(),
            toml::from_str::<Value>(
                CodexProviderProjection::for_loopback_port(38_081)
                    .unwrap()
                    .config_toml()
            )
            .unwrap()
        );
        // The local VM's Codex home is Codewire's own directory: no header.
        let native = clients
            .for_placement(ManagedCredentialClientPlacement::Native)
            .codex
            .unwrap();
        assert!(!native.config_toml().contains(CODEX_MANAGED_CONFIG_HEADER));
        assert_eq!(CODEX_PLATFORM_HOME, "/home/codewire/.codex");
    }

    #[test]
    fn rejects_privileged_or_missing_loopback_ports() {
        for port in [0, 1, MIN_UNPRIVILEGED_PORT - 1] {
            assert_eq!(
                CodexProviderProjection::for_loopback_port(port),
                Err(ProjectionError::InvalidGuestEndpoint)
            );
        }
        for port in [MIN_UNPRIVILEGED_PORT, u16::MAX] {
            assert!(CodexProviderProjection::for_loopback_port(port).is_ok());
        }
    }
}
