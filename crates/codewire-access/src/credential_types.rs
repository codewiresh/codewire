//! The credential types Codewire takes, one row each (#6286;
//! docs/dev/SECRETS-AND-CREDENTIALS.md, "Credential types"). What a person
//! sees reads these rows: `cw`'s pickers, accepted words and labels, and the
//! docs' "Add and connect" table. The boundary lists (the provider catalog,
//! the placeholder slots and the hosts) keep their own literals and golden
//! tests, and tests check each against these rows.

use crate::{
    AMP_API_HOST, ANTHROPIC_API_HOST, ANTIGRAVITY_HOSTS, ANTIGRAVITY_OAUTH_HOST,
    BEDROCK_PROVIDER_HOSTS, BLOOIO_API_HOST, CHATGPT_HOST, CLAUDE_TOKEN_HOST, CODEX_TOKEN_HOST,
    CredentialAuthKind, GEMINI_API_HOST, GITHUB_HOSTS, GMAIL_API_HOST, GMAIL_CALENDAR_HOST,
    GOOGLE_DOCS_API_HOST, GOOGLE_SHEETS_API_HOST, HttpProvider, KIMI_HOSTS, LINQ_API_HOST,
    NOTION_API_HOST, OPENAI_API_HOST, SENDBLUE_API_HOST, SLACK_API_HOST, ZAI_HOSTS,
};

/// What choosing a type runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialFlow {
    /// A browser or device sign-in at the provider.
    SignIn,
    /// A key or token pasted at a hidden prompt or read from stdin.
    Paste,
    /// An SSH key Codewire generates, or an imported OpenSSH key file.
    SshKey,
    /// A Docker/OCI registry binding (preset or custom hosts, username, optional
    /// token endpoint) and password/token pasted at a hidden prompt or read from
    /// stdin (#5967).
    Registry,
    /// A generic host-bound credential (`header` or `basic`) bound to exact
    /// HTTPS hosts and pasted at a hidden prompt or read from stdin (#5043).
    Bound,
    /// AWS Bedrock IAM access keys (`region`, `access_key_id`,
    /// `secret_access_key`) signed with SigV4 at the TLS front door.
    Bedrock,
    /// Keyless AWS Bedrock SPIFFE/OIDC IAM role federation (`region`,
    /// `role_arn`, optional STS session duration) with zero stored secrets.
    BedrockOidc,
}

/// The `cw credentials` subcommand whose flow runs a type. `add` and
/// `connect` both take every type and hand each to its own flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialVerb {
    Add,
    Connect,
}

/// What an agent holds in place of the credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentHolds {
    /// A placeholder in this environment variable, which the front door swaps
    /// for the credential.
    Placeholder(&'static str),
    /// Git's credential helper and `GH_TOKEN`, while GitHub's hosts are bound.
    GitHelper,
    /// A placeholder inside the login Codewire delivers to the client.
    InDeliveredLogin,
    /// The SSH agent socket; no key or placeholder is in the environment.
    SshAgent,
    /// Docker's `docker-credential-codewire` helper returning a static
    /// placeholder swapped at the front door (#5967).
    DockerHelper,
    /// A per-environment placeholder in a projected environment variable
    /// (`header`) or per-host Git credential helper (`basic`), swapped at the
    /// front door (#5043).
    HostBound,
}

/// One credential type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialType {
    /// The CLI's word for it, as in `cw credentials connect codex`.
    pub word: &'static str,
    /// Its name in lists and messages, the glossary's kind name.
    pub label: &'static str,
    /// The provider's name in a sentence about several types.
    pub short: &'static str,
    pub provider: &'static str,
    pub form: CredentialAuthKind,
    /// The profile slots that take it.
    pub slots: &'static [&'static str],
    pub verb: CredentialVerb,
    pub flow: CredentialFlow,
    /// The broker's destination family for it; SSH has none.
    pub http: Option<HttpProvider>,
    pub agent: AgentHolds,
    /// The hosts the broker serves for `http`.
    pub hosts: &'static [&'static str],
    /// The picker's second column.
    pub detail: &'static str,
    /// The docs' "How" cell. Adjacent rows with the same text share a row.
    pub how: &'static str,
}

/// Every type, in picker order.
pub const CREDENTIAL_TYPES: [CredentialType; 22] = [
    CredentialType {
        word: "codex",
        label: "Codex",
        short: "Codex",
        provider: "openai",
        form: CredentialAuthKind::OAuth,
        slots: &["codex"],
        verb: CredentialVerb::Connect,
        flow: CredentialFlow::SignIn,
        http: Some(HttpProvider::CodexOAuth),
        agent: AgentHolds::InDeliveredLogin,
        hosts: &[CHATGPT_HOST, CODEX_TOKEN_HOST],
        detail: "sign in with your ChatGPT account",
        how: "ChatGPT device-code sign-in; enable device code authorization in ChatGPT's Security settings first",
    },
    CredentialType {
        word: "github",
        label: "GitHub",
        short: "GitHub",
        provider: "github",
        form: CredentialAuthKind::OAuth,
        slots: &["github"],
        verb: CredentialVerb::Connect,
        flow: CredentialFlow::SignIn,
        http: Some(HttpProvider::GitHubOAuth),
        agent: AgentHolds::GitHelper,
        hosts: &GITHUB_HOSTS,
        detail: "sign in with your GitHub account",
        how: "Device-code sign-in to the Codewire GitHub App; prints the installation link",
    },
    CredentialType {
        word: "claude",
        label: "Claude (sign-in)",
        short: "Claude",
        provider: "anthropic",
        form: CredentialAuthKind::ClaudeSignIn,
        slots: &["anthropic"],
        verb: CredentialVerb::Connect,
        flow: CredentialFlow::SignIn,
        http: Some(HttpProvider::AnthropicClaudeSignIn),
        agent: AgentHolds::InDeliveredLogin,
        hosts: &[ANTHROPIC_API_HOST, CLAUDE_TOKEN_HOST],
        detail: "your subscription; shows your plan and usage",
        how: "Claude (sign-in): your Claude subscription; browser sign-in, paste the code shown",
    },
    CredentialType {
        word: "claude-token",
        label: "Claude (token)",
        short: "Claude",
        provider: "anthropic",
        form: CredentialAuthKind::OAuth,
        slots: &["anthropic"],
        verb: CredentialVerb::Connect,
        flow: CredentialFlow::Paste,
        http: Some(HttpProvider::AnthropicSubscriptionToken),
        agent: AgentHolds::Placeholder("CLAUDE_CODE_OAUTH_TOKEN"),
        hosts: &[ANTHROPIC_API_HOST],
        detail: "your subscription; uses claude setup-token",
        how: "Claude (token): your Claude subscription; the token from `claude setup-token`, from a hidden prompt or stdin; one-year expiry recorded",
    },
    CredentialType {
        word: "anthropic",
        label: "Anthropic API key",
        short: "Anthropic",
        provider: "anthropic",
        form: CredentialAuthKind::ApiKey,
        slots: &["anthropic"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Paste,
        http: Some(HttpProvider::AnthropicApiKey),
        agent: AgentHolds::Placeholder("ANTHROPIC_AUTH_TOKEN"),
        hosts: &[ANTHROPIC_API_HOST],
        detail: "paste a key from console.anthropic.com",
        how: "API key from stdin",
    },
    CredentialType {
        word: "bedrock",
        label: "AWS Bedrock",
        short: "Bedrock",
        provider: "anthropic",
        form: CredentialAuthKind::AwsAccessKey,
        slots: &["anthropic"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Bedrock,
        http: Some(HttpProvider::AnthropicBedrock),
        agent: AgentHolds::Placeholder("ANTHROPIC_CUSTOM_HEADERS"),
        hosts: &BEDROCK_PROVIDER_HOSTS,
        detail: "AWS IAM access keys + region for Claude on Amazon Bedrock",
        how: "AWS Bedrock: commercial region and IAM access key pair from stdin",
    },
    CredentialType {
        word: "bedrock-oidc",
        label: "AWS Bedrock (OIDC)",
        short: "Bedrock OIDC",
        provider: "anthropic",
        form: CredentialAuthKind::AwsWebIdentity,
        slots: &["anthropic"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::BedrockOidc,
        http: Some(HttpProvider::AnthropicBedrock),
        agent: AgentHolds::Placeholder("ANTHROPIC_CUSTOM_HEADERS"),
        hosts: &BEDROCK_PROVIDER_HOSTS,
        detail: "keyless SPIFFE/OIDC IAM role + region for Claude on Amazon Bedrock",
        how: "AWS Bedrock OIDC: commercial region and IAM role ARN (no static keys)",
    },
    CredentialType {
        word: "openai",
        label: "OpenAI API key",
        short: "OpenAI",
        provider: "openai",
        form: CredentialAuthKind::ApiKey,
        slots: &["codex", "openai"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Paste,
        http: Some(HttpProvider::OpenAiApiKey),
        agent: AgentHolds::Placeholder("OPENAI_API_KEY"),
        hosts: &[OPENAI_API_HOST],
        detail: "paste a key from platform.openai.com",
        how: "API key from stdin",
    },
    CredentialType {
        word: "gemini",
        label: "Gemini API key",
        short: "Gemini",
        provider: "google",
        form: CredentialAuthKind::ApiKey,
        slots: &["gemini"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Paste,
        http: Some(HttpProvider::GeminiApiKey),
        agent: AgentHolds::Placeholder("GEMINI_API_KEY"),
        hosts: &[GEMINI_API_HOST],
        detail: "paste a key from aistudio.google.com",
        how: "API key from stdin",
    },
    CredentialType {
        word: "amp",
        label: "Amp API key",
        short: "Amp",
        provider: "amp",
        form: CredentialAuthKind::ApiKey,
        slots: &["amp"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Paste,
        http: Some(HttpProvider::AmpApiKey),
        agent: AgentHolds::Placeholder("AMP_API_KEY"),
        hosts: &[AMP_API_HOST],
        detail: "paste a key from ampcode.com",
        how: "API key from stdin",
    },
    CredentialType {
        word: "kimi",
        label: "Kimi API key",
        short: "Kimi",
        provider: "kimi",
        form: CredentialAuthKind::ApiKey,
        slots: &["kimi"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Paste,
        http: Some(HttpProvider::KimiApiKey),
        agent: AgentHolds::Placeholder("MOONSHOT_API_KEY"),
        hosts: &KIMI_HOSTS,
        detail: "paste a key from platform.moonshot.ai or kimi.com/code",
        how: "API key from stdin",
    },
    CredentialType {
        word: "zai",
        label: "Z.ai / GLM API key",
        short: "Z.ai",
        provider: "zai",
        form: CredentialAuthKind::ApiKey,
        slots: &["zai"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Paste,
        http: Some(HttpProvider::ZaiApiKey),
        agent: AgentHolds::Placeholder("ZAI_API_KEY"),
        hosts: &ZAI_HOSTS,
        detail: "paste a key from z.ai or open.bigmodel.cn",
        how: "API key from stdin",
    },
    CredentialType {
        word: "antigravity",
        label: "Antigravity",
        short: "Antigravity",
        provider: "google",
        form: CredentialAuthKind::OAuth,
        slots: &["antigravity"],
        verb: CredentialVerb::Connect,
        flow: CredentialFlow::SignIn,
        http: Some(HttpProvider::AntigravityOAuth),
        agent: AgentHolds::InDeliveredLogin,
        hosts: &ANTIGRAVITY_HOSTS,
        detail: "sign in with Google for Antigravity",
        how: "Antigravity: Google browser sign-in; paste the callback URL or code shown",
    },
    CredentialType {
        word: "ssh",
        label: "SSH key",
        short: "SSH",
        provider: "ssh",
        form: CredentialAuthKind::SshKey,
        slots: &["ssh"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::SshKey,
        http: None,
        agent: AgentHolds::SshAgent,
        hosts: &[],
        detail: "generate one, or import an OpenSSH key file",
        how: "an Ed25519 key `cw` generates (public key printed), or an imported OpenSSH key file",
    },
    CredentialType {
        word: "registry",
        label: "Container registry",
        short: "Registry",
        provider: "registry",
        form: CredentialAuthKind::AccessToken,
        slots: &[],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Registry,
        http: None,
        agent: AgentHolds::DockerHelper,
        hosts: &[],
        detail: "Docker Hub, GHCR, or a private OCI registry",
        how: "Docker Hub, GHCR, or private registry host, username, and password or token from stdin",
    },
    CredentialType {
        word: "bound",
        label: "Host-bound token",
        short: "Host-bound",
        provider: "bound",
        form: CredentialAuthKind::AccessToken,
        slots: &[],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Bound,
        http: None,
        agent: AgentHolds::HostBound,
        hosts: &[],
        detail: "a vendor API or forge token for exact hosts",
        how: "Host-bound token: exact hosts, header/scheme or Basic username, and token from stdin",
    },
    CredentialType {
        word: "gmail",
        label: "Gmail & Calendar",
        short: "Gmail",
        provider: "gmail",
        form: CredentialAuthKind::OAuth,
        slots: &["gmail"],
        verb: CredentialVerb::Connect,
        flow: CredentialFlow::SignIn,
        http: Some(HttpProvider::GmailOAuth),
        agent: AgentHolds::Placeholder("CODEWIRE_GMAIL_TOKEN"),
        hosts: &[
            GMAIL_API_HOST,
            GMAIL_CALENDAR_HOST,
            GOOGLE_DOCS_API_HOST,
            GOOGLE_SHEETS_API_HOST,
            ANTIGRAVITY_OAUTH_HOST,
        ],
        detail: "sign in with Google for Gmail and Calendar",
        how: "Gmail: Google sign-in; defaults to read and draft at the front door",
    },
    CredentialType {
        word: "slack",
        label: "Slack",
        short: "Slack",
        provider: "slack",
        form: CredentialAuthKind::OAuth,
        slots: &["slack"],
        verb: CredentialVerb::Connect,
        flow: CredentialFlow::SignIn,
        http: Some(HttpProvider::SlackOAuth),
        agent: AgentHolds::Placeholder("CODEWIRE_SLACK_TOKEN"),
        hosts: &[SLACK_API_HOST],
        detail: "sign in with Slack (@Codewire bot or user)",
        how: "Slack: Slack sign-in",
    },
    CredentialType {
        word: "notion",
        label: "Notion",
        short: "Notion",
        provider: "notion",
        form: CredentialAuthKind::OAuth,
        slots: &["notion"],
        verb: CredentialVerb::Connect,
        flow: CredentialFlow::SignIn,
        http: Some(HttpProvider::NotionOAuth),
        agent: AgentHolds::Placeholder("CODEWIRE_NOTION_TOKEN"),
        hosts: &[NOTION_API_HOST],
        detail: "sign in with Notion and pick pages or databases",
        how: "Notion: Notion sign-in",
    },
    CredentialType {
        word: "linq",
        label: "iMessage / SMS (Linq)",
        short: "Linq",
        provider: "linq",
        form: CredentialAuthKind::ApiKey,
        slots: &["messaging"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Paste,
        http: Some(HttpProvider::LinqApiKey),
        agent: AgentHolds::Placeholder("CODEWIRE_MESSAGING_TOKEN"),
        hosts: &[LINQ_API_HOST],
        detail: "paste a Linq API key with E.164 recipient allowlist",
        how: "API key from stdin",
    },
    CredentialType {
        word: "blooio",
        label: "iMessage / SMS (Blooio)",
        short: "Blooio",
        provider: "blooio",
        form: CredentialAuthKind::ApiKey,
        slots: &["messaging"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Paste,
        http: Some(HttpProvider::BlooioApiKey),
        agent: AgentHolds::Placeholder("CODEWIRE_MESSAGING_TOKEN"),
        hosts: &[BLOOIO_API_HOST],
        detail: "paste a Blooio API key with E.164 recipient allowlist",
        how: "API key from stdin",
    },
    CredentialType {
        word: "sendblue",
        label: "iMessage / SMS (Sendblue)",
        short: "Sendblue",
        provider: "sendblue",
        form: CredentialAuthKind::ApiKey,
        slots: &["messaging"],
        verb: CredentialVerb::Add,
        flow: CredentialFlow::Paste,
        http: Some(HttpProvider::SendblueApiKey),
        agent: AgentHolds::Placeholder("CODEWIRE_MESSAGING_TOKEN"),
        hosts: &[SENDBLUE_API_HOST],
        detail: "1-click iMessage via Sendblue (or BYO API key) with E.164 recipient allowlist",
        how: "API key or 1-click pairing",
    },
];

/// The type the CLI calls `word`.
pub fn credential_type(word: &str) -> Option<&'static CredentialType> {
    CREDENTIAL_TYPES.iter().find(|row| row.word == word)
}

/// The type a stored credential of `provider` and `form` is.
pub fn credential_type_of(
    provider: &str,
    form: CredentialAuthKind,
) -> Option<&'static CredentialType> {
    CREDENTIAL_TYPES
        .iter()
        .find(|row| row.provider == provider && row.form == form)
}

/// The types whose flow is `verb`'s, in picker order.
pub fn credential_types_for(verb: CredentialVerb) -> impl Iterator<Item = &'static CredentialType> {
    CREDENTIAL_TYPES.iter().filter(move |row| row.verb == verb)
}

/// The docs' "Add and connect" table, generated from the rows.
pub fn credential_types_docs_table() -> String {
    let mut table = String::from("| Provider | How |\n| --- | --- |\n");
    let mut rows = CREDENTIAL_TYPES.iter().peekable();
    while let Some(row) = rows.next() {
        let mut words = vec![format!("`{}`", row.word)];
        while let Some(next) = rows.next_if(|next| next.how == row.how) {
            words.push(format!("`{}`", next.word));
        }
        table.push_str(&format!("| {} | {} |\n", words.join(", "), row.how));
    }
    table
}

#[cfg(test)]
mod tests;
