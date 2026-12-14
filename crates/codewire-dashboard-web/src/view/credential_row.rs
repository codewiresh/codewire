//! Presentation helpers for `CredentialRowView` on Settings → Credentials.

use super::CredentialRowView;

impl CredentialRowView {
    pub(crate) fn display_name(&self) -> &str {
        if self.oauth_provider == "github" && !self.account_hint.is_empty() {
            &self.account_hint
        } else {
            &self.name
        }
    }

    /// Plain-English phrase naming the profiles this credential will be
    /// removed from when deleted (e.g. `"profile default"`, `"profiles default and work"`).
    pub(crate) fn used_by_profiles_label(&self) -> String {
        match self.used_by_profiles.as_slice() {
            [] => String::new(),
            [only] => format!("profile {only}"),
            [first, second] => format!("profiles {first} and {second}"),
            [head @ .., last] => format!("profiles {}, and {last}", head.join(", ")),
        }
    }

    /// Logical UI section for grouping credentials on Settings → Credentials.
    pub(crate) fn category(&self) -> &'static str {
        if self.bound_token {
            "bound-tokens"
        } else if self.oauth_provider == "github"
            || matches!(self.kind, "GitHub" | "SSH key" | "Container registry")
            || !self.ssh_public_key.is_empty()
        {
            "git-infra"
        } else if matches!(
            self.kind,
            "Gmail & Calendar"
                | "Slack"
                | "Notion"
                | "iMessage / SMS (Linq)"
                | "iMessage / SMS (Blooio)"
                | "iMessage / SMS"
        ) {
            "connected-apps"
        } else {
            "ai-providers"
        }
    }

    /// The icon symbol ID in `icons.svg` for this credential's provider/agent.
    pub(crate) fn icon_id(&self) -> &'static str {
        if self.oauth_provider == "github" {
            "icon-github"
        } else if self.oauth_provider == "codex" {
            "icon-codex"
        } else if self.antigravity_sign_in {
            "icon-antigravity"
        } else if self.claude_sign_in || self.subscription_token {
            "icon-claude"
        } else {
            match self.kind {
                "OpenAI API key" => "icon-openai",
                "Anthropic API key" => "icon-claude",
                "Gemini API key" => "icon-gemini",
                "Antigravity" => "icon-antigravity",
                "Gmail & Calendar" => "icon-gmail",
                "Slack" => "icon-slack",
                "Notion" => "icon-notion",
                "iMessage / SMS (Linq)" | "iMessage / SMS (Blooio)" => "icon-imessage",
                "Codex" => "icon-codex",
                "GitHub" => "icon-github",
                "Container registry" => "icon-box",
                "Proxy-injected token" | "Host-bound token" => "icon-shield",
                _ => "icon-key",
            }
        }
    }
}
