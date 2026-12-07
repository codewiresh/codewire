//! Shared credential status messages and error copy used by both
//! Settings -> Credentials and onboarding's inline credential dialogs.

use super::{antigravity_sign_in, claude_sign_in, lifecycle};

pub(crate) fn approved_message(code: &str) -> &'static str {
    if let Some(message) = lifecycle::github_message(code) {
        return message;
    }
    match code {
        "identity-saved" => "Git commit identity saved.",
        "credential-added" => "API key credential added.",
        "registry-added" => "Container registry credential added.",
        "credential-generated" => "SSH key generated.",
        "credential-imported" => "SSH key imported.",
        "credential-renamed" => "Credential renamed.",
        "credential-rotated" => "API key credential rotated.",
        "claude-token-added" => "Claude (token) added.",
        "claude-token-replaced" => "Claude (token) replaced.",
        "credential-revoked" => "Credential revoked.",
        "credential-deleted" => "Credential deleted.",
        "credential-connected" => "Credential connected.",
        "imessage-connected" => "iMessage connected.",
        "gmail-connected" => "Google Workspace connected.",
        "slack-connected" => "Slack connected.",
        "notion-connected" => "Notion connected.",
        "github-app-connected" => "GitHub connected through the GitHub App.",
        "github-permissions-updated" => "GitHub permissions updated.",
        "github-app-installed" => "GitHub App installed.",
        "profile-created" => "Profile created.",
        "profile-updated" => "Profile updated.",
        "profile-renamed" => "Profile renamed.",
        "profile-deleted" => "Profile deleted.",
        code => {
            let msg = claude_sign_in::approved_message(code);
            if msg.is_empty() {
                antigravity_sign_in::approved_message(code)
            } else {
                msg
            }
        }
    }
}

pub(crate) fn approved_error(code: &str) -> &'static str {
    if let Some(error) = lifecycle::github_error(code) {
        return error;
    }
    match code {
        "identity-invalid" => "The Git commit identity submission is invalid or too long.",
        "identity-request-failed" => {
            "The Git commit identity change could not be confirmed. Reload before trying again."
        }
        "credential-invalid" => "The credential submission is invalid.",
        "sendblue-not-configured" => {
            "iMessage pairing is not configured on this environment yet. Ask an administrator to set Codewire's Sendblue number and webhook secret."
        }
        "sendblue-phone-invalid" => {
            "Enter your phone number with country code (for example, +1 555 123 4567)."
        }
        "sendblue-pairing-pending" => {
            "Codewire has not received your verification text yet. Send the code from your phone, wait a few seconds, and try again."
        }
        "sendblue-pairing-expired" => {
            "That verification code expired. Enter your phone number to generate a new code."
        }
        "registry-invalid" => "Check the registry preset or host, username, and password or token.",
        "registry-preset-invalid" => {
            "Choose Docker Hub, GitHub Container Registry, or Custom private registry."
        }
        "registry-name-invalid" => {
            "Enter a credential name up to 256 characters with no control characters."
        }
        "registry-hosts-required" => {
            "Enter at least one custom registry hostname, such as registry.example.com."
        }
        "registry-host-invalid" => {
            "Enter public registry hostnames without https://, paths, wildcards, ports, or IP addresses (for example, registry.example.com)."
        }
        "registry-host-duplicate" => "Remove duplicate hostnames from Registry host(s).",
        "registry-hosts-too-many" => {
            "A registry credential can bind at most 16 hosts in total, including any separate token endpoint host."
        }
        "registry-token-endpoint-invalid" => {
            "Token endpoint URL must be an exact https:// URL with a public host and path, such as https://auth.example.com/token."
        }
        "registry-username-invalid" => {
            "Enter a username up to 64 characters using letters, numbers, or -._~ (no spaces or colons)."
        }
        "registry-password-invalid" => {
            "Enter a password or access token using printable ASCII characters (up to 8 KiB)."
        }
        "registry-expiry-invalid" => {
            "Enter an expiry date and time in the future (UTC), or leave it blank."
        }
        "claude-token-invalid" => {
            "That doesn't look like a Claude token. Run claude setup-token and paste the whole token."
        }
        "credential-conflict" => "The credential changed. Reload and try again.",
        "credential-in-use" => {
            "A Sandbox is still using this credential. Update or delete that Sandbox before deleting it."
        }
        "credential-uncertain" => {
            "The credential operation may have completed. Reload and inspect it before retrying."
        }
        "credential-request-failed" => "The credential change could not be completed. Try again.",
        "github-app-unavailable" => {
            "GitHub App authorization is not configured yet. No credential was changed. Ask an administrator to finish the GitHub App setup."
        }
        "github-app-cancelled" => {
            "GitHub App authorization was cancelled. No credential was changed."
        }
        "github-app-rejected" => {
            "GitHub could not authorize Codewire, so no credential was changed. Ask an administrator to check the Codewire GitHub App settings."
        }
        "github-app-failed" => {
            "This GitHub connection attempt expired or could not be verified. Continue to GitHub to start a new attempt."
        }
        "github-app-response-invalid" => {
            "Codewire could not verify GitHub's response. Try again; if this continues, ask an administrator to check the GitHub App setup. No credential was changed."
        }
        "github-app-already-connected" => {
            "This GitHub account is already connected. Use its Reconnect action to update repository access."
        }
        "github-installation-required" => {
            "Install the Codewire GitHub App for your account or organization, choose \"Only select repositories\" and pick the repositories your Sandboxes need. Then return here and continue with GitHub. No credential was changed."
        }
        "profile-invalid" => {
            "Check the profile name and selected credentials. Use 1–128 lowercase letters, numbers, hyphens, underscores or dots; start and end with a letter or number."
        }
        "profile-conflict" => "The profile changed. Reload and try again.",
        "profile-rename-conflict" => {
            "Another profile already uses that name, or this profile changed. Choose a different name, or reload and try again."
        }
        "profile-in-use" => "The profile is still in use and cannot be deleted.",
        "request-failed" => "The profile change could not be completed. Try again.",
        code => {
            let err = claude_sign_in::approved_error(code);
            if err.is_empty() {
                antigravity_sign_in::approved_error(code)
            } else {
                err
            }
        }
    }
}
