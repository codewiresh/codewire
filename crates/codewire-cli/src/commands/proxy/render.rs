//! Output formatting for `cw proxy --dry-run` and `cw proxy serve`.

use std::fmt::Write as _;
use std::path::Path;

use codewire_access::ManagedCredentialClient;
use codewire_project::StoragePlacement;

use super::session::ResolvedProxySelection;
use super::{ProxyBindMode, ProxySelectionArgs};
use crate::commands::{EnvironmentPlacement, Globals, StoragePlacementArg};
use crate::output::{Capabilities, OutputMode, Status};

/// Render the value-free two-tier `--dry-run` summary and copy-pasteable next
/// command line. Never prints secret values and never prints empty output.
pub(super) fn render_dry_run(
    resolved: &ResolvedProxySelection,
    globals: &Globals,
    selection: &ProxySelectionArgs,
    subcommand: &str,
    command: &[String],
) -> String {
    let style = Capabilities::from_process(OutputMode::Text).stdout_style();
    render_dry_run_with_next(
        resolved,
        globals,
        selection,
        subcommand,
        command,
        &style.status(Status::Next),
    )
}

pub(super) fn render_dry_run_with_next(
    resolved: &ResolvedProxySelection,
    globals: &Globals,
    selection: &ProxySelectionArgs,
    subcommand: &str,
    command: &[String],
    next_glyph: &str,
) -> String {
    let mut out = String::new();

    if let Some(profile) = &resolved.sources.profile {
        let store = placement_label(resolved.profile_placement);
        let _ = writeln!(
            out,
            "Profile:   {} · {store} (rev {})",
            profile.reference, profile.revision
        );
    }

    let mut secret_parts: Vec<String> = Vec::new();
    if let Some(project) = &resolved.sources.project_name {
        let name = match &resolved.sources.project_environment_name {
            Some(env) => format!("{project}/{env}"),
            None => project.clone(),
        };
        let store = placement_label(resolved.project_placement);
        secret_parts.push(format!("{name} · {store}"));
    }
    if let Some(user_store) = resolved.spec.secrets.user {
        secret_parts.push(format!("personal ({})", placement_label(Some(user_store))));
    }
    if resolved.spec.secrets.organization {
        secret_parts.push("organization (in your Codewire account)".to_owned());
    }
    if !secret_parts.is_empty() {
        let _ = writeln!(out, "Secrets:   {}", secret_parts.join(", "));
    }

    let proxied_rows = build_proxied_rows(resolved);
    if !proxied_rows.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("Proxied (cwp1_ placeholders — real keys stay outside):\n");
        let width = proxied_rows
            .iter()
            .map(|(left, _)| left.len())
            .max()
            .unwrap_or(0)
            .min(32);
        for (left, right) in proxied_rows {
            let pad = width.saturating_sub(left.len()) + 2;
            let _ = writeln!(out, "  {left}{}{right}", " ".repeat(pad));
        }
    }

    if !resolved.dry_run_plain_vars.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("Plain environment variables (readable by process):\n");
        let width = resolved
            .dry_run_plain_vars
            .keys()
            .map(String::len)
            .max()
            .unwrap_or(0)
            .min(32);
        for (key, source) in &resolved.dry_run_plain_vars {
            let pad = width.saturating_sub(key.len()) + 2;
            let _ = writeln!(out, "  {key}{}{source}", " ".repeat(pad));
        }
    }

    if out.is_empty() {
        out.push_str("Selected secrets will be injected when the session starts.\n");
    }

    let next_cmd = format_next_command(globals, selection, subcommand, command);
    let _ = writeln!(out, "\n{next_glyph} {next_cmd}");
    out
}

fn build_proxied_rows(resolved: &ResolvedProxySelection) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = Vec::new();
    let profile_label = resolved
        .sources
        .profile
        .as_ref()
        .map(|p| format!("profile: {}", p.reference))
        .unwrap_or_else(|| "profile".to_owned());

    let clients = resolved.managed_clients;
    if clients.contains(ManagedCredentialClient::Anthropic) {
        let form = resolved
            .sources
            .profile
            .as_ref()
            .map(|p| p.anthropic_form.as_str())
            .unwrap_or("");
        match form {
            "sign_in" => {
                rows.push((
                    "api.anthropic.com".to_owned(),
                    format!("CLAUDE_CONFIG_DIR ({profile_label})"),
                ));
                rows.push((
                    "platform.claude.com".to_owned(),
                    format!("managed sign-in refresh ({profile_label})"),
                ));
            }
            "subscription_token" => {
                rows.push((
                    "api.anthropic.com".to_owned(),
                    format!("CLAUDE_CODE_OAUTH_TOKEN ({profile_label})"),
                ));
            }
            _ => {
                rows.push((
                    "api.anthropic.com".to_owned(),
                    format!("ANTHROPIC_API_KEY ({profile_label})"),
                ));
            }
        }
    }
    if clients.contains(ManagedCredentialClient::Codex) {
        rows.push((
            "chatgpt.com, auth.openai.com".to_owned(),
            format!("CODEX_HOME ({profile_label})"),
        ));
    }
    if clients.contains(ManagedCredentialClient::OpenAi) {
        rows.push((
            "api.openai.com".to_owned(),
            format!("OPENAI_API_KEY ({profile_label})"),
        ));
    }
    if clients.contains(ManagedCredentialClient::Gemini) {
        rows.push((
            "generativelanguage.googleapis.com".to_owned(),
            format!("GEMINI_API_KEY ({profile_label})"),
        ));
    }
    if clients.contains(ManagedCredentialClient::Antigravity) {
        rows.push((
            "oauth2.googleapis.com".to_owned(),
            format!("CODEWIRE_ANTIGRAVITY_OAUTH_TOKEN_FILE ({profile_label})"),
        ));
    }
    if clients.contains(ManagedCredentialClient::GitHub) {
        rows.push((
            "github.com, api.github.com".to_owned(),
            format!("GH_TOKEN, GIT_CONFIG_* ({profile_label})"),
        ));
    }

    for secret in &resolved.dry_run_bound_secrets {
        let hosts = secret.hosts.join(", ");
        rows.push((hosts, format!("{} ({})", secret.key, secret.source)));
    }

    for suffix in &resolved.bound_suffixes {
        rows.push((format!("*.{suffix}"), format!("proxied ({profile_label})")));
    }

    if clients.contains(ManagedCredentialClient::Ssh) {
        rows.push((
            "SSH_AUTH_SOCK".to_owned(),
            format!("sign-only agent socket ({profile_label})"),
        ));
    }

    rows
}

fn placement_label(placement: Option<StoragePlacement>) -> &'static str {
    match placement {
        Some(StoragePlacement::Local) => "on this computer",
        Some(StoragePlacement::Platform) => "in your Codewire account",
        None => "auto",
    }
}

fn format_next_command(
    globals: &Globals,
    selection: &ProxySelectionArgs,
    subcommand: &str,
    command: &[String],
) -> String {
    let mut parts: Vec<String> = vec!["cw".to_owned(), "proxy".to_owned(), subcommand.to_owned()];
    match globals.placement {
        Some(EnvironmentPlacement::Local) => parts.push("--local".to_owned()),
        Some(EnvironmentPlacement::Platform) => parts.push("--cloud".to_owned()),
        None => {}
    }
    if let Some(profile) = &selection.profile {
        parts.push("--profile".to_owned());
        parts.push(crate::commands::shell_word(profile));
    } else if selection.no_profile {
        parts.push("--no-profile".to_owned());
    }
    if let Some(secrets) = &selection.secrets {
        parts.push("--secrets".to_owned());
        parts.push(crate::commands::shell_word(secrets));
    }
    if let Some(user_store) = selection.user_secrets {
        parts.push("--user-secrets".to_owned());
        parts.push(match user_store {
            StoragePlacementArg::Local => "local".to_owned(),
            StoragePlacementArg::Platform => "cloud".to_owned(),
        });
    }
    if selection.org_secrets {
        parts.push("--org-secrets".to_owned());
    }
    if subcommand == "run" && !command.is_empty() {
        parts.push("--".to_owned());
        for arg in command {
            parts.push(crate::commands::shell_word(arg));
        }
    }
    parts.join(" ")
}

/// Render text output for `cw proxy serve`, including a ready-to-paste
/// `→ docker run` command mounting only the two public PEM files read-only.
pub(super) fn render_serve_text(
    proxy_url: Option<&str>,
    ca_pem: Option<&Path>,
    ca_bundle_pem: Option<&Path>,
    env_file: &Path,
    bound_hosts: &[String],
    bind_mode: ProxyBindMode,
) -> String {
    let style = Capabilities::from_process(OutputMode::Text).stdout_style();
    render_serve_text_with_options(
        proxy_url,
        ca_pem,
        ca_bundle_pem,
        env_file,
        bound_hosts,
        bind_mode,
        std::env::consts::OS == "linux",
        &style.status(Status::Next),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_serve_text_with_options(
    proxy_url: Option<&str>,
    ca_pem: Option<&Path>,
    ca_bundle_pem: Option<&Path>,
    env_file: &Path,
    bound_hosts: &[String],
    bind_mode: ProxyBindMode,
    is_linux: bool,
    next_glyph: &str,
) -> String {
    let mut out = String::new();
    if let Some(url) = proxy_url {
        let _ = writeln!(out, "Proxy:     {url}");
    }
    if let Some(ca) = ca_pem {
        let _ = writeln!(out, "CA cert:   {}", ca.display());
    }
    if let Some(bundle) = ca_bundle_pem {
        let _ = writeln!(out, "CA bundle: {}", bundle.display());
    }
    let _ = writeln!(out, "Env file:  {}", env_file.display());
    if !bound_hosts.is_empty() {
        let _ = writeln!(out, "Hosts:     {}", bound_hosts.join(", "));
    }

    let add_host = if matches!(bind_mode, ProxyBindMode::Container) && is_linux {
        " --add-host=host.docker.internal:host-gateway"
    } else {
        ""
    };
    let env_display = env_file.display();
    let _ = writeln!(out, "\n{next_glyph} docker run --rm{add_host} \\");
    let _ = writeln!(out, "    --env-file {env_display} \\");
    if let Some(ca) = ca_pem {
        let p = ca.display();
        let _ = writeln!(out, "    -v {p}:{p}:ro \\");
    }
    if let Some(bundle) = ca_bundle_pem {
        let p = bundle.display();
        let _ = writeln!(out, "    -v {p}:{p}:ro \\");
    }
    out.push_str("    IMAGE COMMAND\n\nCtrl-C to stop and invalidate placeholders.\n");
    out
}
