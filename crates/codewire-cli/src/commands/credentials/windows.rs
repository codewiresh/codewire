//! Windows facade for `commands::credentials`: exposes shared credential
//! formatting, confirmation and GitHub pending-permission notices for
//! `--cloud`, while `--local` credential commands delegate to WSL2.

pub(in crate::commands) mod confirm;
pub(in crate::commands) mod output;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GitHubAccountKind {
    Organization,
    Enterprise,
    User,
}

pub(crate) async fn handle_local_credentials_command(
    _operation: super::credential_input::CredentialOperation,
) -> anyhow::Result<super::credential_input::CredentialExecution> {
    anyhow::bail!(
        "local credentials run inside WSL2 on Windows; run `cw credentials --local ...` so cw delegates to WSL2"
    )
}

pub(crate) fn report_github_pending<'a>(
    pending: impl IntoIterator<Item = (&'a str, u64, GitHubAccountKind)>,
) {
    let interactive = super::login_screen::opens_browser_here();
    let style =
        crate::output::Capabilities::from_process(crate::output::OutputMode::Text).stderr_style();
    let (notices, open) = github_pending_follow_up(pending, interactive, style);
    for notice in notices {
        eprintln!("{notice}");
    }
    if let Some(url) = open {
        eprintln!("Opening GitHub to accept the updated permissions...");
        let _ = super::platform_commands::open_browser(&url);
    }
}

pub(crate) fn github_pending_notices<'a>(
    pending: impl IntoIterator<Item = (&'a str, u64, GitHubAccountKind)>,
) -> Vec<String> {
    let style =
        crate::output::Capabilities::from_process(crate::output::OutputMode::Text).stderr_style();
    github_pending_follow_up(pending, false, style).0
}

fn github_pending_follow_up<'a>(
    pending: impl IntoIterator<Item = (&'a str, u64, GitHubAccountKind)>,
    interactive: bool,
    style: crate::output::Style,
) -> (Vec<String>, Option<String>) {
    let mut notices = Vec::new();
    let mut open = None;
    for (account, installation_id, kind) in pending {
        let Some(notice) = github_pending_notice(account, installation_id, kind, style) else {
            continue;
        };
        notices.push(notice);
        if interactive && open.is_none() {
            open = github_settings_page(account, installation_id, kind);
        }
    }
    (notices, open)
}

fn github_pending_notice(
    account: &str,
    installation_id: u64,
    kind: GitHubAccountKind,
    style: crate::output::Style,
) -> Option<String> {
    if !valid_github_installation(account, installation_id) {
        return None;
    }
    let waiting =
        format!("GitHub is waiting for you to accept Codewire's updated permissions on {account}.");
    Some(match github_settings_page(account, installation_id, kind) {
        Some(url) => format!("{waiting} Review on GitHub: {}", style.hyperlink(&url)),
        None => waiting,
    })
}

fn github_settings_page(
    account: &str,
    installation_id: u64,
    kind: GitHubAccountKind,
) -> Option<String> {
    if !valid_github_installation(account, installation_id) {
        return None;
    }
    match kind {
        GitHubAccountKind::Organization => Some(format!(
            "https://github.com/organizations/{account}/settings/installations/{installation_id}"
        )),
        GitHubAccountKind::User => Some(format!(
            "https://github.com/settings/installations/{installation_id}"
        )),
        GitHubAccountKind::Enterprise => None,
    }
}

fn valid_github_installation(account: &str, installation_id: u64) -> bool {
    (1..=39).contains(&account.len())
        && !account.starts_with('-')
        && !account.ends_with('-')
        && !account.contains("--")
        && account
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && installation_id > 0
}
