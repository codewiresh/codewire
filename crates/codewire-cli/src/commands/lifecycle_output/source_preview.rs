//! The preview and confirmation that `create` and `update` show before they
//! apply a secret project, secret scopes or a credential profile. Local and
//! cloud environments share it, so both say the same thing in the same
//! words, with the same `Credentials` and `Secrets` lines the result prints
//! (docs/dev/CLI-PARITY.md, R4). References only: no secret value or
//! credential passes through here.

use std::io::{BufRead, IsTerminal, Write};

use anyhow::Context;
use codewire_project::SecretBindings;

use super::super::{EnvCreateArgs, OutputFormat};
use super::{credential_ref, secret_refs};
use crate::commands::progress::terminal_text;
use crate::output::{Allocation, Charset, NetworkRef, Role, SourceRef, Style, VmLocation};

const KIB: u64 = 1024;
const MIB: u64 = KIB * 1024;
const GIB: u64 = MIB * 1024;

/// How a credential profile reaches providers without entering the VM.
const CREDENTIAL_PROXY_NOTE: &str = "via credential proxy — keys never enter the VM";
const CREDENTIAL_PROXY_NOTE_ASCII: &str = "via credential proxy - keys never enter the VM";

/// How application secrets reach processes inside the VM.
const SECRET_INJECTION_NOTE: &str = "injected into the VM — visible to workload processes";
const SECRET_INJECTION_NOTE_ASCII: &str = "injected into the VM - visible to workload processes";

fn credential_proxy_note(style: Style) -> &'static str {
    match style.charset() {
        Charset::Unicode => CREDENTIAL_PROXY_NOTE,
        Charset::Ascii => CREDENTIAL_PROXY_NOTE_ASCII,
    }
}

fn secret_injection_note(style: Style) -> &'static str {
    match style.charset() {
        Charset::Unicode => SECRET_INJECTION_NOTE,
        Charset::Ascii => SECRET_INJECTION_NOTE_ASCII,
    }
}

/// One source selection as the preview shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SourceRows {
    credentials: SourceRef,
    revision: Option<u64>,
    secrets: SourceRef,
    /// The cloud server a local environment's cloud sources come from.
    cloud_server: Option<String>,
}

impl SourceRows {
    /// The rows for `secrets` and the stored profile reference `profile`,
    /// named by `project_name` and `profile_name` when they are known.
    pub(crate) fn new(
        secrets: &SecretBindings,
        project_name: Option<&str>,
        profile: Option<&str>,
        profile_name: Option<&str>,
        revision: Option<u64>,
    ) -> Self {
        Self {
            credentials: credential_ref(profile, profile_name),
            revision: profile.and(revision),
            secrets: secret_refs(secrets, project_name),
            cloud_server: None,
        }
    }

    /// Empty sources (`Credentials: none`, `Secrets: none`).
    pub(crate) fn empty() -> Self {
        Self {
            credentials: SourceRef::None,
            revision: None,
            secrets: SourceRef::None,
            cloud_server: None,
        }
    }

    pub(crate) fn with_project_environment(
        mut self,
        secrets: &SecretBindings,
        project_name: Option<&str>,
        env_name: Option<&str>,
    ) -> Self {
        self.secrets = super::secret_refs_with_env(secrets, project_name, env_name);
        self
    }

    /// The same rows, with the cloud server their cloud sources come from.
    pub(crate) fn with_cloud_server(mut self, server: Option<&str>) -> Self {
        self.cloud_server = server.map(terminal_text);
        self
    }

    fn render_styled(&self, style: Style, show_notes: bool) -> String {
        let quiet = |missing: bool, text: String| {
            if missing {
                style.paint(Role::Dim, &text)
            } else {
                text
            }
        };
        let revision = self
            .revision
            .map(|revision| style.paint(Role::Dim, &format!("{}rev {revision}", style.separator())))
            .unwrap_or_default();
        let mut text = format!(
            "  {:<13}{}{revision}\n",
            "Credentials:",
            quiet(self.credentials.is_none(), self.credentials.text()),
        );
        if show_notes && !self.credentials.is_none() {
            text.push_str(&format!(
                "  {:<13}{}\n",
                "",
                style.paint(Role::Dim, credential_proxy_note(style))
            ));
        }
        text.push_str(&format!(
            "  {:<13}{}\n",
            "Secrets:",
            quiet(self.secrets.is_none(), self.secrets.text()),
        ));
        if show_notes && !self.secrets.is_none() {
            text.push_str(&format!(
                "  {:<13}{}\n",
                "",
                style.paint(Role::Dim, secret_injection_note(style))
            ));
        }
        if let Some(server) = &self.cloud_server {
            text.push_str(&format!("  {:<13}{server}\n", "Cloud:"));
        }
        text
    }
}

/// The top environment card shown once at the start of `cw create`, before
/// source confirmation or progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreateCard {
    name: String,
    location: VmLocation,
    host: Option<String>,
    server: Option<String>,
    allocation: Allocation,
    config_source: Option<String>,
    rows: SourceRows,
    network: NetworkRef,
    policy: Option<String>,
}

impl CreateCard {
    pub(crate) fn new(name: &str, location: VmLocation, rows: SourceRows) -> Self {
        let allocation = match location {
            VmLocation::Local => Allocation::local(2, 4096, 20 * GIB),
            VmLocation::Cloud => Allocation::cloud(2000, 8192, 120),
        };
        Self {
            name: terminal_text(name),
            location,
            host: None,
            server: None,
            allocation,
            config_source: None,
            rows,
            network: NetworkRef::NotAttached,
            policy: None,
        }
    }

    pub(crate) fn with_host(mut self, host: Option<&str>) -> Self {
        self.host = host.map(terminal_text).filter(|host| !host.is_empty());
        self
    }

    pub(crate) fn with_server(mut self, server: Option<String>) -> Self {
        self.server = server
            .map(|server| terminal_text(&server))
            .filter(|server| !server.is_empty());
        self
    }

    pub(crate) fn with_allocation(mut self, allocation: Allocation) -> Self {
        self.allocation = allocation;
        self
    }

    pub(crate) fn with_config_source(mut self, config_source: Option<String>) -> Self {
        self.config_source = config_source
            .map(|source| terminal_text(&source))
            .filter(|source| !source.is_empty());
        self
    }

    pub(crate) fn with_network(mut self, network: NetworkRef) -> Self {
        self.network = network;
        self
    }

    pub(crate) fn with_policy(mut self, policy: Option<String>) -> Self {
        self.policy = policy
            .map(|policy| terminal_text(&policy))
            .filter(|policy| !policy.is_empty());
        self
    }

    pub(crate) fn render(&self, style: Style) -> String {
        let base_place = match &self.host {
            Some(host) => format!("VM on host {}", terminal_text(host)),
            None => location_text(self.location).to_owned(),
        };
        let place = match &self.server {
            Some(server) => format!("{base_place}{}{server}", style.separator()),
            None => base_place,
        };
        let mut out = format!(
            "{}{}\n",
            style.paint(Role::Strong, &terminal_text(&self.name)),
            style.paint(Role::Dim, &format!("{}{place}", style.separator())),
        );
        let mut subtitle = Vec::new();
        if let Some(size) = self.allocation.render(style) {
            subtitle.push(size);
        }
        if let Some(source) = &self.config_source {
            subtitle.push(source.clone());
        }
        if !subtitle.is_empty() {
            let line = subtitle.join(style.separator());
            out.push_str(&format!("  {}\n", style.paint(Role::Dim, &line)));
        }
        out.push('\n');
        out.push_str(&self.rows.render_styled(style, true));
        let network = if self.network.is_attached() {
            self.network.text()
        } else {
            style.paint(Role::Dim, &self.network.text())
        };
        out.push_str(&format!("  {:<13}{network}\n", "Network:"));
        if let Some(policy) = &self.policy {
            out.push_str(&format!("  {:<13}{}\n", "Policy:", terminal_text(policy)));
        }
        out
    }
}

/// What applying an update does to the environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateEffect {
    /// It is running and applies the profile change live without restarting (#5798).
    Live,
    /// It is running, so it restarts with the new sources.
    Restart,
    /// It is stopped, so it uses them from its next start.
    NextStart,
}

fn location_text(location: VmLocation) -> &'static str {
    match location {
        VmLocation::Local => "local VM",
        VmLocation::Cloud => "cloud VM",
    }
}

/// The preview before a create that selects sources.
pub(crate) fn create_preview(name: &str, location: VmLocation, rows: &SourceRows) -> String {
    CreateCard::new(name, location, rows.clone()).render(Style::new(false, Charset::Unicode))
}

/// The preview before an update that changes sources.
pub(crate) fn update_preview(
    name: &str,
    location: VmLocation,
    current: &SourceRows,
    replacement: &SourceRows,
    effect: UpdateEffect,
) -> String {
    let plain = Style::new(false, Charset::Unicode);
    format!(
        "Change the sources of environment {} · {}\nNow:\n{}Then:\n{}{}\n",
        terminal_text(name),
        location_text(location),
        current.render_styled(plain, false),
        replacement.render_styled(plain, true),
        match effect {
            UpdateEffect::Live => {
                "Applies without restarting; new connections and new shells use the new profile. Programs already running keep what they read until they restart."
            }
            UpdateEffect::Restart => "This restarts the environment; its workspace is kept.",
            UpdateEffect::NextStart => "The environment uses them from its next start.",
        }
    )
}

/// Said when an update would leave the sources as they are, as for
/// `--clear-secrets` with no secrets selected. Nothing is asked or sent.
pub(crate) fn report_unchanged(name: &str, output: OutputFormat) {
    if matches!(output, OutputFormat::Text) {
        eprintln!(
            "Environment {} already has these sources; nothing changed.",
            terminal_text(name)
        );
    }
}

/// The one result line after an update changed sources, and the command
/// that shows the environment.
pub(crate) fn print_result(name: &str, location: VmLocation, effect: UpdateEffect) {
    println!(
        "Sources changed for environment {}; {}\n→ {}",
        terminal_text(name),
        match effect {
            UpdateEffect::Live => {
                "applied without a restart. Programs already running keep what they read until they restart."
            }
            UpdateEffect::Restart => "it restarted with them.",
            UpdateEffect::NextStart => "it uses them from its next start.",
        },
        super::environment_command(location, "info", &terminal_text(name))
    );
}

/// Whether any effective credential profile or application-secret source came
/// from a configuration file rather than from command-line flags or the user's
/// default profile. Only file-chosen sources require create-time confirmation
/// (#6291).
pub(crate) fn file_chose_sources(
    file_spec: &codewire_project::ProjectSpec,
    args: &EnvCreateArgs,
) -> bool {
    let file_profile =
        file_spec.credentials.is_some() && args.profile.is_none() && !args.no_profile;
    let file_project = (!file_spec.secrets.project.trim().is_empty()
        || !file_spec.secrets.environment.trim().is_empty())
        && args.secrets.is_none();
    let file_user = file_spec.secrets.user.is_some() && args.user_secrets.is_none();
    let file_org = file_spec.secrets.organization && !args.org_secrets;
    file_profile || file_project || file_user || file_org
}

/// Asks to create with the previewed file-chosen sources at a terminal; `--yes`
/// proceeds without asking. Without a terminal, or with JSON output, it refuses
/// and names `--yes`.
pub(crate) fn confirm_create(yes: bool, output: OutputFormat) -> anyhow::Result<()> {
    confirm_prompt(yes, output, "\nCreate it? [y/N]: ")
}

/// Asks to apply the previewed sources at a terminal; `--yes` applies them
/// without asking. Without a terminal, or with JSON output, it refuses and
/// names `--yes`.
pub(crate) fn confirm(yes: bool, output: OutputFormat) -> anyhow::Result<()> {
    confirm_prompt(yes, output, "\nApply these sources? [y/N]: ")
}

fn confirm_prompt(yes: bool, output: OutputFormat, prompt_text: &str) -> anyhow::Result<()> {
    let interactive = !matches!(output, OutputFormat::Json)
        && std::io::stdin().is_terminal()
        && std::io::stderr().is_terminal();
    confirm_with(yes, interactive, || {
        eprint!("{prompt_text}");
        std::io::stderr()
            .flush()
            .context("flush source confirmation")?;
        let confirmed = read_confirmation(std::io::stdin().lock())?;
        if confirmed {
            eprintln!();
        }
        Ok(confirmed)
    })?;
    if yes && matches!(output, OutputFormat::Text) {
        eprintln!();
    }
    Ok(())
}

fn confirm_with(
    yes: bool,
    interactive: bool,
    prompt: impl FnOnce() -> anyhow::Result<bool>,
) -> anyhow::Result<()> {
    if yes {
        return Ok(());
    }
    if !interactive {
        return Err(crate::error_report::with_next_step(
            anyhow::anyhow!(
                "applying sources needs --yes outside an interactive terminal or with JSON output; nothing was changed"
            ),
            "--yes",
        ));
    }
    anyhow::ensure!(prompt()?, "canceled; nothing was changed");
    Ok(())
}

/// A yes from at most one line of input.
pub(crate) fn read_confirmation(reader: impl BufRead) -> anyhow::Result<bool> {
    let mut input = String::new();
    let count = reader
        .take(65)
        .read_line(&mut input)
        .context("read source confirmation")?;
    Ok(count > 0 && count < 65 && matches!(input.trim(), "y" | "Y" | "yes" | "Yes" | "YES"))
}

#[cfg(test)]
mod tests {
    use codewire_project::StoragePlacement;

    use super::*;

    fn bindings(
        project: &str,
        organization: bool,
        user: Option<StoragePlacement>,
    ) -> SecretBindings {
        SecretBindings {
            project: project.to_owned(),
            environment: String::new(),
            organization,
            user,
        }
    }

    #[test]
    fn both_placements_preview_a_create_in_the_same_words() {
        let id = "856b6b9e-a520-48c7-aab1-8ac915465f28";
        let cloud = SourceRows::new(
            &bindings(&format!("platform:id:{id}"), true, None),
            Some("app-dev"),
            Some(&format!("platform:id:{id}")),
            Some("user/work"),
            Some(3),
        );
        assert_eq!(
            create_preview("app", VmLocation::Cloud, &cloud),
            "app · cloud VM\n  2 vCPU · 8 GiB RAM · 120 GiB disk\n\n  Credentials: work (cloud) · rev 3\n               via credential proxy — keys never enter the VM\n  Secrets:     app-dev (cloud), organization secrets (cloud)\n               injected into the VM — visible to workload processes\n  Network:     not attached\n"
        );
        let local = SourceRows::new(
            &bindings(
                &format!("local:id:{id}"),
                false,
                Some(StoragePlacement::Local),
            ),
            Some("app-dev"),
            None,
            None,
            None,
        );
        assert_eq!(
            create_preview("app", VmLocation::Local, &local),
            "app · local VM\n  2 vCPU · 4 GiB RAM · 20 GiB disk\n\n  Credentials: none\n  Secrets:     app-dev (local), personal secrets (local)\n               injected into the VM — visible to workload processes\n  Network:     not attached\n"
        );
        for preview in [
            create_preview("app", VmLocation::Cloud, &cloud),
            create_preview("app", VmLocation::Local, &local),
        ] {
            for internal in ["native", "platform", "Some(", id] {
                assert!(!preview.contains(internal), "{internal}: {preview}");
            }
        }
    }

    #[test]
    fn an_update_shows_now_then_and_what_happens() {
        let now = SourceRows::new(&bindings("", false, None), None, None, None, None);
        let then = SourceRows::new(
            &bindings("", false, Some(StoragePlacement::Platform)),
            None,
            None,
            None,
            None,
        )
        .with_cloud_server(Some("https://codewire.example"));
        assert_eq!(
            update_preview("app", VmLocation::Local, &now, &then, UpdateEffect::Restart),
            "Change the sources of environment app · local VM\nNow:\n  Credentials: none\n  Secrets:     none\nThen:\n  Credentials: none\n  Secrets:     personal secrets (cloud)\n               injected into the VM — visible to workload processes\n  Cloud:       https://codewire.example\nThis restarts the environment; its workspace is kept.\n"
        );
        assert!(
            update_preview(
                "app",
                VmLocation::Cloud,
                &now,
                &then,
                UpdateEffect::NextStart
            )
            .ends_with("The environment uses them from its next start.\n")
        );
        let live = update_preview("app", VmLocation::Cloud, &now, &then, UpdateEffect::Live);
        assert!(
            live.ends_with(
                "Applies without restarting; new connections and new shells use the new profile. Programs already running keep what they read until they restart.\n"
            ),
            "{live}"
        );
    }

    #[test]
    fn create_card_renders_colour_no_color_and_ascii_dumb_modes() {
        let id = "856b6b9e-a520-48c7-aab1-8ac915465f28";
        let rows = SourceRows::new(
            &bindings("", false, None),
            None,
            Some(&format!("platform:id:{id}")),
            Some("user/default"),
            Some(8),
        );
        let card = CreateCard::new("test-proxy", VmLocation::Cloud, rows)
            .with_config_source(Some("default image".to_owned()));

        let plain = card.render(Style::new(false, Charset::Unicode));
        assert_eq!(
            plain,
            "test-proxy · cloud VM\n  2 vCPU · 8 GiB RAM · 120 GiB disk · default image\n\n  Credentials: default (cloud) · rev 8\n               via credential proxy — keys never enter the VM\n  Secrets:     none\n  Network:     not attached\n"
        );
        assert!(!plain.contains('\x1b'));

        let ascii = card.render(Style::new(false, Charset::Ascii));
        assert!(ascii.is_ascii(), "{ascii}");
        assert!(!ascii.contains('\x1b'));
        assert!(ascii.contains("via credential proxy - keys never enter the VM\n"));

        let colour = card.render(Style::new(true, Charset::Unicode));
        assert!(colour.starts_with("\x1b[1mtest-proxy\x1b[0m\x1b[2m · cloud VM\x1b[0m\n"));
        assert!(
            colour.contains("  \x1b[2m2 vCPU · 8 GiB RAM · 120 GiB disk · default image\x1b[0m\n")
        );
        assert!(colour.contains(
            "  Credentials: default (cloud)\x1b[2m · rev 8\x1b[0m\n               \x1b[2mvia credential proxy — keys never enter the VM\x1b[0m\n"
        ));
    }

    #[test]
    fn without_a_terminal_it_names_yes_and_never_asks() {
        let refused = confirm_with(false, false, || panic!("must not read input")).unwrap_err();
        assert_eq!(
            refused.root_cause().to_string(),
            "applying sources needs --yes outside an interactive terminal or with JSON output; nothing was changed"
        );
        assert!(confirm_with(true, false, || panic!("must not read input")).is_ok());
        assert_eq!(
            confirm_with(false, true, || Ok(false))
                .unwrap_err()
                .to_string(),
            "canceled; nothing was changed"
        );
        assert!(confirm_with(false, true, || Ok(true)).is_ok());
        for input in ["", "\n", "no\n", "yesterday\n"] {
            assert!(!read_confirmation(input.as_bytes()).unwrap());
        }
        assert!(read_confirmation("yes\n".as_bytes()).unwrap());
        assert!(!read_confirmation(format!("yes{}", " ".repeat(100)).as_bytes()).unwrap());
    }

    #[test]
    fn only_effective_file_chosen_sources_require_create_confirmation() {
        use clap::Parser as _;
        let parse_args = |flags: &[&str]| -> EnvCreateArgs {
            let mut argv = vec!["cw", "--cloud", "create"];
            argv.extend_from_slice(flags);
            let cli = crate::Cli::try_parse_from(argv).unwrap();
            match cli.command {
                crate::Command::Create(args) => *args,
                other => panic!("expected create, got {other:?}"),
            }
        };

        let empty_file = codewire_project::ProjectSpec::default();
        // Sources from CLI flags never count as file-chosen.
        assert!(!file_chose_sources(
            &empty_file,
            &parse_args(&[
                "--profile",
                "default",
                "--secrets",
                "app-dev",
                "--user-secrets",
                "platform",
                "--org-secrets",
            ])
        ));

        // File chooses credential profile: requires confirmation unless overridden by flag.
        let file_profile = codewire_project::ProjectSpec {
            credentials: Some(codewire_project::CredentialBinding {
                profile: "platform:work".to_owned(),
            }),
            ..Default::default()
        };
        assert!(file_chose_sources(&file_profile, &parse_args(&[])));
        assert!(!file_chose_sources(
            &file_profile,
            &parse_args(&["--profile", "platform:other"])
        ));
        assert!(!file_chose_sources(
            &file_profile,
            &parse_args(&["--no-profile"])
        ));

        // File chooses secret project (or environment): requires confirmation unless --secrets overrides.
        let file_project = codewire_project::ProjectSpec {
            secrets: bindings("platform:app-dev", false, None),
            ..Default::default()
        };
        assert!(file_chose_sources(&file_project, &parse_args(&[])));
        assert!(!file_chose_sources(
            &file_project,
            &parse_args(&["--secrets", "platform:other"])
        ));

        // File chooses personal or organization secrets.
        let file_user = codewire_project::ProjectSpec {
            secrets: bindings("", false, Some(StoragePlacement::Platform)),
            ..Default::default()
        };
        assert!(file_chose_sources(&file_user, &parse_args(&[])));
        assert!(!file_chose_sources(
            &file_user,
            &parse_args(&["--user-secrets", "platform"])
        ));

        let file_org = codewire_project::ProjectSpec {
            secrets: bindings("", true, None),
            ..Default::default()
        };
        assert!(file_chose_sources(&file_org, &parse_args(&[])));
        assert!(!file_chose_sources(
            &file_org,
            &parse_args(&["--org-secrets"])
        ));

        // Overriding only the profile still requires confirmation when secrets came from the file.
        let file_both = codewire_project::ProjectSpec {
            credentials: Some(codewire_project::CredentialBinding {
                profile: "platform:work".to_owned(),
            }),
            secrets: bindings("platform:app-dev", false, None),
            ..Default::default()
        };
        assert!(file_chose_sources(
            &file_both,
            &parse_args(&["--profile", "platform:other"])
        ));
        assert!(!file_chose_sources(
            &file_both,
            &parse_args(&["--profile", "platform:other", "--secrets", "platform:other"])
        ));
    }
}
