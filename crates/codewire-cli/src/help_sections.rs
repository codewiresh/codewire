//! Grouped top-level CLI help layout (`cw --help` and `cw help --all`).

use clap::CommandFactory as _;

use crate::build_record::cli_version;
use crate::{Cli, output};

/// Help sections in display order. Each visible command belongs to exactly
/// one section. `cw --help` shows the everyday sections; `cw help --all`
/// shows every section. A command missing here still appears under "Other".
pub(crate) const HELP_SECTIONS: &[HelpSection] = &[
    HelpSection::everyday("Get started", &["setup", "run", "login"]),
    HelpSection::everyday(
        "Environments",
        &[
            "ls",
            "info",
            "create",
            "fork",
            "start",
            "stop",
            "suspend",
            "resume",
            "hibernate",
            "restart",
            "retry",
            "rm",
            "use",
            "current",
            "snapshot",
            "ops",
        ],
    ),
    HelpSection::everyday(
        "Work and return",
        &[
            "ui", "exec", "attach", "shell", "vscode", "t3", "desktop", "browser", "forward",
            "logs", "msg", "report", "inbox", "wait", "ports",
        ],
    ),
    HelpSection::everyday(
        "Configuration and transfer",
        &[
            "init",
            "update",
            "export",
            "move",
            "cp",
            "artifacts",
            "credentials",
            "secrets",
            "identity",
            "network",
            "policy",
            "proxy",
            "tailscale",
        ],
    ),
    HelpSection::everyday(
        "Codewire",
        &["upgrade", "doctor", "feedback", "version", "help"],
    ),
    HelpSection::full(
        "Account and organization",
        &[
            "server", "logout", "whoami", "auth", "org", "cache", "api-keys", "cost",
        ],
    ),
    HelpSection::full("Session controls", &["send", "interrupt", "steer"]),
    HelpSection::full(
        "Environment administration",
        &[
            "resize",
            "extend",
            "trust",
            "audit",
            "access",
            "share",
            "protect",
            "unprotect",
            "cancel-delete",
            "label",
            "prune",
            "nuke",
            "refresh-skills",
            "checkpoint",
            "local-https",
        ],
    ),
    HelpSection::full("Reusable setup", &["preset"]),
    HelpSection::full("Environment runtime", &["runtime", "daemon", "agent"]),
    HelpSection::full("Mesh networks", &["mesh"]),
    HelpSection::full("Hosts that provide VMs", &["host", "hosts"]),
    HelpSection::full("CLI administration", &["install", "config", "completion"]),
];

pub(crate) struct HelpSection {
    pub(crate) heading: &'static str,
    pub(crate) commands: &'static [&'static str],
    /// Shown by `cw --help`; otherwise only by `cw help --all`.
    pub(crate) everyday: bool,
}

impl HelpSection {
    const fn everyday(heading: &'static str, commands: &'static [&'static str]) -> Self {
        Self {
            heading,
            commands,
            everyday: true,
        }
    }

    const fn full(heading: &'static str, commands: &'static [&'static str]) -> Self {
        Self {
            heading,
            commands,
            everyday: false,
        }
    }
}

/// The top-level command with its commands grouped into [`HELP_SECTIONS`]:
/// the everyday sections, or every section for `cw help --all`. Descriptions
/// come from the commands themselves, so the help cannot drift.
pub(crate) fn cli_command() -> clap::Command {
    cli_command_with(false)
}

pub(crate) fn cli_command_with(all: bool) -> clap::Command {
    // The version heads the help, so bare `cw` says which cw this is.
    let command = Cli::command().about(format!("Codewire CLI {}", cli_version()));
    let visible: Vec<(String, String, String)> = command
        .get_subcommands()
        .filter(|subcommand| !subcommand.is_hide_set())
        .map(|subcommand| {
            let about = subcommand
                .get_about()
                .map(ToString::to_string)
                .unwrap_or_default();
            let name = subcommand.get_name().to_owned();
            let label = std::iter::once(name.as_str())
                .chain(subcommand.get_visible_aliases())
                .collect::<Vec<_>>()
                .join(", ");
            (name, label, about)
        })
        .collect();
    let width = visible
        .iter()
        .map(|(_, label, _)| label.len())
        .max()
        .unwrap_or(0);
    let mut sections = String::new();
    let mut listed = std::collections::HashSet::new();
    let style = output::HELP;
    let mut section =
        |heading: &str, names: &mut dyn Iterator<Item = &(String, String, String)>| {
            let mut body = String::new();
            for (_, label, about) in names {
                // Padded outside the colour, so the escapes don't count.
                let pad = " ".repeat(width - label.len());
                body.push_str(&format!(
                    "  {}{pad}  {about}\n",
                    style.paint(output::Role::Next, label)
                ));
            }
            if !body.is_empty() {
                let heading = style.paint(output::Role::Strong, &format!("{heading}:"));
                sections.push_str(&format!("{heading}\n{body}\n"));
            }
        };
    for help_section in HELP_SECTIONS {
        listed.extend(help_section.commands.iter().copied());
        if !all && !help_section.everyday {
            continue;
        }
        let mut members = help_section
            .commands
            .iter()
            .filter_map(|name| visible.iter().find(|(candidate, _, _)| candidate == name));
        section(help_section.heading, &mut members);
    }
    let mut other = visible
        .iter()
        .filter(|(name, _, _)| !listed.contains(name.as_str()));
    section("Other", &mut other);
    let more = if all {
        ""
    } else {
        "`cw help --all` lists every command; `cw help COMMAND` shows one command.\n\n"
    };
    let options = style.paint(output::Role::Strong, "Options:");
    output::styled_help(command).help_template(format!(
        "{{before-help}}{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{sections}{more}{options}\n{{options}}{{after-help}}"
    ))
}
