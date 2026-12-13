//! `cw server` (`cw servers`): list, switch, inspect, rename, and remove saved
//! Codewire server sign-ins, plus cross-server guardrails (#7534; journey
//! `docs/journeys/cli-servers.md`).

use std::path::Path;

use super::progress::terminal_text;
use super::*;
use crate::config::selection::{EnvironmentSelection, SelectionLocation};
use crate::config::servers::{
    self, SavedServerEntry, SavedServersView, ServerAlias, ServerSelector,
};
use crate::output::{
    Capabilities, OutputMode, Picker, PickerOutcome, PickerRow, Role, Status, Style, run_picker,
};

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct ServerArgs {
    #[command(subcommand)]
    pub(crate) command: Option<ServerCommand>,
    #[arg(
        short = 'o',
        long,
        value_enum,
        default_value_t = OutputFormat::Text,
        help = "Output format"
    )]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ServerCommand {
    #[command(visible_alias = "ls", about = "List saved Codewire servers")]
    List(ServerListArgs),
    #[command(about = "Switch the active Codewire server; without SERVER, choose from a list")]
    Use(ServerUseArgs),
    #[command(about = "Show the active Codewire server")]
    Current(ServerCurrentArgs),
    #[command(about = "Rename a saved server alias")]
    Rename(ServerRenameArgs),
    #[command(
        visible_alias = "remove",
        about = "Remove a saved server sign-in and revoke its tokens"
    )]
    Rm(ServerRmArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ServerListArgs {
    #[arg(
        short = 'o',
        long,
        value_enum,
        default_value_t = OutputFormat::Text,
        help = "Output format"
    )]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct ServerUseArgs {
    #[arg(
        value_name = "SERVER",
        help = "Saved server name; omit at a terminal to choose from a list"
    )]
    pub(crate) server_name: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct ServerCurrentArgs {
    #[arg(long, help = "Print only the active server name (for shell prompts)")]
    pub(crate) short: bool,
    #[arg(
        short = 'o',
        long,
        value_enum,
        default_value_t = OutputFormat::Text,
        help = "Output format"
    )]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct ServerRenameArgs {
    #[arg(value_name = "SERVER", help = "Current saved server name")]
    pub(crate) old_name: String,
    #[arg(value_name = "NEW_NAME", help = "New server alias")]
    pub(crate) new_name: String,
}

#[derive(Debug, Args)]
pub(crate) struct ServerRmArgs {
    #[arg(value_name = "SERVER", help = "Saved server name to remove")]
    pub(crate) server_name: String,
    #[arg(short, long, help = "Remove without asking for confirmation")]
    pub(crate) yes: bool,
}

pub(crate) async fn handle_server_command(
    globals: &Globals,
    args: ServerArgs,
) -> anyhow::Result<()> {
    match args.command {
        None => handle_server_list(ServerListArgs {
            output: args.output,
        }),
        Some(ServerCommand::List(list)) => handle_server_list(list),
        Some(ServerCommand::Use(use_args)) => handle_server_use(use_args).await,
        Some(ServerCommand::Current(current)) => handle_server_current(globals, current),
        Some(ServerCommand::Rename(rename)) => handle_server_rename(rename),
        Some(ServerCommand::Rm(rm)) => handle_server_rm(rm).await,
    }
}

fn handle_server_list(args: ServerListArgs) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let view = servers::list_saved_servers(&paths.platform_config_dir)?;
    match args.output {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&servers_json(&view))?);
        }
        OutputFormat::Text => {
            let caps = Capabilities::from_process(OutputMode::Text);
            print!("{}", format_server_list(&view, caps.stdout_style()));
        }
    }
    Ok(())
}

async fn handle_server_use(args: ServerUseArgs) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let view = servers::list_saved_servers(&paths.platform_config_dir)?;
    let caps = Capabilities::from_process(OutputMode::Text);
    let alias = match args.server_name.as_deref().and_then(trimmed_str) {
        Some(raw) => ServerAlias::parse(raw)?,
        None => choose_server(&view, &caps).await?,
    };
    let single_only = args.server_name.is_none() && view.entries.len() == 1;
    let entry = servers::set_active_server(&paths.platform_config_dir, &alias)?;
    print!(
        "{}",
        format_switched_server(&entry, single_only, caps.stdout_style())
    );
    Ok(())
}

async fn choose_server(
    view: &SavedServersView,
    caps: &Capabilities,
) -> anyhow::Result<ServerAlias> {
    if view.entries.is_empty() {
        return Err(crate::error_report::with_next_step(
            anyhow::anyhow!("not signed in"),
            "cw login",
        ));
    }
    if !(cfg!(unix) && caps.interactive && caps.live) {
        anyhow::bail!(
            "a server name is required outside an interactive terminal; the active server is unchanged: `cw server use SERVER`"
        );
    }
    if let [sole] = view.entries.as_slice() {
        return Ok(sole.alias.clone());
    }
    let header = vec![
        "NAME".to_owned(),
        "SERVER".to_owned(),
        "ORG".to_owned(),
        "ACCOUNT".to_owned(),
    ];
    let rows: Vec<PickerRow> = view
        .entries
        .iter()
        .map(|entry| {
            let url = entry.server_url().unwrap_or("(unconfigured)");
            let org = entry.default_org().unwrap_or("none");
            let account = entry_account_display(entry);
            let search = format!("{} {url} {org} {account}", entry.alias);
            PickerRow::new(
                vec![
                    entry.alias.as_str().to_owned(),
                    url.to_owned(),
                    org.to_owned(),
                    account.to_owned(),
                ],
                search,
            )
        })
        .collect();
    let picker = Picker::new("Choose a Codewire server", header, rows);
    let caps = *caps;
    let outcome = tokio::task::spawn_blocking(move || run_picker(picker, &caps))
        .await
        .context("choose a Codewire server")??;
    match outcome {
        PickerOutcome::Chosen(idx) => Ok(view.entries[idx].alias.clone()),
        PickerOutcome::Canceled => {
            anyhow::bail!("cancelled; nothing was changed")
        }
        PickerOutcome::Unavailable => anyhow::bail!(
            "a server name is required outside an interactive terminal; the active server is unchanged: `cw server use SERVER`"
        ),
    }
}

fn handle_server_current(globals: &Globals, args: ServerCurrentArgs) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let current = resolve_current_server_view(globals.server.clone(), &paths, &env)?;
    if args.short {
        let Some(current) = current else {
            return Err(crate::error_report::with_next_step(
                anyhow::anyhow!("not signed in"),
                "cw login",
            ));
        };
        println!("{}", current.name);
        return Ok(());
    }
    match args.output {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&current_server_json(current.as_ref()))?
            );
        }
        OutputFormat::Text => {
            let caps = Capabilities::from_process(OutputMode::Text);
            print!(
                "{}",
                format_server_current(current.as_ref(), caps.stdout_style())
            );
        }
    }
    Ok(())
}

fn handle_server_rename(args: ServerRenameArgs) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let old = ServerAlias::parse(&args.old_name)?;
    let new = ServerAlias::parse(&args.new_name)?;
    let renamed = servers::rename_server(&paths.platform_config_dir, &old, &new)?;
    let caps = Capabilities::from_process(OutputMode::Text);
    let style = caps.stdout_style();
    let url = renamed.server_url().unwrap_or("(unconfigured)");
    println!(
        "{} Renamed server {} to {}{}",
        style.status(Status::Done),
        terminal_text(old.as_str()),
        style.paint(Role::Strong, &terminal_text(new.as_str())),
        style.paint(
            Role::Dim,
            &format!("{}{}", style.separator(), terminal_text(url))
        )
    );
    Ok(())
}

async fn handle_server_rm(args: ServerRmArgs) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let alias = ServerAlias::parse(&args.server_name)?;
    let view = servers::list_saved_servers(&paths.platform_config_dir)?;
    let entry =
        view.by_alias(&alias)
            .cloned()
            .ok_or_else(|| config::ConfigError::UnknownServerAlias {
                name: alias.as_str().to_owned(),
            })?;
    let url = entry.server_url().unwrap_or("saved configuration");
    if !args.yes {
        if !stdin_is_interactive() {
            anyhow::bail!(
                "removing saved server {} needs --yes when there's no terminal to confirm at; nothing was changed",
                alias
            );
        }
        let prompt = format!(
            "Remove saved server {} ({})?",
            terminal_text(alias.as_str()),
            terminal_text(url)
        );
        if !prompt_confirm_default_no(&prompt)? {
            eprintln!("Cancelled; nothing was changed.");
            return Ok(());
        }
    }
    let deployment_ca = entry
        .config
        .as_ref()
        .and_then(|cfg| cfg.deployment_ca.as_ref())
        .map(|pinned| config::load_deployment_ca(&entry.dir, pinned))
        .transpose()?;
    let outcome =
        super::core::log_out(&entry.dir, entry.server_url(), deployment_ca.as_ref()).await?;
    let next_active = servers::remove_server_entry(&paths.platform_config_dir, &alias)?;
    report_next_active_server(next_active.as_ref());
    super::core::logout_result(outcome)
}

pub(crate) fn report_next_active_server(next_active: Option<&SavedServerEntry>) {
    if let Some(next) = next_active {
        let url = next.server_url().unwrap_or("(unconfigured)");
        eprintln!(
            "Active server is now {} ({}).",
            terminal_text(next.alias.as_str()),
            terminal_text(url)
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CurrentServerView {
    pub(crate) name: String,
    pub(crate) server_url: String,
    pub(crate) default_org: Option<String>,
    pub(crate) account: Option<String>,
    pub(crate) signed_in: bool,
    pub(crate) source: &'static str,
}

pub(crate) fn resolve_current_server_view(
    explicit: Option<String>,
    paths: &ResolvePaths,
    env: &impl config::Env,
) -> Result<Option<CurrentServerView>, config::ConfigError> {
    let view = servers::list_saved_servers(&paths.platform_config_dir)?;
    let raw_override = explicit
        .and_then(|s| {
            let t = s.trim().to_owned();
            (!t.is_empty()).then_some(t)
        })
        .or_else(|| servers::env_server_override(env));
    let has_api_key = env
        .var(config::CODEWIRE_API_KEY_ENV)
        .is_some_and(|key| !key.trim().is_empty());
    let env_org = env.var(config::CODEWIRE_ORG_ENV).and_then(|org| {
        let t = org.trim().to_owned();
        (!t.is_empty()).then_some(t)
    });

    if let Some(raw) = raw_override {
        return match ServerSelector::parse(&raw)? {
            ServerSelector::Alias(alias) => {
                let entry = view.by_alias(&alias).ok_or_else(|| {
                    config::ConfigError::UnknownServerAlias {
                        name: alias.as_str().to_owned(),
                    }
                })?;
                Ok(Some(view_from_entry(
                    entry,
                    env_org,
                    has_api_key,
                    "override",
                )))
            }
            ServerSelector::Url(url) => {
                let matched = if has_api_key {
                    servers::match_entry_by_url(&view, &url).ok().flatten()
                } else {
                    servers::match_entry_by_url(&view, &url)?
                };
                if let Some(entry) = matched {
                    return Ok(Some(view_from_entry(
                        &entry,
                        env_org,
                        has_api_key,
                        "override",
                    )));
                }
                let normalized = config::normalize_server_url(&url);
                let name = servers::default_alias_for_url(&normalized)
                    .map(|a| a.as_str().to_owned())
                    .unwrap_or_else(|| normalized.clone());
                Ok(Some(CurrentServerView {
                    name,
                    server_url: normalized,
                    default_org: env_org,
                    account: has_api_key.then(|| "API key".to_owned()),
                    signed_in: has_api_key,
                    source: "override",
                }))
            }
        };
    }

    Ok(view
        .active_entry()
        .map(|entry| view_from_entry(entry, env_org, has_api_key, "active")))
}

fn view_from_entry(
    entry: &SavedServerEntry,
    env_org: Option<String>,
    has_api_key: bool,
    source: &'static str,
) -> CurrentServerView {
    CurrentServerView {
        name: entry.alias.as_str().to_owned(),
        server_url: config::normalize_server_url(entry.server_url().unwrap_or_default()),
        default_org: env_org.or_else(|| entry.default_org().map(str::to_owned)),
        account: if has_api_key {
            Some("API key".to_owned())
        } else {
            entry.account_label.clone()
        },
        signed_in: has_api_key || entry.is_signed_in(),
        source,
    }
}

fn entry_account_display(entry: &SavedServerEntry) -> &str {
    if let Some(label) = entry.account_label.as_deref().and_then(trimmed_str) {
        return label;
    }
    if entry.is_signed_in() {
        "signed in"
    } else {
        "signed out"
    }
}

fn servers_json(view: &SavedServersView) -> serde_json::Value {
    serde_json::Value::Array(
        view.entries
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "name": entry.alias.as_str(),
                    "server_url": entry.server_url().map(config::normalize_server_url),
                    "active": entry.is_active,
                    "signed_in": entry.is_signed_in(),
                    "default_org": entry.default_org(),
                    "account": entry.account_label,
                })
            })
            .collect(),
    )
}

fn current_server_json(current: Option<&CurrentServerView>) -> serde_json::Value {
    match current {
        None => serde_json::json!({ "active": false }),
        Some(current) => serde_json::json!({
            "active": true,
            "name": current.name,
            "server_url": current.server_url,
            "default_org": current.default_org,
            "account": current.account,
            "signed_in": current.signed_in,
            "source": current.source,
        }),
    }
}

pub(crate) fn format_server_list(view: &SavedServersView, style: Style) -> String {
    if view.entries.is_empty() {
        return format!("Not signed in.\n{} cw login\n", style.status(Status::Next));
    }
    let rows: Vec<(bool, String, String, String, String)> = view
        .entries
        .iter()
        .map(|entry| {
            (
                entry.is_active,
                terminal_text(entry.alias.as_str()),
                terminal_text(entry.server_url().unwrap_or("(unconfigured)")),
                terminal_text(entry.default_org().unwrap_or("none")),
                terminal_text(entry_account_display(entry)),
            )
        })
        .collect();
    let name_w = rows
        .iter()
        .map(|(_, n, _, _, _)| n.len())
        .max()
        .unwrap_or(0)
        .max("NAME".len());
    let server_w = rows
        .iter()
        .map(|(_, _, s, _, _)| s.len())
        .max()
        .unwrap_or(0)
        .max("SERVER".len());
    let org_w = rows
        .iter()
        .map(|(_, _, _, o, _)| o.len())
        .max()
        .unwrap_or(0)
        .max("ORG".len());

    let dim = |text: &str| style.paint(Role::Dim, text);
    let mut out = format!(
        "  {}  {}  {}  {}\n",
        dim(&format!("{:<name_w$}", "NAME")),
        dim(&format!("{:<server_w$}", "SERVER")),
        dim(&format!("{:<org_w$}", "ORG")),
        dim("ACCOUNT"),
    );
    for (active, name, server, org, account) in rows {
        let marker = if active {
            style.status(Status::Selected)
        } else {
            " ".to_owned()
        };
        let name_pad = " ".repeat(name_w - name.len());
        let name_cell = if active {
            format!("{}{name_pad}", style.paint(Role::Strong, &name))
        } else {
            format!("{name}{name_pad}")
        };
        let org_pad = " ".repeat(org_w - org.len());
        let org_cell = if org == "none" {
            format!("{}{org_pad}", dim(&org))
        } else {
            format!("{org}{org_pad}")
        };
        let account_cell = if account == "signed out" {
            dim(&account)
        } else {
            account
        };
        out.push_str(&format!(
            "{marker} {name_cell}  {server:<server_w$}  {org_cell}  {account_cell}\n"
        ));
    }
    out
}

pub(crate) fn format_switched_server(
    entry: &SavedServerEntry,
    only_saved: bool,
    style: Style,
) -> String {
    let dim = |text: &str| style.paint(Role::Dim, text);
    let url = terminal_text(entry.server_url().unwrap_or("(unconfigured)"));
    let note = if only_saved {
        " (only saved server)"
    } else {
        ""
    };
    let mut detail = url;
    if let Some(org) = entry.default_org() {
        detail.push_str(&format!("{}org: {}", style.separator(), terminal_text(org)));
    }
    format!(
        "{} Active server: {}{}\n  {}\n",
        style.status(Status::Done),
        style.paint(Role::Strong, &terminal_text(entry.alias.as_str())),
        dim(note),
        dim(&detail)
    )
}

pub(crate) fn format_server_current(current: Option<&CurrentServerView>, style: Style) -> String {
    let dim = |text: &str| style.paint(Role::Dim, text);
    let Some(current) = current else {
        return format!(
            "Not signed in.\n\n{} cw login\n",
            style.status(Status::Next)
        );
    };
    let mut head = format!(
        "{}{}",
        style.paint(Role::Strong, &terminal_text(&current.name)),
        dim(&format!(
            "{}{}",
            style.separator(),
            terminal_text(&current.server_url)
        ))
    );
    if current.source == "override" {
        head.push_str(&dim(&format!("{}override", style.separator())));
    }
    let mut out = format!("{head}\n");
    let org_line = match current.default_org.as_deref() {
        Some(org) => terminal_text(org),
        None => dim("none"),
    };
    out.push_str(&format!("  {:<13}{org_line}\n", "Org:"));
    if let Some(account) = current.account.as_deref() {
        out.push_str(&format!("  {:<13}{}\n", "Account:", terminal_text(account)));
    } else if !current.signed_in {
        out.push_str(&format!("  {:<13}{}\n", "Status:", dim("not signed in")));
    }
    out
}

// ── Multi-server guardrails ────────────────────────────────────────────────

/// True when the caller explicitly selected a platform server or API key via
/// CLI flags or environment variables, bypassing implicit in-sandbox socket
/// discovery.
pub(crate) fn has_explicit_platform_override(globals: &Globals, env: &impl config::Env) -> bool {
    globals
        .server
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
        || servers::env_server_override(env).is_some()
        || env
            .var(config::CODEWIRE_API_KEY_ENV)
            .is_some_and(|value| !value.trim().is_empty())
}

/// Compact human-readable server label (`dev (codewire-dev.sh)`, or
/// `codewire-dev.sh` when the alias equals the host), returned **only** when
/// two or more server entries are saved in `config_dir` so single-server CLI
/// output stays unchanged.
pub(crate) fn multi_server_target_label(
    platform: &config::ResolvedPlatformConfig,
    config_dir: &Path,
) -> Option<String> {
    let view = servers::list_saved_servers(config_dir).ok()?;
    if view.entries.len() < 2 {
        return None;
    }
    Some(describe_server(
        platform.server_alias.as_deref(),
        &platform.server_url,
    ))
}

/// Format `<alias> (<host>)` when `alias` differs from `<host>`, else `<host>`.
pub(crate) fn describe_server(alias: Option<&str>, server_url: &str) -> String {
    let host = server_host_display(server_url);
    match alias.and_then(trimmed_str) {
        Some(alias) if alias != host => {
            format!("{} ({})", terminal_text(alias), terminal_text(&host))
        }
        _ => terminal_text(&host),
    }
}

fn server_host_display(server_url: &str) -> String {
    match url::Url::parse(server_url.trim()) {
        Ok(parsed) => match (parsed.host_str(), parsed.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_owned(),
            _ => config::normalize_server_url(server_url),
        },
        Err(_) => config::normalize_server_url(server_url),
    }
}

/// Print a single dim stderr context line on terminal `cw ls` runs when 2+
/// servers are saved, so users immediately see whether they are viewing `dev`
/// or `prod` without polluting piped stdout or `--output json`.
pub(crate) fn maybe_print_multi_server_inventory_banner(
    globals: &Globals,
    placement: Option<EnvironmentPlacement>,
    caps: &Capabilities,
) {
    if !caps.interactive || caps.is_machine() || placement == Some(EnvironmentPlacement::Local) {
        return;
    }
    let env = OsEnv;
    let Ok(paths) = ResolvePaths::from_env(&env) else {
        return;
    };
    let Ok(platform) = super::collaboration::resolve_platform(globals, &paths, &env) else {
        return;
    };
    let Some(server_label) = multi_server_target_label(&platform, &paths.platform_config_dir)
    else {
        return;
    };
    let style = caps.stderr_style();
    let mut text = format!("Server: {server_label}");
    if let Some(org) = platform.default_org.as_deref().and_then(trimmed_str) {
        text.push_str(&format!("{}org: {}", style.separator(), terminal_text(org)));
    }
    eprintln!("{}", style.paint(Role::Dim, &text));
}

/// Fail closed when the implicit `cw use` cloud selection was recorded on one
/// Codewire server while the command resolves to a different server (#7534).
pub(crate) fn check_cloud_selection_server(
    selected: &EnvironmentSelection,
    resolved_server_url: &str,
    config_dir: &Path,
) -> Result<(), String> {
    if selected.location != SelectionLocation::Cloud {
        return Ok(());
    }
    let Some(selected_server) = selected.server_url.as_deref().and_then(trimmed_str) else {
        return Ok(());
    };
    if config::same_server_url(selected_server, resolved_server_url) {
        return Ok(());
    }
    let view = servers::list_saved_servers(config_dir).unwrap_or_default();
    let find_alias = |url: &str| {
        view.entries
            .iter()
            .find(|entry| {
                entry
                    .server_url()
                    .is_some_and(|saved| config::same_server_url(saved, url))
            })
            .map(|entry| entry.alias.as_str())
    };
    let selected_alias = find_alias(selected_server);
    let resolved_alias = find_alias(resolved_server_url);
    let selected_label = describe_server(selected_alias, selected_server);
    let resolved_label = describe_server(resolved_alias, resolved_server_url);
    let flag_arg = selected_alias.unwrap_or(selected_server);
    Err(format!(
        "current environment {} is on {selected_label}, while the target server is {resolved_label}; pass `-s {}` or run `cw use`",
        terminal_text(&selected.name),
        terminal_text(flag_arg),
    ))
}

/// Check the saved selection in `mesh_data_dir` (when it matches `target_id`)
/// against `resolved_server_url`.
pub(crate) fn ensure_current_cloud_target_matches_server(
    mesh_data_dir: &Path,
    config_dir: &Path,
    target_id: &str,
    resolved_server_url: &str,
) -> anyhow::Result<()> {
    if let Ok(Some(selected)) = config::selection::load(mesh_data_dir)
        && selected.location == SelectionLocation::Cloud
        && selected.id == target_id
        && let Err(message) =
            check_cloud_selection_server(&selected, resolved_server_url, config_dir)
    {
        anyhow::bail!("{message}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
