//! Managed Tailscale commands for cloud Sandboxes (`cw tailscale`) (#8033).

use crate::commands::progress::terminal_text;
use crate::environment_client::TailscaleUpdateAction;
use crate::output::{Capabilities, OutputMode, Role, Status, Style};
use crate::presentation::{EnvironmentTailscaleStatus, TailscaleConnectionsList};

use super::*;

#[derive(Debug, Args)]
pub(crate) struct TailscaleArgs {
    #[command(subcommand)]
    pub(crate) command: TailscaleCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum TailscaleCommand {
    #[command(about = "Show managed Tailscale status for a cloud sandbox")]
    Status(TailscaleStatusArgs),
    #[command(about = "Connect a cloud sandbox to a managed Tailscale or Headscale tailnet")]
    Connect(TailscaleConnectArgs),
    #[command(about = "Disconnect managed Tailscale on a cloud sandbox")]
    Disconnect(TailscaleEnvActionArgs),
    #[command(
        visible_alias = "reauthenticate",
        about = "Re-authenticate managed Tailscale on a cloud sandbox"
    )]
    Reauth(TailscaleEnvActionArgs),
    #[command(
        visible_alias = "ls",
        about = "List organization Tailscale and Headscale connections"
    )]
    Connections(TailscaleConnectionsArgs),
}

#[derive(Debug, Args)]
pub(crate) struct TailscaleStatusArgs {
    #[arg(value_name = "ENV", help = "Cloud sandbox name or ID")]
    pub(crate) environment: String,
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
pub(crate) struct TailscaleConnectArgs {
    #[arg(value_name = "ENV", help = "Cloud sandbox name or ID")]
    pub(crate) environment: String,
    #[arg(
        long,
        value_name = "CONNECTION",
        conflicts_with_all = ["interactive", "control_url", "accept_routes"],
        help = "Stored organization Tailscale/Headscale connection name or ID"
    )]
    pub(crate) connection: Option<String>,
    #[arg(
        long,
        conflicts_with = "connection",
        help = "Start ad-hoc interactive browser sign-in"
    )]
    pub(crate) interactive: bool,
    #[arg(
        long = "control-url",
        value_name = "URL",
        requires = "interactive",
        conflicts_with = "connection",
        help = "Headscale https:// control URL for --interactive (omit for tailscale.com)"
    )]
    pub(crate) control_url: Option<String>,
    #[arg(
        long = "accept-routes",
        requires = "interactive",
        conflicts_with = "connection",
        help = "Accept advertised subnet routes with --interactive"
    )]
    pub(crate) accept_routes: bool,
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
pub(crate) struct TailscaleEnvActionArgs {
    #[arg(value_name = "ENV", help = "Cloud sandbox name or ID")]
    pub(crate) environment: String,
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
pub(crate) struct TailscaleConnectionsArgs {
    #[arg(
        short = 'o',
        long,
        value_enum,
        default_value_t = OutputFormat::Text,
        help = "Output format"
    )]
    pub(crate) output: OutputFormat,
}

pub(crate) async fn handle_tailscale(globals: &Globals, args: TailscaleArgs) -> anyhow::Result<()> {
    anyhow::ensure!(
        globals.placement != Some(EnvironmentPlacement::Local),
        "managed Tailscale applies to cloud sandboxes; drop `--local` or pass `--cloud`"
    );
    match args.command {
        TailscaleCommand::Status(args) => handle_status(globals, args).await,
        TailscaleCommand::Connect(args) => handle_connect(globals, args).await,
        TailscaleCommand::Disconnect(args) => handle_disconnect(globals, args).await,
        TailscaleCommand::Reauth(args) => handle_reauth(globals, args).await,
        TailscaleCommand::Connections(args) => handle_connections(globals, args).await,
    }
}

async fn handle_status(globals: &Globals, args: TailscaleStatusArgs) -> anyhow::Result<()> {
    let target = trimmed_required(&args.environment, "environment")?;
    let (org_id, _, client) = resolve_platform_context(globals).await?;
    let env_id = resolve_environment_id(&client, &org_id, target).await?;
    let environment = client.get_environment(&org_id, &env_id).await?;
    let display_name = environment.name.as_deref().unwrap_or(&environment.id);
    let style = stdout_style(args.output);
    print!(
        "{}",
        render_status(
            display_name,
            environment.tailscale.as_deref(),
            args.output,
            style
        )?
    );
    Ok(())
}

async fn handle_connect(globals: &Globals, args: TailscaleConnectArgs) -> anyhow::Result<()> {
    let target = trimmed_required(&args.environment, "environment")?;
    let action_plan = parse_connect_action(&args)?;
    let (org_id, _, client) = resolve_platform_context(globals).await?;
    let env_id = resolve_environment_id(&client, &org_id, target).await?;
    let action = match action_plan {
        ConnectPlan::Connection(selector) => {
            let resolved = client
                .resolve_tailscale_connection(&org_id, &selector)
                .await?;
            TailscaleUpdateAction::ConnectConnection {
                connection_id: resolved.id,
            }
        }
        ConnectPlan::Interactive {
            control_url,
            accept_routes,
        } => TailscaleUpdateAction::StartInteractive {
            control_url,
            accept_routes,
        },
    };
    let status = client
        .update_environment_tailscale(&org_id, &env_id, action)
        .await?;
    let style = stdout_style(args.output);
    print!(
        "{}",
        render_mutation(target, "connect", &status, args.output, style)?
    );
    Ok(())
}

async fn handle_disconnect(globals: &Globals, args: TailscaleEnvActionArgs) -> anyhow::Result<()> {
    let target = trimmed_required(&args.environment, "environment")?;
    let (org_id, _, client) = resolve_platform_context(globals).await?;
    let env_id = resolve_environment_id(&client, &org_id, target).await?;
    let status = client
        .update_environment_tailscale(&org_id, &env_id, TailscaleUpdateAction::Disconnect)
        .await?;
    let style = stdout_style(args.output);
    print!(
        "{}",
        render_mutation(target, "disconnect", &status, args.output, style)?
    );
    Ok(())
}

async fn handle_reauth(globals: &Globals, args: TailscaleEnvActionArgs) -> anyhow::Result<()> {
    let target = trimmed_required(&args.environment, "environment")?;
    let (org_id, _, client) = resolve_platform_context(globals).await?;
    let env_id = resolve_environment_id(&client, &org_id, target).await?;
    let status = client
        .update_environment_tailscale(&org_id, &env_id, TailscaleUpdateAction::Reauthenticate)
        .await?;
    let style = stdout_style(args.output);
    print!(
        "{}",
        render_mutation(target, "reauthenticate", &status, args.output, style)?
    );
    Ok(())
}

async fn handle_connections(
    globals: &Globals,
    args: TailscaleConnectionsArgs,
) -> anyhow::Result<()> {
    let (org_id, _, client) = resolve_platform_context(globals).await?;
    let list = client.list_tailscale_connections(&org_id).await?;
    let style = stdout_style(args.output);
    print!("{}", render_connections(&list, args.output, style)?);
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum ConnectPlan {
    Connection(String),
    Interactive {
        control_url: Option<String>,
        accept_routes: bool,
    },
}

fn parse_connect_action(args: &TailscaleConnectArgs) -> anyhow::Result<ConnectPlan> {
    if let Some(connection) = args.connection.as_deref() {
        let normalized = codewire_project::normalize_tailscale_connection_ref(connection)
            .context("invalid --connection")?;
        return Ok(ConnectPlan::Connection(normalized));
    }
    if args.interactive {
        let control_url = args
            .control_url
            .as_deref()
            .and_then(trimmed_str)
            .map(codewire_project::normalize_tailscale_control_url)
            .transpose()
            .context("invalid --control-url")?;
        return Ok(ConnectPlan::Interactive {
            control_url,
            accept_routes: args.accept_routes,
        });
    }
    anyhow::bail!("specify `--connection NAME` or `--interactive`");
}

fn stdout_style(output: OutputFormat) -> Style {
    let mode = match output {
        OutputFormat::Json => OutputMode::Machine,
        OutputFormat::Text => OutputMode::Text,
    };
    Capabilities::from_process(mode).stdout_style()
}

pub(crate) fn env_info_tailscale_summary(status: &EnvironmentTailscaleStatus) -> Option<String> {
    if !status.enabled {
        return None;
    }
    let state = trimmed_str(&status.status).unwrap_or("configured");
    let mut parts = vec![state.to_owned()];
    if let Some(ip) = status.tailscale_ip.as_deref().and_then(trimmed_str) {
        parts.push(ip.to_owned());
    }
    if let Some(conn) = status.connection_name.as_deref().and_then(trimmed_str) {
        parts.push(conn.to_owned());
    } else if trimmed_str(&status.auth_mode) == Some("interactive") {
        parts.push("interactive".to_owned());
    }
    Some(parts.join(" · "))
}

fn render_status(
    env_name: &str,
    status: Option<&EnvironmentTailscaleStatus>,
    output: OutputFormat,
    style: Style,
) -> anyhow::Result<String> {
    if output == OutputFormat::Json {
        let value = match status {
            Some(status) => serde_json::to_value(status)?,
            None => serde_json::json!({ "enabled": false }),
        };
        return Ok(format!("{}\n", serde_json::to_string_pretty(&value)?));
    }
    let Some(status) = status.filter(|s| s.enabled) else {
        let safe_env = terminal_text(env_name);
        return Ok(format!(
            "Managed Tailscale is not configured for {safe_env}.\n\n{} cw tailscale connect {safe_env} --connection CONNECTION\n",
            style.status(Status::Next)
        ));
    };
    Ok(format_status_fields(status, style))
}

fn render_mutation(
    env_name: &str,
    verb: &str,
    status: &EnvironmentTailscaleStatus,
    output: OutputFormat,
    style: Style,
) -> anyhow::Result<String> {
    if output == OutputFormat::Json {
        return Ok(format!("{}\n", serde_json::to_string_pretty(status)?));
    }
    let safe_env = terminal_text(env_name);
    let headline = match verb {
        "connect" => format!("Managed Tailscale connection requested for {safe_env}"),
        "disconnect" => format!("Managed Tailscale disconnected for {safe_env}"),
        "reauthenticate" => format!("Managed Tailscale re-authentication requested for {safe_env}"),
        _ => format!("Managed Tailscale updated for {safe_env}"),
    };
    let mut out = format!("{} {}\n", style.status(Status::Done), headline);
    out.push_str(&format_status_fields(status, style));
    if let Some(auth_url) = status.auth_url.as_deref().and_then(trimmed_str) {
        out.push_str(&format!(
            "\n{} Complete sign-in: {}\n",
            style.status(Status::Next),
            style.paint(Role::Strong, &terminal_text(auth_url))
        ));
    } else if verb != "disconnect" {
        out.push_str(&format!(
            "\n{} cw tailscale status {safe_env}\n",
            style.status(Status::Next)
        ));
    }
    Ok(out)
}

fn format_status_fields(status: &EnvironmentTailscaleStatus, style: Style) -> String {
    let mut out = String::new();
    let state = trimmed_str(&status.status).unwrap_or("--");
    out.push_str(&format!("{:<14} {state}\n", "Status:"));
    if let Some(desired) = trimmed_str(&status.desired_state) {
        out.push_str(&format!("{:<14} {desired}\n", "Desired:"));
    }
    if let Some(name) = status.connection_name.as_deref().and_then(trimmed_str) {
        out.push_str(&format!("{:<14} {}\n", "Connection:", terminal_text(name)));
    } else if let Some(id) = status.connection_id.as_deref().and_then(trimmed_str) {
        out.push_str(&format!("{:<14} {}\n", "Connection:", terminal_text(id)));
    }
    if let Some(provider) = trimmed_str(&status.provider) {
        out.push_str(&format!("{:<14} {provider}\n", "Provider:"));
    }
    if let Some(auth_mode) = trimmed_str(&status.auth_mode) {
        out.push_str(&format!("{:<14} {auth_mode}\n", "AuthMode:"));
    }
    if let Some(control_url) = status.control_url.as_deref().and_then(trimmed_str) {
        out.push_str(&format!(
            "{:<14} {}\n",
            "ControlURL:",
            terminal_text(control_url)
        ));
    }
    if let Some(tag) = status.tag.as_deref().and_then(trimmed_str) {
        out.push_str(&format!("{:<14} {}\n", "Tag:", terminal_text(tag)));
    }
    out.push_str(&format!(
        "{:<14} {}\n",
        "AcceptRoutes:",
        if status.accept_routes { "yes" } else { "no" }
    ));
    if let Some(tailnet) = status.tailnet_name.as_deref().and_then(trimmed_str) {
        out.push_str(&format!("{:<14} {}\n", "Tailnet:", terminal_text(tailnet)));
    }
    if let Some(ip) = status.tailscale_ip.as_deref().and_then(trimmed_str) {
        out.push_str(&format!("{:<14} {}\n", "TailscaleIP:", terminal_text(ip)));
    }
    if let Some(magic_dns) = status.magic_dns.as_deref().and_then(trimmed_str) {
        out.push_str(&format!(
            "{:<14} {}\n",
            "MagicDNS:",
            terminal_text(magic_dns)
        ));
    }
    if let Some(transport) = status.transport.as_deref().and_then(trimmed_str) {
        out.push_str(&format!(
            "{:<14} {}\n",
            "Transport:",
            terminal_text(transport)
        ));
    }
    if let Some(auth_url) = status.auth_url.as_deref().and_then(trimmed_str) {
        out.push_str(&format!(
            "{:<14} {}\n",
            "AuthURL:",
            style.paint(Role::Strong, &terminal_text(auth_url))
        ));
    }
    if let Some(error_msg) = status.error_message.as_deref().and_then(trimmed_str) {
        let code = status
            .error_code
            .as_deref()
            .and_then(trimmed_str)
            .map(|c| format!(" ({c})"))
            .unwrap_or_default();
        out.push_str(&format!(
            "{:<14} {}{code}\n",
            "Error:",
            terminal_text(error_msg)
        ));
    }
    out
}

fn render_connections(
    list: &TailscaleConnectionsList,
    output: OutputFormat,
    style: Style,
) -> anyhow::Result<String> {
    if output == OutputFormat::Json {
        return Ok(format!("{}\n", serde_json::to_string_pretty(list)?));
    }
    if list.connections.is_empty() {
        return Ok(format!(
            "No Tailscale connections are configured in this organization.\n\n{} Add a connection in the dashboard under Settings → Tailscale, or connect interactively with `cw tailscale connect ENV --interactive`.\n",
            style.status(Status::Next)
        ));
    }
    let rows: Vec<[String; 6]> = list
        .connections
        .iter()
        .map(|conn| {
            [
                terminal_text(&conn.name),
                if conn.provider.is_empty() {
                    "--".to_owned()
                } else {
                    conn.provider.clone()
                },
                if conn.auth_mode.is_empty() {
                    "--".to_owned()
                } else {
                    conn.auth_mode.clone()
                },
                conn.tag
                    .as_deref()
                    .and_then(trimmed_str)
                    .map(terminal_text)
                    .unwrap_or_else(|| "--".to_owned()),
                conn.control_url
                    .as_deref()
                    .and_then(trimmed_str)
                    .map(terminal_text)
                    .unwrap_or_else(|| "tailscale.com".to_owned()),
                conn.environments_using.to_string(),
            ]
        })
        .collect();
    let headers = [
        "NAME",
        "PROVIDER",
        "AUTH",
        "TAG",
        "CONTROL URL",
        "SANDBOXES",
    ];
    let mut widths = headers.map(str::len);
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }
    let mut out = format!(
        "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}\n",
        headers[0],
        headers[1],
        headers[2],
        headers[3],
        headers[4],
        headers[5],
        w0 = widths[0],
        w1 = widths[1],
        w2 = widths[2],
        w3 = widths[3],
        w4 = widths[4],
    );
    for row in &rows {
        out.push_str(&format!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}\n",
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            row[5],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::Charset;
    use crate::presentation::TailscaleConnection;

    const PLAIN: Style = Style::new(false, Charset::Unicode);

    #[test]
    fn parses_tailscale_connect_and_rejects_missing_mode() {
        let cli = Cli::try_parse_from([
            "cw",
            "tailscale",
            "connect",
            "watcher",
            "--connection",
            "headscale-prod",
        ])
        .expect("parse connect --connection");
        let Command::Tailscale(boxed) = cli.command else {
            panic!("expected tailscale connect");
        };
        let TailscaleCommand::Connect(args) = boxed.command else {
            panic!("expected tailscale connect");
        };
        assert_eq!(
            parse_connect_action(&args).expect("valid connection"),
            ConnectPlan::Connection("headscale-prod".to_owned())
        );

        let cli = Cli::try_parse_from([
            "cw",
            "tailscale",
            "connect",
            "watcher",
            "--interactive",
            "--control-url",
            "https://hs.example.com/",
            "--accept-routes",
        ])
        .expect("parse connect --interactive");
        let Command::Tailscale(boxed) = cli.command else {
            panic!("expected tailscale connect");
        };
        let TailscaleCommand::Connect(args) = boxed.command else {
            panic!("expected tailscale connect");
        };
        assert_eq!(
            parse_connect_action(&args).expect("valid interactive"),
            ConnectPlan::Interactive {
                control_url: Some("https://hs.example.com".to_owned()),
                accept_routes: true,
            }
        );

        let cli = Cli::try_parse_from(["cw", "tailscale", "connect", "watcher"])
            .expect("parse connect without mode");
        let Command::Tailscale(boxed) = cli.command else {
            panic!("expected tailscale connect");
        };
        let TailscaleCommand::Connect(args) = boxed.command else {
            panic!("expected tailscale connect");
        };
        assert!(parse_connect_action(&args).is_err());
    }

    #[test]
    fn renders_plain_status_and_json_without_escapes() {
        let status = EnvironmentTailscaleStatus {
            enabled: true,
            connection_name: Some("headscale-prod".into()),
            provider: "headscale".into(),
            auth_mode: "oidc_wif".into(),
            control_url: Some("https://hs.example.com".into()),
            tag: Some("tag:cw-vm".into()),
            accept_routes: true,
            desired_state: "connected".into(),
            status: "connected".into(),
            tailscale_ip: Some("100.64.0.12".into()),
            magic_dns: Some("watcher.ts.net".into()),
            ..Default::default()
        };
        let plain = render_status("watcher", Some(&status), OutputFormat::Text, PLAIN)
            .expect("render plain");
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains("Status:        connected"));
        assert!(plain.contains("Connection:    headscale-prod"));
        assert!(plain.contains("TailscaleIP:   100.64.0.12"));

        let empty =
            render_status("watcher", None, OutputFormat::Text, PLAIN).expect("render empty");
        assert!(!empty.contains('\x1b'));
        assert!(empty.contains("Managed Tailscale is not configured for watcher."));
        assert!(empty.contains("cw tailscale connect watcher --connection CONNECTION"));

        let json = render_status("watcher", Some(&status), OutputFormat::Json, PLAIN)
            .expect("render json");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(parsed["status"], "connected");
        assert_eq!(parsed["tailscale_ip"], "100.64.0.12");
    }

    #[test]
    fn renders_connections_table_and_empty_state() {
        let empty = render_connections(
            &TailscaleConnectionsList::default(),
            OutputFormat::Text,
            PLAIN,
        )
        .expect("empty connections");
        assert!(empty.contains("No Tailscale connections are configured"));

        let list = TailscaleConnectionsList {
            connections: vec![TailscaleConnection {
                id: "ts-1".into(),
                name: "headscale-prod".into(),
                provider: "headscale".into(),
                auth_mode: "oidc_wif".into(),
                tag: Some("tag:cw-vm".into()),
                control_url: Some("https://hs.example.com".into()),
                environments_using: 2,
                ..Default::default()
            }],
            ..Default::default()
        };
        let table = render_connections(&list, OutputFormat::Text, PLAIN).expect("table");
        assert!(!table.contains('\x1b'));
        assert!(table.contains("NAME"));
        assert!(table.contains("headscale-prod"));
        assert!(table.contains("https://hs.example.com"));
    }
}
