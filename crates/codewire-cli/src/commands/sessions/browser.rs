//! `cw browser`: create and manage cloud browser sessions or control the
//! managed Chromium browser inside an existing cloud Sandbox
//! (`docs/dev/SANDBOX-BROWSER.md`, #7566).

use std::collections::HashMap;

use super::*;
use codewire_client::browser::{
    BrowserSession, BrowserSessionStatus, CreateBrowserSessionRequest,
    DestroyBrowserSessionRequest, EnvironmentBrowser, EnvironmentBrowserState, GetBrowserRequest,
    GetBrowserSessionRequest, ListBrowserSessionsRequest, MintBrowserConnectUrlRequest,
    StartBrowserRequest, StopBrowserRequest,
};

#[derive(Debug, Args)]
pub(crate) struct BrowserArgs {
    #[command(subcommand)]
    pub(crate) command: BrowserCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum BrowserCommand {
    #[command(about = "Create an ephemeral browser session and print its CDP connect URL")]
    Create(BrowserCreateArgs),
    #[command(
        visible_alias = "list",
        about = "List browser sessions in an organization"
    )]
    Ls(BrowserListArgs),
    #[command(about = "Inspect a browser session by ID")]
    Get(BrowserGetArgs),
    #[command(
        aliases = ["rm", "destroy"],
        about = "Delete a browser session and its underlying Sandbox"
    )]
    Delete(BrowserDeleteArgs),
    #[command(
        about = "Start Chromium inside a running cloud Sandbox and print its CDP connect URL"
    )]
    Start(BrowserStartArgs),
    #[command(about = "Show whether the managed browser is running (never mints a connect URL)")]
    Status(BrowserEnvArgs),
    #[command(
        about = "Mint a fresh short-lived CDP WebSocket connect URL for a browser or Sandbox"
    )]
    Url(BrowserEnvArgs),
    #[command(about = "Stop the managed browser inside a Sandbox")]
    Stop(BrowserEnvArgs),
}

#[derive(Debug, Args)]
pub(crate) struct BrowserEnvArgs {
    #[arg(
        value_name = "ENV_OR_ID",
        help = "Environment name, environment ID, or browser session ID; defaults to the selected environment"
    )]
    pub(crate) environment: Option<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV_OR_ID)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default"
    )]
    pub(crate) org: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
    #[arg(long, help = "Emit machine-readable JSON (alias for --output json)")]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct BrowserStartArgs {
    #[arg(
        value_name = "ENV",
        help = "Environment name or ID; defaults to the selected environment"
    )]
    pub(crate) environment: Option<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default"
    )]
    pub(crate) org: Option<String>,
    #[arg(
        long,
        help = "Run Chromium visibly on the Sandbox desktop (:1) instead of headless"
    )]
    pub(crate) headed: bool,
    #[arg(
        long,
        default_value_t = 0,
        help = "Viewport width in pixels (default 1280)"
    )]
    pub(crate) width: i32,
    #[arg(
        long,
        default_value_t = 0,
        help = "Viewport height in pixels (default 720)"
    )]
    pub(crate) height: i32,
    #[arg(
        long,
        default_value = "",
        value_name = "URI",
        help = "Optional unauthenticated proxy URI (http://, https://, or socks5://)"
    )]
    pub(crate) proxy: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
    #[arg(long, help = "Emit machine-readable JSON (alias for --output json)")]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct BrowserCreateArgs {
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default"
    )]
    pub(crate) org: Option<String>,
    #[arg(
        long,
        help = "Start a headed browser with desktop (:1) instead of headless"
    )]
    pub(crate) headed: bool,
    #[arg(
        long,
        default_value_t = 0,
        help = "Viewport width in pixels (default 1280)"
    )]
    pub(crate) width: i32,
    #[arg(
        long,
        default_value_t = 0,
        help = "Viewport height in pixels (default 720)"
    )]
    pub(crate) height: i32,
    #[arg(
        long,
        default_value_t = 0,
        value_name = "SECONDS",
        help = "Auto-destroy TTL in seconds (default 900; valid 60..=86400)"
    )]
    pub(crate) timeout: i32,
    #[arg(
        long,
        default_value = "",
        value_name = "URI",
        help = "Optional unauthenticated proxy URI (http://, https://, or socks5://)"
    )]
    pub(crate) proxy: String,
    #[arg(
        long = "label",
        value_name = "KEY=VALUE",
        help = "Attach a user metadata label to the browser session (repeatable)"
    )]
    pub(crate) labels: Vec<String>,
    #[arg(
        long,
        default_value = "",
        value_name = "KEY",
        help = "Optional idempotency key for safe retries"
    )]
    pub(crate) idempotency_key: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
    #[arg(long, help = "Emit machine-readable JSON (alias for --output json)")]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct BrowserGetArgs {
    #[arg(value_name = "SESSION_ID", help = "Browser session ID")]
    pub(crate) session_id: String,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default"
    )]
    pub(crate) org: Option<String>,
    #[arg(long, help = "Also mint and include a short-lived CDP connect URL")]
    pub(crate) include_url: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
    #[arg(long, help = "Emit machine-readable JSON (alias for --output json)")]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct BrowserListArgs {
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default"
    )]
    pub(crate) org: Option<String>,
    #[arg(long, help = "Include completed, failed, and timed-out sessions")]
    pub(crate) include_ended: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
    #[arg(long, help = "Emit machine-readable JSON (alias for --output json)")]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct BrowserDeleteArgs {
    #[arg(value_name = "SESSION_ID", help = "Browser session ID")]
    pub(crate) session_id: String,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default"
    )]
    pub(crate) org: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
    #[arg(long, help = "Emit machine-readable JSON (alias for --output json)")]
    pub(crate) json: bool,
}

pub(crate) async fn handle_browser_command(
    globals: &Globals,
    args: BrowserArgs,
) -> anyhow::Result<()> {
    match args.command {
        BrowserCommand::Create(args) => handle_create(globals, args).await,
        BrowserCommand::Ls(args) => handle_list(globals, args).await,
        BrowserCommand::Get(args) => handle_get(globals, args).await,
        BrowserCommand::Delete(args) => handle_delete(globals, args).await,
        BrowserCommand::Start(args) => handle_start(globals, args).await,
        BrowserCommand::Status(args) => handle_status(globals, args).await,
        BrowserCommand::Url(args) => handle_url(globals, args).await,
        BrowserCommand::Stop(args) => handle_stop(globals, args).await,
    }
}

struct CloudBrowserTarget {
    org_id: String,
    environment_id: String,
    client: Box<codewire_client::CodewireClient>,
}

async fn resolve_cloud_browser_target(
    globals: &Globals,
    environment: Option<String>,
    in_environment: Option<String>,
) -> anyhow::Result<CloudBrowserTarget> {
    let selected = flat::select_environment("browser", environment, in_environment, &[])?;
    match resolve_environment_session_target(globals, selected.as_deref()).await? {
        EnvironmentSessionTarget::Platform {
            org_id,
            environment_id,
            client,
            ..
        } => Ok(CloudBrowserTarget {
            org_id,
            environment_id,
            client,
        }),
        _ => anyhow::bail!(
            "`cw browser` currently targets cloud Sandboxes; select a cloud environment or run `cw browser create`"
        ),
    }
}

async fn resolve_platform_client_and_org(
    globals: &Globals,
    org_override: Option<String>,
) -> anyhow::Result<(codewire_client::CodewireClient, String)> {
    let globals = globals.with_org(org_override);
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let platform = resolve_platform(&globals, &paths, &env)?;
    let client = codewire_client(&platform)?;
    if let Some(org_id) = direct_org_id(&platform, globals.org.as_deref()) {
        return Ok((client, org_id));
    }
    let orgs = OrganizationClient::from_client(&platform, client.clone())
        .list_orgs()
        .await
        .context("list organizations")?;
    let org_id = resolve_org_id(&platform, &orgs, globals.org.as_deref())?;
    Ok((client, org_id))
}

async fn handle_create(globals: &Globals, args: BrowserCreateArgs) -> anyhow::Result<()> {
    let labels = parse_label_pairs(&args.labels)?;
    let (client, org_id) = resolve_platform_client_and_org(globals, args.org).await?;
    let response = client
        .create_browser_session(CreateBrowserSessionRequest {
            org_id,
            headless: Some(!args.headed),
            viewport_width: args.width,
            viewport_height: args.height,
            timeout_seconds: args.timeout,
            proxy_server: args.proxy,
            labels: labels.into_iter().collect(),
            idempotency_key: args.idempotency_key,
            ..Default::default()
        })
        .await
        .context("create browser session")?;
    let session = response
        .session
        .as_option()
        .ok_or_else(|| anyhow::anyhow!("server returned no browser session"))?;
    let expires_at = format_timestamp(response.connect_url_expires_at.as_option());

    if args.json || matches!(args.output, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "session": session_json(session),
                "connect_url": response.connect_url,
                "connect_url_expires_at": expires_at,
            }))?
        );
    } else {
        println!("session_id: {}", session.session_id);
        println!("status: {}", session_status_str(session));
        println!("connect_url: {}", response.connect_url);
        if let Some(at) = format_timestamp(session.expires_at.as_option()) {
            println!("expires_at: {at}");
        }
    }
    Ok(())
}

async fn handle_list(globals: &Globals, args: BrowserListArgs) -> anyhow::Result<()> {
    let (client, org_id) = resolve_platform_client_and_org(globals, args.org).await?;
    let response = client
        .list_browser_sessions(ListBrowserSessionsRequest {
            org_id,
            include_ended: args.include_ended,
            ..Default::default()
        })
        .await
        .context("list browser sessions")?;

    if args.json || matches!(args.output, OutputFormat::Json) {
        let items: Vec<_> = response.sessions.iter().map(session_json).collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
    } else if response.sessions.is_empty() {
        println!("no browser sessions");
    } else {
        for session in &response.sessions {
            println!(
                "{}  {}  {}x{}  {}",
                session.session_id,
                session_status_str(session),
                session.viewport_width,
                session.viewport_height,
                if session.headless {
                    "headless"
                } else {
                    "headed"
                }
            );
        }
    }
    Ok(())
}

async fn handle_get(globals: &Globals, args: BrowserGetArgs) -> anyhow::Result<()> {
    let (client, org_id) = resolve_platform_client_and_org(globals, args.org).await?;
    let response = client
        .get_browser_session(GetBrowserSessionRequest {
            org_id,
            session_id: args.session_id,
            include_connect_url: args.include_url,
            ..Default::default()
        })
        .await
        .context("get browser session")?;
    let session = response
        .session
        .as_option()
        .ok_or_else(|| anyhow::anyhow!("server returned no browser session"))?;
    let connect_url = (!response.connect_url.is_empty()).then_some(response.connect_url.as_str());
    let connect_url_expires_at = format_timestamp(response.connect_url_expires_at.as_option());

    if args.json || matches!(args.output, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "session": session_json(session),
                "connect_url": connect_url,
                "connect_url_expires_at": connect_url_expires_at,
            }))?
        );
    } else {
        println!("session_id: {}", session.session_id);
        println!("status: {}", session_status_str(session));
        println!(
            "viewport: {}x{} ({})",
            session.viewport_width,
            session.viewport_height,
            if session.headless {
                "headless"
            } else {
                "headed"
            }
        );
        if let Some(url) = connect_url {
            println!("connect_url: {url}");
        }
    }
    Ok(())
}

async fn handle_delete(globals: &Globals, args: BrowserDeleteArgs) -> anyhow::Result<()> {
    let (client, org_id) = resolve_platform_client_and_org(globals, args.org).await?;
    let response = client
        .destroy_browser_session(DestroyBrowserSessionRequest {
            org_id,
            session_id: args.session_id,
            ..Default::default()
        })
        .await
        .context("delete browser session")?;
    let session = response
        .session
        .as_option()
        .ok_or_else(|| anyhow::anyhow!("server returned no browser session"))?;

    if args.json || matches!(args.output, OutputFormat::Json) {
        println!("{}", serde_json::to_string_pretty(&session_json(session))?);
    } else {
        println!(
            "deleted {} ({})",
            session.session_id,
            session_status_str(session)
        );
    }
    Ok(())
}

async fn handle_start(globals: &Globals, args: BrowserStartArgs) -> anyhow::Result<()> {
    let globals = globals.with_org(args.org);
    let target =
        resolve_cloud_browser_target(&globals, args.environment, args.in_environment).await?;
    let response = target
        .client
        .start_browser(StartBrowserRequest {
            org_id: target.org_id,
            environment_id: target.environment_id,
            headless: Some(!args.headed),
            viewport_width: args.width,
            viewport_height: args.height,
            proxy_server: args.proxy,
            ..Default::default()
        })
        .await
        .context("start sandbox browser")?;

    let browser = response
        .browser
        .as_option()
        .ok_or_else(|| anyhow::anyhow!("server returned no browser details"))?;
    let expires_at = format_timestamp(response.connect_url_expires_at.as_option());

    if args.json || matches!(args.output, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "browser": browser_json(browser),
                "connect_url": response.connect_url,
                "connect_url_expires_at": expires_at,
            }))?
        );
    } else {
        println!("state: {}", browser_state_str(browser));
        if let Some(running) = browser.running.as_option() {
            println!(
                "viewport: {}x{} ({})",
                running.viewport_width,
                running.viewport_height,
                if running.headless {
                    "headless"
                } else {
                    "headed"
                }
            );
        }
        println!("connect_url: {}", response.connect_url);
        if let Some(at) = expires_at {
            println!("connect_url_expires_at: {at}");
        }
    }
    Ok(())
}

async fn handle_status(globals: &Globals, args: BrowserEnvArgs) -> anyhow::Result<()> {
    let globals = globals.with_org(args.org);
    let target =
        resolve_cloud_browser_target(&globals, args.environment, args.in_environment).await?;
    let response = target
        .client
        .get_browser(GetBrowserRequest {
            org_id: target.org_id,
            environment_id: target.environment_id,
            ..Default::default()
        })
        .await
        .context("get sandbox browser status")?;
    let browser = response
        .browser
        .as_option()
        .ok_or_else(|| anyhow::anyhow!("server returned no browser details"))?;

    if args.json || matches!(args.output, OutputFormat::Json) {
        println!("{}", serde_json::to_string_pretty(&browser_json(browser))?);
    } else {
        println!("state: {}", browser_state_str(browser));
        if !browser.unavailable_reason.is_empty() {
            println!("reason: {}", browser.unavailable_reason);
        }
        if let Some(running) = browser.running.as_option() {
            println!(
                "port: {}  mode: {}  viewport: {}x{}",
                running.port,
                if running.headless {
                    "headless"
                } else {
                    "headed"
                },
                running.viewport_width,
                running.viewport_height
            );
            if let Some(at) = format_timestamp(running.started_at.as_option()) {
                println!("started_at: {at}");
            }
        }
    }
    Ok(())
}

async fn handle_url(globals: &Globals, args: BrowserEnvArgs) -> anyhow::Result<()> {
    let globals = globals.with_org(args.org);
    let target =
        resolve_cloud_browser_target(&globals, args.environment, args.in_environment).await?;
    let response = target
        .client
        .mint_browser_connect_url(MintBrowserConnectUrlRequest {
            org_id: target.org_id,
            environment_id: target.environment_id,
            ..Default::default()
        })
        .await
        .context("mint browser connect URL")?;
    let expires_at = format_timestamp(response.expires_at.as_option());

    if args.json || matches!(args.output, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "connect_url": response.connect_url,
                "expires_at": expires_at,
            }))?
        );
    } else {
        println!("{}", response.connect_url);
    }
    Ok(())
}

async fn handle_stop(globals: &Globals, args: BrowserEnvArgs) -> anyhow::Result<()> {
    let globals = globals.with_org(args.org);
    let target =
        resolve_cloud_browser_target(&globals, args.environment, args.in_environment).await?;
    let response = target
        .client
        .stop_browser(StopBrowserRequest {
            org_id: target.org_id,
            environment_id: target.environment_id,
            ..Default::default()
        })
        .await
        .context("stop sandbox browser")?;
    let browser = response
        .browser
        .as_option()
        .ok_or_else(|| anyhow::anyhow!("server returned no browser details"))?;

    if args.json || matches!(args.output, OutputFormat::Json) {
        println!("{}", serde_json::to_string_pretty(&browser_json(browser))?);
    } else {
        println!("state: {}", browser_state_str(browser));
    }
    Ok(())
}

fn parse_label_pairs(raw: &[String]) -> anyhow::Result<HashMap<String, String>> {
    let mut out = HashMap::with_capacity(raw.len());
    for pair in raw {
        let Some((key, value)) = pair.split_once('=') else {
            anyhow::bail!("invalid --label {pair:?}: expected KEY=VALUE");
        };
        if key.is_empty() {
            anyhow::bail!("invalid --label {pair:?}: key must not be empty");
        }
        out.insert(key.to_owned(), value.to_owned());
    }
    Ok(out)
}

fn browser_state_str(browser: &EnvironmentBrowser) -> &'static str {
    match browser.state.as_known() {
        Some(EnvironmentBrowserState::Unavailable) => "unavailable",
        Some(EnvironmentBrowserState::Stopped) => "stopped",
        Some(EnvironmentBrowserState::Starting) => "starting",
        Some(EnvironmentBrowserState::Running) => "running",
        _ => "unknown",
    }
}

fn session_status_str(session: &BrowserSession) -> &'static str {
    match session.status.as_known() {
        Some(BrowserSessionStatus::Created) => "created",
        Some(BrowserSessionStatus::Running) => "running",
        Some(BrowserSessionStatus::Completed) => "completed",
        Some(BrowserSessionStatus::Failed) => "failed",
        Some(BrowserSessionStatus::TimedOut) => "timed_out",
        _ => "unknown",
    }
}

fn format_timestamp(value: Option<&codewire_client::Timestamp>) -> Option<String> {
    let ts = value?;
    crate::time_util::from_unix_timestamp_checked(ts.seconds, u32::try_from(ts.nanos).unwrap_or(0))
        .map(crate::time_util::format_rfc3339_secs)
}

fn browser_json(browser: &EnvironmentBrowser) -> serde_json::Value {
    let running = browser.running.as_option().map(|running| {
        serde_json::json!({
            "port": running.port,
            "headless": running.headless,
            "viewport_width": running.viewport_width,
            "viewport_height": running.viewport_height,
            "started_at": format_timestamp(running.started_at.as_option()),
        })
    });
    serde_json::json!({
        "state": browser_state_str(browser),
        "unavailable_reason": (!browser.unavailable_reason.is_empty()).then_some(&browser.unavailable_reason),
        "running": running,
    })
}

fn session_json(session: &BrowserSession) -> serde_json::Value {
    serde_json::json!({
        "session_id": session.session_id,
        "org_id": session.org_id,
        "status": session_status_str(session),
        "headless": session.headless,
        "viewport_width": session.viewport_width,
        "viewport_height": session.viewport_height,
        "created_at": format_timestamp(session.created_at.as_option()),
        "expires_at": format_timestamp(session.expires_at.as_option()),
        "ended_at": format_timestamp(session.ended_at.as_option()),
        "labels": session.labels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_flat_browser_subcommands_and_aliases() {
        let cli = Cli::try_parse_from([
            "cw",
            "browsers",
            "create",
            "--timeout",
            "300",
            "--label",
            "team=qa",
            "--label",
            "run=1",
            "--idempotency-key",
            "req-1",
            "--json",
        ])
        .expect("parse browsers create");
        match cli.command {
            Command::Browser(BrowserArgs {
                command: BrowserCommand::Create(args),
            }) => {
                assert_eq!(args.timeout, 300);
                assert_eq!(args.idempotency_key, "req-1");
                assert!(args.json);
                let labels = parse_label_pairs(&args.labels).expect("labels");
                assert_eq!(labels.get("team").map(String::as_str), Some("qa"));
                assert_eq!(labels.get("run").map(String::as_str), Some("1"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        for alias in ["ls", "list"] {
            let cli = Cli::try_parse_from(["cw", "browser", alias, "--include-ended"])
                .expect("parse browser ls/list");
            assert!(matches!(
                cli.command,
                Command::Browser(BrowserArgs {
                    command: BrowserCommand::Ls(BrowserListArgs {
                        include_ended: true,
                        ..
                    })
                })
            ));
        }

        for alias in ["delete", "rm", "destroy"] {
            let cli = Cli::try_parse_from(["cw", "browser", alias, "sess-1"])
                .expect("parse browser delete/rm/destroy");
            assert!(matches!(
                cli.command,
                Command::Browser(BrowserArgs {
                    command: BrowserCommand::Delete(BrowserDeleteArgs { ref session_id, .. })
                }) if session_id == "sess-1"
            ));
        }

        let cli = Cli::try_parse_from([
            "cw",
            "browser",
            "start",
            "my-env",
            "--headed",
            "--width",
            "1920",
            "--height",
            "1080",
            "--proxy",
            "http://proxy.internal:8080",
        ])
        .expect("parse browser start");
        match cli.command {
            Command::Browser(BrowserArgs {
                command: BrowserCommand::Start(args),
            }) => {
                assert_eq!(args.environment.as_deref(), Some("my-env"));
                assert!(args.headed);
                assert_eq!(args.width, 1920);
                assert_eq!(args.height, 1080);
                assert_eq!(args.proxy, "http://proxy.internal:8080");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["cw", "browser", "url", "sess-1"]).expect("parse url");
        assert!(matches!(
            cli.command,
            Command::Browser(BrowserArgs {
                command: BrowserCommand::Url(BrowserEnvArgs {
                    environment: Some(ref env),
                    ..
                })
            }) if env == "sess-1"
        ));
    }

    #[test]
    fn parse_label_pairs_rejects_malformed_entries() {
        assert!(parse_label_pairs(&["no-equals".into()]).is_err());
        assert!(parse_label_pairs(&["=empty-key".into()]).is_err());
        assert_eq!(
            parse_label_pairs(&["k=v=extra".into()])
                .unwrap()
                .get("k")
                .map(String::as_str),
            Some("v=extra")
        );
    }
}
