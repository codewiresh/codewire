//! Windows `cw upgrade` and `cw install` handlers.
//! Keeps the same CLI flag surface and verified channel check, while guiding
//! users to the Windows installer (`install.ps1`), WinGet, or Scoop.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};

use crate::public_fetch;

#[path = "update/notice.rs"]
pub(crate) mod notice;

const STATUS_CHECK_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct UpgradeArgs {
    #[command(subcommand)]
    command: Option<UpgradeCommand>,
    #[arg(long)]
    cli: bool,
    #[arg(long, value_name = "DIR", requires = "sha256", conflicts_with_all = ["version", "channel"])]
    from: Option<PathBuf>,
    #[arg(long, value_name = "HEX", requires = "from", conflicts_with_all = ["version", "channel"])]
    sha256: Option<String>,
    #[arg(long, value_name = "vMAJOR.MINOR.PATCH", conflicts_with = "channel")]
    version: Option<String>,
    #[arg(long, value_parser = ["stable"])]
    channel: Option<String>,
    #[command(flatten)]
    selection: SelectionArgs,
}

#[derive(Debug, Subcommand)]
enum UpgradeCommand {
    /// Show the current version and whether a newer stable release exists.
    Status(StatusArgs),
    /// Select a previous version (Unix managed store only).
    Rollback(RollbackArgs),
    #[command(name = "_check", hide = true)]
    Check,
}

#[derive(Debug, Args)]
struct StoreArgs {
    #[arg(long, value_name = "DIR")]
    store: Option<PathBuf>,
    #[arg(short = 'o', long, value_enum, default_value_t = crate::OutputFormat::Text, help = "Output format")]
    output: crate::OutputFormat,
    #[arg(long, help = "Print JSON (alias for --output json)")]
    json: bool,
}

impl StoreArgs {
    fn is_json(&self) -> bool {
        self.json || matches!(self.output, crate::OutputFormat::Json)
    }
}

#[derive(Debug, Args)]
struct StatusArgs {
    #[arg(short, long)]
    verbose: bool,
    #[command(flatten)]
    store: StoreArgs,
}

#[derive(Debug, Args)]
struct SelectionArgs {
    #[arg(long, value_name = "N")]
    expect_generation: Option<u64>,
    #[arg(short, long)]
    verbose: bool,
    #[arg(long)]
    vms: bool,
    #[command(flatten)]
    store: StoreArgs,
}

#[derive(Debug, Args)]
struct RollbackArgs {
    #[arg(long, value_name = "VERSION")]
    to: Option<String>,
    #[command(flatten)]
    selection: SelectionArgs,
}

#[derive(Debug, Args)]
pub(crate) struct InstallArgs {
    #[arg(long, required = true)]
    managed: bool,
    #[arg(long, value_name = "DIR")]
    bin_dir: Option<PathBuf>,
    #[arg(long, value_name = "DIR")]
    store: Option<PathBuf>,
    #[arg(short = 'o', long, value_enum, default_value_t = crate::OutputFormat::Text, help = "Output format")]
    output: crate::OutputFormat,
    #[arg(long, help = "Print JSON (alias for --output json)")]
    json: bool,
    #[arg(short, long)]
    verbose: bool,
}

pub(super) fn upgrade_command() -> &'static str {
    "irm https://codewire.sh/install.ps1 | iex"
}

pub(super) fn newer_release(current: &str, latest: &str) -> bool {
    let parse = |value: &str| -> Option<(u64, u64, u64, bool)> {
        let stripped = value.strip_prefix('v').unwrap_or(value);
        let (core, pre) = match stripped.split_once('-') {
            Some((core, pre)) => (core, !pre.is_empty()),
            None => (stripped, false),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some((major, minor, patch, !pre))
    };
    matches!((parse(current), parse(latest)), (Some(c), Some(l)) if l > c)
}

pub(crate) async fn run(args: UpgradeArgs) -> anyhow::Result<()> {
    match args.command {
        Some(UpgradeCommand::Check) => notice::run_check().await,
        Some(UpgradeCommand::Status(status)) => {
            let latest = public_fetch::stable_release(STATUS_CHECK_DEADLINE)
                .await
                .ok();
            if status.store.is_json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "current_version": crate::cli_version(),
                        "latest_stable": latest,
                        "managed_store": false,
                    }))?
                );
            } else {
                println!("Current version: {}", crate::cli_version());
                match latest {
                    Some(version) => println!("Latest stable:   {version}"),
                    None => println!(
                        "Latest stable:   unavailable (could not reach {})",
                        public_fetch::RELEASE_HOST
                    ),
                }
                println!(
                    "Upgrade on Windows: `irm https://codewire.sh/install.ps1 | iex`, `winget upgrade Codewire.cw`, or `scoop update cw`."
                );
            }
            Ok(())
        }
        Some(UpgradeCommand::Rollback(_)) => {
            anyhow::bail!(
                "managed CLI rollback is not supported on Windows; reinstall a specific version with `install.ps1 -Version vX.Y.Z`"
            )
        }
        None => {
            let latest = public_fetch::stable_release(STATUS_CHECK_DEADLINE)
                .await
                .ok();
            let target = args.version.as_deref().or(latest.as_deref());
            match target {
                Some(version) => anyhow::bail!(
                    "in-place self-upgrade is not supported on Windows (current: {}, available: {version}); upgrade with `irm https://codewire.sh/install.ps1 | iex`, `winget upgrade Codewire.cw`, or `scoop update cw`",
                    crate::cli_version()
                ),
                None => anyhow::bail!(
                    "in-place self-upgrade is not supported on Windows; upgrade with `irm https://codewire.sh/install.ps1 | iex`, `winget upgrade Codewire.cw`, or `scoop update cw`"
                ),
            }
        }
    }
}

pub(crate) fn install(_args: InstallArgs) -> anyhow::Result<()> {
    anyhow::bail!(
        "`cw install --managed` is for Linux and macOS; on Windows install cw with `irm https://codewire.sh/install.ps1 | iex`, `winget install Codewire.cw`, or `scoop install cw`"
    )
}
