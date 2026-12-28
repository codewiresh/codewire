//! `cw upgrade` and `cw install --managed`.
//!
//! A managed installation keeps every admitted cw at an immutable digest path
//! in an ordinary-user store and points one entry, normally `~/.local/bin/cw`,
//! at the selected version. New invocations follow the selection; running
//! processes and the commands they saved keep their original bytes and path.
//! Source resolution is separate from installation. Public sources are always
//! explicit and must pass compiled-key verification before Store admission.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use clap::{Args, Subcommand};
use codewire_cw_release::identity::{CwPayloadIdentity, MAX_IDENTITY_BYTES, Platform};
use codewire_cw_release::store::{
    self, Admission, Candidate, DEFAULT_LOCK_TIMEOUT, EntryState, Status, Store, StoreError,
    VersionRecord,
};
use rustix::fs::{self as rfs, Mode, OFlags};
use serde::Serialize;

use crate::build_record::{embedded, executable_identity, raw_record};
use crate::public_fetch;

pub(crate) mod notice;

/// Identity file beside `cw` in a pinned local release directory; the same
/// schema-2 document the cw image carries as `cw-runtime.json`.
const LOCAL_RELEASE_IDENTITY: &str = "cw-runtime.json";
const LOCAL_RELEASE_EXECUTABLE: &str = "cw";

/// `cw upgrade`: with no flags, ask what to upgrade at a terminal; `--cli`
/// and `--vms` say it for scripts. A source flag implies `--cli`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct UpgradeArgs {
    #[command(subcommand)]
    command: Option<UpgradeCommand>,
    /// Select the newer CLI from the source [default source: the signed stable channel].
    #[arg(long)]
    cli: bool,
    /// Pinned local release directory containing `cw` and `cw-runtime.json`.
    #[arg(long, value_name = "DIR", requires = "sha256", conflicts_with_all = ["version", "channel"])]
    from: Option<PathBuf>,
    /// SHA-256 of the release `cw`; required with --from.
    #[arg(long, value_name = "HEX", requires = "from", conflicts_with_all = ["version", "channel"])]
    sha256: Option<String>,
    /// Explicit signed public release; an intentional downgrade is permitted.
    #[arg(long, value_name = "vMAJOR.MINOR.PATCH", value_parser = release_version, conflicts_with = "channel")]
    version: Option<String>,
    /// Signed public channel; stable refuses installed-version regressions.
    #[arg(long, value_parser = ["stable"])]
    channel: Option<String>,
    #[command(flatten)]
    selection: SelectionArgs,
}

#[derive(Debug, Subcommand)]
enum UpgradeCommand {
    /// Show the managed installation, its selection and retained versions,
    /// and whether a newer stable release exists.
    Status(StatusArgs),
    /// Select the previous, or a named retained, version for new invocations.
    Rollback(RollbackArgs),
    /// The detached newer-release check a command at a terminal starts once
    /// a day ([`notice`]).
    #[command(name = "_check", hide = true)]
    Check,
}

#[derive(Debug, Args)]
struct StoreArgs {
    /// Managed version store [default: the store containing this cw, then
    /// $XDG_DATA_HOME/codewire/cli]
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
    /// Also show each retained version's build identity.
    #[arg(short, long)]
    verbose: bool,
    #[command(flatten)]
    store: StoreArgs,
}

#[derive(Debug, Args)]
struct SelectionArgs {
    /// Refuse unless the selection generation is still N.
    #[arg(long, value_name = "N")]
    expect_generation: Option<u64>,
    /// Also show the selected version's digest, entry, store, generation and
    /// build identity.
    #[arg(short, long)]
    verbose: bool,
    /// Restart the local VMs still running on an older cw onto the selected
    /// cw; the flag is the consent, and a restart ends the work running in
    /// them. Alone, it restarts them without selecting a CLI version.
    #[arg(long)]
    vms: bool,
    #[command(flatten)]
    store: StoreArgs,
}

#[derive(Debug, Args)]
struct RollbackArgs {
    /// Retained version: SHA-256, a unique prefix of 8+ hex digits, or a unique
    /// package version [default: the previous version]
    #[arg(long, value_name = "VERSION")]
    to: Option<String>,
    #[command(flatten)]
    selection: SelectionArgs,
}

/// Where a CLI selection comes from.
#[derive(Debug, PartialEq, Eq)]
enum CliSource {
    Local { directory: PathBuf, sha256: String },
    Public(PublicSource),
}

#[derive(Debug, PartialEq, Eq)]
enum PublicSource {
    Version(String),
    Stable,
}

/// What a bare or flagged `cw upgrade` does.
#[derive(Debug, PartialEq, Eq)]
enum UpgradePlan {
    /// At a terminal with no flags: check, then ask item by item.
    Ask,
    /// Select the CLI, then restart stale VMs only with `vms` consent.
    Cli { source: CliSource, vms: bool },
    /// `--vms` alone: restart stale local VMs; no CLI is fetched or selected.
    Vms,
}

/// Decide from the flags alone, before any effect. `interactive` is a text
/// run with stdin and stderr on a terminal; `local_vms` says whether this
/// platform runs local VMs.
fn upgrade_plan(
    args: &UpgradeArgs,
    interactive: bool,
    local_vms: bool,
) -> anyhow::Result<UpgradePlan> {
    let vms = args.selection.vms;
    anyhow::ensure!(
        !vms || local_vms,
        "--vms restarts local VMs, which this platform does not run"
    );
    anyhow::ensure!(
        !vms || args.selection.store.store.is_none(),
        "--vms restarts the local VMs of your installed cw; it cannot follow an explicit --store"
    );
    let source = match (&args.from, &args.sha256, &args.version, &args.channel) {
        (Some(directory), Some(sha256), None, None) => Some(CliSource::Local {
            directory: directory.clone(),
            sha256: sha256.clone(),
        }),
        (None, None, Some(version), None) => {
            Some(CliSource::Public(PublicSource::Version(version.clone())))
        }
        (None, None, None, Some(channel)) if channel == "stable" => {
            Some(CliSource::Public(PublicSource::Stable))
        }
        (None, None, None, None) => None,
        _ => anyhow::bail!(
            "cw upgrade takes one source: --version vMAJOR.MINOR.PATCH, --channel stable, \
             or --from DIR --sha256 HEX"
        ),
    };
    Ok(match (source, args.cli, vms) {
        // A source names the CLI to select: it implies --cli.
        (Some(source), _, vms) => UpgradePlan::Cli { source, vms },
        (None, true, vms) => UpgradePlan::Cli {
            source: CliSource::Public(PublicSource::Stable),
            vms,
        },
        (None, false, true) => {
            anyhow::ensure!(
                args.selection.expect_generation.is_none() && !args.selection.store.is_json(),
                "--expect-generation and --json describe a CLI selection; `cw upgrade --vms` alone selects none"
            );
            UpgradePlan::Vms
        }
        (None, false, false) if interactive => UpgradePlan::Ask,
        // Scripts keep the stable CLI upgrade; stale VMs are only listed.
        (None, false, false) => UpgradePlan::Cli {
            source: CliSource::Public(PublicSource::Stable),
            vms: false,
        },
    })
}

#[derive(Debug, Args)]
pub(crate) struct InstallArgs {
    /// Install this cw into the managed version store and select it.
    #[arg(long, required = true)]
    managed: bool,
    /// Directory for the managed `cw` entry [default: $XDG_BIN_HOME, then ~/.local/bin]
    #[arg(long, value_name = "DIR")]
    bin_dir: Option<PathBuf>,
    /// Managed version store [default: $XDG_DATA_HOME/codewire/cli]
    #[arg(long, value_name = "DIR")]
    store: Option<PathBuf>,
    #[arg(short = 'o', long, value_enum, default_value_t = crate::OutputFormat::Text, help = "Output format")]
    output: crate::OutputFormat,
    #[arg(long, help = "Print JSON (alias for --output json)")]
    json: bool,
    /// Also show the installed version's digest, entry, store, generation
    /// and build identity.
    #[arg(short, long)]
    verbose: bool,
}

/// What a selection did, for its one-line summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectionKind {
    Install,
    Upgrade,
    Rollback,
}

#[derive(Debug, Serialize)]
struct SelectionReport<'a> {
    /// Words only: the JSON report keeps its fields unchanged.
    #[serde(skip)]
    kind: SelectionKind,
    entry: &'a Path,
    store: &'a Path,
    sha256: &'a str,
    package_version: &'a str,
    published: bool,
    changed: bool,
    generation: u64,
    previous: Option<&'a str>,
    /// Complete identity of a self-installed cw, from its build record and bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<&'a CwPayloadIdentity>,
}

pub(crate) async fn run(args: UpgradeArgs) -> anyhow::Result<()> {
    use std::io::IsTerminal as _;
    let rollback = match args.command {
        Some(UpgradeCommand::Status(status_args)) => return status(status_args).await,
        Some(UpgradeCommand::Check) => return notice::run_check().await,
        Some(UpgradeCommand::Rollback(rollback)) => rollback,
        None => {
            let interactive = !args.selection.store.is_json()
                && io::stdin().is_terminal()
                && io::stderr().is_terminal();
            let local_vms = cfg!(any(target_os = "linux", target_os = "macos"));
            return match upgrade_plan(&args, interactive, local_vms)? {
                UpgradePlan::Vms => restart_local_vms().await,
                UpgradePlan::Cli { source, vms } => select_cli(source, args.selection, vms).await,
                UpgradePlan::Ask => ask_and_upgrade(args.selection).await,
            };
        }
    };
    anyhow::ensure!(
        !rollback.selection.vms || rollback.selection.store.store.is_none(),
        "--vms restarts the local VMs of your installed cw; it cannot follow an explicit --store"
    );
    let store = open_store(rollback.selection.store.store.as_deref())?;
    let selected = store
        .rollback(rollback.to.as_deref(), rollback.selection.expect_generation)
        .map_err(with_hint)?;
    let record = store.verify(&selected.current)?;
    print_selection(
        &store,
        &SelectionReport {
            kind: SelectionKind::Rollback,
            entry: store.entry(),
            store: store.root(),
            sha256: &selected.current,
            package_version: &record.package_version,
            published: false,
            changed: selected.changed,
            generation: selected.generation,
            previous: selected.previous.as_deref(),
            identity: None,
        },
        rollback.selection.store.is_json(),
        rollback.selection.verbose,
    )?;
    hand_off_local_vms(
        &store,
        &selected.current,
        &rollback.selection,
        rollback.selection.vms,
    )
    .await;
    Ok(())
}

/// Select the CLI from `source`; then the selected cw restarts stale local
/// VMs with `vms` consent, or only lists them.
async fn select_cli(source: CliSource, options: SelectionArgs, vms: bool) -> anyhow::Result<()> {
    match source {
        CliSource::Public(source) => {
            let source = match source {
                PublicSource::Version(version) => public_fetch::Selection::Version(version),
                PublicSource::Stable => public_fetch::Selection::Stable,
            };
            public_release(source, options, vms).await
        }
        CliSource::Local { directory, sha256 } => {
            let store = open_store(options.store.store.as_deref())?;
            let candidate = local_release(&directory, &sha256)?;
            let (published, selected) = store
                .publish_and_select(&candidate, options.expect_generation)
                .map_err(with_hint)?;
            print_selection(
                &store,
                &SelectionReport {
                    kind: SelectionKind::Upgrade,
                    entry: store.entry(),
                    store: store.root(),
                    sha256: &published.sha256,
                    package_version: &published.record.package_version,
                    published: published.created,
                    changed: selected.changed,
                    generation: selected.generation,
                    previous: selected.previous.as_deref(),
                    identity: None,
                },
                options.store.is_json(),
                options.verbose,
            )?;
            hand_off_local_vms(&store, &published.sha256, &options, vms).await;
            Ok(())
        }
    }
}

/// `cw upgrade --vms` alone: move the local VMs a previous cw still runs
/// onto this cw. The flag is the consent; nothing is fetched or selected.
async fn restart_local_vms() -> anyhow::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        crate::commands::upgrade_native_environments(true, false).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        anyhow::bail!("--vms restarts local VMs, which this platform does not run")
    }
}

/// Bare `cw upgrade` at a terminal: check the stable channel and the local
/// VMs, then ask about each applicable item; nothing changes until every
/// answer is in, and a cancelled question changes nothing.
async fn ask_and_upgrade(options: SelectionArgs) -> anyhow::Result<()> {
    let host = Platform::host().ok_or(StoreError::UnsupportedHost)?;
    let store = open_store(options.store.store.as_deref())?;
    let (expected, current) = admit_public_selection(&store, options.expect_generation)?;
    let installed = current
        .as_ref()
        .map_or(crate::cli_version(), |record| {
            record.package_version.as_str()
        })
        .to_owned();
    eprintln!("Checking for a newer cw…");
    let fetched = public_fetch::fetch(public_fetch::Selection::Stable, host).await?;
    let newer = current
        .as_ref()
        .is_none_or(|record| record.sha256 != fetched.identity.sha256)
        && codewire_cw_release::release::guard_stable(
            current
                .as_ref()
                .map(|record| (record.package_version.as_str(), record.sha256.as_str())),
            &fetched.identity,
        )
        .is_ok();
    let offered = fetched.identity.package_version.clone();
    let decided = ask_upgrade_items(&installed, newer.then_some(offered.as_str()), &options).await;
    let (select, restart, vms) = match decided {
        Ok((Items::Decided { select, restart }, vms)) => (select, restart, vms),
        Ok((Items::Nothing, vms)) => {
            fetched.cleanup()?;
            eprintln!("cw {} is current.", release_name(&installed));
            vms.report_unchecked();
            return Ok(());
        }
        Ok((Items::Canceled, _)) => {
            fetched.cleanup()?;
            anyhow::bail!("upgrade canceled; nothing changed")
        }
        Err(error) => {
            let cleanup = fetched.cleanup();
            return Err(match cleanup {
                Ok(()) => error,
                Err(_) => error.context("public release scratch cleanup failed; scratch retained"),
            });
        }
    };
    if !select {
        fetched.cleanup()?;
        if restart {
            return restart_local_vms().await;
        }
        // With the CLI unchanged, only VMs on an older cw than this one are
        // stale.
        let vms = if newer && !vms.stale.is_empty() {
            stale_local_vms(false).await
        } else {
            vms
        };
        vms.report_unchecked();
        let stale = vms.stale;
        if !stale.is_empty() {
            eprintln!(
                "cw: local VMs {} run on an older cw; restart them with `cw upgrade --vms`",
                stale.join(", ")
            );
        }
        eprintln!("Nothing changed.");
        return Ok(());
    }
    let operation = commit_public(&store, expected, current.as_ref(), true, &fetched);
    let identity = fetched.identity.clone();
    let cleanup = fetched.cleanup();
    let (published, selected) = match operation {
        Ok(value) => {
            cleanup.context("selection committed, but public release scratch cleanup failed")?;
            value
        }
        Err(error) => {
            if cleanup.is_err() {
                return Err(
                    error.context("public release scratch cleanup failed; scratch retained")
                );
            }
            return Err(error);
        }
    };
    print_selection(
        &store,
        &SelectionReport {
            kind: SelectionKind::Upgrade,
            entry: store.entry(),
            store: store.root(),
            sha256: &published.sha256,
            package_version: &published.record.package_version,
            published: published.created,
            changed: selected.changed,
            generation: selected.generation,
            previous: selected.previous.as_deref(),
            identity: Some(&identity),
        },
        options.store.is_json(),
        options.verbose,
    )?;
    hand_off_local_vms(&store, &published.sha256, &options, restart).await;
    Ok(())
}

/// What `cw upgrade`'s question decided.
#[derive(Debug, PartialEq, Eq)]
enum Items {
    /// The CLI and the local VMs are current: nothing to ask.
    Nothing,
    Decided {
        select: bool,
        restart: bool,
    },
    /// Escape, Ctrl-C or closed input: nothing applies.
    Canceled,
}

/// Offer the applicable items in one checklist: the newer CLI (checked) and
/// the local VMs that would run on an older cw (unchecked, since a restart
/// ends their work). Without a usable terminal it answers as a script would:
/// the CLI alone, VMs only listed afterwards.
async fn ask_upgrade_items(
    installed: &str,
    offered: Option<&str>,
    options: &SelectionArgs,
) -> anyhow::Result<(Items, LocalVms)> {
    use crate::output::{Capabilities, Checklist, ChecklistItem, OutputMode, run_checklist};
    // The hand-off cannot follow an explicit --store, so neither can this.
    let local = if options.store.store.is_none() {
        stale_local_vms(offered.is_some()).await
    } else {
        LocalVms::default()
    };
    let stale = &local.stale;
    let mut items = Vec::new();
    let cli = offered.map(|offered| {
        items.push(ChecklistItem::new(
            format!(
                "Codewire CLI {} → {}",
                release_name(installed),
                release_name(offered)
            ),
            true,
        ));
        items.len() - 1
    });
    let vms = (!stale.is_empty()).then(|| {
        let noun = if stale.len() == 1 { "VM" } else { "VMs" };
        let target = offered.unwrap_or(installed);
        items.push(
            ChecklistItem::new(
                format!(
                    "Restart {} local {noun} onto {}",
                    stale.len(),
                    release_name(target)
                ),
                false,
            )
            .with_detail(format!(
                "ends the work running in them: {}",
                stale.join(", ")
            )),
        );
        items.len() - 1
    });
    if items.is_empty() {
        return Ok((Items::Nothing, local));
    }
    let checklist = Checklist::new("Upgrade Codewire", items);
    let caps = Capabilities::from_process(OutputMode::Text);
    let outcome = tokio::task::spawn_blocking(move || run_checklist(checklist, &caps))
        .await
        .context("ask what to upgrade")??;
    Ok((decide_items(outcome, cli, vms), local))
}

/// The checklist's answer as the items to apply.
fn decide_items(
    outcome: crate::output::ChecklistOutcome,
    cli: Option<usize>,
    vms: Option<usize>,
) -> Items {
    use crate::output::ChecklistOutcome;
    match outcome {
        ChecklistOutcome::Applied(checked) => Items::Decided {
            select: cli.is_some_and(|index| checked.contains(&index)),
            restart: vms.is_some_and(|index| checked.contains(&index)),
        },
        ChecklistOutcome::Canceled => Items::Canceled,
        ChecklistOutcome::Unavailable => Items::Decided {
            select: cli.is_some(),
            restart: false,
        },
    }
}

/// What `cw upgrade` found of the local VMs.
#[derive(Debug, Default)]
struct LocalVms {
    /// Those on an older cw than the one the upgrade leaves selected.
    stale: Vec<String>,
    /// Why they could not be checked. The CLI upgrade goes on regardless
    /// (#3548); the selected cw's hand-off reports it after a selection.
    unchecked: Option<String>,
}

impl LocalVms {
    /// Say why the local VMs were not checked, where no hand-off will.
    fn report_unchecked(&self) {
        if let Some(reason) = &self.unchecked {
            eprintln!("cw: local VMs were not checked: {reason}");
        }
    }
}

/// The local VMs that run on an older cw than the one this upgrade leaves
/// selected. Starts nothing, and never fails the CLI upgrade: the local VM
/// supervisor may be one this cw cannot use (#3548).
async fn stale_local_vms(cli_changes: bool) -> LocalVms {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        match crate::commands::local_vms_on_an_older_cw(cli_changes).await {
            Ok(stale) => LocalVms {
                stale,
                unchecked: None,
            },
            Err(error) => LocalVms {
                stale: Vec::new(),
                unchecked: Some(format!("{error:#}")),
            },
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = cli_changes;
        LocalVms::default()
    }
}

fn release_version(value: &str) -> Result<String, String> {
    if codewire_cw_release::release::valid_release_tag(value) {
        Ok(value.to_owned())
    } else {
        Err("version must be a bounded vMAJOR.MINOR.PATCH release tag".into())
    }
}

async fn public_release(
    source: public_fetch::Selection,
    options: SelectionArgs,
    vms: bool,
) -> anyhow::Result<()> {
    let host = Platform::host().ok_or(StoreError::UnsupportedHost)?;
    let stable = matches!(source, public_fetch::Selection::Stable);
    let store = open_store(options.store.store.as_deref())?;
    let (expected, current) = admit_public_selection(&store, options.expect_generation)?;
    let fetched = public_fetch::fetch(source, host).await?;
    let identity = fetched.identity.clone();
    let operation = commit_public(&store, expected, current.as_ref(), stable, &fetched);
    let cleanup = fetched.cleanup();
    let (published, selected) = match operation {
        Ok(value) => {
            cleanup.context("selection committed, but public release scratch cleanup failed")?;
            value
        }
        Err(error) => {
            if cleanup.is_err() {
                return Err(
                    error.context("public release scratch cleanup failed; scratch retained")
                );
            }
            return Err(error);
        }
    };
    print_selection(
        &store,
        &SelectionReport {
            kind: SelectionKind::Upgrade,
            entry: store.entry(),
            store: store.root(),
            sha256: &published.sha256,
            package_version: &published.record.package_version,
            published: published.created,
            changed: selected.changed,
            generation: selected.generation,
            previous: selected.previous.as_deref(),
            identity: Some(&identity),
        },
        options.store.is_json(),
        options.verbose,
    )?;
    hand_off_local_vms(&store, &published.sha256, &options, vms).await;
    Ok(())
}

/// After a selection, let the selected cw restart the local VMs still
/// running on the previous one: it runs that version's own `env --local
/// upgrade --after-update`, since this cw's code may be the older. That argv
/// is the hand-off protocol every cw since #2870 accepts, including those
/// without `cw upgrade`, so a rollback to one still restarts its VMs; later
/// cw keep it as a hidden route (`commands/flat.rs`). With `restart` the
/// consent passes as `--yes`. Without it the hand-off must not ask again:
/// its stdin is not a terminal, so every version only lists the VMs and the
/// repair. A version without the hand-off is asked silently first and
/// skipped. A downgrade first hands the state root back while this cw's
/// supervisor runs no VM: an older cw may refuse its newer protocol, and only
/// this cw can retire it (#3186). Never for an explicit --store, which the
/// user's `cw` may not resolve to. It never fails the update, which has
/// already succeeded.
async fn hand_off_local_vms(store: &Store, sha256: &str, options: &SelectionArgs, restart: bool) {
    use std::process::Stdio;
    if !cfg!(any(target_os = "linux", target_os = "macos")) || options.store.store.is_some() {
        return;
    }
    let Ok(record) = store.verify(sha256) else {
        return;
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let handover = if older_than_this_cw(&record.package_version) {
        Some(crate::commands::hand_root_to_older_cw().await)
    } else {
        None
    };
    let executable = store.version_executable(sha256);
    let supported = crate::process::command(&executable, &[])
        .args(["env", "--local", "upgrade", "--help"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !supported {
        // An older cw, from before #2870: it refuses this cw's local VM
        // supervisor and cannot retire it, so hand the root back now.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        match &handover {
            Some(handover) => {
                crate::commands::report_older_cw_handover(&record.package_version, handover);
            }
            None => {
                crate::commands::release_local_vms_for_older_cw(&record.package_version).await;
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = record;
        return;
    }
    let mut command = crate::process::command(&executable, &[]);
    command.args(["env", "--local", "upgrade", "--after-update"]);
    if restart {
        command.arg("--yes");
    } else {
        command.stdin(Stdio::null());
    }
    if options.store.is_json() {
        // stdout carries the JSON report alone.
        match std::os::fd::AsFd::as_fd(&io::stderr()).try_clone_to_owned() {
            Ok(stderr) => {
                command.stdout(Stdio::from(stderr));
            }
            Err(_) => return,
        }
    }
    if !command.status().is_ok_and(|status| status.success()) {
        // An older cw that could not take the root over says why; what kept
        // it is this cw's busy supervisor, never a previous cw's VMs.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(handover) = &handover {
            crate::commands::report_older_cw_handover(&record.package_version, handover);
            return;
        }
        eprintln!("cw: restart local VMs still on the previous cw with `cw upgrade --vms`");
    }
}

/// Whether release `version` is older than this cw: a downgrade or a
/// rollback. An unparseable version (a development build) is not.
fn older_than_this_cw(version: &str) -> bool {
    codewire_cw_release::release::compare_versions(version, crate::cli_version())
        == Some(std::cmp::Ordering::Less)
}

/// Whether this cw is the version its store selects now. The hand-off acts
/// only then, so a later update or rollback is never undone by an older one.
pub(crate) fn this_cw_is_selected() -> bool {
    let Ok(executable) = std::env::current_exe().and_then(fs::canonicalize) else {
        return false;
    };
    let Some(store) =
        Store::locate(&executable).and_then(|root| Store::open(&root, DEFAULT_LOCK_TIMEOUT).ok())
    else {
        return false;
    };
    store.status().is_ok_and(|status| {
        status
            .current
            .is_some_and(|current| store.version_executable(&current) == executable)
    })
}

fn admit_public_selection(
    store: &Store,
    requested: Option<u64>,
) -> anyhow::Result<(u64, Option<VersionRecord>)> {
    let status = store.status()?;
    anyhow::ensure!(
        status.consistent && status.pending.is_none(),
        "public update refuses an uncertain or inconsistent Store selection; observe cw upgrade status and resolve the owning operation first"
    );
    let expected = requested.unwrap_or(status.generation);
    anyhow::ensure!(
        expected == status.generation,
        "managed cw selection generation changed before public fetch"
    );
    let current = status
        .current
        .as_deref()
        .map(|digest| store.verify(digest))
        .transpose()?;
    Ok((expected, current))
}

pub(crate) fn commit_public(
    store: &Store,
    expected: u64,
    current: Option<&VersionRecord>,
    stable: bool,
    fetched: &public_fetch::FetchedRelease,
) -> anyhow::Result<(store::Published, store::Selected)> {
    if stable {
        codewire_cw_release::release::guard_stable(
            current.map(|record| (record.package_version.as_str(), record.sha256.as_str())),
            &fetched.identity,
        )?;
    }
    store
        .publish_and_select(fetched.candidate(), Some(expected))
        .map_err(with_hint)
}

pub(crate) fn install(args: InstallArgs) -> anyhow::Result<()> {
    // The complete identity comes from this cw's build record and its exact
    // running bytes, before any store or entry change.
    let host = Platform::host().ok_or(StoreError::UnsupportedHost)?;
    let executable = running_executable()?;
    let identity = executable_identity(&embedded()?, raw_record()?, &executable, host)
        .context("admit this cw for managed installation")?;
    install_identified(args, executable, &identity)
}

fn install_identified(
    args: InstallArgs,
    executable: PathBuf,
    identity: &CwPayloadIdentity,
) -> anyhow::Result<()> {
    debug_assert!(args.managed);
    let root = match args.store {
        Some(root) => absolute(root)?,
        None => default_store_root()?,
    };
    let bin_dir = match args.bin_dir {
        Some(directory) => absolute(directory)?,
        None => default_bin_dir()?,
    };
    refuse_contradiction(&root, identity)?;
    fs::create_dir_all(&bin_dir)
        .with_context(|| format!("create managed entry directory {}", bin_dir.display()))?;
    let candidate = Candidate {
        executable,
        admission: Admission::SelfInstall {
            package_version: identity.package_version.clone(),
        },
    };
    let installed = store::install(&root, &bin_dir.join("cw"), &candidate, DEFAULT_LOCK_TIMEOUT)
        .map_err(with_hint)?;
    anyhow::ensure!(
        installed.published.sha256 == identity.sha256,
        "the running cw changed while it was installed: stored {} instead of {}; select the \
         intended version with `cw upgrade rollback`",
        installed.published.sha256,
        identity.sha256
    );
    consistent(&installed.published.record, identity)?;
    print_selection(
        &installed.store,
        &SelectionReport {
            kind: SelectionKind::Install,
            entry: installed.store.entry(),
            store: installed.store.root(),
            sha256: &installed.published.sha256,
            package_version: &installed.published.record.package_version,
            published: installed.published.created,
            changed: installed.selected.changed,
            generation: installed.selected.generation,
            previous: installed.selected.previous.as_deref(),
            identity: Some(identity),
        },
        args.json || matches!(args.output, crate::OutputFormat::Json),
        args.verbose,
    )
}

/// Refuse before any change when the store already holds these bytes under
/// a different identity.
fn refuse_contradiction(root: &Path, identity: &CwPayloadIdentity) -> anyhow::Result<()> {
    let store = match Store::open(root, DEFAULT_LOCK_TIMEOUT) {
        Ok(store) => store,
        Err(StoreError::NotAStore { .. }) => return Ok(()),
        Err(StoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(());
        }
        Err(error) => {
            return Err(error).with_context(|| format!("open managed cw store {}", root.display()));
        }
    };
    match store.verify(&identity.sha256) {
        Ok(record) => consistent(&record, identity),
        Err(StoreError::UnknownVersion(_)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn consistent(record: &VersionRecord, identity: &CwPayloadIdentity) -> anyhow::Result<()> {
    let agrees = record.sha256 == identity.sha256
        && record.size == identity.size
        && record.package_version == identity.package_version
        && record
            .payload
            .as_ref()
            .is_none_or(|payload| payload == identity);
    anyhow::ensure!(
        agrees,
        "stored cw version {} records an identity that contradicts this cw's build record",
        identity.sha256
    );
    Ok(())
}

async fn status(args: StatusArgs) -> anyhow::Result<()> {
    let store = open_store(args.store.store.as_deref())?;
    let status = store.status()?;
    if args.store.is_json() {
        println!("{}", serde_json::to_string_pretty(&status)?);
        return Ok(());
    }
    let builds = args.verbose.then(|| {
        status
            .versions
            .iter()
            .map(|version| {
                (
                    version.sha256.clone(),
                    version_build(&store, &version.sha256),
                )
            })
            .collect()
    });
    let style =
        crate::output::Capabilities::from_process(crate::output::OutputMode::Text).stdout_style();
    print!("{}", render_status(&status, builds.as_ref(), style));
    let latest = if notice::check_off(|name| std::env::var_os(name)) {
        None
    } else {
        // Named before the wait, which can last until the deadline.
        if io::IsTerminal::is_terminal(&io::stderr()) {
            eprintln!(
                "Asking {} for the newest stable release…",
                public_fetch::RELEASE_HOST
            );
        }
        Some(public_fetch::stable_release(STATUS_CHECK_DEADLINE).await)
    };
    print!(
        "{}",
        render_latest(current_version(&status).as_deref(), latest)
    );
    Ok(())
}

/// A retained version's build line, as `cw upgrade -v` shows it: its
/// verified build identity, or why it can't be shown.
fn version_build(store: &Store, sha256: &str) -> String {
    match store.verify(sha256) {
        Ok(VersionRecord {
            payload: Some(build),
            ..
        }) => format!(
            "{}, source {} (tree {}), {}",
            build.target, build.source_revision, build.source_tree_sha256, build.rustc
        ),
        Ok(_) => "not recorded".to_owned(),
        Err(error) => format!("unverified: {error:#}"),
    }
}

/// How long `cw upgrade status` waits to learn the newest stable release.
const STATUS_CHECK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// The selected version's release name, when the store records it.
fn current_version(status: &Status) -> Option<String> {
    let current = status.current.as_ref()?;
    status
        .versions
        .iter()
        .find(|version| &version.sha256 == current)
        .and_then(|version| version.package_version.as_deref())
        .map(release_name)
}

/// Whether `latest` is a newer release than `current` (#4479).
fn newer_release(current: &str, latest: &str) -> bool {
    codewire_cw_release::release::compare_versions(latest, current)
        == Some(std::cmp::Ordering::Greater)
}

/// The status's last line: the newest stable release, or why it is unknown.
/// `None` when the check is turned off.
fn render_latest(current: Option<&str>, latest: Option<anyhow::Result<String>>) -> String {
    use std::cmp::Ordering;
    let line = match latest {
        None => "not checked (CW_NO_UPDATE_CHECK or CI is set)".to_owned(),
        Some(Err(error)) => format!("unknown: {error:#}"),
        Some(Ok(latest)) => match current.map(|current| {
            (
                current,
                codewire_cw_release::release::compare_versions(&latest, current),
            )
        }) {
            Some((_, Some(Ordering::Greater))) => {
                format!("a newer release, {latest}, is available: run `cw upgrade`")
            }
            Some((_, Some(Ordering::Equal))) => format!("{latest}, the selected version"),
            Some((current, Some(Ordering::Less))) => {
                format!("{latest}; the selected {current} is newer")
            }
            // No selection, or versions that can't be compared.
            Some((_, None)) | None => latest,
        },
    };
    format!("  latest:     {line}\n")
}

/// With `builds`, each retained version is followed by its build line. The
/// heading is bold at a terminal (#4578); the field lines stay plain for
/// whoever reads them.
fn render_status(
    status: &Status,
    builds: Option<&std::collections::BTreeMap<String, String>>,
    style: crate::output::Style,
) -> String {
    let mut text = String::new();
    let _ = writeln!(
        text,
        "{}",
        style.paint(crate::output::Role::Strong, "Managed cw installation")
    );
    let _ = writeln!(text, "  entry:      {}", status.entry.display());
    let _ = writeln!(text, "  store:      {}", status.root.display());
    let _ = writeln!(text, "  platform:   {}", status.platform);
    let _ = writeln!(text, "  generation: {}", status.generation);
    let describe = |sha256: &Option<String>| match sha256 {
        Some(sha256) => {
            let version = status
                .versions
                .iter()
                .find(|version| &version.sha256 == sha256)
                .and_then(|version| version.package_version.as_deref())
                .unwrap_or("unrecorded");
            format!("{version} ({sha256})")
        }
        None => "none".into(),
    };
    let _ = writeln!(text, "  current:    {}", describe(&status.current));
    let _ = writeln!(text, "  previous:   {}", describe(&status.previous));
    if let Some(pending) = &status.pending {
        let _ = writeln!(
            text,
            "  pending:    interrupted selection of {}; the next upgrade or rollback resolves it from the entry",
            pending.to
        );
    } else if !status.consistent {
        let entry = match &status.entry_state {
            EntryState::Absent => "missing".to_owned(),
            EntryState::Managed { sha256 } => format!("version {sha256}"),
            EntryState::ForeignLink { target } => format!("a link to {}", target.display()),
            EntryState::Unmanaged { kind } => format!("an unmanaged {kind}"),
        };
        let _ = writeln!(
            text,
            "  warning:    the entry is {entry}, not the recorded selection; updates are refused \
             until it is restored"
        );
    }
    let _ = writeln!(text, "  retained:   {} version(s)", status.versions.len());
    for version in &status.versions {
        let marker = if status.current.as_ref() == Some(&version.sha256) {
            '*'
        } else {
            ' '
        };
        let origin = match version.origin {
            Some(store::Origin::PinnedRelease) => "pinned release",
            Some(store::Origin::SelfInstall) => "self-install",
            None => "unreadable identity",
        };
        let _ = writeln!(
            text,
            "  {marker} {} {} ({origin})",
            version.sha256,
            version.package_version.as_deref().unwrap_or("-")
        );
        if let Some(build) = builds.and_then(|builds| builds.get(&version.sha256)) {
            text.push_str(&format!("      build: {build}\n"));
        }
    }
    text
}

fn print_selection(
    store: &Store,
    report: &SelectionReport<'_>,
    json: bool,
    verbose: bool,
) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    // The version the selection replaced, by its release name.
    let previous = report.previous.map(|sha256| {
        store
            .verify(sha256)
            .ok()
            .map(|record| release_name(&record.package_version))
    });
    if let (SelectionKind::Upgrade, true, Some(Some(from))) =
        (report.kind, report.changed, previous.as_ref())
    {
        let to = release_name(report.package_version);
        if plays_wire(from, &to) {
            let caps = crate::output::Capabilities::from_process(crate::output::OutputMode::Text);
            crate::output::play_upgrade_wire(&caps, from, &to);
        }
    }
    print!(
        "{}",
        render_selection(report, previous.as_ref().map(Option::as_deref))
    );
    if verbose {
        print!("{}", render_selection_details(report));
    }
    Ok(())
}

/// Whether an upgrade from `from` to `to` plays the wire: only to a newer
/// release, never to an equal, older or incomparable one.
fn plays_wire(from: &str, to: &str) -> bool {
    codewire_cw_release::release::compare_versions(to, from) == Some(std::cmp::Ordering::Greater)
}

/// The default report of a selection: what changed, by release name, and how
/// to go back. Digests, paths and build identity are `--verbose` details.
fn render_selection(report: &SelectionReport<'_>, previous: Option<Option<&str>>) -> String {
    let version = release_name(report.package_version);
    if !report.changed {
        return format!("cw {version} is current.\n");
    }
    let mut text = match report.kind {
        SelectionKind::Install => format!("Installed cw {version}.\n"),
        SelectionKind::Rollback => format!("Rolled back cw to {version}.\n"),
        SelectionKind::Upgrade => {
            if previous
                .flatten()
                .is_some_and(|previous| downgrade(&version, previous))
            {
                format!("Downgraded cw to {version}.\n")
            } else {
                format!("Upgraded cw to {version}.\n")
            }
        }
    };
    if let Some(previous) = previous {
        // The selected cw runs the next command, in its own grammar.
        let rollback = rollback_command(report.package_version);
        let _ = match previous {
            Some(previous) => writeln!(
                text,
                "Running cw processes keep {previous} until they exit. To go back: {rollback}"
            ),
            None => writeln!(
                text,
                "Running cw processes keep their version until they exit. To go back: {rollback}"
            ),
        };
    }
    text
}

/// Whether selecting `version` over `previous` goes back to an older cw.
fn downgrade(version: &str, previous: &str) -> bool {
    codewire_cw_release::release::compare_versions(version, previous)
        == Some(std::cmp::Ordering::Less)
}

/// `--verbose`: the selection's exact digest, entry, store and generation,
/// and the build identity of a cw fetched or installed by this command.
fn render_selection_details(report: &SelectionReport<'_>) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "  sha256:     {}", report.sha256);
    let _ = writeln!(text, "  entry:      {}", report.entry.display());
    let _ = writeln!(text, "  store:      {}", report.store.display());
    let _ = writeln!(text, "  generation: {}", report.generation);
    if let Some(identity) = report.identity {
        let _ = writeln!(
            text,
            "  build:      {}, source {} (tree {}), {}",
            identity.target, identity.source_revision, identity.source_tree_sha256, identity.rustc
        );
    }
    if let Some(previous) = report.previous {
        let _ = writeln!(text, "  previous:   {previous} (retained)");
    }
    text
}

/// A version as a release name, with exactly one leading "v": store records
/// and release identities carry it, a development build's version may not.
pub(crate) fn release_name(version: &str) -> String {
    format!("v{}", version.strip_prefix('v').unwrap_or(version))
}

/// The rollback command as cw `version` spells it: a release before the flat
/// grammar (v0.4.0) has `cw update`. A development build is this grammar's.
pub(crate) fn rollback_command(version: &str) -> &'static str {
    if codewire_cw_release::release::valid_release_tag(version)
        && codewire_cw_release::release::compare_versions(version, "v0.4.0")
            == Some(std::cmp::Ordering::Less)
    {
        "cw update rollback"
    } else {
        "cw upgrade rollback"
    }
}

/// Read a pinned local release: `cw` plus its schema-2 identity. The digest
/// pin is supplied separately by the caller and must match both.
fn local_release(directory: &Path, sha256: &str) -> anyhow::Result<Candidate> {
    let identity_path = directory.join(LOCAL_RELEASE_IDENTITY);
    let fd = rfs::open(
        &identity_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("open release identity {}", identity_path.display()))?;
    let mut file = fs::File::from(fd);
    let before = file
        .metadata()
        .with_context(|| format!("inspect release identity {}", identity_path.display()))?;
    anyhow::ensure!(
        before.is_file() && before.len() <= MAX_IDENTITY_BYTES as u64,
        "release identity must be a bounded regular file: {}",
        identity_path.display()
    );
    let mut bytes = Vec::new();
    io::Read::read_to_end(
        &mut io::Read::take(&mut file, MAX_IDENTITY_BYTES as u64 + 1),
        &mut bytes,
    )
    .with_context(|| format!("read release identity {}", identity_path.display()))?;
    let after = file
        .metadata()
        .with_context(|| format!("recheck release identity {}", identity_path.display()))?;
    anyhow::ensure!(
        (
            before.dev(),
            before.ino(),
            before.mode(),
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec()
        ) == (
            after.dev(),
            after.ino(),
            after.mode(),
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec()
        ) && bytes.len() as u64 == before.len(),
        "release identity changed while it was read: {}",
        identity_path.display()
    );
    let identity = CwPayloadIdentity::decode(&bytes)
        .with_context(|| format!("admit release identity {}", identity_path.display()))?;
    Ok(Candidate {
        executable: directory.join(LOCAL_RELEASE_EXECUTABLE),
        admission: Admission::Pinned {
            identity,
            sha256: sha256.to_owned(),
        },
    })
}

fn open_store(explicit: Option<&Path>) -> anyhow::Result<Store> {
    if let Some(root) = explicit {
        return Store::open(root, DEFAULT_LOCK_TIMEOUT)
            .with_context(|| format!("open managed cw store {}", root.display()));
    }
    let executable = std::env::current_exe().and_then(fs::canonicalize).ok();
    open_running_store(executable.as_deref(), default_store_root)
}

/// The store of the running cw at `executable`: the one it runs from, else
/// the default one. A cw installed by Nix is refused before any store is
/// looked for, so nothing changes.
fn open_running_store(
    executable: Option<&Path>,
    default_root: impl FnOnce() -> anyhow::Result<PathBuf>,
) -> anyhow::Result<Store> {
    if let Some(root) = executable.and_then(Store::locate) {
        return Store::open(&root, DEFAULT_LOCK_TIMEOUT)
            .with_context(|| format!("open managed cw store {}", root.display()));
    }
    if let Some(executable) = executable.filter(|path| installed_by_nix(path)) {
        return Err(nix_installed(executable));
    }
    let root = default_root()?;
    match Store::open(&root, DEFAULT_LOCK_TIMEOUT) {
        Ok(store) => Ok(store),
        Err(StoreError::NotAStore { .. }) => Err(unmanaged(executable, &root)),
        Err(StoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Err(unmanaged(executable, &root))
        }
        Err(error) => {
            Err(error).with_context(|| format!("open managed cw store {}", root.display()))
        }
    }
}

/// The command that updates a profile install of the flake
/// (docs/dev/CLI-NIX-INSTALL.md); `codewire` is the element name Nix gives
/// github:codewiresh/codewire.
pub(crate) const NIX_UPGRADE: &str = "nix profile upgrade codewire";

/// Whether the canonical `executable` is in the Nix store. Nix installs a
/// package's files read-only there, and only Nix replaces them.
fn installed_by_nix(executable: &Path) -> bool {
    executable.starts_with("/nix/store")
}

/// The command that updates this cw: Nix's for a cw installed by Nix,
/// `cw upgrade` for any other.
pub(crate) fn upgrade_command() -> &'static str {
    let by_nix = std::env::current_exe()
        .and_then(fs::canonicalize)
        .is_ok_and(|path| installed_by_nix(&path));
    if by_nix { NIX_UPGRADE } else { "cw upgrade" }
}

fn nix_installed(executable: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "this cw ({}) is installed by Nix and can't replace itself. Update it with Nix: \
         `{NIX_UPGRADE}` for a profile install, or update the flake input that names \
         github:codewiresh/codewire in your NixOS or Home Manager configuration. Local VMs left \
         on an older cw restart with `cw upgrade --vms`.",
        executable.display()
    )
}

fn unmanaged(executable: Option<&Path>, root: &Path) -> anyhow::Error {
    let running = executable.map_or_else(String::new, |path| format!(" ({})", path.display()));
    anyhow::anyhow!(
        "this cw{running} is not a managed installation and no managed store exists at {}; \
         reinstall with `curl -fsSL https://codewire.sh/install.sh | sh`, which installs a \
         managed cw, or use `make cli-install` from an authorized source checkout. An existing \
         regular-file cw is never replaced automatically.",
        root.display()
    )
}

fn with_hint(error: StoreError) -> anyhow::Error {
    if let StoreError::Unsafe { path, reason } = &error
        && reason.contains("writable by")
    {
        let chmod = if *reason == "writable by a shared or unverified group" {
            "chmod g-w"
        } else if *reason == "writable by others" {
            "chmod o-w"
        } else {
            "chmod go-w"
        };
        return anyhow::anyhow!(
            "couldn't change the installed cw: {error}. Run `{chmod} {}` or choose another \
             directory with `--bin-dir`.",
            path.display()
        );
    }
    let hint = match &error {
        StoreError::UnmanagedEntry { .. } => Some(
            "Stop processes that use it and move it aside yourself, or keep the previous \
             overwrite behavior with `make -C apps/cli install-user-unmanaged`.",
        ),
        StoreError::NotWritable { .. } => Some(
            "System locations need their owner; install for this user with the default \
             --bin-dir instead.",
        ),
        StoreError::ExternallyChanged { .. } => Some(
            "Restore the entry to the selected version shown by `cw upgrade status`, or remove \
             it if nothing uses it, before updating.",
        ),
        _ => None,
    };
    match hint {
        Some(hint) => anyhow::anyhow!("couldn't change the installed cw: {error}. {hint}"),
        None => error.into(),
    }
}

/// The exact bytes of the running executable: on Linux the open image itself,
/// even if its path has since been replaced.
fn running_executable() -> anyhow::Result<PathBuf> {
    if cfg!(target_os = "linux") {
        Ok(PathBuf::from("/proc/self/exe"))
    } else {
        std::env::current_exe().context("resolve the running cw executable")
    }
}

fn absolute(path: PathBuf) -> anyhow::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(std::env::current_dir()
            .context("resolve the current directory")?
            .join(path))
    }
}

fn env_directory(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn home() -> anyhow::Result<PathBuf> {
    env_directory("HOME").context("HOME must be an absolute path to locate the managed cw store")
}

fn default_store_root() -> anyhow::Result<PathBuf> {
    let data = match env_directory("XDG_DATA_HOME") {
        Some(data) => data,
        None => home()?.join(".local/share"),
    };
    Ok(data.join("codewire/cli"))
}

fn default_bin_dir() -> anyhow::Result<PathBuf> {
    match env_directory("XDG_BIN_HOME") {
        Some(bin) => Ok(bin),
        None => Ok(home()?.join(".local/bin")),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// A cw in the Nix store is refused before any store is looked for, so
    /// neither a store nor an entry can change, and the refusal names the Nix
    /// command (#5399).
    #[test]
    fn a_cw_installed_by_nix_is_refused_before_any_store_is_opened() {
        let executable = Path::new("/nix/store/7vdwzz1jqvbgygc6i2zpjzplin957cs4-cw-0.4.24/bin/cw");
        let error = open_running_store(Some(executable), || {
            panic!("the default store was looked for")
        })
        .expect_err("a cw installed by Nix is refused");
        let message = error.to_string();
        assert!(
            message.contains(&executable.display().to_string()),
            "{message}"
        );
        assert!(
            message.contains("installed by Nix and can't replace itself"),
            "{message}"
        );
        assert!(
            message.contains("`nix profile upgrade codewire`"),
            "{message}"
        );
        assert!(message.contains("`cw upgrade --vms`"), "{message}");
    }

    #[test]
    fn only_the_nix_store_counts_as_installed_by_nix() {
        assert!(installed_by_nix(Path::new(
            "/nix/store/abc-cw-0.4.24/bin/cw"
        )));
        assert!(!installed_by_nix(Path::new("/nix/storefront/cw")));
        assert!(!installed_by_nix(Path::new("/usr/local/bin/cw")));
        assert!(!installed_by_nix(Path::new(
            "/home/user/.local/share/codewire/cli/versions/abc/cw"
        )));
    }

    /// Any other cw outside a store still falls back to the default store.
    #[test]
    fn a_cw_outside_the_nix_store_looks_for_the_default_store() {
        let scratch = tempfile::tempdir().unwrap();
        let missing = scratch.path().join("codewire/cli");
        let error = open_running_store(Some(Path::new("/usr/local/bin/cw")), || Ok(missing))
            .expect_err("no store exists");
        assert!(
            error.to_string().contains("is not a managed installation"),
            "{error}"
        );
    }

    /// The wire plays only for a newer release (#4586 review).
    #[test]
    fn the_wire_plays_only_to_a_newer_release() {
        assert!(plays_wire("v0.4.18", "v0.4.19"));
        assert!(!plays_wire("v0.4.19", "v0.4.19"), "the same release");
        assert!(!plays_wire("v0.4.19", "v0.4.18"), "an older release");
        assert!(
            !plays_wire("v0.4.19", "unrecorded"),
            "versions that can't be compared"
        );
    }
    use crate::build_record::tests::{decoded, executable, framed, host, host_target, json, write};
    use crate::{Cli, Command};

    /// Immutable Store versions are 0555; make them writable before the
    /// temporary directory is removed so no test leaves an undeletable tree.
    struct Scratch(tempfile::TempDir);

    impl Scratch {
        fn path(&self) -> &Path {
            self.0.path()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            make_removable(self.0.path());
        }
    }

    fn tempdir() -> Scratch {
        Scratch(tempfile::tempdir().unwrap())
    }

    fn make_removable(path: &Path) {
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return;
        };
        if metadata.is_dir() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    make_removable(&entry.path());
                }
            }
        }
    }

    fn parse(arguments: &[&str]) -> Result<Command, clap::Error> {
        Cli::try_parse_from(arguments).map(|cli| cli.command)
    }

    #[test]
    fn upgrade_and_install_grammar() {
        let sha256 = "a".repeat(64);
        assert!(matches!(
            parse(&["cw", "upgrade"]),
            Ok(Command::Upgrade(UpgradeArgs {
                command: None,
                from: None,
                ..
            }))
        ));
        assert!(matches!(
            parse(&["cw", "upgrade", "status", "--json"]),
            Ok(Command::Upgrade(UpgradeArgs {
                command: Some(UpgradeCommand::Status(StatusArgs {
                    store: StoreArgs { json: true, .. },
                    ..
                })),
                ..
            }))
        ));
        let Ok(Command::Upgrade(UpgradeArgs {
            command: Some(UpgradeCommand::Rollback(rollback)),
            ..
        })) = parse(&[
            "cw",
            "upgrade",
            "rollback",
            "--to",
            "1.2.3",
            "--expect-generation",
            "4",
        ])
        else {
            panic!("rollback");
        };
        assert_eq!(rollback.to.as_deref(), Some("1.2.3"));
        assert_eq!(rollback.selection.expect_generation, Some(4));
        let Ok(Command::Upgrade(update)) = parse(&[
            "cw",
            "upgrade",
            "--from",
            "/releases/1.2.3",
            "--sha256",
            &sha256,
        ]) else {
            panic!("update --from");
        };
        assert_eq!(update.from.as_deref(), Some(Path::new("/releases/1.2.3")));
        assert!(parse(&["cw", "upgrade", "--from", "/releases/1.2.3"]).is_err());
        assert!(parse(&["cw", "upgrade", "--sha256", &sha256]).is_err());
        assert!(
            parse(&[
                "cw", "upgrade", "--from", "/r", "--sha256", &sha256, "status"
            ])
            .is_err()
        );
        // No subcommand or flag restarts VMs except --vms.
        assert!(parse(&["cw", "upgrade", "restart-vms"]).is_err());
        assert!(parse(&["cw", "upgrade", "--restart-vms"]).is_err());
        assert!(parse(&["cw", "upgrade", "--vms", "status"]).is_err());
        // `cw update` now changes an environment; it is no updater route.
        assert!(matches!(
            parse(&["cw", "update", "status"]),
            Ok(Command::Update(_))
        ));
        let Ok(Command::Install(install)) =
            parse(&["cw", "install", "--managed", "--bin-dir", "/opt/bin"])
        else {
            panic!("install");
        };
        assert!(install.managed);
        assert_eq!(install.bin_dir.as_deref(), Some(Path::new("/opt/bin")));
        assert!(parse(&["cw", "install"]).is_err());
    }

    #[test]
    fn public_update_sources_are_explicit_exclusive_bounded_and_closed() {
        let Ok(Command::Upgrade(version)) = parse(&["cw", "upgrade", "--version", "v1.2.3"]) else {
            panic!("version");
        };
        assert_eq!(version.version.as_deref(), Some("v1.2.3"));
        assert!(version.channel.is_none() && version.from.is_none());
        let Ok(Command::Upgrade(channel)) = parse(&[
            "cw",
            "upgrade",
            "--channel",
            "stable",
            "--expect-generation",
            "7",
        ]) else {
            panic!("channel");
        };
        assert_eq!(channel.channel.as_deref(), Some("stable"));
        assert_eq!(channel.selection.expect_generation, Some(7));
        let sha = "a".repeat(64);
        for args in [
            vec!["cw", "upgrade", "--version", ""],
            vec!["cw", "upgrade", "--version", "1.2.3"],
            vec!["cw", "upgrade", "--version", "v1.2.3/../../x"],
            vec![
                "cw",
                "upgrade",
                "--version",
                "v1.2.3",
                "--version",
                "v1.2.4",
            ],
            vec![
                "cw",
                "upgrade",
                "--channel",
                "stable",
                "--channel",
                "stable",
            ],
            vec!["cw", "upgrade", "--channel", "dev"],
            vec![
                "cw",
                "upgrade",
                "--version",
                "v1.2.3",
                "--channel",
                "stable",
            ],
            vec![
                "cw",
                "upgrade",
                "--from",
                "/r",
                "--sha256",
                &sha,
                "--version",
                "v1.2.3",
            ],
            vec![
                "cw",
                "upgrade",
                "--from",
                "/r",
                "--sha256",
                &sha,
                "--channel",
                "stable",
            ],
            vec!["cw", "upgrade", "--channel", "stable", "status"],
            vec!["cw", "upgrade", "--version", "v1.2.3", "rollback"],
            vec![
                "cw",
                "upgrade",
                "--channel",
                "stable",
                "--url",
                "https://example.invalid",
            ],
            vec!["cw", "upgrade", "--channel", "stable", "--key", "/tmp/key"],
            vec![
                "cw",
                "upgrade",
                "--channel",
                "stable",
                "--proxy",
                "http://127.0.0.1:1",
            ],
        ] {
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }

    fn plan(arguments: &[&str], interactive: bool, local_vms: bool) -> anyhow::Result<UpgradePlan> {
        let Ok(Command::Upgrade(args)) = parse(arguments) else {
            panic!("upgrade {arguments:?}");
        };
        upgrade_plan(&args, interactive, local_vms)
    }

    #[test]
    fn upgrade_flags_choose_what_to_upgrade_before_any_effect() {
        let stable = || CliSource::Public(PublicSource::Stable);
        // Bare: a question at a terminal, the stable CLI alone for scripts.
        assert_eq!(
            plan(&["cw", "upgrade"], true, true).unwrap(),
            UpgradePlan::Ask
        );
        // --json is never a terminal conversation (`run` passes false).
        assert_eq!(
            plan(&["cw", "upgrade", "--json"], false, true).unwrap(),
            UpgradePlan::Cli {
                source: stable(),
                vms: false
            }
        );
        assert_eq!(
            plan(&["cw", "upgrade"], false, true).unwrap(),
            UpgradePlan::Cli {
                source: stable(),
                vms: false
            }
        );
        // Explicit flags never ask.
        for (arguments, expected) in [
            (
                vec!["cw", "upgrade", "--cli"],
                UpgradePlan::Cli {
                    source: stable(),
                    vms: false,
                },
            ),
            (vec!["cw", "upgrade", "--vms"], UpgradePlan::Vms),
            (
                vec!["cw", "upgrade", "--cli", "--vms"],
                UpgradePlan::Cli {
                    source: stable(),
                    vms: true,
                },
            ),
            (
                vec!["cw", "upgrade", "--version", "v1.2.3"],
                UpgradePlan::Cli {
                    source: CliSource::Public(PublicSource::Version("v1.2.3".into())),
                    vms: false,
                },
            ),
            (
                vec!["cw", "upgrade", "--channel", "stable", "--vms"],
                UpgradePlan::Cli {
                    source: stable(),
                    vms: true,
                },
            ),
        ] {
            assert_eq!(
                plan(&arguments, true, true).unwrap(),
                expected,
                "{arguments:?}"
            );
            assert_eq!(
                plan(&arguments, false, true).unwrap(),
                expected,
                "{arguments:?}"
            );
        }
        let sha256 = "a".repeat(64);
        assert_eq!(
            plan(
                &["cw", "upgrade", "--from", "/r", "--sha256", &sha256],
                true,
                true
            )
            .unwrap(),
            UpgradePlan::Cli {
                source: CliSource::Local {
                    directory: PathBuf::from("/r"),
                    sha256: sha256.clone(),
                },
                vms: false,
            }
        );
        // --vms is refused where no local VM runtime exists, or for a store
        // the installed cw may not follow, before anything is fetched.
        for arguments in [
            vec!["cw", "upgrade", "--vms"],
            vec!["cw", "upgrade", "--cli", "--vms"],
            vec!["cw", "upgrade", "rollback", "--vms"],
        ] {
            let Ok(Command::Upgrade(args)) = parse(&arguments) else {
                panic!("upgrade {arguments:?}");
            };
            if args.command.is_none() {
                assert_eq!(
                    upgrade_plan(&args, true, false).unwrap_err().to_string(),
                    "--vms restarts local VMs, which this platform does not run",
                    "{arguments:?}"
                );
            }
        }
        assert!(plan(&["cw", "upgrade", "--vms", "--store", "/s"], false, true).is_err());
        assert!(plan(&["cw", "upgrade", "--vms", "--json"], false, true).is_err());
        assert!(
            plan(
                &["cw", "upgrade", "--vms", "--expect-generation", "3"],
                false,
                true
            )
            .is_err()
        );
        assert!(parse(&["cw", "upgrade", "rollback", "--to", "v1.2.3", "--vms"]).is_ok());
    }

    #[test]
    fn the_upgrade_checklist_applies_only_checked_items_and_falls_back_to_scripts() {
        use crate::output::ChecklistOutcome;
        let both = (Some(0), Some(1));
        assert_eq!(
            decide_items(ChecklistOutcome::Applied(vec![0]), both.0, both.1),
            Items::Decided {
                select: true,
                restart: false
            }
        );
        assert_eq!(
            decide_items(ChecklistOutcome::Applied(vec![0, 1]), both.0, both.1),
            Items::Decided {
                select: true,
                restart: true
            }
        );
        assert_eq!(
            decide_items(ChecklistOutcome::Applied(vec![1]), both.0, both.1),
            Items::Decided {
                select: false,
                restart: true
            }
        );
        assert_eq!(
            decide_items(ChecklistOutcome::Applied(vec![]), both.0, both.1),
            Items::Decided {
                select: false,
                restart: false
            }
        );
        // Only the VM item applies: index 0 is the restart.
        assert_eq!(
            decide_items(ChecklistOutcome::Applied(vec![0]), None, Some(0)),
            Items::Decided {
                select: false,
                restart: true
            }
        );
        assert_eq!(
            decide_items(ChecklistOutcome::Canceled, both.0, both.1),
            Items::Canceled
        );
        // No usable terminal: what a script gets, the CLI alone.
        assert_eq!(
            decide_items(ChecklistOutcome::Unavailable, both.0, both.1),
            Items::Decided {
                select: true,
                restart: false
            }
        );
        assert_eq!(
            decide_items(ChecklistOutcome::Unavailable, None, Some(0)),
            Items::Decided {
                select: false,
                restart: false
            }
        );
    }

    #[tokio::test]
    async fn upgrade_without_a_source_follows_the_stable_channel() {
        // The stable channel opens the managed store before any fetch, so a
        // missing store proves the selection without touching the network.
        let directory = tempdir();
        let store = directory.path().join("missing-store");
        let error = run(UpgradeArgs {
            command: None,
            from: None,
            sha256: None,
            version: None,
            channel: None,
            cli: false,
            selection: SelectionArgs {
                expect_generation: None,
                verbose: false,
                vms: false,
                store: StoreArgs {
                    store: Some(store.clone()),
                    output: crate::OutputFormat::Text,
                    json: false,
                },
            },
        })
        .await
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains(&format!("open managed cw store {}", store.display())),
            "{message}"
        );
        assert!(!message.contains("takes one source"), "{message}");
    }

    #[test]
    fn public_prefetch_admission_captures_verified_state_and_refuses_stale_or_corrupt_state() {
        let directory = tempdir();
        let bin = directory.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let store = Store::create(
            &directory.path().join("store"),
            &bin.join("cw"),
            DEFAULT_LOCK_TIMEOUT,
        )
        .unwrap();
        assert_eq!(admit_public_selection(&store, None).unwrap(), (0, None));
        let (executable, identity) =
            identified(directory.path(), crate::build_record::tests::host_target());
        store
            .publish_and_select(
                &Candidate {
                    executable,
                    admission: Admission::SelfInstall {
                        package_version: identity.package_version,
                    },
                },
                Some(0),
            )
            .unwrap();
        let before = store.status().unwrap();
        let (generation, current) = admit_public_selection(&store, None).unwrap();
        assert_eq!(generation, before.generation);
        assert_eq!(
            current.unwrap(),
            store.verify(before.current.as_deref().unwrap()).unwrap()
        );
        assert!(admit_public_selection(&store, Some(0)).is_err());
        assert_eq!(store.status().unwrap(), before);
        let path = store.version_executable(before.current.as_deref().unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&path, b"corrupted retained bytes").unwrap();
        assert!(admit_public_selection(&store, None).is_err());
        let version = path.parent().unwrap();
        fs::set_permissions(version, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn local_release_requires_a_valid_bounded_identity() {
        let directory = tempdir();
        let missing = local_release(directory.path(), &"a".repeat(64)).unwrap_err();
        assert!(format!("{missing:#}").contains(LOCAL_RELEASE_IDENTITY));
        fs::write(directory.path().join(LOCAL_RELEASE_IDENTITY), b"{}").unwrap();
        assert!(local_release(directory.path(), &"a".repeat(64)).is_err());
        fs::write(
            directory.path().join(LOCAL_RELEASE_IDENTITY),
            vec![b' '; MAX_IDENTITY_BYTES + 1],
        )
        .unwrap();
        assert!(local_release(directory.path(), &"a".repeat(64)).is_err());
    }

    #[test]
    fn local_release_refuses_fifo_and_symlink_identities_promptly() {
        let directory = tempdir();
        let path = directory.path().join(LOCAL_RELEASE_IDENTITY);
        let fifo_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `fifo_path` is a live, NUL-terminated path for this call.
        assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);
        let started = std::time::Instant::now();
        assert!(local_release(directory.path(), &"a".repeat(64)).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(std::os::unix::fs::FileTypeExt::is_fifo(
            &fs::symlink_metadata(&path).unwrap().file_type()
        ));
        fs::remove_file(&path).unwrap();
        let target = directory.path().join("identity-target");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let error = local_release(directory.path(), &"a".repeat(64)).unwrap_err();
        assert!(format!("{error:#}").contains("open release identity"));
        assert_eq!(fs::read(target).unwrap(), b"{}");
    }

    fn install_args(directory: &Path) -> InstallArgs {
        InstallArgs {
            managed: true,
            bin_dir: Some(directory.join("bin")),
            store: Some(directory.join("store")),
            output: crate::OutputFormat::Text,
            json: false,
            verbose: false,
        }
    }

    /// A synthetic executable holding one build record for `target`, and the
    /// identity self-install derives from it.
    fn identified(directory: &Path, target: &str) -> (PathBuf, CwPayloadIdentity) {
        let record = framed(&json("v1.2.30", target, true));
        let decoded = decoded(&record);
        let path = write(
            directory,
            "candidate-cw",
            &executable(&[b"v1.2.3", &record]),
        );
        let identity = executable_identity(&decoded, &record, &path, host()).unwrap();
        (path, identity)
    }

    #[test]
    fn managed_install_refuses_an_unmanaged_entry_and_explains_migration() {
        let directory = tempdir();
        let bin = directory.path().join("bin");
        fs::create_dir(&bin).unwrap();
        fs::write(bin.join("cw"), b"legacy cw").unwrap();
        let store = directory.path().join("store");
        let (executable, identity) = identified(directory.path(), host_target());
        let error =
            install_identified(install_args(directory.path()), executable, &identity).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("unmanaged regular file"), "{message}");
        assert!(message.contains("install-user-unmanaged"), "{message}");
        assert_eq!(fs::read(bin.join("cw")).unwrap(), b"legacy cw");
        assert!(!store.exists());
    }

    #[test]
    fn self_install_without_source_provenance_changes_nothing() {
        let record = embedded().unwrap();
        if record.source_revision.is_some() {
            // This test binary was built with explicit provenance.
            return;
        }
        let directory = tempdir();
        let error = install(install_args(directory.path())).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("without source provenance"), "{message}");
        assert!(message.contains("make cli-install"), "{message}");
        assert!(!directory.path().join("bin").exists());
        assert!(!directory.path().join("store").exists());
    }

    #[test]
    fn self_install_admits_the_identity_of_its_exact_bytes() {
        let directory = tempdir();
        let (executable, identity) = identified(directory.path(), host_target());
        assert_eq!(identity.package_version, "v1.2.30");
        install_identified(
            install_args(directory.path()),
            executable.clone(),
            &identity,
        )
        .unwrap();
        let store = Store::open(&directory.path().join("store"), DEFAULT_LOCK_TIMEOUT).unwrap();
        let record = store.verify(&identity.sha256).unwrap();
        assert_eq!(record.origin, store::Origin::SelfInstall);
        assert_eq!(record.package_version, "v1.2.30");
        assert_eq!(record.size, identity.size);
        assert_eq!(record.payload, None);
        assert_eq!(
            fs::read_link(directory.path().join("bin/cw")).unwrap(),
            store.version_executable(&identity.sha256)
        );
        // Reinstalling the same bytes is idempotent.
        install_identified(install_args(directory.path()), executable, &identity).unwrap();
        assert_eq!(store.status().unwrap().versions.len(), 1);
    }

    #[test]
    fn self_install_refuses_stored_bytes_with_a_contradicting_identity() {
        let directory = tempdir();
        let release = host().release_target().as_str();
        let (executable, identity) = identified(directory.path(), release);
        let mut pinned = identity.clone();
        pinned.source_revision = "f".repeat(40);
        let entry = directory.path().join("bin");
        fs::create_dir(&entry).unwrap();
        let installed = store::install(
            &directory.path().join("store"),
            &entry.join("cw"),
            &Candidate {
                executable: executable.clone(),
                admission: Admission::Pinned {
                    identity: pinned,
                    sha256: identity.sha256.clone(),
                },
            },
            DEFAULT_LOCK_TIMEOUT,
        )
        .unwrap();
        let generation = installed.selected.generation;
        let error = install_identified(
            install_args(directory.path()),
            executable.clone(),
            &identity,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("contradicts"), "{error:#}");
        assert_eq!(installed.store.status().unwrap().generation, generation);

        // The same bytes pinned under the identical identity are consistent.
        let agreeing = tempdir();
        let entry = agreeing.path().join("bin");
        fs::create_dir(&entry).unwrap();
        store::install(
            &agreeing.path().join("store"),
            &entry.join("cw"),
            &Candidate {
                executable: executable.clone(),
                admission: Admission::Pinned {
                    identity: identity.clone(),
                    sha256: identity.sha256.clone(),
                },
            },
            DEFAULT_LOCK_TIMEOUT,
        )
        .unwrap();
        install_identified(install_args(agreeing.path()), executable, &identity).unwrap();
    }

    #[test]
    fn self_install_refuses_bytes_other_than_its_identity() {
        let directory = tempdir();
        let (executable, mut identity) = identified(directory.path(), host_target());
        identity.sha256 = "e".repeat(64);
        let error =
            install_identified(install_args(directory.path()), executable, &identity).unwrap_err();
        assert!(
            format!("{error:#}").contains("changed while it was installed"),
            "{error:#}"
        );
    }

    #[test]
    fn status_says_whether_a_newer_release_exists_or_why_it_cant_tell() {
        let line = |current, latest: &str| render_latest(current, Some(Ok(latest.into())));
        assert_eq!(
            line(Some("v0.4.16"), "v0.4.17"),
            "  latest:     a newer release, v0.4.17, is available: run `cw upgrade`\n"
        );
        assert_eq!(
            line(Some("v0.4.17"), "v0.4.17"),
            "  latest:     v0.4.17, the selected version\n"
        );
        assert_eq!(
            line(Some("v0.4.18"), "v0.4.17"),
            "  latest:     v0.4.17; the selected v0.4.18 is newer\n",
            "a newer selection is never told to upgrade, nor called the latest"
        );
        assert_eq!(
            line(Some("unrecorded"), "v0.4.17"),
            "  latest:     v0.4.17\n",
            "versions that can't be compared say neither"
        );
        assert_eq!(line(None, "v0.4.17"), "  latest:     v0.4.17\n");
        assert_eq!(
            render_latest(
                Some("v0.4.17"),
                Some(Err(anyhow::anyhow!("couldn't reach releases.codewire.sh")))
            ),
            "  latest:     unknown: couldn't reach releases.codewire.sh\n"
        );
        assert_eq!(
            render_latest(Some("v0.4.17"), None),
            "  latest:     not checked (CW_NO_UPDATE_CHECK or CI is set)\n"
        );
    }

    #[test]
    fn upgrade_status_takes_verbose_as_upgrade_does() {
        for line in [
            ["cw", "upgrade", "status", "-v"],
            ["cw", "upgrade", "status", "--verbose"],
        ] {
            let Ok(Command::Upgrade(UpgradeArgs {
                command: Some(UpgradeCommand::Status(status)),
                ..
            })) = parse(&line)
            else {
                panic!("{line:?} is not upgrade status");
            };
            assert!(status.verbose, "{line:?}");
        }
    }

    #[test]
    fn status_text_marks_the_current_version_and_an_inconsistent_entry() {
        let sha256 = "b".repeat(64);
        let status = Status {
            root: "/home/u/.local/share/codewire/cli".into(),
            entry: "/home/u/.local/bin/cw".into(),
            platform: "linux-x86_64",
            generation: 2,
            current: Some(sha256.clone()),
            previous: None,
            pending: None,
            entry_state: EntryState::ForeignLink {
                target: "/usr/bin/true".into(),
            },
            consistent: false,
            versions: vec![store::VersionSummary {
                sha256: sha256.clone(),
                package_version: Some("v0.3.0".into()),
                origin: Some(store::Origin::SelfInstall),
                size: Some(1024),
                recorded: true,
            }],
        };
        let plain = crate::output::Style::new(false, crate::output::Charset::Unicode);
        let text = render_status(&status, None, plain);
        assert!(text.starts_with("Managed cw installation\n"));
        let styled = render_status(
            &status,
            None,
            crate::output::Style::new(true, crate::output::Charset::Unicode),
        );
        assert!(styled.starts_with("\x1b[1mManaged cw installation\x1b[0m\n"));
        assert!(text.contains(&format!("current:    v0.3.0 ({sha256})")));
        assert!(text.contains("warning:    the entry is a link to /usr/bin/true"));
        assert!(text.contains(&format!("* {sha256} v0.3.0 (self-install)")));
        assert!(!text.contains("build:"));

        // `-v`: each version's build line under it, verified or not.
        let builds = [(sha256.clone(), "unverified: digest mismatch".to_owned())].into();
        let verbose = render_status(&status, Some(&builds), plain);
        assert!(
            verbose.contains(&format!(
                "* {sha256} v0.3.0 (self-install)\n      build: unverified: digest mismatch\n"
            )),
            "{verbose}"
        );
    }

    #[test]
    fn a_version_reads_as_a_release_name_with_one_v() {
        // Store records and release identities carry the "v"; a development
        // build's version may not. Either reads the same (#3548).
        assert_eq!(release_name("v0.4.1"), "v0.4.1");
        assert_eq!(release_name("0.4.1"), "v0.4.1");
        assert_eq!(
            format!(
                "Codewire CLI {} → {}",
                release_name("v0.4.1"),
                release_name("v0.4.3")
            ),
            "Codewire CLI v0.4.1 → v0.4.3"
        );
    }

    fn report<'a>(
        kind: SelectionKind,
        version: &'a str,
        changed: bool,
        previous: Option<&'a str>,
        identity: Option<&'a CwPayloadIdentity>,
    ) -> SelectionReport<'a> {
        SelectionReport {
            kind,
            entry: Path::new("/u/.local/bin/cw"),
            store: Path::new("/u/.local/share/codewire/cli"),
            sha256: "b22d",
            package_version: version,
            published: changed,
            changed,
            generation: 3,
            previous,
            identity,
        }
    }

    #[test]
    fn a_selection_reads_as_release_names_and_keeps_details_for_verbose() {
        let upgraded = report(SelectionKind::Upgrade, "v0.4.3", true, Some("b3b4"), None);
        assert_eq!(
            render_selection(&upgraded, Some(Some("v0.4.1"))),
            "Upgraded cw to v0.4.3.\nRunning cw processes keep v0.4.1 until they exit. To go back: cw upgrade rollback\n"
        );
        let downgraded = report(SelectionKind::Upgrade, "v0.4.1", true, Some("b22d"), None);
        assert!(
            render_selection(&downgraded, Some(Some("v0.4.3")))
                .starts_with("Downgraded cw to v0.4.1.\n")
        );
        let rolled_back = report(SelectionKind::Rollback, "v0.4.1", true, Some("b22d"), None);
        assert!(
            render_selection(&rolled_back, Some(Some("v0.4.3")))
                .starts_with("Rolled back cw to v0.4.1.\nRunning cw processes keep v0.4.3")
        );
        // A first install has nothing to go back to.
        assert_eq!(
            render_selection(
                &report(SelectionKind::Install, "v0.4.3", true, None, None),
                None
            ),
            "Installed cw v0.4.3.\n"
        );
        // Already current is one line.
        assert_eq!(
            render_selection(
                &report(SelectionKind::Upgrade, "v0.4.3", false, Some("b3b4"), None),
                Some(Some("v0.4.1"))
            ),
            "cw v0.4.3 is current.\n"
        );
        // The default report names no digest, path, generation or build.
        let default = render_selection(&upgraded, Some(Some("v0.4.1")));
        for detail in ["b22d", "b3b4", "/u/", "generation", "rustc"] {
            assert!(!default.contains(detail), "{detail} in {default}");
        }
        assert_eq!(
            render_selection_details(&upgraded),
            "  sha256:     b22d\n  entry:      /u/.local/bin/cw\n  store:      /u/.local/share/codewire/cli\n  generation: 3\n  previous:   b3b4 (retained)\n"
        );
    }

    #[test]
    fn unsafe_writable_directory_errors_include_actionable_chmod_hints() {
        let dir = PathBuf::from("/home/user/.local/bin");
        let group = with_hint(StoreError::Unsafe {
            path: dir.clone(),
            reason: "writable by a shared or unverified group",
        })
        .to_string();
        assert!(group.contains("chmod g-w /home/user/.local/bin"), "{group}");
        assert!(group.contains("--bin-dir"), "{group}");

        let world = with_hint(StoreError::Unsafe {
            path: dir.clone(),
            reason: "writable by others",
        })
        .to_string();
        assert!(world.contains("chmod o-w /home/user/.local/bin"), "{world}");

        let both = with_hint(StoreError::Unsafe {
            path: dir,
            reason: "writable by group or others",
        })
        .to_string();
        assert!(both.contains("chmod go-w /home/user/.local/bin"), "{both}");
    }

    #[test]
    fn a_rollback_hint_is_spelled_in_the_selected_cws_grammar() {
        // Releases before the flat grammar spell the updater `cw update`.
        assert_eq!(rollback_command("v0.3.391"), "cw update rollback");
        assert_eq!(rollback_command("v0.4.0"), "cw upgrade rollback");
        assert_eq!(rollback_command("v0.4.1"), "cw upgrade rollback");
        // A development build is this grammar's.
        assert_eq!(rollback_command("0.1.0"), "cw upgrade rollback");
        assert_eq!(
            rollback_command("0.4.1-journey.3186"),
            "cw upgrade rollback"
        );
    }
}
