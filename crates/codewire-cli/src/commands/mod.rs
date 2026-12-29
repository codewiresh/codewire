//! Command handler/module map for the Wave 4 CLI client flips.
//!
//! - `core`: hook, gateway, target selection, init, VS Code, shell, and CLI utilities.
//! - `environment`: environment lifecycle, files, access, ports, logs, and list views.
//! - `native`: Codewire-owned native local environment lifecycle and public clients.
//! - `platform_commands`: doctor, billing, login/setup, organizations, presets,
//!   and secrets.
//! - `api_keys`: `cw api-keys`.
//! - `mesh_commands`: network, node, and local Mesh management.
//! - `sessions`: local and remote session lifecycle, output, and messaging.
//! - `host_control`: trusted Mesh grants and local host control.
//! - `collaboration`: remote access grants and Mesh groups.
//!
//! WS10 WI-2 through WI-7 change these handler families in place; the former
//! `lib.rs` line positions are historical anchors only.

use super::*;
pub(crate) mod artifacts;
pub(crate) use artifacts::*;
#[cfg(unix)]
pub(crate) use sessions::agents::*;

#[cfg(unix)]
mod host;
#[cfg(unix)]
pub(crate) use host::*;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod local_https_command;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use local_https_command::LocalHttpsCommand;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use native::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native_args;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use native_args::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod credential_authority;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod local_images;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native_progress;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use credential_authority::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod credential_broker;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use credential_broker::*;
#[cfg(target_os = "linux")]
mod credential_broker_confinement;
#[cfg(target_os = "linux")]
pub(crate) use credential_broker_confinement::run_local_credential_broker_confinement_probe;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod credential_child_store;
#[cfg(target_os = "macos")]
mod credential_darwin;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod credential_repository;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use credential_repository::*;
mod additions;
mod env_args;
mod runtime_arg_parsers;
mod update_args;
pub(crate) use env_args::*;
use runtime_arg_parsers::{
    parse_runtime_generation, parse_runtime_request_id, parse_runtime_revision,
    parse_runtime_sha256,
};
pub(crate) use update_args::*;
mod credential_input;
mod credential_profile_args;
pub(crate) use credential_profile_args::*;
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    path = "credentials/windows.rs"
)]
mod credentials;
pub(crate) mod guided;
mod guided_credentials;
mod login_screen;
mod platform_credentials;
mod platform_profiles;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod provider_login;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod proxy;
pub(crate) use credential_input::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use proxy::{ProxyArgs, handle_proxy_command};
mod labels;
pub(crate) use labels::{LabelArgs, handle_label};
pub(crate) mod tailscale;
pub(crate) use tailscale::{TailscaleArgs, handle_tailscale};
mod herdr;
pub(crate) mod mesh_peer;
pub(crate) mod ops;
mod osc_bridge;
pub(crate) use ops::{OpsArgs, handle_ops_command};
pub(crate) mod report_types;
mod rex;
mod run_args;
mod servers;
pub(crate) use herdr::handle_setup_herdr_command;
pub(crate) use osc_bridge::{BridgeState, OscSessionBridge};
pub(crate) use report_types::ReportStatus;
pub(crate) use rex::{handle_setup_rex_command, refresh_rex_selection};
pub(crate) use run_args::EnvironmentRunArgs;
pub(crate) use servers::*;

#[derive(Debug, Args)]
pub(crate) struct CompletionArgs {
    #[arg(value_enum, value_name = "SHELL")]
    shell: Option<CompletionShell>,
    #[arg(long, help = "Install completion for the current shell automatically")]
    install: bool,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct SshSetupArgs {
    #[command(subcommand)]
    command: Option<SshSetupCommand>,
    #[arg(long, value_name = "PATH", help = "Path to the SSH config file")]
    ssh_config_file: Option<PathBuf>,
    #[arg(
        short = 'o',
        long = "ssh-option",
        help = "Additional SSH option to add to the managed Codewire host block"
    )]
    ssh_options: Vec<String>,
    #[arg(
        short = 'n',
        long,
        help = "Show the change to the managed Codewire section without writing it"
    )]
    dry_run: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SshSetupCommand {
    #[command(
        about = "Remove the managed Codewire section from your SSH config",
        long_about = "Removes only the managed Codewire section, from its start marker through its end marker. Your own SSH entries and your environments are kept."
    )]
    Remove(SshRemoveArgs),
}

#[derive(Debug, Args)]
pub(crate) struct SshRemoveArgs {
    #[arg(long, value_name = "PATH", help = "Path to the SSH config file")]
    ssh_config_file: Option<PathBuf>,
    #[arg(
        short = 'n',
        long,
        help = "Show the section that would be removed without writing"
    )]
    dry_run: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DoctorArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
    #[command(subcommand)]
    command: Option<DoctorCommand>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum DoctorCommand {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(about = "Inspect native local VM orphans without mutating them")]
    Local(DoctorLocalArgs),
    #[command(about = "Probe environment tailnet transport paths")]
    Tailnet(DoctorTailnetArgs),
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Args)]
pub(crate) struct DoctorLocalArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct DoctorTailnetArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    environment: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
    #[arg(
        long,
        default_value = "15s",
        help = "How long to wait for direct UDP before reporting fallback"
    )]
    direct_wait: String,
    #[arg(
        long,
        default_value = "10s",
        help = "How long to wait for coordinator peer and DERP readiness"
    )]
    peer_timeout: String,
    #[arg(
        long,
        default_value = "any",
        help = "Required transport (any|direct_udp|udp_relay|derp)"
    )]
    expect: String,
    #[arg(long, help = "Skip the forced DERP fallback probe")]
    skip_forced_derp: bool,
    #[arg(
        long,
        help = "Also measure keystroke echo round trips over the tailnet and the API, in a throwaway session (#3827); set CW_DERP_ONLY=1 to measure DERP"
    )]
    latency: bool,
    #[arg(
        long,
        default_value_t = 100,
        value_parser = clap::value_parser!(u32).range(1..=10_000),
        help = "Echo round trips per path for --latency"
    )]
    rounds: u32,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct SetupArgs {
    #[command(subcommand)]
    pub(crate) command: Option<SetupCommand>,
    #[arg(long, value_name = "ID_OR_SLUG", help = "Default organization to save")]
    pub(crate) org: Option<String>,
    #[arg(
        long = "as",
        value_name = "NEW_NAME",
        help = "Save this server sign-in under a short alias (for `cw -s NAME` and `cw server use NAME`)"
    )]
    pub(crate) as_name: Option<String>,
    #[arg(
        long,
        value_name = "NAME",
        help = "Create this organization when selecting the default org"
    )]
    pub(crate) create_org: Option<String>,
    #[arg(
        long,
        value_name = "SLUG",
        requires = "create_org",
        help = "Slug for --create-org"
    )]
    pub(crate) org_slug: Option<String>,
    #[arg(long, help = "Skip OpenSSH config update")]
    pub(crate) skip_ssh: bool,
    /// With --local: install the local VM runtime from this release directory.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(
        long,
        value_name = "DIR",
        help = "With --local: install the local VM runtime from this release directory"
    )]
    pub(crate) from: Option<std::path::PathBuf>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[arg(
        long,
        help = "With --local: replace a different installed local VM runtime"
    )]
    pub(crate) replace: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SetupCommand {
    #[command(
        about = "Write the OpenSSH integration for Codewire environments",
        long_about = "Adds or updates the managed Codewire section in your SSH config so OpenSSH, scp, sftp, rsync, and Remote-SSH can use `cw shell --stdio` as ProxyCommand. `cw setup ssh remove` takes it out again.\n\nEach Codewire host gets `ServerAliveInterval 30` and `ServerAliveCountMax 4`, so a session whose connection died, for example while the laptop slept, ends within about two and a half minutes instead of hanging. The environment ends a session whose connection has been gone for about a minute, and the commands it started stop with it; run work that must keep going with `cw shell --durable` or `cw run --detach`. The section comes first in the file and OpenSSH keeps the first value it finds, so a keepalive set in your own entries does not apply to Codewire hosts. Set your own with `cw setup ssh -o 'ServerAliveInterval 60'` (`0` turns it off), or for one connection with `ssh -o ServerAliveInterval=60`. `cw setup` and `cw vscode` keep the options you gave; `cw setup ssh` without `-o` goes back to the defaults.\n\nThe section passes the host name to ProxyCommand (`%n`) for every `cw-*` host, so it needs OpenSSH 9.6 or later, or a distribution build that includes the CVE-2023-51385 fix. Without that fix, a host name from an untrusted source, such as a git submodule URL, can run commands."
    )]
    Ssh(SshSetupArgs),
    #[command(
        about = "Add Codewire to Rex's command palette",
        long_about = "Writes a Lua plugin beside Rex's config (REX_CONFIG, else rex/init.lua in your configuration directory) and a managed Codewire section in that config that loads it, checks the config with `rex config check`, and reloads it. Rex's command palette then offers Codewire actions: run a command, open a shell, attach to a session, choose an environment, and message the session in the focused pane. Each opens beside the pane you are in.\n\nA session attached in a Rex pane, by `cw attach` or `cw run`, is reported to Rex, which shows it with the pane: attached, reconnecting, or how it ended.\n\n`cw setup rex remove` takes the section and the plugin out again."
    )]
    Rex(RexSetupArgs),
    #[command(
        about = "Install the Codewire plugin in Herdr",
        long_about = "Installs the Codewire plugin (`codewiresh/codewire/integrations/herdr`) into Herdr via `herdr plugin install`, or links a local checkout with `--link DIR`. Herdr then exposes Codewire's fuzzy VM, Sessions & Attention picker (`codewire.environments`) and active-pane actions (`msg`, `steer`, `interrupt`, `ports`, `vscode`, `snapshot`).\n\n`cw setup herdr remove` uninstalls the plugin via `herdr plugin remove codewire`."
    )]
    Herdr(HerdrSetupArgs),
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct HerdrSetupArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Link a local integrations/herdr directory instead of installing from GitHub"
    )]
    pub(crate) link: Option<std::path::PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Option<HerdrSetupCommand>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum HerdrSetupCommand {
    #[command(
        about = "Remove the Codewire plugin from Herdr",
        long_about = "Uninstalls the Codewire plugin from Herdr via `herdr plugin remove codewire`."
    )]
    Remove,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub(crate) struct RexSetupArgs {
    #[command(subcommand)]
    pub(crate) command: Option<RexSetupCommand>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum RexSetupCommand {
    #[command(
        about = "Remove Codewire from Rex's command palette",
        long_about = "Removes only the managed Codewire section of Rex's config and the plugin it loads. The rest of your config is kept."
    )]
    Remove,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Debug, Args)]
pub(crate) struct WhoamiArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct UseTargetArgs {
    #[arg(
        value_name = "ENV",
        help = "Environment name or ID; omit to choose from a list in an interactive terminal"
    )]
    pub(crate) target: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnvironmentPlacement {
    Local,
    Platform,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Args)]
pub(crate) struct LocalCredentialAuthorityArgs {
    #[arg(long)]
    pub(crate) root: PathBuf,
    /// Present only for a backend other than the platform default.
    #[arg(long)]
    pub(crate) protected_store: Option<String>,
    /// Test-only explicit keychain file for the keychain backend.
    #[cfg(target_os = "macos")]
    #[arg(long)]
    pub(crate) keychain: Option<PathBuf>,
    /// The installed local VM runtime whose git a repository executor may
    /// run; the authority admits it against this lock (macOS).
    #[cfg(target_os = "macos")]
    #[arg(long, requires = "runtime_artifact_lock")]
    pub(crate) runtime_artifact_root: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    #[arg(long, requires = "runtime_artifact_root")]
    pub(crate) runtime_artifact_lock: Option<PathBuf>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Args)]
pub(crate) struct LocalCredentialAuthorityProbeArgs {
    #[arg(long)]
    pub(crate) root: PathBuf,
    #[arg(long)]
    pub(crate) shutdown: bool,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Args)]
pub(crate) struct EnvironmentLaunchArgs {
    #[arg(long)]
    pub(crate) projection_socket: PathBuf,
    #[arg(last = true, required = true)]
    pub(crate) command: Vec<std::ffi::OsString>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Args)]
pub(crate) struct LocalGitRepositoryExecutorArgs {
    #[arg(long)]
    pub(crate) platform_delegated: bool,
    #[arg(long, value_parser = ["github-oauth", "ssh"])]
    pub(crate) transport: String,
    #[arg(long)]
    pub(crate) ssh_runtime_directory: Option<PathBuf>,
    #[arg(long)]
    pub(crate) authority_fd: i32,
    #[arg(long)]
    pub(crate) request_id: String,
    #[arg(long)]
    pub(crate) staging_directory: PathBuf,
    /// The admitted runtime's git and its helper directory (macOS); Linux
    /// runs the system git.
    #[arg(long, requires = "git_exec_path")]
    pub(crate) git: Option<PathBuf>,
    #[arg(long, requires = "git")]
    pub(crate) git_exec_path: Option<PathBuf>,
    /// The runtime the git belongs to; re-admitted before every git spawn.
    #[cfg(target_os = "macos")]
    #[arg(long, requires = "runtime_artifact_lock")]
    pub(crate) runtime_artifact_root: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    #[arg(long, requires = "runtime_artifact_root")]
    pub(crate) runtime_artifact_lock: Option<PathBuf>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Args)]
pub(crate) struct LocalGitCredentialHelperArgs {
    #[arg(long)]
    pub(crate) brokered_endpoint: Option<String>,
    #[arg(long)]
    pub(crate) credential_socket: PathBuf,
    pub(crate) operation: String,
}

/// `--local` or `--cloud` (global) selects the protected storage; without
/// one an interactive call prompts.
#[derive(Debug, Args)]
pub(crate) struct CredentialsArgs {
    #[arg(
        long,
        value_name = "PROFILE",
        help = "Select a profile by name (lowercase letters, digits, -, _, .; used in --profile and codewire.yaml); accepts user/NAME and storage-qualified references"
    )]
    pub(crate) profile: Option<String>,
    #[command(subcommand)]
    pub(crate) command: Option<CredentialsCommand>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CredentialsCommand {
    #[command(about = credential_input::types::ADD_AND_CONNECT_ABOUT)]
    Connect(CredentialConnectArgs),
    #[command(about = credential_input::types::ADD_AND_CONNECT_ABOUT)]
    Add(CredentialAddArgs),
    #[command(about = "Generate an SSH key; asks for a missing name at a terminal")]
    Generate(CredentialGenerateArgs),
    #[command(visible_alias = "ls", about = "List credentials")]
    List(CredentialListArgs),
    #[command(about = "Show a credential, or --profile")]
    Get(CredentialGetArgs),
    #[command(about = "Rename a credential")]
    Rename(CredentialRenameArgs),
    #[command(about = "Replace a credential's key or token")]
    Rotate(CredentialRotateArgs),
    #[command(about = "Revoke a credential immediately")]
    Revoke(credentials::confirm::CredentialRevokeArgs),
    #[command(about = "Delete a credential, or the explicitly selected profile")]
    Delete(CredentialDeleteArgs),
    #[command(about = "Put one credential in --profile; creates the profile on first set")]
    Set(CredentialProfileSetArgs),
    #[command(
        about = "Put a credential in --profile by name; creates the profile if missing (including a GitHub-only profile)"
    )]
    Use(CredentialProfileUseArgs),
    #[command(about = "Take one provider's credential out of --profile")]
    Unset(CredentialProfileSlotArgs),
    #[command(about = "List revisions of --profile")]
    Revisions(CredentialListArgs),
    #[command(about = "List profiles")]
    Profiles {
        #[arg(
            short,
            long,
            value_enum,
            default_value_t = OutputFormat::Text,
            help = "Output format"
        )]
        output: OutputFormat,
        #[command(subcommand)]
        command: Option<CredentialProfilesCommand>,
    },
}

pub(crate) use credential_input::connect::{CredentialConnectArgs, CredentialConnectProviderArg};
pub(crate) use credential_input::types::CredentialAddArgs;

#[derive(Debug, Args)]
pub(crate) struct CredentialGenerateArgs {
    #[arg(value_name = "PROVIDER", value_parser = ["ssh"], help = "ssh: a new SSH key")]
    pub(crate) provider: Option<String>,
    #[arg(long, value_name = "NAME", help = NAME_HELP)]
    pub(crate) name: Option<String>,
    #[arg(long, value_name = "DATE", value_parser = expiry_arg, help = EXPIRES_AT_HELP)]
    pub(crate) expires_at: Option<u64>,
    #[arg(skip)]
    pub(crate) guided: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialListArgs {
    #[arg(
        short,
        long,
        value_enum,
        default_value_t = OutputFormat::Text,
        help = "Output format"
    )]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialGetArgs {
    #[arg(
        value_name = "CREDENTIAL",
        help = "Credential name or id:UUID; omit it with --profile"
    )]
    pub(crate) credential: Option<String>,
    #[arg(long, help = "Inspect one exact immutable profile revision")]
    pub(crate) revision: Option<u64>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialSelectorArgs {
    #[arg(value_name = "CREDENTIAL", help = SELECTOR_HELP)]
    pub(crate) credential: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialRenameArgs {
    #[arg(value_name = "CREDENTIAL", help = SELECTOR_HELP)]
    pub(crate) credential: String,
    #[arg(value_name = "NEW_NAME", help = NAME_HELP)]
    pub(crate) name: String,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialRotateArgs {
    #[arg(value_name = "CREDENTIAL", help = SELECTOR_HELP)]
    pub(crate) credential: String,
    #[arg(
        long,
        value_name = "DATE",
        value_parser = expiry_arg,
        help = "New expiry date (YYYY-MM-DD or Unix seconds); leave it out to clear it. Replacing an API key makes it active, even if revoked"
    )]
    pub(crate) expires_at: Option<u64>,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialDeleteArgs {
    #[arg(value_name = "CREDENTIAL", help = SELECTOR_HELP)]
    pub(crate) credential: Option<String>,
    #[arg(
        short,
        long,
        help = "Delete without asking; needed where no terminal can ask"
    )]
    pub(crate) yes: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CurrentTargetArgs {
    #[arg(short, long, help = "Also show the environment's ID and organization")]
    pub(crate) verbose: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct InitArgs {
    #[arg(value_name = "REPO_URL")]
    repo_urls: Vec<String>,
    #[arg(
        long = "preset",
        conflicts_with = "preset_id",
        help = "Preset slug (e.g. go, node, python)"
    )]
    preset_slug: Option<String>,
    #[arg(long = "preset-id", help = "Preset ID (exact)")]
    preset_id: Option<String>,
    #[arg(long, help = "Environment name hint for server-side resolution")]
    name: Option<String>,
    #[arg(
        long,
        help = "Time to live for server-side resolution or saved presets"
    )]
    ttl: Option<String>,
    #[arg(
        long = "idle-stop",
        value_name = "DURATION",
        help = "Stop the cloud sandbox, keeping its disk, after this long with no activity: 5m to 7d, on (6h) or off (default off)"
    )]
    idle_stop: Option<String>,
    #[arg(
        long = "idle-suspend",
        value_name = "DURATION",
        help = "Pause a standard cloud sandbox, keeping its processes, after this long with no activity: 5m to 7d, on (15m) or off; any use wakes it (default off)"
    )]
    idle_suspend: Option<String>,
    #[arg(
        long = "idle-hibernate",
        value_name = "DURATION",
        help = "Hibernate a standard cloud sandbox to its encrypted volume after this long with no activity: 5m to 7d, on (6h) or off (default off)"
    )]
    idle_hibernate: Option<String>,
    #[arg(
        long,
        value_name = "CPU",
        help = "CPU cores (for example 2, 0.5, or 500m)"
    )]
    cpu: Option<String>,
    #[arg(long, help = "Memory in MB")]
    memory: Option<i32>,
    #[arg(long, help = "Disk in GB (cloud default 120, at most 200)")]
    disk: Option<i32>,
    #[arg(long, value_parser = ["standard", "gvisor", "confidential"], help = "Product isolation tier")]
    isolation: Option<String>,
    #[arg(
        long = "repo",
        help = "Git repo (repeatable, URL[@branch][::/workspace/path])"
    )]
    repo_flags: Vec<String>,
    #[arg(long, help = "Branch to checkout")]
    branch: Option<String>,
    #[arg(
        long,
        help = "Container image (shorthand: workspace -> ghcr.io/codewiresh/workspace)"
    )]
    image: Option<String>,
    #[arg(long, help = "Install command")]
    install: Option<String>,
    #[arg(long, help = "Startup script")]
    startup: Option<String>,
    #[arg(short = 'e', long = "env", value_name = "KEY=VALUE")]
    env: Vec<String>,
    #[arg(long, default_value = "codewire.yaml", help = "Path to write")]
    file: PathBuf,
    #[arg(long, help = "Overwrite the target file if it exists")]
    force: bool,
    #[arg(long = "save-preset", help = "Save the resolved preset to the server")]
    save_preset: Option<String>,
    #[arg(
        long,
        value_name = "PROFILE",
        conflicts_with = "no_profile",
        help = "Credential profile reference to write to codewire.yaml"
    )]
    profile: Option<String>,
    #[arg(long, alias = "no-credentials", help = "Write no credential profile")]
    no_profile: bool,
    #[arg(
        long,
        value_name = "PROJECT",
        help = "Application-secret project reference to write to codewire.yaml"
    )]
    secrets: Option<String>,
    #[arg(short, long, help = "Skip confirmation prompts")]
    yes: bool,
}

#[derive(Debug, Args)]
pub(crate) struct VscodeArgs {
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
    #[arg(long, default_value = "/workspace", help = "Remote folder to open")]
    pub(crate) folder: String,
    #[arg(long, help = "Organization ID or slug")]
    pub(crate) org: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct T3Args {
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
    #[arg(long, help = "Organization ID or slug")]
    pub(crate) org: Option<String>,
    #[arg(
        long,
        help = "Print only the SSH host alias (useful for scripts or copying)"
    )]
    pub(crate) print_host: bool,
}

#[derive(Debug, Args)]
pub(crate) struct EnvironmentShellArgs {
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default (`cw org set` changes that)"
    )]
    pub(crate) org: Option<String>,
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
        help = "Pipe stdin/stdout for OpenSSH ProxyCommand; the SSH session ends after about a minute offline"
    )]
    pub(crate) stdio: bool,
    #[arg(
        long,
        conflicts_with = "stdio",
        help = "Start a named session that keeps running after you disconnect; reattach with `cw attach`"
    )]
    pub(crate) durable: bool,
}

/// The agent `cw run AGENT` opens in its own terminal UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeAgent {
    Claude,
    Codex,
}

impl NativeAgent {
    pub(crate) const ALL: [NativeAgent; 2] = [NativeAgent::Claude, NativeAgent::Codex];

    /// The agent's command, which is also its default session name.
    pub(crate) fn command(self) -> &'static str {
        match self {
            NativeAgent::Claude => "claude",
            NativeAgent::Codex => "codex",
        }
    }

    pub(crate) fn title(self) -> &'static str {
        match self {
            NativeAgent::Claude => "Claude Code",
            NativeAgent::Codex => "Codex",
        }
    }
}

/// `cw run`'s positional names an agent and never an environment, so an
/// environment that happens to be called `claude` cannot change its meaning.
pub(crate) fn parse_native_agent(value: &str) -> Result<NativeAgent, String> {
    match value {
        "claude" => Ok(NativeAgent::Claude),
        "codex" => Ok(NativeAgent::Codex),
        other => Err(format!(
            "`cw run` opens claude or codex; to run in an environment named {other}, use `cw run --in {other} -- COMMAND` or `cw run claude --in {other}`"
        )),
    }
}

#[derive(Debug, Args)]
pub(crate) struct ExecArgs {
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID; defaults to the selected environment"
    )]
    pub(crate) environment: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default (`cw org set` changes that)"
    )]
    pub(crate) org: Option<String>,
    #[arg(
        short = 'w',
        long = "workdir",
        value_name = "DIR",
        help = "Working directory inside the environment"
    )]
    pub(crate) workdir: Option<String>,
    #[arg(
        short = 'e',
        long = "env",
        value_name = "KEY[=VALUE]",
        help = "Set a variable for this command; KEY alone sends the value KEY has where cw runs; repeatable"
    )]
    pub(crate) env: Vec<String>,
    #[arg(
        short = 't',
        long,
        help = "Give the command a terminal, for programs that need one (htop, vim)"
    )]
    pub(crate) tty: bool,
    #[arg(
        last = true,
        value_name = "COMMAND",
        help = "The command to run and its arguments (a -- before it is optional)"
    )]
    pub(crate) command: Vec<String>,
}

/// One environment operation, built by the flat top-level commands
/// (`commands/flat.rs`) and dispatched by `handle_env_command` with the
/// global placement. Not a parser: the public grammar has no `env` namespace.
#[derive(Debug)]
pub(crate) enum EnvCommand {
    Agent(EnvAgentArgs),
    Runtime(EnvRuntimeArgs),
    Create(Box<EnvCreateArgs>),
    Info(EnvInfoArgs),
    Update(EnvUpdateArgs),
    Resize(EnvResizeArgs),
    Trust(EnvReportArgs),
    Stop(EnvTargetArgs),
    Start(EnvStartArgs),
    Suspend(EnvTargetArgs),
    Resume(EnvTargetArgs),
    Hibernate(EnvTargetArgs),
    Restart(EnvTargetArgs),
    RefreshSkills(EnvTargetArgs),
    Rm(EnvDeleteArgs),
    Prune(EnvPruneArgs),
    Nuke(EnvNukeArgs),
    Cp(EnvCpArgs),
    Protect(EnvTargetArgs),
    Unprotect(EnvTargetArgs),
    CancelDelete(EnvTargetArgs),
    Extend(EnvExtendArgs),
    Access(EnvAccessArgs),
    Share(EnvShareArgs),
    Port(EnvPortTarget),
    Logs(EnvLogsArgs),
    Daemon(EnvDaemonArgs),
}

#[derive(Debug, Args)]
pub(crate) struct EnvAgentArgs {
    #[command(subcommand)]
    pub(crate) command: EnvAgentCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum EnvAgentCommand {
    #[command(about = "Show qualified managed agents in a running platform environment")]
    Info(EnvAgentInfoArgs),
    #[command(about = "Observe the original managed request without replaying it")]
    Observe(EnvAgentObserveArgs),
}

#[derive(Debug, Args)]
pub(crate) struct EnvAgentInfoArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    pub(crate) environment: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvAgentObserveArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    pub(crate) environment: String,
    #[arg(long, value_name = "UUID")]
    pub(crate) request_id: uuid::Uuid,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvRuntimeArgs {
    #[command(subcommand)]
    command: EnvRuntimeCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum EnvRuntimeCommand {
    #[command(
        alias = "status",
        about = "Show the bootstrap and current cw selection"
    )]
    Info(EnvRuntimeQueryArgs),
    #[command(
        about = "Select a pinned cw without restarting the environment or existing processes"
    )]
    Update(EnvRuntimeUpdateArgs),
    #[command(about = "Select the retained previous cw without restarting existing processes")]
    Rollback(EnvRuntimeRollbackArgs),
    #[command(about = "Observe the same runtime request after an interrupted reply")]
    Observe(EnvRuntimeOperationArgs),
    #[command(about = "Cancel the same request or report its already committed effect")]
    Cancel(EnvRuntimeOperationArgs),
    #[command(
        about = "Show organization cloud runtime capabilities, limits, regions, and hourly rates"
    )]
    Capabilities(EnvRuntimeCapabilitiesArgs),
    #[command(
        about = "Probe current runtime capabilities (KVM, vhost-net, FUSE, userns, cgroups, IPv6, memory.max, DRI)"
    )]
    Probe(EnvRuntimeProbeArgs),
}

#[derive(Debug, Args)]
pub(crate) struct EnvRuntimeCapabilitiesArgs {
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug (default: the current organization)"
    )]
    pub(crate) org: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvRuntimeProbeArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}
#[derive(Debug, Args)]
pub(crate) struct EnvRuntimeQueryArgs {
    #[arg(value_name = "ENV", help = "Explicit environment name or UUID")]
    environment: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,
}
#[derive(Debug, Args)]
pub(crate) struct EnvRuntimeUpdateArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    environment: String,
    #[arg(
        long,
        value_name = "PATH",
        help = "Native: already admitted image-derived cw-runtime.lock.json",
        required_unless_present = "from",
        requires_all = ["image_sha256", "expected_revision"],
        conflicts_with = "from"
    )]
    source: Option<PathBuf>,
    #[arg(long = "from", value_name = "DIR", help = "Platform: admitted cw and cw-runtime.json release directory",
        required_unless_present = "source", requires = "expected_generation", conflicts_with_all = ["source", "image_sha256", "expected_revision"])]
    from: Option<PathBuf>,
    #[arg(
        long,
        value_name = "SHA256",
        help = "Exact lowercase cw image index SHA256",
        value_parser = parse_runtime_sha256,
        requires = "source"
    )]
    image_sha256: Option<String>,
    #[arg(
        long,
        value_name = "SHA256",
        help = "Exact lowercase cw executable SHA256",
        value_parser = parse_runtime_sha256
    )]
    target_sha256: String,
    #[arg(long, help = "Native: observed live selector revision", value_parser = parse_runtime_revision, requires = "source", conflicts_with = "expected_generation")]
    expected_revision: Option<u64>,
    #[arg(long, help = "Platform: observed Store generation (zero for first bootstrap)", value_parser = parse_runtime_generation, requires = "from", conflicts_with = "expected_revision")]
    expected_generation: Option<u64>,
    #[arg(
        long,
        value_name = "UUID",
        help = "Stable request UUID; an existing request is observation only",
        value_parser = parse_runtime_request_id
    )]
    request_id: Option<uuid::Uuid>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,
}
#[derive(Debug, Args)]
pub(crate) struct EnvRuntimeRollbackArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    environment: String,
    #[arg(long, help = "Native: observed live selector revision", value_parser = parse_runtime_revision, required_unless_present = "expected_generation", conflicts_with = "expected_generation")]
    expected_revision: Option<u64>,
    #[arg(long, help = "Platform: observed Store generation", value_parser = parse_runtime_generation, required_unless_present = "expected_revision", conflicts_with = "expected_revision")]
    expected_generation: Option<u64>,
    #[arg(long, value_name = "UUID", value_parser = parse_runtime_request_id)]
    request_id: Option<uuid::Uuid>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,
}
#[derive(Debug, Args)]
pub(crate) struct EnvRuntimeOperationArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    environment: String,
    #[arg(long, value_name = "UUID", value_parser = parse_runtime_request_id)]
    request_id: uuid::Uuid,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,
}

/// How `cw create --local` turns the `--path` directory into the
/// workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum PathModeArg {
    /// Mount the directory live, read-write, at /workspace/<name> (default).
    Mount,
    /// Copy the folder once, as it is now, uncommitted work included.
    Copy,
    /// Clone the Git repository's committed state once.
    Clone,
    /// Start with an empty /workspace.
    Empty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum EnvironmentTypeArg {
    Sandbox,
    Host,
}

#[derive(Debug, Args)]
pub(crate) struct HostDaemonArgs {
    #[arg(long)]
    pub(crate) environment: String,
    #[arg(long)]
    pub(crate) registry_root: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum StoragePlacementArg {
    Local,
    #[value(name = "cloud", alias = "platform")]
    Platform,
}

/// Inventory filters shared by `cw ls` and the attach workspace chooser.
#[derive(Debug)]
pub(crate) struct EnvListArgs {
    pub(crate) environment_type: Option<String>,
    pub(crate) state: Option<String>,
    pub(crate) labels: codewire_project::labels::Labels,
    pub(crate) region: Option<String>,
    pub(crate) all: bool,
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvInfoArgs {
    #[arg(
        value_name = "ENV",
        help = "Environment name or ID (defaults to this sandbox when run inside one)"
    )]
    environment: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvResizeArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    pub(crate) environment: String,
    #[arg(long, value_name = "CPU", help = "CPU (for example 500m, 0.5, or 4)")]
    pub(crate) cpu: Option<String>,
    #[arg(
        long,
        value_name = "MEMORY",
        help = "Memory (for example 512MB or 8GB)"
    )]
    pub(crate) memory: Option<String>,
    #[arg(
        long,
        value_name = "DISK",
        help = "Disk size to grow to (for example 120GB); disks never shrink, and a cloud disk grows up to 200GB"
    )]
    pub(crate) disk: Option<String>,
    #[arg(
        long,
        help = "Terminate active platform sessions before the required restart"
    )]
    pub(crate) force: bool,
    #[arg(
        long,
        help = "Allow workspace Pod replacement when Kubernetes cannot apply the resize live"
    )]
    pub(crate) allow_restart: bool,
    #[arg(
        short,
        long,
        help = "Apply a validated resize without the default-no prompt"
    )]
    pub(crate) yes: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvReportArgs {
    #[arg(value_name = "ID_OR_NAME", help = "Environment name or ID")]
    environment: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvDeleteArgs {
    #[arg(
        value_name = "ID_OR_NAME",
        required_unless_present = "all",
        conflicts_with = "all"
    )]
    pub(crate) environment: Option<String>,
    #[arg(
        long,
        help = "Remove every environment in the chosen placement (--local or --cloud)"
    )]
    pub(crate) all: bool,
    #[arg(
        long = "except",
        value_name = "NAME",
        requires = "all",
        conflicts_with = "environment",
        help = "Keep this environment when using --all (repeatable)"
    )]
    pub(crate) except: Vec<String>,
    #[arg(
        long,
        requires = "all",
        conflicts_with = "environment",
        help = "Also remove trusted host environments when using --all --local"
    )]
    pub(crate) include_hosts: bool,
    #[arg(
        long,
        conflicts_with = "all",
        help = "Exit 0 when the named environment does not exist"
    )]
    pub(crate) if_exists: bool,
    #[arg(
        short,
        long,
        help = "Remove without asking; needed without a terminal or with --output json"
    )]
    pub(crate) yes: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvPruneArgs {
    #[arg(short, long, help = "Skip confirmation prompt")]
    yes: bool,
    #[arg(
        long,
        default_value = "error,creating,pending",
        help = "Comma-separated states to prune"
    )]
    state: String,
    #[arg(long, help = "Show what would be pruned without deleting")]
    dry_run: bool,
}

#[derive(Debug, Args)]
pub(crate) struct EnvNukeArgs {
    #[arg(short, long, help = "Skip typed confirmation")]
    yes: bool,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct EnvCpArgs {
    #[arg(short = 'r', long = "recursive", help = "Copy directories recursively")]
    recursive: bool,
    #[arg(value_name = "SRC")]
    src: String,
    #[arg(value_name = "DST")]
    dst: String,
}

#[derive(Debug, Args)]
pub(crate) struct EnvExtendArgs {
    #[arg(value_name = "ID_OR_NAME")]
    environment: String,
    #[arg(long, default_value_t = 1, help = "Hours to extend TTL by")]
    hours: i32,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvAccessArgs {
    #[arg(value_name = "ID_OR_NAME")]
    environment: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvShareArgs {
    #[command(subcommand)]
    command: EnvShareCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum EnvShareCommand {
    #[command(visible_alias = "ls", about = "List collaborators for an environment")]
    List(EnvShareTargetArgs),
    #[command(about = "Share an environment with a user")]
    Grant(EnvShareGrantArgs),
    #[command(about = "Remove a user's access to an environment")]
    Revoke(EnvShareRevokeArgs),
}

#[derive(Debug, Args)]
pub(crate) struct EnvShareTargetArgs {
    #[arg(value_name = "ID_OR_NAME")]
    environment: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvShareGrantArgs {
    #[arg(value_name = "ID_OR_NAME")]
    environment: String,
    #[arg(long, required = true, help = "User ID to grant access to")]
    user: String,
    #[arg(
        long,
        default_value = "viewer",
        help = "Permission level: owner, operator, or viewer"
    )]
    permission: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvShareRevokeArgs {
    #[arg(value_name = "ID_OR_NAME")]
    environment: String,
    #[arg(long, required = true, help = "User ID to revoke access from")]
    user: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

/// `cw ports [ENV]`: list, or change one mapping with --publish or
/// --unpublish. Listing never starts a VM.
#[derive(Debug, Args)]
pub(crate) struct PortsArgs {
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
        value_name = "PORT",
        value_parser = clap::value_parser!(u16).range(1..),
        conflicts_with = "unpublish",
        help = "Publish this guest port: 127.0.0.1 on this host (local) or a preview URL (cloud)"
    )]
    pub(crate) publish: Option<u16>,
    #[arg(
        long,
        value_name = "PORT",
        value_parser = clap::value_parser!(u16).range(1..),
        help = "Withdraw the mapping of this guest port"
    )]
    pub(crate) unpublish: Option<u16>,
    #[arg(
        long,
        value_name = "HOST_PORT",
        value_parser = clap::value_parser!(u16).range(1..),
        help = "Local only: the port on this host's 127.0.0.1 (default: the guest port); selects the binding to unpublish"
    )]
    pub(crate) host_port: Option<u16>,
    #[arg(
        short,
        long,
        help = "Cloud only: DNS-safe preview label (default: port-PORT); selects the preview to unpublish"
    )]
    pub(crate) label: Option<String>,
    #[arg(
        short,
        long,
        help = "Cloud only: preview access, public, org_members or creator (default: creator)"
    )]
    pub(crate) access: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

/// `cw export [ENV]`: write an environment's saved configuration as
/// codewire.yaml without changing the environment.
#[derive(Debug, Args)]
pub(crate) struct ExportArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    pub(crate) environment: Option<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with = "stdout",
        help = "Write to PATH instead of ./codewire.yaml"
    )]
    pub(crate) file: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with = "force",
        help = "Print the YAML instead of writing a file"
    )]
    pub(crate) stdout: bool,
    #[arg(long, help = "Overwrite an existing file")]
    pub(crate) force: bool,
}

/// `cw move [ENV] --to <TARGET>`: move an environment between hosts.
#[derive(Debug, Args)]
pub(crate) struct MoveArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    pub(crate) environment: Option<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "TARGET",
        help = "Destination host or placement: `cloud`, `local`, or `host:<NAME>`"
    )]
    pub(crate) to: String,
    #[arg(long, value_name = "NAME", help = "Destination environment name")]
    pub(crate) name: Option<String>,
    #[arg(long, value_name = "ORG", help = "Destination organization")]
    pub(crate) org: Option<String>,
    #[arg(long, value_name = "REGION", help = "Destination cloud region")]
    pub(crate) region: Option<String>,
    #[arg(
        long,
        conflicts_with = "no_include_home",
        help = "Include scrubbed /home/codewire state (default on matching CPU architecture)"
    )]
    pub(crate) include_home: bool,
    #[arg(
        long,
        conflicts_with = "include_home",
        help = "Skip /home/codewire and transfer /workspace only (default on cross-architecture moves)"
    )]
    pub(crate) no_include_home: bool,
    #[arg(
        long,
        help = "Include private SSH keys (~/.ssh/id_*); excluded by default"
    )]
    pub(crate) include_ssh_keys: bool,
    #[arg(
        long,
        help = "Materialize host-mounted virtiofs folders into /workspace"
    )]
    pub(crate) include_mounts: bool,
    #[arg(long, help = "Stop a running source VM cleanly before capture")]
    pub(crate) stop: bool,
    #[arg(
        long,
        help = "Show the move plan without stopping the VM or creating a destination"
    )]
    pub(crate) dry_run: bool,
    #[arg(
        long = "disk",
        value_name = "GIB",
        help = "Override destination disk size in GiB"
    )]
    pub(crate) disk_gb: Option<u32>,
    #[arg(
        long = "cpu",
        value_name = "MILLICORES",
        help = "Override destination CPU in millicores"
    )]
    pub(crate) cpu_millicores: Option<u32>,
    #[arg(
        long = "memory",
        value_name = "MIB",
        help = "Override destination memory in MiB"
    )]
    pub(crate) memory_mb: Option<u32>,
    #[arg(long, value_name = "PROFILE", help = "Destination credential profile")]
    pub(crate) profile: Option<String>,
    #[arg(long, value_name = "PROJECT", help = "Destination secret project")]
    pub(crate) secrets: Option<String>,
    #[arg(long, value_name = "POLICY", help = "Destination network policy")]
    pub(crate) policy: Option<String>,
    #[arg(long, value_name = "NETWORK", help = "Destination Mesh network")]
    pub(crate) network: Option<String>,
}

/// A `cw ports` request after its environment selector was resolved.
#[derive(Debug)]
pub(crate) struct EnvPortTarget {
    pub(crate) environment: Option<String>,
    pub(crate) operation: PortOperation,
    pub(crate) output: OutputFormat,
}

#[derive(Debug)]
pub(crate) enum PortOperation {
    List,
    Publish {
        port: u16,
        host_port: Option<u16>,
        label: Option<String>,
        access: Option<String>,
    },
    Unpublish {
        port: u16,
        host_port: Option<u16>,
        label: Option<String>,
    },
}

/// Setup logs of a cloud environment (`cw logs ENV --setup`).
#[derive(Debug)]
pub(crate) struct EnvLogsArgs {
    pub(crate) environment: String,
    pub(crate) follow: bool,
}

#[derive(Debug, Args)]
pub(crate) struct EnvDaemonArgs {
    #[command(subcommand)]
    command: EnvDaemonCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum EnvDaemonCommand {
    #[command(about = "Show daemon version, capabilities, health, and diagnostics")]
    Status(EnvDaemonTargetArgs),
    #[command(about = "Show recent managed daemon logs")]
    Logs(EnvDaemonLogsArgs),
    #[command(about = "Reconcile the managed daemon without recreating the environment")]
    Repair(EnvDaemonTargetArgs),
}

#[derive(Debug, Args)]
pub(crate) struct EnvDaemonTargetArgs {
    #[arg(
        value_name = "ENV",
        help = "Environment name or ID; defaults to the selected environment"
    )]
    environment: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct EnvDaemonLogsArgs {
    #[arg(
        value_name = "ENV",
        help = "Environment name or ID; defaults to the selected environment"
    )]
    environment: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct LocalFilesUploadArgs {
    #[arg(value_name = "NAME")]
    name: String,
    #[arg(value_name = "REMOTE_PATH")]
    remote_path: String,
}

#[derive(Debug, Args)]
pub(crate) struct LocalFilesPathArgs {
    #[arg(value_name = "NAME")]
    name: String,
    #[arg(value_name = "REMOTE_PATH")]
    remote_path: String,
}

#[derive(Debug, Args)]
pub(crate) struct LocalFilesListArgs {
    #[arg(value_name = "NAME")]
    name: String,
    #[arg(value_name = "REMOTE_PATH")]
    remote_path: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct CostArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
    #[arg(long, help = "Filter to a specific organization (slug or ID)")]
    org: Option<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum PresetCommand {
    #[command(visible_alias = "ls", about = "List environment presets")]
    List,
    #[command(about = "Create an environment preset")]
    Create(PresetCreateArgs),
    #[command(about = "Show preset details")]
    Info(PresetInfoArgs),
    #[command(alias = "delete", about = "Delete an environment preset")]
    Rm(PresetRmArgs),
}

#[derive(Debug, Args)]
pub(crate) struct PresetCreateArgs {
    #[arg(
        value_name = "SLUG",
        help = "Preset slug; omit for an interactive walkthrough"
    )]
    slug: Option<String>,
    #[arg(long, help = "Display name (defaults to slug)")]
    name: Option<String>,
    #[arg(long, help = "Container image (shorthand: go, node, python)")]
    image: Option<String>,
    #[arg(long, help = "Default install command")]
    install: Option<String>,
    #[arg(long, help = "Default startup script")]
    startup: Option<String>,
    #[arg(
        long,
        value_name = "CPU",
        help = "Default CPU cores (for example 2, 0.5, or 500m)"
    )]
    cpu: Option<String>,
    #[arg(long, help = "Default memory in MB")]
    memory: Option<i32>,
    #[arg(long, help = "Default disk in GB")]
    disk: Option<i32>,
    #[arg(long, help = "Default TTL (e.g. 1h, 30m)")]
    ttl: Option<String>,
    #[arg(long, help = "Preset description")]
    description: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct PresetInfoArgs {
    #[arg(
        value_name = "SLUG_OR_EXACT_REFERENCE",
        help = "Preset slug, slug:<slug>, or id:<id>"
    )]
    selector: String,
}

#[derive(Debug, Args)]
pub(crate) struct PresetRmArgs {
    #[arg(value_name = "ID")]
    id: String,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCommand {
    #[command(about = "Show resolved non-secret CLI configuration")]
    Inspect {
        #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
        output: OutputFormat,
    },
}

/// Network commands choose their Mesh with the global `--cloud` (the
/// platform's hosted Mesh) or `--local` (the local Mesh service), or with
/// `--mesh-url`; otherwise the selected network's Mesh, else the one Mesh
/// available.
#[derive(Debug, Subcommand)]
pub(crate) enum NetworkCommand {
    #[command(
        alias = "networks",
        visible_alias = "ls",
        about = "List Mesh networks you can use"
    )]
    List(NetworkListArgs),
    #[command(about = "Create a Mesh network")]
    Create(NetworkCreateArgs),
    #[command(about = "Delete an empty Mesh network and permanently retire its name")]
    Delete(NetworkDeleteArgs),
    #[command(about = "Show the network selected for new environments")]
    Current(NetworkCurrentArgs),
    #[command(
        about = "Select the network new environments join",
        long_about = "Select the network new environments join, on the Mesh --cloud or --local names:\n  cw --cloud network use work\n  cw --local network use dev\n\nThe selection records the Mesh endpoint, the organization that owns new environments there, and the network. It attaches nothing: existing environments keep their attachments."
    )]
    Use(NetworkUseArgs),
    #[command(about = "Clear the selected Mesh network")]
    Clear,
    #[command(about = "List registered nodes in Mesh networks")]
    Nodes(NetworkNodesArgs),
    #[command(about = "Show or update a Mesh network's peer access policy")]
    Policy(NetworkPolicyArgs),
    #[command(about = "Create an invite for the selected Mesh network")]
    Invite(NetworkInviteArgs),
    #[command(about = "Join a Mesh network with a one-use invitation code")]
    Join(NetworkJoinArgs),
    #[command(about = "Revoke a node from the selected Mesh network")]
    Revoke(NetworkRevokeArgs),
    #[command(
        about = "Open a stream to another member of this cloud environment's network",
        long_about = "Inside a cloud environment that joined a Mesh network, open one TCP stream to PORT on the member NODE of the same network, carried on standard input and output:\n  cw network connect app-2 8080\n\nThe member serves only its own application ports. Members of other networks are never reachable."
    )]
    Connect(NetworkConnectArgs),
    #[command(
        about = "Forward a Mesh member's port to a local loopback TCP listener",
        long_about = "Inside a cloud environment that joined a Mesh network, bind a local loopback TCP listener and forward each connection to PORT on the member NODE of the same network:\n  cw network forward app-2 8080\n  cw network forward app-2 8080 --local-port 18080\n\nThe member serves only its published application ports. Members of other networks are never reachable."
    )]
    Forward(NetworkForwardArgs),
    #[command(about = "Create or redeem node enrollment grants")]
    Enroll {
        #[command(subcommand)]
        command: NetworkEnrollCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum NetworkEnrollCommand {
    #[command(about = "Create a short-lived node enrollment code")]
    Create(NetworkEnrollCreateArgs),
    #[command(about = "Redeem a node enrollment code and store node credentials")]
    Redeem(NetworkEnrollRedeemArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum MeshCommand {
    #[command(about = "Start a local Codewire Mesh process")]
    Up(MeshUpArgs),
    #[command(about = "Show local Mesh configuration status")]
    Status(MeshStatusArgs),
    #[command(about = "Stop the managed local Codewire Mesh process")]
    Down(MeshDownArgs),
}

#[derive(Debug, Args)]
pub(crate) struct MeshUpArgs {
    #[arg(
        long = "base-url",
        default_value = DEFAULT_LOCAL_MESH_URL,
        help = "Public base URL saved for local Mesh clients"
    )]
    base_url: String,
    #[arg(
        long,
        default_value = DEFAULT_LOCAL_MESH_LISTEN_ADDR,
        help = "HTTP listen address for the local Mesh process"
    )]
    listen: String,
    #[arg(
        long = "derp-url",
        default_value = DEFAULT_LOCAL_DERP_URL,
        help = "Public DERP URL advertised by the local Mesh process"
    )]
    derp_url: String,
    #[arg(
        long = "derp-listen",
        default_value = DEFAULT_LOCAL_DERP_LISTEN_ADDR,
        help = "TLS listen address for the managed local DERP process"
    )]
    derp_listen: String,
    #[arg(long = "no-derp", help = "Do not start a managed local DERP process")]
    no_derp: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct MeshStatusArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct MeshDownArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkListArgs {
    #[arg(long = "mesh-url", help = "Mesh base URL override")]
    mesh_url: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug to list"
    )]
    org: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkCreateArgs {
    #[arg(help = "Network name to create; omit for an interactive walkthrough")]
    name: Option<String>,
    #[arg(long = "mesh-url", help = "Mesh base URL override")]
    mesh_url: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug to own the network"
    )]
    org: Option<String>,
    #[arg(long, help = "Create without selecting the network locally")]
    no_use: bool,
    #[arg(
        long,
        value_enum,
        value_name = "LEVEL",
        help = "Peer access level for the Mesh network (ports, managed, commands; default: managed)"
    )]
    access: Option<mesh_peer::MeshNetworkAccessArg>,
    /// Carries `network use --auto-connect` through its empty-list creation.
    /// A direct `network create` keeps automatic attachment disabled.
    #[arg(skip)]
    auto_connect: bool,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkPolicyArgs {
    #[arg(help = "Network name; omit to use the selected Mesh network")]
    pub(crate) name: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug that owns the network (defaults to saved default org)"
    )]
    pub(crate) org: Option<String>,
    #[arg(
        long,
        value_enum,
        value_name = "LEVEL",
        help = "Update the network's peer access level (ports, managed, commands); requires org owner or admin"
    )]
    pub(crate) access: Option<mesh_peer::MeshNetworkAccessArg>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkDeleteArgs {
    #[arg(help = "Exact network name to delete (cannot be reused)")]
    name: String,
    #[arg(long = "mesh-url", help = "Mesh base URL override")]
    mesh_url: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug owning the network"
    )]
    org: String,
    #[arg(long, help = "Confirm permanent deletion without prompting")]
    yes: bool,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkCurrentArgs {
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkUseArgs {
    #[arg(help = "Network name to select; omit to choose interactively")]
    name: Option<String>,
    #[arg(long = "mesh-url", help = "Mesh base URL override")]
    mesh_url: Option<String>,
    #[arg(
        long = "auto-connect",
        help = "Automatically attach new environments to this network without prompting"
    )]
    auto_connect: bool,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkNodesArgs {
    #[arg(long = "mesh-url", help = "Mesh base URL override")]
    mesh_url: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug to inspect (inferred automatically inside a Sandbox)"
    )]
    org: Option<String>,
    #[arg(long, help = "Network to list")]
    network: Option<String>,
    #[arg(long, help = "List nodes across all visible networks")]
    all: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkInviteArgs {
    #[arg(long = "mesh-url", help = "Mesh base URL override")]
    mesh_url: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug that owns the network"
    )]
    org: String,
    #[arg(long, help = "Network to create the invite in")]
    network: Option<String>,
    #[arg(long, default_value = "1h", help = "Time-to-live for the invite")]
    ttl: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Args)]
pub(crate) struct NetworkJoinArgs {
    #[arg(value_name = "INVITE_CODE", help = "One-use invitation code to redeem")]
    invite_code: String,
    #[arg(long = "mesh-url", help = "Mesh base URL override")]
    mesh_url: Option<String>,
}

impl std::fmt::Debug for NetworkJoinArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NetworkJoinArgs")
            .field("invite_code", &"[REDACTED]")
            .field("mesh_url", &self.mesh_url)
            .finish()
    }
}

#[derive(Debug, Args)]
pub(crate) struct NetworkRevokeArgs {
    #[arg(help = "Node name to revoke")]
    node_name: String,
    #[arg(long = "mesh-url", help = "Mesh base URL override")]
    mesh_url: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug that owns the network"
    )]
    org: String,
    #[arg(long, help = "Network for the target node")]
    network: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkConnectArgs {
    #[arg(help = "The member's node name: its environment's name")]
    node: String,
    #[arg(help = "One of the member's application ports")]
    port: u16,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkForwardArgs {
    #[arg(help = "The member's node name: its environment's name")]
    pub(crate) node: String,
    #[arg(help = "One of the member's published application ports")]
    pub(crate) port: u16,
    #[arg(
        long,
        value_name = "ADDR",
        default_value = "127.0.0.1",
        help = "Local loopback address to bind"
    )]
    pub(crate) bind: std::net::IpAddr,
    #[arg(
        long = "local-port",
        value_name = "PORT",
        help = "Local TCP port to listen on (defaults to PORT)"
    )]
    pub(crate) local_port: Option<u16>,
}

#[derive(Debug, Args)]
pub(crate) struct NetworkEnrollCreateArgs {
    #[arg(long = "mesh-url", help = "Mesh base URL override")]
    mesh_url: Option<String>,
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization ID or slug that owns the network"
    )]
    org: String,
    #[arg(long, help = "Network to create the enrollment in")]
    network: Option<String>,
    #[arg(long, help = "Optional node name to bind the enrollment to")]
    node_name: Option<String>,
    #[arg(long, default_value = "10m", help = "Time-to-live for the enrollment")]
    ttl: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    output: OutputFormat,
}

#[derive(Args)]
pub(crate) struct NetworkEnrollRedeemArgs {
    #[arg(
        value_name = "ENROLLMENT_CODE",
        help = "One-use enrollment code to redeem"
    )]
    enrollment_code: String,
    #[arg(long = "mesh-url", help = "Mesh base URL override")]
    mesh_url: Option<String>,
    #[arg(long, help = "Node name to redeem as")]
    node_name: Option<String>,
}

impl std::fmt::Debug for NetworkEnrollRedeemArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NetworkEnrollRedeemArgs")
            .field("enrollment_code", &"[REDACTED]")
            .field("mesh_url", &self.mesh_url)
            .field("node_name", &self.node_name)
            .finish()
    }
}

#[derive(Debug, Args)]
pub(crate) struct ListArgs {
    #[arg(
        value_name = "ENV",
        help = "List this environment's sessions; omit to list every environment"
    )]
    pub(crate) environment: Option<String>,
    #[arg(long = "type", help = "Inventory filter by type: sandbox or host")]
    pub(crate) environment_type: Option<String>,
    #[arg(long, help = "Inventory filter by state")]
    pub(crate) state: Option<String>,
    #[arg(
        long = "label",
        value_name = "KEY=VALUE",
        value_parser = labels::parse_label,
        help = "Inventory filter: only environments with this label; repeatable"
    )]
    pub(crate) labels: Vec<(String, String)>,
    #[arg(
        long,
        value_name = "REGION",
        help = "Inventory filter: only cloud environments in this region (for example eu or us)"
    )]
    pub(crate) region: Option<String>,
    #[arg(
        short,
        long,
        help = "Include destroyed cloud environments in the inventory"
    )]
    pub(crate) all: bool,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

/// The environment and optional session that `stop` and `restart` act on.
/// Without `--session` they act on the whole environment, which must be
/// named; with it, on one session, in the current environment by default.
#[derive(Debug, Args)]
pub(crate) struct SessionScopeArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    pub(crate) environment: Option<String>,
    /// A second positional, refused with the `--session` spelling.
    #[arg(hide = true, value_name = "SESSION")]
    pub(crate) retired_session: Vec<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "SESSION",
        help = "Act on this session only; without ENV, in the selected environment"
    )]
    pub(crate) session: Option<String>,
    #[arg(
        long,
        help = "Durable request UUID for a member mutation (with --session)"
    )]
    pub(crate) request_id: Option<String>,
    #[arg(
        long,
        help = "Exact positive member session generation (with --session)"
    )]
    pub(crate) expected_launch_generation: Option<u64>,
    #[arg(long, value_name = "UUID", value_parser = parse_runtime_request_id,
        help = "Platform session stop: original uncertain operation to clean up")]
    pub(crate) cleanup_request_id: Option<uuid::Uuid>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct StopArgs {
    #[command(flatten)]
    pub(crate) scope: SessionScopeArgs,
    #[arg(
        long,
        help = "With --session: also stop every running descendant session without asking"
    )]
    pub(crate) all: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SessionTargetArgs {
    #[arg(long, help = "Durable request UUID for a member mutation")]
    pub(crate) request_id: Option<String>,
    #[arg(long, help = "Exact positive member session generation")]
    pub(crate) expected_launch_generation: Option<u64>,
    #[arg(long, value_name = "UUID", value_parser = parse_runtime_request_id,
        help = "Platform Stop: original uncertain operation to clean up")]
    pub(crate) cleanup_request_id: Option<uuid::Uuid>,
    #[arg(value_name = "TARGET", help = "SESSION, or ENV SESSION", num_args = 1..=2)]
    pub(crate) target: Vec<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

/// One existing session, named by flags: `[ENV | --in ENV] --session S`.
/// Without ENV, the session is in the selected environment. Used by
/// `cw interrupt`; built into [`SessionTargetArgs`] for its handler.
#[derive(Debug, Args)]
pub(crate) struct SessionSelectorArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    pub(crate) environment: Option<String>,
    /// A second positional, refused with the `--session` spelling.
    #[arg(hide = true, value_name = "SESSION")]
    pub(crate) retired_session: Vec<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "SESSION",
        help = "Session name or ID; without ENV, in the selected environment"
    )]
    pub(crate) session: Option<String>,
    #[arg(long, help = "Durable request UUID for a member mutation")]
    pub(crate) request_id: Option<String>,
    #[arg(long, help = "Exact positive member session generation")]
    pub(crate) expected_launch_generation: Option<u64>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct SendArgs {
    #[arg(long, help = "Durable request UUID for member input")]
    pub(crate) request_id: Option<String>,
    #[arg(long, help = "Exact positive member session generation")]
    pub(crate) expected_launch_generation: Option<u64>,
    /// `[ENV] TEXT`, or `[ENV]` with `--key`: the count alone decides each
    /// value's role, never a lookup. A third value is the retired
    /// `ENV SESSION TEXT` form, refused with its replacement.
    #[arg(
        value_name = "ENV",
        help = "Environment name or ID; omit to use the selected environment"
    )]
    pub(crate) first: Option<String>,
    #[arg(
        value_name = "TEXT",
        help = "Text to write; a newline follows unless --no-newline"
    )]
    pub(crate) second: Option<String>,
    #[arg(hide = true, value_name = "RETIRED")]
    pub(crate) retired: Vec<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(long, value_name = "SESSION", help = "Session name or ID to write to")]
    pub(crate) session: Option<String>,
    #[arg(
        long,
        conflicts_with = "key",
        help = "Write text without a trailing newline"
    )]
    pub(crate) no_newline: bool,
    #[arg(long, value_parser = ["ctrl-c", "ctrl-d", "enter", "escape", "tab"], help = "Send one terminal key instead of TEXT")]
    pub(crate) key: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct WaitArgs {
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    pub(crate) environment: Option<String>,
    /// A second positional, refused with the `--session` spelling.
    #[arg(hide = true, value_name = "SESSION")]
    pub(crate) retired_session: Vec<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "SESSION",
        help = "Wait for this session to finish; without ENV, in the selected environment"
    )]
    pub(crate) session: Option<String>,
    #[arg(
        long,
        value_name = "MESSAGE_ID",
        action = clap::ArgAction::Append,
        help = "Wait for a managed message's terminal result (repeatable with --any; max 32)"
    )]
    pub(crate) message: Vec<String>,
    #[arg(
        long,
        help = "With multiple --message IDs, return as soon as the first message settles"
    )]
    pub(crate) any: bool,
    #[arg(
        long,
        conflicts_with_all = ["session", "message", "any"],
        help = "Level-triggered wait for unread entries in the target environment's inbox (never mutates ack cursor)"
    )]
    pub(crate) inbox: bool,
    #[arg(
        long,
        requires = "inbox",
        help = "With --inbox, also wake on unread managed session messages in this environment"
    )]
    pub(crate) all: bool,
    #[arg(
        long,
        requires = "inbox",
        value_enum,
        help = "With --inbox, only wake on reports with this status"
    )]
    pub(crate) status: Option<ReportStatus>,
    #[arg(
        long,
        requires = "inbox",
        value_name = "PEER",
        help = "With --inbox, only wake on reports from this peer"
    )]
    pub(crate) from: Option<String>,
    #[arg(
        long,
        default_value = "30m",
        help = "Maximum wait; timeout reports unknown, never success"
    )]
    pub(crate) timeout: String,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

/// `cw msg` and `cw steer`: `[ENV|--in ENV] [--session SESSION] TEXT…`.
#[derive(Debug, Args)]
pub(crate) struct AgentMessageArgs {
    /// `[ENV] TEXT…`: every word after the environment is the text (#5085).
    #[arg(
        value_name = "ENV_AND_TEXT",
        help = "[ENV] TEXT: the environment (default: the selected one), then the text; unquoted words are joined"
    )]
    pub(crate) positionals: Vec<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "SESSION",
        help = "The session to send to (default: the one running session)"
    )]
    pub(crate) session: Option<String>,
    #[arg(
        long,
        value_enum,
        ignore_case = true,
        value_name = "KEY",
        help = "Send one named key to a terminal session with no Enter appended (enter, escape, tab, up, down, left, right, ctrl-c)"
    )]
    pub(crate) key: Option<message_target::TerminalKey>,
    #[arg(long, help = "Reply to a prior message ID")]
    pub(crate) reply_to: Option<String>,
    #[arg(long, help = "Expected active turn ID for steering")]
    pub(crate) turn_id: Option<String>,
    #[arg(long, help = "Saved request UUID for a member-managed message")]
    pub(crate) request_id: Option<String>,
    #[arg(long, help = "Expected member session launch generation")]
    pub(crate) expected_launch_generation: Option<u64>,
    #[arg(
        long,
        help = "Target a non-managed terminal session on a Mesh peer (requires commands access)"
    )]
    pub(crate) terminal: bool,
    #[arg(long, help = "Wait for the Mesh message reply before returning")]
    pub(crate) wait: bool,
    #[arg(
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "5s",
        value_name = "DURATION",
        help = "For terminal sessions, verify output grows after Enter (default: 5s; override with --verify=10s)"
    )]
    pub(crate) verify: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

/// `cw report [PEER|--in ENV] --status STATUS [--meta KEY=VALUE]... TEXT…`.
#[derive(Debug, Args)]
pub(crate) struct ReportArgs {
    #[arg(
        value_name = "ENV_AND_TEXT",
        help = "[PEER] TEXT: target coordinator/environment (default: parent or selected environment), then report text"
    )]
    pub(crate) positionals: Vec<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Target coordinator environment name or ID (same as PEER)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "SESSION",
        help = "Optional target session scope inside the coordinator environment"
    )]
    pub(crate) session: Option<String>,
    #[arg(long, value_enum, help = "Structured status of this passive report")]
    pub(crate) status: ReportStatus,
    #[arg(
        long = "meta",
        value_name = "KEY=VALUE",
        action = clap::ArgAction::Append,
        help = "Structured metadata pair (repeatable; <= 16 keys, key <= 64B [a-z0-9_.-], value <= 512B, total <= 4 KiB)"
    )]
    pub(crate) meta: Vec<String>,
    #[arg(
        long,
        value_name = "PEER",
        help = "Override sender peer label (defaults to $CW_ENVIRONMENT or local)"
    )]
    pub(crate) from: Option<String>,
    #[arg(
        long,
        help = "Idempotency request UUID for safe retry after target_offline"
    )]
    pub(crate) request_id: Option<String>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

/// `cw inbox [ENV|--in ENV] [--session SESSION | --all] [--unread] [--ack ID | --ack-all]`.
#[derive(Debug, Args)]
pub(crate) struct InboxArgs {
    #[arg(
        value_name = "ENV",
        help = "Environment name or ID; defaults to the selected environment"
    )]
    pub(crate) environment: Option<String>,
    /// A second positional, refused with the `--session` spelling.
    #[arg(hide = true, value_name = "SESSION")]
    pub(crate) retired_session: Vec<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(long, value_name = "SESSION", help = "The session whose inbox to show")]
    pub(crate) session: Option<String>,
    #[arg(
        long,
        conflicts_with = "session",
        help = "Show passive reports and all managed session messages in this one environment"
    )]
    pub(crate) all: bool,
    #[arg(
        long,
        help = "Show only unacknowledged entries (never mutates ack cursor)"
    )]
    pub(crate) unread: bool,
    #[arg(long, value_enum, help = "Filter reports by structured status")]
    pub(crate) status: Option<ReportStatus>,
    #[arg(long, value_name = "PEER", help = "Filter entries by sender peer")]
    pub(crate) from: Option<String>,
    #[arg(
        long,
        value_name = "MESSAGE_ID",
        action = clap::ArgAction::Append,
        conflicts_with = "ack_all",
        help = "Explicitly acknowledge one or more inbox entry IDs (out-of-order supported)"
    )]
    pub(crate) ack: Vec<String>,
    #[arg(
        long,
        conflicts_with = "ack",
        help = "Advance the ack cursor monotonically across all currently visible inbox entries"
    )]
    pub(crate) ack_all: bool,
    #[arg(long, help = "Maximum number of entries to show (1–100; default 20)")]
    pub(crate) limit: Option<usize>,
    #[arg(long, help = "Exact positive member session generation")]
    pub(crate) expected_launch_generation: Option<u64>,
    #[arg(short = 'o', long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) output: OutputFormat,
}

#[derive(Debug, Args)]
pub(crate) struct AttachArgs {
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default (`cw org set` changes that)"
    )]
    pub(crate) org: Option<String>,
    #[arg(value_name = "ENV", help = "Environment name or ID")]
    pub(crate) environment: Option<String>,
    /// A second positional, refused with the `--session` spelling.
    #[arg(hide = true, value_name = "SESSION")]
    pub(crate) retired_session: Vec<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "SESSION",
        help = "Session name or ID; without ENV, in the selected environment"
    )]
    pub(crate) session: Option<String>,
    #[arg(
        long,
        value_enum,
        value_name = "MODE",
        help = "Layout mode: auto (sidebar on wide terminals), screen (full-screen), or sidebar"
    )]
    pub(crate) view: Option<osc_bridge::ViewMode>,
}

#[derive(Debug, Args)]
pub(crate) struct UiArgs {
    #[arg(
        long,
        value_enum,
        value_name = "MODE",
        conflicts_with_all = ["rail", "picker"],
        help = "Layout mode: auto (sidebar on wide terminals), screen (full-screen), or sidebar"
    )]
    pub(crate) view: Option<osc_bridge::ViewMode>,
    #[arg(
        long,
        conflicts_with = "picker",
        help = "Run as a docked VM & sessions rail inside a Rex split pane (opens sibling Rex panes with zero nested VT)"
    )]
    pub(crate) rail: bool,
    #[arg(
        long,
        help = "Open the interactive fuzzy VM, Sessions & Attention picker directly"
    )]
    pub(crate) picker: bool,
    #[arg(
        long,
        requires = "picker",
        help = "Print the chosen attach target on stdout instead of attaching (for multiplexers and plugins)"
    )]
    pub(crate) emit_target: bool,
}

#[derive(Debug, Args)]
pub(crate) struct LogsArgs {
    #[arg(
        value_name = "ENV",
        help = "Environment name or ID; defaults to the selected environment"
    )]
    pub(crate) environment: Option<String>,
    /// A second positional, refused with the `--session` spelling.
    #[arg(hide = true, value_name = "SESSION")]
    pub(crate) retired_session: Vec<String>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID (same as ENV)"
    )]
    pub(crate) in_environment: Option<String>,
    #[arg(
        long,
        value_name = "SESSION",
        help = "Show this session's saved output"
    )]
    pub(crate) session: Option<String>,
    #[arg(
        long,
        conflicts_with = "session",
        help = "Show how the environment was set up (cloud provisioning/setup logs, or a local VM's bounded install/startup log)"
    )]
    pub(crate) setup: bool,
    #[arg(short, long, help = "Follow new output")]
    pub(crate) follow: bool,
    #[arg(
        short,
        long,
        help = "Session output: number of lines to show from the end"
    )]
    pub(crate) tail: Option<u32>,
    #[arg(long, help = "Session output: keep ANSI escape codes")]
    pub(crate) raw: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputFormat {
    Json,
    Text,
}

mod api_keys;
mod cache;
pub(crate) use cache::*;
pub(crate) mod audit;
mod checkpoint;
mod collaboration;
mod core;
mod current_environment;
mod environment;
mod export;
mod feedback;
pub(crate) mod flat;
pub(crate) mod fork;
mod hosts;
pub(crate) mod inventory;
mod launch_setup;
pub(crate) mod lifecycle_output;
mod login;
pub(crate) mod mesh_commands;
mod message_target;
mod move_env;
mod organizations;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod placement_choice;
mod platform_commands;
mod policy;
pub(crate) mod project_file;
mod secrets;
pub(crate) mod sessions;
mod snapshot;
mod ssh_trust;
mod storage_placement;
mod tailnet_shell;

pub(crate) use api_keys::*;
pub(crate) use checkpoint::*;
pub(crate) use collaboration::*;
pub(crate) use core::*;
pub(crate) use current_environment::{handle_current_command, handle_use_command};
pub(crate) use environment::*;
pub(crate) use export::handle_export;
pub(crate) use feedback::{FEEDBACK_LONG_ABOUT, FeedbackArgs, handle_feedback_command};
#[cfg(test)]
pub(crate) use flat::env_operation;
pub(crate) use flat::{HelpArgs, RetiredEnvArgs};
pub(crate) use fork::{ForkArgs, handle_fork_command};
pub(crate) use hosts::{
    HOST_LONG_ABOUT, HostCommand, HostsArgs, handle_host_command, handle_hosts_command,
};
pub(crate) use login::{LoginArgs, handle_login_command};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use mesh_commands::owner::LocalMeshOwner;
pub(crate) use mesh_commands::retained::StateDir as MeshStateDir;
pub(crate) use mesh_commands::*;
pub(crate) use move_env::handle_move;
pub(crate) use organizations::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use placement_choice::{
    LocalAnswer, PlacementChoice, choose_placement, report_cloud_answered,
};
pub(crate) use platform_commands::*;
pub(crate) use policy::*;
pub(crate) use secrets::*;
pub(crate) use sessions::*;
pub(crate) use snapshot::*;
pub(crate) use ssh_trust::*;

#[cfg(test)]
mod tests {
    use super::*;
    include!("tests/core.rs");
    include!("tests/network_delete.rs");
    include!("tests/environment.rs");
    include!("tests/runtime.rs");
    include!("tests/run.rs");
    include!("tests/platform.rs");
    include!("tests/sessions.rs");
    include!("tests/collaboration.rs");
    include!("tests/ssh_trust.rs");
    include!("tests/output_and_placement.rs");
}
