// Predates these workspace lints; #4125 tracks removing the allow.
#![allow(clippy::undocumented_unsafe_blocks, clippy::unwrap_used)]

mod build_record;
mod command_line;
pub mod completion;
use command_line::requested_json_output;
mod activation_refusal;
#[cfg(target_os = "linux")]
mod confidential_kbs_request;
pub mod config;
mod console_client;
mod credit_refusal;
mod placement_scope;
mod plan_refusal;
use placement_scope::validate_placement_scope;
mod environment_client;
mod error_report;
mod help_sections;
#[cfg(test)]
pub(crate) use help_sections::HELP_SECTIONS;
use help_sections::{cli_command, cli_command_with};
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
#[cfg(target_os = "linux")]
mod guest_oci_pull;
#[cfg(target_os = "linux")]
mod hosted_access;
#[cfg(unix)]
mod hosted_binding;
#[cfg(unix)]
mod hosted_daemon;
#[cfg(target_os = "linux")]
#[doc(hidden)]
// Public only for the hosted guest fixture (`codewire-cli-bin`'s
// `hosted_guest` example), which runs this loop without the daemon.
pub mod hosted_egress;
#[cfg(unix)]
mod hosted_exec;
#[cfg(target_os = "linux")]
mod hosted_hibernate;
#[cfg(target_os = "linux")]
mod hosted_identity;
#[cfg(target_os = "linux")]
pub mod hosted_listener;
#[cfg(target_os = "linux")]
mod hosted_suspend;
mod identity_token;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod local_runtime_pin;
mod mesh;
mod organization_client;
mod output;
#[cfg(target_os = "linux")]
mod platform_cw_runtime;
#[cfg(target_os = "linux")]
mod pod_api_proxy;
#[cfg(unix)]
mod pod_runtime_ready;
#[cfg(target_os = "linux")]
mod pod_tailnet;
mod presentation;
mod process;
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    path = "public_fetch_windows.rs"
)]
mod public_fetch;
mod reworded;
mod sandbox_api_client;
mod secret_client;
mod session_precondition;
#[cfg(target_os = "linux")]
mod snapshot_clear;
mod tailnet_ssh;
mod terminal_attach;
pub(crate) mod time_util;
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    path = "update_windows.rs"
)]
mod update;
mod wsl_delegate;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use commands::LocalMeshOwner;
#[cfg(unix)]
pub use hosted_exec::run_hosted_exec_from;
#[cfg(target_os = "linux")]
pub use platform_cw_runtime::redirect_from as redirect_platform_cw_default_from;
#[cfg(target_os = "linux")]
pub use platform_cw_runtime::run_from as run_platform_cw_runtime_from;
#[cfg(unix)]
pub use pod_runtime_ready::run_pod_runtime_ready_from;
#[cfg(target_os = "linux")]
pub use snapshot_clear::run_snapshot_clear_from;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::{Command as ProcessCommand, Stdio};
use std::time::{Duration, Instant};

use anyhow::Context;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use codewire_client::{
    ApiKey, AuthUser as PlatformUser, CreateApiKeyRequest, OAuthClient, OAuthCredentials,
    OAuthUserInfo,
};
use config::{OsEnv, ResolvePaths};
use console_client::{BillingOverview, ConsoleClient};
use environment_client::{CreateEnvironmentPortRequest, EnvironmentClient, EnvironmentPort};
use mesh::{MeshClient, Node, RedeemedNodeEnrollment};
use organization_client::{
    Acceptance, CreateInvitationRequest, CreateOrgRequest, CreatePresetRequest, CreatedInvitation,
    InvitationEmail, Member, OrgInvitation, OrgWithRole, OrganizationClient,
    OrganizationDeletionOutcome, OrganizationDeletionStart, PendingInvitation, Preset,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use presentation::EnvironmentDaemonRepair;
use presentation::{
    CreateEnvironmentRequest, Environment, EnvironmentAccessGrant, EnvironmentDaemonStatus,
    EnvironmentLog, EnvironmentResizeResources, EnvironmentTrustReport, ExtendTtlRequest,
    GrantEnvironmentAccessRequest, PrepareEnvironmentRequest, StatusResponse,
};
use secret_client::{CreateSecretProjectRequest, SecretClient, SecretMetadata, SecretProject};

// The effective compiled version: `CODEWIRE_VERSION` when the build set it,
// otherwise the workspace version, read from this cw's embedded build record.
use build_record::cli_version;
pub use build_record::{EmbeddedBuildInfo, init_build_info};

/// What `main` runs before anything else: a completion request is answered
/// and exits, and `cw __hosted-daemon` takes its inherited listener before
/// any thread starts (#5602).
pub fn before_runtime() {
    completion::answer_if_requested();
    #[cfg(target_os = "linux")]
    hosted_listener::take_before_runtime();
}

/// Reassert a credential-bearing child's non-dumpable state immediately after
/// `execve`, which resets this flag for an ordinary executable. The selected
/// hidden entrypoint performs its remaining confinement checks.
#[cfg(target_os = "linux")]
pub fn prepare_local_credential_broker_process() -> std::io::Result<()> {
    // SAFETY: this scalar prctl affects only the current broker process.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Docker CLI invokes `docker-credential-codewire <action>` when `credHelpers`
/// names `"codewire"` (#5967). Detected via `argv[0]` before normal CLI
/// startup so no ambient config or store loads.
#[cfg(target_os = "linux")]
pub fn is_docker_credential_helper(program: &std::ffi::OsStr) -> bool {
    std::path::Path::new(program).file_name()
        == Some(std::ffi::OsStr::new("docker-credential-codewire"))
}

/// Serve the read-only Docker credential helper protocol (`get` returns only
/// non-secret username + per-environment static `cwp1_` placeholder; `store`,
/// `erase`, and `list` are refused). Returns process exit code.
#[cfg(target_os = "linux")]
pub fn run_docker_credential_helper(action: &str) -> i32 {
    use std::io::Read as _;

    let docker_dir = env::var_os("DOCKER_CONFIG")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".docker")));
    let Some(docker_dir) = docker_dir else {
        eprintln!("credentials not found in native keychain");
        return 1;
    };
    let entries = match codewire_daemon::docker_config::DockerRegistryConfig::new(docker_dir)
        .read_entries()
    {
        Ok(entries) => entries,
        Err(_) => {
            eprintln!("credentials not found in native keychain");
            return 1;
        }
    };
    let mut stdin_buf = String::new();
    let _ = std::io::stdin().take(1024).read_to_string(&mut stdin_buf); // Best-effort bounded stdin read for Docker helper protocol.
    match codewire_daemon::docker_config::handle_docker_credential_helper(
        action, &stdin_buf, &entries,
    ) {
        Ok(json) => {
            println!("{json}");
            0
        }
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

/// The repository executor gives Git this private symlink to the current cw
/// binary, allowing a shell-free SSH trampoline before normal CLI startup.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn is_local_git_ssh_helper(program: &std::ffi::OsStr) -> bool {
    std::path::Path::new(program).file_name()
        == Some(std::ffi::OsStr::new(
            codewire_local_credentials::SSH_HELPER_BASENAME,
        ))
}

/// Execute fixed stock SSH under the isolated repository's captured parent,
/// pinned public host trust and selected agent. No normal configuration loads.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn run_local_git_ssh_helper(arguments: Vec<std::ffi::OsString>) -> std::io::Result<()> {
    commands::run_git_ssh_helper(arguments)
        .map_err(|_| std::io::Error::other("repository SSH failed"))
}
const LOCAL_WORKSPACE_PATH: &str = "/workspace";
const DEFAULT_LOCAL_MESH_URL: &str = "http://127.0.0.1:18090";
const DEFAULT_LOCAL_MESH_LISTEN_ADDR: &str = "127.0.0.1:18090";
const DEFAULT_LOCAL_DERP_URL: &str = "http://127.0.0.1:18091";
const DEFAULT_LOCAL_DERP_LISTEN_ADDR: &str = "127.0.0.1:18091";
const LOCAL_MESH_RUNTIME_FILE: &str = "mesh_runtime.json";
const LOCAL_MESH_OWNER_CONTEXT_FILE: &str = "mesh_owner.json";
const LOCAL_MESH_LOG_FILE: &str = "codewire-mesh.log";
const LOCAL_DERP_LOG_FILE: &str = "codewire-derp.log";

#[derive(Debug, Parser)]
#[command(
    name = "cw",
    version = cli_version(),
    about = "Codewire CLI",
    disable_help_subcommand = true
)]
struct Cli {
    #[arg(
        short,
        long,
        global = true,
        value_name = "SERVER",
        help = "Codewire server name or URL override"
    )]
    server: Option<String>,
    /// The one placement source every command reads (`Globals::placement`).
    /// Accepted before or after the command; never declared again by a
    /// subcommand, so no second `--local` exists to collide with it.
    #[arg(
        long,
        global = true,
        help = "Target local environments (credentials and secrets: local storage)"
    )]
    local: bool,
    #[arg(
        long,
        global = true,
        help = "Target cloud environments (credentials and secrets: cloud storage)"
    )]
    cloud: bool,
    #[command(subcommand)]
    command: Command,
}

impl Cli {
    /// The explicit placement. Clap checks conflicts only within one parse
    /// level, while a global's values reach the root from any level, so
    /// `cw --local ls --cloud` is refused here.
    fn placement(&self) -> anyhow::Result<Option<EnvironmentPlacement>> {
        match (self.local, self.cloud) {
            (true, true) => {
                anyhow::bail!("--local and --cloud select different placements; pass only one")
            }
            (true, false) => Ok(Some(EnvironmentPlacement::Local)),
            (false, true) => Ok(Some(EnvironmentPlacement::Platform)),
            (false, false) => Ok(None),
        }
    }
}

#[derive(Clone, Debug)]
struct Globals {
    server: Option<String>,
    /// `--local` or `--cloud`, read by every command that accepts one.
    placement: Option<EnvironmentPlacement>,
    /// `--org` of a session command: the organization for this invocation.
    org: Option<String>,
}

impl Globals {
    /// These globals for one command that chose an organization.
    fn with_org(&self, org: Option<String>) -> Self {
        Self {
            org: org.or_else(|| self.org.clone()),
            ..self.clone()
        }
    }
}

mod commands;

use commands::*;

#[derive(Debug, Subcommand)]
enum Command {
    #[command(about = "Inspect Codewire CLI configuration")]
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    #[command(about = "Generate or install shell completion scripts")]
    Completion(CompletionArgs),
    #[command(about = "Diagnose installation and environment problems")]
    Doctor(DoctorArgs),
    #[command(about = "Upgrade the CLI, inspect versions, or roll back")]
    Upgrade(update::UpgradeArgs),
    #[command(about = "Install this cw as a managed, versioned installation")]
    Install(update::InstallArgs),
    #[command(
        visible_alias = "servers",
        about = "List, switch, and manage saved Codewire servers"
    )]
    Server(ServerArgs),
    #[command(about = "Sign in to Codewire")]
    Login(LoginArgs),
    #[command(
        about = "Set up Codewire, the local runtime, and SSH integration",
        long_about = "Connect to a Codewire server, sign in, choose or create a default organization, and configure OpenSSH integration.\n\nWith --local, install and verify the local VM runtime instead of signing in. `cw setup ssh` writes only the OpenSSH integration."
    )]
    Setup(SetupArgs),
    #[command(about = "Sign out of Codewire")]
    Logout,
    #[command(about = "Show current user and server")]
    Whoami(WhoamiArgs),
    #[command(about = "Issue a user token from your sign-in")]
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    #[command(about = "Send feedback to the Codewire team", long_about = FEEDBACK_LONG_ABOUT)]
    Feedback(FeedbackArgs),
    #[command(about = "Publish, list, download, and share Codewire Artifacts")]
    Artifacts {
        #[command(subcommand)]
        command: ArtifactsCommand,
    },
    #[command(
        about = "Let this computer provide VMs for your organization (a host; preview)",
        long_about = HOST_LONG_ABOUT
    )]
    Host {
        #[command(subcommand)]
        command: HostCommand,
    },
    #[command(about = "List your organization's hosts (preview)")]
    Hosts(HostsArgs),
    #[command(
        about = "Select the current environment; without ENV, choose from a list",
        long_about = "Select the current environment, which commands use when no environment is named.\n\nWith ENV, select it by name or ID; --local or --cloud says where to look when a name exists in both. Without ENV, choose from a searchable list of local and cloud environments (--local or --cloud filters it): arrow keys move, typing filters, Enter selects, Escape cancels without changing the selection. Selecting a stopped environment does not start it. Outside an interactive terminal, ENV is required."
    )]
    Use(UseTargetArgs),
    #[command(about = "Show the current environment")]
    Current(CurrentTargetArgs),
    #[command(
        about = "Write a codewire.yaml project file",
        long_about = "Initialize codewire.yaml from direct environment flags.\n\nExamples:\n  cw init\n  cw init --image workspace --install \"pnpm install\" --startup \"pnpm dev\""
    )]
    Init(InitArgs),
    #[command(
        about = "Open a running environment in VS Code",
        long_about = "Open VS Code connected to a running environment via Remote-SSH, through its `cw-cloud-<id>` alias, `cw-host-<host>-<id>` for an environment on an enrolled host, or `cw-local-<id>` for a local VM. Ensures your SSH config is up to date before launching VS Code with the vscode:// URI scheme.\n\nExamples:\n  cw vscode app\n  cw --local vscode my-vm --folder /workspace/my-repo\n\nA local VM must be running, and created by this cw: Remote-SSH reaches its server through port forwarding, which an older VM runtime refuses."
    )]
    Vscode(VscodeArgs),
    #[command(
        about = "Connect a running environment to T3 Code",
        long_about = "Prepare a running cloud sandbox or local VM for T3 Code over OpenSSH (`cw-cloud-<id>`, `cw-host-<host>-<id>`, or `cw-local-<id>`). Ensures your managed SSH config is up to date and prints the SSH host alias for T3 Code's Settings -> Environments -> Add environment -> SSH.\n\nExamples:\n  cw t3 app\n  cw --local t3 my-vm\n  cw t3 app --print-host"
    )]
    T3(T3Args),
    #[command(
        about = "Show an environment's graphical desktop",
        long_about = "Start the environment's graphical desktop if it is not running, connect to it through OpenSSH, and open it in this computer's VNC viewer. Programs started in the environment while the desktop runs draw on it.\n\nExamples:\n  cw desktop app\n  cw desktop app --no-open\n  cw desktop app --status\n  cw desktop app --stop\n\nCtrl-C closes the connection and leaves the desktop running; --stop ends it. On macOS the built-in viewer opens without asking. Elsewhere cw prints a password for the viewer to ask for."
    )]
    Desktop(DesktopArgs),
    #[command(
        alias = "browsers",
        about = "Create cloud browsers or control a Sandbox's managed Chromium",
        long_about = "Create and manage ephemeral cloud browser sessions, or start, inspect, mint CDP connect URLs for, and stop the managed Chromium browser inside an existing cloud Sandbox.\n\nExamples:\n  cw browser create --timeout 600\n  cw browser ls\n  cw browser get <id>\n  cw browser delete <id>\n  cw browser start app\n  cw browser url app\n  cw browser status app\n  cw browser stop app"
    )]
    Browser(BrowserArgs),
    #[command(
        about = "Open a shell session in the selected or named environment",
        long_about = "Open a login shell in a new session:\n  cw shell ENV\n  cw shell --in ENV\n  cw shell                         (in the selected environment)\n\nThe shell ends when you leave it, as `ssh` does, and cw exits with its status; every key goes to it, Ctrl-] included. A shell whose connection drops waits 10 minutes for `cw attach ENV --session SESSION` before it ends.\n\nWith --durable, the shell is a named session that keeps running: detach with Ctrl-], then d, and `cw attach ENV --session SESSION` reconnects."
    )]
    Shell(EnvironmentShellArgs),
    #[command(name = "ssh", hide = true, about = "OpenSSH integration helpers")]
    Ssh {
        #[command(subcommand)]
        command: SshCommand,
    },
    #[command(
        about = "Run a command in an environment, such as a server, tests or an agent",
        long_about = "Run a command in a new session:\n  cw run npm run dev               (in the selected environment)\n  cw run --in ENV [--env KEY[=VALUE]] npm test\n  cw run --in ENV -- npm test --in x   (after --, every word is the command's)\n\nOpen an agent's own terminal UI in a new session:\n  cw run claude --in ENV [--name SESSION] [-- AGENT_ARGS]\n  cw run codex                     (in the selected environment)\n  cw run                           (asks which agent)\n\nStart a managed conversation (queued messages and recorded results):\n  cw run --in ENV --agent claude --name review --detach [--prompt TEXT]\n\ncw's options go before the command; everything after the command is the command's. An option of cw's written after the command, such as `cw run npm test --in app`, is refused with the line that means it. A first word of claude or codex opens that agent; `cw run -- claude` runs the claude command itself. --name names the new session and never reuses one. Detach with Ctrl-], then d; reconnect with `cw attach ENV --session SESSION`.\n\nA foreground run returns when its command exits (with the command's status at a terminal), keeping the session and its saved output. A session ends when its command exits, and any process the command left running is ended with it, `nohup` and `disown` jobs included. To keep a server running, run it in its own session, such as `cw run --in ENV --name dev --detach -- npm run dev`, or start it with `setsid`."
    )]
    Run(EnvironmentRunArgs),
    #[command(
        about = "Run a command once in an environment: no session, its exit status is cw's",
        long_about = "Run a command once and wait for it, as ssh HOST COMMAND does:\n  cw exec npm test                  (in the selected environment)\n  cw exec --in ENV [-w DIR] [-e KEY[=VALUE]] make build\n  cw exec -t --in ENV htop          (with a terminal)\n\nNothing is kept: no session is made and `cw ls` never shows it. Its output streams here, stdin is passed through, and cw exits with the command's exit status. In the background of its terminal, as under `timeout` without `--foreground`, cw doesn't read that terminal and the command gets no input. That is decided when cw exec starts, so a later `fg` gives none either; `< /dev/null` gives none anywhere. Ctrl-C, or losing the connection, ends it and any process it started in the background. For something that keeps running when you leave, such as a server or an agent, use `cw run --detach`, or start it with `setsid`.\n\ncw's options go before the command; everything after the command is the command's. An option of cw's written after the command is refused with the line that means it."
    )]
    Exec(ExecArgs),
    #[cfg(unix)]
    #[command(name = "_host-daemon", hide = true)]
    HostDaemon(HostDaemonArgs),
    #[command(
        about = "Write acknowledged input to a terminal or command session",
        long_about = "Write text, then a newline, to a session's terminal:\n  cw send ENV --session SESSION TEXT [--no-newline]\n  cw send --session SESSION TEXT   (in the selected environment)\n\nSend one key instead of text:\n  cw send ENV --session SESSION --key ctrl-c"
    )]
    Send(SendArgs),
    #[command(
        about = "Wait for a session, private agent message (`cw msg`), or inbox report",
        long_about = "Wait for a session to finish, printing its output:\n  cw wait ENV --session SESSION\n  cw wait --session SESSION        (in the selected environment)\n\nWait for a managed message's result (or the first of several with --any):\n  cw wait --message MESSAGE_ID\n  cw wait --any --message ID1 --message ID2\n\nLevel-triggered wait for unread inbox reports (never mutates ack cursor):\n  cw wait --inbox [ENV] [--all] [--status blocked]"
    )]
    Wait(WaitArgs),
    #[command(
        about = "Stop an environment; --session stops one session",
        long_about = "Stop a whole environment:\n  cw stop ENV\n\nStop one session, asking before stopping its running children:\n  cw stop ENV --session SESSION\n  cw stop --session SESSION        (in the selected environment)\n\n--all, with --session, also stops every running descendant without asking."
    )]
    Stop(StopArgs),
    #[command(
        about = "Restart a local environment, or one session with --session",
        long_about = "Restart a whole local environment (cloud environments restart sessions only):\n  cw restart ENV\n\nRestart one retained session with its canonical identity:\n  cw restart ENV --session SESSION\n  cw restart --session SESSION     (in the selected environment)"
    )]
    Restart(SessionScopeArgs),
    #[cfg(unix)]
    #[command(
        about = "Send private text, a key, or a durable agent message (pair with `cw wait`)",
        long_about = "Send text or a named key to a session:\n  cw msg ENV TEXT                    (its one running session)\n  cw msg ENV --session SESSION TEXT\n  cw msg --session SESSION TEXT      (in the selected environment)\n  cw msg ENV --session SESSION --key down\n\nThe words after the environment are the text; quotes are optional. With several running sessions and no --session, cw asks at a terminal and otherwise names them. A terminal session receives the text and Enter through its terminal input, and cw reports the write, not what the program did with it. With --key (enter, escape, tab, up, down, left, right, ctrl-c), cw writes that single key to a terminal session with no Enter appended. A managed agent conversation (started with `cw run --agent`) receives a durable message; cw prints its ID and state, and `cw wait --message ID` waits for its result."
    )]
    Msg(AgentMessageArgs),
    #[cfg(unix)]
    #[command(about = "Steer the current turn of a managed agent")]
    Steer(AgentMessageArgs),
    #[cfg(unix)]
    #[command(
        about = "Interrupt the current managed agent turn",
        long_about = "Interrupt a managed conversation's running task:\n  cw interrupt ENV --session SESSION\n  cw interrupt --session SESSION   (in the selected environment)"
    )]
    Interrupt(SessionSelectorArgs),
    #[cfg(unix)]
    #[command(
        about = "Read private agent messages and status reports (pair with `cw wait --inbox`)",
        long_about = "Show unread reports and managed conversation messages in one environment:\n  cw inbox [ENV] --unread --all [--status blocked] [--from worker-b]\n  cw inbox [ENV] --ack MESSAGE_ID\n  cw inbox [ENV] --ack-all\n  cw inbox ENV --session SESSION\n\nReading with --unread never mutates the ack cursor; acknowledge explicitly with --ack or --ack-all."
    )]
    Inbox(InboxArgs),
    #[cfg(unix)]
    #[command(
        about = "Send a private status report to a coordinator's inbox (pair with `cw wait`)",
        long_about = "Push a passive status report into a coordinator's environment mailbox without interrupting its active turn or typing into its terminal:\n  cw report PEER --status done --meta pr=7712 \"PR ready for review\"\n  cw report --status blocked \"Waiting on CI runner\"\n\nFails fast with `target_offline` when the coordinator environment is not running; retry safely with the same `--request-id`."
    )]
    Report(ReportArgs),
    #[cfg(unix)]
    #[command(name = "_agent-driver", hide = true)]
    AgentDriver(AgentDriverArgs),
    #[cfg(target_os = "linux")]
    #[command(name = "_agent-control", hide = true)]
    AgentControl(AgentControlArgs),
    #[cfg(target_os = "linux")]
    #[command(name = "_agent-peer", hide = true)]
    AgentPeer(AgentPeerArgs),
    /// Retired `env` namespace: only the updater hand-off is accepted;
    /// anything else is refused with its flat spelling (`commands/flat.rs`).
    #[command(name = "env", hide = true, disable_help_flag = true)]
    Env(RetiredEnvArgs),
    #[command(about = "Show usage and billing overview")]
    Cost(CostArgs),
    #[command(alias = "orgs", about = "Manage organizations")]
    Org {
        #[command(subcommand)]
        command: Option<OrgCommand>,
    },
    #[command(alias = "keys", about = "Manage API keys")]
    ApiKeys {
        #[command(subcommand)]
        command: ApiKeyCommand,
    },
    #[command(alias = "presets", about = "Manage environment presets")]
    Preset {
        #[command(subcommand)]
        command: PresetCommand,
    },
    #[command(about = "Manage secrets and secret projects")]
    Secrets(SecretsArgs),
    #[command(about = "Manage credentials and profiles")]
    Credentials(CredentialsArgs),
    #[command(
        about = "Manage sandbox identity: groups, audiences and minting",
        long_about = IDENTITY_LONG_ABOUT
    )]
    Identity(IdentityArgs),
    #[command(about = "Manage organization build cache OIDC rules and scopes")]
    Cache(CacheArgs),
    #[command(
        about = "Manage network policies: which destinations an environment may reach",
        long_about = "Manage network policies: which destinations an environment may reach.\n\nA network policy is named and reusable, and every edit makes a new revision. `open` (every public destination on any TCP port, the default), `web` (every public destination on TCP 22, 80 and 443) and `locked` (nothing) are built in. This is not `cw network`, which manages Mesh networks."
    )]
    Policy(PolicyArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(
        about = "Run commands, shells, or containers on this computer behind Codewire's credential proxy",
        long_about = "\
Run any command, shell, or container on this computer behind Codewire's credential proxy.

How credentials and environment variables work together:
  Proxied (real keys stay outside the process):
    • --profile attaches credentials from `cw credentials` (Claude, Codex, Antigravity,
      OpenAI, Gemini, GitHub, SSH, host-bound tokens). Tools receive per-session `cwp1_…`
      placeholders, isolated agent login dirs, or a sign-only `SSH_AUTH_SOCK` — never
      touching `~/.claude`, `~/.codex`, or `~/.gitconfig`.
    • Host-bound secrets (`cw secrets … set KEY --host HOST`) also arrive under `KEY` as
      `cwp1_…` placeholders and are swapped only on HTTPS requests to `HOST`.
  Plain (readable environment variables):
    • Plain secrets (`--secrets`, `--user-secrets`, `--org-secrets`), `--env-file`, and
      `-e / --env` are injected under their original names (`DATABASE_URL`, `PORT`).

Examples:
  cw proxy run claude                                     # default profile or codewire.yaml
  cw proxy run --local --profile work -- codex            # profile stored on this computer
  cw proxy run --cloud --secrets myapp/dev npm run dev    # cloud secrets + default profile
  cw proxy run --secrets myapp/dev --env-file .env.local pytest
  cw proxy shell --profile work --secrets myapp/dev       # interactive $SHELL session
  cw proxy serve --bind container --secrets myapp/dev     # session.env + CA for Docker",
        after_help = "\
What to do next:
  1. Connect a provider credential:   cw credentials add
  2. Store a proxy-bound app secret:  cw secrets set STRIPE_KEY --host api.stripe.com
  3. Store a plain app secret:        cw secrets set DATABASE_URL
  4. Preview hosts & env vars first:  cw proxy run --dry-run -- true
  5. Need full VM isolation instead?  cw create --local --path .   (or `cw create --cloud`)"
    )]
    Proxy(ProxyArgs),
    #[command(
        about = "Show a cloud Sandbox's audit log: access, lifecycle, policy, refusals and credential use",
        long_about = "Show what happened to a cloud Sandbox and through it, newest first, grouped by day: who opened a terminal, SSH, exec, desktop or preview session and from where; created, started, stopped and resized it; changed its network policy; what its network policy refused; and which credentials it used. The last 7 days unless --since says otherwise; events are kept 90 days.\n\n  cw audit app\n  cw audit app --kind refused\n  cw audit app --since 24h --output json\n\nOwners and admins read every Sandbox's log; a member reads the logs of Sandboxes they can open. A local VM has no audit log; its refusals are in `cw --local policy log ENV`."
    )]
    Audit(commands::audit::AuditArgs),
    #[command(
        about = "Save, list and remove disk snapshots of environments",
        long_about = "Save, list and remove disk snapshots.\n\nWith --cloud, a snapshot is a hosted environment's workspace disk, private to you, with Codewire's delivered sign-ins cleared from it. Cloud sandboxes on the standard runtime can be snapshotted while running without stopping them; other runtimes must be stopped. It is kept on the storage node that holds the environment's disk and is not backed up: if that node is lost, so is the snapshot. Start environments from one with `cw --cloud create --snapshot NAME [--count N]`; each gets fresh identity.\n\nLocally, a disk snapshot is a reusable copy of a stopped local VM's disks on this host, made in about a second where the filesystem shares blocks between files. Start environments from one with `cw create --local --snapshot NAME [--count N]`; each gets fresh identity.\n\n  cw --cloud snapshot create app --name good-toolchain\n  cw stop app\n  cw snapshot create app --name good-toolchain\n  cw create --local --snapshot good-toolchain --count 3\n  cw snapshot ls\n  cw snapshot rm good-toolchain"
    )]
    Snapshot(SnapshotArgs),
    #[command(
        about = "Inspect, resume, and cancel durable cloud operations",
        long_about = "Inspect, resume, and cancel durable cloud operations (`op_…`).\n\nShows the last completed step, current step, last progress timestamp, surviving workspace disk state (`intact`, `unchanged`, `partially_written`, `unknown`), typed failure reasons, and safe next actions. Resuming an interrupted operation is idempotent and never creates a duplicate sandbox.\n\n  cw ops ls --env app\n  cw ops get op_… -o json\n  cw ops resume op_…\n  cw ops cancel op_…"
    )]
    Ops(OpsArgs),
    #[command(
        about = "Save, restore and remove VM checkpoints of running VMs",
        long_about = "Save, restore and remove VM checkpoints.\n\nWith --cloud, a VM checkpoint is a per-Sandbox live save point (memory and disk) on a running or suspended standard cloud Sandbox, for in-place restore. Checkpoints stay with their Sandbox (up to 10 per Sandbox) and are deleted automatically when it is destroyed.\n\nLocally, a VM checkpoint saves a running local VM's memory, device state and disks at one instant, on this host. It holds everything the VM's memory held, delivered sign-ins included, and is never exported.\n\n  cw --cloud checkpoint save app --name before-refactor\n  cw --cloud checkpoint ls --env app\n  cw --cloud checkpoint restore before-refactor --env app --yes\n  cw checkpoint create app --name before-refactor\n  cw checkpoint ls\n  cw checkpoint inspect before-refactor\n  cw checkpoint restore before-refactor     (puts app back at that instant)\n  cw create --local --checkpoint before-refactor --name app-2\n                                            (runs it beside app instead)\n  cw checkpoint rm before-refactor"
    )]
    Checkpoint(CheckpointArgs),
    #[command(
        alias = "networks",
        about = "Private Mesh networks for sandbox-to-sandbox TCP/HTTP and nodes",
        long_about = "Manage private Mesh networks for environments and nodes, enabling sandbox-to-sandbox TCP/HTTP traffic (`cw network connect NODE PORT`) without public exposure.\n\nChoose the Mesh with the global --cloud (Codewire Cloud Mesh, your platform's hosted Mesh) or --local (the local Mesh service from `cw mesh up`), or one endpoint with --mesh-url. Without them, the selected network's Mesh is used, else the one Mesh available. Every result names the Mesh, its endpoint and the organization."
    )]
    Network {
        #[command(subcommand)]
        command: NetworkCommand,
    },
    #[command(about = "Manage local Codewire Mesh configuration")]
    Mesh {
        #[command(subcommand)]
        command: MeshCommand,
    },
    #[command(name = "__hosted-daemon", hide = true)]
    HostedDaemon,
    /// Prints machine-readable JSON capabilities of this hosted guest `cw`
    /// binary so `cw-metal-worker` can gate protocol-dependent fast paths
    /// (such as async `WorkspaceAccess` fetch after inline vsock bind, #8707)
    /// fail-closed against older `pod-runtime` images.
    #[command(name = "__hosted-capabilities", hide = true)]
    HostedCapabilities,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__exec-mux", hide = true)]
    ExecMux,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__native-supervisor", hide = true)]
    NativeSupervisor(NativeSupervisorArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__native-runner", hide = true)]
    NativeRunner(NativeRunnerArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__native-image-builder", hide = true)]
    NativeImageBuilder(NativeImageBuilderArgs),
    /// The one container of a `standard` sandbox Pod: boots its VM (#5602).
    /// It takes no arguments; admission pins the image and its entrypoint.
    #[cfg(target_os = "linux")]
    #[command(name = "__pod-runtime", hide = true)]
    PodRuntime,
    /// Build-time helper for `images/pod-runtime/Dockerfile`: pre-bakes the
    /// read-only `cw-runtime` ext4 catalog beside `cw-runtime.lock.json` (#5602).
    #[cfg(target_os = "linux")]
    #[command(name = "__pod-runtime-prepare-catalog", hide = true)]
    PodRuntimePrepareCatalog,
    /// Host-only helper invoked by orchestration over `pods/exec` to stage a
    /// one-shot encrypted RAM blob upload grant into `/codewire/run` before
    /// SIGTERM hibernate on raw Block PVC Pods (#8320).
    #[cfg(target_os = "linux")]
    #[command(name = "__pod-runtime-stage-ram-blob-grant", hide = true)]
    PodRuntimeStageRamBlobGrant,
    /// Host-only helper invoked by orchestration over `pods/exec` to stage a
    /// one-shot target live-migration mTLS bundle into `/codewire/run` (#8023).
    #[cfg(target_os = "linux")]
    #[command(name = "__pod-runtime-stage-live-migration-receive", hide = true)]
    PodRuntimeStageLiveMigrationReceive,
    /// Host-only helper invoked by orchestration over `pods/exec` to stage a
    /// one-shot source live-migration send request into `/codewire/run` (#8023).
    #[cfg(target_os = "linux")]
    #[command(name = "__pod-runtime-stage-live-migration-send", hide = true)]
    PodRuntimeStageLiveMigrationSend,
    /// Isolated Phase 1 arbitrary-OCI pull+unpack helper invoked by guest init
    /// inside a `Seed::for_oci_pull` VM.
    #[cfg(target_os = "linux")]
    #[command(name = "__guest-oci-pull", hide = true)]
    GuestOciPull(guest_oci_pull::GuestOciPullArgs),
    /// Pinned-CA HTTPS JSON request helper invoked by `codewire-vmm-guest-probe`
    /// inside an AMD SEV-SNP guest to speak Trustee KBS RCAR v0 (`For #76`).
    #[cfg(target_os = "linux")]
    #[command(name = "__confidential-kbs-request", hide = true)]
    ConfidentialKbsRequest,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__native-network-worker", hide = true)]
    NativeNetworkWorker(NativeNetworkWorkerArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__native-egress-broker", hide = true)]
    NativeEgressBroker(NativeEgressBrokerArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__native-mesh-transport", hide = true)]
    NativeMeshTransport(NativeMeshTransportArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__native-mesh-enrollment-broker", hide = true)]
    NativeMeshEnrollmentBroker(NativeMeshEnrollmentBrokerArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__native-mesh-peer-bridge", hide = true)]
    NativeMeshPeerBridge(NativeMeshPeerBridgeArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__local-credential-authority", hide = true)]
    LocalCredentialAuthority(LocalCredentialAuthorityArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__local-credential-authority-probe", hide = true)]
    LocalCredentialAuthorityProbe(LocalCredentialAuthorityProbeArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__local-credential-broker", hide = true)]
    LocalCredentialBroker(LocalCredentialBrokerArgs),
    #[cfg(target_os = "linux")]
    #[command(name = "__environment-launch", hide = true)]
    EnvironmentLaunch(EnvironmentLaunchArgs),
    #[cfg(target_os = "linux")]
    #[command(name = "__local-credential-broker-confinement-probe", hide = true)]
    LocalCredentialBrokerConfinementProbe {
        /// A file store's directory: the probe must read an entry in it and
        /// nothing beside it.
        #[arg(long)]
        file_store: Option<std::path::PathBuf>,
    },
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__local-git-repository-executor", hide = true)]
    LocalGitRepositoryExecutor(LocalGitRepositoryExecutorArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__local-provider-revocation-executor", hide = true)]
    LocalProviderRevocationExecutor(commands::revocation::LocalProviderRevocationExecutorArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(name = "__local-git-credential-helper", hide = true)]
    LocalGitCredentialHelper(LocalGitCredentialHelperArgs),
    #[cfg(all(target_os = "linux", feature = "local-broker-synthetic-smoke"))]
    #[command(name = "__local-credential-broker-synthetic-smoke-check", hide = true)]
    LocalCredentialBrokerSyntheticSmokeCheck,
    #[command(
        name = "ls",
        visible_alias = "list",
        about = "List environments, or sessions in one environment"
    )]
    Ls(ListArgs),
    #[command(
        about = "Attach to a session in an environment",
        long_about = "Attach to a running or exited session's terminal:\n  cw attach ENV --session SESSION\n  cw attach --session SESSION      (in the selected environment)\n  cw attach ENV                    (its only session, or a choice; scripts name --session)\n\nDetach from a running session with Ctrl-], then d; open the VM & sessions switcher with Ctrl-], then w; toggle sidebar mode with Ctrl-], then s; jump to a blocked session with Ctrl-], then a; restart an exited session with Ctrl-], then r."
    )]
    Attach(AttachArgs),
    #[command(about = "Open the interactive VM and sessions console")]
    Ui(UiArgs),
    #[command(
        about = "Show session output with --session, or setup logs with --setup",
        long_about = "Show a session's saved output, or how an environment was set up:\n  cw logs ENV --session SESSION [--follow]\n  cw logs --session SESSION        (in the selected environment)\n  cw logs ENV --setup [--follow]   (cloud or local VM; --follow on cloud)\n\n--setup shows provisioning, repository clones, and install/startup steps on cloud, or the bounded install/startup log (last 64 KiB) and exit status on a local VM.\n\nWithout --session or --setup, an interactive call selects the environment's only session or offers a choice; scripts must name one."
    )]
    Logs(LogsArgs),
    #[command(about = "Show configuration, state, and connection details")]
    Info(EnvInfoArgs),
    #[command(
        about = "Write an environment's saved configuration as codewire.yaml",
        long_about = "Write an environment's saved configuration as codewire.yaml:\n  cw export ENV                    (writes ./codewire.yaml)\n  cw export ENV --file PATH\n  cw export --in ENV --stdout\n\nThe file names repositories, setup commands, resources, ports, agents, and secret and credential references; it never holds their values or declared environment values. An existing file is kept unless --force. Export never starts or changes the environment, and reports what the file leaves out or applies only to this placement."
    )]
    Export(ExportArgs),
    #[command(
        about = "Move an environment to another host or to Codewire Cloud",
        long_about = "Move an environment's persistent state and configuration between hosts:\n  cw move ENV --to cloud [--stop] [--name NEW]\n  cw move ENV --to cloud --dry-run\n\nThe source local VM is kept intact and stopped; the destination gets a fresh environment identity. Matching CPU architectures include scrubbed /home/codewire by default; cross-architecture moves transfer /workspace only unless --include-home is passed. Private SSH keys (~/.ssh/id_*) and Codewire-delivered logins are excluded by default."
    )]
    Move(MoveArgs),
    #[command(
        about = "Create an environment without launching an agent",
        long_about = "Create a new environment from the nearest codewire.yaml and direct CLI flags; flags win over the file.\n\nThe search starts in the current directory (--path for --local) and goes up to the root of its Git repository; outside a Git repository only that directory is checked. --file selects another file. The create shows which configuration it uses before it starts.\n\nMultiple repos can be specified as positional args or with --repo flags, on both placements; each is cloned into its own path, and they replace the file's repositories.\nUse URL[@branch][::/workspace/path] to set a branch and optional checkout path per repo.\n\nWith --local, create a local VM; with --cloud, a cloud environment. A local VM mounts the current directory live by default (--path-mode mount), or clones listed repositories (--path-mode clone) unless you pass --path-mode mount. Starting an existing environment uses its saved configuration, never a changed file."
    )]
    Create(Box<EnvCreateArgs>),
    #[command(
        about = "Live-fork a running or suspended standard cloud Sandbox",
        long_about = "Create a direct ephemeral live fork of a running or suspended standard cloud Sandbox, cloning its live VM memory, running processes, and disk into a new Sandbox without saving a named snapshot:\n  cw --cloud fork ENV [--name NEW]\n  cw --cloud fork ENV --count 3 [--name-prefix worker]\n\nEach fork gets its own environment ID, name, preview URLs, SSH host key, tailnet IP, and fresh per-Pod interception CA. Only the source Sandbox's creator may fork it; secrets and credential profiles are never silently inherited (pass --profile, --secrets, --user-secrets, or --org-secrets to attach them explicitly).\n\nFor a stopped cloud Sandbox, take a disk snapshot (`cw --cloud snapshot create ENV`) and start from it with `cw --cloud create --snapshot NAME`. For a local VM, take a VM checkpoint or disk snapshot and run `cw create --local --checkpoint NAME` or `cw create --local --snapshot NAME`."
    )]
    Fork(ForkArgs),
    #[command(
        about = "Start an environment",
        long_about = "Start a stopped or hibernated environment, or recover one in error:\n  cw start ENV\n\nIn error, a local VM's failed VM is stopped first, as `cw stop` would, and a cloud environment retries its create, which replaces a failed Pod. A cloud start returns once the environment is usable: its Git identity is set and its startup script has finished, as after `cw create`. A long startup script makes the start as long; start servers in a session instead. Ctrl-C ends only the wait."
    )]
    Start(EnvStartArgs),
    #[command(
        about = "Pause a running cloud sandbox's VM in place",
        long_about = "Pause a running standard cloud sandbox's VM inside its Pod, keeping every process, open file and connection while using no CPU:\n  cw suspend ENV\n\nAny use (`cw shell`, `cw exec`, SSH, preview) or `cw resume ENV` wakes it in milliseconds."
    )]
    Suspend(EnvTargetArgs),
    #[command(
        about = "Wake a suspended cloud sandbox",
        long_about = "Wake a suspended standard cloud sandbox's VM immediately:\n  cw resume ENV\n\nTo start a stopped environment, use `cw start ENV`."
    )]
    Resume(EnvTargetArgs),
    #[command(
        about = "Hibernate a standard cloud Sandbox to its encrypted volume",
        long_about = "Hibernate a running or suspended standard cloud Sandbox:\n  cw hibernate ENV\n\nSaves the VM's memory and device state to its encrypted volume outside guest reach and ends the Pod, keeping processes, sessions and files intact for the next start or access."
    )]
    Hibernate(EnvTargetArgs),
    #[command(
        about = "Run a cloud Sandbox's failed setup again",
        long_about = "Run a cloud Sandbox's failed setup again, from the step it failed at, and follow it to its end:\n  cw retry ENV\n\nFix what failed first, in `cw shell ENV`. Steps that completed don't run again. A retry from the clone step clones the repositories again, which deletes their directories and any edits made there; it asks first, and --yes confirms it without asking. Ctrl-C ends only the wait."
    )]
    Retry(commands::lifecycle::retry::RetryArgs),
    #[command(about = "Remove an environment")]
    Rm(EnvDeleteArgs),
    #[command(
        about = "Change an environment's application secrets and profile",
        long_about = "Change the application secrets and profile selected for an environment:\n  cw update ENV --profile local:work\n  cw update --in ENV --clear-secrets\n\nTo upgrade the CLI itself, use `cw upgrade`."
    )]
    Update(UpdateEnvironmentArgs),
    #[command(
        about = "Copy files or directories to, from, or between environments",
        long_about = "Copy files or (with `-r`) directories between the local filesystem and an environment, or directly between two environments in the same organization.\n\nUse ENV:PATH for each environment side:\n  cw cp local.txt ENV:/workspace/local.txt\n  cw cp ENV:/workspace/file.txt ./file.txt\n  cw cp SRC_ENV:/workspace/artifact.tar.zst DST_ENV:/workspace/artifact.tar.zst\n  cw cp -r ./dir ENV:/workspace/dir\n  cw cp -r SRC_ENV:/workspace/dir DST_ENV:/workspace/dir"
    )]
    Cp(EnvCpArgs),
    #[command(
        about = "List ports; --publish or --unpublish changes a mapping",
        long_about = "List an environment's published ports, or change one mapping:\n  cw ports ENV\n  cw ports ENV --publish 3000 [--host-port 3001]          (local: 127.0.0.1 on this host)\n  cw ports ENV --publish 3000 [--label web] [--access creator]   (cloud: a preview URL)\n  cw ports ENV --unpublish 3000\n\nListing never starts an environment; publishing needs a running one."
    )]
    Ports(PortsArgs),
    #[command(
        about = "Forward one or more environment ports to localhost",
        long_about = "Forward TCP ports from a running local VM or cloud environment to 127.0.0.1 on this computer:\n  cw forward ENV 8788                (binds 127.0.0.1:8788 -> VM :8788)\n  cw forward ENV 8788 8799           (forwards multiple ports at once)\n  cw forward ENV 9000:8788           (explicit local:remote override)\n  cw forward 8788                    (in the selected environment)\n\nDefaults to matching local and remote ports so loopback-only servers (such as Pi Durable, Pi Roam, Vite, or Jupyter) work without Host-header mismatches. Ctrl-C closes the forward."
    )]
    Forward(ForwardArgs),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[command(
        name = "local-https",
        about = "HTTPS URLs for local environments' labelled ports",
        long_about = "A local environment's labelled ports (`ports:` entries with a `label` in codewire.yaml) are served at https://<label>-<env>.cw.localhost while it runs:\n  cw local-https status\n  cw local-https port 8443|443|off\n  sudo cw local-https setup        (Linux, once: lets port 443 be used without root)\n\n`cw ports ENV` lists each URL."
    )]
    LocalHttps {
        #[command(subcommand)]
        command: commands::LocalHttpsCommand,
    },
    #[command(about = "Inspect or change the cw defaults in a running environment")]
    Runtime(EnvRuntimeArgs),
    #[command(about = "Inspect cloud managed agent support and saved requests")]
    Agent(EnvAgentArgs),
    #[command(about = "Inspect or repair an environment's managed daemon")]
    Daemon(EnvDaemonArgs),
    #[command(about = "Resize a local or cloud environment")]
    Resize(EnvResizeArgs),
    #[command(
        about = "Set or remove an environment's labels",
        long_about = "Set or remove an environment's labels, which find and group environments with `cw ls --label`:\n  cw label ENV team=search job=nightly\n  cw label ENV --remove job\n\nOnly the keys named change, so two changes of different keys keep each other. A key is 1 to 63 letters, digits, '-', '_', '.' or '/', starting with a letter or digit; a value is up to 256 characters; an environment has at most 64 labels. Everyone who can list the environment sees its labels, so never put a credential or personal data in one."
    )]
    Label(LabelArgs),
    #[command(about = "Show isolation, runtime, and trust evidence (cloud)")]
    Trust(EnvReportArgs),
    #[command(about = "Extend a cloud environment's TTL")]
    Extend(EnvExtendArgs),
    #[command(about = "Inspect or apply an environment access profile")]
    Access(EnvAccessArgs),
    #[command(about = "Manage cloud environment collaborators")]
    Share(EnvShareArgs),
    #[command(
        about = "Manage userspace Tailscale on a cloud sandbox",
        long_about = "Inspect, connect, re-authenticate, or disconnect Codewire's managed userspace Tailscale client on a cloud sandbox, or list the organization's Tailscale/Headscale connections:\n  cw tailscale status ENV\n  cw tailscale connect ENV --connection NAME\n  cw tailscale connect ENV --interactive [--control-url URL] [--accept-routes]\n  cw tailscale disconnect ENV\n  cw tailscale reauth ENV\n  cw tailscale connections"
    )]
    Tailscale(Box<TailscaleArgs>),
    #[command(about = "Protect a cloud environment from deletion")]
    Protect(EnvTargetArgs),
    #[command(about = "Remove deletion protection from a cloud environment")]
    Unprotect(EnvTargetArgs),
    #[command(
        name = "cancel-delete",
        about = "Cancel a pending cloud environment deletion"
    )]
    CancelDelete(EnvTargetArgs),
    #[command(
        about = "Delete stuck environments (and with --local, unused cached workspace images)",
        long_about = "Delete environments stuck in error, creating, or pending states (default --state). With --local, also delete unused cached workspace images kept after local VMs are removed (the newest of at most two repositories), except what a VM or snapshot still uses. Use --dry-run to preview without deleting."
    )]
    Prune(EnvPruneArgs),
    #[command(
        about = "Delete ALL cloud environments",
        long_about = "Delete every environment in the current org. Requires typed confirmation unless --yes is passed."
    )]
    Nuke(EnvNukeArgs),
    #[command(
        name = "refresh-skills",
        about = "Refresh immutable skills for a local environment"
    )]
    RefreshSkills(EnvTargetArgs),
    #[command(about = "Show help for cw or one of its commands; --all lists every command")]
    Help(HelpArgs),
    #[command(about = "Show this cw's version, as `cw --version` and `cw -V` do")]
    Version,
}

pub async fn run() -> anyhow::Result<()> {
    #[cfg(all(target_os = "linux", feature = "local-broker-synthetic-smoke"))]
    require_local_broker_smoke_executable()?;
    let mut args = std::env::args().collect::<Vec<_>>();
    if let Some(program) = args.first_mut() {
        *program = "cw".to_string();
    }
    Box::pin(run_from(args)).await
}

/// One-shot launch trampoline. The thin binary calls this before creating an
/// async runtime or loading normal CLI configuration. Errors are deliberately
/// finite: neither command arguments nor child-visible values are diagnostics.
#[cfg(target_os = "linux")]
pub async fn run_gvisor_egress_tunnel_from<I, T>(args: I) -> anyhow::Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    hosted_egress::gvisor_tunnel::run_from(args).await
}

#[cfg(target_os = "linux")]
pub fn run_environment_launcher_from<I, T>(args: I) -> std::io::Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let invalid = || std::io::Error::other("environment launch failed");
    let cli = Cli::try_parse_from(args).map_err(|_| invalid())?;
    let Command::EnvironmentLaunch(args) = cli.command else {
        return Err(invalid());
    };
    if cli.server.is_some() || cli.local || cli.cloud {
        return Err(invalid());
    }
    codewire_daemon::execution::run_environment_launcher(&args.projection_socket, &args.command)
        .map_err(|_| invalid())
}

/// Fixed platform record helper. The binary dispatches it before ordinary
/// configuration, credential resolution, Mesh paths or mutable CW selection.
#[cfg(target_os = "linux")]
pub async fn run_platform_agent_control_from(
    arguments: Vec<std::ffi::OsString>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        unsafe { libc::geteuid() } == 1000 && unsafe { libc::getegid() } == 1000,
        "platform agent helper requires its ordinary owner"
    );
    anyhow::ensure!(
        arguments.len() == 2 && arguments[0] == "--environment",
        "invalid fixed platform agent arguments"
    );
    let environment = arguments[1]
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("invalid platform environment"))?;
    let id = uuid::Uuid::parse_str(environment)?;
    anyhow::ensure!(
        !id.is_nil() && id.to_string() == environment,
        "invalid platform environment"
    );
    // No registry, caller-selected root, command, URL, environment or token.
    commands::run_platform_agent_control(id.to_string()).await
}
#[cfg(target_os = "linux")]
pub async fn run_platform_agent_driver_from(
    arguments: Vec<std::ffi::OsString>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        arguments.len() == 4 && arguments[0] == "--environment" && arguments[2] == "--driver-id",
        "invalid fixed platform driver arguments"
    );
    let environment = arguments[1]
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("invalid platform environment"))?;
    let driver = arguments[3]
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("invalid platform driver"))?;
    commands::run_platform_agent_driver(environment.into(), driver.into()).await
}
#[cfg(target_os = "linux")]
pub async fn run_platform_agent_peer_from(
    arguments: Vec<std::ffi::OsString>,
) -> anyhow::Result<()> {
    commands::run_platform_agent_peer(arguments).await
}

#[cfg(target_os = "linux")]
pub async fn run_host_agent_control_from(arguments: Vec<std::ffi::OsString>) -> anyhow::Result<()> {
    commands::run_host_agent_control(arguments).await
}

/// A local credential authority that refused to take over its recorded
/// protected store exits with a status its starting client decodes.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn local_credential_authority_exit_code(error: &anyhow::Error) -> Option<i32> {
    error
        .downcast_ref::<codewire_local_credentials::AuthorityRuntimeError>()
        .and_then(codewire_local_credentials::authority_exit_code)
}

/// Preserve the fixed private worker failure taxonomy across the thin binary
/// wrapper. Ordinary CLI failures continue to use the generic exit status.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn native_network_worker_exit_code(error: &anyhow::Error) -> Option<i32> {
    error
        .downcast_ref::<codewire_local_vmm::network_worker::NetworkWorkerError>()
        .map(codewire_local_vmm::network_worker::NetworkWorkerError::exit_code)
}

pub use error_report::report_error;

/// The exit status for an error `main` reports: 130 when Ctrl-C ended a
/// lifecycle wait (`cw start`, `cw create` and the like), whose text already
/// says what continues in the background; 3 when a named environment does not
/// exist; 2 when `cw identity token` ran outside a cloud Sandbox; otherwise 1.
pub fn failure_exit_code(error: &anyhow::Error) -> i32 {
    wsl_delegate::exit_code(error)
        .or_else(|| commands::lifecycle_output::interrupted_exit_code(error))
        .or_else(|| commands::lifecycle_output::environment_not_found_exit_code(error))
        .or_else(|| identity_token::exit_code(error))
        .unwrap_or(1)
}

/// Preserve the fixed private broker failure taxonomy across the thin binary
/// wrapper without printing process-internal detail to ambient stderr.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn native_egress_broker_exit_code(error: &anyhow::Error) -> Option<i32> {
    error
        .downcast_ref::<codewire_local_vmm::egress_broker::EgressBrokerProcessError>()
        .map(codewire_local_vmm::egress_broker::EgressBrokerProcessError::exit_code)
}

/// Preserve the fixed private Mesh-process failure taxonomy without printing
/// credential-adjacent process detail to ambient stderr.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn native_mesh_transport_exit_code(error: &anyhow::Error) -> Option<i32> {
    error
        .downcast_ref::<codewire_local_vmm::mesh_process::MeshTransportProcessError>()
        .map(codewire_local_vmm::mesh_process::MeshTransportProcessError::exit_code)
}

/// Preserve the fixed one-shot enrollment-issuer failure taxonomy without
/// exposing credential-adjacent detail on ambient stderr.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn native_mesh_enrollment_broker_exit_code(error: &anyhow::Error) -> Option<i32> {
    error
        .downcast_ref::<codewire_local_vmm::mesh_enrollment::MeshEnrollmentProcessError>()
        .map(codewire_local_vmm::mesh_enrollment::MeshEnrollmentProcessError::exit_code)
}

#[cfg(all(target_os = "linux", feature = "local-broker-synthetic-smoke"))]
fn require_local_broker_smoke_executable() -> anyhow::Result<()> {
    let executable =
        std::env::current_exe().context("resolve synthetic broker smoke executable")?;
    anyhow::ensure!(
        executable.file_name().and_then(std::ffi::OsStr::to_str)
            == Some("cw-local-credential-broker-smoke"),
        "synthetic local credential broker build must be named cw-local-credential-broker-smoke"
    );
    Ok(())
}

/// The one container of a `standard` sandbox Pod (#5602).
#[cfg(target_os = "linux")]
async fn run_pod_runtime() -> anyhow::Result<()> {
    pod_tailnet::run_pod_runtime().await
}

pub async fn run_from<I, T>(args: I) -> anyhow::Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let interactive_tty = std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::io::stderr().is_terminal();
    let args = rewrite_bare_cli_args(args, interactive_tty);
    // `cw run npm test` is `cw run -- npm test`.
    let args = command_line::separate_command(args)?;
    let mut command = cli_command();
    let matches = command.clone().get_matches_from(args.iter().cloned());
    let cli =
        Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.format(&mut command).exit());
    let placement = cli.placement()?;
    validate_placement_scope(
        &cli.command,
        matches.subcommand_name().unwrap_or_default(),
        placement,
    )?;
    #[cfg(windows)]
    if wsl_delegate::should_delegate(&cli, placement) {
        return wsl_delegate::delegate(&args);
    }
    // Validate an explicitly selected Mesh state root before any ordinary
    // command effects, including routes that otherwise need only platform state.
    ResolvePaths::from_env(&OsEnv)?;
    let globals = Globals {
        server: cli.server.clone(),
        placement,
        org: None,
    };
    let json = requested_json_output(&matches);
    // Rex's palette names the selected environment; these can change it.
    let selection_changes = matches!(cli.command, Command::Use(_) | Command::Rm(_));
    let result = match cli.command {
        Command::Config {
            command: ConfigCommand::Inspect { output },
        } => inspect_config(&globals, output),
        Command::Server(args) => handle_server_command(&globals, args).await,
        Command::Completion(args) => handle_completion_command(args),
        Command::Doctor(args) => handle_doctor_command(&globals, args).await,
        Command::Upgrade(args) => update::run(args).await,
        Command::Install(args) => update::install(args),
        Command::Login(args) => handle_login_command(&globals, args).await,
        Command::Setup(args) => handle_setup_command(&globals, args).await,
        Command::Logout => handle_logout_command(&globals).await,
        Command::Whoami(args) => handle_whoami_command(&globals, args).await,
        Command::Auth { command } => handle_auth_command(&globals, command).await,
        Command::Feedback(args) => handle_feedback_command(&globals, args).await,
        Command::Artifacts { command } => handle_artifacts_command(&globals, command).await,
        Command::Host { command } => handle_host_command(&globals, command).await,
        Command::Hosts(args) => handle_hosts_command(&globals, args).await,
        Command::Use(args) => handle_use_command(&globals, args).await,
        Command::Current(args) => handle_current_command(&globals, args).await,
        Command::Init(args) => handle_init_command(&globals, args).await,
        Command::Vscode(args) => handle_vscode_command(&globals, args).await,
        Command::T3(args) => handle_t3_command(&globals, args).await,
        Command::Desktop(args) => handle_desktop_command(&globals, args).await,
        Command::Forward(args) => handle_forward_command(&globals, args).await,
        Command::Browser(args) => handle_browser_command(&globals, args).await,
        Command::Shell(args) => {
            let globals = globals.with_org(args.org.clone());
            handle_environment_shell_command(&globals, args).await
        }
        Command::Ssh { command } => handle_ssh_command(&globals, command).await,
        Command::Run(args) => {
            let globals = globals.with_org(args.org.clone());
            if Box::pin(commands::mesh_peer::try_handle_sandbox_run(&globals, &args)).await? {
                return Ok(());
            }
            handle_environment_run_command(&globals, args).await
        }
        #[cfg(unix)]
        Command::HostDaemon(args) => run_host_daemon(args).await,
        Command::Send(args) => handle_send_command(&globals, args).await,
        Command::Wait(args) => {
            if Box::pin(commands::mesh_peer::try_handle_sandbox_wait(
                &globals, &args,
            ))
            .await?
            {
                return Ok(());
            }
            handle_wait_command(&globals, args).await
        }
        Command::Stop(args) => flat::handle_stop(&globals, args).await,
        Command::Restart(args) => flat::handle_restart(&globals, args).await,
        #[cfg(unix)]
        Command::Msg(args) => {
            if Box::pin(commands::mesh_peer::try_handle_sandbox_msg(&globals, &args)).await? {
                return Ok(());
            }
            handle_message_command(&globals, args, false).await
        }
        #[cfg(unix)]
        Command::Steer(args) => handle_message_command(&globals, args, true).await,
        #[cfg(unix)]
        Command::Interrupt(args) => handle_agent_interrupt_command(&globals, args).await,
        #[cfg(unix)]
        Command::Inbox(args) => {
            if Box::pin(commands::mesh_peer::try_handle_sandbox_inbox(
                &globals, &args,
            ))
            .await?
            {
                return Ok(());
            }
            handle_inbox_command(&globals, args).await
        }
        #[cfg(unix)]
        Command::Report(args) => handle_report_command(&globals, args).await,
        #[cfg(unix)]
        Command::AgentDriver(args) => run_agent_driver(args).await,
        #[cfg(target_os = "linux")]
        Command::AgentControl(args) => run_agent_control(args).await,
        #[cfg(target_os = "linux")]
        Command::AgentPeer(args) => run_agent_peer(args).await,
        Command::Env(retired) => flat::handle_retired_env(&args, placement, retired).await,
        Command::Cost(args) => handle_cost_command(&globals, args).await,
        Command::Org { command } => handle_org_command(&globals, command).await,
        Command::ApiKeys { command } => handle_api_keys_command(&globals, command).await,
        Command::Preset { command } => handle_preset_command(&globals, command).await,
        Command::Secrets(args) => handle_secrets_command(&globals, args).await,
        Command::Credentials(args) => handle_credentials_command(&globals, args).await,
        Command::Identity(args) => handle_identity_command(&globals, args).await,
        Command::Cache(args) => handle_cache_command(&globals, args).await,
        Command::Policy(args) => handle_policy_command(&globals, args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::Proxy(args) => handle_proxy_command(&globals, args).await,
        Command::Audit(args) => commands::audit::handle(&globals, args).await,
        Command::Fork(args) => handle_fork_command(&globals, args).await,
        Command::Snapshot(args) => handle_snapshot_command(&globals, args).await,
        Command::Ops(args) => handle_ops_command(&globals, args).await,
        Command::Checkpoint(args) => handle_checkpoint_command(&globals, args).await,
        Command::Network { command } => Box::pin(handle_network_command(&globals, command)).await,
        Command::Mesh { command } => handle_mesh_command(&globals, command).await,
        Command::HostedDaemon => run_hosted_daemon().await,
        Command::HostedCapabilities => {
            println!(
                "{}",
                serde_json::json!({
                    "inline_bind_async_access": true,
                    "inline_state_disk_resize": true,
                })
            );
            Ok(())
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::ExecMux => commands::sessions::exec::mux::run_worker().await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::NativeSupervisor(args) => run_native_supervisor(args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::NativeRunner(args) => run_native_runner(args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::NativeImageBuilder(args) => run_native_image_builder(args).await,
        #[cfg(target_os = "linux")]
        Command::PodRuntime => run_pod_runtime().await,
        #[cfg(target_os = "linux")]
        Command::PodRuntimePrepareCatalog => {
            codewire_local_vmm::pod_runtime::prepare_pod_runtime_catalog()
                .map(drop)
                .map_err(anyhow::Error::from)
        }
        #[cfg(target_os = "linux")]
        Command::PodRuntimeStageRamBlobGrant => {
            codewire_local_vmm::pod_runtime::stage_pod_runtime_ram_blob_upload_grant()
                .map_err(anyhow::Error::from)
        }
        #[cfg(target_os = "linux")]
        Command::PodRuntimeStageLiveMigrationReceive => {
            codewire_local_vmm::pod_runtime::stage_pod_runtime_live_migration_receive()
                .map_err(anyhow::Error::from)
        }
        #[cfg(target_os = "linux")]
        Command::PodRuntimeStageLiveMigrationSend => {
            codewire_local_vmm::pod_runtime::stage_pod_runtime_live_migration_send()
                .map_err(anyhow::Error::from)
        }
        #[cfg(target_os = "linux")]
        Command::GuestOciPull(args) => guest_oci_pull::run(args).await,
        #[cfg(target_os = "linux")]
        Command::ConfidentialKbsRequest => confidential_kbs_request::run().await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::NativeNetworkWorker(args) => run_native_network_worker(args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::NativeEgressBroker(args) => run_native_egress_broker(args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::NativeMeshTransport(args) => run_native_mesh_transport(args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::NativeMeshEnrollmentBroker(args) => run_native_mesh_enrollment_broker(args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::NativeMeshPeerBridge(args) => run_native_mesh_peer_bridge(args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::LocalCredentialAuthority(args) => run_local_credential_authority(args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::LocalCredentialAuthorityProbe(args) => {
            run_local_credential_authority_probe(args).await
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::LocalCredentialBroker(args) => run_local_credential_broker(args).await,
        #[cfg(target_os = "linux")]
        Command::EnvironmentLaunch(args) => codewire_daemon::execution::run_environment_launcher(
            &args.projection_socket,
            &args.command,
        )
        .map_err(|_| anyhow::anyhow!("environment launch failed")),
        #[cfg(target_os = "linux")]
        Command::LocalCredentialBrokerConfinementProbe { file_store } => {
            run_local_credential_broker_confinement_probe(file_store.as_deref()).await
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::LocalGitRepositoryExecutor(args) => run_local_git_repository_executor(args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::LocalProviderRevocationExecutor(args) => {
            commands::revocation::run_local_provider_revocation_executor(args).await
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::LocalGitCredentialHelper(args) => run_local_git_credential_helper(args),
        #[cfg(all(target_os = "linux", feature = "local-broker-synthetic-smoke"))]
        Command::LocalCredentialBrokerSyntheticSmokeCheck => {
            println!("codewire-local-credential-broker-synthetic-smoke:v1");
            Ok(())
        }
        Command::Ls(args) => flat::handle_ls(&globals, args).await,
        Command::Label(args) => handle_label(&globals, args).await,
        Command::Tailscale(args) => Box::pin(handle_tailscale(&globals, *args)).await,
        Command::Attach(args) => {
            let globals = globals.with_org(args.org.clone());
            Box::pin(handle_attach_command(&globals, args)).await
        }
        Command::Ui(args) => {
            if args.rail {
                Box::pin(commands::sessions::handle_rex_rail_command(&globals)).await
            } else if args.picker {
                Box::pin(commands::sessions::handle_picker_command(
                    &globals,
                    args.emit_target,
                ))
                .await
            } else {
                Box::pin(commands::sessions::handle_console_command(
                    &globals, args.view,
                ))
                .await
            }
        }
        Command::Exec(args) => {
            let globals = globals.with_org(args.org.clone());
            if Box::pin(commands::mesh_peer::try_handle_sandbox_exec(
                &globals, &args,
            ))
            .await?
            {
                return Ok(());
            }
            handle_exec_command(&globals, args).await
        }
        Command::Logs(args) => flat::handle_logs(&globals, args).await,
        Command::Retry(args) => commands::lifecycle::retry::handle_retry(&globals, args).await,
        Command::Update(args) => flat::handle_update(&globals, args).await,
        Command::Ports(args) => flat::handle_ports(&globals, args).await,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Command::LocalHttps { command } => commands::handle_local_https(command).await,
        Command::Export(args) => handle_export(&globals, args).await,
        Command::Move(args) => handle_move(&globals, args).await,
        command @ (Command::Info(_)
        | Command::Create(_)
        | Command::Start(_)
        | Command::Suspend(_)
        | Command::Resume(_)
        | Command::Hibernate(_)
        | Command::Rm(_)
        | Command::Cp(_)
        | Command::Runtime(_)
        | Command::Agent(_)
        | Command::Daemon(_)
        | Command::Resize(_)
        | Command::Trust(_)
        | Command::Extend(_)
        | Command::Access(_)
        | Command::Share(_)
        | Command::Protect(_)
        | Command::Unprotect(_)
        | Command::CancelDelete(_)
        | Command::Prune(_)
        | Command::Nuke(_)
        | Command::RefreshSkills(_)) => {
            let operation = flat::direct_environment_command(command)
                .map_err(|_| anyhow::anyhow!("not an environment operation"))?;
            Box::pin(flat::operation(&globals, operation)).await
        }
        Command::Help(args) => flat::handle_help(args),
        Command::Version => print_version(),
    };
    if selection_changes && result.is_ok() {
        refresh_rex_selection();
    }
    update::notice::report(&command, &matches, result, json)
}

fn print_version() -> anyhow::Result<()> {
    print!("{}", Cli::command().render_version());
    Ok(())
}

/// On an interactive TTY, bare `cw` (optionally with global `--local`,
/// `--cloud`, or `--server` flags and no subcommand or `--help`/`--version`)
/// enters the interactive VM & Sessions console (`cw ui`). On non-TTY / piped
/// invocations, `args` is unchanged so clap prints usage/help.
pub(crate) fn rewrite_bare_cli_args(
    mut args: Vec<std::ffi::OsString>,
    interactive_tty: bool,
) -> Vec<std::ffi::OsString> {
    if !interactive_tty || args.is_empty() {
        return args;
    }
    let mut idx = 1;
    while idx < args.len() {
        let Some(token) = args[idx].to_str() else {
            return args;
        };
        match token {
            "--local" | "--cloud" => idx += 1,
            "-s" | "--server" => {
                if idx + 1 >= args.len() {
                    return args;
                }
                idx += 2;
            }
            other if other.starts_with("--server=") => idx += 1,
            _ => return args,
        }
    }
    args.push(std::ffi::OsString::from("ui"));
    args
}

#[cfg(unix)]
async fn run_hosted_daemon() -> anyhow::Result<()> {
    use tracing_subscriber::EnvFilter;

    // Info by default: binding, host-key and access failures must be visible
    // without RUST_LOG. Every daemon log line is value-blind.
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();
    match codewire_daemon::HostedDaemonMode::from_env()? {
        codewire_daemon::HostedDaemonMode::EnvironmentToken(config) => {
            serve_hosted_daemon(
                *config, false, false, None, None, None, None, None, None, None,
            )
            .await
        }
        codewire_daemon::HostedDaemonMode::Binding(config) => run_bound_hosted_daemon(config).await,
    }
}

#[cfg(not(unix))]
async fn run_hosted_daemon() -> anyhow::Result<()> {
    anyhow::bail!("the hosted environment daemon requires Unix")
}

#[cfg(unix)]
use hosted_daemon::run_bound_hosted_daemon;

#[cfg(unix)]
type HostedDefaultsOutcome = codewire_daemon::workspace_defaults::DefaultsOutcome;

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn serve_hosted_daemon(
    #[allow(unused_mut)] mut config: codewire_daemon::Config,
    bound: bool,
    confidential: bool,
    local: Option<codewire_daemon::local_transport::LocalDaemonIncoming>,
    app_ports: Option<codewire_daemon::app_ports::AppPortsSender>,
    pod_uid: Option<String>,
    defaults: Option<HostedDefaultsOutcome>,
    platform: Option<codewire_daemon::platform_refusal::PlatformRefusal>,
    prewarmed_browser: Option<codewire_daemon::PrewarmedBrowser>,
    on_listening: Option<Box<dyn FnOnce() + Send>>,
) -> anyhow::Result<()> {
    config
        .prepare_native_launch_directory()
        .context("prepare hosted launch process directory")?;
    // Both identity modes: the daemon is the one writer of Codewire's
    // `~/.codex/config.toml`, before it listens, from the served clients.
    #[cfg(unix)]
    codewire_daemon::codex_home::CodexHome::default().prepare_intercepted(
        config.managed_credential_clients,
        config.interception.as_ref(),
    );
    // Claude Code runs its first-run onboarding, including a login picker,
    // unless `~/.claude.json` records it complete, and asks whether you trust
    // each folder; the daemon marks the workspace root and its repositories
    // trusted (again before each session, for repositories cloned since), and
    // while the Anthropic client is selected onboarding complete, so Claude
    // Code starts at once in any checked-out repository. Unless
    // the sign-in form is selected, it also removes Codewire's Claude login
    // from `~/.claude/.credentials.json`. A selection change restarts the
    // Sandbox.
    #[cfg(target_os = "linux")]
    {
        codewire_daemon::claude_home::ClaudeHome::new(&config.home_root, &config.workspace_root)
            .prepare(
                config.managed_credential_clients,
                config.interception.is_some(),
            );
        // Antigravity CLI (`agy`) prompts for color scheme, onboarding, and
        // workspace trust unless `~/.gemini/antigravity-cli/settings.json`
        // records them; prepare the file alongside Claude Code before listening.
        codewire_daemon::antigravity_home::AntigravityHome::new(&config.home_root)
            .prepare(&config.workspace_root);
    }
    // Stock `gh` reaches the GitHub API route only through this daemon's Unix
    // ingress socket. While the GitHub client is selected, sessions are given
    // Codewire's own `gh` configuration directory; its one file is written
    // here, beside the sockets, and removed when GitHub is not selected.
    #[cfg(target_os = "linux")]
    codewire_daemon::gh_config::GhConfig::default().prepare(config.managed_credential_clients);
    // While the SSH key is selected, `~/.ssh/known_hosts` lists GitHub's
    // published host keys, so no `git@github.com` connection (Codewire's own
    // `git://` rewrite included) trusts a host key on first use.
    #[cfg(target_os = "linux")]
    codewire_daemon::ssh_known_hosts::SshKnownHosts::new(&config.home_root)
        .prepare(config.managed_credential_clients);
    // A guest-carried daemon inherited its listener and never binds 7777.
    #[cfg(target_os = "linux")]
    let inherited = hosted_listener::take_and_configure(&mut config);
    #[cfg(not(target_os = "linux"))]
    let inherited: Option<std::net::TcpListener> = None;
    let listener = match inherited {
        Some(listener) => tokio::net::TcpListener::from_std(listener)
            .context("serve the hosted daemon's inherited listener")?,
        None => tokio::net::TcpListener::bind(&config.listen_addr)
            .await
            .with_context(|| format!("listen hosted daemon {}", config.listen_addr))?,
    };
    let local_addr = listener
        .local_addr()
        .context("read hosted daemon listener address")?;
    tracing::info!(daemon_listen_addr = %local_addr, bound, "hosted environment daemon listening");
    if let Some(on_listening) = on_listening {
        on_listening();
    }
    // An environment-token Pod also writes the marker once it listens, so one
    // readiness probe shape serves both modes. It is advisory there.
    #[cfg(unix)]
    if !bound
        && let Err(error) = codewire_daemon::hosted_state::HostedStatePaths::default().mark_ready()
    {
        tracing::warn!(error = %error, "hosted daemon readiness marker unavailable");
    }
    // One server, one session engine: the network listener and, for a bound
    // daemon, its own in-process workspace access connections.
    let local = local.unwrap_or_else(|| codewire_daemon::local_transport::local_transport().1);
    let incoming = codewire_daemon::local_transport::with_local_connections(
        codewire_daemon::local_transport::nodelay_tcp_incoming(listener),
        local,
    );
    // Once listening, the hosted daemon also keeps Codex's own ChatGPT login
    // and Claude Code's own claude.ai login while the broker delivers them.
    #[cfg(target_os = "linux")]
    return match app_ports.zip(pod_uid) {
        // A bound daemon also accepts orchestration's application-port pushes.
        Some((app_ports, pod_uid)) => {
            codewire_daemon::serve_bound_hosted_grpc_with_incoming(
                config,
                &pod_uid,
                codewire_daemon::codex_home::CodexHome::default(),
                app_ports,
                codewire_daemon::service::DaemonRuntimeState::ready_with_defaults(defaults)
                    .with_platform_refusal(platform.unwrap_or_default())
                    .with_confidential_control_plane_scoped(confidential),
                prewarmed_browser,
                incoming,
                hosted_daemon_shutdown_signal(),
            )
            .await
        }
        None => {
            codewire_daemon::serve_hosted_grpc_with_incoming(
                config,
                codewire_daemon::codex_home::CodexHome::default(),
                incoming,
                hosted_daemon_shutdown_signal(),
            )
            .await
        }
    };
    #[cfg(not(target_os = "linux"))]
    let _ = (
        confidential,
        app_ports,
        pod_uid,
        defaults,
        platform,
        prewarmed_browser,
    );
    #[cfg(not(target_os = "linux"))]
    codewire_daemon::serve_grpc_with_incoming(config, incoming, hosted_daemon_shutdown_signal())
        .await
}

#[cfg(unix)]
async fn hosted_daemon_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    tokio::time::sleep(Duration::from_millis(10)).await;
}
