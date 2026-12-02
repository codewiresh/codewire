//! `cw run`'s arguments: the command or agent, where it runs, and its
//! session.

use super::*;

#[derive(Debug, Args)]
pub(crate) struct EnvironmentRunArgs {
    #[arg(
        long,
        value_name = "ID_OR_SLUG",
        help = "Organization for this command; overrides the saved default (`cw org set` changes that)"
    )]
    pub(crate) org: Option<String>,
    #[arg(long, help = "Durable request UUID for a member launch")]
    pub(crate) request_id: Option<String>,
    #[arg(
        value_name = "AGENT",
        value_parser = parse_native_agent,
        help = "claude or codex: open that agent's own terminal UI in a new session"
    )]
    pub(crate) native_agent: Option<NativeAgent>,
    #[arg(
        long = "in",
        value_name = "ENV",
        help = "Environment name or ID; defaults to the selected environment"
    )]
    pub(crate) environment: Option<String>,
    #[arg(
        long,
        value_name = "SESSION",
        help = "Name the new session (unique in its environment); defaults to the agent or command name"
    )]
    pub(crate) name: Option<String>,
    #[arg(long, help = "Parent session name or ID within this environment")]
    pub(crate) parent: Option<String>,
    #[arg(
        long,
        value_parser = ["codex", "claude", "kimi", "noel"],
        conflicts_with_all = ["native_agent", "command", "tty"],
        help = "Start a managed agent conversation (queued messages, recorded results) instead of a terminal UI"
    )]
    pub(crate) agent: Option<String>,
    #[arg(
        long,
        requires = "agent",
        help = "Managed agent model; Codex and Claude default to their own, noel requires PROVIDER/ID"
    )]
    pub(crate) model: Option<String>,
    #[arg(
        long,
        requires = "agent",
        value_parser = ["low", "medium", "high", "xhigh", "max", "ultra"],
        help = "Managed agent reasoning effort; default: medium (Codex)"
    )]
    pub(crate) effort: Option<String>,
    #[arg(
        long,
        requires = "agent",
        help = "Initial task for the managed conversation"
    )]
    pub(crate) prompt: Option<String>,
    #[arg(
        short = 'w',
        long = "workdir",
        alias = "dir",
        value_name = "DIR",
        help = "Working directory inside the environment"
    )]
    pub(crate) workdir: Option<String>,
    #[arg(
        short = 'e',
        long = "env",
        value_name = "KEY[=VALUE]",
        help = "Set a variable for this session; KEY alone sends the value KEY has where cw runs; repeatable"
    )]
    pub(crate) env: Vec<String>,
    #[arg(
        short = 't',
        long,
        conflicts_with = "no_tty",
        help = "Allocate a terminal for this session"
    )]
    pub(crate) tty: bool,
    #[arg(long, conflicts_with = "tty", help = "Do not allocate a terminal")]
    pub(crate) no_tty: bool,
    #[arg(short = 'd', long, help = "Launch the session without attaching")]
    pub(crate) detach: bool,
    #[arg(
        short,
        long,
        help = "Skip prompts: never ask, and fail naming the agent, command or --in a choice would have supplied"
    )]
    pub(crate) yes: bool,
    #[arg(short = 'o', long = "output", value_enum, default_value_t = OutputFormat::Text, help = "Output format")]
    pub(crate) output: OutputFormat,
    #[arg(
        last = true,
        value_name = "ARGS",
        help = "The command to run (a -- before it is optional), or after -- the agent's own arguments with AGENT"
    )]
    pub(crate) command: Vec<String>,
}
