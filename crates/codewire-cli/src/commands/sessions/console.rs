//! Interactive VM & Sessions console flows for Slice 2 (#8026):
//! - `Ctrl-] w` fuzzy VM & Sessions overlay switcher
//! - `Ctrl-] a` attention jump (cycle through blocked sessions across VMs)
//! - `Ctrl-] c` inline `+ New Session` launcher (Shell / Claude / Codex / Agy / Custom)
//! - `Ctrl-] n` inline `+ New VM` guided flow (reusing `launch_setup`)
//! - Bare `cw` (on interactive TTY) and `cw ui` unified entrypoint.

use std::time::Duration;

use super::place::session_reference;
use super::program_status::ProgramStatusState;
use super::switcher::{
    SwitcherAction, SwitcherEnvironment, WorkspaceSwitcher, run_switcher_overlay,
};
use super::{
    AttachKind, EnvironmentSessionTarget, EnvironmentSessionView, attach_environment_session,
    environment_session_target_from_current, login_shell_command, login_shell_env,
    select_or_create_environment_session, wake_hibernated_session_target,
};
use crate::commands::inventory::{self, InventoryOptions, Location};
use crate::commands::{
    EnvCommand, EnvTargetArgs, EnvironmentPlacement, Globals, OutputFormat, handle_env_command,
    launch_setup, progress, show_workspace_list,
};
use crate::config::{self, CurrentTargetConfig, OsEnv, ResolvePaths};
use crate::output::{Capabilities, Interaction, OutputMode, Picker, PickerOutcome, PickerRow};
use clap::Parser as _;

/// Upper bound on fetching sessions for one VM when opening the overlay or
/// scanning for blocked sessions, so one unreachable VM never stalls the UI.
const SESSION_FETCH_TIMEOUT: Duration = Duration::from_secs(2);

/// Outcome of an interactive navigation action handled inside the attach loop.
pub(super) enum SwitchOutcome {
    /// Switch the live attachment in-place to a new target and session.
    Switch {
        target: Box<EnvironmentSessionTarget>,
        session: Box<EnvironmentSessionView>,
        other_blocked_count: usize,
    },
    /// Stay on the current target and session (e.g., user pressed `Esc` or no
    /// blocked sessions exist).
    Stay,
    /// Toggle between full-screen and sidebar layout modes.
    ToggleSidebar,
    /// Non-TTY fallback already printed the workspace list; exit attach cleanly.
    Exit,
}

/// Collects all local VMs, cloud sandboxes, and trusted hosts alongside their
/// durable sessions (fetched concurrently with a bounded timeout per VM).
pub(super) async fn collect_switcher_environments(
    globals: &Globals,
) -> anyhow::Result<Vec<SwitcherEnvironment>> {
    let options = InventoryOptions {
        environment_type: None,
        state: None,
        include_destroyed: false,
        failed_creates: false,
        daemon_health: false,
        credentials: false,
        hosts: true,
        labels: Default::default(),
        region: None,
    };
    let inventory = inventory::environment_inventory(globals, globals.placement, &options).await?;
    let mut futures = Vec::with_capacity(inventory.entries.len());
    for entry in inventory.entries {
        let target = entry.selection().target();
        let name = entry.name().to_owned();
        let location = entry.location;
        let state = entry.state().to_owned();
        let org_id = entry.organization_id.clone();
        let running = matches!(
            state.to_ascii_lowercase().as_str(),
            "running" | "online" | "up" | "active"
        );
        let located = globals.with_org(org_id.clone());
        let fetch_target = target.clone();
        futures.push(async move {
            let sessions = if running {
                tokio::time::timeout(
                    SESSION_FETCH_TIMEOUT,
                    super::list_target_sessions(&located, fetch_target),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default()
            } else {
                Vec::new()
            };
            SwitcherEnvironment {
                target,
                organization_id: org_id,
                name,
                location,
                state,
                sessions,
                collapsed: false,
            }
        });
    }
    Ok(futures::future::join_all(futures).await)
}

/// Counts blocked sessions across the fleet, excluding `exclude_session_id`.
pub(super) fn count_fleet_blocked(
    environments: &[SwitcherEnvironment],
    exclude_env_ref: Option<&str>,
    exclude_session_id: Option<&str>,
) -> usize {
    environments
        .iter()
        .flat_map(|env| env.sessions.iter().map(move |s| (env, s)))
        .filter(|(env, session)| {
            !(exclude_env_ref == Some(env.target.target_ref.as_str())
                && exclude_session_id == Some(session.session_id.as_str()))
        })
        .filter(|(_, session)| {
            session
                .program_status
                .as_ref()
                .is_some_and(|status| status.state == ProgramStatusState::Blocked)
        })
        .count()
}

/// Pure selector for `Ctrl-] a`: returns the next blocked `(env_index, session_index)`
/// after `(current_env_ref, current_session_id)`, wrapping around.
pub(super) fn find_next_blocked_session(
    environments: &[SwitcherEnvironment],
    current_env_ref: Option<&str>,
    current_session_id: Option<&str>,
) -> Option<(usize, usize)> {
    let blocked: Vec<(usize, usize)> = environments
        .iter()
        .enumerate()
        .flat_map(|(env_idx, env)| {
            env.sessions
                .iter()
                .enumerate()
                .filter(|(_, s)| {
                    s.program_status
                        .as_ref()
                        .is_some_and(|st| st.state == ProgramStatusState::Blocked)
                })
                .map(move |(sess_idx, _)| (env_idx, sess_idx))
        })
        .collect();
    if blocked.is_empty() {
        return None;
    }
    if let (Some(cur_env), Some(cur_sess)) = (current_env_ref, current_session_id)
        && let Some(pos) = blocked.iter().position(|&(env_idx, sess_idx)| {
            environments[env_idx].target.target_ref == cur_env
                && environments[env_idx].sessions[sess_idx].session_id == cur_sess
        })
    {
        return Some(blocked[(pos + 1) % blocked.len()]);
    }
    Some(blocked[0])
}

/// Handles `Ctrl-] w`: opens the interactive fuzzy VM & Sessions overlay and
/// switches in-place (or stays on cancel).
pub(super) async fn handle_open_workspaces(
    globals: &Globals,
    current_target: &EnvironmentSessionTarget,
    current_session: &EnvironmentSessionView,
) -> anyhow::Result<SwitchOutcome> {
    let caps = Capabilities::from_process(OutputMode::Text);
    if !(caps.interactive && caps.live) {
        show_workspace_list(globals).await?;
        return Ok(SwitchOutcome::Exit);
    }
    let active_env_ref = Some(current_target.current_target().target_ref.clone());
    let active_session_id = Some(current_session.session_id.clone());
    loop {
        let environments = collect_switcher_environments(globals).await?;
        let mut switcher = WorkspaceSwitcher::new(
            environments.clone(),
            active_env_ref.clone(),
            active_session_id.clone(),
        );
        match run_switcher_overlay(&mut switcher, &caps)? {
            Interaction::Canceled => return Ok(SwitchOutcome::Stay),
            Interaction::Unavailable => {
                show_workspace_list(globals).await?;
                return Ok(SwitchOutcome::Exit);
            }
            Interaction::Done(action) => {
                if let Some(outcome) =
                    execute_switcher_action(globals, &environments, action).await?
                {
                    return Ok(outcome);
                }
            }
        }
    }
}

/// Handles `Ctrl-] a`: jumps straight to the next `blocked` session across all VMs.
pub(super) async fn handle_attention_jump(
    globals: &Globals,
    current_target: &EnvironmentSessionTarget,
    current_session: &EnvironmentSessionView,
) -> anyhow::Result<SwitchOutcome> {
    let environments = collect_switcher_environments(globals).await?;
    let cur_env = current_target.current_target().target_ref.as_str();
    let cur_sess = current_session.session_id.as_str();
    let Some((env_idx, sess_idx)) =
        find_next_blocked_session(&environments, Some(cur_env), Some(cur_sess))
    else {
        crate::terminal_attach::eprint_terminal_notice("[cw] no sessions currently need input");
        return Ok(SwitchOutcome::Stay);
    };
    let env = &environments[env_idx];
    let session = env.sessions[sess_idx].clone();
    if env.target.target_ref == cur_env && session.session_id == cur_sess {
        crate::terminal_attach::eprint_terminal_notice(
            "[cw] this is the only session needing input",
        );
        return Ok(SwitchOutcome::Stay);
    }
    let target = resolve_switcher_target(globals, env).await?;
    let other_blocked_count = count_fleet_blocked(
        &environments,
        Some(env.target.target_ref.as_str()),
        Some(session.session_id.as_str()),
    );
    Ok(SwitchOutcome::Switch {
        target: Box::new(target),
        session: Box::new(session),
        other_blocked_count,
    })
}

/// Inline `+ New Session` choice (Shell / Claude / Codex / Antigravity / Custom).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum NewSessionKind {
    Shell,
    Claude,
    Codex,
    Antigravity,
    Custom(String),
}

impl NewSessionKind {
    pub(super) fn command_and_name(&self) -> (Vec<String>, String) {
        match self {
            Self::Shell => (login_shell_command(), "shell".to_owned()),
            Self::Claude => (vec!["claude".to_owned()], "claude".to_owned()),
            Self::Codex => (vec!["codex".to_owned()], "codex".to_owned()),
            Self::Antigravity => (vec!["agy".to_owned()], "agy".to_owned()),
            Self::Custom(cmd) => {
                let first = cmd
                    .split_whitespace()
                    .next()
                    .unwrap_or("cmd")
                    .rsplit('/')
                    .next()
                    .unwrap_or("cmd")
                    .to_owned();
                (
                    vec!["/bin/sh".to_owned(), "-lc".to_owned(), cmd.clone()],
                    first,
                )
            }
        }
    }
}

/// Handles `Ctrl-] c` and `+ new session` in the overlay: prompts for session
/// kind and launches a new durable PTY session on `target`.
pub(super) async fn handle_new_session_prompt(
    target: &EnvironmentSessionTarget,
) -> anyhow::Result<Option<EnvironmentSessionView>> {
    let caps = Capabilities::from_process(OutputMode::Text);
    let env_name = progress::terminal_text(&target.current_target().name);
    let rows = vec![
        PickerRow::new(
            vec!["Shell".into(), "Interactive login shell".into()],
            "shell bash zsh",
        ),
        PickerRow::new(
            vec!["Claude".into(), "Claude Code agent UI".into()],
            "claude anthropic",
        ),
        PickerRow::new(
            vec!["Codex".into(), "OpenAI Codex agent UI".into()],
            "codex openai",
        ),
        PickerRow::new(
            vec!["Antigravity (agy)".into(), "Antigravity CLI agent".into()],
            "antigravity agy gemini",
        ),
        PickerRow::new(
            vec![
                "Custom command".into(),
                "Run a command in a durable PTY".into(),
            ],
            "custom command",
        ),
    ];
    let picker = Picker::new(
        format!("New session in {env_name}"),
        vec!["SESSION".into(), "DESCRIPTION".into()],
        rows,
    );
    let kind = match crate::output::run_picker(picker, &caps)? {
        PickerOutcome::Chosen(0) => NewSessionKind::Shell,
        PickerOutcome::Chosen(1) => NewSessionKind::Claude,
        PickerOutcome::Chosen(2) => NewSessionKind::Codex,
        PickerOutcome::Chosen(3) => NewSessionKind::Antigravity,
        PickerOutcome::Chosen(4) => {
            let Some(cmd) = crate::output::run_text_input(
                "Command to run",
                None,
                |value| {
                    if value.trim().is_empty() {
                        Err("Enter a command to run".to_owned())
                    } else {
                        Ok(())
                    }
                },
                &caps,
            )?
            else {
                return Ok(None);
            };
            let trimmed = cmd.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            NewSessionKind::Custom(trimmed.to_owned())
        }
        PickerOutcome::Chosen(_) | PickerOutcome::Canceled | PickerOutcome::Unavailable => {
            return Ok(None);
        }
    };
    let (command, base_name) = kind.command_and_name();
    let existing = target.list().await.unwrap_or_default();
    let name = unique_session_name(&base_name, &existing);
    let session = target
        .launch(
            command,
            target.default_working_dir(),
            login_shell_env(),
            true,
            name,
            String::new(),
            0,
        )
        .await?;
    Ok(Some(session))
}

/// Handles `Ctrl-] n` and `[n] New VM`: runs the guided VM creation flow
/// reusing `launch_setup` and attaches to its first session.
pub(super) async fn handle_new_environment_flow(
    globals: &Globals,
) -> anyhow::Result<Option<(EnvironmentSessionTarget, EnvironmentSessionView)>> {
    let crate::Command::Create(mut args) = crate::Cli::try_parse_from(["cw", "create"])?.command
    else {
        unreachable!("static create command");
    };
    let placement = match launch_setup::prepare_create(globals.placement, &mut args) {
        Ok(Some(placement)) => placement,
        Ok(None) => return Ok(None),
        Err(error) if is_cancel_error(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    args.guided = true;
    let mut located = globals.clone();
    located.placement = Some(placement);
    let (target_config, org_id) = match placement {
        EnvironmentPlacement::Local => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let caps = crate::commands::lifecycle_output::capabilities(args.output);
                let Some(created) = Box::pin(crate::commands::create_native_environment(
                    &located, *args, &caps,
                ))
                .await?
                else {
                    return Ok(None);
                };
                (
                    CurrentTargetConfig {
                        kind: "local".into(),
                        target_ref: created.environment.id,
                        name: created.environment.name,
                    },
                    None,
                )
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            anyhow::bail!("local VMs require Linux or macOS");
        }
        EnvironmentPlacement::Platform => {
            let created = Box::pin(
                crate::commands::environment::create_platform_environment_for_run(&located, args),
            )
            .await?;
            (
                CurrentTargetConfig {
                    kind: "env".into(),
                    target_ref: created.id.clone(),
                    name: created.name.unwrap_or(created.id),
                },
                Some(created.org_id),
            )
        }
    };
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let with_org = located.with_org(org_id);
    let target =
        environment_session_target_from_current(&with_org, &paths, &env, target_config).await?;
    let session = select_or_create_environment_session(&target).await?;
    Ok(Some((target, session)))
}

/// Entrypoint for bare `cw` on an interactive TTY and `cw ui`.
pub(crate) async fn handle_console_command(
    globals: &Globals,
    requested_view: Option<crate::commands::osc_bridge::ViewMode>,
) -> anyhow::Result<()> {
    let caps = Capabilities::from_process(OutputMode::Text);
    if !(caps.interactive && caps.live) {
        crate::cli_command().print_help()?;
        return Ok(());
    }
    let environments = collect_switcher_environments(globals).await?;
    if environments.is_empty() {
        let picker = Picker::new(
            "Codewire · Get started",
            vec!["ACTION".into(), "DESCRIPTION".into()],
            vec![PickerRow::new(
                vec![
                    "+ Create VM".into(),
                    "Create a Local VM or Cloud Sandbox and attach".into(),
                ],
                "create vm local cloud sandbox",
            )],
        );
        match crate::output::run_picker(picker, &caps)? {
            PickerOutcome::Chosen(0) => {
                if let Some((target, session)) = handle_new_environment_flow(globals).await? {
                    let _ = attach_environment_session(
                        globals,
                        target,
                        session,
                        AttachKind::Attach,
                        requested_view,
                        &mut 0,
                    )
                    .await?;
                }
            }
            PickerOutcome::Chosen(_) | PickerOutcome::Canceled | PickerOutcome::Unavailable => {}
        }
        return Ok(());
    }

    // If the currently selected VM (via `cw use`) is running and has an active
    // session, attach straight into it; otherwise open the overlay switcher.
    let env_os = OsEnv;
    let paths = ResolvePaths::from_env(&env_os)?;
    let selected_ref = config::selection::load(&paths.mesh_data_dir)
        .ok()
        .flatten()
        .map(|sel| sel.id);
    if let Some((env_idx, sess_idx)) =
        pick_initial_console_target(&environments, selected_ref.as_deref())
    {
        let env = &environments[env_idx];
        let target = resolve_switcher_target(globals, env).await?;
        let session = env.sessions[sess_idx].clone();
        let _ = attach_environment_session(
            globals,
            target,
            session,
            AttachKind::Attach,
            requested_view,
            &mut 0,
        )
        .await?;
        return Ok(());
    }

    let mut current_envs = environments;
    let mut desired_view = requested_view;
    loop {
        let mut switcher = WorkspaceSwitcher::new(current_envs.clone(), None, None);
        match run_switcher_overlay(&mut switcher, &caps)? {
            Interaction::Canceled | Interaction::Unavailable => return Ok(()),
            Interaction::Done(action) => {
                match execute_switcher_action(globals, &current_envs, action).await? {
                    Some(SwitchOutcome::Switch {
                        target, session, ..
                    }) => {
                        let _ = attach_environment_session(
                            globals,
                            *target,
                            *session,
                            AttachKind::Attach,
                            desired_view,
                            &mut 0,
                        )
                        .await?;
                        return Ok(());
                    }
                    Some(SwitchOutcome::ToggleSidebar) => {
                        desired_view = Some(crate::commands::osc_bridge::ViewMode::Sidebar);
                    }
                    Some(SwitchOutcome::Exit | SwitchOutcome::Stay) => return Ok(()),
                    None => {
                        current_envs = collect_switcher_environments(globals).await?;
                    }
                }
            }
        }
    }
}

/// Selects the initial `(env_index, session_index)` for bare `cw` when VMs
/// exist: prefers a running session in the currently selected VM.
pub(super) fn pick_initial_console_target(
    environments: &[SwitcherEnvironment],
    selected_env_id: Option<&str>,
) -> Option<(usize, usize)> {
    let selected_id = selected_env_id?;
    let (env_idx, env) = environments
        .iter()
        .enumerate()
        .find(|(_, env)| env.is_running() && env.target.target_ref == selected_id)?;
    let sess_idx = env
        .sessions
        .iter()
        .position(|s| !super::session_is_terminal(s))?;
    Some((env_idx, sess_idx))
}

pub(super) async fn execute_switcher_action(
    globals: &Globals,
    environments: &[SwitcherEnvironment],
    action: SwitcherAction,
) -> anyhow::Result<Option<SwitchOutcome>> {
    match action {
        SwitcherAction::AttachSession {
            env_index,
            session_id,
        } => {
            let Some(env) = environments.get(env_index) else {
                return Ok(None);
            };
            let target = resolve_switcher_target(globals, env).await?;
            let session = env
                .sessions
                .iter()
                .find(|s| s.session_id == session_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("session {session_id} is no longer available"))?;
            let other_blocked_count = count_fleet_blocked(
                environments,
                Some(env.target.target_ref.as_str()),
                Some(session.session_id.as_str()),
            );
            Ok(Some(SwitchOutcome::Switch {
                target: Box::new(target),
                session: Box::new(session),
                other_blocked_count,
            }))
        }
        SwitcherAction::AttachEnvironment { env_index } => {
            let Some(env) = environments.get(env_index) else {
                return Ok(None);
            };
            let target = resolve_switcher_target(globals, env).await?;
            let session = select_or_create_environment_session(&target).await?;
            let other_blocked_count = count_fleet_blocked(
                environments,
                Some(env.target.target_ref.as_str()),
                Some(session.session_id.as_str()),
            );
            Ok(Some(SwitchOutcome::Switch {
                target: Box::new(target),
                session: Box::new(session),
                other_blocked_count,
            }))
        }
        SwitcherAction::WakeAndAttach { env_index } => {
            let Some(env) = environments.get(env_index) else {
                return Ok(None);
            };
            wake_environment(globals, env).await?;
            let target = resolve_switcher_target(globals, env).await?;
            wake_hibernated_session_target(globals, &target).await?;
            let session = select_or_create_environment_session(&target).await?;
            let other_blocked_count = count_fleet_blocked(
                environments,
                Some(env.target.target_ref.as_str()),
                Some(session.session_id.as_str()),
            );
            Ok(Some(SwitchOutcome::Switch {
                target: Box::new(target),
                session: Box::new(session),
                other_blocked_count,
            }))
        }
        SwitcherAction::NewSession { env_index } => {
            let Some(env) = environments.get(env_index) else {
                return Ok(None);
            };
            let target = resolve_switcher_target(globals, env).await?;
            let Some(session) = handle_new_session_prompt(&target).await? else {
                return Ok(None);
            };
            let other_blocked_count = count_fleet_blocked(
                environments,
                Some(env.target.target_ref.as_str()),
                Some(session.session_id.as_str()),
            );
            Ok(Some(SwitchOutcome::Switch {
                target: Box::new(target),
                session: Box::new(session),
                other_blocked_count,
            }))
        }
        SwitcherAction::NewEnvironment => {
            let Some((target, session)) = handle_new_environment_flow(globals).await? else {
                return Ok(None);
            };
            Ok(Some(SwitchOutcome::Switch {
                target: Box::new(target),
                session: Box::new(session),
                other_blocked_count: 0,
            }))
        }
        SwitcherAction::StopSession {
            env_index,
            session_id,
        } => {
            let Some(env) = environments.get(env_index) else {
                return Ok(None);
            };
            let target = resolve_switcher_target(globals, env).await?;
            let stopped = target.stop(&session_id).await?;
            crate::terminal_attach::eprint_terminal_notice(&format!(
                "[cw] stopped {}/{}",
                env.name,
                session_reference(&stopped)
            ));
            Ok(None)
        }
        SwitcherAction::ToggleSidebar => Ok(Some(SwitchOutcome::ToggleSidebar)),
    }
}

async fn resolve_switcher_target(
    globals: &Globals,
    env: &SwitcherEnvironment,
) -> anyhow::Result<EnvironmentSessionTarget> {
    let os_env = OsEnv;
    let paths = ResolvePaths::from_env(&os_env)?;
    let located = globals.with_org(env.organization_id.clone());
    environment_session_target_from_current(&located, &paths, &os_env, env.target.clone()).await
}

async fn wake_environment(globals: &Globals, env: &SwitcherEnvironment) -> anyhow::Result<()> {
    let placement = match env.location {
        Location::Local => Some(EnvironmentPlacement::Local),
        Location::Cloud => Some(EnvironmentPlacement::Platform),
        Location::Host => None,
    };
    let located = globals.with_org(env.organization_id.clone());
    Box::pin(handle_env_command(
        &located,
        placement,
        EnvCommand::Start(
            EnvTargetArgs {
                environment: env.target.target_ref.clone(),
                output: OutputFormat::Text,
            }
            .into(),
        ),
    ))
    .await
}

pub(super) fn unique_session_name(base: &str, existing: &[EnvironmentSessionView]) -> String {
    if !existing.iter().any(|s| s.name == base) {
        return base.to_owned();
    }
    for index in 2..=999 {
        let candidate = format!("{base}-{index}");
        if !existing.iter().any(|s| s.name == candidate) {
            return candidate;
        }
    }
    format!("{base}-new")
}

fn is_cancel_error(error: &anyhow::Error) -> bool {
    error.to_string().to_ascii_lowercase().contains("canceled")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::sessions::program_status::ProgramStatusView;

    fn mk_sess(id: &str, name: &str, state: &str, blocked: bool) -> EnvironmentSessionView {
        EnvironmentSessionView {
            session_id: id.into(),
            name: name.into(),
            parent_session_id: String::new(),
            cleanup_unknown: false,
            started_at: String::new(),
            launch_generation: 1,
            state: state.into(),
            command: vec!["bash".into()],
            working_dir: "/workspace".into(),
            pty: true,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            status_message: String::new(),
            program_status: blocked.then(|| ProgramStatusView {
                state: ProgramStatusState::Blocked,
                app: "claude".into(),
                kind: "permission".into(),
                title: String::new(),
                message: "Approve?".into(),
            }),
        }
    }

    fn mk_env(id: &str, state: &str, sessions: Vec<EnvironmentSessionView>) -> SwitcherEnvironment {
        SwitcherEnvironment {
            target: CurrentTargetConfig {
                kind: "local".into(),
                target_ref: id.into(),
                name: id.into(),
            },
            organization_id: None,
            name: id.into(),
            location: Location::Local,
            state: state.into(),
            sessions,
            collapsed: false,
        }
    }

    #[test]
    fn attention_jump_cycles_through_blocked_sessions_across_vms() {
        let envs = vec![
            mk_env(
                "vm-a",
                "running",
                vec![
                    mk_sess("a1", "sh", "Running", false),
                    mk_sess("a2", "claude", "Running", true),
                ],
            ),
            mk_env(
                "vm-b",
                "running",
                vec![mk_sess("b1", "codex", "Running", true)],
            ),
        ];
        // From non-blocked a1 -> lands on a2.
        assert_eq!(
            find_next_blocked_session(&envs, Some("vm-a"), Some("a1")),
            Some((0, 1))
        );
        // From a2 -> advances to b1.
        assert_eq!(
            find_next_blocked_session(&envs, Some("vm-a"), Some("a2")),
            Some((1, 0))
        );
        // From b1 -> wraps back to a2.
        assert_eq!(
            find_next_blocked_session(&envs, Some("vm-b"), Some("b1")),
            Some((0, 1))
        );
        assert_eq!(count_fleet_blocked(&envs, Some("vm-a"), Some("a2")), 1);
        assert_eq!(count_fleet_blocked(&envs, Some("vm-a"), Some("a1")), 2);
    }

    #[test]
    fn pick_initial_console_target_prefers_running_session_in_selected_vm() {
        let envs = vec![
            mk_env("vm-a", "stopped", vec![]),
            mk_env(
                "vm-b",
                "running",
                vec![
                    mk_sess("b1", "done", "Exited", false),
                    mk_sess("b2", "claude", "Running", false),
                ],
            ),
        ];
        assert_eq!(pick_initial_console_target(&envs, Some("vm-a")), None);
        assert_eq!(
            pick_initial_console_target(&envs, Some("vm-b")),
            Some((1, 1))
        );
        assert_eq!(pick_initial_console_target(&envs, None), None);
    }

    #[test]
    fn unique_session_name_avoids_collisions() {
        let existing = vec![
            mk_sess("1", "claude", "Running", false),
            mk_sess("2", "claude-2", "Running", false),
        ];
        assert_eq!(unique_session_name("shell", &existing), "shell");
        assert_eq!(unique_session_name("claude", &existing), "claude-3");
    }

    #[test]
    fn new_session_kind_builds_expected_commands() {
        assert_eq!(
            NewSessionKind::Claude.command_and_name(),
            (vec!["claude".into()], "claude".into())
        );
        assert_eq!(
            NewSessionKind::Codex.command_and_name(),
            (vec!["codex".into()], "codex".into())
        );
        assert_eq!(
            NewSessionKind::Antigravity.command_and_name(),
            (vec!["agy".into()], "agy".into())
        );
        assert_eq!(
            NewSessionKind::Custom("npm run dev".into()).command_and_name(),
            (
                vec!["/bin/sh".into(), "-lc".into(), "npm run dev".into()],
                "npm".into()
            )
        );
    }
}
