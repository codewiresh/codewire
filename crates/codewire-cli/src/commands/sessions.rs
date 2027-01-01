use super::*;
use crate::terminal_attach::{RawModeGuard, SessionScreen};
use base64::Engine as _;
use codewire_client::hosted_shell::{InputNotice, InputStream, restart};
#[cfg(unix)]
pub(crate) mod agents;
mod attach_mode;
mod browser;
pub(crate) mod console;
mod desktop;
mod entry;
pub(crate) mod exec;
mod forward;
mod logs_filter;
mod navigation;
mod picker_target;
pub(super) use logs_filter::LogsOutputFilter;
mod place;
mod platform_attach;
pub(crate) mod program_status;
mod reattach;
mod rex_rail;
mod sidebar;
mod status_bar;
mod switcher;
mod vt;
pub(crate) use attach_mode::platform_session_is_terminal;
use attach_mode::{AttachKind, session_is_terminal};
pub(crate) use console::handle_console_command;
pub(crate) use picker_target::handle_picker_command;
use place::{
    SessionPlace, cleanup_unknown_refusal, duplicate_session_name, session_command_hint,
    session_reference,
};
use platform_attach::{carry_platform_attachment, follow_platform_attachment};
pub(crate) use program_status::{ProgramStatusState, ProgramStatusView};
pub(crate) use rex_rail::handle_rex_rail_command;
pub(crate) mod setup;
mod short_id;
mod table;
pub(crate) mod target;
pub(crate) use browser::{BrowserArgs, handle_browser_command};
pub(crate) use desktop::{DesktopArgs, handle_desktop_command};
use entry::stopped_environment_sessions;
pub(crate) use entry::{handle_environment_run_command, handle_environment_shell_command};
pub(crate) use exec::handle_exec_command;
pub(crate) use forward::{ForwardArgs, handle_forward_command};
pub(crate) use navigation::AttachNavigationDecoder;
#[cfg(test)]
pub(super) use table::format_environment_sessions;
pub(super) use table::print_environment_sessions;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use target::native_session_target;
use target::{
    attachment_environment_targets, environment_session_target_from_current,
    no_environment_selected, resolve_environment_session_target,
};

#[cfg(target_os = "linux")]
pub(crate) async fn run_host_agent_control(
    arguments: Vec<std::ffi::OsString>,
) -> anyhow::Result<()> {
    agents::host_control::run_from(arguments).await
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct EnvironmentSessionView {
    pub(crate) session_id: String,
    pub(crate) name: String,
    pub(crate) parent_session_id: String,
    pub(crate) cleanup_unknown: bool,
    #[serde(skip)]
    pub(crate) started_at: String,
    pub(crate) launch_generation: u64,
    pub(crate) state: String,
    pub(crate) command: Vec<String>,
    pub(crate) working_dir: String,
    pub(crate) pty: bool,
    pub(crate) exit_code: Option<i32>,
    pub(crate) output_end_offset: u64,
    pub(crate) output_start_offset: u64,
    pub(crate) status_message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) program_status: Option<ProgramStatusView>,
}

#[derive(Clone, Debug)]
struct EnvironmentSessionOutput {
    chunks: Vec<Vec<u8>>,
    next_offset: u64,
    history_gap: bool,
    eof: bool,
}

#[derive(Clone)]
enum EnvironmentSessionTarget {
    #[cfg(unix)]
    Host {
        target: config::CurrentTargetConfig,
        environment: HostEnvironment,
    },
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    NativeLocal {
        target: config::CurrentTargetConfig,
        environment_id: String,
        working_dir: String,
        /// Whether the lookup observed it stopped with a hibernate image (#5529).
        hibernated: bool,
    },
    Platform {
        target: config::CurrentTargetConfig,
        org_id: String,
        environment_id: String,
        /// The host it runs on, when it runs on one.
        host: Option<String>,
        /// Whether the lookup observed it stopped with a hibernate image (#6647).
        hibernated: bool,
        /// Setup state already read during environment resolution, avoiding a
        /// redundant `GetEnvironment` RPC before `cw shell` / `cw run`.
        setup: Option<setup::SetupSnapshot>,
        client: Box<codewire_client::CodewireClient>,
    },
}

impl EnvironmentSessionTarget {
    async fn stop(&self, session_id: &str) -> anyhow::Result<EnvironmentSessionView> {
        match self {
            #[cfg(unix)]
            Self::Host { environment, .. } => Ok(host_environment_session_view(
                host_stop_client(environment)
                    .await?
                    .stop(session_id)
                    .await?,
            )),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::NativeLocal { environment_id, .. } => Ok(platform_environment_session_view(
                native_environment_session_client(environment_id)
                    .await?
                    .stop(session_id)
                    .await?,
            )),
            Self::Platform {
                org_id,
                environment_id,
                client,
                ..
            } => {
                let response = client
                    .stop_session(codewire_client::StopSessionRequest {
                        org_id: org_id.clone(),
                        environment_id: environment_id.clone(),
                        session_id: session_id.into(),
                        ..Default::default()
                    })
                    .await
                    .map_err(display_client_error)?;
                response
                    .session
                    .into_option()
                    .map(platform_environment_session_view)
                    .context("StopSession returned no session")
            }
        }
    }

    async fn send_input(&self, session_id: &str, data: Vec<u8>) -> anyhow::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Host { environment, .. } => host_session_client(environment)
                .await?
                .send_input(session_id, data)
                .await
                .map_err(Into::into),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::NativeLocal { environment_id, .. } => {
                native_environment_session_client(environment_id)
                    .await?
                    .send_input(session_id, data)
                    .await
                    .map_err(Into::into)
            }
            Self::Platform {
                org_id,
                environment_id,
                client,
                ..
            } => {
                client
                    .send_session_input(codewire_client::SendSessionInputRequest {
                        org_id: org_id.clone(),
                        environment_id: environment_id.clone(),
                        session_id: session_id.into(),
                        data,
                        ..Default::default()
                    })
                    .await
                    .map_err(display_client_error)?;
                Ok(())
            }
        }
    }
    async fn ensure_ready_for_run(&self) -> anyhow::Result<()> {
        setup::ready_for_run(self).await
    }

    async fn list(&self) -> anyhow::Result<Vec<EnvironmentSessionView>> {
        match self {
            #[cfg(unix)]
            Self::Host { environment, .. } => Ok(host_session_client(environment)
                .await?
                .list()
                .await?
                .into_iter()
                .map(host_environment_session_view)
                .collect()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::NativeLocal { environment_id, .. } => {
                Ok(native_environment_session_client(environment_id)
                    .await?
                    .list()
                    .await
                    .map_err(anyhow::Error::from)?
                    .into_iter()
                    .map(platform_environment_session_view)
                    .collect())
            }
            Self::Platform {
                org_id,
                environment_id,
                client,
                ..
            } => Ok(client
                .list_sessions(codewire_client::ListSessionsRequest {
                    org_id: org_id.clone(),
                    environment_id: environment_id.clone(),
                    ..Default::default()
                })
                .await
                .map_err(display_client_error)?
                .sessions
                .into_iter()
                .map(platform_environment_session_view)
                .collect()),
        }
    }

    async fn read_output(
        &self,
        session_id: &str,
        offset: u64,
    ) -> anyhow::Result<EnvironmentSessionOutput> {
        match self {
            #[cfg(unix)]
            Self::Host { environment, .. } => {
                let response = host_session_client(environment)
                    .await?
                    .read_output(
                        codewire_daemon_proto::daemon::v1::ReadSessionOutputRequest {
                            session_id: session_id.into(),
                            offset,
                            limit: 0,
                            allow_history_gap: true,
                        },
                    )
                    .await?;
                Ok(EnvironmentSessionOutput {
                    chunks: response.chunks.into_iter().map(|c| c.data).collect(),
                    next_offset: response.next_offset,
                    history_gap: response.history_gap,
                    eof: response.eof,
                })
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::NativeLocal { environment_id, .. } => {
                let response = native_environment_session_client(environment_id)
                    .await?
                    .read_output(session_id, offset, 0)
                    .await?;
                Ok(EnvironmentSessionOutput {
                    chunks: response
                        .chunks
                        .into_iter()
                        .map(|chunk| chunk.data)
                        .collect(),
                    next_offset: response.next_offset,
                    history_gap: response.history_gap,
                    eof: response.eof,
                })
            }
            Self::Platform {
                org_id,
                environment_id,
                client,
                ..
            } => {
                let response = client
                    .read_session_output(codewire_client::ReadSessionOutputRequest {
                        org_id: org_id.clone(),
                        environment_id: environment_id.clone(),
                        session_id: session_id.to_string(),
                        offset,
                        limit: 0,
                        allow_history_gap: true,
                        ..Default::default()
                    })
                    .await
                    .map_err(display_client_error)?;
                Ok(EnvironmentSessionOutput {
                    chunks: response
                        .chunks
                        .into_iter()
                        .map(|chunk| chunk.data)
                        .collect(),
                    next_offset: response.next_offset,
                    history_gap: response.history_gap,
                    eof: response.eof,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn launch(
        &self,
        command: Vec<String>,
        working_dir: String,
        env: BTreeMap<String, String>,
        pty: bool,
        name: String,
        parent_session_id: String,
        end_after_detached_seconds: u32,
    ) -> anyhow::Result<EnvironmentSessionView> {
        let (columns, rows) = session_terminal_size(pty);
        let term = env::var("TERM").unwrap_or_default();
        match self {
            #[cfg(unix)]
            Self::Host { environment, .. } => {
                let session = host_session_client(environment)
                    .await?
                    .launch(codewire_daemon_proto::daemon::v1::LaunchSessionRequest {
                        command,
                        working_dir,
                        env: env.into_iter().map(|(k, v)| format!("{k}={v}")).collect(),
                        pty,
                        term,
                        width: i32::from(columns),
                        height: i32::from(rows),
                        name,
                        parent_session_id: (!parent_session_id.is_empty())
                            .then_some(parent_session_id),
                        end_after_detached_seconds,
                    })
                    .await?;
                Ok(host_environment_session_view(session))
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::NativeLocal { environment_id, .. } => {
                let session = native_environment_session_client(environment_id)
                    .await?
                    .launch(codewire_client::LaunchSessionRequest {
                        command,
                        working_dir,
                        env: env.into_iter().collect(),
                        pty,
                        term,
                        columns: u32::from(columns),
                        rows: u32::from(rows),
                        name,
                        parent_session_id: (!parent_session_id.is_empty())
                            .then_some(parent_session_id),
                        end_after_detached_seconds,
                        ..Default::default()
                    })
                    .await?;
                Ok(platform_environment_session_view(session))
            }
            Self::Platform {
                org_id,
                environment_id,
                client,
                ..
            } => {
                let response = client
                    .launch_session(codewire_client::LaunchSessionRequest {
                        org_id: org_id.clone(),
                        environment_id: environment_id.clone(),
                        command,
                        working_dir,
                        env: env.into_iter().collect(),
                        pty,
                        term,
                        columns: u32::from(columns),
                        rows: u32::from(rows),
                        name,
                        parent_session_id: (!parent_session_id.is_empty())
                            .then_some(parent_session_id),
                        end_after_detached_seconds,
                        ..Default::default()
                    })
                    .await
                    .map_err(display_client_error)?;
                response
                    .session
                    .into_option()
                    .map(platform_environment_session_view)
                    .ok_or_else(|| anyhow::anyhow!("LaunchSession returned no session"))
            }
        }
    }

    /// Make a command's first call to a hosted environment's sessions through
    /// a restart (#4342): refused because the environment is restarting, it
    /// says so, waits until it runs again, and is made again. Elsewhere, and
    /// for any other failure, it is the call as it is.
    async fn through_restart<T, Call, Called>(&self, call: Call) -> anyhow::Result<T>
    where
        Call: FnMut() -> Called,
        Called: std::future::Future<Output = anyhow::Result<T>>,
    {
        let Self::Platform {
            target,
            org_id,
            environment_id,
            client,
            ..
        } = self
        else {
            let mut call = call;
            return call().await;
        };
        let ask = || restart::ask_environment(client, org_id, environment_id);
        restart::through_restart(
            &ask,
            || eprintln!("[cw] {} is restarting; waiting for it", target.name),
            call,
        )
        .await
    }

    /// The session as the server reports it, or `None` when the network is
    /// why it can't say.
    async fn get_unless_unreachable(
        &self,
        session_id: &str,
    ) -> anyhow::Result<Option<EnvironmentSessionView>> {
        match self.get(session_id).await {
            Ok(session) => Ok(Some(session)),
            Err(error) if super::tailnet_shell::is_network_failure(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn get(&self, session_id: &str) -> anyhow::Result<EnvironmentSessionView> {
        match self {
            #[cfg(unix)]
            Self::Host { environment, .. } => Ok(host_environment_session_view(
                host_session_client(environment)
                    .await?
                    .get(session_id)
                    .await?,
            )),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::NativeLocal { environment_id, .. } => Ok(platform_environment_session_view(
                native_environment_session_client(environment_id)
                    .await?
                    .get(session_id)
                    .await?,
            )),
            Self::Platform {
                org_id,
                environment_id,
                client,
                ..
            } => {
                let response = client
                    .get_session(codewire_client::GetSessionRequest {
                        org_id: org_id.clone(),
                        environment_id: environment_id.clone(),
                        session_id: session_id.to_string(),
                        ..Default::default()
                    })
                    .await
                    .map_err(display_client_error)?;
                response
                    .session
                    .into_option()
                    .map(platform_environment_session_view)
                    .ok_or_else(|| anyhow::anyhow!("GetSession returned no session"))
            }
        }
    }

    async fn restart(&self, session_id: &str) -> anyhow::Result<EnvironmentSessionView> {
        match self {
            #[cfg(unix)]
            Self::Host { environment, .. } => Ok(host_environment_session_view(
                host_stop_client(environment)
                    .await?
                    .restart(session_id)
                    .await?,
            )),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::NativeLocal { environment_id, .. } => Ok(platform_environment_session_view(
                native_environment_session_client(environment_id)
                    .await?
                    .restart(session_id)
                    .await?,
            )),
            Self::Platform {
                org_id,
                environment_id,
                client,
                ..
            } => {
                let response = client
                    .restart_session(codewire_client::RestartSessionRequest {
                        org_id: org_id.clone(),
                        environment_id: environment_id.clone(),
                        session_id: session_id.to_string(),
                        ..Default::default()
                    })
                    .await
                    .map_err(display_client_error)?;
                response
                    .session
                    .into_option()
                    .map(platform_environment_session_view)
                    .ok_or_else(|| anyhow::anyhow!("RestartSession returned no session"))
            }
        }
    }

    fn current_target(&self) -> &config::CurrentTargetConfig {
        match self {
            #[cfg(unix)]
            Self::Host { target, .. } => target,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::NativeLocal { target, .. } => target,
            Self::Platform { target, .. } => target,
        }
    }

    fn default_working_dir(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Host { environment, .. } => environment.path.to_string_lossy().into_owned(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::NativeLocal { working_dir, .. } => working_dir.clone(),
            // Empty: the hosted daemon starts the session in the environment's
            // declared working directory.
            Self::Platform { .. } => String::new(),
        }
    }
}

/// Wakes a hibernated Sandbox or local VM before interactive access (`cw shell`,
/// `cw exec`, `cw attach`, `cw run`) connects to it (#6647, #5529).
async fn wake_hibernated_session_target(
    _globals: &Globals,
    target: &EnvironmentSessionTarget,
) -> anyhow::Result<()> {
    match target {
        EnvironmentSessionTarget::Platform {
            org_id,
            environment_id,
            hibernated,
            client,
            ..
        } => {
            if !hibernated {
                return Ok(());
            }
            let client = EnvironmentClient::from_client((**client).clone());
            super::environment::wake_hibernated_if_needed(&client, org_id, environment_id).await
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        EnvironmentSessionTarget::NativeLocal {
            target,
            environment_id,
            hibernated,
            ..
        } => {
            if !hibernated {
                return Ok(());
            }
            let Ok(mut client) = super::native::native_client().await else {
                return Ok(());
            };
            let safe_name = crate::commands::progress::terminal_text(&target.name);
            eprintln!("Restoring hibernated VM {safe_name}...");
            let reply = client
                .resume(&target.name, environment_id)
                .await
                .map_err(super::native::native_status)?;
            if let Some(reason) = reply
                .environment
                .as_ref()
                .and_then(|env| trimmed_str(&env.hibernate_fallback_reason))
            {
                eprintln!(
                    "Notice: {}",
                    super::environment::idle_hibernate::fallback_notice(reason)
                );
            }
            Ok(())
        }
        #[cfg(unix)]
        EnvironmentSessionTarget::Host { .. } => Ok(()),
    }
}

/// A saved managed-message location is also its placement authority. Resolve
/// it only in that placement so an unrelated local supervisor or cloud lookup
/// cannot intercept a wait before the indexed environment is reached.
pub(crate) fn globals_for_message_placement(
    globals: &Globals,
    placement: EnvironmentPlacement,
) -> Globals {
    let mut located = globals.clone();
    located.placement = Some(placement);
    located
}

fn platform_environment_session_view(
    session: codewire_client::EnvironmentSession,
) -> EnvironmentSessionView {
    EnvironmentSessionView {
        session_id: session.session_id,
        name: session.name,
        parent_session_id: session.parent_session_id.unwrap_or_default(),
        cleanup_unknown: session.cleanup_unknown,
        launch_generation: session.launch_generation,
        started_at: session
            .started_at
            .into_option()
            .map(|t| format!("{}:{}", t.seconds, t.nanos))
            .unwrap_or_default(),
        state: platform_environment_session_state_name(session.state.as_known()).to_string(),
        command: session.command,
        working_dir: session.working_dir,
        pty: session.pty,
        exit_code: session.exit_code,
        output_end_offset: session.output_end_offset,
        output_start_offset: session.output_start_offset,
        status_message: session.status_message,
        program_status: session
            .program_status
            .into_option()
            .and_then(ProgramStatusView::from_platform),
    }
}

#[cfg(unix)]
pub(super) fn host_environment_session_view(
    session: codewire_daemon_proto::daemon::v1::SessionRecord,
) -> EnvironmentSessionView {
    use codewire_daemon_proto::daemon::v1::SessionLifecycleState as State;
    let state = match State::try_from(session.state).ok() {
        Some(State::Starting) => "Starting",
        Some(State::Running) => "Running",
        Some(State::Stopping) => "Stopping",
        Some(State::Stopped) => "Stopped",
        Some(State::Exited) => "Exited",
        Some(State::Failed) => "Failed",
        Some(State::Interrupted) => "Interrupted",
        _ => "Unknown",
    };
    EnvironmentSessionView {
        session_id: session.session_id,
        name: session.name,
        parent_session_id: session.parent_session_id.unwrap_or_default(),
        cleanup_unknown: session.cleanup_unknown,
        launch_generation: session.launch_generation,
        started_at: session
            .started_at
            .map(|t| format!("{}:{}", t.seconds, t.nanos))
            .unwrap_or_default(),
        state: state.into(),
        command: session.command,
        working_dir: session.working_dir,
        pty: session.pty,
        exit_code: session.exit_code,
        output_end_offset: session.output_end_offset,
        output_start_offset: session.output_start_offset,
        status_message: session.status_message,
        program_status: session
            .program_status
            .and_then(ProgramStatusView::from_daemon),
    }
}

async fn resolve_parent_session(
    target: &EnvironmentSessionTarget,
    requested: Option<&str>,
) -> anyhow::Result<String> {
    let Some(requested) = requested else {
        return Ok(String::new());
    };
    match select_environment_session(target, Some(requested)).await? {
        SessionSelection::Select(parent) => Ok(parent.session_id),
        SessionSelection::Create => anyhow::bail!("parent session does not exist"),
    }
}

fn split_session_target(values: &[String]) -> anyhow::Result<(Option<&str>, &str)> {
    match values {
        [session] => Ok((None, session)),
        [environment, session] => Ok((Some(environment), session)),
        _ => anyhow::bail!("expected SESSION, or ENV SESSION"),
    }
}

async fn resolve_selected_session(
    globals: &Globals,
    values: &[String],
) -> anyhow::Result<(EnvironmentSessionTarget, EnvironmentSessionView)> {
    let (environment, requested) = split_session_target(values)?;
    let target = resolve_environment_session_target(globals, environment).await?;
    let session = match select_environment_session(&target, Some(requested)).await? {
        SessionSelection::Select(session) => *session,
        SessionSelection::Create => anyhow::bail!("session does not exist"),
    };
    Ok((target, session))
}

/// An existing session named by flags: the environment (positional ENV or
/// `--in ENV`, else the selected one) and `--session`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionSelector {
    pub(crate) environment: Option<String>,
    pub(crate) session: String,
}

impl SessionSelector {
    /// `[ENV] SESSION`, the form the session handlers and member control
    /// resolve. Built from explicit flags, so no value is reinterpreted.
    pub(crate) fn values(&self) -> Vec<String> {
        self.environment
            .iter()
            .cloned()
            .chain([self.session.clone()])
            .collect()
    }
}

/// The session a command names with `[ENV | --in ENV] --session S`. Both
/// environment forms, a retired second positional or a missing `--session`
/// fail here, before any lookup.
pub(crate) fn select_session(
    command: &str,
    positional: Option<String>,
    flag: Option<String>,
    retired_session: &[String],
    session: Option<String>,
) -> anyhow::Result<SessionSelector> {
    let environment = super::flat::select_environment(command, positional, flag, retired_session)?;
    let session = session
        .and_then(|session| trimmed_str(&session).map(str::to_owned))
        .ok_or_else(|| missing_session(command, environment.as_deref()))?;
    Ok(SessionSelector {
        environment,
        session,
    })
}

fn missing_session(command: &str, environment: Option<&str>) -> anyhow::Error {
    match environment {
        Some(environment) => anyhow::anyhow!(
            "missing session: `cw {command} {environment} --session SESSION` (`cw ls {environment}` lists its sessions)"
        ),
        None => anyhow::anyhow!(
            "missing session: `cw {command} ENV --session SESSION`, or `cw {command} --session SESSION` in the selected environment"
        ),
    }
}

/// `cw interrupt`'s selectors as the session handler's target.
pub(crate) fn selector_target(
    command: &str,
    args: SessionSelectorArgs,
) -> anyhow::Result<SessionTargetArgs> {
    let selection = select_session(
        command,
        args.environment,
        args.in_environment,
        &args.retired_session,
        args.session,
    )?;
    Ok(SessionTargetArgs {
        request_id: args.request_id,
        expected_launch_generation: args.expected_launch_generation,
        cleanup_request_id: None,
        target: selection.values(),
        output: args.output,
    })
}

/// What `cw send` writes, and to which session.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SendRequest {
    pub(crate) selection: SessionSelector,
    pub(crate) data: Vec<u8>,
}

/// `cw send [ENV] TEXT` or `cw send [ENV] --key KEY`: the number of values
/// alone decides whether the first names the environment.
pub(crate) fn send_request(args: &SendArgs) -> anyhow::Result<SendRequest> {
    if !args.retired.is_empty() {
        let environment = args.first.as_deref().unwrap_or("ENV");
        let session = args.second.as_deref().unwrap_or("SESSION");
        anyhow::bail!(
            "`cw send ENV SESSION TEXT` no longer selects a session; use `cw send {environment} --session {session} TEXT`"
        );
    }
    let values: Vec<String> = args.first.iter().chain(&args.second).cloned().collect();
    let (environment, text) = match (args.key.is_some(), values.as_slice()) {
        (false, []) => anyhow::bail!(
            "missing TEXT: `cw send ENV --session SESSION TEXT`, or `--key KEY` for one key"
        ),
        (false, [text]) => (None, Some(text.clone())),
        (false, [environment, text]) => (Some(environment.clone()), Some(text.clone())),
        (true, []) => (None, None),
        (true, [environment]) => (Some(environment.clone()), None),
        (true, _) => anyhow::bail!(
            "--key sends one key and no TEXT: `cw send ENV --session SESSION --key KEY`"
        ),
        (false, _) => unreachable!("at most two values parse"),
    };
    let selection = select_session(
        "send",
        environment,
        args.in_environment.clone(),
        &[],
        args.session.clone(),
    )?;
    let data = match (args.key.as_deref(), text) {
        (Some(key), _) => match key {
            "ctrl-c" => vec![3],
            "ctrl-d" => vec![4],
            "enter" => vec![b'\r'],
            "escape" => vec![27],
            "tab" => vec![b'\t'],
            _ => anyhow::bail!("unsupported terminal key"),
        },
        (None, Some(text)) => {
            let mut data = text.into_bytes();
            if !args.no_newline {
                data.push(b'\n');
            }
            data
        }
        (None, None) => unreachable!("text is required without --key"),
    };
    anyhow::ensure!(
        !data.is_empty() && data.len() <= 64 * 1024,
        "session input must contain 1–65536 bytes"
    );
    Ok(SendRequest { selection, data })
}

/// The session `cw wait` follows; `--message` names its own and `--inbox`
/// targets an environment inbox.
pub(crate) fn wait_selection(args: &WaitArgs) -> anyhow::Result<Option<SessionSelector>> {
    if args.inbox {
        anyhow::ensure!(
            args.session.is_none() && args.retired_session.is_empty(),
            "--inbox waits on an environment inbox; run `cw wait --inbox` without --session"
        );
        anyhow::ensure!(
            args.message.is_empty() && !args.any,
            "--inbox cannot be combined with --message or --any"
        );
        let _ = flat::select_environment(
            "wait",
            args.environment.clone(),
            args.in_environment.clone(),
            &[],
        )?;
        return Ok(None);
    }
    if args.any && args.message.is_empty() {
        anyhow::bail!("--any requires at least one `--message ID`");
    }
    if !args.message.is_empty() {
        anyhow::ensure!(
            args.message.len() == 1 || args.any,
            "pass --any to wait for multiple messages: `cw wait --any --message ID1 --message ID2`"
        );
        anyhow::ensure!(
            args.session.is_none() && args.retired_session.is_empty(),
            "a message ID already names its session; run `cw wait --message {}` without --session",
            args.message[0]
        );
        // Validate that positional ENV and --in ENV are not both specified.
        let _ = flat::select_environment(
            "wait",
            args.environment.clone(),
            args.in_environment.clone(),
            &[],
        )?;
        return Ok(None);
    }
    select_session(
        "wait",
        args.environment.clone(),
        args.in_environment.clone(),
        &args.retired_session,
        args.session.clone(),
    )
    .map(Some)
}

/// A managed conversation's driver owns its input, on every client OS: the
/// local driver (`_agent-driver`) and a cloud Sandbox's platform driver
/// (`__platform-agent-driver`), which a client on any OS can reach.
fn managed_session(session: &EnvironmentSessionView) -> bool {
    session
        .command
        .iter()
        .any(|arg| arg == "_agent-driver" || arg == "__platform-agent-driver")
}

pub(crate) async fn handle_send_command(globals: &Globals, args: SendArgs) -> anyhow::Result<()> {
    let SendRequest { selection, data } = send_request(&args)?;
    let (target, session) = resolve_selected_session(globals, &selection.values()).await?;
    if managed_session(&session) {
        let name = short_id::session_display(&session);
        anyhow::bail!(
            "session {name} is a managed agent conversation and takes no raw input; send it a task with `cw msg ENV --session {name} TEXT`"
        );
    }
    if args.key.is_some() && !session.pty {
        anyhow::bail!("--key requires a PTY session; it is a terminal control byte");
    }
    target
        .send_input(&session.session_id, data)
        .await
        .context("input delivery was not confirmed; do not automatically resend")?;
    println!("Input written to {}", session.session_id);
    Ok(())
}

/// Stop one session (`cw stop [ENV] --session S`): today's explicit session
/// cancellation, never an environment takedown.
pub(crate) async fn handle_stop_command(
    globals: &Globals,
    args: SessionTargetArgs,
    all: bool,
) -> anyhow::Result<()> {
    let (target, session) = resolve_selected_session(globals, &args.target).await?;
    let platform_managed =
        matches!(target, EnvironmentSessionTarget::Platform { .. }) && managed_session(&session);
    anyhow::ensure!(
        platform_managed
            || (args.request_id.is_none()
                && args.expected_launch_generation.is_none()
                && args.cleanup_request_id.is_none()),
        "request and generation flags require a managed platform session"
    );
    let (parent, confirmed) = stop_one(&target, &session, Some(&args)).await?;
    let mut stopped = vec![parent];
    let mut unconfirmed = (!confirmed).then(|| stopped[0].status_message.clone());
    // A parent owns its descendants. With --all, or when asked at a terminal,
    // stop every one still running, level by level.
    let mut owners = std::collections::BTreeSet::from([session.session_id.clone()]);
    let mut failure = None;
    let children = running_children(&target.list().await?, &owners);
    let environment = (args.target.len() == 2).then(|| args.target[0].as_str());
    let stop_children = children.is_empty() || all || confirm_stop_children(&children)?;
    if !stop_children {
        print_environment_sessions(&stopped, args.output)?;
        for line in running_children_hints(&children, &session, environment) {
            eprintln!("{line}");
        }
    } else {
        let mut children = children;
        while !children.is_empty() {
            for child in children {
                owners.insert(child.session_id.clone());
                match stop_one(&target, &child, None).await {
                    Ok((view, confirmed)) => {
                        if !confirmed {
                            unconfirmed.get_or_insert_with(|| view.status_message.clone());
                        }
                        stopped.push(view);
                    }
                    Err(error) => {
                        let name = session_label(&child);
                        failure.get_or_insert(error.context(format!("stop child session {name}")));
                    }
                }
            }
            children = running_children(&target.list().await?, &owners);
        }
        print_environment_sessions(&stopped, args.output)?;
    }
    if let Some(error) = failure {
        return Err(error);
    }
    if let Some(status) = unconfirmed {
        anyhow::bail!("session stop is not confirmed: {status}");
    }
    Ok(())
}

fn session_label(session: &EnvironmentSessionView) -> &str {
    short_id::session_display(session)
}

/// Ask at a terminal whether to stop the running children too; never asks
/// without one, so scripts and agents keep children unless they pass --all.
fn confirm_stop_children(children: &[EnvironmentSessionView]) -> anyhow::Result<bool> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(false);
    }
    let names: Vec<&str> = children.iter().map(session_label).collect();
    let noun = if children.len() == 1 {
        "session"
    } else {
        "sessions"
    };
    eprint!(
        "Also stop {} running child {noun} ({})? [Y/n] ",
        children.len(),
        names.join(", ")
    );
    std::io::stderr().flush()?;
    let mut response = String::new();
    std::io::stdin().read_line(&mut response)?;
    Ok(matches!(
        response.trim().to_ascii_lowercase().as_str(),
        "" | "y" | "yes"
    ))
}

pub(super) fn running_children_hints(
    children: &[EnvironmentSessionView],
    parent: &EnvironmentSessionView,
    environment: Option<&str>,
) -> Vec<String> {
    let scope = environment.map(|e| format!(" {e}")).unwrap_or_default();
    let mut lines: Vec<String> = children
        .iter()
        .map(|child| {
            format!(
                "cw: child session {} is still running",
                session_label(child)
            )
        })
        .collect();
    lines.push(format!(
        "cw: stop them with `cw stop{scope} --session {} --all`",
        session_label(parent)
    ));
    lines
}

/// Stop one session through its placement's owner. False when a plain
/// session's stop is not confirmed; managed stops confirm themselves.
async fn stop_one(
    target: &EnvironmentSessionTarget,
    session: &EnvironmentSessionView,
    request: Option<&SessionTargetArgs>,
) -> anyhow::Result<(EnvironmentSessionView, bool)> {
    #[cfg(unix)]
    if matches!(target, EnvironmentSessionTarget::Platform { .. }) && managed_session(session) {
        let stopped = agents::platform_host::control_session(
            target.clone(),
            session,
            request.and_then(|args| args.request_id.as_deref()),
            request.and_then(|args| args.expected_launch_generation),
            request.and_then(|args| args.cleanup_request_id),
            codewire_client::platform_agents::EnvironmentAgentAction::Stop,
        )
        .await?;
        return Ok((stopped, true));
    }
    #[cfg(unix)]
    if matches!(target, EnvironmentSessionTarget::NativeLocal { .. }) && managed_session(session) {
        return Ok((agents::stop_native_managed(target, session).await?, true));
    }
    let _ = request;
    let stopped = target.stop(&session.session_id).await?;
    let confirmed = session_is_terminal(&stopped) && !stopped.cleanup_unknown;
    Ok((stopped, confirmed))
}

/// Running sessions whose parent is one of `owners` and that are not owners
/// themselves, so a session whose stop failed is never revisited.
pub(super) fn running_children(
    sessions: &[EnvironmentSessionView],
    owners: &std::collections::BTreeSet<String>,
) -> Vec<EnvironmentSessionView> {
    sessions
        .iter()
        .filter(|s| {
            owners.contains(&s.parent_session_id)
                && !owners.contains(&s.session_id)
                && !session_is_terminal(s)
        })
        .cloned()
        .collect()
}

pub(crate) async fn handle_restart_command(
    globals: &Globals,
    args: SessionTargetArgs,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        args.cleanup_request_id.is_none(),
        "--cleanup-request-id requires Stop"
    );
    let (target, session) = resolve_selected_session(globals, &args.target).await?;
    #[cfg(unix)]
    if matches!(target, EnvironmentSessionTarget::Platform { .. }) && managed_session(&session) {
        let restarted = agents::platform_host::control_session(
            target,
            &session,
            args.request_id.as_deref(),
            args.expected_launch_generation,
            None,
            codewire_client::platform_agents::EnvironmentAgentAction::Restart,
        )
        .await?;
        return print_environment_sessions(std::slice::from_ref(&restarted), args.output);
    }
    anyhow::ensure!(
        args.request_id.is_none() && args.expected_launch_generation.is_none(),
        "request and generation flags require a managed platform session"
    );
    if session.cleanup_unknown {
        anyhow::bail!(
            "{}",
            cleanup_unknown_refusal(&SessionPlace::of(&target), &session_reference(&session))
        );
    }
    #[cfg(unix)]
    if matches!(target, EnvironmentSessionTarget::NativeLocal { .. }) && managed_session(&session) {
        let restarted = agents::restart_native_managed(&target, &session).await?;
        return print_environment_sessions(std::slice::from_ref(&restarted), args.output);
    }
    let restarted = target.restart(&session.session_id).await?;
    print_environment_sessions(std::slice::from_ref(&restarted), args.output)
}

pub(crate) async fn handle_wait_command(globals: &Globals, args: WaitArgs) -> anyhow::Result<()> {
    let selection = wait_selection(&args)?;
    let timeout = tailnet_ssh::parse_duration(&args.timeout)
        .map_err(|e| anyhow::anyhow!("invalid wait timeout: {e}"))?;
    if timeout.is_zero() {
        anyhow::bail!("wait timeout must be greater than zero");
    }
    if args.inbox {
        #[cfg(unix)]
        return agents::handle_wait_inbox(globals, &args, timeout).await;
        #[cfg(not(unix))]
        anyhow::bail!("inbox waiting currently requires Linux or macOS");
    }
    if !args.message.is_empty() {
        let expected_environment = flat::select_environment(
            "wait",
            args.environment.clone(),
            args.in_environment.clone(),
            &[],
        )?;
        #[cfg(unix)]
        {
            if args.any || args.message.len() > 1 {
                return agents::handle_wait_any_messages(
                    globals,
                    &args.message,
                    expected_environment.as_deref(),
                    timeout,
                    args.output,
                )
                .await;
            }
            return agents::wait_agent_message(
                globals,
                &args.message[0],
                expected_environment.as_deref(),
                timeout,
                args.output,
            )
            .await;
        }
        #[cfg(not(unix))]
        {
            let _ = expected_environment;
            anyhow::bail!("managed message waiting currently requires Linux or macOS");
        }
    }
    let selection = selection.context("wait needs --session, --message, or --inbox")?;
    let (target, initial) = resolve_selected_session(globals, &selection.values()).await?;
    let future = async {
        let mut offset = 0;
        let mut history_gap = false;
        let mut output = Vec::new();
        let mut started_at = initial.started_at.clone();
        loop {
            let replay = match target.read_output(&initial.session_id, offset).await {
                Ok(replay) => replay,
                Err(error) => {
                    return Err(
                        enrich_wait_error_with_stop_reason(&target, args.output, error).await,
                    );
                }
            };
            if replay.history_gap {
                history_gap = true;
                if matches!(args.output, OutputFormat::Text) {
                    eprintln!("[cw] older output unavailable; showing retained output");
                }
            }
            for chunk in replay.chunks {
                match args.output {
                    OutputFormat::Text => {
                        write_session_output(&mut std::io::stdout(), &chunk, true)?
                    }
                    OutputFormat::Json => {
                        output.extend_from_slice(&chunk);
                        if output.len() > 4 * 1024 * 1024 {
                            output.drain(..output.len() - 4 * 1024 * 1024);
                            history_gap = true;
                        }
                    }
                }
            }
            offset = replay.next_offset;
            let current = match target.get(&initial.session_id).await {
                Ok(current) => current,
                Err(error) => {
                    return Err(
                        enrich_wait_error_with_stop_reason(&target, args.output, error).await,
                    );
                }
            };
            if !started_at.is_empty() && current.started_at != started_at {
                anyhow::bail!(
                    "session restarted during wait; completion of the selected run is unknown"
                );
            }
            if started_at.is_empty() {
                started_at = current.started_at.clone();
            }
            if session_is_terminal(&current) && replay.eof && offset >= current.output_end_offset {
                match args.output {
                    OutputFormat::Json => println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &serde_json::json!({"session":current,"output":String::from_utf8_lossy(&output),"history_gap":history_gap,"eof":true})
                        )?
                    ),
                    OutputFormat::Text => {}
                }
                if current.cleanup_unknown {
                    anyhow::bail!(
                        "session cleanup remains unknown: {}",
                        current.status_message
                    );
                }
                ensure_environment_session_succeeded(&current)?;
                return Ok::<(), anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::time::timeout(timeout, future)
        .await
        .context("wait timed out; no completion confirmed")?
}

/// Formats a stopped-environment wait error with its `stop_reason` (and optional
/// JSON payload when `cw wait -o json` is used, #9014).
pub(crate) fn format_wait_stop_reason(
    environment: &crate::presentation::Environment,
    error: &anyhow::Error,
) -> Option<(String, serde_json::Value)> {
    let reason = environment
        .stop_reason
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    let label = environment
        .name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(&environment.id);
    let message = match reason {
        "budget_exceeded" => format!(
            "environment {label} stopped because it reached its spend ceiling (stop_reason: budget_exceeded); workspace disk remains intact at $0"
        ),
        "hibernate_budget" => format!(
            "environment {label} hibernated because it reached its spend ceiling (stop_reason: hibernate_budget); workspace disk remains intact at $0"
        ),
        other => format!("environment {label} stopped (stop_reason: {other}): {error}"),
    };
    let payload = serde_json::json!({
        "status": "stopped",
        "environment_id": environment.id,
        "state": environment.state,
        "stop_reason": reason,
        "hibernate_reason": environment.hibernate_reason,
        "max_cost_nano_usd": environment.max_cost_nano_usd,
        "cumulative_cost_nano_usd": environment.cumulative_cost_nano_usd,
        "error": message,
    });
    Some((message, payload))
}

async fn enrich_wait_error_with_stop_reason(
    target: &EnvironmentSessionTarget,
    output: OutputFormat,
    error: anyhow::Error,
) -> anyhow::Error {
    let EnvironmentSessionTarget::Platform {
        org_id,
        environment_id,
        client,
        ..
    } = target
    else {
        return error;
    };
    let Ok(environment) = EnvironmentClient::from_client((**client).clone())
        .get_environment(org_id, environment_id)
        .await
    else {
        return error;
    };
    if let Some((message, payload)) = format_wait_stop_reason(&environment, &error) {
        if matches!(output, OutputFormat::Json)
            && let Ok(rendered) = serde_json::to_string_pretty(&payload)
        {
            println!("{rendered}");
        }
        return anyhow::anyhow!(message);
    }
    error
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn attach_host_environment_session(
    environment: &HostEnvironment,
    session: &EnvironmentSessionView,
    offset: u64,
    mode: attach_mode::TerminalMode,
    plain: bool,
    raw_output: bool,
    filter: &mut LogsOutputFilter,
    screen: &mut SessionScreen,
    raw_mode: &mut Option<RawModeGuard>,
    mut bridge: Option<&mut OscSessionBridge>,
    lost_output: &mut u64,
) -> anyhow::Result<AttachExit> {
    use codewire_daemon_proto::daemon::v1::session_attach_message::Payload;
    let client = host_session_client(environment).await?;
    let mut attachment = client.attach(&session.session_id, offset).await?;
    let input = attachment.input_handle();
    let mode = mode.with_tty(std::io::stdin().is_terminal() && std::io::stdout().is_terminal());
    if mode.has_live_pty() && managed_session(session) {
        anyhow::bail!("use cw msg or cw steer for managed agents; cw logs reads their output");
    }
    mode.ensure_raw_mode(raw_mode)?;
    let mut decoder = AttachNavigationDecoder::from_config(plain);
    let mut stdin = crate::terminal_attach::terminal_input().await;
    let mut buf = [0u8; 4096];
    let mut cursor = offset;
    let mut stdin_open = mode.takes_terminal();
    // The session's PTY follows this terminal's size, from the start. A lost
    // resize is cosmetic, and the next input reports a closed stream.
    let mut window = crate::terminal_attach::WindowSizeWatch::new(mode.has_live_pty());
    if let Some((columns, rows)) = window.current() {
        let _ = input.resize(i32::from(columns), i32::from(rows)).await;
    }
    loop {
        tokio::select! {
            size = window.changed() => {
                if let Some((columns, rows)) = size {
                    let _ = input.resize(i32::from(columns), i32::from(rows)).await;
                }
            }
            event=attachment.next_event()=>{
                let Some(event)=event? else{return Ok(AttachExit::StreamEnded{output_offset:cursor});};
                match event.payload {
                    Some(Payload::Output(chunk))=>{
                        if raw_output {
                            if mode.takes_terminal() {
                                screen.observe(&chunk.data);
                            }
                            write_session_output(&mut std::io::stdout(), &chunk.data, true)?;
                        } else {
                            let filtered = filter.process(&chunk.data);
                            if !filtered.is_empty() {
                                write_session_output(&mut std::io::stdout(), &filtered, true)?;
                            }
                        }
                        cursor=chunk.next_offset;
                    }
                    Some(Payload::HistoryGap(gap))=>{
                        eprintln!("[cw] older output unavailable; showing retained output");
                        *lost_output += gap.retained_start_offset.saturating_sub(cursor);
                        cursor=gap.retained_start_offset;
                        *filter=LogsOutputFilter::default();
                    }
                    Some(Payload::Status(status)) if (4..=7).contains(&status.state)=>return Ok(AttachExit::Terminal),
                    Some(Payload::Status(status)) => {
                        if let Some(bridge) = bridge.as_deref_mut() {
                            bridge.update_program_status(
                                status.program_status.and_then(ProgramStatusView::from_daemon),
                            );
                        }
                    }
                    _=>{},
                }
            }
            n=stdin.read(&mut buf),if stdin_open=>{
                let n=n?;
                if n==0{stdin_open=false;continue;}
                let (action,bytes)=decoder.feed(&buf[..n]);
                match attach_mode::route_stdin(mode, false, action, bytes) {
                    attach_mode::StdinOutcome::Exit(exit) => return Ok(exit),
                    attach_mode::StdinOutcome::Continue => {}
                    attach_mode::StdinOutcome::Forward { bytes, action } => {
                        if !bytes.is_empty() {
                            client.send_input(&session.session_id, bytes).await?;
                        }
                        if let Some(action) = action {
                            input.detach().await?;
                            return Ok(action);
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn platform_environment_session_state_name(
    state: Option<codewire_client::EnvironmentSessionState>,
) -> &'static str {
    use codewire_client::EnvironmentSessionState;

    match state {
        Some(EnvironmentSessionState::Unspecified) => "Unspecified",
        Some(EnvironmentSessionState::Starting) => "Starting",
        Some(EnvironmentSessionState::Running) => "Running",
        Some(EnvironmentSessionState::Stopping) => "Stopping",
        Some(EnvironmentSessionState::Stopped) => "Stopped",
        Some(EnvironmentSessionState::Exited) => "Exited",
        Some(EnvironmentSessionState::Failed) => "Failed",
        Some(EnvironmentSessionState::Interrupted) => "Interrupted",
        None => "Unknown",
    }
}

enum SessionSelection {
    Create,
    Select(Box<EnvironmentSessionView>),
}

async fn select_environment_session(
    target: &EnvironmentSessionTarget,
    requested: Option<&str>,
) -> anyhow::Result<SessionSelection> {
    let sessions = target.list().await?;
    if let Some(requested) = requested.and_then(trimmed_str) {
        return requested_environment_session(&sessions, requested)
            .cloned()
            .map(|session| SessionSelection::Select(Box::new(session)))
            .ok_or_else(|| {
                let environment = &target.current_target().name;
                short_id::ambiguous_id_prefix(&sessions, requested, environment).unwrap_or_else(|| {
                    anyhow::anyhow!(
                        "session {requested:?} not found in {environment} (`cw ls {environment}` lists its sessions)"
                    )
                })
            });
    }
    match sessions.as_slice() {
        [] => Ok(SessionSelection::Create),
        [session] => Ok(SessionSelection::Select(Box::new(session.clone()))),
        _ => {
            let environment = target.current_target().name.clone();
            let repair = format!(
                "{environment} has {} sessions; name one: `cw attach {environment} --session SESSION` (`cw ls {environment}` lists them)",
                sessions.len()
            );
            select_session_from_picker(&environment, &sessions, "to attach to", repair)
                .await
                .map(|session| SessionSelection::Select(Box::new(session)))
        }
    }
}

pub(crate) fn requested_environment_session<'a>(
    sessions: &'a [EnvironmentSessionView],
    requested: &str,
) -> Option<&'a EnvironmentSessionView> {
    let by_id = sessions
        .iter()
        .find(|session| session.session_id == requested);
    let canonical_id = requested.strip_prefix("session-").unwrap_or(requested);
    if uuid::Uuid::parse_str(canonical_id).is_ok() {
        by_id
    } else {
        by_id
            .or_else(|| sessions.iter().find(|session| session.name == requested))
            .or_else(|| short_id::unique_id_prefix(sessions, requested))
    }
}

/// The searchable session picker on an interactive terminal. `verb` says
/// what the choice is for, as in "Choose a session to attach to".
async fn select_session_from_picker(
    environment: &str,
    sessions: &[EnvironmentSessionView],
    verb: &str,
    script_repair: String,
) -> anyhow::Result<EnvironmentSessionView> {
    use crate::output::{Capabilities, OutputMode, Picker, PickerOutcome, PickerRow, run_picker};
    // The table's columns, so the picker never shows a full session ID; the
    // ID stays searchable.
    let mut table = table::session_rows(sessions).into_iter();
    let (mut header, command) = table.next().expect("session_rows starts with its header");
    header.push(command);
    let rows = table
        .zip(sessions)
        .map(|((mut cells, command), session)| {
            let search = format!("{} {} {command}", cells[0], session.session_id);
            cells.push(command);
            PickerRow::new(cells, search)
        })
        .collect();
    let picker = Picker::new(
        format!("Choose a session {verb} in {environment}"),
        header,
        rows,
    )
    .with_no_match("No matching sessions. Backspace to clear the filter.");
    let caps = Capabilities::from_process(OutputMode::Text);
    let outcome = tokio::task::spawn_blocking(move || run_picker(picker, &caps))
        .await
        .context("ask which session")??;
    match outcome {
        PickerOutcome::Chosen(index) => Ok(sessions[index].clone()),
        PickerOutcome::Canceled => anyhow::bail!("canceled; no session chosen"),
        PickerOutcome::Unavailable => Err(anyhow::anyhow!(script_repair)),
    }
}

fn should_create_session(environment: &str) -> anyhow::Result<bool> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(false);
    }
    eprint!("{environment} has no sessions. Start a shell in it? [y/N] ");
    std::io::stderr().flush()?;
    let mut response = String::new();
    std::io::stdin().read_line(&mut response)?;
    Ok(matches!(
        response.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// A PTY session's first size: this terminal's, or a conventional 80x24 when
/// this command has none (a script that starts an agent to attach to later;
/// each attach sends its own terminal's size).
fn session_terminal_size(pty: bool) -> (u16, u16) {
    if !pty {
        return (0, 0);
    }
    terminal_attach::terminal_size()
        .ok()
        .filter(|(columns, rows)| *columns > 0 && *rows > 0)
        .unwrap_or(DEFAULT_PTY_SIZE)
}

/// Columns and rows of a PTY session started without a terminal.
const DEFAULT_PTY_SIZE: (u16, u16) = (80, 24);

fn environment_run_allocates_tty(args: &EnvironmentRunArgs) -> bool {
    environment_run_allocates_tty_for_streams(
        args,
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    )
}

pub(crate) fn environment_run_allocates_tty_for_streams(
    args: &EnvironmentRunArgs,
    stdin_is_terminal: bool,
    stdout_is_terminal: bool,
) -> bool {
    if args.no_tty || matches!(args.output, OutputFormat::Json) {
        return false;
    }
    args.tty || (stdin_is_terminal && stdout_is_terminal)
}

fn session_command_label(session: &EnvironmentSessionView) -> String {
    if managed_session(session) {
        "managed agent".into()
    } else if is_login_shell(&session.command) {
        "login shell".into()
    } else if session.command.last().map(String::as_str) == Some(DASHBOARD_SHELL) {
        "shell".into()
    } else if session.command.last().map(String::as_str) == Some(EARLIER_DASHBOARD_SHELL) {
        "bash".into()
    } else {
        session.command.join(" ")
    }
}

/// The session's recorded mode: a managed agent conversation, or a normal
/// terminal or command session.
pub(super) fn session_mode(session: &EnvironmentSessionView) -> &'static str {
    if managed_session(session) {
        "managed"
    } else {
        "normal"
    }
}

/// Session rows as JSON, each with its recorded `mode`.
pub(crate) fn sessions_json(
    sessions: &[EnvironmentSessionView],
) -> anyhow::Result<serde_json::Value> {
    sessions
        .iter()
        .map(|session| {
            let mut value = serde_json::to_value(session)?;
            if let Some(object) = value.as_object_mut() {
                object.insert("mode".into(), session_mode(session).into());
            }
            Ok(value)
        })
        .collect::<anyhow::Result<Vec<_>>>()
        .map(serde_json::Value::Array)
}

/// `cw run` and `cw shell`. `name_base` names a session that has no
/// `--name` when the command's own name would not (`shell`, not `sh`).
async fn launch_run(
    globals: &Globals,
    mut args: EnvironmentRunArgs,
    name_base: Option<&str>,
) -> anyhow::Result<()> {
    let env_overrides = parse_env_overrides(&args.env, &OsEnv)?;
    let caps = super::lifecycle_output::capabilities(args.output);
    let can_ask = run_can_ask(&args, &caps);
    let bare = check_run_request(&args, can_ask)?;
    if bare {
        // Collect the last missing launch choice before a walkthrough can
        // create an environment. Canceling the agent menu creates nothing.
        args.native_agent =
            Some(choose_native_agent("a new or existing environment", &caps).await?);
    }
    let paths = ResolvePaths::from_env(&OsEnv)?;
    let selected = if args.environment.as_deref().and_then(trimmed_str).is_none() {
        Some(config::current_target(&paths.mesh_data_dir)?)
    } else {
        None
    };
    let mut missing = selected
        .as_ref()
        .is_some_and(|selected| selected.kind == "local" && selected.target_ref == "local");
    if can_ask && let Some(selected) = &selected {
        if matches!(globals.placement, Some(EnvironmentPlacement::Platform))
            && selected.kind != "env"
            || matches!(globals.placement, Some(EnvironmentPlacement::Local))
                && selected.kind == "env"
        {
            missing = true;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if !missing && selected.kind == "local" {
            missing = !native_state_exists()?
                || native_environment(&selected.target_ref).await?.is_none();
            if missing {
                eprintln!(
                    "The selected local environment no longer exists. Choose another environment or create one."
                );
            }
        }
    }
    let mut target = if missing {
        anyhow::ensure!(can_ask, "{}", no_environment_selected());
        check_run_setup_request(&args)?;
        let (selected, organization) =
            super::launch_setup::choose_run_environment(globals, &args).await?;
        environment_session_target_from_current(
            &globals.with_org(organization),
            &paths,
            &OsEnv,
            selected,
        )
        .await?
    } else {
        resolve_environment_session_target(globals, args.environment.as_deref()).await?
    };
    if can_ask
        && !missing
        && args.environment.as_deref().and_then(trimmed_str).is_none()
        && let EnvironmentSessionTarget::Platform {
            client,
            org_id,
            environment_id,
            ..
        } = &target
    {
        let missing_cloud = match client
            .get_environment(codewire_client::GetEnvironmentRequest {
                org_id: org_id.clone(),
                environment_id: environment_id.clone(),
                ..Default::default()
            })
            .await
        {
            Ok(response) => {
                let environment = response
                    .environment
                    .as_option()
                    .context("platform returned no environment")?;
                environment.state.as_known() == Some(codewire_client::EnvironmentState::Destroyed)
            }
            Err(error) if error.code() == codewire_client::ErrorCode::NotFound => true,
            Err(error) => return Err(display_client_error(error)),
        };
        if missing_cloud {
            eprintln!(
                "The selected cloud environment no longer exists. Choose another environment or create one."
            );
            check_run_setup_request(&args)?;
            let (selected, organization) =
                super::launch_setup::choose_run_environment(globals, &args).await?;
            target = environment_session_target_from_current(
                &globals.with_org(organization),
                &paths,
                &OsEnv,
                selected,
            )
            .await?;
        }
    }
    wake_hibernated_session_target(globals, &target).await?;
    if args.agent.is_some() {
        #[cfg(unix)]
        return agents::handle_agent_run_command(globals, target, args).await;
        #[cfg(not(unix))]
        anyhow::bail!("managed conversations currently require a trusted Linux or macOS host");
    }
    let place = SessionPlace::of(&target);
    let agent = args.native_agent;
    let pty = match agent {
        // An agent's terminal UI needs a terminal even when this command's
        // own streams are not one, or when it prints JSON and detaches.
        Some(_) => !args.no_tty,
        None => environment_run_allocates_tty(&args),
    };
    let command = match agent {
        Some(agent) => std::iter::once(agent.command().to_owned())
            .chain(std::mem::take(&mut args.command))
            .collect(),
        None => std::mem::take(&mut args.command),
    };
    let sessions = match target.through_restart(|| target.list()).await {
        Ok(sessions) => sessions,
        Err(error) => return Err(stopped_environment_sessions(&target).await.unwrap_or(error)),
    };
    let mut restart = None;
    let name = match args.name.take() {
        Some(name) => {
            if let Some(existing) = sessions.iter().find(|session| session.name == name) {
                // An ended session is offered for restart at a terminal; a
                // script is told the command (owner, 2026-11-19, #5471).
                if !(can_ask && offer_restart(&place, existing, &command)?) {
                    return Err(duplicate_session_name(&place, existing));
                }
                restart = Some(existing.session_id.clone());
            }
            name
        }
        None => unique_session_name(
            name_base
                .map(str::to_owned)
                .unwrap_or_else(|| session_name_base(&command)),
            &sessions,
        ),
    };
    let parent_session_id = resolve_parent_session(&target, args.parent.as_deref()).await?;
    let working_dir = args.workdir.unwrap_or_else(|| target.default_working_dir());
    target.ensure_ready_for_run().await?;
    // A restart can begin after the list above (#4342). The launch is made
    // again only after a restart: when the gate refused it while starting, or
    // the daemon answered that it was still starting. Neither makes a session.
    let session = match &restart {
        Some(session_id) => target.restart(session_id).await?,
        None => {
            target
                .through_restart(|| {
                    target.launch(
                        command.clone(),
                        working_dir.clone(),
                        env_overrides.clone(),
                        pty,
                        name.clone(),
                        parent_session_id.clone(),
                        0,
                    )
                })
                .await?
        }
    };
    if matches!(args.output, OutputFormat::Json) {
        println!("{}", serde_json::to_string_pretty(&session)?);
        return Ok(());
    }
    let style = if args.detach {
        caps.stdout_style()
    } else {
        caps.stderr_style()
    };
    let started = match restart {
        Some(_) => place.restarted(&session, style),
        None => place.started(&session, agent, style),
    };
    if args.detach {
        println!("{} {started}", style.status(crate::output::Status::Done));
        println!(
            "{} {}",
            style.status(crate::output::Status::Next),
            place.reconnect(&session)
        );
        return Ok(());
    }
    let interactive =
        session.pty && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    eprintln!("{} {started}", style.status(crate::output::Status::Done));
    if interactive {
        eprintln!("  {}", place.detach_hint(&session, style));
    }
    let mut lost_output = 0;
    let ended = attach_environment_session(
        globals,
        target,
        session,
        AttachKind::Run,
        None,
        &mut lost_output,
    )
    .await?;
    finish_foreground_run(&place, style, interactive, lost_output, ended)
}

/// How a foreground run ends, once its attachment has.
fn finish_foreground_run(
    place: &SessionPlace,
    style: crate::output::Style,
    interactive: bool,
    lost_output: u64,
    ended: Option<EnvironmentSessionView>,
) -> anyhow::Result<()> {
    // Without a terminal the output is data, piped or saved: a gap in it
    // must not pass for the whole (#4427).
    if !interactive && lost_output > 0 {
        anyhow::bail!(lost_output_error(lost_output));
    }
    if let Some(session) = ended {
        // At a terminal the run ends with its command, as `cw shell` does,
        // with the command's own status (#6355).
        if interactive && session_is_terminal(&session) {
            eprintln!("{}", place.ended_hint(&session, style));
            if let (Some(code @ 1..), "Exited") = (session.exit_code, session.state.as_str()) {
                std::process::exit(code);
            }
        }
        ensure_environment_session_succeeded(&session)?;
    }
    Ok(())
}

/// A run's output read more slowly than the command wrote it outran what
/// its session keeps, so `lost` bytes of it never reached this client.
fn lost_output_error(lost: u64) -> String {
    format!(
        "{lost} bytes of the command's output were lost: its session keeps only its most recent output, and this connection read it more slowly than the command wrote it. For a command's complete output, use `cw exec`."
    )
}

/// Prompt only when the requested output mode and process terminals allow
/// it, and never with `--yes`, as `cw create --yes` never prompts.
pub(crate) fn run_can_ask(args: &EnvironmentRunArgs, caps: &crate::output::Capabilities) -> bool {
    !args.yes && matches!(args.output, OutputFormat::Text) && caps.interactive && caps.live
}

/// Creating a sandbox can satisfy a new session request. A parent session
/// or an agent outside the sandbox capability set requires an existing
/// target, selected through the normal explicit or saved-selection path.
fn check_run_setup_request(args: &EnvironmentRunArgs) -> anyhow::Result<()> {
    let requires_existing = args.parent.is_some()
        || args
            .agent
            .as_deref()
            .is_some_and(|agent| !matches!(agent, "codex" | "claude"));
    anyhow::ensure!(
        !requires_existing,
        "this run requires an existing supported environment; select it with --in ENV or cw use ENV before running it"
    );
    Ok(())
}

/// Refuse missing script input or an invalid session name before any lookup.
/// Returns whether the run still needs an agent choice.
pub(crate) fn check_run_request(args: &EnvironmentRunArgs, can_ask: bool) -> anyhow::Result<bool> {
    let bare = args.native_agent.is_none() && args.agent.is_none() && args.command.is_empty();
    anyhow::ensure!(
        !bare || can_ask,
        "`cw run` needs a command or an agent: `cw run --in ENV COMMAND`, `cw run claude --in ENV` or `cw run codex --in ENV`"
    );
    if let Some(name) = &args.name {
        anyhow::ensure!(
            codewire_daemon_proto::valid_session_name(name),
            "--name {name:?} is not a session name: 1 to 64 letters, digits, dots, underscores or hyphens, starting with a letter or digit"
        );
    }
    Ok(bare)
}

/// Asks whether to restart the session that already holds a `--name`, when
/// it has ended and can be: the owner's "cw run should probably ask if you
/// want a restart" (2026-11-19, #5471). Default yes. A running or stopping
/// session, a managed conversation, or one whose cleanup is unknown is never
/// offered.
fn offer_restart(
    place: &SessionPlace,
    existing: &EnvironmentSessionView,
    command: &[String],
) -> anyhow::Result<bool> {
    use std::io::{BufRead as _, Write as _};
    if !session_is_terminal(existing) || existing.cleanup_unknown || managed_session(existing) {
        return Ok(false);
    }
    let own = crate::commands::progress::terminal_text(&existing.command.join(" "));
    let differs = if existing.command.as_slice() == command {
        String::new()
    } else {
        " It runs its own command, not the one given here.".to_owned()
    };
    let mut stderr = std::io::stderr().lock();
    write!(
        stderr,
        "A session named {} already exists in {} ({}), running `{own}`.{differs} Restart it? [Y/n]: ",
        session_reference(existing),
        place.environment,
        existing.state.to_lowercase(),
    )?;
    stderr.flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "" | "y" | "Y" | "yes" | "YES"))
}

/// A session name from the command's file name: `npm` for `npm test`,
/// `session` when nothing usable remains.
pub(crate) fn session_name_base(command: &[String]) -> String {
    let program = command
        .first()
        .map(|program| program.rsplit('/').next().unwrap_or(program))
        .unwrap_or_default();
    let base: String = program
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .skip_while(|c| !c.is_ascii_alphanumeric())
        .take(48)
        .collect();
    if base.is_empty() {
        "session".to_owned()
    } else {
        base
    }
}

/// `base`, or `base-2`, `base-3`, ... : the first name no retained session
/// in the environment has.
pub(crate) fn unique_session_name(base: String, sessions: &[EnvironmentSessionView]) -> String {
    let taken = |name: &str| sessions.iter().any(|session| session.name == name);
    if !taken(&base) {
        return base;
    }
    (2..)
        .map(|index| format!("{base}-{index}"))
        .find(|name| !taken(name))
        .expect("an unused suffix exists")
}

/// Bare `cw run` on a terminal: which agent to open.
async fn choose_native_agent(
    environment: &str,
    caps: &crate::output::Capabilities,
) -> anyhow::Result<NativeAgent> {
    use crate::output::{Picker, PickerOutcome, PickerRow, run_picker};
    let rows = NativeAgent::ALL
        .iter()
        .map(|agent| {
            PickerRow::new(
                vec![agent.command().to_owned(), agent.title().to_owned()],
                format!("{} {}", agent.command(), agent.title()),
            )
        })
        .collect();
    let picker = Picker::new(
        format!("Open an agent in {environment}"),
        vec!["AGENT".to_owned(), "OPENS".to_owned()],
        rows,
    )
    .with_no_match("No matching agents. Backspace to clear the filter.");
    let caps = *caps;
    match tokio::task::spawn_blocking(move || run_picker(picker, &caps))
        .await
        .context("ask which agent to open")??
    {
        PickerOutcome::Chosen(index) => Ok(NativeAgent::ALL[index]),
        PickerOutcome::Canceled => anyhow::bail!("canceled; nothing started"),
        PickerOutcome::Unavailable => anyhow::bail!(
            "`cw run` needs a command or an agent: `cw run --in ENV COMMAND`, `cw run claude --in ENV` or `cw run codex --in ENV`"
        ),
    }
}

/// A plain `cw shell` in a local VM or on a trusted host, as on a hosted
/// environment (`tailnet_shell`): an unnamed login shell that the daemon
/// ends once no client has been attached for 10 minutes, attached with every
/// key going to it, Ctrl-B included. Returns the shell's exit status, or
/// `None` when the environment's daemon cannot end a detached session, so
/// the caller opens the `--durable` shell instead.
async fn plain_shell(
    globals: &Globals,
    target: EnvironmentSessionTarget,
) -> anyhow::Result<Option<i32>> {
    target.ensure_ready_for_run().await?;
    let grace = codewire_client::hosted_shell::SHELL_GRACE.as_secs() as u32;
    let launched = target
        .launch(
            login_shell_command(),
            target.default_working_dir(),
            login_shell_env(),
            true,
            String::new(),
            String::new(),
            grace,
        )
        .await;
    let session = match launched {
        Ok(session) => session,
        Err(error) if lacks_shell_grace(&error) => {
            eprintln!(
                "[cw] this environment's daemon keeps a shell until it exits; detach with Ctrl-B, then d"
            );
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let place = SessionPlace::of(&target);
    let mut bridge = OscSessionBridge::new(&place.environment, &session_reference(&session));
    bridge.set_session_context(
        place.placement_kind,
        &session.session_id,
        session_command_hint(&session),
    );
    // A terminal's lost history is a repaint, not lost data.
    let ended = attach_session_until_detached(
        globals,
        target,
        session,
        &mut bridge,
        AttachKind::Shell,
        None,
        &mut 0,
    )
    .await?;
    Ok(Some(match ended {
        Some(session) => session.exit_code.unwrap_or(1),
        None => 0,
    }))
}

/// Whether a launch failed only because the daemon cannot end a session
/// after its clients leave, as an older environment image's cannot.
fn lacks_shell_grace(error: &anyhow::Error) -> bool {
    format!("{error:#}")
        .contains(codewire_daemon_proto::DAEMON_CAPABILITY_SESSION_END_AFTER_DETACHED)
}

/// `cw shell --durable`: a named session that outlives the client.
async fn launch_durable_shell(
    globals: &Globals,
    environment: Option<String>,
) -> anyhow::Result<()> {
    launch_run(
        globals,
        EnvironmentRunArgs {
            org: None,
            request_id: None,
            native_agent: None,
            environment,
            name: None,
            parent: None,
            agent: None,
            model: None,
            effort: None,
            prompt: None,
            workdir: None,
            env: login_shell_env()
                .into_iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect(),
            tty: true,
            no_tty: false,
            detach: false,
            yes: false,
            output: OutputFormat::Text,
            command: login_shell_command(),
        },
        Some("shell"),
    )
    .await
}

/// The workspace user's own shell as a login shell: `$SHELL` in the
/// workspace (the user's passwd shell in a local VM), so line editing,
/// history and the user's rc files work. A bare `/bin/sh` is dash on the
/// workspace image and has none of them.
pub(crate) fn login_shell_command() -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        LOGIN_SHELL.to_string(),
    ]
}

/// The client's terminal works in the shell as it would over `ssh`: TERM
/// stays as the client sent it where the environment knows it. Where it
/// does not, the client's own entry from `TERMINFO_ENV` is compiled into
/// ~/.terminfo, as kitty's ssh kitten does, and failing that TERM falls
/// back to xterm-256color with a notice. Without `infocmp` it cannot tell,
/// and TERM is left alone.
///
/// In the workspace image, Claude Code fills the terminal, as the image's
/// own `CLAUDE_CODE_NO_FLICKER=1` makes it do (#4332), for an environment
/// whose image predates that and unless the user's Claude settings choose a
/// `"tui"`. A trusted host's shell is the user's own and is left alone.
const LOGIN_SHELL: &str = r#"t=${CW_TERMINFO-}; unset CW_TERMINFO
if [ -n "${TERM-}" ] && command -v infocmp >/dev/null 2>&1 && ! infocmp "$TERM" >/dev/null 2>&1; then
  if [ -n "$t" ] && printf %s "$t" | base64 -d 2>/dev/null | tic -x -o "$HOME/.terminfo" - >/dev/null 2>&1 && infocmp "$TERM" >/dev/null 2>&1; then :
  else echo "[cw] this environment has no terminfo for $TERM; using xterm-256color" >&2; export TERM=xterm-256color; fi
fi
if [ -z "${CLAUDE_CODE_NO_FLICKER+x}" ] && [ -d /opt/codewire/agents ] && ! grep -qs '"tui"' "$HOME/.claude/settings.json"; then export CLAUDE_CODE_NO_FLICKER=1; fi
exec "${SHELL:-/bin/sh}" -l"#;

/// Carries the client terminal's terminfo entry to `LOGIN_SHELL`.
const TERMINFO_ENV: &str = "CW_TERMINFO";

/// Shells launched by released versions of cw, shown as one in `cw ls`.
const EARLIER_LOGIN_SHELL: &str = "exec \"${SHELL:-/bin/sh}\" -l";
/// The dashboard terminal's shell (codewire-dashboard-web's
/// `terminal_sessions.rs`), which respects `$SHELL` and falls back to bash/sh.
const DASHBOARD_SHELL: &str = "if [ -n \"${SHELL:-}\" ] && [ -x \"$SHELL\" ]; then exec \"$SHELL\" -i; elif [ -x /bin/bash ]; then exec /bin/bash -i; else exec /bin/sh -i; fi";
/// The earlier dashboard terminal shell before `$SHELL` was respected, which
/// the session table names `bash`.
const EARLIER_DASHBOARD_SHELL: &str =
    "if [ -x /bin/bash ]; then exec /bin/bash -i; else exec /bin/sh -i; fi";

/// The login shell's environment: the client terminal's own terminfo entry
/// (`infocmp -x $TERM`, in base64), for an environment that lacks it. Empty
/// when this machine has no entry to send.
pub(crate) fn login_shell_env() -> BTreeMap<String, String> {
    let term = env::var("TERM").unwrap_or_default();
    if term.is_empty() || term == "dumb" {
        return BTreeMap::new();
    }
    match crate::process::command("infocmp", &[])
        .args(["-x", &term])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
    {
        Ok(entry) if entry.status.success() && !entry.stdout.is_empty() => BTreeMap::from([(
            TERMINFO_ENV.to_owned(),
            base64::engine::general_purpose::STANDARD.encode(entry.stdout),
        )]),
        _ => BTreeMap::new(),
    }
}

/// Whether a session runs the login shell, from this cw or an earlier one.
fn is_login_shell(command: &[String]) -> bool {
    matches!(command, [sh, c, script] if sh == "/bin/sh" && c == "-c"
        && (script == LOGIN_SHELL || script == EARLIER_LOGIN_SHELL))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AttachExit {
    Detached,
    PreviousSession,
    NextSession,
    PreviousEnvironment,
    NextEnvironment,
    OpenWorkspaces,
    ToggleSidebar,
    SidebarAction(switcher::SwitcherAction),
    AttentionJump,
    NewSession,
    NewEnvironment,
    Restart,
    Terminal,
    StreamEnded {
        output_offset: u64,
    },
    StreamInterrupted {
        output_offset: u64,
    },
    /// The tailnet came back while on the API; reattach over it from here.
    TailnetBack {
        output_offset: u64,
    },
}

const ATTACH_RECONNECT_LIMIT: u8 = 3;
pub(crate) const ATTACH_RECONNECT_BASE_DELAY: Duration = Duration::from_millis(250);

#[derive(Default)]
pub(crate) struct AttachmentReconnectBudget {
    last_output_offset: u64,
    consecutive_interruptions: u8,
}

impl AttachmentReconnectBudget {
    pub(crate) fn retry_delay(&mut self, output_offset: u64) -> anyhow::Result<Duration> {
        if output_offset > self.last_output_offset {
            self.consecutive_interruptions = 0;
        }
        self.last_output_offset = output_offset;
        self.consecutive_interruptions = self.consecutive_interruptions.saturating_add(1);
        if self.consecutive_interruptions > ATTACH_RECONNECT_LIMIT {
            anyhow::bail!(
                "environment session attachment was interrupted {} times without output progress",
                ATTACH_RECONNECT_LIMIT
            );
        }
        Ok(ATTACH_RECONNECT_BASE_DELAY * u32::from(self.consecutive_interruptions))
    }
}

/// Attach to a hosted environment's session over its tailnet first: direct
/// UDP, then peer relay, then DERP (#3827). The API carries it only when the
/// tailnet cannot, and the line before the session says which path it took
/// and why. `CW_SSH_TRANSPORT=tailnet` refuses the API fallback;
/// `CW_SSH_TRANSPORT=websocket` skips the tailnet.
pub(crate) async fn attach_platform_session(
    client: &codewire_client::CodewireClient,
    open: codewire_client::AttachSessionOpen,
    tailnet: &mut Option<codewire_client::tailnet_session::EnvironmentTailnet>,
    path_line: &mut super::tailnet_shell::PathLine,
) -> anyhow::Result<codewire_client::EnvironmentSessionAttachment> {
    let started = std::time::Instant::now();
    let (attachment, via) = codewire_client::hosted_shell::attach(client, open, tailnet)
        .await
        .map_err(super::tailnet_shell::display_hosted_shell_error)?;
    path_line.print_with_elapsed(&via, Some(started.elapsed()));
    Ok(attachment)
}

/// Attach over the API, once the server has answered: only then is the
/// session reached, whatever the stream says about itself (#3895).
async fn attach_over_api(
    client: &codewire_client::CodewireClient,
    open: codewire_client::AttachSessionOpen,
) -> anyhow::Result<codewire_client::EnvironmentSessionAttachment> {
    codewire_client::hosted_shell::attach_over_api(client, open)
        .await
        .map_err(display_client_error)
}

/// The line before a hosted session that says which path it took, optionally
/// followed by the connection duration (e.g. `  via direct UDP (42ms)`).
pub(crate) fn via_line_with_elapsed(
    via: &codewire_client::hosted_shell::Via,
    elapsed: Option<std::time::Duration>,
) -> String {
    let timing = elapsed
        .map(|duration| format!(" ({})", progress::format_duration(duration, true)))
        .unwrap_or_default();
    match via {
        codewire_client::hosted_shell::Via::Tailnet(report) => {
            tailnet_path_line_with_timing(report.clone(), &timing)
        }
        codewire_client::hosted_shell::Via::Api {
            tailnet_unavailable,
        } => format!("  via API{timing} · tailnet unavailable: {tailnet_unavailable}"),
    }
}

fn tailnet_path_line_with_timing(
    report: Option<codewire_client::tailnet_session::TailnetPathReport>,
    timing: &str,
) -> String {
    match report {
        Some(report) => match report.reason {
            None => format!("  via {}{timing}", report.path.label()),
            Some(reason) => format!(
                "  via {}{timing} · direct UDP unavailable: {reason}",
                report.path.label()
            ),
        },
        None => format!("  via the tailnet{timing}"),
    }
}

/// Carry the terminal into `session` until it is detached or ends. Reports
/// session status and resume metadata to the host terminal via
/// [`OscSessionBridge`]; an ended session stays reported with how it ended.
async fn attach_environment_session(
    globals: &Globals,
    target: EnvironmentSessionTarget,
    session: EnvironmentSessionView,
    kind: AttachKind,
    requested_view: Option<crate::commands::osc_bridge::ViewMode>,
    lost_output: &mut u64,
) -> anyhow::Result<Option<EnvironmentSessionView>> {
    let place = SessionPlace::of(&target);
    let mut bridge = OscSessionBridge::new(&place.environment, &session_reference(&session));
    bridge.set_session_context(
        place.placement_kind,
        &session.session_id,
        session_command_hint(&session),
    );
    let ended = attach_session_until_detached(
        globals,
        target,
        session,
        &mut bridge,
        kind,
        requested_view,
        lost_output,
    )
    .await?;
    if let Some(session) = &ended {
        let (state, message) = match (session.state.as_str(), session.exit_code) {
            ("Exited", Some(0)) => (BridgeState::Done, "exited".to_owned()),
            (_, Some(code)) => (BridgeState::Failed, format!("exited with status {code}")),
            (state, None) => (BridgeState::Failed, state.to_lowercase()),
        };
        bridge.finish(state, &message);
    }
    Ok(ended)
}

/// The count of attachments in a row that opened, ended and brought no
/// output, after one more. Output starts it over. An interrupted attachment,
/// or one that failed to open (a reattach that waited out a restart, #4342),
/// leaves it as it is: the time to keep trying bounds those.
fn drain_stall(stalled: u8, progressed: bool, interrupted: bool) -> u8 {
    match (progressed, interrupted) {
        (true, _) => 0,
        (false, true) => stalled,
        (false, false) => stalled.saturating_add(1),
    }
}

/// A hosted environment, as a reattach needs it.
struct HostedEnvironment<'a> {
    client: &'a codewire_client::CodewireClient,
    org_id: &'a str,
    environment_id: &'a str,
    name: &'a str,
}

/// An attachment to a hosted environment's session failed to open. A restart
/// is waited out, and doesn't count against the time to keep trying (#4342);
/// after a drop, a network failure is tried again. Anything else is the
/// server's answer and ends the attachment.
async fn after_failed_attach(
    hosted: &HostedEnvironment<'_>,
    pacing: &mut super::tailnet_shell::ReconnectPacing,
    error: anyhow::Error,
) -> anyhow::Result<()> {
    let ask = || restart::ask_environment(hosted.client, hosted.org_id, hosted.environment_id);
    if restart::failed_for_restart(&ask, &error).await {
        crate::terminal_attach::eprint_terminal_notice(&format!(
            "[cw] {} is restarting; waiting for it",
            hosted.name
        ));
        restart::wait_for_restart(&ask)
            .await
            .map_err(super::tailnet_shell::display_hosted_shell_error)?;
        pacing.restarted();
        return Ok(());
    }
    if pacing.reconnecting() && super::tailnet_shell::is_network_failure(&error) {
        tracing::debug!(error = %format!("{error:#}"), "reattach failed");
        return Ok(());
    }
    Err(error)
}

fn initial_active_view(
    kind: AttachKind,
    requested: Option<crate::commands::osc_bridge::ViewMode>,
) -> crate::commands::osc_bridge::ActiveView {
    use crate::commands::osc_bridge::{ActiveView, load_cli_preferences, resolve_active_view};
    if kind != AttachKind::Attach
        || kind.plain()
        || !std::io::stdin().is_terminal()
        || !std::io::stdout().is_terminal()
    {
        return ActiveView::Screen;
    }
    let prefs = load_cli_preferences();
    let (cols, rows) = crate::terminal_attach::terminal_size().unwrap_or((80, 24));
    let resolved = resolve_active_view(requested, prefs.view, cols, &|name| std::env::var_os(name));
    if resolved == ActiveView::Sidebar
        && sidebar::SidebarLayout::compute(cols, rows, prefs.clamped_sidebar_width()).is_none()
    {
        return ActiveView::Screen;
    }
    resolved
}

fn toggle_active_view(
    current: crate::commands::osc_bridge::ActiveView,
    kind: AttachKind,
) -> crate::commands::osc_bridge::ActiveView {
    use crate::commands::osc_bridge::{ActiveView, load_cli_preferences};
    if kind != AttachKind::Attach || kind.plain() {
        return ActiveView::Screen;
    }
    match current {
        ActiveView::Sidebar => ActiveView::Screen,
        ActiveView::Screen => {
            let prefs = load_cli_preferences();
            let (cols, rows) = crate::terminal_attach::terminal_size().unwrap_or((0, 0));
            if sidebar::SidebarLayout::compute(cols, rows, prefs.clamped_sidebar_width()).is_some()
            {
                ActiveView::Sidebar
            } else {
                crate::terminal_attach::eprint_terminal_notice(&format!(
                    "[cw] sidebar mode requires at least {}x{} terminal (currently {}x{})",
                    sidebar::MIN_SIDEBAR_TERMINAL_COLS,
                    sidebar::MIN_SIDEBAR_TERMINAL_ROWS,
                    cols,
                    rows
                ));
                ActiveView::Screen
            }
        }
    }
}

/// `kind` says how the attachment ends ([`AttachKind`]).
async fn attach_session_until_detached(
    globals: &Globals,
    target: EnvironmentSessionTarget,
    session: EnvironmentSessionView,
    bridge: &mut OscSessionBridge,
    kind: AttachKind,
    requested_view: Option<crate::commands::osc_bridge::ViewMode>,
    lost_output: &mut u64,
) -> anyhow::Result<Option<EnvironmentSessionView>> {
    // Both survive reconnects so keys typed during a drop are not echoed
    // locally and the program's screen stays intact until cw leaves (#5305).
    let mut raw_mode = None;
    let mut screen = SessionScreen::new(std::io::stdout().is_terminal());
    let result = tokio::select! {
        result = attach_session_loop(
            globals,
            target,
            session,
            bridge,
            kind,
            requested_view,
            &mut screen,
            &mut raw_mode,
            lost_output,
        ) => result,
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("interrupted")),
    };
    screen.release();
    drop(raw_mode);
    result
}

#[allow(clippy::too_many_arguments)]
async fn attach_session_loop(
    globals: &Globals,
    mut target: EnvironmentSessionTarget,
    mut session: EnvironmentSessionView,
    bridge: &mut OscSessionBridge,
    kind: AttachKind,
    requested_view: Option<crate::commands::osc_bridge::ViewMode>,
    screen: &mut SessionScreen,
    raw_mode: &mut Option<RawModeGuard>,
    lost_output: &mut u64,
) -> anyhow::Result<Option<EnvironmentSessionView>> {
    let mut active_view = initial_active_view(kind, requested_view);
    let mut output_offset = 0;
    let mut reconnect_budget = AttachmentReconnectBudget::default();
    let mut pacing = super::tailnet_shell::ReconnectPacing::default();
    // One tailnet connection to a hosted environment, kept for every
    // reattachment while it lives (#3827).
    let mut tailnet = None;
    let mut path_line = super::tailnet_shell::PathLine::default();
    let mut retry_after = codewire_client::hosted_shell::TAILNET_RETRY_FIRST;
    // This shell's input stream, kept across its reattachments (#3993).
    let mut input_stream = InputStream::default();
    // Attachments in a row that opened, ended and brought no output.
    let mut stalled = 0_u8;
    loop {
        // Every attachment, including one to the next session, says which
        // session the pane shows and where it runs.
        let place = SessionPlace::of(&target);
        bridge.retitle(&place.environment, &session_reference(&session));
        bridge.set_session_context(
            place.placement_kind,
            &session.session_id,
            session_command_hint(&session),
        );
        bridge.update_program_status(session.program_status.clone());
        bridge.report(BridgeState::Attached, &place.location);
        let exit = match &target {
            #[cfg(unix)]
            EnvironmentSessionTarget::Host { environment, .. } => {
                attach_host_environment_session(
                    environment,
                    &session,
                    output_offset,
                    attach_mode::TerminalMode::for_session(&session, kind),
                    kind.plain(),
                    true,
                    &mut LogsOutputFilter::default(),
                    screen,
                    raw_mode,
                    Some(bridge),
                    lost_output,
                )
                .await?
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            EnvironmentSessionTarget::NativeLocal { environment_id, .. } => {
                let client = native_environment_session_client(environment_id).await?;
                let attachment = client.attach(&session.session_id, output_offset).await?;
                let carried = if active_view == crate::commands::osc_bridge::ActiveView::Sidebar {
                    Box::pin(sidebar::carry_sidebar_attachment(
                        globals,
                        &target,
                        &mut session,
                        attachment,
                        &mut output_offset,
                        &mut input_stream,
                        kind,
                        screen,
                        raw_mode,
                        bridge,
                        std::future::pending(),
                        lost_output,
                    ))
                    .await?
                } else {
                    Box::pin(carry_platform_attachment(
                        &target,
                        &mut session,
                        attachment,
                        &mut output_offset,
                        &mut input_stream,
                        kind,
                        screen,
                        raw_mode,
                        bridge,
                        std::future::pending(),
                        lost_output,
                    ))
                    .await?
                };
                let Some(exit) = carried else {
                    continue;
                };
                exit
            }
            EnvironmentSessionTarget::Platform {
                org_id,
                environment_id,
                client,
                ..
            } => {
                match attach_platform_session(
                    client,
                    codewire_client::AttachSessionOpen {
                        org_id: org_id.clone(),
                        environment_id: environment_id.clone(),
                        session_id: session.session_id.clone(),
                        output_offset,
                        input_stream: input_stream.open().0,
                        input_offset: input_stream.open().1,
                        ..Default::default()
                    },
                    &mut tailnet,
                    &mut path_line,
                )
                .await
                {
                    Ok(attachment) => {
                        pacing.attached();
                        if tailnet.is_some() {
                            retry_after = codewire_client::hosted_shell::TAILNET_RETRY_FIRST;
                        }
                        let on_fallback = codewire_client::hosted_shell::on_api_fallback(&tailnet)?;
                        let back = async {
                            if !on_fallback {
                                return std::future::pending().await;
                            }
                            tailnet = Some(
                                codewire_client::hosted_shell::tailnet_again(
                                    client,
                                    org_id,
                                    environment_id,
                                    retry_after,
                                )
                                .await,
                            );
                        };
                        let carried =
                            if active_view == crate::commands::osc_bridge::ActiveView::Sidebar {
                                Box::pin(sidebar::carry_sidebar_attachment(
                                    globals,
                                    &target,
                                    &mut session,
                                    attachment,
                                    &mut output_offset,
                                    &mut input_stream,
                                    kind,
                                    screen,
                                    raw_mode,
                                    bridge,
                                    back,
                                    lost_output,
                                ))
                                .await?
                            } else {
                                Box::pin(carry_platform_attachment(
                                    &target,
                                    &mut session,
                                    attachment,
                                    &mut output_offset,
                                    &mut input_stream,
                                    kind,
                                    screen,
                                    raw_mode,
                                    bridge,
                                    back,
                                    lost_output,
                                ))
                                .await?
                            };
                        let Some(exit) = carried else {
                            continue;
                        };
                        exit
                    }
                    Err(error) => {
                        let environment = SessionPlace::of(&target).environment;
                        let hosted = HostedEnvironment {
                            client,
                            org_id,
                            environment_id,
                            name: &environment,
                        };
                        after_failed_attach(&hosted, &mut pacing, error).await?;
                        AttachExit::StreamInterrupted { output_offset }
                    }
                }
            }
        };
        if !exit.resumes_session() {
            screen.release();
            *raw_mode = None;
            path_line = super::tailnet_shell::PathLine::default();
        }
        match exit {
            AttachExit::Detached => {
                // The terminal is out of raw mode again: say where the
                // session went and how to come back.
                let place = SessionPlace::of(&target);
                eprintln!(
                    "Detached from {}/{}; it keeps running. Reconnect: {}",
                    place.environment,
                    session_reference(&session),
                    place.reconnect(&session)
                );
                return Ok(None);
            }
            AttachExit::Terminal => return target.get(&session.session_id).await.map(Some),
            AttachExit::StreamEnded {
                output_offset: next_offset,
            }
            | AttachExit::StreamInterrupted {
                output_offset: next_offset,
            } => {
                let interrupted = matches!(exit, AttachExit::StreamInterrupted { .. });
                if interrupted {
                    if let Some(refused) = tailnet
                        .as_ref()
                        .and_then(codewire_client::tailnet_session::EnvironmentTailnet::refusal)
                    {
                        return Err(super::tailnet_shell::display_hosted_shell_error(
                            codewire_client::hosted_shell::HostedShellError::Client(refused),
                        ));
                    }
                    tailnet = None;
                }
                stalled = drain_stall(stalled, next_offset > output_offset, interrupted);
                output_offset = next_offset;
                let refreshed = target.get_unless_unreachable(&session.session_id).await?;
                let unreachable = refreshed.is_none();
                if let Some(refreshed) = refreshed {
                    if session_is_terminal(&refreshed)
                        && attach_mode::stop_after_stream_end(
                            &refreshed,
                            kind,
                            output_offset,
                            stalled,
                        )
                    {
                        *lost_output += refreshed.output_end_offset.saturating_sub(output_offset);
                        return Ok(Some(refreshed));
                    }
                    session = refreshed;
                }
                if interrupted || unreachable {
                    bridge.report(
                        BridgeState::Reconnecting,
                        &format!("reconnecting to {}", SessionPlace::of(&target).environment),
                    );
                    let delay = if matches!(target, EnvironmentSessionTarget::Platform { .. }) {
                        pacing.lost(next_offset).ok_or_else(|| {
                            anyhow::anyhow!(
                                "the connection to the environment was lost for 10 minutes; the session keeps running. Reconnect: {}",
                                SessionPlace::of(&target).reconnect(&session)
                            )
                        })?
                    } else {
                        reconnect_budget.retry_delay(next_offset)?
                    };
                    tokio::time::sleep(delay).await;
                }
            }
            AttachExit::TailnetBack {
                output_offset: next_offset,
            } => {
                output_offset = next_offset;
                // Longer next time, if this attachment lands on the API again.
                retry_after = codewire_client::hosted_shell::next_retry(retry_after);
            }
            AttachExit::Restart => {
                let current = target.get(&session.session_id).await?;
                if !session_is_terminal(&current) {
                    let label = crate::commands::osc_bridge::load_cli_preferences()
                        .prefix
                        .label();
                    anyhow::bail!(
                        "restart ({label} r) is available only after the selected session exits"
                    );
                }
                session = target.restart(&session.session_id).await?;
                output_offset = 0;
            }
            AttachExit::PreviousSession | AttachExit::NextSession => {
                let sessions = target.list().await?;
                session = adjacent_session(
                    &sessions,
                    &session.session_id,
                    matches!(exit, AttachExit::NextSession),
                )?;
                bridge.update_other_blocked_count(program_status::count_blocked_sessions(
                    &sessions,
                    Some(&session.session_id),
                ));
                output_offset = 0;
            }
            AttachExit::PreviousEnvironment | AttachExit::NextEnvironment => {
                target = adjacent_environment_target(
                    globals,
                    target.current_target(),
                    matches!(exit, AttachExit::NextEnvironment),
                )
                .await?;
                session = select_or_create_environment_session(&target).await?;
                output_offset = 0;
            }
            AttachExit::OpenWorkspaces => {
                match Box::pin(console::handle_open_workspaces(globals, &target, &session)).await? {
                    console::SwitchOutcome::Switch {
                        target: next_target,
                        session: next_session,
                        other_blocked_count,
                    } => {
                        target = *next_target;
                        session = *next_session;
                        bridge.update_other_blocked_count(other_blocked_count);
                        output_offset = 0;
                    }
                    console::SwitchOutcome::ToggleSidebar => {
                        active_view = toggle_active_view(active_view, kind);
                        output_offset = 0;
                    }
                    console::SwitchOutcome::Stay => {}
                    console::SwitchOutcome::Exit => return Ok(None),
                }
            }
            AttachExit::ToggleSidebar => {
                active_view = toggle_active_view(active_view, kind);
                output_offset = 0;
            }
            AttachExit::SidebarAction(action) => {
                let environments = console::collect_switcher_environments(globals)
                    .await
                    .unwrap_or_default();
                match Box::pin(console::execute_switcher_action(
                    globals,
                    &environments,
                    action,
                ))
                .await?
                {
                    Some(console::SwitchOutcome::Switch {
                        target: next_target,
                        session: next_session,
                        other_blocked_count,
                    }) => {
                        target = *next_target;
                        session = *next_session;
                        bridge.update_other_blocked_count(other_blocked_count);
                        output_offset = 0;
                    }
                    Some(console::SwitchOutcome::ToggleSidebar) => {
                        active_view = toggle_active_view(active_view, kind);
                        output_offset = 0;
                    }
                    Some(console::SwitchOutcome::Exit) => return Ok(None),
                    Some(console::SwitchOutcome::Stay) | None => {
                        output_offset = 0;
                    }
                }
            }
            AttachExit::AttentionJump => {
                if let console::SwitchOutcome::Switch {
                    target: next_target,
                    session: next_session,
                    other_blocked_count,
                } = console::handle_attention_jump(globals, &target, &session).await?
                {
                    target = *next_target;
                    session = *next_session;
                    bridge.update_other_blocked_count(other_blocked_count);
                    output_offset = 0;
                }
            }
            AttachExit::NewSession => {
                if let Some(next_session) = console::handle_new_session_prompt(&target).await? {
                    session = next_session;
                    output_offset = 0;
                }
            }
            AttachExit::NewEnvironment => {
                if let Some((next_target, next_session)) =
                    Box::pin(console::handle_new_environment_flow(globals)).await?
                {
                    target = next_target;
                    session = next_session;
                    output_offset = 0;
                }
            }
        }
    }
}

pub(crate) fn ensure_environment_session_succeeded(
    session: &EnvironmentSessionView,
) -> anyhow::Result<()> {
    match session.exit_code {
        Some(0) if session.state == "Exited" && !session.cleanup_unknown => Ok(()),
        Some(0) => anyhow::bail!(
            "session is {} with cleanup_unknown={}; completion is not confirmed",
            session.state,
            session.cleanup_unknown
        ),
        Some(code) => anyhow::bail!("session exited with code {code}"),
        None => {
            let status_suffix = if session.status_message.is_empty() {
                String::new()
            } else {
                format!(": {}", session.status_message)
            };
            anyhow::bail!(
                "session reached terminal state {} without an exit code{}",
                session.state,
                status_suffix
            )
        }
    }
}

pub(super) fn write_session_output(
    stdout: &mut impl std::io::Write,
    data: &[u8],
    raw_output: bool,
) -> anyhow::Result<()> {
    if raw_output {
        stdout.write_all(data)?;
    } else {
        stdout.write_all(&strip_ansi_escapes(data))?;
    }
    stdout.flush()?;
    Ok(())
}

pub(crate) fn adjacent_session(
    sessions: &[EnvironmentSessionView],
    current_session_id: &str,
    forward: bool,
) -> anyhow::Result<EnvironmentSessionView> {
    if sessions.is_empty() {
        anyhow::bail!("no sessions in the selected environment");
    }
    let current = sessions
        .iter()
        .position(|session| session.session_id == current_session_id)
        .ok_or_else(|| anyhow::anyhow!("attached session is no longer available"))?;
    let next = if forward {
        (current + 1) % sessions.len()
    } else {
        (current + sessions.len() - 1) % sessions.len()
    };
    Ok(sessions[next].clone())
}

async fn select_or_create_environment_session(
    target: &EnvironmentSessionTarget,
) -> anyhow::Result<EnvironmentSessionView> {
    match select_environment_session(target, None).await? {
        SessionSelection::Select(session) => Ok(*session),
        SessionSelection::Create
            if should_create_session(&crate::commands::progress::terminal_text(
                &target.current_target().name,
            ))? =>
        {
            target
                .launch(
                    login_shell_command(),
                    target.default_working_dir(),
                    login_shell_env(),
                    true,
                    // Only an environment without sessions gets here.
                    "shell".to_owned(),
                    String::new(),
                    0,
                )
                .await
        }
        SessionSelection::Create => {
            let environment = &target.current_target().name;
            anyhow::bail!(
                "there are no sessions in {environment}; start one with `cw shell {environment}` or `cw run --in {environment} -- COMMAND`"
            )
        }
    }
}

async fn adjacent_environment_target(
    globals: &Globals,
    current: &config::CurrentTargetConfig,
    forward: bool,
) -> anyhow::Result<EnvironmentSessionTarget> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let targets = attachment_environment_targets(globals, &paths, &env)
        .await?
        .into_iter()
        .map(|(target, _)| target)
        .collect::<Vec<_>>();
    if targets.is_empty() {
        anyhow::bail!("no environments are available for attachment navigation");
    }
    let current_index = targets
        .iter()
        .position(|target| target.kind == current.kind && target.target_ref == current.target_ref)
        .ok_or_else(|| anyhow::anyhow!("attached environment is no longer available"))?;
    let next_index = if forward {
        (current_index + 1) % targets.len()
    } else {
        (current_index + targets.len() - 1) % targets.len()
    };
    environment_session_target_from_current(globals, &paths, &env, targets[next_index].clone())
        .await
}

fn strip_ansi_escapes(data: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(data.len());
    let mut escape = false;
    let mut csi = false;
    for byte in data {
        if escape {
            if *byte == b'[' {
                csi = true;
            } else {
                escape = false;
            }
            continue;
        }
        if csi {
            if (0x40..=0x7e).contains(byte) {
                csi = false;
                escape = false;
            }
            continue;
        }
        if *byte == 0x1b {
            escape = true;
            continue;
        }
        output.push(*byte);
    }
    output
}

/// The sessions of the environment `target` names, as `cw ls` counts them.
pub(crate) async fn list_target_sessions(
    globals: &Globals,
    target: config::CurrentTargetConfig,
) -> anyhow::Result<Vec<EnvironmentSessionView>> {
    let paths = ResolvePaths::from_env(&OsEnv)?;
    environment_session_target_from_current(globals, &paths, &OsEnv, target)
        .await?
        .list()
        .await
}

/// `cw ls ENV`: that environment's sessions with their recorded mode.
pub(crate) async fn handle_environment_sessions_list(
    globals: &Globals,
    environment: &str,
    output: OutputFormat,
) -> anyhow::Result<()> {
    let target = resolve_environment_session_target(globals, Some(environment)).await?;
    let sessions = match target.list().await {
        Ok(sessions) => sessions,
        Err(error) => match stopped_environment_sessions(&target).await {
            Some(stopped) => return Err(stopped),
            None => return Err(explain_not_running(globals, Some(environment), error).await),
        },
    };
    print_environment_sessions(&sessions, output)
}

pub(crate) async fn handle_attach_command(
    globals: &Globals,
    args: AttachArgs,
) -> anyhow::Result<()> {
    let environment = super::flat::select_environment(
        "attach",
        args.environment,
        args.in_environment,
        &args.retired_session,
    )?;
    let requested = args
        .session
        .and_then(|session| trimmed_str(&session).map(str::to_owned));
    anyhow::ensure!(
        environment.is_some() || requested.is_some(),
        "missing environment: `cw attach ENV` attaches to its session; `cw attach --session SESSION` attaches in the selected environment"
    );
    let target = resolve_environment_session_target(globals, environment.as_deref())
        .await
        .map_err(|error| match (&environment, &requested) {
            // A positional is always an environment; say how to name a
            // session instead, without looking one up.
            (Some(environment), None) => error.context(format!(
                "`cw attach {environment}` names an environment; for a session in the selected environment use `cw attach --session {environment}`"
            )),
            _ => error,
        })?;
    wake_hibernated_session_target(globals, &target).await?;
    let place = SessionPlace::of(&target);
    let session = match requested.as_deref() {
        Some(requested) => match target
            .through_restart(|| select_environment_session(&target, Some(requested)))
            .await?
        {
            SessionSelection::Select(session) => *session,
            SessionSelection::Create => anyhow::bail!("session {requested:?} not found"),
        },
        None => {
            target
                .through_restart(|| select_attach_session(&target, &place))
                .await?
        }
    };
    let caps = crate::output::Capabilities::from_process(crate::output::OutputMode::Text);
    let style = caps.stderr_style();
    eprintln!(
        "{} Attaching to {}/{} · {}",
        style.status(crate::output::Status::Next),
        place.environment,
        session_reference(&session),
        place.location
    );
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        eprintln!("  {}", place.detach_hint(&session, style));
    }
    let _ = Box::pin(attach_environment_session(
        globals,
        target,
        session,
        AttachKind::Attach,
        args.view,
        &mut 0,
    ))
    .await?;
    Ok(())
}

/// `cw attach ENV` without `--session`: its only session, named on screen;
/// a choice among several on a terminal; for a script, the `--session`
/// repair. With none, a terminal may start a shell.
async fn select_attach_session(
    target: &EnvironmentSessionTarget,
    place: &SessionPlace,
) -> anyhow::Result<EnvironmentSessionView> {
    let environment = &place.environment;
    let sessions = match target.list().await {
        Ok(sessions) => sessions,
        Err(error) => return Err(stopped_environment_sessions(target).await.unwrap_or(error)),
    };
    match sessions.as_slice() {
        [] => select_or_create_environment_session(target).await,
        [session] => {
            eprintln!(
                "{environment} has one session, {}.",
                session_reference(session)
            );
            Ok(session.clone())
        }
        _ => {
            let repair = format!(
                "{environment} has {} sessions; name one: `cw attach {environment} --session SESSION` (`cw ls {environment}` lists them)",
                sessions.len()
            );
            select_session_from_picker(environment, &sessions, "to attach to", repair).await
        }
    }
}

/// `cw logs [ENV] [--session S]` after its selectors were checked.
#[derive(Debug)]
pub(crate) struct SessionLogs {
    pub(crate) environment: Option<String>,
    pub(crate) session: Option<String>,
    pub(crate) follow: bool,
    pub(crate) tail: Option<u32>,
    pub(crate) raw: bool,
}

pub(crate) async fn handle_logs_command(
    globals: &Globals,
    args: SessionLogs,
) -> anyhow::Result<()> {
    let target = resolve_environment_session_target(globals, args.environment.as_deref()).await?;
    let session = match args.session.as_deref() {
        Some(requested) => match select_environment_session(&target, Some(requested)).await? {
            SessionSelection::Select(session) => *session,
            SessionSelection::Create => anyhow::bail!("session {requested:?} not found"),
        },
        None => select_logs_session(&target).await?,
    };
    // Freeze the initial boundary: a running writer must not keep ordinary logs
    // chasing a moving EOF. The daemon retains 4 MiB and compacts at 8 MiB;
    // allow that whole window while bounding faulty or unexpectedly large replay.
    const MAX_REPLAY_BYTES: usize = 16 * 1024 * 1024;
    const MAX_REPLAY_PAGES: usize = 128;
    let end_offset = session.output_end_offset;
    let mut output_offset = 0;
    let mut replay_bytes = 0usize;
    let mut drained = false;
    let mut tail_buffer = args.tail.map(|_| Vec::new());
    let mut filter = LogsOutputFilter::default();
    let mut stdout = std::io::stdout();
    for _ in 0..MAX_REPLAY_PAGES {
        let output = target
            .read_output(&session.session_id, output_offset)
            .await?;
        anyhow::ensure!(
            output.next_offset >= output_offset,
            "session output replay moved backwards"
        );
        if output.history_gap {
            eprintln!("[cw] older output unavailable; showing recent history");
            // A gap breaks both the previous line and its escape-code context.
            if let Some(buffer) = &mut tail_buffer {
                buffer.clear();
            }
            filter = LogsOutputFilter::default();
        }
        for chunk in output.chunks {
            replay_bytes = replay_bytes
                .checked_add(chunk.len())
                .context("session output replay size overflow")?;
            anyhow::ensure!(
                replay_bytes <= MAX_REPLAY_BYTES,
                "session output replay exceeds the bounded retained-history budget"
            );
            if let Some(buffer) = &mut tail_buffer {
                if args.tail != Some(0) {
                    buffer.extend_from_slice(&chunk);
                    let start = session_output_tail_start(buffer, args.tail);
                    buffer.drain(..start);
                }
            } else if args.raw {
                write_session_output(&mut stdout, &chunk, true)?;
            } else {
                let filtered = filter.process(&chunk);
                if !filtered.is_empty() {
                    write_session_output(&mut stdout, &filtered, true)?;
                }
            }
        }
        anyhow::ensure!(
            output.next_offset > output_offset || output_offset >= end_offset,
            "session output replay did not advance to the selected end offset {end_offset}"
        );
        output_offset = output.next_offset;
        if output_offset >= end_offset {
            drained = true;
            break;
        }
        anyhow::ensure!(
            !output.eof,
            "session output ended before the selected end offset {end_offset}"
        );
    }
    anyhow::ensure!(drained, "session output replay exceeded its page budget");
    if let Some(buffer) = tail_buffer {
        let buffer = tail_session_output(&buffer, args.tail);
        if args.raw {
            write_session_output(&mut stdout, &buffer, true)?;
        } else {
            let mut filtered = filter.process(&buffer);
            if !(args.follow && !session_is_terminal(&session)) {
                filtered.extend_from_slice(&filter.finish());
            }
            if !filtered.is_empty() {
                write_session_output(&mut stdout, &filtered, true)?;
            }
        }
    } else if !args.raw && !(args.follow && !session_is_terminal(&session)) {
        let trailing = filter.finish();
        if !trailing.is_empty() {
            write_session_output(&mut stdout, &trailing, true)?;
        }
    }
    if args.follow && !session_is_terminal(&session) {
        follow_session_output(&target, &session, output_offset, args.raw, filter).await?;
    }
    Ok(())
}

/// Without --session, an interactive call shows the only session (naming
/// it) or offers a choice; a script must name the source.
async fn select_logs_session(
    target: &EnvironmentSessionTarget,
) -> anyhow::Result<EnvironmentSessionView> {
    let environment = target.current_target().name.clone();
    anyhow::ensure!(
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
        "name the log source: `cw logs {environment} --session SESSION`, or `--setup` for setup logs"
    );
    let sessions = target.list().await?;
    match sessions.as_slice() {
        [] => anyhow::bail!(
            "there are no sessions in {environment}; its setup logs: `cw logs {environment} --setup`"
        ),
        [session] => {
            eprintln!(
                "Showing session {} in {environment}.",
                session_label(session)
            );
            Ok(session.clone())
        }
        _ => {
            let repair = format!(
                "name the log source: `cw logs {environment} --session SESSION`, or `--setup` for setup logs"
            );
            select_session_from_picker(&environment, &sessions, "to show", repair).await
        }
    }
}

pub(crate) fn tail_session_output(data: &[u8], tail: Option<u32>) -> Vec<u8> {
    data[session_output_tail_start(data, tail)..].to_vec()
}

pub(super) fn session_output_tail_start(data: &[u8], tail: Option<u32>) -> usize {
    let Some(tail) = tail else {
        return 0;
    };
    if tail == 0 {
        return data.len();
    }
    let end = data.len() - usize::from(data.last() == Some(&b'\n'));
    let mut remaining = tail;
    for index in (0..end).rev() {
        if data[index] == b'\n' {
            remaining -= 1;
            if remaining == 0 {
                return index + 1;
            }
        }
    }
    0
}

async fn follow_session_output(
    target: &EnvironmentSessionTarget,
    session: &EnvironmentSessionView,
    mut output_offset: u64,
    raw_output: bool,
    filter: LogsOutputFilter,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    let mut filter = filter;
    #[cfg(not(unix))]
    let _ = filter;
    let mut reconnect_budget = AttachmentReconnectBudget::default();
    let mut pacing = super::tailnet_shell::ReconnectPacing::default();
    let mut input_stream = InputStream::default();
    let mut lost_output = 0;
    loop {
        let exit = match target {
            #[cfg(unix)]
            EnvironmentSessionTarget::Host { environment, .. } => {
                attach_host_environment_session(
                    environment,
                    session,
                    output_offset,
                    attach_mode::TerminalMode::OutputOnly,
                    false,
                    raw_output,
                    &mut filter,
                    &mut SessionScreen::new(false),
                    &mut None,
                    None,
                    &mut lost_output,
                )
                .await?
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            EnvironmentSessionTarget::NativeLocal { environment_id, .. } => {
                let client = native_environment_session_client(environment_id).await?;
                follow_platform_attachment(
                    client.attach(&session.session_id, output_offset).await?,
                    output_offset,
                    &mut input_stream,
                    raw_output,
                    &mut lost_output,
                )
                .await?
            }
            EnvironmentSessionTarget::Platform {
                org_id,
                environment_id,
                client,
                ..
            } => {
                match attach_over_api(
                    client,
                    codewire_client::AttachSessionOpen {
                        org_id: org_id.clone(),
                        environment_id: environment_id.clone(),
                        session_id: session.session_id.clone(),
                        output_offset,
                        input_stream: input_stream.open().0,
                        input_offset: input_stream.open().1,
                        ..Default::default()
                    },
                )
                .await
                {
                    Ok(attachment) => {
                        pacing.attached();
                        follow_platform_attachment(
                            attachment,
                            output_offset,
                            &mut input_stream,
                            raw_output,
                            &mut lost_output,
                        )
                        .await?
                    }
                    Err(error) => {
                        let environment = SessionPlace::of(target).environment;
                        let hosted = HostedEnvironment {
                            client,
                            org_id,
                            environment_id,
                            name: &environment,
                        };
                        after_failed_attach(&hosted, &mut pacing, error).await?;
                        AttachExit::StreamInterrupted { output_offset }
                    }
                }
            }
        };
        match exit {
            AttachExit::Terminal => return Ok(()),
            AttachExit::StreamEnded {
                output_offset: next_offset,
            }
            | AttachExit::StreamInterrupted {
                output_offset: next_offset,
            } => {
                let interrupted = matches!(exit, AttachExit::StreamInterrupted { .. });
                output_offset = next_offset;
                let refreshed = target.get_unless_unreachable(&session.session_id).await?;
                let unreachable = refreshed.is_none();
                if refreshed.is_some_and(|refreshed| session_is_terminal(&refreshed)) {
                    return Ok(());
                }
                if interrupted || unreachable {
                    let delay = if matches!(target, EnvironmentSessionTarget::Platform { .. }) {
                        pacing.lost(next_offset).ok_or_else(|| {
                            anyhow::anyhow!(
                                "the connection to the environment was lost for 10 minutes; the session keeps running. Reconnect: {}",
                                SessionPlace::of(target).reconnect(session)
                            )
                        })?
                    } else {
                        reconnect_budget.retry_delay(next_offset)?
                    };
                    tokio::time::sleep(delay).await;
                }
            }
            _ => unreachable!("non-interactive attachment produced navigation"),
        }
    }
}

#[cfg(test)]
mod login_shell_tests {
    use super::*;

    /// Runs `LOGIN_SHELL` with TERM and the sent entry, in a home whose
    /// `.profile` reports what the login shell got. Returns that and stderr.
    #[cfg(unix)]
    fn login_shell(term: &str, entry: Option<&str>) -> (String, String) {
        let home = tempfile::tempdir().expect("home");
        std::fs::write(
            home.path().join(".profile"),
            "printf 'TERM=%s sent=%s ' \"$TERM\" \"${CW_TERMINFO-unset}\"\n\
             infocmp \"$TERM\" >/dev/null 2>&1 && echo known || echo unknown\n",
        )
        .expect("profile");
        let mut command = crate::process::command("/bin/sh", &[]);
        command
            .args(["-c", LOGIN_SHELL])
            .env_clear()
            .env("PATH", env::var("PATH").unwrap_or_default())
            .env("HOME", home.path())
            .env("SHELL", "/bin/sh")
            .env("TERM", term)
            .stdin(std::process::Stdio::null());
        if let Some(entry) = entry {
            command.env(
                TERMINFO_ENV,
                base64::engine::general_purpose::STANDARD.encode(entry),
            );
        }
        let output = command.output().expect("run the login shell");
        (
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn a_known_terminal_is_left_as_the_client_sent_it() {
        let (shell, notice) = login_shell("xterm-256color", Some("unused"));
        assert_eq!(shell, "TERM=xterm-256color sent=unset known");
        assert_eq!(notice, "");
    }

    #[test]
    fn claude_fills_the_terminal_only_in_the_workspace_image_by_default() {
        let set = "export CLAUDE_CODE_NO_FLICKER=1";
        let condition = LOGIN_SHELL
            .lines()
            .find(|line| line.contains(set))
            .expect("the login shell sets Claude's renderer");
        assert!(condition.contains(r#"[ -z "${CLAUDE_CODE_NO_FLICKER+x}" ]"#));
        assert!(condition.contains("[ -d /opt/codewire/agents ]"));
        assert!(condition.contains(r#"! grep -qs '"tui"' "$HOME/.claude/settings.json""#));
    }

    #[cfg(unix)]
    #[test]
    fn an_unknown_terminal_gets_the_clients_own_entry() {
        let entry = "cw-synthetic-term|a terminal no system ships,\n\
                     \tcols#80, lines#24, clear=\\E[H\\E[2J,\n";
        let (shell, notice) = login_shell("cw-synthetic-term", Some(entry));
        assert_eq!(shell, "TERM=cw-synthetic-term sent=unset known");
        assert_eq!(notice, "");
    }

    #[cfg(unix)]
    #[test]
    fn an_unknown_terminal_without_an_entry_falls_back_with_a_notice() {
        let (shell, notice) = login_shell("cw-synthetic-term", None);
        assert_eq!(shell, "TERM=xterm-256color sent=unset known");
        assert_eq!(
            notice,
            "[cw] this environment has no terminfo for cw-synthetic-term; using xterm-256color\n"
        );
    }

    #[test]
    fn the_login_shell_reads_the_entry_it_is_sent_and_lists_as_one() {
        assert!(LOGIN_SHELL.contains(&format!("${{{TERMINFO_ENV}-}}")));
        assert!(LOGIN_SHELL.contains(&format!("unset {TERMINFO_ENV}")));
        assert!(is_login_shell(&login_shell_command()));
        let earlier = ["/bin/sh", "-c", EARLIER_LOGIN_SHELL].map(String::from);
        assert!(is_login_shell(&earlier));
        assert!(!is_login_shell(&[
            "/bin/sh".into(),
            "-c".into(),
            "npm test".into()
        ]));
    }
}

#[cfg(test)]
mod attach_offset_tests {
    use super::*;

    fn platform_target(address: std::net::SocketAddr) -> EnvironmentSessionTarget {
        let config = codewire_client::ClientConfig::new(format!("http://{address}"))
            .expect("server URL")
            .with_unary_timeout(Duration::from_millis(200));
        let client = codewire_client::CodewireClient::with_http(
            config,
            codewire_client::StaticTokenProvider::new("synthetic-token").expect("token"),
            reqwest::Client::builder()
                .http2_prior_knowledge()
                .build()
                .expect("client"),
        )
        .expect("client");
        EnvironmentSessionTarget::Platform {
            target: config::CurrentTargetConfig::default(),
            org_id: "org".into(),
            environment_id: "env".into(),
            host: None,
            hibernated: false,
            setup: None,
            client: Box::new(client),
        }
    }

    #[tokio::test]
    async fn a_session_read_with_no_answer_does_not_end_the_attachment() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listen");
        let silent = platform_target(listener.local_addr().expect("address"));
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            std::future::pending::<()>().await;
        });
        assert!(
            silent
                .get_unless_unreachable("session")
                .await
                .expect("no answer is not a failure")
                .is_none()
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_session_read_with_no_server_does_not_end_the_attachment() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listen");
        let refused = platform_target(listener.local_addr().expect("address"));
        drop(listener);
        assert!(
            refused
                .get_unless_unreachable("session")
                .await
                .expect("no server is not a failure")
                .is_none()
        );
    }

    fn output(
        next_offset: u64,
    ) -> Result<codewire_client::AttachSessionResponse, codewire_client::ClientError> {
        Ok(codewire_client::AttachSessionResponse {
            event: Some(codewire_client::attach_session_response::Event::Output(
                Box::new(codewire_client::EnvironmentSessionOutputChunk {
                    next_offset,
                    ..Default::default()
                }),
            )),
            ..Default::default()
        })
    }

    async fn carry(
        outputs: tokio::sync::mpsc::Receiver<
            Result<codewire_client::AttachSessionResponse, codewire_client::ClientError>,
        >,
        start_offset: u64,
        tailnet_back: impl std::future::Future<Output = ()>,
    ) -> AttachExit {
        platform_attach::attach_platform_environment_session(
            codewire_client::EnvironmentSessionAttachment::from_output(outputs),
            start_offset,
            &mut InputStream::default(),
            attach_mode::TerminalMode::OutputOnly,
            AttachKind::Attach,
            false,
            &mut SessionScreen::new(false),
            &mut None,
            None,
            tailnet_back,
            &mut 0,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn output_a_history_gap_skips_is_counted_as_lost() {
        // A run read more slowly than its command wrote: the session no
        // longer keeps offsets 100..5000, so they never reach this client
        // (#4427).
        let (sender, outputs) = tokio::sync::mpsc::channel(4);
        sender.send(output(100)).await.unwrap();
        sender
            .send(Ok(codewire_client::AttachSessionResponse {
                event: Some(codewire_client::attach_session_response::Event::HistoryGap(
                    Box::new(codewire_proto::codewire::v1::EnvironmentSessionOutputGap {
                        requested_offset: 100,
                        retained_start_offset: 5000,
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }))
            .await
            .unwrap();
        sender.send(output(5100)).await.unwrap();
        drop(sender);
        let mut lost = 0;
        let exit = platform_attach::attach_platform_environment_session(
            codewire_client::EnvironmentSessionAttachment::from_output(outputs),
            0,
            &mut InputStream::default(),
            attach_mode::TerminalMode::OutputOnly,
            AttachKind::Attach,
            false,
            &mut SessionScreen::new(false),
            &mut None,
            None,
            std::future::pending(),
            &mut lost,
        )
        .await
        .unwrap();
        assert_eq!(
            exit,
            AttachExit::StreamEnded {
                output_offset: 5100
            }
        );
        assert_eq!(lost, 4900);
    }

    #[test]
    fn only_attachments_that_open_and_end_with_nothing_count_as_stalled() {
        assert_eq!(drain_stall(1, true, false), 0, "output starts it over");
        assert_eq!(drain_stall(1, true, true), 0);
        assert_eq!(drain_stall(1, false, false), 2);
        // A failed or interrupted reattach, such as one after a restart,
        // leaves an ended session's unread output to the pacing budget.
        assert_eq!(drain_stall(1, false, true), 1);
        assert_eq!(drain_stall(u8::MAX, false, false), u8::MAX);
    }

    #[test]
    fn a_run_that_lost_output_says_how_much_and_what_keeps_it_whole() {
        let message = lost_output_error(4900);
        assert!(message.starts_with("4900 bytes of the command's output were lost"));
        assert!(message.contains("`cw exec`"));
    }

    #[tokio::test]
    async fn an_attachment_that_ends_before_any_output_keeps_the_offset_it_opened_at() {
        // Reporting 0 here would replay the session's whole history to the
        // terminal on the next attachment.
        let (sender, outputs) = tokio::sync::mpsc::channel(1);
        drop(sender);
        assert_eq!(
            carry(outputs, 42, std::future::pending()).await,
            AttachExit::StreamEnded { output_offset: 42 }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_attachment_on_the_api_moves_at_its_output_offset_when_the_tailnet_is_back() {
        let (sender, outputs) = tokio::sync::mpsc::channel(1);
        sender.send(output(50)).await.unwrap();
        let back = tokio::time::sleep(Duration::from_secs(5));
        assert_eq!(
            carry(outputs, 42, back).await,
            AttachExit::TailnetBack { output_offset: 50 }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_attachment_on_the_api_moves_at_the_offset_it_opened_at() {
        let (_sender, outputs) = tokio::sync::mpsc::channel(1);
        let back = tokio::time::sleep(Duration::from_secs(5));
        assert_eq!(
            carry(outputs, 42, back).await,
            AttachExit::TailnetBack { output_offset: 42 }
        );
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod run_output_tests {
    use super::*;

    fn local_vm(name: &str) -> EnvironmentSessionTarget {
        EnvironmentSessionTarget::NativeLocal {
            target: config::CurrentTargetConfig {
                kind: "local".into(),
                target_ref: name.into(),
                name: name.into(),
            },
            environment_id: format!("{name}-id"),
            working_dir: "/workspace".into(),
            hibernated: false,
        }
    }

    fn session(name: &str, state: &str) -> EnvironmentSessionView {
        EnvironmentSessionView {
            session_id: "session-11111111-1111-4111-8111-111111111111".into(),
            name: name.into(),
            parent_session_id: String::new(),
            cleanup_unknown: false,
            started_at: String::new(),
            launch_generation: 1,
            state: state.into(),
            command: vec!["claude".into()],
            working_dir: "/workspace".into(),
            pty: true,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            status_message: String::new(),
            program_status: None,
        }
    }

    #[test]
    fn run_and_attach_name_the_session_and_the_way_back() {
        let place = SessionPlace::of(&local_vm("app"));
        let coding = session("coding", "Running");
        assert_eq!(
            place.reconnect(&coding),
            "cw --local attach app --session coding"
        );
        let plain = crate::output::Style::new(false, crate::output::Charset::Unicode);
        assert_eq!(
            place.started(&coding, Some(NativeAgent::Claude), plain),
            "Started Claude Code in app/coding · local VM"
        );
        assert_eq!(
            place.started(&coding, None, plain),
            "Started session app/coding · local VM"
        );
        assert_eq!(
            place.detach_hint(&coding, plain),
            "Detach: Ctrl-], then d · Reconnect: cw --local attach app --session coding"
        );
        // An unnamed session is named by its ID.
        assert_eq!(
            place.reconnect(&session("", "Running")),
            "cw --local attach app --session session-11111111-1111-4111-8111-111111111111"
        );
        // Names reach the terminal without control characters.
        let hostile = SessionPlace::of(&local_vm("a\x1b[2Jb"));
        assert!(!hostile.reconnect(&coding).contains('\x1b'));
    }

    /// A foreground run that ended says how, and how to read its output
    /// again or restart it (#6355).
    #[test]
    fn an_ended_run_names_its_status_its_output_and_its_restart() {
        let place = SessionPlace::of(&local_vm("app"));
        let plain = crate::output::Style::new(false, crate::output::Charset::Unicode);
        let mut ended = session("test", "Exited");
        ended.exit_code = Some(3);
        assert_eq!(
            place.ended_hint(&ended, plain),
            "Exited with status 3 · Output: cw --local logs app --session test · Restart: cw --local restart app --session test"
        );
        ended.exit_code = Some(0);
        assert!(
            place
                .ended_hint(&ended, plain)
                .starts_with("Exited · Output: ")
        );
        let failed = session("test", "Failed");
        assert!(
            place
                .ended_hint(&failed, plain)
                .starts_with("Failed · Output: ")
        );
    }

    #[test]
    fn a_pty_session_always_starts_with_a_size() {
        assert_eq!(session_terminal_size(false), (0, 0));
        // This terminal's size, or 80x24 when the command has none.
        let (columns, rows) = session_terminal_size(true);
        assert!(columns > 0 && rows > 0);
        assert_eq!(DEFAULT_PTY_SIZE, (80, 24));
    }

    #[test]
    fn a_taken_name_is_refused_with_the_way_to_reach_that_session() {
        let place = SessionPlace::of(&local_vm("app"));
        assert_eq!(
            duplicate_session_name(&place, &session("coding", "Running")).to_string(),
            "a session named coding already exists in app (running); `--name` never reuses one: attach with `cw --local attach app --session coding`, or choose another --name"
        );
        assert_eq!(
            duplicate_session_name(&place, &session("coding", "Exited")).to_string(),
            "a session named coding already exists in app (exited); `--name` never reuses one: restart it with `cw --local restart app --session coding`, or choose another --name"
        );
        let mut unknown = session("coding", "Interrupted");
        unknown.cleanup_unknown = true;
        assert_eq!(
            duplicate_session_name(&place, &unknown).to_string(),
            "session coding's processes may still be running, because their end could not be confirmed, so it is not restarted; `cw --local stop app` then `cw --local start app` ends them, and then `cw --local restart app --session coding` starts it again"
        );
        assert!(
            !duplicate_session_name(&place, &unknown)
                .to_string()
                .contains("fenced")
        );
    }
}
