//! Session name completion for `--session` on `attach`, `msg`, `logs`,
//! `steer`, `interrupt`, `stop`, `restart`, `send`, `wait`, `inbox` and
//! `--parent` on `run` (journey `complete-sessions`).
//!
//! Security and latency invariants:
//! - Never starts a local supervisor or VM (`connect_running` only).
//! - Bounds both local daemon and cloud requests at 400 ms.
//! - Offers session name, or the short ID `--session` accepts when unnamed.
//! - Candidate descriptions include ONLY the program name (first word of
//!   command, basename only — never arguments), state, and relative start time.

use std::ffi::OsStr;
use std::time::{SystemTime, UNIX_EPOCH};

use clap_complete::CompletionCandidate;
use codewire_client::{EnvironmentSession, EnvironmentSessionState};

use super::cache;
use super::cloud;
use crate::config::{OsEnv, ResolvePaths, selection};

/// Subcommands whose first non-flag positional after the subcommand names `ENV`.
const ENV_POSITIONAL_COMMANDS: &[&str] = &[
    "attach",
    "msg",
    "logs",
    "steer",
    "interrupt",
    "stop",
    "restart",
    "send",
    "wait",
    "inbox",
    "report",
];

/// Flags on session commands that take a separate following value token.
const VALUE_FLAGS: &[&str] = &[
    "-s",
    "--server",
    "--member",
    "--org",
    "--in",
    "--session",
    "-o",
    "--output",
    "--tail",
    "--timeout",
    "--message",
    "--reply-to",
    "--turn-id",
    "--request-id",
    "--status",
    "--meta",
    "--from",
    "--ack",
    "--limit",
    "--expected-launch-generation",
    "--cleanup-request-id",
    "--key",
    "--name",
    "--parent",
    "--agent",
    "--model",
    "--effort",
    "--prompt",
    "-w",
    "--workdir",
    "--dir",
    "-e",
    "--env",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TargetPlacement {
    Local,
    Cloud,
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TargetEnvironment {
    pub(super) name_or_id: String,
    pub(super) placement: TargetPlacement,
}

/// Resolves the environment whose sessions should be completed from the words
/// before the cursor, falling back to `saved` (the current environment from
/// `cw use`) when no `ENV` or `--in` is on the line.
pub(super) fn resolve_target_environment(
    words: &[String],
    saved: Option<&selection::EnvironmentSelection>,
) -> Option<TargetEnvironment> {
    let local_flag = words.iter().any(|word| word == "--local");
    let cloud_flag = words.iter().any(|word| word == "--cloud");
    let explicit_placement = match (local_flag, cloud_flag) {
        (true, false) => TargetPlacement::Local,
        (false, true) => TargetPlacement::Cloud,
        _ => TargetPlacement::Any,
    };

    if let Some(in_env) = cloud::flag_value(words, "--in", None) {
        return Some(TargetEnvironment {
            name_or_id: in_env.to_owned(),
            placement: explicit_placement,
        });
    }

    if let Some(positional) = positional_environment_from_words(words) {
        return Some(TargetEnvironment {
            name_or_id: positional.to_owned(),
            placement: explicit_placement,
        });
    }

    let current = saved?;
    let saved_placement = match current.location {
        selection::SelectionLocation::Local => TargetPlacement::Local,
        selection::SelectionLocation::Cloud => TargetPlacement::Cloud,
        selection::SelectionLocation::Host => return None,
    };
    if explicit_placement != TargetPlacement::Any && explicit_placement != saved_placement {
        return None;
    }
    Some(TargetEnvironment {
        name_or_id: current.id.clone(),
        placement: saved_placement,
    })
}

fn positional_environment_from_words(words: &[String]) -> Option<&str> {
    let mut index = 0;
    let mut subcommand: Option<&str> = None;
    while index < words.len() {
        let word = words[index].as_str();
        if word == "--" {
            break;
        }
        if word.starts_with('-') {
            if !word.contains('=') && VALUE_FLAGS.contains(&word) {
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if subcommand.is_none() {
            subcommand = Some(word);
            index += 1;
            continue;
        }
        if subcommand.is_some_and(|cmd| ENV_POSITIONAL_COMMANDS.contains(&cmd)) {
            return Some(word);
        }
        return None;
    }
    None
}

/// A session's completion value and safe description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FormattedSession {
    pub(super) value: String,
    pub(super) help: String,
}

/// Formats sessions into completion values and descriptions:
/// - Named sessions offer their name (if shell-safe); unnamed sessions offer
///   their unique short ID (at least 8 hex characters, as `--session` accepts).
/// - Description contains ONLY the first word's program basename (never any
///   command arguments), state, and relative start time.
pub(super) fn format_sessions(
    sessions: &[EnvironmentSession],
    now_unix: u64,
) -> Vec<FormattedSession> {
    let mut out = Vec::with_capacity(sessions.len());
    for session in sessions {
        let raw_value = if !session.name.is_empty() {
            session.name.clone()
        } else {
            unique_short_id(sessions, &session.session_id)
        };
        let Some(value) = cache::offerable(std::iter::once(raw_value))
            .into_iter()
            .next()
        else {
            continue;
        };
        if out
            .iter()
            .any(|entry: &FormattedSession| entry.value == value)
        {
            continue;
        }
        let help = describe_session(session, now_unix);
        out.push(FormattedSession { value, help });
    }
    out
}

fn strip_session_prefix(session_id: &str) -> &str {
    session_id.strip_prefix("session-").unwrap_or(session_id)
}

fn unique_short_id(sessions: &[EnvironmentSession], session_id: &str) -> String {
    let bare = strip_session_prefix(session_id);
    if bare.len() <= 8 {
        return bare.to_owned();
    }
    for len in 8..=bare.len() {
        let Some(prefix) = bare.get(..len) else {
            break;
        };
        let collisions = sessions
            .iter()
            .filter(|other| {
                strip_session_prefix(&other.session_id)
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            })
            .count();
        if collisions <= 1 {
            return prefix.to_owned();
        }
    }
    bare.to_owned()
}

fn describe_session(session: &EnvironmentSession, now_unix: u64) -> String {
    let mut parts = Vec::with_capacity(3);
    if let Some(program) = safe_program_name(&session.command) {
        parts.push(program);
    }
    parts.push(session_state_label(session.state.as_known()).to_owned());
    if let Some(started) = session.started_at.as_option()
        && let Ok(started_unix) = u64::try_from(started.seconds)
        && started_unix > 0
    {
        parts.push(relative_age(now_unix.saturating_sub(started_unix)));
    }
    parts.join(" · ")
}

/// Extracts ONLY the program basename from `command[0]`. Never reads `command[1..]`
/// (except checking the fixed internal marker `_agent-driver` on `cw`) so command
/// arguments, flags, prompts, or inline secrets can never leak into descriptions.
fn safe_program_name(command: &[String]) -> Option<String> {
    let first = command.first()?.trim();
    if first.is_empty() {
        return None;
    }
    let basename = first.rsplit('/').next().unwrap_or(first);
    if basename == "cw" && command.get(1).map(String::as_str) == Some("_agent-driver") {
        return Some("managed agent".to_owned());
    }
    let clean: String = basename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(32)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

fn session_state_label(state: Option<EnvironmentSessionState>) -> &'static str {
    match state {
        Some(EnvironmentSessionState::Starting) => "starting",
        Some(EnvironmentSessionState::Running) => "running",
        Some(EnvironmentSessionState::Stopping) => "stopping",
        Some(EnvironmentSessionState::Stopped) => "stopped",
        Some(EnvironmentSessionState::Exited) => "exited",
        Some(EnvironmentSessionState::Interrupted) => "interrupted",
        Some(EnvironmentSessionState::Failed) => "failed",
        Some(EnvironmentSessionState::Unspecified) | None => "unknown",
    }
}

fn relative_age(seconds: u64) -> String {
    if seconds < 60 {
        "just now".to_owned()
    } else if seconds < 3_600 {
        format!("{}m ago", seconds / 60)
    } else if seconds < 86_400 {
        format!("{}h ago", seconds / 3_600)
    } else {
        format!("{}d ago", seconds / 86_400)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn local_sessions_for(target: &str) -> Option<Vec<EnvironmentSession>> {
    let paths = ResolvePaths::from_env(&OsEnv).ok()?;
    let root = crate::commands::dev_store::state_root(&paths.mesh_data_dir).ok()?;
    let index = codewire_local_vmm::supervisor::read_environment_index(&root)
        .ok()
        .flatten()?;
    let id_only = uuid::Uuid::parse_str(target).is_ok();
    let matched = index
        .into_iter()
        .find(|env| env.id == target || (!id_only && env.name == target))?;
    let config = crate::commands::native_runtime_config().ok()?;
    let environment_id = matched.id;
    // Connect-only inside the 400 ms bound: never starts a stopped supervisor
    // or VM, and a wedged supervisor returns nothing after 400 ms.
    let sessions = cloud::run_bounded(async {
        let client = codewire_local_vmm::public_client::NativePublicSessionClient::connect_running(
            &config,
            &environment_id,
        )
        .await
        .ok()?;
        client.list().await.ok()
    })
    .unwrap_or_default();
    Some(sessions)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn local_sessions_for(_target: &str) -> Option<Vec<EnvironmentSession>> {
    None
}

fn saved_selection_for_completion(
    words: &[String],
    paths: &ResolvePaths,
    env: &impl crate::config::Env,
) -> Option<selection::EnvironmentSelection> {
    let selected = selection::load(&paths.mesh_data_dir).ok().flatten()?;
    if selected.location == selection::SelectionLocation::Cloud
        && let Some(selected_server) = selected
            .server_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let explicit = cloud::Overrides::from_words(words)
            .server
            .map(str::to_owned);
        let target_server = crate::config::resolve_platform_server_url(explicit, paths, env)?;
        if !crate::config::same_server_url(selected_server, &target_server) {
            return None;
        }
    }
    Some(selected)
}

pub(crate) fn sessions(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let words = super::words_before_cursor();
    let saved = ResolvePaths::from_env(&OsEnv)
        .ok()
        .and_then(|paths| saved_selection_for_completion(&words, &paths, &OsEnv));
    let Some(target) = resolve_target_environment(&words, saved.as_ref()) else {
        return Vec::new();
    };

    let raw_sessions = match target.placement {
        TargetPlacement::Local => local_sessions_for(&target.name_or_id).unwrap_or_default(),
        TargetPlacement::Cloud => cloud::sessions_for_environment(&words, &target.name_or_id),
        TargetPlacement::Any => match local_sessions_for(&target.name_or_id) {
            Some(local) => local,
            None => cloud::sessions_for_environment(&words, &target.name_or_id),
        },
    };

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_sessions(&raw_sessions, now_unix)
        .into_iter()
        .filter(|entry| entry.value.starts_with(prefix))
        .map(|entry| CompletionCandidate::new(entry.value).help(Some(entry.help.into())))
        .collect()
}

#[cfg(test)]
mod tests;
