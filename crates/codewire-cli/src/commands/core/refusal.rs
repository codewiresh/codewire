//! An environment that refuses a session because it isn't running (#4689).
//! The cloud answers "environment must be running" whatever the state
//! (orchestration's `session_state_refusal`, and the coordinator); it is
//! typed once here, from `display_client_error`. A local VM's supervisor
//! answers `failed_precondition` with its own words. A command that hits
//! either asks the environment's state once, then says what that state
//! means, in one wording for both placements ([`state_error`]).

use codewire_client::{ClientError, EnvironmentState, ErrorCode};

use crate::commands::lifecycle_output::Address;
use crate::output::VmLocation;

/// The server's refusal of a session in an environment that isn't running.
#[derive(Debug, thiserror::Error)]
#[error("the environment isn't running")]
pub(crate) struct EnvironmentNotRunning;

const NOT_RUNNING: &str = "environment must be running";

/// The coordinator's mid-session recheck refusal (`codewire-coordinator`,
/// `connect.rs`). The coordinator collapses any non-5xx refusal from
/// `client_environment_access` — including `environment must be running` when a
/// running Sandbox stops or hibernates under an open tailnet shell — into this
/// message (#6927).
const ACCESS_REVOKED: &str = "environment access revoked";

/// The local supervisor's public API refusal of a session in a VM that
/// isn't running (`codewire-local-vmm`, `public_api/status.rs`).
const LOCAL_NOT_RUNNING: &str = "local environment is not in the required state";

/// A client error as the CLI keeps it: the refusal typed, anything else as
/// it is.
pub(crate) fn typed(error: ClientError) -> anyhow::Error {
    let refused = matches!(
        error.code(),
        ErrorCode::InvalidArgument | ErrorCode::FailedPrecondition
    ) && error.message() == NOT_RUNNING;
    if refused {
        EnvironmentNotRunning.into()
    } else {
        error.into()
    }
}

/// Whether `error` is, or wraps, the refusal.
pub(crate) fn is_refusal(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<EnvironmentNotRunning>())
}

/// Whether `error` is, or wraps, the coordinator's mid-session
/// `environment access revoked` refusal. Callers look up the environment's
/// state so a stop or hibernate explains itself, while a failed lookup or a
/// still-running environment keeps the original access-revoked error.
pub(crate) fn is_access_revoked(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        if let Some(error) = cause.downcast_ref::<ClientError>() {
            return error.code() == ErrorCode::PermissionDenied
                && error.message() == ACCESS_REVOKED;
        }
        if let Some(error) = cause.downcast_ref::<connectrpc::ConnectError>() {
            return error.code == ErrorCode::PermissionDenied
                && error.message.as_deref() == Some(ACCESS_REVOKED);
        }
        false
    })
}

/// Whether `error` is, or wraps, a local VM's refusal of a session because
/// it isn't running.
pub(crate) fn is_local_refusal(error: &anyhow::Error) -> bool {
    let refused = |code: ErrorCode, message: &str| {
        code == ErrorCode::FailedPrecondition && message == LOCAL_NOT_RUNNING
    };
    error.chain().any(|cause| {
        if let Some(error) = cause.downcast_ref::<ClientError>() {
            return refused(error.code(), error.message());
        }
        if let Some(error) = cause.downcast_ref::<connectrpc::ConnectError>() {
            return refused(error.code, error.message.as_deref().unwrap_or_default());
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(error) =
            cause.downcast_ref::<codewire_local_vmm::public_client::NativePublicClientError>()
        {
            use codewire_local_vmm::public_client::NativePublicClientError as Native;
            return match error {
                Native::Rpc(error) => {
                    refused(error.code, error.message.as_deref().unwrap_or_default())
                }
                Native::Client(error) => refused(error.code(), error.message()),
                _ => false,
            };
        }
        false
    })
}

/// A local VM's state as [`state_error`] reads it. An orphaned VM has lost
/// its runtime, so it reads as failed.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn local_state(state: i32) -> Option<EnvironmentState> {
    use codewire_local_vmm::control::v1::EnvironmentState as Local;
    Some(match Local::try_from(state).ok()? {
        Local::Running => EnvironmentState::Running,
        Local::Stopped => EnvironmentState::Stopped,
        Local::Starting => EnvironmentState::Starting,
        Local::Error | Local::Orphaned => EnvironmentState::Error,
        Local::Unspecified => return None,
    })
}

/// Why an environment is hibernating or hibernated (#6647, #6927).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HibernateReason {
    User,
    Idle { idle_seconds: i32 },
    Maintenance,
    Budget,
}

impl HibernateReason {
    fn from_hibernated(reason: &str, idle_seconds: i32) -> Self {
        match reason {
            "idle" => Self::Idle { idle_seconds },
            "maintenance" => Self::Maintenance,
            "budget" => Self::Budget,
            _ => Self::User,
        }
    }

    fn from_stop_reason(stop_reason: &str, hibernate_reason: &str) -> Self {
        match stop_reason {
            "hibernate_idle" => Self::Idle { idle_seconds: 0 },
            "hibernate_maintenance" => Self::Maintenance,
            "hibernate_budget" => Self::Budget,
            "hibernate_user" => Self::User,
            _ => Self::from_hibernated(hibernate_reason, 0),
        }
    }
}

/// Extra stop or hibernate context carried alongside [`EnvironmentState`] for
/// [`state_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum StateDetail {
    /// Ordinary stop or non-stop state.
    #[default]
    None,
    /// Stopped itself after being idle for this many seconds (#3384).
    IdleStop(i32),
    /// Stopped because cumulative spend reached its configured spend ceiling (#9014).
    BudgetExceeded,
    /// Currently transitioning into hibernate (`stop_reason` is a hibernate
    /// reason, or `hibernated_at` was just written before `state` flipped to
    /// `stopped`; #6927, #7010).
    Hibernating(HibernateReason),
    /// Stopped and hibernated (`hibernated_at` is set; #6647).
    Hibernated(HibernateReason),
}

/// Whether `stop_reason` belongs to a hibernate transition rather than an
/// ordinary stop (#6647, #6927).
pub(crate) fn is_hibernate_stop_reason(reason: &str) -> bool {
    matches!(
        reason,
        "hibernate_user" | "hibernate_idle" | "hibernate_maintenance" | "hibernate_budget"
    )
}

/// Extracts stop/hibernate detail from a Connect `Environment` response.
pub(crate) fn detail_from_proto(environment: &codewire_client::Environment) -> StateDetail {
    let state = environment.state.as_known();
    let desired_stopped =
        environment.desired_state.as_known() == Some(codewire_client::DesiredState::Stopped);
    let hibernated = environment.hibernated_at.as_option().is_some();
    if state == Some(EnvironmentState::Stopped) {
        if hibernated {
            return StateDetail::Hibernated(HibernateReason::from_hibernated(
                &environment.hibernate_reason,
                environment.idle_hibernate_seconds,
            ));
        }
        if environment.stop_reason == "idle" {
            return StateDetail::IdleStop(environment.idle_stop_seconds);
        }
        if environment.stop_reason == "budget_exceeded" {
            return StateDetail::BudgetExceeded;
        }
        return StateDetail::None;
    }
    let stopping_like = state == Some(EnvironmentState::Stopping)
        || (state == Some(EnvironmentState::Running) && desired_stopped);
    if stopping_like && (is_hibernate_stop_reason(&environment.stop_reason) || hibernated) {
        return StateDetail::Hibernating(HibernateReason::from_stop_reason(
            &environment.stop_reason,
            &environment.hibernate_reason,
        ));
    }
    if stopping_like && environment.stop_reason == "budget_exceeded" {
        return StateDetail::BudgetExceeded;
    }
    StateDetail::None
}

/// Extracts stop/hibernate detail from a CLI presentation [`crate::presentation::Environment`].
pub(crate) fn detail_from_environment(
    environment: &crate::presentation::Environment,
) -> StateDetail {
    let stop_reason = environment.stop_reason.as_deref().unwrap_or_default();
    let hibernate_reason = environment.hibernate_reason.as_deref().unwrap_or_default();
    if environment.hibernated() {
        return StateDetail::Hibernated(HibernateReason::from_hibernated(
            hibernate_reason,
            environment.idle_hibernate_seconds,
        ));
    }
    if environment.state == "stopped" {
        if stop_reason == "idle" {
            return StateDetail::IdleStop(environment.idle_stop_seconds);
        }
        if stop_reason == "budget_exceeded" {
            return StateDetail::BudgetExceeded;
        }
        return StateDetail::None;
    }
    let stopping_like = environment.state == "stopping"
        || (environment.state == "running" && environment.desired_state == "stopped");
    if stopping_like
        && (is_hibernate_stop_reason(stop_reason) || environment.hibernated_at.is_some())
    {
        return StateDetail::Hibernating(HibernateReason::from_stop_reason(
            stop_reason,
            hibernate_reason,
        ));
    }
    if stopping_like && stop_reason == "budget_exceeded" {
        return StateDetail::BudgetExceeded;
    }
    StateDetail::None
}

/// Extracts stop/hibernate detail from a local VMM `Environment`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn detail_from_local(
    environment: &codewire_local_vmm::control::v1::Environment,
) -> StateDetail {
    if local_state(environment.state) == Some(EnvironmentState::Stopped)
        && environment.hibernated_at_unix_ms > 0
    {
        let idle_seconds = i32::try_from(environment.idle_hibernate_seconds).unwrap_or(0);
        return StateDetail::Hibernated(HibernateReason::from_hibernated(
            &environment.hibernate_reason,
            idle_seconds,
        ));
    }
    StateDetail::None
}

/// `error`, or, when a local VM refused it because it isn't running, what
/// its `state` means and what to do, in [`state_error`]'s words. `state` is
/// `None` when it couldn't be read.
pub(crate) fn explain_local(
    error: anyhow::Error,
    name: &str,
    state: Option<EnvironmentState>,
    detail: StateDetail,
) -> anyhow::Error {
    if !is_local_refusal(&error) {
        return error;
    }
    state_error(VmLocation::Local, name, state, detail).unwrap_or(error)
}

fn hibernating_message(environment: &str, name: &str, reason: HibernateReason) -> String {
    match reason {
        HibernateReason::Idle { .. } => {
            format!(
                "{environment} {name} is hibernating after being idle; restore it once it has hibernated"
            )
        }
        HibernateReason::Maintenance => {
            format!(
                "{environment} {name} is hibernating for maintenance; restore it once maintenance finishes"
            )
        }
        HibernateReason::Budget => {
            format!(
                "{environment} {name} is hibernating after reaching its spend ceiling (budget_exceeded); workspace disk remains intact at $0"
            )
        }
        HibernateReason::User => {
            format!("{environment} {name} is hibernating; restore it once it has hibernated")
        }
    }
}

fn hibernated_message(environment: &str, name: &str, reason: HibernateReason) -> String {
    match reason {
        HibernateReason::Idle { idle_seconds } if idle_seconds > 0 => format!(
            "{environment} {name} is hibernated after {} idle; processes and files are saved",
            codewire_project::idle_stop_words(idle_seconds)
        ),
        HibernateReason::Idle { .. } => {
            format!(
                "{environment} {name} is hibernated after being idle; processes and files are saved"
            )
        }
        HibernateReason::Maintenance => {
            format!(
                "{environment} {name} is hibernated for maintenance; processes and files are saved"
            )
        }
        HibernateReason::Budget => {
            format!(
                "{environment} {name} is hibernated after reaching its spend ceiling (budget_exceeded); processes and files are saved at $0"
            )
        }
        HibernateReason::User => {
            format!("{environment} {name} is hibernated; processes and files are saved")
        }
    }
}

/// What to say when a command couldn't reach environment `name` at
/// `location` in `state`: `None` when it is running (unless hibernating), so
/// the command's own error stands; with no state, that it isn't running and
/// where to look. `detail` carries idle-stop or hibernate context (#3384,
/// #6647, #6927). The command that helps is the error's next step, printed on
/// its own `→` line. Both placements say it in these words.
pub(crate) fn state_error(
    location: impl Into<Address>,
    name: &str,
    state: Option<EnvironmentState>,
    detail: StateDetail,
) -> Option<anyhow::Error> {
    let address = location.into();
    let start = address.command("start", name);
    let info = address.command("info", name);
    let environment = match address {
        Address::Placement(VmLocation::Local) => "local environment",
        Address::Placement(VmLocation::Cloud) => "cloud environment",
        Address::OnHost => "environment",
    };
    let (message, step) = match (state, detail) {
        (
            Some(EnvironmentState::Running | EnvironmentState::Stopping),
            StateDetail::Hibernating(reason),
        ) => (hibernating_message(environment, name, reason), start),
        (Some(EnvironmentState::Running), _) => return None,
        (Some(EnvironmentState::Stopped), StateDetail::Hibernated(reason)) => {
            (hibernated_message(environment, name, reason), start)
        }
        (Some(EnvironmentState::Stopped), StateDetail::IdleStop(seconds)) => (
            format!(
                "{environment} {name}: {}",
                codewire_project::idle_stop_reason(seconds)
            ),
            start,
        ),
        (Some(EnvironmentState::Stopped), StateDetail::BudgetExceeded) => (
            format!(
                "{environment} {name} stopped because it reached its spend ceiling (budget_exceeded); workspace disk remains intact at $0"
            ),
            info,
        ),
        (Some(EnvironmentState::Stopped), _) => (format!("{environment} {name} is stopped"), start),
        (Some(EnvironmentState::Stopping), StateDetail::BudgetExceeded) => (
            format!(
                "{environment} {name} is stopping because it reached its spend ceiling (budget_exceeded); workspace disk remains intact at $0"
            ),
            info,
        ),
        (Some(EnvironmentState::Stopping), _) => (
            format!("{environment} {name} is stopping; start it once it has stopped"),
            info,
        ),
        (
            Some(
                EnvironmentState::Pending
                | EnvironmentState::PendingBuild
                | EnvironmentState::Building
                | EnvironmentState::PullingSnapshot
                | EnvironmentState::Creating
                | EnvironmentState::Starting
                | EnvironmentState::Restoring
                | EnvironmentState::Resizing,
            ),
            _,
        ) => (
            format!("{environment} {name} is still starting; try again once it is running"),
            info,
        ),
        (Some(EnvironmentState::BuildFailed | EnvironmentState::Error), _) => {
            (format!("{environment} {name} failed"), info)
        }
        (Some(EnvironmentState::Destroying | EnvironmentState::Destroyed), _) => {
            return Some(anyhow::anyhow!("the {environment} {name} is being removed"));
        }
        _ => (format!("{environment} {name} isn't running"), info),
    };
    Some(crate::error_report::with_next_step(
        anyhow::anyhow!(message),
        step,
    ))
}

/// The coordinator's own answer, when reaching an environment's tailnet failed
/// because the coordinator refused this client rather than because the way
/// there broke: the refusal as the API's errors are shown, without the
/// transport steps it surfaced through. `None` for any other failure, which a
/// retry may fix and which keeps its chain.
pub(crate) fn coordinator_answer(error: &anyhow::Error) -> Option<anyhow::Error> {
    let refused = error.chain().find_map(|cause| {
        match cause.downcast_ref::<codewire_client::CoordinatorError>() {
            Some(codewire_client::CoordinatorError::Connect(refused)) => Some(refused),
            _ => None,
        }
    })?;
    matches!(
        refused.code,
        ErrorCode::PermissionDenied
            | ErrorCode::Unauthenticated
            | ErrorCode::FailedPrecondition
            | ErrorCode::NotFound
            | ErrorCode::InvalidArgument
    )
    .then(|| crate::environment_client::display_client_error(refused.clone().into()))
}

/// What a lookup found of a platform environment: its name, state, stop or
/// hibernate detail, and the host it runs on.
pub(crate) type Found<'a> = (
    &'a str,
    Option<EnvironmentState>,
    StateDetail,
    Option<&'a str>,
);

/// `error` from reaching a platform environment, explained by what the lookup
/// `found` (its name, state, stop/hibernate detail and host), or `None` when
/// the lookup failed. A running environment (unless hibernating) keeps `error`.
/// A failed lookup keeps it too, unless the server had refused it as not
/// running; then `fallback` names it.
pub(crate) fn explain(
    error: anyhow::Error,
    fallback: &str,
    found: Option<Found<'_>>,
) -> anyhow::Error {
    let (name, state, detail, host) = match found {
        Some(found) => found,
        None if is_refusal(&error) => (fallback, None, StateDetail::None, None),
        None => return error,
    };
    state_error(
        Address::platform(host),
        &crate::commands::progress::terminal_text(name),
        state,
        detail,
    )
    .unwrap_or(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error_report::NextStep;

    /// What an error says, and the next step it carries.
    fn said(error: &anyhow::Error) -> (String, Option<String>) {
        let step = error.downcast_ref::<NextStep>().map(ToString::to_string);
        (error.root_cause().to_string(), step)
    }

    fn says(message: &str, step: Option<&str>) -> (String, Option<String>) {
        (message.to_owned(), step.map(str::to_owned))
    }

    #[test]
    fn the_refusal_is_typed_and_nothing_else_is() {
        let refused = typed(ClientError::new(ErrorCode::InvalidArgument, NOT_RUNNING));
        assert!(is_refusal(&refused));
        assert!(
            is_refusal(&refused.context("upload")),
            "found under a context"
        );
        let coordinator = typed(ClientError::new(ErrorCode::FailedPrecondition, NOT_RUNNING));
        assert!(is_refusal(&coordinator));
        let other = typed(ClientError::new(
            ErrorCode::InvalidArgument,
            "bad session name",
        ));
        assert!(!is_refusal(&other));
    }

    /// How the tailnet connect surfaces the coordinator's answer: under the
    /// transport steps that carried it.
    fn through_tailnet(answer: connectrpc::ConnectError) -> anyhow::Error {
        anyhow::Error::new(codewire_client::CoordinatorError::Connect(answer))
            .context("connect typed coordinator")
            .context("fetch coordinator DERP map")
            .context("reach the environment over its tailnet")
    }

    #[test]
    fn the_coordinators_answer_is_shown_without_the_steps_it_came_through() {
        let deleting = coordinator_answer(&through_tailnet(
            connectrpc::ConnectError::failed_precondition("organization is being deleted"),
        ))
        .expect("a refusal is the coordinator's answer");
        assert_eq!(deleting.to_string(), "organization is being deleted");
        assert!(!is_refusal(&deleting));

        let missing = coordinator_answer(&through_tailnet(connectrpc::ConnectError::not_found(
            "organization not found",
        )))
        .expect("not found is an answer");
        assert_eq!(missing.to_string(), "organization not found");

        // Not running stays the typed refusal that the state lookup explains.
        let stopped = coordinator_answer(&through_tailnet(
            connectrpc::ConnectError::failed_precondition(NOT_RUNNING),
        ))
        .expect("not running is an answer");
        assert!(is_refusal(&stopped));
    }

    #[test]
    fn a_broken_way_there_keeps_its_steps() {
        for broken in [
            connectrpc::ConnectError::unavailable("connection refused"),
            connectrpc::ConnectError::deadline_exceeded("timed out"),
            connectrpc::ConnectError::internal("internal error"),
        ] {
            assert!(coordinator_answer(&through_tailnet(broken)).is_none());
        }
        assert!(coordinator_answer(&anyhow::anyhow!("no host key is recorded")).is_none());
    }

    /// exec's connect error, or a refusal, explained by the state found.
    #[test]
    fn a_lookup_explains_the_failure_or_leaves_it() {
        let connect = || anyhow::anyhow!("no SSH host key is recorded for the environment yet");
        let stopped = Some((
            "walk",
            Some(EnvironmentState::Stopped),
            StateDetail::None,
            None,
        ));
        assert_eq!(
            said(&explain(connect(), "env-1", stopped)),
            says(
                "cloud environment walk is stopped",
                Some("cw --cloud start walk")
            )
        );
        let running = Some((
            "walk",
            Some(EnvironmentState::Running),
            StateDetail::None,
            None,
        ));
        assert_eq!(
            said(&explain(connect(), "env-1", running)),
            says("no SSH host key is recorded for the environment yet", None),
            "a running environment keeps exec's own error"
        );
        assert_eq!(
            said(&explain(connect(), "env-1", None)),
            says("no SSH host key is recorded for the environment yet", None),
            "a failed lookup keeps exec's own error"
        );
        let refused = typed(ClientError::new(ErrorCode::InvalidArgument, NOT_RUNNING));
        assert_eq!(
            said(&explain(refused, "walk", None)),
            says(
                "cloud environment walk isn't running",
                Some("cw --cloud info walk")
            ),
            "a failed lookup after a refusal still names it"
        );
        // An environment on a host is no cloud environment, and `cw` finds
        // it with no placement flag (#6397).
        let on_host = Some((
            "walk",
            Some(EnvironmentState::Stopped),
            StateDetail::None,
            Some("h4"),
        ));
        assert_eq!(
            said(&explain(connect(), "env-1", on_host)),
            says("environment walk is stopped", Some("cw start walk"))
        );
    }

    /// One that stopped itself says why, in the owner's words, with its own
    /// timeout (#3384).
    #[test]
    fn an_idle_stop_says_it_stopped_itself_and_how_to_start_it() {
        let idle = Some((
            "walk",
            Some(EnvironmentState::Stopped),
            StateDetail::IdleStop(21_600),
            None,
        ));
        assert_eq!(
            said(&explain(anyhow::anyhow!("not running"), "env-1", idle)),
            says(
                "cloud environment walk: Stopped itself after 6 hours idle (CPU under 10%, no \
                 traffic or input). Files are kept.",
                Some("cw --cloud start walk")
            )
        );
    }

    /// Regression for #6927: disconnecting during or after `cw hibernate`
    /// reports accurate hibernate copy directing the user to restore with
    /// `cw start`, instead of saying `is stopping; start it once it has stopped`.
    #[test]
    fn hibernate_transitions_and_hibernated_environments_report_hibernate_copy() {
        let explain_proto = |env: &codewire_client::Environment| {
            let found = Some((
                env.name.as_str(),
                env.state.as_known(),
                detail_from_proto(env),
                env.host.as_option().map(|host| host.name.as_str()),
            ));
            let refused = typed(ClientError::new(ErrorCode::FailedPrecondition, NOT_RUNNING));
            said(&explain(refused, &env.name, found))
        };

        // Hibernating in progress (`state = stopping`, `stop_reason = hibernate_user`).
        let stopping_hibernate = codewire_client::Environment {
            name: "cw-hib-demo".into(),
            state: EnvironmentState::Stopping.into(),
            desired_state: codewire_client::DesiredState::Stopped.into(),
            stop_reason: "hibernate_user".into(),
            ..Default::default()
        };
        assert_eq!(
            explain_proto(&stopping_hibernate),
            says(
                "cloud environment cw-hib-demo is hibernating; restore it once it has hibernated",
                Some("cw --cloud start cw-hib-demo")
            )
        );

        // Early hibernate request window (`state = running`, `desired_state = stopped`,
        // `stop_reason = hibernate_user`).
        let requested_hibernate = codewire_client::Environment {
            name: "cw-hib-demo".into(),
            state: EnvironmentState::Running.into(),
            desired_state: codewire_client::DesiredState::Stopped.into(),
            stop_reason: "hibernate_user".into(),
            ..Default::default()
        };
        assert_eq!(
            explain_proto(&requested_hibernate),
            says(
                "cloud environment cw-hib-demo is hibernating; restore it once it has hibernated",
                Some("cw --cloud start cw-hib-demo")
            )
        );

        // Idle and maintenance hibernate transitions.
        let idle_hibernating = codewire_client::Environment {
            name: "cw-hib-demo".into(),
            state: EnvironmentState::Stopping.into(),
            desired_state: codewire_client::DesiredState::Stopped.into(),
            stop_reason: "hibernate_idle".into(),
            ..Default::default()
        };
        assert_eq!(
            explain_proto(&idle_hibernating),
            says(
                "cloud environment cw-hib-demo is hibernating after being idle; restore it once it has hibernated",
                Some("cw --cloud start cw-hib-demo")
            )
        );

        let maint_hibernating = codewire_client::Environment {
            name: "cw-hib-demo".into(),
            state: EnvironmentState::Stopping.into(),
            desired_state: codewire_client::DesiredState::Stopped.into(),
            stop_reason: "hibernate_maintenance".into(),
            ..Default::default()
        };
        assert_eq!(
            explain_proto(&maint_hibernating),
            says(
                "cloud environment cw-hib-demo is hibernating for maintenance; restore it once maintenance finishes",
                Some("cw --cloud start cw-hib-demo")
            )
        );

        // Atomic mark window (#7010): `hibernated_at` already written while `state = stopping`.
        let atomic_mark = codewire_client::Environment {
            name: "cw-hib-demo".into(),
            state: EnvironmentState::Stopping.into(),
            desired_state: codewire_client::DesiredState::Stopped.into(),
            hibernated_at: Some(codewire_client::Timestamp {
                seconds: 1_764_300_000,
                nanos: 0,
                ..Default::default()
            })
            .into(),
            hibernate_reason: "user".into(),
            ..Default::default()
        };
        assert_eq!(
            explain_proto(&atomic_mark),
            says(
                "cloud environment cw-hib-demo is hibernating; restore it once it has hibernated",
                Some("cw --cloud start cw-hib-demo")
            )
        );

        // Settled hibernated state (`state = stopped`, `hibernated_at` present).
        let hibernated_user = codewire_client::Environment {
            name: "cw-hib-demo".into(),
            state: EnvironmentState::Stopped.into(),
            desired_state: codewire_client::DesiredState::Stopped.into(),
            stop_reason: "hibernate_user".into(),
            hibernated_at: Some(codewire_client::Timestamp {
                seconds: 1_764_300_000,
                nanos: 0,
                ..Default::default()
            })
            .into(),
            hibernate_reason: "user".into(),
            ..Default::default()
        };
        assert_eq!(
            explain_proto(&hibernated_user),
            says(
                "cloud environment cw-hib-demo is hibernated; processes and files are saved",
                Some("cw --cloud start cw-hib-demo")
            )
        );

        let hibernated_idle = codewire_client::Environment {
            name: "cw-hib-demo".into(),
            state: EnvironmentState::Stopped.into(),
            desired_state: codewire_client::DesiredState::Stopped.into(),
            hibernated_at: Some(codewire_client::Timestamp {
                seconds: 1_764_300_000,
                nanos: 0,
                ..Default::default()
            })
            .into(),
            hibernate_reason: "idle".into(),
            idle_hibernate_seconds: 21_600,
            ..Default::default()
        };
        assert_eq!(
            explain_proto(&hibernated_idle),
            says(
                "cloud environment cw-hib-demo is hibernated after 6 hours idle; processes and files are saved",
                Some("cw --cloud start cw-hib-demo")
            )
        );

        // Hibernate that failed and completed as a plain stop (`hibernated_at = None`,
        // `state = stopped`) still says `is stopped` rather than falsely claiming hibernated.
        let plain_fallback = codewire_client::Environment {
            name: "cw-hib-demo".into(),
            state: EnvironmentState::Stopped.into(),
            desired_state: codewire_client::DesiredState::Stopped.into(),
            stop_reason: "hibernate_user".into(),
            ..Default::default()
        };
        assert_eq!(
            explain_proto(&plain_fallback),
            says(
                "cloud environment cw-hib-demo is stopped",
                Some("cw --cloud start cw-hib-demo")
            )
        );

        // Ordinary stopping (non-hibernate) keeps existing copy and `info` next step.
        let ordinary_stopping = codewire_client::Environment {
            name: "cw-hib-demo".into(),
            state: EnvironmentState::Stopping.into(),
            desired_state: codewire_client::DesiredState::Stopped.into(),
            stop_reason: "user".into(),
            ..Default::default()
        };
        assert_eq!(
            explain_proto(&ordinary_stopping),
            says(
                "cloud environment cw-hib-demo is stopping; start it once it has stopped",
                Some("cw --cloud info cw-hib-demo")
            )
        );

        // On an enrolled host, next step omits `--cloud`.
        let on_host_found = Some((
            stopping_hibernate.name.as_str(),
            stopping_hibernate.state.as_known(),
            detail_from_proto(&stopping_hibernate),
            Some("h4"),
        ));
        let refused = typed(ClientError::new(ErrorCode::FailedPrecondition, NOT_RUNNING));
        assert_eq!(
            said(&explain(refused, &stopping_hibernate.name, on_host_found)),
            says(
                "environment cw-hib-demo is hibernating; restore it once it has hibernated",
                Some("cw start cw-hib-demo")
            )
        );
    }

    /// The coordinator's mid-session recheck turns `environment must be running`
    /// into `PermissionDenied("environment access revoked")` when a Sandbox
    /// hibernates or stops under a live tailnet shell (#6927). A lookup that
    /// finds the Sandbox hibernating/hibernated explains that state, while a
    /// failed lookup or still-running Sandbox preserves genuine access
    /// revocation.
    #[test]
    fn coordinator_access_revoked_explains_hibernate_but_preserves_real_revocation() {
        let revoked = || {
            typed(ClientError::new(
                ErrorCode::PermissionDenied,
                ACCESS_REVOKED,
            ))
        };
        assert!(is_access_revoked(&revoked()));
        assert!(is_access_revoked(&revoked().context("shell")));
        assert!(!is_access_revoked(&typed(ClientError::new(
            ErrorCode::PermissionDenied,
            "access denied",
        ))));
        assert!(!is_access_revoked(&typed(ClientError::new(
            ErrorCode::FailedPrecondition,
            ACCESS_REVOKED,
        ))));

        let hibernating = Some((
            "cw-hib-demo",
            Some(EnvironmentState::Stopping),
            StateDetail::Hibernating(HibernateReason::User),
            None,
        ));
        assert_eq!(
            said(&explain(revoked(), "cw-hib-demo", hibernating)),
            says(
                "cloud environment cw-hib-demo is hibernating; restore it once it has hibernated",
                Some("cw --cloud start cw-hib-demo"),
            )
        );

        let hibernated = Some((
            "cw-hib-demo",
            Some(EnvironmentState::Stopped),
            StateDetail::Hibernated(HibernateReason::User),
            None,
        ));
        assert_eq!(
            said(&explain(revoked(), "cw-hib-demo", hibernated)),
            says(
                "cloud environment cw-hib-demo is hibernated; processes and files are saved",
                Some("cw --cloud start cw-hib-demo"),
            )
        );

        // Genuine access revocation: lookup fails (PermissionDenied) or sees Running.
        assert_eq!(
            said(&explain(revoked(), "cw-hib-demo", None)),
            says("environment access revoked", None),
            "a failed lookup preserves genuine access revocation"
        );
        let running = Some((
            "cw-hib-demo",
            Some(EnvironmentState::Running),
            StateDetail::None,
            None,
        ));
        assert_eq!(
            said(&explain(revoked(), "cw-hib-demo", running)),
            says("environment access revoked", None),
            "a still-running sandbox preserves genuine access revocation"
        );
    }

    /// docs/dev/CLI-PARITY.md, N2: a local VM's refusal of a session in a
    /// stopped VM says so in the cloud's words, with the local command,
    /// not "failed_precondition … required state". Any other failure, or a
    /// running VM, keeps its own error.
    #[test]
    fn a_stopped_local_vm_is_refused_in_the_same_words_as_a_cloud_one() {
        let refused = || {
            anyhow::Error::new(connectrpc::ConnectError::failed_precondition(
                LOCAL_NOT_RUNNING,
            ))
            .context("run the session")
        };
        assert!(is_local_refusal(&refused()));
        assert_eq!(
            said(&explain_local(
                refused(),
                "walk",
                Some(EnvironmentState::Stopped),
                StateDetail::None,
            )),
            says(
                "local environment walk is stopped",
                Some("cw --local start walk")
            )
        );
        assert_eq!(
            said(&explain_local(
                refused(),
                "walk",
                Some(EnvironmentState::Stopped),
                StateDetail::Hibernated(HibernateReason::User),
            )),
            says(
                "local environment walk is hibernated; processes and files are saved",
                Some("cw --local start walk")
            )
        );
        assert_eq!(
            said(&explain_local(refused(), "walk", None, StateDetail::None)),
            says(
                "local environment walk isn't running",
                Some("cw --local info walk")
            )
        );
        let client = anyhow::Error::new(ClientError::new(
            ErrorCode::FailedPrecondition,
            LOCAL_NOT_RUNNING,
        ));
        assert!(is_local_refusal(&client));
        // A running VM, or another refusal, keeps its own error.
        let running = explain_local(
            refused(),
            "walk",
            Some(EnvironmentState::Running),
            StateDetail::None,
        );
        assert!(is_local_refusal(&running));
        assert_eq!(said(&running).1, None);
        let other = || {
            anyhow::Error::new(connectrpc::ConnectError::failed_precondition(
                "local request is invalid",
            ))
        };
        assert!(!is_local_refusal(&other()));
        let kept = explain_local(
            other(),
            "walk",
            Some(EnvironmentState::Stopped),
            StateDetail::None,
        );
        assert_eq!(said(&kept), said(&other()));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_local_vms_state_reads_as_the_clouds() {
        use codewire_local_vmm::control::v1::EnvironmentState as Local;
        assert_eq!(
            local_state(Local::Stopped as i32),
            Some(EnvironmentState::Stopped)
        );
        assert_eq!(
            local_state(Local::Running as i32),
            Some(EnvironmentState::Running)
        );
        assert_eq!(
            local_state(Local::Orphaned as i32),
            Some(EnvironmentState::Error)
        );
        assert_eq!(local_state(Local::Unspecified as i32), None);
    }

    #[test]
    fn each_state_says_what_it_means_and_only_stopped_is_told_to_start() {
        let state = |state| {
            state_error(VmLocation::Cloud, "walk", state, StateDetail::None)
                .as_ref()
                .map(said)
        };
        assert_eq!(
            state(Some(EnvironmentState::Stopped)),
            Some(says(
                "cloud environment walk is stopped",
                Some("cw --cloud start walk")
            ))
        );
        assert_eq!(
            state(Some(EnvironmentState::Stopping)),
            Some(says(
                "cloud environment walk is stopping; start it once it has stopped",
                Some("cw --cloud info walk")
            ))
        );
        assert_eq!(
            state(Some(EnvironmentState::Running)),
            None,
            "a running environment keeps the command's own error"
        );
        assert_eq!(
            state(Some(EnvironmentState::Starting)),
            Some(says(
                "cloud environment walk is still starting; try again once it is running",
                Some("cw --cloud info walk")
            ))
        );
        assert_eq!(
            state(Some(EnvironmentState::Error)),
            Some(says(
                "cloud environment walk failed",
                Some("cw --cloud info walk")
            ))
        );
        assert_eq!(
            state(Some(EnvironmentState::Destroying)),
            Some(says("the cloud environment walk is being removed", None))
        );
        assert_eq!(
            state(None),
            Some(says(
                "cloud environment walk isn't running",
                Some("cw --cloud info walk")
            )),
            "a lookup that failed"
        );
        for other in [
            EnvironmentState::Stopping,
            EnvironmentState::Starting,
            EnvironmentState::Error,
            EnvironmentState::Destroying,
        ] {
            let (_, step) = state(Some(other)).unwrap();
            assert_ne!(
                step.as_deref(),
                Some("cw --cloud start walk"),
                "{other:?} is not told to start"
            );
        }
    }
}
