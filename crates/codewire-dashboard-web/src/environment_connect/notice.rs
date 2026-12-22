//! The one thing a Sandbox's page says about its state (#3772).

use super::*;

/// The one thing a Sandbox's page says about its state, and the one action it
/// offers there (#3772). The owner's rule (2026-11-13, on #3772): a banner
/// while something still shows below it, a centred message when nothing runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct SandboxNotice {
    /// `banner` runs across the top of the terminal column, above the
    /// terminal or its startup; `message` is centred where the terminal would
    /// be; `setup` lists setup's steps there; `none` says nothing.
    pub(crate) kind: &'static str,
    pub(crate) text: String,
    /// `neutral`, `info`, `warning` or `danger`.
    pub(crate) tone: &'static str,
    /// `start`, `retry` (a start after a refusal), `retry-setup` (#4767),
    /// `delete`, `refresh`, or none.
    pub(crate) action: &'static str,
    /// The action's button text; empty with no action.
    pub(crate) label: &'static str,
    /// Whether the banner can be dismissed until the notice changes.
    pub(crate) dismissible: bool,
    /// A message's drawing: `crashed`, `no-capacity`, `stopped`, or none.
    pub(crate) graphic: &'static str,
}

impl SandboxNotice {
    /// A centred message offers its own Start, so the header's waits (owner,
    /// 2026-11-13, #3772).
    pub(crate) fn offers_start(&self) -> bool {
        self.kind == "message" && matches!(self.action, "start" | "retry")
    }

    fn none() -> Self {
        Self::banner(String::new(), "neutral").kind("none")
    }

    fn banner(text: String, tone: &'static str) -> Self {
        Self {
            kind: "banner",
            text,
            tone,
            action: "",
            label: "",
            dismissible: false,
            graphic: "",
        }
    }

    fn message(graphic: &'static str, text: String, tone: &'static str) -> Self {
        Self {
            graphic,
            ..Self::banner(text, tone).kind("message")
        }
    }

    fn kind(self, kind: &'static str) -> Self {
        Self { kind, ..self }
    }

    /// Offers `action` under `label` when `allowed`, and nothing otherwise.
    fn offering(self, allowed: bool, action: &'static str, label: &'static str) -> Self {
        if !allowed {
            return self;
        }
        Self {
            action,
            label,
            ..self
        }
    }
}

pub(super) const SETTING_UP: &str = "Setting up this Sandbox. Terminals open when setup completes.";
pub(super) const STARTING: &str = "This Sandbox is starting. Terminals open when it is ready.";
pub(super) const PENDING: &str =
    "A Sandbox operation is pending. Waiting for the observed state to match its requested state.";
pub(super) const NO_ROOM: &str = "No room to start this sandbox right now.";
pub(super) const NODE_MAINTENANCE: &str = "The node holding this sandbox is temporarily unavailable for maintenance. Its files are safe. Try again shortly.";
/// Mirrors orchestration's transient scheduling refusal TTL (15 minutes) so
/// stopped sandboxes never show a stale "node is full" or maintenance notice
/// after the transient condition has aged out (#6994).
pub(super) const TRANSIENT_SCHEDULING_NOTICE_TTL_SECS: i64 = 15 * 60;

/// Resolves the `(status_code, status_message, status_tone)` for a sandbox
/// row, suppressing aged-out transient scheduling notices on stopped sandboxes.
pub(super) fn resolve_status_notice(
    state: &str,
    desired_state: &str,
    environment: &Environment,
    now_unix: i64,
) -> (String, String, &'static str) {
    if transient_scheduling_notice_stale(
        state,
        desired_state,
        &environment.error_code,
        environment.stopped_at.as_option().map(|ts| ts.seconds),
        environment
            .state_changed_at
            .as_option()
            .map(|ts| ts.seconds),
        now_unix,
    ) {
        return (String::new(), String::new(), "info");
    }
    let (message, tone) = status_notice(state, &environment.error_code, &environment.error_reason);
    if state == "running"
        && message.is_empty()
        && let Some(restarted_message) = restart_cause_notice(environment)
    {
        return ("sandbox_restarted".to_owned(), restarted_message, "info");
    }
    if state == "running"
        && message.is_empty()
        && let Some((code, egress_message, egress_tone)) = egress_list_status_notice(environment)
    {
        return (code.to_owned(), egress_message, egress_tone);
    }
    (environment.error_code.clone(), message, tone)
}

/// Plain notice text for a recorded `restart_cause` when the server did not
/// supply a preformatted `error_reason` (#6105). Matches orchestration's
/// `RestartCause::after` wording so every cause has its own banner text.
fn restart_cause_notice(environment: &Environment) -> Option<String> {
    let cause = environment.restart_cause.trim();
    let after = match cause {
        "pod_failed" => "stopping unexpectedly",
        "runtime_replaced" => "its runtime was replaced",
        "node_lost" => "the machine it ran on stopped responding",
        "configuration_changed" => "its credentials or settings changed",
        "platform_release" => "a platform release",
        "platform_restart" => "a platform restart",
        "connection_changed" => "a connection changed",
        "daemon_restarted" => "the environment daemon restarted",
        _ => return None,
    };
    let loss = if cause == "node_lost" {
        "Its workspace disk and running processes were lost."
    } else {
        "Running processes were lost."
    };
    const TIME_FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[hour]:[minute]");
    let at = environment
        .restarted_at
        .as_option()
        .and_then(|ts| {
            crate::time_display::from_unix_timestamp_checked(ts.seconds, ts.nanos.max(0) as u32)
        })
        .and_then(|dt| dt.format(TIME_FMT).ok())
        .map(|time| format!(" at {time} UTC"))
        .unwrap_or_default();
    Some(format!("Restarted{at} after {after}. {loss}"))
}

fn egress_list_status_notice(
    environment: &Environment,
) -> Option<(&'static str, String, &'static str)> {
    use codewire_proto::codewire::v1::NetworkPolicyEnforcement as Enforcement;
    let policy = environment.network_policy.as_option()?;
    match policy.enforcement.as_known()? {
        Enforcement::FailedClosed => {
            let text = match policy.failure_code.trim() {
                "self_check_failed" => "Egress blocked: self-check failed".to_owned(),
                "policy_digest_mismatch" => {
                    "Egress blocked: policy could not be confirmed".to_owned()
                }
                "lockdown_not_applied" => {
                    "Egress blocked: platform lockdown not in place".to_owned()
                }
                "" => "Egress blocked: enforcement failed".to_owned(),
                code => format!("Egress blocked ({code})"),
            };
            Some(("egress_refused", text, "danger"))
        }
        Enforcement::Unconfirmed => Some((
            "egress_unavailable",
            "Egress unavailable (enforcement unconfirmed)".to_owned(),
            "warning",
        )),
        _ => None,
    }
}

fn transient_scheduling_notice_stale(
    state: &str,
    desired: &str,
    code: &str,
    stopped_at: Option<i64>,
    state_changed_at: Option<i64>,
    now_unix: i64,
) -> bool {
    if state != "stopped"
        || desired != "stopped"
        || !matches!(code, "no_capacity" | "node_maintenance")
    {
        return false;
    }
    let recorded_at = match (stopped_at, state_changed_at) {
        (Some(stopped), Some(changed)) => stopped.max(changed),
        (Some(ts), None) | (None, Some(ts)) => ts,
        (None, None) => return false,
    };
    now_unix.saturating_sub(recorded_at) >= TRANSIENT_SCHEDULING_NOTICE_TTL_SECS
}

/// The prefix the setup worker (`worker/setup.rs`) puts before a failed
/// step's error, and that step in the words of the page's step list. The
/// recorded `setup_phase` cannot name the step: it is the last checkpoint,
/// which steps with nothing to do never advance.
const FAILED_STEPS: [(&str, &str); 3] = [
    ("health check: ", "Checking sidecar readiness"),
    ("git clone: ", "Cloning repositories"),
    ("install: ", "Running install command"),
];

/// What the page says of a recorded setup failure: the step it failed at, as
/// the step list names it, when the error names one, and the error without
/// that prefix. Empty when no failure is recorded.
pub(super) fn setup_failure(error: &str) -> String {
    let error = display_line(error);
    if error.is_empty() {
        return error;
    }
    let text = FAILED_STEPS
        .iter()
        .find_map(|(prefix, label)| {
            error
                .strip_prefix(prefix)
                .map(|rest| format!("Setup failed at {label}: {rest}"))
        })
        .unwrap_or_else(|| format!("Setup failed: {error}"));
    text.chars().take(300).collect()
}

/// Pre-stop warning banner text for an idle running Sandbox (#6109).
pub(super) fn idle_stop_warning_text(stop_at_unix: i64, now_unix: i64) -> String {
    let remaining = stop_at_unix.saturating_sub(now_unix);
    if remaining <= 0 {
        "This Sandbox is about to stop due to inactivity. Type in a terminal or run a command to keep it running."
            .to_owned()
    } else if remaining < 90 {
        "This Sandbox will stop in about 1 minute due to inactivity. Type in a terminal or run a command to keep it running."
            .to_owned()
    } else {
        let minutes = (remaining + 30) / 60;
        format!(
            "This Sandbox will stop in about {minutes} minutes due to inactivity. Type in a terminal or run a command to keep it running."
        )
    }
}

/// What the page says for a Sandbox's state. A reason the API wrote is said
/// as written, except a refusal for capacity, which the page says in one line;
/// otherwise the state is, and only an action the state allows is offered. A
/// Sandbox on its way to a state offers none; a crashed one offers Start again
/// when a start is allowed.
pub(crate) fn sandbox_notice(row: &EnvironmentRow) -> SandboxNotice {
    let actions = lifecycle_actions(row);
    let reason = row.status_message.as_str();
    let said = |default: &str| {
        if reason.is_empty() {
            default.to_owned()
        } else {
            reason.to_owned()
        }
    };
    let failed = |text: String| {
        SandboxNotice::message("crashed", text, "danger").offering(
            actions.start,
            "start",
            "Start again",
        )
    };
    match (row.state, row.status_code.as_str()) {
        ("destroying" | "destroyed", _) => SandboxNotice::none(),
        ("running", _) if !row.confidential_actions_allowed => SandboxNotice::none(),
        // Sleep and stopping transitions take precedence over running notices (#7010).
        ("running", _) if lifecycle::is_hibernating(row) => SandboxNotice::none(),
        ("running", _) if lifecycle::is_stopping_transition(row) => {
            SandboxNotice::message("stopping", "Stopping…".to_owned(), "neutral")
        }
        // A failed setup leaves the Sandbox usable: the failure stays above
        // the terminals, which open so a person can fix it, then retry (#4767).
        ("running", _) if !row.setup_failure.is_empty() => SandboxNotice::banner(
            row.setup_failure.clone(),
            "danger",
        )
        .offering(true, "retry-setup", "Retry setup"),
        ("running", _) if row.setup_running => {
            SandboxNotice::banner(SETTING_UP.to_owned(), "neutral").kind("setup")
        }
        ("running", _) if row.suspended => SandboxNotice::none(),
        ("running", _) if row.egress_banner_notice().is_some() => {
            if let Some((tone, text)) = row.egress_banner_notice() {
                SandboxNotice::banner(text, tone)
            } else {
                SandboxNotice::none()
            }
        }
        ("running", _) if !row.hibernate_fallback_reason.is_empty() => SandboxNotice {
            dismissible: true,
            ..SandboxNotice::banner(
                if row.hibernate_fallback_reason == "runtime-image-digest-mismatch" {
                    "Sandbox runtime upgraded on wake (runtime-image-digest-mismatch); booted cleanly on the latest runtime — running processes were lost while files were kept.".to_owned()
                } else {
                    format!(
                        "Could not restore from hibernate ({}); booted cleanly from disks — running processes were lost while files were kept.",
                        row.hibernate_fallback_reason
                    )
                },
                "warning",
            )
        },
        ("running", _) if row.idle_stop_at.is_some() => SandboxNotice::banner(
            idle_stop_warning_text(
                row.idle_stop_at.unwrap_or(0),
                time::OffsetDateTime::now_utc().unix_timestamp(),
            ),
            "warning",
        ),
        ("running", _) if !reason.is_empty() => SandboxNotice {
            dismissible: true,
            ..SandboxNotice::banner(said(""), "info")
        },
        ("running", _) => SandboxNotice::none(),
        ("error" | "build failed", _) if row.desired_state == "destroyed" => {
            let notice = SandboxNotice::message(
                "crashed",
                "This Sandbox could not be deleted.".to_owned(),
                "danger",
            );
            if actions.delete {
                notice.offering(true, "delete", "Delete")
            } else {
                notice.offering(true, "refresh", "Refresh status")
            }
        }
        ("error" | "stopped", "no_capacity") => SandboxNotice::message(
            "no-capacity",
            NO_ROOM.to_owned(),
            "warning",
        )
        .offering(actions.start, "retry", "Try again"),
        ("error" | "stopped", "node_maintenance") => SandboxNotice::message(
            "no-capacity",
            said(NODE_MAINTENANCE),
            "warning",
        )
        .offering(actions.start, "retry", "Try again"),
        ("error", "sandbox_stopped") => {
            failed(said("This sandbox stopped unexpectedly and is restarting."))
        }
        ("error" | "build failed", _) => {
            let notice = failed(said("The Sandbox operation failed."));
            let unoffered = notice.action.is_empty();
            notice.offering(unoffered, "refresh", "Refresh status")
        }
        // Only a pending start is "starting"; a stopped Sandbox being archived
        // or deleted is a pending operation like any other.
        // A start says itself through the step list (#3772, the owner's
        // journey); other pending operations stay a banner.
        ("stopped", _) if actions.pending && row.desired_state == "started" => {
            SandboxNotice::banner(STARTING.to_owned(), "neutral").kind("setup")
        }
        ("stopped", _) if actions.pending => SandboxNotice::banner(PENDING.to_owned(), "info"),
        // Hibernated uses the unified sleep-family viewport overlay (#7010).
        ("stopped", _) if row.hibernated => SandboxNotice::none(),
        // Stopped uses the same quiet button + meta format as Suspended and
        // Hibernated (#7010).
        ("stopped", _) => SandboxNotice::message(
            "stopped",
            lifecycle::stopped_meta(row),
            "neutral",
        )
        .offering(actions.start, "start", "Start Sandbox"),
        (_, "sandbox_replacing") => SandboxNotice::banner(said(STARTING), "info"),
        ("stopping", _) if lifecycle::is_hibernating(row) => SandboxNotice::none(),
        ("stopping", _) => SandboxNotice::message("stopping", "Stopping…".to_owned(), "neutral"),
        ("resizing", _) => SandboxNotice::banner(
            "This Sandbox is being resized. Terminals open when it is ready.".to_owned(),
            "info",
        ),
        ("restoring", _) => SandboxNotice::banner(
            "This Sandbox is restoring from a checkpoint. Terminals open when it is ready."
                .to_owned(),
            "info",
        ),
        (_, _) if actions.pending && row.desired_state == "started" => {
            SandboxNotice::banner(STARTING.to_owned(), "neutral").kind("setup")
        }
        (_, _) if actions.pending => SandboxNotice::banner(PENDING.to_owned(), "info"),
        (_, _) => SandboxNotice::none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A running Sandbox whose setup has not completed: running it, or failed
    // with `setup_error`, as orchestration records it.
    fn running(setup_running: bool, setup_error: &str) -> EnvironmentRow {
        environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000001".into(),
            state: EnvironmentState::Running.into(),
            desired_state: DesiredState::Started.into(),
            setup_complete: false,
            setup_error: if setup_running {
                String::new()
            } else {
                setup_error.into()
            },
            ..Default::default()
        })
    }

    #[test]
    fn a_recorded_setup_failure_is_a_banner_naming_its_step() {
        let failed = sandbox_notice(&running(false, "install: npm ci exited 1"));
        assert_eq!(
            (
                failed.kind,
                failed.tone,
                failed.text.as_str(),
                failed.action,
                failed.label
            ),
            (
                "banner",
                "danger",
                "Setup failed at Running install command: npm ci exited 1",
                "retry-setup",
                "Retry setup"
            )
        );
        let long = sandbox_notice(&running(false, &"x".repeat(400)));
        assert_eq!(long.text.chars().count(), 300);
        assert!(running(false, "  ").setup_failure.is_empty());
        let setting_up = sandbox_notice(&running(true, ""));
        assert_eq!(
            (setting_up.kind, setting_up.tone, setting_up.text.as_str()),
            ("setup", "neutral", SETTING_UP)
        );
    }

    #[test]
    fn a_failure_names_the_step_its_error_names() {
        assert_eq!(
            setup_failure("git clone: authentication failed"),
            "Setup failed at Cloning repositories: authentication failed"
        );
        // Kind, 2026-11-15: an install failure in a Sandbox with no
        // repositories, whose recorded phase still says the clone's.
        assert_eq!(
            setup_failure("install: workspace exec exited 1"),
            "Setup failed at Running install command: workspace exec exited 1"
        );
        // An error that names no step is said as written.
        assert_eq!(
            setup_failure("ports: refused"),
            "Setup failed: ports: refused"
        );
        assert_eq!(setup_failure(" \n"), "");
    }

    /// Each step is named as the page's step list names it, and each prefix
    /// is one the worker writes.
    #[test]
    fn failed_steps_match_the_step_list_and_the_worker() {
        const PAGE: &str = include_str!("../../../../packages/codewire-design/setup-progress.js");
        const WORKER: &str =
            include_str!("../../../codewire-orchestration-worker/src/worker/setup.rs");
        let body = PAGE
            .split("const SETUP_PHASES = new Map([")
            .nth(1)
            .and_then(|rest| rest.split("]);").next())
            .expect("setup-progress.js defines SETUP_PHASES");
        let labels: Vec<&str> = body
            .lines()
            .filter_map(|line| line.trim().strip_prefix("[\""))
            .filter_map(|entry| entry.split('"').nth(2))
            .collect();
        for (prefix, label) in FAILED_STEPS {
            assert!(labels.contains(&label), "the step list has no {label:?}");
            assert!(
                WORKER.contains(&format!("anyhow::anyhow!(\"{prefix}{{e:#}}\")")),
                "the setup worker no longer writes {prefix:?}"
            );
        }
    }

    #[test]
    fn a_hibernated_sandbox_pill_reads_hibernated_and_fallback_warns_naming_reason() {
        let mut hibernated_env = Environment {
            id: "00000000-0000-4000-8000-000000000002".into(),
            state: EnvironmentState::Stopped.into(),
            desired_state: DesiredState::Stopped.into(),
            idle_hibernate_seconds: 6 * 3600,
            hibernate_reason: "idle".into(),
            ..Default::default()
        };
        let mut ts = hibernated_env
            .hibernated_at
            .into_option()
            .unwrap_or_default();
        ts.seconds = time::OffsetDateTime::now_utc().unix_timestamp() - 600;
        hibernated_env.hibernated_at = Some(ts).into();
        let hibernated = environment_row(hibernated_env);
        assert!(hibernated.hibernated);
        assert_eq!(hibernated.state_label(), "hibernated");
        assert_eq!(hibernated.sleep_overlay_mode(), "hibernated");
        let meta = hibernated.hibernated_meta();
        assert!(meta.contains("Hibernated after 6 hours idle"), "{meta}");
        assert!(meta.contains("Processes and files saved"), "{meta}");
        let notice = sandbox_notice(&hibernated);
        assert_eq!(notice.kind, "none");

        let hibernating = environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000006".into(),
            state: EnvironmentState::Stopping.into(),
            desired_state: DesiredState::Stopped.into(),
            stop_reason: "hibernate_user".into(),
            ..Default::default()
        });
        assert_eq!(hibernating.state_label(), "hibernating");
        assert_eq!(hibernating.sleep_overlay_mode(), "hibernating");
        assert_eq!(sandbox_notice(&hibernating).kind, "none");

        let stopping = environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000007".into(),
            state: EnvironmentState::Stopping.into(),
            desired_state: DesiredState::Stopped.into(),
            ..Default::default()
        });
        assert_eq!(stopping.state_label(), "stopping");
        let stop_notice = sandbox_notice(&stopping);
        assert_eq!(
            (
                stop_notice.kind,
                stop_notice.graphic,
                stop_notice.text.as_str()
            ),
            ("message", "stopping", "Stopping…")
        );

        let fallback = environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000003".into(),
            state: EnvironmentState::Running.into(),
            desired_state: DesiredState::Started.into(),
            setup_complete: true,
            hibernate_fallback_reason: "runtime_image_expired".into(),
            ..Default::default()
        });
        assert!(!fallback.hibernated);
        assert_eq!(fallback.state_label(), "running");
        let banner = sandbox_notice(&fallback);
        assert_eq!(banner.kind, "banner");
        assert_eq!(banner.tone, "warning");
        assert!(
            banner.text.contains("runtime_image_expired"),
            "{}",
            banner.text
        );
        assert!(
            banner
                .text
                .contains("running processes were lost while files were kept"),
            "{}",
            banner.text
        );

        let upgraded = environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000005".into(),
            state: EnvironmentState::Running.into(),
            desired_state: DesiredState::Started.into(),
            setup_complete: true,
            hibernate_fallback_reason: "runtime-image-digest-mismatch".into(),
            ..Default::default()
        });
        let upgrade_banner = sandbox_notice(&upgraded);
        assert_eq!(upgrade_banner.kind, "banner");
        assert_eq!(upgrade_banner.tone, "warning");
        assert!(upgrade_banner.dismissible);
        assert!(
            upgrade_banner
                .text
                .contains("Sandbox runtime upgraded on wake (runtime-image-digest-mismatch)"),
            "{}",
            upgrade_banner.text
        );
        assert!(
            upgrade_banner
                .text
                .contains("running processes were lost while files were kept"),
            "{}",
            upgrade_banner.text
        );
    }

    #[test]
    fn a_suspended_sandbox_pill_reads_suspended_and_banner_offers_resume() {
        let mut suspended_env = Environment {
            id: "00000000-0000-4000-8000-000000000004".into(),
            state: EnvironmentState::Running.into(),
            desired_state: DesiredState::Started.into(),
            setup_complete: true,
            ..Default::default()
        };
        let mut ts = suspended_env.suspended_at.into_option().unwrap_or_default();
        ts.seconds = time::OffsetDateTime::now_utc().unix_timestamp() - 120;
        suspended_env.suspended_at = Some(ts).into();

        let suspended = environment_row(suspended_env);
        assert!(suspended.suspended);
        assert_eq!(suspended.state_label(), "suspended");
        assert_eq!(suspended.state_tone, "neutral");
        assert!(!suspended.can_suspend());
        assert!(suspended.can_resume());
        assert!(suspended.can_hibernate());
        assert!(suspended.can_snapshot());
        assert!(suspended.can_fork());

        let notice = sandbox_notice(&suspended);
        assert_eq!(notice.kind, "none");

        // Confidential Sandboxes never expose sleep, snapshot, or fork actions.
        let confidential = environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000005".into(),
            state: EnvironmentState::Running.into(),
            desired_state: DesiredState::Started.into(),
            isolation_tier: codewire_proto::codewire::v1::IsolationTier::Confidential.into(),
            setup_complete: true,
            ..Default::default()
        });
        assert!(!confidential.can_suspend());
        assert!(!confidential.can_resume());
        assert!(!confidential.can_hibernate());
        assert!(!confidential.can_snapshot());
        assert!(!confidential.can_fork());
    }

    #[test]
    fn node_maintenance_notice_uses_accurate_message_and_stale_transient_notices_expire() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let ts = |seconds: i64| {
            let mut t = Environment::default()
                .state_changed_at
                .into_option()
                .unwrap_or_default();
            t.seconds = seconds;
            Some(t).into()
        };

        // Recent node_maintenance shows warning with maintenance wording, never "No room".
        let maintenance = environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000010".into(),
            state: EnvironmentState::Stopped.into(),
            desired_state: DesiredState::Stopped.into(),
            error_code: "node_maintenance".into(),
            error_reason: NODE_MAINTENANCE.into(),
            state_changed_at: ts(now - 60),
            stopped_at: ts(now - 60),
            ..Default::default()
        });
        assert_eq!(maintenance.status_code, "node_maintenance");
        assert_eq!(maintenance.status_tone, "warning");
        assert_eq!(maintenance.status_message, NODE_MAINTENANCE);
        let notice = sandbox_notice(&maintenance);
        assert_eq!(notice.kind, "message");
        assert_eq!(notice.tone, "warning");
        assert_eq!(notice.action, "retry");
        assert_eq!(notice.label, "Try again");
        assert_eq!(notice.text, NODE_MAINTENANCE);
        assert!(!notice.text.contains("full") && !notice.text.contains("No room"));

        // Recent no_capacity still shows the capacity notice.
        let fresh_full = environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000011".into(),
            state: EnvironmentState::Stopped.into(),
            desired_state: DesiredState::Stopped.into(),
            error_code: "no_capacity".into(),
            error_reason:
                "The node holding this sandbox is full. Its files are safe. Try again shortly."
                    .into(),
            state_changed_at: ts(now - 120),
            stopped_at: ts(now - 120),
            ..Default::default()
        });
        assert_eq!(fresh_full.status_code, "no_capacity");
        assert_eq!(sandbox_notice(&fresh_full).text, NO_ROOM);

        // Aged-out no_capacity and node_maintenance on stopped sandboxes are suppressed.
        for code in ["no_capacity", "node_maintenance"] {
            let stale = environment_row(Environment {
                id: "00000000-0000-4000-8000-000000000012".into(),
                state: EnvironmentState::Stopped.into(),
                desired_state: DesiredState::Stopped.into(),
                error_code: code.into(),
                error_reason: "Stale transient message".into(),
                state_changed_at: ts(now - TRANSIENT_SCHEDULING_NOTICE_TTL_SECS - 60),
                stopped_at: ts(now - TRANSIENT_SCHEDULING_NOTICE_TTL_SECS - 60),
                ..Default::default()
            });
            assert_eq!(stale.status_code, "", "{code}");
            assert_eq!(stale.status_message, "", "{code}");
            let notice = sandbox_notice(&stale);
            assert_eq!(notice.tone, "neutral", "{code}");
            assert_eq!(notice.action, "start", "{code}");
            assert_eq!(notice.label, "Start Sandbox", "{code}");
            assert_eq!(
                notice.text,
                format!("Stopped {} · Files saved", stale.last_event)
            );
        }

        // A non-transient error on an error sandbox is never suppressed by age.
        let real_error = environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000013".into(),
            state: EnvironmentState::Error.into(),
            desired_state: DesiredState::Started.into(),
            error_code: "container_start_failed".into(),
            error_reason: "Image pull failed".into(),
            state_changed_at: ts(now - TRANSIENT_SCHEDULING_NOTICE_TTL_SECS - 3600),
            ..Default::default()
        });
        assert_eq!(real_error.status_code, "container_start_failed");
        assert_eq!(real_error.status_message, "Image pull failed");
    }

    #[test]
    fn running_egress_refusal_and_unavailable_states_surface_as_notices() {
        use codewire_proto::codewire::v1::{EnvironmentNetworkPolicy, NetworkPolicyEnforcement};

        let make_row =
            |state: EnvironmentState, enforcement: NetworkPolicyEnforcement, failure_code: &str| {
                environment_row(Environment {
                    id: "00000000-0000-4000-8000-000000000021".into(),
                    name: "egress-box".into(),
                    state: state.into(),
                    desired_state: DesiredState::Started.into(),
                    setup_complete: true,
                    network_policy: Some(EnvironmentNetworkPolicy {
                        reference: "web".into(),
                        name: "web".into(),
                        enforcement: enforcement.into(),
                        failure_code: failure_code.into(),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                })
            };

        // Egress refusal (FAILED_CLOSED) surfaces as a danger banner and list status.
        for (code, expected_banner, expected_list, expected_detail) in [
            (
                "lockdown_not_applied",
                "Outbound network access is blocked: the platform's egress lockdown is not in place.",
                "Egress blocked: platform lockdown not in place",
                "Blocked: platform egress lockdown is not in place",
            ),
            (
                "self_check_failed",
                "Outbound network access is blocked: this Sandbox's egress self-check failed.",
                "Egress blocked: self-check failed",
                "Blocked: egress self-check failed",
            ),
            (
                "policy_digest_mismatch",
                "Outbound network access is blocked: this Sandbox's network policy could not be confirmed.",
                "Egress blocked: policy could not be confirmed",
                "Blocked: policy could not be confirmed",
            ),
        ] {
            let refused = make_row(
                EnvironmentState::Running,
                NetworkPolicyEnforcement::FailedClosed,
                code,
            );
            assert_eq!(refused.egress_enforcement, "failed_closed");
            assert_eq!(refused.egress_label(), expected_detail);
            assert_eq!(refused.status_code, "egress_refused");
            assert_eq!(refused.status_tone, "danger");
            assert_eq!(refused.status_message, expected_list);
            let notice = sandbox_notice(&refused);
            assert_eq!(notice.kind, "banner");
            assert_eq!(notice.tone, "danger");
            assert_eq!(notice.text, expected_banner);
            assert!(!notice.dismissible);
        }

        // Egress unavailable (UNCONFIRMED while running) surfaces as a warning banner and list status.
        let unavailable = make_row(
            EnvironmentState::Running,
            NetworkPolicyEnforcement::Unconfirmed,
            "",
        );
        assert_eq!(unavailable.egress_enforcement, "unconfirmed");
        assert_eq!(
            unavailable.egress_label(),
            "Unavailable (enforcement unconfirmed)"
        );
        assert_eq!(unavailable.status_code, "egress_unavailable");
        assert_eq!(unavailable.status_tone, "warning");
        assert_eq!(
            unavailable.status_message,
            "Egress unavailable (enforcement unconfirmed)"
        );
        let notice = sandbox_notice(&unavailable);
        assert_eq!(notice.kind, "banner");
        assert_eq!(notice.tone, "warning");
        assert_eq!(
            notice.text,
            "Outbound network access is unavailable: we can't confirm network policy web is applied to this Sandbox right now."
        );
        assert!(!notice.dismissible);

        // Stopped Sandbox with UNCONFIRMED is not an active outage.
        let stopped = make_row(
            EnvironmentState::Stopped,
            NetworkPolicyEnforcement::Unconfirmed,
            "",
        );
        assert_eq!(stopped.egress_label(), "Unconfirmed");
        assert_eq!(stopped.status_code, "");
        assert_eq!(stopped.status_message, "");

        // Healthy ENFORCED running Sandbox shows no egress banner or list error.
        let healthy = make_row(
            EnvironmentState::Running,
            NetworkPolicyEnforcement::Enforced,
            "",
        );
        assert_eq!(healthy.egress_label(), "Enforced");
        assert_eq!(healthy.status_message, "");
        assert_eq!(sandbox_notice(&healthy).kind, "none");
    }

    #[test]
    fn an_idle_stop_pre_warning_renders_a_warning_banner_while_running() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        assert!(
            idle_stop_warning_text(now - 5, now).contains("is about to stop due to inactivity")
        );
        assert!(
            idle_stop_warning_text(now + 45, now)
                .contains("will stop in about 1 minute due to inactivity")
        );
        assert!(
            idle_stop_warning_text(now + 240, now)
                .contains("will stop in about 4 minutes due to inactivity")
        );

        let warned = environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000061".into(),
            state: EnvironmentState::Running.into(),
            desired_state: DesiredState::Started.into(),
            setup_complete: true,
            idle_stop_seconds: 300,
            idle_stop_at: Some(buffa_types::Timestamp::from_unix(now + 50, 0)).into(),
            ..Default::default()
        });
        let notice = sandbox_notice(&warned);
        assert_eq!(notice.kind, "banner");
        assert_eq!(notice.tone, "warning");
        assert!(notice.text.contains("due to inactivity"), "{}", notice.text);
        assert!(!notice.dismissible);

        let cleared = environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000061".into(),
            state: EnvironmentState::Running.into(),
            desired_state: DesiredState::Started.into(),
            setup_complete: true,
            idle_stop_seconds: 300,
            ..Default::default()
        });
        assert_eq!(sandbox_notice(&cleared).kind, "none");
    }
}
