//! A hosted environment's setup, as a session launch sees it (#4767). A
//! setup that failed leaves the environment usable: `cw shell` and `cw run`
//! say the step it failed at and go on, so a person can fix it there. While
//! setup runs, the server refuses sessions; `cw` says so before launching.

use super::*;
use crate::commands::progress::terminal_text;
use crate::output::Status;

/// The prefix the setup worker puts before a failed step's error, and that
/// step in the words of the setup's step list, as the dashboard says them
/// (`codewire-dashboard-web`'s `environment_connect/notice.rs`).
const FAILED_STEPS: [(&str, &str); 3] = [
    ("health check: ", "Checking sidecar readiness"),
    ("git clone: ", "Cloning repositories"),
    ("install: ", "Running install command"),
];

/// What a running environment's setup means for a session launched now.
#[derive(Debug, PartialEq, Eq)]
enum Setup {
    /// Complete, or the environment is not running: the launch decides.
    Ready,
    /// Failed: the launch goes on under this line.
    Failed(String),
    /// Still running, a first setup or a retry: the server refuses sessions.
    Running,
}

/// Setup state captured from an environment lookup that already ran (e.g.
/// `list_environments` or `get_environment`), avoiding a redundant serial
/// `GetEnvironment` RPC before `cw shell` or `cw run`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SetupSnapshot {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) running: bool,
    pub(crate) setup_complete: bool,
    pub(crate) setup_error: String,
}

impl SetupSnapshot {
    pub(crate) fn from_presentation(environment: &crate::presentation::Environment) -> Self {
        Self {
            id: environment.id.clone(),
            name: environment.name.clone().unwrap_or_default(),
            running: environment.state == "running",
            setup_complete: environment.setup_complete,
            setup_error: environment.setup_error.clone().unwrap_or_default(),
        }
    }

    fn setup(&self) -> Setup {
        if self.setup_complete || !self.running {
            return Setup::Ready;
        }
        match failed_line(&self.setup_error) {
            Some(line) => Setup::Failed(line),
            None => Setup::Running,
        }
    }

    fn display_name(&self) -> String {
        match terminal_text(&self.name) {
            name if name.is_empty() => self.id.clone(),
            name => name,
        }
    }
}

fn setup_of(environment: &codewire_client::Environment) -> Setup {
    if environment.setup_complete
        || environment.state.as_known() != Some(codewire_client::EnvironmentState::Running)
    {
        return Setup::Ready;
    }
    match failed_line(&environment.setup_error) {
        Some(line) => Setup::Failed(line),
        None => Setup::Running,
    }
}

/// The recorded failure as the dashboard says it: the step it failed at,
/// when the error names one, and the error without that prefix.
fn failed_line(error: &str) -> Option<String> {
    let error = terminal_text(&without_escapes(error));
    if error.is_empty() {
        return None;
    }
    Some(
        FAILED_STEPS
            .iter()
            .find_map(|(prefix, step)| {
                error
                    .strip_prefix(prefix)
                    .map(|rest| format!("Setup failed at {step}: {rest}"))
            })
            .unwrap_or_else(|| format!("Setup failed: {error}")),
    )
}

/// `text` without terminal escape sequences: ESC and what follows it up to
/// its final byte, so none of a sequence's text is left behind.
fn without_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.next() {
            // CSI: parameters, then one final byte in `@`..=`~`.
            Some('[') => {
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            // OSC: up to BEL or ST.
            Some(']') => {
                while let Some(c) = chars.next() {
                    if c == '\x07' || (c == '\x1b' && chars.next_if_eq(&'\\').is_some()) {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// The failed setup's line, then the command that runs it again once it is
/// fixed in the session that follows.
fn failed_warning(line: &str, name: &str, style: crate::output::Style) -> String {
    format!(
        "{} {line}\n{} cw retry {name}\n",
        style.status(Status::Attention),
        style.status(Status::Next)
    )
}

// Not led by the name: the error line capitalises its first letter.
fn setup_running(name: &str) -> String {
    format!(
        "The setup of {name} is running; wait for it, or follow it with `cw logs {name} --setup --follow`"
    )
}

pub(super) async fn ready_for_run(target: &EnvironmentSessionTarget) -> anyhow::Result<()> {
    let EnvironmentSessionTarget::Platform {
        org_id,
        environment_id,
        setup,
        client,
        ..
    } = target
    else {
        return Ok(());
    };
    ready_or_cached(client, org_id, environment_id, setup.as_ref()).await
}

/// Uses an already-fetched [`SetupSnapshot`] when present, falling back to a
/// live `GetEnvironment` RPC only when the lookup did not carry setup state.
pub(crate) async fn ready_or_cached(
    client: &codewire_client::CodewireClient,
    org_id: &str,
    environment_id: &str,
    snapshot: Option<&SetupSnapshot>,
) -> anyhow::Result<()> {
    if let Some(snapshot) = snapshot {
        return check_setup(snapshot.setup(), &snapshot.display_name());
    }
    ready(client, org_id, environment_id).await
}

fn check_setup(setup: Setup, name: &str) -> anyhow::Result<()> {
    match setup {
        Setup::Ready => Ok(()),
        Setup::Failed(line) => {
            let style = crate::output::Capabilities::from_process(crate::output::OutputMode::Text)
                .stderr_style();
            eprint!("{}", failed_warning(&line, name, style));
            Ok(())
        }
        Setup::Running => anyhow::bail!(setup_running(name)),
    }
}

/// Before a session launch in a hosted environment: a warning under a failed
/// setup, a refusal while setup runs. When the environment can't be read,
/// the launch itself says what is wrong.
pub(crate) async fn ready(
    client: &codewire_client::CodewireClient,
    org_id: &str,
    environment_id: &str,
) -> anyhow::Result<()> {
    let Ok((environment, _)) = restart::ask_environment(client, org_id, environment_id).await
    else {
        return Ok(());
    };
    let name = match terminal_text(&environment.name) {
        name if name.is_empty() => environment.id.clone(),
        name => name,
    };
    check_setup(setup_of(&environment), &name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use codewire_client::EnvironmentState;

    fn environment(
        state: EnvironmentState,
        complete: bool,
        error: &str,
    ) -> codewire_client::Environment {
        codewire_client::Environment {
            id: "env_demo".into(),
            name: "app".into(),
            state: state.into(),
            setup_complete: complete,
            setup_error: error.into(),
            ..Default::default()
        }
    }

    #[test]
    fn a_failed_setup_names_its_step_as_the_dashboard_does() {
        assert_eq!(
            failed_line("install: workspace exec exited 1").as_deref(),
            Some("Setup failed at Running install command: workspace exec exited 1")
        );
        assert_eq!(
            failed_line("git clone: authentication failed").as_deref(),
            Some("Setup failed at Cloning repositories: authentication failed")
        );
        // An error that names no step is said as written, on one line.
        assert_eq!(
            failed_line("ports: refused\n\x1b[31m\x1b]8;;https://x\x07").as_deref(),
            Some("Setup failed: ports: refused")
        );
        assert_eq!(failed_line(" \n"), None);
    }

    #[test]
    fn a_failed_setup_warning_names_the_retry() {
        let style = crate::output::Style::new(false, crate::output::Charset::Unicode);
        assert_eq!(
            failed_warning(
                "Setup failed at Running install command: exited 1",
                "app",
                style
            ),
            "! Setup failed at Running install command: exited 1\n→ cw retry app\n"
        );
    }

    #[test]
    fn a_session_waits_only_for_a_running_setup() {
        let running = EnvironmentState::Running;
        assert_eq!(setup_of(&environment(running, true, "")), Setup::Ready);
        assert_eq!(setup_of(&environment(running, false, "")), Setup::Running);
        assert_eq!(setup_of(&environment(running, false, "  ")), Setup::Running);
        assert_eq!(
            setup_of(&environment(running, false, "install: exited 1")),
            Setup::Failed("Setup failed at Running install command: exited 1".into())
        );
        // Starting, stopped or failed environments are the launch's to refuse.
        for state in [
            EnvironmentState::Starting,
            EnvironmentState::Stopped,
            EnvironmentState::Error,
        ] {
            assert_eq!(
                setup_of(&environment(state, false, "")),
                Setup::Ready,
                "{state:?}"
            );
        }
        assert_eq!(
            setup_running("app"),
            "The setup of app is running; wait for it, or follow it with `cw logs app --setup --follow`"
        );
    }

    #[test]
    fn setup_snapshot_matches_live_setup_classification() {
        let mut env = crate::presentation::Environment {
            id: "env_demo".into(),
            name: Some("testcw2".into()),
            state: "running".into(),
            setup_complete: true,
            setup_error: None,
            ..Default::default()
        };
        let ready = SetupSnapshot::from_presentation(&env);
        assert_eq!(ready.setup(), Setup::Ready);
        assert!(check_setup(ready.setup(), &ready.display_name()).is_ok());

        env.setup_complete = false;
        let running = SetupSnapshot::from_presentation(&env);
        assert_eq!(running.setup(), Setup::Running);
        let err = check_setup(running.setup(), &running.display_name())
            .unwrap_err()
            .to_string();
        assert!(err.contains("setup of testcw2 is running"), "{err}");

        env.setup_error = Some("install: exited 1".into());
        let failed = SetupSnapshot::from_presentation(&env);
        assert_eq!(
            failed.setup(),
            Setup::Failed("Setup failed at Running install command: exited 1".into())
        );
    }
}
