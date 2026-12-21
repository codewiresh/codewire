//! Interactive fuzzy VM, Sessions & Attention picker entrypoint (`cw ui --picker`).
//!
//! Used directly (`cw ui --picker`) to jump straight to the overlay switcher
//! without auto-attaching, or with `--emit-target` by external multiplexers
//! such as Herdr to capture a machine-readable attach target on stdout while
//! keeping all interactive UI and prompts on stderr.

use super::console::{
    SwitchOutcome, collect_switcher_environments, execute_switcher_action,
    handle_new_environment_flow,
};
use super::place::{SessionPlace, session_reference};
use super::switcher::{WorkspaceSwitcher, run_switcher_overlay};
use super::{
    AttachKind, EnvironmentSessionTarget, EnvironmentSessionView, attach_environment_session,
};
use crate::commands::Globals;
use crate::commands::osc_bridge::SessionPlacement;
use crate::output::{Capabilities, Interaction, OutputMode, Picker, PickerOutcome, PickerRow};

/// Machine-readable target emitted to stdout by `cw ui --picker --emit-target`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmittedPickerTarget {
    pub(crate) placement: SessionPlacement,
    pub(crate) environment: String,
    pub(crate) session_id: String,
    pub(crate) session_name: String,
}

impl EmittedPickerTarget {
    pub(crate) fn from_selection(
        target: &EnvironmentSessionTarget,
        session: &EnvironmentSessionView,
    ) -> Self {
        let place = SessionPlace::of(target);
        let environment = sanitize_tsv_field(&target.current_target().target_ref);
        let fallback_env = sanitize_tsv_field(&place.environment);
        let environment = if environment.is_empty() {
            fallback_env
        } else {
            environment
        };
        let session_id = sanitize_tsv_field(&session.session_id);
        let session_name = sanitize_tsv_field(&session_reference(session));
        Self {
            placement: place.placement_kind,
            environment,
            session_id,
            session_name,
        }
    }

    /// Formats a single tab-separated line safe for POSIX `sh` `IFS=$'\t' read`:
    /// `attach\t<placement>\t<env>\t<session_id>\t<session_name>`.
    pub(crate) fn format_tsv(&self) -> String {
        format!(
            "attach\t{}\t{}\t{}\t{}",
            self.placement.as_token(),
            sanitize_tsv_field(&self.environment),
            sanitize_tsv_field(&self.session_id),
            sanitize_tsv_field(&self.session_name),
        )
    }
}

fn sanitize_tsv_field(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control() && *ch != '\t')
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Entrypoint for `cw ui --picker [--emit-target]`.
pub(crate) async fn handle_picker_command(
    globals: &Globals,
    emit_target: bool,
) -> anyhow::Result<()> {
    let caps = Capabilities::from_process(OutputMode::Text);
    if !(caps.interactive && caps.live) {
        anyhow::bail!(
            "`cw ui --picker` requires an interactive terminal (stdin and stderr must be a TTY)"
        );
    }

    let Some((target, session)) = run_picker_loop(globals, &caps).await? else {
        return Ok(());
    };

    if emit_target {
        let emitted = EmittedPickerTarget::from_selection(&target, &session);
        println!("{}", emitted.format_tsv());
        return Ok(());
    }

    let _ = attach_environment_session(globals, target, session, AttachKind::Attach, None, &mut 0)
        .await?;
    Ok(())
}

async fn run_picker_loop(
    globals: &Globals,
    caps: &Capabilities,
) -> anyhow::Result<Option<(EnvironmentSessionTarget, EnvironmentSessionView)>> {
    let mut current_envs = collect_switcher_environments(globals).await?;
    if current_envs.is_empty() {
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
        return match crate::output::run_picker(picker, caps)? {
            PickerOutcome::Chosen(0) => handle_new_environment_flow(globals).await,
            PickerOutcome::Chosen(_) | PickerOutcome::Canceled | PickerOutcome::Unavailable => {
                Ok(None)
            }
        };
    }

    loop {
        let mut switcher = WorkspaceSwitcher::new(current_envs.clone(), None, None);
        match run_switcher_overlay(&mut switcher, caps)? {
            Interaction::Canceled | Interaction::Unavailable => return Ok(None),
            Interaction::Done(action) => {
                match execute_switcher_action(globals, &current_envs, action).await? {
                    Some(SwitchOutcome::Switch {
                        target, session, ..
                    }) => return Ok(Some((*target, *session))),
                    Some(SwitchOutcome::ToggleSidebar) => {
                        // Layout toggling applies to live attach, not the standalone picker.
                    }
                    Some(SwitchOutcome::Exit | SwitchOutcome::Stay) => return Ok(None),
                    None => {
                        current_envs = collect_switcher_environments(globals).await?;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emitted_target_formats_clean_tsv_for_each_placement() {
        let cases = [
            (
                SessionPlacement::Local,
                "api-dev",
                "sess-1234",
                "claude",
                "attach\tlocal\tapi-dev\tsess-1234\tclaude",
            ),
            (
                SessionPlacement::Cloud,
                "staging-repro",
                "sess-5678",
                "codex",
                "attach\tcloud\tstaging-repro\tsess-5678\tcodex",
            ),
            (
                SessionPlacement::Host,
                "dev-box",
                "sess-9012",
                "shell",
                "attach\thost\tdev-box\tsess-9012\tshell",
            ),
        ];
        for (placement, env, sess_id, sess_name, expected) in cases {
            let target = EmittedPickerTarget {
                placement,
                environment: env.into(),
                session_id: sess_id.into(),
                session_name: sess_name.into(),
            };
            assert_eq!(target.format_tsv(), expected);
        }
    }

    #[test]
    fn emitted_target_strips_tabs_newlines_and_control_bytes() {
        let target = EmittedPickerTarget {
            placement: SessionPlacement::Cloud,
            environment: "web\tprod\n\x1b[31m".into(),
            session_id: "sid\r\n123\x07".into(),
            session_name: " claude\tmain\n ".into(),
        };
        let line = target.format_tsv();
        assert_eq!(line.split('\t').count(), 5);
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        assert!(!line.contains('\x1b'));
        assert!(!line.contains('\x07'));
        assert_eq!(line, "attach\tcloud\twebprod[31m\tsid123\tclaudemain");
    }
}
