//! The next step for a local create, start or restore that the supervisor
//! refused for agent interception: for a state disk that couldn't be cleared
//! (#6277), the command that shows in the supervisor's log which step failed.

use codewire_local_vmm::supervisor_client::operation_error_code;

use super::super::native_runtime_config;

/// `error` for the operation `status` failed, carrying the command that
/// explains the refusal as its next step.
pub(in crate::commands) fn with_refusal_step(
    error: anyhow::Error,
    status: &tonic::Status,
) -> anyhow::Error {
    with_step(error, status, || {
        native_runtime_config().ok().map(|config| Files {
            supervisor_log: shell_word(&config.supervisor_log().display().to_string()),
        })
    })
}

/// The real files a refusal's step names, each as one shell word.
struct Files {
    supervisor_log: String,
}

fn with_step(
    error: anyhow::Error,
    status: &tonic::Status,
    files: impl FnOnce() -> Option<Files>,
) -> anyhow::Error {
    let Some(code) = operation_error_code(status) else {
        return error;
    };
    let Some(step) = refusal_step(code, files) else {
        return error;
    };
    crate::error_report::with_next_step(error, step)
}

/// `path` as one shell word: as it is when every character is safe, else in
/// single quotes. Only a `CODEWIRE_NATIVE_STATE_ROOT` can put a space or a
/// metacharacter in it.
fn shell_word(path: &str) -> String {
    let safe = |byte: u8| byte.is_ascii_alphanumeric() || b"/._-+,:@%=~".contains(&byte);
    if !path.is_empty() && path.bytes().all(safe) {
        return path.to_owned();
    }
    format!("'{}'", path.replace('\'', "'\\''"))
}

/// The command that explains the refusal named by `code`.
fn refusal_step(code: &str, files: impl FnOnce() -> Option<Files>) -> Option<String> {
    // Only the supervisor's log names the step a failed clear stopped at: the
    // last such line, read across the rotated file and the current one.
    if code.ends_with("_state_disk_not_cleared") {
        return files().map(|files| {
            let log = files.supervisor_log;
            format!("grep -hs 'state_disk_clear outcome=failed' {log}.1 {log} | tail -n 1")
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use codewire_local_vmm::control::v1 as local;
    use codewire_local_vmm::supervisor_client::operation_outcome;

    use super::*;
    use crate::output::{Charset, Style};

    fn files() -> Option<Files> {
        Some(Files {
            supervisor_log: "/home/u/.codewire/native-v1/logs/supervisor.log".to_owned(),
        })
    }

    fn step(code: &str) -> Option<String> {
        refusal_step(code, files)
    }

    /// What `cw` prints for an operation the supervisor failed with `code`.
    fn printed(code: &str) -> String {
        let status = operation_outcome(local::Operation {
            operation_id: "op-1".to_owned(),
            phase: local::OperationPhase::Failed as i32,
            error_code: code.to_owned(),
            ..Default::default()
        })
        .unwrap_err();
        let error = anyhow::anyhow!("couldn't start w: {}", status.message());
        crate::error_report::render(
            &with_step(error, &status, files),
            Style::new(false, Charset::Unicode),
        )
    }

    #[test]
    fn retired_switch_refusals_offer_no_switch_file_command() {
        for code in [
            "start_intercept_unavailable",
            "create_intercept_unavailable",
            "start_restore_interception_switched_on",
            "start_restore_interception_switched_off",
        ] {
            assert_eq!(step(code), None, "{code}");
        }
    }

    #[test]
    fn a_failed_clear_names_the_log_line_that_holds_its_step() {
        for code in [
            "start_state_disk_not_cleared",
            "create_state_disk_not_cleared",
        ] {
            assert_eq!(
                step(code).as_deref(),
                Some(
                    "grep -hs 'state_disk_clear outcome=failed' /home/u/.codewire/native-v1/logs/supervisor.log.1 /home/u/.codewire/native-v1/logs/supervisor.log | tail -n 1"
                ),
                "{code}"
            );
        }
        // A quoted path takes the rotated file's suffix outside its quotes.
        let quoted = refusal_step("start_state_disk_not_cleared", || {
            Some(Files {
                supervisor_log: shell_word("/srv/my state/logs/supervisor.log"),
            })
        });
        assert_eq!(
            quoted.as_deref(),
            Some(
                "grep -hs 'state_disk_clear outcome=failed' '/srv/my state/logs/supervisor.log'.1 '/srv/my state/logs/supervisor.log' | tail -n 1"
            )
        );
    }

    #[test]
    fn each_uncleared_disk_refusal_prints_its_code_and_its_ways_out_in_order() {
        for code in [
            "start_state_disk_not_cleared",
            "create_state_disk_not_cleared",
            "start_checkpoint_disk_uncleared",
            "create_checkpoint_disk_uncleared",
        ] {
            let text = printed(code);
            assert!(text.contains(&format!("failed: {code} (")), "{text}");
            assert!(text.contains("a platform profile refuses"), "{text}");
            let order = if code.ends_with("_state_disk_not_cleared") {
                assert!(
                    text.contains("/home/u/.codewire/native-v1/logs/supervisor.log"),
                    "{text}"
                );
                [
                    "start it again",
                    "--start-with-uncleared-disk once",
                    "recreate it",
                ]
            } else {
                [
                    "sign the provider out",
                    "--start-with-uncleared-disk once",
                    "cw checkpoint rm",
                ]
            };
            let at: Vec<usize> = order
                .iter()
                .map(|way| text.find(way).unwrap_or_else(|| panic!("{way}: {text}")))
                .collect();
            assert!(at.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
        }
    }

    #[test]
    fn a_path_a_shell_would_split_is_quoted() {
        assert_eq!(
            shell_word("/home/u/.codewire/native-v1/logs/supervisor.log"),
            "/home/u/.codewire/native-v1/logs/supervisor.log"
        );
        assert_eq!(
            shell_word("/srv/my state/logs/supervisor.log"),
            "'/srv/my state/logs/supervisor.log'"
        );
        assert_eq!(
            shell_word("/srv/it's/logs/supervisor.log"),
            "'/srv/it'\\''s/logs/supervisor.log'"
        );
    }

    #[test]
    fn any_other_failure_has_no_refusal_step() {
        for code in [
            "start_prepare_failed",
            "start_host_port_unavailable",
            "unknown",
        ] {
            assert_eq!(step(code), None, "{code}");
        }
    }
}
