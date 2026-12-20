//! Local-VM setup log presentation for failed `cw create`/`cw start` and
//! `cw logs ENV --setup` (#5475).

use std::fmt::Write as _;

use anyhow::Context as _;
use codewire_local_vmm::setup_log::{
    SetupLogRecord, has_failed_create_setup_log, last_lines, read_setup_log_for_environment,
    read_setup_log_for_failed_create, sanitize_terminal_output,
};
use codewire_local_vmm::supervisor::NativeRuntimeConfig;
use uuid::Uuid;

/// Maximum trailing lines printed inline when `cw create` or `cw start` fails.
pub(crate) const FAILURE_TAIL_LINES: usize = 20;

/// Formats a stored setup log record for `cw logs ENV --setup`.
pub(crate) fn format_setup_log(name: &str, record: &SetupLogRecord) -> String {
    let mut out = String::new();
    let truncated_note = if record.truncated {
        " (last 64 KiB; earlier output truncated)"
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "# local VM {name} · {} {}{truncated_note}",
        record.phase.label(),
        record.status.describe()
    );
    let sanitized = sanitize_terminal_output(&record.output);
    if sanitized.is_empty() {
        out.push_str("(no output)\n");
    } else {
        out.push_str(&sanitized);
        if !sanitized.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// Formats a failed setup record into an inline error message + next-step hint.
pub(crate) fn format_failure_detail(name: &str, record: &SetupLogRecord) -> anyhow::Error {
    let mut message = format!(
        "setup {} {}",
        record.phase.label(),
        record.status.describe()
    );
    let sanitized = sanitize_terminal_output(&record.output);
    let (tail, omitted) = last_lines(&sanitized, FAILURE_TAIL_LINES);
    if !tail.is_empty() {
        let note = if record.truncated {
            " (truncated to last 64 KiB)"
        } else if omitted > 0 {
            " (showing last 20 lines)"
        } else {
            ""
        };
        let _ = write!(message, "\nlast lines of setup output{note}:");
        for line in tail {
            let _ = write!(message, "\n  {line}");
        }
    }
    crate::error_report::with_next_step(anyhow::anyhow!(message), format!("cw logs {name} --setup"))
}

/// Whether a local supervisor failure code may correspond to a failed guest
/// `install_command` or `startup_script`. Unrelated failures (such as
/// `create_name_taken`, registry errors, missing Docker tooling, or missing
/// image disks) must never be replaced with a stale setup log from an earlier
/// attempt.
pub(crate) fn is_setup_log_failure_code(code: Option<&str>) -> bool {
    matches!(
        code,
        Some(
            "create_failed"
                | "create_guest_start_failed"
                | "create_guest_workspace_failed"
                | "create_guest_setup_failed"
                | "start_failed"
                | "start_guest_start_failed"
                | "start_guest_workspace_failed"
                | "start_guest_setup_failed"
                | "guest_start_failed"
                | "guest_workspace_failed"
                | "guest_setup_failed"
        )
    )
}

/// If `failure_code` matches a guest start/setup failure and a failed local
/// setup log exists for `name` (or `environment_id`), replaces the opaque
/// `guest_start_failed` / `create_guest_workspace_failed` message with the
/// command's exit status, last lines of sanitized output, and
/// `cw logs <name> --setup` next-step hint.
pub(crate) fn attach_failure_detail(
    error: anyhow::Error,
    name: &str,
    config: &NativeRuntimeConfig,
    environment_id: Option<Uuid>,
    failure_code: Option<&str>,
) -> anyhow::Error {
    if !is_setup_log_failure_code(failure_code) {
        return error;
    }
    let record = find_setup_log(config, name, environment_id)
        .ok()
        .flatten()
        .filter(|record| !record.status.is_success());
    match record {
        Some(record) => format_failure_detail(name, &record),
        None => error,
    }
}

/// Same as [`attach_failure_detail`], resolving the runtime config from the
/// current environment.
pub(crate) fn attach_failure_detail_from_env(
    error: anyhow::Error,
    name: &str,
    environment_id: Option<Uuid>,
    failure_code: Option<&str>,
) -> anyhow::Error {
    if !is_setup_log_failure_code(failure_code) {
        return error;
    }
    let Ok(config) = super::native_runtime_config() else {
        return error;
    };
    attach_failure_detail(error, name, &config, environment_id, failure_code)
}

/// Whether a failed-create setup log is retained locally for `name`.
pub(crate) fn has_failed_create_for_name(name: &str) -> bool {
    super::native_runtime_config()
        .ok()
        .is_some_and(|config| has_failed_create_setup_log(&config, name))
}

/// Reads and prints a local VM's stored `0600` setup log for `cw logs ENV --setup`
/// without starting the local supervisor.
pub(crate) fn read_local_setup_log_text(
    config: &NativeRuntimeConfig,
    environment: &str,
) -> anyhow::Result<String> {
    let indexed = resolve_indexed_local_environment(config, environment)?;
    if let Some((env_id, display_name)) = indexed {
        return match read_setup_log_for_environment(config, env_id)
            .context("read local VM setup log")?
        {
            Some(record) => Ok(format_setup_log(&display_name, &record)),
            None => Ok(format!(
                "No setup log for local VM {display_name} (no install_command or startup_script output was recorded).\n"
            )),
        };
    }
    if let Some(record) = read_setup_log_for_failed_create(config, environment)
        .context("read failed create setup log")?
    {
        return Ok(format_setup_log(environment, &record));
    }
    anyhow::bail!("no local VM or setup log named {environment}")
}

/// `cw logs ENV --setup` entry point for local VMs.
pub(crate) fn print_local_setup_logs(environment: &str) -> anyhow::Result<()> {
    let config = super::native_runtime_config()?;
    let text = read_local_setup_log_text(&config, environment)?;
    print!("{text}");
    Ok(())
}

fn find_setup_log(
    config: &NativeRuntimeConfig,
    name: &str,
    environment_id: Option<Uuid>,
) -> anyhow::Result<Option<SetupLogRecord>> {
    if let Some(id) = environment_id
        && let Some(record) = read_setup_log_for_environment(config, id)?
    {
        return Ok(Some(record));
    }
    if let Some((id, _)) = resolve_indexed_local_environment(config, name)?
        && let Some(record) = read_setup_log_for_environment(config, id)?
    {
        return Ok(Some(record));
    }
    Ok(read_setup_log_for_failed_create(config, name)?)
}

fn resolve_indexed_local_environment(
    config: &NativeRuntimeConfig,
    target_ref: &str,
) -> anyhow::Result<Option<(Uuid, String)>> {
    let index = match codewire_local_vmm::supervisor::read_environment_index(&config.root) {
        Ok(index) => index.unwrap_or_default(),
        Err(_) => return Ok(None),
    };
    let wanted_id = Uuid::parse_str(target_ref).ok();
    for env in index {
        let matched = match wanted_id {
            Some(wanted) => env.id == wanted.to_string(),
            None => env.name == target_ref,
        };
        if matched && let Ok(id) = Uuid::parse_str(&env.id) {
            return Ok(Some((id, env.name)));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use codewire_local_vmm::setup_log::{
        SETUP_LOG_DIRECTORY, SetupExitStatus, SetupPhase, failed_create_setup_log_name,
    };

    use super::*;

    fn test_config() -> (tempfile::TempDir, NativeRuntimeConfig) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("native-v1");
        std::fs::create_dir_all(root.join(codewire_local_vmm::ENGINE_DIRECTORY)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(
                root.join(codewire_local_vmm::ENGINE_DIRECTORY),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        let config = NativeRuntimeConfig {
            root: root.clone(),
            artifact_root: root.join("artifacts"),
            artifact_lock: root.join("artifacts.lock.json"),
            credential_authority_root: dir.path().join("creds"),
            executable: dir.path().join("cw"),
            mesh_data_dir: dir.path().join("mesh"),
            platform_config_dir: dir.path().join("platform"),
        };
        (dir, config)
    }

    #[test]
    fn failed_install_attaches_exit_code_last_lines_and_logs_setup_hint() {
        let (_dir, config) = test_config();
        let engine_dir = config.root.join(codewire_local_vmm::ENGINE_DIRECTORY);
        let setup_dir = engine_dir.join(SETUP_LOG_DIRECTORY);
        std::fs::create_dir_all(&setup_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&engine_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&setup_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let record = SetupLogRecord {
            phase: SetupPhase::Install,
            status: SetupExitStatus::Exited(42),
            truncated: false,
            output: b"\x1b[31mcompiling...\x1b[0m\nerror: missing-pkg\n".to_vec(),
        };
        let path = setup_dir.join(failed_create_setup_log_name("app").unwrap());
        std::fs::write(&path, record.encode_file().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let err = attach_failure_detail(
            anyhow::anyhow!("guest_start_failed"),
            "app",
            &config,
            None,
            Some("create_failed"),
        );
        let rendered = crate::error_report::render(
            &err,
            crate::output::Style::new(false, crate::output::Charset::Unicode),
        );
        assert!(
            rendered.contains("Setup install_command exited with status 42"),
            "{rendered}"
        );
        assert!(rendered.contains("error: missing-pkg"), "{rendered}");
        assert!(
            !rendered.contains('\x1b'),
            "ANSI escapes must be stripped: {rendered}"
        );
        assert!(rendered.contains("cw logs app --setup"), "{rendered}");

        let logs_output = read_local_setup_log_text(&config, "app").unwrap();
        assert!(
            logs_output.contains("# local VM app · install_command exited with status 42"),
            "{logs_output}"
        );
        assert!(logs_output.contains("compiling..."), "{logs_output}");
        assert!(logs_output.contains("error: missing-pkg"), "{logs_output}");
        assert!(!logs_output.contains('\x1b'), "{logs_output}");
    }

    #[test]
    fn failure_detail_caps_inline_output_at_last_twenty_lines() {
        let mut raw = Vec::new();
        for i in 1..=35 {
            raw.extend_from_slice(format!("line-{i}\n").as_bytes());
        }
        let record = SetupLogRecord {
            phase: SetupPhase::Install,
            status: SetupExitStatus::Exited(1),
            truncated: false,
            output: raw,
        };
        let err = format_failure_detail("app", &record);
        let rendered = crate::error_report::render(
            &err,
            crate::output::Style::new(false, crate::output::Charset::Unicode),
        );
        assert!(!rendered.contains("line-15\n"), "{rendered}");
        assert!(rendered.contains("line-16"), "{rendered}");
        assert!(rendered.contains("line-35"), "{rendered}");
        assert!(rendered.contains("showing last 20 lines"), "{rendered}");
    }

    #[test]
    fn write_environment_setup_log_is_ignored_when_exit_was_zero() {
        let (_dir, config) = test_config();
        let engine_dir = config.root.join(codewire_local_vmm::ENGINE_DIRECTORY);
        let setup_dir = engine_dir.join(SETUP_LOG_DIRECTORY);
        std::fs::create_dir_all(&setup_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&engine_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&setup_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let env_id = Uuid::new_v4();
        let ok_record = SetupLogRecord {
            phase: SetupPhase::Install,
            status: SetupExitStatus::Exited(0),
            truncated: false,
            output: b"all good\n".to_vec(),
        };
        let path = setup_dir.join(codewire_local_vmm::setup_log::environment_setup_log_name(
            env_id,
        ));
        std::fs::write(&path, ok_record.encode_file().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = attach_failure_detail(
            anyhow::anyhow!("some other error"),
            "app",
            &config,
            Some(env_id),
            Some("start_failed"),
        );
        assert_eq!(err.to_string(), "some other error");
    }

    #[tokio::test]
    async fn failed_create_lifecycle_failure_keeps_next_step_out_of_sentence() {
        let (_dir, config) = test_config();
        let engine_dir = config.root.join(codewire_local_vmm::ENGINE_DIRECTORY);
        let setup_dir = engine_dir.join(SETUP_LOG_DIRECTORY);
        std::fs::create_dir_all(&setup_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&engine_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&setup_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let record = SetupLogRecord {
            phase: SetupPhase::Install,
            status: SetupExitStatus::Exited(42),
            truncated: false,
            output: b"\x1b[31mcompiling...\x1b[0m\nerror: missing-pkg\n".to_vec(),
        };
        let path = setup_dir.join(failed_create_setup_log_name("app").unwrap());
        std::fs::write(&path, record.encode_file().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let err = attach_failure_detail(
            anyhow::anyhow!("guest_start_failed"),
            "app",
            &config,
            None,
            Some("create_failed"),
        );
        let reported = super::super::lifecycle::lifecycle_failure(
            "create",
            "app",
            Some("Starting the VM"),
            err,
            false,
        )
        .await;
        let rendered = crate::error_report::render(
            &reported,
            crate::output::Style::new(false, crate::output::Charset::Unicode),
        );
        assert_eq!(
            rendered,
            concat!(
                "✗ Couldn't create app at \"Starting the VM\": setup install_command exited with status 42\n",
                "last lines of setup output:\n",
                "  compiling...\n",
                "  error: missing-pkg\n",
                "→ cw logs app --setup\n",
            )
        );
        assert!(
            !rendered.contains('\x1b'),
            "piped output must carry no ANSI escapes: {rendered:?}"
        );
        let ascii = crate::error_report::render(
            &reported,
            crate::output::Style::new(false, crate::output::Charset::Ascii),
        );
        assert!(ascii.starts_with(
            "x Couldn't create app at \"Starting the VM\": setup install_command exited with status 42\n"
        ));
        assert!(ascii.ends_with("-> cw logs app --setup\n"));
        assert!(!ascii.contains('\x1b'));
    }

    #[test]
    fn failed_start_with_state_preserves_setup_detail_and_single_next_step() {
        let (_dir, config) = test_config();
        let engine_dir = config.root.join(codewire_local_vmm::ENGINE_DIRECTORY);
        let setup_dir = engine_dir.join(SETUP_LOG_DIRECTORY);
        std::fs::create_dir_all(&setup_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&engine_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&setup_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let env_id = Uuid::new_v4();
        let record = SetupLogRecord {
            phase: SetupPhase::Startup,
            status: SetupExitStatus::FailedToStart,
            truncated: false,
            output: b"failed to start workspace startup script\n".to_vec(),
        };
        let path = setup_dir.join(codewire_local_vmm::setup_log::environment_setup_log_name(
            env_id,
        ));
        std::fs::write(&path, record.encode_file().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let err = attach_failure_detail(
            anyhow::anyhow!("guest_start_failed"),
            "app",
            &config,
            Some(env_id),
            Some("start_guest_workspace_failed"),
        );
        let reported = super::super::lifecycle::with_state(
            "start app at \"Starting the VM\"",
            &err,
            "app reports state error; inspect it with `cw --local info app`",
        );
        let rendered = crate::error_report::render(
            &reported,
            crate::output::Style::new(false, crate::output::Charset::Unicode),
        );
        assert_eq!(
            rendered,
            concat!(
                "✗ Couldn't start app at \"Starting the VM\": setup startup_script failed to start\n",
                "last lines of setup output:\n",
                "  failed to start workspace startup script\n",
                "app reports state error; inspect it with `cw --local info app`\n",
                "→ cw logs app --setup\n",
            )
        );
    }

    #[test]
    fn unrelated_failure_codes_do_not_attach_stale_setup_log() {
        let (_dir, config) = test_config();
        let engine_dir = config.root.join(codewire_local_vmm::ENGINE_DIRECTORY);
        let setup_dir = engine_dir.join(SETUP_LOG_DIRECTORY);
        std::fs::create_dir_all(&setup_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&engine_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&setup_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stale = SetupLogRecord {
            phase: SetupPhase::Install,
            status: SetupExitStatus::Exited(42),
            truncated: false,
            output: b"stale error\n".to_vec(),
        };
        let path = setup_dir.join(failed_create_setup_log_name("app").unwrap());
        std::fs::write(&path, stale.encode_file().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        for unrelated in [
            None,
            Some("create_name_taken"),
            Some("create_registry_transport"),
            Some("create_guest_docker_tooling_missing"),
            Some("create_vm_start_refused"),
            Some("start_image_disk"),
            Some("start_vm_start_refused"),
        ] {
            let err = attach_failure_detail(
                anyhow::anyhow!("real failure"),
                "app",
                &config,
                None,
                unrelated,
            );
            assert_eq!(
                err.to_string(),
                "real failure",
                "stale setup log must not hijack {unrelated:?}"
            );
        }

        for matching in [
            "create_failed",
            "create_guest_start_failed",
            "create_guest_workspace_failed",
            "create_guest_setup_failed",
            "start_failed",
            "start_guest_start_failed",
            "start_guest_workspace_failed",
            "start_guest_setup_failed",
        ] {
            let err = attach_failure_detail(
                anyhow::anyhow!("guest_start_failed"),
                "app",
                &config,
                None,
                Some(matching),
            );
            assert!(
                format!("{err:#}").contains("setup install_command exited with status 42"),
                "matching code {matching} should attach setup log"
            );
        }
    }

    #[test]
    fn logs_help_documents_local_vm_setup_logs() {
        let mut root = crate::cli_command();
        let logs = root
            .find_subcommand_mut("logs")
            .expect("logs subcommand exists");
        let help = logs.render_long_help().to_string();
        assert!(help.contains("local VM"), "{help}");
        assert!(!help.contains("(cloud environments)"), "{help}");
        assert!(!help.contains("startup steps (cloud)"), "{help}");
    }
}
