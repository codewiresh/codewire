//! `cw move ENV --to <TARGET>`: move an environment between hosts
//! (`docs/journeys/local-vm-export.md`).
//!
//! v1 supports moving a local VM to Codewire Cloud (`--to cloud`) while
//! keeping the source local VM intact and stopped. `--to local` and
//! `--to host:<NAME>` are parsed in the same target grammar and fail fast
//! until reverse and host-to-host transfers land.

use super::*;
use crate::commands::progress::terminal_text;
use crate::output::{Capabilities, OutputMode, Status, Style};

/// Destination placement/host for `cw move`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MoveTarget {
    Cloud,
    Local,
    Host(String),
}

impl MoveTarget {
    pub(crate) fn parse(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("cloud") {
            return Ok(Self::Cloud);
        }
        if trimmed.eq_ignore_ascii_case("local") {
            return Ok(Self::Local);
        }
        if let Some(host) = trimmed
            .strip_prefix("host:")
            .or_else(|| trimmed.strip_prefix("HOST:"))
        {
            let host = host.trim();
            anyhow::ensure!(
                !host.is_empty(),
                "invalid --to target `{}`: expected `host:<NAME>` with a non-empty host name",
                terminal_text(trimmed)
            );
            return Ok(Self::Host(host.to_owned()));
        }
        anyhow::bail!(
            "unsupported --to target `{}`: expected `cloud`, `local`, or `host:<NAME>`",
            terminal_text(trimmed)
        );
    }
}

/// Resolve O1 (`--include-home` default): matching architecture (`x86_64` ->
/// `x86_64`) defaults to `true`; cross-architecture (`aarch64` -> `x86_64`)
/// defaults to `false`. Explicit flags always win.
pub(crate) fn resolve_include_home(
    include_home: bool,
    no_include_home: bool,
    source_arch: &str,
    target_arch: &str,
) -> bool {
    if include_home {
        true
    } else if no_include_home {
        false
    } else {
        source_arch.eq_ignore_ascii_case(target_arch)
    }
}

/// Pre-flight plan computed before mutating the source VM or touching the
/// destination host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MovePlan {
    pub(crate) source_name: String,
    pub(crate) destination_name: String,
    pub(crate) source_arch: String,
    pub(crate) target_arch: String,
    pub(crate) include_home: bool,
    pub(crate) exclude_ssh_private_keys: bool,
    pub(crate) include_mounts: bool,
    pub(crate) stop_source: bool,
    pub(crate) source_running: bool,
    pub(crate) notes: Vec<String>,
}

impl MovePlan {
    pub(crate) fn render(&self, style: Style) -> String {
        let mut out = String::new();
        let areas = if self.include_home {
            "/workspace, /home/codewire (scrubbed)"
        } else {
            "/workspace only"
        };
        out.push_str(&format!(
            "{} Move plan: local VM {} ({}) {} cloud Sandbox {} ({})\n",
            style.status(Status::Next),
            terminal_text(&self.source_name),
            terminal_text(&self.source_arch),
            style.glyph(Status::Next),
            terminal_text(&self.destination_name),
            terminal_text(&self.target_arch),
        ));
        out.push_str(&format!("  Included areas: {areas}\n"));
        out.push_str(&format!(
            "  SSH private keys (~/.ssh/id_*): {}\n",
            if self.exclude_ssh_private_keys {
                "excluded (bind an SSH key credential in your Codewire account)"
            } else {
                "included (--include-ssh-keys)"
            }
        ));
        out.push_str(&format!(
            "  Host-mounted folders: {}\n",
            if self.include_mounts {
                "materialized into /workspace (--include-mounts)"
            } else {
                "skipped (pass --include-mounts to include)"
            }
        ));
        if self.source_running {
            out.push_str(&format!(
                "  Source VM state: running ({})\n",
                if self.stop_source {
                    "will be stopped cleanly before capture; source VM is kept"
                } else {
                    "pass --stop or stop it first"
                }
            ));
        } else {
            out.push_str("  Source VM state: stopped (kept intact)\n");
        }
        for note in &self.notes {
            out.push_str(&format!(
                "{} {}\n",
                style.status(Status::Attention),
                terminal_text(note)
            ));
        }
        out
    }
}

pub(crate) async fn handle_move(globals: &Globals, args: MoveArgs) -> anyhow::Result<()> {
    let target = MoveTarget::parse(&args.to)?;
    match target {
        MoveTarget::Local => {
            anyhow::bail!("moving to a local VM is not supported yet");
        }
        MoveTarget::Host(ref host) => {
            anyhow::bail!(
                "moving to host:{} is not supported yet",
                terminal_text(host)
            );
        }
        MoveTarget::Cloud => {}
    }

    let environment = flat::select_environment(
        "move",
        args.environment.clone(),
        args.in_environment.clone(),
        &[],
    )?
    .ok_or_else(|| {
        anyhow::anyhow!(
            "missing environment: `cw move ENV --to cloud` moves a local VM into Codewire Cloud"
        )
    })?;

    match resolve_unified_environment_target(globals, globals.placement, &environment, "move")
        .await?
    {
        UnifiedEnvironmentTarget::Platform(_) => {
            anyhow::bail!(
                "moving a cloud environment is not supported yet (v1 moves local VMs to --to cloud)"
            );
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        UnifiedEnvironmentTarget::NativeLocal(name) => {
            let env = get_native_environment(&name).await?;
            let source_arch = std::env::consts::ARCH.to_owned();
            let target_arch = "x86_64".to_owned();
            let include_home = resolve_include_home(
                args.include_home,
                args.no_include_home,
                &source_arch,
                &target_arch,
            );
            let source_running = matches!(
                codewire_local_vmm::control::v1::EnvironmentState::try_from(env.state),
                Ok(codewire_local_vmm::control::v1::EnvironmentState::Running
                    | codewire_local_vmm::control::v1::EnvironmentState::Starting)
            );

            let mut notes = Vec::new();
            if source_arch != target_arch {
                if include_home {
                    notes.push(format!(
                        "Cross-architecture move ({source_arch} -> {target_arch}) with --include-home: compiled binaries under /home/codewire may not execute on {target_arch}"
                    ));
                } else {
                    notes.push(format!(
                        "Cross-architecture move ({source_arch} -> {target_arch}): /home/codewire skipped by default (pass --include-home to include)"
                    ));
                }
            }
            if env.workspace_input_count > 0 && !args.include_mounts {
                notes.push(
                    "Host-mounted folders are skipped by default; pass --include-mounts to copy them into /workspace"
                        .to_owned(),
                );
            }
            if !env.host_ports.is_empty() {
                notes.push(
                    "Local host port bindings (127.0.0.1) do not transfer to cloud Sandboxes"
                        .to_owned(),
                );
            }

            let plan = MovePlan {
                source_name: env.name.clone(),
                destination_name: args.name.clone().unwrap_or_else(|| env.name.clone()),
                source_arch,
                target_arch,
                include_home,
                exclude_ssh_private_keys: !args.include_ssh_keys,
                include_mounts: args.include_mounts,
                stop_source: args.stop,
                source_running,
                notes,
            };

            let caps = Capabilities::from_process(OutputMode::Text);
            if args.dry_run {
                print!("{}", plan.render(caps.stdout_style()));
                return Ok(());
            }

            if source_running && !args.stop {
                anyhow::bail!(
                    "local VM {} is running; stop it first (`cw --local stop {}`) or pass --stop",
                    terminal_text(&env.name),
                    terminal_text(&env.name),
                );
            }

            // End-to-end capture boot -> EnvironmentImportService upload
            // orchestration wires in once the supervisor CaptureArchive RPC
            // is exposed alongside the cloud import service.
            print!("{}", plan.render(caps.stdout_style()));
            anyhow::bail!(
                "cloud import hydration for `cw move --to cloud` is pending server activation; run with --dry-run to inspect the move plan"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn move_target_parses_cloud_local_and_host_targets() {
        assert_eq!(MoveTarget::parse("cloud").unwrap(), MoveTarget::Cloud);
        assert_eq!(MoveTarget::parse("CLOUD").unwrap(), MoveTarget::Cloud);
        assert_eq!(MoveTarget::parse("local").unwrap(), MoveTarget::Local);
        assert_eq!(
            MoveTarget::parse("host:dev-box").unwrap(),
            MoveTarget::Host("dev-box".to_owned())
        );
        assert!(MoveTarget::parse("host:").is_err());
        assert!(MoveTarget::parse("s3").is_err());
    }

    #[test]
    fn o1_resolve_include_home_respects_arch_defaults_and_explicit_overrides() {
        assert!(resolve_include_home(false, false, "x86_64", "x86_64"));
        assert!(!resolve_include_home(false, false, "aarch64", "x86_64"));
        assert!(resolve_include_home(true, false, "aarch64", "x86_64"));
        assert!(!resolve_include_home(false, true, "x86_64", "x86_64"));
    }

    #[test]
    fn clap_parses_cw_move_flags_and_preserves_cw_export() {
        let cli = crate::Cli::try_parse_from([
            "cw",
            "move",
            "app",
            "--to",
            "cloud",
            "--name",
            "app-cloud",
            "--stop",
            "--dry-run",
            "--disk",
            "40",
        ])
        .unwrap();
        let crate::Command::Move(args) = cli.command else {
            panic!("expected Command::Move");
        };
        assert_eq!(args.environment.as_deref(), Some("app"));
        assert_eq!(args.to, "cloud");
        assert_eq!(args.name.as_deref(), Some("app-cloud"));
        assert!(args.stop);
        assert!(args.dry_run);
        assert!(!args.include_ssh_keys);
        assert_eq!(args.disk_gb, Some(40));

        // --include-home and --no-include-home conflict cleanly.
        assert!(
            crate::Cli::try_parse_from([
                "cw",
                "move",
                "app",
                "--to",
                "cloud",
                "--include-home",
                "--no-include-home",
            ])
            .is_err()
        );

        // Existing `cw export` stays 100% backwards-compatible.
        let export_cli = crate::Cli::try_parse_from(["cw", "export", "app", "--stdout"]).unwrap();
        assert!(matches!(export_cli.command, crate::Command::Export(_)));
    }

    #[test]
    fn move_plan_render_sanitizes_terminal_escapes_and_shows_o2_ssh_default() {
        let plan = MovePlan {
            source_name: "app\u{1b}[2J".to_owned(),
            destination_name: "app-cloud".to_owned(),
            source_arch: "aarch64".to_owned(),
            target_arch: "x86_64".to_owned(),
            include_home: false,
            exclude_ssh_private_keys: true,
            include_mounts: false,
            stop_source: true,
            source_running: true,
            notes: vec!["Cross-architecture move".to_owned()],
        };
        let rendered = plan.render(Style::new(false, crate::output::Charset::Ascii));
        assert!(!rendered.contains('\u{1b}'));
        assert!(rendered.contains("/workspace only"));
        assert!(rendered.contains("excluded (bind an SSH key credential"));
        assert!(rendered.contains("will be stopped cleanly before capture"));
    }
}
