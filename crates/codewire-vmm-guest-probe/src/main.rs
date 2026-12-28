#[cfg(target_os = "linux")]
use std::ffi::{OsStr, OsString};
#[cfg(target_os = "linux")]
use std::path::Path;

fn main() {
    #[cfg(target_os = "linux")]
    let fatal_vm_init_failure = is_vm_init_invocation(
        &std::env::args_os().skip(1).collect::<Vec<_>>(),
        std::process::id(),
    );
    if let Err(error) = entrypoint() {
        #[cfg(target_os = "linux")]
        if let Some(failed) =
            error.downcast_ref::<codewire_vmm_guest_probe::exec_failure::ExecFailed>()
        {
            eprintln!("{failed}");
            std::process::exit(failed.exit_code());
        }
        let failure_line = format!("codewire guest probe failed: {error:#}");
        eprintln!("{failure_line}");
        #[cfg(target_os = "linux")]
        codewire_vmm_guest_probe::guest::report_hosted_boot_failure(&failure_line);
        #[cfg(target_os = "linux")]
        if fatal_vm_init_failure {
            codewire_vmm_guest_probe::guest::halt_after_init_failure();
        }
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn is_firmware_init_arg(arg: &OsStr) -> bool {
    let Some(text) = arg.to_str() else {
        return false;
    };
    let Some((key, value)) = text.strip_prefix("--").unwrap_or(text).split_once('=') else {
        return false;
    };
    !value.is_empty() && matches!(key, "oak-dice" | "oak-dice-length" | "oak-event-log")
}

#[cfg(target_os = "linux")]
fn is_vm_init_invocation(args: &[OsString], pid: u32) -> bool {
    pid == 1 && args.iter().all(|arg| is_firmware_init_arg(arg))
}

#[cfg(target_os = "linux")]
fn entrypoint() -> anyhow::Result<()> {
    use anyhow::{Context, bail, ensure};
    use codewire_vmm_guest_probe::guest;

    let mut arguments = std::env::args_os();
    let executable = arguments.next();
    if executable
        .as_deref()
        .and_then(|path| Path::new(path).file_name())
        == Some(OsStr::new("cw"))
    {
        return codewire_vmm_guest_probe::cw_runtime_publisher::launch_default(arguments.collect());
    }
    let rest: Vec<OsString> = arguments.collect();
    if is_vm_init_invocation(&rest, std::process::id()) {
        return guest::run_init();
    }
    let mut arguments = rest.into_iter();
    let command = arguments.next();
    match command.as_deref().and_then(|value| value.to_str()) {
        None => {
            ensure!(
                arguments.next().is_none(),
                "guest init accepts no arguments"
            );
            guest::run_init()
        }
        Some("daemon") => {
            ensure!(
                arguments.next().is_none(),
                "guest daemon accepts no arguments"
            );
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("create guest daemon Tokio runtime")?;
            runtime.block_on(guest::run_daemon())
        }
        Some("network-agent") => {
            ensure!(
                arguments.next().is_none(),
                "network agent accepts no arguments"
            );
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .context("create guest network-agent Tokio runtime")?;
            runtime.block_on(guest::run_network_agent())
        }
        Some("identity") => {
            ensure!(arguments.next().is_none(), "identity accepts no arguments");
            guest::run_identity()
        }
        Some("write-nonce") => {
            let nonce = arguments
                .next()
                .ok_or_else(|| anyhow::anyhow!("write-nonce requires one nonce"))?;
            ensure!(arguments.next().is_none(), "write-nonce accepts one nonce");
            guest::run_write_nonce(&nonce)
        }
        Some("read-nonce") => {
            ensure!(
                arguments.next().is_none(),
                "read-nonce accepts no arguments"
            );
            guest::run_read_nonce()
        }
        Some("network-check") => {
            ensure!(
                arguments.next().is_none(),
                "network-check accepts no arguments"
            );
            guest::run_network_check()
        }
        Some("poweroff") => {
            ensure!(arguments.next().is_none(), "poweroff accepts no arguments");
            guest::run_poweroff()
        }
        Some("runc-exec") => {
            let container_id = arguments
                .next()
                .ok_or_else(|| anyhow::anyhow!("runc-exec requires a container ID"))?;
            let process_spec = arguments
                .next()
                .ok_or_else(|| anyhow::anyhow!("runc-exec requires a process spec"))?;
            ensure!(
                arguments.next().is_none(),
                "runc-exec accepts exactly two arguments"
            );
            guest::run_runc_exec(&container_id, Path::new(&process_spec))
        }
        Some("workspace-init") => {
            let mode = match arguments.next().as_deref() {
                None => guest::WorkspaceInitMode::Image,
                Some(arg) if arg == "--systemd" => {
                    ensure!(
                        arguments.next().is_none(),
                        "workspace-init accepts at most one mode flag"
                    );
                    guest::WorkspaceInitMode::Systemd
                }
                Some(arg) if arg == "--cgroup2" => {
                    ensure!(
                        arguments.next().is_none(),
                        "workspace-init accepts at most one mode flag"
                    );
                    guest::WorkspaceInitMode::Cgroup2
                }
                Some(_) => bail!("workspace-init accepts only optional --systemd or --cgroup2"),
            };
            guest::run_workspace_init(mode)
        }
        Some("credential-forwarder") => {
            ensure!(
                arguments.next().is_none(),
                "credential-forwarder accepts no arguments"
            );
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("create credential forwarder Tokio runtime")?;
            runtime.block_on(guest::run_credential_forwarder())
        }
        Some("workspace-exec") => guest::run_workspace_exec(arguments.collect()),
        // The held listener's boot-time check, as the workspace uid (#5602).
        Some("hosted-listener-check") => {
            ensure!(
                arguments.next().is_none(),
                "hosted-listener-check accepts no arguments"
            );
            guest::run_hosted_listener_check()
        }
        // A local VM's Unix-socket forward, run as a workload process (#5608).
        Some("workspace-unix-connect") => {
            let arguments = arguments
                .map(|argument| argument.into_string())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| anyhow::anyhow!("workspace-unix-connect takes UTF-8 arguments"))?;
            codewire_daemon::unix_forward::relay(
                &arguments,
                &mut std::io::stderr(),
                std::io::stdin(),
                std::io::stdout(),
            )
            .context("relay the Unix-socket forward")
        }
        Some("docker-namespace-init") => {
            ensure!(
                arguments.next().is_none(),
                "docker-namespace-init accepts no arguments"
            );
            guest::run_docker_namespace_init()
        }
        Some("docker-fixture") => guest::run_docker_fixture(arguments.collect()),
        Some("mount-volume-in-ns") => {
            let pid_str = arguments
                .next()
                .and_then(|v| v.into_string().ok())
                .ok_or_else(|| anyhow::anyhow!("mount-volume-in-ns requires init_pid"))?;
            let source_path = arguments
                .next()
                .and_then(|v| v.into_string().ok())
                .ok_or_else(|| anyhow::anyhow!("mount-volume-in-ns requires source_path"))?;
            let mount_path = arguments
                .next()
                .and_then(|v| v.into_string().ok())
                .ok_or_else(|| anyhow::anyhow!("mount-volume-in-ns requires mount_path"))?;
            let mode = arguments
                .next()
                .and_then(|v| v.into_string().ok())
                .ok_or_else(|| anyhow::anyhow!("mount-volume-in-ns requires mode (ro|rw)"))?;
            ensure!(
                arguments.next().is_none(),
                "mount-volume-in-ns accepts exactly four arguments"
            );
            let init_pid: i32 = pid_str
                .parse()
                .context("parse mount-volume-in-ns init_pid")?;
            let read_only = match mode.as_str() {
                "ro" => true,
                "rw" => false,
                _ => bail!("mount-volume-in-ns mode must be ro or rw"),
            };
            guest::run_mount_volume_in_ns(init_pid, &source_path, &mount_path, read_only)
        }
        Some("unmount-volume-in-ns") => {
            let pid_str = arguments
                .next()
                .and_then(|v| v.into_string().ok())
                .ok_or_else(|| anyhow::anyhow!("unmount-volume-in-ns requires init_pid"))?;
            let mount_path = arguments
                .next()
                .and_then(|v| v.into_string().ok())
                .ok_or_else(|| anyhow::anyhow!("unmount-volume-in-ns requires mount_path"))?;
            ensure!(
                arguments.next().is_none(),
                "unmount-volume-in-ns accepts exactly two arguments"
            );
            let init_pid: i32 = pid_str
                .parse()
                .context("parse unmount-volume-in-ns init_pid")?;
            guest::run_unmount_volume_in_ns(init_pid, &mount_path)
        }
        Some("newc") => build_newc(arguments),
        Some("newc-root") => build_guest_root_newc(arguments),
        Some("newc-root-cw") => bail!(
            "embedded cw boot assets are unsupported; supply the separate read-only cw runtime disk"
        ),
        Some(_) => {
            let _ = executable;
            bail!("unknown guest probe command")
        }
    }
}

#[cfg(target_os = "linux")]
fn build_guest_root_newc(mut arguments: impl Iterator<Item = OsString>) -> anyhow::Result<()> {
    use anyhow::ensure;

    let probe = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("newc-root requires a probe path"))?;
    let busybox = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("newc-root requires a BusyBox path"))?;
    let runc = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("newc-root requires a runc path"))?;
    let output = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("newc-root requires an output path"))?;
    ensure!(
        arguments.next().is_none(),
        "newc-root accepts exactly four paths"
    );
    for (label, value) in [
        ("probe", &probe),
        ("BusyBox", &busybox),
        ("runc", &runc),
        ("output", &output),
    ] {
        ensure!(
            Path::new(value).is_absolute(),
            "newc-root {label} path must be absolute"
        );
    }
    codewire_vmm_guest_probe::write_canonical_guest_root_initramfs(probe, busybox, runc, output)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn build_newc(mut arguments: impl Iterator<Item = OsString>) -> anyhow::Result<()> {
    use anyhow::ensure;

    let probe = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("newc requires a probe path"))?;
    let output = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("newc requires an output path"))?;
    ensure!(arguments.next().is_none(), "newc accepts exactly two paths");
    ensure!(
        Path::new(&probe).is_absolute(),
        "newc probe path must be absolute"
    );
    ensure!(
        Path::new(&output).is_absolute(),
        "newc output path must be absolute"
    );
    codewire_vmm_guest_probe::write_canonical_initramfs(probe, output)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn entrypoint() -> Result<(), Box<dyn std::error::Error>> {
    Err("codewire-vmm-guest-probe is supported only on Linux".into())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn only_initial_vm_modes_halt_after_pid_one_failure() {
        assert!(is_vm_init_invocation(&[], 1));
        assert!(is_vm_init_invocation(
            &[
                OsString::from("--oak-dice=0x7fff0000"),
                OsString::from("--oak-event-log=0x7ffe0000"),
                OsString::from("--oak-dice-length=4096"),
            ],
            1
        ));
        assert!(is_vm_init_invocation(
            &[OsString::from("oak-dice=0x7fff0000")],
            1
        ));
        for rejected in [
            vec![OsString::from("workspace-init")],
            vec![OsString::from("daemon")],
            vec![OsString::from("network-agent")],
            vec![OsString::from("identity")],
            vec![OsString::from("--oak-dice=")],
            vec![OsString::from("--oak-dice")],
            vec![OsString::from("--unknown=1")],
            vec![
                OsString::from("--oak-dice=0x1000"),
                OsString::from("workspace-init"),
            ],
        ] {
            assert!(
                !is_vm_init_invocation(&rejected, 1),
                "unexpectedly accepted {rejected:?}"
            );
        }
        assert!(!is_vm_init_invocation(&[], 2));
        assert!(!is_vm_init_invocation(
            &[OsString::from("--oak-dice=0x7fff0000")],
            2
        ));
    }
}
