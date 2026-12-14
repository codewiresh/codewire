mod build_info;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod front_door_role;
#[cfg(target_os = "linux")]
mod hosted_egress_tun;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod local_mesh_helper;

fn main() {
    codewire_cli::init_build_info(build_info::embedded());
    codewire_cli::before_runtime();
    #[cfg(target_os = "linux")]
    if let Some(role) = std::env::args_os()
        .nth(1)
        .and_then(|a| a.into_string().ok())
        && matches!(
            role.as_str(),
            "__platform-agent-driver" | "__platform-agent-peer"
        )
    {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
        else {
            eprintln!("platform agent role failed");
            std::process::exit(1);
        };
        let arguments = std::env::args_os().skip(2).collect();
        let result = if role == "__platform-agent-driver" {
            runtime.block_on(codewire_cli::run_platform_agent_driver_from(arguments))
        } else {
            runtime.block_on(codewire_cli::run_platform_agent_peer_from(arguments))
        };
        if result.is_err() {
            eprintln!("platform agent role failed");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__snapshot-clear")
    {
        std::process::exit(codewire_cli::run_snapshot_clear_from(
            std::env::args_os().skip(2),
        ));
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__platform-cw-runtime")
    {
        std::process::exit(codewire_cli::run_platform_cw_runtime_from(
            std::env::args_os(),
        ));
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__platform-agent-control")
    {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
        else {
            eprintln!("platform agent control failed");
            std::process::exit(1);
        };
        if runtime
            .block_on(codewire_cli::run_platform_agent_control_from(
                std::env::args_os().skip(2).collect(),
            ))
            .is_err()
        {
            eprintln!("platform agent control failed");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__host-agent-control")
    {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
        else {
            eprintln!("host agent control failed");
            std::process::exit(1);
        };
        if runtime
            .block_on(codewire_cli::run_host_agent_control_from(
                std::env::args_os().skip(2).collect(),
            ))
            .is_err()
        {
            eprintln!("host agent control failed");
            std::process::exit(1);
        }
        return;
    }
    // The front door holds nothing from the CLI when it confines itself
    // (front_door_role), so it starts before anything else runs.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == front_door_role::ROLE)
    {
        let arguments: Vec<_> = std::env::args_os().skip(2).collect();
        std::process::exit(front_door_role::run(&arguments));
    }
    // Helper roles must not resolve ordinary CLI settings, credentials or the
    // mutable managed entry. The parent already selected this exact executable.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(role) = std::env::args_os().nth(1)
        && local_mesh_helper::is_role(&role)
    {
        if let Err(error) = local_mesh_helper::run(&role) {
            eprintln!("local Mesh helper failed: {error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .next()
        .as_deref()
        .is_some_and(codewire_cli::is_docker_credential_helper)
    {
        std::process::exit(codewire_cli::run_docker_credential_helper(
            std::env::args().nth(1).as_deref().unwrap_or_default(),
        ));
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__docker-credential-codewire")
    {
        std::process::exit(codewire_cli::run_docker_credential_helper(
            std::env::args().nth(2).as_deref().unwrap_or_default(),
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if std::env::args_os()
        .next()
        .as_deref()
        .is_some_and(codewire_cli::is_local_git_ssh_helper)
    {
        if codewire_cli::run_local_git_ssh_helper(std::env::args_os().skip(1).collect()).is_err() {
            eprintln!("repository SSH failed");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(unix)]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__hosted-exec")
    {
        std::process::exit(codewire_cli::run_hosted_exec_from(std::env::args_os()));
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__environment-launch")
    {
        if codewire_cli::run_environment_launcher_from(std::env::args_os()).is_err() {
            eprintln!("environment launch failed");
            std::process::exit(1);
        }
        return;
    }
    // A hosted Sandbox's readiness probe (#6207), before any configuration,
    // Store or Tokio runtime: stats the readiness marker directly so the probe
    // needs no shell and never wakes a suspended VM.
    #[cfg(unix)]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__pod-runtime-ready")
    {
        std::process::exit(codewire_cli::run_pod_runtime_ready_from(std::env::args_os()));
    }
    // A hosted Sandbox's init container, before any configuration, Store or
    // runtime: its exact command is all it takes (#4000).
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__hosted-egress-tun")
    {
        if let Err(error) = hosted_egress_tun::run_from(std::env::args_os()) {
            eprintln!("hosted egress TUN: {}", hosted_egress_tun::describe(&error));
            std::process::exit(1);
        }
        return;
    }
    // A gVisor Sandbox's pinned native egress-tunnel sidecar (#6935): runs
    // before any CLI config or Store lookup with no extra arguments.
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__gvisor-egress-tunnel")
    {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .init();
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
        else {
            eprintln!("gVisor egress tunnel: failed to build tokio runtime");
            std::process::exit(1);
        };
        if let Err(error) = runtime.block_on(codewire_cli::run_gvisor_egress_tunnel_from(
            std::env::args_os(),
        )) {
            eprintln!("gVisor egress tunnel: {error:#}");
            std::process::exit(1);
        }
        return;
    }
    // This only redirects ordinary invocations through admitted fixed image
    // aliases. Private roles (including the later hosted-daemon dispatch) and
    // explicit immutable version paths never consult the writable Store.
    #[cfg(target_os = "linux")]
    if let Err(error) = codewire_cli::redirect_platform_cw_default_from(std::env::args_os()) {
        codewire_cli::report_error(&error);
        std::process::exit(1);
    }
    let network_worker = std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__native-network-worker");
    let egress_broker = std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__native-egress-broker");
    let mesh_transport = std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__native-mesh-transport");
    let mesh_enrollment_broker = std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__native-mesh-enrollment-broker");
    #[cfg(target_os = "linux")]
    let broker = std::env::args_os().nth(1).is_some_and(|argument| {
        matches!(
            argument.to_str(),
            Some(
                "__local-credential-broker"
                    | "__local-credential-broker-confinement-probe"
                    | "__local-git-repository-executor"
                    | "__local-provider-revocation-executor"
                    | "__local-git-credential-helper"
            )
        )
    });
    // The macOS credential-bearing roles confine themselves at entry.
    #[cfg(target_os = "macos")]
    let broker = std::env::args_os().nth(1).is_some_and(|argument| {
        matches!(
            argument.to_str(),
            Some(
                "__local-credential-broker"
                    | "__local-git-repository-executor"
                    | "__local-provider-revocation-executor"
                    | "__local-git-credential-helper"
            )
        )
    });
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let broker = false;

    #[cfg(target_os = "linux")]
    if broker && codewire_cli::prepare_local_credential_broker_process().is_err() {
        eprintln!("prepare local credential broker process failed");
        std::process::exit(1);
    }

    let isolated_process =
        network_worker || egress_broker || mesh_transport || mesh_enrollment_broker || broker;
    let mut runtime = if isolated_process {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    if isolated_process {
        runtime.enable_io().enable_time();
    } else {
        runtime.enable_all();
    }
    let runtime = runtime.build().unwrap_or_else(|error| {
        eprintln!("failed to initialize async runtime: {error}");
        std::process::exit(1);
    });
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let credential_authority = std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "__local-credential-authority");
    if let Err(err) = runtime.block_on(codewire_cli::run()) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if credential_authority
            && let Some(exit_code) = codewire_cli::local_credential_authority_exit_code(&err)
        {
            std::process::exit(exit_code);
        }
        if isolated_process {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let exit_code = if network_worker {
                codewire_cli::native_network_worker_exit_code(&err)
            } else if egress_broker {
                codewire_cli::native_egress_broker_exit_code(&err)
            } else if mesh_transport {
                codewire_cli::native_mesh_transport_exit_code(&err)
            } else if mesh_enrollment_broker {
                codewire_cli::native_mesh_enrollment_broker_exit_code(&err)
            } else {
                None
            }
            .unwrap_or(1);
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let exit_code = 1;
            std::process::exit(exit_code);
        }
        codewire_cli::report_error(&err);
        std::process::exit(codewire_cli::failure_exit_code(&err));
    }
}
