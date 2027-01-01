//! Standalone thin, zero-Tokio `cw-metal-holder` binary (#8109).

#[cfg(target_os = "linux")]
mod linux_main {
    use std::path::PathBuf;

    use codewire_metal_holder::init_protocol::linux as ip_linux;
    use codewire_metal_holder::peer_auth::PeerAuthPolicy;
    use codewire_metal_holder::protocol::{DEFAULT_REQUIRED_SELINUX_CONTEXT, DEFAULT_REQUIRED_UID};
    use codewire_metal_holder::rlimit::{MIN_NOFILE_SOFT_LIMIT, raise_nofile_rlimit};
    use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};

    const DEFAULT_SOCKET_PATH: &str = "/var/lib/cw-metal-worker/holder.sock";

    struct CliArgs {
        config: HolderConfig,
        release_pubkey_file: Option<PathBuf>,
        runtime_cache_dir: Option<PathBuf>,
        self_test: bool,
    }

    pub(crate) fn run() -> Result<(), String> {
        let cli = parse_args(std::env::args().skip(1))?;
        if cli.self_test {
            return Ok(());
        }
        ignore_sigpipe();
        if let Err(err) = raise_nofile_rlimit(MIN_NOFILE_SOFT_LIMIT) {
            eprintln!("cw-metal-holder: failed raising RLIMIT_NOFILE: {err}");
        }
        let mut server = match ip_linux::take_inherited_init_fds()
            .map_err(|err| format!("adopt inherited init fds failed: {err}"))?
        {
            Some(inherited) => HolderServer::bind_inherited(
                cli.config,
                inherited,
                cli.release_pubkey_file.as_deref(),
                cli.runtime_cache_dir,
            )
            .map_err(|err| format!("bind inherited failed: {err}"))?,
            None => HolderServer::bind(cli.config).map_err(|err| format!("bind failed: {err}"))?,
        };
        server
            .run()
            .map_err(|err| format!("server loop failed: {err}"))
    }

    fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliArgs, String> {
        let mut socket_path = PathBuf::from(DEFAULT_SOCKET_PATH);
        let mut cgroup_root: Option<PathBuf> = None;
        let mut required_uid: Option<u32> = Some(DEFAULT_REQUIRED_UID);
        let mut required_selinux_context: Option<String> =
            Some(DEFAULT_REQUIRED_SELINUX_CONTEXT.to_owned());
        let mut release_pubkey_file: Option<PathBuf> = None;
        let mut runtime_cache_dir: Option<PathBuf> = None;
        let mut self_test = false;

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--socket" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--socket requires a path argument".to_owned())?;
                    socket_path = PathBuf::from(val);
                }
                "--cgroup-root" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--cgroup-root requires a path argument".to_owned())?;
                    cgroup_root = Some(PathBuf::from(val));
                }
                "--required-uid" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--required-uid requires a u32 argument".to_owned())?;
                    let uid = val
                        .parse::<u32>()
                        .map_err(|err| format!("invalid --required-uid {val:?}: {err}"))?;
                    required_uid = Some(uid);
                }
                "--required-selinux-context" => {
                    let val = iter.next().ok_or_else(|| {
                        "--required-selinux-context requires a context argument".to_owned()
                    })?;
                    required_selinux_context = Some(val);
                }
                "--allow-any-selinux" => {
                    required_selinux_context = None;
                }
                "--release-pubkey-file" => {
                    let val = iter.next().ok_or_else(|| {
                        "--release-pubkey-file requires a path argument".to_owned()
                    })?;
                    release_pubkey_file = Some(PathBuf::from(val));
                }
                "--runtime-cache-dir" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--runtime-cache-dir requires a path argument".to_owned())?;
                    runtime_cache_dir = Some(PathBuf::from(val));
                }
                "--self-test" => {
                    self_test = true;
                }
                "--help" | "-h" => {
                    println!(
                        "Usage: cw-metal-holder [--socket PATH] [--cgroup-root PATH] [--required-uid UID] [--required-selinux-context CTX] [--allow-any-selinux] [--release-pubkey-file PATH] [--runtime-cache-dir PATH] [--self-test]"
                    );
                    std::process::exit(0);
                }
                other => {
                    return Err(format!("unknown argument: {other}"));
                }
            }
        }

        Ok(CliArgs {
            config: HolderConfig {
                socket_path,
                cgroup_root,
                peer_auth: PeerAuthPolicy {
                    required_uid,
                    required_selinux_context,
                },
            },
            release_pubkey_file,
            runtime_cache_dir,
            self_test,
        })
    }

    fn ignore_sigpipe() {
        // SAFETY: ignoring `SIGPIPE` with `SIG_IGN` is standard process setup so
        // peer disconnects surface as `EPIPE` rather than terminating the holder.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        if let Err(err) = linux_main::run() {
            eprintln!("cw-metal-holder: {err}");
            std::process::exit(1);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("cw-metal-holder is only supported on Linux");
        std::process::exit(1);
    }
}
