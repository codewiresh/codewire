//! Per-VM Linux network namespace isolation for Cloud Hypervisor VMM children
//! spawned by multi-tenant `cw-metal-worker` supervisors (#8574).
//!
//! Cloud Hypervisor in `codewire-local-vmm` never attaches a `--net` device and
//! communicates exclusively over filesystem Unix domain sockets (`api.sock`,
//! `vsock.sock`), which work across network namespaces. Isolating the VMM child
//! into a fresh empty Linux network namespace removes all visibility into the
//! Pod loopback interface, the `cw-metal-worker` control API, cluster IPs, and
//! sibling VM abstract Unix sockets, while keeping `__network-worker` in the
//! Pod network namespace so it can dial allowlisted platform peers.

use std::ffi::CStr;
use std::io;
use std::io::Write as _;
use std::path::PathBuf;

use super::CloudHypervisorRunner;

impl CloudHypervisorRunner {
    /// Isolate every spawned Cloud Hypervisor VMM child in its own empty Linux
    /// network namespace (`unshare(CLONE_NEWUSER | CLONE_NEWNET)` when
    /// unprivileged, or `unshare(CLONE_NEWNET)` when root).
    pub fn with_isolate_vmm_netns(mut self, isolate: bool) -> Self {
        self.isolate_vmm_netns = isolate;
        self
    }

    /// Configure Cloud Hypervisor CPU (`max_vcpus`) and `virtio-mem` memory
    /// hotplug headroom on launched VMs so `PUT /api/v1/vm.resize` works live
    /// in place on `metal-v2` (#8550).
    pub fn with_live_resize_headroom(mut self, enabled: bool) -> Self {
        self.live_resize_headroom = enabled;
        self
    }

    /// Enable `direct=on` on the `cw-state` virtio-blk device for file-backed
    /// disks on `O_DIRECT`-capable filesystems such as XFS (#8109).
    pub fn with_state_disk_direct(mut self, enabled: bool) -> Self {
        self.state_disk_direct = enabled;
        self
    }

    /// Retained for compatibility; Cloud Hypervisor v55 enables Linux `io_uring`
    /// by default without a `--disk` option (#8109 Lever L2).
    pub fn with_state_disk_io_uring(mut self, enabled: bool) -> Self {
        self.state_disk_io_uring = enabled;
        self
    }

    /// Configure a custom inline virtio-blk rate limiter on hosted guest disks.
    pub fn with_disk_rate_limiter(
        mut self,
        limiter: Option<crate::cloud_hypervisor::DiskRateLimiter>,
    ) -> Self {
        self.disk_rate_limiter = limiter;
        self
    }

    /// Pre-allow a host persistent-volumes directory (`<state_root>/volumes`,
    /// mode `0711`) in Landlock so warm standbys and restored golden VMs can
    /// hotplug persistent volumes via `PUT /api/v1/vm.add-disk` (#8109).
    pub fn with_hotplug_volumes_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.hotplug_volumes_dir = dir;
        self
    }

    /// Supply a pre-extracted PVH ELF64 `vmlinux` cached by the parent daemon.
    pub fn with_pvh_kernel_path(mut self, path: Option<PathBuf>) -> Self {
        self.pvh_kernel_path = path;
        self
    }

    #[cfg(target_arch = "x86_64")]
    pub(super) fn resolve_direct_boot_pvh_kernel_for_request(
        &self,
        request: &super::CreateVmRequest,
    ) -> Option<PathBuf> {
        // Checkpoint restore loads guest memory directly from `memory-ranges`
        // and never boots `payload.kernel`, so skip PVH ELF validation and
        // fallback bzImage decompression on the restore path (#8109).
        if request.checkpoint.is_some() {
            return None;
        }
        self.resolve_direct_boot_pvh_kernel()
    }

    #[cfg(target_arch = "x86_64")]
    pub(super) fn resolve_direct_boot_pvh_kernel(&self) -> Option<PathBuf> {
        let sha = self.artifacts.kernel.sha256();
        if let Some(path) = &self.pvh_kernel_path
            && crate::pvh_vmlinux::validate_cached_pvh_vmlinux(path, sha).is_ok()
        {
            return Some(path.clone());
        }
        // Check the worker's shared read-only `<state_root>/pvh-kernel` cache
        // (and the default `/var/lib/cw-metal-worker/pvh-kernel` path when
        // running inside `cw-metal-vmm-holder`) before falling back to per-VM
        // bzImage decompression (~115ms saved per cold boot & standby preboot).
        if let Some(shared_parent) = self
            .state_root
            .path()
            .parent()
            .and_then(std::path::Path::parent)
        {
            let shared_cache_dir = shared_parent.join("pvh-kernel");
            if let Some(path) = crate::pvh_vmlinux::probe_cached_pvh_vmlinux(&shared_cache_dir, sha)
            {
                return Some(path);
            }
        }
        if let Some(path) = crate::pvh_vmlinux::probe_cached_pvh_vmlinux(
            std::path::Path::new("/var/lib/cw-metal-worker/pvh-kernel"),
            sha,
        ) {
            return Some(path);
        }
        let cache_dir = self.state_root.path().join("pvh-kernel");
        crate::pvh_vmlinux::ensure_cached_pvh_vmlinux(
            self.artifacts.kernel.path(),
            Some(sha),
            &cache_dir,
            0o700,
            0o400,
        )
        .ok()
    }
}

/// Pre-formatted identity map state captured before `fork` so `pre_exec` can
/// enter an isolated network namespace using only async-signal-safe syscalls
/// with zero heap allocation.
#[derive(Clone, Copy)]
pub struct PreparedVmmNetnsIsolation {
    euid: u32,
    uid_map: [u8; 48],
    uid_map_len: usize,
    gid_map: [u8; 48],
    gid_map_len: usize,
}

impl PreparedVmmNetnsIsolation {
    pub fn prepare() -> Self {
        // SAFETY: `geteuid` and `getegid` take no arguments and cannot fail.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let (uid_map, uid_map_len) = format_id_map(euid);
        let (gid_map, gid_map_len) = format_id_map(egid);
        Self {
            euid,
            uid_map,
            uid_map_len,
            gid_map,
            gid_map_len,
        }
    }

    /// Enter a fresh empty Linux network namespace in the `fork`-to-`exec`
    /// window.
    ///
    /// # Safety
    /// Invokes only async-signal-safe syscalls (`unshare`, `open`, `write`,
    /// `close`, `prctl`) on stack/inline buffers with no locks or allocations.
    pub fn enter_in_pre_exec(self) -> io::Result<()> {
        if self.euid == 0 {
            // SAFETY: `CLONE_NEWNET` is a valid `unshare` flag bitmask.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            // A UID 0 container without `CAP_SYS_ADMIN` gets `EPERM` on raw
            // `CLONE_NEWNET`; fall through to `CLONE_NEWUSER | CLONE_NEWNET`.
            if err.raw_os_error() != Some(libc::EPERM) {
                return Err(err);
            }
        }

        // SAFETY: `CLONE_NEWUSER | CLONE_NEWNET` creates a private user + net
        // namespace for this single-threaded post-fork child.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Linux 3.19+ requires writing `"deny"` to `/proc/self/setgroups`
        // before an unprivileged process may write `/proc/self/gid_map`.
        write_proc_self_file(c"/proc/self/setgroups", b"deny")?;
        write_proc_self_file(c"/proc/self/uid_map", &self.uid_map[..self.uid_map_len])?;
        write_proc_self_file(c"/proc/self/gid_map", &self.gid_map[..self.gid_map_len])?;
        // Keep the child inspectable by its same-UID parent supervisor
        // (`LiveProcess::capture_child` reading `/proc/<pid>/exe`) and keep
        // `/proc/self/pagemap` readable by Cloud Hypervisor.
        // SAFETY: `PR_SET_DUMPABLE` takes an integer flag only.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn format_id_map(id: u32) -> ([u8; 48], usize) {
    let mut buf = [0_u8; 48];
    let mut cursor = io::Cursor::new(&mut buf[..]);
    let _ = writeln!(cursor, "{id} {id} 1");
    let len = usize::try_from(cursor.position()).unwrap_or(0);
    (buf, len)
}

fn write_proc_self_file(path: &CStr, content: &[u8]) -> io::Result<()> {
    // SAFETY: `path` is a valid NUL-terminated C string; `O_WRONLY | O_CLOEXEC`
    // opens an existing procfs control file without creating anything.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `content` is a valid byte slice of length `content.len()`.
    let written =
        unsafe { libc::write(fd, content.as_ptr().cast::<libc::c_void>(), content.len()) };
    let write_err = if written < 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    // SAFETY: `fd` is an open file descriptor owned exclusively by this call.
    let _ = unsafe { libc::close(fd) };
    if let Some(err) = write_err {
        return Err(err);
    }
    if usize::try_from(written).ok() != Some(content.len()) {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short write to procfs namespace map",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::TcpListener;
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixListener};
    use std::time::Duration;

    use crate::cloud_hypervisor::CommandSpec;
    use crate::host::process::LiveProcess;
    use crate::runner::cloud_hypervisor_process;

    const HANG_GUARD: Duration = Duration::from_secs(15);

    #[tokio::test]
    async fn isolated_vmm_enters_distinct_netns_blocks_loopback_and_abstract_sockets_and_keeps_vfs_unix_sockets()
     {
        let private = tempfile::tempdir().expect("tempdir");
        fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        // 1. Bind a TCP listener on host loopback (simulating a control API
        //    on 127.0.0.1) and an abstract Unix socket (simulating a sibling VM
        //    netns-scoped socket), plus a filesystem Unix socket in working_dir
        //    (simulating api.sock / vsock.sock).
        let tcp_listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback tcp");
        let tcp_port = tcp_listener.local_addr().expect("local_addr").port();

        let abstract_name = format!("cw-vmm-netns-sibling-{}", std::process::id());
        let abstract_addr = UnixSocketAddr::from_abstract_name(abstract_name.as_bytes())
            .expect("abstract unix addr");
        let _abstract_listener =
            UnixListener::bind_addr(&abstract_addr).expect("bind abstract unix listener");

        let vfs_sock_path = private.path().join("api.sock");
        let _vfs_listener = UnixListener::bind(&vfs_sock_path).expect("bind vfs unix socket");

        // 2. Spawn two long-lived isolated VMM children (`sleep`) and verify:
        //    - LiveProcess::capture_child succeeds across the child userns+netns;
        //    - both have /proc/<pid>/ns/net distinct from parent and from each other.
        let sleep_bin = if std::path::Path::new("/usr/bin/sleep").exists() {
            "/usr/bin/sleep"
        } else {
            "/bin/sleep"
        };
        let sleep_cmd = CommandSpec::for_test_with_arguments(sleep_bin.into(), vec!["30".into()]);
        let mut vmm_a = match cloud_hypervisor_process(&sleep_cmd, private.path(), true)
            .expect("build isolated vmm_a")
            .spawn()
        {
            Ok(child) => child,
            Err(err) if err.raw_os_error() == Some(libc::EPERM) => {
                eprintln!(
                    "skipping live unshare netns probe: container seccomp/kernel denies unshare (EPERM)"
                );
                return;
            }
            Err(err) => panic!("spawn isolated vmm_a: {err}"),
        };
        let mut vmm_b = cloud_hypervisor_process(&sleep_cmd, private.path(), true)
            .expect("build isolated vmm_b")
            .spawn()
            .expect("spawn isolated vmm_b");

        let pid_a = vmm_a.id().expect("vmm_a pid");
        let pid_b = vmm_b.id().expect("vmm_b pid");

        let captured_a = LiveProcess::capture_child(pid_a, std::path::Path::new(sleep_bin))
            .expect("LiveProcess::capture_child must succeed on isolated VMM child");
        let parent_netns = fs::read_link("/proc/self/ns/net").expect("read parent netns");
        let netns_a = fs::read_link(format!("/proc/{pid_a}/ns/net")).expect("read vmm_a netns");
        let netns_b = fs::read_link(format!("/proc/{pid_b}/ns/net")).expect("read vmm_b netns");

        assert_ne!(
            netns_a, parent_netns,
            "isolated VMM must not share parent/Pod network namespace"
        );
        assert_ne!(
            netns_b, parent_netns,
            "isolated sibling VMM must not share parent/Pod network namespace"
        );
        assert_ne!(
            netns_a, netns_b,
            "sibling VMMs must not share a network namespace"
        );

        drop(captured_a);
        let _ = vmm_a.kill().await;
        let _ = vmm_b.kill().await;
        let _ = vmm_a.wait().await;
        let _ = vmm_b.wait().await;

        // 3. Probe from inside an isolated VMM child using python3:
        //    - connecting to 127.0.0.1:<tcp_port> MUST fail;
        //    - connecting to \0<abstract_name> MUST fail;
        //    - connecting to <vfs_sock_path> MUST succeed.
        let python_bin = if std::path::Path::new("/usr/bin/python3").exists() {
            "/usr/bin/python3"
        } else {
            return;
        };
        let probe_script = r#"
import socket, sys
tcp_port = int(sys.argv[1])
abstract_name = sys.argv[2]
vfs_sock = sys.argv[3]

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.connect(("127.0.0.1", tcp_port))
    sys.exit(11)
except OSError:
    pass
finally:
    s.close()

u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
u.settimeout(1.0)
try:
    u.connect("\0" + abstract_name)
    sys.exit(12)
except OSError:
    pass
finally:
    u.close()

v = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
v.settimeout(1.0)
try:
    v.connect(vfs_sock)
finally:
    v.close()
"#;
        let probe_cmd = CommandSpec::for_test_with_arguments(
            python_bin.into(),
            vec![
                "-c".into(),
                probe_script.into(),
                tcp_port.to_string().into(),
                abstract_name.into(),
                vfs_sock_path.as_os_str().to_os_string(),
            ],
        );
        let mut probe = cloud_hypervisor_process(&probe_cmd, private.path(), true)
            .expect("build isolated probe")
            .spawn()
            .expect("spawn isolated probe");
        let status = tokio::time::timeout(HANG_GUARD, probe.wait())
            .await
            .expect("isolated probe timed out")
            .expect("wait probe");
        assert!(
            status.success(),
            "isolated VMM probe failed with status {status:?} (11=reached loopback TCP, 12=reached sibling abstract Unix socket)"
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn restore_request_skips_pvh_kernel_resolution_and_cache_creation() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path().join("state");
        std::fs::create_dir(&state_root).unwrap();
        std::fs::set_permissions(&state_root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let artifacts = crate::artifact::AdmittedArtifacts::for_test(
            crate::artifact::AdmittedArtifact::for_test("/unused/vmm"),
            crate::artifact::AdmittedArtifact::for_test("/unused/kernel"),
            crate::artifact::AdmittedArtifact::for_test("/unused/initramfs"),
        );
        let runner =
            super::CloudHypervisorRunner::from_admitted(state_root.clone(), artifacts).unwrap();
        let mut request = super::super::tests::request(2, 512);
        request.checkpoint = Some(crate::runner::RestoreBoot {
            checkpoint_id: uuid::Uuid::new_v4(),
            source_environment_id: uuid::Uuid::new_v4(),
            config_sha256: "b".repeat(64),
            state_sha256: "c".repeat(64),
            memory_bytes: 512 * 1024 * 1024,
            setup_disk_bytes: None,
            vmm_sha256: "d".repeat(64),
            source_generation: 1,
            skill_snapshot_sha256: None,
            environment_projection_sha256: None,
            managed_credential_clients: Default::default(),
            docker: false,
            unified_disk: false,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            intercept: false,
            image_disk: None,
            bound_secrets: Default::default(),
            state_identity: None,
            state_bytes: None,
            sealed_verified: true,
        });

        assert!(
            runner
                .resolve_direct_boot_pvh_kernel_for_request(&request)
                .is_none()
        );
        assert!(
            !state_root.join("pvh-kernel").exists(),
            "restore path must not touch or create per-VM pvh-kernel cache"
        );
    }
}
