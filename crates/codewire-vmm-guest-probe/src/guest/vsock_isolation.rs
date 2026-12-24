//! Linux `AF_VSOCK` network-namespace isolation for guest PID 1 (#8584).
//!
//! Writing `local` to `/proc/sys/net/vsock/child_ns_mode` before creating
//! `/run/codewire/netns/workspace` places the workspace container (and any
//! nested namespaces it creates, including CRIU's `unshare(CLONE_NEWNET)`)
//! into local-only vsock mode where `VMADDR_CID_HOST` (CID=2) is unreachable.
//! Guest PID 1 stays in the root network namespace (`global`) so its `0600`
//! Unix-to-vsock relays continue to reach host ports `7783`, `7784`, and `7785`.

use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::Path;

const VSOCK_CHILD_NS_MODE_PATH: &str = "/proc/sys/net/vsock/child_ns_mode";
const VSOCK_CHILD_NS_MODE_LOCAL: &[u8] = b"local\n";

/// Result of attempting to enable kernel vsock child network-namespace isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VsockNetnsIsolation {
    /// `/proc/sys/net/vsock/child_ns_mode` was set to `local`.
    Enabled,
    /// Guest kernel does not expose `/proc/sys/net/vsock/child_ns_mode`.
    Unsupported,
}

/// Enables vsock child network-namespace isolation before creating
/// `/run/codewire/netns/workspace` when supported by the guest kernel.
pub(super) fn enable_child_netns_isolation() -> VsockNetnsIsolation {
    match enable_child_netns_isolation_at(Path::new(VSOCK_CHILD_NS_MODE_PATH)) {
        Ok(status) => status,
        Err(error) => {
            eprintln!("codewire guest: failed to set {VSOCK_CHILD_NS_MODE_PATH} to local: {error}");
            VsockNetnsIsolation::Unsupported
        }
    }
}

fn enable_child_netns_isolation_at(path: &Path) -> io::Result<VsockNetnsIsolation> {
    let mut file = match OpenOptions::new().write(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(VsockNetnsIsolation::Unsupported);
        }
        Err(error) => return Err(error),
    };
    file.write_all(VSOCK_CHILD_NS_MODE_LOCAL)?;
    Ok(VsockNetnsIsolation::Enabled)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn writes_local_mode_when_sysctl_is_present() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sysctl = dir.path().join("child_ns_mode");
        fs::File::create(&sysctl).expect("seed sysctl");

        let status = enable_child_netns_isolation_at(&sysctl).expect("enable isolation");
        assert_eq!(status, VsockNetnsIsolation::Enabled);
        assert_eq!(fs::read(&sysctl).expect("read sysctl"), b"local\n");
    }

    #[test]
    fn returns_unsupported_when_kernel_lacks_sysctl() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("child_ns_mode");

        let status = enable_child_netns_isolation_at(&missing).expect("missing sysctl");
        assert_eq!(status, VsockNetnsIsolation::Unsupported);
    }

    #[test]
    fn surfaces_unexpected_io_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(enable_child_netns_isolation_at(dir.path()).is_err());
    }
}
