//! Host-side hybrid-vsock listener for the `pod-runtime` sandbox API proxy
//! (#6978, `docs/dev/SANDBOX-API-AUTH.md`).
//!
//! Cloud Hypervisor connects guest dials to [`HOSTED_API_PROXY_VSOCK_PORT`]
//! (`7785`) onto `<vsock_socket>_7785` on the host side.

use std::io;
use std::path::Path;

use codewire_vmm_guest_probe::hosted_control::HOSTED_API_PROXY_VSOCK_PORT;
use tokio::net::UnixListener;

/// Binds the Cloud Hypervisor host-side hybrid-vsock Unix listener for
/// [`HOSTED_API_PROXY_VSOCK_PORT`], removing any stale socket from an earlier
/// boot in this Pod.
pub fn bind_host_api_proxy_listener(vsock_socket: &Path) -> io::Result<UnixListener> {
    let path = super::guest_log::host_socket(vsock_socket, HOSTED_API_PROXY_VSOCK_PORT);
    match std::fs::remove_file(&path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    UnixListener::bind(&path)
}
