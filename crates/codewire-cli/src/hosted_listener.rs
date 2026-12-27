//! A guest-carried daemon's inherited gRPC listener (#5602, cw-security's
//! conditions). In a standard Pod's guest, guest init binds the daemon's
//! listener as root in the workspace namespace before the container starts,
//! holds it for the guest's life, and passes it to the hosted daemon alone,
//! so no workspace process can bind that address. The daemon takes it in
//! `main`, before any thread starts: it checks the descriptor, makes it
//! close-on-exec and removes its variable, so no child gets either, and makes
//! itself undumpable, so no process of the same uid can take it. Without the
//! variable, as on Kata, nothing here runs.

use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::Mutex;

use anyhow::{Context as _, ensure};
use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_DAEMON_GUEST_PORT, HOSTED_DAEMON_LISTENER_FD, HOSTED_DAEMON_LISTENER_FD_ENV,
    HOSTED_PLATFORM_DIAL_FD, HOSTED_PLATFORM_DIAL_FD_ENV, HOSTED_SSH_LISTENER_FD,
    HOSTED_SSH_LISTENER_FD_ENV,
};

static INHERITED: Mutex<Option<std::net::TcpListener>> = Mutex::new(None);
static INHERITED_SSH: Mutex<Option<std::os::unix::net::UnixListener>> = Mutex::new(None);
static ROOT_EXEC_TOKEN: Mutex<Option<String>> = Mutex::new(None);
static ROOT_EXEC_DEFAULT_ROOT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Takes the inherited listeners and optional root-exec token, if the guest
/// passed them. Call from `main` before any thread starts: it changes the
/// process environment.
pub fn take_from_environment() -> anyhow::Result<()> {
    // Clear ambient and inheritable capabilities on the main thread before
    // Tokio spawns worker threads so every thread inherits confined caps.
    codewire_daemon::confine_hosted_daemon_capabilities();
    take_root_exec_token_from_environment()?;
    take_ssh_listener_from_environment()?;
    take_platform_dial_from_environment()?;
    let Some(value) = std::env::var_os(HOSTED_DAEMON_LISTENER_FD_ENV) else {
        return Ok(());
    };
    // SAFETY: `main` calls this before it starts the runtime or any other
    // thread, so nothing reads the environment concurrently.
    unsafe { std::env::remove_var(HOSTED_DAEMON_LISTENER_FD_ENV) };
    ensure!(
        value == HOSTED_DAEMON_LISTENER_FD.to_string().as_str(),
        "the variable {HOSTED_DAEMON_LISTENER_FD_ENV} names another descriptor"
    );
    // SAFETY: F_GETFD only reads the descriptor's flags.
    ensure!(
        unsafe { libc::fcntl(HOSTED_DAEMON_LISTENER_FD, libc::F_GETFD) } != -1,
        "the inherited listener descriptor is not open"
    );
    // SAFETY: the guest passed this descriptor to this process alone, and
    // nothing else in it owns the number.
    let descriptor = unsafe { OwnedFd::from_raw_fd(HOSTED_DAEMON_LISTENER_FD) };
    let listener = admit(descriptor)?;
    make_undumpable()?;
    *INHERITED
        .lock()
        .map_err(|_| anyhow::anyhow!("the inherited listener's lock is poisoned"))? =
        Some(listener);
    Ok(())
}

/// For `cw __hosted-daemon`, takes the inherited listener before `main`
/// starts any thread (#5602); a failure ends the process.
pub fn take_before_runtime() {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|role| role == "__hosted-daemon")
        && let Err(error) = take_from_environment()
    {
        eprintln!("cw: {error:#}");
        std::process::exit(1);
    }
}

/// The inherited listener, once.
pub fn take() -> Option<std::net::TcpListener> {
    INHERITED.lock().ok()?.take()
}

/// Clones the inherited root-only SSH Unix listener, if the guest passed one.
/// Cloned rather than taken so post-hibernate rebind can restart workspace
/// access on the same inherited listener (#8544).
pub fn clone_ssh() -> Option<std::os::unix::net::UnixListener> {
    let guard = INHERITED_SSH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let listener = guard.as_ref()?;
    let cloned = listener.try_clone().ok()?;
    cloned.set_nonblocking(true).ok()?;
    Some(cloned)
}

fn take_ssh_listener_from_environment() -> anyhow::Result<()> {
    let Some(value) = std::env::var_os(HOSTED_SSH_LISTENER_FD_ENV) else {
        return Ok(());
    };
    // SAFETY: `main` calls this before starting any thread.
    unsafe { std::env::remove_var(HOSTED_SSH_LISTENER_FD_ENV) };
    ensure!(
        value == HOSTED_SSH_LISTENER_FD.to_string().as_str(),
        "the variable {HOSTED_SSH_LISTENER_FD_ENV} names another descriptor"
    );
    // SAFETY: F_GETFD only reads descriptor flags.
    ensure!(
        unsafe { libc::fcntl(HOSTED_SSH_LISTENER_FD, libc::F_GETFD) } != -1,
        "the inherited SSH listener descriptor is not open"
    );
    // SAFETY: the guest passed this descriptor to this process alone, and
    // nothing else in it owns the number.
    let descriptor = unsafe { OwnedFd::from_raw_fd(HOSTED_SSH_LISTENER_FD) };
    let listener = admit_ssh_unix(descriptor)?;
    make_undumpable()?;
    *INHERITED_SSH
        .lock()
        .map_err(|_| anyhow::anyhow!("the inherited SSH listener's lock is poisoned"))? =
        Some(listener);
    Ok(())
}

/// Validates that `descriptor` is a listening `AF_UNIX` `SOCK_STREAM` socket,
/// marks it close-on-exec, and switches it to nonblocking mode.
fn admit_ssh_unix(descriptor: OwnedFd) -> anyhow::Result<std::os::unix::net::UnixListener> {
    let fd = descriptor.as_raw_fd();
    // SAFETY: setting FD_CLOEXEC on an owned descriptor.
    ensure!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != -1,
        "mark the inherited SSH listener close-on-exec"
    );
    let option = |level, name| -> anyhow::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut length = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())?;
        // SAFETY: a live, correctly sized option buffer for an owned socket.
        let read = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                std::ptr::from_mut(&mut value).cast(),
                &mut length,
            )
        };
        ensure!(read == 0, "the inherited SSH listener is not a socket");
        Ok(value)
    };
    ensure!(
        option(libc::SOL_SOCKET, libc::SO_DOMAIN)? == libc::AF_UNIX
            && option(libc::SOL_SOCKET, libc::SO_TYPE)? == libc::SOCK_STREAM
            && option(libc::SOL_SOCKET, libc::SO_ACCEPTCONN)? == 1,
        "the inherited SSH descriptor is not a listening Unix stream socket"
    );
    let listener = std::os::unix::net::UnixListener::from(descriptor);
    listener
        .set_nonblocking(true)
        .context("make the inherited SSH listener nonblocking")?;
    Ok(listener)
}

fn take_platform_dial_from_environment() -> anyhow::Result<()> {
    let Some(value) = std::env::var_os(HOSTED_PLATFORM_DIAL_FD_ENV) else {
        return Ok(());
    };
    // SAFETY: `main` calls this before starting any thread.
    unsafe { std::env::remove_var(HOSTED_PLATFORM_DIAL_FD_ENV) };
    ensure!(
        value == HOSTED_PLATFORM_DIAL_FD.to_string().as_str(),
        "the variable {HOSTED_PLATFORM_DIAL_FD_ENV} names another descriptor"
    );
    // SAFETY: F_GETFD only reads descriptor flags.
    ensure!(
        unsafe { libc::fcntl(HOSTED_PLATFORM_DIAL_FD, libc::F_GETFD) } != -1,
        "the inherited platform-dial descriptor is not open"
    );
    // SAFETY: the guest passed this descriptor to this process alone, and
    // nothing else in it owns the number.
    let descriptor = unsafe { OwnedFd::from_raw_fd(HOSTED_PLATFORM_DIAL_FD) };
    let fd = descriptor.as_raw_fd();
    // SAFETY: setting FD_CLOEXEC on an owned descriptor.
    ensure!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != -1,
        "mark the inherited platform-dial descriptor close-on-exec"
    );
    let option = |level, name| -> anyhow::Result<libc::c_int> {
        let mut val: libc::c_int = 0;
        let mut length = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())?;
        // SAFETY: a live, correctly sized option buffer for an owned socket.
        let read = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                std::ptr::from_mut(&mut val).cast(),
                &mut length,
            )
        };
        ensure!(read == 0, "the inherited platform-dial fd is not a socket");
        Ok(val)
    };
    ensure!(
        option(libc::SOL_SOCKET, libc::SO_DOMAIN)? == libc::AF_UNIX
            && option(libc::SOL_SOCKET, libc::SO_TYPE)? == libc::SOCK_SEQPACKET,
        "the inherited platform-dial descriptor is not a Unix seqpacket socket"
    );
    make_undumpable()?;
    codewire_network_session::hosted::platform_dial::install_inherited_client(descriptor)
        .context("install inherited platform-dial channel")
}

/// Takes the inherited listener and attaches any inherited hosted root-exec
/// token to `config.process_execution`.
pub fn take_and_configure(config: &mut codewire_daemon::Config) -> Option<std::net::TcpListener> {
    let default_root = ROOT_EXEC_DEFAULT_ROOT.swap(false, std::sync::atomic::Ordering::AcqRel);
    if let Some(token) = take_root_exec_token() {
        config.process_execution = codewire_daemon::execution::ProcessExecution::NativeWithRootExec(
            Box::new(codewire_daemon::execution::HostedRootExec {
                socket_path: std::path::PathBuf::from(
                    codewire_daemon_proto::HOSTED_ROOT_EXEC_SOCKET_PATH,
                ),
                token,
                default_root,
            }),
        );
    }
    take()
}

/// The inherited per-boot root-exec token, once.
pub fn take_root_exec_token() -> Option<String> {
    ROOT_EXEC_TOKEN.lock().ok()?.take()
}

fn take_root_exec_token_from_environment() -> anyhow::Result<()> {
    use std::io::Read as _;
    let default_root_env = codewire_daemon_proto::HOSTED_ROOT_EXEC_DEFAULT_ROOT_ENV;
    let requested_default_root = std::env::var_os(default_root_env).is_some_and(|v| v == "1");
    // SAFETY: `main` calls this before starting any thread.
    unsafe { std::env::remove_var(default_root_env) };

    let env_name = codewire_daemon_proto::HOSTED_ROOT_EXEC_TOKEN_FD_ENV;
    let expected_fd = codewire_daemon_proto::HOSTED_ROOT_EXEC_TOKEN_FD;
    let Some(value) = std::env::var_os(env_name) else {
        ROOT_EXEC_DEFAULT_ROOT.store(false, std::sync::atomic::Ordering::Release);
        return Ok(());
    };
    // SAFETY: `main` calls this before starting any thread.
    unsafe { std::env::remove_var(env_name) };
    ensure!(
        value == expected_fd.to_string().as_str(),
        "the variable {env_name} names another descriptor"
    );
    // SAFETY: F_GETFD only reads descriptor flags.
    ensure!(
        unsafe { libc::fcntl(expected_fd, libc::F_GETFD) } != -1,
        "the inherited root-exec token descriptor is not open"
    );
    // SAFETY: the guest passed this descriptor to this process alone.
    let descriptor = unsafe { OwnedFd::from_raw_fd(expected_fd) };
    // SAFETY: setting FD_CLOEXEC on an owned descriptor.
    ensure!(
        unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } != -1,
        "mark the inherited root-exec token descriptor close-on-exec"
    );
    let reader = std::fs::File::from(descriptor);
    let mut token = String::new();
    reader
        .take(128)
        .read_to_string(&mut token)
        .context("read inherited root-exec token")?;
    let token = token.trim().to_owned();
    ensure!(
        token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "inherited root-exec token is malformed"
    );
    ROOT_EXEC_DEFAULT_ROOT.store(requested_default_root, std::sync::atomic::Ordering::Release);
    *ROOT_EXEC_TOKEN
        .lock()
        .map_err(|_| anyhow::anyhow!("the root-exec token lock is poisoned"))? = Some(token);
    Ok(())
}

/// The descriptor as the guest must have made it: close-on-exec from here
/// on, a listening TCP socket on 127.0.0.1 at the daemon's port, without
/// `SO_REUSEPORT`.
fn admit(descriptor: OwnedFd) -> anyhow::Result<std::net::TcpListener> {
    let fd = descriptor.as_raw_fd();
    // SAFETY: setting FD_CLOEXEC on an owned descriptor.
    ensure!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != -1,
        "mark the inherited listener close-on-exec"
    );
    let option = |level, name| -> anyhow::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut length = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())?;
        // SAFETY: a live, correctly sized option buffer for an owned socket.
        let read = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                std::ptr::from_mut(&mut value).cast(),
                &mut length,
            )
        };
        ensure!(read == 0, "the inherited listener is not a socket");
        Ok(value)
    };
    ensure!(
        option(libc::SOL_SOCKET, libc::SO_DOMAIN)? == libc::AF_INET
            && option(libc::SOL_SOCKET, libc::SO_TYPE)? == libc::SOCK_STREAM
            && option(libc::SOL_SOCKET, libc::SO_ACCEPTCONN)? == 1,
        "the inherited descriptor is not a listening TCP socket"
    );
    ensure!(
        option(libc::SOL_SOCKET, libc::SO_REUSEPORT)? == 0,
        "the inherited listener allows SO_REUSEPORT"
    );
    let listener = std::net::TcpListener::from(descriptor);
    let address = listener
        .local_addr()
        .context("read the inherited listener's address")?;
    ensure!(
        address
            == std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                HOSTED_DAEMON_GUEST_PORT
            )),
        "the inherited listener is bound to {address}, not the daemon's loopback port"
    );
    listener
        .set_nonblocking(true)
        .context("make the inherited listener nonblocking")?;
    Ok(listener)
}

/// No process of the same uid may trace this one or take its descriptors.
fn make_undumpable() -> anyhow::Result<()> {
    // SAFETY: plain prctl calls with integer arguments.
    unsafe {
        ensure!(
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0,
            "make the hosted daemon undumpable"
        );
        ensure!(
            libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) == 0,
            "the hosted daemon is still dumpable"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Marks the re-executed test binary that plays the hosted daemon.
    const CHILD_ENV: &str = "CODEWIRE_TEST_HOSTED_LISTENER_CHILD";
    const CHILD_TEST: &str = "hosted_listener::tests::inherited_listener_child";

    /// The daemon's side of the next test: it takes the listener as `main`
    /// does, then starts a grandchild and reports what that one can see.
    #[test]
    fn inherited_listener_child() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        take_from_environment().unwrap();
        assert!(std::env::var_os(HOSTED_DAEMON_LISTENER_FD_ENV).is_none());
        assert!(take().is_some(), "the listener was not taken");
        let grandchild = crate::process::command("/bin/sh", &[])
            .args([
                "-c",
                &format!(
                    "test -e /proc/self/fd/{HOSTED_DAEMON_LISTENER_FD} && echo HAS_FD; env | grep -c {HOSTED_DAEMON_LISTENER_FD_ENV} || true"
                ),
            ])
            .output()
            .unwrap();
        let seen = String::from_utf8(grandchild.stdout).unwrap();
        assert_eq!(seen.trim(), "0", "the grandchild saw: {seen}");
    }

    /// cw-security's condition: neither the variable nor the descriptor
    /// reaches anything the daemon starts. The test binary runs again as the
    /// daemon, given descriptor 9 and the variable as the guest gives them.
    #[test]
    fn no_child_of_the_daemon_inherits_the_listener_or_its_variable() {
        use std::os::unix::process::CommandExt as _;
        if std::env::var_os(CHILD_ENV).is_some() {
            return;
        }
        let _port = DAEMON_PORT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The daemon's port may be taken on a shared test host.
        let Ok(listener) =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, HOSTED_DAEMON_GUEST_PORT))
        else {
            eprintln!("127.0.0.1:{HOSTED_DAEMON_GUEST_PORT} is taken here; nothing to show");
            return;
        };
        let source = listener.as_raw_fd();
        let mut child = crate::process::command(std::env::current_exe().unwrap(), &[]);
        child
            .args([CHILD_TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .env(
                HOSTED_DAEMON_LISTENER_FD_ENV,
                HOSTED_DAEMON_LISTENER_FD.to_string(),
            );
        // SAFETY: only dup2 and fcntl between fork and exec.
        unsafe {
            child.pre_exec(move || {
                if libc::dup2(source, HOSTED_DAEMON_LISTENER_FD) == -1
                    || libc::fcntl(HOSTED_DAEMON_LISTENER_FD, libc::F_SETFD, 0) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = child.output().unwrap();
        drop(listener);
        assert!(
            output.status.success(),
            "the daemon side failed: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }

    fn listener_on(address: (std::net::Ipv4Addr, u16)) -> Option<OwnedFd> {
        std::net::TcpListener::bind(address).ok().map(OwnedFd::from)
    }

    /// Both tests below bind the daemon's port; one at a time.
    static DAEMON_PORT: Mutex<()> = Mutex::new(());

    #[test]
    fn only_a_loopback_listener_on_the_daemon_port_is_admitted() {
        let _port = DAEMON_PORT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The daemon's port may be taken on a shared test host; then only
        // the refusals below are shown.
        if let Some(descriptor) =
            listener_on((std::net::Ipv4Addr::LOCALHOST, HOSTED_DAEMON_GUEST_PORT))
        {
            drop(admit(descriptor).unwrap());
        }
        let elsewhere = listener_on((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert!(
            admit(elsewhere)
                .unwrap_err()
                .to_string()
                .contains("not the daemon's loopback port")
        );
        let (stream, _) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(admit(OwnedFd::from(stream)).is_err());
        let unbound = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert!(admit(OwnedFd::from(unbound)).is_err());
    }

    const SSH_CHILD_ENV: &str = "CODEWIRE_TEST_HOSTED_SSH_LISTENER_CHILD";
    const SSH_CHILD_TEST: &str = "hosted_listener::tests::inherited_ssh_listener_child";

    #[test]
    fn inherited_ssh_listener_child() {
        if std::env::var_os(SSH_CHILD_ENV).is_none() {
            return;
        }
        take_from_environment().unwrap();
        assert!(std::env::var_os(HOSTED_SSH_LISTENER_FD_ENV).is_none());
        // Cloning must succeed repeatedly so post-hibernate rebind can reuse the listener.
        let first = clone_ssh().expect("first clone of inherited SSH listener");
        let second = clone_ssh().expect("second clone of inherited SSH listener");
        drop((first, second));
        let grandchild = crate::process::command("/bin/sh", &[])
            .args([
                "-c",
                &format!(
                    "test -e /proc/self/fd/{HOSTED_SSH_LISTENER_FD} && echo HAS_FD; env | grep -c {HOSTED_SSH_LISTENER_FD_ENV} || true"
                ),
            ])
            .output()
            .unwrap();
        let seen = String::from_utf8(grandchild.stdout).unwrap();
        assert_eq!(seen.trim(), "0", "the grandchild saw: {seen}");
    }

    #[test]
    fn no_child_of_the_daemon_inherits_the_ssh_listener_or_its_variable() {
        use std::os::unix::process::CommandExt as _;
        if std::env::var_os(SSH_CHILD_ENV).is_some() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let sock = temp.path().join("ssh.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let source = listener.as_raw_fd();
        let mut child = crate::process::command(std::env::current_exe().unwrap(), &[]);
        child
            .args([SSH_CHILD_TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(SSH_CHILD_ENV, "1")
            .env(
                HOSTED_SSH_LISTENER_FD_ENV,
                HOSTED_SSH_LISTENER_FD.to_string(),
            );
        // SAFETY: only dup2 and fcntl between fork and exec.
        unsafe {
            child.pre_exec(move || {
                if libc::dup2(source, HOSTED_SSH_LISTENER_FD) == -1
                    || libc::fcntl(HOSTED_SSH_LISTENER_FD, libc::F_SETFD, 0) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = child.output().unwrap();
        drop(listener);
        assert!(
            output.status.success(),
            "the SSH daemon child failed: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }

    #[test]
    fn only_a_listening_unix_stream_socket_is_admitted_for_ssh() {
        let temp = tempfile::tempdir().unwrap();
        let sock = temp.path().join("ssh.sock");
        let valid = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        drop(admit_ssh_unix(OwnedFd::from(valid)).unwrap());

        let tcp = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert!(admit_ssh_unix(OwnedFd::from(tcp)).is_err());
        let (stream, _) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(admit_ssh_unix(OwnedFd::from(stream)).is_err());
        let udp = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert!(admit_ssh_unix(OwnedFd::from(udp)).is_err());
    }

    const PLATFORM_DIAL_CHILD_ENV: &str = "CODEWIRE_TEST_HOSTED_PLATFORM_DIAL_CHILD";
    const PLATFORM_DIAL_CHILD_TEST: &str = "hosted_listener::tests::inherited_platform_dial_child";

    #[test]
    fn inherited_platform_dial_child() {
        if std::env::var_os(PLATFORM_DIAL_CHILD_ENV).is_none() {
            return;
        }
        take_from_environment().unwrap();
        assert!(std::env::var_os(HOSTED_PLATFORM_DIAL_FD_ENV).is_none());
        assert!(codewire_network_session::hosted::platform_dial::is_installed());
        let grandchild = crate::process::command("/bin/sh", &[])
            .args([
                "-c",
                &format!(
                    "test -e /proc/self/fd/{HOSTED_PLATFORM_DIAL_FD} && echo HAS_FD; env | grep -c {HOSTED_PLATFORM_DIAL_FD_ENV} || true"
                ),
            ])
            .output()
            .unwrap();
        let seen = String::from_utf8(grandchild.stdout).unwrap();
        assert_eq!(seen.trim(), "0", "the grandchild saw: {seen}");
    }

    #[test]
    fn no_child_of_the_daemon_inherits_the_platform_dial_fd_or_its_variable() {
        use std::os::unix::process::CommandExt as _;
        if std::env::var_os(PLATFORM_DIAL_CHILD_ENV).is_some() {
            return;
        }
        let (_server, client) =
            codewire_network_session::hosted::platform_dial::create_control_pair().unwrap();
        let source = client.as_raw_fd();
        let mut child = crate::process::command(std::env::current_exe().unwrap(), &[]);
        child
            .args([
                PLATFORM_DIAL_CHILD_TEST,
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(PLATFORM_DIAL_CHILD_ENV, "1")
            .env(
                HOSTED_PLATFORM_DIAL_FD_ENV,
                HOSTED_PLATFORM_DIAL_FD.to_string(),
            );
        // SAFETY: only dup2 and fcntl between fork and exec.
        unsafe {
            child.pre_exec(move || {
                if libc::dup2(source, HOSTED_PLATFORM_DIAL_FD) == -1
                    || libc::fcntl(HOSTED_PLATFORM_DIAL_FD, libc::F_SETFD, 0) == -1
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = child.output().unwrap();
        drop(client);
        assert!(
            output.status.success(),
            "the platform-dial daemon child failed: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }
}
