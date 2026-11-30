use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;

use super::*;

fn short_temp_root() -> (tempfile::TempDir, PrivateRoot) {
    let dir = tempfile::Builder::new()
        .prefix("ib-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let canonical = fs::canonicalize(dir.path()).unwrap();
    let root = PrivateRoot::open(&canonical).unwrap();
    (dir, root)
}

fn state_root_for_candidate_socket_len(
    target_socket_len: usize,
) -> (tempfile::TempDir, PrivateRoot) {
    let (dir, base) = short_temp_root();
    let suffix_len = 1
        + WORK_DIRECTORY.len()
        + 1
        + Uuid::nil().simple().to_string().len()
        + 1
        + VSOCK_SOCKET_NAME.len();
    let target_root_len = target_socket_len
        .checked_sub(suffix_len)
        .expect("target socket length must exceed fixed build work suffix");
    let current_len = base.path().as_os_str().len();
    let extra = target_root_len
        .checked_sub(current_len + 1)
        .expect("short temp root must leave room for boundary padding");
    let padded = base
        .ensure_dir(Path::new(&"x".repeat(extra)), 0o700)
        .unwrap();
    let root = PrivateRoot::open(&padded).unwrap();
    assert_eq!(
        root.path().as_os_str().len() + suffix_len,
        target_socket_len
    );
    (dir, root)
}

fn bind_private_socket(path: &Path) {
    let listener = UnixListener::bind(path).unwrap();
    set_socket_private(path).unwrap();
    drop(listener);
}

#[test]
fn short_state_root_places_sockets_in_work_root_without_touching_tmp() {
    let (_temp, state_root) = short_temp_root();
    let predicted_socket_dir = socket_dir::predicted(state_root.path());
    assert!(!predicted_socket_dir.exists());

    let created = BuildWork::create(&state_root).unwrap();
    let expected_work_root = state_root.path().join(WORK_DIRECTORY).join(&created.name);
    assert_eq!(created.root.path(), expected_work_root);
    assert_eq!(
        created.vsock_socket,
        expected_work_root.join(VSOCK_SOCKET_NAME)
    );
    #[cfg(target_os = "linux")]
    assert_eq!(created.api_socket, expected_work_root.join(API_SOCKET_NAME));
    assert!(!predicted_socket_dir.exists());
    assert!(!state_root.path().join(socket_dir::RECORD).exists());

    let opened = BuildWork::open(&state_root, &created.name).unwrap();
    assert_eq!(opened.root.path(), created.root.path());
    assert_eq!(opened.vsock_socket, created.vsock_socket);
    #[cfg(target_os = "linux")]
    assert_eq!(opened.api_socket, created.api_socket);
    assert!(!predicted_socket_dir.exists());
    assert!(!state_root.path().join(socket_dir::RECORD).exists());

    bind_private_socket(&created.vsock_socket);
    #[cfg(target_os = "linux")]
    bind_private_socket(&created.api_socket);
    assert!(created.vsock_socket.exists());
    #[cfg(target_os = "linux")]
    assert!(created.api_socket.exists());

    // Dropping the builder's non-owning handle unlinks sockets without removing
    // the work directory owned by the supervisor.
    drop(opened);
    assert!(!created.vsock_socket.exists());
    #[cfg(target_os = "linux")]
    assert!(!created.api_socket.exists());
    assert!(expected_work_root.is_dir());

    drop(created);
    assert!(!expected_work_root.exists());
    assert!(!predicted_socket_dir.exists());
}

#[test]
fn long_state_root_falls_back_to_socket_dir_and_cleans_up_on_drop() {
    let (_temp, state_root) =
        state_root_for_candidate_socket_len(socket_dir::MAXIMUM_SOCKET_PATH_BYTES + 24);

    let created = BuildWork::create(&state_root).unwrap();
    let expected_work_root = state_root.path().join(WORK_DIRECTORY).join(&created.name);
    let expected_socket_root = socket_dir::predicted(state_root.path())
        .join(SOCKET_PARENT_DIRECTORY)
        .join(&created.name);

    assert_eq!(created.root.path(), expected_work_root);
    assert!(expected_socket_root.is_dir());
    assert_eq!(
        created.vsock_socket,
        expected_socket_root.join(VSOCK_SOCKET_NAME)
    );
    assert!(created.vsock_socket.as_os_str().len() <= socket_dir::MAXIMUM_SOCKET_PATH_BYTES);
    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            created.api_socket,
            expected_socket_root.join(API_SOCKET_NAME)
        );
        assert!(created.api_socket.as_os_str().len() <= socket_dir::MAXIMUM_SOCKET_PATH_BYTES);
    }
    assert!(!created.vsock_socket.starts_with(created.root.path()));

    let opened = BuildWork::open(&state_root, &created.name).unwrap();
    assert_eq!(opened.root.path(), created.root.path());
    assert_eq!(opened.vsock_socket, created.vsock_socket);
    #[cfg(target_os = "linux")]
    assert_eq!(opened.api_socket, created.api_socket);

    bind_private_socket(&created.vsock_socket);
    #[cfg(target_os = "linux")]
    bind_private_socket(&created.api_socket);

    drop(opened);
    assert!(!created.vsock_socket.exists());
    #[cfg(target_os = "linux")]
    assert!(!created.api_socket.exists());
    assert!(expected_socket_root.is_dir());
    assert!(expected_work_root.is_dir());

    drop(created);
    assert!(!expected_socket_root.exists());
    assert!(!expected_work_root.exists());
}

#[test]
fn socket_placement_switches_at_exact_maximum_socket_path_bytes() {
    let (_at_limit_temp, at_limit_root) =
        state_root_for_candidate_socket_len(socket_dir::MAXIMUM_SOCKET_PATH_BYTES);
    let predicted_at_limit = socket_dir::predicted(at_limit_root.path());
    let at_limit = BuildWork::create(&at_limit_root).unwrap();
    assert_eq!(
        at_limit.vsock_socket,
        at_limit.root.path().join(VSOCK_SOCKET_NAME)
    );
    assert_eq!(
        at_limit.vsock_socket.as_os_str().len(),
        socket_dir::MAXIMUM_SOCKET_PATH_BYTES
    );
    assert!(!predicted_at_limit.exists());
    let opened_at_limit = BuildWork::open(&at_limit_root, &at_limit.name).unwrap();
    assert_eq!(opened_at_limit.vsock_socket, at_limit.vsock_socket);
    drop(opened_at_limit);
    drop(at_limit);

    let (_over_limit_temp, over_limit_root) =
        state_root_for_candidate_socket_len(socket_dir::MAXIMUM_SOCKET_PATH_BYTES + 1);
    let over_limit = BuildWork::create(&over_limit_root).unwrap();
    let expected_socket_root = socket_dir::predicted(over_limit_root.path())
        .join(SOCKET_PARENT_DIRECTORY)
        .join(&over_limit.name);
    assert_eq!(
        over_limit.vsock_socket,
        expected_socket_root.join(VSOCK_SOCKET_NAME)
    );
    let opened_over_limit = BuildWork::open(&over_limit_root, &over_limit.name).unwrap();
    assert_eq!(opened_over_limit.vsock_socket, over_limit.vsock_socket);
    drop(opened_over_limit);
    drop(over_limit);
    assert!(!expected_socket_root.exists());
}
