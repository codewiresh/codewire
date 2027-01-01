use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};

use super::*;

#[test]
fn wipe_regular_no_follow_refuses_symlink_and_preserves_canary() {
    let dir = tempfile::tempdir().unwrap();
    let canary = dir.path().join("outside-canary.txt");
    fs::write(&canary, b"do-not-zero-me").unwrap();
    let creds = dir.path().join("credentials");
    fs::create_dir(&creds).unwrap();
    symlink(&canary, creds.join("daemon.token")).unwrap();

    let err = wipe_regular_no_follow(&creds, "daemon.token").unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
    assert_eq!(fs::read(&canary).unwrap(), b"do-not-zero-me");
}

#[test]
fn wipe_regular_no_follow_zeroes_and_unlinks_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    let creds = dir.path().join("credentials");
    fs::create_dir(&creds).unwrap();
    let token = creds.join("daemon.token");
    fs::write(&token, b"secret-token-value").unwrap();

    wipe_regular_no_follow(&creds, "daemon.token").unwrap();
    assert!(!token.exists());
}

#[test]
fn open_create_and_read_no_follow_reject_symlinks_without_touching_canary() {
    let dir = tempfile::tempdir().unwrap();
    let canary = dir.path().join("canary.log");
    fs::write(&canary, b"intact").unwrap();
    let link = dir.path().join("ch.stderr.log");
    symlink(&canary, &link).unwrap();

    assert!(open_create_regular_no_follow(&link, 0o600, true).is_err());
    assert!(read_regular_to_string_no_follow(&link).is_err());
    assert_eq!(fs::read(&canary).unwrap(), b"intact");
}

#[test]
fn copy_regular_no_follow_rejects_symlink_source_and_destination() {
    let dir = tempfile::tempdir().unwrap();
    let canary = dir.path().join("canary.raw");
    fs::write(&canary, b"canary-data").unwrap();
    let sym_src = dir.path().join("disk.raw");
    symlink(&canary, &sym_src).unwrap();
    let dst = dir.path().join("staged.raw");
    assert!(copy_regular_no_follow(&sym_src, &dst, 0o600).is_err());
    assert!(!dst.exists());

    let real_src = dir.path().join("real.raw");
    fs::write(&real_src, b"disk-bytes").unwrap();
    let sym_dst = dir.path().join("sym-dst.raw");
    symlink(&canary, &sym_dst).unwrap();
    assert!(copy_regular_no_follow(&real_src, &sym_dst, 0o600).is_err());
    assert_eq!(fs::read(&canary).unwrap(), b"canary-data");

    assert_eq!(copy_regular_no_follow(&real_src, &dst, 0o600).unwrap(), 10);
    assert_eq!(fs::read(&dst).unwrap(), b"disk-bytes");
}

#[test]
fn seal_dir_tree_fd_rejects_symlinks_hardlinks_and_unexpected_entries_and_seals_modes() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Rejects symlink inside nested subdir.
    let sym_tree = dir.path().join("sym-tree");
    fs::create_dir_all(sym_tree.join("vmm")).unwrap();
    let outside = dir.path().join("outside");
    fs::write(&outside, b"outside").unwrap();
    symlink(&outside, sym_tree.join("vmm/memory-ranges")).unwrap();
    assert!(
        seal_dir_tree_fd(
            &sym_tree,
            None,
            0o500,
            0o400,
            true,
            Some(&["manifest.json", "vmm", "disks"]),
        )
        .is_err()
    );

    // 2. Rejects hardlink (`nlink > 1`).
    let hl_tree = dir.path().join("hl-tree");
    fs::create_dir_all(hl_tree.join("disks")).unwrap();
    fs::hard_link(&outside, hl_tree.join("disks/state.raw")).unwrap();
    assert!(
        seal_dir_tree_fd(
            &hl_tree,
            None,
            0o500,
            0o400,
            true,
            Some(&["manifest.json", "vmm", "disks"]),
        )
        .is_err()
    );

    // 3. Rejects unexpected top-level entry.
    let extra_tree = dir.path().join("extra-tree");
    fs::create_dir_all(&extra_tree).unwrap();
    fs::write(extra_tree.join("manifest.json"), b"{}").unwrap();
    fs::write(extra_tree.join("unexpected"), b"bad").unwrap();
    assert!(
        seal_dir_tree_fd(
            &extra_tree,
            None,
            0o500,
            0o400,
            true,
            Some(&["manifest.json", "vmm", "disks"]),
        )
        .is_err()
    );

    // 4. Valid tree seals files to 0400 and dirs to 0500.
    let ok_tree = dir.path().join("ok-tree");
    fs::create_dir_all(ok_tree.join("vmm")).unwrap();
    fs::create_dir_all(ok_tree.join("disks")).unwrap();
    fs::write(ok_tree.join("manifest.json"), b"{\"ok\":true}").unwrap();
    fs::write(ok_tree.join("vmm/config.json"), b"{}").unwrap();
    fs::write(ok_tree.join("disks/state.raw"), b"disk").unwrap();

    let (dir_fd, seen) = seal_dir_tree_fd(
        &ok_tree,
        None,
        0o500,
        0o400,
        true,
        Some(&["manifest.json", "vmm", "disks"]),
    )
    .unwrap();
    assert!(seen.contains("manifest.json"));
    assert_eq!(
        read_file_at_no_follow(dir_fd.as_raw_fd(), "manifest.json").unwrap(),
        b"{\"ok\":true}"
    );
    assert_eq!(
        fs::symlink_metadata(&ok_tree).unwrap().permissions().mode() & 0o777,
        0o500
    );
    assert_eq!(
        fs::symlink_metadata(ok_tree.join("vmm"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o500
    );
    assert_eq!(
        fs::symlink_metadata(ok_tree.join("vmm/config.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o400
    );
    // Restore write bits so tempdir cleanup succeeds as non-root.
    let _ = fs::set_permissions(&ok_tree, fs::Permissions::from_mode(0o700));
    let _ = fs::set_permissions(ok_tree.join("vmm"), fs::Permissions::from_mode(0o700));
    let _ = fs::set_permissions(ok_tree.join("disks"), fs::Permissions::from_mode(0o700));
}

#[test]
fn verify_path_within_root_no_symlinks_rejects_escape_and_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vm-state");
    let other = dir.path().join("sibling");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&other).unwrap();
    let real_sock = root.join("vsock.sock");
    fs::write(&real_sock, b"").unwrap();
    let other_sock = other.join("vsock.sock");
    fs::write(&other_sock, b"").unwrap();
    let sym_sock = root.join("sym.sock");
    symlink(&other_sock, &sym_sock).unwrap();

    assert!(verify_path_within_root_no_symlinks(&root, &real_sock).is_ok());
    assert!(verify_path_within_root_no_symlinks(&root, &sym_sock).is_err());
    assert!(verify_path_within_root_no_symlinks(&root, &other_sock).is_err());
    assert!(
        verify_path_within_root_no_symlinks(&root, &root.join("../sibling/vsock.sock")).is_err()
    );
}

#[tokio::test]
async fn verify_unix_stream_peer_uid_accepts_matching_and_rejects_mismatched_uid() {
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("test.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    let stream = UnixStream::connect(&sock_path).await.unwrap();
    let my_uid = current_euid();
    assert!(verify_unix_stream_peer_uid(&stream, my_uid).is_ok());
    let wrong_uid = my_uid.wrapping_add(1);
    assert!(verify_unix_stream_peer_uid(&stream, wrong_uid).is_err());
    let _ = accept_task.await;
}

#[test]
fn parse_and_verify_pid_uid_checks_all_four_uid_fields() {
    assert_eq!(
        parse_proc_status_uids("Name:\tworker\nUid:\t200001\t200001\t200001\t200001\n"),
        Some([200_001, 200_001, 200_001, 200_001])
    );
    assert_eq!(parse_proc_status_uids("Name:\tworker\n"), None);

    let my_pid = std::process::id();
    let my_uid = current_euid();
    assert!(verify_pid_uid(my_pid, my_uid).is_ok());
    assert!(verify_pid_uid(my_pid, my_uid.wrapping_add(1)).is_err());
}

#[test]
fn ephemeral_helper_cgroup_writes_kill_and_drains_when_unpopulated() {
    let dir = tempfile::tempdir().unwrap();
    let cg_dir = dir.path().join("helper-test");
    fs::create_dir(&cg_dir).unwrap();
    fs::write(cg_dir.join("cgroup.kill"), "").unwrap();
    fs::write(cg_dir.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();

    let cg = EphemeralHelperCgroup {
        path: cg_dir.clone(),
    };
    cg.kill_and_drain(Duration::from_millis(50));
    assert_eq!(
        fs::read_to_string(cg_dir.join("cgroup.kill")).unwrap(),
        "1\n"
    );
}

#[test]
fn is_sealed_shared_ro_file_no_follow_enforces_mode_regular_and_nofollow() {
    let dir = tempfile::tempdir().unwrap();

    let ro_file = dir.path().join("image.raw");
    fs::write(&ro_file, b"sealed").unwrap();
    fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
    assert!(is_sealed_shared_ro_file_no_follow(&ro_file));

    // Symlink to a sealed 0o444 file must be rejected via O_NOFOLLOW.
    let sym = dir.path().join("sym.raw");
    symlink(&ro_file, &sym).unwrap();
    assert!(!is_sealed_shared_ro_file_no_follow(&sym));

    // Directory must be rejected.
    assert!(!is_sealed_shared_ro_file_no_follow(dir.path()));

    // Non-0o444 modes (writable, private 0o400, executable 0o555) must be rejected.
    for mode in [0o644_u32, 0o600, 0o400, 0o555] {
        let f = dir.path().join(format!("mode-{mode:o}.raw"));
        fs::write(&f, b"x").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(mode)).unwrap();
        assert!(
            !is_sealed_shared_ro_file_no_follow(&f),
            "mode {mode:o} must not be admitted as shared RO"
        );
    }
}

#[test]
fn retry_on_eintr_retries_interrupted_and_propagates_would_block() {
    let mut attempts = 0usize;
    let n = retry_on_eintr(|| {
        attempts += 1;
        if attempts < 3 {
            Err(io::Error::from(io::ErrorKind::Interrupted))
        } else {
            Ok(12)
        }
    })
    .expect("should succeed after EINTR retries");
    assert_eq!(n, 12);
    assert_eq!(attempts, 3);

    let mut wb_attempts = 0usize;
    let err = retry_on_eintr(|| {
        wb_attempts += 1;
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    })
    .expect_err("WouldBlock must not retry");
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(wb_attempts, 1);
}

#[tokio::test]
async fn peek_unix_stream_nonblocking_peeks_without_consuming_and_reports_would_block() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (mut writer, mut reader) = UnixStream::pair().expect("unix stream pair");
    let mut peek_buf = [0u8; 16];
    let err = peek_unix_stream_nonblocking(&reader, &mut peek_buf)
        .expect_err("empty socket must return WouldBlock");
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

    writer.write_all(b"OK 7777\nSSH").await.expect("write");
    reader.readable().await.expect("readable");
    let n = peek_unix_stream_nonblocking(&reader, &mut peek_buf).expect("peek");
    assert_eq!(&peek_buf[..n], b"OK 7777\nSSH");

    // Bytes remain unread in the socket buffer.
    let mut line = [0u8; 8];
    reader.read_exact(&mut line).await.expect("read line");
    assert_eq!(&line, b"OK 7777\n");
}

#[test]
fn chown_no_follow_staged_hardlink_accepts_nlink_2_same_inode_and_rejects_mismatches() {
    let dir = tempfile::tempdir().unwrap();
    let canonical = dir.path().join("canonical.raw");
    let staged = dir.path().join("staged.raw");
    let other = dir.path().join("other.raw");
    let third = dir.path().join("third.raw");
    let symlink = dir.path().join("staged-link.raw");

    fs::write(&canonical, b"vol-data").unwrap();
    fs::write(&other, b"other-data").unwrap();
    let uid = current_euid();

    // nlink == 1 (canonical vs itself) must be rejected.
    let err = chown_no_follow_staged_hardlink_if_root(&canonical, &canonical, uid, uid)
        .expect_err("nlink == 1 must be rejected");
    assert!(err.to_string().contains("nlink=1"), "got: {err}");

    // Different inodes must be rejected.
    let err = chown_no_follow_staged_hardlink_if_root(&canonical, &other, uid, uid)
        .expect_err("different inode must be rejected");
    assert!(
        err.to_string().contains("does not share inode"),
        "got: {err}"
    );

    // Symlink at staged_path must be rejected (O_NOFOLLOW -> ELOOP).
    std::os::unix::fs::symlink(&canonical, &symlink).unwrap();
    assert!(chown_no_follow_staged_hardlink_if_root(&canonical, &symlink, uid, uid).is_err());

    // Exact match: hard link sharing (dev, ino) with nlink == 2 succeeds.
    fs::hard_link(&canonical, &staged).unwrap();
    chown_no_follow_staged_hardlink_if_root(&canonical, &staged, uid, uid)
        .expect("matching (dev, ino) with nlink == 2 must succeed");

    // Third hard link (nlink == 3) must be rejected to prevent third-party aliasing.
    fs::hard_link(&canonical, &third).unwrap();
    let err = chown_no_follow_staged_hardlink_if_root(&canonical, &staged, uid, uid)
        .expect_err("nlink == 3 must be rejected");
    assert!(err.to_string().contains("nlink=3"), "got: {err}");
}
