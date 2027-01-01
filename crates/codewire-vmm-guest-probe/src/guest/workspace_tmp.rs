//! Shared disk-backed directory for `/tmp` in both the workspace container and
//! the guest-local Docker daemon chroot, isolated from guest PID 1's own `/tmp`.
//!
//! Backed by `/generation/workspace-tmp` on `root.raw` rather than RAM-backed
//! `tmpfs` so large builds or clones under `/tmp` consume root disk space
//! instead of VM RAM.

use super::*;

pub(super) const WORKSPACE_TMP_BACKING_PATH: &str = "/generation/workspace-tmp";
pub(super) const WORKSPACE_TMP_PATH: &str = "/run/codewire/workspace-tmp";
pub(super) const WORKSPACE_TMP_BIND_FLAGS: libc::c_ulong = libc::MS_BIND;
pub(super) const WORKSPACE_TMP_REMOUNT_FLAGS: libc::c_ulong = libc::MS_BIND
    | libc::MS_REMOUNT
    | libc::MS_NOSUID
    | libc::MS_NODEV
    | libc::MS_NOATIME
    | libc::MS_NODIRATIME;

pub(super) fn prepare_workspace_tmp() -> Result<()> {
    prepare_workspace_tmp_at(
        Path::new(WORKSPACE_TMP_BACKING_PATH),
        Path::new(WORKSPACE_TMP_PATH),
        mount_fs,
    )
}

fn prepare_workspace_tmp_at<F>(backing: &Path, mountpoint: &Path, mut mount: F) -> Result<()>
where
    F: FnMut(&str, &str, &str, libc::c_ulong, &str) -> Result<()>,
{
    create_dir(backing, 0o1777)?;
    create_dir(mountpoint, 0o700)?;
    let source = backing
        .to_str()
        .context("shared workspace /tmp backing path is not UTF-8")?;
    let target = mountpoint
        .to_str()
        .context("shared workspace /tmp mount path is not UTF-8")?;
    mount(source, target, "none", WORKSPACE_TMP_BIND_FLAGS, "")
        .context("bind shared workspace /tmp backing directory")?;
    mount(source, target, "none", WORKSPACE_TMP_REMOUNT_FLAGS, "")
        .context("confine shared workspace /tmp bind mount")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_tmp_paths_are_backed_on_root_generation_and_isolated_from_guest_root_tmp() {
        assert_eq!(WORKSPACE_TMP_BACKING_PATH, "/generation/workspace-tmp");
        assert!(WORKSPACE_TMP_BACKING_PATH.starts_with(&format!("{ROOT_MOUNT_PATH}/")));
        assert_eq!(WORKSPACE_TMP_PATH, "/run/codewire/workspace-tmp");
        assert_ne!(WORKSPACE_TMP_PATH, "/tmp");
    }

    #[test]
    fn prepare_workspace_tmp_bind_mounts_sticky_root_disk_dir_with_nosuid_nodev_and_exec() {
        let root = tempfile::tempdir().unwrap();
        let backing = root.path().join("generation-workspace-tmp");
        let mountpoint = root.path().join("workspace-tmp");
        let mut recorded = Vec::new();

        prepare_workspace_tmp_at(
            &backing,
            &mountpoint,
            |source, target, kind, flags, data| {
                recorded.push((
                    source.to_owned(),
                    target.to_owned(),
                    kind.to_owned(),
                    flags,
                    data.to_owned(),
                ));
                Ok(())
            },
        )
        .unwrap();

        let backing_meta = fs::symlink_metadata(&backing).unwrap();
        assert!(backing_meta.file_type().is_dir());
        assert_eq!(backing_meta.permissions().mode() & 0o7777, 0o1777);

        let mount_meta = fs::symlink_metadata(&mountpoint).unwrap();
        assert!(mount_meta.file_type().is_dir());
        assert_eq!(mount_meta.permissions().mode() & 0o777, 0o700);

        assert_eq!(recorded.len(), 2);
        let (bind_src, bind_dst, bind_kind, bind_flags, bind_data) = &recorded[0];
        assert_eq!(bind_src, backing.to_str().unwrap());
        assert_eq!(bind_dst, mountpoint.to_str().unwrap());
        assert_eq!(bind_kind, "none");
        assert_eq!(*bind_flags, libc::MS_BIND);
        assert_eq!(bind_data, "");

        let (remount_src, remount_dst, remount_kind, remount_flags, remount_data) = &recorded[1];
        assert_eq!(remount_src, backing.to_str().unwrap());
        assert_eq!(remount_dst, mountpoint.to_str().unwrap());
        assert_eq!(remount_kind, "none");
        assert_ne!(remount_flags & libc::MS_BIND, 0);
        assert_ne!(remount_flags & libc::MS_REMOUNT, 0);
        assert_ne!(remount_flags & libc::MS_NOSUID, 0);
        assert_ne!(remount_flags & libc::MS_NODEV, 0);
        assert_ne!(remount_flags & libc::MS_NOATIME, 0);
        assert_ne!(remount_flags & libc::MS_NODIRATIME, 0);
        assert_eq!(remount_flags & libc::MS_NOEXEC, 0);
        assert_eq!(remount_flags & libc::MS_RDONLY, 0);
        assert_eq!(remount_data, "");

        // Re-running on an existing backing directory preserves existing files
        // and keeps `0o1777` sticky permissions.
        let marker = backing.join("preserved");
        fs::write(&marker, b"keep").unwrap();
        prepare_workspace_tmp_at(&backing, &mountpoint, |_, _, _, _, _| Ok(())).unwrap();
        assert_eq!(fs::read(&marker).unwrap(), b"keep");
        assert_eq!(
            fs::symlink_metadata(&backing).unwrap().permissions().mode() & 0o7777,
            0o1777
        );
    }

    #[test]
    fn prepare_workspace_tmp_fails_closed_when_backing_or_mountpoint_is_symlink() {
        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside");
        fs::create_dir(&outside).unwrap();

        let symlink_backing = root.path().join("backing-link");
        std::os::unix::fs::symlink(&outside, &symlink_backing).unwrap();
        let mountpoint = root.path().join("workspace-tmp-1");
        let mut mount_called = false;
        let error = prepare_workspace_tmp_at(&symlink_backing, &mountpoint, |_, _, _, _, _| {
            mount_called = true;
            Ok(())
        })
        .expect_err("symlink backing directory must fail closed");
        assert!(
            !mount_called,
            "mount must not be called when backing directory is a symlink"
        );
        assert!(
            error
                .chain()
                .any(|cause| cause.to_string().contains("not a directory")),
            "unexpected error for symlink backing directory: {error:#}"
        );

        let backing = root.path().join("backing-dir");
        let symlink_mountpoint = root.path().join("workspace-tmp-link");
        std::os::unix::fs::symlink(&outside, &symlink_mountpoint).unwrap();
        let mut mount_called = false;
        let error = prepare_workspace_tmp_at(&backing, &symlink_mountpoint, |_, _, _, _, _| {
            mount_called = true;
            Ok(())
        })
        .expect_err("symlink mountpoint must fail closed");
        assert!(
            !mount_called,
            "mount must not be called when mountpoint is a symlink"
        );
        assert!(
            error
                .chain()
                .any(|cause| cause.to_string().contains("not a directory")),
            "unexpected error for symlink mountpoint: {error:#}"
        );
    }
}
