//! Shared guest tmpfs backing `/tmp` in both the workspace container and the
//! guest-local Docker daemon chroot, isolated from guest PID 1's own `/tmp`.

use super::*;

pub(super) const WORKSPACE_TMP_PATH: &str = "/run/codewire/workspace-tmp";
pub(super) const WORKSPACE_TMP_MOUNT_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
pub(super) const WORKSPACE_TMP_MOUNT_DATA: &str = "mode=1777,size=50%";

pub(super) fn prepare_workspace_tmp() -> Result<()> {
    prepare_workspace_tmp_at(Path::new(WORKSPACE_TMP_PATH), mount_fs)
}

fn prepare_workspace_tmp_at<F>(path: &Path, mut mount: F) -> Result<()>
where
    F: FnMut(&str, &str, &str, libc::c_ulong, &str) -> Result<()>,
{
    create_dir(path, 0o700)?;
    let target = path
        .to_str()
        .context("shared workspace /tmp mount path is not UTF-8")?;
    mount(
        "tmpfs",
        target,
        "tmpfs",
        WORKSPACE_TMP_MOUNT_FLAGS,
        WORKSPACE_TMP_MOUNT_DATA,
    )
    .context("mount shared workspace /tmp tmpfs")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_tmp_path_is_isolated_from_guest_root_tmp() {
        assert_eq!(WORKSPACE_TMP_PATH, "/run/codewire/workspace-tmp");
        assert_ne!(WORKSPACE_TMP_PATH, "/tmp");
    }

    #[test]
    fn prepare_workspace_tmp_mounts_sized_nosuid_nodev_exec_tmpfs() {
        let root = tempfile::tempdir().unwrap();
        let mountpoint = root.path().join("workspace-tmp");
        let mut recorded = Vec::new();

        prepare_workspace_tmp_at(&mountpoint, |source, target, kind, flags, data| {
            recorded.push((
                source.to_owned(),
                target.to_owned(),
                kind.to_owned(),
                flags,
                data.to_owned(),
            ));
            Ok(())
        })
        .unwrap();

        let metadata = fs::symlink_metadata(&mountpoint).unwrap();
        assert!(metadata.file_type().is_dir());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);

        assert_eq!(recorded.len(), 1);
        let (source, target, kind, flags, data) = &recorded[0];
        assert_eq!(source, "tmpfs");
        assert_eq!(target, mountpoint.to_str().unwrap());
        assert_eq!(kind, "tmpfs");
        assert_ne!(flags & libc::MS_NOSUID, 0);
        assert_ne!(flags & libc::MS_NODEV, 0);
        assert_eq!(flags & libc::MS_NOEXEC, 0);
        assert_eq!(flags & libc::MS_RDONLY, 0);
        let options: Vec<&str> = data.split(',').collect();
        assert!(
            options.contains(&"mode=1777"),
            "missing mode=1777 in {data}"
        );
        assert!(options.contains(&"size=50%"), "missing size=50% in {data}");
    }

    #[test]
    fn prepare_workspace_tmp_fails_closed_when_mountpoint_is_symlink() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("outside");
        fs::create_dir(&target).unwrap();
        let mountpoint = root.path().join("workspace-tmp");
        std::os::unix::fs::symlink(&target, &mountpoint).unwrap();

        let mut mount_called = false;
        let error = prepare_workspace_tmp_at(&mountpoint, |_, _, _, _, _| {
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
