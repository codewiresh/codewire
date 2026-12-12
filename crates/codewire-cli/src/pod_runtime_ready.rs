//! Pre-Tokio readiness probe helper (`cw __pod-runtime-ready`, #6207).
//!
//! Hosted `standard` and `confidential` sandbox Pods run this command as their
//! Kubernetes readiness probe instead of `/bin/sh -c 'test -f ...'`, so the
//! runtime image can drop its shell without waking suspended VMs over `:7777`.

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use codewire_daemon_proto::HOSTED_DAEMON_READY_FILE;

/// Execute `cw __pod-runtime-ready` before CLI configuration or Tokio startup.
///
/// Accepts no arguments beyond argv[0] and `__pod-runtime-ready`. Exits `0`
/// when [`HOSTED_DAEMON_READY_FILE`] is a regular file (without following
/// symlinks), `1` when absent or not a regular file, and `2` on unexpected
/// arguments.
pub fn run_pod_runtime_ready_from<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut iter = args.into_iter();
    let _argv0 = iter.next();
    let Some(subcommand) = iter.next() else {
        return 2;
    };
    if subcommand.into() != "__pod-runtime-ready" || iter.next().is_some() {
        return 2;
    }
    check_ready_marker(Path::new(HOSTED_DAEMON_READY_FILE))
}

fn check_ready_marker(path: &Path) -> i32 {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => 0,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn regular_file_is_ready() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("ready");
        fs::write(&marker, b"").expect("write marker");
        assert_eq!(check_ready_marker(&marker), 0);
    }

    #[test]
    fn missing_file_is_not_ready() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(check_ready_marker(&dir.path().join("missing")), 1);
    }

    #[test]
    fn directory_is_not_ready() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(check_ready_marker(dir.path()), 1);
    }

    #[test]
    fn symlink_is_not_ready() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target");
        let link = dir.path().join("ready");
        fs::write(&target, b"").expect("write target");
        symlink(&target, &link).expect("symlink");
        assert_eq!(check_ready_marker(&link), 1);
    }

    #[test]
    fn extra_arguments_are_refused() {
        assert_eq!(
            run_pod_runtime_ready_from(["cw", "__pod-runtime-ready", "/etc/passwd"]),
            2
        );
        assert_eq!(run_pod_runtime_ready_from(["cw", "other"]), 2);
    }
}
