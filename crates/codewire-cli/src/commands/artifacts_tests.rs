use super::*;

#[test]
fn validate_default_artifact_filename_rejects_traversal_and_control_chars() {
    for bad in [
        "",
        ".",
        "..",
        "../../.bashrc",
        "sub/file.txt",
        "sub\\file.txt",
        "/etc/passwd",
        "bad\0name",
        "line\nbreak.txt",
        "tab\tname.txt",
    ] {
        assert!(
            validate_default_artifact_filename(bad).is_err(),
            "expected {bad:?} to be rejected"
        );
    }
    assert_eq!(
        validate_default_artifact_filename("report-v1.tar.gz").unwrap(),
        "report-v1.tar.gz"
    );
}

#[tokio::test]
async fn write_artifact_download_writes_regular_file_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let written = write_artifact_download(Some(dir.path()), None, "bundle.bin", b"artifact-bytes")
        .await
        .unwrap();
    assert_eq!(written, dir.path().join("bundle.bin"));
    assert_eq!(std::fs::read(&written).unwrap(), b"artifact-bytes");
}

#[tokio::test]
async fn write_artifact_download_rejects_traversal_filename_without_explicit_output() {
    let dir = tempfile::tempdir().unwrap();
    let err = write_artifact_download(Some(dir.path()), None, "../../.bashrc", b"evil")
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("unsafe default artifact filename"),
        "unexpected error: {err:#}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn write_artifact_download_refuses_symlink_without_explicit_output() {
    let dir = tempfile::tempdir().unwrap();
    let canary = dir.path().join("canary.txt");
    std::fs::write(&canary, b"untouched").unwrap();
    let link = dir.path().join("report.txt");
    std::os::unix::fs::symlink(&canary, &link).unwrap();

    let err = write_artifact_download(Some(dir.path()), None, "report.txt", b"clobber")
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("symlink"),
        "expected symlink refusal, got: {err:#}"
    );
    assert_eq!(
        std::fs::read(&canary).unwrap(),
        b"untouched",
        "symlink target must not be modified"
    );
}
