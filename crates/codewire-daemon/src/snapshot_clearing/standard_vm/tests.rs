use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::process::Command;

use codewire_ext4_scrub::files::{self, Lookup};
use sha2::{Digest as _, Sha256};

use super::*;

const TOKEN: &str = "synthetic-standard-vm-clearing-token";

fn codex_login() -> String {
    format!(
        r#"{{"auth_mode":"chatgpt","tokens":{{"access_token":"{TOKEN}","refresh_token":"codewire-managed-no-refresh-token"}}}}"#
    )
}

fn claude_login() -> String {
    let nonce = "0123456789abcdef0123456789abcdef";
    format!(
        r#"{{"claudeAiOauth":{{"accessToken":"{TOKEN}","refreshToken":"codewire-managed-no-refresh-token-{nonce}"}},"mcpOAuth":{{"kept":"no"}}}}"#
    )
}

fn antigravity_login() -> String {
    let marker = crate::delivered_logins::antigravity::ANTIGRAVITY_MANAGED_REFRESH_TOKEN;
    format!(
        r#"{{"auth_method":"consumer","token":{{"access_token":"{TOKEN}","refresh_token":"{marker}"}}}}"#
    )
}

fn tool(name: &str) -> PathBuf {
    ["/usr/sbin", "/usr/bin", "/sbin"]
        .iter()
        .map(|directory| Path::new(directory).join(name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{name} for standard VM clearing tests"))
}

fn make_standard_pvc_with_state_disk(scratch: &Path) -> PathBuf {
    let disks_dir = scratch.join("runtime/vms/5ead0001-0000-4000-8000-000000000001/disks");
    fs::create_dir_all(&disks_dir).unwrap();
    let disk = disks_dir.join("state.raw");
    File::create(&disk)
        .unwrap()
        .set_len(32 * 1024 * 1024)
        .unwrap();
    let status = Command::new(tool("mkfs.ext4"))
        .args(["-q", "-F", "-b", "4096", "-E", "nodiscard"])
        .arg(&disk)
        .env_clear()
        .env("LC_ALL", "C")
        .status()
        .unwrap();
    assert!(status.success());
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o600)).unwrap();
    disk
}

fn debugfs_setup(disk: &Path, request: &str) {
    let output = Command::new(tool("debugfs"))
        .args(["-w", "-R", request])
        .arg(disk)
        .env_clear()
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(output.status.success(), "{request}: {:?}", output);
}

fn plant(disk: &Path, scratch: &Path, destination: &str, contents: &str) {
    let host = scratch.join("planted");
    fs::write(&host, contents).unwrap();
    debugfs_setup(
        disk,
        &format!("write {} {destination}", host.to_str().unwrap()),
    );
    fs::remove_file(host).unwrap();
}

fn holds_token(disk: &Path) -> bool {
    fs::read(disk)
        .unwrap()
        .windows(TOKEN.len())
        .any(|window| window == TOKEN.as_bytes())
}

fn plant_valid_live_checkpoint(pvc: &Path) -> (PathBuf, PathBuf) {
    let ckpt_snap =
        pvc.join("runtime/vms/5ead0001-0000-4000-8000-000000000001/checkpoints/snapshot");
    fs::create_dir_all(&ckpt_snap).unwrap();
    let config = b"{\"cpus\":2}";
    let state = b"{\"vcpus\":2}";
    let memory = vec![0x5a_u8; 4096];
    fs::write(ckpt_snap.join("config.json"), config).unwrap();
    fs::write(ckpt_snap.join("state.json"), state).unwrap();
    fs::write(ckpt_snap.join("memory-ranges"), &memory).unwrap();

    let rec_dir = pvc.join("runtime/snapshot-checkpoint");
    fs::create_dir_all(&rec_dir).unwrap();
    let record = serde_json::json!({
        "schema_version": 1,
        "restore_generation": 4,
        "config_sha256": format!("{:x}", Sha256::digest(config)),
        "state_sha256": format!("{:x}", Sha256::digest(state)),
        "memory_bytes": memory.len(),
    });
    fs::write(
        rec_dir.join("record.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    fs::write(rec_dir.join("generation"), b"4\n").unwrap();
    (ckpt_snap, rec_dir)
}

#[tokio::test]
async fn clears_delivered_logins_and_environment_trees_inside_standard_state_raw() {
    let scratch = tempfile::tempdir().unwrap();
    let pvc = scratch.path().join("pvc");
    fs::create_dir(&pvc).unwrap();
    let disk = make_standard_pvc_with_state_disk(&pvc);

    for dir in [
        "agent-homes",
        "agent-homes/codex",
        "home",
        "home/.codex",
        "home/.claude",
        "home/.gemini",
        "home/.gemini/antigravity-cli",
        "home/.codewire",
        "home/.codewire/daemon",
        "home/.codewire/daemon/sessions",
        "home/.codewire/tmp",
        "home/.local",
        "home/.local/state",
        "home/.local/state/codewire",
        "home/.local/state/codewire/platform-managed-agents-v1",
        "codewire",
        "codewire/cw-runtime",
    ] {
        debugfs_setup(&disk, &format!("mkdir {dir}"));
    }

    plant(
        &disk,
        scratch.path(),
        "agent-homes/codex/auth.json",
        &codex_login(),
    );
    plant(
        &disk,
        scratch.path(),
        "home/.codex/auth.json",
        &codex_login(),
    );
    plant(
        &disk,
        scratch.path(),
        "home/.claude/.credentials.json",
        &claude_login(),
    );
    plant(
        &disk,
        scratch.path(),
        "home/.gemini/antigravity-cli/antigravity-oauth-token",
        &antigravity_login(),
    );
    plant(
        &disk,
        scratch.path(),
        "home/.codewire/daemon/sessions/s1.log",
        "session-data",
    );
    plant(
        &disk,
        scratch.path(),
        "home/.local/state/codewire/platform-managed-agents-v1/book",
        "agent-book",
    );
    plant(
        &disk,
        scratch.path(),
        "home/.codewire/tmp/scratch",
        "tmp-data",
    );
    plant(
        &disk,
        scratch.path(),
        "codewire/cw-runtime/selected",
        "env-1",
    );
    plant(&disk, scratch.path(), "home/keep.txt", "user-work-kept");

    assert!(holds_token(&disk));
    let before = fs::metadata(&disk).unwrap();

    let report = clear_standard_vm_volume(&pvc).await.unwrap();
    assert_eq!(report.logins_removed, 4);
    assert_eq!(report.trees_removed, 4);
    assert!(
        !holds_token(&disk),
        "token bytes must not remain anywhere in state.raw after clearing and punching"
    );

    let kept = files::read_file(&SystemTools, &disk, &["home"], "keep.txt")
        .await
        .unwrap();
    assert_eq!(kept, b"user-work-kept");
    assert!(matches!(
        files::lookup_directory(&SystemTools, &disk, &["codewire", "cw-runtime"])
            .await
            .unwrap(),
        Lookup::Absent
    ));

    let after = fs::metadata(&disk).unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.len(), after.len());
    assert_eq!(before.mode(), after.mode());
}

#[tokio::test]
async fn refuses_missing_or_symlinked_standard_state_disk() {
    let scratch = tempfile::tempdir().unwrap();
    let empty = scratch.path().join("empty");
    fs::create_dir(&empty).unwrap();
    assert!(matches!(
        clear_standard_vm_volume(&empty).await,
        Err(BlockClearingError::Undecided(_))
    ));

    let linked = scratch.path().join("linked");
    let disks_dir = linked.join("runtime/vms/5ead0001-0000-4000-8000-000000000001/disks");
    fs::create_dir_all(&disks_dir).unwrap();
    let real = scratch.path().join("elsewhere.raw");
    fs::write(&real, b"not-in-pvc").unwrap();
    symlink(&real, disks_dir.join("state.raw")).unwrap();
    assert!(matches!(
        clear_standard_vm_volume(&linked).await,
        Err(BlockClearingError::Undecided(_))
    ));
}

/// `docs/dev/SANDBOX-SLEEP.md` (#6647): product snapshots and forks never
/// keep a hibernate memory file, snapshot checkpoint, or metadata record, and
/// symlinks planted on those paths fail closed without touching their target.
#[tokio::test]
async fn removes_hibernate_and_snapshot_checkpoint_files_and_refuses_symlinks() {
    let scratch = tempfile::tempdir().unwrap();
    let pvc = scratch.path().join("pvc");
    fs::create_dir(&pvc).unwrap();
    let _disk = make_standard_pvc_with_state_disk(&pvc);

    // Plant sealed (0400) VMM memory files, hibernate metadata, and snapshot-checkpoint metadata.
    let ckpt_in = pvc.join("runtime/vms/5ead0001-0000-4000-8000-000000000001/checkpoints/in");
    fs::create_dir_all(&ckpt_in).unwrap();
    for name in ["config.json", "state.json", "memory-ranges"] {
        let path = ckpt_in.join(name);
        fs::write(&path, b"hibernated-ram-and-state").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    }
    let hib_dir = pvc.join("runtime/hibernate");
    fs::create_dir_all(&hib_dir).unwrap();
    fs::write(hib_dir.join("record.json"), b"{\"generation\":2}").unwrap();
    fs::write(hib_dir.join("generation"), b"2\n").unwrap();

    let snap_dir = pvc.join("runtime/snapshot-checkpoint");
    fs::create_dir_all(&snap_dir).unwrap();
    fs::write(snap_dir.join("record.json"), b"{\"generation\":3}").unwrap();
    fs::write(snap_dir.join("generation"), b"3\n").unwrap();

    let report = clear_standard_vm_volume(&pvc).await.unwrap();
    assert_eq!(report.trees_removed, 3);
    assert!(
        !pvc.join("runtime/vms/5ead0001-0000-4000-8000-000000000001/checkpoints")
            .exists()
    );
    assert!(!hib_dir.exists());
    assert!(!snap_dir.exists());

    // A symlink at hibernate or snapshot-checkpoint fails closed and never touches its target.
    let outside = scratch.path().join("outside-keep");
    fs::create_dir(&outside).unwrap();
    let victim = outside.join("keep.txt");
    fs::write(&victim, b"untouched").unwrap();
    symlink(&outside, &hib_dir).unwrap();
    assert!(matches!(
        clear_standard_vm_volume(&pvc).await,
        Err(BlockClearingError::Undecided(_))
    ));
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    fs::remove_file(&hib_dir).unwrap();

    symlink(&outside, &snap_dir).unwrap();
    assert!(matches!(
        clear_standard_vm_volume(&pvc).await,
        Err(BlockClearingError::Undecided(_))
    ));
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
}

#[tokio::test]
async fn live_checkpoint_verification_preserves_state_raw_strips_hibernate_and_stray_out_dirs() {
    let scratch = tempfile::tempdir().unwrap();
    let pvc = scratch.path().join("pvc");
    fs::create_dir(&pvc).unwrap();
    let disk = make_standard_pvc_with_state_disk(&pvc);
    let disk_before_sha = format!("{:x}", Sha256::digest(fs::read(&disk).unwrap()));

    let (ckpt_snap, rec_dir) = plant_valid_live_checkpoint(&pvc);

    let hib_dir = pvc.join("runtime/hibernate");
    fs::create_dir_all(&hib_dir).unwrap();
    fs::write(hib_dir.join("record.json"), b"{}").unwrap();
    let ckpt_root = pvc.join("runtime/vms/5ead0001-0000-4000-8000-000000000001/checkpoints");
    let ckpt_in = ckpt_root.join("in");
    fs::create_dir_all(&ckpt_in).unwrap();
    fs::write(ckpt_in.join("memory-ranges"), b"stale-hibernate").unwrap();
    let stray_out = ckpt_root.join("out-11111111-1111-4111-8111-111111111111/vmm");
    fs::create_dir_all(&stray_out).unwrap();
    fs::write(stray_out.join("memory-ranges"), b"partial-staging").unwrap();

    let report = verify_live_checkpoint_standard_vm_volume(&pvc)
        .await
        .unwrap();
    assert_eq!(report.logins_removed, 0);
    assert_eq!(report.trees_removed, 3);
    // Hibernate and stray out-* stripped; live snapshot checkpoint kept intact.
    assert!(!hib_dir.exists());
    assert!(!ckpt_in.exists());
    assert!(
        !ckpt_root
            .join("out-11111111-1111-4111-8111-111111111111")
            .exists()
    );
    assert!(ckpt_snap.join("memory-ranges").is_file());
    assert!(rec_dir.join("record.json").is_file());
    // `state.raw` MUST be byte-for-byte untouched for ext4/memory consistency!
    let disk_after_sha = format!("{:x}", Sha256::digest(fs::read(&disk).unwrap()));
    assert_eq!(disk_before_sha, disk_after_sha);

    // Tampering with config.json fails closed.
    fs::write(ckpt_snap.join("config.json"), b"{\"tampered\":true}").unwrap();
    assert!(matches!(
        verify_live_checkpoint_standard_vm_volume(&pvc).await,
        Err(BlockClearingError::Undecided(_))
    ));
}

#[tokio::test]
async fn live_checkpoint_verification_rejects_extra_files_and_symlinks() {
    let scratch = tempfile::tempdir().unwrap();
    let pvc = scratch.path().join("pvc");
    fs::create_dir(&pvc).unwrap();
    let _disk = make_standard_pvc_with_state_disk(&pvc);
    let (ckpt_snap, rec_dir) = plant_valid_live_checkpoint(&pvc);
    let ckpt_root = pvc.join("runtime/vms/5ead0001-0000-4000-8000-000000000001/checkpoints");

    // Extra file in record_dir is rejected.
    let extra_rec = rec_dir.join("extra.txt");
    fs::write(&extra_rec, b"unexpected").unwrap();
    assert!(matches!(
        verify_live_checkpoint_standard_vm_volume(&pvc).await,
        Err(BlockClearingError::Undecided(_))
    ));
    fs::remove_file(&extra_rec).unwrap();

    // Extra file in ckpt_dir is rejected.
    let extra_ckpt = ckpt_snap.join("extra.bin");
    fs::write(&extra_ckpt, b"unexpected").unwrap();
    assert!(matches!(
        verify_live_checkpoint_standard_vm_volume(&pvc).await,
        Err(BlockClearingError::Undecided(_))
    ));
    fs::remove_file(&extra_ckpt).unwrap();

    // Unexpected entry in checkpoints/ is rejected.
    let extra_root = ckpt_root.join("stray");
    fs::write(&extra_root, b"unexpected").unwrap();
    assert!(matches!(
        verify_live_checkpoint_standard_vm_volume(&pvc).await,
        Err(BlockClearingError::Undecided(_))
    ));
    fs::remove_file(&extra_root).unwrap();

    // Symlinked memory-ranges fails closed via O_NOFOLLOW.
    let outside = scratch.path().join("outside-mem");
    fs::write(&outside, vec![0x5a_u8; 4096]).unwrap();
    fs::remove_file(ckpt_snap.join("memory-ranges")).unwrap();
    symlink(&outside, ckpt_snap.join("memory-ranges")).unwrap();
    assert!(matches!(
        verify_live_checkpoint_standard_vm_volume(&pvc).await,
        Err(BlockClearingError::Undecided(_))
    ));
}

#[tokio::test]
async fn live_checkpoint_verification_accepts_sparse_memory_ranges_and_rejects_truncated() {
    use std::os::unix::fs::FileExt as _;

    const LOGICAL_BYTES: u64 = 64 * 1024 * 1024;
    let scratch = tempfile::tempdir().unwrap();
    let pvc = scratch.path().join("pvc");
    fs::create_dir(&pvc).unwrap();
    let disk = make_standard_pvc_with_state_disk(&pvc);
    let disk_before_sha = format!("{:x}", Sha256::digest(fs::read(&disk).unwrap()));

    let ckpt_snap =
        pvc.join("runtime/vms/5ead0001-0000-4000-8000-000000000001/checkpoints/snapshot");
    fs::create_dir_all(&ckpt_snap).unwrap();
    let config = b"{\"cpus\":2,\"memory\":{\"shared\":true}}";
    let state = b"{\"vcpus\":2}";
    fs::write(ckpt_snap.join("config.json"), config).unwrap();
    fs::write(ckpt_snap.join("state.json"), state).unwrap();
    let mem_path = ckpt_snap.join("memory-ranges");
    let mem_file = File::create(&mem_path).unwrap();
    mem_file.set_len(LOGICAL_BYTES).unwrap();
    mem_file.write_all_at(&[0x5a_u8; 4096], 4096).unwrap();
    mem_file.sync_all().unwrap();
    drop(mem_file);

    let rec_dir = pvc.join("runtime/snapshot-checkpoint");
    fs::create_dir_all(&rec_dir).unwrap();
    let record = serde_json::json!({
        "schema_version": 1,
        "restore_generation": 4,
        "config_sha256": format!("{:x}", Sha256::digest(config)),
        "state_sha256": format!("{:x}", Sha256::digest(state)),
        "memory_bytes": LOGICAL_BYTES,
    });
    fs::write(
        rec_dir.join("record.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    fs::write(rec_dir.join("generation"), b"4\n").unwrap();

    verify_live_checkpoint_standard_vm_volume(&pvc)
        .await
        .expect("sparse memory-ranges matching logical length must pass verification");
    let meta = fs::metadata(&mem_path).unwrap();
    assert_eq!(meta.len(), LOGICAL_BYTES);
    assert!(meta.blocks().saturating_mul(512) < LOGICAL_BYTES);
    let disk_after_sha = format!("{:x}", Sha256::digest(fs::read(&disk).unwrap()));
    assert_eq!(disk_before_sha, disk_after_sha);

    // Truncating the sparse memory-ranges file fails closed.
    let truncated = fs::OpenOptions::new().write(true).open(&mem_path).unwrap();
    truncated.set_len(LOGICAL_BYTES - 4096).unwrap();
    drop(truncated);
    assert!(matches!(
        verify_live_checkpoint_standard_vm_volume(&pvc).await,
        Err(BlockClearingError::Undecided(_))
    ));
}

#[tokio::test]
async fn clears_unified_standard_state_raw_while_preserving_generations_and_docker_trees() {
    let scratch = tempfile::tempdir().unwrap();
    let pvc = scratch.path().join("pvc");
    fs::create_dir(&pvc).unwrap();
    let disk = make_standard_pvc_with_state_disk(&pvc);

    let generation = "a".repeat(64);
    let gen_dir = format!("generations/{generation}");
    let gen_upper = format!("{gen_dir}/upper");
    for dir in [
        "workspace",
        "home",
        "home/.claude",
        "agent-homes",
        "agent-homes/codex",
        "codewire",
        "codewire/cw-runtime",
        "generations",
        gen_dir.as_str(),
        gen_upper.as_str(),
        "docker",
        "docker/overlay2",
    ] {
        debugfs_setup(&disk, &format!("mkdir {dir}"));
    }

    plant(
        &disk,
        scratch.path(),
        "agent-homes/codex/auth.json",
        &codex_login(),
    );
    plant(
        &disk,
        scratch.path(),
        "home/.claude/.credentials.json",
        &claude_login(),
    );
    plant(
        &disk,
        scratch.path(),
        "codewire/cw-runtime/selected",
        "env-1",
    );
    plant(&disk, scratch.path(), "workspace/main.rs", "fn main() {}");
    plant(
        &disk,
        scratch.path(),
        &format!("{gen_upper}/installed-pkg"),
        "pkg-bytes",
    );
    plant(
        &disk,
        scratch.path(),
        "docker/overlay2/layer",
        "docker-layer",
    );

    assert!(holds_token(&disk));
    let before = fs::metadata(&disk).unwrap();

    let report = clear_standard_vm_volume(&pvc).await.unwrap();
    assert_eq!(report.logins_removed, 2);
    assert_eq!(report.trees_removed, 1);
    assert!(!holds_token(&disk));

    // Unified disk contents outside login/environment-bound trees survive intact.
    assert_eq!(
        files::read_file(&SystemTools, &disk, &["workspace"], "main.rs")
            .await
            .unwrap(),
        b"fn main() {}"
    );
    assert_eq!(
        files::read_file(
            &SystemTools,
            &disk,
            &["generations", generation.as_str(), "upper"],
            "installed-pkg",
        )
        .await
        .unwrap(),
        b"pkg-bytes"
    );
    assert_eq!(
        files::read_file(&SystemTools, &disk, &["docker", "overlay2"], "layer")
            .await
            .unwrap(),
        b"docker-layer"
    );

    let after = fs::metadata(&disk).unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.len(), after.len());
    assert_eq!(before.mode(), after.mode());
}

#[tokio::test]
async fn verifies_unified_live_checkpoint_without_mutating_state_raw() {
    let scratch = tempfile::tempdir().unwrap();
    let pvc = scratch.path().join("pvc");
    fs::create_dir(&pvc).unwrap();
    let disk = make_standard_pvc_with_state_disk(&pvc);

    let ckpt_snap =
        pvc.join("runtime/vms/5ead0001-0000-4000-8000-000000000001/checkpoints/snapshot");
    fs::create_dir_all(&ckpt_snap).unwrap();
    let config = br#"{"cpus":2,"disks":[{"id":"cw-state"},{"id":"cw-seed"}]}"#;
    let state = b"{\"vcpus\":2}";
    let memory = vec![0x5a_u8; 4096];
    fs::write(ckpt_snap.join("config.json"), config).unwrap();
    fs::write(ckpt_snap.join("state.json"), state).unwrap();
    fs::write(ckpt_snap.join("memory-ranges"), &memory).unwrap();

    let rec_dir = pvc.join("runtime/snapshot-checkpoint");
    fs::create_dir_all(&rec_dir).unwrap();
    let record = serde_json::json!({
        "schema_version": 1,
        "restore_generation": 4,
        "unified_disk": true,
        "config_sha256": format!("{:x}", Sha256::digest(config)),
        "state_sha256": format!("{:x}", Sha256::digest(state)),
        "memory_bytes": memory.len(),
    });
    fs::write(
        rec_dir.join("record.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    fs::write(rec_dir.join("generation"), b"4\n").unwrap();

    let disk_sha_before = format!("{:x}", Sha256::digest(fs::read(&disk).unwrap()));
    verify_live_checkpoint_standard_vm_volume(&pvc)
        .await
        .unwrap();
    let disk_sha_after = format!("{:x}", Sha256::digest(fs::read(&disk).unwrap()));
    assert_eq!(disk_sha_before, disk_sha_after);
}

#[tokio::test]
async fn clear_standard_vm_block_volume_refuses_non_block_file() {
    let scratch = tempfile::tempdir().unwrap();
    let regular = scratch.path().join("not-a-block-device.raw");
    fs::write(&regular, b"not a block device").unwrap();
    assert!(matches!(
        clear_standard_vm_block_volume(&regular).await,
        Err(BlockClearingError::NotBlockDevice)
    ));
}

#[tokio::test]
async fn standard_vm_block_file_clearing_removes_state_disk_logins_and_trees() {
    let scratch = tempfile::tempdir().unwrap();
    let disk = scratch.path().join("block-state.raw");
    File::create(&disk)
        .unwrap()
        .set_len(32 * 1024 * 1024)
        .unwrap();
    let status = Command::new(tool("mkfs.ext4"))
        .args(["-q", "-F", "-b", "4096", "-E", "nodiscard"])
        .arg(&disk)
        .env_clear()
        .env("LC_ALL", "C")
        .status()
        .unwrap();
    assert!(status.success());

    for dir in [
        "agent-homes",
        "agent-homes/codex",
        "home",
        "home/.codex",
        "home/.claude",
        "home/.gemini",
        "home/.gemini/antigravity-cli",
        "home/.codewire",
        "home/.codewire/daemon",
        "home/.codewire/daemon/sessions",
        "codewire",
        "codewire/cw-runtime",
        "workspace",
    ] {
        debugfs_setup(&disk, &format!("mkdir {dir}"));
    }
    plant(
        &disk,
        scratch.path(),
        "agent-homes/codex/auth.json",
        &codex_login(),
    );
    plant(
        &disk,
        scratch.path(),
        "home/.codex/auth.json",
        &codex_login(),
    );
    plant(
        &disk,
        scratch.path(),
        "home/.claude/.credentials.json",
        &claude_login(),
    );
    plant(
        &disk,
        scratch.path(),
        "home/.gemini/antigravity-cli/antigravity-oauth-token",
        &antigravity_login(),
    );
    plant(
        &disk,
        scratch.path(),
        "home/.codewire/daemon/sessions/s1.log",
        "session-output",
    );
    plant(
        &disk,
        scratch.path(),
        "codewire/cw-runtime/state.json",
        "{}",
    );
    plant(&disk, scratch.path(), "workspace/keep.txt", "keep-me");

    let (report, block_size) = clear_state_disk_files(&SystemTools, &disk).await.unwrap();
    assert_eq!(block_size, 4096);
    assert_eq!(report.logins_removed, 4);
    assert_eq!(report.trees_removed, 2);
    assert!(!holds_token(&disk));
    assert!(matches!(
        files::lookup_directory(&SystemTools, &disk, &["workspace"])
            .await
            .unwrap(),
        Lookup::Directory(entries) if entries.iter().any(|e| e.name.as_deref() == Some("keep.txt"))
    ));
}
