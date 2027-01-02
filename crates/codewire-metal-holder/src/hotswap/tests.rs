use std::fs;
use std::path::Path;

use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest as _, Sha256};

use super::*;

#[test]
fn embedded_release_public_key_parses_and_rejects_forged_signature() {
    let vk = load_verifying_key(None).expect("embedded release pubkey must be a valid point");
    let digest = [0x42_u8; 32];
    let bad_sig = [0x11_u8; 64];
    assert!(verify_release_signature(&vk, &digest, &bad_sig).is_err());
}

#[test]
fn release_signature_roundtrip_accepts_valid_and_rejects_tampered_digest_or_key() {
    let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let other_key = SigningKey::from_bytes(&[9_u8; 32]).verifying_key();

    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&Sha256::digest(b"candidate-holder-binary-v2"));
    let msg = release_signing_message(&digest);
    let sig = signing_key.sign(&msg).to_bytes();

    verify_release_signature(&verifying_key, &digest, &sig).expect("valid signature");

    let mut tampered_digest = digest;
    tampered_digest[0] ^= 0x01;
    assert!(verify_release_signature(&verifying_key, &tampered_digest, &sig).is_err());

    let mut tampered_sig = sig;
    tampered_sig[63] ^= 0x80;
    assert!(verify_release_signature(&verifying_key, &digest, &tampered_sig).is_err());

    assert!(verify_release_signature(&other_key, &digest, &sig).is_err());
}

#[test]
fn validate_candidate_path_enforces_cache_root_and_rejects_traversal() {
    let sha = "a".repeat(64);
    let cache_root = Path::new("/var/lib/cw-metal-worker/runtime-cache");
    let ok_path = cache_root.join(&sha).join("cw-metal-holder");
    validate_candidate_path(&ok_path, &sha, Some(cache_root)).expect("valid staged path");

    let wrong_dir = cache_root.join("b".repeat(64)).join("cw-metal-holder");
    assert!(validate_candidate_path(&wrong_dir, &sha, Some(cache_root)).is_err());

    let traversal = Path::new("/var/lib/cw-metal-worker/runtime-cache/../evil");
    assert!(validate_candidate_path(traversal, &sha, Some(cache_root)).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn stage_and_verify_seals_memfd_and_rejects_unsealed_or_tampered() {
    use std::os::fd::AsFd as _;

    use rustix::fs::{MemfdFlags, memfd_create};

    let dir = tempfile::tempdir().expect("tempdir");
    let cache_root = dir.path().join("runtime-cache");
    let payload = b"\x7fELF-fake-binary-bytes-v2";
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&Sha256::digest(payload));
    let sha_hex = hex_encode(&digest);

    let bundle_dir = cache_root.join(&sha_hex);
    fs::create_dir_all(&bundle_dir).expect("mkdir bundle");
    let bin_path = bundle_dir.join("cw-metal-holder");
    fs::write(&bin_path, payload).expect("write candidate");

    let signing_key = SigningKey::from_bytes(&[3_u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let sig = signing_key
        .sign(&release_signing_message(&digest))
        .to_bytes();

    let verified = linux::stage_and_verify_candidate_path(
        &bin_path,
        &sha_hex,
        &sig,
        &verifying_key,
        Some(&cache_root),
    )
    .expect("stage and verify");

    // Re-verify the sealed memfd directly (PID 1 independent verification path).
    linux::verify_sealed_memfd(verified.memfd.as_fd(), &sha_hex, &sig, &verifying_key)
        .expect("re-verify sealed memfd");

    // An unsealed memfd must be rejected fail-closed even with a valid signature.
    let unsealed = memfd_create(c"unsealed", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
        .expect("memfd_create");
    let mut f = std::fs::File::from(unsealed);
    std::io::Write::write_all(&mut f, payload).expect("write");
    let unsealed_fd = std::os::fd::OwnedFd::from(f);
    assert!(
        linux::verify_sealed_memfd(unsealed_fd.as_fd(), &sha_hex, &sig, &verifying_key).is_err(),
        "unsealed memfd must fail closed"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn seal_binary_file_into_memfd_sets_exec_and_runs_via_execveat() {
    use std::os::fd::AsFd as _;

    let true_bin = fs::canonicalize("/bin/true").expect("canonicalize /bin/true");
    let (memfd, _digest, _sha) =
        linux::seal_binary_file_into_memfd(&true_bin, c"cw-test-exec-memfd")
            .expect("seal /bin/true into executable memfd");

    let seals = rustix::fs::fcntl_get_seals(memfd.as_fd()).expect("get seals");
    assert!(seals.contains(linux::REQUIRED_MEMFD_SEALS));

    // Prove the sealed MFD_EXEC memfd is actually executable via execveat.
    let pid = crate::init_protocol::linux::spawn_via_execveat(
        memfd.as_fd(),
        &["true".to_owned()],
        &[],
        &[],
    )
    .expect("spawn sealed /bin/true via execveat");
    let raw_pid = libc::pid_t::try_from(pid).expect("pid_t");
    let mut status: libc::c_int = 0;
    // SAFETY: wait for our direct child spawned above.
    let reaped = unsafe { libc::waitpid(raw_pid, &raw mut status, 0) };
    assert_eq!(reaped, raw_pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "sealed MFD_EXEC memfd must execute cleanly (status=0x{status:x})"
    );
}
