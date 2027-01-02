//! Cryptographic verification, SHA-256 sealing, and fail-closed candidate
//! staging for zero-downtime PID 2 `cw-metal-holder` hot-swaps (#8109).

use std::fs;
use std::path::{Component, Path};

use ed25519_dalek::{Signature, VerifyingKey};

use crate::error::HolderError;

/// Domain-separation prefix bound into every `cw-metal-holder` release
/// Ed25519 signature (`RELEASE_SIGNATURE_DOMAIN || sha256_bytes`).
pub const RELEASE_SIGNATURE_DOMAIN: &[u8] = b"codewire-metal-holder-release-v1\0";

/// Maximum accepted size of a staged `cw-metal-holder` candidate binary
/// (128 MiB) to prevent memory exhaustion when sealing into a `memfd`.
pub const MAX_CANDIDATE_BINARY_BYTES: u64 = 128 * 1024 * 1024;

/// Default read-only path where a rotated release verifying key may be mounted.
pub const DEFAULT_RELEASE_PUBKEY_PATH: &str = "/etc/codewire/holder-release-pubkey";

/// Embedded Ed25519 release verifying key (`SHA-256("codewire-metal-holder-embedded-release-pubkey-v1:0")`,
/// a valid compressed Edwards point with no known discrete log; overridden at
/// build time via `CW_HOLDER_RELEASE_PUBKEY_HEX` or at runtime via a read-only
/// `--release-pubkey-file`).
pub const EMBEDDED_RELEASE_PUBLIC_KEY_BYTES: [u8; 32] = [
    0xda, 0x7c, 0x3c, 0x2c, 0xa4, 0x12, 0xb4, 0x53, 0x4b, 0x61, 0xc6, 0xa7, 0x57, 0x94, 0xfb, 0xbd,
    0x7d, 0xcd, 0xbf, 0xa4, 0xca, 0x62, 0x66, 0x3c, 0x62, 0xeb, 0xd4, 0xba, 0x84, 0x26, 0x5a, 0x0d,
];

/// Build the 65-byte domain-separated message signed by the release Ed25519 key.
pub fn release_signing_message(binary_sha256: &[u8; 32]) -> [u8; 65] {
    let mut msg = [0_u8; 65];
    msg[..RELEASE_SIGNATURE_DOMAIN.len()].copy_from_slice(RELEASE_SIGNATURE_DOMAIN);
    msg[RELEASE_SIGNATURE_DOMAIN.len()..].copy_from_slice(binary_sha256);
    msg
}

/// Return `true` when `digest` is a 64-character lowercase hexadecimal SHA-256.
pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Encode raw bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Decode a fixed-length hexadecimal string into an array of `N` bytes.
pub fn decode_hex_fixed<const N: usize>(input: &str, label: &str) -> Result<[u8; N], HolderError> {
    let trimmed = input.trim();
    if trimmed.len() != N * 2 {
        return Err(HolderError::SignatureRejected(format!(
            "{label} must be {} hex chars (got {})",
            N * 2,
            trimmed.len()
        )));
    }
    let mut out = [0_u8; N];
    let raw = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(raw[idx * 2], label)?;
        let lo = hex_nibble(raw[idx * 2 + 1], label)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8, label: &str) -> Result<u8, HolderError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(HolderError::SignatureRejected(format!(
            "{label} contains non-hex byte 0x{b:02x}"
        ))),
    }
}

/// Parse an Ed25519 verifying key from raw 32-byte or 64-char hex bytes.
pub fn parse_verifying_key_bytes(bytes: &[u8]) -> Result<VerifyingKey, HolderError> {
    let raw: [u8; 32] = if bytes.len() == 32 {
        let mut arr = [0_u8; 32];
        arr.copy_from_slice(bytes);
        arr
    } else {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            HolderError::SignatureRejected(
                "release public key is neither 32 raw bytes nor UTF-8 hex".to_owned(),
            )
        })?;
        decode_hex_fixed::<32>(text, "release public key")?
    };
    VerifyingKey::from_bytes(&raw)
        .map_err(|err| HolderError::SignatureRejected(format!("invalid Ed25519 public key: {err}")))
}

/// Load the Ed25519 release verifying key from an explicit file, or fall back
/// to the embedded release public key (overridable at build time via
/// `CW_HOLDER_RELEASE_PUBKEY_HEX`).
pub fn load_verifying_key(pubkey_file: Option<&Path>) -> Result<VerifyingKey, HolderError> {
    if let Some(path) = pubkey_file {
        let data = fs::read(path).map_err(|err| {
            HolderError::SignatureRejected(format!(
                "read release public key {}: {err}",
                path.display()
            ))
        })?;
        return parse_verifying_key_bytes(&data);
    }
    if let Some(hex_key) = option_env!("CW_HOLDER_RELEASE_PUBKEY_HEX") {
        let trimmed = hex_key.trim();
        if !trimmed.is_empty() {
            return parse_verifying_key_bytes(trimmed.as_bytes());
        }
    }
    parse_verifying_key_bytes(&EMBEDDED_RELEASE_PUBLIC_KEY_BYTES)
}

/// Verify an Ed25519 release signature strictly over `release_signing_message(sha256)`.
pub fn verify_release_signature(
    verifying_key: &VerifyingKey,
    binary_sha256: &[u8; 32],
    signature_bytes: &[u8; 64],
) -> Result<(), HolderError> {
    let sig = Signature::from_bytes(signature_bytes);
    let msg = release_signing_message(binary_sha256);
    verifying_key.verify_strict(&msg, &sig).map_err(|err| {
        HolderError::SignatureRejected(format!("Ed25519 signature verification failed: {err}"))
    })
}

/// Decode a 64-byte raw or 128-char hex detached `.sig` payload.
pub fn parse_signature_bytes(bytes: &[u8]) -> Result<[u8; 64], HolderError> {
    if bytes.len() == 64 {
        let mut arr = [0_u8; 64];
        arr.copy_from_slice(bytes);
        return Ok(arr);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        HolderError::SignatureRejected("signature is neither 64 raw bytes nor UTF-8 hex".to_owned())
    })?;
    decode_hex_fixed::<64>(text, "Ed25519 signature")
}

/// Validate a staged candidate path: must be absolute, free of traversal
/// components, and (when `allowed_cache_root` is set) strictly inside
/// `<allowed_cache_root>/<expected_sha256>/<filename>`.
pub fn validate_candidate_path(
    candidate_path: &Path,
    expected_sha256: &str,
    allowed_cache_root: Option<&Path>,
) -> Result<(), HolderError> {
    if !is_valid_sha256_hex(expected_sha256) {
        return Err(HolderError::SignatureRejected(format!(
            "invalid candidate binary_sha256 {expected_sha256:?}"
        )));
    }
    if !candidate_path.is_absolute() {
        return Err(HolderError::InvalidRequest(format!(
            "candidate_path must be absolute: {}",
            candidate_path.display()
        )));
    }
    for comp in candidate_path.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(HolderError::InvalidRequest(format!(
                "candidate_path contains disallowed traversal component: {}",
                candidate_path.display()
            )));
        }
    }
    if let Some(cache_root) = allowed_cache_root {
        let expected_dir = cache_root.join(expected_sha256);
        let parent = candidate_path.parent().ok_or_else(|| {
            HolderError::InvalidRequest(format!(
                "candidate_path has no parent directory: {}",
                candidate_path.display()
            ))
        })?;
        if parent != expected_dir {
            return Err(HolderError::InvalidRequest(format!(
                "candidate_path {} must reside directly inside {}",
                candidate_path.display(),
                expected_dir.display()
            )));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub mod linux {
    use std::fs::File;
    use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
    use std::path::Path;

    use ed25519_dalek::VerifyingKey;
    use rustix::fs::{
        FileType, MemfdFlags, Mode, OFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, fstat,
        memfd_create, open,
    };
    use sha2::{Digest as _, Sha256};

    use super::{
        MAX_CANDIDATE_BINARY_BYTES, decode_hex_fixed, hex_encode, parse_signature_bytes,
        validate_candidate_path, verify_release_signature,
    };
    use crate::error::HolderError;

    const COPY_CHUNK_BYTES: usize = 64 * 1024;

    /// Seals required on every candidate binary `memfd` before verification or
    /// `execveat`: immutable contents, fixed size, and sealed against further
    /// seal changes so no TOCTOU mutation is possible.
    pub const REQUIRED_MEMFD_SEALS: SealFlags = SealFlags::WRITE
        .union(SealFlags::SHRINK)
        .union(SealFlags::GROW)
        .union(SealFlags::SEAL);

    /// A cryptographically verified, sealed `memfd` containing a candidate
    /// `cw-metal-holder` binary ready for `execveat`.
    #[derive(Debug)]
    pub struct VerifiedCandidate {
        pub memfd: OwnedFd,
        pub sha256_hex: String,
        pub sha256_bytes: [u8; 32],
        pub signature_bytes: [u8; 64],
    }

    /// Load a detached signature file using `O_NOFOLLOW | O_CLOEXEC`.
    pub fn load_signature_file(sig_path: &Path) -> Result<[u8; 64], HolderError> {
        let fd = open(
            sig_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            HolderError::SignatureRejected(format!(
                "open signature file {}: {}",
                sig_path.display(),
                io::Error::from(err)
            ))
        })?;
        let st = fstat(&fd).map_err(|err| HolderError::Io(io::Error::from(err)))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(HolderError::SignatureRejected(format!(
                "signature file {} is not a regular file",
                sig_path.display()
            )));
        }
        if st.st_size < 0 || st.st_size > 512 {
            return Err(HolderError::SignatureRejected(format!(
                "signature file {} has unexpected size {}",
                sig_path.display(),
                st.st_size
            )));
        }
        let mut file = File::from(fd);
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        parse_signature_bytes(&buf)
    }

    /// Create an executable sealed-capable anonymous `memfd`, explicitly
    /// requesting `MFD_EXEC` on Linux 6.3+ kernels (where `vm.memfd_noexec`
    /// may default memfds to non-executable). Falls back without `MFD_EXEC`
    /// only on `EINVAL` (older kernels); permission failures never fall back.
    pub fn create_exec_memfd(memfd_name: &std::ffi::CStr) -> Result<OwnedFd, HolderError> {
        let base_flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
        match memfd_create(memfd_name, base_flags | MemfdFlags::EXEC) {
            Ok(fd) => Ok(fd),
            Err(rustix::io::Errno::INVAL) => memfd_create(memfd_name, base_flags)
                .map_err(|err| HolderError::Io(io::Error::from(err))),
            Err(err) => Err(HolderError::Io(io::Error::from(err))),
        }
    }

    /// Copy a regular file into a freshly sealed anonymous `memfd` and return
    /// `(sealed_memfd, sha256_bytes, sha256_hex)`.
    ///
    /// Opens the source with `O_NOFOLLOW | O_CLOEXEC` and rejects non-regular
    /// files, empty files, and binaries larger than [`MAX_CANDIDATE_BINARY_BYTES`].
    pub fn seal_binary_file_into_memfd(
        path: &Path,
        memfd_name: &std::ffi::CStr,
    ) -> Result<(OwnedFd, [u8; 32], String), HolderError> {
        let src_fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            HolderError::InvalidRequest(format!(
                "open candidate binary {} without following symlinks: {}",
                path.display(),
                io::Error::from(err)
            ))
        })?;
        let st = fstat(&src_fd).map_err(|err| HolderError::Io(io::Error::from(err)))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(HolderError::InvalidRequest(format!(
                "candidate binary {} is not a regular file",
                path.display()
            )));
        }
        let declared_size = u64::try_from(st.st_size).map_err(|_| {
            HolderError::InvalidRequest(format!(
                "candidate binary {} has negative size",
                path.display()
            ))
        })?;
        if declared_size == 0 || declared_size > MAX_CANDIDATE_BINARY_BYTES {
            return Err(HolderError::InvalidRequest(format!(
                "candidate binary {} size {declared_size} out of bounds 1..={MAX_CANDIDATE_BINARY_BYTES}",
                path.display()
            )));
        }

        let memfd = create_exec_memfd(memfd_name)?;
        let mut src_file = File::from(src_fd);
        let mut dst_file = File::from(memfd);
        let mut hasher = Sha256::new();
        let mut buf = vec![0_u8; COPY_CHUNK_BYTES];
        let mut copied: u64 = 0;

        loop {
            let n = src_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            copied = copied.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            if copied > MAX_CANDIDATE_BINARY_BYTES {
                return Err(HolderError::InvalidRequest(format!(
                    "candidate binary {} exceeded max size {MAX_CANDIDATE_BINARY_BYTES}",
                    path.display()
                )));
            }
            hasher.update(&buf[..n]);
            dst_file.write_all(&buf[..n])?;
        }
        if copied == 0 {
            return Err(HolderError::InvalidRequest(format!(
                "candidate binary {} is empty",
                path.display()
            )));
        }
        dst_file.seek(SeekFrom::Start(0))?;
        let memfd = OwnedFd::from(dst_file);
        fcntl_add_seals(&memfd, REQUIRED_MEMFD_SEALS)
            .map_err(|err| HolderError::Io(io::Error::from(err)))?;

        let digest_slice = hasher.finalize();
        let mut sha256_bytes = [0_u8; 32];
        sha256_bytes.copy_from_slice(&digest_slice);
        let sha256_hex = hex_encode(&sha256_bytes);
        Ok((memfd, sha256_bytes, sha256_hex))
    }

    /// Stage a candidate binary from `candidate_path` into a sealed `memfd`,
    /// verify its SHA-256 digest matches `expected_sha256_hex`, and verify its
    /// Ed25519 signature against `verifying_key` fail-closed.
    pub fn stage_and_verify_candidate_path(
        candidate_path: &Path,
        expected_sha256_hex: &str,
        signature_bytes: &[u8; 64],
        verifying_key: &VerifyingKey,
        allowed_cache_root: Option<&Path>,
    ) -> Result<VerifiedCandidate, HolderError> {
        validate_candidate_path(candidate_path, expected_sha256_hex, allowed_cache_root)?;
        let expected_bytes = decode_hex_fixed::<32>(expected_sha256_hex, "expected binary_sha256")?;

        let (memfd, actual_bytes, actual_hex) =
            seal_binary_file_into_memfd(candidate_path, c"cw-metal-holder-candidate")?;

        if actual_bytes != expected_bytes {
            return Err(HolderError::SignatureRejected(format!(
                "candidate binary SHA-256 mismatch: expected {expected_sha256_hex}, got {actual_hex}"
            )));
        }
        verify_release_signature(verifying_key, &actual_bytes, signature_bytes)?;

        Ok(VerifiedCandidate {
            memfd,
            sha256_hex: actual_hex,
            sha256_bytes: actual_bytes,
            signature_bytes: *signature_bytes,
        })
    }

    /// Independently re-verify an already-sealed `memfd` received over
    /// `SCM_RIGHTS`: enforces [`REQUIRED_MEMFD_SEALS`], re-hashes the complete
    /// `memfd` contents, compares against `expected_sha256_hex`, and strictly
    /// verifies the Ed25519 release signature.
    pub fn verify_sealed_memfd(
        memfd: BorrowedFd<'_>,
        expected_sha256_hex: &str,
        signature_bytes: &[u8; 64],
        verifying_key: &VerifyingKey,
    ) -> Result<[u8; 32], HolderError> {
        let expected_bytes = decode_hex_fixed::<32>(expected_sha256_hex, "expected binary_sha256")?;
        let seals = fcntl_get_seals(memfd).map_err(|err| {
            HolderError::SignatureRejected(format!(
                "candidate fd is not a sealable memfd: {}",
                io::Error::from(err)
            ))
        })?;
        if !seals.contains(REQUIRED_MEMFD_SEALS) {
            return Err(HolderError::SignatureRejected(format!(
                "candidate memfd missing required seals (got {seals:?})"
            )));
        }

        let st = fstat(memfd).map_err(|err| HolderError::Io(io::Error::from(err)))?;
        let size = u64::try_from(st.st_size).map_err(|_| {
            HolderError::SignatureRejected("candidate memfd has negative size".to_owned())
        })?;
        if size == 0 || size > MAX_CANDIDATE_BINARY_BYTES {
            return Err(HolderError::SignatureRejected(format!(
                "candidate memfd size {size} out of bounds 1..={MAX_CANDIDATE_BINARY_BYTES}"
            )));
        }

        let actual_bytes = hash_fd_from_start(memfd)?;
        if actual_bytes != expected_bytes {
            return Err(HolderError::SignatureRejected(format!(
                "sealed memfd SHA-256 mismatch: expected {expected_sha256_hex}, got {}",
                hex_encode(&actual_bytes)
            )));
        }
        verify_release_signature(verifying_key, &actual_bytes, signature_bytes)?;
        Ok(actual_bytes)
    }

    fn hash_fd_from_start(fd: BorrowedFd<'_>) -> Result<[u8; 32], HolderError> {
        let raw_fd = fd.as_raw_fd();
        // SAFETY: `lseek` operates on a valid borrowed fd without taking ownership.
        if unsafe { libc::lseek(raw_fd, 0, libc::SEEK_SET) } < 0 {
            return Err(HolderError::Io(io::Error::last_os_error()));
        }
        let mut hasher = Sha256::new();
        let mut buf = vec![0_u8; COPY_CHUNK_BYTES];
        let mut total: u64 = 0;
        loop {
            // SAFETY: `buf` is a valid writable slice of length `buf.len()` and
            // `raw_fd` is a valid borrowed descriptor.
            let n =
                unsafe { libc::read(raw_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(HolderError::Io(err));
            }
            if n == 0 {
                break;
            }
            let count = usize::try_from(n).map_err(|_| {
                HolderError::SignatureRejected("invalid read length from memfd".to_owned())
            })?;
            total = total.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
            if total > MAX_CANDIDATE_BINARY_BYTES {
                return Err(HolderError::SignatureRejected(format!(
                    "candidate memfd exceeded max size {MAX_CANDIDATE_BINARY_BYTES}"
                )));
            }
            hasher.update(&buf[..count]);
        }
        // SAFETY: rewind `raw_fd` to offset 0 after hashing so `execveat` sees start.
        if unsafe { libc::lseek(raw_fd, 0, libc::SEEK_SET) } < 0 {
            return Err(HolderError::Io(io::Error::last_os_error()));
        }
        let digest = hasher.finalize();
        let mut out = [0_u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Resolve the signature bytes for a `HotUpgradeRequest`: either decode the
    /// explicit `signature_hex` or read `<candidate_path>.sig`.
    pub fn resolve_candidate_signature(
        candidate_path: &Path,
        signature_hex: Option<&str>,
    ) -> Result<[u8; 64], HolderError> {
        if let Some(hex) = signature_hex {
            return decode_hex_fixed::<64>(hex, "signature_hex");
        }
        let mut sig_os = candidate_path.as_os_str().to_os_string();
        sig_os.push(".sig");
        load_signature_file(Path::new(&sig_os))
    }

    /// Verify that `memfd` is a valid sealed fd and return its borrowed handle
    /// for convenience.
    pub fn verify_candidate_memfd_fd(
        memfd: &OwnedFd,
        expected_sha256_hex: &str,
        signature_bytes: &[u8; 64],
        verifying_key: &VerifyingKey,
    ) -> Result<[u8; 32], HolderError> {
        verify_sealed_memfd(
            memfd.as_fd(),
            expected_sha256_hex,
            signature_bytes,
            verifying_key,
        )
    }
}

#[cfg(test)]
mod tests;
