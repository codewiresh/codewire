//! Verified one-time extraction of an uncompressed x86_64 PVH ELF `vmlinux`
//! from an admitted Linux `bzImage`.
//!
//! Cloud Hypervisor natively loads PVH ELF64 kernels (`XEN_ELFNOTE_PHYS32_ENTRY`)
//! directly into guest RAM via `linux-loader`, bypassing the Linux `bzImage`
//! GZIP self-decompressor (~115-125 ms saved on every non-confidential cold boot).
//! Confidential AMD SEV-SNP guests keep booting the original `bzImage` via Oak
//! `stage0.igvm` and never use this path.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum admitted input `bzImage` size (matches `artifact::KERNEL_LIMIT`).
const MAX_BZIMAGE_BYTES: u64 = 64 * 1024 * 1024;
/// Hard output cap on decompressed `vmlinux` ELF bytes (blocks zip bombs).
const MAX_VMLINUX_BYTES: usize = 96 * 1024 * 1024;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const PT_NOTE: u32 = 4;
const XEN_ELFNOTE_PHYS32_ENTRY: u32 = 18;
const XEN_NOTE_NAME: &[u8] = b"Xen\0";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum PvhVmlinuxError {
    #[error("invalid x86_64 bzImage header")]
    NotBzImage,
    #[error("bzImage does not contain a gzip-compressed PVH ELF64 vmlinux payload")]
    PayloadNotFound,
    #[error("decompressed vmlinux exceeds {MAX_VMLINUX_BYTES} byte safety bound")]
    DecompressedTooLarge,
    #[error("extracted kernel is not a valid x86_64 PVH ELF64 image: {0}")]
    InvalidPvhElf(&'static str),
    #[error("invalid bzImage sha256 cache key")]
    InvalidSha256,
    #[error("unsafe PVH kernel cache path {path}: {reason}")]
    UnsafeCachePath { path: PathBuf, reason: &'static str },
    #[error("I/O error for {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Extract and strictly validate the uncompressed x86_64 PVH ELF64 `vmlinux`
/// embedded inside a Linux `bzImage`.
pub fn extract_pvh_vmlinux_bytes(bzimage: &[u8]) -> Result<Vec<u8>, PvhVmlinuxError> {
    if bzimage.len() < 0x206
        || bzimage[510..512] != [0x55, 0xaa]
        || &bzimage[0x202..0x206] != b"HdrS"
    {
        return Err(PvhVmlinuxError::NotBzImage);
    }

    let setup_sects = match bzimage[0x1f1] {
        0 => 4usize,
        n => usize::from(n),
    };
    let protected_mode_offset = (setup_sects + 1).saturating_mul(512);
    if protected_mode_offset >= bzimage.len() {
        return Err(PvhVmlinuxError::NotBzImage);
    }

    // Linux x86 boot protocol >= 2.08 records `payload_offset` at 0x248
    // relative to the start of the protected-mode kernel.
    if bzimage.len() >= 0x24c {
        let version = u16::from_le_bytes([bzimage[0x206], bzimage[0x207]]);
        if version >= 0x0208 {
            let rel_offset = u32::from_le_bytes([
                bzimage[0x248],
                bzimage[0x249],
                bzimage[0x24a],
                bzimage[0x24b],
            ]) as usize;
            if let Some(payload_start) = protected_mode_offset.checked_add(rel_offset)
                && payload_start + 3 <= bzimage.len()
                && bzimage[payload_start..payload_start + 3] == [0x1f, 0x8b, 0x08]
                && let Some(elf) = try_inflate_pvh_elf(&bzimage[payload_start..])?
            {
                return Ok(elf);
            }
        }
    }

    // Fallback scan for the embedded GZIP stream inside the protected-mode image.
    let mut cursor = protected_mode_offset;
    while cursor + 3 <= bzimage.len() {
        let Some(rel) = bzimage[cursor..]
            .windows(3)
            .position(|w| w == [0x1f, 0x8b, 0x08])
        else {
            break;
        };
        let pos = cursor + rel;
        if let Some(elf) = try_inflate_pvh_elf(&bzimage[pos..])? {
            return Ok(elf);
        }
        cursor = pos + 1;
    }

    Err(PvhVmlinuxError::PayloadNotFound)
}

fn try_inflate_pvh_elf(slice: &[u8]) -> Result<Option<Vec<u8>>, PvhVmlinuxError> {
    let decoder = GzDecoder::new(slice);
    let mut out = Vec::new();
    let limit = (MAX_VMLINUX_BYTES as u64) + 1;
    if decoder.take(limit).read_to_end(&mut out).is_err() {
        return Ok(None);
    }
    if out.len() > MAX_VMLINUX_BYTES {
        return Err(PvhVmlinuxError::DecompressedTooLarge);
    }
    if out.len() >= 4 && &out[..4] == ELF_MAGIC {
        validate_pvh_elf64(&out)?;
        return Ok(Some(out));
    }
    Ok(None)
}

/// Strictly validates that `bytes` is a little-endian x86_64 ELF64 executable
/// carrying a `PT_NOTE` entry for `XEN_ELFNOTE_PHYS32_ENTRY` (PVH direct boot).
pub fn validate_pvh_elf64(bytes: &[u8]) -> Result<(), PvhVmlinuxError> {
    if bytes.len() < 64 {
        return Err(PvhVmlinuxError::InvalidPvhElf("truncated ELF64 header"));
    }
    if &bytes[0..4] != ELF_MAGIC {
        return Err(PvhVmlinuxError::InvalidPvhElf("missing ELF magic"));
    }
    if bytes[4] != ELFCLASS64 {
        return Err(PvhVmlinuxError::InvalidPvhElf("not ELF64"));
    }
    if bytes[5] != ELFDATA2LSB {
        return Err(PvhVmlinuxError::InvalidPvhElf("not little-endian"));
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(PvhVmlinuxError::InvalidPvhElf("unexpected ELF type"));
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_machine != EM_X86_64 {
        return Err(PvhVmlinuxError::InvalidPvhElf("not x86_64 ELF"));
    }
    let e_phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
    let e_phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
    if e_phentsize < 56 || e_phnum == 0 || e_phnum > 1024 {
        return Err(PvhVmlinuxError::InvalidPvhElf(
            "invalid program header table",
        ));
    }
    let ph_end = e_phentsize
        .checked_mul(e_phnum)
        .and_then(|n| e_phoff.checked_add(n))
        .ok_or(PvhVmlinuxError::InvalidPvhElf("program header overflow"))?;
    if ph_end > bytes.len() {
        return Err(PvhVmlinuxError::InvalidPvhElf(
            "program headers exceed file",
        ));
    }

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        if p_type != PT_NOTE {
            continue;
        }
        let p_offset = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap()) as usize;
        let p_filesz = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().unwrap()) as usize;
        let Some(note_end) = p_offset.checked_add(p_filesz) else {
            continue;
        };
        if note_end > bytes.len() {
            continue;
        }
        if note_section_has_pvh_entry(&bytes[p_offset..note_end]) {
            return Ok(());
        }
    }

    Err(PvhVmlinuxError::InvalidPvhElf(
        "missing XEN_ELFNOTE_PHYS32_ENTRY PT_NOTE",
    ))
}

fn note_section_has_pvh_entry(mut section: &[u8]) -> bool {
    while section.len() >= 12 {
        let namesz = u32::from_le_bytes(section[0..4].try_into().unwrap()) as usize;
        let descsz = u32::from_le_bytes(section[4..8].try_into().unwrap()) as usize;
        let note_type = u32::from_le_bytes(section[8..12].try_into().unwrap());
        let name_aligned = align4(namesz);
        let desc_aligned = align4(descsz);
        let Some(total) = 12usize
            .checked_add(name_aligned)
            .and_then(|n| n.checked_add(desc_aligned))
        else {
            return false;
        };
        if total > section.len() {
            return false;
        }
        let name = &section[12..12 + namesz];
        if note_type == XEN_ELFNOTE_PHYS32_ENTRY && name == XEN_NOTE_NAME && descsz == 4 {
            return true;
        }
        section = &section[total..];
    }
    false
}

const fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn cache_filename(bzimage_sha256: &str) -> Result<String, PvhVmlinuxError> {
    if !is_valid_sha256_hex(bzimage_sha256) {
        return Err(PvhVmlinuxError::InvalidSha256);
    }
    Ok(format!("vmlinux-pvh-{bzimage_sha256}.elf"))
}

fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and never fails.
    unsafe { libc::geteuid() }
}

fn verify_trusted_owner_and_mode(
    path: &Path,
    meta: &fs::Metadata,
    expect_dir: bool,
) -> Result<(), PvhVmlinuxError> {
    if expect_dir {
        if !meta.is_dir() {
            return Err(PvhVmlinuxError::UnsafeCachePath {
                path: path.to_owned(),
                reason: "expected directory",
            });
        }
    } else {
        if !meta.is_file() {
            return Err(PvhVmlinuxError::UnsafeCachePath {
                path: path.to_owned(),
                reason: "expected regular file",
            });
        }
        if meta.nlink() != 1 {
            return Err(PvhVmlinuxError::UnsafeCachePath {
                path: path.to_owned(),
                reason: "hard-linked cache file rejected",
            });
        }
    }
    let euid = current_euid();
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(PvhVmlinuxError::UnsafeCachePath {
            path: path.to_owned(),
            reason: "untrusted owner",
        });
    }
    if meta.mode() & 0o022 != 0 {
        return Err(PvhVmlinuxError::UnsafeCachePath {
            path: path.to_owned(),
            reason: "group- or world-writable mode",
        });
    }
    Ok(())
}

fn validate_cached_file_contents(path: &Path) -> Result<(), PvhVmlinuxError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|source| PvhVmlinuxError::Io {
            path: path.to_owned(),
            source,
        })?;
    let meta = file.metadata().map_err(|source| PvhVmlinuxError::Io {
        path: path.to_owned(),
        source,
    })?;
    verify_trusted_owner_and_mode(path, &meta, false)?;
    if meta.len() == 0 || meta.len() > MAX_VMLINUX_BYTES as u64 {
        return Err(PvhVmlinuxError::InvalidPvhElf(
            "unexpected cached file size",
        ));
    }
    // Validate the ELF64 header and all PT_NOTE sections without loading the
    // full 40 MiB kernel into RAM on every cache hit.
    let mut ehdr = [0u8; 64];
    file.read_exact(&mut ehdr)
        .map_err(|_| PvhVmlinuxError::InvalidPvhElf("truncated cached ELF header"))?;
    if &ehdr[0..4] != ELF_MAGIC
        || ehdr[4] != ELFCLASS64
        || ehdr[5] != ELFDATA2LSB
        || !matches!(u16::from_le_bytes([ehdr[16], ehdr[17]]), ET_EXEC | ET_DYN)
        || u16::from_le_bytes([ehdr[18], ehdr[19]]) != EM_X86_64
    {
        return Err(PvhVmlinuxError::InvalidPvhElf(
            "invalid cached ELF64 header",
        ));
    }
    let e_phoff = u64::from_le_bytes(ehdr[32..40].try_into().unwrap());
    let e_phentsize = u16::from_le_bytes([ehdr[54], ehdr[55]]) as usize;
    let e_phnum = u16::from_le_bytes([ehdr[56], ehdr[57]]) as usize;
    if e_phentsize < 56 || e_phnum == 0 || e_phnum > 1024 {
        return Err(PvhVmlinuxError::InvalidPvhElf(
            "invalid cached program header table",
        ));
    }
    let ph_len = e_phentsize
        .checked_mul(e_phnum)
        .ok_or(PvhVmlinuxError::InvalidPvhElf("program header overflow"))?;
    let mut phdrs = vec![0u8; ph_len];
    use std::io::Seek;
    file.seek(io::SeekFrom::Start(e_phoff))
        .map_err(|source| PvhVmlinuxError::Io {
            path: path.to_owned(),
            source,
        })?;
    file.read_exact(&mut phdrs)
        .map_err(|_| PvhVmlinuxError::InvalidPvhElf("truncated cached program headers"))?;
    for i in 0..e_phnum {
        let off = i * e_phentsize;
        let p_type = u32::from_le_bytes(phdrs[off..off + 4].try_into().unwrap());
        if p_type != PT_NOTE {
            continue;
        }
        let p_offset = u64::from_le_bytes(phdrs[off + 8..off + 16].try_into().unwrap());
        let p_filesz = u64::from_le_bytes(phdrs[off + 32..off + 40].try_into().unwrap());
        if p_filesz == 0 || p_filesz > 1024 * 1024 {
            continue;
        }
        let mut note_buf = vec![0u8; p_filesz as usize];
        if file.seek(io::SeekFrom::Start(p_offset)).is_ok()
            && file.read_exact(&mut note_buf).is_ok()
            && note_section_has_pvh_entry(&note_buf)
        {
            return Ok(());
        }
    }
    Err(PvhVmlinuxError::InvalidPvhElf(
        "cached ELF missing XEN_ELFNOTE_PHYS32_ENTRY",
    ))
}

/// Validates a pre-extracted PVH `vmlinux` cache file against its expected
/// `bzImage` SHA-256 key, parent directory ownership/mode, and ELF64 PVH note.
pub fn validate_cached_pvh_vmlinux(
    path: &Path,
    expected_bzimage_sha256: &str,
) -> Result<(), PvhVmlinuxError> {
    let expected_name = cache_filename(expected_bzimage_sha256)?;
    let actual_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        PvhVmlinuxError::UnsafeCachePath {
            path: path.to_owned(),
            reason: "invalid filename",
        }
    })?;
    if actual_name != expected_name {
        return Err(PvhVmlinuxError::UnsafeCachePath {
            path: path.to_owned(),
            reason: "filename does not match admitted kernel sha256",
        });
    }
    let parent = path
        .parent()
        .ok_or_else(|| PvhVmlinuxError::UnsafeCachePath {
            path: path.to_owned(),
            reason: "missing parent directory",
        })?;
    let parent_meta = fs::symlink_metadata(parent).map_err(|source| PvhVmlinuxError::Io {
        path: parent.to_owned(),
        source,
    })?;
    verify_trusted_owner_and_mode(parent, &parent_meta, true)?;
    validate_cached_file_contents(path)
}

/// Probe an existing read-only PVH `vmlinux` cache directory for a validated
/// kernel matching `expected_bzimage_sha256` without creating or writing files.
pub fn probe_cached_pvh_vmlinux(
    cache_dir: &Path,
    expected_bzimage_sha256: &str,
) -> Option<PathBuf> {
    let filename = cache_filename(expected_bzimage_sha256).ok()?;
    let candidate = cache_dir.join(filename);
    validate_cached_pvh_vmlinux(&candidate, expected_bzimage_sha256)
        .ok()
        .map(|()| candidate)
}

/// Ensures an uncompressed PVH ELF64 `vmlinux` extracted from `bzimage_path`
/// exists in `cache_dir` keyed by `sha256(bzimage)`. Returns the cached path.
pub fn ensure_cached_pvh_vmlinux(
    bzimage_path: &Path,
    bzimage_sha256: Option<&str>,
    cache_dir: &Path,
    dir_mode: u32,
    file_mode: u32,
) -> Result<PathBuf, PvhVmlinuxError> {
    if !cache_dir.exists() {
        fs::create_dir_all(cache_dir).map_err(|source| PvhVmlinuxError::Io {
            path: cache_dir.to_owned(),
            source,
        })?;
        fs::set_permissions(cache_dir, fs::Permissions::from_mode(dir_mode & 0o755)).map_err(
            |source| PvhVmlinuxError::Io {
                path: cache_dir.to_owned(),
                source,
            },
        )?;
    }
    let dir_meta = fs::symlink_metadata(cache_dir).map_err(|source| PvhVmlinuxError::Io {
        path: cache_dir.to_owned(),
        source,
    })?;
    verify_trusted_owner_and_mode(cache_dir, &dir_meta, true)?;

    // Fast path when caller already verified the input bzImage SHA-256.
    if let Some(sha) = bzimage_sha256 {
        let filename = cache_filename(sha)?;
        let target = cache_dir.join(&filename);
        if target.exists() {
            if validate_cached_file_contents(&target).is_ok() {
                return Ok(target);
            }
            let _ = fs::remove_file(&target);
        }
    }

    let bz_bytes = read_bounded_bzimage(bzimage_path)?;
    let sha = match bzimage_sha256 {
        Some(given) => {
            if !is_valid_sha256_hex(given) {
                return Err(PvhVmlinuxError::InvalidSha256);
            }
            given.to_owned()
        }
        None => format!("{:x}", Sha256::digest(&bz_bytes)),
    };
    let filename = cache_filename(&sha)?;
    let target = cache_dir.join(&filename);
    if target.exists() {
        if validate_cached_file_contents(&target).is_ok() {
            return Ok(target);
        }
        let _ = fs::remove_file(&target);
    }

    let elf_bytes = extract_pvh_vmlinux_bytes(&bz_bytes)?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = cache_dir.join(format!(
        ".vmlinux-pvh-{}-{}-{seq}.tmp",
        &sha[..16],
        std::process::id()
    ));
    let mut tmp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|source| PvhVmlinuxError::Io {
            path: tmp_path.clone(),
            source,
        })?;
    let write_res = (|| -> io::Result<()> {
        tmp.write_all(&elf_bytes)?;
        tmp.sync_data()?;
        tmp.set_permissions(fs::Permissions::from_mode(file_mode & 0o444))?;
        Ok(())
    })();
    drop(tmp);
    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(PvhVmlinuxError::Io {
            path: tmp_path,
            source,
        });
    }
    if let Err(source) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(PvhVmlinuxError::Io {
            path: target,
            source,
        });
    }
    Ok(target)
}

fn read_bounded_bzimage(path: &Path) -> Result<Vec<u8>, PvhVmlinuxError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|source| PvhVmlinuxError::Io {
            path: path.to_owned(),
            source,
        })?;
    let meta = file.metadata().map_err(|source| PvhVmlinuxError::Io {
        path: path.to_owned(),
        source,
    })?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_BZIMAGE_BYTES {
        return Err(PvhVmlinuxError::NotBzImage);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_BZIMAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| PvhVmlinuxError::Io {
            path: path.to_owned(),
            source,
        })?;
    if bytes.len() as u64 > MAX_BZIMAGE_BYTES {
        return Err(PvhVmlinuxError::NotBzImage);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn build_minimal_pvh_elf(include_pvh_note: bool) -> Vec<u8> {
        let mut elf = vec![0u8; 64 + 56 + 24];
        elf[0..4].copy_from_slice(ELF_MAGIC);
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        // Program header 0: PT_NOTE at offset 120, filesz 20
        let ph = &mut elf[64..120];
        ph[0..4].copy_from_slice(&PT_NOTE.to_le_bytes());
        ph[8..16].copy_from_slice(&120u64.to_le_bytes());
        ph[32..40].copy_from_slice(&20u64.to_le_bytes());

        // Note at offset 120: namesz=4, descsz=4, type=18, name="Xen\0", desc=0x01000000
        let note = &mut elf[120..140];
        note[0..4].copy_from_slice(&4u32.to_le_bytes());
        note[4..8].copy_from_slice(&4u32.to_le_bytes());
        let note_type = if include_pvh_note {
            XEN_ELFNOTE_PHYS32_ENTRY
        } else {
            99
        };
        note[8..12].copy_from_slice(&note_type.to_le_bytes());
        note[12..16].copy_from_slice(XEN_NOTE_NAME);
        note[16..20].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        elf
    }

    fn wrap_in_bzimage(payload: &[u8]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(payload).unwrap();
        let compressed = gz.finish().unwrap();

        let setup_sects = 4usize;
        let pm_off = (setup_sects + 1) * 512;
        let rel_payload_off = 64u32;
        let mut bz = vec![0u8; pm_off + rel_payload_off as usize];
        bz[0x1f1] = setup_sects as u8;
        bz[510] = 0x55;
        bz[511] = 0xaa;
        bz[0x202..0x206].copy_from_slice(b"HdrS");
        bz[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
        bz[0x248..0x24c].copy_from_slice(&rel_payload_off.to_le_bytes());
        bz.extend_from_slice(&compressed);
        // Trailing bytes after gzip stream, matching real Linux bzImage layout.
        bz.extend_from_slice(b"TRAILING_RELOCS_AND_PADDING");
        bz
    }

    #[test]
    fn extracts_validates_and_caches_pvh_elf_from_bzimage() {
        let elf = build_minimal_pvh_elf(true);
        let bz = wrap_in_bzimage(&elf);
        let extracted = extract_pvh_vmlinux_bytes(&bz).expect("extract PVH ELF");
        assert_eq!(extracted, elf);

        let dir = tempfile::tempdir().unwrap();
        let bz_path = dir.path().join("kernel");
        fs::write(&bz_path, &bz).unwrap();
        let sha = format!("{:x}", Sha256::digest(&bz));
        let cache_dir = dir.path().join("pvh-kernel");

        let cached = ensure_cached_pvh_vmlinux(&bz_path, Some(&sha), &cache_dir, 0o700, 0o400)
            .expect("cache PVH ELF");
        assert_eq!(fs::read(&cached).unwrap(), elf);
        validate_cached_pvh_vmlinux(&cached, &sha).expect("cached file validates");

        // Second call returns the cached path without re-extracting.
        let cached_again =
            ensure_cached_pvh_vmlinux(&bz_path, Some(&sha), &cache_dir, 0o700, 0o400)
                .expect("cache hit");
        assert_eq!(cached_again, cached);
    }

    #[test]
    fn rejects_non_bzimage_and_missing_pvh_note() {
        assert!(matches!(
            extract_pvh_vmlinux_bytes(b"not a kernel"),
            Err(PvhVmlinuxError::NotBzImage)
        ));

        let no_pvh = wrap_in_bzimage(&build_minimal_pvh_elf(false));
        assert!(matches!(
            extract_pvh_vmlinux_bytes(&no_pvh),
            Err(PvhVmlinuxError::InvalidPvhElf(_))
        ));
    }

    #[test]
    fn rejects_world_writable_or_mismatched_cache_file() {
        let elf = build_minimal_pvh_elf(true);
        let bz = wrap_in_bzimage(&elf);
        let dir = tempfile::tempdir().unwrap();
        let bz_path = dir.path().join("kernel");
        fs::write(&bz_path, &bz).unwrap();
        let sha = format!("{:x}", Sha256::digest(&bz));
        let cache_dir = dir.path().join("pvh-kernel");

        let cached =
            ensure_cached_pvh_vmlinux(&bz_path, Some(&sha), &cache_dir, 0o700, 0o400).unwrap();
        assert!(matches!(
            validate_cached_pvh_vmlinux(&cached, &"0".repeat(64)),
            Err(PvhVmlinuxError::UnsafeCachePath { .. })
        ));

        fs::set_permissions(&cached, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            validate_cached_pvh_vmlinux(&cached, &sha),
            Err(PvhVmlinuxError::UnsafeCachePath { .. })
        ));
    }

    #[test]
    fn probe_cached_pvh_vmlinux_finds_readonly_shared_cache_without_creating_dir() {
        let elf = build_minimal_pvh_elf(true);
        let bz = wrap_in_bzimage(&elf);
        let dir = tempfile::tempdir().unwrap();
        let missing_dir = dir.path().join("missing-pvh-kernel");
        let sha = format!("{:x}", Sha256::digest(&bz));

        assert!(probe_cached_pvh_vmlinux(&missing_dir, &sha).is_none());
        assert!(!missing_dir.exists());

        let bz_path = dir.path().join("kernel");
        fs::write(&bz_path, &bz).unwrap();
        let shared_dir = dir.path().join("pvh-kernel");
        let cached =
            ensure_cached_pvh_vmlinux(&bz_path, Some(&sha), &shared_dir, 0o755, 0o444).unwrap();
        assert_eq!(probe_cached_pvh_vmlinux(&shared_dir, &sha), Some(cached));
        assert!(probe_cached_pvh_vmlinux(&shared_dir, &"0".repeat(64)).is_none());
    }
}
