//! Punching a range out of an image file, so it reads as zeros and the file
//! keeps its length: the one call each host makes for it, and its checks.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd as _;
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileExt as _;

#[cfg(target_os = "linux")]
const ZERO_FALLBACK_CHUNK_BYTES: usize = 256 * 1024;

/// Deallocate `bytes` of `image` from `offset`.
pub(crate) fn punch_hole(image: &File, offset: u64, bytes: u64) -> io::Result<()> {
    let (Ok(offset), Ok(bytes)) = (libc::off_t::try_from(offset), libc::off_t::try_from(bytes))
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "range too large",
        ));
    };
    punch(image, offset, bytes)
}

#[cfg(target_os = "linux")]
fn punch(image: &File, offset: libc::off_t, bytes: libc::off_t) -> io::Result<()> {
    // SAFETY: fallocate takes only integers and a descriptor, which `image`
    // keeps open for the call; it touches no memory of ours.
    let result = unsafe {
        libc::fallocate(
            image.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            offset,
            bytes,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if matches!(error.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS)) {
        // Sandboxed filesystems such as gVisor's gofer do not implement
        // `FALLOC_FL_PUNCH_HOLE`. Fall back to overwriting only non-zero
        // chunks so unreadable data is wiped without allocating blocks over
        // already-sparse holes.
        let offset = u64::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative offset"))?;
        let bytes = u64::try_from(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative length"))?;
        return zero_non_zero_chunks(image, offset, bytes);
    }
    Err(error)
}

/// Overwrite every non-zero chunk in `[offset, offset + bytes)` with zeros,
/// skipping chunks that already read as all zeros to preserve file sparsity.
#[cfg(target_os = "linux")]
fn zero_non_zero_chunks(image: &File, mut offset: u64, mut remaining: u64) -> io::Result<()> {
    let chunk_cap = usize::try_from(remaining.min(ZERO_FALLBACK_CHUNK_BYTES as u64))
        .unwrap_or(ZERO_FALLBACK_CHUNK_BYTES);
    let mut buf = vec![0_u8; chunk_cap];
    let zeros = vec![0_u8; chunk_cap];
    while remaining > 0 {
        let len = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        image.read_exact_at(&mut buf[..len], offset)?;
        if buf[..len].iter().any(|&byte| byte != 0) {
            image.write_all_at(&zeros[..len], offset)?;
        }
        offset = offset
            .checked_add(len as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        remaining -= len as u64;
    }
    Ok(())
}

/// APFS punches only whole blocks of its own size, and keeps the file's
/// length. A range it would round, leaving part of it in place, is refused.
#[cfg(target_os = "macos")]
fn punch(image: &File, offset: libc::off_t, bytes: libc::off_t) -> io::Result<()> {
    let alignment = libc::off_t::try_from(filesystem_block_size(image)?)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    if alignment <= 0 || offset % alignment != 0 || bytes % alignment != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the range is not whole blocks of the image's filesystem",
        ));
    }
    let hole = libc::fpunchhole_t {
        fp_flags: 0,
        reserved: 0,
        fp_offset: offset,
        fp_length: bytes,
    };
    // SAFETY: F_PUNCHHOLE reads one `fpunchhole_t` through its third argument
    // and keeps no reference to it. `hole` is a fully initialised, aligned
    // value of libc's definition of that struct (<sys/fcntl.h>), and it lives
    // until the call returns. `image` keeps the descriptor open for the call.
    let result = unsafe { libc::fcntl(image.as_raw_fd(), libc::F_PUNCHHOLE, &raw const hole) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The block size of the filesystem holding `image`.
#[cfg(target_os = "macos")]
fn filesystem_block_size(image: &File) -> io::Result<u64> {
    let mut status = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs writes one `statfs` through its second argument and
    // keeps no reference to it. The pointer is to writable, aligned space for
    // exactly libc's `statfs`, the layout libc's `fstatfs` binding fills on
    // Apple targets. `image` keeps the descriptor open for the call.
    if unsafe { libc::fstatfs(image.as_raw_fd(), status.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs returned 0, so it wrote the whole struct.
    let status = unsafe { status.assume_init() };
    Ok(u64::from(status.f_bsize))
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::path::{Path, PathBuf};

    use super::*;

    const BLOCK: usize = 4096;

    fn image(directory: &Path) -> (PathBuf, File) {
        let path = directory.join("image");
        std::fs::write(&path, vec![0xa5_u8; 4 * BLOCK]).unwrap();
        let image = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        (path, image)
    }

    #[test]
    fn a_punched_range_reads_as_zeros_and_the_image_keeps_its_length() {
        let directory = tempfile::tempdir().unwrap();
        let (path, image) = image(directory.path());
        punch_hole(&image, BLOCK as u64, 2 * BLOCK as u64).unwrap();
        image.sync_all().unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.len(), 4 * BLOCK);
        assert!(bytes[..BLOCK].iter().all(|byte| *byte == 0xa5));
        assert!(bytes[BLOCK..3 * BLOCK].iter().all(|byte| *byte == 0));
        assert!(bytes[3 * BLOCK..].iter().all(|byte| *byte == 0xa5));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zero_fallback_clears_non_zero_chunks_and_preserves_length_and_neighbors() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("sparse");
        let total = ZERO_FALLBACK_CHUNK_BYTES * 2 + 2 * BLOCK;
        let mut initial = vec![0_u8; total];
        initial[..BLOCK].fill(0xa5);
        initial[BLOCK..BLOCK + 128].fill(0x5a);
        // Second chunk is left all zeros; final partial chunk has non-zero tail.
        initial[ZERO_FALLBACK_CHUNK_BYTES + BLOCK + 512..total - BLOCK].fill(0x3c);
        initial[total - BLOCK..].fill(0xa5);
        std::fs::write(&path, &initial).unwrap();

        let image = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        zero_non_zero_chunks(&image, BLOCK as u64, (total - 2 * BLOCK) as u64).unwrap();
        image.sync_all().unwrap();

        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.len(), total);
        assert!(bytes[..BLOCK].iter().all(|byte| *byte == 0xa5));
        assert!(bytes[BLOCK..total - BLOCK].iter().all(|byte| *byte == 0));
        assert!(bytes[total - BLOCK..].iter().all(|byte| *byte == 0xa5));
    }

    /// Refused by this check, not by APFS, which would return EINVAL itself.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_range_apfs_would_round_is_refused_and_nothing_is_punched() {
        let directory = tempfile::tempdir().unwrap();
        let (path, image) = image(directory.path());
        for (offset, bytes) in [(512, BLOCK as u64), (BLOCK as u64, 512)] {
            let error = punch_hole(&image, offset, bytes).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("not whole blocks"), "{error}");
        }
        assert!(
            std::fs::read(&path)
                .unwrap()
                .iter()
                .all(|byte| *byte == 0xa5)
        );
    }
}
