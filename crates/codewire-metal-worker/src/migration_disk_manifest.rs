//! Bounded-memory Pass-1 live-migration disk manifests.
//!
//! Tracks which 64 KiB blocks were non-zero during Pass 1 without allocating a
//! dense `Vec<Option<[u8; 32]>>` (528 MiB/TiB):
//! - For `Fiemap` and `DmThin` Pass-2 diffing, [`PresenceBitmap`] stores 1 bit
//!   per 64 KiB block (**2 MiB/TiB**, a 264x reduction).
//! - For `FullScan` fallback, [`StreamingDigestManifest`] streams sorted
//!   `(block_idx, sha256)` records to an unlinked temp file using bounded
//!   sequential buffers (**<= 4 MiB RAM** up to the 16 TiB disk ceiling).

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use rand::{RngCore as _, rngs::OsRng};

use crate::error::WorkerError;

/// Bounded I/O buffer size for the unlinked temp-file streaming manifest.
/// Kept well under the 4 MiB per-migration RAM ceiling.
pub const STREAMING_MANIFEST_BUF_BYTES: usize = 256 * 1024;

/// Fixed on-disk record size (`block_idx: u64` LE + `sha256: [u8; 32]`).
const STREAMING_MANIFEST_RECORD_BYTES: usize = 8 + 32;

/// State of a 64 KiB block observed during Pass 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass1BlockState {
    /// Block was all-zero or a sparse hole in Pass 1.
    Absent,
    /// Block was non-zero in Pass 1, tracked by the 1-bit presence bitmap.
    PresentNoDigest,
    /// Block was non-zero in Pass 1 with a recorded SHA-256 digest.
    PresentDigest([u8; 32]),
}

impl Pass1BlockState {
    pub const fn was_present(self) -> bool {
        !matches!(self, Self::Absent)
    }
}

/// 1-bit-per-block presence bitmap (`2 MiB` per `1 TiB` of 64 KiB blocks).
#[derive(Debug)]
pub struct PresenceBitmap {
    bits: Vec<u64>,
    block_count: u64,
}

impl PresenceBitmap {
    pub fn new(block_count: u64) -> Result<Self, WorkerError> {
        let words = usize::try_from(block_count.div_ceil(64))
            .map_err(|_| WorkerError::Migration("presence bitmap size overflow".into()))?;
        Ok(Self {
            bits: vec![0u64; words],
            block_count,
        })
    }

    pub const fn block_count(&self) -> u64 {
        self.block_count
    }

    pub fn heap_bytes(&self) -> usize {
        self.bits
            .capacity()
            .saturating_mul(std::mem::size_of::<u64>())
    }

    pub fn set(&mut self, block_idx: u64) {
        if block_idx >= self.block_count {
            return;
        }
        let Ok(word_idx) = usize::try_from(block_idx / 64) else {
            return;
        };
        let bit = block_idx % 64;
        if let Some(word) = self.bits.get_mut(word_idx) {
            *word |= 1u64 << bit;
        }
    }

    pub fn get(&self, block_idx: u64) -> bool {
        if block_idx >= self.block_count {
            return false;
        }
        let Ok(word_idx) = usize::try_from(block_idx / 64) else {
            return false;
        };
        let bit = block_idx % 64;
        self.bits
            .get(word_idx)
            .is_some_and(|word| (*word & (1u64 << bit)) != 0)
    }

    /// Return the smallest set bit `b` with `from_block <= b < limit_block`.
    pub fn next_set_bit(&self, from_block: u64, limit_block: u64) -> Option<u64> {
        let end = limit_block.min(self.block_count);
        if from_block >= end {
            return None;
        }
        let mut word_idx = usize::try_from(from_block / 64).ok()?;
        let bit_offset = u32::try_from(from_block % 64).ok()?;
        let end_word = usize::try_from(end.div_ceil(64))
            .unwrap_or(self.bits.len())
            .min(self.bits.len());
        if word_idx >= end_word {
            return None;
        }

        let first_word = self.bits[word_idx] & (!0u64 << bit_offset);
        if first_word != 0 {
            let bit = u64::from(first_word.trailing_zeros());
            let idx = u64::try_from(word_idx)
                .ok()?
                .checked_mul(64)?
                .checked_add(bit)?;
            return (idx < end).then_some(idx);
        }

        word_idx += 1;
        while word_idx < end_word {
            let word = self.bits[word_idx];
            if word != 0 {
                let bit = u64::from(word.trailing_zeros());
                let idx = u64::try_from(word_idx)
                    .ok()?
                    .checked_mul(64)?
                    .checked_add(bit)?;
                return (idx < end).then_some(idx);
            }
            word_idx += 1;
        }
        None
    }
}

/// Unlinked temp-file streaming `(block_idx, sha256)` manifest for `FullScan`
/// fallback, bounding worker RAM at `<= 4 MiB` regardless of logical disk size.
#[derive(Debug)]
pub struct StreamingDigestManifest {
    writer: BufWriter<File>,
    block_count: u64,
    last_block_idx: Option<u64>,
}

impl StreamingDigestManifest {
    pub fn new(block_count: u64, preferred_dir: Option<&Path>) -> Result<Self, WorkerError> {
        let file = create_unlinked_temp_file(preferred_dir).map_err(WorkerError::Io)?;
        Ok(Self {
            writer: BufWriter::with_capacity(STREAMING_MANIFEST_BUF_BYTES, file),
            block_count,
            last_block_idx: None,
        })
    }

    pub const fn block_count(&self) -> u64 {
        self.block_count
    }

    pub const fn ram_bytes(&self) -> usize {
        STREAMING_MANIFEST_BUF_BYTES
    }

    pub fn record_present(&mut self, block_idx: u64, digest: [u8; 32]) -> Result<(), WorkerError> {
        if block_idx >= self.block_count {
            return Ok(());
        }
        if let Some(prev) = self.last_block_idx {
            if block_idx == prev {
                return Ok(());
            }
            if block_idx < prev {
                return Err(WorkerError::Migration(format!(
                    "pass-1 streaming manifest received out-of-order block {block_idx} after {prev}"
                )));
            }
        }
        let mut rec = [0u8; STREAMING_MANIFEST_RECORD_BYTES];
        rec[0..8].copy_from_slice(&block_idx.to_le_bytes());
        rec[8..40].copy_from_slice(&digest);
        self.writer.write_all(&rec).map_err(WorkerError::Io)?;
        self.last_block_idx = Some(block_idx);
        Ok(())
    }

    pub fn into_reader(self) -> Result<StreamingDigestReader, WorkerError> {
        let mut file = self
            .writer
            .into_inner()
            .map_err(|err| WorkerError::Io(err.into_error()))?;
        file.seek(SeekFrom::Start(0)).map_err(WorkerError::Io)?;
        Ok(StreamingDigestReader {
            reader: BufReader::with_capacity(STREAMING_MANIFEST_BUF_BYTES, file),
            peeked: None,
            eof: false,
        })
    }
}

/// Sequential bounded-RAM reader over an unlinked [`StreamingDigestManifest`].
#[derive(Debug)]
pub struct StreamingDigestReader {
    reader: BufReader<File>,
    peeked: Option<(u64, [u8; 32])>,
    eof: bool,
}

impl StreamingDigestReader {
    fn peek(&mut self) -> Result<Option<(u64, [u8; 32])>, WorkerError> {
        if self.peeked.is_some() || self.eof {
            return Ok(self.peeked);
        }
        let mut rec = [0u8; STREAMING_MANIFEST_RECORD_BYTES];
        let mut filled = 0usize;
        while filled < rec.len() {
            match self.reader.read(&mut rec[filled..]) {
                Ok(0) => {
                    if filled == 0 {
                        self.eof = true;
                        return Ok(None);
                    }
                    return Err(WorkerError::Migration(
                        "truncated pass-1 streaming manifest record".into(),
                    ));
                }
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(WorkerError::Io(err)),
            }
        }
        let block_idx = u64::from_le_bytes(rec[0..8].try_into().expect("8 bytes"));
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&rec[8..40]);
        self.peeked = Some((block_idx, digest));
        Ok(self.peeked)
    }

    fn pop(&mut self) -> Result<Option<(u64, [u8; 32])>, WorkerError> {
        let item = self.peek()?;
        if item.is_some() {
            self.peeked = None;
        }
        Ok(item)
    }
}

/// Pass-1 manifest chosen according to the expected Pass-2 diff strategy.
#[derive(Debug)]
pub enum Pass1Manifest {
    /// 1-bit presence bitmap (`2 MiB/TiB`) for `Fiemap` / `DmThin`.
    Bitmap(PresenceBitmap),
    /// Unlinked temp-file streaming manifest (`<= 4 MiB` RAM) for `FullScan`.
    TempFile(StreamingDigestManifest),
}

impl Pass1Manifest {
    pub fn new_bitmap(block_count: u64) -> Result<Self, WorkerError> {
        Ok(Self::Bitmap(PresenceBitmap::new(block_count)?))
    }

    pub fn new_temp_file(
        block_count: u64,
        preferred_dir: Option<&Path>,
    ) -> Result<Self, WorkerError> {
        Ok(Self::TempFile(StreamingDigestManifest::new(
            block_count,
            preferred_dir,
        )?))
    }

    pub const fn needs_digest(&self) -> bool {
        matches!(self, Self::TempFile(_))
    }

    pub const fn block_count(&self) -> u64 {
        match self {
            Self::Bitmap(bitmap) => bitmap.block_count(),
            Self::TempFile(stream) => stream.block_count(),
        }
    }

    pub fn ram_bytes(&self) -> usize {
        match self {
            Self::Bitmap(bitmap) => bitmap.heap_bytes(),
            Self::TempFile(stream) => stream.ram_bytes(),
        }
    }

    pub fn record_present(
        &mut self,
        block_idx: u64,
        digest: Option<[u8; 32]>,
    ) -> Result<(), WorkerError> {
        match self {
            Self::Bitmap(bitmap) => {
                bitmap.set(block_idx);
                Ok(())
            }
            Self::TempFile(stream) => {
                let d = digest.ok_or_else(|| {
                    WorkerError::Migration(
                        "streaming pass-1 manifest requires SHA-256 digest".into(),
                    )
                })?;
                stream.record_present(block_idx, d)
            }
        }
    }

    pub fn into_reader(self) -> Result<Pass1ManifestReader, WorkerError> {
        match self {
            Self::Bitmap(bitmap) => Ok(Pass1ManifestReader::Bitmap { bitmap, cursor: 0 }),
            Self::TempFile(stream) => Ok(Pass1ManifestReader::TempFile(stream.into_reader()?)),
        }
    }
}

/// Sequential Pass-2 reader over [`Pass1Manifest`].
#[derive(Debug)]
pub enum Pass1ManifestReader {
    Bitmap { bitmap: PresenceBitmap, cursor: u64 },
    TempFile(StreamingDigestReader),
}

impl Pass1ManifestReader {
    pub const fn block_count_limit(&self) -> Option<u64> {
        match self {
            Self::Bitmap { bitmap, .. } => Some(bitmap.block_count()),
            Self::TempFile(_) => None,
        }
    }

    /// Yield the next block index `< limit_block_idx` that was present in Pass 1.
    pub fn next_present_before(
        &mut self,
        limit_block_idx: u64,
    ) -> Result<Option<u64>, WorkerError> {
        match self {
            Self::Bitmap { bitmap, cursor } => {
                if let Some(found) = bitmap.next_set_bit(*cursor, limit_block_idx) {
                    *cursor = found.saturating_add(1);
                    Ok(Some(found))
                } else {
                    *cursor = (*cursor).max(limit_block_idx);
                    Ok(None)
                }
            }
            Self::TempFile(stream) => match stream.peek()? {
                Some((m_idx, _)) if m_idx < limit_block_idx => {
                    let _ = stream.pop()?;
                    Ok(Some(m_idx))
                }
                _ => Ok(None),
            },
        }
    }

    /// Advance the reader to `block_idx` and return its Pass-1 state.
    pub fn take_state_at(&mut self, block_idx: u64) -> Result<Pass1BlockState, WorkerError> {
        match self {
            Self::Bitmap { bitmap, cursor } => {
                *cursor = (*cursor).max(block_idx.saturating_add(1));
                if bitmap.get(block_idx) {
                    Ok(Pass1BlockState::PresentNoDigest)
                } else {
                    Ok(Pass1BlockState::Absent)
                }
            }
            Self::TempFile(stream) => {
                while let Some((m_idx, _)) = stream.peek()? {
                    if m_idx < block_idx {
                        let _ = stream.pop()?;
                        continue;
                    }
                    if m_idx == block_idx {
                        let (_, digest) = stream.pop()?.expect("peeked entry must pop");
                        return Ok(Pass1BlockState::PresentDigest(digest));
                    }
                    break;
                }
                Ok(Pass1BlockState::Absent)
            }
        }
    }

    /// Yield any remaining Pass-1 present blocks after all Pass-2 ranges finish.
    pub fn next_remaining_present(&mut self) -> Result<Option<u64>, WorkerError> {
        match self {
            Self::Bitmap { bitmap, .. } => {
                let end = bitmap.block_count();
                self.next_present_before(end)
            }
            Self::TempFile(stream) => Ok(stream.pop()?.map(|(idx, _)| idx)),
        }
    }
}

fn create_unlinked_temp_file(preferred_dir: Option<&Path>) -> io::Result<File> {
    let mut dirs: Vec<PathBuf> = Vec::with_capacity(2);
    if let Some(dir) = preferred_dir {
        dirs.push(dir.to_path_buf());
    }
    let fallback = std::env::temp_dir();
    if dirs.first().map(PathBuf::as_path) != Some(fallback.as_path()) {
        dirs.push(fallback);
    }

    let mut last_err = None;
    for dir in dirs {
        match open_and_unlink_in_dir(&dir) {
            Ok(file) => return Ok(file),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("failed to create manifest temp file")))
}

fn open_and_unlink_in_dir(dir: &Path) -> io::Result<File> {
    let mut rand_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut rand_bytes);
    let mut hex = String::with_capacity(32);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}"); // Writing into String is infallible.
    }
    let path = dir.join(format!(".mig-manifest-{hex}.tmp"));
    let mut opts = OpenOptions::new();
    opts.create_new(true).read(true).write(true).mode(0o600);
    #[cfg(target_os = "linux")]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = opts.open(&path)?;
    // Unlink immediately so the kernel reclaims the inode on drop or crash.
    let _ = fs::remove_file(&path);
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presence_bitmap_uses_2_mib_per_tib_and_iterates_across_word_boundaries() {
        let blocks_1_tib: u64 = (1024 * 1024 * 1024 * 1024u64) / (64 * 1024);
        let mut bitmap = PresenceBitmap::new(blocks_1_tib).expect("1 TiB bitmap");
        assert_eq!(bitmap.heap_bytes(), 2 * 1024 * 1024);

        let samples = [0u64, 1, 63, 64, 65, 127, 128, 1024, blocks_1_tib - 1];
        for &idx in &samples {
            bitmap.set(idx);
            assert!(bitmap.get(idx));
        }
        assert!(!bitmap.get(2));
        assert!(!bitmap.get(62));
        assert!(!bitmap.get(blocks_1_tib));

        let mut reader = Pass1Manifest::Bitmap(bitmap)
            .into_reader()
            .expect("bitmap reader");
        let mut before_129 = Vec::new();
        while let Some(idx) = reader.next_present_before(129).expect("next before 129") {
            before_129.push(idx);
        }
        assert_eq!(before_129, vec![0, 1, 63, 64, 65, 127, 128]);
        assert_eq!(
            reader.take_state_at(1024).expect("take 1024"),
            Pass1BlockState::PresentNoDigest
        );
        assert_eq!(
            reader.take_state_at(1025).expect("take 1025"),
            Pass1BlockState::Absent
        );
        let mut remaining = Vec::new();
        while let Some(idx) = reader.next_remaining_present().expect("remaining") {
            remaining.push(idx);
        }
        assert_eq!(remaining, vec![blocks_1_tib - 1]);
    }

    #[test]
    fn streaming_digest_manifest_bounds_ram_and_unlinks_temp_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocks_16_tib: u64 = (16 * 1024 * 1024 * 1024 * 1024u64) / (64 * 1024);
        let mut manifest = Pass1Manifest::new_temp_file(blocks_16_tib, Some(dir.path()))
            .expect("temp file manifest");
        assert!(manifest.needs_digest());
        assert!(manifest.ram_bytes() <= 4 * 1024 * 1024);

        // Temp file must already be unlinked from the directory.
        assert_eq!(fs::read_dir(dir.path()).expect("read_dir").count(), 0);

        let d0 = [0x11u8; 32];
        let d5 = [0x55u8; 32];
        let d_end = [0xEEu8; 32];
        manifest.record_present(0, Some(d0)).expect("record 0");
        manifest.record_present(5, Some(d5)).expect("record 5");
        manifest
            .record_present(blocks_16_tib - 1, Some(d_end))
            .expect("record end");

        let mut reader = manifest.into_reader().expect("into_reader");
        assert_eq!(reader.next_present_before(5).expect("before 5"), Some(0));
        assert_eq!(reader.next_present_before(5).expect("before 5 again"), None);
        assert_eq!(
            reader.take_state_at(5).expect("take 5"),
            Pass1BlockState::PresentDigest(d5)
        );
        assert_eq!(
            reader.take_state_at(6).expect("take 6"),
            Pass1BlockState::Absent
        );
        assert_eq!(
            reader.next_remaining_present().expect("remaining"),
            Some(blocks_16_tib - 1)
        );
        assert_eq!(reader.next_remaining_present().expect("done"), None);
    }
}
