//! Pure-Rust uncompressed EROFS v1 image builder for the disposable Phase-1
//! KVM Pull VM (`For #8109`, Wave 1B 3b).
//!
//! Runs exclusively inside KVM (never on the bare-metal host). Streams
//! verified OCI tar layers through [`crate::setup_archive::stream_tar`] —
//! preserving compressed SHA-256, uncompressed diff-ID, tar safety, whiteout,
//! `security.capability`, and budget enforcement — and emits a read-only
//! uncompressed EROFS v1 filesystem image (`EROFS_INODE_FLAT_PLAIN`, 4 KiB
//! blocks) suitable for zero-copy host page-cache sharing over `virtio-blk ro`
//! and guest `overlayfs` mounting.
//!
//! Whiteout & opaque directory semantics for Linux `overlayfs`:
//! - `.wh.<name>` targeting a lower layer is emitted as a `S_IFCHR` 0/0 device.
//! - `.wh..wh..opq` targeting a lower layer sets inline xattr
//!   `trusted.overlay.opaque = "y"` (`EROFS_XATTR_INDEX_TRUSTED = 4`).
//! - When flattening multiple upper layers (`k..N`) into one `.erofs` blob,
//!   intra-group overwrites and whiteouts are resolved in the in-memory tree
//!   while whiteouts/opaque flags affecting layers `< k` are preserved.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use flate2::read::MultiGzDecoder;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::erofs_layer::EROFS_BLOCK_SIZE;
use crate::setup_archive::{
    AdmittedEntry, AdmittedKind, ArchiveError, StreamError, StreamingEntryConsumer, TarImageBudget,
    Whiteout, stream_tar,
};
use crate::zstd_stream::MultiZstdDecoder;
use crate::{LayerEncoding, Sha256Value};

const EROFS_SUPER_MAGIC_V1: u32 = 0xE0F5_E1E2;
const EROFS_SUPER_OFFSET: u64 = 1024;
const EROFS_SUPER_SIZE: usize = 128;
const EROFS_BLKSZBITS: u8 = 12; // 4096 bytes
const EROFS_BLKSIZE: usize = 4096;
const EROFS_ISLOT_SIZE: usize = 32;
const EROFS_INODE_EXTENDED_SIZE: usize = 64;
const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;
const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_DIRENT_SIZE: usize = 12;
const EROFS_XATTR_IBODY_HEADER_SIZE: usize = 12;
const EROFS_XATTR_ENTRY_HEADER_SIZE: usize = 4;

const EROFS_XATTR_INDEX_TRUSTED: u8 = 4;
const EROFS_XATTR_INDEX_SECURITY: u8 = 6;

const EROFS_FT_REG_FILE: u8 = 1;
const EROFS_FT_DIR: u8 = 2;
const EROFS_FT_CHRDEV: u8 = 3;
const EROFS_FT_SYMLINK: u8 = 7;

const S_IFCHR: u16 = 0o020_000;
const S_IFDIR: u16 = 0o040_000;
const S_IFREG: u16 = 0o100_000;
const S_IFLNK: u16 = 0o120_000;

const EROFS_READ_BUFFER_BYTES: usize = 256 * 1024;
const EROFS_WRITE_BUFFER_BYTES: usize = 256 * 1024;
const COPY_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum ErofsBuildError {
    #[error("compressed layer ended before its declared descriptor size")]
    TruncatedLayer,
    #[error("compressed layer SHA-256 digest differs from its OCI descriptor")]
    CompressedDigestMismatch,
    #[error("uncompressed layer diff ID differs from the OCI image configuration")]
    LayerDiffIdMismatch,
    #[error("OCI layer exceeds the uncompressed per-layer limit")]
    LayerExpansionLimit,
    #[error("OCI image exceeds the total uncompressed rootfs limit")]
    ImageExpansionLimit,
    #[error("OCI image exceeds the maximum entry count")]
    ImageEntryLimit,
    #[error("OCI archive verification failed: {0}")]
    Archive(String),
    #[error("hardlink target does not exist in the current EROFS layer group")]
    CrossLayerHardlink,
    #[error("EROFS image exceeds 32-bit block address space")]
    ImageTooLarge,
    #[error("EROFS entry has unsupported or invalid metadata: {0}")]
    InvalidEntry(&'static str),
    #[error("I/O error while building EROFS image: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone, Debug)]
struct Xattr {
    name_index: u8,
    name_suffix: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Clone, Debug)]
struct RegularData {
    blkaddr: u32,
    size: u64,
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: u64,
    xattrs: Vec<Xattr>,
    nlink: u32,
    nid: u64,
    ino: u32,
}

#[derive(Clone, Debug)]
enum NodeKind {
    Dir {
        children: BTreeMap<Vec<u8>, Node>,
        opaque: bool,
    },
    /// Index into `ErofsTree::regulars` so hardlinks share one inode & `nid`.
    Regular(usize),
    Symlink {
        target: Vec<u8>,
        blkaddr: u32,
    },
    /// Overlayfs whiteout (`S_IFCHR`, major=0, minor=0).
    Whiteout,
}

#[derive(Clone, Debug)]
struct Node {
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: u64,
    xattrs: Vec<Xattr>,
    kind: NodeKind,
    nid: u64,
    ino: u32,
    dir_blkaddr: u32,
    dir_size: u64,
}

impl Node {
    fn new_dir(mode: u16, uid: u32, gid: u32, mtime: u64) -> Self {
        Self {
            mode: S_IFDIR | (mode & 0o7777),
            uid,
            gid,
            mtime,
            xattrs: Vec::new(),
            kind: NodeKind::Dir {
                children: BTreeMap::new(),
                opaque: false,
            },
            nid: 0,
            ino: 0,
            dir_blkaddr: 0,
            dir_size: 0,
        }
    }

    fn new_whiteout() -> Self {
        Self {
            mode: S_IFCHR,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            kind: NodeKind::Whiteout,
            nid: 0,
            ino: 0,
            dir_blkaddr: 0,
            dir_size: 0,
        }
    }

    fn file_type(&self) -> u8 {
        match &self.kind {
            NodeKind::Dir { .. } => EROFS_FT_DIR,
            NodeKind::Regular(_) => EROFS_FT_REG_FILE,
            NodeKind::Symlink { .. } => EROFS_FT_SYMLINK,
            NodeKind::Whiteout => EROFS_FT_CHRDEV,
        }
    }
}

/// Builds a single uncompressed EROFS v1 image from one or more verified OCI
/// layers (single layer or flattened upper-layer group).
pub struct ErofsLayerBuilder {
    file: BufWriter<File>,
    next_data_blk: u32,
    root: Node,
    regulars: Vec<RegularData>,
    preserve_lower_whiteouts: bool,
    layer_index_in_group: usize,
    written_in_current_layer: BTreeSet<Vec<u8>>,
    tar_budget: TarImageBudget,
    total_uncompressed_bytes: u64,
    max_layer_uncompressed_bytes: u64,
    max_image_uncompressed_bytes: u64,
    max_image_entries: u64,
}

impl ErofsLayerBuilder {
    /// Start writing a new `.erofs` image at `output_path`.
    ///
    /// Set `preserve_lower_whiteouts = true` whenever there are lower EROFS
    /// layers below this blob in the Phase-2 overlayfs stack so `.wh.<name>`
    /// and `.wh..wh..opq` markers are encoded for the guest kernel's overlayfs.
    pub fn create(
        output_path: &Path,
        preserve_lower_whiteouts: bool,
        max_layer_uncompressed_bytes: u64,
        max_image_uncompressed_bytes: u64,
        max_image_entries: u64,
    ) -> Result<Self, ErofsBuildError> {
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(output_path)?;
        let mut file = BufWriter::with_capacity(EROFS_WRITE_BUFFER_BYTES, file);
        // Reserve block 0 for the superblock (written in `finish()`).
        let zero_block = [0_u8; EROFS_BLKSIZE];
        file.write_all(&zero_block)?;
        Ok(Self {
            file,
            next_data_blk: 1,
            root: Node::new_dir(0o755, 0, 0, 0),
            regulars: Vec::new(),
            preserve_lower_whiteouts,
            layer_index_in_group: 0,
            written_in_current_layer: BTreeSet::new(),
            tar_budget: TarImageBudget::default(),
            total_uncompressed_bytes: 0,
            max_layer_uncompressed_bytes,
            max_image_uncompressed_bytes,
            max_image_entries,
        })
    }

    /// Stream-verify a single compressed OCI layer and merge it into this EROFS
    /// builder. May be called once (single-layer EROFS) or multiple times in
    /// bottom-to-top order (flattened upper-layer group).
    pub fn apply_verified_layer_reader<R: Read>(
        &mut self,
        reader: R,
        expected_compressed_size: u64,
        expected_compressed_sha256: Sha256Value,
        expected_diff_id: Sha256Value,
        encoding: LayerEncoding,
    ) -> Result<u64, ErofsBuildError> {
        let remaining_image = self
            .max_image_uncompressed_bytes
            .checked_sub(self.total_uncompressed_bytes)
            .ok_or(ErofsBuildError::ImageExpansionLimit)?;
        let output_limit = self.max_layer_uncompressed_bytes.min(remaining_image);
        let image_is_tighter = remaining_image <= self.max_layer_uncompressed_bytes;
        if output_limit == 0 {
            return Err(ErofsBuildError::ImageExpansionLimit);
        }

        self.written_in_current_layer.clear();
        let buffered = BufReader::with_capacity(EROFS_READ_BUFFER_BYTES, reader);
        let mut range = CompressedHashingReader::new(buffered.take(expected_compressed_size));
        let mut budget = std::mem::take(&mut self.tar_budget);
        let max_entries = self.max_image_entries;
        let streamed = match encoding {
            LayerEncoding::Tar => {
                stream_tar(&mut range, output_limit, max_entries, &mut budget, self)
            }
            LayerEncoding::Gzip => {
                let mut decoder = MultiGzDecoder::new(range);
                let res = stream_tar(&mut decoder, output_limit, max_entries, &mut budget, self);
                range = decoder.into_inner();
                res
            }
            LayerEncoding::Zstd => {
                let mut decoder = MultiZstdDecoder::new(range);
                let res = stream_tar(&mut decoder, output_limit, max_entries, &mut budget, self);
                range = decoder.into_inner();
                res
            }
        };
        self.tar_budget = budget;

        let (actual_compressed_sha, remaining_limit) = range.drain_and_finalize()?;
        if remaining_limit != 0 {
            return Err(ErofsBuildError::TruncatedLayer);
        }
        if actual_compressed_sha != expected_compressed_sha256 {
            return Err(ErofsBuildError::CompressedDigestMismatch);
        }
        let streamed = match streamed {
            Ok(streamed) => streamed,
            Err(StreamError::Archive(ArchiveError::ExpansionLimit)) if image_is_tighter => {
                return Err(ErofsBuildError::ImageExpansionLimit);
            }
            Err(StreamError::Archive(ArchiveError::ExpansionLimit)) => {
                return Err(ErofsBuildError::LayerExpansionLimit);
            }
            Err(StreamError::ImageEntryCap) => return Err(ErofsBuildError::ImageEntryLimit),
            Err(StreamError::Archive(err)) => {
                return Err(ErofsBuildError::Archive(err.to_string()));
            }
            Err(StreamError::Consumer(err)) => return Err(err),
            Err(StreamError::EntryDataNotConsumed) => {
                return Err(ErofsBuildError::InvalidEntry(
                    "tar entry payload was not fully consumed",
                ));
            }
        };
        if streamed.digest != expected_diff_id {
            return Err(ErofsBuildError::LayerDiffIdMismatch);
        }
        if self.tar_budget.entries() > self.max_image_entries {
            return Err(ErofsBuildError::ImageEntryLimit);
        }
        let new_total = self
            .total_uncompressed_bytes
            .checked_add(streamed.bytes)
            .filter(|total| *total <= self.max_image_uncompressed_bytes)
            .ok_or(ErofsBuildError::ImageExpansionLimit)?;
        self.total_uncompressed_bytes = new_total;
        self.layer_index_in_group += 1;
        Ok(streamed.bytes)
    }

    /// Finalize the EROFS v1 image: write symlink data blocks, directory data
    /// blocks, the metadata inode/xattr table, and the superblock in block 0.
    /// Returns the total byte length of the finished `.erofs` file (always a
    /// positive multiple of 4096).
    pub fn finish(mut self) -> Result<u64, ErofsBuildError> {
        // 1. Write symlink targets as plain data blocks (if any).
        write_symlink_blocks(&mut self.root, &mut self.file, &mut self.next_data_blk)?;

        // 2. Assign unique inode numbers and calculate metadata slot offsets
        //    (nids) for every node and every referenced regular file.
        let mut next_ino: u32 = 1;
        let mut meta_cursor: usize = 0;

        // Track which regular-file indices are actually still referenced in
        // the final tree (an upper layer in a flattened group may have deleted
        // or overwritten a file from an earlier layer in the same group).
        for reg in &mut self.regulars {
            reg.nlink = 0;
            reg.nid = 0;
            reg.ino = 0;
        }
        count_regular_links(&self.root, &mut self.regulars);

        // Root inode goes first at meta_cursor = 0 so `root_nid = 0`.
        assign_nids(
            &mut self.root,
            &mut self.regulars,
            &mut next_ino,
            &mut meta_cursor,
        )?;
        let total_inos = u64::from(next_ino - 1);

        // 3. Now that every node has its final `nid`, write directory data
        //    blocks starting at `self.next_data_blk`.
        let root_nid = self.root.nid;
        write_dir_blocks(
            &mut self.root,
            root_nid,
            &mut self.file,
            &mut self.next_data_blk,
        )?;

        // 4. Write the metadata area starting at `meta_blkaddr = self.next_data_blk`.
        let meta_blkaddr = self.next_data_blk;
        let meta_bytes_padded = meta_cursor
            .next_multiple_of(EROFS_BLKSIZE)
            .max(EROFS_BLKSIZE);
        let mut meta_buf = vec![0_u8; meta_bytes_padded];
        let mut emitted_regulars = vec![false; self.regulars.len()];
        emit_inodes(
            &self.root,
            &self.regulars,
            &mut emitted_regulars,
            &mut meta_buf,
        )?;
        self.file.write_all(&meta_buf)?;
        let meta_blocks = u32::try_from(meta_bytes_padded / EROFS_BLKSIZE)
            .map_err(|_| ErofsBuildError::ImageTooLarge)?;
        let total_blocks = meta_blkaddr
            .checked_add(meta_blocks)
            .ok_or(ErofsBuildError::ImageTooLarge)?;

        // 5. Flush buffered data blocks to guest page cache and write the
        //    128-byte EROFS v1 superblock at offset 1024 in block 0.
        //    Skip `sync_all()` because `.tmp-erofs-layer-*.erofs` is a
        //    disposable temporary file immediately streamed over vsock and
        //    unlinked; the host's `ErofsUploadReceiver` fsyncs the persisted
        //    cache blob.
        let mut file = self
            .file
            .into_inner()
            .map_err(|err| ErofsBuildError::Io(err.into_error()))?;
        let sb = encode_superblock(total_inos, total_blocks, meta_blkaddr, 0);
        file.seek(SeekFrom::Start(EROFS_SUPER_OFFSET))?;
        file.write_all(&sb)?;
        file.flush()?;

        let total_bytes = u64::from(total_blocks) * EROFS_BLOCK_SIZE;
        debug_assert_eq!(file.metadata()?.len(), total_bytes);
        Ok(total_bytes)
    }

    fn write_plain_data(&mut self, data: &mut dyn Read, size: u64) -> Result<u32, ErofsBuildError> {
        if size == 0 {
            return Ok(0);
        }
        let start_blk = self.next_data_blk;
        let mut remaining = size;
        let mut buf = [0_u8; COPY_BUFFER_BYTES];
        while remaining > 0 {
            let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let read = data.read(&mut buf[..to_read])?;
            if read == 0 {
                return Err(ErofsBuildError::InvalidEntry(
                    "unexpected EOF while copying regular file payload",
                ));
            }
            self.file.write_all(&buf[..read])?;
            remaining -= read as u64;
        }
        let rem = usize::try_from(size % EROFS_BLOCK_SIZE).unwrap_or(0);
        if rem != 0 {
            let pad = EROFS_BLKSIZE - rem;
            let zeros = [0_u8; EROFS_BLKSIZE];
            self.file.write_all(&zeros[..pad])?;
        }
        let blocks_used = u32::try_from(size.div_ceil(EROFS_BLOCK_SIZE))
            .map_err(|_| ErofsBuildError::ImageTooLarge)?;
        self.next_data_blk = start_blk
            .checked_add(blocks_used)
            .ok_or(ErofsBuildError::ImageTooLarge)?;
        Ok(start_blk)
    }
}

impl StreamingEntryConsumer for ErofsLayerBuilder {
    type Error = ErofsBuildError;

    fn consume_entry(
        &mut self,
        entry: &AdmittedEntry,
        data: &mut dyn Read,
    ) -> Result<(), Self::Error> {
        let path = entry.path();
        let mtime = u64::try_from(entry.mtime().max(0)).unwrap_or(0);
        let mode_bits = u16::try_from(entry.mode() & 0o7777).unwrap_or(0o755);

        if path.is_empty() {
            if matches!(entry.kind(), AdmittedKind::Directory) {
                // Keep the EROFS layer root at `0755 root:root` to match
                // `OCI_LOWER_ROOT_MODE` enforced by the Phase-2 guest.
                self.root.mtime = mtime;
            }
            return Ok(());
        }

        let components = split_path(path)?;
        let (leaf_name, parent_components) = components
            .split_last()
            .ok_or(ErofsBuildError::InvalidEntry("empty path"))?;

        let mut xattrs = Vec::new();
        if let Some(cap) = entry.security_capability() {
            xattrs.push(Xattr {
                name_index: EROFS_XATTR_INDEX_SECURITY,
                name_suffix: b"capability".to_vec(),
                value: cap.to_vec(),
            });
        }

        match entry.kind() {
            AdmittedKind::Directory => {
                let parent = ensure_parent_dirs(&mut self.root, parent_components)?;
                let children = dir_children_mut(parent)?;
                match children.get_mut(*leaf_name) {
                    Some(existing) if matches!(existing.kind, NodeKind::Dir { .. }) => {
                        existing.mode = S_IFDIR | mode_bits;
                        existing.uid = entry.uid();
                        existing.gid = entry.gid();
                        existing.mtime = mtime;
                    }
                    _ => {
                        let mut dir = Node::new_dir(mode_bits, entry.uid(), entry.gid(), mtime);
                        dir.xattrs = xattrs;
                        children.insert((*leaf_name).to_vec(), dir);
                    }
                }
            }
            AdmittedKind::Regular => {
                let blkaddr = self.write_plain_data(data, entry.size())?;
                let reg_idx = self.regulars.len();
                self.regulars.push(RegularData {
                    blkaddr,
                    size: entry.size(),
                    mode: S_IFREG | mode_bits,
                    uid: entry.uid(),
                    gid: entry.gid(),
                    mtime,
                    xattrs,
                    nlink: 0,
                    nid: 0,
                    ino: 0,
                });
                let parent = ensure_parent_dirs(&mut self.root, parent_components)?;
                let children = dir_children_mut(parent)?;
                children.insert(
                    (*leaf_name).to_vec(),
                    Node {
                        mode: S_IFREG | mode_bits,
                        uid: entry.uid(),
                        gid: entry.gid(),
                        mtime,
                        xattrs: Vec::new(),
                        kind: NodeKind::Regular(reg_idx),
                        nid: 0,
                        ino: 0,
                        dir_blkaddr: 0,
                        dir_size: 0,
                    },
                );
            }
            AdmittedKind::Symlink(target) => {
                let parent = ensure_parent_dirs(&mut self.root, parent_components)?;
                let children = dir_children_mut(parent)?;
                children.insert(
                    (*leaf_name).to_vec(),
                    Node {
                        mode: S_IFLNK | 0o777,
                        uid: entry.uid(),
                        gid: entry.gid(),
                        mtime,
                        xattrs,
                        kind: NodeKind::Symlink {
                            target: target.clone(),
                            blkaddr: 0,
                        },
                        nid: 0,
                        ino: 0,
                        dir_blkaddr: 0,
                        dir_size: 0,
                    },
                );
            }
            AdmittedKind::Hardlink(target_path) => {
                let target_components = split_path(target_path)?;
                let target_node = lookup_node(&self.root, &target_components)
                    .ok_or(ErofsBuildError::CrossLayerHardlink)?;
                let reg_idx = match target_node.kind {
                    NodeKind::Regular(idx) => idx,
                    _ => return Err(ErofsBuildError::CrossLayerHardlink),
                };
                let reg = &self.regulars[reg_idx];
                let node = Node {
                    mode: reg.mode,
                    uid: reg.uid,
                    gid: reg.gid,
                    mtime: reg.mtime,
                    xattrs: Vec::new(),
                    kind: NodeKind::Regular(reg_idx),
                    nid: 0,
                    ino: 0,
                    dir_blkaddr: 0,
                    dir_size: 0,
                };
                let parent = ensure_parent_dirs(&mut self.root, parent_components)?;
                let children = dir_children_mut(parent)?;
                children.insert((*leaf_name).to_vec(), node);
            }
            AdmittedKind::Whiteout(_) => {
                // Whiteouts are delivered via `consume_whiteout`.
            }
        }
        self.written_in_current_layer.insert(path.to_vec());
        Ok(())
    }

    fn consume_whiteout(
        &mut self,
        whiteout: &Whiteout,
        written_paths: &BTreeSet<Vec<u8>>,
    ) -> Result<(), Self::Error> {
        match whiteout {
            Whiteout::Remove(path) => {
                // If this exact path was already created by a regular entry in
                // the SAME layer, OCI specifies whiteouts run before same-layer
                // entries, so keep the newly written entry.
                if written_paths.contains(path) || self.written_in_current_layer.contains(path) {
                    return Ok(());
                }
                let components = split_path(path)?;
                let (leaf_name, parent_components) = components
                    .split_last()
                    .ok_or(ErofsBuildError::InvalidEntry("empty whiteout path"))?;
                let parent = ensure_parent_dirs(&mut self.root, parent_components)?;
                let children = dir_children_mut(parent)?;
                if self.preserve_lower_whiteouts {
                    children.insert((*leaf_name).to_vec(), Node::new_whiteout());
                } else {
                    children.remove(*leaf_name);
                }
            }
            Whiteout::Opaque(dir_path) => {
                let target_dir = if dir_path.is_empty() {
                    &mut self.root
                } else {
                    let components = split_path(dir_path)?;
                    ensure_parent_dirs(&mut self.root, &components)?
                };
                if let NodeKind::Dir { children, opaque } = &mut target_dir.kind {
                    // Remove only entries from earlier layers in this group;
                    // keep anything already written in the current layer.
                    let prefix = if dir_path.is_empty() {
                        Vec::new()
                    } else {
                        let mut p = dir_path.clone();
                        p.push(b'/');
                        p
                    };
                    children.retain(|name, _| {
                        let mut full = prefix.clone();
                        full.extend_from_slice(name);
                        written_paths.contains(&full)
                            || self.written_in_current_layer.contains(&full)
                    });
                    if self.preserve_lower_whiteouts {
                        *opaque = true;
                    }
                }
            }
        }
        Ok(())
    }
}

fn split_path(path: &[u8]) -> Result<Vec<&[u8]>, ErofsBuildError> {
    let mut parts = Vec::new();
    for part in path.split(|b| *b == b'/') {
        if part.is_empty() || part == b"." || part == b".." {
            return Err(ErofsBuildError::InvalidEntry("invalid path component"));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(ErofsBuildError::InvalidEntry("empty path"));
    }
    Ok(parts)
}

fn dir_children_mut(node: &mut Node) -> Result<&mut BTreeMap<Vec<u8>, Node>, ErofsBuildError> {
    match &mut node.kind {
        NodeKind::Dir { children, .. } => Ok(children),
        _ => Err(ErofsBuildError::InvalidEntry("parent is not a directory")),
    }
}

fn ensure_parent_dirs<'a>(
    root: &'a mut Node,
    components: &[&[u8]],
) -> Result<&'a mut Node, ErofsBuildError> {
    let mut current = root;
    for &comp in components {
        let children = dir_children_mut(current)?;
        let entry = children
            .entry(comp.to_vec())
            .or_insert_with(|| Node::new_dir(0o755, 0, 0, 0));
        if !matches!(entry.kind, NodeKind::Dir { .. }) {
            *entry = Node::new_dir(0o755, 0, 0, 0);
        }
        current = entry;
    }
    Ok(current)
}

fn lookup_node<'a>(root: &'a Node, components: &[&[u8]]) -> Option<&'a Node> {
    let mut current = root;
    for &comp in components {
        match &current.kind {
            NodeKind::Dir { children, .. } => {
                current = children.get(comp)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn count_regular_links(node: &Node, regulars: &mut [RegularData]) {
    match &node.kind {
        NodeKind::Regular(idx) => {
            regulars[*idx].nlink = regulars[*idx].nlink.saturating_add(1);
        }
        NodeKind::Dir { children, .. } => {
            for child in children.values() {
                count_regular_links(child, regulars);
            }
        }
        NodeKind::Symlink { .. } | NodeKind::Whiteout => {}
    }
}

fn write_symlink_blocks(
    node: &mut Node,
    file: &mut impl Write,
    next_data_blk: &mut u32,
) -> Result<(), ErofsBuildError> {
    match &mut node.kind {
        NodeKind::Symlink { target, blkaddr } => {
            if target.is_empty() {
                *blkaddr = 0;
            } else {
                let start = *next_data_blk;
                file.write_all(target)?;
                let rem = target.len() % EROFS_BLKSIZE;
                if rem != 0 {
                    let zeros = [0_u8; EROFS_BLKSIZE];
                    file.write_all(&zeros[..(EROFS_BLKSIZE - rem)])?;
                }
                let blocks = u32::try_from(target.len().div_ceil(EROFS_BLKSIZE))
                    .map_err(|_| ErofsBuildError::ImageTooLarge)?;
                *next_data_blk = start
                    .checked_add(blocks)
                    .ok_or(ErofsBuildError::ImageTooLarge)?;
                *blkaddr = start;
            }
        }
        NodeKind::Dir { children, .. } => {
            for child in children.values_mut() {
                write_symlink_blocks(child, file, next_data_blk)?;
            }
        }
        NodeKind::Regular(_) | NodeKind::Whiteout => {}
    }
    Ok(())
}

fn xattr_ibody_len(xattrs: &[Xattr]) -> usize {
    if xattrs.is_empty() {
        return 0;
    }
    let mut len = EROFS_XATTR_IBODY_HEADER_SIZE;
    for xa in xattrs {
        let entry_len = EROFS_XATTR_ENTRY_HEADER_SIZE + xa.name_suffix.len() + xa.value.len();
        len += entry_len.next_multiple_of(4);
    }
    len
}

fn xattr_icount(xattrs: &[Xattr]) -> Result<u16, ErofsBuildError> {
    if xattrs.is_empty() {
        return Ok(0);
    }
    let len = xattr_ibody_len(xattrs);
    let slots = 1 + (len - EROFS_XATTR_IBODY_HEADER_SIZE) / 4;
    u16::try_from(slots).map_err(|_| ErofsBuildError::InvalidEntry("xattr body too large"))
}

fn inode_meta_bytes(xattrs: &[Xattr]) -> usize {
    (EROFS_INODE_EXTENDED_SIZE + xattr_ibody_len(xattrs)).next_multiple_of(EROFS_ISLOT_SIZE)
}

fn dir_xattrs(node: &Node) -> Vec<Xattr> {
    let mut out = node.xattrs.clone();
    if let NodeKind::Dir { opaque: true, .. } = &node.kind {
        out.push(Xattr {
            name_index: EROFS_XATTR_INDEX_TRUSTED,
            name_suffix: b"overlay.opaque".to_vec(),
            value: b"y".to_vec(),
        });
    }
    out
}

fn assign_nids(
    node: &mut Node,
    regulars: &mut [RegularData],
    next_ino: &mut u32,
    meta_cursor: &mut usize,
) -> Result<(), ErofsBuildError> {
    match &mut node.kind {
        NodeKind::Regular(idx) => {
            let reg = &mut regulars[*idx];
            if reg.ino == 0 {
                reg.ino = *next_ino;
                *next_ino = next_ino
                    .checked_add(1)
                    .ok_or(ErofsBuildError::ImageTooLarge)?;
                reg.nid = u64::try_from(*meta_cursor / EROFS_ISLOT_SIZE)
                    .map_err(|_| ErofsBuildError::ImageTooLarge)?;
                *meta_cursor += inode_meta_bytes(&reg.xattrs);
            }
            node.ino = reg.ino;
            node.nid = reg.nid;
        }
        NodeKind::Dir { .. } => {
            node.ino = *next_ino;
            *next_ino = next_ino
                .checked_add(1)
                .ok_or(ErofsBuildError::ImageTooLarge)?;
            node.nid = u64::try_from(*meta_cursor / EROFS_ISLOT_SIZE)
                .map_err(|_| ErofsBuildError::ImageTooLarge)?;
            let xattrs = dir_xattrs(node);
            *meta_cursor += inode_meta_bytes(&xattrs);
            if let NodeKind::Dir { children, .. } = &mut node.kind {
                for child in children.values_mut() {
                    assign_nids(child, regulars, next_ino, meta_cursor)?;
                }
            }
        }
        NodeKind::Symlink { .. } | NodeKind::Whiteout => {
            node.ino = *next_ino;
            *next_ino = next_ino
                .checked_add(1)
                .ok_or(ErofsBuildError::ImageTooLarge)?;
            node.nid = u64::try_from(*meta_cursor / EROFS_ISLOT_SIZE)
                .map_err(|_| ErofsBuildError::ImageTooLarge)?;
            *meta_cursor += inode_meta_bytes(&node.xattrs);
        }
    }
    Ok(())
}

fn write_dir_blocks(
    node: &mut Node,
    parent_nid: u64,
    file: &mut impl Write,
    next_data_blk: &mut u32,
) -> Result<(), ErofsBuildError> {
    let self_nid = node.nid;
    let entries_data: Vec<(Vec<u8>, u64, u8)> = match &node.kind {
        NodeKind::Dir { children, .. } => {
            let mut entries = Vec::with_capacity(children.len() + 2);
            entries.push((b".".to_vec(), self_nid, EROFS_FT_DIR));
            entries.push((b"..".to_vec(), parent_nid, EROFS_FT_DIR));
            for (name, child) in children {
                entries.push((name.clone(), child.nid, child.file_type()));
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries
        }
        _ => return Ok(()),
    };

    let start_blk = *next_data_blk;
    let mut blocks_written: u32 = 0;
    let mut total_dir_size: u64 = 0;

    let mut idx = 0;
    while idx < entries_data.len() {
        let mut count = 0usize;
        let mut names_len = 0usize;
        while idx + count < entries_data.len() {
            let next_name_len = entries_data[idx + count].0.len();
            let candidate_size = (count + 1) * EROFS_DIRENT_SIZE + names_len + next_name_len;
            if candidate_size > EROFS_BLKSIZE {
                break;
            }
            count += 1;
            names_len += next_name_len;
        }
        if count == 0 {
            return Err(ErofsBuildError::InvalidEntry(
                "directory entry name exceeds EROFS block size",
            ));
        }

        let mut block = [0_u8; EROFS_BLKSIZE];
        let mut name_offset = count * EROFS_DIRENT_SIZE;
        for (slot, (name, nid, ftype)) in entries_data[idx..idx + count].iter().enumerate() {
            let base = slot * EROFS_DIRENT_SIZE;
            block[base..base + 8].copy_from_slice(&nid.to_le_bytes());
            let off_u16 = u16::try_from(name_offset)
                .map_err(|_| ErofsBuildError::InvalidEntry("dirent nameoff overflow"))?;
            block[base + 8..base + 10].copy_from_slice(&off_u16.to_le_bytes());
            block[base + 10] = *ftype;
            block[base + 11] = 0;
            block[name_offset..name_offset + name.len()].copy_from_slice(name);
            name_offset += name.len();
        }
        file.write_all(&block)?;
        blocks_written = blocks_written
            .checked_add(1)
            .ok_or(ErofsBuildError::ImageTooLarge)?;
        idx += count;
        if idx < entries_data.len() {
            total_dir_size += EROFS_BLOCK_SIZE;
        } else {
            total_dir_size += name_offset as u64;
        }
    }

    *next_data_blk = start_blk
        .checked_add(blocks_written)
        .ok_or(ErofsBuildError::ImageTooLarge)?;
    node.dir_blkaddr = start_blk;
    node.dir_size = total_dir_size;

    if let NodeKind::Dir { children, .. } = &mut node.kind {
        for child in children.values_mut() {
            write_dir_blocks(child, self_nid, file, next_data_blk)?;
        }
    }
    Ok(())
}

fn emit_inodes(
    node: &Node,
    regulars: &[RegularData],
    emitted_regulars: &mut [bool],
    meta_buf: &mut [u8],
) -> Result<(), ErofsBuildError> {
    match &node.kind {
        NodeKind::Regular(idx) => {
            if !emitted_regulars[*idx] {
                emitted_regulars[*idx] = true;
                let reg = &regulars[*idx];
                write_inode_extended(
                    meta_buf,
                    reg.nid,
                    reg.mode,
                    reg.size,
                    reg.blkaddr,
                    reg.ino,
                    reg.uid,
                    reg.gid,
                    reg.mtime,
                    reg.nlink.max(1),
                    &reg.xattrs,
                )?;
            }
        }
        NodeKind::Dir { children, .. } => {
            let subdir_count = children
                .values()
                .filter(|child| matches!(child.kind, NodeKind::Dir { .. }))
                .count();
            let nlink = u32::try_from(2 + subdir_count).unwrap_or(u32::MAX);
            let xattrs = dir_xattrs(node);
            write_inode_extended(
                meta_buf,
                node.nid,
                node.mode,
                node.dir_size,
                node.dir_blkaddr,
                node.ino,
                node.uid,
                node.gid,
                node.mtime,
                nlink,
                &xattrs,
            )?;
            for child in children.values() {
                emit_inodes(child, regulars, emitted_regulars, meta_buf)?;
            }
        }
        NodeKind::Symlink { target, blkaddr } => {
            write_inode_extended(
                meta_buf,
                node.nid,
                node.mode,
                target.len() as u64,
                *blkaddr,
                node.ino,
                node.uid,
                node.gid,
                node.mtime,
                1,
                &node.xattrs,
            )?;
        }
        NodeKind::Whiteout => {
            write_inode_extended(
                meta_buf,
                node.nid,
                node.mode,
                0,
                0, // rdev = makedev(0, 0)
                node.ino,
                0,
                0,
                0,
                1,
                &node.xattrs,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_inode_extended(
    meta_buf: &mut [u8],
    nid: u64,
    mode: u16,
    size: u64,
    raw_blkaddr_or_rdev: u32,
    ino: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
    nlink: u32,
    xattrs: &[Xattr],
) -> Result<(), ErofsBuildError> {
    let offset = usize::try_from(nid)
        .ok()
        .and_then(|n| n.checked_mul(EROFS_ISLOT_SIZE))
        .ok_or(ErofsBuildError::ImageTooLarge)?;
    let icount = xattr_icount(xattrs)?;
    let i_format: u16 = EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_PLAIN << 1);

    let slot = &mut meta_buf[offset..offset + EROFS_INODE_EXTENDED_SIZE];
    slot[0x00..0x02].copy_from_slice(&i_format.to_le_bytes());
    slot[0x02..0x04].copy_from_slice(&icount.to_le_bytes());
    slot[0x04..0x06].copy_from_slice(&mode.to_le_bytes());
    slot[0x06..0x08].copy_from_slice(&0_u16.to_le_bytes());
    slot[0x08..0x10].copy_from_slice(&size.to_le_bytes());
    slot[0x10..0x14].copy_from_slice(&raw_blkaddr_or_rdev.to_le_bytes());
    slot[0x14..0x18].copy_from_slice(&ino.to_le_bytes());
    slot[0x18..0x1c].copy_from_slice(&uid.to_le_bytes());
    slot[0x1c..0x20].copy_from_slice(&gid.to_le_bytes());
    slot[0x20..0x28].copy_from_slice(&mtime.to_le_bytes());
    slot[0x28..0x2c].copy_from_slice(&0_u32.to_le_bytes());
    slot[0x2c..0x30].copy_from_slice(&nlink.to_le_bytes());

    if !xattrs.is_empty() {
        let mut cursor = offset + EROFS_INODE_EXTENDED_SIZE;
        // `erofs_xattr_ibody_header`: 12 zero bytes (h_name_filter=0, h_shared_count=0).
        meta_buf[cursor..cursor + EROFS_XATTR_IBODY_HEADER_SIZE].fill(0);
        cursor += EROFS_XATTR_IBODY_HEADER_SIZE;
        for xa in xattrs {
            let name_len = u8::try_from(xa.name_suffix.len())
                .map_err(|_| ErofsBuildError::InvalidEntry("xattr name too long"))?;
            let val_len = u16::try_from(xa.value.len())
                .map_err(|_| ErofsBuildError::InvalidEntry("xattr value too long"))?;
            meta_buf[cursor] = name_len;
            meta_buf[cursor + 1] = xa.name_index;
            meta_buf[cursor + 2..cursor + 4].copy_from_slice(&val_len.to_le_bytes());
            let name_start = cursor + EROFS_XATTR_ENTRY_HEADER_SIZE;
            meta_buf[name_start..name_start + xa.name_suffix.len()]
                .copy_from_slice(&xa.name_suffix);
            let val_start = name_start + xa.name_suffix.len();
            meta_buf[val_start..val_start + xa.value.len()].copy_from_slice(&xa.value);
            let entry_len = EROFS_XATTR_ENTRY_HEADER_SIZE + xa.name_suffix.len() + xa.value.len();
            cursor += entry_len.next_multiple_of(4);
        }
    }
    Ok(())
}

fn encode_superblock(
    inos: u64,
    blocks: u32,
    meta_blkaddr: u32,
    root_nid: u16,
) -> [u8; EROFS_SUPER_SIZE] {
    let mut sb = [0_u8; EROFS_SUPER_SIZE];
    sb[0x00..0x04].copy_from_slice(&EROFS_SUPER_MAGIC_V1.to_le_bytes());
    // checksum = 0, feature_compat = 0 (no SB_CHKSUM required)
    sb[0x0c] = EROFS_BLKSZBITS;
    sb[0x0d] = 0; // sb_extslots
    sb[0x0e..0x10].copy_from_slice(&root_nid.to_le_bytes());
    sb[0x10..0x18].copy_from_slice(&inos.to_le_bytes());
    sb[0x24..0x28].copy_from_slice(&blocks.to_le_bytes());
    sb[0x28..0x2c].copy_from_slice(&meta_blkaddr.to_le_bytes());
    // xattr_blkaddr = 0, feature_incompat = 0
    sb
}

struct CompressedHashingReader<R> {
    inner: io::Take<R>,
    digest: Sha256,
}

impl<R: Read> CompressedHashingReader<R> {
    fn new(inner: io::Take<R>) -> Self {
        Self {
            inner,
            digest: Sha256::new(),
        }
    }

    fn drain_and_finalize(mut self) -> io::Result<(Sha256Value, u64)> {
        let mut buf = [0_u8; 64 * 1024];
        while self.inner.limit() > 0 {
            let read = self.inner.read(&mut buf)?;
            if read == 0 {
                break;
            }
            self.digest.update(&buf[..read]);
        }
        let remaining = self.inner.limit();
        Ok((
            Sha256Value::from_bytes(self.digest.finalize().into()),
            remaining,
        ))
    }
}

impl<R: Read> Read for CompressedHashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.digest.update(&buf[..read]);
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::process::Command;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    fn make_tar_layer(
        build: impl FnOnce(&mut tar::Builder<Vec<u8>>),
    ) -> (Vec<u8>, Sha256Value, Vec<u8>, Sha256Value) {
        let mut builder = tar::Builder::new(Vec::new());
        build(&mut builder);
        let tar_bytes = builder.into_inner().unwrap();
        let diff_id = Sha256Value::calculate(&tar_bytes);
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&tar_bytes).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let comp_sha = Sha256Value::calculate(&gz_bytes);
        (gz_bytes, comp_sha, tar_bytes, diff_id)
    }

    fn append_file(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8], mode: u32) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(1_700_000_000);
        header.set_cksum();
        builder.append_data(&mut header, path, data).unwrap();
    }

    fn append_symlink(builder: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(1_700_000_000);
        header.set_cksum();
        builder.append_link(&mut header, path, target).unwrap();
    }

    fn append_hardlink(builder: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(1_700_000_000);
        header.set_cksum();
        builder.append_link(&mut header, path, target).unwrap();
    }

    fn append_dir(builder: &mut tar::Builder<Vec<u8>>, path: &str, mode: u32) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(1_700_000_000);
        header.set_cksum();
        builder.append_data(&mut header, path, &[][..]).unwrap();
    }

    #[test]
    fn builds_valid_erofs_image_verified_by_fsck_erofs() {
        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("layer.erofs");

        let big_payload: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        let (gz, comp_sha, _, diff_id) = make_tar_layer(|b| {
            append_dir(b, "etc", 0o755);
            append_dir(b, "usr", 0o755);
            append_dir(b, "usr/bin", 0o755);
            append_dir(b, "var", 0o755);
            append_dir(b, "var/cache", 0o755);
            append_file(b, "etc/hello.txt", b"hello erofs\n", 0o644);
            append_file(b, "usr/bin/big.bin", &big_payload, 0o755);
            append_file(b, "empty.txt", b"", 0o644);
            append_symlink(b, "etc/hello.link", "hello.txt");
            append_hardlink(b, "etc/hello.hard", "etc/hello.txt");
            append_file(b, "etc/.wh.old.conf", b"", 0o644);
            append_file(b, "var/cache/.wh..wh..opq", b"", 0o644);
        });

        let mut builder =
            ErofsLayerBuilder::create(&out_path, true, 64 * 1024 * 1024, 64 * 1024 * 1024, 10_000)
                .unwrap();
        builder
            .apply_verified_layer_reader(
                Cursor::new(&gz),
                gz.len() as u64,
                comp_sha,
                diff_id,
                LayerEncoding::Gzip,
            )
            .unwrap();
        let total_bytes = builder.finish().unwrap();
        assert!(total_bytes >= EROFS_BLOCK_SIZE * 2);
        assert_eq!(total_bytes % EROFS_BLOCK_SIZE, 0);

        // Verify EROFS superblock magic at offset 1024.
        let bytes = std::fs::read(&out_path).unwrap();
        assert_eq!(
            u32::from_le_bytes(bytes[1024..1028].try_into().unwrap()),
            EROFS_SUPER_MAGIC_V1
        );

        // If `fsck.erofs` is installed on the host, prove 100% compatibility
        // with erofs-utils by validating and extracting the generated image.
        if let Ok(status) = Command::new("fsck.erofs").arg(&out_path).status() {
            assert!(
                status.success(),
                "fsck.erofs rejected generated .erofs image"
            );

            let extracted = dir.path().join("extracted");
            let extract_status = Command::new("fsck.erofs")
                .arg(format!("--extract={}", extracted.display()))
                .arg(&out_path)
                .status()
                .unwrap();
            assert!(extract_status.success(), "fsck.erofs --extract failed");
            assert_eq!(
                std::fs::read(extracted.join("etc/hello.txt")).unwrap(),
                b"hello erofs\n"
            );
            assert_eq!(
                std::fs::read(extracted.join("etc/hello.hard")).unwrap(),
                b"hello erofs\n"
            );
            assert_eq!(
                std::fs::read(extracted.join("usr/bin/big.bin")).unwrap(),
                big_payload
            );
            assert_eq!(std::fs::read(extracted.join("empty.txt")).unwrap(), b"");
            assert_eq!(
                std::fs::read_link(extracted.join("etc/hello.link")).unwrap(),
                Path::new("hello.txt")
            );
        }
    }

    #[test]
    fn flattens_multiple_upper_layers_and_resolves_intra_group_whiteouts() {
        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("flat.erofs");

        let (gz1, sha1, _, diff1) = make_tar_layer(|b| {
            append_file(b, "app/a.txt", b"v1", 0o644);
            append_file(b, "app/delete_me.txt", b"gone", 0o644);
        });
        let (gz2, sha2, _, diff2) = make_tar_layer(|b| {
            append_file(b, "app/a.txt", b"v2", 0o644);
            append_file(b, "app/.wh.delete_me.txt", b"", 0o644);
            append_file(b, "app/b.txt", b"new", 0o644);
        });

        let mut builder =
            ErofsLayerBuilder::create(&out_path, false, 64 * 1024 * 1024, 64 * 1024 * 1024, 10_000)
                .unwrap();
        builder
            .apply_verified_layer_reader(
                Cursor::new(&gz1),
                gz1.len() as u64,
                sha1,
                diff1,
                LayerEncoding::Gzip,
            )
            .unwrap();
        builder
            .apply_verified_layer_reader(
                Cursor::new(&gz2),
                gz2.len() as u64,
                sha2,
                diff2,
                LayerEncoding::Gzip,
            )
            .unwrap();
        builder.finish().unwrap();

        if Command::new("fsck.erofs").arg("--version").output().is_ok() {
            let extracted = dir.path().join("flat-out");
            let status = Command::new("fsck.erofs")
                .arg(format!("--extract={}", extracted.display()))
                .arg(&out_path)
                .status()
                .unwrap();
            assert!(status.success());
            assert_eq!(std::fs::read(extracted.join("app/a.txt")).unwrap(), b"v2");
            assert_eq!(std::fs::read(extracted.join("app/b.txt")).unwrap(), b"new");
            assert!(!extracted.join("app/delete_me.txt").exists());
        }
    }
}
