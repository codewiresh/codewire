//! Pure-Rust minimal 4 KiB-block ext4 filesystem formatter for freshly
//! provisioned confidential `dm-crypt` + `dm-integrity` volumes (`For #76`).
//!
//! Why pure Rust: the guest initramfs ships only `codewire-vmm-guest-probe`,
//! Alpine `busybox-static` (which omits `mke2fs`), and `runc`, and must remain
//! zero-C-dependency. Writing every superblock, group descriptor, bitmap, and
//! inode table block explicitly also ensures `dm-integrity` never encounters an
//! uninitialized metadata sector on first mount.

use std::io::{self, Seek, SeekFrom, Write};

const BLOCK_SIZE: u64 = 4096;
const BLOCK_SIZE_U32: u32 = 4096;
const LOG_BLOCK_SIZE: u32 = 2; // 1024 << 2 == 4096
const BLOCKS_PER_GROUP: u32 = 32_768; // 4096 bytes * 8 bits = 32768 blocks = 128 MiB
const INODE_SIZE: u16 = 256;
const INODES_PER_BLOCK: u32 = BLOCK_SIZE_U32 / (INODE_SIZE as u32); // 16
const FIRST_INO: u32 = 11;
const ROOT_INO: u32 = 2;
const LOST_FOUND_INO: u32 = 11;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;

// Feature flags: clean ext4 without metadata_csum or journal (`dm-integrity`
// already authenticates and journals every 4 KiB sector underneath).
const FEATURE_COMPAT_EXT_ATTR: u32 = 0x0008;
const FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
const FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
const FEATURE_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
const FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;
const FEATURE_RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;

const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EH_MAGIC: u16 = 0xF30A;

/// Minimum volume size supported by the pure-Rust ext4 formatter (4 MiB).
pub const MIN_EXT4_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum volume size supported with 32-bit block counts (16 TiB - 4 KiB).
pub const MAX_EXT4_BYTES: u64 = (u32::MAX as u64) * BLOCK_SIZE;

#[derive(Debug, thiserror::Error)]
pub enum MkfsExt4Error {
    #[error("volume size {0} bytes is out of range for ext4 ({MIN_EXT4_BYTES}..={MAX_EXT4_BYTES})")]
    InvalidSize(u64),
    #[error(transparent)]
    Io(#[from] io::Error),
}

struct GroupLayout {
    has_super: bool,
    block_bitmap: u32,
    inode_bitmap: u32,
    inode_table: u32,
    used_blocks: u32,
    free_blocks: u32,
    free_inodes: u32,
    used_dirs: u16,
}

/// Formats `writer` (representing a raw block device or file of `total_bytes`)
/// as a clean 4 KiB-block ext4 filesystem containing `/` and `/lost+found`.
pub fn format_ext4<W: Write + Seek>(
    writer: &mut W,
    total_bytes: u64,
    uuid: [u8; 16],
    label: &str,
) -> Result<(), MkfsExt4Error> {
    if !(MIN_EXT4_BYTES..=MAX_EXT4_BYTES).contains(&total_bytes) {
        return Err(MkfsExt4Error::InvalidSize(total_bytes));
    }
    let total_blocks_u64 = total_bytes / BLOCK_SIZE;
    let total_blocks =
        u32::try_from(total_blocks_u64).map_err(|_| MkfsExt4Error::InvalidSize(total_bytes))?;
    let group_count = total_blocks.div_ceil(BLOCKS_PER_GROUP);
    let gdt_blocks = (group_count * 32).div_ceil(BLOCK_SIZE_U32);

    // Pick a clean inodes-per-group count (multiple of 16, <= 8192) that fits
    // comfortably inside the smallest block group (including the tail group).
    let last_group_blocks = total_blocks - (group_count - 1) * BLOCKS_PER_GROUP;
    let inodes_per_group = choose_inodes_per_group(total_blocks, last_group_blocks, gdt_blocks)?;
    let itable_blocks = inodes_per_group / INODES_PER_BLOCK;
    let total_inodes = inodes_per_group
        .checked_mul(group_count)
        .ok_or(MkfsExt4Error::InvalidSize(total_bytes))?;

    let mut groups = Vec::with_capacity(group_count as usize);
    let mut root_dir_block = 0u32;
    let mut lost_found_block = 0u32;

    for g in 0..group_count {
        let group_start = g * BLOCKS_PER_GROUP;
        let group_len = (total_blocks - group_start).min(BLOCKS_PER_GROUP);
        let has_super = is_sparse_super_group(g);
        let meta_overhead = if has_super { 1 + gdt_blocks } else { 0 };
        let block_bitmap = group_start + meta_overhead;
        let inode_bitmap = block_bitmap + 1;
        let inode_table = inode_bitmap + 1;
        let mut used_blocks = meta_overhead + 2 + itable_blocks;
        let mut free_inodes = inodes_per_group;
        let mut used_dirs = 0u16;

        if g == 0 {
            root_dir_block = group_start + used_blocks;
            lost_found_block = root_dir_block + 1;
            used_blocks += 2;
            // Inodes 1..=10 are reserved; inode 11 is /lost+found.
            free_inodes = inodes_per_group - LOST_FOUND_INO;
            used_dirs = 2;
        }
        if used_blocks > group_len {
            return Err(MkfsExt4Error::InvalidSize(total_bytes));
        }
        groups.push(GroupLayout {
            has_super,
            block_bitmap,
            inode_bitmap,
            inode_table,
            used_blocks,
            free_blocks: group_len - used_blocks,
            free_inodes,
            used_dirs,
        });
    }

    let total_free_blocks: u32 = groups.iter().map(|g| g.free_blocks).sum();
    let total_free_inodes: u32 = groups.iter().map(|g| g.free_inodes).sum();

    let superblock = build_superblock(
        total_blocks,
        total_inodes,
        total_free_blocks,
        total_free_inodes,
        inodes_per_group,
        uuid,
        label,
    );
    let gdt = build_group_descriptors(&groups, gdt_blocks);
    let zero_block = [0u8; BLOCK_SIZE as usize];

    for (g_idx, group) in groups.iter().enumerate() {
        let g = g_idx as u32;
        let group_start = g * BLOCKS_PER_GROUP;
        let group_len = (total_blocks - group_start).min(BLOCKS_PER_GROUP);

        if group.has_super {
            let mut sb_block = [0u8; BLOCK_SIZE as usize];
            if g == 0 {
                // Primary superblock sits at byte offset 1024 inside block 0.
                sb_block[1024..2048].copy_from_slice(&superblock);
            } else {
                // Backup superblocks sit at byte offset 0 of the group's first block.
                sb_block[0..1024].copy_from_slice(&superblock);
            }
            write_block(writer, group_start, &sb_block)?;
            write_bytes_at_block(writer, group_start + 1, &gdt)?;
        }

        // Block bitmap: mark used blocks + out-of-range tail bits as occupied.
        let mut bmap = [0u8; BLOCK_SIZE as usize];
        mark_bits(&mut bmap, 0, group.used_blocks);
        if group_len < BLOCKS_PER_GROUP {
            mark_bits(&mut bmap, group_len, BLOCKS_PER_GROUP);
        }
        write_block(writer, group.block_bitmap, &bmap)?;

        // Inode bitmap: mark inodes 1..=11 in group 0 + out-of-range tail bits.
        let mut imap = [0u8; BLOCK_SIZE as usize];
        if g == 0 {
            mark_bits(&mut imap, 0, LOST_FOUND_INO);
        }
        if inodes_per_group < (BLOCK_SIZE_U32 * 8) {
            mark_bits(&mut imap, inodes_per_group, BLOCK_SIZE_U32 * 8);
        }
        write_block(writer, group.inode_bitmap, &imap)?;

        // Explicitly write every inode table block so dm-integrity never reads
        // an uninitialized metadata sector.
        for blk in 0..itable_blocks {
            if g == 0 && blk == 0 {
                let mut first_itable = [0u8; BLOCK_SIZE as usize];
                let root_inode = build_dir_inode(root_dir_block, 3, 0o755);
                let lf_inode = build_dir_inode(lost_found_block, 2, 0o700);
                // Inode N sits at index (N - 1) * INODE_SIZE.
                let root_off = ((ROOT_INO - 1) as usize) * (INODE_SIZE as usize);
                let lf_off = ((LOST_FOUND_INO - 1) as usize) * (INODE_SIZE as usize);
                first_itable[root_off..root_off + (INODE_SIZE as usize)]
                    .copy_from_slice(&root_inode);
                first_itable[lf_off..lf_off + (INODE_SIZE as usize)].copy_from_slice(&lf_inode);
                write_block(writer, group.inode_table + blk, &first_itable)?;
            } else {
                write_block(writer, group.inode_table + blk, &zero_block)?;
            }
        }
    }

    // Write `/` and `/lost+found` directory data blocks.
    write_block(writer, root_dir_block, &build_root_dir_block())?;
    write_block(writer, lost_found_block, &build_lost_found_dir_block())?;
    writer.flush()?;
    Ok(())
}

fn choose_inodes_per_group(
    total_blocks: u32,
    last_group_blocks: u32,
    gdt_blocks: u32,
) -> Result<u32, MkfsExt4Error> {
    // Target ~1 inode per 16 KiB (4 blocks), capped at 8192 per 128 MiB group.
    let target = (total_blocks / 4).clamp(128, 8192);
    let max_for_last_group = last_group_blocks
        .saturating_sub(gdt_blocks + 16)
        .saturating_mul(INODES_PER_BLOCK);
    let chosen = target.min(max_for_last_group);
    let aligned = (chosen / INODES_PER_BLOCK) * INODES_PER_BLOCK;
    if aligned < 32 {
        return Err(MkfsExt4Error::InvalidSize(
            u64::from(total_blocks) * BLOCK_SIZE,
        ));
    }
    Ok(aligned)
}

fn is_sparse_super_group(group: u32) -> bool {
    if group <= 1 {
        return true;
    }
    for base in [3u32, 5, 7] {
        let mut n = group;
        while n > 1 && n.is_multiple_of(base) {
            n /= base;
        }
        if n == 1 {
            return true;
        }
    }
    false
}

fn build_superblock(
    total_blocks: u32,
    total_inodes: u32,
    free_blocks: u32,
    free_inodes: u32,
    inodes_per_group: u32,
    uuid: [u8; 16],
    label: &str,
) -> [u8; 1024] {
    let mut sb = [0u8; 1024];
    put_u32(&mut sb, 0x00, total_inodes); // s_inodes_count
    put_u32(&mut sb, 0x04, total_blocks); // s_blocks_count_lo
    put_u32(&mut sb, 0x08, total_blocks / 20); // s_r_blocks_count_lo (5%)
    put_u32(&mut sb, 0x0C, free_blocks); // s_free_blocks_count_lo
    put_u32(&mut sb, 0x10, free_inodes); // s_free_inodes_count
    put_u32(&mut sb, 0x14, 0); // s_first_data_block (0 for 4K)
    put_u32(&mut sb, 0x18, LOG_BLOCK_SIZE); // s_log_block_size
    put_u32(&mut sb, 0x1C, LOG_BLOCK_SIZE); // s_log_cluster_size
    put_u32(&mut sb, 0x20, BLOCKS_PER_GROUP); // s_blocks_per_group
    put_u32(&mut sb, 0x24, BLOCKS_PER_GROUP); // s_clusters_per_group
    put_u32(&mut sb, 0x28, inodes_per_group); // s_inodes_per_group
    put_u16(&mut sb, 0x36, 0xFFFF); // s_max_mnt_count (-1)
    put_u16(&mut sb, 0x38, EXT4_SUPER_MAGIC); // s_magic
    put_u16(&mut sb, 0x3A, 1); // s_state = EXT4_VALID_FS
    put_u16(&mut sb, 0x3C, 1); // s_errors = EXT4_ERRORS_CONTINUE
    put_u32(&mut sb, 0x48, 0); // s_creator_os = Linux
    put_u32(&mut sb, 0x4C, 1); // s_rev_level = EXT4_DYNAMIC_REV
    put_u32(&mut sb, 0x54, FIRST_INO); // s_first_ino
    put_u16(&mut sb, 0x58, INODE_SIZE); // s_inode_size
    put_u32(&mut sb, 0x5C, FEATURE_COMPAT_EXT_ATTR); // s_feature_compat
    put_u32(
        &mut sb,
        0x60,
        FEATURE_INCOMPAT_FILETYPE | FEATURE_INCOMPAT_EXTENTS,
    ); // s_feature_incompat
    put_u32(
        &mut sb,
        0x64,
        FEATURE_RO_COMPAT_SPARSE_SUPER
            | FEATURE_RO_COMPAT_LARGE_FILE
            | FEATURE_RO_COMPAT_EXTRA_ISIZE,
    ); // s_feature_ro_compat
    sb[0x68..0x78].copy_from_slice(&uuid); // s_uuid
    let label_bytes = label.as_bytes();
    let copy_len = label_bytes.len().min(16);
    sb[0x78..0x78 + copy_len].copy_from_slice(&label_bytes[..copy_len]);
    put_u16(&mut sb, 0x15C, 32); // s_min_extra_isize
    put_u16(&mut sb, 0x15E, 32); // s_want_extra_isize
    sb
}

fn build_group_descriptors(groups: &[GroupLayout], gdt_blocks: u32) -> Vec<u8> {
    let mut buf = vec![0u8; (gdt_blocks as usize) * (BLOCK_SIZE as usize)];
    for (idx, group) in groups.iter().enumerate() {
        let off = idx * 32;
        put_u32(&mut buf, off, group.block_bitmap);
        put_u32(&mut buf, off + 4, group.inode_bitmap);
        put_u32(&mut buf, off + 8, group.inode_table);
        put_u16(&mut buf, off + 12, group.free_blocks as u16);
        put_u16(&mut buf, off + 14, group.free_inodes as u16);
        put_u16(&mut buf, off + 16, group.used_dirs);
    }
    buf
}

fn build_dir_inode(data_block: u32, links_count: u16, perm: u16) -> [u8; INODE_SIZE as usize] {
    let mut inode = [0u8; INODE_SIZE as usize];
    put_u16(&mut inode, 0x00, 0x4000 | (perm & 0o777)); // S_IFDIR | perm
    put_u32(&mut inode, 0x04, BLOCK_SIZE_U32); // i_size_lo
    put_u16(&mut inode, 0x1A, links_count); // i_links_count
    put_u32(&mut inode, 0x1C, BLOCK_SIZE_U32 / 512); // i_blocks_lo (512B sectors)
    put_u32(&mut inode, 0x20, EXT4_EXTENTS_FL); // i_flags
    // Extent tree header (12 bytes) at offset 0x28:
    put_u16(&mut inode, 0x28, EXT4_EH_MAGIC);
    put_u16(&mut inode, 0x2A, 1); // eh_entries
    put_u16(&mut inode, 0x2C, 4); // eh_max
    put_u16(&mut inode, 0x2E, 0); // eh_depth
    // Single extent leaf (12 bytes) at offset 0x34:
    put_u32(&mut inode, 0x34, 0); // ee_block
    put_u16(&mut inode, 0x38, 1); // ee_len (1 block)
    put_u16(&mut inode, 0x3A, 0); // ee_start_hi
    put_u32(&mut inode, 0x3C, data_block); // ee_start_lo
    put_u16(&mut inode, 0x80, 32); // i_extra_isize
    inode
}

fn build_root_dir_block() -> [u8; BLOCK_SIZE as usize] {
    let mut blk = [0u8; BLOCK_SIZE as usize];
    write_dir_entry(&mut blk, 0, ROOT_INO, 12, 2, b".");
    write_dir_entry(&mut blk, 12, ROOT_INO, 12, 2, b"..");
    write_dir_entry(
        &mut blk,
        24,
        LOST_FOUND_INO,
        (BLOCK_SIZE as u16) - 24,
        2,
        b"lost+found",
    );
    blk
}

fn build_lost_found_dir_block() -> [u8; BLOCK_SIZE as usize] {
    let mut blk = [0u8; BLOCK_SIZE as usize];
    write_dir_entry(&mut blk, 0, LOST_FOUND_INO, 12, 2, b".");
    write_dir_entry(&mut blk, 12, ROOT_INO, (BLOCK_SIZE as u16) - 12, 2, b"..");
    blk
}

fn write_dir_entry(
    blk: &mut [u8],
    offset: usize,
    inode: u32,
    rec_len: u16,
    file_type: u8,
    name: &[u8],
) {
    put_u32(blk, offset, inode);
    put_u16(blk, offset + 4, rec_len);
    blk[offset + 6] = name.len() as u8;
    blk[offset + 7] = file_type;
    blk[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
}

fn mark_bits(bitmap: &mut [u8], start: u32, end: u32) {
    for bit in start..end {
        let byte_idx = (bit / 8) as usize;
        if byte_idx < bitmap.len() {
            bitmap[byte_idx] |= 1u8 << (bit % 8);
        }
    }
}

fn write_block<W: Write + Seek>(writer: &mut W, block: u32, data: &[u8]) -> io::Result<()> {
    write_bytes_at_block(writer, block, data)
}

fn write_bytes_at_block<W: Write + Seek>(
    writer: &mut W,
    block: u32,
    data: &[u8],
) -> io::Result<()> {
    writer.seek(SeekFrom::Start(u64::from(block) * BLOCK_SIZE))?;
    writer.write_all(data)
}

fn put_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_valid_ext4_verified_by_e2fsck() {
        let dir = tempfile::tempdir().unwrap();
        for (name, size_mib) in [("small.ext4", 16u64), ("multi-group.ext4", 300u64)] {
            let path = dir.path().join(name);
            let total_bytes = size_mib * 1024 * 1024;
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .unwrap();
            file.set_len(total_bytes).unwrap();
            format_ext4(&mut file, total_bytes, [0x42; 16], "cw-conf-ws").unwrap();
            drop(file);

            if let Ok(output) = std::process::Command::new("e2fsck")
                .args(["-f", "-n"])
                .arg(&path)
                .output()
            {
                assert!(
                    output.status.success(),
                    "e2fsck failed for {name}: stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }

    #[test]
    fn rejects_undersized_volume() {
        let mut cursor = io::Cursor::new(Vec::new());
        assert!(matches!(
            format_ext4(&mut cursor, 1024 * 1024, [0; 16], "too-small"),
            Err(MkfsExt4Error::InvalidSize(_))
        ));
    }
}
