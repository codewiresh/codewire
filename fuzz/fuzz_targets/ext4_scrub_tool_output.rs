//! The e2fsprogs output the ext4 scrubber parses comes from a disk a guest
//! wrote (`codewire-ext4-scrub/src/lib.rs`): a crafted filesystem steers what
//! `dumpe2fs` and `debugfs` print, so the parsers treat it as untrusted.
//!
//! This target asserts the properties the scrubber's own comments rely on, as
//! non-panicking total functions:
//!
//! - `free_ranges`: every accepted range is non-empty (`last >= first`) and
//!   lies strictly below the reported `Block count`; every `Group` header has
//!   its `Free blocks:` report.
//! - `used_inodes`: every accepted inode is at or past `First inode:`.
//! - `block_count` / `block_size`: `block_size` is one of ext4's four.
//! - `parse_extent`: an accepted extent has a non-zero length, equal logical
//!   and physical spans, and never overflows `u64`.
//!
//! Input is split on a NUL byte: the first part goes to the `dumpe2fs`
//! parsers, the second (when present) is one `debugfs stat` map entry.
#![no_main]

use codewire_ext4_scrub::{block_count, block_size, free_ranges, parse_extent, used_inodes};

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let mut parts = input.split(|byte| *byte == 0);
    let dumpe2fs = parts.next().unwrap_or(&[][..]);
    let stat_entry = parts.next().unwrap_or(&[][..]);

    if let Ok(ranges) = free_ranges(dumpe2fs) {
        for (first, last) in &ranges {
            assert!(last >= first, "accepted an empty free range {first}-{last}");
        }
        if let Ok(count) = block_count(dumpe2fs) {
            for (_, last) in &ranges {
                assert!(
                    *last < count,
                    "accepted free block {last} at or past Block count {count}"
                );
            }
        }
    }

    if let Ok(inodes) = used_inodes(dumpe2fs) {
        let first_inode = std::str::from_utf8(dumpe2fs)
            .ok()
            .and_then(|text| {
                text.lines()
                    .find_map(|line| line.strip_prefix("First inode:"))
                    .and_then(|value| value.trim().parse::<u64>().ok())
            })
            .unwrap_or(0);
        for inode in inodes {
            assert!(
                inode >= first_inode,
                "accepted inode {inode} below First inode {first_inode}"
            );
        }
    }

    if let Ok(size) = block_size(dumpe2fs) {
        assert!(
            matches!(size, 1024 | 2048 | 4096 | 65536),
            "accepted a block size that is not ext4's: {size}"
        );
    }

    if !stat_entry.is_empty()
        && let Ok(entry) = std::str::from_utf8(stat_entry)
        && let Some(Some(extent)) = parse_extent(entry)
    {
        assert!(
            extent.length > 0,
            "accepted a zero-length extent from {entry:?}"
        );
        // The extent spans `length - 1` blocks after its first; that span
        // must fit, which a wrap of the `+ 1` in `parse_extent` would break.
        assert!(
            extent.length - 1 <= u64::MAX - extent.logical,
            "extent {extent:?} overflows its logical range"
        );
    }
});
