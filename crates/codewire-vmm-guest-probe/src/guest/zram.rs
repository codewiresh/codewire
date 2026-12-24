//! Default in-RAM compressed swap (`/dev/zram0`) setup for guest PID 1.
//!
//! Configures a single `zram0` swap device sized to 50% of guest RAM (preferring
//! `lz4`, falling back to `zstd`) before the workspace container starts. All
//! swapped pages stay in guest RAM: zero host/LINSTOR disk I/O, zero secret
//! persistence onto persistent volumes or snapshots, and atomic inclusion in
//! VM checkpoints and SEV-SNP encrypted memory.
//!
//! Best-effort by design: on older guest kernels built without `CONFIG_ZRAM`,
//! `/sys/block/zram0` is absent and boot proceeds normally without error.

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};

const ZRAM_SYS_DIR: &str = "/sys/block/zram0";
const ZRAM_DEV_PATH: &str = "/dev/zram0";
const PROC_MEMINFO_PATH: &str = "/proc/meminfo";
const PROC_SWAPS_PATH: &str = "/proc/swaps";
const VM_PAGE_CLUSTER_PATH: &str = "/proc/sys/vm/page-cluster";

/// Minimum configured zram disksize (16 MiB). Smaller VMs skip default zram.
const MIN_ZRAM_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum swap header page size supported by Linux `union swap_header`.
const MIN_SWAP_PAGE_SIZE: usize = 4096;
/// Priority passed to `swapon(2)` so in-RAM zram is preferred over any manual
/// disk-backed swapfile.
const ZRAM_SWAP_PRIORITY: i32 = 100;
/// Linux `swapon(2)` flags (`<sys/swap.h>` / `include/linux/swap.h`).
const SWAP_FLAG_PREFER: libc::c_int = 0x8000;
const SWAP_FLAG_PRIO_MASK: libc::c_int = 0x7fff;
const SWAP_FLAG_PRIO_SHIFT: u32 = 0;

const SWAP_HEADER_VERSION: u32 = 1;
const SWAP_HEADER_MAGIC: &[u8; 10] = b"SWAPSPACE2";
const SWAP_HEADER_VOLUME_LABEL: &[u8; 16] = b"codewire-zram\0\0\0";

/// Preferred compression algorithms in priority order.
const PREFERRED_ALGORITHMS: &[&str] = &["lz4", "zstd"];

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ZramOutcome {
    Unavailable,
    AlreadyActive,
    AlreadyConfigured,
    SkippedTooSmall,
    Enabled {
        disksize_bytes: u64,
        algorithm: Option<String>,
    },
}

struct ZramPaths<'a> {
    sys_dir: &'a Path,
    dev_path: &'a Path,
    meminfo_path: &'a Path,
    swaps_path: &'a Path,
    page_cluster_path: &'a Path,
    page_size: usize,
}

/// Best-effort default zram swap activation during guest PID 1 boot.
pub(super) fn configure_default() {
    let paths = ZramPaths {
        sys_dir: Path::new(ZRAM_SYS_DIR),
        dev_path: Path::new(ZRAM_DEV_PATH),
        meminfo_path: Path::new(PROC_MEMINFO_PATH),
        swaps_path: Path::new(PROC_SWAPS_PATH),
        page_cluster_path: Path::new(VM_PAGE_CLUSTER_PATH),
        page_size: system_page_size(),
    };

    match configure_with(&paths, activate_swap) {
        Ok(ZramOutcome::Unavailable) => {
            eprintln!("codewire guest: zram0 not present in kernel; skipping compressed swap");
        }
        Ok(ZramOutcome::AlreadyActive | ZramOutcome::AlreadyConfigured) => {}
        Ok(ZramOutcome::SkippedTooSmall) => {
            eprintln!("codewire guest: guest RAM below zram threshold; skipping compressed swap");
        }
        Ok(ZramOutcome::Enabled {
            disksize_bytes,
            algorithm,
        }) => {
            let mib = disksize_bytes / (1024 * 1024);
            let alg = algorithm.as_deref().unwrap_or("kernel-default");
            eprintln!("codewire guest: enabled zram0 swap ({mib} MiB, {alg})");
        }
        Err(error) => {
            eprintln!("codewire guest: failed to configure zram0 swap (continuing): {error:#}");
        }
    }
}

fn configure_with<F>(paths: &ZramPaths<'_>, activate: F) -> Result<ZramOutcome>
where
    F: FnOnce(&Path, i32) -> Result<()>,
{
    let disksize_path = paths.sys_dir.join("disksize");
    if !disksize_path.exists() || !paths.dev_path.exists() {
        return Ok(ZramOutcome::Unavailable);
    }

    if let Ok(swaps) = fs::read_to_string(paths.swaps_path)
        && is_swap_active(&swaps, paths.dev_path)
    {
        return Ok(ZramOutcome::AlreadyActive);
    }

    let current_size = fs::read_to_string(&disksize_path)
        .context("read zram0 disksize")?
        .trim()
        .parse::<u64>()
        .unwrap_or(0);
    if current_size > 0 {
        return Ok(ZramOutcome::AlreadyConfigured);
    }

    let meminfo = fs::read_to_string(paths.meminfo_path).context("read /proc/meminfo")?;
    let mem_total_bytes =
        parse_mem_total_bytes(&meminfo).context("parse MemTotal from /proc/meminfo")?;
    let Some(disksize_bytes) = compute_zram_disksize(mem_total_bytes, paths.page_size) else {
        return Ok(ZramOutcome::SkippedTooSmall);
    };

    let comp_alg_path = paths.sys_dir.join("comp_algorithm");
    let chosen_algorithm = if let Ok(available) = fs::read_to_string(&comp_alg_path) {
        if let Some((alg, already_selected)) = select_comp_algorithm(&available) {
            if !already_selected {
                fs::write(&comp_alg_path, alg)
                    .with_context(|| format!("select zram0 compression algorithm {alg}"))?;
            }
            Some(alg.to_owned())
        } else {
            None
        }
    } else {
        None
    };

    fs::write(&disksize_path, disksize_bytes.to_string())
        .with_context(|| format!("set zram0 disksize to {disksize_bytes}"))?;

    write_swap_header(paths.dev_path, disksize_bytes, paths.page_size)
        .context("write Linux swap v1 header to zram0")?;

    activate(paths.dev_path, ZRAM_SWAP_PRIORITY).context("activate zram0 swap")?;

    // Page-cluster 0 disables multi-page swap readahead, which is unnecessary
    // for nanosecond-latency in-RAM zram. Failure is non-fatal (for example,
    // if sysctl is read-only).
    let _ = fs::write(paths.page_cluster_path, b"0\n");

    Ok(ZramOutcome::Enabled {
        disksize_bytes,
        algorithm: chosen_algorithm,
    })
}

fn system_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is always safe and returns a positive
    // page size on Linux.
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(raw)
        .ok()
        .filter(|&size| size >= MIN_SWAP_PAGE_SIZE)
        .unwrap_or(MIN_SWAP_PAGE_SIZE)
}

fn is_swap_active(proc_swaps: &str, dev_path: &Path) -> bool {
    let target = dev_path.to_string_lossy();
    proc_swaps
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .any(|entry| entry == target.as_ref())
}

fn parse_mem_total_bytes(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let kib = parts.next()?.parse::<u64>().ok()?;
        let unit = parts.next().unwrap_or("kB");
        return match unit {
            "kB" | "KB" => kib.checked_mul(1024),
            "B" => Some(kib),
            _ => None,
        };
    }
    None
}

fn compute_zram_disksize(mem_total_bytes: u64, page_size: usize) -> Option<u64> {
    let page_size = u64::try_from(page_size).ok()?;
    if page_size < MIN_SWAP_PAGE_SIZE as u64 {
        return None;
    }
    let half = mem_total_bytes / 2;
    let aligned = (half / page_size) * page_size;
    let min_bytes = MIN_ZRAM_BYTES.max(page_size.saturating_mul(10));
    if aligned < min_bytes {
        return None;
    }
    Some(aligned)
}

/// Picks the highest-priority supported compression algorithm from
/// `/sys/block/zram0/comp_algorithm` (formatted like `lzo-rle [lz4] zstd`).
/// Returns `(algorithm_name, already_active)`.
fn select_comp_algorithm(sysfs_value: &str) -> Option<(&'static str, bool)> {
    let mut available: Vec<(&str, bool)> = Vec::new();
    for token in sysfs_value.split_whitespace() {
        if let Some(active) = token.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            available.push((active, true));
        } else {
            available.push((token, false));
        }
    }
    for &preferred in PREFERRED_ALGORITHMS {
        if let Some(&(_, already_active)) = available.iter().find(|&&(name, _)| name == preferred) {
            return Some((preferred, already_active));
        }
    }
    None
}

/// Builds a Linux `union swap_header` v1 page for a swap area of
/// `disksize_bytes` bytes with `page_size`-byte pages.
fn build_swap_header(disksize_bytes: u64, page_size: usize) -> Result<Vec<u8>> {
    ensure!(
        page_size >= MIN_SWAP_PAGE_SIZE && page_size.is_power_of_two(),
        "unsupported swap page size {page_size}"
    );
    let page_size_u64 = u64::try_from(page_size).context("page size fits in u64")?;
    let total_pages = disksize_bytes / page_size_u64;
    ensure!(
        total_pages >= 10,
        "zram swap size {disksize_bytes} is smaller than 10 pages"
    );
    let last_page = u32::try_from(total_pages - 1).unwrap_or(u32::MAX);

    let mut page = vec![0u8; page_size];
    page[1024..1028].copy_from_slice(&SWAP_HEADER_VERSION.to_ne_bytes());
    page[1028..1032].copy_from_slice(&last_page.to_ne_bytes());
    // nr_badpages at 1032..1036 and sws_uuid at 1036..1052 remain zeroed.
    page[1052..1068].copy_from_slice(SWAP_HEADER_VOLUME_LABEL);
    page[page_size - SWAP_HEADER_MAGIC.len()..page_size].copy_from_slice(SWAP_HEADER_MAGIC);
    Ok(page)
}

fn write_swap_header(dev_path: &Path, disksize_bytes: u64, page_size: usize) -> Result<()> {
    let header = build_swap_header(disksize_bytes, page_size)?;
    let mut device = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dev_path)
        .with_context(|| format!("open {}", dev_path.display()))?;
    device
        .write_all(&header)
        .with_context(|| format!("write swap header to {}", dev_path.display()))?;
    device
        .flush()
        .with_context(|| format!("flush swap header to {}", dev_path.display()))?;
    Ok(())
}

fn activate_swap(dev_path: &Path, priority: i32) -> Result<()> {
    let c_path = CString::new(dev_path.as_os_str().as_bytes())
        .context("zram device path contains interior NUL")?;
    let flags = SWAP_FLAG_PREFER | ((priority << SWAP_FLAG_PRIO_SHIFT) & SWAP_FLAG_PRIO_MASK);
    // SAFETY: `c_path` is a valid NUL-terminated C string for the duration of
    // the `swapon(2)` syscall, which takes no other pointers.
    let rc = unsafe { libc::swapon(c_path.as_ptr(), flags) };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("swapon({})", dev_path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn parses_mem_total_and_computes_half_ram_aligned() {
        let meminfo = "MemTotal:        8150240 kB\nMemFree:         7000000 kB\n";
        let total = parse_mem_total_bytes(meminfo).expect("MemTotal parsed");
        assert_eq!(total, 8_150_240 * 1024);

        let disksize = compute_zram_disksize(total, 4096).expect("disksize computed");
        assert_eq!(disksize % 4096, 0);
        assert_eq!(disksize, (total / 2 / 4096) * 4096);

        // 16 KiB arm64 pages stay aligned too.
        let disksize_16k = compute_zram_disksize(total, 16384).expect("16k disksize computed");
        assert_eq!(disksize_16k % 16384, 0);

        // Tiny memory (< 32 MiB -> half < 16 MiB) is skipped.
        assert_eq!(compute_zram_disksize(16 * 1024 * 1024, 4096), None);
    }

    #[test]
    fn selects_lz4_over_zstd_and_detects_already_active() {
        assert_eq!(select_comp_algorithm("[lz4] zstd"), Some(("lz4", true)));
        assert_eq!(
            select_comp_algorithm("[lzo-rle] lz4 zstd"),
            Some(("lz4", false))
        );
        assert_eq!(select_comp_algorithm("lzo [zstd]"), Some(("zstd", true)));
        assert_eq!(
            select_comp_algorithm("[lzo-rle] zstd"),
            Some(("zstd", false))
        );
        assert_eq!(select_comp_algorithm("[lzo-rle] lzo"), None);
    }

    #[test]
    fn builds_valid_linux_swap_v1_header() {
        for page_size in [4096usize, 16384usize] {
            let disksize = 256 * 1024 * 1024;
            let header = build_swap_header(disksize, page_size).expect("header built");
            assert_eq!(header.len(), page_size);
            assert_eq!(
                u32::from_ne_bytes(header[1024..1028].try_into().unwrap()),
                1
            );
            let expected_last_page = u32::try_from(disksize / page_size as u64 - 1).unwrap();
            assert_eq!(
                u32::from_ne_bytes(header[1028..1032].try_into().unwrap()),
                expected_last_page
            );
            assert_eq!(
                u32::from_ne_bytes(header[1032..1036].try_into().unwrap()),
                0
            );
            assert_eq!(&header[1052..1068], b"codewire-zram\0\0\0");
            assert_eq!(&header[page_size - 10..page_size], b"SWAPSPACE2");
        }
    }

    #[test]
    fn configures_zram_end_to_end_and_skips_cleanly_when_absent_or_active() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sys_dir = dir.path().join("sys-zram0");
        let dev_path = dir.path().join("dev-zram0");
        let meminfo_path = dir.path().join("meminfo");
        let swaps_path = dir.path().join("swaps");
        let page_cluster_path = dir.path().join("page-cluster");

        let paths = ZramPaths {
            sys_dir: &sys_dir,
            dev_path: &dev_path,
            meminfo_path: &meminfo_path,
            swaps_path: &swaps_path,
            page_cluster_path: &page_cluster_path,
            page_size: 4096,
        };

        // Missing sysfs/dev -> Unavailable (older codewire6 kernel).
        assert_eq!(
            configure_with(&paths, |_, _| panic!("must not call swapon")).unwrap(),
            ZramOutcome::Unavailable
        );

        // Set up fake sysfs/dev/proc files.
        fs::create_dir_all(&sys_dir).unwrap();
        fs::write(sys_dir.join("disksize"), "0\n").unwrap();
        fs::write(sys_dir.join("comp_algorithm"), "[zstd] lz4\n").unwrap();
        fs::write(&dev_path, vec![0u8; 4096]).unwrap();
        fs::write(&meminfo_path, "MemTotal:        8388608 kB\n").unwrap();
        fs::write(&swaps_path, "Filename\tType\tSize\tUsed\tPriority\n").unwrap();
        fs::write(&page_cluster_path, "3\n").unwrap();

        let activated = Cell::new(false);
        let outcome = configure_with(&paths, |path, prio| {
            assert_eq!(path, dev_path);
            assert_eq!(prio, ZRAM_SWAP_PRIORITY);
            activated.set(true);
            Ok(())
        })
        .expect("zram configured");

        assert!(activated.get());
        let expected_size = 4 * 1024 * 1024 * 1024u64;
        assert_eq!(
            outcome,
            ZramOutcome::Enabled {
                disksize_bytes: expected_size,
                algorithm: Some("lz4".to_owned()),
            }
        );
        assert_eq!(
            fs::read_to_string(sys_dir.join("comp_algorithm")).unwrap(),
            "lz4"
        );
        assert_eq!(
            fs::read_to_string(sys_dir.join("disksize")).unwrap(),
            expected_size.to_string()
        );
        assert_eq!(fs::read_to_string(&page_cluster_path).unwrap(), "0\n");

        let written_dev = fs::read(&dev_path).unwrap();
        assert_eq!(&written_dev[4086..4096], b"SWAPSPACE2");

        // Re-running sees non-zero disksize -> AlreadyConfigured.
        assert_eq!(
            configure_with(&paths, |_, _| panic!("must not re-swapon")).unwrap(),
            ZramOutcome::AlreadyConfigured
        );

        // Active in /proc/swaps -> AlreadyActive.
        fs::write(
            &swaps_path,
            format!(
                "Filename\tType\tSize\tUsed\tPriority\n{}\tpartition\t4194300\t0\t100\n",
                dev_path.display()
            ),
        )
        .unwrap();
        assert_eq!(
            configure_with(&paths, |_, _| panic!("must not re-swapon")).unwrap(),
            ZramOutcome::AlreadyActive
        );
    }
}
