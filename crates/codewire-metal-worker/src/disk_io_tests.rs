use std::fs::{self, File};
use std::io::{self, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use super::*;
use crate::types::{LaunchMode, VmResources};
use crate::vmm::{CloudHypervisorArgs, DEFAULT_DISK_RATE_LIMITER_ARGS, VmmLaunchSpec};

fn write_sparse_disk(path: &Path, logical_len: u64) {
    let mut f = File::create(path).expect("create sparse disk");
    f.write_all(&[0xAA; 4096]).expect("write first block");
    f.seek(SeekFrom::Start(1024 * 1024)).expect("seek to 1 MiB");
    f.write_all(&[0x55; 4096]).expect("write second block");
    f.set_len(logical_len).expect("set logical length");
    f.sync_all().expect("sync sparse disk");
}

fn sample_cold_boot_spec(disk_path: PathBuf) -> VmmLaunchSpec {
    VmmLaunchSpec {
        vm_id: "sbx-disk-io".into(),
        vm_state_dir: PathBuf::from("/var/lib/cw-metal-worker/vms/sbx-disk-io"),
        uid_slot: crate::uid_pool::UidSlot {
            slot_index: 0,
            uid: 100_000,
            gid: 100_000,
        },
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ColdBoot,
        kernel_path: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
        disk_path,
        snapshot_dir: None,
        netns_path: None,
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

#[test]
fn reflink_unsupported_classifies_fallback_errnos_and_rejects_fatal_errors() {
    for errno in [
        libc::EOPNOTSUPP,
        libc::EXDEV,
        libc::EINVAL,
        libc::ENOTTY,
        libc::ENOSYS,
    ] {
        let err = io::Error::from_raw_os_error(errno);
        assert!(
            is_reflink_unsupported(&err),
            "errno {errno} should trigger sparse copy fallback"
        );
    }
    for errno in [libc::ENOSPC, libc::EACCES, libc::EIO] {
        let err = io::Error::from_raw_os_error(errno);
        assert!(
            !is_reflink_unsupported(&err),
            "fatal errno {errno} must not be swallowed as unsupported"
        );
    }
}

#[test]
fn copy_regular_reflink_or_sparse_preserves_bytes_permissions_and_sparse_holes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("src.raw");
    let dst = dir.path().join("dst.raw");
    let logical_len = 2 * 1024 * 1024;
    write_sparse_disk(&src, logical_len);

    let (copied_len, mode) =
        copy_regular_reflink_or_sparse(&src, &dst, 0o600, true).expect("clone sparse disk");
    assert_eq!(copied_len, logical_len);
    assert!(matches!(mode, CloneMode::Reflink | CloneMode::SparseCopy));

    let dst_meta = fs::metadata(&dst).expect("dst metadata");
    assert_eq!(dst_meta.len(), logical_len);
    assert_eq!(dst_meta.permissions().mode() & 0o777, 0o600);
    // Sparse holes must stay holes (allocated bytes well below 2 MiB logical size).
    let allocated_bytes = dst_meta.blocks() * 512;
    assert!(
        allocated_bytes < 512 * 1024,
        "expected sparse clone with < 512 KiB allocated, got {allocated_bytes} bytes (mode={})",
        mode.as_str()
    );
    assert_eq!(fs::read(&src).unwrap(), fs::read(&dst).unwrap());

    // Refuses overwriting an existing destination.
    let err = copy_regular_reflink_or_sparse(&src, &dst, 0o600, false).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

    // Refuses symlink sources.
    let sym = dir.path().join("sym.raw");
    std::os::unix::fs::symlink(&src, &sym).expect("symlink");
    let sym_dst = dir.path().join("sym-dst.raw");
    let err = copy_regular_reflink_or_sparse(&sym, &sym_dst, 0o600, false).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(!sym_dst.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn copy_regular_reflink_or_sparse_falls_back_cleanly_on_tmpfs_and_uses_ficlone_when_supported() {
    // /dev/shm is tmpfs on Linux, which does not support FICLONE (EOPNOTSUPP).
    if let Ok(shm_dir) = tempfile::tempdir_in("/dev/shm") {
        let src = shm_dir.path().join("src.raw");
        let dst = shm_dir.path().join("dst.raw");
        let logical_len = 2 * 1024 * 1024;
        write_sparse_disk(&src, logical_len);
        let (len, mode) =
            copy_regular_reflink_or_sparse(&src, &dst, 0o600, false).expect("tmpfs sparse copy");
        assert_eq!(len, logical_len);
        assert_eq!(mode, CloneMode::SparseCopy);
        assert_eq!(fs::metadata(&dst).unwrap().len(), logical_len);
        assert_eq!(fs::read(&src).unwrap(), fs::read(&dst).unwrap());
    }

    // Exercise a directory on the workspace filesystem (btrfs/XFS/ext4):
    // if FICLONE is supported on the host FS, verify Reflink mode succeeds.
    let workspace_tmp = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target");
    if workspace_tmp.is_dir()
        && let Ok(fs_dir) = tempfile::tempdir_in(&workspace_tmp)
    {
        let src = fs_dir.path().join("src.raw");
        let dst = fs_dir.path().join("dst.raw");
        let logical_len = 2 * 1024 * 1024;
        write_sparse_disk(&src, logical_len);
        let (len, mode) =
            copy_regular_reflink_or_sparse(&src, &dst, 0o600, true).expect("workspace clone");
        assert_eq!(len, logical_len);
        assert_eq!(fs::read(&src).unwrap(), fs::read(&dst).unwrap());
        // Independently verify whether raw FICLONE succeeds on this FS.
        let probe_dst = fs_dir.path().join("probe-dst.raw");
        let src_f = File::open(&src).unwrap();
        let probe_f = File::create(&probe_dst).unwrap();
        let ficlone_supported = try_ficlone(&src_f, &probe_f).is_ok();
        if ficlone_supported {
            assert_eq!(mode, CloneMode::Reflink);
        } else {
            assert_eq!(mode, CloneMode::SparseCopy);
        }
    }
}

#[test]
fn direct_io_enables_for_block_and_4k_aligned_files_and_disables_for_unaligned_empty_or_tmpfs() {
    // 1. Raw block device path always enables direct=on + io_uring + sparse.
    let block_path = Path::new("/dev/cw-vg/cw-vm-1");
    assert!(disk_supports_direct_io(block_path));
    assert_eq!(
        cloud_hypervisor_disk_direct_opts(block_path),
        CLOUD_HYPERVISOR_DIRECT_DISK_OPTS
    );

    // 2. Non-existent regular path never forces direct=on.
    let missing_path = Path::new("/var/lib/cw-metal-worker/vms/does-not-exist/disk.raw");
    assert!(!disk_supports_direct_io(missing_path));
    assert_eq!(cloud_hypervisor_disk_direct_opts(missing_path), "");

    // 3. Empty and non-4K-aligned files fail the alignment check even on an
    // O_DIRECT-capable filesystem.
    let workspace_tmp = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let test_root = if workspace_tmp.is_dir() {
        tempfile::tempdir_in(&workspace_tmp).expect("workspace tempdir")
    } else {
        tempfile::tempdir().expect("tempdir")
    };
    let empty_file = test_root.path().join("empty.raw");
    File::create(&empty_file).unwrap();
    assert!(!disk_supports_direct_io(&empty_file));

    let unaligned_file = test_root.path().join("unaligned.raw");
    fs::write(&unaligned_file, vec![0x11u8; 4097]).unwrap();
    assert!(!disk_supports_direct_io(&unaligned_file));

    // 4. 4 KiB-aligned sparse file on tmpfs (/dev/shm) must fall back to
    // buffered I/O (no direct=on, never disable_io_uring) while keeping the
    // 600 MiB/s limiter.
    #[cfg(target_os = "linux")]
    if let Ok(shm_dir) = tempfile::tempdir_in("/dev/shm") {
        let shm_disk = shm_dir.path().join("disk.raw");
        write_sparse_disk(&shm_disk, 2 * 1024 * 1024);
        assert!(
            !disk_supports_direct_io(&shm_disk),
            "tmpfs must not advertise O_DIRECT support"
        );
        let built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_cold_boot_spec(shm_disk),
        )
        .expect("build CH args on tmpfs");
        let disk_arg = built
            .args
            .windows(2)
            .find_map(|w| (w[0] == "--disk").then(|| w[1].as_str()))
            .expect("--disk arg");
        assert!(!disk_arg.contains("direct=on"));
        assert!(!disk_arg.contains("disable_io_uring"));
        assert!(disk_arg.contains(DEFAULT_DISK_RATE_LIMITER_ARGS));
    }

    // 5. 4 KiB-aligned sparse file on an O_DIRECT-capable filesystem enables
    // direct=on,sparse=on with the 600 MiB/s limiter (and never emits
    // disable_io_uring, which Cloud Hypervisor v55 rejects).
    assert!(!CLOUD_HYPERVISOR_DIRECT_DISK_OPTS.contains("disable_io_uring"));
    #[cfg(target_os = "linux")]
    {
        let aligned_disk = test_root.path().join("aligned.raw");
        write_sparse_disk(&aligned_disk, 2 * 1024 * 1024);
        let raw_o_direct_ok = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECT | libc::O_CLOEXEC)
            .open(&aligned_disk)
            .is_ok();
        assert_eq!(disk_supports_direct_io(&aligned_disk), raw_o_direct_ok);
        if raw_o_direct_ok {
            let built = CloudHypervisorArgs::build(
                Path::new("/usr/bin/cloud-hypervisor"),
                &sample_cold_boot_spec(aligned_disk),
            )
            .expect("build CH args on O_DIRECT FS");
            let disk_arg = built
                .args
                .windows(2)
                .find_map(|w| (w[0] == "--disk").then(|| w[1].as_str()))
                .expect("--disk arg");
            assert!(
                disk_arg.contains("direct=on,sparse=on,num_queues=2,image_type=raw,"),
                "unexpected disk_arg: {disk_arg}"
            );
            assert!(!disk_arg.contains("disable_io_uring"));
            assert!(disk_arg.contains("bw_size=629145600"));
            assert!(disk_arg.contains(DEFAULT_DISK_RATE_LIMITER_ARGS));
        }
    }
}

#[test]
fn hole_punch_coalescer_merges_contiguous_ranges_and_flushes_gaps() {
    let mut coalescer = HolePunchCoalescer::default();
    assert_eq!(coalescer.push(0, 65_536), None);
    assert_eq!(coalescer.push(65_536, 65_536), None);
    assert_eq!(coalescer.push(131_072, 65_536), None);
    // Discontiguous range flushes the coalesced [0..196_608) span.
    assert_eq!(coalescer.push(1_048_576, 65_536), Some((0, 196_608)));
    assert_eq!(coalescer.take(), Some((1_048_576, 65_536)));
    assert_eq!(coalescer.take(), None);
}

#[cfg(target_os = "linux")]
#[test]
fn punch_hole_or_zero_shrinks_st_blocks_while_preserving_size_and_neighbors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("punch.raw");
    let logical_len = 4 * 1024 * 1024u64;
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .expect("create punch file");
    // Allocate the full 4 MiB with non-zero data.
    let block = vec![0xABu8; 64 * 1024];
    for i in 0..64u64 {
        file.write_all_at(&block, i * 64 * 1024)
            .expect("write initial block");
    }
    file.sync_all().expect("sync before punch");
    let blocks_before = fs::metadata(&path).expect("stat before").blocks();

    // Punch a 2 MiB hole in the middle [1 MiB..3 MiB).
    let punched = punch_hole_or_zero(&file, 1024 * 1024, 2 * 1024 * 1024).expect("punch hole");
    file.sync_all().expect("sync after punch");
    let meta_after = fs::metadata(&path).expect("stat after");
    assert_eq!(meta_after.len(), logical_len);
    if punched {
        assert!(
            meta_after.blocks() < blocks_before,
            "expected st_blocks to shrink after FALLOC_FL_PUNCH_HOLE ({} -> {})",
            blocks_before,
            meta_after.blocks()
        );
    }

    let mut head = [0u8; 4096];
    let mut mid = [0xFFu8; 4096];
    let mut tail = [0u8; 4096];
    file.read_exact_at(&mut head, 0).expect("read head");
    file.read_exact_at(&mut mid, 2 * 1024 * 1024)
        .expect("read mid");
    file.read_exact_at(&mut tail, 3 * 1024 * 1024)
        .expect("read tail");
    assert!(head.iter().all(|&b| b == 0xAB));
    assert!(mid.iter().all(|&b| b == 0x00));
    assert!(tail.iter().all(|&b| b == 0xAB));
}
