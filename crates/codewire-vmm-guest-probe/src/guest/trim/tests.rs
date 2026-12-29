use std::collections::VecDeque;
use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicUsize;

use super::*;

#[test]
fn fstrim_range_abi_matches_linux_kernel_layout() {
    assert_eq!(std::mem::size_of::<FsTrimRange>(), 24);
    assert_eq!(std::mem::align_of::<FsTrimRange>(), 8);
    assert_eq!(std::mem::offset_of!(FsTrimRange, start), 0);
    assert_eq!(std::mem::offset_of!(FsTrimRange, len), 8);
    assert_eq!(std::mem::offset_of!(FsTrimRange, minlen), 16);
    // _IOWR('X', 121, struct fstrim_range): dir=3 (RW), size=24, type='X'(0x58), nr=121(0x79).
    let expected = (3_u32 << 30) | (24_u32 << 16) | (u32::from(b'X') << 8) | 121_u32;
    assert_eq!(FITRIM, expected);
    assert_eq!(FITRIM, 0xC018_5879);
}

#[test]
fn trim_mounts_match_writable_guest_disks() {
    assert_eq!(
        trim_mounts_for_layout(false),
        [
            TrimMount {
                path: "/state",
                required: true,
            },
            TrimMount {
                path: "/generation",
                required: true,
            },
            TrimMount {
                path: "/var/lib/docker",
                required: false,
            },
        ]
    );
    assert_eq!(
        trim_mounts_for_layout(true),
        [TrimMount {
            path: "/state",
            required: true,
        }]
    );
    let legacy_backend = production_backend(false);
    assert_eq!(legacy_backend.mount_count(), 3);
    assert_eq!(legacy_backend.mount_label(0), "/state");
    assert_eq!(legacy_backend.mount_label(1), "/generation");
    assert_eq!(legacy_backend.mount_label(2), "/var/lib/docker");

    let unified_backend = production_backend(true);
    assert_eq!(unified_backend.mount_count(), 1);
    assert_eq!(unified_backend.mount_label(0), "/state");
}

#[test]
fn chunked_trim_covers_filesystem_in_bounded_ranges_and_sums_reclaimed_bytes() {
    let mib = 1024 * 1024;
    let total = 600 * mib;
    let chunk = 256 * mib;
    let mut seen = Vec::new();
    let outcome = trim_range_loop(
        Some(total),
        chunk,
        Instant::now() + Duration::from_secs(5),
        None,
        |range| {
            seen.push(*range);
            Ok(range.len / 4)
        },
    );
    assert_eq!(
        seen,
        [
            FsTrimRange {
                start: 0,
                len: 256 * mib,
                minlen: 0,
            },
            FsTrimRange {
                start: 256 * mib,
                len: 256 * mib,
                minlen: 0,
            },
            FsTrimRange {
                start: 512 * mib,
                len: 88 * mib,
                minlen: 0,
            },
        ]
    );
    assert!(matches!(
        outcome,
        TrimMountOutcome::Trimmed { trimmed_bytes } if trimmed_bytes == 150 * mib
    ));
}

#[test]
fn chunked_trim_handles_einval_end_of_fs_deadline_and_cancellation() {
    let mib = 1024 * 1024;
    // EINVAL past offset 0 signals end-of-filesystem blocks cleanly.
    let mut calls = 0_u32;
    let outcome = trim_range_loop(
        Some(512 * mib),
        256 * mib,
        Instant::now() + Duration::from_secs(5),
        None,
        |_| {
            calls += 1;
            if calls == 1 {
                Ok(64 * mib)
            } else {
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            }
        },
    );
    assert!(matches!(
        outcome,
        TrimMountOutcome::Trimmed { trimmed_bytes } if trimmed_bytes == 64 * mib
    ));

    // EINVAL at offset 0 is reported as an error (not silent completion).
    let outcome = trim_range_loop(
        Some(512 * mib),
        256 * mib,
        Instant::now() + Duration::from_secs(5),
        None,
        |_| Err(io::Error::from_raw_os_error(libc::EINVAL)),
    );
    assert!(matches!(outcome, TrimMountOutcome::Error { .. }));

    // Expired deadline stops before issuing any chunk.
    let mut called = false;
    let outcome = trim_range_loop(Some(512 * mib), 256 * mib, Instant::now(), None, |_| {
        called = true;
        Ok(0)
    });
    assert!(!called);
    assert!(matches!(
        outcome,
        TrimMountOutcome::TimedOut { trimmed_bytes: 0 }
    ));

    // Cancellation stops cooperatively between chunks and preserves partial total.
    let cancel = AtomicBool::new(false);
    let outcome = trim_range_loop(
        Some(512 * mib),
        256 * mib,
        Instant::now() + Duration::from_secs(5),
        Some(&cancel),
        |_| {
            cancel.store(true, Ordering::Release);
            Ok(32 * mib)
        },
    );
    assert!(matches!(
        outcome,
        TrimMountOutcome::Cancelled { trimmed_bytes } if trimmed_bytes == 32 * mib
    ));

    // Unknown filesystem size falls back to a single full-range FITRIM ioctl.
    let mut fallback_range = None;
    let outcome = trim_range_loop(
        None,
        256 * mib,
        Instant::now() + Duration::from_secs(5),
        None,
        |range| {
            fallback_range = Some(*range);
            Ok(16 * mib)
        },
    );
    assert_eq!(
        fallback_range,
        Some(FsTrimRange {
            start: 0,
            len: u64::MAX,
            minlen: 0,
        })
    );
    assert!(matches!(
        outcome,
        TrimMountOutcome::Trimmed { trimmed_bytes } if trimmed_bytes == 16 * mib
    ));
}

#[test]
fn error_classification_treats_unsupported_readonly_busy_and_absent_non_fatally() {
    for errno in [libc::EOPNOTSUPP, libc::ENOTTY, libc::ENOSYS] {
        let outcome = classify_fitrim_error(io::Error::from_raw_os_error(errno), 0, 0);
        assert!(matches!(outcome, TrimMountOutcome::Unsupported), "{errno}");
    }
    assert!(matches!(
        classify_fitrim_error(io::Error::from_raw_os_error(libc::EROFS), 0, 0),
        TrimMountOutcome::ReadOnly
    ));
    assert!(matches!(
        classify_fitrim_error(io::Error::from_raw_os_error(libc::EBUSY), 0, 4096),
        TrimMountOutcome::Busy {
            trimmed_bytes: 4096
        }
    ));
    assert!(matches!(
        classify_fitrim_error(io::Error::from_raw_os_error(libc::EIO), 0, 8192),
        TrimMountOutcome::Error {
            trimmed_bytes: 8192,
            ..
        }
    ));

    let missing = Path::new("/nonexistent-codewire-fitrim-optional-mount");
    assert!(matches!(
        trim_mount_path(missing, false, Instant::now() + Duration::from_secs(1)),
        TrimMountOutcome::Absent
    ));
    assert!(matches!(
        trim_mount_path(missing, true, Instant::now() + Duration::from_secs(1)),
        TrimMountOutcome::Error { .. }
    ));
}

#[test]
fn real_kernel_fitrim_on_temp_dir_never_panics_or_fails_fatally() {
    let dir = tempfile::tempdir().unwrap();
    let outcome = trim_mount_path(dir.path(), true, Instant::now() + Duration::from_secs(2));
    // Unprivileged hosts return EPERM (classified as Error), tmpfs returns
    // EOPNOTSUPP/ENOTTY (Unsupported), and root on discard-capable fs returns
    // Trimmed. Every case completes cleanly without panicking.
    match outcome {
        TrimMountOutcome::Trimmed { .. }
        | TrimMountOutcome::Unsupported
        | TrimMountOutcome::ReadOnly
        | TrimMountOutcome::Busy { .. } => {}
        TrimMountOutcome::Error { error, .. } => {
            assert!(
                matches!(
                    error.raw_os_error(),
                    Some(libc::EPERM | libc::EACCES | libc::EINVAL)
                ),
                "unexpected real-kernel FITRIM error: {error}"
            );
        }
        other => panic!("unexpected outcome on live tempdir: {other:?}"),
    }
}

#[test]
fn parse_guest_busy_usec_reads_proc_stat_aggregate_cpu_line() {
    let sample = "\
cpu  100 5 45 9000 20 3 7 12 0 0
cpu0 100 5 45 9000 20 3 7 12 0 0
intr 12345
";
    // (100 + 5 + 45 + 3 + 7) = 160 ticks * 10_000 usec = 1_600_000 usec.
    assert_eq!(parse_guest_busy_usec(sample), Some(1_600_000));
    assert_eq!(parse_guest_busy_usec("cpu  1 2 3\n"), None);
    assert_eq!(parse_guest_busy_usec("intr 1\n"), None);
}

#[test]
fn idle_scheduler_tracks_cpu_quiet_free_growth_cooldown_and_periodic_interval() {
    let mib = 1024 * 1024;
    let mut scheduler = IdleScheduler::new(
        Duration::from_secs(60),
        Duration::from_secs(600),
        1_500_000,
        mib,
    );
    let mut mounts = [MountState::default(); 3];
    let t0 = Instant::now();

    // First sample establishes baseline CPU + free space; never trims immediately.
    assert!(!scheduler.poll(
        t0,
        true,
        Some(10_000_000),
        &mut mounts,
        &[Some(100 * mib), Some(50 * mib), None],
    ));
    assert_eq!(mounts[0].low_water_free_bytes, Some(100 * mib));

    // Busy CPU sample records activity and does NOT trim while busy.
    assert!(!scheduler.poll(
        t0 + Duration::from_secs(30),
        true,
        Some(12_000_000),
        &mut mounts,
        &[Some(80 * mib), Some(50 * mib), None],
    ));
    assert_eq!(mounts[0].low_water_free_bytes, Some(80 * mib));

    // Frozen workload never triggers idle trim even when CPU is quiet.
    assert!(!scheduler.poll(
        t0 + Duration::from_secs(60),
        false,
        Some(12_100_000),
        &mut mounts,
        &[Some(100 * mib), Some(50 * mib), None],
    ));

    // Once thawed and CPU quiet after activity/free-space growth -> triggers!
    assert!(scheduler.poll(
        t0 + Duration::from_secs(90),
        true,
        Some(12_200_000),
        &mut mounts,
        &[Some(100 * mib), Some(50 * mib), None],
    ));
    scheduler.note_trimmed(
        t0 + Duration::from_secs(90),
        &mut mounts,
        &[Some(100 * mib), Some(50 * mib), None],
    );

    // Within cooldown, even free-space growth waits.
    assert!(!scheduler.poll(
        t0 + Duration::from_secs(120),
        true,
        Some(12_250_000),
        &mut mounts,
        &[Some(120 * mib), Some(50 * mib), None],
    ));

    // After cooldown with free-space growth >= 1 MiB -> triggers immediately.
    assert!(scheduler.poll(
        t0 + Duration::from_secs(150),
        true,
        Some(12_300_000),
        &mut mounts,
        &[Some(120 * mib), Some(50 * mib), None],
    ));
    scheduler.note_trimmed(
        t0 + Duration::from_secs(150),
        &mut mounts,
        &[Some(120 * mib), Some(50 * mib), None],
    );

    // Completely quiescent (no CPU busy, no free growth): stays quiet until periodic interval.
    assert!(!scheduler.poll(
        t0 + Duration::from_secs(450),
        true,
        Some(12_350_000),
        &mut mounts,
        &[Some(120 * mib), Some(50 * mib), None],
    ));
    assert!(scheduler.poll(
        t0 + Duration::from_secs(750),
        true,
        Some(12_400_000),
        &mut mounts,
        &[Some(120 * mib), Some(50 * mib), None],
    ));
}

type MountOutcomeFn =
    Box<dyn FnMut(usize, Instant, bool, Option<&AtomicBool>) -> TrimMountOutcome + Send>;

struct MockBackend {
    labels: [&'static str; 3],
    thawed: Arc<AtomicBool>,
    cpu_samples: VecDeque<u64>,
    free_bytes: [Option<u64>; 3],
    trim_calls: Arc<AtomicUsize>,
    mount_outcomes: MountOutcomeFn,
}

impl WorkerBackend for MockBackend {
    fn mount_count(&self) -> usize {
        self.labels.len()
    }

    fn workload_thawed(&self) -> bool {
        self.thawed.load(Ordering::Acquire)
    }

    fn read_cpu_busy_usec(&self) -> Option<u64> {
        self.cpu_samples.front().copied()
    }

    fn read_free_bytes(&self, index: usize) -> Option<u64> {
        self.free_bytes[index]
    }

    fn trim_mount(
        &mut self,
        index: usize,
        deadline: Instant,
        sync_first: bool,
        cancel: Option<&AtomicBool>,
    ) -> TrimMountOutcome {
        self.trim_calls.fetch_add(1, Ordering::SeqCst);
        (self.mount_outcomes)(index, deadline, sync_first, cancel)
    }

    fn mount_label(&self, index: usize) -> &str {
        self.labels[index]
    }
}

#[test]
fn pass_caches_unsupported_mounts_and_continues_past_busy_or_error_mounts() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut backend = MockBackend {
        labels: ["/state", "/generation", "/var/lib/docker"],
        thawed: Arc::new(AtomicBool::new(true)),
        cpu_samples: VecDeque::from([0]),
        free_bytes: [Some(10), Some(10), None],
        trim_calls: Arc::clone(&calls),
        mount_outcomes: Box::new(|index, _, _, _| match index {
            0 => TrimMountOutcome::Unsupported,
            1 => TrimMountOutcome::Busy {
                trimmed_bytes: 4096,
            },
            2 => TrimMountOutcome::Trimmed {
                trimmed_bytes: 8192,
            },
            _ => unreachable!(),
        }),
    };
    let mut states = [MountState::default(); 3];
    let first = run_trim_pass(
        &mut backend,
        &mut states,
        Instant::now() + Duration::from_secs(5),
        false,
        None,
        "test",
    );
    assert_eq!(first.trimmed_bytes, 12_288);
    assert!(!first.timed_out);
    assert!(states[0].unsupported);
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Second pass skips cached unsupported mount 0 cleanly.
    let second = run_trim_pass(
        &mut backend,
        &mut states,
        Instant::now() + Duration::from_secs(5),
        false,
        None,
        "test",
    );
    assert_eq!(second.trimmed_bytes, 12_288);
    assert_eq!(calls.load(Ordering::SeqCst), 5);
}

#[test]
fn worker_completes_pre_freeze_trim_and_bounds_stalled_ioctl_without_blocking() {
    let shared = Arc::new((Mutex::new(SharedState::default()), Condvar::new()));
    let preempt_idle = Arc::new(AtomicBool::new(false));
    let stall = Arc::new(AtomicBool::new(false));
    let stall_flag = Arc::clone(&stall);
    let calls = Arc::new(AtomicUsize::new(0));

    let backend = MockBackend {
        labels: ["/state", "/generation", "/var/lib/docker"],
        thawed: Arc::new(AtomicBool::new(false)),
        cpu_samples: VecDeque::from([0]),
        free_bytes: [Some(0), Some(0), None],
        trim_calls: Arc::clone(&calls),
        mount_outcomes: Box::new(move |index, _, _, _| {
            if stall_flag.load(Ordering::Acquire) && index == 0 {
                thread::sleep(Duration::from_millis(250));
                return TrimMountOutcome::Trimmed { trimmed_bytes: 0 };
            }
            TrimMountOutcome::Trimmed {
                trimmed_bytes: 4096,
            }
        }),
    };

    let worker_shared = Arc::clone(&shared);
    let worker_preempt = Arc::clone(&preempt_idle);
    let join = thread::spawn(move || {
        run_worker_loop(
            worker_shared,
            worker_preempt,
            Duration::from_secs(60),
            Duration::from_secs(1),
            IdleScheduler::default_production(),
            backend,
        );
    });
    let handle = TrimHandle {
        shared: Arc::clone(&shared),
        preempt_idle: Arc::clone(&preempt_idle),
    };

    // Normal pre-freeze request trims all three mounts and returns summary.
    let result = handle.trim_for_freeze(Duration::from_secs(2));
    assert_eq!(
        result,
        FreezeTrimResult::Completed(TrimPassSummary {
            trimmed_bytes: 12_288,
            timed_out: false,
            cancelled: false,
        })
    );

    // Zero budget skips without invoking the worker.
    assert_eq!(
        handle.trim_for_freeze(Duration::ZERO),
        FreezeTrimResult::Skipped
    );

    // Stalled ioctl returns TimedOut cleanly at the budget without blocking
    // snapshot capture.
    stall.store(true, Ordering::Release);
    let started = Instant::now();
    let timed_out = handle.trim_for_freeze(Duration::from_millis(50));
    assert_eq!(timed_out, FreezeTrimResult::TimedOut);
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "timed-out pre-freeze trim blocked too long: {:?}",
        started.elapsed()
    );

    // Wait for the stalled mock ioctl to return, then shut down the worker cleanly.
    thread::sleep(Duration::from_millis(260));
    {
        let mut state = shared.0.lock().unwrap();
        state.shutdown = true;
        shared.1.notify_one();
    }
    join.join().unwrap();
}

#[test]
fn trim_for_capture_requests_sync_first_before_trim() {
    let shared = Arc::new((Mutex::new(SharedState::default()), Condvar::new()));
    let preempt_idle = Arc::new(AtomicBool::new(false));
    let sync_flags = Arc::new(Mutex::new(Vec::<bool>::new()));
    let sync_flags_worker = Arc::clone(&sync_flags);
    let calls = Arc::new(AtomicUsize::new(0));

    let backend = MockBackend {
        labels: ["/state", "/generation", "/var/lib/docker"],
        thawed: Arc::new(AtomicBool::new(false)),
        cpu_samples: VecDeque::from([0]),
        free_bytes: [Some(0), Some(0), None],
        trim_calls: Arc::clone(&calls),
        mount_outcomes: Box::new(move |index, _deadline, sync_first, _cancel| {
            if index == 0 {
                sync_flags_worker.lock().unwrap().push(sync_first);
            }
            TrimMountOutcome::Trimmed {
                trimmed_bytes: 4096,
            }
        }),
    };

    let worker_shared = Arc::clone(&shared);
    let worker_preempt = Arc::clone(&preempt_idle);
    let join = thread::spawn(move || {
        run_worker_loop(
            worker_shared,
            worker_preempt,
            Duration::from_secs(60),
            Duration::from_secs(1),
            IdleScheduler::default_production(),
            backend,
        );
    });
    let handle = TrimHandle {
        shared: Arc::clone(&shared),
        preempt_idle: Arc::clone(&preempt_idle),
    };

    assert!(matches!(
        handle.trim_for_freeze(Duration::from_secs(1)),
        FreezeTrimResult::Completed(_)
    ));
    assert!(matches!(
        handle.trim_with_sync(Duration::from_secs(1), true),
        FreezeTrimResult::Completed(_)
    ));
    assert_eq!(*sync_flags.lock().unwrap(), vec![false, true]);

    {
        let mut state = shared.0.lock().unwrap();
        state.shutdown = true;
        shared.1.notify_one();
    }
    join.join().unwrap();
}

#[test]
fn worker_preempts_in_progress_idle_trim_when_freeze_arrives() {
    let shared = Arc::new((Mutex::new(SharedState::default()), Condvar::new()));
    let preempt_idle = Arc::new(AtomicBool::new(false));
    let idle_started = Arc::new(AtomicBool::new(false));
    let idle_started_flag = Arc::clone(&idle_started);
    let idle_cancelled = Arc::new(AtomicBool::new(false));
    let idle_cancelled_flag = Arc::clone(&idle_cancelled);
    let calls = Arc::new(AtomicUsize::new(0));

    let backend = MockBackend {
        labels: ["/state", "/generation", "/var/lib/docker"],
        thawed: Arc::new(AtomicBool::new(true)),
        cpu_samples: VecDeque::from([100]),
        free_bytes: [Some(10 * 1024 * 1024), Some(10 * 1024 * 1024), None],
        trim_calls: Arc::clone(&calls),
        mount_outcomes: Box::new(move |_index, _, sync_first, cancel| {
            if sync_first {
                // Idle pass: wait until pre-freeze sets the preemption flag.
                idle_started_flag.store(true, Ordering::Release);
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                        idle_cancelled_flag.store(true, Ordering::Release);
                        return TrimMountOutcome::Cancelled { trimmed_bytes: 0 };
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                TrimMountOutcome::Trimmed { trimmed_bytes: 0 }
            } else {
                TrimMountOutcome::Trimmed {
                    trimmed_bytes: 8192,
                }
            }
        }),
    };

    // Short poll and periodic interval so the idle pass starts immediately.
    let scheduler = IdleScheduler::new(Duration::ZERO, Duration::ZERO, 1_500_000, 1024 * 1024);
    let worker_shared = Arc::clone(&shared);
    let worker_preempt = Arc::clone(&preempt_idle);
    let join = thread::spawn(move || {
        run_worker_loop(
            worker_shared,
            worker_preempt,
            Duration::from_millis(10),
            Duration::from_secs(2),
            scheduler,
            backend,
        );
    });
    let handle = TrimHandle {
        shared: Arc::clone(&shared),
        preempt_idle: Arc::clone(&preempt_idle),
    };

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while !idle_started.load(Ordering::Acquire) && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        idle_started.load(Ordering::Acquire),
        "idle trim never started"
    );

    let result = handle.trim_for_freeze(Duration::from_secs(2));
    assert!(
        idle_cancelled.load(Ordering::Acquire),
        "pre-freeze trim did not preempt in-progress idle trim"
    );
    assert_eq!(
        result,
        FreezeTrimResult::Completed(TrimPassSummary {
            trimmed_bytes: 24_576,
            timed_out: false,
            cancelled: false,
        })
    );

    {
        let mut state = shared.0.lock().unwrap();
        state.shutdown = true;
        shared.1.notify_one();
    }
    join.join().unwrap();
}

/// Real ext4 sparse-block reclamation proof using `mkfs.ext4` + loop mount +
/// `trim_mount_path` (`FITRIM`). Runs when invoked with `CAP_SYS_ADMIN` (root
/// or passwordless sudo) inside a private mount namespace.
#[test]
#[ignore = "privileged kernel fixture: needs CAP_SYS_ADMIN for ext4 loop mount and FITRIM"]
fn fitrim_reclaims_sparse_blocks_on_mounted_ext4_image() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("sparse.raw");
    let mount_point = dir.path().join("mnt");
    fs::create_dir(&mount_point).unwrap();

    let image_size: u64 = 64 * 1024 * 1024;
    let file = File::create(&image).unwrap();
    file.set_len(image_size).unwrap();
    drop(file);

    let status = Command::new("mkfs.ext4")
        .args(["-q", "-F", "-b", "4096", "-E", "nodiscard"])
        .arg(&image)
        .stdin(Stdio::null())
        .status()
        .expect("run mkfs.ext4");
    assert!(status.success(), "mkfs.ext4 failed");

    let loop_output = Command::new("losetup")
        .args(["-f", "--show"])
        .arg(&image)
        .stdin(Stdio::null())
        .output()
        .expect("run losetup");
    assert!(
        loop_output.status.success(),
        "losetup failed: {}",
        String::from_utf8_lossy(&loop_output.stderr)
    );
    let loop_dev = String::from_utf8(loop_output.stdout)
        .unwrap()
        .trim()
        .to_owned();

    struct Cleanup {
        mount_point: std::path::PathBuf,
        loop_dev: String,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            // Best-effort cleanup of the disposable loop mount.
            let _ = Command::new("umount").arg(&self.mount_point).status();
            let _ = Command::new("losetup")
                .args(["-d", &self.loop_dev])
                .status();
        }
    }
    let _cleanup = Cleanup {
        mount_point: mount_point.clone(),
        loop_dev: loop_dev.clone(),
    };

    let mount_status = Command::new("mount")
        .args(["-t", "ext4", "-o", "nodiscard", &loop_dev])
        .arg(&mount_point)
        .stdin(Stdio::null())
        .status()
        .expect("mount ext4 loop device");
    assert!(mount_status.success(), "mount ext4 failed");

    let allocated_bytes = |path: &Path| fs::metadata(path).unwrap().blocks() * 512;
    let baseline = allocated_bytes(&image);

    // Write 32 MiB of non-zero data and flush to disk.
    let payload_path = mount_point.join("payload.bin");
    {
        let mut payload = File::create(&payload_path).unwrap();
        let chunk = vec![0xA5_u8; 1024 * 1024];
        for _ in 0..32 {
            payload.write_all(&chunk).unwrap();
        }
        payload.sync_all().unwrap();
    }
    let after_write = allocated_bytes(&image);
    assert!(
        after_write >= baseline + 28 * 1024 * 1024,
        "expected sparse image to grow by >=28 MiB: baseline={baseline}, after_write={after_write}"
    );

    // Delete the file and syncfs: without discard/FITRIM, physical blocks stay allocated.
    fs::remove_file(&payload_path).unwrap();
    let dir_fd = open_mount_dir(&mount_point).unwrap();
    rustix::fs::syncfs(&dir_fd).unwrap();
    drop(dir_fd);
    let after_delete_before_trim = allocated_bytes(&image);
    assert!(
        after_delete_before_trim >= baseline + 24 * 1024 * 1024,
        "expected blocks to stay allocated before FITRIM: baseline={baseline}, after_delete={after_delete_before_trim}"
    );

    // Run our guest FITRIM implementation and verify sparse blocks are reclaimed.
    let outcome = trim_mount_path(&mount_point, true, Instant::now() + Duration::from_secs(10));
    let trimmed_bytes = match outcome {
        TrimMountOutcome::Trimmed { trimmed_bytes } => trimmed_bytes,
        other => panic!("expected Trimmed outcome on ext4 loop mount, got {other:?}"),
    };
    assert!(
        trimmed_bytes >= 24 * 1024 * 1024,
        "expected FITRIM to report >=24 MiB trimmed, got {trimmed_bytes}"
    );
    let after_trim = allocated_bytes(&image);
    assert!(
        after_trim + 24 * 1024 * 1024 <= after_delete_before_trim,
        "expected FITRIM to reclaim >=24 MiB on sparse ext4 image: before={after_delete_before_trim}, after={after_trim}"
    );
}
