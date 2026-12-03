//! Live and buffered Sandbox usage metrics (#7012, `SPEC.md` "Sandbox usage
//! metrics").
//!
//! One background sampler per daemon process reads CPU, memory, `/workspace`
//! disk, and network counters every two seconds into fixed-capacity ring
//! buffers covering `15m` (2 s), `1h` (15 s roll-up), and `6h` (60 s roll-up),
//! broadcasting each sample to open `StreamMetrics` subscribers without
//! polling.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use codewire_daemon_proto::daemon::v1;
use tokio::sync::broadcast;

/// Sampling cadence for the live ring buffer and pushed stream events.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);

const CAPACITY_15M: usize = 450; // 450 * 2s = 15m
const CAPACITY_1H: usize = 240; // 240 * 15s = 1h
const CAPACITY_6H: usize = 360; // 360 * 60s = 6h
const BUCKET_1H_MS: i64 = 15_000;
const BUCKET_6H_MS: i64 = 60_000;
const BROADCAST_CAPACITY: usize = 64;

const PROC_STAT: &str = "/proc/stat";
const CGROUP_CPU_STAT: &str = "/sys/fs/cgroup/cpu.stat";
const PROC_MEMINFO: &str = "/proc/meminfo";
const CGROUP_MEMORY_CURRENT: &str = "/sys/fs/cgroup/memory.current";
const CGROUP_MEMORY_STAT: &str = "/sys/fs/cgroup/memory.stat";
const CGROUP_MEMORY_MAX: &str = "/sys/fs/cgroup/memory.max";
const PROC_NET_DEV: &str = "/proc/net/dev";
const DEFAULT_WORKSPACE: &str = "/workspace";

/// `/proc/stat` counts in `USER_HZ` ticks (100/s on Linux).
const MICROSECONDS_PER_TICK: u64 = 10_000;

/// One sampled point carrying both guest-wide (VM) and container-scoped values
/// so `StreamMetrics` can answer for Kata/local VM or gVisor/runc cleanly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RawSample {
    pub timestamp_ms: i64,
    pub guest_cpu_millicores: Option<u32>,
    pub container_cpu_millicores: Option<u32>,
    pub guest_memory_used_bytes: Option<u64>,
    pub guest_memory_total_bytes: Option<u64>,
    pub container_memory_used_bytes: Option<u64>,
    pub container_memory_total_bytes: Option<u64>,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub net_rx_bytes_per_sec: u64,
    pub net_tx_bytes_per_sec: u64,
}

impl RawSample {
    /// Converts this sample into the wire message for the requested scope,
    /// falling back to whichever CPU/memory source was readable.
    pub fn to_proto(self, include_guest_metrics: bool) -> v1::MetricsSample {
        let cpu_millicores = if include_guest_metrics {
            self.guest_cpu_millicores.or(self.container_cpu_millicores)
        } else {
            self.container_cpu_millicores.or(self.guest_cpu_millicores)
        }
        .unwrap_or(0);

        let (memory_used_bytes, memory_total_bytes) = if include_guest_metrics {
            match (self.guest_memory_used_bytes, self.guest_memory_total_bytes) {
                (Some(used), Some(total)) => (used, total),
                _ => (
                    self.container_memory_used_bytes.unwrap_or(0),
                    self.container_memory_total_bytes.unwrap_or(0),
                ),
            }
        } else {
            match (
                self.container_memory_used_bytes,
                self.container_memory_total_bytes,
            ) {
                (Some(used), Some(total)) if total > 0 => (used, total),
                (Some(used), _) => (used, self.guest_memory_total_bytes.unwrap_or(0)),
                _ => (
                    self.guest_memory_used_bytes.unwrap_or(0),
                    self.guest_memory_total_bytes.unwrap_or(0),
                ),
            }
        };

        v1::MetricsSample {
            timestamp_ms: self.timestamp_ms,
            cpu_millicores,
            memory_used_bytes,
            memory_total_bytes,
            disk_used_bytes: self.disk_used_bytes,
            disk_total_bytes: self.disk_total_bytes,
            net_rx_bytes_per_sec: self.net_rx_bytes_per_sec,
            net_tx_bytes_per_sec: self.net_tx_bytes_per_sec,
        }
    }
}

/// Accumulator for averaging 2-second samples into coarser roll-up buckets.
#[derive(Debug, Clone, Default)]
struct BucketAccumulator {
    bucket_id: i64,
    count: u64,
    last_timestamp_ms: i64,
    guest_cpu_sum: u64,
    guest_cpu_count: u64,
    container_cpu_sum: u64,
    container_cpu_count: u64,
    guest_mem_used_sum: u128,
    guest_mem_count: u64,
    guest_mem_total: Option<u64>,
    container_mem_used_sum: u128,
    container_mem_count: u64,
    container_mem_total: Option<u64>,
    disk_used_bytes: u64,
    disk_total_bytes: u64,
    net_rx_sum: u128,
    net_tx_sum: u128,
}

impl BucketAccumulator {
    fn new(bucket_id: i64, sample: RawSample) -> Self {
        let mut acc = Self {
            bucket_id,
            ..Self::default()
        };
        acc.add(sample);
        acc
    }

    fn add(&mut self, sample: RawSample) {
        self.count = self.count.saturating_add(1);
        self.last_timestamp_ms = sample.timestamp_ms;
        if let Some(cpu) = sample.guest_cpu_millicores {
            self.guest_cpu_sum = self.guest_cpu_sum.saturating_add(u64::from(cpu));
            self.guest_cpu_count = self.guest_cpu_count.saturating_add(1);
        }
        if let Some(cpu) = sample.container_cpu_millicores {
            self.container_cpu_sum = self.container_cpu_sum.saturating_add(u64::from(cpu));
            self.container_cpu_count = self.container_cpu_count.saturating_add(1);
        }
        if let Some(used) = sample.guest_memory_used_bytes {
            self.guest_mem_used_sum = self.guest_mem_used_sum.saturating_add(u128::from(used));
            self.guest_mem_count = self.guest_mem_count.saturating_add(1);
        }
        if sample.guest_memory_total_bytes.is_some() {
            self.guest_mem_total = sample.guest_memory_total_bytes;
        }
        if let Some(used) = sample.container_memory_used_bytes {
            self.container_mem_used_sum =
                self.container_mem_used_sum.saturating_add(u128::from(used));
            self.container_mem_count = self.container_mem_count.saturating_add(1);
        }
        if sample.container_memory_total_bytes.is_some() {
            self.container_mem_total = sample.container_memory_total_bytes;
        }
        self.disk_used_bytes = sample.disk_used_bytes;
        self.disk_total_bytes = sample.disk_total_bytes;
        self.net_rx_sum = self
            .net_rx_sum
            .saturating_add(u128::from(sample.net_rx_bytes_per_sec));
        self.net_tx_sum = self
            .net_tx_sum
            .saturating_add(u128::from(sample.net_tx_bytes_per_sec));
    }

    fn finalize(&self) -> RawSample {
        let count = u128::from(self.count.max(1));
        RawSample {
            timestamp_ms: self.last_timestamp_ms,
            guest_cpu_millicores: (self.guest_cpu_count > 0).then(|| {
                u32::try_from(self.guest_cpu_sum / self.guest_cpu_count).unwrap_or(u32::MAX)
            }),
            container_cpu_millicores: (self.container_cpu_count > 0).then(|| {
                u32::try_from(self.container_cpu_sum / self.container_cpu_count).unwrap_or(u32::MAX)
            }),
            guest_memory_used_bytes: (self.guest_mem_count > 0).then(|| {
                u64::try_from(self.guest_mem_used_sum / u128::from(self.guest_mem_count))
                    .unwrap_or(u64::MAX)
            }),
            guest_memory_total_bytes: self.guest_mem_total,
            container_memory_used_bytes: (self.container_mem_count > 0).then(|| {
                u64::try_from(self.container_mem_used_sum / u128::from(self.container_mem_count))
                    .unwrap_or(u64::MAX)
            }),
            container_memory_total_bytes: self.container_mem_total,
            disk_used_bytes: self.disk_used_bytes,
            disk_total_bytes: self.disk_total_bytes,
            net_rx_bytes_per_sec: u64::try_from(self.net_rx_sum / count).unwrap_or(u64::MAX),
            net_tx_bytes_per_sec: u64::try_from(self.net_tx_sum / count).unwrap_or(u64::MAX),
        }
    }
}

#[derive(Debug, Default)]
struct MetricsRing {
    ring_15m: VecDeque<RawSample>,
    ring_1h: VecDeque<RawSample>,
    ring_6h: VecDeque<RawSample>,
    acc_1h: Option<BucketAccumulator>,
    acc_6h: Option<BucketAccumulator>,
}

impl MetricsRing {
    fn push(&mut self, sample: RawSample) {
        push_bounded(&mut self.ring_15m, sample, CAPACITY_15M);
        roll_bucket(
            &mut self.acc_1h,
            &mut self.ring_1h,
            sample,
            BUCKET_1H_MS,
            CAPACITY_1H,
        );
        roll_bucket(
            &mut self.acc_6h,
            &mut self.ring_6h,
            sample,
            BUCKET_6H_MS,
            CAPACITY_6H,
        );
    }

    fn snapshot(
        &self,
        window: v1::MetricsWindow,
        include_guest_metrics: bool,
    ) -> v1::MetricsSnapshot {
        let (effective_window, interval_seconds, samples): (
            v1::MetricsWindow,
            u32,
            Vec<v1::MetricsSample>,
        ) = match window {
            v1::MetricsWindow::MetricsWindow1h => {
                let mut out: Vec<v1::MetricsSample> = self
                    .ring_1h
                    .iter()
                    .map(|sample| sample.to_proto(include_guest_metrics))
                    .collect();
                if let Some(acc) = &self.acc_1h {
                    out.push(acc.finalize().to_proto(include_guest_metrics));
                }
                (v1::MetricsWindow::MetricsWindow1h, 15, out)
            }
            v1::MetricsWindow::MetricsWindow6h
            | v1::MetricsWindow::MetricsWindow24h
            | v1::MetricsWindow::MetricsWindow7d => {
                let mut out: Vec<v1::MetricsSample> = self
                    .ring_6h
                    .iter()
                    .map(|sample| sample.to_proto(include_guest_metrics))
                    .collect();
                if let Some(acc) = &self.acc_6h {
                    out.push(acc.finalize().to_proto(include_guest_metrics));
                }
                (v1::MetricsWindow::MetricsWindow6h, 60, out)
            }
            v1::MetricsWindow::Unspecified | v1::MetricsWindow::MetricsWindow15m => (
                v1::MetricsWindow::MetricsWindow15m,
                2,
                self.ring_15m
                    .iter()
                    .map(|sample| sample.to_proto(include_guest_metrics))
                    .collect(),
            ),
        };

        v1::MetricsSnapshot {
            window: effective_window as i32,
            interval_seconds,
            samples,
        }
    }
}

fn push_bounded(ring: &mut VecDeque<RawSample>, sample: RawSample, capacity: usize) {
    if ring.len() >= capacity {
        ring.pop_front();
    }
    ring.push_back(sample);
}

fn roll_bucket(
    current: &mut Option<BucketAccumulator>,
    ring: &mut VecDeque<RawSample>,
    sample: RawSample,
    bucket_ms: i64,
    capacity: usize,
) {
    let bucket_id = sample.timestamp_ms.div_euclid(bucket_ms);
    match current {
        Some(acc) if acc.bucket_id == bucket_id => acc.add(sample),
        Some(acc) => {
            push_bounded(ring, acc.finalize(), capacity);
            *current = Some(BucketAccumulator::new(bucket_id, sample));
        }
        None => {
            *current = Some(BucketAccumulator::new(bucket_id, sample));
        }
    }
}

struct MetricsStore {
    ring: Mutex<MetricsRing>,
    tx: broadcast::Sender<RawSample>,
}

impl MetricsStore {
    fn new() -> Self {
        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            ring: Mutex::new(MetricsRing::default()),
            tx,
        }
    }

    fn record(&self, sample: RawSample) {
        self.ring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(sample);
        // No active subscribers is normal when no browser is watching.
        let _ = self.tx.send(sample);
    }

    fn subscribe(
        &self,
        window: v1::MetricsWindow,
        include_guest_metrics: bool,
    ) -> (v1::MetricsSnapshot, broadcast::Receiver<RawSample>) {
        // Subscribe before snapshotting so no live sample is missed in the gap.
        let rx = self.tx.subscribe();
        let snapshot = self
            .ring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .snapshot(window, include_guest_metrics);
        (snapshot, rx)
    }
}

static STORE: LazyLock<MetricsStore> = LazyLock::new(MetricsStore::new);

/// Returns the current buffered history snapshot for `window` plus a live
/// broadcast receiver for subsequent 2-second samples.
pub fn subscribe(
    window: v1::MetricsWindow,
    include_guest_metrics: bool,
) -> (v1::MetricsSnapshot, broadcast::Receiver<RawSample>) {
    STORE.subscribe(window, include_guest_metrics)
}

/// Spawns the background metrics sampler for `/workspace` (or `workspace_root`).
pub fn spawn_sampler(workspace_root: PathBuf) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        run_sampler(workspace_root, SAMPLE_INTERVAL, |sample| {
            STORE.record(sample)
        })
        .await;
    })
}

/// Spawns the background metrics sampler for the default `/workspace` root.
pub fn spawn_default_sampler() -> tokio::task::JoinHandle<()> {
    spawn_sampler(PathBuf::from(DEFAULT_WORKSPACE))
}

#[derive(Default)]
struct CounterState {
    last_instant: Option<Instant>,
    guest_cpu_usec: Option<u64>,
    container_cpu_usec: Option<u64>,
    net_rx_bytes: Option<u64>,
    net_tx_bytes: Option<u64>,
}

async fn run_sampler(
    workspace_root: PathBuf,
    interval: Duration,
    mut record: impl FnMut(RawSample),
) {
    let mut state = CounterState::default();
    let _ = collect_sample(&workspace_root, &mut state, Instant::now()).await;
    let mut ticks = tokio::time::interval(interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticks.tick().await;
    loop {
        ticks.tick().await;
        let sample = collect_sample(&workspace_root, &mut state, Instant::now()).await;
        record(sample);
    }
}

async fn collect_sample(
    workspace_root: &Path,
    state: &mut CounterState,
    now_instant: Instant,
) -> RawSample {
    let elapsed_usec = state
        .last_instant
        .map(|prev| now_instant.saturating_duration_since(prev).as_micros())
        .and_then(|us| u64::try_from(us).ok())
        .unwrap_or(0);
    state.last_instant = Some(now_instant);

    let guest_cpu_now = read_to_string_opt(Path::new(PROC_STAT))
        .await
        .and_then(|s| parse_proc_stat_busy_usec(&s));
    let container_cpu_now = read_to_string_opt(Path::new(CGROUP_CPU_STAT))
        .await
        .and_then(|s| parse_cgroup_cpu_usec(&s));

    let guest_cpu_millicores =
        cpu_millicores_delta(state.guest_cpu_usec, guest_cpu_now, elapsed_usec);
    let container_cpu_millicores =
        cpu_millicores_delta(state.container_cpu_usec, container_cpu_now, elapsed_usec);
    state.guest_cpu_usec = guest_cpu_now;
    state.container_cpu_usec = container_cpu_now;

    let guest_mem = read_to_string_opt(Path::new(PROC_MEMINFO))
        .await
        .and_then(|s| parse_proc_meminfo(&s));
    let container_mem = read_cgroup_memory(
        Path::new(CGROUP_MEMORY_CURRENT),
        Path::new(CGROUP_MEMORY_STAT),
        Path::new(CGROUP_MEMORY_MAX),
    )
    .await;

    let (disk_used_bytes, disk_total_bytes) = read_disk_usage(workspace_root).unwrap_or((0, 0));

    let net_now = read_to_string_opt(Path::new(PROC_NET_DEV))
        .await
        .and_then(|s| parse_proc_net_dev(&s));
    let (net_rx_bytes_per_sec, net_tx_bytes_per_sec) =
        match (state.net_rx_bytes, state.net_tx_bytes, net_now) {
            (Some(prev_rx), Some(prev_tx), Some((cur_rx, cur_tx))) if elapsed_usec > 0 => (
                rate_bytes_per_sec(prev_rx, cur_rx, elapsed_usec),
                rate_bytes_per_sec(prev_tx, cur_tx, elapsed_usec),
            ),
            _ => (0, 0),
        };
    if let Some((cur_rx, cur_tx)) = net_now {
        state.net_rx_bytes = Some(cur_rx);
        state.net_tx_bytes = Some(cur_tx);
    }

    RawSample {
        timestamp_ms: now_epoch_ms(),
        guest_cpu_millicores,
        container_cpu_millicores,
        guest_memory_used_bytes: guest_mem.map(|(used, _)| used),
        guest_memory_total_bytes: guest_mem.map(|(_, total)| total),
        container_memory_used_bytes: container_mem.map(|(used, _)| used),
        container_memory_total_bytes: container_mem.and_then(|(_, total)| total),
        disk_used_bytes,
        disk_total_bytes,
        net_rx_bytes_per_sec,
        net_tx_bytes_per_sec,
    }
}

async fn read_to_string_opt(path: &Path) -> Option<String> {
    tokio::fs::read_to_string(path).await.ok()
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

fn cpu_millicores_delta(
    previous: Option<u64>,
    current: Option<u64>,
    elapsed_usec: u64,
) -> Option<u32> {
    let (Some(prev), Some(curr)) = (previous, current) else {
        return None;
    };
    if elapsed_usec == 0 {
        return Some(0);
    }
    let delta = curr.saturating_sub(prev);
    let millicores = u128::from(delta)
        .saturating_mul(1_000)
        .checked_div(u128::from(elapsed_usec))
        .unwrap_or(0);
    Some(u32::try_from(millicores).unwrap_or(u32::MAX))
}

fn rate_bytes_per_sec(previous: u64, current: u64, elapsed_usec: u64) -> u64 {
    if elapsed_usec == 0 {
        return 0;
    }
    let delta = current.saturating_sub(previous);
    let rate = u128::from(delta)
        .saturating_mul(1_000_000)
        .checked_div(u128::from(elapsed_usec))
        .unwrap_or(0);
    u64::try_from(rate).unwrap_or(u64::MAX)
}

/// `usage_usec` from cgroup v2 `cpu.stat`.
pub(crate) fn parse_cgroup_cpu_usec(stat: &str) -> Option<u64> {
    stat.lines()
        .find_map(|line| line.strip_prefix("usage_usec "))
        .and_then(|value| value.trim().parse().ok())
}

/// Guest busy CPU microseconds from `/proc/stat`'s aggregate `cpu` line:
/// `user + nice + system + irq + softirq` (excluding idle, iowait, steal).
pub(crate) fn parse_proc_stat_busy_usec(stat: &str) -> Option<u64> {
    let times = stat
        .lines()
        .find_map(|line| line.strip_prefix("cpu "))?
        .split_whitespace()
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let [user, nice, system, _idle, _iowait, irq, softirq, ..] = times[..] else {
        return None;
    };
    Some(
        user.saturating_add(nice)
            .saturating_add(system)
            .saturating_add(irq)
            .saturating_add(softirq)
            .saturating_mul(MICROSECONDS_PER_TICK),
    )
}

/// `(used_bytes, total_bytes)` from `/proc/meminfo`, preferring
/// `MemTotal - MemAvailable` (matching `free`/`htop`) with a fallback to
/// `MemTotal - (MemFree + Buffers + Cached)`.
pub(crate) fn parse_proc_meminfo(meminfo: &str) -> Option<(u64, u64)> {
    let mut total_kib = None;
    let mut available_kib = None;
    let mut free_kib = None;
    let mut buffers_kib = 0_u64;
    let mut cached_kib = 0_u64;

    for line in meminfo.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(value) = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
        else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total_kib = Some(value),
            "MemAvailable" => available_kib = Some(value),
            "MemFree" => free_kib = Some(value),
            "Buffers" => buffers_kib = value,
            "Cached" => cached_kib = value,
            _ => {}
        }
    }

    let total_kib = total_kib?;
    let available_kib = available_kib
        .or_else(|| {
            free_kib.map(|free| free.saturating_add(buffers_kib).saturating_add(cached_kib))
        })
        .unwrap_or(0);
    let used_kib = total_kib.saturating_sub(available_kib);
    Some((
        used_kib.saturating_mul(1024),
        total_kib.saturating_mul(1024),
    ))
}

async fn read_cgroup_memory(
    current_path: &Path,
    stat_path: &Path,
    max_path: &Path,
) -> Option<(u64, Option<u64>)> {
    let current = read_to_string_opt(current_path)
        .await
        .and_then(|s| s.trim().parse::<u64>().ok())?;
    let inactive_file = read_to_string_opt(stat_path)
        .await
        .and_then(|s| parse_cgroup_inactive_file(&s))
        .unwrap_or(0);
    let max = read_to_string_opt(max_path)
        .await
        .and_then(|s| s.trim().parse::<u64>().ok());
    Some((current.saturating_sub(inactive_file), max))
}

pub(crate) fn parse_cgroup_inactive_file(stat: &str) -> Option<u64> {
    stat.lines()
        .find_map(|line| line.strip_prefix("inactive_file "))
        .and_then(|value| value.trim().parse().ok())
}

/// Parses `/proc/net/dev` into `(rx_bytes, tx_bytes)`.
/// Prefers `cwegress0` when hosted egress is active so tunnel encapsulation on
/// `eth0` is not double-counted; otherwise sums primary interfaces while
/// excluding loopback and container bridge/veth devices.
pub(crate) fn parse_proc_net_dev(table: &str) -> Option<(u64, u64)> {
    let mut cwegress = None;
    let mut sum_rx = 0_u64;
    let mut sum_tx = 0_u64;
    let mut found_any = false;

    for line in table.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        let cols: Vec<&str> = rest.split_ascii_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let (Ok(rx), Ok(tx)) = (cols[0].parse::<u64>(), cols[8].parse::<u64>()) else {
            continue;
        };
        if iface == "cwegress0" {
            cwegress = Some((rx, tx));
            continue;
        }
        if is_ignored_interface(iface) {
            continue;
        }
        sum_rx = sum_rx.saturating_add(rx);
        sum_tx = sum_tx.saturating_add(tx);
        found_any = true;
    }

    cwegress.or_else(|| found_any.then_some((sum_rx, sum_tx)))
}

fn is_ignored_interface(name: &str) -> bool {
    name == "lo"
        || name == "docker0"
        || name.starts_with("veth")
        || name.starts_with("br-")
        || name.starts_with("tailscale")
        || name.starts_with("wg")
}

#[cfg(target_os = "linux")]
fn read_disk_usage(path: &Path) -> Option<(u64, u64)> {
    let stat = rustix::fs::statvfs(path).ok()?;
    let frsize = stat.f_frsize;
    let total = stat.f_blocks.saturating_mul(frsize);
    let avail = stat.f_bavail.saturating_mul(frsize);
    Some((total.saturating_sub(avail), total))
}

#[cfg(not(target_os = "linux"))]
fn read_disk_usage(_path: &Path) -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_and_computes_millicores() {
        let stat1 = "cpu  100 0 50 1000 10 2 3 0 0 0\ncpu0 50 0 25 500 5 1 1 0 0 0\n";
        let stat2 = "cpu  200 0 100 1050 10 2 3 0 0 0\n";
        let t1 = parse_proc_stat_busy_usec(stat1).expect("stat1");
        let t2 = parse_proc_stat_busy_usec(stat2).expect("stat2");
        // Delta = 150 ticks = 1_500_000 usec over 2_000_000 usec wall => 750 millicores.
        assert_eq!(
            cpu_millicores_delta(Some(t1), Some(t2), 2_000_000),
            Some(750)
        );
        // Counter reset must not underflow.
        assert_eq!(cpu_millicores_delta(Some(t2), Some(t1), 2_000_000), Some(0));
    }

    #[test]
    fn parses_cgroup_cpu_stat() {
        let stat = "usage_usec 4500000\nuser_usec 4000000\nsystem_usec 500000\n";
        assert_eq!(parse_cgroup_cpu_usec(stat), Some(4_500_000));
        assert_eq!(parse_cgroup_cpu_usec("user_usec 10\n"), None);
    }

    #[test]
    fn parses_meminfo_preferring_available() {
        let info = "MemTotal:        4194304 kB\nMemFree:         1048576 kB\nMemAvailable:    2621440 kB\nBuffers:          102400 kB\nCached:           524288 kB\n";
        let (used, total) = parse_proc_meminfo(info).expect("meminfo");
        assert_eq!(total, 4194304 * 1024);
        assert_eq!(used, (4194304 - 2621440) * 1024);

        let fallback = "MemTotal:        2097152 kB\nMemFree:          524288 kB\nBuffers:          131072 kB\nCached:           393216 kB\n";
        let (used_fb, total_fb) = parse_proc_meminfo(fallback).expect("fallback");
        assert_eq!(total_fb, 2097152 * 1024);
        assert_eq!(used_fb, (2097152 - 524288 - 131072 - 393216) * 1024);
    }

    #[test]
    fn parses_proc_net_dev_preferring_cwegress0_and_ignoring_bridges() {
        let table = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   10000     100    0    0    0     0          0         0    10000     100    0    0    0     0       0          0
  eth0:  900000     500    0    0    0     0          0         0   400000     300    0    0    0     0       0          0
cwegress0: 123456    90    0    0    0     0          0         0    65432      80    0    0    0     0       0          0
docker0: 555555     200    0    0    0     0          0         0   555555     200    0    0    0     0       0          0
veth1a:  777777     100    0    0    0     0          0         0   777777     100    0    0    0     0       0          0
";
        assert_eq!(parse_proc_net_dev(table), Some((123_456, 65_432)));

        let no_egress = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   10000     100    0    0    0     0          0         0    10000     100    0    0    0     0       0          0
  eth0:  900000     500    0    0    0     0          0         0   400000     300    0    0    0     0       0          0
docker0: 555555     200    0    0    0     0          0         0   555555     200    0    0    0     0       0          0
";
        assert_eq!(parse_proc_net_dev(no_egress), Some((900_000, 400_000)));
    }

    #[test]
    fn ring_buffer_bounds_15m_and_rolls_up_1h_and_6h() {
        let mut ring = MetricsRing::default();
        for i in 0..500_i64 {
            ring.push(RawSample {
                timestamp_ms: i * 2_000,
                guest_cpu_millicores: Some(500),
                container_cpu_millicores: Some(250),
                guest_memory_used_bytes: Some(1024),
                guest_memory_total_bytes: Some(4096),
                container_memory_used_bytes: Some(512),
                container_memory_total_bytes: Some(2048),
                disk_used_bytes: 100,
                disk_total_bytes: 1000,
                net_rx_bytes_per_sec: 1000,
                net_tx_bytes_per_sec: 500,
            });
        }
        let s15 = ring.snapshot(v1::MetricsWindow::MetricsWindow15m, true);
        assert_eq!(s15.samples.len(), CAPACITY_15M);
        assert_eq!(s15.samples[0].cpu_millicores, 500);
        assert_eq!(s15.samples[0].memory_used_bytes, 1024);

        let s15_container = ring.snapshot(v1::MetricsWindow::MetricsWindow15m, false);
        assert_eq!(s15_container.samples[0].cpu_millicores, 250);
        assert_eq!(s15_container.samples[0].memory_used_bytes, 512);

        let s1h = ring.snapshot(v1::MetricsWindow::MetricsWindow1h, true);
        assert_eq!(s1h.interval_seconds, 15);
        assert!(!s1h.samples.is_empty());
        assert!(s1h.samples.len() <= CAPACITY_1H + 1);

        let s6h = ring.snapshot(v1::MetricsWindow::MetricsWindow6h, true);
        assert_eq!(s6h.interval_seconds, 60);
        assert!(!s6h.samples.is_empty());
        assert!(s6h.samples.len() <= CAPACITY_6H + 1);
    }
}
