# Local MicroVM Benchmarks (`cw --local`)

Reproducible lifecycle, `exec` latency, and workspace I/O benchmarks for Codewire local microVMs (`cw --local`) on Linux KVM (Cloud Hypervisor) and Apple Silicon macOS (Apple `Virtualization.framework`), with optional side-by-side comparison against Docker Sandbox (`sbx`) and [Bencher Metric Format (BMF)](https://bencher.dev/docs/reference/bencher-metric-format/) export for regression tracking.

## Summary Results (`2 vCPU / 4 GiB RAM`, cached default images)

### Apple Silicon macOS (`Virtualization.framework`)

| Metric | **Codewire (`cw --local`, p50)** | Docker Sandbox (`sbx v0.57.0`, p50) | Ratio |
|---|---:|---:|---|
| **Cold create → first `exec` (TTI)** | **2,057.6 ms** *(min 2,016.8)* | 2,914.1 ms *(min 2,799.6)* | **`cw` 1.42× faster** |
| **Cold create → ready** | **2,023.3 ms** *(min 1,972.5)* | 2,648.3 ms *(min 2,606.4)* | **`cw` 1.31× faster** |
| **Steady-state `exec` (`true`, N=20)** | **27.5 ms** *(min 22.5)* | 141.0 ms *(min 132.6)* | **`cw` 5.13× faster** |
| **Steady-state `exec` (`echo ok`, N=20)** | **24.3 ms** *(min 21.3)* | 143.1 ms *(min 129.3)* | **`cw` 5.89× faster** |
| **Workspace 500 small files** | **178.8 ms** *(live virtio-fs)* | 295.7 ms *(async sync)* | **`cw` 1.65× faster** |
| **64 MiB `fdatasync` write** | 1,836.3 MB/s *(live virtio-fs)* | 3,071.2 MB/s *(guest ext4 + async sync)* | `sbx` 1.67× *(no live host sync)* |
| **Stop → Resume → first `exec`** | 1,015.7 ms *(min 974.3)* | **732.3 ms** *(min 714.6)* | `sbx` 1.39× |
| **Graceful stop** | 563.3 ms *(min 495.9)* | **295.3 ms** *(min 258.9)* | `sbx` 1.91× |
| **Destroy running VM** | 359.1 ms *(min 344.1)* | **291.3 ms** *(min 269.1)* | ~tied (`+68 ms`) |
| **Offline / Zero-account / Headless SSH** | **Yes** | **No** *(Docker login + Keychain required)* | **`cw`** |

Raw data: [`results/2026-12-25-macos-arm64-vz.json`](results/2026-12-25-macos-arm64-vz.json)

### Linux x86_64 KVM (Cloud Hypervisor)

| Metric | **Codewire (`cw --local`, p50)** | Docker Sandbox (`sbx v0.57.0`, p50) | Ratio |
|---|---:|---:|---|
| **Cold create → first `exec` (TTI)** | **3,473.3 ms** *(min 2,874.7)* | 3,974.5 ms *(min 3,797.5)* | **`cw` 1.14× faster** |
| **Cold create → ready** | **3,005.1 ms** *(min 2,703.1)* | 3,823.9 ms *(min 3,621.7)* | **`cw` 1.27× faster** |
| **Stop → Resume → first `exec`** | **2,105.0 ms** *(min 2,089.7)* | 2,347.1 ms *(min 1,981.5)* | **`cw` 1.12× faster** |
| **Steady-state `exec` (`true`, N=20)** | **51.6 ms** *(min 42.4)* | 136.5 ms *(min 127.5)* | **`cw` 2.64× faster** |
| **Steady-state `exec` (`echo ok`, N=20)** | **48.4 ms** *(min 42.8)* | 139.4 ms *(min 129.2)* | **`cw` 2.88× faster** |
| **64 MiB `fdatasync` write** | **1,641.0 MB/s** *(live virtiofs)* | 235.3 MB/s *(async sync)* | **`cw` 6.97× faster** |
| **Workspace 500 small files** | 122.0 ms *(live virtiofs)* | 111.0 ms *(async sync)* | ~tied |
| **Graceful stop** | 1,590.4 ms *(min 625.2)* | **205.3 ms** *(min 198.2)* | `sbx` 7.75× |
| **Destroy running VM** | 398.8 ms *(min 342.2)* | **213.2 ms** *(min 196.1)* | `sbx` 1.87× |
| **Offline / Zero-account** | **Yes** | **No** *(Docker login + OS keyring required)* | **`cw`** |

Raw data: [`results/2026-12-25-linux-x86_64-kvm.json`](results/2026-12-25-linux-x86_64-kvm.json)

## Reproducing

Run the harness on Linux KVM or Apple Silicon macOS (Python 3.9+, stdlib only):

```bash
# Benchmark Codewire local VMs only
python3 benchmarks/local-vm/run.py --subject cw --out my-results.json

# Compare Codewire against Docker Sandbox (requires `sbx` logged in)
python3 benchmarks/local-vm/run.py --subject both --out my-results.json

# Also emit Bencher Metric Format (BMF) JSON for regression tracking
python3 benchmarks/local-vm/run.py --subject cw --out my-results.json --bmf my-results.bmf.json

# Convert an existing results JSON to Bencher Metric Format (BMF)
python3 benchmarks/local-vm/run.py --to-bmf benchmarks/local-vm/results/2026-12-25-macos-arm64-vz.json --bmf out.bmf.json
```

## Methodology & Disclosures

- **Warm daemon & cached default images:** Each subject runs one warm-up cycle before timed iterations so background supervisors/daemons are running and default workspace images are cached locally (zero network pulls during timed runs).
- **Sample sizes:** **N=5** full VM lifecycles (`create`, `stop`, `start`/resume, `rm`, workspace I/O) and **N=20** steady-state `exec` calls; all tables report `min / p50 / mean / max`.
- **Non-TTY piped `exec`:** Steady-state `exec` benchmarks invoke commands non-interactively via pipes (`stdin=/dev/null`), matching how coding agents and scripts call `cw exec` and `sbx exec`.
- **Disk durability (`fsync` parity):** Both Cloud Hypervisor (Linux) and Apple `Virtualization.framework` (macOS, `synchronizationMode: .fsync`) use `fsync()` durability on guest block devices.
- **Workspace storage model:** Codewire mounts the host workspace live via coherent `virtiofs` / `virtio-fs` (writes are immediately visible on the host). Docker Sandbox writes to guest-local ext4 and synchronizes files asynchronously with the host.
- **On-demand nested Docker:** Codewire socket-activates guest-local `dockerd` on first connection (`--host=fd://`), so plain shell lifecycle benchmarks do not boot an idle Docker daemon unless a `docker` command runs.
