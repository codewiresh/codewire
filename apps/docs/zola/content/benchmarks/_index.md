---
title: Benchmarks
description: Reproducible Burst-100 Time to Interactive (TTI), warm snapshot boot, and live VM fork/checkpoint latency harnesses for Codewire microVMs, plus independent ComputeSDK leaderboard results.
weight: 36
sort_by: weight
---

This section holds reproducible harnesses for measuring Codewire startup, warm snapshot boot, live fork, and checkpoint latency against your own organization. Each script creates real `standard` Cloud Hypervisor KVM microVMs, runs a command inside the guest, reports p50/p95/p99 wall-clock timings, and deletes every sandbox in `finally`.

## Independent cross-provider leaderboard

For continuous, third-party comparisons across cloud sandbox providers (cold start, execution round-trip, and concurrency), see the [ComputeSDK benchmarks leaderboard](https://github.com/computesdk/benchmarks).

## What to measure

| Metric | What it captures | Why it matters |
| --- | --- | --- |
| **Burst-100 TTI** | Wall-clock time from `create` until a guest command (`echo ok`) exits `0`, launched across 100 concurrent sandboxes | Shows warm-pool headroom and control-plane tail latency under evaluation or RL fan-out |
| **Snapshot boot latency** | Time from `create --snapshot` until the sandbox is ready with `/workspace` and compiler caches pre-populated | Determines how fast you can spin up pre-built repos without re-running `npm install`, `pip install`, or `cargo build` |
| **Live fork latency (`cw fork`)** | Time to clone a running or suspended VM's memory, running processes, and disk into `N` independent sandboxes | Determines how fast an agent or RL runner can branch a warm build or database state across parallel attempts |
| **In-place checkpoint restore (`cw checkpoint`)** | Time to save and revert a running VM's memory, device state, and disks in place | Lets an eval harness reset a stateful environment between trials without recreating the VM |

## 1. Reproducible Burst-100 TTI harness

This script uses the Python SDK (`pip install codewire`) to launch `CONCURRENCY` sandboxes in parallel (default `100` for Burst-100), wait until each sandbox runs `echo ok`, print p50/p95/p99 Time to Interactive, and delete every created sandbox unconditionally:

```python
import concurrent.futures
import os
import statistics
import time
from codewire import Codewire

CONCURRENCY = int(os.environ.get("BURST_COUNT", "100"))
IMAGE = os.environ.get("BENCH_IMAGE", "workspace")
TTL_SECONDS = 600


def run_one(index: int) -> float:
    start = time.perf_counter()
    with Codewire() as client:
        env = client.environments.create(
            project_spec={
                "schema_version": 1,
                "image": IMAGE,
                "working_directory": "/workspace",
            },
            ttl_seconds=TTL_SECONDS,
            labels={"bench": "burst-tti", "slot": str(index)},
        )
        try:
            env.wait_ready(timeout=180)
            res = env.exec(command=["echo", "ok"])
            if res["exit_code"] != 0:
                raise RuntimeError(f"probe failed: exit {res['exit_code']}")
            return time.perf_counter() - start
        finally:
            env.remove()


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((p / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


if __name__ == "__main__":
    with concurrent.futures.ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
        timings = list(pool.map(run_one, range(CONCURRENCY)))
    print(f"count={len(timings)} image={IMAGE}")
    print(f"p50={statistics.median(timings):.3f}s")
    print(f"p95={percentile(timings, 95):.3f}s")
    print(f"p99={percentile(timings, 99):.3f}s")
```

Run it with an organization [API key](@/organizations/api-keys.md):

```sh
export CODEWIRE_API_KEY="cw_..."
export CODEWIRE_ORGANIZATION_ID="..."   # from cw org list
BURST_COUNT=100 python3 burst_tti.py
```

{% aside(kind="note") %}
Make sure your organization's concurrent sandbox quota covers `BURST_COUNT`, or start with `BURST_COUNT=10` to verify your credentials and warm-pool behavior before scaling up to `100`.
{% end %}

## 2. Reproducible snapshot and live-fork latency harness

Measure warm disk-snapshot boot, direct live forks (`cw fork`), and in-place VM checkpoints (`cw checkpoint`) with `cw`:

```sh
# 1. Create a base sandbox, warm /workspace, and capture a reusable disk snapshot
cw create --cloud --name bench-base --image workspace --no-profile --ttl 1h
cw exec --in bench-base -- sh -c "dd if=/dev/zero of=/workspace/warm.bin bs=1M count=64 status=none"
cw stop bench-base
cw --cloud snapshot create bench-base --name bench-warm

# 2. Time a fresh boot from the warm snapshot
time cw create --cloud --name bench-snap-1 --snapshot bench-warm --no-profile --ttl 30m
time cw exec --in bench-snap-1 -- echo ok

# 3. Time live memory + disk fan-out with cw fork (up to 16 forks per call)
time cw --cloud fork bench-snap-1 --count 4 --name-prefix bench-fork --ttl 30m

# 4. Time in-place VM checkpoint save and restore
time cw --cloud checkpoint save bench-snap-1 --name ckpt-1
cw exec --in bench-snap-1 -- rm -f /workspace/warm.bin
time cw --cloud checkpoint restore ckpt-1 --env bench-snap-1 --yes
cw exec --in bench-snap-1 -- ls -lh /workspace/warm.bin

# 5. Clean up every scratch resource by exact name
for env in bench-base bench-snap-1 bench-fork-1 bench-fork-2 bench-fork-3 bench-fork-4; do
  cw rm --cloud --yes "$env"
done
cw --cloud snapshot rm bench-warm
```

## 3. Android 15 Emulator nested KVM benchmark (`-accel on` vs `-accel off`) {#android-15-emulator-nested-kvm-benchmark}

Measured on a `4 vCPU / 16 GiB RAM / 60 GiB disk` (`$0.126/hr`) cloud sandbox with nested KVM enabled (`codewire.nested_kvm=1`, `/dev/kvm` mode `0666`), running as the default `codewire` user (UID 1000) with Android Emulator `37.3.10` (build `16970787`), `system-images;android-35;google_apis;x86_64`, and the `pixel_6` profile (`1080×2400`, SwiftShader indirect GPU). Each passing run boots to `sys.boot_completed=1`, launches `android.settings.SETTINGS`, and asserts a rendered screen frame delta via `adb exec-out screencap -p`:

| Mode | Status | Boot completed | Time to first interaction | Full test duration | Settings frame delta | Compute cost |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `-accel on` (warm userdata) | **Pass** | **45.18 s** | **67.81 s** | **74.74 s** | **100.0%** | **$0.00262** |
| `-accel on` (cold `-wipe-data`, run 1) | **Pass** | **79.91 s** | **121.06 s** | **126.37 s** | **15.4%** | **$0.00442** |
| `-accel on` (cold `-wipe-data`, run 2) | **Pass** | **80.92 s** | **92.09 s** | **96.82 s** | **100.0%** | **$0.00339** |
| `-accel off` (default) | Refused (`rc=1`) | — | — | — | — | — |
| `-accel off` (`ANDROID_I_WANT_MY_TCG=yes`) | Timeout (`>600 s`) | `>600 s` | never reached | `>600 s` | — | `>$0.02100` |

Key observations:

- **`emulator -accel-check` passes as `codewire` (UID 1000):** `KVM (version 12) is installed and usable.` (exit code `0`).
- **`/dev/vhost-net` is optional:** `/dev/vhost-net` is not exposed in the guest and is not needed; the Android Emulator uses userspace SLIRP networking cleanly with zero `/dev/vhost-net` errors.
- **Concurrent two-PR snapshot isolation:** capturing a warm disk snapshot took `17 s` and cloning two concurrent PR sandboxes from it took `4 s` wall-clock (`3.2 s` and `3.3 s`). Killing, deleting, and recreating the AVD while mutating `/workspace/.gradle` in PR 1 left PR 2 unaffected (`45.71 s` boot, `68.90 s` to Settings with `100.0%` frame delta, warm Gradle cache intact).

See the [Android CI preset recipe and state persistence matrix](@/environments/presets.md#android-ci-preset-nested-kvm) and the reproducible harness in [`benchmarks/android-kvm/`](https://github.com/codewiresh/codewire/tree/main/benchmarks/android-kvm).

## Methodology notes

- **Warm-pool hit vs cold OCI pull:** the default `workspace` image is served from warm pools so hosted `standard` microVMs boot in under a second when capacity is warm. Custom third-party OCI images incur an image pull on first use unless you capture a [warm snapshot](@/environments/presets.md#warm-builds-with-snapshots).
- **Real guest execution:** always include an in-guest command (`echo ok` or your real test runner) in Time to Interactive. Control-plane `200 OK` responses alone omit guest kernel boot, daemon bind, and network readiness.
- **Isolation parity:** every timed Codewire sandbox is a full hardware-virtualized Cloud Hypervisor KVM microVM with its own Linux kernel, `systemd`, and isolated Docker daemon. See [MicroVMs vs containers](@/comparisons/microvms-vs-containers.md) for what that boundary gives you compared to shared-kernel containers.
