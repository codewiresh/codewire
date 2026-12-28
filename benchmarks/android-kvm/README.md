# Android 15 Emulator Nested KVM Benchmark (`metal-v2`)

Reproducible verification and benchmark suite for running the Android 15 (`android-35`) x86_64 Emulator inside Codewire hosted cloud microVMs with nested KVM enabled (`codewire.nested_kvm=1`, `/dev/kvm` mode `0666`), plus a versioned Android CI preset (`codewire.yaml`).

## Summary Results (`4 vCPU / 16 GiB RAM / 60 GiB disk`, `$0.126/hr`)

Measured as the default unprivileged `codewire` user (UID 1000) on AMD EPYC 7C13 (`AMD-V` / `svm`), Android Emulator `37.3.10` (build `16970787`), `system-images;android-35;google_apis;x86_64`, `pixel_6` profile (`1080×2400`, SwiftShader indirect GPU):

| Mode | Status | Boot completed | Time to first interaction | Full test duration | Settings frame delta | Compute cost |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `-accel on` (warm userdata) | **Pass** | **45.18 s** | **67.81 s** | **74.74 s** | **100.0%** | **$0.00262** |
| `-accel on` (cold `-wipe-data`, run 1) | **Pass** | **79.91 s** | **121.06 s** | **126.37 s** | **15.4%** | **$0.00442** |
| `-accel on` (cold `-wipe-data`, run 2) | **Pass** | **80.92 s** | **92.09 s** | **96.82 s** | **100.0%** | **$0.00339** |
| `-accel off` (default) | Refused (`rc=1`) | — | — | — | — | — |
| `-accel off` (`ANDROID_I_WANT_MY_TCG=yes`) | Timeout (`>600 s`) | `>600 s` | never reached | `>600 s` | — | `>$0.02100` |

Raw data: [`results/2026-12-28-metal-v2-android15.json`](results/2026-12-28-metal-v2-android15.json)

### Key findings

1. **`emulator -accel-check` succeeds out of the box as `codewire` (UID 1000):** outputs `KVM (version 12) is installed and usable.` with exit code `0`.
2. **`/dev/vhost-net` is optional and not required:** `/dev/vhost-net` is absent in the guest (`ls /dev/vhost-net` returns `ENOENT`), and Android Emulator runs cleanly with zero `/dev/vhost-net` errors because it uses userspace SLIRP networking by default.
3. **Software TCG (`-accel off`) is unusable for Android 15 CI:** Android Emulator `37.3.10` refuses `-accel off` unless `ANDROID_I_WANT_MY_TCG=yes` is set, and even when forced, TCG failed to reach `sys.boot_completed=1` within 600 seconds (`>7.4×` slower boot than cold KVM, `>13.3×` slower than warm KVM, and `>4.75×` higher compute cost without ever completing).
4. **Concurrent two-PR snapshot isolation verified:** Stopping the warmed base sandbox and capturing a disk snapshot took `17 s`; cloning two concurrent PR sandboxes from that snapshot took `4 s` wall-clock (`3.2 s` and `3.3 s`). Killing, deleting, and recreating the AVD and mutating `/workspace/.gradle` inside PR 1 left PR 2 completely unaffected (PR 2 booted in `45.71 s`, opened Settings in `68.90 s` with `100.0%` frame delta, and preserved its warm Gradle cache intact).

## Reproducing

```sh
# 1. Create a sandbox from the versioned Android 15 preset
cw create --cloud --name android-ci-base --file benchmarks/android-kvm/codewire.yaml --no-profile --ttl 2h --yes

# 2. Run the in-guest verification and benchmark harness as the codewire user
cw --cloud exec --in android-ci-base -- su - codewire -c \
  'python3 /workspace/benchmarks/android-kvm/run.py --accel both --include-warm --force-tcg'

# 3. Clean up by exact name
cw rm --cloud --yes android-ci-base
```

Run the unit tests locally:

```sh
python3 -m unittest discover -s benchmarks/android-kvm -v
```
