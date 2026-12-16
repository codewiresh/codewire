# Local VMs on Linux

Local VMs on a Linux host run under Cloud Hypervisor (`docs/dev/LINUX-LOCAL-VMS.md`).
This file holds the Linux steps that differ from the Mac's
([local-vm-mac.md](local-vm-mac.md)). The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-16.

| ID | Linux |
| --- | --- |
| `linux-vm-image-disk` | not yet observed (#4646 trial branch) |
| `linux-vm-systemd` | observed on `origin/main` (`434fbf03fb`, #6880) and v0.4.58 (`a52f17f14c`); macOS twin `mac-vm-systemd` observed on v0.4.80 (`212e0a8e0b`, [local-vm-mac.md](local-vm-mac.md)) |
| `linux-vm-wasm-runner` | not yet observed |
| `browser-wasm-playground` | not yet observed |
| `linux-vm-setup-logs` | observed on Linux with signed runtime `5269a726bb9b` (#5475); macOS twin `mac-vm-setup-logs` observed on v0.4.85 (`9176f6c5fc`, [local-vm-mac.md](local-vm-mac.md)) |

## `linux-vm-image-disk`: one shared image disk per image (#4646)

On the #4646 trial branch only: a built `cw` from `feat/image-disk-4646`.
The design is `private-docs: designs/2026-11-14-local-shared-image-disk.md`.
Here the builder guest runs under Cloud Hypervisor; the Mac's twin is
`mac-vm-image-disk`.

- **Entry points:** `cw create --local`.
- **States to exercise:**
  - the first create from an image never used on this host, which builds the image disk;
  - a second create from the same image, which builds nothing;
  - a builder killed mid-build, after which the next create builds again;
  - the staged disk swapped before the builder exits, after which nothing is promoted;
  - an image disk removed by hand, and the error a start then gives;
  - a VM from before the change;
  - collection once nothing names the disk.
- **Driving it:** no command yet beyond `cw create --local`. Each step is in
  the design's acceptance journey (section 10).
- **Proof:**
  - the first create names "Preparing the image" and the build;
  - the second create's time is recorded with no build;
  - a file written under `/usr` in A is absent in B;
  - S0's `guest_stages` and `vm_started` lines give the times.
- **Observed:** not yet observed.

## `linux-vm-systemd`: default local VM boots systemd as workspace PID 1 (#6880)

The contract is [../dev/SYSTEMD-WORKSPACE.md](../dev/SYSTEMD-WORKSPACE.md)
("On local VMs"). The Mac twin is `mac-vm-systemd` in
[local-vm-mac.md](local-vm-mac.md).

- **Entry points:** `cw create --local`, `cw --local run`, `cw --local shell`, `cw --local stop`, `cw --local start`.
- **States to exercise:**
  - a default `cw create --local` (using `codewire_workspace_image::PUBLIC_IMAGE`) boots `/sbin/init` (`systemd`) as workspace container PID 1;
  - `systemctl is-system-running` and `systemctl --user is-system-running` both report `running` (or `degraded` with zero unexpected failed units) immediately on the first session without manual `XDG_RUNTIME_DIR` setup;
  - `codewire-daemon.service`, `docker.service`, and `systemd-machine-id-commit.service` are masked, while guest-managed Docker (when enabled) and credential forwarding keep working;
  - `cw --local stop` shuts systemd down cleanly within its bounded grace and `cw --local start` brings systemd back up;
  - an explicit custom non-systemd `--image` override (e.g. `alpine` or `ubuntu:24.04`) still boots cleanly in `image` mode without systemd.
- **Driving it:**
  1. `cw create --local --name linux-systemd --path-mode empty --yes`
  2. `cw run --in linux-systemd --no-tty -- sh -c 'ps -p 1 -o comm=; systemctl is-system-running; systemctl --user is-system-running; systemctl is-enabled codewire-daemon.service || true'`
  3. `cw --local stop linux-systemd && cw --local start linux-systemd`
  4. `cw run --in linux-systemd --no-tty -- systemctl --user is-system-running`
  5. `cw create --local --name linux-custom --image alpine:3.20 --no-docker --path-mode empty --yes && cw run --in linux-custom --no-tty -- echo custom-ok`
  6. `cw --local rm --yes <linux-systemd-id> && cw --local rm --yes <linux-custom-id>`
- **Proof:**
  - `ps -p 1 -o comm=` prints `systemd`;
  - `systemctl is-system-running` and `systemctl --user is-system-running` both succeed on first boot and after `stop`/`start`;
  - `codewire-daemon.service` reports `masked`;
  - the custom `--image` VM creates and prints `custom-ok`.
- **Observed:**
  - Linux `7.2.15-arch1-1 x86_64` (Cloud Hypervisor), 2026-12-06, in an isolated scratch `HOME` / `CODEWIRE_NATIVE_STATE_ROOT` with `cw` (`0.1.0`) and the Linux `x86_64` local VM runtime (`bda82c5c43bf`, `initramfs` SHA-256 `f1997afe25aa...`, kernel `6.18.48-codewire5`, sealed `cw` runtime `95798396c386...`) built from `origin/main` (`434fbf03fbd54ce32c0eae28882c781029f036c3`, using the unified `ghcr.io/codewiresh/workspace` digest pinned at `434fbf03fb`):
    - **Default systemd VM (`linux-systemd`, ID `e91889f4-8184-49f8-8010-bbb4171b5592`):** `cw create --local --name linux-systemd --path-mode empty --yes` succeeded in 172.9 s (`2m 52s`: 2m 32s cold image pull and shared image disk build; VM start 5.5 s; workspace boot 1.8 s). First-boot `cw run --in linux-systemd --no-tty` observed `ps -p 1 -o comm=` = `systemd`, `uid=1000` (`codewire`), `XDG_RUNTIME_DIR=/run/user/1000`, `/run/user/1000/bus` present, `stat -fc %T /sys/fs/cgroup` = `cgroup2fs`, `systemctl is-system-running` = `running` (rc=0, 0 failed units), `systemctl --user is-system-running` = `running` (rc=0, 0 failed units), `systemd-run --user --pipe --wait echo user-unit-ok` succeeded (`user-unit-ok`, exit 0), `codewire-daemon.service` = `masked`, `docker.service` = `masked-runtime`, `systemd-machine-id-commit.service` = `masked-runtime`, guest-managed Docker answered `29.9.2`, and `sudo -n systemctl is-system-running` = `running` with `CapBnd=00000100a80c25fb` (`CAP_SYS_ADMIN` bit 21 cleared; `CAP_SYS_PTRACE` and `CAP_CHECKPOINT_RESTORE` set per #7126).
    - **Stop and restart:** `cw --local stop linux-systemd` stopped cleanly in 3.4 s (`state=stopped`); `cw --local start linux-systemd` restarted in 9.9 s (VM start 4.9 s, workspace boot 1.8 s, `state=running`), with `ps -p 1 -o comm=` = `systemd`, `XDG_RUNTIME_DIR=/run/user/1000`, `systemctl is-system-running` = `running` (0 failed units), `systemctl --user is-system-running` = `running` (0 failed units), and `codewire-daemon.service` = `masked`.
    - **Custom non-systemd `--image` override (`ghcr.io/linuxcontainers/alpine:3.20 --no-docker`; `docker.io` unreachable on this host):** `linux-custom` (ID `77c097be-cb2c-4b10-849d-042969229b32`) created in 20.4 s (image prep 3.6 s, workspace boot 2.0 s), `cw run --in linux-custom --no-tty -- echo custom-ok` printed `custom-ok`, `/proc/1/comm` = `init` (ordinary `image` mode, not `systemd`), and `XDG_RUNTIME_DIR` was unset.
    - **Exact-ID cleanup:** `cw --local rm --yes e91889f4-8184-49f8-8010-bbb4171b5592` (3.7 s) and `cw --local rm --yes 77c097be-cb2c-4b10-849d-042969229b32` (3.2 s) removed both VMs; `cw --local ls --output json` returned `[]`, and the isolated scratch supervisor and scratch directories were removed with zero stray processes or systemd scopes.
    - **Not yet observed on Linux:** credential forwarding with a local profile in the Linux systemd VM (this Linux walk ran with `Credentials: none`; observed on macOS in `mac-vm-systemd`, [local-vm-mac.md](local-vm-mac.md)).
  - Linux `7.2.15-arch1-1 x86_64` (Cloud Hypervisor), 2026-12-05, in an isolated scratch `HOME` with released `cw v0.4.58` (`a52f17f14c4a55b7af6eb4fe834bf2ace65eb0b8`, signed local runtime `5269a726bb9b`, pinning the same `ghcr.io/codewiresh/workspace` digest `sha256:6a7d8587aba0` as `origin/main` `8061dce63a`):
    - **Default systemd VM (`linux-systemd`, ID `c20b6162-dd7e-4cb0-a697-ebbd6e690a57`):** created in 150 s (143.6 s cold image pull and shared image disk build; workspace boot 921 ms). First-boot `cw run --no-tty` observed `ps -p 1 -o comm=` = `systemd` (`/sbin/init`), `uid=1000` (`codewire`), `XDG_RUNTIME_DIR=/run/user/1000`, `/run/user/1000/bus` present, `systemctl is-system-running` = `running` (0 failed units), `systemctl --user is-system-running` = `running` (0 failed units), `systemd-run --user --pipe --wait echo user-unit-ok` succeeded (`user-unit-ok`, exit 0), `codewire-daemon.service` = `masked`, `docker.service` = `masked-runtime`, `systemd-machine-id-commit.service` = `masked-runtime`, guest-managed Docker answered `29.9.2`, and `sudo -n systemctl is-system-running` = `running` with `CapBnd=00000000a80425fb` (`CAP_SYS_ADMIN` cleared).
    - **Stop and restart:** `cw --local stop linux-systemd` stopped cleanly in 3.9 s (`state=stopped`); `cw --local start linux-systemd` restarted in 7 s (workspace boot 1.2 s, `state=running`), with `ps -p 1 -o comm=` = `systemd`, `XDG_RUNTIME_DIR=/run/user/1000`, `systemctl is-system-running` = `running`, and `systemctl --user is-system-running` = `running`.
    - **Custom non-systemd `--image` fallback (`ghcr.io/linuxcontainers/alpine:3.20`, `sha256:28a33e0390da2b341d05e53803c6766977039baedfc8a82a4910d5acc4755b66`):** without `--no-docker`, create failed closed with `create_guest_docker_tooling_missing`; with `--no-docker`, `linux-custom` (ID `11c0d409-4627-4e7f-b6eb-6046511a64e4`) created in 5.6 s (workspace boot 566 ms), printed `custom-ok`, ran PID 1 `init` (ordinary `image` mode, not `systemd`), and left `XDG_RUNTIME_DIR` unset.
    - **Exact-ID cleanup:** `cw --local rm --yes c20b6162-dd7e-4cb0-a697-ebbd6e690a57` (3.8 s) and `cw --local rm --yes 11c0d409-4627-4e7f-b6eb-6046511a64e4` (2.5 s) removed both VMs; `cw --local ls --output json` returned `[]`.
    - **Not yet observed on Linux:** credential forwarding with a local profile in the Linux systemd VM (this Linux walk ran with `Credentials: none`; observed on macOS in `mac-vm-systemd`, [local-vm-mac.md](local-vm-mac.md)).

## `linux-vm-wasm-runner`: KVM-less local VM under the Wasm Linux runner

- **Entry points:** `crates/codewire-vmm-guest-probe/src/guest/disks.rs` and `crates/codewire-local-vmm/wasm-runner/codewire-wasm-runner.mjs`.
- **States to exercise:**
  - guest disk discovery of `kwblk` devices (`/dev/wd[a-z]`) by `/sys/class/block/wd*/serial` or `codewire.kwblk_serials=wda:SERIAL,...` on the kernel command line;
  - refusal when a required disk serial is absent, duplicated across `vd*` and `wd*` devices, exceeds 64 ASCII-graphic bytes, or when `/proc/cmdline` repeats `codewire.kwblk_serials=`;
  - booting the `aarch64` guest initramfs under `crates/codewire-local-vmm/wasm-runner/codewire-wasm-runner.mjs` with Cloud Hypervisor CLI flags (`--api-socket`, `--vsock`, `--disk`, `--initramfs`, `--cmdline`), refusing `--landlock` and `--seccomp` unless externally confined, answering `/api/v1/vmm.ping`, `/api/v1/vm.info` and `/api/v1/vm.shutdown` (while returning 501 Not Implemented for `/api/v1/vm.add-disk`, `/api/v1/vm.pause`, `/api/v1/vm.resume` and `/api/v1/vm.snapshot`), and bridging binary-safe `hybrid-vsock` streams (`CONNECT <port>` and `<vsock.sock>_<port>`).
- **Driving it:** run `cargo test -p codewire-vmm-guest-probe` and the Wasm runner smoke against `crates/codewire-local-vmm/wasm-runner/codewire-wasm-runner.mjs`.
- **Proof:**
  - `find_disk_by_serial` resolves `/dev/wda`, `/dev/wdb` and `/dev/wdc` from `codewire.kwblk_serials` and rejects duplicates, oversized serials or duplicate `codewire.kwblk_serials=` tokens;
  - `/api/v1/vm.info` reports `"state":"Running"`, `/api/v1/vm.add-disk` returns HTTP 501 Not Implemented, `--landlock` is refused, and `CONNECT <port>` streams arbitrary binary bytes over `AF_VSOCK` to the Wasm guest without UTF-8 corruption.
- **Observed:** not yet observed.

## `browser-wasm-playground`: zero-backend browser Linux playground on `/try`

- **Entry points:** `GET /try`, `GET /try/frame` and `GET /try/assets/{*path}` on `crates/codewire-dashboard-web`.
- **States to exercise:**
  - opening `/try`, which sends `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`, omits `'wasm-unsafe-eval'`, sets no session or CSRF cookies, and embeds `/try/frame` with `sandbox="allow-scripts"` (opaque origin, no `allow-same-origin`) and `allow="cross-origin-isolated"`;
  - opening `/try/frame`, which carries `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, `Cross-Origin-Resource-Policy: same-origin`, and a scoped `Content-Security-Policy` with `script-src 'self' 'wasm-unsafe-eval'` and `frame-ancestors 'self'`, and sets no CSRF or session cookies;
  - bounded `HEAD` and `Range: bytes=start-end` requests against `/try/assets/{*path}`, including `416 Range Not Satisfiable` (`Content-Range: bytes */<total>`) on out-of-bounds or malformed ranges without loading full files into memory;
  - verifying that `/docs` and authenticated dashboard pages still omit `'wasm-unsafe-eval'` from their `Content-Security-Policy`;
  - booting the interactive Wasm kernel in `/try/frame` when `/try/assets/unkernel/web.mjs` is staged, and rendering an explicit unavailable status when the Wasm bundle or browser JSPI is absent.
- **Driving it:** `cargo test -p codewire-dashboard-web` and visiting `/try` in a browser.
- **Proof:**
  - `/try` and `/try/frame` return 200 with exact `COOP`, `COEP` and `CSP` headers, `sandbox="allow-scripts"` without `allow-same-origin`, and no `set-cookie`;
  - `/try/assets/{*path}` answers `206 Partial Content` on valid ranges, `416 Range Not Satisfiable` on invalid ranges, and `200 OK` with empty body on `HEAD`;
  - `/docs` keeps `DOCS_CSP` without `'wasm-unsafe-eval'`.
- **Observed:** not yet observed.

## `linux-vm-setup-logs`: failed `install_command` / startup script tail and `cw logs --setup` (#5475)

- **Entry points:** `cw create --local`, `cw start --local`, `cw logs ENV --setup`.
- **States to exercise:**
  - a local VM create whose `install_command` fails with a known exit code and distinct stdout/stderr lines;
  - verifying `cw create --local` prints the exit status, the last lines of the command's output (sanitized for terminal control characters), and hints `cw logs ENV --setup`;
  - reading the stored `0600` setup log afterwards with `cw logs ENV --setup` (and `cw --local logs ENV --setup`) even after failed-create rollback;
  - verifying `runner-*.log` / `supervisor.log` still contain only closed codes and identifiers (no guest output);
  - verifying output larger than 64 KiB is truncated to the bounded 64 KiB tail.
- **Driving it:** run `cw create --local --name <name> --path-mode empty --yes --install 'echo marker; exit 42'` in an isolated scratch `HOME` / `CODEWIRE_NATIVE_STATE_ROOT`, then `cw logs <name> --setup`.
- **Proof:**
  - failed `cw create` prints exit status `42`, the `marker` line, and `cw logs <name> --setup` as its next-step line (without duplicating it into the error sentence);
  - `cw logs <name> --setup` returns exit status `42` and the `marker` line;
  - setup log file is mode `0600` inside a mode `0700` `setup-logs/` directory and never appears in `logs/runner-*.log` or `logs/supervisor.log`.
- **Observed:**
  - Linux `7.2.15-arch1-1 x86_64` (Cloud Hypervisor), 2026-12-06, in an isolated scratch `HOME` with signed local runtime `5269a726bb9b` and `ghcr.io/linuxcontainers/alpine:3.20` (`--no-docker`):
    - **Base symptom on `cw v0.4.58`:** failing `install_command` captured the bounded setup log and printed the sanitized lines and exit status `42`, but duplicated the next-step hint inside the error sentence (`x Couldn't create fail-walk-1 at "Starting the VM": cw logs fail-walk-1 --setup: setup install_command exited with status 42`).
    - **Fixed development `cw` (with signed runtime `5269a726bb9b`):**
      - Failing `install_command` (`fail-walk-fix`, emitting `\033[31mcompiling-step\033[0m`, `stdout-marker-5475`, `stderr-marker-5475`, exit `42`): exited `1` with `x Couldn't create fail-walk-fix at "Starting the VM": setup install_command exited with status 42`, the sanitized `last lines of setup output:`, and `-> cw logs fail-walk-fix --setup` on its own line (no leaked next step in the sentence, no ANSI escapes).
      - `cw logs fail-walk-fix --setup`, `cw --local logs fail-walk-fix --setup`, `NO_COLOR=1`, and `TERM=dumb` all exited `0` with `# local VM fail-walk-fix · install_command exited with status 42` and the three sanitized lines.
      - File boundaries: `engine/setup-logs` mode `0700`, `failed-create-fail-walk-fix.log` mode `0600` (94 B); `logs/supervisor.log` and `logs/runner-failed-create-fail-walk-fix.log` contained only closed codes (`error_code=guest_start_failed detail=guest_workspace_failed guest_stage=workspace_failed`) and zero guest output.
      - **> 64 KiB truncation (`fail-big-fix`, 3000 filler lines + `FINAL_TAIL_MARKER_5475`, exit `7`):** failed `cw create` printed the last 20 lines ending with `FINAL_TAIL_MARKER_5475` and `(truncated to last 64 KiB)`; `failed-create-fail-big-fix.log` was mode `0600` and capped at `65568` B (32 B header + 64 KiB payload); `cw logs fail-big-fix --setup` showed `(last 64 KiB; earlier output truncated)` ending in `FINAL_TAIL_MARKER_5475`.
      - **Lifecycle replacement, unrelated-error guard, and exact-ID cleanup (`fail-walk-fix`, ID `809ddad0-8134-4759-aea1-6f94138f1864`):** subsequent successful create with `--install 'echo "ok-install-marker-5475"'` removed `failed-create-fail-walk-fix.log`, persisted `env-809ddad0-8134-4759-aea1-6f94138f1864.log` (55 B, mode `0600`, exit `0`), reported `already exists` cleanly on a duplicate create (`create_name_taken`), preserved the setup log across `cw --local stop` and `cw --local start`, and `cw --local rm --yes 809ddad0-8134-4759-aea1-6f94138f1864` removed both the VM and its `env-*.log` (`cw --local ls --output json` returned `[]`).
      - **Sanitizer hardening and post-exit drain walk (2026-12-06, development `cw` on `walk/5475-setup-logs` with signed runtime `5269a726bb9b`):**
        - Failing `install_command` (`walk-fail-5475`, emitting `\033[31mcompiling-step\033[0m`, unterminated `\033]0;unterminated-osc\n`, unterminated `\033[31\n`, `stdout-marker-5475`, and `stderr-marker-5475`, exit `42`): exited `1` with `x Couldn't create walk-fail-5475 at "Starting the VM": setup install_command exited with status 42`, preserved `compiling-step`, `stdout-marker-5475`, and `stderr-marker-5475` without swallowing lines after unterminated escape sequences (zero `0x1b` bytes), and printed `-> cw logs walk-fail-5475 --setup`; `NO_COLOR=1` and `TERM=dumb` `cw logs walk-fail-5475 --setup` both printed `# local VM walk-fail-5475 · install_command exited with status 42` and the sanitized lines.
        - **> 64 KiB truncation (`walk-big-5475`, 3000 filler lines + `FINAL_TAIL_MARKER_5475`, exit `7`):** failed `cw create` printed exit `7`, `(truncated to last 64 KiB)`, the last 20 lines ending in `FINAL_TAIL_MARKER_5475`, and `-> cw logs walk-big-5475 --setup`; `engine/setup-logs` was mode `0700`, `failed-create-walk-big-5475.log` was mode `0600` (`65568` B), `cw logs walk-big-5475 --setup` printed `(last 64 KiB; earlier output truncated)` ending in `FINAL_TAIL_MARKER_5475`, and `logs/supervisor.log` plus `logs/runner-failed-create-walk-big-5475.log` had zero matches for any setup output markers.
        - Subsequent succeeding create of `walk-fail-5475` (`c0e87aa7-ddc0-4452-8584-ce5b2affa412`), `stop`, `start`, and `delete` completed cleanly and left zero environments and zero running processes.
    - **macOS twin:** observed on macOS 27.2.1 `arm64` with `cw v0.4.85` (`9176f6c5fc`, `mac-vm-setup-logs` in [local-vm-mac.md](local-vm-mac.md)).
