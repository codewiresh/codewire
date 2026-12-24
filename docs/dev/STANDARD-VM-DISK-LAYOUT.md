# Standard VM Dual-Layout Disk Design (`#7265`)

This document records the shipped disk layout and invariants for hosted `standard` Sandbox VMs (`cw __pod-runtime` + `codewire-vmm-guest-probe`).

## Overview

A `standard` Sandbox keeps all VM writable state inside one Kubernetes PVC (`/state/runtime/`) so CSI `VolumeSnapshot` captures remain atomic and crash-consistent.

Two writable disk layouts are supported simultaneously with zero downtime:

1. **Unified 1-disk layout (default for all new `standard` Sandboxes):**
   - One sparse thin-allocated ext4 image at `runtime/vms/<POD_VM_ID>/disks/state.raw` (`-O verity -m 0`, attached to Cloud Hypervisor as `id=cw-state,serial=CWSTATE1,sparse=on`).
   - Sized to the full writable disk budget `state_disk_bytes + root_disk_bytes + docker_disk_bytes.unwrap_or(0)` (matching `usable_volume_mib(disk_gib)` without changing Pod env var contracts or Kubernetes admission policies).
   - No `disks/docker.raw` and no `generations/<gen>/root.raw` are created or attached.
   - Inside the guest, PID 1 mounts `CWSTATE1` at `/state` (`MS_NOSUID | MS_NODEV`) and bind-mounts:
     - `/state/generations/<root_generation>` -> `/generation` (`MS_NOSUID | MS_NODEV`) for overlayfs upper/work, `/tmp` (`/generation/workspace-tmp`), `image-build`, `install.state`, and `workspace-plan.json`.
     - `/state/docker` -> `/var/lib/docker` (when Docker is enabled; remounted without `MS_NOSUID | MS_NODEV` to match legacy `mount_docker_data`).
   - Workspace, home, root overlay, `/tmp`, and Docker share the entire PVC headroom so no workload hits premature per-sub-image `ENOSPC` while the PVC has free space.
   - Guest PID 1 pre-freeze and idle `FITRIM` (`crates/codewire-vmm-guest-probe/src/guest/trim.rs`, `#7359`) and pre-freeze `syncfs` (`checkpoint.rs`) target `/state` once, covering the entire unified ext4 superblock without redundant scans.

2. **Legacy 3-disk layout (preserved for existing Sandboxes, snapshots, and checkpoints):**
   - Separate sparse ext4 images `disks/state.raw` (`CWSTATE1`), `generations/<gen>/root.raw` (`CWROOT1`), and optional `disks/docker.raw` (`CWDOCKER1`), each sized to its individual `CODEWIRE_VM_*_DISK_MIB` budget.
   - Continues to boot, resize, snapshot, restore, fork, hibernate, syncfs, and `FITRIM` across all three mounts identically.
   - Local VMs (Linux and macOS VZ) always use the legacy multi-disk layout and never enable unified mode.

## Invariants

- **Deterministic, fail-closed host detection (`pod_runtime::detect_hosted_disk_layout`):**
  - Brand-new PVCs (no `state.json`, no `docker.raw`, no `generations/*/root.raw`) select `Unified`.
  - Any PVC containing `disks/docker.raw`, any `generations/<gen>/root.raw`, or a legacy `state.json` (`unified_disk: false` or omitted) selects `Legacy`.
  - Any hybrid state (`state.json` recording `unified_disk: true` alongside `docker.raw` or any `root.raw`, or symlinks on those paths) fails closed with `PodRuntimeError::ConflictingDiskLayout`.
- **Explicit, host-only guest selection (`HostedDiskLayout`):**
  - `CloudHypervisorConfig::new_unified` writes `codewire.disk_layout=unified:<64-hex-root-generation>` to `--cmdline` (only when `hosted_egress` is set and both `root_disk` and `docker_disk` are `None`).
  - Guest PID 1 parses `/proc/cmdline` fail-closed: absent selects `Legacy`; duplicate or malformed tokens fail boot; `Unified` requires `seed.hosted()`, verifies `setup.root_generation` agreement when `setup.raw` is attached, and fails closed if `CWROOT1` or `CWDOCKER1` is unexpectedly attached.
  - `Seed::FORMAT_VERSION` and `GUEST_RUNTIME_ABI_MARKER` remain unchanged.
- **Image generation upgrades & rollbacks:**
  - Host tracks initialized unified generations via the existing `generations/<gen>/` directory (with no `root.raw`). A new generation (or a retry after a crash before `setup.raw` is discarded) attaches `generations/<gen>/setup.raw`; a replay omits `setup.raw`.
  - Because the generation identifier is passed explicitly via `codewire.disk_layout=unified:<gen>`, upgrades and rollbacks bind-mount `/state/generations/<gen>` cleanly without a mutable pointer file.
- **Resize (`runner/disk_growth.rs`):**
  - Unified PVCs grow only `state.raw` up to `settings.unified_disk_bytes()` (`set_len` + confined `e2fsck -p -f` + `resize2fs`) across CSI `st_dev` changes; shrinking fails closed.
  - Legacy PVCs grow `state.raw`, optional `docker.raw`, and `generations/<gen>/root.raw` to their individual targets.
- **Snapshots, clearing, and `#7242` / `#6647` checkpoints:**
  - `cw __snapshot-clear --standard-vm` continues to clear logins and environment-bound trees inside `state.raw` and punch free blocks while preserving `workspace/`, `generations/<gen>/`, and `docker/` intact.
  - `cw __snapshot-clear --standard-vm-live-checkpoint` (`#7242`) verifies `state.raw` without mutating it, validates exact `snapshot-checkpoint/` and `checkpoints/snapshot/` entry sets and digests, and accepts optional `unified_disk: true` in `record.json`.
  - `HibernateRecord` and `RestoreBoot` record `unified_disk` (defaulting to `false` when absent in legacy records); `admit_record_in`, `admit_restore`, and `cloud_hypervisor_restore::admit_and_rewrite` refuse cross-layout or resized restores and fall back cleanly to cold boot.
- **Zero host capability changes:**
  - Pod containers continue running non-root with `capabilities: { drop: ["ALL"] }`; guest PID 1 performs bind-mounts, `syncfs`, and `FITRIM` inside KVM.

## Swap and `overlayfs` behavior (`#8533`)

- **Why `swapon` on `/` fails with `EINVAL`:**
  - The workspace container's root filesystem (`/`) is an `overlayfs` mount. Linux does not support `swapon(2)` on `overlayfs` and rejects swapfiles created under `/` with `EINVAL`.
  - `/workspace` and `/tmp` are backed by the guest's ext4 filesystem (`CWSTATE1` in unified layout; `CWSTATE1` and `CWROOT1` in legacy layout), so `swapon` technically succeeds on files placed under `/workspace` or `/tmp`.
- **Default compressed in-RAM swap (`/dev/zram0`):**
  - Starting with guest kernel `6.18.48-codewire7` (`CONFIG_ZRAM=y`, `CONFIG_ZSMALLOC=y`, `CONFIG_ZRAM_BACKEND_LZ4=y`, `CONFIG_ZRAM_BACKEND_ZSTD=y`, `CONFIG_ZRAM_DEF_COMP="lz4"`), guest PID 1 (`crates/codewire-vmm-guest-probe/src/guest/zram.rs`) automatically enables `/dev/zram0` at 50% of guest RAM (preferring `lz4`, falling back to `zstd`, priority `100`, `vm.page-cluster=0`) before starting the workspace container.
  - Because swapped pages stay compressed in guest RAM, `zram0` causes zero host/LINSTOR disk I/O, never persists in-memory secrets onto persistent volumes or snapshots/forks, remains encrypted under AMD SEV-SNP, and is captured atomically by Cloud Hypervisor hibernate/snapshot.
  - On older kernels without `CONFIG_ZRAM` (`codewire6` and earlier), guest PID 1 skips zram setup without failing boot.
- **Avoid persistent swapfiles on `/workspace`:**
  - Although creating a swapfile on `/workspace` works around the `overlayfs` `EINVAL`, disk-backed swap on `/workspace` is strongly discouraged: it causes LINSTOR/DRBD write amplification, bloats thin-pool extents until `FITRIM`, and persists in-memory secrets onto persistent storage and snapshots/forks.
  - If an older kernel without `zram0` needs emergency headroom for a memory-burst workload, prefer resizing the sandbox to more RAM, or use a temporary swapfile under `/tmp` (or remove any `/workspace` swapfile before taking snapshots).
