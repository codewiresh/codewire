# Arbitrary OCI Image Support on Hosted `standard` Runtime

Status: design note (proposal on `feat/standard-any-oci-image`).

## 1. Problem & Goal

Today `standard_move::create_profile` (`runtime_profile_of`) assigns `standard` (Cloud Hypervisor inside an unprivileged Pod) only when the requested image's manifest digest matches a CI-built dm-verity entry in `SANDBOX_RUNTIME_CONFIG_JSON` (`standard.workspace_disks`). Every other image—`ubuntu:24.04`, `python:3.12`, `alpine:3.21`, or a user's custom Dockerfile built `FROM ghcr.io/codewiresh/workspace`—falls back to legacy `commodity` (Kata).

**Goal:** Boot **any** Linux OCI image (systemd or non-systemd, glibc or musl) on hosted `standard` without falling back to Kata, while preserving every Guard security invariant:

1. **No host/node pull or unpack of untrusted user images.** Node containerd pulls only CI-signed `pod-runtime` and official `workspace-disk` images.
2. **No Pod `NetworkPolicy` widening.** `standard` Pods keep `dnsPolicy: None` and egress only to the literal platform peers (`cw-egress:8089`, binding, DERP, UDP relay, gateway).
3. **No change to the fast path.** Official workspace images and warm pools keep pre-built read-only `image-disk` volumes (~1–2 s boot).

---

## 2. Recommended Architecture: Two-Phase In-Pod Isolated Pull+Unpack VM

For any image not matching `standard.workspace_disks`, orchestration renders a per-environment `standard` Pod with **no `image-disk` volume**, `CODEWIRE_IMAGE_SOURCE=oci-pull`, `CODEWIRE_WORKSPACE_IMAGE=<normalized ref>`, and `CODEWIRE_WORKSPACE_INIT=auto`.

```mermaid
flowchart LR
    subgraph Pod["standard Pod (non-root runc, drop ALL, /dev/kvm only)"]
        PR["cw __pod-runtime\n(never parses OCI/tar/ext4)"]
        subgraph P1["Phase 1: Disposable Pull+Unpack VM (VM_STATE=new only)"]
            P1CW["cw __guest-oci-pull\n(sealed cw-runtime, zero secrets)"]
        end
        subgraph P2["Phase 2: Workspace VM (all boots)"]
            P2INIT["guest-probe PID 1 ->\noverlayfs(image.raw ro + root.raw rw)\n+ cw __hosted-daemon"]
        end
        PVC["Sandbox PVC /state/runtime/\nimage.raw (0400) | root.raw | state.raw"]
    end
    EGRESS["cw-egress :8089\n(SSRF fence, HTTPS 443 only)"]
    REG["Upstream OCI Registry\n(or Registry Pull-Through Proxy)"]

    PR -- "1. boot zero-secret VM" --> P1
    P1CW -- "pre-bind ImagePull stream" --> EGRESS --> REG
    P1CW -- "verify sha256 + diff_id + openat2 unpack" --> PVC
    PR -- "2. seal 0400, boot workspace" --> P2
    P2INIT -- "mount image.raw ro,noload" --> PVC
```

### Phase 1 — Disposable Pull+Unpack KVM VM (`CODEWIRE_VM_STATE=new` only)

- Before booting the workspace VM, `pod-runtime` checks `/state/runtime/image-disks/custom/record.json` + `image.raw` (`0400`). If absent (first boot), it generates a random 128-bit `build_id`, formats an empty sparse `image.raw` + bounded transient `pull-scratch.raw` on `/state/runtime/image-disks/staging/`, and boots a **short-lived, zero-workload, zero-credential KVM VM** (`Seed::for_oci_pull`) with:
  - Read-only `seed.raw` (requested OCI ref, `build_id`, size/timeout limits) and sealed `cw-runtime` disk (static `x86_64-unknown-linux-musl` `cw`).
  - Read-write staging `image.raw` (`CWIMAGE1`) and `pull-scratch.raw` (single compressed layer staging; unlinked immediately on exit).
  - **Only** the Pod's `egress` token (no `binding` token, no `credential` token, no `state.raw`, no `root.raw`).
- Inside the KVM VM, guest init brings up `cwegress0` -> `cw-egress:8089` and runs `/cw-runtime/cw __guest-oci-pull`:
  1. Resolves manifest/index (`linux/amd64`, HTTPS only, Docker Hub short-name normalization), validates layer count and compressed size bounds.
  2. Streams **one compressed layer at a time** into `pull-scratch.raw`, verifies compressed SHA-256 + uncompressed diff-ID + `setup_archive::scan_tar` budgets, unpacks via `setup_apply` (`openat2` `RESOLVE_IN_ROOT|NOFOLLOW`, whiteouts, hardlink checks) into `/image/lower`, and truncates `pull-scratch.raw` before the next layer (peak scratch = 1 layer, not 2× image).
  3. Writes `/image/config.json` (<= 1 MiB), `/image/meta.json` (resolved manifest digest, arch, `build_id`), `syncfs`, and `/image/rootfs.complete` bound to `build_id`, then reports `root-layers-ready` over vsock and powers off.
- `pod-runtime` verifies `root-layers-ready` + clean VMM exit, deletes `pull-scratch.raw`, `chmod 0400`s the staged `image.raw` inode, writes host-owned `record.json` (`workspace_image`, `build_id`, `disk_bytes`), and atomically renames into `image-disks/custom/`. **The host container never parses an HTTP response, OCI JSON, gzip/zstd stream, tar archive, or ext4 image.**

### Phase 2 — Workspace VM Boot (First Boot & Every Subsequent Start/Restore)

- `pod-runtime` boots the normal `standard` workspace VM with `image.raw` attached read-only (`CWIMAGE1`), `root.raw` (overlayfs upper sized from `CODEWIRE_VM_ROOT_DISK_MIB`: 4,096 MiB below 24 GiB, scaling monotonically up to 32,768 MiB, #7118), `state.raw`, and `docker.raw` (if enabled), passing a minimal `SetupImage::AttachFromDisk { build_id }` setup pack (containing `project.json` + `build_id`, **no** host-parsed `config.json`).
- Inside KVM, `guest-probe` mounts `/image` (`ro,noload,nosuid,nodev`), checks `/image/rootfs.complete` against `build_id`, reads `/image/config.json` inside the guest, derives `WorkspacePlan`, and boots the container.
- Once `BindWorkspace` succeeds, orchestration patches `CODEWIRE_VM_STATE=existing`. Every later stop/start, resize, or hibernate restore finds the sealed `image.raw` on `/state/runtime/` and **skips Phase 1 entirely (~1.5 s cold boot)**, never re-pulling or drifting on mutable tags like `:latest`.

### Why Not a Shared Cluster Image-Disk Cache in v1?

Pushing unpacked multi-GB ext4 disks to a cluster registry and mounting them via `volumes[].image` would: (a) allow dynamic non-CI-signed images onto node containerd, conflicting with `warm-pool-authz` / Kyverno; (b) require **3× bandwidth** on miss (pull upstream -> push ext4 to registry -> kubelet pull to node); and (c) introduce multi-tenant cache poisoning / private-image leakage risks. Instead, caching splits cleanly into two safe layers:
- **Layer 1 (v1, built-in):** Per-Sandbox sealed `image.raw` on encrypted thin-LVM PVC (tenant-isolated, zero re-pull across restarts).
- **Layer 2 (v1.5, optional cluster config):** An optional **pull-through registry proxy cache** for public registries (`docker.io`, `ghcr.io`, `quay.io`) with authenticated public-registry service credentials—eliminates 429 rate limits and cuts cold pulls to ~1–4 s over cluster LAN while caching only immutable OCI blobs (never unpacked ext4, never private images).

---

## 3. Security & Isolation Boundaries

| Boundary | Enforcement |
|---|---|
| **Host kernel / node containerd** | Never pulls or unpacks user OCI images. `pod-runtime` never parses untrusted HTTP/JSON/tar/ext4. Parser bugs (HTTP, TLS, gzip, zstd, tar, ext4) are confined inside a disposable KVM VM. |
| **Pod NetworkPolicy** | Unchanged (`network-policy-authz.yaml`). No direct internet egress or cluster DNS from the Pod. |
| **Pre-bind `cw-egress` pull policy** | `EgressService` grants a scoped `Assignment::ImagePull` **only** when the attested Pod is `runtimeClassName=standard`, owned by an environment (never a warm pool), `CODEWIRE_VM_STATE=new`, `CODEWIRE_IMAGE_SOURCE=oci-pull`, and `live_binding == None`. Policy allows **public TCP/443 + DNS only**, with `cw-egress`'s full SSRF fence (blocks RFC1918, loopback, link-local, metadata `169.254.169.254`, CGNAT, cluster CIDRs, DNS rebinding). Uses a dedicated `StreamPurpose::ImagePull` hello so it never mutates `record_trust` (interception CA decision). Once `BindWorkspace` runs, `WatchAssignment` switches the Pod to the environment's real policy; subsequent `existing` boots never receive `ImagePull`. |
| **Zero secrets in Phase 1** | Pull VM receives no `binding` token, no `credential` token, no `state.raw`, and no `root.raw`. |
| **Admission (`warm-pool-authz.yaml` + Kyverno)** | Warm pools stay locked to CI-signed `CODEWIRE_STANDARD_IMAGE_DISK_REFERENCE`. Per-environment `standard` templates/Sandboxes allow **either** the signed `image-disk` volume **or** zero image volumes + `CODEWIRE_IMAGE_SOURCE=oci-pull` + `CODEWIRE_WORKSPACE_INIT=auto`. `CODEWIRE_WORKSPACE_IMAGE` stays a bounded ASCII OCI ref literal. |

---

## 4. Guest Compatibility: Systemd, Plain Images, Identity, Docker & Zstd

Code inspection surfaced five concrete gaps in `guest-probe` / `pod-runtime` that this design resolves explicitly:

1. **Systemd vs. plain OCI images (`CODEWIRE_WORKSPACE_INIT=auto`):** Admitted only for `oci-pull` (pre-built disks remain fail-closed `image|systemd`). Guest init inspects `/image/lower`: if `/sbin/init` + `systemd` + (`/etc/systemd/system/codewire-daemon.service` **or** OCI label `sh.codewire.init=systemd`) are present, boot `systemd` mode; otherwise boot `image` mode (`workspace-init` PID 1 + `cw __hosted-daemon`). This lets any user image built `FROM ghcr.io/codewiresh/workspace` keep full systemd while plain `ubuntu`/`debian`/`alpine`/`python` images boot cleanly in `image` mode.
2. **User identity parity with `commodity` (`uid=1000`):** Most public OCI images default to `USER root` (`0:0`), whereas `codewire-daemon`'s `platform_managed` checks require `euid/egid == 1000` and `commodity` runs every custom image as `1000:1000` with `/home/codewire` + `/workspace`. For hosted `oci-pull`, guest init normalizes the hosted daemon and default session identity to `1000:1000` (adopting the image's uid-1000 user or synthesizing `codewire:x:1000:1000` in the overlayfs upper `/etc/passwd` + `/etc/group`) and mounts persistent home/workspace there, while preserving image `ENV`, `WORKDIR`, and `PATH`. Because `/codewire/bin/cw` is a static `x86_64-unknown-linux-musl` binary, it runs natively on glibc, musl (Alpine), and distroless images.
3. **Graceful Docker handling (`guest.rs:430`):** Today `guest-probe` aborts boot if `seed.docker_data_disk()` is true and `/usr/local/bin/dockerd` or `/usr/sbin/xtables-nft-multi` is absent. For `oci-pull`, skip guest `dockerd` cleanly with a diagnostic stage (`workspace-docker-skipped-no-tooling`) when absent; **v2** can bundle static `dockerd`/`containerd`/`runc`/`xtables` in `pod-runtime` so arbitrary images also get full Docker-in-VM parity with `commodity`.
4. **Zstd layer support (`setup_verify.rs` / `setup_apply.rs`):** Today `LayerEncoding::Zstd` returns `UnsupportedLayerEncoding`. Add bounded streaming `zstd` decompression with identical compressed-digest, diff-ID, and tar-budget enforcement so modern BuildKit/Ubuntu/Fedora/Chainguard OCI images work out of the box.
5. **Canonical OCI reference normalization:** `RegistryReference::parse` currently requires an explicit registry prefix (`docker.io/library/...`). Add standard Docker/OCI normalization (`ubuntu:24.04` -> `docker.io/library/ubuntu:24.04`, `org/app` -> `docker.io/org/app:latest`) in orchestration and `codewire-local-vmm::oci`.

---

## 5. Quotas, Timeouts & Registry Authentication

| Limit | Default Bound | Enforcement Point |
|---|---|---|
| Manifest / index / config / token doc | <= 1 MiB, 60 s timeout | `RegistryResolver` inside Phase 1 VM |
| Layer count | <= 128 layers | `RegistryResolver` + `setup_verify` |
| Single compressed layer (`pull-scratch.raw`) | <= 4 GiB | Sparse scratch disk + `RegistryResolver` |
| Total compressed download | <= 8 GiB | `RegistryResolver` |
| Total unpacked rootfs (`image.raw`) | <= 20 GiB (thin-LVM unbilled headroom; blocks allocated only for actual bytes written; checked by `disks_fit()`) | Sparse `image.raw` + `setup_verify` + `pod-runtime` |
| Unpacked entries / path depth | <= 500,000 entries, depth <= 128 | `setup_archive::TarImageBudget` |
| Idle stream read / retries | 15 s idle read, <= 3 attempts/blob | `RegistryResolver` |
| End-to-end Phase 1 pull+unpack timeout | 10 min (Pod startup deadline >= 12 min for `oci-pull`) | `pod-runtime` kills VMM + drops staging |

- **Registry Auth (v1):** Public anonymous OCI Distribution v2 (`WWW-Authenticate: Bearer` anonymous token flow, HTTPS only, max 3 redirects).
- **Registry Auth (v2):** Organization-scoped private registry credentials stored in `codewire-credential-service` (never in Pod env or K8s Secrets), injected at `cw-egress` via the existing TLS front-door/credential-bridge pattern or short-lived scoped pull tokens minted only during Phase 1.

---

## 6. Phased Vertical Slices

1. **Slice 1 — Guest + `pod-runtime` Foundation (offline/unit + KVM smoke):**
   - Add `tar+zstd` decoding in `codewire-vmm-guest-probe` (`setup_verify`, `setup_apply`) + OCI short-name normalization (`RegistryReference::parse_normalized`).
   - Add `CODEWIRE_WORKSPACE_INIT=auto`, hosted `uid=1000` normalization for arbitrary images, graceful `dockerd` skip when tooling is absent, and `SetupImage::AttachFromDisk` (reading `/image/config.json` inside KVM).
   - Add `Seed::for_oci_pull` + `cw __guest-oci-pull` streaming pull/unpack into `image.raw` inside the disposable Phase 1 VM.
2. **Slice 2 — `cw-egress` Pre-Bind `ImagePull` Policy + `pod-runtime` Two-Phase Boot:**
   - Add `StreamPurpose::ImagePull` & `Assignment::ImagePull` (public HTTPS 443 only, SSRF-fenced, no `record_trust` mutation, refused once bound or `VM_STATE=existing`).
   - Wire `CODEWIRE_IMAGE_SOURCE=oci-pull` in `pod-runtime` (`disks_fit` headroom, Phase 1 -> seal -> Phase 2, skip Phase 1 on `existing` / hibernate restore).
3. **Slice 3 — Orchestration Routing, Admission & E2E Proof:**
   - Update `warm-pool-authz.yaml` (and matching Helm/Kyverno rules) to admit per-environment `oci-pull` `standard` Pods without `image-disk`.
   - Route arbitrary images in `standard_move` / `runtime_profile_of` onto `standard` (behind a deployment flag/rollout gate first, then default), add PVC headroom calculation, and verify live E2E with `ubuntu:24.04`, `alpine:3.21`, `python:3.12-slim`, and a custom `FROM workspace` systemd image.
4. **Slice 4 (Follow-up) — Pull-Through Registry Cache, Bundled `dockerd` & Private Registry Auth:**
   - Wire optional public pull-through registry proxy cache, bundle `dockerd` tooling in `pod-runtime` for full DinD on arbitrary images, and add org private-registry auth via `codewire-credential-service`.
