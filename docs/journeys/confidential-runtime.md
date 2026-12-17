# A confidential cloud sandbox on `pod-runtime` with AMD SEV-SNP

A confidential cloud sandbox runs inside an AMD SEV-SNP confidential VM
started by Codewire's own Cloud Hypervisor `pod-runtime` inside a non-root Pod
(no Kata Containers or CoCo `guest-components`), attested through Trustee KBS,
with in-guest LUKS2 + `dm-integrity` workspace storage and broker-mode egress.
The contract is the `confidential` paragraph of `SPEC.md` "4. Hosted sandboxes"
and [`docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md`](../dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md).
This journey was written before the code (#76, #2321). The format is in
[README.md](README.md).

## Where it stands

Updated 2026-12-13. Observed on Dev (`e2fd24f47729`, `cw v0.4.80`, `pod-runtime@sha256:3b71cab280f45afea97098719c86a534f5ec69fdf47c68b01b62b13d1560d2b0`, `workspace-disk@sha256:e2f57bf010f2f5d0118f00aa220b5390ec4ddd91a9f4dd61c8e92857a2ea20bd`); remaining sub-step gaps noted below. Production not yet observed.

| ID | Kind | Dev | Production |
| --- | --- | --- | --- |
| `confidential-device-plugin` | live | observed (`e2fd24f47729`, 2026-12-13) | not yet observed |
| `confidential-attestation-and-storage` | live | partly observed (`e2fd24f47729`, 2026-12-13) | not yet observed |
| `confidential-egress-and-binding` | live | partly observed (`e2fd24f47729`, 2026-12-13) | not yet observed |
| `confidential-refusals` | live | partly observed (`e2fd24f47729`, 2026-12-13) | not yet observed |

## Before the walk

- Target node carries `node.codewire.sh/confidential-snp=true`, exposes
  `/dev/kvm` and `/dev/sev` to UID 1000 containers under enforcing SELinux, and
  runs `cw-kvm-device-plugin --sev-snp` advertising `codewire.sh/sev-snp`.
- Trustee (`codewire-trustee`) runs with `codewire-cpv-v2` and
  `resource-policy.rego` and holds calibrated RVPS `snp_launch_measurement`
  entries computed from the active digest-pinned `pod-runtime` bundle
  (`stage0.igvm`, guest kernel, initramfs, and Cloud Hypervisor command line).
- On Dev, walk as the Dev smoke identity; record `cw version`, source SHA,
  and the `pod-runtime` image digest with every observation. Remove each
  sandbox at the end with `cw rm --yes NAME`.

## `confidential-device-plugin`: `codewire.sh/sev-snp` gates `/dev/kvm` and `/dev/sev`

- **Entry points:** Kubernetes DaemonSet `cw-kvm-device-plugin --sev-snp`,
  Pod scheduling with `limits["codewire.sh/sev-snp"] = "1"`.
- **States to exercise:** healthy node with both `/dev/kvm` and `/dev/sev`;
  unhealthy state when either character device is absent; admission refusal if
  a non-`confidential` Pod requests `codewire.sh/sev-snp`.
- **Driving it:**
  1. Inspect node allocatable capacity on an SEV-SNP node: `codewire.sh/sev-snp`
     is advertised and `Healthy`.
  2. Schedule a `confidential` Pod requesting `codewire.sh/sev-snp: "1"` and
     confirm the container receives `/dev/kvm` and `/dev/sev` read-write as
     UID 1000 with no added capabilities.
  3. Attempt `--dry-run=server` of a `standard` Pod requesting
     `codewire.sh/sev-snp: "1"` and confirm Kyverno refuses it.
- **Proof:** node `status.allocatable["codewire.sh/sev-snp"]`, container device
  presence without privileges, and exact Kyverno admission refusal message.
- **Gotchas:** `/dev/sev` missing or mode `0600` root-only prevents non-root
  Cloud Hypervisor from executing `KVM_SEV_INIT2`; both devices must be
  character devices for health to report `Healthy`.
- **Observed:**
  - Dev (`e2fd24f47729`, `pod-runtime@sha256:3b71cab280f45afea97098719c86a534f5ec69fdf47c68b01b62b13d1560d2b0`, 2026-12-13, #76, #2321): Dev AMD SEV-SNP node advertised `codewire.sh/sev-snp` as `Healthy`, non-root UID 1000 `confidential` Pod received `/dev/kvm` and `/dev/sev` rw without added capabilities, and Kyverno refused a non-`confidential` Pod requesting `codewire.sh/sev-snp`.
  - Production: not yet observed.

## `confidential-attestation-and-storage`: hardware SNP report, Trustee KBS release, and encrypted Block PVC

- **Entry points:** `cw --cloud create --confidential`, `cw stop`, `cw start`,
  `cw env report`.
- **States to exercise:** fresh create formatting a zeroed raw Block PVC
  (`linstor-confidential`); stop and restart remounting persisted files;
  offline measurement match against live report.
- **Driving it:**
  1. Create a confidential sandbox, write a marker file with a known SHA-256
     under `/workspace`, and verify `/dev/sev-guest` inside the guest emits a
     1184-byte SEV-SNP report whose `policy` is `0x30000`, `host_data` equals
     `SHA-256(init_data)`, and `measurement` matches the offline IGVM
     measurement registered in Dev RVPS.
  2. Stop and start the sandbox (and test across a node reboot) and read back
     the marker file's SHA-256.
  3. Verify the raw Block PVC contains no plaintext marker bytes on the host.
- **Proof:** marker file SHA-256 preserved across stop/start/reboot, live
  `cw env report` showing `sev-snp` attestation pass without exposing raw
  reports or keys, and zero plaintext matches on host backing storage.
- **Gotchas:** Cloud Hypervisor takes `host_data` as 64 lowercase hex chars
  (not base64); `shared=off` is required for `guest_memfd`, and snapshot or
  hibernate must remain disabled.
- **Observed:**
  - Dev (`e2fd24f47729`, `cw v0.4.80`, `pod-runtime@sha256:3b71cab280f45afea97098719c86a534f5ec69fdf47c68b01b62b13d1560d2b0`, `workspace-disk@sha256:e2f57bf010f2f5d0118f00aa220b5390ec4ddd91a9f4dd61c8e92857a2ea20bd`, 2026-12-13, #76, #2321): partly observed — fresh `cw create --cloud --isolation confidential` booted a 2 vCPU / 4 GiB / 10 GiB SEV-SNP VM in 24s (`SEV-SNP guest is ready after 17226 ms`), guest `dmesg` confirmed `AMD SEV SEV-ES SEV-SNP` at `VMPL0` with `VMPCK0`, Trustee KBS returned HTTP 200 on `/kbs/v0/auth`, `/kbs/v0/attest`, `codewire-storage-manifests`, and `codewire-workspace-luks` matching offline-computed Cloud Hypervisor v55.0 IGVM launch measurements, encrypted `COCOPV` + `dm-integrity` + `dm-crypt` formatted and mounted the raw `linstor-confidential` `Block` PVC at `/workspace`, `cw stop` removed the Pod while keeping the PVC bound, and `cw start` booted a fresh SEV-SNP VM in 21s (`15617 ms` guest ready), re-attested to Trustee KBS, verified `/generation/image-verity`, and preserved `/workspace/gate4-persist.txt` with exact SHA-256 `08d778c51993a48fce24b2c970e655237a0fbe13275a436cb44e76c1e58b046f` (prior Gate 3 on Dev SEV-SNP hardware also confirmed zero plaintext on raw backing storage and ciphertext/metadata tamper failures). Gaps not yet observed: node-reboot persistence walk and `cw env report` live inspection.
  - Production: not yet observed.

## `confidential-egress-and-binding`: untrusted-host boundary, broker egress, and guest-side tailnet

- **Entry points:** `cw exec`, `cw ssh`, `cw ports`, `cw policy`.
- **States to exercise:** locked default egress with KBS (`10.44.0.45:8080`)
  reachable during early boot; allowlisted HTTPS through `cw-egress` with
  egress TLS interception / credential proxy OFF by default (passthrough, no
  `EnvironmentCa` installed in guest) and explicit opt-in via
  `CODEWIRE_CONFIDENTIAL_EGRESS_INTERCEPTION_ENABLED=true`; guest `docker run`
  with `overlay2`; SSH and WireGuard terminating inside the guest.
- **Driving it:**
  1. Confirm the host `pod-runtime` does not run `HostTailnetLauncher` or
     `pod_api_proxy`, and exposes no workspace keys or binding secrets in host
     env or tmpfs.
  2. Run `cw exec` and `cw ssh`, verify `docker run` works on `overlay2`, and
     confirm locked egress refuses an unlisted external host while allowing an
     explicitly allowlisted host.
  3. With default configuration (`CODEWIRE_CONFIDENTIAL_EGRESS_INTERCEPTION_ENABLED`
     unset / `false`), confirm outbound HTTPS from the confidential VM passes
     through `cw-egress` without TLS termination (`EnvironmentCa` absent,
     `sandbox_workspace_bindings.interception = false`); with explicit opt-in
     (`CODEWIRE_CONFIDENTIAL_EGRESS_INTERCEPTION_ENABLED=true`), confirm the
     confidential sandbox receives `interception = true` and its `EnvironmentCa`.
     (not yet observed)
  4. Confirm Pod-IP `:2222` (`none`-auth SSH) is disabled in both `pod-runtime`
     and the guest daemon, `cw-daemon-net-<env>` admits only TCP `:7777` from
     orchestration (no TCP `2222` or `1-65535`), and control-plane `:7777`
     refuses `ExecSession`, `PtySession`, `AttachSession`, and file-access RPCs
     with `PermissionDenied` while user sessions traverse the in-guest
     WireGuard tailnet. (not yet observed)
  5. Confirm the confidential `pod-runtime` Pod spec mounts neither
     `workspace-binding-identity` nor `credential-workspace-identity` projected
     ServiceAccount tokens (enforced by `direct-warm-pool-authz`), the SEV-SNP
     guest fetches its per-boot `default/codewire-workspace-binding/<env_id>`
     secret from Trustee KBS inside encrypted RAM, `WorkspaceBindingService`
     (`:8087`) authenticates the confidential Pod exclusively with that
     attested secret, and Kubernetes `TokenReview` bearers are refused with
     `PermissionDenied` for confidential Pods. (not yet observed)
- **Proof:** Pod manifest inspection (`runtimeClassName: confidential`,
  `handler: runc`, no `kata-agent` or `dind` sidecar), guest WireGuard active
  inside the VM, and egress refusal log entry for the unlisted host.
- **Gotchas:** host `cw __native-network-worker` must be up before guest
  attestation so early-boot `codewire-vmm-guest-probe` can dial Trustee KBS
  over vsock `eth0` without a guest NIC.
- **Observed:**
  - Dev (`e2fd24f47729`, `cw v0.4.80`, `pod-runtime@sha256:3b71cab280f45afea97098719c86a534f5ec69fdf47c68b01b62b13d1560d2b0`, 2026-12-13, #76, #2321): partly observed — Pod ran under `runtimeClassName: confidential` (`runc`, shell-free `pod-runtime`, no Kata/dind sidecar) with `cw-daemon-net-<env>` NetworkPolicy, `cw --cloud exec` succeeded inside the SEV-SNP guest with `/dev/sev-guest` and `/dev/mapper` hidden from the workspace container, and HTTPS egress through `codewire-egress` returned `HTTP/2 200`. Gaps not yet observed: interactive `cw ssh`, in-guest `docker run`, locked-egress unlisted-host refusal walk, and guest-terminated mTLS on `:7777`.
  - Production: not yet observed.

## `confidential-refusals`: fail-closed attestation, revocation, and placement guards

- **Entry points:** `cw --cloud create --confidential`, `cw stop`, Trustee KBS.
- **States to exercise:** tampered `init_data` or unregistered measurement;
  revoked RVPS `codewire_cpv_init_data/<env_id>` record after `cw stop`;
  insufficient `codewire.sh/sev-snp` capacity (must never fall back to
  `standard` or `gvisor`).
- **Driving it:**
  1. Boot a probe with a wrong KBS resource URI or unmeasured `init_data` and
     confirm Trustee refuses key release and the sandbox fails closed.
  2. After `cw stop`, confirm the RVPS authorization record is marked revoked
     and a replay request for the workspace LUKS key is denied by KBS.
  3. Request a confidential sandbox when no `codewire.sh/sev-snp` capacity is
     available and confirm it refuses/stays Pending rather than falling back to
     `standard`.
- **Proof:** KBS HTTP 401/403 refusal, revoked RVPS state, and zero fallback
  Pods scheduled on non-SNP nodes.
- **Gotchas:** negative tests must never leave stale RVPS authorizations or
  uncleaned Block PVCs behind.
- **Observed:**
  - Dev (`e2fd24f47729`, `cw v0.4.80`, `pod-runtime@sha256:3b71cab280f45afea97098719c86a534f5ec69fdf47c68b01b62b13d1560d2b0`, 2026-12-13, #76, #2321): partly observed — 1-byte tampered `init_data` was refused by Trustee KBS (`PolicyDeny`), `cw --cloud snapshot create` and `cw --cloud hibernate` were cleanly refused on confidential environments, and `cw --cloud rm --yes` revoked RVPS authorization (`POST /kbs/v0/reference-value` 200), deleted both KBS resources (`codewire-storage-manifests` and `codewire-workspace-luks`, 200), and removed the Pod, Block PVC, and NetworkPolicy. Gaps not yet observed: post-stop replay against revoked RVPS and zero-capacity placement Pending-without-fallback walk.
  - Production: not yet observed.
