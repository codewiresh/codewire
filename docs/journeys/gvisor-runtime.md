# A cloud sandbox on the `gvisor` tier

A cloud sandbox on the opt-in, discounted `gvisor` isolation tier (`#6935`)
runs in a gVisor (`runsc`) user-space kernel without `/dev/kvm` or Docker,
behind hosted `cw-egress` and TLS front-door credential interception, at 50%
off standard compute rates. The contract is the `gvisor` section of `SPEC.md`
"4. Hosted sandboxes" and "The `gvisor` profile" in
[`docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md`](../dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md).
This journey was written before the code. The format is in
[README.md](README.md).

## Where it stands

Updated 2026-12-12 on Dev (`021cd4ff9d`, `cw v0.4.80`, SELinux-enforcing Talos
`v1.14.8` runtime node with host-SELinux/MCS `gvisor` extension).

| ID | Kind | Dev | Production |
| --- | --- | --- | --- |
| `gvisor-org-opt-in` | not yet observed | partial (opted-in org create verified; non-opted-in refusal pending) | not yet observed |
| `gvisor-create` | not yet observed | passed (2026-12-12, `021cd4ff9d`) | not yet observed |
| `gvisor-exec` | not yet observed | partial (exit-code propagation passed; interactive PTY/SSH pending) | not yet observed |
| `gvisor-no-docker` | not yet observed | passed (2026-12-12, `021cd4ff9d`) | not yet observed |
| `gvisor-network` | not yet observed | passed (2026-12-12, `021cd4ff9d`) | not yet observed |
| `gvisor-lifecycle` | not yet observed | passed (2026-12-13, `55b7583a56`: stop/start + snapshot/fork) | not yet observed |
| `gvisor-admission` | not yet observed | partial (baseline direct-cold `--dry-run=server` accepted; negative matrix pending) | not yet observed |
| `gvisor-billing` | not yet observed | not yet observed | not yet observed |

## Before the walk

- Hosted egress is on for the surface. Without it a `gvisor` sandbox cannot
  create or pass `gvisor-network`.
- At least one sandbox node on the surface carries `runsc`,
  `containerd-shim-runsc-v1`, the sibling `gvisor-bin/` directory, label
  `codewire.sh/gvisor-runtime=true`, and `RuntimeClass/gvisor`.
- Two test organizations are available: one with `gvisor_environments_enabled`
  off (default) and one opted in by a global administrator.
- Steps that inspect a Pod or run admission `--dry-run=server` require
  operator cluster access to the sandbox namespace.
- Record `cw version`, the source commit the surface was running, and the
  `runsc --version` on the node with every observation.
- Remove each sandbox at the end with `cw rm --yes NAME`.

## `gvisor-org-opt-in`: only opted-in organizations may create `gvisor` sandboxes

- **Entry points:** `cw --cloud create --isolation gvisor`, dashboard Create
  Sandbox form, SDK create call, Admin -> Organizations toggle.
- **States to exercise:** an organization not opted in (default); opting the
  organization in as a global admin; opting it back out while an existing
  `gvisor` sandbox remains stopped/running.
- **Driving it:**
  1. In an organization without opt-in, run
     `cw --cloud create --name gv-refused --isolation gvisor` and open the
     dashboard Create Sandbox form.
  2. As a global admin, enable `gvisor` for the test organization, then retry
     the create and reload the Create Sandbox form.
  3. Disable `gvisor` for the organization again, confirm existing `gv-a`
     still starts, stops and runs `cw exec`, and confirm a new
     `--isolation gvisor` create is refused again.
- **Proof:** step 1 refuses with `failed_precondition` and the dashboard hides
  the `gvisor` tier option; step 2 succeeds and shows `gvisor` in the selector;
  step 3 preserves `gv-a` (`runtime_profile = gvisor`) while refusing new
  `gvisor` creates.
- **Gotchas:** opting out must never mutate or convert an existing `gvisor`
  environment's recorded `runtime_profile`.
- **Observed:** not yet observed.

## `gvisor-create`: a create boots a rootless gVisor Pod without `/dev/kvm`

- **Entry points:** `cw --cloud create --isolation gvisor`, dashboard Create
  Sandbox form, SDK create call.
- **States to exercise:** a cold create; a create with a custom OCI image; a
  warm-pool create when a `gvisor` pool is configured.
- **Driving it:**
  1. `cw --cloud create --name gv-a --isolation gvisor`, then `cw info gv-a`
     reports `running` and `Isolation: gvisor`.
  2. `cw trust-report gv-a` reports profile `gvisor`, RuntimeClass `gvisor`,
     handler `runsc`, `Confidential: no`.
  3. `cw exec --in gv-a -- sh -c 'uname -a; id; ls /dev/kvm 2>&1 || true'`
     prints a gVisor kernel string, `uid=1000`, and no `/dev/kvm`.
  4. Operator inspects the Pod: `runtimeClassName: gvisor`, native sidecar
     `egress-tunnel` (`CAP_NET_ADMIN` only, `privileged != true`,
     `readOnlyRootFilesystem: true`), rootless `workspace` (`runAsUser: 1000`,
     `runAsNonRoot: true`, `capabilities.drop: ["ALL"]`, no
     `workspace-egress-identity` mount, `/codewire/run/egress-trust` read-only),
     no `dind` container, no `codewire.sh/kvm` resource, and no `/dev/net`
     volume mount.
- **Proof:** `uname -a` showing the gVisor kernel beside the node's kernel,
  `cw trust-report` fields, and the operator Pod inspection.
- **Gotchas:** `kubectl port-forward` does not reach gVisor's userspace
  loopback; operators inspect daemon health via the Pod/Service IP (`:7777`) or
  `pods/exec`.
- **Observed:** Dev `021cd4ff9d` (2026-12-12, `cw v0.4.80`, Talos `v1.14.8`): concurrent cold creates `cw-6935-final-e2e-1` (`49.4s`) and `cw-6935-final-e2e-2` (`28.5s`) and `cw-6935-walk-a` (`16s`) booted `Linux 4.19.0-gvisor #1 SMP ... x86_64`, `uid=1000(codewire)`, `CapPrm=CapEff=CapBnd=0000000000000000`, no `/dev/kvm`, no `/var/run/secrets/codewire/egress`, read-only `/codewire/run/egress-trust/` (`ca-certificates.crt`, `ca.pem`, `ca.d`, `ready`), `Isolation: gvisor`, `Egress: enforced`; all removed by exact name.

## `gvisor-exec`: commands, interactive PTY shells, SSH and setup work

- **Entry points:** `cw exec`, `cw run`, `cw shell --durable`, dashboard
  terminal, `cw setup ssh` + OpenSSH, `codewire.yaml` setup.
- **States to exercise:** exit code and stdout/stderr propagation; interactive
  PTY resize and durable session survival across disconnect; `codewire.yaml`
  install and startup commands; application secrets at launch; preview URL.
- **Driving it:**
  1. `cw exec --in gv-a -- sh -c 'echo ok; exit 7'` prints `ok` and exits `7`.
  2. `cw shell --durable gv-a`, run `tty && stty size && sleep 600 &`, detach,
     reattach and verify `sleep 600` is still running.
  3. `cw setup ssh` and `ssh` into `gv-a` running `id`.
  4. Create a `gvisor` sandbox with a `codewire.yaml` setup step and one
     application secret, and verify the written file and secret hash via
     `cw exec`.
- **Proof:** exact exit code `7`, PTY device and dimensions, surviving PID,
  SSH `uid=1000`, and expected sha256 of the application secret.
- **Gotchas:** orchestration setup exec must use `pods/exec` or Service `:7777`,
  never `pods/portforward`.
- **Observed:** Dev `021cd4ff9d` (2026-12-12, `cw v0.4.80`): `cw exec cw-6935-walk-a -- sh -c 'echo ok; exit 7'` printed `ok` and exited `7`; `/workspace` R/W verified. Interactive PTY/SSH and `codewire.yaml` setup walk pending.

## `gvisor-no-docker`: Docker and unsupported VM features are refused cleanly

- **Entry points:** `docker` inside `gv-a`; `cw suspend`, `cw hibernate`,
  and `systemd` create options on `gvisor`.
- **States to exercise:** running `docker ps` inside `gv-a`; attempting
  `cw suspend gv-a` and `cw hibernate gv-a`; attempting to create a `gvisor`
  environment with `systemd` enabled; dashboard overflow menu actions.
- **Driving it:**
  1. `cw exec --in gv-a -- sh -c 'ls /var/run/docker/docker.sock 2>&1 || true'`
     shows no Docker socket; `DOCKER_HOST` is unset.
  2. `cw suspend gv-a` and `cw hibernate gv-a` both refuse by name explaining
     that `gvisor` does not support suspend or hibernate.
  3. In the dashboard `...` overflow menu for `gv-a`, Suspend, Resume and
     Hibernate are absent while Stop, Restart, Snapshot and Fork remain
     available.
- **Proof:** absent Docker socket/container, exact refusal codes/messages for
  suspend and hibernate, and dashboard menu state.
- **Gotchas:** do not enable `--net-raw` or `--allow-packet-socket-write` on
  `runsc` nodes.
- **Observed:** Dev `021cd4ff9d` (2026-12-12, `cw v0.4.80`): `ls /var/run/docker/docker.sock` -> `No such file or directory`, `DOCKER_HOST` unset; `cw suspend cw-6935-walk-a` refused (`Only a sandbox on the standard runtime can suspend; this one runs on gvisor`); `cw hibernate cw-6935-walk-a` refused (`only a sandbox on the standard runtime can hibernate; this one runs on gvisor`).

## `gvisor-network`: broker-mode `cw-egress` and TLS front-door interception work without token leakage

- **Entry points:** workload DNS, HTTP/HTTPS, and bound AI/provider clients
  inside `gv-a`; org network policy switch; refusal log.
- **States to exercise:** allowed public HTTPS (`open` policy); denied cluster
  DNS and RFC1918/ClusterIP destinations; direct `eth0`-bound bypass attempt
  from `workspace`; live switch to `locked` policy; bound provider credential
  request through the TLS front door.
- **Driving it:**
  1. Inside `gv-a`, confirm `/var/run/secrets/codewire/egress/token` is absent
     and `/codewire/run/egress-trust/ca.pem` is present and read-only.
  2. Confirm public DNS (`192.0.2.1:53`) and public HTTPS succeed through
     `cw-egress`, while direct cluster DNS (`10.96.0.10:53`) and private
     ClusterIP/RFC1918 dials are refused and recorded in the refusal log.
  3. Attempt a TCP dial from `workspace` bound to `eth0`'s IP toward a public
     IP and toward `codewire-egress:8089`: the host `NetworkPolicy` drops the
     public dial, and `cw-egress` rejects the unauthenticated stream.
  4. Switch the environment's policy to `locked` and confirm public HTTPS fails
     within seconds without restarting the Pod; restore `open`.
  5. With a bound provider credential (or synthetic Kind fixture) and hosted
     interception on, make a request to the intercepted host and confirm the
     response succeeds via `__egress-front-door` with no provider secret
     present in `gv-a`'s environment or filesystem.
- **Proof:** `ENOENT` on the egress token, read-only `ca.pem`, `ReportRecords`
  refusal codes (`udp_not_carried`, `protected_address`), live `locked` denial,
  and successful intercepted response with zero secret bytes in `gv-a`.
- **Gotchas:** Kind's default `kindnet` CNI does not enforce Kubernetes
  `NetworkPolicy`; step 3's host `NetworkPolicy` drop must be observed on a
  Cilium-enforced cluster (Dev/Production).
- **Observed:** Dev `021cd4ff9d` (2026-12-12, `cw v0.4.80`): `/var/run/secrets/codewire/egress` absent, `/codewire/run/egress-trust/` read-only; under `open`, `curl https://example.com` returned `HTTP 200` (`57.8ms`/`44.8ms`/`64.6ms`), direct dials to the cluster API server and cluster DNS ClusterIP were refused immediately (`0ms`), `eth0`-bound `curl --interface <eth0> https://1.1.1.1` dropped by host Cilium `NetworkPolicy`, and `cw policy --cloud log` recorded `protected address` (cluster DNS port 53) and `UDP not carried`; live `--policy locked` blocked `example.com` within 2s without Pod restart and `--policy open` restored `HTTP 200`.

## `gvisor-lifecycle`: stop, start, idle stop, snapshot and fork preserve state

- **Entry points:** `cw stop`, `cw start`, `cw snapshot`, `cw create --from`,
  `idle_stop` timeout.
- **States to exercise:** stop and start keeping `/workspace` and
  `/home/codewire`; `idle_stop` stopping an unused `gvisor` sandbox; snapshot
  of a stopped `gvisor` sandbox and fork into a new sandbox.
- **Driving it:**
  1. Write a sentinel file in `/workspace`, run `cw stop gv-a`, then
     `cw start gv-a`, and read back the sentinel file.
  2. Stop `gv-a`, create a snapshot, fork a new sandbox from it, and verify the
     sentinel file exists in the fork.
  3. Leave a `gvisor` sandbox idle past its `idle_stop` timeout and confirm it
     stops cleanly with its files preserved.
- **Proof:** matching sentinel checksum across stop/start and fork, and clean
  `idle_stop` transition in `cw info`.
- **Gotchas:** `gvisor` PVCs carry no hibernate memory headroom; confirm PVC
  size equals requested `disk_gib`.
- **Observed:** Dev `021cd4ff9d` (2026-12-12, `cw v0.4.80`): wrote `/workspace/cw-6935-sentinel.txt` (`sha256 47022e764fe967bc458fa327cddaa736ddd2ab958f0bed01c87fc7ebbe6abd4d`), `cw stop cw-6935-walk-a` succeeded, `cw snapshot --cloud create cw-6935-walk-a --name cw-6935-walk-snap` succeeded, and `cw create --cloud --isolation gvisor --snapshot cw-6935-walk-snap --name cw-6935-walk-fork` booted `4.19.0-gvisor` in `9.6s` with exact matching sentinel sha256; all removed by exact name. Dev `55b7583a56` (2026-12-13, `cw v0.4.80`): `cw stop cw-6935-start-check` -> `cw start cw-6935-start-check` succeeded in `7.2s`, booted `4.19.0-gvisor`, preserved `/workspace/cw-7712.txt` (`sha256 aa1689d5...`), and served `https://example.com` (`HTTP 200`, `53.9ms`); removed by exact name.

## `gvisor-admission`: admission and Kyverno refuse unsafe `gvisor` Pod mutations

- **Entry points:** operator `kubectl apply --dry-run=server` against the
  sandbox namespace.
- **States to exercise:** passing baseline `gvisor` `SandboxTemplate`;
  refusals for `privileged: true`, `dind` container, `codewire.sh/kvm`,
  `/dev/net` mount, `workspace-egress-identity` mounted in `workspace`, extra
  capabilities on `egress-tunnel` or `workspace`, writable
  `/codewire/run/egress-trust` in `workspace`, missing `codewire.sh/egress:
  broker`, and mismatched `isolation-tier` / `runtimeClassName`.
- **Driving it:**
  1. Submit the passing golden `gvisor` `SandboxTemplate` with
     `--dry-run=server` and confirm admission accepts it.
  2. Mutate each disallowed field in turn and confirm every mutation is denied
     by `ValidatingAdmissionPolicy` and/or Kyverno.
- **Proof:** server dry-run accept on baseline and explicit `Denied` responses
  naming the policy on every mutation.
- **Gotchas:** Kyverno policies live in the `infra` repository and must be
  rolled out to Dev before running this step.
- **Observed:** not yet observed.

## `gvisor-billing`: 50% compute discount and unit-economics telemetry match

- **Entry points:** Billing page, `GetPublicRates`, `GetBillingOverview`,
  `sandbox_running_sessions`, `billing_credit_ledger`, Prometheus/Grafana
  telemetry.
- **States to exercise:** running a `gvisor` sandbox alongside a `standard`
  sandbox of the same CPU/RAM shape; checking live hourly estimates in the
  create form and Billing page; verifying settled credit draw; verifying
  `runtime_tier` / `runtime_profile` telemetry.
- **Driving it:**
  1. Open the pricing/create UI for an opted-in org and verify `gvisor` displays
     50% off CPU and RAM (`$0.025/vCPU-hr`, `$0.008/GiB-hr`) with disk at the
     regular rate (`$0.0001/GiB-hr`).
  2. Run a `gvisor` sandbox (`2 vCPU / 4 GiB / 50 GiB`) for at least one
     billing draw interval, then inspect `sandbox_running_sessions` and
     `billing_credit_ledger`.
  3. Query Prometheus/admin telemetry and verify active sandbox count,
     billed hours, host working-set RAM, CPU throttling and OOMKill metrics are
     broken out by `runtime_tier=gvisor` / `runtime_profile=gvisor`.
- **Proof:** `sandbox_running_sessions.runtime_tier = 'gvisor'`, ledger draw
  equals exact integer `i128` 50%-compute rate (within 0 nano-USD rounding
  drift between `draw_organization` and `usage_cost`), and telemetry series
  populated for `gvisor`.
- **Gotchas:** Pro/Max monthly allowance draws precede credit ledger draws;
  check `billing_plan_allowances` first when testing on a Pro/Max org.
- **Observed:** not yet observed.
