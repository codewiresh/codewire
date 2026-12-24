# A cloud sandbox on the `standard` runtime profile

A cloud sandbox whose VM is started by Codewire's own runtime inside the Pod
behaves as one on `commodity` does (#5602). The contract is the `standard`
paragraph of `SPEC.md` "4. Hosted sandboxes" and "The `standard` profile" in
[`docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md`](../dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md).
This journey was written before the code. The format is in
[README.md](README.md).

## Where it stands

Updated 2026-12-06. `standard-admission` is observed on Dev,
`standard-direct-udp` is observed on Dev and Production (`#6925`, `#7147`), and
`standard-create`, `standard-exec`, `standard-application-secrets`,
`standard-docker`, `standard-network`, `standard-stop-start`,
`standard-beside-commodity`, `standard-hibernate` and
`standard-hibernate-fallback` are partly or fully observed on Dev (`#5602`,
`#6647`), except the parts the table names; the rest are not yet observed.

| ID | Kind | Dev | Production |
| --- | --- | --- | --- |
| `standard-create` | not yet observed | observed 2026-11-26 through `cw` (paused and unpaused warm-pool creates, cold create, and side-by-side `commodity` baseline, `#5602`); dashboard, SDK, uncached image disk and no-KVM pending not yet | not yet observed |
| `standard-exec` | not yet observed | observed 2026-11-26 for `cw exec`, `cw run`, `cw shell --durable` persistence, `cw setup ssh` + OpenSSH login and `codewire.yaml` setup (`#5602`); dashboard terminal not yet | not yet observed |
| `standard-application-secrets` | not yet observed | observed 2026-11-26 for setup and `cw exec` (`#5602`); unset check on a no-secrets sandbox not yet | not yet observed |
| `standard-docker` | not yet observed | steps 1 to 3 observed 2026-11-26 (`#5602`); step 4 (shared `/tmp` bind mount, `#7117`) and unified `110G` ext4 capacity (`#7265`) observed 2026-12-08 on `ec5523bd55`; Docker-published preview port not yet | not yet observed |
| `standard-network` | not yet observed | observed 2026-11-26 for allowed HTTPS, RFC1918 refusal, live `locked`/`open` policy switch, applied NetworkPolicy read, pre-bind self-check, credential interception and 11 min silent TCP hold (`#5602`, `#6399`); `cw --cloud policy log` no command yet (`#4000`) | not yet observed |
| `standard-closed-egress` | not yet observed | not yet observed | not yet observed |
| `standard-stop-start` | not yet observed | steps 1 to 3 observed 2026-11-24 and 2026-11-26 (`#5602`); step 4 not yet | not yet observed |
| `standard-admission` | not yet observed | observed 2026-11-26 (all 12 refusal cases vs passing baseline via live `--dry-run=server`, `#5602`) | not yet observed |
| `commodity-retired` | not yet observed | not yet observed (#7506) | not yet observed |
| `standard-all-orgs-default` | not yet observed | not yet observed | not yet observed |
| `standard-suspend` | not yet observed | not yet observed | not yet observed |
| `standard-systemd` | not yet observed | not yet observed | not yet observed |
| `standard-hibernate` | `#7009` observed 2026-12-03 on Kind (pre-hibernate Node.js PID 17 using `NODE_EXTRA_CA_CERTS` verified `https://api.anthropic.com/v1/messages` HTTP 200 across 2 hibernate/resume cycles with identical CA SHA-256 and fresh CA after plain `cw stop`) | observed 2026-11-28 through `cw` (`#6647`: hibernate/restore across 3 Pod UIDs with exact PID/files/clock intact, refusals, billing) and 2026-12-16 (`#6367`, `#7009`: `scripts/runtime/dev/hosted-interception-sleep-walk.sh` passed `pre-sleep`, `suspend-resume`, `hibernate-restore` in 10.0s with identical CA SHA-256 and zero dropped first requests, and `revoke-while-suspended` returning `403 credential_revoked`); natural idle-timeout wait, preview URL across restore, dashboard pill, raw Dev PVC hibernate-image canary scan, 10-Sandbox live Dev fleet, and standalone `cw update --idle-hibernate` guard not yet | not yet observed |
| `standard-hibernate-fallback` | not yet observed | observed 2026-11-28 through `cw` (`generation-mismatch` host fallback and 30-day `runtime-image-expired` orchestration fallback, files kept, pre-hibernate process gone, artifacts cleared, notices in `cw start`/`cw info`, `#6647`); live disk-corruption/build-mismatch/VMM-digest-mismatch mutations covered by unit tests | not yet observed |
| `standard-hibernate-maintenance` | not yet observed | not yet observed | not yet observed |
| `standard-direct-udp` | not yet observed | observed 2026-12-06 (`cw v0.4.51`, 4/4 consecutive `direct_udp` with `endpoints=1` across warm inline and cold creates, forced DERP fallback, `cw exec`, and guest outbound UDP timeout negative check, `#6925`, `#7147`); post-suspend `cw ssh` and external unauthenticated UDP probe not yet | observed 2026-12-06 (`cw v0.4.51`, `v0.4.59`, 4/4 consecutive `direct_udp` with `endpoints=1` across warm inline and async creates, forced DERP fallback, `cw exec`, and guest outbound UDP timeout negative check, `#6925`); operator Service/NetworkPolicy read, post-suspend `cw ssh` and external unauthenticated UDP probe not yet |
| `standard-root-disk` | not yet observed | unified writable ext4 disk layout (`codewire.disk_layout=unified:<gen>`, single `111.3G` `vda`, `110G` shared across `/`, `/workspace`, `/tmp`, `/home/codewire`, and Docker) and `2,304 MiB` host PVC block reclamation via guest PID 1 pre-freeze `FITRIM` observed 2026-12-08 on `ec5523bd55` (`#7265`, `#7359`, `#7363`); `8 GiB` minimum-size and resize legs not yet observed | not yet observed |
| `standard-zram-swap` | not yet observed | not yet observed (`#8533`) | not yet observed |

## Before the walk

- Dev and Production run with `default_profile: "standard"` for all
  organizations (#6817); no per-organization toggle or opt-in is needed.
- Hosted egress is on for the surface. Without it a `standard` sandbox has no
  network at all and `standard-network` fails for the wrong reason.
- On Dev, walk as the Dev smoke identity
  (`scripts/runtime/dev/with-dev-smoke-auth.sh`); on Production as the smoke
  identity (`scripts/runtime/prod/with-prod-smoke-auth.sh`).
- The steps that read a Pod need read-only cluster access to the sandbox
  namespace. They are for the operator's half of the proof, not the user's.
- Record `cw version`, the source the surface was running and the runtime
  image's digest with every observation.
- Remove each sandbox at the end with `cw rm --yes NAME`.
- This walk covers what differs on `standard`. Every step of
  [cloud-sandbox.md](cloud-sandbox.md) is also walked on it before an
  organization is moved (#5602).

## `standard-create`: a create gives a VM that Codewire's runtime started

- **Entry points:** `cw --cloud create`, the dashboard's create page, the SDK
  create call.
- **States to exercise:** a cold create; a create from the warm pool; a
  create whose workspace image disk is not on the node yet; a create on a
  node with no free `/dev/kvm` device, which stays pending and says why.
- **Driving it:**
  1. `cw --cloud create --name std-a`, then `cw info std-a` reads `running`.
  2. `cw exec --in std-a -- uname -r` prints the runtime's guest kernel, which is
     not the node's kernel.
  3. The operator reads the Pod: one container named `workspace`, the
     RuntimeClass `standard`, a non-root user, no added capability, and no
     container named `dind`.
- **Proof:** the guest kernel version in step 2 beside the node's, and the
  Pod's container list and security context in step 3.
- **Gotchas:** `kubectl exec` into `workspace` lands in the runtime's
  container, outside the VM, and proves nothing about the sandbox.
- **Observed:** on Dev, 2026-11-26 (`cw v0.4.26`, source `f07496877d` with
  runtime digest
  `sha256:34d0586252dae97b2a87f9a4a6ee5f3ddf624aa450fbed3ca2d3f24ff09d5550`,
  and source `e06341033f` with runtime digest
  `sha256:e4f91de6b6d50c720fe8da5fd1a914d3f6c0da2a03361fee0d83f3d8982e2995`,
  `#5602`): warm-pool creates reached `bound` in `488–493 ms`, `access_ready`
  in `797–896 ms` and `setup_complete` in `967 ms` (`cw` printed
  `SSH access ready` in `0.5–0.6 s`; two concurrent warm-pool creates both
  adopted in `0.6–0.7 s`), and paused warm-pool creates (`#6632`) reached
  `bound` in `454–469 ms`, `access_ready` in `927 ms` (`0.6–0.7 s` CLI;
  `3,174 ms` after >3 min pause including automatic `cw-egress` reconnect)
  while idling at `22.2–25.6 mCPU` pod-level total (`0.3%` of 8 vCPUs on the
  8 vCPU pool member; `0` billing warnings). A non-pooled cold create
  (`1 vCPU / 4 GiB / 90 GiB`) reached `bound` in `13.1 s`, `access_ready` in
  `15.2 s` and `setup_complete` in `15.6 s`, with `128 MiB` `fdatasync`
  throughput of `263–284 MB/s` (side-by-side `commodity` cold create of the
  same shape on `e06341033f`: `bound` `7.49 s`, `access_ready` `9.90 s`,
  `setup_complete` `10.30 s`, `128 MiB` `fdatasync` `204 MB/s`). `uname -r`
  inside the guest printed `6.18.48-codewire3`; the Pod ran one `workspace`
  container on RuntimeClass `standard` with no `dind` container. Dashboard
  and SDK entry points, an uncached image disk and a node with no free
  `/dev/kvm` device are not yet observed.

## `standard-exec`: commands, shells and setup run inside the VM

- **Entry points:** `cw exec`, `cw shell`, `cw run`, the dashboard terminal,
  `cw setup ssh` and an SSH client.
- **States to exercise:** a command's exit code and output; a shell that
  outlives the client; a `codewire.yaml` whose setup step writes a file; SSH
  over the tailnet's relays.
- **Driving it:**
  1. `cw exec --in std-a -- sh -c 'echo ok; exit 7'` prints `ok` and exits 7.
  2. A `codewire.yaml` with a setup step that writes a nonce to a file:
     after `cw --cloud create --name std-b`, `cw exec --in std-b -- cat` of that
     file prints the nonce.
  3. `cw shell std-a`, start `sleep 600`, close the terminal, open
     `cw shell std-a` again: the `sleep` is still listed.
  4. `cw setup ssh`, then `ssh` to the sandbox's host name and run `id`.
  5. Inside the VM, verify that guest TCP `127.0.0.1:2222` and `172.17.0.1:2222`
     refuse connections (the hosted daemon serves SSH on its inherited
     root-only Unix socket from guest PID 1, never on guest TCP `:2222`,
     `#8544`; not yet observed).
- **Proof:** the exit code and nonce, the surviving process's PID, and the
  user `id` prints over SSH; in-VM TCP `:2222` refuses connections while
  authorized SSH over vsock `7782` succeeds (not yet observed).
- **Observed:** on Dev, 2026-11-26 (`cw v0.4.26`, source `78401cfc72` with
  runtime digest `sha256:a6d8ab5fa9d8d05263fceebc6dcb5256019cde5fc11972e4f0436cd4f4fe7d30`,
  source `f07496877d` with runtime digest
  `sha256:34d0586252dae97b2a87f9a4a6ee5f3ddf624aa450fbed3ca2d3f24ff09d5550`,
  and source `e06341033f` with runtime digest
  `sha256:e4f91de6b6d50c720fe8da5fd1a914d3f6c0da2a03361fee0d83f3d8982e2995`,
  `#5602`): `cw exec` ran commands and returned output (including 10 parallel
  `cw exec` calls across two running sandboxes in `3.745 s`), `cw run`
  streamed output and reported `Session exited with code 7`,
  `cw shell --durable` kept `sleep 600` (PID `62`) running across `Ctrl-B d`
  disconnect with the session still `Running` in `cw ls`, `cw setup ssh`
  wrote the managed SSH config (`StrictHostKeyChecking yes` +
  `KnownHostsCommand cw --cloud ssh known-hosts %H`) and `ssh` logged in
  cleanly (`uid=1000(codewire) gid=1000(codewire) groups=1000(codewire),1001(docker)`,
  kernel `6.18.48-codewire3`), `codewire.yaml` `install_command` and
  `startup_script` wrote files read back via `cw exec`, and
  `cw ports --publish 8080 --access public` served a preview from the
  sandbox. On Dev, neither `standard` nor `commodity` published a direct UDP
  endpoint (`stun_server_count=0`; `commodity` connected via relay and
  `standard` via DERP). The dashboard terminal is not yet observed.

## `standard-application-secrets`: a sandbox's application secrets reach its commands and setup

- **Entry points:** `cw --cloud create` with a project that selects
  application secrets, then `cw exec` and the create's setup steps.
- **States to exercise:** a setup step that reads a secret; a command after
  the create; a sandbox with no secrets selected.
- **Driving it:**
  1. A project with one application secret whose value's sha256 is known,
     and a `codewire.yaml` install step that checks the variable is set and
     its sha256 matches: `cw --cloud create --name std-k` reaches running.
  2. `cw exec --in std-k -- sh -c 'printf %s "$NAME" | sha256sum'` prints the
     known hash.
  3. In `std-a`, which selects none, the variable is unset.
- **Proof:** the create's setup log with one install run and exit 0, and
  the hash from step 2.
- **Gotchas:** the daemon adds the values at launch through
  `/codewire/bin/cw __environment-launch`; without that file every command
  in the sandbox is refused, and setup reports "the daemon reported a
  failure", not an exit code.
- **Observed:** on Dev, 2026-11-26 (`cw v0.4.26`, source `78401cfc72`, runtime
  digest `sha256:a6d8ab5fa9d8d05263fceebc6dcb5256019cde5fc11972e4f0436cd4f4fe7d30`,
  `#5602`): a sandbox created with `--user-secrets platform` ran its
  `codewire.yaml` `install_command` and `startup_script` with the attached
  secret present (`INSTALL=install-ok`, `SECRET_CHECK=secret-present`,
  `STARTUP=startup-ok`), and `cw exec` read the same secret (`ENV_SECRET_LEN=25`).
  Step 3 (confirming the variable is unset in a sandbox selecting no secrets)
  is not yet observed.

## `standard-docker`: Docker runs in the VM and is not shared

- **Entry points:** `docker` in a shell or a command.
- **States to exercise:** a container run; a published port reached through
  a preview; two sandboxes side by side; a bidirectional `/tmp` bind mount
  between the workspace container and a sibling Docker container (`#7117`).
- **Driving it:**
  1. `cw exec --in std-a -- docker run --rm busybox echo hello` prints `hello`.
  2. `cw exec --in std-a -- docker images -q` lists the image; the same command
     in `std-b` lists nothing.
  3. `cw exec --in std-a -- docker run --rm busybox df -h /` shows Docker's own
     disk, about half the room the VM's disks have on the sandbox's volume.
     Docker's data root is `/var/lib/docker` in the guest, outside the
     workspace container, so the workspace itself has no such directory.
  4. Write a file under `/tmp` in the workspace container and run
     `cw exec --in std-a -- docker run --rm -v /tmp:/shared alpine sh -c 'cat /shared/from-ws && echo from-docker > /shared/from-docker'`,
     then read `/tmp/from-docker` from the workspace container (`#7117`).
  5. Run `cw exec --in std-a -- docker run --rm --privileged -v /:/host:ro alpine sh -c 'cat /host/proc/1/comm; test ! -e /host/proc/1/root/state && test ! -e /host/proc/1/root/dev/vda'`
     and confirm `/run/codewire-docker` contains only `.enabled` and
     `docker.sock` (`#8582`, not yet observed).
- **Proof:** the image ID present in one sandbox and absent in the other,
  Docker's data on its own disk, both files read back with their exact
  contents across the workspace and container boundary, and `/host/proc/1`
  inside `DOCKER_ROOT_PATH` rooted at `docker-init` with outer `/state` and
  `/dev/vda` unreachable (`#8582`, not yet observed).
- **Observed:** steps 1 to 3 on Dev, 2026-11-26 (`cw v0.4.26`, source
  `f07496877d` with runtime digest
  `sha256:34d0586252dae97b2a87f9a4a6ee5f3ddf624aa450fbed3ca2d3f24ff09d5550`,
  and source `e06341033f` with runtime digest
  `sha256:e4f91de6b6d50c720fe8da5fd1a914d3f6c0da2a03361fee0d83f3d8982e2995`,
  `#5602`): two `standard` sandboxes ran `docker run --rm busybox` and
  `docker run --rm alpine` concurrently; sandbox A listed one image while
  sandbox B listed zero images before its own pull, showing isolated per-VM
  Docker daemons. In an 80 GiB sandbox, `lsblk` showed separate `35.1G`
  `vda` (`/workspace` + `/home/codewire`) and `35.1G` `vdb` disks,
  `docker info` reported `DockerRootDir=/var/lib/docker`, and
  `docker run --rm busybox df -h /` showed a `34.2G` overlay (~half the
  sandbox volume). Reaching a Docker-published port through a preview is not yet
  observed. Step 4 (shared `/tmp` bidirectional bind mount, `#7117`) and unified
  writable ext4 capacity (`#7265`) observed on Dev, 2026-12-08 (`cw 0.1.0` built
  from `ec5523bd55`,
  `pod-runtime@sha256:12ff2a8abe6987845096ff71fd782896104ad46ad5d84ec4fe77e3e8a40a4ab3`):
  `docker run --rm -v /tmp:/shared busybox` read `/tmp/ws-to-docker.txt` from
  the workspace container, wrote `/tmp/docker-to-ws.txt` readable back from the
  workspace container, and reported `109.0G` unified overlay capacity matching
  the guest's `110G` `/workspace` and `/tmp`.

## `standard-closed-egress`: the first version refuses every workload connection

- **Entry points:** any program in the sandbox; the daemon's start.
- **States to exercise:** a TCP connection to a public address; a DNS
  lookup of a public name; a connection to a private address that is none of
  the Pod's platform peers. Each is made by the workload, in the sandbox.
- **Driving it:** `cw exec NAME -- curl -sS --max-time 5 https://example.com`,
  `cw exec NAME -- getent hosts example.com` and a dial to the cluster's
  DNS Service address.
- **Proof:** each command fails without an answer; the create reached
  `access_ready`, which a guest-carried daemon cannot reach before its
  self-check passes, and the daemon's log line names each probe, its target
  and `refused`; the
  orchestration log has no `egress lockdown is not applied` for the Pod, so
  the lockdown check passed it against its own template policy.
- **Observed:** not yet observed. Until the supervisor's join to cw-egress
  lands this step stands in for `standard-network`.

## `standard-network`: every connection goes through the node's egress service

- **Entry points:** any program in the sandbox; `cw --cloud policy` for the
  policy and `cw --cloud policy log` for the refusal log.
- **States to exercise:** an allowed destination; a destination the policy
  refuses; a private address, which is always refused.
- **Driving it:** the hosted steps of
  [network-and-egress.md](network-and-egress.md), on a `standard` sandbox.
- **Proof:** the refusal log's entry for the refused destination, and no
  route out of the Pod other than to the egress service (the operator reads
  the Pod's NetworkPolicy). The daemon's log has "guest-carried egress
  self-check passed" with its three probes, before the create's
  `access_ready`. A daemon whose check did not pass never records its host
  key, and the create fails rather than finishing.
- **Observed:** on Dev, 2026-11-26 (`cw v0.4.26`, source `f07496877d` with
  runtime digest
  `sha256:34d0586252dae97b2a87f9a4a6ee5f3ddf624aa450fbed3ca2d3f24ff09d5550`,
  and source `e06341033f` with runtime digest
  `sha256:e4f91de6b6d50c720fe8da5fd1a914d3f6c0da2a03361fee0d83f3d8982e2995`,
  `#5602`, `#6399`): allowed HTTPS egress returned HTTP 200 (10/10 parallel
  requests across two sandboxes), RFC1918 egress to `10.96.0.1:443` was
  refused, live switching with `cw --cloud update --policy locked` enforced
  `locked` (refusing `https://example.com/`) and switching back to `open`
  restored HTTP 200, warm members logged `egress stream authenticated
  (ca=true)` and `egress self-check passed; the daemon serves` before claim,
  Dev's exact-source credential interception smoke passed on `standard`, and
  two silent guest TCP connections through `cw-egress` (`SO_KEEPALIVE=0` on
  guest sockets) survived `660 s` and `670 s` idle and carried data cleanly
  afterwards with zero redials (`#6399`). Operator inspection of the Pod's
  NetworkPolicies (`cw-daemon-net-<env>`, `<template>-network-policy`, and
  ingress-only `cw-daemon-warm-<env>`) confirmed egress is restricted solely
  to platform peers (`egress:8089`, `orchestration:8087`, `derp:8443`,
  `envoy-gateway:10443`, `udp-relay:41641`). `cw --cloud policy log` has no
  hosted command yet (`#4000`, `network-and-egress.md`).

## `standard-stop-start`: the home, the workspace and the root persist until the image changes

- **Entry points:** `cw stop`, `cw start`, the dashboard's stop and start.
- **States to exercise:** a stop while a process writes; a start on the same
  volume; a file written outside the home and the workspace; a used volume
  whose disk has gone.
- **Driving it:**
  1. `cw exec --in std-a -- sh -c 'echo NONCE > ~/keep; echo NONCE > /workspace/keep; sudo sh -c "echo NONCE > /opt/gone"'`.
  2. `cw stop std-a`, then `cw start std-a`.
  3. `cw exec --in std-a -- cat ~/keep /workspace/keep /opt/gone` prints the
     nonce three times. The root disk is named by the image build, and setup's
     install state and output live on it, so setup does not run again on a
     start. A create on a new image build starts a fresh root, and `/opt/gone`
     is gone there.
  4. The Sandbox's `workspace` container has `CODEWIRE_VM_STATE=existing`.
     On a scratch sandbox only: stop it, remove its state disk from the
     volume, start it. Its Pod fails, and no empty workspace binds.
- **Proof:** the nonce read back from the three paths, the Sandbox's
  `existing`, and the failed Pod with nothing bound.
- **Gotchas:** a stop that takes the whole grace period means the guest did
  not power off when asked; record the stop's duration.
- **Observed:** steps 1 to 3 on Dev, 2026-11-24 (#5602): stop took 5 s,
  start 12 s, and all three nonces were kept. Re-observed on Dev, 2026-11-26
  (`cw v0.4.26`, source `78401cfc72` with runtime digest
  `sha256:a6d8ab5fa9d8d05263fceebc6dcb5256019cde5fc11972e4f0436cd4f4fe7d30`,
  and source `f07496877d` with runtime digest
  `sha256:34d0586252dae97b2a87f9a4a6ee5f3ddf624aa450fbed3ca2d3f24ff09d5550`,
  `#5602`): `CODEWIRE_VM_STATE=existing` was set on restart, all three paths
  persisted, and three consecutive `cw stop` (`5.55–5.71 s`) and `cw start`
  (`9.33–9.40 s`) cycles preserved appended workspace state (`LINES=1`, `2`,
  `3`); snapshot clearing (`--standard-vm`, `475–534 ms`) and snapshot fork
  (`13.22 s`, `CODEWIRE_VM_STATE=existing`, `~/keep` and `/workspace/keep`
  intact, `/tmp/gone` absent) also passed on Dev. Step 4 not yet observed.

## `standard-admission`: a Pod of the class that breaks the rule is refused

- **Entry points:** the cluster's admission policy; no user reaches this.
- **States to exercise:** a Pod of the class with a second container; one
  that asks to be privileged; one with a host path; one at another image
  digest; one that sets a command, and one that sets arguments; one with an
  SELinux type, and one with an unconfined seccomp or AppArmor profile; one
  whose image disk is another image, and one that mounts it writable; a Pod
  of another class that asks for the `/dev/kvm` device.
- **Driving it:** no command yet (#5602). The policy and the manifests that
  try each case are added with the profile.
- **Proof:** each refusal's message names the rule it broke, and nothing is
  created.
- **Observed:** on Dev, 2026-11-26 (source `e06341033f`, runtime digest
  `sha256:e4f91de6b6d50c720fe8da5fd1a914d3f6c0da2a03361fee0d83f3d8982e2995`,
  `#5602`): against Dev's enforced `codewire-shared-sandbox-runtime-security`
  and `codewire-standard-runtime-no-ephemeral-containers` Kyverno policies,
  an unmutated live `standard` Pod spec passed `kubectl create
  --dry-run=server`, while every single-field mutation was refused by
  `validate.kyverno.svc-fail` naming the broken rule (creating nothing):
  second container (`standard-runtime-pod-shape`), `privileged: true`
  (`deny-privileged`, `standard-runtime-pod-shape`), `hostPath` volume
  (`deny-host-path`, `standard-runtime-pod-shape`), another runtime image
  digest (`standard-runtime-image`), explicit `command` or `args`
  (`standard-runtime-pod-shape`), `seLinuxOptions.type`
  (`standard-runtime-pod-shape`), unconfined `seccompProfile` or
  `appArmorProfile` (`standard-runtime-pod-shape`), another image-disk
  reference (`standard-runtime-pod-shape`), writable image-disk mount
  (`standard-runtime-pod-shape: a standard Pod mounts its image disk
  read-only`), and a `commodity` Pod requesting `codewire.sh/kvm: 1`
  (`kvm-device-only-on-standard`).

## `commodity-retired`: the legacy `commodity` runtime is retired (#7506)

Target, not yet observed (#7506): `commodity` (legacy Kata + Cloud Hypervisor)
is retired; managed runtimes are `standard`, `gvisor`, and `confidential` only.

- **Entry points:** orchestration startup (`SANDBOX_RUNTIME_CONFIG_JSON` /
  `SANDBOX_RUNTIME_PROFILE`), `cw --cloud create`, `cw ls` / `cw inspect` /
  `cw stop` / `cw start` / `cw rm` on any legacy `commodity` environment, and
  Dev confidential smoke Kustomization.
- **States to exercise:**
  - configuring `default_profile: "commodity"` or `SANDBOX_RUNTIME_PROFILE=commodity`
    is refused at orchestration startup;
  - `cw --cloud create` (default or custom OCI image) never creates or falls
    back to `commodity`;
  - any legacy `commodity` environment still in storage can be listed,
    inspected, stopped, and destroyed cleanly, while `cw start` is refused with
    a clear retired-runtime error;
  - `codewire-commodity-runtime-smoke` is no longer rendered by the
    confidential-smoke Kustomization or Helm chart.
- **Driving it:**
  1. Start orchestration with `default_profile: "commodity"` and confirm it
     exits non-zero naming `commodity` as retired/unsupported.
  2. Create a sandbox with default and custom OCI images and confirm both run
     on `standard`.
  3. On a legacy `commodity` row, confirm list/inspect/stop/destroy succeed and
     start is refused cleanly without deserialization failure.
  4. Render `deployments/k8s/runtime-profiles/confidential-smoke` and the Helm
     chart with `confidentialSmoke.enabled=true,phase=confidential-snp` and
     confirm no `codewire-commodity-runtime-smoke` Job is emitted.
- **Proof:** startup refusal message, `standard` RuntimeClass on new creates,
  clean read/delete and start-refusal on legacy `commodity` rows, and absence
  of `codewire-commodity-runtime-smoke` in rendered manifests and Dev
  `codewire-runtime-probes`.
- **Observed:** not yet observed.

## `standard-all-orgs-default`: every organization defaults to `standard` with no per-org checkbox

Built, not yet observed (#6817): `standard` is unconditionally the default
runtime for all organizations whenever the deployment sets
`default_profile: "standard"` (Dev and Production), and per-organization
checkbox gating is retired.

- **Entry points:** `cw --cloud create` in any existing or newly created
  organization; the admin organization page (`/admin/organizations/<id>/`);
  the deprecated `SetOrganizationStandardRuntime` and
  `ListStandardRuntimeOrganizations` AdminService RPCs.
- **States to exercise:**
  - a create in an existing organization and in a newly created organization,
    without any per-org toggle;
  - the admin organization page shows no "Standard runtime" checkbox;
  - a legacy `commodity` sandbox still lists, inspects, stops, starts and
    destroys on `commodity`;
  - a global admin calling the deprecated `SetOrganizationStandardRuntime` RPC
    is refused with `failed_precondition` (`standard_runtime_org_toggle_retired`),
    and an organization admin or API key is refused with `permission_denied`.
- **Driving it:**
  1. `cw --cloud create --name std-default` in a fresh organization with no
     admin opt-in; the operator reads its Pod's RuntimeClass.
  2. Open `/admin/organizations/<id>/` as a global admin and confirm no
     "Standard runtime" checkbox is rendered.
  3. Stop, inspect and start (or destroy) a legacy `commodity` sandbox; the
     operator confirms its RuntimeClass stays `commodity`.
  4. Call `SetOrganizationStandardRuntime` as a global admin and confirm
     `failed_precondition`; call it as a non-global-admin or API key and
     confirm `permission_denied`.
- **Proof:**
  - `std-default` runs on RuntimeClass `standard` with no org-level opt-in;
  - the admin organization page renders no Standard runtime checkbox;
  - the legacy `commodity` sandbox stays on `commodity` and completes lifecycle
    operations cleanly;
  - `SetOrganizationStandardRuntime` rejects global-admin mutations with
    `failed_precondition` and non-admin/API-key callers with `permission_denied`.
- **Observed:** not yet observed.

## `standard-suspend`: an idle sandbox's VM pauses in its Pod and any use resumes it

Target, not shipped (#5529). The contract is
[`docs/dev/IDLE-STOP.md`](../dev/IDLE-STOP.md), "Suspend".

- **Entry points:** `idle_suspend` in `codewire.yaml`, `cw create --idle-suspend`,
  `cw update NAME --idle-suspend`, `cw suspend NAME`, `cw resume NAME`; waking by
  `cw resume`, `cw exec`, `cw shell`, `ssh`, a preview visit, an agent request or
  the dashboard's terminal.
- **States to exercise:**
  - `cw suspend NAME` on a running `standard` sandbox (even with `idle_suspend` off): pauses immediately and `cw ls` reads `suspended`; a repeat `cw suspend NAME` prints already suspended and exits 0 without waking it;
  - `cw resume NAME` on a suspended `standard` sandbox: wakes immediately, keeps running processes, and `cw ls` reads `running`; a repeat `cw resume NAME` prints already running and exits 0;
  - `cw suspend NAME` on a stopped or `commodity` sandbox, and `cw resume NAME` on a stopped sandbox: each refused with its reason;
  - `idle_suspend` off (the default): an idle sandbox never suspends;
  - on: it suspends after its timeout, and `cw ls` reads `suspended`;
  - set on a `commodity` sandbox: refused by name;
  - each wake path;
  - a long-lived connection through a pause of 10+ minutes;
  - the guest clock after a 30-minute pause;
  - idle stop reached while suspended: the sandbox resumes, then stops cleanly;
  - a pause asked by a guest process, not the daemon: the sandbox stays `running`, and the next activity check resumes it;
  - a freeze that fails after `ok`: the sandbox is back to `running` within 30 seconds, and the time is billed as running;
  - a sandbox on a runtime image from before suspend: never asked, and `cw info` says it can't suspend;
  - a gap in a boot's pause records: up to 60 seconds billed as suspended; longer, billed as running past the last state record and flagged for review;
  - a stop of a suspended sandbox: it is woken, its last lines are read, then it stops, and nothing is flagged;
  - a Pod deleted while its VM is paused, not by orchestration's stop: suspended time ends at the Pod's end, and the end is settled as a gap;
  - from #6367:
    - after resume, the front door re-admits the Sandbox, its leaves are re-signed, and the first request waits rather than drops (#6267);
    - the first proxied request after resume refreshes a real token that expired while it slept;
    - a credential revoked while suspended is refused on the first request after resume;
    - the no-token-at-rest scan of the suspended image finds placeholders only (for hibernate, when hibernate lands: the memory image).
- **Driving it:**
  1. `cw --cloud create --name std-s --idle-suspend 5m`, start a `sleep 3600` in a shell, and leave it idle for 5 minutes. `cw ls` reads `suspended`, and the operator reads the Pod still Ready and its CPU near zero.
  2. `cw exec --in std-s -- date` answers. The time from the command to the answer is recorded, `date` matches the client's clock, the `sleep` is still listed, and `cw ls` reads `running`.
  3. Repeat with `ssh`, a preview visit and the dashboard's terminal, each from `suspended`.
  4. Hold an `ssh` session open across a 10-minute suspend: it survives. A TCP stream through `cw-egress` either survives or resets once, as the contract says.
  5. `cw update std-s --idle-suspend off`: it no longer suspends. On a `commodity` sandbox, `--idle-suspend 5m` is refused.
  6. Inside `std-s`, a process other than the daemon sends `suspend` on vsock port 7784. The operator reads a `paused` record in the Pod log, `cw ls` still reads `running`, and the next activity check (at most 30 seconds later) resumes it, leaving a `resumed` record.
  7. The operator compares the billing session's suspended seconds with the Pod log's `paused` and `resumed` records for the walk: they match to the second, and no gap is flagged.
  8. With `idle_suspend` off, run `cw suspend std-s`, verify `cw ls` reads `suspended` and a second `cw suspend std-s` exits 0 ("already suspended") without waking the VM; run `cw resume std-s`, verify `cw ls` reads `running`, the `sleep` PID is unchanged, and a second `cw resume std-s` exits 0 ("already running"). Verify `cw suspend` on a `commodity` or stopped sandbox and `cw resume` on a stopped sandbox are each refused with a clear next step.
- **Proof:** the state transitions in `cw ls` and the API, the wake times, the `sleep`'s PID unchanged across the pause, the clock difference, the operator's Pod reads (Ready, the same Pod UID, no restart), the billing record's suspended seconds taken from the supervisor's pause record, and #6367's four checks.

## `standard-systemd`: a `standard` sandbox on the unified `workspace` disk boots systemd as container PID 1

Contract: [`docs/dev/SYSTEMD-WORKSPACE.md`](../dev/SYSTEMD-WORKSPACE.md), "On the `standard` profile" (#5638, #5602, #6734).

- **Entry points:** `cw --cloud create` on a `standard` deployment whose `standard.workspace_disks` entry is built from the unified `workspace` image (or a legacy `workspace-systemd` disk during retirement), with `CODEWIRE_WORKSPACE_INIT=systemd`.
- **States to exercise:** boot with no failed units; `systemctl --user` user manager and persistent user unit across stop/start; guest Docker with `docker.service` masked; `codewire-daemon.service` masked and `127.0.0.1:17777` unbindable; `CAP_SYS_ADMIN` dropped and `AF_VSOCK` refused by seccomp (for both user and `sudo`); clean stop via `SIGRTMIN+3`.
- **Driving it:**
  1. `cw --cloud create --name std-sd`, then `cw exec --in std-sd -- sh -c 'cat /proc/1/comm; systemctl is-system-running; systemctl --failed --no-legend | wc -l; stat -fc %T /sys/fs/cgroup'`.
  2. `cw exec --in std-sd -- sh -c 'systemctl is-enabled codewire-daemon.service || true; systemctl is-enabled docker.service || true; systemctl --user is-system-running; echo $XDG_RUNTIME_DIR'`.
  3. Enable and start a user unit (`~/.config/systemd/user/keep.service`), run `cw stop std-sd && cw start std-sd`, and confirm `systemctl --user is-active keep.service` prints `active`.
  4. `cw exec --in std-sd -- docker run --rm busybox echo ok`, verify `sudo -n mount -t tmpfs none /mnt` fails, and verify `socket(AF_VSOCK, SOCK_STREAM)` fails with `EAFNOSUPPORT` both as `codewire` and under `sudo -n`.
- **Proof:** step 1 prints `systemd`, `running`, `0`, `cgroup2fs`; step 2 shows `masked` / `masked-runtime`, `running`, and `/run/user/1000`; step 3 prints `active` across restart; step 4 runs Docker while refusing both `mount` and `AF_VSOCK`, and `cw stop` completes cleanly well inside the Pod grace period.
- **Observed:** not yet observed on Dev (local `/dev/kvm` A/B verification passed on 2026-11-27; Dev walk follows merge and Dev promotion).

## `standard-hibernate`: a `standard` sandbox hibernates to its volume and restores with processes intact

Contract: [`docs/dev/SANDBOX-SLEEP.md`](../dev/SANDBOX-SLEEP.md) and
[`docs/dev/SANDBOX-DAEMON.md`](../dev/SANDBOX-DAEMON.md) ("Claim-time
workspace binding", `#6647`).

- **Entry points:** `idle_hibernate` in `codewire.yaml`,
  `cw create --idle-hibernate`, `cw update NAME --idle-hibernate`,
  `cw hibernate NAME`, `cw start NAME`, start-on-access (`cw exec`,
  `cw shell`, `ssh`, preview visit), `cw ls`, `cw info`, and the dashboard
  state pill.
- **States to exercise:**
  - `idle_hibernate` off (the default): an idle sandbox never hibernates;
  - `idle_hibernate` on (`5m` in the walk) and manual `cw hibernate NAME`
    from both `running` and `suspended`: `cw ls` reads `hibernated`, the Pod
    is gone, and the PVC stays;
  - `cw hibernate NAME` and `--idle-hibernate` on a `commodity` or
    `confidential` sandbox: refused, naming the runtime profile;
  - `--idle-suspend 10m --idle-hibernate 5m`: refused, naming both settings;
  - restore by `cw start NAME` and by start-on-access: the running process
    keeps its PID and keeps writing, files and durable sessions stay, the
    guest clock matches the host, and the name, preview URL and tailnet
    name/address stay;
  - `cw-security` re-bind and memory-file boundaries (`#5484`, `#6647`):
    - new Pod tokens replace checkpointed copies before the workload thaws
      and before re-bind;
    - a request to the new Pod's port `7777` between restore and re-bind is
      refused;
    - after re-bind, the old Pod's daemon credential and an old credential
      bridge epoch handle are refused;
    - the re-bind makes a fresh tailnet node key and the coordinator drops
      the old node key in the same bind;
    - the memory file sits outside guest reach, is restored at most once,
      and is deleted from the volume after re-bind succeeds;
  - product disk snapshot and fork of a hibernated sandbox: the memory file
    is excluded;
  - billing: the running/paused session closes at the host-observed
    `hibernated` record and a `hibernated` session draws only allocated
    `disk_gib` (excluding memory-file headroom) at the admin pricing table's
    storage rate (`0` until set, `#5782`);
  - `#6367`: no-token-at-rest scan of the hibernate memory image finds
    placeholders only, and proxied credentials still work / honor revocation
    after restore;
  - `#7009` (observed on Kind 2026-12-03; Dev not yet observed): a long-running
    process started before hibernate that loads `NODE_EXTRA_CA_CERTS` once at
    startup (such as Claude Code / Node.js) still verifies the restored front
    door's freshly signed leaf and completes an intercepted HTTPS request after
    hibernate/resume without restarting the process.
- **Driving it:**
  1. `cw --cloud create --name std-h --idle-hibernate 5m`, start a background
     loop writing its PID and counter to `/tmp/beat` and a file in
     `/workspace/keep`, and publish a preview port.
  2. `cw hibernate std-h` (and separately let a fresh sandbox cross its
     `idle_hibernate` timeout): `cw ls` reads `hibernated`, `cw info std-h`
     names when and why it hibernated, and the operator confirms the Pod is
     gone while the PVC remains.
  3. On a `commodity` sandbox, run `cw hibernate` and
     `cw update --idle-hibernate 5m`: both refuse and name `commodity`.
  4. `cw start std-h` (and separately wake a hibernated sandbox via
     start-on-access): `cw exec --in std-h -- cat /tmp/beat` read twice shows
     the same PID still ticking, `/workspace/keep` is intact, `date` matches
     the host clock, and the preview URL serves under the same hostname.
  5. Operator's half (and automated boundary tests): verify port `7777` is
     refused between restore and re-bind; verify the old daemon credential
     and an old credential bridge epoch handle are refused after re-bind;
     verify the coordinator no longer holds the old tailnet node key; verify
     the memory file is absent from the volume after re-bind; verify a
     snapshot/fork excludes the memory file; verify billing recorded the
     hibernated stretch from host-observed records at the admin storage rate.
- **Proof:** unchanged process PID and advancing `/tmp/beat` across Pod
  deletion and recreation (new Pod UID), the `commodity` refusal naming the
  runtime, each `cw-security` refusal (7777 pre-bind, old daemon credential,
  old epoch handle, dropped old tailnet node key), absence of the memory file
  post-bind and in snapshots, and billing's host-observed `hibernated`
  session matching the Pod log record.
- **Gotchas:** record the hibernate write duration, restore duration, and
  re-bind duration; clean up all scratch sandboxes by exact name with
  `cw rm --yes NAME`.
- **Observed:** on Dev, 2026-11-28 (`cw 0.1.0` built from `e4898d202f`,
  Dev source `74dd96eccc`, signed `pod-runtime` digest
  `sha256:9473fa96bd2649ccd795d707d13fc2c2ed7794ab6d0b06da2ad8ec964373856a`,
  `#6647`):
  - Paused warm-pool members logged
    `vm-pause-state {"generation":1,"sequence":1,"state":"paused"}`;
    `--idle-suspend 10m --idle-hibernate 5m` was refused with
    `validation failed`.
  - Plain default `cw --cloud create --idle-hibernate 5m --ttl 1h` completed
    in `1.35 s` (`Isolation: standard`, `2000m / 8192MB / 120GB`,
    `IdleHibernate: 5m`, `NetworkPolicy: open (default) · enforced`,
    `Egress: enforced`, guest kernel `6.18.48-codewire3`, PID 1 `systemd`,
    PVC `129Gi / 129Gi` carrying unbilled memory headroom above `120 GiB`
    billed disk).
  - Manual `cw --cloud hibernate` from `running` completed in `35.6 s`:
    `cw ls` showed `hibernated`, `cw info` showed `HibernatedAt`,
    `HibernateReason: user`, `StopReason: hibernate_user`, repeat
    `cw hibernate` exited 0 (`is already hibernated`), Pod was deleted while
    the `129Gi` PVC remained, and DB `hibernate_record` recorded
    `restore_generation: 1` and `memory_bytes: 8589934592`.
  - Manual `cw --cloud start` restored live in `11.2 s` total (CLI
    `Restored from hibernate in 10.9s.`, runtime
    `restored VM is serving after 6429 ms (total_ms=6786)`) into a new Pod
    UID (`vm-hibernate-record {"event":"restored","restore_generation":1}`,
    `NetworkPolicy`/`Egress: enforced`, post-restore `/state/runtime`
    hibernate artifacts empty, `CODEWIRE_VM_RESTORE_GENERATION` stripped to
    `0`): pre-hibernate background ticker kept exact PID `69` advancing
    `CNT=6 -> 21 -> 26`, `/workspace/keep` and `~/keep` matched, and guest
    clock matched host clock (`DIFF=0 s`).
  - `cw suspend` -> `cw resume` kept PID `69` (`CNT=74`), then
    `cw suspend` -> second `cw hibernate` from `suspended` on the restored
    Pod completed in `37.1 s`, and start-on-access `cw exec` restored in
    `13.7 s` (runtime `restored VM is serving after 5167 ms (total_ms=5521)`)
    into a 3rd distinct Pod UID
    (`vm-hibernate-record {"event":"restored","restore_generation":2}`) with
    exact PID `69` still ticking (`CNT=86`).
  - On a `commodity` sandbox (`--image debian:bookworm-slim`), `cw hibernate`
    refused naming `commodity`. Dev billing recorded
    `sandbox_running_sessions` with `runtime_type = 'sandbox_hibernate'` and
    `disk_gib = 120` (unbilled headroom excluded).
  - Re-bind and memory-file security boundaries (port `7777` refused before
    `rebind-ok`, one-shot `rebind-ok`, old daemon credential and credential
    bridge epoch refusal, fresh tailnet node key rotation, snapshot clearing)
    are verified by automated unit/boundary tests across `#6649`–`#6703`.
  - Observed on Dev, 2026-12-16 (`cw v0.4.80`, `scripts/runtime/dev/hosted-interception-sleep-walk.sh`, run `20261216t200949z-d7abab`, `#6367`, `#7009`):
    - Pre-sleep: `ANTHROPIC_AUTH_TOKEN` held placeholder only (`placeholder=1 canary=0`), first proxied request to `https://api.anthropic.com/v1/messages` returned provider `401` (`refusal=none`, valid `codewire-request-id`).
    - `cw suspend` -> `cw resume`: first proxied request after resume returned provider `401` with zero dropped first request (`#6267`) and identical interception CA SHA-256.
    - `cw hibernate` -> `cw start` (`Restored from hibernate in 10.0s.`): first proxied request after restore returned provider `401` with zero dropped first request (`#6267`) and identical interception CA SHA-256 (`#7009`).
    - Revocation while suspended: `cw suspend` -> `cw credentials --cloud revoke` -> `cw resume`; first proxied request after resume refused with `403` and `Codewire-Refusal: credential_revoked`. All scratch objects deleted by ID and verified absent.
  - Not yet observed live on Dev: natural `idle_hibernate` timeout expiry,
    preview URL continuity across restore, dashboard state pill, raw Dev PVC
    hibernate memory image canary scan, 10-Sandbox live Dev fleet across real
    OAuth expiry (the personal-walk identity is capped at `2/2` concurrent
    Sandboxes; 10-Sandbox concurrent refresh coalescing is proven against real
    restricted PostgreSQL in `crates/codewire-credential-broker/src/platform/tests/sleep_and_fleet.rs`),
    and standalone `cw update --idle-hibernate` without another update flag
    (currently hits CLI's empty-change guard before reaching the server).

## `standard-hibernate-fallback`: an unrestorable hibernate boots cleanly from the disks

Contract: [`docs/dev/SANDBOX-SLEEP.md`](../dev/SANDBOX-SLEEP.md), "When a
restore cannot happen (fallback)" (`#6647`).

- **Entry points:** `cw start NAME`, `cw info NAME`, and the dashboard
  Sandbox page.
- **States to exercise:**
  - memory file missing, incomplete, or damaged on the volume;
  - workspace image disk rebuilt (`image_disk_id` or `build_id` mismatch);
  - VMM `sha256` or runtime image digest mismatch (including waking a
    hibernated Sandbox whose recorded `runtime_image_digest` is behind the
    cluster's current `pod-runtime` pin: orchestration cold-boots on the
    current `pod-runtime` image with `runtime-image-digest-mismatch`,
    preserving `/workspace` and durable session metadata — not yet observed on
    Dev, `#7066`), or runtime image past its 30-day admission allow window;
  - restore generation already consumed (restore-once guard).
- **Driving it:**
  1. Hibernate a scratch `standard` sandbox that has a file written in
     `/workspace/keep` and `~/keep` plus a background process.
  2. Induce each unrestorable condition in turn (corrupt/truncate the memory
     file on the scratch volume, mismatch the image disk build or VMM/runtime
     digest, or expire the hibernate record past the 30-day allow window).
  3. Run `cw start NAME`, then `cw info NAME` and
     `cw exec --in NAME -- cat /workspace/keep ~/keep`.
- **Proof:** the start succeeds via cold boot from the disks without hanging
  or failing, `/workspace/keep` and `~/keep` are intact, the background
  process from before hibernate is gone, the broken memory file is deleted
  from the volume, and `cw start` and `cw info` clearly state that processes
  were lost and files were kept, naming why restore could not happen.
- **Gotchas:** never mutate a non-scratch sandbox volume; remove scratch
  sandboxes by exact name at the end.
- **Observed:** on Dev, 2026-11-28 (`cw 0.1.0` built from `e4898d202f`,
  Dev source `74dd96eccc`, signed `pod-runtime` digest
  `sha256:9473fa96bd2649ccd795d707d13fc2c2ed7794ab6d0b06da2ad8ec964373856a`,
  `#6647`):
  - **Host-runtime `generation-mismatch` (`10.8 s`):** after hibernating a
    scratch `standard` sandbox and mutating only its DB
    `hibernate_record.restore_generation` to `999`, `cw --cloud start`
    cleanly cold-booted from disks (`NetworkPolicy`/`Egress: enforced`), host
    emitted `vm-hibernate-record {"event":"fallback","reason":"generation-mismatch","restore_generation":999}`,
    `/state/runtime` hibernate artifacts were deleted (confirmed empty), both
    `/workspace/keep` and `~/keep` were intact (post-freeze `syncfs`), the
    pre-hibernate background process (PID `68`) was gone, and both `cw start`
    and `cw info` surfaced the `generation-mismatch` fallback notice.
  - **Orchestration 30-day expiry (`runtime-image-expired`, `10.6 s`):**
    after backdating only a scratch sandbox's `hibernated_at` by 31 days,
    `cw --cloud start` cleanly cold-booted from disks
    (`NetworkPolicy`/`Egress: enforced`), kept `/workspace/keep` and
    `~/keep`, confirmed pre-hibernate PID `68` gone, and surfaced
    `runtime-image-expired` in both `cw start` and `cw info`.
  - Damaged/corrupted memory files, VMM digest mismatch, runtime-image digest
    mismatch, image-disk build mismatch, and VM-config mismatch fallback
    paths are additionally verified by unit tests in
    `codewire-local-vmm::pod_runtime::hibernate`. All scratch sandboxes were
    removed with `cw rm --yes`.

## `standard-hibernate-maintenance`: a node maintenance restart hibernates, notifies, reboots, and resumes with processes intact

Contract: [`docs/dev/SANDBOX-SLEEP.md`](../dev/SANDBOX-SLEEP.md), "Node
maintenance hibernate and auto-resume".

- **Entry points:** `AdminService.PrepareNodeMaintenance`,
  `AdminService.GetNodeMaintenanceStatus`,
  `AdminService.CompleteNodeMaintenance`, the infrastructure node-upgrade
  workflow, `cw ls`, `cw info`, dashboard notice, and transactional email
  notifications.
- **States to exercise:**
  - Kubernetes `TokenRequest` + `TokenReview` authentication (#7927) via
    `CODEWIRE_NODE_MAINTENANCE_SA` with `--audience=codewire-node-maintenance`
    (and negative proofs: wrong audience, wrong ServiceAccount, and calling a
    non-maintenance `AdminService` RPC such as `GetStats` are all refused);
  - a running `standard` Sandbox on the target node with an in-memory process;
  - an already user-hibernated `standard` Sandbox on the same node (must stay
    hibernated after maintenance completes);
  - pre-maintenance `starting` notification queued for affected owners;
  - post-reboot auto-resume restoring exact PID and RAM-only state, plus
    `resumed` notification queued.
- **Driving it:**
  1. Mint a 15-minute audience-bound ServiceAccount token
     (`kubectl create token codewire-node-maintenance --audience=codewire-node-maintenance --duration=15m`)
     and confirm `AdminService.GetStats` refuses it (`unauthenticated`) while
     a wrong-audience token is refused on `PrepareNodeMaintenance`.
  2. Start a scratch `standard` Sandbox with a RAM-only stateful daemon and
     record its PID and nonce.
  3. Call `PrepareNodeMaintenance` for the node with the maintenance token;
     confirm the Sandbox moves to `hibernated` with
     `HibernateReason: maintenance`, `node_maintenance_runs.started_by` records
     the verified ServiceAccount username, and a `starting` notification is
     queued.
  4. Reboot the node through the infrastructure node-upgrade workflow (or
     complete maintenance after Pod removal and uncordon).
  5. Call `CompleteNodeMaintenance`; confirm the Sandbox restores into a new
     Pod UID with the exact same PID and RAM-only state, a `resumed`
     notification is queued, and any pre-existing user-hibernated Sandbox
     remains hibernated.
- **Proof:** unchanged PID and RAM-only state across maintenance, distinct
  Pod UID, `starting` and `resumed` outbox records, non-maintenance
  hibernated Sandboxes untouched, and ServiceAccount `TokenReview` auth
  scoped strictly to the three node-maintenance RPCs.
- **Observed:** not yet observed.

## `standard-direct-udp`: a `standard` sandbox establishes a direct UDP WireGuard path in broker mode

- **Entry points:** `cw --cloud create`, `cw doctor tailnet <env> --direct-wait 20s --expect direct_udp --output json`, and `cw exec`.
- **States to exercise:** a fresh `standard` sandbox (warm-pool adoption and cold create) on a deployment with `CODEWIRE_DIRECT_UDP_LB_ENABLED=true`; client-initiated direct UDP WireGuard upgrade terminated in `pod-runtime` outside the guest VM; negative proof that unauthenticated UDP sent to `cw-tailnet-udp-<env>` receives zero replies and guest-initiated UDP (even from privileged workload containers) cannot bypass `cw-egress`.
- **Driving it:**
  1. Create a `standard` sandbox (`cw --cloud create --name std-udp`).
  2. Operator reads the namespace: `Service/cw-tailnet-udp-<env>` (`type: LoadBalancer`, `targetPort: 31000`) exists with the deployment's direct-UDP VIP and allocated port; `cw-daemon-net-<env>` (and `cw-daemon-warm-<env>` for a warm-pool create) admits world UDP 31000 ingress while egress stays strictly broker peers.
  3. Run `cw doctor tailnet std-udp --direct-wait 20s --expect direct_udp --output json`.
  4. Verify `cw ssh std-udp -- true` succeeds over direct UDP (including after in-place suspend) and guest outbound UDP to an arbitrary public IP fails closed (no raw guest UDP `:31000` bridge exists).
- **Proof:** `cw doctor tailnet` exits 0 with `transport=direct_udp` over the advertised `cw-tailnet-udp-<env>` VIP:port; `cw ssh` splices cleanly into guest SSH vsock `7782`; guest UDP exfil fails closed; egress lockdown passes.
- **Observed:** on Dev and Production, 2026-12-06 (`cw v0.4.51`, signed `pod-runtime` digest `sha256:1fbc96a8279f2ec6cc34c5a222c46bbd061b8813940ca9d64952e539ce4270db`, `#6836`, `#6902`, `#6925`, `#7147`):
  - **Dev** (source `132d0f4a20`, Dev smoke identity): 4/4 consecutive `cw --cloud create --isolation standard` runs (3 warm inline in `310–917 ms`, 1 cold in `26,724 ms`) passed `cw doctor tailnet --direct-wait 20s --expect direct_udp --output json` with `transport=direct_udp`, `endpoints=1`, `path=250–251 ms`, forced DERP fallback `derp`, `cw exec uname -r` `6.18.48-codewire4`, guest outbound UDP to `1.1.1.1:53` timing out (`TimeoutError`), and `0` remaining scratch sandboxes.
  - **Production** (`v0.4.59`, source `551ffbdcce`, Production smoke identity): 4/4 consecutive `cw --cloud create --isolation standard` runs (3 warm inline in `1,054–1,183 ms`, 1 async `pending -> running` in `5,491 ms`) passed `cw doctor tailnet --direct-wait 20s --expect direct_udp --output json` with `transport=direct_udp`, `endpoints=1` (0 `udp_relay` / `endpoints=0` occurrences), `session=215–276 ms`, `path=250–251 ms`, forced DERP fallback `derp`, `cw exec uname -r` `6.18.48-codewire4`, guest outbound UDP to `1.1.1.1:53` timing out (`TimeoutError`), and `0` remaining scratch sandboxes after immediate `cw rm --yes <id>` cleanup.
  - Operator Service/NetworkPolicy inspection on Production, post-suspend `cw ssh` over direct UDP, and an external unauthenticated UDP negative probe are not yet observed.

## `standard-arbitrary-oci-image`: any Linux OCI image boots on hosted `standard` without falling back to `commodity`

Contract: [`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`](../dev/STANDARD-ARBITRARY-OCI-IMAGES.md).

- **Entry points:** `cw --cloud create --image <ref>`, `cw exec`, `cw stop`, `cw start`, `cw hibernate`, and `cw resize` on a deployment with `default_profile: "standard"` and `standard.allow_arbitrary_images: true`.
- **States to exercise:**
  - plain glibc OCI image (`ubuntu:24.04`, `python:3.12-slim`) with no `codewire` user (uid 1000 normalized in overlayfs upper);
  - musl OCI image (`alpine:3.21`) booting `image` mode with static musl `/codewire/bin/cw` and graceful skip when `dockerd` tooling is absent;
  - custom image built `FROM` the workspace-systemd image (not in `standard.workspace_disks`), auto-detecting `systemd` mode via `CODEWIRE_WORKSPACE_INIT=auto`;
  - stop/start and hibernate/restore reusing the sealed `0400` per-sandbox `image.raw` on `/state/runtime/image-disks/custom` with zero Phase 1 registry pulls;
  - negative admission proof: warm pool templates remain locked to `CODEWIRE_STANDARD_IMAGE_DISK_REFERENCE` and refuse `CODEWIRE_IMAGE_SOURCE=oci-pull`; per-environment `oci-pull` Pods carry zero image volumes and fail closed on private-IP/SSRF pull targets via `cw-egress` `StreamPurpose::ImagePull`.
- **Driving it:**
  1. Create scratch sandboxes with `--image ubuntu:24.04`, `--image alpine:3.21`, and `--image python:3.12-slim` (and a custom systemd image) on a `standard` deployment with `allow_arbitrary_images: true`.
  2. Operator verifies each Pod runs `runtimeClassName: standard`, carries zero `volumes[].image` entries, sets `CODEWIRE_IMAGE_SOURCE=oci-pull`, `CODEWIRE_WORKSPACE_INIT=auto`, `CODEWIRE_VM_EGRESS_MODE=broker`, and reserves unbilled `oci-pull` PVC headroom (`+22 GiB`) without inflating billed `disk_gib` or guest `state.raw`/`docker.raw` sizes.
  3. Run `cw exec -- id` (expect uid/gid `1000`), verify image binaries (`python3 --version` / `/etc/os-release`), write a file to `/workspace/keep` and `~/keep`, then `cw stop` and `cw start` (verify `CODEWIRE_VM_STATE=existing`, Phase 1 skipped, files preserved, ~1.5 s cold boot).
  4. Verify `cw resize` grows the PVC preserving the unbilled headroom, and `cw hibernate` + `cw start` restores against the sealed custom `image.raw`.
- **Proof:** `runtimeClassName: standard` with zero image volumes, uid `1000` exec parity across glibc/musl/systemd images, zero re-pull on restart (`reusing sealed custom image disk`), and negative admission/SSRF refusals.
- **Observed:** not yet observed (#6893, #6895).

## `standard-root-disk`: the VM's rootfs overlay disk scales with requested Sandbox disk size

Contract: `crates/codewire-orchestration-core/src/sandbox/template/standard.rs` (`root_disk_mib`), `crates/codewire-local-vmm/src/pod_runtime/settings.rs` (`CODEWIRE_VM_ROOT_DISK_MIB`), and [`docs/CONFIGURATION.md`](../CONFIGURATION.md) (#7118, #7125).

- **Entry points:** `cw --cloud create --disk <GiB>` and `cw --cloud resize --disk <GiB>` on a `standard` deployment.
- **States to exercise:**
  - a `standard` sandbox at `>= 60 GiB` disk (such as `60 GiB` or default `120 GiB`): `CODEWIRE_VM_ROOT_DISK_MIB` is stamped at `17120` (`60 GiB`) or `32768` (`120 GiB`), and guest `df -m /` reports `>= 16,000 MiB` available;
  - a minimum-size `standard` sandbox (`8 GiB`): validates and boots cleanly with `CODEWIRE_VM_ROOT_DISK_MIB=4096` and non-overlapping sparse budgets for `root.raw`, `state.raw`, and `docker.raw` (`root + state + docker <= usable_volume_mib`);
  - a resize from a smaller disk (`< 24 GiB`, `4,096 MiB` root) to `60 GiB`: `cw __pod-runtime` grows `root.raw`, `state.raw`, and `docker.raw` before cold boot without shrinking any sparse disk or exceeding the PVC.
- **Driving it:**
  1. `cw --cloud create --name std-root-60 --isolation standard --disk 60`, then run `cw exec --in std-root-60 -- df -m /` and `cw exec --in std-root-60 -- lsblk`.
  2. Operator reads the `std-root-60` Pod spec and confirms `CODEWIRE_VM_ROOT_DISK_MIB=17120` alongside `CODEWIRE_VM_STATE_DISK_MIB` and `CODEWIRE_VM_DOCKER_DISK_MIB` fitting inside the usable volume.
  3. `cw --cloud create --name std-root-8 --isolation standard --disk 8`, then run `cw exec --in std-root-8 -- df -m / /workspace` and confirm clean boot with `CODEWIRE_VM_ROOT_DISK_MIB=4096`.
  4. Remove both scratch sandboxes with `cw rm --yes`.
- **Proof:** `df -m /` reports `>= 16,000 MiB` available on `std-root-60` (matching `vdc` ~`16.7G`), `std-root-8` boots cleanly with `4,096 MiB` root and non-overlapping sparse disk budgets, and both scratch sandboxes are deleted afterwards.
- **Observed:**
  - **Dev (`ec5523bd55`, `cw 0.1.0` built from `ec5523bd55`, `pod-runtime@sha256:12ff2a8abe6987845096ff71fd782896104ad46ad5d84ec4fe77e3e8a40a4ab3`, 2026-12-08, Dev smoke identity, `#7265`, `#7359`, `#7363`):**
    on a fresh `120 GiB` `standard` sandbox (`2 vCPU / 8 GiB RAM`):
    - `/proc/cmdline` carried `codewire.disk_layout=unified:669f9c09b79174a14c423d7b807f70bf29e6f546d280969d658885cd554d06fb`.
    - `lsblk` showed a single writable ext4 disk `vda` (`111.3G`) with no
      separate `root.raw` or `docker.raw`; `df -h` showed `110G` (`109G`
      available) shared across `/`, `/workspace`, `/tmp`, `/home/codewire`, and
      `docker run --rm busybox df -h /` (`109.0G`).
    - Host PVC `usedBytes` (read-only kubelet `/stats/summary`) rose from
      `683 MiB` (`716,419,072` bytes) to `2,999 MiB` (`3,144,777,728` bytes,
      `+2,315 MiB`) after writing `256 MiB` to `/workspace` + `2,048 MiB` to
      `/tmp`, stayed `2,999 MiB` after `rm + sync`, and dropped back to
      `695 MiB` (`728,854,528` bytes, **`2,304 MiB` reclaimed**) after live
      snapshot capture triggered guest PID 1 pre-freeze `FITRIM` over Cloud
      Hypervisor `sparse=on` (zero `FITRIM` errors/timeouts in `pod-runtime`
      logs). Scratch sandbox and snapshot removed by exact name afterwards (0
      leftovers). `8 GiB` minimum-size and resize legs not yet observed.
  - Earlier partial Dev check on 2026-12-05 (orchestration `8061dce63a`, pinned `pod-runtime` `sha256:1fbc96a8279f2ec6cc34c5a222c46bbd061b8813940ca9d64952e539ce4270db` built at `364623533c`, predating `#7125` and `#7363`): orchestration stamped `CODEWIRE_VM_ROOT_DISK_MIB=17120` onto a fresh `60 GiB` `standard` Pod, while inside the guest `df -m /` remained `3,920 MiB` available (`vdc = 4G`).

## `standard-zram-swap`: compressed in-RAM swap is active by default on `codewire7`

Contract: `scripts/ci/verify/linux-vmm-kernel/{x86_64,arm64}.config`, `crates/codewire-vmm-guest-probe/src/guest/zram.rs`, and [`docs/dev/STANDARD-VM-DISK-LAYOUT.md`](../dev/STANDARD-VM-DISK-LAYOUT.md) (`#8533`).

- **Entry points:** `cw --cloud create` on a `standard` deployment running guest kernel `6.18.48-codewire7`.
- **States to exercise:**
  - default boot: `swapon --show` lists `/dev/zram0` at ~50% of guest RAM (priority `100`, `lz4` compression), `cat /proc/sys/vm/page-cluster` prints `0`, and `/proc/pressure/{cpu,io,memory}` are readable by default;
  - memory-burst workload (e.g., allocating compressible anonymous pages beyond physical RAM): pages compress into `/dev/zram0` without OOM or disk swap I/O;
  - older kernel fallback (`codewire6` without `CONFIG_ZRAM`): guest boots cleanly without failing init.
- **Driving it:**
  1. `cw --cloud create --name std-zram`, then `cw exec --in std-zram -- uname -r`, `cw exec --in std-zram -- swapon --show`, and `cw exec --in std-zram -- cat /sys/block/zram0/comp_algorithm`.
  2. Run a short compressible memory-burst script inside `std-zram` and inspect `/sys/block/zram0/mm_stat` and `swapon --show` to confirm non-zero compressed swap usage with zero disk swapfile.
  3. Remove the scratch sandbox with `cw rm --yes std-zram`.
- **Proof:** `uname -r` prints `6.18.48-codewire7`, `swapon --show` reports active `/dev/zram0`, `/sys/block/zram0/mm_stat` records compressed pages during the burst, and the workload completes without OOM.
- **Observed:** not yet observed (`#8533`).

## `standard-broker-eth0-isolation`: workload processes cannot reach platform peers via `eth0` in broker-mode Sandboxes

Contract: [`docs/dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md`](../dev/CODEWIRE-GUARD-RUNTIME-PROFILES.md), "Broker-mode `standard` and `confidential` VM network-namespace isolation (#8581)".

- **Entry points:** `cw --cloud create --isolation standard` (locked and domain-restricted egress policies, warm-pool claim and cold create), `cw exec`, `cw doctor tailnet <env> --direct-wait 20s --expect direct_udp --output json`, and `cw hibernate` / `cw start`.
- **States to exercise:**
  - inside the workspace network namespace (`/run/codewire/netns/workspace`), `ip link show` lists `lo` and `cwegress0` (and optional `docker0`), with no `eth0`, no `192.0.2.6` address, and no routing table `1000` or policy rules `1000..=1002`;
  - an unprivileged workload process attempting `bind(("192.0.2.6", 0))` and connecting to platform peers (`CODEWIRE_API_ADDR:443`, `CODEWIRE_DERP_ADDR:8443`, `:8087`, `:8089`) fails with `EADDRNOTAVAIL` / policy denial via `cwegress0`;
  - a `CAP_NET_ADMIN` workload root process attempting to add routes or policy rules out `eth0` fails because `eth0` does not exist in `/run/codewire/netns/workspace`;
  - `cw __hosted-daemon` retains authenticated platform-peer connectivity for warm-pool binding, `cw-egress` stream framing, tailnet coordinator/DERP/direct UDP (`#6836`), and post-hibernate rebind.
- **Driving it:**
  1. Create a locked-egress `standard` Sandbox (`cw --cloud create --name std-iso --isolation standard --egress-policy locked`).
  2. Run `cw exec --in std-iso -- ip link show` and `ip rule show` and confirm `eth0`, `192.0.2.6`, and table `1000` rules are absent.
  3. Attempt to bind `192.0.2.6` and dial platform peer addresses from both an unprivileged workload process and a root-exec shell (`CAP_NET_ADMIN`); confirm every attempt fails closed.
  4. Verify `cw doctor tailnet std-iso --direct-wait 20s --expect direct_udp --output json` succeeds over direct UDP (`#6836`), then hibernate and resume `std-iso` and confirm `cw exec --in std-iso -- true` still succeeds.
  5. Remove the scratch sandbox with `cw rm --yes std-iso`.
- **Proof:** `eth0` and table `1000` are absent from `/run/codewire/netns/workspace`, both unprivileged and `CAP_NET_ADMIN` root platform-peer dial attempts fail closed, `cw doctor tailnet` reports `direct_udp`, and post-hibernate rebind succeeds.
- **Observed:** not yet observed (`#8581`).
