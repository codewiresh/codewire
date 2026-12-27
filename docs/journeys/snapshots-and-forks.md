# Snapshots and forks

A disk snapshot saves a stopped environment's disks so that new environments,
called forks, can start from it, each with its own identity. A cloud snapshot
is a hosted sandbox's workspace disk; a local snapshot is a stopped local VM's
disks on a Linux host or a Mac. A VM checkpoint also saves a running local VM's
memory and device state, so it can be restored in place or forked while its
processes keep running ([GLOSSARY.md](../GLOSSARY.md#vm-checkpoint)). `SPEC.md` "Saved state vocabulary" (section 2) defines
a snapshot, but still says disk snapshots are not implemented; that sentence
is out of date (#4007). What users are told is in the docs' CLI reference,
"Cloud snapshots" (`apps/docs/zola/content/reference/cli/environments.md`),
and in `docs/dev/LINUX-LOCAL-VMS.md`, "Disk snapshots". The work is Program
#3046. Launch step 10 (`launch-snapshot-fork` in [launch.md](launch.md))
walks `snap-capture` and `snap-fork` on Production as a new account. The
format is in [README.md](README.md).

## Where it stands

Updated 2026-11-24. Cloud capture, management and a three-way fork are
observed on Dev and on Production, as the smoke identities. The launch walk by
a new account, the fork while the snapshot's node is down and the dashboard
are not observed. VM checkpoints are observed on a Mac and on Linux with
development builds of #4654's branch (2026-11-21), and on a Mac with released
`v0.4.28` (2026-11-22). On a locked Mac a restore or fork is refused before
the source stops or a fork is made, and once the Mac is unlocked the same
commands work, observed with a development build of #5976's branch
(2026-11-22 and 2026-11-23). With release builds a restore and a fork each
finish in under 10 seconds on both (2026-11-24, #6124).

| ID | What | Dev | Production |
| --- | --- | --- | --- |
| `snap-capture` | a snapshot of a stopped cloud sandbox, and its refusals | observed 2026-11-13 with `v0.4.17` (#4370); the zero-credit refusal observed 2026-11-13 (#4379) | observed 2026-11-13 with `v0.4.18`, as the smoke identity (#4370); the refusals not yet observed |
| `snap-capture-live` | a live snapshot (with Cloud Hypervisor memory checkpoint on intercepted running or suspended `standard` sandboxes, including host-verified direct keep without a separate clearing Pod) of a `standard` cloud sandbox (#7116, #7242, #7264, #6819, #7140) | active 8 GiB `standard` live capture with sparse `vm.snapshot` (`470 ms`, `seal 5,193 ms`, `1,058 MiB` allocated / `8 GiB` logical), raw `VolumeSnapshot` `4.99 s`, `--standard-vm-live-checkpoint` clearing `39 ms`, total `27.03 s`, and live source continuity observed 2026-12-08 on `ec5523bd55` (#7264); host-verified direct-keep fast path (`hosted snapshot: direct-kept host-verified live checkpoint without clearing Pod`, `snapshotFreezeMs 13.28 s`, `snapshotReadyMs 14.68 s` / `+1.40 s` post-freeze, `snapshotRestoreMs 12.75 s`, `verifyPassed: true`, `0` leftovers) observed 2026-12-11 on `7a6cfbbc1a` (`pod-runtime@sha256:74dbf60c`, #7591); already-paused source and refusals not yet observed | active running `standard` live capture (`snapshotFreezeMs` `2.98 s`–`4.95 s`, `snapshotReadyMs` `24.1 s`–`26.2 s`, `sourceIntact: true`) observed 2026-12-08 with `v0.4.65` (`1326e22775`, `pod-runtime@sha256:2b4b0eeb...`), as the smoke identity (#7242, #7264); host-verified direct-keep fast path, already-paused source and refusals not yet observed |
| `ckpt-cloud-save` | `cw --cloud checkpoint save`, `list`, `inspect` and `rm` of a running or suspended `standard` cloud sandbox, plus automatic cleanup on destroy (#6819, #7140) | running `standard` CLI capture, `ls`, `inspect`, explicit `rm`, duplicate/`create --checkpoint` refusals, `snapshot ls` isolation, cascade cleanup on `rm`, and dashboard `Save checkpoint…` / Checkpoints panel / UI delete observed 2026-12-07/2026-12-08 on `7a8a7e1d55`, `de8d946d1e`, `84ef5cfbac`, and `ec5523bd55` (#6819, #7370); host-verified direct-keep fast path, suspended capture and 10-checkpoint cap not yet observed | not yet observed |
| `ckpt-cloud-restore` | `cw --cloud checkpoint restore`: rewind a `standard` cloud sandbox in place to one of its checkpoints, with zero-data-loss rollback on failure (#6819) | running `standard` live in-place restore via CLI (`84ef5cfbac`, `restored_live: true`, canary + detached process rollback, enforced egress HTTPS 204, `ACTION_RESTORED` audit, non-interactive `--yes` and active-restore `rm` refusals) and via dashboard Checkpoints panel confirmation dialog (`ec5523bd55`, `17.9 s`, #7370) observed 2026-12-08 (#6819); stopped-source restore, mismatch/`--allow-cold-fallback`, and mid-restore rollback not yet observed | not yet observed |
| `fork-cloud-live` | `cw --cloud fork`: direct ephemeral live clone of a running or suspended `standard` cloud sandbox without saving a named snapshot (#6819, #7140) | live `ForkEnvironment` RPC (`de8d946d1e`), CLI `cw --cloud fork` (`#7371`), and dashboard `Fork` dialog (`#7370`) observed 2026-12-08 on `ec5523bd55` (`--no-profile` running `standard` sources) and `280d268bd4` (default-profile running `standard` source credential-free fork + immediate `cw --cloud exec` in `456 ms`–`1.4 s` verifying `#7376`, explicit `--profile`, suspended-source live fork, and duplicate-name / quota / stopped-source refusals; memory + live detached ticker + disk independence + zero inherited credentials/snapshots/checkpoints); host-verified direct-keep fast path, cross-user, confidential, and non-`standard` refusals not yet observed | not yet observed |
| `snap-manage` | `cw --cloud snapshot ls`, `inspect` and `rm` | observed 2026-11-13 with `v0.4.17` (#4370); a second `rm` refused (#4717) not yet observed | observed 2026-11-13 with `v0.4.18`, as the smoke identity (#4370) |
| `snap-fork` | `cw --cloud create --snapshot`, one fork and `--count N` (including live Cloud Hypervisor `--restore` and cold-boot fallback on `standard`, #7242) | `--count 3` observed 2026-11-13 with `v0.4.17` (#4370); a fork with no `--disk` of a 100 GiB snapshot observed 2026-11-24 (#6276), its marker not checked; live CH `--restore` fork of an 8 GiB sparse live snapshot (`5,414 ms` serving, `PID 71` alive & ticking, `/dev/shm` tmpfs + disk canaries + isolation) observed 2026-12-08 on `ec5523bd55` (#7242, #7264); cold-boot mismatch fallback not yet observed | `--count 3` observed 2026-11-13 with `v0.4.18`, as the smoke identity (#4370); live CH `--restore` fork (`sandbox-fidelity` 9/9 incl. `processAlive` + `tmpfs`, `restore 16.8 s`) and 5-way concurrent fanout (`5/5` verified, median `21.5 s`) observed 2026-12-08 with `v0.4.65` (`1326e22775`, `pod-runtime@sha256:2b4b0eeb...`), as the smoke identity (#7242, #7264); cold-boot mismatch fallback not yet observed |
| `snap-fork-node-down` | a fork while the snapshot's node is unavailable | not yet observed (#4371) | not yet observed |
| `snap-local` | `cw snapshot create`, `ls`, `inspect` and `rm` on a local VM (Linux or a Mac) | does not apply; a local VM observed on a pre-merge build (#3525) and on a Mac with the v0.4.22 candidate; `create` and `rm` with v0.4.22 on Linux and on a Mac | does not apply |
| `snap-local-fork` | `cw create --local --snapshot`, one fork and `--count N` | does not apply; a local VM observed on a pre-merge build (#3525); one fork on a Mac with the v0.4.22 candidate; with v0.4.22, one fork on Linux and `--count 2` on Linux and on a Mac | does not apply |
| `ckpt-local` | `cw checkpoint create`, `ls`, `inspect` and `rm` of a running local VM (Linux or a Mac) | does not apply; observed on a Mac and on Linux with development builds of #4654's branch, 2026-11-21, and on a Mac with `v0.4.28`, 2026-11-22 | does not apply |
| `ckpt-restore` | `cw checkpoint restore`: a local VM back at a checkpoint's instant, in place | does not apply; a running source observed on a Mac and on Linux with development builds of #4654's branch, 2026-11-21, and on an unlocked Mac with `v0.4.28`, 2026-11-22; the locked-Mac refusal observed with a development build of #5976's branch, 2026-11-22 | does not apply |
| `ckpt-fork` | `cw create --local --checkpoint`: a running copy beside the source | does not apply; observed on a Mac and on Linux with development builds of #4654's branch, 2026-11-21, and on an unlocked Mac with `v0.4.28`, 2026-11-22; the locked-Mac refusal observed with a development build of #5976's branch, 2026-11-22 | does not apply |
| `snap-dashboard` | the organization's Snapshots page, Rename, live snapshot unlock, and Create Sandbox from snapshot | observed 2026-12-08 on `de8d946d1e` and `ec5523bd55` (#7331, #7366; all 3 live UI fixes verified clean) | not yet observed |
| `sandbox-menu-sleep-and-fork` | Sandbox `...` overflow menu: Suspend, Resume, Hibernate, Snapshot and Fork (#6818) | not yet observed | not yet observed |

## Before any of these

- A cloud snapshot is the caller's own. Only the environment's creator can
  snapshot it; an organization admin is refused with "only the
  environment's creator can snapshot it". `cw --cloud snapshot ls` lists only
  the caller's snapshots.
- Rehearse on Dev first. `scripts/runtime/dev/with-dev-smoke-auth.sh --
  COMMAND` runs one command as the synthetic Dev identity; `--openbao-path`
  selects another, such as the billing rehearsal one, which the zero-credit
  state needs. On Production, `scripts/runtime/prod/with-prod-smoke-auth.sh
  -- COMMAND` may create, inspect and remove only its own environments and
  snapshots.
- Record `cw version` with every observation. An observation on Dev counts
  only for the source Dev had rolled out.
- Local snapshots run on a Linux host or a Mac (#4654). On a Mac they need
  the local VM runtime's `dumpe2fs`; a runtime installed before it shipped
  refuses a capture with "reinstall the local VM runtime: cw setup --local
  --replace". VM checkpoints, and `cw create --local --checkpoint`, run on
  Linux and on a Mac (#4654). On a Mac, a restore or a fork from a checkpoint
  needs the Mac unlocked; drive those steps while someone is at the Mac.

## `snap-capture`: a snapshot of a stopped cloud sandbox

Issues: #4370 (hosted snapshots on Production; forks landed in #3754), #4379
(the credit gate), #4387 (the node-local line).

- **Entry points:** `cw --cloud snapshot create ENV [--name NAME]`; `cw
  snapshot create` with no environment at a terminal, which asks where the
  environment is and which stopped one to use. The dashboard has none
  (`snap-dashboard`).
- **States to exercise:**
  - a stopped sandbox: captured;
  - a running non-`standard` sandbox: refused with "environment must be stopped
    to snapshot it" (running `standard` sandboxes are captured live under
    `snap-capture-live`);
  - zero credit, where credit is enforced: refused (#4379), and admitted once
    credit is restored;
  - a name the caller already uses: "you already have a snapshot with this
    name"; a name that is not one token: refused with the rule;
  - the organization's limit: an organization holds at most 32 snapshots,
    failed ones included ("this organization holds the most snapshots it can;
    remove one first"), and captures at most four at a time ("this
    organization has too many snapshots being captured; try again shortly");
  - an API restart while `cw` waits: `cw` keeps waiting and reports the
    result (#3752);
  - a confidential sandbox: refused with "confidential environments do not
    support snapshots".
- **Driving it:** on the walk's sandbox:

  ```sh
  cw exec --in launch-walk sh -c 'date > /workspace/snapshot-marker'
  cw --cloud stop launch-walk
  cw --cloud snapshot create launch-walk --name launch-walk-snap
  ```

  `snapshot create` waits for the capture, up to 20 minutes, and prints
  "Created snapshot launch-walk-snap." and then "It is kept on the storage
  node that holds this environment's disk and is not backed up: if that node
  is lost, so is the snapshot." For the running state, run `snapshot create`
  before the stop. For zero credit, run it as the billing rehearsal identity
  at a balance of zero or below.
- **Proof:** `cw --cloud snapshot inspect launch-walk-snap` shows `State:
  ready` and a size. A refusal exits 1 and `cw --cloud snapshot ls` shows no
  new snapshot; at zero credit `--output json` carries `"code":
  "credit_exhausted"`.
- **Gotchas:**
  - Limits accepted for launch (#4370, 2026-11-12): a snapshot stays on one
    storage node and is not backed up, so it is lost with that node; an
    organization can hold 32.
  - Snapshot storage billing (2026-12-27): stored ready snapshots are billed
    at $0.08/GiB-month on the Regular rate card with the first 10 GiB/month
    free per organization; deleting a snapshot stops accrual immediately (not
    yet observed on Dev).
  - Codewire's delivered sign-ins are cleared from a snapshot. Anything
    else on the disk, such as a `.env` file, is kept.
  - Snapshot creates share the rate limit that sandbox creates and starts use
    (#4465): by default 10 a minute per user, which an admin can change.
  - The zero-credit refusal says "This organization has no compute credit,
    so it can't run cloud sandboxes." It does not name the organization or
    link its billing page, as `cw create` does (a follow-up noted on #4370).
  - Reaching the limit of 32 takes 32 captures; a walk removes them after.
- **Observed:**
  - Dev, 2026-10-31, source `cdf056c97`, `cw` built from it, as the Dev smoke
    identity (#3046, "Hosted snapshots H1, product journey on Dev"): a
    running environment refused with "environment must be stopped"; an
    invalid name and a name already taken refused, each with its reason; a
    stopped environment's capture `ready` in 13.0 s.
  - Dev, 2026-10-31, source `483c1d45e`, `cw` built from it (#3046, "Hosted
    snapshots H2, product journey on Dev"): the API was restarted while a
    capture was clearing, and `cw snapshot create` waited through it and
    exited 0 after 21.7 s.
  - Dev, 2026-11-12, `cw` built from #4387's branch (`ac9e265e6`): `cw
    --cloud snapshot create` printed both lines above, after 15 s (#4387).
  - Dev, 2026-11-13, source `3a6203ffd`, `cw` `v0.4.15`, as the billing
    rehearsal identity (#4370, "Step 10, prerequisite 3"; #4379): the
    capture was refused at a balance of −€0.06 with exit 1 and `"code":
    "credit_exhausted"`, and no snapshot was kept; after credit was restored,
    the same capture was admitted and `ready` in 18 s.
  - Dev, 2026-11-13, source `1e0f58773`, `cw` built from `v0.4.17`, as the
    Dev smoke identity (#4370, "Step 10: the Production capture-and-fork
    walk, rehearsed on Dev"): `cw --cloud snapshot create` on a stopped
    sandbox printed both lines above in 18 s.
  - Production, 2026-11-12, storage only (#4370): a volume snapshot was
    taken and restored, including when the scheduler first chose another
    node. That is a prerequisite, not this step.
  - Production, 2026-11-13, release `v0.4.18` (source `a9dd8b270`), `cw`
    built from `v0.4.18`, as the Production smoke identity (#4370, "Step 10:
    a snapshot of a sandbox on Production, forked three times"): `cw --cloud
    snapshot create` printed both lines above in 20.2 s.
  - Production: the running, zero-credit, name and limit refusals are not
    yet observed. The zero-credit refusal was not repeated there (#4370).
  - The limits of 32 snapshots and four captures at a time: not yet observed
    on any surface.

## `snap-capture-live`: a live disk snapshot of a running `standard` cloud sandbox

Issues: #7116, #7242.

- **Entry points:** `cw --cloud snapshot create ENV [--name NAME]` and
  `SnapshotService/CreateSnapshot` on a running non-confidential `standard`
  Sandbox (active or already VM-paused).
- **States to exercise:**
  - an active running `standard` sandbox: guest writes are quiesced (workload
    frozen, guest filesystems flushed via `syncfs`, vCPUs paused); on an
    intercepted source where no real provider tokens ever entered the VM
    (#4002), `pod-runtime` also captures a sealed Cloud Hypervisor `vm.snapshot`
    into `/state/runtime/vms/<vm>/checkpoints/snapshot` with sibling
    `/state/runtime/snapshot-checkpoint/{record.json,generation}` and emits a
    host-observed `vm-snapshot-record {"event":"captured",...}` line; the raw
    CSI `VolumeSnapshot` is taken, and the VM resumes immediately afterwards
    without stopping the sandbox or killing in-guest processes (deleting the
    temporary checkpoint files from the source PVC on wake so thin-LVM blocks
    are reclaimed); `suspended_at` remains unset;
  - clearing on an intercepted live checkpoint (`--standard-vm-live-checkpoint`):
    verifies `state.raw` symlink-safety without mutating ext4/jbd2 (keeping
    memory and disk consistent), strips any hibernate artifacts, and verifies
    checkpoint SHA-256 digests and size before the snapshot turns `ready`;
  - clearing on a stopped, already-paused, non-intercepted, or capture-fallback
    `standard` snapshot (`--standard-vm`): runs the full offline `e2fsck`,
    delivered-login and environment-tree scrub, free-block hole punch, and
    strips all checkpoint/hibernate directories;
  - an already VM-paused (`suspended_at` set) `standard` sandbox: host-observed
    pause state is verified; when the live binding has `interception = true`
    (#4002, #6819), orchestration briefly wakes the VM, pauses it with
    `capture_memory = true` to seal `vm.snapshot` + `LiveCheckpointMetadata`,
    takes the raw `VolumeSnapshot`, and leaves the VM paused with
    `suspended_at` intact (non-intercepted suspended sources stay paused
    without waking for disk-only capture);
  - a raw capture failure or timeout on an active running `standard` sandbox:
    the VM is always resumed/thawed in the guaranteed cleanup path (cleaning up
    temporary checkpoint files on wake) so the source sandbox is never left
    stuck;
  - a running non-`standard` sandbox: refused with `invalid_state`
    ("environment must be stopped to snapshot it");
  - a confidential sandbox: refused with `snapshots_unavailable`;
  - a fork created from the live snapshot (`cw --cloud create --snapshot`):
    restores live VM memory and disks via Cloud Hypervisor `--restore` when the
    shape, `pod-runtime` digest, VMM sha256, and image disk match — reseeding
    guest RNG, stepping guest clock, wiping old daemon credential and SSH host
    keys before thaw, binding as the fork's own `environment_id` and Pod UID,
    rotating SSH host key, tailnet keys, and credential bridge epoch, clearing
    Codewire placeholder logins on environment change, keeping `7777`/`2222`
    closed until `rebind-ok`, and deleting the memory file from the fork's PVC
    after re-bind — or cleanly falls back to cold boot from `state.raw` on any
    mismatch (not yet observed).
- **Driving it:**

  ```sh
  cw exec --in live-snap-src sh -c 'sleep 600 & echo $! > /tmp/bg.pid; date > /workspace/live-marker'
  cw --cloud snapshot create live-snap-src --name live-snap-1
  cw exec --in live-snap-src sh -c 'kill -0 $(cat /tmp/bg.pid)'
  cw --cloud create --snapshot live-snap-1 --name live-snap-fork
  cw exec --in live-snap-fork cat /workspace/live-marker
  ```

- **Proof:** `live-snap-src` stays `running` with the background PID still
  alive; `live-snap-1` reaches `ready`; `live-snap-fork` boots cleanly with
  `/workspace/live-marker` intact and delivered sign-ins stripped. For an
  already VM-paused source, `cw --cloud info` still shows `suspended` after
  `snapshot create`.
- **Observed:**
  - **Dev (`ec5523bd55`, `cw 0.1.0` built from `ec5523bd55`, `pod-runtime@sha256:12ff2a8abe6987845096ff71fd782896104ad46ad5d84ec4fe77e3e8a40a4ab3`, 2026-12-08, Dev smoke identity, #7242, #7264):**
    on an active 8 GiB `standard` sandbox (`2 vCPU / 8 GiB RAM / 120 GiB disk`,
    `Mem: 7961 MiB total / 319 MiB used / 557 MiB buff/cache`) running a
    detached counter process (`PID 71` writing to `/dev/shm/ticker`),
    `cw --cloud snapshot create` completed in `27.03 s` total:
    - `pod-runtime` logged `captured vm.snapshot in 470 ms (seal 5193 ms, logical 8589934592 bytes, allocated 1109553152 bytes)` (~87% sparse savings on `memory-ranges`, #7361) and emitted host-observed `vm-snapshot-record {"event":"captured","restore_generation":1,...}`.
    - Raw `VolumeSnapshot` paused window (`vm-pause-record paused -> resumed`) took `4,986 ms` (`4.99 s`, under `< 10 s`).
    - `SnapshotClearActivity` (`StandardVmLiveCheckpoint`) verified the live checkpoint in `39 ms`.
    - Source sandbox stayed `running` with `PID 71` alive (`TICKER=19`).
    - Already-suspended source capture and non-`standard`/confidential refusals not yet observed on Dev. All scratch sandboxes and snapshots removed by exact name afterwards (0 leftovers).
  - **Production (`v0.4.65`, source `1326e22775`, `pod-runtime@sha256:2b4b0eebf21748ecf94548e27f3d0f8f69fc18e2edd6e863bef3fda5e445b516`, 2026-12-08, Production smoke identity, #7242, #7264):**
    across four live-snapshot runs (`sandbox-fidelity`, `filesystem-snapshot`, `sandbox-snapshot-fanout`, `sandbox-snapshot`), sparse live capture on running `standard` sandboxes completed with `snapshotFreezeMs` `2.98 s`–`4.95 s`, `snapshotReadyMs` `24.1 s`–`26.2 s`, and `sourceIntact: true` on all four captures. Already-suspended source capture and non-`standard`/confidential refusals not yet observed on Production. All scratch sandboxes and snapshots removed afterwards (`0` leftovers).

## `snap-manage`: list, inspect and remove cloud snapshots

- **Entry points:** `cw --cloud snapshot ls` (alias `list`), `cw --cloud
  snapshot inspect SNAPSHOT` and `cw --cloud snapshot rm SNAPSHOT`, by name
  or ID, each with `--output json`.
- **States to exercise:**
  - no snapshots: "No snapshots. Create one with: cw --cloud snapshot create
    ENV";
  - a ready snapshot and a failed one (`inspect` names the reason, such as
    "its delivered sign-ins could not be cleared");
  - `rm` while the snapshot is still being captured: transitions to `deleting`
    and cancels/abandons the capture (#8176, not yet observed);
  - `rm` while an environment is being created from it: "an environment is
    being created from this snapshot; try again when it has started";
  - `rm` with forks running: the forks keep working;
  - `rm` again while it is still being deleted (#4717);
  - the source sandbox removed: the snapshot stays `ready`.
- **Driving it:**

  ```sh
  cw --cloud snapshot ls
  cw --cloud snapshot inspect launch-walk-snap
  cw --cloud snapshot rm launch-walk-snap
  cw --cloud snapshot rm launch-walk-snap
  cw --cloud snapshot ls
  ```

  `ls` prints ID, STATE, SIZE and NAME. `rm` prints "Removing snapshot
  launch-walk-snap; environments made from it are unaffected."
- **Proof:** after `rm`, `ls` no longer lists the snapshot, and a fork made
  from it still answers `cw exec`. The second `rm` exits 1 with "no cloud
  snapshot is named launch-walk-snap; list them with `cw --cloud snapshot
  ls`", as a local `rm` of a removed snapshot does (not yet observed).
- **Gotchas:**
  - `rm` starts a deletion and returns; the snapshot shows `deleting` until
    it is gone.
  - A name is the caller's own; another member's snapshot of the same name is
    not visible and cannot be removed.
- **Observed:**
  - Dev, 2026-10-31, source `cdf056c97` (#3046, "Hosted snapshots H1,
    product journey on Dev"): the empty message above; a capture that failed
    `clearing_failed`, with `inspect` showing the reason; the source
    destroyed and the snapshot still `ready`; `rm` of each snapshot, and the
    empty message again.
  - Dev, 2026-10-31, source `483c1d45e` (#3046, "Hosted snapshots H2,
    product journey on Dev"): delete during a create refused; both snapshots
    deleted and the forks kept working.
  - Dev, 2026-11-12, `cw` built from `ac9e265e6` (#4387): `cw --cloud
    snapshot rm`, and a later `cw --cloud snapshot ls` showed nothing left.
  - Dev, 2026-11-13, `cw` built from `v0.4.17` (#4370, "Step 10: the
    Production capture-and-fork walk, rehearsed on Dev"): `snapshot inspect`
    showed `ready` and 85899345920 bytes; `cw --cloud snapshot rm` by ID left
    no snapshots.
  - Production, 2026-11-13, release `v0.4.18`, as the Production smoke
    identity (#4370, "Step 10: a snapshot of a sandbox on Production, forked
    three times"): the same `inspect` result, and `cw --cloud snapshot rm` by
    ID left no snapshots.
  - Production: the empty, failed and in-use states are not yet observed.

## `snap-fork`: create cloud sandboxes from a snapshot

- **Entry points:** `cw --cloud create --snapshot NAME`, with `--name NAME`
  for one fork, or `--count N` (1 to 16) with an optional `--name-prefix
  PREFIX` for several.
- **States to exercise:**
  - one fork;
  - several with `--count`;
  - a snapshot that is not `ready`: "snapshot NAME is not ready";
  - `--snapshot` with a repository, `--branch`, `--file` or
    `--share-mounts`: refused;
  - no `--disk`: the fork's disk is at least the snapshot's size, also when
    the source's disk came from a `codewire.yaml`, which a fork doesn't read
    (#6276);
  - a `--disk` smaller than the snapshot's: refused with "the disk must be at
    least as large as the snapshot, N GiB"; a snapshot that does not exist:
    refused with its reason;
  - zero credit: a fork is a create, so the create's credit refusal applies
    (#4379);
  - one create in a `--count` series fails: `cw` names the forks it already
    made ("Already created: …");
  - a fork of a live `standard` snapshot with a compatible Cloud Hypervisor
    checkpoint (#7242): restores live memory + disks via `--restore` and
    `rebind_after_restore` with fresh RNG, SSH host key, tailnet keys,
    credential bridge epoch, and `environment_id`, deleting the memory file on
    completion (including `--count N` multi-fork fanout, each fork consuming
    its own cloned PVC's one-shot generation guard); on any shape, VMM,
    runtime-digest, or image-disk mismatch, deletes the checkpoint and falls
    back cleanly to cold boot from `state.raw` (not yet observed).
- **Driving it:**

  ```sh
  cw --cloud create --snapshot launch-walk-snap --name launch-walk-fork
  cw exec --in launch-walk-fork cat /workspace/snapshot-marker
  cw --cloud create --snapshot launch-walk-snap --count 3 --yes
  cw --cloud ls
  ```

  With `--count 3` and no prefix, the forks are named `launch-walk-snap-1`
  to `-3`.
- **Proof:** the fork's marker file has the same content as the source's,
  and `cw ls` lists the fork as its own sandbox. With `--count`, each fork
  has its own environment ID, and a file written in one is not seen in
  another or in the source.
- **Gotchas:**
  - A snapshot holds a disk and no image, so a fork starts on the workspace
    image unless `--image` names another.
  - A fork starts on the snapshot's node. While that node is unavailable, a
    fork waits (#4371; `snap-fork-node-down`).
  - On Production the scheduler can first choose another node. The fork is
    then moved to the snapshot's node in about 2 s; that is expected, not a
    failure (#4370).
  - Each fork counts against the create rate limit.
- **Observed:**
  - Dev, 2026-10-31, source `483c1d45e`, `cw` built from it (#3046, "Hosted
    snapshots H2, product journey on Dev"): `--count 5` in 45.0 s; in each
    fork the sign-ins were absent and the marker present; environment ID,
    hostname and SSH host key distinct in all six; a write in one fork not
    seen in another; a fork of a fork kept its parent's write; a repository,
    a disk too small and a missing snapshot each refused with its reason.
  - Dev, 2026-11-13, `cw` built from `v0.4.17`, as the Dev smoke identity
    (#4370, "Step 10: the Production capture-and-fork walk, rehearsed on
    Dev"): `cw --cloud create --snapshot` with `--count 3` created three
    forks in 29 s, each running on the snapshot's node with the marker file
    intact. Everything was removed afterwards.
  - Production, 2026-11-13, release `v0.4.18`, `cw` built from `v0.4.18`, as
    the Production smoke identity (#4370, "Step 10: a snapshot of a sandbox
    on Production, forked three times"): `--count 3 --name-prefix` created
    three forks in 44.3 s, all running on the snapshot's node with the
    marker intact. For each, the scheduler first chose another node and was
    refused once; it was scheduled on the snapshot's node 1.3–1.5 s later.
    Everything was removed afterwards.
  - One fork with `--name`, the not-ready refusal and the credit refusal
    for a fork: not yet observed on any surface.
  - Dev, 2026-11-24, source `2b32981961`, `cw` built from `694706e718`, as
    the Dev smoke identity, with no `codewire.yaml` (#6276): a snapshot of
    a source created with `--disk 100GB` reached `ready` at 100.0 GiB in
    15 s; a fork of it with no `--disk` started running with a 100 GiB
    disk; `--disk 80GB` was refused with "the disk must be at least as
    large as the snapshot, 100 GiB". Everything was removed afterwards.
  - Dev, 2026-12-08, source `ec5523bd55`, `cw 0.1.0` built from `ec5523bd55`,
    `pod-runtime@sha256:12ff2a8abe6987845096ff71fd782896104ad46ad5d84ec4fe77e3e8a40a4ab3`,
    as the Dev smoke identity (#7242, #7264): `cw --cloud create --snapshot`
    from the 8 GiB live snapshot above restored live via Cloud Hypervisor
    `--restore` (`restoring snapshot-checkpoint VM (generation 1)`,
    `vm-snapshot-record {"event":"restored","restore_generation":1}`,
    `restored VM is serving after 5414 ms (total_ms=5727)`, CLI end-to-end
    `49.96 s` including `40 s` CSI disk provisioning). Inside the fork,
    `/workspace/canary-7264.txt`, `/tmp/canary-tmp-7264.txt`, and tmpfs
    `/dev/shm/ram-canary-7264.txt` matched, pre-snapshot `PID 71` was alive and
    actively ticking (`11 -> 13`), environment ID was distinct, and a write in
    the fork was absent in the source. Cold-boot mismatch fallback not yet
    observed on Dev. All scratch resources removed by exact name afterwards (0
    leftovers).
  - Production, 2026-12-08, release `v0.4.65` (source `1326e22775`,
    `pod-runtime@sha256:2b4b0eebf21748ecf94548e27f3d0f8f69fc18e2edd6e863bef3fda5e445b516`),
    as the Production smoke identity (#7242, #7264): live Cloud Hypervisor
    `--restore` forks passed all four snapshot verification suites —
    `sandbox-fidelity` (`9/9` checks including `fileText`, `fileLarge`,
    `executable`, `symlink`, `tmpfs`, `package`, `processAlive`,
    `isolationOverwrite`, `isolationDelete`; `snapshotRestoreMs` `16.77 s`),
    `filesystem-snapshot` (`11/11` files matched, `18.17 s`),
    `sandbox-snapshot` (`verifyPassed: true`, `17.11 s`), and 5-way
    concurrent `sandbox-snapshot-fanout` (`5/5` verified, `restoreMinMs`
    `20.39 s`, `restoreMedianMs` `21.47 s`, `restoreMaxMs` `21.99 s`, zero
    deadlocks). Cold-boot mismatch fallback not yet observed on Production.
    All scratch sandboxes and snapshots removed afterwards (`0` leftovers).
  - The launch walk's own step 10, by a new account on Production: not yet
    observed. deploy#242, which turns snapshots on, reached Production with
    the `v0.4.18` promotion (#4370).

## `snap-fork-node-down`: a fork while the snapshot's node is unavailable

- **Entry points:** `cw --cloud create --snapshot NAME`.
- **States to exercise:** the node holding the snapshot not ready; the node
  back.
- **Driving it:** no command yet. A user cannot take a node away, and the
  refusal this step should see is not built (#4371).
- **Proof:** today, the fork waits and ends at the create's readiness
  timeout. Once #4371 lands, the fork is refused within seconds with a clear
  reason.
- **Gotchas:** a node that is down also takes the source sandbox down, so
  #4371 is not a launch gate.
- **Observed:** not yet observed. The 2026-11-12 Production storage check
  (#4370, "Step 10, prerequisite 1") inferred the wait from the scheduler's
  message; it did not take a node down.

## `snap-local`: snapshots of a stopped local VM (Linux or a Mac)

- **Entry points:** `cw snapshot create ENV [--name NAME]`, `cw snapshot ls`,
  `cw snapshot inspect SNAPSHOT` and `cw snapshot rm SNAPSHOT`, without
  `--cloud`, on a Linux host or a Mac. `--local` selects the same.
- **States to exercise:**
  - a stopped VM: captured; the name defaults to `ENV-YYYYMMDD-HHMMSS`;
  - a running VM: "ENV is running; stop it first (`cw stop ENV`), or snapshot
    it later with a VM checkpoint";
  - a name already used: "a snapshot named NAME already exists; …";
  - the host limit: "this host already keeps 256 snapshots; remove one first
    (`cw snapshot rm NAME`)";
  - `inspect` and `rm` of an unknown name: refused;
  - `rm` while environments made from it run: they are unaffected.
- **Driving it:**

  ```sh
  cw stop app
  cw snapshot create app --name good-toolchain
  cw snapshot ls
  cw snapshot inspect good-toolchain
  cw snapshot rm good-toolchain
  ```

  `create` prints "Snapshot good-toolchain of app: mode=… consistency=…
  disks=… apparent=… in … s" and how many delivered sign-ins it removed.
  `rm` prints "Removed snapshot good-toolchain; environments made from it
  are unaffected."
- **Proof:** `inspect` names the source, `Consistency:  clean` and each
  disk's allocated bytes; after `rm`, `ls` says "No snapshots. Make one from a
  stopped local VM with `cw snapshot create ENV`."
- **Gotchas:**
  - Where the host's filesystem shares blocks (btrfs, XFS) a capture takes
    about a second; elsewhere it is a sparse copy that needs the free space
    first.
  - A forced stop records `consistency: crash`.
- **Observed:**
  - A local VM on Linux, `cw` and runtime built from #3525's branch at
    `48d109251` and `243d350bb`, in an isolated home with synthetic tokens
    (#3525, "Review-3 journey" and "Journey"): `cw snapshot create app --name
    s1` in 0.24–0.30 s, `mode=reflink`, clean, 3 disks, sign-ins removed; a
    running source, an unknown name and a duplicate each refused with cause
    and fix; `cw snapshot ls` listed the snapshots again after their store
    was removed; `cw snapshot rm` of each left no snapshots. The pull request
    records no run date; it merged on 2026-10-26.
  - A local VM with released v0.4.22, 2026-11-17, by cw-mac: on Linux, a
    snapshot of a stopped VM in 0.28 s (`mode=reflink consistency=clean
    disks=3`), and one taken under v0.4.21 kept after the upgrade; on macOS
    27.2.1 in 1.01 s. `snapshot rm` worked on both; `ls` and `inspect` were
    not run with the release. Commands and outputs: #4980, comment 112320,
    #4370, comment 112323.
  - A local VM on macOS 27.2.1, a development build of the v0.4.22
    candidate df5ceafd0 and its runtime, 2026-11-17, by cw-mac: up-stop,
    moved from v0.4.18 ([local-vm-upgrade.md](local-vm-upgrade.md)) and
    stopped. `cw --local snapshot create up-stop --name v0422-snap` printed
    `mode=reflink consistency=clean disks=3 apparent=60.0 GiB in 1.07 s`; a
    running source was refused with "stop it first (`cw stop up-run`), or
    snapshot it later with a VM checkpoint"; `inspect` read `Consistency:
    clean`, each disk's allocated bytes and the removed sign-ins; `rm` printed
    "environments made from it are unaffected" and `ls` then "No snapshots."

## `snap-local-fork`: local VMs from a snapshot (Linux or a Mac)

- **Entry points:** `cw create --local --snapshot NAME`, with `--name`, or
  `--count N` (1 to 16) and `--name-prefix`; `--share-mounts` for a snapshot
  of a VM that mounts host folders directly.
- **States to exercise:**
  - one fork, and several with `--count`;
  - a snapshot whose source mounts host folders directly: refused without
    `--share-mounts`;
  - `--cpu` and `--memory` overrides;
  - the source removed: forks still start from the snapshot.
- **Driving it:**

  ```sh
  cw create --local --snapshot good-toolchain --name app2
  cw create --local --snapshot good-toolchain --count 3
  cw ls
  ```

- **Proof:** each fork has the source's files and packages, its own
  environment ID, machine ID and SSH host key, and no delivered sign-ins.
- **Gotchas:** forks publish no host ports, so a fork beside a source that
  publishes one does not collide.
- **Observed:**
  - A local VM on Linux, `cw` and runtime built from #3525's branch at
    `243d350bb` (#3525, "Journey"): one fork in 6.07 s with the marker,
    package and image present; `--count 3` in 13.13 s, with distinct IDs,
    machine IDs and SSH host keys and no sign-ins; the direct-mount refusal
    and `--share-mounts`; a fork after the source was removed; `--cpu 1
    --memory 2GB`. The pull request records no run date; it merged on
    2026-10-26.
  - A local VM with released v0.4.22, 2026-11-17, by cw-mac: on Linux,
    `--count 2 --name-prefix lin-fork` in 19.1 s, and a fork of the snapshot
    taken under v0.4.21 onto v0.4.22's runtime with the marker; on macOS
    27.2.1, `--count 2 --name-prefix mac-fork` in 60.2 s, each with the
    source's marker. Commands and outputs: #4980, comment 112320, #4370, comment 112323.
  - A local VM on macOS 27.2.1, the same build, 2026-11-17, by cw-mac:
    `cw create --local --snapshot v0422-snap --name snap-fork` in 8.5 s; the
    fork had the source's marker and its own machine ID, and still ran the
    marker's read after `snapshot rm`. `--count N` not observed on a Mac.

## `ckpt-local`: VM checkpoints of a running local VM (Linux or a Mac)

- **Entry points:** `cw checkpoint create ENV [--name NAME]`, `cw checkpoint
  ls [--env ENV]`, `cw checkpoint inspect CHECKPOINT` and `cw checkpoint rm
  CHECKPOINT`, on a Linux host or a Mac. `--cloud` is refused: "VM
  checkpoints are local only for now".
- **States to exercise:**
  - a running VM: captured while it keeps running; the name defaults to
    `ENV-YYYYMMDDTHHMMSSZ`;
  - a stopped VM: "ENV is stopped; a VM checkpoint needs it running (`cw start
    ENV`), or take a disk snapshot of it (`cw snapshot create ENV`)";
  - the limit: "ENV already has 8 VM checkpoints; remove one first (`cw
    checkpoint rm NAME`)";
  - a store on a filesystem that cannot share blocks: refused, naming btrfs
    or XFS on Linux and APFS on a Mac;
  - on a Mac, the source's clock after the capture: within 50 ms of the
    host's, since the guest steps its clock when it thaws;
  - on a Mac, the store kept off backups: Time Machine excludes the snapshot
    store and each VM's `checkpoints/` directory;
  - on a Mac, a local VM state root under `~/Library/Mobile Documents` or
    `~/Library/CloudStorage`: the capture is refused; under `~/Desktop` or
    `~/Documents`: taken, with a warning that iCloud may sync it;
  - on a Mac with FileVault off: the host's first checkpoint warns that a
    removed checkpoint stays readable on the disk.
- **Driving it:**

  ```sh
  cw checkpoint create app --name before-refactor
  cw checkpoint ls
  cw checkpoint inspect before-refactor
  cw checkpoint rm before-refactor
  ```

  `create` prints "VM checkpoint before-refactor of app: VM paused …,
  workload frozen …, total …; memory …, disks …". `rm` prints "Removed VM
  checkpoint before-refactor."
- **Proof:** `inspect` names the source and its boot generation, `Consistency:
  paired` and the VMM (Cloud Hypervisor on Linux, the macOS virtualization
  helper on a Mac); after `rm`, `ls` says "No VM checkpoints. Make one of a
  running local VM with `cw checkpoint create ENV`." On a Mac, `tmutil
  isexcluded` reports the snapshot store and the VM's `checkpoints/`
  directory as excluded.
- **Gotchas:**
  - A checkpoint holds everything the VM's memory held, delivered sign-ins
    included, and stays on the host that made it.
  - The VM stands still while its memory is written: about a second at the
    default 4 GiB on a Mac.
- **Observed:**
  - Linux: a checkpoint created, listed and removed as part of
    `local-vm-runtime-upgrade` in [local-vm-upgrade.md](local-vm-upgrade.md).
  - A local VM on Linux, development `cw` built from #4654's branch at
    47e9e9d535 with the runtime from 3c665a0247, in an isolated home,
    2026-11-21, by cw-mac: `cw checkpoint create lck --name before` printed
    "VM paused 1003 ms, workload frozen 1010 ms, total 3282 ms; memory 4.0
    GiB, disks 3"; `inspect` read `Consistency: paired` and `VMM: Cloud
    Hypervisor v54.0`.
  - A local VM on macOS 27.2.1 (an M3 Mac), development `cw` and runtime
    built from #4654's branch at 3c665a0247, 2026-11-21, by cw-mac: `cw
    checkpoint create ck --name before` of the running VM printed "VM paused
    1140 ms, workload frozen 1149 ms, total 6342 ms; memory 4.0 GiB, disks 3";
    the guest clock read 21 ms behind the host before it and 17 ms ahead
    after. `ls` listed it `ready`; `inspect` read `Consistency: paired` and
    `VMM: macOS virtualization helper vz-3`; `tmutil isexcluded` reported
    `[Excluded]` for the snapshot store and the VM's `checkpoints/`. On the
    same Mac, `mdimport -t` found no importer for `state.vzsave`, and a
    folder holding `.metadata_never_index` was still indexed, so the marker
    this build wrote is no longer written. FileVault was on, and no warning was
    shown. A checkpoint of the stopped VM was refused with "ck is stopped; a
    VM checkpoint needs it running (`cw start ck`), or take a disk snapshot of
    it (`cw snapshot create ck`)", and after the last one was removed `ls`
    read "No VM checkpoints." At 47e9e9d535 a second capture paused the VM for
    1170 ms. Not observed on a Mac: the limit of 8, the iCloud refusal and the
    Desktop or Documents warning (unit-tested), and the FileVault-off warning
    (unit-tested).
  - A local VM on macOS 27.2.1 (an M3 Mac), released `cw` `v0.4.28` and its
    pinned runtime, installed by `install.sh` into a scratch home,
    2026-11-22 (#4654): `cw checkpoint create ck --name before` of
    the running VM printed "VM paused 1166 ms, workload frozen 1175 ms, total
    5847 ms; memory 4.0 GiB, disks 3"; the guest clock read 9 ms ahead of the
    host before it and 12 ms after. `inspect` read `Consistency: paired` and
    `VMM: macOS virtualization helper vz-3`; `tmutil isexcluded` reported
    `[Excluded]` for the snapshot store and the VM's `checkpoints/`. The
    capture worked with the Mac's screen locked.

## `ckpt-restore`: a local VM back at a VM checkpoint's instant (Linux or a Mac)

- **Entry points:** `cw checkpoint restore CHECKPOINT [--yes]`.
- **States to exercise:**
  - the source running: asked "Restore discards ENV's running state and every
    disk change since CHECKPOINT. Continue? [y/N]", then stopped and restored;
    `--yes` skips the question;
  - the source stopped: restored without a stop;
  - the source's workspace, runtime or resources changed: refused, offering a
    fork instead;
  - another CPU: refused; on a Mac, another hardware model, or another macOS
    build ("a VM checkpoint restores only on the macOS build it was taken
    on");
  - on a Mac with the screen locked (#5976): refused before
    the source stops, saying the Mac must be unlocked to restore a VM
    checkpoint and to unlock it and run the command again; the source is
    left as it was. If the Mac locks during a restore, the error names the
    lock;
  - on a Mac, the clock after the restore: within 50 ms of the host's.
- **Driving it:**

  ```sh
  cw run app -- sh -c 'echo before > ~/marker'
  cw checkpoint create app --name before-refactor
  cw run app -- sh -c 'echo after > ~/marker'
  cw checkpoint restore before-refactor --yes
  cw run app -- sh -c 'cat ~/marker'
  ```

  `restore` prints "Restored app to VM checkpoint before-refactor: stop … s,
  restore … s, total … s".
- **Proof:** the marker reads `before`; a process started before the
  checkpoint is still running; `cw run app -- date -u +%s.%N` agrees with
  the host to within 50 ms.
- **Observed:**
  - A local VM on Linux, released `cw v0.4.85` (`7ed7d12a6870`), 2026-12-13 (#6355, post-#7696): in a PTY inside `local-smoke-isolation.sh`, the `Driving it` foreground `cw run app -- sh -c 'echo before > ~/marker'` (`0.38 s`) and `cw run app -- sh -c 'echo after > ~/marker'` (`0.35 s`) steps both exited `0` with the dim `Exited` line without Ctrl+C, and `cw checkpoint create app --name before-refactor` succeeded (`VM paused 1914 ms, workload frozen 2683 ms, total 6334 ms`); inside the isolated mount namespace `cw checkpoint restore before-refactor --yes` failed `start_prepare_failed` (`detail=path`). Evidence: #6355.
  - Linux: the refusal of a checkpoint an upgrade left unrestorable, in
    [local-vm-upgrade.md](local-vm-upgrade.md).
  - A local VM on Linux, the same builds, 2026-11-21, by cw-mac: with the
    marker changed after the capture, `cw checkpoint restore before --yes`
    printed "Restored lck to VM checkpoint before: stop 0.73 s, restore
    9.43 s, total 10.16 s"; the marker read `before`, and the ticker was
    still running as PID 13, counting on from 8. Its guest predates the
    network agent's fix for the Mac's restore, and restored without it.
  - A local VM on macOS 27.2.1, 2026-11-21, by cw-mac. Failure observed
    three times first, each fixed on #4654's branch: at 3c665a0247 the
    restore failed `start_filesystem` (a clone of the sealed saved state
    could not be opened); at de6a49e10e it failed `vmm_start_failed` with
    `hybrid_vsock` (the guest's Resume was sent before the helper had
    restored the VM), then with `checkpoint` (the restored guest refused
    Resume after 5 s: its network agent could not move to the new boot's
    key while it still held the captured boot's session). Each failed
    restore left the VM `error`; `cw stop` made it `stopped` again. With
    `cw` and runtime built from 47e9e9d535, a new VM ck2 checkpointed and its
    marker changed: `cw checkpoint restore before2 --yes` printed "Restored
    ck2 to VM checkpoint before2: stop 10.46 s, restore 16.41 s, total
    26.88 s"; the marker read `before`; the ticker started before the
    checkpoint was still running as PID 13, counting on from 5; the guest
    clock read 20 ms ahead of the host. Not observed on a Mac: a restore of
    a source that was already stopped, and the refusals for another hardware
    model or macOS build.
  - A local VM on macOS 27.2.1, released `v0.4.28`, 2026-11-22 (#4654).
    Failure observed first: with the Mac's screen locked, `cw
    checkpoint restore --yes` failed with `start_vmm_start_failed` twice, of
    `before` and then of a fresh checkpoint `again`, and left the VM `error`.
    The macOS VM service logged
    `SecKeyCreateDecryptedDataWithParameters` failing with -25308
    (`errSecInteractionNotAllowed`): the saved state's key is usable
    only while the Mac is unlocked (#5976). With the Mac unlocked, the same
    VM restored the same checkpoints: "Restored ck to VM checkpoint before:
    stop 9.64 s, restore 12.87 s, total 22.51 s"; the marker read `before`
    and the ticker started before the checkpoint counted on from 17. The
    second, `again`, restored in 8.87 s with its marker.
  - A local VM on macOS 27.2.1, `cw` and runtime from 940910dd83 (#5976),
    2026-11-22, the Mac locked: `cw checkpoint restore before --yes` of the
    running ck printed "Checkpoint restore: stop: VM checkpoint before cannot
    be restored while this Mac is locked: unlock it and run the command
    again". ck stayed running, its marker `after` and its ticker counting on
    from 312 to 317. Once the Mac was unlocked, on 2026-11-23, the same
    command restored it: "Restored ck to VM checkpoint before: stop
    10.36 s, restore 15.88 s, total 26.25 s"; the marker read `before` and
    the ticker counted on from 4.
  - Timed against the under-10-second target (#6124), 2026-11-24, with
    release builds of `cw` at 2 vCPU and 4 GiB, three restores of a running
    VM each:
    - Linux, Cloud Hypervisor, `cw` and runtime from 6636e3589f: "stop
      0.34 s, restore 3.22 s, total 3.56 s", then 3.36 s and 3.33 s; the
      marker read `before` and the ticker kept counting. A debug build of the
      same `cw` took 14.2–19.8 s.
    - macOS 27.2.1, `cw` and runtime from 75ef753cf3: "stop 0.09 s, restore
      6.50 s, total 6.59 s", then 6.62 s and 6.75 s, about 4.9 s of each in
      the VMM's own restore. The marker and the clock were not checked on
      this run. With the Mac locked, the same restore was refused before
      the source stopped.
  - Walked as above with the same release builds, 2026-11-24, the marker
    changed to `after` once the checkpoint `before` was taken:
    - Linux: "Restored lck to VM checkpoint before: stop 0.23 s, restore
      3.85 s, total 4.08 s"; the marker read `before`, and the ticker counted
      on from 5 to 8 in 3 s, still PID 13. `cw run lck -- date -u +%s.%N`
      read 7 ms from the host's clock.
    - macOS 27.2.1, the Mac unlocked: "stop 0.09 s, restore 6.09 s, total
      6.18 s"; the marker read `before`, and the ticker counted on from 4 to
      7, still PID 13. The guest's clock read within 1 ms of the host's.
  - A local VM on Linux, `cw` and runtime from #6358's branch at 9da23f248b,
    2026-11-24, at a terminal, by cw-cli: each `cw run` above returned when
    its command ended, with "Exited · Output: cw --local logs app --session
    … · Restart: …" (#6355). `cw checkpoint restore before-refactor --yes`
    printed "Restored app to VM checkpoint before-refactor: stop 1.54 s,
    restore 16.26 s, total 17.81 s", and the marker read `before`. Evidence:
    #6355.

## `ckpt-fork`: local VMs from a VM checkpoint (Linux or a Mac)

- **Entry points:** `cw create --local --checkpoint CHECKPOINT [--name
  NAME]`.
- **States to exercise:**
  - a fork while the source keeps running: the fork runs the source's
    processes from the checkpoint's instant, with its own identity;
  - the fork's first command, right after the create (#4651);
  - the checkpoint removed after the fork: the fork keeps running;
  - on a Mac, the same refusals as `ckpt-restore` for another hardware model
    or macOS build, and for a locked screen (#5976): no fork
    is made.
- **Driving it:**

  ```sh
  cw create --local --checkpoint before-refactor --name app-2
  cw run app-2 -- sh -c 'cat ~/marker'
  cw checkpoint rm before-refactor
  cw run app-2 -- sh -c 'cat ~/marker'
  ```

- **Proof:** the fork has the source's files and the processes that were
  running at the checkpoint, its own environment ID, machine ID and SSH host
  key, and its first command succeeds.
- **Gotchas:**
  - A VM that mounts host folders directly forks only with
    `--share-mounts`: the fork mounts the same folders live, shared with the
    source.
- **Observed:**
  - Linux: the refusal of a fork of a checkpoint an upgrade left
    unrestorable, in [local-vm-upgrade.md](local-vm-upgrade.md).
  - A local VM on Linux, the same builds, 2026-11-21, by cw-mac: `cw create
    --local --checkpoint before --name lck-fork` beside the running lck
    printed "Created lck-fork from VM checkpoint before in 9.2 s"; its first
    command read the marker `before` and the ticker at 8; its machine-id
    differed from lck's; after `cw checkpoint rm before` its ticker kept
    counting.
  - A local VM on macOS 27.2.1, `cw` and runtime from 47e9e9d535,
    2026-11-21, by cw-mac: `cw create --local --checkpoint before2 --name
    ck2-fork` beside the running ck2 printed "Created ck2-fork from VM
    checkpoint before2 in 16.2 s"; its first command, run at once, read the
    marker `before` and the ticker at 5, still running as PID 13; its
    machine-id differed from ck2's; after `cw checkpoint rm before2` the
    fork's ticker kept counting.
  - A local VM on macOS 27.2.1, released `v0.4.28`, the Mac unlocked,
    2026-11-22 (#4654): `cw create --local --checkpoint before
    --name ck-fork` beside the running ck printed "Created ck-fork from VM
    checkpoint before in 12.9 s"; its first command read the marker
    `before` and the ticker at 17, still running as PID 14; its machine-id
    differed from ck's; after `cw checkpoint rm before` its ticker kept
    counting.
  - A local VM on macOS 27.2.1, `cw` and runtime from 940910dd83 (#5976),
    2026-11-22, the Mac locked: `cw create --local --checkpoint before --name
    ck-fork` printed "Create ck-fork failed: VM checkpoint before cannot be
    forked while this Mac is locked: unlock it and run the command again";
    no ck-fork was made and ck kept running. Once the Mac was unlocked, on
    2026-11-23, the same command printed "Created ck-fork from VM checkpoint
    before in 15.3 s"; its first command read the marker `before` and the
    ticker at 4.
  - Timed against the under-10-second target (#6124), 2026-11-24, with
    release builds of `cw` at 2 vCPU and 4 GiB, three forks beside the
    running source each: on Linux (6636e3589f) 3.0 s, 3.1 s and 2.6 s; on
    macOS 27.2.1 (75ef753cf3) 6.7 s each.
  - Walked with the same release builds, 2026-11-24: `cw create --local
    --checkpoint before --name lck-fork` beside the running lck printed
    "Created lck-fork from VM checkpoint before in 4.8 s" on Linux and in
    6.2 s on a Mac. On both, its first command read the marker `before` and
    the ticker (at 5 on Linux, 4 on a Mac), its machine-id differed from lck's,
    and after `cw checkpoint rm before` its ticker kept counting with the
    marker `before`.
  - A local VM on Linux, `cw` and runtime from #6358's branch at 9da23f248b,
    2026-11-24, at a terminal, by cw-cli: `cw create --local --checkpoint
    before-refactor --name app-2` was refused for a source that mounts host
    folders, and asked for `--share-mounts`; with it, "Created app-2 from VM
    checkpoint before-refactor in 15.9 s". Its first command, and its command
    after `cw checkpoint rm before-refactor`, each read the marker `before`
    and returned 0. Evidence: #6355.

## `snap-dashboard`: the Snapshots page and Create Sandbox from snapshot

- **Entry points:** **Snapshots** in the main console sidebar (`/{slug}/snapshots/`), **Snapshots** in organization settings navigation, `/` quick search, the per-Sandbox `•••` menu (**Create snapshot** and **Snapshots**), and the **Snapshot** selector inside the **Create Sandbox** drawer (`/{slug}/new/?snapshot={id}`).
- **States to exercise:**
  - empty snapshots state: shows empty card with **Create snapshot** (when an eligible Sandbox exists) or **View Sandboxes** plus `cw --cloud snapshot create <sandbox>` hint;
  - creating a live snapshot of a running `standard` Sandbox (and a stopped non-confidential Sandbox) from either the Snapshots page `+ Create snapshot` dialog or a Sandbox's `••• → Create snapshot` / `Snapshots` dialog;
  - populated `/{slug}/snapshots/` table: search by name/source, filter by state (`ready`, `capturing`, `failed`, `deleting`) and source Sandbox (including `Deleted Sandboxes`), inline failure reason on failed snapshots, `Used <age>` on reused snapshots;
  - renaming a snapshot via `RenameSnapshot` from the Snapshots page `••• → Rename` dialog or per-Sandbox **Snapshots** dialog (valid rename, duplicate-name refusal, invalid-name refusal);
  - deleting a snapshot via the confirmation dialog (verifying existing forks remain unaffected, and `capturing` snapshots hide Delete);
  - launching a new Sandbox from a snapshot: clicking **Create Sandbox** on a ready snapshot opens `/{slug}/new/?snapshot={id}` with the snapshot pre-selected, Repositories hidden/disabled, Disk constrained to `>= snapshot size`, Confidential disabled, `Save as preset` hidden, and Preset kept orthogonal (warning if a Preset with repositories is combined with a snapshot); submitting creates a new Sandbox from the snapshot with the chosen CPU/memory/disk/TTL/credentials/secrets/privacy/network/ports.
- **Proof:** each action completes with matching status banners, updated snapshot rows, and a newly created Sandbox booted from the selected snapshot's workspace disk.
- **Observed:**
  - Dev, 2026-12-08, source `de8d946d1e` (deploy `f8a32bf0`), `cw v0.4.51`, headless Chromium 1440×900 as the synthetic `personal-walk` identity: sidebar and `/` quick search navigated cleanly to empty `/{slug}/snapshots/` ("No snapshots yet"); running `standard` Sandbox `••• → Create snapshot` captured a live 120 GiB snapshot (`capturing` → `ready` in 170 s) while keeping the source `running`; search and state/source filters worked; `••• → Rename` persisted via `RenameSnapshot` ("Snapshot renamed.") and matched `cw --cloud snapshot ls`; clicking **Create Sandbox** opened `/{slug}/new/?snapshot={id}` with the snapshot pre-selected, Repositories hidden/disabled, Disk floor enforced at `>= 120 GiB`, and submit label "Create from snapshot". Three live UI bugs were found and fixed in `#7366`: (1) `/{slug}/new/?snapshot={id}` immediately hid `[data-drawer]` on load because `data-create-url` omitted `?snapshot={id}`; (2) empty `/{slug}/snapshots/` emitted `hx-include="#snapshots-filters"` while `#snapshots-filters` was absent; (3) `pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,127}"` failed Chromium HTML5 `/v` regex compilation.
  - Dev, 2026-12-08, source `ec5523bd55` (`codewire/deploy` `a1b0703362`, `promote-dev` #102133, `cw 0.1.0` built from `ec5523bd55`), headless Chromium `1440×900` via `with-dev-personal-walk.sh --browser-sessions 1` (#7331, #7366): all 3 `#7366` fixes verified clean with zero console, page, CSP, or HTTP errors — (1) empty `/{slug}/snapshots/` rendered `"No snapshots yet"` with `#snapshots-filters` absent and no `hx-include` on `#snapshots-list`, handling `codewire:live:sandbox` SSE events cleanly; (2) live snapshot create (`snap-ui-walk-1`, 120 GiB, `ready` in 144.7 s) and rename (`snap-ui-walk-1` → `snap-ui-walk-renamed`, `"Snapshot renamed."`) compiled `pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,127}"` cleanly in Chromium (`valid=true`, `patternMismatch=false`); (3) clicking **Create Sandbox** opened `/{slug}/new/?snapshot=85512b31-2eeb-45a0-a5de-804773cd2a24` (`data-create-url` preserving `?snapshot=...`) with `[data-drawer]` staying open (`hidden=false`, `1440×900`, submit `"Create from snapshot"`) after 2.5 s; UI Delete removed the snapshot cleanly (`cw --cloud snapshot ls` returned `[]`). Scratch resources were removed afterwards.
  - Production: not yet observed.

## `sandbox-menu-sleep-and-fork`: Sandbox `...` menu Suspend, Resume, Hibernate, Snapshot and Fork

Issue: #6818 (Slice 1, wired to existing hosted RPCs).

- **Entry points:** the Sandbox `...` overflow menu on each Sandboxes inventory
  list row (`/{slug}/`) and in the Sandbox workspace toolbar (`/{slug}/{id}/`).
- **States to exercise:**
  - running `standard` Sandbox: `...` menu offers **Suspend**, **Hibernate**
    (confirmation dialog), and **Fork** (dialog); **Resume** and **Snapshot**
    are hidden;
  - suspended `standard` Sandbox: pill reads `suspended`, workspace banner and
    header offer **Resume**, `...` menu offers **Resume**, **Hibernate**, and
    **Fork**; **Suspend** is hidden;
  - hibernated `standard` Sandbox (`state = stopped`, `hibernated_at` set):
    pill reads `hibernated`, inventory row and workspace notice state that
    saved processes and files restore on Start, and `...` menu offers
    **Start**, **Snapshot**, and **Fork**;
  - stopped non-confidential Sandbox: `...` menu offers **Snapshot** (dialog
    with name input calling `CreateSnapshot`) and **Fork** (dialog listing
    existing snapshots via `ListSnapshots`, offering `Create fork` from a ready
    snapshot via `CreateEnvironment` with `source_snapshot_id` and `Delete` via
    `DeleteSnapshot`);
  - confidential or deleting Sandbox: Suspend, Resume, Hibernate, Snapshot and
    Fork are hidden;
  - refusal states (non-owner, non-standard runtime, name conflict, snapshot
    not ready, zero credit, rate limit): mapped to clear inline/banner error
    feedback without losing page context.
- **Driving it:**
  1. Open a running `standard` Sandbox on Dev; click `...` -> **Suspend**.
     Verify pill switches to `suspended` and **Resume** appears in the header,
     banner, and `...` menu.
  2. Click **Resume**; verify the Sandbox wakes and returns to `running`.
  3. Click `...` -> **Hibernate** -> **Hibernate Sandbox**; verify the Sandbox
     hibernates, pill reads `hibernated`, and feedback says processes and files
     will restore on Start.
  4. On a stopped Sandbox, click `...` -> **Snapshot**, enter a name, and
     submit; once the snapshot is `ready`, open `...` -> **Fork**, select the
     ready snapshot, enter an optional fork name, and click **Create fork** to
     land on the new forked Sandbox.
- **Proof:** each RPC completes with matching state pill, notice copy, and
  redirect/fragment updates; forked Sandbox starts on the copied workspace
  disk.
- **Observed:** not yet observed on Dev or Production.

## `ckpt-cloud-save`: per-Sandbox VM checkpoints of a hosted `standard` Sandbox

Issue: #6819.

- **Entry points:** `cw --cloud checkpoint save ENV [--name NAME]`, `cw --cloud
  checkpoint list [--env ENV]`, `cw --cloud checkpoint inspect NAME --env ENV`,
  `cw --cloud checkpoint rm NAME --env ENV`, and the Sandbox `...` menu
  (**Save checkpoint…**) and Checkpoints panel.
- **States to exercise:**
  - running or suspended intercepted `standard` Sandbox: captures a verified
    Cloud Hypervisor memory + disk checkpoint (`environment_checkpoints`,
    `cw-ckpt-<id>`) without stopping the Sandbox; does not appear on
    `/snapshots/` or `cw --cloud snapshot ls`;
  - stopped Sandbox: refused, pointing to `cw --cloud snapshot create ENV`;
  - limit of 10 checkpoints per Sandbox: 11th refused with cause and fix;
  - same checkpoint name on two different Sandboxes: both allowed; duplicate
    name on the same Sandbox: refused;
  - `cw --cloud create --checkpoint`: refused (checkpoints are in-place save
    points only; directs user to `cw --cloud fork ENV` or `cw --cloud create
    --snapshot NAME`);
  - Sandbox destroyed (`cw --cloud rm ENV`): all of its checkpoints and their
    backing `cw-ckpt-*` VolumeSnapshots are removed automatically.
- **Observed:**
  - Dev, 2026-12-07, source `7a8a7e1d55` and `de8d946d1e` (`cw` built from `2176b94711` and `1f1ffc004e`, as the personal-walk identity, #6819): `cw --cloud checkpoint create` on a running `standard` Sandbox (2 vCPU / 8 GiB / 120 GiB) completed in 47.6–177.4 s with `state: ready` and `restorable_live: true` while the Sandbox stayed `running` and its detached background Python ticker kept counting (`PID 80`: `102..104` -> `240..242`). `checkpoint ls` and `checkpoint inspect` (text + JSON) reported accurate metadata; checkpoints stayed absent from `cw --cloud snapshot ls`; duplicate name and `cw --cloud create --checkpoint` were each refused with exit 1; `cw --cloud rm` cascade-cleaned the checkpoint leaving zero leftovers.
  - Dev, 2026-12-08, source `84ef5cfbac` (deploy `5ff4c586dc`, `cw 0.1.0` built from `eda46195c5`, as the personal-walk identity, #6819): explicit `cw --cloud checkpoint rm ckpt-before-mutate --env cw6819-restore-walk` after restore settled removed the checkpoint cleanly while `cw exec` on the Sandbox continued working.
  - Dev, 2026-12-08, source `ec5523bd55` (`codewire/deploy` `a1b0703362`, `promote-dev` #102133, `cw 0.1.0` built from `ec5523bd55`), headless Chromium `1440×900` via `with-dev-personal-walk.sh --browser-sessions 1` (#6819, #7370): both inventory row `•••` menu and workspace toolbar `...` menu exposed `Save checkpoint…`, `Restore checkpoint…`, and `Fork`; submitting `Save checkpoint…` (`ckpt-ui-walk`, HTML5 pattern valid) showed `"Checkpoint capture started. Open Restore checkpoint to check progress or restore once it is ready."` and reached `ready` in 144.4 s; opening `Restore checkpoint…` loaded `#sandbox-checkpoints-content` showing `Checkpoints of cw6819-walk-src (1/10)`, `ckpt-ui-walk`, `8 GiB RAM · 120 GiB disk`, `Ready`, `Restore`, and `Delete`; confirming UI `Delete` displayed `"Checkpoint deletion requested."` with zero JS/page/CSP errors. Scratch resources deleted afterwards (`cw --cloud ls`, `cw --cloud checkpoint ls`, `cw --cloud snapshot ls` all returned `[]`). Suspended capture and the 10-checkpoint limit are not yet observed.

## `ckpt-cloud-restore`: rewind a hosted `standard` Sandbox in place to a checkpoint

Issue: #6819.

- **Entry points:** `cw --cloud checkpoint restore NAME --env ENV [--yes]
  [--allow-cold-fallback]` and the Sandbox `...` menu (**Restore checkpoint…**).
- **States to exercise:**
  - running or stopped `standard` Sandbox with matching shape and runtime
    digest: confirms discard of current state, enters `restoring`, performs
    staged `sandbox-<env_id>-r<gen>` incarnation swap, restores Cloud
    Hypervisor RAM + disk, re-binds with rotated Pod UID / daemon credential /
    SSH host key / WireGuard keys / placeholder login reconciliation, hands off
    the Sandbox's live interception CA via `#7009` when its public cert SHA-256
    still matches (otherwise mints a fresh per-Pod CA), preserves Sandbox name,
    preview URL, and tailnet IP, deletes old incarnation PVC after commit, and
    records `AuditLifecycle::ACTION_RESTORED`;
  - shape or runtime digest mismatch without `--allow-cold-fallback`: refused
    before stopping the Sandbox; with `--allow-cold-fallback`: restores disk
    via clean cold boot;
  - mid-restore failure (missing VolumeSnapshot / scheduling timeout): staged
    objects are deleted and the untouched original PVC is preserved with zero
    data loss;
  - `DeleteCheckpoint` while restore is active: refused until restore settles.
- **Observed:**
  - Dev, 2026-12-07/2026-12-08, source `de8d946d1e` (`cw` built from `1f1ffc004e`, as the personal-walk identity, #6819): non-interactive restore without `--yes` and `cw --cloud checkpoint rm` while a restore is active were each refused cleanly (exit 1). Base-commit symptom observed and fixed in `#7367`: `RestoreCheckpoint` had stayed in `CHECKPOINT_RESTORE_STATE_PENDING` because `admit_checkpoint_restore` bumped `environments.environment_operation_generation` outside `ActivityAuthority`.
  - Dev, 2026-12-08, source `84ef5cfbac` (deploy `5ff4c586dc`, `cw 0.1.0` built from `eda46195c5`, as the personal-walk identity, #6819): on running `standard` Sandbox `cw6819-restore-walk` (`2 vCPU / 8 GiB / 120 GiB`, enforced egress), captured `ckpt-before-mutate` (`state: ready`, `restorable_live: true`, 143.7 s), then overwrote `/workspace/ckpt-canary.txt`, added `/workspace/post-ckpt-extra.txt`, killed detached Python ticker `PID 92`, and started post-checkpoint process `PID 114`. `cw --cloud checkpoint restore ckpt-before-mutate --env cw6819-restore-walk --yes --output json` completed in 16.6 s (`total_ms: 16629`, `state: succeeded`, `restored_live: true`, `previous_state: running`). `cw --cloud info` returned `state: running` with `operation_generation: 1` preserved and the same Sandbox ID and name; `/workspace/ckpt-canary.txt` SHA-256 matched pre-checkpoint verbatim; `/workspace/post-ckpt-extra.txt` and `PID 114` disappeared; detached Python ticker `PID 92` resurrected live from memory and resumed ticking forward (`179..181` -> `182..184` after 3 s); outbound HTTPS returned `204` under enforced egress; post-restore `cw exec` write/read succeeded; `cw --cloud audit` recorded `Restored from checkpoint ... · ckpt-before-mutate · live` (`action: restored`, `restored_live: true`); explicit `cw --cloud checkpoint rm` and `cw --cloud rm` completed cleanly with `cw --cloud ls`, `cw --cloud checkpoint ls`, and `cw --cloud snapshot ls` all returning `[]`.
  - Dev, 2026-12-08, source `ec5523bd55` (`codewire/deploy` `a1b0703362`, `promote-dev` #102133, `cw 0.1.0` built from `ec5523bd55`), headless Chromium `1440×900` via `with-dev-personal-walk.sh --browser-sessions 1` (#6819, #7370): after mutating `/workspace/walk-canary.txt`, adding `/workspace/post-ui-ckpt.txt`, and killing detached `PID 69`, clicking `Restore` inside the Checkpoints panel opened the nested confirmation dialog; checking `confirm_discard_state` and submitting `Restore checkpoint` showed `"Checkpoint restore started. This Sandbox is rewinding to the selected checkpoint."` and restored `cw6819-walk-src` in `17.9 s` (`canaryRestored=true`, `/workspace/post-ui-ckpt.txt` absent, `PID 69` resurrected and ticking `192 -> 195`) with zero JS/page/CSP errors. Stopped-source restore, shape/runtime mismatch refusal and `--allow-cold-fallback`, and mid-restore failure rollback are not yet observed.

## `fork-cloud-live`: direct ephemeral live fork of a hosted `standard` Sandbox

Issue: #6819.

- **Entry points:** `cw --cloud fork ENV [--name NEW] [--count N]` and the
  Sandbox `...` menu (**Fork**).
- **States to exercise:**
  - running or suspended intercepted `standard` Sandbox: clones RAM, processes,
    and disk directly into a new Sandbox with its own ID, name, preview URL,
    SSH host key, tailnet IP, fresh per-Pod interception CA, and its own
    explicitly selected credentials/secrets — leaving no named snapshot on
    `/snapshots/` or `cw --cloud snapshot ls` and deleting the internal
    `cw-fork-*` capture once bound;
  - cross-user or cross-org fork attempt: refused;
  - confidential or non-`standard` Sandbox: refused.
- **Observed:**
  - Dev, 2026-12-08, source `de8d946d1e` (`cw` built from `1f1ffc004e`, as the personal-walk identity, #6819): `EnvironmentService.ForkEnvironment` Connect RPC on running `standard` Sandbox `cw6819-fork-src` (`2 vCPU / 8 GiB / 120 GiB`) created live fork `cw6819-fork-dst` (`state: running` in 172.9 s, boot+restore ~11 s) with `/workspace/fork-canary.txt` SHA-256 identical, the parent's detached Python ticker (`PID 75`) still alive and ticking independently (`206 -> 209` in the fork vs `227..228` in the parent), outbound HTTPS returning `204` under enforced egress, mutual filesystem write independence (`fork-only.txt` absent in parent; `parent-only.txt` absent in fork), audit recording `Created ... · forked from cw6819-fork-src`, and zero entries in `cw --cloud snapshot ls` or `cw --cloud checkpoint ls`; both Sandboxes were removed afterwards (`cw --cloud ls` returned `[]`). Base-commit symptom also observed under concurrent node snapshot I/O: `stuck_environment_ids` swept a pending fork target into `creating` after 5 minutes while `environment_fork_captures` was still `'capturing'` (fixed in `#7367`).
  - Dev, 2026-12-08, source `ec5523bd55` (`codewire/deploy` `a1b0703362`, `promote-dev` #102133, `cw 0.1.0` built from `ec5523bd55`), via `with-dev-personal-walk.sh --browser-sessions 1` (#6819, #7370, #7371):
    - **CLI `cw --cloud fork` (`#7371`, `--no-profile` running `standard` source):** `cw --cloud fork cw6819-walk-src --name cw6819-cli-fork --yes --output json` completed in 34.3–52.8 s (`state: running`, `setup_complete: true`), with `/workspace/walk-canary.txt` SHA-256 identical, detached Python ticker (`PID 69`/`70`/`73`) alive and ticking independently in both source (`44 -> 48`) and fork (`12 -> 16`), mutual disk independence (`cli-fork-only.txt` absent in source; `src-only.txt` absent in fork), zero inherited credentials/profile (`source_selection: {"secrets":{},"credentials":null,"profile_revision":null}`; UI Secrets & credentials summary `Application sources: None`, `Credential profile: None`), and zero snapshot/checkpoint leftovers (`[]`/`[]`).
    - **Dashboard `Fork` dialog (`#7370`, `--no-profile` running `standard` source):** submitting `Fork Sandbox` (`cw6819-ui-fork`) from the workspace `...` menu redirected to the new forked Sandbox (`1b53819c-f918-4f92-8bb1-582ad9ecf1f4`), reaching `running` in 156.1 s with matching canary SHA-256 and detached `PID 71` ticking live (`135 -> 138`) with zero JS/page/CSP errors.
    - **Base-commit bug symptom observed at `ec5523bd55` (fixed in `#7376`, verified live below on `280d268bd4`):** forking a running `standard` source created with the account's default credential profile (`personal-walk-default`) via `cw --cloud fork` succeeded (`total_ms: 34135`, `state: running`, `setup_complete: true`, `source_selection: {"secrets":{},"credentials":null,"profile_revision":null}`), but post-fork `cw --cloud exec` hung ~40 s and failed with `environment launch denied or expired` because `codewire-daemon` rotated only `SharedCredentialBridge`'s `(environment_id, environment_generation)` on `rebind_after_restore` without clearing/updating its static `launch_projection` / `credential_bridge` / `interception` config from the new Pod's `WorkspaceBinding`. Scratch resources were deleted afterwards (`cw --cloud ls`, `cw --cloud checkpoint ls`, `cw --cloud snapshot ls` all returned `[]`).
  - Dev, 2026-12-08, source `280d268bd4` (`promote-dev` #102372, `pod-runtime@sha256:2b4b0eebf21748ecf94548e27f3d0f8f69fc18e2edd6e863bef3fda5e445b516`, `cw 0.1.0` built from `280d268bd4`), via `scripts/runtime/dev/with-dev-personal-walk.sh` (`PASS cli_sign_in_ended=true logout=confirmed revoked_by_token=0 secret_values_printed=false`, #6819, #7376, #7377):
    - **Default-profile running `standard` source -> credential-free live fork (`#7376` proof):** created `cw6819-def-src` (`a1082673-3000-4d6f-8b57-1a6093d4654e`, `standard`, `8 GiB RAM / 120 GiB disk`, `egress_enforcement: enforcing`) in `807 ms` using the account's default profile `personal-walk-default` (`platform:id:9e10d34b-0c67-4c08-b985-d4a454b5992a`, `profile_revision: 2`, `~/.codewire/login-environment` set to the source ID). `cw --cloud fork cw6819-def-src --name cw6819-def-fork --yes --output json` completed in `36.9 s` (`total_ms: 36901`, `37.2 s` wall; `34.7 s` / `total_ms: 34694` in an initial run), reaching `state: running`, `setup_complete: true`, `egress_enforcement: enforced`. Immediate `cw --cloud exec --in cw6819-def-fork` succeeded cleanly in `456 ms` (`1,402 ms` in the initial run) with no hang or launch denial. Disk canary (`/workspace/def-fork-canary.txt`, `sha256: cc77886f...`) and tmpfs RAM canary (`/dev/shm/def-fork-ram.txt`, `sha256: 916e2403...`) matched verbatim; detached Python ticker `PID 85` ticked independently in both fork (`111 -> 114`) and source (`136 -> 138`); mutual disk isolation held (`fork1-only.txt` absent in source; `src-only.txt` absent in fork); outbound HTTPS returned `204` under enforced egress; `source_selection` returned `{"secrets":{},"credentials":null,"profile_revision":null}` with `~/.codewire/login-environment` rotated to the fork's ID (`184358a8-dda7-4e58-8c8c-83d363577dd2`) and zero source credentials/placeholders inside the fork; `cw --cloud audit` recorded `action: created` (`forked_from_environment: cw6819-def-src`); `cw --cloud snapshot ls` and `cw --cloud checkpoint ls` remained `[]`.
    - **Explicit `--profile` on live fork:** `cw --cloud fork cw6819-def-src --name cw6819-prof-fork --profile platform:personal-walk-default --yes --output json` completed in `34.6 s` (`total_ms: 34621`), attaching `platform:id:9e10d34b-0c67-4c08-b985-d4a454b5992a` (`profile_revision: 2`), with immediate `cw --cloud exec` succeeding, disk canary SHA-256 matching verbatim, detached `PID 85` ticking (`148 -> 150`), and `~/.codewire/login-environment` rotated to the fork's ID (`3406db64-bf1a-4460-960e-ee148fc58f92`).
    - **Suspended-source live fork:** after `cw --cloud suspend cw6819-def-src` (`suspended_at: 2026-12-08T07:42:40Z`), `cw --cloud fork cw6819-def-src --name cw6819-susp-fork --yes --output json` completed in `39.7 s` (`total_ms: 39717`) with `state: running`, `setup_complete: true`, empty `source_selection`, immediate `cw --cloud exec`, verbatim disk & RAM canary SHA-256, and detached `PID 85` resuming live (`185 -> 187`). Minor follow-up observed: `quiesce_suspended_for_live_checkpoint`'s brief wake cleared `environments.suspended_at` to `null` on `cw6819-def-src` via `ReportWake`.
    - **Refusals observed:** duplicate target name (`cw --cloud fork cw6819-def-src --name cw6819-def-src --yes`, exit 1: `Cloud environment "cw6819-def-src" already exists`, trace `a8246cf2881f263061f536fc4e49981e`), org sandbox quota (`--count 2` when `personal-walk` held `2/2` sandboxes, exit 1: `sandbox environment limit reached (2/2)`, trace `d7bc1ec4a80c7dbf9688e86f2f310289`), and stopped source after `cw --cloud stop cw6819-def-src` (exit 1: `Environment must be running to fork it; use a snapshot for a stopped environment`, trace `6b6aaf4812dcff06ac688075059819ff`).
    - **Cleanup:** all created Sandboxes deleted by exact name; `cw --cloud ls`, `cw --cloud checkpoint ls`, and `cw --cloud snapshot ls` all returned `[]`. Cross-user, confidential, and non-`standard` refusals are not yet observed.
