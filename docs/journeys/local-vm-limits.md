# Limits inside a local VM

What a local VM does when its workload asks for more than the VM lets it
have ([LINUX-LOCAL-VMS.md](../dev/LINUX-LOCAL-VMS.md), "Limits inside a VM").
The first limit is on processes (#5384): a workload that forks without end
must be refused by the guest, not take the guest down. The second is root:
with Docker on, the workload may become root through `sudo`, and with
`--no-docker` it may not (#5464). The format is in
[README.md](README.md).

## Where it stands

Updated 2026-12-06.

| ID | Linux host | Mac |
| --- | --- | --- |
| `local-vm-fork-burst` | observed on Linux (x86_64, KVM), 2026-12-06 (#5384); failure observed on v0.4.22, 2026-11-18 | not yet observed |
| `local-vm-sudo` | observed in a session, 2026-11-19 (#5464) | observed in a session, 2026-11-19 (#5464) |

## `local-vm-fork-burst`: a fork burst is refused and the VM stays up

- **Entry points:** `cw create --local`, then `cw exec` or a shell in the
  VM. A Docker container in the VM is a second way in, with its own share of
  the ceiling.
- **States to exercise:** a burst past the ceiling from the workspace; a
  command started while the workload is at the ceiling; the workload after
  the burst's children have ended; a burst from a Docker container, and
  that container stopped from the workspace while it is at Docker's
  ceiling; the guest's count of refusals; `cw --local restart` while at the
  ceiling.
- **Driving it:**
  1. `cw create --local --name burst --no-file --no-profile --yes`, with
     the default size (2 vCPU, 4 GiB).
  2. `cw exec --in burst -- python3 -c PROGRAM`, where the program forks up
     to 8,192 children that each sleep 30 seconds, stops at the first
     `OSError`, and prints how many children it made and that error's
     `errno`.
  3. While the children sleep (holding the 4,096 ceiling): `cw ls --local`,
     and a command that forks inside the workspace such as
     `cw exec --in burst -- sh -c '/bin/echo hi'`.
  4. After they end: `cw exec --in burst -- echo after`.
  5. The same program in a container that outlives it:
     `cw exec --in burst -- docker run -d --name fork
     ghcr.io/codewiresh/workspace python3 -c PROGRAM`, then
     `cw exec --in burst -- docker logs fork`.
  6. While that container's children sleep:
     `cw exec --in burst -- docker kill fork`.
  7. The guest's counts: `cw exec --in burst -- docker run --rm --privileged
     --user 0 ghcr.io/codewiresh/workspace sh -c 'mount -t cgroup none /mnt
     && cat /mnt/workload/pids.max /mnt/workload/docker/pids.max && grep .
     /mnt/workload/pids.events /mnt/workload/workspace/pids.events
     /mnt/workload/docker/pids.events /mnt/workload/docker/*/pids.events'`.
  8. Step 2 again, and while the children sleep, `cw --local restart
     burst`, then `cw exec --in burst -- echo restarted`.
- **Proof:**
  - step 2 prints fewer than 4,096 children and `errno` 11 (`EAGAIN`), and
    exits by itself;
  - step 3: `cw ls --local` shows `running`, and the forking `cw exec` fails
    at once (`Cannot fork` / `Resource temporarily unavailable`), not with a
    timeout or a lost VM;
  - step 4 prints `after`; a file written to the workspace before step 2 is
    unchanged;
  - step 5's log shows fewer than 1,536 children and `errno` 11;
  - step 6 succeeds, and `docker ps` then lists no `fork`;
  - step 7 prints `4096` and `1536`, then each file's `max` count:
    `/mnt/workload/workspace/pids.events` is greater than zero after step 2,
    and a container's `/mnt/workload/docker/<container-id>/pids.events` is
    greater than zero after step 5 while that container still exists;
  - step 8 prints `restarted`.
- **Gotchas:**
  - The children must outlive the burst, or the count never reaches the
    ceiling: 30 seconds of sleep is enough for 8,192 forks.
  - Because `codewire-daemon` runs outside `/workload`, `runc exec` attaches
    a single non-forking command (such as `true`) even at 4,096; Linux's
    cgroup `pids` controller refuses `fork`/`clone`, not `cgroup.procs`
    attach. Use a command that forks in step 3.
  - The ceilings count threads too, so a workspace already running a
    language server or a build starts nearer to them.
  - On cgroup v1, `pids.events` records refusals on the leaf cgroup of the
    task that called `fork()`. A Docker container's refusal is counted in
    `/mnt/workload/docker/<container-id>/pids.events` and disappears once
    the container is killed and removed; to read it in step 7, inspect while
    the container is still alive after its burst's children have ended.
  - The first `docker run` pulls the image, which takes a few minutes;
    pull it before step 5 so the burst is not waiting on it (a smaller
    Python image such as `python:3-alpine` exercises the same cgroup path).
  - Step 7 needs `--user 0`: the image's own user cannot mount.
- **Observed:**
  - Linux, v0.4.22, 2026-11-18 (#5384): failure observed, the symptom this
    journey exists for. The program had about 6,400 children alive when
    `cw exec` stopped answering; the VM turned `error` (`guest_shutdown`);
    `cw --local restart` recovered it in about 4 seconds and the workspace
    survived.
  - Linux (x86_64, KVM), 2026-12-06 (#5384, built from `feat/5384-pid-ceiling`
    above `ee064e01c8` with rebuilt static-musl `codewire-vmm-guest-probe`
    initramfs and `cw` in an isolated scratch root, using `python:3-alpine`
    for nested Docker steps): every proof held. Baseline inspection showed
    `pids.max` `4096` (`/workload`) and `1536` (`/workload/docker`) with
    idle `pids.current` `50` (`16` workspace, `32` dockerd, `2` docker). A
    non-privileged container ran in `/workload/docker/<id>` and was refused
    `mount -t cgroup` (`permission denied`). Step 2 hit `4064`–`4069`
    children with `errno` 11 (`EAGAIN`) and exited by itself. While pinned
    at 4,096, `cw ls --local` stayed `running`, `cw exec -- sh -c
    '/bin/echo hi'` failed in 89 ms (`sh: 1: Cannot fork`), `cw exec --
    python3 -c 'import os; os.fork()'` failed in 96 ms (`BlockingIOError:
    [Errno 11] Resource temporarily unavailable`), and non-forking `cw exec
    -- true` still attached in 164 ms. After children ended, `echo after`
    and the persistent `/workspace/canary.txt` succeeded. In nested Docker,
    a detached container hit `1535` children with `errno` 11, blocked a
    second `docker run` (`Resource temporarily unavailable`), and was
    stopped from the workspace with `docker kill fork` (`docker ps -a`
    empty). Privileged cgroup inspection reported `4096` and `1536`,
    `/mnt/workload/workspace/pids.events: max 1` after a single burst (`max
    521` after the pinned burst), and `/mnt/workload/docker/<id>/pids.events:
    max 1` while the post-burst container remained alive. Step 8 restarted
    the VM while at the 4,096 ceiling in 13.5 s, printed `restarted`, and
    kept the workspace canary intact. Hosted Kata guest PID ceilings and
    the outer Pod replacement fuse in #5384 are tracked separately.

## `local-vm-sudo`: passwordless sudo works with Docker on, and not with `--no-docker`

- **Entry points:** `cw create --local`, then `sudo` in `cw exec`, a shell,
  an `install_command` and a startup script.
- **States to exercise:** a default VM (Docker on); a VM created with
  `--no-docker`; a stop and start of each.
- **Driving it:**
  1. In an empty folder, `cw create --local --name root-walk --path-mode empty --no-profile --yes`.
  2. `cw exec --in root-walk -- sh -c 'id -un; grep NoNewPrivs /proc/self/status; sudo -n true && echo sudo-ok'`.
  3. `cw exec --in root-walk -- sh -c 'sudo apt-get update -qq && sudo apt-get install -y -qq cowsay && /usr/games/cowsay ok'`.
  4. `cw exec --in root-walk -- sh -c 'grep -E "^Cap(Eff|Bnd)" /proc/self/status; sudo grep -E "^Cap(Eff|Bnd)" /proc/self/status'`.
  5. `cw exec --in root-walk -- sh -c 'cp /usr/bin/id /workspace/idcopy && sudo chown root /workspace/idcopy && sudo chmod u+s /workspace/idcopy && ls -l /workspace/idcopy && /workspace/idcopy -u'`.
  6. `cw --local stop root-walk`, `cw --local start root-walk`, and step 2 again.
  7. The same as steps 1 and 2 with `--no-docker` and an image that has
     `sudo`, as `confined-walk`.
- **Proof:**
  - in the default VM, step 2 prints the workspace user, `NoNewPrivs: 0` and
    `sudo-ok`; step 3 installs the package and prints its output;
  - step 4: the session's `CapEff` is all zeros, and under `sudo` it is the
    default set listed in `LINUX-LOCAL-VMS.md` ("Root and sudo in a VM"),
    which is also the bounding set; no `CAP_SYS_ADMIN`;
  - step 5's copy is root-owned and setuid but prints the workspace
    user's uid, not 0: the workspace is `nosuid`;
  - after the stop and start, step 2 prints the same;
  - in `confined-walk`, step 2 prints `NoNewPrivs: 1`, and `sudo` refuses
    with "no new privileges".
- **Gotchas:** the image's own `sudo` and its sudoers entry give the
  workspace user passwordless `sudo`; an image without them has no `sudo`
  either way.
- **Observed:**
  - Linux (x86_64, KVM) and macOS 27.2.1 (M3), 2026-11-19 (#5464), a
    runtime built from a scratch merge of main, #5483 and #5485,
    `--no-profile`:
    every step's proof held, with the same output on both hosts. Step 2
    printed `codewire`, `NoNewPrivs: 0` and `sudo-ok`; step 3 printed
    `cowsay`'s `ok`; step 4 printed `CapEff` `0000000000000000`, then
    `00000000a80425fb` under `sudo`, with the bounding set `00000000a80425fb`
    both times; step 5 printed `-rwsr-xr-x` and uid 1000. After the stop and
    start, step 2 printed the same. In `confined-walk`, step 2 printed
    `NoNewPrivs: 1`, and `sudo` refused: `sudo: The "no new privileges" flag is
    set, which prevents sudo from running as root.`
  - The first walk of the same steps failed on both hosts: `sudo` stopped
    with "effective uid is not 0", because the image's root was mounted
    `nosuid`. #5483 mounts it `nodev` only with Docker on.
  - `sudo` in an `install_command` and in a startup script, and
    `confined-walk` after a stop and start: not yet observed (#5464).
