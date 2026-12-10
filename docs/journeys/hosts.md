# Hosts

A host is a computer, yours or your team's, that runs Codewire VMs for your
organization: `cw host` enrolls it and keeps its agent connected, `cw hosts`
lists the organization's hosts, and the dashboard's Hosts page shows them.
The contract is in [`SPEC.md`, section 5, Hosts](../../SPEC.md#hosts). This
file is the journey for the placement program #3609: slice 1 (hosts enroll,
connect and show their state), slice 2 (environments created on a host) and
slice 3 (direct access to them over their tailnet). The commands are in the
CLI reference, `apps/docs/zola/content/reference/cli/hosts.md`. The format is
in [README.md](README.md).

## Where the journey stands

Updated 2026-12-10. Slice 1's CLI and agent are observed on Dev: enroll with
either key store, the agent's connection directly and through a proxy, the
user service across logout and reboot, and leave. The Hosts page waits for
the owner's browser walk. Slice 2's lifecycle is observed on Dev on a Linux
host: create (empty workspace and public HTTPS `--repo` without `--image`),
`cw run` and `cw attach` over the API tunnel, stop, start and delete, each
returning with exit 0 (#6397, #7464, #7473, #7498), a stop across an agent
restart and a delete on a revoked host. The host's generation, the platform's
own refusals (offline, not granted, out of capacity, a request the host can't
take) and the 25-minute bound are not yet observed. Slice 3 (direct tailnet
access) is shipped and partially observed on Dev on a Linux x86_64 KVM host
on `bf19e89140`: `cw shell` via DERP, `cw exec`, `cw setup ssh` + `ssh
cw-host-…`, `cw --cloud ssh known-hosts` across generation 1 and 2 (stop +
start), and peer/VM cleanup on `cw rm`; same-LAN `via direct UDP`, forged-key
refusal, VS Code Remote-SSH peak-stream measurement, and mid-shell disconnect
on revoke/agent-stop are not yet observed. Nothing is observed on Production.

| ID | Dev | Production |
| --- | --- | --- |
| `host-enroll` | observed 2026-11-13 on 37ea121f5 and 154d23a40 (#3609, #4432) | not yet observed |
| `host-run` | observed 2026-11-12 on 711e09ea4 (#3609) | not yet observed |
| `host-proxy` | observed 2026-11-12 on 711e09ea4, through a delivery of 2b4acf028 (#3609) | not yet observed |
| `host-service` | observed 2026-11-13 on 37ea121f5 and 154d23a40 (#3609, #4432) | not yet observed |
| `host-leave` | observed 2026-11-13 on 37ea121f5 and 154d23a40 (#3609, #4432) | not yet observed |
| `host-page` | not yet observed | not yet observed |
| `host-create` | observed 2026-11-25 on 3541c5c3e8 (empty workspace) and 2026-12-10 on bf19e89140 (public HTTPS `--repo` without `--image`, #7464/#7473/#7498); the platform's refusals and the 25-minute bound are not yet observed (#3609, #6397) | not yet observed |
| `host-attach` | observed 2026-11-25 on 3541c5c3e8, without `--agent` (#3609, #6397) | not yet observed |
| `host-stop` | observed 2026-11-25 on 3541c5c3e8 (#3609, #6397) | not yet observed |
| `host-start` | observed 2026-11-25 on 3541c5c3e8, its workspace kept on 2026-11-24 (#3609, #6397) | not yet observed |
| `host-delete` | observed 2026-11-25 on 3541c5c3e8 (#3609, #6397) | not yet observed |
| `host-agent-restart` | observed 2026-11-24 on 013f98d865 to 4d9d003f3 (#3609, #6397) | not yet observed |
| `host-revoked-delete` | observed 2026-11-24 on 013f98d865 to 4d9d003f3 (#3609, #6397) | not yet observed |
| `host-direct` | observed 2026-12-10 on bf19e89140 via DERP (`cw shell`); same-LAN `via direct UDP` not yet observed (#3609) | not yet observed |
| `host-exec` | observed 2026-12-10 on bf19e89140 (#3609) | not yet observed |
| `host-ssh` | observed 2026-12-10 on bf19e89140 (`cw setup ssh` + `ssh cw-host-…`, #7455); VS Code Remote-SSH stream measurement not yet observed (#3609) | not yet observed |
| `host-peer-end` | observed 2026-12-10 on bf19e89140 for `cw stop` and `cw rm`; mid-shell disconnect on revoke and agent stop not yet observed (#3609) | not yet observed |
| `host-key` | observed 2026-12-10 on bf19e89140 across gen 1 and gen 2 (stop + start); forged-key refusal not yet observed (#3609) | not yet observed |
| `host-credentials` | not yet observed | not yet observed |
| `host-repo-private` | not yet observed | not yet observed |
| `host-agent-run` | not yet observed | not yet observed |
| `host-credentials-revoke` | not yet observed | not yet observed |

## Before the walk

- Walk on a computer that is yours to enroll, or on a disposable VM
  (`scripts/dev/selfhost-vm.sh` makes a stock Debian 12 one). The Dev walks
  below used the Dev smoke identity (`scripts/runtime/dev/with-dev-smoke-auth.sh`)
  and a scratch HOME, so neither the owner's keyring nor their `cw`
  configuration was touched. Its API key reaches a VM only on stdin.
- Keep Dev apart from a Production sign-in with `CW_CONFIG_DIR`, for example
  `CW_CONFIG_DIR=~/.config/cw-dev`.
- Record `cw version`, or the commit `cw` was built from, with every
  observation. The host side is `cw`; the server side is the source Dev had
  rolled out.
- Every host a walk enrolls is removed with `cw host leave --yes` at the end,
  and `cw hosts` confirms it is gone.

## Slice 1: hosts

### `host-enroll`: a computer becomes a host

- **Entry points:** `cw host enroll [--name NAME] [--key-store keyring|file]`.
- **States to exercise:** a desktop with a Secret Service or the Keychain
  (key in the OS keyring); a Linux server with no Secret Service (key in a
  file); `--key-store keyring` asked for where there is none.
- **Driving it:** run `cw host enroll --name NAME`, then `cw hosts` and
  `cw host status`.
- **Proof:** `cw hosts` lists the host, offline and never seen.
  `cw host status` names where the key is. With no Secret Service, the key is
  one `-rw-------` file in a `drwx------` `host-key` directory. With
  `--key-store keyring` and no keyring, enroll exits 1 with the sentence
  naming `--key-store file`, and nothing is enrolled.
- **Gotchas:** a Linux session with no session bus has no Secret Service even
  when gnome-keyring is installed; that is the headless case (#4432).
- **Observed:**
  - Dev, 2026-11-13 10:23Z, source 37ea121f5 (its promotion was at 10:16Z;
    when its rollout ended is not recorded): a Debian 12 VM with a Secret
    Service set up by hand; `cw` built from main 37ea121f5. Enrolled, "key is
    in the OS keyring" (#3609).
  - Dev, 2026-11-13 12:17Z, source 154d23a40: no session bus; `cw` built
    from the #4462 branch. `--key-store keyring` refused with exit 1 and the
    sentence; the default enrolled with the key in a file, with the modes
    above (#4432).

### `host-run`: the agent connects and the host shows online

- **Entry points:** `cw host run` (foreground); `cw hosts`;
  `cw host status`.
- **States to exercise:** running; stopped (Ctrl-C); the server restarting
  under it.
- **Driving it:** `cw host run`, then `cw hosts` and `cw host status` once a
  minute; Ctrl-C; `cw hosts` again a minute later.
- **Proof:** "Attached: this host is online"; `cw hosts` shows online with
  last seen advancing each minute; about 50 s after Ctrl-C it shows offline.
  A Dev delivery ends the stream and the agent attaches again within seconds.
- **Gotchas:** the server pings every 15 s, so a proxy or CDN never sees the
  stream idle.
- **Observed:**
  - Dev, 2026-11-12 21:33–21:45Z, source 711e09ea4; `cw` built from main
    2b4acf028. Online for 11 m 37 s with no session end; offline 50 s after
    the stop (#3609).

### `host-proxy`: the agent connects through an HTTP CONNECT proxy

- **Entry points:** `HTTPS_PROXY` for `cw host run`.
- **States to exercise:** connected through the proxy for longer than the
  proxy's idle timeout; the proxy restarting; a Dev delivery during the
  stream.
- **Driving it:** a stock Squid (CONNECT to 443 only), `HTTPS_PROXY` set,
  `cw host run`; restart the proxy; sample `cw hosts` once a minute.
- **Proof:** the proxy logs `CONNECT …:443` tunnels; the host stays online;
  after the proxy restarts the agent reports "reconnecting" and attaches
  again.
- **Gotchas:** owner, 2026-11-12: HTTPS first, and a WebSocket fallback only
  if this breaks. It has not broken.
- **Observed:**
  - Dev, 2026-11-12 21:46–22:03Z, source 711e09ea4, with Dev's delivery of
    2b4acf028 rolling during the walk. Online for 12 m 42 s through Squid
    6.10; attached again 88 s after a proxy restart, and 1 s after the
    delivery ended the stream, on the same CONNECT tunnel (#3609).

### `host-service`: the agent as a user service, across logout and reboot

- **Entry points:** `cw host service install|uninstall|status`;
  `loginctl enable-linger USER`.
- **States to exercise:** logged out with linger off and on; a reboot with
  nobody logged in; key in the keyring and key in a file.
- **Driving it:** `cw host service install`; `sudo loginctl enable-linger
  USER`; log out; reboot; read `cw hosts` from another computer.
- **Proof:** with the key in a file, the host is online seconds after boot
  with nobody logged in. With the key in a keyring on a headless host, it
  stays offline until a password login unlocks the keyring.
- **Gotchas:** an SSH key login never unlocks gnome-keyring; that is why a
  server keeps its key in a file (#4432). Linger is a system setting that
  `cw host service uninstall` leaves on.
- **Observed:**
  - Dev, 2026-11-13 10:23–10:39Z, source 37ea121f5 (as above), key in the
    keyring: offline after logout with linger off; online after logout with
    linger on; after a reboot, offline until one password login, then online
    with no command (#3609).
  - Dev, 2026-11-13 12:32–12:34Z, source 154d23a40, key in a file, a stock
    Debian 12 VM with no Secret Service, `cw` built from the #4462 branch at
    3874d3279: after a reboot with nobody logged in, the service started at
    12:33:39 and Dev showed the host online, five seconds after boot (#4432).

### `host-leave`: a host is removed with its key

- **Entry points:** `cw host leave [--yes]`; `cw host revoke` for an owner
  removing someone else's host.
- **States to exercise:** key in the keyring; key in a file; the service
  installed.
- **Driving it:** `cw host service uninstall`, then `cw host leave --yes`,
  then `cw hosts` and `cw host status`.
- **Proof:** "Removed host"; `cw hosts` no longer lists it; `cw host status`
  says not enrolled; the keyring item, or the key file and its directory, are
  gone.
- **Observed:**
  - Dev, 2026-11-13 10:39Z, source 37ea121f5 (as above), key in the keyring
    with the service installed: the keyring's Codewire items went from 1 to
    0, the unit was removed, and `cw hosts` no longer listed the host (#3609).
  - Dev, 2026-11-13 12:34Z, source 154d23a40, key in a file: removed;
    `~/.config/cw/` left empty, with the key file and its directory gone
    (#4432).

### `host-page`: the dashboard's Hosts page

- **Entry points:** `https://<deployment>/<org slug>/hosts/`, in the sidebar.
- **States to exercise:** no hosts; two hosts online; one stopped (offline);
  revoked; widths 1440 and 390 px.
- **Driving it:** the owner's walk on #3609: two computers enrolled and
  running `cw host run`, then the page, then Ctrl-C on one and a reload.
- **Proof:** under the page's title and description and above everything
  else, in every state (no hosts, a list, or the page's own error), a warning
  reads "Hosts are a preview and still being built: some host features don't
  work yet." (observed on Kind only, no-hosts state).
  A card "Hosts (2)" with one row per computer: name, platform,
  owner, "Not offering VMs", a green Online badge and last seen. After the
  stop, that row reads Offline within about a minute. At 390 px the rows stack
  and nothing scrolls sideways.
- **Gotchas:** it needs a real browser sign-in, so no synthetic identity can
  walk it.
- **Observed:**
  - Kind, standing in for Dev, 2026-11-21 20:06Z, source d006a323e (#5786),
    no-hosts state only: at 1440 and 390 px the warning sits under the title
    and description and above the "No hosts yet" card, and nothing scrolls
    sideways at 390 (#3609). Kind did what Dev will not: the synthetic owner
    `e2e-owner@codewire.sh` signed in, with no hosts enrolled, so the list,
    Offline and error states are not observed. Dev is not yet observed.

## Slice 2: environments on a host

The first walk is on Dev, on a Linux host, then on a Mac: create, run, stop,
start and delete an environment with an empty workspace. `--repo`, resize and
the platform-profile credential relay are later steps (#3609). Placement is
`cw create --on host:NAME`, and stop, start and delete are the ordinary
commands. `cw run` and `cw attach` reach the environment through the API
tunnel (#6403); `cw shell`, `cw exec` and SSH come with slice 3.

The first slice-2 walk ran on Dev on 2026-11-24, 21:40–22:38Z, as the Dev
smoke identity. Dev was at 013f98d865 and was promoted to 2b3298196 (22:06Z),
54dfbe967 (22:22Z) and 4d9d003f3 (22:33Z) during the walk; when each rollout
ended is not recorded. The agent's session ended twice during the walk, and
each time it attached again within seconds. The host was a Linux x86_64 KVM
workstation, enrolled with a scratch HOME and its key in a file, providing one
VM, with `cw` built from main d54f96c69d and a local runtime from the same
source.

### `host-create`: an environment created on a host

- **Entry points:** `cw create --on host:NAME` (NAME is a host's name or ID).
- **States to exercise:** the host online and providing; offline; not
  granted; out of capacity; a request the host can't take (another image,
  `--repo`, secrets, a credential profile, a network policy); a host that
  refuses or fails the create, whose own words are shown as one bounded
  line; a host that never answers, which ends in error after 25 minutes.
- **Proof:** the environment reaches running on the named host, and the
  host's report shows the same environment and generation. A refused create
  names its reason, and nothing is created on the platform or another host.
- **Gotchas:** the host refuses every operation while any directory above its
  native state root is not mode 0700, retrying every 5 s until it is.
- **Observed:**
  - Dev, 2026-12-10 11:59–12:03Z, on `bf19e89140` with `cw` built from
    `89697ae3f0` (Linux x86_64 KVM host `cw-s3-walk-115944` with scratch HOME
    and `seed=14` local VM runtime, providing 1 VM): `cw create --on
    host:cw-s3-walk-115944 --name s3-env-115944 --repo
    https://github.com/octocat/Hello-World.git` (without `--image`) returned
    exit 0 in 200 s (`Running on its host`, `Workspace daemon ready 194ms`,
    `State: running`), and `cw exec` verified `/workspace/Hello-World` was
    cloned with `.git` and `README` (#3609, #7464, #7473, #7498).
  - Dev, 2026-11-25, on 3541c5c3e8 with `cw` built from the same commit, on
    the Linux host `cw-hosts-h4` providing one VM. Two creates returned with
    exit 0 after 97 s and 88 s, each ending `Running on its host`, then
    `Workspace daemon ready` and `Environment … created - VM on host
    cw-hosts-h4`; `cw info` read `Host: cw-hosts-h4` and `State: running`
    (#6397). The host's generation was not read.
  - Dev, 2026-11-24, the first slice-2 walk (above). Online, `cw host provide
    --max-vms 1`. The environment read `State: running` with `StartedAt`
    21:56:40Z, 2 min 50 s after the create, the same second the host's
    supervisor logged `record_running`; on the host, `cw ls --local` showed
    one running VM named after the platform's environment ID, its daemon
    ready. A second create, from cached layers, ran after 1 min 40 s. Both `cw
    create` commands were still waiting when the walk stopped them, at 30 and
    5 minutes (#6397). The host's generation was not read. An earlier create
    failed `create_registry_transport` because the walk's firewall blocked the
    registry; the platform showed the host's own reason, `this host's VM
    supervisor refused the operation (create_registry_transport)`, and the
    environment in error (#3609).

### `host-attach`: `cw run` and `cw attach` over the API tunnel

- **Entry points:** `cw run` and `cw attach`, which reach the VM's daemon
  through a tunnel from its host's session; `cw shell` doesn't yet (#3609).
- **States to exercise:** attach, disconnect, reconnect with the result kept.
- **Proof:** `cw run --agent …` runs in the host's VM; after a disconnect,
  `cw attach` shows the same session and its result.
- **Observed:**
  - Dev, 2026-11-25, the walk under `host-create`, with plain commands, not
    `--agent`. `cw run --in ENV -- sh -c …` printed its output and exited 0,
    before a stop and after the next start; its line read `Started session
    ENV/sh · VM on host cw-hosts-h4`, and no hint carried `--cloud`. In a
    terminal, `cw attach` to a running session streamed it, Ctrl-B d detached
    it with `it keeps running`, and a second `cw attach` showed the same
    session, its output replayed from the start and still counting. A
    session that had ended read `Exited` in `cw ls ENV`, and `cw attach` and
    `cw logs ENV --session NAME` both showed its output. Until slice 3 each
    command notes `tailnet unavailable` and goes through the API (#6397).

### `host-stop`: an environment on a host stops

- **Entry points:** `cw stop ENV`.
- **Proof:** the environment reads stopped and the host's VM is no longer
  running.
- **Observed:**
  - Dev, 2026-11-24, the first slice-2 walk (above). Three stops, each
    `Environment h2-env stopped` in about 4 s, `StopReason: user`, and the
    host's VM stopped.
  - Dev, 2026-11-25, the walk under `host-create`. `cw stop` exited 0 after
    4 s with `VM on host cw-hosts-h4` and the hint `cw start h5-env` (#6397).

### `host-start`: a stopped environment on a host starts again

- **Entry points:** `cw start ENV`.
- **Proof:** the environment reads running on the same host, with its
  workspace kept.
- **Observed:**
  - Dev, 2026-11-24, the first slice-2 walk (above). Two starts: each read
    running 14 to 19 s later on the same host. A file written into
    `/workspace` before a stop, through the host's own `cw exec --local`, read
    back the same after the next start. `cw start` itself exited 1 then
    (#6397).
  - Dev, 2026-11-25, the walk under `host-create`. `cw start` exited 0 after
    11 s, ending `Running on its host`, `Workspace daemon ready` and
    `Environment h5-env started - VM on host cw-hosts-h4`, and `cw run` worked
    after it (#6397).

### `host-delete`: an environment on a host is deleted

- **Entry points:** `cw rm ENV`.
- **Proof:** the environment is gone from the list, and the host reports it
  absent with its disk removed.
- **Observed:**
  - Dev, 2026-11-24, the first slice-2 walk (above). `cw info` said not found
    at once; within 5 s the host's `cw ls --local` listed no environments and
    its native state shrank from 9.4 GB to 2.4 GB, the VM's disk gone.
    Deleting the environment whose create had failed worked the same way.
  - Dev, 2026-11-25, the walk under `host-create`. Two `cw rm --yes` exited 0
    at once with `VM on host cw-hosts-h4 · state: destroying` and the hint
    `cw ls`. The host's `cw ls --local` listed no environments 20 s after the
    first and within 50 s of the second (#6397).

### `host-agent-restart`: a lost reply resolves the original operation

- **Entry points:** `cw create --on host:NAME` or `cw stop ENV`, with
  `cw host run` restarted on the host meanwhile.
- **States to exercise:** the agent restarted, or its connection cut, while a
  create or stop is in flight.
- **Proof:** after the agent attaches again, the operation completes once
  with its first result, and the host has no second VM.
- **Observed:**
  - Dev, 2026-11-24, the first slice-2 walk (above). A stop, with the agent
    sent Ctrl-C 1.5 s after `cw stop` started and run again 6 s later: the
    host's supervisor stopped the VM once, under one operation ID, 0.8 s after
    the agent ended; the agent attached again at 22:31:55Z, and the
    environment read stopped at 22:31:56Z, `cw stop` exiting 0. The host kept
    one VM. A create across a restart is not yet observed.

### `host-revoked-delete`: an environment on a revoked host is deleted

- **Entry points:** `cw host revoke HOST`, then `cw rm ENV`.
- **States to exercise:** the host revoked while idle; revoked after it took
  a create or a delete and before it answered.
- **Proof:** the environment is gone from the list within about 20 seconds, without
  waiting for the host, and no later retry is needed. The host's VM is the
  owner's to remove (`cw host leave` on that computer).
- **Gotchas:** the control plane cannot reach a revoked host, so it does not
  claim the VM is gone from that computer.
- **Observed:**
  - Dev, 2026-11-24, the first slice-2 walk (above). Revoked while idle with
    one running environment: `cw rm` returned at once and `cw info` said not
    found within 1 s. The host's agent printed `this host was revoked; the
    agent stops` and exited; its VM kept running until `cw rm --local` removed
    it, and then `cw host leave --yes` said "Host `cw-hosts-h2` was revoked,
    so its record stays; this computer is no longer enrolled." `cw hosts`
    still showed the revoked host as providing `1 VMs` (#6397). Revoked
    mid-operation is not yet observed.

## Slice 3: direct access to environments on a host

The contract is in `proto/codewire/v1/host_agent.proto` (from capability
version 3, #6412), with server access handlers and `host_environment_ssh_host_keys`
(#6441), the supervisor's remote SSH streams (#6456), the agent's per-VM
peers (#6515) and `cw-host-*` managed SSH/VS Code aliases (#7455; the design
is private-docs `designs/2026-11-13-host-direct-access.md`). `cw shell`,
`cw exec`, OpenSSH and VS Code reach an environment on a host over its own
tailnet: the host agent runs one tailnet peer per running VM, direct UDP
when it can, DERP otherwise. Codewire's servers carry no bytes except as
DERP. The walk is on Dev, from this workstation to a Linux host, then to a
Mac in slice 4.

The first slice-3 walk ran on Dev on 2026-12-10, 11:59–12:03Z, as the Dev
smoke identity on source `bf19e89140` (after #7455, #7464, #7473 and #7498
promoted to Dev), with `cw` built from `89697ae3f0` on a Linux x86_64 KVM
workstation enrolled in a scratch HOME (`cw-s3-walk-115944`, key in a file,
providing 1 VM, `seed=14` local VM runtime).

### `host-direct`: `cw shell` reaches the VM directly

- **Entry points:** `cw shell ENV` for an environment on a host.
- **States to exercise:** client and host on the same LAN; client outside the
  host's network; UDP blocked for the agent, for example by a firewall deny.
- **Proof:** on the same LAN, `cw shell` says `via direct UDP`; from outside,
  `direct UDP` or `DERP`; with UDP blocked, `DERP`, and the shell works.
- **Observed:**
  - Dev, 2026-12-10 12:03Z, on `bf19e89140` (walk above): the host agent
    logged `workspace tailnet peer up`, `direct UDP enabled`, and `connecting
    DERP relay derp_host=derp.codewire-dev.sh`. `cw shell s3-env-115944`
    printed `via DERP · direct UDP unavailable: the environment's direct UDP
    endpoint did not answer from this network (UDP may be blocked)`, opened a
    shell, ran `echo S3_SHELL_OK; exit`, printed `S3_SHELL_OK` and exited 0
    (#3609). Same-LAN `via direct UDP` is not yet observed.

### `host-exec`: `cw exec` on a host environment

- **Entry points:** `cw exec ENV -- uname -a`.
- **Proof:** the command's output and exit status come back.
- **Observed:**
  - Dev, 2026-12-10 12:03Z, on `bf19e89140` (walk above): `cw exec
    s3-env-115944 -- sh -c 'uname -a && id && ls -la /workspace/Hello-World'`
    printed `Linux localhost.localdomain 6.18.48-codewire4 … x86_64
    GNU/Linux`, `uid=1000(codewire) …`, and the cloned `/workspace/Hello-World`
    tree (`.git` and `README`), exiting 0 (#3609).

### `host-ssh`: OpenSSH and VS Code open the VM

- **Entry points:** `cw setup ssh`, then `ssh cw-host-…` and VS Code
  Remote-SSH.
- **Proof:** both open a shell in the host's VM; VS Code's several channels
  and windows don't exhaust the host owner's local SSH.
- **Observed:**
  - Dev, 2026-12-10 12:03Z, on `bf19e89140` (walk above): `cw setup ssh
    --ssh-config-file …` wrote the managed `cw-local-*`, `cw-cloud-*` and
    `cw-host-*` blocks (#7455). `ssh -F … -o BatchMode=yes
    cw-host-cw-s3-walk-115944-s3-env-115944 -- sh -c 'echo SSH_OK && uname
    -srm'` returned `Linux 6.18.48-codewire4 x86_64` with exit 0 (#3609).
    VS Code Remote-SSH and its peak-stream count are not yet observed.

### `host-peer-end`: what ends a VM's tailnet peer

- **Entry points:** an open `cw shell ENV` over the tailnet, then each of
  `cw stop ENV`, `cw rm ENV`, `cw host revoke NAME` and stopping `cw host
  run`.
- **States to exercise:** each of those ends; a server that has no access
  calls yet.
- **Proof:** each one ends the open shell and the peer, and the agent's
  stderr says why. The peer's grant is refused from then on, and the
  coordinator ends its node session once the record that admitted it is
  gone; the token's 10 minutes are only the outer bound. With a server that
  has no access calls, the agent says so once, runs no peers, and stays
  attached.
- **Observed:**
  - Dev, 2026-12-10 12:03Z, on `bf19e89140` (walk above): `cw stop
    s3-env-115944` stopped the VM (`stop_vm 3486ms`) and its generation-1
    peer; `cw start` started a fresh peer on a new ephemeral UDP port; `cw rm
    --yes s3-env-115944` removed the environment and VM (`cw --local ls`
    showed `No local environments yet.`), and `cw host leave --yes` unenrolled
    the host cleanly (#3609). Mid-shell disconnect on revoke, agent stop, and
    an older server without access calls are not yet observed.

### `host-key`: the VM's host key is verified, and a new generation's key too

- **Entry points:** `cw shell ENV`; `cw stop ENV` then `cw start ENV`.
- **States to exercise:** the recorded key; a forged key; a stop and start,
  which makes a new operation generation.
- **Proof:** the client verifies the VM's recorded key and refuses a forged
  one; after the stop and start it verifies the new generation's key, and
  until that key is recorded the lookup answers not ready, never an older
  generation's key.
- **Observed:**
  - Dev, 2026-12-10 12:03Z, on `bf19e89140` (walk above): `cw --cloud ssh
    known-hosts cw-host-cw-s3-walk-115944-s3-env-115944` returned the VM's
    recorded `ssh-ed25519` key at generation 1, and `ssh -F …` verified it.
    After `cw stop` and `cw start` (generation 2, `start_vm 11021ms`,
    `Workspace daemon ready 189ms`), the peer re-recorded the key for the new
    operation generation, and both `cw --cloud ssh known-hosts` and `ssh -F …`
    succeeded with exit 0 (#3609). Forged-key refusal is not yet observed.

## Slice 3b: credentials, private repositories and managed agents on a host

Not yet shipped: from capability version 4, host-placed environments support
platform credential profiles, platform application secrets, authenticated
HTTPS and SSH `--repo` cloning, and managed agents (`cw run --agent …`) over
a `HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE` tunnel on the host session
([SPEC.md, section 5, Hosts](../../SPEC.md#hosts);
[docs/dev/SECRETS-AND-CREDENTIALS.md](../dev/SECRETS-AND-CREDENTIALS.md)).

### `host-credentials`: platform credential profile and application secrets on a host VM

- **Entry points:** `cw create --on host:NAME --profile PROFILE` (and
  selected platform application secret sources).
- **States to exercise:** a platform credential profile; a platform
  application secret (plain and host-bound); a local credential profile
  (refused).
- **Proof:** the VM boots with the local supervisor's TLS front door active;
  the guest holds placeholders only (never raw provider material or
  host-bound secret values); plain application secrets are projected to child
  processes under their original names; selecting a local credential profile
  is refused before any create runs on the host.
- **Observed:** not yet observed.

### `host-repo-private`: private HTTPS and SSH `--repo` cloning on a host VM

- **Entry points:** `cw create --on host:NAME --profile PROFILE --repo URL`
  for a private GitHub HTTPS repository and an SSH `git@…` repository.
- **States to exercise:** private HTTPS with a GitHub-connected profile; SSH
  repository with a profile SSH key; private repository with no profile
  (refused cleanly without falling back to the host's own git credentials).
- **Proof:** the repository is cloned into `/workspace/…` through the
  platform credential bridge without writing any provider token or SSH
  private key to the host or guest disk.
- **Observed:** not yet observed.

### `host-agent-run`: managed agents run on a host VM over the tailnet

- **Entry points:** `cw run --in ENV --agent claude …` (or `codex`), then
  `cw attach ENV`.
- **States to exercise:** live streaming turn; disconnect and reconnect with
  `cw attach`; running without a profile (fails cleanly with no provider
  material leaked).
- **Proof:** the managed agent authenticates through its placeholder login
  and the host's local TLS front door relayed over the credential bridge,
  completes its turn, and `cw attach` replays the session over the tailnet.
- **Observed:** not yet observed.

### `host-credentials-revoke`: revocation ends the host credential bridge promptly

- **Entry points:** `cw host revoke NAME`, profile revocation/change, or
  `cw stop ENV` while a host VM holds an active credential bridge epoch.
- **States to exercise:** host revoked mid-epoch; profile revoked or changed
  mid-epoch; VM stopped.
- **Proof:** the credential-bridge tunnel closes promptly and the next
  provider request or epoch refresh is refused; no cached provider material
  remains usable after revocation.
- **Observed:** not yet observed.
