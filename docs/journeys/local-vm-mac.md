# Local VMs on a Mac

A local VM on an Apple silicon Mac ([SPEC.md section 5](../../SPEC.md#5-local-vms-and-trusted-hosts)):
`cw` installs, creates a VM through Virtualization.framework, opens a shell in
it, runs a command, and stops and starts it. Launch step 11 (#4370) needs this
walk observed on macOS 27 and on macOS 26. The format is in
[README.md](README.md).

## Where it stands

Updated 2026-12-18.

| ID | macOS 27 | macOS 26 |
| --- | --- | --- |
| `mac-vm-lifecycle` | observed on v0.4.22; a lost egress broker on v0.4.31; failure observed on v0.4.16 | observed on a development build of the #4478 fix |
| `mac-vm-refused-start` | refused create observed on a development build | not yet observed |
| `mac-vm-cached-image` | observed on a development build of #5036 (e42e2f457) | not yet observed |
| `mac-vm-mesh-ingress` | not yet observed | not yet observed |
| `mac-vm-intercept` | boots observed on #4916 on #5124 (268f2709e), 5 of 5; serving partly observed on a scratch merge with the placeholder seed (245992e87); a platform profile observed on #6279 (75ef753cf3) | not yet observed |
| `mac-vm-refresh` | a real Claude sign-in observed on a development build of #5957 (6636e3589f), and a synthetic one | not yet observed (#5539) |
| `local-vm-git-mounted` | not yet observed ([local-vm-git.md](local-vm-git.md), #5478) | not yet observed |
| `mac-vm-indexed-root` | the warning observed on a development build of #5831 (84a45bb16); a completed create not yet observed | not yet observed |
| `mac-vm-backup-excluded` | observed on a development build of #5900 (84a45bb16), a new root and an older one | not yet observed |
| `mac-vm-image-disk` | observed on a development build of #6825 (first build, warm reuse, isolation, retention, prune, missing disk, v0.4.43 compat; mid-build kill not yet observed) | not yet observed |
| `mac-vm-systemd` | observed on v0.4.80 (`212e0a8e0b`, #6880: `systemd` PID 1, system + user managers, masked units, guest Docker, SSH + HTTP credential forwarding, `stop`/`start`, `alpine:3.20` custom `--image` fallback) | not yet observed |
| `mac-vm-setup-logs` | observed on v0.4.85 (`9176f6c5fc`, #5475: inline exit status + sanitized tail + `cw logs --setup`, >64 KiB truncation, `0700`/`0600` boundaries, zero guest output in host logs, lifecycle replacement, `stop`/`start` preservation) | not yet observed |
| `mac-vm-mount-hint` | not yet observed (#5477) | not yet observed |

## Before the walk

- Use an Apple silicon Mac and record `sw_vers -productVersion` and
  `cw --version` with every observation.
- For a walk that leaves the Mac's own `cw` state alone, give it a throwaway
  `HOME` and keychain (`CODEWIRE_LOCAL_CREDENTIAL_KEYCHAIN`), as
  `scripts/dev/test-cli-local-vm-macos.py` does, and remove both afterwards.
  `cw`'s sockets go to a directory keyed by the state root, so two `HOME`s
  never share a supervisor.
- An application firewall must allow the installed `cw` to reach
  `releases.codewire.sh`, `ghcr.io` and `pkg-containers.githubusercontent.com`.
  The guest's own DNS and connections leave the Mac through `cw` too. Each `cw`
  version runs from its own path under
  `~/.local/share/codewire/cli/versions/`, so a firewall that decides per
  executable asks again after every upgrade. Until it was allowed, guest egress
  failed with `bad address` (DNS), then with `Connection refused` (TCP).

## 1. `mac-vm-lifecycle`: install, create, shell, run, stop, start

Issues: #4478 (VMs did not start on macOS 27), #4370 (launch step 11).

- **Entry points:** `cw` in a terminal on the Mac. Local VMs have no
  dashboard entry point.
- **States to exercise:**
  - a fresh install, and `cw upgrade` from the previous release;
  - a first create, which pulls the image, and a create from cached layers;
  - a stopped VM started again, and a command run after the restart;
  - a VM with a credential profile whose egress broker was lost
    (`egress_broker_exit`): `cw --local start` alone, and `cw --local stop`
    then `start`, each finish in their usual time and egress works again
    (#4953);
  - a start macOS refuses (`mac-vm-refused-start`).
- **Driving it:**
  1. Install: `curl -fsSL https://codewire.sh/install.sh | sh`, or
     `cw upgrade`. Then `cw --version`.
  2. `cw setup --local` prints `Local VM runtime installed (ID).`
  3. `cw create --local --name mac-walk --path-mode empty --yes` ends with
     `✓ Environment mac-walk created · local VM`.
  4. `cw --local shell mac-walk` opens a login shell in `/workspace`. Type
     `uname -m` (it prints `aarch64`), then `exit`.
  5. `cw run --in mac-walk --no-tty -- sh -c 'echo before-restart'`.
  6. `cw --local stop mac-walk`, then `cw --local ls` shows `stopped`.
  7. `cw --local start mac-walk` ends with `✓ Environment mac-walk started`.
     `cw run --in mac-walk --no-tty -- sh -c 'echo after-restart; uptime'`.
  8. `cw --local rm mac-walk`.

  `scripts/dev/test-cli-local-vm-macos.py --cw CW --runtime DIR` walks steps
  2, 3 and 5 to 8 with a small image, without the interactive shell. It adds
  guest egress, a lost network worker or egress broker failing closed, a
  stalled VM resuming, and the VZ helper's sandbox posture. The release dry
  run's Mac job runs it with each run's own `cw` and runtime
  (`scripts/ci/verify/macos-local-vm-journey.sh`); it is advisory until #4506.
  A dry run that embeds no runtime walks nothing, so that job reads skipped,
  never green, and the release tag receipt counts only a walk that printed
  `local-vm: all checks PASS` (#5253). A dispatched candidate dry run builds
  a missing arm64 kernel so that its walk can run.
- **Proof:** the shell prints `aarch64`; `cw --local ls` reads `stopped` after
  step 6 and `running` after step 7; the command after the restart prints
  `after-restart` and an uptime under a minute. After a lost egress broker,
  `cw --local info` reads `Error: egress_broker_exit` with the broker's exit
  status and its name, such as `exited 72: egress_broker_protocol` (#4953).
  `cw --local daemon logs` shows the same in its `# exit` part.
- **Gotchas:**
  - A first create with the default workspace image pulls about a minute of
    layers; a slow pull is not a failure.
  - A `cw` built from source has no provenance. `cw setup --local --from DIR`
    installs a runtime directory from `make macos-local-runtime` and warns
    that it cannot check the runtime's source.
  - macOS 26 has no test Mac since the CI Mac moved to macOS 27 (owner,
    2026-11-13; no new hardware). It stays supported, and its last observation
    stands until the helper's Seatbelt profile or its use of
    Virtualization.framework changes, or a regression shows only on macOS 26;
    then this walk needs a macOS 26 Mac again.
- **Observed:**
  - macOS 27.2.1, release v0.4.16, 2026-11-13: failure observed. Every create
    failed at "Starting the VM" with `create_failed` (#4478).
  - macOS 27.2.1, a development build of main 3abfebe8b with the #4478 fix
    and v0.4.16's kernel, guest root and cw runtime, 2026-11-13: steps 3 to 7
    observed, after `cw setup --local --from DIR` in place of steps 1 and 2.
    The create took 126 s, 71 s of it the image pull; the stop took
    2 s and the start 3 s. With the helper from 3abfebe8b instead, and the same
    `cw`, the create failed at "Starting the VM" (#4478).
  - macOS 27.2.1, the same `cw` and runtime directory, 2026-11-13, once the
    Mac's firewall allowed that `cw`: `test-cli-local-vm-macos.py` passed
    every check in 108 s, including egress, both fail-closed losses, the stall
    and the helper's posture (#4478).
  - macOS 26.6.2, the same `cw` and runtime directory, 2026-11-13: steps 3 to
    8 observed, after `cw setup --local --from DIR`. The create took 195 s,
    about 2 minutes of it the image pull; the stop took 1 s and the start 4 s.
  - macOS 27.2.1, a development build of the v0.4.22 candidate df5ceafd0,
    2026-11-17, by cw-mac, in a scratch `HOME`: steps 3 to 8 observed after
    `cw setup --local --from DIR`. The runtime was packed on the Mac from
    df5ceafd0's guest root and sealed `cw`, built with the release's own
    scripts, and v0.4.21's released arm64 kernel, byte-identical to the one
    df5ceafd0's recipe builds (its only changed input is #5098's timeout
    hook); the VZ helper was built from df5ceafd0 and signed ad hoc. The
    create took 117 s. The shell opened in `/workspace` and printed
    `aarch64`; the stop took 1.7 s and `ls` read `stopped`; the start took
    6.3 s, `ls` read `running`, and the command after it printed
    `after-restart` with an uptime of 0 minutes. The same walk moved two
    v0.4.18 VMs onto this runtime and forked a disk snapshot
    ([local-vm-upgrade.md](local-vm-upgrade.md),
    [snapshots-and-forks.md](snapshots-and-forks.md)).
  - macOS 27.2.1, released v0.4.22, 2026-11-17, by cw-mac, in a scratch
    `HOME`: the installer put v0.4.21 there and `cw upgrade --cli --version
    v0.4.22` replaced it, so `cw setup --local` and the upgrade installed the
    released runtimes. v0.4.22's VZ helper carries the release's Developer
    ID signature (team PXQZM3GLP5, secure timestamp 2026-11-17) and passes
    `codesign --verify --strict` against Apple's anchor. Steps 3 to 8
    observed: the create took 55 s with the image cached; the shell opened
    in `/workspace` and printed `aarch64`; the stop took 1.7 s and `ls` read
    `stopped`; the start took 4.0 s and the command after it printed
    `after-restart` with an uptime of 0 minutes; `rm` worked. A v0.4.21
    create pulled the image in 221-277 s. Commands and outputs:
    #4370, comment 112323.
  - macOS 27.2.1, released v0.4.31, 2026-11-23, in a scratch `HOME`, a VM
    with no profile, its egress broker killed by SIGKILL (#4953):
    `cw --local info` read `Error: egress_broker_exit (ended by signal 9)`,
    its JSON `"runner_exit": {"signal": 9, "status": null}`, and
    `cw --local daemon logs` showed `# exit` then `egress_broker_exit:
    ended by signal 9`. `cw --local stop` took 3 s and `cw --local start`
    4 s; after them the guest's `curl https://example.com/` answered 200 and
    the error was gone. A VM with a credential profile was not walked.

## 2. `mac-vm-refused-start`: a VM macOS refuses to start says so

Issues: #4478.

- **Entry points:** `cw create --local` and `cw --local start`.
- **States to exercise:** a refused create, and a refused start of a VM that
  ran before.
- **Driving it:** no command makes macOS refuse a start on purpose. A
  helper built without its macOS 27 cache-directory rule is refused on macOS
  27, which is how this state was produced for #4478.
- **Proof:** the create fails with `create_vm_start_refused`, or the start
  with `start_vm_start_refused`, and the message says macOS refused to start
  the VM, never `create_failed`.
- **Gotchas:** a helper from before #4478 exits 1 when it is refused, so it
  reports `create_failed`, and that `cw` cannot do better.
- **Observed:**
  - macOS 27.2.1, the development build above with its helper's `/var` rule
    removed, 2026-11-13: a refused create observed. It failed at "Starting
    the VM" with `create_vm_start_refused` and the hint "macOS's
    Virtualization framework refused to start the VM", and the supervisor
    logged `runner_error=vm_start_refused` (#4478).
  - A refused start of an existing VM: not yet observed.

## 3. `mac-vm-cached-image`: a cached image needs no registry

Issues: #4968, #4917.

- **Entry points:** `cw create --local` with the default workspace image,
  which is pinned by digest, or `--image` with a `REPOSITORY@sha256:…`
  reference, and `--image` with a tag.
- **States to exercise:** a create whose image is all in the content store
  while the registry can't be reached; the same with a tag.
- **Driving it:** create and remove a VM with the default image, so the
  repository's retained image keeps its content. With the registry out of
  reach (the Mac offline, or a firewall holding the connection), create
  another VM with the same image, then one with a tag of that repository.
- **Proof:** the digest create succeeds with no registry connection, and its
  image step reads "Using the cached image". The tag
  create fails at "Preparing the image" and says it asked the registry for
  the tag.
- **Gotchas:** a cached image is one the content store still keeps: an
  environment's, a pending create's, or the repository's retained image.
  After `cw prune --local`, the next create downloads it again. Linux local
  VMs behave the same way.
- **Observed:** macOS 27.2.1, a development build of #5036 at e42e2f457,
  2026-11-16, at a new path that the Mac's application firewall held at
  ghcr.io (#4917), in a HOME that had pulled the default image earlier that
  day:
  - The default-image create succeeded. Its image step read "Using the
    cached image" (0.9 s), and the supervisor logged
    `workspace_image_cached`. The firewall logged no connection from the
    supervisor during it.
  - The create with `ghcr.io/codewiresh/workspace:latest` failed after 11 s at
    "Preparing the image" with `create_registry_transport`. The hint said the
    registry could not be reached and that a tag is always checked with its
    registry. The firewall logged that supervisor's DNS lookup of ghcr.io and
    its connection to ghcr.io:443.

## 4. `mac-vm-mesh-ingress`: a Mesh connection reaches the VM whole, under load

Issue: #5084.

- **Entry points:** `cw create --local --network NAME`, with the ports the
  project declares; then a connection from another member of that Mesh
  network to one of those ports on the VM's node.
- **States to exercise:** the Mac idle; the Mac under load, with other
  processes passing and closing sockets (the churn of
  `in_flight_sockets_keeping_their_bytes` in `codewire-egress-policy`); a
  client that writes as soon as it connects; many connections one after
  another; a network worker that does not acknowledge a connection.
- **Driving it:** create a VM on a Mesh network with a server on a declared
  port that echoes what it reads. From another node of the network, open 200
  connections in turn, each writing a few bytes at once and reading them
  back, first with the Mac idle and then under the churn. No command wraps
  this yet.
- **Proof:** every connection gets its bytes back, idle and under load: none
  ends at once, and none loses what its client wrote first. The runner's
  copy of each accepted connection is released when the network worker
  acknowledges it, and the Mesh transport's when the runner does, so a
  connection the VM's server closes still ends at once for its client. A
  connection not acknowledged within two seconds is closed by whichever of
  the two was holding it: its client sees it end, never hang, and when it
  was the runner, its log has `mesh_ingress_unacknowledged`. After three in
  a row the environment turns `error`, as when the forwarder or the
  transport is lost for any other reason.
- **Gotchas:** Mesh attachment on a Mac local VM is implemented but not yet
  observed with a real Mesh sign-in (`docs/dev/MACOS-CLI.md`), so this step
  waits on that walk too. Linux local VMs keep a socket in flight and do
  not show the loss; the rule is the same on both.
- **Observed:** not yet observed. The loss itself is measured outside the
  product (`docs/dev/MACOS-CLI.md`). The hold is built and unit-tested on
  Linux (#5084); its walk on a Mac is not done.

## 5. `mac-vm-intercept`: a VM boots with agent interception on

Issues: #3999, #4916, #4909, #6191.

- **Entry points:** `cw create --local --profile local:P` or
  `cw --local start` of a VM bound to a local profile, and the same with a
  platform profile, `--profile platform:P`: interception is on by default
  for both, as on Linux. The file `egress-intercept` in the local VM state root
  (`~/.codewire/native-v1` by default) holding `off` switches it off.
- **States to exercise:** a boot with interception on, and the same VM
  stopped and started after `off` is written to the file. A VM on a
  platform profile with Claude and Codex sign-ins, on its first boot and
  after a stop and start.
- **Driving it:** create a VM bound to a local profile, find its front-door process (`cw __native-front-door`), and in the
  VM read the CA that `NODE_EXTRA_CA_CERTS` names. A VM with no profile has no
  local credential broker, so it boots without interception, and the
  supervisor's log records `egress_intercept switch=on
  skipped=no_credential_broker`. Any credential works for the walk. A
  generated SSH key (`cw credentials --local generate ssh`) needs no sign-in.
- **Proof:** the boot succeeds. The front-door process runs under a Seatbelt
  profile: `sandbox_check(pid, NULL, 0)` is 1, as the `native_front_door`
  test checks. The guest trusts the boot's CA, and an intercepted HTTPS
  request reaches the credential broker with its bound host. For a platform
  profile, `cw --local info` reads `placeholders only: agents never hold your
  tokens`, the supervisor logs `egress_intercept` with no `skipped`, Codex's
  `auth.json` and Claude's login in the VM hold placeholders, and no real
  token is anywhere in the guest's home or `/run`. `claude -p` and
  `codex exec` are answered through the front door (#6191).
- **Gotchas:**
  - The CA is made inside the confined process for each boot, so a stop and
    start brings a new CA.
  - A runtime packed from released parts around a newer guest `cw` is
    refused at "Checking the VM runtime" (`SupervisorError::Artifact`), with
    interception on or off. Use a runtime built from the same tree.
  - Codex's `auth.json` on a platform profile holds one JWT-shaped string by
    design: the placeholder ID token (#3999), with header `alg: none`, the
    signature `codewire-placeholder` and an expiry in 2099. A scan for
    `eyJ` finds it; it is not a real token.
- **Observed:**
  - A platform profile, on macOS 27.2.1, 2026-11-24, with `cw` and the guest
    runtime built from #6279's head (75ef753cf3). The profile held Claude and
    Codex sign-ins from a test account's platform store. Two VMs were walked,
    each on its first boot and again after `cw --local stop` and `start`:
    - `cw --local info` read `placeholders only: agents never hold your
      tokens`. Before #6279 it read `no placeholders: they come from the
      platform`, and the VM held the real access tokens.
    - The supervisor logged `egress_intercept generation=1 switch=on`, then
      `generation=2` after the restart, with no `skipped` field.
    - Claude's login file and Codex's `auth.json` each held a 48-character
      `cwp1_` access placeholder with the placeholder refresh token.
      `GH_TOKEN` was the `codewire-managed` placeholder.
    - `codex exec "say ok"` answered `ok`, and `claude -p "say ok"` got the
      account's own usage-limit reply. A placeholder gets either answer only
      through the front door.
    - A scan of the guest's home, `/run`, `/tmp`, `/var/tmp` and `/etc`, which
      prints names and counts but no values, found no real JWT and no
      `sk-ant-` shape. Its one JWT-shaped string was the placeholder ID token.
    - A platform profile holding an Anthropic API key was not walked: it
      waits for #6266 (#6270). The walk is recorded on #6191.
  - Partly observed: the front door serving a request, on macOS 27.2.1,
    2026-11-16. The tree was a scratch merge, 245992e87: #4916 at 1eeee1872
    with the head that carries the placeholder seed and login (5820971c7),
    which #4916 does not yet have under it. The `cw` was built with
    `local-broker-synthetic-smoke`, whose credential broker answers the
    provider itself, and the profile held a made-up Anthropic API key:
    - The guest's `ANTHROPIC_AUTH_TOKEN` was a `cwp1_` placeholder, and
      `ANTHROPIC_BASE_URL` was unset.
    - A request to `api.anthropic.com/v1/messages/count_tokens` carrying the
      placeholder was served with the stored key (200,
      `{"input_tokens":42}`). The two headers that echo the key arrived
      redacted, and the key never reached the guest. The placeholder beside
      another credential was refused (400, `credential_conflict`).
    - After the first credential broker renewal, about 10 minutes in, the
      successor logged `front_door_pairing outcome=paired pairing=2`, and the
      request was served again.
    - With the front door killed, the request ended in 7 ms
      (`ECONNREFUSED`), and the VM kept running. After a stop and start the
      placeholder was the same, and the request was served.
  - Five VM boots on macOS 27.2.1, with a development build of #4916 rebased
    onto #5124 and #4914 (268f2709e), 2026-11-16. The runner holds the ends
    it sends until the front door answers. Each VM was bound to a profile
    holding a generated SSH key and created from the cached image:
    - All five came up. In each, the credential broker had
      `--boot-secrets-fd 4`, and the runner logged
      `front_door_pairing outcome=paired`.
    - In each, `curl --cacert` to `https://api.anthropic.com/v1/models` was
      answered by "Codewire environment egress CA" with status 403, three
      times.
    - Right after each `cw --local stop`, no front-door process ran.
    - On the first boot, the guest's first lookup of `api.anthropic.com` got
      no answer in 11 s, and every later lookup answered at once. A lookup
      goes through the egress broker, not the front door; the cause is not
      known.
    - `native_front_door`, confined, passed 5 of 5 runs of its whole suite.
      Before #4914 the same runs failed 3 of 3.
  - Five VM boots on macOS 27.2.1 at d246247f6 (#4916 with the boot secret
    at FD 4, on #4884's 07a35b9fc, plus #5036), 2026-11-16: three came up
    and were intercepted as above. Two failed at the front door's pairing:
    the runner logged `outcome=paired`, then `front_door_gone` in the same
    millisecond, then `guest_start_failed detail=guest_shutdown` at about
    50 s. That runner dropped the ends it sent as soon as it had sent them,
    and macOS can discard a socket in flight once its sender has closed it
    (the sender audit on #4916). #4914 is the fix.
  - The VM boot, on macOS 27.2.1 with a development build of #4916 at
    e75051ae5, 2026-11-16, with a VM bound to a profile holding a generated SSH
    key:
    - The supervisor logged `egress_intercept switch=on`. The front-door
      process ran under Seatbelt (`sandbox_check` = 1).
    - The guest's `NODE_EXTRA_CA_CERTS` named the boot's CA. Requests to
      `https://api.anthropic.com/v1/models` with that CA, from `curl --cacert`
      and from Node, were answered by "Codewire environment egress CA" with
      status 403. The profile held no Anthropic credential.
    - With the file removed, after a stop and start the log read
      `switch=off`, no front door ran, and the guest had no
      `NODE_EXTRA_CA_CERTS`.
    - The same build with no profile logged `skipped=no_credential_broker`
      and reached the provider directly.
  - The confined process alone, on macOS 27.2.1 with a development build of
    #4916, 2026-11-15: `native_front_door` passed. The real process ran
    under Seatbelt (`sandbox_check` = 1), reported its CA, and terminated
    TLS for a handed-over stream.

## 6. `mac-vm-refresh`: a sign-in due for refresh refreshes

Issues: #5537, #5539. The rule is in
[SECRETS-AND-CREDENTIALS.md](../dev/SECRETS-AND-CREDENTIALS.md), "Children".

- **Entry points:** a Claude, Codex or GitHub sign-in in a VM's credential
  profile; the guest's next request, or a host checkout's `git`, once the
  sign-in's access token is due for refresh.
- **States to exercise:** a due Claude or Codex sign-in, and a due GitHub
  login on a host checkout.
- **Driving it:** the broker's Seatbelt profile only reads the keychain, so
  the broker sends the refreshed bundle in Commit and the authority writes it
  to the keychain. A synthetic Claude sign-in from
  the featured smoke build (#5374) is due on its first use. Walk it with a
  throwaway `HOME` and keychain, as in [Before the walk](#before-the-walk).
- **Proof:**
  - The due Claude or Codex sign-in's request succeeds with the refreshed
    login, and a due GitHub login renews before `git` runs.
  - `brokers.log` shows no broker ending, and the credential is at material
    generation 2 with no refresh row left in the journal.
- **Gotchas:** before #5539 the broker's own keychain write failed inside its
  Seatbelt profile (`Operation not permitted`, #5537), so a Mac VM's sign-in
  worked only until its access token was due, about 8 hours for a Claude
  sign-in. Assert on the refresh's result, not the Sandbox log: that refusal
  logged no file-write denial. A real Claude sign-in's expiry is inside its
  sealed login, not the store's `expires_at_unix`, so a walk waits about 8
  hours from the sign-in and then makes a request every few minutes.
- **Observed:** macOS 27.2.1, `cw` and the guest runtime built from #5957's
  head 6636e3589f (interception on by default), 2026-11-23, in a scratch
  `HOME` with a throwaway keychain (#5539):
  - a real Claude sign-in by the owner at 12:52Z. In a VM on its profile,
    `cw --local info` read `placeholders only` and `claude -p` answered.
    At 20:20:47Z, `cw --local start` left it at generation 1. At 20:27:16Z,
    after a proxied request, it was at **generation 2** with no journal row
    and no broker ending. `/usage` in an interactive `claude` then showed the
    account's weekly usage, and Status showed `Login method: Claude Ultra
    account`. The account was at its weekly limit, so prompts answered with
    that limit, from the provider, with the refreshed token accepted.
  - a synthetic Claude sign-in from the featured smoke build of the same
    head, its code piped in: a proxied request took it from generation 1 to
    2 with no journal row and no broker ending (#4909).
  - not walked: a due Codex sign-in, and a GitHub login renewing before a
    host checkout's `git`.

  The first agent command after a start (#6123), 2026-11-25, on `cw` (the
  featured build) and a guest runtime from `main` at 3e020c3405. In each of
  three stop and start cycles (7.6, 8.1 and 8.0 s), the command run straight
  after `cw --local start` found Claude's and Codex's login files, and
  `claude -p` never said `Not logged in`.

## 7. `mac-vm-indexed-root`: a state root Spotlight may index is warned about

Issues: #5831, #5830.

- **Entry points:** `cw setup --local`, `cw create --local` and
  `cw --local start`.
- **States to exercise:** the default state root under `~/.codewire`; a
  visible one set with `CODEWIRE_NATIVE_STATE_ROOT`, such as
  `~/cw-visible/native-v1`; and one under a `.noindex` folder, such as
  `~/vms.noindex/native-v1`.
- **Driving it:** set the override in the walk's throwaway `HOME`, then run
  each entry point once with it and once without.
- **Proof:** with the visible root, each command prints one warning on
  stderr naming the root: Spotlight may index that folder, and its image
  importer reads the VM's disks there, so keep the state root in a folder
  whose name ends in `.noindex`, or in a dot folder such as the default
  `~/.codewire`. The command still completes, and with `--output json` its
  stdout is still only the JSON. With the default root and the `.noindex` root, no
  warning is printed. A dot folder or a `.noindex` folder anywhere in the
  path counts.
- **Gotchas:** the warning goes by the path alone; it does not ask
  Spotlight. `~/Library` is not a folder Spotlight skips. The rule was
  measured with `mdfind` on macOS 27.2.1
  ([SECRETS-AND-CREDENTIALS.md](../dev/SECRETS-AND-CREDENTIALS.md)); external
  volumes were not. It goes away once #5830 gives the disks an
  extension no importer claims.
- **Observed:**
  - macOS 27.2.1, a development `cw` at 84a45bb16 with no runtime installed,
    2026-11-22: `cw create --local --yes --output json` against four state
    roots. A visible root under a new folder in the home folder, and an older
    visible root, each printed the warning once on stderr, naming the root.
    The default root under the walk `HOME`'s `.codewire` and a root under
    `x.noindex` printed none. Each create then stopped on the scratch
    project's missing Git remote (`invalid repositories.source`), with
    nothing on stdout.
  - A create that completes, its JSON on stdout, and `cw setup --local` and
    `cw --local start` with a visible root: not yet observed.

## 8. `mac-vm-backup-excluded`: a local VM's disks stay out of Time Machine

Issues: #5900.

- **Entry points:** `cw create --local`, and `cw --local start` on a state
  root made before #5900.
- **States to exercise:** a new state root, and an existing one whose `vms/`
  carries no exclusion.
- **Driving it:** in the walk's throwaway `HOME`, create a VM; for the
  existing root, clear the exclusion with `tmutil removeexclusion` on `vms/`,
  then start a VM.
- **Proof:** `tmutil isexcluded` reports `[Excluded]` for the state root's
  `vms/` and for the VM's directory under it, after the create and after the
  start. Folders shared from the host into the VM are not excluded.
- **Gotchas:** the exclusion is the attribute `tmutil addexclusion` writes, so
  it moves with the folder and needs no Time Machine settings change. Roots
  under `/private/tmp` read `[Excluded]` before anything runs, because macOS
  already skips that folder, so walk with roots under the home folder.
- **Observed:**
  - macOS 27.2.1, a development `cw` at 84a45bb16, 2026-11-22. An older root
    was made by hand with `vms/` and one VM directory: `tmutil isexcluded`
    read `[Included]` for both. A `cw create --local` against it and against
    three new roots started each root's supervisor. Then `vms/` read
    `[Excluded]` for all four roots, and so did the older root's VM
    directory. The project folder stayed `[Included]`.
  - The same after a VM that completes its create, and after
    `cw --local start` of a VM made before #5900: not yet observed.

## 9. `mac-vm-image-disk`: one shared image disk per image (#4646, #6825)

The design is `private-docs: designs/2026-11-14-local-shared-image-disk.md`.
The Linux twin is `linux-vm-image-disk` in [local-vm-linux.md](local-vm-linux.md);
on the Mac the builder runs under the VZ helper (`cw __native-image-builder`).

- **Entry points:** `cw create --local`.
- **States to exercise:**
  - the first create from an image never used on this host, which builds the image disk;
  - a second create from the same image, which builds nothing;
  - a builder killed mid-build, after which the next create builds again;
  - an image disk removed by hand, and the error a start then gives;
  - a VM from before the change;
  - collection once nothing names the disk.
- **Driving it:** no command yet beyond `cw create --local`. Each step above
  is in the design's acceptance journey (section 10).
- **Proof:**
  - the first create names "Preparing the image" and the build while it runs;
  - the second create's time is recorded with no build;
  - a file written under `/usr` in A is absent in B;
  - S0's `guest_stages` and `vm_started` lines give the times.
- **Observed:**
  - macOS 27.2.1 (Apple M3 Max), a development build of #6825 with the
    released `v0.4.43` local runtime, 2026-11-30, in isolated `.noindex`
    scratch roots (#6825):
    - First create of the default workspace image built the shared image disk
      once (`image_disk_built elapsed_ms=61779–62593`, sealed mode `0400`,
      6.0 GB) and booted over `CWIMAGE1` (`start_vm` 6.2 s).
    - Subsequent creates from the cached default workspace image reused the
      shared disk (`image_disk_cached`) with no build in **7.99–8.19 s**
      (down from **71.1–71.4 s** on `cw v0.4.43`; `setup_header_ready` to
      `root_layers_ready` dropped from 57.9 s to 38–43 ms; per-VM disk
      footprint 681 MB).
    - Two concurrent VMs sharing the image disk verified `/usr` overlay
      isolation (`sudo touch /usr/share/cw-bench-isolation-probe` in VM 1
      absent in VM 2).
    - After removing all VMs, the image disk remained retained and the next
      create reused it in 9.3 s; `cw prune --local --yes` removed the
      unreferenced image disks cleanly.
    - Removing a stopped VM's image disk by hand caused `cw --local start` to
      fail closed with `start_image_disk` (exit 1, VM stayed `stopped`).
    - A CombinedRoot VM created with `cw v0.4.43` started and ran commands
      cleanly under the new `cw`.
    - Not yet observed: killing a builder mid-build and verifying retry.

## 10. `mac-vm-systemd`: default local VM boots systemd as workspace PID 1 (#6880)

The contract is [../dev/SYSTEMD-WORKSPACE.md](../dev/SYSTEMD-WORKSPACE.md)
("On local VMs"). The Linux twin is `linux-vm-systemd` in
[local-vm-linux.md](local-vm-linux.md).

- **Entry points:** `cw create --local`, `cw --local run`, `cw --local shell`, `cw --local stop`, `cw --local start` on an Apple silicon Mac.
- **States to exercise:**
  - a default `cw create --local` (using `codewire_workspace_image::PUBLIC_IMAGE`) boots `/sbin/init` (`systemd`) as workspace container PID 1;
  - `systemctl is-system-running` and `systemctl --user is-system-running` both report `running` immediately on the first session without manual `XDG_RUNTIME_DIR` setup;
  - `codewire-daemon.service`, `docker.service`, and `systemd-machine-id-commit.service` are masked, while credential forwarding keeps working;
  - `cw --local stop` shuts systemd down cleanly within its bounded grace and `cw --local start` brings systemd back up;
  - an explicit custom non-systemd `--image` override (e.g. `alpine:3.20`) still boots cleanly in `image` mode without systemd.
- **Driving it:**
  1. `cw create --local --name mac-systemd --path-mode empty --yes`
  2. `cw run --in mac-systemd --no-tty -- sh -c 'ps -p 1 -o comm=; systemctl is-system-running; systemctl --user is-system-running; systemctl is-enabled codewire-daemon.service || true'`
  3. `cw --local stop mac-systemd && cw --local start mac-systemd`
  4. `cw run --in mac-systemd --no-tty -- systemctl --user is-system-running`
  5. `cw create --local --name mac-custom --image alpine:3.20 --no-docker --path-mode empty --yes && cw run --in mac-custom --no-tty -- echo custom-ok`
  6. `cw --local rm --yes <mac-systemd-id> && cw --local rm --yes <mac-custom-id>`
- **Proof:**
  - `ps -p 1 -o comm=` prints `systemd`;
  - `systemctl is-system-running` and `systemctl --user is-system-running` both succeed on first boot and after `stop`/`start`;
  - `codewire-daemon.service` reports `masked`;
  - the custom `--image` VM creates and prints `custom-ok`.
- **Observed:**
  - macOS 27.2.1 `arm64` (Apple silicon, Virtualization.framework), 2026-12-12, in an isolated scratch `HOME` (`local_credential_store = "file"`) with released `cw v0.4.80` (`212e0a8e0bdab0f4e0002f18f0cde89dd1ba829d`, signed macOS local VM runtime `7ef6661af8d5`, using the unified `ghcr.io/codewiresh/workspace` digest pinned at `212e0a8e0b`):
    - **Default systemd VM (`mac-systemd`, ID `c961f7fa-0e03-447b-9721-68f63f5627c5`, bound to local profile `up` with SSH + intercepted HTTP credentials):** `cw create --local --name mac-systemd --profile local:up --path-mode empty --yes` succeeded in 276 s (`4m 28s` cold image pull and shared image disk build; VM start 3.7 s; workspace boot 1.6 s). First-boot `cw run --in mac-systemd --no-tty` observed `ps -p 1 -o comm=` = `systemd`, `uid=1000(codewire) gid=1000(codewire) groups=1000(codewire),1001(docker)`, `XDG_RUNTIME_DIR=/run/user/1000`, `/run/user/1000/bus` present, `stat -fc %T /sys/fs/cgroup` = `cgroup2fs`, `systemctl is-system-running` = `running` (0 failed units), `systemctl --user is-system-running` = `running` (0 failed units), `systemd-run --user --pipe --wait echo user-unit-ok` succeeded (`user-unit-ok`, exit 0, 2 ms), `codewire-daemon.service` = `masked`, `docker.service` = `masked-runtime`, `systemd-machine-id-commit.service` = `masked-runtime`, guest-managed Docker answered `29.9.2`, `ssh-add -l` listed the selected ED25519 key through the forwarded SSH agent alongside active HTTP placeholders, and `sudo -n systemctl is-system-running` = `running` with `CapBnd=00000100a92c35ff` (`CAP_SYS_ADMIN` bit 21 cleared).
    - **Stop and restart:** `cw --local stop mac-systemd` stopped cleanly in 3.8 s (`state=stopped`); `cw --local start mac-systemd` restarted in 5 s (VM start 2.3 s, workspace boot 1.4 s, `state=running`), with `ps -p 1 -o comm=` = `systemd`, `XDG_RUNTIME_DIR=/run/user/1000`, `systemctl is-system-running` = `running`, `systemctl --user is-system-running` = `running`, `codewire-daemon.service` = `masked`, and `ssh-add -l` continuing to answer.
    - **Custom non-systemd `--image` override (`alpine:3.20`):** without `--no-docker`, create failed closed at VM start with `create_guest_docker_tooling_missing` (exit 1, no environment kept); with `--no-docker`, `mac-custom` (ID `1fffc277-ba1d-4bbf-aa93-1657ca5950ed`) created in 7 s (workspace boot 677 ms), printed `custom-ok`, ran `/proc/1/comm` = `init` (ordinary `image` mode, not `systemd`), and left `XDG_RUNTIME_DIR` unset.
    - **Exact-ID cleanup:** `cw --local rm --yes c961f7fa-0e03-447b-9721-68f63f5627c5` (3.9 s) and `cw --local rm --yes 1fffc277-ba1d-4bbf-aa93-1657ca5950ed` (2.7 s) removed both VMs; `cw --local ls --output json` returned `[]`, and the isolated scratch authority, supervisor, sockets, and directories were removed cleanly.

## 11. `mac-vm-setup-logs`: failed `install_command` / startup script tail and `cw logs --setup`

Issues: #5475.

- **Entry points:** `cw create --local`, `cw start --local`, `cw logs ENV --setup` on Apple silicon macOS.
- **States to exercise:**
  - a local VM create whose `install_command` fails with a known exit code and distinct stdout/stderr lines;
  - verifying `cw create --local` prints the exit status, the last lines of the failed command's output (sanitized for terminal control characters), and hints `cw logs ENV --setup`;
  - reading the stored `0600` setup log afterwards with `cw logs ENV --setup` (and `cw --local logs ENV --setup`) even after failed-create rollback;
  - verifying `runner-*.log` / `supervisor.log` still contain only closed codes and identifiers (no guest output).
- **Driving it:** run `cw create --local --name <name> --path-mode empty --yes --install 'echo marker; exit 42'` in an isolated `.noindex` root, then `cw logs <name> --setup`.
- **Proof:**
  - failed `cw create` prints exit status `42`, the `marker` line, and `cw logs <name> --setup`;
  - `cw logs <name> --setup` returns exit status `42` and the `marker` line;
  - setup log file is mode `0600` inside a mode `0700` `setup-logs/` directory and never appears in `logs/runner-*.log` or `logs/supervisor.log`.
- **Observed:**
  - macOS 27.2.1 `arm64` (Apple silicon, Virtualization.framework), 2026-12-16, in an isolated scratch `.noindex` `HOME` with released `cw v0.4.85` (`9176f6c5fc`, signed macOS local VM runtime `1d205af55d91`) and `alpine:3.20` (`--no-docker`):
    - **Failing `install_command` (`mac-fail-5475`, emitting `\033[31mcompiling-step\033[0m`, unterminated `\033]0;unterminated-osc\n`, unterminated `\033[31\n`, `stdout-marker-5475`, and `stderr-marker-5475`, exit `42`):** `cw create --local` exited `1` with `✗ Couldn't create mac-fail-5475 at "Starting the VM": setup install_command exited with status 42`, sanitized `last lines of setup output:` preserving `compiling-step`, `stdout-marker-5475`, and `stderr-marker-5475` without swallowing lines after unterminated escapes, and `→ cw logs mac-fail-5475 --setup` on its own line.
    - **`cw logs --setup` and plain-output modes:** `cw logs mac-fail-5475 --setup`, `NO_COLOR=1 cw --local logs mac-fail-5475 --setup`, and `TERM=dumb cw logs mac-fail-5475 --setup` all exited `0` with `# local VM mac-fail-5475 · install_command exited with status 42`, the sanitized lines, and `0` ESC (`0x1b`) bytes.
    - **File permissions and host-log boundaries:** `engine/setup-logs` mode `0700`, `failed-create-mac-fail-5475.log` mode `0600` (`120` B); `logs/supervisor.log` and `logs/runner-*.log` contained only closed codes (`runner_error=guest_start_failed error_code=create_failed`) and zero guest output.
    - **> 64 KiB truncation (`mac-big-5475`, 3000 filler lines + `FINAL_TAIL_MARKER_5475`, exit `7`):** failed `cw create --local` exited `1` with exit status `7`, `last lines of setup output (truncated to last 64 KiB):` (last 20 lines ending with `FINAL_TAIL_MARKER_5475`), and `→ cw logs mac-big-5475 --setup`; `failed-create-mac-big-5475.log` was mode `0600` and capped at `65568` B (32 B header + 64 KiB payload); `cw logs mac-big-5475 --setup` printed `(last 64 KiB; earlier output truncated)` ending in `FINAL_TAIL_MARKER_5475`; `logs/` had zero matches for any setup output.
    - **Lifecycle replacement, unrelated-error guard, `stop`/`start` preservation, and exact-ID cleanup (`mac-fail-5475`, ID `0f531ff3-5e2f-460c-b592-4ee61b61b36f`):** subsequent succeeding create with `--install 'echo "ok-install-marker-5475"'` removed `failed-create-mac-fail-5475.log`, persisted `env-0f531ff3-5e2f-460c-b592-4ee61b61b36f.log` (`55` B, mode `0600`, exit `0`), reported `already exists` cleanly on a duplicate create without leaking stale setup logs, preserved `cw logs mac-fail-5475 --setup` across `cw --local stop` and `cw --local start`, and `cw --local rm --yes 0f531ff3-5e2f-460c-b592-4ee61b61b36f` removed both the VM and its `env-*.log` (`cw --local ls --output json` returned `[]`); the isolated scratch supervisor and `.noindex` root were removed cleanly.

## 12. `mac-vm-mount-hint`: local create review hints `--path-mode mount` when cloning the current checkout

Issues: #5477.

- **Entry points:** `cw create --local`, `cw create --help` on Apple silicon macOS.
- **States to exercise:**
  - standing in a Git checkout whose `codewire.yaml` lists that repository in `repositories:` and running `cw create --local` without `--path-mode`: the create review says in one line that the directory is already a checkout of a repository being cloned and names `--path-mode mount`;
  - passing `--path-mode clone` explicitly omits the hint;
  - running `cw create --help` names both local modes (`--path-mode mount` and `--path-mode clone`) in one sentence.
- **Driving it:**
  1. In an isolated `.noindex` root, initialize a Git checkout with an `origin` remote and a `codewire.yaml` listing that repository under `repositories:`.
  2. Run `cw create --local` (interactive review, cancelling before create, and direct create with `--yes` / piped stderr) and inspect the review output.
  3. Run `cw create --help` and inspect the local placement description.
- **Proof:**
  - the create review prints the one-line notice naming the directory and `--path-mode mount` when cloning a repository that the current directory is already a checkout of;
  - `cw create --help` names both `--path-mode mount` and `--path-mode clone` in one sentence for local VMs.
- **Observed:** not yet observed.
