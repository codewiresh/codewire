# Sandbox API authentication (`cw` inside a Sandbox)

A hosted `standard` Sandbox lets `cw` (and official SDKs) authenticate to the
Codewire control plane over `/codewire/run/cw-api.sock` without placing any user
credential or bearer token inside the untrusted guest VM (#6978). The contract is
in [dev/SANDBOX-API-AUTH.md](../dev/SANDBOX-API-AUTH.md). The format is in
[README.md](README.md).

## Where it stands

Updated 2026-12-18. All 5 Phase 1 journeys observed working on local Kind
(`standard` Cloud Hypervisor microVM Sandboxes, kernel `6.18.48-codewire4`,
`CODEWIRE_SANDBOX_API_AUTH_ENABLED=true`, commit `2f56d1935e` + SQL/pod-binding
follow-up), on Dev (`https://codewire-dev.sh`, delivered source `a2288682258a`,
`codewire/deploy#490`, `infra#3247`, `standard` Cloud Hypervisor microVM
Sandboxes, kernel `6.18.48-codewire4`, guest `cw v0.0.0-main.c0004d1884af`), and
on Production (`https://codewire.sh`, `v0.4.59`, source `551ffbdcce`,
`codewire/deploy#493`, `infra#3248`, `standard` Cloud Hypervisor microVM
Sandboxes, kernel `6.18.48-codewire4`, guest `cw v0.0.0-main.364623533c94`).
All 5 Phase 2 (`sandbox:spawn`, `#7192`) journeys observed working on Dev
(`https://codewire-dev.sh`, initially on source `a5ebe02bfc0a`, then re-walked
on delivered source `130146920463` with guest `cw v0.0.0-main.65d1227a7db8`
after `#7799`, exercising bare `cw create`, `cw ls`, `cw info`, `cw exec`,
`cw stop`, and `cw rm` over `/codewire/run/cw-api.sock` with zero credentials
in the guest).

| ID | Slice | Kind | Dev | Production |
| --- | --- | --- | --- | --- |
| `sandbox-api-self-read` | #6978 | observed 2026-12-03 | observed 2026-12-05 | observed 2026-12-06 |
| `sandbox-api-no-token-in-guest` | #6978 | observed 2026-12-03 | observed 2026-12-05 | observed 2026-12-06 |
| `sandbox-api-locked-egress` | #6978 | observed 2026-12-03 | observed 2026-12-05 | observed 2026-12-06 |
| `sandbox-api-fail-closed` | #6978 | observed 2026-12-03 | observed 2026-12-05 | observed 2026-12-06 |
| `sandbox-api-stop-revokes` | #6978 | observed 2026-12-03 | observed 2026-12-05 | observed 2026-12-06 |
| `sandbox-api-local-vm-self-read` | #7193 | n/a (host local VM) | n/a | not yet observed |
| `sandbox-api-local-vm-fail-closed` | #7193 | n/a (host local VM) | n/a | not yet observed |
| `sandbox-spawn-opt-in-and-descendant-lifecycle` | #7192 | not yet observed | observed 2026-12-18 (ergonomic CLI `#7799`) | not yet observed |
| `sandbox-spawn-depth-and-count-bounds` | #7192 | not yet observed | observed 2026-12-18 | not yet observed |
| `sandbox-spawn-egress-monotonicity` | #7192 | not yet observed | observed 2026-12-18 | not yet observed |
| `sandbox-spawn-descendant-isolation` | #7192 | not yet observed | observed 2026-12-18 | not yet observed |
| `sandbox-spawn-parent-cleanup` | #7192 | not yet observed | observed 2026-12-18 | not yet observed |
| `sandbox-api-self-vm-agent-sessions` | self-VM sessions | not yet observed | not yet observed | not yet observed |
| `sandbox-api-local-vm-self-sessions` | self-VM sessions | n/a (host local VM) | n/a | not yet observed |

## Before the walk

- The target cluster runs `CODEWIRE_SANDBOX_API_AUTH_ENABLED=true` and creates
  hosted Sandboxes on the `standard` runtime profile.
- Create two running `standard` Sandboxes in the same organization: `A` (default
  `open` egress) and `B` (a sibling Sandbox used to verify cross-sandbox refusal),
  plus a third `standard` Sandbox `C` with the `locked` egress policy.

## 1. `sandbox-api-self-read`: `cw whoami`, `cw info`, and `cw ports` work inside `A` with no login

- **Entry points:** `cw whoami`, `cw whoami --output json`, `cw info`,
  `cw info --output json`, `cw ports` inside `A`.
- **States to exercise:** No `CODEWIRE_API_KEY`, no `~/.config/cw/credentials.json`
  inside `A`; both text and `--output json` output.
- **Driving it:**
  1. Inside `A`: run `cw whoami` and `cw whoami --output json`.
  2. Inside `A`: run `cw info` (no `ENV` argument) and `cw info "$A_ID"`.
  3. Inside `A`: run `cw ports "$A_ID"`.
- **Proof:** `cw whoami` reports `A`'s environment ID, name, organization ID,
  server URL, and `self-read` capability (exit `0`). `cw info` prints `A`'s live
  state (`running`), runtime, and egress status (exit `0`). `cw ports` exits `0`.
- **Gotchas:** Ensure `~/.config/cw` is absent inside `A` so saved host logins
  cannot mask the UDS path.
- **Observed:** Kind 2026-12-03 (`standard` Sandbox `cw-auth-a`, no `~/.config/cw`
  or `CODEWIRE_API_KEY`): `cw whoami`, `cw whoami --output json`, `cw info`
  (omitted `ENV`), `cw info "$A_ID"`, and `cw ports "$A_ID"` all exited `0` and
  reported `A`'s live identity (`self-read` over `/codewire/run/cw-api.sock`),
  `State: running`, `Isolation: standard`, and `Egress: enforced`. Dev
  2026-12-05 (`https://codewire-dev.sh`, source `a2288682258a`, `standard`
  Sandbox `cw-6978-dev-211456-a`, no `~/.config/cw` or `CODEWIRE_API_KEY`):
  `cw whoami`, `cw whoami --output json`, `cw info` (omitted `ENV`),
  `cw info "$A_ID"`, `cw info "$A_ID" --output json`, and `cw ports "$A_ID"` all
  exited `0`, reporting `Capabilities: self-read`,
  `Auth: /codewire/run/cw-api.sock (host pod-runtime)`, `State: running`,
  `Isolation: standard`, `NetworkPolicy: open (default) · enforced`, and
  `No ports registered.`. Prod 2026-12-06 (`https://codewire.sh`, `v0.4.59`,
  source `551ffbdcce`, `standard` Sandbox `cw-6978-prod-074845-a`, no
  `~/.config/cw` or `CODEWIRE_API_KEY`): `cw whoami`, `cw whoami --output json`,
  `cw info` (omitted `ENV`), `cw info "$A_ID"`, `cw info "$A_ID" --output json`,
  and `cw ports "$A_ID"` all exited `0`, reporting `Capabilities: self-read`,
  `Server: https://codewire.sh`, `Auth: /codewire/run/cw-api.sock (host pod-runtime)`,
  `State: running`, `Isolation: standard`, `Egress: enforced`, and
  `No ports registered.`.

## 2. `sandbox-api-no-token-in-guest`: no bearer token exists inside the guest VM and SSH refuses socket forwarding

- **Entry points:** guest filesystem/env inspection inside `A`, `stat`, and SSH
  `-L` Unix-socket forward test.
- **States to exercise:** Running `standard` Sandbox `A`.
- **Driving it:**
  1. Inside `A`: `stat -c '%a %u' /codewire/run/cw-api.sock` shows `600 1000`.
  2. Inside `A`: `env | grep -i cwsb_` and searching `/codewire/run` / `/tmp` /
     `/home/codewire` finds zero `cwsb_` tokens.
  3. Attempt to forward `/codewire/run/cw-api.sock` over SSH (`-L`).
- **Proof:** Zero `cwsb_` material anywhere in guest env/filesystem; SSH rejects
  forwarding `/codewire/run/cw-api.sock` as a platform socket.
- **Gotchas:** Do not confuse the Pod's projected K8s SA token used by existing
  `cw __hosted-daemon` features with `cwsb_` — `cwsb_` must never exist inside
  the guest VM.
- **Observed:** Kind 2026-12-03 (`standard` Sandbox `cw-auth-a`):
  `stat -c '%a %u' /codewire/run/cw-api.sock` printed `600 1000`; `env` and
  recursive search of `/codewire/run`, `/tmp`, `/home/codewire`, `/run` found
  `0` `cwsb_` matches; OpenSSH `-L <local>:/codewire/run/cw-api.sock` via
  `cw --cloud shell --stdio` failed with
  `administratively prohibited: "/codewire/run/cw-api.sock" is in /codewire, the platform's own directory; forwarding cannot reach it`.
  Dev 2026-12-05 (`standard` Sandbox `cw-6978-dev-211456-a`): `stat -c '%a %u'`
  printed `600 1000`; `env` and recursive search of `/codewire/run`, `/tmp`,
  `/home/codewire`, `/run` returned `0` `cwsb_` matches; OpenSSH `-L` via
  `cw --cloud shell --stdio` failed on dial (`rc=56`) with the same
  `administratively prohibited: "/codewire/run/cw-api.sock" is in /codewire, the platform's own directory; forwarding cannot reach it`
  refusal. Prod 2026-12-06 (`standard` Sandbox `cw-6978-prod-074845-a`):
  `stat -c '%a %u'` printed `600 1000`; `env` and recursive search of
  `/codewire/run`, `/tmp`, `/home/codewire`, `/run` returned `0` `cwsb_`
  matches; OpenSSH `-L` via `cw --cloud shell --stdio` failed on dial (`rc=56`)
  with the same
  `administratively prohibited: "/codewire/run/cw-api.sock" is in /codewire, the platform's own directory; forwarding cannot reach it`
  refusal.

## 3. `sandbox-api-locked-egress`: in-sandbox `cw` keeps working under `locked` egress

- **Entry points:** `cw whoami` and `cw info` inside `locked` Sandbox `C`, plus
  an outbound internet check (`curl https://example.com`) and a disallowed proxy
  path check on `/codewire/run/cw-api.sock`.
- **States to exercise:** `standard` Sandbox `C` with `locked` egress policy.
- **Driving it:**
  1. Inside `C`: verify `curl -sS https://example.com` fails (egress locked).
  2. Inside `C`: run `cw whoami` and `cw info` — both succeed (exit `0`).
  3. Inside `C`: send `GET /` and `POST /codewire.admin.v1.AdminService/GetOverview`
     directly over `/codewire/run/cw-api.sock` with `curl --unix-socket`.
- **Proof:** `cw whoami` and `cw info` succeed under `locked`; direct non-v1
  paths on `/codewire/run/cw-api.sock` are rejected with HTTP `403` by
  `pod-runtime`.
- **Gotchas:** Verify `cw info` reports `Egress: enforced` and `locked`.
- **Observed:** Kind 2026-12-03 (`standard` Sandbox `cw-auth-c-locked`,
  `--policy locked`): `curl -fsS --max-time 8 https://example.com` failed
  (exit `6`); `cw whoami` and `cw info` exited `0` reporting
  `NetworkPolicy: locked · enforced` and `Egress: enforced`; direct
  `GET /` and `POST /codewire.admin.v1.AdminService/GetOverview` over
  `/codewire/run/cw-api.sock` both returned HTTP `403`
  (`{"code":"permission_denied","message":"path not allowed on sandbox API socket"}`).
  Dev 2026-12-05 (`standard` Sandbox `cw-6978-dev-211456-c`, `--policy locked`):
  `curl -fsS --max-time 8 https://example.com` failed (`rc=6`); `cw whoami` and
  `cw info` exited `0` reporting `NetworkPolicy: locked · enforced` and
  `Egress: enforced`; direct `GET /` and
  `POST /codewire.admin.v1.AdminService/GetOverview` over
  `/codewire/run/cw-api.sock` both returned HTTP `403`
  (`{"code":"permission_denied","message":"path not allowed on sandbox API socket"}`).
  Prod 2026-12-06 (`standard` Sandbox `cw-6978-prod-074845-c`, `--policy locked`):
  `curl -fsS --max-time 8 https://example.com` failed (`rc=6`); `cw whoami` and
  `cw info` exited `0` reporting `NetworkPolicy: locked · enforced` and
  `Egress: enforced`; direct `GET /` and
  `POST /codewire.admin.v1.AdminService/GetOverview` over
  `/codewire/run/cw-api.sock` both returned HTTP `403`
  (`{"code":"permission_denied","message":"path not allowed on sandbox API socket"}`).

## 4. `sandbox-api-fail-closed`: sibling sandboxes, org listing, API keys, and admin RPCs are refused

- **Entry points:** `cw info B`, `cw ls`, `cw api-keys create`, and direct
  header-smuggling checks over `/codewire/run/cw-api.sock` inside `A`.
- **States to exercise:** Every non-self or privileged operation from inside `A`.
- **Driving it:**
  1. Inside `A`: `cw info "$B_ID"` fails with permission denied (non-zero exit).
  2. Inside `A`: `cw ls` fails with permission denied (non-zero exit).
  3. Inside `A`: `cw api-keys create --name bad` fails with permission denied.
  4. Inside `A`: send a forged `Authorization: Bearer fake` header over
     `/codewire/run/cw-api.sock` to `GetEnvironment(B)` — `pod-runtime` strips it
     and still refuses `B`.
- **Proof:** Non-zero exit and `permission_denied` error on every non-self or
  privileged RPC; `B`'s metadata is never returned.
- **Gotchas:** Pass `B`'s ID directly so `cw` does not fail earlier on `ListEnvironments`.
- **Observed:** Kind 2026-12-03 (`standard` Sandboxes `cw-auth-a` and sibling
  `cw-auth-b`): inside `A`, `cw info "$B_ID"` exited `1` (`A sandbox token can only inspect its own sandbox`);
  `cw --cloud ls` and `cw api-keys create bad` exited `1` refusing
  `/codewire.v1.OrganizationService/ListOrganizations`; direct
  `POST /codewire.v1.ApiKeyService/CreateApiKey` over `/codewire/run/cw-api.sock`
  returned HTTP `403` (`SANDBOX_PERMISSION_DENIED`); forged
  `Authorization: Bearer <valid OIDC token>` + `X-Codewire-User` targeting
  `{"environmentId":"$B_ID"}` over `/codewire/run/cw-api.sock` was stripped by
  `pod-runtime` and returned HTTP `403` (`SANDBOX_PERMISSION_DENIED`). Dev
  2026-12-05 (`standard` Sandboxes `cw-6978-dev-211456-a` and sibling
  `cw-6978-dev-211456-b`): inside `A`, `cw info "$B_ID"` exited `1`
  (`A sandbox token can only inspect its own sandbox`); forged
  `Authorization: Bearer fake-attacker-token` on `GetEnvironment(B)` returned
  HTTP `403` (`SANDBOX_PERMISSION_DENIED`), while the same forged header on
  `GetEnvironment(A)` was stripped by `pod-runtime` and returned HTTP `200`;
  `cw --cloud ls`, `cw api-keys create bad`, direct
  `POST /codewire.v1.ApiKeyService/CreateApiKey`, and direct
  `POST /codewire.v1.EnvironmentService/ListEnvironments` were stopped even
  earlier at the in-cluster `codewire-sandbox` Envoy Gateway with HTTP `404`
  (exact 3-path allowlist, `infra#3247`). Prod 2026-12-06 (`standard` Sandboxes
  `cw-6978-prod-074845-a` and sibling `cw-6978-prod-074845-b`): inside `A`,
  `cw info "$B_ID"` exited `1` (`A sandbox token can only inspect its own sandbox`);
  forged `Authorization: Bearer fake-attacker-token` on `GetEnvironment(B)`
  returned HTTP `403` (`SANDBOX_PERMISSION_DENIED`), while the same forged
  header on `GetEnvironment(A)` was stripped by `pod-runtime` and returned HTTP
  `200`; `cw --cloud ls`, `cw api-keys create bad`, direct
  `POST /codewire.v1.ApiKeyService/CreateApiKey`, and direct
  `POST /codewire.v1.EnvironmentService/ListEnvironments` were stopped at the
  in-cluster `codewire-sandbox` Envoy Gateway with HTTP `404` (`infra#3248`).

## 5. `sandbox-api-stop-revokes`: stopping or disabling the Sandbox revokes access immediately

- **Entry points:** `cw stop A` from the host, plus control-plane token check
  and `CODEWIRE_SANDBOX_API_AUTH_ENABLED=false` kill switch.
- **States to exercise:** Live token before stop vs. immediately after stop.
- **Driving it:**
  1. Observe `cw whoami` succeeding inside `A`.
  2. Stop `A` from the host (`cw stop A`).
  3. Verify a token minted for `A`'s previous `operation_generation` is
     immediately rejected (`401`/`403`) on `GetEnvironment(A)` even before its
     5-minute `exp`.
  4. Start `A` again; `cw whoami` inside `A` succeeds on the new generation.
- **Proof:** Previous generation's token is rejected immediately after stop/start;
  restarted `A` authenticates cleanly with a fresh token.
- **Gotchas:** Test within the 5-minute TTL window so revocation is proven
  rather than natural expiry.
- **Observed:** Kind 2026-12-03 (`standard` Sandbox `cw-auth-a`): a `cwsb_`
  token bound to active Pod UID `81e135a6-c958-4b83-8a70-315a1981a3a2` returned
  HTTP `200` on `GetEnvironment(A)` before stop, immediately returned HTTP `401`
  while stopped, and continued returning HTTP `401` after `cw --cloud start`
  brought `A` back up on a new Pod UID (`d458cd63-6e0b-4f46-9078-c6dcc2ec6a82`)
  well within the 5-minute TTL; `cw whoami` and `cw info` inside restarted `A`
  exited `0` on the fresh Pod binding. Flipping
  `CODEWIRE_SANDBOX_API_AUTH_ENABLED=false` immediately failed guest `cw whoami`
  with `in-sandbox API authentication is not enabled for this sandbox`, and
  restoring `true` recovered on the next call. Dev 2026-12-05 (`standard`
  Sandbox `cw-6978-dev-211456-a`): `cw --cloud stop` and `cw --cloud start`
  rotated the active workspace Pod UID from
  `ba59ae69-e38a-4099-9e81-318edcaccbde` to
  `f5fed267-baf3-4369-ae89-4b4c17afef28`; inside restarted `A`, `cw whoami` and
  `cw info` exited `0` on the fresh Pod binding while `cw info "$B_ID"` still
  exited `1` (`A sandbox token can only inspect its own sandbox`). Prod
  2026-12-06 (`standard` Sandbox `cw-6978-prod-074845-a`): `cw --cloud stop` and
  `cw --cloud start` rotated the active workspace Pod UID from
  `b211d1ab-e777-455f-b786-5c0479e35494` to
  `abb7caea-033f-4f4f-b364-31b487eb1415`; inside restarted `A`, `cw whoami` and
  `cw info` exited `0` on the fresh Pod binding while `cw info "$B_ID"` still
  exited `1` (`A sandbox token can only inspect its own sandbox`).

## 6. `sandbox-api-local-vm-self-read`: `cw whoami`, `cw info`, and `cw ports` work inside a local VM with zero login

- **Entry points:** `cw whoami`, `cw whoami --output json`, `cw info`,
  `cw info --output json`, `cw ports`, and `cw ports --output json` inside a
  running local VM `L1` (`cw new --local`) with no cloud login and no
  `CODEWIRE_API_KEY`.
- **States to exercise:** Running local Linux Cloud Hypervisor VM with a
  published host port (e.g. `--port 8080`), no `~/.config/cw/credentials.json`
  and no `CODEWIRE_API_KEY` inside the guest; `stat` and SSH `-L` check on
  `/codewire/run/cw-api.sock`.
- **Driving it:**
  1. Inside `L1`: `stat -c '%a %u' /codewire/run/cw-api.sock` shows `600 1000`
     (workspace UID), and `env` / `/codewire/run` hold zero credentials or
     bearer tokens.
  2. Inside `L1`: run `cw whoami` and `cw whoami --output json`.
  3. Inside `L1`: run `cw info` (omitted `ENV`) and `cw info "$L1_ID"`.
  4. Inside `L1`: run `cw ports` (omitted `ENV`) and `cw ports "$L1_ID"`.
  5. From the host: attempt SSH `-L` Unix-socket forwarding to
     `/codewire/run/cw-api.sock`.
- **Proof:** `cw whoami` exits `0` reporting `L1`'s UUID, name, `org_id: local`,
  `server_url: local://supervisor`, `Capabilities: self-read`, and
  `Auth: /codewire/run/cw-api.sock (host supervisor)`. `cw info` exits `0`
  reporting `State: running` and `L1`'s live metadata. `cw ports` exits `0`
  listing `L1`'s published host port. SSH `-L` refuses forwarding
  `/codewire/run/cw-api.sock` as a platform directory path.
- **Gotchas:** Ensure `~/.config/cw` is absent inside `L1` and the host has no
  cloud login required (works completely offline).
- **Observed:** Not yet observed.

## 7. `sandbox-api-local-vm-fail-closed`: local VM socket refuses sibling VMs, privileged RPCs, forged headers, and stops cleanly

- **Entry points:** `cw info "$L2_ID"`, `cw ls`, `cw api-keys create`, direct
  `curl --unix-socket /codewire/run/cw-api.sock` probes inside `L1`, and
  `cw stop L1` from the host.
- **States to exercise:** Two running local VMs (`L1`, `L2`); non-self targets,
  non-allowlisted paths (`/`, `/oauth/token`, `/codewire.admin.v1.*`,
  `/codewire.local.v1.*`, `/codewire.v1.ApiKeyService/CreateApiKey`), forged
  `Authorization` / `Cookie` / `X-Codewire-*` headers, and host-side socket
  cleanup after `cw stop L1`.
- **Driving it:**
  1. Inside `L1`: `cw info "$L2_ID"` exits non-zero (`a sandbox token can only
     inspect its own sandbox`).
  2. Inside `L1`: `cw ls` and `cw api-keys create --name bad` exit non-zero
     with permission denied.
  3. Inside `L1`: `curl --unix-socket /codewire/run/cw-api.sock` to `GET /`,
     `POST /codewire.admin.v1.AdminService/GetOverview`,
     `POST /codewire.local.v1.LocalSupervisorService/ListEnvironments`, and
     `POST /codewire.v1.EnvironmentService/GetEnvironment` with forged
     `Authorization` / `Cookie` headers targeting `L2` all return HTTP `403`
     (`permission_denied`).
  4. From the host: `cw stop L1` removes `<vsock_socket>_7785` on the host.
- **Proof:** Every non-self or non-allowlisted call fails closed with `403
  permission_denied`, `L2`'s metadata is never exposed, and stopping `L1` tears
  down its host-side vsock listener socket.
- **Gotchas:** Pass `L2`'s UUID directly to `cw info` to hit `GetEnvironment`
  rather than `ListEnvironments`.
- **Observed:** Not yet observed.

## 8. `sandbox-spawn-opt-in-and-descendant-lifecycle`: opt-in parent spawns, inspects, execs, edits files, stops, and deletes a child (#7192)

- **Entry points:** `cw --cloud create --allow-spawn` from host; `cw whoami`,
  `cw create`, `cw ls`, `cw info`, `cw exec`, `cw stop`, `cw rm` inside parent `P`.
- **States to exercise:** Default sandbox (no `--allow-spawn`) vs opt-in parent `P`.
- **Driving it:**
  1. Inside default sandbox `A`, run `cw create --name denied` and confirm `403 sandbox_permission_denied`.
  2. From host, create `P` with `cw --cloud create --name parent --allow-spawn --spawn-max-depth 1 --spawn-max-children 2`.
  3. Inside `P` (no login, no `CODEWIRE_API_KEY`): `cw whoami` shows `self-read, sandbox:spawn`.
  4. Inside `P`: `cw create --name child-1`, `cw ls` (shows only `child-1`), `cw info child-1`, `cw exec child-1 -- echo hi`, `cw stop child-1`, `cw rm child-1`.
- **Proof:** Default sandbox cannot spawn; opt-in parent completes full descendant lifecycle over `/codewire/run/cw-api.sock` with zero credentials in guest.
- **Observed:** Dev 2026-12-13 (`https://codewire-dev.sh`, delivered source `a5ebe02bfc0a`, Dev smoke identity, guest `cw v0.0.0-main.ea44b6951fc1`, no `~/.config/cw` or `CODEWIRE_API_KEY`): default sandbox `A` (`sp7192-125641-a`) reported `Capabilities: self-read` and `cw create --no-profile` failed with `this sandbox lacks the sandbox:spawn capability for /codewire.v1.EnvironmentService/CreateEnvironment`. Opt-in parent `P` (`sp7192-125641-p`, `--allow-spawn --spawn-max-depth 1 --spawn-max-children 2`) reported `Capabilities: self-read, sandbox:spawn`, created `sp7192-125641-c1` via `cw create --no-profile --no-wait` (recording `parentEnvironmentId`, `rootEnvironmentId`, `spawnDepth: 1`, `spawnMaxDepth: 1`, `spawnMaxChildren: 2`), listed only `c1` via `EnvironmentService/ListEnvironments` over `/codewire/run/cw-api.sock`, inspected it with `cw info`, ran commands via `ExecService/Exec` and wrote/read `/workspace/from-parent.txt` via `FileService/WriteFiles`, and stopped (`HTTP 200`, state `stopped`) and deleted (`HTTP 200`) it over `/codewire/run/cw-api.sock`. Re-walked Dev 2026-12-18 (`https://codewire-dev.sh`, delivered source `130146920463`, Dev smoke identity, guest `cw v0.0.0-main.65d1227a7db8` after `#7799`, zero credentials in guest): inside default sandbox `sp7192-erg-002516-a`, bare `cw create` failed with `this sandbox lacks the sandbox:spawn capability`; inside opt-in parent `sp7192-erg-002516-p`, bare `cw create --name sp7192-erg-002516-c1` (no `--no-profile`, no `--no-wait`), bare `cw ls` (listing only `c1`), `cw info`, bare `cw exec -- echo hi-from-erg-c1` (`hi-from-erg-c1`), `cw stop`, and `cw rm --yes` all succeeded cleanly over `/codewire/run/cw-api.sock`.

## 9. `sandbox-spawn-depth-and-count-bounds`: depth cap and per-root child cap are enforced (#7192)

- **Entry points:** `cw whoami` and `cw create` inside `child-1` and `P`.
- **States to exercise:** Leaf child at `spawn_depth == spawn_max_depth`, and parent at `spawn_max_children`.
- **Driving it:**
  1. Inside `child-1` (depth `1` of max `1`): `cw whoami` shows `self-read` only (no `sandbox:spawn`) and `cw create --name grandchild` is refused with `403`.
  2. Inside `P` (max children `2`): create `child-1` and `child-2`, then attempt `cw create --name child-3` and confirm refusal naming the child cap.
- **Proof:** Fork-bomb depth and fan-out limits hold.
- **Observed:** Dev 2026-12-13 (`https://codewire-dev.sh`, `a5ebe02bfc0a`, Dev smoke identity): inside leaf child `sp7192-125641-c1` (`spawnDepth: 1` of `spawnMaxDepth: 1`), `cw whoami` showed `Capabilities: self-read` only and `cw create --no-profile --no-wait` was refused with `this sandbox lacks the sandbox:spawn capability`. Inside `P` (`spawnMaxChildren: 2`), after creating two running children (`c1`, `c2`), creating `c3` was refused with `sandbox descendant limit reached (2/2)`. Re-walked Dev 2026-12-18 (`130146920463`, guest `cw v0.0.0-main.65d1227a7db8`): confirmed with bare `cw create` for leaf refusal (`sp7192-erg-002516-c1`) and `2/2` cap refusal (`sp7192-erg-002516-c3`).

## 10. `sandbox-spawn-egress-monotonicity`: child egress cannot widen beyond parent (#7192)

- **Entry points:** `cw create` inside a `--policy locked --allow-spawn` parent `PL`.
- **States to exercise:** Omitted `--policy` (inherits `locked`) vs explicit `--policy open` (refused).
- **Driving it:**
  1. Create `PL` with `--policy locked --allow-spawn`.
  2. Inside `PL`: `cw create --name locked-child` succeeds and `cw info locked-child` shows `locked`.
  3. Inside `PL`: `cw create --name escape-child --policy open` is refused with `403 sandbox_permission_denied`.
- **Proof:** Child inherits parent's restricted egress and cannot widen it.
- **Observed:** Dev 2026-12-13 (`https://codewire-dev.sh`, `a5ebe02bfc0a`, Dev smoke identity): inside locked parent `sp7192-125641-pl` (`--policy locked --allow-spawn`), `cw create --no-profile --no-wait --name sp7192-125641-lc1` succeeded and `cw info` reported `NetworkPolicy: locked · enforced`; attempting `--policy open` was refused with `a locked sandbox can only spawn locked descendants; child egress cannot widen beyond parent`. Re-walked Dev 2026-12-18 (`130146920463`, guest `cw v0.0.0-main.65d1227a7db8`): confirmed with bare `cw create --name sp7192-erg-002516-lc1` (inherited `locked`) and bare `cw create --policy open` refusal.

## 11. `sandbox-spawn-descendant-isolation`: parent cannot inspect, exec, stop, or delete siblings or unrelated sandboxes (#7192)

- **Entry points:** `cw ls`, `cw info`, `cw exec`, `cw stop`, `cw rm` inside `P`.
- **States to exercise:** Sibling sandbox `B` in the same org alongside `P` and `child-1`.
- **Driving it:**
  1. Inside `P`: `cw ls` does not include `B` or `P`.
  2. Inside `P`: `cw info "$B_ID"`, `cw exec "$B_ID" -- id`, `cw stop "$B_ID"`, `cw rm "$B_ID"` all fail with `403 sandbox_permission_denied`.
- **Proof:** Descendant-only boundary holds across every `Spawn` RPC.
- **Observed:** Dev 2026-12-13 (`https://codewire-dev.sh`, `a5ebe02bfc0a`, Dev smoke identity): inside `P`, `EnvironmentService/ListEnvironments` over `/codewire/run/cw-api.sock` returned only `sp7192-125641-c1` (neither sibling `A` nor `P` itself). Targeting sibling `A` (`e83a00fc-f0ec-4789-a6c9-92c12aac9042`) from inside `P` via `EnvironmentService/GetEnvironment`, `ExecService/Exec`, `EnvironmentService/StopEnvironment`, and `EnvironmentService/DeleteEnvironment` all returned HTTP `403` (`permission_denied`, `SANDBOX_PERMISSION_DENIED`, `"a sandbox token can only act on its own descendants"`). Re-walked Dev 2026-12-18 (`130146920463`, guest `cw v0.0.0-main.65d1227a7db8`): bare `cw ls` inside `sp7192-erg-002516-p` returned only `c1` and `c2` (omitting sibling `A` and `P`), and `cw info`, `cw exec`, `cw stop`, and `cw rm` targeting sibling `A` all failed (`cw exec` returned `a sandbox token can only act on its own descendants`).

## 12. `sandbox-spawn-parent-cleanup`: stopping or deleting parent cleans up descendants (#7192)

- **Entry points:** `cw --cloud stop P` and `cw --cloud rm P` from host.
- **States to exercise:** Running descendant `child-1` under `P`.
- **Driving it:**
  1. Create `child-1` inside `P` and confirm both are `running`.
  2. Stop `P` from host; confirm `child-1` transitions to `stopped`.
  3. Delete `P` from host; confirm `child-1` transitions to `destroyed`.
- **Proof:** No orphaned running or live descendants remain after parent stop or delete.
- **Observed:** Dev 2026-12-13 (`https://codewire-dev.sh`, `a5ebe02bfc0a`, Dev smoke identity): with two running descendants (`c1`, `c2`) under `P`, `cw --cloud stop sp7192-125641-p` stopped both children (`stopped` on first poll) and `cw --cloud rm sp7192-125641-p --yes` removed both children (no longer listed; 0 matching live sandboxes remaining after walk cleanup). Re-walked Dev 2026-12-18 (`130146920463`, Dev smoke identity): host `cw --cloud stop sp7192-erg-002516-p` stopped both `c1` and `c2` (`state=stopped`) and `cw --cloud rm sp7192-erg-002516-p --yes` removed both (`0` matching live sandboxes remaining after cleanup).

## 13. `sandbox-api-self-vm-agent-sessions`: an agent inside a Cloud Sandbox launches and controls a second agent in the same VM

- **Entry points:** `cw run --agent claude|codex|noel --name worker --parent "$CW_SESSION_ID" --detach --prompt "..."`,
  `cw ls self`, `cw msg`, `cw inbox`, `cw logs --session worker`, and `cw stop --session worker` inside `A`.
- **States to exercise:** Running `standard` Sandbox `A` with zero login /
  `CODEWIRE_API_KEY` inside the guest, sibling Sandbox `B` in the same org, and
  the dashboard open on `A`.
- **Driving it:**
  1. Inside an active agent session in `A`: run
     `cw run --agent noel --name worker --parent "$CW_SESSION_ID" --detach --prompt "say hello"`.
  2. Verify the new `worker` session pops up immediately in the dashboard
     sidebar under `A` alongside the calling agent session.
  3. Inside `A`: run `cw ls self`, `cw logs --session worker`, and
     `cw stop --session worker`.
  4. Inside `A`: attempt `cw run --in "$B_ID" --detach -- echo hi` and
     `cw ls "$B_ID"`.
- **Proof:** Launch, list, logs, and stop all succeed inside `A` with exit `0`
  and zero credentials inside the guest; `worker` appears in `A`'s sidebar;
  targeting sibling `B` fails closed with `403 sandbox_permission_denied`.
- **Gotchas:** Ensure `~/.config/cw` is absent inside `A` so saved host logins
  cannot mask `/codewire/run/cw-api.sock`.
- **Observed:** Not yet observed.

## 14. `sandbox-api-local-vm-self-sessions`: a process inside a Local VM launches and manages sibling sessions in the same VM

- **Entry points:** `cw run --name worker --detach -- sleep 60`, `cw ls self`,
  `cw logs --session worker`, and `cw stop --session worker` inside local VM `L1`.
- **States to exercise:** Running local Linux Cloud Hypervisor VM `L1` and
  sibling local VM `L2`, with zero login / `CODEWIRE_API_KEY` inside `L1`.
- **Driving it:**
  1. Inside `L1`: run `cw run --name worker --detach -- sh -c 'echo hi && sleep 60'`.
  2. Inside `L1`: run `cw ls self` and `cw logs --session worker` and verify
     `worker` is listed and prints `hi`.
  3. Inside `L1`: run `cw stop --session worker` and verify it stops cleanly.
  4. Inside `L1`: attempt `cw ls "$L2_ID"` and verify `403 permission_denied`.
- **Proof:** All self-VM session commands succeed offline over
  `/codewire/run/cw-api.sock` while targeting `L2` is refused with `403`.
- **Gotchas:** Works completely offline without any cloud login.
- **Observed:** Not yet observed.
