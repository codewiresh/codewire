# Your own tailnet from a cloud sandbox

A user joins their own Tailscale-compatible tailnet from a cloud sandbox and
reaches a private service on it (#5741). The tailnet can be on tailscale.com
or on a self-hosted Headscale. The workspace image ships `tailscale` and
`tailscaled` (#6085) and doesn't start them. The user starts them in userspace
mode, so they add no network device, no route and no resolver to the sandbox.
The contract is "A user's own tailnet" in `SPEC.md` "What a workload inside a
sandbox can and cannot do". The auth key is an application secret, as
`docs/dev/SECRETS-AND-CREDENTIALS.md` "Application secrets" says. This
journey was written before the code. The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-08. Walked on Dev on 2026-11-23 against a Headscale tailnet,
with hosted egress on (#5741 comment 135387). The walk corrected the join: a
cloud sandbox has no `$XDG_RUNTIME_DIR`, `tailscaled` needs its own session,
and a tagged key carries its tag. A second walk the same day (#6167 comment
135831) reached the target by its tailnet name, once the control server
published its DNS records without a type, and walked an expired key and
Codewire's own networking while joined. A third walk on 2026-12-03 on Dev
(source `48711b1068`, `promote-dev` run 92002) walked the hosted refusal log
(`cw audit --kind refused`, `cw --cloud policy log`, and `cw --cloud info`)
while joined. A fourth walk on 2026-12-08 on Dev (source `77066b9dfb`,
`cw` v0.4.51) walked `cw network connect` while joined, proxy port `1055`/`1056`
publish refusal, and the managed org Tailscale/Headscale OIDC WIF flow
(`own-tailnet-org-opt-in`, `own-tailnet-org-connection`,
`own-tailnet-wif-create`, `own-tailnet-workspace-status`,
`own-tailnet-disconnect`) end-to-end against Headscale 0.30+WIF, uncovering
four Dev bugs fixed in #7398. A fifth walk on 2026-12-08 on Dev (source
`1a22604baf`, `promote-dev` #103187, `pod-runtime@sha256:16fcdd3c0432...`,
`cw v0.0.0-main.77b8abdc7455`, `tailscale 1.104.7`) verified all four #7398
fixes (`own-tailnet-org-opt-in`, `own-tailnet-wif-create`,
`own-tailnet-workspace-status` interactive `needs_login` `Complete sign-in`
link) and `own-tailnet-transparent` (#7403, #7405) end-to-end. Not yet
observed: tailscale.com live OIDC WIF sign-in and Production.

| ID | Dev | Production |
| --- | --- | --- |
| `own-tailnet-binaries` | observed 2026-11-23 | not yet observed |
| `own-tailnet-join` | observed 2026-11-23 | not yet observed |
| `own-tailnet-reach` | observed 2026-11-23 | not yet observed |
| `own-tailnet-relay` | observed 2026-11-23, under hosted egress | not yet observed |
| `own-tailnet-bad-key` | observed 2026-11-23 | not yet observed |
| `own-tailnet-leave` | observed 2026-11-23 | not yet observed |
| `own-tailnet-sandbox-unchanged` | observed 2026-11-23, 2026-12-03, and 2026-12-08 (`cw network connect` + port 1055/1056 refusal) | not yet observed |
| `own-tailnet-org-opt-in` | observed 2026-12-08 (source `254bd9f764`) | not yet observed |
| `own-tailnet-org-connection` | observed 2026-12-08 | not yet observed |
| `own-tailnet-wif-create` | observed 2026-12-08 (source `1a22604baf`, `pod-runtime@sha256:16fcdd3c0432...`) | not yet observed |
| `own-tailnet-workspace-status` | observed 2026-12-08 (source `1a22604baf`, including interactive `needs_login` `Complete sign-in`) | not yet observed |
| `own-tailnet-disconnect` | observed 2026-12-08 | not yet observed |
| `own-tailnet-transparent` | observed 2026-12-08 (source `1a22604baf`, `pod-runtime@sha256:16fcdd3c0432...`) | not yet observed |

## Before the walk

- **A walk tailnet and tag.** The sandbox's tag is the trust boundary: its
  ACL admits it only to the target on 443, and to nothing else on the tailnet.
  Either a tailnet of its own, or the maintainers' own tailnet with their
  sandbox tag, whose one rule reaches only the tailnet's front door on 443,
  where every service has its own sign-in. The maintainers hold its control
  URL and how keys are minted.
- **A target.** One HTTPS service the tag reaches, by its tailnet name, with
  an answer that needs no sign-in and is the same every time (on the
  maintainers' front door, the registry's `/v2/` refusal). A target started
  for the walk is removed by name afterwards.
- **An auth key.** One-use, ephemeral, tagged with the sandbox tag, and
  expiring in 10 minutes. Mint it just before the create and store it as an
  application secret:
  `cw secrets --cloud --project=tailnet-walk set TS_AUTHKEY < KEYFILE`, then
  remove the file. Never paste it into a terminal inside the sandbox.
- **The surface.** Walk on Dev as the Dev smoke identity
  (`scripts/runtime/dev/with-dev-smoke-auth.sh -- COMMAND`). Record whether
  hosted egress was on, because `own-tailnet-relay` differs between the two.
- **What to record.** `cw version`, the source the surface was running,
  `tailscale version` in the sandbox, and the tailnet's control software and
  version.

## `own-tailnet-binaries`: the image ships them, not running

- **Driving it:**
  1. `cw --cloud create --name tailnet-walk --secrets tailnet-walk`.
  2. `cw exec --in tailnet-walk -- tailscale version`.
  3. `cw exec --in tailnet-walk -- pgrep -x tailscaled`.
- **Proof:**
  - The version is the one the image pins.
  - No `tailscaled` is running.
  - `ip link` shows no `tailscale0`.
- **Gotchas:**
  - Outside a terminal, `create` asks for `--yes` ("Source selection requires
    --yes for noninteractive or JSON commands") and creates nothing.
- **Observed:** 2026-11-23 on Dev, services from source 5221bbc23e, `cw`
  v0.4.26, as the Dev smoke identity (#5741 comment 135387). `tailscale
  version` and `tailscaled --version` gave 1.104.7 (go1.27.4), `pgrep`
  exited 1, and the links were `lo`, `eth0`, `cwegress0` and `docker0`.

## `own-tailnet-join`: userspace mode, with the key from a file

- **Driving it:**
  1. A private directory on tmpfs, in `cw shell tailnet-walk`:
     `mkdir -m 700 /dev/shm/tailnet-walk`, then
     `findmnt -n -o FSTYPE --target /dev/shm/tailnet-walk` (expect `tmpfs`).
  2. `tailscaled` in its own session:

     ```sh
     cw run --in tailnet-walk --name tailscaled --detach -- \
       tailscaled --tun=userspace-networking --state=mem: \
       --socket=/dev/shm/tailnet-walk/tailscaled.sock \
       --outbound-http-proxy-listen=127.0.0.1:1056 \
       --socks5-server=127.0.0.1:1055
     ```

  3. The join, in `cw shell tailnet-walk`:

     ```sh
     umask 077
     R=/dev/shm/tailnet-walk
     key="$R/ts.key"
     trap 'rm -f "$key"' EXIT
     printf '%s' "$TS_AUTHKEY" >"$key"
     tailscale --socket="$R/tailscaled.sock" up \
       --login-server=CONTROL_URL --auth-key="file:$key" \
       --shields-up --accept-routes --hostname=tailnet-walk
     rm -f "$key"
     tailscale --socket="$R/tailscaled.sock" status
     tailscale --socket="$R/tailscaled.sock" debug prefs
     ```

- **Proof:**
  - The directory is a tmpfs, and the key file is gone after `up`, whether
    `up` succeeded or not.
  - `status` lists this node with the sandbox tag, and the target or the
    subnet router that carries it.
  - The control server lists the node as ephemeral.
  - `tailscaled` runs as the workspace user, not root.
  - The prefs show shields up, no Tailscale SSH, no exit node advertised, no
    routes advertised, and no serve or funnel configuration
    (`tailscale serve status` is empty).
  - The proxy ports listen on 127.0.0.1 only, and no preview publishes them.
  - `ip route` and `/etc/resolv.conf` are byte-for-byte what they were before.
- **Gotchas:**
  - A cloud sandbox has no `$XDG_RUNTIME_DIR`. A path built on it falls back
    to `/`, where the key file and the socket can't be written. `/dev/shm` is
    the sandbox's tmpfs; `/tmp` is on disk.
  - A process started with `&` ends with its session (`cw run --help`), so
    `tailscaled` runs in a session of its own.
  - A tagged key applies its own tag. Don't pass `--advertise-tags`: Headscale
    refuses a tag the key's user doesn't own ("requested tags [...] are invalid
    or not permitted").
  - After a failed `up`, the next `up` needs `--reset`, or it refuses until
    every earlier flag is repeated.
  - `--state=mem:` keeps the node key in memory only, so a restart of the
    sandbox needs a new key. That is intended. Without it, `tailscaled` keeps
    the node key under `~/.local/share/tailscale`, in the persistent home,
    where snapshots and copies of the home carry it.
  - Under a restrictive policy, the control server and the tailnet's DERP
    hosts must be allowed on 443, and the control server on 80 too, because the
    client may use it.
  - `--accept-routes` lets the userspace stack reach a target behind a subnet
    router, such as a front door. The routes stay inside `tailscaled`; the
    sandbox's route table doesn't change.
  - Check every flag here against `--help` of the version the image pins, and
    correct this file if one differs. Checked against 1.104.7.
- **Observed:** 2026-11-23 on Dev, services from source 5221bbc23e, `cw`
  v0.4.26, as the Dev smoke identity, against Headscale, with the commands
  above (#5741 comment 135387). Earlier attempts in the same walk failed on
  the `$XDG_RUNTIME_DIR`, tag and `--reset` gotchas, each with nothing
  written. `up` exited 0. `status` listed the node
  with the sandbox tag and the subnet router online. Headscale listed it with
  the tag, from an ephemeral key now used. The prefs showed `ShieldsUp: true`,
  `RunSSH: false`, `RouteAll: true` and nothing advertised; there was no serve
  config. `tailscaled` ran as `codewire`, 1055 and 1056 listened on 127.0.0.1
  only, and the hashes of `ip route` and `/etc/resolv.conf` matched those
  from before the join. The key file was gone after every `up`.

## `own-tailnet-reach`: a tailnet service through the local proxy

- **Driving it:**
  1. `curl -sS --proxy http://127.0.0.1:1056 https://TARGET_NAME/TARGET_PATH`,
     where `TARGET_NAME` is the target's tailnet name and `TARGET_PATH` the
     path of its fixed answer.
  2. The same with `--socks5-hostname 127.0.0.1:1055`.
  3. `curl -sS -m 5 https://TARGET_NAME/TARGET_PATH` with no proxy.
- **Proof:**
  - Steps 1 and 2 return the target's fixed answer. The proxy resolves the
    tailnet name, so the sandbox's own resolver never sees it.
  - Step 3 fails: nothing outside the proxy uses the tailnet, so the name
    doesn't resolve, or resolves to an address the sandbox can't reach.
- **Gotchas:**
  - `tailscaled`'s proxies (checked against 1.104.7) skip a DNS record the
    control server sends with a type, and the SOCKS5 lookup then falls
    through to the sandbox's resolver (#6167). `tailscale dns query
    TARGET_NAME A` answers either way, so it doesn't show the difference. A
    Headscale `dns.extra_records` entry needs only `name` and `value`; leave
    out `type`. Until the control server changes,
    `curl --proxy http://127.0.0.1:1056 --connect-to TARGET_NAME:443:ADDRESS:443 https://TARGET_NAME/TARGET_PATH`
    reaches the target with the name kept for TLS.
- **Observed:** 2026-11-23 on Dev, twice.
  - First walk (#5741 comment 135387): the control server's records had a
    type. By name, step 1 failed with "CONNECT tunnel failed, response 500"
    and step 2 with "Can't complete SOCKS5 connection".
  - Also in the first walk: by address, with the name kept for TLS, the HTTP
    proxy (`--connect-to`) and SOCKS5 (`--resolve`) both returned the
    registry's fixed `401` refusal.
  - Second walk (#6167 comment 135831), with records without a type: steps 1
    and 2 both returned the registry's fixed `401` refusal by name.
  - In both walks, step 3 failed with "Could not resolve host".

## `own-tailnet-relay`: no direct UDP, still connected

- **Driving it:**
  - `tailscale netcheck`.
  - `tailscale ping TARGET_NAME`.
- **Proof:**
  - Under hosted egress, the default (`SPEC.md`: TCP and DNS only) refuses
    STUN and every direct UDP path. `netcheck` shows no UDP, `ping` answers
    "via DERP", and `own-tailnet-reach` still passes.
  - With hosted egress off, it may answer directly. Record which.
- **Observed:** 2026-11-23 on Dev with hosted egress on, as above (#5741
  comment 135387). `netcheck` reported `UDP: false` and the control server's
  embedded DERP. `ping` to the subnet router answered "via DERP" three times
  in about 55 ms, then "direct connection not established". The reach by
  address above ran over that relay.

## `own-tailnet-bad-key`: a used, expired or wrong key

- **Driving it:** `tailscale up` again with the key the first join used, then
  with a key minted 11 minutes earlier, then with no key at all.
- **Proof:**
  - Each attempt fails with the control server's own refusal, and no node is
    left registered.
  - With no key, `tailscale up` prints a sign-in URL and waits. Ctrl-C leaves
    nothing registered.
- **Gotchas:**
  - Run these on a second userspace `tailscaled` with its own socket, so the
    joined node is untouched.
- **Observed:** 2026-11-23 on Dev, as above, on a second `tailscaled`.
  - First walk (#5741 comment 135387): the used key was refused with
    "backend error: authkey already used".
  - Also in the first walk: with no key, `up --reset` printed a sign-in URL
    and waited until the timeout.
  - Second walk (#6167 comment 135831): a key minted 11 minutes earlier and
    never used was refused with "backend error: authkey expired".
  - Afterwards Headscale listed no node from any of these attempts.

## `own-tailnet-leave`: stop and remove

- **Driving it:**
  1. `tailscale --socket=/dev/shm/tailnet-walk/tailscaled.sock logout`.
  2. Kill `tailscaled` by its PID.
  3. `cw --cloud rm tailnet-walk --yes`.
  4. Delete `TS_AUTHKEY`, and any target started for the walk with its node.
- **Proof:**
  - The control server no longer lists the sandbox's node, at once after
    `logout`, or after its ephemeral timeout if the sandbox was removed first.
  - The control server lists no node with the sandbox tag from this walk at
    all, so a leaked key made no second node.
  - The secret project is empty.
- **Observed:** 2026-11-23 on Dev, as above (#5741 comment 135387). `logout`
  exited 0, and 3 seconds later Headscale listed no node with the sandbox
  tag, the same node count as before the walk. Both `tailscaled` processes
  were killed by PID, the sandbox was removed, `TS_AUTHKEY` was deleted
  ("No secrets in project"), and then the project.

## `own-tailnet-sandbox-unchanged`: Codewire's own networking is untouched

- **Driving it**, while joined:
  - `cw exec --in tailnet-walk -- true`
  - `cw shell tailnet-walk`
  - `cw run --in tailnet-walk --name s -- sleep 60` and `cw attach`
  - a preview of a loopback server
  - `cw audit tailnet-walk --kind refused` and `cw --cloud policy log tailnet-walk`
  - `cw network connect` to a Mesh member, if the sandbox has one
- **Proof:**
  - Each behaves as it does with no tailnet joined.
  - Under hosted egress, the refusal log shows refusals only for UDP and for
    protected addresses. `tailscaled`'s sends to peers' private endpoints
    appear there, refused. Nothing the environment's policy allows is refused,
    and nothing reaches a protected address.
- **Gotchas:**
  - A session started with `cw run --detach` and no `-t` has no terminal.
    `cw attach` shows its output but reads no keys, so Ctrl-B, then d, doesn't
    detach. This is the same with no tailnet joined.
- **Observed:**
  - 2026-11-23 on Dev, as above, for four of the five (#5741 comment 135387,
    #6167 comment 135831):
    - `cw exec --in tailnet-walk -- true` exited 0.
    - `cw shell` ran a command and exited with the shell's own status.
    - `cw attach` to a `cw run --detach` session showed its live output.
    - A preview of a server bound to 127.0.0.1 served its page on the first
      request, and answered 404 after `cw ports --unpublish`.
  - 2026-12-03 on Dev, services from source `48711b1068` (`promote-dev` run
    92002), `cw` v0.4.48, `tailscale` 1.104.7 (`go1.27.4`), as the Dev smoke
    identity on a fresh Sandbox under `open` with hosted egress `enforced`,
    for the hosted refusal log:
    - Before joining, `cw audit <ENV> --kind refused` reported no refused
      events in the last 7 days.
    - While joined in userspace mode (`netcheck` reported `UDP: false`, and
      `ping` to the subnet router answered via DERP in 42–75 ms), an allowed
      HTTPS request (`https://example.com/`) returned HTTP 200 and a direct
      request to `169.254.169.254:80` failed immediately.
    - `cw audit <ENV> --kind refused` (text and JSON),
      `cw --cloud policy log <ENV>`, and the `Refused:` line of
      `cw --cloud info <ENV>` (12 requests in the last 7 days) recorded only
      `tailscaled`'s UDP sends to STUN and the subnet router's public and
      private RFC 1918 endpoints (`udp_not_carried`), plus the direct TCP
      request to `169.254.169.254:80` (`protected_address`). Nothing `open`
      allows (control server TCP 443, DERP TCP 443, `example.com:443`) was
      refused, and nothing reached a protected address.
    - After `tailscale logout`, stopping `tailscaled`, removing the Sandbox by
      exact ID, and deleting `TS_AUTHKEY` and its secret project, Headscale
      listed no sandbox-tag node (same node count as before).
  - 2026-12-08 on Dev, services from source `77066b9dfb`, `cw` v0.4.51,
    `tailscale` 1.104.7 (`go1.27.4`), on a synthetic Dev org with two Sandboxes
    on a dedicated Cloud Mesh network (`cw network create`):
    - Before and while joined in userspace mode (`UDP: false`, embedded DERP,
      `ip link`, `ip route`, and `/etc/resolv.conf` hashes byte-for-byte
      unchanged; target reachable via both `127.0.0.1:1056` and
      `127.0.0.1:1055`, failing without proxy), `cw network connect` to the
      peer Sandbox's published port 8000 returned `HTTP/1.0 200 OK`.
    - `cw ports <ENV> --publish 1055` and `--publish 1056` were both refused
      with the reserved Tailscale SOCKS5/HTTP proxy port errors.
    - Clean logout, Sandbox removal, and Mesh deletion left zero nodes in the
      control server.

## `own-tailnet-org-opt-in`: gate managed Tailscale per organization (default off)

- **Driving it:**
  1. For a newly created or un-enabled organization, open Settings and Create
     Sandbox in the dashboard, and call `ListTailscaleConnections` /
     `CreateTailscaleConnection` / `CreateEnvironment` with `tailscale`.
  2. As a global administrator, open `/admin/organizations/<id>/`, check
     `Tailscale`, and save.
  3. Repeat step 1, then disable `Tailscale` again while a Sandbox is already
     connected and test disconnecting it.
- **Proof:**
  - While `tailscale_enabled` is `false`, `Organization → Tailscale` is hidden
    from navigation (direct `/{slug}/tailscale/` returns 404), the `Tailscale`
    secondary screen is hidden in Create Sandbox, and orchestration refuses
    Tailscale connection CRUD and new Sandbox attachments with
    `failed_precondition` (`tailscale_not_enabled`).
  - Enabling `Tailscale` via `AdminService.SetOrganizationTailscale` records an
    `admin.organization.tailscale_set` audit entry and reveals the dashboard
    surfaces and RPCs for that organization.
  - Disabling `Tailscale` leaves existing connected Sandboxes untouched and
    still allows disconnecting them cleanly, while refusing new attachments.
- **Observed:** 2026-12-08 on Dev, services from source `77066b9dfb`, using a
  synthetic Dev org and synthetic global-admin/owner/member accounts (all
  cleaned up afterwards):
  - While `tailscale_enabled` was `false`, `Organization → Tailscale` was
    hidden from Settings nav, direct `/{slug}/tailscale/` returned HTTP 404,
    the `Tailscale` drill-in was hidden in Create Sandbox, and
    `ListTailscaleConnections`, `CreateTailscaleConnection`, and
    `CreateEnvironment` (with `tailscale`) all returned `failed_precondition`
    (`TAILSCALE_NOT_ENABLED`).
  - Enabling `Tailscale` via `/admin/organizations/<id>/` and
    `AdminService.SetOrganizationTailscale` updated `organizations.tailscale_enabled`
    to `true`, recorded `admin.organization.tailscale_set` in `audit_logs`, and
    revealed the Settings nav link, `/{slug}/tailscale/` (with vertical
    `01`/`02`/`03` steps and copyable OIDC Issuer URL and Subject pattern), and
    Create Sandbox `Tailscale` secondary screen (with vertically centered Back
    button + title and `locked`-policy warning).
  - Disabling `Tailscale` while a Sandbox was already connected left the
    connected Sandbox untouched, refused a new `UpdateEnvironmentTailscale`
    connect with `failed_precondition` (`TAILSCALE_NOT_ENABLED`), and still
    allowed `Disconnect` cleanly over SSE.
  - **Bug found on `77066b9dfb` (fixed in #7398, observed fixed 2026-12-08 on
    Dev source `254bd9f764`):** `GetOrganizationOverviewResponse` in
    `crates/codewire-orchestration/src/connect/admin.rs` previously omitted
    `tailscale: value.tailscale`. Re-walked on `254bd9f764` in headless
    Chromium against `/admin/organizations/<id>/`: initial checkbox read
    `false`, enabling + full reload read `true`, disabling + full reload read
    `false`, and re-enabling + full reload read `true`.

## `own-tailnet-org-connection`: add an organization Tailscale or Headscale WIF connection

- **Driving it:**
  1. As an organization admin, open `Organization → Tailscale` in the dashboard.
  2. Click `Add connection`, choose Tailscale or Headscale (with its `https://`
     control URL), copy the organization's OIDC Issuer URL, SPIFFE Subject
     pattern, and custom audience to register a federated identity on the
     control server, then enter the public `client_id`, ACL `tag`, and optional
     required identity group, and save.
  3. Reload the page and inspect the `Connections` list and `How it works`
     section.
- **Proof:**
  - The connection appears under `Connections` with no secret stored in
    Codewire; Headscale connections display the Tailscale icon with a blue
    border.
  - The connection's canonical `https://` audience is registered on the
    organization's Sandbox OIDC issuer (`identity_audiences`) with the
    configured `visible_groups` gate.
  - Non-admin members cannot create or delete organization connections.
  - Deleting the connection removes it from the list and unregisters its
    audience.
- **Observed:** 2026-12-08 on Dev, services from source `77066b9dfb`, against a
  Headscale 0.30+WIF control server:
  - As org owner, added a Headscale OIDC WIF connection via `Organization →
    Tailscale → Add connection`, reloaded, and confirmed it rendered under
    `Connections` with `Headscale`, `OIDC WIF`, `tag:cw-vm`, control URL,
    canonical audience (`<control_url>/<client_id>`), and zero stored secrets.
  - Confirmed the canonical audience was registered in `identity_audiences`
    with `file_name IS NULL`.
  - Confirmed a plain org member saw no `Add connection` button and received
    HTTP 403 `permission_denied` (`NOT_ORG_ADMIN`) on
    `CreateTailscaleConnection`.
  - Confirmed clicking `Remove` deleted the connection from the list and
    unregistered its `identity_audiences` row (0 remaining).
  - Note: `.cw-ts-tile--headscale` currently uses `border-color: var(--border)`
    (neutral border) rather than a blue border.

## `own-tailnet-wif-create`: select Tailscale on Create Sandbox and auto-join via OIDC WIF

- **Driving it:**
  1. Open `Create Sandbox`, open the `Tailscale` secondary screen, and select
     an organization OIDC connection.
  2. Switch `Network policy` to `locked` and observe the compatibility warning,
     then switch back to `open` (or a policy allowing the control server) and
     create the Sandbox.
  3. Once running, check the Sandbox via `curl --proxy http://127.0.0.1:1056`
     against a tailnet target permitted by the connection's tag.
- **Proof:**
  - The `Create Sandbox` drawer opens `Tailscale` as a secondary screen (with
    the `←` back button and vertically centered title) and warns when `locked`
    is selected.
  - The workspace daemon starts unprivileged userspace `tailscaled`, mints a
    short-lived ES256 Sandbox Identity JWT on tmpfs, runs `tailscale up` with
    `--client-id`, `--id-token`, `--advertise-tags`, and `--shields-up`, and
    deletes the JWT file immediately after `up`.
  - The Sandbox joins as an ephemeral tagged node with zero static keys stored
    in Codewire, reaches the tailnet target through `127.0.0.1:1056`, and
    leaves `cwegress0`, routes, and `/etc/resolv.conf` unchanged.
  - Preview port creation refuses ports `1055` and `1056`.
- **Observed:** 2026-12-08 on Dev, services from source `77066b9dfb`, against a
  Headscale 0.30+WIF control server:
  - Create Sandbox `Tailscale` secondary screen opened with `←` Back button and
    title vertically centered (`0.00px` delta) and displayed the compatibility
    warning when switching `Network policy` to `locked`.
  - Creating a Sandbox with the org Headscale OIDC WIF connection via
    `CreateEnvironment` RPC and joining via `UpdateEnvironmentTailscale`
    started unprivileged `tailscaled` as `codewire`, minted an ES256 Sandbox
    Identity JWT from the org's OIDC issuer, exchanged it at Headscale's
    `/api/v2/oauth/token-exchange`, deleted `/dev/shm/cw-tailscale/id.jwt`
    immediately after `up`, joined as an ephemeral `tag:cw-vm` node
    (`ShieldsUp: true`, `RunSSH: false`, `AdvertiseRoutes: null`, no
    `tailscale0`), reached the tailnet target through both `127.0.0.1:1056` and
    `127.0.0.1:1055` (failing without proxy), and reported live `connected`
    status (`tailnetName`, `tailscaleIp`, `magicDns`, `DERP (hs)`) via
    `ReportTailscaleStatus` (#7329).
  - Preview port creation refused `1055` and `1056`.
  - **Two bugs found on `77066b9dfb` (fixed in #7398):**
    1. `packages/codewire-design/environments.js` previously omitted
       `[data-sandbox-tailscale-options]` from `loadCreateOptions` `regions`.
       **Observed fixed 2026-12-08 on Dev source `254bd9f764`:** in headless
       Chromium on `/{slug}/new/`, `[data-sandbox-tailscale-options]` hydrated
       asynchronously with the org's Headscale OIDC WIF connection, selecting
       it in the `Tailscale` secondary screen updated the Create Sandbox
       summary, and submitting `Create Sandbox` launched the Sandbox with the
       connection attached.
    2. On warm-pool Sandbox boot, `codewire-daemon` previously ran
       `tailscale up` ~412 ms after attach before hosted egress DNS opened.
       **Observed fixed 2026-12-08 on Dev source `1a22604baf`** (`promote-dev`
       #103187, `pod-runtime@sha256:16fcdd3c0432...`,
       `cw v0.0.0-main.77b8abdc7455`): a warm-pool Sandbox launched from `/new/`
       with the org Headscale OIDC WIF connection attached automatically reached
       `TAILSCALE_RUNTIME_STATUS_CONNECTED` (`100.64.0.31`) on boot with zero
       manual reconnect.

## `own-tailnet-workspace-status`: compact Workspace icon, hover card, details, and SSE panel

- **Driving it:**
  1. Open the running Sandbox's Workspace page.
  2. Hover the compact Tailscale icon in the Workspace header and sweep
     diagonally into the hover card; click the IP, MagicDNS, or proxy value to
     copy it.
  3. Open the top-right `•••` menu and inspect Sandbox details.
  4. Click `Manage in Edit Sandbox →` (or `Edit → Tailscale`) and observe live
     state updates without reloading.
  5. Test failure and recovery: pause identity minting (`cw identity stop`) or
     switch Network policy to `locked`, observe the error state over SSE, then
     resume/re-open and re-authenticate.
- **Proof:**
  - The Workspace header shows only the compact Tailscale icon when active (no
    long text pill); the hover card stays open during diagonal pointer
    movement and copies IP, MagicDNS, and proxy inline on click with check-icon
    confirmation.
  - The `•••` menu's Sandbox details include Tailscale and proxy status.
  - `Edit Sandbox → Tailscale` updates live via `codewire:live:sandbox` SSE
    with zero polling, showing `starting`, `connected`, `needs_login` (with
    copyable sign-in URL), `needs_approval`, `disconnected`, and `error`
    states cleanly.
- **Observed:** 2026-12-08 on Dev, services from source `77066b9dfb`, in
  headless Chromium against the live OIDC WIF Sandbox Workspace page:
  - Workspace header rendered the compact bare 3×3 mark (`.cw-ts-mark`, 24×24,
    transparent background, no border, no text pill) with a green status dot.
  - Hovering opened the popover; diagonal pointer sweep into the card kept it
    open (safe triangle); click-after-hover pinned it open after pointer leave,
    and a second trigger click closed it.
  - All six rows (`Tailnet`, `IP`, `MagicDNS`, `SOCKS5`, `HTTP`, `Path`)
    rendered with zero horizontal overflow (`334 <= 334`), value text
    left-aligned within `0.00px`, single-line MagicDNS ellipsis clamp
    (`nowrap`/`ellipsis`/`hidden`), and inline click-to-copy + `#icon-check`
    confirmation on IP, MagicDNS, SOCKS5, and HTTP.
  - Top-right `•••` menu Sandbox details showed `Tailscale` and `Proxy`
    (`127.0.0.1:1055 · :1056`), and `Manage in Edit Sandbox →` opened Edit
    Sandbox directly to the live `Tailscale` screen.
  - Live `codewire:live:sandbox` SSE updated the Workspace header icon on
    `Disconnect` (icon removed) and OIDC WIF reconnect (green dot + new IP)
    with zero page reload.
  - **Bug found on `77066b9dfb` (fixed in #7398, observed fixed 2026-12-08 on
    Dev source `1a22604baf`, `pod-runtime@sha256:16fcdd3c0432...`):**
    `RawTailscaleStatus` previously deserialized `TailscaleIPs` as
    `Vec<String>` instead of `Option<Vec<String>>`. Re-walked on `1a22604baf`
    in interactive mode (`tailscale.com`): `GetEnvironment` reported
    `TAILSCALE_RUNTIME_STATUS_NEEDS_LOGIN` with a live `https://login.tailscale.com/...`
    `authUrl`, and the Workspace header Tailscale popover rendered the
    `Complete sign-in` link matching `authUrl`.

## `own-tailnet-disconnect`: clean logout on Disconnect and Sandbox stop

- **Driving it:**
  1. Click `Disconnect` in `Edit Sandbox → Tailscale`, verify status changes to
     `Disconnected` over SSE and the Workspace header icon disappears.
  2. Re-connect, then stop or delete the Sandbox.
- **Proof:**
  - Disconnect runs `tailscale logout`, stops `tailscaled`, removes the tmpfs
    runtime directory, and removes the ephemeral node from the control server.
  - Stopping or deleting the Sandbox runs `tailscale logout` so the ephemeral
    node disappears promptly.
- **Observed:** 2026-12-08 on Dev, services from source `77066b9dfb`:
  - Clicking `Disconnect` in `Edit Sandbox → Tailscale` (while org Tailscale
    was disabled) removed the Workspace header icon over SSE without reloading,
    stopped `tailscaled`, removed `/dev/shm/cw-tailscale`, and removed the
    ephemeral node from Headscale.
  - Re-connecting via OIDC WIF over SSE and then deleting the Sandbox ran
    `tailscale logout` on shutdown and removed the ephemeral node from
    Headscale promptly (zero remaining nodes).

## `own-tailnet-transparent`: reach tailnet services without proxy flags

- **Driving it:**
  1. On a hosted broker-mode Sandbox with managed Tailscale `connected`, run
     `curl -sS https://TARGET_NAME/TARGET_PATH` with no `--proxy` or
     `--socks5-hostname` flag.
  2. Reach a permitted `100.64.x.y` peer port directly (no proxy flag).
  3. Attempt a direct request to `http://169.254.169.254/` and check
     `ip link`, `ip route`, and `/etc/resolv.conf`.
  4. Click `Disconnect` in `Edit Sandbox → Tailscale`, then repeat step 1.
- **Proof:**
  - Steps 1 and 2 succeed transparently through the `cwegress0` local bridge
    into managed `tailscaled` (`127.0.0.1:1055`) with zero proxy environment
    variables or flags.
  - Step 3 is still refused by `cw-egress` as `protected_address`; `ip link`
    shows no `tailscale0`, and `ip route` and `/etc/resolv.conf` are unchanged.
  - After `Disconnect`, step 1 immediately fails to resolve or reach
    `TARGET_NAME`.
- **Observed:** 2026-12-08 on Dev, services from source `1a22604baf`
  (`promote-dev` #103187, `pod-runtime@sha256:16fcdd3c0432...`,
  `cw v0.0.0-main.77b8abdc7455`, `tailscale 1.104.7`), against a Headscale
  0.30+WIF tailnet with a synthetic Dev org and Sandbox (all cleaned up
  afterwards with 0 leftovers):
  - With `HTTP_PROXY`/`ALL_PROXY` unset (`PROXY_ENV=NONE`) and no `--proxy` or
    `--socks5-hostname` flags, `getent ahostsv4` transparently resolved the
    tailnet target extra record (`10.47.0.10`), self MagicDNS (`100.64.0.31`),
    and a peer MagicDNS name (`100.64.0.74`).
  - `curl -sS https://TARGET_NAME/v2/` and direct-IP HTTPS (`--resolve
    TARGET_NAME:443:10.47.0.10`) both succeeded transparently (HTTP `401`
    registry challenge) over `cwegress0` → local `codewire-netstack` →
    `127.0.0.1:1055`.
  - Direct `curl http://169.254.169.254/` was still refused (`curl (7) Couldn't
    connect to server`); `ip link` showed only `lo,eth0,docker0,cwegress0` (no
    `tailscale0`), and `ip route` (`default via 192.0.2.1 dev cwegress0`) and
    `/etc/resolv.conf` (`nameserver 192.0.2.1`) were unchanged.
  - Clicking `Disconnect` in `Edit Sandbox → Tailscale` transitioned status to
    `TAILSCALE_RUNTIME_STATUS_DISCONNECTED` and immediately cleared the local
    route table (`getent ahostsv4 TARGET_NAME` failed and `curl` returned
    `curl: (6) Could not resolve host`).
