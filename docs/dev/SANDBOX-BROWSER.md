# Managed sandbox browser (CDP)

Target, partially shipped (#7566). This page is written before the remaining
code, as the contract the code must make true; nothing here exists on `main`
except what "Already shipped" lists. The acceptance journey is
[../journeys/browser.md](../journeys/browser.md).

A managed sandbox browser is a Chromium instance inside an environment that a
caller drives over the Chrome DevTools Protocol (CDP), either on any running
Sandbox (`EnvironmentBrowserService`) or through a single-call ephemeral
browser session (`BrowserSessionService`). It uses the pinned Debian Chromium
already shipped in the workspace image ([SANDBOX-DESKTOP.md](SANDBOX-DESKTOP.md),
"The browser"), listens only on the workload's loopback port `9222`, and is
reached remotely only through an authenticated CDP WebSocket gateway in
orchestration.

## Rules

- One managed browser per environment, shared by everyone who may operate that
  environment.
- Nothing runs or listens until it is started. An environment that never starts
  a browser behaves exactly as before.
- The CDP listener is on the workload's loopback only: `127.0.0.1:9222`. Guest
  port `9222` stays strictly reserved against publishing in the port API, the
  preview proxy, the tailnet, Mesh, and local VM host-port bindings
  ([SANDBOX-DESKTOP.md](SANDBOX-DESKTOP.md), "The reserved ports").
- Chromium's kernel unprivileged-user-namespace sandbox is never turned off. No
  launcher or default passes `--no-sandbox`.
- Remote CDP connections are admitted only through orchestration's
  authenticated `/cdp` WebSocket gateway over the daemon's `ForwardTcp`, using
  a short-lived, single-environment HMAC connect ticket (`cwb_...`) bound to
  `(org_id, env_id, pod_uid, generation, parent credential)`. A `cw_` API key
  never enters a `connect_url`, and no `cwb_` token ever enters the guest VM.
- User labels (`environments.labels`) are never read to identify browser
  sessions. Dedicated browser sessions are tracked in `browser_sessions`,
  referencing `environments(id) ON DELETE CASCADE`.

## Already shipped

- Pinned Debian open-source Chromium in the workspace image with
  `/etc/chromium.d/codewire` enforcing `--remote-debugging-port=9222` on
  loopback only, `--disable-dev-shm-usage`, and kernel sandboxing enabled
  ([SANDBOX-DESKTOP.md](SANDBOX-DESKTOP.md), "The browser").
- Reservation of guest port `9222` (`BROWSER_DEBUG_PORT`) across the port API,
  preview proxy, Mesh, and local VM host-port bindings.
- The daemon's `ForwardTcp` (`forward.workload_loopback.v1`), which reaches
  workload loopback ports other than platform listeners (2222, 38081, daemon).
- The environment desktop (`desktop.vnc.v1`) for optional headed browser runs.
- TTL-based environment eviction (`evict_expired_environments`) and the
  WebSocket revocation fence (`Revocation::Fence`, [AUTH-POLICY.md](AUTH-POLICY.md)).
- The daemon's `browser.cdp.v1` capability (`StartBrowser`, `GetBrowser`,
  `StopBrowser`), `codewire-daemon-proto` vetting (`vetted_browser`,
  `is_cdp_browser_ws_path`, `validate_browser_proxy_server`), and daemon client
  wrappers (Slice 1, #7566).

## What the daemon does (`browser.cdp.v1`)

The capability is `browser.cdp.v1`. Every environment daemon advertises it,
whatever image the environment runs. A host daemon never advertises it: a
browser belongs to an environment.

| RPC | Result |
| --- | --- |
| `StartBrowser` | Starts the managed browser and answers once Chromium serves `/json/version` with a valid `/devtools/browser/<id>` path and `/json/list` reports at least one `page` target, within 10 seconds. A browser that is already running is returned, never restarted. |
| `GetBrowser` | The state: `unavailable`, `stopped`, `starting`, or `running`. `running` carries port `9222`, `headless`, `viewport_width`, `viewport_height`, and `started_at`. |
| `StopBrowser` | Ends the launcher, cascading termination to Chromium and removing its private runtime directory. Stopping a browser that is not running succeeds. |

### Launch parameters and validation

- `headless` (boolean, default `true`): when `true`, Chromium runs with
  `--headless=new`. When `false` (headed), `StartBrowser` requires the
  environment desktop (`desktop.vnc.v1`, `DISPLAY=:1`) to already be running;
  otherwise it fails with `FAILED_PRECONDITION`.
- `viewport_width` (uint32, default `1280`, bounds `320..=3840`) and
  `viewport_height` (uint32, default `720`, bounds `240..=2160`): `0` selects
  the default; any non-zero value outside bounds is refused with
  `INVALID_ARGUMENT`.
- `proxy_server` (string, optional): empty means direct egress. When non-empty,
  it must be a valid `http://`, `https://`, or `socks5://` URI containing only
  scheme, host, and optional port — no userinfo/credentials, no path/query/
  fragment, no whitespace or control characters, never starting with `-`, at
  most 256 bytes. Invalid values are refused with `INVALID_ARGUMENT`.

### Lifecycle and `ProcessExecution::Runc` safety

- The managed browser runs as the non-PTY durable session `codewire-browser`,
  as the workload user. That name is reserved: the generic session API refuses
  launching, restarting, or sending input to `codewire-browser`; stopping it
  through the session API stops the browser.
- Availability is checked through `process_execution.workload_path` on
  `/usr/bin/chromium` (never host `Path::exists`), returning `unavailable` if
  the image has no Chromium.
- Under `ProcessExecution::Runc`, the daemon runs outside the workload
  container, writes nothing to `workload_root`, and stopping a session kills
  only the launcher process. In addition, `durable_session` retains a stopped
  session's `command` across restarts. Therefore:
  - The daemon launches a **constant** launcher command (`bash -c <script>`)
    and passes validated options (`headless`, `viewport_width`,
    `viewport_height`, `proxy_server`) on a single stdin line (refusing client
    input to `codewire-browser` exactly as `codewire-desktop` does).
  - Inside the workload, the launcher creates a `0700` directory via
    `mktemp -d /tmp/codewire-browser.XXXXXX`, spawns a
    `setpriv --pdeathsig TERM` directory sweeper child that waits for Chromium
    to exit and removes the runtime directory, and runs
    `setpriv --pdeathsig TERM /usr/bin/chromium` with:
    - `--headless=new` (when headless)
    - `--remote-debugging-port=9222 --remote-debugging-address=127.0.0.1`
    - `--user-data-dir="$runtime_dir/profile"`
    - `--window-size="${W},${H}"`
    - `--disable-dev-shm-usage --no-first-run --no-default-browser-check --disable-sync --disable-extensions --disable-default-apps --mute-audio --password-store=basic --use-mock-keychain`
    - `--disable-background-networking --disable-component-update --disable-background-timer-throttling --disable-backgrounding-occluded-windows --disable-renderer-backgrounding --disable-ipc-flooding-protection --metrics-recording-only --no-pings`
    - `--proxy-server="$proxy_server"` (when set)
    - `about:blank` (so a default page target exists before any client attaches)
- Readiness probes `127.0.0.1:9222` over `WorkloadSockets`:
  1. `GET /json/version` (HTTP 200, body <= 16 KiB) returns JSON containing a
     `webSocketDebuggerUrl` whose path matches
     `^/devtools/browser/[A-Za-z0-9_-]{1,128}$`.
  2. `GET /json/list` (HTTP 200, body <= 64 KiB) returns a JSON array with at
     least one object where `"type": "page"`.
  3. The `codewire-browser` durable session is still live; a rogue listener on
     port `9222` when `codewire-browser` has exited never reads as running.
- `StartBrowser` and `StopBrowser` run to completion even if the caller
  disconnects, serialized behind one mutex and guarded by a `starting` flag.
- On `preload: "browser"` warm-pool `standard` Pods (`CODEWIRE_PREWARM_BROWSER=true`),
  the unbound guest daemon pre-starts headless Chromium (`1280x720`,
  `about:blank`) in parallel with the egress self-check before
  `WARM_IDLE_PAUSE_GRACE` pauses the VM, and adopts it on bind. On the first
  `StartBrowser` after bind, a matching headless direct-egress request reuses
  the running Chromium without restarting; if a different viewport is requested,
  the daemon resizes the window persistently via loopback CDP
  `Browser.getWindowForTarget` + `Browser.setWindowBounds` (falling back to a
  clean relaunch on resize failure, headed mode, or custom `proxy_server`).

### Untrusted daemon vetting

Because workload code in a hosted Sandbox can replace the guest daemon, the
control plane treats daemon answers as untrusted workload text:

- `vetted_browser` accepts only known enum states, `port == 9222`, in-range
  viewport dimensions, and valid timestamps; on `unavailable`, the daemon's
  text is replaced with the control plane's own sentence.
- Refusals read only the gRPC status code, never the daemon's message text.

## Control-plane services and CDP gateway (Target, Slices 1B–1C)

### `EnvironmentBrowserService` (`codewire.v1`)

Operator-scoped primitive on any running Sandbox:
- `StartBrowser` (`Needs(WriteEnvironments)`): starts the browser and returns
  `{ browser, connect_url, connect_url_expires_at }` (`debug_redact = true`,
  `no-store`).
- `GetBrowser` (`EveryKey`): returns `{ browser }` without minting a token.
- `MintBrowserConnectUrl` (`Needs(WriteEnvironments)`): verifies browser is
  running and mints a fresh `cwb_` `connect_url`.
- `StopBrowser` (`Needs(WriteEnvironments)`): stops the browser.

### `BrowserSessionService` (`codewire.v1`)

Single-call ephemeral browser facade backed by the `browser_sessions` table
(migration `0112_browser_sessions.sql`):
- `CreateBrowserSession` (`Needs(WriteEnvironments)`): claims a warm `standard`
  Sandbox (or waits up to 50 seconds on a cold-start miss, leaving rollback
  headroom below the 60-second gateway deadline), inserts a `browser_sessions`
  row atomically, sets `ttl_seconds` (default `900`, bounds `60..=86400`),
  explicitly disables idle-stop (`idle_stop_seconds = 0`), omits application
  previews, attaches no user secrets, starts desktop (if headed) and Chromium,
  and returns `{ session, connect_url, connect_url_expires_at }`. When a
  `standard` direct warm pool is configured with `"preload": "browser"`,
  headless direct-egress creates always target that browser pool's shape
  (`prewarmed_browser_hit` on a warm claim, or `cold_create` on that same
  browser shape when burst traffic empties the browser pool — never draining
  the shared default Sandbox warm pool). When no browser pool is configured, or
  for headed/proxy sessions, creates fall back to the shared default shape
  (`shared_warm_fallback` or `cold_create`, recorded in
  `codewire_browser_session_claims_total{claim_path=...}`). Regular Sandbox
  creates never claim from a `preload: "browser"` pool. On any partial failure
  or caller cancellation after environment creation, orchestration clears
  `create_request_id` (preserving retry-safe idempotency), marks
  `end_reason = 'failed'`, and destroys the environment.
- `GetBrowserSession` (`EveryKey`; handler enforces `WriteEnvironments` and
  operator access when `include_connect_url = true`): returns `NOT_FOUND` for
  non-browser environments.
- `ListBrowserSessions` (`EveryKey`): lists only `browser_sessions` rows for
  the organization; never returns `connect_url`.
- `DestroyBrowserSession` (`Needs(DeleteEnvironments)`): refuses non-browser
  environment IDs with `NOT_FOUND`, records `end_reason = 'destroyed'`, and
  destroys the environment idempotently.
- `GetBrowserSessionConnectUrl` (`Needs(WriteEnvironments)`): mints a fresh
  `cwb_` URL for a running browser session.

`evict_expired_environments` marks `browser_sessions.end_reason = 'timed_out'`
before destroying expired browser environments.

### `cwb_` connect token and `/cdp` WebSocket gateway

- Format: `cwb_<base64url-no-pad(payload)>.<base64url-no-pad(hmac-sha256)>`,
  signed with `HMAC-SHA256(session_secret, b"codewire/browser-cdp-token/v1")`.
- Claims bind `(v, org, env, pod, gen, usr, ck, cid, cl, iat, exp)` across all
  four product credential kinds (`api_key`, `session`, `oidc`, `user_token`).
- `exp` (clamped to `min(900s, remaining_env_ttl)`) bounds the WebSocket
  upgrade handshake only; active CDP sockets stay open until environment/Pod/
  browser end or `Revocation::Fence` closure.
- Endpoint: `GET /api/v1/organizations/{org_id}/environments/{env_id}/cdp`
  (accepts `Authorization: Bearer cwb_...` or `?token=cwb_...`; refuses both).
- Admission refuses any request carrying `Origin` or `Cookie` headers (`403`),
  verifies the HMAC and live database state inside `Fence::admit` (preserving
  credential, organization, user, and `EnvironmentVisibility` revocation), and
  caps concurrent clients at `4` per environment per orchestration replica.
- Upstream relay opens `ForwardTcp` to `127.0.0.1:9222`, fetches `/json/version`
  (`Host: 127.0.0.1:9222`, <= 16 KiB, 5s timeout), strictly validates the path
  `^/devtools/browser/[A-Za-z0-9_-]{1,128}$`, upgrades a second `ForwardTcp`
  stream via `tokio-tungstenite` with no `Origin` header, caps messages at
  `32 MiB`, sends 30s server pings, enforces a 15s write stall timeout, touches
  `idle_stop::note_activity`, and audits under `Surface::Browser`.

## What this does not protect

- **The workload sees the browser.** Every process in an environment runs as
  the same user as Chromium and can reach `127.0.0.1:9222`. Do not attach
  unrelated user secrets to an environment whose browser is driven by untrusted
  remote automation; `CreateBrowserSession` creates dedicated ephemeral
  sandboxes with no user secrets attached.
- **No stealth or residential proxy pool.** The browser is stock pinned Debian
  Chromium using the environment's normal egress policy (or an optional custom
  `--proxy-server`).
