# Managed sandbox browser (CDP)

This journey proves that a caller can start, control over CDP (Playwright /
Puppeteer), and stop a managed Chromium browser inside an environment, and run
ephemeral browser sessions with clean TTL eviction and security boundaries. The
contract is [../dev/SANDBOX-BROWSER.md](../dev/SANDBOX-BROWSER.md). Issue #7566.
The format is in [README.md](README.md).

Every step is written first, as `AGENTS.md` requires: every step reads "not yet
observed" until it has been walked on a live surface.

## Where the journey stands

Written first on 2026-12-11 (Slice 1, #7566). No step has been walked yet.

| ID | Kind | Local VM | Dev | Production |
| --- | --- | --- | --- | --- |
| `browser-image-inert` | not yet observed | not yet observed | not yet observed | not yet observed |
| `browser-sandbox-cdp` | not yet observed | not yet observed | not yet observed | not yet observed |
| `browser-session-lifecycle` | not yet observed | not yet observed | not yet observed | not yet observed |
| `browser-ttl-eviction` | not yet observed | not yet observed | not yet observed | not yet observed |
| `browser-security-boundaries` | not yet observed | not yet observed | not yet observed | not yet observed |
| `browser-headed-with-desktop` | not yet observed | not yet observed | not yet observed | not yet observed |

## Before the walk

- Use a fresh `standard` Sandbox on the current workspace image for the sandbox
  steps, created with `--ttl` and removed at the end.
- On Dev, run commands with `scripts/runtime/dev/with-dev-smoke-auth.sh -- COMMAND`.
- Record `cw version`, the workspace image digest, and the deployed source
  commit with every observation.

## `browser-image-inert`: the image carries Chromium that does nothing until started

- **Entry points:** a fresh environment created on the current workspace image.
- **States to exercise:** a fresh environment in which no browser was ever
  started.
- **Driving it:**

  ```sh
  cw create --name browser-walk --no-file --ttl 2h
  cw exec --in browser-walk -- sh -c 'command -v chromium'
  cw exec --in browser-walk -- sh -c 'ss -ltn | grep :9222 || echo none'
  cw ls browser-walk
  ```

- **Proof:** `chromium` resolves on `PATH`; `ss` shows `none` on port `9222`;
  `cw ls` lists no `codewire-browser` session.
- **Gotchas:** check that the environment runs a workspace image containing
  `/usr/bin/chromium` (`SANDBOX-DESKTOP.md`).
- **Observed:** not yet observed.

## `browser-sandbox-cdp`: start a browser on a Sandbox, drive it via Playwright over CDP, hit localhost, and stop it cleanly

- **Entry points:** `EnvironmentBrowserService` (`StartBrowser`, `GetBrowser`,
  `MintBrowserConnectUrl`, `StopBrowser`), `GET /api/v1/organizations/{org}/environments/{env}/cdp`,
  `cw browser`, `@codewire/sdk`.
- **States to exercise:**
  - first headless start (`1920x1080`), idempotent second start, stop, and
    restart with a different viewport (`1280x720`);
  - Playwright `chromium.connectOverCDP(connectUrl)` loading both a public URL
    and a local server inside the same Sandbox (`http://127.0.0.1:8000`);
  - full-page `1920x1080` PNG screenshot verifying multi-MB CDP WebSocket frames
    through ingress and orchestration;
  - clean teardown removing port `9222` listener, Chromium child processes, and
    `/tmp/codewire-browser.*`.
- **Driving it:** no command yet (#7566 Slices 1B–1C will land `EnvironmentBrowserService`,
  `/cdp`, `@codewire/sdk`, and `cw browser`).
- **Proof:** Playwright reads the exact page title from `example.com` and the
  body served by the Sandbox's loopback HTTP server, captures a non-empty PNG
  screenshot, and after `StopBrowser`, `ss -ltn` shows no `:9222`, `ps` shows
  no `chromium` processes, and `/tmp/codewire-browser.*` is gone.
- **Gotchas:** restarting after `StopBrowser` must apply the new viewport size
  (testing stdin-delivered config across `durable_session` restart).
- **Observed:** not yet observed.

## `browser-session-lifecycle`: one-call ephemeral browser sessions

- **Entry points:** `BrowserSessionService` (`CreateBrowserSession`,
  `GetBrowserSession`, `ListBrowserSessions`, `GetBrowserSessionConnectUrl`,
  `DestroyBrowserSession`), `@codewire/sdk`, `@computesdk/codewire-browser`.
- **States to exercise:**
  - warm-pool hit and cold-start fallback;
  - `ListBrowserSessions` returns active browser sessions, omits dev workspaces,
    and never returns `connect_url`;
  - `GetBrowserSession` returns `NOT_FOUND` for unknown IDs and for non-browser
    dev workspace IDs;
  - `DestroyBrowserSession` destroys the underlying environment idempotently and
    transitions the session status to `COMPLETED`.
- **Driving it:** no command yet (#7566 Slices 1B–1D).
- **Proof:** `CreateBrowserSession` returns `{ session_id, connect_url }` in one
  call, Playwright connects and navigates on `browser.contexts()[0].pages()[0]`,
  `ListBrowserSessions` contains `session_id` with empty `connect_url` and no
  dev workspaces, and after `DestroyBrowserSession` the environment is
  destroyed and `GetBrowserSession` reports `COMPLETED`.
- **Gotchas:** verify `idle_stop_seconds` is `0` on created browser sessions.
- **Observed:** not yet observed.

## `browser-ttl-eviction`: expired browser sessions destroy themselves

- **Entry points:** `BrowserSessionService.CreateBrowserSession` with
  `timeout_seconds = 60` and `evict_expired_environments`.
- **States to exercise:** a browser session whose caller never calls destroy.
- **Driving it:** no command yet (#7566 Slice 1B).
- **Proof:** within 120 seconds of creation (`60s` TTL + 30s reconciler cadence
  + teardown), the environment is destroyed, billing stops, and
  `GetBrowserSession` reports `TIMED_OUT` (distinct from manually destroyed
  `COMPLETED`).
- **Gotchas:** `evict_expired_environments` runs on a 30-second loop, so allow
  at least 120 seconds before asserting eviction.
- **Observed:** not yet observed.

## `browser-security-boundaries`: port 9222, token auth, CSWSH, and live revocation

- **Entry points:** `PortService`, `/cdp` WebSocket gateway,
  `BrowserSessionService`, `ApiKeyService`.
- **States to exercise:**
  - attempting to publish guest port `9222` is refused with `port_reserved`;
  - connecting to `/cdp` with an `Origin` header or `Cookie` header is refused
    with `403`;
  - connecting to `/cdp` with an invalid, expired, or wrong-environment `cwb_`
    token is refused before dialing the daemon;
  - a read-only API key (without `write:environments`) is refused on
    `StartBrowser`, `MintBrowserConnectUrl`, and
    `GetBrowserSession(include_connect_url = true)`;
  - disabling the parent API key closes an active `/cdp` WebSocket within 30
    seconds with close code `1008` and writes a `stream.revoked` audit record
    with `Actor::ApiKey` and `Surface::Browser`;
  - calling `DestroyBrowserSession` with a regular dev workspace ID is refused
    with `NOT_FOUND`.
- **Driving it:** no command yet (#7566 Slices 1B–1C).
- **Proof:** each refusal returns the exact status/code above, active Playwright
  socket closes with `1008` within 30 seconds of API key disable, and the audit
  log records the expected actor and surface.
- **Gotchas:** verify Envoy and orchestration logs contain only the `/cdp` path
  and never the `?token=cwb_...` query string.
- **Observed:** not yet observed.

## `browser-headed-with-desktop`: headed Chromium visible on VNC while driven over CDP

- **Entry points:** `EnvironmentDesktopService.StartDesktop`,
  `EnvironmentBrowserService.StartBrowser(headless = false)`, `cw desktop`,
  Playwright `connectOverCDP`.
- **States to exercise:**
  - calling `StartBrowser(headless = false)` before desktop is running fails
    with `FAILED_PRECONDITION`;
  - starting the desktop first and then `StartBrowser(headless = false)` opens
    Chromium on `DISPLAY=:1` while accepting CDP connections on `127.0.0.1:9222`.
- **Driving it:** no command yet (#7566 Slices 1B–1C).
- **Proof:** `StartBrowser(headless = false)` without desktop is refused; after
  `StartDesktop`, Playwright navigates to a page and the rendered page is
  visible on the VNC desktop.
- **Gotchas:** Chromium must run with its kernel sandbox enabled; never pass
  `--no-sandbox`.
- **Observed:** not yet observed.
