# Sandbox previews

A preview is an HTTPS URL that forwards HTTP and WebSocket requests to an
application's internal Sandbox port. It is not a public TCP port mapping, and
there is no separate external port number to choose.

The creation page reads the deployment's public `preview_base_domain` from
`GetEnvironmentCreateOptions`. Before creation it shows a non-clickable pattern:
`https://{label}-{sandbox-id-prefix}-{organization-slug}.{preview_base_domain}`.
The five-character Sandbox ID prefix is assigned during creation. The Ports
dialog uses the exact URL returned by the API; Open and Copy share the same
validated HTTPS root address. Missing or malformed public configuration is
shown as unavailable, never replaced with a guessed deployment domain.

Preview access can be the Sandbox creator, organization members with Sandbox
access, or anyone with the URL. Creator-only access still exposes an
authenticated preview URL. Confidential policy can require authentication even
for a public preview. These settings do not determine whether an application
is listening inside the Sandbox.

The creation page explicitly submits its preview choice. Removing every row
sends `omit_application_previews: true` on `CreateEnvironmentRequest`, suppressing
preview defaults from both presets and repository configuration. That flag
requires an empty `project_spec.application_ports` list. Prepare preserves it
in returned drafts. Older clients omit the flag and retain default inheritance.
The flag controls creation-time defaults, not generic local-VM port bindings.

Internal ports must be distinct, in `1..65535`, and none of the reserved
ports: `2222`, the workspace daemon's SSH server, and `5901` and `9222`, the
environment desktop's VNC listener and the browser's debugging port
([SANDBOX-DESKTOP.md](SANDBOX-DESKTOP.md), "The reserved ports"). Labels must be distinct and contain 2–22 lowercase letters,
digits or hyphens, with a letter or digit at either end. Empty access retains
the platform's creator-only default. Effective inherited previews are checked
before platform setup; database uniqueness remains the concurrency safeguard.

An empty preview list, or removing an existing entry, disables this HTTPS
preview mechanism only. It is not complete network isolation. Clipboard denial
does not report success: the dialog leaves the URL available for manual copying.

## Private preview browser authorization

Opening a private preview as a top-level HTTPS navigation returns to the
configured Codewire frontend. Signed-out users complete normal sign-in and
2FA before returning to the requested preview; signed-in authorized users
continue automatically, without a separate consent step. An encrypted,
five-minute continuation binds the preview host,
the full environment and port identities, the return path and a preview-host
nonce. Every start mints a fresh nonce in a cookie named for its challenge and
never adopts one the browser offers, because a preview page can write cookies
for its own host; concurrent tabs keep separate nonces. Starting this flow does
not allocate anonymous database rows.

The frontend's raw `/api/v1/preview-auth/authorize` transport keeps GET
read-only and auto-submits a same-origin POST using the normal host-only
account session, exact Origin and session-bound CSRF checks. A
one-use, 60-second code is posted in the body to the preview host's reserved
`/.codewire/preview-auth/callback`; it is never a query parameter. The callback
names its challenge, requires that challenge's host-only nonce, clears it, and
issues a separate Secure, HttpOnly
preview session cookie. Its authority lasts only while the originating account
session and current preview policy allow it; there is no independent one-hour
expiry. Preview traffic does not slide the account session. Consumed
authorization IDs remain until expiry, preventing a replay from minting another
code.

Each preview request checks the parent session, enabled account, exact target
and current audience/confidential-access policy. Logout or session expiry
invalidates preview access; deleting and recreating a port does not reuse its
old grant. Policy is checked again on use: callback issuance is not an atomic
transaction over every organization-membership or access-policy change.
Every preview host shares one site, so `SameSite` cannot stop another preview
from sending this browser's grant with its own scripts, images, frames or
credentialed fetches. A grant therefore authenticates only requests whose
`Sec-Fetch-Site` is `same-origin` or `none`, and top-level document
navigations; a browser without Fetch Metadata must send no Origin or this
preview's exact Origin. Unsafe cookie-authenticated requests also require the
exact preview Origin. In browsers with Fetch Metadata, a private preview cannot
be framed by another preview or called cross-origin with its grant; use a
public preview or a bearer credential for that. Older browsers without it
(Safari before 16.4) send no Origin on image, script or frame loads, so there
a grant still accompanies those. Private previews refuse service-worker
scripts: a worker could read the sign-in callback's one-use code. Non-navigation unauthenticated requests never enter
sign-in: they get `401` with `WWW-Authenticate: Bearer realm="Codewire
preview"` and a body saying to open the preview in a browser or send a
Codewire API key.

Codewire cookies and reserved Codewire headers never reach the application.
The proxy removes the Bearer credential it authenticated a request with, and
every Codewire API key (`Bearer cw_…`), including on public previews. Other
`Authorization` values belong to the application and are forwarded: Basic
authentication, and a bearer sent to a public preview or alongside a preview
grant. Do not send a Codewire session or OIDC token to a public preview; the
proxy cannot tell it from the application's own bearer without authenticating
every public request. Ordinary application cookies remain available. The
proxy drops `Set-Cookie` responses for Codewire-reserved names or for sibling
preview domains, and drops `Clear-Site-Data`, whose `cookies` directive would
clear every preview's cookies. Page script can still write site-wide cookies
through `document.cookie`; cookie lookup ignores unrelated pairs it cannot
parse, and only a duplicate of the exact grant or nonce name is rejected. A
very large planted Cookie header can still exceed the server's header limit
until those cookies expire. Listing the preview domains on the Public Suffix
List would make each preview its own site and remove these shared-site limits.
Private/confidential responses force non-cacheable browser and shared-cache
policy even if the application requests public caching. Public-preview caching
is otherwise unchanged.
Application redirects are returned to the browser unchanged; the proxy never
follows them into a different target on the application's behalf.

## Application WebSockets

Hosted preview URLs carry application WebSockets (`wss://`) — such as dev
server HMR, live reload, and real-time app sockets — over both the daemon
`ForwardTcp` loopback path and the legacy Pod-address fallback:

- **Handshake validation:** Only RFC 6455 `GET` upgrades with
  `Connection: Upgrade`, `Upgrade: websocket`, `Sec-WebSocket-Version: 13`, and
  a valid 16-byte base64 `Sec-WebSocket-Key` are upgraded; malformed WebSocket
  upgrade attempts fail closed with `400`. Upstream `101 Switching Protocols`
  responses must carry a matching `Sec-WebSocket-Accept`, `Connection: Upgrade`,
  and `Upgrade: websocket`; invalid `101` responses fail closed with `503`.
  Non-`101` upstream HTTP responses are returned to the caller as filtered HTTP
  responses without upgrading.
- **Authentication, origin, and policy:** WebSocket upgrades enforce the same
  host, target, reserved-port (`2222`, `5901`, `9222`, `38081`), visibility,
  confidential-storage, and organization-deletion checks as HTTP preview
  requests. Unauthenticated upgrades to private or confidential previews fail
  closed with `401` (`WWW-Authenticate: Bearer realm="Codewire preview"`), never
  a sign-in redirect. Cookie-authenticated WebSocket upgrades also require an
  exact preview `Origin` header (`https://{host}`) in addition to Fetch
  Metadata checks to prevent cross-site WebSocket hijacking.
- **Header sanitization:** Codewire credentials, reserved cookies,
  `x-codewire-*`, `Clear-Site-Data`, sibling-domain `Set-Cookie`, and all
  `Connection`-nominated hop-by-hop headers are stripped in both directions.
  The proxy emits exact `Connection: Upgrade` and `Upgrade: websocket` headers
  alongside the negotiated `Sec-WebSocket-*` headers (`Sec-WebSocket-Key`,
  `Sec-WebSocket-Version`, `Sec-WebSocket-Accept`, `Sec-WebSocket-Protocol`,
  and `Sec-WebSocket-Extensions`).
- **Active teardown and bounds:** Each open preview WebSocket holds a preview
  concurrency slot for its lifetime and stays bound to its originating session,
  port ID, and policy. Logout, session expiry, credential revocation, port
  deletion or recreation, access-policy tightening, Sandbox stop or
  hibernation, replica drain, or 30 minutes without traffic tear the tunnel
  down fail-closed, driven by live/revocation notifications and a 30-second
  revalidation backstop. Code:
  `crates/codewire-orchestration/src/api/preview/websocket.rs`.

## How the proxy reaches the app

The proxy sends each request through the environment's daemon (#4357).
- Each upstream connection is one `ForwardTcp` stream to the preview's port on the workload's loopback, `127.0.0.1` then `::1`, made as the workload user. A server bound only to loopback answers, and so does one on `0.0.0.0`.
- Connections are pooled per environment and port, for 30 seconds and eight at most, so a page's assets reuse them.
- The daemon channel for a forward has no request deadline; only connecting is bounded.
- A daemon without `forward.workload_loopback.v1`, in a Pod from before it, is reached at the Pod's own address, as before. The proxy asks each daemon once and reuses the answer for five minutes.
- Nothing listening on the port is a 503 (Service Unavailable, rather than 502, because the content network intercepts origin 502 responses and substitutes its own generic error page whereas 503 passes through verbatim). A non-browser client gets the plain-text body "preview backend unreachable: nothing in the sandbox listens on this port"; a top-level browser navigation (`GET` with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`, without `Upgrade`) gets a Codewire HTML page with the same 503 status telling the user nothing is listening on that port in this Sandbox, to start their server and reload, and how to check from `cw`. Other preview failures — an unreachable preview backend, or a Sandbox that is stopped, hibernated, waking from hibernate, or still starting — also return 503 with the same Codewire page shell in their own words for top-level browser navigations and keep their short plain-text body for non-browser clients. Each error page carries `Cache-Control: no-store`, `x-codewire-service: codewire-orchestration`, and a strict Content Security Policy loading styles and brand assets only from the configured frontend origin. The daemon refuses its platform listeners (2222, 38081). A request for a preview of port 5901 or 9222, published before those ports were reserved, is a 403 that says so; nothing is dialed.
- Code: `crates/codewire-orchestration/src/api/preview/upstream.rs`, `crates/codewire-orchestration/src/api/preview/error_page.rs`.

Storage is bounded per authenticated user/session and distinct preview scope.
Starting a challenge needs no account, so steering a signed-in browser through
eight challenges for previews it can open fills that session's quota for up to
five minutes; sign-in then reports `429` until they expire.
Repeated authorization of the same session and preview reissues the same
purpose-separated scoped capability, so browser restarts and out-of-order tab
responses cannot consume new grant slots. Authenticated requests also remove
bounded batches of expired challenges and grants whose parent sessions expired;
this is opportunistic cleanup, not a wall-clock deletion guarantee during
inactivity. Deleting a session or preview target cascades its grants.
Database digests replace raw codes, cookies and nonces. The short-lived callback
record still contains the application return path, including its query.
