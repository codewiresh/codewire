# Registry (Docker/OCI) credentials

A user can save Docker/OCI registry credentials (Docker Hub, GHCR, or a private
registry) as Codewire credentials and use them for `docker pull`,
`docker build`, and `docker push` inside a Sandbox or local VM, and for
platform-side custom image pulls, without the real credential or any issued
bearer token ever entering the environment (#5967). The rules are in
[`docs/dev/SECRETS-AND-CREDENTIALS.md`](../dev/SECRETS-AND-CREDENTIALS.md),
"Registry (Docker/OCI) credentials (#5967)". The format is in
[README.md](README.md).

## Where it stands

Updated 2026-12-02. Written first for #5967; every step is not yet observed.

| ID | Linux local VM | macOS local VM | Dev | Production |
| --- | --- | --- | --- | --- |
| `registry-workspace-token-flow` | not yet observed | not yet observed | not yet observed | not yet observed |
| `registry-workspace-basic-only` | not yet observed | not yet observed | not yet observed | not yet observed |
| `registry-token-isolation-and-revocation` | not yet observed | not yet observed | not yet observed | not yet observed |
| `registry-own-login-refused` | not yet observed | not yet observed | not yet observed | not yet observed |
| `registry-platform-pull-standard` | n/a | n/a | not yet observed | not yet observed |
| `registry-platform-pull-kata` | n/a | n/a | not yet observed | not yet observed |

## Before the walk

- **Fixtures:** a private OCI registry fixture with a separate token endpoint
  (matching Docker Hub / GHCR's `WWW-Authenticate: Bearer` flow), a Basic-only
  private registry fixture, and an unbound host `OTHER` that records received
  `Authorization` headers by SHA-256 digest only.
- **Canary credential:** a synthetic password/token never printed or logged,
  verified inside the guest with the `no-token-at-rest` scan of
  [network-and-egress.md](network-and-egress.md).
- **Enrollment commands:** Slice 1 delivers the access-layer binding model,
  front-door token-exchange engine, managed `~/.docker/config.json` /
  `docker-credential-codewire` protocol, and `/etc/docker/certs.d/<host>/ca.crt`
  trust publisher; `cw credentials add registry` enrollment, storage, and
  profile wiring land in the next slice (no command yet; tracked in #5967).

## `registry-workspace-token-flow`: pull, build, and push through the front door with held bearer tokens

- **Entry points:** `cw credentials --cloud|--local add registry` (no command
  yet; #5967), profile selection, `docker pull`, `docker build`, `docker push`
  inside the environment.
- **States to exercise:** Docker Hub preset (`registry-1.docker.io` +
  `https://auth.docker.io/token`), GHCR preset (`ghcr.io` +
  `https://ghcr.io/token`), public anonymous pull on the same bound registry,
  and blob redirect to an unbound CDN host.
- **Driving it:**
  1. Enroll a registry credential with the canary secret and select it in a
     profile, then start an environment with that profile.
  2. Inside the environment, inspect `~/.docker/config.json`, run
     `docker-credential-codewire get`, and verify
     `/etc/docker/certs.d/<host>/ca.crt` exists only for bound registry hosts.
  3. Run `docker pull`, `docker build`, and `docker push` against the private
     repository, plus an anonymous `docker pull` of a public image.
- **Proof:**
  - `docker-credential-codewire get` returns the non-secret username and a
    `cwp1_` placeholder, never the canary; `store`, `erase`, and `list` are
    refused.
  - The token endpoint receives Basic auth with the canary, and the guest
    receives only a `cwp1_` token placeholder in the JSON token response, never
    the real issued bearer token.
  - The registry receives `Authorization: Bearer <real token>`, the pull/push
    succeeds, and neither the canary nor the issued bearer token appears
    anywhere in the guest filesystem, environment, or logs.
  - One closed audit line is recorded for token issue and each registry swap,
    naming the credential ID, host, repository scope, and outcome without any
    token or secret.
- **Gotchas:** `dockerd` ignores `NODE_EXTRA_CA_CERTS`; TLS trust comes solely
  from `/etc/docker/certs.d/<host>/ca.crt`.
- **Observed:**
  - Linux local VM, macOS local VM, Dev, Production: not yet observed.

## `registry-workspace-basic-only`: Basic-only private registry without a token endpoint

- **Entry points:** `cw credentials add registry` without `--token-endpoint`
  (no command yet; #5967), `docker pull` / `docker push`.
- **States to exercise:** valid Basic swap on bound registry host; Basic
  placeholder sent to a non-bound host or wrong header refused.
- **Driving it:**
  1. Enroll a Basic-only registry credential for a private registry host and
     select it in a profile.
  2. Pull an image from the private registry inside the environment.
- **Proof:** the front door swaps `Authorization: Basic <username>:<canary>`
  only on the bound registry host, redacts any echoed secret from response
  headers and body, and refuses the placeholder in any other header, query
  string, or body.
- **Gotchas:** when `token_endpoint` is configured, sending the static Basic
  placeholder directly to a registry path is refused
  (`placeholder_outside_binding`).
- **Observed:**
  - Linux local VM, macOS local VM, Dev, Production: not yet observed.

## `registry-token-isolation-and-revocation`: token placeholder bounds, TTL cap, and immediate revocation

- **Entry points:** front-door proxy, credential revocation / deletion.
- **States to exercise:** token placeholder replayed on another bound host,
  token placeholder after TTL (`min(expires_in, 300s)`), token placeholder after
  epoch restart, and token placeholder after credential revocation.
- **Driving it:**
  1. Capture a `cwp1_` token placeholder returned by the token endpoint inside
     the environment.
  2. Replay it against a second bound host, after expiry, after restarting the
     environment (new epoch), and after revoking the credential.
- **Proof:**
  - Presenting the token placeholder on a host it was not issued for returns
    `403` and is never forwarded.
  - An expired or post-epoch-restart token placeholder returns `401
    Unauthorized` (never forwarded), causing `dockerd` to re-authenticate.
  - Revoking the credential immediately purges held tokens and refuses the next
    request even within the 300 s token TTL.
- **Gotchas:** a `WWW-Authenticate` challenge pointing to an unbound realm host
  is never followed by the proxy.
- **Observed:**
  - Linux local VM, macOS local VM, Dev, Production: not yet observed.

## `registry-own-login-refused`: hosted Sandbox refuses a guest's own `docker login` on a bound registry host

- **Entry points:** `docker login` or direct HTTP request carrying a
  non-Codewire `Authorization` header inside a hosted Sandbox.
- **States to exercise:** unauthenticated `/v2/` challenge probe allowed;
  non-Codewire Basic or Bearer credential refused (`403
  selected_credential_only`).
- **Driving it:**
  1. Inside a hosted Sandbox with a bound registry credential, send an
     unauthenticated `GET /v2/` probe (allowed) and a request carrying a
     separate non-Codewire `Authorization: Basic` header to the same host.
- **Proof:** the unauthenticated `/v2/` probe receives the registry's `401
  WWW-Authenticate` challenge; the request carrying a non-Codewire credential
  header is refused with `403` and `Codewire-Refusal: selected_credential_only`.
- **Gotchas:** locally, a non-Codewire credential follows the environment's
  network policy rather than `selected_credential_only`.
- **Observed:**
  - Linux local VM, macOS local VM, Dev, Production: not yet observed.

## `registry-platform-pull-standard`: private custom image on `standard` runtime

- **Entry points:** `cw create --image <private-ref> --profile <profile>` (no
  command yet for private registry auth; #5967, #6896).
- **States to exercise:** first private pull, repeat boot from sealed per-Sandbox
  `image.raw`, and shared-cache manifest `HEAD` refusal after revocation.
- **Driving it:**
  1. Create a `standard` Sandbox referencing a private OCI image whose host is
     bound by the selected profile's registry credential.
  2. Revoke the credential and verify a second environment cannot reuse any
     cached private-image disk without passing a fresh manifest `HEAD`.
- **Proof:** the Sandbox boots the private image without the registry
  credential ever entering the workspace guest; after revocation, a new
  environment is refused before reusing any cached disk.
- **Gotchas:** any error, timeout, or non-2xx on the manifest `HEAD` refuses
  cache reuse.
- **Observed:**
  - Dev, Production: not yet observed.

## `registry-platform-pull-kata`: private custom image on Kata (`commodity`) runtime

- **Entry points:** `cw create --image <private-ref> --profile <profile>` on
  Kata (no command yet; #5967).
- **States to exercise:** Pod-owned one-host pull Secret created and garbage
  collected; second environment without the credential on the same node refused
  via `imagePullPolicy: Always`.
- **Driving it:**
  1. Create a Kata Sandbox referencing a private image with a selected registry
     credential, then delete it and verify the pull Secret is removed.
  2. Attempt to create a second Kata Sandbox referencing the same private image
     on the same node without selecting the registry credential.
- **Proof:** the pull Secret contains only the one registry host, carries an
  `ownerReference` to the Pod, is unreadable by sandbox identities, and
  admission pins `imagePullPolicy: Always` so the second Sandbox without the
  credential cannot start the cached image.
- **Gotchas:** `imagePullPolicy: IfNotPresent` would bypass re-authentication
  against the node's image cache and must be refused by admission.
- **Observed:**
  - Dev, Production: not yet observed.
