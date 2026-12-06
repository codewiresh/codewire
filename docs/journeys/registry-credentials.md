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

Updated 2026-12-06. CLI/API enrollment, profile binding, dashboard
`/settings/credentials/` SSR and redesigned `add-registry` form (`#7224`), and
the `docker-credential-codewire` helper protocol were walked on Dev
(`6435ddca96` and `224d1a029f`) and isolated Linux local (`cw 0.1.0` from
`ee064e01c8`, `#5967`); all six end-to-end runtime journey rows remain not yet
observed pending Slice 3 guest/platform wiring (details under each step and on
`#5967`, `#7224`).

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
- **Enrollment commands:** Slice 1 (`#6912`) delivered the access-layer binding
  model, front-door token-exchange engine, managed `~/.docker/config.json` /
  `docker-credential-codewire` protocol, and `/etc/docker/certs.d/<host>/ca.crt`
  trust publisher; Slice 2 (`#7052`) delivered `cw credentials --cloud add
  registry` (`--preset docker-hub|ghcr` or `--host` / `--token-endpoint` /
  `--username`), `cw credentials --cloud --profile <name> set|unset registry`,
  and the dashboard `/settings/credentials/` add-registry dialog and profile
  checkboxes. Local storage (`--local`) does not yet store registry credentials,
  and guest `/usr/local/bin/docker-credential-codewire` symlink +
  `/etc/docker/certs.d/<host>/ca.crt` runtime publication belong to Slice 3
  (`#5967`).

## `registry-workspace-token-flow`: pull, build, and push through the front door with held bearer tokens

- **Entry points:** `cw credentials --cloud add registry`, dashboard
  `/settings/credentials/`, profile selection (`cw credentials --cloud --profile
  <name> set registry`), `docker pull`, `docker build`, `docker push` inside the
  environment (`--local` storage not yet wired; #5967).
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
  - Dev (`6435ddca96`, 2026-12-06, `#5967`): **not yet observed** end-to-end.
    CLI `cw credentials --cloud add registry` (`--preset ghcr`, `--preset
    docker-hub`, and custom `--host` + `--token-endpoint`), host normalization,
    invalid host/endpoint and `rotate` refusals, profile `set`/`unset registry`
    and same-host conflict refusal, and dashboard `/settings/credentials/` SSR
    (zero secret bytes rendered) were observed working. Sandbox creation with a
    registry profile failed at `6435ddca96` with `profile entry is unsupported
    or unauthorized` (missing `bound_entries` in `authorized_credentials`;
    fixed for `#5967`), and `identity.codewire-dev.sh` was accepted because
    `CredentialMutationOwner` did not wire deployment `ReservedHosts` (also
    fixed for `#5967`). Live pull/build/push also awaits guest
    `/usr/local/bin/docker-credential-codewire` symlink and
    `/etc/docker/certs.d/<host>/ca.crt` runtime wiring.
  - Linux local (`cw 0.1.0` from `ee064e01c8`, 2026-12-06, `#5967`): **not yet
    observed** end-to-end. In an isolated private Secret Service root, `--local
    add registry` and `--local --profile ... set|unset registry` refused with
    explicit `--cloud` guidance leaving the local store empty, and
    `cw __docker-credential-codewire` plus `argv[0]`
    `docker-credential-codewire` symlink dispatch returned `cwp1_` placeholders
    for bound hosts (`index.docker.io`, `docker.io`, `registry-1.docker.io`,
    `ghcr.io`) while refusing unbound hosts and `store`/`erase`/`list`. Local
    VM runtime wiring is not yet implemented.
  - macOS local VM, Production: not yet observed.

## `registry-workspace-basic-only`: Basic-only private registry without a token endpoint

- **Entry points:** `cw credentials --cloud add registry` without
  `--token-endpoint`, dashboard `/settings/credentials/` (Custom private
  registry with blank token endpoint), `docker pull` / `docker push`.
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
  - Dev (`6435ddca96`, 2026-12-06, `#5967`): **not yet observed** end-to-end.
    Dashboard `POST /settings/credentials/_actions/credentials/registry/add`
    enrolled a Basic-only custom host (`Echo-Walk.Codewire-Dev.SH` normalized
    to `echo-walk.codewire-dev.sh`) and listed it without leaking secret bytes;
    non-interactive CLI `cw credentials --cloud add registry` without
    `--token-endpoint` failed at `ee064e01c8` by prompting for the optional
    token endpoint, and was verified succeeding non-interactively against Dev
    with the fix on this branch (host normalized to `echo-walk.codewire-dev.sh`,
    no `token_endpoint`, and invalid `--host` errors unmasked). Live Sandbox
    Basic swap and redaction were blocked on Dev by `profile entry is
    unsupported or unauthorized` on `cw create` (fixed for `#5967`, awaiting
    Dev rollout).
  - Dev (`224d1a029f`, `codewire/deploy` `acfb4936`, `promote-dev` `99548`,
    2026-12-06, `#7224`): dashboard `/settings/credentials/` redesigned
    Add-registry modal walked in headless Chromium via
    `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1` at
    desktop `1440×900` and mobile `390×844` (plus JavaScript-disabled SSR):
    zero `<details>` disclosure toggles; Docker Hub default hid and disabled
    custom host/token-endpoint inputs with preset labels, hints, and expiry
    visible and zero horizontal overflow or page errors; switching to GHCR
    updated labels/hints cleanly; switching to Custom auto-revealed required
    `#registry-hosts` and optional `#registry-token-endpoint`, and switching
    back to Docker Hub disabled hidden custom inputs and excluded
    `registry_hosts`/`token_endpoint` from `FormData`; desktop submission
    enrolled synthetic Basic-only custom registry `walk-7224-1796590741220`
    (`echo-walk.codewire-dev.sh`), confirmed listed with zero canary bytes in
    the DOM, and deleted cleanly via `cw credentials --cloud delete`; with
    JavaScript disabled, custom fields rendered visible and enabled and
    `#registry-expiry` rendered `type="datetime-local"`.
  - Linux local VM, macOS local VM, Production: not yet observed.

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
