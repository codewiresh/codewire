# Host credential proxy (`cw proxy`)

Running any local process, shell, container, or MCP server behind Codewire's
credential proxy without starting a VM (`docs/dev/SECRETS-AND-CREDENTIALS.md`,
"Host credential proxy"). Both `--local` and `--cloud` stores (and mixed
selections) use the same selection rules and plain/host-bound secret model as
`cw create`. The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-16. Local Linux (`--local`) UX/help/CA parity observed on a
built `cw` from `feat/7774-cw-proxy-ux-impl`; `--cloud` default-profile fallback,
macOS, and Docker bridge-mode `--bind container` are not yet observed.

| ID | Linux (`--local`) | Linux (`--cloud` / Dev) | macOS |
| --- | --- | --- | --- |
| `proxy-empty-refusal` | observed 2026-12-10 | observed 2026-12-10 | not yet observed |
| `proxy-local-run` | observed 2026-12-10 | n/a | not yet observed |
| `proxy-interception-refusal` | observed 2026-12-10 | observed 2026-12-10 | not yet observed |
| `proxy-serve-json` | observed 2026-12-10 | n/a | not yet observed |
| `proxy-cloud-run` | n/a | observed 2026-12-10 | not yet observed |
| `proxy-cloud-serve` | n/a | observed 2026-12-10 | not yet observed |
| `proxy-container-bind` | not yet observed | observed 2026-12-10 (`--network host`) | not yet observed |
| `proxy-env-file-and-optional-dash` | observed 2026-12-16 | n/a | not yet observed |
| `proxy-ca-and-npm-parity` | observed 2026-12-16 | n/a | not yet observed |
| `proxy-cloud-default-profile` | n/a | not yet observed | not yet observed |

## Before the walk

- **Local, Linux:** never walk against the workstation's own keyring. Use an
  isolated `HOME`, `XDG_RUNTIME_DIR` (`0700`), and `local_credential_store = "file"`
  in `$HOME/.codewire/config.toml` (`0600`), shutting down the isolated
  authority afterwards with `cw local-credential-authority-probe --shutdown`.
- **Cloud (Dev):** run through `CW_BIN=<built-cw> scripts/runtime/dev/with-dev-personal-walk.sh -- <command>`
  with synthetic, canary-marked values only. Delete every synthetic credential,
  profile, and secret afterwards by exact name/id.
- **Canaries:** never print real keys. Use synthetic canary strings and prove
  the real value never enters the child environment while the `cwp1_`
  placeholder does.

## `proxy-empty-refusal`: storing never attaches

- **Entry points:** `cw proxy run`, `cw proxy shell`, `cw proxy serve`.
- **States to exercise:** no `--profile`/`--secrets`/`--user-secrets`/`--org-secrets`
  and `--no-profile` in a directory without `codewire.yaml`.
- **Driving it:**
  1. `cw proxy run --no-profile -- true`
- **Proof:** exits non-zero and prints a refusal naming `--profile`,
  `--secrets`, `--user-secrets`, and `--org-secrets`.
- **Gotchas:** if the current directory has a `codewire.yaml` with secrets or
  credentials, run from an empty directory.
- **Observed:**
  - Linux (`--local`), 2026-12-10 (built `cw` from `feat/cw-proxy`): refused
    with `Nothing selected to proxy; pass --profile, --secrets, --user-secrets, or --org-secrets (or run in a directory with codewire.yaml)`.

## `proxy-local-run`: plain secrets, host-bound placeholders, provider placeholders, and cleanup

- **Entry points:** `cw proxy run --local`, `--dry-run`, `--trace`.
- **States to exercise:** a local secret project with one plain key
  (`PLAIN_CANARY`) and one host-bound key (`STRIPE_CANARY` bound to
  `api.stripe.com` with `--prefix sk_`), plus a local profile (`work`) holding
  a synthetic Anthropic API key; non-zero child exit code; post-exit cleanup.
- **Driving it:**
  1. Seed the isolated store (`cw secrets --local projects create demo`, set
     `PLAIN_CANARY` plain and `STRIPE_CANARY --host api.stripe.com --prefix sk_`,
     add synthetic `anthropic` key and bind to profile `work`).
  2. `cw proxy run --local --profile work --secrets demo --dry-run -- true`
  3. `cw proxy run --local --profile work --secrets demo -- sh -c 'env; openssl x509 -in "$NODE_EXTRA_CA_CERTS" -noout -text'`
  4. `cw proxy run --local --profile work --secrets demo -- sh -c 'exit 42'`
- **Proof:**
  - `--dry-run` lists `Profile: user/work (rev 1)`, `Secrets: demo`, and
    proxied hosts `api.anthropic.com` and `api.stripe.com`.
  - Inside the child: `PLAIN_CANARY` equals the plain canary; `STRIPE_CANARY`
    starts with `sk_cwp1_` and never contains the real canary;
    `ANTHROPIC_API_KEY` starts with `cwp1_` and never contains the real key;
    `HTTPS_PROXY` is `http://cw:<nonce>@127.0.0.1:<port>`; `SSL_CERT_FILE`
    points to `ca-bundle.pem`; `NODE_EXTRA_CA_CERTS` points to `ca.pem` whose
    X.509 `Name Constraints` is critical and permits only `DNS:api.anthropic.com`
    and `DNS:api.stripe.com`.
  - Step 4 exits with code `42`, and no `cwp-*` directory remains in
    `$XDG_RUNTIME_DIR`.
- **Gotchas:** `$XDG_RUNTIME_DIR` must be `0700`.
- **Observed:**
  - Linux (`--local`), 2026-12-10 (built `cw` from `feat/cw-proxy`, isolated
    file store): all checks passed; `PLAIN_CANARY` exact match,
    `STRIPE_CANARY=sk_cwp1_...`, `ANTHROPIC_API_KEY=cwp1_...`, X.509 critical
    Name Constraints exact (`api.anthropic.com`, `api.stripe.com`), exit code
    `42` preserved, and `cwp-*` session directory removed on exit.

## `proxy-interception-refusal`: real TLS interception and broker 403 refusal

- **Entry points:** `cw proxy run --trace` with `curl`.
- **States to exercise:** a child process sending a bound secret placeholder in
  the query string to its bound host (`https://api.stripe.com/v1/balance?leak=$STRIPE_CANARY`).
- **Driving it:**
  1. `cw proxy run --local --no-profile --secrets demo --trace -- sh -c 'curl -sS -i "https://api.stripe.com/v1/balance?leak=$STRIPE_CANARY"'`
- **Proof:**
  - `curl` completes `HTTP/1.1 200 Connection Established` and HTTP/2 TLS against
    the front door's ephemeral CA (trusted via `ca-bundle.pem`).
  - The broker refuses before dialing upstream with `HTTP/2 403`,
    `codewire-refusal: placeholder_outside_binding`, and a readable explanation.
  - `--trace` logs `[cw-proxy] intercepted api.stripe.com (requests=1, upgraded=0)`.
- **Gotchas:** none; the refusal happens inside the local broker without
  needing outbound internet access.
- **Observed:**
  - Linux (`--local`), 2026-12-10 (built `cw` from `feat/cw-proxy`): `curl`
    completed HTTP/2 TLS and received `HTTP/2 403` with
    `codewire-refusal: placeholder_outside_binding` and trace line
    `[cw-proxy] intercepted api.stripe.com (requests=1, upgraded=0)`.

## `proxy-serve-json`: foreground serve for containers and CI

- **Entry points:** `cw proxy serve --output json`.
- **States to exercise:** starting a foreground proxy, reading `session.env`,
  and terminating via `SIGTERM`.
- **Driving it:**
  1. Start `cw proxy serve --local --profile work --secrets demo --output json`.
  2. Read JSON (`proxy_url`, `ca_cert_path`, `ca_bundle_path`, `env_file`,
     `hosts`, `pid`) and verify `env_file` has mode `0600`.
  3. Send `SIGTERM` to `pid` and wait for exit.
- **Proof:** JSON contains all fields, `env_file` is `0600` while running, and
  `env_file` plus its session directory are removed after `SIGTERM`.
- **Gotchas:** none.
- **Observed:**
  - Linux (`--local`), 2026-12-10 (built `cw` from `feat/cw-proxy`): JSON
    emitted with all fields, `session.env` verified mode `600`, and session
    directory removed after `SIGTERM`.

## `proxy-cloud-run`: cloud delegation against Dev

- **Entry points:** `cw proxy run --cloud`.
- **States to exercise:** signed in to Dev as the synthetic personal-walk
  identity with a synthetic cloud profile (Anthropic API key) and a synthetic
  personal host-bound secret (`--user-secrets platform`); verify placeholder
  projection, name-constrained CA, real `curl` TLS interception + broker `403`
  refusal, and clean teardown.
- **Driving it:**
  1. Under `CW_BIN=<built-cw> scripts/runtime/dev/with-dev-personal-walk.sh --`,
     create a synthetic cloud Anthropic credential and profile, plus a
     synthetic personal host-bound secret on Dev.
  2. Run `cw proxy run --cloud --profile <profile> --user-secrets platform --dry-run -- true`.
  3. Run `cw proxy run --cloud --profile <profile> --user-secrets platform --trace -- sh -c '...'`
     checking `ANTHROPIC_API_KEY`, bound secret placeholder, CA Name
     Constraints, and a `curl` misuse refusal (`403`).
  4. Delete the synthetic profile, credential, and personal secret from Dev.
- **Proof:**
  - `--cloud` delegates through `OwnerLocalRuntimeAuthority` without creating a
    VM or Sandbox.
  - Child receives `cwp1_` placeholders (never real canary values), CA Name
    Constraints permit only the bound hosts, `curl` completes HTTP/2 TLS and
    receives `403`, and the session dir is removed on exit.
- **Gotchas:** keep the local credential authority isolated in a scratch
  `HOME`/`XDG_RUNTIME_DIR` with `local_credential_store = "file"`, while
  passing `CW_CONFIG_DIR` from `with-dev-personal-walk.sh` so `--cloud` uses
  the synthetic Dev login.
- **Observed:**
  - Linux (`--cloud` / Dev), 2026-12-10 (built `cw` from `feat/cw-proxy` under
    `with-dev-personal-walk.sh` against Dev): delegated without creating a VM
    or Sandbox; plain canary arrived plain, cloud personal bound secret arrived
    as `sk_cwp1_...`, cloud Anthropic API key arrived as `cwp1_...` (zero real
    canaries in child env), X.509 critical Name Constraints permitted
    `api.anthropic.com`, `api.github.com`, `api.stripe.com`, `github.com`, and
    `curl` received `HTTP/2 403` (`codewire-refusal: placeholder_outside_binding`,
    `codewire-request-id: f3a2ff50-c963-43e0-acbb-3d08b7177786`) with
    `[cw-proxy] intercepted api.stripe.com (requests=1, upgraded=0)`. All
    synthetic Dev credentials, profiles, and secrets were deleted afterwards
    and `cli_sign_in_ended=true` passed.
  - Linux (`--cloud` / Dev, live `200 OK` swap), 2026-12-10 (built `cw` from
    `feat/cw-proxy` after `FrontDoor::accept_to` destination-IP fix): bound a
    synthetic personal secret to `echo-walk.codewire-dev.sh` (`--prefix ew_`);
    child held only `ew_cwp1_...` while `curl -H "Authorization: Bearer $KEY"
    https://echo-walk.codewire-dev.sh/` returned `HTTP/2 200` with
    `authorization` SHA-256 matching `Bearer <canary>` (`request_id:
    5a1574006540423aaf8621c899e14fa7`), and `/echo` returned
    `["authorization", "[REDACTED]"]` (`request_id:
    dd6634fdfe6e4b89a96fe8a5552276d7`).

## `proxy-cloud-serve`: cloud serve against Dev

- **Entry points:** `cw proxy serve --cloud --output json`.
- **States to exercise:** foreground `--cloud` serve, `session.env` mode
  `0600`, and `SIGTERM` cleanup.
- **Driving it:**
  1. Under `with-dev-personal-walk.sh`, start `cw proxy serve --cloud --profile <profile> --output json`.
  2. Verify JSON fields and `0600` `session.env`, then `kill -TERM`.
- **Proof:** `proxy_url`, `ca_cert_path`, `ca_bundle_path`, `env_file`, and
  `hosts` match the cloud profile, and `SIGTERM` cleans up the session dir.
- **Gotchas:** same as `proxy-cloud-run`.
- **Observed:**
  - Linux (`--cloud` / Dev), 2026-12-10 (built `cw` from `feat/cw-proxy` under
    `with-dev-personal-walk.sh` against Dev): JSON emitted with `proxy_url`,
    `ca_cert_path`, `ca_bundle_path`, `env_file` (mode `600`), `hosts`, and
    `pid`, and session directory was removed after `SIGTERM`.

## `proxy-container-bind`: container-reachable `--bind container`

- **Entry points:** `cw proxy serve --bind container`.
- **States to exercise:** container on the host reaching `host.docker.internal`
  with `--env-file session.env` and mounted `ca-bundle.pem`.
- **Driving it:**
  1. Start `cw proxy serve --local --secrets demo --bind container --output json`.
  2. Run a container with `--add-host=host.docker.internal:host-gateway`,
     `--env-file`, and mounted `ca-bundle.pem`.
- **Proof:** container connects through `Proxy-Authorization`, completes TLS
  through the front door, and receives the expected response/refusal.
- **Gotchas:** Linux Docker requires `--add-host=host.docker.internal:host-gateway`
  (or `--network host` when the host firewall drops `docker0` bridge traffic to
  ephemeral host ports).
- **Observed:**
  - Linux (`--cloud` / Dev, Docker `--network host`), 2026-12-10 (built `cw`
    from `feat/cw-proxy`, `rust:1.100.1-trixie` container): `cw proxy serve
    --cloud --output json` with `--env-file session.env` and mounted
    `ca-bundle.pem`; container held only `ew_cwp1_...`, unauthenticated request
    received `HTTP/1.1 407 Proxy Authentication Required`, and authenticated
    `curl` to `https://echo-walk.codewire-dev.sh/echo` returned `HTTP/2 200`
    with exact `Bearer <canary>` SHA-256 and `["authorization", "[REDACTED]"]`
    (`request_id: 168f7fd7efe74fc380cf8a4e3cc81e94`). Bridge-mode
    `--bind container` on macOS/unfirewalled Linux not yet observed.

## `proxy-env-file-and-optional-dash`: `--env-file`, optional `--`, and two-tier `--dry-run`

- **Entry points:** `cw proxy run`, `cw proxy serve --dry-run`.
- **States to exercise:** running `cw proxy run` without `--`, loading
  repeatable `--env-file` defaults overridden by `-e`, previewing two-tier
  `--dry-run` output (proxied vs plain + `→` next command), and refusing
  misplaced `cw proxy` options written after `COMMAND`.
- **Driving it:**
  1. `cw proxy run --local --profile work --secrets demo --env-file .env.base --env-file .env.local -e LOG_LEVEL=debug --dry-run true`
  2. `cw proxy run --local --profile work --secrets demo --env-file .env.local -e LOG_LEVEL=debug env`
  3. `cw proxy run true --profile work` (refused with corrected command line)
  4. `cw proxy serve --local --profile work --secrets demo --dry-run`
- **Proof:**
  - Step 1 shows `Profile:`, `Secrets:`, `Proxied (cwp1_ placeholders — real keys stay outside):`, `Plain environment variables (readable by process):` with variable names and sources (never values), and a `→` next command.
  - Step 2 runs without `--`, injects `--env-file` defaults with `-e` winning over `--env-file`, and keeps `cwp1_` placeholders proxied.
  - Step 3 exits non-zero and prints the corrected command with `--profile work` before `true`.
  - Step 4 prints the two-tier `--dry-run` summary without starting a listener.
- **Observed:**
  - Linux (`--local`), 2026-12-16 (built `cw` from `feat/7774-cw-proxy-ux-impl`,
    isolated file store): two-tier `--dry-run` on both `run` and `serve` listed
    profile, secrets, proxied hosts/keys, plain variable names with sources
    (no values), and `->` next command; live `cw proxy run` without `--`
    preserved `--env-file` ordering and `-e` override precedence while keeping
    `STRIPE_CANARY=sk_cwp1_...` and `ANTHROPIC_API_KEY=cwp1_...` proxied; and
    `cw proxy run true --profile work` refused with the exact corrected command.

## `proxy-ca-and-npm-parity`: Linux `SSL_CERT_DIR`, `NODE_USE_ENV_PROXY`, and scoped Git `sslCAInfo`

- **Entry points:** `cw proxy run --local`, `cw proxy serve --bind container`.
- **States to exercise:** Linux host `cw proxy run` publishing single-path
  `SSL_CERT_DIR` (`<session>/ca.d`), `NODE_USE_ENV_PROXY=1`, `REQUESTS_CA_BUNDLE`,
  scoped Git `http.https://<host>/.sslCAInfo`, and `CARGO_NET_GIT_FETCH_WITH_CLI=true`,
  plus `cw proxy serve --bind container` printing the ready-to-paste `→ docker run`
  command with `SSL_CERT_FILE` (and no `SSL_CERT_DIR`) in `session.env`.
- **Driving it:**
  1. `cw proxy run --local --profile work --secrets demo sh -c 'env | sort'`
  2. `cw proxy serve --local --bind container --profile work --secrets demo`
- **Proof:**
  - Step 1 sets `SSL_CERT_DIR=<session>/ca.d` (no global `SSL_CERT_FILE` unless inherited from parent), `NODE_USE_ENV_PROXY=1`, `REQUESTS_CA_BUNDLE=<ca-bundle.pem>`, `GIT_CONFIG_KEY_*=http.https://<host>/.sslCAInfo` (no `GIT_SSL_CAINFO`), and `CARGO_NET_GIT_FETCH_WITH_CLI=true`.
  - Step 2 prints a ready-to-paste `→ docker run --rm --add-host=host.docker.internal:host-gateway` command mounting only `ca.pem` and `ca-bundle.pem` read-only, and `session.env` sets `SSL_CERT_FILE` without `SSL_CERT_DIR`.
- **Observed:**
  - Linux (`--local`), 2026-12-16 (built `cw` from `feat/7774-cw-proxy-ux-impl`,
    isolated file store): live `cw proxy run` set `SSL_CERT_DIR=<session>/ca.d`
    (no global `SSL_CERT_FILE`), `NODE_USE_ENV_PROXY=1`, `REQUESTS_CA_BUNDLE`,
    scoped `http.https://api.anthropic.com/.sslCAInfo` and
    `http.https://api.stripe.com/.sslCAInfo` (no `GIT_SSL_CAINFO`), and
    `CARGO_NET_GIT_FETCH_WITH_CLI=true`; `cw proxy serve --bind container`
    printed the ready-to-paste `-> docker run --rm --add-host=host.docker.internal:host-gateway`
    command mounting only `ca.pem` and `ca-bundle.pem` read-only, wrote
    `SSL_CERT_FILE` without `SSL_CERT_DIR` in `session.env`, and cleaned up on
    `SIGTERM`.

## `proxy-cloud-default-profile`: `--cloud` default profile fallback

- **Entry points:** `cw proxy run --cloud --dry-run`.
- **States to exercise:** signed in to Dev with a default cloud profile and no
  `--profile` flag passed.
- **Driving it:**
  1. Under `with-dev-personal-walk.sh` with a synthetic default cloud profile,
     run `cw proxy run --cloud --dry-run true`.
- **Proof:** resolves the cloud default profile automatically instead of
  failing with an empty-selection error.
- **Observed:** not yet observed.
