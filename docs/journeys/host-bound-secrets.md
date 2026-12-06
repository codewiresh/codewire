# Host-bound application secrets

An application secret bound to hosts reaches the environment as a
placeholder, and the front door swaps in its value only on a request to
those hosts (#4003). The rules are in
[`docs/dev/SECRETS-AND-CREDENTIALS.md`](../dev/SECRETS-AND-CREDENTIALS.md),
"Host-bound application secrets". This journey was written before the code,
and the flags in it are the ones that section proposes; the exact output
comes with the CLI and dashboard designs. The format is in
[README.md](README.md).

## Where it stands

Updated 2026-11-28. Observed through `cw` on Linux local VM and Dev hosted
Sandbox (`#4003`), except the gaps noted in each section; macOS local VM,
Production, and `secret-dashboard` (held for the owner's "land it") are not
yet observed.

| ID | Linux local VM | macOS local VM | Dev | Production |
| --- | --- | --- | --- | --- |
| `secret-plain` | observed 2026-11-28 (`cw --local`, `#4003`) | not yet observed | observed 2026-11-28 (`cw --cloud`, `#4003`) | not yet observed |
| `secret-bound` | observed 2026-11-28 (`cw --local`, default, `X-Api-Key/none`, `--basic`, `#4003`) | not yet observed | observed 2026-11-28 (`cw --cloud`, default, `X-Api-Key/none`, `--basic`, `bound_host_reserved`, `#4003`) | not yet observed |
| `secret-echo-redacted` | observed 2026-11-28 (`cw --local`, `#4003`) | not yet observed | observed 2026-11-28 (`cw --cloud`, `#4003`) | not yet observed |
| `secret-hint` | observed 2026-11-28 (`cw --local` + `cw --local policy log`, `#4003`) | not yet observed | partly observed 2026-11-28 (`cw --cloud` 403 hints; hosted `cw policy log` not yet, `#4003`) | not yet observed |
| `secret-reentry` | observed 2026-11-28 (`cw secrets --local`, `#4003`) | not yet observed | partly observed 2026-11-28 (admin `A`; member `M` not yet, `#4003`) | not yet observed |
| `secret-host-change` | observed 2026-11-28 (`cw --local` + `restart` + Condition A, `#4003`) | not yet observed | observed 2026-11-28 (`cw --cloud` + `stop`/`start` + Condition A, `#4003`) | not yet observed |
| `secret-host-conflict` | partly observed 2026-11-28 (duplicate host + 17 hosts on create; source-change / newly-reserved not yet, `#4003`) | not yet observed | partly observed 2026-11-28 (duplicate host + 17 hosts on create; credential conflict / `cw start` / source-change / newly-reserved not yet, `#4003`) | not yet observed |
| `secret-platform-record` | partly observed 2026-11-28 (steps 1–4 + `bound_secret_record_stale`; VM checkpoint restore sub-step not yet, `#4003`) | not yet observed | n/a | n/a |
| `secret-preset` | partly observed 2026-11-28 (`presets` JSON + `stripe` with `--prefix` override; remaining rows not yet, `#4003`) | not yet observed | partly observed 2026-11-28 (`stripe` with `--prefix` override; remaining rows not yet, `#4003`) | not yet observed |
| `secret-dashboard` | n/a | n/a | not yet observed | not yet observed |

## Before the walk

- **The fixture.** An HTTPS endpoint on Dev, at a public name with a
  publicly trusted certificate, checked into the infrastructure repository
  (`codewire-walk-echo`, Dev only). Every reply carries a request ID and
  SHA-256 digests of the headers, query and body it received, never a value,
  so a walk compares them with its canary's digests; `/echo` also returns
  the headers as received, and `/requests` lists the last requests'
  digests. Cookies are never echoed or recorded. Below,
  `FIXTURE` is its host name and `OTHER` a second host the walk controls
  that the binding doesn't name.
- **A canary value.** A synthetic, canary-marked value, never a real key,
  made in the walk's scratch directory and passed on stdin. The walk greps
  for it; it is never printed.
- **Accounts.** On Dev, two walk accounts in one organization: A, an admin,
  and M, a member. A scratch `cw` home for each (`HOME` and `CW_CONFIG_DIR`
  under the walk's scratch directory). Remove every secret, project and
  environment the walk makes by exact name afterwards.
- **Where.** A Linux local VM, a macOS local VM, and a hosted Sandbox on Dev.
  Fake credentials and the echo demonstrations run only inside a Codewire
  VM or Sandbox, never on the walker's computer.
- **Linux local keyring isolation (#5255).** A scratch `HOME` alone does not
  keep `cw secrets --local` out of the host desktop keyring. For synthetic
  canaries, set `local_credential_store = "file"` in a `0600`
  `$HOME/.codewire/config.toml` and unset `DBUS_SESSION_BUS_ADDRESS`, or run
  inside a private D-Bus / Secret Service session
  (`scripts/ci/verify/lib/local-smoke-isolation.sh` or `dbus-run-session`; see
  `docs/dev/LINUX-LOCAL-VMS.md`). Never script or loop against the host Secret
  Service (#5256).
- **A network policy** that allows `FIXTURE` and `OTHER` on 443.
- **What to record:** `cw version`, the source Dev was running, and the
  fixture's request IDs.

## `secret-plain`: a secret with no hosts behaves as today

- **Entry points:** `cw secrets set`, `cw create --secrets`, the dashboard's
  secrets page.
- **States to exercise:** a plain project secret, a plain personal secret.
- **Driving it:**
  1. `cw secrets --cloud --project=walk set PLAIN_TOKEN < canary` and
     `cw create --secrets walk walk-plain`.
  2. Inside: `printenv PLAIN_TOKEN | sha256sum`, and a request to
     `https://FIXTURE/` with it in `Authorization`.
- **Proof:** the hash inside equals the canary's hash, and the fixture
  recorded the canary as sent. No front door binds `FIXTURE`: the
  fixture's own certificate is seen inside (`openssl s_client` prints its
  issuer, not the environment's CA).
- **Gotchas:** compare hashes, never print the value.
- **Observed:**
  - Linux local VM, 2026-11-28 (`cw 0.1.0` built from `3b59151707` with the
    local client switch enabled, `#4003`): `PLAIN_TOKEN` SHA-256 inside the
    VM matched the canary, `openssl s_client` against
    `echo-walk.codewire-dev.sh` showed `Let's Encrypt` (`CN=YE1`), and the
    fixture recorded the plain canary
    (`request_id=0f2aa2f73d224b49aa1d0c92713552a4`).
  - Dev hosted Sandbox, 2026-11-28 (`cw 0.1.0` built from `c39331199b` with
    the local client switch enabled; Dev promoted source `fd66be8f0889` with
    `pod-runtime` `sha256:0e6619f7a385404930174240404153b5f45701357c019a00d5d4172609418fb1`
    on `6.18.48-codewire4`, `#4003`): `PLAIN_TOKEN` SHA-256 matched the
    canary, `openssl s_client` showed `Let's Encrypt` (`CN=YE1`), and the
    fixture recorded the plain canary
    (`request_id=940a142606cb478ebd963231f3d664df`).
  - macOS local VM, Production, and dashboard entry point: not yet observed.

## `secret-bound`: the environment sees a placeholder, and only the bound host gets the value

- **Entry points:** `cw secrets set --host`, `cw create --secrets`.
- **States to exercise:** a project secret on a hosted Sandbox; a local
  personal secret and a platform project secret on each local VM; the
  `header` presentation with the default and with `--header X-Api-Key
  --scheme none`; `basic` for Git over HTTPS to `FIXTURE`.
- **Driving it:**
  1. `cw secrets --cloud --project=walk set FANCY_TOKEN --host FIXTURE --prefix ft_ < canary`.
  2. `cw create --secrets walk walk-bound`, then inside:
     `printenv FANCY_TOKEN`.
  3. `curl -H "Authorization: Bearer $FANCY_TOKEN" https://FIXTURE/` and the
     same to `https://OTHER/`.
- **Proof:**
  - inside, `FANCY_TOKEN` is `ft_cwp1_` and 43 characters, and the canary
    is nowhere in the environment: not in `/proc/*/environ`, the
    environment's files or its logs (the `no-token-at-rest` scan of
    [network-and-egress.md](network-and-egress.md), with the canary added);
  - the fixture's record for the request ID shows `Bearer` and the canary;
  - `OTHER` recorded the placeholder, never the canary;
  - a second environment from the same source has a different placeholder.
  - `cw secrets --cloud --project=walk list` shows `FIXTURE` beside
    `FANCY_TOKEN`, and `plain` beside `PLAIN_TOKEN`;
  - binding a host the deployment serves itself, such as its registry, is
    refused with `bound_host_reserved`;
  - on a hosted Sandbox whose front door doesn't say it serves bound-secret
    routes, as every `cw-egress` until the swap ships, `cw create` ends with
    `front_door_hosts_unserved` and a sentence naming `FIXTURE`, and the
    environment is removed; nothing is bound and no value is projected.
- **Gotchas:** `OTHER` must be a host the walk reads, so its record proves
  what was sent. A request to `OTHER` isn't intercepted, so Codewire logs
  nothing for it.
- **Observed:**
  - Linux local VM, 2026-11-28 (`cw 0.1.0` built from `3a68522c51` /
    `c39331199b` with the local client switch enabled and `#6705` initramfs,
    `#4003`): bound-secret-only VM (`--no-profile`) set
    `SSL_CERT_DIR=/etc/ssl/certs:/run/codewire-host/egress-ca.d`, projected
    `ft_cwp1_` + 43 chars (length 51) with zero canary in `/proc/*/environ`,
    swapped the canary at `echo-walk.codewire-dev.sh`
    (`request_id=89561b7da43d4d70b46d115bd13d2734`), sent only the
    placeholder to unbound `httpbin.org`, gave a second VM a distinct
    placeholder, and swapped `--header X-Api-Key --scheme none`
    (`request_id=0281e25e94784e2a83e6813533f43440`) and `--basic`
    (`x-access-token:<value>`, `request_id=581ec011c3c34f8e9da56663149b4dd8`).
    Provider host `api.openai.com` was refused.
  - Dev hosted Sandbox, 2026-11-28 (`cw 0.1.0` built from `c39331199b` with
    the local client switch enabled; Dev promoted source `fd66be8f0889`,
    `pod-runtime` `sha256:0e6619f7a385404930174240404153b5f45701357c019a00d5d4172609418fb1`
    on `6.18.48-codewire4`, `cw-egress`
    `sha256:9517e4ed3877ea9cf2c924a05c008cd9ba9340390a366361b778455c1f2e245d`,
    `#4003`): unassisted `--no-profile` Sandbox created in 0.6 s with
    `SSL_CERT_DIR=/etc/ssl/certs:/codewire/run/egress-trust/ca.d`, projected
    `ft_cwp1_` + 43 chars (length 51) with zero canary in `/proc/*/environ`,
    swapped the canary at `echo-walk.codewire-dev.sh`
    (`request_id=64d5c9ff52fc48dca7589e9743ca1bdd`), sent only the
    placeholder to unbound `httpbin.org`, gave a second Sandbox a distinct
    placeholder, listed `echo-walk.codewire-dev.sh` beside `FANCY_TOKEN` and
    `plain` beside `PLAIN_TOKEN`, refused `identity.codewire-dev.sh` and the
    deployment's registry with `bound_host_reserved` and `api.openai.com` as
    a provider host, and swapped `--header X-Api-Key --scheme none`
    (`request_id=dd2ddd85fe6947fc91543641e541f561`) and `--basic`
    (`request_id=45cded26e5cf488091fa2345d4a40955`). Prior to rolling out
    `#6636`, pre-`#6480` `cw-egress` on Dev was also observed refusing
    `BindWorkspace` with `front_door_hosts_unserved` naming
    `echo-walk.codewire-dev.sh` (which led to `#6723` so `access_ready` ends
    immediately on recorded first-bind refusals).
  - macOS local VM and Production: not yet observed.

## `secret-echo-redacted`: an echo of the header comes back redacted

- **Driving it:** inside `walk-bound`,
  `curl -H "Authorization: Bearer $FANCY_TOKEN" https://FIXTURE/echo`.
- **Proof:** the reply holds no canary, in its raw, JSON-escaped, percent or
  base64 forms, and the fixture's record shows the canary was sent.
- **Observed:**
  - Linux local VM, 2026-11-28 (`cw 0.1.0` from `3a68522c51`, `#4003`):
    `/echo` reply contained neither raw nor base64 canary while the fixture
    digest confirmed the canary was sent
    (`request_id=7d2882bfce184a7d86a278555fc065a2`).
  - Dev hosted Sandbox, 2026-11-28 (Dev promoted source `fd66be8f0889`,
    `#4003`): `/echo` reply contained neither raw nor base64 canary while the
    fixture digest confirmed the canary was sent
    (`request_id=961eecb0f254417e9adf9d0349bfd104`).
  - macOS local VM and Production: not yet observed.

## `secret-hint`: a placeholder outside its binding is refused, with the command that fixes it

- **Driving it:** inside `walk-bound`, send the placeholder to `FIXTURE` in
  `X-Api-Key`, then in the query string (`?key=$FANCY_TOKEN`), then in a JSON
  body.
- **Proof:**
  - each is answered 403 with `Codewire-Refusal: placeholder_outside_binding`,
    and the fixture recorded none of them;
  - the header case's `Fix:` line is the exact `cw secrets --cloud
    --project=walk set FANCY_TOKEN --host FIXTURE --header X-Api-Key
    --scheme none`, and
    says it asks for the value again;
  - the query and body cases say Codewire can't protect a value sent
    there and that a plain secret is readable by every process in the
    environment, and never advise making it plain;
  - `cw policy log` shows the same refusals and hints, with no value;
  - the binding is unchanged afterwards (`cw secrets … list`).
- **Observed:**
  - Linux local VM, 2026-11-28 (`cw 0.1.0` from `c39331199b` including
    `#6707`, `#4003`): `X-Api-Key`, query string (`?key=`), and JSON body
    each returned `403` with `Codewire-Refusal: placeholder_outside_binding`
    (`Fix:` command on header case, no `--plain` on query/body) and zero
    canary; `cw --local policy log` recorded
    `echo-walk.codewire-dev.sh tcp 443 secret sent outside its binding` with
    no value.
  - Dev hosted Sandbox, 2026-11-28 (Dev promoted source `fd66be8f0889`,
    `#4003`): `X-Api-Key`, query string, and JSON body each returned `403`
    with `Codewire-Refusal: placeholder_outside_binding` (`Fix:` command on
    header case, no `--plain` on query/body) and zero canary; hosted
    `cw policy log` not yet observed.
  - macOS local VM and Production: not yet observed.

## `secret-reentry`: a shared secret's binding can't be redirected without its value

- **States to exercise:** A (admin) on the project secret; M (member).
- **Driving it:**
  1. As A, with no value on stdin:
     `cw secrets --cloud --project=walk set FANCY_TOKEN --host OTHER`, then
     `--header X-Other`, then `--plain`, then replacing `FIXTURE` with
     `OTHER` in one request, then a `--preset` whose header differs.
  2. As A, `--remove-host` of one of two hosts, and `--prefix sk_`, with no
     value.
  3. As M, any binding change.
  4. As A, rename the bound `FANCY_TOKEN`.
- **Proof:** the rename in step 4 is refused with `secret_bound_rename`,
  naming the set-then-delete step, and the key is unchanged; each change in
  step 1 is refused with `secret_value_required`,
  naming the change, and `list` shows the binding unchanged; step 2
  succeeds without a value; step 3 is refused as setting the secret is
  today.
- **Observed:**
  - Linux local VM, 2026-11-28 (`cw secrets --local`, `#4003`): refused
    adding a host, changing the header, making plain, and `rename`
    (`secret_bound_rename`) without a value; `--prefix` succeeded without a
    value.
  - Dev, 2026-11-28 (Dev promoted source `fd66be8f0889`, admin account `A`,
    `#4003`): refused adding a host, changing the header, making plain,
    applying a `--preset` with a differing header (`linear`), and `rename`
    (`secret_bound_rename`) without a value; `--prefix` succeeded without a
    value. Member account (`M`) check not yet observed.
  - macOS local VM and Production: not yet observed.

## `secret-host-change`: removing a host applies at once; adding one applies at the next start

- **Driving it:**
  1. Bind `FANCY_TOKEN` to `FIXTURE` and `OTHER` (with the value), create
     `walk-hosts`, and send to both.
  2. Remove `OTHER` (`--remove-host OTHER`) while it runs, and send again.
  3. Add `OTHER` back (with the value); send again; then restart
     `walk-hosts` and send again.
- **Proof:** in step 2 the next request to `OTHER` is refused
  `secret_not_bound_to_host`, with no restart, while `FIXTURE` still gets
  the canary. In step 3 `OTHER` stays refused until the restart and gets
  the canary after it. The placeholder is the same throughout.
- **Observed:**
  - Linux local VM, 2026-11-28 (`cw 0.1.0` from `c39331199b` including
    `#6714`, `#4003`): booted bound to `echo-walk.codewire-dev.sh`
    (`request_id=75aea9cf57e644ec80ce49ef06848f6c`), added `codewire-dev.sh`
    (not intercepted before restart), restarted keeping the exact same
    placeholder with `codewire-dev.sh` intercepted and swapped (`200`), and
    removed `codewire-dev.sh` for an immediate `403 secret_not_bound_to_host`
    while `echo-walk.codewire-dev.sh` still swapped
    (`request_id=2b74f4cba4664d59a0f81d6fe457a62b`). Also observed
    Condition A: changing bound to plain while running kept the placeholder
    and returned `403 secret_binding_changed`, then `cw --local restart`
    (9.9 s) projected the raw plain canary.
  - Dev hosted Sandbox, 2026-11-28 (Dev promoted source `fd66be8f0889`,
    `#4003`): added `example.com` while running (not intercepted before
    restart; Cloudflare issuer), `cw --cloud stop` + `start` kept the exact
    same placeholder with `example.com` returning `200` swapped, and
    `--remove-host example.com` returned immediate
    `403 secret_not_bound_to_host` while `echo-walk.codewire-dev.sh` still
    swapped (`request_id=0b7fdfca01de48acb5a6a9894f3fff1a`). Also observed
    Condition A: changing bound to plain while running returned
    `403 secret_binding_changed`, and `cw --cloud stop` + `start` projected
    the raw plain canary.
  - macOS local VM and Production: not yet observed.

## `secret-host-conflict`: two values never name one host

- **States to exercise:** two bound secrets on `FIXTURE`; a bound secret on
  a host a selected credential binds; seventeen bound hosts; a host the
  deployment adds to its own names after the secret was bound
  (`CODEWIRE_BOUND_HOST_RESERVED_NAMES` on Dev).
- **Driving it:** bind a second secret to `FIXTURE`, then
  `cw create --secrets walk walk-conflict`; then select both through a
  source change on a running environment. Repeat the create for each other
  state.
- **Proof:**
  - on a hosted Sandbox, the create ends with `bound_host_conflict` and a
    sentence naming `FIXTURE` and both keys (a selected credential is named
    as one), and the environment is removed; a `cw start` of one that has
    run ends at once with the same sentence and keeps its files;
  - seventeen hosts end it with `too_many_bound_hosts`, naming the keys;
    the newly reserved host with `bound_host_reserved`, naming the host and
    the key;
  - in a local VM the boot is refused with the same codes;
  - the source change is refused the same way and the running environment
    is unchanged.
- **Observed:**
  - Linux local VM, 2026-11-28 (`cw 0.1.0` from `3a68522c51`, `#4003`):
    two bound secrets on `echo-walk.codewire-dev.sh` refused before VM boot
    (`create_bound_host_conflict`), and 17 bound hosts refused before VM boot
    (`create_too_many_bound_hosts`). Live source-change and post-bind
    newly-reserved host states not yet observed.
  - Dev hosted Sandbox, 2026-11-28 (Dev promoted source `fd66be8f0889`
    including `#6723`, `#4003`): two bound secrets on
    `echo-walk.codewire-dev.sh` failed create immediately and removed the
    Sandbox (`echo-walk.codewire-dev.sh is named by both BASIC_TOKEN and
    CONFLICT_TOKEN; one host carries only one of them`), and 17 bound hosts
    failed create immediately and removed the Sandbox (`the bound secrets
    BASIC_TOKEN, MANY_A name 17 hosts; an environment carries at most 16`).
    Selected-credential host conflict, `cw start` of a previously-run
    Sandbox, live source-change, and post-bind newly-reserved host states not
    yet observed.
  - macOS local VM and Production: not yet observed.

## `secret-platform-record`: a local VM keeps its boot's record of a platform secret

- **Entry points:** `cw secrets --cloud set --host`, `cw create --local`
  with a platform profile and platform sources.
- **States to exercise:** a platform project secret bound before the boot;
  the same secret made plain while the VM runs; a platform secret bound
  once, deleted and set again plain; a local bound personal secret selected
  beside the platform profile; a stop and start from a VM checkpoint.
- **Driving it:**
  1. Bind `FANCY_TOKEN` to `FIXTURE` on the project with the value, start a
     platform-mode local VM that selects the project, and send it to
     `FIXTURE` as in `secret-bound`.
  2. Make it plain with the value (`--plain`), then start a new process in
     the VM and read `FANCY_TOKEN`.
  3. Restart the VM and read it again.
  4. Bind a local personal secret too and start the VM again.
- **Proof:**
  - in step 1 the fixture recorded the canary, and the VM's environment
    holds only the placeholder;
  - in step 2 the new process gets the same placeholder, never the canary,
    and a request carrying it to `FIXTURE` is refused
    `secret_binding_changed`;
  - a platform secret plain at the boot, then bound and made plain again
    while the VM runs, refuses the next process's launch
    `bound_secret_record_stale`, naming the key;
  - after the restart in step 3 the plain value is projected;
  - in step 4 the start is refused `bound_secret_not_interceptable`, naming
    the local key, before the VM runs;
  - a restore from a checkpoint taken in step 1 keeps the placeholder and
    the fixture still gets the canary.
- **Gotchas:** the platform's record is sealed; a boot older than two
  rotations of the seal key is refused at its next delegation and has to
  be restarted, which the walk doesn't exercise.
- **Observed:**
  - Linux local VM in platform mode against Dev, 2026-11-28 (`cw 0.1.0` built
    from `c39331199b` with the local client switch enabled; Dev promoted
    source `c61b29ed1a` including `#6712`, `#4003`):
    - step 1: sealed boot record projected `ft_cwp1_` (length 51) placeholder
      and swapped the canary at `echo-walk.codewire-dev.sh`
      (`request_id=2b16f4e3375e4e118bf85ce002e3467e`);
    - step 2: making `FANCY_TOKEN` plain while running kept the exact same
      placeholder on new `cw exec` launches and refused requests with
      `403 secret_binding_changed`; making a plain-at-boot secret
      (`STALE_TOKEN`) bound then plain while running refused the next
      `cw exec` launch with `bound_secret_record_stale`;
    - step 3: `cw --local restart` projected the raw plain value of
      `FANCY_TOKEN`;
    - step 4: selecting a local personal bound secret beside the platform
      profile refused before VM launch with `bound_secret_not_interceptable`.
    - VM checkpoint restore sub-step: not yet observed (the scratch state
      root hit an unrelated local-VMM `start_prepare_failed` `detail=path`
      after `admit_restore` passed).
  - macOS local VM: not yet observed.

## `secret-preset`: a preset fills in the right fields

- **Driving it:** `cw secrets … set KEY --preset NAME < canary` for each row
  of the preset table, then `list --output json`.
- **Proof:** the binding's hosts, header, scheme and prefix equal the
  table's row; a flag given beside `--preset` overrides its field.
- **Gotchas:** a preset names a vendor's real host, so its swap is walked
  only against `FIXTURE`; the real host is checked by `list` alone.
- **Observed:**
  - Linux local VM, 2026-11-28 (`cw secrets --local`, `#4003`): verified
    `cw secrets --local presets --output json` and `--preset stripe --prefix
    stwalk_` via `list --output json`; remaining preset rows not yet
    individually walked.
  - Dev, 2026-11-28 (Dev promoted source `fd66be8f0889`, `#4003`): verified
    `--preset stripe --prefix stdev_` via `list --output json`
    (`hosts: ["api.stripe.com"]`, `headers: ["Authorization"]`,
    `scheme: "Bearer"`, `prefix: "stdev_"`, `preset: "stripe"`); remaining
    preset rows not yet individually walked.
  - macOS local VM and Production: not yet observed.

## `secret-dashboard`: the delivery column and the Protect action

- **Entry points:** the dashboard's secrets page, desktop and 390 px.
- **States to exercise:** no secrets; plain and bound secrets; Protect on a
  plain secret, asking for the value; a refused binding (a wildcard, an IP
  address, a refused header, a provider's host); the API failing.
- **Proof:** the delivery column says plain or the bound hosts for each
  key; Protect binds only after the value is entered and the change shows
  in `cw secrets … list`; each refusal names its field; a failed request
  says so and changes nothing.
- **Gotchas:** the screens wait for the owner's "land it".
- **Observed:** not yet observed.
