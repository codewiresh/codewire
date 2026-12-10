# Multiple Codewire servers in `cw`

A single `cw` installation stays signed in to two or more Codewire servers (or
multiple accounts on the same server under distinct aliases) concurrently
without juggling `CW_CONFIG_DIR`, switches or targets them with `-s` /
`--server <NAME_OR_URL>`, `CODEWIRE_SERVER`, and `cw server`, and refuses
cross-server mix-ups (#7534). The rules are in
[`docs/dev/AUTH-POLICY.md`](../dev/AUTH-POLICY.md), "CLI multi-server
sign-ins". The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-10. Observed on Linux local host against two isolated HTTPS OAuth + Connect servers with distinct X.509 CAs and throwaway `HOME`; Dev and Production not yet observed.

| ID | Local host | Dev | Production |
| --- | --- | --- | --- |
| `cli-servers-login-switch` | observed 2026-12-10 (#7534, Linux x86_64 against two loopback HTTPS OAuth + Connect servers with distinct CAs: empty state, root login + second `--as dev` login without altering root `credentials.json` SHA-256, `cw server list` / `cw servers` / `current` / `rename` / `use`, targeted `cw -s dev logout`, and refusal states) | not yet observed | not yet observed |
| `cli-servers-isolation-precedence` | observed 2026-12-10 (#7534, Linux x86_64: independent per-server `cw org set`, `-s` > `CODEWIRE_API_URL` > `CODEWIRE_SERVER_URL` > `CODEWIRE_SERVER` > active precedence, URL auto-match, `dev` + `dev-alt` same-URL ambiguity refusal with 0 API calls, `CODEWIRE_API_KEY` with `-s dev`, and 0 cross-server bearer deliveries) | not yet observed | not yet observed |
| `cli-servers-guardrails-compat` | observed 2026-12-10 (#7534, Linux x86_64: legacy `$HOME/.config/cw` without `servers.json` upgraded in place, terminal `cw ls` banner and `cw rm` `on prod (...)` prompt, cross-server `cw use` warning in `cw current` and refusal in `cw exec -- true` with 0 EnvironmentService RPCs to `prod`, and `CW_COMPLETE=fish` per-server completion) | not yet observed | not yet observed |

## Before the walk

- **A throwaway `HOME` and `CW_CONFIG_DIR`** under the walk's scratch folder
  (`H="$(mktemp -d)"`), never a maintainer's own sign-in.
- **Two Codewire servers** (two local test servers on distinct loopback ports,
  or Dev and a second local/self-hosted server). No step prints an access or
  refresh token.

## `cli-servers-login-switch`: signing in to multiple servers, listing, switching, renaming, and signing out

- **Entry points:** `cw login [-s <NAME_OR_URL>] [--as <NAME>]`, `cw server`,
  `cw server list` (`cw servers`), `cw server use [NAME]`, `cw server current`,
  `cw server rename OLD NEW`, `cw server rm NAME`, `cw logout`.
- **States to exercise:**
  - empty state before any sign-in: `cw server list` and `cw server current`
    exit 0 with `Not signed in` and `→ cw login`;
  - initial single-server `cw login -s "$SERVER_A"`: saves the root login in
    `$H/.config/cw/credentials.json` and `$H/.config/cw/config.json`;
  - second server `cw login -s "$SERVER_B" --as dev`: preserves the first
    server's root `credentials.json` untouched, writes `servers.json` and
    `servers/dev/credentials.json`, and makes `dev` active;
  - `cw server list` (terminal, piped, and `-o json`) shows both servers with
    `›` on `dev`, each server's URL, account, and default organization;
  - `cw server current`, `cw server current --short`, and `cw server current -o
    json` report the active server offline with zero network requests;
  - `cw server rename <first-host> prod` renames the root entry in
    `servers.json` without moving `$H/.config/cw/credentials.json`, and `cw
    server use prod` switches the active server to `prod`;
  - `cw -s dev logout` revokes only `dev`'s tokens on `$SERVER_B` and removes
    `dev`, leaving `prod` signed in and active;
  - failure states: invalid alias (`--as ../bad` or `--as https://x`), unknown
    alias (`cw server use missing`, `cw -s missing whoami`), and renaming onto
    an existing alias (`cw server rename dev prod`) each exit non-zero naming
    the offending alias and next command.
- **Driving it:**
  1. In empty `HOME=$H`, run `cw server list` and `cw server current`.
  2. Sign in to `$SERVER_A` (`cw login -s "$SERVER_A"`), then sign in to
     `$SERVER_B` (`cw login -s "$SERVER_B" --as dev`).
  3. Run `cw server list`, `cw server current --short`, `cw server rename
     <host-a> prod`, `cw server use prod`, `cw whoami`, and `cw -s dev whoami`.
  4. Run `cw -s dev logout`, then `cw server list` and `cw whoami`.
- **Proof:** both servers answer `cw whoami` with their own user, server URL,
  alias, and organization without re-authenticating; `$SERVER_B`'s token is
  revoked on `cw -s dev logout` while `$SERVER_A`'s `cw whoami` continues to
  succeed and its `credentials.json` digest is unchanged.
- **Gotchas:** never copy `credentials.json` between directories by hand; a
  rotated refresh token presented twice triggers replay revocation.
- **Observed:** Linux local host 2026-12-10 (#7534, two isolated HTTPS OAuth + Connect servers with distinct pinned CAs and throwaway `HOME`); Dev and Production not yet observed.

## `cli-servers-isolation-precedence`: per-server orgs, token isolation, URL matching, and precedence

- **Entry points:** `-s` / `--server <NAME_OR_URL>`, `CODEWIRE_API_URL`,
  `CODEWIRE_SERVER_URL`, `CODEWIRE_SERVER`, `CODEWIRE_API_KEY`, `CODEWIRE_ORG`,
  `cw org set`.
- **States to exercise:**
  - `cw -s prod org set <org-a>` and `cw -s dev org set <org-b>` persist
    independent `default_org` values per server;
  - precedence: `-s` beats `CODEWIRE_API_URL`, which beats
    `CODEWIRE_SERVER_URL`, which beats `CODEWIRE_SERVER`, which beats the
    active server in `servers.json`;
  - URL matching without `CODEWIRE_API_KEY`: `cw -s "$SERVER_A" whoami` and
    `CODEWIRE_SERVER_URL="$SERVER_A" cw whoami` resolve `prod`'s saved sign-in
    while `dev` is active, never sending `dev`'s bearer to `$SERVER_A`;
  - two aliases on the same server URL (`dev-a` and `dev-b` both on
    `$SERVER_B`): `-s dev-a` and `-s dev-b` target each account cleanly, while
    `-s "$SERVER_B"` (when neither is active) refuses before any request,
    naming `dev-a` and `dev-b`;
  - `CODEWIRE_API_KEY` set with `-s dev`: authenticates with the API key
    against `$SERVER_B` without reading or refreshing `dev`'s saved OAuth pair.
- **Driving it:**
  1. With `prod` (`$SERVER_A`) and `dev` (`$SERVER_B`, active) signed in, set
     distinct default orgs on each and run `cw whoami`, `cw -s prod whoami`,
     `cw -s "$SERVER_A" whoami`, and
     `CODEWIRE_SERVER=prod cw whoami`.
  2. Sign in a second alias `cw login -s "$SERVER_B" --as dev-alt`, switch
     active to `prod`, and run `cw -s "$SERVER_B" whoami`, `cw -s dev whoami`,
     and `cw -s dev-alt whoami`.
- **Proof:** each server receives only bearers issued by itself (0 cross-server
  bearer deliveries at both servers); `default_org` in each server's
  `config.json` stays isolated; the ambiguous URL call exits non-zero with 0
  authenticated API calls and names both aliases.
- **Gotchas:** `CODEWIRE_API_URL` takes precedence over `CODEWIRE_SERVER_URL`
  and `CODEWIRE_SERVER`; clear ambient `CODEWIRE_*` variables before testing
  precedence legs.
- **Observed:** Linux local host 2026-12-10 (#7534, 0 cross-server bearer deliveries across both HTTPS servers, full precedence chain, and pre-request same-URL ambiguity refusal); Dev and Production not yet observed.

## `cli-servers-guardrails-compat`: Prod/Dev mix-up guardrails, `cw use` cross-server refusal, and legacy compatibility

- **Entry points:** `cw use`, `cw current`, `cw ls`, `cw rm`, `cw whoami`,
  `cw config inspect`, dynamic completion (`CW_COMPLETE`).
- **States to exercise:**
  - legacy upgrade compatibility: a pre-existing `$H/.config/cw` with
    `config.json`, `credentials.json`, and `account.json` (and no
    `servers.json`) works unchanged for `cw whoami`, `cw ls`, and `cw org set`,
    and is preserved in place when a second server is added;
  - visible server identity when >1 server is saved: `cw whoami` shows
    `Server: <url> (<alias>)`, `cw ls` at a terminal shows the active server,
    and destructive prompts (`cw rm ENV` without `--yes` at a terminal) name
    the target server (`on <alias> (<host>)`);
  - cross-server `cw use` guard: selecting a cloud environment with `cw -s dev
    use app` records `server_url` in `current-environment.toml`; after `cw
    server use prod`, `cw current` and commands using the implicit selection
    (such as `cw shell` or `cw exec -- true` with no `--env`) report that `app`
    is on `dev` while `prod` is active instead of hitting `prod`, and `cw -s dev
    current` resolves it cleanly;
  - shell completion: completing `cw -s ` offers `dev` and `prod`, and
    completing `cw -s prod info ` offers `prod`'s environment names rather than
    `dev`'s.
- **Driving it:**
  1. Populate a legacy single-server `$H/.config/cw` without `servers.json`,
     verify `cw whoami`, then add `dev` via `cw login -s "$SERVER_B" --as dev`.
  2. Run `cw -s dev use app`, switch active to `prod` (`cw server use prod`),
     and run `cw current`, `cw exec -- true`, and `cw -s dev current`.
  3. Trigger `CW_COMPLETE` for `cw -s ""` and `cw -s prod info ""`.
- **Proof:** implicit commands against `prod` make 0 EnvironmentService RPCs to
  `$SERVER_A` when the selected environment belongs to `$SERVER_B`, `cw exec --
  true` exits non-zero naming both servers while `cw current` marks the
  selection unavailable naming both servers, and completion candidates match
  each targeted server's names.
- **Gotchas:** piped `cw ls` and `-o json` keep their machine-readable format
  without terminal banners.
- **Observed:** Linux local host 2026-12-10 (#7534, legacy upgrade, PTY `cw ls` banner and `cw rm` `on prod (...)` prompt, cross-server `cw current` / `cw exec -- true` refusal with 0 EnvironmentService RPCs to `prod`, and `CW_COMPLETE=fish` per-server completion); Dev and Production not yet observed.
