# API keys

An organization's API key carries permissions and an expiry chosen when it
is made, is made only from a sign-in, shows its last use, and is audited
(#5688). The rules are in [`docs/dev/AUTH-POLICY.md`](../dev/AUTH-POLICY.md),
"API key permissions and expiry". The format is in [README.md](README.md).

## Where it stands

Updated 2026-12-08. `cw api-keys`, the enforced permissions (#5958), the API
key audit rows (#7239), and the dashboard's permissions form and redesigned
tables (#7337) are shipped on Dev (`77066b9dfb`, `codewire/deploy`
`edf9feea`). `key-create`, `key-permissions`, `key-revoke`, and `key-audit` are
observed on Dev; `key-existing` is partly observed on Dev (pre-permissions keys
display `All (12)`; live before/after upgrade replay not walked); Production is
not yet observed.

| ID | Dev | Production |
| --- | --- | --- |
| `key-create` | observed 2026-12-07 (`2176b94711`, `codewire/deploy` `1e3e126c37`, `#5688`, `#7337`) via Settings → API keys, `/<slug>/api-keys/`, and `cw api-keys` | not yet observed |
| `key-permissions` | observed 2026-12-07 (`2176b94711`) and 2026-12-08 (`77066b9dfb`, `codewire/deploy` `edf9feea`, `#5688`, `#7337`): `write:environments`-only, `--no-permissions`, default all-12, never-a-key refusals, admin-to-member role drop, and live `cw --cloud network` (`manage:mesh`) refusal all verified live | not yet observed |
| `key-existing` | partly observed 2026-12-07 (`2176b94711`, `#5688`): pre-permissions keys display `All (12)` in `cw api-keys list` and Settings → API keys; live before/after upgrade replay not yet observed | not yet observed |
| `key-revoke` | observed 2026-12-07 (`2176b94711`) and 2026-12-08 (`77066b9dfb`, `codewire/deploy` `edf9feea`, `#5688`, `#7337`): Settings UI Disable/Enable, live `cw shell` 30s drop (0.37 s), expired-key refusal (`401`), owner disables member's key (`401`), member `cw org leave` (`401`), password reset (key keeps `200`), and admin account disable (`401`) all verified live | not yet observed |
| `key-audit` | observed 2026-12-08 (`77066b9dfb`, `codewire/deploy` `edf9feea`, `#5688`, `#7239`): live Dev `audit_logs` read confirming `api_key.created`, 1 throttled `api_key.refused` across 3 refusals within 1m, `api_key.disabled`, `api_key.enabled`, `api_key.deleted`, and 0 rows containing key secret bytes | not yet observed |

## Before the walk

- **Two walk accounts** on Dev in one organization: A, an admin, and M, a
  member. Remove every key and environment the walk makes by exact name
  afterwards.
- **A scratch `cw` home** for each account (`HOME` and `CW_CONFIG_DIR` under
  the walk's scratch directory), so no step uses a maintainer's own sign-in
  or keyring.
- **What to record:** `cw version` and the source Dev was running.

## `key-create`: making a key

- **Entry points:** `cw api-keys create`; Settings → API keys.
- **States to exercise:**
  - `--expires 30` and `--expires never`: the key shows that expiry;
  - a permission M's role lacks, asked for by M: refused whole, no key made;
  - asked for with an API key instead of a sign-in: refused;
  - the secret is shown once;
  - `cw api-keys create` and the dashboard's form say that every key can run
    commands, use files and run agents in the environments A can reach.
- **Driving it:** `cw api-keys create NAME --expires DAYS|never
  [--permission NAME]... [--no-permissions]` as A and as M; Settings → API
  keys in the dashboard.
- **Proof:** `cw api-keys list --output json` shows each key's permissions,
  expiry and last use as made.
- **Observed:** observed on Dev, 2026-12-07, Dev source `2176b94711`
  (`codewire/deploy` `1e3e126c37`, `cw 0.1.0`, `#5688`, `#7337`) via
  `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1` (both
  the `personal-walk` member identity on `codewire-dev-personal-walk` and the
  `invitee` owner identity in a disposable scratch organization, with headless
  Chromium and zero console, page, or 5xx errors):
  - **Settings → API keys (`/settings/api-keys/`):** HTTP `200`,
    `Referrer-Policy: same-origin`, `hx-history="false"`, baseline reach copy
    visible ("Every key can run commands, use files and run agents in the
    environments you can reach."), `Select all` / `Clear all` controls working
    across all 12 checkboxes for owner and 11 for member, with
    `manage:members` disabled and unchecked for the member organization.
  - **One-time secret reveal & table display:** creating a `write:environments`
    30-day key (`walk-5688-pw-1796683078397-ui-write-env`, `cw_94eb21f5…`; and
    owner key `walk-5688-1796682843175-ui-restricted`, `cw_c177f30b…`) showed
    the `Save your API key` view once with `cw_<64 hex>`, Name, Organization,
    Permissions (`write:environments`), UTC expiration (`Jan 6, 2027, 22:38
    UTC`), baseline reach copy, `Copy key`, `Done`, and hidden table/create
    controls; clicking `Done` cleared the secret. The redesigned tables on both
    `/settings/api-keys/` (`Name | Organization | Expires | Actions`) and
    `/<slug>/api-keys/` (`Name | Created by | Expires | Actions`) rendered the
    stacked name/prefix/status, clickable permissions popover listing
    `write:environments` and baseline reach, UTC expiry, `Never used` → `Last
    used` transition after API use, and zero horizontal overflow.
  - **CLI `cw api-keys create` & refusals:** member requesting `--permission
    manage:members` was refused whole (`only an owner or admin can make a key
    with the manage:members permission`, zero keys created); `--no-permissions
    --expires never` / `--expires 1` and default `--expires 30` (all 12
    permissions for owner) printed `Permissions:`, `Expires:`, and baseline
    reach copy on stderr and matched `cw api-keys list --output json`;
    calling `CreateApiKey` with an API key returned HTTP `403`
    `permission_denied` (`API_KEY_PERMISSION_DENIED`, `an API key cannot call
    /codewire.v1.ApiKeyService/CreateApiKey; use a sign-in instead`). Production
    not yet observed.

## `key-permissions`: what a key may do

- **States to exercise:**
  - a key with only `write:environments` creates and stops an environment,
    and is refused deleting it, with a message naming `delete:environments`;
  - a key with no permissions lists environments and runs a command, a
    shell and a file copy in one A can reach, and is refused creating one;
  - a key made with no `--permission` flags has every permission A's role
    allows;
  - a key of A's, after A's role is lowered to member, is refused what
    members can't do, whatever its permissions;
  - a key asked for a personal credential profile: refused, naming the user
    token.
- **Driving it:** make each key with `cw api-keys create`
  (`--permission write:environments`, `--no-permissions`, no flag), then run
  each case through `cw` with `CODEWIRE_API_KEY` set, and through one SDK.
  For Mesh, `cw mesh` commands with a key lacking `manage:mesh`: listing
  networks works, creating one is refused.
- **Proof:** each call's answer. A refusal is `permission_denied` and names
  the permission or the role.
- **Observed:** partly observed on Dev, 2026-12-07, Dev source `2176b94711`
  (`codewire/deploy` `1e3e126c37`, `cw 0.1.0`, `#5688`, `#7337`) via
  `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1`:
  - **`write:environments`-only key:** created live Dev Sandbox
    `1add7c18-8fb8-4aae-b548-972a5ad173f0` (`cw --cloud create`) and stopped it
    (`cw --cloud stop`), and was refused `cw --cloud rm` / `DeleteEnvironment`
    with `403` `permission_denied` (`API_KEY_PERMISSION_DENIED`, `this API key
    lacks the delete:environments permission`), refused `cw --cloud policy
    create` (`this API key lacks the write:network_policies permission`), and
    refused `ListAccessProfiles` (`403` `permission_denied`, `an API key cannot
    call /codewire.v1.AccessProfileService/ListAccessProfiles; use a sign-in
    instead`).
  - **`--no-permissions` key:** listed the Sandbox (`cw --cloud ls`), ran a
    command (`cw --cloud exec`), and copied a file (`cw --cloud cp` to
    `/workspace/probe.txt`), and was refused `CreateEnvironment` with `403`
    `permission_denied` (`this API key lacks the write:environments
    permission`). Displayed `None` in Settings → API keys and updated `Never
    used` to `Last used`.
  - **Default key (owner, no `--permission` flag):** received all 12
    permissions.
  - **Multi-account & Mesh legs (2026-12-08, Dev source `77066b9dfb`,
    `codewire/deploy` `edf9feea`, `cw 0.1.0`, `#5688`):** in disposable scratch
    organization `w5688-wauth261208` (`8d68ee7edc8f44fdad0b49b9999adfae`) with
    synthetic `owner` and `member3`:
    - **Admin-to-member role drop:** as `admin`, `member3` created a
      `manage:members` key (`8ba0d470-1259-48ff-8d26-3d932ab5c47b`) that
      succeeded on `CreateInvitation` (`HTTP 200`); after `owner` lowered
      `member3` to `ORG_ROLE_MEMBER` via `UpdateMemberRole`, the same key was
      refused `CreateInvitation` with `HTTP 403` `permission_denied` (`only
      owner or admin can invite members`).
    - **Live `cw --cloud network` (Mesh) refusal:** with a `--no-permissions`
      key (lacking `manage:mesh`), `cw --cloud network list` succeeded (`No
      networks yet.`) while `cw --cloud network create` exited 1 naming `this
      API key lacks the manage:mesh permission`.
  - **Cleanup:** all scratch Sandboxes, keys, organizations, and synthetic
    accounts were deleted with 0 leftovers verified in Dev Postgres. Production
    not yet observed.

## `key-existing`: a key made before permissions

- **States to exercise:** a key made before the change keeps every
  permission, and `cw api-keys list` shows all twelve. It loses only the
  never-a-key calls (owner, 2026-11-22): making, disabling or deleting keys;
  the person's own secrets; the Git identity and account deletion; the
  person's invitations; deleting the organization; billing changes; the
  browser-terminal ticket.
- **Driving it:** make a key on the source before the change, deliver the
  change, then repeat the same calls: an environment create, exec and
  delete, a secret project change, `cw api-keys create`,
  `cw secrets --cloud --user list` and `cw org delete` on a scratch
  organization.
- **Proof:** the same answers before and after for the organization calls;
  each never-a-key call refused after, with `permission_denied`.
- **Observed:** partly observed on Dev, 2026-12-07 (`2176b94711`, `cw 0.1.0`,
  `#5688`): existing pre-permissions keys (`0dd363ec-ffc3-43b6-89a7-0ddcbdba7336`
  and `2ef424d9-4ba5-4061-b7ff-393105b3afae`, created 2026-11-26) list all 12
  permissions in `cw api-keys list --output json` and render `All (12)` and
  `Expired` in Settings → API keys. Live before/after upgrade replay of a
  pre-permissions key and Production not yet observed.

## `key-revoke`: what ends a key

- **States to exercise:**
  - disabled, then deleted: refused within seconds, and a live `cw shell`
    over the API ends within 30 seconds;
  - expired: refused;
  - M leaves the organization: M's keys stop;
  - M's account is disabled: every key of M's stops;
  - M resets their password: every key keeps working;
  - A disables M's key.
- **Driving it:** no command yet (#5688).
- **Proof:** the same call before and after each change, and its answer.
- **What the page says:** a key's Delete dialog says "All connections using
  this key are dropped when it is deleted." on both API key pages. Browser
  tests hold it (`ssr-dashboard.personal-api-keys.ssr.ts` and
  `ssr-dashboard.governance.ssr.ts`); the Dev walk does not read it (#3586).
- **Observed:** partly observed on Dev, 2026-12-07 (`2176b94711`,
  `codewire/deploy` `1e3e126c37`, `cw 0.1.0`, `#5688`, `#7337`) via
  `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions 1`:
  - In Settings → API keys, disabling `walk-5688-pw-1796683078397-ui-write-env`
    flipped its status badge to `Disabled` and caused immediate HTTP `401`
    refusal on `ListEnvironments`; re-enabling restored `Active` and HTTP
    `200`; disabling both scratch keys again returned immediate HTTP `401` on
    both. On the member account, the page displayed `Only organization owners
    and admins can delete keys.` and hid the Delete action.
  - **Remaining multi-account & destructive legs (2026-12-08, Dev source
    `77066b9dfb`, `codewire/deploy` `edf9feea`, `cw 0.1.0`, `#5688`):** in
    disposable scratch organization `w5688-wauth261208` with synthetic `admin`,
    `owner`, and `member3` (all deleted afterwards with 0 leftovers):
    - **Live `cw shell` 30s drop:** disabling key
      `2e42e626-4646-4f29-aef1-6acf8fa11a57` at `11:19:44.745Z` ended an active
      `CW_SSH_TRANSPORT=websocket cw --cloud shell` session on scratch Sandbox
      `w5688-sbx` (`fec51c60-c326-4f5d-ac04-64400c66cc4b`) by `11:19:45.114Z`
      (0.37 s) with `✗ Access revoked`;
    - **Expired-key refusal:** a live scratch key returned `HTTP 200` on
      `ListEnvironments` before expiry and immediate `HTTP 401`
      (`unauthenticated`, `BEARER_REFUSED`) once `expires_at` passed;
    - **Owner disables member's key:** `member3`'s key
      (`2f3241b8-5178-40fe-b0a4-fa4b6cfff5fa`) went from `HTTP 200` to
      immediate `HTTP 401` after `owner` disabled it via `UpdateApiKey`;
    - **Member org-leave:** `member3`'s key
      (`5885ae5f-8deb-4240-ae1d-c7b3fe82bd66`) went from `HTTP 200` to
      immediate `HTTP 401` after `cw org leave` (`api_key.disabled` with
      `reason: membership_ended` recorded in `audit_logs`);
    - **Password reset:** after `member3` completed `POST
      /api/auth/reset-password` (`200 {"reset":true}`), `member3`'s API key
      (`0a170cde-4dc4-42d0-ac9c-843b9d4392fd`) kept returning `HTTP 200`;
    - **Account disable:** after `admin` disabled `member3` via Admin →
      Accounts, the same API key immediately returned `HTTP 401`.
  - Production not yet observed.

## `key-audit`: every key change and refusal is recorded

- **States to exercise:** making, disabling, enabling and deleting a key;
  a permission refusal, repeated within a minute.
- **Driving it:** no command yet (#5688). Read the organization's audit log
  after the steps above.
- **Proof:** one row for each, naming the key's id. The repeated refusal
  writes one row. No row holds a key's secret.
- **Observed:** observed on Dev, 2026-12-08, Dev source `77066b9dfb`
  (`codewire/deploy` `edf9feea`, `cw 0.1.0`, `#5688`, `#7239`), in disposable
  scratch organization `w5688-wauth261208` (`8d68ee7edc8f44fdad0b49b9999adfae`,
  deleted afterwards with 0 leftovers): created `write:environments`-only key
  `133ccf4e-4f51-4165-b7ba-68ffbb80bff2`, triggered 3 `DeleteEnvironment`
  permission refusals within 0.2 s (`11:19:32.105Z`–`11:19:32.299Z`, all `HTTP
  403` `this API key lacks the delete:environments permission`), disabled the
  key (`401`), re-enabled it (`200`), and deleted it (`401`). Reading
  `audit_logs` on Dev Postgres returned exactly 5 rows for `api_key_id =
  133ccf4e-4f51-4165-b7ba-68ffbb80bff2`:
  - `11:19:31.800Z` `api_key.created` (`permissions: ["write:environments"]`)
  - `11:19:32.087Z` `api_key.refused` (exactly 1 row despite 3 refusals within
    1 minute, confirming 1m throttling; `reason: missing_permission`,
    `missing_permission: delete:environments`)
  - `11:19:32.358Z` `api_key.disabled`
  - `11:19:32.505Z` `api_key.enabled`
  - `11:19:32.758Z` `api_key.deleted`
  Searching `audit_logs.metadata::text` for the key's secret bytes returned `0`
  rows. Production not yet observed.
