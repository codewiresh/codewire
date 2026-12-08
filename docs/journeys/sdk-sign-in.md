# Signing in from the environment

An SDK program, a script or `cw` authenticates with an API key or with a
person's user token, from code, the environment or a `.env` file, and with a
user token binds that person's credential profiles (#5687, #5688). The rules
are in [`docs/dev/AUTH-POLICY.md`](../dev/AUTH-POLICY.md), "Signing in from
the environment". This journey was written before the code, and the commands
and names in it are the ones that section proposes. The format is in
[README.md](README.md).

## Where it stands

Updated 2026-12-08. `sdk-config`, `user-token`, and `cli-env` observed on Dev; `user-token-bind` observed on Dev except the real provider OAuth sign-in comparison noted in the table; Production not yet observed.

| ID | Dev | Production |
| --- | --- | --- |
| `sdk-config` | observed 2026-12-07 (`94aa53e8b8`, `#5687`) across Python (`0.1.0`), TypeScript (`0.1.1`), Go (`codewire.sh/sdk-go`), and Rust (`0.1.0`) SDKs (full precedence, code-arg override, `.env`/`.env.local`, warning, redaction, and pre-request refusal matrices) | not yet observed |
| `user-token` | observed 2026-11-26, 2026-12-07 (`2176b94711`, `codewire/deploy` `1e3e126c37`, `#5688`, `#7337`), and 2026-12-08 (`77066b9dfb`, `codewire/deploy` `edf9feea`, `#5688`) including redesigned Settings → User tokens UI, password reset, account disable, and `audit_logs` rows | not yet observed |
| `user-token-bind` | partly observed 2026-11-26 through `cw` (#5688), 2026-12-06 (`224d1a029f`), and 2026-12-07 (`94aa53e8b8`, `#5687`, `#5109`) across Python, TypeScript, Go, and Rust SDKs (one-call profile bind, placeholders + front-door interception, and all refusal legs); real Active Claude/Codex OAuth sign-in placeholder-login comparison (direct delivery of real tokens retired in `#4002`; requires real provider accounts forbidden on the synthetic Dev walk account) not yet observed | not yet observed |
| `cli-env` | observed 2026-12-06 (`224d1a029f`, `#5687`) | not yet observed |

## Before the walk

- **A walk account** on Dev with a credential profile holding a made-up
  Anthropic API key, and an API key of its own. Remove every token, key and
  environment the walk makes by exact name afterwards.
- **A scratch `cw` home** (`HOME` and `CW_CONFIG_DIR` under the walk's
  scratch directory), so no step uses a maintainer's own sign-in or keyring.
- **The four SDKs** built from the source under walk, and the run-agent
  example in `libs/sdk-examples/run-agent`.
- **What to record:** `cw version`, the source Dev was running, and each
  SDK's version.

## `sdk-config`: where a client finds its settings

- **Entry points:** each SDK's client built with no arguments, and with the
  same fields as options.
- **States to exercise:**
  - only `CODEWIRE_API_KEY` set: the client acts with the key;
  - only `CODEWIRE_JWT_TOKEN` and `CODEWIRE_ORGANIZATION_ID` set: the client
    acts as the person; `CODEWIRE_ORG_ID` instead works the same;
  - a key and a token set in the same source: the key is used;
  - a token passed in code and `CODEWIRE_API_KEY` in the environment or a
    `.env` file: the token is used, and the client reports the ignored key
    by name, never its value;
  - a token and organization in `.env` while the environment sets only
    `CODEWIRE_ORGANIZATION_ID`: the environment's organization is used, with
    `.env`'s token, and nothing is reported;
  - a token passed in code with no organization in code, and
    `CODEWIRE_ORGANIZATION_ID` in the environment (or, in Python and
    TypeScript, only in `.env`): that organization is used, and the client
    reports where it came from by name, never its value;
  - neither set: refused, naming both variables;
  - a token with no organization: refused, naming
    `CODEWIRE_ORGANIZATION_ID`;
  - in Python and TypeScript, the key only in `.env` in the working
    directory: used; the same in `.env.local` beside a different `.env`:
    `.env.local` wins; the process environment beats both;
  - `CODEWIRE_API_URL` in a `.env` file: ignored, and the client reports it;
  - the server passed in code beats the environment.
- **Driving it:** no command yet (#5687). Each SDK's example lists
  environments under each setting.
- **Proof:** the identity the server records for each call (the key's id,
  or the person and the token's parent sign-in), and the server each call
  went to. Each refusal comes before any request.
- **Observed:** observed on Dev, 2026-12-07, Dev source `94aa53e8b8`
  (`codewire/deploy` `3d8c3ad398`, `promote-dev` `100908`, built `cw 0.1.0`
  from `94aa53e8b8`; Python SDK `0.1.0`, TypeScript SDK `0.1.1`, Go SDK
  `codewire.sh/sdk-go` from `94aa53e8b8`, Rust SDK `codewire 0.1.0`, `#5687`;
  extending the 2026-12-06 `224d1a029f` Python/TS walk) via
  `scripts/runtime/dev/with-dev-personal-walk.sh` (short-lived user token from
  `cw auth token --expires 1`) and `scripts/runtime/dev/with-dev-smoke-auth.sh`
  (standing Dev smoke API key):
  - **All four SDKs (Python, TypeScript, Go, Rust):**
    - `CODEWIRE_API_KEY` only: listed Dev environments and proved API-key
      identity (`AccessProfiles.List` refused with `403
      API_KEY_PERMISSION_DENIED`);
    - `CODEWIRE_JWT_TOKEN` + `CODEWIRE_ORGANIZATION_ID` and the
      `CODEWIRE_ORG_ID` alias: listed Dev environments and personal access
      profiles as the signed-in user;
    - key + token in the same source (both environment and code): API key won
      (valid key + bogus token succeeded; bogus key + valid token failed
      `401`/`Unauthenticated`);
    - code-arg overrides: user token passed in code beat `CODEWIRE_API_KEY` in
      the environment (acting as the user and emitting one warning naming
      `CODEWIRE_API_KEY` and `the environment`, never the value); user token in
      code without an org fell back to `CODEWIRE_ORGANIZATION_ID` in the
      environment with one warning naming the variable and source; `api_url` in
      code beat an unreachable `CODEWIRE_API_URL=http://127.0.0.1:1` in the
      environment;
    - pre-request refusals against a local probe server (`probe_hits=0`):
      neither key nor token refused naming `CODEWIRE_API_KEY` and
      `CODEWIRE_JWT_TOKEN` (Go `ErrNoCredentials`, Rust `Unauthenticated`,
      Python `ValueError`, TS `Error`); user token with no org refused naming
      `CODEWIRE_ORGANIZATION_ID` (Go `ErrUserTokenWithoutOrganization`, Rust
      `InvalidArgument`, Python `ValueError`, TS `Error`);
    - bearer redaction verified (no API key or user token value appeared in
      client `repr`/`Debug`, printed structs, warnings, or errors).
  - **Python and TypeScript `.env` / `.env.local` matrix:** API key only in
    `.env` succeeded with zero warnings; `.env.local` beat `.env` (warning on
    ignored `CODEWIRE_API_KEY` in `.env`); process environment beat
    `.env.local` (warning on ignored `CODEWIRE_API_KEY` in `.env.local`);
    code token beat `CODEWIRE_API_KEY` in `.env` (warning naming `.env`);
    `CODEWIRE_ORGANIZATION_ID` in the environment overrode a bogus org in
    `.env` alongside `.env`'s user token with zero warnings; code token with no
    org fell back to `CODEWIRE_ORGANIZATION_ID` in `.env` with one warning;
    `CODEWIRE_API_URL` in `.env` was ignored with one warning (`UserWarning` /
    `CODEWIRE_SETTINGS`). Production not yet observed.

## `user-token`: getting a user token, and what ends it

- **Entry points:** `cw auth token`; Settings.
- **States to exercise:**
  - into a pipe after `cw login`, with `--expires 30` and with
    `--expires never`: the token works, and Settings lists it with its
    expiry, marking the one that never expires;
  - with no `--expires`: it expires in 1 day;
  - in a terminal: refused, and no token printed;
  - signed out: refused, saying to run `cw login`;
  - used to make an API key, change a second factor or delete the account:
    refused by its kind;
  - `cw logout`, revoking it in Settings, a password reset and an account
    disable: each ends it at once;
  - presented to the exchange again: refused.
- **Driving it:** `cw auth token` from the scratch `cw` home, captured
  (`T=$(cw auth token --expires 30)`) and at the terminal; Settings for
  the list and each revocation.
- **Proof:** the token works before each change and answers
  `unauthenticated` after it. Settings shows its last use. The audit log has
  a row for each one issued and each revocation. A capture of the walk's
  terminal holds no token.
- **Observed:** observed on Dev, 2026-11-26 and re-verified 2026-12-07 on Dev
  source `2176b94711` (`codewire/deploy` `1e3e126c37`, `cw 0.1.0`, `#5688`,
  `#7337`) via `scripts/runtime/dev/with-dev-personal-walk.sh --browser-sessions
  1` (headless Chromium, zero console, page, or 5xx errors):
  - `cw auth token` attached to a PTY was refused non-zero with no token
    printed; piped `cw auth token` (default 1 day), `--expires 30`, and
    `--expires never` each issued distinct tokens without printing secrets.
  - Using the 30-day token against `ListEnvironments` returned HTTP `200`;
    calling `CreateApiKey` returned HTTP `403` `permission_denied`
    (`USER_TOKEN_NOT_ALLOWED`, `a user token can't do this; sign in with cw
    login or the dashboard`); re-presenting it to `/api/oauth/token` token
    exchange returned HTTP `400` `invalid_grant`.
  - Settings → API keys → User tokens (`/settings/api-keys/#user-tokens`)
    rendered the redesigned 3-column table (`Token | Expires | Actions`) with
    all three tokens (`8f57027fc79b079b4c4719c5df93c1a7` expiring in 1 day,
    `bd70f43a2c6dabc83d84f68dfd3da1ed` showing the `Never expires` badge, and
    `dc35682f4d664563357b12c10dbafe5a` showing `Last used Dec 7, 2026, 22:38
    UTC` and `Jan 6, 2027, 22:38 UTC`).
  - Clicking `Cancel` in the `Revoke user token?` dialog left the token active
    (`200`); confirming `Revoke token` on each row showed `User token
    revoked.`, caused immediate HTTP `401` refusal on all three tokens, and
    returned the section to `You have no user tokens.` (`strayUserTokens=0`).
  - **Password reset & account disable (2026-12-08, Dev source `77066b9dfb`,
    `codewire/deploy` `edf9feea`, `cw 0.1.0`, `#5688`):** on disposable
    synthetic account `member3` in scratch organization `w5688-wauth261208`
    (all cleaned up with 0 leftovers):
    - user token `379a05153eb4232193db0bca3b0ab004` (`cw auth token --expires
      1`) returned `HTTP 200` on `ListEnvironments` before `POST
      /api/auth/reset-password` (`200 {"reset":true}`) and immediate `HTTP 401`
      afterwards (`user_token.issued`, `user_token.revoked`, and
      `user.password.reset` recorded in `audit_logs`);
    - after signing in with the new password, user token
      `7886f0c8a37159b86862114b36a57a22` returned `HTTP 200` before admin
      account disable (`POST /admin/accounts/_actions/enabled` `enabled=false`)
      and immediate `HTTP 401` afterwards (`user_token.issued`,
      `admin.account.disabled`, and `user_token.revoked` recorded in
      `audit_logs`).
  - Production not yet observed.

## `user-token-bind`: binding a profile with a user token

- **Entry points:** each SDK's environment create, with a profile and the
  confirmation.
- **States to exercise:**
  - with a user token: the create binds the person's profile, and the
    Sandbox holds only placeholders;
  - a profile holding a Codex or Claude sign-in, bound with a user token: no
    Codex `auth.json` or Claude `.credentials.json` login is written into
    the Sandbox, and the agent works through the proxy; the same profile
    bound from a `cw login` sign-in still gets its direct delivery;
  - the confirmation left out: refused before anything is created;
  - personal application secrets confirmed with a user token: refused
    before anything is created (`user_token_not_allowed`), naming a sign-in;
  - an API key asked for a profile: refused before anything is created,
    naming the user token.
- **Driving it:** no command yet (#5687). The run-agent example with
  `CODEWIRE_PROFILE` set, once in each SDK.
- **Proof:** `cw ls` shows the environment with the profile and its
  revision. Inside it, the provider variables hold `cwp1_` placeholders and
  the made-up key appears nowhere. A refused create leaves no environment.
- **Observed:** partly observed on Dev, 2026-12-06 (`224d1a029f`,
  `codewire/deploy` `acfb4936`, `promote-dev` `99548`) and 2026-12-07
  (`94aa53e8b8`, `codewire/deploy` `3d8c3ad398`, `promote-dev` `100908`, built
  `cw 0.1.0` from `94aa53e8b8`; Python `0.1.0`, TypeScript `0.1.1`, Go
  `codewire.sh/sdk-go`, Rust `codewire 0.1.0`, `#5687`, `#5109`):
  - **All four SDKs with `CODEWIRE_JWT_TOKEN` + `CODEWIRE_PROFILE` (`#5687`):**
    via `scripts/runtime/dev/with-dev-personal-walk.sh` with a synthetic
    Anthropic API key bound to a personal profile, `libs/sdk-examples/run-agent`
    in Python, TypeScript, Go, and Rust each created a Dev Sandbox on
    `224d1a029f` with `CODEWIRE_JWT_TOKEN` + `CODEWIRE_ORGANIZATION_ID` +
    `CODEWIRE_PROFILE`, observed `ANTHROPIC_AUTH_TOKEN` carrying a
    `sk-ant-oat01-cwp1_` placeholder that swapped cleanly at the front door
    (`HTTP 401`, `Codewire-Refusal: none`), completed the project test fix, and
    deleted the Sandbox cleanly. Re-verified on `94aa53e8b8` via Rust
    `create_environment_with_profile`: `cw --cloud ls` and `cw info` showed the
    Sandbox (`0b3aa3f8-d099-4f22-a4b0-1336cf673b29`) bound to `platform:id:<id>`
    and its revision; inside the Sandbox, `ANTHROPIC_AUTH_TOKEN` carried a
    61-byte `sk-ant-oat01-cwp1_` placeholder, the synthetic raw key was absent
    from `env`, neither `~/.claude/.credentials.json` nor `~/.codex/auth.json`
    existed, front-door interception returned `HTTP 401` with
    `codewire-request-id` and `Codewire-Refusal: none` for the placeholder and
    `HTTP 403` `Codewire-Refusal: selected_credential_only` for a made-up key,
    and Sandbox, scratch profile, and synthetic credential were deleted by
    exact name with `env=0 profile=0 cred=0` verified afterwards.
  - **Refusal legs across all four SDKs (`94aa53e8b8`, `#5687`):**
    - missing confirmation (`confirm_personal_credentials` omitted / `false`):
      refused pre-request in Python, TypeScript, Go, and Rust (`probe_hits=0`,
      naming `confirm_personal_credentials` / `ConfirmPersonalCredentials`);
      also verified server-side on live Dev via raw Go `CreateEnvironment` with
      `ConfirmPersonalCredentials: false` (`400 explicit personal credential
      confirmation is required`);
    - personal application secrets confirmed with a user token
      (`confirm_personal_secrets: true`): refused live on Dev across Python,
      TypeScript, Go, and Rust (`403` / `PermissionDenied`, reason
      `USER_TOKEN_NOT_ALLOWED`, detail `a user token can't do this; sign in
      with cw login or the dashboard`);
    - API key asked for a profile (standing Dev smoke API key via
      `scripts/runtime/dev/with-dev-smoke-auth.sh`): refused pre-request in
      Python, TypeScript, Go, and Rust (`probe_hits=0`, naming
      `CODEWIRE_JWT_TOKEN` and `cw auth token`).
    - All refusal legs left zero scratch environments created.
  - **All four SDK e2e suites and examples (`#5109`):** `make
    test-sdk-examples` passed locally; `scripts/runtime/dev/run-sdk-go-e2e.sh`,
    `scripts/runtime/dev/run-sdk-python-e2e.sh`,
    `scripts/runtime/dev/run-sdk-ts-e2e.sh` (including `pi-durable`
    kill-and-resume), and `scripts/runtime/dev/run-sdk-rust-e2e.sh` all passed
    against Dev (`224d1a029f`), and `https://codewire-dev.sh/docs/reference/sdks/`
    served all four languages.
  - **Not yet observed:** comparison of placeholder login delivery for an Active
    Claude or Codex OAuth sign-in between a user-token bind and a `cw login`
    bind (direct delivery of real tokens was retired in `#4002`, and testing
    placeholder login delivery for Active OAuth sign-ins requires real provider
    accounts, which are forbidden on the synthetic Dev personal-walk account),
    and Production.

## `cli-env`: `cw` with a key in the environment

- **States to exercise:** with a saved sign-in, `CODEWIRE_API_KEY` and
  `CODEWIRE_API_URL` set: `cw ls` acts with the key; the same with
  `CODEWIRE_SERVER_URL`; with the variables unset again, the saved sign-in.
- **Driving it:** `cw ls` under each setting.
- **Proof:** the identity the server records for each call.
- **Observed:** observed on Dev, 2026-12-06, Dev source `224d1a029f`
  (`codewire/deploy` `acfb4936`, built `cw` from `224d1a029f`, `#5687`) via
  `scripts/runtime/dev/with-dev-personal-walk.sh`: with a saved `cw login`
  session active (`cw whoami` and `cw --cloud ls` succeeding), setting
  `CODEWIRE_API_KEY` (synthetic invalid key) alongside either
  `CODEWIRE_API_URL=https://codewire-dev.sh` or
  `CODEWIRE_SERVER_URL=https://codewire-dev.sh` stopped falling back to the
  saved sign-in and failed authentication (`exit 1`); unsetting those variables
  restored `cw --cloud ls` with the saved sign-in. Production not yet observed.
