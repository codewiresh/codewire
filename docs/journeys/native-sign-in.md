# Staying signed in

`cw`, the desktop app and the iOS app stay signed in across their 1-hour
access token's expiry without asking the user to sign in again, and a sign-in
ends only when its refresh token does (#6145). The rules are in
[`docs/dev/AUTH-POLICY.md`](../dev/AUTH-POLICY.md), "Native sign-in
lifetimes". This journey was written before the code. The format is in
[README.md](README.md).

## Where it stands

Updated 2026-12-08.

| ID | Dev | Production |
| --- | --- | --- |
| `native-lifetime` | observed (2026-12-07, Dev source `d1d96d1a6a`, `promote-dev` #100888, `cw v0.4.51`; also 2026-12-02 on `a7542654ae`) | observed step 2 read-only DB check (2026-12-08, `v0.4.64`, source `1326e22775`: `codewire-cli`, `codewire-desktop`, `codewire-ios` all `01:00:00` access / `2160:00:00` refresh / `01:00:00` ID; pre-#6238 tokens aging out under Option A) |
| `native-refresh-ahead` | observed (2026-12-07, Dev source `d1d96d1a6a`, `promote-dev` #100888, `cw v0.4.51`) | observed (2026-12-06–2026-12-07, `v0.4.59`, #4786: first real `codewire_idp_refresh_grants_total{client="codewire-cli", outcome="rotated"} = 1`, `0` `replayed`, `0` `revoked`, alerts inactive/ok) |
| `native-refresh-on-401` | observed (2026-12-07, Dev source `d1d96d1a6a`, `promote-dev` #100888, `cw v0.4.51`) | Dev only: it revokes tokens |
| `native-stream-past-expiry` | partly observed (2026-12-07, Dev source `d1d96d1a6a`, `promote-dev` #100888, `cw v0.4.51`: live `cw logs <sandbox> --session <session> --follow` with expiry moved `+11m` and `0` refreshes; 60-minute real-time wait past server-side expiry not yet observed) | not yet observed |
| `native-apps` | not yet observed (desktop and iOS apps require owner device testing) | not yet observed (the expiry state only; requires owner device testing) |

On Dev every step runs as a test account in its own `HOME` (for example through
`scripts/runtime/dev/with-dev-personal-walk.sh`), never the owner's sign-in.
Production has no test account that can sign in: the smoke identity holds only
an API key. There, `native-lifetime`'s database read is read-only, and the
other steps are observed only through the owner's own sign-in and the IdP's
refresh counter (#4786). Nothing on Production revokes or deletes a token
without the owner's yes on #6145. `$H` is that `HOME`, and `cw` stores its
sign-in in `$H/.config/cw/credentials.json` (or `$CW_CONFIG_DIR/credentials.json`
when `CW_CONFIG_DIR` is set). No step prints a token. Commands that read one
pipe it straight into the next command.

## `native-lifetime`: a new sign-in gets a 1-hour access token

- **Entry points:** `cw login`; the desktop app's and the iOS app's sign-in.
- **States to exercise:**
  - a new `cw login`: the access token expires in 1 hour;
  - a refresh: the new access token expires in 1 hour, and the new refresh
    token in 90 days;
  - a sign-in made before the release: it keeps the expiry it was issued
    with.
- **Driving it:**
  1. `HOME=$H cw login`, approve it in the browser, then
     `jq '.expires_at_unix - now | floor' $H/.config/cw/credentials.json`.
  2. Read the registered lifetimes from the IdP's database, read-only:
     `SELECT id, access_token_lifetime, refresh_token_lifetime FROM oidc_clients WHERE id IN ('codewire-cli','codewire-desktop','codewire-ios')`.
- **Proof:** step 1 prints a number between 3500 and 3600. Step 2 shows
  `01:00:00` and `2160:00:00` for each of the three clients.
- **Gotchas:** the IdP registers the clients when it starts, so read step 2
  after the release's IdP Pods are Ready.
- **Observed:**
  - Dev, 2026-12-07, Dev source `d1d96d1a6a` (`codewire/deploy` `af4e8434`,
    `promote-dev` #100888, `cw v0.4.51`), via
    `scripts/runtime/dev/with-dev-personal-walk.sh` in an isolated tmpfs `HOME`:
    fresh `cw login` issued `expires_at_unix - now = 3598 s`, post-refresh
    renewals issued `3599 s`, and read-only Dev Postgres `oidc_clients` showed
    `01:00:00` access / `2160:00:00` refresh / `01:00:00` ID token lifetimes
    for `codewire-cli`, `codewire-desktop`, and `codewire-ios` (earlier Dev
    walk on `a7542654ae`, 2026-12-02, recorded on #6145; pre-release token
    carryover verified via Option A rollout on Production).
  - Production, 2026-12-08 (`v0.4.64`, `codewire/deploy` `d362f599`, exact
    source `1326e227755906d4d05b916fb19a7e6d65aadd70`, `codewire-idp`
    `sha256:beb8002d4217`): read-only `BEGIN TRANSACTION READ ONLY` query on
    Production Postgres `oidc_clients` confirmed all three native clients
    registered with `01:00:00` access-token lifetime, `2160:00:00` (90-day)
    refresh-token lifetime, and `01:00:00` ID-token lifetime (`codewire-cli`,
    `codewire-desktop`, `codewire-ios`). Live desktop and iOS sign-in walks on
    Production still require owner devices.

## `native-refresh-ahead`: `cw` refreshes in the last 10 minutes

- **Entry points:** any `cw` command that calls the API, such as `cw org list`.
- **States to exercise:**
  - more than 10 minutes left: no refresh;
  - less than 10 minutes left: one refresh, then the command;
  - two commands at once, both inside the window: one refresh between them,
    and both succeed (#4428);
  - an expired access token: one refresh, then the command.
- **Driving it:** from `native-lifetime`'s sign-in:
  1. `HOME=$H cw org list`, noting the saved `expires_at_unix`.
  2. Move the saved expiry 9 minutes ahead:
     `jq '.expires_at_unix = (now + 540 | floor)' $H/.config/cw/credentials.json > $H/c.json && mv $H/c.json $H/.config/cw/credentials.json`,
     then `HOME=$H cw org list`.
  3. The same with 0 instead of 540, then two `HOME=$H cw org list` started at
     once.
- **Proof:** in step 1 the saved expiry is unchanged. In steps 2 and 3 each
  command exits 0 and the saved expiry moves to about an hour from now. On
  the IdP, `codewire_idp_refresh_grants_total{client="codewire-cli"}` gains
  one `rotated` for each refresh and nothing under `replayed` or `revoked`.
- **Gotchas:** `mv` gives the file the mode `jq` wrote it with, so
  `chmod 600 $H/.config/cw/credentials.json` after each edit: it holds the
  sign-in.
- **Observed:**
  - Dev, 2026-12-07, Dev source `d1d96d1a6a` (`codewire/deploy` `af4e8434`,
    `promote-dev` #100888, `cw v0.4.51`), via
    `scripts/runtime/dev/with-dev-personal-walk.sh` in an isolated tmpfs `HOME`:
    step 1 (`>10 min` remaining) exited 0 with `expires_at_unix` and token
    digests unchanged; step 2 (`now + 540`) exited 0 and rotated both tokens
    with `ttl = 3599 s`; step 3 (`now + 0`, two concurrent `cw org list`
    processes) both exited 0 and coalesced to one rotation (`ttl = 3599 s`).
    Dev Prometheus `codewire_idp_refresh_grants_total{client="codewire-cli"}`
    gained exact `+2` `outcome="rotated"` across steps 2 and 3 (`0` `replayed`,
    `0` `revoked`), and all tokens introspected `inactive` after teardown.
  - Production, 2026-12-06–2026-12-07 (`v0.4.59`, prior to `v0.4.60` rollout,
    evidence on #4786): first real Production rotated refresh grant observed in
    Prometheus (`codewire_idp_refresh_grants_total{client="codewire-cli", outcome="rotated"} = 1`
    in the `2026-12-06T13:00Z`–`22:00Z` window, `0` `replayed`, `0` `revoked`,
    `0` replay log lines, `CodewireIdpRefreshRevocations` and
    `CodewireIdpNotScraped` alerts inactive/ok).

## `native-refresh-on-401`: a refused token is refreshed once

- **Entry points:** any unary `cw` command.
- **States to exercise:**
  - the access token refused by the auth layer while its saved expiry is still
    an hour away and its refresh token is still valid: the command refreshes
    once and succeeds;
  - the sign-in (both access and refresh tokens) revoked: the command fails
    once, saying `not signed in` with `→ cw login`, and makes no second
    refresh;
  - an `Unauthenticated` from a handler, without `BEARER_REFUSED`: returned
    as it is, sent once and with no refresh. Only a test can make one on
    purpose; it is `codewire-client`'s test that counts the sends.
- **Driving it:** from a fresh sign-in, with `$ISSUER` the IdP's origin:
  1. Cause the auth layer to refuse only the access token while the refresh
     token stays valid (without mutating the IdP database, replace
     `.access_token` in `$H/.config/cw/credentials.json` with an unknown bearer
     value while keeping `expires_at_unix` more than 10 minutes ahead and
     keeping `.refresh_token`, then `chmod 600 $H/.config/cw/credentials.json`),
     then run `HOME=$H cw org list`.
  2. Revoke the sign-in (since #5688, revoking an access token via
     `/api/oauth/revoke` deletes every access, refresh, and user token of the
     same `sign_in_id`):
     `jq -j .access_token $H/.config/cw/credentials.json | curl -sS -o /dev/null -w '%{http_code}\n' -X POST "$ISSUER/api/oauth/revoke" --data-urlencode token@- -d client_id=codewire-cli`
     (optionally repeat with `.refresh_token`), then `HOME=$H cw org list`.
- **Proof:** a refused bearer receives HTTP `401` with `google.rpc.ErrorInfo`
  domain `codewire.sh` and reason `BEARER_REFUSED`. In step 1 the command exits
  0, the saved access and refresh tokens change to a fresh 1-hour pair, and
  `codewire_idp_refresh_grants_total{client="codewire-cli"}` gains one
  `rotated`. In step 2 the revocation answers `200`, both tokens introspect
  `inactive`, the command exits non-zero with the sign-in message, and the
  counter gains nothing.
- **Gotchas:**
  - a `cw` from before #6145 fails step 1 with the sign-in message. That is the
    behaviour this step replaces, so check the version first;
  - use `jq -j` (never `jq -r`) when piping a token into
    `curl --data-urlencode token@-`: `jq -r` appends a trailing newline that
    changes the token hash on the server so `/api/oauth/revoke` returns `200`
    without revoking the token.
- **Observed:**
  - Dev, 2026-12-07, Dev source `d1d96d1a6a` (`codewire/deploy` `af4e8434`,
    `promote-dev` #100888, `cw v0.4.51`), via
    `scripts/runtime/dev/with-dev-personal-walk.sh` in an isolated tmpfs `HOME`:
    direct probe confirmed HTTP `401` with `google.rpc.ErrorInfo`
    (`domain="codewire.sh"`, `reason="BEARER_REFUSED"`); in step 1 with a
    replaced access token and `expires_at_unix` `3599 s` ahead, `cw org list`
    exited 0, rotated both tokens (`ttl = 3599 s`), and gained exact `+1`
    `outcome="rotated"` (`0` `replayed`, `0` `revoked`); in step 2
    `POST /api/oauth/revoke` with `jq -j .access_token` answered `200` and
    revoked the entire `sign_in_id` (both access and refresh tokens
    introspected `inactive`), repeating with `.refresh_token` answered `200`,
    and `cw org list` exited `1` with
    `Not signed in: your saved sign-in is no longer accepted` / `-> cw login`
    and `+0` refreshes. All rotated tokens introspected `inactive` after
    teardown.
  - Production: Dev only (it revokes tokens).

## `native-stream-past-expiry`: a stream outlives its access token

- **Entry points:** `cw logs --follow`, `cw shell`.
- **States to exercise:** a stream opened inside the access token's last
  minutes keeps running after the token expires (#3827).
- **Driving it:** a running Sandbox of the test account with a named session
  writing a line a minute. Move the saved expiry in
  `$H/.config/cw/credentials.json` 11 minutes ahead, so no refresh runs, then
  open `HOME=$H cw logs <sandbox> --session <session> --follow` and leave it
  past the expiry while the Sandbox writes a line a minute.
- **Proof:** lines written after the expiry still arrive, and the stream
  ends only when it is closed.
- **Gotchas:** the moved expiry only stops `cw` refreshing. The server still
  holds the real one, so wait an hour from the sign-in, not from the edit.
- **Observed:**
  - Dev, 2026-12-07, partly, Dev source `d1d96d1a6a` (`codewire/deploy`
    `af4e8434`, `promote-dev` #100888, `cw v0.4.51`), via
    `scripts/runtime/dev/with-dev-personal-walk.sh` in an isolated tmpfs `HOME`:
    created a scratch Sandbox, started a detached heartbeat session, moved
    `expires_at_unix` to `+660 s` (11 minutes ahead), followed live output with
    `cw logs <sandbox> --session hb --follow` with `0` token refreshes
    (unchanged access and refresh token digests), then removed the scratch
    Sandbox by exact name (`0` environments left). The 60-minute real-time wait
    past the server-side access-token expiry (and `cw shell` past expiry) is
    not yet observed.
  - Production: not yet observed.

## `native-apps`: the desktop and iOS apps stay signed in

- **Entry points:** the desktop app; the iOS app.
- **States to exercise:**
  - the app left open past its access token's expiry, then used: it works
    with no sign-in screen;
  - its access token revoked on the IdP, then used: it refreshes once and
    works;
  - its refresh token revoked too: it asks the user to sign in again.
- **Driving it:** sign in as the test account, leave the app open for more
  than an hour, then list environments. The app's tokens aren't in a file,
  so revoke them on Dev's IdP database by the test account and client (Dev
  only; on Production this is a data write):
  `DELETE FROM oidc_access_tokens WHERE user_id = $1 AND client_id = $2`,
  then the same on `oidc_refresh_tokens`.
- **Proof:** the environment list loads each time, the counter gains a
  `rotated` for `codewire-desktop` or `codewire-ios` each time, and the
  sign-in screen appears only after both tokens are revoked. On Production
  only the first state is walked, with the owner's own app.
- **Gotchas:** an iOS app sent to the background may be suspended. Bring it
  to the front before the hour ends as well as after.
- **Observed:**
  - Dev: not yet observed (requires owner desktop and iOS devices).
  - Production: not yet observed (requires owner desktop and iOS devices).
