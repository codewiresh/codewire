#!/usr/bin/env bash
# Provision or rotate the password of the synthetic Dev billing-rehearsal
# identity (codewire-dev-billing-rehearsal@codewire-dev.sh) so the Dev billing
# round trip (scripts/runtime/dev/smoke-dev-billing-roundtrip.sh) can call
# BillingService/AddCredit with a browser session (#5688, NeverKey).
#
# Preserves the identity's existing apiKey in apps/codewire/dev/ci-billing-rehearsal
# so read-only billing walks through with-dev-smoke-auth.sh keep working.
#
# Run only through Infra's scoped kube-access wrapper; reads use the narrow
# codewire-dev-test-identities-reader workstation role and writes use the
# everyday human OpenBao OIDC session. No secret value is ever printed or put on argv.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly DEV_ORIGIN="https://codewire-dev.sh"
readonly OPENBAO_ADDR="${CODEWIRE_OPENBAO_ADDR:-https://openbao.example.invalid}"
readonly OPENBAO_READER_ROLE="codewire-dev-test-identities-reader"
readonly CODEWIRE_SERVER_URL="${CODEWIRE_SERVER_URL:-$DEV_ORIGIN}"
readonly OPENBAO_PATH="apps/codewire/dev/ci-billing-rehearsal"
readonly REHEARSAL_EMAIL="codewire-dev-billing-rehearsal@codewire-dev.sh"
readonly REHEARSAL_ORG_SLUG="codewire-dev-billing-rehearsal"
readonly KUBE_NAMESPACE="dev"
# The idp's argon2id parameters (crates/codewire-idp/src/auth_session.rs).
readonly ARGON2_ARGS=(-id -t 3 -m 16 -p 2 -l 32 -e)

KUBE_CONTEXT="${KUBE_CONTEXT:-}"
POSTGRES_POD="${POSTGRES_POD:-}"
POSTGRES_CONTAINER="${POSTGRES_CONTAINER:-postgres}"
POSTGRES_DB="${POSTGRES_DB:-codewire}"
POSTGRES_USER="${POSTGRES_USER:-postgres}"
TMPDIR_WORK=""

usage() {
  cat <<'USAGE'
Usage:
  scripts/runtime/dev/provision-dev-billing-rehearsal-password.sh [options]

Dev only. Adds or rotates the generated password for the existing synthetic
Dev billing-rehearsal account (codewire-dev-billing-rehearsal@codewire-dev.sh),
leaving its API key and Regular-rate-card organization intact.

The password is hashed locally (argon2id, read from stdin), written to the
database `accounts` table, and CAS-published alongside the existing `apiKey`
and `userEmail` into apps/codewire/dev/ci-billing-rehearsal. After proving a
sign-in on Dev, any existing sessions and OAuth tokens for the account are
revoked by exact id (api_keys are untouched), and on rotation the old password
is confirmed refused (HTTP 401).

Options:
  --context CONTEXT         kubectl context
  --postgres-pod POD        Postgres pod (default: the codewire-db primary)
  -h, --help                Show this help
USAGE
}

log() { printf '[runtime-billing-password-provision] %s\n' "$*" >&2; }
die() { printf '[runtime-billing-password-provision] ERROR: %s\n' "$*" >&2; exit 1; }

secure_remove() {
  [[ "$#" -gt 0 ]] || return 0
  if command -v shred >/dev/null 2>&1; then
    shred -u -- "$@" 2>/dev/null && return 0
  fi
  rm -f -- "$@" 2>/dev/null
}

cleanup() {
  local status=0
  if [[ -n "$TMPDIR_WORK" && -d "$TMPDIR_WORK" ]]; then
    if [[ -d "$TMPDIR_WORK/bao-read" ]] && declare -F openbao_access_cleanup >/dev/null 2>&1; then
      openbao_access_cleanup "$TMPDIR_WORK/bao-read" "$OPENBAO_ADDR" || status=1
    fi
    while IFS= read -r -d '' file; do secure_remove "$file" || status=1; done \
      < <(find "$TMPDIR_WORK" -type f -print0)
    while IFS= read -r -d '' dir; do rmdir "$dir" 2>/dev/null || status=1; done \
      < <(find "$TMPDIR_WORK" -depth -type d -print0)
    [[ ! -e "$TMPDIR_WORK" ]] || status=1
  fi
  TMPDIR_WORK=""
  return "$status"
}
trap 'cleanup || true' EXIT
trap 'exit 130' HUP INT TERM

require_cmd() { command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"; }

while (($# > 0)); do
  case "$1" in
    --context) [[ $# -ge 2 ]] || die '--context requires a value'; KUBE_CONTEXT="$2"; shift 2 ;;
    --postgres-pod) [[ $# -ge 2 ]] || die '--postgres-pod requires a value'; POSTGRES_POD="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

case "$-" in *x*) die 'shell tracing is enabled; rerun without set -x' ;; esac
[[ "$CODEWIRE_SERVER_URL" == "$DEV_ORIGIN" ]] ||
  die "this identity exists only on Dev; refusing server $CODEWIRE_SERVER_URL"
for command in argon2 awk bao basenc cmp curl find grep id jq kubectl mktemp rg rm rmdir sed stat tr wc; do
  require_cmd "$command"
done
[[ -n "${INFRA_KUBECONFIG_DIR:-}" && -n "${KUBECONFIG:-}" ]] ||
  die 'run through the scoped Infra kube-access wrapper'
[[ "$KUBECONFIG" == "$INFRA_KUBECONFIG_DIR"/* ]] ||
  die 'KUBECONFIG is outside the scoped Infra kube-access directory'
[[ "${BAO_ADDR:-$OPENBAO_ADDR}" == "$OPENBAO_ADDR" ]] ||
  die 'BAO_ADDR must be the canonical OpenBao Tailnet endpoint'
export BAO_ADDR="$OPENBAO_ADDR"

[[ "${XDG_RUNTIME_DIR:-}" == /* && -d "$XDG_RUNTIME_DIR" && ! -L "$XDG_RUNTIME_DIR" &&
  "$(stat -c '%a:%u' "$XDG_RUNTIME_DIR")" == "700:$(id -u)" ]] ||
  die 'XDG_RUNTIME_DIR must be your own 0700 runtime directory'
case "$(stat -f -c %T "$XDG_RUNTIME_DIR")" in
  tmpfs|ramfs) ;;
  *) die 'XDG_RUNTIME_DIR is not on tmpfs; the password must never reach a disk' ;;
esac

# shellcheck source=scripts/runtime/dev/openbao-access-token.sh
source "$ROOT/scripts/runtime/dev/openbao-access-token.sh"
openbao_access_admit || die 'the workstation access client is not available'

ulimit -c 0 || die 'cannot disable core dumps'
umask 077
TMPDIR_WORK="$(mktemp -d "$XDG_RUNTIME_DIR/codewire-billing-password-provision.XXXXXX")"
chmod 0700 "$TMPDIR_WORK"
BAO_READ_DIR="$TMPDIR_WORK/bao-read"
mkdir -m 0700 "$BAO_READ_DIR"
PASSWORD_FILE="$TMPDIR_WORK/password"
HASH_FILE="$TMPDIR_WORK/hash"
PAYLOAD="$TMPDIR_WORK/payload.json"
OLD_DOCUMENT="$TMPDIR_WORK/old.json"
CURRENT_DOCUMENT="$TMPDIR_WORK/current.json"
SIGN_IN_BODY="$TMPDIR_WORK/sign-in.json"
OLD_SIGN_IN_BODY="$TMPDIR_WORK/old-sign-in.json"
COOKIE_JAR="$TMPDIR_WORK/cookies"
OLD_COOKIE_JAR="$TMPDIR_WORK/old-cookies"
BAO_STDERR="$TMPDIR_WORK/bao.stderr"
DB_RESULT="$TMPDIR_WORK/db-result"
GRANT_IDS="$TMPDIR_WORK/grant-ids"
for file in "$PASSWORD_FILE" "$HASH_FILE" "$PAYLOAD" "$OLD_DOCUMENT" "$CURRENT_DOCUMENT" \
  "$SIGN_IN_BODY" "$OLD_SIGN_IN_BODY" "$COOKIE_JAR" "$OLD_COOKIE_JAR" \
  "$BAO_STDERR" "$DB_RESULT" "$GRANT_IDS"; do
  : >"$file"
  chmod 0600 "$file"
done

KUBECTL=(kubectl)
[[ -z "$KUBE_CONTEXT" ]] || KUBECTL+=(--context "$KUBE_CONTEXT")
if [[ -z "$POSTGRES_POD" ]]; then
  primaries="$("${KUBECTL[@]}" -n "$KUBE_NAMESPACE" get pods \
    -l cnpg.io/cluster=codewire-db,cnpg.io/instanceRole=primary -o name)" ||
    die 'cannot list the codewire-db primary'
  [[ "$(wc -l <<<"$primaries")" == 1 && "$primaries" == pod/codewire-db-* ]] ||
    die 'expected exactly one codewire-db primary'
  POSTGRES_POD="${primaries#pod/}"
fi
readonly POSTGRES_POD
run_psql() {
  "${KUBECTL[@]}" -n "$KUBE_NAMESPACE" exec -i "$POSTGRES_POD" \
    -c "$POSTGRES_CONTAINER" -- psql -X -qAt -v ON_ERROR_STOP=1 \
    -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"
}

sign_in() {
  curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -c "$2" \
    -H 'Content-Type: application/json' --data "@$1" \
    "$CODEWIRE_SERVER_URL/api/auth/sign-in"
}

sign_out() {
  curl -sS --max-time 30 -o /dev/null -b "$1" -H "Origin: $CODEWIRE_SERVER_URL" \
    -X POST "$CODEWIRE_SERVER_URL/api/auth/sign-out"
}

read_openbao_with_reader() {
  local output="$1" kv_rc=0
  : >"$BAO_STDERR"
  openbao_access_acquire "$BAO_READ_DIR" "$OPENBAO_READER_ROLE" ||
    die 'no OpenBao reader token from the access client'
  openbao_access_kv_get "$BAO_READ_DIR" "$OPENBAO_ADDR" "$OPENBAO_PATH" "$output" "$BAO_STDERR" || kv_rc=$?
  openbao_access_revoke "$BAO_READ_DIR" "$OPENBAO_ADDR" ||
    die 'the OpenBao reader token was not confirmed revoked'
  return "$kv_rc"
}

log "reading existing OpenBao document $OPENBAO_PATH"
if ! read_openbao_with_reader "$OLD_DOCUMENT"; then
  if rg -qi 'permission denied|status code: 403|code 403' "$BAO_STDERR"; then
    die "the access client token lacks the exact Dev path $OPENBAO_PATH"
  fi
  die "unable to read OpenBao $OPENBAO_PATH; provision the billing-rehearsal identity first"
fi
jq -e --arg email "$REHEARSAL_EMAIL" '
  (.data.metadata.version | type == "number" and . > 0) and
  (.data.data | type == "object" and
    (keys == ["apiKey", "userEmail"] or
      (keys == ["apiKey", "password", "userEmail"] and
        (.password | type == "string" and length > 0)))) and
  (.data.data.apiKey | type == "string" and test("^cw_[0-9a-f]{64}$")) and
  .data.data.userEmail == $email
' "$OLD_DOCUMENT" >/dev/null || die "OpenBao $OPENBAO_PATH has an unexpected shape"
old_version="$(jq -er '.data.metadata.version' "$OLD_DOCUMENT")"
if jq -e '.data.data | has("password")' "$OLD_DOCUMENT" >/dev/null; then
  jq '{email: .data.data.userEmail, password: .data.data.password}' \
    "$OLD_DOCUMENT" >"$OLD_SIGN_IN_BODY"
fi

log 'generating a new password and its argon2id hash'
head -c 32 /dev/urandom | basenc --base64url | tr -d '=\n' >"$PASSWORD_FILE"
[[ "$(stat -c %s "$PASSWORD_FILE")" == 43 ]] || die 'password generation failed'
salt="$(head -c 12 /dev/urandom | basenc --base64url | tr -d '=\n')"
argon2 "$salt" "${ARGON2_ARGS[@]}" <"$PASSWORD_FILE" >"$HASH_FILE" ||
  die 'argon2 hashing failed'
awk 'NR == 1 && /^\$argon2id\$v=19\$m=65536,t=3,p=2\$[A-Za-z0-9+\/]+\$[A-Za-z0-9+\/]+$/ { ok=1; next }
  { ok=0; exit } END { exit ok == 1 ? 0 : 1 }' "$HASH_FILE" ||
  die 'argon2 did not return one well-formed PHC hash'

log 'writing the password hash for the billing-rehearsal account'
{
  printf '\\set hash %s\n' "'$(awk 'NR == 1' "$HASH_FILE")'"
  cat <<'SQL'
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
BEGIN;
SELECT id AS rehearsal_user_id FROM users WHERE email = :'email' \gset
SELECT id AS rehearsal_org_id FROM organizations WHERE slug = :'org_slug' \gset
UPDATE users
SET email_verified = true,
    email_vouched_by = NULL,
    enabled = true,
    is_admin = false,
    two_factor_enabled = false,
    failed_login_attempts = 0,
    locked_until = NULL,
    updated_at = NOW()
WHERE id = :'rehearsal_user_id';
DELETE FROM accounts WHERE user_id = :'rehearsal_user_id';
INSERT INTO accounts (id, user_id, provider_id, account_id, password, created_at, updated_at)
VALUES (encode(public.gen_random_bytes(16), 'hex'), :'rehearsal_user_id', 'credential', :'email',
  :'hash', NOW(), NOW());
INSERT INTO rate_limit_overrides (user_id, name, max_requests, updated_by, updated_at)
VALUES (:'rehearsal_user_id', 'org_create', 200, 'provision-dev-billing-rehearsal-password', NOW())
ON CONFLICT (user_id, name) DO UPDATE
  SET max_requests = EXCLUDED.max_requests,
      updated_by = EXCLUDED.updated_by,
      updated_at = NOW();
SELECT 'state',
  (SELECT count(*) FROM users WHERE id = :'rehearsal_user_id' AND enabled AND email_verified
    AND NOT COALESCE(is_admin, false) AND NOT COALESCE(two_factor_enabled, false)),
  (SELECT count(*) FROM accounts WHERE user_id = :'rehearsal_user_id' AND provider_id = 'credential'),
  (SELECT count(*) FROM accounts WHERE user_id = :'rehearsal_user_id'),
  (SELECT count(*) FROM org_members WHERE user_id = :'rehearsal_user_id'),
  (SELECT count(*) FROM org_members WHERE org_id = :'rehearsal_org_id'
    AND user_id = :'rehearsal_user_id' AND role = 'owner'),
  (SELECT count(*) FROM organizations WHERE id = :'rehearsal_org_id'
    AND rate_card = 'regular' AND NOT billing_exempt
    AND deletion_state = 'active' AND suspended_at IS NULL),
  (SELECT count(*) FROM rate_limit_overrides WHERE user_id = :'rehearsal_user_id'
    AND name = 'org_create' AND max_requests = 200);
COMMIT;
SQL
} | run_psql --set "email=$REHEARSAL_EMAIL" --set "org_slug=$REHEARSAL_ORG_SLUG" >"$DB_RESULT" ||
  die 'the database write failed; nothing was published'
state="$(awk -F'|' '$1 == "state" { $1 = ""; print substr($0, 2) }' "$DB_RESULT")"
readonly EXPECTED_STATE='1 1 1 1 1 1 1'
[[ "$state" == "$EXPECTED_STATE" ]] ||
  die "the database did not reach the expected billing-rehearsal state (got: ${state:-none}; want: $EXPECTED_STATE)"

jq -n --slurpfile old "$OLD_DOCUMENT" --rawfile password "$PASSWORD_FILE" \
  --arg userEmail "$REHEARSAL_EMAIL" '
  {apiKey: $old[0].data.data.apiKey, password: $password, userEmail: $userEmail}
' >"$PAYLOAD"
secure_remove "$OLD_DOCUMENT"
log "CAS-publishing {apiKey, password, userEmail} to $OPENBAO_PATH"
bao kv put -cas="$old_version" "$OPENBAO_PATH" "@$PAYLOAD" >/dev/null 2>"$BAO_STDERR" ||
  die 'the OpenBao CAS write failed; rerun to rotate the password'
read_openbao_with_reader "$CURRENT_DOCUMENT" ||
  die 'the OpenBao readback failed; rerun to rotate'
jq -e --slurpfile payload "$PAYLOAD" '.data.data == $payload[0]' "$CURRENT_DOCUMENT" >/dev/null ||
  die 'the OpenBao readback did not match; a concurrent write won, so rerun to rotate'
secure_remove "$CURRENT_DOCUMENT" "$PAYLOAD"

log 'proving the new password by signing in on Dev'
jq -n --rawfile password "$PASSWORD_FILE" --arg email "$REHEARSAL_EMAIL" \
  '{email: $email, password: $password}' >"$SIGN_IN_BODY"
secure_remove "$PASSWORD_FILE"
status="$(sign_in "$SIGN_IN_BODY" "$COOKIE_JAR")" || die 'the sign-in probe could not reach Dev'
secure_remove "$SIGN_IN_BODY"
[[ "$status" == 200 ]] ||
  die "the sign-in probe answered HTTP $status; no session or CLI sign-in was revoked"
rg -q 'codewire\.session_token' "$COOKIE_JAR" ||
  die 'the sign-in probe returned no session; no session or CLI sign-in was revoked'
sign_out "$COOKIE_JAR" || log 'signing the probe session out failed; it is revoked by id below'
secure_remove "$COOKIE_JAR"

log 'revoking existing sessions and OAuth tokens by exact id (api_keys untouched)'
{
  cat <<'SQL'
SELECT 'session ' || s.id FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email = :'email'
UNION ALL
SELECT 'refresh ' || r.id FROM oidc_refresh_tokens r JOIN users u ON u.id = r.user_id
WHERE u.email = :'email'
UNION ALL
SELECT 'access ' || a.token_hash FROM oidc_access_tokens a JOIN users u ON u.id = a.user_id
WHERE u.email = :'email'
UNION ALL
SELECT 'user_token ' || t.id FROM oidc_user_tokens t JOIN users u ON u.id = t.user_id
WHERE u.email = :'email';
SQL
} | run_psql --set "email=$REHEARSAL_EMAIL" >"$GRANT_IDS" || die 'listing existing sessions failed'
session_ids=() refresh_ids=() access_ids=() user_token_ids=()
while IFS= read -r line; do
  [[ -n "$line" ]] || continue
  [[ "$line" =~ ^(session|refresh|access|user_token)\ ([A-Za-z0-9_-]{1,128})$ ]] ||
    die 'the database listed a session or token id of an unexpected shape'
  case "${BASH_REMATCH[1]}" in
    session) session_ids+=("${BASH_REMATCH[2]}") ;;
    refresh) refresh_ids+=("${BASH_REMATCH[2]}") ;;
    access) access_ids+=("${BASH_REMATCH[2]}") ;;
    user_token) user_token_ids+=("${BASH_REMATCH[2]}") ;;
  esac
done <"$GRANT_IDS"
pg_array() { local IFS=,; printf "'{%s}'" "$*"; }
{
  printf '\\set session_ids %s\n' "$(pg_array "${session_ids[@]}")"
  printf '\\set refresh_ids %s\n' "$(pg_array "${refresh_ids[@]}")"
  printf '\\set access_ids %s\n' "$(pg_array "${access_ids[@]}")"
  printf '\\set user_token_ids %s\n' "$(pg_array "${user_token_ids[@]}")"
  cat <<'SQL'
BEGIN;
WITH rehearsal_user AS (
  SELECT id FROM users WHERE email = :'email'
), revoked_sessions AS (
  DELETE FROM sessions USING rehearsal_user
  WHERE sessions.user_id = rehearsal_user.id AND sessions.id = ANY(:'session_ids'::text[])
  RETURNING sessions.id
), revoked_refresh AS (
  DELETE FROM oidc_refresh_tokens USING rehearsal_user
  WHERE oidc_refresh_tokens.user_id = rehearsal_user.id
    AND oidc_refresh_tokens.id = ANY(:'refresh_ids'::text[])
  RETURNING oidc_refresh_tokens.id
), revoked_access AS (
  DELETE FROM oidc_access_tokens USING rehearsal_user
  WHERE oidc_access_tokens.user_id = rehearsal_user.id
    AND oidc_access_tokens.token_hash = ANY(:'access_ids'::text[])
  RETURNING oidc_access_tokens.token_hash
), revoked_user_tokens AS (
  DELETE FROM oidc_user_tokens USING rehearsal_user
  WHERE oidc_user_tokens.user_id = rehearsal_user.id
    AND oidc_user_tokens.id = ANY(:'user_token_ids'::text[])
  RETURNING oidc_user_tokens.id
)
SELECT 'revoked', (SELECT count(*) FROM revoked_sessions), (SELECT count(*) FROM revoked_refresh),
  (SELECT count(*) FROM revoked_access), (SELECT count(*) FROM revoked_user_tokens);
COMMIT;
SELECT 'remaining',
  (SELECT count(*) FROM sessions WHERE id = ANY(:'session_ids'::text[]))
  + (SELECT count(*) FROM oidc_refresh_tokens WHERE id = ANY(:'refresh_ids'::text[]))
  + (SELECT count(*) FROM oidc_access_tokens WHERE token_hash = ANY(:'access_ids'::text[]))
  + (SELECT count(*) FROM oidc_user_tokens WHERE id = ANY(:'user_token_ids'::text[]));
SQL
} | run_psql --set "email=$REHEARSAL_EMAIL" >"$DB_RESULT" ||
  die 'revoking existing sessions and tokens failed; rerun to rotate'
revoked="$(awk -F'|' '$1 == "revoked" { print $2, $3, $4, $5 }' "$DB_RESULT")"
remaining="$(awk -F'|' '$1 == "remaining" { print $2 }' "$DB_RESULT")"
[[ "$revoked" =~ ^[0-9]+\ [0-9]+\ [0-9]+\ [0-9]+$ && "$remaining" == 0 ]] ||
  die 'a listed session or token is still present; rerun to rotate'
read -r revoked_sessions revoked_refresh revoked_access revoked_user_tokens <<<"$revoked"
log "revoked sessions=$revoked_sessions cli_refresh_tokens=$revoked_refresh cli_access_tokens=$revoked_access user_tokens=$revoked_user_tokens"

old_password_refused=not_applicable
if [[ -s "$OLD_SIGN_IN_BODY" ]]; then
  log 'checking that the old password is refused'
  status="$(sign_in "$OLD_SIGN_IN_BODY" "$OLD_COOKIE_JAR")" ||
    die 'the old-password check could not reach Dev'
  secure_remove "$OLD_SIGN_IN_BODY"
  if [[ "$status" == 200 ]]; then
    sign_out "$OLD_COOKIE_JAR" || true
    die 'Dev still accepts the old password; rerun to rotate'
  fi
  [[ "$status" == 401 ]] || die "the old-password check answered HTTP $status, not 401"
  old_password_refused=true
fi

log "PASS canonical_store=openbao path=$OPENBAO_PATH sign_in_probe=true old_password_refused=$old_password_refused org=$REHEARSAL_ORG_SLUG rate_card=regular api_key_preserved=true org_create_limit=200 secret_values_printed=false"
