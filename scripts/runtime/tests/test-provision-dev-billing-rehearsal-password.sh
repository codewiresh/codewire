#!/usr/bin/env bash
set -euo pipefail
unset CODEWIRE_OPENBAO_ADDR CODEWIRE_SERVER_URL  # the tests exercise the script defaults

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PROVISIONER="$ROOT/scripts/runtime/dev/provision-dev-billing-rehearsal-password.sh"
mkdir -p "$ROOT/.tmp"
TEST_TMP="$(mktemp -d "$ROOT/.tmp/codewire-dev-billing-password-provision-tests.XXXXXX")"
chmod 0700 "$TEST_TMP"

readonly EMAIL="codewire-dev-billing-rehearsal@codewire-dev.sh"
readonly API_KEY="cw_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
readonly OLD_PASSWORD="old-synthetic-billing-password-000000000000"
readonly BAO_TOKEN_FIXTURE="synthetic-dev-reader-token-3099"
readonly ACCESS_HASH="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
# shellcheck disable=SC2016 # A literal PHC string, not an expansion.
readonly HASH='$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g'

[[ "$(stat -f -c %T /dev/shm 2>/dev/null)" == tmpfs ]] ||
  { printf 'dev billing-rehearsal password provisioning tests: /dev/shm is not tmpfs\n' >&2; exit 1; }
SHM_TMP="$(mktemp -d /dev/shm/codewire-billing-password-provision-tests.XXXXXX)"
chmod 0700 "$SHM_TMP"

cleanup() { rm -rf -- "$TEST_TMP" "$SHM_TMP"; }
trap cleanup EXIT
fail() { printf 'dev billing-rehearsal password provisioning tests: %s\n' "$*" >&2; exit 1; }

make_fake_tools() {
  local bin="$1"
  mkdir -p "$bin"

  cat >"$bin/kubectl" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == '-n dev get pods -l cnpg.io/cluster=codewire-db,cnpg.io/instanceRole=primary -o name' ]]; then
  printf 'pod/codewire-db-2\n'; exit 0
fi
[[ "$1 $2 $3 $4 $5" == "-n dev exec -i codewire-db-2" ]] || exit 91
printf '%s\n' "$*" >>"$MOCK_STATE/psql.args"
sql="$(cat)"
printf '%s\n' "$sql" >>"$MOCK_STATE/psql.sql"
if [[ "$sql" == *'INSERT INTO accounts'* ]]; then
  printf 'db-account\n' >>"$MOCK_STATE/events"
  [[ "$MOCK_MODE" != db_failure ]] || exit 1
  printf 'state|1|1|1|1|1|1|1\n'
elif [[ "$sql" == *"'user_token ' ||"* ]]; then
  printf 'db-list\n' >>"$MOCK_STATE/events"
  printf 'session s-1\nrefresh r-1\naccess %s\nuser_token u-1\n' "$ACCESS_HASH"
elif [[ "$sql" == *'DELETE FROM sessions'* ]]; then
  printf 'db-revoke\n' >>"$MOCK_STATE/events"
  printf 'revoked|1|1|1|1\nremaining|0\n'
else
  exit 92
fi
FAKE

  cat >"$bin/bao" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
[[ "$BAO_ADDR" == https://openbao.example.invalid ]] || exit 92
case "$1 $2" in
  'kv get')
    [[ "$3" == '-format=json' && "$4" == 'apps/codewire/dev/ci-billing-rehearsal' ]] || exit 93
    [[ "${BAO_TOKEN:-}" == 'synthetic-dev-reader-token-3099' ]] || exit 94
    [[ "$HOME" == */bao-home && -d "$HOME" ]] || exit 95
    printf 'bao-get\n' >>"$MOCK_STATE/events"
    if [[ -f "$MOCK_STATE/published.json" ]]; then
      jq -n --slurpfile data "$MOCK_STATE/published.json" '{data: {metadata: {version: 4}, data: $data[0]}}'
      exit 0
    fi
    case "$MOCK_MODE" in
      add_password|db_failure)
        jq -n --arg apiKey "$API_KEY" --arg email "$EMAIL" \
          '{data: {metadata: {version: 3}, data: {apiKey: $apiKey, userEmail: $email}}}' ;;
      rotate|cas_failure|probe_failure|old_accepted|revoke_refused)
        jq -n --arg apiKey "$API_KEY" --arg password "$OLD_PASSWORD" --arg email "$EMAIL" \
          '{data: {metadata: {version: 3}, data: {apiKey: $apiKey, password: $password, userEmail: $email}}}' ;;
      malformed)
        printf '{"data":{"metadata":{"version":3},"data":{"userEmail":"bad"}}}\n' ;;
      permission)
        printf 'permission denied (status code: 403)\n' >&2; exit 2 ;;
      *)
        printf 'No value found at apps/data/codewire/dev/ci-billing-rehearsal\n' >&2; exit 2 ;;
    esac ;;
  'kv put')
    [[ -z "${BAO_TOKEN:-}" && "$HOME" != */bao-home ]] || exit 96
    [[ "$3" == '-cas=3' && "$4" == 'apps/codewire/dev/ci-billing-rehearsal' && "$5" == @* ]] || exit 97
    printf 'bao-put %s\n' "$3" >>"$MOCK_STATE/events"
    [[ "$MOCK_MODE" != cas_failure ]] || exit 2
    cp "${5#@}" "$MOCK_STATE/published.json" ;;
  *) exit 98 ;;
esac
FAKE

  cat >"$bin/../access" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == 'bao codewire-dev-test-identities-reader' ]] || exit 95
printf 'token\n' >>"$MOCK_STATE/tokens"
printf '%s' 'synthetic-dev-reader-token-3099' >&3
FAKE
  chmod 0755 "$bin/../access"

  cat >"$bin/curl" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$MOCK_STATE/argv"
url="" jar="" body="" origin="" header_file=""
while (($# > 0)); do
  case "$1" in
    --url) url="$2"; shift 2 ;;
    --header) header_file="${2#@}"; shift 2 ;;
    -c) jar="$2"; shift 2 ;;
    --data) body="$2"; shift 2 ;;
    -H) [[ "$2" != Origin:* ]] || origin="${2#Origin: }"; shift 2 ;;
    -o|--output|-w|--write-out|-b|-X|--request|--max-time|--connect-timeout|--retry|--max-redirs|--proto|--noproxy) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
case "$url" in
  https://openbao.example.invalid/v1/auth/token/revoke-self)
    [[ "$(<"$header_file")" == 'X-Vault-Token: synthetic-dev-reader-token-3099' ]] || exit 97
    printf 'revoke\n' >>"$MOCK_STATE/revokes"
    if [[ "$MOCK_MODE" == revoke_refused ]]; then printf '403'; else printf '204'; fi ;;
  */api/auth/sign-in)
    if jq -e --arg old "$OLD_PASSWORD" '.password == $old' "${body#@}" >/dev/null; then
      printf 'curl sign-in-old\n' >>"$MOCK_STATE/events"
      if [[ "$MOCK_MODE" == old_accepted ]]; then
        printf '#HttpOnly_codewire-dev.sh\tFALSE\t/\tTRUE\t0\tcodewire.session_token\told\n' >"$jar"
        printf '200'
      else
        printf '401'
      fi
      exit 0
    fi
    printf 'curl sign-in\n' >>"$MOCK_STATE/events"
    jq -e --slurpfile doc "$MOCK_STATE/published.json" \
      '.password == $doc[0].password and .email == $doc[0].userEmail' "${body#@}" >/dev/null || exit 94
    if [[ "$MOCK_MODE" == probe_failure ]]; then printf '401'; exit 0; fi
    printf '#HttpOnly_codewire-dev.sh\tFALSE\t/\tTRUE\t0\tcodewire.session_token\tprobe\n' >"$jar"
    printf '200' ;;
  */api/auth/sign-out)
    [[ "$origin" == https://codewire-dev.sh ]] || exit 96
    printf 'curl sign-out\n' >>"$MOCK_STATE/events" ;;
  *) exit 95 ;;
esac
FAKE

  cat >"$bin/argon2" <<FAKE
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$*" >>"\$MOCK_STATE/argv"
[[ "\$*" == *' -id -t 3 -m 16 -p 2 -l 32 -e' ]] || exit 96
password="\$(cat)"
[[ \${#password} == 43 ]] || exit 97
printf '%s\n' '$HASH'
FAKE
  chmod 0755 "$bin"/*
}

run_case() {
  local name="$1" mode="$2" expect="$3"; shift 3
  CASE="$TEST_TMP/$name"
  mkdir -p "$CASE/state" "$CASE/kube" "$CASE/tmp"
  local runtime="${CASE_RUNTIME:-$SHM_TMP/$name}"
  [[ -n "${CASE_RUNTIME:-}" ]] || mkdir -m 0700 "$runtime"
  : >"$CASE/state/events"
  : >"$CASE/state/argv"
  : >"$CASE/state/tokens"
  : >"$CASE/state/revokes"
  make_fake_tools "$CASE/bin"
  local status=0
  local -a server=()
  [[ -z "${SERVER_URL:-}" ]] || server=(CODEWIRE_SERVER_URL="$SERVER_URL")
  env -i PATH="$CASE/bin:$PATH" HOME="$CASE" TMPDIR="$CASE/tmp" XDG_RUNTIME_DIR="$runtime" \
    MOCK_STATE="$CASE/state" MOCK_MODE="$mode" \
    INFRA_KUBECONFIG_DIR="${KUBE_DIR-$CASE/kube}" KUBECONFIG="$CASE/kube/scoped.yaml" \
    CODEWIRE_ACCESS_CLIENT="$CASE/access" \
    EMAIL="$EMAIL" API_KEY="$API_KEY" OLD_PASSWORD="$OLD_PASSWORD" ACCESS_HASH="$ACCESS_HASH" \
    "${server[@]}" bash "$PROVISIONER" "$@" >"$CASE/out" 2>&1 || status=$?
  if [[ "$expect" == pass ]]; then
    [[ "$status" == 0 ]] || { cat "$CASE/out" >&2; fail "$name: expected success, exit $status"; }
  else
    [[ "$status" != 0 ]] || { cat "$CASE/out" >&2; fail "$name: expected failure"; }
  fi
  local secret
  for secret in "$API_KEY" "$OLD_PASSWORD" "$BAO_TOKEN_FIXTURE" \
    "$( [[ -f "$CASE/state/published.json" ]] && jq -r .password "$CASE/state/published.json" )"; do
    [[ -n "$secret" ]] || continue
    ! grep -qF -- "$secret" "$CASE/out" || fail "$name: a secret reached output"
    ! grep -qF -- "$secret" "$CASE/state/argv" || fail "$name: a secret reached argv"
    ! grep -qF -- "$secret" "$CASE/state/psql.sql" 2>/dev/null || fail "$name: a secret reached the database"
    ! grep -qF -- "$secret" "$CASE/state/psql.args" 2>/dev/null || fail "$name: a secret reached kubectl argv"
  done
  [[ "$(wc -l <"$CASE/state/revokes")" == "$(wc -l <"$CASE/state/tokens")" ]] ||
    fail "$name: an OpenBao reader token was left unrevoked"
  [[ -z "$(find "$CASE/tmp" -mindepth 1 -print -quit)" ]] || fail "$name: wrote to disk TMPDIR"
  [[ -z "$(find "$runtime" -mindepth 1 -print -quit)" ]] || fail "$name: left temporary files"
}

expect_events() {
  local want="$1"
  [[ "$(cat "$CASE/state/events")" == "$want" ]] ||
    fail "$(basename "$CASE"): events were [$(tr '\n' ',' <"$CASE/state/events")], want [$(tr '\n' ',' <<<"$want")]"
}
expect_output() {
  grep -qF -- "$1" "$CASE/out" || { cat "$CASE/out" >&2; fail "$(basename "$CASE"): output lacks: $1"; }
}

run_case add_password add_password pass
expect_events $'bao-get\ndb-account\nbao-put -cas=3\nbao-get\ncurl sign-in\ncurl sign-out\ndb-list\ndb-revoke'
expect_output 'PASS canonical_store=openbao path=apps/codewire/dev/ci-billing-rehearsal sign_in_probe=true old_password_refused=not_applicable'
expect_output 'api_key_preserved=true org_create_limit=200 secret_values_printed=false'
grep -qF "VALUES (:'rehearsal_user_id', 'org_create', 200, 'provision-dev-billing-rehearsal-password', NOW())" "$CASE/state/psql.sql" ||
  fail 'add_password: SQL did not upsert org_create rate_limit_overrides'
grep -qF "AND name = 'org_create' AND max_requests = 200)" "$CASE/state/psql.sql" ||
  fail 'add_password: SQL did not verify org_create rate_limit_overrides'
jq -e --arg apiKey "$API_KEY" --arg email "$EMAIL" \
  'keys == ["apiKey", "password", "userEmail"] and .apiKey == $apiKey and .userEmail == $email and (.password | test("^[A-Za-z0-9_-]{43}$"))' \
  "$CASE/state/published.json" >/dev/null || fail 'add_password: published document has wrong shape'
[[ "$(wc -l <"$CASE/state/tokens")" == 2 ]] || fail 'add_password: expected 2 reader tokens'

run_case rotate rotate pass
expect_events $'bao-get\ndb-account\nbao-put -cas=3\nbao-get\ncurl sign-in\ncurl sign-out\ndb-list\ndb-revoke\ncurl sign-in-old'
expect_output 'old_password_refused=true'
[[ "$(jq -r .password "$CASE/state/published.json")" != "$OLD_PASSWORD" ]] ||
  fail 'rotate: password did not change'
[[ "$(jq -r .apiKey "$CASE/state/published.json")" == "$API_KEY" ]] ||
  fail 'rotate: apiKey was not preserved'

run_case permission permission fail
expect_events 'bao-get'
expect_output 'the access client token lacks the exact Dev path apps/codewire/dev/ci-billing-rehearsal'

run_case revoke_refused revoke_refused fail
expect_events 'bao-get'
expect_output 'the OpenBao reader token was not confirmed revoked'

run_case malformed malformed fail
expect_events 'bao-get'
expect_output 'unexpected shape'

run_case cas_failure cas_failure fail
expect_events $'bao-get\ndb-account\nbao-put -cas=3'
expect_output 'the OpenBao CAS write failed'

run_case probe_failure probe_failure fail
expect_events $'bao-get\ndb-account\nbao-put -cas=3\nbao-get\ncurl sign-in'
expect_output 'no session or CLI sign-in was revoked'

run_case old_accepted old_accepted fail
expect_events $'bao-get\ndb-account\nbao-put -cas=3\nbao-get\ncurl sign-in\ncurl sign-out\ndb-list\ndb-revoke\ncurl sign-in-old\ncurl sign-out'
expect_output 'Dev still accepts the old password'

SERVER_URL=https://codewire.sh run_case production_server add_password fail
expect_events ''
expect_output 'exists only on Dev; refusing server https://codewire.sh'

KUBE_DIR="" run_case no_kube_access add_password fail
expect_events ''
expect_output 'scoped Infra kube-access wrapper'

mkdir -m 0700 "$TEST_TMP/disk-runtime"
CASE_RUNTIME="$TEST_TMP/disk-runtime" run_case disk_runtime add_password fail
expect_events ''
expect_output 'XDG_RUNTIME_DIR is not on tmpfs'

printf 'dev billing-rehearsal password provisioning tests: PASS\n'
