#!/usr/bin/env bash
set -euo pipefail
unset CODEWIRE_OPENBAO_ADDR

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$ROOT/scripts/runtime/dev/smoke-dev-billing-roundtrip.sh"

readonly REHEARSAL_EMAIL="codewire-dev-billing-rehearsal@codewire-dev.sh"
readonly PASSWORD_FIXTURE="AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE"
readonly SESSION_TOKEN_FIXTURE="synthetic-session-token-billing-roundtrip-5688"
readonly API_KEY_FIXTURE="cw_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
readonly BAO_TOKEN_FIXTURE="synthetic-bao-token-billing-5688"

mkdir -p "$ROOT/.tmp"
TEST_TMP="$(mktemp -d "$ROOT/.tmp/codewire-billing-roundtrip-tests.XXXXXX")"
chmod 0700 "$TEST_TMP"

TMPFS_BASE="${XDG_RUNTIME_DIR:-/dev/shm}"
[[ -d "$TMPFS_BASE" && -w "$TMPFS_BASE" ]] || TMPFS_BASE=/dev/shm
TMPFS_TMP="$(mktemp -d "$TMPFS_BASE/codewire-billing-roundtrip-runtime.XXXXXX")"
chmod 0700 "$TMPFS_TMP"

cleanup() { rm -rf -- "$TEST_TMP" "$TMPFS_TMP"; }
trap cleanup EXIT

fail() { printf 'smoke-dev-billing-roundtrip tests: %s\n' "$*" >&2; exit 1; }

assert_redacted() {
  local file="$1" marker
  [[ -f "$file" ]] || return 0
  for marker in "$PASSWORD_FIXTURE" "$SESSION_TOKEN_FIXTURE" "$API_KEY_FIXTURE" "$BAO_TOKEN_FIXTURE"; do
    if grep -F "$marker" "$file" >/dev/null; then
      fail "sensitive fixture reached $file"
    fi
  done
}

make_fake_tools() {
  local bin="$1" name
  mkdir -p "$bin"

  cat >"$bin/curl" <<'FAKE_CURL'
#!/usr/bin/env bash
set -euo pipefail
method="GET"
cookie_in=""
cookie_out=""
origin=""
write_out=""
data=""
url=""
header_file=""
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    -X) method="$2"; shift 2 ;;
    -b) cookie_in="$2"; shift 2 ;;
    -c) cookie_out="$2"; shift 2 ;;
    -H)
      if [[ "$2" == Origin:* ]]; then origin="${2#Origin: }"; fi
      shift 2 ;;
    --header)
      header_file="${2#@}"
      shift 2 ;;
    -w) write_out="$2"; shift 2 ;;
    --data)
      if [[ "$2" == "@-" ]]; then data="$(cat)"; else data="$2"; fi
      shift 2 ;;
    --url) url="$2"; shift 2 ;;
    -sS|-s|-o|--max-time|--disable|--silent|--show-error|--proto|--noproxy|--max-redirs|--connect-timeout|--request|--write-out)
      case "$1" in
        -o|--max-time|--proto|--noproxy|--max-redirs|--connect-timeout|--request|--write-out) shift 2 ;;
        *) shift ;;
      esac ;;
    *) url="$1"; shift ;;
  esac
done

# OpenBao revoke-self call from openbao-access-token.sh
if [[ "$url" == "https://openbao.example.invalid/v1/auth/token/revoke-self" ]]; then
  [[ "$(<"$header_file")" == "X-Vault-Token: synthetic-bao-token-billing-5688" ]] || exit 91
  printf 'revoke\n' >>"$MOCK_STATE/events"
  printf '204'
  exit 0
fi

# Never allow Authorization bearer headers on Dev calls.
if printf '%s\n' "$@" | grep -qi 'Authorization'; then
  printf 'unexpected Authorization header\n' >&2
  exit 92
fi

path="${url#https://codewire-dev.sh}"
printf '%s %s\n' "$method" "$path" >>"$MOCK_STATE/events"

emit() {
  local status="$1" body="$2"
  if [[ "$write_out" == '\n%{http_code}' ]]; then
    printf '%s\n%s' "$body" "$status"
  elif [[ "$write_out" == '%{http_code}' ]]; then
    printf '%s' "$status"
  else
    printf '%s' "$body"
  fi
}

case "$path" in
  /api/auth/sign-in)
    jq -e '.email == "codewire-dev-billing-rehearsal@codewire-dev.sh" and .password == "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE"' \
      <<<"$data" >/dev/null || { emit 401 '{}'; exit 0; }
    if [[ "$MOCK_MODE" == sign_in_fail ]]; then
      emit 401 '{}'
      exit 0
    fi
    printf 'codewire-dev.sh\tFALSE\t/\tTRUE\t0\tcodewire.session_token\tsynthetic-session-token-billing-roundtrip-5688\n' \
      >"$cookie_out"
    printf 'signed_in\n' >"$MOCK_STATE/session-active"
    emit 200 '{}'
    ;;
  /api/auth/get-session)
    grep -q 'synthetic-session-token-billing-roundtrip-5688' "$cookie_in" || { emit 200 'null'; exit 0; }
    if [[ -f "$MOCK_STATE/session-active" ]]; then
      if [[ "$MOCK_MODE" == wrong_session_email ]]; then
        emit 200 '{"user":{"email":"other@codewire-dev.sh"},"session":{"id":"sess-1"}}'
      else
        emit 200 '{"user":{"email":"codewire-dev-billing-rehearsal@codewire-dev.sh"},"session":{"id":"sess-1"}}'
      fi
    else
      emit 200 'null'
    fi
    ;;
  /api/auth/sign-out)
    [[ "$origin" == "https://codewire-dev.sh" ]] || exit 93
    grep -q 'synthetic-session-token-billing-roundtrip-5688' "$cookie_in" || exit 94
    if [[ "$MOCK_MODE" != sign_out_stuck ]]; then
      rm -f "$MOCK_STATE/session-active"
    fi
    emit 200 '{}'
    ;;
  /codewire.v1.OrganizationService/ListOrganizations)
    grep -q 'synthetic-session-token-billing-roundtrip-5688' "$cookie_in" || { emit 401 '{}'; exit 0; }
    emit 200 '{"organizations":[{"organization":{"id":"org_rehearsal_1","slug":"codewire-dev-billing-rehearsal"}}]}'
    ;;
  /codewire.console.v1.BillingService/GetBillingOverview)
    grep -q 'synthetic-session-token-billing-roundtrip-5688' "$cookie_in" || { emit 401 '{}'; exit 0; }
    if [[ -f "$MOCK_STATE/paid" ]]; then
      emit 200 '{"unmetered":false,"hasPaymentMethod":true,"defaultCard":{"brand":"visa","last4":"4242"},"creditBalanceNanoEur":"15000000000"}'
    else
      emit 200 '{"unmetered":false,"hasPaymentMethod":true,"defaultCard":{"brand":"visa","last4":"4242"},"creditBalanceNanoEur":"10000000000"}'
    fi
    ;;
  /codewire.console.v1.BillingService/ListBillingEvents)
    grep -q 'synthetic-session-token-billing-roundtrip-5688' "$cookie_in" || { emit 401 '{}'; exit 0; }
    if [[ -f "$MOCK_STATE/paid" ]]; then
      emit 200 '{"events":[{"id":"evt_old","eventType":"invoice_paid","amountCents":500},{"id":"evt_new","eventType":"invoice_paid","amountCents":500,"stripeItemId":"in_test_123"}]}'
    else
      emit 200 '{"events":[{"id":"evt_old","eventType":"invoice_paid","amountCents":500}]}'
    fi
    ;;
  /codewire.console.v1.BillingService/AddCredit)
    grep -q 'synthetic-session-token-billing-roundtrip-5688' "$cookie_in" || { emit 401 '{}'; exit 0; }
    if [[ "$MOCK_MODE" == add_credit_refused ]]; then
      emit 403 '{"code":"permission_denied","message":"refused"}'
      exit 0
    fi
    : >"$MOCK_STATE/paid"
    emit 200 '{"outcome":"ADD_CREDIT_OUTCOME_PAID"}'
    ;;
  *)
    printf 'unexpected path: %s\n' "$path" >&2
    exit 95
    ;;
esac
FAKE_CURL
  chmod 0755 "$bin/curl"

  cat >"$bin/bao" <<'FAKE_BAO'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == "kv get -format=json apps/codewire/dev/ci-billing-rehearsal" ]] || exit 96
printf 'bao-read\n' >>"$MOCK_STATE/events"
printf '{"data":{"metadata":{"version":5},"data":{"apiKey":"%s","password":"%s","userEmail":"%s"}}}\n' \
  'cw_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
  'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE' \
  'codewire-dev-billing-rehearsal@codewire-dev.sh'
FAKE_BAO
  chmod 0755 "$bin/bao"

  cat >"$bin/../access" <<'FAKE_ACCESS'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == 'bao codewire-dev-test-identities-reader' ]] || exit 97
printf 'bao-token\n' >>"$MOCK_STATE/events"
printf '%s' 'synthetic-bao-token-billing-5688' >&3
FAKE_ACCESS
  chmod 0755 "$bin/../access"

  for name in bash cat chmod cmp date dirname find grep head id jq mkdir mktemp rm sed shred sleep stat timeout tr wc; do
    ln -s "$(command -v "$name")" "$bin/$name"
  done
}

run_case() {
  local name="$1" mode="$2" expected="$3" expected_err="$4" stdin_payload="$5"
  shift 5
  local dir="$TEST_TMP/$name" runtime="$TMPFS_TMP/$name" rc
  mkdir -p "$dir/bin" "$dir/state" "$runtime"
  chmod 0700 "$dir/state" "$runtime"
  : >"$dir/state/events"
  make_fake_tools "$dir/bin"

  set +e
  if [[ -n "$stdin_payload" ]]; then
    PATH="$dir/bin" MOCK_MODE="$mode" MOCK_STATE="$dir/state" \
      XDG_RUNTIME_DIR="$runtime" \
      CODEWIRE_ACCESS_CLIENT="$dir/access" \
      CODEWIRE_DEV_SMOKE_API_KEY="$API_KEY_FIXTURE" \
      "$SCRIPT" "$@" <<<"$stdin_payload" >"$dir/out" 2>"$dir/err"
  else
    PATH="$dir/bin" MOCK_MODE="$mode" MOCK_STATE="$dir/state" \
      XDG_RUNTIME_DIR="$runtime" \
      CODEWIRE_ACCESS_CLIENT="$dir/access" \
      CODEWIRE_DEV_SMOKE_API_KEY="$API_KEY_FIXTURE" \
      "$SCRIPT" "$@" </dev/null >"$dir/out" 2>"$dir/err"
  fi
  rc=$?
  set -e

  if [[ "$expected" == success ]]; then
    [[ "$rc" == 0 ]] || { cat "$dir/err" >&2; fail "$name failed unexpectedly (rc=$rc)"; }
    grep -F 'billing-roundtrip: PASS charged EUR 5.00, credited, and delivered by Stripe' \
      "$dir/out" >/dev/null || fail "$name missing PASS line"
  else
    [[ "$rc" != 0 ]] || fail "$name succeeded unexpectedly"
    grep -F "$expected_err" "$dir/err" >/dev/null || { cat "$dir/err" >&2; fail "$name wrong error"; }
  fi
  [[ ! -e "$dir/state/session-active" || "$mode" == sign_out_stuck ]] ||
    fail "$name left Dev session active"
  find "$runtime" -mindepth 1 -print -quit | grep -q . &&
    fail "$name left private tmpfs files behind"
  assert_redacted "$dir/out"
  assert_redacted "$dir/err"
}

VALID_DOC="$(jq -nc --arg pw "$PASSWORD_FIXTURE" --arg email "$REHEARSAL_EMAIL" \
  '{data:{metadata:{version:2},data:{password:$pw,userEmail:$email}}}')"
WRONG_EMAIL_DOC="$(jq -nc --arg pw "$PASSWORD_FIXTURE" \
  '{data:{metadata:{version:2},data:{password:$pw,userEmail:"other@codewire-dev.sh"}}}')"
BAD_PW_DOC="$(jq -nc --arg email "$REHEARSAL_EMAIL" \
  '{data:{metadata:{version:2},data:{password:"short",userEmail:$email}}}')"

run_case stdin_pass normal success '' "$VALID_DOC" --document-stdin
grep -Fx 'POST /api/auth/sign-out' "$TEST_TMP/stdin_pass/state/events" >/dev/null ||
  fail 'stdin_pass did not sign out'

run_case workstation_pass normal success '' ''
grep -Fx 'bao-read' "$TEST_TMP/workstation_pass/state/events" >/dev/null ||
  fail 'workstation_pass did not read OpenBao'
grep -Fx 'revoke' "$TEST_TMP/workstation_pass/state/events" >/dev/null ||
  fail 'workstation_pass did not revoke OpenBao token'
grep -Fx 'POST /api/auth/sign-out' "$TEST_TMP/workstation_pass/state/events" >/dev/null ||
  fail 'workstation_pass did not sign out'

run_case add_credit_refused add_credit_refused failure 'AddCredit: HTTP 403' "$VALID_DOC" --document-stdin
grep -Fx 'POST /api/auth/sign-out' "$TEST_TMP/add_credit_refused/state/events" >/dev/null ||
  fail 'add_credit_refused did not sign out on failure'

run_case sign_out_stuck sign_out_stuck failure 'session is still active after sign-out' "$VALID_DOC" --document-stdin
run_case wrong_session_email wrong_session_email failure 'not the billing-rehearsal identity' "$VALID_DOC" --document-stdin
run_case sign_in_fail sign_in_fail failure 'password sign-in answered HTTP 401' "$VALID_DOC" --document-stdin
run_case wrong_email normal failure 'unexpected shape' "$WRONG_EMAIL_DOC" --document-stdin
run_case bad_password normal failure 'unexpected shape' "$BAD_PW_DOC" --document-stdin

# Non-Dev server is refused before touching credentials.
set +e
CODEWIRE_SERVER_URL="https://codewire.sh" "$SCRIPT" --document-stdin </dev/null \
  >"$TEST_TMP/non-dev.out" 2>"$TEST_TMP/non-dev.err"
non_dev_rc=$?
set -e
if [[ "$non_dev_rc" == 0 ]] || ! grep -F 'Dev only:' "$TEST_TMP/non-dev.err" >/dev/null; then
  fail 'non-Dev server was not refused'
fi

printf 'smoke-dev-billing-roundtrip tests: OK\n'
