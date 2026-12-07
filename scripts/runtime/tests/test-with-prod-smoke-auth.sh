#!/usr/bin/env bash
set -euo pipefail
unset CODEWIRE_OPENBAO_ADDR  # the tests exercise the script default

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WRAPPER="$ROOT/scripts/runtime/prod/with-prod-smoke-auth.sh"
mkdir -p "$ROOT/.tmp"
TEST_TMP="$(mktemp -d "$ROOT/.tmp/codewire-prod-smoke-auth-tests.XXXXXX")"
chmod 0700 "$TEST_TMP"
if [[ "$(uname -s)" == Linux ]]; then
  TEST_RT="$(mktemp -d /dev/shm/codewire-prod-smoke-auth-rt.XXXXXX)"
else
  TEST_RT="$(mktemp -d "$TEST_TMP/rt.XXXXXX")"
fi
chmod 0700 "$TEST_RT"

readonly API_KEY="cw_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
readonly EMAIL="prod-smoke-sensitive@example.test"
readonly STALE_API_KEY="cw_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
readonly BAO_TOKEN_FIXTURE="synthetic-operator-token-3099-0123456789"
readonly STALE_EMAIL="stale-smoke-sensitive@example.test"

cleanup() { rm -rf -- "$TEST_TMP" "${TEST_RT:-}"; }
trap cleanup EXIT

fail() { printf 'with-prod-smoke-auth tests: %s\n' "$*" >&2; exit 1; }

assert_redacted() {
  local file="$1" marker
  [[ -f "$file" ]] || return 0
  for marker in "$API_KEY" "$EMAIL" "$STALE_API_KEY" "$STALE_EMAIL" "$BAO_TOKEN_FIXTURE"; do
    if grep -F "$marker" "$file" >/dev/null; then
      fail 'sensitive fixture reached output'
    fi
  done
}

make_fake_tools() {
  local bin="$1"
  mkdir -p "$bin"
  cat >"$bin/bao" <<'FAKE_BAO'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == 'kv get -format=json apps/codewire/prod/ci-smoke' ]] || exit 90
[[ "${BAO_ADDR:-}" == 'https://openbao.example.invalid' ]] || exit 91
[[ "${BAO_TOKEN:-}" == 'synthetic-operator-token-3099-0123456789' ]] || exit 93
[[ "$HOME" == */bao-home && -d "$HOME" ]] || exit 94
[[ "$(stat -Lc '%a' /proc/$$/fd/1)" == '600' ]] || exit 92
printf 'read\n' >>"$MOCK_STATE/events"
case "$MOCK_MODE" in
  read_failure) printf 'connection refused\n' >&2; exit 2 ;;
  permission) printf 'permission denied (status code: 403)\n' >&2; exit 2 ;;
  absent) printf 'No value found at apps/data/codewire/prod/ci-smoke\n' >&2; exit 2 ;;
  wrong_shape) printf '%s\n' '{"data":{"metadata":{"version":1},"data":[]}}' ;;
  extra_field) printf '%s\n' '{"data":{"metadata":{"version":1},"data":{"apiKey":"cw_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","userEmail":"prod-smoke-sensitive@example.test","other":"x"}}}' ;;
  invalid_key) printf '%s\n' '{"data":{"metadata":{"version":1},"data":{"apiKey":"bad","userEmail":"prod-smoke-sensitive@example.test"}}}' ;;
  invalid_email) printf '%s\n' '{"data":{"metadata":{"version":1},"data":{"apiKey":"cw_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","userEmail":"bad"}}}' ;;
  *) printf '%s\n' '{"data":{"metadata":{"version":3},"data":{"apiKey":"cw_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","userEmail":"prod-smoke-sensitive@example.test"}}}' ;;
esac
FAKE_BAO
  chmod 0755 "$bin/bao"
  for name in bash cat chmod cmp dirname find grep id jq mkdir mktemp rmdir rm shred stat uname wc; do
    ln -s "$(command -v "$name")" "$bin/$name"
  done
}

make_child() {
  local child="$1"
  cat >"$child" <<'CHILD'
#!/usr/bin/env bash
set -euo pipefail
[[ "$CODEWIRE_PROD_SMOKE_API_KEY" == 'cw_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ]]
[[ "$EXPECTED_CODEWIRE_PROD_SMOKE_USER_EMAIL" == 'prod-smoke-sensitive@example.test' ]]
[[ -z "${CODEWIRE_API_KEY+x}" ]]
[[ -z "${CODEWIRE_DEV_SMOKE_API_KEY+x}" ]]
[[ -z "${EXPECTED_CODEWIRE_SMOKE_USER_EMAIL+x}" ]]
bao_names=( "${!BAO_@}" )
[[ "${#bao_names[@]}" == 0 ]]
# The child's local VM state root is private and absent, never the owner's
# inherited one (#4156).
[[ "$CODEWIRE_NATIVE_STATE_ROOT" == "$TMPDIR"/*/no-local-vm-state ]]
[[ ! -e "$CODEWIRE_NATIVE_STATE_ROOT" && ! -e "$(dirname "$CODEWIRE_NATIVE_STATE_ROOT")" ]]
# Nor the caller's saved cw login: its config dir is private and absent, and
# the caller's cw profile settings are gone (codewire#4553).
[[ "$CW_CONFIG_DIR" == "$TMPDIR"/*/no-cw-config && ! -e "$CW_CONFIG_DIR" ]]
[[ ! -e "$CALLER_LOGIN" || "$CW_CONFIG_DIR" != "$(dirname "$CALLER_LOGIN")" ]]
for name in CODEWIRE_ORG CW_HOST_DATA_DIR CW_LOCAL_MESH_STATE_DIR CW_MESH_DATA_DIR \
  CODEWIRE_DAEMON_AUTH_TOKEN CODEWIRE_MESH_AUTH_TOKEN CODEWIRE_LOCAL_CREDENTIAL_KEYCHAIN; do
  [[ -z "${!name+x}" ]]
done
shopt -s nullglob
leftovers=( "$TMPDIR"/codewire-prod-smoke-auth.* )
[[ "${#leftovers[@]}" == 0 ]]
printf 'child-safe\n'
printf 'ran\n' >"$MOCK_STATE/child"
CHILD
  chmod 0755 "$child"
}

run_case() {
  local mode="$1" expected="$2" expected_error="${3:-}" reads="${4:-1}"
  local dir="$TEST_TMP/$mode" rt="$TEST_RT/$mode" rc
  local -a command=(-- "$TEST_TMP/$mode/child")
  [[ "$mode" != no_command ]] || command=(--)
  [[ "$mode" != non_tmpfs_runtime ]] || rt="$dir/disk-runtime"
  mkdir -p "$dir/bin" "$dir/state" "$dir/tmp" "$rt/openbao-operator"
  chmod 0700 "$dir/state" "$dir/tmp" "$rt" "$rt/openbao-operator"
  : >"$dir/state/events"
  make_fake_tools "$dir/bin"
  local session="$rt/openbao-operator/session"
  printf '%s\n' "$BAO_TOKEN_FIXTURE" >"$session"
  chmod 0600 "$session"
  local -a extra_env=()
  case "$mode" in
    no_newline) printf '%s' "$BAO_TOKEN_FIXTURE" >"$session"; chmod 0600 "$session" ;;
    setgid_dir) chmod 2700 "$rt/openbao-operator" ;;
    ambient_bao_token) extra_env=(BAO_TOKEN='stale-owner-token') ;;
    ambient_vault_token) extra_env=(VAULT_TOKEN='stale-vault-token') ;;
    bao_namespace) extra_env=(BAO_NAMESPACE='other') ;;
    bao_skip_verify) extra_env=(BAO_SKIP_VERIFY='true') ;;
    vault_addr) extra_env=(VAULT_ADDR='https://evil.example') ;;
    wrong_bao_addr) extra_env=(BAO_ADDR='https://evil.example') ;;
    ssl_cert_file) extra_env=(SSL_CERT_FILE="$dir/ca.pem") ;;
    ssl_cert_dir) extra_env=(SSL_CERT_DIR="$dir") ;;
    curl_ca_bundle) extra_env=(CURL_CA_BUNDLE="$dir/ca.pem") ;;
    https_proxy) extra_env=(HTTPS_PROXY='http://127.0.0.1:8888') ;;
    http_proxy) extra_env=(http_proxy='http://127.0.0.1:8888') ;;
    no_session) rm -f "$session" ;;
    bad_file_mode) chmod 0640 "$session" ;;
    bad_dir_mode) chmod 0750 "$rt/openbao-operator" ;;
    symlink_session)
      printf '%s\n' "$BAO_TOKEN_FIXTURE" >"$rt/other"
      chmod 0600 "$rt/other"
      ln -sf "$rt/other" "$session" ;;
    malformed_short) printf 'too-short\n' >"$session"; chmod 0600 "$session" ;;
    malformed_multiline) printf '%s\n%s\n' "$BAO_TOKEN_FIXTURE" "$BAO_TOKEN_FIXTURE" >"$session"; chmod 0600 "$session" ;;
  esac
  make_child "$dir/child"
  # The caller is signed in: a saved cw login the child must never read.
  mkdir -p "$dir/caller-cw" && chmod 0700 "$dir/caller-cw"
  printf 'api_key = "cw_owner"\n' >"$dir/caller-cw/config.toml"

  set +e
  env -u BAO_TOKEN -u VAULT_TOKEN -u BAO_NAMESPACE -u BAO_SKIP_VERIFY -u VAULT_ADDR \
    -u SSL_CERT_FILE -u SSL_CERT_DIR -u CURL_CA_BUNDLE \
    -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
    PATH="$dir/bin" MOCK_MODE="$mode" MOCK_STATE="$dir/state" TMPDIR="$dir/tmp" \
    XDG_RUNTIME_DIR="$rt" \
    BAO_ADDR='https://openbao.example.invalid' \
    CODEWIRE_PROD_SMOKE_API_KEY="$STALE_API_KEY" \
    EXPECTED_CODEWIRE_PROD_SMOKE_USER_EMAIL="$STALE_EMAIL" \
    CODEWIRE_DEV_SMOKE_API_KEY="$STALE_API_KEY" \
    EXPECTED_CODEWIRE_SMOKE_USER_EMAIL="$STALE_EMAIL" \
    CODEWIRE_API_KEY="$STALE_API_KEY" \
    CODEWIRE_NATIVE_STATE_ROOT="$HOME/.codewire/native-v1" \
    CW_CONFIG_DIR="$dir/caller-cw" CALLER_LOGIN="$dir/caller-cw/config.toml" \
    CODEWIRE_ORG=owner-org CW_HOST_DATA_DIR="$dir/caller-host" CW_LOCAL_MESH_STATE_DIR="$dir/caller-mesh" \
    CW_MESH_DATA_DIR="$dir/caller-mesh" CODEWIRE_DAEMON_AUTH_TOKEN=caller-daemon \
    CODEWIRE_MESH_AUTH_TOKEN=caller-mesh CODEWIRE_LOCAL_CREDENTIAL_KEYCHAIN="$dir/caller.keychain" \
    "${extra_env[@]}" \
    "$WRAPPER" "${command[@]}" >"$dir/out" 2>"$dir/err"
  rc=$?
  set -e

  if [[ "$expected" == success ]]; then
    [[ "$rc" == 0 && -f "$dir/state/child" ]] || { cat "$dir/err" >&2; fail "$mode unexpectedly failed"; }
    grep -Fx 'child-safe' "$dir/out" >/dev/null || fail "$mode did not run child"
    # The shared operator session file is never removed or revoked by the wrapper.
    [[ -f "$session" ]] || fail "$mode removed the operator session file"
  else
    [[ "$rc" != 0 && ! -e "$dir/state/child" ]] || fail "$mode unexpectedly succeeded"
    grep -F "$expected_error" "$dir/err" >/dev/null || { cat "$dir/err" >&2; fail "$mode emitted wrong failure class"; }
  fi
  [[ "$(wc -l <"$dir/state/events")" == "$reads" ]] || fail "$mode made an unexpected read count"
  find "$dir/tmp" -mindepth 1 -print -quit | grep -q . && fail "$mode left private files"
  assert_redacted "$dir/out"
  assert_redacted "$dir/err"
}

grep -F 'readonly OPENBAO_ADDR="${CODEWIRE_OPENBAO_ADDR:-https://openbao.example.invalid}"' "$WRAPPER" >/dev/null
grep -F 'readonly OPENBAO_PATH="apps/codewire/prod/ci-smoke"' "$WRAPPER" >/dev/null
if grep -Eqi 'secret-tool|platform_project|codewire/dev/' "$WRAPPER"; then
  fail 'auth wrapper contains an unreviewed or Dev credential source'
fi

run_case success success
run_case no_newline success
run_case setgid_dir success
run_case no_command failure 'a command is required; Production smoke has no default' 0
run_case ambient_bao_token failure 'ambient BAO_TOKEN or VAULT_TOKEN is refused' 0
run_case ambient_vault_token failure 'ambient BAO_TOKEN or VAULT_TOKEN is refused' 0
run_case bao_namespace failure 'authority override forbidden' 0
run_case bao_skip_verify failure 'authority override forbidden' 0
run_case vault_addr failure 'authority override forbidden' 0
run_case wrong_bao_addr failure 'BAO_ADDR must be the canonical OpenBao Tailnet endpoint' 0
run_case ssl_cert_file failure 'trust override forbidden' 0
run_case ssl_cert_dir failure 'trust override forbidden' 0
run_case curl_ca_bundle failure 'trust override forbidden' 0
run_case https_proxy failure 'proxy override forbidden' 0
run_case http_proxy failure 'proxy override forbidden' 0
if [[ "$(uname -s)" == Linux ]]; then
  tmp_fs="$(stat -f -c '%T' "$TEST_TMP" 2>/dev/null || true)"
  if [[ "$tmp_fs" != tmpfs && "$tmp_fs" != ramfs ]]; then
    run_case non_tmpfs_runtime failure 'XDG_RUNTIME_DIR must reside on tmpfs or ramfs' 0
  fi
fi
run_case no_session failure 'scripts/secrets/openbao-human-login --operator' 0
run_case bad_file_mode failure 'scripts/secrets/openbao-human-login --operator' 0
run_case bad_dir_mode failure 'scripts/secrets/openbao-human-login --operator' 0
run_case symlink_session failure 'scripts/secrets/openbao-human-login --operator' 0
run_case malformed_short failure 'operator session file is malformed' 0
run_case malformed_multiline failure 'operator session file is malformed' 0
run_case read_failure failure 'failed to fetch the canonical Prod smoke document'
run_case permission failure 'scripts/secrets/openbao-human-login --operator'
run_case absent failure 'the Prod smoke identity is not provisioned yet'
run_case wrong_shape failure 'unexpected shape'
run_case extra_field failure 'unexpected shape'
run_case invalid_key failure 'unexpected shape'
run_case invalid_email failure 'unexpected shape'

printf 'with-prod-smoke-auth OpenBao tests: OK\n'
