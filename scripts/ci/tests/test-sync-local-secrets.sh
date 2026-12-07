#!/usr/bin/env bash
set -euo pipefail
unset CODEWIRE_OPENBAO_ADDR  # the tests exercise the script default

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/codewire-sync-local-secrets.XXXXXX")"
if [[ "$(uname -s)" == Linux ]]; then
  runtime_dir="$(mktemp -d /dev/shm/codewire-sync-local-secrets-rt.XXXXXX)"
else
  runtime_dir="$work/runtime"
fi
cleanup() {
  rm -rf -- "${runtime_dir:-}"
  if [[ "${KEEP_SYNC_LOCAL_SECRETS_TEST_TMP:-0}" == 1 ]]; then
    printf 'kept local secret sync fixture: %s\n' "$work" >&2
  else
    rm -rf -- "$work"
  fi
}
trap cleanup EXIT
mkdir -p "$work/bin" "$runtime_dir/openbao-operator"
chmod 0700 "$runtime_dir" "$runtime_dir/openbao-operator"

readonly synthetic_value='synthetic-local-anthropic-value'
readonly operator_token='synthetic-operator-token-3099-0123456789'
printf '%s\n' "$operator_token" >"$runtime_dir/openbao-operator/session"
chmod 0600 "$runtime_dir/openbao-operator/session"

cat >"$work/bin/bao" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >"$FAKE_BAO_LOG"
[[ "${BAO_ADDR:-}" == 'https://openbao.example.invalid' ]]
[[ "${BAO_TOKEN:-}" == 'synthetic-operator-token-3099-0123456789' ]]
[[ "$HOME" == */bao-home && -d "$HOME" ]]
[[ "$*" == 'kv get -field=ANTHROPIC_API_KEY apps/codewire/dev/runtime' ]]
if [[ "${MOCK_BAO_MODE:-}" == permission ]]; then
  printf 'permission denied (status code: 403)\n' >&2
  exit 2
fi
printf '%s\n' "$SYNTHETIC_VALUE"
EOF

cat >"$work/bin/kubectl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ -z "${BAO_ADDR+x}" && -z "${BAO_TOKEN+x}" ]]
printf '%q ' "$@" >>"$KUBECTL_LOG"
printf '\n' >>"$KUBECTL_LOG"
case "$*" in
  *'create secret generic codewire-local-anthropic'*)
    [[ "$(cat)" == "ANTHROPIC_API_KEY=$SYNTHETIC_VALUE" ]]
    printf '{"apiVersion":"v1","kind":"Secret"}\n'
    ;;
  *'apply -f -'*)
    grep -Fq '"kind":"Secret"'
    ;;
  *'label secret codewire-local-anthropic'*) ;;
  *) exit 64 ;;
esac
EOF
chmod +x "$work/bin/bao" "$work/bin/kubectl"
: >"$work/kubectl.log"
: >"$work/bao.log"

env -u ANTHROPIC_API_KEY -u BAO_TOKEN -u VAULT_TOKEN -u BAO_NAMESPACE -u VAULT_ADDR \
  -u SSL_CERT_FILE -u SSL_CERT_DIR -u CURL_CA_BUNDLE \
  -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
  PATH="$work/bin:$PATH" \
  XDG_RUNTIME_DIR="$runtime_dir" \
  BAO_ADDR='https://openbao.example.invalid' \
  SYNTHETIC_VALUE="$synthetic_value" \
  FAKE_BAO_LOG="$work/bao.log" \
  KUBECTL_LOG="$work/kubectl.log" \
  "$ROOT/scripts/dev/kind/sync-local-secrets.sh" \
  >"$work/stdout" 2>"$work/stderr"

if [[ "$(wc -l <"$work/kubectl.log")" != 3 ]]; then
  sed 's/^/[sync-local-secrets] /' "$work/stderr" >&2
  sed 's/^/[bao] /' "$work/bao.log" >&2
  printf 'local secret sync did not execute its exact kubectl sequence\n' >&2
  exit 1
fi
grep -Fq 'Synced the Anthropic credential reference' "$work/stdout"
if rg -F "$synthetic_value" "$work/stdout" "$work/stderr" "$work/kubectl.log"; then
  printf 'local secret value reached observable output\n' >&2
  exit 1
fi
if rg -F "$operator_token" "$work/stdout" "$work/stderr" "$work/kubectl.log"; then
  printf 'operator token reached observable output\n' >&2
  exit 1
fi

# Env-var override still works without an operator session and still strips BAO_* from kubectl.
: >"$work/kubectl.log"
: >"$work/bao.log"
env -u VAULT_TOKEN \
  PATH="$work/bin:$PATH" \
  XDG_RUNTIME_DIR="$work/nonexistent" \
  ANTHROPIC_API_KEY="$synthetic_value" \
  BAO_ADDR='https://openbao.example.invalid' \
  BAO_TOKEN='must-not-reach-kubectl' \
  SYNTHETIC_VALUE="$synthetic_value" \
  FAKE_BAO_LOG="$work/bao.log" \
  KUBECTL_LOG="$work/kubectl.log" \
  "$ROOT/scripts/dev/kind/sync-local-secrets.sh" \
  >"$work/stdout" 2>"$work/stderr"
[[ "$(wc -l <"$work/kubectl.log")" == 3 && ! -s "$work/bao.log" ]]

# Ambient BAO_TOKEN or VAULT_TOKEN is refused when reading from OpenBao.
for var in BAO_TOKEN VAULT_TOKEN; do
  : >"$work/kubectl.log"
  : >"$work/bao.log"
  if env -u ANTHROPIC_API_KEY -u BAO_TOKEN -u VAULT_TOKEN \
    "$var=ambient-refused-token" \
    PATH="$work/bin:$PATH" \
    XDG_RUNTIME_DIR="$runtime_dir" \
    BAO_ADDR='https://openbao.example.invalid' \
    SYNTHETIC_VALUE="$synthetic_value" \
    FAKE_BAO_LOG="$work/bao.log" \
    KUBECTL_LOG="$work/kubectl.log" \
    "$ROOT/scripts/dev/kind/sync-local-secrets.sh" \
    >"$work/stdout" 2>"$work/stderr"; then
    printf 'ambient %s was not refused\n' "$var" >&2
    exit 1
  fi
  grep -Fq 'scripts/secrets/openbao-human-login --operator' "$work/stderr"
  [[ ! -s "$work/kubectl.log" && ! -s "$work/bao.log" ]]
done

# Missing operator session or 403 instructs --operator and leaves kubectl untouched.
: >"$work/kubectl.log"
: >"$work/bao.log"
env -u ANTHROPIC_API_KEY -u BAO_TOKEN -u VAULT_TOKEN \
  PATH="$work/bin:$PATH" \
  XDG_RUNTIME_DIR="$work/nonexistent" \
  BAO_ADDR='https://openbao.example.invalid' \
  SYNTHETIC_VALUE="$synthetic_value" \
  FAKE_BAO_LOG="$work/bao.log" \
  KUBECTL_LOG="$work/kubectl.log" \
  "$ROOT/scripts/dev/kind/sync-local-secrets.sh" \
  >"$work/stdout" 2>"$work/stderr"
grep -Fq 'scripts/secrets/openbao-human-login --operator' "$work/stderr"
grep -Fq 'existing local credential state was left unchanged' "$work/stderr"
[[ ! -s "$work/kubectl.log" && ! -s "$work/bao.log" ]]

: >"$work/kubectl.log"
: >"$work/bao.log"
env -u ANTHROPIC_API_KEY -u BAO_TOKEN -u VAULT_TOKEN \
  -u SSL_CERT_FILE -u SSL_CERT_DIR -u CURL_CA_BUNDLE \
  -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
  PATH="$work/bin:$PATH" \
  XDG_RUNTIME_DIR="$runtime_dir" \
  MOCK_BAO_MODE=permission \
  BAO_ADDR='https://openbao.example.invalid' \
  SYNTHETIC_VALUE="$synthetic_value" \
  FAKE_BAO_LOG="$work/bao.log" \
  KUBECTL_LOG="$work/kubectl.log" \
  "$ROOT/scripts/dev/kind/sync-local-secrets.sh" \
  >"$work/stdout" 2>"$work/stderr"
grep -Fq 'scripts/secrets/openbao-human-login --operator' "$work/stderr"
grep -Fq 'existing local credential state was left unchanged' "$work/stderr"
[[ ! -s "$work/kubectl.log" ]]

printf 'local OpenBao secret sync contract: OK\n'
