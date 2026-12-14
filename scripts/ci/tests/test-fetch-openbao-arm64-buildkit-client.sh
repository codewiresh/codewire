#!/usr/bin/env bash
# Execute fetch-openbao-arm64-buildkit-client.sh against a fake curl: only the
# support publisher role reads the arm64 node's client tuple, it lands only in
# an empty private directory as three mode-0600 PEM files, nothing secret is
# printed or passed as an argument, and every failure says what failed.
set -euo pipefail
unset CODEWIRE_OPENBAO_ADDR  # the tests exercise the script default

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly FETCHER="$ROOT/scripts/ci/setup/fetch-openbao-arm64-buildkit-client.sh"

fail() {
  printf '[test-fetch-openbao-arm64-buildkit-client] ERROR: %s\n' "$*" >&2
  exit 1
}

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/fetch-openbao-arm64-buildkit.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/runner"

cat >"$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%q ' "$@" >>"${FAKE_CURL_CALLS:?}"
printf '\n' >>"$FAKE_CURL_CALLS"
output='' url=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output) output="$2"; shift 2 ;;
    --config|--header|--data-binary|--connect-timeout|--max-time) shift 2 ;;
    --silent|--show-error|--fail) shift ;;
    *) url="$1"; shift ;;
  esac
done
[[ -n "$output" && -n "$url" ]]
case "$url" in
  https://git.example.invalid/*audience=openbao-codewire-source-support-publisher | \
    https://git.example.invalid/*audience=openbao-codewire-source-cli-release-build | \
    https://git.example.invalid/*audience=openbao-codewire-source-cli-release-build-schedule | \
    https://git.example.invalid/*audience=openbao-codewire-source-release-dry-run-build)
    jq -n --arg value synthetic-forgejo-jwt '{value:$value}' >"$output" ;;
  https://openbao.example.invalid/v1/auth/forgejo-jwt/login)
    jq -n '{auth:{client_token:"synthetic-openbao-token"}}' >"$output" ;;
  https://openbao.example.invalid/v1/platform/data/ci/codewire/arm64-buildkit-client)
    case "${FAKE_DOCUMENT:-valid}" in
      denied) exit 22 ;;
      valid) jq -n --arg ca "$FAKE_CA" --arg cert "$FAKE_CERT" --arg key "$FAKE_KEY" \
        '{data:{data:{caCertificate:$ca, certificate:$cert, privateKey:$key}}}' >"$output" ;;
      no-key) jq -n --arg ca "$FAKE_CA" --arg cert "$FAKE_CERT" \
        '{data:{data:{caCertificate:$ca, certificate:$cert}}}' >"$output" ;;
      not-pem) jq -n --arg ca "$FAKE_CA" --arg key "$FAKE_KEY" \
        '{data:{data:{caCertificate:$ca, certificate:"not a certificate", privateKey:$key}}}' >"$output" ;;
    esac ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$work/bin/curl"

export PATH="$work/bin:$PATH"
export FAKE_CURL_CALLS="$work/curl-calls"
export FAKE_CA=$'-----BEGIN CERTIFICATE-----\nc3ludGhldGljLWNh\n-----END CERTIFICATE-----'
export FAKE_CERT=$'-----BEGIN CERTIFICATE-----\nc3ludGhldGljLWNsaWVudA==\n-----END CERTIFICATE-----'
export FAKE_KEY=$'-----BEGIN PRIVATE KEY-----\nc3ludGhldGljLWtleQ==\n-----END PRIVATE KEY-----'
export ACTIONS_ID_TOKEN_REQUEST_URL='https://git.example.invalid/api/actions/oidc?job=synthetic'
export ACTIONS_ID_TOKEN_REQUEST_TOKEN='synthetic-request-token'
export OPENBAO_ROLE='codewire-source-support-publisher'
export OPENBAO_AUDIENCE='openbao-codewire-source-support-publisher'
export RUNNER_TEMP="$work/runner"

private_dir() {
  local dir="$work/$1"
  mkdir -m 0700 "$dir"
  printf '%s\n' "$dir"
}

# The approved role writes exactly the three PEM files, private, and prints no secret.
tls="$(private_dir tls)"
"$FETCHER" "$tls" >"$work/ok.out" 2>&1 || { cat "$work/ok.out" >&2; fail 'the support publisher could not read the client tuple'; }
[[ "$(cd "$tls" && find . -type f | sort | tr '\n' ' ')" == './ca.crt ./client.crt ./client.key ' ]] ||
  fail 'the client tuple is not exactly ca.crt, client.crt and client.key'
[[ "$(<"$tls/ca.crt")" == "$FAKE_CA" && "$(<"$tls/client.crt")" == "$FAKE_CERT" && "$(<"$tls/client.key")" == "$FAKE_KEY" ]] ||
  fail 'the client tuple differs from the OpenBao document'
for file in ca.crt client.crt client.key; do
  [[ "$(stat -c '%a' "$tls/$file")" == 600 ]] || fail "$file is not mode 0600"
done
for secret in c3ludGhldGljLWtleQ c3ludGhldGljLWNsaWVudA synthetic-openbao-token synthetic-forgejo-jwt \
    "$ACTIONS_ID_TOKEN_REQUEST_TOKEN"; do
  if grep -qF "$secret" "$work/ok.out" "$FAKE_CURL_CALLS"; then
    fail 'credential material was printed or passed as an argument'
  fi
done
[[ -z "$(find "$RUNNER_TEMP" -mindepth 1 -print -quit)" ]] || fail 'temporary OIDC or OpenBao material survived'
[[ "$(grep -Fc -- '--connect-timeout 10 --max-time 30' "$FAKE_CURL_CALLS")" -eq 3 ]] ||
  fail 'an OIDC or OpenBao request lacks the reviewed network deadline'

# The two protected-main release builds and the CLI release schedule twin
# (attempt 1 of a schedule run) also read the client tuple (#7840).
for spec in \
  'release-build|codewire-source-cli-release-build|openbao-codewire-source-cli-release-build|workflow_dispatch|noel|1' \
  'release-schedule|codewire-source-cli-release-build-schedule|openbao-codewire-source-cli-release-build-schedule|schedule|forgejo-actions|1' \
  'dry-run|codewire-source-release-dry-run-build|openbao-codewire-source-release-dry-run-build|push|noel|1'; do
  IFS='|' read -r tag role aud ev actor att <<<"$spec"
  dir="$(private_dir "$tag")"
  env OPENBAO_ROLE="$role" OPENBAO_AUDIENCE="$aud" \
    GITHUB_EVENT_NAME="$ev" GITHUB_REF=refs/heads/main GITHUB_ACTOR="$actor" \
    GITHUB_REPOSITORY=codewire/codewire GITHUB_RUN_ATTEMPT="$att" \
    "$FETCHER" "$dir" >"$work/$tag.out" 2>&1 || { cat "$work/$tag.out" >&2; fail "$role could not read the client tuple"; }
  [[ "$(<"$dir/client.key")" == "$FAKE_KEY" ]] || fail "$role wrote the wrong client key"
done

# refuse NAME MESSAGE DIRECTORY [ENV...]: fails, says why, writes nothing.
refuse() {
  local name="$1" message="$2" dir="$3"
  shift 3
  if env "$@" "$FETCHER" "$dir" >"$work/$name.out" 2>&1; then
    fail "$name was accepted"
  fi
  grep -qF "$message" "$work/$name.out" || { cat "$work/$name.out" >&2; fail "$name was not attributable"; }
  [[ ! -e "$dir/client.key" ]] || fail "$name left a private key behind"
}
calls_before="$(wc -l <"$FAKE_CURL_CALLS")"
refuse other-role 'only the support publisher role and the two release builds' "$(private_dir other-role)" \
  OPENBAO_ROLE=codewire-source-dev-publisher OPENBAO_AUDIENCE=openbao-codewire-source-dev-publisher
refuse mixed-role 'only the support publisher role and the two release builds' "$(private_dir mixed-role)" \
  OPENBAO_ROLE=codewire-source-prod-publisher OPENBAO_AUDIENCE=openbao-codewire-source-support-publisher
# A release builds nothing (#2892), so neither production publisher role reads
# the tuple any more.
refuse prod-role 'only the support publisher role and the two release builds' "$(private_dir prod-role)" \
  OPENBAO_ROLE=codewire-source-prod-publisher OPENBAO_AUDIENCE=openbao-codewire-source-prod-publisher
refuse prod-schedule-role 'only the support publisher role and the two release builds' "$(private_dir prod-schedule-role)" \
  OPENBAO_ROLE=codewire-source-prod-publisher-schedule OPENBAO_AUDIENCE=openbao-codewire-source-prod-publisher-schedule
refuse schedule-retry 'only the release schedule'\''s first attempt reads a schedule role' "$(private_dir schedule-retry)" \
  OPENBAO_ROLE=codewire-source-cli-release-build-schedule \
  OPENBAO_AUDIENCE=openbao-codewire-source-cli-release-build-schedule \
  GITHUB_EVENT_NAME=schedule GITHUB_RUN_ATTEMPT=2
refuse schedule-dispatch 'only the release schedule'\''s first attempt reads a schedule role' "$(private_dir schedule-dispatch)" \
  OPENBAO_ROLE=codewire-source-cli-release-build-schedule \
  OPENBAO_AUDIENCE=openbao-codewire-source-cli-release-build-schedule \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_RUN_ATTEMPT=1
shared="$work/shared"; mkdir -m 0755 "$shared"
refuse shared-directory 'empty private directory' "$shared"
used="$(private_dir used)"; : >"$used/leftover"
refuse used-directory 'empty private directory' "$used"
refuse relative-directory 'empty private directory' relative-tls
[[ "$(wc -l <"$FAKE_CURL_CALLS")" -eq "$calls_before" ]] || fail 'a refused request reached the network'
refuse denied 'is not readable at platform/data/ci/codewire/arm64-buildkit-client with role codewire-source-support-publisher' \
  "$(private_dir denied)" FAKE_DOCUMENT=denied
refuse no-key 'has no privateKey' "$(private_dir no-key)" FAKE_DOCUMENT=no-key
refuse not-pem "certificate is not PEM" "$(private_dir not-pem)" FAKE_DOCUMENT=not-pem
[[ -z "$(find "$RUNNER_TEMP" -mindepth 1 -print -quit)" ]] || fail 'a failed read left material behind'

echo 'test-fetch-openbao-arm64-buildkit-client: PASS cases=11'
