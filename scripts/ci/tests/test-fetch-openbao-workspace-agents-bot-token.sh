#!/usr/bin/env bash
# Synthetic proof for fetch-openbao-workspace-agents-bot-token.sh.
set -euo pipefail
unset CODEWIRE_OPENBAO_ADDR

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly FETCHER="$ROOT/scripts/ci/setup/fetch-openbao-workspace-agents-bot-token.sh"
CASES=0

fail() {
  printf '[test-fetch-openbao-workspace-agents-bot-token] ERROR: %s\n' "$*" >&2
  exit 1
}
pass() { CASES=$((CASES + 1)); }

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/fetch-openbao-workspace-agents-bot.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/output" "$work/runner"

b64url() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
jwt() {
  local claims="$1"
  printf '%s.%s.%s' "$(printf '{"alg":"RS256"}' | b64url)" "$(printf '%s' "$claims" | b64url)" \
    "$(printf 'synthetic-signature' | b64url)"
}

cat >"$work/bin/curl" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%q ' "$@" >>"${FAKE_CURL_CALLS:?}"
printf '\n' >>"$FAKE_CURL_CALLS"
output=''
url=''
data_file=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output) output="$2"; shift 2 ;;
    --data-binary) data_file="${2#@}"; shift 2 ;;
    --config|--header|--connect-timeout|--max-time) shift 2 ;;
    --silent|--show-error|--fail) shift ;;
    *) url="$1"; shift ;;
  esac
done
[[ -n "$output" && -n "$url" ]]
case "$url" in
  https://git.example.invalid/*audience="${EXPECTED_AUDIENCE:?}")
    jq -n --arg value "${FAKE_FORGEJO_JWT:?}" '{value:$value}' >"$output"
    ;;
  https://openbao.example.invalid/v1/auth/forgejo-jwt/login)
    jq -e --arg role "${EXPECTED_ROLE:?}" '.role == $role' "$data_file" >/dev/null
    printf 'login:%s\n' "$EXPECTED_ROLE" >>"$FAKE_EVENTS"
    jq -n --arg token 'synthetic-openbao-session-0123456789' '{auth:{client_token:$token}}' >"$output"
    ;;
  https://openbao.example.invalid/v1/platform/data/ci/codewire/workspace-pin-bot)
    jq -n --arg token "${FAKE_BOT_TOKEN:?}" '{data:{data:{token:$token}}}' >"$output"
    ;;
  *) exit 91 ;;
esac
MOCK
chmod +x "$work/bin/curl"

export PATH="$work/bin:$PATH"
export FAKE_CURL_CALLS="$work/curl-calls"
export FAKE_EVENTS="$work/events"
export FAKE_BOT_TOKEN='synthetic-workspace-pin-bot-token-0123456789'
export ACTIONS_ID_TOKEN_REQUEST_URL='https://git.example.invalid/api/actions/oidc?job=synthetic'
export GITHUB_REF=refs/heads/main
export GITHUB_REPOSITORY=codewire/codewire
export RUNNER_TEMP="$work/runner"
unset GITEA_TOKEN WORKSPACE_PIN_BOT_TOKEN BAO_TOKEN VAULT_TOKEN

fetch() {
  local output="$1"
  shift
  ACTIONS_ID_TOKEN_REQUEST_TOKEN='synthetic-request-token-0123456789' "$@" "$FETCHER" "$output"
}

# 1. Owner workflow_dispatch on main succeeds.
dispatch_claims='{"aud":"openbao-codewire-source-workspace-agents-bump","sub":"repo:codewire-41/codewire-58:ref:refs/heads/main","repository":"codewire/codewire","actor":"noel","workflow_ref":"codewire/codewire/.gitea/workflows/bump-workspace-agents.yaml@refs/heads/main","ref":"refs/heads/main","event_name":"workflow_dispatch"}'
: >"$FAKE_EVENTS"
: >"$FAKE_CURL_CALLS"
fetch "$work/output/dispatch.token" env \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_ACTOR=noel \
  EXPECTED_AUDIENCE=openbao-codewire-source-workspace-agents-bump \
  EXPECTED_ROLE=codewire-source-workspace-agents-bump \
  FAKE_FORGEJO_JWT="$(jwt "$dispatch_claims")" >"$work/out.log" 2>&1 || fail "$(cat "$work/out.log")"
[[ "$(stat -c '%a' "$work/output/dispatch.token")" == 600 ]] || fail 'token mode is not 0600'
cmp -s "$work/output/dispatch.token" <(printf '%s' "$FAKE_BOT_TOKEN") || fail 'token content mismatch'
[[ "$(cat "$FAKE_EVENTS")" == 'login:codewire-source-workspace-agents-bump' ]] || fail 'unexpected login event'
[[ -z "$(find "$RUNNER_TEMP" -mindepth 1 -print -quit)" ]] || fail 'temp files survived cleanup'
for secret in synthetic-request-token-0123456789 "$FAKE_BOT_TOKEN"; do
  if grep -qF -- "$secret" "$FAKE_CURL_CALLS" "$work/out.log"; then
    fail 'secret leaked to curl args or output'
  fi
done
pass

# 2. Scheduled first attempt by forgejo-actions on main succeeds.
sched_claims='{"aud":"openbao-codewire-source-workspace-agents-bump-schedule","sub":"repo:codewire-41/codewire-58:ref:refs/heads/main","repository":"codewire/codewire","actor":"forgejo-actions","workflow_ref":"codewire/codewire/.gitea/workflows/bump-workspace-agents.yaml@refs/heads/main","ref":"refs/heads/main","event_name":"schedule","run_attempt":"1"}'
: >"$FAKE_EVENTS"
fetch "$work/output/sched.token" env \
  GITHUB_EVENT_NAME=schedule GITHUB_ACTOR=forgejo-actions GITHUB_RUN_ATTEMPT=1 \
  EXPECTED_AUDIENCE=openbao-codewire-source-workspace-agents-bump-schedule \
  EXPECTED_ROLE=codewire-source-workspace-agents-bump-schedule \
  FAKE_FORGEJO_JWT="$(jwt "$sched_claims")" >"$work/out.log" 2>&1 || fail "$(cat "$work/out.log")"
[[ "$(cat "$FAKE_EVENTS")" == 'login:codewire-source-workspace-agents-bump-schedule' ]] || fail 'unexpected schedule login'
pass

# 3. Rejects schedule attempt 2, wrong workflow_ref, push event, ambient token, symlink output.
if fetch "$work/output/bad-attempt.token" env \
  GITHUB_EVENT_NAME=schedule GITHUB_ACTOR=forgejo-actions GITHUB_RUN_ATTEMPT=2 \
  EXPECTED_AUDIENCE=openbao-codewire-source-workspace-agents-bump-schedule \
  EXPECTED_ROLE=codewire-source-workspace-agents-bump-schedule \
  FAKE_FORGEJO_JWT="$(jwt "$sched_claims")" >/dev/null 2>&1; then
  fail 'accepted schedule attempt 2'
fi
pass

wrong_wf_claims='{"aud":"openbao-codewire-source-workspace-agents-bump","sub":"repo:codewire-41/codewire-58:ref:refs/heads/main","repository":"codewire/codewire","actor":"noel","workflow_ref":"codewire/codewire/.gitea/workflows/support-images.yaml@refs/heads/main","ref":"refs/heads/main","event_name":"workflow_dispatch"}'
if fetch "$work/output/bad-wf.token" env \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_ACTOR=noel \
  EXPECTED_AUDIENCE=openbao-codewire-source-workspace-agents-bump \
  EXPECTED_ROLE=codewire-source-workspace-agents-bump \
  FAKE_FORGEJO_JWT="$(jwt "$wrong_wf_claims")" >/dev/null 2>&1; then
  fail 'accepted wrong workflow_ref'
fi
pass

if fetch "$work/output/bad-event.token" env \
  GITHUB_EVENT_NAME=push GITHUB_ACTOR=noel \
  EXPECTED_AUDIENCE=openbao-codewire-source-workspace-agents-bump \
  EXPECTED_ROLE=codewire-source-workspace-agents-bump \
  FAKE_FORGEJO_JWT="$(jwt "$dispatch_claims")" >/dev/null 2>&1; then
  fail 'accepted push event'
fi
pass

if fetch "$work/output/bad-ambient.token" env \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_ACTOR=noel GITEA_TOKEN=ambient \
  EXPECTED_AUDIENCE=openbao-codewire-source-workspace-agents-bump \
  EXPECTED_ROLE=codewire-source-workspace-agents-bump \
  FAKE_FORGEJO_JWT="$(jwt "$dispatch_claims")" >/dev/null 2>&1; then
  fail 'accepted ambient GITEA_TOKEN'
fi
pass

ln -s "$work/output/target" "$work/output/symlink.token"
if fetch "$work/output/symlink.token" env \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_ACTOR=noel \
  EXPECTED_AUDIENCE=openbao-codewire-source-workspace-agents-bump \
  EXPECTED_ROLE=codewire-source-workspace-agents-bump \
  FAKE_FORGEJO_JWT="$(jwt "$dispatch_claims")" >/dev/null 2>&1; then
  fail 'accepted symlink token output'
fi
pass

printf 'test-fetch-openbao-workspace-agents-bot-token: PASS cases=%s\n' "$CASES"
