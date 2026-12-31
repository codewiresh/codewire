#!/usr/bin/env bash
# Synthetic proof for the pin-proposal OpenBao git-signing token fetcher.
set -euo pipefail
unset CODEWIRE_OPENBAO_ADDR

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly FETCHER="$ROOT/scripts/ci/setup/fetch-openbao-git-signing-token.sh"
CASES=0

fail() {
  printf '[test-fetch-openbao-git-signing-token] ERROR: %s\n' "$*" >&2
  exit 1
}
pass() { CASES=$((CASES + 1)); }

work="$(mktemp -d "${TMPDIR:-/tmp}/fetch-openbao-git-signing.XXXXXX")"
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
    jq -n --arg token "${FAKE_OPENBAO_TOKEN:?}" '{auth:{client_token:$token}}' >"$output"
    ;;
  *) exit 91 ;;
esac
MOCK
chmod +x "$work/bin/curl"

export PATH="$work/bin:$PATH"
export FAKE_CURL_CALLS="$work/curl-calls"
export FAKE_EVENTS="$work/events"
export FAKE_OPENBAO_TOKEN='synthetic-openbao-signing-token-0123456789'
export ACTIONS_ID_TOKEN_REQUEST_URL='https://git.example.invalid/api/actions/oidc?job=synthetic'
export GITHUB_REF=refs/heads/main
export GITHUB_REPOSITORY=codewire/codewire
export RUNNER_TEMP="$work/runner"
unset GITEA_TOKEN BAO_TOKEN VAULT_TOKEN OPENBAO_TOKEN GIT_SIGNING_TOKEN

fetch() {
  local mode="$1" output="$2"
  shift 2
  ACTIONS_ID_TOKEN_REQUEST_TOKEN='synthetic-request-token-0123456789' "$@" "$FETCHER" "$mode" "$output"
}

# 1. workspace-pin succeeds for noel and codewire-merge-queue-bot on push to main.
for actor in noel codewire-merge-queue-bot; do
  : >"$FAKE_EVENTS"
  : >"$FAKE_CURL_CALLS"
  claims="$(jq -nc --arg actor "$actor" '{aud:"openbao-git-signing-workspace-pin-propose",sub:"repo:codewire-41/codewire-58:ref:refs/heads/main",repository:"codewire/codewire",actor:$actor,workflow_ref:"codewire/codewire/.gitea/workflows/support-images.yaml@refs/heads/main",ref:"refs/heads/main",event_name:"push"}')"
  out="$work/output/ws-${actor}.token"
  fetch workspace-pin "$out" env \
    GITHUB_EVENT_NAME=push GITHUB_ACTOR="$actor" \
    EXPECTED_AUDIENCE=openbao-git-signing-workspace-pin-propose \
    EXPECTED_ROLE=git-signing-workspace-pin-propose \
    FAKE_FORGEJO_JWT="$(jwt "$claims")" >"$work/out.log" 2>&1 || fail "$(cat "$work/out.log")"
  [[ "$(stat -c '%a' "$out")" == 600 ]] || fail 'workspace-pin token mode is not 0600'
  cmp -s "$out" <(printf '%s' "$FAKE_OPENBAO_TOKEN") || fail 'workspace-pin token content mismatch'
  [[ "$(cat "$FAKE_EVENTS")" == 'login:git-signing-workspace-pin-propose' ]] || fail 'unexpected login event'
  [[ -z "$(find "$RUNNER_TEMP" -mindepth 1 -print -quit)" ]] || fail 'temp files survived cleanup'
  for secret in synthetic-request-token-0123456789 "$FAKE_OPENBAO_TOKEN"; do
    if grep -qF -- "$secret" "$FAKE_CURL_CALLS" "$work/out.log"; then
      fail 'secret leaked to curl args or output'
    fi
  done
  pass
done

# 2. release-pin succeeds for owner workflow_dispatch and schedule attempt 1.
dispatch_claims='{"aud":"openbao-git-signing-release-pin-propose","sub":"repo:codewire-41/codewire-58:ref:refs/heads/main","repository":"codewire/codewire","actor":"noel","workflow_ref":"codewire/codewire/.gitea/workflows/cli-release.yaml@refs/heads/main","ref":"refs/heads/main","event_name":"workflow_dispatch"}'
: >"$FAKE_EVENTS"
fetch release-pin "$work/output/rel-dispatch.token" env \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_ACTOR=noel \
  EXPECTED_AUDIENCE=openbao-git-signing-release-pin-propose \
  EXPECTED_ROLE=git-signing-release-pin-propose \
  FAKE_FORGEJO_JWT="$(jwt "$dispatch_claims")" >"$work/out.log" 2>&1 || fail "$(cat "$work/out.log")"
[[ "$(cat "$FAKE_EVENTS")" == 'login:git-signing-release-pin-propose' ]] || fail 'unexpected dispatch login'
pass

# 2b. workspace-agents-bump succeeds for owner workflow_dispatch and schedule attempt 1.
agents_dispatch_claims='{"aud":"openbao-git-signing-workspace-agents-bump","sub":"repo:codewire-41/codewire-58:ref:refs/heads/main","repository":"codewire/codewire","actor":"noel","workflow_ref":"codewire/codewire/.gitea/workflows/bump-workspace-agents.yaml@refs/heads/main","ref":"refs/heads/main","event_name":"workflow_dispatch"}'
: >"$FAKE_EVENTS"
fetch workspace-agents-bump "$work/output/agents-dispatch.token" env \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_ACTOR=noel \
  EXPECTED_AUDIENCE=openbao-git-signing-workspace-agents-bump \
  EXPECTED_ROLE=git-signing-workspace-agents-bump \
  FAKE_FORGEJO_JWT="$(jwt "$agents_dispatch_claims")" >"$work/out.log" 2>&1 || fail "$(cat "$work/out.log")"
[[ "$(cat "$FAKE_EVENTS")" == 'login:git-signing-workspace-agents-bump' ]] || fail 'unexpected agents dispatch login'
pass

agents_sched_claims='{"aud":"openbao-git-signing-workspace-agents-bump-schedule","sub":"repo:codewire-41/codewire-58:ref:refs/heads/main","repository":"codewire/codewire","actor":"forgejo-actions","workflow_ref":"codewire/codewire/.gitea/workflows/bump-workspace-agents.yaml@refs/heads/main","ref":"refs/heads/main","event_name":"schedule","run_attempt":"1"}'
: >"$FAKE_EVENTS"
fetch workspace-agents-bump "$work/output/agents-sched.token" env \
  GITHUB_EVENT_NAME=schedule GITHUB_ACTOR=forgejo-actions GITHUB_RUN_ATTEMPT=1 \
  EXPECTED_AUDIENCE=openbao-git-signing-workspace-agents-bump-schedule \
  EXPECTED_ROLE=git-signing-workspace-agents-bump-schedule \
  FAKE_FORGEJO_JWT="$(jwt "$agents_sched_claims")" >"$work/out.log" 2>&1 || fail "$(cat "$work/out.log")"
[[ "$(cat "$FAKE_EVENTS")" == 'login:git-signing-workspace-agents-bump-schedule' ]] || fail 'unexpected agents schedule login'
pass

sched_claims='{"aud":"openbao-git-signing-release-pin-propose-schedule","sub":"repo:codewire-41/codewire-58:ref:refs/heads/main","repository":"codewire/codewire","actor":"forgejo-actions","workflow_ref":"codewire/codewire/.gitea/workflows/cli-release.yaml@refs/heads/main","ref":"refs/heads/main","event_name":"schedule","run_attempt":"1"}'
: >"$FAKE_EVENTS"
fetch release-pin "$work/output/rel-sched.token" env \
  GITHUB_EVENT_NAME=schedule GITHUB_ACTOR=forgejo-actions GITHUB_RUN_ATTEMPT=1 \
  EXPECTED_AUDIENCE=openbao-git-signing-release-pin-propose-schedule \
  EXPECTED_ROLE=git-signing-release-pin-propose-schedule \
  FAKE_FORGEJO_JWT="$(jwt "$sched_claims")" >"$work/out.log" 2>&1 || fail "$(cat "$work/out.log")"
[[ "$(cat "$FAKE_EVENTS")" == 'login:git-signing-release-pin-propose-schedule' ]] || fail 'unexpected schedule login'
pass

# 3. Rejects schedule attempt 2, wrong event, ambient token, and existing output.
if fetch release-pin "$work/output/bad-attempt.token" env \
  GITHUB_EVENT_NAME=schedule GITHUB_ACTOR=forgejo-actions GITHUB_RUN_ATTEMPT=2 \
  EXPECTED_AUDIENCE=openbao-git-signing-release-pin-propose-schedule \
  EXPECTED_ROLE=git-signing-release-pin-propose-schedule \
  FAKE_FORGEJO_JWT="$(jwt "$sched_claims")" >/dev/null 2>&1; then
  fail 'accepted schedule attempt 2'
fi
pass

if fetch workspace-pin "$work/output/bad-event.token" env \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_ACTOR=noel \
  EXPECTED_AUDIENCE=openbao-git-signing-workspace-pin-propose \
  EXPECTED_ROLE=git-signing-workspace-pin-propose \
  FAKE_FORGEJO_JWT="$(jwt "$dispatch_claims")" >/dev/null 2>&1; then
  fail 'accepted workflow_dispatch for workspace-pin'
fi
pass

if fetch workspace-pin "$work/output/bad-ambient.token" env \
  GITHUB_EVENT_NAME=push GITHUB_ACTOR=noel BAO_TOKEN=ambient \
  EXPECTED_AUDIENCE=openbao-git-signing-workspace-pin-propose \
  EXPECTED_ROLE=git-signing-workspace-pin-propose \
  FAKE_FORGEJO_JWT="$(jwt "$dispatch_claims")" >/dev/null 2>&1; then
  fail 'accepted ambient BAO_TOKEN'
fi
pass

ln -s "$work/output/target" "$work/output/symlink.token"
if fetch workspace-pin "$work/output/symlink.token" env \
  GITHUB_EVENT_NAME=push GITHUB_ACTOR=noel \
  EXPECTED_AUDIENCE=openbao-git-signing-workspace-pin-propose \
  EXPECTED_ROLE=git-signing-workspace-pin-propose \
  FAKE_FORGEJO_JWT="$(jwt "$dispatch_claims")" >/dev/null 2>&1; then
  fail 'accepted symlink token output'
fi
pass

printf 'test-fetch-openbao-git-signing-token: PASS cases=%s\n' "$CASES"
