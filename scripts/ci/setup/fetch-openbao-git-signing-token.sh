#!/usr/bin/env bash
# Exchange a protected-main pin-proposal workflow's Forgejo OIDC token for a
# short-lived OpenBao batch token scoped strictly to signing Git commits under
# `git-signing/keys/commit-signing`, and write it into one new private file.
#
# Modes:
#   workspace-pin        Protected-main push of support-images.yaml (noel or merge queue)
#   workspace-agents-bump Protected-main bump-workspace-agents.yaml (owner dispatch or schedule #1)
#   release-pin          Protected-main cli-release.yaml (owner dispatch or schedule #1)
#
# The OpenBao role is authoritative; these checks refuse locally first. Keep
# the output file private and shred it after committing.
set -euo pipefail
set +x
umask 077

fail() {
  printf '[fetch-openbao-git-signing-token] ERROR: %s\n' "$*" >&2
  exit 1
}

[[ $# -eq 2 ]] || {
  printf 'usage: fetch-openbao-git-signing-token.sh <workspace-pin|workspace-agents-bump|release-pin> TOKEN_FILE\n' >&2
  exit 2
}
readonly mode="$1"
readonly token_file="$2"

readonly openbao_addr="${CODEWIRE_OPENBAO_ADDR:-https://openbao.example.invalid}"
readonly repository='codewire/codewire'
readonly subject='repo:codewire-41/codewire-58:ref:refs/heads/main'
readonly -a curl_bounds=(--connect-timeout 10 --max-time 30)

: "${ACTIONS_ID_TOKEN_REQUEST_URL:?Forgejo OIDC request URL is required}"
: "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:?Forgejo OIDC request token is required}"

openbao_role=''
openbao_audience=''
workflow_ref=''
expected_event=''
expected_actor=''
expected_attempt=''

case "$mode" in
  workspace-pin)
    [[ "${GITHUB_EVENT_NAME:-}|${GITHUB_REF:-}|${GITHUB_REPOSITORY:-}" == "push|refs/heads/main|$repository" &&
       ( "${GITHUB_ACTOR:-}" == noel || "${GITHUB_ACTOR:-}" == codewire-merge-queue-bot ) ]] ||
      fail 'only the protected-main support-image push may request the workspace-pin git-signing token'
    openbao_role='git-signing-workspace-pin-propose'
    openbao_audience='openbao-git-signing-workspace-pin-propose'
    workflow_ref='codewire/codewire/.gitea/workflows/support-images.yaml@refs/heads/main'
    expected_event='push'
    ;;
  workspace-agents-bump)
    # shellcheck source=scripts/ci/setup/release-run-identity.sh
    . "$(dirname "$0")/release-run-identity.sh"
    release_run_identity 'git-signing-workspace-agents-bump' 'openbao-git-signing-workspace-agents-bump' ||
      fail 'only the owner dispatch or scheduled first attempt on main may request the workspace-agents-bump git-signing token'
    openbao_role="$release_role"
    openbao_audience="$release_audience"
    workflow_ref='codewire/codewire/.gitea/workflows/bump-workspace-agents.yaml@refs/heads/main'
    expected_event="$release_event"
    expected_actor="$release_actor"
    expected_attempt="$release_attempt"
    ;;
  release-pin)
    # shellcheck source=scripts/ci/setup/release-run-identity.sh
    . "$(dirname "$0")/release-run-identity.sh"
    release_run_identity 'git-signing-release-pin-propose' 'openbao-git-signing-release-pin-propose' ||
      fail 'only a protected-main release, the owner'"'"'s dispatch or the schedule, may request the release-pin git-signing token'
    openbao_role="$release_role"
    openbao_audience="$release_audience"
    workflow_ref='codewire/codewire/.gitea/workflows/cli-release.yaml@refs/heads/main'
    expected_event="$release_event"
    expected_actor="$release_actor"
    expected_attempt="$release_attempt"
    ;;
  *)
    fail "unsupported mode: $mode"
    ;;
esac
readonly openbao_role openbao_audience workflow_ref expected_event expected_actor expected_attempt

for name in GITEA_TOKEN BAO_TOKEN VAULT_TOKEN OPENBAO_TOKEN GIT_SIGNING_TOKEN; do
  [[ -z "${!name:-}" ]] || fail "ambient $name is set; refusing a cached or ambient credential"
done
[[ -d "$(dirname "$token_file")" && ! -e "$token_file" && ! -L "$token_file" ]] ||
  fail 'token output must be a new nonsymlink path in an existing directory'

oidc_request_token="$ACTIONS_ID_TOKEN_REQUEST_TOKEN"
unset ACTIONS_ID_TOKEN_REQUEST_TOKEN
[[ "$oidc_request_token" =~ ^[A-Za-z0-9._~-]{20,4096}$ ]] || {
  oidc_request_token=''
  fail 'Forgejo OIDC request token is malformed'
}

work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/codewire-openbao-git-signing.XXXXXX")"
cleanup() {
  local result=$?
  trap - EXIT
  oidc_request_token=''
  if ! { find "$work" -type f -exec shred -u {} + && rmdir "$work"; }; then
    printf '[fetch-openbao-git-signing-token] ERROR: private cleanup failed\n' >&2
    result=1
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

{
  printf 'header = "Authorization: bearer '
  printf '%s' "$oidc_request_token"
  printf '"\nsilent\nshow-error\nfail\n'
} >"$work/forgejo.curl"
chmod 0600 "$work/forgejo.curl"
oidc_request_token=''
curl --config "$work/forgejo.curl" "${curl_bounds[@]}" \
  --output "$work/forgejo-response.json" \
  "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=${openbao_audience}"
jq -er '.value | strings | select(test("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$"))' \
  "$work/forgejo-response.json" >"$work/forgejo.jwt" || fail 'Forgejo returned no OIDC token'
chmod 0600 "$work/forgejo.jwt"

# The token's own claims must match this exact run before it is presented.
payload="$(cut -d. -f2 <"$work/forgejo.jwt" | tr '_-' '/+')"
while (( ${#payload} % 4 )); do payload="$payload="; done
printf '%s' "$payload" | base64 -d >"$work/claims.json" 2>/dev/null || fail 'OIDC token claims are malformed'
payload=''
jq -e --arg aud "$openbao_audience" --arg sub "$subject" --arg repository "$repository" \
  --arg workflow_ref "$workflow_ref" --arg event "$expected_event" \
  --arg actor "$expected_actor" --arg attempt "$expected_attempt" '
    (.aud == $aud or (.aud | type == "array" and . == [$aud])) and .sub == $sub and
    .repository == $repository and .workflow_ref == $workflow_ref and
    .ref == "refs/heads/main" and .event_name == $event and
    (if $actor != "" then .actor == $actor else (.actor == "noel" or .actor == "codewire-merge-queue-bot") end) and
    ($attempt == "" or .run_attempt == $attempt)
  ' "$work/claims.json" >/dev/null 2>&1 ||
  fail 'OIDC token claims are not the protected pin-proposal workflow'

jq -n --arg role "$openbao_role" --rawfile jwt "$work/forgejo.jwt" \
  '{role:$role, jwt:($jwt | rtrimstr("\n"))}' >"$work/openbao-login.json"
curl --silent --show-error --fail "${curl_bounds[@]}" \
  --header 'Content-Type: application/json' \
  --data-binary @"$work/openbao-login.json" \
  --output "$work/openbao-response.json" \
  "$openbao_addr/v1/auth/forgejo-jwt/login"
jq -ej '.auth.client_token | strings | select(length > 0)' \
  "$work/openbao-response.json" >"$work/openbao.token" || fail 'OpenBao returned no token'
chmod 0600 "$work/openbao.token"
mv "$work/openbao.token" "$token_file"
printf '[fetch-openbao-git-signing-token] wrote one private git-signing token file (%s)\n' "$mode"
