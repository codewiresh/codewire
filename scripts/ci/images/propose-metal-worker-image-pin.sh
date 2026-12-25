#!/usr/bin/env bash
# Propose the cw-metal-worker image pin (#8109): when Dev delivery has signed
# an image of main's current metal-worker inputs, rewrite the metal-worker
# component's pin on one automation branch and open or update its pull request.
#
# It proposes nothing it has not verified. The digest comes from the
# fp-<fingerprint> tag of main's current metal_worker_image fingerprint, and is
# proposed only when a main-CI-verified signature and OS-package scan pass of
# it name a source commit that main contains and whose metal_worker_image
# fingerprint is main's. A tag alone is never enough.
#
# The only capability is the workspace-pin bot's token (the restricted Forgejo
# user codewire-workspace-pin-bot, write:repository on codewire/codewire): it
# pushes this branch and opens the pull request but cannot merge it. It is read
# from a private file and travels in git and curl configuration, never in
# arguments or output. This runs in support-images.yaml (the sole workflow
# OpenBao grants the bot token to); deploy-dev.yaml's sign-metal-worker-image
# job reruns that job on the same push run once the verified fp- tag is
# published.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly BRANCH='automation/metal-worker-image-pin'
readonly COMPONENT='deployments/k8s/metal-worker/kustomization.yaml'
readonly TOOL="$ROOT/scripts/ci/images/metal-worker-image-pin.py"
readonly TAGS="$ROOT/scripts/ci/images/metal-worker-image-tag.sh"
readonly VERIFIER="$ROOT/scripts/ci/images/verify-runtime-image-signatures.sh"
readonly PUBLIC_KEY="$ROOT/scripts/ci/trust/codewire-runtime-signing.pub"
readonly SIGNER="${GIT_SIGNER_PROGRAM:-$ROOT/scripts/ci/trust/openbao-ssh-git-signer}"
readonly -a CURL_BOUNDS=(--connect-timeout 10 --max-time 30)
readonly BOT_NAME='Noel Jackson'
readonly BOT_EMAIL='n@noeljackson.com'

die() {
  printf '[propose-metal-worker-image-pin] ERROR: %s\n' "$*" >&2
  exit 1
}
say() {
  printf 'metal-worker image pin: %s\n' "$*"
}

[[ $# -eq 0 ]] || {
  echo 'usage: propose-metal-worker-image-pin.sh' >&2
  exit 2
}
: "${GITHUB_SHA:?}" "${GITHUB_REPOSITORY:?}" "${GITHUB_SERVER_URL:?}" "${CODEWIRE_IMAGE_REGISTRY:?}"
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]] || die 'the commit is not a full object ID'
[[ "$GITHUB_REPOSITORY" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || die 'malformed repository'
[[ -z "${GITEA_TOKEN:-}" ]] ||
  die 'GITEA_TOKEN is set; the proposal uses only the workspace-pin bot token'
token_file="${WORKSPACE_PIN_BOT_TOKEN_FILE:?the workspace-pin bot token file is required}"
[[ -f "$token_file" && ! -L "$token_file" && -O "$token_file" && "$(stat -c '%a' "$token_file")" == 600 ]] ||
  die 'the workspace-pin bot token must be a private regular file'
signing_token_file="${GIT_SIGNING_TOKEN_FILE:?the git-signing token file is required}"
[[ -f "$signing_token_file" && ! -L "$signing_token_file" && -O "$signing_token_file" && "$(stat -c '%a' "$signing_token_file")" == 600 ]] ||
  die 'the git-signing token must be a private regular file'
[[ -s "$signing_token_file" ]] || die 'the git-signing token file is empty'
[[ -x "$SIGNER" ]] || die 'openbao-ssh-git-signer is missing or not executable'
readonly openbao_addr="${CODEWIRE_OPENBAO_ADDR:-https://openbao.example.invalid}"

pin() { python3 -B "$TOOL" "$@"; }

# The checkout keeps no credential, so git and the API both carry the bot's
# from here on, before the first fetch, as the workspace and egress proposers do.
token="$(<"$token_file")"
[[ "$token" =~ ^[A-Za-z0-9_-]{20,255}$ ]] || {
  token=''
  die 'the workspace-pin bot token is malformed'
}
umask 077
work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/metal-worker-image-pin.XXXXXX")"
cleanup() {
  find "$work" -type f -exec shred -u {} + 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
# Git reads the credential from its environment configuration, never argv,
# and only the forge calls get it: the planner, tag script and verifier run
# without it.
git_header="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$token" | base64 -w0)"
forge_git() {
  GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.${GITHUB_SERVER_URL}/.extraheader" \
    GIT_CONFIG_VALUE_0="$git_header" git "$@"
}
printf 'header = "Authorization: token %s"\nsilent\nshow-error\nfail\n' "$token" >"$work/api.curl"
token=''
api="${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}"

cd "$ROOT"
forge_git fetch -q origin main
main_sha="$(git rev-parse --verify origin/main)"
# Only main's newest commit proposes: a newer commit may carry other inputs.
if [[ "$main_sha" != "$GITHUB_SHA" ]]; then
  say "main has moved past ${GITHUB_SHA:0:12}; its newest push proposes"
  exit 0
fi

fingerprint="$(pin fingerprint --commit "$main_sha")" || die 'cannot compute the metal_worker_image fingerprint'
if digest="$("$TAGS" fp-digest "$fingerprint")"; then
  :
else
  status=$?
  [[ "$status" -eq 3 ]] || die 'cannot read the signed image of these inputs'
  say "no signed image of fingerprint $fingerprint yet; Dev delivery signs one after main CI verifies it"
  exit 0
fi
if [[ "$(pin show --commit "$main_sha")" == "$digest" ]]; then
  say "main already pins $digest"
  exit 0
fi

reference="$CODEWIRE_IMAGE_REGISTRY/codewire/metal-worker@$digest"
sources="$("$VERIFIER" --require-os-scan --metal-worker "$reference" "$PUBLIC_KEY")" ||
  die "$reference has no valid main-CI-verified signature and OS-package scan pass"
accepted=''
while read -r source; do
  [[ "$source" =~ ^[0-9a-f]{40}$ ]] || continue
  git merge-base --is-ancestor "$source" "$main_sha" 2>/dev/null || continue
  [[ "$(pin fingerprint --commit "$source")" == "$fingerprint" ]] || continue
  accepted="$source"
  break
done <<<"$sources"
[[ -n "$accepted" ]] ||
  die "no verified signature of $reference names a source on main with fingerprint $fingerprint"

curl --config "$work/api.curl" "${CURL_BOUNDS[@]}" --output "$work/open.json" \
  "${api}/pulls?state=open&page=1&limit=50"
proposal="$(jq -r --arg branch "$BRANCH" '[.[] | select(.head.ref == $branch) | .number] | first // empty' \
  "$work/open.json")"
[[ -z "$proposal" || "$proposal" =~ ^[1-9][0-9]*$ ]] || die 'Forgejo listed a malformed pull request number'
if [[ -n "$proposal" ]] && forge_git fetch -q origin "refs/heads/${BRANCH}" 2>/dev/null &&
    [[ "$(pin show --commit "$(git rev-parse FETCH_HEAD)")" == "$digest" ]]; then
  say "the open proposal already pins $digest; its CI runs on"
  exit 0
fi

git switch -q --force-create "$BRANCH" "$main_sha"
pin render --digest "$digest"
pin check
[[ "$(git status --porcelain)" == " M $COMPONENT" ]] || die 'the proposal changed more than the pin'
git add "$COMPONENT"
OPENBAO_ADDR="$openbao_addr" \
  OPENBAO_TOKEN_FILE="$signing_token_file" \
  OPENBAO_GIT_SIGNER_DIRECT=1 \
  GIT_AUTHOR_NAME="$BOT_NAME" GIT_AUTHOR_EMAIL="$BOT_EMAIL" \
  GIT_COMMITTER_NAME="$BOT_NAME" GIT_COMMITTER_EMAIL="$BOT_EMAIL" \
  git -c gpg.format=ssh \
    -c "gpg.ssh.program=${SIGNER}" \
    -c 'user.signingkey=git-signing/keys/commit-signing' \
    -c commit.gpgsign=true \
    commit -S -q \
  -m "chore(metal-worker): pin the cw-metal-worker image signed from ${accepted:0:12}" \
  -m "Dev delivery signed ${digest} (main-CI verified) from ${accepted}, whose metal-worker inputs are main's (fingerprint ${fingerprint})."
forge_git push -q --force origin "HEAD:refs/heads/${BRANCH}"

jq -n --arg branch "$BRANCH" --arg digest "$digest" --arg source "$accepted" --arg fingerprint "$fingerprint" '{
  head: $branch,
  base: "main",
  title: "chore(metal-worker): bump cw-metal-worker",
  body: ("Dev delivery signed `\($digest)` from `\($source)` after main CI verified it; that commit is on main and its metal-worker inputs are main'"'"'s (fingerprint `\($fingerprint)`). This pull request changes only `deployments/k8s/metal-worker/kustomization.yaml`, the one place the cw-metal-worker digest is chosen.\n\nThe workspace-pin bot opened it, so CI runs on it like any other. The bot cannot merge. Later signed images update this branch and this body.")
}' >"$work/pull.json"
if [[ -n "$proposal" ]]; then
  jq '{title, body}' "$work/pull.json" >"$work/edit.json"
  curl --config "$work/api.curl" "${CURL_BOUNDS[@]}" --output "$work/edited.json" --request PATCH \
    --header 'Content-Type: application/json' --data-binary @"$work/edit.json" "${api}/pulls/${proposal}"
  jq -er '.number | numbers' "$work/edited.json" >/dev/null || die "Forgejo did not update proposal #${proposal}"
  say "updated the open proposal on ${BRANCH} to ${digest}"
  exit 0
fi
curl --config "$work/api.curl" "${CURL_BOUNDS[@]}" --output "$work/created.json" \
  --header 'Content-Type: application/json' --data-binary @"$work/pull.json" "${api}/pulls"
jq -er '.number | numbers' "$work/created.json" >/dev/null || die 'Forgejo did not open the proposal'
say "opened proposal #$(jq -r .number "$work/created.json") for ${digest}"
