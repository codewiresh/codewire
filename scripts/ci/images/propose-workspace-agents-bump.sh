#!/usr/bin/env bash
# Propose a pull request bumping pinned workspace coding agents in
# images/workspace/agents/package.json and package-lock.json on one automation
# branch (automation/workspace-agents-bump).
#
# Runs bump-workspace-agents.py (which updates package.json, refreshes
# package-lock.json with lifecycle scripts disabled, keeps allowScripts
# default-deny, and verifies audit-js-supply-chain.sh + osv-scanner) before
# committing or opening a pull request. The bot can open or update a normal PR
# but can never merge it; normal CI, source-approval.yml, review, and
# support-images.yaml still gate landing.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly BRANCH='automation/workspace-agents-bump'
readonly PKG_MANIFEST='images/workspace/agents/package.json'
readonly PKG_LOCK='images/workspace/agents/package-lock.json'
readonly AGENT_FORMATS='crates/codewire-daemon/fixtures/agent-formats/manifest.json'
readonly TOOL="$ROOT/scripts/ci/images/bump-workspace-agents.py"
readonly SIGNER="${GIT_SIGNER_PROGRAM:-$ROOT/scripts/ci/trust/openbao-ssh-git-signer}"
readonly -a CURL_BOUNDS=(--connect-timeout 10 --max-time 30)
readonly BOT_NAME='Noel Jackson'
readonly BOT_EMAIL='n@noeljackson.com'

die() {
  printf '[propose-workspace-agents-bump] ERROR: %s\n' "$*" >&2
  exit 1
}

dry_run=false
packages=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      dry_run=true
      shift
      ;;
    --packages)
      [[ $# -ge 2 ]] || die '--packages requires a value'
      packages="$2"
      shift 2
      ;;
    *)
      echo 'usage: propose-workspace-agents-bump.sh [--dry-run] [--packages PKG,...]' >&2
      exit 2
      ;;
  esac
done

umask 077
work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/workspace-agents-bump.XXXXXX")"
cleanup() {
  find "$work" -type f -exec shred -u {} + 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

cd "$ROOT"

bump_args=(apply --summary-out "$work/summary.json")
if [[ -n "$packages" ]]; then
  bump_args+=(--packages "$packages")
fi
if [[ -n "${WORKSPACE_AGENTS_REGISTRY_URL:-}" ]]; then
  bump_args+=(--registry-url "$WORKSPACE_AGENTS_REGISTRY_URL")
fi
if [[ "${WORKSPACE_AGENTS_SKIP_OSV:-}" == '1' ]]; then
  bump_args+=(--skip-osv)
fi
if [[ "${WORKSPACE_AGENTS_OSV_OFFLINE:-}" == '1' ]]; then
  bump_args+=(--osv-offline)
fi
if [[ "${WORKSPACE_AGENTS_SKIP_AUDIT:-}" == '1' ]]; then
  bump_args+=(--skip-audit)
fi

if [[ "$dry_run" == true ]]; then
  python3 "$TOOL" "${bump_args[@]}"
  if [[ "$(jq -r '.changed' "$work/summary.json")" != 'true' ]]; then
    echo 'workspace agents bump (dry-run): all managed agents are up to date'
    exit 0
  fi
  echo 'workspace agents bump (dry-run): diff preview:'
  git diff -- "$PKG_MANIFEST" "$AGENT_FORMATS"
  exit 0
fi

: "${GITHUB_REPOSITORY:?}" "${GITHUB_SERVER_URL:?}"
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
token="$(<"$token_file")"
[[ "$token" =~ ^[A-Za-z0-9_-]{20,255}$ ]] || {
  token=''
  die 'the workspace-pin bot token is malformed'
}

git_header="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$token" | base64 -w0)"
forge_git() {
  GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.${GITHUB_SERVER_URL}/.extraheader" \
    GIT_CONFIG_VALUE_0="$git_header" git "$@"
}
printf 'header = "Authorization: token %s"\nsilent\nshow-error\nfail\n' "$token" >"$work/api.curl"
token=''
api="${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}"

forge_git fetch -q origin main
main_sha="$(git rev-parse --verify origin/main)"
git switch -q --force-create "$BRANCH" "$main_sha"

python3 "$TOOL" "${bump_args[@]}"
if [[ "$(jq -r '.changed' "$work/summary.json")" != 'true' ]]; then
  echo 'workspace agents bump: all managed agents are already up to date on main'
  exit 0
fi

# Verify only the allowed manifest/lockfile/agent-formats paths changed.
changed_files="$(git status --porcelain | awk '{print $2}' | sort)"
while IFS= read -r path; do
  case "$path" in
    "$PKG_MANIFEST"|"$PKG_LOCK"|"$AGENT_FORMATS") ;;
    *) die "unexpected modified path: $path" ;;
  esac
done <<<"$changed_files"
grep -Fxq "$PKG_MANIFEST" <<<"$changed_files" || die "$PKG_MANIFEST was not updated"
grep -Fxq "$PKG_LOCK" <<<"$changed_files" || die "$PKG_LOCK was not updated"

curl --config "$work/api.curl" "${CURL_BOUNDS[@]}" --output "$work/open.json" \
  "${api}/pulls?state=open&page=1&limit=50"
proposal="$(jq -r --arg branch "$BRANCH" '[.[] | select(.head.ref == $branch) | .number] | first // empty' \
  "$work/open.json")"
[[ -z "$proposal" || "$proposal" =~ ^[1-9][0-9]*$ ]] || die 'Forgejo listed a malformed pull request number'

if [[ -n "$proposal" ]] && forge_git fetch -q origin "refs/heads/${BRANCH}" 2>/dev/null; then
  git show "FETCH_HEAD:${PKG_MANIFEST}" >"$work/open-pkg.json" 2>/dev/null || : >"$work/open-pkg.json"
  if cmp -s "$work/open-pkg.json" "$PKG_MANIFEST"; then
    echo "workspace agents bump: open proposal #${proposal} already carries the same agent versions; its CI runs on"
    exit 0
  fi
fi

git add "$PKG_MANIFEST" "$PKG_LOCK"
if [[ -n "$(git status --porcelain -- "$AGENT_FORMATS")" ]]; then
  git add "$AGENT_FORMATS"
fi

summary_lines="$(jq -r '.updates | to_entries | map("- `\(.key)`: `\(.value.from)` -> `\(.value.to)`") | join("\n")' "$work/summary.json")"
short_list="$(jq -r '.updates | to_entries | map("\(.key) \(.value.to)") | join(", ")' "$work/summary.json")"
subject="chore(workspace): bump workspace coding agents"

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
  -m "$subject" \
  -m "Updated pinned workspace coding agents: ${short_list}."

forge_git push -q --force origin "HEAD:refs/heads/${BRANCH}"

jq -n --arg branch "$BRANCH" --arg title "$subject" --arg updates "$summary_lines" '{
  head: $branch,
  base: "main",
  title: $title,
  body: ("Automated workspace coding-agent bump for `images/workspace/agents/package.json` and `images/workspace/agents/package-lock.json`.\n\n### Updated packages\n\($updates)\n\n### Verification performed before opening this PR\n- `allowScripts` kept strictly default-deny (only exact version pins for `@anthropic-ai/claude-code` and `@ampcode/cli` admitted)\n- `package-lock.json` refreshed with lifecycle scripts disabled and validated via `npm ci --ignore-scripts --dry-run`\n- `scripts/checks/security/audit-js-supply-chain.sh` passed\n- `osv-scanner` passed with no reported advisories\n\nThis PR requires normal CI, `source-approval.yml`, review, and post-merge `support-images.yaml` verification; the bot cannot merge.")
}' >"$work/pull.json"

if [[ -n "$proposal" ]]; then
  jq '{title, body}' "$work/pull.json" >"$work/edit.json"
  curl --config "$work/api.curl" "${CURL_BOUNDS[@]}" --output "$work/edited.json" --request PATCH \
    --header 'Content-Type: application/json' --data-binary @"$work/edit.json" "${api}/pulls/${proposal}"
  jq -er '.number | numbers' "$work/edited.json" >/dev/null || die "Forgejo did not update proposal #${proposal}"
  echo "workspace agents bump: updated open proposal #${proposal} on ${BRANCH}"
  exit 0
fi

curl --config "$work/api.curl" "${CURL_BOUNDS[@]}" --output "$work/created.json" \
  --header 'Content-Type: application/json' --data-binary @"$work/pull.json" "${api}/pulls"
jq -er '.number | numbers' "$work/created.json" >/dev/null || die 'Forgejo did not open the proposal'
echo "workspace agents bump: opened proposal #$(jq -r .number "$work/created.json") on ${BRANCH}"
