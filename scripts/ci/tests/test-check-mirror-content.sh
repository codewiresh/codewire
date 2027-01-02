#!/usr/bin/env bash
# Prove the mirror content gate refuses the commits that must not go public and
# lets clean ones through, in a synthetic repository. The private patterns are
# synthetic and arrive through MIRROR_PRIVATE_CONTENT_PATTERNS, as in the mirror
# job; strings the tracked generic patterns refuse are assembled at run time so
# this file is itself clean.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
readonly CHECK="$ROOT/scripts/ci/release/check-mirror-content.sh"
readonly MIRROR="$ROOT/scripts/ci/release/mirror-github.sh"

fail() {
  printf '[test-check-mirror-content] ERROR: %s\n' "$*" >&2
  exit 1
}

command -v gitleaks >/dev/null || fail 'gitleaks is required for the mirror gate fixtures'

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/check-mirror-content.XXXXXX")"
trap 'rm -rf "$work"' EXIT
repo="$work/repo"
mkdir -p "$repo/scripts/ci/release"
cp "$CHECK" "$repo/scripts/ci/release/check-mirror-content.sh"
cp "$ROOT/scripts/ci/release/public-content-patterns.txt" "$repo/scripts/ci/release/"
cp "$ROOT/.gitleaks.toml" "$repo/.gitleaks.toml"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git -C "$repo" init -q -b main
git -C "$repo" config user.name 'Test Author'
git -C "$repo" config user.email 'author@example.invalid'
git -C "$repo" config commit.gpgsign false
printf 'clean\n' >"$repo/README.md"
git -C "$repo" add -A
git -C "$repo" commit -q -m 'initial'
base="$(git -C "$repo" rev-parse HEAD)"

# Synthetic stand-ins for the private names the operator stores in the
# Forgejo Actions variable: comments and blank lines are ignored.
readonly private_patterns='# synthetic private names
mesh\.example-private\.invalid

(^|[^/])acme/(vault|ledger)
build-box-[0-9]+'
readonly WORKFLOW="$ROOT/.gitea/workflows/mirror-github.yaml"

# run_gate [NAME=VALUE...] -- ARGS...: run the gate in the synthetic repository
# with no CI or pattern environment beyond the given assignments.
run_gate() {
  local -a assignments=()
  while [[ $# -gt 0 && "$1" != -- ]]; do
    assignments+=("$1")
    shift
  done
  shift
  (cd "$repo" && env -u CI -u GITHUB_ACTIONS -u MIRROR_CONTENT_LOCAL_TEST \
    -u MIRROR_PRIVATE_CONTENT_PATTERNS "${assignments[@]}" \
    scripts/ci/release/check-mirror-content.sh "$@")
}
# The mirror job's environment: CI, with the private patterns set.
run_check() { run_gate CI=true "MIRROR_PRIVATE_CONTENT_PATTERNS=$private_patterns" -- "$@"; }

commit_file() {
  local name="$1" content="$2" message="${3:-change}"
  printf '%s\n' "$content" >"$repo/$name"
  git -C "$repo" add -A
  git -C "$repo" commit -q -m "$message"
}
reset_to_base() { git -C "$repo" reset -q --hard "$base"; }

# Clean commits pass, and a range with no commits is accepted.
run_check "$base" >/dev/null || fail 'an empty range was refused'
commit_file notes.txt 'plain text'
run_check "$base" >/dev/null || fail 'a clean commit was refused'
reset_to_base

# Each private pattern from the environment is refused in added lines, naming
# the commit and the pattern number, never the text or the pattern.
number=0
for content in 'api.mesh.example-private.invalid' 'acme/vault#12' 'build-box-7'; do
  number=$((number + 1))
  commit_file leak.txt "see $content"
  if run_check "$base" >"$work/out" 2>&1; then
    fail "added text was accepted: private pattern $number"
  fi
  grep -Fq "private pattern $number found in added lines of" "$work/out" ||
    fail "a refusal does not name the commit and private pattern $number"
  if grep -Fq "$content" "$work/out"; then fail 'a refusal printed the matched text'; fi
  if grep -Fq 'example-private' "$work/out"; then fail 'a refusal printed a private pattern'; fi
  reset_to_base
done

# A private pattern in a commit message is refused too.
commit_file msg.txt 'x' 'fix: the build-box-3 runner'
if run_check "$base" >"$work/out" 2>&1; then fail 'a private name in a message was accepted'; fi
grep -Fq 'private pattern 3 found in the messages of' "$work/out" ||
  fail 'a private message refusal does not name the commit'
reset_to_base

# Private patterns are extended regular expressions: an anchored repository
# reference does not match the same path inside a public URL.
commit_file ok.txt 'https://forge.example.invalid/acme/vault/releases'
run_check "$base" >/dev/null || fail 'a public URL path was refused'
reset_to_base

# A variable saved through a web form may carry CRLF line ends; its patterns
# still match.
commit_file leak.txt 'see build-box-9'
if run_gate CI=true "MIRROR_PRIVATE_CONTENT_PATTERNS=$(printf 'mesh\\.example-private\\.invalid\r\nbuild-box-[0-9]+\r\n')" \
  -- "$base" >"$work/out" 2>&1; then
  fail 'a CRLF private pattern was accepted'
fi
grep -Fq 'private pattern 2 found in added lines of' "$work/out" ||
  fail 'a CRLF private pattern did not match'
reset_to_base

# An invalid private pattern fails closed without quoting it.
commit_file notes.txt 'plain text'
if run_gate CI=true 'MIRROR_PRIVATE_CONTENT_PATTERNS=build-box-(' -- "$base" >"$work/out" 2>&1; then
  fail 'an invalid private pattern was accepted'
fi
grep -Fq 'private pattern 1 is not a valid extended regular expression' "$work/out" ||
  fail 'an invalid private pattern is not attributable'
if grep -Fq 'build-box' "$work/out"; then fail 'an invalid private pattern was printed'; fi
reset_to_base

# Without private patterns the gate fails closed in CI, even with the local
# test flag, and outside CI unless that flag is set.
commit_file notes.txt 'plain text'
for ci_env in CI=true GITHUB_ACTIONS=true; do
  for patterns_env in 'MIRROR_PRIVATE_CONTENT_PATTERNS=' \
    "MIRROR_PRIVATE_CONTENT_PATTERNS=$(printf '# comment only\n\n')"; do
    if run_gate "$ci_env" "$patterns_env" MIRROR_CONTENT_LOCAL_TEST=1 -- "$base" >"$work/out" 2>&1; then
      fail "an empty pattern variable was accepted with $ci_env"
    fi
    grep -Fq 'MIRROR_PRIVATE_CONTENT_PATTERNS is empty' "$work/out" ||
      fail "an empty pattern variable refusal is not attributable with $ci_env"
  done
done
if run_gate -- "$base" >"$work/out" 2>&1; then
  fail 'an empty pattern variable was accepted without the local test flag'
fi
grep -Fq 'MIRROR_CONTENT_LOCAL_TEST=1' "$work/out" ||
  fail 'a local refusal does not name the local test flag'
run_gate MIRROR_CONTENT_LOCAL_TEST=1 -- "$base" >/dev/null 2>&1 ||
  fail 'a clean local test run without private patterns was refused'
reset_to_base

# Removing forbidden text is allowed: only added lines count.
git -C "$repo" checkout -q "$base"
printf 'see %s\n' 'build-box-1' >"$repo/old.txt"
git -C "$repo" add -A
git -C "$repo" commit -q --no-verify -m 'old'
old="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" rm -q old.txt
git -C "$repo" commit -q -m 'drop it'
run_check "$old" >/dev/null || fail 'removing forbidden text was refused'
git -C "$repo" checkout -q -B main "$base"

# The tracked generic patterns apply with or without private patterns: a
# Reviewed-on trailer that links to the forge is refused; one that names only
# the pull request number is the public form and passes.
trailer='Reviewed-on'
commit_file msg.txt 'x' "feat: change

${trailer}: https://example.invalid/pulls/1"
if run_check "$base" >"$work/out" 2>&1; then fail 'a Reviewed-on link was accepted'; fi
grep -Fq 'pattern 1 found in the messages of' "$work/out" ||
  fail 'a message refusal does not name the commit'
if run_gate MIRROR_CONTENT_LOCAL_TEST=1 -- "$base" >"$work/out" 2>&1; then
  fail 'a Reviewed-on link was accepted in a local test run'
fi
grep -Fq 'pattern 1 found in the messages of' "$work/out" ||
  fail 'a local message refusal does not name the commit'
reset_to_base
commit_file msg.txt 'x' "feat: change (#12)

${trailer}: #12"
run_check "$base" >/dev/null || fail 'a Reviewed-on pull request number was refused'
reset_to_base
identity="INFISICA""L_MACHINE_IDENTITY_ID=$(printf '0%.0s' {1..8})-0000-0000-0000-$(printf '0%.0s' {1..12})"
commit_file env.txt "$identity"
if run_check "$base" >"$work/out" 2>&1; then fail 'a retired identity id was accepted'; fi
grep -Fq 'pattern 2 found in added lines of' "$work/out" ||
  fail 'a retired identity id refusal does not name the commit'
reset_to_base

# gitleaks over the range refuses a secret.
token="gh""p_$(printf 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8' | head -c 36)"
commit_file secret.txt "token=$token"
if run_check "$base" >"$work/out" 2>&1; then fail 'a committed token was accepted'; fi
grep -Fq 'gitleaks reported a finding' "$work/out" || fail 'a secret refusal is not attributable'
if grep -Fq "$token" "$work/out"; then fail 'a refusal printed the secret'; fi
reset_to_base

# The #5459 allowlist covers one commit only: the same placeholder in the same
# journey, in any other commit, is still refused, and so is a key-shaped value.
for value in 'sk-ant-made-up' "sk-ant-$(printf 'A1b2C3d4%.0s' {1..4})"; do
  mkdir -p "$repo/docs/journeys"
  commit_file docs/journeys/network-and-egress.md "  \`curl -sS -H 'x-api-key: $value'"
  if run_check "$base" >"$work/out" 2>&1; then fail "the #5459 allowlist accepted $value outside its commit"; fi
  grep -Fq 'gitleaks reported a finding' "$work/out" || fail 'a refusal outside the allowlisted commit is not attributable'
  reset_to_base
done

# An unknown, malformed or non-ancestor mirror head fails closed.
for head in '' 'not-a-sha' "$(printf '0%.0s' {1..40})"; do
  if run_check "$head" >"$work/out" 2>&1; then fail "mirror head '$head' was accepted"; fi
done
git -C "$repo" checkout -q -b other
commit_file other.txt 'x'
other="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" checkout -q main
if run_check "$other" >"$work/out" 2>&1; then fail 'a non-ancestor mirror head was accepted'; fi

# Home directories. Owner rule: never commit one, in a comment or anywhere
# else. The paths are assembled here so this file is itself clean.
home_of() { printf '/%s/%s' "$1" "$2"; }
leak="$(home_of home alice)/src/project"
mac_leak="$(home_of Users alice)/Library"
for content in "// a file above the worktree, as $leak holds" "HOME=$mac_leak" \
  "$(home_of home user)/$(home_of home alice)/"; do
  commit_file notes.txt "$content"
  if run_check "$base" >"$work/out" 2>&1; then fail "a home directory was accepted: $content"; fi
  grep -Fq 'pattern 3 found in added lines of' "$work/out" ||
    fail 'a home directory refusal does not name the commit and pattern 3'
  if grep -Fq alice "$work/out"; then fail 'a refusal printed the home directory'; fi
  reset_to_base
done
# The reviewed placeholders and product users pass, and so does a home segment
# under another root, which is not an absolute home directory.
for content in "$(home_of home user)/src/codewire" "$(home_of home codewire)/.codex" \
  "$(home_of Users someone)/Library" "$(home_of home tester)" "\$TMP$(home_of home .claude)/jobs" \
  "/synthetic$(home_of home .codewire)/credentials-v1"; do
  commit_file notes.txt "$content"
  run_check "$base" >"$work/out" 2>&1 || {
    cat "$work/out" >&2
    fail "a reviewed placeholder or relative home segment was refused: $content"
  }
  reset_to_base
done
# Old behaviour: without the home-directory rule the same leak went through, as
# it did before the rule existed.
grep -v -e '^except: ' -e "hom\[e\]" "$repo/scripts/ci/release/public-content-patterns.txt" >"$work/old-patterns.txt"
commit_file notes.txt "// as $leak holds"
run_check --patterns "$work/old-patterns.txt" "$base" >/dev/null 2>&1 ||
  fail 'the old patterns already refused a home directory; this fixture no longer shows the change'
reset_to_base
# An except line needs its own pattern above it.
printf 'except: anything\n' >"$work/bad-patterns.txt"
commit_file notes.txt 'plain'
if run_check --patterns "$work/bad-patterns.txt" "$base" >"$work/out" 2>&1; then
  fail 'an except line without a pattern was accepted'
fi
grep -Fq 'except line without its own pattern' "$work/out" || fail 'a stray except line is not attributable'
reset_to_base

# The pull request scan runs the same patterns before merge, over the commits
# after the merge base: a branch behind main is not blamed for main's commits.
git -C "$repo" checkout -q -b feature "$base"
commit_file feature.txt "// as $leak holds" 'feat: a change'
leaky_feature="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" checkout -q main
commit_file main-only.txt 'see build-box-4' 'main: its own change'
main_head="$(git -C "$repo" rev-parse HEAD)"
run_pull_request() {
  run_gate CI=true "MIRROR_PRIVATE_CONTENT_PATTERNS=$private_patterns" -- --pull-request --no-gitleaks "$@"
}
if run_pull_request "$main_head" "$leaky_feature" >"$work/out" 2>&1; then
  fail 'a pull request adding a home directory was accepted'
fi
grep -Fq "pattern 3 found in added lines of: $(git -C "$repo" rev-parse --short "$leaky_feature")" "$work/out" ||
  fail 'a pull request refusal does not name its commit and pattern 3'
grep -Fq 'must not reach main' "$work/out" || fail 'a pull request refusal does not say it blocks the merge'
if grep -Fq 'private pattern' "$work/out"; then fail "main's own commit was blamed on the pull request"; fi
if grep -Fq alice "$work/out"; then fail 'a pull request refusal printed the home directory'; fi
git -C "$repo" checkout -q -B feature "$base"
commit_file feature.txt 'plain' 'feat: a clean change'
clean_feature="$(git -C "$repo" rev-parse HEAD)"
run_pull_request "$main_head" "$clean_feature" >/dev/null 2>&1 ||
  fail 'a clean pull request behind main was refused'
# The title and body become the squash message, so they are scanned too.
printf 'feat: wire build-box-2 in\n\nBody text.\n' >"$work/pr-text"
if run_pull_request --message-file "$work/pr-text" "$main_head" "$clean_feature" >"$work/out" 2>&1; then
  fail 'a private name in the pull request title was accepted'
fi
grep -Fq 'private pattern 3 found in the pull request title or body' "$work/out" ||
  fail 'a title refusal does not name the pattern'
if grep -Fq build-box "$work/out"; then fail 'a title refusal printed the private name'; fi
# The candidate's own pattern file cannot weaken the scan: the caller passes
# the protected base's copy.
git -C "$repo" checkout -q feature
printf '# emptied by the candidate\n' >"$repo/scripts/ci/release/public-content-patterns.txt"
printf '// as %s holds\n' "$leak" >"$repo/feature.txt"
git -C "$repo" add -A
git -C "$repo" commit -q -m 'feat: drop the rules'
weakening="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" checkout -q main
cp "$ROOT/scripts/ci/release/public-content-patterns.txt" "$work/trusted-patterns.txt"
if run_pull_request --patterns "$work/trusted-patterns.txt" "$main_head" "$weakening" >"$work/out" 2>&1; then
  fail "a candidate's emptied pattern file let a home directory through"
fi
grep -Fq 'pattern 3 found in added lines of' "$work/out" || fail 'the trusted patterns were not applied'
# Fail closed without the private patterns, and on a malformed or missing commit.
if run_gate CI=true -- --pull-request --no-gitleaks "$main_head" "$clean_feature" >"$work/out" 2>&1; then
  fail 'a pull request scan without private patterns was accepted'
fi
grep -Fq 'MIRROR_PRIVATE_CONTENT_PATTERNS is empty' "$work/out" || fail 'an empty private list is not attributable'
for pair in "main $clean_feature" "$main_head $(printf '0%.0s' {1..40})"; do
  # shellcheck disable=SC2086 # the pair is two words by construction
  if run_pull_request $pair >/dev/null 2>&1; then fail "pull request commits '$pair' were accepted"; fi
done
git -C "$repo" checkout -q -B main "$base"
git -C "$repo" branch -q -D feature

# The policy core's tree scan names the file and line of a committed home
# directory, never the text, and needs no private patterns.
printf 'line one\n# as %s holds\n%s/src/codewire\n' "$leak" "$(home_of home user)" >"$repo/tree.txt"
git -C "$repo" add -A
git -C "$repo" commit -q -m 'tree fixture'
if run_gate CI=true -- --tree >"$work/out" 2>&1; then fail 'the tree scan accepted a committed home directory'; fi
grep -Fq 'pattern 3 found at: tree.txt:2 ' "$work/out" || fail 'the tree scan does not name the file and line'
if grep -Fq alice "$work/out"; then fail 'the tree scan printed the home directory'; fi
printf 'line one\n%s/src/codewire\n' "$(home_of home user)" >"$repo/tree.txt"
git -C "$repo" add -A
git -C "$repo" commit -q -m 'tree fixture clean'
run_gate CI=true -- --tree >"$work/out" 2>&1 || { cat "$work/out" >&2; fail 'the tree scan refused a placeholder'; }
reset_to_base

# The text scan (--text - / --text-file FILE) validates raw PR titles and
# bodies against the same tracked and private patterns before PR creation.
printf 'feat: add preflight check\n\nClean body with %s/src/codewire.\n' "$(home_of home user)" >"$work/clean-pr.txt"
run_check --text - <"$work/clean-pr.txt" >"$work/out" 2>&1 ||
  { cat "$work/out" >&2; fail '--text - refused clean PR text'; }
grep -Fq 'text is clean' "$work/out" || fail '--text - did not report clean text'
run_check --text-file "$work/clean-pr.txt" >"$work/out" 2>&1 ||
  { cat "$work/out" >&2; fail '--text-file refused clean PR text'; }
run_check --text "$work/clean-pr.txt" >"$work/out" 2>&1 ||
  { cat "$work/out" >&2; fail '--text FILE refused clean PR text'; }

# Private patterns are caught in stdin and file input, naming only the pattern
# number and line number, never the matched text or pattern.
printf 'feat: fix runner\n\nSaw failure on build-box-7.\n' >"$work/private-pr.txt"
if run_check --text - <"$work/private-pr.txt" >"$work/out" 2>&1; then
  fail '--text - accepted a private name'
fi
grep -Fq 'private pattern 3 found in text at line(s): 3 ' "$work/out" ||
  fail "--text - refusal did not name private pattern 3 and line 3: $(cat "$work/out")"
grep -Fq 'text carries content that must not reach main or the public mirror' "$work/out" ||
  fail '--text - refusal did not explain the failure'
if grep -Fq 'build-box' "$work/out"; then fail '--text - printed the matched text'; fi
if grep -Fq 'example-private' "$work/out"; then fail '--text - printed a private pattern'; fi
if run_check --text-file "$work/private-pr.txt" >"$work/out" 2>&1; then
  fail '--text-file accepted a private name'
fi
grep -Fq 'private pattern 3 found in text at line(s): 3 ' "$work/out" ||
  fail '--text-file refusal did not name private pattern 3 and line 3'

# Tracked generic patterns (Reviewed-on URL, home directory) are caught too.
printf '%s: https://example.invalid/pulls/9\nsee %s\n' "$trailer" "$leak" >"$work/tracked-pr.txt"
if run_check --text-file "$work/tracked-pr.txt" >"$work/out" 2>&1; then
  fail '--text-file accepted tracked forbidden patterns'
fi
grep -Fq 'pattern 1 found in text at line(s): 1 ' "$work/out" ||
  fail '--text-file refusal did not name pattern 1 and line 1'
grep -Fq 'pattern 3 found in text at line(s): 2 ' "$work/out" ||
  fail '--text-file refusal did not name pattern 3 and line 2'
if grep -Fq alice "$work/out"; then fail '--text-file printed the home directory'; fi

# Text mode fails closed without private patterns in CI and locally unless
# MIRROR_CONTENT_LOCAL_TEST=1 is set outside CI.
if run_gate CI=true MIRROR_CONTENT_LOCAL_TEST=1 -- --text - <"$work/clean-pr.txt" >"$work/out" 2>&1; then
  fail '--text - accepted empty private patterns in CI'
fi
grep -Fq 'MIRROR_PRIVATE_CONTENT_PATTERNS is empty' "$work/out" ||
  fail '--text - empty private patterns refusal in CI is not attributable'
if run_gate -- --text - <"$work/clean-pr.txt" >"$work/out" 2>&1; then
  fail '--text - accepted empty private patterns locally without local test flag'
fi
run_gate MIRROR_CONTENT_LOCAL_TEST=1 -- --text - <"$work/clean-pr.txt" >/dev/null 2>&1 ||
  fail '--text - refused clean text in local test mode'
if run_gate MIRROR_CONTENT_LOCAL_TEST=1 -- --text-file "$work/tracked-pr.txt" >"$work/out" 2>&1; then
  fail '--text-file accepted tracked forbidden text in local test mode'
fi

# Text mode refuses symlinks, missing files, and conflicting or extra arguments.
ln -s "$work/clean-pr.txt" "$work/link-pr.txt"
if run_check --text-file "$work/link-pr.txt" >"$work/out" 2>&1; then
  fail '--text-file accepted a symlink'
fi
grep -Fq 'the text input is not a regular file' "$work/out" ||
  fail '--text-file symlink refusal is not attributable'
if run_check --text-file "$work/missing-pr.txt" >"$work/out" 2>&1; then
  fail '--text-file accepted a missing file'
fi
if run_check --text - extra-arg <"$work/clean-pr.txt" >/dev/null 2>&1; then
  fail '--text - accepted extra positional arguments'
fi
if run_check --pull-request --text - <"$work/clean-pr.txt" >/dev/null 2>&1; then
  fail 'conflicting --pull-request and --text modes were accepted'
fi

# Text mode works outside a git repository using its sibling pattern file.
(cd "$work" && env -u CI -u GITHUB_ACTIONS -u MIRROR_CONTENT_LOCAL_TEST \
  "MIRROR_PRIVATE_CONTENT_PATTERNS=$private_patterns" \
  "$repo/scripts/ci/release/check-mirror-content.sh" --text - <"$work/clean-pr.txt" >/dev/null) ||
  fail '--text - failed outside a git repository'

# The protected-base source-approval workflow runs the scan on every pull
# request, from its own copy of the script and patterns.
readonly APPROVAL="$ROOT/.gitea/workflows/source-approval.yml"
grep -Fq "if: forgejo.event_name == 'pull_request_target'" "$APPROVAL" &&
  grep -Fq 'trusted="$GITHUB_WORKSPACE/.source-approval-base/scripts/ci/release"' "$APPROVAL" &&
  grep -Fq 'bash "$trusted/check-mirror-content.sh" --pull-request' "$APPROVAL" &&
  grep -Fq -- '--patterns "$trusted/public-content-patterns.txt"' "$APPROVAL" ||
  fail 'the supply-chain scan does not run the protected-base content scan on pull requests'
# shellcheck disable=SC2016 # the workflow expression is matched literally
grep -Fq 'MIRROR_PRIVATE_CONTENT_PATTERNS: ${{ vars.MIRROR_PRIVATE_CONTENT_PATTERNS }}' "$APPROVAL" ||
  fail 'the supply-chain scan does not pass the private content patterns'
if grep -Fq 'MIRROR_CONTENT_LOCAL_TEST' "$APPROVAL"; then
  fail 'the supply-chain scan runs the content scan as a local test'
fi

# On pull_request_target, source-approval.yml fetches the live PR title and body
# from the Forgejo API instead of replaying the frozen webhook payload, strips
# GITEA_TOKEN before running check-mirror-content.sh, and fails closed on any
# API or payload error.
content_step="$work/content-scan-step.yml"
awk '/^      - name: Refuse private content before merge$/ { found = 1 }
     found && /^      - name:/ && !/Refuse private content before merge$/ { exit }
     found { print }' "$APPROVAL" >"$content_step"
grep -Fq 'unset GITEA_TOKEN' "$content_step" ||
  fail 'the content scan step does not unset GITEA_TOKEN before running check-mirror-content.sh'
if grep -Fq '.pull_request.body' "$content_step" || grep -Fq '.pull_request.title' "$content_step"; then
  fail 'the content scan step still reads PR title/body from the frozen webhook payload'
fi
pr_fetcher="$work/fetch-live-pr-text.py"
awk '/^            python3 -I - "\$EVENT_PATH" "\$text" <<'\''PY'\''$/ { capture = 1; next }
     capture && /^          PY$/ { exit }
     capture { sub(/^          /, ""); print }' "$content_step" >"$pr_fetcher"
[[ "$(grep -c . "$pr_fetcher")" -gt 30 ]] ||
  fail 'live PR metadata fetcher Python block could not be extracted from source-approval.yml'

git -C "$repo" checkout -q -b live-pr-test "$base"
commit_file clean-live.txt 'plain' 'feat: clean commit'
live_head="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" checkout -q main
python3 -I - "$pr_fetcher" "$repo" "$base" "$live_head" "$private_patterns" "$work/live-pr" <<'PY' ||
import http.server
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import threading

fetcher_path = Path(sys.argv[1])
repo = Path(sys.argv[2])
base_sha, head_sha, private_patterns = sys.argv[3], sys.argv[4], sys.argv[5]
root = Path(sys.argv[6])
root.mkdir(parents=True, exist_ok=True)
TOKEN = "synthetic-content-scan-token"


class FakeForgejo:
    def __init__(self):
        self.status = 200
        self.raw_body = None
        self.payload = None
        self.expected_token = TOKEN
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path != "/api/v1/repos/codewire/codewire/pulls/8851":
                    self.send_response(404)
                    self.end_headers()
                    return
                if outer.expected_token and self.headers.get("Authorization") != f"token {outer.expected_token}":
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"message":"unauthorized"}')
                    return
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if outer.raw_body is not None:
                    self.wfile.write(outer.raw_body)
                else:
                    self.wfile.write(json.dumps(outer.payload).encode("utf-8"))

        class Server(socketserver.TCPServer):
            allow_reuse_address = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def run_fetch(event_obj, *, server_url, repository="codewire/codewire", token=TOKEN):
    event_file = root / "event.json"
    out_file = root / "pr-text.txt"
    out_file.unlink(missing_ok=True)
    event_file.write_text(json.dumps(event_obj), encoding="utf-8")
    env = dict(os.environ)
    env["GITHUB_SERVER_URL"] = server_url
    env["GITHUB_REPOSITORY"] = repository
    if token is None:
        env.pop("GITEA_TOKEN", None)
    else:
        env["GITEA_TOKEN"] = token
    res = subprocess.run(
        [sys.executable, "-I", str(fetcher_path), str(event_file), str(out_file)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return res, out_file


def run_mirror_scan(message_file):
    env = {
        "PATH": os.environ["PATH"],
        "CI": "true",
        "MIRROR_PRIVATE_CONTENT_PATTERNS": private_patterns,
    }
    return subprocess.run(
        [
            "bash",
            str(repo / "scripts/ci/release/check-mirror-content.sh"),
            "--pull-request",
            "--no-gitleaks",
            "--patterns",
            str(repo / "scripts/ci/release/public-content-patterns.txt"),
            "--message-file",
            str(message_file),
            base_sha,
            head_sha,
        ],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


forge = FakeForgejo()
try:
    dirty_event = {
        "pull_request": {
            "number": 8851,
            "title": "fix: wire build-box-7 in",
            "body": "Saw failure on build-box-7.",
        }
    }
    clean_event = {
        "pull_request": {
            "number": 8851,
            "title": "fix: clean title",
            "body": "Clean body.",
        }
    }

    # 1. Rerun after scrubbing dirty PR body/title: live API is clean -> passes.
    forge.status = 200
    forge.raw_body = None
    forge.payload = {"number": 8851, "title": "fix: clean title", "body": "Scrubbed body."}
    res, out_file = run_fetch(dirty_event, server_url=forge.url)
    assert res.returncode == 0, res.stderr
    scan = run_mirror_scan(out_file)
    assert scan.returncode == 0, scan.stderr

    # 2. Live API returns null body with clean title -> passes.
    forge.payload = {"number": 8851, "title": "fix: clean title", "body": None}
    res, out_file = run_fetch(dirty_event, server_url=forge.url)
    assert res.returncode == 0, res.stderr
    scan = run_mirror_scan(out_file)
    assert scan.returncode == 0, scan.stderr

    # 3. Clean webhook payload, but live PR body was edited to add a private name -> refused.
    forge.payload = {"number": 8851, "title": "fix: clean title", "body": "Added build-box-7 later."}
    res, out_file = run_fetch(clean_event, server_url=forge.url)
    assert res.returncode == 0, res.stderr
    scan = run_mirror_scan(out_file)
    assert scan.returncode != 0 and "private pattern 3 found in the pull request title or body" in scan.stderr, scan.stderr

    # 4. Clean webhook payload, but live PR title was edited to add a private name -> refused.
    forge.payload = {"number": 8851, "title": "fix: build-box-7 title", "body": "Clean body."}
    res, out_file = run_fetch(clean_event, server_url=forge.url)
    assert res.returncode == 0, res.stderr
    scan = run_mirror_scan(out_file)
    assert scan.returncode != 0 and "private pattern 3 found in the pull request title or body" in scan.stderr, scan.stderr

    # 5. API HTTP errors fail closed (exit 65) and never print the token.
    for code in (500, 404):
        forge.status = code
        forge.payload = {"message": "error"}
        res, out_file = run_fetch(clean_event, server_url=forge.url)
        assert res.returncode == 65, f"HTTP {code} exited {res.returncode}"
        assert TOKEN not in res.stderr and not out_file.exists()

    forge.status = 200
    forge.payload = {"number": 8851, "title": "ok", "body": "ok"}
    res, out_file = run_fetch(clean_event, server_url=forge.url, token="wrong-token")
    assert res.returncode == 65 and "wrong-token" not in res.stderr and not out_file.exists()

    # 6. Malformed or unexpected API payloads fail closed (exit 65).
    forge.status = 200
    forge.raw_body = b"not-json{"
    res, _ = run_fetch(clean_event, server_url=forge.url)
    assert res.returncode == 65
    forge.raw_body = None
    for bad_payload in (
        [{"number": 8851, "title": "x", "body": "y"}],
        {"number": 9999, "title": "x", "body": "y"},
        {"number": 8851, "body": "y"},
        {"number": 8851, "title": 123, "body": "y"},
        {"number": 8851, "title": None, "body": "y"},
        {"number": 8851, "title": "x"},
        {"number": 8851, "title": "x", "body": ["bad"]},
    ):
        forge.payload = bad_payload
        res, out_file = run_fetch(clean_event, server_url=forge.url)
        assert res.returncode == 65, f"payload {bad_payload!r} exited {res.returncode}"
        assert not out_file.exists()

    # 7. Invalid event or environment fails closed (exit 65).
    forge.payload = {"number": 8851, "title": "ok", "body": "ok"}
    for bad_event in ({}, {"pull_request": {"number": 0}}, {"pull_request": {"number": True}}, {"pull_request": {"number": "8851"}}):
        res, _ = run_fetch(bad_event, server_url=forge.url)
        assert res.returncode == 65, f"event {bad_event!r} exited {res.returncode}"
    res, _ = run_fetch(clean_event, server_url=forge.url, token=None)
    assert res.returncode == 65
    res, _ = run_fetch(clean_event, server_url="ftp://bad.invalid")
    assert res.returncode == 65
    res, _ = run_fetch(clean_event, server_url=forge.url, repository="../escape")
    assert res.returncode == 65
finally:
    forge.close()

# 8. Unreachable server fails closed (exit 65).
res, _ = run_fetch(clean_event, server_url=forge.url)
assert res.returncode == 65
PY
  fail 'live PR metadata fetch contract in source-approval.yml failed'
git -C "$repo" branch -q -D live-pr-test

# The mirror script scans the pending range before it pushes.
scan_line="$(grep -n 'check-mirror-content.sh' "$MIRROR" | head -1 | cut -d: -f1)"
push_line="$(grep -n 'push github HEAD:refs/heads/main' "$MIRROR" | head -1 | cut -d: -f1)"
[[ -n "$scan_line" && -n "$push_line" && "$scan_line" -lt "$push_line" ]] ||
  fail 'the mirror pushes before scanning'
if grep -Eq 'CODEWIRE_MIRROR_[A-Z_]*(SKIP|BYPASS|CHECK)' "$MIRROR"; then
  fail 'the mirror script offers a way to skip the content gate'
fi
if grep -Fq 'MIRROR_CONTENT_LOCAL_TEST' "$MIRROR" "$WORKFLOW"; then
  fail 'the mirror job runs the content gate as a local test'
fi
# shellcheck disable=SC2016 # the workflow expression is matched literally
grep -Fq 'MIRROR_PRIVATE_CONTENT_PATTERNS: ${{ vars.MIRROR_PRIVATE_CONTENT_PATTERNS }}' "$WORKFLOW" ||
  fail 'the mirror workflow does not pass the private content patterns'

# The CLI supplies a URL when -m is omitted; the maintained merge route
# must always send the explicit number-only body, independent of web defaults.
mkdir -p "$work/merge-bin"
cat >"$work/merge-bin/fj" <<'SH'
#!/usr/bin/env bash
case "$*" in
  'pr -R origin status '*)
    printf 'Open - Can be merged\n'
    printf -- '- Success - CI / Required verification (pull_request)\n'
    printf -- '- Success - Supply-chain scan / Supply-chain scan (pull_request_target)\n'
    exit 0
    ;;
esac
printf '%s\0' "$@" >"${MERGE_TEST_ARGS:?}"
SH
chmod 0755 "$work/merge-bin/fj"
export MERGE_TEST_ARGS="$work/merge.args"

# merge-pr.sh checks the merge itself, so it runs from a clone whose origin
# carries main and the pull request refs. Main locks a second base64 and names
# its version; pull request 43, from the older main, adds a bare "base64". Git
# merges them cleanly, and Cargo would refuse the result (b34cf2bb).
merge_lock() { # PACKAGES...: "name version dep,dep"
  printf 'version = 4\n'
  local entry name version deps dep
  for entry in "$@"; do
    read -r name version deps <<<"$entry"
    printf '\n[[package]]\nname = "%s"\nversion = "%s"\n' "$name" "$version"
    if [[ -n "$deps" ]]; then
      printf 'dependencies = [\n'
      IFS=, read -ra dep <<<"$deps"
      printf ' "%s",\n' "${dep[@]}"
      printf ']\n'
    fi
    # Room between entries, so each side's edit is its own hunk.
    printf '\n# -\n# -\n# -\n'
  done
}
merge_origin="$work/merge-origin.git"
merge_repo="$work/merge-repo"
git init -q --bare -b main "$merge_origin"
git init -q -b main "$merge_repo"
git -C "$merge_repo" config user.name 'Test Author'
git -C "$merge_repo" config user.email 'test@example.invalid'
mkdir -p "$merge_repo/scripts/dev" "$merge_repo/scripts/checks"
# queue-pr.sh runs main's copy of itself and its helpers, so main carries them.
cp "$ROOT/scripts/dev/merge-pr.sh" "$ROOT/scripts/dev/queue-pr.sh" "$ROOT/scripts/dev/queue_pr_packages.py" \
  "$merge_repo/scripts/dev/"
cp -R "$ROOT/scripts/checks/repo_checks.py" "$ROOT/scripts/checks/repo_policy" "$merge_repo/scripts/checks/"
merge_lock 'app 0.1.0 base64' 'base64 0.22.1' 'middle 0.1.0' >"$merge_repo/Cargo.lock"
git -C "$merge_repo" add -A
git -C "$merge_repo" commit -q -m base
git -C "$merge_repo" remote add origin "$merge_origin"
git -C "$merge_repo" checkout -q -b clean
printf 'clean\n' >"$merge_repo/README"
git -C "$merge_repo" add README
git -C "$merge_repo" commit -q -m clean
git -C "$merge_repo" push -q origin HEAD:refs/pull/42/head
git -C "$merge_repo" checkout -q -b bare-name main
merge_lock 'app 0.1.0 base64' 'base64 0.22.1' 'middle 0.1.0' 'zz-access 0.1.0 base64' >"$merge_repo/Cargo.lock"
git -C "$merge_repo" commit -q -am 'access depends on base64'
git -C "$merge_repo" push -q origin HEAD:refs/pull/43/head
# Pull request 44 changes Rust code: queue-pr.sh compile-checks its merge.
git -C "$merge_repo" checkout -q -b rust-change main
mkdir -p "$merge_repo/crates/demo/src"
printf 'pub fn demo() {}\n' >"$merge_repo/crates/demo/src/lib.rs"
git -C "$merge_repo" add crates
git -C "$merge_repo" commit -q -m 'a demo crate'
git -C "$merge_repo" push -q origin HEAD:refs/pull/44/head
git -C "$merge_repo" checkout -q main
merge_lock 'app 0.1.0 base64 0.22.1' 'base64 0.22.1' 'base64 0.23.1' 'middle 0.1.0' >"$merge_repo/Cargo.lock"
git -C "$merge_repo" commit -q -am 'a second base64'
git -C "$merge_repo" push -q origin main
merge_pr() { PATH="$work/merge-bin:$PATH" bash "$merge_repo/scripts/dev/merge-pr.sh" "$@"; }

merge_pr 42 'fix: safe title'
python3 - "$MERGE_TEST_ARGS" <<'PYTEST'
import sys
from pathlib import Path
args=Path(sys.argv[1]).read_bytes().split(b'\0')[:-1]
assert args == [b'pr', b'-R', b'origin', b'merge', b'42', b'-M', b'squash',
                b'-t', b'fix: safe title (#42)', b'-m', b'Reviewed-on: #42'], args
PYTEST
merge_pr 42 'fix: safe title (#42)'
python3 - "$MERGE_TEST_ARGS" <<'PYTEST'
import sys
from pathlib import Path
assert Path(sys.argv[1]).read_bytes().count(b'(#42)') == 1
PYTEST
rm "$MERGE_TEST_ARGS"
merge_pr --help >/dev/null
[[ ! -e "$MERGE_TEST_ARGS" ]] || fail 'merge help contacted the forge'
for invalid in not-a-number 0; do
  if merge_pr "$invalid" title >/dev/null 2>&1; then
    fail 'invalid merge number was accepted'
  fi
done
if merge_pr 42 $'title\nbody' >/dev/null 2>&1; then
  fail 'multiline merge title was accepted'
fi
# The title becomes a commit on main for good, so a placeholder is refused,
# with or without the pull request's number already on it (#4834 landed as "x").
for placeholder in x 'x (#42)' wip fix tmp update 'fix it' averyveryverylongsingleword; do
  if merge_pr 42 "$placeholder" >"$work/merge-title.out" 2>&1; then
    fail "a placeholder merge title was accepted: $placeholder"
  fi
  grep -qF "\"${placeholder% (#42)}\" is not a commit title" "$work/merge-title.out" ||
    fail "the refused title was not named: $(cat "$work/merge-title.out")"
done
[[ ! -e "$MERGE_TEST_ARGS" ]] || fail 'a refused merge title contacted the forge'
# The shortest real title on main is not a placeholder.
merge_pr 42 'style: rustfmt'
rm "$MERGE_TEST_ARGS"
git -C "$merge_repo" fetch -q origin refs/pull/43/head
git -C "$merge_repo" merge-tree --write-tree main FETCH_HEAD >/dev/null ||
  fail 'the bare-name fixture does not merge cleanly, so it does not test the lock check'
if merge_pr 43 'feat: access' >"$work/merge-43.out" 2>&1; then
  fail 'a merge that leaves an ambiguous Cargo.lock was not refused'
fi
grep -qF "zz-access 0.1.0 depends on 'base64', which matches 2 locked packages" "$work/merge-43.out" ||
  fail "the refused merge did not name the ambiguous dependency: $(cat "$work/merge-43.out")"
[[ ! -e "$MERGE_TEST_ARGS" ]] || fail 'a refused merge contacted the forge'
[[ ! -e "$MERGE_TEST_ARGS" ]] || fail 'invalid merge arguments contacted the forge'
# A refused merge names the queue's path (infra#2599): once main lands only
# through the merge queue, Forgejo refuses every other merge.
cat >"$work/merge-bin/fj" <<'SH'
#!/usr/bin/env bash
case "$*" in
  'pr -R origin status '*)
    printf 'Open - Can be merged\n'
    printf -- '- Success - CI / Required verification (pull_request)\n'
    printf -- '- Success - Supply-chain scan / Supply-chain scan (pull_request_target)\n'
    exit 0
    ;;
esac
exit 1
SH
if merge_pr 42 'fix: safe title' >"$work/merge-refused.out" 2>&1; then
  fail 'merge-pr.sh passed a merge Forgejo refused'
fi
grep -qF 'queue it: scripts/dev/queue-pr.sh 42 "fix: safe title"' "$work/merge-refused.out" ||
  fail "a refused merge did not name the queue: $(cat "$work/merge-refused.out")"
# queue-pr.sh: the same checks, the description read, then the title and the
# label, one call each, then the label read back (fj can print nothing and
# change nothing).
cat >"$work/merge-bin/fj" <<'SH'
#!/usr/bin/env bash
{ printf '%s\0' "$@"; printf '\n'; } >>"${MERGE_TEST_ARGS:?}"
case "$*" in
  *' view '*' labels') printf '%s\n' "${FAKE_LABELS-merge-queue}" ;;
  *' view '*' body') printf 'fix: safe title #42\n\n> %s\n' "${FAKE_BODY-For #7, once it is seen on Dev.}" ;;
esac
SH
mkdir "$work/queue-tmp"
queue_pr() { TMPDIR="$work/queue-tmp" PATH="$work/merge-bin:$PATH" bash "$merge_repo/scripts/dev/queue-pr.sh" "$@"; }
# A run refused after the description is read has only read the forge.
pr_unchanged() {
  local status=0
  ! grep -qaF edit "$MERGE_TEST_ARGS" 2>/dev/null || status=1
  rm -f "$MERGE_TEST_ARGS"
  return "$status"
}
queue_pr 42 'fix: safe title (#42)' >"$work/queue.out"
python3 - "$MERGE_TEST_ARGS" <<'PYTEST'
import sys
from pathlib import Path
calls = [line.split(b'\0')[:-1] for line in Path(sys.argv[1]).read_bytes().split(b'\n')[:-1]]
assert calls == [[b'pr', b'-R', b'origin', b'view', b'42', b'body'],
                 [b'pr', b'-R', b'origin', b'edit', b'42', b'title', b'fix: safe title'],
                 [b'pr', b'-R', b'origin', b'edit', b'42', b'labels', b'-a', b'merge-queue'],
                 [b'pr', b'-R', b'origin', b'view', b'42', b'labels']], calls
PYTEST
grep -qF '#42 is queued as "fix: safe title (#42)"' "$work/queue.out" || fail "queue-pr.sh did not say what it queued"
rm "$MERGE_TEST_ARGS"
# When the PR head commit/tree is missing before merge-tree (or merge-tree hits
# a transient fatal unable-to-read-tree), queue-pr.sh refetches refs/pull/$pr/head
# and completes cleanly instead of aborting.
real_git="$(command -v git)"
cat >"$work/merge-bin/git" <<SH
#!/usr/bin/env bash
if [[ -n "\${FAKE_GIT_LOG-}" ]]; then
  printf '%s\n' "\$*" >>"\$FAKE_GIT_LOG"
fi
if [[ -n "\${FAKE_GIT_MISS_HEAD_MARKER-}" && -e "\$FAKE_GIT_MISS_HEAD_MARKER" && " \$* " == *" cat-file -e "* ]]; then
  rm -f "\$FAKE_GIT_MISS_HEAD_MARKER"
  exit 1
fi
if [[ -n "\${FAKE_GIT_MERGE_FATAL_MARKER-}" && -e "\$FAKE_GIT_MERGE_FATAL_MARKER" && " \$* " == *" merge-tree --write-tree "* ]]; then
  rm -f "\$FAKE_GIT_MERGE_FATAL_MARKER"
  printf 'fatal: unable to read tree\n' >&2
  exit 128
fi
exec "$real_git" "\$@"
SH
chmod 0755 "$work/merge-bin/git"
: >"$work/git-refetch.log"
touch "$work/miss-head.once"
FAKE_GIT_LOG="$work/git-refetch.log" FAKE_GIT_MISS_HEAD_MARKER="$work/miss-head.once" \
  queue_pr 42 'fix: safe title' >"$work/queue-refetch-head.out" 2>&1 ||
  fail "queue-pr.sh did not recover from missing PR head commit: $(cat "$work/queue-refetch-head.out")"
grep -qF '#42 is queued as "fix: safe title (#42)"' "$work/queue-refetch-head.out" ||
  fail 'queue-pr.sh did not queue #42 after refetching missing PR head'
grep -qF '+refs/pull/42/head:refs/queue-pr/' "$work/git-refetch.log" ||
  fail "queue-pr.sh did not refetch refs/pull/42/head: $(cat "$work/git-refetch.log")"
rm "$MERGE_TEST_ARGS"

: >"$work/git-merge-fatal.log"
touch "$work/merge-fatal.once"
FAKE_GIT_LOG="$work/git-merge-fatal.log" FAKE_GIT_MERGE_FATAL_MARKER="$work/merge-fatal.once" \
  queue_pr 42 'fix: safe title' >"$work/queue-refetch-tree.out" 2>&1 ||
  fail "queue-pr.sh did not recover from fatal unable to read tree: $(cat "$work/queue-refetch-tree.out")"
grep -qF '#42 is queued as "fix: safe title (#42)"' "$work/queue-refetch-tree.out" ||
  fail 'queue-pr.sh did not queue #42 after merge-tree fatal retry'
[[ "$(grep -cF 'merge-tree --write-tree' "$work/git-merge-fatal.log")" -eq 2 ]] ||
  fail "queue-pr.sh did not retry merge-tree after fatal error: $(cat "$work/git-merge-fatal.log")"
rm -f "$work/merge-bin/git" "$MERGE_TEST_ARGS"
# A label that did not stick fails, and says to run it again; merge-queue-solo
# alone queues nothing.
if FAKE_LABELS='merge-queue-solo' queue_pr 42 'fix: safe title' >"$work/queue-unlabelled.out" 2>&1; then
  fail 'queue-pr.sh reported a PR queued whose merge-queue label did not stick'
fi
grep -qF '#42 does not carry the merge-queue label after adding it; run this again' "$work/queue-unlabelled.out" ||
  fail "queue-pr.sh did not say the label did not stick: $(cat "$work/queue-unlabelled.out")"
rm "$MERGE_TEST_ARGS"
if queue_pr 42 wip >/dev/null 2>&1 || queue_pr 43 'feat: access' >/dev/null 2>&1; then
  fail 'queue-pr.sh queued a placeholder title or a merge Cargo refuses'
fi
[[ ! -e "$MERGE_TEST_ARGS" ]] || fail 'a refused queue contacted the forge'
# A closing keyword closes its issue on merge, whatever follows it, so one
# followed by a condition is refused, and the forge is only read.
for body in 'Closes #7 once observed on Dev.' 'fixes codewire/codewire#7 after the walk' 'Resolves: #7 when Dev has it' \
  'Closes #7, once observed on Dev.' 'Closes #7 (once observed on Dev)' 'Fixes #7 until the walk'; do
  FAKE_BODY="$body" queue_pr 42 'fix: safe title' >"$work/queue-closes.out" 2>&1 &&
    fail "queue-pr.sh queued a description that closes an issue on a condition: $body"
  grep -qF '#42 closes an issue on merge, not once a condition holds; write "For #N" there instead' \
    "$work/queue-closes.out" || fail "a conditional close did not say why: $(cat "$work/queue-closes.out")"
  grep -qF "$body" "$work/queue-closes.out" || fail "a conditional close did not name the line: $(cat "$work/queue-closes.out")"
  pr_unchanged || fail 'a conditional close changed the pull request'
done
FAKE_BODY='Closes #7. It shows once Dev has it.' queue_pr 42 'fix: safe title' >/dev/null ||
  fail 'queue-pr.sh refused an unconditional close'
rm "$MERGE_TEST_ARGS"
# The compile check (#5664): a stub cargo and a codewire-cpu with a free slot,
# which prints no wait line; the cache stays in this test's own directory.
cat >"$work/merge-bin/cargo" <<'SH'
#!/usr/bin/env bash
case "$1" in
  metadata)
    here="$(pwd -P)"
    printf '{"workspace_root":"%s","workspace_members":["demo-id"],"packages":[{"id":"demo-id","name":"demo","manifest_path":"%s/crates/demo/Cargo.toml","dependencies":[]}]}\n' "$here" "$here" ;;
  check)
    printf '%s\n' "$*" >>"${FAKE_CARGO_LOG:?}"
    if [[ -n "${FAKE_CARGO_LOCK_CHECK-}" ]]; then
      if flock -n "$FAKE_CARGO_LOCK_CHECK" true; then
        printf 'queue-pr.sh did not hold lock during cargo check\n' >&2
        exit 1
      fi
    fi
    if [[ -n "${FAKE_CARGO_BG_PID_FILE-}" ]]; then
      sleep 30 </dev/null >/dev/null 2>&1 &
      printf '%s\n' "$!" >"$FAKE_CARGO_BG_PID_FILE"
    fi
    [[ -z "${FAKE_CARGO_HANG-}" ]] || exec sleep 30
    [[ -z "${FAKE_CARGO_ERROR-}" ]] || { printf 'error[E0063]: %s\n' "$FAKE_CARGO_ERROR" >&2; exit 101; } ;;
esac
SH
cat >"$work/merge-bin/codewire-cpu" <<'SH'
#!/usr/bin/env bash
if [[ -n "${FAKE_CPU_REFUSE-}" ]]; then
  printf 'codewire-cpu: %s\n' "$FAKE_CPU_REFUSE" >&2
  exit 75
fi
[[ "$1" == build ]] && shift
[[ "$1" == -- ]] && shift
exec "$@"
SH
chmod 0755 "$work/merge-bin/cargo" "$work/merge-bin/codewire-cpu"
rust_queue() {
  XDG_CACHE_HOME="$work/xdg" CARGO_TARGET_DIR="$work/target" FAKE_CARGO_LOG="$work/cargo.log" queue_pr "$@"
}
FAKE_CARGO_ERROR='missing field `pinned`' rust_queue 44 'feat: a demo crate' >"$work/queue-rust-red.out" 2>&1 &&
  fail 'queue-pr.sh queued a pull request whose merge does not compile'
grep -qF 'error[E0063]: missing field `pinned`' "$work/queue-rust-red.out" ||
  fail "queue-pr.sh did not show the compiler's error: $(cat "$work/queue-rust-red.out")"
grep -qF '#44 does not compile merged with main' "$work/queue-rust-red.out" || fail 'queue-pr.sh did not say why it refused'
pr_unchanged || fail 'a pull request that does not compile changed on the forge'
# A check that runs out of time says so, not that the code is wrong.
if command -v timeout >/dev/null; then
  FAKE_CARGO_HANG=1 QUEUE_PR_CHECK_TIMEOUT=1 rust_queue 44 'feat: a demo crate' >"$work/queue-rust-slow.out" 2>&1 &&
    fail 'queue-pr.sh queued a pull request whose check timed out'
  grep -qF 'the compile check of #44 timed out after 1s' "$work/queue-rust-slow.out" ||
    fail "a timed-out check did not say so: $(cat "$work/queue-rust-slow.out")"
  ! grep -qF 'does not compile' "$work/queue-rust-slow.out" || fail 'a timed-out check was reported as a compile error'
  pr_unchanged || fail 'a pull request whose check timed out changed on the forge'
fi
# A build slot codewire-cpu refuses says so: the check never ran.
FAKE_CPU_REFUSE='only 54 GB free on /var/build, below the floor of 60 GB' rust_queue 44 'feat: a demo crate' \
  >"$work/queue-rust-refused.out" 2>&1 && fail 'queue-pr.sh queued a pull request whose check was refused a slot'
grep -qF '#44 not checked: build slot refused (only 54 GB free on /var/build, below the floor of 60 GB)' \
  "$work/queue-rust-refused.out" || fail "a refused slot did not say so: $(cat "$work/queue-rust-refused.out")"
! grep -qF 'does not compile' "$work/queue-rust-refused.out" || fail 'a refused slot was reported as a compile error'
pr_unchanged || fail 'a pull request whose check was refused a slot changed on the forge'
rust_queue 44 'feat: a demo crate' >"$work/queue-rust.out" 2>&1 ||
  fail "queue-pr.sh refused a merge that compiles, with a free slot: $(cat "$work/queue-rust.out")"
grep -qF '#44 is queued as "feat: a demo crate (#44)"' "$work/queue-rust.out" || fail 'queue-pr.sh did not queue #44'
grep -qxF 'check --locked --all-targets --all-features -p demo' "$work/cargo.log" ||
  fail "queue-pr.sh did not check the touched package: $(cat "$work/cargo.log")"
grep -qP '\t44\t[0-9]+\t0\tdemo$' "$work/xdg/codewire-queue-pr/times.tsv" || fail 'queue-pr.sh did not record the check'
[[ -z "$(ls -A "$work/queue-tmp")" ]] || fail "queue-pr.sh left main's copy behind: $(ls -A "$work/queue-tmp")"
# A backgrounded child spawned during cargo check (such as sccache's daemon)
# must not inherit the flock FD and keep the lock held after queue-pr.sh exits,
# while queue-pr.sh itself still holds the lock during cargo check.
if command -v flock >/dev/null; then
  lock_key="$(printf '%s' "$(cd "$merge_repo" && pwd -P)" | sha256sum | cut -c1-16)"
  lock_file="$work/xdg/codewire-queue-pr/$lock_key.lock"
  bg_pid_file="$work/cargo-bg.pid"
  rm -f "$MERGE_TEST_ARGS" "$bg_pid_file"
  FAKE_CARGO_LOCK_CHECK="$lock_file" FAKE_CARGO_BG_PID_FILE="$bg_pid_file" \
    rust_queue 44 'feat: a demo crate' >"$work/queue-rust-bg.out" 2>&1 || {
      [[ -f "$bg_pid_file" ]] && kill "$(cat "$bg_pid_file")" 2>/dev/null || true
      fail "queue-pr.sh failed with backgrounded child during cargo check: $(cat "$work/queue-rust-bg.out")"
    }
  bg_pid="$(cat "$bg_pid_file")"
  if ! kill -0 "$bg_pid" 2>/dev/null; then
    fail 'backgrounded child exited before flock check'
  fi
  if ! flock -n "$lock_file" true; then
    kill "$bg_pid" 2>/dev/null || true
    fail 'backgrounded child spawned during cargo check inherited FD 9 and held the lock after queue-pr.sh exited'
  fi
  kill "$bg_pid" 2>/dev/null || true
fi
# Shallow canonical checkouts (.git/shallow present) must still check out the
# merge-tree commit created in $root without "fatal: unable to read tree", both
# on a fresh cache entry and when self-healing a pre-existing cache dir lacking
# objects/info/alternates.
shallow_repo="$work/merge-repo-shallow"
git clone -q --depth=2 "file://$merge_origin" "$shallow_repo"
git -C "$shallow_repo" config user.name 'Test Author'
git -C "$shallow_repo" config user.email 'test@example.invalid'
[[ -f "$shallow_repo/.git/shallow" ]] || fail 'shallow fixture did not create .git/shallow'
: >"$work/cargo.log"
rm -f "$MERGE_TEST_ARGS"
XDG_CACHE_HOME="$work/xdg-shallow" CARGO_TARGET_DIR="$work/target" FAKE_CARGO_LOG="$work/cargo.log" \
  TMPDIR="$work/queue-tmp" PATH="$work/merge-bin:$PATH" \
  bash "$shallow_repo/scripts/dev/queue-pr.sh" 44 'feat: a demo crate' >"$work/queue-shallow.out" 2>&1 ||
  fail "queue-pr.sh failed from a shallow checkout: $(cat "$work/queue-shallow.out")"
grep -qF '#44 is queued as "feat: a demo crate (#44)"' "$work/queue-shallow.out" ||
  fail "queue-pr.sh did not queue #44 from a shallow checkout: $(cat "$work/queue-shallow.out")"
grep -qxF 'check --locked --all-targets --all-features -p demo' "$work/cargo.log" ||
  fail "queue-pr.sh from shallow checkout did not check demo: $(cat "$work/cargo.log")"
# Self-heal a pre-existing check_dir missing objects/info/alternates (as left by
# git clone --shared from a shallow checkout).
shallow_key="$(printf '%s' "$(cd "$shallow_repo" && pwd -P)" | sha256sum | cut -c1-16)"
rm -f "$work/xdg-shallow/codewire-queue-pr/$shallow_key/.git/objects/info/alternates"
: >"$work/cargo.log"
rm -f "$MERGE_TEST_ARGS"
XDG_CACHE_HOME="$work/xdg-shallow" CARGO_TARGET_DIR="$work/target" FAKE_CARGO_LOG="$work/cargo.log" \
  TMPDIR="$work/queue-tmp" PATH="$work/merge-bin:$PATH" \
  bash "$shallow_repo/scripts/dev/queue-pr.sh" 44 'feat: a demo crate' >"$work/queue-shallow-heal.out" 2>&1 ||
  fail "queue-pr.sh did not self-heal missing alternates in cached check_dir: $(cat "$work/queue-shallow-heal.out")"
grep -qF '#44 is queued as "feat: a demo crate (#44)"' "$work/queue-shallow-heal.out" ||
  fail "queue-pr.sh did not queue #44 after healing alternates: $(cat "$work/queue-shallow-heal.out")"
# QUEUE_PR_COPY is removed on exit, so a run refuses one that isn't its own
# copy, a queue-pr.* directory directly under the temporary directory, and
# leaves it alone.
mkdir "$work/precious"
printf 'keep\n' >"$work/precious/file"
mv "$MERGE_TEST_ARGS" "$work/merge.args.before"
TMPDIR="$work/queue-tmp" PATH="$work/merge-bin:$PATH" QUEUE_PR_CALLER="$merge_repo" QUEUE_PR_COPY="$work/precious" \
  bash "$merge_repo/scripts/dev/queue-pr.sh" 42 'fix: safe title' >"$work/queue-copy.out" 2>&1 &&
  fail 'queue-pr.sh ran with a QUEUE_PR_COPY that is not its own copy'
grep -qF "QUEUE_PR_COPY is not this run's copy" "$work/queue-copy.out" ||
  fail "queue-pr.sh did not say why it refused the copy: $(cat "$work/queue-copy.out")"
[[ -f "$work/precious/file" ]] || fail 'queue-pr.sh removed a QUEUE_PR_COPY that was not its own copy'
[[ ! -e "$MERGE_TEST_ARGS" ]] || fail 'a run with a foreign QUEUE_PR_COPY reached the forge'
# The copy is checked and removed by one path with symlinks resolved: through
# a link, "link/.." names the temporary directory to the check but the link's
# parent to rm, which would remove another queue-pr.* directory.
mkdir -p "$work/elsewhere/inner" "$work/elsewhere/queue-pr.copy" "$work/queue-tmp/queue-pr.copy"
printf 'keep\n' >"$work/elsewhere/queue-pr.copy/file"
ln -s "$work/elsewhere/inner" "$work/queue-tmp/link"
git -C "$merge_repo" archive HEAD scripts | tar -x -C "$work/queue-tmp/queue-pr.copy"
TMPDIR="$work/queue-tmp" PATH="$work/merge-bin:$PATH" QUEUE_PR_CALLER="$merge_repo" \
  QUEUE_PR_COPY="$work/queue-tmp/link/../queue-pr.copy" \
  bash "$work/queue-tmp/queue-pr.copy/scripts/dev/queue-pr.sh" 42 'fix: safe title' >"$work/queue-link.out" 2>&1 ||
  fail "queue-pr.sh refused its own copy named through a link: $(cat "$work/queue-link.out")"
[[ -f "$work/elsewhere/queue-pr.copy/file" ]] || fail 'queue-pr.sh removed a directory its copy path only named through a link'
[[ ! -e "$work/queue-tmp/queue-pr.copy" ]] || fail 'queue-pr.sh left its copy behind'
rm "$work/queue-tmp/link"
mv "$work/merge.args.before" "$MERGE_TEST_ARGS"
# The caller's own copy hands over to main's, whatever the caller's branch
# carries: here main's is a stub that says it ran.
cat >"$merge_repo/scripts/dev/queue-pr.sh" <<'SH'
printf "main's copy ran: %s from %s\n" "$*" "$QUEUE_PR_CALLER"
rm -rf -- "$QUEUE_PR_COPY"
SH
git -C "$merge_repo" commit -q -am "main's queue-pr.sh"
git -C "$merge_repo" push -q origin main
git -C "$merge_repo" checkout -q HEAD~1 -- scripts/dev/queue-pr.sh
queue_pr 42 'fix: safe title' >"$work/queue-main.out" 2>&1 || fail "main's copy of queue-pr.sh did not run: $(cat "$work/queue-main.out")"
grep -qxF "main's copy ran: 42 fix: safe title from $merge_repo" "$work/queue-main.out" ||
  fail "queue-pr.sh did not run main's copy: $(cat "$work/queue-main.out")"
[[ -z "$(git -C "$merge_repo" for-each-ref refs/queue-pr)" ]] || fail 'queue-pr.sh left its refs behind'
rm "$MERGE_TEST_ARGS"
python3 - "$ROOT/.gitea/default_merge_message/SQUASH_TEMPLATE.md" <<'PYTEST'
import sys
from pathlib import Path
from string import Template
rendered=Template(Path(sys.argv[1]).read_text()).substitute(
    PullRequestTitle='fix: safe title', PullRequestIndex='42')
assert rendered == 'fix: safe title (#42)\n\nReviewed-on: #42\n', rendered
PYTEST
printf '[test-check-mirror-content] explicit merge metadata, the queue path and template: 15 cases passed\n'

printf '[test-check-mirror-content] mirror content gate contract passed\n'
