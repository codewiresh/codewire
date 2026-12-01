#!/usr/bin/env bash
# Self-contained unit test for scripts/dev/merge-pr.sh required-status guards.
# Verifies that merge-pr.sh requires both CI / Required verification and
# Supply-chain scan to be exactly Success on the exact PR head SHA, and refuses
# skipped, pending, failed, missing, or stale-head statuses before calling merge.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT

fail() {
  printf '[test-merge-pr] ERROR: %s\n' "$*" >&2
  exit 1
}

mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/merge-pr.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
  GIT_AUTHOR_NAME='Test Author' GIT_AUTHOR_EMAIL='test@example.invalid' \
  GIT_COMMITTER_NAME='Test Author' GIT_COMMITTER_EMAIL='test@example.invalid'

origin="$work/origin.git"
repo="$work/repo"
git init -q --bare -b main "$origin"
git init -q -b main "$repo"
mkdir -p "$repo/scripts/dev"
cp "$ROOT/scripts/dev/merge-pr.sh" "$repo/scripts/dev/"
printf 'base\n' >"$repo/README"
git -C "$repo" add -A
git -C "$repo" commit -q -m base
git -C "$repo" remote add origin "$origin"
git -C "$repo" push -q origin main

git -C "$repo" checkout -q -b pr-branch
printf 'change\n' >>"$repo/README"
git -C "$repo" commit -q -am 'pr change'
git -C "$repo" push -q origin HEAD:refs/pull/42/head
git -C "$repo" checkout -q main

mkdir -p "$work/bin"
export FAKE_DIR="$work/fake"
mkdir -p "$FAKE_DIR"
cat >"$work/bin/fj" <<'FJ'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$FAKE_DIR/calls"
case "$*" in
  'pr -R origin status '*)
    if [[ -n "${FAKE_ADVANCE_HEAD:-}" ]]; then
      git -C "$FAKE_ADVANCE_HEAD" checkout -q pr-branch
      git -C "$FAKE_ADVANCE_HEAD" commit -q --allow-empty -m 'head moved'
      git -C "$FAKE_ADVANCE_HEAD" push -q origin HEAD:refs/pull/42/head
      git -C "$FAKE_ADVANCE_HEAD" checkout -q main
    fi
    if [[ "${FAKE_STATUS_RC:-0}" != 0 ]]; then
      printf 'status lookup failed\n' >&2
      exit "${FAKE_STATUS_RC}"
    fi
    cat "$FAKE_DIR/status"
    ;;
  'pr -R origin merge '*)
    printf '%s\n' "$*" >>"$FAKE_DIR/merges"
    ;;
  *)
    printf 'unexpected fj call: %s\n' "$*" >&2
    exit 1
    ;;
esac
FJ
chmod 0755 "$work/bin/fj"

iso() { printf '\xe2\x81\xa8%s\xe2\x81\xa9' "$1"; }
dash=$'\xe2\x80\x94'

write_status() {
  local ci_state="$1" scan_state="$2"
  {
    printf '%s %s %s\n' "$(iso Open)" "$dash" "$(iso 'Can be merged')"
    if [[ -n "$ci_state" ]]; then
      printf -- "- %s %s %s\n" "$(iso "$ci_state")" "$dash" "$(iso 'CI / Required verification (pull_request)')"
    fi
    if [[ -n "$scan_state" ]]; then
      printf -- "- %s %s %s\n" "$(iso "$scan_state")" "$dash" "$(iso 'Supply-chain scan / Supply-chain scan (pull_request_target)')"
    fi
  } >"$FAKE_DIR/status"
}

run_merge() {
  rm -f "$FAKE_DIR/calls" "$FAKE_DIR/merges"
  PATH="$work/bin:$PATH" bash "$repo/scripts/dev/merge-pr.sh" 42 'fix: valid commit title' >"$work/out" 2>&1
}

# 1. Both required contexts Success -> allowed to merge.
write_status Success Success
run_merge || fail "merge-pr.sh refused a green PR: $(cat "$work/out")"
[[ -f "$FAKE_DIR/merges" ]] || fail 'merge-pr.sh did not call fj pr merge for a green PR'

# 2. CI / Required verification is Skipped (the #5010 close-event bug) -> refused.
for bad_ci in Skipped Pending Failure Error Warning ''; do
  write_status "$bad_ci" Success
  if run_merge; then
    fail "merge-pr.sh accepted CI / Required verification='${bad_ci:-missing}'"
  fi
  [[ ! -f "$FAKE_DIR/merges" ]] || fail "merge-pr.sh called merge with CI / Required verification='${bad_ci:-missing}'"
  grep -qF 'CI / Required verification (pull_request)' "$work/out" ||
    fail "merge-pr.sh refusal did not name CI / Required verification for '${bad_ci:-missing}': $(cat "$work/out")"
done

# 3. Supply-chain scan is Skipped, Pending, Failure, or missing -> refused.
for bad_scan in Skipped Pending Failure ''; do
  write_status Success "$bad_scan"
  if run_merge; then
    fail "merge-pr.sh accepted Supply-chain scan='${bad_scan:-missing}'"
  fi
  [[ ! -f "$FAKE_DIR/merges" ]] || fail "merge-pr.sh called merge with Supply-chain scan='${bad_scan:-missing}'"
  grep -qF 'Supply-chain scan / Supply-chain scan (pull_request_target)' "$work/out" ||
    fail "merge-pr.sh refusal did not name Supply-chain scan for '${bad_scan:-missing}': $(cat "$work/out")"
done

# 4. Status lookup failure -> refused without merging.
write_status Success Success
if FAKE_STATUS_RC=1 run_merge; then
  fail 'merge-pr.sh proceeded when fj pr status failed'
fi
[[ ! -f "$FAKE_DIR/merges" ]] || fail 'merge-pr.sh called merge after fj pr status failed'

# 5. PR head SHA moves while statuses are being read -> refused without merging.
write_status Success Success
if FAKE_ADVANCE_HEAD="$repo" run_merge; then
  fail 'merge-pr.sh proceeded after PR head moved while reading statuses'
fi
[[ ! -f "$FAKE_DIR/merges" ]] || fail 'merge-pr.sh called merge after PR head moved'
grep -qF 'head moved' "$work/out" ||
  fail "merge-pr.sh refusal did not report moved head: $(cat "$work/out")"

printf '[test-merge-pr] ok\n'
