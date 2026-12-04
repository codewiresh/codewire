#!/usr/bin/env bash
# Pre-release readiness gate (#6990): verify a candidate main commit is ready
# before dispatching cw-release-dry-run.yaml or cutting a v* release tag.
#
# Checks (fail-closed):
#   1. Candidate is a 40-char SHA on main.
#   2. Workspace image pin is fresh and multi-platform (workspace-image-pin.py --release).
#   3. (Full mode, skipped under --dry-run-precheck):
#      - Published support pair (base + workspace, amd64 + arm64) exists
#        (verify-release-support-pair.sh; requires ghcr.io:443 egress, unavailable
#        on untrusted-light CI runners).
#   4. (Full mode, skipped under --dry-run-precheck or --skip-dev-receipt):
#      - Exact-commit non-superseded main ci.yaml push run passed Required verification.
#      - Exact-commit codewire/deploy promote-dev.yaml passed with pod-continuity held
#        and no failed/cancelled run of this source logged pod-continuity replaced.
#   5. (Full mode, skipped under --dry-run-precheck; when --infra-dir is given or
#      sibling ../infra exists unless --no-infra):
#      - Every migration in the candidate commit is pinned with exact SHA-384 in
#        the infra checkout's scripts/sql/codewire-dev-credential-database-preflight.sql.
#
# Usage:
#   check-release-readiness.sh --commit <40-hex-SHA>
#       [--dry-run-precheck] [--skip-dev-receipt]
#       [--infra-dir <DIR> | --no-infra] [--remote <REMOTE>]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT

usage() {
  cat <<'EOF'
usage: check-release-readiness.sh --commit <40-hex-SHA> [options]

Options:
  --commit SHA         Full 40-char commit SHA on main (required)
  --dry-run-precheck   Run only offline/local checks (main ancestor, workspace pin)
  --skip-dev-receipt   Skip Forgejo API main-CI and Dev promote-dev receipt checks
  --infra-dir DIR      Check candidate migrations against DIR/scripts/sql/codewire-dev-credential-database-preflight.sql
  --no-infra           Skip infra migration SHA-384 pin check even if ../infra exists
  --remote REMOTE      Git remote for main check and default Forgejo host (default: origin)
EOF
}

fail() {
  printf 'release-readiness: FAIL: %s\n' "$*" >&2
  exit 1
}

ok() {
  printf 'release-readiness: OK: %s\n' "$*"
}

commit=''
dry_run_precheck=false
skip_dev_receipt=false
infra_dir=''
no_infra=false
remote='origin'

while [[ $# -gt 0 ]]; do
  case "$1" in
    --commit)
      [[ $# -ge 2 ]] || fail '--commit requires a 40-char SHA'
      commit="$2"
      shift 2
      ;;
    --dry-run-precheck)
      dry_run_precheck=true
      shift
      ;;
    --skip-dev-receipt)
      skip_dev_receipt=true
      shift
      ;;
    --infra-dir)
      [[ $# -ge 2 ]] || fail '--infra-dir requires a directory path'
      infra_dir="$2"
      shift 2
      ;;
    --no-infra)
      no_infra=true
      shift
      ;;
    --remote)
      [[ $# -ge 2 ]] || fail '--remote requires a remote name'
      remote="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac
done

[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail 'commit must be a 40-character lowercase hex SHA'
if [[ "$no_infra" = true && -n "$infra_dir" ]]; then
  fail '--infra-dir and --no-infra are mutually exclusive'
fi

git -C "$ROOT" cat-file -e "${commit}^{commit}" 2>/dev/null \
  || fail "commit $commit is not present in this repository"

# 1. Commit must be on main (HEAD when running on refs/heads/main in CI, else remote/main).
main_ref=''
if [[ "${GITHUB_REF:-}" == 'refs/heads/main' ]] && git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
  main_ref='HEAD'
elif git -C "$ROOT" rev-parse --verify --quiet "refs/remotes/${remote}/main^{commit}" >/dev/null; then
  main_ref="refs/remotes/${remote}/main"
elif git -C "$ROOT" rev-parse --verify --quiet "refs/heads/main^{commit}" >/dev/null; then
  main_ref='refs/heads/main'
else
  fail "cannot resolve main ref for remote '$remote'"
fi
git -C "$ROOT" merge-base --is-ancestor "$commit" "$main_ref" \
  || fail "commit $commit is not an ancestor of $main_ref"
ok "commit ${commit:0:12} is on $main_ref"

# 2. Fresh multi-platform workspace image pin.
workspace_pin_tool="${CHECK_RELEASE_WORKSPACE_PIN_TOOL:-$ROOT/scripts/ci/images/workspace-image-pin.py}"
python3 "$workspace_pin_tool" --root "$ROOT" check --commit "$commit" --release \
  || fail "workspace image pin is stale or single-arch at $commit; land the proposed workspace pin first"
ok "workspace image pin fresh and multi-platform at ${commit:0:12}"

# --dry-run-precheck runs on untrusted-light runners without ghcr.io egress,
# so stop here before registry and Forgejo API checks.
if [[ "$dry_run_precheck" = true ]]; then
  printf 'release-readiness: PASS (dry-run precheck) for %s\n' "$commit"
  exit 0
fi

# 3. Published multi-platform support pair (base + workspace).
support_pair_tool="${CHECK_RELEASE_SUPPORT_PAIR_TOOL:-$ROOT/scripts/ci/release/verify-release-support-pair.sh}"
bash "$support_pair_tool" "$commit" \
  || fail "support pair (base + workspace, amd64 + arm64) is missing for $commit; dispatch support-images.yaml -I source_sha=$commit"
ok "published support pair verified for ${commit:0:12}"

# 4. Exact-commit main CI + Dev acceptance receipt (promote-dev + pod-continuity held).
if [[ "$skip_dev_receipt" = false ]]; then
  token="${GITEA_TOKEN:-${FORGEJO_TOKEN:-}}"
  unset GITEA_TOKEN FORGEJO_TOKEN
  [[ -n "$token" ]] || fail 'GITEA_TOKEN (or FORGEJO_TOKEN) is required for main CI and Dev acceptance verification (or pass --skip-dev-receipt)'

  server_url="${GITHUB_SERVER_URL:-}"
  if [[ -z "$server_url" ]]; then
    remote_url="$(git -C "$ROOT" remote get-url "$remote" 2>/dev/null || true)"
    if [[ "$remote_url" =~ ^(ssh://)?git@([A-Za-z0-9.-]+)(:[0-9]+)?[:/] ]]; then
      server_url="https://${BASH_REMATCH[2]}"
    elif [[ "$remote_url" =~ ^(https://[A-Za-z0-9.-]+(:[0-9]+)?)/ ]]; then
      server_url="${BASH_REMATCH[1]}"
    fi
  fi
  server_url="${server_url%/}"
  [[ "$server_url" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] \
    || fail "cannot determine Forgejo server URL (set GITHUB_SERVER_URL)"

  tmp="$(mktemp -d)"
  trap 'rm -rf -- "$tmp"' EXIT

  api_get() {
    local repo="$1" path="$2" out="$3" status
    status="$(printf 'header = "Authorization: token %s"\n' "$token" |
      curl --disable --config - --silent --show-error \
      --connect-timeout 15 --max-time 60 \
      --output "$out" --write-out '%{http_code}' \
      "${server_url}/api/v1/repos/${repo}${path}" 2>/dev/null)" || return 1
    [[ "$status" == 200 ]]
  }

  source_repo="${CHECK_RELEASE_SOURCE_REPO:-codewire/codewire}"
  deploy_repo="${CHECK_RELEASE_DEPLOY_REPO:-codewire/deploy}"

  # 4a. Non-superseded main ci.yaml push run for exact commit.
  api_get "$source_repo" "/actions/runs?head_sha=${commit}&workflow_id=ci.yaml&page=1&limit=50" "$tmp/ci-runs.json" \
    || fail "failed to list main ci.yaml runs for $commit"
  ci_run_id="$(jq -r --arg head "$commit" '
      [.workflow_runs[]
        | select(.commit_sha == $head and .workflow_id == "ci.yaml"
            and .event == "push" and .prettyref == "main" and .status == "success")
        | .id] | sort | reverse | .[0] // empty
    ' "$tmp/ci-runs.json")"
  [[ "$ci_run_id" =~ ^[1-9][0-9]*$ ]] \
    || fail "no green main push ci.yaml run found for $commit"
  api_get "$source_repo" "/actions/runs/${ci_run_id}/jobs" "$tmp/ci-jobs.json" \
    || fail "failed to read jobs for ci.yaml run $ci_run_id"
  jq -e '[.[] | select(.name == "Required verification")] | length == 1 and .[0].status == "success"' \
    "$tmp/ci-jobs.json" >/dev/null \
    || fail "ci.yaml run $ci_run_id did not pass Required verification"
  read -r sel_job sel_attempt < <(jq -r '
      [.[] | select(.name == "Verification selection")] | select(length == 1) | .[0] | "\(.id) \(.attempt)"
    ' "$tmp/ci-jobs.json") || fail "ci.yaml run $ci_run_id missing Verification selection job"
  api_get "$source_repo" "/actions/jobs/${sel_job}/logs?attempt=${sel_attempt}" "$tmp/sel.log" \
    || fail "failed to read Verification selection log for ci.yaml run $ci_run_id"
  tr -d '\r' <"$tmp/sel.log" >"$tmp/sel.clean.log"
  if grep -Eq "^[0-9T:.-]+Z (superseded by [0-9a-f]{40}: main's queued run verifies|superseded main commit: no capability group is dispatched)" "$tmp/sel.clean.log"; then
    fail "ci.yaml run $ci_run_id for $commit was superseded; pick a commit main CI actually verified"
  fi
  ok "exact-commit main ci.yaml run $ci_run_id verified and not superseded"

  # 4b. Exact-commit promote-dev.yaml success with pod-continuity held.
  api_get "$deploy_repo" "/actions/runs?workflow_id=promote-dev.yaml&status=success&page=1&limit=50" "$tmp/dev-runs.json" \
    || fail "failed to list promote-dev.yaml runs in $deploy_repo"
  checkout_re="^[0-9T:.-]+Z Checked out exact Codewire source ${commit}\$"
  continuity_re='^[0-9T:.-]+Z \[dev-acceptance\] pod-continuity '
  dev_run_id=''
  while read -r cand; do
    [[ "$cand" =~ ^[1-9][0-9]*$ ]] || continue
    api_get "$deploy_repo" "/actions/runs/${cand}/jobs" "$tmp/dev-jobs-${cand}.json" || continue
    jq -e 'all(.[]; .status == "success")' "$tmp/dev-jobs-${cand}.json" >/dev/null || continue
    read -r c_job c_att < <(jq -r '[.[] | select(.name == "Commit one complete dev release")] | select(length == 1) | .[0] | "\(.id) \(.attempt)"' "$tmp/dev-jobs-${cand}.json" 2>/dev/null) || continue
    read -r a_job a_att < <(jq -r '[.[] | select(.name == "Run exact-source Dev acceptance smokes")] | select(length == 1) | .[0] | "\(.id) \(.attempt)"' "$tmp/dev-jobs-${cand}.json" 2>/dev/null) || continue
    api_get "$deploy_repo" "/actions/jobs/${c_job}/logs?attempt=${c_att}" "$tmp/dev-c-${cand}.log" || continue
    tr -d '\r' <"$tmp/dev-c-${cand}.log" >"$tmp/dev-c-${cand}.clean"
    grep -Eq "$checkout_re" "$tmp/dev-c-${cand}.clean" || continue
    api_get "$deploy_repo" "/actions/jobs/${a_job}/logs?attempt=${a_att}" "$tmp/dev-a-${cand}.log" || continue
    tr -d '\r' <"$tmp/dev-a-${cand}.log" >"$tmp/dev-a-${cand}.clean"
    grep -Eq "$checkout_re" "$tmp/dev-a-${cand}.clean" || continue
    grep -Eq "${continuity_re}held\$" "$tmp/dev-a-${cand}.clean" \
      || fail "promote-dev run $cand for $commit did not log pod-continuity held"
    dev_run_id="$cand"
    break
  done < <(jq -r '[.workflow_runs[] | select(.workflow_id == "promote-dev.yaml" and .prettyref == "main" and .status == "success") | .id] | sort | reverse | .[]' "$tmp/dev-runs.json")
  [[ -n "$dev_run_id" ]] \
    || fail "no green exact-source promote-dev.yaml run with pod-continuity held found for $commit"
  ok "Dev promote-dev run $dev_run_id accepted exact commit ${commit:0:12} (pod-continuity held)"
fi

# 5. Infra credential-database migration SHA-384 pins.
if [[ "$no_infra" = false ]]; then
  if [[ -z "$infra_dir" ]]; then
    for candidate_dir in "$ROOT/../infra" "$ROOT/../../infra"; do
      if [[ -f "$candidate_dir/scripts/sql/codewire-dev-credential-database-preflight.sql" ]]; then
        infra_dir="$candidate_dir"
        break
      fi
    done
  fi
  if [[ -n "$infra_dir" ]]; then
    preflight_sql="$infra_dir/scripts/sql/codewire-dev-credential-database-preflight.sql"
    [[ -f "$preflight_sql" ]] || fail "infra preflight SQL not found at $preflight_sql"
    python3 - "$ROOT" "$commit" "$preflight_sql" <<'PY' \
      || fail "infra migration SHA-384 pins are behind candidate $commit; run scripts/codewire-sync-migration-pins in the infra repository"
import hashlib
import re
import subprocess
import sys
from pathlib import Path

root, commit, sql_path = sys.argv[1], sys.argv[2], Path(sys.argv[3])
sql_text = sql_path.read_text(encoding="utf-8")
pinned = {
    int(ver): digest
    for ver, digest in re.findall(r"\(\s*(\d+)\s*,\s*'([0-9a-f]{96})'\s*\)", sql_text)
}
names = [
    name
    for name in subprocess.check_output(
        ["git", "-C", root, "ls-tree", "--name-only", f"{commit}:crates/codewire-server-core/migrations"],
        text=True,
    ).splitlines()
    if name.endswith(".sql")
]
if not names:
    sys.exit("no migration SQL files found at candidate commit")
missing = []
mismatched = []
for name in sorted(names):
    version = int(name.split("_", 1)[0])
    raw = subprocess.check_output(
        ["git", "-C", root, "show", f"{commit}:crates/codewire-server-core/migrations/{name}"],
    )
    actual = hashlib.sha384(raw).hexdigest()
    expected = pinned.get(version)
    if expected is None:
        missing.append(f"{version:04d} ({name}: {actual})")
    elif expected != actual:
        mismatched.append(f"{version:04d} ({name}: expected {expected[:12]}, got {actual[:12]})")
if missing or mismatched:
    if missing:
        print("unpinned migrations in infra:", ", ".join(missing), file=sys.stderr)
    if mismatched:
        print("mismatched migration SHA-384 in infra:", ", ".join(mismatched), file=sys.stderr)
    sys.exit(1)
print(f"verified {len(names)} migration SHA-384 pins against {sql_path}")
PY
    ok "all candidate migrations pinned in $preflight_sql"
  fi
fi

printf 'release-readiness: PASS for %s\n' "$commit"
