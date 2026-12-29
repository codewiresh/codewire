#!/usr/bin/env bash
# Pre-release readiness gate (#6990): verify a candidate main commit is ready
# before dispatching cw-release-dry-run.yaml or cutting a v* release tag.
#
# Checks (fail-closed):
#   1. Candidate is a 40-char SHA on main.
#   2. Workspace image pin is fresh and multi-platform (workspace-image-pin.py --release).
#   2b. Atomic verified runtime bundle or fresh runtime image pins (#8904):
#       - When a valid schemaVersion 2 Dev release record for the exact
#         candidate commit is present (--dev-release-record, --deploy-dir, or
#         fetched from codewire/deploy in step 4), release cuts do not block on
#         stale cw-metal-worker / pod-runtime bot pin PRs in codewire/codewire
#         (digest files in codewire/codewire remain for self-host/local defaults).
#       - Under --dry-run-precheck on commits that publish release-manifest:<sha>
#         (scripts/ci/images/publish-release-manifest.py present), stale
#         cw-metal-worker / pod-runtime git pins warn instead of blocking dry-run
#         builders; full readiness verifies the Dev release record fail-closed.
#       - Otherwise fails closed on stale cw-metal-worker / pod-runtime pins
#         (check-runtime-image-pins.py; bypassable only via --allow-stale-runtime-pins).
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
#   6. (Full mode, skipped under --dry-run-precheck or --skip-canary-health;
#      active when --prom-url / CHECK_RELEASE_PROMETHEUS_URL is set or
#      <infra-dir>/scripts/kube-access exists):
#      - Production & Dev reliability canary / warm-pool health alerts are clear,
#        both Production and Dev canary ticks are fresh (<=180s), Production
#        recorded 0 non-ok canary checks in the last 6h, and Dev recorded 0
#        non-ok canary checks in the last 2h rollout window (unless
#        --allow-recent-canary-failure / --allow-recent-dev-canary-failure is
#        passed when shipping the fix for that incident).
#
#   8. (Full mode, skipped under --dry-run-precheck or --skip-dev-sweep-receipt):
#      - Recorded passing Dev 19-suite benchmark sweep receipt for
#        the exact candidate SHA (--dev-sweep-receipt PATH or
#        CHECK_RELEASE_DEV_SWEEP_RECEIPT; verified fail-closed by
#        scripts/ci/receipts/verify-dev-benchmark-sweep-receipt.py).
#
# Usage:
#   check-release-readiness.sh --commit <40-hex-SHA>
#       [--dry-run-precheck] [--skip-dev-receipt]
#       [--dev-sweep-receipt <PATH> | --skip-dev-sweep-receipt]
#       [--infra-dir <DIR> | --no-infra] [--remote <REMOTE>]
#       [--prom-url <URL>] [--skip-canary-health] [--allow-recent-canary-failure]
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
  --prom-url URL       Query Prometheus directly at URL for reliability canary health
  --skip-canary-health Skip the Production/Dev reliability canary health gate
  --allow-recent-canary-failure
                       Allow recent non-ok Production/Dev canary checks when shipping the fix
  --allow-recent-dev-canary-failure
                       Allow recent non-ok Dev canary checks while enforcing Production health
  --allow-stale-runtime-pins
                       Warn instead of failing when cw-metal-worker or pod-runtime pins lag source inputs
  --dev-release-record PATH
                       Path to Dev environments/dev/release.json to verify the
                       atomic schemaVersion 2 runtime bundle (env: CHECK_RELEASE_DEV_RELEASE_RECORD)
  --deploy-dir DIR     Check Dev environments/dev/release.json in a local codewire/deploy checkout
  --dev-soak-summary PATH
                       Require a passing ComputeSDK-parity Dev rollout-soak summary JSON
  --run-dev-soak       Run live ComputeSDK-parity Dev soak + concurrent burst gate via with-dev-smoke-auth.sh
  --dev-soak-duration SEC
                       Soak duration in seconds when --run-dev-soak is passed (default: 30)
  --dev-soak-burst N   Concurrent burst width when --run-dev-soak is passed (default: 3)
  --dev-soak-p99-budget SEC
                       p99 create latency budget in seconds when --run-dev-soak is passed (default: 10.0)
  --dev-sweep-receipt PATH
                       Path to passing Dev 19-suite benchmark sweep receipt JSON
                       for the exact candidate SHA (required in full mode unless
                       --skip-dev-sweep-receipt is passed; env: CHECK_RELEASE_DEV_SWEEP_RECEIPT)
  --skip-dev-sweep-receipt
                       Skip the Dev 19-suite benchmark sweep receipt gate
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
prom_url="${CHECK_RELEASE_PROMETHEUS_URL:-}"
skip_canary_health=false
allow_recent_canary_failure=false
allow_recent_dev_canary_failure=false
allow_stale_runtime_pins=false
dev_release_record="${CHECK_RELEASE_DEV_RELEASE_RECORD:-}"
deploy_dir=''
dev_soak_summary=''
run_dev_soak=false
dev_soak_duration='30'
dev_soak_burst='3'
dev_soak_p99_budget='10.0'
dev_sweep_receipt="${CHECK_RELEASE_DEV_SWEEP_RECEIPT:-}"
skip_dev_sweep_receipt=false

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
    --prom-url)
      [[ $# -ge 2 ]] || fail '--prom-url requires a URL'
      prom_url="$2"
      shift 2
      ;;
    --skip-canary-health)
      skip_canary_health=true
      shift
      ;;
    --allow-recent-canary-failure)
      allow_recent_canary_failure=true
      shift
      ;;
    --allow-recent-dev-canary-failure)
      allow_recent_dev_canary_failure=true
      shift
      ;;
    --allow-stale-runtime-pins)
      allow_stale_runtime_pins=true
      shift
      ;;
    --dev-release-record)
      [[ $# -ge 2 ]] || fail '--dev-release-record requires a file path'
      dev_release_record="$2"
      shift 2
      ;;
    --deploy-dir)
      [[ $# -ge 2 ]] || fail '--deploy-dir requires a directory path'
      deploy_dir="$2"
      shift 2
      ;;
    --dev-soak-summary)
      [[ $# -ge 2 ]] || fail '--dev-soak-summary requires a file path'
      dev_soak_summary="$2"
      shift 2
      ;;
    --run-dev-soak)
      run_dev_soak=true
      shift
      ;;
    --dev-soak-duration)
      [[ $# -ge 2 ]] || fail '--dev-soak-duration requires a numeric value'
      dev_soak_duration="$2"
      shift 2
      ;;
    --dev-soak-burst)
      [[ $# -ge 2 ]] || fail '--dev-soak-burst requires an integer'
      dev_soak_burst="$2"
      shift 2
      ;;
    --dev-soak-p99-budget)
      [[ $# -ge 2 ]] || fail '--dev-soak-p99-budget requires a numeric value'
      dev_soak_p99_budget="$2"
      shift 2
      ;;
    --dev-sweep-receipt)
      [[ $# -ge 2 ]] || fail '--dev-sweep-receipt requires a file path'
      dev_sweep_receipt="$2"
      shift 2
      ;;
    --skip-dev-sweep-receipt)
      skip_dev_sweep_receipt=true
      shift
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

# 2b. Atomic verified runtime bundle helper (#8904).
commit_tree="$(git -C "$ROOT" rev-parse "${commit}^{tree}" 2>/dev/null)" \
  || fail "cannot resolve tree SHA for $commit"
atomic_bundle_tool="${CHECK_RELEASE_ATOMIC_BUNDLE_TOOL:-$ROOT/scripts/ci/release/verify-dev-atomic-bundle.py}"
atomic_bundle_verified=false
atomic_bundle_detail=''

verify_atomic_bundle_file() {
  local record_path="$1"
  [[ -f "$record_path" ]] || return 1
  local out=''
  if out="$(python3 -B "$atomic_bundle_tool" \
    --commit "$commit" \
    --source-tree "$commit_tree" \
    --release-record "$record_path" 2>&1)"; then
    atomic_bundle_verified=true
    atomic_bundle_detail="${out#dev-atomic-bundle: OK: }"
    return 0
  fi
  return 1
}

if [[ -n "$dev_release_record" ]]; then
  verify_atomic_bundle_file "$dev_release_record" || true
elif [[ -n "$deploy_dir" ]]; then
  verify_atomic_bundle_file "$deploy_dir/environments/dev/release.json" || true
fi

check_runtime_pins_fallback() {
  local allow_stale="$1"
  local runtime_pins_tool="${CHECK_RELEASE_RUNTIME_PINS_TOOL:-$ROOT/scripts/ci/release/check-runtime-image-pins.py}"
  local -a runtime_pins_args=(--root "$ROOT" --commit "$commit")
  if [[ "$allow_stale" = true ]]; then
    runtime_pins_args+=(--allow-stale)
  fi
  if ! python3 "$runtime_pins_tool" "${runtime_pins_args[@]}"; then
    fail "cw-metal-worker or pod-runtime image pin is stale at $commit (runtime-pin-stale); land the pending pin PRs, promote a verified schemaVersion 2 Dev release record, or pass --allow-stale-runtime-pins"
  fi
  if [[ "$allow_stale" = true ]]; then
    ok "runtime image pins checked at ${commit:0:12} (stale check deferred)"
  else
    ok "cw-metal-worker and pod-runtime image pins fresh at ${commit:0:12}"
  fi
}

# --dry-run-precheck runs on untrusted-light runners without ghcr.io egress,
# so stop here before registry and Forgejo API checks.
if [[ "$dry_run_precheck" = true ]]; then
  if [[ "$atomic_bundle_verified" = true ]]; then
    ok "atomic verified runtime bundle present in Dev release record ($atomic_bundle_detail)"
  elif [[ "$allow_stale_runtime_pins" = true ]]; then
    check_runtime_pins_fallback true
  elif git -C "$ROOT" cat-file -e "${commit}:scripts/ci/images/publish-release-manifest.py" 2>/dev/null; then
    # Commits on the atomic OCI release-manifest path pin runtime images via
    # release-manifest:<source_sha> in Dev/Prod; keep self-host pin files
    # syntactically valid here and verify the Dev release record in full mode.
    check_runtime_pins_fallback true
  else
    check_runtime_pins_fallback false
  fi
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

  # 4b. Exact-commit promote-dev.yaml success with pod-continuity held (#6095).
  # Applies the same fail-closed Pod-continuity rules as verify-release-tag-receipt.sh
  # and codewire/deploy's dev_acceptance.py:
  #   - accepted run's created time parses and is >= source commit time;
  #   - accepted run (all attempts) and every failed/cancelled run of this source
  #     created since the source commit (all attempts) logged no `replaced`;
  #   - a full page of 50 failed/cancelled runs must reach before source commit time;
  #   - accepted run's acceptance job logged exactly one continuity line: `held`.
  readonly dev_runs_page_size=50
  readonly jq_epoch='
    def epoch:
      capture("^(?<at>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})([.][0-9]+)?(?<zone>Z|[+-][0-9]{2}:[0-9]{2})$")
      | try (
          (.at + "Z" | fromdateiso8601)
          - (if .zone == "Z" then 0
             else (.zone[0:1] + "1" | tonumber)
               * ((.zone[1:3] | tonumber) * 3600 + (.zone[4:6] | tonumber) * 60)
             end)
        ) catch null;
  '
  source_time="$(git -C "$ROOT" show -s --format=%ct "$commit" 2>/dev/null)" \
    || fail "cannot read committer timestamp for $commit"
  [[ "$source_time" =~ ^[0-9]+$ ]] \
    || fail "invalid committer timestamp for $commit"

  api_get "$deploy_repo" "/actions/runs?workflow_id=promote-dev.yaml&status=success&page=1&limit=${dev_runs_page_size}" "$tmp/dev-runs.json" \
    || fail "failed to list promote-dev.yaml runs in $deploy_repo"
  jq -e '.workflow_runs | type == "array"' "$tmp/dev-runs.json" >/dev/null 2>&1 \
    || fail "malformed promote-dev.yaml run list from $deploy_repo"
  checkout_re="^[0-9T:.-]+Z Checked out exact Codewire source ${commit}\$"
  continuity_re='^[0-9T:.-]+Z \[dev-acceptance\] pod-continuity '
  dev_run_id=''
  dev_acceptance_job=''
  dev_acceptance_attempt=''
  dev_acceptance_log=''
  while read -r cand; do
    [[ "$cand" =~ ^[1-9][0-9]*$ ]] || continue
    api_get "$deploy_repo" "/actions/runs/${cand}/jobs" "$tmp/dev-jobs-${cand}.json" || continue
    jq -e 'type == "array" and length > 0 and all(.[]; .status == "success")' "$tmp/dev-jobs-${cand}.json" >/dev/null 2>&1 || continue
    read -r c_job c_att < <(jq -r '[.[] | select(.name == "Commit one complete dev release")] | select(length == 1) | .[0] | "\(.id) \(.attempt)"' "$tmp/dev-jobs-${cand}.json" 2>/dev/null) || continue
    read -r a_job a_att < <(jq -r '[.[] | select(.name == "Run exact-source Dev acceptance smokes")] | select(length == 1) | .[0] | "\(.id) \(.attempt)"' "$tmp/dev-jobs-${cand}.json" 2>/dev/null) || continue
    [[ "$c_job" =~ ^[1-9][0-9]*$ && "$c_att" =~ ^[1-9][0-9]*$ && "$a_job" =~ ^[1-9][0-9]*$ && "$a_att" =~ ^[1-9][0-9]*$ ]] || continue
    api_get "$deploy_repo" "/actions/jobs/${c_job}/logs?attempt=${c_att}" "$tmp/dev-c-${cand}.log" || continue
    tr -d '\r' <"$tmp/dev-c-${cand}.log" >"$tmp/dev-c-${cand}.clean"
    grep -Eq "$checkout_re" "$tmp/dev-c-${cand}.clean" || continue
    api_get "$deploy_repo" "/actions/jobs/${a_job}/logs?attempt=${a_att}" "$tmp/dev-a-${cand}.log" || continue
    tr -d '\r' <"$tmp/dev-a-${cand}.log" >"$tmp/dev-a-${cand}.clean"
    grep -Eq "$checkout_re" "$tmp/dev-a-${cand}.clean" || continue
    dev_run_id="$cand"
    dev_acceptance_job="$a_job"
    dev_acceptance_attempt="$a_att"
    dev_acceptance_log="$tmp/dev-a-${cand}.clean"
    break
  done < <(jq -r '[.workflow_runs[] | select(.workflow_id == "promote-dev.yaml" and .prettyref == "main" and .status == "success" and (.id | type == "number" and . > 0)) | .id] | sort | reverse | .[]' "$tmp/dev-runs.json")
  [[ -n "$dev_run_id" ]] \
    || fail "no green exact-source promote-dev.yaml run with pod-continuity held found for $commit"

  jq -e --argjson id "$dev_run_id" --argjson since "$source_time" "$jq_epoch"'
      [.workflow_runs[] | select(.id == $id) | .created | strings | epoch][0] as $created
      | $created != null and $created >= $since
    ' "$tmp/dev-runs.json" >/dev/null 2>&1 \
    || fail "promote-dev run $dev_run_id was not created at or after commit $commit (dev-acceptance-before-source)"

  logged_replaced() {
    grep -Eq "${continuity_re}replaced( |\$)" "$1"
  }

  check_acceptance_attempts_not_replaced() {
    local run="$1" job="$2" latest_att="$3" latest_log="$4" att prior_raw prior_clean
    if logged_replaced "$latest_log"; then
      fail "promote-dev run $run for $commit saw a replaced continuity Pod (dev-pod-replaced)"
    fi
    if (( latest_att > 1 )); then
      for (( att = 1; att < latest_att; att++ )); do
        prior_raw="$tmp/dev-a-${run}-att${att}.log"
        prior_clean="$tmp/dev-a-${run}-att${att}.clean"
        api_get "$deploy_repo" "/actions/jobs/${job}/logs?attempt=${att}" "$prior_raw" \
          || fail "failed to read attempt $att acceptance log for promote-dev run $run (dev-acceptance-runs-unavailable)"
        tr -d '\r' <"$prior_raw" >"$prior_clean"
        if logged_replaced "$prior_clean"; then
          fail "promote-dev run $run attempt $att for $commit saw a replaced continuity Pod (dev-pod-replaced)"
        fi
      done
    fi
  }

  check_acceptance_attempts_not_replaced "$dev_run_id" "$dev_acceptance_job" "$dev_acceptance_attempt" "$dev_acceptance_log"

  for other_status in failure cancelled; do
    other_runs="$tmp/dev-runs-${other_status}.json"
    api_get "$deploy_repo" "/actions/runs?workflow_id=promote-dev.yaml&status=${other_status}&page=1&limit=${dev_runs_page_size}" "$other_runs" \
      || fail "failed to list $other_status promote-dev.yaml runs in $deploy_repo (dev-acceptance-runs-unavailable)"
    jq -e '.workflow_runs | type == "array"' "$other_runs" >/dev/null 2>&1 \
      || fail "malformed $other_status promote-dev.yaml run list from $deploy_repo (dev-acceptance-runs-ambiguous)"
    jq -e --argjson page "$dev_runs_page_size" --argjson since "$source_time" "$jq_epoch"'
        (.workflow_runs | length) < $page
        or ([.workflow_runs[] | [.created | strings | epoch][0]] as $created
          | all($created[]; . != null) and ($created | min) < $since)
      ' "$other_runs" >/dev/null 2>&1 \
      || fail "full page of $other_status promote-dev.yaml runs may hide a replaced Pod for $commit (dev-acceptance-runs-truncated)"
    other_candidates="$tmp/dev-candidates-${other_status}.txt"
    jq -r --arg status "$other_status" --argjson since "$source_time" "$jq_epoch"'
        [.workflow_runs[]
          | select(.workflow_id == "promote-dev.yaml" and .status == $status and (.id | type == "number" and . > 0))
          | select(([.created | strings | epoch][0]) as $created
              | $created == null or $created >= $since)
          | .id]
        | sort | reverse | .[]
      ' "$other_runs" >"$other_candidates" 2>/dev/null \
      || fail "failed to select $other_status promote-dev.yaml runs (dev-acceptance-runs-ambiguous)"
    while read -r other; do
      [[ "$other" =~ ^[1-9][0-9]*$ ]] || continue
      api_get "$deploy_repo" "/actions/runs/${other}/jobs" "$tmp/dev-jobs-${other}.json" \
        || fail "failed to read jobs for $other_status promote-dev run $other (dev-acceptance-runs-unavailable)"
      jq -e '
          type == "array"
          and ([.[] | select(.name == "Commit one complete dev release")] | length == 1 and .[0].status == "success")
          and ([.[] | select(.name == "Run exact-source Dev acceptance smokes")]
            | length == 1 and (.[0].status | IN("success", "failure", "cancelled")))
        ' "$tmp/dev-jobs-${other}.json" >/dev/null 2>&1 || continue
      read -r o_c_job o_c_att < <(jq -r '[.[] | select(.name == "Commit one complete dev release")] | .[0] | "\(.id) \(.attempt)"' "$tmp/dev-jobs-${other}.json") \
        || fail "failed to parse commit job for promote-dev run $other (dev-acceptance-runs-unavailable)"
      read -r o_a_job o_a_att < <(jq -r '[.[] | select(.name == "Run exact-source Dev acceptance smokes")] | .[0] | "\(.id) \(.attempt)"' "$tmp/dev-jobs-${other}.json") \
        || fail "failed to parse acceptance job for promote-dev run $other (dev-acceptance-runs-unavailable)"
      [[ "$o_c_job" =~ ^[1-9][0-9]*$ && "$o_c_att" =~ ^[1-9][0-9]*$ && "$o_a_job" =~ ^[1-9][0-9]*$ && "$o_a_att" =~ ^[1-9][0-9]*$ ]] \
        || fail "malformed job metadata for promote-dev run $other (dev-acceptance-runs-unavailable)"
      api_get "$deploy_repo" "/actions/jobs/${o_c_job}/logs?attempt=${o_c_att}" "$tmp/dev-c-${other}.log" \
        || fail "failed to read commit log for promote-dev run $other (dev-acceptance-runs-unavailable)"
      tr -d '\r' <"$tmp/dev-c-${other}.log" >"$tmp/dev-c-${other}.clean"
      grep -Eq "$checkout_re" "$tmp/dev-c-${other}.clean" || continue
      api_get "$deploy_repo" "/actions/jobs/${o_a_job}/logs?attempt=${o_a_att}" "$tmp/dev-a-${other}.log" \
        || fail "failed to read acceptance log for promote-dev run $other (dev-acceptance-runs-unavailable)"
      tr -d '\r' <"$tmp/dev-a-${other}.log" >"$tmp/dev-a-${other}.clean"
      check_acceptance_attempts_not_replaced "$other" "$o_a_job" "$o_a_att" "$tmp/dev-a-${other}.clean"
    done <"$other_candidates"
  done

  continuity_results="$(grep -Ec "$continuity_re" "$dev_acceptance_log")" || true
  if [[ "$continuity_results" != 1 ]] || ! grep -Eq "${continuity_re}held\$" "$dev_acceptance_log"; then
    fail "promote-dev run $dev_run_id for $commit did not log pod-continuity held (dev-pod-continuity-not-observed)"
  fi
  soak_re='^[0-9T:.-]+Z \[dev-acceptance\] rollout-soak '
  soak_results="$(grep -Ec "$soak_re" "$dev_acceptance_log")" || true
  if [[ "$soak_results" -gt 0 ]]; then
    if grep -Eq "${soak_re}fail( |\$)" "$dev_acceptance_log" || ! grep -Eq "${soak_re}pass( |\$)" "$dev_acceptance_log"; then
      fail "promote-dev run $dev_run_id for $commit logged a failed rollout-soak gate (dev-rollout-soak-failed)"
    fi
  fi
  ok "Dev promote-dev run $dev_run_id accepted exact commit ${commit:0:12} (pod-continuity held)"

  # 4c. Check the Dev release record for an atomic schemaVersion 2 runtime bundle (#8904).
  if [[ "$atomic_bundle_verified" = false ]]; then
    dev_deploy_commit="$(sed -nE "s/^[0-9T:.-]+Z \[promote-dev\] (atomically promoted source|source) ${commit} (as|already equals) deploy commit ([0-9a-f]{40})\$/\3/p" "$tmp/dev-c-${dev_run_id}.clean" | tail -n 1)"
    dev_release_ref="${dev_deploy_commit:-main}"
    if api_get "$deploy_repo" "/raw/environments/dev/release.json?ref=${dev_release_ref}" "$tmp/dev-release.json"; then
      verify_atomic_bundle_file "$tmp/dev-release.json" || true
    fi
  fi
fi

# 4d. Runtime image pins: satisfied by the verified atomic v2 Dev release record,
# or fall back fail-closed to check-runtime-image-pins.py for legacy v1 commits.
if [[ "$atomic_bundle_verified" = true ]]; then
  ok "atomic verified runtime bundle present in Dev release record ($atomic_bundle_detail; skipping stale codewire/codewire runtime pin check)"
else
  check_runtime_pins_fallback "$allow_stale_runtime_pins"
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

# 6. Production & Dev reliability canary and warm-pool health gate (#7979).
if [[ "$skip_canary_health" = false ]]; then
  canary_tool="${CHECK_RELEASE_CANARY_HEALTH_TOOL:-$ROOT/scripts/ci/release/check-reliability-canary-health.py}"
  canary_args=(--window 6h --dev-window 2h)
  if [[ "$allow_recent_canary_failure" = true ]]; then
    canary_args+=(--allow-recent-canary-failure)
  fi
  if [[ "$allow_recent_dev_canary_failure" = true ]]; then
    canary_args+=(--allow-recent-dev-canary-failure)
  fi
  if [[ -n "$prom_url" ]]; then
    canary_out="$(python3 "$canary_tool" --prom-url "$prom_url" "${canary_args[@]}" 2>&1)" \
      || fail "$canary_out"
    ok "${canary_out#canary-health: OK: }"
  elif [[ -n "$infra_dir" && -x "$infra_dir/scripts/kube-access" ]]; then
    canary_out="$(python3 "$canary_tool" --infra-dir "$infra_dir" "${canary_args[@]}" 2>&1)" \
      || fail "$canary_out"
    ok "${canary_out#canary-health: OK: }"
  fi
fi

# 7. ComputeSDK-parity Dev rollout-soak + concurrent burst gate (#8068).
soak_tmp=''
if [[ "$run_dev_soak" = true ]]; then
  soak_auth_wrapper="${CHECK_RELEASE_DEV_SOAK_AUTH_WRAPPER:-$ROOT/scripts/runtime/dev/with-dev-smoke-auth.sh}"
  soak_tool="${CHECK_RELEASE_DEV_SOAK_TOOL:-$ROOT/scripts/runtime/dev/computesdk-rollout-soak.py}"
  if [[ -z "$dev_soak_summary" ]]; then
    soak_tmp="$(mktemp -d)"
    dev_soak_summary="$soak_tmp/dev-rollout-soak-summary.json"
  fi
  if ! "$soak_auth_wrapper" -- python3 -B "$soak_tool" \
    --duration-seconds "$dev_soak_duration" \
    --burst-concurrency "$dev_soak_burst" \
    --burst-rounds 1 \
    --p99-create-budget-seconds "$dev_soak_p99_budget" \
    --summary-json "$dev_soak_summary"; then
    [[ -z "$soak_tmp" ]] || rm -rf -- "$soak_tmp"
    fail "live ComputeSDK-parity Dev rollout-soak failed (dev-rollout-soak-failed)"
  fi
fi

if [[ -n "$dev_soak_summary" ]]; then
  if [[ ! -f "$dev_soak_summary" ]]; then
    [[ -z "$soak_tmp" ]] || rm -rf -- "$soak_tmp"
    fail "Dev rollout-soak summary not found at $dev_soak_summary (dev-rollout-soak-invalid)"
  fi
  if ! soak_msg="$(python3 - "$dev_soak_summary" <<'PY'
import json, sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    data = json.loads(path.read_text(encoding="utf-8"))
except Exception as exc:
    sys.exit(f"invalid Dev rollout-soak summary JSON: {exc} (dev-rollout-soak-invalid)")
gate = data.get("gate") if isinstance(data, dict) else None
if not isinstance(gate, dict):
    sys.exit("Dev rollout-soak summary missing gate object (dev-rollout-soak-invalid)")

total_runs = gate.get("total_runs")
failed_runs = gate.get("failed_runs")
cleanup_failures = gate.get("cleanup_failures")
pending_cleanups = gate.get("pending_cleanups")
p99_ms = gate.get("p99_create_ms")
budget_ms = gate.get("p99_create_budget_ms")
ok_flag = gate.get("ok")
reasons = gate.get("reasons") or []

if not all(isinstance(v, int) for v in (total_runs, failed_runs, cleanup_failures, pending_cleanups, p99_ms, budget_ms)) or not isinstance(ok_flag, bool):
    sys.exit("Dev rollout-soak summary has malformed gate fields (dev-rollout-soak-invalid)")

if (
    not ok_flag
    or total_runs < 1
    or failed_runs > 0
    or cleanup_failures > 0
    or pending_cleanups > 0
    or p99_ms > budget_ms
):
    detail = ", ".join(str(r) for r in reasons) if reasons else f"failed={failed_runs}, cleanup_failures={cleanup_failures}, pending={pending_cleanups}, p99={p99_ms}ms/{budget_ms}ms"
    sys.exit(f"Dev rollout-soak gate did not pass: {detail} (dev-rollout-soak-failed)")

print(f"ComputeSDK-parity Dev rollout-soak passed ({total_runs} runs, 0 failures, p99 create {p99_ms}ms <= {budget_ms}ms)")
PY
  )"; then
    [[ -z "$soak_tmp" ]] || rm -rf -- "$soak_tmp"
    fail "$soak_msg"
  fi
  [[ -z "$soak_tmp" ]] || rm -rf -- "$soak_tmp"
  ok "$soak_msg"
fi

# 8. Exact-SHA Dev 19-suite benchmark sweep receipt gate (fail-closed).
if [[ "$skip_dev_sweep_receipt" = false ]]; then
  if [[ -z "$dev_sweep_receipt" ]]; then
    fail "missing passing Dev 19-suite benchmark sweep receipt for $commit; pass --dev-sweep-receipt <PATH> or set CHECK_RELEASE_DEV_SWEEP_RECEIPT (dev-sweep-receipt-missing)"
  fi
  sweep_receipt_tool="${CHECK_RELEASE_DEV_SWEEP_RECEIPT_TOOL:-$ROOT/scripts/ci/receipts/verify-dev-benchmark-sweep-receipt.py}"
  sweep_commit_ts="$(git -C "$ROOT" show -s --format=%ct "$commit" 2>/dev/null)" \
    || fail "cannot read committer timestamp for $commit"
  sweep_out="$(python3 -B "$sweep_receipt_tool" \
    --commit "$commit" \
    --commit-timestamp "$sweep_commit_ts" \
    --receipt "$dev_sweep_receipt" 2>&1)" \
    || fail "$sweep_out"
  ok "${sweep_out#dev-sweep-receipt: OK: }"
fi

printf 'release-readiness: PASS for %s\n' "$commit"
