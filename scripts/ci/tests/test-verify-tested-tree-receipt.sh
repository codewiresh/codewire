#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CHECK="$ROOT/scripts/ci/receipts/verify-tested-tree-receipt.sh"
mkdir -p "$ROOT/.tmp"
TMP="$(mktemp -d "$ROOT/.tmp/tested-tree-receipt.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

repo="$TMP/repo"
remote="$TMP/remote.git"
mock_bin="$TMP/bin"
mkdir -p "$repo" "$mock_bin"
git init -q "$repo"
# Keep automatic maintenance inside the disposable fixture's command lifetime.
git -C "$repo" config maintenance.autoDetach false
git -C "$repo" config gc.autoDetach false
git -C "$repo" config user.name 'Receipt Test'
git -C "$repo" config user.email 'receipt@test.invalid'
# The fixture exercises receipt topology, not signing-agent availability.
git -C "$repo" config commit.gpgsign false

printf 'base\n' > "$repo/product.txt"
git -C "$repo" add product.txt
git -C "$repo" commit -q -m base
base_sha="$(git -C "$repo" rev-parse HEAD)"
base_tree="$(git -C "$repo" rev-parse 'HEAD^{tree}')"

git -C "$repo" checkout -q -b feature
printf 'feature\n' > "$repo/product.txt"
git -C "$repo" commit -qam feature
tested_head="$(git -C "$repo" rev-parse HEAD)"
tested_tree="$(git -C "$repo" rev-parse 'HEAD^{tree}')"

good_merge="$(printf 'squash\n' | git -C "$repo" commit-tree "$tested_tree" -p "$base_sha")"
good_merge_commit="$(printf 'merge\n' | git -C "$repo" commit-tree "$tested_tree" \
  -p "$base_sha" -p "$tested_head")"
tree_mismatch_merge="$(printf 'wrong tree\n' | git -C "$repo" commit-tree "$base_tree" -p "$base_sha")"
unrelated_parent="$(printf 'unrelated\n' | git -C "$repo" commit-tree "$base_tree")"
wrong_parent_merge="$(printf 'wrong parent\n' | git -C "$repo" commit-tree "$tested_tree" -p "$unrelated_parent")"
wrong_merge_head="$(printf 'wrong merge head\n' | git -C "$repo" commit-tree "$tested_tree" \
  -p "$base_sha" -p "$unrelated_parent")"
too_many_parents="$(printf 'too many parents\n' | git -C "$repo" commit-tree "$tested_tree" \
  -p "$base_sha" -p "$tested_head" -p "$unrelated_parent")"
direct_commit="$(printf 'direct main\n' | git -C "$repo" commit-tree "$tested_tree" -p "$base_sha")"

git -C "$repo" checkout -q --detach "$base_sha"
mkdir -p "$repo/.gitea/workflows"
printf 'name: changed\n' > "$repo/.gitea/workflows/ci.yaml"
git -C "$repo" add .gitea/workflows/ci.yaml
git -C "$repo" commit -q -m control
control_head="$(git -C "$repo" rev-parse HEAD)"
control_tree="$(git -C "$repo" rev-parse 'HEAD^{tree}')"
control_merge="$(printf 'control squash\n' | git -C "$repo" commit-tree "$control_tree" -p "$base_sha")"

# The receipt emitter decides which pull-request runs vouch for main, so a
# change to it is receipt control too.
git -C "$repo" checkout -q --detach "$base_sha"
mkdir -p "$repo/scripts/ci/receipts"
printf 'changed\n' > "$repo/scripts/ci/receipts/emit-verification-receipt.py"
git -C "$repo" add scripts/ci/receipts/emit-verification-receipt.py
git -C "$repo" commit -q -m 'emitter control'
emitter_head="$(git -C "$repo" rev-parse HEAD)"
emitter_tree="$(git -C "$repo" rev-parse 'HEAD^{tree}')"
emitter_merge="$(printf 'emitter squash\n' | git -C "$repo" commit-tree "$emitter_tree" -p "$base_sha")"

git init -q --bare "$remote"
git -C "$remote" config maintenance.autoDetach false
git -C "$remote" config gc.autoDetach false
git -C "$repo" remote add origin "$remote"
git -C "$repo" push -q origin \
  "${tested_head}:refs/pull/42/head" \
  "${control_head}:refs/pull/43/head" \
  "${emitter_head}:refs/pull/44/head"

cat > "$mock_bin/curl" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail

output=''
url=''
while [ $# -gt 0 ]; do
  case "$1" in
    --config|--output|--write-out)
      if [ "$1" = --output ]; then output="$2"; fi
      shift 2
      ;;
    --silent|--show-error)
      shift
      ;;
    http://*|https://*)
      url="$1"
      shift
      ;;
    *)
      echo "unexpected curl argument: $1" >&2
      exit 2
      ;;
  esac
done

[ -n "$output" ] && [ -n "$url" ]
mode="${FIXTURE_MODE:?}"
if [ "$mode" = api_unavailable ]; then
  exit 7
fi

status=200
case "$url" in
  */commits/*/pull)
    case "$mode" in
      missing_pr)
        status=404
        body='{"message":"not found"}'
        ;;
      malformed)
        body='{'
        ;;
      ambiguous_pr)
        body='[{"number":42},{"number":43}]'
        ;;
      *)
        head_sha="$FIXTURE_HEAD_SHA"
        if [ "$mode" = stale_head ]; then head_sha="$FIXTURE_BASE_SHA"; fi
        body="{\"number\":${FIXTURE_PR_NUMBER},\"merged\":true,\"state\":\"closed\",\"merge_commit_sha\":\"${FIXTURE_MERGE_SHA}\",\"base\":{\"ref\":\"main\",\"repo\":{\"full_name\":\"codewire/codewire\"}},\"head\":{\"sha\":\"${head_sha}\",\"repo\":{\"full_name\":\"codewire/codewire\"}}}"
        ;;
    esac
    ;;
  */pulls/*)
    case "$mode" in
      missing_pr)
        status=404
        body='{"message":"not found"}'
        ;;
      mq_closed_pr)
        body="{\"number\":${FIXTURE_PR_NUMBER},\"merged\":true,\"state\":\"closed\",\"base\":{\"ref\":\"main\",\"repo\":{\"full_name\":\"codewire/codewire\"}},\"head\":{\"sha\":\"${FIXTURE_HEAD_SHA}\",\"repo\":{\"full_name\":\"codewire/codewire\"}}}"
        ;;
      mq_fork_pr)
        body="{\"number\":${FIXTURE_PR_NUMBER},\"merged\":false,\"state\":\"open\",\"base\":{\"ref\":\"main\",\"repo\":{\"full_name\":\"codewire/codewire\"}},\"head\":{\"sha\":\"${FIXTURE_HEAD_SHA}\",\"repo\":{\"full_name\":\"fork/codewire\"}}}"
        ;;
      *)
        head_sha="$FIXTURE_HEAD_SHA"
        if [ "$mode" = stale_head ]; then head_sha="$FIXTURE_BASE_SHA"; fi
        body="{\"number\":${FIXTURE_PR_NUMBER},\"merged\":false,\"state\":\"open\",\"base\":{\"ref\":\"main\",\"repo\":{\"full_name\":\"codewire/codewire\"}},\"head\":{\"sha\":\"${head_sha}\",\"repo\":{\"full_name\":\"codewire/codewire\"}}}"
        ;;
    esac
    ;;
  */actions/runs\?*)
    case "$url" in
      *"head_sha=${FIXTURE_HEAD_SHA}"*'workflow_id=ci.yaml'*)
        case "$mode" in
          missing_run)
            body='{"workflow_runs":[],"total_count":0}'
            ;;
          ambiguous_runs)
            body='{"workflow_runs":[],"total_count":101}'
            ;;
          run_failed)
            body="{\"workflow_runs\":[{\"id\":501,\"path\":\"ci.yaml@refs/pull/${FIXTURE_PR_NUMBER}/head\",\"event\":\"pull_request\",\"run_attempt\":1,\"head_sha\":\"${FIXTURE_HEAD_SHA}\",\"status\":\"completed\",\"conclusion\":\"failure\"}],\"total_count\":1}"
            ;;
          native_success)
            body="{\"workflow_runs\":[{\"id\":501,\"workflow_id\":\"ci.yaml\",\"event\":\"pull_request\",\"commit_sha\":\"${FIXTURE_HEAD_SHA}\",\"prettyref\":\"#${FIXTURE_PR_NUMBER}\",\"status\":\"success\"}],\"total_count\":1}"
            ;;
          synchronized_pr_success)
            case "$url" in
              *'event=pull_request'*)
                body='{"workflow_runs":[],"total_count":0}'
                ;;
              *)
                body="{\"workflow_runs\":[{\"id\":501,\"workflow_id\":\"ci.yaml\",\"event\":\"pull_request\",\"commit_sha\":\"${FIXTURE_HEAD_SHA}\",\"prettyref\":\"#${FIXTURE_PR_NUMBER}\",\"status\":\"success\"}],\"total_count\":1}"
                ;;
            esac
            ;;
          *)
            body="{\"workflow_runs\":[{\"id\":501,\"path\":\"ci.yaml@refs/pull/${FIXTURE_PR_NUMBER}/head\",\"event\":\"pull_request\",\"run_attempt\":1,\"head_sha\":\"${FIXTURE_HEAD_SHA}\",\"status\":\"completed\",\"conclusion\":\"success\"}],\"total_count\":1}"
            ;;
        esac
        ;;
      *"head_sha=${FIXTURE_MERGE_SHA}"*'workflow_id=ci.yaml'*)
        case "$mode" in
          mq_success|mq_kind_selected|mq_wrong_base|mq_wrong_ref)
            mq_pretty='mq/1796317020972'
            if [ "$mode" = mq_wrong_ref ]; then mq_pretty='feature/not-mq'; fi
            body="{\"workflow_runs\":[{\"id\":701,\"workflow_id\":\"ci.yaml\",\"event\":\"push\",\"commit_sha\":\"${FIXTURE_MERGE_SHA}\",\"prettyref\":\"${mq_pretty}\",\"status\":\"success\"}],\"total_count\":1}"
            ;;
          *)
            body='{"workflow_runs":[],"total_count":0}'
            ;;
        esac
        ;;
      *)
        echo "actions run lookup is not bound to the exact head and workflow: $url" >&2
        exit 2
        ;;
    esac
    ;;
  */actions/runs/701/jobs\?*)
    body="[{\"id\":801,\"run_id\":701,\"name\":\"Required verification\",\"attempt\":1,\"status\":\"success\"}]"
    ;;
  */actions/jobs/801/logs)
    body="2026-01-01T00:00:00Z CODEWIRE_CI_VERIFICATION_RECEIPT=${FIXTURE_MQ_RECEIPT_B64}"
    ;;
  */actions/runs/501/jobs\?*)
    conclusion=success
    name='Required verification'
    case "$mode" in
      missing_required) name='Standard verification' ;;
      required_failed) conclusion=failure ;;
      required_skipped) conclusion=skipped ;;
    esac
    case "$mode" in
      native_success)
        body="[{\"id\":601,\"run_id\":501,\"name\":\"${name}\",\"attempt\":1,\"status\":\"success\"}]"
        ;;
      native_jobs_unbounded)
        body="$(jq -cn '[range(0; 101) | {id: (600 + .), run_id: 501, name: "Standard verification", attempt: 1, status: "success"}]')"
        ;;
      *)
        body="{\"jobs\":[{\"id\":601,\"name\":\"${name}\",\"run_attempt\":1,\"head_sha\":\"${FIXTURE_HEAD_SHA}\",\"status\":\"completed\",\"conclusion\":\"${conclusion}\"}],\"total_count\":1}"
        ;;
    esac
    ;;
  */actions/jobs/601/logs)
    case "$mode" in
      missing_receipt)
        body='required verification completed without a receipt'
        ;;
      duplicate_receipt)
        body="CODEWIRE_CI_VERIFICATION_RECEIPT=${FIXTURE_RECEIPT_B64}
CODEWIRE_CI_VERIFICATION_RECEIPT=${FIXTURE_RECEIPT_B64}"
        ;;
      *)
        body="2026-01-01T00:00:00Z CODEWIRE_CI_VERIFICATION_RECEIPT=${FIXTURE_RECEIPT_B64}"
        ;;
    esac
    ;;
  *)
    echo "unexpected API URL: $url" >&2
    exit 2
    ;;
esac

printf '%s' "$body" > "$output"
printf '%s' "$status"
MOCK
chmod +x "$mock_bin/curl"

run_case() {
  local name="$1" expected="$2" merge_sha="$3" pr="$4" head="$5" mode="$6"
  # The newest main commit main CI verified (main-ci-verdict.py base).
  local verified_base="${7-$base_sha}"
  local verification_selection="${8-|valid:v3|policy|complete|}"
  local expected_run="${9-501}"
  local expected_head="${10-$head}"
  local output="$TMP/${name}.output" log="$TMP/${name}.log"
  local receipt_base="$base_sha" mq_receipt_base="$verified_base" receipt_json receipt_b64 mq_receipt_json mq_receipt_b64 merge_tree
  if [ "$mode" = receipt_mismatch ]; then receipt_base="$unrelated_parent"; fi
  if [ "$mode" = mq_wrong_base ]; then mq_receipt_base="$unrelated_parent"; fi
  merge_tree="$(git -C "$repo" rev-parse "${merge_sha}^{tree}")"
  receipt_json="$(jq -cn \
    --arg repository codewire/codewire \
    --argjson pr "$pr" \
    --arg workflow "ci.yaml@refs/pull/${pr}/head" \
    --arg base "$receipt_base" \
    --arg head "$head" \
    --arg tree "$tested_tree" '
      {
        schema: "codewire.ci-verification-receipt/v1",
        repository: $repository,
        event: "pull_request",
        pull_request: $pr,
        workflow_path: $workflow,
        run: {id: 501, attempt: 1, job: "Required verification"},
        source: {base_commit: $base, head_commit: $head, head_tree: $tree}
      }
    ')"
  receipt_b64="$(printf '%s' "$receipt_json" | base64 -w0)"
  mq_receipt_json="$(jq -cn \
    --arg repository codewire/codewire \
    --arg ref 'refs/heads/mq/1796317020972' \
    --arg workflow 'ci.yaml@refs/heads/mq/1796317020972' \
    --arg base "$mq_receipt_base" \
    --arg head "$merge_sha" \
    --arg tree "$merge_tree" '
      {
        schema: "codewire.ci-verification-receipt/v1",
        repository: $repository,
        event: "push",
        ref: $ref,
        workflow_path: $workflow,
        run: {id: 701, attempt: 1, job: "Required verification"},
        source: {base_commit: $base, head_commit: $head, head_tree: $tree}
      }
    ')"
  mq_receipt_b64="$(printf '%s' "$mq_receipt_json" | base64 -w0)"
  git -C "$repo" checkout -q --detach "$merge_sha"
  : > "$output"
  if ! (cd "$repo" && env \
      PATH="$mock_bin:$PATH" \
      FIXTURE_MODE="$mode" \
      FIXTURE_MERGE_SHA="$merge_sha" \
      FIXTURE_HEAD_SHA="$head" \
      FIXTURE_BASE_SHA="$base_sha" \
      FIXTURE_PR_NUMBER="$pr" \
      FIXTURE_RECEIPT_B64="$receipt_b64" \
      FIXTURE_MQ_RECEIPT_B64="$mq_receipt_b64" \
      GITEA_TOKEN=fixture-token \
      PUSH_VERIFIED_BASE="$verified_base" \
      VERIFICATION_SELECTION="$verification_selection" \
      GITHUB_EVENT_NAME=push \
      GITHUB_REF=refs/heads/main \
      GITHUB_SHA="$merge_sha" \
      GITHUB_REPOSITORY=codewire/codewire \
      GITHUB_SERVER_URL=https://git.test \
      GITHUB_OUTPUT="$output" \
      VERIFICATION_REMOTE=origin \
      "$CHECK") >"$log" 2>&1; then
    echo "$name: receipt checker returned failure" >&2
    cat "$log" >&2
    exit 1
  fi
  grep -Fxq "tested_tree_receipt=${expected}" "$output" || {
    echo "$name: expected ${expected}" >&2
    cat "$output" >&2
    cat "$log" >&2
    exit 1
  }
  if [ "$expected" = accepted ]; then
    grep -Fxq "tested_tree_pr=${pr}" "$output"
    grep -Fxq "tested_tree_head=${expected_head}" "$output"
    grep -Fxq "tested_tree_run=${expected_run}" "$output"
  fi
}

run_case accepted accepted "$good_merge" 42 "$tested_head" success
run_case accepted_merge accepted "$good_merge_commit" 42 "$tested_head" success
run_case accepted_native accepted "$good_merge_commit" 42 "$tested_head" native_success
run_case accepted_synchronized_pr accepted "$good_merge_commit" 42 "$tested_head" synchronized_pr_success
run_case native_jobs_unbounded fallback "$good_merge_commit" 42 "$tested_head" native_jobs_unbounded
run_case tree_mismatch fallback "$tree_mismatch_merge" 42 "$tested_head" success
run_case wrong_parent fallback "$wrong_parent_merge" 42 "$tested_head" success
run_case wrong_merge_head fallback "$wrong_merge_head" 42 "$tested_head" success
run_case too_many_parents fallback "$too_many_parents" 42 "$tested_head" success
run_case missing_pr fallback "$direct_commit" 42 "$tested_head" missing_pr
run_case api_unavailable fallback "$good_merge" 42 "$tested_head" api_unavailable
run_case malformed fallback "$good_merge" 42 "$tested_head" malformed
run_case ambiguous_pr fallback "$good_merge" 42 "$tested_head" ambiguous_pr
run_case stale_head fallback "$good_merge" 42 "$tested_head" stale_head
run_case missing_run fallback "$good_merge" 42 "$tested_head" missing_run
run_case ambiguous_runs fallback "$good_merge" 42 "$tested_head" ambiguous_runs
run_case run_failed fallback "$good_merge" 42 "$tested_head" run_failed
run_case missing_required fallback "$good_merge" 42 "$tested_head" missing_required
run_case required_failed fallback "$good_merge" 42 "$tested_head" required_failed
run_case required_skipped fallback "$good_merge" 42 "$tested_head" required_skipped
run_case missing_receipt fallback "$good_merge" 42 "$tested_head" missing_receipt
run_case duplicate_receipt fallback "$good_merge" 42 "$tested_head" duplicate_receipt
run_case receipt_mismatch fallback "$good_merge" 42 "$tested_head" receipt_mismatch
run_case control_self_certification fallback "$control_merge" 43 "$control_head" success
run_case emitter_self_certification fallback "$emitter_merge" 44 "$emitter_head" success
# A receipt covers only its pull request's change: when main CI did not verify
# the commit it merged onto (a superseded or failed run, or no base found), the
# push verifies everything since the verified base instead (#3176).
run_case parent_superseded fallback "$good_merge" 42 "$tested_head" success "$unrelated_parent"
run_case no_verified_base fallback "$good_merge" 42 "$tested_head" success ''
# A merge-queue squash whose PR head was cut from an older main still reuses
# the exact mq/ batch run that just passed Required verification on main's
# exact squash commit, unless Kind is required or receipt control changed.
git -C "$repo" checkout -q --detach "$base_sha"
printf 'newer main\n' > "$repo/other.txt"
git -C "$repo" add other.txt
git -C "$repo" commit -q -m 'newer main'
newer_main="$(git -C "$repo" rev-parse HEAD)"
printf 'feature\n' > "$repo/product.txt"
git -C "$repo" add product.txt
git -C "$repo" commit -q -m 'mq squash'
mq_squash="$(git -C "$repo" rev-parse HEAD)"
run_case mq_accepted accepted "$mq_squash" 42 "$tested_head" mq_success "$newer_main" '|valid:v3|policy|complete|' 701 "$mq_squash"
run_case mq_kind_fallback fallback "$mq_squash" 42 "$tested_head" mq_kind_selected "$newer_main" '|valid:v3|policy|kind|complete|'
run_case mq_wrong_base fallback "$mq_squash" 42 "$tested_head" mq_wrong_base "$newer_main"
run_case mq_wrong_ref fallback "$mq_squash" 42 "$tested_head" mq_wrong_ref "$newer_main"
run_case mq_control_refused fallback "$control_merge" 43 "$control_head" mq_success "$base_sha"
for name in parent_superseded no_verified_base; do
  grep -Fq 'full main verification required (parent-not-verified)' "$TMP/${name}.log" || {
    echo "${name}: an unverified parent did not refuse the receipt" >&2
    exit 1
  }
done
grep -Fq 'full main verification required (receipt-control-change)' \
  "$TMP/emitter_self_certification.log" || {
  echo 'a receipt emitter change was not treated as receipt control' >&2
  exit 1
}

# Solo merge-queue (refs/heads/mq/*) bit-identical tree fast-path tests:
# a single-squash mq/* batch whose sole parent is PUSH_BASE and whose tree
# matches an open same-repo PR's exact green receipt reuses that PR's verdict.
mq_solo_commit="$(printf 'feat: solo squash (#42)\n\nReviewed-on: #42\n' \
  | git -C "$repo" commit-tree "$tested_tree" -p "$base_sha")"
mq_multi_commit="$(printf 'feat: second squash (#42)\n\nReviewed-on: #42\n' \
  | git -C "$repo" commit-tree "$tested_tree" -p "$mq_solo_commit")"
mq_no_trailer="$(printf 'feat: no trailer (#42)\n' \
  | git -C "$repo" commit-tree "$tested_tree" -p "$base_sha")"
mq_dup_trailer="$(printf 'feat: dup\n\nReviewed-on: #42\nReviewed-on: #43\n' \
  | git -C "$repo" commit-tree "$tested_tree" -p "$base_sha")"
mq_tree_mismatch="$(printf 'feat: wrong tree (#42)\n\nReviewed-on: #42\n' \
  | git -C "$repo" commit-tree "$base_tree" -p "$base_sha")"
mq_control_commit="$(printf 'ci: control (#43)\n\nReviewed-on: #43\n' \
  | git -C "$repo" commit-tree "$control_tree" -p "$base_sha")"

run_mq_case() {
  local name="$1" expected="$2" mq_sha="$3" pr="$4" head="$5" mode="$6"
  local push_base="${7:-$base_sha}"
  local verification_selection="${8:-|valid:v3|policy|rust|complete|}"
  local mq_ref="${9:-refs/heads/mq/1798381001788}"
  local output="$TMP/${name}.out" log="$TMP/${name}.log"
  local tested_tree receipt_json receipt_b64

  tested_tree="$(git -C "$repo" rev-parse "${head}^{tree}")"
  receipt_json="$(jq -cn \
    --arg repository codewire/codewire \
    --argjson pr "$pr" \
    --arg workflow "ci.yaml@refs/pull/${pr}/head" \
    --arg base "$base_sha" \
    --arg head "$head" \
    --arg tree "$tested_tree" '
      {
        schema: "codewire.ci-verification-receipt/v1",
        repository: $repository,
        event: "pull_request",
        pull_request: $pr,
        workflow_path: $workflow,
        run: {id: 501, attempt: 1, job: "Required verification"},
        source: {base_commit: $base, head_commit: $head, head_tree: $tree}
      }
    ')"
  receipt_b64="$(printf '%s' "$receipt_json" | base64 -w0)"
  git -C "$repo" checkout -q --detach "$mq_sha"
  : > "$output"
  if ! (cd "$repo" && env \
      PATH="$mock_bin:$PATH" \
      FIXTURE_MODE="$mode" \
      FIXTURE_MERGE_SHA="$mq_sha" \
      FIXTURE_HEAD_SHA="$head" \
      FIXTURE_BASE_SHA="$base_sha" \
      FIXTURE_PR_NUMBER="$pr" \
      FIXTURE_RECEIPT_B64="$receipt_b64" \
      FIXTURE_MQ_RECEIPT_B64='' \
      GITEA_TOKEN=fixture-token \
      PUSH_VERIFIED_BASE='' \
      PUSH_BASE="$push_base" \
      VERIFICATION_SELECTION="$verification_selection" \
      GITHUB_EVENT_NAME=push \
      GITHUB_REF="$mq_ref" \
      GITHUB_SHA="$mq_sha" \
      GITHUB_REPOSITORY=codewire/codewire \
      GITHUB_SERVER_URL=https://git.test \
      GITHUB_OUTPUT="$output" \
      VERIFICATION_REMOTE=origin \
      "$CHECK") >"$log" 2>&1; then
    echo "$name: mq receipt checker returned failure" >&2
    cat "$log" >&2
    exit 1
  fi
  grep -Fxq "tested_tree_receipt=${expected}" "$output" || {
    echo "$name: expected ${expected}" >&2
    cat "$output" >&2
    cat "$log" >&2
    exit 1
  }
  if [ "$expected" = accepted ]; then
    grep -Fxq "tested_tree_pr=${pr}" "$output"
    grep -Fxq "tested_tree_head=${head}" "$output"
    grep -Fxq "tested_tree_run=501" "$output"
  fi
}

run_mq_case mq_solo_accepted accepted "$mq_solo_commit" 42 "$tested_head" success
run_mq_case mq_solo_multi_batch fallback "$mq_multi_commit" 42 "$tested_head" success "$base_sha"
run_mq_case mq_solo_no_trailer fallback "$mq_no_trailer" 42 "$tested_head" success
run_mq_case mq_solo_dup_trailer fallback "$mq_dup_trailer" 42 "$tested_head" success
run_mq_case mq_solo_tree_mismatch fallback "$mq_tree_mismatch" 42 "$tested_head" success
run_mq_case mq_solo_closed_pr fallback "$mq_solo_commit" 42 "$tested_head" mq_closed_pr
run_mq_case mq_solo_fork_pr fallback "$mq_solo_commit" 42 "$tested_head" mq_fork_pr
run_mq_case mq_solo_stale_head fallback "$mq_solo_commit" 42 "$tested_head" stale_head
run_mq_case mq_solo_control_change fallback "$mq_control_commit" 43 "$control_head" success
run_mq_case mq_solo_kind_selected fallback "$mq_solo_commit" 42 "$tested_head" success "$base_sha" '|valid:v3|policy|kind|complete|'
run_mq_case mq_solo_bad_ref fallback "$mq_solo_commit" 42 "$tested_head" success "$base_sha" '|valid:v3|policy|complete|' 'refs/heads/mq/bad/branch'
grep -Fq 'full main verification required (mq-not-solo-batch)' "$TMP/mq_solo_multi_batch.log" || {
  echo 'multi-PR mq batch did not fall back with mq-not-solo-batch' >&2
  exit 1
}
grep -Fq 'full main verification required (receipt-control-change)' "$TMP/mq_solo_control_change.log" || {
  echo 'mq receipt-control change did not fall back with receipt-control-change' >&2
  exit 1
}

# Solo merge-queue fast-forward when the PR was cut from an older main,
# and PR CI verified the exact merged tree onto newer_main (merge-onto-base.sh
# + checkout-merged-tree.sh).
mq_merged_solo="$(printf 'feat: solo merged squash (#42)\n\nReviewed-on: #42\n' \
  | git -C "$repo" commit-tree "$(git -C "$repo" rev-parse "${mq_squash}^{tree}")" -p "$newer_main")"
mq_merged_tree="$(git -C "$repo" rev-parse "${mq_merged_solo}^{tree}")"

run_mq_merged_case() {
  local name="$1" expected="$2" merged_base_in_receipt="$3" include_merged="$4"
  local output="$TMP/${name}.out" log="$TMP/${name}.log"
  local receipt_json receipt_b64
  if [ "$include_merged" = true ]; then
    receipt_json="$(jq -cn \
      --arg repository codewire/codewire \
      --argjson pr 42 \
      --arg workflow 'ci.yaml@refs/pull/42/head' \
      --arg base "$base_sha" \
      --arg head "$tested_head" \
      --arg tree "$tested_tree" \
      --arg merged_base "$merged_base_in_receipt" \
      --arg merged_tree "$mq_merged_tree" '
        {
          schema: "codewire.ci-verification-receipt/v1",
          repository: $repository,
          event: "pull_request",
          pull_request: $pr,
          workflow_path: $workflow,
          run: {id: 501, attempt: 1, job: "Required verification"},
          source: {base_commit: $base, head_commit: $head, head_tree: $tree},
          merged: {base_commit: $merged_base, tree: $merged_tree}
        }
      ')"
  else
    receipt_json="$(jq -cn \
      --arg repository codewire/codewire \
      --argjson pr 42 \
      --arg workflow 'ci.yaml@refs/pull/42/head' \
      --arg base "$base_sha" \
      --arg head "$tested_head" \
      --arg tree "$tested_tree" '
        {
          schema: "codewire.ci-verification-receipt/v1",
          repository: $repository,
          event: "pull_request",
          pull_request: $pr,
          workflow_path: $workflow,
          run: {id: 501, attempt: 1, job: "Required verification"},
          source: {base_commit: $base, head_commit: $head, head_tree: $tree}
        }
      ')"
  fi
  receipt_b64="$(printf '%s' "$receipt_json" | base64 -w0)"
  git -C "$repo" checkout -q --detach "$mq_merged_solo"
  : > "$output"
  if ! (cd "$repo" && env \
      PATH="$mock_bin:$PATH" \
      FIXTURE_MODE=success \
      FIXTURE_MERGE_SHA="$mq_merged_solo" \
      FIXTURE_HEAD_SHA="$tested_head" \
      FIXTURE_BASE_SHA="$base_sha" \
      FIXTURE_PR_NUMBER=42 \
      FIXTURE_RECEIPT_B64="$receipt_b64" \
      FIXTURE_MQ_RECEIPT_B64='' \
      GITEA_TOKEN=fixture-token \
      PUSH_VERIFIED_BASE='' \
      PUSH_BASE="$newer_main" \
      VERIFICATION_SELECTION='|valid:v3|policy|rust|complete|' \
      GITHUB_EVENT_NAME=push \
      GITHUB_REF='refs/heads/mq/1798381001789' \
      GITHUB_SHA="$mq_merged_solo" \
      GITHUB_REPOSITORY=codewire/codewire \
      GITHUB_SERVER_URL=https://git.test \
      GITHUB_OUTPUT="$output" \
      VERIFICATION_REMOTE=origin \
      "$CHECK") >"$log" 2>&1; then
    echo "$name: mq merged receipt checker returned failure" >&2
    cat "$log" >&2
    exit 1
  fi
  grep -Fxq "tested_tree_receipt=${expected}" "$output" || {
    echo "$name: expected ${expected}" >&2
    cat "$output" >&2
    cat "$log" >&2
    exit 1
  }
}

run_mq_merged_case mq_solo_merged_accepted accepted "$newer_main" true
run_mq_merged_case mq_solo_merged_wrong_base fallback "$base_sha" true
run_mq_merged_case mq_solo_merged_missing_field fallback "$newer_main" false

echo 'tested-tree receipt fixtures: green'
