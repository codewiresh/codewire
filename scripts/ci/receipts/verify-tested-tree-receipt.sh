#!/usr/bin/env bash
# Reuse exact PR-head verification only when canonical main or a solo
# merge-queue batch (refs/heads/mq/*) has the exact same tree on the same base.
set -euo pipefail

tmp="$(mktemp -d)"
receipt_ref=''
trap 'rm -rf "$tmp"; if [ -n "$receipt_ref" ]; then git update-ref -d "$receipt_ref" >/dev/null 2>&1 || true; fi' EXIT

receipt='fallback'
reason='unverified'
pr_number=''
tested_head=''
tested_run=''

emit_outputs() {
  local output
  output="tested_tree_receipt=${receipt}
tested_tree_reason=${reason}
tested_tree_pr=${pr_number}
tested_tree_head=${tested_head}
tested_tree_run=${tested_run}"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s\n' "$output" >> "$GITHUB_OUTPUT"
  fi
  printf '%s\n' "$output"
}

fallback() {
  reason="$1"
  printf 'tested-tree receipt: full main verification required (%s)\n' "$reason" >&2
  emit_outputs
  exit 0
}

case "${GITHUB_EVENT_NAME:-}" in
  push) ;;
  *) fallback 'not-main-push' ;;
esac
is_mq_push=false
if [ "${GITHUB_REF:-}" = 'refs/heads/main' ]; then
  :
elif [[ "${GITHUB_REF:-}" =~ ^refs/heads/mq/[0-9A-Za-z._-]+$ ]]; then
  is_mq_push=true
else
  fallback 'not-main-push'
fi

canonical_sha="${GITHUB_SHA:-}"
[[ "$canonical_sha" =~ ^[0-9a-f]{40}$ ]] || fallback 'invalid-canonical-sha'

repository="${GITHUB_REPOSITORY:-}"
[[ "$repository" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] \
  || fallback 'invalid-repository'

server_url="${GITHUB_SERVER_URL:-}"
[[ "$server_url" =~ ^https?://[^/]+$ ]] || fallback 'invalid-server-url'

resolved_sha="$(git rev-parse --verify "${canonical_sha}^{commit}" 2>/dev/null)" \
  || fallback 'canonical-commit-unavailable'
[ "$resolved_sha" = "$canonical_sha" ] || fallback 'canonical-sha-mismatch'
checkout_sha="$(git rev-parse --verify 'HEAD^{commit}' 2>/dev/null)" \
  || fallback 'checkout-commit-unavailable'
[ "$checkout_sha" = "$canonical_sha" ] || fallback 'checkout-sha-mismatch'

read -r -a commit_line <<< "$(git rev-list --parents -n 1 "$canonical_sha")"
merge_head_parent=''
case "${#commit_line[@]}" in
  2)
    parent_sha="${commit_line[1]}"
    ;;
  3)
    parent_sha="${commit_line[1]}"
    merge_head_parent="${commit_line[2]}"
    ;;
  *)
    fallback 'canonical-commit-parent-shape-unsupported'
    ;;
esac

# A receipt covers only its pull request's change. On main, its parent must be
# the newest main commit main CI verified (main-ci-verdict.py base); otherwise
# commits between them went unverified and the push verifies them (#3176). On a
# merge-queue branch (refs/heads/mq/*), only a solo single-squash batch whose
# sole parent equals its main base commit (PUSH_BASE) may reuse its PR receipt.
if [ "$is_mq_push" = true ]; then
  [ -z "$merge_head_parent" ] || fallback 'mq-commit-parent-shape-unsupported'
  [[ "${PUSH_BASE:-}" =~ ^[0-9a-f]{40}$ ]] || fallback 'mq-base-unavailable'
  [ "$PUSH_BASE" = "$parent_sha" ] || fallback 'mq-not-solo-batch'
  if [[ "${VERIFICATION_SELECTION:-}" == *'|kind|'* ]]; then
    fallback 'mq-kind-selected'
  fi
else
  [ "${PUSH_VERIFIED_BASE:-}" = "$parent_sha" ] || fallback 'parent-not-verified'
fi

changed_paths="$tmp/changed-paths"
git diff --name-only "$parent_sha" "$canonical_sha" > "$changed_paths" \
  || fallback 'canonical-diff-unavailable'

while IFS= read -r path; do
  case "$path" in
    .gitea/workflows/ci.yaml|\
    scripts/ci/select/checkout-merged-tree.sh|\
    scripts/ci/select/merge-onto-base.sh|\
    scripts/ci/select/select-verification.sh|\
    scripts/ci/select/main-push-switch.sh|\
    scripts/ci/select/emit-verification-matrices.sh|\
    scripts/ci/select/require-verification-results.sh|\
    scripts/ci/receipts/emit-verification-receipt.py|\
    scripts/ci/receipts/verify-tested-tree-receipt.sh|\
    scripts/ci/plan/*|\
    scripts/ci/tests/test-select-verification.sh|\
    scripts/ci/tests/test-emit-verification-matrices.sh|\
    scripts/ci/tests/test-require-verification-results.sh|\
    scripts/ci/tests/test-verify-tested-tree-receipt.sh)
      fallback 'receipt-control-change'
      ;;
  esac
done < "$changed_paths"

for required_tool in base64 curl jq; do
  command -v "$required_tool" >/dev/null 2>&1 \
    || fallback "${required_tool}-unavailable"
done

token="${GITEA_TOKEN:-}"
[ -n "$token" ] || fallback 'gitea-token-unavailable'
case "$token" in
  *$'\n'*|*$'\r'*|*'"'*) fallback 'invalid-gitea-token' ;;
esac

auth_config="$tmp/curl-auth"
umask 077
printf 'header = "Authorization: token %s"\n' "$token" > "$auth_config"
unset token GITEA_TOKEN

api_base="${server_url%/}/api/v1/repos/${repository}"
api_get() {
  local path="$1" output="$2" status
  if ! status="$(curl --silent --show-error --config "$auth_config" \
      --output "$output" --write-out '%{http_code}' "${api_base}${path}")"; then
    return 1
  fi
  [ "$status" = 200 ]
}

pull_json="$tmp/pull.json"
if [ "$is_mq_push" = true ]; then
  mapfile -t reviewed_on < <(
    git show -s --format=%B "$canonical_sha" \
      | sed -nE 's/^Reviewed-on: #([1-9][0-9]*)$/\1/p'
  )
  [ "${#reviewed_on[@]}" -eq 1 ] || fallback 'mq-pr-trailer-unavailable'
  pr_number="${reviewed_on[0]}"
  [[ "$pr_number" =~ ^[1-9][0-9]*$ ]] || fallback 'invalid-pr-number'
  api_get "/pulls/${pr_number}" "$pull_json" \
    || fallback 'mq-pr-unavailable'
  if ! jq -e \
      --argjson pr "$pr_number" --arg repo "$repository" '
        select(type == "object")
        | select(.number == $pr)
        | select(.merged == false and .state == "open")
        | select(.base.ref == "main" and .base.repo.full_name == $repo)
        | select(.head.repo.full_name == $repo)
      ' "$pull_json" >/dev/null; then
    fallback 'mq-pr-provenance-mismatch'
  fi
else
  api_get "/commits/${canonical_sha}/pull" "$pull_json" \
    || fallback 'merged-pr-unavailable'

  if ! pr_number="$(jq -er \
      --arg sha "$canonical_sha" --arg repo "$repository" '
        select(type == "object")
        | select(.merged == true and .state == "closed")
        | select(.merge_commit_sha == $sha)
        | select(.base.ref == "main" and .base.repo.full_name == $repo)
        | select(.head.repo.full_name == $repo)
        | .number
        | select(type == "number" and . > 0)
        | tostring
      ' "$pull_json")"; then
    fallback 'merged-pr-provenance-mismatch'
  fi
  [[ "$pr_number" =~ ^[1-9][0-9]*$ ]] || fallback 'invalid-pr-number'
fi

if ! tested_head="$(jq -er '.head.sha' "$pull_json")"; then
  fallback 'tested-head-unavailable'
fi
[[ "$tested_head" =~ ^[0-9a-f]{40}$ ]] || fallback 'invalid-tested-head'
if [ -n "$merge_head_parent" ]; then
  [ "$merge_head_parent" = "$tested_head" ] \
    || fallback 'canonical-merge-head-mismatch'
fi

canonical_tree="$(git rev-parse "${canonical_sha}^{tree}")" \
  || fallback 'canonical-tree-unavailable'

read_required_job_receipt() {
  local run_id="$1" expected_head="$2" jobs_file="$3" log_file="$4" out_file="$5"
  api_get "/actions/runs/${run_id}/jobs?page=1&limit=100" "$jobs_file" || {
    receipt_failure='tested-run-jobs-unavailable'
    return 1
  }
  local required_job
  if ! required_job="$(jq -cer --arg head "$expected_head" --argjson run "$run_id" '
      def bounded_jobs:
        if type == "array" then
          select(length <= 100)
        elif type == "object"
            and (.jobs | type == "array")
            and (.total_count | type == "number" and . >= 0 and . <= 100)
            and (.total_count == (.jobs | length)) then
          .jobs
        else
          empty
        end;
      bounded_jobs
      | [
          .[]
          | select(
              .name == "Required verification"
              and (.head_sha // $head) == $head
              and (.run_id // $run) == $run
              and (
                (.status == "completed" and .conclusion == "success")
                or (.status == "success" and (.conclusion // "success") == "success")
              )
            )
        ]
      | select(length == 1)
      | .[0]
      | {
          id: (.id | select(type == "number" and . > 0)),
          attempt: ((.run_attempt // .attempt) | select(type == "number" and . > 0))
        }
    ' "$jobs_file")"; then
    receipt_failure='required-verification-not-successful'
    return 1
  fi
  required_job_id="$(jq -er '.id' <<<"$required_job")" || {
    receipt_failure='required-verification-job-invalid'
    return 1
  }
  run_attempt="$(jq -er '.attempt' <<<"$required_job")" || {
    receipt_failure='tested-run-attempt-unavailable'
    return 1
  }
  [[ "$required_job_id" =~ ^[1-9][0-9]*$ ]] || {
    receipt_failure='required-verification-job-invalid'
    return 1
  }
  api_get "/actions/jobs/${required_job_id}/logs" "$log_file" || {
    receipt_failure='required-verification-log-unavailable'
    return 1
  }
  mapfile -t encoded_receipts < <(
    grep -oE 'CODEWIRE_CI_VERIFICATION_RECEIPT=[A-Za-z0-9+/=]+' "$log_file" \
      || true
  )
  if [ "${#encoded_receipts[@]}" -ne 1 ]; then
    receipt_failure='verification-receipt-count-invalid'
    return 1
  fi
  local encoded_receipt="${encoded_receipts[0]#CODEWIRE_CI_VERIFICATION_RECEIPT=}"
  if ! printf '%s' "$encoded_receipt" | base64 --decode > "$out_file" 2>/dev/null; then
    receipt_failure='verification-receipt-encoding-invalid'
    return 1
  fi
  return 0
}

# Try reusing an exact merge-queue (`refs/heads/mq/*`) CI run of this exact
# canonical commit when the PR head itself was based on an older main. Only
# accepted when main does not require Kind (mq/ runs omit Kind, matching PRs).
try_mq_receipt() {
  if [ "$is_mq_push" = true ]; then
    return 1
  fi
  if [[ "${VERIFICATION_SELECTION:-}" == *'|kind|'* ]]; then
    return 1
  fi
  local mq_runs_json="$tmp/mq-runs.json"
  api_get "/actions/runs?head_sha=${canonical_sha}&workflow_id=ci.yaml&page=1&limit=100" \
    "$mq_runs_json" || return 1
  if ! jq -e '.total_count | type == "number" and . >= 0 and . <= 100' "$mq_runs_json" >/dev/null; then
    return 1
  fi
  local mq_entry
  if ! mq_entry="$(jq -cer --arg head "$canonical_sha" '
      [
        .workflow_runs[]
        | select((.head_sha // .commit_sha) == $head)
        | select((.event // .trigger_event) == "push")
        | select(
            (.status == "completed" and .conclusion == "success")
            or (.status == "success" and (.conclusion // "success") == "success")
          )
        | (
            if (.prettyref // "") | test("^mq/[0-9A-Za-z._-]+$") then
              "refs/heads/" + .prettyref
            elif (.path // "") | test("^ci\\.yaml@refs/heads/mq/[0-9A-Za-z._-]+$") then
              (.path | sub("^ci\\.yaml@"; ""))
            else
              empty
            end
          ) as $mq_ref
        | {id: (.id | select(type == "number" and . > 0)), ref: $mq_ref}
      ]
      | sort_by(.id)
      | last
      | select(type == "object")
    ' "$mq_runs_json")"; then
    return 1
  fi
  local mq_run mq_ref mq_workflow
  mq_run="$(jq -er '.id | tostring' <<<"$mq_entry")" || return 1
  mq_ref="$(jq -er '.ref' <<<"$mq_entry")" || return 1
  mq_workflow="ci.yaml@${mq_ref}"

  local mq_jobs="$tmp/mq-jobs.json" mq_log="$tmp/mq-required-verification.log" mq_receipt="$tmp/mq-receipt.json"
  read_required_job_receipt "$mq_run" "$canonical_sha" "$mq_jobs" "$mq_log" "$mq_receipt" || return 1
  if ! jq -e \
      --arg repository "$repository" \
      --arg ref "$mq_ref" \
      --arg workflow "$mq_workflow" \
      --argjson run "$mq_run" \
      --argjson attempt "$run_attempt" \
      --arg base "$parent_sha" \
      --arg head "$canonical_sha" \
      --arg tree "$canonical_tree" '
        select(type == "object")
        | select(.schema == "codewire.ci-verification-receipt/v1")
        | select(.repository == $repository and .event == "push")
        | select(.ref == $ref and .workflow_path == $workflow)
        | select(.run == {id: $run, attempt: $attempt, job: "Required verification"})
        | select(.source == {base_commit: $base, head_commit: $head, head_tree: $tree})
        | select((keys | sort) == ["event", "ref", "repository", "run", "schema", "source", "workflow_path"])
      ' "$mq_receipt" >/dev/null; then
    return 1
  fi

  tested_head="$canonical_sha"
  tested_run="$mq_run"
  receipt='accepted'
  reason='exact-tested-tree'
  printf 'tested-tree receipt: PR #%s merge-queue %s commit %s run %s base %s tree %s accepted for %s\n' \
    "$pr_number" "$mq_ref" "$canonical_sha" "$mq_run" "$parent_sha" "$canonical_tree" \
    "$canonical_sha"
  emit_outputs
  exit 0
}

fallback_or_mq() {
  local pr_reason="$1"
  if try_mq_receipt; then
    exit 0
  fi
  fallback "$pr_reason"
}

remote="${VERIFICATION_REMOTE:-origin}"
git remote get-url "$remote" >/dev/null 2>&1 || fallback 'verification-remote-unavailable'
receipt_ref="refs/tmp/tested-tree-receipt/${pr_number}"
if ! git fetch --quiet --no-tags --force "$remote" \
    "refs/pull/${pr_number}/head:${receipt_ref}"; then
  fallback_or_mq 'tested-head-ref-unavailable'
fi
fetched_head="$(git rev-parse --verify "${receipt_ref}^{commit}" 2>/dev/null)" \
  || fallback_or_mq 'tested-head-commit-unavailable'
[ "$fetched_head" = "$tested_head" ] || fallback_or_mq 'stale-tested-head'

tested_tree="$(git rev-parse "${tested_head}^{tree}")" \
  || fallback_or_mq 'tested-tree-unavailable'

receipt_match_mode='direct'
merge_base="$(git merge-base "$tested_head" "$parent_sha" 2>/dev/null || true)"
if [ "$merge_base" = "$parent_sha" ] && [ "$canonical_tree" = "$tested_tree" ]; then
  receipt_match_mode='direct'
else
  # PR CI builds and tests the PR head merged onto current main
  # (merge-onto-base.sh + checkout-merged-tree.sh). Accept that exact merged
  # tree when git merge-tree proves merging tested_head onto parent_sha
  # produces canonical_tree byte-for-byte and the PR receipt binds both.
  merge_out=''
  if ! merge_out="$(git merge-tree --write-tree "$parent_sha" "$tested_head" 2>/dev/null)"; then
    fallback_or_mq 'tested-base-parent-mismatch'
  fi
  computed_merged_tree="$(head -n 1 <<<"$merge_out")"
  if [[ ! "$computed_merged_tree" =~ ^[0-9a-f]{40}$ ]] || [ "$computed_merged_tree" != "$canonical_tree" ]; then
    fallback_or_mq 'tested-tree-mismatch'
  fi
  receipt_match_mode='merged'
fi

runs_json="$tmp/runs.json"
# Forgejo stores force-updated PR runs as pull_request_sync even though the API
# response normalizes them to pull_request, so bind here by head and workflow.
api_get "/actions/runs?head_sha=${tested_head}&workflow_id=ci.yaml&page=1&limit=100" \
  "$runs_json" || fallback 'tested-runs-unavailable'

if ! jq -e '
    .total_count | type == "number" and . >= 0 and . <= 100
  ' "$runs_json" >/dev/null; then
  fallback 'tested-runs-ambiguous'
fi

workflow_path="ci.yaml@refs/pull/${pr_number}/head"
native_ref="#${pr_number}"
if ! tested_run="$(jq -er \
  --arg head "$tested_head" \
  --arg path "$workflow_path" \
  --arg native_ref "$native_ref" '
    [
      .workflow_runs[]
      | select((.head_sha // .commit_sha) == $head)
      | select((.event // .trigger_event) == "pull_request")
      | select(
          .path == $path
          or (.workflow_id == "ci.yaml" and .prettyref == $native_ref)
        )
      | select(
          (.status == "completed" and .conclusion == "success")
          or (.status == "success" and (.conclusion // "success") == "success")
        )
    ]
    | sort_by(.id)
    | last
    | .id
    | select(type == "number" and . > 0)
    | tostring
  ' "$runs_json")"; then
  fallback_or_mq 'exact-head-run-not-successful'
fi

jobs_json="$tmp/jobs.json"
job_log="$tmp/required-verification.log"
receipt_json="$tmp/verification-receipt.json"
receipt_failure=''
read_required_job_receipt "$tested_run" "$tested_head" "$jobs_json" "$job_log" "$receipt_json" \
  || fallback "$receipt_failure"

if [ "$receipt_match_mode" = direct ]; then
  if ! jq -e \
      --arg repository "$repository" \
      --arg workflow "$workflow_path" \
      --argjson pr "$pr_number" \
      --argjson run "$tested_run" \
      --argjson attempt "$run_attempt" \
      --arg base "$parent_sha" \
      --arg head "$tested_head" \
      --arg tree "$tested_tree" '
        select(type == "object")
        | select(.schema == "codewire.ci-verification-receipt/v1")
        | select(.repository == $repository and .event == "pull_request")
        | select(.pull_request == $pr and .workflow_path == $workflow)
        | select(.run == {id: $run, attempt: $attempt, job: "Required verification"})
        | select(.source == {base_commit: $base, head_commit: $head, head_tree: $tree})
        | select(
            (keys | sort) == ["event", "pull_request", "repository", "run", "schema", "source", "workflow_path"]
            or (
              (keys | sort) == ["event", "merged", "pull_request", "repository", "run", "schema", "source", "workflow_path"]
              and .merged == {base_commit: $base, tree: $tree}
            )
          )
      ' "$receipt_json" >/dev/null; then
    fallback 'verification-receipt-mismatch'
  fi
else
  if ! jq -e \
      --arg repository "$repository" \
      --arg workflow "$workflow_path" \
      --argjson pr "$pr_number" \
      --argjson run "$tested_run" \
      --argjson attempt "$run_attempt" \
      --arg base "$parent_sha" \
      --arg head "$tested_head" \
      --arg head_tree "$tested_tree" \
      --arg merged_tree "$canonical_tree" '
        select(type == "object")
        | select(.schema == "codewire.ci-verification-receipt/v1")
        | select(.repository == $repository and .event == "pull_request")
        | select(.pull_request == $pr and .workflow_path == $workflow)
        | select(.run == {id: $run, attempt: $attempt, job: "Required verification"})
        | select(
            (.source | type == "object")
            and ((.source | keys | sort) == ["base_commit", "head_commit", "head_tree"])
            and (.source.base_commit | type == "string" and test("^[0-9a-f]{40}$"))
            and .source.head_commit == $head
            and .source.head_tree == $head_tree
          )
        | select(.merged == {base_commit: $base, tree: $merged_tree})
        | select((keys | sort) == ["event", "merged", "pull_request", "repository", "run", "schema", "source", "workflow_path"])
      ' "$receipt_json" >/dev/null; then
    fallback_or_mq 'verification-receipt-mismatch'
  fi
fi

receipt='accepted'
reason='exact-tested-tree'
printf 'tested-tree receipt: PR #%s head %s run %s base %s tree %s (%s) accepted for %s\n' \
  "$pr_number" "$tested_head" "$tested_run" "$parent_sha" "$canonical_tree" \
  "$receipt_match_mode" "$canonical_sha"
emit_outputs
