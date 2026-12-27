#!/usr/bin/env bash
# The pre-merge policy drift check (#3821): a Codewire tree against the
# boundaries other repositories own, before it merges, so a change one of them
# would refuse fails here and not at the next promotion or admission:
#   1. deploy main's hosted guards (render.py check-source-policy);
#   2. the placeholder check every Dev promotion makes, on Dev's effective
#      workloads as deploy main would render this tree (render.py
#      check-source-placeholders). A source value no release replaces, or the
#      netstack resolver moved out of its rule, stopped every Dev promotion on
#      2026-11-19 after #5460;
#   3. the sandbox Kyverno policy of every cluster the infrastructure
#      repository gives one, over the Pods the tree's sandbox goldens render
#      (kyverno-pods-from-goldens.py, beside this script). There must be at
#      least two, Dev and Production; this tree does not name them.
#
# SOURCE is a clean git checkout of the tree under test and is only read: the
# Pod builder is this script's sibling, never the tree's copy, and render.py
# refuses Kustomize inputs that are not local. DEPLOY and INFRA are checkouts of
# codewire/deploy main with full history and of the infrastructure
# repository's main, and KYVERNO the pinned CLI. CODEWIRE_IMAGE_REGISTRY is the
# hosted image registry a real render names.
#
# Usage: check-policy-drift.sh [--merge-onto REF] SOURCE DEPLOY INFRA KYVERNO
set -euo pipefail

fail() {
  printf '[check-policy-drift] ERROR: %s\n' "$*" >&2
  exit 1
}

merge_onto=''
if [[ "${1:-}" == '--merge-onto' ]]; then
  [[ $# -eq 6 ]] || {
    printf 'usage: check-policy-drift.sh [--merge-onto REF] SOURCE DEPLOY INFRA KYVERNO\n' >&2
    exit 2
  }
  merge_onto="$2"
  shift 2
fi
[[ $# -eq 4 ]] || {
  printf 'usage: check-policy-drift.sh [--merge-onto REF] SOURCE DEPLOY INFRA KYVERNO\n' >&2
  exit 2
}
readonly merge_onto
readonly source_tree="$1" deploy="$2" infra="$3" kyverno="$4"
readonly registry="${CODEWIRE_IMAGE_REGISTRY:-}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly here

if [[ -n "$merge_onto" && ! "$merge_onto" =~ ^[A-Za-z0-9._/-]+$ ]]; then
  fail "invalid --merge-onto ref: $merge_onto"
fi
[[ -d "$source_tree/.git" || -f "$source_tree/.git" ]] || fail 'SOURCE must be a git checkout'
[[ -f "$deploy/scripts/render.py" ]] || fail 'DEPLOY must be a codewire/deploy checkout'
[[ -x "$kyverno" ]] || fail 'KYVERNO must be the pinned kyverno CLI'
[[ -n "$registry" ]] || fail 'CODEWIRE_IMAGE_REGISTRY is not set'

work="$(mktemp -d "${TMPDIR:-/tmp}/check-policy-drift.XXXXXX")"
merged_worktree=''
cleanup() {
  if [[ -n "$merged_worktree" ]]; then
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -C "$source_tree" \
      worktree remove --force "$merged_worktree" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT

eval_tree="$source_tree"
if [[ -n "$merge_onto" ]]; then
  head_commit="$(git -c core.hooksPath=/dev/null -C "$source_tree" rev-parse --verify 'HEAD^{commit}')" ||
    fail 'SOURCE HEAD is not a commit'
  base_commit="$(git -c core.hooksPath=/dev/null -C "$source_tree" rev-parse --verify "${merge_onto}^{commit}")" ||
    fail "merge target $merge_onto is not in SOURCE checkout"
  if ! merge_out="$(git -c core.hooksPath=/dev/null -C "$source_tree" merge-tree --write-tree "$base_commit" "$head_commit")"; then
    fail "candidate ${head_commit:0:12} does not merge cleanly onto $merge_onto (${base_commit:0:12}); merge main into this branch and push"
  fi
  merged_tree_id="$(head -n 1 <<<"$merge_out")"
  [[ "$merged_tree_id" =~ ^[0-9a-f]{40}$ ]] || fail "unexpected merge-tree output: $merged_tree_id"
  merged_commit="$(
    GIT_AUTHOR_NAME='policy-drift' \
    GIT_AUTHOR_EMAIL='policy-drift@invalid' \
    GIT_COMMITTER_NAME='policy-drift' \
    GIT_COMMITTER_EMAIL='policy-drift@invalid' \
    git -c core.hooksPath=/dev/null -C "$source_tree" commit-tree "$merged_tree_id" \
      -p "$base_commit" -p "$head_commit" -m 'policy-drift merge evaluation'
  )"
  merged_worktree="$work/merged"
  git -c core.hooksPath=/dev/null -c core.fsmonitor=false -C "$source_tree" \
    worktree add --quiet --detach "$merged_worktree" "$merged_commit" ||
    fail 'cannot materialize merged candidate tree'
  eval_tree="$merged_worktree"
  printf '[check-policy-drift] evaluating candidate %s merged onto %s (%s) -> tree %s\n' \
    "${head_commit:0:12}" "$merge_onto" "${base_commit:0:12}" "${merged_tree_id:0:12}"
fi
readonly eval_tree
readonly goldens="$eval_tree/crates/codewire-orchestration/tests/fixtures/sandbox"

# The goldens are read from a pull request's tree: their directory must be
# that exact path in it, not a link to somewhere else on the runner. The
# builder opens each golden without following links.
[[ "$(realpath -e "$goldens")" == "$(realpath -e "$eval_tree")/crates/codewire-orchestration/tests/fixtures/sandbox" ]] ||
  fail 'the sandbox goldens directory is not a directory of the tree under test'

# The Pods land in dev-sandboxes, which both clusters label as a shared
# sandbox namespace; that label is what selects the policy's rules.
cat >"$work/values.yaml" <<'VALUES'
apiVersion: cli.kyverno.io/v1alpha1
kind: Value
metadata:
  name: values
namespaceSelector:
- name: dev-sandboxes
  labels:
    codewire.sh/runtime-scope: shared
VALUES

failed=0

# Run the two independent read-only deploy render.py checks concurrently and
# print their logs in deterministic order once both complete (#3013).
policy_rc=0
placeholders_rc=0
python3 -I -B "$deploy/scripts/render.py" check-source-policy \
  --source-directory "$eval_tree" --deploy-directory "$deploy" \
  >"$work/source-policy.out" 2>&1 &
pid_policy=$!
python3 -I -B "$deploy/scripts/render.py" check-source-placeholders \
  --source-directory "$eval_tree" --deploy-directory "$deploy" \
  >"$work/source-placeholders.out" 2>&1 &
pid_placeholders=$!
wait "$pid_policy" || policy_rc=$?
wait "$pid_placeholders" || placeholders_rc=$?

printf '[check-policy-drift] deploy hosted guards (codewire/deploy main)\n'
cat "$work/source-policy.out"
if [[ "$policy_rc" -ne 0 ]]; then
  printf '[check-policy-drift] REFUSED by codewire/deploy scripts/hosted_policy: land the deploy pull request that admits this change first, then rerun.\n' >&2
  failed=1
fi

printf '[check-policy-drift] Dev promotion placeholder check (codewire/deploy main)\n'
cat "$work/source-placeholders.out"
if [[ "$placeholders_rc" -ne 0 ]]; then
  printf '[check-policy-drift] REFUSED by codewire/deploy scripts/render.py: Dev'"'"'s next promotion would refuse this tree. Land the deploy pull request that admits the value first, or keep the value inside the rule deploy allows, then rerun.\n' >&2
  failed=1
fi

clusters=()
for policy in "$infra"/clusters/*/infrastructure/kyverno-policies/sandbox-runtime-security.yaml; do
  [[ -f "$policy" ]] || continue
  cluster="${policy#"$infra"/clusters/}"
  clusters+=("${cluster%%/*}")
done
[[ "${#clusters[@]}" -ge 2 ]] ||
  fail "the infrastructure repository has a sandbox policy for ${#clusters[@]} clusters; Dev and Production each need one"

# Bound Kyverno concurrency from CODEWIRE_CI_CPU_SHARE (never raw nproc on
# 61-vCPU Kata guests).
kyverno_jobs="${POLICY_DRIFT_KYVERNO_JOBS:-}"
if [[ ! "$kyverno_jobs" =~ ^[1-9][0-9]*$ ]]; then
  share=''
  if [[ -f "$here/../setup/cpu-share.sh" ]]; then
    # shellcheck source=scripts/ci/setup/cpu-share.sh
    source "$here/../setup/cpu-share.sh"
    share="$(ci_cpu_share)"
  fi
  if [[ "$share" =~ ^[1-9][0-9]*$ ]]; then
    kyverno_jobs=$(( share * 2 ))
  else
    kyverno_jobs=4
  fi
  (( kyverno_jobs >= 2 )) || kyverno_jobs=2
  (( kyverno_jobs <= 8 )) || kyverno_jobs=8
fi

mkdir -p "$work/kyverno-results"
case_clusters=()
case_policies=()
case_names=()
case_files=()

for cluster in "${clusters[@]}"; do
  policy="$infra/clusters/$cluster/infrastructure/kyverno-policies/sandbox-runtime-security.yaml"
  printf '[check-policy-drift] %s sandbox Kyverno policy (infrastructure main)\n' "$cluster"
  pods="$work/$cluster"
  python3 -I -B "$here/kyverno-pods-from-goldens.py" "$goldens" "$policy" "$registry" "$pods" >/dev/null ||
    fail "cannot build Pods from the sandbox goldens for $cluster"
  for case in "$pods"/*.json; do
    [[ -f "$case" ]] || continue
    case_clusters+=("$cluster")
    case_policies+=("$policy")
    case_names+=("$(basename "$case" .json)")
    case_files+=("$case")
  done
done

# Run kyverno apply across all clusters and cases in parallel, then evaluate
# verdicts in deterministic order so failures and hard errors are identical.
pids=()
for idx in "${!case_files[@]}"; do
  while (( ${#pids[@]} >= kyverno_jobs )); do
    wait -n || true
    alive=()
    for pid in "${pids[@]}"; do
      if kill -0 "$pid" 2>/dev/null; then
        alive+=("$pid")
      fi
    done
    pids=("${alive[@]}")
  done
  (
    "$kyverno" apply "${case_policies[$idx]}" \
      --resource "${case_files[$idx]}" \
      --values-file "$work/values.yaml" \
      >"$work/kyverno-results/$idx.out" 2>&1 || true
  ) &
  pids+=("$!")
done
for pid in "${pids[@]}"; do
  wait "$pid" || true
done

for idx in "${!case_files[@]}"; do
  cluster="${case_clusters[$idx]}"
  policy="${case_policies[$idx]}"
  name="${case_names[$idx]}"
  output="$(cat "$work/kyverno-results/$idx.out")"
  summary="$(grep -oE 'pass: [0-9]+, fail: [0-9]+, warn: [0-9]+, error: [0-9]+, skip: [0-9]+' <<<"$output" | tail -n 1)"
  [[ -n "$summary" ]] || fail "kyverno gave no result for $cluster/$name"
  read -r passed refused errors < <(sed -E 's/pass: ([0-9]+), fail: ([0-9]+), warn: [0-9]+, error: ([0-9]+).*/\1 \2 \3/' <<<"$summary")
  [[ "$errors" -eq 0 ]] || fail "kyverno errored on $cluster/$name"
  case "$name" in
    pass-*)
      if [[ "$refused" -ne 0 || "$passed" -eq 0 ]]; then
        printf '[check-policy-drift] REFUSED by infrastructure %s: %s is not admitted:\n%s\n' \
          "${policy#"$infra"/}" "${name#pass-}" "$(grep -E '^[0-9]+ - ' <<<"$output")" >&2
        printf '[check-policy-drift] land the infra pull request that admits this change first, then rerun.\n' >&2
        failed=1
      fi
      ;;
    deny-*)
      # A mutation the policy admits means the CLI is not evaluating it:
      # the check proves nothing, so it fails rather than passing.
      [[ "$refused" -gt 0 ]] || fail "$cluster admitted the control case $name; the policy evaluation is not trustworthy"
      ;;
    *) fail "unexpected case $name" ;;
  esac
done

[[ "$failed" -eq 0 ]] || exit 1
printf '[check-policy-drift] passed: deploy guards and all %d clusters admit this tree\n' "${#clusters[@]}"
