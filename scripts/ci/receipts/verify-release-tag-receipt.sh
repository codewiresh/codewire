#!/usr/bin/env bash
# Prove a release tag's commit passed successful exact-commit main CI. The
# tagged commit is canonical main or an ancestor of it, so main may move on
# while a release is cut. It also needs a green release dry run of the exact
# commit and, while RELEASE_REQUIRES_KIND below is true, a green Kind run of
# it; a push to main may defer both to a dispatch or the schedule. Every
# uncertainty returns a fallback receipt, which release selection refuses.
#
# The full receipt (no argument) adds the tag's signature in the caller's
# keyring and Dev acceptance, with the continuity Sandbox's Pod held through
# that delivery (#6095); a release tag push no longer asks for it, since
# it checks only local facts and release selection reverifies the rest (#2892).
# --source-evidence proves the source evidence alone: main CI on the exact
# commit, not superseded, verifying something, and the dry run (and Kind, while
# required) of that commit. --source-evidence --server-only proves main CI (and
# Kind, while required) without requiring cw-release-dry-run.yaml, because
# deploy-prod.yaml ships only Linux server images while cli-release.yaml retains
# the full --source-evidence CLI dry-run gate. Release selection composes it
# with the proofs it has elsewhere (#2892): verify-release-tag-ref.sh proves
# the signature, and promote-prod proves Dev acceptance.
set -euo pipefail

# Whether a release needs a green Kind run of the exact commit: the one switch.
# Temporary waiver while Kind CI is off (owner, 2026-10-25: "Yes, we're waiving
# KIND for now."; cited on #3013; the scheduled Kind run went off the same day,
# "Stop running the KIND suite right now... We'll deal with it later."). Main
# CI, the release dry run and Dev acceptance of the exact commit are still
# required. Set it back to true when Kind CI runs again; that restores the
# Kind requirement exactly as before.
RELEASE_REQUIRES_KIND=false

scope=full
if [ "$#" -eq 0 ]; then
  :
elif [ "$#" -eq 1 ] && [ "$1" = '--source-evidence' ]; then
  scope=source-evidence
elif [ "$#" -eq 2 ] && [ "$1" = '--source-evidence' ] && [ "$2" = '--server-only' ]; then
  scope=source-evidence-server-only
else
  printf 'usage: verify-release-tag-receipt.sh [--source-evidence [--server-only]]\n' >&2
  exit 2
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

receipt='fallback'
reason='unverified'
run_id=''
kind_run_id=''
dry_run_id=''
dev_run_id=''

emit_outputs() {
  printf 'release_tag_receipt=%s\nrelease_tag_scope=%s\nrelease_tag_reason=%s\nrelease_tag_run=%s\n' \
    "$receipt" "$scope" "$reason" "$run_id"
  printf 'release_tag_kind_run=%s\nrelease_tag_dry_run=%s\nrelease_tag_dev_acceptance_run=%s\n' \
    "$kind_run_id" "$dry_run_id" "$dev_run_id"
}

fallback() {
  reason="$1"
  if [ "$scope" = full ]; then
    printf 'release-tag receipt: full local verification required (%s)\n' "$reason" >&2
  else
    printf 'release-tag source evidence: not proven (%s)\n' "$reason" >&2
  fi
  emit_outputs
  exit 0
}

tag_ref="${PREFLIGHT_RELEASE_TAG_REF:-}"
tag_object="${PREFLIGHT_RELEASE_TAG_OBJECT_SHA:-}"
remote="${PREFLIGHT_PUSH_REMOTE_NAME:-}"

[[ "$tag_ref" =~ ^refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$ ]] \
  || fallback 'invalid-release-tag-ref'
[[ "$tag_object" =~ ^[0-9a-f]{40}$ ]] || fallback 'invalid-tag-object-sha'
[ -n "$remote" ] || fallback 'push-remote-unavailable'

# The canonical forge is GITHUB_SERVER_URL, set in every Forgejo job; a local
# caller sets it to the same Forgejo base URL.
server_url="${GITHUB_SERVER_URL:-}"
server_url="${server_url%/}"
[[ "$server_url" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] \
  || fallback 'GITHUB_SERVER_URL-unset-or-invalid'
forge_host="${server_url#https://}"

for required_tool in git jq curl; do
  command -v "$required_tool" >/dev/null 2>&1 \
    || fallback "${required_tool}-unavailable"
done

# Forgejo evidence is read from its REST API with GITEA_TOKEN: a job's own
# token in CI, or one the caller exports. The token
# leaves the environment at once and reaches curl only through a pipe: never
# argv, a file or output.
[ -n "${GITEA_TOKEN:-}" ] || fallback 'forgejo-token-unavailable'
forgejo_token="$GITEA_TOKEN"
unset GITEA_TOKEN

remote_url="$(git remote get-url "$remote" 2>/dev/null)" \
  || fallback 'push-remote-unavailable'
case "$remote_url" in
  "git@$forge_host:codewire/codewire.git"|"ssh://git@$forge_host/codewire/codewire.git"|"https://$forge_host/codewire/codewire.git"|"https://$forge_host/codewire/codewire")
    ;;
  *) fallback 'push-remote-not-canonical-gitea' ;;
esac

resolved_object="$(git rev-parse --verify "$tag_ref" 2>/dev/null)" \
  || fallback 'release-tag-unavailable'
[ "$resolved_object" = "$tag_object" ] || fallback 'release-tag-object-mismatch'
[ "$(git cat-file -t "$tag_object" 2>/dev/null)" = tag ] \
  || fallback 'release-tag-not-annotated'
if [ "$scope" = full ]; then
  if git cat-file tag "$tag_object" 2>/dev/null |
      grep -Fqx -- '-----BEGIN SSH SIGNATURE-----'; then
    receipt_allowed_signers="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../trust/allowed_signers"
    if [ -s "$receipt_allowed_signers" ]; then
      git -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen \
        -c "gpg.ssh.allowedSignersFile=$receipt_allowed_signers" \
        verify-tag "$tag_object" >/dev/null 2>&1 \
        || fallback 'release-tag-signature-invalid'
    else
      git -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen \
        verify-tag "$tag_object" >/dev/null 2>&1 \
        || fallback 'release-tag-signature-invalid'
    fi
  else
    git verify-tag "$tag_object" >/dev/null 2>&1 \
      || fallback 'release-tag-signature-invalid'
  fi
fi
tag_commit="$(git rev-parse --verify "${tag_object}^{commit}" 2>/dev/null)" \
  || fallback 'release-tag-commit-unavailable'

main_lines="$tmp/main-lines"
git ls-remote "$remote" refs/heads/main >"$main_lines" 2>/dev/null \
  || fallback 'canonical-main-unavailable'
[ "$(wc -l <"$main_lines")" -eq 1 ] || fallback 'canonical-main-ambiguous'
read -r main_sha main_ref <"$main_lines"
[[ "$main_sha" =~ ^[0-9a-f]{40}$ ]] && [ "$main_ref" = refs/heads/main ] \
  || fallback 'canonical-main-invalid'
# The tag names canonical main or a commit main already contains.
if [ "$tag_commit" != "$main_sha" ]; then
  if ! git cat-file -e "${main_sha}^{commit}" 2>/dev/null; then
    git fetch --quiet --no-tags "$remote" refs/heads/main >/dev/null 2>&1 \
      || fallback 'canonical-main-commit-unavailable'
    git cat-file -e "${main_sha}^{commit}" 2>/dev/null \
      || fallback 'canonical-main-commit-unavailable'
  fi
  git merge-base --is-ancestor "$tag_commit" "$main_sha" 2>/dev/null \
    || fallback 'release-tag-not-on-canonical-main'
fi

# api_get REPO PATH FILE: one Forgejo API read into FILE; anything but HTTP
# 200 fails. --disable comes first so no curlrc can trace, redirect or
# otherwise reuse the token, and the header arrives on curl's stdin from the
# printf builtin.
api_get() {
  local status
  status="$(printf 'header = "Authorization: token %s"\n' "$forgejo_token" |
    curl --disable --config - --silent --show-error \
    --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 \
    --output "$3" --write-out '%{http_code}' \
    "$server_url/api/v1/repos/$1$2" 2>/dev/null)" || return 1
  [ "$status" = 200 ]
}

# The run fields the checks below read, in one shape for a listed run and a
# viewed one: Forgejo's commit_sha, workflow_id, prettyref and created.
readonly run_fields='{id, head_sha: .commit_sha, workflow: .workflow_id, status, event, ref: .prettyref, created}'

# jq's epoch: seconds since the epoch of an RFC 3339 time, such as a run's
# created; nothing when it is not shaped like one, and null when it names no
# real date (2099-13-45), which fromdateiso8601 would otherwise fail on.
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

# list_runs reads one page of this many runs; a check that a page is full
# reads it too.
readonly runs_page_size=50

# list_runs REPO QUERY FILE: the runs QUERY selects, newest first.
list_runs() {
  api_get "$1" "/actions/runs?$2&page=1&limit=$runs_page_size" "$3.raw" || return 1
  jq "{schema_version: 1, runs: [.workflow_runs[] | $run_fields]}" "$3.raw" >"$3" 2>/dev/null
}

# view_run REPO RUN FILE: the run and its jobs, read once into FILE.
view_run() {
  local repo="$1" run="$2" file="$3"
  [ -s "$file" ] && return 0
  api_get "$repo" "/actions/runs/$run" "$file.run" || return 1
  # Forgejo lists every job of a run at once, unpaginated.
  api_get "$repo" "/actions/runs/$run/jobs" "$file.jobs" || return 1
  jq -n --slurpfile run "$file.run" --slurpfile jobs "$file.jobs" "
      {schema_version: 1,
       run: (\$run[0] | $run_fields),
       jobs: (\$jobs[0] | sort_by(.id) | map({id, run_id, name, status, attempt}))}
    " >"$file" 2>/dev/null
}

# Main CI must be the tagged commit's latest push run of ci.yaml on main,
# with a green Required verification job, and it must have verified: a run that started after main
# moved on is superseded, dispatches no capability group and still reports
# green. A scheduled run that a push to main registered is listed with event
# push too; its selection log says classification=scheduled, and it is never
# the push run. While a push to main defers Kind and the release dry run
# (owner decision 2026-10-20, scripts/ci/select/main-push-switch.sh), the
# exact commit also needs a green four-target dry run and, while
# RELEASE_REQUIRES_KIND is true, a green Kind run of ci.yaml, from a push, a
# dispatch or a schedule. Dev evidence is read from
# the deploy-owned promotion itself: a green promote-dev run whose release
# commit job and acceptance job both checked out this exact source, and whose
# acceptance job saw the continuity Sandbox keep its Pod (#6095).
readonly source_repo=codewire/codewire deploy_repo=codewire/deploy
runs_json="$tmp/runs.json"
list_runs "$source_repo" "head_sha=$tag_commit&workflow_id=ci.yaml" "$runs_json" \
  || fallback 'exact-main-runs-unavailable'
jq -e '.schema_version == 1 and (.runs | type == "array")' \
  "$runs_json" >/dev/null 2>&1 || fallback 'exact-main-runs-ambiguous'

# job_log REPO VIEW NAME FILE: the whole log of the viewed run's one job
# called NAME, at the attempt whose status the view shows, carriage returns
# removed. Read into a file before matching: a pipeline ending in grep -q can
# stop reading early and fail the writer under pipefail.
job_log() {
  local repo="$1" view="$2" name="$3" file="$4" job attempt
  read -r job attempt < <(jq -r --arg name "$name" '
      [.jobs[] | select(.name == $name)] | select(length == 1) | .[0] | "\(.id) \(.attempt)"
    ' "$view") || return 1
  [[ "$job" =~ ^[1-9][0-9]*$ && "$attempt" =~ ^[1-9][0-9]*$ ]] || return 1
  api_get "$repo" "/actions/jobs/$job/logs?attempt=$attempt" "$file.raw" || return 1
  tr -d '\r' <"$file.raw" >"$file"
}

# The latest push run: the newest run listed with event push whose selection
# log does not show a scheduled run.
run_view=''
selection_log=''
while read -r candidate; do
  [[ "$candidate" =~ ^[1-9][0-9]*$ ]] || continue
  candidate_view="$tmp/ci-view-$candidate.json"
  view_run "$source_repo" "$candidate" "$candidate_view" || fallback 'exact-main-jobs-unavailable'
  candidate_log="$tmp/ci-selection-$candidate.log"
  job_log "$source_repo" "$candidate_view" 'Verification selection' "$candidate_log" \
    || fallback 'exact-main-selection-unavailable'
  if grep -Eq '^[0-9T:.-]+Z classification=scheduled$' "$candidate_log"; then
    continue
  fi
  run_id="$candidate"
  run_view="$candidate_view"
  selection_log="$candidate_log"
  break
done < <(jq -r --arg head "$tag_commit" '
    [
      .runs[]
      | select(
          .head_sha == $head
          and .workflow == "ci.yaml"
          and .event == "push"
          and .ref == "main"
          and (.id | type == "number" and . > 0)
        )
      | .id
    ]
    | sort | reverse | .[]
  ' "$runs_json")
[ -n "$run_id" ] || fallback 'exact-main-ci-not-successful'
jq -e --arg id "$run_id" '
    [.runs[] | select((.id | tostring) == $id)] | length == 1 and .[0].status == "success"
  ' "$runs_json" >/dev/null 2>&1 || fallback 'exact-main-ci-not-successful'

if ! jq -e --arg head "$tag_commit" --argjson id "$run_id" '
    .schema_version == 1
    and .run.id == $id
    and .run.head_sha == $head
    and .run.workflow == "ci.yaml"
    and .run.event == "push"
    and .run.status == "success"
    and ([.jobs[] | select(.name == "Required verification")]
      | length == 1 and .[0].status == "success")
  ' "$run_view" >/dev/null 2>&1; then
  fallback 'required-verification-not-successful'
fi

# Not superseded: the selection job's own log is readable (it records the
# selection it made) and names no superseding commit.
grep -Eq '^[0-9T:.-]+Z selection=\|valid:v3\|' "$selection_log" \
  || fallback 'exact-main-selection-unavailable'
if grep -Eq "^[0-9T:.-]+Z (superseded by [0-9a-f]{40}: main's queued run verifies|superseded main commit: no capability group is dispatched)" \
    "$selection_log"; then
  fallback 'exact-main-ci-superseded'
fi
# And it verified: a selected capability group ran green, or Required
# verification accepted the exact tree an earlier PR run verified.
if ! jq -e '
    [.jobs[]
      | select(.status == "success")
      | select(
          (.name | IN(
            "CW release-assets verification", "Container contract verification",
            "Policy verification", "Contracts verification", "Standard verification",
            "Tooling / delivery contract verification", "Compile every Rust target",
            "Build test archives", "Rust checks",
            "Rust / transport packages", "Rust / transport feature graphs",
            "Rust / transport verification", "Database verification",
            "Service control-plane verification", "Service runtime-plane verification"))
          or (.name | startswith("Design fixtures verification ("))
          or (.name | startswith("Rust / transport packages ("))
          or (.name | startswith("Edge / Kind verification ("))
        )]
    | length > 0
  ' "$run_view" >/dev/null 2>&1; then
  required_log="$tmp/required.log"
  if ! { job_log "$source_repo" "$run_view" 'Required verification' "$required_log" \
      && grep -Eq '^[0-9T:.-]+Z required verification: exact tested tree from PR #[1-9][0-9]* run [1-9][0-9]* accepted$' \
        "$required_log"; }; then
    fallback 'exact-main-ci-verified-nothing'
  fi
fi

# successful_runs FILE WORKFLOW: the exact commit's successful runs of
# WORKFLOW on main from a push, a dispatch or a schedule, newest first.
successful_runs() {
  jq -r --arg head "$tag_commit" --arg workflow "$2" '
      [
        .runs[]
        | select(
            .head_sha == $head
            and .workflow == $workflow
            and (.event | IN("push", "workflow_dispatch", "schedule"))
            and .ref == "main"
            and .status == "success"
            and (.id | type == "number" and . > 0)
          )
        | .id
      ]
      | sort | reverse | .[]
    ' "$1"
}

# Kind and the dry run may also come from a dispatch of main that verified the
# exact commit while main stood later (scripts/ci/select/dispatch-source.sh).
# Forgejo reports a dispatched run's event field empty, so these runs are
# listed with the server's own event filter, never matched by that field.
# dispatched_runs WORKFLOW FILE: the successful dispatches of WORKFLOW on main
# whose head is the exact commit or descends from it, newest first.
dispatched_runs() {
  local id head
  list_runs "$source_repo" "workflow_id=$1&event=workflow_dispatch" "$2" || return 1
  jq -e '.schema_version == 1 and (.runs | type == "array")' "$2" >/dev/null 2>&1 || return 1
  jq -r --arg workflow "$1" '
      [.runs[]
        | select(.workflow == $workflow and .ref == "main" and .status == "success"
            and (.id | type == "number" and . > 0) and (.head_sha | test("^[0-9a-f]{40}$")))]
      | sort_by(.id) | reverse | .[] | "\(.id) \(.head_sha)"
    ' "$2" >"$2.ids" || return 1
  while read -r id head; do
    [ "$head" = "$tag_commit" ] || git merge-base --is-ancestor "$tag_commit" "$head" 2>/dev/null || continue
    printf '%s\n' "$id"
  done <"$2.ids"
}

# candidates EXACT_FILE WORKFLOW DISPATCHED_FILE: both lists, newest first, once each.
candidates() {
  { successful_runs "$1" "$2"; cat "$3"; } | sort -rnu
}

# verified_source VIEW JOB: the run verified the exact commit. JOB, which chose
# the commit (dispatch-source.sh), logged no source line and the run is of the
# exact commit, or logged exactly one, naming the exact commit and the run's
# own head.
verified_source() {
  local view="$1" job="$2" head log lines
  head="$(jq -r '.run.head_sha' "$view")" || return 1
  [[ "$head" =~ ^[0-9a-f]{40}$ ]] || return 1
  log="$view.source.log"
  job_log "$source_repo" "$view" "$job" "$log" || return 1
  lines="$(grep -Ec '^[0-9T:.-]+Z dispatch source: ' "$log")" || true
  case "$lines" in
    0) [ "$head" = "$tag_commit" ] ;;
    1) grep -Eq "^[0-9T:.-]+Z dispatch source: $tag_commit on main $head\$" "$log" ;;
    *) return 1 ;;
  esac
}

# Kind, while RELEASE_REQUIRES_KIND is true: a successful ci.yaml run that
# verified the exact commit, in which at least one Edge / Kind verification
# shard ran and every shard that ran succeeded. While it is false, no Kind run
# is read and the receipt reports none.
if [ "$RELEASE_REQUIRES_KIND" = true ]; then
  dispatched_runs ci.yaml "$tmp/ci-dispatches.json" >"$tmp/ci-dispatched" \
    || fallback 'dispatched-kind-runs-unavailable'
  while read -r candidate; do
    [[ "$candidate" =~ ^[1-9][0-9]*$ ]] || continue
    candidate_view="$tmp/ci-view-$candidate.json"
    view_run "$source_repo" "$candidate" "$candidate_view" || continue
    jq -e --argjson id "$candidate" '
        .schema_version == 1
        and .run.id == $id
        and .run.workflow == "ci.yaml"
        and .run.status == "success"
        and ([.jobs[]
            | select(.name | startswith("Edge / Kind verification ("))
            | select(.status != "skipped")]
          | length > 0 and all(.[]; .status == "success"))
      ' "$candidate_view" >/dev/null 2>&1 || continue
    verified_source "$candidate_view" 'Verification selection' || continue
    kind_run_id="$candidate"
    break
  done < <(candidates "$runs_json" ci.yaml "$tmp/ci-dispatched")
  [ -n "$kind_run_id" ] || fallback 'exact-commit-kind-not-verified'
  kind_evidence="Kind run $kind_run_id"
else
  [ "$RELEASE_REQUIRES_KIND" = false ] || fallback 'release-kind-switch-invalid'
  kind_evidence='Kind waived'
fi

# The release dry run: a successful cw-release-dry-run.yaml run that verified
# the exact commit, or an ancestor on main when neither cw-release-dry-run.yaml
# push paths nor cw_release.py source inputs changed since that ancestor. The
# run's assembly job must verify the unsigned four-target delivery and its Mac
# must walk a local VM with that run's cw and runtime. A superseded or deferred
# run skips that verification and does not count, and neither does a run whose
# Mac walk was skipped or did not print its test's own pass line: a walk that
# did not run is never green (#5253).
dry_run_verified_commit() {
  local view="$1" head log lines line
  head="$(jq -r '.run.head_sha' "$view")" || return 1
  [[ "$head" =~ ^[0-9a-f]{40}$ ]] || return 1
  log="$view.source.log"
  if [ ! -s "$log" ]; then
    job_log "$source_repo" "$view" 'Refuse anything but protected main' "$log" || return 1
  fi
  lines="$(grep -Ec '^[0-9T:.-]+Z dispatch source: ' "$log")" || true
  case "$lines" in
    0) printf '%s\n' "$head" ;;
    1)
      line="$(grep -E '^[0-9T:.-]+Z dispatch source: [0-9a-f]{40} on main [0-9a-f]{40}$' "$log" || true)"
      [[ "$line" =~ dispatch\ source:\ ([0-9a-f]{40})\ on\ main\ ([0-9a-f]{40})$ ]] || return 1
      [ "${BASH_REMATCH[2]}" = "$head" ] || return 1
      printf '%s\n' "${BASH_REMATCH[1]}"
      ;;
    *) return 1 ;;
  esac
}

dry_run_verified_assembly_and_walk() {
  local candidate="$1" view="$2" assemble_log walk_log
  assemble_log="$tmp/dry-assemble-$candidate.log"
  job_log "$source_repo" "$view" 'Assemble and verify the unsigned four-target delivery' \
    "$assemble_log" || return 1
  grep -Eq '^[0-9T:.-]+Z cw-release: verified targets=4 version=v[0-9.]+ runtime_equal=true signed=false$' \
    "$assemble_log" || return 1
  if grep -Eq "^[0-9T:.-]+Z main is now [0-9a-f]{40}; the queued dry run of [0-9a-f]{40} builds this commit's changes$" \
      "$assemble_log"; then
    return 1
  fi
  walk_log="$tmp/dry-walk-$candidate.log"
  if ! jq -e '[.jobs[] | select(.name == "Walk a local VM on the Mac")]
        | length == 1 and .[0].status == "success"' "$view" >/dev/null 2>&1 \
      || ! job_log "$source_repo" "$view" 'Walk a local VM on the Mac' "$walk_log" \
      || ! grep -Eq '^[0-9T:.-]+Z local-vm: all checks PASS$' "$walk_log"; then
    mac_walk_missing=true
    return 1
  fi
  return 0
}

# Prepare the dry-run pathspecs and cw_release.py module from the tagged commit
# itself so ancestor reuse fails closed unless every CLI, local-runtime, and
# release-packaging input is byte-identical between ancestor and tag_commit.
dry_run_ancestor_ready=false
dry_run_pathspecs=()
dry_run_cw_module="$tmp/scripts/ci/release/cw_release.py"
prepare_dry_run_ancestor_inputs() {
  local workflow_file="$tmp/tag-dry-run.yaml" pattern
  command -v python3 >/dev/null 2>&1 || return 1
  mkdir -p "$(dirname "$dry_run_cw_module")"
  git show "$tag_commit:.gitea/workflows/cw-release-dry-run.yaml" >"$workflow_file" 2>/dev/null || return 1
  git show "$tag_commit:scripts/ci/release/cw_release.py" >"$dry_run_cw_module" 2>/dev/null || return 1
  [ -s "$workflow_file" ] && [ -s "$dry_run_cw_module" ] || return 1
  dry_run_pathspecs=()
  while IFS= read -r pattern; do
    [ -n "$pattern" ] || continue
    dry_run_pathspecs+=(":(glob)$pattern")
  done < <(
    awk '
      /^    paths:$/ { scope = 1; next }
      scope && /^      - / { line = substr($0, 9); gsub(/^'\''|'\''$/, "", line); print line; next }
      scope { exit }
    ' "$workflow_file"
  )
  [ "${#dry_run_pathspecs[@]}" -gt 0 ] || return 1
  dry_run_ancestor_ready=true
}

dry_run_inputs_unchanged() {
  local ancestor="$1" target="$2" changed
  [ "$dry_run_ancestor_ready" = true ] || return 1
  changed="$(git diff --no-renames --name-only "$ancestor" "$target" -- "${dry_run_pathspecs[@]}" 2>/dev/null)" \
    || return 1
  [ -z "$changed" ] || return 1
  python3 - "$dry_run_cw_module" "$ancestor" "$target" <<'PY' >/dev/null 2>&1
import importlib.util
import subprocess
import sys

spec = importlib.util.spec_from_file_location("tag_cw_release", sys.argv[1])
if spec is None or spec.loader is None:
    raise SystemExit(1)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
pathspecs = list(module.SOURCE_PATHSPEC)
if not pathspecs:
    raise SystemExit(1)
out = subprocess.check_output(
    ["git", "diff", "--no-renames", "--name-only", "-z", sys.argv[2], sys.argv[3], "--", *pathspecs]
)
for raw in out.split(b"\0"):
    if not raw:
        continue
    if not module.is_excluded_non_cli_source(raw.decode("utf-8")):
        raise SystemExit(1)
PY
}

if [ "$scope" = source-evidence-server-only ]; then
  dry_run_evidence='CLI dry run deferred to cli-release'
else
  mac_walk_missing=false
  dry_run_verified_sha=''
  dry_runs_json="$tmp/dry-runs.json"
  list_runs "$source_repo" "head_sha=$tag_commit&workflow_id=cw-release-dry-run.yaml" "$dry_runs_json" \
    || fallback 'exact-commit-dry-runs-unavailable'
  jq -e '.schema_version == 1 and (.runs | type == "array")' \
    "$dry_runs_json" >/dev/null 2>&1 || fallback 'exact-commit-dry-runs-unavailable'
  dispatched_runs cw-release-dry-run.yaml "$tmp/dry-dispatches.json" >"$tmp/dry-dispatched" \
    || fallback 'exact-commit-dry-runs-unavailable'
  while read -r candidate; do
    [[ "$candidate" =~ ^[1-9][0-9]*$ ]] || continue
    candidate_view="$tmp/dry-view-$candidate.json"
    view_run "$source_repo" "$candidate" "$candidate_view" || continue
    jq -e --argjson id "$candidate" '
        .schema_version == 1
        and .run.id == $id
        and .run.workflow == "cw-release-dry-run.yaml"
        and .run.status == "success"
        and ([.jobs[] | select(.name == "Assemble and verify the unsigned four-target delivery")]
          | length == 1 and .[0].status == "success")
      ' "$candidate_view" >/dev/null 2>&1 || continue
    verified_source "$candidate_view" 'Refuse anything but protected main' || continue
    dry_run_verified_assembly_and_walk "$candidate" "$candidate_view" || continue
    dry_run_id="$candidate"
    dry_run_verified_sha="$tag_commit"
    break
  done < <(candidates "$dry_runs_json" cw-release-dry-run.yaml "$tmp/dry-dispatched")
  if [ -z "$dry_run_id" ] && prepare_dry_run_ancestor_inputs; then
    ancestor_dry_runs_json="$tmp/ancestor-dry-runs.json"
    if list_runs "$source_repo" 'workflow_id=cw-release-dry-run.yaml&status=success' "$ancestor_dry_runs_json" \
        && jq -e '.schema_version == 1 and (.runs | type == "array")' "$ancestor_dry_runs_json" >/dev/null 2>&1; then
      while read -r candidate; do
        [[ "$candidate" =~ ^[1-9][0-9]*$ ]] || continue
        candidate_view="$tmp/dry-view-$candidate.json"
        view_run "$source_repo" "$candidate" "$candidate_view" || continue
        jq -e --argjson id "$candidate" '
            .schema_version == 1
            and .run.id == $id
            and .run.workflow == "cw-release-dry-run.yaml"
            and .run.ref == "main"
            and .run.status == "success"
            and ([.jobs[] | select(.name == "Assemble and verify the unsigned four-target delivery")]
              | length == 1 and .[0].status == "success")
          ' "$candidate_view" >/dev/null 2>&1 || continue
        verified_commit="$(dry_run_verified_commit "$candidate_view")" || continue
        [ "$verified_commit" != "$tag_commit" ] || continue
        git cat-file -e "${verified_commit}^{commit}" 2>/dev/null || continue
        git merge-base --is-ancestor "$verified_commit" "$tag_commit" 2>/dev/null || continue
        dry_run_inputs_unchanged "$verified_commit" "$tag_commit" || continue
        dry_run_verified_assembly_and_walk "$candidate" "$candidate_view" || continue
        dry_run_id="$candidate"
        dry_run_verified_sha="$verified_commit"
        break
      done < <(jq -r '
          [.runs[]
            | select(.workflow == "cw-release-dry-run.yaml" and .ref == "main" and .status == "success"
                and (.id | type == "number" and . > 0))
            | .id]
          | sort | reverse | .[]
        ' "$ancestor_dry_runs_json")
    fi
  fi
  if [ -z "$dry_run_id" ]; then
    [ "$mac_walk_missing" = false ] || fallback 'exact-commit-dry-run-mac-walk-not-walked'
    fallback 'exact-commit-dry-run-not-verified'
  fi
  dry_run_evidence="dry run $dry_run_id"
  if [ "$dry_run_verified_sha" != "$tag_commit" ]; then
    dry_run_evidence="dry run $dry_run_id (unchanged CLI/runtime inputs since $dry_run_verified_sha)"
  fi
fi

# The source evidence is complete here.
if [ "$scope" = source-evidence ] || [ "$scope" = source-evidence-server-only ]; then
  receipt='accepted'
  if [ "$tag_commit" = "$main_sha" ]; then
    reason='tag-at-exact-green-main-source-evidence'
  else
    reason='tag-on-main-at-exact-green-commit-source-evidence'
  fi
  if [ "$scope" = source-evidence-server-only ]; then
    reason="${reason}-server-only"
  fi
  printf 'release-tag source evidence: %s peels to %s on canonical main %s (CI run %s; %s; %s)\n' \
    "$tag_ref" "$tag_commit" "$main_sha" "$run_id" "$kind_evidence" "$dry_run_evidence"
  emit_outputs
  exit 0
fi

deploy_runs="$tmp/deploy-runs.json"
list_runs "$deploy_repo" 'workflow_id=promote-dev.yaml&status=success' "$deploy_runs" \
  || fallback 'dev-acceptance-runs-unavailable'
jq -e '.schema_version == 1 and (.runs | type == "array")' \
  "$deploy_runs" >/dev/null 2>&1 || fallback 'dev-acceptance-runs-ambiguous'
# Both the release commit job and the acceptance job check out the exact
# source they use; the workflow requires the smoke source to equal the
# promoted runtime source. Re-dispatches of an existing release keep both.
checkout_line="^[0-9T:.-]+Z Checked out exact Codewire source ${tag_commit}\$"
readonly commit_job='Commit one complete dev release'
readonly acceptance_job='Run exact-source Dev acceptance smokes'
while read -r candidate; do
  [[ "$candidate" =~ ^[1-9][0-9]*$ ]] || continue
  view="$tmp/deploy-view-$candidate.json"
  view_run "$deploy_repo" "$candidate" "$view" || continue
  jq -e --argjson id "$candidate" --arg commit "$commit_job" --arg acceptance "$acceptance_job" '
      .schema_version == 1
      and .run.id == $id
      and .run.workflow == "promote-dev.yaml"
      and .run.ref == "main"
      and .run.status == "success"
      and (.jobs | length > 0)
      and all(.jobs[]; .status == "success")
      and ([.jobs[] | select(.name == $commit)] | length == 1)
      and ([.jobs[] | select(.name == $acceptance)] | length == 1)
    ' "$view" >/dev/null 2>&1 || continue
  commit_text="$tmp/deploy-$candidate-commit.txt"
  acceptance_text="$tmp/deploy-$candidate-acceptance.txt"
  if ! { job_log "$deploy_repo" "$view" "$commit_job" "$commit_text" \
      && grep -Eq "$checkout_line" "$commit_text" \
      && job_log "$deploy_repo" "$view" "$acceptance_job" "$acceptance_text" \
      && grep -Eq "$checkout_line" "$acceptance_text"; }; then
    continue
  fi
  dev_run_id="$candidate"
  break
done < <(jq -r '
    [.runs[] | select(.workflow == "promote-dev.yaml" and .status == "success") | .id]
    | sort | reverse | .[]
  ' "$deploy_runs")
[ -n "$dev_run_id" ] || fallback 'exact-source-dev-acceptance-not-successful'

# Pod continuity (#6095). promote-dev's acceptance job reads the long-lived
# continuity Sandbox's Pod after the delivery converged and prints exactly one
# line: `held`, `replaced cause=...` or `not-observed reason=...` (a planned
# node window reads `not-observed reason=planned-...`). A candidate needs
# positive evidence:
# - no promote-dev run of this source logged `replaced`. promote-dev fails
#   such a run, so the run accepted above may be a later green one that hides
#   it. The newest failed and cancelled runs, one page of each as above, are
#   read too; a run whose release commit job checked out this source is this
#   source's. A run created before the source's commit time cannot have
#   delivered it and is not read, so an old run whose log has expired blocks
#   nothing; a run whose creation time does not parse is read. A full page
#   may hide a run of this source on the next page when any of its runs'
#   creation times does not parse or the earliest is at or after the
#   source's commit time, so it refuses rather than paging on. The earliest
#   is taken over the whole page, whatever order the API lists it in;
# - the accepted run was created at or after the source's commit time;
# - the accepted run logged `held` and no other result. A missing line or
#   `not-observed` is no evidence, so a release waits for a held delivery.
readonly continuity_line='^[0-9T:.-]+Z \[dev-acceptance\] pod-continuity '
source_time="$(git show -s --format=%ct "$tag_commit" 2>/dev/null)" \
  || fallback 'release-tag-commit-unavailable'
[[ "$source_time" =~ ^[0-9]+$ ]] || fallback 'release-tag-commit-unavailable'
# The accepted run cannot predate its source. The source's commit time anchors
# the search below, so a commit dated in the future would otherwise move that
# anchor past every real run. A creation time that does not parse refuses too.
jq -e --argjson since "$source_time" "$jq_epoch"'
    [.run.created | strings | epoch][0] as $created
    | $created != null and $created >= $since
  ' "$tmp/deploy-view-$dev_run_id.json" >/dev/null 2>&1 \
  || fallback 'dev-acceptance-before-source'
logged_replaced() { # LOG
  grep -Eq "${continuity_line}replaced( |\$)" "$1"
}
# check_prior_acceptance_attempts VIEW PREFIX: when the acceptance job ran
# more than once, an earlier attempt may have logged a replaced Pod before a
# rerun on the already-replaced Pod passed (#6095). Read every prior attempt
# and fail closed if any log is unreadable or logged replaced.
check_prior_acceptance_attempts() {
  local view="$1" prefix="$2" job attempt prior prior_log
  read -r job attempt < <(jq -r --arg name "$acceptance_job" '
      [.jobs[] | select(.name == $name)] | select(length == 1) | .[0] | "\(.id) \(.attempt)"
    ' "$view") || fallback 'dev-acceptance-runs-unavailable'
  [[ "$job" =~ ^[1-9][0-9]*$ && "$attempt" =~ ^[1-9][0-9]*$ ]] \
    || fallback 'dev-acceptance-runs-unavailable'
  if (( attempt > 1 )); then
    for (( prior = 1; prior < attempt; prior++ )); do
      prior_log="$prefix-att$prior.txt"
      api_get "$deploy_repo" "/actions/jobs/$job/logs?attempt=$prior" "$prior_log.raw" \
        || fallback 'dev-acceptance-runs-unavailable'
      tr -d '\r' <"$prior_log.raw" >"$prior_log"
      if logged_replaced "$prior_log"; then
        fallback 'dev-pod-replaced'
      fi
    done
  fi
}
if logged_replaced "$tmp/deploy-$dev_run_id-acceptance.txt"; then
  fallback 'dev-pod-replaced'
fi
check_prior_acceptance_attempts "$tmp/deploy-view-$dev_run_id.json" "$tmp/deploy-$dev_run_id-acceptance"
for status in failure cancelled; do
  other_runs="$tmp/deploy-runs-$status.json"
  list_runs "$deploy_repo" "workflow_id=promote-dev.yaml&status=$status" "$other_runs" \
    || fallback 'dev-acceptance-runs-unavailable'
  jq -e '.schema_version == 1 and (.runs | type == "array")' \
    "$other_runs" >/dev/null 2>&1 || fallback 'dev-acceptance-runs-ambiguous'
  jq -e --argjson page "$runs_page_size" --argjson since "$source_time" "$jq_epoch"'
      (.runs | length) < $page
      or ([.runs[] | [.created | strings | epoch][0]] as $created
        | all($created[]; . != null) and ($created | min) < $since)
    ' "$other_runs" >/dev/null 2>&1 || fallback 'dev-acceptance-runs-truncated'
  # The runs to read, listed into a file first: a jq that fails here must
  # refuse, not leave nothing to read.
  candidates="$tmp/deploy-candidates-$status.txt"
  jq -r --arg status "$status" --argjson since "$source_time" "$jq_epoch"'
      [.runs[]
        | select(.workflow == "promote-dev.yaml" and .status == $status)
        | select(([.created | strings | epoch][0]) as $created
            | $created == null or $created >= $since)
        | .id]
      | sort | reverse | .[]
    ' "$other_runs" >"$candidates" 2>/dev/null || fallback 'dev-acceptance-runs-ambiguous'
  while read -r candidate; do
    [[ "$candidate" =~ ^[1-9][0-9]*$ ]] || continue
    view="$tmp/deploy-view-$candidate.json"
    view_run "$deploy_repo" "$candidate" "$view" || fallback 'dev-acceptance-runs-unavailable'
    # Only a run whose acceptance job started can have logged a result, and
    # that job starts only after the release commit job succeeded.
    jq -e --arg commit "$commit_job" --arg acceptance "$acceptance_job" '
        ([.jobs[] | select(.name == $commit)] | length == 1 and .[0].status == "success")
        and ([.jobs[] | select(.name == $acceptance)]
          | length == 1 and (.[0].status | IN("success", "failure", "cancelled")))
      ' "$view" >/dev/null 2>&1 || continue
    commit_text="$tmp/deploy-$candidate-commit.txt"
    acceptance_text="$tmp/deploy-$candidate-acceptance.txt"
    job_log "$deploy_repo" "$view" "$commit_job" "$commit_text" \
      || fallback 'dev-acceptance-runs-unavailable'
    grep -Eq "$checkout_line" "$commit_text" || continue
    job_log "$deploy_repo" "$view" "$acceptance_job" "$acceptance_text" \
      || fallback 'dev-acceptance-runs-unavailable'
    if logged_replaced "$acceptance_text"; then
      fallback 'dev-pod-replaced'
    fi
    check_prior_acceptance_attempts "$view" "$tmp/deploy-$candidate-acceptance"
  done <"$candidates"
done
continuity_results="$(grep -Ec "$continuity_line" "$tmp/deploy-$dev_run_id-acceptance.txt")" || true
if [ "$continuity_results" != 1 ] \
    || ! grep -Eq "${continuity_line}held\$" "$tmp/deploy-$dev_run_id-acceptance.txt"; then
  fallback 'dev-pod-continuity-not-observed'
fi

receipt='accepted'
if [ "$tag_commit" = "$main_sha" ]; then
  reason='signed-tag-at-exact-green-deployed-main'
  printf 'release-tag receipt: %s peels to green canonical main %s (CI run %s; %s; %s; Dev acceptance run %s)\n' \
    "$tag_ref" "$main_sha" "$run_id" "$kind_evidence" "$dry_run_evidence" "$dev_run_id"
else
  reason='signed-tag-on-main-at-exact-green-deployed-commit'
  printf 'release-tag receipt: %s peels to %s, green and deployed, on canonical main %s (CI run %s; %s; %s; Dev acceptance run %s)\n' \
    "$tag_ref" "$tag_commit" "$main_sha" "$run_id" "$kind_evidence" "$dry_run_evidence" "$dev_run_id"
fi
emit_outputs
