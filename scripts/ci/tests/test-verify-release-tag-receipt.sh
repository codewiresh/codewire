#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CHECKED_IN="$ROOT/scripts/ci/receipts/verify-release-tag-receipt.sh"
mkdir -p "$ROOT/.tmp"
TMP="$(mktemp -d "$ROOT/.tmp/release-tag-receipt.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

fail() {
  printf '[test-verify-release-tag-receipt] ERROR: %s\n' "$*" >&2
  exit 1
}

# The one switch, RELEASE_REQUIRES_KIND (owner, 2026-10-25, #3013). The
# checked-in receipt sets it once, to true or false; each case below runs a
# copy set to the value it describes, so the cases hold whichever is checked
# in. CHECK requires Kind; CHECK_KIND_WAIVED does not.
if [ "$(grep -Ec '^RELEASE_REQUIRES_KIND=' "$CHECKED_IN")" != 1 ] \
    || ! grep -Eq '^RELEASE_REQUIRES_KIND=(true|false)$' "$CHECKED_IN"; then
  fail 'the receipt does not set RELEASE_REQUIRES_KIND once, to true or false'
fi
switch_copy() { # VALUE FILE
  sed "s/^RELEASE_REQUIRES_KIND=.*/RELEASE_REQUIRES_KIND=$1/" "$CHECKED_IN" >"$2"
  chmod +x "$2"
  grep -Fxq "RELEASE_REQUIRES_KIND=$1" "$2" || fail "could not set RELEASE_REQUIRES_KIND=$1"
}
CHECK="$TMP/receipt-kind-required.sh"
CHECK_KIND_WAIVED="$TMP/receipt-kind-waived.sh"
CHECK_SWITCH_INVALID="$TMP/receipt-switch-invalid.sh"
switch_copy true "$CHECK"
switch_copy false "$CHECK_KIND_WAIVED"
switch_copy yes "$CHECK_SWITCH_INVALID"

repo="$TMP/repo"
mock_bin="$TMP/bin"
mkdir -p "$repo" "$mock_bin"
git init -q -b main "$repo"
git -C "$repo" config user.name 'Release Receipt Test'
git -C "$repo" config user.email receipt@test.invalid
# This fixture verifies tag provenance paths; it does not exercise a local
# signing agent, so make its disposable annotated tag hermetic.
git -C "$repo" config tag.gpgSign false
commit() {
  printf '%s\n' "$1" >"$repo/product.txt"
  git -C "$repo" add product.txt
  git -C "$repo" -c commit.gpgsign=false commit -q -m "$1"
  git -C "$repo" rev-parse HEAD
}
# main: ancestor_sha <- main_sha. A side commit off the ancestor is never on main.
ancestor_sha="$(commit ancestor)"
git -C "$repo" tag -a -m v1.2.2 v1.2.2
git -C "$repo" switch -q -c side
commit side >/dev/null
git -C "$repo" tag -a -m v1.2.4 v1.2.4
git -C "$repo" switch -q main
main_sha="$(commit release)"
git -C "$repo" tag -a -m v1.2.3 v1.2.3
git -C "$repo" remote add origin https://git.example.invalid/codewire/codewire.git

real_git="$(command -v git)"
cat >"$mock_bin/git" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  'verify-tag '* )
    [ "${FIXTURE_MODE:?}" != bad_signature ]
    ;;
  'remote get-url origin')
    if [ "$FIXTURE_MODE" = wrong_remote ]; then
      printf 'https://github.com/codewiresh/codewire.git\n'
    elif [ "$FIXTURE_MODE" = checkout_remote ]; then
      # actions/checkout names origin without .git.
      printf 'https://git.example.invalid/codewire/codewire\n'
    else
      printf 'https://git.example.invalid/codewire/codewire.git\n'
    fi
    ;;
  'fetch --quiet --no-tags origin refs/heads/main')
    # The fixture has no network: canonical main is either local already or
    # unavailable.
    exit 1
    ;;
  'ls-remote origin refs/heads/main')
    if [ "$FIXTURE_MODE" = api_unavailable ]; then
      printf '%s\trefs/heads/main\n' "$FIXTURE_MAIN_SHA"
    elif [ "$FIXTURE_MODE" = stale_main ]; then
      printf '%040d\trefs/heads/main\n' 0
    else
      printf '%s\trefs/heads/main\n' "$FIXTURE_MAIN_SHA"
    fi
    ;;
  *) exec "$REAL_GIT" "$@" ;;
esac
EOF

# fixture-forge answers each read with the fixture's runs, jobs and logs:
# list, view (a run and its jobs) and logs (one job's).
cat >"$mock_bin/fixture-forge" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[ "${FIXTURE_MODE:?}" != api_unavailable ] || exit 1
[ "$1 $2" = 'actions runs' ] || { echo "unexpected forge read: $*" >&2; exit 2; }
verb="$3"; shift 3
repo=codewire; target=''; job=''; output=text; workflow=''; event=''; status=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    -R) [ "$2" = origin ] || exit 2; shift 2 ;;
    -r) [ "$2" = codewire/deploy ] || exit 2; repo=deploy; shift 2 ;;
    -H) [ "$2" = git.example.invalid ] || exit 2; shift 2 ;;
    --workflow) workflow="$2"; shift 2 ;;
    --event) event="$2"; shift 2 ;;
    --status) status="$2"; shift 2 ;;
    --head|-L) shift 2 ;;
    --job) job="$2"; shift 2 ;;
    --output) output="$2"; shift 2 ;;
    [0-9]*) target="$1"; shift ;;
    *) echo "unexpected fj argument: $1" >&2; exit 2 ;;
  esac
done
head="$FIXTURE_TAG_COMMIT"
ci_status=success
case "$FIXTURE_MODE" in failed_ci|scheduled_masks_failed_push) ci_status=failure ;; esac
required_status=success
[ "$FIXTURE_MODE" != failed_required ] || required_status=failure
dev_status=success
[ "$FIXTURE_MODE" != failed_dev ] || dev_status=failure
dev_source="$FIXTURE_TAG_COMMIT"
[ "$FIXTURE_MODE" != wrong_dev_source ] || dev_source="$(printf '%040d' 7)"
# The accepted run 801 was created after the tagged commit unless the mode
# says otherwise.
case "$FIXTURE_MODE" in
  dev_before_source) dev_created=2000-01-01T00:00:00Z ;;
  dev_created_unparsable) dev_created='not a time' ;;
  dev_created_invalid) dev_created=2099-13-45T00:00:00Z ;;
  *) dev_created=2099-01-01T00:00:00Z ;;
esac
# A superseded run, or one that reused a tested tree, dispatches no group.
group_status=success
case "$FIXTURE_MODE" in superseded|dispatched_nothing|tested_tree) group_status=skipped ;; esac

# ci.yaml on the tagged commit: the push run 701, whose Kind a push to main
# deferred, and a later Kind run: scheduled 711 (which Forgejo lists with
# event push) or dispatched 721. Forgejo reports a dispatch's event field
# empty and lists dispatches by its event filter.
run() { # ID EVENT STATUS [HEAD]
  printf '{"id":%s,"head_sha":"%s","workflow":"ci.yaml","status":"%s","event":"%s","ref":"main"}' \
    "$1" "${4:-$head}" "$3" "$2"
}
job() { # ID RUN NAME STATUS
  printf '{"id":%s,"run_id":%s,"name":"%s","status":"%s","attempt":1}' "$1" "$2" "$3" "$4"
}
dry() { sed 's/"ci.yaml"/"cw-release-dry-run.yaml"/'; }
kind_run=711; kind_event=push
[ "$FIXTURE_MODE" != kind_from_dispatch ] || { kind_run=721; kind_event=''; }
# A dispatch of main at FIXTURE_MAIN_SHA that verified an earlier commit
# (dispatch-source.sh): Kind run 731 and dry run 932, the only Kind and dry
# runs in these modes. source_head names the head the dispatch ran at.
source_mode=false
case "$FIXTURE_MODE" in source_*) source_mode=true ;; esac
source_head="$FIXTURE_MAIN_SHA"
[ "$FIXTURE_MODE" != source_head_not_descendant ] || source_head="$FIXTURE_ANCESTOR_SHA"
# source_lines: what dispatch-source.sh logged in the source dispatch's job
# that chose its commit.
source_lines() {
  local line="dispatch source: $FIXTURE_ANCESTOR_SHA on main $source_head"
  case "$FIXTURE_MODE" in
    source_line_missing) return 0 ;;
    source_line_other|source_head_not_descendant)
      line="dispatch source: $FIXTURE_MAIN_SHA on main $source_head" ;;
    source_head_wrong) line="dispatch source: $FIXTURE_ANCESTOR_SHA on main $(printf '%040d' 5)" ;;
  esac
  printf '2026-10-24T11:00:01.0000000Z %s\r\n' "$line"
  [ "$FIXTURE_MODE" != source_line_twice ] || printf '2026-10-24T11:00:01.5000000Z %s\r\n' "$line"
}
kind_status=success; shard_status=success; other_shard=success
case "$FIXTURE_MODE" in
  kind_shard_failed) other_shard=failure ;;
  kind_run_failed) kind_status=failure; other_shard=failure ;;
  kind_shards_skipped) shard_status=skipped; other_shard=skipped ;;
esac
dry_assemble=success
# A dry run whose Mac walked no VM reads skipped (#5253).
dry_walk=success
[ "$FIXTURE_MODE" != mac_walk_skipped ] || dry_walk=skipped
case "$repo:$verb:$target" in
  codewire:list:)
    [ "$output" = json ]
    case "$workflow:$event" in
      ci.yaml:)
        runs="$(run 701 push "$ci_status")"
        [ "$FIXTURE_MODE" = no_kind_run ] || [ "$source_mode" = true ] \
          || runs="$runs,$(run "$kind_run" "$kind_event" "$kind_status")"
        ;;
      ci.yaml:workflow_dispatch)
        runs=''
        [ "$kind_run" != 721 ] || runs="$(run 721 '' "$kind_status")"
        [ "$source_mode" = false ] || runs="$(run 731 '' success "$source_head")"
        ;;
      cw-release-dry-run.yaml:)
        [ "$FIXTURE_MODE" != dry_runs_unavailable ] || exit 1
        if [[ "$FIXTURE_MODE" == ancestor_dry_* ]]; then
          if [ "$status" = success ]; then
            if [ "$FIXTURE_MODE" = ancestor_dry_dispatch ]; then
              runs="$(run 943 '' success "$FIXTURE_MAIN_SHA" | dry)"
            else
              runs="$(run 942 push success "${FIXTURE_DRY_RUN_SHA:?}" | dry)"
            fi
          else
            runs="$(run 901 push success | dry)"
          fi
        else
          # 901: a deferred push run, which built nothing; 902: a dispatch.
          runs="$(run 901 push success | dry)"
          [ "$FIXTURE_MODE" = no_dry_run ] || [ "$source_mode" = true ] || runs="$runs,$(run 902 '' success | dry)"
        fi
        ;;
      cw-release-dry-run.yaml:workflow_dispatch)
        [ "$FIXTURE_MODE" != dry_runs_unavailable ] || exit 1
        runs=''
        if [[ "$FIXTURE_MODE" != ancestor_dry_* ]]; then
          [ "$FIXTURE_MODE" = no_dry_run ] || [ "$source_mode" = true ] || runs="$(run 902 '' success | dry)"
          [ "$source_mode" = false ] || runs="$(run 932 '' success "$source_head" | dry)"
        fi
        ;;
      *) exit 2 ;;
    esac
    printf '{"schema_version":1,"total_count":2,"runs":[%s]}' "$runs"
    ;;
  codewire:view:701)
    printf '{"schema_version":1,"run":%s,"jobs":[%s,%s,%s,%s,%s,%s]}' \
      "$(run 701 push "$ci_status")" \
      "$(job 703 701 'Verification selection' success)" \
      "$(job 704 701 'Policy verification' "$group_status")" \
      "$(job 705 701 'Workspace cache experiment (cold)' success)" \
      "$(job 706 701 'Edge / Kind verification (environment)' skipped)" \
      "$(job 707 701 'Edge / Kind verification (dashboard)' skipped)" \
      "$(job 702 701 'Required verification' "$required_status")"
    ;;
  codewire:view:711|codewire:view:721)
    printf '{"schema_version":1,"run":%s,"jobs":[%s,%s,%s,%s,%s]}' \
      "$(run "$target" "$kind_event" "$kind_status")" \
      "$(job "${target%1}3" "$target" 'Verification selection' success)" \
      "$(job "${target%1}4" "$target" 'Policy verification' skipped)" \
      "$(job "${target%1}6" "$target" 'Edge / Kind verification (environment)' "$shard_status")" \
      "$(job "${target%1}7" "$target" 'Edge / Kind verification (dashboard)' "$other_shard")" \
      "$(job "${target%1}2" "$target" 'Required verification' "$kind_status")"
    ;;
  codewire:view:731)
    printf '{"schema_version":1,"run":%s,"jobs":[%s,%s,%s,%s]}' \
      "$(run 731 '' success "$source_head")" \
      "$(job 733 731 'Verification selection' success)" \
      "$(job 736 731 'Edge / Kind verification (environment)' success)" \
      "$(job 737 731 'Edge / Kind verification (dashboard)' success)" \
      "$(job 732 731 'Required verification' success)"
    ;;
  codewire:view:901|codewire:view:902|codewire:view:932|codewire:view:942|codewire:view:943)
    run_head="$head" run_event=''
    [ "$target" != 901 ] || run_event=push
    [ "$target" != 932 ] || run_head="$source_head"
    [ "$target" != 942 ] || { run_head="${FIXTURE_DRY_RUN_SHA:?}"; run_event=push; }
    [ "$target" != 943 ] || { run_head="$FIXTURE_MAIN_SHA"; run_event=''; }
    if [ "$target" = 901 ]; then
      assemble=skipped walk=skipped
    elif [ "$FIXTURE_MODE" = ancestor_dry_mac_walk_skipped ] && { [ "$target" = 942 ] || [ "$target" = 943 ]; }; then
      assemble=success walk=skipped
    else
      assemble="$dry_assemble" walk="$dry_walk"
    fi
    printf '{"schema_version":1,"run":%s,"jobs":[%s,%s,%s,%s]}' \
      "$(run "$target" "$run_event" success "$run_head" | dry)" \
      "$(job "${target}0" "$target" 'Refuse anything but protected main' success)" \
      "$(job "${target}1" "$target" 'Skip a superseded commit' success)" \
      "$(job "${target}2" "$target" 'Assemble and verify the unsigned four-target delivery' "$assemble")" \
      "$(job "${target}3" "$target" 'Walk a local VM on the Mac' "$walk")"
    ;;
  codewire:logs:701|codewire:logs:711|codewire:logs:721)
    case "$job" in
      703|713|723)
        [ "$FIXTURE_MODE" != selection_log_unavailable ] || exit 1
        printf '== job %s Verification selection (success) ==\r\n' "$job"
        if [ "$target" = 701 ]; then
          printf '2026-10-20T12:53:12.0000000Z classification=changed\r\n'
          printf '2026-10-20T12:53:12.0000000Z selection=|valid:v3|edge_kind|policy|complete|\r\n'
          printf '2026-10-20T12:53:12.1000000Z main push: Kind deferred to the scheduled or dispatched Kind run (owner decision 2026-10-20)\r\n'
        elif [ "$target" = 711 ]; then
          printf '2026-10-20T16:15:03.0000000Z classification=scheduled\r\n'
          printf '2026-10-20T16:15:03.0000000Z selection=|valid:v3|kind|scheduled|complete|\r\n'
        else
          printf '2026-10-20T13:40:00.0000000Z classification=requested\r\n'
          printf '2026-10-20T13:40:00.0000000Z selection=|valid:v3|edge_kind|kind|complete|\r\n'
        fi
        if [ "$FIXTURE_MODE" = superseded ] && [ "$target" = 701 ]; then
          printf "2026-10-13T12:53:14.6412715Z superseded by %s: main's queued run verifies this commit's changes\r\n" "$FIXTURE_MAIN_SHA"
          printf '2026-10-13T12:53:14.6527220Z superseded main commit: no capability group is dispatched\r\n'
        fi
        ;;
      702)
        printf '== job 702 Required verification (success) ==\r\n'
        if [ "$FIXTURE_MODE" = tested_tree ]; then
          printf '2026-10-13T12:59:00.0000000Z required verification: exact tested tree from PR #2703 run 13233 accepted\r\n'
        else
          printf '2026-10-13T12:59:00.0000000Z required verification: every selected capability group succeeded\r\n'
        fi
        ;;
      *) exit 2 ;;
    esac
    ;;
  codewire:logs:731)
    [ "$job" = 733 ] || exit 2
    printf '== job 733 Verification selection (success) ==\r\n'
    printf '2026-10-24T11:00:00.0000000Z classification=requested\r\n'
    source_lines
    printf '2026-10-24T11:00:02.0000000Z selection=|valid:v3|edge_kind|kind|complete|\r\n'
    ;;
  codewire:logs:902|codewire:logs:932|codewire:logs:942|codewire:logs:943)
    if [ "$job" = "${target}0" ]; then
      printf '== job %s Refuse anything but protected main (success) ==\r\n' "$job"
      [ "$target" != 932 ] || [ "$FIXTURE_MODE" = source_dry_line_missing ] || source_lines
      if [ "$target" = 943 ]; then
        printf '2026-10-24T11:00:01.0000000Z dispatch source: %s on main %s\r\n' \
          "${FIXTURE_DRY_RUN_SHA:?}" "$FIXTURE_MAIN_SHA"
      fi
      exit 0
    fi
    if [ "$job" = "${target}3" ]; then
      printf '== job %s Walk a local VM on the Mac (success) ==\r\n' "$job"
      printf '2026-10-20T14:30:00.0000000Z local-vm: create PASS\r\n'
      # An advisory walk that failed still reads success; only its test's own
      # last line proves it passed.
      [ "$FIXTURE_MODE" = mac_walk_no_pass ] || printf '2026-10-20T14:32:00.0000000Z local-vm: all checks PASS\r\n'
      exit 0
    fi
    [ "$job" = "${target}2" ] || exit 2
    printf '== job %s Assemble and verify the unsigned four-target delivery (success) ==\r\n' "$job"
    if [ "$FIXTURE_MODE" = dry_run_superseded ] || [ "$FIXTURE_MODE" = ancestor_dry_superseded ]; then
      printf "2026-10-20T14:01:00.0000000Z main is now %s; the queued dry run of %s builds this commit's changes\r\n" \
        "$FIXTURE_MAIN_SHA" "$FIXTURE_MAIN_SHA"
    else
      printf '2026-10-20T14:01:00.0000000Z only a push to main can be superseded; this run builds\r\n'
      printf '2026-10-20T14:20:00.0000000Z cw-release: verified targets=4 version=v0.0.0 runtime_equal=true signed=false\r\n'
    fi
    ;;
  deploy:list:)
    # promote-dev runs: 801, the exact source's green run; 799, an earlier
    # failed run (of the exact source unless replaced_other_source) that
    # logged a replaced Pod; 798, a failed run whose acceptance never
    # started, which no log is read from; and 797 and 796, failed runs whose
    # logs cannot be read, created before and after the tagged commit. The
    # page_full modes fill a page of 50 with runs 600 and up, created when
    # the mode says; the oldest_first modes list them oldest first.
    older() { # STATUS CREATED COUNT [ODD_ID ODD_CREATED]: COUNT runs, newest first, down to 600
      local id sep='' created
      for ((id = 599 + $3; id >= 600; id--)); do
        created="$2"
        [ "$id" != "${4:-}" ] || created="$5"
        printf '%s{"id":%s,"head_sha":"%040d","workflow":"promote-dev.yaml","status":"%s","event":"","ref":"main","created":"%s"}' \
          "$sep" "$id" 8 "$1" "$created"
        sep=,
      done
    }
    oldest_first() { # RUNS: the same runs, listed in the reverse order
      jq -c 'reverse | .[]' <<<"[$1]" | paste -sd,
    }
    case "$status" in
      success)
        run_status=success
        [ "$FIXTURE_MODE" != failed_dev ] || run_status=failure
        runs="$(printf '{"id":801,"head_sha":"%040d","workflow":"promote-dev.yaml","status":"%s","event":"","ref":"main","created":"%s"}' \
          9 "$run_status" "$dev_created")"
        ;;
      failure)
        [ "$FIXTURE_MODE" != dev_other_runs_unavailable ] || exit 1
        failed() { # ID CREATED
          printf '{"id":%s,"head_sha":"%040d","workflow":"promote-dev.yaml","status":"failure","event":"","ref":"main","created":"%s"}' \
            "$1" 8 "$2"
        }
        runs="$(failed 798 2099-01-01T00:00:00Z)"
        case "$FIXTURE_MODE" in
          replaced_then_green_same_source|replaced_other_source|failed_run_replaced_attempt1_then_other_attempt2)
            runs="$(failed 799 2099-01-01T00:00:00+01:00),$runs" ;;
          replaced_invalid_created) runs="$(failed 799 2099-13-45T00:00:00Z),$runs" ;;
          old_unreadable_log) runs="$runs,$(failed 797 2000-01-01T00:00:00Z)" ;;
          new_unreadable_log) runs="$runs,$(failed 796 2099-01-01T00:00:00.1234567Z)" ;;
          page_full_new) runs="$runs,$(older failure 2099-01-01T00:00:00Z 49)" ;;
          page_full_old) runs="$runs,$(older failure 2000-01-01T00:00:00Z 49)" ;;
          page_full_unparsable) runs="$runs,$(older failure 'not a time' 49)" ;;
          # The newest run, 798, listed last behind 49 that predate the commit.
          page_full_oldest_first)
            runs="$(oldest_first "$runs,$(older failure 2000-01-01T00:00:00Z 49)")" ;;
          page_full_new_oldest_first)
            runs="$(oldest_first "$runs,$(older failure 2099-01-01T00:00:00Z 49)")" ;;
          # The last run predates the commit, but one in the middle names no date.
          page_full_unparsable_middle)
            runs="$runs,$(older failure 2000-01-01T00:00:00Z 49 624 2099-13-45T00:00:00Z)" ;;
        esac
        ;;
      cancelled)
        runs=''
        [ "$FIXTURE_MODE" != page_full_new_cancelled ] \
          || runs="$(older cancelled 2099-01-01T00:00:00Z 50)"
        ;;
      *) exit 2 ;;
    esac
    printf '{"schema_version":1,"total_count":1,"runs":[%s]}' "$runs"
    ;;
  deploy:view:801)
    acc_attempt=1
    case "$FIXTURE_MODE" in
      replaced_attempt1_then_held_attempt2|prior_attempt_unreadable) acc_attempt=2 ;;
    esac
    printf '{"schema_version":1,"run":{"id":801,"workflow":"promote-dev.yaml","status":"%s","event":"","ref":"main","created":"%s"},"jobs":[{"id":810,"name":"Read the continuity Sandbox before delivery","status":"success","attempt":1},{"id":811,"name":"Commit one complete dev release","status":"success","attempt":1},{"id":812,"name":"Verify the exact promoted dev commit","status":"success","attempt":1},{"id":813,"name":"Run exact-source Dev acceptance smokes","status":"%s","attempt":%s}]}' \
      "$dev_status" "$dev_created" "$dev_status" "$acc_attempt"
    ;;
  deploy:view:79[6-9])
    # Jobs 79x are run 799's, 78x run 798's, 77x run 797's and 76x run 796's.
    smoke_status=failure jobs="$(( ${target#79} + 70 ))" smoke_attempt=1
    [ "$target" != 798 ] || smoke_status=skipped
    [ "$target" != 799 ] || [ "$FIXTURE_MODE" != failed_run_replaced_attempt1_then_other_attempt2 ] || smoke_attempt=2
    printf '{"schema_version":1,"run":{"id":%s,"workflow":"promote-dev.yaml","status":"failure","event":"","ref":"main"},"jobs":[{"id":%s1,"name":"Commit one complete dev release","status":"success","attempt":1},{"id":%s3,"name":"Run exact-source Dev acceptance smokes","status":"%s","attempt":%s}]}' \
      "$target" "$jobs" "$jobs" "$smoke_status" "$smoke_attempt"
    ;;
  deploy:logs:799)
    replaced_source="$FIXTURE_TAG_COMMIT"
    [ "$FIXTURE_MODE" != replaced_other_source ] || replaced_source="$(printf '%040d' 7)"
    case "$job" in
      791) ;;
      793)
        if [ "$FIXTURE_MODE" = failed_run_replaced_attempt1_then_other_attempt2 ] && [ "${FIXTURE_ATTEMPT:-1}" != 1 ]; then
          printf '2026-09-27T15:15:00.0000000Z [dev-acceptance] pod-continuity not-observed reason=unavailable\r\n'
        else
          printf '2026-09-27T15:10:00.0000000Z [dev-acceptance] pod-continuity replaced cause=generation\r\n'
        fi
        ;;
      *) exit 2 ;;
    esac
    printf '== job %s ==\r\n2026-09-27T15:11:00.0000000Z Checked out exact Codewire source %s\r\n' "$job" "$replaced_source"
    ;;
  deploy:logs:801)
    case "$job" in 811|813) ;; *) exit 2 ;; esac
    if [ "$job" = 813 ] && [ "$FIXTURE_MODE" = prior_attempt_unreadable ] && [ "${FIXTURE_ATTEMPT:-1}" = 1 ]; then
      exit 1
    fi
    printf '== job %s ==\r\n' "$job"
    # The continuity check runs before the acceptance job checks out its
    # source, and prints one line (#6095).
    if [ "$job" = 813 ]; then
      if [ "$FIXTURE_MODE" = replaced_attempt1_then_held_attempt2 ] && [ "${FIXTURE_ATTEMPT:-1}" = 1 ]; then
        continuity='replaced cause=pod'
      else
        case "$FIXTURE_MODE" in
          continuity_missing) ;;
          continuity_not_observed) continuity='not-observed reason=no-before' ;;
          continuity_planned) continuity='not-observed reason=planned-node-reboot' ;;
          continuity_twice) continuity='held' ;;
          pod_replaced) continuity='replaced cause=pod' ;;
          *) continuity='held' ;;
        esac
      fi
      [ -z "${continuity:-}" ] \
        || printf '2026-09-27T16:51:40.0000000Z [dev-acceptance] pod-continuity %s\r\n' "$continuity"
      [ "$FIXTURE_MODE" != continuity_twice ] \
        || printf '2026-09-27T16:51:41.0000000Z [dev-acceptance] pod-continuity not-observed reason=unavailable\r\n'
    fi
    printf '2026-09-27T16:51:42.6844462Z Checked out exact Codewire source %s\r\n' "$dev_source"
    # Real job logs are far larger than a pipe buffer after the matched
    # line; an early-exiting matcher must not turn that into a failure.
    awk 'BEGIN { for (i = 0; i < 100000; i++) print "2026-09-27T16:51:43.0000000Z filler line that keeps the job log larger than a pipe buffer\r" }'
    ;;
  *) echo "unexpected forge request: $repo $verb $target" >&2; exit 2 ;;
esac
EOF

# The Forgejo REST API over fixture-forge: Forgejo's field names for a run
# (commit_sha, workflow_id, prettyref), a run's jobs as one array, and a job's
# log by job ID. It requires the token in a private curl config and records
# every argument list, so a leaked token is caught.
cat >"$mock_bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$FIXTURE_CURL_ARGV_LOG"
config='' output='' url=''
# --disable must come first, or a curlrc could reuse the token.
[ "${1:-}" = --disable ] || exit 95
while [ "$#" -gt 0 ]; do
  case "$1" in
    --config) config="$2"; shift 2 ;;
    --output) output="$2"; shift 2 ;;
    --proto|--connect-timeout|--max-time|--write-out) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
# The token arrives on stdin, never in a file.
[ "$config" = - ] || exit 94
grep -Fqx "header = \"Authorization: token ${FIXTURE_TOKEN:?}\"" || exit 99
[[ "$url" =~ ^https://git\.example\.invalid/api/v1/repos/codewire/(codewire|deploy)/actions/(.*)$ ]] \
  || { echo "unexpected API URL: $url" >&2; exit 98; }
repo="${BASH_REMATCH[1]}" path="${BASH_REMATCH[2]}"
target=(-R origin)
[ "$repo" = codewire ] || target=(-r codewire/deploy -H git.example.invalid)
raw_run='{id, commit_sha: .head_sha, workflow_id: .workflow, status, event, prettyref: .ref, created}'
answer() { # forge reads, then the jq filter that makes Forgejo's response
  local filter="$1" document
  shift
  if ! document="$(fixture-forge actions runs "$@" "${target[@]}")"; then
    printf 500
    return
  fi
  jq "$filter" <<<"$document" >"$output"
  served
}
# served: the status for this endpoint. A server error is refused even when
# its body looks like evidence; FIXTURE_ERROR_ENDPOINT names the endpoint.
served() {
  if [ "$FIXTURE_MODE" = server_error_valid_body ] && [ "${FIXTURE_ERROR_ENDPOINT:-runs}" = "$endpoint" ]; then
    printf 500
  else
    printf 200
  fi
}
case "$path" in
  runs\?*)
    endpoint=runs
    query="${path#runs?}" workflow='' status='' event=''
    IFS='&' read -r -a pairs <<<"$query"
    for pair in "${pairs[@]}"; do
      case "$pair" in
        workflow_id=*) workflow="${pair#workflow_id=}" ;;
        status=*) status="${pair#status=}" ;;
        # The dispatched runs of a workflow are listed without a head.
        event=workflow_dispatch) event=workflow_dispatch ;;
        head_sha=*) [ "${pair#head_sha=}" = "$FIXTURE_TAG_COMMIT" ] || exit 97 ;;
        page=1|limit=50) ;;
        *) echo "unexpected query: $pair" >&2; exit 97 ;;
      esac
    done
    args=(list --workflow "$workflow" --output json)
    [ -z "$status" ] || args+=(--status "$status")
    [ -z "$event" ] || args+=(--event "$event")
    answer "{total_count, workflow_runs: [.runs[] | $raw_run]}" "${args[@]}"
    ;;
  runs/[0-9]*/jobs) endpoint=jobs run="${path#runs/}"; answer '.jobs' view "${run%/jobs}" --output json ;;
  runs/[0-9]*) endpoint=run; answer ".run | $raw_run" view "${path#runs/}" --output json ;;
  jobs/[0-9]*/logs\?attempt=[1-9]*)
    endpoint=log
    job="${path#jobs/}"
    attempt="${job#*/logs?attempt=}"
    [[ "$attempt" =~ ^[1-9][0-9]*$ ]] || exit 96
    job="${job%/logs?attempt=*}"
    case "$job" in
      9020|9022|9023) run=902 ;;
      9320|9322|9323) run=932 ;;
      9420|9422|9423) run=942 ;;
      9430|9432|9433) run=943 ;;
      70[0-9]) run=701 ;;
      71[0-9]) run=711 ;;
      72[0-9]) run=721 ;;
      73[0-9]) run=731 ;;
      76[0-9]) run=796 ;;
      77[0-9]) run=797 ;;
      78[0-9]) run=798 ;;
      79[0-9]) run=799 ;;
      81[0-9]) run=801 ;;
      *) exit 96 ;;
    esac
    if FIXTURE_ATTEMPT="$attempt" fixture-forge actions runs logs "$run" --job "$job" "${target[@]}" >"$output"; then
      served
    else
      printf 404
    fi
    ;;
  *) echo "unexpected API path: $path" >&2; exit 98 ;;
esac
EOF

# The receipt reads Forgejo only through its REST API: never the legacy tea
# CLI, and never fj, which CI runners do not have.
for retired in tea fj; do
  printf '#!/usr/bin/env bash\necho "%s must not be used" >&2\nexit 99\n' "$retired" >"$mock_bin/$retired"
done

chmod +x "$mock_bin/git" "$mock_bin/fixture-forge" "$mock_bin/curl" "$mock_bin/tea" "$mock_bin/fj"
token_canary='forgejo-receipt-token-canary-3c9e'
curl_argv_log="$TMP/curl-argv.log"

# run_case NAME MODE TAG EXPECTED_RECEIPT EXPECTED_REASON
run_case() {
  local name="$1" mode="$2" tag="$3" expected="$4" reason="$5"
  local output tag_object tag_commit
  tag_object="$(git -C "$repo" rev-parse "refs/tags/$tag")"
  tag_commit="$(git -C "$repo" rev-parse "refs/tags/$tag^{commit}")"
  local -a case_args=()
  if [ -n "${CASE_ARGS:-}" ]; then
    read -r -a case_args <<<"$CASE_ARGS"
  fi
  output="$(cd "$repo" && env \
    PATH="$mock_bin:$PATH" \
    REAL_GIT="$real_git" \
    FIXTURE_MODE="$mode" \
    FIXTURE_MAIN_SHA="$main_sha" \
    FIXTURE_ANCESTOR_SHA="$ancestor_sha" \
    FIXTURE_TAG_COMMIT="$tag_commit" \
    PREFLIGHT_RELEASE_TAG_REF="refs/tags/$tag" \
    PREFLIGHT_RELEASE_TAG_OBJECT_SHA="$tag_object" \
    PREFLIGHT_PUSH_REMOTE_NAME=origin \
    GITHUB_SERVER_URL="${CASE_SERVER_URL-https://git.example.invalid/}" \
    GITEA_TOKEN="${CASE_TOKEN-$token_canary}" \
    FIXTURE_TOKEN="$token_canary" \
    FIXTURE_CURL_ARGV_LOG="$curl_argv_log" \
    "${CASE_CHECK:-$CHECK}" "${case_args[@]}" 2>&1)" || fail "$name checker returned failure"
  case_output="$output"
  if grep -Eq '(tea|fj) must not be used' <<<"$output"; then
    printf '%s\n' "$output" >&2
    fail "$name invoked a retired forge CLI"
  fi
  if grep -Fq "$token_canary" <<<"$output" \
      || { [ -e "$curl_argv_log" ] && grep -Fq "$token_canary" "$curl_argv_log"; }; then
    fail "$name leaked the Forgejo token into output or arguments"
  fi
  if ! grep -Fxq "release_tag_receipt=$expected" <<<"$output" \
      || ! grep -Fxq "release_tag_reason=$reason" <<<"$output"; then
    printf '%s\n' "$output" >&2
    fail "$name expected $expected ($reason)"
  fi
}

# The tag at canonical main, as before.
run_case accepted success v1.2.3 accepted signed-tag-at-exact-green-deployed-main
run_case bad_signature bad_signature v1.2.3 fallback release-tag-signature-invalid
run_case wrong_remote wrong_remote v1.2.3 fallback push-remote-not-canonical-gitea
run_case checkout_remote checkout_remote v1.2.3 accepted signed-tag-at-exact-green-deployed-main
CASE_TOKEN='' run_case no_token success v1.2.3 fallback forgejo-token-unavailable
run_case server_error_valid_body server_error_valid_body v1.2.3 fallback exact-main-runs-unavailable
FIXTURE_ERROR_ENDPOINT='run' run_case run_server_error server_error_valid_body v1.2.3 \
  fallback exact-main-jobs-unavailable
FIXTURE_ERROR_ENDPOINT='jobs' run_case jobs_server_error server_error_valid_body v1.2.3 \
  fallback exact-main-jobs-unavailable
FIXTURE_ERROR_ENDPOINT='log' run_case log_server_error server_error_valid_body v1.2.3 \
  fallback exact-main-selection-unavailable
CASE_SERVER_URL='' run_case no_server_url success v1.2.3 fallback GITHUB_SERVER_URL-unset-or-invalid
CASE_SERVER_URL='https://other.example.invalid' \
  run_case other_server success v1.2.3 fallback push-remote-not-canonical-gitea
run_case api_unavailable api_unavailable v1.2.3 fallback exact-main-runs-unavailable
run_case failed_ci failed_ci v1.2.3 fallback exact-main-ci-not-successful
run_case failed_required failed_required v1.2.3 fallback required-verification-not-successful
run_case failed_dev failed_dev v1.2.3 fallback exact-source-dev-acceptance-not-successful
run_case wrong_dev_source wrong_dev_source v1.2.3 fallback exact-source-dev-acceptance-not-successful
# Pod continuity (#6095): the accepted run must log that the continuity
# Sandbox held its Pod, and no run of the same source may have logged a
# replaced one, even when a later green run of that source held. A missing
# line, not-observed (a planned node window included) or a second result is
# no evidence. A replaced Pod in another source's run does not count.
run_case held success v1.2.3 accepted signed-tag-at-exact-green-deployed-main
grep -Fxq release_tag_dev_acceptance_run=801 <<<"$case_output" || fail 'the held receipt does not report run 801'
run_case pod_replaced pod_replaced v1.2.3 fallback dev-pod-replaced
run_case continuity_missing continuity_missing v1.2.3 fallback dev-pod-continuity-not-observed
run_case continuity_not_observed continuity_not_observed v1.2.3 fallback dev-pod-continuity-not-observed
run_case continuity_planned continuity_planned v1.2.3 fallback dev-pod-continuity-not-observed
run_case continuity_twice continuity_twice v1.2.3 fallback dev-pod-continuity-not-observed
run_case replaced_then_green_same_source replaced_then_green_same_source v1.2.3 fallback dev-pod-replaced
run_case replaced_other_source replaced_other_source v1.2.3 accepted signed-tag-at-exact-green-deployed-main
run_case dev_other_runs_unavailable dev_other_runs_unavailable v1.2.3 fallback dev-acceptance-runs-unavailable
run_case ancestor_replaced_then_green replaced_then_green_same_source v1.2.2 fallback dev-pod-replaced
# A run created before the tagged commit cannot have delivered it: its
# unreadable log is never read. A newer run's unreadable log still refuses.
run_case old_unreadable_log old_unreadable_log v1.2.3 accepted signed-tag-at-exact-green-deployed-main
run_case new_unreadable_log new_unreadable_log v1.2.3 fallback dev-acceptance-runs-unavailable
# A creation time shaped like a date that names none does not parse: that run
# is read, and its replaced Pod refuses.
run_case replaced_invalid_created replaced_invalid_created v1.2.3 fallback dev-pod-replaced
# A job rerun in place on an already-replaced Pod cannot mask an earlier attempt
# that logged replaced, nor can an unreadable prior attempt pass fail-open.
run_case replaced_attempt1_then_held_attempt2 replaced_attempt1_then_held_attempt2 v1.2.3 fallback dev-pod-replaced
run_case prior_attempt_unreadable prior_attempt_unreadable v1.2.3 fallback dev-acceptance-runs-unavailable
run_case failed_run_replaced_attempt1_then_other_attempt2 failed_run_replaced_attempt1_then_other_attempt2 v1.2.3 fallback dev-pod-replaced
# One page of 50 failed and of 50 cancelled runs is read. A full page on
# which any run's creation time does not parse, or whose earliest is at or
# after the tagged commit, may hide a run of this source: it refuses. A full
# page that reaches back before the tagged commit holds every run that could
# have delivered it, in whatever order it is listed.
run_case page_full_new page_full_new v1.2.3 fallback dev-acceptance-runs-truncated
run_case page_full_new_cancelled page_full_new_cancelled v1.2.3 fallback dev-acceptance-runs-truncated
run_case page_full_unparsable page_full_unparsable v1.2.3 fallback dev-acceptance-runs-truncated
run_case page_full_old page_full_old v1.2.3 accepted signed-tag-at-exact-green-deployed-main
run_case page_full_oldest_first page_full_oldest_first v1.2.3 accepted signed-tag-at-exact-green-deployed-main
run_case page_full_new_oldest_first page_full_new_oldest_first v1.2.3 fallback dev-acceptance-runs-truncated
run_case page_full_unparsable_middle page_full_unparsable_middle v1.2.3 fallback dev-acceptance-runs-truncated
# The accepted run cannot predate the tagged commit, whose time anchors that
# search; a creation time that does not parse, or names no real date, refuses.
run_case dev_before_source dev_before_source v1.2.3 fallback dev-acceptance-before-source
run_case dev_created_unparsable dev_created_unparsable v1.2.3 fallback dev-acceptance-before-source
run_case dev_created_invalid dev_created_invalid v1.2.3 fallback dev-acceptance-before-source
# Main moved on: the tag names an ancestor of canonical main with its own
# exact, verified CI and Dev acceptance.
run_case ancestor_full success v1.2.2 accepted signed-tag-on-main-at-exact-green-deployed-commit
run_case ancestor_tested_tree tested_tree v1.2.2 accepted signed-tag-on-main-at-exact-green-deployed-commit
run_case ancestor_superseded superseded v1.2.2 fallback exact-main-ci-superseded
run_case ancestor_dispatched_nothing dispatched_nothing v1.2.2 fallback exact-main-ci-verified-nothing
run_case ancestor_selection_unreadable selection_log_unavailable v1.2.2 fallback exact-main-selection-unavailable
run_case ancestor_wrong_dev_source wrong_dev_source v1.2.2 fallback exact-source-dev-acceptance-not-successful
# The tip's superseded run is refused too, and a commit main never contained
# is refused before any CI is read.
run_case main_superseded superseded v1.2.3 fallback exact-main-ci-superseded
run_case not_on_main success v1.2.4 fallback release-tag-not-on-canonical-main
# Canonical main this checkout does not have (and cannot fetch) is unproven.
run_case stale_main stale_main v1.2.2 fallback canonical-main-commit-unavailable

# Kind and the release dry run of the exact commit (owner decision
# 2026-10-20), with RELEASE_REQUIRES_KIND true. A push to main defers both, so a scheduled or dispatched run
# must have run them green. The accepted cases above took Kind from scheduled
# run 711 and the dry run from dispatched run 902, and name both runs.
run_case accepted_names_runs success v1.2.3 accepted signed-tag-at-exact-green-deployed-main
for expected in release_tag_run=701 release_tag_kind_run=711 release_tag_dry_run=902 \
    release_tag_dev_acceptance_run=801; do
  grep -Fxq "$expected" <<<"$case_output" || fail "accepted receipt does not report $expected"
done
grep -Fq '(CI run 701; Kind run 711; dry run 902; Dev acceptance run 801)' <<<"$case_output" \
  || fail 'accepted receipt message does not name the Kind and dry runs'
run_case kind_from_dispatch kind_from_dispatch v1.2.3 accepted signed-tag-at-exact-green-deployed-main
grep -Fxq release_tag_kind_run=721 <<<"$case_output" || fail 'dispatched Kind run was not reported'
run_case no_kind_run no_kind_run v1.2.3 fallback exact-commit-kind-not-verified
run_case kind_shard_failed kind_shard_failed v1.2.3 fallback exact-commit-kind-not-verified
run_case kind_run_failed kind_run_failed v1.2.3 fallback exact-commit-kind-not-verified
run_case kind_shards_skipped kind_shards_skipped v1.2.3 fallback exact-commit-kind-not-verified
run_case ancestor_no_kind_run no_kind_run v1.2.2 fallback exact-commit-kind-not-verified
run_case no_dry_run no_dry_run v1.2.3 fallback exact-commit-dry-run-not-verified
run_case dry_run_superseded dry_run_superseded v1.2.3 fallback exact-commit-dry-run-not-verified
run_case dry_runs_unavailable dry_runs_unavailable v1.2.3 fallback exact-commit-dry-runs-unavailable
# A walk that did not run is never green (#5253): a skipped Mac walk, and one
# whose job succeeded without its test's pass line, are both refused.
run_case mac_walk_skipped mac_walk_skipped v1.2.3 fallback exact-commit-dry-run-mac-walk-not-walked
run_case mac_walk_no_pass mac_walk_no_pass v1.2.3 fallback exact-commit-dry-run-mac-walk-not-walked
# A scheduled run, which Forgejo lists with event push, is never taken for
# the push run: a failed push run stays failed behind a green schedule.
run_case scheduled_masks_failed_push scheduled_masks_failed_push v1.2.3 fallback exact-main-ci-not-successful

# The full receipt reports its scope.
run_case full_scope success v1.2.3 accepted signed-tag-at-exact-green-deployed-main
grep -Fxq release_tag_scope=full <<<"$case_output" || fail 'the full receipt did not report its scope'

# --source-evidence proves main CI, Kind and the dry run of the exact commit,
# and nothing else: release selection composes it with the signature that
# verify-release-tag-ref.sh proves and the Dev acceptance promote-prod proves
# (#2892). It never reads the private deploy runs, and the keyring and Dev
# evidence the full receipt requires do not change its answer.
source_case() { # NAME MODE TAG EXPECTED REASON
  : >"$curl_argv_log"
  CASE_ARGS=--source-evidence run_case "$@"
  grep -Fxq release_tag_scope=source-evidence <<<"$case_output" \
    || fail "$1 did not report the source-evidence scope"
  grep -Fq 'workflow_id=promote-dev.yaml' "$curl_argv_log" && fail "$1 read the deploy runs"
  grep -Fxq release_tag_dev_acceptance_run= <<<"$case_output" \
    || fail "$1 reported a Dev acceptance run"
}
source_case source_at_main success v1.2.3 accepted tag-at-exact-green-main-source-evidence
source_case source_ancestor success v1.2.2 accepted tag-on-main-at-exact-green-commit-source-evidence
source_case source_without_keyring bad_signature v1.2.3 accepted tag-at-exact-green-main-source-evidence
source_case source_without_dev failed_dev v1.2.3 accepted tag-at-exact-green-main-source-evidence
source_case source_failed_ci failed_ci v1.2.3 fallback exact-main-ci-not-successful
source_case source_superseded superseded v1.2.2 fallback exact-main-ci-superseded
source_case source_no_kind no_kind_run v1.2.3 fallback exact-commit-kind-not-verified
source_case source_no_dry_run no_dry_run v1.2.3 fallback exact-commit-dry-run-not-verified
source_case source_mac_walk_skipped mac_walk_skipped v1.2.3 fallback exact-commit-dry-run-mac-walk-not-walked
source_case source_not_on_main success v1.2.4 fallback release-tag-not-on-canonical-main
grep -Fq 'release-tag source evidence: not proven' <<<"$case_output" \
  || fail 'a refused source-evidence check did not say so'
# A dispatch of main that verified the tagged commit while main stood later
# (dispatch-source.sh) is that commit's Kind and dry run: the job that chose
# the commit logged one source line naming it and the run's own head.
source_case source_dispatch source_dispatch v1.2.2 accepted tag-on-main-at-exact-green-commit-source-evidence
for expected in release_tag_kind_run=731 release_tag_dry_run=932; do
  grep -Fxq "$expected" <<<"$case_output" || fail "the source dispatch receipt does not report $expected"
done
# The same runs verified another commit, so they are not the evidence for a
# tag at their own head; nor is a run with no source line, two, one naming
# another commit or another head, or a head the tagged commit is not in.
source_case source_dispatch_of_other source_dispatch v1.2.3 fallback exact-commit-kind-not-verified
source_case source_line_missing source_line_missing v1.2.2 fallback exact-commit-kind-not-verified
source_case source_line_twice source_line_twice v1.2.2 fallback exact-commit-kind-not-verified
source_case source_line_other source_line_other v1.2.2 fallback exact-commit-kind-not-verified
source_case source_head_wrong source_head_wrong v1.2.2 fallback exact-commit-kind-not-verified
source_case source_head_not_descendant source_head_not_descendant v1.2.3 fallback exact-commit-kind-not-verified
source_case source_dry_line_missing source_dry_line_missing v1.2.2 fallback exact-commit-dry-run-not-verified
# --source-evidence --server-only proves main CI (and Kind while required)
# without requiring cw-release-dry-run.yaml: deploy-prod.yaml ships only Linux
# server images, while cli-release.yaml retains the full --source-evidence gate.
server_only_case() { # NAME MODE TAG EXPECTED REASON
  : >"$curl_argv_log"
  CASE_ARGS='--source-evidence --server-only' run_case "$@"
  grep -Fxq release_tag_scope=source-evidence-server-only <<<"$case_output" \
    || fail "$1 did not report the source-evidence-server-only scope"
  grep -Fq 'workflow_id=promote-dev.yaml' "$curl_argv_log" && fail "$1 read the deploy runs"
  grep -Fq 'workflow_id=cw-release-dry-run.yaml' "$curl_argv_log" \
    && fail "$1 read cw-release-dry-run.yaml runs"
  grep -Fxq release_tag_dry_run= <<<"$case_output" \
    || fail "$1 reported a dry run"
  grep -Fxq release_tag_dev_acceptance_run= <<<"$case_output" \
    || fail "$1 reported a Dev acceptance run"
}
server_only_case server_only_at_main success v1.2.3 accepted tag-at-exact-green-main-source-evidence-server-only
server_only_case server_only_ancestor success v1.2.2 accepted tag-on-main-at-exact-green-commit-source-evidence-server-only
server_only_case server_only_no_dry_run no_dry_run v1.2.3 accepted tag-at-exact-green-main-source-evidence-server-only
grep -Fq 'CLI dry run deferred to cli-release' <<<"$case_output" \
  || fail 'server-only acceptance message did not state that CLI dry run is deferred'
server_only_case server_only_mac_walk_skipped mac_walk_skipped v1.2.3 accepted tag-at-exact-green-main-source-evidence-server-only
server_only_case server_only_dry_runs_unavailable dry_runs_unavailable v1.2.3 accepted tag-at-exact-green-main-source-evidence-server-only
server_only_case server_only_dry_run_superseded dry_run_superseded v1.2.3 accepted tag-at-exact-green-main-source-evidence-server-only
server_only_case server_only_without_keyring bad_signature v1.2.3 accepted tag-at-exact-green-main-source-evidence-server-only
server_only_case server_only_without_dev failed_dev v1.2.3 accepted tag-at-exact-green-main-source-evidence-server-only
server_only_case server_only_failed_ci failed_ci v1.2.3 fallback exact-main-ci-not-successful
server_only_case server_only_failed_required failed_required v1.2.3 fallback required-verification-not-successful
server_only_case server_only_superseded superseded v1.2.2 fallback exact-main-ci-superseded
server_only_case server_only_no_kind no_kind_run v1.2.3 fallback exact-commit-kind-not-verified
server_only_case server_only_not_on_main success v1.2.4 fallback release-tag-not-on-canonical-main

# The full receipt still refuses what only the source evidence leaves out.
run_case full_without_keyring bad_signature v1.2.3 fallback release-tag-signature-invalid
run_case full_without_dev failed_dev v1.2.3 fallback exact-source-dev-acceptance-not-successful

# Kind waived (RELEASE_REQUIRES_KIND=false; owner, 2026-10-25, #3013): no Kind
# run is needed or read, and the receipt reports none. Main CI, the dry run
# and Dev acceptance of the exact commit are still required.
waived_case() { # NAME MODE TAG EXPECTED REASON
  : >"$curl_argv_log"
  CASE_CHECK="$CHECK_KIND_WAIVED" run_case "$@"
  grep -Fxq release_tag_kind_run= <<<"$case_output" || fail "$1 reported a Kind run"
  if grep -Fq 'workflow_id=ci.yaml&event=workflow_dispatch' "$curl_argv_log"; then
    fail "$1 read the dispatched Kind runs"
  fi
}
waived_case waived_no_kind no_kind_run v1.2.3 accepted signed-tag-at-exact-green-deployed-main
for expected in release_tag_run=701 release_tag_dry_run=902 release_tag_dev_acceptance_run=801; do
  grep -Fxq "$expected" <<<"$case_output" || fail "the Kind-waived receipt does not report $expected"
done
grep -Fq '(CI run 701; Kind waived; dry run 902; Dev acceptance run 801)' <<<"$case_output" \
  || fail 'the Kind-waived receipt message does not say Kind was waived'
waived_case waived_kind_failed kind_run_failed v1.2.3 accepted signed-tag-at-exact-green-deployed-main
waived_case waived_kind_shard_failed kind_shard_failed v1.2.3 accepted signed-tag-at-exact-green-deployed-main
waived_case waived_ancestor_no_kind no_kind_run v1.2.2 accepted signed-tag-on-main-at-exact-green-deployed-commit
waived_case waived_no_dry_run no_dry_run v1.2.3 fallback exact-commit-dry-run-not-verified
waived_case waived_dry_run_superseded dry_run_superseded v1.2.3 fallback exact-commit-dry-run-not-verified
waived_case waived_dry_runs_unavailable dry_runs_unavailable v1.2.3 fallback exact-commit-dry-runs-unavailable
waived_case waived_failed_ci failed_ci v1.2.3 fallback exact-main-ci-not-successful
waived_case waived_failed_required failed_required v1.2.3 fallback required-verification-not-successful
waived_case waived_superseded superseded v1.2.2 fallback exact-main-ci-superseded
waived_case waived_failed_dev failed_dev v1.2.3 fallback exact-source-dev-acceptance-not-successful
waived_case waived_wrong_dev_source wrong_dev_source v1.2.3 fallback exact-source-dev-acceptance-not-successful
waived_case waived_bad_signature bad_signature v1.2.3 fallback release-tag-signature-invalid
waived_case waived_not_on_main success v1.2.4 fallback release-tag-not-on-canonical-main
# Release selection's source evidence, Kind waived.
CASE_ARGS=--source-evidence waived_case waived_source no_kind_run v1.2.3 \
  accepted tag-at-exact-green-main-source-evidence
grep -Fq '(CI run 701; Kind waived; dry run 902)' <<<"$case_output" \
  || fail 'the Kind-waived source evidence does not say Kind was waived'
CASE_ARGS=--source-evidence waived_case waived_source_no_dry_run no_dry_run v1.2.3 \
  fallback exact-commit-dry-run-not-verified
CASE_ARGS=--source-evidence waived_case waived_source_failed_ci failed_ci v1.2.3 \
  fallback exact-main-ci-not-successful
# A dispatched dry run of the tagged commit still binds to it by its source line.
CASE_ARGS=--source-evidence waived_case waived_source_dispatch source_dispatch v1.2.2 \
  accepted tag-on-main-at-exact-green-commit-source-evidence
grep -Fxq release_tag_dry_run=932 <<<"$case_output" || fail 'the Kind-waived dispatch receipt does not report dry run 932'
CASE_ARGS=--source-evidence waived_case waived_source_dry_line_missing source_dry_line_missing v1.2.2 \
  fallback exact-commit-dry-run-not-verified
CASE_ARGS='--source-evidence --server-only' waived_case waived_server_only_no_dry_run no_dry_run v1.2.3 \
  accepted tag-at-exact-green-main-source-evidence-server-only
grep -Fq '(CI run 701; Kind waived; CLI dry run deferred to cli-release)' <<<"$case_output" \
  || fail 'the Kind-waived server-only receipt message did not match'
CASE_ARGS='--source-evidence --server-only' waived_case waived_server_only_failed_ci failed_ci v1.2.3 \
  fallback exact-main-ci-not-successful
# Any value but true or false refuses rather than waiving.
CASE_CHECK="$CHECK_SWITCH_INVALID" run_case switch_invalid success v1.2.3 fallback release-kind-switch-invalid
# Any other argument is a usage error.
for argument in --source --full source-evidence --server-only; do
  if (cd "$repo" && "$CHECK" "$argument" >/dev/null 2>&1); then
    fail "the receipt accepted the argument $argument"
  fi
done
if (cd "$repo" && "$CHECK" --server-only --source-evidence >/dev/null 2>&1); then
  fail 'the receipt accepted reversed --server-only --source-evidence'
fi
if (cd "$repo" && "$CHECK" --source-evidence --server-only --extra >/dev/null 2>&1); then
  fail 'the receipt accepted extra arguments after --server-only'
fi

if grep -qF "tags: ['v*']" "$ROOT/.gitea/workflows/ci.yaml"; then
  fail 'generic CI still runs redundantly for release tags'
fi

# Ancestor dry-run reuse: when no CLI, local-runtime, or cw_release.py source
# input changed since a green dry run (with passing Mac VM walk) on an ancestor
# commit on main, release selection reuses that dry run instead of forcing a
# 53-minute dry run on a dashboard/server-only hotfix (#6989).
ancestor_repo="$TMP/ancestor-repo"
mkdir -p "$ancestor_repo/.gitea/workflows" "$ancestor_repo/scripts/ci/release" \
  "$ancestor_repo/crates/codewire-dashboard-web/src/routes" \
  "$ancestor_repo/crates/codewire-cli/src" \
  "$ancestor_repo/crates/codewire-credential-service/src/mutation" \
  "$ancestor_repo/packages/codewire-design/src"
git init -q -b main "$ancestor_repo"
git -C "$ancestor_repo" config user.name 'Release Receipt Test'
git -C "$ancestor_repo" config user.email receipt@test.invalid
git -C "$ancestor_repo" config tag.gpgSign false
git -C "$ancestor_repo" remote add origin https://git.example.invalid/codewire/codewire.git
cp "$ROOT/.gitea/workflows/cw-release-dry-run.yaml" "$ancestor_repo/.gitea/workflows/cw-release-dry-run.yaml"
cp "$ROOT/scripts/ci/release/cw_release.py" "$ancestor_repo/scripts/ci/release/cw_release.py"
printf '[package]\nname = "codewire-dashboard-web"\n' >"$ancestor_repo/crates/codewire-dashboard-web/Cargo.toml"
printf 'pub fn route() {}\n' >"$ancestor_repo/crates/codewire-dashboard-web/src/routes/credentials.rs"
printf 'fn main() {}\n' >"$ancestor_repo/crates/codewire-cli/src/main.rs"
printf 'pub const WIRE: &str = "v1";\n' >"$ancestor_repo/crates/codewire-credential-service/src/mutation/wire.rs"
printf ':root { --gap: 1rem; }\n' >"$ancestor_repo/packages/codewire-design/src/tokens.css"
git -C "$ancestor_repo" add -A
git -C "$ancestor_repo" -c commit.gpgsign=false commit -q -m 'base'
anc_base_sha="$(git -C "$ancestor_repo" rev-parse HEAD)"

git -C "$ancestor_repo" switch -q -c side-dry
printf 'pub fn side() {}\n' >"$ancestor_repo/crates/codewire-dashboard-web/src/routes/credentials.rs"
git -C "$ancestor_repo" add -A
git -C "$ancestor_repo" -c commit.gpgsign=false commit -q -m 'side'
anc_side_sha="$(git -C "$ancestor_repo" rev-parse HEAD)"
git -C "$ancestor_repo" switch -q main

printf 'pub fn route() { /* hotfix */ }\n' >"$ancestor_repo/crates/codewire-dashboard-web/src/routes/credentials.rs"
printf ':root { --gap: 1.5rem; }\n' >"$ancestor_repo/packages/codewire-design/src/tokens.css"
git -C "$ancestor_repo" add -A
git -C "$ancestor_repo" -c commit.gpgsign=false commit -q -m 'dashboard hotfix'
anc_dash_sha="$(git -C "$ancestor_repo" rev-parse HEAD)"
git -C "$ancestor_repo" tag -a -m v2.0.1 v2.0.1

printf 'fn main() { println!("cli"); }\n' >"$ancestor_repo/crates/codewire-cli/src/main.rs"
git -C "$ancestor_repo" add -A
git -C "$ancestor_repo" -c commit.gpgsign=false commit -q -m 'cli change'
git -C "$ancestor_repo" tag -a -m v2.0.2 v2.0.2

git -C "$ancestor_repo" checkout -q "$anc_dash_sha"
git -C "$ancestor_repo" switch -q -c cred-branch
printf 'pub const WIRE: &str = "v2";\n' >"$ancestor_repo/crates/codewire-credential-service/src/mutation/wire.rs"
git -C "$ancestor_repo" add -A
git -C "$ancestor_repo" -c commit.gpgsign=false commit -q -m 'cred wire change'
anc_cred_sha="$(git -C "$ancestor_repo" rev-parse HEAD)"
git -C "$ancestor_repo" tag -a -m v2.0.3 v2.0.3

git -C "$ancestor_repo" checkout -q "$anc_dash_sha"
git -C "$ancestor_repo" switch -q -c manifest-branch
printf '\n# manifest edit\n' >>"$ancestor_repo/crates/codewire-dashboard-web/Cargo.toml"
git -C "$ancestor_repo" add -A
git -C "$ancestor_repo" -c commit.gpgsign=false commit -q -m 'dashboard manifest change'
anc_manifest_sha="$(git -C "$ancestor_repo" rev-parse HEAD)"
git -C "$ancestor_repo" tag -a -m v2.0.4 v2.0.4
git -C "$ancestor_repo" switch -q main

run_ancestor_case() { # NAME MODE TAG MAIN_SHA DRY_SHA EXPECTED REASON
  local name="$1" mode="$2" tag="$3" case_main="$4" dry_sha="$5" expected="$6" reason="$7"
  local tag_object tag_commit output
  tag_object="$(git -C "$ancestor_repo" rev-parse "refs/tags/$tag")"
  tag_commit="$(git -C "$ancestor_repo" rev-parse "refs/tags/$tag^{commit}")"
  output="$(cd "$ancestor_repo" && env \
    PATH="$mock_bin:$PATH" \
    REAL_GIT="$real_git" \
    FIXTURE_MODE="$mode" \
    FIXTURE_MAIN_SHA="$case_main" \
    FIXTURE_ANCESTOR_SHA="$anc_base_sha" \
    FIXTURE_DRY_RUN_SHA="$dry_sha" \
    FIXTURE_TAG_COMMIT="$tag_commit" \
    PREFLIGHT_RELEASE_TAG_REF="refs/tags/$tag" \
    PREFLIGHT_RELEASE_TAG_OBJECT_SHA="$tag_object" \
    PREFLIGHT_PUSH_REMOTE_NAME=origin \
    GITHUB_SERVER_URL='https://git.example.invalid/' \
    GITEA_TOKEN="$token_canary" \
    FIXTURE_TOKEN="$token_canary" \
    FIXTURE_CURL_ARGV_LOG="$curl_argv_log" \
    "$CHECK_KIND_WAIVED" ${CASE_ARGS:+"$CASE_ARGS"} 2>&1)" || fail "$name checker returned failure"
  case_output="$output"
  if ! grep -Fxq "release_tag_receipt=$expected" <<<"$output" \
      || ! grep -Fxq "release_tag_reason=$reason" <<<"$output"; then
    printf '%s\n' "$output" >&2
    fail "$name expected $expected ($reason)"
  fi
}

anc_cli_sha="$(git -C "$ancestor_repo" rev-parse "refs/tags/v2.0.2^{commit}")"
run_ancestor_case ancestor_dry_dashboard_full ancestor_dry_ok v2.0.1 "$anc_dash_sha" "$anc_base_sha" \
  accepted signed-tag-at-exact-green-deployed-main
grep -Fxq release_tag_dry_run=942 <<<"$case_output" || fail 'ancestor dry run 942 was not reported'
grep -Fq "(unchanged CLI/runtime inputs since $anc_base_sha)" <<<"$case_output" ||
  fail 'ancestor dry run message did not record the reused ancestor commit'
CASE_ARGS=--source-evidence run_ancestor_case ancestor_dry_dashboard_source ancestor_dry_ok v2.0.1 "$anc_dash_sha" "$anc_base_sha" \
  accepted tag-at-exact-green-main-source-evidence
CASE_ARGS=--source-evidence run_ancestor_case ancestor_dry_dispatched ancestor_dry_dispatch v2.0.1 "$anc_dash_sha" "$anc_base_sha" \
  accepted tag-at-exact-green-main-source-evidence
grep -Fxq release_tag_dry_run=943 <<<"$case_output" || fail 'dispatched ancestor dry run 943 was not reported'
# Changes to cw-release-dry-run.yaml paths, non-excluded cw_release.py inputs,
# or workspace manifests must still require a fresh dry run.
CASE_ARGS=--source-evidence run_ancestor_case ancestor_dry_cli_changed ancestor_dry_ok v2.0.2 "$anc_cli_sha" "$anc_base_sha" \
  fallback exact-commit-dry-run-not-verified
CASE_ARGS=--source-evidence run_ancestor_case ancestor_dry_cred_wire_changed ancestor_dry_ok v2.0.3 "$anc_cred_sha" "$anc_base_sha" \
  fallback exact-commit-dry-run-not-verified
CASE_ARGS=--source-evidence run_ancestor_case ancestor_dry_manifest_changed ancestor_dry_ok v2.0.4 "$anc_manifest_sha" "$anc_base_sha" \
  fallback exact-commit-dry-run-not-verified
# An ancestor dry run whose Mac walk skipped, that was superseded, or that sits
# on a side branch is never accepted.
CASE_ARGS=--source-evidence run_ancestor_case ancestor_dry_mac_walk_skipped ancestor_dry_mac_walk_skipped v2.0.1 "$anc_dash_sha" "$anc_base_sha" \
  fallback exact-commit-dry-run-mac-walk-not-walked
CASE_ARGS=--source-evidence run_ancestor_case ancestor_dry_superseded ancestor_dry_superseded v2.0.1 "$anc_dash_sha" "$anc_base_sha" \
  fallback exact-commit-dry-run-not-verified
CASE_ARGS=--source-evidence run_ancestor_case ancestor_dry_side_branch ancestor_dry_ok v2.0.1 "$anc_dash_sha" "$anc_side_sha" \
  fallback exact-commit-dry-run-not-verified

echo 'release tag tested-tree receipt fixtures: green'
