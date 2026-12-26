#!/usr/bin/env bash
# Hermetic unit and contract tests for scripts/runtime/dev/smoke-metal-v2-release.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$ROOT/scripts/runtime/dev/smoke-metal-v2-release.sh"

mkdir -p "$ROOT/.tmp"
TMPDIR_TEST="$(mktemp -d "$ROOT/.tmp/test-metal-v2-release-smoke.XXXXXX")"
trap 'rm -rf "$TMPDIR_TEST"' EXIT

pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

make_fake_cw() {
  local dir="$1"
  cat >"$dir/cw" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="${FAKE_CW_STATE_DIR:?}"
LOG_FILE="$STATE_DIR/calls.log"
printf '%s\n' "$*" >>"$LOG_FILE"

args=()
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --server) shift 2 ;;
    --cloud) shift ;;
    *) args+=("$1"); shift ;;
  esac
done

cmd="${args[0]:-}"
case "$cmd" in
  whoami)
    printf '{"id":"user-smoke","email":"%s"}\n' "${FAKE_WHOAMI_EMAIL:-smoke@example.invalid}"
    ;;
  create)
    name="" profile="" no_profile=0
    i=1
    while [[ $i -lt ${#args[@]} ]]; do
      case "${args[$i]}" in
        --name) name="${args[$((i+1))]}"; i=$((i+2)) ;;
        --profile) profile="${args[$((i+1))]}"; i=$((i+2)) ;;
        --no-profile) no_profile=1; i=$((i+1)) ;;
        *) i=$((i+1)) ;;
      esac
    done
    while ! mkdir "$STATE_DIR/.create.lock" 2>/dev/null; do
      sleep 0.01
    done
    n=1
    [[ -f "$STATE_DIR/env_seq" ]] && n=$(( $(cat "$STATE_DIR/env_seq") + 1 ))
    printf '%s\n' "$n" >"$STATE_DIR/env_seq"
    env_id="env-$n"
    printf '%s\t%s\t%s\t%s\n' "$env_id" "$name" "$no_profile" "$profile" >>"$STATE_DIR/envs.tsv"
    printf 'running\n' >"$STATE_DIR/state.$env_id"
    rmdir "$STATE_DIR/.create.lock"
    if [[ "$no_profile" == "0" && "${FAKE_FAIL_PROFILE_CREATE_AFTER_RECORD:-0}" == "1" ]]; then
      printf 'simulated mid-flight profile create failure\n' >&2
      exit 1
    fi
    if [[ "$name" == *"-gr2-"* && "${FAKE_FAIL_GR2_CREATE_AFTER_RECORD:-0}" == "1" ]]; then
      printf 'simulated mid-flight golden-restore burst create failure\n' >&2
      exit 1
    fi
    printf '{"id":"%s","name":"%s","state":"running"}\n' "$env_id" "$name"
    ;;
  info)
    target="${args[1]:-}"
    st="$(cat "$STATE_DIR/state.$target" 2>/dev/null || echo running)"
    if [[ "$st" == "suspended" ]]; then
      printf '{"id":"%s","state":"running","suspended_at":"2026-12-25T12:00:00Z"}\n' "$target"
    else
      printf '{"id":"%s","state":"running","suspended_at":null}\n' "$target"
    fi
    ;;
  suspend)
    target="${args[1]:-}"
    printf 'suspended\n' >"$STATE_DIR/state.$target"
    ;;
  resume)
    target="${args[1]:-}"
    printf 'running\n' >"$STATE_DIR/state.$target"
    ;;
  exec)
    target=""
    i=1
    while [[ $i -lt ${#args[@]} ]]; do
      case "${args[$i]}" in
        --in) target="${args[$((i+1))]}"; i=$((i+2)) ;;
        --) i=$((i+1)); break ;;
        *) i=$((i+1)) ;;
      esac
    done
    call_n=1
    [[ -f "$STATE_DIR/exec_seq" ]] && call_n=$(( $(cat "$STATE_DIR/exec_seq") + 1 ))
    printf '%s\n' "$call_n" >"$STATE_DIR/exec_seq"
    if [[ "${FAKE_EXEC_TIMEOUT_ON_CALL:-0}" == "$call_n" ]]; then
      sleep 5
    fi
    if [[ "${FAKE_EXEC_TAILNET_DROP_ON_CALL:-0}" == "$call_n" ]]; then
      printf 'ERROR: reach the environment over its tailnet: WorkspaceAccess host key missing\n' >&2
      exit 1
    fi
    if [[ "${FAKE_EXEC_503_ON_CALL:-0}" == "$call_n" ]]; then
      printf 'ERROR: ExecService/Exec failed: status 503 Service Unavailable\n' >&2
      exit 1
    fi
    # Execute the payload sh command safely to return exact marker.
    "${args[@]:$i}"
    ;;
  ls)
    printf '['
    first=1
    if [[ -f "$STATE_DIR/envs.tsv" ]]; then
      while IFS=$'\t' read -r eid ename _rest; do
        [[ -n "$eid" ]] || continue
        if [[ -f "$STATE_DIR/deleted.$eid" ]]; then continue; fi
        [[ "$first" == "1" ]] || printf ','
        first=0
        printf '{"id":"%s","name":"%s"}' "$eid" "$ename"
      done <"$STATE_DIR/envs.tsv"
    fi
    [[ "$first" == "1" ]] || printf ','
    printf '{"id":"env-unrelated","name":"keep-me-sandbox"}'
    printf ']\n'
    ;;
  rm)
    target=""
    for a in "${args[@]:1}"; do
      [[ "$a" == --* ]] || target="$a"
    done
    if [[ "${FAKE_FAIL_RM:-0}" == "1" ]]; then
      printf 'simulated rm failure\n' >&2
      exit 1
    fi
    printf '%s\n' "$target" >>"$STATE_DIR/deleted_envs.log"
    touch "$STATE_DIR/deleted.$target"
    ;;
  credentials)
    sub="${args[1]:-}"
    case "$sub" in
      profiles)
        printf '[{"id":"prof-default","name":"default","is_default":true}'
        if [[ -f "$STATE_DIR/profiles.tsv" ]]; then
          while IFS=$'\t' read -r pid pname; do
            [[ -n "$pid" ]] || continue
            [[ -f "$STATE_DIR/deleted_prof.$pid" ]] && continue
            printf ',{"id":"%s","name":"%s","is_default":false}' "$pid" "$pname"
          done <"$STATE_DIR/profiles.tsv"
        fi
        printf ']\n'
        ;;
      add)
        name=""
        i=2
        while [[ $i -lt ${#args[@]} ]]; do
          case "${args[$i]}" in
            --name) name="${args[$((i+1))]}"; i=$((i+2)) ;;
            *) i=$((i+1)) ;;
          esac
        done
        cat >/dev/null
        printf 'cred-1\t%s\n' "$name" >>"$STATE_DIR/creds.tsv"
        ;;
      list)
        printf '['
        first=1
        if [[ -f "$STATE_DIR/creds.tsv" ]]; then
          while IFS=$'\t' read -r cid cname; do
            [[ -n "$cid" ]] || continue
            [[ -f "$STATE_DIR/deleted_cred.$cid" ]] && continue
            [[ "$first" == "1" ]] || printf ','
            first=0
            printf '{"id":"%s","name":"%s","provider":"anthropic"}' "$cid" "$cname"
          done <"$STATE_DIR/creds.tsv"
        fi
        printf ']\n'
        ;;
      --profile)
        pname="${args[2]:-}"
        action="${args[3]:-}"
        if [[ "$action" == "set" ]]; then
          printf 'prof-1\t%s\n' "$pname" >>"$STATE_DIR/profiles.tsv"
        elif [[ "$action" == "delete" ]]; then
          pid="${pname#id:}"
          printf '%s\n' "$pid" >>"$STATE_DIR/deleted_profs.log"
          touch "$STATE_DIR/deleted_prof.$pid"
        fi
        ;;
      delete)
        cid="${args[2]#id:}"
        printf '%s\n' "$cid" >>"$STATE_DIR/deleted_creds.log"
        touch "$STATE_DIR/deleted_cred.$cid"
        ;;
    esac
    ;;
  *)
    printf 'unexpected cw command: %s\n' "$*" >&2
    exit 91
    ;;
esac
EOF
  chmod +x "$dir/cw"
}

FAKE_BIN="$TMPDIR_TEST/bin"
mkdir -p "$FAKE_BIN"
make_fake_cw "$FAKE_BIN"

# Test 1: Happy path runs all 4 checks (no-profile, suspend/resume, disposable profile, golden-restore burst) and cleans up exact IDs.
T1="$TMPDIR_TEST/t1"
mkdir -p "$T1"
SUMMARY="$T1/summary.json"
FAKE_CW_STATE_DIR="$T1" \
  CODEWIRE_DEV_SMOKE_API_KEY="cw_$(printf 'a%.0s' {1..64})" \
  EXPECTED_CODEWIRE_SMOKE_USER_EMAIL="smoke@example.invalid" \
  "$SCRIPT" --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 --summary-json "$SUMMARY" >"$T1/out" 2>&1 ||
  fail "t1 happy path failed: $(cat "$T1/out")"

grep -q 'ok check=no_profile_exec' "$T1/out" || fail "t1 missing no_profile_exec"
grep -q 'ok check=suspend_resume_exec' "$T1/out" || fail "t1 missing suspend_resume_exec"
grep -q 'ok check=profile_exec' "$T1/out" || fail "t1 missing profile_exec"
grep -q 'ok check=golden_restore_create' "$T1/out" || fail "t1 missing golden_restore_create"
grep -q 'ok check=golden_restore_exec' "$T1/out" || fail "t1 missing golden_restore_exec"
grep -q 'cleanup status=deleted' "$T1/out" || fail "t1 missing cleanup status=deleted"
grep -q 'PASS run=' "$T1/out" || fail "t1 missing PASS"
grep -q -- '--cpu 2 --memory 8192 --disk 120' "$T1/calls.log" || fail "t1 missing golden-restore shape flags"
grep -qx 'env-1' "$T1/deleted_envs.log" || fail "t1 did not delete env-1"
grep -qx 'env-2' "$T1/deleted_envs.log" || fail "t1 did not delete env-2"
grep -qx 'env-3' "$T1/deleted_envs.log" || fail "t1 did not delete env-3"
grep -qx 'env-4' "$T1/deleted_envs.log" || fail "t1 did not delete env-4"
! grep -qx 'env-unrelated' "$T1/deleted_envs.log" || fail "t1 deleted unrelated sandbox"
grep -qx 'prof-1' "$T1/deleted_profs.log" || fail "t1 did not delete disposable profile"
grep -qx 'cred-1' "$T1/deleted_creds.log" || fail "t1 did not delete disposable cred"
jq -e '.ok == true and .profile.skipped == false and .golden_restore.skipped == false and .golden_restore.burst == 2 and (.golden_restore.environment_ids | length == 2)' "$SUMMARY" >/dev/null || fail "t1 invalid summary json"
pass "happy path executes all 4 checks and cleans up exact resources"

# Test 2: cw exec timeout fails fast with clear inline_bound/timeout diagnostics and cleans up exact sandbox.
T2="$TMPDIR_TEST/t2"
mkdir -p "$T2"
if FAKE_CW_STATE_DIR="$T2" FAKE_EXEC_TIMEOUT_ON_CALL=1 \
    CODEWIRE_DEV_SMOKE_API_KEY="cw_$(printf 'b%.0s' {1..64})" \
    "$SCRIPT" --cw-bin "$FAKE_BIN/cw" --exec-timeout-seconds 1 --poll-seconds 1 >"$T2/out" 2>&1; then
  fail "t2 should have failed on exec timeout"
fi
grep -q 'FAIL check=no_profile_exec class=timeout' "$T2/out" || fail "t2 missing timeout classification: $(cat "$T2/out")"
grep -q 'inline_bound' "$T2/out" || fail "t2 missing inline_bound diagnostic hint"
grep -qx 'env-1' "$T2/deleted_envs.log" || fail "t2 did not clean up env-1 after exec timeout"
pass "exec timeout fails fast with inline_bound diagnostic and exact cleanup"

# Test 3: tailnet/WorkspaceAccess drop fails fast with inline_bound_tailnet_drop and cleans up.
T3="$TMPDIR_TEST/t3"
mkdir -p "$T3"
if FAKE_CW_STATE_DIR="$T3" FAKE_EXEC_TAILNET_DROP_ON_CALL=2 \
    CODEWIRE_DEV_SMOKE_API_KEY="cw_$(printf 'c%.0s' {1..64})" \
    "$SCRIPT" --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 >"$T3/out" 2>&1; then
  fail "t3 should have failed on post-resume tailnet drop"
fi
grep -q 'FAIL check=suspend_resume_exec class=inline_bound_tailnet_drop' "$T3/out" ||
  fail "t3 missing inline_bound_tailnet_drop: $(cat "$T3/out")"
grep -qx 'env-1' "$T3/deleted_envs.log" || fail "t3 did not clean up env-1"
pass "tailnet drop after resume classified and cleaned up"

# Test 4: mid-flight profile create failure still resolves by exact name and cleans up both sandboxes + disposable profile/cred.
T4="$TMPDIR_TEST/t4"
mkdir -p "$T4"
if FAKE_CW_STATE_DIR="$T4" FAKE_FAIL_PROFILE_CREATE_AFTER_RECORD=1 \
    CODEWIRE_DEV_SMOKE_API_KEY="cw_$(printf 'd%.0s' {1..64})" \
    "$SCRIPT" --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 >"$T4/out" 2>&1; then
  fail "t4 should have failed on profile create"
fi
grep -q 'FAIL check=profile_create class=create_failed' "$T4/out" || fail "t4 missing create_failed"
grep -qx 'env-1' "$T4/deleted_envs.log" || fail "t4 did not delete env-1"
grep -qx 'env-2' "$T4/deleted_envs.log" || fail "t4 did not resolve and delete env-2 by exact name"
grep -qx 'prof-1' "$T4/deleted_profs.log" || fail "t4 did not delete disposable profile"
grep -qx 'cred-1' "$T4/deleted_creds.log" || fail "t4 did not delete disposable cred"
pass "mid-flight create failure resolves by exact name and cleans up all scratch objects"

# Test 5: --skip-profile runs checks 1 and 2, skips check 3, and works with --allow-non-dev + CODEWIRE_PROD_SMOKE_API_KEY.
T5="$TMPDIR_TEST/t5"
mkdir -p "$T5"
FAKE_CW_STATE_DIR="$T5" \
  CODEWIRE_PROD_SMOKE_API_KEY="cw_$(printf 'e%.0s' {1..64})" \
  "$SCRIPT" --server https://codewire.sh --allow-non-dev --skip-profile --region eu \
  --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 >"$T5/out" 2>&1 ||
  fail "t5 skip-profile failed: $(cat "$T5/out")"
grep -q 'skipped check=profile_exec reason=skip_profile' "$T5/out" || fail "t5 missing skip line"
grep -q -- '--region eu' "$T5/calls.log" || fail "t5 missing --region eu"
grep -qx 'env-1' "$T5/deleted_envs.log" || fail "t5 did not delete env-1"
pass "--skip-profile and --allow-non-dev prod auth work cleanly"

# Test 6: cleanup failure fails the smoke check even when all checks pass.
T6="$TMPDIR_TEST/t6"
mkdir -p "$T6"
if FAKE_CW_STATE_DIR="$T6" FAKE_FAIL_RM=1 \
    CODEWIRE_DEV_SMOKE_API_KEY="cw_$(printf 'f%.0s' {1..64})" \
    "$SCRIPT" --skip-profile --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 >"$T6/out" 2>&1; then
  fail "t6 should have failed when cleanup failed"
fi
grep -q 'cleanup status=INCOMPLETE' "$T6/out" || fail "t6 missing INCOMPLETE cleanup status"
grep -q 'FAIL check=cleanup class=cleanup_failed' "$T6/out" || fail "t6 missing cleanup_failed"
pass "cleanup failure fails the run"

# Test 7: refuses non-dev server without --allow-non-dev and refuses set -x.
if bash -x "$SCRIPT" --help >/dev/null 2>&1; then
  fail "t7 accepted shell tracing"
fi
if "$SCRIPT" --server https://codewire.sh --cw-bin "$FAKE_BIN/cw" >/dev/null 2>&1; then
  fail "t7 accepted non-dev server without --allow-non-dev"
fi
pass "safety guards refuse set -x and non-dev server without opt-in"

# Test 8: golden-restore 503 ExecService/Exec failure fails fast and cleans up all burst sandboxes.
T8="$TMPDIR_TEST/t8"
mkdir -p "$T8"
if FAKE_CW_STATE_DIR="$T8" FAKE_EXEC_503_ON_CALL=4 \
    CODEWIRE_DEV_SMOKE_API_KEY="cw_$(printf '1%.0s' {1..64})" \
    "$SCRIPT" --skip-profile --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 >"$T8/out" 2>&1; then
  fail "t8 should have failed on golden-restore 503 exec"
fi
grep -q 'FAIL check=golden_restore_exec class=exec_failed' "$T8/out" ||
  fail "t8 missing golden_restore_exec failure: $(cat "$T8/out")"
grep -q '503 Service Unavailable' "$T8/out" || fail "t8 missing 503 diagnostic detail"
grep -qx 'env-1' "$T8/deleted_envs.log" || fail "t8 did not clean up env-1"
grep -qx 'env-2' "$T8/deleted_envs.log" || fail "t8 did not clean up burst env-2"
grep -qx 'env-3' "$T8/deleted_envs.log" || fail "t8 did not clean up burst env-3"
! grep -qx 'env-unrelated' "$T8/deleted_envs.log" || fail "t8 deleted unrelated sandbox"
pass "golden-restore 503 exec failure fails fast and cleans up all burst sandboxes"

# Test 9: mid-flight golden-restore burst create failure resolves and cleans up all burst sandboxes by exact name.
T9="$TMPDIR_TEST/t9"
mkdir -p "$T9"
if FAKE_CW_STATE_DIR="$T9" FAKE_FAIL_GR2_CREATE_AFTER_RECORD=1 \
    CODEWIRE_DEV_SMOKE_API_KEY="cw_$(printf '2%.0s' {1..64})" \
    "$SCRIPT" --skip-profile --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 >"$T9/out" 2>&1; then
  fail "t9 should have failed on mid-flight gr2 create"
fi
grep -q 'FAIL check=golden_restore_create class=create_failed' "$T9/out" ||
  fail "t9 missing golden_restore_create failure: $(cat "$T9/out")"
grep -qx 'env-1' "$T9/deleted_envs.log" || fail "t9 did not clean up env-1"
grep -qx 'env-2' "$T9/deleted_envs.log" || fail "t9 did not clean up burst env-2"
grep -qx 'env-3' "$T9/deleted_envs.log" || fail "t9 did not resolve and clean up burst env-3 by exact name"
! grep -qx 'env-unrelated' "$T9/deleted_envs.log" || fail "t9 deleted unrelated sandbox"
pass "mid-flight golden-restore burst create failure cleans up all burst sandboxes by exact name"

# Test 10: --skip-golden-restore skips check 4 and invalid burst bounds are refused.
T10="$TMPDIR_TEST/t10"
mkdir -p "$T10"
SUMMARY10="$T10/summary.json"
FAKE_CW_STATE_DIR="$T10" \
  CODEWIRE_DEV_SMOKE_API_KEY="cw_$(printf '3%.0s' {1..64})" \
  "$SCRIPT" --skip-profile --skip-golden-restore --cw-bin "$FAKE_BIN/cw" --poll-seconds 1 --summary-json "$SUMMARY10" >"$T10/out" 2>&1 ||
  fail "t10 skip-golden-restore failed: $(cat "$T10/out")"
grep -q 'skipped check=golden_restore_exec reason=skip_golden_restore' "$T10/out" || fail "t10 missing skip line"
jq -e '.ok == true and .golden_restore.skipped == true' "$SUMMARY10" >/dev/null || fail "t10 invalid summary json"
if "$SCRIPT" --golden-restore-burst 9 --cw-bin "$FAKE_BIN/cw" >/dev/null 2>&1; then
  fail "t10 accepted burst > 8"
fi
if "$SCRIPT" --golden-restore-burst 0 --cw-bin "$FAKE_BIN/cw" >/dev/null 2>&1; then
  fail "t10 accepted burst == 0"
fi
pass "--skip-golden-restore and burst bounds behave as expected"
