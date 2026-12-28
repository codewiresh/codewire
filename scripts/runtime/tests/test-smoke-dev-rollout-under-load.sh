#!/usr/bin/env bash
# Hermetic unit and contract tests for scripts/runtime/dev/smoke-dev-rollout-under-load.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$ROOT/scripts/runtime/dev/smoke-dev-rollout-under-load.sh"

mkdir -p "$ROOT/.tmp"
TMPDIR_TEST="$(mktemp -d "$ROOT/.tmp/test-rollout-load.XXXXXX")"
trap 'rm -rf "$TMPDIR_TEST"' EXIT

pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

assert_summary() {
  local label="$1" summary_file="$2" log_file="$3" expr="$4"
  if [[ ! -f "$summary_file" ]]; then
    local log_out="(missing $log_file)"
    [[ -f "$log_file" ]] && log_out="$(cat "$log_file")"
    fail "${label} summary missing (${summary_file}); output:"$'\n'"${log_out}"
  fi
  if ! jq -e "$expr" "$summary_file" >/dev/null; then
    local log_out=""
    [[ -f "$log_file" ]] && log_out=$'\n'"output:"$'\n'"$(cat "$log_file")"
    fail "${label} summary mismatch: $(cat "$summary_file")${log_out}"
  fi
}

make_fakes() {
  local dir="$1"
  cat >"$dir/cw" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="${FAKE_CW_STATE_DIR:?}"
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
  create)
    name=""
    i=1
    while [[ $i -lt ${#args[@]} ]]; do
      case "${args[$i]}" in
        --name) name="${args[$((i+1))]}"; i=$((i+2)) ;;
        *) i=$((i+1)) ;;
      esac
    done
    # Atomic sequence via mkdir lock
    while ! mkdir "$STATE_DIR/seq.lock" 2>/dev/null; do sleep 0.02; done
    n=1
    [[ -f "$STATE_DIR/env_seq" ]] && n=$(( $(cat "$STATE_DIR/env_seq") + 1 ))
    printf '%s\n' "$n" >"$STATE_DIR/env_seq"
    printf 'env-%s\t%s\n' "$n" "$name" >>"$STATE_DIR/envs.tsv"
    rmdir "$STATE_DIR/seq.lock"

    if [[ -f "$STATE_DIR/rollout_active" && "${FAKE_WORKER_CLOSED_DURING_ROLLOUT:-0}" == "1" ]]; then
      printf "rpc error: buffer's worker closed unexpectedly\n" >&2
      exit 1
    fi
    state="running"
    if [[ -f "$STATE_DIR/rollout_active" && "${FAKE_ERROR_STATE_DURING_ROLLOUT:-0}" == "1" ]]; then
      state="error"
    fi
    printf '{"id":"env-%s","name":"%s","state":"%s"}\n' "$n" "$name" "$state"
    ;;
  info)
    printf '{"id":"%s","state":"running"}\n' "${args[1]}"
    ;;
  exec)
    printf 'ROLLOUT_LOAD_OK\n'
    ;;
  ls)
    printf '['
    first=1
    if [[ -f "$STATE_DIR/envs.tsv" ]]; then
      while IFS=$'\t' read -r eid ename; do
        [[ -n "$eid" ]] || continue
        if [[ -f "$STATE_DIR/deleted.$eid" ]]; then continue; fi
        [[ "$first" == "1" ]] || printf ','
        first=0
        printf '{"id":"%s","name":"%s"}' "$eid" "$ename"
      done <"$STATE_DIR/envs.tsv"
    fi
    [[ "$first" == "1" ]] || printf ','
    printf '{"id":"env-unrelated","name":"keep-unrelated"}]\n'
    ;;
  rm)
    target=""
    for a in "${args[@]:1}"; do
      [[ "$a" == --* ]] || target="$a"
    done
    printf '%s\n' "$target" >>"$STATE_DIR/deleted_envs.log"
    touch "$STATE_DIR/deleted.$target"
    ;;
  *)
    exit 0
    ;;
esac
EOF
  chmod +x "$dir/cw"

  cat >"$dir/kubectl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
STATE_DIR="${FAKE_CW_STATE_DIR:?}"
printf '%s\n' "$*" >>"$STATE_DIR/kubectl.log"
if [[ "$*" == *"rollout restart"* ]]; then
  touch "$STATE_DIR/rollout_active"
  exit 0
fi
if [[ "$*" == *"rollout status"* ]]; then
  sleep "${FAKE_ROLLOUT_SLEEP_S:-1}"
  rm -f "$STATE_DIR/rollout_active"
  exit 0
fi
exit 0
EOF
  chmod +x "$dir/kubectl"
}

# Test 1: Refuses to run without --allow-rollout-restart.
t1="$TMPDIR_TEST/t1"
mkdir -p "$t1"
make_fakes "$t1"
if FAKE_CW_STATE_DIR="$t1" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --cw-bin "$t1/cw" --kubectl-bin "$t1/kubectl" >/dev/null 2>&1; then
  fail "t1 should have refused without --allow-rollout-restart"
fi
pass "refuses to run without explicit --allow-rollout-restart"

# Test 2: Hard-refuses Production URL, Production context, and Production namespace.
if FAKE_CW_STATE_DIR="$t1" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --allow-rollout-restart --server "https://codewire.sh" --cw-bin "$t1/cw" --kubectl-bin "$t1/kubectl" >/dev/null 2>&1; then
  fail "t2a should have refused Production URL"
fi
if FAKE_CW_STATE_DIR="$t1" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --allow-rollout-restart --kube-context "csrke2" --cw-bin "$t1/cw" --kubectl-bin "$t1/kubectl" >/dev/null 2>&1; then
  fail "t2b should have refused Production kube context"
fi
if FAKE_CW_STATE_DIR="$t1" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --allow-rollout-restart --namespace "prod" --cw-bin "$t1/cw" --kubectl-bin "$t1/kubectl" >/dev/null 2>&1; then
  fail "t2c should have refused Production namespace"
fi
pass "hard-refuses Production URL, kube context, and namespace"

# Test 3: Happy path runs continuous creates across rollout restart with 0 error states and exact cleanup.
t3="$TMPDIR_TEST/t3"
mkdir -p "$t3"
make_fakes "$t3"
summary3="$t3/summary.json"
FAKE_CW_STATE_DIR="$t3" FAKE_ROLLOUT_SLEEP_S=1 CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" \
    --allow-rollout-restart \
    --cw-bin "$t3/cw" \
    --kubectl-bin "$t3/kubectl" \
    --concurrency 2 \
    --interval-seconds 0 \
    --min-pre-rollout-creates 2 \
    --post-rollout-seconds 1 \
    --summary-json "$summary3"

jq -e '
  .ok == true and
  .total_creates >= 3 and
  .during_rollout_creates >= 1 and
  .failed_creates == 0 and
  .error_state_count == 0 and
  .worker_closed_count == 0 and
  .cleanup_failed == false
' "$summary3" >/dev/null || fail "t3 summary mismatch: $(cat "$summary3")"
grep -q "rollout restart deployment/codewire-orchestration" "$t3/kubectl.log" || fail "t3 missing rollout restart"
grep -q "rollout status deployment/codewire-orchestration" "$t3/kubectl.log" || fail "t3 missing rollout status"
! grep -Fxq "env-unrelated" "$t3/deleted_envs.log" || fail "t3 deleted unrelated env!"
pass "happy path runs continuous creates across rollout restart with zero error states"

# Test 4: 'error' state during rollout fails the gate and reports error_state_count > 0.
t4="$TMPDIR_TEST/t4"
mkdir -p "$t4"
make_fakes "$t4"
summary4="$t4/summary.json"
if FAKE_CW_STATE_DIR="$t4" FAKE_ROLLOUT_SLEEP_S=1 FAKE_ERROR_STATE_DURING_ROLLOUT=1 CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" \
    --allow-rollout-restart \
    --cw-bin "$t4/cw" \
    --kubectl-bin "$t4/kubectl" \
    --concurrency 1 \
    --interval-seconds 0 \
    --min-pre-rollout-creates 2 \
    --post-rollout-seconds 1 \
    --summary-json "$summary4" >"$t4/out.log" 2>&1; then
  fail "t4 should have failed on 'error' state during rollout"
fi
assert_summary "t4" "$summary4" "$t4/out.log" '.ok == false and .error_state_count >= 1'
pass "catches 'error' state during rollout restart"

# Test 5: "buffer's worker closed unexpectedly" during rollout fails and reconciles leftover exact-name sandboxes.
t5="$TMPDIR_TEST/t5"
mkdir -p "$t5"
make_fakes "$t5"
summary5="$t5/summary.json"
if FAKE_CW_STATE_DIR="$t5" FAKE_ROLLOUT_SLEEP_S=1 FAKE_WORKER_CLOSED_DURING_ROLLOUT=1 CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" \
    --allow-rollout-restart \
    --cw-bin "$t5/cw" \
    --kubectl-bin "$t5/kubectl" \
    --concurrency 1 \
    --interval-seconds 0 \
    --min-pre-rollout-creates 2 \
    --post-rollout-seconds 1 \
    --summary-json "$summary5" >"$t5/out.log" 2>&1; then
  fail "t5 should have failed on buffer's worker closed unexpectedly"
fi
assert_summary "t5" "$summary5" "$t5/out.log" '.ok == false and .worker_closed_count >= 1'
! grep -Fxq "env-unrelated" "$t5/deleted_envs.log" || fail "t5 deleted unrelated env!"
pass "catches buffer's worker closed unexpectedly and reconciles cleanup"

echo "ALL ROLLOUT UNDER LOAD TESTS PASSED"
