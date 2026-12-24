#!/usr/bin/env bash
# Hermetic unit and contract tests for scripts/runtime/dev/smoke-dev-exec-soak.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$ROOT/scripts/runtime/dev/smoke-dev-exec-soak.sh"

mkdir -p "$ROOT/.tmp"
TMPDIR_TEST="$(mktemp -d "$ROOT/.tmp/test-exec-soak.XXXXXX")"
trap 'rm -rf "$TMPDIR_TEST"' EXIT

pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

make_fake_cw() {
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
    printf 'env-soak-1\t%s\n' "$name" >>"$STATE_DIR/envs.tsv"
    printf '{"id":"env-soak-1","name":"%s","state":"running"}\n' "$name"
    ;;
  ls)
    printf '['
    first=1
    if [[ -f "$STATE_DIR/envs.tsv" ]]; then
      while IFS=$'\t' read -r eid ename; do
        [[ -n "$eid" ]] || continue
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
    ;;
  exec)
    count=1
    [[ -f "$STATE_DIR/exec_count" ]] && count=$(( $(cat "$STATE_DIR/exec_count") + 1 ))
    printf '%s\n' "$count" >"$STATE_DIR/exec_count"
    if [[ -n "${FAKE_FAIL_AT_ITER:-}" && "$count" == "$FAKE_FAIL_AT_ITER" ]]; then
      printf 'connection=126: session ceiling exhausted\n' >&2
      exit 1
    fi
    # Extract args after --
    i=1
    while [[ $i -lt ${#args[@]} ]]; do
      if [[ "${args[$i]}" == "--" ]]; then
        # args[$((i+1))] is printf, args[$((i+2))] is format, args[$((i+3))] is iter, args[$((i+4))] is run_id
        # shellcheck disable=SC2059
        printf "${args[$((i+2))]}" "${args[$((i+3))]}" "${args[$((i+4))]}"
        exit 0
      fi
      i=$((i+1))
    done
    exit 0
    ;;
  *)
    printf 'unexpected fake cw command: %s\n' "$cmd" >&2
    exit 2
    ;;
esac
EOF
  chmod +x "$dir/cw"
}

# Test 1: Full 200 sequential cw exec iterations pass against a single sandbox and clean up exact sandbox.
t1="$TMPDIR_TEST/t1"
mkdir -p "$t1"
make_fake_cw "$t1"
summary1="$t1/summary.json"
FAKE_CW_STATE_DIR="$t1" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --cw-bin "$t1/cw" --summary-json "$summary1"

jq -e '
  .ok == true and
  .iterations == 200 and
  .succeeded == 200 and
  .failed == 0 and
  .first_failure_iteration == 0 and
  .environment_id == "env-soak-1"
' "$summary1" >/dev/null || fail "t1 summary mismatch: $(cat "$summary1")"
[[ "$(cat "$t1/exec_count")" == "200" ]] || fail "t1 expected 200 execs, got $(cat "$t1/exec_count")"
grep -Fxq "env-soak-1" "$t1/deleted_envs.log" || fail "t1 did not delete soak sandbox"
! grep -Fxq "env-unrelated" "$t1/deleted_envs.log" || fail "t1 deleted unrelated sandbox"
pass "default 200 sequential cw exec soak passes with exact cleanup"

# Test 2: Simulated connection=126 exhaustion at iteration 127 fails fast, records iteration 127, and cleans up.
t2="$TMPDIR_TEST/t2"
mkdir -p "$t2"
make_fake_cw "$t2"
summary2="$t2/summary.json"
if FAKE_CW_STATE_DIR="$t2" FAKE_FAIL_AT_ITER=127 CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --cw-bin "$t2/cw" --iterations 200 --summary-json "$summary2" >"$t2/out.log" 2>&1; then
  fail "t2 should have failed at iteration 127"
fi
jq -e '
  .ok == false and
  .succeeded == 126 and
  .failed == 1 and
  .first_failure_iteration == 127
' "$summary2" >/dev/null || fail "t2 summary mismatch: $(cat "$summary2")"
[[ "$(cat "$t2/exec_count")" == "127" ]] || fail "t2 did not fail fast at 127 (ran $(cat "$t2/exec_count"))"
grep -Fxq "env-soak-1" "$t2/deleted_envs.log" || fail "t2 did not clean up sandbox after failure"
pass "connection=126 exhaustion at iteration 127 caught, reported, and cleaned up"

# Test 3: --existing-env reuses sandbox and never deletes it.
t3="$TMPDIR_TEST/t3"
mkdir -p "$t3"
make_fake_cw "$t3"
FAKE_CW_STATE_DIR="$t3" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --cw-bin "$t3/cw" --existing-env "env-preexisting" --iterations 5 >/dev/null 2>&1
[[ ! -f "$t3/deleted_envs.log" ]] || fail "t3 deleted --existing-env!"
pass "--existing-env reuses sandbox without deleting it"

echo "ALL EXEC SOAK TESTS PASSED"
