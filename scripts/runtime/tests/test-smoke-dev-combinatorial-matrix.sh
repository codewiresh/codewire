#!/usr/bin/env bash
# Hermetic unit and contract tests for scripts/runtime/dev/smoke-dev-combinatorial-matrix.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$ROOT/scripts/runtime/dev/smoke-dev-combinatorial-matrix.sh"

mkdir -p "$ROOT/.tmp"
TMPDIR_TEST="$(mktemp -d "$ROOT/.tmp/test-combo-matrix.XXXXXX")"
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

# Strip leading --server URL and --cloud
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
    name="" disk="" snapshot="" profile=""
    i=1
    while [[ $i -lt ${#args[@]} ]]; do
      case "${args[$i]}" in
        --name) name="${args[$((i+1))]}"; i=$((i+2)) ;;
        --disk) disk="${args[$((i+1))]}"; i=$((i+2)) ;;
        --snapshot) snapshot="${args[$((i+1))]}"; i=$((i+2)) ;;
        --profile) profile="${args[$((i+1))]}"; i=$((i+2)) ;;
        *) i=$((i+1)) ;;
      esac
    done
    if [[ -n "$snapshot" && -n "${FAKE_CREATE_SLEEP_S:-}" ]]; then
      sleep "$FAKE_CREATE_SLEEP_S"
    fi
    n=1
    [[ -f "$STATE_DIR/env_seq" ]] && n=$(( $(cat "$STATE_DIR/env_seq") + 1 ))
    printf '%s\n' "$n" >"$STATE_DIR/env_seq"
    env_id="env-$n"
    printf '%s\t%s\t%s\t%s\t%s\n' "$env_id" "$name" "$disk" "$snapshot" "$profile" >>"$STATE_DIR/envs.tsv"
    if [[ -n "$snapshot" && "${FAKE_FAIL_CREATE_AFTER_RECORD:-0}" == "1" ]]; then
      printf 'simulated mid-flight create failure\n' >&2
      exit 1
    fi
    printf '{"id":"%s","name":"%s","state":"running"}\n' "$env_id" "$name"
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
    # Include an unrelated sandbox that must never be deleted.
    [[ "$first" == "1" ]] || printf ','
    printf '{"id":"env-unrelated","name":"keep-me-sandbox"}'
    printf ']\n'
    ;;
  stop)
    exit 0
    ;;
  rm)
    target=""
    for a in "${args[@]:1}"; do
      [[ "$a" == --* ]] || target="$a"
    done
    printf '%s\n' "$target" >>"$STATE_DIR/deleted_envs.log"
    touch "$STATE_DIR/deleted.$target"
    ;;
  snapshot)
    sub="${args[1]:-}"
    case "$sub" in
      create)
        name=""
        i=2
        while [[ $i -lt ${#args[@]} ]]; do
          case "${args[$i]}" in
            --name) name="${args[$((i+1))]}"; i=$((i+2)) ;;
            *) i=$((i+1)) ;;
          esac
        done
        snap_id="snap-1"
        printf '%s\t%s\n' "$snap_id" "$name" >>"$STATE_DIR/snaps.tsv"
        printf '{"id":"%s","name":"%s","state":"ready"}\n' "$snap_id" "$name"
        ;;
      ls)
        printf '[{"id":"snap-unrelated","name":"keep-snap"}]\n'
        ;;
      rm)
        target=""
        for a in "${args[@]:2}"; do
          [[ "$a" == --* ]] || target="$a"
        done
        printf '%s\n' "$target" >>"$STATE_DIR/deleted_snaps.log"
        ;;
    esac
    ;;
  exec)
    target=""
    cmd_str=""
    i=1
    while [[ $i -lt ${#args[@]} ]]; do
      case "${args[$i]}" in
        --in) target="${args[$((i+1))]}"; i=$((i+2)) ;;
        --) cmd_str="${args[*]:$((i+1))}"; break ;;
        *) i=$((i+1)) ;;
      esac
    done
    if [[ "$cmd_str" == *".combo-matrix-marker && sync"* ]]; then
      marker="$(printf '%s\n' "$cmd_str" | sed -n "s/.*'\(combo-matrix-marker-[^']*\)'.*/\1/p")"
      printf '%s\n' "$marker" >"$STATE_DIR/marker"
      exit 0
    fi
    if [[ "$cmd_str" == *"cat /workspace/.combo-matrix-marker"* ]]; then
      if [[ "${FAKE_EXACT_EXEC_NO_SUCH_FILE:-0}" == "1" && "$target" == "env-2" ]]; then
        printf 'cat: /workspace/.combo-matrix-marker: No such file or directory\n' >&2
        exit 1
      fi
      cat "$STATE_DIR/marker"
      exit 0
    fi
    if [[ "$cmd_str" == *"curl "* ]]; then
      if [[ "${FAKE_CURL_FAIL_HTTP:-}" != "" ]]; then
        printf '%s 0.120\n' "$FAKE_CURL_FAIL_HTTP"
        exit 0
      fi
      printf '200 0.180\n'
      exit 0
    fi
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

# Test 1: Happy path runs exact (10GB) and +1GB (11GB) cells, verifies markers & TLS curl, cleans up exact resources only.
t1="$TMPDIR_TEST/t1"
mkdir -p "$t1"
make_fake_cw "$t1"
summary="$t1/summary.json"
FAKE_CW_STATE_DIR="$t1" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" \
    --cw-bin "$t1/cw" \
    --profile "id:prof-test-1" \
    --disk-gb 10 \
    --create-budget-seconds 5 \
    --curl-budget-seconds 5 \
    --summary-json "$summary"

jq -e '
  .ok == true and
  .source_disk_gb == 10 and
  (.cells | length == 2) and
  (.cells[0].cell == "exact" and .cells[0].disk_gb == 10 and .cells[0].first_exec_ok == true and .cells[0].curl_http == "200") and
  (.cells[1].cell == "plus1gb" and .cells[1].disk_gb == 11 and .cells[1].first_exec_ok == true and .cells[1].curl_http == "200")
' "$summary" >/dev/null || fail "t1 summary JSON mismatch: $(cat "$summary")"

# Verify both exact and +1GB creates passed --snapshot AND --profile
grep -q $'env-2\tcombo-matrix-exact-.*\t10GB\tsnap-1\tid:prof-test-1' "$t1/envs.tsv" || fail "t1 exact cell args missing"
grep -q $'env-3\tcombo-matrix-plus1gb-.*\t11GB\tsnap-1\tid:prof-test-1' "$t1/envs.tsv" || fail "t1 plus1gb cell args missing"
# Verify exact cleanup of our 3 envs and 1 snapshot, and NOT env-unrelated
grep -Fxq "env-1" "$t1/deleted_envs.log" || fail "t1 did not delete source env"
grep -Fxq "env-2" "$t1/deleted_envs.log" || fail "t1 did not delete exact env"
grep -Fxq "env-3" "$t1/deleted_envs.log" || fail "t1 did not delete plus1gb env"
! grep -Fxq "env-unrelated" "$t1/deleted_envs.log" || fail "t1 deleted unrelated env!"
grep -Fxq "snap-1" "$t1/deleted_snaps.log" || fail "t1 did not delete snapshot"
pass "happy path runs exact and +1GB matrix with exact cleanup"

# Test 2: First cw exec failure ("No such file or directory") fails immediately without retry and cleans up.
t2="$TMPDIR_TEST/t2"
mkdir -p "$t2"
make_fake_cw "$t2"
if FAKE_CW_STATE_DIR="$t2" FAKE_EXACT_EXEC_NO_SUCH_FILE=1 CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --cw-bin "$t2/cw" --profile "id:prof-test-1" --disk-gb 10 >"$t2/out.log" 2>&1; then
  fail "t2 should have failed on first cw exec error"
fi
grep -q "FIRST cw exec failed" "$t2/out.log" || fail "t2 missing first exec failure message"
grep -Fxq "env-1" "$t2/deleted_envs.log" || fail "t2 did not clean up source env on failure"
grep -Fxq "env-2" "$t2/deleted_envs.log" || fail "t2 did not clean up exact env on failure"
grep -Fxq "snap-1" "$t2/deleted_snaps.log" || fail "t2 did not clean up snapshot on failure"
pass "first cw exec failure fails immediately and cleans up"

# Test 3: TLS interception curl returning HTTP 000 fails (#8637 regression detection).
t3="$TMPDIR_TEST/t3"
mkdir -p "$t3"
make_fake_cw "$t3"
if FAKE_CW_STATE_DIR="$t3" FAKE_CURL_FAIL_HTTP="000" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --cw-bin "$t3/cw" --profile "id:prof-test-1" --disk-gb 10 >"$t3/out.log" 2>&1; then
  fail "t3 should have failed on HTTP 000 TLS curl"
fi
grep -q "returned HTTP '000'" "$t3/out.log" || fail "t3 missing HTTP 000 diagnostic"
pass "TLS interception curl HTTP 000 failure caught"

# Test 4: Create latency exceeding budget fails (cold-boot standby PVC starvation).
t4="$TMPDIR_TEST/t4"
mkdir -p "$t4"
make_fake_cw "$t4"
if FAKE_CW_STATE_DIR="$t4" FAKE_CREATE_SLEEP_S=2 CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --cw-bin "$t4/cw" --profile "id:prof-test-1" --disk-gb 10 --create-budget-seconds 1 >"$t4/out.log" 2>&1; then
  fail "t4 should have failed on create latency budget"
fi
grep -q "exceeded budget" "$t4/out.log" || fail "t4 missing latency budget message"
pass "create latency budget enforcement caught"

# Test 5: Mid-flight create failure still resolves and deletes created sandbox by exact name.
t5="$TMPDIR_TEST/t5"
mkdir -p "$t5"
make_fake_cw "$t5"
if FAKE_CW_STATE_DIR="$t5" FAKE_FAIL_CREATE_AFTER_RECORD=1 CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --cw-bin "$t5/cw" --profile "id:prof-test-1" --disk-gb 10 >"$t5/out.log" 2>&1; then
  fail "t5 should have failed on mid-flight create error"
fi
grep -Fxq "env-2" "$t5/deleted_envs.log" || fail "t5 did not reconcile and delete exact-name env-2 after mid-flight failure"
! grep -Fxq "env-unrelated" "$t5/deleted_envs.log" || fail "t5 deleted unrelated env!"
pass "mid-flight create failure reconciles exact-name cleanup"

# Test 6: Refuses non-dev URL without --allow-non-dev.
if CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --server "https://codewire.sh" --cw-bin "$t1/cw" --profile "id:prof-test-1" >/dev/null 2>&1; then
  fail "t6 should have refused non-dev server without --allow-non-dev"
fi
pass "refuses non-dev server without --allow-non-dev"

echo "ALL COMBINATORIAL MATRIX TESTS PASSED"
