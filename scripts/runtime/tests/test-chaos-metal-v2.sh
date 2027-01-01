#!/usr/bin/env bash
# Hermetic unit and contract tests for scripts/runtime/dev/chaos-metal-v2.sh (#9227).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$ROOT/scripts/runtime/dev/chaos-metal-v2.sh"

mkdir -p "$ROOT/.tmp"
TMPDIR_TEST="$(mktemp -d "$ROOT/.tmp/test-chaos-metal-v2.XXXXXX")"
trap 'rm -rf "$TMPDIR_TEST"' EXIT

pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

make_fakes() {
  local dir="$1"
  cat >"$dir/cw" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="${FAKE_CW_STATE_DIR:?}"
printf '%s\n' "$*" >>"$STATE_DIR/cw.log"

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
    printf '{"id":"user-chaos","email":"chaos@example.invalid"}\n'
    ;;
  create)
    name=""
    i=1
    while [[ $i -lt ${#args[@]} ]]; do
      case "${args[$i]}" in
        --name) name="${args[$((i+1))]}"; i=$((i+2)) ;;
        *) i=$((i+1)) ;;
      esac
    done
    while ! mkdir "$STATE_DIR/seq.lock" 2>/dev/null; do sleep 0.01; done
    n=1
    [[ -f "$STATE_DIR/env_seq" ]] && n=$(( $(cat "$STATE_DIR/env_seq") + 1 ))
    printf '%s\n' "$n" >"$STATE_DIR/env_seq"
    env_id="env-chaos-$n"
    printf '%s\t%s\n' "$env_id" "$name" >>"$STATE_DIR/envs.tsv"
    printf 'running\n' >"$STATE_DIR/state.$env_id"
    rmdir "$STATE_DIR/seq.lock"
    if [[ "$name" == *"-b2-"* && "${FAKE_FAIL_BURST2:-0}" == "1" ]]; then
      printf 'simulated burst2 failure\n' >&2
      exit 1
    fi
    printf '{"id":"%s","name":"%s","state":"running"}\n' "$env_id" "$name"
    ;;
  info)
    target="${args[1]:-}"
    st="$(cat "$STATE_DIR/state.$target" 2>/dev/null || echo running)"
    if [[ "${FAKE_STUCK_ERROR_ENV:-}" == "$target" ]]; then
      printf '{"id":"%s","state":"error","error_reason":"stuck transition"}\n' "$target"
    elif [[ "$st" == "suspended" ]]; then
      printf '{"id":"%s","state":"running","suspended_at":"2027-01-01T00:00:00Z"}\n' "$target"
    else
      printf '{"id":"%s","state":"running","suspended_at":null}\n' "$target"
    fi
    ;;
  suspend)
    printf 'suspended\n' >"$STATE_DIR/state.${args[1]}"
    ;;
  resume)
    printf 'running\n' >"$STATE_DIR/state.${args[1]}"
    ;;
  exec)
    i=1
    while [[ $i -lt ${#args[@]} ]]; do
      case "${args[$i]}" in
        --) i=$((i+1)); break ;;
        *) i=$((i+1)) ;;
      esac
    done
    "${args[@]:$i}"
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
    printf '%s\n' "$target" >>"$STATE_DIR/deleted.log"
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
if [[ "$*" == *"get pods"* ]]; then
  printf 'cw-metal-worker-node1'
  exit 0
fi
exit 0
EOF
  chmod +x "$dir/kubectl"

  cat >"$dir/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
STATE_DIR="${FAKE_CW_STATE_DIR:?}"
printf '%s\n' "$*" >>"$STATE_DIR/cargo.log"
if [[ "${FAKE_CARGO_SLEEP_S:-0}" != "0" ]]; then
  sleep "${FAKE_CARGO_SLEEP_S}"
fi
exit "${FAKE_CARGO_EXIT:-0}"
EOF
  chmod +x "$dir/cargo"
}

# Test 1: --mode dev refuses without explicit --allow-chaos-fault-injection.
t1="$TMPDIR_TEST/t1"
mkdir -p "$t1"
make_fakes "$t1"
if FAKE_CW_STATE_DIR="$t1" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" --mode dev --cw-bin "$t1/cw" --kubectl-bin "$t1/kubectl" >/dev/null 2>&1; then
  fail "t1 should refuse --mode dev without --allow-chaos-fault-injection"
fi
pass "refuses --mode dev without --allow-chaos-fault-injection"

# Test 2: Hard-refuses Production URL, context, and namespace.
for bad_args in \
  "--server https://codewire.sh" \
  "--server https://api.codewire.sh --allow-non-dev" \
  "--kube-context prod-cluster" \
  "--namespace prod" \
  "--namespace production"; do
  # shellcheck disable=SC2086
  if FAKE_CW_STATE_DIR="$t1" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
    bash "$SCRIPT" --mode dev --allow-chaos-fault-injection $bad_args \
      --cw-bin "$t1/cw" --kubectl-bin "$t1/kubectl" >/dev/null 2>&1; then
    fail "t2 should refuse production target ($bad_args)"
  fi
done
pass "hard-refuses Production URL, kube context, and namespace"

# Test 3: --mode ci invokes metal_v2_chaos, checks budget, and emits JSON summary.
t3="$TMPDIR_TEST/t3"
mkdir -p "$t3"
make_fakes "$t3"
summary3="$t3/ci-summary.json"
FAKE_CW_STATE_DIR="$t3" bash "$SCRIPT" \
  --mode ci \
  --cargo-bin "$t3/cargo" \
  --max-seconds 60 \
  --summary-json "$summary3" >/dev/null
grep -Fq 'test --locked -p codewire-metal-worker --test metal_v2_chaos' "$t3/cargo.log" ||
  fail "t3 cargo invocation mismatch: $(cat "$t3/cargo.log")"
jq -e '.suite == "metal-v2-chaos" and .mode == "ci" and .ok == true and (.scenarios | length) == 5' "$summary3" >/dev/null ||
  fail "t3 summary mismatch: $(cat "$summary3")"
pass "--mode ci executes metal_v2_chaos and emits valid JSON summary"

# Test 4: --mode ci fails when budget is exceeded.
t4="$TMPDIR_TEST/t4"
mkdir -p "$t4"
make_fakes "$t4"
if FAKE_CW_STATE_DIR="$t4" FAKE_CARGO_SLEEP_S=2 bash "$SCRIPT" \
  --mode ci --cargo-bin "$t4/cargo" --max-seconds 1 >/dev/null 2>&1; then
  fail "t4 should fail when elapsed time exceeds --max-seconds"
fi
pass "--mode ci fails when wall-clock budget is exceeded"

# Test 5: --mode dev happy path kills worker pod, restarts Valkey, verifies adopted exec, cleans up exact envs.
t5="$TMPDIR_TEST/t5"
mkdir -p "$t5"
make_fakes "$t5"
summary5="$t5/dev-summary.json"
FAKE_CW_STATE_DIR="$t5" CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" \
    --mode dev \
    --allow-chaos-fault-injection \
    --inject-valkey-restart \
    --burst 2 \
    --cw-bin "$t5/cw" \
    --kubectl-bin "$t5/kubectl" \
    --summary-json "$summary5" >/dev/null
grep -Fq 'delete pod cw-metal-worker-node1 --grace-period=0 --force' "$t5/kubectl.log" ||
  fail "t5 did not SIGKILL cw-metal-worker pod"
grep -Fq 'rollout restart statefulset/valkey' "$t5/kubectl.log" ||
  fail "t5 did not restart Valkey"
jq -e '.ok == true and .mode == "dev" and .valkey_restarted == true and (.burst_ids | length) == 2' "$summary5" >/dev/null ||
  fail "t5 dev summary mismatch: $(cat "$summary5")"
# All 3 created sandboxes deleted; unrelated sandbox untouched.
[[ "$(wc -l <"$t5/deleted.log")" -eq 3 ]] || fail "t5 expected 3 deleted envs, got $(cat "$t5/deleted.log")"
! grep -Fq 'env-unrelated' "$t5/deleted.log" || fail "t5 deleted unrelated sandbox"
pass "--mode dev executes SIGKILL + Valkey restart + adopted exec + exact cleanup"

# Test 6: Mid-burst failure still cleans up every created sandbox (0 leaks).
t6="$TMPDIR_TEST/t6"
mkdir -p "$t6"
make_fakes "$t6"
if FAKE_CW_STATE_DIR="$t6" FAKE_FAIL_BURST2=1 CODEWIRE_DEV_SMOKE_API_KEY="cw_test_dummy" \
  bash "$SCRIPT" \
    --mode dev \
    --allow-chaos-fault-injection \
    --burst 2 \
    --cw-bin "$t6/cw" \
    --kubectl-bin "$t6/kubectl" >/dev/null 2>&1; then
  fail "t6 should have failed when burst2 failed"
fi
[[ "$(wc -l <"$t6/deleted.log")" -eq 3 ]] || fail "t6 expected cleanup of all 3 attempted envs, got $(cat "$t6/deleted.log")"
pass "mid-burst failure cleans up every created sandbox with 0 leaks"

printf 'All chaos-metal-v2.sh contract tests passed.\n'
