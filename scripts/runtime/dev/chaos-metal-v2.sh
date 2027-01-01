#!/usr/bin/env bash
# Automated 60-second Metal V2 chaos and fault-injection runner (#9227, For #8109).
#
# Supports two modes:
#   --mode ci   Runs the fast, deterministic (<60s) Rust chaos & fault-injection
#               verification suite (`codewire-metal-worker --test metal_v2_chaos`)
#               covering real OS SIGKILL mid-create/resize/adopt, Valkey cold
#               restart mid-burst, NVMe >85% pressure refusal, R2 500 aborts
#               without partial commits, and volume detach/reattach churn.
#   --mode dev  Runs the live Dev Metal V2 chaos sweep (strictly dev-safe,
#               requires --allow-chaos-fault-injection): creates a baseline
#               adopted sandbox + concurrent burst across a `cw-metal-worker`
#               pod SIGKILL, verifies post-rollout `cw exec` on the adopted VM,
#               exercises suspend/resume + volume churn, optionally restarts
#               Valkey mid-burst, checks NVMe pressure/leak metrics, and
#               enforces exact-name cleanup on EXIT/INT/TERM/HUP.
#
# Safety invariants:
#   - Refuses shell tracing (set -x).
#   - Never prints API keys, tokens, or secret material.
#   - In --mode dev: hard-refuses Production URLs, kube contexts, and namespaces,
#     and requires explicit --allow-chaos-fault-injection.
#   - Deletes ONLY exact-name/exact-ID scratch sandboxes created by this run
#     and fails the run if any cleanup fails.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"

CHAOS_MODE="${CHAOS_MODE:-dev}"
ALLOW_CHAOS_FAULT_INJECTION=0
ALLOW_NON_DEV=0
ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE="${ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE:-0}"
CODEWIRE_SERVER_URL="${CODEWIRE_SERVER_URL:-https://codewire-dev.sh}"
CW_BIN="${CW_BIN:-cw}"
CARGO_BIN="${CARGO_BIN:-cargo}"
KUBECTL_BIN="${KUBECTL_BIN:-kubectl}"
KUBE_CONTEXT="${KUBE_CONTEXT:-codewire-dev}"
CODEWIRE_SERVER_NAMESPACE="${CODEWIRE_SERVER_NAMESPACE:-dev}"
METAL_WORKER_LABEL="${METAL_WORKER_LABEL:-app.kubernetes.io/name=cw-metal-worker}"
VALKEY_WORKLOAD="${VALKEY_WORKLOAD:-statefulset/valkey}"
INJECT_WORKER_SIGKILL=1
INJECT_VALKEY_RESTART=0
SKIP_LIFECYCLE_CHURN=0
BURST_COUNT="${BURST_COUNT:-2}"
CHAOS_MAX_SECONDS="${CHAOS_MAX_SECONDS:-60}"
CREATE_TIMEOUT_SECONDS="${CREATE_TIMEOUT_SECONDS:-120}"
EXEC_TIMEOUT_SECONDS="${EXEC_TIMEOUT_SECONDS:-30}"
ROLLOUT_TIMEOUT_SECONDS="${ROLLOUT_TIMEOUT_SECONDS:-180}"
CLEANUP_TIMEOUT_SECONDS="${CLEANUP_TIMEOUT_SECONDS:-120}"
POLL_SECONDS="${POLL_SECONDS:-2}"
CHAOS_REGION="${CHAOS_REGION:-}"
CHAOS_TTL="${CHAOS_TTL:-30m}"
CHAOS_NAME_PREFIX="${CHAOS_NAME_PREFIX:-metal-v2-chaos}"
CHAOS_METRICS_URL="${CHAOS_METRICS_URL:-}"
CHAOS_SUMMARY_JSON="${CHAOS_SUMMARY_JSON:-}"
CHAOS_KEEP_ENV=0

usage() {
  cat <<'USAGE'
Usage:
  # Deterministic PR CI / local chaos suite (<60s):
  scripts/runtime/dev/chaos-metal-v2.sh --mode ci [--max-seconds 60] [--summary-json PATH]

  # Live Dev Metal V2 chaos & fault-injection sweep:
  scripts/runtime/dev/with-dev-smoke-auth.sh -- \
    scripts/runtime/dev/chaos-metal-v2.sh --mode dev --allow-chaos-fault-injection [options]

Options:
  --mode ci|dev                     Execution mode (default: dev)
  --allow-chaos-fault-injection     Required opt-in guard for --mode dev fault injection
  --server URL                      Dev platform URL (default: https://codewire-dev.sh)
  --allow-non-dev                   Allow non-default staging URL (Production is always refused)
  --cw-bin PATH                     cw binary to invoke (default: cw)
  --cargo-bin PATH                  cargo binary for --mode ci (default: cargo)
  --kubectl-bin PATH                kubectl binary for --mode dev (default: kubectl)
  --kube-context CTX                Dev kube context (default: codewire-dev)
  --namespace NS                    Dev namespace (default: dev)
  --metal-worker-label SELECTOR     Pod label selector for cw-metal-worker
  --valkey-workload KIND/NAME       Valkey workload for --inject-valkey-restart (default: statefulset/valkey)
  --skip-worker-sigkill             Skip cw-metal-worker pod SIGKILL phase in --mode dev
  --inject-valkey-restart           Also restart Valkey mid-burst in --mode dev
  --skip-lifecycle-churn            Skip suspend/resume churn phase in --mode dev
  --burst N                         Concurrent creates during fault window (default: 2, max: 6)
  --max-seconds N                   Wall-clock budget in seconds for --mode ci (default: 60)
  --create-timeout-seconds N        Timeout for cw create (default: 120)
  --exec-timeout-seconds N          Timeout per cw exec check (default: 30)
  --rollout-timeout-seconds N       Timeout waiting for pod/rollout readiness (default: 180)
  --cleanup-timeout-seconds N       Timeout per cleanup call (default: 120)
  --poll-seconds N                  Poll interval for state checks (default: 2)
  --region REGION                   Optional execution region
  --ttl TTL                         Sandbox TTL backstop (default: 30m)
  --name-prefix PREFIX              Prefix for scratch sandboxes (default: metal-v2-chaos)
  --metrics-url URL                 Optional cw-metal-worker /metrics URL to check for disk pressure
  --summary-json PATH               Write machine-readable JSON summary to PATH
  --keep-env                        Keep created sandboxes after run (debugging only)
  -h, --help                        Show this help
USAGE
}

log() { printf '[metal-v2-chaos] %s\n' "$*" >&2; }
die() { printf '[metal-v2-chaos] ERROR: %s\n' "$*" >&2; exit 1; }

fail_check() {
  local check="$1" failure_class="$2" detail="$3"
  printf '[metal-v2-chaos] FAIL check=%s class=%s\n' "$check" "$failure_class" >&2
  printf '[metal-v2-chaos] ERROR: %s\n' "$detail" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

require_pos_int() {
  local name="$1" value="$2"
  [[ "$value" =~ ^[1-9][0-9]*$ ]] || die "$name must be a positive integer, got '$value'"
}

case "$-" in
  *x*) die "shell tracing is enabled; rerun without set -x" ;;
esac

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --mode)
      [[ "$#" -ge 2 ]] || die "--mode requires a value"
      CHAOS_MODE="$2"
      shift 2
      ;;
    --allow-chaos-fault-injection)
      ALLOW_CHAOS_FAULT_INJECTION=1
      shift
      ;;
    --server)
      [[ "$#" -ge 2 ]] || die "--server requires a value"
      CODEWIRE_SERVER_URL="$2"
      shift 2
      ;;
    --allow-non-dev)
      ALLOW_NON_DEV=1
      shift
      ;;
    --cw-bin)
      [[ "$#" -ge 2 ]] || die "--cw-bin requires a value"
      CW_BIN="$2"
      shift 2
      ;;
    --cargo-bin)
      [[ "$#" -ge 2 ]] || die "--cargo-bin requires a value"
      CARGO_BIN="$2"
      shift 2
      ;;
    --kubectl-bin)
      [[ "$#" -ge 2 ]] || die "--kubectl-bin requires a value"
      KUBECTL_BIN="$2"
      shift 2
      ;;
    --kube-context)
      [[ "$#" -ge 2 ]] || die "--kube-context requires a value"
      KUBE_CONTEXT="$2"
      shift 2
      ;;
    --namespace)
      [[ "$#" -ge 2 ]] || die "--namespace requires a value"
      CODEWIRE_SERVER_NAMESPACE="$2"
      shift 2
      ;;
    --metal-worker-label)
      [[ "$#" -ge 2 ]] || die "--metal-worker-label requires a value"
      METAL_WORKER_LABEL="$2"
      shift 2
      ;;
    --valkey-workload)
      [[ "$#" -ge 2 ]] || die "--valkey-workload requires a value"
      VALKEY_WORKLOAD="$2"
      shift 2
      ;;
    --skip-worker-sigkill)
      INJECT_WORKER_SIGKILL=0
      shift
      ;;
    --inject-valkey-restart)
      INJECT_VALKEY_RESTART=1
      shift
      ;;
    --skip-lifecycle-churn)
      SKIP_LIFECYCLE_CHURN=1
      shift
      ;;
    --burst)
      [[ "$#" -ge 2 ]] || die "--burst requires a value"
      BURST_COUNT="$2"
      shift 2
      ;;
    --max-seconds)
      [[ "$#" -ge 2 ]] || die "--max-seconds requires a value"
      CHAOS_MAX_SECONDS="$2"
      shift 2
      ;;
    --create-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--create-timeout-seconds requires a value"
      CREATE_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --exec-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--exec-timeout-seconds requires a value"
      EXEC_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --rollout-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--rollout-timeout-seconds requires a value"
      ROLLOUT_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --cleanup-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--cleanup-timeout-seconds requires a value"
      CLEANUP_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --poll-seconds)
      [[ "$#" -ge 2 ]] || die "--poll-seconds requires a value"
      POLL_SECONDS="$2"
      shift 2
      ;;
    --region)
      [[ "$#" -ge 2 ]] || die "--region requires a value"
      CHAOS_REGION="$2"
      shift 2
      ;;
    --ttl)
      [[ "$#" -ge 2 ]] || die "--ttl requires a value"
      CHAOS_TTL="$2"
      shift 2
      ;;
    --name-prefix)
      [[ "$#" -ge 2 ]] || die "--name-prefix requires a value"
      CHAOS_NAME_PREFIX="$2"
      shift 2
      ;;
    --metrics-url)
      [[ "$#" -ge 2 ]] || die "--metrics-url requires a value"
      CHAOS_METRICS_URL="$2"
      shift 2
      ;;
    --summary-json)
      [[ "$#" -ge 2 ]] || die "--summary-json requires a value"
      CHAOS_SUMMARY_JSON="$2"
      shift 2
      ;;
    --keep-env)
      CHAOS_KEEP_ENV=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

[[ "$CHAOS_MODE" == "ci" || "$CHAOS_MODE" == "dev" ]] ||
  die "--mode must be 'ci' or 'dev', got '$CHAOS_MODE'"
require_pos_int CHAOS_MAX_SECONDS "$CHAOS_MAX_SECONDS"

now_ms() {
  local raw
  raw="$(date +%s%3N 2>/dev/null || true)"
  if [[ "$raw" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "$raw"
  else
    printf '%s000\n' "$(date +%s)"
  fi
}

# --- Mode 1: Fast deterministic PR CI / local Rust chaos suite ---------------

if [[ "$CHAOS_MODE" == "ci" ]]; then
  require_cmd jq
  require_cmd date
  if [[ "$CARGO_BIN" == */* ]]; then
    [[ -x "$CARGO_BIN" ]] || die "CARGO_BIN is not executable: $CARGO_BIN"
  else
    require_cmd "$CARGO_BIN"
  fi

  log "running deterministic Metal V2 chaos suite (budget <= ${CHAOS_MAX_SECONDS}s)"
  t0="$(now_ms)"
  rc=0
  (
    cd "$ROOT"
    "$CARGO_BIN" test --locked -p codewire-metal-worker --test metal_v2_chaos -- --nocapture
  ) || rc=$?
  elapsed_ms=$(( $(now_ms) - t0 ))
  max_ms=$(( CHAOS_MAX_SECONDS * 1000 ))

  if [[ "$rc" != "0" ]]; then
    fail_check "ci_chaos_suite" "test_failed" \
      "metal_v2_chaos integration test exited ${rc} after ${elapsed_ms}ms"
  fi
  if (( elapsed_ms > max_ms )); then
    fail_check "ci_chaos_budget" "budget_exceeded" \
      "metal_v2_chaos took ${elapsed_ms}ms, exceeding ${CHAOS_MAX_SECONDS}s budget"
  fi

  if [[ -n "$CHAOS_SUMMARY_JSON" ]]; then
    mkdir -p "$(dirname "$CHAOS_SUMMARY_JSON")"
    jq -n \
      --arg mode "ci" \
      --argjson elapsed_ms "$elapsed_ms" \
      --argjson max_seconds "$CHAOS_MAX_SECONDS" \
      '{
        suite: "metal-v2-chaos",
        mode: $mode,
        ok: true,
        elapsed_ms: $elapsed_ms,
        max_seconds: $max_seconds,
        scenarios: [
          "sigkill_worker_mid_create_resize_and_adopt",
          "valkey_disconnect_and_restart_mid_burst",
          "nvme_pressure_above_85_percent_refusal",
          "r2_500_mid_snapshot_and_backup_abort",
          "volume_detach_reattach_churn_across_restarts"
        ]
      }' >"$CHAOS_SUMMARY_JSON"
  fi
  log "PASS mode=ci elapsed_ms=${elapsed_ms} budget_s=${CHAOS_MAX_SECONDS}"
  exit 0
fi

# --- Mode 2: Live Dev Metal V2 chaos & fault-injection runner ----------------

[[ "$ALLOW_CHAOS_FAULT_INJECTION" == "1" ]] ||
  die "refusing --mode dev chaos sweep without explicit --allow-chaos-fault-injection"

# Hard-refuse Production URLs, contexts, and namespaces unconditionally.
case "${CODEWIRE_SERVER_URL%/}" in
  https://codewire.sh|https://api.codewire.sh)
    die "refusing Metal V2 chaos sweep against Production server URL '$CODEWIRE_SERVER_URL'"
    ;;
esac
if [[ "$ALLOW_NON_DEV" != "1" && "${CODEWIRE_SERVER_URL%/}" != "https://codewire-dev.sh" ]]; then
  die "refusing non-dev server '$CODEWIRE_SERVER_URL' without --allow-non-dev"
fi
case "${KUBE_CONTEXT,,}" in
  *prod*)
    die "refusing Metal V2 chaos sweep against Production kube context '$KUBE_CONTEXT'"
    ;;
esac
case "${CODEWIRE_SERVER_NAMESPACE,,}" in
  prod|production|codewire-prod)
    die "refusing Metal V2 chaos sweep against Production namespace '$CODEWIRE_SERVER_NAMESPACE'"
    ;;
esac

require_pos_int BURST_COUNT "$BURST_COUNT"
((BURST_COUNT <= 6)) || die "--burst must be <= 6, got '$BURST_COUNT'"
require_pos_int CREATE_TIMEOUT_SECONDS "$CREATE_TIMEOUT_SECONDS"
require_pos_int EXEC_TIMEOUT_SECONDS "$EXEC_TIMEOUT_SECONDS"
require_pos_int ROLLOUT_TIMEOUT_SECONDS "$ROLLOUT_TIMEOUT_SECONDS"
require_pos_int CLEANUP_TIMEOUT_SECONDS "$CLEANUP_TIMEOUT_SECONDS"
require_pos_int POLL_SECONDS "$POLL_SECONDS"
if [[ "$CHAOS_REGION" != "" && ! "$CHAOS_REGION" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  die "invalid --region '$CHAOS_REGION'"
fi
if [[ ! "$CHAOS_NAME_PREFIX" =~ ^[a-z0-9][a-z0-9-]{0,24}$ ]]; then
  die "invalid --name-prefix '$CHAOS_NAME_PREFIX'"
fi

if [[ -n "${CODEWIRE_DEV_SMOKE_API_KEY:-}" ]]; then
  export CODEWIRE_API_KEY="$CODEWIRE_DEV_SMOKE_API_KEY"
elif [[ -n "${CODEWIRE_API_KEY:-}" && "$ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE" != "1" ]]; then
  die "CODEWIRE_API_KEY requires ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE=1 or CODEWIRE_DEV_SMOKE_API_KEY"
fi

require_cmd jq
require_cmd mktemp
require_cmd timeout
require_cmd od
require_cmd sed
require_cmd date
if [[ "$CW_BIN" == */* ]]; then
  [[ -x "$CW_BIN" ]] || die "CW_BIN is not executable: $CW_BIN"
else
  require_cmd "$CW_BIN"
fi
if [[ "$INJECT_WORKER_SIGKILL" == "1" || "$INJECT_VALKEY_RESTART" == "1" ]]; then
  if [[ "$KUBECTL_BIN" == */* ]]; then
    [[ -x "$KUBECTL_BIN" ]] || die "KUBECTL_BIN is not executable: $KUBECTL_BIN"
  else
    require_cmd "$KUBECTL_BIN"
  fi
fi

cw_timed() {
  local secs="$1"
  shift
  timeout --signal=TERM --kill-after=10s "$secs" "$CW_BIN" --server "$CODEWIRE_SERVER_URL" "$@"
}

kubectl_dev() {
  "$KUBECTL_BIN" --context "$KUBE_CONTEXT" -n "$CODEWIRE_SERVER_NAMESPACE" "$@"
}

json_body() {
  sed -n '/^[[{]/,$p'
}

sanitize_line() {
  printf '%s' "$1" | tr '\r\n\t' '   ' | tr -cd '[:print:]' | cut -c1-240
}

extract_env_id() {
  jq -er '(if type == "array" then .[0] else . end) | (.id // .environment_id // .environment.id) | select(type == "string" and length > 0)'
}

RUN_ID="$(date -u +%Y%m%dt%H%M%Sz)-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
readonly RUN_ID
readonly ADOPTED_NAME="${CHAOS_NAME_PREFIX}-adopt-${RUN_ID}"

ADOPTED_ID=""
ADOPTED_ATTEMPTED=0
declare -a BURST_NAMES=()
declare -a BURST_IDS=()
declare -a BURST_ATTEMPTED=()
declare -a BURST_PIDS=()
WORK_DIR=""
CLEANUP_FAILED=0

KILLED_WORKER_POD=""
VALKEY_RESTARTED=0
ADOPTED_POST_EXEC_MS=0
BURST_CREATE_MS=0
CHURN_MS=0

resolve_env_id_by_exact_name() {
  local exact_name="$1"
  cw_timed 30 --cloud ls --all --output json 2>/dev/null | json_body | jq -er --arg n "$exact_name" '
    [.[] | select(.name == $n)] |
    if length == 0 then ""
    elif length == 1 then ((.[0].id // .[0].environment_id) // "")
    else error("ambiguous exact-name environment match")
    end
  ' 2>/dev/null
}

cleanup_env() {
  local label="$1" exact_name="$2" env_id="$3" attempted="$4"
  [[ "$attempted" == "1" ]] || return 0
  if [[ -z "$env_id" ]]; then
    env_id="$(resolve_env_id_by_exact_name "$exact_name")" || {
      log "cleanup: failed to resolve $label sandbox ($exact_name)"
      CLEANUP_FAILED=1
      return 1
    }
  fi
  [[ -n "$env_id" ]] || return 0
  log "cleanup: removing $label sandbox $exact_name ($env_id)"
  local attempt
  for attempt in 1 2 3; do
    if cw_timed "$CLEANUP_TIMEOUT_SECONDS" --cloud rm --yes "$env_id" >/dev/null 2>&1; then
      return 0
    fi
    [[ "$attempt" -lt 3 ]] && sleep 2
  done
  log "cleanup: failed to remove $label sandbox $exact_name ($env_id)"
  CLEANUP_FAILED=1
  return 1
}

verify_zero_run_leaks() {
  local remaining
  remaining="$(cw_timed 30 --cloud ls --all --output json 2>/dev/null | json_body | jq -r --arg rid "$RUN_ID" '
    [.[] | select((.name // "") | contains($rid))] | length
  ' 2>/dev/null || echo "-1")"
  if [[ "$remaining" != "0" ]]; then
    log "cleanup: leaked sandboxes remaining for run_id=$RUN_ID (count=$remaining)"
    CLEANUP_FAILED=1
  fi
}

cleanup() {
  local exit_rc=$?
  local pid i
  trap '' INT TERM HUP
  for pid in ${BURST_PIDS[@]+"${BURST_PIDS[@]}"}; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  for pid in ${BURST_PIDS[@]+"${BURST_PIDS[@]}"}; do
    wait "$pid" 2>/dev/null || true
  done
  BURST_PIDS=()

  if [[ "$CHAOS_KEEP_ENV" != "1" ]]; then
    for ((i = 0; i < ${#BURST_NAMES[@]}; i++)); do
      cleanup_env "burst-$((i + 1))" \
        "${BURST_NAMES[$i]}" \
        "${BURST_IDS[$i]:-}" \
        "${BURST_ATTEMPTED[$i]:-0}" || true
    done
    cleanup_env "adopted" "$ADOPTED_NAME" "$ADOPTED_ID" "$ADOPTED_ATTEMPTED" || true
    if [[ "$ADOPTED_ATTEMPTED" == "1" || "${#BURST_NAMES[@]}" -gt 0 ]]; then
      verify_zero_run_leaks
    fi
    if [[ "$CLEANUP_FAILED" == "0" ]]; then
      log "cleanup status=deleted leaked=0"
    else
      log "cleanup status=INCOMPLETE"
    fi
  fi
  if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
    rm -rf "$WORK_DIR" || true
  fi
  if [[ "$exit_rc" == "0" && "$CLEANUP_FAILED" != "0" ]]; then
    printf '[metal-v2-chaos] FAIL check=cleanup class=cleanup_failed\n' >&2
    exit 1
  fi
  exit "$exit_rc"
}

trap cleanup EXIT
trap 'exit 130' INT TERM HUP

run_exec_marker() {
  local check_name="$1" env_id="$2" marker="$3" duration_var="$4"
  local t0 out rc=0
  t0="$(now_ms)"
  out="$(cw_timed "$EXEC_TIMEOUT_SECONDS" --cloud exec --in "$env_id" -- \
    sh -eu -c "printf '%s\n' '$marker'" 2>&1)" || rc=$?
  printf -v "$duration_var" '%s' "$(( $(now_ms) - t0 ))"
  if [[ "$rc" != "0" ]]; then
    fail_check "$check_name" "exec_failed" \
      "$check_name: cw exec failed (rc=$rc) on $env_id: $(sanitize_line "$out")"
  fi
  if [[ "$out" != *"$marker"* ]]; then
    fail_check "$check_name" "exec_mismatch" \
      "$check_name: expected marker $marker on $env_id, got $(sanitize_line "$out")"
  fi
  log "ok check=$check_name"
}

wait_env_state() {
  local env_id="$1" want_suspended="$2" check_name="$3"
  local deadline info_out state suspended_at error_reason
  deadline=$(( $(date +%s) + CREATE_TIMEOUT_SECONDS ))
  while (( $(date +%s) < deadline )); do
    if info_out="$(cw_timed 30 --cloud info "$env_id" --output json 2>/dev/null | json_body)"; then
      state="$(jq -r '(.state // "") | ascii_downcase' <<<"$info_out" 2>/dev/null || true)"
      suspended_at="$(jq -r '.suspended_at // .suspendedAt // ""' <<<"$info_out" 2>/dev/null || true)"
      error_reason="$(jq -r '(.error_reason // .errorReason // "")' <<<"$info_out" 2>/dev/null || true)"
      if [[ -n "$error_reason" || "$state" == *"error"* || "$state" == *"destroyed"* ]]; then
        fail_check "$check_name" "stuck_error_state" \
          "$check_name: sandbox $env_id entered state=$state error=$(sanitize_line "$error_reason")"
      fi
      if [[ "$want_suspended" == "1" ]]; then
        if [[ -n "$suspended_at" || "$state" == *"suspended"* ]]; then
          return 0
        fi
      else
        if [[ -z "$suspended_at" && ( "$state" == "running" || "$state" == "environment_state_running" ) ]]; then
          return 0
        fi
      fi
    fi
    sleep "$POLL_SECONDS"
  done
  fail_check "$check_name" "timeout" \
    "$check_name: sandbox $env_id did not reach want_suspended=$want_suspended"
}

run_start_ms="$(now_ms)"
region_args=()
[[ -z "$CHAOS_REGION" ]] || region_args=(--region "$CHAOS_REGION")

# 1. Identity check
whoami_out="$(cw_timed 30 whoami --output json 2>&1)" ||
  fail_check "identity" "identity_failed" "cw whoami failed: $(sanitize_line "$whoami_out")"
actual_email="$(printf '%s\n' "$whoami_out" | json_body | jq -r '.email // empty' 2>/dev/null || true)"
[[ -n "$actual_email" ]] || fail_check "identity" "identity_failed" "cw whoami returned no email"
log "ok check=identity"

# 2. Baseline sandbox created before fault injection (must survive worker SIGKILL)
log "phase 1: creating baseline adopted sandbox $ADOPTED_NAME"
ADOPTED_ATTEMPTED=1
adopted_out="$(cw_timed "$CREATE_TIMEOUT_SECONDS" --cloud create \
  --name "$ADOPTED_NAME" \
  --no-file \
  --no-profile \
  ${region_args[@]+"${region_args[@]}"} \
  --ttl "$CHAOS_TTL" \
  --yes \
  --output json 2>&1)" ||
  fail_check "baseline_create" "create_failed" \
    "baseline create failed: $(sanitize_line "$adopted_out")"
ADOPTED_ID="$(printf '%s\n' "$adopted_out" | json_body | extract_env_id)" ||
  fail_check "baseline_create" "create_failed" "baseline create missing environment id"

_pre_exec_ms=0
run_exec_marker "baseline_exec" "$ADOPTED_ID" "chaos-pre-${RUN_ID}" _pre_exec_ms

# 3. Concurrent create burst + cw-metal-worker pod SIGKILL (+ optional Valkey restart)
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/metal-v2-chaos.XXXXXX")"
for ((i = 0; i < BURST_COUNT; i++)); do
  BURST_NAMES[i]="${CHAOS_NAME_PREFIX}-b$((i + 1))-${RUN_ID}"
  BURST_IDS[i]=""
  BURST_ATTEMPTED[i]=1
done

log "phase 2: launching burst x${BURST_COUNT} with fault injection (worker_sigkill=${INJECT_WORKER_SIGKILL} valkey_restart=${INJECT_VALKEY_RESTART})"
t_burst="$(now_ms)"
for ((i = 0; i < BURST_COUNT; i++)); do
  (
    cw_timed "$CREATE_TIMEOUT_SECONDS" --cloud create \
      --name "${BURST_NAMES[$i]}" \
      --no-file \
      --no-profile \
      ${region_args[@]+"${region_args[@]}"} \
      --ttl "$CHAOS_TTL" \
      --yes \
      --output json >"$WORK_DIR/burst-$i.out" 2>&1
  ) &
  BURST_PIDS[i]="$!"
done

if [[ "$INJECT_WORKER_SIGKILL" == "1" ]]; then
  KILLED_WORKER_POD="$(kubectl_dev get pods -l "$METAL_WORKER_LABEL" \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  [[ -n "$KILLED_WORKER_POD" ]] ||
    fail_check "worker_sigkill" "no_worker_pod" \
      "no cw-metal-worker pod found for selector '$METAL_WORKER_LABEL' in namespace '$CODEWIRE_SERVER_NAMESPACE'"
  log "injecting SIGKILL (--grace-period=0 --force) on cw-metal-worker pod $KILLED_WORKER_POD"
  kubectl_dev delete pod "$KILLED_WORKER_POD" --grace-period=0 --force >/dev/null 2>&1 ||
    fail_check "worker_sigkill" "kubectl_failed" "failed to force-delete pod $KILLED_WORKER_POD"
  kubectl_dev wait --for=condition=Ready pod -l "$METAL_WORKER_LABEL" \
    --timeout="${ROLLOUT_TIMEOUT_SECONDS}s" >/dev/null 2>&1 ||
    fail_check "worker_sigkill" "worker_not_ready" \
      "cw-metal-worker pods did not recover Ready within ${ROLLOUT_TIMEOUT_SECONDS}s"
  log "ok check=worker_sigkill_recovery pod=$KILLED_WORKER_POD"
fi

if [[ "$INJECT_VALKEY_RESTART" == "1" ]]; then
  log "injecting Valkey restart on $VALKEY_WORKLOAD"
  kubectl_dev rollout restart "$VALKEY_WORKLOAD" >/dev/null 2>&1 ||
    fail_check "valkey_restart" "kubectl_failed" "failed to restart $VALKEY_WORKLOAD"
  kubectl_dev rollout status "$VALKEY_WORKLOAD" --timeout="${ROLLOUT_TIMEOUT_SECONDS}s" >/dev/null 2>&1 ||
    fail_check "valkey_restart" "valkey_not_ready" "$VALKEY_WORKLOAD did not become ready"
  VALKEY_RESTARTED=1
  log "ok check=valkey_restart_recovery workload=$VALKEY_WORKLOAD"
fi

declare -a burst_rcs=()
for ((i = 0; i < BURST_COUNT; i++)); do
  rc=0
  wait "${BURST_PIDS[$i]}" || rc=$?
  burst_rcs[i]="$rc"
done
BURST_PIDS=()
BURST_CREATE_MS=$(( $(now_ms) - t_burst ))

for ((i = 0; i < BURST_COUNT; i++)); do
  if [[ "${burst_rcs[$i]}" == "0" ]]; then
    BURST_IDS[i]="$(json_body <"$WORK_DIR/burst-$i.out" | extract_env_id 2>/dev/null || true)"
  fi
done
for ((i = 0; i < BURST_COUNT; i++)); do
  if [[ "${burst_rcs[$i]}" != "0" || -z "${BURST_IDS[$i]}" ]]; then
    fail_check "chaos_burst_create" "create_failed" \
      "burst[$((i + 1))/$BURST_COUNT] failed during fault injection: $(sanitize_line "$(cat "$WORK_DIR/burst-$i.out" 2>/dev/null || true)")"
  fi
  wait_env_state "${BURST_IDS[$i]}" 0 "chaos_burst_state"
  _b_ms=0
  run_exec_marker "chaos_burst_exec_$((i + 1))" "${BURST_IDS[$i]}" "chaos-b$((i + 1))-${RUN_ID}" _b_ms
done

# 4. Verify post-rollout cw exec on the pre-existing adopted VM
run_exec_marker "adopted_post_rollout_exec" "$ADOPTED_ID" "chaos-post-${RUN_ID}" ADOPTED_POST_EXEC_MS

# 5. Lifecycle churn (suspend -> resume -> exec) on adopted sandbox
if [[ "$SKIP_LIFECYCLE_CHURN" != "1" ]]; then
  t_churn="$(now_ms)"
  cw_timed "$CREATE_TIMEOUT_SECONDS" --cloud suspend "$ADOPTED_ID" >/dev/null 2>&1 ||
    fail_check "lifecycle_churn" "suspend_failed" "cw suspend failed on $ADOPTED_ID"
  wait_env_state "$ADOPTED_ID" 1 "lifecycle_churn_suspend"
  cw_timed "$CREATE_TIMEOUT_SECONDS" --cloud resume "$ADOPTED_ID" >/dev/null 2>&1 ||
    fail_check "lifecycle_churn" "resume_failed" "cw resume failed on $ADOPTED_ID"
  wait_env_state "$ADOPTED_ID" 0 "lifecycle_churn_resume"
  _c_ms=0
  run_exec_marker "lifecycle_churn_exec" "$ADOPTED_ID" "chaos-churn-${RUN_ID}" _c_ms
  CHURN_MS=$(( $(now_ms) - t_churn ))
fi

# 6. Optional worker Prometheus /metrics NVMe pressure sanity check
if [[ -n "$CHAOS_METRICS_URL" ]]; then
  require_cmd curl
  metrics_body="$(curl -fsS --max-time 10 "$CHAOS_METRICS_URL" 2>&1)" ||
    fail_check "metrics_scrape" "scrape_failed" \
      "failed to scrape metrics at $CHAOS_METRICS_URL: $(sanitize_line "$metrics_body")"
  if grep -Eq '^metal_worker_nvme_disk_pressured[[:space:]]+1(\.0+)?$' <<<"$metrics_body"; then
    fail_check "nvme_pressure" "disk_pressured" \
      "worker reports metal_worker_nvme_disk_pressured=1 at $CHAOS_METRICS_URL"
  fi
  log "ok check=worker_metrics_healthy"
fi

elapsed_ms=$(( $(now_ms) - run_start_ms ))
if [[ -n "$CHAOS_SUMMARY_JSON" ]]; then
  mkdir -p "$(dirname "$CHAOS_SUMMARY_JSON")"
  burst_ids_json="$(printf '%s\n' ${BURST_IDS[@]+"${BURST_IDS[@]}"} | jq -R 'select(length > 0)' | jq -s '.')"
  jq -n \
    --arg run_id "$RUN_ID" \
    --arg server "$CODEWIRE_SERVER_URL" \
    --arg adopted_id "$ADOPTED_ID" \
    --arg killed_worker_pod "$KILLED_WORKER_POD" \
    --argjson burst_ids "$burst_ids_json" \
    --argjson valkey_restarted "$([[ "$VALKEY_RESTARTED" == "1" ]] && echo true || echo false)" \
    --argjson adopted_post_exec_ms "$ADOPTED_POST_EXEC_MS" \
    --argjson burst_create_ms "$BURST_CREATE_MS" \
    --argjson churn_ms "$CHURN_MS" \
    --argjson elapsed_ms "$elapsed_ms" \
    '{
      suite: "metal-v2-chaos",
      mode: "dev",
      ok: true,
      run_id: $run_id,
      server: $server,
      adopted_id: $adopted_id,
      killed_worker_pod: $killed_worker_pod,
      valkey_restarted: $valkey_restarted,
      burst_ids: $burst_ids,
      timings_ms: {
        adopted_post_exec: $adopted_post_exec_ms,
        burst_create: $burst_create_ms,
        lifecycle_churn: $churn_ms,
        total: $elapsed_ms
      }
    }' >"$CHAOS_SUMMARY_JSON"
fi
log "PASS mode=dev run_id=${RUN_ID} elapsed_ms=${elapsed_ms}"
