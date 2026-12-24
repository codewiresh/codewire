#!/usr/bin/env bash
# High-iteration sequential `cw exec` soak test against a single long-lived
# sandbox.
#
# Defaults to 200 sequential `cw exec` invocations to catch connection=126 /
# file-descriptor / session exhaustion ceilings on the daemon, guest proxy,
# and orchestration exec-stream path.
#
# Safety invariants:
#   - Refuses shell tracing (set -x).
#   - Never prints API keys, tokens, or secret material.
#   - Deletes ONLY the exact-name/exact-ID sandbox created by this run on
#     success, failure, SIGINT, or SIGTERM (never deletes --existing-env or
#     unrelated sandboxes).
set -euo pipefail

CODEWIRE_SERVER_URL="${CODEWIRE_SERVER_URL:-https://codewire-dev.sh}"
ALLOW_NON_DEV="${ALLOW_NON_DEV:-0}"
ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE="${ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE:-0}"
CW_BIN="${CW_BIN:-cw}"
SOAK_ITERATIONS="${SOAK_ITERATIONS:-200}"
SOAK_EXEC_TIMEOUT_SECONDS="${SOAK_EXEC_TIMEOUT_SECONDS:-30}"
SOAK_CREATE_TIMEOUT_SECONDS="${SOAK_CREATE_TIMEOUT_SECONDS:-300}"
SOAK_TTL="${SOAK_TTL:-1h}"
SOAK_DISK_GB="${SOAK_DISK_GB:-10}"
SOAK_EXISTING_ENV_ID="${SOAK_EXISTING_ENV_ID:-}"
SOAK_KEEP_ENV="${SOAK_KEEP_ENV:-0}"
SOAK_FAIL_FAST="${SOAK_FAIL_FAST:-1}"
SOAK_MAX_P99_MS="${SOAK_MAX_P99_MS:-0}"
SOAK_SUMMARY_JSON="${SOAK_SUMMARY_JSON:-}"
SOAK_NAME_PREFIX="${SOAK_NAME_PREFIX:-exec-soak}"

usage() {
  cat <<'USAGE'
Usage:
  scripts/runtime/dev/with-dev-smoke-auth.sh -- \
    scripts/runtime/dev/smoke-dev-exec-soak.sh [options]

Runs 200 sequential `cw exec` calls (configurable via --iterations) against a
single long-lived sandbox to catch connection=126 / fd / session exhaustion
ceilings. Wired as a pre-release/soak target so PR CI stays fast.

Options:
  --server URL                  Platform URL (default: https://codewire-dev.sh)
  --allow-non-dev               Allow targeting a non-dev server URL
  --cw-bin PATH                 cw binary to invoke (default: cw)
  --iterations N                Number of sequential cw exec calls (default: 200)
  --exec-timeout-seconds N      Timeout per cw exec call (default: 30)
  --create-timeout-seconds N    Timeout for sandbox create/delete (default: 300)
  --ttl TTL                     Sandbox TTL backstop (default: 1h)
  --disk-gb N                   Sandbox disk size in GB (default: 10)
  --existing-env ID             Reuse an existing sandbox (always kept)
  --keep-env                    Keep a newly-created sandbox after the soak
  --no-fail-fast                Continue all iterations after a failure
  --max-p99-ms N                Optional p99 exec latency budget in ms (0 = off)
  --summary-json PATH           Write machine-readable JSON summary to PATH
  --name-prefix PREFIX          Prefix for disposable sandbox name (default: exec-soak)
  -h, --help                    Show this help
USAGE
}

log() { printf '[exec-soak] %s\n' "$*" >&2; }
die() { printf '[exec-soak] ERROR: %s\n' "$*" >&2; exit 1; }

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

require_pos_int() {
  local name="$1" value="$2"
  [[ "$value" =~ ^[1-9][0-9]*$ ]] || die "$name must be a positive integer, got '$value'"
}

require_uint() {
  local name="$1" value="$2"
  [[ "$value" =~ ^[0-9]+$ ]] || die "$name must be an unsigned integer, got '$value'"
}

case "$-" in
  *x*) die "shell tracing is enabled; rerun without set -x" ;;
esac

while [[ "$#" -gt 0 ]]; do
  case "$1" in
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
    --iterations)
      [[ "$#" -ge 2 ]] || die "--iterations requires a value"
      SOAK_ITERATIONS="$2"
      shift 2
      ;;
    --exec-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--exec-timeout-seconds requires a value"
      SOAK_EXEC_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --create-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--create-timeout-seconds requires a value"
      SOAK_CREATE_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --ttl)
      [[ "$#" -ge 2 ]] || die "--ttl requires a value"
      SOAK_TTL="$2"
      shift 2
      ;;
    --disk-gb)
      [[ "$#" -ge 2 ]] || die "--disk-gb requires a value"
      SOAK_DISK_GB="$2"
      shift 2
      ;;
    --existing-env)
      [[ "$#" -ge 2 ]] || die "--existing-env requires a value"
      SOAK_EXISTING_ENV_ID="$2"
      SOAK_KEEP_ENV=1
      shift 2
      ;;
    --keep-env)
      SOAK_KEEP_ENV=1
      shift
      ;;
    --no-fail-fast)
      SOAK_FAIL_FAST=0
      shift
      ;;
    --max-p99-ms)
      [[ "$#" -ge 2 ]] || die "--max-p99-ms requires a value"
      SOAK_MAX_P99_MS="$2"
      shift 2
      ;;
    --summary-json)
      [[ "$#" -ge 2 ]] || die "--summary-json requires a value"
      SOAK_SUMMARY_JSON="$2"
      shift 2
      ;;
    --name-prefix)
      [[ "$#" -ge 2 ]] || die "--name-prefix requires a value"
      SOAK_NAME_PREFIX="$2"
      shift 2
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

require_pos_int SOAK_ITERATIONS "$SOAK_ITERATIONS"
require_pos_int SOAK_EXEC_TIMEOUT_SECONDS "$SOAK_EXEC_TIMEOUT_SECONDS"
require_pos_int SOAK_CREATE_TIMEOUT_SECONDS "$SOAK_CREATE_TIMEOUT_SECONDS"
require_pos_int SOAK_DISK_GB "$SOAK_DISK_GB"
require_uint SOAK_MAX_P99_MS "$SOAK_MAX_P99_MS"

if [[ "$ALLOW_NON_DEV" != "1" && "$CODEWIRE_SERVER_URL" != "https://codewire-dev.sh" ]]; then
  die "refusing non-dev server '$CODEWIRE_SERVER_URL' without --allow-non-dev"
fi

if [[ -n "${CODEWIRE_DEV_SMOKE_API_KEY:-}" ]]; then
  export CODEWIRE_API_KEY="$CODEWIRE_DEV_SMOKE_API_KEY"
elif [[ -n "${CODEWIRE_API_KEY:-}" && "$ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE" != "1" ]]; then
  die "CODEWIRE_API_KEY requires ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE=1 or CODEWIRE_DEV_SMOKE_API_KEY"
fi

require_cmd jq
require_cmd timeout
require_cmd od
require_cmd sed
require_cmd date
require_cmd sort
if [[ "$CW_BIN" == */* ]]; then
  [[ -x "$CW_BIN" ]] || die "CW_BIN is not executable: $CW_BIN"
else
  require_cmd "$CW_BIN"
fi

now_ms() {
  local raw
  raw="$(date +%s%3N 2>/dev/null || true)"
  if [[ "$raw" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "$raw"
  else
    printf '%s000\n' "$(date +%s)"
  fi
}

cw_timed() {
  local secs="$1"
  shift
  timeout "$secs" "$CW_BIN" --server "$CODEWIRE_SERVER_URL" "$@"
}

json_body() {
  sed -n '/^[[{]/,$p'
}

RUN_ID="$(date -u +%Y%m%dt%H%M%Sz)-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
readonly RUN_ID
readonly SANDBOX_NAME="${SOAK_NAME_PREFIX}-${RUN_ID}"

SANDBOX_ID="$SOAK_EXISTING_ENV_ID"
SANDBOX_ATTEMPTED=0
CLEANUP_FAILED=0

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

cleanup() {
  local exit_rc=$?
  trap '' INT TERM HUP
  if [[ -z "$SOAK_EXISTING_ENV_ID" && "$SOAK_KEEP_ENV" != "1" && "$SANDBOX_ATTEMPTED" == "1" ]]; then
    local target_id="$SANDBOX_ID"
    if [[ -z "$target_id" ]]; then
      target_id="$(resolve_env_id_by_exact_name "$SANDBOX_NAME")" || {
        log "cleanup: failed to resolve sandbox ($SANDBOX_NAME) unambiguously"
        CLEANUP_FAILED=1
        target_id=""
      }
    fi
    if [[ -n "$target_id" ]]; then
      log "cleanup: removing soak sandbox $SANDBOX_NAME ($target_id)"
      if ! cw_timed "$SOAK_CREATE_TIMEOUT_SECONDS" --cloud rm --yes "$target_id" >/dev/null 2>&1; then
        log "cleanup: failed to remove soak sandbox $target_id"
        CLEANUP_FAILED=1
      fi
    fi
  fi
  if [[ "$exit_rc" == "0" && "$CLEANUP_FAILED" != "0" ]]; then
    exit 1
  fi
  exit "$exit_rc"
}

trap cleanup EXIT
trap 'exit 130' INT TERM HUP

if [[ -z "$SANDBOX_ID" ]]; then
  log "creating soak sandbox $SANDBOX_NAME (--disk ${SOAK_DISK_GB}GB, iterations=$SOAK_ITERATIONS)"
  SANDBOX_ATTEMPTED=1
  create_out="$(cw_timed "$SOAK_CREATE_TIMEOUT_SECONDS" --cloud create \
    --name "$SANDBOX_NAME" \
    --disk "${SOAK_DISK_GB}GB" \
    --no-file \
    --no-profile \
    --ttl "$SOAK_TTL" \
    --yes \
    --output json)" || die "failed to create soak sandbox $SANDBOX_NAME"
  SANDBOX_ID="$(printf '%s\n' "$create_out" | json_body | jq -er '
    (if type == "array" then .[0] else . end)
    | (.id // .environment_id // .environment.id)
    | select(type == "string" and length > 0)
  ')" || die "create output missing environment id"
  log "created soak sandbox $SANDBOX_NAME ($SANDBOX_ID)"
else
  log "reusing existing sandbox $SANDBOX_ID (iterations=$SOAK_ITERATIONS)"
fi

succeeded=0
failed=0
first_failure_iter=0
first_failure_detail=""
declare -a latencies_ms=()

for (( i = 1; i <= SOAK_ITERATIONS; i++ )); do
  expected_marker="EXEC_SOAK_OK iter=${i} run=${RUN_ID}"
  t0="$(now_ms)"
  exec_rc=0
  exec_out="$(cw_timed "$SOAK_EXEC_TIMEOUT_SECONDS" --cloud exec --in "$SANDBOX_ID" -- \
    printf 'EXEC_SOAK_OK iter=%s run=%s\n' "$i" "$RUN_ID" 2>&1)" || exec_rc=$?
  t1="$(now_ms)"
  elapsed_ms=$((t1 - t0))
  latencies_ms+=("$elapsed_ms")

  if [[ "$exec_rc" != "0" || "$exec_out" != *"$expected_marker"* ]]; then
    failed=$((failed + 1))
    detail="iteration ${i}/${SOAK_ITERATIONS} failed (rc=${exec_rc}, elapsed=${elapsed_ms}ms): ${exec_out}"
    log "FAIL: $detail"
    if [[ "$first_failure_iter" == "0" ]]; then
      first_failure_iter="$i"
      first_failure_detail="$detail"
    fi
    if [[ "$SOAK_FAIL_FAST" == "1" ]]; then
      break
    fi
  else
    succeeded=$((succeeded + 1))
    if (( i % 50 == 0 || i == SOAK_ITERATIONS )); then
      log "progress: ${i}/${SOAK_ITERATIONS} succeeded (last=${elapsed_ms}ms)"
    fi
  fi
done

min_ms=0 p50_ms=0 p95_ms=0 p99_ms=0 max_ms=0
if (( ${#latencies_ms[@]} > 0 )); then
  mapfile -t sorted_ms < <(printf '%s\n' "${latencies_ms[@]}" | sort -n)
  count=${#sorted_ms[@]}
  min_ms="${sorted_ms[0]}"
  max_ms="${sorted_ms[$((count - 1))]}"
  p50_idx=$(( (count * 50 + 99) / 100 - 1 ))
  p95_idx=$(( (count * 95 + 99) / 100 - 1 ))
  p99_idx=$(( (count * 99 + 99) / 100 - 1 ))
  (( p50_idx < 0 )) && p50_idx=0
  (( p95_idx < 0 )) && p95_idx=0
  (( p99_idx < 0 )) && p99_idx=0
  p50_ms="${sorted_ms[$p50_idx]}"
  p95_ms="${sorted_ms[$p95_idx]}"
  p99_ms="${sorted_ms[$p99_idx]}"
fi

ok_json="true"
if [[ "$failed" != "0" || "$succeeded" != "$SOAK_ITERATIONS" ]]; then
  ok_json="false"
fi
if (( SOAK_MAX_P99_MS > 0 && p99_ms > SOAK_MAX_P99_MS )); then
  ok_json="false"
  log "FAIL: p99 latency ${p99_ms}ms exceeded budget ${SOAK_MAX_P99_MS}ms"
fi

if [[ -n "$SOAK_SUMMARY_JSON" ]]; then
  mkdir -p "$(dirname "$SOAK_SUMMARY_JSON")"
  jq -n \
    --arg run_id "$RUN_ID" \
    --arg server "$CODEWIRE_SERVER_URL" \
    --arg environment_id "$SANDBOX_ID" \
    --argjson ok "$ok_json" \
    --argjson iterations "$SOAK_ITERATIONS" \
    --argjson succeeded "$succeeded" \
    --argjson failed "$failed" \
    --argjson first_failure_iteration "$first_failure_iter" \
    --arg first_failure_detail "$first_failure_detail" \
    --argjson min_ms "$min_ms" \
    --argjson p50_ms "$p50_ms" \
    --argjson p95_ms "$p95_ms" \
    --argjson p99_ms "$p99_ms" \
    --argjson max_ms "$max_ms" \
    --argjson max_p99_ms "$SOAK_MAX_P99_MS" \
    '{
      suite: "sequential-exec-soak",
      ok: $ok,
      run_id: $run_id,
      server: $server,
      environment_id: $environment_id,
      iterations: $iterations,
      succeeded: $succeeded,
      failed: $failed,
      first_failure_iteration: $first_failure_iteration,
      first_failure_detail: $first_failure_detail,
      latency_ms: {
        min: $min_ms,
        p50: $p50_ms,
        p95: $p95_ms,
        p99: $p99_ms,
        max: $max_ms,
        max_p99_budget: $max_p99_ms
      }
    }' >"$SOAK_SUMMARY_JSON"
fi

if [[ "$ok_json" != "true" ]]; then
  die "exec soak failed: succeeded=${succeeded}/${SOAK_ITERATIONS} failed=${failed} first_failure_iter=${first_failure_iter} p99_ms=${p99_ms}"
fi

log "PASS: ${succeeded}/${SOAK_ITERATIONS} sequential cw exec calls succeeded (min=${min_ms}ms p50=${p50_ms}ms p95=${p95_ms}ms p99=${p99_ms}ms max=${max_ms}ms)"
