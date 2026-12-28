#!/usr/bin/env bash
# Rollout-under-load smoke: continuous sandbox creates across a rolling restart
# of `codewire-orchestration` (dev/staging-safe, opt-in flag required).
#
# Catches:
#   - "buffer's worker closed unexpectedly" / gRPC/HTTP2 worker pool teardown
#     races during orchestration rollout.
#   - Stale warm-pool selector / claim races leaving newly-created sandboxes in
#     an 'error' / ENVIRONMENT_STATE_ERROR state.
#
# Safety invariants:
#   - Refuses shell tracing (set -x).
#   - Opt-in only: refuses to run without --allow-rollout-restart.
#   - Strictly dev/staging-safe: hard-refuses Production URLs, contexts, and
#     namespaces (codewire.sh, csrke2, prod, production).
#   - Never prints API keys, tokens, or secret material.
#   - Tracks every sandbox by exact name before create and deletes ONLY its
#     own exact-name/exact-ID sandboxes on success, failure, SIGINT, or SIGTERM.
set -euo pipefail

CODEWIRE_SERVER_URL="${CODEWIRE_SERVER_URL:-https://codewire-dev.sh}"
ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE="${ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE:-0}"
CW_BIN="${CW_BIN:-cw}"
KUBECTL_BIN="${KUBECTL_BIN:-kubectl}"
KUBE_CONTEXT="${KUBE_CONTEXT:-codewire-dev}"
CODEWIRE_SERVER_NAMESPACE="${CODEWIRE_SERVER_NAMESPACE:-dev}"
ROLLOUT_DEPLOYMENT="${ROLLOUT_DEPLOYMENT:-codewire-orchestration}"
ALLOW_ROLLOUT_RESTART=0

LOAD_CONCURRENCY="${LOAD_CONCURRENCY:-2}"
LOAD_INTERVAL_SECONDS="${LOAD_INTERVAL_SECONDS:-1}"
MIN_PRE_ROLLOUT_CREATES="${MIN_PRE_ROLLOUT_CREATES:-2}"
POST_ROLLOUT_SECONDS="${POST_ROLLOUT_SECONDS:-10}"
ROLLOUT_TIMEOUT_SECONDS="${ROLLOUT_TIMEOUT_SECONDS:-300}"
CREATE_TIMEOUT_SECONDS="${CREATE_TIMEOUT_SECONDS:-120}"
EXEC_TIMEOUT_SECONDS="${EXEC_TIMEOUT_SECONDS:-30}"
SMOKE_TTL="${SMOKE_TTL:-30m}"
SMOKE_DISK_GB="${SMOKE_DISK_GB:-10}"
SMOKE_SUMMARY_JSON="${SMOKE_SUMMARY_JSON:-}"
SMOKE_NAME_PREFIX="${SMOKE_NAME_PREFIX:-rollout-load}"

usage() {
  cat <<'USAGE'
Usage:
  scripts/runtime/dev/with-dev-smoke-auth.sh -- \
    scripts/runtime/dev/smoke-dev-rollout-under-load.sh --allow-rollout-restart [options]

Runs continuous sandbox creates across a `kubectl rollout restart` of
`codewire-orchestration` and asserts ZERO 'error' states and ZERO create/exec
failures across pre-rollout, during-rollout, and post-rollout phases.

Options:
  --allow-rollout-restart       Required opt-in guard before restarting deployment
  --server URL                  Dev/staging platform URL (default: https://codewire-dev.sh)
  --cw-bin PATH                 cw binary to invoke (default: cw)
  --kubectl-bin PATH            kubectl binary to invoke (default: kubectl)
  --kube-context CTX            Dev/staging kube context (default: codewire-dev)
  --namespace NS                Dev/staging server namespace (default: dev)
  --deployment NAME             Deployment to restart (default: codewire-orchestration)
  --concurrency N               Concurrent create worker loops (default: 2)
  --interval-seconds N          Delay between iterations per worker (default: 1)
  --min-pre-rollout-creates N   Minimum creates before triggering restart (default: 2)
  --post-rollout-seconds N      Seconds to keep creating after rollout finishes (default: 10)
  --rollout-timeout-seconds N   Timeout for kubectl rollout status (default: 300)
  --create-timeout-seconds N    Timeout per sandbox create/delete (default: 120)
  --exec-timeout-seconds N      Timeout per sandbox health exec (default: 30)
  --ttl TTL                     Sandbox TTL backstop (default: 30m)
  --disk-gb N                   Sandbox disk size in GB (default: 10)
  --summary-json PATH           Write machine-readable JSON summary to PATH
  --name-prefix PREFIX          Prefix for disposable sandbox names (default: rollout-load)
  -h, --help                    Show this help
USAGE
}

log() { printf '[rollout-load] %s\n' "$*" >&2; }
die() { printf '[rollout-load] ERROR: %s\n' "$*" >&2; exit 1; }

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
    --allow-rollout-restart)
      ALLOW_ROLLOUT_RESTART=1
      shift
      ;;
    --server)
      [[ "$#" -ge 2 ]] || die "--server requires a value"
      CODEWIRE_SERVER_URL="$2"
      shift 2
      ;;
    --cw-bin)
      [[ "$#" -ge 2 ]] || die "--cw-bin requires a value"
      CW_BIN="$2"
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
    --deployment)
      [[ "$#" -ge 2 ]] || die "--deployment requires a value"
      ROLLOUT_DEPLOYMENT="$2"
      shift 2
      ;;
    --concurrency)
      [[ "$#" -ge 2 ]] || die "--concurrency requires a value"
      LOAD_CONCURRENCY="$2"
      shift 2
      ;;
    --interval-seconds)
      [[ "$#" -ge 2 ]] || die "--interval-seconds requires a value"
      LOAD_INTERVAL_SECONDS="$2"
      shift 2
      ;;
    --min-pre-rollout-creates)
      [[ "$#" -ge 2 ]] || die "--min-pre-rollout-creates requires a value"
      MIN_PRE_ROLLOUT_CREATES="$2"
      shift 2
      ;;
    --post-rollout-seconds)
      [[ "$#" -ge 2 ]] || die "--post-rollout-seconds requires a value"
      POST_ROLLOUT_SECONDS="$2"
      shift 2
      ;;
    --rollout-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--rollout-timeout-seconds requires a value"
      ROLLOUT_TIMEOUT_SECONDS="$2"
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
    --ttl)
      [[ "$#" -ge 2 ]] || die "--ttl requires a value"
      SMOKE_TTL="$2"
      shift 2
      ;;
    --disk-gb)
      [[ "$#" -ge 2 ]] || die "--disk-gb requires a value"
      SMOKE_DISK_GB="$2"
      shift 2
      ;;
    --summary-json)
      [[ "$#" -ge 2 ]] || die "--summary-json requires a value"
      SMOKE_SUMMARY_JSON="$2"
      shift 2
      ;;
    --name-prefix)
      [[ "$#" -ge 2 ]] || die "--name-prefix requires a value"
      SMOKE_NAME_PREFIX="$2"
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

[[ "$ALLOW_ROLLOUT_RESTART" == "1" ]] ||
  die "refusing to restart $ROLLOUT_DEPLOYMENT without explicit --allow-rollout-restart"

# Hard-block Production targets so this test is strictly dev/staging-safe.
case "${CODEWIRE_SERVER_URL%/}" in
  https://codewire.sh|https://api.codewire.sh)
    die "refusing rollout-under-load against Production server URL '$CODEWIRE_SERVER_URL'"
    ;;
esac
case "$KUBE_CONTEXT" in
  csrke2|*prod*)
    die "refusing rollout-under-load against Production kube context '$KUBE_CONTEXT'"
    ;;
esac
case "$CODEWIRE_SERVER_NAMESPACE" in
  prod|production|codewire-prod)
    die "refusing rollout-under-load against Production namespace '$CODEWIRE_SERVER_NAMESPACE'"
    ;;
esac

require_pos_int LOAD_CONCURRENCY "$LOAD_CONCURRENCY"
require_uint LOAD_INTERVAL_SECONDS "$LOAD_INTERVAL_SECONDS"
require_pos_int MIN_PRE_ROLLOUT_CREATES "$MIN_PRE_ROLLOUT_CREATES"
require_uint POST_ROLLOUT_SECONDS "$POST_ROLLOUT_SECONDS"
require_pos_int ROLLOUT_TIMEOUT_SECONDS "$ROLLOUT_TIMEOUT_SECONDS"
require_pos_int CREATE_TIMEOUT_SECONDS "$CREATE_TIMEOUT_SECONDS"
require_pos_int EXEC_TIMEOUT_SECONDS "$EXEC_TIMEOUT_SECONDS"
require_pos_int SMOKE_DISK_GB "$SMOKE_DISK_GB"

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
if [[ "$CW_BIN" == */* ]]; then
  [[ -x "$CW_BIN" ]] || die "CW_BIN is not executable: $CW_BIN"
else
  require_cmd "$CW_BIN"
fi
if [[ "$KUBECTL_BIN" == */* ]]; then
  [[ -x "$KUBECTL_BIN" ]] || die "KUBECTL_BIN is not executable: $KUBECTL_BIN"
else
  require_cmd "$KUBECTL_BIN"
fi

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

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/codewire-rollout-load.XXXXXX")"
STOP_FILE="$WORK_DIR/stop"
PHASE_FILE="$WORK_DIR/phase"
printf 'pre-rollout\n' >"$PHASE_FILE"

declare -a WORKER_PIDS=()
CLEANUP_FAILED=0

is_error_state() {
  local st
  st="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$st" in
    error|environment_state_error|build_failed|environment_state_build_failed)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

worker_loop() {
  local worker_id="$1"
  local iter=0
  local tracked_file="$WORK_DIR/tracked-${worker_id}.log"
  local deleted_file="$WORK_DIR/deleted-${worker_id}.log"
  local results_file="$WORK_DIR/results-${worker_id}.jsonl"

  while [[ ! -f "$STOP_FILE" ]]; do
    iter=$((iter + 1))
    local phase env_name create_rc=0 create_out="" env_id="" state="" info_out="" info_state=""
    local exec_rc=0 exec_out="" delete_rc=0 err_kind="" err_detail=""
    phase="$(cat "$PHASE_FILE" 2>/dev/null || printf 'unknown')"
    env_name="${SMOKE_NAME_PREFIX}-${RUN_ID}-w${worker_id}-i${iter}"

    # Record exact name BEFORE invoking create so exit cleanup can reconcile it.
    printf '%s\n' "$env_name" >>"$tracked_file"

    create_out="$(cw_timed "$CREATE_TIMEOUT_SECONDS" --cloud create \
      --name "$env_name" \
      --disk "${SMOKE_DISK_GB}GB" \
      --no-file \
      --no-profile \
      --ttl "$SMOKE_TTL" \
      --yes \
      --output json 2>&1)" || create_rc=$?

    if [[ "$create_rc" != "0" ]]; then
      if [[ "$create_out" == *"buffer's worker closed unexpectedly"* ]]; then
        err_kind="worker_closed"
      else
        err_kind="create_failed"
      fi
      err_detail="$create_out"
    else
      env_id="$(printf '%s\n' "$create_out" | json_body | jq -er '
        (if type == "array" then .[0] else . end)
        | (.id // .environment_id // .environment.id)
        | select(type == "string" and length > 0)
      ' 2>/dev/null || true)"
      state="$(printf '%s\n' "$create_out" | json_body | jq -r '
        (if type == "array" then .[0] else . end)
        | (.state // .environment.state // "")
      ' 2>/dev/null || true)"

      if [[ -z "$env_id" ]]; then
        err_kind="missing_id"
        err_detail="create returned no id: $create_out"
      elif is_error_state "$state"; then
        err_kind="error_state"
        err_detail="create returned terminal error state '$state'"
      else
        # Verify state via info and execute a quick health probe.
        info_out="$(cw_timed 30 --cloud info "$env_id" --output json 2>&1 || true)"
        info_state="$(printf '%s\n' "$info_out" | json_body | jq -r '
          (if type == "array" then .[0] else . end)
          | (.state // .environment.state // "")
        ' 2>/dev/null || true)"
        if [[ -n "$info_state" ]] && is_error_state "$info_state"; then
          err_kind="error_state"
          err_detail="info reported error state '$info_state'"
        else
          exec_out="$(cw_timed "$EXEC_TIMEOUT_SECONDS" --cloud exec --in "$env_id" -- \
            printf 'ROLLOUT_LOAD_OK\n' 2>&1)" || exec_rc=$?
          if [[ "$exec_rc" != "0" || "$exec_out" != *"ROLLOUT_LOAD_OK"* ]]; then
            err_kind="exec_failed"
            err_detail="exec rc=${exec_rc}: ${exec_out}"
          fi
        fi
      fi
    fi

    if [[ -n "$env_id" ]]; then
      if cw_timed "$CREATE_TIMEOUT_SECONDS" --cloud rm --yes "$env_id" >/dev/null 2>&1; then
        printf '%s\n' "$env_name" >>"$deleted_file"
      else
        delete_rc=1
      fi
    fi

    jq -cn \
      --arg phase "$phase" \
      --arg name "$env_name" \
      --arg id "$env_id" \
      --arg state "${info_state:-$state}" \
      --arg err_kind "$err_kind" \
      --arg err_detail "$err_detail" \
      --argjson delete_rc "$delete_rc" \
      '{
        phase: $phase,
        name: $name,
        id: $id,
        state: $state,
        ok: ($err_kind == ""),
        error_kind: $err_kind,
        error_detail: $err_detail,
        delete_failed: ($delete_rc != 0)
      }' >>"$results_file"

    if (( LOAD_INTERVAL_SECONDS > 0 )) && [[ ! -f "$STOP_FILE" ]]; then
      sleep "$LOAD_INTERVAL_SECONDS"
    fi
  done
}

reconcile_leftover_sandboxes() {
  local all_tracked="$WORK_DIR/all-tracked.txt"
  local all_deleted="$WORK_DIR/all-deleted.txt"
  cat "$WORK_DIR"/tracked-*.log 2>/dev/null | sort -u >"$all_tracked" || true
  cat "$WORK_DIR"/deleted-*.log 2>/dev/null | sort -u >"$all_deleted" || true

  local pending=()
  local name
  while IFS= read -r name; do
    [[ -n "$name" ]] || continue
    if ! grep -Fxq "$name" "$all_deleted" 2>/dev/null; then
      pending+=("$name")
    fi
  done <"$all_tracked"

  if (( ${#pending[@]} == 0 )); then
    return 0
  fi

  log "cleanup: reconciling ${#pending[@]} tracked sandbox name(s) via exact-name lookup"
  local ls_out
  ls_out="$(cw_timed 30 --cloud ls --all --output json 2>/dev/null | json_body || true)"
  if [[ -z "$ls_out" ]]; then
    log "cleanup: failed to list environments for exact-name reconciliation"
    CLEANUP_FAILED=1
    return 1
  fi

  for name in "${pending[@]}"; do
    local eid=""
    eid="$(jq -er --arg n "$name" '
      [.[] | select(.name == $n)] |
      if length == 0 then ""
      elif length == 1 then ((.[0].id // .[0].environment_id) // "")
      else error("ambiguous")
      end
    ' <<<"$ls_out" 2>/dev/null)" || {
      log "cleanup: ambiguous or invalid match for $name"
      CLEANUP_FAILED=1
      continue
    }
    [[ -n "$eid" ]] || continue
    log "cleanup: removing leftover sandbox $name ($eid)"
    if ! cw_timed "$CREATE_TIMEOUT_SECONDS" --cloud rm --yes "$eid" >/dev/null 2>&1; then
      log "cleanup: failed to remove leftover sandbox $eid"
      CLEANUP_FAILED=1
    fi
  done
}

cleanup() {
  local exit_rc=$?
  trap '' INT TERM HUP
  : >"$STOP_FILE"
  local pid
  for pid in "${WORKER_PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  reconcile_leftover_sandboxes || true
  rm -rf "$WORK_DIR"
  if [[ "$exit_rc" == "0" && "$CLEANUP_FAILED" != "0" ]]; then
    exit 1
  fi
  exit "$exit_rc"
}

trap cleanup EXIT
trap 'exit 130' INT TERM HUP

log "starting $LOAD_CONCURRENCY continuous create worker(s) against $CODEWIRE_SERVER_URL"
for (( w = 1; w <= LOAD_CONCURRENCY; w++ )); do
  : >"$WORK_DIR/tracked-${w}.log"
  : >"$WORK_DIR/deleted-${w}.log"
  : >"$WORK_DIR/results-${w}.jsonl"
  worker_loop "$w" &
  WORKER_PIDS+=("$!")
done

# Wait for pre-rollout baseline creates so load is active before restart.
pre_deadline=$(( $(date +%s) + CREATE_TIMEOUT_SECONDS + 30 ))
while true; do
  pre_count="$({ cat "$WORK_DIR"/results-*.jsonl 2>/dev/null || true; } | wc -l | tr -d ' ')"
  if (( pre_count >= MIN_PRE_ROLLOUT_CREATES )); then
    break
  fi
  if (( $(date +%s) >= pre_deadline )); then
    die "timed out waiting for $MIN_PRE_ROLLOUT_CREATES pre-rollout creates (got $pre_count)"
  fi
  sleep 1
done
log "pre-rollout baseline active (${pre_count} creates recorded); triggering rolling restart of deployment/$ROLLOUT_DEPLOYMENT"

printf 'during-rollout\n' >"$PHASE_FILE"
"$KUBECTL_BIN" --context "$KUBE_CONTEXT" -n "$CODEWIRE_SERVER_NAMESPACE" \
  rollout restart "deployment/$ROLLOUT_DEPLOYMENT" ||
  die "kubectl rollout restart deployment/$ROLLOUT_DEPLOYMENT failed"

"$KUBECTL_BIN" --context "$KUBE_CONTEXT" -n "$CODEWIRE_SERVER_NAMESPACE" \
  rollout status "deployment/$ROLLOUT_DEPLOYMENT" --timeout="${ROLLOUT_TIMEOUT_SECONDS}s" ||
  die "kubectl rollout status deployment/$ROLLOUT_DEPLOYMENT failed"

log "rolling restart completed; continuing load for ${POST_ROLLOUT_SECONDS}s post-rollout"
printf 'post-rollout\n' >"$PHASE_FILE"
if (( POST_ROLLOUT_SECONDS > 0 )); then
  sleep "$POST_ROLLOUT_SECONDS"
fi

# Stop workers cleanly and wait for in-flight creates/deletes to finish.
: >"$STOP_FILE"
for pid in "${WORKER_PIDS[@]}"; do
  wait "$pid" 2>/dev/null || true
done
WORKER_PIDS=()

reconcile_leftover_sandboxes || true

# Aggregate results.
summary_payload="$({ cat "$WORK_DIR"/results-*.jsonl 2>/dev/null || true; } | jq -s \
  --arg run_id "$RUN_ID" \
  --arg server "$CODEWIRE_SERVER_URL" \
  --arg context "$KUBE_CONTEXT" \
  --arg namespace "$CODEWIRE_SERVER_NAMESPACE" \
  --arg deployment "$ROLLOUT_DEPLOYMENT" \
  --argjson cleanup_failed "$CLEANUP_FAILED" '
  {
    suite: "rollout-under-load",
    run_id: $run_id,
    server: $server,
    kube_context: $context,
    namespace: $namespace,
    deployment: $deployment,
    total_creates: length,
    succeeded_creates: ([.[] | select(.ok == true)] | length),
    failed_creates: ([.[] | select(.ok == false)] | length),
    error_state_count: ([.[] | select(.error_kind == "error_state")] | length),
    worker_closed_count: ([.[] | select(.error_kind == "worker_closed")] | length),
    during_rollout_creates: ([.[] | select(.phase == "during-rollout")] | length),
    cleanup_failed: ($cleanup_failed != 0),
    failures: [.[] | select(.ok == false) | {phase, name, id, state, error_kind, error_detail}],
    ok: (
      length > 0 and
      ([.[] | select(.ok == false)] | length) == 0 and
      ([.[] | select(.error_kind == "error_state")] | length) == 0 and
      $cleanup_failed == 0
    )
  }
')"

if [[ -n "$SMOKE_SUMMARY_JSON" ]]; then
  mkdir -p "$(dirname "$SMOKE_SUMMARY_JSON")"
  printf '%s\n' "$summary_payload" >"$SMOKE_SUMMARY_JSON"
fi

total_creates="$(jq -r '.total_creates' <<<"$summary_payload")"
failed_creates="$(jq -r '.failed_creates' <<<"$summary_payload")"
error_states="$(jq -r '.error_state_count' <<<"$summary_payload")"
worker_closed="$(jq -r '.worker_closed_count' <<<"$summary_payload")"
during_creates="$(jq -r '.during_rollout_creates' <<<"$summary_payload")"
ok_flag="$(jq -r '.ok' <<<"$summary_payload")"

if [[ "$ok_flag" != "true" ]]; then
  log "failures: $(jq -c '.failures' <<<"$summary_payload")"
  die "rollout-under-load failed: total=${total_creates} failed=${failed_creates} error_states=${error_states} worker_closed=${worker_closed} cleanup_failed=${CLEANUP_FAILED}"
fi

log "PASS: ${total_creates} continuous sandbox creates (${during_creates} during rollout) with 0 'error' states and 0 failures"
