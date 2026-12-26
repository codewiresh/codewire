#!/usr/bin/env bash
# Automated Metal V2 release smoke gate:
#   1. --no-profile create + immediate cw exec
#   2. suspend -> resume -> immediate cw exec
#   3. --profile create + immediate cw exec
#   4. golden-restore concurrent burst (--no-profile) + immediate cw exec
#
# Closes the smoke gaps where ExecService/Exec succeeded while inline_bound
# dropped tailnet WorkspaceAccess, cw exec timed out, or warm-pool-only creates
# missed phase=golden-restore TrustChanged/daemon_ready/Exec regressions.
#
# Safety invariants:
#   - Refuses shell tracing (set -x).
#   - Never prints API keys, tokens, or secret material.
#   - Deletes ONLY exact-name/exact-ID scratch sandboxes (and any disposable
#     profile/credential created by this run) on success, failure, INT, TERM,
#     or HUP; fails the run if any cleanup fails.
set -euo pipefail

CODEWIRE_SERVER_URL="${CODEWIRE_SERVER_URL:-https://codewire-dev.sh}"
ALLOW_NON_DEV="${ALLOW_NON_DEV:-0}"
ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE="${ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE:-0}"
EXPECTED_CODEWIRE_SMOKE_USER_EMAIL="${EXPECTED_CODEWIRE_SMOKE_USER_EMAIL:-}"
CW_BIN="${CW_BIN:-cw}"
SMOKE_PROFILE="${SMOKE_PROFILE:-}"
SMOKE_SKIP_PROFILE="${SMOKE_SKIP_PROFILE:-0}"
SMOKE_SKIP_GOLDEN_RESTORE="${SMOKE_SKIP_GOLDEN_RESTORE:-0}"
SMOKE_GOLDEN_RESTORE_BURST="${SMOKE_GOLDEN_RESTORE_BURST:-2}"
SMOKE_GOLDEN_RESTORE_CPU="${SMOKE_GOLDEN_RESTORE_CPU:-2}"
SMOKE_GOLDEN_RESTORE_MEMORY="${SMOKE_GOLDEN_RESTORE_MEMORY:-8192}"
SMOKE_GOLDEN_RESTORE_DISK="${SMOKE_GOLDEN_RESTORE_DISK:-120}"
SMOKE_REGION="${SMOKE_REGION:-}"
SMOKE_TTL="${SMOKE_TTL:-30m}"
SMOKE_CREATE_TIMEOUT_SECONDS="${SMOKE_CREATE_TIMEOUT_SECONDS:-180}"
SMOKE_EXEC_TIMEOUT_SECONDS="${SMOKE_EXEC_TIMEOUT_SECONDS:-30}"
SMOKE_LIFECYCLE_TIMEOUT_SECONDS="${SMOKE_LIFECYCLE_TIMEOUT_SECONDS:-120}"
SMOKE_CLEANUP_TIMEOUT_SECONDS="${SMOKE_CLEANUP_TIMEOUT_SECONDS:-120}"
SMOKE_POLL_SECONDS="${SMOKE_POLL_SECONDS:-2}"
SMOKE_KEEP_ENV="${SMOKE_KEEP_ENV:-0}"
SMOKE_SUMMARY_JSON="${SMOKE_SUMMARY_JSON:-}"
SMOKE_NAME_PREFIX="${SMOKE_NAME_PREFIX:-metal-v2-smoke}"

usage() {
  cat <<'USAGE'
Usage:
  scripts/runtime/dev/smoke-metal-v2-release.sh [options]

Runs the four Metal V2 release smoke checks with strict exact-name cleanup:
  1. --no-profile create + cw exec (attempt 1, no retries)
  2. suspend -> resume -> cw exec (attempt 1, no retries)
  3. --profile create + cw exec (attempt 1, no retries)
  4. golden-restore concurrent burst (--no-profile, default 2x 2c/8192Mi/120Gi)
     + cw exec on every VM (attempt 1, no retries)

Options:
  --server URL                    Platform URL (default: https://codewire-dev.sh)
  --allow-non-dev                 Allow targeting a non-dev server URL
  --cw-bin PATH                   cw binary to invoke (default: cw)
  --profile REF                   Existing platform profile name or id:UUID.
                                  If omitted (and --skip-profile is not set),
                                  creates a disposable synthetic profile and
                                  deletes it on exit.
  --skip-profile                  Skip check 3 (--profile create + cw exec),
                                  for API-key-only identities that cannot bind
                                  personal credential profiles.
  --skip-golden-restore           Skip check 4 (golden-restore concurrent burst)
  --golden-restore-burst N        Concurrent VMs in check 4 (default: 2, max: 8)
  --golden-restore-cpu CPU        CPU for check 4 VMs (default: 2)
  --golden-restore-memory MEM     Memory in MiB or units for check 4 VMs (default: 8192)
  --golden-restore-disk DISK      Disk in GiB or units for check 4 VMs (default: 120)
  --region REGION                 Optional execution region (e.g. eu, us)
  --ttl TTL                       Sandbox TTL backstop (default: 30m)
  --create-timeout-seconds N      Timeout for cw create (default: 180)
  --exec-timeout-seconds N        Timeout per cw exec call (default: 30)
  --lifecycle-timeout-seconds N   Timeout for suspend/resume (default: 120)
  --cleanup-timeout-seconds N     Timeout per cleanup call (default: 120)
  --poll-seconds N                Poll interval for suspend/resume state (default: 2)
  --keep-env                      Keep created sandboxes after run
  --summary-json PATH             Write machine-readable JSON summary to PATH
  --name-prefix PREFIX            Prefix for scratch resource names (default: metal-v2-smoke)
  -h, --help                      Show this help
USAGE
}

log() { printf '[metal-v2-smoke] %s\n' "$*" >&2; }

fail_check() {
  local check="$1" failure_class="$2" detail="$3"
  printf '[metal-v2-smoke] FAIL check=%s class=%s\n' "$check" "$failure_class" >&2
  printf '[metal-v2-smoke] ERROR: %s\n' "$detail" >&2
  exit 1
}

die() {
  printf '[metal-v2-smoke] ERROR: %s\n' "$*" >&2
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
    --profile)
      [[ "$#" -ge 2 ]] || die "--profile requires a value"
      SMOKE_PROFILE="$2"
      shift 2
      ;;
    --skip-profile)
      SMOKE_SKIP_PROFILE=1
      shift
      ;;
    --skip-golden-restore)
      SMOKE_SKIP_GOLDEN_RESTORE=1
      shift
      ;;
    --golden-restore-burst)
      [[ "$#" -ge 2 ]] || die "--golden-restore-burst requires a value"
      SMOKE_GOLDEN_RESTORE_BURST="$2"
      shift 2
      ;;
    --golden-restore-cpu)
      [[ "$#" -ge 2 ]] || die "--golden-restore-cpu requires a value"
      SMOKE_GOLDEN_RESTORE_CPU="$2"
      shift 2
      ;;
    --golden-restore-memory)
      [[ "$#" -ge 2 ]] || die "--golden-restore-memory requires a value"
      SMOKE_GOLDEN_RESTORE_MEMORY="$2"
      shift 2
      ;;
    --golden-restore-disk)
      [[ "$#" -ge 2 ]] || die "--golden-restore-disk requires a value"
      SMOKE_GOLDEN_RESTORE_DISK="$2"
      shift 2
      ;;
    --region)
      [[ "$#" -ge 2 ]] || die "--region requires a value"
      SMOKE_REGION="$2"
      shift 2
      ;;
    --ttl)
      [[ "$#" -ge 2 ]] || die "--ttl requires a value"
      SMOKE_TTL="$2"
      shift 2
      ;;
    --create-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--create-timeout-seconds requires a value"
      SMOKE_CREATE_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --exec-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--exec-timeout-seconds requires a value"
      SMOKE_EXEC_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --lifecycle-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--lifecycle-timeout-seconds requires a value"
      SMOKE_LIFECYCLE_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --cleanup-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--cleanup-timeout-seconds requires a value"
      SMOKE_CLEANUP_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --poll-seconds)
      [[ "$#" -ge 2 ]] || die "--poll-seconds requires a value"
      SMOKE_POLL_SECONDS="$2"
      shift 2
      ;;
    --keep-env)
      SMOKE_KEEP_ENV=1
      shift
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

require_pos_int SMOKE_CREATE_TIMEOUT_SECONDS "$SMOKE_CREATE_TIMEOUT_SECONDS"
require_pos_int SMOKE_EXEC_TIMEOUT_SECONDS "$SMOKE_EXEC_TIMEOUT_SECONDS"
require_pos_int SMOKE_LIFECYCLE_TIMEOUT_SECONDS "$SMOKE_LIFECYCLE_TIMEOUT_SECONDS"
require_pos_int SMOKE_CLEANUP_TIMEOUT_SECONDS "$SMOKE_CLEANUP_TIMEOUT_SECONDS"
require_pos_int SMOKE_POLL_SECONDS "$SMOKE_POLL_SECONDS"
[[ "$SMOKE_SKIP_PROFILE" == "0" || "$SMOKE_SKIP_PROFILE" == "1" ]] ||
  die "SMOKE_SKIP_PROFILE must be 0 or 1"
[[ "$SMOKE_SKIP_GOLDEN_RESTORE" == "0" || "$SMOKE_SKIP_GOLDEN_RESTORE" == "1" ]] ||
  die "SMOKE_SKIP_GOLDEN_RESTORE must be 0 or 1"
require_pos_int SMOKE_GOLDEN_RESTORE_BURST "$SMOKE_GOLDEN_RESTORE_BURST"
((SMOKE_GOLDEN_RESTORE_BURST <= 8)) ||
  die "SMOKE_GOLDEN_RESTORE_BURST must be <= 8, got '$SMOKE_GOLDEN_RESTORE_BURST'"
[[ "$SMOKE_GOLDEN_RESTORE_CPU" =~ ^[0-9]+([.][0-9]+)?m?$ ]] ||
  die "invalid --golden-restore-cpu '$SMOKE_GOLDEN_RESTORE_CPU'"
[[ "$SMOKE_GOLDEN_RESTORE_MEMORY" =~ ^[1-9][0-9]*([MmGg][Ii]?[Bb]?)?$ ]] ||
  die "invalid --golden-restore-memory '$SMOKE_GOLDEN_RESTORE_MEMORY'"
[[ "$SMOKE_GOLDEN_RESTORE_DISK" =~ ^[1-9][0-9]*([Gg][Ii]?[Bb]?)?$ ]] ||
  die "invalid --golden-restore-disk '$SMOKE_GOLDEN_RESTORE_DISK'"

if [[ "$ALLOW_NON_DEV" != "1" && "$CODEWIRE_SERVER_URL" != "https://codewire-dev.sh" ]]; then
  die "refusing non-dev server '$CODEWIRE_SERVER_URL' without --allow-non-dev"
fi
if [[ "$SMOKE_REGION" != "" && ! "$SMOKE_REGION" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]]; then
  die "invalid --region '$SMOKE_REGION'"
fi
if [[ ! "$SMOKE_NAME_PREFIX" =~ ^[a-z0-9][a-z0-9-]{0,24}$ ]]; then
  die "invalid --name-prefix '$SMOKE_NAME_PREFIX'"
fi

if [[ -n "${CODEWIRE_DEV_SMOKE_API_KEY:-}" ]]; then
  export CODEWIRE_API_KEY="$CODEWIRE_DEV_SMOKE_API_KEY"
elif [[ "$ALLOW_NON_DEV" == "1" && -n "${CODEWIRE_PROD_SMOKE_API_KEY:-}" ]]; then
  export CODEWIRE_API_KEY="$CODEWIRE_PROD_SMOKE_API_KEY"
elif [[ -n "${CODEWIRE_API_KEY:-}" && "$ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE" != "1" ]]; then
  die "CODEWIRE_API_KEY requires ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE=1, CODEWIRE_DEV_SMOKE_API_KEY, or CODEWIRE_PROD_SMOKE_API_KEY"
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
  timeout --signal=TERM --kill-after=10s "$secs" "$CW_BIN" --server "$CODEWIRE_SERVER_URL" "$@"
}

json_body() {
  sed -n '/^[[{]/,$p'
}

sanitize_line() {
  printf '%s' "$1" | tr '\r\n\t' '   ' | tr -cd '[:print:]' | cut -c1-240
}

RUN_ID="$(date -u +%Y%m%dt%H%M%Sz)-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
readonly RUN_ID
readonly NO_PROFILE_NAME="${SMOKE_NAME_PREFIX}-noprof-${RUN_ID}"
readonly PROFILE_NAME="${SMOKE_NAME_PREFIX}-prof-${RUN_ID}"
readonly OWNED_PROFILE_NAME="${SMOKE_NAME_PREFIX}-p-${RUN_ID}"
readonly OWNED_CRED_NAME="${SMOKE_NAME_PREFIX}-c-${RUN_ID}"

readonly NO_PROFILE_MARKER="metal-v2-noprof-${RUN_ID}"
readonly RESUME_MARKER="metal-v2-resume-${RUN_ID}"
readonly PROFILE_MARKER="metal-v2-prof-${RUN_ID}"

NO_PROFILE_ID=""
PROFILE_ID=""
OWNED_PROFILE_ID=""
OWNED_CRED_ID=""

NO_PROFILE_ATTEMPTED=0
PROFILE_ATTEMPTED=0
OWNED_PROFILE_ATTEMPTED=0
OWNED_CRED_ATTEMPTED=0

declare -a GOLDEN_RESTORE_NAMES=()
declare -a GOLDEN_RESTORE_IDS=()
declare -a GOLDEN_RESTORE_ATTEMPTED=()
declare -a GOLDEN_RESTORE_PIDS=()
BURST_WORK_DIR=""

CLEANUP_FAILED=0

NO_PROFILE_CREATE_MS=0
NO_PROFILE_EXEC_MS=0
SUSPEND_MS=0
RESUME_MS=0
RESUME_EXEC_MS=0
PROFILE_CREATE_MS=0
PROFILE_EXEC_MS=0
GOLDEN_RESTORE_CREATE_MS=0
GOLDEN_RESTORE_EXEC_MS=0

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

resolve_profile_id_by_exact_name() {
  local exact_name="$1"
  cw_timed 30 credentials --cloud profiles list --output json 2>/dev/null | json_body | jq -er --arg n "$exact_name" '
    [.[] | select(.name == $n)] |
    if length == 0 then ""
    elif length == 1 then (.[0].id // "")
    else error("ambiguous exact-name profile match")
    end
  ' 2>/dev/null
}

resolve_credential_id_by_exact_name() {
  local exact_name="$1"
  cw_timed 30 credentials --cloud list --output json 2>/dev/null | json_body | jq -er --arg n "$exact_name" '
    [.[] | select(.name == $n)] |
    if length == 0 then ""
    elif length == 1 then (.[0].id // "")
    else error("ambiguous exact-name credential match")
    end
  ' 2>/dev/null
}

cleanup_env() {
  local label="$1" exact_name="$2" env_id="$3" attempted="$4"
  [[ "$attempted" == "1" ]] || return 0
  if [[ -z "$env_id" ]]; then
    env_id="$(resolve_env_id_by_exact_name "$exact_name")" || {
      log "cleanup: failed to resolve $label sandbox ($exact_name) unambiguously"
      CLEANUP_FAILED=1
      return 1
    }
  fi
  [[ -n "$env_id" ]] || return 0
  log "cleanup: removing $label sandbox $exact_name ($env_id)"
  local attempt
  for attempt in 1 2 3; do
    if cw_timed "$SMOKE_CLEANUP_TIMEOUT_SECONDS" --cloud rm --yes "$env_id" >/dev/null 2>&1; then
      return 0
    fi
    if [[ "$attempt" -lt 3 ]]; then
      sleep 2
    fi
  done
  log "cleanup: failed to remove $label sandbox $exact_name ($env_id)"
  CLEANUP_FAILED=1
  return 1
}

cleanup_owned_profile_and_cred() {
  if [[ "$OWNED_PROFILE_ATTEMPTED" == "1" ]]; then
    local prof_id="$OWNED_PROFILE_ID"
    if [[ -z "$prof_id" ]]; then
      prof_id="$(resolve_profile_id_by_exact_name "$OWNED_PROFILE_NAME")" || {
        log "cleanup: failed to resolve disposable profile ($OWNED_PROFILE_NAME)"
        CLEANUP_FAILED=1
        prof_id=""
      }
    fi
    if [[ -n "$prof_id" ]]; then
      log "cleanup: removing disposable profile $OWNED_PROFILE_NAME ($prof_id)"
      local attempt removed=0
      for attempt in 1 2 3; do
        if cw_timed 60 credentials --cloud --profile "id:$prof_id" delete --yes >/dev/null 2>&1; then
          removed=1
          break
        fi
        if [[ "$attempt" -lt 3 ]]; then
          sleep 2
        fi
      done
      if [[ "$removed" != "1" ]]; then
        log "cleanup: failed to remove disposable profile $prof_id"
        CLEANUP_FAILED=1
      fi
    fi
  fi
  if [[ "$OWNED_CRED_ATTEMPTED" == "1" ]]; then
    local cred_id="$OWNED_CRED_ID"
    if [[ -z "$cred_id" ]]; then
      cred_id="$(resolve_credential_id_by_exact_name "$OWNED_CRED_NAME")" || {
        log "cleanup: failed to resolve disposable credential ($OWNED_CRED_NAME)"
        CLEANUP_FAILED=1
        cred_id=""
      }
    fi
    if [[ -n "$cred_id" ]]; then
      log "cleanup: removing disposable credential $OWNED_CRED_NAME ($cred_id)"
      if ! cw_timed 60 credentials --cloud delete "id:$cred_id" --yes >/dev/null 2>&1; then
        log "cleanup: failed to remove disposable credential $cred_id"
        CLEANUP_FAILED=1
      fi
    fi
  fi
}

cleanup() {
  local exit_rc=$?
  local pid i
  trap '' INT TERM HUP
  for pid in ${GOLDEN_RESTORE_PIDS[@]+"${GOLDEN_RESTORE_PIDS[@]}"}; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  for pid in ${GOLDEN_RESTORE_PIDS[@]+"${GOLDEN_RESTORE_PIDS[@]}"}; do
    wait "$pid" 2>/dev/null || true
  done
  GOLDEN_RESTORE_PIDS=()
  if [[ "$SMOKE_KEEP_ENV" != "1" ]]; then
    for ((i = 0; i < ${#GOLDEN_RESTORE_NAMES[@]}; i++)); do
      cleanup_env "golden-restore-$((i + 1))" \
        "${GOLDEN_RESTORE_NAMES[$i]}" \
        "${GOLDEN_RESTORE_IDS[$i]:-}" \
        "${GOLDEN_RESTORE_ATTEMPTED[$i]:-0}" || true
    done
    cleanup_env "profile" "$PROFILE_NAME" "$PROFILE_ID" "$PROFILE_ATTEMPTED" || true
    cleanup_env "no-profile" "$NO_PROFILE_NAME" "$NO_PROFILE_ID" "$NO_PROFILE_ATTEMPTED" || true
    cleanup_owned_profile_and_cred || true
    if [[ "$CLEANUP_FAILED" == "0" ]]; then
      log "cleanup status=deleted"
    else
      log "cleanup status=INCOMPLETE"
    fi
  else
    log "keeping created resources (--keep-env): no_profile=$NO_PROFILE_ID profile=$PROFILE_ID golden_restore=${GOLDEN_RESTORE_IDS[*]:-}"
  fi
  if [[ -n "$BURST_WORK_DIR" && -d "$BURST_WORK_DIR" ]]; then
    rm -rf "$BURST_WORK_DIR" || true
  fi
  if [[ "$exit_rc" == "0" && "$CLEANUP_FAILED" != "0" ]]; then
    printf '[metal-v2-smoke] FAIL check=cleanup class=cleanup_failed\n' >&2
    exit 1
  fi
  exit "$exit_rc"
}

trap cleanup EXIT
trap 'exit 130' INT TERM HUP

extract_env_id() {
  jq -er '(if type == "array" then .[0] else . end) | (.id // .environment_id // .environment.id) | select(type == "string" and length > 0)'
}

classify_exec_failure() {
  local rc="$1" output="$2"
  if [[ "$rc" == "124" || "$rc" == "137" ]]; then
    printf 'timeout\n'
    return 0
  fi
  if grep -Eqi 'tailnet|workspace.?access|host.?key|peer.*unreachable|no route|deadline exceeded|timed out|inline.?bound' <<<"$output"; then
    printf 'inline_bound_tailnet_drop\n'
    return 0
  fi
  printf 'exec_failed\n'
}

run_exec_check() {
  local check_name="$1" env_id="$2" marker="$3" duration_var="$4"
  local start_ms end_ms elapsed_ms exec_rc=0 exec_out="" failure_class=""

  start_ms="$(now_ms)"
  exec_out="$(cw_timed "$SMOKE_EXEC_TIMEOUT_SECONDS" --cloud exec --in "$env_id" -- \
    sh -eu -c "printf '%s\n' '$marker'" 2>&1)" || exec_rc=$?
  end_ms="$(now_ms)"
  elapsed_ms=$((end_ms - start_ms))
  printf -v "$duration_var" '%s' "$elapsed_ms"

  if [[ "$exec_rc" != "0" ]]; then
    failure_class="$(classify_exec_failure "$exec_rc" "$exec_out")"
    if [[ "$failure_class" == "timeout" ]]; then
      fail_check "$check_name" "timeout" \
        "$check_name: cw exec timed out after ${SMOKE_EXEC_TIMEOUT_SECONDS}s on $env_id (possible inline_bound tailnet WorkspaceAccess drop or daemon SSH stall): $(sanitize_line "$exec_out")"
    fi
    fail_check "$check_name" "$failure_class" \
      "$check_name: cw exec failed (rc=$exec_rc, elapsed=${elapsed_ms}ms) on $env_id: $(sanitize_line "$exec_out")"
  fi
  if [[ "$exec_out" != *"$marker"* ]]; then
    fail_check "$check_name" "exec_failed" \
      "$check_name: cw exec output mismatch on $env_id (expected marker $marker, got: $(sanitize_line "$exec_out"))"
  fi
  log "ok check=$check_name duration_ms=$elapsed_ms"
}

wait_suspended_state() {
  local env_id="$1" want_suspended="$2" check_name="$3"
  local deadline info_out state suspended_at error_reason
  deadline=$(( $(date +%s) + SMOKE_LIFECYCLE_TIMEOUT_SECONDS ))
  while (( $(date +%s) < deadline )); do
    if info_out="$(cw_timed 30 --cloud info "$env_id" --output json 2>/dev/null | json_body)"; then
      state="$(jq -r '(.state // "") | ascii_downcase' <<<"$info_out" 2>/dev/null || true)"
      suspended_at="$(jq -r '.suspended_at // .suspendedAt // ""' <<<"$info_out" 2>/dev/null || true)"
      error_reason="$(jq -r '(.error_reason // .errorReason // "")' <<<"$info_out" 2>/dev/null || true)"
      if [[ -n "$error_reason" || "$state" == *"error"* || "$state" == *"destroyed"* ]]; then
        fail_check "$check_name" "${check_name}_failed" \
          "$check_name: sandbox $env_id entered unhealthy state=$state error=$(sanitize_line "$error_reason")"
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
    sleep "$SMOKE_POLL_SECONDS"
  done
  fail_check "$check_name" "timeout" \
    "$check_name: sandbox $env_id did not reach want_suspended=$want_suspended within ${SMOKE_LIFECYCLE_TIMEOUT_SECONDS}s"
}

ensure_profile() {
  if [[ -n "$SMOKE_PROFILE" ]]; then
    PROFILE_REF="$SMOKE_PROFILE"
    log "using caller-provided profile: $PROFILE_REF"
    return 0
  fi

  local profiles_json
  profiles_json="$(cw_timed 30 credentials --cloud profiles list --output json 2>&1)" ||
    fail_check "profile_setup" "profile_setup_failed" \
      "failed to list access profiles (account OAuth session required, or pass --skip-profile for API-key identities): $(sanitize_line "$profiles_json")"
  printf '%s\n' "$profiles_json" | json_body |
    jq -e 'any(.[]; .is_default == true)' >/dev/null ||
    fail_check "profile_setup" "profile_setup_failed" \
      "no --profile given and account has no default profile; pass --profile REF"

  local synthetic_tail synthetic_key
  synthetic_tail="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  synthetic_key="sk-ant-api03-CWCANARY-METAL-V2-SMOKE-${RUN_ID}-${synthetic_tail}"

  OWNED_CRED_ATTEMPTED=1
  printf '%s\n' "$synthetic_key" |
    cw_timed 60 credentials --cloud add anthropic --name "$OWNED_CRED_NAME" --stdin >/dev/null ||
    fail_check "profile_setup" "profile_setup_failed" \
      "failed to create disposable synthetic credential $OWNED_CRED_NAME"
  OWNED_CRED_ID="$(resolve_credential_id_by_exact_name "$OWNED_CRED_NAME")" ||
    fail_check "profile_setup" "profile_setup_failed" \
      "failed to resolve disposable credential $OWNED_CRED_NAME"
  [[ -n "$OWNED_CRED_ID" ]] ||
    fail_check "profile_setup" "profile_setup_failed" \
      "disposable credential $OWNED_CRED_NAME not listed"

  OWNED_PROFILE_ATTEMPTED=1
  cw_timed 60 credentials --cloud --profile "$OWNED_PROFILE_NAME" set anthropic "id:$OWNED_CRED_ID" >/dev/null ||
    fail_check "profile_setup" "profile_setup_failed" \
      "failed to create disposable profile $OWNED_PROFILE_NAME"
  OWNED_PROFILE_ID="$(resolve_profile_id_by_exact_name "$OWNED_PROFILE_NAME")" ||
    fail_check "profile_setup" "profile_setup_failed" \
      "failed to resolve disposable profile $OWNED_PROFILE_NAME"
  [[ -n "$OWNED_PROFILE_ID" ]] ||
    fail_check "profile_setup" "profile_setup_failed" \
      "disposable profile $OWNED_PROFILE_NAME not listed"

  PROFILE_REF="id:$OWNED_PROFILE_ID"
  log "created disposable profile $OWNED_PROFILE_NAME ($PROFILE_REF)"
}

# --- Main flow ---------------------------------------------------------------

whoami_out="$(cw_timed 30 whoami --output json 2>&1)" ||
  fail_check "identity" "identity_failed" "cw whoami failed: $(sanitize_line "$whoami_out")"
actual_email="$(printf '%s\n' "$whoami_out" | json_body | jq -r '.email // empty' 2>/dev/null || true)"
[[ -n "$actual_email" ]] || fail_check "identity" "identity_failed" "cw whoami named no user"
if [[ -n "$EXPECTED_CODEWIRE_SMOKE_USER_EMAIL" && "$actual_email" != "$EXPECTED_CODEWIRE_SMOKE_USER_EMAIL" ]]; then
  fail_check "identity" "identity_failed" "cw whoami names another user than EXPECTED_CODEWIRE_SMOKE_USER_EMAIL"
fi
log "ok check=identity"

region_args=()
[[ -z "$SMOKE_REGION" ]] || region_args=(--region "$SMOKE_REGION")

# 1. --no-profile create + immediate cw exec
log "check 1: creating --no-profile sandbox $NO_PROFILE_NAME"
NO_PROFILE_ATTEMPTED=1
t0="$(now_ms)"
no_prof_out="$(cw_timed "$SMOKE_CREATE_TIMEOUT_SECONDS" --cloud create \
  --name "$NO_PROFILE_NAME" \
  --no-file \
  --no-profile \
  ${region_args[@]+"${region_args[@]}"} \
  --ttl "$SMOKE_TTL" \
  --yes \
  --output json 2>&1)" ||
  fail_check "no_profile_create" "create_failed" \
    "no-profile cw create failed: $(sanitize_line "$no_prof_out")"
NO_PROFILE_CREATE_MS=$(( $(now_ms) - t0 ))
NO_PROFILE_ID="$(printf '%s\n' "$no_prof_out" | json_body | extract_env_id)" ||
  fail_check "no_profile_create" "create_failed" \
    "no-profile cw create output missing environment id"
log "ok check=no_profile_create duration_ms=$NO_PROFILE_CREATE_MS"

run_exec_check "no_profile_exec" "$NO_PROFILE_ID" "$NO_PROFILE_MARKER" NO_PROFILE_EXEC_MS

# 2. suspend -> resume -> immediate cw exec
log "check 2: suspending sandbox $NO_PROFILE_NAME ($NO_PROFILE_ID)"
t0="$(now_ms)"
suspend_out="$(cw_timed "$SMOKE_LIFECYCLE_TIMEOUT_SECONDS" --cloud suspend "$NO_PROFILE_ID" 2>&1)" ||
  fail_check "suspend" "suspend_failed" \
    "cw suspend failed on $NO_PROFILE_ID: $(sanitize_line "$suspend_out")"
wait_suspended_state "$NO_PROFILE_ID" 1 "suspend"
SUSPEND_MS=$(( $(now_ms) - t0 ))
log "ok check=suspend duration_ms=$SUSPEND_MS"

log "check 2: resuming sandbox $NO_PROFILE_NAME ($NO_PROFILE_ID)"
t0="$(now_ms)"
resume_out="$(cw_timed "$SMOKE_LIFECYCLE_TIMEOUT_SECONDS" --cloud resume "$NO_PROFILE_ID" 2>&1)" ||
  fail_check "resume" "resume_failed" \
    "cw resume failed on $NO_PROFILE_ID: $(sanitize_line "$resume_out")"
wait_suspended_state "$NO_PROFILE_ID" 0 "resume"
RESUME_MS=$(( $(now_ms) - t0 ))
log "ok check=resume duration_ms=$RESUME_MS"

run_exec_check "suspend_resume_exec" "$NO_PROFILE_ID" "$RESUME_MARKER" RESUME_EXEC_MS

# 3. --profile create + immediate cw exec
PROFILE_REF=""
if [[ "$SMOKE_SKIP_PROFILE" == "1" ]]; then
  log "skipped check=profile_exec reason=skip_profile"
else
  ensure_profile
  log "check 3: creating --profile $PROFILE_REF sandbox $PROFILE_NAME"
  PROFILE_ATTEMPTED=1
  t0="$(now_ms)"
  prof_out="$(cw_timed "$SMOKE_CREATE_TIMEOUT_SECONDS" --cloud create \
    --name "$PROFILE_NAME" \
    --no-file \
    --profile "$PROFILE_REF" \
    ${region_args[@]+"${region_args[@]}"} \
    --ttl "$SMOKE_TTL" \
    --yes \
    --output json 2>&1)" ||
    fail_check "profile_create" "create_failed" \
      "profile cw create failed: $(sanitize_line "$prof_out")"
  PROFILE_CREATE_MS=$(( $(now_ms) - t0 ))
  PROFILE_ID="$(printf '%s\n' "$prof_out" | json_body | extract_env_id)" ||
    fail_check "profile_create" "create_failed" \
      "profile cw create output missing environment id"
  log "ok check=profile_create duration_ms=$PROFILE_CREATE_MS"

  run_exec_check "profile_exec" "$PROFILE_ID" "$PROFILE_MARKER" PROFILE_EXEC_MS
fi

# 4. golden-restore concurrent burst (--no-profile) + immediate cw exec
# Dev pre-captures golden snapshots for its warm-pool shapes and keeps 1
# standby for 2c/8192Mi/120Gi, so a concurrent burst of 2 VMs overflows the
# single standby and deterministically exercises phase=golden-restore.
if [[ "$SMOKE_SKIP_GOLDEN_RESTORE" == "1" ]]; then
  log "skipped check=golden_restore_exec reason=skip_golden_restore"
else
  BURST_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/metal-v2-smoke-burst.XXXXXX")"
  log "check 4: creating $SMOKE_GOLDEN_RESTORE_BURST concurrent golden-restore sandboxes (cpu=$SMOKE_GOLDEN_RESTORE_CPU memory=$SMOKE_GOLDEN_RESTORE_MEMORY disk=$SMOKE_GOLDEN_RESTORE_DISK)"
  for ((i = 0; i < SMOKE_GOLDEN_RESTORE_BURST; i++)); do
    GOLDEN_RESTORE_NAMES[i]="${SMOKE_NAME_PREFIX}-gr$((i + 1))-${RUN_ID}"
    GOLDEN_RESTORE_IDS[i]=""
    GOLDEN_RESTORE_ATTEMPTED[i]=1
  done

  t0="$(now_ms)"
  for ((i = 0; i < SMOKE_GOLDEN_RESTORE_BURST; i++)); do
    (
      cw_timed "$SMOKE_CREATE_TIMEOUT_SECONDS" --cloud create \
        --name "${GOLDEN_RESTORE_NAMES[$i]}" \
        --no-file \
        --no-profile \
        --cpu "$SMOKE_GOLDEN_RESTORE_CPU" \
        --memory "$SMOKE_GOLDEN_RESTORE_MEMORY" \
        --disk "$SMOKE_GOLDEN_RESTORE_DISK" \
        ${region_args[@]+"${region_args[@]}"} \
        --ttl "$SMOKE_TTL" \
        --yes \
        --output json >"$BURST_WORK_DIR/create-$i.out" 2>&1
    ) &
    GOLDEN_RESTORE_PIDS[i]="$!"
  done

  declare -a burst_create_rcs=()
  for ((i = 0; i < SMOKE_GOLDEN_RESTORE_BURST; i++)); do
    rc=0
    wait "${GOLDEN_RESTORE_PIDS[$i]}" || rc=$?
    burst_create_rcs[i]="$rc"
  done
  GOLDEN_RESTORE_PIDS=()
  GOLDEN_RESTORE_CREATE_MS=$(( $(now_ms) - t0 ))

  # Extract every created ID before failing so cleanup removes them directly.
  for ((i = 0; i < SMOKE_GOLDEN_RESTORE_BURST; i++)); do
    if [[ "${burst_create_rcs[$i]}" == "0" ]]; then
      GOLDEN_RESTORE_IDS[i]="$(json_body <"$BURST_WORK_DIR/create-$i.out" | extract_env_id 2>/dev/null || true)"
    fi
  done

  for ((i = 0; i < SMOKE_GOLDEN_RESTORE_BURST; i++)); do
    if [[ "${burst_create_rcs[$i]}" != "0" ]]; then
      fail_check "golden_restore_create" "create_failed" \
        "golden-restore burst[$((i + 1))/$SMOKE_GOLDEN_RESTORE_BURST] cw create failed (${GOLDEN_RESTORE_NAMES[$i]}): $(sanitize_line "$(cat "$BURST_WORK_DIR/create-$i.out" 2>/dev/null || true)")"
    fi
    if [[ -z "${GOLDEN_RESTORE_IDS[$i]}" ]]; then
      fail_check "golden_restore_create" "create_failed" \
        "golden-restore burst[$((i + 1))/$SMOKE_GOLDEN_RESTORE_BURST] cw create output missing environment id (${GOLDEN_RESTORE_NAMES[$i]})"
    fi
  done
  log "ok check=golden_restore_create duration_ms=$GOLDEN_RESTORE_CREATE_MS"

  GOLDEN_RESTORE_EXEC_MS=0
  for ((i = 0; i < SMOKE_GOLDEN_RESTORE_BURST; i++)); do
    gr_env_id="${GOLDEN_RESTORE_IDS[$i]}"
    gr_marker="metal-v2-gr$((i + 1))-${RUN_ID}"
    gr_start_ms="$(now_ms)"
    gr_exec_rc=0
    gr_exec_out="$(cw_timed "$SMOKE_EXEC_TIMEOUT_SECONDS" --cloud exec --in "$gr_env_id" -- \
      sh -eu -c "printf '%s\n' '$gr_marker'" 2>&1)" || gr_exec_rc=$?
    gr_elapsed_ms=$(( $(now_ms) - gr_start_ms ))
    GOLDEN_RESTORE_EXEC_MS=$((GOLDEN_RESTORE_EXEC_MS + gr_elapsed_ms))
    if [[ "$gr_exec_rc" != "0" ]]; then
      gr_failure_class="$(classify_exec_failure "$gr_exec_rc" "$gr_exec_out")"
      if [[ "$gr_failure_class" == "timeout" ]]; then
        fail_check "golden_restore_exec" "timeout" \
          "golden_restore_exec[$((i + 1))/$SMOKE_GOLDEN_RESTORE_BURST]: cw exec timed out after ${SMOKE_EXEC_TIMEOUT_SECONDS}s on $gr_env_id (possible golden-restore TrustChanged/daemon_ready or inline_bound tailnet stall): $(sanitize_line "$gr_exec_out")"
      fi
      fail_check "golden_restore_exec" "$gr_failure_class" \
        "golden_restore_exec[$((i + 1))/$SMOKE_GOLDEN_RESTORE_BURST]: cw exec failed (rc=$gr_exec_rc, elapsed=${gr_elapsed_ms}ms) on $gr_env_id: $(sanitize_line "$gr_exec_out")"
    fi
    if [[ "$gr_exec_out" != *"$gr_marker"* ]]; then
      fail_check "golden_restore_exec" "exec_failed" \
        "golden_restore_exec[$((i + 1))/$SMOKE_GOLDEN_RESTORE_BURST]: cw exec output mismatch on $gr_env_id (expected marker $gr_marker, got: $(sanitize_line "$gr_exec_out"))"
    fi
  done
  log "ok check=golden_restore_exec duration_ms=$GOLDEN_RESTORE_EXEC_MS"
fi

if [[ -n "$SMOKE_SUMMARY_JSON" ]]; then
  mkdir -p "$(dirname "$SMOKE_SUMMARY_JSON")"
  gr_ids_json="$(printf '%s\n' ${GOLDEN_RESTORE_IDS[@]+"${GOLDEN_RESTORE_IDS[@]}"} | jq -R 'select(length > 0)' | jq -s '.')"
  jq -n \
    --arg run_id "$RUN_ID" \
    --arg server "$CODEWIRE_SERVER_URL" \
    --arg region "$SMOKE_REGION" \
    --arg no_profile_id "$NO_PROFILE_ID" \
    --arg profile_id "$PROFILE_ID" \
    --argjson profile_skipped "$([[ "$SMOKE_SKIP_PROFILE" == "1" ]] && echo true || echo false)" \
    --argjson golden_restore_skipped "$([[ "$SMOKE_SKIP_GOLDEN_RESTORE" == "1" ]] && echo true || echo false)" \
    --argjson golden_restore_burst "$SMOKE_GOLDEN_RESTORE_BURST" \
    --arg golden_restore_cpu "$SMOKE_GOLDEN_RESTORE_CPU" \
    --arg golden_restore_memory "$SMOKE_GOLDEN_RESTORE_MEMORY" \
    --arg golden_restore_disk "$SMOKE_GOLDEN_RESTORE_DISK" \
    --argjson golden_restore_ids "$gr_ids_json" \
    --argjson no_profile_create_ms "$NO_PROFILE_CREATE_MS" \
    --argjson no_profile_exec_ms "$NO_PROFILE_EXEC_MS" \
    --argjson suspend_ms "$SUSPEND_MS" \
    --argjson resume_ms "$RESUME_MS" \
    --argjson resume_exec_ms "$RESUME_EXEC_MS" \
    --argjson profile_create_ms "$PROFILE_CREATE_MS" \
    --argjson profile_exec_ms "$PROFILE_EXEC_MS" \
    --argjson golden_restore_create_ms "$GOLDEN_RESTORE_CREATE_MS" \
    --argjson golden_restore_exec_ms "$GOLDEN_RESTORE_EXEC_MS" \
    '{
      suite: "metal-v2-release-smoke",
      ok: true,
      run_id: $run_id,
      server: $server,
      region: (if $region == "" then null else $region end),
      no_profile: {
        environment_id: $no_profile_id,
        create_ms: $no_profile_create_ms,
        exec_ms: $no_profile_exec_ms
      },
      suspend_resume: {
        environment_id: $no_profile_id,
        suspend_ms: $suspend_ms,
        resume_ms: $resume_ms,
        exec_ms: $resume_exec_ms
      },
      profile: (if $profile_skipped then {skipped: true} else {
        skipped: false,
        environment_id: $profile_id,
        create_ms: $profile_create_ms,
        exec_ms: $profile_exec_ms
      } end),
      golden_restore: (if $golden_restore_skipped then {skipped: true} else {
        skipped: false,
        burst: $golden_restore_burst,
        cpu: $golden_restore_cpu,
        memory: $golden_restore_memory,
        disk: $golden_restore_disk,
        environment_ids: $golden_restore_ids,
        create_ms: $golden_restore_create_ms,
        exec_ms: $golden_restore_exec_ms
      } end)
    }' >"$SMOKE_SUMMARY_JSON"
fi

log "PASS run=$RUN_ID"
