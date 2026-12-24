#!/usr/bin/env bash
# Combinatorial feature-matrix smoke: --profile x --snapshot at both exact
# snapshot disk size and +1GB disk size.
#
# Catches three real production regression classes:
#   1. Exact-size snapshot restore failures where the first `cw exec` fails
#      with "No such file or directory" (no retry on first exec).
#   2. Broken TLS interception / metal-v2 GuestPod front-door rebinding (#8637)
#      via live `curl https://api.github.com` with strict latency budget.
#   3. Cold-boot standby PVC starvation via strict snapshot+profile create
#      latency budget.
#
# Safety invariants:
#   - Refuses shell tracing (set -x).
#   - Never prints API keys, tokens, or secret material.
#   - Deletes ONLY exact-name/exact-ID resources created by this run on
#     success, failure, SIGINT, or SIGTERM; never deletes caller-provided
#     profiles or unrelated resources.
set -euo pipefail

CODEWIRE_SERVER_URL="${CODEWIRE_SERVER_URL:-https://codewire-dev.sh}"
ALLOW_NON_DEV="${ALLOW_NON_DEV:-0}"
ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE="${ALLOW_GENERIC_CODEWIRE_API_KEY_FOR_SMOKE:-0}"
CW_BIN="${CW_BIN:-cw}"
SMOKE_PROFILE="${SMOKE_PROFILE:-}"
SMOKE_DISK_GB="${SMOKE_DISK_GB:-10}"
SMOKE_TTL="${SMOKE_TTL:-1h}"
SMOKE_CREATE_BUDGET_SECONDS="${SMOKE_CREATE_BUDGET_SECONDS:-45}"
SMOKE_CURL_BUDGET_SECONDS="${SMOKE_CURL_BUDGET_SECONDS:-10}"
SMOKE_CURL_URL="${SMOKE_CURL_URL:-https://api.github.com/zen}"
SMOKE_EXEC_TIMEOUT_SECONDS="${SMOKE_EXEC_TIMEOUT_SECONDS:-30}"
SMOKE_TIMEOUT_SECONDS="${SMOKE_TIMEOUT_SECONDS:-300}"
SMOKE_STOP_BEFORE_SNAPSHOT="${SMOKE_STOP_BEFORE_SNAPSHOT:-1}"
SMOKE_KEEP_ENV="${SMOKE_KEEP_ENV:-0}"
SMOKE_SUMMARY_JSON="${SMOKE_SUMMARY_JSON:-}"
SMOKE_NAME_PREFIX="${SMOKE_NAME_PREFIX:-combo-matrix}"

usage() {
  cat <<'USAGE'
Usage:
  scripts/runtime/dev/with-dev-smoke-auth.sh -- \
    scripts/runtime/dev/smoke-dev-combinatorial-matrix.sh [options]

Tests --profile x --snapshot at BOTH exact snapshot disk size (N GB) and
expanded disk size (N+1 GB). For each cell, asserts:
  1. Snapshot + profile create latency <= --create-budget-seconds.
  2. First `cw exec` succeeds on attempt 1 (no retry) and reads the
     persisted workspace marker without "No such file or directory".
  3. Live `curl https://api.github.com` through TLS interception returns an
     upstream HTTP status within --curl-budget-seconds (#8637).

Options:
  --server URL                  Platform URL (default: https://codewire-dev.sh)
  --allow-non-dev               Allow targeting a non-dev server URL
  --cw-bin PATH                 cw binary to invoke (default: cw)
  --profile REF                 Existing platform profile name or id:UUID.
                                If omitted, creates a disposable synthetic
                                profile and deletes it on exit.
  --disk-gb N                   Source/exact snapshot disk size in GB (default: 10)
  --ttl TTL                     Sandbox TTL backstop (default: 1h)
  --create-budget-seconds N     Max allowed create latency in seconds (default: 45)
  --curl-budget-seconds N       Max allowed TLS curl latency in seconds (default: 10)
  --curl-url URL                HTTPS URL for TLS interception probe
                                (default: https://api.github.com/zen)
  --exec-timeout-seconds N      Timeout per cw exec call (default: 30)
  --timeout-seconds N           Timeout for create/stop/snapshot calls (default: 300)
  --no-stop-before-snapshot     Capture snapshot while source sandbox is running
  --keep-env                    Keep created sandboxes/snapshot after run
  --summary-json PATH           Write machine-readable JSON summary to PATH
  --name-prefix PREFIX          Prefix for disposable resource names (default: combo-matrix)
  -h, --help                    Show this help
USAGE
}

log() { printf '[combo-matrix] %s\n' "$*" >&2; }
die() { printf '[combo-matrix] ERROR: %s\n' "$*" >&2; exit 1; }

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
    --disk-gb)
      [[ "$#" -ge 2 ]] || die "--disk-gb requires a value"
      SMOKE_DISK_GB="$2"
      shift 2
      ;;
    --ttl)
      [[ "$#" -ge 2 ]] || die "--ttl requires a value"
      SMOKE_TTL="$2"
      shift 2
      ;;
    --create-budget-seconds)
      [[ "$#" -ge 2 ]] || die "--create-budget-seconds requires a value"
      SMOKE_CREATE_BUDGET_SECONDS="$2"
      shift 2
      ;;
    --curl-budget-seconds)
      [[ "$#" -ge 2 ]] || die "--curl-budget-seconds requires a value"
      SMOKE_CURL_BUDGET_SECONDS="$2"
      shift 2
      ;;
    --curl-url)
      [[ "$#" -ge 2 ]] || die "--curl-url requires a value"
      SMOKE_CURL_URL="$2"
      shift 2
      ;;
    --exec-timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--exec-timeout-seconds requires a value"
      SMOKE_EXEC_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --timeout-seconds)
      [[ "$#" -ge 2 ]] || die "--timeout-seconds requires a value"
      SMOKE_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --no-stop-before-snapshot)
      SMOKE_STOP_BEFORE_SNAPSHOT=0
      shift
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

require_pos_int SMOKE_DISK_GB "$SMOKE_DISK_GB"
require_pos_int SMOKE_CREATE_BUDGET_SECONDS "$SMOKE_CREATE_BUDGET_SECONDS"
require_pos_int SMOKE_CURL_BUDGET_SECONDS "$SMOKE_CURL_BUDGET_SECONDS"
require_pos_int SMOKE_EXEC_TIMEOUT_SECONDS "$SMOKE_EXEC_TIMEOUT_SECONDS"
require_pos_int SMOKE_TIMEOUT_SECONDS "$SMOKE_TIMEOUT_SECONDS"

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

cw() {
  "$CW_BIN" --server "$CODEWIRE_SERVER_URL" "$@"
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
readonly MARKER_VALUE="combo-matrix-marker-$RUN_ID"
readonly SOURCE_NAME="${SMOKE_NAME_PREFIX}-src-${RUN_ID}"
readonly SNAPSHOT_NAME="${SMOKE_NAME_PREFIX}-snap-${RUN_ID}"
readonly EXACT_NAME="${SMOKE_NAME_PREFIX}-exact-${RUN_ID}"
readonly PLUS1GB_NAME="${SMOKE_NAME_PREFIX}-plus1gb-${RUN_ID}"
readonly OWNED_PROFILE_NAME="${SMOKE_NAME_PREFIX}-prof-${RUN_ID}"
readonly OWNED_CRED_NAME="${SMOKE_NAME_PREFIX}-cred-${RUN_ID}"

SOURCE_ID=""
SNAPSHOT_ID=""
EXACT_ID=""
PLUS1GB_ID=""
OWNED_PROFILE_ID=""
OWNED_CRED_ID=""

SOURCE_ATTEMPTED=0
SNAPSHOT_ATTEMPTED=0
EXACT_ATTEMPTED=0
PLUS1GB_ATTEMPTED=0
OWNED_PROFILE_ATTEMPTED=0
OWNED_CRED_ATTEMPTED=0

CLEANUP_FAILED=0
CELL_RESULTS_JSON="[]"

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

resolve_snapshot_id_by_exact_name() {
  local exact_name="$1"
  cw_timed 30 --cloud snapshot ls --output json 2>/dev/null | json_body | jq -er --arg n "$exact_name" '
    [.[] | select(.name == $n)] |
    if length == 0 then ""
    elif length == 1 then (.[0].id // "")
    else error("ambiguous exact-name snapshot match")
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
      log "cleanup: failed to resolve $label ($exact_name) unambiguously"
      CLEANUP_FAILED=1
      return 1
    }
  fi
  [[ -n "$env_id" ]] || return 0
  log "cleanup: removing $label sandbox $exact_name ($env_id)"
  if ! cw_timed "$SMOKE_TIMEOUT_SECONDS" --cloud rm --yes "$env_id" >/dev/null 2>&1; then
    log "cleanup: failed to remove $label sandbox $env_id"
    CLEANUP_FAILED=1
    return 1
  fi
}

cleanup_snapshot() {
  [[ "$SNAPSHOT_ATTEMPTED" == "1" ]] || return 0
  local snap_id="$SNAPSHOT_ID"
  if [[ -z "$snap_id" ]]; then
    snap_id="$(resolve_snapshot_id_by_exact_name "$SNAPSHOT_NAME")" || {
      log "cleanup: failed to resolve snapshot ($SNAPSHOT_NAME) unambiguously"
      CLEANUP_FAILED=1
      return 1
    }
  fi
  [[ -n "$snap_id" ]] || return 0
  log "cleanup: removing snapshot $SNAPSHOT_NAME ($snap_id)"
  if ! cw_timed "$SMOKE_TIMEOUT_SECONDS" --cloud snapshot rm --yes "$snap_id" >/dev/null 2>&1; then
    log "cleanup: failed to remove snapshot $snap_id"
    CLEANUP_FAILED=1
    return 1
  fi
}

cleanup_owned_profile_and_cred() {
  if [[ "$OWNED_PROFILE_ATTEMPTED" == "1" ]]; then
    local prof_id="$OWNED_PROFILE_ID"
    if [[ -z "$prof_id" ]]; then
      prof_id="$(resolve_profile_id_by_exact_name "$OWNED_PROFILE_NAME")" || {
        log "cleanup: failed to resolve disposable profile ($OWNED_PROFILE_NAME)"
        CLEANUP_FAILED=1
      }
    fi
    if [[ -n "$prof_id" ]]; then
      log "cleanup: removing disposable profile $OWNED_PROFILE_NAME ($prof_id)"
      if ! cw_timed 60 credentials --cloud --profile "id:$prof_id" delete --yes >/dev/null 2>&1; then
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
  trap '' INT TERM HUP
  if [[ "$SMOKE_KEEP_ENV" != "1" ]]; then
    cleanup_env "plus1gb" "$PLUS1GB_NAME" "$PLUS1GB_ID" "$PLUS1GB_ATTEMPTED" || true
    cleanup_env "exact" "$EXACT_NAME" "$EXACT_ID" "$EXACT_ATTEMPTED" || true
    cleanup_snapshot || true
    cleanup_env "source" "$SOURCE_NAME" "$SOURCE_ID" "$SOURCE_ATTEMPTED" || true
    cleanup_owned_profile_and_cred || true
  else
    log "keeping created resources (--keep-env): source=$SOURCE_ID snapshot=$SNAPSHOT_ID exact=$EXACT_ID plus1gb=$PLUS1GB_ID"
  fi
  if [[ "$exit_rc" == "0" && "$CLEANUP_FAILED" != "0" ]]; then
    exit 1
  fi
  exit "$exit_rc"
}

trap cleanup EXIT
trap 'exit 130' INT TERM HUP

extract_env_id() {
  jq -er '(if type == "array" then .[0] else . end) | (.id // .environment_id // .environment.id) | select(type == "string" and length > 0)'
}

ensure_profile() {
  if [[ -n "$SMOKE_PROFILE" ]]; then
    PROFILE_REF="$SMOKE_PROFILE"
    log "using caller-provided profile: $PROFILE_REF"
    return 0
  fi

  # A first profile becomes default and cannot be deleted; verify a default exists.
  cw_timed 30 credentials --cloud profiles list --output json | json_body |
    jq -e 'any(.[]; .is_default == true)' >/dev/null ||
    die "no --profile given and account has no default profile; pass --profile REF"

  local synthetic_tail synthetic_key
  synthetic_tail="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  synthetic_key="sk-ant-api03-CWCANARY-COMBO-MATRIX-${RUN_ID}-${synthetic_tail}"

  OWNED_CRED_ATTEMPTED=1
  printf '%s\n' "$synthetic_key" |
    cw_timed 60 credentials --cloud add anthropic --name "$OWNED_CRED_NAME" --stdin >/dev/null ||
    die "failed to create disposable synthetic credential $OWNED_CRED_NAME"
  OWNED_CRED_ID="$(resolve_credential_id_by_exact_name "$OWNED_CRED_NAME")" ||
    die "failed to resolve disposable credential $OWNED_CRED_NAME"
  [[ -n "$OWNED_CRED_ID" ]] || die "disposable credential $OWNED_CRED_NAME not listed"

  OWNED_PROFILE_ATTEMPTED=1
  cw_timed 60 credentials --cloud --profile "$OWNED_PROFILE_NAME" set anthropic "id:$OWNED_CRED_ID" >/dev/null ||
    die "failed to create disposable profile $OWNED_PROFILE_NAME"
  OWNED_PROFILE_ID="$(resolve_profile_id_by_exact_name "$OWNED_PROFILE_NAME")" ||
    die "failed to resolve disposable profile $OWNED_PROFILE_NAME"
  [[ -n "$OWNED_PROFILE_ID" ]] || die "disposable profile $OWNED_PROFILE_NAME not listed"

  PROFILE_REF="id:$OWNED_PROFILE_ID"
  log "created disposable profile $OWNED_PROFILE_NAME ($PROFILE_REF)"
}

run_matrix_cell() {
  local cell_label="$1" cell_name="$2" cell_disk_gb="$3"
  local create_start_ms create_end_ms create_ms create_budget_ms
  local create_out cell_id exec_out exec_rc curl_out curl_rc curl_http curl_time_s curl_ms curl_budget_ms

  create_budget_ms=$((SMOKE_CREATE_BUDGET_SECONDS * 1000))
  curl_budget_ms=$((SMOKE_CURL_BUDGET_SECONDS * 1000))

  log "cell=$cell_label: creating --snapshot $SNAPSHOT_ID --profile $PROFILE_REF --disk ${cell_disk_gb}GB (budget=${SMOKE_CREATE_BUDGET_SECONDS}s)"
  if [[ "$cell_label" == "exact" ]]; then
    EXACT_ATTEMPTED=1
  else
    PLUS1GB_ATTEMPTED=1
  fi

  create_start_ms="$(now_ms)"
  create_out="$(cw_timed "$SMOKE_TIMEOUT_SECONDS" --cloud create \
    --snapshot "$SNAPSHOT_ID" \
    --profile "$PROFILE_REF" \
    --disk "${cell_disk_gb}GB" \
    --name "$cell_name" \
    --no-file \
    --ttl "$SMOKE_TTL" \
    --yes \
    --output json)" || die "cell=$cell_label: cw create failed"
  create_end_ms="$(now_ms)"
  create_ms=$((create_end_ms - create_start_ms))

  cell_id="$(printf '%s\n' "$create_out" | json_body | extract_env_id)" ||
    die "cell=$cell_label: create output missing environment id"

  if [[ "$cell_label" == "exact" ]]; then
    EXACT_ID="$cell_id"
  else
    PLUS1GB_ID="$cell_id"
  fi

  log "cell=$cell_label: created id=$cell_id in ${create_ms}ms (budget=${create_budget_ms}ms)"
  if (( create_ms > create_budget_ms )); then
    die "cell=$cell_label: create latency ${create_ms}ms exceeded budget ${create_budget_ms}ms (possible standby PVC starvation)"
  fi

  # First `cw exec` MUST succeed on attempt 1 with zero retries.
  exec_rc=0
  exec_out="$(cw_timed "$SMOKE_EXEC_TIMEOUT_SECONDS" --cloud exec --in "$cell_id" -- \
    sh -eu -c 'cat /workspace/.combo-matrix-marker' 2>&1)" || exec_rc=$?
  if [[ "$exec_rc" != "0" ]]; then
    die "cell=$cell_label: FIRST cw exec failed (rc=$exec_rc): $exec_out"
  fi
  if [[ "$exec_out" == *"No such file or directory"* ]]; then
    die "cell=$cell_label: FIRST cw exec reported 'No such file or directory': $exec_out"
  fi
  if [[ "$exec_out" != *"$MARKER_VALUE"* ]]; then
    die "cell=$cell_label: FIRST cw exec marker mismatch (expected $MARKER_VALUE, got: $exec_out)"
  fi
  log "cell=$cell_label: FIRST cw exec succeeded and verified snapshot marker"

  # Live curl https://api.github.com through TLS interception (#8637).
  local curl_cmd
  curl_cmd="ca_arg=''; if [ -r /codewire/run/egress-trust/ca.pem ]; then ca_arg='--cacert /codewire/run/egress-trust/ca.pem'; fi; curl -sS --max-time ${SMOKE_CURL_BUDGET_SECONDS} \$ca_arg -o /dev/null -w '%{http_code} %{time_total}\n' '${SMOKE_CURL_URL}'"
  local curl_start_ms curl_end_ms
  curl_start_ms="$(now_ms)"
  curl_rc=0
  curl_out="$(cw_timed "$SMOKE_EXEC_TIMEOUT_SECONDS" --cloud exec --in "$cell_id" -- sh -eu -c "$curl_cmd" 2>&1)" || curl_rc=$?
  curl_end_ms="$(now_ms)"
  curl_ms=$((curl_end_ms - curl_start_ms))
  if [[ "$curl_rc" != "0" ]]; then
    die "cell=$cell_label: live TLS curl to $SMOKE_CURL_URL failed (rc=$curl_rc, elapsed=${curl_ms}ms): $curl_out"
  fi

  curl_http="$(printf '%s\n' "$curl_out" | tail -n 1 | awk '{print $1}')"
  curl_time_s="$(printf '%s\n' "$curl_out" | tail -n 1 | awk '{print $2}')"
  case "$curl_http" in
    200|204|301|302|401|403)
      ;;
    *)
      die "cell=$cell_label: live TLS curl to $SMOKE_CURL_URL returned HTTP '${curl_http:-empty}' (want upstream 2xx/3xx/401/403; output: $curl_out)"
      ;;
  esac
  if (( curl_ms > curl_budget_ms )); then
    die "cell=$cell_label: live TLS curl latency ${curl_ms}ms exceeded budget ${curl_budget_ms}ms"
  fi
  log "cell=$cell_label: live TLS curl succeeded (http=$curl_http, curl_time_s=${curl_time_s:-unknown}, wall=${curl_ms}ms)"

  CELL_RESULTS_JSON="$(jq -c \
    --arg cell "$cell_label" \
    --arg id "$cell_id" \
    --arg name "$cell_name" \
    --argjson disk_gb "$cell_disk_gb" \
    --argjson create_ms "$create_ms" \
    --argjson create_budget_ms "$create_budget_ms" \
    --argjson curl_ms "$curl_ms" \
    --argjson curl_budget_ms "$curl_budget_ms" \
    --arg curl_http "$curl_http" \
    '. + [{
      cell: $cell,
      environment_id: $id,
      name: $name,
      disk_gb: $disk_gb,
      create_ms: $create_ms,
      create_budget_ms: $create_budget_ms,
      first_exec_ok: true,
      curl_http: $curl_http,
      curl_ms: $curl_ms,
      curl_budget_ms: $curl_budget_ms
    }]' <<<"$CELL_RESULTS_JSON")"
}

# --- Main flow ---------------------------------------------------------------

PROFILE_REF=""
ensure_profile

log "creating source sandbox $SOURCE_NAME (--disk ${SMOKE_DISK_GB}GB)"
SOURCE_ATTEMPTED=1
source_out="$(cw_timed "$SMOKE_TIMEOUT_SECONDS" --cloud create \
  --name "$SOURCE_NAME" \
  --disk "${SMOKE_DISK_GB}GB" \
  --no-file \
  --no-profile \
  --ttl "$SMOKE_TTL" \
  --yes \
  --output json)" || die "failed to create source sandbox $SOURCE_NAME"
SOURCE_ID="$(printf '%s\n' "$source_out" | json_body | extract_env_id)" ||
  die "source create output missing environment id"
log "created source sandbox $SOURCE_NAME ($SOURCE_ID)"

cw_timed "$SMOKE_EXEC_TIMEOUT_SECONDS" --cloud exec --in "$SOURCE_ID" -- \
  sh -eu -c "printf '%s\n' '$MARKER_VALUE' > /workspace/.combo-matrix-marker && sync" ||
  die "failed to seed workspace marker in source sandbox $SOURCE_ID"

if [[ "$SMOKE_STOP_BEFORE_SNAPSHOT" == "1" ]]; then
  log "stopping source sandbox $SOURCE_ID before snapshot capture"
  cw_timed "$SMOKE_TIMEOUT_SECONDS" --cloud stop "$SOURCE_ID" >/dev/null ||
    die "failed to stop source sandbox $SOURCE_ID"
fi

log "capturing snapshot $SNAPSHOT_NAME from source sandbox $SOURCE_ID"
SNAPSHOT_ATTEMPTED=1
snap_out="$(cw_timed "$((SMOKE_TIMEOUT_SECONDS + 300))" --cloud snapshot create "$SOURCE_ID" \
  --name "$SNAPSHOT_NAME" \
  --output json)" || die "failed to create snapshot $SNAPSHOT_NAME"
SNAPSHOT_ID="$(printf '%s\n' "$snap_out" | json_body | jq -er '
  (if type == "array" then .[0] else . end)
  | select((.state // "ready") == "ready")
  | .id | select(type == "string" and length > 0)
')" || die "snapshot receipt missing ready id: $snap_out"
log "captured ready snapshot $SNAPSHOT_NAME ($SNAPSHOT_ID)"

run_matrix_cell "exact" "$EXACT_NAME" "$SMOKE_DISK_GB"
run_matrix_cell "plus1gb" "$PLUS1GB_NAME" "$((SMOKE_DISK_GB + 1))"

if [[ -n "$SMOKE_SUMMARY_JSON" ]]; then
  mkdir -p "$(dirname "$SMOKE_SUMMARY_JSON")"
  jq -n \
    --arg run_id "$RUN_ID" \
    --arg server "$CODEWIRE_SERVER_URL" \
    --arg snapshot_id "$SNAPSHOT_ID" \
    --arg profile "$PROFILE_REF" \
    --argjson source_disk_gb "$SMOKE_DISK_GB" \
    --argjson cells "$CELL_RESULTS_JSON" \
    '{
      suite: "combinatorial-profile-snapshot-matrix",
      ok: true,
      run_id: $run_id,
      server: $server,
      snapshot_id: $snapshot_id,
      profile: $profile,
      source_disk_gb: $source_disk_gb,
      cells: $cells
    }' >"$SMOKE_SUMMARY_JSON"
fi

log "PASS: both exact (${SMOKE_DISK_GB}GB) and +1GB ($((SMOKE_DISK_GB + 1))GB) --profile x --snapshot cells passed"
