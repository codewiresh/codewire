#!/usr/bin/env bash
# Unified runtime smoke harness for Codewire Dev and Production across
# Standard and Metal V2 runtimes.
#
# Modular, parallelizable phases cover:
#   - kube / public / basic preflight checks
#   - snapshot-continuity: full-rootfs markers (/workspace, /home/codewire,
#     /etc, /opt, /root, /newdir, /usr/local/bin), same-release snapshot,
#     cross-image-digest snapshot restore (#9028), mismatched --image fast-fail,
#     and standing N-1 canary snapshot verify/refresh
#   - fork: live cw --cloud fork + clean snapshot-clone fallback
#   - checkpoint: cw --cloud checkpoint create/ls/restore/rm full-rootfs revert
#   - lifecycle: suspend/resume, stop/start, hibernate/start
#   - volumes: persistent volume attach/detach/reattach (metal-v2 parity + standard gate)
#   - files: cw cp upload/download + FileService StatFile/ListFiles
#   - custom-oci: custom OCI image boot (--image)
#   - egress: open vs locked (+ refusal audit) vs disposable allowlist policy
#   - metal-v2-parity: --no-profile exec, non-empty workspace logs parity,
#     suspend/resume exec, optional --profile, and golden-restore concurrent burst
#   - n1-cli-skew: N-1 cw binary against N server
#   - negative: fast-fail negative-path checks
#
# Safety invariants:
#   - Refuses shell tracing (set -x).
#   - Never prints API keys, tokens, or secret material.
#   - Prod mutating phases require --allow-prod-mutation.
#   - Dev refuses non-dev server URLs unless --allow-non-dev is set.
#   - Every phase tracks and deletes only its own scratch resources by exact ID.
set -euo pipefail

case "$-" in
  *x*) printf '[smoke] ERROR: shell tracing is enabled; rerun without set -x\n' >&2; exit 1 ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SMOKE_DIR="$ROOT/scripts/runtime/smoke"

# shellcheck source=scripts/runtime/smoke/lib.sh
source "$SMOKE_DIR/lib.sh"
# shellcheck source=scripts/runtime/smoke/phases/preflight.sh
source "$SMOKE_DIR/phases/preflight.sh"
# shellcheck source=scripts/runtime/smoke/phases/snapshot_continuity.sh
source "$SMOKE_DIR/phases/snapshot_continuity.sh"
# shellcheck source=scripts/runtime/smoke/phases/lifecycle.sh
source "$SMOKE_DIR/phases/lifecycle.sh"
# shellcheck source=scripts/runtime/smoke/phases/volumes_files_oci.sh
source "$SMOKE_DIR/phases/volumes_files_oci.sh"
# shellcheck source=scripts/runtime/smoke/phases/egress_policy.sh
source "$SMOKE_DIR/phases/egress_policy.sh"
# shellcheck source=scripts/runtime/smoke/phases/metal_v2_parity.sh
source "$SMOKE_DIR/phases/metal_v2_parity.sh"
# shellcheck source=scripts/runtime/smoke/phases/n1_cli_skew.sh
source "$SMOKE_DIR/phases/n1_cli_skew.sh"
# shellcheck source=scripts/runtime/smoke/phases/negative.sh
source "$SMOKE_DIR/phases/negative.sh"

# --- Defaults ---
SMOKE_ENV="${SMOKE_ENV:-dev}"
SMOKE_RUNTIME="${SMOKE_RUNTIME:-standard}"
SMOKE_SERVER_URL="${CODEWIRE_SERVER_URL:-}"
SMOKE_STANDARD_SERVER_URL="${SMOKE_STANDARD_SERVER_URL:-}"
SMOKE_METAL_V2_SERVER_URL="${SMOKE_METAL_V2_SERVER_URL:-}"
SMOKE_IDP_URL="${CODEWIRE_IDP_URL:-}"
SMOKE_DERP_URL="${CODEWIRE_DERP_URL:-}"
SMOKE_REGION="${SMOKE_REGION:-}"
SMOKE_STANDARD_REGION="${SMOKE_STANDARD_REGION:-}"
SMOKE_METAL_V2_REGION="${SMOKE_METAL_V2_REGION:-}"
SMOKE_CW_BIN="${CW_BIN:-cw}"
SMOKE_N1_CW_BIN="${SMOKE_N1_CW_BIN:-}"
SMOKE_IMAGE_A="${SMOKE_IMAGE_A:-}"
SMOKE_IMAGE_B="${SMOKE_IMAGE_B:-}"
SMOKE_OCI_IMAGE="${SMOKE_OCI_IMAGE:-ubuntu:24.04}"
SMOKE_CANARY_SNAPSHOT_NAME="${SMOKE_CANARY_SNAPSHOT_NAME:-}"
SMOKE_REFRESH_CANARY="${SMOKE_REFRESH_CANARY:-0}"
SMOKE_PRESET="${SMOKE_PRESET:-}"
SMOKE_REPO="${SMOKE_REPO:-}"
SMOKE_EXISTING_ENV_ID="${SMOKE_ENV_ID:-}"
SMOKE_NAME="${SMOKE_NAME:-}"
SMOKE_NAME_PREFIX="${SMOKE_NAME_PREFIX:-smoke}"
SMOKE_TTL="${SMOKE_TTL:-1h}"
SMOKE_TIMEOUT_SECONDS="${SMOKE_TIMEOUT_SECONDS:-600}"
SMOKE_EXEC_TIMEOUT_SECONDS="${SMOKE_EXEC_TIMEOUT_SECONDS:-60}"
SMOKE_CLEANUP_TIMEOUT_SECONDS="${SMOKE_CLEANUP_TIMEOUT_SECONDS:-120}"
SMOKE_POLL_SECONDS="${SMOKE_POLL_SECONDS:-2}"
SMOKE_KEEP_ENV="${SMOKE_KEEP_ENV:-0}"
SMOKE_SKIP_KUBE="${SMOKE_SKIP_KUBE:-0}"
SMOKE_SKIP_PUBLIC="${SMOKE_SKIP_PUBLIC:-0}"
SMOKE_AUTHENTICATED="${SMOKE_AUTHENTICATED:-0}"
SMOKE_ALLOW_PROD_MUTATION="${SMOKE_ALLOW_PROD_MUTATION:-0}"
SMOKE_ALLOW_NON_DEV="${ALLOW_NON_DEV:-0}"
SMOKE_PARALLEL="${SMOKE_PARALLEL:-0}"
SMOKE_MAX_PARALLEL="${SMOKE_MAX_PARALLEL:-4}"
SMOKE_PROFILE="${SMOKE_PROFILE:-}"
SMOKE_SKIP_PROFILE="${SMOKE_SKIP_PROFILE:-0}"
SMOKE_SKIP_GOLDEN_RESTORE="${SMOKE_SKIP_GOLDEN_RESTORE:-0}"
SMOKE_GOLDEN_RESTORE_BURST="${SMOKE_GOLDEN_RESTORE_BURST:-2}"
SMOKE_GOLDEN_RESTORE_CPU="${SMOKE_GOLDEN_RESTORE_CPU:-2}"
SMOKE_GOLDEN_RESTORE_MEMORY="${SMOKE_GOLDEN_RESTORE_MEMORY:-8192}"
SMOKE_GOLDEN_RESTORE_DISK="${SMOKE_GOLDEN_RESTORE_DISK:-120}"
SMOKE_EGRESS_ALLOW_HOST="${SMOKE_EGRESS_ALLOW_HOST:-example.com}"
SMOKE_EGRESS_DENY_HOST="${SMOKE_EGRESS_DENY_HOST:-example.org}"
SMOKE_ORG_ID="${SMOKE_ORG_ID:-}"
SMOKE_ISOLATION_TIER="${SMOKE_ISOLATION_TIER:-standard}"
SMOKE_SUMMARY_JSON="${SMOKE_SUMMARY_JSON:-}"
SMOKE_DRY_RUN=0

declare -a SMOKE_REQUESTED_PHASES=()

usage() {
  cat <<'USAGE'
Usage:
  scripts/runtime/smoke.sh --env dev|prod [options]

Options:
  --env dev|prod                  Target environment (default: dev)
  --runtime standard|metal-v2|both
                                  Target runtime(s) (default: standard)
  --phase PHASE[,PHASE...]        Phase(s) to run; repeatable. Values:
                                    all, kube, public, basic,
                                    snapshot-continuity, fork, checkpoint,
                                    lifecycle, volumes, files, custom-oci,
                                    egress, metal-v2-parity, n1-cli-skew,
                                    negative
  --parallel                      Run independent phases concurrently
  --max-parallel N                Max concurrent phases when --parallel (default: 4)
  --authenticated                 In --env prod, include authenticated smoke
  --allow-prod-mutation           Required for any mutating phase in --env prod
  --allow-non-dev                 Allow non-dev server URL when --env dev
  --server URL                    Platform URL override
  --standard-server URL           Server URL override for standard runtime
  --metal-v2-server URL           Server URL override for metal-v2 runtime
  --idp-url URL                   IdP URL for public discovery check
  --derp-url URL                  DERP URL for public latency check
  --region REGION                 Execution region override
  --standard-region REGION        Region override for standard runtime
  --metal-v2-region REGION        Region override for metal-v2 runtime
  --cw-bin PATH                   cw binary to invoke (default: cw)
  --n1-cw-bin PATH                Previous released cw binary for n1-cli-skew
  --image-a IMAGE                 Workspace image A (default: N-1 digest from pin.rs)
  --image-b IMAGE                 Workspace image B (default: current digest from pin.rs)
  --oci-image IMAGE               Custom OCI image for custom-oci phase (default: ubuntu:24.04)
  --canary-snapshot-name NAME     Standing N-1 canary snapshot name
  --refresh-canary                Create/refresh the standing canary snapshot
  --preset PRESET                 Preset slug for basic phase
  --repo REPO                     Repository URL for basic phase
  --existing-env ID               Reuse an existing environment in basic phase
  --name NAME                     Environment name for basic phase
  --name-prefix PREFIX            Prefix for scratch resource names (default: smoke)
  --ttl TTL                       Sandbox TTL backstop (default: 1h)
  --timeout-seconds N             Wait timeout per lifecycle operation (default: 600)
  --exec-timeout-seconds N        Timeout per cw exec/run call (default: 60)
  --cleanup-timeout-seconds N     Timeout per cleanup call (default: 120)
  --poll-seconds N                Poll interval for state waits (default: 2)
  --keep-env                      Keep created scratch resources after run
  --skip-kube                     Skip kube preflight phase
  --skip-public                   Skip public HTTP preflight phase
  --profile REF                   Profile ref for metal-v2-parity check 3
  --skip-profile                  Skip metal-v2-parity profile check
  --skip-golden-restore           Skip metal-v2-parity golden-restore burst
  --golden-restore-burst N        Concurrent VMs in golden-restore burst (default: 2)
  --metal-v2-tailnet-expect MODE  Required tailnet transport for metal-v2-parity
                                  (default: direct_udp; direct_udp|udp_relay|derp|any)
  --skip-metal-v2-direct-udp      Skip metal-v2-parity direct-UDP tailnet check
  --egress-allow-host HOST        Allowed probe host for egress phase (default: example.com)
  --egress-deny-host HOST         Denied probe host for egress phase (default: example.org)
  --org-id ID                     Explicit organization ID for RPC phases
  --isolation-tier TIER           Isolation tier (standard|confidential|gvisor)
  --summary-json PATH             Write aggregated JSON summary to PATH
  --dry-run                       Print planned run matrix without executing
  -h, --help                      Show this help
USAGE
}

is_valid_phase() {
  case "$1" in
    all|kube|public|basic|snapshot-continuity|fork|checkpoint|lifecycle|volumes|files|custom-oci|egress|metal-v2-parity|n1-cli-skew|negative)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

is_mutating_phase() {
  case "$1" in
    kube|public) return 1 ;;
    *) return 0 ;;
  esac
}

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --env)
      [[ "$#" -ge 2 ]] || smoke_die "--env requires a value"
      SMOKE_ENV="$2"
      shift 2
      ;;
    --runtime)
      [[ "$#" -ge 2 ]] || smoke_die "--runtime requires a value"
      SMOKE_RUNTIME="$2"
      shift 2
      ;;
    --phase)
      [[ "$#" -ge 2 ]] || smoke_die "--phase requires a value"
      IFS=',' read -r -a _parts <<<"$2"
      for _p in "${_parts[@]}"; do
        [[ -n "$_p" ]] || continue
        is_valid_phase "$_p" || smoke_die "unknown phase '$_p'"
        SMOKE_REQUESTED_PHASES+=("$_p")
      done
      shift 2
      ;;
    --parallel)
      SMOKE_PARALLEL=1
      shift
      ;;
    --max-parallel)
      [[ "$#" -ge 2 ]] || smoke_die "--max-parallel requires a value"
      SMOKE_MAX_PARALLEL="$2"
      shift 2
      ;;
    --authenticated)
      SMOKE_AUTHENTICATED=1
      shift
      ;;
    --allow-prod-mutation)
      SMOKE_ALLOW_PROD_MUTATION=1
      shift
      ;;
    --allow-non-dev)
      SMOKE_ALLOW_NON_DEV=1
      shift
      ;;
    --server)
      [[ "$#" -ge 2 ]] || smoke_die "--server requires a value"
      SMOKE_SERVER_URL="$2"
      shift 2
      ;;
    --standard-server)
      [[ "$#" -ge 2 ]] || smoke_die "--standard-server requires a value"
      SMOKE_STANDARD_SERVER_URL="$2"
      shift 2
      ;;
    --metal-v2-server)
      [[ "$#" -ge 2 ]] || smoke_die "--metal-v2-server requires a value"
      SMOKE_METAL_V2_SERVER_URL="$2"
      shift 2
      ;;
    --idp-url)
      [[ "$#" -ge 2 ]] || smoke_die "--idp-url requires a value"
      SMOKE_IDP_URL="$2"
      shift 2
      ;;
    --derp-url)
      [[ "$#" -ge 2 ]] || smoke_die "--derp-url requires a value"
      SMOKE_DERP_URL="$2"
      shift 2
      ;;
    --region)
      [[ "$#" -ge 2 ]] || smoke_die "--region requires a value"
      SMOKE_REGION="$2"
      shift 2
      ;;
    --standard-region)
      [[ "$#" -ge 2 ]] || smoke_die "--standard-region requires a value"
      SMOKE_STANDARD_REGION="$2"
      shift 2
      ;;
    --metal-v2-region)
      [[ "$#" -ge 2 ]] || smoke_die "--metal-v2-region requires a value"
      SMOKE_METAL_V2_REGION="$2"
      shift 2
      ;;
    --cw-bin)
      [[ "$#" -ge 2 ]] || smoke_die "--cw-bin requires a value"
      SMOKE_CW_BIN="$2"
      shift 2
      ;;
    --n1-cw-bin)
      [[ "$#" -ge 2 ]] || smoke_die "--n1-cw-bin requires a value"
      SMOKE_N1_CW_BIN="$2"
      shift 2
      ;;
    --image-a)
      [[ "$#" -ge 2 ]] || smoke_die "--image-a requires a value"
      SMOKE_IMAGE_A="$2"
      shift 2
      ;;
    --image-b)
      [[ "$#" -ge 2 ]] || smoke_die "--image-b requires a value"
      SMOKE_IMAGE_B="$2"
      shift 2
      ;;
    --oci-image)
      [[ "$#" -ge 2 ]] || smoke_die "--oci-image requires a value"
      SMOKE_OCI_IMAGE="$2"
      shift 2
      ;;
    --canary-snapshot-name)
      [[ "$#" -ge 2 ]] || smoke_die "--canary-snapshot-name requires a value"
      SMOKE_CANARY_SNAPSHOT_NAME="$2"
      shift 2
      ;;
    --refresh-canary)
      SMOKE_REFRESH_CANARY=1
      shift
      ;;
    --preset)
      [[ "$#" -ge 2 ]] || smoke_die "--preset requires a value"
      SMOKE_PRESET="$2"
      shift 2
      ;;
    --repo)
      [[ "$#" -ge 2 ]] || smoke_die "--repo requires a value"
      SMOKE_REPO="$2"
      shift 2
      ;;
    --existing-env)
      [[ "$#" -ge 2 ]] || smoke_die "--existing-env requires a value"
      SMOKE_EXISTING_ENV_ID="$2"
      SMOKE_KEEP_ENV=1
      shift 2
      ;;
    --name)
      [[ "$#" -ge 2 ]] || smoke_die "--name requires a value"
      SMOKE_NAME="$2"
      shift 2
      ;;
    --name-prefix)
      [[ "$#" -ge 2 ]] || smoke_die "--name-prefix requires a value"
      SMOKE_NAME_PREFIX="$2"
      shift 2
      ;;
    --ttl)
      [[ "$#" -ge 2 ]] || smoke_die "--ttl requires a value"
      SMOKE_TTL="$2"
      shift 2
      ;;
    --timeout-seconds)
      [[ "$#" -ge 2 ]] || smoke_die "--timeout-seconds requires a value"
      SMOKE_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --exec-timeout-seconds)
      [[ "$#" -ge 2 ]] || smoke_die "--exec-timeout-seconds requires a value"
      SMOKE_EXEC_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --cleanup-timeout-seconds)
      [[ "$#" -ge 2 ]] || smoke_die "--cleanup-timeout-seconds requires a value"
      SMOKE_CLEANUP_TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    --poll-seconds)
      [[ "$#" -ge 2 ]] || smoke_die "--poll-seconds requires a value"
      SMOKE_POLL_SECONDS="$2"
      shift 2
      ;;
    --keep-env)
      SMOKE_KEEP_ENV=1
      shift
      ;;
    --skip-kube)
      SMOKE_SKIP_KUBE=1
      shift
      ;;
    --skip-public)
      SMOKE_SKIP_PUBLIC=1
      shift
      ;;
    --profile)
      [[ "$#" -ge 2 ]] || smoke_die "--profile requires a value"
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
      [[ "$#" -ge 2 ]] || smoke_die "--golden-restore-burst requires a value"
      SMOKE_GOLDEN_RESTORE_BURST="$2"
      shift 2
      ;;
    --metal-v2-tailnet-expect)
      [[ "$#" -ge 2 ]] || smoke_die "--metal-v2-tailnet-expect requires a value"
      case "$2" in
        direct_udp|udp_relay|derp|any) SMOKE_METAL_V2_TAILNET_EXPECT="$2" ;;
        *) smoke_die "--metal-v2-tailnet-expect must be direct_udp|udp_relay|derp|any, got '$2'" ;;
      esac
      shift 2
      ;;
    --skip-metal-v2-direct-udp)
      SMOKE_SKIP_METAL_V2_DIRECT_UDP=1
      shift
      ;;
    --egress-allow-host)
      [[ "$#" -ge 2 ]] || smoke_die "--egress-allow-host requires a value"
      SMOKE_EGRESS_ALLOW_HOST="$2"
      shift 2
      ;;
    --egress-deny-host)
      [[ "$#" -ge 2 ]] || smoke_die "--egress-deny-host requires a value"
      SMOKE_EGRESS_DENY_HOST="$2"
      shift 2
      ;;
    --org-id)
      [[ "$#" -ge 2 ]] || smoke_die "--org-id requires a value"
      SMOKE_ORG_ID="$2"
      shift 2
      ;;
    --isolation-tier)
      [[ "$#" -ge 2 ]] || smoke_die "--isolation-tier requires a value"
      SMOKE_ISOLATION_TIER="$2"
      shift 2
      ;;
    --summary-json)
      [[ "$#" -ge 2 ]] || smoke_die "--summary-json requires a value"
      SMOKE_SUMMARY_JSON="$2"
      shift 2
      ;;
    --dry-run)
      SMOKE_DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      smoke_die "unknown argument: $1"
      ;;
  esac
done

# --- Validation ---
case "$SMOKE_ENV" in
  dev|prod) ;;
  *) smoke_die "--env must be 'dev' or 'prod', got '$SMOKE_ENV'" ;;
esac
case "$SMOKE_RUNTIME" in
  standard|metal-v2|both) ;;
  *) smoke_die "--runtime must be 'standard', 'metal-v2', or 'both', got '$SMOKE_RUNTIME'" ;;
esac

smoke_require_uint SMOKE_TIMEOUT_SECONDS "$SMOKE_TIMEOUT_SECONDS"
smoke_require_pos_int SMOKE_EXEC_TIMEOUT_SECONDS "$SMOKE_EXEC_TIMEOUT_SECONDS"
smoke_require_pos_int SMOKE_CLEANUP_TIMEOUT_SECONDS "$SMOKE_CLEANUP_TIMEOUT_SECONDS"
smoke_require_pos_int SMOKE_POLL_SECONDS "$SMOKE_POLL_SECONDS"
smoke_require_pos_int SMOKE_MAX_PARALLEL "$SMOKE_MAX_PARALLEL"
smoke_require_pos_int SMOKE_GOLDEN_RESTORE_BURST "$SMOKE_GOLDEN_RESTORE_BURST"
((SMOKE_GOLDEN_RESTORE_BURST <= 8)) ||
  smoke_die "SMOKE_GOLDEN_RESTORE_BURST must be <= 8, got '$SMOKE_GOLDEN_RESTORE_BURST'"
[[ "$SMOKE_NAME_PREFIX" =~ ^[a-z0-9][a-z0-9-]{0,24}$ ]] ||
  smoke_die "invalid --name-prefix '$SMOKE_NAME_PREFIX'"

if [[ "$SMOKE_ENV" == "prod" ]]; then
  SMOKE_SERVER_URL="${SMOKE_SERVER_URL:-https://codewire.sh}"
  SMOKE_DERP_URL="${SMOKE_DERP_URL:-https://derp.codewire.sh}"
  SMOKE_NAME="${SMOKE_NAME:-prod-rc-$(date -u +%Y%m%d%H%M%S)}"
else
  SMOKE_SERVER_URL="${SMOKE_SERVER_URL:-https://codewire-dev.sh}"
  SMOKE_DERP_URL="${SMOKE_DERP_URL:-https://derp.codewire-dev.sh}"
  SMOKE_NAME="${SMOKE_NAME:-dev-smoke-$(date -u +%Y%m%d%H%M%S)}"
  if [[ "$SMOKE_ALLOW_NON_DEV" != "1" && "$SMOKE_SERVER_URL" != "https://codewire-dev.sh" ]]; then
    smoke_die "refusing non-dev server '$SMOKE_SERVER_URL' without --allow-non-dev"
  fi
fi

# Resolve runtime list.
declare -a RUNTIMES=()
if [[ "$SMOKE_RUNTIME" == "both" ]]; then
  RUNTIMES=(standard metal-v2)
else
  RUNTIMES=("$SMOKE_RUNTIME")
fi

# Resolve phase list per runtime.
expand_phases_for_runtime() {
  local rt="$1"
  local -a raw=()
  local p

  if [[ "${#SMOKE_REQUESTED_PHASES[@]}" -eq 0 ]]; then
    if [[ "$SMOKE_ENV" == "prod" ]]; then
      [[ "$SMOKE_SKIP_KUBE" == "1" ]] || raw+=(kube)
      [[ "$SMOKE_SKIP_PUBLIC" == "1" ]] || raw+=(public)
      if [[ "$SMOKE_AUTHENTICATED" == "1" ]]; then
        raw+=(basic)
      fi
    else
      raw+=(all)
    fi
  else
    raw=("${SMOKE_REQUESTED_PHASES[@]}")
  fi

  for p in "${raw[@]}"; do
    if [[ "$p" == "all" ]]; then
      printf '%s\n' \
        snapshot-continuity \
        fork \
        checkpoint \
        lifecycle \
        volumes \
        files \
        custom-oci \
        egress \
        negative
      if [[ "$rt" == "metal-v2" ]]; then
        printf '%s\n' metal-v2-parity
      fi
      printf '%s\n' n1-cli-skew
    else
      printf '%s\n' "$p"
    fi
  done
}

# Build execution plan as "runtime|phase|explicit" items, deduplicating preflight
# phases (kube, public) so they only run once even when --runtime both is set.
declare -a PLAN_ITEMS=()
_preflight_seen=""
_any_mutating=0
_explicit_flag=0
(( ${#SMOKE_REQUESTED_PHASES[@]} > 0 )) && _explicit_flag=1

for rt in "${RUNTIMES[@]}"; do
  while IFS= read -r phase; do
    [[ -n "$phase" ]] || continue
    if [[ "$phase" == "kube" || "$phase" == "public" ]]; then
      [[ " $_preflight_seen " == *" $phase "* ]] && continue
      _preflight_seen="$_preflight_seen $phase"
    fi
    if is_mutating_phase "$phase"; then
      _any_mutating=1
    fi
    # When "all" is expanded, n1-cli-skew is implicit unless explicitly named.
    local_explicit=0
    if [[ "$_explicit_flag" == "1" ]]; then
      for req_p in "${SMOKE_REQUESTED_PHASES[@]}"; do
        [[ "$req_p" == "$phase" ]] && local_explicit=1
      done
    fi
    PLAN_ITEMS+=("${rt}|${phase}|${local_explicit}")
  done < <(expand_phases_for_runtime "$rt")
done

if [[ "$SMOKE_ENV" == "prod" && "$_any_mutating" == "1" && "$SMOKE_ALLOW_PROD_MUTATION" != "1" ]]; then
  smoke_die "--authenticated or mutating phases in --env prod require --allow-prod-mutation"
fi

if [[ "$SMOKE_DRY_RUN" == "1" ]]; then
  printf 'env=%s runtime=%s parallel=%s server=%s\n' \
    "$SMOKE_ENV" "$SMOKE_RUNTIME" "$SMOKE_PARALLEL" "$SMOKE_SERVER_URL"
  for item in "${PLAN_ITEMS[@]}"; do
    IFS='|' read -r rt phase _ <<<"$item"
    printf '  plan: runtime=%s phase=%s\n' "$rt" "$phase"
  done
  exit 0
fi

# Configure auth once if any mutating phase is planned.
if [[ "$_any_mutating" == "1" ]]; then
  smoke_configure_auth
fi

SMOKE_TMP_BASE="${TMPDIR:-$ROOT/.tmp}"
mkdir -p "$SMOKE_TMP_BASE"
SMOKE_WORK_DIR="$(mktemp -d "${SMOKE_TMP_BASE%/}/unified-smoke.XXXXXX")"
SMOKE_RUN_ID="$(date -u +%Y%m%d%H%M%S)-$$"
trap 'rm -rf -- "$SMOKE_WORK_DIR"' EXIT

resolve_runtime_server() {
  local rt="$1"
  if [[ "$rt" == "metal-v2" && -n "$SMOKE_METAL_V2_SERVER_URL" ]]; then
    printf '%s' "$SMOKE_METAL_V2_SERVER_URL"
  elif [[ "$rt" == "standard" && -n "$SMOKE_STANDARD_SERVER_URL" ]]; then
    printf '%s' "$SMOKE_STANDARD_SERVER_URL"
  else
    printf '%s' "$SMOKE_SERVER_URL"
  fi
}

resolve_runtime_region() {
  local rt="$1"
  if [[ "$rt" == "metal-v2" && -n "$SMOKE_METAL_V2_REGION" ]]; then
    printf '%s' "$SMOKE_METAL_V2_REGION"
  elif [[ "$rt" == "standard" && -n "$SMOKE_STANDARD_REGION" ]]; then
    printf '%s' "$SMOKE_STANDARD_REGION"
  else
    printf '%s' "$SMOKE_REGION"
  fi
}

run_one_item() {
  local idx="$1" rt="$2" phase="$3" explicit="$4"
  local result_file="$SMOKE_WORK_DIR/result-${idx}.json"
  local phase_tmp="$SMOKE_WORK_DIR/phase-${idx}-${rt}-${phase}"
  local started ended duration rc=0
  mkdir -p "$phase_tmp"
  started="$(smoke_seconds_now)"

  (
    set -euo pipefail
    SMOKE_ACTIVE_RUNTIME="$rt"
    SMOKE_ACTIVE_SERVER_URL="$(resolve_runtime_server "$rt")"
    SMOKE_ACTIVE_REGION="$(resolve_runtime_region "$rt")"
    SMOKE_ACTIVE_CW_BIN="$SMOKE_CW_BIN"
    SMOKE_PHASE_TMP="$phase_tmp"
    SMOKE_PHASE_EXPLICIT="$explicit"
    SMOKE_PHASE_STATUS="passed"
    SMOKE_LOG_PREFIX="[smoke:${SMOKE_ENV}:${rt}:${phase}]"
    SMOKE_RUN_ID="${SMOKE_RUN_ID}-${idx}"

    _phase_cleanup() {
      local exit_rc="$?"
      if ! smoke_cleanup_tracked; then
        smoke_log "cleanup failed for one or more scratch resources"
        return 1
      fi
      return "$exit_rc"
    }
    trap '_phase_cleanup' EXIT

    case "$phase" in
      kube)                smoke_phase_kube ;;
      public)              smoke_phase_public ;;
      basic)               smoke_phase_basic ;;
      snapshot-continuity) smoke_phase_snapshot_continuity ;;
      fork)                smoke_phase_fork ;;
      checkpoint)          smoke_phase_checkpoint ;;
      lifecycle)           smoke_phase_lifecycle ;;
      volumes)             smoke_phase_volumes ;;
      files)               smoke_phase_files ;;
      custom-oci)          smoke_phase_custom_oci ;;
      egress)              smoke_phase_egress ;;
      metal-v2-parity)     smoke_phase_metal_v2_parity ;;
      n1-cli-skew)         smoke_phase_n1_cli_skew ;;
      negative)            smoke_phase_negative ;;
      *)                   smoke_die "unhandled phase '$phase'" ;;
    esac

    printf '%s' "$SMOKE_PHASE_STATUS" >"$phase_tmp/.status"
  ) || rc=$?

  ended="$(smoke_seconds_now)"
  duration=$((ended - started))
  local status="failed"
  if [[ "$rc" == 0 ]]; then
    status="$(cat "$phase_tmp/.status" 2>/dev/null || echo passed)"
  fi

  if command -v jq >/dev/null 2>&1; then
    jq -n \
      --arg env "$SMOKE_ENV" \
      --arg runtime "$rt" \
      --arg phase "$phase" \
      --arg status "$status" \
      --argjson exit_code "$rc" \
      --argjson duration_seconds "$duration" \
      '{env: $env, runtime: $runtime, phase: $phase, status: $status, exit_code: $exit_code, duration_seconds: $duration_seconds}' \
      >"$result_file"
  fi
  return "$rc"
}

overall_rc=0
if [[ "$SMOKE_PARALLEL" == "1" ]]; then
  declare -a active_pids=()
  for idx in "${!PLAN_ITEMS[@]}"; do
    IFS='|' read -r rt phase explicit <<<"${PLAN_ITEMS[$idx]}"
    run_one_item "$idx" "$rt" "$phase" "$explicit" &
    active_pids+=("$!")
    while (( ${#active_pids[@]} >= SMOKE_MAX_PARALLEL )); do
      if ! wait "${active_pids[0]}"; then
        overall_rc=1
      fi
      active_pids=("${active_pids[@]:1}")
    done
  done
  for pid in "${active_pids[@]}"; do
    if ! wait "$pid"; then
      overall_rc=1
    fi
  done
else
  for idx in "${!PLAN_ITEMS[@]}"; do
    IFS='|' read -r rt phase explicit <<<"${PLAN_ITEMS[$idx]}"
    if ! run_one_item "$idx" "$rt" "$phase" "$explicit"; then
      overall_rc=1
      break
    fi
  done
fi

if [[ -n "$SMOKE_SUMMARY_JSON" ]] && command -v jq >/dev/null 2>&1; then
  mkdir -p "$(dirname "$SMOKE_SUMMARY_JSON")"
  if compgen -G "$SMOKE_WORK_DIR/result-*.json" >/dev/null 2>&1; then
    jq -s \
      --arg env "$SMOKE_ENV" \
      --arg runtime "$SMOKE_RUNTIME" \
      --argjson parallel "$SMOKE_PARALLEL" \
      --arg status "$( [[ "$overall_rc" == 0 ]] && echo passed || echo failed )" \
      '{suite: "unified-runtime-smoke", env: $env, runtime: $runtime, parallel: ($parallel == 1), status: $status, results: .}' \
      "$SMOKE_WORK_DIR"/result-*.json >"$SMOKE_SUMMARY_JSON"
  else
    jq -n \
      --arg env "$SMOKE_ENV" \
      --arg runtime "$SMOKE_RUNTIME" \
      --argjson parallel "$SMOKE_PARALLEL" \
      --arg status "$( [[ "$overall_rc" == 0 ]] && echo passed || echo failed )" \
      '{suite: "unified-runtime-smoke", env: $env, runtime: $runtime, parallel: ($parallel == 1), status: $status, results: []}' \
      >"$SMOKE_SUMMARY_JSON"
  fi
fi

if [[ "$overall_rc" != 0 ]]; then
  smoke_die "one or more smoke phases failed (env=${SMOKE_ENV} runtime=${SMOKE_RUNTIME})"
fi

smoke_log "unified smoke completed (env=${SMOKE_ENV} runtime=${SMOKE_RUNTIME})"
