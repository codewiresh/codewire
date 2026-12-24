#!/usr/bin/env bash
# Pre-release / soak suite runner for Dev/Staging verification.
#
# Runs the permanent regression-class smoke/soak suites without slowing down
# every PR CI run:
#   1. combinatorial  : --profile x --snapshot at exact and +1GB disk sizes
#                       (first cw exec, TLS curl https://api.github.com,
#                       create latency budget)
#   2. exec-soak      : 200 sequential cw exec calls against one sandbox
#   3. rollout-under-load (OPT-IN via --include-rollout-under-load):
#                       continuous sandbox creates across a rolling restart
#                       of codewire-orchestration with zero 'error' states
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"

CODEWIRE_SERVER_URL="${CODEWIRE_SERVER_URL:-https://codewire-dev.sh}"
CW_BIN="${CW_BIN:-cw}"
KUBECTL_BIN="${KUBECTL_BIN:-kubectl}"
KUBE_CONTEXT="${KUBE_CONTEXT:-codewire-dev}"
CODEWIRE_SERVER_NAMESPACE="${CODEWIRE_SERVER_NAMESPACE:-dev}"
SOAK_PROFILE="${SOAK_PROFILE:-}"
SOAK_ITERATIONS="${SOAK_ITERATIONS:-200}"
SOAK_SUMMARY_DIR="${SOAK_SUMMARY_DIR:-}"

RUN_COMBINATORIAL=1
RUN_EXEC_SOAK=1
RUN_ROLLOUT_UNDER_LOAD=0
ONLY_SEEN=0

usage() {
  cat <<'USAGE'
Usage:
  scripts/runtime/dev/with-dev-smoke-auth.sh -- \
    scripts/runtime/dev/run-prerelease-soak-suite.sh [options]

Runs the permanent pre-release smoke/soak suites against Dev/Staging:
  - combinatorial        (--profile x --snapshot at exact and +1GB disk)
  - exec-soak            (200 sequential cw exec calls on one sandbox)
  - rollout-under-load   (opt-in: continuous creates across orchestration restart)

Options:
  --server URL                  Dev/staging server URL (default: https://codewire-dev.sh)
  --cw-bin PATH                 cw binary to invoke (default: cw)
  --kubectl-bin PATH            kubectl binary for rollout-under-load (default: kubectl)
  --kube-context CTX            Dev/staging kube context (default: codewire-dev)
  --namespace NS                Dev/staging server namespace (default: dev)
  --profile REF                 Existing platform profile for combinatorial matrix
  --iterations N                Iterations for exec-soak (default: 200)
  --summary-dir DIR             Directory for per-suite JSON summaries
  --skip-combinatorial          Skip the combinatorial feature-matrix suite
  --skip-exec-soak              Skip the 200-iteration sequential exec soak
  --include-rollout-under-load  Opt in to restarting codewire-orchestration under load
  --only SUITE                  Run only named suite (repeatable: combinatorial,
                                exec-soak, rollout-under-load)
  -h, --help                    Show this help
USAGE
}

log() { printf '[prerelease-soak] %s\n' "$*" >&2; }
die() { printf '[prerelease-soak] ERROR: %s\n' "$*" >&2; exit 1; }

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
    --profile)
      [[ "$#" -ge 2 ]] || die "--profile requires a value"
      SOAK_PROFILE="$2"
      shift 2
      ;;
    --iterations)
      [[ "$#" -ge 2 ]] || die "--iterations requires a value"
      SOAK_ITERATIONS="$2"
      shift 2
      ;;
    --summary-dir)
      [[ "$#" -ge 2 ]] || die "--summary-dir requires a value"
      SOAK_SUMMARY_DIR="$2"
      shift 2
      ;;
    --skip-combinatorial)
      RUN_COMBINATORIAL=0
      shift
      ;;
    --skip-exec-soak)
      RUN_EXEC_SOAK=0
      shift
      ;;
    --include-rollout-under-load)
      RUN_ROLLOUT_UNDER_LOAD=1
      shift
      ;;
    --only)
      [[ "$#" -ge 2 ]] || die "--only requires a value"
      if [[ "$ONLY_SEEN" == "0" ]]; then
        RUN_COMBINATORIAL=0
        RUN_EXEC_SOAK=0
        RUN_ROLLOUT_UNDER_LOAD=0
        ONLY_SEEN=1
      fi
      case "$2" in
        combinatorial) RUN_COMBINATORIAL=1 ;;
        exec-soak) RUN_EXEC_SOAK=1 ;;
        rollout-under-load) RUN_ROLLOUT_UNDER_LOAD=1 ;;
        *) die "unknown --only suite '$2' (expected combinatorial, exec-soak, or rollout-under-load)" ;;
      esac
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

if [[ -n "$SOAK_SUMMARY_DIR" ]]; then
  mkdir -p "$SOAK_SUMMARY_DIR"
fi

if [[ "$RUN_COMBINATORIAL" == "0" && "$RUN_EXEC_SOAK" == "0" && "$RUN_ROLLOUT_UNDER_LOAD" == "0" ]]; then
  die "no suites selected to run"
fi

if [[ "$RUN_COMBINATORIAL" == "1" ]]; then
  log "running suite: combinatorial (--profile x --snapshot at exact and +1GB disk)"
  combo_args=(
    --server "$CODEWIRE_SERVER_URL"
    --cw-bin "$CW_BIN"
  )
  [[ -z "$SOAK_PROFILE" ]] || combo_args+=(--profile "$SOAK_PROFILE")
  [[ -z "$SOAK_SUMMARY_DIR" ]] || combo_args+=(--summary-json "$SOAK_SUMMARY_DIR/combinatorial-matrix.json")
  "$ROOT/scripts/runtime/dev/smoke-dev-combinatorial-matrix.sh" "${combo_args[@]}"
fi

if [[ "$RUN_EXEC_SOAK" == "1" ]]; then
  log "running suite: exec-soak (${SOAK_ITERATIONS} sequential cw exec calls)"
  soak_args=(
    --server "$CODEWIRE_SERVER_URL"
    --cw-bin "$CW_BIN"
    --iterations "$SOAK_ITERATIONS"
  )
  [[ -z "$SOAK_SUMMARY_DIR" ]] || soak_args+=(--summary-json "$SOAK_SUMMARY_DIR/exec-soak.json")
  "$ROOT/scripts/runtime/dev/smoke-dev-exec-soak.sh" "${soak_args[@]}"
fi

if [[ "$RUN_ROLLOUT_UNDER_LOAD" == "1" ]]; then
  log "running suite: rollout-under-load (opt-in rolling restart of codewire-orchestration)"
  rollout_args=(
    --allow-rollout-restart
    --server "$CODEWIRE_SERVER_URL"
    --cw-bin "$CW_BIN"
    --kubectl-bin "$KUBECTL_BIN"
    --kube-context "$KUBE_CONTEXT"
    --namespace "$CODEWIRE_SERVER_NAMESPACE"
  )
  [[ -z "$SOAK_SUMMARY_DIR" ]] || rollout_args+=(--summary-json "$SOAK_SUMMARY_DIR/rollout-under-load.json")
  "$ROOT/scripts/runtime/dev/smoke-dev-rollout-under-load.sh" "${rollout_args[@]}"
fi

log "PASS: all selected pre-release soak suites succeeded"
