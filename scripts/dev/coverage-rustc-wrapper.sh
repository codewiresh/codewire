#!/usr/bin/env bash
# Workspace-only RUSTC_WRAPPER for LLVM source-based coverage.
#
# Appends `-C instrument-coverage` ONLY to workspace crates (or the subset
# listed in CODEWIRE_COVERAGE_CRATES) and invokes rustc directly so instrumented
# objects never pollute the shared sccache. Third-party dependencies, unchanged
# workspace crates, build scripts, proc-macro compiler plugins, and rustc probe
# invocations delegate to CODEWIRE_COVERAGE_INNER_RUSTC_WRAPPER (such as
# local-rust-cache-rustc.sh or sccache) without coverage flags, preserving
# sccache hit rates across worktrees and CI runners.
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: coverage-rustc-wrapper.sh <rustc> [args...]" >&2
  exit 2
fi

RUSTC="$1"
shift

REPO_ROOT="${CODEWIRE_COVERAGE_REPO_ROOT:-}"
if [[ -z "$REPO_ROOT" ]]; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
fi
REPO_ROOT="${REPO_ROOT%/}"

CRATES_FILTER="${CODEWIRE_COVERAGE_CRATES:-}"

crate_in_filter() {
  local name="$1"
  [[ -z "$CRATES_FILTER" ]] && return 0
  case ",${CRATES_FILTER}," in
    *",${name},"*) return 0 ;;
    *) return 1 ;;
  esac
}

IS_WORKSPACE_TARGET=0
IS_PROCMACRO=0
IS_TEST=0
IS_BUILD_SCRIPT=0
ALREADY_INSTRUMENTED=0
CRATE_DIR=""
PREV_ARG=""

for arg in "$@"; do
  if [[ "$PREV_ARG" == "-C" && "$arg" == instrument-coverage* ]]; then
    ALREADY_INSTRUMENTED=1
  fi
  case "$arg" in
    -Cinstrument-coverage*)
      ALREADY_INSTRUMENTED=1
      ;;
    --test)
      IS_TEST=1
      ;;
    proc-macro)
      if [[ "$PREV_ARG" == "--crate-type" ]]; then
        IS_PROCMACRO=1
      fi
      ;;
    --crate-type=proc-macro)
      IS_PROCMACRO=1
      ;;
    "${REPO_ROOT}/crates/"*.rs)
      rel="${arg#"${REPO_ROOT}/crates/"}"
      CRATE_DIR="${rel%%/*}"
      if [[ "$CRATE_DIR" != "codewire-workspace-hack" ]]; then
        IS_WORKSPACE_TARGET=1
      fi
      if [[ "$arg" == */build.rs ]]; then
        IS_BUILD_SCRIPT=1
      fi
      ;;
    crates/*.rs)
      rel="${arg#crates/}"
      CRATE_DIR="${rel%%/*}"
      if [[ "$CRATE_DIR" != "codewire-workspace-hack" ]]; then
        IS_WORKSPACE_TARGET=1
      fi
      if [[ "$arg" == */build.rs ]]; then
        IS_BUILD_SCRIPT=1
      fi
      ;;
  esac
  PREV_ARG="$arg"
done

if [[ "$IS_WORKSPACE_TARGET" == "1" \
   && "$IS_BUILD_SCRIPT" == "0" \
   && ( "$IS_PROCMACRO" == "0" || "$IS_TEST" == "1" ) ]] \
   && crate_in_filter "$CRATE_DIR"; then
  if [[ "$ALREADY_INSTRUMENTED" == "1" ]]; then
    exec "$RUSTC" "$@"
  fi
  exec "$RUSTC" "$@" -C instrument-coverage
fi

INNER="${CODEWIRE_COVERAGE_INNER_RUSTC_WRAPPER:-}"
if [[ -n "$INNER" && -x "$INNER" ]]; then
  # Clear CARGO_TARGET_DIR when delegating directly to sccache so cache keys
  # remain portable across worktrees (matching local-rust-cache-rustc.sh).
  base="$(basename -- "$INNER")"
  if [[ "$base" == "sccache" ]]; then
    unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR
  fi
  exec "$INNER" "$RUSTC" "$@"
fi

exec "$RUSTC" "$@"
