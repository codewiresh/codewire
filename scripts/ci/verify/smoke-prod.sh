#!/usr/bin/env bash
# Thin backwards-compatible wrapper delegating to scripts/runtime/smoke.sh --env prod.
set -euo pipefail

case "$-" in
  *x*) printf '[prod-smoke] ERROR: shell tracing is enabled; rerun without set -x\n' >&2; exit 1 ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
exec "$ROOT/scripts/runtime/smoke.sh" --env prod "$@"
