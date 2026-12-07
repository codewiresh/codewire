#!/usr/bin/env bash
# The integration plugins' own tests (integrations/), which run against stubbed
# CLIs and mocked SDK clients. Selected with the CI-script tests when
# integrations/ changes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
"$ROOT/integrations/orca/tests/test-recipes.sh"
"$ROOT/integrations/herdr/tests/test-plugin.sh"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/integrations/harbor" \
  python3 -B -m unittest discover -s "$ROOT/integrations/harbor/tests" -v
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/integrations/inspect" \
  python3 -B -m unittest discover -s "$ROOT/integrations/inspect/tests" -v
python3 -I -B "$ROOT/integrations/langchain-codewire/tests/test_offline_ci.py" -v
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/integrations/cased" \
  python3 -B -m unittest discover -s "$ROOT/integrations/cased/tests" -v
node --test "$ROOT/integrations/vibekit/tests/"*.test.mjs
node --test "$ROOT/integrations/rivet/tests/"*.test.mjs
node "$ROOT/integrations/vercel-ai/scripts/lint.mjs"
node_ts_args=()
if ! node -e 'const x: number = 1; void x;' >/dev/null 2>&1; then
  node_ts_args+=(--experimental-strip-types)
fi
env -u CODEWIRE_LIVE_TESTS -u CODEWIRE_API_KEY -u CODEWIRE_JWT_TOKEN \
  node ${node_ts_args[@]+"${node_ts_args[@]}"} --test \
    "$ROOT/integrations/vercel-ai/tests/security.test.ts" \
    "$ROOT/integrations/vercel-ai/tests/session.test.ts" \
    "$ROOT/integrations/vercel-ai/tests/harness-contract.test.ts" \
    "$ROOT/integrations/vercel-ai/tests/live.test.ts"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/integrations/openhands" \
  python3 -B -m unittest discover -s "$ROOT/integrations/openhands/tests" -v
