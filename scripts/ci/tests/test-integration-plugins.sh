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
