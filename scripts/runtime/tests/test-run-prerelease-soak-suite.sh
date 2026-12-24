#!/usr/bin/env bash
# Hermetic tests for scripts/runtime/dev/run-prerelease-soak-suite.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
RUNNER="$ROOT/scripts/runtime/dev/run-prerelease-soak-suite.sh"

mkdir -p "$ROOT/.tmp"
TMPDIR_TEST="$(mktemp -d "$ROOT/.tmp/test-prerelease-soak.XXXXXX")"
trap 'rm -rf "$TMPDIR_TEST"' EXIT

pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# Build a fake repo root with stubbed child scripts so we test orchestration cleanly.
FAKE_ROOT="$TMPDIR_TEST/repo"
mkdir -p "$FAKE_ROOT/scripts/runtime/dev"
cp "$RUNNER" "$FAKE_ROOT/scripts/runtime/dev/run-prerelease-soak-suite.sh"
chmod +x "$FAKE_ROOT/scripts/runtime/dev/run-prerelease-soak-suite.sh"

for child in smoke-dev-combinatorial-matrix.sh smoke-dev-exec-soak.sh smoke-dev-rollout-under-load.sh; do
  cat >"$FAKE_ROOT/scripts/runtime/dev/$child" <<EOF
#!/usr/bin/env bash
printf '%s %s\n' "$child" "\$*" >>"\${FAKE_INVOCATIONS:?}"
EOF
  chmod +x "$FAKE_ROOT/scripts/runtime/dev/$child"
done

# Test 1: Default runs combinatorial + exec-soak (200 iterations), NOT rollout-under-load.
inv1="$TMPDIR_TEST/inv1.log"
FAKE_INVOCATIONS="$inv1" bash "$FAKE_ROOT/scripts/runtime/dev/run-prerelease-soak-suite.sh" \
  --profile "id:prof-1" --summary-dir "$TMPDIR_TEST/s1"
grep -q "^smoke-dev-combinatorial-matrix.sh .*--profile id:prof-1" "$inv1" || fail "t1 missing combinatorial"
grep -q "^smoke-dev-exec-soak.sh .*--iterations 200" "$inv1" || fail "t1 missing exec-soak 200"
! grep -q "^smoke-dev-rollout-under-load.sh" "$inv1" || fail "t1 ran rollout-under-load without opt-in!"
pass "default runs combinatorial and 200-iter exec-soak without rollout-under-load"

# Test 2: --include-rollout-under-load opts in and passes --allow-rollout-restart.
inv2="$TMPDIR_TEST/inv2.log"
FAKE_INVOCATIONS="$inv2" bash "$FAKE_ROOT/scripts/runtime/dev/run-prerelease-soak-suite.sh" \
  --include-rollout-under-load --summary-dir "$TMPDIR_TEST/s2"
grep -q "^smoke-dev-rollout-under-load.sh .*--allow-rollout-restart" "$inv2" || fail "t2 missing rollout-under-load"
pass "--include-rollout-under-load opts in with --allow-rollout-restart"

# Test 3: --only exec-soak runs only exec-soak.
inv3="$TMPDIR_TEST/inv3.log"
FAKE_INVOCATIONS="$inv3" bash "$FAKE_ROOT/scripts/runtime/dev/run-prerelease-soak-suite.sh" --only exec-soak
grep -q "^smoke-dev-exec-soak.sh" "$inv3" || fail "t3 missing exec-soak"
! grep -q "^smoke-dev-combinatorial-matrix.sh" "$inv3" || fail "t3 should not run combinatorial"
! grep -q "^smoke-dev-rollout-under-load.sh" "$inv3" || fail "t3 should not run rollout-under-load"
pass "--only exec-soak selects only exec-soak"

echo "ALL PRERELEASE SOAK RUNNER TESTS PASSED"
