#!/usr/bin/env bash
# The fast push check (`preflight.sh --for-push`) runs the static DB-lane
# coverage check whenever Rust crate sources, crate manifests, or the
# integration verification / coverage scripts change, catching unwired or
# double-wired database tests in seconds without compiling or starting Postgres.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/push-check-database-lanes.XXXXXX")"
trap 'rm -rf "$work"' EXIT

fail() {
  printf '[test-push-check-database-lanes] ERROR: %s\n' "$*" >&2
  exit 1
}

repo="$work/repo"
git init -q -b main "$repo"
git -C "$repo" config user.name 'Preflight Fixture'
git -C "$repo" config user.email preflight-fixture@codewire.invalid

mkdir -p "$repo/scripts/dev" "$repo/scripts/ci/select" "$repo/scripts/ci/verify" "$repo/scripts/ci/tests" \
  "$repo/scripts/checks" "$repo/crates/demo/src/api/admin" "$repo/docs" "$work/bin"

for path in scripts/dev/preflight.sh scripts/dev/preflight-push.sh \
    scripts/ci/verify/database-test-coverage.py; do
  install -m 755 "$ROOT/$path" "$repo/$path"
done
install -m 644 "$ROOT/scripts/dev/preflight-lock.sh" "$repo/scripts/dev/preflight-lock.sh"
install -m 644 "$ROOT/scripts/dev/cpu-slice.sh" "$repo/scripts/dev/cpu-slice.sh"
export PREFLIGHT_LOCK_FILE="$work/preflight.lock"
export CODEWIRE_CPU_SLOT=fixture

printf 'import sys; sys.exit(0)\n' >"$repo/scripts/checks/repo_checks.py"
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/dev/preflight-environment.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/ci/verify/check-shell-scripts.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/ci/verify/check-workspace-hack.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/ci/tests/test-select-verification.sh"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$CARGO_TARGET_DIR"\n' \
  >"$repo/scripts/ci/verify/resolve-cargo-target-dir.sh"
printf '#!/usr/bin/env bash\nprintf "selection=|valid:v3|policy|complete|\\nclassification=changed\\nrequired_local_mode=default\\n"\n' \
  >"$repo/scripts/ci/select/select-verification.sh"
chmod 755 "$repo/scripts/dev/preflight-environment.sh" \
  "$repo/scripts/ci/verify/check-shell-scripts.sh" \
  "$repo/scripts/ci/verify/check-workspace-hack.sh" \
  "$repo/scripts/ci/tests/test-select-verification.sh" \
  "$repo/scripts/ci/verify/resolve-cargo-target-dir.sh" \
  "$repo/scripts/ci/select/select-verification.sh"
printf '# shellcheck shell=bash\nselect_local_rust_cache() { return 0; }\n' \
  >"$repo/scripts/ci/verify/local-rust-cache.sh"

cat >"$repo/Cargo.toml" <<'EOF'
[workspace]
members = ["crates/demo"]
EOF
cat >"$repo/crates/demo/Cargo.toml" <<'EOF'
[package]
name = "codewire-demo"
version = "0.0.0"
EOF
printf 'mod api;\n' >"$repo/crates/demo/src/lib.rs"
printf 'pub mod admin;\n' >"$repo/crates/demo/src/api.rs"
printf 'mod startup_database_tests;\n' >"$repo/crates/demo/src/api/admin.rs"
cat >"$repo/crates/demo/src/api/admin/startup_database_tests.rs" <<'EOF'
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_startup_ok() {}
EOF
cat >"$repo/scripts/ci/verify/run-integration-verification.sh" <<'EOF'
#!/usr/bin/env bash
readonly DATABASE_LANES=(
  orchestration-admin
)
database_lane_orchestration_admin() {
  counted_suite "admin startup summary matrix" admin-startup-summary \
    TEST_DATABASE_URL="$DATABASE_URL_RUST" -- \
    cargo test --locked -p codewire-demo --lib \
      'api::admin::startup_database_tests::' \
      -- --ignored --nocapture --test-threads=1
}
EOF
chmod 755 "$repo/scripts/ci/verify/run-integration-verification.sh"
printf '# notes\n' >"$repo/docs/notes.md"
printf '.tmp/\n' >"$repo/.gitignore"

git -C "$repo" add .
git -C "$repo" commit -q -m 'fixture base'

cat >"$work/bin/cargo" <<'SH'
#!/usr/bin/env bash
[ "${1:-}" = metadata ] && printf '{"packages":[]}\n'
exit 0
SH
chmod 755 "$work/bin/cargo"

run_for_push() {
  printf '%s\n' "$@" >"$work/changed"
  (
    cd "$repo" &&
    CARGO_TARGET_DIR="$work/target" \
    PATH="$work/bin:$PATH" \
    PREFLIGHT_CHANGED_FILES="$work/changed" \
    "$repo/scripts/dev/preflight.sh" --for-push
  ) >"$work/out" 2>&1
}

# 1. Wired database test passes preflight --for-push and runs database-test-coverage.
run_for_push crates/demo/src/api/admin/startup_database_tests.rs || {
  cat "$work/out" >&2
  fail 'a wired database test failed preflight --for-push'
}
grep -Fq '[push-check] database-test-coverage: passed' "$work/out" || {
  cat "$work/out" >&2
  fail 'database-test-coverage did not run for a changed Rust test file'
}

# 2. Unwired database test (e.g. new nested_kvm_database_tests.rs) fails fast.
printf 'mod startup_database_tests;\nmod nested_kvm_database_tests;\n' \
  >"$repo/crates/demo/src/api/admin.rs"
cat >"$repo/crates/demo/src/api/admin/nested_kvm_database_tests.rs" <<'EOF'
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_nested_kvm_opt_in() {}
EOF
if run_for_push crates/demo/src/api/admin.rs crates/demo/src/api/admin/nested_kvm_database_tests.rs; then
  cat "$work/out" >&2
  fail 'an unwired database test passed preflight --for-push'
fi
grep -Fq 'push check database-test-coverage FAILED' "$work/out" || {
  cat "$work/out" >&2
  fail 'the failure did not report the database-test-coverage step'
}
grep -Fq 'codewire-demo database test api::admin::nested_kvm_database_tests::db_nested_kvm_opt_in' "$work/out" || {
  cat "$work/out" >&2
  fail 'the failure did not name the unwired database test'
}
grep -Fq 'runs in no database lane' "$work/out" || {
  cat "$work/out" >&2
  fail 'the failure did not report runs in no database lane'
}

# 3. Wiring the new suite into run-integration-verification.sh makes preflight pass again.
cat >"$repo/scripts/ci/verify/run-integration-verification.sh" <<'EOF'
#!/usr/bin/env bash
readonly DATABASE_LANES=(
  orchestration-admin
)
database_lane_orchestration_admin() {
  counted_suite "admin startup summary matrix" admin-startup-summary \
    TEST_DATABASE_URL="$DATABASE_URL_RUST" -- \
    cargo test --locked -p codewire-demo --lib \
      'api::admin::startup_database_tests::' \
      -- --ignored --nocapture --test-threads=1

  counted_suite "admin nested KVM matrix" admin-nested-kvm \
    TEST_DATABASE_URL="$DATABASE_URL_RUST" -- \
    cargo test --locked -p codewire-demo --lib \
      'api::admin::nested_kvm_database_tests::' \
      -- --ignored --nocapture --test-threads=1
}
EOF
run_for_push crates/demo/src/api/admin/nested_kvm_database_tests.rs \
  scripts/ci/verify/run-integration-verification.sh || {
  cat "$work/out" >&2
  fail 'wiring the database test into a lane did not satisfy preflight --for-push'
}
grep -Fq 'each of 2 database tests matches exactly one of 2 database suites' "$work/out" || {
  cat "$work/out" >&2
  fail 'static coverage summary did not report 2 tests across 2 suites'
}

# 4. Non-Rust, non-verification changes skip database-test-coverage.
run_for_push docs/notes.md || {
  cat "$work/out" >&2
  fail 'a docs-only change failed preflight --for-push'
}
if grep -Fq 'database-test-coverage' "$work/out"; then
  cat "$work/out" >&2
  fail 'a docs-only change ran database-test-coverage'
fi

printf '[test-push-check-database-lanes] preflight --for-push catches unwired database tests without Postgres, passes once wired, and skips non-Rust changes\n'
