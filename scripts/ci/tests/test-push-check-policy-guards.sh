#!/usr/bin/env bash
# The fast push check (`preflight.sh --for-push`) runs three path-gated policy
# and manifest guards locally before push:
#   1. kind-suite-rows (Cargo.toml, crates/*, kind/test-selected.sh, kind_suite_rows.py)
#   2. workspace-hack (any Cargo.toml, .config/hakari.toml, check-workspace-hack.sh)
#   3. select-verification (crates/*, scripts/ci/select/*, test-select-verification.sh)
# Unrelated docs and scripts skip all three so pushes stay instant.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly ROOT
mkdir -p "$ROOT/.tmp"
work="$(mktemp -d "$ROOT/.tmp/push-check-policy-guards.XXXXXX")"
trap 'rm -rf "$work"' EXIT

fail() {
  printf '[test-push-check-policy-guards] ERROR: %s\n' "$*" >&2
  exit 1
}

repo="$work/repo"
mkdir -p "$repo/scripts/dev/kind" "$repo/scripts/ci/select" "$repo/scripts/ci/verify" \
  "$repo/scripts/ci/tests" "$repo/scripts/checks" "$repo/crates/demo/src" "$repo/docs" \
  "$work/bin"

install -m 755 "$ROOT/scripts/dev/preflight-push.sh" "$repo/scripts/dev/preflight-push.sh"
install -m 644 "$ROOT/scripts/dev/preflight-lock.sh" "$repo/scripts/dev/preflight-lock.sh"
install -m 644 "$ROOT/scripts/dev/cpu-slice.sh" "$repo/scripts/dev/cpu-slice.sh"
install -m 755 "$ROOT/scripts/checks/repo_checks.py" "$repo/scripts/checks/repo_checks.py"
cp -R "$ROOT/scripts/checks/repo_policy" "$repo/scripts/checks/"
rm -rf "$repo/scripts/checks/repo_policy/__pycache__"
export PREFLIGHT_LOCK_FILE="$work/preflight.lock"
export CODEWIRE_CPU_SLOT=fixture

printf 'import sys; sys.exit(0)\n' >"$repo/scripts/ci/verify/database-test-coverage.py"
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/dev/preflight-environment.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/ci/verify/check-shell-scripts.sh"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$CARGO_TARGET_DIR"\n' \
  >"$repo/scripts/ci/verify/resolve-cargo-target-dir.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/ci/select/select-verification.sh"
printf '#!/usr/bin/env bash\nexit 0\n' >"$repo/scripts/dev/other.sh"
cat >"$repo/scripts/ci/verify/check-workspace-hack.sh" <<'SH'
#!/usr/bin/env bash
printf 'workspace-hack\n' >>"${FIXTURE_WORK:?}/calls"
if [ -e "${FIXTURE_WORK}/fail-workspace-hack" ]; then
  echo 'crates/codewire-workspace-hack is stale' >&2
  exit 1
fi
exit 0
SH
cat >"$repo/scripts/ci/tests/test-select-verification.sh" <<'SH'
#!/usr/bin/env bash
printf 'select-verification\n' >>"${FIXTURE_WORK:?}/calls"
if [ -e "${FIXTURE_WORK}/fail-select-verification" ]; then
  echo 'select-verification fixture mismatch' >&2
  exit 1
fi
exit 0
SH
chmod 755 "$repo/scripts/dev/preflight-environment.sh" \
  "$repo/scripts/ci/verify/check-shell-scripts.sh" \
  "$repo/scripts/ci/verify/resolve-cargo-target-dir.sh" \
  "$repo/scripts/ci/select/select-verification.sh" \
  "$repo/scripts/dev/other.sh" \
  "$repo/scripts/ci/verify/check-workspace-hack.sh" \
  "$repo/scripts/ci/tests/test-select-verification.sh"
printf '# shellcheck shell=bash\nselect_local_rust_cache() { return 0; }\n' \
  >"$repo/scripts/ci/verify/local-rust-cache.sh"

cat >"$repo/scripts/dev/kind/test-selected.sh" <<'SH'
#!/usr/bin/env bash
map_token() {
  case "$token" in
    rust_pkg_demo) want demo ;;
    rust_pkg_* | transport_pkg_*) ;;
  esac
}
SH
chmod 755 "$repo/scripts/dev/kind/test-selected.sh"

cat >"$repo/Cargo.toml" <<'EOF'
[workspace]
members = ["crates/demo"]
EOF
cat >"$repo/crates/demo/Cargo.toml" <<'EOF'
[package]
name = "demo"
version = "0.0.0"
EOF
printf '// demo\n' >"$repo/crates/demo/src/lib.rs"
printf '# notes\n' >"$repo/docs/notes.md"

cat >"$work/bin/cargo" <<'SH'
#!/usr/bin/env bash
[ "${1:-}" = metadata ] && printf '{"packages":[]}\n'
exit 0
SH
chmod 755 "$work/bin/cargo"

push_check() {
  printf '%s\n' "$@" >"$work/changed"
  : >"$work/calls"
  (
    cd "$work" &&
    FIXTURE_WORK="$work" \
    CARGO_TARGET_DIR="$work/target" \
    PATH="$work/bin:$PATH" \
    "$repo/scripts/dev/preflight-push.sh" "$work/changed" HEAD "$work/ran"
  ) >"$work/out" 2>&1
}

# 1. Crate source change runs kind-suite-rows and select-verification, not workspace-hack.
push_check crates/demo/src/lib.rs || { cat "$work/out" >&2; fail 'crate source change failed'; }
grep -qx kind-suite-rows "$work/ran" || fail 'crates/* change did not run kind-suite-rows'
grep -qx select-verification "$work/ran" || fail 'crates/* change did not run select-verification'
if grep -qx workspace-hack "$work/ran"; then
  fail 'crate source-only change ran workspace-hack without a Cargo.toml edit'
fi

# 2. A new crate missing a Kind suite row fails kind-suite-rows fast.
mkdir -p "$repo/crates/unlisted/src"
printf '[package]\nname = "unlisted"\nversion = "0.0.0"\n' >"$repo/crates/unlisted/Cargo.toml"
printf '// unlisted\n' >"$repo/crates/unlisted/src/lib.rs"
if push_check crates/unlisted/Cargo.toml crates/unlisted/src/lib.rs; then
  fail 'a crate without a Kind suite row passed kind-suite-rows'
fi
grep -Fq 'push check kind-suite-rows FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'missing Kind suite row did not fail as kind-suite-rows'; }
grep -Fq 'crates/unlisted has no rust_pkg_ or transport_pkg_ row' "$work/out" ||
  { cat "$work/out" >&2; fail 'missing Kind suite row did not name crates/unlisted'; }
rm -rf "$repo/crates/unlisted"

# 3. Any Cargo.toml change runs workspace-hack and kind-suite-rows; stale hack fails.
push_check crates/demo/Cargo.toml || { cat "$work/out" >&2; fail 'Cargo.toml change failed'; }
grep -qx workspace-hack "$work/ran" || fail 'Cargo.toml change did not run workspace-hack'
grep -qx kind-suite-rows "$work/ran" || fail 'Cargo.toml change did not run kind-suite-rows'
grep -qx select-verification "$work/ran" || fail 'crates/*/Cargo.toml change did not run select-verification'

push_check Cargo.toml || { cat "$work/out" >&2; fail 'root Cargo.toml change failed'; }
grep -qx workspace-hack "$work/ran" || fail 'root Cargo.toml change did not run workspace-hack'
grep -qx kind-suite-rows "$work/ran" || fail 'root Cargo.toml change did not run kind-suite-rows'

touch "$work/fail-workspace-hack"
if push_check Cargo.toml; then
  fail 'stale workspace-hack passed push check'
fi
grep -Fq 'push check workspace-hack FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'stale workspace-hack did not fail as workspace-hack'; }
rm "$work/fail-workspace-hack"

# 4. Selector change runs select-verification and skips kind-suite-rows and workspace-hack.
push_check scripts/ci/select/select-verification.sh ||
  { cat "$work/out" >&2; fail 'selector change failed'; }
grep -qx select-verification "$work/ran" ||
  fail 'scripts/ci/select/* change did not run select-verification'
if grep -Eq '^(kind-suite-rows|workspace-hack)$' "$work/ran"; then
  fail 'selector-only change ran kind-suite-rows or workspace-hack'
fi

touch "$work/fail-select-verification"
if push_check scripts/ci/select/select-verification.sh; then
  fail 'failing select-verification passed push check'
fi
grep -Fq 'push check select-verification FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'failing selector test did not fail as select-verification'; }
rm "$work/fail-select-verification"

# 5. Unrelated docs and script changes skip all three guards.
for path in docs/notes.md scripts/dev/other.sh; do
  push_check "$path" || { cat "$work/out" >&2; fail "unrelated change ($path) failed"; }
  if grep -Eq '^(kind-suite-rows|workspace-hack|select-verification)$' "$work/ran"; then
    fail "unrelated change ($path) ran a crate/selector guard: $(cat "$work/ran")"
  fi
  if [ -s "$work/calls" ]; then
    fail "unrelated change ($path) invoked workspace-hack or select-verification"
  fi
done

printf '[test-push-check-policy-guards] kind-suite-rows, workspace-hack, and select-verification gate cleanly on changed paths and skip unrelated edits\n'
