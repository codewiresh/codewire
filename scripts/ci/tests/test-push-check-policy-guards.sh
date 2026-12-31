#!/usr/bin/env bash
# The fast push check (`preflight.sh --for-push`) runs three path-gated policy
# and manifest guards locally before push:
#   1. kind-suite-rows (Cargo.toml, crates/*, kind/test-selected.sh, kind_suite_rows.py)
#   2. workspace-hack (any Cargo.toml, .config/hakari.toml, check-workspace-hack.sh)
#   3. select-verification (crates/*/Cargo.toml, scripts/ci/select/*, test-select-verification.sh)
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
cat >"$repo/scripts/ci/verify/check-darwin-cross.sh" <<'SH'
#!/usr/bin/env bash
printf 'darwin-cross %s\n' "$*" >>"${FIXTURE_WORK:?}/calls"
if [ -e "${FIXTURE_WORK}/fail-darwin-cross" ]; then
  echo '[darwin-cross] ERROR: macOS clippy failed' >&2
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
  "$repo/scripts/ci/tests/test-select-verification.sh" \
  "$repo/scripts/ci/verify/check-darwin-cross.sh"
printf '# shellcheck shell=bash\nselect_local_rust_cache() { return 0; }\n' \
  >"$repo/scripts/ci/verify/local-rust-cache.sh"

cat >"$repo/scripts/dev/kind/test-selected.sh" <<'SH'
#!/usr/bin/env bash
map_token() {
  case "$token" in
    rust_pkg_demo) want demo ;;
    rust_pkg_codewire_metal_worker) want codewire-metal-worker ;;
    rust_pkg_codewire_local_vmm) want codewire-local-vmm ;;
    rust_pkg_codewire_server_core) want codewire-server-core ;;
    rust_pkg_codewire_cli) want codewire-cli ;;
    rust_pkg_codewire_cli_bin) want codewire-cli-bin ;;
    rust_pkg_* | transport_pkg_*) ;;
  esac
}
SH
chmod 755 "$repo/scripts/dev/kind/test-selected.sh"

mkdir -p "$repo/crates/codewire-metal-worker/src" "$repo/crates/codewire-local-vmm/src"
cat >"$repo/Cargo.toml" <<'EOF'
[workspace]
members = ["crates/demo", "crates/codewire-metal-worker", "crates/codewire-local-vmm"]
EOF
cat >"$repo/crates/demo/Cargo.toml" <<'EOF'
[package]
name = "demo"
version = "0.0.0"
EOF
printf '// demo\n' >"$repo/crates/demo/src/lib.rs"
cat >"$repo/crates/codewire-metal-worker/Cargo.toml" <<'EOF'
[package]
name = "codewire-metal-worker"
version = "0.0.0"
EOF
printf '// metal-worker\n' >"$repo/crates/codewire-metal-worker/src/lib.rs"
cat >"$repo/crates/codewire-local-vmm/Cargo.toml" <<'EOF'
[package]
name = "codewire-local-vmm"
version = "0.0.0"
EOF
printf '// local-vmm\n' >"$repo/crates/codewire-local-vmm/src/lib.rs"
printf '# notes\n' >"$repo/docs/notes.md"

cat >"$work/bin/cargo" <<'SH'
#!/usr/bin/env bash
printf 'cargo %s\n' "$*" >>"${FIXTURE_WORK:?}/cargo-calls"
if [ "${1:-}" = metadata ]; then
  if [ -n "${FAKE_CARGO_METADATA_FILE:-}" ] && [ -f "$FAKE_CARGO_METADATA_FILE" ]; then
    cat "$FAKE_CARGO_METADATA_FILE"
  else
    printf '{"packages":[]}\n'
  fi
  exit 0
fi
if [ -e "${FIXTURE_WORK}/fail-metal-worker-all-features" ] \
  && [[ " $* " == *" -p codewire-metal-worker "* ]] \
  && [[ " $* " == *" --all-features "* ]]; then
  echo 'error[E0308]: mismatched types under --all-features' >&2
  exit 1
fi
if [ -e "${FIXTURE_WORK}/fail-musl-guest" ] \
  && [[ " $* " == *" --target x86_64-unknown-linux-musl "* ]]; then
  echo 'error[E0432]: unresolved import on musl target' >&2
  exit 1
fi
if [ -e "${FIXTURE_WORK}/fail-credential-registry" ] \
  && [[ " $* " == *" each_forms_hosts_are_pinned_and_match_its_registry_row "* ]]; then
  echo 'test network::tests::each_forms_hosts_are_pinned_and_match_its_registry_row ... FAILED' >&2
  exit 1
fi
if [ -e "${FIXTURE_WORK}/fail-downstream-tests" ] \
  && [[ " $* " == *" check --locked --tests "* ]]; then
  echo 'error[E0063]: missing field in downstream test fixture' >&2
  exit 1
fi
exit 0
SH
chmod 755 "$work/bin/cargo"

push_check() {
  printf '%s\n' "$@" >"$work/changed"
  : >"$work/calls"
  : >"$work/cargo-calls"
  (
    cd "$work" &&
    FIXTURE_WORK="$work" \
    CARGO_TARGET_DIR="$work/target" \
    PATH="$work/bin:$PATH" \
    "$repo/scripts/dev/preflight-push.sh" "$work/changed" "${PUSH_CHECK_BASE:-HEAD}" "$work/ran"
  ) >"$work/out" 2>&1
}

# 1. Crate source change runs kind-suite-rows, not select-verification or workspace-hack.
push_check crates/demo/src/lib.rs || { cat "$work/out" >&2; fail 'crate source change failed'; }
grep -qx kind-suite-rows "$work/ran" || fail 'crates/* change did not run kind-suite-rows'
if grep -qx select-verification "$work/ran"; then
  fail 'crate source-only change ran select-verification without a manifest or selector edit'
fi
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

# 6. Metal-worker and local-vmm changes schedule --all-features clippy on codewire-metal-worker.
push_check crates/demo/src/lib.rs || { cat "$work/out" >&2; fail 'demo change failed'; }
if grep -Fq 'rust-clippy-metal-worker-all-features' "$work/out"; then
  fail 'unrelated crate change scheduled rust-clippy-metal-worker-all-features'
fi

for path in crates/codewire-metal-worker/src/lib.rs crates/codewire-local-vmm/src/lib.rs; do
  push_check "$path" || { cat "$work/out" >&2; fail "$path fast push failed"; }
  grep -Fq 'rust-clippy-metal-worker-all-features' "$work/out" ||
    { cat "$work/out" >&2; fail "$path did not list rust-clippy-metal-worker-all-features"; }
  if [ "$path" = crates/codewire-local-vmm/src/lib.rs ]; then
    grep -Fq 'darwin-cross-transport' "$work/out" ||
      { cat "$work/out" >&2; fail "$path did not list darwin-cross-transport"; }
  fi

  PREFLIGHT_PUSH_COMPILES=1 push_check "$path" ||
    { cat "$work/out" >&2; fail "$path compiled push failed"; }
  grep -qx rust-clippy-metal-worker-all-features "$work/ran" ||
    fail "$path did not run rust-clippy-metal-worker-all-features"
  grep -Fq 'cargo clippy --locked -p codewire-metal-worker --all-targets --all-features -- -D warnings' "$work/cargo-calls" ||
    { cat "$work/cargo-calls" >&2; fail "$path did not invoke metal-worker --all-features clippy"; }
  if [ "$path" = crates/codewire-local-vmm/src/lib.rs ] && [ "$(uname -s)" = Linux ]; then
    grep -qx darwin-cross-transport "$work/ran" ||
      fail "$path did not run darwin-cross-transport"
    grep -Fxq 'darwin-cross ' "$work/calls" ||
      { cat "$work/calls" >&2; fail "$path did not invoke check-darwin-cross.sh without --cli"; }
  fi
done

touch "$work/fail-metal-worker-all-features"
if PREFLIGHT_PUSH_COMPILES=1 push_check crates/codewire-metal-worker/src/lib.rs; then
  fail 'failing metal-worker --all-features clippy passed push check'
fi
grep -Fq 'push check rust-clippy-metal-worker-all-features FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'failing metal-worker clippy did not fail as rust-clippy-metal-worker-all-features'; }
rm "$work/fail-metal-worker-all-features"

# 7. Public-mirror content check scans merge-base..HEAD when check-mirror-content.sh is present.
mkdir -p "$repo/scripts/ci/release"
install -m 755 "$ROOT/scripts/ci/release/check-mirror-content.sh" \
  "$repo/scripts/ci/release/check-mirror-content.sh"
install -m 644 "$ROOT/scripts/ci/release/public-content-patterns.txt" \
  "$repo/scripts/ci/release/public-content-patterns.txt"

git_fixture() {
  git -C "$repo" -c user.name=fixture -c user.email=fixture@example.invalid \
    -c commit.gpgsign=false "$@"
}
git_fixture init -q
git_fixture add -A
git_fixture commit -q -m 'base commit'
base_sha="$(git -C "$repo" rev-parse HEAD)"

printf '# clean change\n' >>"$repo/docs/notes.md"
git_fixture add docs/notes.md
git_fixture commit -q -m 'clean change'
CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" push_check docs/notes.md ||
  { cat "$work/out" >&2; fail 'clean commit failed mirror-content check'; }
grep -qx mirror-content "$work/ran" || fail 'clean commit did not run mirror-content'

# Match a tracked public-content pattern without embedding the literal in this test.
printf '%s%s\n' 'Reviewed-o' 'n: https://example.invalid/pr/1' >>"$repo/docs/notes.md"
git_fixture add docs/notes.md
git_fixture commit -q -m 'add blocked tracked literal'
if CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" push_check docs/notes.md; then
  fail 'commit with blocked tracked literal passed mirror-content check'
fi
grep -Fq 'push check mirror-content FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'blocked tracked literal did not fail as mirror-content'; }

git_fixture reset -q --hard "$base_sha"
printf 'synthetic-private-registry.internal/image\n' >>"$repo/docs/notes.md"
git_fixture add docs/notes.md
git_fixture commit -q -m 'add private registry literal'
if MIRROR_PRIVATE_CONTENT_PATTERNS='synthetic-private-registry\.internal' \
  PUSH_CHECK_BASE="$base_sha" push_check docs/notes.md; then
  fail 'commit matching MIRROR_PRIVATE_CONTENT_PATTERNS passed mirror-content check'
fi
grep -Fq 'push check mirror-content FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'private pattern match did not fail as mirror-content'; }

# 8. Mergeability check against origin/main fails fast on stale-base conflicts
#    and passes on clean non-fast-forward merges.
git_fixture reset -q --hard "$base_sha"
git_fixture checkout -q -b origin-main-head "$base_sha"
printf 'main-side line\n' >"$repo/docs/notes.md"
git_fixture add docs/notes.md
git_fixture commit -q -m 'advance origin/main'
origin_main_sha="$(git -C "$repo" rev-parse HEAD)"
git -C "$repo" update-ref refs/remotes/origin/main "$origin_main_sha"

git_fixture checkout -q -b clean-branch "$base_sha"
printf '# disjoint file\n' >"$repo/docs/other.md"
git_fixture add docs/other.md
git_fixture commit -q -m 'disjoint branch change'
CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" push_check docs/other.md ||
  { cat "$work/out" >&2; fail 'clean non-fast-forward branch failed merge-clean check'; }
grep -qx merge-clean "$work/ran" || fail 'clean branch with origin/main did not run merge-clean'

git_fixture checkout -q -b conflict-branch "$base_sha"
printf 'branch-side conflicting line\n' >"$repo/docs/notes.md"
git_fixture add docs/notes.md
git_fixture commit -q -m 'conflicting branch change'
if CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" push_check docs/notes.md; then
  fail 'branch conflicting with origin/main passed merge-clean check'
fi
grep -Fq 'push check merge-clean FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'conflicting branch did not fail as merge-clean'; }
grep -Fq 'CONFLICT ' "$work/out" ||
  { cat "$work/out" >&2; fail 'conflicting branch did not report CONFLICT details'; }

# 9. Migration count guard catches stale first.len() / 1..=N in migrate.rs
#    when crates/codewire-server-core/migrations/*.sql changes.
mkdir -p "$repo/crates/codewire-server-core/migrations" \
  "$repo/crates/codewire-server-core/src" \
  "$repo/crates/codewire-server-core/tests"
cat >"$repo/crates/codewire-server-core/Cargo.toml" <<'EOF'
[package]
name = "codewire-server-core"
version = "0.0.0"
EOF
printf 'CREATE TABLE organizations (id TEXT PRIMARY KEY);\n' \
  >"$repo/crates/codewire-server-core/migrations/0001_init.sql"
printf 'SELECT 1;\n' \
  >"$repo/crates/codewire-server-core/migrations/0002_extra.sql"
h1="$(sha384sum "$repo/crates/codewire-server-core/migrations/0001_init.sql" | awk '{print $1}')"
h2="$(sha384sum "$repo/crates/codewire-server-core/migrations/0002_extra.sql" | awk '{print $1}')"
cat >"$repo/crates/codewire-server-core/tests/org_deletion_lifecycle.rs" <<'EOF'
assert_eq!(referencing_tables(&pool, "organizations").await, vec![]);
assert_eq!(referencing_tables(&pool, "environment_presets").await, vec![]);
assert_eq!(referencing_tables(&pool, "environments").await, vec![]);
EOF
cat >"$repo/crates/codewire-server-core/src/migrate.rs" <<EOF
const APPLIED_INIT_CHECKSUM: &str = "$h1";
const APPLIED_EXTRA_CHECKSUM: &str = "$h2";
let pinned = [(1, APPLIED_INIT_CHECKSUM), (2, APPLIED_EXTRA_CHECKSUM)];
let _ = first.len() == 1 && first.iter().map(|m| m.0).eq(1..=1);
EOF
git_fixture checkout -q -b migrations-branch "$base_sha"
git_fixture add crates/codewire-server-core
git_fixture commit -q -m 'add migration with stale count'
if CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/codewire-server-core/migrations/0002_extra.sql; then
  fail 'stale migration count in migrate.rs passed push check'
fi
grep -Fq 'push check migration-integrity FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'stale migration count did not fail as migration-integrity'; }
grep -Fq 'expects first.len() == 1, but crates/codewire-server-core/migrations has 2 SQL migration file(s)' "$work/out" ||
  { cat "$work/out" >&2; fail 'stale migration count did not report first.len() mismatch'; }
grep -Fq 'expects migration range 1..=1, but crates/codewire-server-core/migrations has 2 SQL migration file(s)' "$work/out" ||
  { cat "$work/out" >&2; fail 'stale migration count did not report 1..=N mismatch'; }

cat >"$repo/crates/codewire-server-core/src/migrate.rs" <<EOF
const APPLIED_INIT_CHECKSUM: &str = "$h1";
const APPLIED_EXTRA_CHECKSUM: &str = "$h2";
let pinned = [(1, APPLIED_INIT_CHECKSUM), (2, APPLIED_EXTRA_CHECKSUM)];
let _ = first.len() == 2 && first.iter().map(|m| m.0).eq(1..=2);
EOF
git_fixture add crates/codewire-server-core/src/migrate.rs
git_fixture commit -q -m 'update expected migration count'
CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/codewire-server-core/migrations/0002_extra.sql ||
  { cat "$work/out" >&2; fail 'updated migration count failed push check'; }
grep -qx migration-integrity "$work/ran" ||
  fail 'migration change did not run migration-integrity'

# 10. Targeted darwin-cross-cli guard: left to pull-request CI on fast pushes
#     even when the cross-target toolchain is installed, and runs under
#     PREFLIGHT_PUSH_COMPILES=1 on crates/codewire-cli/* or cfg(target_os diffs.
if [ "$(uname -s)" = Linux ]; then
  mkdir -p "$repo/crates/codewire-cli/src" "$repo/crates/codewire-cli-bin/src"
  cat >"$repo/crates/codewire-cli/Cargo.toml" <<'EOF'
[package]
name = "codewire-cli"
version = "0.0.0"
EOF
  printf 'pub fn cli() {}\n' >"$repo/crates/codewire-cli/src/lib.rs"
  cat >"$repo/crates/codewire-cli-bin/Cargo.toml" <<'EOF'
[package]
name = "codewire-cli-bin"
version = "0.0.0"
EOF
  printf 'fn main() {}\n' >"$repo/crates/codewire-cli-bin/src/main.rs"
  : >"$repo/scripts/checks/repo_policy/os-splits.toml"
  git_fixture checkout -q -b darwin-auto-branch "$base_sha"
  git_fixture add crates/codewire-cli crates/codewire-cli-bin scripts/checks/repo_policy/os-splits.toml
  git_fixture commit -q -m 'add cli crates'

  # Install pinned check-darwin-cross.sh stub and matching fake toolchain.
  fake_sysroot="$work/fake-sysroot"
  mkdir -p "$fake_sysroot/lib/rustlib/aarch64-apple-darwin" \
    "$fake_sysroot/lib/rustlib/x86_64-apple-darwin"
  cat >"$work/bin/cargo-zigbuild" <<'EOF'
#!/usr/bin/env bash
printf 'cargo-zigbuild 0.23.0\n'
EOF
  cat >"$work/bin/zig" <<'EOF'
#!/usr/bin/env bash
printf '0.15.2\n'
EOF
  cat >"$work/bin/rustc" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = --print ] && [ "\${2:-}" = sysroot ]; then
  printf '%s\n' "$fake_sysroot"
  exit 0
fi
printf 'rustc 1.0.0\n'
EOF
  chmod +x "$work/bin/cargo-zigbuild" "$work/bin/zig" "$work/bin/rustc"
  cat >"$repo/scripts/ci/verify/check-darwin-cross.sh" <<EOF
#!/usr/bin/env bash
readonly DARWIN_CHECK_ZIG_VERSION=0.15.2
readonly DARWIN_CHECK_ZIGBUILD_VERSION=0.23.0
printf 'darwin-cross %s\n' "\$*" >>"$work/calls"
[ ! -f "$work/fail-darwin-cross" ] || exit 1
EOF
  chmod +x "$repo/scripts/ci/verify/check-darwin-cross.sh"

  # On a fast push (default), darwin-cross-cli is left to CI even when the toolchain is installed.
  HOME="$work/empty-home" CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
    push_check crates/codewire-cli/src/lib.rs ||
    { cat "$work/out" >&2; fail 'cli change fast push failed'; }
  if grep -qx darwin-cross-cli "$work/ran"; then
    fail 'fast push ran darwin-cross-cli without PREFLIGHT_PUSH_COMPILES=1'
  fi
  grep -Fq 'darwin-cross-cli' "$work/out" ||
    { cat "$work/out" >&2; fail 'cli fast push did not list darwin-cross-cli as left to CI'; }

  # With PREFLIGHT_PUSH_COMPILES=1, crates/codewire-cli/* runs darwin-cross-cli.
  PREFLIGHT_PUSH_COMPILES=1 HOME="$work/empty-home" CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
    push_check crates/codewire-cli/src/lib.rs ||
    { cat "$work/out" >&2; fail 'cli change with PREFLIGHT_PUSH_COMPILES=1 failed'; }
  grep -qx darwin-cross-cli "$work/ran" ||
    { cat "$work/out" >&2; fail 'cli change with PREFLIGHT_PUSH_COMPILES=1 did not run darwin-cross-cli'; }
  grep -Fxq 'darwin-cross --cli' "$work/calls" ||
    { cat "$work/calls" >&2; fail 'cli change did not invoke check-darwin-cross.sh --cli'; }

  # Fast-fails when check-darwin-cross.sh --cli fails.
  touch "$work/fail-darwin-cross"
  if PREFLIGHT_PUSH_COMPILES=1 HOME="$work/empty-home" CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
    push_check crates/codewire-cli/src/lib.rs; then
    fail 'failing darwin-cross-cli passed push check'
  fi
  grep -Fq 'push check darwin-cross-cli FAILED' "$work/out" ||
    { cat "$work/out" >&2; fail 'failing darwin-cross-cli did not report failure'; }
  rm -f "$work/fail-darwin-cross"

  # Non-CLI crate without cfg(target_os does NOT run darwin-cross-cli.
  printf 'pub fn plain() {}\n' >"$repo/crates/demo/src/lib.rs"
  git_fixture add crates/demo/src/lib.rs
  git_fixture commit -q -m 'plain demo change'
  PREFLIGHT_PUSH_COMPILES=1 HOME="$work/empty-home" CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
    push_check crates/demo/src/lib.rs ||
    { cat "$work/out" >&2; fail 'plain demo change failed'; }
  if grep -qx darwin-cross-cli "$work/ran"; then
    fail 'non-CLI change without cfg(target_os ran darwin-cross-cli'
  fi

  # Non-CLI crate modifying cfg(target_os leaves darwin-cross-cli to CI on fast push
  # and runs it under PREFLIGHT_PUSH_COMPILES=1.
  printf '#[cfg(target_os = "macos")]\npub fn mac_only() {}\n' >>"$repo/crates/demo/src/lib.rs"
  git_fixture add crates/demo/src/lib.rs
  git_fixture commit -q -m 'add macos cfg gate in demo'
  HOME="$work/empty-home" CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
    push_check crates/demo/src/lib.rs ||
    { cat "$work/out" >&2; fail 'cfg(target_os demo fast push failed'; }
  if grep -qx darwin-cross-cli "$work/ran"; then
    fail 'cfg(target_os fast push ran darwin-cross-cli without PREFLIGHT_PUSH_COMPILES=1'
  fi
  PREFLIGHT_PUSH_COMPILES=1 HOME="$work/empty-home" CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
    push_check crates/demo/src/lib.rs ||
    { cat "$work/out" >&2; fail 'cfg(target_os demo compiled push failed'; }
  grep -qx darwin-cross-cli "$work/ran" ||
    { cat "$work/out" >&2; fail 'cfg(target_os change did not run darwin-cross-cli under PREFLIGHT_PUSH_COMPILES=1'; }
  grep -Fxq 'darwin-cross --cli' "$work/calls" ||
    { cat "$work/calls" >&2; fail 'cfg(target_os change did not invoke check-darwin-cross.sh --cli'; }
fi

# 11. key-method-classes guard runs when method_classes.rs changes and catches
#     unclassified or stale RPC entries against proto definitions.
mkdir -p "$repo/proto/codewire/v1" \
  "$repo/proto/codewire/console/v1" \
  "$repo/proto/codewire/testing/v1" \
  "$repo/crates/codewire-server-core/src/connect/admission"
cat >"$repo/proto/codewire/v1/demo.proto" <<'EOF'
syntax = "proto3";
package codewire.v1;
service DemoService {
  rpc Ping(PingRequest) returns (PingResponse);
}
message PingRequest {}
message PingResponse {}
EOF
cat >"$repo/crates/codewire-server-core/src/connect/admission/method_classes.rs" <<'EOF'
const METHOD_CLASSES: &[(&str, MethodClass)] = &[];
EOF
git_fixture checkout -q -b method-classes-branch "$base_sha"
git_fixture add proto/codewire crates/codewire-server-core
git_fixture commit -q -m 'add proto without method_classes entry'
if CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/codewire-server-core/src/connect/admission/method_classes.rs; then
  fail 'missing RPC in method_classes.rs passed push check'
fi
grep -Fq 'push check key-method-classes FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'missing RPC did not fail as key-method-classes'; }
grep -Fq '/codewire.v1.DemoService/Ping is not in crates/codewire-server-core/src/connect/admission/method_classes.rs' "$work/out" ||
  { cat "$work/out" >&2; fail 'missing RPC did not report unclassified method'; }

cat >"$repo/crates/codewire-server-core/src/connect/admission/method_classes.rs" <<'EOF'
const METHOD_CLASSES: &[(&str, MethodClass)] = &[
    ("/codewire.v1.DemoService/Ping", EveryKey),
];
EOF
git_fixture add crates/codewire-server-core/src/connect/admission/method_classes.rs
git_fixture commit -q -m 'classify Ping RPC in method_classes.rs'
CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/codewire-server-core/src/connect/admission/method_classes.rs ||
  { cat "$work/out" >&2; fail 'classified RPC in method_classes.rs failed push check'; }
grep -qx key-method-classes "$work/ran" ||
  fail 'method_classes.rs change did not run key-method-classes'

# 12. Musl target guard (rust-musl-guest-check): checks musl-shipped guest
#     crates when x86_64-unknown-linux-musl is installed, skips cleanly when
#     unavailable, and fast-fails on error.
mkdir -p "$repo/crates/codewire-vmm-guest-probe/src"
cat >"$repo/crates/codewire-vmm-guest-probe/Cargo.toml" <<'EOF'
[package]
name = "codewire-vmm-guest-probe"
version = "0.0.0"
EOF
printf 'pub fn probe() {}\n' >"$repo/crates/codewire-vmm-guest-probe/src/lib.rs"
cat >"$repo/Cargo.toml" <<'EOF'
[workspace]
members = ["crates/demo", "crates/codewire-metal-worker", "crates/codewire-local-vmm", "crates/codewire-vmm-guest-probe"]
EOF
sed -i 's/rust_pkg_demo) want demo ;;/rust_pkg_demo) want demo ;;\n    rust_pkg_codewire_vmm_guest_probe) want codewire-vmm-guest-probe ;;/' \
  "$repo/scripts/dev/kind/test-selected.sh"
git_fixture checkout -q -b guards-branch "$base_sha"
git_fixture add Cargo.toml crates/codewire-vmm-guest-probe scripts/dev/kind/test-selected.sh
git_fixture commit -q -m 'add guest probe crate'

musl_sysroot="$work/musl-sysroot"
mkdir -p "$musl_sysroot/lib/rustlib"
cat >"$work/bin/rustc" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = --print ] && [ "\${2:-}" = sysroot ]; then
  printf '%s\n' "$musl_sysroot"
  exit 0
fi
printf 'rustc 1.0.0\n'
EOF
chmod +x "$work/bin/rustc"

# Without musl stdlib in sysroot, skips cleanly.
CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/codewire-vmm-guest-probe/src/lib.rs ||
  { cat "$work/out" >&2; fail 'guest-probe change without musl target did not skip cleanly'; }
grep -Fq 'rust-musl-guest-check: skipped' "$work/out" ||
  { cat "$work/out" >&2; fail 'guest-probe change without musl target did not log skip'; }
if grep -qx rust-musl-guest-check "$work/ran"; then
  fail 'guest-probe change ran rust-musl-guest-check without musl target'
fi

# With musl stdlib installed, runs cargo check --locked --target x86_64-unknown-linux-musl.
mkdir -p "$musl_sysroot/lib/rustlib/x86_64-unknown-linux-musl"
CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/codewire-vmm-guest-probe/src/lib.rs ||
  { cat "$work/out" >&2; fail 'guest-probe change with musl target failed'; }
grep -qx rust-musl-guest-check "$work/ran" ||
  { cat "$work/out" >&2; fail 'guest-probe change did not run rust-musl-guest-check'; }
grep -Fxq 'cargo check --locked --target x86_64-unknown-linux-musl -p codewire-vmm-guest-probe' "$work/cargo-calls" ||
  { cat "$work/cargo-calls" >&2; fail 'rust-musl-guest-check did not invoke musl cargo check'; }

touch "$work/fail-musl-guest"
if CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/codewire-vmm-guest-probe/src/lib.rs; then
  fail 'failing rust-musl-guest-check passed push check'
fi
grep -Fq 'push check rust-musl-guest-check FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'failing musl check did not report failure'; }
rm -f "$work/fail-musl-guest"

# Unrelated crate does not run rust-musl-guest-check.
CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/demo/src/lib.rs ||
  { cat "$work/out" >&2; fail 'demo change failed with musl target installed'; }
if grep -qx rust-musl-guest-check "$work/ran"; then
  fail 'unrelated crate change ran rust-musl-guest-check'
fi

# 13. Credential-registry completeness guard runs targeted pinning tests in
#     codewire-credential-broker, codewire-vmm-guest-probe, and codewire-dashboard-core.
mkdir -p "$repo/crates/codewire-credential-registry/src" "$repo/crates/codewire-access/src"
printf '[package]\nname = "codewire-credential-registry"\nversion = "0.0.0"\n' \
  >"$repo/crates/codewire-credential-registry/Cargo.toml"
printf 'pub const REGISTRY: usize = 1;\n' >"$repo/crates/codewire-credential-registry/src/lib.rs"
printf '[package]\nname = "codewire-access"\nversion = "0.0.0"\n' \
  >"$repo/crates/codewire-access/Cargo.toml"
printf 'pub const CREDENTIAL_TYPES: usize = 1;\n' >"$repo/crates/codewire-access/src/credential_types.rs"
sed -i 's/rust_pkg_demo) want demo ;;/rust_pkg_demo) want demo ;;\n    rust_pkg_codewire_credential_registry) want codewire-credential-registry ;;\n    rust_pkg_codewire_access) want codewire-access ;;/' \
  "$repo/scripts/dev/kind/test-selected.sh"
git_fixture add crates/codewire-credential-registry crates/codewire-access scripts/dev/kind/test-selected.sh
git_fixture commit -q -m 'add credential registry fixture crates'

for reg_path in crates/codewire-credential-registry/src/lib.rs crates/codewire-access/src/credential_types.rs; do
  CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
    push_check "$reg_path" ||
    { cat "$work/out" >&2; fail "$reg_path failed credential-registry guard"; }
  grep -qx rust-credential-registry-completeness "$work/ran" ||
    { cat "$work/out" >&2; fail "$reg_path did not run rust-credential-registry-completeness"; }
  grep -Fxq 'cargo test --locked -p codewire-credential-broker --lib -- each_forms_hosts_are_pinned_and_match_its_registry_row guest_slot_and_route_values_become_closed_labels' "$work/cargo-calls" ||
    { cat "$work/cargo-calls" >&2; fail "$reg_path did not run broker registry tests"; }
  grep -Fxq 'cargo test --locked -p codewire-vmm-guest-probe --lib -- the_slots_and_codes_are_pinned_to_the_registry' "$work/cargo-calls" ||
    { cat "$work/cargo-calls" >&2; fail "$reg_path did not run guest-probe registry test"; }
  grep -Fxq 'cargo test --locked -p codewire-dashboard-core --lib -- each_registry_type_is_its_own_dashboard_form_and_label' "$work/cargo-calls" ||
    { cat "$work/cargo-calls" >&2; fail "$reg_path did not run dashboard-core registry test"; }
done

touch "$work/fail-credential-registry"
if CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/codewire-credential-registry/src/lib.rs; then
  fail 'failing credential-registry guard passed push check'
fi
grep -Fq 'push check rust-credential-registry-completeness FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'failing credential-registry guard did not report failure'; }
rm -f "$work/fail-credential-registry"

# 14. Downstream --tests compile check is left to CI on fast pushes and runs
#     under PREFLIGHT_PUSH_COMPILES=1 when a shared library crate's src/ or
#     Cargo.toml changes, skipping test-only edits, leaf crates, and workspace-hack.
mkdir -p "$repo/crates/demo/tests"
printf '// test only\n' >"$repo/crates/demo/tests/only_test.rs"
git_fixture add crates/demo/tests/only_test.rs
git_fixture commit -q -m 'add demo integration test file'
cat >"$work/fake-metadata.json" <<EOF
{
  "workspace_root": "$repo",
  "workspace_members": ["id-demo", "id-metal", "id-vmm"],
  "packages": [
    {
      "id": "id-demo",
      "name": "demo",
      "manifest_path": "$repo/crates/demo/Cargo.toml",
      "dependencies": []
    },
    {
      "id": "id-metal",
      "name": "codewire-metal-worker",
      "manifest_path": "$repo/crates/codewire-metal-worker/Cargo.toml",
      "dependencies": [{"name": "demo", "path": "$repo/crates/demo"}]
    },
    {
      "id": "id-vmm",
      "name": "codewire-local-vmm",
      "manifest_path": "$repo/crates/codewire-local-vmm/Cargo.toml",
      "dependencies": [{"name": "demo", "path": "$repo/crates/demo"}]
    }
  ]
}
EOF

# On a fast push (default), rust-downstream-tests-check is left to CI.
FAKE_CARGO_METADATA_FILE="$work/fake-metadata.json" \
  CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/demo/src/lib.rs ||
  { cat "$work/out" >&2; fail 'shared lib fast push failed'; }
if grep -qx rust-downstream-tests-check "$work/ran"; then
  fail 'fast push ran rust-downstream-tests-check without PREFLIGHT_PUSH_COMPILES=1'
fi
grep -Fq 'rust-downstream-tests-check' "$work/out" ||
  { cat "$work/out" >&2; fail 'shared lib fast push did not list rust-downstream-tests-check as left to CI'; }

PREFLIGHT_PUSH_COMPILES=1 FAKE_CARGO_METADATA_FILE="$work/fake-metadata.json" \
  CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/demo/src/lib.rs ||
  { cat "$work/out" >&2; fail 'shared lib change failed downstream tests check'; }
grep -qx rust-downstream-tests-check "$work/ran" ||
  { cat "$work/out" >&2; fail 'shared lib change did not run rust-downstream-tests-check'; }
grep -Fxq 'cargo check --locked --tests -p codewire-local-vmm -p codewire-metal-worker' "$work/cargo-calls" ||
  { cat "$work/cargo-calls" >&2; fail 'rust-downstream-tests-check did not check direct dependents'; }

touch "$work/fail-downstream-tests"
if PREFLIGHT_PUSH_COMPILES=1 FAKE_CARGO_METADATA_FILE="$work/fake-metadata.json" \
  CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/demo/src/lib.rs; then
  fail 'failing downstream --tests check passed push check'
fi
grep -Fq 'push check rust-downstream-tests-check FAILED' "$work/out" ||
  { cat "$work/out" >&2; fail 'failing downstream --tests check did not report failure'; }
rm -f "$work/fail-downstream-tests"

# Test-only edits and leaf crates (no direct dependents) skip downstream check.
PREFLIGHT_PUSH_COMPILES=1 FAKE_CARGO_METADATA_FILE="$work/fake-metadata.json" \
  CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/demo/tests/only_test.rs ||
  { cat "$work/out" >&2; fail 'test-only change failed'; }
if grep -qx rust-downstream-tests-check "$work/ran"; then
  fail 'test-only edit ran rust-downstream-tests-check'
fi

PREFLIGHT_PUSH_COMPILES=1 FAKE_CARGO_METADATA_FILE="$work/fake-metadata.json" \
  CI=true MIRROR_PRIVATE_CONTENT_PATTERNS='' PUSH_CHECK_BASE="$base_sha" \
  push_check crates/codewire-metal-worker/src/lib.rs ||
  { cat "$work/out" >&2; fail 'leaf crate change failed'; }
if grep -qx rust-downstream-tests-check "$work/ran"; then
  fail 'leaf crate with no dependents ran rust-downstream-tests-check'
fi

printf '[test-push-check-policy-guards] kind-suite-rows, workspace-hack, select-verification, metal-worker --all-features clippy, darwin-cross, mirror-content, merge-clean, migration-integrity, key-method-classes, musl-guest, credential-registry, and downstream-tests guards gate cleanly\n'
