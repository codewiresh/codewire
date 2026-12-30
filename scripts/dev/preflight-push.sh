#!/usr/bin/env bash
# The fast pre-push check: only what the changed files need, in minutes on a
# warm worktree. Pull-request CI runs the selected families, and
# scripts/dev/preflight.sh --all runs them locally on request.
#
#   scripts/dev/preflight-push.sh <changed-paths-file> <base-commit> <ran-output>
#
# Each executed check is appended to <ran-output>, one name per line.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[ "$#" -eq 3 ] || {
  echo 'usage: scripts/dev/preflight-push.sh <changed-paths-file> <base-commit> <ran-output>' >&2
  exit 2
}
CHANGED="$1"
BASE="$2"
RAN="$3"
cd "$ROOT"
: >"$RAN"

log() { printf '[push-check] %s\n' "$*"; }
ran() { printf '%s\n' "$1" >>"$RAN"; }
# Where a workstation has no build slots, compiles and test runs wait their
# turn behind any other heavy preflight, so concurrent pushes queue instead of
# starving each other's timing tests (#4215). Light checks never wait.
# shellcheck source=scripts/dev/preflight-lock.sh
. "$ROOT/scripts/dev/preflight-lock.sh"

# How long a push waits and runs is measured on every push, not guessed: each
# step, and the whole check as `total`, appends one line to a log beside the
# lock (time, step, pass or fail, seconds waited for the lock, seconds run,
# checkout). A log that cannot be written never fails a push.
PREFLIGHT_TIMES_FILE="${PREFLIGHT_TIMES_FILE:-${PREFLIGHT_LOCK_FILE%.lock}-times.tsv}"
waited_total=0
timed() {
  { printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$3" "$4" "$ROOT" \
    >>"$PREFLIGHT_TIMES_FILE"; } 2>/dev/null || true
}

# A compile or test run takes one of the workstation's build slots, with every
# other session's builds (cpu-slice.sh), and then needs no lock of its own:
# the slots already bound how many heavy jobs run. The single lock held every
# push behind one slow check (2026-11-15: waits of 300 to 601 s, where 600 is
# the bound at which a push gave up waiting). A step's wait for its slot
# counts as run time here; codewire-cpu logs it apart, beside the slots.
# shellcheck source=scripts/dev/cpu-slice.sh
. "$ROOT/scripts/dev/cpu-slice.sh"

step() {
  local name="$1" started=$SECONDS waited status=0
  shift
  CPU_SLOT_PREFIX=()
  case "$name" in
    rust-clippy*|rust-unit-tests-*|rust-musl-*|rust-credential-registry-completeness|rust-downstream-tests-check|desktop-check|darwin-cross-*)
      cpu_slot_prefix
      if [ "${#CPU_SLOT_PREFIX[@]}" -eq 0 ] && [ -z "${CODEWIRE_CPU_SLOT:-}" ]; then
        preflight_lock_acquire "push check $name" || exit 1
      fi
      ;;
  esac
  waited=$((SECONDS - started))
  waited_total=$((waited_total + waited))
  log "${name}: start"
  ${CPU_SLOT_PREFIX[@]+"${CPU_SLOT_PREFIX[@]}"} "$@" || status=$?
  if [ "$status" -ne 0 ]; then
    timed "$name" fail "$waited" "$((SECONDS - started - waited))"
    timed total fail "$waited_total" "$((SECONDS - waited_total))"
    printf 'preflight: push check %s FAILED (exit %s)\n' "$name" "$status" >&2
    exit 1
  fi
  timed "$name" pass "$waited" "$((SECONDS - started - waited))"
  log "${name}: passed in $((SECONDS - started))s"
  ran "$name"
}

declare -A crate_dirs=()
declare -A shared_lib_crate_dirs=()
declare -A musl_guest_crates=()
rust_workspace=false
detached_desktop=false
shell_files=()
python_files=()
existing_files=()
proto_changed=false
connect_edge_ownership_changed=false
key_method_classes_changed=false
dashboard_changed=false
sdk_ts_changed=false
migrations_changed=false
dashboard_web_changed=false
design_js_changed=false
fixture_sidebar_changed=false
os_splits_changed=false
permanent_raw_surface_changed=false
database_lanes_changed=false
kind_suite_rows_changed=false
workspace_hack_changed=false
select_verification_changed=false
metal_worker_all_features_changed=false
credential_registry_changed=false
darwin_cli_changed=false
darwin_transport_changed=false
darwin_transport_cfg_changed=false
transport_rs_files=()
non_transport_rs_files=()

while IFS= read -r path; do
  [ -n "$path" ] || continue
  case "$path" in
    crates/*/*)
      dir="${path#crates/}"
      dir="crates/${dir%%/*}"
      # The desktop and its component library sit in the root manifest's
      # exclude list, not its members: the desktop's own check compiles both.
      if [ "$dir" = crates/codewire-desktop ] || [ "$dir" = crates/codewire-ui ]; then
        detached_desktop=true
      elif [ -f "$dir/Cargo.toml" ] && grep -Fq "\"$dir\"" Cargo.toml; then
        crate_dirs["$dir"]=1
        case "$path" in
          "$dir"/src/* | "$dir"/Cargo.toml)
            if [ "$dir" != crates/codewire-workspace-hack ]; then
              shared_lib_crate_dirs["$dir"]=1
            fi
            ;;
        esac
      elif [ -f "$dir/Cargo.toml" ] || [[ "$path" == *.rs ]]; then
        # A crate outside the workspace member list: compile the workspace.
        rust_workspace=true
      fi
      ;;
    Cargo.toml | Cargo.lock | rust-toolchain.toml | .cargo/*)
      rust_workspace=true
      ;;
    *.rs)
      rust_workspace=true
      ;;
  esac
  case "$path" in
    proto/*) proto_changed=true ;;
    scripts/checks/contracts/connect-edge-ownership.json) connect_edge_ownership_changed=true ;;
    crates/codewire-server-core/src/connect/admission/method_classes.rs | scripts/checks/repo_policy/key_method_classes.py)
      key_method_classes_changed=true
      ;;
    apps/dashboard/* | packages/*) dashboard_changed=true ;;
  esac
  case "$path" in
    libs/sdk-ts/* | packages/codewire-proto-ts/*) sdk_ts_changed=true ;;
  esac
  case "$path" in
    crates/codewire-server-core/migrations/* | crates/codewire-server-core/src/migrate.rs | crates/codewire-server-core/tests/org_deletion_lifecycle.rs)
      migrations_changed=true
      ;;
    crates/codewire-dashboard-web/src/*)
      dashboard_web_changed=true
      ;;
    packages/codewire-design/*.js)
      design_js_changed=true
      ;;
    packages/codewire-design/reference/fixtures/*.html | crates/codewire-dashboard-web/templates/sidebar.html | crates/codewire-dashboard-web/templates/sandbox-rail.html | scripts/checks/repo_policy/fixture_sidebar_sync.py)
      fixture_sidebar_changed=true
      ;;
    crates/codewire-cli/* | crates/codewire-cli-bin/* | scripts/checks/repo_policy/os-splits.toml | scripts/checks/repo_policy/os_splits.py)
      os_splits_changed=true
      ;;
    crates/codewire-orchestration/src/*.rs | crates/codewire-orchestration-core/src/*.rs | crates/codewire-orchestration-worker/src/*.rs | crates/codewire-billing/src/*.rs | crates/codewire-idp/src/*.rs | crates/codewire-coordinator/src/*.rs | crates/codewire-oidc/src/*.rs | crates/codewire-mesh/src/*.rs | scripts/checks/contracts/permanent-raw-surface-policy.json | scripts/checks/contracts/mesh-final-surface-policy.json | scripts/checks/repo_policy/permanent_raw.py | scripts/checks/repo_policy/mesh.py)
      permanent_raw_surface_changed=true
      ;;
  esac
  case "$path" in
    crates/*.rs | crates/*/Cargo.toml | scripts/ci/verify/run-integration-verification.sh | scripts/ci/verify/database-test-coverage.py)
      database_lanes_changed=true
      ;;
  esac
  case "$path" in
    Cargo.toml | crates/* | scripts/dev/kind/test-selected.sh | scripts/checks/repo_policy/kind_suite_rows.py)
      kind_suite_rows_changed=true
      ;;
  esac
  case "$path" in
    Cargo.toml | */Cargo.toml | .config/hakari.toml | scripts/ci/verify/check-workspace-hack.sh)
      workspace_hack_changed=true
      ;;
  esac
  case "$path" in
    crates/* | scripts/ci/select/* | scripts/ci/tests/test-select-verification.sh)
      select_verification_changed=true
      ;;
  esac
  case "$path" in
    crates/codewire-metal-worker/* | crates/codewire-local-vmm/*)
      metal_worker_all_features_changed=true
      ;;
  esac
  case "$path" in
    crates/codewire-vmm-guest-probe/*)
      musl_guest_crates["codewire-vmm-guest-probe"]=1
      ;;
  esac
  case "$path" in
    crates/codewire-credential-registry/* | \
    crates/codewire-access/src/credential_types.rs | \
    crates/codewire-access/src/credential_types/* | \
    crates/codewire-access/src/credential_name.rs | \
    crates/codewire-access/src/registry.rs | \
    crates/codewire-access/src/registry/* | \
    crates/codewire-access/src/model.rs)
      credential_registry_changed=true
      ;;
  esac
  case "$path" in
    crates/codewire-cli/* | crates/codewire-cli-bin/*)
      darwin_cli_changed=true
      ;;
    crates/codewire-local-vmm/* | crates/codewire-vmm-guest-probe/* | crates/codewire-confinement/* | crates/codewire-egress-worker/*)
      darwin_transport_changed=true
      ;;
  esac
  case "$path" in
    crates/codewire-local-vmm/*.rs | crates/codewire-vmm-guest-probe/*.rs | crates/codewire-confinement/*.rs | crates/codewire-egress-worker/*.rs)
      transport_rs_files+=("$path")
      ;;
    *.rs)
      non_transport_rs_files+=("$path")
      ;;
  esac
  # Deleted files need no lint; pull-request CI checks the rest.
  [ -f "$path" ] || continue
  existing_files+=("$path")
  case "$path" in
    *.sh | .githooks/*) shell_files+=("$path") ;;
    *.py) python_files+=("$path") ;;
  esac
done <"$CHANGED"

rust_needed=false
if [ "${#crate_dirs[@]}" -gt 0 ] || [ "$rust_workspace" = true ] || [ "$detached_desktop" = true ] \
  || [ "${#musl_guest_crates[@]}" -gt 0 ] || [ "$credential_registry_changed" = true ]; then
  rust_needed=true
fi

compiles="${PREFLIGHT_PUSH_COMPILES:-0}"

environment_args=()
[ "$rust_needed" = false ] && [ "$workspace_hack_changed" = false ] || environment_args+=(--rust)
[ "$dashboard_changed" = false ] || environment_args+=(--node-modules)
if [ "$compiles" = 1 ] && [ "$(uname -s)" = Linux ] \
  && { [ "$darwin_cli_changed" = true ] || [ "$darwin_transport_changed" = true ]; }; then
  environment_args+=(--darwin-cross)
fi
step environment "$ROOT/scripts/dev/preflight-environment.sh" "${environment_args[@]}"

git_supports_merge_tree_write_tree() {
  local version major minor
  version="$(git --version 2>/dev/null | sed -nE 's/^git version ([0-9]+)\.([0-9]+).*/\1 \2/p')"
  [ -n "$version" ] || return 1
  read -r major minor <<<"$version"
  [ "$major" -gt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -ge 38 ]; }
}

merge_clean_with_origin_main() {
  local head_ref="$1" output status=0
  output="$(git merge-tree --write-tree origin/main "$head_ref" 2>&1)" || status=$?
  if [ "$status" -eq 0 ]; then
    return 0
  fi
  if [ "$status" -eq 1 ]; then
    printf 'push-check: branch has merge conflicts with origin/main; rebase or merge origin/main before pushing\n' >&2
    printf '%s\n' "$output" | grep -E '^CONFLICT ' >&2 || printf '%s\n' "$output" >&2
    return 1
  fi
  printf 'push-check: git merge-tree failed (exit %s):\n%s\n' "$status" "$output" >&2
  return 1
}

merge_head_ref="${PREFLIGHT_HEAD_SHA:-HEAD}"

rs_files_modify_target_os() {
  [ "$#" -gt 0 ] || return 1
  local base_sha="" head_sha="" mb=""
  base_sha="$(git rev-parse --verify "${BASE}^{commit}" 2>/dev/null || true)"
  head_sha="$(git rev-parse --verify "${merge_head_ref}^{commit}" 2>/dev/null || true)"
  if [[ "$base_sha" =~ ^[0-9a-f]{40}$ ]] && [[ "$head_sha" =~ ^[0-9a-f]{40}$ ]] \
    && [ "$base_sha" != "$head_sha" ]; then
    mb="$(git merge-base "$base_sha" "$head_sha" 2>/dev/null || true)"
    if [[ "$mb" =~ ^[0-9a-f]{40}$ ]]; then
      git diff -U0 "$mb" "$head_sha" -- "$@" 2>/dev/null \
        | grep -Eq '^[+-]([^+-]|$).*cfg!?\([^)]*target_os'
      return $?
    fi
  fi
  local existing_rs=() path
  for path in "$@"; do
    [ -f "$path" ] && existing_rs+=("$path")
  done
  [ "${#existing_rs[@]}" -gt 0 ] || return 1
  grep -Eq 'cfg!?\([^)]*target_os' "${existing_rs[@]}" 2>/dev/null
}

if [ "$darwin_cli_changed" = false ] && [ "${#non_transport_rs_files[@]}" -gt 0 ] \
  && rs_files_modify_target_os "${non_transport_rs_files[@]}"; then
  darwin_cli_changed=true
fi
if [ "${#transport_rs_files[@]}" -gt 0 ] \
  && rs_files_modify_target_os "${transport_rs_files[@]}"; then
  darwin_transport_cfg_changed=true
fi

musl_target_available() {
  local sysroot
  sysroot="$(rustc --print sysroot 2>/dev/null || true)"
  [ -n "$sysroot" ] && [ -d "$sysroot/lib/rustlib/x86_64-unknown-linux-musl" ]
}

darwin_cross_toolchain_available() {
  [ "$(uname -s)" = Linux ] || return 1
  [ -x "$ROOT/scripts/ci/verify/check-darwin-cross.sh" ] || return 1
  local zig_pin zigbuild_pin zig_path zig_version zigbuild_version sysroot
  zig_pin="$(sed -nE 's/^readonly DARWIN_CHECK_ZIG_VERSION=([0-9][0-9.]*)$/\1/p' \
    "$ROOT/scripts/ci/verify/check-darwin-cross.sh" | head -n 1)"
  zigbuild_pin="$(sed -nE 's/^readonly DARWIN_CHECK_ZIGBUILD_VERSION=([0-9][0-9.]*)$/\1/p' \
    "$ROOT/scripts/ci/verify/check-darwin-cross.sh" | head -n 1)"
  [ -n "$zig_pin" ] && [ -n "$zigbuild_pin" ] || return 1
  zigbuild_version="$(cargo-zigbuild --version 2>/dev/null || true)"
  [ "$zigbuild_version" = "cargo-zigbuild ${zigbuild_pin}" ] || return 1
  zig_path="${HOME:-}/.local/opt/zig-${HOSTTYPE:-$(uname -m)}-linux-${zig_pin}/zig"
  [ -n "${HOME:-}" ] && [ -x "$zig_path" ] || zig_path=zig
  zig_version="$("$zig_path" version 2>/dev/null || true)"
  [ "$zig_version" = "$zig_pin" ] || return 1
  sysroot="$(rustc --print sysroot 2>/dev/null || true)"
  [ -n "$sysroot" ] \
    && [ -d "$sysroot/lib/rustlib/aarch64-apple-darwin" ] \
    && [ -d "$sysroot/lib/rustlib/x86_64-apple-darwin" ]
}
if [ "$(git rev-parse --show-toplevel 2>/dev/null || true)" = "$ROOT" ] \
  && git_supports_merge_tree_write_tree \
  && git rev-parse --verify --quiet 'origin/main^{commit}' >/dev/null 2>&1 \
  && git rev-parse --verify --quiet "${merge_head_ref}^{commit}" >/dev/null 2>&1 \
  && git merge-base origin/main "$merge_head_ref" >/dev/null 2>&1; then
  step merge-clean merge_clean_with_origin_main "$merge_head_ref"
fi

if [ "$rust_needed" = true ]; then
  CARGO_TARGET_DIR="$(scripts/ci/verify/resolve-cargo-target-dir.sh "$ROOT")"
  export CARGO_TARGET_DIR
  # The same best-effort shared compiler cache as the merge families.
  # shellcheck source=scripts/ci/verify/local-rust-cache.sh
  source "$ROOT/scripts/ci/verify/local-rust-cache.sh"
  select_local_rust_cache "$ROOT" || true
fi

packages=()
lib_packages=()
bin_packages=()
shared_lib_packages=()
for dir in $(printf '%s\n' "${!crate_dirs[@]}" | LC_ALL=C sort); do
  package="$(sed -nE 's/^name = "([^"]+)"/\1/p' "$dir/Cargo.toml" | head -n 1)"
  [ -n "$package" ] || { echo "push-check: cannot read the package name of $dir" >&2; exit 1; }
  packages+=(-p "$package")
  if [ -f "$dir/src/lib.rs" ] || grep -q '^\[lib\]' "$dir/Cargo.toml"; then
    lib_packages+=(-p "$package")
    if [ -n "${shared_lib_crate_dirs["$dir"]+x}" ]; then
      shared_lib_packages+=("$package")
    fi
  elif [ -f "$dir/src/main.rs" ] || [ -d "$dir/src/bin" ] || grep -q '^\[\[bin\]\]' "$dir/Cargo.toml"; then
    bin_packages+=(-p "$package")
  fi
done
musl_guest_packages=()
for pkg in $(printf '%s\n' "${!musl_guest_crates[@]}" | LC_ALL=C sort); do
  musl_guest_packages+=(-p "$pkg")
done

if [ "${#packages[@]}" -gt 0 ] || [ "$rust_workspace" = true ]; then
  step rust-fmt cargo fmt --all --check
fi
# A push is never a long gate, and the push check is the fast one: it runs
# what takes seconds. Clippy and the unit tests compile, and on a workstation
# that many sessions share a compile waits its turn: on 2026-11-15 a step
# waited 26 minutes at the median for a build slot and then ran for 8 to 11.
# Pull-request CI runs both on the runners for every Rust change
# (run-rust-checks.sh: clippy over the whole workspace; the Rust shards: the
# changed packages' tests), and it is the merge gate. PREFLIGHT_PUSH_COMPILES=1
# runs them here as well, for a change you want proven before it leaves.
left_to_ci=()
compile_step() {
  if [ "$compiles" = 1 ]; then step "$@"; else left_to_ci+=("$1"); fi
}
if [ "$rust_workspace" = true ]; then
  compile_step rust-clippy-workspace cargo clippy --locked --workspace --all-targets -- -D warnings
elif [ "${#packages[@]}" -gt 0 ]; then
  compile_step rust-clippy cargo clippy --locked "${packages[@]}" --all-targets -- -D warnings
fi
if [ "$metal_worker_all_features_changed" = true ]; then
  compile_step rust-clippy-metal-worker-all-features \
    cargo clippy --locked -p codewire-metal-worker --all-targets --all-features -- -D warnings
fi
if [ "${#lib_packages[@]}" -gt 0 ]; then
  compile_step rust-unit-tests-lib cargo test --locked "${lib_packages[@]}" --lib
fi
if [ "${#bin_packages[@]}" -gt 0 ]; then
  compile_step rust-unit-tests-bin cargo test --locked "${bin_packages[@]}" --bins
fi
desktop_manifest=crates/codewire-desktop/Cargo.toml
# The desktop is its own workspace with its own lock, and it uses workspace
# crates such as codewire-client: a dependency change there must update its
# lock too. The same read as CI's planner and test archives, which failed
# #4019's first run; without --no-deps, so a stale lock fails.
desktop_lock() {
  cargo metadata --locked --manifest-path "$desktop_manifest" --format-version=1 \
    --all-features --filter-platform x86_64-unknown-linux-gnu >/dev/null
}
if [ "$detached_desktop" = true ]; then
  step desktop-fmt cargo fmt --manifest-path "$desktop_manifest" --check
  compile_step desktop-check cargo check --locked --manifest-path "$desktop_manifest"
  # The locked check reads the desktop's lock; without it the lock is still
  # read here, so a stale one fails the push, in seconds.
  [ "$compiles" = 1 ] || step desktop-lock desktop_lock
elif [ "${#packages[@]}" -gt 0 ] || [ "$rust_workspace" = true ]; then
  step desktop-lock desktop_lock
fi

shellcheck_changed() {
  # The policy check's own changed-script mode: each script with every script
  # it sources, and warnings fail unless the reviewed baseline owns them. The
  # full ShellCheck domain runs on main.
  "$ROOT/scripts/ci/verify/check-shell-scripts.sh" --files "${shell_files[@]}"
}
if [ "${#shell_files[@]}" -gt 0 ]; then
  step shellcheck shellcheck_changed
fi

python_syntax() {
  python3 -I -c '
import ast, sys
for name in sys.argv[1:]:
    with open(name, encoding="utf-8") as handle:
        ast.parse(handle.read(), name)
' "${python_files[@]}"
}
if [ "${#python_files[@]}" -gt 0 ]; then
  step python-syntax python_syntax
fi

ensure_buf() {
  local version go_bin
  version="$(sed -nE "s|^readonly BUF_VERSION='([0-9.]+)'$|v\\1|p" \
    scripts/ci/verify/run-product-verification.sh | head -n 1)"
  [ -n "$version" ] || { echo 'push-check: cannot read the pinned buf version' >&2; return 1; }
  go_bin="$(go env GOPATH)/bin"
  if [ "$("$go_bin/buf" --version 2>/dev/null || true)" != "${version#v}" ]; then
    go install "github.com/bufbuild/buf/cmd/buf@${version}"
  fi
  export PATH="$go_bin:$PATH"
}
proto_lint() { (cd proto && buf lint); }
proto_breaking() {
  # The branch is compared with where it left the base, not its tip (#4178).
  BUF="$(command -v buf)" python3 scripts/checks/proto_breaking.py --base-sha "$BASE" --merge-base
}
if [ "$proto_changed" = true ]; then
  step proto-buf ensure_buf
  step proto-lint proto_lint
  step proto-breaking proto_breaking
fi

dashboard_typecheck() {
  PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 bun install --frozen-lockfile --ignore-scripts
  bun run --cwd apps/dashboard typecheck
}
if [ "$dashboard_changed" = true ]; then
  step dashboard-typecheck dashboard_typecheck
fi

sdk_ts_tests() {
  if ! command -v node >/dev/null 2>&1; then
    echo 'push-check: sdk-ts-tests requires node (>=22) on PATH' >&2
    return 1
  fi
  (
    cd libs/sdk-ts
    if [ ! -d node_modules/typescript ] || [ ! -f node_modules/.package-lock.json ] \
      || [ package-lock.json -nt node_modules/.package-lock.json ]; then
      if ! command -v npm >/dev/null 2>&1; then
        echo 'push-check: sdk-ts-tests requires npm on PATH to install libs/sdk-ts/node_modules' >&2
        return 1
      fi
      npm ci --silent --install-links --ignore-scripts
    fi
    node scripts/run-tests.mjs
  )
}
if [ "$proto_changed" = true ] || [ "$sdk_ts_changed" = true ]; then
  step sdk-ts-tests sdk_ts_tests
fi

# Fast (<2s) deterministic static guards (#6990): catch migration checksum/FK,
# public_api proto semantics, dashboard cookie/body-limit/header, and JS DOM
# sink regressions locally before pushing to CI.
if [ "$migrations_changed" = true ]; then
  step migration-integrity python3 scripts/checks/repo_checks.py migration-integrity
fi
if [ "$proto_changed" = true ]; then
  step public-api-semantics python3 scripts/checks/repo_checks.py public-api-semantics
fi
if [ "$proto_changed" = true ] || [ "$connect_edge_ownership_changed" = true ]; then
  step connect-edge-routing python3 scripts/checks/repo_checks.py connect-edge-routing
fi
if [ "$proto_changed" = true ] || [ "$key_method_classes_changed" = true ]; then
  step key-method-classes python3 scripts/checks/repo_checks.py key-method-classes
fi
if [ "$dashboard_web_changed" = true ]; then
  step dashboard-security python3 scripts/checks/repo_checks.py dashboard-security
fi
if [ "$design_js_changed" = true ]; then
  step design-dom-sinks python3 scripts/checks/repo_checks.py design-dom-sinks
fi
if [ "$fixture_sidebar_changed" = true ]; then
  step fixture-sidebar-sync python3 scripts/checks/repo_checks.py fixture-sidebar-sync
fi
if [ "$os_splits_changed" = true ]; then
  step os-splits python3 scripts/checks/repo_checks.py os-splits
fi
if [ "$permanent_raw_surface_changed" = true ]; then
  step permanent-raw-surface python3 scripts/checks/repo_checks.py permanent-raw-surface
fi
if [ "$database_lanes_changed" = true ]; then
  step database-test-coverage python3 -B scripts/ci/verify/database-test-coverage.py --root "$ROOT" --static
fi
if [ "$kind_suite_rows_changed" = true ]; then
  step kind-suite-rows python3 scripts/checks/repo_checks.py kind-suite-rows
fi
if [ "$workspace_hack_changed" = true ]; then
  step workspace-hack scripts/ci/verify/check-workspace-hack.sh
fi
if [ "${#existing_files[@]}" -gt 0 ]; then
  step public-address-literals python3 scripts/checks/repo_checks.py public-address-literals --files "${existing_files[@]}"
fi
mirror_content_check() {
  local base_sha="$1" head_sha="$2"
  if [ -n "${MIRROR_PRIVATE_CONTENT_PATTERNS:-}" ]; then
    "$ROOT/scripts/ci/release/check-mirror-content.sh" --pull-request --no-gitleaks "$base_sha" "$head_sha"
  else
    CI='' GITHUB_ACTIONS='' MIRROR_CONTENT_LOCAL_TEST=1 \
      "$ROOT/scripts/ci/release/check-mirror-content.sh" --pull-request --no-gitleaks "$base_sha" "$head_sha"
  fi
}
if [ -x "$ROOT/scripts/ci/release/check-mirror-content.sh" ]; then
  mirror_base_sha="$(git rev-parse --verify "${BASE}^{commit}" 2>/dev/null || true)"
  mirror_head_sha="$(git rev-parse --verify "HEAD^{commit}" 2>/dev/null || true)"
  if [[ "$mirror_base_sha" =~ ^[0-9a-f]{40}$ ]] && [[ "$mirror_head_sha" =~ ^[0-9a-f]{40}$ ]] \
    && git merge-base "$mirror_base_sha" "$mirror_head_sha" >/dev/null 2>&1; then
    step mirror-content mirror_content_check "$mirror_base_sha" "$mirror_head_sha"
  fi
fi
if [ "$select_verification_changed" = true ]; then
  step select-verification scripts/ci/tests/test-select-verification.sh
fi
if [ "$darwin_cli_changed" = true ]; then
  if [ "$compiles" = 1 ] && [ "$(uname -s)" = Linux ]; then
    step darwin-cross-cli scripts/ci/verify/check-darwin-cross.sh --cli
  elif darwin_cross_toolchain_available; then
    step darwin-cross-cli scripts/ci/verify/check-darwin-cross.sh --cli
  else
    log 'darwin-cross-cli: skipped (Darwin cross-check toolchain unavailable)'
    left_to_ci+=(darwin-cross-cli)
  fi
fi
if [ "$darwin_transport_changed" = true ]; then
  if [ "$compiles" = 1 ] && [ "$(uname -s)" = Linux ]; then
    step darwin-cross-transport scripts/ci/verify/check-darwin-cross.sh
  elif [ "$darwin_transport_cfg_changed" = true ] && darwin_cross_toolchain_available; then
    step darwin-cross-transport scripts/ci/verify/check-darwin-cross.sh
  else
    left_to_ci+=(darwin-cross-transport)
  fi
fi

if [ "${#musl_guest_packages[@]}" -gt 0 ]; then
  if musl_target_available; then
    step rust-musl-guest-check cargo check --locked --target x86_64-unknown-linux-musl "${musl_guest_packages[@]}"
  else
    log 'rust-musl-guest-check: skipped (x86_64-unknown-linux-musl target unavailable)'
    left_to_ci+=(rust-musl-guest-check)
  fi
fi
credential_registry_completeness_tests() {
  cargo test --locked -p codewire-credential-broker --lib -- \
    each_forms_hosts_are_pinned_and_match_its_registry_row \
    guest_slot_and_route_values_become_closed_labels || return $?
  cargo test --locked -p codewire-vmm-guest-probe --lib -- \
    the_slots_and_codes_are_pinned_to_the_registry || return $?
  cargo test --locked -p codewire-dashboard-core --lib -- \
    each_registry_type_is_its_own_dashboard_form_and_label
}
if [ "$credential_registry_changed" = true ]; then
  step rust-credential-registry-completeness credential_registry_completeness_tests
fi
downstream_test_packages=()
if [ "${#shared_lib_packages[@]}" -gt 0 ]; then
  downstream_list="$(
    cargo metadata --locked --no-deps --format-version 1 2>/dev/null \
    | python3 -I -c '
import json, os, sys

touched = set(sys.argv[1:])
try:
    metadata = json.load(sys.stdin)
except Exception:
    sys.exit(0)
root = metadata.get("workspace_root")
members = set(metadata.get("workspace_members", []))
if not root or not members:
    sys.exit(0)
dirs = {}
for pkg in metadata.get("packages", []):
    if pkg.get("id") in members:
        dirs[pkg["name"]] = os.path.relpath(os.path.dirname(pkg["manifest_path"]), root)
by_dir = {d: name for name, d in dirs.items()}
dependents = set()
for pkg in metadata.get("packages", []):
    if pkg.get("id") not in members:
        continue
    name = pkg["name"]
    if name in touched or name == "codewire-workspace-hack":
        continue
    for dep in pkg.get("dependencies", []):
        dep_path = dep.get("path")
        if not dep_path:
            continue
        dep_dir = os.path.relpath(dep_path, root)
        if by_dir.get(dep_dir) in touched:
            dependents.add(name)
            break
for name in sorted(dependents):
    print(name)
' "${shared_lib_packages[@]}"
  )" || downstream_list=""
  while IFS= read -r dep_pkg; do
    [ -n "$dep_pkg" ] || continue
    downstream_test_packages+=(-p "$dep_pkg")
  done <<<"$downstream_list"
fi
if [ "${#downstream_test_packages[@]}" -gt 0 ]; then
  step rust-downstream-tests-check cargo check --locked --tests "${downstream_test_packages[@]}"
fi

timed total pass "$waited_total" "$((SECONDS - waited_total))"
if [ "${#left_to_ci[@]}" -gt 0 ]; then
  log "left to pull-request CI: $(IFS=,; echo "${left_to_ci[*]}") (PREFLIGHT_PUSH_COMPILES=1 runs them here)"
fi
log "passed: $(paste -sd, "$RAN")"
